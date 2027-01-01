---
description: "The importable starter profiles in the repository, what each one launches, and what it requires."
---

# Profile catalog

The repository's `examples/app/` directory ships **76 importable
starter profiles**. `sbx` ships **no built-in apps**: you import each deliberately, from
[a copy of the repository](./#get-the-shipped-profiles):

```sh
sbx bundle import examples/bundle/claude-code.toml
sbx app import examples/app/claude-code.toml
sbx app run claude-code
```

**Every profile below takes at least two imports.** All 76 name a bundle in `use`: the bundle holds
the agent's package, environment and egress and follows upstream, the profile holds what
you configure. 70 of the 76 name their own bundle, shipped as `examples/bundle/<name>.toml`
beside `examples/app/<name>.toml`; the other 6 name another agent's (`t3code` names
`claude-code`; `aionui`, `opencode-web` and `orca-desktop` name `opencode`;
`hermes-web` and `hermes-webui` name `hermes`), and `open-design` names `opencode` besides its
own. Either order works, and nothing runs until
you launch. Most profiles (61 of the 76) also need one or more shared
[egress groups](../networking/) from `examples/net-groups/`; their own header names them, and so
does the import when a group is undefined. Each profile's `Provider / egress` cell below tells you what it will reach.

Adding `--with-deps` to the `sbx app import` line takes all of them in one gesture: the
bundle, and any group it or the profile references, from the files beside it in this
catalogue. See [`sbx app import`](../cli/app#importing-what-it-references-in-one-gesture).

See also: [Portable profiles](profiles) · [The app framework](../apps/) · [Bundles](../configuration/bundles) · [Secrets](../secrets/) · the repository `examples/README.md`.

The tables below list every shipped profile, grouped by **how you interact with it**: a
terminal agent, a desktop window, or a UI served in your host browser. The grouping is
editorial (52 terminal agents, 18 desktop applications, 6 browser-served UIs); the
exhaustive fact is the total, 76 profiles, each with its row below. Each profile's own
header carries its packaging specifics; how the artifacts are built and fit together, and
the "not here yet, and why" triage, live in `examples/README.md`.

## Terminal agents (52)

The common case: a CLI or TUI that runs in the terminal you launched it from.

| Profile | Tool (fresh, upstream) | Provider / egress |
|---|---|---|
| `agy` | `mise:aqua:google-antigravity/antigravity-cli` | `accounts.google.com` (Google account) |
| `aider` | `mise:pipx:aider-chat` (+ `nix:uv`, `nix:python312`, `nix:gcc.cc`) | provider-dependent (BYOK: OpenAI / Anthropic / Gemini / any OpenAI-compatible) |
| `amp` | `nix:nodejs` (+ `mise:npm:@ampcode/cli`) | `ampcode.com` (account / `AMP_API_KEY`) |
| `ante` | `mise:github:AntigmaLabs/ante-preview` | provider-dependent (BYOK) or local (`/offline-mode` llama.cpp) |
| `atomic-agent` | `tarball:resolve` (the newest `v*` release, past the vendor's desktop track) (+ `nix:chromium`) | local first: a `llama.cpp` server on the host loopback (off until you uncomment its rule), or weights the agent manages in-cage; BYOK cloud optional |
| `auggie` | `nix:nodejs` (+ `mise:npm:@augmentcode/auggie`) | `*.api.augmentcode.com` (`AUGMENT_API_TOKEN`) |
| `autohand` | `nix:nodejs` (+ `mise:npm:autohand-cli`) | `api.autohand.ai` + `code.autohand.ai` (Autohand account) |
| `claude-code` | `mise:aqua:anthropics/claude-code` | `api.anthropic.com` (BYOK) |
| `cline` | `nix:nodejs` (+ `mise:npm:cline`, `nix:hostname`) | Cline account, or `openrouter.ai` (BYOK, off until you uncomment it) |
| `codebuddy` | `nix:nodejs` (+ `mise:npm:@tencent-ai/codebuddy-code`) | `*.codebuddy.ai` (account) |
| `codex` | `mise:aqua:openai/codex` | `api.openai.com` (BYOK) |
| `command-code` | `nix:nodejs` (+ `mise:npm:command-code`) | `api.commandcode.ai` (Command Code account; `taste-1` first-party) |
| `copilot` | `mise:aqua:github/copilot-cli` | `*.githubcopilot.com` (GitHub account / `GH_TOKEN`) |
| `cortex` | `mise:github:CortexLM/cortex-code` (+ `nix:alsa-lib`) | `api.cortex.foundation` (`CORTEX_API_KEY`) or BYOK |
| `crush` | `mise:github:charmbracelet/crush` | `hyper.charm.land` (Hyper account) or multi-provider BYOK |
| `cursor-agent` | `tarball:resolve` (the version in the vendor's install script) | `*.cursor.sh` (Cursor account / `CURSOR_API_KEY`) |
| `deepagents-code` | `mise:pipx:deepagents-code` (+ `nix:uv`, `nix:python312`, `nix:gcc.cc`) | provider-dependent (BYOK: OpenAI / Anthropic / Google) |
| `devin` | `tarball:resolve` (the vendor's live manifest) | `api.devin.ai` (BYOK API key) |
| `dirac` | `nix:nodejs` (+ `mise:npm:dirac-cli`, `nix:ripgrep`) | provider-dependent (BYOK, no vendor account) |
| `droid` | `nix:nodejs` (+ `mise:npm:droid`) | `*.factory.ai` (account) |
| `freebuff` | `nix:nodejs` (+ `mise:npm:freebuff`) | `www.codebuff.com` (account) |
| `goose` | `mise:aqua:block/goose` | provider-dependent (BYOK) |
| `grok` | `binary:resolve` (the vendor's stable channel file) | `api.x.ai` (BYOK) or an xAI account |
| `hermes` | `flake:github:NousResearch/hermes-agent#default` (+ `nix:nodejs`, `nix:chromium`, …) | Nous Research account, or `openrouter.ai` (BYOK, off until you uncomment it) |
| `jcode` | `mise:github:1jehuang/jcode` | provider-dependent (BYOK) |
| `junie` | `nix:nodejs` (+ `mise:npm:@jetbrains/junie`) | `api.jetbrains.ai` (JetBrains account / `JUNIE_API_KEY` / BYOK) |
| `kilocode` | `mise:github:Kilo-Org/kilocode` | provider-dependent (BYOK) |
| `kimi` | `nix:nodejs` (+ `mise:npm:@moonshot-ai/kimi-code`) | `api.kimi.com` (`KIMI_API_KEY` / Moonshot account) |
| `mimo` | `nix:nodejs` (+ `mise:npm:@mimo-ai/cli`, `nix:gnutar`, `nix:gzip`) | `api.xiaomimimo.com` (MiMo Auto / Xiaomi account) |
| `muse` | bootstrap installer (the bundle's `provision`), no toolchain package | `api.meta.ai` (Meta Model API / Muse Spark BYOK) or a Meta account (device login) |
| `nanobot` | `mise:pipx:nanobot-ai` (+ `nix:uv`, `nix:python312`) | provider-dependent (BYOK: OpenRouter / OpenAI / Anthropic / Gemini / DeepSeek / any OpenAI-compatible / local) |
| `nova` | `nix:nodejs` (+ `mise:npm:@compass-ai/nova`) | `api.compassap.ai` (`COMPASS_API_KEY`) or BYOK |
| `omp` | `mise:github:can1357/oh-my-pi` (a high-capability fork of Pi, this repo's `pi`) | provider-dependent (BYOK) |
| `openclaude` | `nix:nodejs` (+ `mise:npm:@gitlawb/openclaude`) | provider-dependent (BYOK: OpenAI-compatible / Anthropic / Gemini) |
| `openclaw` | `nix:nodejs` (+ `mise:npm:openclaw`) | `api.openai.com` (BYOK) |
| `opencode` | `tarball:resolve` (the newest v1 release) | provider-dependent (BYOK) |
| `opencode-v2` | `tarball:resolve` (the vendor's update channel) | provider-dependent (BYOK) |
| `openfox` | `nix:nodejs` (+ `mise:npm:openfox`) | **none**: a local LLM you point it at |
| `pi` | `mise:aqua:earendil-works/pi` | provider-dependent (BYOK) |
| `pool` | `tarball:resolve` (the vendor's version file) | `*.poolside.ai` (Poolside account) |
| `prime-agent` | bootstrap `curl app.primeintellect.ai/prime-agent/install.sh` (+ `nix:nodejs`, `nix:uv`, `nix:git`, `nix:ripgrep`, `nix:fd`) | provider-dependent (BYOK, or a `/login` subscription): Prime Intellect's self-improving RLM agent, whose one built-in tool is a persistent IPython kernel |
| `qoder` | `nix:nodejs` (+ `mise:npm:@qoder-ai/qodercli`, `nix:ripgrep`) | `*.qoder.sh` (Qoder account / `QODER_PERSONAL_ACCESS_TOKEN`) |
| `qwen-code` | `nix:nodejs` (+ `mise:npm:@qwen-code/qwen-code`) | `dashscope.aliyuncs.com` (`DASHSCOPE_API_KEY`) |
| `reasonix` | `nix:nodejs` (+ `mise:npm:reasonix`) | `api.deepseek.com` (`DEEPSEEK_API_KEY`) |
| `rovo` | `nix:acli.unwrapped` (the Atlassian CLI; Rovo Dev is its subcommand) | `api.atlassian.com` + `*.atlassian.net` (Atlassian API token, scoped to Rovo Dev) |
| `sigit` | `nix:nodejs` (+ `mise:npm:@getsigit/sigit`) | **none**: the model runs in-cage |
| `snow` | `nix:nodejs` (+ `mise:npm:snow-ai`) | provider-dependent (BYOK) |
| `stakpak` | `mise:github:stakpak/agent` | `apiv2.stakpak.dev` (`STAKPAK_API_KEY`) or BYOK: a DevOps agent |
| `trae` | source checkout (the bundle's `provision`; + `nix:uv`, `nix:python312`) | provider-dependent (BYOK: OpenAI / Anthropic / Gemini / OpenRouter / Doubao / Azure / Ollama) |
| `traycer` | `mise:npm:@traycerai/cli` (+ `nix:nodejs`) | `authn`/`platform.traycer.ai` (Traycer account, device login); an orchestrator, it drives whichever agent you name in `use` |
| `warp` | `tarball:resolve` (the vendor's artifact redirect) | `app.warp.dev` + `sessions`/`rtc.app.warp.dev` WS (Warp account, device-code login; `WARP_API_KEY`) |
| `vtcode` | `mise:github:vinhnx/VTCode` (+ `nix:ripgrep`, `nix:ast-grep`) | provider-dependent (BYOK, default OpenRouter) |

## Desktop applications (18)

GUI agents, most of them Electron. Each needs a [Wayland display](../configuration/gui)
(`gui = "wayland"`), and most also enable [`gpu`](../configuration/gpu) and the in-cage
[desktop portal](../configuration/dbus) (`dbus = true`). Where the tool's sign-in opens
an external browser, the profile wires an in-cage Chromium as the `xdg-open` handler so the
whole login closes inside the cage. Six of them need one step more (`antigravity`,
`claude-desktop`, `codex-desktop`, `cursor`, `freebuff-desktop` and `openwork`): the app has a
scheme of its own, so the profile's `[open]` table declares the app as that scheme's handler and
the link reaches the running instance.

`aionui` reaches its `.deb` somewhere other than a GitHub release. Upstream stopped attaching
assets to its releases after `v2.1.47-final` and moved Linux distribution to its own release store,
which is where the vendor's own site sends every download. The profile's `resolve` command reads the
version off the release upstream still tags, composes that store's URL for the machine sbx runs on,
and confirms the object is there before pinning it, so `sbx upgrade` rolls the app forward like
every other entry here.

| Profile | Tool (fresh, upstream) | Provider / egress |
|---|---|---|
| `aionui` | `deb:resolve` against the vendor's release store (+ `nix:chromium`) | multi-provider (BYOK) |
| `antigravity` | `tarball:resolve` (+ `nix:chromium`) | `cloudcode-pa.googleapis.com` (Google account) |
| `claude-desktop` | `deb:apt:downloads.claude.ai/…` (+ `nix:chromium`) | `api.anthropic.com` / `claude.ai` (Anthropic account) |
| `codex-desktop` | `deb:apt:persistent.oaistatic.com/…` (+ `nix:chromium`, `nix:gnutar`, `nix:xz`) | `chatgpt.com` / `api.openai.com` (ChatGPT account, or `OPENAI_API_KEY` BYOK) |
| `cursor` | `deb:resolve` (+ `nix:chromium`) | `*.cursor.com` (Cursor account) |
| `freebuff-desktop` | `appimage:resolve` (+ `nix:chromium`) | `www.codebuff.com` / `freebuff.com` (account) |
| `goose-desktop` | `deb:github:aaif-goose/goose` | provider-dependent (BYOK) |
| `hermes-desktop` | `flake:github:NousResearch/hermes-agent#desktop` (+ `nix:chromium`, `nix:nodejs`, …) | Nous Research account, or `openrouter.ai` (BYOK, off until you uncomment it) |
| `kiro` | `nix:kiro-cli.unwrapped` (+ `nix:chromium`) | `*.kiro.dev` (AWS/Kiro account) |
| `kiro-desktop` | `tarball:resolve` (+ `nix:chromium`) | `app.kiro.dev` (AWS/Kiro account) |
| `opencode-desktop` | `deb:resolve` (the newest v1 release) | provider-dependent (BYOK) |
| `opencode-v2-desktop` | `deb:resolve` (the vendor's update channel) | provider-dependent (BYOK) |
| `openwork` | `appimage:resolve` (the public build, whose OpenCode engine ships inside the artifact as a sidecar) (+ `nix:chromium`) | provider-dependent (BYOK); an OpenWork Den account (`app.openworklabs.com`) is optional |
| `orca-desktop` | `deb:github:stablyai/orca` (+ `nix:chromium`; interior pilot agent `opencode` via `tarball:resolve`) | provider-dependent (BYOK); Orca hosts (`login.onorca.dev`, `relay.onorca.dev`) denied by default |
| `reasonix-desktop` | `deb:resolve` | `api.deepseek.com` (`DEEPSEEK_API_KEY`) |
| `t3code` | `appimage:github:pingdotgg/t3code` (+ `nix:chromium`) | provider-dependent (BYOK) |
| `traycer-desktop` | `deb:resolve` (the `desktop-v*` release track) (+ `nix:chromium`) | `authn`/`platform.traycer.ai` (Traycer account, device login); an orchestrator, it drives whichever agent you name in `use` |
| `vibe` | `mise:pipx:mistral-vibe` (+ `nix:uv`, `nix:python312`, …) | `*.mistral.ai` (`MISTRAL_API_KEY`) |

## Browser-served UIs (6)

The app serves a UI inside the cage; the profile [forwards](../networking/forward) its
port to your host loopback, and you open it in your own browser.

| Profile | Tool (fresh, upstream) | Provider / egress |
|---|---|---|
| `deepseek-harness` | `mise:npm:@deepseek-ai/dsh` (+ `mise:node@lts`, the official Node.js build) | `api.deepseek.com` (`DEEPSEEK_API_KEY`) |
| `hermes-web` | `flake:github:NousResearch/hermes-agent#default` (+ `nix:nodejs`, `nix:chromium`, …) | Nous Research account, or `openrouter.ai` (BYOK, off until you uncomment it) |
| `hermes-webui` | `flake:github:nesquena/hermes-webui#default` (+ `flake:github:NousResearch/hermes-agent#default`, `nix:nodejs`, …) | Nous Research account, or `openrouter.ai` (BYOK, off until you uncomment it) |
| `odysseus` | `nix:git` (+ `nix:python312`, `nix:uv`, …) | multi-provider (BYOK), self-hosted workspace |
| `open-design` | `nix:nodejs_24` (+ `nix:git`, `nix:python3`, …) | none directly: renders through the `opencode` bundle |
| `opencode-web` | `tarball:resolve` (the newest v1 release) | provider-dependent (BYOK) |

`open-design` also asks for `gui = "wayland"`, for its native folder chooser: its header says how
to do without.

Each profile gets its own persistent, isolated [`$HOME`](home), shared across projects by
default (`home_scope = "global"`).

## Bundles: the shared pieces

Beyond the app profiles, `examples/bundle/`
ships **70 reusable tool bundles**: a named set of packages and egress rules that
profiles pull in with `use = [...]` instead of restating it: the namesake profile
names its own bundle, so the two cannot drift apart. Shared egress lanes (npm and
GitHub installs, the models catalogue, the identity providers, Chromium's spellcheck
dictionary) live separately as
egress-group files under
`examples/net-groups/`,
referenced with `@name` from an app's or bundle's allow list. See
[Bundles](../configuration/bundles) and [`sbx bundle`](../cli/bundle).

## Two credential postures

- **BYOK** (most profiles): your provider key is read on the host and injected by the
  proxy, **never entering the cage**. Such a profile ships with its `[secret]` block and the
  matching `[env]` placeholder **commented out**, so it carries no credential until you choose
  one. Uncomment both in the imported profile, then provide the key on the host:

  ```sh
  export ANTHROPIC_API_KEY=sk-ant-…      # claude-code / opencode
  export OPENAI_API_KEY=sk-…             # codex
  export OPENROUTER_API_KEY=sk-or-…      # hermes / cline (OpenRouter is the universal one)
  ```

  …or point the profile's `from = "env://…"` at a [resolver](../secrets/resolvers)
  (`sops://`, `file://`). The in-cage placeholder in `[env]` lets the CLI start; the
  proxy strips it and substitutes the real key on the wire. See
  [Injection](../secrets/injection).

  Some BYOK profiles have no `[secret]` block to uncomment: `aionui`, `ante`, `prime-agent`,
  `t3code` and `trae`. A key you pass to one of these with `--env`, or type into the app, **is in
  the cage**, where the agent can read it. To keep it out, add the block and the placeholder of
  your provider to the imported profile yourself, from the
  [provider recipes](../secrets/providers/).

- **Account** (`freebuff`, `droid`, `copilot`, `codebuddy`, `amp`, `junie`, and most of the
  desktop profiles): the tool logs in to a service account and the token persists in the
  app's **isolated** `$HOME`, inside the cage, never in the project shell. An account whose
  token *is* a header value can take the injected path instead, once its block is uncommented,
  so the secret still never enters the cage: `stakpak` (a Stakpak API key), `qoder` (a personal
  access token), `nova` (a Compass key).

There is also a third case: **no credential at all**. `sigit` runs the model in-cage (a GGUF
fetched from Hugging Face on first launch) and `openfox` talks to a local LLM you point it
at, so there is nothing to inject and nothing to log into.

Both stay bounded by the [egress allowlist](../networking/modes).

## Read by default: declare the write hosts

An app is [read-by-default](../configuration/network#default_methods-apps): every
Mode-B agent's allow rules default to `{GET,HEAD}`. A host the agent **writes** to (an
API it POSTs completions to, an account it logs into, a registry it installs from) must
be opened to all verbs with a `{*}` prefix: e.g. `"{*} https://api.anthropic.com"`, while pure download/catalog hosts stay `"{GET,HEAD} …"` (least privilege). This is why
the shipped profiles prefix their API/install hosts with `{*}`.

## Freshness and the offline trade-off

The `mise:` prefix means a tool is equipped **in-cage from upstream directly**, so it is
the **latest upstream** version: not whatever nixpkgs packaged. A `mise:` tool **fetches at the
app's first launch**, then is shared by every project the app is launched from
(`home_scope = "global"`); a remote `flake:` builds once on the host and is seeded into each
project; a `nix:` tool is seeded and reusable offline. The `deb:`, `appimage:` and
`tarball:` backends fetch a published upstream artifact the same way; see
[Packages](../configuration/packages). Advancing an already-installed version via
`sbx upgrade` is supported: see [Upgrading](../housekeeping/upgrade).

## Adjusting the allowlist

If a tool's request is refused, the proxy reports the host it blocked: add it to the
profile's `allow` (a write verb may need a `{*}`/`{POST}` prefix). Check a URL's verdict
ahead of time:

```sh
sbx test net https://api.example.com --method POST
```

To discover a profile's real needs rather than guessing them, run it once under
[`--net-learn`](../cli/app#learning-an-apps-egress---net-learn), which turns each refusal
into the rule that would have admitted it:

```sh
sbx app run claude-code --net-learn --dry-run    # preview the rules, write nothing
```

Its exec counterpart, [`--proc-learn`](../cli/app#learning-what-an-app-runs---proc-learn),
adds the programs the app ran to its `[proc] allow` list and sets `mode = "ask"`; it takes
the same `--dry-run`.

## Status and honest scope

The profiles **import and resolve** cleanly (covered by a test), and each tool is
**provisioned fresh and runs** under its own allowlist. The one remaining *live*
end-to-end is the **credential step**: for BYOK profiles, the CLI authenticating
through the proxy-injected key; for account profiles, completing the login inside the
cage. See the repository `examples/README.md` for the
per-tool status and the "not here yet, and why" triage (tools that are not a runnable
agent, or whose provenance is not established).

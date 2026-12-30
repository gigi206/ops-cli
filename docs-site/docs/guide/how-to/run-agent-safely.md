---
sidebar_label: "Run an agent safely"
description: "Launch first, declare tools, shape the egress posture, keep credentials out of the cage, and vouch last."
---

# Run an agent on an untrusted project, safely

The goal: an AI agent works inside this project with the tools it needs, reaches only
what you approved, never holds your credentials, and everything it does is visible.
None of it requires trusting the project: what you grant is written in your **global**
config, which is yours, and trusting the project's own file is the last step, taken when the
evidence says so.

Prerequisites: `sbx` installed and `sbx doctor` clean
([installation](../getting-started/installation),
[doctor](../getting-started/doctor)).

## 1. Launch before trusting anything

A fresh project starts untrusted. That is not an error state: security-sensitive fields
of `.sbx.toml` are dropped until you vouch for the file, while ordinary ones apply. Run
the agent anyway. The cage has none of your host's programs, so an agent comes in
through a [profile](../apps/#get-the-shipped-profiles), which you import once from a
copy of the repository, or through the `[packages]` of the next step:

```sh
sbx app import examples/app/claude-code.toml --with-deps   # from the copy, once
sbx app run claude-code                                    # from the project: a foreground session
```

The cage still bounds the agent; what you are missing at this stage is exactly the
posture you have not written yet. See [the trust gate](../concepts/trust).

## 2. Give the project its tools

Declare what the agent needs; sbx installs it into the sandbox store, not the host OS.
`[packages]` is a security field, ignored from a project you have not trusted, so it goes in
your global config:

```toml
# ~/.config/sbx/sbx.toml
[packages]
jq       = "nix:jq"
ripgrep  = "nix:ripgrep"
node     = "nix:nodejs"
```

```sh
sbx run -- node --version  # proves the declaration resolved
```

To keep the tools of one agent out of every other cage, declare them in an
[app profile](../apps/) instead, which is yours in the same way.

A `mise:` tool is installed from inside the cage, so the hosts it downloads from have to be
admitted first, as in the next step.

Backends and pins: [`packages`](../configuration/packages). A shared mise toolchain is
declared under [`[tools]`](../configuration/tools).

## 3. Shape the network posture

Filtering modes route every egress through a host-side proxy that decides per
request. Start narrow and admit what the agent genuinely needs:

```sh
sbx net rules                               # what the current policy admits
sbx net allow --global api.anthropic.com    # admit a host, in your global config
sbx run --net none -- ./offline.sh          # any launch can override the posture
```

Without `--global`, `sbx net allow` writes to the project's `.sbx.toml`, and refuses while that
file is not trusted.

Unknown destinations either fail or park for a decision, depending on the mode;
[Network modes](../networking/modes) explains each, [Ask mode](../networking/ask)
shows the park-and-confirm flow (`sbx net pending`).

## 4. Keep credentials out of the cage

Declare secrets by name; the proxy injects them into matching requests at egress
time, so the token value never enters the filesystem or environment:

```toml
[secret."api.github.com"]
from   = "env://GITHUB_TOKEN"
header = "Authorization"
type   = "bearer"
```

The section key is the destination host, and `from` names a *source* rather than a value:
sbx reads it host-side and the proxy puts the header on the request.

Two conditions matter: injection is **effective only under a filtering network
posture** (`deny` / `allow` / `ask`), because the proxy performs it, and the field is
**ignored from an untrusted project**. Details:
[Secrets](../secrets/), field reference: [`[secret]`](../configuration/secret).

## 5. Watch it run

Background agents are where observability pays:

```sh
# its task goes after `--`: a detached agent has no terminal. The launch prints the session id.
sbx app run claude-code --detach --observe -- -p "Document src/parser" --permission-mode acceptEdits
sbx proc logs <id> -f                  # what it executed
sbx fs logs <id> -f                    # what it wrote
sbx net logs -f                        # where it went, request by request
sbx ssh-agent logs <id> -f             # what it asked your keys to sign
```

The feeds a session is watched through, and their limits, are on [the observability page](../concepts/observability).

## 6. Vouch when the evidence says so

You have seen the config, the requests, the writes. When this project's file deserves
the same authority as its content:

```sh
sbx trust
```

From then on its security fields apply, and any later edit re-opens the gate by
design. Reference: [`sbx trust`](../cli/trust); threat analysis:
[Security model](../concepts/security-model).

## Where to go next

- [Give an agent a credential it can use but never read](inject-a-credential): the
  `[secret]` half of the same setup, end to end.
- [Run an agent in the background and check on it](background-agent): once the posture
  is right, let it work without holding a terminal.
- [Choose the tools an agent cage needs](recommended-tools): what to put on its `PATH`.

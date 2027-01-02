---
description: "The credentials this configuration declares, by name and destination, and whether each one resolves, never by value."
---

# `sbx secret`

```
sbx secret list  [-a|--app <name>] [--sources] [--json]
sbx secret check [<ref>] [-a|--app <name>] [--json]
```

The **credentials** this configuration declares: `list` names them and what each is for, and
[`check`](#check) resolves them and says which do not. `sbx secrets` is an alias.

Neither prints a value. `list` reads none either, and resolves no source: an inventory that had to
decrypt a sops file to print a name would be a way to make sbx decrypt on demand. What it prints is
the *declaration*.

Under a `network` posture that does not filter (`shared`, `none`) nothing is injected, so both verbs
leave the `[secret]` entries out. A warning gives their number, and the line below it can still say
that no credentials are declared.

Both answer for the configuration a launch from the same shell would have, the
[`SBX_*` variables](../configuration/overrides) included, and exit 2 on one a launch refuses.

See also: [`[secret]`](../configuration/secret) · [`[task]`](../configuration/task) ·
[`sbx task secrets`](task#secrets) (the same inventory as an in-cage caller sees it) ·
[Secrets](../secrets/).

## `list`

```
sbx secret list [-a|--app <name>] [--sources] [--json]
```

| Flag | Meaning |
|---|---|
| `-a`, `--app <name>` | fold that app's overlay, so the inventory is what `sbx app run <name>` would carry |
| `--sources` | also show where each value would come from, by locator (a variable name, a file path) |
| `--json` | emit the inventory as a document |

In `--json`, `optional` is true for the entry a launch goes on without. The document always carries
the resolver chain, where the human listing shows it only under
`--sources`: that flag exists to keep a terminal line short, and a consumer has no such
constraint. It is still the chain's **description** (a variable name, a file path, a plugin
locator), never a resolved value. Nothing in a listing reads a secret.

Every value is printed as text, as [`sbx config show`](config) prints it: a control character, a
character that reorders a line or a line separator, in a header name, a locator or a file path, is
written out as an escape (`\x1b`, `\u{202e}`, `\u{2028}`, a line break as `\x0a`). `--json` keeps
the bytes the configuration holds.

```
$ sbx secret list
gh_token  wire -> https://api.github.com (Authorization)  — read-only GitHub API token
PGPASSWORD  env of task `db-query` (raw)  — staging database password

$ sbx secret list --sources
gh_token  wire -> https://api.github.com (Authorization)  from sops secrets.enc.yaml#github.token  — read-only GitHub API token
PGPASSWORD  env of task `db-query` (raw)  from env DEMO_DB_PASSWORD  — staging database password
```

What a line says after the name is what the credential is for:

- **wire**, a [`[secret."host"]`](../configuration/secret) credential, injected into a matching
  request by the egress proxy. The value never enters the cage at all. One whose entry says
  [`optional = true`](../configuration/secret#optional-what-an-unresolvable-credential-costs) is
  followed by `optional (destination denied)`: a launch goes on when it does not resolve, and
  refuses that destination.
- **env of task `<name>`**, a [`[task.<name>.secret]`](../tasks/credentials)
  credential, handed to that operation's command in its own cage. The parenthesis is the `encode`.
  A task's wire-injected credential shows as **wire of task `<name>`**, carrying the same columns
  as a launch-wide one: its destination, every header it sets, and under `--sources` the locator
  chain it would be read from.
- **the credential this broker places**, of a [`[broker.<name>]`](../configuration/broker), and
  **the credential of the `[distro]` registry**, the one a
  [private registry](../configuration/distro#a-private-registry) asks for. sbx reads both on the
  host and hands them to nothing in the cage. They carry no description.

Set `name` and `description` on a `[secret."host"]` entry to make this listing legible: a credential
with no name is listed under its destination host. The name is also what a substituted value is
reported as (`${NAME}`) in a task's output, so keep names non-sensitive.

## `check`

```
sbx secret check [<ref>] [-a|--app <name>] [--json]
```

Resolves the credentials a launch from this directory would resolve, without launching, and exits
non-zero when one it needs does not. It is the answer to "is my reference right" that does not take
a run to get.

| Argument or flag | Meaning |
|---|---|
| `<ref>` | resolve this one reference instead, declared or not: a `scheme://locator`, as a `from` takes it |
| `-a`, `--app <name>` | fold that app's overlay, so what is checked is what `sbx app run <name>` resolves |
| `--json` | print what came of each credential as a document |

```
$ sbx secret check
  [warn] api.example.com  wire -> https://api.example.com: no source resolved the secret for `x-api-key` (tried: env EXAMPLE_KEY); it is `optional`, so a run goes on with this destination denied
  [ ok ] gh_token  wire -> https://api.github.com  from sops secrets.enc.yaml#github.token
  [FAIL] PGPASSWORD  env of task `db-query`: no source resolved the secret for `PGPASSWORD` (tried: env DEMO_DB_PASSWORD)

1 of 3 credentials resolved
```

A line that resolved names the source that answered, which for a
[fallback chain](../secrets/resolvers#fallback-chains) is how to see which one a launch would use.

- **`[FAIL]`**: no source answered, or one failed. A launch stops on it, or, for a task's
  credential, that task does.
- **`[warn]`**: the same, on an entry that says
  [`optional = true`](../configuration/secret#optional-what-an-unresolvable-credential-costs). A
  launch goes on and denies its destination.
- **`[warn]`, with `a launch does not read it`**: the credential of a broker a launch [gives the
  cage none of](../configuration/broker#what-happens-when-something-is-missing), for the reason the
  line ends with, or of one whose plugin places no credential. The launch goes on, and no source is
  read here either.

The exit code is 1 when there is a `[FAIL]` and 0 otherwise. An unknown app and a `<ref>` that is no
reference exit 2.

### What it runs, and what it does not

The sources are really read, on the host, by the code a launch reads them with. So `sops` decrypts,
and a [resolver plugin](../plugins/resolvers) runs in its sandbox, behind the broker it was granted:
it may ask you to unlock a vault, reach its network or renew a session, as it does at a launch. Only
the source that answered or the reason none did is kept.

The project's own declarations count once [`sbx trust`](trust) approved them. Until then a launch
leaves them out, and so does the check: a warning says so and none of their sources is read.

Two things it does not tell:

- **Whether the value is the right one.** Nothing is sent to the destination, and a
  [`sign`](../plugins/signer) plugin is not started. A revoked token resolves.
- **An entry the configuration leaves out**, one with no `type` or whose scheme no installed plugin
  claims. A launch leaves it out too, so there is nothing to resolve: a warning names it, and the
  exit code does not count it. [`sbx config check --strict`](config#sbx-config-check) is what fails
  on one, which makes the two a pair in a script.

### One reference

With a `<ref>`, that reference is resolved alone, whether or not the configuration declares it, which
is how to try one before writing it down:

```
$ sbx secret check env://GH_TOKEN
  [ ok ] env://GH_TOKEN  from env GH_TOKEN
```

It is read as an entry of this configuration would be: a relative `sops://` file from the project,
and only as the bytes the project's trust covers; a plugin with what its
[`[plugin.<name>]`](../plugins/configuring) table supplies. A word with no `scheme://` is refused
without being repeated, since it may be the secret itself, typed where its reference goes.

### `--json`

```json
{
  "ok": false,
  "credentials": [
    {
      "name": "PGPASSWORD",
      "kind": "task-env",
      "scope": "task db-query",
      "to": null,
      "optional": false,
      "ok": false,
      "source": null,
      "error": "no source resolved the secret for `PGPASSWORD` (tried: env DEMO_DB_PASSWORD)",
      "unread": null
    }
  ]
}
```

`ok` at the top is the exit code's answer: true when every credential resolved, is optional or is
not read. `kind` is `wire`, `task-env`, `broker` or `registry`, as in a listing, or `reference` for
a `<ref>`, which has no `scope`. `unread` is why a launch does not read the credential of a broker,
and its `source` and `error` are then `null`.

## The declaration behind a listing

The two rows above come from these two declarations:

```toml
# a wire injection: the value never enters the cage
[secret."api.github.com"]
name        = "gh_token"
description = "read-only GitHub API token"
from        = "sops://secrets.enc.yaml#github.token"
header      = "Authorization"
type        = "bearer"

# a task credential: handed to that one command, in its own cage
[task.db-query.secret]
PGPASSWORD = { from = "env://DEMO_DB_PASSWORD", description = "staging database password" }
```

Which is why the listing is worth reading before a launch: it is the answer to
"what will this configuration hand out, and to whom", derived from the same
declarations the launch uses, without resolving a single value. It does not show a
[`by`](../configuration/secret#a-secret-entrys-fields): [`sbx test net <url>`](test#sbx-test-net)
names the programs a credential is held for.

## Examples

```sh
sbx secret list                        # what this project declares
sbx secret ls                          # the alias
sbx secret list --sources              # …and where each value would come from
sbx secret list -a claude-code         # what `sbx app run claude-code` would carry
sbx secret list -a claude-code --sources
sbx secret check                       # does each of them resolve, here and now
sbx secret check -a claude-code        # …and for that app
sbx secret check sops://secrets.enc.yaml#github.token   # one reference, before declaring it
```

`--sources` prints locators, never values: a variable name, a file path plus its
key. It says where to look when a credential is missing without ever making sbx decrypt
anything; `check` is the one that looks.

An app's overlay can add credentials the project alone does not have, so `-a` and the
bare form legitimately differ. To see the same inventory as an in-cage caller sees it,
restricted to what a declared operation may use, see [`sbx task secrets`](task#secrets).

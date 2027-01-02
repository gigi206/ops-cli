---
sidebar_label: "Egress groups"
description: "Named sets of egress entries, one file per group, referenced from any list with `@name`."
---

# Egress groups

A group is a **named set of egress entries**, declared once and referenced from any
[`allow`/`deny` list](rules) with `@name`. Instead of copying the same hosts into every
app profile, you declare them in one place and share them.

A group is referenced from the `allow`, `deny` and `mute` lists and the `reserve` keys of a
`[network]`, an app's and a bundle's included. A task's `network` takes no `@name`: one there
leaves the whole task out, so write its hosts.

Each group is a file under `net-groups/`, beside the global config, and **the file name
is the group name**:

```toml
# ~/.config/sbx/net-groups/ci-hosts.toml
entries = ["github.com", "api.github.com", "codeload.github.com"]
```

```toml
# ~/.config/sbx/net-groups/anthropic.toml
entries = ["{*} api.anthropic.com"]
```

```toml
# ~/.config/sbx/net-groups/telemetry.toml
entries = ["*.doubleclick.net", "telemetry.example.com"]
```

Then reference a group by `@name` in a `[network]` list:

```toml
[app.claude-code.network]
mode  = "deny"
allow = ["@anthropic", "@ci-hosts"]   # expands to the four hosts above
deny  = ["@telemetry"]
```

At resolution each `@name` expands to the group's classified entries. A group entry
is **any egress rule** the `allow`/`deny` lists accept: an IP, host, `*.domain`,
exact URL, `re:` regex, or `tcp://` L4 target, with an optional `{VERB}` method
prefix. (See the [rule grammar](rules).)

An entry with no prefix takes the verbs of the list it lands in: referenced from an app, which
[reads by default](modes#default_methods-apps-only), it admits `GET` and `HEAD` only. Write
`{*}` on an entry an app has to write to, such as a model provider's API, which takes `POST`.

---

## One group, one file

A group is a **vocabulary**: it says what a name stands for, and grants nothing on its
own. It lives in its own file, so there is one place to look for what `@name` means, and
the name lives in exactly one place: the file name. The entries go under `entries`,
because TOML has no top-level array, and nothing else belongs in the file:
[`sbx net groups import`](../cli/net) refuses a key sbx does not know. In a file already in place,
such a key is named and left out, with the entries it may hold. A `deny` or a `reserve` that
references the group would then leave hosts open, so a launch stops on it, as it does on a group
with an entry sbx cannot read; an `allow` or a `mute` opens or quiets less, and the launch goes on.

That is also why your posture stays where it is. A group used to be a sub-table of
`[network]`, which forced any config defining one into the table form of the posture;
now `network = "deny"` and a directory of groups coexist, in every layer.

An inline `[network.groups]` in `sbx.toml` is **ignored**, with a warning naming each
group it carries, so two declaration sites for one name cannot disagree.

---

## Global-only

Groups are a security-relevant input, they expand into egress rules, so they are
honored **only from the `net-groups/` directory beside the global config** (trusted by
its location). A project's `[network.groups]` is **ignored**, with a warning naming each
group, and `sbx config set` or `sbx config edit` names a group the same way as it writes
one; a project may *reference* a group with `@name`, but it cannot *define* one. This is why the
[`sbx net groups`](../cli/net#sbx-net-groups) command has no scope flag: it always reads
that directory.

The same holds for every other layer that has a `[network]` of its own. An
`[app.<name>.network]` and a `--config` blob are postures, not vocabularies: a `groups`
table written in either is ignored with a warning, which names each group of an app's, and
the layer references a global group with `@name` instead.

---

## Undefined and nested references fail loudly

An `@name` reference to a group that does not exist is left out, and named. What
that costs depends on the list:

- In an **`allow`** list, the hosts are **not allowed**: the safe (fail-closed)
  direction, so a warning says so and the launch goes on.
- In a **`deny`** list, a carve-out would be **lost**: the host would no longer be
  blocked. A typo fails open *in intent* here, so the launch **stops** instead,
  naming the reference, until it is fixed. A plain `deny` entry sbx cannot parse
  stops the launch on the same terms.

`sbx net deny` and `sbx config set` refuse to write a `deny` entry or a `reserve` key that
names no defined group, so define or import the group first. An `allow` or `mute` entry is
written, since the group may be defined after it, with a note that says the load ignores it
until then. Always run `sbx config check` (or read [`sbx net rules`](observability)) after editing
groups so an undefined reference is caught before a launch.

A group is a **flat list**: a group entry may **not** itself be a `@other`
reference. A nested reference is rejected with a warning (the offending entry is
dropped). This makes an unbounded or cyclic expansion impossible by construction.

A group that drops one of its own entries, a nested reference or one sbx cannot parse,
is shorter than its file says. From an `allow` or `mute` list the rest of it applies,
and the warnings name what was dropped. From a `deny` list or a `reserve` key the
launch **stops**, naming the group, on the same terms as an undefined reference: the
hosts it was written to restrict would otherwise stay open.

---

## Inspecting groups

```bash
sbx net groups                 # list every group and its entry count
sbx net groups anthropic       # resolve one group to its authored entries
sbx net groups anthropic --json
```

`sbx net groups` reads the global config only. Naming a group, or `--json`, flags its malformed
or nested entries; the bare list gives counts only. To see a group *expanded inline* within an effective policy, use
[`sbx net rules --expand`](observability): a rule that came from a group shows
its `@name` origin.

---

## Removing a group

```bash
sbx net groups rm ci-hosts
```

`rm` deletes `net-groups/<name>.toml`, and the copy a forced import kept beside it. It refuses
nothing because the group is still named: it says where, and what a launch does from then on. An
`allow` or a `mute` entry whose group is gone is left out, so the launch reaches less than it names.
A launch whose `deny` or whose reservation names it does not start, since leaving that entry out
would open something. Only the global config and this project are searched: there is no register of
every project on the machine.

---

## Moving groups between machines

Export and import let you share a curated group set:

```bash
sbx net groups export ci-hosts > ci-hosts.toml   # one group, to stdout
sbx net groups export ci-hosts -o ci-hosts.toml  # to a file
sbx net groups export --out-dir ./groups         # every group, one file each
```

`export` emits each group in the portable form `import` reads: its entries under
`entries`, its name carried by the file (a group is data, so source comments are not
carried). A file holds one group, which is why several need `--out-dir`.

```bash
sbx net groups import ci-hosts.toml            # file it under net-groups/ci-hosts.toml
sbx net groups import frag.toml --as ci-hosts  # …under a name of your choosing
sbx net groups import ci-hosts.toml --force    # overwrite a name that already exists
```

`import` copies the file into `net-groups/<name>.toml`, where the loader reads it. The
name comes from the file: its own stem, or `--as`. A group name is 1–64 characters of
`[A-Za-z0-9._-]`, is not `.`/`..`, and does not begin with `-`, which `sbx net groups`
reads as an option. Nor is it `.sbx`: a `.sbx.toml` is a project's config wherever it sits, and no
group is read from it. That directory is trusted by location,
so the deliberate command *is* the consent, an agent inside a cage cannot run it, and
there is no interactive prompt. A name that already exists is **refused** unless
`--force`, and a group file that is a link is refused either way, since the file it leads
to would stay as it was: remove the link to import there. A group carrying an entry that will not resolve (malformed or nested) is
flagged after the import; inspect it with `sbx net groups <name>`.

A forced overwrite is the one import that can lose work, since a declared group may carry
an entry added by hand on this machine, and a group is policy: dropping an entry narrows
what an app may reach, adding one widens it. So it keeps the file it replaced beside it as
`<name>.toml.replaced`, and names both what the incoming group no longer declares and what
it declares on top. Re-import that copy with `--force` to put the previous group back: it is
filed under the name it was kept from. A re-import that changes nothing keeps no copy and reports
no loss.

Imported groups are **inert** until a `[network]` `allow`/`deny` list references them
with `@name`.

---

## Adding a reference from the CLI

You do not have to edit a file to reference a group:

```bash
sbx net allow @ci-hosts               # add "@ci-hosts" to the project allow list
sbx net allow @anthropic -a claude    # under an app's [app.claude.network]
sbx net deny @telemetry -g            # to the global config's deny list
```

`sbx net allow`/`deny` validate the reference name and write it like any other rule.
See [Egress observability](observability#persisting-rules) for the write scopes.

---

## The shipped groups

The repository ships the lanes that several profiles and bundles share under
`examples/net-groups/`, one file per group. A bundle's header names the groups it
needs, and `sbx bundle import` warns about any it references that you have not
imported, with the file to import. From [a copy of the repository](../apps/#get-the-shipped-profiles):

```bash
sbx net groups import examples/net-groups/chromium-spellcheck.toml
```

The **List** column is the list the shipped files reference the group from: an `allow`
group opens what it carries, a `mute` group keeps refusals out of the default
[`sbx net logs`](observability) without changing the verdict.

| Group | List | Entries | What it carries |
|---|---|---|---|
| `chromium-background` | mute | 12 entries | The background services a Chromium engine reaches on its own (component and variations updaters, Safe Browsing, the autofill and leaked-password checks, page translation, the Play and YouTube identity endpoints), kept denied and out of the default log. |
| `chromium-spellcheck` | allow | 1 entry | Chromium's spellcheck dictionary, `GET` only and limited to the dictionary path on the `*.gvt1.com` redirectors. |
| `github` | allow | 1 entry | `github.com` for every verb, for the apps that write to GitHub at runtime (git-forge integrations). |
| `github-api` | allow | 1 entry | `api.github.com` for every verb, for the apps that call the API at runtime. |
| `github-install` | allow | 2 entries | `github.com` and `api.github.com`, `GET` only: the source and release hosts a `mise:github:` install reads. |
| `github-oauth` | allow | 2 entries | Signing in with a GitHub account: the device-flow login pages (path-scoped) and the API. |
| `google-oauth` | allow | 4 entries | Signing in with a Google account in your host browser: the sign-in host, the token endpoint, the userinfo path and the avatar host. |
| `google-signin-incage` | allow | 9 entries | Signing in with Google in a browser inside the cage: the country-domain consent and cookie step, the token endpoint, the page's script client and its assets. |
| `huggingface-hub` | allow | 2 entries | Model downloads from the Hugging Face Hub: the metadata on `huggingface.co` and the files on its Xet CDN, `GET` and `HEAD` only. |
| `models-catalog` | allow | 2 entries | The model catalogue (`models.dev`, and the copy OpenCode reads), read only. |
| `npm-audit` | mute | 4 entries | The vulnerability lookup npm sends after an install, kept denied and out of the default log. |
| `npm-jsr` | mute | 1 entry | The JSR mirror an npm install probes while it resolves a tree, kept denied and out of the default log. |
| `npm-registry` | allow | 1 entry | The npm install lane: `registry.npmjs.org`, `GET` and `HEAD` only. |
| `openrouter` | allow | 1 entry | The OpenRouter API, a provider you choose; the key stays in the app's own `[secret]` block. |
| `pypi` | allow | 2 entries | The Python install lane: the index and its file host, `GET` only. |

A group lists what the apps referencing it share, not everything they reach. When one
app needs more than its group, it writes the extra rule beside the reference, and the
catalogue's tests refuse a rule that only repeats what a group already carries.

---

## See also

- [Rule grammar](rules): what a group entry may contain, and how `@name` is
  parsed within a list.
- [Network modes](modes): where the referencing `allow`/`deny` lists live.
- [`sbx net`](../cli/net#sbx-net-groups): the `groups` verb, its `export`/`import` and its flags.
- [Egress observability](observability): `sbx net rules --expand`, which shows a rule's `@name` origin.
- [`sbx net` CLI reference](../cli/net)

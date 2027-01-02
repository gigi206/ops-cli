---
description: "Vouch for a project config's current contents, so its security fields are honored until the file changes."
---

# `sbx trust`

```
sbx trust [--yes] [path]
sbx trust --show [path]
```

Vouch for a project config's current contents, so its security-relevant fields are
honored until the file changes again. Trust is bound to the file's contents, so any
edit re-arms the gate, and a project changed since it was trusted stops a launch until
it is re-approved: see [the trust gate](../concepts/trust#free-fields-vs-security-fields).

The [web console](web) shows the same review and records the same approval.

| Option | Meaning |
|---|---|
| `[path]` | the config to act on (default `./.sbx.toml`) |
| `--show` | report the trust state and what approving would grant, without changing anything (accepted before or after `[path]`) |
| `--yes` | record without asking; required when there is no terminal to confirm at, and refused with `--show`, which records nothing |

See also: [The trust gate](../concepts/trust) · [`sbx untrust`](untrust) · [Configuration overview](../configuration/).

## Behavior

`sbx trust` records a **SHA-256 of the whole file** (plus any sibling mise files, and
every [sops file it names in the project](../concepts/trust#sops-files-the-config-names)),
keyed by the config's canonical path. A launch then compares the hash of the exact
bytes it parses:

- **Trusted**: the hash matches; security fields apply.
- **Changed**: a record exists but the bytes differ; a launch stops until you approve the
  file again, and the read-only verbs answer with its security fields held back.
- **Untrusted**: no record; security fields are dropped.

Before recording, `sbx trust` prints what the trust grants, twice over. First in the
policy's own terms: each host, credential, bind, port, device or relaxation the approval
opens, one per line, read off the configuration as a launch would resolve it, over the
approved contents or, on a first approval, over what the project gets untrusted. Then the
lines of the config, of its mise files and of its sops files (shown as `sops:<path>`) that
changed since they were last approved, as a diff, or every line when nothing was approved
before. Under them it counts the grants it [marked](#reading-the-grants), since a long diff takes
them off the screen. It then asks for confirmation on a terminal. Without a
terminal it refuses unless `--yes` is given, so a script that trusts a config has to say
so. A config that already matches its approval is recorded without a question, since it
grants nothing new. The bytes recorded are the ones shown: a change written to the file
while the prompt waits is not covered by the trust.

A project whose apps hold more network rules than sbx reads together is shown and then refused,
`--yes` or not, since [what it grants cannot be listed whole](../concepts/trust#the-safety-gate).
So is the trust of an edit that would bring a project there, by `--trust`, by a verb that adds a
rule or from the web console.

The review matters because the project tree is writable from inside the cage. A
re-approval prompted by a change you did not make is exactly the moment to read the
diff: a launch stops on a changed file, `sbx config show` names each bind held back, and
`sbx trust` shows the line that added it.

For the same reason, the review never lets a line act on your terminal. A control
character (an escape sequence, a carriage return) is printed as an escape such as `\x1b`
or `\x0d`, and so is a character that reorders the text around it, such as `\u{202e}`,
or a line separator, such as `\u{2028}`.
You see that the character is there rather than what it would do to the lines you read.
A tab is left as it is.

What you approve is the file's bytes, so a change that no line shows by its text is shown too:
new line endings as a `\x0d` at the end of each line, a byte that is no UTF-8 text as `\xNN`, a
last line that gained or lost its line break by a note under it, and an empty file that came or
went by a note under its name.

The global config, app profiles, imported bundles and egress groups are **trusted by
location**: they need no `sbx trust`, and asking for one says so and records nothing,
since no reader looks for a marker on any of them. No trust is recorded for any other file
that is no project's `.sbx.toml`: a launch reads a marker only for a project's `.sbx.toml`,
keyed by that path and not by the file a link there reaches, so asking to trust another
file says so and records nothing. Only a project `.sbx.toml` uses content trust. One exception: [`[fs]`](../configuration/fs)
is the one table this does not govern, since it can only close project paths off inside
the cage, so it applies whether or not the file is trusted. Its two keys that widen
instead, `scan_max_kb` and `git_writable`, are gated like any security field. See
[The trust gate](../concepts/trust).

### Reading the grants

```text
sbx: .sbx.toml changed since it was trusted; trusting it grants:
  !! binds: /home/u/.aws (rw) — writable from the cage
  !! secret: https://api.github.com (Authorization) — a credential is injected here
  !  network: allow https://*.amazonaws.com — every subdomain
  !  packages: editor -> deb:resolve — fetched from the address a command of its own prints
  !  app claude, forward: 1455 — host loopback port, reachable by every local user
  !  apps claude and codex, binds: /srv/media (ro) — readable from the cage
     network: allow https://registry.npmjs.org
     packages: jq -> nix:jq — built or fetched for the cage
--- .sbx.toml
…
sbx: of the grants listed above, 2 marked !! and 4 marked !
```

A grant marked `!!` hands the cage something hard to take back: a credential sent to a
new destination or able to do more where it already goes, a writable host path, the
unfiltered host network, a network that lets through whatever it does not deny, a rule that matches
every host, a reservation lifted from a destination the cage still reaches, a syscall back, an ssh
key. One marked `!` opens a named hole whose cost is written beside it, such as a host path the cage
can read, `git_writable`, a declared operation (its line gives the program it runs, and says when
that is a file of the project, which credentials go with it, and when it may run an interpreter), a
filtered network where there was none, a wildcard,
a raw `tcp://` splice, cleartext `http://`, a private address, a port a database or cache
listens on, a lifted `deny`, a content scan that reads less of each file, a changed or removed
limit, a display, a device, an app whose home every project now shares, a file added to
[`mise_files`](../concepts/trust#other-mise-files-mise_files), or an `env` name
[reserved](../configuration/env#the-reserved-names) for what it can load or run. Any other
`env` name is listed unmarked, and the value of either is left to the diff. A package is named with
where it comes from, and marked `!` when something besides an address decides what the cage gets: a
`flake:` reference or a flake written under `[flakes]`, built as that flake says, or a `resolve`
command, which prints the address to fetch. One that was approved is listed again when it comes from
elsewhere, or when its table names another program (`main`) or other libraries to build against
(`libs`), and its line says which. A
`[network]` setting is marked `!` when it lets a credential travel further (a `shared_credential`
group, a `websocket_secret` back to `warn`) or the cage hold more of your machine (a raised
`max_connections` or `body_max_mb`), and listed unmarked when it keeps, silences or trusts more
(`capture`, `mute`, `ca_roots`, `ask_notice`). An unmarked line is a grant with no shape that
calls for more. A grant that only some apps receive is named under them, on one line for all of
them: the first five by name and the rest as a count (the **Trust** page of the
[console](web#trust) unfolds every name). An app takes the project's `allow` rules narrowed to
its own [`default_methods`](../networking/modes#default_methods-apps-only), and those are named
once, for the project: one is named under the app only where it opens more there, such as
another verb, or a host one of the app's own credentials goes to. That holds for an app the
project gains as well. The marks are heuristics over what is granted, not a verdict: none of them
refuses anything.

What has no effect yet is listed too, since the approval is what grants it. A credential declared
under `network = "none"` or `"shared"` is listed as not injected while the network is that one: a
launch with `--net deny`, or an app whose own network filters, injects it with no further question.
A rule that no app of the project gains, among those
[every app shares](../configuration/network#rules-every-app-of-the-project-shares-appsnetwork), is
listed as `apps.network`: it joins the rules of any app you launch there, one you import later
included.

Contents that say the same as those you approved, a comment or the way they are written aside, read
`no security field changes`. Any other change with nothing to list, such as a bind or a hook taken
out or another `timezone`, reads `nothing more is granted`. When the contents do not resolve at all, the review says the
grants could not be computed and shows the diff alone.

Approving contents can also stop a launch, when what they let apply is refused there. The
review then says so after the grants, for each refusal the contents bring that a launch did
not already stop on:

```text
sbx: .sbx.toml changed since it was trusted; trusting it grants:
  nothing more is granted
  a launch then stops: app `my`: uses a bundle whose `deny` entries (`evil.example`) …
```

One refusal that stops several apps is one line, with the first five of them and how many others:
`sbx config check` lists each app with what stops it.

The line warns and does not refuse: you can approve the contents and repair the cause
afterwards.

A bind is named as declared, even when its path does not exist yet: a launch skips a path
it cannot find, but the first launch after it appears mounts it, so the approval is what
grants it.

What the project's mise files declare is listed too, whenever a declaration is new or written
otherwise:

- a tool, as `mise: <tool>@<version>` with the version sbx installs, marked when it carries options
  such as `postinstall`, which are named. Other versions that are new follow it, as in
  `mise: node@20, also 22`: sbx equips [the first one only](../configuration/tools#non-nix-backends-auto-equipped-in-cage);
- a variable of `[env]`, as `mise: env.<NAME>` and without its value, marked when the name is
  [reserved](../configuration/env#the-reserved-names) or when a template runs a command to work
  the value out. `MISE_ENV` and the others that choose the files mise reads
  [say so](../concepts/trust#what-a-re-approval-shows);
- a directive of `[env]`, as `mise: env._.source`, and any other section by its name, such as
  `hooks` or `settings`, both marked. The tasks are listed without a mark, since mise runs one
  only when it is asked to.

The files are compared as they are written, and mise is not run: a declaration that a file of a
higher rank covers is listed as well. Past fifty lines with one explanation the rest is counted,
and the diff shows them all. A mise file that does not parse is flagged, since what it declares is
unknown.

A [sops file](../concepts/trust#sops-files-the-config-names) the config names is listed as
`sops: <path>`, marked, when it is new or when anything in it changed: its values, or the metadata
that says which keys the host's `sops` asks for.

`sbx trust --show` prints the same list under the verdict whenever the config is not
trusted, and records nothing: it is the way to read what an approval would grant before
deciding to make it.

## Examples

```sh
sbx trust                 # review and trust ./.sbx.toml
sbx trust --yes           # the same, without the prompt (scripts, CI)
sbx trust --show          # report the state
sbx trust path/to/.sbx.toml
```

After editing a trusted file, run `sbx trust` again, or use `sbx config set/edit
--trust` to re-trust in one step. Revoke with [`sbx untrust`](untrust).

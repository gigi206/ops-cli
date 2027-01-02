---
description: "The symptoms you are most likely to meet first, each pointing at the page that owns the fix."
---

# Troubleshooting

A place to start when something is already broken. Each symptom below shows the **exact
output `sbx` prints** and the page that owns the fix. The messages are quoted verbatim from
the binary, so you can match what you see on screen.

If your symptom is not here, run `sbx doctor` first: it is the prerequisites preflight and
fails hard on anything load-bearing.

See also: [Prerequisites](doctor) · [Trust](../concepts/trust) · [Networking overview](../networking/) · [Configuration overview](../configuration/).

## `sbx doctor` reports `[FAIL]`

`doctor` exits non-zero and prints a remediation list:

```text
sbx: missing prerequisite(s) — sbx CANNOT run until these are resolved:
       • install bubblewrap (the sandbox engine)
       • enable capability-bearing unprivileged user namespaces (no security boundary without them; no fallback): an AppArmor profile allowing unprivileged userns for sbx, or `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, which lifts the restriction for every program. To keep that past the next boot, write it in a file of /etc/sysctl.d/
```

This is **by design**: there is no silent fallback, because without a capability-bearing
user namespace there is no security boundary. Fix the listed item (usually bubblewrap or the
setting of this host that refuses user namespaces, which the line names) and re-run. See
[Prerequisites](doctor).

On a host that restricts unprivileged user namespaces, the `user namespaces` line of the same report
prints an AppArmor profile that lifts the restriction for `sbx` alone, the narrow alternative to the
sysctl. Save it as `/etc/apparmor.d/sbx` and load it with `sudo apparmor_parser -r
/etc/apparmor.d/sbx`. It lifts the failure even where the host's `bwrap` carries no profile of its
own. It is attached to the path `doctor` printed, so a binary that moves needs its path updated.

## A launch warns about its network namespace

A launch that would route proxy-blind clients, or that runs a graphical app, configures the network
namespace `bwrap` creates for the cage before the cage's command runs: it joins that namespace from
the host and adds the
[capture tap](../configuration/network#clients-that-ignore-the-proxy-variables) and the interface
that tells a graphical app it is online. Joining creates no namespace, so a host that restricts
unprivileged user namespaces (Ubuntu 24.04 and later do by default) does not prevent it: only `bwrap`
creates one. Where the join is refused, the launch prints:

```text
sbx: warning: the cage's network namespace could not be joined (bwrap runs privileged (setuid), so its sandbox is not this user's to join), so the cage runs in an empty network namespace of bwrap's own: a client that ignores the proxy variables will fail to connect rather than be routed; `sbx doctor` says what blocks it
```

The cage still runs, and it is still filtered: its network namespace is the empty one `bwrap`
creates, and its egress goes through the proxy as usual. What is missing is the tap and the
interface. The case above is a setuid `bwrap` on a host that also restricts unprivileged user
namespaces. Elsewhere `sbx` has a setuid `bwrap` run unprivileged, from a user namespace of its own
where the kernel ignores the setuid bit; here that namespace is refused, so `bwrap` runs
privileged and the namespace it creates belongs to the host, not to the invoking user. A `bwrap`
that is not setuid avoids it.
`sbx doctor` reports the same refusal under `capture`:

```text
  [warn] capture           sbx cannot configure the cage's network namespace, so a launch runs without capture
         · the cage's network namespace could not be joined (bwrap runs privileged (setuid), so its sandbox is not this user's to join)
         · a launch still filters its egress through the proxy, but a client that ignores the proxy environment variables fails to connect rather than being routed, and a graphical app may report itself offline
```

## The launch works, but the project's config is silently ignored

A brand-new project's `.sbx.toml` is **untrusted**, so its security-relevant fields are
ignored until you approve it:

```text
sbx: warning: .sbx.toml: ignoring `network` policy (untrusted — run `sbx trust`)
network: deny (allowlist — only listed and built-in hosts reach)
```

Nothing is broken: the sandbox dropped the project's own posture and kept the one below it,
your global config's or, when it sets none, the built-in default. That default filters and
carries no rules, so only the
[self-equip set](../networking/modes#the-built-in-self-equip-set) reaches. This is why
your `allow` list appears to have no effect. Run `sbx trust` and the policy takes effect:

```text
sbx: trusted .sbx.toml
```

See [Trust](../concepts/trust) and [Networking overview](../networking/).

## A launch stops on a project that changed

A project you approved and that changed since stops the launch, where one never approved only
loses its security fields:

```text
sbx: .sbx.toml, or a file its trust covers, changed since it was trusted, so its security fields are held back: review what changed and re-approve it with `sbx trust`
       a launch is refused rather than run without what the configuration says: fix or move aside a file that cannot be read, re-approve one that changed.
```

What changed may be the `.sbx.toml`, or a mise or sops file the approval covers, and an agent may
have written it. [`sbx trust`](../cli/trust) shows the difference with what you approved and asks
before it approves it again. `sbx untrust` takes the approval back instead: the next launch then
goes on without the security fields.

## A network request is denied inside the sandbox

Once a project is trusted with `mode = "deny"`, only listed hosts reach the network.
`sbx test net` shows the verdict:

```text
network: deny (allowlist — only listed and built-in hosts reach)
DENIED   https://api.example.com
  no allow rule matches (deny-by-default)
```

To allow it, add a rule to `[network] allow` (see [Networking rules](../networking/rules))
and re-run `sbx trust`. The built-in `cache.nixos.org` hosts are always allowed so
self-equipment works.

A `POST` to a host you only allow with `{GET}` is also denied: the method must match. The rule that
names the host is the one to change:

```text
DENIED   https://example.com
  no allow rule matches (deny-by-default)
  an allow rule names this destination under other methods: {GET} https://example.com
```

## A secret is not injected

If a `from` reference points at a scheme `sbx` does not know, the launch goes on **without** the
credential, and says so in a warning:

```text
sbx: warning: .sbx.toml: ignoring secret for `api.github.com` — unknown secret resolver scheme `nope://` (built-in: env, file, sops; or install a resolver plugin that claims it)
```

[`sbx secret check`](../cli/secret#check) prints the same warning without launching anything, and
says of every other credential whether it resolves. Either the built-in scheme is mistyped (`env://`, `file://`, `sops://`) or a resolver
plugin that provides the scheme is not installed. See
[Resolvers](../secrets/resolvers) and [Plugins](../plugins/).

## A launch stops on a credential that does not resolve

When the scheme is known and no source holds the value, the launch stops before the command starts,
rather than send its requests without the credential they were declared with:

```text
sbx: cannot start the egress filtering proxy: the credential for `api.github.com` did not resolve (no source resolved the secret for `Authorization` (tried: env GH_TOKEN)) — `sbx config show` lists the declaration, and `optional = true` on it denies this destination for the run instead of refusing the launch
```

The usual cause is a variable exported in another terminal. `sbx secret check` names every
credential in this case at once, with the sources it tried. A launch that can do without one says so
with [`optional = true`](../configuration/secret#a-secret-entrys-fields) on its entry: it then goes
on, and the requests to that destination are refused.

## A program will not run / exec is blocked

The `[proc]` policy is a security field and only applies to a trusted project. An untrusted
project's `proc` block is ignored, and, depending on posture, an exec that the policy would
deny is blocked. Diagnose with `sbx proc` and, if you meant to relax it, trust the project
and adjust `[proc]` (see [proc policy](../configuration/proc)).

## The sandbox launches but the GUI app shows no text / no window

A graphical app needs `gui = "wayland"` and, often, a GPU grant. The first gives it a font set
that covers Latin, Greek, Cyrillic and emoji: text in another script, such as Chinese or Japanese,
renders as boxes. Without the second the app falls back to software rendering or fails to start.
See
[gui](../configuration/gui) and [gpu](../configuration/gpu).

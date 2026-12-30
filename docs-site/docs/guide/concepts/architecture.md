---
description: "The boundary, the launch pipeline from a command to a cage, the control planes, and where each decision is made."
---

# Architecture

Every other page in this guide owns one subsystem. This page is the map: what the parts
are, which side of the boundary each one runs on, and what is allowed to cross.

See also: [What sbx is](./) · [Security model](security-model) ·
[Enforcement stack](enforcement) · [Directory layout](directory-layout).

## One process, no daemon

`sbx` is a single binary, and nothing of it runs between launches. Everything that
*decides* lives on the **host side**, inside the process you invoked: it reads the
configuration, applies the trust gate, resolves the secrets, builds the description of the
sandbox, launches it, and supervises what it launched. Two parts run apart, because they read
what the cage sends: the egress proxy, and the
[capture tap](../configuration/network#clients-that-ignore-the-proxy-variables) that routes a
client ignoring the proxy variables. Each is a child process in a cage of its own, and neither
can open a network connection: the proxy, which has no network, asks the supervisor for every
one it needs ([networking architecture](../networking/architecture#the-ssrf-guard)), and the
tap, which shares the cage's network, hands every connection it catches to the proxy.

The cage holds no policy of its own. It receives a filesystem, an environment, and a small
number of sockets, and every one of those was placed there by a decision taken before it
existed. That asymmetry is the architecture in one line: **the cage cannot reach the thing
that judges it.**

```mermaid
flowchart LR
    subgraph hostside["<b>host side · the trusted computing base</b>"]
        direction TB
        SBX["<b>the sbx process</b><br/><i>config · trust gate · spec · supervisor</i>"]
        DATA["<b>the data directory, owner-only</b><br/><i>shared store · sessions · plugins · stores</i>"]
        PROXY["<b>the egress proxy, caged</b><br/><i>policy · TLS · credential injection</i>"]
        RES["<b>the resolver cages</b><br/><i>one run per secret reference</i>"]
        PLANES["<b>the control planes</b><br/><i>ask queue · lenses · task log</i>"]
    end

    subgraph cageside["<b>cage · where the agent runs</b>"]
        direction TB
        FHS["<b>hermetic FHS</b><br/><i>/nix is this project's own store</i>"]
        PROJ["<b>the project</b><br/><i>read-write, at its host path</i>"]
        FURN["<b>the sbx furniture</b><br/><i>session CA · contract · task client · exec shim</i>"]
    end

    SBX -- "<b>builds and launches</b>" --> cageside
    cageside -- "<b>the bound sockets</b>" --> PROXY
    RES -- "<b>plaintext, host-side only</b>" --> PROXY
    DATA -. "<b>never bound in</b>" .-> cageside
    PLANES -. "<b>never bound in</b>" .-> cageside

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class SBX,DATA,PROXY,RES,PLANES hs
    class FHS,PROJ,FURN cs
```

The dotted edges carry the same weight as the solid ones. The data directory holds the
session registry, the installed plugins, the verified stores and the sockets that answer
for the cage, and none of it is reachable from inside; a read-write
[`binds`](../configuration/binds) that would expose it is pinned in place and shown empty
instead.

## From a command to a cage

One pipeline serves every launching verb. The stages are ordered so that nothing
attacker-controlled is acted on before it has been gated.

```mermaid
flowchart LR
    ARGV["<b>argv</b>"] --> PAGE["<b>the verb's page</b><br/><i>grammar · options · error text</i>"]
    PAGE --> SAFE{"<b>safety gate</b><br/><i>plain · owner-owned · not world-writable</i>"}
    SAFE --> TRUST{"<b>trust gate</b><br/><i>global by location · project by content</i>"}
    TRUST --> LAYER["<b>layering</b><br/><i>defaults · global · project · app · overrides</i>"]
    LAYER --> RESOLVED["<b>the resolved configuration</b><br/><i>everything this launch is</i>"]
    RESOLVED --> SPEC["<b>the sandbox spec</b><br/><i>mounts · environment · postures</i>"]
    SPEC --> BWRAP["<b>the bubblewrap argv</b><br/><i>one pure function of the spec</i>"]
    BWRAP --> RUN["<b>launch</b><br/><i>exec, or a pty supervisor</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class ARGV,PAGE,SAFE,TRUST,LAYER,RESOLVED,SPEC hs
    class BWRAP,RUN cs
```

Four properties of that chain are load-bearing.

**The help table is the grammar.** One table of pages carries every verb's synopsis,
options and prose, and the usage text, the error messages and the shell completion all
render from it, so what the binary accepts and what it documents cannot drift apart.

**The safety gate runs before the parse.** A project's config is attacker-controlled the
moment you `cd` into a cloned repository, so reading one is itself a security operation: a
file that is not a plain, owner-owned, non-world-writable regular file is refused before
its bytes are acted on. The [trust gate](trust) then decides whether the project's
security-relevant fields apply at all, keyed to a hash of the whole file.

**The spec is the only description of exposure.** Everything the cage will see is declared
in one place, and the translation to a bubblewrap argument list adds no exposure of its
own. The mandatory hardening (every namespace but the network's, dropped capabilities, a cleared
environment, a fresh session) is emitted unconditionally rather than stored as a toggle, so an
unhardened cage is not a thing that can be described. The network namespace follows the posture:
only `shared` goes without one. A security review therefore has a
single surface to read.

**The environment never travels in the argument list.** A process's arguments are
world-readable, so the resolved environment is handed to bubblewrap through a file
descriptor rather than through its argv.

## What the cage is made of

The cage starts from nothing: a path that is not mounted is not merely unreadable, it is
absent. What a launch assembles on that empty base:

| Zone | What it is | Writable |
|---|---|---|
| the hermetic FHS | shell, coreutils, loader, resolved from sbx's own store | no |
| or a declared userland | with [`distro`](../configuration/distro): a distribution's root filesystem at mount zero, with the synthetic identity mounted over it | no |
| `/nix` | this project's own store, seeded from the shared one | yes |
| the project | bound at its real host path, so paths in output still mean something | yes |
| `$HOME` | the project's runtime home, or an [app's isolated home](../apps/home) | yes |
| a synthetic `/etc` | hosts, passwd, machine-id, locale, time zone, CA bundle, and the host's own `resolv.conf` when no [capture tap](../configuration/network#clients-that-ignore-the-proxy-variables) answers DNS | no |
| `/dev` | a minimal device tree, never the host's, plus any [granted device](../configuration/devices) | mixed |
| the sbx furniture | what the postures call for: the session CA, the [in-cage contract](../reference/environment-variables), the task client, the exec shim | no |

Nothing else of the host is there unless a trusted [`binds`](../configuration/binds) entry
put it there, and the [`[fs]`](../configuration/fs) table can subtract from the project
tree itself. Because the cage runs as **your uid**, read-only is not a confidentiality
control: what must stay secret is absent, not merely unwritable.

## The control planes

A running session is served by several small Unix-socket planes. The rule that places each
one is a single question: is this something the agent is *meant to use*, or something that
*judges or records* the agent?

```mermaid
flowchart TB
    subgraph incage["<b>bound into the cage</b>"]
        direction TB
        E["<b>the egress socket</b><br/><i>the only path to the network</i>"]
        T["<b>the task socket</b><br/><i>invoke a declared operation</i>"]
        S["<b>the ssh-agent socket</b><br/><i>ask for a signature, never hold a key</i>"]
        B["<b>the broker sockets</b><br/><i>reach a host resource, under a plugin's verdict</i>"]
        F["<b>the forward sockets</b><br/><i>a host loopback port, inbound</i>"]
        H["<b>the exec handoff socket</b><br/><i>the shim is its client, not the agent</i>"]
    end

    subgraph hostonly["<b>host side only · never bound in</b>"]
        direction TB
        A["<b>the ask queue</b><br/><i>answer a parked request</i>"]
        L["<b>the feed sockets</b><br/><i>exec · filesystem · egress · ssh-agent · broker · signer</i>"]
        TL["<b>the task control socket</b><br/><i>the invocation log, and stop</i>"]
        REG["<b>the session registry</b><br/><i>liveness-validated records, no daemon</i>"]
    end

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class E,T,S,B,F,H cs
    class A,L,TL,REG hs
```

The split is not stylistic. Under the [agent posture](./), the process inside the
cage is the adversary: a reachable ask queue would let it answer its own requests, and a
reachable lens would let it read or amend the record of what it did. So the planes on the
right live under the data directory and are never bound into the cage; where a mount shows
that directory to the cage anyway, their sockets close a connection from it (see the
[security model](security-model#the-control-plane-is-pinned)). Answering one is inherently
a host-side act.

One plane is bound in for neither reason, and it is the one that enforces *against* the
agent. Only the kernel can hand out the descriptor that lets a supervisor decide an
`execve`, and only a process inside the cage can obtain it, so a minimal shim installs the
filter, passes the descriptor out over a socket bound in for that purpose, and becomes your
command. The client there is the shim rather than the agent, and what crosses is a
descriptor rather than a request. See [`[proc]`](../configuration/proc).

The registry needs no daemon either. Each launch writes a record, and a reader re-checks
liveness and prunes the dead ones, so a crash is self-healing rather than a leak. Liveness
is a process identifier paired with its start time, because the kernel reuses identifiers
and a bare one would let a stranger masquerade as a live session.

## Provisioning

A project names its tools by backend, and the backend decides *where* the work happens.
A `nix:`, `flake:` or prebuilt package is built or fetched host-side, before the agent exists. A
`mise:` tool and an inline flake are fetched and built inside the cage, under its egress policy,
into the copy of the store and the home that are its own.

```mermaid
flowchart LR
    subgraph declared["<b>what a config declares</b>"]
        direction TB
        N["<b>nix:</b><br/><i>a nixpkgs attribute</i>"]
        FL["<b>flake:</b><br/><i>a remote flake output</i>"]
        PRE["<b>tarball: · deb: · appimage: · binary:</b><br/><i>a prebuilt upstream artefact</i>"]
        M["<b>mise:</b><br/><i>a mise backend token</i>"]
        IN["<b>an inline flake</b><br/><i>written in the config itself</i>"]
        OCI["<b>oci:</b><br/><i>a published image, under distro</i>"]
    end

    N --> HOST["<b>built host-side</b><br/><i>into the shared store</i>"]
    FL --> HOST
    PRE --> HOST
    HOST --> SEED["<b>seeded per project</b><br/><i>reflink or copy, never a hard link</i>"]
    SEED --> CAGE["<b>read-write as /nix in the cage</b><br/><i>the agent self-equips here</i>"]
    M --> CAGE
    IN --> CAGE
    OCI --> UNPACK["<b>fetched host-side, each layer unpacked in a cage of its own</b><br/><i>under the data directory, keyed by content</i>"]
    UNPACK --> ROOT["<b>read-only as / in the cage</b><br/><i>the userland everything else lands inside</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class N,FL,PRE,M,IN,OCI,HOST,SEED,UNPACK hs
    class CAGE,ROOT cs
```

The shared store is written only while sbx itself provisions into it, and no cage ever holds it
writable: a cage sees it, at most, through read-only mounts. The per-project copy is what the agent gets, so self-equipping is real without
being able to corrupt what other projects consume. Versions move only when
[`sbx upgrade`](../housekeeping/upgrade) rewrites a lock, never because the binary was updated. See
[Provisioning](provisioning) for the store model, and
[`packages`](../configuration/packages) for the backend syntax.

A declared userland travels the same host-side road and ends somewhere else. The image is
resolved to a digest, fetched, checked against it, and unpacked into a tree under the data
directory named by its content. Each layer is unpacked by sbx's own binary in a cage of its
own, with no network and no writable path but that tree; nothing about it is built by nix,
and no layer is ever applied from inside the agent's cage. A `run` list derives a userland of the project's own by running
each command on a copy of that tree, in a cage of its own, before the launch it is for
exists. Its egress is the project's allowlist and its proxy is its own, on a plane the
[network learning](../networking/rules) never reads: a build runs commands the project wrote,
and a refusal there is not a question anyone asked about the agent.

## Egress

Under a filtering posture the cage lives in an **empty network namespace**, so it has no
route to anything: the sole exit of its own traffic is a bound Unix socket to a host process
that does have one. Filtering therefore holds by construction rather than by rule, and the
rules only decide what that one process agrees to carry. Some settings give the cage the
socket of another host service beside it, and that process does not filter what the service
does: the sound server of `audio = true` can load
[modules](../configuration/audio#sound-server-modules) that reach the network, and the bytes
of a [`tcp://` broker](../configuration/broker#the-honest-limits), whose endpoint the rules do
admit, go straight to it.

```mermaid
flowchart TB
    REQ["<b>the cage opens a connection</b>"] --> KIND{"<b>what did it send?</b>"}
    KIND -- "CONNECT host:port" --> L4{"<b>a raw tcp:// rule?</b>"}
    L4 -- "yes" --> SPLICE["<b>raw splice</b><br/><i>host, port and the address guard only</i>"]
    L4 -- "no" --> MITM["<b>terminate TLS</b><br/><i>a leaf minted by the session CA</i>"]
    KIND -- "an http:// request" --> CLEAR["<b>inspected cleartext</b><br/><i>opt-in, no credential injected</i>"]
    KIND -- "an https:// request" --> FWD["<b>proxied TLS</b><br/><i>for a client that cannot CONNECT</i>"]
    MITM --> POLICY
    CLEAR --> POLICY
    FWD --> POLICY{"<b>the policy</b><br/><i>host · port · path · method · deny wins</i>"}
    POLICY -- "allowed" --> INJ["<b>inject the scoped credential</b><br/><i>then a validated upstream</i>"]
    POLICY -- "undecided, in ask mode" --> PARK["<b>parked</b><br/><i>until answered, refused otherwise</i>"]
    POLICY -- "refused" --> DENY["<b>a categorised refusal</b><br/><i>the agent is told which kind</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class REQ cs
    class KIND,L4,SPLICE,MITM,CLEAR,FWD,POLICY,INJ,PARK,DENY hs
```

The scheme in a rule selects the **layer**, not just the port: an inspected rule buys path,
method and anti-fronting checks because the proxy sees the plaintext, while a raw rule
carries a protocol that cannot be inspected and keeps only the controls a byte stream can
bear. Both cleartext and raw are strictly opt-in, so a permissive posture never silently
opens either. One classifier serves both the config layer and the live proxy, so a rule is
rejected when it is written rather than misread when it matters.

The details live in [Network modes](../networking/modes), [Rule grammar](../networking/rules)
and [Architecture: Model B](../networking/architecture).

## Secrets: a source layer and a sink layer

A credential has two independent halves, and keeping them apart is what makes the
invariant statable: **no plaintext secret ever exists inside the cage.**

The **source** answers where a value comes from, and is pluggable. The **sink** puts it on
the wire, and never is: the sink terminates TLS and decides a request, so a bug there is a
boundary breach, and it stays first-party by design. Between them the plaintext lives only
in the host process's memory, and reaches the network scoped to the one host it was
declared for.

```mermaid
flowchart LR
    REF["<b>a secret reference</b><br/><i>from = scheme://locator</i>"] --> LOOK{"<b>who claims the scheme?</b>"}
    LOOK -- "a built-in" --> BUILTIN["<b>env · file · sops</b>"]
    LOOK -- "a plugin" --> PLUG["<b>the plugin's own cage</b><br/><i>host-side, least privilege</i>"]
    LOOK -- "nobody" --> FAIL["<b>refused when the config resolves</b>"]
    BUILTIN --> VAL["<b>plaintext, in the host process only</b>"]
    PLUG -- "stdout" --> VAL
    VAL --> BROKER["<b>the broker</b><br/><i>injects into the allowed request</i>"]
    BROKER -- "<b>a capability, not a value</b>" --> TOOL["<b>the agent's tool</b>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class REF,LOOK,BUILTIN,PLUG,FAIL,VAL,BROKER hs
    class TOOL cs
```

Two tripwires stand around that arrangement rather than holding it up: an outbound one
refuses a request whose head carries a configured value verbatim, and an inbound one masks
a value an injection target reflects back. Both are backstops with a stated evasion, and
neither is the boundary. See [Secrets](../secrets/),
[Injection](../secrets/injection) and [Redaction](../secrets/redaction).

## Resolver plugins

A plugin is a directory with a manifest and an executable that turns one `scheme://`
reference into a plaintext. Because it sees plaintext, it is in the trusted computing base,
and the architecture answers that fact twice: once for **how it arrives**, and once for
**what it is allowed to touch while it runs**.

### How a plugin arrives

A plugin store is a git repository, and git moves bytes while checking their integrity, not
their origin. So the transport is not a trust boundary and authenticity comes from a
signature instead. Each link fails closed.

```mermaid
flowchart LR
    REPO["<b>a git repository</b><br/><i>a catalogue and its detached signature</i>"] --> CLONE["<b>cloned into private staging</b><br/><i>always fresh, never a pull</i>"]
    CLONE --> SIG{"<b>the Ed25519 signature</b><br/><i>against the store's pinned key</i>"}
    SIG -- "fails" --> DROP["<b>nothing is placed</b><br/><i>any prior cache is untouched</i>"]
    SIG -- "passes" --> REV{"<b>the catalogue revision</b>"}
    REV -- "older than accepted" --> DROP
    REV -- "newer" --> SWAP["<b>one atomic rename</b><br/><i>into the owner-only store cache</i>"]
    SWAP --> HASH{"<b>the plugin's content digest</b><br/><i>pinned by the signed catalogue</i>"}
    HASH -- "differs" --> DROP
    HASH -- "matches" --> MAN{"<b>the manifest, re-validated</b><br/><i>exactly like a local install</i>"}
    MAN --> REG["<b>the installed plugin</b><br/><i>trusted by location, owner-only</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class REPO,CLONE,SIG,REV,SWAP,HASH,MAN cs
    class DROP,REG hs
```

Three consequences are worth stating on their own.

**The registry is trusted by location, and that rests on the data directory.** An installed
plugin lives under a tree kept owner-only, which a project (which writes only the project
directory) cannot plant anything in. A project's config may therefore *reference* a scheme
but never *supply* one, and whether it may even reference it is the ordinary secret trust
gate: an untrusted project's whole secret section is dropped before any scheme is looked
up.

**Where a plugin came from is recorded outside the plugin.** The catalogue pins a directory
by hashing its contents, so a provenance file placed inside would put every installed
plugin permanently out of agreement with the hash that was signed. The record lives beside
the tree instead, and reading it is lenient: an unknown origin is the honest answer for a
plugin installed before origins were recorded, and it must never break a listing.

**Loading a plugin can never fail a launch.** A malformed manifest, an unsupported type, a
reserved scheme, or two plugins claiming one scheme drops the offending plugin with a
warning. A contested scheme resolves to *nothing* and every claimant is disabled until one
remains, and installing is refused on both sides of that state, so the conflict is reported
rather than silently resolved in someone's favour.

### What a plugin may touch while it runs

The plugin runs in **its own bubblewrap cage on the host side**, never in the agent's. It
inherits the same mandatory hardening every cage gets, and the manifest's grant is the only
thing added on top.

```mermaid
flowchart LR
    subgraph grant["<b>what the manifest asks for</b>"]
        direction TB
        P["<b>programs</b><br/><i>host tools, named, never by path</i>"]
        AP["<b>allow_paths</b><br/><i>data: a token, a keyring, a socket</i>"]
        AE["<b>allow_env</b><br/><i>variables it reads</i>"]
        MK["<b>mask_paths</b><br/><i>subtracts again inside a grant</i>"]
        NET["<b>network</b><br/><i>otherwise an empty netns</i>"]
    end

    subgraph answer["<b>what this machine answers</b>"]
        direction TB
        PATH["<b>the tool found on sbx's own PATH</b><br/><i>whatever installed it</i>"]
        FALL["<b>a fallback built at install time</b><br/><i>only where PATH has no answer</i>"]
    end

    P --> PATH
    PATH -. "<b>absent</b>" .-> FALL
    grant --> CAGE["<b>the resolver's cage</b><br/><i>cleared environment · tmpfs home · no host home</i>"]
    answer --> CAGE
    CAGE -- "<b>stdout is the value</b><br/><i>stderr is never the value</i>" --> SBX["<b>the sbx process</b>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class P,AP,AE,MK,NET,PATH,FALL,SBX hs
    class CAGE cs
```

A manifest names the **tool**, not a location, because where a binary lives is a property of
the machine and not of the plugin: enumerating install directories was at once too wide (a
nix profile's binaries are links into a store, so reaching one meant binding all of it) and
too narrow (no list covers every package manager). `PATH` always wins, so a machine that
has the tool uses the tool it has, and nothing in a manifest can redirect a plugin to a
different binary.

A manifest also deliberately **cannot answer for itself**. What a plugin asks for and what
this machine supplies are separate statements: the values for its variables, and the
nixpkgs attribute to build when a tool is simply missing, are declared in your own config,
gated like any other security field. That is what keeps installing a third-party plugin
from becoming permission to provision software on your host. The build happens when you
install, which is where a build is expected; a launch only reads the result.

Three outcomes are distinguished, because collapsing them would be a security bug: a clean
exit with output is a resolved secret, a clean exit with none is an *absent* value that
falls through to the next source in a chain, and a failure is hard and fail-closed, so a
broken resolver can never silently downgrade to a weaker source.

The full manifest reference is in [Plugins](../plugins/), and the store
workflow in [Signed plugin stores](../plugins/stores).

## Declared operations

A [declared operation](../tasks/) is the answer to a job that needs a credential the
agent must not hold. The command is fixed by your config, the caller can influence exactly two things (the
declared parameters, each re-checked against the bound it was validated under, and the
names of the variables it is allowed to pass), and it runs in an **ephemeral sibling cage**
rather than the agent's:
the agent's store is writable and its processes are readable to itself, so a task running
there could have its binary swapped or its environment read. The sibling cage takes the
same structural skeleton with three differences: an immutable store, a read-only project,
and a fresh home, with every non-structural exposure dropped.

The skeleton includes the ground it stands on. A session running on a declared
[`distro`](../configuration/distro) gives its sibling cages the same root filesystem, so a
command naming one of that distribution's programs finds it and one naming a program of the
hermetic base is not quietly answered by a different substrate. That is a rule about the
userland rather than an entry on the list of things kept: a userland is not a destination an
allowlist can name.

The client the agent gets is a small generated script with a handful of verbs, not sbx
itself, so the vocabulary reachable from inside is exactly the vocabulary intended.

## The observation feeds

Seven feeds answer seven questions about a live session: what it ran, what it wrote, where
it went, what it asked your keys to sign, what a broker plugin ruled on, what a signer plugin
formed, and which declared operations it invoked. Each keeps a bounded record in the
supervisor's memory, and on disk as well under [`record = true`](../configuration/observe),
and each is read over a socket that is never bound into the cage and that closes a
connection from one should a mount show it there. None is a fence: where an event records a
decision, the decision was made elsewhere. See [Observability](observability).

A feed answers a question you thought to ask. The [`[notify]`](../configuration/notify)
policy is the other direction: it tells you, unprompted, that a restriction just bit, or that
something waits for your answer. That
is why it is a security field rather than a cosmetic one. A refusal notice is the one
signal that the boundary is working, so a project config able to silence it could hide
exactly what the boundary exists to surface, and it would do so from the side the boundary
contains.

## Desktop access

The graphical postures are holes with stated costs, all of them trusted-only. A display
posture provisions the fonts and certificate trust a browser engine needs and, at its
widest, binds the compositor socket. GPU access grants a render node and the device tree a
driver reads. Audio binds a bus that is not per-client isolated, which is why it is its own
decision. A private in-cage desktop portal is different in kind: it stands up its own bus
*inside* the cage, so a file chooser sees only the cage. See
[`gui`](../configuration/gui), [`gpu`](../configuration/gpu),
[`audio`](../configuration/audio) and [`dbus`](../configuration/dbus).

## The trusted computing base

The cage runs as your uid, so the code of sbx's that matters most is the code that reads what a
cage chose: a parser the agent can feed, run outside every cage, runs with your files in reach.
That code is named here module by module, so that "one binary makes the trusted computing base
something you can point at" can be checked against the source rather than taken on trust.

It comes in two tiers, and the difference between them is what a flaw would reach.

- **Uncaged, and reading what a cage chose.** A flaw here runs as you, with your files and the
  host's network. This tier is the lists below, and it is kept short on purpose: the two parsers
  the cage feeds at volume, the egress proxy and the capture tap, were moved out of it.
- **Caged, and trusted with what it holds.** A flaw here is bounded by its cage, but what the
  process holds is still in reach: the egress proxy holds the credentials it injects and the
  session CA's key, and a resolver plugin sees the plaintext it produces. That is the sense in
  which a plugin is in the trusted computing base on its own pages.

### In the supervisor, while a session runs

| Module | What it reads | Written by | Present when |
|---|---|---|---|
| `src/sandbox/proxy/link.rs`, `link/judge.rs`, `link/wire.rs` | the proxy's questions: may this host and port be reached, open the connection, refresh a credential | the proxy | every proxy |
| `src/sandbox/proxy/child.rs` | the proxy's answer when it starts, carrying the session CA's certificate | the proxy | every proxy |
| `src/sandbox/proxy/events.rs`, `events/wire.rs` | the proxy's account of what it decided, captured bodies included | the proxy | every proxy |
| `src/sandbox/control/mod.rs`, the report channel | a name the tap answered, an address it could not map back to one | the tap | the capture tap is wired |
| `src/sandbox/broker.rs` | the cage's frames, and the plugin's verdicts on them | the agent, and the plugin that read its frames | a `[broker.<name>]` binding |
| `src/sandbox/sshagent.rs` | ssh-agent requests | the agent | `[ssh_agent] allow` |
| `src/sandbox/task_control.rs` | an invocation: the task's name, its parameters, the variables passed | the agent | a `[task.<name>]` is declared |
| `src/sandbox/task.rs` | a task's output, and the tree of its output directory | the task's cage, run with the agent's parameters | the same |
| `src/sandbox/egress.rs`, `src/trust.rs` | a `sops` file in the project, at launch and again at each task invocation and each credential refresh | the agent | a secret names a `sops` file in the project |
| `src/sandbox/proc_enforce/`, `src/proc_policy.rs`, `src/open_policy.rs` | the descriptor the shim hands over, then each notified `execve` or open: the path and arguments in the caller's memory, the head of the file it runs, the bytes of a file it opens | the agent | `[proc]` in `enforce` or `ask`, an `[fs] scan` list, `--proc-learn` |
| `src/sandbox/notify_relay.rs` | the notifications sent on the cage's private bus | the agent | `dbus = true` with `gui = "wayland"` |
| `src/sandbox/theme_relay.rs` | nothing of the cage's, but it writes into the app's home, whose names are the cage's | the agent, names only | the same |
| `src/sandbox/observe_feed.rs`, `src/observe.rs` | the command lines of the cage's processes | the agent | `--observe`, or `[proc] mode = "observe"` |
| `src/sandbox/fs_watch.rs` | the names of what the agent writes in the project | the agent | `--observe` |
| `src/sandbox/maskkeeper.rs` | what each masked path names in the cage's mounts, from a process of its own that joins them, and the lines a read-only file gained, once the cage has exited | the agent, in what it wrote before the mask was back | an `[fs]` entry, a project with a `.sbx.toml` or a `.git` |
| `src/sandbox/pty/modes.rs`, `src/escapes.rs` | what the session prints, for the terminal modes to put back when it ends | the agent | a session on a terminal |
| `src/sandbox/forward.rs` | the name of the socket a forward dials; the bytes are relayed, never read | the agent, names only | `forward = [...]` |

Of the secret sources in the project, a `sops` file is decrypted only as the bytes
[`sbx trust`](trust) approved, and a `file` one is refused.

### In the commands you run against a session

| Module | What it reads | Command |
|---|---|---|
| `src/sandbox/attach.rs` | the environment and `/proc` entries of the process it joins | `sbx session attach` |
| `src/cli/session.rs`, `src/sandbox/launch/detach.rs`, `src/web/output.rs` | a detached session's log, for the lines that head each run, and in the console for the escape sequences it takes out | `sbx session logs`, `sbx web` |
| `src/web/runs.rs`, `src/web/output.rs`, `src/web/told.rs` | what the `sbx` commands run from the console say, the output of the steps they run in a cage included, shown as text and, for a launch, searched for the session it announces | `sbx web` |
| `src/sandbox/caller.rs` | the command lines, socket tables and executables of the cage's processes, to name the program behind a connection | a secret with `by`, or `[network.reserve]` |
| `src/cli/proc.rs`, `src/observe.rs` | the command lines of the cage's processes | `sbx proc ls`, `sbx proc live` |
| `src/sandbox/inspect.rs`, `src/cli/app.rs`, `src/sandbox/projects.rs` | the app homes and install pools, their tools and their entries | `sbx app show`, `sbx app list`, `sbx projects show`, `sbx web` |
| `src/web/http.rs`, `auth.rs`, `waiting.rs`, `src/sandbox/proxy/wire.rs` | the requests that reach its loopback port, which a cage on `network = "shared"` can make too: the head is parsed, up to 1 MiB, and the body is received from a session alone, up to 4 MiB, but for the JSON of at most 1 KiB that carries a link's ticket | `sbx web` |
| `src/web/live.rs`, `src/web/always.rs`, `src/web/journal.rs`, `src/sandbox/control/`, `src/sandbox/proc_control.rs` | the requests and the programs a session has parked and the events its feeds hold, whose hosts, paths and names the cage chose, and the command lines of its processes | `sbx web`, `sbx net pending`, `sbx proc pending` |

### In what reads an earlier session's work

A cage writes the project, its store, its home and its pools, and a later command reads them.

| Module | What it reads | When |
|---|---|---|
| `src/config/load.rs`, `src/config/safety.rs`, `src/trust.rs` | the project's `.sbx.toml`, the mise files beside it, and the `sops` files it names | every command that loads the configuration |
| `src/cli/trust.rs` | the same files, shown for approval | `sbx trust`, `sbx web` |
| `src/web/api.rs`, `src/web/reconcile.rs`, `src/web/rules/mod.rs`, `src/web/rules/network.rs`, `src/web/rules/groups.rs`, `src/web/rules/programs.rs`, `src/web/rules/files.rs`, `src/web/rules/system.rs`, `src/web/rules/tasks.rs` | the project's `.sbx.toml`, edited as text and as values, and the entries of its lists, described one by one | `sbx web` |
| `src/web/terminal/`, `src/escapes.rs` | what a program prints in a terminal of the console, drawn as a screen | `sbx web` |
| `src/sandbox/mise.rs` | what mise answers for the project's environment, from a cage of its own, over the approved bytes | a launch of a trusted project that has a mise file |
| `src/sandbox/fsmask.rs` | the git configuration of the project and of its submodules, through the host's `git`, their git indexes, and the `.git` files that point at their repositories, at launch and again when a session that protects `.git` ends | a launch in a git repository, or with `[fs]` entries |
| `src/sandbox/contract.rs` | the names of project files a mask matched, written into the in-cage contract | a launch with masks |
| `src/sandbox/projectstore.rs` | the state of the project's store, checked before `nix-store` opens it in a cage of its own, and where its gc roots lead, answered from the host for the collection's cage | every launch, and `sbx gc` |
| `src/sandbox/gc.rs`, `src/sandbox/launch/reclaim.rs` | the project's store, the app homes and pools, a task's output | `sbx gc`, `sbx app prune`, `sbx app rm --purge` |
| `src/sandbox/taskpool.rs` | the pool the tasks' tools are installed into | a launch that declares tasks, and each invocation |
| `src/sandbox/miseplugin.rs`, `src/sandbox/cagedir.rs`, `src/sandbox/binds.rs` | the directories of a home, a pool or a declared userland that a launch places a mount in | every launch |
| `src/sandbox/inspect.rs`, `src/sandbox/binds.rs` | the other apps' pools in the project, mounted read-only in this cage only while each is a real directory, and resolved below the pool inside the cage | a global app's launch in a project that sets `[apps] share_install_pools` |
| `src/sandbox/binds.rs`, `src/sandbox/cagedir.rs` | the pool `sbx run` fills, held open with every link refused and mounted from that descriptor, the cage checking what it sees there | a global app's launch in a project that sets `[apps] read_project_pool` |
| `src/sandbox/distro/build.rs`, `src/sandbox/distro/store.rs` | the root filesystem a `distro` `run` list wrote | the build, and each launch on it |
| `src/sandbox/portal.rs` | the directory the cage's bus wrote in, as it is removed | the end of a `dbus = true` session |
| `src/sandbox/egress_stats.rs`, `src/sandbox/lens.rs`, `src/cli/logs.rs` | hosts, commands and paths the cage chose, as the supervisor recorded them | `sbx net stats`, `sbx logs`, the lens logs |
| `src/cli/app.rs`, `src/sandbox/netlearn.rs`, `src/sandbox/proclearn.rs` | refused destinations and programs, turned into rules | `--net-learn`, `--proc-learn` |

Three host programs run on what a cage wrote: the host's `git`, asked only for configuration
values; `nix-store`, over the project's store once its state has been checked to be what sbx
made; and `sops`, over a private copy of the bytes `sbx trust` approved. On WSL, `powershell.exe`
is handed the text of a notification as well.

### Outside it, in cages of their own

| Process | Module | What it reads | What it still holds |
|---|---|---|---|
| the egress proxy | `src/sandbox/proxy/`, filter `src/sandbox/seccomp/proxy.rs` | every request the cage sends: request lines, headers, bodies, WebSocket and HTTP/2 frames | the credentials it injects, the session CA's key, the method and path decisions |
| the capture tap | `src/sandbox/nettap.rs`, filter `src/sandbox/seccomp/tap.rs` | the cage's DNS queries, and the connections the redirect sends it | the names it handed out; it reports on a socket that takes its two reports and nothing else |
| a resolver plugin | `src/sandbox/resolver.rs` | a secret reference | the plaintext it resolves |
| a broker or signer plugin | `src/sandbox/broker.rs`, `src/sandbox/signer.rs` | the frames or requests it judges | what its manifest grants |
| the mise helper | `src/sandbox/mise.rs` | the project's approved mise files | nothing past its run |
| a task's cage | `src/sandbox/task.rs` | its parameters | the credentials declared for it |
| a layer's unpack | `src/sandbox/distro/unpack.rs`, `src/sandbox/distro/layers.rs`, `src/sandbox/distro/gzip.rs`, filter `src/sandbox/seccomp/unpack.rs` | one layer of a [`distro`](../configuration/distro) image, as its registry served it | the tree being assembled, the one path it may write |

The proxy, the tap and a layer's unpack are sbx's own binary, started the same way
(`src/sandbox/selfcage.rs`): of the host, the binary, `/usr` and the loader's cache,
read-only, for the tap the two sockets it dials, and for the unpack the tree it writes; no
capability; and a system-call filter that lists what their work calls, where every other
cage gets a list of what it may not.

Some bytes reach your terminal unchanged: the agent's own output, in a foreground session, through a
terminal or in `sbx session logs`. In a session on a terminal sbx reads them too, only to know which
terminal modes to put back. What the egress proxy writes to its standard error is not among them:
the supervisor relays it a line at a time, with control characters, the characters that reorder a
line and the Unicode line and paragraph separators replaced, to the terminal of a foreground session
or to the log of a detached one. What the commands of a `[distro] run` list print while the image is
built is relayed the same way. The capture tap's standard error is a pipe of its own rather than the
session's terminal; when the tap does not come up, what it wrote there is quoted, cleaned the same
way, in the warning that says so. sbx's own diagnostics (the `sbx: …` lines on standard error) quote
values sbx did not write, such as a path the cage chose, a program's error output or a file a
project names; each is printed with its control characters, its characters that reorder a line and
its Unicode line and paragraph separators written as escapes such as `\x1b` or `\u{2028}`. A line
break is kept, so a value that carries one can still start a line of plain text.

## Where each decision is made

| Decision | Made by | Enforced at |
|---|---|---|
| may this config's security fields apply | the trust gate, on file contents | configuration resolution |
| which userland the cage runs on | [`distro`](../configuration/distro), from a trusted layer, or sbx's own store | mount zero, read-only |
| what the cage can see of the host | the mount list in the spec | the sandbox argument list |
| what syscalls are reachable | the mandatory denylist, relaxable only when trusted | the kernel, every launch |
| what the agent may execute | the [`[proc]`](../configuration/proc) posture | a parked syscall, host-side verdict |
| how much it may consume | the [`[limits]`](../configuration/limits) table, over built-in defaults | a cgroup scope, best-effort |
| where the agent may connect | the egress policy | the caged proxy for the cage's own traffic, then the supervisor, which judges the host and port again and checks the address before it dials; the same policy admits a [`tcp://` broker](../configuration/broker#the-honest-limits), which it does not inspect |
| which credential goes where | a host-scoped secret entry | the proxy, on the wire |
| where a secret's value comes from | a scheme, built-in or plugin | the sbx process for `env`, `file` and `sops`, a host-side cage for a plugin |
| what a plugin may touch | its signed manifest, plus your own answer | the resolver's cage |
| what a task may run | the declared command | an ephemeral sibling cage |
| whether you hear about a refusal, or a question that waits | the [`[notify]`](../configuration/notify) policy | the host desktop, or stderr |

Read next: the [security model](security-model) for the threat framing, or the
[enforcement stack](enforcement) for the layers that hold it.

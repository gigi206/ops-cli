//! The on-disk shape of an `sbx` config file and its parse.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The fields a global `sbx.toml` or a project `.sbx.toml` may declare. Every
/// field is optional, and unknown fields are ignored, so a config written for a
/// newer sbx still loads on an older one — the schema is additive, never a hard
/// parse wall a project could trip a command on.
///
/// Fields are split by the trust gate, not by this struct: `timezone` is a *free*
/// field (applied even from an untrusted project),
/// `binds` is a *security* field (honored only from a trusted source). The
/// distinction lives in the loader so the schema stays a plain data shape.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawConfig {
    /// Extra environment variables for the sandbox.
    #[serde(default)]
    pub(crate) env: BTreeMap<String, String>,
    /// Extra host paths to expose inside the sandbox — read-only by default, or read-write
    /// with the table form (see [`RawBind`]).
    #[serde(default)]
    pub(crate) binds: Vec<RawBind>,
    /// Tools to provision into the sandbox, as `name = "<backend>:<locator>"`. The name
    /// is a free label — the merge key across layers and the on-disk root name; the value
    /// carries a mandatory backend prefix (parsed downstream, not here): `nix:<attribute>`
    /// for a nixpkgs attribute provisioned host-side (e.g. `nix:nodejs_20`), `mise:<token>`
    /// for a mise backend equipped in-cage (e.g. `mise:aqua:example/demo-tool`), or `flake:<ref>`
    /// for a flake output built host-side into the shared store like `nix:` (e.g.
    /// `flake:github:owner/repo#attr`).
    ///
    /// A value with no recognized prefix is dropped with a warning — there is no bare form.
    #[serde(default)]
    pub(crate) packages: BTreeMap<String, String>,
    /// Packages whose vendor publishes faster than a freshness delay tolerates, named so their
    /// equip and their roll accept a release with no cooling-off period.
    ///
    /// A package manager may hold a release back until it has been public for a while, which is a
    /// supply-chain protection: an artifact replaced minutes ago has had no time to be noticed. The
    /// protection has a failure mode, and it is silent. A vendor that publishes several times a day
    /// never has a release old enough to clear the delay, so resolution returns *no version at all*
    /// — not a stale one — and the tool can be neither equipped at first launch nor rolled
    /// afterwards. Naming the package here lifts the delay **for that package only**; every other
    /// package keeps it.
    ///
    /// The values are package names as declared in `packages`, not backend locators: the locator is
    /// already written there, and repeating it would let the two drift. A name that matches no
    /// declared package is ignored.
    ///
    /// **A security field**, honored only from a trusted source, and a real trade: it accepts an
    /// artifact this vendor published moments ago. Declare it per package, with the reason, and
    /// never as a blanket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) accepts_fresh_releases: Vec<String>,
    /// What every app launched from this project shares, as an `[apps]` table: the install pools
    /// its apps may read and the rules added to each one's network policy (see [`RawApps`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) apps: Option<RawApps>,
    /// Inline nix flakes, declared as `[flakes.<name>]` tables. Each carries a full `flake.nix`
    /// written directly in the config (the `flake` field, a multiline string) plus an optional
    /// output `attr` (default `"default"`); sbx stages it, binds it read-only into the cage, and
    /// builds `path:<dir>#<attr>` **in-cage** — local content cannot be built host-side, unlike a
    /// remote `flake:` ref — folding it into the same tool set (the name is the merge key and the
    /// on-disk root name). A security field like
    /// `packages` — arbitrary nix build source, honored only from a trusted source. Distinct from
    /// `[packages]` so a bulky multiline flake reads clearly and never trips the TOML rule that
    /// forbids adding scalar keys to a table after one of its subtables is opened.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) flakes: BTreeMap<String, RawInlineFlake>,
    /// What a URI opens with inside the cage, keyed by URI scheme: `[open]` with
    /// `https = ["chromium", …]` for web links, `<app> = { cmd = […], mode = "detach" }` for an
    /// application's own callback scheme (see [`RawOpen`]).
    ///
    /// A hermetic cage has no browser and no desktop, so sbx synthesises a router the cage reaches
    /// as `xdg-open`. Undeclared, that router prints the URI and exits 0, which is enough for a
    /// device-auth flow to continue but opens nothing. This table is what it routes to — and it is
    /// the same table the in-cage portal reads, so a link opened through `org.freedesktop.portal
    /// .OpenURI` and one opened by calling `xdg-open` reach the same handler.
    ///
    /// **A security field**, honored only from a trusted source, and for a reason particular to
    /// this one: the router exists to be the thing an agent cannot substitute. A URI handler runs a
    /// program every time a link is opened, including the sign-in link a *person* clicked — so a
    /// project able to declare one could route that click to a look-alike page and collect
    /// credentials for a service the cage never sees. Honoring this from an untrusted layer would
    /// hand back exactly the substitution the router is placed first on `PATH` to prevent.
    ///
    /// Scheme keys only, never MIME types: this routes links, not files. It carries no per-origin
    /// rule either — which hosts are reachable is `[network]`'s answer, and duplicating it here
    /// would create a second policy to keep in step with the first.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) open: BTreeMap<String, RawOpen>,
    /// Auxiliary processes to start in the cage before the app's command, as `[service.<name>]`
    /// tables (see [`RawService`]). A vector database beside the agent that queries it, a gateway
    /// daemon beside the UI that lists its jobs: today those are a `nohup … &` buried in a `cmd`,
    /// invisible to every inspection verb. Declared here they are named, listed, and switchable.
    ///
    /// **A security field**, honored only from a trusted source, for the plainest of reasons: an
    /// entry runs a program of its choosing at every launch, before anything else. That is the same
    /// grant as `cmd`, which an untrusted project is already refused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) service: BTreeMap<String, RawService>,
    /// Auto-upgrade resolvers for `tarball:resolve` packages, declared as `[tarball.<name>]`
    /// tables. Each pairs with a `[packages]` entry `<name> = "tarball:resolve"` (the opt-in
    /// sentinel) and carries a `resolve` command that prints the newest release's download URL, so
    /// `sbx upgrade` can re-run it and roll the pin forward. A security field like `packages` — it
    /// runs an arbitrary (sandboxed) command host-side, so it is honored only from a trusted source.
    /// Declared as its own table (not folded into `[packages]`) so the command reads clearly and
    /// never trips the TOML rule that forbids adding scalar keys to a table after one of its
    /// subtables is opened.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) tarball: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers for `deb:resolve` packages, declared as `[deb.<name>]` tables — the
    /// exact `deb:` analogue of [`tarball`](Self::tarball). Each pairs with a `[packages]` entry
    /// `<name> = "deb:resolve"` and carries a `resolve` command that prints the newest release's
    /// `.deb` download URL, so `sbx upgrade` can re-run it and roll the pin forward. A security field
    /// (it runs an arbitrary sandboxed command host-side), honored only from a trusted source.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) deb: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers for `appimage:resolve` packages, declared as `[appimage.<name>]` tables
    /// — the exact `appimage:` analogue of [`tarball`](Self::tarball). Each pairs with a `[packages]`
    /// entry `<name> = "appimage:resolve"` and carries a `resolve` command that prints the newest
    /// release's `.AppImage` download URL, so `sbx upgrade` can re-run it and roll the pin forward. A
    /// security field (it runs an arbitrary sandboxed command host-side), honored only from a trusted
    /// source.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) appimage: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers for `binary:resolve` packages, declared as `[binary.<name>]` tables —
    /// the exact `binary:` analogue of [`tarball`](Self::tarball). Each pairs with a `[packages]`
    /// entry `<name> = "binary:resolve"` and carries a `resolve` command that prints the newest
    /// build's download URL. It matters more here than for the archive backends: a bare program's
    /// URL is version-stamped by construction, so this table is how such a package rolls at all. A
    /// security field (it runs an arbitrary sandboxed command host-side), honored only from a
    /// trusted source.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) binary: BTreeMap<String, RawResolve>,
    /// Override the nixpkgs reference the tools resolve against: a branch/channel
    /// (`nixos-23.11`) or a 40-hex revision under `NixOS/nixpkgs`. A security field
    /// — honored from the global config or a trusted project, ignored from an
    /// untrusted one (the source is a supply-chain-relevant choice).
    pub(crate) nixpkgs: Option<String>,
    /// The distribution userland the cage runs on, in place of the hermetic nix one: a prefixed
    /// locator naming a prebuilt root filesystem (`oci:<registry>/<repository>:<tag>`, or
    /// `@sha256:<digest>` for an image the registry cannot move). Unset — the ordinary case —
    /// leaves the cage on sbx's own hermetic nix userland.
    ///
    /// A security field, honored from the global config or a trusted project and ignored from an
    /// untrusted one: the root filesystem supplies every program the cage runs, which is the
    /// broadest supply-chain choice a config can express.
    ///
    /// The prefix is mandatory, as it is for every `[packages]` backend, so a second image source
    /// is additive and leaves a value written for the first one meaning exactly what it did.
    ///
    /// The table form adds `auth`, for a registry that will not serve the image anonymously.
    pub(crate) distro: Option<DistroField>,
    /// The `[mise]` table: which build of the mise engine provisions the cage's tools.
    pub(crate) mise: Option<RawMise>,
    /// The project's mise files read beside the fixed names, as paths relative to the project
    /// (`mise_files = ["mise.dev.toml"]`). Covered by the project's trust like the fixed names,
    /// read-only in its cage, and the only other files its cage's mise reads. Read from a project's
    /// `.sbx.toml` alone, and from its raw bytes, by [`crate::trust::declared_mise_files`], for
    /// everything that decides what is read. The field is here so the key is a known one, a value
    /// of another type is named, and a config that cannot carry it is told so; the load also uses
    /// the names written here to keep a listed file out of its warning about the files mise is
    /// kept off, since such an entry is named on its own account.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mise_files: Vec<String>,
    /// The sandbox's network posture. Either a simple string — `"none"` (a fresh, empty
    /// network namespace), `"shared"` (the host network), `"deny"`
    /// (filtered egress, deny-by-default — only the built-in hosts reach, and the posture a config
    /// that names none falls back to), or `"allow"`
    /// (filtered egress, allow-by-default — a denylist, every public host reaches except the
    /// carve-outs), or `"ask"` (filtered egress, park-and-confirm — an undecided host blocks until
    /// you answer) — or a table that adds the `allow`/`deny` carve-out lists to a
    /// `deny`/`allow`/`ask` mode. A table may **omit** `mode` to inherit it from the parent config
    /// layer (an app takes the baseline's, a project takes the global's) while keeping its own
    /// rules — see [`NetworkTable::mode`]. A security field: honored from the global config or a
    /// trusted project, ignored from an untrusted one, since narrowing or widening the network is a
    /// confidentiality choice an untrusted project may not make.
    pub(crate) network: Option<NetworkField>,
    /// The process/exec observation-and-enforcement posture. Either a bare mode string — `"off"`
    /// (the default), `"observe"` (capture spawns via a `/proc` poll, no blocking), `"enforce"`
    /// (block `deny` exec targets before the syscall runs, allow everything else — a denylist), or
    /// `"ask"` (block `deny`, allow `allow`, park an unmatched target for a live `sbx proc allow`/
    /// `deny`) — or a table adding the `allow`/`deny` exec-target lists. A security field: honored
    /// from the global config or a trusted project, ignored from an untrusted one — an untrusted
    /// project may neither forge nor loosen the enforcement of its own agent.
    pub(crate) proc: Option<ProcField>,
    /// Which refusals, and which questions waiting for an answer, sbx announces to the person running
    /// it, and how often. Either a bare mode
    /// string — `"off"`, `"once"` (the first of each distinct problem), or `"always"` (the default:
    /// every occurrence, a repeat revising the notification already on screen) —
    /// or a table adding `events`, which narrows the set (a list) or sets a mode per event (a table).
    /// The event names are the config sections that govern each refusal, `network`, `proc`,
    /// `ssh_agent`, `task`, `trust`; and `ask`, for a request or a program that `mode = "ask"` holds.
    ///
    /// A security field: honored from the global config or a trusted project, ignored from an
    /// untrusted one. A refusal notification is the one signal that a config's own restrictions are
    /// biting, so a `.sbx.toml` able to silence it could hide exactly what the boundary was built to
    /// surface — and would do so from the side the boundary exists to contain.
    pub(crate) notify: Option<NotifyField>,
    /// The sandbox's GUI posture: `"none"` (the default — no display access), `"offscreen"`
    /// (provision the fonts and — under a filtering egress posture — the NSS CA import a browser
    /// engine needs to render and to trust the proxy, without exposing any display), or
    /// `"wayland"` (all of that, plus bind the host's Wayland compositor socket read-only so a
    /// graphical app can map a window). A security field — honored from the global config or a
    /// trusted project, ignored from an untrusted one: exposing a compositor socket is a
    /// confidentiality and integrity choice (clipboard access, and on some compositors screen
    /// capture or input injection) an untrusted project may not make. `"offscreen"` grants no
    /// host access at all, but rides the same gate so the postures stay one ordered field.
    ///
    /// X11 is deliberately never offered — an X client can snoop and drive every other window,
    /// which Wayland's per-client isolation prevents on a well-behaved compositor.
    pub(crate) gui: Option<String>,
    /// The IANA zone the cage's clock reads in, e.g. `timezone = "Europe/Paris"`. A cage always
    /// carries the zone database and an `/etc/localtime`; unset, that link names `UTC`, which is a
    /// real answer disclosing nothing about where the host is. This names a different one.
    ///
    /// **Not a security field**, and the reason is worth stating rather than assuming: the value
    /// travels one way. It tells the cage what to display; it reads nothing from the host, so no
    /// layer can learn the host's zone by setting it, and it names no program and no file.
    ///
    /// A zone is a **baseline** choice, like `[network] stats`: it belongs to the machine and the
    /// person, not to an app, so there is no per-app override and a shipped app profile cannot
    /// declare one (it does not know where its user is). A name the provisioned database does not
    /// carry falls back to `UTC` with a warning rather than failing the launch.
    pub(crate) timezone: Option<String>,
    /// Whether a package source may be fetched over plaintext `http://`
    /// (`allow_insecure_http = true`). Unset, every backend that fetches an artefact requires
    /// `https://`: `deb:`, `appimage:`, `tarball:`, `binary:`, the `apt:` index a `deb:` locator
    /// tracks, and a remote `flake:` reference, which is refused over `git://` as well and may take
    /// `ssh`. Set, all six accept plaintext — one switch, because the property it names belongs to
    /// the network the host sits on, not to a backend.
    ///
    /// It exists for the one case the refusal cannot serve: an internal server that publishes over
    /// http. Nothing in the shipped catalogue uses it, and nothing should — a public vendor URL has
    /// no reason to be plaintext.
    ///
    /// **What would take it back out**, written here because this repository argues its refusals and
    /// almost never its acceptances, and a field that arrives with no exit condition never leaves.
    /// Two triggers, either one sufficient. *(a)* Artefact signature verification lands for the
    /// prebuilt backends: once a source authenticates itself, the transport stops being what proves
    /// anything, and the honest control becomes per-source ("this one is signed by that key") rather
    /// than one machine-wide switch that says only "check nothing here". *(b)* A shipped profile
    /// sets it. That would mean the default is wrong for a case the catalogue actually serves, and
    /// the switch has become a workaround standing in for a fix — the guard
    /// `every_shipped_app_profile_is_in_the_catalogue` will not catch that, so it is a thing to look
    /// for by hand when a profile is added.
    ///
    /// **A security field**, honored from the global config, an imported app profile (both trusted
    /// by location) or a trusted project, ignored from an untrusted one. What it gives up is what
    /// TLS was giving: an artefact fetched over http can be replaced in flight by anyone on the
    /// path, and the replacement is what gets pinned, unpacked and put on the cage's PATH. The
    /// content hash still pins whatever arrived first — it binds the pin to one artefact, it does
    /// not tell you that artefact is the vendor's.
    pub(crate) allow_insecure_http: Option<bool>,
    /// Whether to open hardware-accelerated GPU rendering for the cage (`gpu = true`). sbx
    /// provisions mesa's DRI drivers into its own store and points the cage's libgbm/libEGL at
    /// them, grants the render node(s) under `/dev/dri`, and read-only-binds the minimal `/sys`
    /// DRM subtree the driver reads to enumerate the device. A security field — honored from the
    /// global config or a trusted project, ignored from an untrusted one: a render node and the
    /// `/sys` device tree widen the kernel attack surface (a GPU-driver bug becomes reachable
    /// from the cage), a choice an untrusted project may not make. Covers mesa-supported GPUs
    /// (Intel/AMD/nouveau) from sbx's own store, and NVIDIA's proprietary userspace from the
    /// host, which is where it has to come from: it is version-locked to the host's kernel
    /// module and so cannot be provisioned hermetically. That bridge serves compute and
    /// offscreen rendering; on a hybrid host a windowed client still renders on the integrated
    /// GPU, as it does outside a cage. Most useful together with `gui = "wayland"`, though a
    /// compute-only launch under `gui = "none"` gets the devices and libraries just the same.
    pub(crate) gpu: Option<bool>,
    /// Whether to open audio (microphone + playback) for the cage (`audio = true`). sbx provisions
    /// the PulseAudio client library into its own store and puts it on the app's loader path, and
    /// binds the host PulseAudio socket (`$XDG_RUNTIME_DIR/pulse/native`, which a PipeWire host
    /// exposes via `pipewire-pulse`) into the cage. A security field — honored from the global
    /// config or a trusted project, ignored from an untrusted one: the PulseAudio bus is not
    /// per-client isolated, so a connected client can capture the microphone and every `.monitor`
    /// source (record whatever is playing on the host), a capability an untrusted project may not
    /// grant itself. Most useful together with `gui = "wayland"`.
    pub(crate) audio: Option<bool>,
    /// Whether to give the cage a **private in-cage desktop portal** (`dbus = true`). sbx stands up
    /// a private D-Bus session bus inside the cage carrying its own `xdg-desktop-portal` with the GTK
    /// backend, so a Chromium/Electron app's file chooser renders **inside** the cage (seeing only
    /// the cage filesystem), the host light/dark theme is seeded at launch and followed live, and
    /// desktop notifications are relayed to the host. A security field — honored from the global
    /// config or a trusted project, ignored from an untrusted one: standing up an in-cage portal is a
    /// choice an untrusted project may not make. The private bus touches no host socket, so it is
    /// unaffected by the network posture. Requires `gui = "wayland"` (the GTK backend needs the
    /// compositor to render).
    pub(crate) dbus: Option<bool>,
    /// Host loopback TCP ports to forward from the host into the cage — a list of entries, each
    /// a bare port (`forward = [1455]`) or a `"host:cage"` remap (`forward = ["9200:9119"]`).
    ///
    /// The host side is bound on `127.0.0.1` and bridged, through a bound Unix socket, to the
    /// cage's own loopback at the cage side, so a host process (a browser chasing an OAuth
    /// `localhost:<port>` callback, or a dev opening a cage-run dev server) can reach a service
    /// the agent started inside the empty-netns cage. A bare port means both sides are that port.
    /// A security field — honored from the global config or a trusted project, ignored from an
    /// untrusted one: opening a host port is a deliberate inbound hole, a choice an untrusted
    /// project may not make. A host port already in use fails the launch closed — sbx does not
    /// pick an ephemeral substitute, because nothing tells it what the caller published. To move
    /// off a taken host port, say so: that is what the remap form is for. Loopback-only — never
    /// the host's external interfaces.
    pub(crate) forward: Option<Vec<RawForward>>,
    /// Credentials the egress proxy injects into matching outbound requests, declared
    /// as the `[secret]` section — a table keyed by destination host. A security field:
    /// honored from the global config or a trusted project, ignored from an untrusted one,
    /// and only effective under a network allowlist — the filtering proxy is what performs
    /// the injection, so the plaintext never enters the cage.
    pub(crate) secret: Option<RawSecretSection>,
    /// Declared operations, the `[task]` section: named fixed commands sbx runs in an ephemeral
    /// sibling cage with a credential the caller never holds. A security field — honored from the
    /// global config or a trusted project, ignored from an untrusted one: a task is a program sbx
    /// runs on a caller's behalf with a credential attached, which an untrusted project may neither
    /// declare nor loosen.
    pub(crate) task: Option<RawTaskSection>,
    /// Named application launch profiles, declared as `[app.<name>]` tables. Each is an
    /// overlay over the sandbox baseline — a command to run plus the extra tools,
    /// environment, binds, network posture, and credentials that app needs. The overlay's
    /// fields are gated exactly like the baseline (the security ones honored only from a
    /// trusted source), then merged onto the baseline by `sbx app <name>`.
    #[serde(default)]
    pub(crate) app: BTreeMap<String, RawApp>,
    /// Per-plugin settings for the installed resolver plugins, as `[plugin.<name>]` tables.
    ///
    /// A plugin manifest says what a resolver *needs* — the host tools it runs, the variables it
    /// reads. Where those come from is a property of the machine, not of the plugin, so it is
    /// declared here instead: the host answers what the plugin asks. A manifest deliberately
    /// cannot answer for itself, which is what keeps installing a third-party plugin from
    /// becoming permission to provision software on this host.
    ///
    /// A security field, gated like `[packages]`: honored from the global config or a trusted
    /// project, dropped from an untrusted one. It can cause a build and set the environment of a
    /// binary that runs host-side on the plaintext path.
    #[serde(default)]
    pub(crate) plugin: BTreeMap<String, RawPluginConfig>,
    /// Which installed broker plugins stand in front of a host resource for this cage, as
    /// `[broker.<name>]` tables, keyed by the plugin's name.
    ///
    /// Split deliberately across the layers, and the split is the security property: `socket`
    /// names the **host resource**, which is a fact about this machine, and is read from the
    /// global config only. `allow` is the **policy**, which is a fact about the work, and a
    /// trusted project may set it. A manifest names neither: a plugin that could choose the socket
    /// it stands in front of would be choosing the hole it is compared against.
    #[serde(default)]
    pub(crate) broker: BTreeMap<String, RawBrokerConfig>,
    /// Resource limits for the cage's cgroup scope (anti-DoS), overriding sbx's built-in
    /// defaults. A security field — honored from the global config or a trusted project,
    /// ignored from an untrusted one: loosening a limit (a higher `tasks_max`, an unbounded
    /// memory ceiling) reduces the anti-DoS protection, a choice an untrusted project may not
    /// make. Each field is independent and falls back to the default when unset.
    pub(crate) limits: Option<RawLimits>,
    /// A trusted relaxation of the cage's mandatory seccomp syscall denylist, declared as the
    /// `[seccomp]` table. A security field — honored from the global config or a trusted project,
    /// ignored from an untrusted one: re-permitting a denied syscall reduces the kernel-attack-
    /// surface control, a choice an untrusted project may not make. Empty or absent leaves the full
    /// mandatory denylist.
    pub(crate) seccomp: Option<RawSeccomp>,
    /// A trusted grant of host device nodes into the cage, declared as the `[devices]` table. A
    /// security field — honored from the global config or a trusted project, ignored from an
    /// untrusted one: a real device node widens the kernel attack surface (a device-driver bug
    /// becomes reachable from the cage), a choice an untrusted project may not make. Empty or absent
    /// leaves the cage's minimal `/dev` (null/zero/urandom/tty…) with no host devices.
    pub(crate) devices: Option<RawDevices>,
    /// A trusted grant of ssh-agent keys into the cage, declared as the `[ssh_agent]` table. A
    /// security field — honored from the global config or a trusted project, ignored from an
    /// untrusted one: a key the cage can sign with authenticates as the user everywhere that key is
    /// trusted, a choice an untrusted project may not make. Empty or absent leaves the cage with no
    /// agent at all.
    pub(crate) ssh_agent: Option<RawSshAgent>,
    /// Paths of the project tree the cage may not read (`deny`) or may not write (`readonly`),
    /// declared as the `[fs]` table. Unlike every other security field this one only ever
    /// *subtracts* access, so it is honored from any source — an untrusted project closing its own
    /// files off is not a capability it could abuse. Empty or absent leaves the project tree as the
    /// launch mounts it.
    pub(crate) fs: Option<RawFs>,
    /// How short a credential may be and still be scanned for, declared as the `[redact]` table. A
    /// security field — honored from the global config or a trusted project, ignored from an
    /// untrusted one: raising the floor drops credentials out of the leak tripwires, a choice an
    /// untrusted project may not make. Absent leaves the built-in floor.
    pub(crate) redact: Option<RawRedact>,
    /// Whether the observation lenses keep a record of this session, declared as the `[observe]`
    /// table. A security field — honored from the global config or a trusted project, ignored from
    /// an untrusted one. Absent means off, which is the shape every lens had before the table
    /// existed: memory for the session, and nothing after it.
    pub(crate) observe: Option<RawObserve>,
    /// Reusable tool bundles, `[bundle.<name>]` — everything one tool needs to be *installed* and
    /// to *reach its own services*, declared once and folded into any app that names it in `use`.
    /// A bundle is the map-side companion of a `[network.groups]` group: a group factors out egress
    /// entries, which are list items a `@<name>` reference can expand into, while `packages`/`env`
    /// are maps with no slot for such a reference. Bundles are a security-relevant input (they add
    /// tools, environment, egress rules, and credentials), so they are honored only from the global
    /// config (trusted by location); a project's `[bundle]` is ignored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) bundle: BTreeMap<String, RawBundle>,
    /// The egress groups declared under `net-groups/`, one file per group, keyed by file name.
    ///
    /// Not a TOML field — it is filled after the parse, by the one reader that walks that directory
    /// — because a group is declared in its own file and an inline `[network.groups]` in the global
    /// config is ignored. It is a field of its own rather than an injection into `[network]`:
    /// synthesizing that table to carry them would move the global posture's provenance off the
    /// built-in default, and a directory of groups says nothing about the posture.
    #[serde(skip)]
    pub(crate) net_group_files: BTreeMap<String, RawGroupFile>,
    /// Every top-level key sbx does not know. Unknown keys stay **ignored** — that is what lets a
    /// config written for a newer sbx load on an older one — but a misspelled `memory_maxx` and a
    /// field from next year's release are indistinguishable in silence, and only one of them is
    /// harmless. Kept so the loader can say what it passed over. See [`RawIgnored`].
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[apps]` table: settings that apply to every app launched from the project, whichever its
/// profile. Read from a trusted project only, never from the global config: each of them is about
/// *these* apps in *this* project.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawApps {
    /// Egress rules added to every app's own posture, as `[apps.network]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network: Option<RawAppsNetwork>,
    /// `share_install_pools`: whether the apps of this project may read each other's installed mise tools.
    ///
    /// A global app equips what the project's own mise file declares into a pool under this
    /// project's tree, keyed by app, so two apps in one project install the same tool twice. Set
    /// here, each app's pool joins the read-only fallback list of the others, so the second app
    /// finds what the first installed instead of fetching it again. The pools stay separate and
    /// each app still writes only its own; what changes is what it may read.
    ///
    /// An app's own tools win: its pool and its home are searched before any neighbour's, and a
    /// version it holds itself is the one it resolves. What a neighbour supplies is a version the
    /// app has nowhere else.
    ///
    /// **A security field**, honored only from a trusted project, and never from the global config
    /// — the grant is about *these* apps in *this* project, and a machine-wide default would open
    /// it for projects that never asked. What it gives up is that a tool one app installed becomes
    /// a tool another app can run: an app that equips the version a second app is about to ask for
    /// gets its copy run instead. The project's `/nix` store is already shared this way (see the
    /// security model); this extends the same shape to the backends that never touch the store.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) share_install_pools: bool,
    /// `read_project_pool`: lets the project's global apps read, read-only and last, the mise pool
    /// `sbx run` fills: the project's own tools, fetched under the project's `[network]`, which an
    /// app's posture replaces. An app whose egress refuses those tools' hosts finds them there
    /// instead of failing to fetch them at every launch.
    ///
    /// **On by default for a trusted project**: absent, a trusted project grants it, and `false`
    /// withdraws it. Every project with a mise file needs it as soon as an app's egress is narrower
    /// than the project's, and the reading opens nothing a cage of the project could not already
    /// do: the project's `/nix` store, which every cage of the project writes and every app of it
    /// runs from, makes the project the unit of isolation (see the security model). The pool lies
    /// inside a home that shell's cage writes, so it is mounted only from a descriptor the launch
    /// held with every link refused, and not at all on a bubblewrap without `--bind-fd`.
    ///
    /// **A security field** all the same: never granted by an untrusted project, whose explicit
    /// `true` is refused with the reason, and never read from the global config, for the reason
    /// [`Self::share_install_pools`] gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_project_pool: Option<bool>,
    /// Every key of this table sbx does not know, kept so the loader names it.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[apps.network]` table: `allow`, `deny` and `mute` entries appended to the network policy
/// of every app launched from the project, on top of its profile and of the project's own
/// `[app.<name>.network]` for it.
///
/// An addition, never a posture: it carries no `mode`, and an app whose posture carries no rules
/// (`network = "none"` or `"shared"`) is left exactly as it is, so a rule written here can neither
/// open an app that reaches nothing nor narrow one that reaches everything. The entries take the
/// grammar of a `[network]` table, `@group` references included.
///
/// **A security field**, honored only from a trusted project and never from the global config: a
/// rule written once reaches every app, those that hold credentials among them, so it belongs to
/// the project that asks for it.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawAppsNetwork {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mute: Vec<String>,
    /// Every key of this table sbx does not know, a `mode` among them, kept so the loader names it.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// A `[bundle.<name>]` table: what one tool needs to be installed and to reach its own services.
///
/// The field set is the whole design. A bundle carries the tool (`packages` and the resolver
/// tables that pair with them), the configuration it reads (`env`), the egress it needs
/// (`allow`/`deny`/`mute`), and the credential it authenticates with (`secret`) — and **nothing
/// about the shape of the cage**. There is deliberately no `cmd` (an app's command is its own
/// identity, and inheriting one would be an integrity hijack) and no `contract` (an option of that
/// command, so shared by apps that run different programs it would reach the wrong one), no `binds`/`forward`/`devices`/
/// `ssh_agent`/`seccomp`/`limits` (host exposure and kernel surface stay declared where they are
/// granted), and
/// none of the posture scalars (`network.mode`, `gui`, `gpu`, `audio`, `dbus`, `proc`,
/// `home_scope`) — a bundle that silently switched on a microphone because the tool it packages
/// can use one is exactly the surprise this shape rules out. So using a bundle can add a tool, its
/// environment, its egress and its credential; it can never widen what the cage exposes of the
/// host.
///
/// It may carry the one-time step that finishes an install ([`RawBundle::provision`]) but never
/// the command an app launches: `provision` runs before that command and cannot replace it.
///
/// A bundle may not name another bundle: there is no `use` field here, so nesting — and with it
/// any cycle — is impossible by construction, the same way a `[network.groups]` entry may not be a
/// `@other` reference. Its `allow`/`deny`/`mute` entries *may* be `@group` references, because
/// those are reference sites like an app's own lists: the bundle is folded into the app before
/// classification, so the group expansion still runs exactly once.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawBundle {
    /// Tools this bundle provisions, `name = "<backend>:<locator>"` — the same backend-prefixed
    /// form as [`RawConfig::packages`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) packages: BTreeMap<String, String>,
    /// Packages of this bundle whose vendor publishes faster than a freshness delay tolerates, so a
    /// consuming app's cage accepts a release with no cooling-off period for them. Same meaning,
    /// gating and trade as [`RawConfig::accepts_fresh_releases`]; unioned onto the app's own list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) accepts_fresh_releases: Vec<String>,
    /// Environment this bundle's tool reads (its configuration, telemetry opt-outs, …).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) env: BTreeMap<String, String>,
    /// Egress entries the tool needs, unioned onto the app's `allow` list. Same grammar as
    /// [`NetworkTable::allow`], `@group` references included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allow: Vec<String>,
    /// Egress entries to refuse, unioned onto the app's `deny` list (deny always wins).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny: Vec<String>,
    /// Refusals to keep out of the default egress log, unioned onto the app's `mute` list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mute: Vec<String>,
    /// Hosts of this tool that are one service for a credential it obtains by its own sign-in —
    /// same shape and meaning as [`NetworkTable::shared_credential`], unioned onto the app's own
    /// groups. The bundle is where a service's hosts are already enumerated, so it is where the
    /// statement that some of them share a credential belongs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) shared_credential: Vec<Vec<String>>,
    /// Destinations of this tool reserved for the programs that need them — same shape and meaning
    /// as [`NetworkTable::reserve`], folded under the app's own reservations (the app's entry wins
    /// on a key). The bundle knows which of a tool's hosts only its own binary talks to.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) reserve: BTreeMap<String, RawReserve>,
    /// Credentials the egress proxy injects for this tool, host-side. Same shape and effect as an
    /// app's `[secret]` section — effective only under a network allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) secret: Option<RawSecretSection>,
    /// The one-time step that finishes installing this tool, as an argv — a vendor postinstall
    /// mise's `--ignore-scripts` skips, a native addon with no prebuilt binary, a source build.
    ///
    /// It exists because a bundle carries what a tool *needs* but could not carry the *act* of
    /// installing when that act is a command, which left a consuming app with a package it cannot
    /// start and an install step to hand-copy — the drift a bundle exists to remove.
    ///
    /// **Not a second [`RawApp::cmd`].** It never replaces the app's command: an app's command is
    /// its identity, and inheriting one from a shared artifact would be an integrity hijack. It
    /// runs BEFORE that command, in the same cage, under the same posture and allowlist, with no
    /// privilege the launch does not already have — so a step that downloads needs its host in this
    /// bundle's own `allow`, visible rather than implied.
    ///
    /// Bundle-only: an app writes its own `cmd`, and a second way to say the same thing would be
    /// one too many.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) provision: Option<RawCmd>,
    /// Declared operations this bundle contributes, `[bundle.<name>.task.<task>]`. Folded into any
    /// app that names the bundle in `use`, like its packages and credentials — a tool that ships a
    /// brokered operation carries it with the rest of what it needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) task: Option<RawTaskSection>,
    /// Inline nix flakes this bundle's packages refer to, `[bundle.<name>.flakes.<tool>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) flakes: BTreeMap<String, RawInlineFlake>,
    /// URI handlers this bundle's tool needs, `[bundle.<name>.open]`, unioned into any app that
    /// names the bundle (the app's own entry wins on a scheme). It belongs with the bundle for the
    /// same reason its packages and hosts do: a tool's callback scheme — the `<tool>://` URI its
    /// provider redirects to after a sign-in — is a property of the tool, tracked upstream, not a
    /// preference of whoever runs it, and a hand-copy of it falls behind the tool exactly like a
    /// hand-copied host list does.
    ///
    /// It stays inside the rule that governs everything else here: a bundle may add a tool, its
    /// environment, its egress and its credential, and may never widen what the cage exposes of the
    /// host. A handler widens nothing — the program it names runs in the cage, under the same
    /// posture as the rest, and reaches only what `[network]` already allows.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) open: BTreeMap<String, RawOpen>,
    /// Auxiliary processes this bundle's tool needs beside it, `[bundle.<name>.service.<svc>]`.
    /// Same shape and gating as the baseline `service` (see [`RawConfig::service`]). A daemon a tool
    /// cannot work without belongs here rather than in each app that uses the tool, for the reason
    /// that governs the whole table: a hand-copy of a tool's requirements falls behind the tool.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) service: BTreeMap<String, RawService>,
    /// Auto-upgrade resolvers pairing with this bundle's `tarball:resolve` packages.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) tarball: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers pairing with this bundle's `deb:resolve` packages.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) deb: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers pairing with this bundle's `appimage:resolve` packages.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) appimage: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers pairing with this bundle's `binary:resolve` packages.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) binary: BTreeMap<String, RawResolve>,
    /// Every key of this bundle sbx does not know, kept for the reason [`RawApp::rest`] gives and
    /// sharpened by this table's own doc: a bundle deliberately carries no `cmd` and no posture. A
    /// `cmd` or a `gui` written here is exactly the mistake the design invites, and it used to be
    /// indistinguishable from not writing one.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One `forward` entry: a bare port number (the host and cage sides are both that port) or a
/// `"host:cage"` string that moves the host side while leaving the caged service where it listens.
/// An untagged enum so both forms coexist in one array — `forward = [1455, "9200:9119"]` — keeping
/// the common same-port case a bare integer, the same string-or-richer shape as [`RawBind`].
///
/// The remap form exists for one situation, and it is the common one for a dev server: the cage
/// port is decided by the app (its `--port` flag, its default), while the host port is decided by
/// whatever else is already running on your machine. Welding them together meant a host collision
/// could only be resolved by editing the profile; splitting them means it is resolved by the
/// one-shot override, which is what an override is for.
///
/// **Neither form is range-checked here**, and both are parsed downstream, for one reason: a value
/// this layer refuses fails the untagged-enum parse and drops the *whole* config layer (env,
/// packages, apps and all) with a warning about a port. That is the same reason
/// [`RawBindTable::path`] is optional at this layer — and the integer form had it only for the
/// string half, so `forward = [70000]`, a port typed with one digit too many, took the config down
/// with it while `forward = ["70000:80"]` beside it was skipped with a per-entry warning.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawForward {
    /// A bare port: bound on the host and reached in the cage at that same port. Held as an `i64`
    /// so that anything TOML accepts as an integer reaches the downstream check, which names the
    /// entry rather than failing the layer.
    Port(i64),
    /// A `"host:cage"` pair. Parsed downstream, so a malformed string warns rather than failing
    /// the layer.
    Remap(String),
}

/// One `binds` entry: a bare path string (bound **read-only**, the default) or a table
/// `{ path = "...", mode = "rw" }` that marks the bind **read-write**. An untagged enum so
/// both forms coexist in one array — `binds = ["/ro/path", { path = "/rw/path", mode = "rw" }]`
/// — keeping the common read-only case a bare string, matching the string-or-table shape of
/// `cmd`/`network`. On serialize a read-only bind written as a bare string round-trips as
/// itself (the minimal, canonical form), a table form round-trips as a table.
///
/// `binds` is a security field either way (honored only from a trusted source): a read-only
/// bind exposes the path's contents, a read-write one additionally lets the cage write through
/// to the host path. An untrusted project gets no bind at all, so it can never obtain a
/// writable one.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawBind {
    /// A bare path: bound read-only.
    Path(String),
    /// A table: an explicit `path` plus an optional `mode` (`"ro"` default | `"rw"`).
    Detailed(RawBindTable),
}

/// The table form of a `binds` entry: `{ path = "...", mode = "ro" | "rw" }`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawBindTable {
    /// The host path to bind (absolute; validated downstream, like a bare-string bind). Optional
    /// at the parse layer so a table missing its `path` — a typo, or the tell-tale of a
    /// wrongly-authored entry — is skipped with a per-entry warning downstream rather than failing
    /// the untagged-enum parse and dropping the *whole* config layer (env, packages, apps and all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
    /// `"ro"` (the default) or `"rw"`. An unrecognized value is treated as read-only — the
    /// fail-closed direction for a security field — with a warning, downstream. Absent means
    /// read-only. Omitted on serialize when unset, so a plain read-only table stays minimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[limits]` table: optional overrides for the cage's cgroup resource limits.
///
/// `memory_high` is the throttle threshold, `memory_max` the hard ceiling — each a systemd
/// memory value (a percentage like `"80%"`, a byte quantity like `"16G"`, or `"infinity"`);
/// `tasks_max` is the process/thread cap (a count like `8192`, or `"infinity"`). Each value's
/// syntax is validated downstream against exactly what systemd accepts, so a malformed one is
/// dropped with a warning rather than reaching `systemd-run` and failing the launch.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawLimits {
    pub(crate) memory_high: Option<RawLimit>,
    pub(crate) memory_max: Option<RawLimit>,
    pub(crate) tasks_max: Option<RawLimit>,
    /// Unknown keys in this table, kept so they can be reported. A misspelled limit is the sharpest
    /// case of the silence: the ceiling the author asked for is simply not in effect.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One resource-limit value as declared: a bare number — a byte count for memory, a task count
/// for tasks — or a string (`"80%"`, `"16G"`, `"infinity"`). An untagged enum so both TOML forms
/// parse: a natural `tasks_max = 8192` and a `memory_max = "80%"` both load, rather than a type
/// mismatch failing the whole config. A bare number is taken verbatim (bytes for memory, a count
/// for tasks); a percentage or a suffixed size must be quoted. A number with a decimal point is
/// read too, as the text it is written as, so that `memory_max = 0.8` is one field refused by name
/// rather than the file.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawLimit {
    /// A bare number: a byte count (memory) or a task count (tasks). Held as an `i64` — like
    /// [`RawForward::Port`] and for the same reason: a `u64` variant refuses a negative integer at
    /// the *parse* layer, and since this is an untagged enum whose other variant is a string, a
    /// `tasks_max = -1` then failed the whole file instead of the one field. Signed values are
    /// refused downstream by the systemd-grammar checks, which name the limit and fall back to its
    /// default.
    Number(i64),
    /// A string form: a percentage (`"80%"`), a suffixed byte size (`"16G"`), or `"infinity"`.
    Text(#[serde(deserialize_with = "text_or_decimal")] String),
}

/// A string, or a number with a decimal point as the text it is written as.
fn text_or_decimal<'de, D: serde::Deserializer<'de>>(from: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Text(String),
        Decimal(f64),
    }
    Ok(match Written::deserialize(from)? {
        Written::Text(text) => text,
        Written::Decimal(number) => number.to_string(),
    })
}

impl RawLimit {
    /// The value as the string token systemd's `-p KEY=VALUE` receives: a number renders as its
    /// decimal form, a string is taken verbatim (and validated downstream before it is used).
    pub(crate) fn as_token(&self) -> String {
        match self {
            RawLimit::Number(n) => n.to_string(),
            RawLimit::Text(s) => s.clone(),
        }
    }
}

/// The `[seccomp]` table: a trusted relaxation of the cage's mandatory syscall denylist. `allow`
/// lists syscalls (or argument-filtered sub-rules) to re-permit — a bare name lifts the whole
/// syscall (`ptrace`, `unshare`, `mount`), while `clone`/`ioctl`/`socket` (the three
/// argument-filtered entries) also accept a `:selector` (`clone:newns`, `ioctl:tioclinux`,
/// `socket:vsock`) that lifts only that sub-rule. Each string may itself be a comma-separated list (`"ptrace,unshare"`), split downstream.
/// A malformed or unknown entry is dropped with a warning (fail-closed); an entry that reopens a
/// real escape surface is accepted with a caution. Empty or absent leaves the full mandatory denylist.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawSeccomp {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allow: Vec<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[devices]` table: a trusted grant of host device nodes into the cage. Each `allow` entry is
/// an absolute path under `/dev/` — a single device node (`/dev/kvm`, `/dev/net/tun`, `/dev/fuse`)
/// or a directory of them (`/dev/dri` for a GPU). The cage's default `/dev` is a minimal, hostless
/// tree (null/zero/urandom/tty…); an allowed path is bound over it with device access, so the tool
/// reaches the real host device. A malformed entry (not absolute, not under `/dev/`, or containing a
/// `..` component) is dropped with a warning (fail-closed); a device absent on the host is skipped at
/// launch, not fatal. Empty or absent leaves the minimal `/dev`.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawDevices {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allow: Vec<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[fs]` table: parts of the project tree closed off inside the cage.
///
/// Each entry is a path **relative to the project root**, and the two lists differ in what they
/// close: a `deny` entry becomes unreadable (its *name* stays visible, so nothing about the
/// project's shape changes) while a `readonly` entry stays readable and refuses writes. Both are
/// applied by mounting over the path inside the cage, so the host file is never touched and the
/// rest of the tree stays writable.
///
/// The grammar is deliberately narrow, because the cost of matching a pattern is paid by walking
/// the project: the first component must be literal (no leading `*`), a `*` may appear only in the
/// last component, and `**` is refused outright. A trailing `/` says the entry is a directory. An
/// entry matching nothing is a warning, never a failed launch.
///
/// This is a **reduction of exposure**, not a boundary of the same class as `[network] deny`. What
/// it does not cover is named in the guide: a second hard link to the same file, a file that
/// appears mid-session outside a denied *directory*, and a path nobody thought to list.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawFs {
    /// Project paths the cage may not read. The name stays visible; opening it is refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny: Vec<String>,
    /// Project paths the cage may read but not write, in an otherwise writable tree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) readonly: Vec<String>,
    /// Credential shapes, as regular expressions, that close a project file **by its content**.
    ///
    /// Where `deny` names a path decided once at launch, these are matched against the bytes of
    /// every project file the cage opens, at the moment it opens it — so a file that acquires a
    /// secret mid-session is closed too. A file whose content matches is refused with `EACCES`
    /// before any byte reaches the cage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) scan: Vec<String>,
    /// How much of one file the content scan reads, in KiB. Unset leaves the built-in ceiling.
    ///
    /// The scan is bounded so that opening a large artefact costs a bounded read; a file longer than
    /// this is judged on its start, and the launch says so rather than presenting a prefix as a
    /// whole-file result.
    ///
    /// Signed, like [`RawForward::Port`]: a `u64` refused a negative value at the *parse* layer,
    /// which fails the whole file — so `scan_max_kb = -1` cost a config its packages, apps and
    /// binds over one number. It is range-checked where the rest of `[fs]` is validated, and a
    /// value that is not a size is dropped there, alone and named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scan_max_kb: Option<i64>,
    /// `true` lets the cage write `.git/hooks/` and `.git/config`, read-only in it by default: what
    /// a project needs to install a hook from inside (husky, `pre-commit install`) or to record a
    /// branch's upstream. Honored only from a trusted layer, since it opens what the default closes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) git_writable: Option<bool>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[redact]` table: how short a credential may be and still be scanned for.
///
/// The floor exists because a needle is a byte substring with no notion of what it is inside: a
/// short value matches benign traffic, where it refuses legitimate egress on the way out and
/// peppers a task's output with placeholders on the way back — and those placeholders leak the
/// value through their positions. Below the floor a credential is still injected and still used;
/// only the scanning is skipped, and the launch says so.
///
/// The table exists because the right floor depends on the credentials at hand: a deployment whose
/// tokens are all long can raise it and stop scanning for accidental matches, one holding a short
/// legitimate key can lower it and accept the noise. Baseline-only: the floor is a property of the
/// launch, so an `[app.<name>]` profile does not carry one.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawRedact {
    /// The shortest credential, in bytes, that is still scanned for. Unset leaves the built-in
    /// floor; `0` is refused (a zero-length needle matches at every offset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_len: Option<u64>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[observe]` table: whether the observation lenses keep what they saw.
///
/// Every lens records into a bounded, in-RAM ring that dies with the session, which answers "what is
/// this agent doing" and cannot answer "what did it do last Tuesday". This table turns on the second
/// answer: each lens also appends its events to an owner-only file under the data dir, which
/// outlives the session and is read back by the same `sbx … logs` view.
///
/// It is off by default rather than implied by `observe`, and that is not caution for its own sake.
/// The process lens records the cage's own argv, which is where a credential passed on a command
/// line lands; in RAM that died with the session. Written down it does not, and the substitution
/// that protects it is against the credentials known **at the moment of the write** — one the launch
/// resolves later cannot reach back into a line already on disk. Keeping the record is therefore a
/// choice with a cost, and the launch makes it explicitly.
///
/// A security field, gated like `[redact]`: an untrusted project may not decide that its agent's
/// command lines are kept on the owner's disk. Baseline-only, like `[redact]`: the record is a
/// property of the session rather than of one app inside it.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawObserve {
    /// Whether each lens writes its session record. Unset is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) record: Option<bool>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[mise]` table: which build of the mise engine sbx provisions.
///
/// The engine already pins its revision in a lock of its own, separate from the global channel's,
/// so the two roll forward independently. What this table adds is the other half of that
/// separation: the *source* the engine's lock tracks, which until now was the global one.
///
/// Global-only, like `[bundle]`. The engine is what installs every `mise:` tool in every cage, so
/// choosing its build is infrastructure rather than a project's business, and a project — trusted
/// or not — does not get to redirect it.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawMise {
    /// Where the engine comes from. Unset follows the global `nixpkgs` source, which is the
    /// behaviour that predates this table. Three spellings are accepted, and
    /// `config::is_valid_mise_engine` is where each is checked:
    ///
    /// * a channel or branch (`nixos-unstable`) — tracked, and rolled by `sbx upgrade mise`;
    /// * a bare 40-hex revision, or `github:NixOS/nixpkgs/<rev>` — a frozen nixpkgs pin;
    /// * `github:<owner>/<repo>/<rev>#<attr>` — any flake that builds a mise, upstream's own
    ///   included. The attribute defaults to `mise` (what nixpkgs calls it) and is written out
    ///   when it differs (`#default`, in jdx's flake).
    ///
    /// The last two forms carry a revision because they *are* the pin: nothing resolves them, so
    /// `sbx upgrade mise` reports them frozen and the way to move one is to edit it here. A
    /// mutable tag is refused for the reason the nixpkgs pin refuses one — a name can be moved
    /// under you, and this names the program that installs every other program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) engine: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[ssh_agent]` table: which of the host agent's keys the cage may sign with. Each `allow`
/// entry names **one** key, by the `SHA256:…` fingerprint or by the comment `ssh-add -l` prints
/// beside it. There is no wildcard: a grant that could not be read off a listing would not be a
/// grant anyone could audit. sbx never binds the host agent's socket — it serves the cage a socket
/// of its own whose answers carry only the named keys, and whose message types are an allowlist, so
/// the cage can list and sign and nothing else (no add, no remove, no wipe). Empty or absent leaves
/// the cage with no agent.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawSshAgent {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allow: Vec<String>,
    /// Ask before **every** signature: sbx raises a prompt on the host desktop naming the key (and,
    /// when the client bound one, the server), and signs only if it is approved. Unlike `ssh-add -c`
    /// this asks for what the *cage* requests and nothing else, so ordinary use outside the sandbox
    /// is unaffected. Fail-closed in every direction: with no askpass helper on the host the cage
    /// gets no agent at all, and the flag ORs across layers — a layer that asks for confirmation
    /// cannot have it turned off by another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) confirm: Option<bool>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One `[plugin.<name>]` table: what this host supplies to the named resolver plugin.
///
/// No `deny_unknown_fields`, like every other table here: a config is additive and never a hard
/// parse wall, and refusing a key at the *parse* layer fails the whole file — one mistyped key
/// under one plugin would take the packages, apps and credentials written beside it with it. An
/// unknown key lands in `rest` and is reported instead. The refusals this table does want are
/// per-name and enforced downstream against the plugin's manifest: a variable it does not read,
/// a program it never runs.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawPluginConfig {
    /// Values for variables the plugin reads, as `<VAR> = "<value>"`.
    ///
    /// Only a variable the manifest declares in `allow_env` or `allow_env_paths` may be set; any
    /// other is refused, naming it. The manifest states what the plugin reads and the config
    /// supplies the values, so a config can never inject an arbitrary variable into the
    /// environment of a third-party binary. A variable from `allow_env_paths` names a path, so
    /// setting it here both configures the tool and binds that path into the resolver's sandbox.
    ///
    /// Not for secrets: a value here sits in plaintext in a config file. A credential belongs in
    /// `[secret]`, whose sources are resolved at launch and never written down.
    #[serde(default)]
    pub(crate) env: BTreeMap<String, String>,
    /// Where to get a program the plugin needs, as `<program> = "nix:<attribute>"`.
    ///
    /// A manifest names the *tools* a resolver runs and sbx finds each on its own `PATH`, which is
    /// what makes a published plugin portable. This is the answer for a machine where one of them
    /// is simply not installed: rather than requiring a global install to satisfy one plugin, sbx
    /// provisions the attribute into its own store and binds that.
    ///
    /// Only a program the manifest declares may appear, and only the `nix:` prefix is accepted;
    /// anything else is dropped with a warning naming it. `PATH` always wins, so this is a fallback
    /// and never a way to point a plugin at a different binary than the one the user already has.
    ///
    /// A security field like the rest of this table, and the one that makes sbx **build**: honored
    /// from the global config or a trusted project only.
    #[serde(default)]
    pub(crate) programs: BTreeMap<String, String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One `[broker.<name>]` table: the host resource an installed broker plugin stands in front of,
/// and the policy it brokers under.
///
/// No `deny_unknown_fields`: it fails the whole config file for one mistyped key, and it also
/// silenced the `rest` bag below — the unknown-key warning `resolve_brokers` emits could never
/// fire, because the parse had already refused the document. The keys this table refuses by
/// *provenance* (a `socket` or a `secret` written in a project config) are named where the layer
/// is known, not here.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawBrokerConfig {
    /// The host resource's Unix socket, e.g. `"$XDG_RUNTIME_DIR/gnupg/S.gpg-agent"`. sbx connects
    /// to it and holds that connection; the plugin never receives it.
    ///
    /// **Global config only.** Which socket exists is a property of the machine, and pointing a
    /// broker at a different one changes what is being brokered — a decision that belongs beside
    /// the plugin's installation, not inside a project tree. A `socket` in a project config is
    /// dropped, named rather than silently ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) socket: Option<String>,
    /// The policy handed to the plugin at the start of every connection, verbatim.
    ///
    /// sbx does not interpret these: what an entry means belongs to the protocol the plugin
    /// speaks, the way `[ssh_agent] allow` names keys. A trusted project may set them, since it
    /// narrows or widens what the cage may do with a resource the *global* config already agreed
    /// to expose. An untrusted project's table is dropped whole.
    ///
    /// An `Option` rather than a plain list because the project layer *replaces* this field, so
    /// "the project said nothing about the policy" and "the project set an empty one" have to be
    /// distinguishable: as a bare `Vec` they were the same value, and a project table written for
    /// another field (a `socket`, which is dropped) silently cleared the global config's policy and
    /// was then attributed to the project by `sbx config`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) allow: Option<Vec<String>>,
    /// Where the credential this broker puts on the wire comes from: one `scheme://locator`
    /// resolver reference, or a fallback chain tried in order — the same sources a `[secret]`
    /// declaration takes.
    ///
    /// **Global config only**, like `socket`, and for a sharper version of the same reason: this
    /// names a secret sbx will read host-side and place on a wire. The plugin never receives it.
    /// It is answered only for a broker whose manifest declares `uses_secret`, so a credential
    /// cannot be handed to a plugin that was not written to place one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) secret: Option<SecretFrom>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One `[app.<name>]` entry: the command to run plus an overlay over the sandbox
/// baseline. The overlay fields reuse the baseline shapes and gate identically — an
/// untrusted project's app may add `packages` and choose the command, but its
/// `env`/`binds`/`network`/`secret` are dropped, exactly as for the baseline.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawApp {
    /// The command to run, as an argv. A bare string is taken as a single-element argv
    /// (the program name, no arguments) — never split on whitespace, so a path with a
    /// space is not mis-parsed and there is no shell-quoting surface.
    pub(crate) cmd: Option<RawCmd>,
    /// How [`Self::cmd`] is handed the cage's summary, `contract = { arg = "<flag>" }`: the flag
    /// and the summary's in-cage path are appended to the command, ahead of any argument the
    /// caller passes after `--`.
    ///
    /// Bound to `cmd`, not layered beside it. The flag is an option of one program, so the layer
    /// that names the program is the only one that knows which flag it takes: a layer that sets
    /// `cmd` sets the contract with it, to nothing when it declares none, and a `contract` in a
    /// layer that sets no `cmd` is ignored with a warning. It is gated like `cmd` for the same
    /// reason — an argument appended to a trusted app's command is a rewrite of that command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) contract: Option<RawContract>,
    /// Reusable tool bundles this app is built from, `use = ["<name>", …]` (see [`RawBundle`]).
    /// Each named bundle's packages, environment, egress entries and credentials are folded into
    /// this app before resolution, in the order written — a later bundle overrides an earlier one
    /// on the same key, and the app's own entries override every bundle. A *security* field: a
    /// bundle is declared in the global config, so honoring `use` from an untrusted project would
    /// let that project graft a trusted egress set or credential onto its own app; an untrusted
    /// layer's `use` is therefore dropped with a warning, like `network`. Grouped beside `cmd`
    /// because both say what the app *is*, ahead of the fields that shape it.
    ///
    /// When writing one by hand, `use` must sit at the top level, above the first `[table]`
    /// header: TOML reads a key after a header as belonging to that table, so a `use` written
    /// below (say) `[packages]` parses as `packages.use`, a package whose source is a list, which
    /// no package takes. Export never produces that shape — the serializer emits values ahead of
    /// tables.
    #[serde(default, rename = "use", skip_serializing_if = "Vec::is_empty")]
    pub(crate) uses: Vec<String>,
    /// The install steps the named bundles contribute, in `use` order, each stamped with the bundle
    /// that brought it. Derived by the fold, never written or exported: a profile states `use`, and
    /// what that pulls in is the bundle's business — which is why this is `serde(skip)` rather than
    /// a field an app could set. See [`RawBundle::provision`].
    #[serde(skip)]
    pub(crate) provisions: Vec<super::BundleProvision>,
    /// Which bundle each entry the fold added came from, so a warning about the entry names that
    /// bundle ([`super::load::FoldOrigin`]). Derived by the fold and never written, like
    /// `provisions`.
    #[serde(skip)]
    pub(crate) folded: super::load::FoldOrigin,
    /// Extra environment for this app, layered over the baseline (the app wins on a key
    /// collision). A security field, like the baseline `env`. Skipped when empty on serialize, so an
    /// exported profile carries no noise `[env]` table.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) env: BTreeMap<String, String>,
    /// Extra host paths to bind for this app — read-only by default, or read-write with the
    /// table form (see [`RawBind`]). A security field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) binds: Vec<RawBind>,
    /// Extra tools to provision for this app, `name = "<backend>:<locator>"` (the same
    /// backend-prefixed form as the baseline `packages`), overriding a baseline tool of the
    /// same name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) packages: BTreeMap<String, String>,
    /// Packages of this app whose vendor publishes faster than a freshness delay tolerates, so its
    /// cage accepts a release with no cooling-off period for them. Same meaning, gating and trade as
    /// [`RawConfig::accepts_fresh_releases`]; unioned onto whatever its bundles name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) accepts_fresh_releases: Vec<String>,
    /// Inline nix flakes for this app, declared as `[app.<name>.flakes.<tool>]` (or a top-level
    /// `[flakes.<tool>]` in an imported profile). Same shape and gating as the baseline `flakes`
    /// (see [`RawConfig::flakes`]); folded into the app's tool set beside its `packages`. Skipped
    /// when empty on serialize, so an app with no inline flake carries no `[flakes]` table.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) flakes: BTreeMap<String, RawInlineFlake>,
    /// This app's URI handlers, `[app.<name>.open]` (or a top-level `[open]` in an imported
    /// profile). Same shape and gating as the baseline `open` (see [`RawConfig::open`]); an app's
    /// entry overrides the baseline's and any bundle's on the same scheme, so an app that opens its
    /// own deep links decides them without disturbing the browser every other app shares.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) open: BTreeMap<String, RawOpen>,
    /// This app's auxiliary processes, `[app.<name>.service.<svc>]` (or a top-level `[service]` in
    /// an imported profile). Same shape and gating as the baseline `service` (see
    /// [`RawConfig::service`]); an app's entry overrides a bundle's and the baseline's under the
    /// same name, so an app can retune a service its bundle declares without forking the bundle.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) service: BTreeMap<String, RawService>,
    /// Auto-upgrade resolvers for this app's `tarball:resolve` packages, declared as
    /// `[app.<name>.tarball.<tool>]` (or a top-level `[tarball.<tool>]` in an imported profile).
    /// Same shape and gating as the baseline `tarball` (see [`RawConfig::tarball`]); each pairs with
    /// a `<tool> = "tarball:resolve"` entry in the app's `packages`. Skipped when empty on serialize,
    /// so an app with no such package carries no `[tarball]` table.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) tarball: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers for this app's `deb:resolve` packages, declared as
    /// `[app.<name>.deb.<tool>]` (or a top-level `[deb.<tool>]` in an imported profile). Same shape
    /// and gating as the baseline `deb` (see [`RawConfig::deb`]); each pairs with a
    /// `<tool> = "deb:resolve"` entry in the app's `packages`. Skipped when empty on serialize.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) deb: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers for this app's `appimage:resolve` packages, declared as
    /// `[app.<name>.appimage.<tool>]` (or a top-level `[appimage.<tool>]` in an imported profile).
    /// Same shape and gating as the baseline `appimage` (see [`RawConfig::appimage`]); each pairs with
    /// an `<tool> = "appimage:resolve"` entry in the app's `packages`. Skipped when empty on serialize.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) appimage: BTreeMap<String, RawResolve>,
    /// Auto-upgrade resolvers for this app's `binary:resolve` packages, declared as
    /// `[app.<name>.binary.<tool>]` (or a top-level `[binary.<tool>]` in an imported profile). Same
    /// shape and gating as the baseline `binary` (see [`RawConfig::binary`]); each pairs with a
    /// `<tool> = "binary:resolve"` entry in the app's `packages`. Skipped when empty on serialize.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) binary: BTreeMap<String, RawResolve>,
    /// The app's network posture, overriding the baseline's when set. A security field.
    pub(crate) network: Option<NetworkField>,
    /// The app's process/exec posture, overriding the baseline's when set. A security field.
    pub(crate) proc: Option<ProcField>,
    /// The app's notification policy, overriding the baseline's when set. A security field,
    /// like the baseline `notify`. Carried per app because how much an app's refusals are worth
    /// hearing is a property of the app: a browser profile refused by the egress policy on every
    /// third-party asset it loads is noise, while the same refusal from a coding agent is the signal.
    pub(crate) notify: Option<NotifyField>,
    /// The app's GUI posture, overriding the baseline's when set. A security field, like the
    /// baseline `gui`. An unset `Option` is omitted by TOML on export, so an app with no GUI
    /// need carries no `gui` line.
    pub(crate) gui: Option<String>,
    /// The app's GPU posture, overriding the baseline's when set (see `RawConfig.gpu`). A
    /// security field, like the baseline `gpu`. An unset `Option` is omitted on export, so an
    /// app with no GPU need carries no `gpu` line.
    pub(crate) gpu: Option<bool>,
    /// The app's plaintext-fetch posture, overriding the baseline's when set (see
    /// `RawConfig.allow_insecure_http`). A security field, like the baseline field — and reachable
    /// per-app for the reason the baseline one exists: an app that lives on an internal http server
    /// is the case, and it is one app rather than every launch on the machine. An imported profile
    /// is trusted by location, exactly like the global config, so honoring it here and refusing it
    /// there would be an asymmetry rather than a guard. An unset `Option` is omitted on export.
    pub(crate) allow_insecure_http: Option<bool>,
    /// The app's audio posture, overriding the baseline's when set (see `RawConfig.audio`). A
    /// security field, like the baseline `audio`. An unset `Option` is omitted on export, so an
    /// app with no audio need carries no `audio` line.
    pub(crate) audio: Option<bool>,
    /// The app's D-Bus posture, overriding the baseline's when set (see `RawConfig.dbus`). A
    /// security field, like the baseline `dbus`. An unset `Option` is omitted on export, so an app
    /// with no D-Bus need carries no `dbus` line.
    pub(crate) dbus: Option<bool>,
    /// Host loopback ports forwarded into this app's cage (see [`RawConfig::forward`]) — bare
    /// ports or `"host:cage"` remaps. A security field, gated like the baseline `forward`: an
    /// app's entries **union onto the baseline's by cage port**, so an untrusted project can never
    /// close a forward a trusted layer opened. It may move one to another host port, which opens
    /// nothing the trusted layer had not already opened. An unset `Option` is omitted on export.
    pub(crate) forward: Option<Vec<RawForward>>,
    /// Credentials the egress proxy injects for this app. A security field, effective only
    /// under a network allowlist, like the baseline `[secret]` section.
    pub(crate) secret: Option<RawSecretSection>,
    /// The app's declared operations, `[app.<name>.task.<task>]`, unioned onto the baseline's (the
    /// app wins on a name collision). A security field, gated like the baseline `[task]` section.
    pub(crate) task: Option<RawTaskSection>,
    /// The app's cgroup resource limits, overriding the baseline's per field. A security field,
    /// gated like the baseline `[limits]` (loosening them weakens the anti-DoS control), so an
    /// untrusted project's app `[limits]` is dropped whole. An unset `Option` is omitted on
    /// export, so an app that tunes nothing carries no `[limits]` table.
    pub(crate) limits: Option<RawLimits>,
    /// The app's seccomp denylist relaxation, unioned onto the baseline's. A security field, gated
    /// like the baseline `[seccomp]` (loosening the denylist weakens the kernel-attack-surface
    /// control), so an untrusted project's app `[seccomp]` is dropped. An unset `Option` is omitted
    /// on export, so an app that relaxes nothing carries no `[seccomp]` table.
    pub(crate) seccomp: Option<RawSeccomp>,
    /// The host device nodes this app grants into its cage, unioned onto the baseline's. A security
    /// field, gated like the baseline `[devices]` (a host device widens the kernel attack surface),
    /// so an untrusted project's app `[devices]` is dropped. An unset `Option` is omitted on export,
    /// so an app that needs no device carries no `[devices]` table.
    pub(crate) devices: Option<RawDevices>,
    /// Project paths this app closes off, unioned onto the baseline's `[fs]`. An app adds masks and
    /// never removes one, so a profile can close what *its* tool would otherwise read without
    /// having to know what the project already closed. Ungated like the baseline `[fs]` — it only
    /// subtracts access. An unset `Option` is omitted on export.
    pub(crate) fs: Option<RawFs>,
    /// The ssh-agent keys this app's cage may sign with, unioned onto the baseline's. A security
    /// field, gated like the baseline `[ssh_agent]` (a key the cage can sign with authenticates as
    /// the user on every host that trusts it), so an untrusted project's app `[ssh_agent]` is
    /// dropped. This is what lets a deploy key be granted to *one* agent rather than to every cage
    /// the project launches. An unset `Option` is omitted on export, so an app that signs nothing
    /// carries no `[ssh_agent]` table.
    pub(crate) ssh_agent: Option<RawSshAgent>,
    /// Where this app's persistent `$HOME` (its config, login state, history) lives:
    /// `"global"` (the default) — one home per app, shared across every project, so the app
    /// keeps a single identity wherever it runs; or `"project"` — a home per (project, app),
    /// isolating what the agent writes in one project from another. An *integrity* field: an
    /// untrusted project may set the scope of its own app but may not move a trusted app from
    /// `"project"` to `"global"` (which would let it write into the shared home).
    pub(crate) home_scope: Option<String>,
    /// Every key of this app sbx does not know, kept for the same reason as
    /// [`RawConfig::rest`]: unknown keys stay ignored, which is what makes the schema additive, but
    /// a misspelling and a field from next year's release are indistinguishable in silence.
    ///
    /// It matters more here than at the baseline, and the reason is worth naming: an app profile is
    /// a *subset* of the baseline schema. A reader who knows `timezone` or `nixpkgs` from the guide
    /// has no way to see that those are baseline-only except by the value not taking effect — which
    /// is exactly the observation this turns into a sentence.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `distro` field: a bare locator, or a table that adds a credential.
///
/// An untagged enum, on the precedent [`NetworkField`] sets: the string form is what almost every
/// configuration writes and it keeps meaning exactly what it did, while the table is where anything
/// the locator cannot carry goes. A second setting later is then a key in the table rather than a
/// third spelling of the field.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum DistroField {
    /// `distro = "oci:<registry>/<repository>:<tag>"`.
    Locator(String),
    /// `[distro] image = "…"` with an optional `auth`.
    Table(DistroTable),
}

/// The table form of `distro`: the image, and how to authenticate to the registry that serves it.
///
/// No `deny_unknown_fields`, like every other table here: a config is additive and never a hard
/// error for a key sbx does not know.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct DistroTable {
    /// The image locator, in the same grammar the string form uses: the userland is taken exactly
    /// as published. A table naming neither `image` nor `from` names nothing and is dropped with a
    /// warning, rather than leaving a cage on a userland the config appears to have chosen.
    pub(crate) image: Option<String>,
    /// The image to derive one from, in the same grammar as [`Self::image`], together with
    /// [`Self::run`]. Mutually exclusive with `image`, and the exclusion is by name rather than by
    /// precedence: the two say different things about the same field, and picking one silently
    /// would run a cage on a userland the reader did not choose.
    pub(crate) from: Option<String>,
    /// The commands that turn [`Self::from`] into this project's userland, run in order in a cage
    /// on that image, with the tree writable.
    ///
    /// sbx understands **none** of them. Each is a line handed to the image's own `/bin/sh`, so
    /// what a command means is what that distribution means by it: there is no package-manager
    /// knowledge here, no name translation, and nothing that has to be taught a new distribution.
    /// That is the same reason the consuming path works everywhere.
    ///
    /// They are part of what identifies the result, so editing one builds a different userland
    /// rather than mutating this one. A tree is keyed by its base digest and this list together.
    pub(crate) run: Option<Vec<String>>,
    /// A secret reference (`env://VAR`, `file:///abs/path`, `sops://…`, a resolver plugin's scheme)
    /// resolving to `<username>:<password>` for the registry. Read **host-side**, sent only on the
    /// request that obtains the registry's token, and never carried into the cage or through a
    /// redirect: a blob hand-off goes to a different origin, and a credential that followed one
    /// would be handed to whoever the registry named.
    ///
    /// A reference, never a value: a password written in a config is a password in the shell
    /// history, the backup and the diff. That is the same rule `[secret]` follows, and the same
    /// resolver runs it.
    pub(crate) auth: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The command form of an app's `cmd`: a full argv (`["demo-app", "--flag"]`) or a bare
/// program name (`"demo-app"`, taken as a one-element argv). An untagged enum so both TOML
/// shapes parse, matching the string-or-table forward-compatibility of `NetworkField`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawCmd {
    /// A bare program name — a single-element argv, never whitespace-split.
    Line(String),
    /// A full argv: the program followed by its arguments.
    Argv(Vec<String>),
}

impl RawCmd {
    /// The argv this command denotes: a bare name becomes a one-element argv, an array is
    /// taken verbatim. Empty for one that names no program, whether it has no first word or an
    /// empty one, whatever follows it.
    pub(crate) fn into_argv(self) -> Vec<String> {
        let argv = match self {
            RawCmd::Line(program) => vec![program],
            RawCmd::Argv(argv) => argv,
        };
        if argv.first().is_some_and(String::is_empty) {
            return Vec::new();
        }
        argv
    }
}

/// An app's `contract` table: the channel through which its program is handed the cage's summary.
///
/// A table rather than a bare flag so a channel other than a command-line option can be added as a
/// sibling key. The channel is always a command-line option, `arg`; `toml_key` changes what that
/// option is given, from the summary's path to its text. A key sbx does not know is reported and
/// the contract ignored, rather than read as the flag it is not.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawContract {
    /// The command-line option, such as `--append-system-prompt-file` (which takes a file path)
    /// or `-c` (which, with [`Self::toml_key`], takes a `key=value` config override).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) arg: Option<String>,
    /// The config key the summary's **text** is assigned to, encoded as a TOML string, for a
    /// program that takes instructions as a config value rather than as a file: `arg` is then
    /// given `<toml_key>=<text>` instead of the summary's path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) toml_key: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One `[open]` entry: what a URI of a given scheme opens with. A bare argv
/// (`https = ["chromium", "--no-sandbox"]`) or a table adding how it is launched
/// (`{ cmd = [...], mode = "detach" }`) — the same string-or-table pairing as [`RawBind`] and
/// [`RawCmd`], so the common case stays one line and the exception is explicit.
///
/// The URI is appended to the argv as its final argument. There is no shell in between and no
/// substitution placeholder: an agent chooses the URI, so a form where it lands anywhere but the
/// end of an argv would be a quoting surface.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawOpen {
    /// The argv alone, launched in the default `exec` mode.
    Argv(RawCmd),
    /// An argv plus an explicit launch mode.
    Detailed(RawOpenTable),
}

/// One `[service.<name>]` entry: an auxiliary process started in the app's own cage, before its
/// command. A bare argv (`gateway = ["hermes", "gateway", "run"]`) or a table adding when to start
/// it and when to consider it up — the same string-or-table pairing as [`RawOpen`] and [`RawBind`].
///
/// **It is a declaration, never a supervisor.** The service shares the app's cage — its home, its
/// egress allowlist, its cgroup, its pid namespace — and dies with it, which is what the hand-written
/// `nohup … &` in a `cmd` already achieved. What the field adds is that the process is *visible*:
/// named in the profile, listed by `sbx config show`, instead of buried in a shell script. sbx does
/// not restart a service that exits, and declares no ordering between two of them: the cage has no
/// init beyond bubblewrap's reaper, and inventing one is not what this field is for.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawService {
    /// The argv alone: started unconditionally, waited on for nothing.
    Argv(RawCmd),
    /// An argv plus its start condition and readiness gate.
    Detailed(RawServiceTable),
}

/// The table form of a `[service.<name>]` entry.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawServiceTable {
    /// The argv to run. Never a shell line: an element is one argument, whatever it contains.
    ///
    /// One expansion, and only one: an argument beginning with `~/` is rewritten against the cage's
    /// home, so a service can name a path under a home whose location it cannot know. Nothing else
    /// is substituted — a `$VAR` stays the four characters it is.
    ///
    /// Optional at the parse layer for [`RawBindTable::path`]'s reason: [`RawService`] is untagged,
    /// so a table whose `cmd` line is missing or mistyped matches no variant, and that failure is
    /// the *whole* config layer's (env, packages, apps and all). Absent here is refused one entry
    /// at a time by `validate_service`, which names the service that runs nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cmd: Option<RawCmd>,
    /// Start the service only when an environment condition holds:
    /// `{ env = "NAME", not = "0" }`.
    ///
    /// It exists for one reason: a service the profile starts by default must stay switchable
    /// **without editing the profile**. The variable is the cage's, so the one-shot override already
    /// reaches it — `sbx app run <app> --env NAME=0` turns off a service declared
    /// `{ env = "NAME", not = "0" }` for that launch alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) enable: Option<RawEnable>,
    /// When to consider the service up, so the app's command does not race it.
    ///
    /// Absent, the app starts immediately — the right answer for a service the app degrades
    /// gracefully without. Present, the launch waits for the port, then starts the app **anyway**
    /// on expiry, naming the service it did not see come up: a readiness gate that failed the
    /// launch would turn a slow auxiliary process into a broken app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ready: Option<RawServiceReady>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// A `[service]`'s start condition: one environment comparison, or a list of them that must all
/// hold.
///
/// ```toml
/// enable = { env = "HERMES_WEBUI_SBX_GATEWAY", not = "0" }
/// enable = [{ env = "A", not = "0" }, { env = "B", is = "1" }]
/// ```
///
/// The single-or-list pairing is the same one [`RawCmd`] and [`RawBind`] use, so the common case
/// stays one line and the exception costs a pair of brackets. A list is an **and**: every condition
/// must hold. There is no **or**, and no negation of a whole list: those are the shapes that turn a
/// config field into an expression language, and the escape hatch for them is better than a bad
/// grammar (see below).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawEnable {
    /// One condition.
    One(RawEnableCond),
    /// Several, all of which must hold.
    All(Vec<RawEnableCond>),
}

/// One environment comparison inside a `[service]`'s [`enable`](RawServiceTable::enable).
///
/// Written as data rather than as an expression — `{ env = "NAME", not = "0" }`, not
/// `"$NAME != 0"` — because that is what it is. sbx composes the cage's environment itself, so the
/// condition is answered while the launch is assembled and never reaches a shell; a form that looked
/// like a shell test would invite `$(…)` and `${NAME:-1}` only to refuse them, and would have to be
/// parsed back into these three fields to be used. It also matches its neighbour: `ready` is a table
/// on the same service, and one qualifier written as data beside another written as a sentence is
/// the inconsistency, not the fix.
///
/// Exactly one of `is` / `not` is set. An unset variable compares as **empty**, which is what
/// decides the default without anyone setting anything: `not = "0"` starts the service for someone
/// who never touches the variable, `is = "1"` starts it only for someone who does.
///
/// Anything past equality — a file exists, a command succeeds, one condition *or* another — is a
/// program, and belongs in the service's own `cmd`: `["bash", "-c", "test … && exec …"]` says it in
/// a real language and in full view, which is a better answer than a grammar that almost says it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawEnableCond {
    /// The environment variable to read, by name.
    ///
    /// Optional at the parse layer for the reason [`RawServiceTable::cmd`] gives: [`RawEnable`] is
    /// untagged, and a condition written without its `env` would otherwise fail the whole config
    /// layer over one qualifier. Absent is answered downstream by `service_enable`, which drops the
    /// condition alone and starts the service unconditionally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) env: Option<String>,
    /// Start the service when the variable holds this value, or any one of these values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) is: Option<RawValues>,
    /// Start the service unless the variable holds this value, or any one of these values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) not: Option<RawValues>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One value, or several of which any may match: `not = "0"` and `not = ["0", "false", "no"]`.
///
/// This is where a condition's "or" lives, and the only place it does. Several values of **one**
/// variable is the disjunction that comes up — "off" is written `0`, `false` or `no` depending on
/// who typed it — and it needs no boolean structure to express: the comparison already had a value,
/// and now it may have a set of them. Across *different* variables a list of conditions remains an
/// `and`; a service that would start under "A or B" has two independent switches, and that is a
/// program, belonging in the service's own `cmd` where a real language can say it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawValues {
    /// A single value.
    One(String),
    /// Several, any of which matches.
    Any(Vec<String>),
}

impl RawValues {
    /// The values as a list, whichever way they were written.
    pub(crate) fn into_vec(self) -> Vec<String> {
        match self {
            RawValues::One(v) => vec![v],
            RawValues::Any(v) => v,
        }
    }
}

/// A service's readiness gate: `ready = { tcp = 8100 }`, optionally `{ tcp = 8100, timeout = "30s" }`.
///
/// A TCP connect on the cage's loopback is the whole vocabulary. It is what the profiles that hand-
/// rolled this check were already doing, and a richer probe (an HTTP status, a file appearing, a log
/// line) would need a matching richer failure story for something sbx cannot fail on anyway.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawServiceReady {
    /// The port the service listens on, reached at `127.0.0.1` inside the cage.
    ///
    /// Held as an `i64` — like [`RawForward::Port`] and for the same reason: [`RawService`] is
    /// untagged, so a value this layer refuses (`tcp = 70000`, a port typed with one digit too
    /// many) matches no variant and takes the *whole* config layer down with it. The range is
    /// checked downstream by `service_ready`, which names the service and drops only the gate.
    pub(crate) tcp: i64,
    /// How long to wait before giving up and starting the app regardless — a duration like `"30s"`,
    /// the same grammar as `ask_timeout`. Omitted, [`super::types::READY_TIMEOUT_DEFAULT`] applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) timeout: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The table form of an `[open]` entry: `{ cmd = [...], mode = "exec" | "detach" }`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawOpenTable {
    /// The argv to run, the URI appended last.
    ///
    /// Optional at the parse layer for the reason [`RawServiceTable::cmd`] gives: [`RawOpen`] is
    /// untagged, so a table missing its `cmd` would fail the whole config layer instead of the one
    /// handler. Absent is refused by `validate_open`, which names the scheme that opens with
    /// nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cmd: Option<RawCmd>,
    /// How it is launched. `"exec"` (the default) replaces the router, so the caller's wait ends
    /// when the handler does. `"detach"` starts it in the background and returns 0 at once.
    ///
    /// The distinction is load-bearing, not stylistic. A tool that shells out to the router and
    /// waits for it — the Rust `open` crate does, and so a CLI built on it does — never reaches
    /// the step after "opening browser" if the router *becomes* a browser that outlives the login.
    /// Those tools need `"detach"`; a tool that hands a deep link to an already-running app and
    /// expects it to have arrived wants `"exec"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// An inline nix flake declared as a `[flakes.<name>]` table: the full `flake.nix` source plus
/// an optional output attribute. Unlike a `flake:<ref>` package (a reference to an external flake,
/// built host-side), the flake source lives directly in the config — sbx stages it to a directory,
/// binds it read-only into the cage, and builds `path:<dir>#<attr>` in-cage (local content cannot
/// be built host-side). The flake floats: it has no
/// persisted lock and no `sbx upgrade` path, so pin the inputs inside the `flake.nix` itself
/// (e.g. `nixpkgs.url = "github:NixOS/nixpkgs/<rev>"`) for a reproducible build.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawInlineFlake {
    /// The `flake.nix` source, verbatim. A multiline TOML string (`'''…'''`) is the natural form.
    pub(crate) flake: String,
    /// The flake output attribute to build, the `#<attr>` fragment — e.g. `default` (the sbx
    /// default when unset) or a dotted path like `packages.x86_64-linux.hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) attr: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// An auto-upgrade resolver declared as a `[tarball.<name>]` or `[deb.<name>]` table, paired with a
/// `[packages]` entry `<name> = "tarball:resolve"` / `"deb:resolve"`. It gives sbx a **command** that
/// discovers the newest release's download URL of a prebuilt app whose URL is version-stamped (no
/// stable `latest` alias): the command prints the concrete URL to stdout, and sbx runs it
/// **sandboxed** (in a hermetic bubblewrap cage carrying sbx's base userland — the shell, coreutils
/// and the curated base tools, `curl` and `jq` among them — plus the app's own `nix:` `[packages]` on
/// `PATH`, so a command that needs a tool the base does not carry just declares it), then validates
/// the printed URL (against the backend's shape — `.tar.gz` or
/// `.deb`) and pins it. `sbx upgrade` re-runs the command and rolls the app forward. Because the
/// command is arbitrary code, this is honored **only from a trusted source**; it never runs for an
/// untrusted layer.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawResolve {
    /// The resolver command as an argv (`["sh", "-c", "curl -s <api> | …"]`) — never
    /// whitespace-split, like `cmd`. It prints the newest release's download URL to stdout (and
    /// nothing else); sbx validates that URL before fetching or building it. Optional, so the table
    /// can carry `libs` alone for a package declared with a fixed URL or a `github:` locator; a
    /// `<backend>:resolve` sentinel without one is refused, as it has nothing to resolve with.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) resolve: Vec<String>,
    /// Extra nixpkgs attributes this package's ELFs are autoPatchelf'd against, unioned with the
    /// built-in Electron/Chromium set: `libs = ["webkitgtk_4_1", "libsoup_3"]` is what makes a
    /// GTK/WebKit app (rather than an Electron one) resolve its `NEEDED` entries. Per package
    /// because the built-in set is shared by all three prebuilt backends, so widening it for one
    /// app would grow every other app's closure. A nested attribute path is allowed
    /// (`gst_all_1.gst-plugins-base`); each name passes the same charset barrier as a `nix:`
    /// attribute, since it is interpolated into the generated derivation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) libs: Vec<String>,
    /// The program inside the artefact, relative to its root, for an archive whose layout the
    /// install phase cannot name on its own: `main = "cursor-agent"` for a tarball whose root
    /// carries a Node runtime, an updater and eight native addons beside the CLI. Optional, and
    /// meaningless for `binary:`, whose download *is* the program.
    ///
    /// The install phase recognises three vendor layouts and refuses anything else rather than
    /// choosing among several root executables — the refusal is right, and this is the answer to
    /// it. Written into the generated derivation's shell, so it passes a path barrier of its own:
    /// relative, no `..` segment, and no character that would end the shell word it is spliced
    /// into. Per package, like `libs`, because which file is the program is a fact about one
    /// vendor's archive.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) main: String,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
    /// The unknown keys of the bundle tables folded into this one, by the bundle that wrote them:
    /// two files may write the same one, and each is told of its own. Filled by the fold
    /// (`load::expand_bundles`), never read from a file.
    #[serde(skip)]
    pub(crate) rest_of_bundles: BTreeMap<String, BTreeMap<String, RawIgnored>>,
}

/// The `[secret]` section: a reserved `defaults` table plus one entry per destination host.
///
/// `secret` is a TOML *table* keyed by host (`[secret."api.github.com"]`), not an array — the
/// host is the section, so a credential's destination reads at a glance. The reserved `defaults`
/// key holds the resolver order and per-resolver bindings the terse `key` form expands through;
/// every other key is a concrete host whose value is one secret or, as an array of tables
/// (`[[secret."host"]]`), several (different headers to the same host). A host can therefore not
/// be named `defaults` — that key is reserved for the settings table.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawSecretSection {
    /// Resolver order and per-resolver bindings the terse `key` form expands through.
    pub(crate) defaults: Option<RawSecretDefaults>,
    /// One entry per destination host; the value is a single secret or an array of them. The
    /// reserved `defaults` key is consumed above, so this holds only host entries.
    #[serde(flatten)]
    pub(crate) hosts: BTreeMap<String, RawHostSecrets>,
}

// The single-table variant is far larger than the vector one, and deliberately so, for the reason
// `NetworkField` above keeps its own flat shape: this is a deserialization form, built once per
// config layer and consumed immediately into a resolved `HeaderSecret`. Boxing it would put an
// indirection on every field read of every declared credential to save a stack copy that happens a
// handful of times per launch. Written above the doc block rather than under it: a `//` between
// the `///` and the item severs the two, and the item then reads as undocumented.
/// The secret(s) declared for one host: a single table (`[secret."host"]`) or an array of
/// tables (`[[secret."host"]]`) for several credentials (different headers) to that host.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawHostSecrets {
    /// `[secret."host"]` — one secret.
    One(RawHostSecret),
    /// `[[secret."host"]]` — several secrets to the same host.
    Many(Vec<RawHostSecret>),
}

impl RawHostSecrets {
    /// The entries, in either form.
    pub(crate) fn entries_mut(&mut self) -> &mut [RawHostSecret] {
        match self {
            RawHostSecrets::One(one) => std::slice::from_mut(one),
            RawHostSecrets::Many(many) => many,
        }
    }
}

/// One credential bound to a host (the host is the section key, so there is no `to` field). The
/// source is either the terse `key` (expanded through `[secret.defaults]`) or an explicit `from`
/// resolver ref/chain — exactly one of the two. `header`/`type`/`prefix` shape what is set.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawHostSecret {
    /// A logical name for this credential, for the inventory `sbx secret list` prints. Optional,
    /// defaulting to the section key (the destination host) — several credentials to one host are
    /// what make it worth setting. It is a label, never a source: naming a secret does not select
    /// it, so a duplicate name is a warning, not a resolution rule.
    pub(crate) name: Option<String>,
    /// A one-line description of what this credential is for, printed beside the name. Free text,
    /// stripped of control characters and length-capped at validation.
    pub(crate) description: Option<String>,
    /// The broker kind; optional, defaulting to the only kind today, `"http-header"`.
    pub(crate) kind: Option<String>,
    /// The terse source: a key name resolved through the default resolver order, optionally
    /// pinned with a trailing `@resolver[,resolver]`. Mutually exclusive with `from`.
    pub(crate) key: Option<String>,
    /// An explicit source: one `scheme://locator` ref (`from = "env://VAR"`) or a fallback chain
    /// tried in order (`from = ["env://VAR", "sops://f#k"]`). Mutually exclusive with `key`.
    pub(crate) from: Option<SecretFrom>,
    /// The header name to set, e.g. `Authorization`. Optional only if `[secret.defaults] header`
    /// supplies it; a secret that names neither is an explicit error (never a silent default).
    pub(crate) header: Option<String>,
    /// How to shape the value: `bearer`, `basic`, or `raw`. Optional only if `[secret.defaults]
    /// type` supplies it; a secret that names neither is an explicit error rather than a silent
    /// (and likely wrong) transform.
    #[serde(rename = "type")]
    pub(crate) value_type: Option<String>,
    /// An optional prefix overriding the type's default (`Bearer ` for bearer, empty for
    /// raw, `Basic ` for basic).
    pub(crate) prefix: Option<String>,
    /// The **signer plugin** that forms this credential per request, by name. Names the auth
    /// points a fixed value cannot express: a signature over the request, a per-request nonce.
    ///
    /// Mutually exclusive with `header`, `type` and `prefix`: with a signer, which headers a
    /// request carries and how they are formed is the plugin's manifest to say, and a declaration
    /// that stated both would state two answers to one question.
    ///
    /// Read in any shape ([`AnyShape`]): without it, the credential itself would be the header.
    pub(crate) sign: Option<AnyShape<String>>,
    /// Whether a launch may proceed when this credential does not resolve. Default `false`: the
    /// launch is refused, which is what an interactive session wants for a credential it cannot
    /// work without.
    ///
    /// **`true` does not mean the request goes out bare.** The destination is *denied* for the
    /// run, exactly as it is for a batch roll: the header this declaration was named for is the
    /// reason the configuration reaches that host at all, so a run that could not form it does
    /// not reach it. What `true` buys is the rest of the launch — the cage still starts, and
    /// everything not behind this credential still works.
    ///
    /// The case it is for: a credential the session must be able to **recover**. A login that
    /// re-issues the token lives inside the app, and a launch refused for the expired token is a
    /// launch that cannot reach the login either.
    pub(crate) optional: Option<bool>,
    /// The programs this credential is injected for, when only some may carry it. Each entry names
    /// the program holding the connection: a bare name (`gh`) matches the file name of the
    /// executable it runs, an entry with a `/` matches that path inside the cage exactly, and
    /// `sha256:<hex>` matches the executable's content. Absent, every program of the cage receives
    /// the credential. An empty list names no program, and costs the entry.
    ///
    /// A request from any other program is forwarded without the header. This narrows who is handed
    /// the credential; it is not a boundary: a program the cage can run can be made to act for
    /// another, and a bare name is the cage's to give to any file.
    ///
    /// Read in any shape ([`AnyShape`]): without it, every program would be handed the credential.
    pub(crate) by: Option<AnyShape<Vec<String>>>,
    /// What a request from a program `by` does not name gets: `"bare"` (the default) forwards it
    /// without the header, `"deny"` refuses it with a `403` whose reason is `by-mismatch`. Only
    /// meaningful beside `by`, and refused without it. Read in any shape, as `by` is.
    pub(crate) by_other: Option<AnyShape<String>>,
    /// Every key of this entry sbx does not know, kept so it can be named: one costs the entry,
    /// since it may be a restriction misspelled (`byy`), and only the name says which key that was.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
    /// The bundle this entry came from, stamped when a bundle is folded into an app that names it
    /// in `use`, so a warning about the entry names the bundle and not the app. Never read from or
    /// written to a config file, as the task's own stamp is not.
    #[serde(skip)]
    pub(crate) from_bundle: Option<String>,
}

/// The defaults declared once under `[secret.defaults]`: the resolver order and per-resolver
/// bindings the terse `key` form expands through, plus a default `header`/`type` an entry may omit.
/// The `header`/`type` defaults apply to **every** entry — a verbose `from` entry omitting `header`
/// inherits it just as a terse `key` one does; only the resolver order/bindings are terse-only.
/// A per-entry value always overrides the default; an entry that names neither a `header`/`type`
/// here nor on itself is still an explicit error (no silent built-in default). The resolver order
/// is a security setting — it selects a secret's source — so this whole table is honored from the
/// global config or a trusted project, never an untrusted one.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawSecretDefaults {
    /// The resolver names to try, in order, for a terse key — e.g. `["env", "sops"]`. The first
    /// that resolves at launch wins; a later one is a fallback. A per-secret `key@resolver`
    /// overrides this order for that secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) order: Vec<String>,
    /// The default header name for entries that omit `header` (e.g. `Authorization`). Note: the
    /// header is half the `(host, header)` dedup key, so several `[[secret."host"]]` entries that
    /// all fall back to this one default collapse to the last (with a warning).
    pub(crate) header: Option<String>,
    /// The default value type for entries that omit `type` (`bearer`/`basic`/`raw`).
    #[serde(rename = "type")]
    pub(crate) value_type: Option<String>,
    /// The `sops` binding: the encrypted file a terse sops key reads from.
    pub(crate) sops: Option<RawSopsDefaults>,
    /// The `env` binding: how to transform a terse key into a variable name.
    pub(crate) env: Option<RawEnvDefaults>,
    /// The `file` binding: the base directory a terse file key reads from.
    pub(crate) file: Option<RawFileDefaults>,
    /// The bindings for resolver **plugins**, one table per scheme:
    /// `[secret.defaults.resolver.<scheme>]`.
    ///
    /// Keyed by the scheme a plugin claims (what `order` names and what a `from` ref writes before
    /// `://`), never by the plugin's name: the two differ for a plugin whose name says what it is
    /// while its scheme says what it addresses (`anthropic-oauth` claims `anthropic://`). A
    /// separate namespace rather than a table named directly after the scheme, for the reason
    /// `[task.<name>.exec.<program>]` has one: a bare `[secret.defaults.anthropic]` would sit
    /// beside `order`, `header` and `type`, and a scheme colliding with one of those names would
    /// be swallowed by it.
    ///
    /// The three built-in resolvers keep their own tables above; naming one here is refused,
    /// rather than leaving two mechanisms to disagree over the same expansion.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) resolver: BTreeMap<String, RawResolverDefaults>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

impl RawSecretDefaults {
    /// The table with the keys sbx knows: any other is ignored where the table is read, so it is
    /// shown nowhere as set.
    pub(crate) fn known(&self) -> toml::Table {
        let mut known = self.clone();
        known.rest.clear();
        if let Some(sops) = &mut known.sops {
            sops.rest.clear();
        }
        if let Some(env) = &mut known.env {
            env.rest.clear();
        }
        if let Some(file) = &mut known.file {
            file.rest.clear();
        }
        for binding in known.resolver.values_mut() {
            binding.rest.clear();
        }
        toml::Table::try_from(known).unwrap_or_default()
    }
}

/// The `sops` resolver binding: a terse key `k` expands to `sops://<file>#k`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawSopsDefaults {
    pub(crate) file: String,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `env` resolver binding: a terse key `k` expands to `env://<case(k)>`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawEnvDefaults {
    /// `"upper"`, `"lower"`, or `"asis"` (the default) — how to case the key before using it as
    /// a variable name.
    pub(crate) case: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `file` resolver binding: a terse key `k` expands to `file://<dir>/k`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawFileDefaults {
    pub(crate) dir: String,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// A resolver **plugin**'s binding: the locator a terse key expands to for that scheme.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawResolverDefaults {
    /// The locator a terse key `k` expands to, with `{key}` standing for the key:
    /// `locator = "agents.kdbx/{key}"` makes `k` resolve `keepassxc://agents.kdbx/k`. Unset (or
    /// no table at all) is the identity, `<scheme>://k`, which is what a source addressed by host
    /// or by name already wants.
    ///
    /// A template that never writes `{key}` is refused: it would hand every terse key the same
    /// locator, so one entry's secret would silently answer for another's.
    pub(crate) locator: Option<String>,
    /// The bundle this binding was folded into an app from, or `None` when the layer wrote it
    /// itself: what [`RawHostSecret::from_bundle`] is to a credential.
    #[serde(skip)]
    pub(crate) from_bundle: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The `[task]` section: a reserved `defaults` table plus one entry per named task. Mirrors
/// [`RawSecretSection`]'s shape, and for the same reason — the per-section settings live in an
/// explicit `[task.defaults]` sub-table rather than as bare keys beside the entries, so a setting
/// can never be swallowed by whichever entry table happens to precede it in the file.
///
/// A task can therefore not be named `defaults`.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawTaskSection {
    /// Section-wide defaults an entry may override (`timeout`, `max_output`).
    pub(crate) defaults: Option<RawTaskDefaults>,
    /// One entry per task name. The reserved `defaults` key is consumed above.
    #[serde(flatten)]
    pub(crate) tasks: BTreeMap<String, RawTask>,
}

/// Section-wide task settings, declared once under `[task.defaults]`.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawTaskDefaults {
    /// The wall-clock ceiling for a task that sets none, as a duration (`"30s"`, `"2m"`).
    pub(crate) timeout: Option<String>,
    /// The captured-output ceiling for a task that sets none (`"64KiB"`).
    pub(crate) max_output: Option<String>,
    /// Whether a substituted credential is named with a per-invocation nonce (`${NAME@a91f3c}`)
    /// instead of the plain `${NAME}`. Off by default, because the plain form is what a reader
    /// expects; on, a placeholder in *this* output cannot have been forged by the command (it could
    /// not predict the nonce), and one copied from an earlier result is detectably stale.
    pub(crate) nonce: Option<bool>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// A `[task.<name>]` table: one **declared operation** — a fixed command sbx runs in an ephemeral
/// sibling cage with a credential the caller never holds, returning the exit status and whichever
/// of stdout/stderr the declaration permits.
///
/// The security property is that **sbx fixes the program**: `cmd` is an argv list (never a shell
/// string), its first element resolves host-side against a tree the cage cannot write, and the only
/// caller-supplied values are the declared `params`, each bounded by a pattern or an enum. A whole
/// section is a security field — honored from the global config or a trusted project, never from an
/// untrusted one, which may neither declare a task nor loosen one.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawTask {
    /// A one-line description of the operation, listed to the caller. This is the task's
    /// user-facing documentation: an agent picks a task by it.
    pub(crate) description: Option<String>,
    /// The command, as an argv list. Never a shell string — `;`, `&&` and friends carry no meaning
    /// in an `execve` argv, so what bounds the command is this list, the resolved program, and the
    /// `params` bounds, not a metacharacter filter. A `{param}` placeholder substitutes **inside**
    /// the element that contains it and never splits into extra elements.
    #[serde(default)]
    pub(crate) cmd: Vec<String>,
    /// The caller-supplied values `cmd` may interpolate, each declared with its bounds: the terse
    /// form is the pattern itself (`sql = "^SELECT .*$"`), the table form adds `enum` and
    /// `default`. A parameter with no `default` is required; an undeclared placeholder or a missing
    /// value is a hard error, never an empty substitution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) params: BTreeMap<String, RawTaskParam>,
    /// The credentials the command reads from its environment, keyed by **variable name** — so the
    /// name a redacted value is reported under is the name the declaration already gives it. The
    /// value is a resolver ref (`sops://f#k`, `env://VAR`, `file:///p`, a plugin scheme) or a terse
    /// key expanded through `[secret.defaults]`; the table form adds `encode`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) secret: BTreeMap<String, RawTaskSecret>,
    /// Credentials injected **on the wire** by this task's own proxy instead of into its
    /// environment, keyed by destination host exactly like the top-level `[secret]` table. The
    /// strongest form available: the plaintext never enters the task cage at all, so the command
    /// runs knowing nothing. Requires the task to declare `network` reaching that host.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) inject: BTreeMap<String, RawHostSecrets>,
    /// Fixed environment for the command, from the declaration.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) env: BTreeMap<String, String>,
    /// The variable **names** a caller may set for one invocation. An allowlist of names, never a
    /// free map: an unlisted name is refused. A trusted config's `[env]` may set any name, which
    /// harms only itself — a caller reaching in over the control socket is a different actor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) env_allow: Vec<String>,
    /// Whether the caller receives stdout: `"show"` (the default) or `"hide"`. Substitution of
    /// secret values is unconditional and independent of this — `hide` withholds the stream, it is
    /// not what protects the credential. Read in any shape ([`AnyShape`]): without it, a stream
    /// written to be withheld would be shown.
    pub(crate) stdout: Option<AnyShape<String>>,
    /// Whether the caller receives stderr: `"show"` (the default) or `"hide"`. Read in any shape, as
    /// `stdout` is.
    pub(crate) stderr: Option<AnyShape<String>>,
    /// This task's wall-clock ceiling, overriding `[task.defaults] timeout`.
    pub(crate) timeout: Option<String>,
    /// This task's captured-output ceiling, overriding `[task.defaults] max_output`.
    pub(crate) max_output: Option<String>,
    /// The `[fs] deny` entries **this** task's cage may read, and it alone.
    ///
    /// A denied path is closed in every cage the session builds, the agent's and each task's, so a
    /// task that needs the file it is about — the key a decrypt command reads — says so here. It
    /// lifts a mask, it never exposes anything new: an entry naming a path the `[fs] deny` list
    /// does not carry is dropped with a warning, since granting it would make this a second `binds`
    /// with none of that field's gating. A security field like the rest of `[task]`: honored only
    /// from a trusted source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) unmask: Vec<String>,
    /// Whether this task gets a writable output directory that outlives the invocation.
    ///
    /// A task cage is otherwise entirely ephemeral — a tmpfs `$HOME`, a tmpfs `/tmp`, a read-only
    /// project — so a command that produces a file has nowhere to leave it. With this set, one
    /// directory is bound writable for the invocation, `{out}` substitutes to it, and the session's
    /// agent can read what was left there afterwards.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) output: bool,
    /// The programs this task's command may run, beside the command itself. Absent means no exec
    /// supervision at all; present — **including empty** — stands one up, and then only the command
    /// and what is listed here may `execve`. Each entry is resolved to the absolute in-cage path it
    /// will run as, so a name here names the program in the read-only store and not merely a
    /// filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) spawn: Option<RawTaskSpawn>,
    /// What each of those programs may run in turn: `[task.<name>.exec.<program>] spawn = [...]`.
    ///
    /// `exec` is a namespace and not a program of its own, because a section named directly after
    /// the program would collide with the task's own fields — `[task.<name>.env]` is the task's
    /// environment, not the `env` binary, and `env`, `output`, `network` and `secret` are all
    /// programs a command plausibly runs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) exec: BTreeMap<String, RawTaskExecNode>,
    /// Present only so a task declaring them is **refused** rather than parsing into silence. Since
    /// unknown keys are ignored by design, a key shaped like a control has to exist here to be
    /// rejected at all.
    ///
    /// Any shape is taken ([`RawIgnored`]), for the reason that type gives: as a list of strings,
    /// `deny = "curl"` was a type error, and recovery dropped the key with a notice — so the task
    /// that a correctly typed `deny` refuses ran instead, with nothing restricting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) allow: Option<RawIgnored>,
    /// Refused for the same reason as `allow`, and present for the same reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) deny: Option<RawIgnored>,
    /// The egress this task's cage gets, as allowlist entries. Empty (the default) means an empty
    /// network namespace with no proxy at all. A task's rules are its own: they are served by a
    /// per-invocation proxy, never by the session's, so a task credential is unreachable from the
    /// agent's lane.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) network: Vec<String>,
    /// The `mise:` tools this task's command needs, installed host-side into the project's task
    /// pool and bound **read-only** into the task cage. Only the `mise:` prefix is accepted: every
    /// other backend already builds host-side into the shared store, which a task cage mounts
    /// read-only, so its binaries are on a task's path with nothing to declare here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) packages: Vec<String>,
    /// The bundle this entry came from, stamped when a bundle is folded into an app that names it
    /// in `use`. Never read from or written to a config file — the fold happens before validation,
    /// which is exactly why the bundle's name has to be carried rather than recovered afterwards.
    #[serde(skip)]
    pub(crate) from_bundle: Option<String>,
    /// Every key of this table sbx does not know, kept so it can be reported by
    /// `warn_unknown_task_keys`. Unknown keys stay ignored, as everywhere else in this schema; what
    /// the bag buys is that the reader is told. The cost of the silence is highest here, and it is
    /// the reason this table has one: `spawn` absent means no exec supervision at all, so a
    /// misspelling of it reads as a confined command and is none — the same failure
    /// [`RawTaskExecNode::rest`] exists to avoid one level down.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The shapes `spawn` accepts. A string is one program with nothing under it, a list is several,
/// and a table reads as "this program may run these" — a parent→child *graph*.
///
/// The graph form parses so that it can be **refused with its own reason** rather than as a type
/// error: what is enforced today is the flat set (a filter is inherited across `fork` and `exec`, so
/// a rule governs the whole cage at any depth, not one parent's children). Accepting the graph and
/// flattening it would be the worst of both — a declaration that reads as a per-parent restriction
/// and is none.
///
/// A graph has **two plausible spellings** and both have to reach that refusal. Whatever shape is
/// not accepted still has to *parse*, because an untagged variant that matches nothing is not a
/// refusal — it is a deserialization error, and a deserialization error is reported against the
/// file, so one mis-shaped key would take every other task and every other section down with it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawTaskSpawn {
    /// `spawn = "git"` — one program, nothing under it.
    One(String),
    /// `spawn = ["git", "less"]` — the enforced form.
    Flat(Vec<RawSpawnEntry>),
    /// `spawn = { git = ["git-remote-https"] }` — parsed to be refused, not applied.
    Nested(BTreeMap<String, RawTaskSpawn>),
}

/// One program's own node in a task's exec graph: what **it** may run.
///
/// A section rather than a list entry because a section body stays flat — a program that runs a
/// dozen others is a twelve-element list under one header, never twelve levels of indentation — and
/// because a section can gain a field later where a string cannot.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawTaskExecNode {
    /// What this program may run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) spawn: Option<RawTaskSpawn>,
    /// Everything else written in the section, kept so it can be **refused**. Unknown keys are
    /// ignored by design, so a deeper section (`[task.t.exec.git.ssh]`, which lands here as a table)
    /// and a misspelled key would both be silent — and a node that means less than it says is the
    /// one failure this whole field exists to avoid.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// One `[network.reserve."<entry>"]` table: the programs a destination is reserved for.
///
/// No `deny_unknown_fields`, like every other table here: an unknown key lands in `rest` and is
/// reported. `by` is optional at the parse layer only so that a reservation naming no program is
/// refused with a sentence that says so rather than a parse error for the whole file.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawReserve {
    /// The programs that may reach the destination: a bare name, an absolute in-cage path, or
    /// `sha256:<hex>`, as `[secret] by` reads them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) by: Option<Vec<String>>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// A value kept only for its key's sake: whatever was written under an unknown key is about to be
/// refused, so its content is never read. Accepting *any* shape is the point — a type that could
/// fail to deserialize would report against the whole file, taking every other declaration in it
/// down over a key that was already going to be rejected on its own.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawIgnored;

impl<'de> Deserialize<'de> for RawIgnored {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(d).map(|_| RawIgnored)
    }
}

/// Written back as an empty table, because a profile that holds one of these still has to be
/// writable: `sbx app export` serializes what was *parsed*, and TOML has no unit — a unit here
/// failed the whole export with "unsupported unit type", naming neither the app nor the key. An
/// empty table keeps the key visible, parses back to this same value, and is refused at load exactly
/// as it was before the round-trip.
impl Serialize for RawIgnored {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(std::iter::empty::<((), ())>())
    }
}

/// The value of a field that restricts the entry holding it, read whatever its shape: what the
/// field takes, or the fact that it is something else.
///
/// Under the field's own type, another shape is a type error, and [`parse_layer`] drops the value of
/// one with a notice: the entry would stand without what restricts it. Read in any shape, the value
/// reaches the check of its entry, which leaves the entry out and names the field
/// ([`Self::typed`]). For a value whose absence widens more than one entry, see [`WIDENING_DROPS`].
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum AnyShape<T> {
    /// A value of the type the field takes.
    Typed(T),
    /// A value of another type, whose content is not kept.
    Mistyped(RawIgnored),
}

impl<T> AnyShape<T> {
    /// What the field `field` holds, when it holds something; or, for a value of another type than
    /// the `takes` it is documented to take, why the entry is left out.
    pub(crate) fn typed<'a>(
        held: Option<&'a Self>,
        field: &str,
        takes: &str,
    ) -> Result<Option<&'a T>, String> {
        match held {
            None => Ok(None),
            Some(AnyShape::Typed(value)) => Ok(Some(value)),
            Some(AnyShape::Mistyped(_)) => Err(format!(
                "`{field}` is not of the type it takes, {takes}: nothing says what it was meant to \
                 restrict"
            )),
        }
    }
}

/// One element of a `spawn` list: a program name, or a table under it.
///
/// The table exists here for the same reason [`RawTaskSpawn::Nested`] does — so that
/// `spawn = ["git", { ssh = ["gpg"] }]` is a task that gets refused by name rather than a file that
/// fails to load.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawSpawnEntry {
    /// `"git"` — a program.
    Name(String),
    /// `{ ssh = ["gpg"] }` — parsed to be refused, not applied.
    Nested(BTreeMap<String, RawTaskSpawn>),
}

/// The two shapes a task parameter accepts: the terse pattern string, or a table adding `enum` and
/// `default`. An untagged enum so both TOML forms parse.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawTaskParam {
    /// `sql = "^SELECT [A-Za-z ]+$"` — the pattern the value must match, anchored by the author.
    Pattern(String),
    /// `sql = { match = "...", default = "...", enum = ["a", "b"] }`.
    Table(RawTaskParamTable),
}

/// The table form of a task parameter: at most one of `match`/`enum` bounds the value, and
/// `default` makes it optional.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawTaskParamTable {
    /// A regular expression the whole value must match.
    #[serde(rename = "match")]
    pub(crate) pattern: Option<String>,
    /// The exact set of accepted values.
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) choices: Vec<String>,
    /// The value used when the caller supplies none, which also makes the parameter optional.
    pub(crate) default: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The two shapes a task credential accepts: the terse resolver ref (or terse key), or a table
/// adding `encode` and a description. An untagged enum so both TOML forms parse.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum RawTaskSecret {
    /// `PGPASSWORD = "sops://secrets.enc.yaml#db.password"`.
    Ref(String),
    /// `PGPASSWORD = { from = "...", encode = "base64" }`.
    Table(RawTaskSecretTable),
}

/// The table form of a task credential.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawTaskSecretTable {
    /// A terse key expanded through `[secret.defaults]`, optionally pinned `key@resolver`.
    pub(crate) key: Option<String>,
    /// An explicit resolver ref, or a fallback chain tried in order.
    pub(crate) from: Option<SecretFrom>,
    /// How the resolved value is rendered into the variable: `raw` (the default), `base64`, `url`,
    /// or `json-string`. Every encoding registers its rendered form for substitution, so a value
    /// cannot reach a text sink in a spelling the redactor does not know.
    pub(crate) encode: Option<String>,
    /// A one-line description of the credential, for the inventory.
    pub(crate) description: Option<String>,
    /// Unknown keys in this table, kept so they can be reported.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The two shapes a secret's `from` accepts: a single resolver ref string, or a list of refs
/// tried in order. An untagged enum so both TOML forms parse — `from = "env://VAR"` and
/// `from = ["env://VAR", "file:///p"]` — keeping the single-source case a one-liner.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum SecretFrom {
    /// `from = "env://VAR"`.
    One(String),
    /// `from = ["env://VAR", "file:///p"]`.
    Many(Vec<String>),
}

/// The two shapes the `network` field accepts: a bare posture string, or a table for the
/// filtered-egress carve-out lists. An untagged enum so both TOML forms parse — `network = "none"`
/// and `[network] mode = "deny"` (or `"allow"`/`"ask"`) — keeping the simple case a one-liner.
// The table variant is far larger than the bare-string one, and deliberately so: this is a
// deserialization shape, built once per config layer and consumed immediately into the resolved
// view. Boxing it would add an indirection to every field read to save a stack copy that happens a
// handful of times per launch.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum NetworkField {
    /// `network = "none"` | `"shared"` | `"deny"` | `"allow"` | `"ask"`.
    Posture(String),
    /// `[network] mode = "<mode>"` with optional `allow`/`deny` carve-out lists.
    Table(NetworkTable),
}

/// The table form of the `network` field: a mode plus the egress carve-out entries (IPs, domains,
/// `*.domain` wildcards, exact URLs — classified later). Under `deny` mode `allow` lists what may
/// reach; under `allow` mode `deny` lists what may not; under `ask` mode `allow` auto-passes and
/// `deny` auto-fails, everything else parks. `deny` always wins. `ask_timeout` (a duration like
/// `"90s"`/`"5m"`, or absent for an indefinite wait) bounds a parked `ask` request, and
/// `ask_notice = false` silences the inline stderr park alert (the request still parks).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct NetworkTable {
    /// The egress mode. Absent means "inherit the mode from the parent config layer" (an app takes
    /// the baseline's mode, a project takes the global's) while keeping this table's own
    /// `allow`/`deny` rules; only a filtering `deny`/`ask` is inherited — an `allow` denylist,
    /// `shared`/`none`, or no parent posture all fall back to the safe `deny`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default)]
    pub(crate) allow: Vec<String>,
    #[serde(default)]
    pub(crate) deny: Vec<String>,
    /// Log-suppression entries (SELinux `dontaudit`): a **denied** request matching one is still
    /// refused and still counted in `sbx net stats`, but its refusal is kept out of the default
    /// `sbx net logs` view (`sbx net logs --all` shows it). Same entry grammar as `allow`/`deny`
    /// (hosts, `*.domain`, exact URLs, `re:`, ports, `{VERB}` prefixes, `@group` references). A
    /// pure logging filter — it never changes a verdict. Trusted/global-only like the rest of the
    /// table.
    #[serde(default)]
    pub(crate) mute: Vec<String>,
    /// Hosts the egress proxy man-in-the-middles as **HTTP/2** (ALPN `h2`, for gRPC) instead of the
    /// default HTTP/1.1. Each entry is an exact hostname or a `*.domain` subdomain wildcard, with an
    /// optional port (`grpc.example.com` for any port, `grpc.example.com:443` for that port only,
    /// `*.example.com` for the apex and every subdomain — the same spoof-safe rule as an `allow`
    /// `*.domain`). Selecting HTTP/2 is orthogonal to the verdict — a host must still be permitted by
    /// an `allow` rule, and every gRPC stream is inspected and verdict-checked (method + `:path` =
    /// `/pkg.Service/Method`) exactly like the HTTP/1.1 path. Transport selection happens at
    /// CONNECT/ALPN time (host:port only, no path), so there is no `re:`/`host/path` form here; and
    /// because the designation is ALPN-h2-only, a wildcard covering a host the client speaks HTTP/1.1
    /// to will fail that host's handshake — prefer exact hosts unless every subdomain is gRPC/h2.
    /// Trusted/global-only like the rest of the table; a malformed entry is dropped with a warning
    /// (fail-closed — that host keeps HTTP/1.1).
    #[serde(default)]
    pub(crate) http2: Vec<String>,
    /// DNS cache TTL in seconds for the egress proxy's host-side resolver. The proxy resolves an
    /// allowed host once and reuses the address for this long, so a long build that fetches from one
    /// host (e.g. `cache.nixos.org`) thousands of times resolves it once instead of per request —
    /// robust against a transient resolver hiccup. Absent means the default (60); `0` disables the
    /// cache (resolve every request). Trusted/global-only like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dns_cache_ttl: Option<u64>,
    /// Whether the egress proxy may carry a request over an upstream connection an earlier request
    /// left behind, instead of opening and validating a new one every time. **On by default**; set
    /// it to `false` to make every request open and validate its own. It changes nothing about which
    /// requests are permitted: a reused connection is offered only to a request going to the same
    /// host and port **and** carrying the same injected credentials, and only after a response that
    /// ended exactly where its framing said it would. What it buys is the TLS handshake, which
    /// dominates the cost of a small request: measured in a cage against a CDN, 7.4 ms per request
    /// against 24.5 ms without it, over two thousand. The residual it accepts: an upstream may close
    /// a reusable connection at any moment, and a request the proxy must not send a second time (a
    /// `POST`, a `PATCH`) gets a `502` (`upstream-closed`) instead of a response, leaving the choice
    /// to repeat it with the client. Trusted/global-only like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pool: Option<bool>,
    /// How long a connection may sit idle before the egress proxy lets it go, as a duration
    /// (`"30s"`, `"2m"`). It answers one question on both of a request's legs: how long the cage's
    /// tunnel waits for the next request before closing, and how stale a parked upstream connection
    /// may be and still be handed to one. Absent means the default (10 seconds).
    ///
    /// Longer suits a caller that comes back after thinking — an agent between API calls keeps its
    /// tunnel instead of paying for a new handshake — at the price of a host thread and a descriptor
    /// held per idle connection, bounded by `max_connections`, and of a slightly wider window in
    /// which an upstream closes a parked connection before the proxy uses it (that request gets a
    /// `502 upstream-closed`, never a silent failure). Shorter gives those back and re-handshakes
    /// more often. Inert when `pool = false`, which holds nothing on either leg. A zero or malformed
    /// value is warned and ignored (`pool = false` is how reuse is turned off). Trusted/global-only
    /// like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) idle_timeout: Option<String>,
    /// The most client connections the egress proxy serves at once. Absent means the default (512).
    /// A connection beyond the cap is refused with a `503` naming `connection-cap` rather than
    /// queued, so an in-cage caller cannot exhaust host threads and descriptors by opening
    /// connections faster than they complete.
    ///
    /// The direction that matters is up: raising it raises exactly what the cap bounds. It is worth
    /// raising for a workload that genuinely fetches in that much parallel and is being refused for
    /// it — `sbx net logs` names the refusal — and worth leaving alone otherwise. A tunnel that
    /// serves several requests holds one connection for all of them, so this counts callers rather
    /// than requests. Zero is warned and ignored. Trusted/global-only like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_connections: Option<usize>,
    /// The most of one request body the egress proxy holds in memory, in MiB. Absent means the
    /// default (64).
    ///
    /// It is reached by a `Transfer-Encoding: chunked` request, which has to be buffered whole to be
    /// re-framed with a length the upstream can trust, and by one a signer asked for a digest over.
    /// A `Content-Length` body larger than this is *streamed*, not refused: only a body sbx must
    /// hold meets the ceiling. Raise it for a workload that genuinely streams uploads larger than
    /// this, and note what it multiplies: the proxy runs host-side, outside the cage's memory cgroup,
    /// so the sum it will hold across every connection is a fixed multiple of this number. Zero is
    /// warned and ignored. Trusted/global-only like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) body_max_mb: Option<u64>,
    /// Whether the cage's CA bundle carries the public root certificates after the per-session MITM
    /// CA. **On by default**; set it to `false` to hand the cage the MITM CA alone. Under a filtering
    /// posture the MITM CA is the only anchor that verifies anything: every byte the cage receives is
    /// re-signed by it, so the roots are inert and cost real time — a bundle grows to ~460 KB and 120
    /// certificates, which a client loading its store per connection pays for every time. What the
    /// roots buy is shape: a one-certificate file is an unusual CA store, and a client that
    /// sanity-checks it can reject the launch outright. Set `false` only for a cage whose tools are
    /// known not to make that check. A `tcp://` rule overrides the choice — a spliced stream is
    /// authenticated by the client against the real server, so the roots are then load-bearing and
    /// stay, with a warning. Trusted/global-only like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ca_roots: Option<bool>,
    /// How much of each permitted exchange the egress proxy retains for `sbx net logs
    /// --with-headers`/`--with-body`: `"off"` (the default), `"headers"` (the request and response
    /// heads), or `"bodies"` (those plus a bounded prefix of each body). Never a verdict — a
    /// captured request was already allowed, and capturing changes nothing about what is. What it
    /// changes is how much plaintext the launch holds in memory, which is why it is
    /// trusted/global-only like the rest of the table: an untrusted project cannot start capturing
    /// its own traffic. An unknown level is refused with a warning and `off` applies (fail-closed)
    /// — applied rather than assumed, because an overlay that amends a layer below starts from that
    /// layer's level and a level merely dropped would have left it capturing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) capture: Option<String>,
    /// What happens when a configured secret is seen leaving through a **WebSocket** tunnel:
    /// `"warn"` (the default) records the sighting on the tunnel's event and keeps relaying, and
    /// `"block"` records it and closes the tunnel.
    ///
    /// It is a setting rather than a posture because a WebSocket has no request to refuse: past the
    /// `101` there is one tunnel two peers agreed the framing of, relayed byte for byte, so the only
    /// refusal available is tearing it down — and that ends a live conversation on a byte-exact
    /// match, which may be the app legitimately echoing a value that looks like the secret. What
    /// `"block"` buys is bounded by how the bytes arrive: the scan runs on each chunk read from the
    /// cage before that chunk is written on, so a secret whole inside one chunk never crosses, while
    /// one split across chunks has had its first part relayed before the match completes; a
    /// compressed message is inflated as it arrives, so the same holds of the text it carries. An
    /// unknown value is refused with a warning and the **strict** posture applies instead, as
    /// `capture` above applies its own `off`. The difference is which spelling that is: here the
    /// permissive value is the one a policy carries unasked, so leaving it in place would keep the
    /// weaker setting on a value its author most likely wrote to mean `"block"`. A value of the
    /// wrong type (`true`) costs the file for the same reason, since dropping it would leave
    /// `"warn"` in force: see [`WIDENING_DROPS`]. Trusted/global-only like the rest of the table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) websocket_secret: Option<String>,
    /// The per-body capture cap in KiB, meaningful only with `capture = "bodies"`. It is ignored
    /// otherwise, and named in a warning whenever the effective level is not `bodies` — `off` and
    /// `headers` ignore it exactly as a missing `capture` does. Absent means the default (8); the
    /// value is clamped to the ceiling (1024) rather than refused, since asking for more retains
    /// fewer exchanges rather than more bytes. The head side has its own independent bound, so a
    /// header flood cannot eat the body budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) capture_max_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ask_timeout: Option<String>,
    /// Whether to print the `ask`-mode park notice to stderr when a request parks. On by default; a
    /// trusted layer may set `false` to silence the inline alert — the request still parks, answer it
    /// with `sbx net pending`. Inert outside `ask` mode. Absent means "inherit" — a layer that does
    /// not mention it does not change the inherited value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ask_notice: Option<bool>,
    /// Whether the egress proxy records its per-host decision counters (`sbx net stats`). On by
    /// default; a trusted layer may set `false` to turn the audit off (`true` re-enables it). Absent
    /// means "inherit" — a layer that does not mention it does not change the inherited value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stats: Option<bool>,
    /// The HTTP verbs an **app's** unscoped (`{...}`-less) allow rules default to — its read-by-default
    /// posture. Only meaningful on an `[app.<name>.network]` (or an imported profile's `[network]`):
    /// every Mode-B app defaults to `["GET","HEAD"]` so an agent reads but does not write unless a
    /// rule opts a host out with `{*}`/`{VERB}`; this field overrides that default for the app (e.g.
    /// `["GET","POST"]`, or `["*"]` for all verbs). Ignored on the baseline `[network]` — `sbx run`
    /// (Mode A) stays all-verbs. Absent means the built-in `["GET","HEAD"]` app default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_methods: Option<Vec<String>>,
    /// Hosts that are one service, for a credential the cage obtained by its own sign-in. Each
    /// entry is a group, and a credential learned on any host of a group is not refused on its way
    /// to the others.
    ///
    /// The outbound tripwire exempts a learned credential on the host it was acquired on, and only
    /// there. A service is not one host: an app that signs in on one name and calls its API on
    /// another sends its own session token somewhere sbx never saw it acquired, which has the shape
    /// of an exfiltration and is refused as one. Claude Desktop is the shipped example — the OAuth
    /// exchange lands on `api.anthropic.com` while the account API is on `claude.ai` — and without
    /// a group its settings, conversation list and session state are refused while its message
    /// traffic keeps working.
    ///
    /// Nothing infers a group. Two names belonging to one service share no property a resolver can
    /// read: the registrable domains differ in that very example. Declaring one widens where a
    /// learned credential may travel, so it is a security field, gated like the rest of the table,
    /// and one written wider than the service it names widens the tripwire without saying so.
    ///
    /// An entry is a hostname or a `*.domain` wildcard, which covers the apex and every subdomain
    /// under the separator rule an `allow` list's wildcard obeys, so a service spread over regional
    /// names is written once.
    ///
    /// A group needs two hosts to mean anything — unless its one entry is a `*.domain` wildcard,
    /// which widens the exemption from the acquiring host to a whole domain and so says something
    /// on its own — and no group may cover an entry an earlier one already covers, which would
    /// leave "the same service" ambiguous rather than merely wide. Either shape is dropped with a
    /// warning, which is the fail-closed direction: the tripwire then keeps the per-host exemption
    /// it had before the declaration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) shared_credential: Vec<Vec<String>>,
    /// Destinations reserved for named programs, `[network.reserve."<entry>"] by = [ … ]`. The key
    /// is an egress entry naming hosts and ports — an IP, a host, a `*.domain`, on any scheme
    /// (`tcp://`, `http://`), or an `@group` of such entries — and `by` the programs that may reach
    /// it, in the grammar of `[secret] by`.
    ///
    /// The entry is allowed for those programs, and refused for every other one with a `403
    /// by-mismatch`, even where a wider `allow` rule covers it: `*.github.com` stays open to every
    /// program while `codeload.github.com` is git's alone. A guardrail, as `[secret] by` is: the
    /// program is named from the binary the connection's holder runs, which a determined agent can
    /// arrange.
    ///
    /// A sub-table, so it sits with `groups` after the scalar fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) reserve: BTreeMap<String, RawReserve>,
    /// Named reusable egress groups, `[network.groups]` — each `name = [ "<entry>", … ]`, where an
    /// entry is any egress rule string the `allow`/`deny` lists accept (an IP, host, `*.domain`,
    /// exact URL, `re:` regex, or `tcp://` L4 target, with an optional `{VERB,…}` method prefix).
    /// An `allow`/`deny`/`mute` list references a group by `@<name>`; the reference expands to
    /// these entries.
    ///
    /// A group is a *vocabulary*, not a posture: it declares what a name stands for and grants
    /// nothing on its own. Groups expand into egress rules, so they are read **only from the
    /// top-level `[network]` of the global config** (trusted by its location). Declared anywhere
    /// else — a project, an `[app.<name>.network]`, a one-shot override — the table is ignored with
    /// a warning; those layers reference a global group with `@<name>` instead.
    ///
    /// Declaring a group commits the file to the table form of `network`: TOML cannot extend the
    /// bare-string `network = "deny"` with a `[network.groups]` sub-table, so a config that defines
    /// groups writes its posture as `[network] mode = "…"`.
    ///
    /// Last of the ordinary fields, with `reserve`, because the two are the sub-tables: TOML emits a
    /// nested table after the scalars of its parent, so a field declared below them would serialize
    /// into the group table.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) groups: BTreeMap<String, Vec<String>>,
    /// Unknown keys in this table, kept so they can be reported. `[network]` is the largest table in
    /// the schema and the one most often written by hand, so a key that lands here — a misspelling,
    /// or a field placed at the wrong depth — is a rule the reader believes governs a launch and
    /// which governs nothing. Ignoring it is the deliberate forward-compatibility policy (a config
    /// written for a newer sbx must still load); saying nothing about it is not.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The two shapes the `proc` field accepts: a bare mode string, or a table for the exec-target
/// lists. An untagged enum so both TOML forms parse — `proc = "observe"` and
/// `[proc] mode = "enforce"` with `allow`/`deny` — keeping the simple case a one-liner. The string
/// case must come first for serde untagged to prefer it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum ProcField {
    /// `proc = "off"` | `"observe"` | `"enforce"` | `"ask"`.
    Mode(String),
    /// `[proc] mode = "<mode>"` with optional `allow`/`deny` exec-target lists.
    Table(ProcTable),
}

/// The table form of the `proc` field: a mode plus the exec-target lists. Under `enforce` a `deny`
/// target is blocked and everything else runs (a denylist); under `ask` a `deny` target is blocked,
/// an `allow` target runs, and an unmatched target parks. `deny` always wins. Each entry is a
/// shell-style glob matching the exec path (a rule with `/`) or its basename (a rule without) —
/// `curl`, `ssh`, `/usr/bin/*`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct ProcTable {
    /// The exec mode. Absent means "inherit the mode from the parent config layer" while keeping this
    /// table's own `allow`/`deny` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default)]
    pub(crate) allow: Vec<String>,
    #[serde(default)]
    pub(crate) deny: Vec<String>,
    /// Unknown keys in this table, kept so they can be reported. The sharpest silence in the
    /// schema was here: a misspelled `deny` left `mode = "enforce"` enforcing an empty list, and
    /// `config show` printed the mode that did take effect beside the rules that did not.
    ///
    /// Reported, never refused at the parse layer — this is an untagged-enum variant
    /// ([`ProcField`]), so a rejected key fails the variant and drops the whole config layer.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The two shapes the `notify` field accepts: a bare mode string, or a table for the per-event
/// settings. An untagged enum so both TOML forms parse — `notify = "off"` and `[notify] mode = "once"`
/// with `events` — keeping the simple case a one-liner. The string case must come first for serde
/// untagged to prefer it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum NotifyField {
    /// `notify = "off"` | `"once"` | `"always"`.
    Mode(String),
    /// `[notify] mode = "<mode>"` with an optional `events` list or table.
    Table(NotifyTable),
}

/// The table form of the `notify` field: a mode for every event, plus an optional per-event `events`
/// refinement.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct NotifyTable {
    /// The mode every event takes unless `events` says otherwise. Absent means "inherit from the
    /// parent config layer" while keeping this table's own per-event settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) events: Option<NotifyEvents>,
    /// How long one problem stays quiet after being announced, as a duration (`"5m"`, `"90s"`,
    /// `"2h"`). Only meaningful under `always`: it turns "every occurrence" into "at most once per
    /// period, per problem", which is what keeps an agent looping for an hour from putting the same
    /// notification back in front of you every few seconds. Absent (or `"0"`) means every occurrence
    /// is announced, and `once` ignores it — that mode never repeats at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) repeat_after: Option<String>,
    /// Unknown keys in this table, kept so they can be reported — a misspelled `events` or
    /// `repeat_after` otherwise leaves the mode in force and the refinement written beside it
    /// silently absent. Reported, never refused at the parse layer: this is an untagged-enum
    /// variant ([`NotifyField`]), so a rejected key fails the variant and drops the whole layer.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

/// The two shapes `events` accepts, an untagged enum so both TOML forms parse.
///
/// A list (`events = ["network", "proc"]`) is an **inclusion**: the named events take the table's
/// mode and every other event is silenced — the short way to say "only tell me about these". A table
/// (`[notify.events] network = "always"`) sets a mode per event and leaves the unnamed ones on the
/// table's mode, which is how one noisy lens is turned down without touching the rest.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum NotifyEvents {
    /// `events = ["network", "proc"]` — these only, at the table's mode.
    List(Vec<String>),
    /// `[notify.events] network = "always"` — a mode per named event.
    Map(BTreeMap<String, String>),
}

/// How deep [`locate_type_error`] will go looking for the key at fault. The schema nests further
/// than a `[task.<name>].<field>`: an `[app.<name>.network].<field>` is four steps, an
/// `[app.<name>.task.<t>.exec.<program>].spawn` is seven, and a field of an
/// `[[app.<name>.task.<t>.inject."<host>"]]`, the deepest value it takes, is eight, the element of
/// the array being a step. A ceiling short of that costs the whole sub-table it stopped on, so a
/// mistyped `allow` under an app's `[network]` would take the `mode` beside it, which is the
/// opposite of the rule this search serves.
const LOCATE_DEPTH: usize = 8;

/// How many bytes of document [`locate_type_error`] may re-read, over one parse of one file, before
/// it gives up. See [`Budget`].
const LOCATE_BUDGET: usize = 4 * 1024 * 1024;

/// How much re-reading one parse may spend looking for the key at fault, and how much it has.
///
/// Every candidate the search tries costs a copy of the whole document, its rendering and a typed
/// parse of the result, so the work is the number of candidates **times** the size of the file. A
/// ceiling on the candidates alone left the size free: a `.sbx.toml` near the safety gate's ceiling,
/// with one mistyped value placed behind decoys at every level, stalled every command run in its
/// directory, and a third-party profile did the same to `sbx app import`. So the bound is on bytes
/// re-read, and it is shared by everything one parse spends, the message included.
///
/// Running out gives up entirely, like the other ways the search fails: the file costs the file,
/// with the parser's own message. Blaming the table the search had reached instead would drop the
/// correct values written beside the mistake, which is what the search exists to keep.
struct Budget {
    /// The most bytes of document this parse may re-read.
    cap: usize,
    /// What it has re-read so far.
    read: usize,
}

impl Budget {
    /// The budget one parse of one file starts with.
    fn full() -> Self {
        Self {
            cap: LOCATE_BUDGET,
            read: 0,
        }
    }

    /// `doc` parsed as `T`, when what is left still covers reading it; `None` when it does not, and
    /// the search is over.
    fn parse<T: serde::de::DeserializeOwned>(
        &mut self,
        doc: &toml_edit::DocumentMut,
    ) -> Option<Result<T, toml::de::Error>> {
        let text = doc.to_string();
        if text.len() > self.cap.saturating_sub(self.read) {
            return None;
        }
        self.read += text.len();
        Some(toml::from_str::<T>(&text))
    }
}

/// Point at the key a *type* error came from, which the parser's own span does not.
///
/// `toml` reports a value nested inside a map against the map's **own** key: a `packages` written
/// as a table under `[task.deploy]` is blamed on `task`, whose header may be sections away from the
/// mistake — and since a failed parse drops the whole file, the reader is left with a caret on a
/// line that is perfectly correct. The document is syntactically valid (only a type is wrong), so
/// the offending key can be found by **elimination**: remove one candidate at a time and re-parse;
/// the one whose removal makes the document load is the culprit. Removal rather than isolation
/// because a sibling may be *required* — deserializing `{task.deploy.packages}` alone would fail on
/// the missing `cmd` and frame the wrong key.
///
/// Returns the dotted path and, when the document still carries its spans, the line it is written
/// on. Gives up quietly — a document with two errors is never fixed by removing one key, and a
/// guess is worse than the parser's own message. It gives up the same way when `budget` runs out.
fn locate_type_error<T: serde::de::DeserializeOwned>(
    text: &str,
    budget: &mut Budget,
) -> Option<(Vec<String>, Option<usize>)> {
    let doc: toml_edit::DocumentMut = text.parse().ok()?;
    let mut path: Vec<String> = Vec::new();

    for _ in 0..LOCATE_DEPTH {
        // Descend only while the blamed value is itself a table: once it is a scalar or an array,
        // it *is* the mistake and there is nothing finer to name.
        let Some(keys) = keys_at(&doc, &path) else {
            break;
        };
        let mut culprit = None;
        for key in &keys {
            let mut trial = doc.clone();
            if remove_at(&mut trial, &path, key) && budget.parse::<T>(&trial)?.is_ok() {
                culprit = Some(key.clone());
                break;
            }
        }
        let Some(culprit) = culprit else {
            // Nothing at this level is the mistake on its own, which is two situations and they
            // must not be answered alike.
            //
            // The table's own *shape* may be what is wrong — a `packages` written as a table does
            // not become a list by losing an entry — and then the path found so far is as fine as
            // the blame gets, so it is kept: a perfectly good `task.deploy.packages` must not be
            // thrown away for want of a finer step.
            //
            // Or the table is the right shape and holds *several* independent mistakes. Removing
            // it then takes the correct settings beside them, which for a security table is the
            // permissive direction: a `[proc]` whose `allow` and `deny` were both written as
            // strings would lose the `mode = "enforce"` above them and launch with the lens off.
            // That is the case [`crate::config::load::read_global`] says must cost the file, so
            // the layer is refused rather than recovered.
            //
            // The two are told apart by emptying the table: if the document parses without its
            // children, the children were the mistake and the correct ones among them would be
            // collateral; if it still does not, the table itself is.
            // Last first: removing an element of an array of tables renumbers the ones after it.
            let mut emptied = doc.clone();
            let cleared = keys
                .iter()
                .rev()
                .all(|key| remove_at(&mut emptied, &path, key));
            if cleared && budget.parse::<T>(&emptied)?.is_ok() {
                return None;
            }
            break;
        };
        path.push(culprit);
    }
    // Nothing located at all: the parser's own message stands, since a guess would be worse.
    if path.is_empty() {
        return None;
    }

    let line = line_of(text, &path);
    Some((path, line))
}

/// A located path as a TOML reader would write it: each key spelled as TOML spells it — bare where
/// it can be, quoted and escaped where it cannot, so `[secret."api.github.com"]` reads as the one key
/// it is rather than as three nested tables, and a key holding a quote stays one key — joined with
/// `.`. An element of an array of tables is written after its key as `[n]`.
pub(super) fn render_path(path: &[String]) -> String {
    let mut out = String::new();
    for step in path {
        if element_index(step).is_some() {
            out.push_str(step);
            continue;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&toml_edit::Key::new(step.as_str()).display_repr());
    }
    out
}

/// The header of the table `name` under `parents` (`app`, `secret.defaults.resolver`), as TOML
/// spells it: a name that is not a bare key is quoted, so `[app."my.app"]` is one app where
/// `[app.my.app]` would be a table of an app `my`.
pub(crate) fn table_header(parents: &str, name: &str) -> String {
    format!("[{parents}.{}]", shown_key(name))
}

/// The key `name` as TOML spells it, bare where it can be and quoted where it cannot, for a message
/// that writes the line it belongs on. Shown as [`crate::diag::visible`] writes it, once it is
/// quoted, since the name is whatever the file holds.
pub(crate) fn shown_key(name: &str) -> String {
    crate::diag::visible(&toml_edit::Key::new(name).display_repr())
}

/// The index a path step names, when it names an element of an array of tables (`[n]`).
///
/// Spelled with brackets so that the step can be told apart from a key named by digits, which is
/// what a table may hold: which of the two a step means is decided by the item it is taken from.
fn element_index(step: &str) -> Option<usize> {
    step.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// One place on a path through a document: a table, or an array of tables whose elements are
/// addressed by [`element_index`].
enum Node<'a> {
    Table(&'a dyn toml_edit::TableLike),
    Tables(&'a toml_edit::ArrayOfTables),
}

impl<'a> Node<'a> {
    /// The node `step` leads to from here, or `None` when it leads to a value or nowhere.
    fn step(self, step: &str) -> Option<Node<'a>> {
        match self {
            Node::Table(table) => node_of(table.get(step)?),
            Node::Tables(tables) => Some(Node::Table(tables.get(element_index(step)?)?)),
        }
    }
}

/// The node `item` is, when it is a table or an array of tables.
fn node_of(item: &toml_edit::Item) -> Option<Node<'_>> {
    match item {
        toml_edit::Item::ArrayOfTables(tables) => Some(Node::Tables(tables)),
        other => other.as_table_like().map(Node::Table),
    }
}

/// The keys of the table at `path`, or `None` when the path does not lead to one. An array of
/// tables answers with its elements, as `[n]` steps.
///
/// Descending into the array is what keeps one mistyped element from costing its siblings: in
/// `[[secret."host"]]`, the search used to stop at the host, and the removal then took every
/// credential declared for it, where the same mistake in a single `[secret."host"]` costs one field.
fn keys_at(doc: &toml_edit::DocumentMut, path: &[String]) -> Option<Vec<String>> {
    let mut node = Node::Table(doc.as_table());
    for step in path {
        node = node.step(step)?;
    }
    Some(match node {
        Node::Table(table) => table.iter().map(|(k, _)| k.to_string()).collect(),
        Node::Tables(tables) => (0..tables.len()).map(|i| format!("[{i}]")).collect(),
    })
}

/// Remove `key` from the table at `path`, or the element `key` names from the array of tables
/// there. False when the path or the key is not there.
fn remove_at(doc: &mut toml_edit::DocumentMut, path: &[String], key: &str) -> bool {
    remove_in_table(doc.as_table_mut(), path, key)
}

/// [`remove_at`] from `table` down: `path` is what is left of the way to the key.
fn remove_in_table(table: &mut dyn toml_edit::TableLike, path: &[String], key: &str) -> bool {
    match path.split_first() {
        None => table.remove(key).is_some(),
        Some((step, rest)) => table
            .get_mut(step)
            .is_some_and(|item| remove_in_item(item, rest, key)),
    }
}

/// [`remove_at`] from `item` down, which may be an array of tables addressed by [`element_index`].
fn remove_in_item(item: &mut toml_edit::Item, path: &[String], key: &str) -> bool {
    match item {
        toml_edit::Item::ArrayOfTables(tables) => match path.split_first() {
            None => match element_index(key) {
                Some(i) if i < tables.len() => {
                    tables.remove(i);
                    true
                }
                _ => false,
            },
            Some((step, rest)) => element_index(step)
                .and_then(|i| tables.get_mut(i))
                .is_some_and(|table| remove_in_table(table, rest, key)),
        },
        other => other
            .as_table_like_mut()
            .is_some_and(|table| remove_in_table(table, path, key)),
    }
}

/// The 1-based line `path` is written on, read from a span-preserving parse of the same text.
fn line_of(text: &str, path: &[String]) -> Option<usize> {
    let doc = toml_edit::Document::parse(text).ok()?;
    let (last, parents) = path.split_last()?;
    let mut node = Node::Table(doc.as_table());
    for step in parents {
        node = node.step(step)?;
    }
    let span = match node {
        Node::Table(table) => table.get(last)?.span()?,
        Node::Tables(tables) => tables.get(element_index(last)?)?.span()?,
    };
    Some(text.get(..span.start)?.matches('\n').count() + 1)
}

/// Append the located key to a parse error, when one can be found within `budget`.
fn with_location<T: serde::de::DeserializeOwned>(
    text: &str,
    message: String,
    budget: &mut Budget,
) -> String {
    match locate_type_error::<T>(text, budget) {
        Some((path, Some(line))) => {
            let path = render_path(&path);
            format!("{message}\n  --> the value at `{path}` (line {line}) is the one at fault")
        }
        Some((path, None)) => {
            let path = render_path(&path);
            format!("{message}\n  --> the value at `{path}` is the one at fault")
        }
        None => message,
    }
}

/// Parse a config **layer**, letting one mistyped value cost the value rather than the file.
///
/// [`parse`] is all-or-nothing, which is what the override blob wants: a document that does not
/// say what it appears to say must not commit. A file already on disk is a different question, and
/// so is an edit to one — [`crate::config::manage`]'s write gate reads a layer through this
/// function too, so that it judges an edit by what the loader will make of it rather than refusing
/// every write over a drop the file already carried. The rule everywhere else in this loader is that a wrong field costs the
/// field and the rest still applies, and a *type* error was the one place it did not: `[network]
/// allow = "github.com"` — a string where a list belongs — dropped the whole `.sbx.toml`, taking
/// `[env]`, `[packages]`, every app and the `mode` the user was relying on with it. The warning
/// named the file, so nothing was hidden; what was lost was everything else the file said.
///
/// The offending key is found by the same elimination [`locate_type_error`] uses for the message,
/// removed, and the document re-parsed. Each removal is reported through `dropped`, with the path
/// and the line, so the field that went is named as loudly as the file used to be.
///
/// The limit is written rather than hidden: elimination can only name a culprit when removing
/// **one** key makes the document parse. A file with two type errors is not recovered, and it
/// still costs the file, with the parser's own message. That is the case this was not built for —
/// a person makes one typo — and pretending otherwise would mean guessing. So is a search that
/// would re-read more than [`LOCATE_BUDGET`] bytes of document, which only a large file needs.
///
/// One mistyped value costs the file too when the rest of it, without that value, could allow more
/// than the file says: a restriction, or what a layer below grants more widely (see
/// [`WIDENING_DROPS`]).
pub(crate) fn parse_layer(bytes: &[u8], dropped: &mut Vec<String>) -> Result<RawConfig, String> {
    // One budget for everything this parse spends searching, the refusal's message included.
    parse_layer_within(bytes, dropped, &mut Budget::full())
}

/// [`parse_layer`] for a project's config, which is read before anyone approved it: one that holds
/// more than sbx reads of such a file ([`ceiling`](super::ceiling)) is refused whole, before anything
/// is made of it.
pub(super) fn parse_project_layer(
    bytes: &[u8],
    dropped: &mut Vec<String>,
) -> Result<RawConfig, String> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        super::ceiling::check(text)?;
    }
    parse_layer(bytes, dropped)
}

/// [`parse_layer`], its search held to `budget`. A file is read with [`Budget::full`]; a smaller
/// budget is how the bound itself is exercised, on documents small enough to generate.
fn parse_layer_within(
    bytes: &[u8],
    dropped: &mut Vec<String>,
    budget: &mut Budget,
) -> Result<RawConfig, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    let first = match toml::from_str::<RawConfig>(text) {
        Ok(cfg) => return Ok(cfg),
        Err(e) => e.to_string(),
    };
    // A syntax error is not recoverable by removing a key: the document does not parse as TOML at
    // all, so there is no table to take one out of.
    let Ok(mut doc) = text.parse::<toml_edit::DocumentMut>() else {
        return Err(with_location::<RawConfig>(text, first, budget));
    };
    for _ in 0..MAX_RECOVERED_FIELDS {
        let Some((steps, line)) = locate_type_error::<RawConfig>(&doc.to_string(), budget) else {
            break;
        };
        let Some((key, parents)) = steps.split_last() else {
            break;
        };
        // A restriction is not dropped on its own: the file without it would allow more than it
        // says. It costs the file instead, and the message still names it.
        if widens(&steps) {
            dropped.clear();
            let path = render_path(&steps);
            let at = line.map(|n| format!(" (line {n})")).unwrap_or_default();
            return Err(format!(
                "{first}\n  --> the value at `{path}`{at} is the one at fault; without it the \
                 rest could allow more than the file says, so the file is refused whole"
            ));
        }
        let why = drop_reason(&doc, &steps);
        if !remove_at(&mut doc, parents, key) {
            break;
        }
        // The steps are carried whole rather than through a dotted string: a key may contain a `.`
        // of its own (`[secret."api.github.com"]`, a quoted app or bundle name), and re-splitting
        // the joined form on `.` produced a path no table has, so the removal failed and the layer
        // was dropped entire — the one outcome this recovery exists to prevent.
        let path = render_path(&steps);
        dropped.push(match line {
            Some(n) => format!("ignoring `{path}` (line {n}): {why}"),
            None => format!("ignoring `{path}`: {why}"),
        });
        if let Some(Ok(cfg)) = budget.parse::<RawConfig>(&doc) {
            return Ok(cfg);
        }
    }
    dropped.clear();
    Err(with_location::<RawConfig>(text, first, budget))
}

/// Why [`parse_layer`] drops the value at `steps` of `doc`. A table that cannot be read without one
/// field ([`REQUIRED_FIELDS`]) is of the right type: the search names it only when that field is at
/// fault, not there or itself mistyped, since a mistyped value it can be read without is dropped
/// alone.
fn drop_reason(doc: &toml_edit::DocumentMut, steps: &[String]) -> String {
    let mut node = Some(Node::Table(doc.as_table()));
    for step in steps {
        node = node.and_then(|at| at.step(step));
    }
    let of_shape = |(shape, _): &&(&[&str], &str)| has_shape(shape, own_steps(steps));
    match (node, REQUIRED_FIELDS.iter().find(of_shape)) {
        (Some(Node::Table(table)), Some((_, field))) if table.contains_key(field) => {
            format!("its `{field}` is {WRONG_TYPE}")
        }
        (Some(Node::Table(_)), Some((_, field))) => format!("it has no `{field}`, {REQUIRED}"),
        _ => format!("it is {WRONG_TYPE}"),
    }
}

/// How [`drop_reason`] says that a value is mistyped.
const WRONG_TYPE: &str = "not the type this field takes";

/// How [`drop_reason`] says that a table lacks a field.
const REQUIRED: &str = "which it needs";

/// Whether `why` is a reason [`parse_layer`] drops a value for: what the write gate of
/// [`crate::config::manage`] tells one by.
pub(crate) fn is_drop_reason(why: &str) -> bool {
    why.contains(WRONG_TYPE) || names_a_missing_field(why)
}

/// Whether the reason is a field the table lacks, so that no type is to be checked.
pub(crate) fn names_a_missing_field(why: &str) -> bool {
    why.contains("it has no `") && why.contains(REQUIRED)
}

/// The tables read whole or not at all for want of one field, and that field, each a path of keys
/// as in [`WIDENING_DROPS`]. One left out is said to be of the wrong type when it is dropped.
const REQUIRED_FIELDS: &[(&[&str], &str)] = &[
    (&["service", "*", "ready"], "tcp"),
    (&["flakes", "*"], "flake"),
    (&["secret", "defaults", "sops"], "file"),
    (&["secret", "defaults", "file"], "dir"),
];

/// How many mistyped values [`parse_layer`] will drop before giving the file up. Elimination names
/// a culprit only when removing one key makes the document parse, so in practice the loop runs
/// once; the bound is what keeps a pathological document from re-parsing the file all day.
const MAX_RECOVERED_FIELDS: usize = 4;

/// The values [`parse_layer`] will not drop on their own, because a layer without one of them may
/// say **less** than was written in the direction that matters: it allows more.
///
/// Recovery drops the mistyped value and keeps the rest, which is right for what a field *grants*
/// (`network.allow` gone is fewer hosts) and wrong for what it *restricts*. Two kinds are listed.
/// A list or a switch whose absence is its permissive end: a `deny`, `readonly` or `scan` list
/// falls to empty, `network.reserve` and each entry of it to a destination open to every program,
/// `ssh_agent.confirm` to signing unasked, `network.websocket_secret` to relaying a secret seen
/// leaving through a WebSocket, a task's `spawn` to no exec supervision at all, its `exec` and each
/// section of it to a task that runs without any where the section would refuse it, the task
/// defaults' `nonce` to placeholders a command can forge; a single mistake in
/// `proc.deny = ["sh", 5]` launched `enforce` with nothing denied. An `[apps.network]` falls to no
/// `deny` for any app of the project, and an app's `use` to its bundles' `deny` and `reserve` left
/// out with their tools. And a posture, whose absence
/// leaves the layer below in force whatever it is: `network` and `proc` with their `mode`, `gui`,
/// `gpu`, `audio`, `dbus`, `allow_insecure_http` and `fs.git_writable`; a project's `gpu = "no"`
/// over a global `gpu = true` ran with the render node open, and a project's
/// `git_writable = "no"` over a global `true` left the cage writing the hooks the host's git runs. The mistyped value does
/// not say which side it meant, and the layer below may be the wider, as for a posture written with
/// the right type that sbx does not recognize, which stops a launch too. A project's `[broker.<name>]`
/// is one, as its `allow` replaces the global one's, and so are `observe.record`, which keeps the
/// cage's command lines on disk, and `apps.read_project_pool`, granted to a trusted project that
/// says nothing of it. A broker's `secret` is listed too: without it the broker would start with no
/// credential, where one that cannot be read keeps it from starting. An app's `network.capture` and
/// `network.default_methods` amend its profile's, which may keep bodies or open every method. So is
/// each table that holds one of these beside what it grants: written as a value, or as an array of
/// tables (`[[proc]]`), it is dropped with all it holds, an `[app.<name>]` with the postures it sets
/// over the profile's. `binds` may make read-only what a layer below mounts writable, and an entry
/// whose `mode` alone is mistyped is read-only without it. A `[secret.<host>]` and a `[task.<name>]` are such tables too, dropped with the
/// `by` or the `stdout` they set over the declaration of the layer below. Such a value costs the
/// file instead, as two mistakes do, and a file that cannot be read stops a launch, the global
/// config's and a project's alike.
///
/// The `by` of a reservation is not listed: an entry left without one names no program, and a launch
/// stops on it. A field whose entry can be left out alone is read in any shape instead ([`AnyShape`]),
/// as the `by` of a credential is. A value that bounds or tunes a posture rather than decides it is not listed either
/// (a limit falls to the layer below's). One left off this list is recovered as before, so an
/// omission costs what it always did.
///
/// Each shape is a path of keys, `*` standing for any one key, and applies alike under an app's
/// own table (`app.<name>.proc.deny`).
const WIDENING_DROPS: &[&[&str]] = &[
    &["app"],
    &["app", "*"],
    &["binds"],
    &["use"],
    &["apps"],
    &["apps", "network"],
    &["apps", "network", "deny"],
    &["apps", "read_project_pool"],
    &["broker"],
    &["broker", "*"],
    &["broker", "*", "allow"],
    &["broker", "*", "secret"],
    &["observe"],
    &["observe", "record"],
    &["proc"],
    &["proc", "mode"],
    &["proc", "deny"],
    &["fs"],
    &["fs", "deny"],
    &["fs", "readonly"],
    &["fs", "scan"],
    &["fs", "git_writable"],
    &["network"],
    &["network", "mode"],
    &["network", "deny"],
    &["network", "reserve"],
    &["network", "reserve", "*"],
    &["network", "websocket_secret"],
    &["network", "capture"],
    &["network", "default_methods"],
    &["gui"],
    &["gpu"],
    &["audio"],
    &["dbus"],
    &["allow_insecure_http"],
    &["secret"],
    &["secret", "*"],
    &["ssh_agent"],
    &["ssh_agent", "confirm"],
    &["task"],
    &["task", "*"],
    &["task", "*", "spawn"],
    &["task", "*", "exec"],
    &["task", "*", "exec", "*"],
    &["task", "defaults", "nonce"],
];

/// Whether dropping the value at `steps` would widen the layer: see [`WIDENING_DROPS`].
///
/// An element of an array of tables is looked for under the name of the array too: in a `[[proc]]`,
/// the value at fault is `proc[0]`, and what is dropped with it is the whole `proc`.
fn widens(steps: &[String]) -> bool {
    let named: Vec<String> = steps
        .iter()
        .filter(|step| element_index(step).is_none())
        .cloned()
        .collect();
    let of_shape = |steps: &[String]| {
        WIDENING_DROPS
            .iter()
            .any(|shape| has_shape(shape, steps) || has_shape(shape, own_steps(steps)))
    };
    of_shape(steps) || of_shape(&named)
}

/// `steps` from the table of the app that holds them, when one does: a shape applies alike there.
fn own_steps(steps: &[String]) -> &[String] {
    match steps {
        [app, _, own @ ..] if app == "app" => own,
        _ => steps,
    }
}

/// Whether `steps` is a path of `shape`, whose `*` stands for any one key.
fn has_shape(shape: &[&str], steps: &[String]) -> bool {
    shape.len() == steps.len()
        && shape
            .iter()
            .zip(steps)
            .all(|(want, step)| *want == "*" || want == step)
}

/// Parse config bytes as TOML, with no recovery. The error is a human-readable string for the
/// caller to report; the one-shot override refuses its invocation on it. A config file on disk
/// goes through [`parse_layer`] instead.
pub(crate) fn parse(bytes: &[u8]) -> Result<RawConfig, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    toml::from_str(text)
        .map_err(|e| with_location::<RawConfig>(text, e.to_string(), &mut Budget::full()))
}

/// Serialize an app as a top-level profile — the inverse of [`parse_app`], producing the portable
/// file `sbx app export` writes. Empty `env`/`binds`/`packages` are skipped (the field attributes),
/// and an unset `Option` is omitted by TOML, so the output is the minimal faithful profile. The
/// error is a human-readable string. Proven a lossless round-trip with [`parse_app`] in the tests,
/// including the `#[serde(flatten)]` secret hosts and the untagged `cmd`/`network`/`from` enums.
pub(crate) fn serialize_app(app: &RawApp) -> Result<String, String> {
    toml::to_string(app).map_err(|e| e.to_string())
}

/// Parse bytes as a single app profile — a top-level [`RawApp`]. A profile file *is* one app
/// (its fields at the top level, no `[app.<name>]` wrapper), and its name comes from the file,
/// not the contents — so the file is name-agnostic and portable. The error is a human-readable
/// string, like [`parse`]. A file written in the inline `[app.<name>]` shape parses here as an
/// empty `RawApp` (the wrapper is an unknown top-level field, ignored); the import path catches
/// that by requiring a `cmd`, so the wrong shape is refused rather than silently mis-imported.
pub(crate) fn parse_app(bytes: &[u8]) -> Result<RawApp, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    toml::from_str(text)
        .map_err(|e| with_location::<RawApp>(text, e.to_string(), &mut Budget::full()))
}

/// Parse bytes as a single tool bundle — a top-level [`RawBundle`]. A bundle file *is* one bundle
/// (its fields at the top level, no `[bundle.<name>]` wrapper), and its name comes from the file
/// rather than from the contents, exactly like an app profile: one name, in one place, so a file
/// and the entry it declares can never disagree.
///
/// A file written in the inline `[bundle.<name>]` shape parses here as an empty bundle (the wrapper
/// lands in [`RawBundle::rest`], the unknown-key trap this table already has), so the wrong shape
/// is reported as a stray key rather than imported as an empty tool.
pub(crate) fn parse_bundle(bytes: &[u8]) -> Result<RawBundle, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    toml::from_str(text)
        .map_err(|e| with_location::<RawBundle>(text, e.to_string(), &mut Budget::full()))
}

/// Serialize a bundle as a top-level fragment — the inverse of [`parse_bundle`], producing the
/// portable file `sbx bundle export` writes and `sbx bundle import` copies. Empty collections are
/// skipped (the field attributes), so the output is the minimal faithful bundle.
pub(crate) fn serialize_bundle(bundle: &RawBundle) -> Result<String, String> {
    toml::to_string(bundle).map_err(|e| e.to_string())
}

/// One reusable egress group as its own file (`net-groups/<name>.toml`) — the portable form
/// `sbx net groups export` writes.
///
/// The entries live under a key because TOML has no top-level array: a group is a `Vec<String>`,
/// not a struct, so `entries` is what stands in for the bare list. The group's *name* is not here
/// at all — it is the file name, the same rule an app profile and a bundle follow.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RawGroupFile {
    /// The group's egress entries, in the grammar of an app's `allow`/`deny`/`mute` list. A `@other`
    /// reference is not one of them: a group may not name a group, so nesting is impossible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) entries: Vec<String>,
    /// Every key of this file sbx does not know, kept so a misspelling is reported rather than
    /// silently leaving the group empty — the `allow = [...]` someone writes here out of habit.
    #[serde(flatten)]
    pub(crate) rest: BTreeMap<String, RawIgnored>,
}

impl From<Vec<String>> for RawGroupFile {
    fn from(entries: Vec<String>) -> Self {
        RawGroupFile {
            entries,
            rest: BTreeMap::new(),
        }
    }
}

/// Parse bytes as a single egress group file — a top-level [`RawGroupFile`].
pub(crate) fn parse_group(bytes: &[u8]) -> Result<RawGroupFile, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    toml::from_str(text)
        .map_err(|e| with_location::<RawGroupFile>(text, e.to_string(), &mut Budget::full()))
}

/// Serialize a group's entries as its own file — the inverse of [`parse_group`].
pub(crate) fn serialize_group(entries: &[String]) -> Result<String, String> {
    toml::to_string(&RawGroupFile::from(entries.to_vec())).map_err(|e| e.to_string())
}

#[cfg(test)]
mod locating {
    use super::*;

    /// The case this exists for, taken from a real mistake: a task's `packages` is a **list** of
    /// `mise:` entries, and writing it as a table makes the parser blame `task` — whose header can
    /// be sections away — while the whole file is dropped on it.
    #[test]
    fn a_type_error_inside_a_named_table_names_the_field_not_the_section() {
        let text = "\
[env]
A = \"b\"

[task.deploy]
cmd = [\"sshpass\", \"-e\", \"ssh\"]

[task.deploy.packages]
sshpass = \"nix:sshpass\"
";
        let err = parse(text.as_bytes()).unwrap_err();
        assert!(
            err.contains("`task.deploy.packages`"),
            "the field at fault must be named: {err}"
        );
        assert!(err.contains("line 7"), "and pointed at its own line: {err}");
        // The parser's own message survives; the location is added, never substituted.
        assert!(
            err.contains("invalid type: map, expected a sequence"),
            "{err}"
        );
    }

    /// A direct field already has a good span, and the located path must agree with it rather than
    /// wander off into a neighbour.
    #[test]
    fn a_top_level_field_locates_to_itself() {
        let err = parse(b"network = 42\n").unwrap_err();
        assert!(err.contains("`network`"), "{err}");
    }

    /// Two mistakes cannot be found by removing one key, so the search gives up and the reader
    /// keeps the parser's own message — a guess would be worse than none.
    #[test]
    fn two_errors_leave_the_original_message_alone() {
        let text = "network = 42\ngui = 7\n";
        let err = parse(text.as_bytes()).unwrap_err();
        assert!(!err.contains("is the one at fault"), "{err}");
    }

    /// Everywhere else in this loader a wrong field costs the field. A *type* error was the one
    /// place it cost the file: `[network] allow = "github.com"` — a string where a list belongs —
    /// made the whole `.sbx.toml` unparseable, so `[env]`, `[packages]`, every app and the `mode`
    /// the user was relying on went with it, and the cage came up on the layer below. The file was
    /// named in a warning, so nothing was hidden; what was lost was everything else it said.
    #[test]
    fn one_mistyped_value_costs_the_value_and_not_the_file() {
        let text =
            "[env]\nKEEPME = \"yes\"\n\n[network]\nmode = \"deny\"\nallow = \"github.com\"\n";
        // Strict parsing is what the override blob wants, and it still refuses.
        assert!(parse(text.as_bytes()).is_err());

        let mut dropped = Vec::new();
        let cfg = parse_layer(text.as_bytes(), &mut dropped)
            .expect("the rest of the layer still parses once the mistyped value is out");
        assert_eq!(cfg.env.get("KEEPME").map(String::as_str), Some("yes"));
        assert!(
            matches!(cfg.network, Some(NetworkField::Table(_))),
            "the table itself survives, holding the `mode` the file declared"
        );
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(
            dropped[0].contains("network.allow") && dropped[0].contains("line 6"),
            "the field that went is named as loudly as the file used to be: {dropped:?}"
        );

        // Witness: the same file with the right type drops nothing and says the same thing.
        let good = text.replace("allow = \"github.com\"", "allow = [\"github.com\"]");
        let mut none = Vec::new();
        let cfg = parse_layer(good.as_bytes(), &mut none).unwrap();
        assert_eq!(cfg.env.get("KEEPME").map(String::as_str), Some("yes"));
        assert!(none.is_empty(), "{none:?}");
    }

    /// A key may carry a `.` of its own — a quoted secret host, app or bundle name. The located
    /// path was joined into one string and re-split on `.`, so the removal looked for tables that
    /// do not exist, failed, and cost the file the recovery exists to save.
    #[test]
    fn a_mistyped_value_under_a_dotted_key_costs_the_value_and_not_the_file() {
        let text = "\
[env]
KEEPME = \"yes\"

[secret.\"api.github.com\"]
header = 5
from = \"env://T\"
";
        assert!(
            parse(text.as_bytes()).is_err(),
            "strict parsing still refuses"
        );

        let mut dropped = Vec::new();
        let cfg = parse_layer(text.as_bytes(), &mut dropped)
            .expect("the rest of the layer still parses once the mistyped value is out");
        assert_eq!(cfg.env.get("KEEPME").map(String::as_str), Some("yes"));
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(
            dropped[0].contains("header"),
            "the field that went is the one named: {dropped:?}"
        );
    }

    /// The schema nests deeper than a `[task.<name>].<field>`: an app's own `[network]` is four
    /// steps down. Stopping short blamed the table, so removing it took the `mode` written beside
    /// the mistake and the app fell back to the posture of the layer below.
    #[test]
    fn a_mistyped_value_in_an_apps_network_costs_the_value_and_keeps_the_mode() {
        let text = "\
[app.a]
cmd = [\"x\"]

[app.a.network]
mode = \"deny\"
allow = \"github.com\"
";
        let mut dropped = Vec::new();
        let cfg = parse_layer(text.as_bytes(), &mut dropped)
            .expect("the rest of the layer still parses once the mistyped value is out");
        let network = cfg.app["a"]
            .network
            .as_ref()
            .expect("the app keeps its own network table");
        assert!(
            matches!(network, NetworkField::Table(t) if t.mode.as_deref() == Some("deny")),
            "the posture written beside the mistake survives it: {network:?}"
        );
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(
            dropped[0].contains("app.a.network.allow"),
            "the value is named, not the table it sits in: {dropped:?}"
        );
    }

    /// The written limit. Elimination names a culprit only when removing one key makes the document
    /// parse, so two mistyped values are not recovered — and then the file costs the file, with the
    /// parser's own message and nothing dropped behind the reader's back.
    #[test]
    fn two_mistyped_values_still_cost_the_file_and_report_nothing_dropped() {
        let mut dropped = Vec::new();
        assert!(parse_layer(b"network = 42\ngui = 7\n", &mut dropped).is_err());
        assert!(dropped.is_empty(), "{dropped:?}");
    }

    /// Two mistyped values **inside a section** cost the file too, rather than costing the section.
    ///
    /// The sibling above pins the top-level case, which stops at depth 0 and was never in doubt.
    /// This is the one the search can reach: removing `[proc]` does make the document parse, so
    /// elimination finds it at depth 0 and descends into it, and nothing inside it is the mistake
    /// on its own. Blaming the path found so far would drop the whole table — taking the
    /// `mode = "enforce"` that was written correctly and launching with the lens `Off`, since
    /// [`crate::proc_policy::ProcMode`] defaults there. A layer that cannot be read must cost the
    /// file so a launch refuses, which is what `read_global` promises and what the permissive
    /// defaults behind `[proc]`, `[network]` and `[fs]` make load-bearing.
    ///
    /// The recovery this must not take away is asserted beside it: a section whose *own* shape is
    /// wrong is still named and dropped, because removing it loses nothing that was right.
    #[test]
    fn two_mistyped_values_inside_a_section_cost_the_file_not_the_section() {
        let mut dropped = Vec::new();
        let err = parse_layer(
            b"[proc]\nmode = \"enforce\"\nallow = \"curl\"\ndeny = \"sh\"\n",
            &mut dropped,
        );
        assert!(
            err.is_err(),
            "a section holding two mistakes is not recovered by dropping the section"
        );
        assert!(
            dropped.is_empty(),
            "and nothing is dropped behind the reader's back: {dropped:?}"
        );

        let mut dropped = Vec::new();
        assert!(
            parse_layer(
                b"[task.deploy]\ncmd = [\"ssh\"]\n\n[task.deploy.packages]\nx = \"nix:x\"\n",
                &mut dropped,
            )
            .is_ok(),
            "a section whose own shape is wrong is still recovered"
        );
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(
            dropped[0].contains("task.deploy.packages"),
            "and named: {dropped:?}"
        );
    }

    /// The search re-reads the whole document once per key it tries, so its work is the keys tried
    /// times the size of the file; it is bounded in bytes re-read. A search that would need more
    /// gives up entirely: the file costs the file, nothing is dropped behind the reader's back, and
    /// the table the search had reached is not blamed, since dropping it would take the `mode`
    /// written correctly beside the mistake.
    #[test]
    fn a_search_that_would_re_read_more_than_its_budget_gives_up_whole() {
        let file = |pad: usize| {
            format!(
                "[env]\nKEEPME = \"yes\"\n\n[network]\nmode = \"deny\"\nx0 = \"{}\"\nx1 = 1\n\
                 x2 = 1\nx3 = 1\nx4 = 1\nx5 = 1\nallow = \"github.com\"\n",
                "a".repeat(pad)
            )
        };
        let wide = file(LOCATE_BUDGET / 6);
        let mut dropped = Vec::new();
        let err = parse_layer(wide.as_bytes(), &mut dropped)
            .expect_err("a search past its budget gives the file up");
        assert!(dropped.is_empty(), "nothing is dropped: {dropped:?}");
        assert!(
            !err.contains("is the one at fault"),
            "the parser's own message stands: {err}"
        );

        // Witness: the same mistake in a file of ordinary size is found and costs only itself.
        let mut dropped = Vec::new();
        let cfg = parse_layer(file(8).as_bytes(), &mut dropped).expect("recovered");
        assert!(
            matches!(cfg.network, Some(NetworkField::Table(t)) if t.mode.as_deref() == Some("deny")),
            "the mode beside the mistake survives it"
        );
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(dropped[0].contains("network.allow"), "{dropped:?}");
    }

    /// A table is searched however many keys it holds. A ceiling on the keys tried at one level
    /// stopped the search on a wide table and blamed the table itself, so a `[proc]` carrying many
    /// unknown keys lost its `mode = "enforce"` over one mistyped `allow` and launched with the lens
    /// off.
    #[test]
    fn a_wide_table_costs_only_its_mistyped_value() {
        let mut text = String::from("[proc]\nmode = \"enforce\"\ndeny = [\"sh\"]\n");
        for i in 0..200 {
            text.push_str(&format!("unknown{i} = 1\n"));
        }
        text.push_str("allow = \"curl\"\n");
        let mut dropped = Vec::new();
        let cfg = parse_layer(text.as_bytes(), &mut dropped).expect("recovered");
        let Some(ProcField::Table(proc)) = cfg.proc else {
            panic!("the table survives: {:?}", cfg.proc);
        };
        assert_eq!(proc.mode.as_deref(), Some("enforce"));
        assert_eq!(proc.deny, ["sh"]);
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(dropped[0].contains("proc.allow"), "{dropped:?}");
    }

    /// A task's `allow` and `deny` reach the task's refusal whatever their shape. As a list of
    /// strings, `deny = "curl"` was a type error: recovery dropped the key with a notice, and the
    /// task that a correctly typed `deny` refuses ran instead.
    #[test]
    fn a_tasks_exec_policy_key_of_any_shape_is_kept_for_its_refusal() {
        for value in ["\"curl\"", "5", "{}", "[]", "[\"curl\"]"] {
            for key in ["allow", "deny"] {
                let text = format!(
                    "[env]\nKEEPME = \"yes\"\n[task.t]\ncmd = [\"make\"]\n{key} = {value}\n"
                );
                let mut dropped = Vec::new();
                let cfg = parse_layer(text.as_bytes(), &mut dropped).expect("the layer loads");
                assert!(
                    dropped.is_empty(),
                    "`{key} = {value}` was dropped: {dropped:?}"
                );
                let task = &cfg.task.as_ref().expect("the task section").tasks["t"];
                let kept = if key == "allow" {
                    task.allow.is_some()
                } else {
                    task.deny.is_some()
                };
                assert!(kept, "`{key} = {value}` must reach the task's refusal");
                assert_eq!(cfg.env.get("KEEPME").map(String::as_str), Some("yes"));
            }
        }
    }

    /// A key that TOML must quote is named the way TOML quotes it, so the path in a notice reads
    /// back as the keys it names: a quote inside a key used to close the quoting around it.
    #[test]
    fn a_dropped_path_quotes_a_key_the_way_toml_does() {
        let text = "[env]\nA = \"1\"\n[secret.\"a\\\"b.c\"]\nfrom = 5\n";
        let mut dropped = Vec::new();
        parse_layer(text.as_bytes(), &mut dropped).expect("the layer loads");
        assert_eq!(
            dropped,
            ["ignoring `secret.'a\"b.c'.from` (line 4): it is not the type this field takes"]
        );
        assert_eq!(
            render_path(&["plain".into(), "api.github.com".into()]),
            "plain.\"api.github.com\""
        );
    }

    /// A table dropped for want of the one field it cannot do without is said to lack it, and one
    /// whose field is there and mistyped to hold it so: the table itself is of the right type. One
    /// that is no table is of the wrong type, whatever it would need.
    #[test]
    fn a_dropped_table_names_the_field_it_lacks() {
        for (at, field) in [
            ("service.s.ready", "tcp"),
            ("flakes.f", "flake"),
            ("secret.defaults.sops", "file"),
            ("secret.defaults.file", "dir"),
        ] {
            for base in ["", "app.my."] {
                let cmd = match at.starts_with("service") {
                    true => format!("[{base}service.s]\ncmd = [\"x\"]\n"),
                    false => String::new(),
                };
                let path = format!("{base}{at}");
                let (parents, leaf) = path.rsplit_once('.').unwrap();
                for (text, why) in [
                    (
                        format!("{cmd}[{path}]\nothre = \"a\"\n"),
                        format!("it has no `{field}`, which it needs"),
                    ),
                    (
                        match cmd.is_empty() {
                            true => format!("[{parents}]\n{leaf} = {{ othre = \"a\" }}\n"),
                            false => format!("{cmd}{leaf} = {{ othre = \"a\" }}\n"),
                        },
                        format!("it has no `{field}`, which it needs"),
                    ),
                    (
                        format!("{cmd}[{path}]\n{field} = []\n"),
                        format!("its `{field}` is not the type this field takes"),
                    ),
                    (
                        format!("{cmd}[[{path}]]\nothre = \"a\"\n"),
                        "it is not the type this field takes".to_string(),
                    ),
                    (
                        match cmd.is_empty() {
                            true => format!("[{parents}]\n{leaf} = true\n"),
                            false => format!("{cmd}{leaf} = true\n"),
                        },
                        "it is not the type this field takes".to_string(),
                    ),
                ] {
                    let mut dropped = Vec::new();
                    parse_layer(text.as_bytes(), &mut dropped).expect(&text);
                    assert_eq!(dropped.len(), 1, "{text}: {dropped:?}");
                    let said = &dropped[0];
                    assert!(
                        said.starts_with(&format!("ignoring `{path}"))
                            && said.ends_with(&format!("): {why}")),
                        "{text}: {said}"
                    );
                }
            }
        }
    }

    /// A field mistyped beside the one its table cannot do without is dropped alone, and the table
    /// is kept.
    #[test]
    fn a_field_mistyped_beside_the_needed_one_spares_the_table() {
        for (text, path) in [
            (
                "[service.s]\ncmd = [\"x\"]\n[service.s.ready]\ntcp = 81\ntimeout = 5\n",
                "service.s.ready.timeout",
            ),
            ("[flakes.f]\nflake = \"{ }\"\nattr = 5\n", "flakes.f.attr"),
        ] {
            let mut dropped = Vec::new();
            parse_layer(text.as_bytes(), &mut dropped).expect(text);
            assert_eq!(dropped.len(), 1, "{dropped:?}");
            assert!(
                dropped[0].starts_with(&format!("ignoring `{path}` "))
                    && dropped[0].ends_with(": it is not the type this field takes"),
                "{dropped:?}"
            );
        }
    }

    /// One mistyped element of an array of tables costs that element's field, not its siblings.
    /// The search stopped at the array's key, and the removal took every credential declared for
    /// the host, where the same mistake in a single `[secret."host"]` costs one field.
    #[test]
    fn a_mistyped_element_of_an_array_of_tables_spares_its_siblings() {
        let text = "\
[env]
A = \"1\"
[[secret.\"h.example\"]]
key = \"a\"
header = \"X-A\"
type = \"raw\"
[[secret.\"h.example\"]]
key = 5
header = \"X-B\"
type = \"raw\"
";
        let mut dropped = Vec::new();
        let cfg = parse_layer(text.as_bytes(), &mut dropped).expect("the layer loads");
        assert_eq!(
            dropped,
            [
                "ignoring `secret.\"h.example\"[1].key` (line 8): it is not the type this field takes"
            ]
        );
        let hosts = &cfg.secret.as_ref().expect("the secret section").hosts;
        let Some(RawHostSecrets::Many(entries)) = hosts.get("h.example") else {
            panic!("both entries survive as an array: {hosts:?}");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].key.as_deref(),
            Some("a"),
            "the sound sibling is kept whole"
        );
        assert_eq!(
            entries[1].header.as_deref(),
            Some("X-B"),
            "and so is the rest of its own element"
        );
        assert_eq!(entries[1].key, None);
    }

    /// Two mistyped elements of one array of tables cost the file, as two mistakes anywhere do. The
    /// test that tells them apart from a mis-shaped array empties it, last element first: removing
    /// the first renumbers the rest, and a forward walk then found no `[1]` to remove, read the
    /// array as the mistake and dropped every credential of the host.
    #[test]
    fn two_mistyped_elements_of_an_array_of_tables_cost_the_file() {
        let text = "\
[env]
A = \"1\"
[[secret.\"h.example\"]]
key = 5
header = \"X-A\"
[[secret.\"h.example\"]]
key = 6
header = \"X-B\"
";
        let mut dropped = Vec::new();
        assert!(parse_layer(text.as_bytes(), &mut dropped).is_err());
        assert!(dropped.is_empty(), "{dropped:?}");
    }

    /// A mistyped restriction costs the file, not the restriction. Recovery drops the value at fault
    /// and keeps the rest, which for a `deny` list, a `scan` or a task's `spawn` is the permissive
    /// direction, and for a posture leaves the layer below in force: `proc.deny = ["sh", 5]`
    /// launched `enforce` with nothing denied. Each of them, at the top of the file and under an
    /// app, refuses the file and names the value; a value that grants is still dropped alone, and
    /// so is one a level below a listed shape.
    #[test]
    fn a_mistyped_restriction_costs_the_file_not_the_restriction() {
        let refused = [
            ("[proc]\nmode = 5\ndeny = [\"sh\"]\n", "proc.mode"),
            (
                "[proc]\nmode = \"enforce\"\ndeny = [\"sh\", 5]\n",
                "proc.deny",
            ),
            ("proc = 5\n", "proc"),
            ("[fs]\ndeny = [\".env\", 5]\n", "fs.deny"),
            ("[fs]\nreadonly = \"src\"\n", "fs.readonly"),
            ("[fs]\nscan = [5]\n", "fs.scan"),
            ("fs = 5\n", "fs"),
            (
                "[network]\nmode = \"allow\"\ndeny = [\"evil.test\", 5]\n",
                "network.deny",
            ),
            (
                "[network]\nmode = \"deny\"\nallow = [\"a.test\"]\nreserve = 5\n",
                "network.reserve",
            ),
            (
                "[network]\nmode = \"deny\"\nallow = [\"a.test\"]\nreserve = { \"a.test\" = 5 }\n",
                "network.reserve.\"a.test\"",
            ),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[app.a.network]\nreserve = [\"a.test\"]\n",
                "app.a.network.reserve",
            ),
            ("[ssh_agent]\nconfirm = \"yes\"\n", "ssh_agent.confirm"),
            ("[fs]\ngit_writable = \"no\"\n", "fs.git_writable"),
            ("[task.defaults]\nnonce = \"yes\"\n", "task.defaults.nonce"),
            (
                "[task.t]\ncmd = [\"make\"]\nspawn = [\"git\", 5]\n",
                "task.t.spawn",
            ),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[app.a.proc]\nmode = \"enforce\"\ndeny = \"sh\"\n",
                "app.a.proc.deny",
            ),
            (
                "[app.a.task.t]\ncmd = [\"make\"]\nspawn = 5\n",
                "app.a.task.t.spawn",
            ),
            // With no `spawn` beside it the section refuses its task, which runs unbounded without.
            (
                "[task.t]\ncmd = [\"make\"]\nexec = \"git\"\n",
                "task.t.exec",
            ),
            (
                "[task.t]\ncmd = [\"make\"]\nexec = [\"git\"]\n",
                "task.t.exec",
            ),
            (
                "[task.t]\ncmd = [\"make\"]\n\n[task.t.exec]\ngit = [\"ssh\"]\n",
                "task.t.exec.git",
            ),
            (
                "[task.t]\ncmd = [\"make\"]\n\n[[task.t.exec.git]]\nspawn = [\"ssh\"]\n",
                "task.t.exec.git[0]",
            ),
            (
                "[app.a.task.t]\ncmd = [\"make\"]\nexec.git = \"ssh\"\n",
                "app.a.task.t.exec.git",
            ),
            ("network = 5\n", "network"),
            (
                "[network]\nmode = 7\nallow = [\"a.test\"]\n",
                "network.mode",
            ),
            (
                "[network]\nmode = \"deny\"\nwebsocket_secret = true\n",
                "network.websocket_secret",
            ),
            ("gui = false\n", "gui"),
            ("gpu = \"no\"\n", "gpu"),
            ("audio = \"no\"\n", "audio"),
            ("dbus = \"off\"\n", "dbus"),
            ("allow_insecure_http = \"no\"\n", "allow_insecure_http"),
            ("[app.a]\ncmd = [\"x\"]\ngpu = \"no\"\n", "app.a.gpu"),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[app.a.network]\nmode = 7\n",
                "app.a.network.mode",
            ),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[app.a.network]\nwebsocket_secret = 1\n",
                "app.a.network.websocket_secret",
            ),
            // Written as an array of tables, the table is dropped with all it holds.
            ("[[proc]]\nmode = \"enforce\"\n", "proc[0]"),
            ("[[network]]\nmode = \"deny\"\n", "network[0]"),
            ("[[fs]]\ndeny = [\".env\"]\n", "fs[0]"),
            (
                "[network]\nmode = \"deny\"\n\n[[network.reserve.\"a.test\"]]\nby = [\"git\"]\n",
                "network.reserve.\"a.test\"[0]",
            ),
            ("[[ssh_agent]]\nconfirm = true\n", "ssh_agent[0]"),
            ("[[task.defaults]]\nnonce = true\n", "task.defaults[0]"),
            ("[[app.a]]\ngpu = false\n", "app.a[0]"),
            ("binds = \"/data\"\n", "binds"),
            ("binds = [\"/data\", 5]\n", "binds"),
            ("[app.a]\ncmd = [\"x\"]\nbinds = \"/data\"\n", "app.a.binds"),
            (
                "[[task.t]]\ncmd = [\"x\"]\nstdout = \"hide\"\n",
                "task.t[0]",
            ),
            ("task = 5\n", "task"),
            (
                "[[secret]]\n[secret.\"h.test\"]\nfrom = \"env://K\"\nby = [\"gh\"]\n",
                "secret[0]",
            ),
            ("[secret]\n\"h.test\" = 5\n", "secret.\"h.test\""),
            (
                "[app.a.secret]\n\"h.test\" = 5\n",
                "app.a.secret.\"h.test\"",
            ),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[[app.a.proc]]\nmode = \"enforce\"\n",
                "app.a.proc[0]",
            ),
            ("app = 5\n", "app"),
            ("[app]\na = 5\n", "app.a"),
            ("[app.a]\ncmd = [\"x\"]\nuse = \"b\"\n", "app.a.use"),
            ("apps = 5\n", "apps"),
            ("[apps]\nnetwork = 5\n", "apps.network"),
            ("[apps.network]\ndeny = \"a.test\"\n", "apps.network.deny"),
            (
                "[apps]\nread_project_pool = \"no\"\n",
                "apps.read_project_pool",
            ),
            ("broker = 5\n", "broker"),
            ("[broker]\nb = false\n", "broker.b"),
            ("[[broker.b]]\nallow = []\n", "broker.b[0]"),
            ("[broker.b]\nallow = \"x\"\n", "broker.b.allow"),
            ("[broker.b]\nsecret = 5\n", "broker.b.secret"),
            ("observe = false\n", "observe"),
            ("[[observe]]\nrecord = false\n", "observe[0]"),
            ("[observe]\nrecord = \"no\"\n", "observe.record"),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[app.a.network]\ncapture = false\n",
                "app.a.network.capture",
            ),
            (
                "[app.a]\ncmd = [\"x\"]\n\n[app.a.network]\ndefault_methods = \"GET\"\n",
                "app.a.network.default_methods",
            ),
        ];
        for (section, path) in refused {
            let text = format!("{section}\n[env]\nKEEPME = \"yes\"\n");
            let mut dropped = Vec::new();
            let err = parse_layer(text.as_bytes(), &mut dropped)
                .expect_err(&format!("a mistyped `{path}` costs the file"));
            assert!(dropped.is_empty(), "{path}: {dropped:?}");
            assert!(
                err.contains(&format!("the value at `{path}`"))
                    && err.contains("could allow more than the file says"),
                "the value at fault is named, and why the file goes with it: {err}"
            );
        }

        let kept = [
            (
                "[proc]\nmode = \"enforce\"\ndeny = [\"sh\"]\nallow = \"curl\"\n",
                "proc.allow",
            ),
            (
                "[network]\nmode = \"deny\"\nallow = \"github.com\"\n",
                "network.allow",
            ),
            ("[ssh_agent]\nallow = \"SHA256:x\"\n", "ssh_agent.allow"),
            (
                "[task.t]\ncmd = [\"make\"]\nspawn = [\"git\"]\n\n[task.t.exec.git]\nspawn = 5\n",
                "task.t.exec.git.spawn",
            ),
            ("[apps.network]\nallow = \"a.test\"\n", "apps.network.allow"),
            (
                "[apps]\nshare_install_pools = \"yes\"\n",
                "apps.share_install_pools",
            ),
            ("[broker.b]\nsocket = 5\n", "broker.b.socket"),
        ];
        for (section, path) in kept {
            let text = format!("{section}\n[env]\nKEEPME = \"yes\"\n");
            let mut dropped = Vec::new();
            let cfg = parse_layer(text.as_bytes(), &mut dropped)
                .unwrap_or_else(|e| panic!("a mistyped `{path}` costs only itself: {e}"));
            assert_eq!(cfg.env.get("KEEPME").map(String::as_str), Some("yes"));
            assert_eq!(dropped.len(), 1, "{dropped:?}");
            assert!(dropped[0].contains(&format!("`{path}`")), "{dropped:?}");
        }
    }

    /// Every field of the tables a layer restricts by is a shape of [`WIDENING_DROPS`] or is named
    /// here as one whose absence allows no more than was written: a field added to one of them is
    /// classed before it ships. The fields read in any shape ([`AnyShape`]) are named here too,
    /// since a mistyped one is never dropped.
    #[test]
    fn every_field_of_a_layer_is_classed_as_a_restriction_or_not() {
        const TOOLS: &str = "packages accepts_fresh_releases flakes tarball deb appimage binary";
        const HELD: &str = "env open service notify forward limits seccomp devices rest";
        // (the struct, where a layer holds it, its fields that are no restriction)
        let classed: &[(&str, &[&str], &[&str])] = &[
            (
                "RawConfig",
                &[],
                &[
                    TOOLS,
                    HELD,
                    "nixpkgs distro mise mise_files timezone plugin redact bundle net_group_files",
                ],
            ),
            (
                "RawApp",
                &[],
                &[TOOLS, HELD, "cmd contract provisions folded home_scope"],
            ),
            ("RawApps", &["apps"], &["share_install_pools rest"]),
            ("RawAppsNetwork", &["apps", "network"], &["allow mute rest"]),
            ("RawBrokerConfig", &["broker", "*"], &["socket rest"]),
            ("RawObserve", &["observe"], &["rest"]),
            ("RawSshAgent", &["ssh_agent"], &["allow rest"]),
            ("RawFs", &["fs"], &["scan_max_kb rest"]),
            ("ProcTable", &["proc"], &["allow rest"]),
            (
                "NetworkTable",
                &["network"],
                &[
                    "allow mute http2 dns_cache_ttl pool idle_timeout max_connections body_max_mb",
                    "ca_roots capture_max_kb ask_timeout ask_notice stats shared_credential groups",
                    "rest",
                ],
            ),
            (
                "RawTaskDefaults",
                &["task", "defaults"],
                &["timeout max_output rest"],
            ),
            (
                "RawTask",
                &["task", "*"],
                &[
                    "description cmd params secret inject env env_allow stdout stderr timeout",
                    "max_output unmask output allow deny network packages from_bundle rest",
                ],
            ),
        ];
        for (name, at, others) in classed {
            let fields = crate::docs_coverage::struct_fields(include_str!("schema.rs"), name);
            let others: Vec<&str> = others.iter().flat_map(|o| o.split_whitespace()).collect();
            for field in &fields {
                let shape: Vec<&str> = at.iter().copied().chain([field.as_str()]).collect();
                let restricts = WIDENING_DROPS.contains(&shape.as_slice());
                assert_ne!(
                    restricts,
                    others.contains(&field.as_str()),
                    "`{field}` of `{name}` is to be a shape of `WIDENING_DROPS` or named here, and \
                     not both"
                );
            }
            for other in others {
                assert!(fields.contains(other), "`{name}` has no field `{other}`");
            }
        }
    }

    /// A field of the deepest table a layer holds is dropped alone, and named: an element of an array
    /// of tables is one step more on the way to it.
    #[test]
    fn a_field_of_the_deepest_element_is_dropped_alone() {
        let text = "\
[[app.a.task.t.inject.\"h.test\"]]
from = \"env://A\"
header = \"X-A\"
type = \"raw\"
[[app.a.task.t.inject.\"h.test\"]]
from = \"env://B\"
header = \"X-B\"
type = \"raw\"
prefix = 5
";
        let mut dropped = Vec::new();
        parse_layer(text.as_bytes(), &mut dropped).expect("the layer loads");
        assert_eq!(
            dropped,
            [
                "ignoring `app.a.task.t.inject.\"h.test\"[1].prefix` (line 9): it is not the type \
                 this field takes"
            ]
        );
    }

    /// A field read in any shape is written back as one, so an export keeps the entry left out where
    /// the file left it out, whatever the value was.
    #[test]
    fn a_field_read_in_any_shape_round_trips() {
        for value in ["5", "true", "{}", "[1]", "1979-05-27"] {
            let text = format!(
                "cmd = \"x\"\n[secret.\"h.test\"]\nfrom = \"env://A\"\nby = {value}\n\
                 by_other = \"deny\"\n[task.t]\ncmd = [\"make\"]\nstdout = {value}\n\
                 timeout = \"5s\"\n"
            );
            let app = parse_app(text.as_bytes()).expect("the profile parses");
            let hosts = &app.secret.as_ref().expect("the secrets").hosts;
            let Some(RawHostSecrets::One(entry)) = hosts.get("h.test") else {
                panic!("one entry: {hosts:?}");
            };
            assert_eq!(entry.by, Some(AnyShape::Mistyped(RawIgnored)), "{value}");
            assert_eq!(entry.by_other, Some(AnyShape::Typed("deny".to_string())));
            let task = &app.task.as_ref().expect("the tasks").tasks["t"];
            assert_eq!(task.stdout, Some(AnyShape::Mistyped(RawIgnored)), "{value}");
            let again = serialize_app(&app).expect("it is written back");
            assert_eq!(parse_app(again.as_bytes()), Ok(app), "{again}");
        }
    }

    /// A syntax error is not a type error: nothing is located, because the document cannot even be
    /// read as a tree to search.
    #[test]
    fn a_syntax_error_is_left_as_it_is() {
        let err = parse(b"[task.deploy\ncmd = 1\n").unwrap_err();
        assert!(!err.contains("is the one at fault"), "{err}");
    }

    /// The same treatment reaches an imported app profile, whose fields are the app's own.
    #[test]
    fn an_app_profile_locates_its_own_field() {
        let text = "cmd = [\"demo\"]\n\n[packages]\nx = 1\n";
        let err = parse_app(text.as_bytes()).unwrap_err();
        assert!(err.contains("`packages.x`"), "{err}");
    }
}

/// Generated layers for [`parse_layer`], checked against what its recovery promises: over files a
/// person could write, one mistake costs exactly that value unless it restricts, and two cost the
/// file; over any bytes at all, nothing panics, no restriction is dropped on its own, and the search
/// re-reads no more than its budget.
#[cfg(test)]
mod layer_properties {
    use super::*;
    use proptest::prelude::*;
    use proptest::sample::Index;

    /// A key a generated table may hold: its values written right, its values written with the
    /// wrong type, and whether the layer without it allows more than it says. That last column is
    /// the rule as this test reads it, written apart from [`WIDENING_DROPS`] so each checks the
    /// other.
    type Spec = (
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        bool,
    );

    const TOP: &[Spec] = &[
        ("timezone", &["\"UTC\""], &["5"], false),
        ("gpu", &["false"], &["\"no\""], true),
        ("gui", &["\"none\"", "\"wayland\""], &["false", "5"], true),
        ("audio", &["false"], &["\"no\""], true),
        ("dbus", &["true"], &["\"off\""], true),
        ("allow_insecure_http", &["false"], &["\"no\""], true),
    ];
    const PROC: &[Spec] = &[
        (
            "mode",
            &["\"off\"", "\"observe\"", "\"enforce\"", "\"ask\""],
            &["5", "true"],
            true,
        ),
        (
            "deny",
            &["[\"sh\"]", "[]", "[\"curl\", \"/usr/bin/*\"]"],
            &["\"sh\"", "[\"sh\", 5]"],
            true,
        ),
        ("allow", &["[\"git\"]", "[]"], &["\"git\"", "[1]"], false),
    ];
    const NETWORK: &[Spec] = &[
        ("mode", &["\"deny\"", "\"allow\"", "\"ask\""], &["7"], true),
        (
            "allow",
            &["[\"github.com\"]", "[]"],
            &["\"github.com\"", "[\"a.test\", 3]"],
            false,
        ),
        (
            "deny",
            &["[\"evil.test\"]", "[]"],
            &["\"evil.test\"", "[2]"],
            true,
        ),
        ("mute", &["[\"noise.test\"]"], &["\"noise.test\""], false),
        (
            "websocket_secret",
            &["\"warn\"", "\"block\""],
            &["true", "5"],
            true,
        ),
        ("capture", &["\"off\"", "\"bodies\""], &["false", "0"], true),
        (
            "default_methods",
            &["[\"GET\"]", "[]"],
            &["\"GET\"", "[1]"],
            true,
        ),
        ("stats", &["false"], &["\"no\""], false),
        (
            "reserve",
            &["{ \"a.test\" = { by = [\"git\"] } }", "{}"],
            &["5", "[\"a.test\"]"],
            true,
        ),
    ];
    const FS: &[Spec] = &[
        (
            "deny",
            &["[\".env\"]", "[]"],
            &["\".env\"", "[\".env\", 5]"],
            true,
        ),
        ("readonly", &["[\"src\"]"], &["\"src\""], true),
        (
            "scan",
            &["[\"AKIA[0-9A-Z]{16}\"]"],
            &["[5]", "\"AKIA\""],
            true,
        ),
        ("git_writable", &["true", "false"], &["\"yes\""], true),
        ("scan_max_kb", &["64"], &["\"64\""], false),
    ];
    const SSH_AGENT: &[Spec] = &[
        ("confirm", &["true", "false"], &["\"yes\"", "1"], true),
        ("allow", &["[\"SHA256:x\"]"], &["\"SHA256:x\""], false),
    ];
    const ENV: &[Spec] = &[
        ("A", &["\"1\""], &["1"], false),
        ("B", &["\"x\""], &["true"], false),
    ];
    const TASK: &[Spec] = &[
        ("cmd", &["[\"make\"]"], &["5"], false),
        (
            "spawn",
            &["[\"git\"]", "\"git\"", "[]"],
            &["5", "[\"git\", 5]"],
            true,
        ),
        (
            "exec",
            &["{ git = { spawn = [\"ssh\"] } }", "{}"],
            &["\"git\"", "[\"git\"]"],
            true,
        ),
        ("network", &["[\"api.test\"]"], &["\"api.test\""], false),
        ("description", &["\"d\""], &["5"], false),
    ];
    const TASK_DEFAULTS: &[Spec] = &[
        ("timeout", &["\"30s\""], &["30"], false),
        ("nonce", &["true", "false"], &["\"yes\"", "1"], true),
    ];
    const APP: &[Spec] = &[
        ("cmd", &["[\"x\"]", "\"x\""], &["5"], false),
        ("gpu", &["true"], &["\"on\""], true),
        ("use", &["[\"b\"]", "[]"], &["\"b\"", "[5]"], true),
    ];
    const APPS: &[Spec] = &[
        ("share_install_pools", &["true"], &["\"yes\""], false),
        ("read_project_pool", &["false"], &["\"no\""], true),
    ];
    const APPS_NETWORK: &[Spec] = &[
        ("allow", &["[\"a.test\"]"], &["\"a.test\""], false),
        ("deny", &["[\"b.test\"]"], &["\"b.test\"", "[2]"], true),
    ];
    const BROKER: &[Spec] = &[
        ("socket", &["\"/run/s\""], &["5"], false),
        ("allow", &["[\"x\"]", "[]"], &["\"x\""], true),
        ("secret", &["\"env://S\""], &["5"], true),
    ];
    const OBSERVE: &[Spec] = &[("record", &["true", "false"], &["\"no\""], true)];

    /// Every table a generated layer may carry, in the order it is written. The top level comes
    /// first, since a key written after a header belongs to that header's table.
    const TABLES: &[(&[&str], &[Spec])] = &[
        (&[], TOP),
        (&["proc"], PROC),
        (&["network"], NETWORK),
        (&["fs"], FS),
        (&["ssh_agent"], SSH_AGENT),
        (&["env"], ENV),
        (&["apps"], APPS),
        (&["apps", "network"], APPS_NETWORK),
        (&["broker", "b"], BROKER),
        (&["observe"], OBSERVE),
        (&["task", "defaults"], TASK_DEFAULTS),
        (&["task", "t1"], TASK),
        (&["task", "t2"], TASK),
        (&["app", "a"], APP),
        (&["app", "a", "proc"], PROC),
        (&["app", "a", "network"], NETWORK),
        (&["app", "a", "fs"], FS),
        (&["app", "a", "ssh_agent"], SSH_AGENT),
        (&["app", "a", "task", "defaults"], TASK_DEFAULTS),
        (&["app", "a", "task", "t"], TASK),
        (&["app", "b"], APP),
        (&["app", "b", "proc"], PROC),
    ];

    /// One value of a generated layer.
    #[derive(Clone, Debug)]
    struct Leaf {
        table: usize,
        key: &'static str,
        good: &'static str,
        bad: &'static str,
        restricts: bool,
    }

    impl Leaf {
        /// The dotted path a notice names this value by.
        fn path(&self) -> String {
            let mut steps: Vec<&str> = TABLES[self.table].0.to_vec();
            steps.push(self.key);
            steps.join(".")
        }
    }

    /// A layer: which tables are written, and the values in them.
    #[derive(Clone, Debug)]
    struct Layer {
        tables: Vec<usize>,
        leaves: Vec<Leaf>,
    }

    impl Layer {
        /// The file, with the values at `bad` written with the wrong type and the one at `omit`
        /// left out, and the line each value is written on.
        fn render(&self, bad: &[usize], omit: Option<usize>) -> (String, Vec<usize>) {
            let mut text = String::new();
            let mut lines = vec![0; self.leaves.len()];
            let mut line = 1;
            for &t in &self.tables {
                let header = TABLES[t].0;
                if !header.is_empty() {
                    text.push_str(&format!("\n[{}]\n", header.join(".")));
                    line += 2;
                }
                for (i, leaf) in self.leaves.iter().enumerate() {
                    if leaf.table != t || omit == Some(i) {
                        continue;
                    }
                    let value = if bad.contains(&i) {
                        leaf.bad
                    } else {
                        leaf.good
                    };
                    text.push_str(&format!("{} = {value}\n", leaf.key));
                    lines[i] = line;
                    line += 1;
                }
            }
            (text, lines)
        }
    }

    fn layers() -> impl Strategy<Value = Layer> {
        let table = |specs: &'static [Spec]| {
            (
                any::<bool>(),
                proptest::collection::vec(
                    (any::<bool>(), any::<Index>(), any::<Index>()),
                    specs.len(),
                ),
            )
        };
        let all: Vec<_> = TABLES.iter().map(|(_, specs)| table(specs)).collect();
        all.prop_map(|chosen| {
            let mut layer = Layer {
                tables: Vec::new(),
                leaves: Vec::new(),
            };
            for (t, (written, keys)) in chosen.into_iter().enumerate() {
                // The top level is always there, if only as the place nothing is written.
                if !written && t != 0 {
                    continue;
                }
                layer.tables.push(t);
                for ((key, goods, bads, restricts), (kept, good, bad)) in
                    TABLES[t].1.iter().zip(keys)
                {
                    if kept {
                        layer.leaves.push(Leaf {
                            table: t,
                            key,
                            good: goods[good.index(goods.len())],
                            bad: bads[bad.index(bads.len())],
                            restricts: *restricts,
                        });
                    }
                }
            }
            layer
        })
    }

    /// The indices of the values written wrong: up to two, distinct.
    fn mistakes(layer: &Layer, picks: &[Index]) -> Vec<usize> {
        if layer.leaves.is_empty() {
            return Vec::new();
        }
        let mut bad: Vec<usize> = picks.iter().map(|p| p.index(layer.leaves.len())).collect();
        bad.sort_unstable();
        bad.dedup();
        bad
    }

    /// The path a drop notice names, split into its keys: a key holding a `.` is quoted, and an
    /// element of an array of tables stands for the array.
    fn notice_path(notice: &str) -> Vec<String> {
        let path = notice.split('`').nth(1).unwrap_or_default();
        let mut steps = vec![String::new()];
        let (mut quoted, mut element) = (false, false);
        for c in path.chars() {
            match c {
                '"' => quoted = !quoted,
                '[' if !quoted => element = true,
                ']' if element => element = false,
                _ if element => {}
                '.' if !quoted => steps.push(String::new()),
                c => steps.last_mut().unwrap().push(c),
            }
        }
        steps
    }

    /// Whether the value at `steps` restricts, as the specification above reads the rule.
    fn restriction(steps: &[String]) -> bool {
        let own = match steps {
            [app, _, own @ ..] if app == "app" => own,
            _ => steps,
        };
        let own: Vec<&str> = own.iter().map(String::as_str).collect();
        matches!(
            own.as_slice(),
            [] | ["app"]
                | ["use"]
                | ["apps"]
                | ["apps", "read_project_pool"]
                | ["apps", "network"]
                | ["apps", "network", "deny"]
                | ["broker"]
                | ["broker", _]
                | ["broker", _, "allow" | "secret"]
                | ["observe"]
                | ["observe", "record"]
                | ["proc"]
                | ["proc", "mode" | "deny"]
                | ["fs"]
                | ["fs", "deny" | "readonly" | "scan" | "git_writable"]
                | ["network"]
                | ["network", "mode" | "deny" | "reserve" | "websocket_secret"]
                | ["network", "capture" | "default_methods"]
                | ["network", "reserve", _]
                | ["gui" | "gpu" | "audio" | "dbus" | "allow_insecure_http"]
                | ["ssh_agent"]
                | ["ssh_agent", "confirm"]
                | ["task", _, "spawn" | "exec"]
                | ["task", _, "exec", _]
                | ["secret" | "task"]
                | ["secret" | "task", _]
                | ["task", "defaults", "nonce"]
        )
    }

    /// Bytes nobody would write: at random, or a generated layer as written, or with bytes deleted,
    /// inserted or replaced.
    fn any_bytes() -> impl Strategy<Value = Vec<u8>> {
        let edited = (
            layers(),
            proptest::collection::vec(any::<Index>(), 0..3),
            prop_oneof![
                Just(Vec::new()),
                proptest::collection::vec((any::<Index>(), 0u8..3, any::<u8>()), 1..4),
            ],
        )
            .prop_map(|(layer, picks, edits)| {
                let bad = mistakes(&layer, &picks);
                let mut bytes = layer.render(&bad, None).0.into_bytes();
                for (at, how, byte) in edits {
                    let at = at.index(bytes.len() + 1);
                    match how {
                        0 if at < bytes.len() => {
                            bytes.remove(at);
                        }
                        1 => bytes.insert(at, byte),
                        _ if at < bytes.len() => bytes[at] = byte,
                        _ => {}
                    }
                }
                bytes
            });
        prop_oneof![
            1 => proptest::collection::vec(any::<u8>(), 0..256),
            4 => edited,
        ]
    }

    proptest::proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// A layer a person could write costs exactly its mistake. With none it reads as the strict
        /// parser reads it. One that does not restrict is dropped alone, named with its own line,
        /// and the rest reads as the file written without it. One that restricts costs the file,
        /// named. Two cost the file, whichever tables they sit in, a security table among them.
        #[test]
        fn a_layer_costs_exactly_its_mistake(
            layer in layers(),
            picks in proptest::collection::vec(any::<Index>(), 0..3),
        ) {
            let bad = mistakes(&layer, &picks);
            let (text, lines) = layer.render(&bad, None);
            let mut dropped = Vec::new();
            let got = parse_layer(text.as_bytes(), &mut dropped);
            match bad.as_slice() {
                [] => {
                    prop_assert_eq!(got, parse(text.as_bytes()), "{}", text);
                    prop_assert!(dropped.is_empty(), "{:?}", dropped);
                }
                [one] => {
                    let leaf = &layer.leaves[*one];
                    let named = format!("`{}` (line {})", leaf.path(), lines[*one]);
                    if leaf.restricts {
                        let err = got.expect_err("a mistyped restriction costs the file");
                        prop_assert!(dropped.is_empty(), "{:?}", dropped);
                        let why = "could allow more than the file says";
                        prop_assert!(err.contains(&named) && err.contains(why), "{}", err);
                    } else {
                        let without = parse(layer.render(&[], Some(*one)).0.as_bytes());
                        prop_assert_eq!(got, without, "{}", text);
                        prop_assert_eq!(dropped.len(), 1, "{:?}", dropped);
                        prop_assert!(dropped[0].contains(&named), "{:?} {}", dropped, named);
                    }
                }
                _ => {
                    prop_assert!(got.is_err(), "two mistakes cost the file:\n{}", text);
                    prop_assert!(dropped.is_empty(), "{:?}", dropped);
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// Any bytes are answered without a panic, a refusal drops nothing, and no restriction is
        /// ever dropped on its own. The search re-reads no more than its budget, and a budget never
        /// changes what was recovered: short of it, the file is given up whole.
        #[test]
        fn any_bytes_are_answered_within_the_budget(bytes in any_bytes(), cap in 0usize..8192) {
            let mut unbounded = Budget { cap: usize::MAX, read: 0 };
            let mut all_dropped = Vec::new();
            let all = parse_layer_within(&bytes, &mut all_dropped, &mut unbounded);
            let mut bounded = Budget { cap, read: 0 };
            let mut some_dropped = Vec::new();
            let some = parse_layer_within(&bytes, &mut some_dropped, &mut bounded);

            prop_assert!(bounded.read <= cap, "{} bytes re-read under {}", bounded.read, cap);
            for (answer, dropped) in [(&all, &all_dropped), (&some, &some_dropped)] {
                if answer.is_err() {
                    prop_assert!(dropped.is_empty(), "{:?}", dropped);
                }
                for notice in dropped {
                    prop_assert!(!restriction(&notice_path(notice)), "{}", notice);
                }
            }
            match (&all, &some) {
                (_, Err(_)) => {}
                (Ok(a), Ok(b)) => {
                    prop_assert_eq!(a, b);
                    prop_assert_eq!(&all_dropped, &some_dropped);
                }
                (Err(_), Ok(_)) => prop_assert!(false, "a budget turned a refusal into a recovery"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_and_binds() {
        let cfg = parse(
            br#"
            binds = ["/etc/ssl/custom", "/opt/data"]
            [env]
            FOO = "bar"
            BAZ = "qux"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(cfg.env.get("BAZ").map(String::as_str), Some("qux"));
        assert_eq!(
            cfg.binds,
            vec![
                RawBind::Path("/etc/ssl/custom".into()),
                RawBind::Path("/opt/data".into()),
            ]
        );
    }

    #[test]
    fn parses_a_mixed_ro_and_rw_bind_array() {
        // A bare string is a read-only bind (the default); a table with `mode = "rw"` marks a
        // read-write one. Both coexist in one array — the untagged enum tries `Path` first.
        let cfg = parse(
            br#"
            binds = [
                "/ro/path",
                { path = "/rw/path", mode = "rw" },
                { path = "/explicit/ro", mode = "ro" },
            ]
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.binds,
            vec![
                RawBind::Path("/ro/path".into()),
                RawBind::Detailed(RawBindTable {
                    path: Some("/rw/path".into()),
                    mode: Some("rw".into()),
                    rest: BTreeMap::new(),
                }),
                RawBind::Detailed(RawBindTable {
                    path: Some("/explicit/ro".into()),
                    mode: Some("ro".into()),
                    rest: BTreeMap::new(),
                }),
            ]
        );
    }

    #[test]
    fn a_table_bind_missing_its_path_still_parses_the_rest_of_the_config() {
        // The tolerant-parse property: a table entry without `path` must NOT fail the untagged
        // enum and drop the whole layer — it parses to `path: None` (skipped, with a warning, at
        // resolve time) while every sibling field survives. Here the `env` table and the well-formed
        // sibling bind must both remain.
        let cfg = parse(
            br#"
            [env]
            FOO = "bar"
            [[binds]]
            mode = "rw"
            [[binds]]
            path = "/ok"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(
            cfg.binds,
            vec![
                RawBind::Detailed(RawBindTable {
                    path: None,
                    mode: Some("rw".into()),
                    rest: BTreeMap::new(),
                }),
                RawBind::Detailed(RawBindTable {
                    path: Some("/ok".into()),
                    mode: None,
                    rest: BTreeMap::new(),
                }),
            ]
        );
    }

    #[test]
    fn a_mixed_bind_array_round_trips_through_toml() {
        // The load-bearing spike: `serialize_app` must emit a heterogeneous string/table array
        // that `parse_app` reads back identically — `toml::to_string` of a `Vec<untagged-enum>`
        // where some elements are scalars and some are inline tables is the fragile corner.
        let app = parse_app(
            br#"
            cmd = "demo-app"
            binds = ["/ro/path", { path = "/rw/path", mode = "rw" }]
            "#,
        )
        .unwrap();
        assert_eq!(
            app.binds,
            vec![
                RawBind::Path("/ro/path".into()),
                RawBind::Detailed(RawBindTable {
                    path: Some("/rw/path".into()),
                    mode: Some("rw".into()),
                    rest: BTreeMap::new(),
                }),
            ]
        );
        let serialized = serialize_app(&app).unwrap();
        let reparsed = parse_app(serialized.as_bytes()).unwrap();
        assert_eq!(
            app, reparsed,
            "a mixed ro/rw bind array must round-trip:\n{serialized}"
        );
    }

    #[test]
    fn parses_packages_as_name_to_attribute() {
        let cfg = parse(b"[packages]\nnode = \"nodejs_20\"\npython = \"python311\"\n").unwrap();
        assert_eq!(
            cfg.packages.get("node").map(String::as_str),
            Some("nodejs_20")
        );
        assert_eq!(
            cfg.packages.get("python").map(String::as_str),
            Some("python311")
        );
    }

    #[test]
    fn parses_an_app_table_with_a_string_or_array_command() {
        let cfg = parse(
            br#"
            [app.demo-app]
            cmd = "demo-app"
            home_scope = "project"
            [app.demo-app.packages]
            demo-tool = "demo-tool"

            [app.build]
            cmd = ["make", "-j4"]
            "#,
        )
        .unwrap();
        // A bare string is a single-element argv; an array is taken verbatim.
        assert_eq!(
            cfg.app["demo-app"]
                .cmd
                .as_ref()
                .map(|c| c.clone().into_argv()),
            Some(vec!["demo-app".to_string()])
        );
        // the optional home scope parses as a bare string; an app without it leaves it unset
        assert_eq!(cfg.app["demo-app"].home_scope.as_deref(), Some("project"));
        assert_eq!(cfg.app["build"].home_scope, None);
        assert_eq!(
            cfg.app["demo-app"]
                .packages
                .get("demo-tool")
                .map(String::as_str),
            Some("demo-tool")
        );
        assert_eq!(
            cfg.app["build"].cmd.as_ref().map(|c| c.clone().into_argv()),
            Some(vec!["make".to_string(), "-j4".to_string()])
        );
    }

    #[test]
    fn parses_a_top_level_app_profile() {
        // A profile file is one app at the top level — its fields directly, no `[app.<name>]`
        // wrapper. The name lives in the filename, so the contents are name-agnostic.
        let app = parse_app(
            br#"
            cmd = "demo-app"
            home_scope = "global"
            [packages]
            demo-tool = "demo-tool"
            [network]
            mode = "deny"
            allow = ["api.example.com"]
            "#,
        )
        .unwrap();
        assert_eq!(
            app.cmd.map(|c| c.into_argv()),
            Some(vec!["demo-app".to_string()])
        );
        assert_eq!(app.home_scope.as_deref(), Some("global"));
        assert_eq!(
            app.packages.get("demo-tool").map(String::as_str),
            Some("demo-tool")
        );
        assert!(matches!(app.network, Some(NetworkField::Table(_))));
    }

    #[test]
    fn an_inline_wrapped_profile_parses_as_an_empty_app() {
        // A file mistakenly written in the inline `[app.<name>]` shape has no top-level `cmd`,
        // so it parses as an empty app — the tell-tale the import path refuses on.
        let app = parse_app(b"[app.demo-app]\ncmd = \"demo-app\"\n").unwrap();
        assert_eq!(app.cmd, None);
    }

    /// A host secret's unknown keys are kept in its flattened `rest`, in the single-table and the
    /// array-of-tables form alike, and an export writes them back where it found them: the profile
    /// re-imports the same, and the keys are still there to be named.
    #[test]
    fn a_host_secrets_unknown_keys_survive_an_export() {
        let src = br#"
            cmd = "demo"
            [secret."one.example.com"]
            from = "env://ONE"
            heder = "X"
            [secret."one.example.com".example]
            a = 1
            [[secret."many.example.com"]]
            key = "k"
            typo = true
        "#;
        let app = parse_app(src).unwrap();
        let written = serialize_app(&app).unwrap();
        assert_eq!(parse_app(written.as_bytes()).unwrap(), app, "{written}");
        let hosts = &app.secret.as_ref().unwrap().hosts;
        let RawHostSecrets::One(one) = &hosts["one.example.com"] else {
            panic!("{hosts:?}");
        };
        assert_eq!(one.rest.keys().collect::<Vec<_>>(), ["example", "heder"]);
        assert_eq!(one.header, None);
        let RawHostSecrets::Many(many) = &hosts["many.example.com"] else {
            panic!("{hosts:?}");
        };
        assert_eq!(many[0].rest.keys().collect::<Vec<_>>(), ["typo"]);
    }

    #[test]
    fn serializing_an_app_round_trips_through_toml() {
        // `serialize_app` is the inverse of `parse_app` — what `sbx app export` writes must
        // re-import identically. Covers the fragile corners: `#[serde(flatten)]` secret hosts
        // (with a `defaults` table and an array-of-tables host), the untagged `cmd`/`network`/
        // `from` enums, and the `use` array. The `use` placement assertion below pins a property
        // of the OUTPUT, not of the struct: an array is a *value*, and a value written under a
        // `[table]` header parses as a key of that table (so a hand-written `use` in the wrong
        // place is silently dropped) — this proves export never emits that shape. The serializer
        // hoists values ahead of tables on its own, so field order in `RawApp` does not control
        // it and moving `uses` there does not fail here; measured, not assumed.
        let src = br#"
            cmd = ["demo-app", "--resume"]
            use = ["demo-bundle", "shared-egress"]
            home_scope = "global"
            gui = "wayland"
            binds = ["/opt/data"]
            [env]
            FOO = "bar"
            [packages]
            demo-tool = "mise:aqua:example/demo-tool"
            demo-app = "tarball:manifest"
            [flakes.inline-tool]
            attr = "default"
            flake = '''
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }: {
    packages.x86_64-linux.default = nixpkgs.legacyPackages.x86_64-linux.hello;
  };
}
'''
            [tarball.demo-app]
            resolve = ["sh", "-c", "curl -s https://api.example.com/releases | sed -n 1p"]
            [network]
            mode = "deny"
            allow = ["api.example.com", "*.nixos.org"]
            deny = ["evil.example.com"]
            [limits]
            memory_max = "8G"
            tasks_max = 4096
            [secret.defaults]
            order = ["env", "sops"]
            [secret."api.example.com"]
            from = "env://DEMO_API_KEY"
            header = "x-api-key"
            type = "raw"
            [[secret."api.npmjs.org"]]
            key = "npm_a"
            header = "X-A"
            type = "raw"
            [[secret."api.npmjs.org"]]
            key = "npm_b"
            header = "X-B"
            type = "raw"
            "#;
        let app = parse_app(src).unwrap();
        // The app's `[limits]` overlay parses with the same number-or-string forms as the baseline.
        let limits = app.limits.as_ref().expect("the [limits] overlay parses");
        assert_eq!(
            limits
                .memory_max
                .as_ref()
                .map(RawLimit::as_token)
                .as_deref(),
            Some("8G")
        );
        assert_eq!(
            limits.tasks_max.as_ref().map(RawLimit::as_token).as_deref(),
            Some("4096")
        );
        assert_eq!(limits.memory_high, None);
        // The inline flake parses with its multiline `'''…'''` source and explicit attribute.
        let flake = app
            .flakes
            .get("inline-tool")
            .expect("the [flakes] table parses");
        assert_eq!(flake.attr.as_deref(), Some("default"));
        assert!(flake.flake.contains("packages.x86_64-linux.default"));
        // The `[tarball.<name>]` auto-upgrade table parses (its `resolve` command argv).
        let tb = app
            .tarball
            .get("demo-app")
            .expect("the [tarball] table parses");
        assert_eq!(tb.resolve.first().map(String::as_str), Some("sh"));
        assert!(tb.resolve.iter().any(|a| a.contains("curl")));
        // The bundle references parse in declaration order (the order the fold applies them).
        assert_eq!(app.uses, vec!["demo-bundle", "shared-egress"]);
        let serialized = serialize_app(&app).unwrap();
        // …and are emitted ahead of every table header, so re-parsing finds them at the top level
        // rather than inside the last table opened. A table header is a `[` at the start of a
        // line — not the `[` that opens the `use` array itself.
        let line_of =
            |pred: &dyn Fn(&str) -> bool| serialized.lines().position(pred).unwrap_or(usize::MAX);
        let use_line = line_of(&|l: &str| l.trim_start().starts_with("use = "));
        let first_table = line_of(&|l: &str| l.starts_with('['));
        assert!(
            use_line < first_table,
            "`use` must serialize before the first table header, got:\n{serialized}"
        );
        let reparsed = parse_app(serialized.as_bytes()).unwrap();
        // A multiline flake source may re-emit escaped through `toml::to_string`; the round-trip is
        // on the parsed value, so this proves export→import preserves the flake byte-for-byte.
        assert_eq!(app, reparsed, "export must round-trip losslessly");
    }

    /// An exec node's unknown key is refused at load, but the profile holding it still has to be
    /// **writable**: `sbx app export` serializes what was parsed, before any validation. TOML has no
    /// unit, so a unit here failed the whole export with "unsupported unit type" — an error naming
    /// neither the app nor the key.
    #[test]
    fn an_unknown_key_in_an_exec_node_still_exports() {
        let app = parse_app(
            b"cmd = \"demo\"\n\
              [task.t]\ncmd = [\"tool\"]\nspawn = [\"git\"]\n\
              [task.t.exec.git]\nspawn = [\"ssh\"]\nbogus = { a = 1 }\n",
        )
        .unwrap();
        let out = serialize_app(&app).expect("a parsed profile must be writable");
        assert!(out.contains("bogus"), "the key stays visible, got:\n{out}");
        assert_eq!(
            parse_app(out.as_bytes()).unwrap(),
            app,
            "and what was written parses back to what was read"
        );
    }

    /// A key sbx does not know in a table inside another, or inside a list, is written back by the
    /// export of the app and of the bundle that hold it, and what is written reads as what was
    /// read.
    #[test]
    fn an_unknown_key_in_a_table_of_an_entry_still_exports() {
        let tables = "[open.web]\ncmd = [\"true\"]\ntypo = 1\n\
             [service.s]\ncmd = [\"true\"]\nenable = [{ env = \"A\", typo = 1 }]\n\
             ready = { tcp = 81, typo = [1] }\ntypo = { a = 1 }\n\
             [service.one]\ncmd = [\"true\"]\nenable = { env = \"A\", typo = 1 }\n\
             [flakes.f]\nflake = \"{ }\"\ntypo = 1\n[deb.d]\nlibs = [\"x\"]\ntypo = 1\n\
             [secret.defaults]\nsops = { file = \"a\", typo = 1 }\nenv = { typo = 1 }\n\
             file = { dir = \"/a\", typo = 1 }\nresolver.zz = { typo = 1 }\n\
             [task.t]\ncmd = [\"echo\"]\nparams.x = { match = \"a\", typo = 1 }\n\
             secret.PG = { from = \"env://A\", typo = 1 }\n";
        let held = tables.matches("typo").count();
        let binds = "binds = [\"/a\", { path = \"/b\", typo = 1 }, { typo = 1 }]\n";
        let app = parse_app(format!("cmd = \"demo\"\n{binds}{tables}").as_bytes()).unwrap();
        let out = serialize_app(&app).expect("a parsed profile must be writable");
        assert_eq!(out.matches("typo").count(), held + 2, "{out}");
        assert_eq!(parse_app(out.as_bytes()).unwrap(), app, "{out}");

        let bundle = parse_bundle(tables.as_bytes()).unwrap();
        let out = serialize_bundle(&bundle).expect("a parsed bundle must be writable");
        assert_eq!(out.matches("typo").count(), held, "{out}");
        assert_eq!(parse_bundle(out.as_bytes()).unwrap(), bundle, "{out}");
    }

    #[test]
    fn the_dbus_bool_round_trips_and_the_removed_string_form_is_rejected() {
        // `dbus` is a plain bool (`true` = the in-cage portal). `sbx app export` must round-trip it.
        let app = parse_app(b"cmd = \"demo\"\ndbus = true\n").unwrap();
        assert_eq!(app.dbus, Some(true));
        let out = serialize_app(&app).unwrap();
        assert!(
            out.contains("dbus = true"),
            "the bool posture must serialize as a bool, got:\n{out}"
        );
        assert_eq!(parse_app(out.as_bytes()).unwrap(), app);

        // The former `dbus = "incage"` string form is gone: a stale string must fail LOUDLY (the
        // whole profile is rejected), never silently drop to `dbus = false` (no portal). Re-import
        // the shipped profiles after this cutover.
        assert!(
            parse_app(b"cmd = \"demo\"\ndbus = \"incage\"\n").is_err(),
            "a stale `dbus = \\\"incage\\\"` must be rejected, not silently dropped to no-portal"
        );
    }

    #[test]
    fn a_mode_less_network_table_round_trips_without_a_mode_line() {
        // `sbx app export` of a profile that inherits its mode must not materialize a `mode` line —
        // that would pin the mode and break the inheritance the author chose.
        let app = parse_app(b"cmd = \"demo\"\n[network]\nallow = [\"api.foo.com\"]\n").unwrap();
        let out = serialize_app(&app).unwrap();
        assert!(
            !out.contains("mode"),
            "a mode-less table must not gain a `mode` line:\n{out}"
        );
        let reparsed = parse_app(out.as_bytes()).unwrap();
        assert_eq!(
            app, reparsed,
            "a mode-less network must round-trip losslessly"
        );
        assert!(matches!(
            reparsed.network,
            Some(NetworkField::Table(NetworkTable { mode: None, .. }))
        ));
    }

    #[test]
    fn serializing_skips_empty_collections_and_round_trips_a_bare_command() {
        // A minimal app serializes to a minimal profile — no noise `[env]`/`[packages]` tables or
        // `binds = []`, and an unset option is omitted entirely.
        let app = parse_app(b"cmd = \"demo-app\"\n").unwrap();
        let out = serialize_app(&app).unwrap();
        assert!(out.contains("cmd"), "{out}");
        assert!(!out.contains("[env]"), "empty env must be skipped:\n{out}");
        assert!(
            !out.contains("[packages]"),
            "empty packages must be skipped:\n{out}"
        );
        assert!(
            !out.contains("binds"),
            "empty binds must be skipped:\n{out}"
        );
        assert!(
            !out.contains("network"),
            "unset network must be omitted:\n{out}"
        );
        assert!(
            !out.contains("home_scope"),
            "unset home_scope must be omitted:\n{out}"
        );
        assert!(!out.contains("gui"), "unset gui must be omitted:\n{out}");
        assert!(
            !out.contains("limits"),
            "unset limits must be omitted:\n{out}"
        );
        // A bare-string command (`RawCmd::Line`) round-trips as itself — not silently promoted to a
        // one-element array — so an exported minimal profile re-imports identically.
        let reparsed = parse_app(out.as_bytes()).unwrap();
        assert_eq!(reparsed.cmd, Some(RawCmd::Line("demo-app".into())));
        assert_eq!(app, reparsed);
    }

    #[test]
    fn parses_the_gui_posture_string() {
        let cfg = parse(b"gui = \"wayland\"\n").unwrap();
        assert_eq!(cfg.gui.as_deref(), Some("wayland"));
        // unset means no declared posture — the loader treats that as the default (none).
        assert_eq!(parse(b"").unwrap().gui, None);
        // an app overlay carries its own gui posture
        let app = parse_app(b"cmd = \"x\"\ngui = \"wayland\"\n").unwrap();
        assert_eq!(app.gui.as_deref(), Some("wayland"));
    }

    #[test]
    fn parses_a_limits_table_in_number_and_string_forms() {
        let cfg = parse(
            br#"
            [limits]
            memory_high = "70%"
            memory_max  = "16G"
            tasks_max   = 8192
            "#,
        )
        .unwrap();
        let l = cfg.limits.as_ref().unwrap();
        // a string value is kept verbatim; a bare integer parses as a number and renders as its
        // decimal token (so `tasks_max = 8192` and `tasks_max = "8192"` agree downstream).
        assert_eq!(
            l.memory_high.as_ref().map(RawLimit::as_token).as_deref(),
            Some("70%")
        );
        assert_eq!(
            l.memory_max.as_ref().map(RawLimit::as_token).as_deref(),
            Some("16G")
        );
        assert_eq!(
            l.tasks_max.as_ref().map(RawLimit::as_token).as_deref(),
            Some("8192")
        );

        // an `infinity` string parses; an unset field stays None (falls back to the default).
        let cfg = parse(b"[limits]\ntasks_max = \"infinity\"\n").unwrap();
        let l = cfg.limits.as_ref().unwrap();
        assert_eq!(
            l.tasks_max.as_ref().map(RawLimit::as_token).as_deref(),
            Some("infinity")
        );
        assert_eq!(l.memory_max, None);

        // no table at all → None
        assert_eq!(parse(b"").unwrap().limits, None);
    }

    #[test]
    fn parses_the_nixpkgs_override_and_defaults_to_none() {
        let cfg = parse(b"nixpkgs = \"nixos-23.11\"\n").unwrap();
        assert_eq!(cfg.nixpkgs.as_deref(), Some("nixos-23.11"));
        assert_eq!(parse(b"").unwrap().nixpkgs, None);
    }

    #[test]
    fn parses_the_mise_engine_and_keeps_an_unknown_key_of_its_table() {
        let cfg = parse(b"[mise]\nengine = \"nixos-23.11\"\n").unwrap();
        let mise = cfg.mise.expect("the table parses");
        assert_eq!(mise.engine.as_deref(), Some("nixos-23.11"));
        assert!(mise.rest.is_empty());
        // Absent table and absent key are both `None`, so a config without one behaves as it did
        // before the field existed.
        assert!(parse(b"").unwrap().mise.is_none());
        assert!(parse(b"[mise]\n").unwrap().mise.unwrap().engine.is_none());
        // An unknown key inside the table is kept rather than dropped, so it can be reported.
        let cfg = parse(b"[mise]\nengin = \"typo\"\n").unwrap();
        let mise = cfg.mise.expect("the table parses");
        assert!(mise.engine.is_none());
        assert_eq!(mise.rest.keys().collect::<Vec<_>>(), vec!["engin"]);
    }

    #[test]
    fn parses_the_network_posture_string_form() {
        let cfg = parse(b"network = \"none\"\n").unwrap();
        assert_eq!(cfg.network, Some(NetworkField::Posture("none".into())));
        // unset means no declared posture — the loader treats that as the built-in default
        // (`NetworkPolicy::default()`, the deny-by-default allowlist) rather than an explicit
        // choice.
        assert_eq!(parse(b"").unwrap().network, None);
    }

    #[test]
    fn parses_the_network_deny_table_form() {
        let cfg = parse(
            br#"
            [network]
            mode = "deny"
            allow = ["github.com", "*.nixos.org", "1.2.3.4", "https://example.com/x"]
            deny  = ["evil.nixos.org"]
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.network,
            Some(NetworkField::Table(NetworkTable {
                reserve: Default::default(),
                shared_credential: vec![],
                mute: vec![],
                http2: vec![],
                capture: None,
                websocket_secret: None,
                capture_max_kb: None,
                groups: Default::default(),
                rest: Default::default(),
                mode: Some("deny".into()),
                allow: vec![
                    "github.com".into(),
                    "*.nixos.org".into(),
                    "1.2.3.4".into(),
                    "https://example.com/x".into(),
                ],
                deny: vec!["evil.nixos.org".into()],
                ask_timeout: None,
                ask_notice: None,
                stats: None,
                default_methods: None,
                dns_cache_ttl: None,
                pool: None,
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                ca_roots: None,
            }))
        );
    }

    #[test]
    fn a_network_table_without_allow_or_deny_defaults_to_empty() {
        let cfg = parse(b"[network]\nmode = \"deny\"\n").unwrap();
        assert_eq!(
            cfg.network,
            Some(NetworkField::Table(NetworkTable {
                reserve: Default::default(),
                shared_credential: vec![],
                mute: vec![],
                http2: vec![],
                capture: None,
                websocket_secret: None,
                capture_max_kb: None,
                groups: Default::default(),
                rest: Default::default(),
                mode: Some("deny".into()),
                allow: vec![],
                deny: vec![],
                ask_timeout: None,
                ask_notice: None,
                stats: None,
                default_methods: None,
                dns_cache_ttl: None,
                pool: None,
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                ca_roots: None,
            }))
        );
    }

    #[test]
    fn a_network_table_may_omit_mode_to_inherit_it() {
        // A `[network]` table with rules but no `mode` parses to `mode: None` (the loader resolves
        // the effective mode by inheriting from the parent layer).
        let cfg = parse(b"[network]\nallow = [\"api.foo.com\"]\n").unwrap();
        assert_eq!(
            cfg.network,
            Some(NetworkField::Table(NetworkTable {
                reserve: Default::default(),
                shared_credential: vec![],
                mute: vec![],
                http2: vec![],
                capture: None,
                websocket_secret: None,
                capture_max_kb: None,
                groups: Default::default(),
                rest: Default::default(),
                mode: None,
                allow: vec!["api.foo.com".into()],
                deny: vec![],
                ask_timeout: None,
                ask_notice: None,
                stats: None,
                default_methods: None,
                dns_cache_ttl: None,
                pool: None,
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                ca_roots: None,
            }))
        );
    }

    #[test]
    fn a_bare_string_network_still_parses_as_a_posture_not_a_table() {
        // With `mode` optional, the untagged enum must still route a bare string to `Posture`, never
        // silently to an (empty, mode-less) `Table`.
        assert_eq!(
            parse(b"network = \"deny\"\n").unwrap().network,
            Some(NetworkField::Posture("deny".into()))
        );
    }

    #[test]
    fn a_network_table_with_an_unknown_field_is_ignored_not_a_parse_error() {
        // The schema is deliberately additive (unknown fields ignored) so a config using a *newer*
        // sbx field still loads on an older sbx. `[network]` must not break that: `NetworkField` is
        // an untagged enum, so a parse error there fails the WHOLE `RawConfig` → the loader drops the
        // entire layer → every rule the layer carried is silently gone, and a cage that was reaching
        // named hosts through a filtering posture reaches only the built-in set (or, where a layer
        // below opened it, whatever that one says). So an unknown `[network]` field is ignored, and
        // the table still parses.
        // (A `mode` typo therefore lands here too — the table parses mode-less and *inherits*,
        // resolving to `deny`/`ask`, never `shared`: it fails safe.)
        let cfg = parse(b"[network]\nmode = \"deny\"\nfuturefield = 1\n").unwrap();
        assert!(matches!(
            cfg.network,
            Some(NetworkField::Table(NetworkTable { ref mode, .. })) if mode.as_deref() == Some("deny")
        ));
    }

    /// Pull the single secret declared for `host` out of a parsed section, failing the test if
    /// the host is absent or declared as an array.
    #[cfg(test)]
    fn one_host<'a>(cfg: &'a RawConfig, host: &str) -> &'a RawHostSecret {
        match cfg
            .secret
            .as_ref()
            .and_then(|s| s.hosts.get(host))
            .unwrap_or_else(|| panic!("no secret for host `{host}`"))
        {
            RawHostSecrets::One(s) => s,
            RawHostSecrets::Many(_) => panic!("host `{host}` is an array, expected one"),
        }
    }

    #[test]
    fn parses_a_secret_section_keyed_by_host() {
        let cfg = parse(
            br#"
            [secret."api.github.com"]
            kind   = "http-header"
            from   = "env://GITHUB_TOKEN"
            header = "Authorization"
            type   = "bearer"

            [secret."registry.npmjs.org"]
            from   = "file:///run/secrets/npm"
            header = "Authorization"
            type   = "raw"
            prefix = "Bearer "
            "#,
        )
        .unwrap();
        let section = cfg.secret.as_ref().unwrap();
        // the reserved `defaults` key is absent here, and the two host keys are present
        assert!(section.defaults.is_none());
        assert_eq!(section.hosts.len(), 2);

        let gh = one_host(&cfg, "api.github.com");
        assert_eq!(gh.kind.as_deref(), Some("http-header"));
        // a single-string `from` parses to the `One` shape
        assert_eq!(gh.from, Some(SecretFrom::One("env://GITHUB_TOKEN".into())));
        assert_eq!(gh.header.as_deref(), Some("Authorization"));
        assert_eq!(gh.value_type.as_deref(), Some("bearer"));
        assert_eq!(gh.prefix, None);

        let npm = one_host(&cfg, "registry.npmjs.org");
        // kind is optional, defaulting downstream
        assert_eq!(npm.kind, None);
        assert_eq!(
            npm.from,
            Some(SecretFrom::One("file:///run/secrets/npm".into()))
        );
        assert_eq!(npm.prefix.as_deref(), Some("Bearer "));

        // unset means no declared secrets
        assert!(parse(b"").unwrap().secret.is_none());
    }

    #[test]
    fn parses_a_terse_key_and_a_defaults_table() {
        let cfg = parse(
            br#"
            [secret.defaults]
            order  = ["env", "sops"]
            header = "Authorization"
            type   = "bearer"
            [secret.defaults.sops]
            file = "secrets/prod.yaml"
            [secret.defaults.env]
            case = "upper"

            [secret."api.github.com"]
            key = "github_token"
            "#,
        )
        .unwrap();
        let defaults = cfg.secret.as_ref().unwrap().defaults.as_ref().unwrap();
        assert_eq!(defaults.order, vec!["env".to_string(), "sops".to_string()]);
        assert_eq!(defaults.sops.as_ref().unwrap().file, "secrets/prod.yaml");
        assert_eq!(
            defaults.env.as_ref().unwrap().case.as_deref(),
            Some("upper")
        );
        // the default header/type let a terse entry name only its key
        assert_eq!(defaults.header.as_deref(), Some("Authorization"));
        assert_eq!(defaults.value_type.as_deref(), Some("bearer"));
        // `defaults` is consumed by the named field, never leaking into the host map
        assert_eq!(cfg.secret.as_ref().unwrap().hosts.len(), 1);

        let gh = one_host(&cfg, "api.github.com");
        assert_eq!(gh.key.as_deref(), Some("github_token"));
        assert_eq!(gh.from, None);
        // the entry omits header/type — they come from the defaults
        assert_eq!(gh.header, None);
        assert_eq!(gh.value_type, None);
    }

    #[test]
    fn a_host_named_defaults_is_swallowed_by_the_reserved_table() {
        // `defaults` is the reserved settings key, so `[secret."defaults"]` (a host literally named
        // "defaults") is consumed as the defaults table, not a host entry. Its secret fields are
        // ignored, so no credential is injected for a host named "defaults" — fail-closed, never a
        // silent injection to the wrong place.
        let cfg = parse(
            br#"
            [secret."defaults"]
            key    = "x"
            header = "Authorization"
            type   = "bearer"
            "#,
        )
        .unwrap();
        let section = cfg.secret.as_ref().unwrap();
        assert!(
            section.defaults.is_some(),
            "the `defaults` key is the reserved settings table"
        );
        assert!(
            section.hosts.is_empty(),
            "no host entry is produced for a host named `defaults`"
        );
    }

    #[test]
    fn parses_several_secrets_for_one_host_as_an_array() {
        let cfg = parse(
            br#"
            [[secret."api.github.com"]]
            key    = "github_token"
            header = "Authorization"
            type   = "bearer"

            [[secret."api.github.com"]]
            key    = "github_ci"
            header = "X-Api-Key"
            type   = "raw"
            "#,
        )
        .unwrap();
        let many = match cfg.secret.as_ref().unwrap().hosts.get("api.github.com") {
            Some(RawHostSecrets::Many(v)) => v,
            other => panic!("expected an array of secrets, got {other:?}"),
        };
        assert_eq!(many.len(), 2);
        assert_eq!(many[0].header.as_deref(), Some("Authorization"));
        assert_eq!(many[1].header.as_deref(), Some("X-Api-Key"));
    }

    #[test]
    fn parses_a_secret_from_resolver_chain() {
        let cfg = parse(
            br#"
            [secret."api.github.com"]
            from   = ["env://GH_TOKEN", "file:///run/secrets/gh"]
            header = "Authorization"
            type   = "bearer"
            "#,
        )
        .unwrap();
        // a list `from` parses to the `Many` shape, in order
        assert_eq!(
            one_host(&cfg, "api.github.com").from,
            Some(SecretFrom::Many(vec![
                "env://GH_TOKEN".into(),
                "file:///run/secrets/gh".into(),
            ]))
        );
    }

    #[test]
    fn an_empty_config_is_all_defaults() {
        let cfg = parse(b"").unwrap();
        assert_eq!(cfg, RawConfig::default());
    }

    #[test]
    fn unknown_fields_are_ignored_for_forward_compatibility() {
        // a field a newer sbx understands must not break an older one
        let cfg = parse(b"some_future_field = 42\n[env]\nA = \"1\"\n").unwrap();
        assert_eq!(cfg.env.get("A").map(String::as_str), Some("1"));
    }

    #[test]
    fn a_service_or_open_table_missing_its_cmd_still_parses() {
        // `RawOpen`/`RawService` are untagged, so a required field in their table form is one whose
        // absence fails the *document*: the `[env]` beside it, every package, every app and every
        // `[fs]` mask go with it, over a table nobody had read yet. Optional here and refused per
        // entry downstream — the trade `RawBindTable::path` already makes.
        let cfg = parse(
            br#"
            [env]
            KEEP = "yes"

            [open.https]
            mode = "detach"

            [service.gateway]
            ready = { tcp = 8100 }
            enable = { is = "1" }
            "#,
        )
        .unwrap();
        assert_eq!(cfg.env.get("KEEP").map(String::as_str), Some("yes"));
        let Some(RawOpen::Detailed(open)) = cfg.open.get("https") else {
            panic!("expected the `[open]` table form: {:?}", cfg.open)
        };
        assert!(open.cmd.is_none(), "the handler names no program");
        let Some(RawService::Detailed(service)) = cfg.service.get("gateway") else {
            panic!("expected the `[service]` table form: {:?}", cfg.service)
        };
        assert!(service.cmd.is_none(), "nor does the service");
        let Some(RawEnable::One(cond)) = &service.enable else {
            panic!("expected one start condition: {:?}", service.enable)
        };
        assert!(cond.env.is_none(), "and the condition names no variable");
    }

    #[test]
    fn a_ready_port_outside_a_ports_range_still_parses() {
        // `tcp` is signed for `RawForward::Port`'s reason: held as a `u16`, a port typed with one
        // digit too many matched neither `RawService` variant, and that refusal was the whole
        // layer's. The range is answered downstream, where the drop costs only the gate.
        let cfg = parse(
            br#"
            [env]
            KEEP = "yes"

            [service.gateway]
            cmd = ["hermes", "gateway", "run"]
            ready = { tcp = 70000 }
            "#,
        )
        .unwrap();
        assert_eq!(cfg.env.get("KEEP").map(String::as_str), Some("yes"));
        let Some(RawService::Detailed(service)) = cfg.service.get("gateway") else {
            panic!("expected the `[service]` table form: {:?}", cfg.service)
        };
        assert_eq!(service.ready.as_ref().map(|r| r.tcp), Some(70000));
    }

    #[test]
    fn a_task_keeps_its_unknown_keys_so_a_misspelled_control_can_be_named() {
        // `spawn` absent means no exec supervision at all, so a `spwan` parsing into silence left a
        // command the author believed confined running unconfined. The key is kept for the report,
        // exactly as `RawTaskExecNode` keeps a node's.
        let cfg = parse(
            br#"
            [task.deploy]
            cmd = ["git"]
            spwan = ["ssh"]
            "#,
        )
        .unwrap();
        let section = cfg.task.as_ref().expect("the section parsed");
        let task = &section.tasks["deploy"];
        assert!(task.spawn.is_none(), "no supervisor is declared");
        assert!(task.rest.contains_key("spwan"), "the key is kept");
        assert_eq!(task.rest.len(), 1, "and nothing else is");
    }

    #[test]
    fn a_broker_policy_tells_an_unset_list_apart_from_an_empty_one() {
        // A project table replaces this field, so the two have to be different values: a table
        // written for another key leaves the global policy standing, while `allow = []` is a
        // narrowing a project is entitled to declare.
        let unset = parse(b"[broker.gpg]\nsocket = \"/tmp/x.sock\"\n").unwrap();
        assert_eq!(unset.broker["gpg"].allow, None);
        let empty = parse(b"[broker.gpg]\nallow = []\n").unwrap();
        assert_eq!(empty.broker["gpg"].allow, Some(Vec::new()));
    }

    #[test]
    fn malformed_toml_is_a_readable_error() {
        let err = parse(b"this is = = not toml").unwrap_err();
        assert!(!err.is_empty());
    }
}

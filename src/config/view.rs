//! The presentation-agnostic view model for `sbx config`.
//!
//! [`ConfigView`] is a serializable projection of the resolved configuration: every value is a
//! plain `String`/`bool`/local enum, so it carries no dependency on the resolution internals
//! (`allowlist::Rule`, `trust::TrustState`, the channel-lock types) and any front-end can render
//! or serialize it without pulling those in. [`build`] assembles it — the same data `sbx config`
//! has always shown — by loading and projecting the resolved configuration plus the channel
//! locks. The CLI presenter and a future management UI are both adapters over this one model.
//!
//! It carries the provenance of each baseline value — which layer (`Default`/`Global`/`Project`)
//! supplied it: per-entry for `env`/`binds`, and per-field for the scalar postures (`network`,
//! `gui`) and the cgroup `limits` — so `sbx config` can show where every value came from. What it
//! still does *not* carry: a queryable schema, an affordance for a management UI that does not yet
//! exist; it is added when that consumer is concrete, against its real shape.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::{Backend, ForwardPort, NetworkPolicy, Resolved};
use crate::trust::TrustState;
use crate::{sandbox, store};

/// One `[plugin.<name>]` table as the layers resolved it, for `sbx config show`. Values are
/// shown: they are configuration (an address, a namespace, a path), never a credential — a
/// secret belongs in `[secret]`, which this view prints by locator and never by value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PluginView {
    /// The plugin the table configures.
    pub(crate) name: String,
    /// The variables it sets, as `KEY=value`, in the order the table lists them.
    pub(crate) env: Vec<String>,
    /// The packages it names for the plugin's programs, as `<program>=<locator>`. Shown as
    /// written, not as resolved: whether one was built, was already on `PATH`, or is still waiting
    /// for an install is a question about this machine, which `sbx plugins info` answers.
    pub(crate) programs: Vec<String>,
}

/// The settings no app declares: every launch of the directory, `sbx run` and each app alike, takes
/// them from the config layers or a one-shot override. One block for the view of the directory and
/// for that of an app, whose documents carry its keys among their own, so a setting added here is
/// told by both.
#[derive(Serialize)]
pub(crate) struct BaselineView {
    /// The distribution userland the cage runs on, when a layer named one. `None` — the ordinary
    /// case — means the cage runs on sbx's own hermetic nix userland.
    pub(crate) distro: Option<String>,
    /// Which layer named the distribution userland (`Default` when none did).
    pub(crate) distro_origin: ProvenanceView,
    /// How the registry serving that image is authenticated to, as the source's own label
    /// (`env VAR`, `file /abs/path`): never the credential, which this view is read out loud and
    /// serialised to JSON. `None` when the image is fetched anonymously, which is the usual case.
    pub(crate) distro_auth: Option<String>,
    /// The commands that derive the userland from that image, in order: they run as root of it
    /// while it is built, so what the cage runs on is the image and these.
    pub(crate) distro_run: Vec<String>,
    /// The IANA zone the cage's clock reads in, the built-in `sandbox::binds::DEFAULT_ZONE` when no
    /// layer named one. Under a `distro` it has no effect: the clock is the image's.
    pub(crate) timezone: String,
    /// Which layer named the zone (`Default` when none did).
    pub(crate) timezone_origin: ProvenanceView,
    /// Whether the egress proxy records `sbx net stats` (on by default; off via `[network] stats =
    /// false`). Only meaningful under a filtering posture (the proxy runs only then).
    pub(crate) egress_stats: bool,
    /// Which layer set `egress_stats`: the highest whose accepted `[network]` table wrote `stats`.
    pub(crate) egress_stats_origin: ProvenanceView,
    /// The shortest credential this launch scans for, in bytes (`[redact] min_len`).
    pub(crate) redact_min_len: usize,
    /// Which layer supplied the redaction floor (`Default` when no config set it).
    pub(crate) redact_min_len_origin: ProvenanceView,
    /// Whether the observation lenses keep a session record on disk (`[observe] record`, off by
    /// default).
    pub(crate) observe_record: bool,
    /// Which layer supplied the record posture (`Default` when no config set it).
    pub(crate) observe_record_origin: ProvenanceView,
    /// Whether this project's apps may read each other's mise install pools
    /// (`[apps] share_install_pools = true`).
    pub(crate) apps_share_install_pools: bool,
    /// Which layer granted it (`Default` when none did; only a project can).
    pub(crate) apps_share_install_pools_origin: ProvenanceView,
    /// Whether this project's apps may read the mise pool `sbx run` fills
    /// (`[apps] read_project_pool = true`).
    pub(crate) apps_read_project_pool: bool,
    /// Which layer granted it (`Default` when none did; only a project can).
    pub(crate) apps_read_project_pool_origin: ProvenanceView,
    /// The broker plugins this cage would stand up (`[broker.<name>]`), each pairing a host
    /// resource with the policy it is brokered under. Empty when none is bound.
    pub(crate) brokers: Vec<BrokerView>,
    /// What the host answers to each configured resolver plugin: the plugin name and the
    /// variables set for it. Shown because a `[plugin.<name>]` table is otherwise invisible —
    /// `sbx plugins info` needs a plugin to be installed and named, while this is the view that
    /// says what the layers produced.
    pub(crate) plugins: Vec<PluginView>,
}

#[cfg(test)]
impl BaselineView {
    /// The block nobody configured, for a view a test builds by hand.
    pub(crate) fn untouched() -> Self {
        Self {
            distro: None,
            distro_origin: ProvenanceView::Default,
            distro_auth: None,
            distro_run: Vec::new(),
            timezone: sandbox::DEFAULT_ZONE.to_string(),
            timezone_origin: ProvenanceView::Default,
            egress_stats: true,
            egress_stats_origin: ProvenanceView::Default,
            redact_min_len: sandbox::redact::MIN_LEN_DEFAULT,
            redact_min_len_origin: ProvenanceView::Default,
            observe_record: false,
            observe_record_origin: ProvenanceView::Default,
            apps_share_install_pools: false,
            apps_share_install_pools_origin: ProvenanceView::Default,
            apps_read_project_pool: false,
            apps_read_project_pool_origin: ProvenanceView::Default,
            brokers: Vec::new(),
            plugins: Vec::new(),
        }
    }
}

/// A serializable projection of the resolved configuration for a directory — the model both the
/// `sbx config` CLI and the web console render.
#[derive(Serialize)]
pub(crate) struct ConfigView {
    /// The directory this configuration was resolved for.
    pub(crate) cwd: String,
    /// Extra environment, in application order (a later entry wins at the same key).
    pub(crate) env: Vec<EnvVar>,
    /// Extra host paths bound read-only, already canonicalized to what the launch would mount,
    /// each tagged with the layer that declared it.
    pub(crate) binds: Vec<BindView>,
    /// The URI handlers in effect, one per scheme.
    pub(crate) open: Vec<OpenView>,
    /// The auxiliary services in effect, one per name.
    pub(crate) service: Vec<ServiceView>,
    /// Declared `[packages]` tools, each with its backend and trust verdict.
    pub(crate) packages: Vec<PackageView>,
    /// The packages whose new releases are installed with no cooling-off period
    /// (`accepts_fresh_releases`).
    pub(crate) accepts_fresh_releases: Vec<String>,
    /// The project's mise file and whether it would be honored, when one is present.
    pub(crate) mise: Option<MiseView>,
    /// The mise files an approved project lists that are not there, which a launch says nothing of.
    pub(crate) mise_files_absent: Vec<String>,
    /// The tools the project's mise file declares (parsed only — nothing realised).
    pub(crate) tools: ToolsView,
    /// The nixpkgs source the tools resolve against, and its locked revision when resolved.
    pub(crate) nixpkgs: ChannelView,
    /// The mise engine's own channel and locked revision (decoupled from the base channel).
    pub(crate) engine: ChannelView,
    /// The resolved network posture.
    pub(crate) network: NetworkView,
    /// Which layer supplied the network posture (`Default` when neither config set it).
    pub(crate) network_origin: ProvenanceView,
    /// The settings no app declares.
    #[serde(flatten)]
    pub(crate) baseline: BaselineView,
    /// The resolved process/exec posture.
    pub(crate) proc: ProcView,
    /// Which layer supplied the proc posture (`Default` when neither config set it).
    pub(crate) proc_origin: ProvenanceView,
    /// The resolved notification policy.
    pub(crate) notify: NotifyView,
    /// Which layer supplied the notification policy (`Default` when neither config set it).
    pub(crate) notify_origin: ProvenanceView,
    /// The resolved GUI posture.
    pub(crate) gui: GuiView,
    /// Which layer supplied the GUI posture (`Default` when neither config set it).
    pub(crate) gui_origin: ProvenanceView,
    /// Whether hardware-accelerated GPU rendering is open (`gpu = true`).
    pub(crate) gpu: bool,
    /// Which layer supplied the GPU posture (`Default` when neither config set it).
    pub(crate) gpu_origin: ProvenanceView,
    /// Whether a package source may be fetched over plaintext `http://`
    /// (`allow_insecure_http = true`).
    pub(crate) allow_insecure_http: bool,
    /// Which layer opened plaintext fetching (`Default` when none did).
    pub(crate) allow_insecure_http_origin: ProvenanceView,
    /// The `[apps.network]` entries added to every app's network policy, each prefixed with its
    /// list (`allow …`); empty when none is added.
    pub(crate) apps_network: Vec<String>,
    /// Which layer added them (`Default` when none did; only a project can).
    pub(crate) apps_network_origin: ProvenanceView,
    /// Whether audio (microphone + playback) is open (`audio = true`).
    pub(crate) audio: bool,
    /// Which layer supplied the audio posture (`Default` when neither config set it).
    pub(crate) audio_origin: ProvenanceView,
    /// Whether the cage gets its private in-cage desktop portal (`dbus = true`).
    pub(crate) dbus: bool,
    /// Which layer supplied the D-Bus posture (`Default` when neither config set it).
    pub(crate) dbus_origin: ProvenanceView,
    /// Host loopback TCP forwards into the cage (`forward`): a bare port number when the host and
    /// cage sides match, a `"host:cage"` string when the entry remaps. Empty when no layer
    /// declared any.
    pub(crate) forward: Vec<ForwardPort>,
    /// Which layer supplied the `forward` set (`Default` when neither config set it).
    pub(crate) forward_origin: ProvenanceView,
    /// The seccomp denylist relaxation, as the canonical `[seccomp] allow` tokens a trusted config
    /// re-permitted. Empty when the mandatory denylist stands (no `[seccomp]` config).
    pub(crate) seccomp: Vec<String>,
    /// Which layer supplied the seccomp relaxation (`Default` when neither config did).
    pub(crate) seccomp_origin: ProvenanceView,
    /// The host device nodes granted into the cage (`[devices] allow`), each an absolute `/dev/`
    /// path. Empty when the cage's minimal, hostless `/dev` stands (no `[devices]` config).
    pub(crate) devices: Vec<String>,
    /// Which layer supplied the device grant (`Default` when neither config did).
    pub(crate) devices_origin: ProvenanceView,
    /// The project paths closed inside the cage (`[fs] deny`), and those it may read but not write
    /// (`[fs] readonly`), each as the entry that declared it. Empty when no layer closed anything.
    pub(crate) fs_deny: Vec<String>,
    pub(crate) fs_readonly: Vec<String>,
    /// The credential shapes a project file's content is scanned for (`[fs] scan`), as the layers
    /// wrote them. Empty when no layer named one, which is also when no scan runs at all.
    pub(crate) fs_scan: Vec<String>,
    /// How much of one file the scan reads, in KiB, when a layer bounded it below the built-in
    /// ceiling. `None` leaves that ceiling, which is what a reader should not have to guess at.
    pub(crate) fs_scan_max_kb: Option<u64>,
    /// Whether a trusted layer set `[fs] git_writable`, lifting the read-only default on
    /// `.git/hooks/` and `.git/config`. Shown because it is the one opening the table can hold.
    pub(crate) fs_git_writable: bool,
    /// Which layer supplied the masks (`Default` when no config did).
    pub(crate) fs_origin: ProvenanceView,
    /// The declared operations (`[task.<name>]`) a cage would offer, after the trust gate. This is
    /// the *static* view: `sbx task ls` reads a running session, so without it there was no way to
    /// confirm a `[task]` block survived validation short of launching one.
    pub(crate) tasks: Vec<TaskView>,
    /// The ssh-agent keys the cage may sign with (`[ssh_agent] allow`), each naming one key by its
    /// `SHA256:…` fingerprint or its comment. Empty when the cage gets no agent at all.
    pub(crate) ssh_agent: Vec<String>,
    /// Which layer supplied the ssh-agent grant (`Default` when neither config did).
    pub(crate) ssh_agent_origin: ProvenanceView,
    /// Whether every signature must be confirmed on the host desktop first (`[ssh_agent] confirm`).
    pub(crate) ssh_agent_confirm: bool,
    /// Which layer decided `ssh_agent_confirm`: the highest that asked for the prompt, else the
    /// highest that wrote `confirm = false`.
    pub(crate) ssh_agent_confirm_origin: ProvenanceView,
    /// The cage's effective cgroup resource limits (anti-DoS), each a config override or the default.
    pub(crate) limits: LimitsView,
    /// Credentials the egress proxy injects (by destination and source locator, never the value).
    pub(crate) secrets: Vec<SecretView>,
    /// Named application profiles, each a gated overlay over the baseline.
    pub(crate) apps: Vec<AppView>,
    /// Notes about what was dropped or ignored and why — rendered out of band (the CLI's stderr).
    pub(crate) warnings: Vec<String>,
}

/// One extra environment entry, with the layer whose value won at this key.
#[derive(Serialize)]
pub(crate) struct EnvVar {
    pub(crate) key: String,
    pub(crate) value: String,
    /// Which config layer supplied the winning value, when known.
    pub(crate) layer: Option<ProvenanceView>,
}

/// One extra bind: the canonical host path, whether the cage may write to it, and the layer
/// that declared it (when known — an app overlay's binds carry no per-bind provenance).
#[derive(Serialize)]
pub(crate) struct BindView {
    pub(crate) path: String,
    /// Whether the bind is read-write (`mode = "rw"`); read-only otherwise.
    pub(crate) writable: bool,
    /// Which config layer declared the bind, when known.
    pub(crate) layer: Option<ProvenanceView>,
}

/// An argv as one line a reader can split back into its words, each written by [`shell_word`].
pub(crate) fn display_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|word| shell_word(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// How the app roster names a command whose text spans lines — a program carrying an inline
/// script — `bash -c (62 lines)`, or `None` when the command reads on one line.
///
/// The words before the script are written the way [`display_argv`] writes them, so the summary
/// is a prefix of the display rather than a second reading of it. The count is of the value's own
/// lines, a script's blank ones included: the break a script ends with starts none. Derived here,
/// from the argv, because the roster's display string is escaped for the terminal (a newline
/// becomes `\x0a`) and the renderer cannot tell a script's line break from those four characters.
/// `--json` carries `cmd` alone, the full text this summarises.
fn command_summary(argv: &[String]) -> Option<String> {
    let script = argv.iter().position(|word| word.contains('\n'))?;
    let head = display_argv(&argv[..script]);
    let lines = 1 + argv[script..]
        .iter()
        .map(|word| {
            word.strip_suffix('\n')
                .unwrap_or(word)
                .matches('\n')
                .count()
        })
        .sum::<usize>();
    let lines = match lines {
        1 => "1 line".to_string(),
        n => format!("{n} lines"),
    };
    Some(if head.is_empty() {
        format!("({lines})")
    } else {
        format!("{head} ({lines})")
    })
}

/// One word as a shell reads it back as itself: single-quoted when a shell would split, expand or
/// unquote it, shown as it is otherwise. "Otherwise" is a closed set, the one Python's
/// `shlex.quote` leaves bare, so a byte nobody thought of is quoted rather than passed through.
pub(crate) fn shell_word(word: &str) -> String {
    let bare = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b));
    if bare {
        word.to_string()
    } else {
        sandbox::shell_quote(word)
    }
}

/// The tag of one entry of a collection, given whether the collection held it as it is (`held`)
/// before the one-shot override.
fn override_tag(held: bool) -> Option<ProvenanceView> {
    (!held).then_some(ProvenanceView::Override)
}

/// Project a resolved handler table for display, in scheme order, each tagged ([`override_tag`])
/// against `before`, the same table without the one-shot override.
fn open_views(
    open: &BTreeMap<String, super::OpenHandler>,
    before: &BTreeMap<String, super::OpenHandler>,
) -> Vec<OpenView> {
    open.iter()
        .map(|(scheme, h)| OpenView {
            scheme: scheme.clone(),
            cmd: display_argv(&h.argv),
            mode: match h.mode {
                super::OpenMode::Exec => "exec".to_string(),
                super::OpenMode::Detach => "detach".to_string(),
            },
            layer: override_tag(before.get(scheme) == Some(h)),
        })
        .collect()
}

/// One resolved URI handler, as displayed: the scheme it answers and the command it runs.
///
/// Surfaced rather than counted. A handler is what a sign-in link reaches, so "2 handlers" would
/// tell a reader the one thing that does not matter about them.
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub(crate) struct OpenView {
    /// The URI scheme, lowercased as it resolves.
    pub(crate) scheme: String,
    /// The command, as a display string.
    pub(crate) cmd: String,
    /// `exec` or `detach`.
    pub(crate) mode: String,
    /// `Override` for an entry a one-shot override set or replaced; absent for any other, whose
    /// layer is not told apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) layer: Option<ProvenanceView>,
}

/// Project a resolved service table for display, in name order, tagged as [`open_views`] does.
fn service_views(
    service: &BTreeMap<String, super::ServiceSpec>,
    before: &BTreeMap<String, super::ServiceSpec>,
) -> Vec<ServiceView> {
    service
        .iter()
        .map(|(name, s)| ServiceView {
            name: name.clone(),
            cmd: display_argv(&s.argv),
            enable: (!s.enable.is_empty()).then(|| {
                s.enable
                    .iter()
                    .map(super::EnvCondition::display)
                    .collect::<Vec<_>>()
                    .join(" and ")
            }),
            ready: s.ready.map(|r| ServiceReadyView {
                tcp: r.tcp,
                timeout_secs: r.timeout.as_secs(),
            }),
            layer: override_tag(before.get(name) == Some(s)),
        })
        .collect()
}

/// One resolved auxiliary service, as displayed.
///
/// This view is the field's whole reason for existing: the same process started by a `nohup` inside
/// a `cmd` is invisible to every inspection verb, and a reader has to find it by reading a shell
/// script. Named here, it is listed beside the packages and the handlers.
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub(crate) struct ServiceView {
    /// The service's name, as declared — also the stem of its log file in the cage's home.
    pub(crate) name: String,
    /// The command, as a display string.
    pub(crate) cmd: String,
    /// The environment conditions it starts under, joined by `and`, when it has any.
    pub(crate) enable: Option<String>,
    /// The readiness gate, when it has one.
    pub(crate) ready: Option<ServiceReadyView>,
    /// `Override` for an entry a one-shot override set or replaced; absent for any other, whose
    /// layer is not told apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) layer: Option<ProvenanceView>,
}

/// A service's readiness gate, as displayed.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ServiceReadyView {
    /// The cage-loopback port waited for.
    pub(crate) tcp: u16,
    /// The wait budget in seconds, after which the app starts regardless.
    pub(crate) timeout_secs: u64,
}

/// Where a resolved value came from — the presentation-agnostic mirror of [`super::Provenance`].
/// `Default` is sbx's built-in, `Global`/`Project` the two config files; `Inherited` is the per-app
/// view's marker for a field the app overlay did not set (it takes the baseline's value).
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) enum ProvenanceView {
    #[default]
    Default,
    Global,
    Project,
    Inherited,
    /// A one-shot command-line/environment override — the final word for this invocation.
    Override,
}

/// A [`BindView`] for an app overlay's bind: path and mode, with no provenance of its own (an app's
/// binds are its own additions, not tracked per layer like the baseline's) but that of a one-shot
/// override, `layer`.
fn app_bind_view(bind: &super::Bind, layer: Option<ProvenanceView>) -> BindView {
    BindView {
        path: bind.path.display().to_string(),
        writable: bind.writable,
        layer,
    }
}

impl From<super::Provenance> for ProvenanceView {
    fn from(p: super::Provenance) -> Self {
        match p {
            super::Provenance::Default => ProvenanceView::Default,
            super::Provenance::Global => ProvenanceView::Global,
            super::Provenance::Project => ProvenanceView::Project,
            super::Provenance::Override => ProvenanceView::Override,
        }
    }
}

/// A declared package: its name, backend (`nix`/`mise`/`flake`) and locator, how it is realised,
/// and whether the layer that declared it was trusted (an untrusted layer's package is withheld).
#[derive(Serialize)]
pub(crate) struct PackageView {
    pub(crate) name: String,
    pub(crate) backend: String,
    pub(crate) locator: String,
    /// How the backend realises the package — a host-side store path, an in-cage mise fetch, …
    pub(crate) realised: String,
    pub(crate) trusted: bool,
    /// Why it was withheld, when it was (`None` for a trusted, admitted package).
    pub(crate) withheld_reason: Option<String>,
    /// The locked revision when this is a `flake:` package `sbx upgrade` has pinned; `None`
    /// for a floating flake package (no lock entry) or any non-flake backend.
    pub(crate) pinned_rev: Option<String>,
    /// `Override` for an entry a one-shot override set or replaced; absent for any other, whose
    /// layer is not told apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) layer: Option<ProvenanceView>,
    /// What the table beside it says, for a prebuilt one that has one.
    #[serde(flatten)]
    pub(crate) table: PackageTableView,
}

/// What a prebuilt package's own table (`[deb.<name>]` and its like) says of it. A key the table
/// does not set is absent.
#[derive(Serialize, Default)]
pub(crate) struct PackageTableView {
    /// The program inside the artefact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) main: Option<String>,
    /// The nixpkgs attributes the build patches against besides the built-in set.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) libs: Vec<String>,
    /// The command that prints the address of the newest release, as a display string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resolve: Option<String>,
}

/// The project's mise files, each by its path in the project, and whether the project's trust
/// would honor them.
#[derive(Serialize)]
pub(crate) struct MiseView {
    pub(crate) name: String,
    pub(crate) trusted: bool,
    pub(crate) withheld_reason: Option<String>,
}

/// The tools a mise file declares, split by how the launcher would equip each.
#[derive(Serialize, Default)]
pub(crate) struct ToolsView {
    /// `nix:` tools — host-provisioned, gated by the mise file's trust.
    pub(crate) nix: Vec<NixToolView>,
    /// Tools for another backend — auto-equipped in-cage by mise, gated by the same trust.
    pub(crate) non_nix: Vec<NonNixToolView>,
    /// Malformed `nix:` tokens that cannot be resolved.
    pub(crate) malformed: Vec<String>,
    /// The mise files that cannot be read as one, not UTF-8 or not TOML. What they declare is
    /// unknown, which is not the same as nothing.
    pub(crate) unparsed: Vec<String>,
}

impl ToolsView {
    pub(crate) fn is_empty(&self) -> bool {
        self.nix.is_empty()
            && self.non_nix.is_empty()
            && self.malformed.is_empty()
            && self.unparsed.is_empty()
    }
}

/// A `nix:` tool a mise file declares: package, version, and trust verdict.
#[derive(Serialize)]
pub(crate) struct NixToolView {
    pub(crate) pkg: String,
    pub(crate) version: String,
    pub(crate) trusted: bool,
    pub(crate) withheld_reason: Option<String>,
}

/// A non-`nix:` tool a mise file declares. `equipped` is false when the file is withheld, for the
/// reason its [`MiseView`] carries, and when the network posture is `none`, which prevents the
/// in-cage fetch.
#[derive(Serialize)]
pub(crate) struct NonNixToolView {
    pub(crate) token: String,
    pub(crate) version: String,
    pub(crate) equipped: bool,
}

/// A managed channel (the base nixpkgs or the mise engine): its source, where the source came
/// from, and the full revision its lock is pinned to when one has been resolved.
#[derive(Serialize)]
pub(crate) struct ChannelView {
    pub(crate) source: String,
    pub(crate) origin: String,
    /// The full locked revision (the presenter shortens it for display), or `None` when unlocked.
    pub(crate) locked_rev: Option<String>,
}

/// What a request matching no rule gets under the filtered-egress posture: `Deny` (the classic
/// allowlist — nothing but the listed/built-in hosts reaches), `Allow` (a denylist — everything
/// public reaches except the deny carve-outs, proxy still active), or `Ask` (the request parks for
/// a live host-side decision).
#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetDefaultView {
    Deny,
    Allow,
    Ask,
}

impl From<crate::allowlist::DefaultAction> for NetDefaultView {
    fn from(action: crate::allowlist::DefaultAction) -> Self {
        match action {
            crate::allowlist::DefaultAction::Deny => NetDefaultView::Deny,
            crate::allowlist::DefaultAction::Allow => NetDefaultView::Allow,
            crate::allowlist::DefaultAction::Ask => NetDefaultView::Ask,
        }
    }
}

/// One destination reserved for named programs: the rule, and the programs its `by` names.
#[derive(Serialize)]
pub(crate) struct ReserveView {
    pub(crate) rule: String,
    pub(crate) by: Vec<String>,
}

/// The resolved network posture.
//
// The `Allowlist` variant runs to a few hundred bytes against two unit variants, which the size
// lint flags. Boxing it would buy an allocation and a dereference on a value built once per render
// and never moved in a loop, inside a view already carrying larger `Vec`s — and it would push every
// reader through an indirection to reach fields whose whole purpose is to be read. The flat shape
// stays.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize)]
pub(crate) enum NetworkView {
    /// The host network (the default; no confidentiality guarantee yet).
    Shared,
    /// An empty netns — no network at all.
    Isolated,
    /// Filtered egress enforced by the host proxy through an empty-netns cage. `default_action`
    /// is the verdict for an unmatched request; `builtin` is the always-allowed built-in set,
    /// surfaced so it is never a silent allowance; `ask_timeout` is the parked-request wait under
    /// the `ask` default (`Some("90s")`, `Some("none")` for an indefinite wait, or `None` when the
    /// default is not `ask` so the field is moot); `ask_notice` is whether the park notice prints
    /// under the `ask` default (`None` when moot).
    Allowlist {
        default_action: NetDefaultView,
        ask_timeout: Option<String>,
        ask_notice: Option<bool>,
        allow: Vec<String>,
        deny: Vec<String>,
        /// `mute` (`dontaudit`) rules: refusals suppressed from the default `sbx net logs` view (still
        /// counted in `sbx net stats`, shown by `sbx net logs --all`). Surfaced so the suppression is
        /// never silent. Empty for a policy that mutes nothing.
        mute: Vec<String>,
        /// `http2` hosts: CONNECT targets the proxy man-in-the-middles as HTTP/2 (ALPN `h2`, for
        /// gRPC) instead of HTTP/1.1. A transport choice, orthogonal to the verdict — the host must
        /// still be permitted by an `allow` rule. Empty for a policy that designates no h2 host.
        http2: Vec<String>,
        /// The host groups a credential the cage obtained by its own sign-in may travel across
        /// (`shared_credential`). Surfaced because it widens a security guard: a group applied and
        /// shown nowhere is a grant the reader cannot audit, and an app usually inherits it from a
        /// bundle rather than writing it itself.
        shared_credential: Vec<Vec<String>>,
        /// The destinations reserved for named programs (`reserve`). Surfaced beside the rules
        /// because each one is also among `allow`, where it would otherwise read as open to every
        /// program.
        reserve: Vec<ReserveView>,
        /// The traffic-capture level (`off`/`headers`/`bodies`) and, when bodies are captured, the
        /// per-body cap in KiB. Surfaced so a launch that retains the plaintext of its exchanges
        /// says so in `sbx config` — a capture is never silent.
        capture: String,
        capture_max_kb: Option<u64>,
        /// What a configured secret seen leaving through a WebSocket does (`warn`/`block`).
        ///
        /// Surfaced for the reason `capture` is: it is a setting only a trusted or global layer can
        /// write, and it is invisible from inside the cage — a tunnel that was closed on a sighting
        /// and one that was closed by its peer look the same from there.
        websocket_secret: String,
        /// Whether a permitted request may ride an upstream connection an earlier one left behind
        /// (`pool`). A transport choice like `http2`, orthogonal to the verdict, and surfaced for a
        /// sharper version of the same reason: the whole `[network]` table is trusted/global-only,
        /// and unlike `http2` — which announces itself by breaking a host that speaks HTTP/1.1 —
        /// reuse is invisible from inside the cage. A global layer could otherwise set it for a
        /// project with no way to see it.
        pool: bool,
        /// Whether the cage's CA file pairs the session CA with the public roots (`ca_roots`).
        ///
        /// Surfaced for the diagnostic, not the secrecy: the bundle is readable in the cage, so this
        /// hides from nobody, but a tool that refuses a minimal store fails by accusing the bundle,
        /// and `sbx config` is where that is looked up. A launch that splices shows `true` here
        /// whatever the field asked for, since the roots are then load-bearing.
        ca_roots: bool,
        /// How long the proxy holds a resolved address, in seconds, when a layer set `dns_cache_ttl`
        /// — `None` when none did and the built-in cache applies. Surfaced alongside `pool` and for
        /// the same reason: it decides how long an address stands, and nothing in the cage observes
        /// it.
        dns_cache_ttl: Option<u64>,
        /// How long an idle connection is kept, in seconds, when a layer set `idle_timeout` —
        /// `None` when none did and the built-in bound applies. Surfaced alongside `pool` for the
        /// same reason, and it is the same question asked of both legs.
        idle_timeout: Option<u64>,
        /// The most client connections the proxy serves at once, when a layer set
        /// `max_connections` — `None` when none did. Surfaced because a refused connection is
        /// reported to the cage as a `503`, and the number that refused it lives only here.
        max_connections: Option<usize>,
        /// The most of one request body the proxy holds, in MiB, when a layer set `body_max_mb` —
        /// `None` when none did. Surfaced because the refusal it produces (`413`, or a `503` when
        /// the shared ceiling is what was reached) names a number that lives only here.
        body_max_mb: Option<u64>,
        builtin: Vec<String>,
    },
}

#[cfg(test)]
impl NetworkView {
    /// An allowlist view carrying `allow`, `deny` and `builtin` and every other setting at its
    /// default, for a test about how rules render.
    pub(crate) fn test_allowlist(
        default_action: NetDefaultView,
        allow: &[&str],
        deny: &[&str],
        builtin: &[&str],
    ) -> Self {
        let texts = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
        NetworkView::Allowlist {
            default_action,
            ask_timeout: None,
            ask_notice: None,
            allow: texts(allow),
            deny: texts(deny),
            mute: Vec::new(),
            http2: Vec::new(),
            shared_credential: Vec::new(),
            reserve: Vec::new(),
            capture: "off".to_string(),
            capture_max_kb: None,
            websocket_secret: "warn".to_string(),
            pool: true,
            ca_roots: true,
            dns_cache_ttl: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            builtin: texts(builtin),
        }
    }
}

/// Whether a listed egress rule allows, denies, or mutes (`dontaudit` — suppresses a denied
/// request's log line without changing the verdict).
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum NetRuleKind {
    Allow,
    Deny,
    Mute,
}

/// Where a listed egress rule came from: the resolved config (`.sbx.toml`/global, after the trust
/// gate), the always-allowed built-in set, or `Manual` — a runtime rule a live `ask`
/// session remembered from a `--session` answer (it lives in that session's memory, not config).
#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleSourceView {
    Config,
    Builtin,
    Manual,
}

/// One egress rule projected for `sbx net rules`: its kind, its source, its display text, and — for
/// a rule expanded from an egress group — the group's name (`None` otherwise). In the default
/// (collapsed) view a contiguous run of one group's rules is a single row whose `rule` is `@<name>`;
/// under `--expand` each rule is its own row carrying `group` so the renderer can note its origin.
///
/// `catch_all` marks the one rule whose reach its own text does not show: a `re:` regex that matches
/// every host (see [`crate::allowlist::Rule::opens_every_host`]). The grammar refuses a bare `*`
/// precisely so a policy reads as what it does, and a catch-all regex is the accepted way to say the
/// same thing — so it is labelled here rather than left to be spotted. A collapsed `@<group>` row
/// carries it when any rule it folds does, since its text names no pattern a reader could judge
/// (`--expand` shows the members, each judged on its own). False for every other rule.
#[derive(Serialize, Clone)]
pub(crate) struct NetRuleView {
    pub(crate) kind: NetRuleKind,
    pub(crate) source: RuleSourceView,
    pub(crate) rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) group: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) catch_all: bool,
    /// The seconds a running session still holds the rule for, when it was given for a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) left: Option<u64>,
}

/// Project one config list (allow or deny) into rows. Collapsed (`expand == false`): a maximal
/// contiguous run of rules sharing one group becomes a single `@<name>` row, so a group reads as the
/// reference the user wrote instead of its expanded hosts. Expanded (`expand == true`): every rule is
/// its own row, carrying its `group` so the renderer can annotate the origin.
fn project_config_rules(
    rules: &[crate::allowlist::Rule],
    kind: NetRuleKind,
    expand: bool,
    out: &mut Vec<NetRuleView>,
) {
    if expand {
        for r in rules {
            out.push(NetRuleView {
                kind,
                source: RuleSourceView::Config,
                rule: r.to_string(),
                group: r.group.clone(),
                catch_all: r.opens_every_host(),
                left: None,
            });
        }
        return;
    }
    let mut i = 0;
    while i < rules.len() {
        match &rules[i].group {
            Some(g) => {
                let mut j = i + 1;
                while j < rules.len() && rules[j].group.as_deref() == Some(g.as_str()) {
                    j += 1;
                }
                out.push(NetRuleView {
                    kind,
                    source: RuleSourceView::Config,
                    rule: format!("@{g}"),
                    group: Some(g.clone()),
                    catch_all: rules[i..j].iter().any(|r| r.opens_every_host()),
                    left: None,
                });
                i = j;
            }
            None => {
                out.push(NetRuleView {
                    kind,
                    source: RuleSourceView::Config,
                    rule: rules[i].to_string(),
                    group: None,
                    catch_all: rules[i].opens_every_host(),
                    left: None,
                });
                i += 1;
            }
        }
    }
}

/// Project a filtered-egress policy's rules for listing: the config allow rules, then the config
/// deny rules, then the built-in allow set — each tagged with its source. A group-expanded config
/// rule collapses to a `@<name>` row unless `expand` is set (see [`project_config_rules`]). The
/// built-in set is the same one [`network_view`] surfaces, so the two cannot drift, and never
/// carries a group. Only meaningful under a filtering posture; `shared`/`none` carry no rules,
/// which the caller handles.
pub(crate) fn net_rules_view(
    policy: &crate::allowlist::EgressPolicy,
    expand: bool,
) -> Vec<NetRuleView> {
    let mut rules = Vec::new();
    project_config_rules(policy.allow_rules(), NetRuleKind::Allow, expand, &mut rules);
    project_config_rules(policy.deny_rules(), NetRuleKind::Deny, expand, &mut rules);
    // Mute (`dontaudit`) rules are policy too — surfaced so `sbx net rules` shows what refusals are
    // suppressed from the default log. They never change a verdict; the renderer tags them.
    project_config_rules(policy.mute_rules(), NetRuleKind::Mute, expand, &mut rules);
    for r in sandbox::builtin_allow_rules() {
        rules.push(NetRuleView {
            kind: NetRuleKind::Allow,
            source: RuleSourceView::Builtin,
            rule: r.to_string(),
            group: None,
            // The built-in self-equip set names its hosts; asked anyway, so the label follows the
            // rule rather than an assumption about which list it sits in.
            catch_all: r.opens_every_host(),
            left: None,
        });
    }
    rules
}

/// The resolved GUI posture.
#[derive(Serialize)]
pub(crate) enum GuiView {
    None,
    Offscreen,
    Wayland,
}

/// The resolved process/exec posture, for `sbx config show`.
#[derive(Serialize, Default)]
pub(crate) struct ProcView {
    /// `off` / `observe` / `enforce` / `ask`.
    pub(crate) mode: String,
    pub(crate) allow: Vec<String>,
    pub(crate) deny: Vec<String>,
}

/// Project a resolved [`crate::proc_policy::ProcPolicy`] into its view.
pub(crate) fn proc_view(p: &crate::proc_policy::ProcPolicy) -> ProcView {
    ProcView {
        mode: p.mode.as_str().to_string(),
        allow: p.allow.iter().map(|r| r.as_str().to_string()).collect(),
        deny: p.deny.iter().map(|r| r.as_str().to_string()).collect(),
    }
}

/// The resolved notification policy, for `sbx config show`: one mode per event, always all
/// of them. Rendered in full rather than only where it differs from the default, because "which
/// refusals will I actually hear about" is the question this row exists to answer, and a partial
/// listing would leave a reader inferring the rest.
#[derive(Serialize, Default)]
pub(crate) struct NotifyView {
    /// Event name → `off` / `once` / `always`, in the events' declaration order.
    pub(crate) events: Vec<(String, String)>,
    /// The quiet period between repeats of one problem, in the largest whole unit it divides into
    /// (`"5m"` for `"300s"` as for `"5m"`), or empty when every occurrence is announced.
    pub(crate) repeat_after: String,
}

/// Project a resolved [`crate::notify::NotifyPolicy`] into its view.
pub(crate) fn notify_view(p: &crate::notify::NotifyPolicy) -> NotifyView {
    NotifyView {
        events: crate::notify::NotifyEvent::ALL
            .iter()
            .map(|e| (e.as_str().to_string(), p.mode_for(*e).as_str().to_string()))
            .collect(),
        repeat_after: p
            .repeat_after()
            .map(|d| fmt_secs(d.as_secs()))
            .unwrap_or_default(),
    }
}

/// The cage's effective cgroup resource limits: the throttle threshold, the hard memory ceiling,
/// and the task cap, each its config override when set or sbx's built-in default otherwise.
#[derive(Serialize, Default)]
pub(crate) struct LimitsView {
    pub(crate) memory_high: LimitView,
    pub(crate) memory_max: LimitView,
    pub(crate) tasks_max: LimitView,
}

/// One effective resource limit: its value and which layer supplied it (`Default` for the built-in
/// value, `Global`/`Project` for a config `[limits]` override).
#[derive(Serialize, Default)]
pub(crate) struct LimitView {
    pub(crate) value: String,
    pub(crate) origin: ProvenanceView,
}

/// One `[broker.<name>]` binding, as the config views show it: what is brokered, and under which
/// policy. The socket is shown because it is the whole of what is exposed — a reader checking a
/// broker is checking that path, not the plugin's name.
#[derive(Serialize)]
pub(crate) struct BrokerView {
    pub(crate) name: String,
    pub(crate) socket: String,
    pub(crate) allow: Vec<String>,
    /// Where the credential this broker places comes from, by **locator** — the variable name or
    /// file path, never the value. Empty when it places none. Shown because a reader auditing a
    /// config is auditing what reaches a wire, and a broker that authenticates on the cage's
    /// behalf is the sharpest case of that.
    pub(crate) secret: Vec<String>,
    /// Which layer supplied the policy. The socket is always the global config's.
    pub(crate) origin: ProvenanceView,
}

/// One declared operation, as the static view shows it: what it is called, what it says it does,
/// and which layer declared it. The command is deliberately absent — an operation is a *fixed*
/// command plus a credential the caller never holds, and `sbx task show` is where the whole
/// contract (params, secrets, output disposition) is read. Here the question is only whether the
/// block survived validation, and where it came from.
#[derive(Serialize)]
pub(crate) struct TaskView {
    pub(crate) name: String,
    /// `null` when the operation declared none, which is a different fact from an empty string.
    pub(crate) description: Option<String>,
    /// `global`, `project`, `app:<name>` or `bundle:<name>` — the same `kind:name` token the rest
    /// of sbx uses for a kind and its instance.
    pub(crate) origin: String,
}

/// An injected credential, by destination and source — never the plaintext, which sbx reads only
/// host-side at launch.
#[derive(Serialize)]
pub(crate) struct SecretView {
    pub(crate) header: String,
    pub(crate) to: String,
    pub(crate) shape: String,
    pub(crate) sources: String,
    /// Whether a launch proceeds when this credential does not resolve, its destination denied.
    /// Shown because it changes what a failure costs, and a reader who cannot see it here would
    /// have to open the file that declared the credential to learn it.
    pub(crate) optional: bool,
    /// The programs the credential is injected for; empty for every program.
    pub(crate) by: Vec<String>,
    /// What a request from a program `by` does not name gets, `bare` or `deny` as a file spells it.
    pub(crate) by_other: &'static str,
    /// `Override` for an entry a one-shot override set or replaced; absent for any other, whose
    /// layer is not told apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) layer: Option<ProvenanceView>,
}

impl SecretView {
    /// The parenthesised detail the three listings share: how the value is formed, where it is
    /// read from, and — when it is not the default — what an unresolvable credential costs and which
    /// programs it is kept to.
    ///
    /// One definition for the same reason [`secret_views`] is one projection: the baseline, the
    /// roster and the app detail are what a reader compares, and a field rendered in one of them
    /// and not the others shows the same credential two different ways.
    pub(crate) fn detail(&self) -> String {
        let mut detail = format!("{}, from {}", self.shape, self.sources);
        if self.optional {
            // Named with its consequence: `optional` alone reads as "the request goes out without
            // it", which is the one thing that never happens.
            detail.push_str(", optional (destination denied)");
        }
        if !self.by.is_empty() {
            let others = match self.by_other {
                "deny" => "are refused",
                _ => "go without it",
            };
            let by = self.by.join(", ");
            detail.push_str(&format!(", only for {by} (other programs {others})"));
        }
        detail
    }
}

/// One install step an app's bundles contribute, as a launch would run it. Both halves are shown:
/// the command, because it runs in this cage, and the bundle that declared it, because that is
/// where a reader goes to change it.
#[derive(Serialize)]
pub(crate) struct AppProvisionView {
    /// The bundle that declared the step.
    pub(crate) bundle: String,
    /// The step's argv, joined for display.
    pub(crate) cmd: String,
}

/// One environment entry an app overlay adds over the baseline. It carries no per-entry layer:
/// the resolved overlay flattens its global and project sources into one list, so unlike the
/// baseline `env` there is no single layer to attribute. The value is shown as-is: it enters the
/// cage (an in-cage placeholder for a credential profile), unlike the injected secret, which never
/// appears.
#[derive(Serialize)]
pub(crate) struct AppEnvVar {
    pub(crate) key: String,
    pub(crate) value: String,
    /// `Override` for an entry a one-shot override set or replaced; absent for any other, whose
    /// layer is not told apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) layer: Option<ProvenanceView>,
}

/// An app overlay's own cgroup limit overrides, projected for display: only the fields the app
/// itself tunes, each as its systemd token. Unlike the baseline `limits` view (which shows the
/// effective value or the built-in default), an app inherits the baseline's *resolved* value for
/// an unset field — possibly itself an override — so reporting a default here would misstate what
/// the app changes. `None` overall means the app tunes no limit and inherits the baseline whole.
#[derive(Serialize)]
pub(crate) struct AppLimitsView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) memory_high: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) memory_max: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tasks_max: Option<String>,
}

/// The arguments a launch appends to an app's `cmd` for its contract — the option, then the
/// summary's in-cage path or its text's `key=` assignment — joined for display, or `None` when the
/// app declares none.
pub(crate) fn contract_view(app: &super::ResolvedApp) -> Option<String> {
    app.contract.as_ref().map(super::AppContract::appended)
}

/// A named application profile: the command it runs and what its gated overlay adds.
#[derive(Serialize)]
pub(crate) struct AppView {
    pub(crate) name: String,
    /// The argv joined for display, or `None` when no layer declared a command.
    pub(crate) cmd: Option<String>,
    /// How the roster names a command that carries an inline script — `bash -c (62 lines)` — or
    /// `None` when it reads on one line. Derived from the argv, not from `cmd`, whose escaped copy
    /// no longer shows where a line ended; not serialized, since `--json` carries the whole `cmd`.
    #[serde(skip)]
    pub(crate) cmd_summary: Option<String>,
    /// What the launch appends to `cmd` to hand the program the cage's summary, or `None` when the
    /// app declares no contract. See [`contract_view`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) contract: Option<String>,
    /// The install steps this app's bundles contribute, in the order a launch runs them — each the
    /// bundle's name and the command it declared. Shown because a step is a command that will run
    /// inside this cage: someone reading an app's resolved shape is entitled to see it here, not
    /// only in the bundle it came from.
    pub(crate) provisions: Vec<AppProvisionView>,
    /// Where the app's persistent home is keyed, as a human phrase.
    pub(crate) home_scope: String,
    /// The environment this overlay adds over the baseline (the app wins on a key collision when
    /// the two are merged at launch) — the overlay's own entries, not the baseline-merged set. A
    /// count by default, each `KEY=value` under `--details`.
    pub(crate) env: Vec<AppEnvVar>,
    /// The host binds this overlay adds over the baseline — a security field, gated like the
    /// baseline binds, each read-only or read-write. The overlay's own paths, canonicalized to what
    /// a launch would mount. A count by default, each path (with its mode) under `--details`.
    pub(crate) binds: Vec<BindView>,
    /// The URI handlers this overlay adds over the baseline, its bundles' folded in beneath its
    /// own. The overlay's own set, like its binds and packages.
    pub(crate) open: Vec<OpenView>,
    /// The auxiliary services this overlay adds over the baseline, its bundles' folded in beneath
    /// its own. The overlay's own set, on the same rule as its handlers.
    pub(crate) service: Vec<ServiceView>,
    /// The operations this overlay declares, its bundles' among them. The overlay's own set, like
    /// its services.
    pub(crate) tasks: Vec<TaskView>,
    /// The packages this overlay declares — the same projection the baseline `packages` section
    /// carries (backend, locator, realisation, trust verdict, and a `flake:` pin), so an untrusted
    /// app package reads as withheld here exactly as it would be withheld at launch, and the
    /// backend is visible under `--details`. The overlay's own packages, not the baseline-merged
    /// set. A compact name list by default; each full line under `--details`.
    pub(crate) packages: Vec<PackageView>,
    /// The packages this overlay lifts the cooling-off period of, its own like the packages.
    pub(crate) accepts_fresh_releases: Vec<String>,
    /// The app's own network posture, when it set one, projected exactly as the baseline's is: an
    /// allowlist carries its rules, the always-allowed built-in set (the proxy unions it into
    /// whatever policy is in effect, so it is part of what `sbx app <name>` can reach, and a profile
    /// that puts its allowlist here is shown it nowhere else), and every setting `network_view`
    /// surfaces, a traffic capture among them. The CLI shows it compactly by default and expands
    /// the rules under `--details`.
    pub(crate) network: Option<NetworkView>,
    /// The app's own process/exec posture, when it set one; `None` inherits the baseline.
    pub(crate) proc: Option<ProcView>,
    /// The app's own notification policy, when it set one; `None` inherits the baseline.
    pub(crate) notify: Option<NotifyView>,
    /// The app's own GUI posture, when it set one — the same [`GuiView`] the baseline `gui` field
    /// carries, so the overlay and the baseline render and serialize a display identically.
    pub(crate) gui: Option<GuiView>,
    /// The app's own GPU posture, when it set one (`Some(true)`/`Some(false)`); `None` inherits the
    /// baseline. Mirrors the app's `gui`.
    pub(crate) gpu: Option<bool>,
    /// The app's own plaintext-fetch posture, when it set one; `None` inherits the baseline.
    ///
    /// Mirrors the app's `gpu`.
    pub(crate) allow_insecure_http: Option<bool>,
    /// The app's own audio posture, when it set one; `None` inherits the baseline. Mirrors the
    /// app's `gpu`.
    pub(crate) audio: Option<bool>,
    /// The app's own D-Bus posture, when it set one; `None` inherits the baseline. Mirrors the
    /// app's `gpu`.
    pub(crate) dbus: Option<bool>,
    /// The host loopback forwards this overlay adds over the baseline — a security field, gated
    /// like the baseline `forward`. The overlay's own entries, not the baseline-merged set; the
    /// merge folds them in by cage port only for the launch itself.
    pub(crate) forward: Vec<ForwardPort>,
    /// The seccomp relaxation this overlay adds over the baseline — its *own* allow tokens, not the
    /// baseline-merged set. Empty when it relaxes nothing; the merge unions it with the baseline
    /// only for the launch itself.
    pub(crate) seccomp: Vec<String>,
    /// The host device nodes this overlay grants over the baseline — its *own* `/dev/` paths, not the
    /// baseline-merged set. Empty when it grants none; the merge unions it with the baseline only for
    /// the launch itself.
    pub(crate) devices: Vec<String>,
    /// The project paths this overlay closes over the baseline — its *own* entries, not the
    /// baseline-merged set. Empty when it closes none.
    pub(crate) fs_deny: Vec<String>,
    pub(crate) fs_readonly: Vec<String>,
    /// The shapes this overlay scans for over the baseline — its *own* entries.
    pub(crate) fs_scan: Vec<String>,
    /// The scan ceiling this overlay sets, when it sets one.
    pub(crate) fs_scan_max_kb: Option<u64>,
    /// The `[fs] git_writable` this overlay sets, when it sets one.
    pub(crate) fs_git_writable: Option<bool>,
    /// The ssh-agent keys this overlay grants over the baseline — its *own* entries, not the
    /// baseline-merged set. Empty when it names none; the merge unions it with the baseline only for
    /// the launch itself.
    pub(crate) ssh_agent: Vec<String>,
    /// Whether this overlay asks for every signature to be confirmed (`[ssh_agent] confirm`).
    pub(crate) ssh_agent_confirm: bool,
    /// The cgroup limits this overlay overrides, when it tunes any — its *own* fields, not the
    /// baseline-merged set, so an app that changes nothing shows nothing.
    pub(crate) limits: Option<AppLimitsView>,
    /// The credentials this overlay injects, host-side at launch — its *own* `[secret]` sections
    /// (global and project), gated, not the baseline's. The merge unions them with the baseline
    /// only for the launch itself; the view shows the overlay's additions. Each carries only its
    /// destination, header, shape, and source locator — never the value. The CLI shows a count by
    /// default and lists each under `--details`.
    pub(crate) secrets: Vec<SecretView>,
    /// Per-app notes about what its resolution dropped or ignored.
    pub(crate) notes: Vec<String>,
}

/// The *effective* configuration one app launches with — the baseline folded with the app's
/// overlay — annotated, field by field, with where each value came from: `inherited` (the overlay
/// set none of its own, so the baseline's value stands), `app:global`/`app:project` (the app
/// declaration in that config file set it). This is what `sbx config show --app <name>` renders,
/// and it answers "what does this app actually run with, and which of it did the app change?" — a
/// view the compact baseline `apps:` section (overlay-own only) cannot give. Scalars carry their
/// effective value plus a [`ProvenanceView`]; collections carry the overlay's *own* additions, the
/// entries a one-shot override set or replaced, tagged so, and a count of how many baseline entries
/// they inherit (never the inherited entries themselves — those live in the baseline
/// `sbx config show`, one hop away).
#[derive(Serialize)]
pub(crate) struct AppDetailView {
    pub(crate) name: String,
    pub(crate) cwd: String,
    /// The argv joined for display, or `None` when no layer declared one (an unlaunchable app).
    pub(crate) cmd: Option<String>,
    /// Which app layer set the command (`Global`/`Project`); never inherited (the baseline has no
    /// command of its own).
    pub(crate) cmd_origin: ProvenanceView,
    /// What the launch appends to `cmd` to hand the program the cage's summary, or `None`. Its
    /// provenance is `cmd_origin`: the contract is set by the layer that set the command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) contract: Option<String>,
    /// The install steps this app's bundles contribute, in the order a launch runs them. Rendered
    /// beside the command for the same reason it is carried at all: it is a command that runs in
    /// this cage, and the app's resolved shape is where someone checks what that is.
    pub(crate) provisions: Vec<AppProvisionView>,
    pub(crate) home_scope: String,
    /// `Default` for the built-in `global` scope, else which app layer set it.
    pub(crate) home_scope_origin: ProvenanceView,
    /// The settings no app declares, each `Inherited` when a layer of the baseline set it.
    #[serde(flatten)]
    pub(crate) baseline: BaselineView,
    /// The effective network posture (the app's own, else the baseline's).
    pub(crate) network: NetworkView,
    pub(crate) network_origin: ProvenanceView,
    /// The effective process/exec posture (the app's own, else the baseline's).
    pub(crate) proc: ProcView,
    pub(crate) proc_origin: ProvenanceView,
    /// The effective notification policy (the app's own, else the baseline's).
    pub(crate) notify: NotifyView,
    pub(crate) notify_origin: ProvenanceView,
    /// The effective GUI posture (the app's own, else the baseline's).
    pub(crate) gui: GuiView,
    pub(crate) gui_origin: ProvenanceView,
    /// The effective GPU posture (the app's own, else the baseline's).
    pub(crate) gpu: bool,
    pub(crate) gpu_origin: ProvenanceView,
    /// The effective plaintext-fetch posture (the app's own, else the baseline's).
    pub(crate) allow_insecure_http: bool,
    pub(crate) allow_insecure_http_origin: ProvenanceView,
    /// The effective audio posture (the app's own, else the baseline's).
    pub(crate) audio: bool,
    pub(crate) audio_origin: ProvenanceView,
    /// The effective D-Bus posture (the app's own, else the baseline's).
    pub(crate) dbus: bool,
    pub(crate) dbus_origin: ProvenanceView,
    /// The effective host loopback forwards — the app's own folded onto the baseline's by cage
    /// port. The origin is `Inherited` when the app added none of its own.
    pub(crate) forward: Vec<ForwardPort>,
    pub(crate) forward_origin: ProvenanceView,
    /// The effective seccomp relaxation — the app's own ∪ the baseline's, as tokens. The origin is
    /// `Inherited` when the app added none of its own (it takes the baseline's relaxation).
    pub(crate) seccomp: Vec<String>,
    pub(crate) seccomp_origin: ProvenanceView,
    /// The effective host device grant — the app's own ∪ the baseline's, as `/dev/` paths. The origin
    /// is `Inherited` when the app added none of its own (it takes the baseline's grant).
    pub(crate) devices: Vec<String>,
    pub(crate) devices_origin: ProvenanceView,
    /// The effective mask set — the app's own ∪ the baseline's. The origin is `Inherited` when the
    /// app closed nothing of its own (it takes the baseline's masks).
    pub(crate) fs_deny: Vec<String>,
    pub(crate) fs_readonly: Vec<String>,
    /// The effective scan set — the app's own ∪ the baseline's, under the tighter ceiling.
    pub(crate) fs_scan: Vec<String>,
    pub(crate) fs_scan_max_kb: Option<u64>,
    /// The effective `[fs] git_writable`: the app's own when it set one, else the baseline's.
    pub(crate) fs_git_writable: bool,
    pub(crate) fs_origin: ProvenanceView,
    /// The effective ssh-agent grant — the app's own ∪ the baseline's. The origin is `Inherited`
    /// when the app named no key of its own (it signs with whatever the baseline granted).
    pub(crate) ssh_agent: Vec<String>,
    pub(crate) ssh_agent_origin: ProvenanceView,
    /// Whether every signature must be confirmed on the host desktop first (`[ssh_agent] confirm`).
    pub(crate) ssh_agent_confirm: bool,
    /// The effective cgroup limits — the app's overrides folded onto the baseline — each field
    /// carrying its provenance (`Inherited` when the app left it to the baseline).
    pub(crate) limits: LimitsView,
    /// The environment this app *adds* over the baseline (its overlay-own entries), and how many
    /// baseline entries it inherits unchanged.
    pub(crate) env: Vec<AppEnvVar>,
    pub(crate) env_inherited: usize,
    /// The binds this app adds (each read-only or read-write), and the count it inherits from the
    /// baseline.
    pub(crate) binds: Vec<BindView>,
    pub(crate) binds_inherited: usize,
    /// The packages this app declares (its own), and the count it inherits from the baseline.
    pub(crate) packages: Vec<PackageView>,
    pub(crate) packages_inherited: usize,
    /// The packages whose cooling-off period is lifted for this app: its own ∪ the baseline's.
    pub(crate) accepts_fresh_releases: Vec<String>,
    /// The nixpkgs channel this app's launch resolves against — the same decision the launch makes
    /// (`sandbox::app` → `prepare_with` → `effective_lock_target`), carried here because it is what
    /// the app's `nix:` packages and its base userland are built from, and nothing else in this
    /// view names it.
    ///
    /// The **source** is still read from the current directory: a trusted `nixpkgs` pin in the
    /// project the app is launched from wins, because an app launch also builds that project's
    /// declared packages and they must come from the pinned revision. Absent a pin, the app has its
    /// own lock, so what shows here is the revision *this app* is on rather than wherever the
    /// global channel has since rolled. Showing it is what makes both visible where someone asks
    /// what the app will run with.
    pub(crate) nixpkgs: ChannelView,
    /// The credentials this app injects (its own), and the count it inherits from the baseline.
    /// Both are zero when the app's effective network is not an allowlist: the launch injects no
    /// credential then, so the view does not report one either (mirroring the launch's posture).
    pub(crate) secrets: Vec<SecretView>,
    pub(crate) secrets_inherited: usize,
    /// The URI handlers in effect for this app: its own folded over the baseline's, since that is
    /// what the launch freezes and a reader chasing a sign-in wants the answer, not the delta.
    pub(crate) open: Vec<OpenView>,
    /// The auxiliary services in effect for this app, its own folded over the baseline's — what the
    /// launch would actually start, which is what someone asking "what else is running?" wants.
    pub(crate) service: Vec<ServiceView>,
    /// The operations this app declares, its bundles' among them, and the count it inherits from
    /// the baseline.
    pub(crate) tasks: Vec<TaskView>,
    pub(crate) tasks_inherited: usize,
    /// Notes about what this app's resolution dropped or ignored.
    pub(crate) notes: Vec<String>,
    /// What the loader said about the **files** it read, carried here rather than dropped.
    ///
    /// A profile that no longer parses, a config the safety gate refused: neither is attributed to
    /// an app, so neither reaches `notes`, and this is the one view whose whole purpose is to
    /// explain why a setting is what it is. It reported a resolved posture with no word about the
    /// profile it had thrown away. The two sibling views print these already.
    pub(crate) warnings: Vec<String>,
}

/// Assemble the view for a directory: load and resolve the configuration, then project it (plus
/// the channel locks, which need a touch of I/O) into the serializable model. This is the data
/// gathering only — no realisation, no nix, no network — exactly as `sbx config` has always been.
pub(crate) fn build(cwd: &Path) -> ConfigView {
    build_overridden(cwd, &super::CliOverrides::default())
}

/// [`build`], as a launch given the override flags `cli` resolves it.
pub(crate) fn build_overridden(cwd: &Path, cli: &super::CliOverrides) -> ConfigView {
    assemble(cwd, super::Source::All, cli)
}

/// Fold the one-shot override of a launch given the flags `cli` into a resolved configuration, so a
/// view of it does not lie about what a launch in this environment would do. Without a flag, the
/// override is the ambient one: `SBX_CONFIG`, `SBX_ENV_*` and the `SBX_*` typed variables. Its
/// values then carry the `override` provenance tag.
///
/// Every way this can go wrong leaves a note rather than silence, because a view that quietly drops
/// the override shows a posture the launch would not have. There are three:
///
///   - the override does not **parse** (a malformed `SBX_CONFIG`, a bad `SBX_NET`): a launch here
///     refuses before it starts, so the view says so rather than rendering the baseline as if the
///     variable were not set — which is what it did, on the one path where the failure is invisible
///     to the reader and fatal to the launch;
///   - it parses but a **value** is not one this configuration accepts: the baseline stands and the
///     error is noted, since pretending a bad value took effect is the other half of the same lie;
///   - it is **empty**: nothing to fold and nothing to say.
pub(super) fn apply_one_shot(resolved: &mut Resolved, cwd: &Path, cli: &super::CliOverrides) {
    let ov = match super::overrides::collect(cli) {
        Ok(ov) => ov,
        Err(e) => {
            resolved.warnings.push(format!(
                "the ambient SBX_* override does not parse, so a launch in this environment would \
                 refuse before it started: {e}"
            ));
            return;
        }
    };
    if ov.is_empty() {
        return;
    }
    if let Err(e) = resolved.apply_override_channel(&ov) {
        resolved.warnings.push(e);
    }
    if let Err(errs) = resolved.apply_override(ov, Some(cwd)) {
        resolved.warnings.extend(errs);
    }
}

/// Assemble the view restricted to one configuration `source` — the single-source `sbx config show
/// --global/--local/--default` views. `build(cwd)` is `build_scoped(cwd, Source::All)`; a
/// restricted form projects the same model from fewer layers, so each value's provenance tag reads
/// as what that source contributes over the built-in defaults.
pub(crate) fn build_scoped(cwd: &Path, source: super::Source) -> ConfigView {
    assemble(cwd, source, &super::CliOverrides::default())
}

/// The view of what `source` resolves to in `cwd`, under the override flags `cli` where a launch
/// is what it shows.
fn assemble(cwd: &Path, source: super::Source, cli: &super::CliOverrides) -> ConfigView {
    let mut resolved = super::load_scoped(cwd, source);

    // Reflect an ambient one-shot override (`SBX_CONFIG`/`SBX_ENV_*` and the `SBX_*` typed
    // variables) in the full view, so `sbx config show` does not lie about what a launch in this
    // environment would do — its values then carry the `override` provenance tag. Only the full
    // (`All`) view: the single-source `--global/--local/--default` views show what one config *file*
    // contributes, which an override is not.
    let with_override = matches!(source, super::Source::All);
    let unoverridden = resolved.clone();
    if with_override {
        apply_one_shot(&mut resolved, cwd, cli);
    }

    let env = resolved
        .env
        .iter()
        .map(|(k, v)| EnvVar {
            key: k.clone(),
            value: v.clone(),
            layer: resolved.env_layer.get(k).copied().map(ProvenanceView::from),
        })
        .collect();

    let binds = resolved
        .binds
        .iter()
        .map(|b| BindView {
            path: b.path.display().to_string(),
            writable: b.writable,
            layer: resolved
                .bind_layer
                .get(&b.path)
                .copied()
                .map(ProvenanceView::from),
        })
        .collect();

    // The pinned revisions of any `flake:` packages, read network-free from the per-project lock —
    // the same source the launch consults — so the view can show a pin without resolving anything.
    // Pinned identities keyed by a package's locator: flake refs → revision, deb/appimage URLs →
    // short content hash. Keys almost never collide across backends (a `.deb` URL, an `.AppImage`
    // URL, and a flake ref look nothing alike); the one overlap is a `github:<owner>/<repo>` locator
    // shared by a `deb:`/`appimage:` pair pointing at the SAME repo, where the last `.extend` wins and
    // the display shows one pin for both. That is cosmetic — provisioning, upgrade, and gc each read
    // their own per-backend lock directly, never this merged display map.
    let mut flake_pins = sandbox::flake_pinned_revs(cwd);
    flake_pins.extend(sandbox::deb_pinned_hashes(cwd));
    flake_pins.extend(sandbox::appimage_pinned_hashes(cwd));
    flake_pins.extend(sandbox::tarball_pinned_hashes(cwd));
    flake_pins.extend(sandbox::binary_pinned_hashes(cwd));

    let packages = resolved
        .packages
        .iter()
        .map(|p| PackageView {
            layer: override_tag(unoverridden.packages.contains(p)),
            ..package_view(p, &flake_pins)
        })
        .collect();

    let mise = resolved.mise.as_ref().map(|m| MiseView {
        name: m.name.clone(),
        trusted: m.state == TrustState::Trusted,
        withheld_reason: (m.state != TrustState::Trusted)
            .then(|| super::untrusted_reason(m.state).to_string()),
    });

    let tools = resolved
        .mise
        .as_ref()
        .map(|m| tools_view(m, &resolved))
        .unwrap_or_default();

    let nixpkgs = nixpkgs_channel(cwd, &resolved, None);
    let engine = engine_channel(&resolved);
    let network = network_view(&resolved.network);
    let gui = match resolved.gui {
        super::GuiPolicy::Wayland => GuiView::Wayland,
        super::GuiPolicy::Offscreen => GuiView::Offscreen,
        super::GuiPolicy::None => GuiView::None,
    };
    let limits = limits_view(&resolved.limits, &resolved.limits_origin);

    // The credentials as declared: a network that is not an allowlist injects none of them, and an
    // override that opens one brings them back, which does not make them its own.
    let secrets = secret_views(&resolved.secrets, &unoverridden.declared_secrets);
    let open = open_views(&resolved.open, &unoverridden.open);
    let service = service_views(&resolved.service, &unoverridden.service);

    let apps = app_views(
        unoverridden,
        with_override.then_some((cwd, cli)),
        &flake_pins,
    );

    ConfigView {
        cwd: cwd.display().to_string(),
        env,
        binds,
        open,
        service,
        packages,
        accepts_fresh_releases: resolved.accepts_fresh_releases.clone(),
        mise,
        mise_files_absent: crate::trust::absent_mise_files(cwd, &resolved.mise_files),
        tools,
        nixpkgs,
        engine,
        network,
        network_origin: resolved.network_origin.into(),
        baseline: baseline_view(&resolved, ProvenanceView::from),
        proc: proc_view(&resolved.proc),
        proc_origin: resolved.proc_origin.into(),
        notify: notify_view(&resolved.notify),
        notify_origin: resolved.notify_origin.into(),
        gui,
        gui_origin: resolved.gui_origin.into(),
        gpu: resolved.gpu,
        gpu_origin: resolved.gpu_origin.into(),
        allow_insecure_http: resolved.allow_insecure_http,
        allow_insecure_http_origin: resolved.allow_insecure_http_origin.into(),
        audio: resolved.audio,
        audio_origin: resolved.audio_origin.into(),
        dbus: resolved.dbus,
        dbus_origin: resolved.dbus_origin.into(),
        forward: resolved.forward.clone(),
        forward_origin: resolved.forward_origin.into(),
        seccomp: resolved.seccomp.tokens(),
        seccomp_origin: resolved.seccomp_origin.into(),
        devices: device_paths(&resolved.devices),
        devices_origin: resolved.devices_origin.into(),
        fs_deny: resolved.fs.deny.clone(),
        fs_readonly: resolved.fs.readonly.clone(),
        fs_scan: resolved.fs.scan.clone(),
        fs_scan_max_kb: resolved.fs.scan_max_kb,
        fs_git_writable: resolved.fs.git_writable(),
        fs_origin: resolved.fs_origin.into(),
        tasks: task_views(&resolved.tasks),
        ssh_agent: resolved.ssh_agent.clone(),
        ssh_agent_origin: resolved.ssh_agent_origin.into(),
        ssh_agent_confirm: resolved.ssh_agent_confirm,
        ssh_agent_confirm_origin: resolved.ssh_agent_confirm_origin.into(),
        apps_network: resolved.apps_network.entries.clone(),
        apps_network_origin: resolved.apps_network_origin.into(),
        limits,
        secrets,
        apps,
        warnings: resolved.warnings.clone(),
    }
}

/// The [`BaselineView`] of `resolved`, with each layer named as `origin` names it in the view that
/// carries the block.
fn baseline_view(
    resolved: &Resolved,
    origin: impl Fn(super::Provenance) -> ProvenanceView,
) -> BaselineView {
    // Every field of a resolved configuration is named, so that one added to it does not compile
    // before it is placed: in this block, which both views tell, or among those left out of it.
    let Resolved {
        distro,
        distro_run,
        distro_auth,
        distro_origin,
        timezone,
        timezone_origin,
        egress_stats,
        egress_stats_origin,
        redact_min_len,
        redact_min_len_origin,
        observe_record,
        observe_record_origin,
        apps_share_install_pools,
        apps_share_install_pools_origin,
        apps_read_project_pool,
        apps_read_project_pool_origin,
        brokers,
        plugin,
        // What an app can declare as well: the view of an app tells it folded, with its own tags.
        env: _,
        binds: _,
        packages: _,
        accepts_fresh_releases: _,
        open: _,
        service: _,
        provisions: _,
        network: _,
        network_origin: _,
        proc: _,
        proc_origin: _,
        notify: _,
        notify_origin: _,
        gui: _,
        gui_origin: _,
        gpu: _,
        gpu_origin: _,
        allow_insecure_http: _,
        allow_insecure_http_origin: _,
        audio: _,
        audio_origin: _,
        dbus: _,
        dbus_origin: _,
        forward: _,
        forward_origin: _,
        limits: _,
        limits_origin: _,
        seccomp: _,
        seccomp_origin: _,
        devices: _,
        devices_origin: _,
        fs: _,
        fs_origin: _,
        ssh_agent: _,
        ssh_agent_origin: _,
        ssh_agent_confirm: _,
        ssh_agent_confirm_origin: _,
        secrets: _,
        tasks: _,
        // The channel, which both views tell as the launch decides it.
        nixpkgs_global: _,
        nixpkgs_project: _,
        nixpkgs_override: _,
        // The directory's own mise files and the engine that reads them, neither of which changes
        // with the app: the view of the directory tells the tools they come to and the engine.
        mise: _,
        mise_ignored: _,
        mise_files: _,
        mise_engine: _,
        // Folded into the network of each app they apply to, which is where its view tells them.
        apps_network: _,
        apps_network_origin: _,
        // What the fields above are read with, and what was said while they were.
        env_layer: _,
        bind_layer: _,
        bind_sources: _,
        net_groups: _,
        declared_secrets: _,
        apps: _,
        warnings: _,
        refusals: _,
    } = resolved;
    let pairs = |table: &BTreeMap<String, String>| -> Vec<String> {
        table.iter().map(|(k, v)| format!("{k}={v}")).collect()
    };
    BaselineView {
        distro: distro.clone(),
        distro_origin: origin(*distro_origin),
        distro_auth: distro_auth.as_ref().map(|s| s.describe()),
        distro_run: distro_run.clone(),
        // An unset field reads as the built-in default rather than as a blank.
        timezone: timezone
            .clone()
            .unwrap_or_else(|| sandbox::DEFAULT_ZONE.to_string()),
        timezone_origin: origin(*timezone_origin),
        egress_stats: *egress_stats,
        egress_stats_origin: origin(*egress_stats_origin),
        redact_min_len: *redact_min_len,
        redact_min_len_origin: origin(*redact_min_len_origin),
        observe_record: *observe_record,
        observe_record_origin: origin(*observe_record_origin),
        apps_share_install_pools: *apps_share_install_pools,
        apps_share_install_pools_origin: origin(*apps_share_install_pools_origin),
        apps_read_project_pool: *apps_read_project_pool,
        apps_read_project_pool_origin: origin(*apps_read_project_pool_origin),
        brokers: brokers
            .iter()
            .map(|b| BrokerView {
                name: b.name.clone(),
                socket: b.socket.describe(),
                allow: b.allow.clone(),
                secret: b.secret.iter().map(|s| s.describe()).collect(),
                origin: origin(b.origin),
            })
            .collect(),
        // As the layers left them: an untrusted project's is already gone by here, so this is what
        // a launch would answer.
        plugins: plugin
            .iter()
            .filter(|(_, raw)| !raw.env.is_empty() || !raw.programs.is_empty())
            .map(|(name, raw)| PluginView {
                name: name.clone(),
                env: pairs(&raw.env),
                programs: pairs(&raw.programs),
            })
            .collect(),
    }
}

/// The device grant as display strings, in the resolved (sorted) order. A tiny shared conversion so
/// the baseline, per-app, and `--app` effective views render a device path identically.
fn device_paths(devices: &[std::path::PathBuf]) -> Vec<String> {
    devices.iter().map(|p| p.display().to_string()).collect()
}

/// Project the declared operations for the static view, in the resolver's order, which is the one
/// the launch offers them in.
fn task_views<'a>(tasks: impl IntoIterator<Item = &'a super::TaskSpec>) -> Vec<TaskView> {
    tasks
        .into_iter()
        .map(|t| TaskView {
            name: t.name.clone(),
            description: t.description.clone(),
            origin: t.origin.label(),
        })
        .collect()
}

/// Project one declared package, recording its backend, how it is realised, the trust verdict,
/// and — for a `flake:` package — its locked revision from the per-project lock (`None` floats).
fn package_view(p: &super::Package, flake_pins: &BTreeMap<String, String>) -> PackageView {
    let realised = match p.backend {
        Backend::Nix(_) => "host-side, durable",
        Backend::Mise(_) => "in-cage via mise, fetched at launch",
        Backend::Flake(_) => "host-side via nix build, durable",
        Backend::FlakeInline { .. } => "in-cage via nix build (inline flake)",
        Backend::Deb(_) => "host-side from prebuilt .deb, durable",
        Backend::AppImage(_) => "host-side from prebuilt AppImage, durable",
        Backend::Tarball(_) => "host-side from prebuilt tarball, durable",
        Backend::TarballResolve { .. } => "host-side from prebuilt tarball (auto-upgrade), durable",
        Backend::DebResolve { .. } => "host-side from prebuilt .deb (auto-upgrade), durable",
        Backend::AppImageResolve { .. } => {
            "host-side from prebuilt AppImage (auto-upgrade), durable"
        }
        Backend::Binary(_) => "host-side from a prebuilt program, durable",
        Backend::BinaryResolve { .. } => {
            "host-side from a prebuilt program (auto-upgrade), durable"
        }
    };
    let trusted = p.state == TrustState::Trusted;
    PackageView {
        name: p.name.clone(),
        backend: p.backend.label().to_string(),
        locator: p.backend.locator().to_string(),
        realised: realised.to_string(),
        trusted,
        withheld_reason: (!trusted).then(|| super::untrusted_reason(p.state).to_string()),
        pinned_rev: flake_pinned_rev(&p.backend, flake_pins),
        layer: None,
        table: PackageTableView {
            main: (!p.main.is_empty()).then(|| p.main.clone()),
            libs: p.libs.clone(),
            resolve: p.backend.resolve_command().map(display_argv),
        },
    }
}

/// The locked pin for a `flake:` (revision) or `deb:`/`appimage:` (short content hash) package,
/// looked up by its locator in the merged pin map; `None` for an unpinned package or any other
/// backend. A `deb:`/`appimage:` pair naming the same `github:<owner>/<repo>` shares a key here, so
/// the display can show one the other's pin — cosmetic only (each backend provisions from its own
/// lock).
fn flake_pinned_rev(backend: &Backend, flake_pins: &BTreeMap<String, String>) -> Option<String> {
    match backend {
        // Flake refs and deb/appimage/tarball URLs are all looked up by locator in the merged pin map.
        Backend::Flake(reference) => flake_pins.get(reference).cloned(),
        Backend::Deb(url)
        | Backend::AppImage(url)
        | Backend::Tarball(url)
        | Backend::Binary(url) => flake_pins.get(url).cloned(),
        // An inline flake floats — no persisted lock, so nothing to show. A `*:resolve` package's
        // pin is keyed by `resolve:<name>#<digest of its command>` (not a locator in this map), so
        // its rev is not surfaced here; it is reported by `sbx app show`/inspect from the
        // per-project lock.
        Backend::Nix(_)
        | Backend::Mise(_)
        | Backend::FlakeInline { .. }
        | Backend::TarballResolve { .. }
        | Backend::DebResolve { .. }
        | Backend::AppImageResolve { .. }
        | Backend::BinaryResolve { .. } => None,
    }
}

/// Project the tools a mise file declares: `nix:` tools carry the file's trust verdict; a
/// non-`nix:` tool is equipped in-cage when the file is trusted, unless `network = "none"` prevents
/// the fetch.
fn tools_view(m: &super::MiseConfig, resolved: &Resolved) -> ToolsView {
    let declared = sandbox::parse_nix_tools(&m.files);
    let trusted = m.state == TrustState::Trusted;
    let withheld = (!trusted).then(|| super::untrusted_reason(m.state).to_string());
    let net_none = matches!(resolved.network, NetworkPolicy::Isolated);

    ToolsView {
        nix: declared
            .nix
            .iter()
            .map(|t| NixToolView {
                pkg: t.pkg.clone(),
                version: t.version.clone(),
                trusted,
                withheld_reason: withheld.clone(),
            })
            .collect(),
        non_nix: declared
            .non_nix
            .iter()
            .map(|t| NonNixToolView {
                token: t.token.clone(),
                version: t.version.clone(),
                equipped: trusted && !net_none,
            })
            .collect(),
        malformed: declared.malformed.clone(),
        unparsed: declared.unparsed,
    }
}

/// The nixpkgs channel view, routed through the launch's own channel decision so it reports
/// exactly the lock a launch would consult. `app` is the app being viewed, when one is — an app
/// resolves against its own lock, so a view that passed `None` here would report a revision that
/// app is not on. Best-effort: if the data dir or project identity cannot be resolved, it falls
/// back to the source and origin alone.
fn nixpkgs_channel(cwd: &Path, resolved: &Resolved, app: Option<&str>) -> ChannelView {
    if let Some(layout) = store::Layout::from_env()
        && let Ok(target) = sandbox::effective_lock_target(cwd, &layout, resolved, app)
    {
        return ChannelView {
            source: target.source().to_string(),
            origin: target.origin().label().to_string(),
            locked_rev: target.locked_revision(),
        };
    }
    let (source, origin) = match (
        &resolved.nixpkgs_override,
        &resolved.nixpkgs_project,
        &resolved.nixpkgs_global,
    ) {
        (Some(o), _, _) => (o.as_str(), "override"),
        (None, Some(p), _) => (p.as_str(), "project pin"),
        (None, None, Some(g)) => (g.as_str(), "global"),
        (None, None, None) => ("nixos-unstable", "default"),
    };
    ChannelView {
        source: source.to_string(),
        origin: origin.to_string(),
        locked_rev: None,
    }
}

/// The mise-engine channel view, from its dedicated lock (a project pin never moves the engine).
/// Best-effort like [`nixpkgs_channel`].
fn engine_channel(resolved: &Resolved) -> ChannelView {
    if let Some(layout) = store::Layout::from_env() {
        let target = store::LockTarget::engine(
            &layout,
            resolved.mise_engine.as_deref(),
            resolved.nixpkgs_global.as_deref(),
        );
        return ChannelView {
            source: target.source().to_string(),
            origin: target.origin().label().to_string(),
            locked_rev: target.locked_revision(),
        };
    }
    let (source, origin) = match &resolved.nixpkgs_global {
        Some(g) => (g.as_str(), "global"),
        None => ("nixos-unstable", "default"),
    };
    ChannelView {
        source: source.to_string(),
        origin: origin.to_string(),
        locked_rev: None,
    }
}

/// Project the network posture, surfacing an allowlist's allow/deny rules and the always-allowed
/// built-in set so the effective policy is visible at a glance.
fn network_view(network: &NetworkPolicy) -> NetworkView {
    match network {
        NetworkPolicy::Shared => NetworkView::Shared,
        NetworkPolicy::Isolated => NetworkView::Isolated,
        NetworkPolicy::Allowlist(a) => NetworkView::Allowlist {
            default_action: a.default_action().into(),
            ask_timeout: ask_timeout_view(a),
            ask_notice: ask_notice_view(a),
            allow: a.allow_rules().iter().map(|r| r.to_string()).collect(),
            deny: a.deny_rules().iter().map(|r| r.to_string()).collect(),
            mute: a.mute_rules().iter().map(|r| r.to_string()).collect(),
            http2: a.http2_hosts().iter().map(|h| h.display()).collect(),
            shared_credential: a
                .shared_credential()
                .iter()
                .map(|group| group.to_vec())
                .collect(),
            reserve: a
                .reserved()
                .iter()
                .map(|r| ReserveView {
                    rule: r.rule().to_string(),
                    by: r.by().to_vec(),
                })
                .collect(),
            websocket_secret: match a.websocket_secret() {
                crate::allowlist::WebsocketSecret::Warn => "warn".to_string(),
                crate::allowlist::WebsocketSecret::Block => "block".to_string(),
            },
            capture: a.capture_level().as_str().to_string(),
            capture_max_kb: a
                .capture_level()
                .captures_bodies()
                .then(|| a.capture_body_kb()),
            pool: a.pool(),
            // The launch adds the roots for a splice whatever the field says, so report what the
            // cage will actually hold rather than the preference that was written.
            ca_roots: a.ca_roots() || a.splices_any(),
            dns_cache_ttl: a.dns_cache_ttl().map(|d| d.as_secs()),
            idle_timeout: a.idle_timeout().map(|d| d.as_secs()),
            max_connections: a.max_connections(),
            body_max_mb: a.body_max().map(|bytes| bytes / (1024 * 1024)),
            builtin: sandbox::builtin_allow_rules()
                .iter()
                .map(|r| r.to_string())
                .collect(),
        },
    }
}

/// Whether the `ask` park notice prints, projected for display: `None` when the default action is
/// not `ask` (moot), else `Some(true)` (shown, the default) or `Some(false)` (silenced by
/// `ask_notice = false`). Surfaced so a silenced notice is visible in `sbx config`.
fn ask_notice_view(a: &crate::allowlist::EgressPolicy) -> Option<bool> {
    if a.default_action() != crate::allowlist::DefaultAction::Ask {
        return None;
    }
    Some(a.ask_notice())
}

/// The ask-default's parked-request wait, projected for display: `None` when the default action is
/// not `ask` (the field is moot), `Some("none")` for an indefinite wait, or `Some("90s")` for a
/// configured bound. Surfaced so a configured timeout is visible in `sbx config`.
fn ask_timeout_view(a: &crate::allowlist::EgressPolicy) -> Option<String> {
    if a.default_action() != crate::allowlist::DefaultAction::Ask {
        return None;
    }
    Some(match a.ask_timeout() {
        None => "none".to_string(),
        Some(d) => fmt_secs(d.as_secs()),
    })
}

/// Format a whole-second duration compactly: `2h`/`5m` when it divides evenly into hours/minutes,
/// else plain seconds (`90s`). Used only for display, so the coarse forms are fine.
pub(crate) fn fmt_secs(secs: u64) -> String {
    if secs != 0 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs != 0 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Project the cage's effective resource limits — each the config override when set, or sbx's
/// built-in default — with the layer that supplied it, so `sbx config` shows what the launch would
/// actually apply and where each limit came from.
fn limits_view(limits: &sandbox::cgroup::Limits, origin: &super::LimitsOrigin) -> LimitsView {
    let project = |(value, _overridden): (String, bool), origin: super::Provenance| LimitView {
        value,
        origin: origin.into(),
    };
    LimitsView {
        memory_high: project(limits.memory_high(), origin.memory_high),
        memory_max: project(limits.memory_max(), origin.memory_max),
        tasks_max: project(limits.tasks_max(), origin.tasks_max),
    }
}

/// Project one app overlay for display: its command, home scope, and the gated fields it adds. What
/// the app launches with, `launched` ([`launched_config`]), decides whether its credentials inject.
fn app_view(
    name: &str,
    app: &super::ResolvedApp,
    launched: &Resolved,
    flake_pins: &BTreeMap<String, String>,
) -> AppView {
    // A credential injects only under an allowlist (the proxy that performs it). When the app's
    // effective network is anything else, the launch injects none, so the roster shows none too —
    // the same posture `enforce_secret_posture` applies at merge, kept consistent across views.
    let injects = matches!(launched.network, NetworkPolicy::Allowlist(_));
    let (notes, _) = app_notes(app, launched);
    // The roster shows the app's *own* network overlay; apply its read-by-default verb posture
    // (`default_methods`) to a clone so the expanded rules render the verbs the launch enforces —
    // matching `config show --app` and `net rules --app`, not the un-narrowed declared form.
    let app_network = app.network.clone().map(|mut n| {
        if let NetworkPolicy::Allowlist(p) = &mut n {
            p.apply_default_methods(&app.default_methods);
        }
        n
    });
    AppView {
        name: name.to_string(),
        open: open_views(&app.open, &app.open),
        service: service_views(&app.service, &app.service),
        tasks: task_views(&app.tasks),
        cmd: (!app.cmd.is_empty()).then(|| display_argv(&app.cmd)),
        cmd_summary: command_summary(&app.cmd),
        contract: contract_view(app),
        provisions: app
            .provisions
            .iter()
            .map(|p| AppProvisionView {
                bundle: p.bundle.clone(),
                cmd: display_argv(&p.argv),
            })
            .collect(),
        home_scope: match app.home_scope {
            super::AppHomeScope::Global => "global (shared across projects)".to_string(),
            super::AppHomeScope::Project => "per-project".to_string(),
        },
        env: app
            .env
            .iter()
            .map(|(key, value)| AppEnvVar {
                key: key.clone(),
                value: value.clone(),
                layer: None,
            })
            .collect(),
        binds: app
            .binds
            .iter()
            .map(|bind| app_bind_view(bind, None))
            .collect(),
        packages: app
            .packages
            .iter()
            .map(|p| package_view(p, flake_pins))
            .collect(),
        accepts_fresh_releases: app.accepts_fresh_releases.clone(),
        network: app_network.as_ref().map(network_view),
        proc: app.proc.as_ref().map(proc_view),
        notify: app.notify.as_ref().map(notify_view),
        gui: app.gui.as_ref().map(|g| match g {
            super::GuiPolicy::Wayland => GuiView::Wayland,
            super::GuiPolicy::Offscreen => GuiView::Offscreen,
            super::GuiPolicy::None => GuiView::None,
        }),
        gpu: app.gpu,
        allow_insecure_http: app.allow_insecure_http,
        audio: app.audio,
        dbus: app.dbus,
        forward: app.forward.clone(),
        seccomp: app.seccomp.tokens(),
        devices: device_paths(&app.devices),
        fs_deny: app.fs.deny.clone(),
        fs_readonly: app.fs.readonly.clone(),
        fs_scan: app.fs.scan.clone(),
        fs_scan_max_kb: app.fs.scan_max_kb,
        fs_git_writable: app.fs.git_writable,
        ssh_agent: app.ssh_agent.clone(),
        ssh_agent_confirm: app.ssh_agent_confirm,
        limits: app_limits_view(&app.limits),
        secrets: if injects {
            secret_views(&app.secrets, &app.secrets)
        } else {
            Vec::new()
        },
        notes,
    }
}

/// What the launch of one app, `launched`, says of the app itself, then what it says of the files
/// and of the override: the notes of the app's own resolution and the one its network leaves when it
/// drops every credential, apart from the rest. One answer for the roster and the detail view, so
/// one app reads the same in both.
fn app_notes(app: &super::ResolvedApp, launched: &Resolved) -> (Vec<String>, Vec<String>) {
    let of_app =
        |said: &String| app.warnings.contains(said) || super::is_secret_posture_warning(said);
    launched.warnings.iter().cloned().partition(of_app)
}

/// Project a resolved credential list for display: which header carries it, where it goes, the
/// shape it was declared in and where its value is read from — never the value, which sbx reads
/// only host-side at launch.
///
/// One projection for all three views (baseline, app roster, app detail), because the roster and
/// the detail view are exactly the pair a reader compares: a field added to [`SecretView`] in one
/// of them and not the others would show the same credential two different ways. *Which* list a
/// view shows is the part that genuinely differs, so that stays with each caller. Tagged as
/// [`open_views`] does.
fn secret_views(
    secrets: &[super::HeaderSecret],
    before: &[super::HeaderSecret],
) -> Vec<SecretView> {
    let view = |s| secret_view(s, override_tag(before.contains(s)));
    secrets.iter().map(view).collect()
}

/// One credential of [`secret_views`], `layer` being that of a one-shot override that set it.
fn secret_view(s: &super::HeaderSecret, layer: Option<ProvenanceView>) -> SecretView {
    SecretView {
        header: s.headers().join(", "),
        to: s.to.to_string(),
        shape: s.shape_label(),
        sources: s.describe_sources(),
        optional: s.optional,
        by: s.by.clone(),
        by_other: s.by_other.as_str(),
        layer,
    }
}

/// Project an app overlay's *own* limit overrides — only the fields it set — or `None` when it
/// tunes nothing (it then inherits the baseline limits whole).
fn app_limits_view(limits: &sandbox::cgroup::Limits) -> Option<AppLimitsView> {
    let overrides_something =
        limits.memory_high.is_some() || limits.memory_max.is_some() || limits.tasks_max.is_some();
    overrides_something.then(|| AppLimitsView {
        memory_high: limits.memory_high.clone(),
        memory_max: limits.memory_max.clone(),
        tasks_max: limits.tasks_max.clone(),
    })
}

/// Assemble the per-app detail view for `name` in `cwd` — the effective configuration `sbx app
/// <name>` would launch with, annotated with provenance. `None` when no such app is declared (the
/// CLI then errors, listing the available names). Pure data gathering, like [`build`].
pub(crate) fn build_app_detail(cwd: &Path, name: &str) -> Option<AppDetailView> {
    build_app_overridden(cwd, name, &super::CliOverrides::default())
}

/// [`build_app_detail`], as a launch given the override flags `cli` resolves it.
pub(crate) fn build_app_overridden(
    cwd: &Path,
    name: &str,
    cli: &super::CliOverrides,
) -> Option<AppDetailView> {
    // Without the other apps, which each configuration made below would copy.
    let mut resolved = super::load(cwd);
    let app = &std::mem::take(&mut resolved.apps).remove(name)?;
    let merged = launched_config(&resolved, app, None);
    // The same ambient override the full view folds in, for the same reason: a launch applies it
    // last, so a `SBX_NET` in the reader's shell decides the posture this view is reporting, and a
    // `SBX_ENV_*` one of the app's own variables.
    let launched = launched_config(&resolved, app, Some((cwd, cli)));
    // Pinned identities keyed by a package's locator: flake refs → revision, deb/appimage URLs →
    // short content hash. Keys almost never collide across backends (a `.deb` URL, an `.AppImage`
    // URL, and a flake ref look nothing alike); the one overlap is a `github:<owner>/<repo>` locator
    // shared by a `deb:`/`appimage:` pair pointing at the SAME repo, where the last `.extend` wins and
    // the display shows one pin for both. That is cosmetic — provisioning, upgrade, and gc each read
    // their own per-backend lock directly, never this merged display map.
    let mut flake_pins = sandbox::flake_pinned_revs(cwd);
    flake_pins.extend(sandbox::deb_pinned_hashes(cwd));
    flake_pins.extend(sandbox::appimage_pinned_hashes(cwd));
    flake_pins.extend(sandbox::tarball_pinned_hashes(cwd));
    flake_pins.extend(sandbox::binary_pinned_hashes(cwd));
    Some(app_detail_view(
        cwd,
        name,
        app,
        &merged,
        &launched,
        &flake_pins,
    ))
}

/// The compact view of each app of `unoverridden`, as it launches under the one-shot override of
/// `over` ([`launched_config`]).
fn app_views(
    unoverridden: Resolved,
    over: Option<(&Path, &super::CliOverrides)>,
    flake_pins: &BTreeMap<String, String>,
) -> Vec<AppView> {
    // What the baseline said is left out: a row gives the notes of its own app.
    let (baseline, apps, _) = unoverridden.taken_apart();
    apps.iter()
        .map(|(name, app)| {
            // The app's effective network decides whether its credentials inject — the same posture
            // the launch enforces. Read off the launch so the compact roster agrees with it (and
            // with the `--app` detail view), never claiming an injection a narrowed network drops.
            let launched = launched_config(&baseline, app, over);
            app_view(name, app, &launched, flake_pins)
        })
        .collect()
}

/// The configuration `sbx app <name>` launches with, in the launch's order: the overlay of that
/// app, `app`, folded onto the baseline, then the one-shot override of `over`, a directory and the
/// flags given there. It copies `unoverridden`, so a caller that asks for each app in turn takes it
/// apart first ([`Resolved::taken_apart`]).
///
/// Built rather than inferred, because an override's postures are made from the ones they replace
/// (a bare `--proc` mode keeps the lists below it, a `[notify]` mode keeps `repeat_after`, a
/// mode-less `[network]` keeps the mode): at launch that is the app's, not the baseline's.
pub(super) fn launched_config(
    unoverridden: &Resolved,
    app: &super::ResolvedApp,
    over: Option<(&Path, &super::CliOverrides)>,
) -> Resolved {
    let mut launched = unoverridden.clone();
    launched.merge_app(app.clone());
    if let Some((cwd, cli)) = over {
        apply_one_shot(&mut launched, cwd, cli);
    }
    launched
}

/// Project one app's effective configuration plus per-field provenance. Every value is read off
/// `launched`, what `sbx app <name>` launches with, and never folded again here: a second fold is a
/// second set of precedence rules, and the one that disagrees with the launch is the one a reader is
/// shown. `merged` is the same configuration before the one-shot override, which is what tells the
/// entries of a collection the override made.
///
/// A scalar the app set is attributed to its app layer, one it left alone is `Inherited`; a
/// collection carries the overlay's own entries and those of the override, and a count of the
/// baseline entries they inherit.
fn app_detail_view(
    cwd: &Path,
    name: &str,
    app: &super::ResolvedApp,
    merged: &Resolved,
    launched: &Resolved,
    flake_pins: &BTreeMap<String, String>,
) -> AppDetailView {
    let origin = app_field_origin;
    let own = &app.limits_origin;
    let from = &launched.limits_origin;
    let limit = |(value, _): (String, bool), origin: ProvenanceView| LimitView { value, origin };
    let limits = LimitsView {
        memory_high: limit(
            launched.limits.memory_high(),
            origin(
                app.limits.memory_high.is_some(),
                own.memory_high,
                from.memory_high,
            ),
        ),
        memory_max: limit(
            launched.limits.memory_max(),
            origin(
                app.limits.memory_max.is_some(),
                own.memory_max,
                from.memory_max,
            ),
        ),
        tasks_max: limit(
            launched.limits.tasks_max(),
            origin(
                app.limits.tasks_max.is_some(),
                own.tasks_max,
                from.tasks_max,
            ),
        ),
    };

    // A baseline entry shadowed by a same-key/-name/-path overlay entry is not inherited: what the
    // launch holds under that key is the app's own. A package is the one entry an app of an untrusted
    // project may carry and not have taken, where the baseline's of that name is trusted, so its
    // trust is compared as well.
    let (env, env_inherited) = listed(&launched.env, &merged.env, |(key, _)| {
        app.env.iter().any(|(own, _)| own == key)
    });
    let (binds, binds_inherited) = listed(&launched.binds, &merged.binds, |bind| {
        app.binds.iter().any(|own| own.path == bind.path)
    });
    let (packages, packages_inherited) = listed(&launched.packages, &merged.packages, |package| {
        let own = |own: &super::Package| own.name == package.name && own.state == package.state;
        app.packages.iter().any(own)
    });
    // What the launch injects, which is nothing under a network that is not an allowlist. A
    // credential an override replaces, or one a faulty entry was written to replace, is in neither
    // list.
    let (secrets, secrets_inherited) = listed(&launched.secrets, &merged.declared_secrets, |s| {
        app.secrets.contains(s)
    });
    // No override carries an operation, so each is the app's or the baseline's.
    let (tasks, inherited): (Vec<_>, Vec<_>) = launched
        .tasks
        .iter()
        .partition(|task| app.tasks.iter().any(|own| own.name == task.name));
    let tasks_inherited = inherited.len();
    // The handlers and the services are listed whole, so each is only tagged.
    let open = open_views(&launched.open, &merged.open);
    let service = service_views(&launched.service, &merged.service);
    let (notes, warnings) = app_notes(app, launched);
    let fs = &launched.fs;

    AppDetailView {
        name: name.to_string(),
        cwd: cwd.display().to_string(),
        // The handlers and the services in effect, the baseline's included: a reader asking what
        // answers a link, or what else runs beside this app, wants the answer, not this layer's
        // delta.
        open,
        service,
        cmd: (!app.cmd.is_empty()).then(|| display_argv(&app.cmd)),
        cmd_origin: app.cmd_origin.into(),
        contract: contract_view(app),
        provisions: app
            .provisions
            .iter()
            .map(|p| AppProvisionView {
                bundle: p.bundle.clone(),
                cmd: display_argv(&p.argv),
            })
            .collect(),
        home_scope: match app.home_scope {
            super::AppHomeScope::Global => "global (shared across projects)".to_string(),
            super::AppHomeScope::Project => "per-project".to_string(),
        },
        home_scope_origin: app
            .home_scope_origin
            .map_or(ProvenanceView::Default, Into::into),
        // No app sets any of it, so nothing in it reads as the app's.
        baseline: baseline_view(launched, |layer| {
            origin(false, super::Provenance::Default, layer)
        }),
        network: network_view(&launched.network),
        network_origin: origin(
            app.network.is_some(),
            app.network_origin,
            launched.network_origin,
        ),
        proc: proc_view(&launched.proc),
        proc_origin: origin(app.proc.is_some(), app.proc_origin, launched.proc_origin),
        notify: notify_view(&launched.notify),
        notify_origin: origin(
            app.notify.is_some(),
            app.notify_origin,
            launched.notify_origin,
        ),
        gui: match launched.gui {
            super::GuiPolicy::Wayland => GuiView::Wayland,
            super::GuiPolicy::Offscreen => GuiView::Offscreen,
            super::GuiPolicy::None => GuiView::None,
        },
        gui_origin: origin(app.gui.is_some(), app.gui_origin, launched.gui_origin),
        gpu: launched.gpu,
        gpu_origin: origin(app.gpu.is_some(), app.gpu_origin, launched.gpu_origin),
        allow_insecure_http: launched.allow_insecure_http,
        allow_insecure_http_origin: origin(
            app.allow_insecure_http.is_some(),
            app.allow_insecure_http_origin,
            launched.allow_insecure_http_origin,
        ),
        audio: launched.audio,
        audio_origin: origin(app.audio.is_some(), app.audio_origin, launched.audio_origin),
        dbus: launched.dbus,
        dbus_origin: origin(app.dbus.is_some(), app.dbus_origin, launched.dbus_origin),
        forward: launched.forward.clone(),
        forward_origin: origin(
            !app.forward.is_empty(),
            app.forward_origin,
            launched.forward_origin,
        ),
        seccomp: launched.seccomp.tokens(),
        seccomp_origin: origin(
            !app.seccomp.is_empty(),
            app.seccomp_origin,
            launched.seccomp_origin,
        ),
        devices: device_paths(&launched.devices),
        devices_origin: origin(
            !app.devices.is_empty(),
            app.devices_origin,
            launched.devices_origin,
        ),
        fs_git_writable: fs.git_writable(),
        fs_deny: fs.deny.clone(),
        fs_readonly: fs.readonly.clone(),
        fs_scan: fs.scan.clone(),
        fs_scan_max_kb: fs.scan_max_kb,
        fs_origin: origin(
            !app.fs.declares_nothing(),
            app.fs_origin,
            launched.fs_origin,
        ),
        ssh_agent: launched.ssh_agent.clone(),
        ssh_agent_origin: origin(
            !app.ssh_agent.is_empty(),
            app.ssh_agent_origin,
            launched.ssh_agent_origin,
        ),
        ssh_agent_confirm: launched.ssh_agent_confirm,
        limits,
        env: env
            .into_iter()
            .map(|((key, value), layer)| AppEnvVar {
                key: key.clone(),
                value: value.clone(),
                layer,
            })
            .collect(),
        env_inherited,
        binds: binds
            .into_iter()
            .map(|(bind, layer)| app_bind_view(bind, layer))
            .collect(),
        binds_inherited,
        packages: packages
            .into_iter()
            .map(|(package, layer)| PackageView {
                layer,
                ..package_view(package, flake_pins)
            })
            .collect(),
        packages_inherited,
        accepts_fresh_releases: launched.accepts_fresh_releases.clone(),
        // The same call the baseline view makes, on the same directory and the launch's own
        // config — plus this app's name, which is what routes it to the app's own lock. Passing
        // `None` here would report the project's revision for an app that is on its own.
        nixpkgs: nixpkgs_channel(cwd, launched, Some(name)),
        secrets: secrets
            .into_iter()
            .map(|(secret, layer)| secret_view(secret, layer))
            .collect(),
        secrets_inherited,
        tasks: task_views(tasks),
        tasks_inherited,

        notes,
        warnings,
    }
}

/// The entries of one collection of `launched` that the view of an app lists, each with the layer it
/// is tagged with, and how many more it inherits from the baseline: the app's own (`own`), then the
/// ones a one-shot override set or replaced, which are those `merged`, the same collection before
/// the override, does not hold as they are.
fn listed<'a, T: PartialEq>(
    launched: &'a [T],
    merged: &[T],
    own: impl Fn(&T) -> bool,
) -> (Vec<(&'a T, Option<ProvenanceView>)>, usize) {
    let (kept, over): (Vec<&T>, Vec<&T>) =
        launched.iter().partition(|entry| merged.contains(entry));
    let mut shown: Vec<_> = kept
        .iter()
        .filter(|entry| own(entry))
        .map(|entry| (*entry, None))
        .collect();
    let inherited = kept.len() - shown.len();
    shown.extend(over.into_iter().map(|entry| (entry, override_tag(false))));
    (shown, inherited)
}

/// A field's provenance for the detail view: the app layer that set it when the app did
/// (`app_set`), else `Inherited` when a *baseline* layer set it, else `Default`. `launched` is where
/// the launch has it from, which folding the app onto the baseline leaves as the baseline's; an
/// `Override` there comes before the app's own layer, since the launch applies it after.
///
/// The last distinction is the one this view exists to make. Answering `Inherited` for everything
/// the app left alone says "this value comes from your config" about ten fields nobody ever
/// configured, and it flattens the only thing a reader is looking for: which of these postures
/// somebody actually chose. The baseline's is the same per-field provenance `sbx config show`
/// renders, so the two views cannot disagree about who set what.
fn app_field_origin(
    app_set: bool,
    app_origin: super::Provenance,
    launched: super::Provenance,
) -> ProvenanceView {
    match launched {
        super::Provenance::Override => ProvenanceView::Override,
        _ if app_set => app_origin.into(),
        super::Provenance::Default => ProvenanceView::Default,
        _ => ProvenanceView::Inherited,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Thousands of apps are read one by one, without a copy of the whole table for each.
    #[test]
    fn the_apps_are_viewed_without_a_copy_of_them_all_for_each() {
        let text: String = (0..4000)
            .map(|i| format!("[app.a{i}]\ncmd = [\"x\"]\n"))
            .collect();
        let raw = toml::from_str::<super::super::schema::RawConfig>(&text).expect("a valid layer");
        let resolved = super::super::resolve(
            Default::default(),
            Some((raw, TrustState::Trusted)),
            &crate::plugins::PluginRegistry::default(),
        );
        let started = std::time::Instant::now();
        let views = app_views(resolved, None, &BTreeMap::new());
        assert_eq!(views.len(), 4000);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    /// What each row is folded onto carries neither the apps nor the warnings of the baseline, and
    /// the row reads as it does over the configuration whole: its notes are those of its own app,
    /// the credentials its network leaves out among them.
    #[test]
    fn a_row_is_the_same_without_what_the_baseline_said() {
        let resolved = credentials_of(
            "nonsense = 1\nnetwork = \"deny\"\n[secret.\"h.test\"]\nfrom = \"env://K\"\n\
             type = \"raw\"\nheader = \"X-Key\"\n\
             [app.open]\ncmd = [\"x\"]\nnetwork = \"shared\"\nmistake = 1\n\
             [app.plain]\ncmd = [\"x\"]\n",
        );
        let of_file = |said: &[String]| said.iter().any(|w| w.contains("nonsense"));
        assert!(of_file(&resolved.warnings), "{:?}", resolved.warnings);
        let (baseline, apps, said) = resolved.clone().taken_apart();
        assert!(baseline.apps.is_empty() && baseline.warnings.is_empty());
        assert_eq!((apps.len(), &said), (2, &resolved.warnings));

        let whole: Vec<AppView> = (resolved.apps.iter())
            .map(|(name, app)| {
                let launched = launched_config(&resolved, app, None);
                app_view(name, app, &launched, &BTreeMap::new())
            })
            .collect();
        assert!(!of_file(&whole[0].notes), "{:?}", whole[0].notes);
        assert_eq!(whole[0].notes.len(), 2, "{:?}", whole[0].notes);
        let rows = app_views(resolved, None, &BTreeMap::new());
        let text = |rows: &[AppView]| serde_json::to_string_pretty(rows).unwrap();
        assert_eq!(text(&rows), text(&whole));
    }

    #[test]
    fn net_rules_view_projects_allow_deny_and_builtin_by_source() {
        use crate::allowlist::{EgressPolicy, classify};
        let policy = EgressPolicy::new(
            vec![classify("github.com").unwrap()],
            vec![classify("evil.com").unwrap()],
        );
        let rules = net_rules_view(&policy, false);
        // Config rules render through the rule `Display`, so an L7 host shows the implicit scheme.
        assert!(rules.iter().any(|r| r.rule == "https://github.com"
            && r.kind == NetRuleKind::Allow
            && r.source == RuleSourceView::Config));
        assert!(rules.iter().any(|r| r.rule == "https://evil.com"
            && r.kind == NetRuleKind::Deny
            && r.source == RuleSourceView::Config));
        // Every built-in entry is an allow tagged `builtin`, rendered through the same rule `Display`
        // (so it shows its scheme), and the set matches the one `network_view` surfaces (the same
        // built-in source) so the two cannot drift.
        let builtin: Vec<&str> = rules
            .iter()
            .filter(|r| r.source == RuleSourceView::Builtin)
            .map(|r| r.rule.as_str())
            .collect();
        // a read-only built-in host shows its `{GET,HEAD}` scope and the implicit scheme
        assert!(builtin.contains(&"{GET,HEAD} https://cache.nixos.org"));
        // github.com is also {GET,HEAD} (tarball fetch is GET); a git POST is the user's to allow
        assert!(builtin.contains(&"{GET,HEAD} https://github.com"));
        assert!(
            rules
                .iter()
                .filter(|r| r.source == RuleSourceView::Builtin)
                .all(|r| r.kind == NetRuleKind::Allow)
        );
        assert_eq!(builtin.len(), sandbox::builtin_allow_rules().len());
    }

    #[test]
    fn net_rules_view_collapses_a_group_and_expands_on_demand() {
        use crate::allowlist::{EgressPolicy, classify};
        // Two rules tagged as one group, plus a directly-written rule.
        let mut g1 = classify("{*} a.example.com:443").unwrap();
        g1.group = Some("mcp".into());
        let mut g2 = classify("{*} b.example.com:443").unwrap();
        g2.group = Some("mcp".into());
        let direct = classify("{*} api.example.com:443").unwrap();
        let policy = EgressPolicy::new(vec![g1, g2, direct], vec![]);

        // Collapsed: the contiguous group run becomes a single `@mcp` row; the direct rule stays.
        let collapsed: Vec<_> = net_rules_view(&policy, false)
            .into_iter()
            .filter(|r| r.source == RuleSourceView::Config)
            .collect();
        assert_eq!(collapsed.len(), 2, "the group collapses to one row");
        assert_eq!(collapsed[0].rule, "@mcp");
        assert_eq!(collapsed[0].group.as_deref(), Some("mcp"));
        assert!(collapsed[1].rule.contains("api.example.com") && collapsed[1].group.is_none());

        // Expanded: both group hosts appear, each carrying its group; the direct rule has none.
        let expanded: Vec<_> = net_rules_view(&policy, true)
            .into_iter()
            .filter(|r| r.source == RuleSourceView::Config)
            .collect();
        assert_eq!(expanded.len(), 3, "every rule is its own row when expanded");
        assert_eq!(
            expanded
                .iter()
                .filter(|r| r.group.as_deref() == Some("mcp"))
                .count(),
            2,
            "both expanded group hosts carry their origin"
        );
    }

    /// A folded `@<group>` row shows no pattern, so it carries the catch-all label when a rule it
    /// folds matches every host — and only then, judged on that run of the group alone.
    #[test]
    fn a_folded_group_holding_a_catch_all_rule_is_labelled() {
        use crate::allowlist::{EgressPolicy, classify};
        let tagged = |entry: &str, group: &str| {
            let mut rule = classify(entry).unwrap();
            rule.group = Some(group.into());
            rule
        };
        let policy = EgressPolicy::new(
            vec![
                tagged("a.example.com", "wide"),
                tagged("re:.*", "wide"),
                classify("api.example.com").unwrap(),
                tagged("b.example.com", "narrow"),
            ],
            vec![],
        );
        let rows: Vec<_> = net_rules_view(&policy, false)
            .into_iter()
            .filter(|r| r.source == RuleSourceView::Config)
            .map(|r| (r.rule, r.catch_all))
            .collect();
        assert_eq!(
            rows,
            [
                ("@wide".to_string(), true),
                ("https://api.example.com".to_string(), false),
                ("@narrow".to_string(), false),
            ]
        );
    }

    /// The repeat spacing reads in the unit the other durations of `sbx config` use.
    #[test]
    fn notify_view_shows_the_repeat_spacing_in_its_largest_whole_unit() {
        use crate::notify::{NotifyMode, NotifyPolicy};
        use std::time::Duration;
        let spaced = |secs: u64| {
            notify_view(
                &NotifyPolicy::uniform(NotifyMode::Always)
                    .with_repeat_after(Some(Duration::from_secs(secs))),
            )
            .repeat_after
        };
        assert_eq!(spaced(300), "5m");
        assert_eq!(spaced(7200), "2h");
        assert_eq!(spaced(90), "90s");
        assert_eq!(
            notify_view(&NotifyPolicy::uniform(NotifyMode::Always)).repeat_after,
            ""
        );
    }

    /// An app whose network drops its credentials says so in the roster as in its detail view, in
    /// the same words, since the two are what a reader compares.
    #[test]
    fn the_roster_notes_dropped_credentials_as_the_detail_view_does() {
        let cfg = |text: &str| crate::config::schema::parse(text.as_bytes()).unwrap();
        let resolved = crate::config::resolve(
            cfg("network = \"deny\"\n\
                 [app.demo]\n\
                 cmd = [\"demo\"]\n\
                 network = \"shared\"\n\
                 [app.demo.secret.\"api.example.com\"]\n\
                 from = \"env://DEMO_API_KEY\"\n\
                 header = \"Authorization\"\n\
                 type = \"bearer\"\n"),
            None,
            &Default::default(),
        );
        let app = &resolved.apps["demo"];
        let roster = app_view(
            "demo",
            app,
            &launched_config(&resolved, app, None),
            &BTreeMap::new(),
        );
        let (detail, _) = detail_of_demo(&resolved, "", None);
        let dropped = |notes: &[String]| -> Vec<String> {
            notes
                .iter()
                .filter(|n| n.contains("HTTP-header secret"))
                .cloned()
                .collect()
        };
        assert!(roster.secrets.is_empty());
        assert_eq!(dropped(&roster.notes).len(), 1, "{:?}", roster.notes);
        assert_eq!(dropped(&roster.notes), dropped(&detail.notes));
    }

    /// A command shows each word so it reads back as itself: one a shell would split, expand or
    /// unquote is quoted, and a plain word stays bare.
    #[test]
    fn a_command_is_shown_with_the_words_a_shell_would_change_quoted() {
        let argv = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert_eq!(
            display_argv(&argv(&[
                "npx",
                "-y",
                "@scope/pkg@1.2",
                "--port=8080",
                "a,b:c"
            ])),
            "npx -y @scope/pkg@1.2 --port=8080 a,b:c"
        );
        assert_eq!(
            display_argv(&argv(&["bash", "-c", "echo 'hi' there", "", "$HOME", "*"])),
            "bash -c 'echo '\\''hi'\\'' there' '' '$HOME' '*'"
        );
    }

    /// A command that carries an inline script is named by its shape for the roster: the words
    /// before the script, then how many lines its text spans — a script's own blank line counts.
    /// A one-line command has no shape to name, so the roster shows its display instead.
    #[test]
    fn a_script_command_is_summarised_by_its_program_and_line_count() {
        let argv = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert_eq!(
            command_summary(&argv(&["bash", "-c", "set -e\nagent --serve\n"])),
            Some("bash -c (2 lines)".to_string())
        );
        // A line that ends is one line, and a blank one at the end is a line of its own.
        assert_eq!(
            command_summary(&argv(&["sh", "-c", "agent --serve\n"])),
            Some("sh -c (1 line)".to_string())
        );
        assert_eq!(
            command_summary(&argv(&["sh", "-c", "set -e\n\nagent\n\n", "sh", "a\n"])),
            Some("sh -c (4 lines)".to_string())
        );
        // A script with no program before it still names its size.
        assert_eq!(
            command_summary(&argv(&["line one\nline two"])),
            Some("(2 lines)".to_string())
        );
        assert_eq!(command_summary(&argv(&["agent", "--serve"])), None);
        // A word before the script is written as the display writes it.
        assert_eq!(
            command_summary(&argv(&["my tool", "line one\nline two"])),
            Some("'my tool' (2 lines)".to_string())
        );
    }

    #[test]
    fn ask_timeout_view_reflects_only_the_ask_default() {
        use crate::allowlist::{DefaultAction, EgressPolicy};
        use std::time::Duration;
        // Not ask → moot (None), regardless of any timeout the policy happens to carry.
        let deny = EgressPolicy::default();
        assert_eq!(ask_timeout_view(&deny), None);
        let allow = EgressPolicy::default().with_default(DefaultAction::Allow);
        assert_eq!(ask_timeout_view(&allow), None);
        // Ask with no timeout → an explicit "none" (indefinite), distinct from the moot None.
        let ask = EgressPolicy::default().with_default(DefaultAction::Ask);
        assert_eq!(ask_timeout_view(&ask), Some("none".to_string()));
        // Ask with a timeout → the compact form.
        let timed = ask.clone().with_ask_timeout(Some(Duration::from_secs(90)));
        assert_eq!(ask_timeout_view(&timed), Some("90s".to_string()));
        let mins = ask.with_ask_timeout(Some(Duration::from_secs(300)));
        assert_eq!(ask_timeout_view(&mins), Some("5m".to_string()));
    }

    #[test]
    fn fmt_secs_picks_the_coarsest_even_unit() {
        assert_eq!(fmt_secs(90), "90s");
        assert_eq!(fmt_secs(300), "5m");
        assert_eq!(fmt_secs(7200), "2h");
        assert_eq!(fmt_secs(0), "0s");
        assert_eq!(fmt_secs(3661), "3661s"); // not an even minute or hour
    }

    /// The view model serializes to a JSON object — the property a management front-end relies on,
    /// and the foundation a `--json` output stands on. Built here by hand (not through [`build`],
    /// which needs I/O) so the test pins the *serialization contract*: every field is plain data,
    /// the enums carry their variant, and nothing forces `Serialize` onto a resolution-internal
    /// type.
    #[test]
    fn the_view_model_serializes_to_a_json_object() {
        let view = ConfigView {
            baseline: BaselineView::untouched(),
            apps_network: Vec::new(),
            apps_network_origin: Default::default(),
            open: vec![],
            service: vec![],
            tasks: Vec::new(),
            fs_deny: Vec::new(),
            fs_origin: Default::default(),
            fs_readonly: Vec::new(),
            fs_scan: Vec::new(),
            fs_scan_max_kb: None,
            fs_git_writable: false,
            notify: Default::default(),
            notify_origin: Default::default(),
            ssh_agent_confirm: false,
            ssh_agent_confirm_origin: Default::default(),
            cwd: "/proj".into(),
            env: vec![EnvVar {
                key: "A".into(),
                value: "1".into(),
                layer: Some(ProvenanceView::Project),
            }],
            binds: vec![BindView {
                path: "/data".into(),
                writable: false,
                layer: Some(ProvenanceView::Global),
            }],
            packages: vec![PackageView {
                name: "jq".into(),
                backend: "nix".into(),
                locator: "jq".into(),
                realised: "host-side, durable".into(),
                trusted: true,
                withheld_reason: None,
                pinned_rev: None,
                layer: None,
                table: Default::default(),
            }],
            mise: Some(MiseView {
                name: ".mise.toml".into(),
                trusted: false,
                withheld_reason: Some("the project is untrusted".into()),
            }),
            mise_files_absent: Vec::new(),
            tools: ToolsView::default(),
            nixpkgs: ChannelView {
                source: "nixos-unstable".into(),
                origin: "default".into(),
                locked_rev: None,
            },
            engine: ChannelView {
                source: "nixos-unstable".into(),
                origin: "default".into(),
                locked_rev: Some("abc1234def".into()),
            },
            network: NetworkView::Allowlist {
                default_action: NetDefaultView::Deny,
                ask_timeout: None,
                ask_notice: None,
                allow: vec!["github.com".into()],
                deny: vec![],
                mute: vec![],
                shared_credential: vec![],
                reserve: vec![],
                http2: vec![],
                capture: "off".to_string(),
                capture_max_kb: None,
                websocket_secret: "warn".to_string(),
                pool: true,
                ca_roots: true,
                dns_cache_ttl: Some(30),
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                builtin: vec!["cache.nixos.org".into()],
            },
            network_origin: ProvenanceView::Project,
            proc: Default::default(),
            proc_origin: Default::default(),
            gui: GuiView::Wayland,
            gui_origin: ProvenanceView::Global,
            accepts_fresh_releases: Vec::new(),
            gpu: true,
            allow_insecure_http: false,
            audio: true,
            dbus: true,
            gpu_origin: ProvenanceView::Project,
            allow_insecure_http_origin: ProvenanceView::Default,
            audio_origin: ProvenanceView::Project,
            dbus_origin: ProvenanceView::Project,
            forward: vec![ForwardPort::same(1455)],
            forward_origin: ProvenanceView::Global,
            seccomp: vec![],
            seccomp_origin: ProvenanceView::Default,
            devices: vec![],
            devices_origin: ProvenanceView::Default,
            ssh_agent: vec![],
            ssh_agent_origin: Default::default(),
            limits: Default::default(),
            secrets: vec![],
            apps: vec![AppView {
                contract: None,
                open: vec![],
                service: vec![],
                provisions: Vec::new(),
                fs_deny: Vec::new(),
                fs_readonly: Vec::new(),
                fs_scan: Vec::new(),
                ssh_agent: Vec::new(),
                ssh_agent_confirm: false,
                fs_scan_max_kb: None,
                fs_git_writable: None,
                tasks: Vec::new(),
                accepts_fresh_releases: Vec::new(),
                proc: None,
                notify: None,
                name: "demo-app".into(),
                cmd: Some("demo-app".into()),
                cmd_summary: None,
                home_scope: "global (shared across projects)".into(),
                env: vec![AppEnvVar {
                    key: "DEMO_API_KEY".into(),
                    value: "placeholder".into(),
                    layer: None,
                }],
                binds: vec![BindView {
                    path: "/data/cache".into(),
                    writable: false,
                    layer: None,
                }],
                packages: vec![PackageView {
                    name: "demo-tool".into(),
                    backend: "mise".into(),
                    locator: "aqua:example/demo-tool".into(),
                    realised: "in-cage via mise, fetched at launch".into(),
                    trusted: true,
                    withheld_reason: None,
                    pinned_rev: None,
                    layer: None,
                    table: Default::default(),
                }],
                network: Some(NetworkView::test_allowlist(
                    NetDefaultView::Deny,
                    &["api.example.com"],
                    &["api.example.com/admin"],
                    &["cache.nixos.org"],
                )),
                gui: None,
                gpu: None,
                allow_insecure_http: None,
                audio: None,
                dbus: None,
                forward: vec![ForwardPort::same(1455)],
                seccomp: vec![],
                devices: vec![],
                limits: Some(AppLimitsView {
                    memory_high: None,
                    memory_max: Some("8G".into()),
                    tasks_max: None,
                }),
                secrets: vec![SecretView {
                    header: "x-api-key".into(),
                    to: "api.example.com".into(),
                    shape: "raw".into(),
                    sources: "env DEMO_API_KEY".into(),
                    optional: false,
                    by: vec![],
                    by_other: "bare",
                    layer: None,
                }],
                notes: vec![],
            }],
            warnings: vec!["a note".into()],
        };

        let json = serde_json::to_value(&view).expect("ConfigView serializes");
        assert_eq!(json["cwd"], "/proj");
        assert_eq!(json["env"][0]["key"], "A");
        // The free-field provenance is part of the serialization contract.
        assert_eq!(json["env"][0]["layer"], "Project");
        assert_eq!(json["binds"][0]["path"], "/data");
        assert_eq!(json["binds"][0]["writable"], false);
        assert_eq!(json["binds"][0]["layer"], "Global");
        assert_eq!(json["packages"][0]["trusted"], true);
        assert_eq!(json["mise"]["withheld_reason"], "the project is untrusted");
        assert_eq!(json["nixpkgs"]["source"], "nixos-unstable");
        assert_eq!(json["nixpkgs"]["locked_rev"], serde_json::Value::Null);
        assert_eq!(json["engine"]["locked_rev"], "abc1234def");
        // The settings both views carry stand among the document's own keys.
        let shared = serde_json::to_value(BaselineView::untouched()).unwrap();
        for (key, value) in shared.as_object().unwrap() {
            assert_eq!(json.get(key), Some(value), "{key}");
        }
        // A struct enum variant is externally tagged; a unit variant is its name as a string.
        assert!(json["network"]["Allowlist"]["allow"][0] == "github.com");
        // The filtered-egress default action travels with the policy in the JSON contract.
        assert_eq!(json["network"]["Allowlist"]["default_action"], "Deny");
        // The two transport settings a global layer can make invisibly for a project travel with
        // it too, so a front-end can show what the cage cannot observe about its own egress.
        assert_eq!(json["network"]["Allowlist"]["pool"], true);
        assert_eq!(json["network"]["Allowlist"]["dns_cache_ttl"], 30);
        assert_eq!(json["gui"], "Wayland");
        // The scalar postures' provenance is part of the serialization contract — a value's origin
        // (default/global/project) travels with it.
        assert_eq!(json["network_origin"], "Project");
        assert_eq!(json["gui_origin"], "Global");
        // The GPU posture and its provenance travel with the view too.
        assert_eq!(json["gpu"], true);
        assert_eq!(json["gpu_origin"], "Project");
        // The D-Bus posture and its provenance likewise.
        assert_eq!(json["dbus"], true);
        assert_eq!(json["dbus_origin"], "Project");
        // The forward port list + its origin travel with the view, so a front-end can render
        // the host-loopback forward ports and where they came from.
        assert_eq!(json["forward"][0], 1455);
        assert_eq!(json["forward_origin"], "Global");
        assert_eq!(json["apps"][0]["forward"][0], 1455);
        // An app overlay's allowlist serializes its rules and the built-in set in full, so the
        // JSON form carries what `sbx app <name>` can reach without a `--details` equivalent.
        let app_net = &json["apps"][0]["network"]["Allowlist"];
        assert_eq!(app_net["default_action"], "Deny");
        assert_eq!(app_net["allow"][0], "api.example.com");
        assert_eq!(app_net["deny"][0], "api.example.com/admin");
        assert_eq!(app_net["builtin"][0], "cache.nixos.org");
        // An app overlay's env and binds serialize in full — the overlay's own additions, the same
        // metadata the baseline `env`/`binds` sections carry (no per-entry layer, since the overlay
        // is flattened). The env value is the placeholder, never an injected secret.
        assert_eq!(json["apps"][0]["env"][0]["key"], "DEMO_API_KEY");
        assert_eq!(json["apps"][0]["env"][0]["value"], "placeholder");
        assert_eq!(json["apps"][0]["binds"][0]["path"], "/data/cache");
        assert_eq!(json["apps"][0]["binds"][0]["writable"], false);
        // An app overlay's packages serialize as the full package projection — the backend and
        // trust verdict the baseline `packages` carries — so the JSON form shows an untrusted app
        // package as withheld without a `--details` equivalent.
        assert_eq!(json["apps"][0]["packages"][0]["name"], "demo-tool");
        assert_eq!(json["apps"][0]["packages"][0]["backend"], "mise");
        assert_eq!(json["apps"][0]["packages"][0]["trusted"], true);
        // An app overlay's injected credentials serialize by destination and source — never the
        // value — so the JSON form carries what `sbx app <name>` injects without a `--details` flag.
        let app_secret = &json["apps"][0]["secrets"][0];
        assert_eq!(app_secret["header"], "x-api-key");
        assert_eq!(app_secret["to"], "api.example.com");
        assert_eq!(app_secret["sources"], "env DEMO_API_KEY");
        // An app overlay's own limit overrides serialize as only the fields it tunes — the ceiling
        // here — and an unset field (the throttle) is omitted, so the JSON shows exactly what the
        // app changes, not a misleading default it actually inherits from the baseline.
        let app_limits = &json["apps"][0]["limits"];
        assert_eq!(app_limits["memory_max"], "8G");
        assert_eq!(app_limits["memory_high"], serde_json::Value::Null);
        assert_eq!(app_limits["tasks_max"], serde_json::Value::Null);
    }

    /// A tool of the project's mise file is equipped when the file is trusted and the network can
    /// fetch it, whichever backend it names and whatever else is declared beside it.
    #[test]
    fn a_mise_tool_is_equipped_for_a_trusted_file_with_a_network_alone() {
        use crate::config::MiseConfig;
        for (state, network, want) in [
            (TrustState::Trusted, NetworkPolicy::Shared, true),
            (TrustState::Trusted, NetworkPolicy::Isolated, false),
            (TrustState::Untrusted, NetworkPolicy::Shared, false),
            (TrustState::Changed, NetworkPolicy::Shared, false),
            (TrustState::Untrusted, NetworkPolicy::Isolated, false),
        ] {
            let mut resolved = crate::testutil::resolved_channels(None, None);
            resolved.network = network;
            let mise = MiseConfig {
                name: "mise.toml".into(),
                state,
                files: vec![(
                    "mise.toml".to_string(),
                    b"[tools]\nnode = \"20\"\n\"nix:jq\" = \"1.7\"\n".to_vec(),
                )],
            };
            let view = tools_view(&mise, &resolved);
            let case = format!("{state:?}, {:?}", resolved.network);
            let equipped: Vec<(&str, bool)> = view
                .non_nix
                .iter()
                .map(|tool| (tool.token.as_str(), tool.equipped))
                .collect();
            assert_eq!(equipped, [("node", want)], "{case}");
            let trusted: Vec<bool> = view.nix.iter().map(|tool| tool.trusted).collect();
            assert_eq!(trusted, [state == TrustState::Trusted], "{case}");
        }
    }

    #[test]
    fn a_pinned_deb_hash_surfaces_keyed_by_the_url_locator() {
        use crate::config::Package;
        // A deb package's locator is its URL; the merged pin map keys deb hashes by that URL, so the
        // same locator-keyed lookup that serves flake serves deb (disjoint key spaces, one map).
        let url = "https://e/app-linux-amd64.deb";
        let pins = BTreeMap::from([(url.to_string(), "jBGtMS5l".to_string())]);
        let deb = Package {
            name: "app".into(),
            backend: Backend::Deb(url.into()),
            state: TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        };
        assert_eq!(deb.backend.locator(), url);
        assert_eq!(
            package_view(&deb, &pins).pinned_rev.as_deref(),
            Some("jBGtMS5l")
        );
        assert_eq!(package_view(&deb, &BTreeMap::new()).pinned_rev, None);
    }

    /// A `flake:` package's pinned revision surfaces in its view, looked up by the package locator
    /// — and a floating package (no lock entry) shows none. The lookup key is the declared
    /// reference, which is byte-identical to the locator; asserting that here guards the silent
    /// miss the projection would otherwise hide if the two ever diverged. Covers both the baseline
    /// `packages:` line and an app's compact package list, since a profile may declare its flake
    /// package in an app overlay rather than the baseline.
    #[test]
    fn a_pinned_flake_revision_surfaces_keyed_by_the_locator() {
        use crate::config::{AppHomeScope, Package, ResolvedApp};

        let reference = "github:example/pinned-tool#default";
        let rev = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        let pins = BTreeMap::from([(reference.to_string(), rev.to_string())]);

        let flake = Package {
            name: "pinned-tool".into(),
            backend: Backend::Flake(reference.into()),
            state: TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        };
        // The key the upgrade/launch path writes is the package locator, so a view that looks up by
        // locator hits it. This equality is what makes the lookup work; pin it against drift.
        assert_eq!(flake.backend.locator(), reference);

        // Baseline projection: a pinned package shows the rev; the same package with an empty lock
        // floats (`None`), so "no rev" reads as "not pinned", never ambiguous.
        assert_eq!(package_view(&flake, &pins).pinned_rev.as_deref(), Some(rev));
        assert_eq!(package_view(&flake, &BTreeMap::new()).pinned_rev, None);

        // A non-flake package never carries a rev, whether or not pins exist.
        let nixpkg = Package {
            name: "jq".into(),
            backend: Backend::Nix("jq".into()),
            state: TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        };
        assert_eq!(package_view(&nixpkg, &pins).pinned_rev, None);

        // App projection: the compact list carries the same pin, keyed identically.
        let app = ResolvedApp {
            contract: None,
            accepts_fresh_releases: Default::default(),
            provisions: Vec::new(),
            open: Default::default(),
            service: Default::default(),
            fs: Default::default(),
            fs_origin: crate::config::Provenance::Default,
            notify: None,
            notify_origin: Default::default(),
            ssh_agent_confirm: false,
            ssh_agent_origin: Default::default(),
            ssh_agent: Vec::new(),
            cmd: vec!["pinned-tool".into()],
            home_scope: AppHomeScope::Global,
            env: vec![],
            binds: vec![],
            bind_sources: vec![],
            packages: vec![flake],
            network: None,
            gui: None,
            proc: None,
            proc_origin: Default::default(),
            gpu: None,
            allow_insecure_http: None,
            audio: None,
            dbus: None,
            limits: Default::default(),
            forward: vec![],
            secrets: vec![],
            tasks: vec![],
            default_methods: crate::allowlist::Methods::Unspecified,
            cmd_origin: Default::default(),
            network_origin: Default::default(),
            gui_origin: Default::default(),
            gpu_origin: Default::default(),
            allow_insecure_http_origin: Default::default(),
            audio_origin: Default::default(),
            dbus_origin: Default::default(),
            forward_origin: Default::default(),
            limits_origin: Default::default(),
            seccomp: Default::default(),
            seccomp_origin: Default::default(),
            devices: Vec::new(),
            devices_origin: Default::default(),
            home_scope_origin: None,
            warnings: vec![],
            left_out: Default::default(),
            refusals: Vec::new(),
        };
        let launched = credentials_of("");
        let view = app_view("demo-app", &app, &launched, &pins);
        assert_eq!(view.packages[0].name, "pinned-tool");
        assert_eq!(view.packages[0].pinned_rev.as_deref(), Some(rev));
    }

    /// A minimal HTTP-header credential, for the secret-posture agreement below.
    fn a_header_secret() -> crate::config::HeaderSecret {
        crate::config::HeaderSecret {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            name: "api.example.com".into(),
            description: None,
            sources: vec![crate::config::SecretSource::Env("TOKEN".into())],
            to: crate::allowlist::Rule {
                kind: crate::allowlist::RuleKind::Host(
                    "api.example.com".into(),
                    crate::allowlist::Ports::Any,
                ),
                methods: crate::allowlist::Methods::Any,
                layer: crate::allowlist::Layer::L7,
                group: None,
                builtin: false,
            },
            header: "Authorization".into(),
            shape: crate::config::HeaderShape::new("Bearer ", false),
            signer: None,
            optional: false,
        }
    }

    /// The detail view lists the credentials the launch injects, the app's own among them and the
    /// others as inherited: one of the baseline that a signed credential of the app's shares any
    /// header with is replaced, whichever header the signer's manifest lists first.
    #[test]
    fn a_signed_app_credential_shadows_a_baseline_one_it_shares_any_header_with() {
        let signer = |sets: &[&str]| crate::plugins::signer::SignerPlugin {
            name: "sigv4".to_string(),
            dir: std::path::PathBuf::from("/data/plugins/sigv4"),
            exec: std::path::PathBuf::from("/data/plugins/sigv4/sign"),
            sandbox: Default::default(),
            signer: crate::plugins::signer::SignerSpec {
                sets_headers: sets.iter().map(|s| (*s).to_string()).collect(),
                sees_headers: Vec::new(),
                reads_secret: false,
                body_digest: None,
            },
            version: None,
            description: None,
            host: Default::default(),
        };
        let mut resolved = credentials_of("network = \"deny\"\n[app.demo]\ncmd = [\"demo\"]\n");
        let baseline = a_header_secret();
        assert_eq!(baseline.header, "Authorization");
        resolved.declared_secrets = vec![baseline.clone()];
        resolved.secrets = vec![baseline.clone()];
        for (sets, inherited) in [
            (["X-Amz-Date", "Authorization"], 0),
            (["X-Amz-Date", "X-Amz-Content-Sha256"], 1),
        ] {
            let mut signed = a_header_secret();
            signed.header = "X-Amz-Date".to_string();
            signed.signer = Some(Box::new(signer(&sets)));
            resolved.apps.get_mut("demo").unwrap().secrets = vec![signed];
            assert_eq!(credentials_shown(&resolved, ""), (1, inherited), "{sets:?}");
        }
    }

    fn credentials_of(text: &str) -> Resolved {
        let cfg = crate::config::schema::parse(text.as_bytes()).unwrap();
        crate::config::resolve(cfg, None, &Default::default())
    }

    /// The detail view of `demo` under the one-shot override `over`, applied for `cwd`, beside the
    /// configuration that launch builds.
    fn detail_of_demo(
        resolved: &Resolved,
        over: &str,
        cwd: Option<&Path>,
    ) -> (AppDetailView, Resolved) {
        let merged = launched_config(resolved, &resolved.apps["demo"], None);
        let mut launched = merged.clone();
        let raw = crate::config::schema::parse(over.as_bytes()).unwrap();
        launched
            .apply_override(crate::config::overrides::Override::for_test(raw), cwd)
            .expect("the override applies");
        let detail = app_detail_view(
            Path::new("/proj"),
            "demo",
            &resolved.apps["demo"],
            &merged,
            &launched,
            &BTreeMap::new(),
        );
        (detail, launched)
    }

    /// What no app declares is told by the view of each app, tagged as the app's launch gets it:
    /// `Inherited` from the layer that set it, `Override` from a one-shot value, `Default` when
    /// nobody did. Told nowhere there, the document would read as complete without it.
    #[test]
    fn a_setting_no_app_declares_is_told_by_the_view_of_each_app() {
        let cfg = |text: &str| crate::config::schema::parse(text.as_bytes()).unwrap();
        let load = |global: &str, project: &str| {
            let project = Some((cfg(project), TrustState::Trusted));
            crate::config::resolve(cfg(global), project, &Default::default())
        };
        let app = "network = \"deny\"\n[app.demo]\ncmd = [\"demo\"]\n";
        let set = "timezone = \"Europe/Paris\"\n\
             [distro]\nfrom = \"oci:docker.io/library/debian:12\"\n\
             run = [\"apt-get update\"]\nauth = \"env://REGISTRY_TOKEN\"\n\
             [redact]\nmin_len = 12\n[observe]\nrecord = true\n\
             [plugin.vault]\nenv = { VAULT_ADDR = \"https://vault.example.com\" }\n\
             programs = { vault = \"nix:vault\" }\n";
        let shared = "[network]\nmode = \"deny\"\nstats = false\n[app.demo]\ncmd = [\"demo\"]\n\
             [apps]\nshare_install_pools = true\nread_project_pool = false\n";

        let mut resolved = load(set, shared);
        resolved.brokers = vec![crate::config::BrokerBinding {
            name: "demo-agent".into(),
            socket: crate::config::BrokerTarget::Unix("/run/demo/agent.sock".into()),
            allow: vec!["sign".into()],
            secret: vec![],
            host: Default::default(),
            origin: crate::config::Provenance::Global,
        }];
        let told = detail_of_demo(&resolved, "", None).0.baseline;
        let from = ProvenanceView::Inherited;
        assert_eq!(
            told.distro.as_deref(),
            Some("oci:docker.io/library/debian:12")
        );
        assert_eq!(told.distro_run, ["apt-get update"]);
        assert_eq!(told.distro_auth.as_deref(), Some("env REGISTRY_TOKEN"));
        assert_eq!((&*told.timezone, told.redact_min_len), ("Europe/Paris", 12));
        assert!(told.observe_record && !told.egress_stats);
        assert!(told.apps_share_install_pools && !told.apps_read_project_pool);
        let origins = [
            told.distro_origin,
            told.timezone_origin,
            told.redact_min_len_origin,
            told.observe_record_origin,
            told.egress_stats_origin,
            told.apps_share_install_pools_origin,
            told.apps_read_project_pool_origin,
            told.brokers[0].origin,
        ];
        assert_eq!(origins, [from; 8]);
        assert_eq!(told.plugins.len(), 1);
        assert_eq!(
            told.plugins[0].env,
            ["VAULT_ADDR=https://vault.example.com"]
        );
        assert_eq!(told.plugins[0].programs, ["vault=nix:vault"]);

        let over = "timezone = \"Asia/Tokyo\"\n[redact]\nmin_len = 20\n";
        let told = detail_of_demo(&resolved, over, None).0.baseline;
        assert_eq!((&*told.timezone, told.redact_min_len), ("Asia/Tokyo", 20));
        let origins = [told.timezone_origin, told.redact_min_len_origin];
        assert_eq!(origins, [ProvenanceView::Override; 2]);
        assert_eq!(told.distro_origin, from);

        let told = detail_of_demo(&load("", app), "", None).0.baseline;
        assert_eq!(
            (told.distro, &*told.timezone),
            (None, sandbox::DEFAULT_ZONE)
        );
        let origins = [
            told.distro_origin,
            told.timezone_origin,
            told.redact_min_len_origin,
            told.observe_record_origin,
            told.egress_stats_origin,
            told.apps_share_install_pools_origin,
            told.apps_read_project_pool_origin,
        ];
        assert_eq!(origins, [ProvenanceView::Default; 7]);
    }

    /// The keys of [`BaselineView`] stand among those of the app's document, as they stand among
    /// those of the directory's: a reader asks both for `timezone` at the same place.
    #[test]
    fn an_apps_document_carries_the_shared_settings_among_its_own_keys() {
        let keys = serde_json::to_value(BaselineView::untouched()).unwrap();
        let cfg = crate::config::schema::parse(b"[app.demo]\ncmd = [\"demo\"]\n").unwrap();
        let resolved = crate::config::resolve(cfg, None, &Default::default());
        let app = serde_json::to_value(detail_of_demo(&resolved, "", None).0).unwrap();
        for (key, value) in keys.as_object().unwrap() {
            assert_eq!(app.get(key), Some(value), "{key}");
        }
    }

    /// The package of an untrusted project's app that a trusted one of the baseline keeps the place
    /// of is not the app's: the view counts the baseline's as inherited, and lists the app's others.
    #[test]
    fn a_package_an_untrusted_app_may_not_replace_is_the_baselines() {
        let cfg = |text: &str| crate::config::schema::parse(text.as_bytes()).unwrap();
        for (state, own) in [
            (TrustState::Untrusted, vec![("fd", "fd")]),
            (TrustState::Trusted, vec![("jq", "gojq"), ("fd", "fd")]),
        ] {
            let project = cfg("[app.demo]\ncmd = [\"demo\"]\n\
                 [app.demo.packages]\nfd = \"nix:fd\"\njq = \"nix:gojq\"\n");
            let resolved = crate::config::resolve(
                cfg("[packages]\njq = \"nix:jq\"\n"),
                Some((project, state)),
                &Default::default(),
            );
            let (detail, launched) = detail_of_demo(&resolved, "", None);
            let listed = detail.packages.iter();
            let listed: Vec<_> = listed.map(|p| (&*p.name, &*p.locator)).collect();
            assert_eq!(listed, own, "{state:?}");
            let shown = detail.packages.len() + detail.packages_inherited;
            assert_eq!(shown, launched.packages.len(), "{state:?}");
        }
    }

    /// How many credentials the detail view of `demo` lists as its own, and how many as inherited,
    /// under the one-shot override `over`: together, those the launch injects.
    fn credentials_shown(resolved: &Resolved, over: &str) -> (usize, usize) {
        let (detail, launched) = detail_of_demo(resolved, over, None);
        let shown = (detail.secrets.len(), detail.secrets_inherited);
        assert_eq!(shown.0 + shown.1, launched.secrets.len());
        shown
    }

    /// A credential a faulty one was written to replace is sent by nobody, so the detail view lists
    /// it nowhere: a baseline one under the app's, and either of them under a one-shot override's.
    #[test]
    fn a_credential_a_faulty_one_was_to_replace_is_not_shown() {
        let secret = |at: &str, lines: &str| {
            format!("[{at}.\"h.test\"]\nfrom = \"env://K\"\ntype = \"raw\"\n{lines}")
        };
        let (key, other) = ("header = \"X-Key\"\n", "header = \"X-Other\"\n");
        let faulty = format!("{key}by = \"gh\"\n");
        for (own, over, shown) in [
            (key, "", (1, 0)),
            (other, "", (1, 1)),
            (&faulty, "", (0, 0)),
            (key, key, (1, 0)),
            (key, &faulty, (0, 0)),
            (other, key, (2, 0)),
            (other, &faulty, (1, 0)),
        ] {
            let resolved = credentials_of(&format!(
                "network = \"deny\"\n{}[app.demo]\ncmd = [\"demo\"]\n{}",
                secret("secret", key),
                secret("app.demo.secret", own)
            ));
            let over = match over {
                "" => String::new(),
                over => secret("secret", over).replace("K\"", "O\""),
            };
            assert_eq!(credentials_shown(&resolved, &over), shown, "{own} {over}");
        }
    }

    /// The operations an app declares are shown with that app: the roster has its own, the detail
    /// view tells them from the baseline's it inherits, and an operation of the app's in place of a
    /// baseline one of that name is the app's.
    #[test]
    fn the_operations_an_app_declares_are_shown_with_it() {
        let resolved = credentials_of(
            "[task.lint]\ncmd = [\"base\"]\n[task.build]\ncmd = [\"base\"]\n\
             [app.demo]\ncmd = [\"demo\"]\n\
             [app.demo.task.build]\ncmd = [\"app\"]\n\
             [app.demo.task.sync]\ncmd = [\"app\"]\n",
        );
        let named = |tasks: &[TaskView]| -> Vec<(String, String)> {
            let mut named: Vec<_> = tasks
                .iter()
                .map(|t| (t.name.clone(), t.origin.clone()))
                .collect();
            named.sort();
            named
        };
        let own = [
            ("build".to_string(), "app:demo".to_string()),
            ("sync".to_string(), "app:demo".to_string()),
        ];
        let (detail, launched) = detail_of_demo(&resolved, "", None);
        assert_eq!(named(&detail.tasks), own);
        assert_eq!(detail.tasks_inherited, 1);
        assert_eq!(
            detail.tasks.len() + detail.tasks_inherited,
            launched.tasks.len()
        );
        let roster = app_view("demo", &resolved.apps["demo"], &launched, &BTreeMap::new());
        assert_eq!(named(&roster.tasks), own);
    }

    /// The roster carries every setting the overlay makes of its own, and nothing for one it leaves
    /// to the baseline.
    #[test]
    fn the_roster_carries_the_settings_an_app_makes() {
        let resolved = credentials_of(
            "[packages]\namp = \"nix:hello\"\n\
             [app.demo]\ncmd = [\"demo\"]\naccepts_fresh_releases = [\"amp\"]\n\
             [app.demo.proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n\
             [app.demo.notify]\nmode = \"always\"\n\
             [app.demo.fs]\nscan = [\"id_*\"]\nscan_max_kb = 64\ngit_writable = true\n\
             [app.demo.ssh_agent]\nconfirm = true\n\
             [app.quiet]\ncmd = [\"quiet\"]\n",
        );
        let shown = |name: &str| {
            let app = &resolved.apps[name];
            let launched = launched_config(&resolved, app, None);
            app_view(name, app, &launched, &BTreeMap::new())
        };
        let demo = shown("demo");
        assert_eq!(demo.notes, Vec::<String>::new());
        let proc = demo.proc.expect("the app set one");
        assert_eq!(
            (&*proc.mode, &*proc.deny),
            ("enforce", &["curl".to_string()][..])
        );
        let notify = demo.notify.expect("the app set one");
        assert!(notify.events.iter().all(|(_, mode)| mode == "always"));
        assert_eq!(demo.fs_scan_max_kb, Some(64));
        assert_eq!(demo.fs_git_writable, Some(true));
        assert!(demo.ssh_agent_confirm);
        assert_eq!(demo.accepts_fresh_releases, ["amp"]);

        let quiet = shown("quiet");
        assert!(quiet.proc.is_none() && quiet.notify.is_none());
        assert_eq!((quiet.fs_scan_max_kb, quiet.fs_git_writable), (None, None));
        assert!(!quiet.ssh_agent_confirm && quiet.accepts_fresh_releases.is_empty());
    }

    /// The programs a credential is kept to are part of what it is: each listing says them, with
    /// what the others get.
    #[test]
    fn a_credential_kept_to_programs_names_them() {
        let shown = |lines: &str| {
            let resolved = credentials_of(&format!(
                "network = \"deny\"\n[secret.\"h.test\"]\nfrom = \"env://K\"\ntype = \"raw\"\n\
                 header = \"X-Key\"\n{lines}"
            ));
            let view = secret_views(&resolved.secrets, &resolved.secrets).remove(0);
            assert_eq!(
                view.by_other,
                if lines.contains("deny") {
                    "deny"
                } else {
                    "bare"
                }
            );
            view.detail()
        };
        let any = shown("");
        assert!(!any.contains("only for"), "{any}");
        assert_eq!(
            shown("by = [\"gh\", \"git\"]\n"),
            format!("{any}, only for gh, git (other programs go without it)")
        );
        assert_eq!(
            shown("by = [\"gh\"]\nby_other = \"deny\"\n"),
            format!("{any}, only for gh (other programs are refused)")
        );
    }

    /// An override that opens a filtering network brings back the credentials the app's own network
    /// cleared. They are the layers' and not the override's, so the view lists the app's untagged
    /// and counts the baseline's, and tags the one the override declares.
    #[test]
    fn the_credentials_an_override_brings_back_stay_those_of_their_layer() {
        let secret = |at: &str, header: &str| {
            format!(
                "[{at}.\"h.test\"]\nfrom = \"env://K\"\ntype = \"raw\"\nheader = \"{header}\"\n"
            )
        };
        let resolved = credentials_of(&format!(
            "network = \"deny\"\n{}[app.demo]\ncmd = [\"demo\"]\nnetwork = \"shared\"\n{}",
            secret("secret", "X-Base"),
            secret("app.demo.secret", "X-Own")
        ));
        let (closed, _) = detail_of_demo(&resolved, "", None);
        assert_eq!((closed.secrets.len(), closed.secrets_inherited), (0, 0));

        let over = format!("network = \"deny\"\n{}", secret("secret", "X-Over"));
        let (detail, launched) = detail_of_demo(&resolved, &over, None);
        let listed: Vec<_> = detail
            .secrets
            .iter()
            .map(|s| (&*s.header, s.layer))
            .collect();
        assert_eq!(
            listed,
            [("X-Own", None), ("X-Over", Some(ProvenanceView::Override))]
        );
        assert_eq!(detail.secrets_inherited, 1);
        assert_eq!(launched.secrets.len(), 3);
    }

    /// A launch applies a one-shot override after the app's overlay, so the detail view reports the
    /// override's value, tagged `override`, for a field the app set as well as for one it inherits,
    /// and what it reports matches the configuration that launch builds.
    #[test]
    fn the_detail_view_reports_an_override_over_the_apps_own_field_as_the_launch_applies_it() {
        let cfg = |text: &str| crate::config::schema::parse(text.as_bytes()).unwrap();
        let resolved = crate::config::resolve(
            cfg("audio = false\n\
                 [app.demo]\n\
                 cmd = [\"demo\"]\n\
                 gpu = true\n\
                 dbus = true\n\
                 [app.demo.limits]\n\
                 tasks_max = \"8192\"\n\
                 memory_max = \"8G\"\n\
                 [app.demo.network]\n\
                 mode = \"deny\"\n\
                 allow = [\"api.example.com\"]\n"),
            None,
            &Default::default(),
        );
        let over = "gpu = false\n\
                    audio = true\n\
                    [limits]\n\
                    tasks_max = \"512\"\n\
                    [network]\n\
                    mode = \"deny\"\n\
                    allow = [\"other.example.com\"]\n";
        let (detail, launched) = detail_of_demo(&resolved, over, None);

        assert!(
            !launched.gpu && !detail.gpu,
            "the app set gpu, the override closed it"
        );
        assert!(matches!(detail.gpu_origin, ProvenanceView::Override));
        assert!(launched.audio && detail.audio, "inherited, then overridden");
        assert!(matches!(detail.audio_origin, ProvenanceView::Override));
        assert!(
            launched.dbus && detail.dbus,
            "the override left the app's own value"
        );
        assert!(matches!(detail.dbus_origin, ProvenanceView::Global));
        assert_eq!(detail.limits.tasks_max.value, launched.limits.tasks_max().0);
        assert_eq!(detail.limits.tasks_max.value, "512");
        assert!(matches!(
            detail.limits.tasks_max.origin,
            ProvenanceView::Override
        ));
        assert_eq!(
            detail.limits.memory_max.value,
            launched.limits.memory_max().0
        );
        assert!(matches!(
            detail.limits.memory_max.origin,
            ProvenanceView::Global
        ));
        // The override's network replaces the app's after its read-by-default verbs were applied,
        // so its rules carry no such narrowing.
        assert_eq!(
            serde_json::to_value(&detail.network).unwrap(),
            serde_json::to_value(network_view(&launched.network)).unwrap()
        );
        assert!(matches!(detail.network_origin, ProvenanceView::Override));
    }

    /// The collections too are those the launch builds, an override's entry in place of the app's
    /// own: each entry the view lists or counts is one of the launch, under the value it has there,
    /// and those the override set or replaced are tagged, apart from the app's own.
    #[test]
    fn the_detail_view_lists_the_entries_an_override_sets_as_the_launch_holds_them() {
        let dirs: Vec<_> = (0..4).map(|_| crate::testutil::TmpDir::new()).collect();
        let at = |i: usize| dirs[i].path().canonicalize().unwrap().display().to_string();
        let resolved = credentials_of(&format!(
            "network = \"deny\"\nforward = [9090]\nbinds = [\"{base}\", \"{shared}\"]\n\
             [env]\nKEPT = \"base\"\nBASE = \"base\"\n\
             [packages]\njq = \"nix:jq\"\nfd = \"nix:fd\"\n\
             [open]\nweb = [\"base\"]\n\
             [app.demo]\ncmd = [\"demo\"]\nforward = [9119]\nbinds = [\"{shared}\", \"{own}\"]\n\
             [app.demo.env]\nOWN = \"app\"\nTAKEN = \"app\"\n\
             [app.demo.packages]\nrg = \"nix:ripgrep\"\nbat = \"nix:bat\"\n\
             [app.demo.open]\nmail = [\"app\"]\n\
             [app.demo.service.side]\ncmd = [\"app\"]\n\
             [app.demo.service.still]\ncmd = [\"app\"]\n",
            base = at(0),
            shared = at(1),
            own = at(2),
        ));
        let over = format!(
            "forward = [\"9200:9119\"]\nbinds = [{{ path = \"{own}\", mode = \"rw\" }}, \"{new}\"]\n\
             [env]\nTAKEN = \"over\"\nBASE = \"over\"\nNEW = \"over\"\n\
             [packages]\nbat = \"nix:bat-extras\"\nfd = \"nix:fd-find\"\n\
             [open]\nmail = [\"over\"]\n\
             [service.side]\ncmd = [\"over\"]\n\
             [seccomp]\nallow = [\"ptrace\"]\n\
             [fs]\ndeny = [\"closed\"]\n",
            own = at(2),
            new = at(3),
        );
        let (detail, launched) = detail_of_demo(&resolved, &over, Some(Path::new("/proj")));

        let over = Some(ProvenanceView::Override);
        let env: Vec<_> = detail
            .env
            .iter()
            .map(|e| (&*e.key, &*e.value, e.layer))
            .collect();
        assert_eq!(
            env,
            [
                ("OWN", "app", None),
                ("BASE", "over", over),
                ("TAKEN", "over", over),
                ("NEW", "over", over),
            ]
        );
        assert_eq!(detail.env_inherited, 1);
        let binds: Vec<_> = detail
            .binds
            .iter()
            .map(|b| (b.path.clone(), b.writable, b.layer))
            .collect();
        assert_eq!(
            binds,
            [
                (at(1), false, None),
                (at(2), true, over),
                (at(3), false, over)
            ]
        );
        assert_eq!(detail.binds_inherited, 1);
        let packages: Vec<_> = detail
            .packages
            .iter()
            .map(|p| (&*p.name, &*p.locator, p.layer))
            .collect();
        assert_eq!(
            packages,
            [
                ("rg", "ripgrep", None),
                ("fd", "fd-find", over),
                ("bat", "bat-extras", over)
            ]
        );
        assert_eq!(detail.packages_inherited, 1);
        for (shown, inherited, of_launch) in [
            (env.len(), detail.env_inherited, launched.env.len()),
            (binds.len(), detail.binds_inherited, launched.binds.len()),
            (
                packages.len(),
                detail.packages_inherited,
                launched.packages.len(),
            ),
        ] {
            assert_eq!(shown + inherited, of_launch);
        }

        assert_eq!(detail.forward, launched.forward);
        assert_eq!(
            detail.forward,
            [
                ForwardPort::same(9090),
                ForwardPort {
                    host: 9200,
                    cage: 9119
                }
            ]
        );
        assert_eq!(detail.forward_origin, ProvenanceView::Override);
        let open: Vec<_> = detail
            .open
            .iter()
            .map(|o| (&*o.scheme, &*o.cmd, o.layer))
            .collect();
        assert_eq!(open, [("mail", "over", over), ("web", "base", None)]);
        let service: Vec<_> = detail
            .service
            .iter()
            .map(|s| (&*s.name, &*s.cmd, s.layer))
            .collect();
        assert_eq!(service, [("side", "over", over), ("still", "app", None)]);
        assert_eq!(detail.seccomp, ["ptrace"]);
        assert_eq!(detail.seccomp_origin, ProvenanceView::Override);
        assert_eq!(detail.fs_deny, ["closed"]);
        assert_eq!(detail.fs_origin, ProvenanceView::Override);
    }

    /// What the view of an app says beside its values is what the launch of that app says: under an
    /// override that replaces its network, the settings named are those the app's carried, and what
    /// the app's own resolution dropped stays among its notes.
    #[test]
    fn the_detail_view_says_of_an_override_what_the_launch_says() {
        let resolved = credentials_of(
            "[network]\nmode = \"deny\"\nca_roots = false\n\
             [app.demo]\ncmd = [\"demo\"]\nforward = [0]\n\
             [app.demo.network]\nmode = \"deny\"\nca_roots = true\ncapture = \"headers\"\n",
        );
        let (detail, launched) = detail_of_demo(&resolved, "network = \"deny\"\n", None);
        let said: Vec<&String> = detail
            .warnings
            .iter()
            .filter(|w| w.contains("replaces the layer below"))
            .collect();
        assert!(
            matches!(&said[..], [one] if one.contains("`capture`") && !one.contains("`ca_roots`")),
            "{:?}",
            detail.warnings
        );
        assert_eq!(detail.notes, resolved.apps["demo"].warnings);
        assert!(!detail.notes.is_empty());
        assert_eq!(
            detail.notes.len() + detail.warnings.len(),
            launched.warnings.len()
        );
    }

    /// An override's posture is made from the one it replaces: a `[proc]` or `[network]` table with
    /// no `mode` keeps the mode below it, a `[notify]` mode keeps `repeat_after`. At launch what it
    /// replaces is the app's, so the detail view shows what the override made of the app's
    /// posture, not of the baseline's.
    #[test]
    fn the_detail_view_builds_an_override_on_the_apps_own_posture() {
        let cfg = |text: &str| crate::config::schema::parse(text.as_bytes()).unwrap();
        let resolved = crate::config::resolve(
            cfg("[app.demo]\n\
                 cmd = [\"demo\"]\n\
                 [app.demo.proc]\n\
                 mode = \"enforce\"\n\
                 deny = [\"curl\"]\n\
                 [app.demo.notify]\n\
                 mode = \"once\"\n\
                 repeat_after = \"5m\"\n\
                 [app.demo.network]\n\
                 mode = \"ask\"\n\
                 allow = [\"api.example.com\"]\n"),
            None,
            &Default::default(),
        );
        let over = "[proc]\n\
                    deny = [\"ssh\"]\n\
                    [notify]\n\
                    mode = \"always\"\n\
                    [network]\n\
                    allow = [\"other.example.com\"]\n";
        let (detail, launched) = detail_of_demo(&resolved, over, None);

        assert_eq!(detail.proc.mode, launched.proc.mode.as_str());
        assert_eq!(
            detail.proc.mode, "enforce",
            "a mode-less table keeps the app's mode"
        );
        assert_eq!(detail.proc.deny, ["ssh"]);
        assert_eq!(
            detail.notify.repeat_after,
            notify_view(&launched.notify).repeat_after
        );
        assert_eq!(
            detail.notify.repeat_after, "5m",
            "the app's spacing survives a mode"
        );
        assert_eq!(
            serde_json::to_value(&detail.network).unwrap(),
            serde_json::to_value(network_view(&launched.network)).unwrap()
        );
        assert!(matches!(
            detail.network,
            NetworkView::Allowlist {
                default_action: NetDefaultView::Ask,
                ..
            }
        ));
    }

    /// `app_detail_view` reads every value off the configuration `merge_app` produces, and the
    /// scalars are compared here with the object they are read from. What it works out itself is
    /// the part of a collection an app inherits, so the counts of binds and credentials must agree
    /// with the merge: a drift would make `config show --app` misreport what the app launches with.
    #[test]
    fn the_detail_views_effective_scalars_agree_with_merge_app() {
        use crate::config::{AppHomeScope, GuiPolicy, Provenance, ResolvedApp};
        // A baseline credential the app inherits — and that the app's narrowed network drops, the
        // residual this pins: the detail view's secret count must equal merge_app's.
        let baseline = Resolved {
            apps_share_install_pools: false,
            apps_share_install_pools_origin: Default::default(),
            apps_read_project_pool: false,
            apps_read_project_pool_origin: Default::default(),
            apps_network: Default::default(),
            apps_network_origin: Default::default(),
            distro_run: Vec::new(),
            accepts_fresh_releases: Default::default(),
            timezone: None,
            timezone_origin: Provenance::Default,
            distro: None,
            distro_auth: None,
            distro_origin: Provenance::Default,
            plugin: Default::default(),
            net_groups: Default::default(),
            brokers: Vec::new(),
            fs: Default::default(),
            fs_origin: crate::config::Provenance::Default,
            notify: Default::default(),
            notify_origin: Default::default(),
            ssh_agent_confirm: false,
            ssh_agent_confirm_origin: Default::default(),
            env: vec![],
            env_layer: Default::default(),
            tasks: vec![],
            // One bind the app shadows by path (with a different mode), one it inherits unchanged.
            binds: vec![
                crate::config::Bind {
                    path: std::path::PathBuf::from("/shared"),
                    writable: false,
                },
                crate::config::Bind {
                    path: std::path::PathBuf::from("/base-only"),
                    writable: false,
                },
            ],
            bind_layer: Default::default(),
            bind_sources: vec![],
            packages: vec![],
            open: Default::default(),
            service: Default::default(),
            provisions: Default::default(),
            nixpkgs_global: None,
            mise_engine: None,
            nixpkgs_project: None,
            nixpkgs_override: None,
            mise: None,
            mise_ignored: Vec::new(),
            mise_files: Vec::new(),
            network: NetworkPolicy::Shared,
            network_origin: Provenance::Default,
            egress_stats: true,
            egress_stats_origin: Default::default(),
            redact_min_len: crate::sandbox::redact::MIN_LEN_DEFAULT,
            redact_min_len_origin: Default::default(),
            observe_record: false,
            observe_record_origin: Default::default(),
            gui: GuiPolicy::Wayland,
            gui_origin: Provenance::Global,
            gpu: false,
            allow_insecure_http: false,
            audio: false,
            dbus: false,
            gpu_origin: Provenance::Default,
            allow_insecure_http_origin: Provenance::Default,
            audio_origin: Provenance::Default,
            dbus_origin: Provenance::Default,
            forward: vec![ForwardPort::same(9090)],
            forward_origin: Provenance::Global,
            proc: Default::default(),
            proc_origin: Default::default(),
            limits: sandbox::cgroup::Limits {
                memory_high: Some("50%".into()),
                memory_max: None,
                tasks_max: None,
            },
            limits_origin: Default::default(),
            secrets: vec![a_header_secret()],
            seccomp: Default::default(),
            seccomp_origin: Default::default(),
            devices: Vec::new(),
            devices_origin: Default::default(),
            ssh_agent: vec![],
            ssh_agent_origin: Default::default(),
            declared_secrets: vec![a_header_secret()],
            apps: Default::default(),
            warnings: vec![],
            refusals: Vec::new(),
        };
        // The app overrides the network and the task cap, leaves the GUI and the throttle alone.
        let app = ResolvedApp {
            contract: None,
            accepts_fresh_releases: Default::default(),
            provisions: Vec::new(),
            open: Default::default(),
            service: Default::default(),
            fs: Default::default(),
            fs_origin: crate::config::Provenance::Default,
            notify: None,
            notify_origin: Default::default(),
            ssh_agent_confirm: false,
            ssh_agent_origin: Default::default(),
            ssh_agent: Vec::new(),
            cmd: vec!["demo".into()],
            home_scope: AppHomeScope::Global,
            env: vec![],
            bind_sources: vec![],
            // Shadows the baseline `/shared` (read-write) and adds a new `/app-only`.
            binds: vec![
                crate::config::Bind {
                    path: std::path::PathBuf::from("/shared"),
                    writable: true,
                },
                crate::config::Bind {
                    path: std::path::PathBuf::from("/app-only"),
                    writable: true,
                },
            ],
            packages: vec![],
            network: Some(NetworkPolicy::Isolated),
            gui: None,
            gpu: None,
            allow_insecure_http: None,
            audio: None,
            dbus: None,
            limits: sandbox::cgroup::Limits {
                memory_high: None,
                memory_max: None,
                tasks_max: Some("99".into()),
            },
            // The app adds its own port; the baseline's 9090 must survive the union.
            forward: vec![ForwardPort::same(1455)],
            secrets: vec![],
            tasks: vec![],
            proc: None,
            proc_origin: Default::default(),
            default_methods: crate::allowlist::Methods::Unspecified,
            cmd_origin: Provenance::Global,
            network_origin: Provenance::Global,
            gui_origin: Provenance::Default,
            gpu_origin: Provenance::Default,
            allow_insecure_http_origin: Provenance::Default,
            audio_origin: Provenance::Default,
            dbus_origin: Provenance::Default,
            forward_origin: Provenance::Global,
            limits_origin: crate::config::LimitsOrigin {
                memory_high: Provenance::Default,
                memory_max: Provenance::Default,
                tasks_max: Provenance::Global,
            },
            seccomp: Default::default(),
            seccomp_origin: Default::default(),
            devices: Vec::new(),
            devices_origin: Default::default(),
            home_scope_origin: None,
            warnings: vec![],
            left_out: Default::default(),
            refusals: Vec::new(),
        };

        let mut merged = baseline.clone();
        merged.merge_app(app.clone());
        let detail = app_detail_view(
            std::path::Path::new("/proj"),
            "demo",
            &app,
            &merged,
            &merged,
            &BTreeMap::new(),
        );

        // Network (the app overrode it) and GUI (the app inherited it) must both equal what the
        // merge launches; comparing the projected forms keeps it independent of the policy types.
        assert_eq!(
            serde_json::to_value(&detail.network).unwrap(),
            serde_json::to_value(network_view(&merged.network)).unwrap(),
            "effective network must match merge_app"
        );
        assert_eq!(
            matches!(merged.gui, GuiPolicy::Wayland),
            matches!(detail.gui, GuiView::Wayland),
            "effective GUI must match merge_app"
        );
        // Every limit field's effective value must equal merge_app's, override or inherited.
        assert_eq!(
            detail.limits.memory_high.value,
            merged.limits.memory_high().0
        );
        assert_eq!(detail.limits.memory_max.value, merged.limits.memory_max().0);
        assert_eq!(detail.limits.tasks_max.value, merged.limits.tasks_max().0);

        // Effective forward must equal merge_app's union — the app's own 1455 plus the inherited
        // baseline 9090, sorted — so the detail view never misreports the forwarded ports.
        assert_eq!(
            detail.forward, merged.forward,
            "effective forward must match merge_app"
        );
        assert_eq!(
            merged.forward,
            vec![ForwardPort::same(1455), ForwardPort::same(9090)],
            "the union keeps both ports"
        );

        // Credentials must agree with merge_app too: the app narrowed the network to `none`, so
        // merge_app's posture check clears the inherited secret — and the detail view, mirroring it,
        // must report zero (own + inherited), not the over-count of the unenforced baseline.
        assert_eq!(
            merged.secrets.len(),
            0,
            "merge_app drops the inherited secret"
        );
        assert_eq!(
            detail.secrets.len() + detail.secrets_inherited,
            merged.secrets.len(),
            "effective credential count must match merge_app"
        );

        // Binds must agree too: the app's own binds plus the count it inherits must equal the
        // path-keyed union merge_app mounts — so `binds_inherited` cannot drift from the launch. The
        // app shadows `/shared` and adds `/app-only`; only `/base-only` is inherited.
        assert_eq!(detail.binds.len(), 2, "the app lists its own two binds");
        assert_eq!(
            detail.binds_inherited, 1,
            "only the un-shadowed baseline bind is inherited"
        );
        assert_eq!(
            detail.binds.len() + detail.binds_inherited,
            merged.binds.len(),
            "effective bind count must match merge_app's path-keyed union"
        );
    }
}

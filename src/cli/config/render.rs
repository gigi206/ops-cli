//! The baseline `sbx config show` document.
//!
//! One renderer per section, then [`render_config`], whose body is the ordered sequence of section
//! calls and whose order is load-bearing. Pure: no process, no filesystem, no diagnostics — a
//! resolved view in, a string out — so a section can be asserted on its own without a launch.

use crate::{config, style};
use crate::{net_mode_word, short_rev};

use super::format::{
    bind_mode_tag, capture_line, channel_text, fresh_releases_line, opt_provenance_tag,
    package_line, provenance_parts, provenance_tag, service_line, visible_list,
    websocket_secret_line, write_net_posture_head, write_net_transport, write_notify,
    write_package_table, write_tasks,
};

/// The layered environment, after the trust gate. Shown even when empty: a reader looking for a
/// variable they set needs to see that nothing carries it.
///
/// The key and the value are written as [`crate::diag::visible`] writes them: nothing validates what
/// a value holds, and an escape sequence in one (`E1 = "v\u{1b}[2K…"`) would erase the lines above
/// it, which on this surface say where each setting comes from. Nothing is cut. `--json` and
/// `sbx config get` keep the bytes: one is a document for a machine, the other is the value itself.
fn env_section(env: &[config::view::EnvVar], pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    if env.is_empty() {
        let _ = writeln!(o, "  {h}env:{r}   {dim}(none){r}");
    } else {
        let _ = writeln!(o, "  {h}env:{r}");
        for e in env {
            let _ = writeln!(
                o,
                "    {n}{}{r}={}{}",
                crate::diag::visible(&e.key),
                crate::diag::visible(&e.value),
                opt_provenance_tag(e.layer, pal)
            );
        }
    }
    o
}

/// The host paths bound into the cage, read-only or read-write, after the trust gate.
fn binds_section(binds: &[config::view::BindView], pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    if binds.is_empty() {
        let _ = writeln!(o, "  {h}binds:{r} {dim}(none){r}");
    } else {
        let _ = writeln!(o, "  {h}binds:{r}");
        for b in binds {
            let _ = writeln!(
                o,
                "    {n}{}{r}{}{}",
                b.path,
                bind_mode_tag(b.writable, pal),
                opt_provenance_tag(b.layer, pal)
            );
        }
    }
    o
}

/// What a URI opens with, by scheme. Listed rather than counted, and shown even when empty: the
/// empty state is the informative one here, since a cage with no handler opens nothing and a reader
/// chasing a sign-in that goes nowhere is looking for exactly this line.
fn open_section(open: &[config::view::OpenView], pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    if open.is_empty() {
        let _ = writeln!(
            o,
            "  {h}open:{r} {dim}(none — a URI is printed, not opened){r}"
        );
    } else {
        let _ = writeln!(o, "  {h}open:{r}");
        for e in open {
            let _ = writeln!(
                o,
                "    {n}{}://{r} {} {dim}({}){r}{}",
                e.scheme,
                e.cmd,
                e.mode,
                opt_provenance_tag(e.layer, pal)
            );
        }
    }
    o
}

/// The auxiliary processes the cage starts before its command. Listed, never counted, and only when
/// there are any: this section exists so a second process running beside the app is a line someone
/// can read rather than a `nohup` buried in a shell script.
fn service_section(service: &[config::view::ServiceView], pal: &style::Palette) -> Option<String> {
    use std::fmt::Write as _;
    if service.is_empty() {
        return None;
    }
    let (h, r) = (pal.head, pal.reset);
    let mut o = String::new();
    let _ = writeln!(o, "  {h}service:{r}");
    for s in service {
        let tag = opt_provenance_tag(s.layer, pal);
        let _ = writeln!(o, "{}{tag}", service_line(s, pal, "    "));
    }
    Some(o)
}

/// Declared tools, each with its backend and trust verdict — the launcher's decision, shown without
/// realising anything (no nix, no network).
fn packages_section(
    packages: &[config::view::PackageView],
    pal: &style::Palette,
    details: bool,
) -> String {
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    if packages.is_empty() {
        let _ = writeln!(o, "  {h}packages:{r} {dim}(none){r}");
    } else {
        let _ = writeln!(o, "  {h}packages:{r}");
        for p in packages {
            let tag = opt_provenance_tag(p.layer, pal);
            let _ = writeln!(o, "{}{tag}", package_line(p, pal, "    "));
            if details {
                write_package_table(&mut o, p, pal, "    ");
            }
        }
    }
    o
}

/// The project's mise file and whether it would be honored — a tool source gated like `packages`,
/// reported as presence + verdict (no mise run). Trusted is green (it applies); withheld is yellow.
fn mise_section(mise: Option<&config::view::MiseView>, pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, n, ok, warn, dim, r) = (pal.head, pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    let mut o = String::new();
    match mise {
        None => {
            let _ = writeln!(o, "  {h}mise:{r}  {dim}(none){r}");
        }
        Some(m) if m.trusted => {
            let _ = writeln!(o, "  {h}mise:{r}  {n}{}{r} {ok}(trusted){r}", m.name);
        }
        Some(m) => {
            let _ = writeln!(
                o,
                "  {h}mise:{r}  {n}{}{r} {warn}(withheld: {}){r}",
                m.name,
                m.withheld_reason.as_deref().unwrap_or_default()
            );
        }
    }
    o
}

/// The tools that mise file declares — parsed only. Every tool waits on the file's trust, `mise`'s
/// verdict; a non-`nix:` tool is then equipped in-cage unless `network = "none"` prevents the
/// fetch; a malformed `nix:` token is shown so it is not silently absent, and so is a mise file
/// that cannot be read, whose tools are unknown rather than none.
fn tools_section(
    tools: &config::view::ToolsView,
    mise: Option<&config::view::MiseView>,
    pal: &style::Palette,
) -> Option<String> {
    use std::fmt::Write as _;
    if tools.is_empty() {
        return None;
    }
    let (h, n, warn, dim, r) = (pal.head, pal.name, pal.warn, pal.dim, pal.reset);
    let mut o = String::new();
    let _ = writeln!(o, "  {h}tools:{r}");
    for t in &tools.nix {
        match &t.withheld_reason {
            Some(reason) => {
                let _ = writeln!(
                    o,
                    "    {n}nix:{}{r} = {}  {warn}(withheld: {reason}){r}",
                    t.pkg, t.version
                );
            }
            None => {
                let _ = writeln!(o, "    {n}nix:{}{r} = {}", t.pkg, t.version);
            }
        }
    }
    let withheld = mise.and_then(|m| m.withheld_reason.as_deref());
    for t in &tools.non_nix {
        if let Some(reason) = withheld {
            let _ = writeln!(
                o,
                "    {n}{}{r} = {}  {warn}(withheld: {reason}){r}",
                t.token, t.version
            );
        } else if t.equipped {
            let _ = writeln!(
                o,
                "    {n}{}{r} = {}  {dim}(equipped in-cage via mise){r}",
                t.token, t.version
            );
        } else {
            let _ = writeln!(
                o,
                "    {n}{}{r} = {}  {}",
                t.token,
                t.version,
                style::paint_spans(
                    &format!("{warn}(needs network — not equipped under `network = \"none\"`){r}"),
                    pal.code,
                    pal.warn,
                    pal
                )
            );
        }
    }
    for token in &tools.malformed {
        let _ = writeln!(o, "    {token}  {warn}(ignored: malformed nix: token){r}");
    }
    for file in &tools.unparsed {
        let _ = writeln!(
            o,
            "    {file}  {warn}(cannot be read as a mise file: what it declares is unknown){r}"
        );
    }
    Some(o)
}

/// The nixpkgs source the tools resolve against and its locked revision, then the mise engine's own
/// channel — shown so the engine's decoupling from the base channel is visible. Routed through the
/// launch's own channel decision; an unlocked source omits the revision.
///
/// A declared distribution userland joins them, since it is the same question one layer down:
/// where the programs in the cage come from. It is printed only when a layer named one, so the
/// section stays two lines for a cage on the hermetic nix userland.
fn channels_section(view: &config::view::ConfigView, pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, r) = (pal.head, pal.reset);
    let mut o = String::new();
    let _ = writeln!(o, "  {h}nixpkgs:{r} {}", channel_text(&view.nixpkgs, pal));
    let _ = writeln!(o, "  {h}engine:{r} {}", channel_text(&view.engine, pal));
    o.extend(distro_section(&view.baseline, pal));
    o
}

/// The declared distribution userland, with the commands that derive it from its image. Nothing
/// when no layer named one.
pub(super) fn distro_section(
    view: &config::view::BaselineView,
    pal: &style::Palette,
) -> Option<String> {
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let distro = view.distro.as_ref()?;
    // The credential's *source*, never its value: this is printed to a terminal and serialised to
    // JSON, and a config view that could leak a password would make `sbx config show` a thing you
    // cannot paste into a bug report.
    let auth = match &view.distro_auth {
        Some(source) => format!("  ({source} auth)"),
        None => String::new(),
    };
    let tag = provenance_tag(view.distro_origin, pal);
    let mut o = format!("  {h}distro:{r} {distro}{tag}{auth}\n");
    for command in &view.distro_run {
        let _ = writeln!(o, "    {dim}run:{r} {command}");
    }
    Some(o)
}

/// The process/exec posture — shown only when the lens is on, so an unenforced config stays
/// uncluttered. `--details` lists the allow/deny exec-target rules.
fn proc_section(
    view: &config::view::ConfigView,
    pal: &style::Palette,
    details: bool,
) -> Option<String> {
    use std::fmt::Write as _;
    if view.proc.mode == "off" {
        return None;
    }
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    let p = &view.proc;
    let _ = writeln!(
        o,
        "  {h}proc:{r} {} {dim}({} allow, {} deny){r}{}",
        p.mode,
        p.allow.len(),
        p.deny.len(),
        provenance_tag(view.proc_origin, pal)
    );
    if details {
        write_proc_rules(&mut o, p, "      ", pal);
    }
    Some(o)
}

/// The exec rules of a policy, one per line, indented by `indent`.
pub(super) fn write_proc_rules(
    o: &mut String,
    proc: &config::view::ProcView,
    indent: &str,
    pal: &style::Palette,
) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    for rule in &proc.allow {
        let _ = writeln!(o, "{indent}{dim}allow{r} {rule}");
    }
    for rule in &proc.deny {
        let _ = writeln!(o, "{indent}{dim}deny{r}  {rule}");
    }
}

/// The notifications. Summarised as one mode when every event shares it (the common case,
/// including the default), and spelled out per event only when they differ — a row that reads
/// `notify: once` says everything there is to say, while five identical lines would be noise. `off`
/// for everything is shown too, unlike the postures below: silence is exactly the state a reader
/// wondering "why was I not told" needs to see.
fn notify_section(view: &config::view::ConfigView, pal: &style::Palette) -> String {
    let mut o = String::new();
    let (h, r) = (pal.head, pal.reset);
    write_notify(
        &mut o,
        &view.notify,
        (&format!("  {h}notify:{r} "), "      "),
        &provenance_tag(view.notify_origin, pal),
        pal,
    );
    o
}

/// The line of a setting nobody changed says the same of every directory, so the view of one prints
/// it only once a layer spoke, whichever way it did.
fn once_set(origin: config::view::ProvenanceView, line: impl FnOnce() -> String) -> Option<String> {
    (origin != config::view::ProvenanceView::Default).then(line)
}

/// The zone the cage's clock reads in. Every cage has one, the built-in one when no layer named
/// any.
pub(super) fn timezone_line(view: &config::view::BaselineView, pal: &style::Palette) -> String {
    let (h, r) = (pal.head, pal.reset);
    let tag = provenance_tag(view.timezone_origin, pal);
    format!("  {h}timezone:{r} {}{tag}\n", view.timezone)
}

/// Whose hardware an opened `gpu` covers, and by which driver.
const GPU_COVERS: &str = "mesa: Intel/AMD/nouveau; NVIDIA through the host's own driver";

/// One of the two mise install pools a project opens to its apps, as `[apps]` names it.
pub(super) struct Pool {
    name: &'static str,
    /// What an app of the project may do once it is open.
    opens: &'static str,
    opened: bool,
    pub(super) origin: config::view::ProvenanceView,
}

impl Pool {
    pub(super) fn line(&self, pal: &style::Palette) -> String {
        let (h, dim, r) = (pal.head, pal.dim, pal.reset);
        let state = match self.opened {
            true => format!("enabled {dim}(each app may run a tool {}){r}", self.opens),
            false => "disabled".to_string(),
        };
        let tag = provenance_tag(self.origin, pal);
        format!("  {h}[apps] {}:{r} {state}{tag}\n", self.name)
    }
}

/// The two [`Pool`]s of `view`.
pub(super) fn pools(view: &config::view::BaselineView) -> [Pool; 2] {
    [
        Pool {
            name: "share_install_pools",
            opens: "another app in this project installed",
            opened: view.apps_share_install_pools,
            origin: view.apps_share_install_pools_origin,
        },
        Pool {
            name: "read_project_pool",
            opens: "this project's `sbx run` installed",
            opened: view.apps_read_project_pool,
            origin: view.apps_read_project_pool_origin,
        },
    ]
}

/// The desktop holes, each shown only when opened so a config that opened none stays uncluttered:
/// GUI (with the compositor caveat on `wayland`, and what `offscreen` supplies since it exposes
/// nothing), GPU, audio, and the in-cage D-Bus portal.
fn desktop_sections(view: &config::view::ConfigView, pal: &style::Palette) -> Option<String> {
    use config::view::GuiView;
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    match view.gui {
        GuiView::Wayland => {
            let _ = writeln!(
                o,
                "  {h}gui:{r} wayland {dim}(exposure depends on your compositor){r}{}",
                provenance_tag(view.gui_origin, pal)
            );
        }
        GuiView::Offscreen => {
            let _ = writeln!(
                o,
                "  {h}gui:{r} offscreen {dim}(fonts + proxy CA, no display){r}{}",
                provenance_tag(view.gui_origin, pal)
            );
        }
        GuiView::None => {}
    }
    if view.gpu {
        let _ = writeln!(
            o,
            "  {h}gpu:{r} enabled {dim}({GPU_COVERS}){r}{}",
            provenance_tag(view.gpu_origin, pal)
        );
    }
    // Only when it is on. Off is the default and says nothing; on is a posture the reader has to
    // be able to see without opening three files, since it is what stands between a package source
    // and anyone on the network path.
    if view.allow_insecure_http {
        let _ = writeln!(
            o,
            "  {h}allow_insecure_http:{r} enabled {dim}(package sources may be fetched over \
             plaintext http){r}{}",
            provenance_tag(view.allow_insecure_http_origin, pal)
        );
    }
    // Only when it is on, like the switch above and for the same reason: off says nothing, on is a
    // posture a reader auditing the project has to be able to see. What it opens is narrow but
    // real, so it is named here rather than left to the packages page.
    for pool in pools(&view.baseline).iter().filter(|pool| pool.opened) {
        o.push_str(&pool.line(pal));
    }
    if !view.apps_network.is_empty() {
        let _ = writeln!(
            o,
            "  {h}[apps.network]:{r} {dim}(added to every app's own rules; not to `sbx run`){r}{}",
            provenance_tag(view.apps_network_origin, pal)
        );
        for entry in &view.apps_network {
            let _ = writeln!(o, "    {entry}");
        }
    }
    if view.audio {
        let _ = writeln!(
            o,
            "  {h}audio:{r} enabled {dim}(microphone + playback via PulseAudio){r}{}",
            provenance_tag(view.audio_origin, pal)
        );
    }
    if view.dbus {
        let _ = writeln!(
            o,
            "  {h}dbus:{r} in-cage portal {dim}(file chooser + theme + notifications){r}{}",
            provenance_tag(view.dbus_origin, pal)
        );
    }
    (!o.is_empty()).then_some(o)
}

/// Inbound loopback forward ports — shown only when a layer declared any. Each port is bound on the
/// host's `127.0.0.1` and bridged into the cage at the same port (an OAuth `localhost:<port>`
/// callback, or a cage-run dev server).
fn forward_section(view: &config::view::ConfigView, pal: &style::Palette) -> Option<String> {
    use std::fmt::Write as _;
    if view.forward.is_empty() {
        return None;
    }
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    let ports = view
        .forward
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        o,
        "  {h}forward:{r} {ports} {dim}(host loopback → cage loopback){r}{}",
        provenance_tag(view.forward_origin, pal)
    );
    Some(o)
}

/// Resource limits — shown only when a config `[limits]` override customizes one, so a
/// default-profile config stays uncluttered (the effective defaults are in `sbx doctor`). When
/// shown, each of the three fields carries its own provenance: the overridden ones name their
/// layer, the untouched ones read `(default)`, so the line tells exactly which limits were tuned.
fn limits_section(view: &config::view::ConfigView, pal: &style::Palette) -> Option<String> {
    use config::view::LimitView;
    use std::fmt::Write as _;
    let (h, r) = (pal.head, pal.reset);
    let l = &view.limits;
    let overridden = |v: &LimitView| v.origin != config::view::ProvenanceView::Default;
    if !(overridden(&l.memory_high) || overridden(&l.memory_max) || overridden(&l.tasks_max)) {
        return None;
    }
    let cell = |name: &str, v: &LimitView| {
        let (label, span) = provenance_parts(v.origin, pal);
        format!("{name}={} {span}({label}){r}", v.value)
    };
    let mut o = String::new();
    let _ = writeln!(
        o,
        "  {h}limits:{r} {}, {}, {}",
        cell("MemoryHigh", &l.memory_high),
        cell("MemoryMax", &l.memory_max),
        cell("TasksMax", &l.tasks_max),
    );
    Some(o)
}

/// The grants that widen the cage beyond its defaults, each shown only when a trusted layer made
/// it: a seccomp denylist relaxation, a host device node, the `[fs]` masks, and the ssh-agent keys.
/// The entries read as written, since that is what a reader edits; what each covers is settled at
/// launch and reported there.
fn grants_section(view: &config::view::ConfigView, pal: &style::Palette) -> Option<String> {
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    if !view.seccomp.is_empty() {
        let _ = writeln!(
            o,
            "  {h}seccomp allow:{r} {} {dim}(syscalls re-permitted in the cage){r}{}",
            view.seccomp.join(", "),
            provenance_tag(view.seccomp_origin, pal)
        );
    }
    if !view.devices.is_empty() {
        let _ = writeln!(
            o,
            "  {h}devices:{r} {} {dim}(host device nodes exposed in the cage){r}{}",
            view.devices.join(", "),
            provenance_tag(view.devices_origin, pal)
        );
    }
    if !view.fs_deny.is_empty() {
        let _ = writeln!(
            o,
            "  {h}fs deny:{r} {} {dim}(closed to the cage; the name stays visible){r}{}",
            visible_list(&view.fs_deny),
            provenance_tag(view.fs_origin, pal)
        );
    }
    if !view.fs_scan.is_empty() {
        // The ceiling rides the same line: a refusal rests on how far the scan read, so a reader
        // asking which shapes are closed is asking that at the same time.
        let ceiling = match view.fs_scan_max_kb {
            Some(kb) => format!("first {kb} KiB of each file"),
            None => "built-in ceiling".to_string(),
        };
        let _ = writeln!(
            o,
            "  {h}fs scan:{r} {} {dim}(content closed at every open; {ceiling}){r}{}",
            visible_list(&view.fs_scan),
            provenance_tag(view.fs_origin, pal)
        );
    }
    if !view.fs_readonly.is_empty() {
        let _ = writeln!(
            o,
            "  {h}fs readonly:{r} {} {dim}(readable in the cage, not writable){r}{}",
            visible_list(&view.fs_readonly),
            provenance_tag(view.fs_origin, pal)
        );
    }
    // Only the opening is shown: the read-only default is every cage's, and a line saying so on
    // each view would be noise about the one state nobody chose.
    if view.fs_git_writable {
        let _ = writeln!(
            o,
            "  {h}fs git:{r} writable {dim}(`.git/hooks/` and `.git/config`; the cage may install a \
             hook your next git command runs){r}{}",
            provenance_tag(view.fs_origin, pal)
        );
    }
    if !view.ssh_agent.is_empty() {
        let _ = writeln!(
            o,
            "  {h}ssh-agent:{r} {} {dim}({}){r}{}",
            view.ssh_agent.join(", "),
            if view.ssh_agent_confirm {
                "keys the cage may sign with, each signature confirmed on your desktop"
            } else {
                "keys the cage may sign with"
            },
            provenance_tag(view.ssh_agent_origin, pal)
        );
        // The prompt merges by its own rule (any layer may add it, none remove it), so the layer
        // that asked for it need not be the one that granted the keys; it is named when it differs.
        if view.ssh_agent_confirm && view.ssh_agent_confirm_origin != view.ssh_agent_origin {
            let _ = writeln!(
                o,
                "    {dim}confirmation asked for by:{r}{}",
                provenance_tag(view.ssh_agent_confirm_origin, pal)
            );
        }
    }
    (!o.is_empty()).then_some(o)
}

/// Broker plugins — shown only when one is bound. The **socket** leads each line: it is the whole of
/// what is exposed, and a reader auditing a broker is auditing that path. The policy follows, and
/// its provenance tag is the policy's — the socket is always the global config's, which is what
/// makes the tag readable rather than ambiguous.
pub(super) fn brokers_section(
    brokers: &[config::view::BrokerView],
    pal: &style::Palette,
) -> Option<String> {
    use std::fmt::Write as _;
    if brokers.is_empty() {
        return None;
    }
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    for b in brokers {
        let _ = writeln!(
            o,
            "  {h}broker:{r} {} {dim}→{r} {} {dim}({}){r}{}",
            b.socket,
            b.name,
            if b.allow.is_empty() {
                "brokered by this plugin, no policy entries".to_string()
            } else {
                format!("brokered by this plugin: {}", b.allow.join(", "))
            },
            provenance_tag(b.origin, pal)
        );
        // The credential, by locator. On its own line rather than folded into the one above: a
        // broker that authenticates on the cage's behalf is the thing an audit stops at.
        if !b.secret.is_empty() {
            let _ = writeln!(
                o,
                "    {dim}places the credential from:{r} {}",
                b.secret.join(", ")
            );
        }
    }
    Some(o)
}

/// The network posture — a security field. `shared` keeps the host network; `none` cuts it off; a
/// filtering posture (`deny`/`allow`/`ask`) routes egress through the proxy — `deny` permits only
/// what is listed (deny wins over allow), plus the always-allowed built-in set so the self-equip
/// allowance is never silent.
///
/// The largest section by far, and the one whose sub-lines carry the most: the tuning knobs under
/// `--details`, the rule lists, the mute and http2 sets, and the egress-stats toggle, which is
/// meaningful only here because the proxy runs only under a filtering posture.
fn network_section(view: &config::view::ConfigView, pal: &style::Palette, details: bool) -> String {
    use config::view::{NetDefaultView, NetworkView};
    use std::fmt::Write as _;
    let (n, warn, dim, r) = (pal.name, pal.warn, pal.dim, pal.reset);
    let mut o = String::new();
    let net_tag = provenance_tag(view.network_origin, pal);
    write_net_posture_head(&mut o, &view.network, &net_tag, details, pal);
    if let NetworkView::Allowlist {
        default_action,
        allow,
        deny,
        mute,
        http2,
        shared_credential,
        reserve,
        builtin,
        ..
    } = &view.network
    {
        match default_action {
            // Allowlist: only the listed (and built-in) hosts reach; everything else is denied.
            NetDefaultView::Deny => {
                if allow.is_empty() {
                    let _ = writeln!(
                        o,
                        "    {dim}allow: (none declared beyond the built-in set){r}"
                    );
                } else {
                    for rule in allow {
                        let _ = writeln!(o, "    allow {n}{rule}{r}");
                    }
                }
                // Deny wins over allow, so the keyword takes the caution hue.
                for rule in deny {
                    let _ = writeln!(o, "    {warn}deny{r}  {n}{rule}{r}");
                }
                let _ = writeln!(
                    o,
                    "    {dim}built-in (always allowed, so self-equip works):{r}"
                );
                for host in builtin {
                    let _ = writeln!(o, "      allow {n}{host}{r}");
                }
                let _ = writeln!(o, "    {dim}(deny wins; an unlisted host is denied){r}");
            }
            // Denylist: every public host reaches except the deny carve-outs; the proxy stays
            // active. The allow rules only relax the SSRF private-host guard here (every public
            // host is already permitted), and the built-in set is moot, so neither is led with.
            NetDefaultView::Allow => {
                let _ = writeln!(o, "    {dim}every public host is reachable except:{r}");
                if deny.is_empty() {
                    let _ = writeln!(o, "    {dim}deny: (none declared){r}");
                } else {
                    for rule in deny {
                        let _ = writeln!(o, "    {warn}deny{r}  {n}{rule}{r}");
                    }
                }
                if !allow.is_empty() {
                    let _ = writeln!(o, "    {dim}allow (private-host exceptions only):{r}");
                    for rule in allow {
                        let _ = writeln!(o, "      allow {n}{rule}{r}");
                    }
                }
            }
            // Ask: an unlisted host parks for a live decision; allow rules still auto-pass and
            // deny rules still auto-fail, so list those (and the built-in set) as pre-decided.
            NetDefaultView::Ask => {
                let _ = writeln!(
                    o,
                    "    {}",
                    style::dim_prose(
                        "an unlisted host parks for a live `sbx net pending` decision; \
                             these are pre-decided:",
                        pal
                    )
                );
                if !allow.is_empty() {
                    let _ = writeln!(o, "    {dim}auto-allow:{r}");
                    for rule in allow {
                        let _ = writeln!(o, "      allow {n}{rule}{r}");
                    }
                }
                for rule in deny {
                    let _ = writeln!(o, "    {warn}deny{r}  {n}{rule}{r}");
                }
                let _ = writeln!(
                    o,
                    "    {dim}built-in (always allowed, so self-equip works):{r}"
                );
                for host in builtin {
                    let _ = writeln!(o, "      allow {n}{host}{r}");
                }
            }
        }
        // Mute (`dontaudit`) rules apply under every filtering posture — they suppress a denied
        // request's log line (never a verdict), so they are surfaced here (dimmed) whenever any
        // are declared, so the suppression is never silent.
        if !mute.is_empty() {
            let _ = writeln!(
                o,
                "    {}",
                style::dim_prose(
                    "mute (refusals kept out of `sbx net logs`; see `--all`):",
                    pal
                )
            );
            for rule in mute {
                let _ = writeln!(o, "      {dim}mute{r}  {n}{rule}{r}");
            }
        }
        // http2 hosts: spoken to as HTTP/2 (gRPC) instead of HTTP/1.1. A transport choice —
        // orthogonal to the verdict (the host is still allow-gated and every stream inspected) —
        // so surfaced under the filtering posture whenever any is declared.
        if !http2.is_empty() {
            let _ = writeln!(
                o,
                "    {dim}http2 (gRPC over HTTP/2; still allow-gated and inspected):{r}"
            );
            for host in http2 {
                let _ = writeln!(o, "      http2 {n}{host}{r}");
            }
        }
        // The host groups a learned credential may travel across. Surfaced because it widens a
        // security guard and an app usually inherits it from a bundle rather than writing it: a
        // reader auditing what a launch granted has to be able to see it here.
        write_shared_credential(&mut o, shared_credential, "    ", pal);
        write_reserve(&mut o, reserve, "    ", pal);
        // The egress-stats toggle is meaningful only under a filtering posture (the proxy runs
        // only then), so it rides the network section. Shown both ways — an audit knob is worth
        // surfacing — naming the reader command when on.
        let _ = writeln!(
            o,
            "    {dim}stats: {}{r}{}",
            stats_state(&view.baseline),
            provenance_tag(view.baseline.egress_stats_origin, pal)
        );
    }

    o
}

/// Whether the proxy counts what it decides, naming the command that reads it when it does.
pub(super) fn stats_state(view: &config::view::BaselineView) -> &'static str {
    match view.egress_stats {
        true => "recording (sbx net stats)",
        false => "off",
    }
}

/// The host groups a credential the cage signs in for may travel across, indented by `indent`, or
/// nothing when there are none. Surfaced because it widens a security guard and an app usually
/// inherits it from a bundle rather than writing it: a reader auditing what a launch granted has to
/// be able to see it.
fn write_shared_credential(
    o: &mut String,
    groups: &[Vec<String>],
    indent: &str,
    pal: &style::Palette,
) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    if groups.is_empty() {
        return;
    }
    let _ = writeln!(
        o,
        "{indent}{dim}shared_credential (one service for a credential the cage signs in for):{r}"
    );
    for group in groups {
        let _ = writeln!(o, "{indent}  {n}{}{r}", group.join(", "));
    }
}

/// The destinations reserved for named programs, indented by `indent`, or nothing when there are
/// none. Each is among the `allow` rules listed above it, where it reads as open to every program;
/// this says which programs it is open to.
pub(super) fn write_reserve(
    o: &mut String,
    reserve: &[config::view::ReserveView],
    indent: &str,
    pal: &style::Palette,
) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    for reserved in reserve {
        let _ = writeln!(
            o,
            "{indent}{dim}reserve{r} {n}{}{r} {dim}for{r} {n}{}{r}",
            reserved.rule,
            reserved.by.join(", ")
        );
    }
}

/// Credentials the egress proxy injects — by destination and source locator, never the value.
fn secrets_section(secrets: &[config::view::SecretView], pal: &style::Palette) -> Option<String> {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    if secrets.is_empty() {
        return None;
    }
    let mut o = String::new();
    let _ = writeln!(
        o,
        "  {h}secrets (injected host-side by the egress proxy):{r}"
    );
    for s in secrets {
        let _ = writeln!(
            o,
            "    {n}{}{r} -> {n}{}{r}  {dim}({}){r}{}",
            s.header,
            s.to,
            s.detail(),
            opt_provenance_tag(s.layer, pal)
        );
    }
    Some(o)
}

/// The redaction floor. It governs credentials the secrets section may not list — a task's, and one
/// the cage obtained for itself — so it gets its own line rather than a note under the secrets.
pub(super) fn redact_line(view: &config::view::BaselineView, pal: &style::Palette) -> String {
    let (h, n, r) = (pal.head, pal.name, pal.reset);
    let (floor, tag) = (
        view.redact_min_len,
        provenance_tag(view.redact_min_len_origin, pal),
    );
    format!("  {h}redact:{r} a secret under {n}{floor}{r} bytes is not scanned for{tag}\n")
}

/// Whether a launch keeps a session record: a standing change to what lands on the owner's disk.
pub(super) fn observe_line(view: &config::view::BaselineView, pal: &style::Palette) -> String {
    let (h, n, r) = (pal.head, pal.name, pal.reset);
    let kept = match view.observe_record {
        true => "kept",
        false => "not kept",
    };
    let tag = provenance_tag(view.observe_record_origin, pal);
    format!("  {h}observe:{r} each lens's session record is {n}{kept}{r} on disk{tag}\n")
}

/// What the host answers to a resolver plugin. Values are shown: a `[plugin.<name>]` table carries
/// configuration, never a credential — a secret is declared in `[secret]`, which
/// [`secrets_section`] prints by locator and never by value.
pub(super) fn plugins_section(
    plugins: &[config::view::PluginView],
    pal: &style::Palette,
) -> Option<String> {
    use std::fmt::Write as _;
    let (h, n, r) = (pal.head, pal.name, pal.reset);
    if plugins.is_empty() {
        return None;
    }
    let mut o = String::new();
    let _ = writeln!(
        o,
        "  {h}plugins (what this host supplies to a resolver):{r}"
    );
    for p in plugins {
        // Two different kinds of answer, kept on their own lines: `env` configures a tool the
        // machine already has, `programs` says where to get one it has not. Running them
        // together would read as one list whose entries mean different things.
        if !p.env.is_empty() {
            let _ = writeln!(o, "    {n}{}{r}  env: {}", p.name, p.env.join(", "));
        }
        if !p.programs.is_empty() {
            let _ = writeln!(
                o,
                "    {n}{}{r}  programs: {} (a fallback; PATH wins)",
                p.name,
                p.programs.join(", ")
            );
        }
    }
    Some(o)
}

/// Declared operations, the static counterpart to `sbx task ls` (which reads a running session):
/// what confirms that a `[task]` block survived validation without launching a session and asking
/// it.
fn tasks_section(tasks: &[config::view::TaskView], pal: &style::Palette) -> Option<String> {
    use std::fmt::Write as _;
    let (h, r) = (pal.head, pal.reset);
    if tasks.is_empty() {
        return None;
    }
    let mut o = String::new();
    let _ = writeln!(o, "  {h}tasks (declared operations a cage may run):{r}");
    write_tasks(&mut o, tasks, "    ", pal);
    Some(o)
}

/// One app's headline row: the command it runs — named by its shape when it carries an inline
/// script — the install steps its bundles put before that command, and where its home is keyed.
fn app_row_command(
    o: &mut String,
    app: &config::view::AppView,
    pal: &style::Palette,
    details: bool,
) {
    use std::fmt::Write as _;
    let (n, warn, dim, r) = (pal.name, pal.warn, pal.dim, pal.reset);
    // A command carrying an inline script is a page of shell, not a value: shown whole it would
    // put thousands of escaped `\x0a` sequences on one line and swallow the fields that follow.
    // The compact roster names its shape instead (`bash -c (62 lines)`) and `--details` prints the
    // display whole, where a reader asking for every value gets it. The script laid out for
    // reading is `sbx config show --app <name>`, one hop away.
    match &app.cmd {
        Some(cmd) => {
            let shown = if details {
                cmd.as_str()
            } else {
                app.cmd_summary.as_deref().unwrap_or(cmd.as_str())
            };
            let _ = writeln!(o, "    {n}{}{r}: {shown}", app.name);
        }
        // No layer declared a command — the app cannot launch, so flag it.
        None => {
            let _ = writeln!(o, "    {n}{}{r}: {warn}(no command){r}", app.name);
        }
    }
    if let Some(contract) = &app.contract {
        let _ = writeln!(o, "      {dim}contract:{r} {contract}");
    }
    // Beside the command, for the reason the per-app view puts it there: an install step is a
    // command that runs inside this cage before `cmd`, so it belongs where a reader looks for
    // what this app executes. `AppView` has carried it all along and this section never read
    // it, so the aggregate listing showed an app's shape with the commands left out.
    if !app.provisions.is_empty() {
        if details {
            let _ = writeln!(o, "      {dim}install:{r}");
            for step in &app.provisions {
                let _ = writeln!(
                    o,
                    "        {n}{}{r}  {dim}(from bundle {}){r}",
                    step.cmd, step.bundle
                );
            }
        } else {
            let _ = writeln!(
                o,
                "      {dim}install:{r} {} step(s) run before cmd",
                app.provisions.len()
            );
        }
    }
    let _ = writeln!(o, "      {dim}home:{r} {}", app.home_scope);
}

/// The environment this overlay adds over the baseline — counted, or spelled out per variable
/// under `--details`.
fn app_row_env(o: &mut String, app: &config::view::AppView, pal: &style::Palette, details: bool) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    // The environment this overlay adds over the baseline — a count by default, each
    // `KEY=value` under `--details`, mirroring the baseline `env` section. The
    // value shown is the one that enters the cage (a placeholder for a credential profile),
    // never the injected secret, which sbx reads host-side and never prints.
    if !app.env.is_empty() {
        if details {
            let _ = writeln!(o, "      {dim}env:{r}");
            for e in &app.env {
                let _ = writeln!(
                    o,
                    "        {n}{}{r}={}",
                    crate::diag::visible(&e.key),
                    crate::diag::visible(&e.value)
                );
            }
        } else {
            let _ = writeln!(o, "      {dim}env:{r} {} set", app.env.len());
        }
    }
}

/// The host binds this overlay adds — counted, or listed by canonical path and mode under
/// `--details`.
fn app_row_binds(o: &mut String, app: &config::view::AppView, pal: &style::Palette, details: bool) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    // The host binds this overlay adds — a security field, so what host paths
    // `sbx app <name>` exposes (and whether read-write) is visible here, the same as the
    // baseline `binds` section. A count by default, each canonical path under `--details`.
    if !app.binds.is_empty() {
        if details {
            let _ = writeln!(o, "      {dim}binds:{r}");
            for b in &app.binds {
                let _ = writeln!(
                    o,
                    "        {n}{}{r}{}",
                    b.path,
                    bind_mode_tag(b.writable, pal)
                );
            }
        } else {
            let _ = writeln!(o, "      {dim}binds:{r} {}", app.binds.len());
        }
    }
}

/// The URI handlers this overlay adds, its bundles folded in.
fn app_row_open(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    // The URI handlers this overlay adds, its bundles' folded in. Listed by default, not
    // counted: a handler is what a sign-in link reaches, which is precisely what
    // distinguishes this app from every other one.
    if !app.open.is_empty() {
        let _ = writeln!(o, "      {dim}open:{r}");
        for e in &app.open {
            let _ = writeln!(
                o,
                "        {n}{}://{r} {} {dim}({}){r}",
                e.scheme, e.cmd, e.mode
            );
        }
    }
}

/// The auxiliary processes this overlay starts beside the app.
fn app_row_service(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    // The auxiliary processes this overlay adds, its bundles' folded in. Listed for the
    // reason the field exists: what else this app starts is part of what it is.
    if !app.service.is_empty() {
        let _ = writeln!(o, "      {dim}service:{r}");
        for s in &app.service {
            let _ = writeln!(o, "{}", service_line(s, pal, "        "));
        }
    }
}

/// The packages this overlay declares — names with their pin and withheld marker, or one full
/// line each under `--details`.
fn app_row_packages(
    o: &mut String,
    app: &config::view::AppView,
    pal: &style::Palette,
    details: bool,
) {
    use std::fmt::Write as _;
    let (warn, dim, r) = (pal.warn, pal.dim, pal.reset);
    // The packages this overlay declares. Compact by default — names with ` @ <rev>` for a
    // pinned `flake:` one and ` (withheld)` for one the trust gate would withhold at launch,
    // so an untrusted app package reads as withheld here without `--details`. `--details`
    // expands to one full line per package (backend, locator, realisation), the same line
    // the baseline `packages` section renders, so the two never drift.
    if !app.packages.is_empty() {
        if details {
            let _ = writeln!(o, "      {dim}packages:{r}");
            for p in &app.packages {
                let _ = writeln!(o, "{}", package_line(p, pal, "        "));
                write_package_table(o, p, pal, "        ");
            }
        } else {
            let pkgs = app
                .packages
                .iter()
                .map(|p| {
                    // A withheld package stands as its name plus the marker — neither its
                    // pin nor its realisation, since it is not built; the same short-circuit
                    // the full `--details` line takes, so the two paths agree.
                    if p.withheld_reason.is_some() {
                        return format!("{} {warn}(withheld){r}", p.name);
                    }
                    match &p.pinned_rev {
                        Some(rev) => format!("{} @ {}", p.name, short_rev(rev)),
                        None => p.name.clone(),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(o, "      {dim}packages:{r} {pkgs}");
        }
    }
}

/// The network posture this overlay sets, and under `--details` the policy beneath it: the
/// rules it may reach by and the built-in hosts every app shares.
fn app_row_network(
    o: &mut String,
    app: &config::view::AppView,
    pal: &style::Palette,
    details: bool,
) {
    use config::view::NetworkView;
    use std::fmt::Write as _;
    let (n, warn, dim, r) = (pal.name, pal.warn, pal.dim, pal.reset);
    // An overlay is a compact summary by default — one line per field; an allowlist shows
    // just its rule counts. `--details` expands that to the individual allow/deny rules
    // and the always-allowed built-in hosts, so what `sbx app <name>` can reach is visible
    // here (the baseline `network` section shows the built-in set only when the *baseline*
    // is an allowlist, which a profile's app-overlay allowlist is not).
    if let Some(net) = &app.network {
        match net {
            NetworkView::Shared => {
                let _ = writeln!(o, "      {dim}network:{r} shared {dim}(host network){r}");
            }
            NetworkView::Isolated => {
                let _ = writeln!(
                    o,
                    "      {dim}network:{r} none {dim}(isolated — no network){r}"
                );
            }
            NetworkView::Allowlist {
                default_action,
                ask_timeout,
                ask_notice,
                allow,
                deny,
                mute,
                http2,
                reserve,
                builtin,
                // Said below, in both forms of the row.
                capture: _,
                capture_max_kb: _,
                websocket_secret: _,
                shared_credential: _,
                // Said by `write_net_transport`.
                pool: _,
                ca_roots: _,
                dns_cache_ttl: _,
                idle_timeout: _,
                max_connections: _,
                body_max_mb: _,
            } if details => {
                let _ = writeln!(
                    o,
                    "      {dim}network:{r} {}",
                    net_mode_word(*default_action)
                );
                if let Some(t) = ask_timeout {
                    let _ = writeln!(o, "        {dim}ask timeout: {t}{r}");
                }
                if matches!(ask_notice, Some(false)) {
                    let _ = writeln!(o, "        {dim}ask notice: off{r}");
                }
                // The row says what the app's own posture is, so a setting at its default is left
                // to the view of that app alone.
                write_net_transport(o, net, "        ", false, pal);
                for rule in allow {
                    let _ = writeln!(o, "        allow {n}{rule}{r}");
                }
                for rule in deny {
                    let _ = writeln!(o, "        {warn}deny{r}  {n}{rule}{r}");
                }
                for rule in mute {
                    let _ = writeln!(o, "        {dim}mute{r}  {n}{rule}{r}");
                }
                for host in http2 {
                    let _ = writeln!(o, "        http2 {n}{host}{r}");
                }
                write_reserve(o, reserve, "        ", pal);
                let _ = writeln!(
                    o,
                    "        {dim}built-in (always allowed, so self-equip works):{r}"
                );
                for host in builtin {
                    let _ = writeln!(o, "          allow {n}{host}{r}");
                }
                let _ = writeln!(o, "        {dim}(deny wins over allow){r}");
            }
            NetworkView::Allowlist {
                default_action,
                allow,
                deny,
                mute,
                http2,
                ..
            } => {
                let mut counts = format!("{} allow, {} deny", allow.len(), deny.len());
                // Named only where there are some: refusals an app keeps out of the log are never
                // left for `--details` to show.
                for (rules, kind) in [(mute, "mute"), (http2, "http2")] {
                    if !rules.is_empty() {
                        let _ = write!(counts, ", {} {kind}", rules.len());
                    }
                }
                let _ = writeln!(
                    o,
                    "      {dim}network:{r} {} {dim}({counts}){r}",
                    net_mode_word(*default_action)
                );
            }
        }
        // Stated in both forms, like the baseline's: what an app captures, and whether a tunnel
        // carrying a secret out is closed, is never left to `--details` or to its detail view. The
        // groups a credential may travel across are listed with the rules.
        if let NetworkView::Allowlist {
            capture,
            capture_max_kb,
            websocket_secret,
            shared_credential,
            ..
        } = net
        {
            if let Some(cap) = capture_line(capture, *capture_max_kb) {
                let _ = writeln!(o, "        {}", style::dim_prose(&cap, pal));
            }
            if let Some(line) = websocket_secret_line(websocket_secret) {
                let _ = writeln!(o, "        {}", style::dim_prose(line, pal));
            }
            if details {
                write_shared_credential(o, shared_credential, "        ", pal);
            }
        }
    }
}

/// The operations this overlay declares, its bundles folded in — counted, or listed under
/// `--details` by what each says it does and which file declared it.
fn app_row_tasks(o: &mut String, app: &config::view::AppView, pal: &style::Palette, details: bool) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    if app.tasks.is_empty() {
        return;
    }
    if details {
        let _ = writeln!(o, "      {dim}tasks:{r}");
        write_tasks(o, &app.tasks, "        ", pal);
    } else {
        let _ = writeln!(o, "      {dim}tasks:{r} {}", app.tasks.len());
    }
}

/// The scalar postures this overlay sets, each silent where it inherits the baseline: process/exec,
/// notifications, display, plaintext fetches, GPU, audio and D-Bus.
fn app_row_postures(
    o: &mut String,
    app: &config::view::AppView,
    pal: &style::Palette,
    details: bool,
) {
    use config::view::GuiView;
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    // `off` is said too: an app that lifts the baseline's policy is what a reader looks for here.
    if let Some(p) = &app.proc {
        let _ = writeln!(
            o,
            "      {dim}proc:{r} {} {dim}({} allow, {} deny){r}",
            p.mode,
            p.allow.len(),
            p.deny.len()
        );
        if details {
            write_proc_rules(o, p, "        ", pal);
        }
    }
    if let Some(notify) = &app.notify {
        let head = format!("      {dim}notify:{r} ");
        write_notify(o, notify, (&head, "        "), "", pal);
    }
    // The GUI posture the overlay sets, matched like the baseline `gui` line: `wayland`
    // carries the same compositor-exposure caveat, so an app that opens a display explains
    // it the same way; an explicit `none` (the app closing a display the baseline may open)
    // stays a bare word — there is nothing to caveat.
    match &app.gui {
        Some(GuiView::Wayland) => {
            let _ = writeln!(
                o,
                "      {dim}gui:{r} wayland {dim}(exposure depends on your compositor){r}"
            );
        }
        Some(GuiView::Offscreen) => {
            let _ = writeln!(
                o,
                "      {dim}gui:{r} offscreen {dim}(fonts + proxy CA, no display){r}"
            );
        }
        Some(GuiView::None) => {
            let _ = writeln!(o, "      {dim}gui:{r} none");
        }
        None => {}
    }
    // The plaintext-fetch posture the overlay sets; `None` inherits the baseline's.
    match app.allow_insecure_http {
        Some(true) => {
            let _ = writeln!(o, "      {dim}allow_insecure_http:{r} enabled");
        }
        Some(false) => {
            let _ = writeln!(o, "      {dim}allow_insecure_http:{r} disabled");
        }
        None => {}
    }
    // The GPU posture the overlay sets (`Some(true)`/`Some(false)`); `None` inherits.
    match app.gpu {
        Some(true) => {
            let _ = writeln!(o, "      {dim}gpu:{r} enabled {dim}({GPU_COVERS}){r}");
        }
        Some(false) => {
            let _ = writeln!(o, "      {dim}gpu:{r} disabled");
        }
        None => {}
    }
    // The audio posture the overlay sets (`Some(true)`/`Some(false)`); `None` inherits.
    match app.audio {
        Some(true) => {
            let _ = writeln!(
                o,
                "      {dim}audio:{r} enabled {dim}(microphone + playback){r}"
            );
        }
        Some(false) => {
            let _ = writeln!(o, "      {dim}audio:{r} disabled");
        }
        None => {}
    }
    // The D-Bus posture the overlay sets; `None` inherits.
    match app.dbus {
        Some(true) => {
            let _ = writeln!(
                o,
                "      {dim}dbus:{r} in-cage portal {dim}(file chooser + theme + notifications){r}"
            );
        }
        Some(false) => {
            let _ = writeln!(o, "      {dim}dbus:{r} disabled");
        }
        None => {}
    }
}

/// The cgroup limits this overlay overrides — only the cells it tunes, never the effective set.
fn app_row_limits(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    // The cgroup limits this overlay overrides — only the fields it tunes, since an app
    // does not carry the full effective set (an unset field inherits the baseline, shown in
    // `sbx doctor`). Mirrors the baseline `limits:` line but lists the app's own overrides.
    if let Some(limits) = &app.limits {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = &limits.memory_high {
            parts.push(format!("MemoryHigh={v}"));
        }
        if let Some(v) = &limits.memory_max {
            parts.push(format!("MemoryMax={v}"));
        }
        if let Some(v) = &limits.tasks_max {
            parts.push(format!("TasksMax={v}"));
        }
        let _ = writeln!(o, "      {dim}limits:{r} {}", parts.join(", "));
    }
}

/// The three grants this overlay adds of its own, not the baseline-merged set: the inbound
/// loopback forwards, the seccomp relaxation, and the host device nodes.
fn app_row_grants(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    // The host loopback ports this overlay adds (its own, not the baseline-merged set). A
    // compact list under the app's roster entry; the effective set is in `config show --app`.
    if !app.forward.is_empty() {
        let ports = app
            .forward
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(o, "      {dim}forward:{r} {ports} (host loopback → cage)");
    }
    // The seccomp relaxation this overlay adds (its own allow tokens, not the merged set).
    if !app.seccomp.is_empty() {
        let _ = writeln!(o, "      {dim}seccomp allow:{r} {}", app.seccomp.join(", "));
    }
    // The host device grant this overlay adds (its own `/dev/` paths, not the merged set).
    if !app.devices.is_empty() {
        let _ = writeln!(o, "      {dim}devices:{r} {}", app.devices.join(", "));
    }
}

/// The filesystem masks this overlay adds of its own — closed outright, closed at the content
/// level, readable but not writable — and whether it opens the git pair.
fn app_row_fs(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    if !app.fs_deny.is_empty() {
        let _ = writeln!(o, "      {dim}fs deny:{r} {}", visible_list(&app.fs_deny));
    }
    // A ceiling of the overlay's applies to the baseline's shapes too, so it is said on its own
    // when the overlay scans for none.
    if !app.fs_scan.is_empty() || app.fs_scan_max_kb.is_some() {
        let ceiling = app
            .fs_scan_max_kb
            .map(|kb| format!("{dim}(first {kb} KiB of each file){r}"));
        let shapes = (!app.fs_scan.is_empty()).then(|| visible_list(&app.fs_scan));
        let said: Vec<_> = shapes.into_iter().chain(ceiling).collect();
        let _ = writeln!(o, "      {dim}fs scan:{r} {}", said.join(" "));
    }
    if !app.fs_readonly.is_empty() {
        let _ = writeln!(
            o,
            "      {dim}fs readonly:{r} {}",
            visible_list(&app.fs_readonly)
        );
    }
    if let Some(writable) = app.fs_git_writable {
        let said = if writable { "writable" } else { "read-only" };
        let _ = writeln!(
            o,
            "      {dim}fs git:{r} {said} {dim}(`.git/hooks/` and `.git/config`){r}"
        );
    }
}

/// The ssh-agent keys this overlay grants of its own.
fn app_row_ssh_agent(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    // The ssh-agent keys this overlay grants (its own entries, not the merged set) — the
    // whole point of the per-app field is that one app may sign where another may not, so a
    // listing that folded it into the baseline would hide exactly what it is for.
    // The prompt is said without a key too: it holds for the ones the baseline grants.
    if !app.ssh_agent.is_empty() || app.ssh_agent_confirm {
        let keys = (!app.ssh_agent.is_empty()).then(|| app.ssh_agent.join(", "));
        let confirm = app
            .ssh_agent_confirm
            .then(|| format!("{dim}(each signature confirmed on your desktop){r}"));
        let said: Vec<_> = keys.into_iter().chain(confirm).collect();
        let _ = writeln!(o, "      {dim}ssh-agent:{r} {}", said.join(" "));
    }
}

/// The credentials this overlay injects — counted, or listed by destination, shape and source
/// under `--details`. Never a value: sbx reads those host-side and prints none of them.
fn app_row_secrets(
    o: &mut String,
    app: &config::view::AppView,
    pal: &style::Palette,
    details: bool,
) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    // The credentials this overlay injects (its own `[secret]` sections, gated; the merge
    // unions them with the baseline only for the launch) — a count by default, expanded
    // under `--details` to each by destination and source, the same metadata the baseline
    // section shows. Never the value; sbx reads that host-side.
    if !app.secrets.is_empty() {
        if details {
            let _ = writeln!(o, "      {dim}secrets (injected host-side):{r}");
            for s in &app.secrets {
                let _ = writeln!(
                    o,
                    "        {n}{}{r} -> {n}{}{r}  {dim}({}){r}",
                    s.header,
                    s.to,
                    s.detail()
                );
            }
        } else {
            let _ = writeln!(
                o,
                "      {dim}secrets:{r} {} injected host-side",
                app.secrets.len()
            );
        }
    }
}

/// What this overlay's own resolution dropped or ignored, one note per line.
fn app_row_notes(o: &mut String, app: &config::view::AppView, pal: &style::Palette) {
    use std::fmt::Write as _;
    let (warn, r) = (pal.warn, pal.reset);
    for note in &app.notes {
        let _ = writeln!(o, "      {warn}note: {note}{r}");
    }
}

/// Named application profiles, each a gated overlay over the baseline: the command it runs (named
/// by its shape when it carries an inline script), what its overlay adds, and its own
/// dropped-field notes (so `sbx app <name>` holds no surprises).
///
/// Security fields appear only when their source was trusted, exactly as at launch.
///
/// One app's entry is a block per field group, each written by a helper above and called in reading
/// order, so this loop body is the table of contents of one row.
fn apps_section(
    apps: &[config::view::AppView],
    pal: &style::Palette,
    details: bool,
) -> Option<String> {
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    if apps.is_empty() {
        return None;
    }
    let mut o = String::new();
    let _ = writeln!(o, "  {h}apps:{r}");
    for app in apps {
        app_row_command(&mut o, app, pal, details);
        app_row_env(&mut o, app, pal, details);
        app_row_binds(&mut o, app, pal, details);
        app_row_open(&mut o, app, pal);
        app_row_service(&mut o, app, pal);
        app_row_tasks(&mut o, app, pal, details);
        app_row_packages(&mut o, app, pal, details);
        if let Some(fresh) = fresh_releases_line(&app.accepts_fresh_releases, pal) {
            let _ = writeln!(o, "      {dim}accepts_fresh_releases:{r} {fresh}");
        }
        app_row_network(&mut o, app, pal, details);
        app_row_postures(&mut o, app, pal, details);
        app_row_limits(&mut o, app, pal);
        app_row_grants(&mut o, app, pal);
        app_row_fs(&mut o, app, pal);
        app_row_ssh_agent(&mut o, app, pal);
        app_row_secrets(&mut o, app, pal, details);
        app_row_notes(&mut o, app, pal);
    }
    Some(o)
}

/// Render the resolved configuration for display — a pure presenter over [`config::view`]. It
/// adds only color and layout, so the management core stays presentation-agnostic and a future
/// front-end can render the same model differently. Every color span is empty under a
/// non-terminal, so captured output is byte-for-byte the plain text the integration tests pin.
///
/// It prints from [`super::terminal::config_view`]'s copy, so no value a config chose reaches the
/// terminal as anything but text.
pub(super) fn render_config(
    view: &config::view::ConfigView,
    pal: &style::Palette,
    details: bool,
) -> String {
    use std::fmt::Write as _;
    let view = &super::terminal::config_view(view);
    let (h, n, r) = (pal.head, pal.name, pal.reset);
    let mut o = String::new();

    // The hue carries the layering story the model already holds: a section header is bold, an
    // identifier (a key, a path, a rule, a channel) rides the name span, a value the trust gate
    // *withheld* is yellow while an admitted one's detail is dimmed, and every value's provenance
    // tag is hued by level — a built-in default gray, a global source cyan, a project source green
    // — so where a value came from reads at a glance. None of this is new data; it is the gating
    // outcome and the per-value origin made visible. Every span is empty under a non-terminal, so
    // captured output stays byte-for-byte the plain text the integration tests pin.
    let _ = writeln!(o, "{h}sbx config{r} — resolved for {n}{}{r}", view.cwd);

    // Each section renders on its own and is appended in order. The order is load-bearing (it is
    // the reading order of a resolved config), so it lives here as a sequence of calls rather than
    // inside the sections themselves.
    o.push_str(&env_section(&view.env, pal));
    o.push_str(&binds_section(&view.binds, pal));
    o.push_str(&open_section(&view.open, pal));
    if let Some(s) = service_section(&view.service, pal) {
        o.push_str(&s);
    }
    o.push_str(&packages_section(&view.packages, pal, details));
    if let Some(fresh) = fresh_releases_line(&view.accepts_fresh_releases, pal) {
        let _ = writeln!(o, "  {h}accepts_fresh_releases:{r} {fresh}");
    }
    o.push_str(&mise_section(view.mise.as_ref(), pal));
    if let Some(note) = config::absent_mise_note(&view.mise_files_absent) {
        let _ = writeln!(o, "    {}", style::prose(&note, pal));
    }
    if let Some(s) = tools_section(&view.tools, view.mise.as_ref(), pal) {
        o.push_str(&s);
    }
    o.push_str(&channels_section(view, pal));

    o.push_str(&network_section(view, pal, details));

    let from = &view.baseline;

    for section in [
        proc_section(view, pal, details),
        Some(notify_section(view, pal)),
        once_set(from.timezone_origin, || timezone_line(from, pal)),
        desktop_sections(view, pal),
        forward_section(view, pal),
        limits_section(view, pal),
        grants_section(view, pal),
        brokers_section(&from.brokers, pal),
        secrets_section(&view.secrets, pal),
        once_set(from.redact_min_len_origin, || redact_line(from, pal)),
        once_set(from.observe_record_origin, || observe_line(from, pal)),
        plugins_section(&from.plugins, pal),
        tasks_section(&view.tasks, pal),
        apps_section(&view.apps, pal, details),
    ]
    .into_iter()
    .flatten()
    {
        o.push_str(&section);
    }

    o
}

#[cfg(test)]
mod tests {
    use super::super::app_detail;
    use super::super::format::assert_snapshot;
    use super::*;

    /// A reservation is stated with the programs it is open to, since its rule is listed among
    /// `allow` too, where it reads as open to every program.
    #[test]
    fn a_reservation_names_the_programs_it_is_open_to() {
        let mut o = String::new();
        let reserve = [config::view::ReserveView {
            rule: "tcp://github.com:22".into(),
            by: vec!["ssh".into(), "git".into()],
        }];
        write_reserve(&mut o, &reserve, "    ", &style::Palette::plain());
        assert_eq!(o, "    reserve tcp://github.com:22 for ssh, git\n");
    }

    /// One declared app at an inert default, named `name` and running a command of the same name —
    /// the counterpart of `blank_config_view` for the nested app view, so an app a test builds
    /// carries only the fields that test is about.
    fn blank_app_view(name: &str) -> config::view::AppView {
        use config::view::*;
        AppView {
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
            name: name.into(),
            cmd: Some(name.into()),
            cmd_summary: None,
            home_scope: "global (shared across projects)".into(),
            env: vec![],
            binds: vec![],
            packages: vec![],
            network: None,
            gui: None,
            gpu: None,
            allow_insecure_http: None,
            audio: None,
            dbus: None,
            forward: vec![],
            seccomp: vec![],
            devices: vec![],
            limits: None,
            secrets: vec![],
            notes: vec![],
        }
    }

    /// Every field of a resolved view at an inert default: the shape a render test that cares about
    /// one section starts from, so a field added to `ConfigView` lands in one place here rather than
    /// in every literal. `sample_config_view` and the section tests set only what they are about,
    /// and struct-update syntax still fails to compile on a new field — in exactly one spot.
    fn blank_config_view() -> config::view::ConfigView {
        use config::view::*;
        ConfigView {
            baseline: BaselineView::untouched(),
            open: vec![],
            service: vec![],
            accepts_fresh_releases: Vec::new(),
            fs_deny: Vec::new(),
            tasks: Vec::new(),
            fs_origin: Default::default(),
            fs_readonly: Vec::new(),
            fs_scan: Vec::new(),
            fs_scan_max_kb: None,
            fs_git_writable: false,
            notify: Default::default(),
            notify_origin: Default::default(),
            ssh_agent_confirm: false,
            ssh_agent_confirm_origin: Default::default(),
            apps_network: Vec::new(),
            apps_network_origin: Default::default(),
            cwd: "/proj".into(),
            env: vec![],
            binds: vec![],
            packages: vec![],
            mise: None,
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
                locked_rev: None,
            },
            network: NetworkView::Shared,
            network_origin: ProvenanceView::Default,
            proc: Default::default(),
            proc_origin: Default::default(),
            gui: GuiView::None,
            gui_origin: ProvenanceView::Default,
            gpu: false,
            allow_insecure_http: false,
            audio: false,
            dbus: false,
            gpu_origin: ProvenanceView::Default,
            allow_insecure_http_origin: ProvenanceView::Default,
            audio_origin: ProvenanceView::Default,
            dbus_origin: ProvenanceView::Default,
            forward: vec![],
            forward_origin: ProvenanceView::Default,
            seccomp: vec![],
            seccomp_origin: ProvenanceView::Default,
            devices: vec![],
            devices_origin: ProvenanceView::Default,
            ssh_agent: vec![],
            ssh_agent_origin: Default::default(),
            limits: Default::default(),
            secrets: vec![],
            apps: vec![],
            warnings: vec![],
        }
    }

    /// A representative resolved view: an untrusted project that withholds a `nix:` package and its
    /// mise file, a project-pinned base channel (with a locked revision) beside the default engine,
    /// and an allowlist carrying a deny rule. Built by hand so the render tests need no I/O.
    fn sample_config_view() -> config::view::ConfigView {
        use config::view::*;
        ConfigView {
            env: vec![EnvVar {
                key: "EDITOR".into(),
                value: "vim".into(),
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
                trusted: false,
                withheld_reason: Some("the project is untrusted".into()),
                pinned_rev: None,
                layer: None,
                table: Default::default(),
            }],
            mise: Some(MiseView {
                name: ".mise.toml".into(),
                trusted: false,
                withheld_reason: Some("the project is untrusted".into()),
            }),
            nixpkgs: ChannelView {
                source: "nixos-23.11".into(),
                origin: "project pin".into(),
                locked_rev: Some("9ae611a455b90cf061d8f332b977e387bda8e1ca".into()),
            },
            network: NetworkView::Allowlist {
                default_action: config::view::NetDefaultView::Deny,
                ask_timeout: None,
                ask_notice: None,
                allow: vec!["github.com".into()],
                deny: vec!["evil.com".into()],
                mute: vec![],
                shared_credential: vec![],
                reserve: vec![],
                http2: vec![],
                capture: "off".to_string(),
                capture_max_kb: None,
                websocket_secret: "warn".to_string(),
                pool: true,
                ca_roots: true,
                dns_cache_ttl: None,
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                builtin: vec!["cache.nixos.org".into()],
            },
            network_origin: ProvenanceView::Project,
            ..blank_config_view()
        }
    }

    /// Five app overlays that between them reach every branch of [`apps_section`]: a minimal one
    /// that declares nothing but its command, one that sets every field an overlay can carry and
    /// declares no command at all, one on the host network with every optional posture turned
    /// explicitly *off*, one isolated from the network with an offscreen display, and one whose
    /// command carries an inline script (named by shape in the compact roster).
    ///
    /// `sample_config_view` carries no app at all, so the section returns `None` on it and nothing
    /// below its `apps:` header was ever rendered by a test.
    fn sample_apps() -> Vec<config::view::AppView> {
        use config::view::*;
        let minimal = blank_app_view("alpha");
        let loaded = AppView {
            cmd: None,
            contract: Some("--append-system-prompt-file /opt/sbx/contract-summary.md".into()),
            provisions: vec![
                AppProvisionView {
                    bundle: "demo-bundle".into(),
                    cmd: "npm ci".into(),
                },
                AppProvisionView {
                    bundle: "demo-tools".into(),
                    cmd: "demo-tool setup".into(),
                },
            ],
            env: vec![
                AppEnvVar {
                    key: "DEMO_TOKEN".into(),
                    value: "placeholder".into(),
                    layer: None,
                },
                AppEnvVar {
                    key: "DEMO_REGION".into(),
                    value: "eu-west".into(),
                    layer: None,
                },
            ],
            binds: vec![
                BindView {
                    path: "/data".into(),
                    writable: false,
                    layer: None,
                },
                BindView {
                    path: "/scratch".into(),
                    writable: true,
                    layer: None,
                },
            ],
            open: vec![
                OpenView {
                    scheme: "https".into(),
                    cmd: "demo-browser".into(),
                    mode: "detach".into(),
                    layer: None,
                },
                OpenView {
                    scheme: "demo".into(),
                    cmd: "demo-agent open".into(),
                    mode: "exec".into(),
                    layer: None,
                },
            ],
            service: vec![
                ServiceView {
                    name: "api".into(),
                    cmd: "demo-api --port 9119".into(),
                    enable: Some("DEMO_API is set".into()),
                    ready: Some(ServiceReadyView {
                        tcp: 9119,
                        timeout_secs: 20,
                    }),
                    layer: None,
                },
                ServiceView {
                    name: "watcher".into(),
                    cmd: "demo-watch".into(),
                    enable: None,
                    ready: None,
                    layer: None,
                },
            ],
            packages: vec![
                PackageView {
                    name: "jq".into(),
                    backend: "nix".into(),
                    locator: "jq".into(),
                    realised: "host-side, durable".into(),
                    trusted: true,
                    withheld_reason: None,
                    pinned_rev: None,
                    layer: None,
                    table: Default::default(),
                },
                PackageView {
                    name: "demo-tool".into(),
                    backend: "flake".into(),
                    locator: "github:example/demo-tool".into(),
                    realised: "host-side, durable".into(),
                    trusted: true,
                    withheld_reason: None,
                    pinned_rev: Some("abcdef0123456789".into()),
                    layer: None,
                    table: Default::default(),
                },
                PackageView {
                    name: "demo-agent".into(),
                    backend: "nix".into(),
                    locator: "demo-agent".into(),
                    realised: "host-side, durable".into(),
                    trusted: false,
                    withheld_reason: Some("the project is untrusted".into()),
                    pinned_rev: None,
                    layer: None,
                    table: Default::default(),
                },
            ],
            network: Some({
                let mut net = NetworkView::test_allowlist(
                    NetDefaultView::Ask,
                    &["api.example.com", "registry.example.org"],
                    &["telemetry.example.net"],
                    &["cache.nixos.org", "channels.nixos.org"],
                );
                if let NetworkView::Allowlist {
                    ask_timeout,
                    ask_notice,
                    ..
                } = &mut net
                {
                    *ask_timeout = Some("30s".into());
                    *ask_notice = Some(false);
                }
                net
            }),
            gui: Some(GuiView::Wayland),
            gpu: Some(true),
            allow_insecure_http: Some(true),
            audio: Some(true),
            dbus: Some(true),
            limits: Some(AppLimitsView {
                memory_high: Some("4G".into()),
                memory_max: Some("8G".into()),
                tasks_max: Some("512".into()),
            }),
            forward: vec![
                crate::config::ForwardPort::same(8080),
                crate::config::ForwardPort {
                    host: 3000,
                    cage: 3001,
                },
            ],
            seccomp: vec!["userfaultfd".into(), "perf_event_open".into()],
            devices: vec!["/dev/kvm".into(), "/dev/net/tun".into()],
            fs_deny: vec!["/home/demo/.gnupg".into(), "/home/demo/.aws".into()],
            fs_scan: vec!["/home/demo/.config".into()],
            fs_scan_max_kb: Some(128),
            fs_readonly: vec!["/home/demo/src".into()],
            fs_git_writable: Some(true),
            ssh_agent: vec!["id_ed25519".into(), "id_rsa".into()],
            ssh_agent_confirm: true,
            tasks: vec![
                TaskView {
                    name: "build".into(),
                    description: Some("Build the project".into()),
                    origin: "app:beta".into(),
                },
                TaskView {
                    name: "fmt".into(),
                    description: None,
                    origin: "bundle:demo-tools".into(),
                },
            ],
            accepts_fresh_releases: vec!["demo-agent".into()],
            proc: Some(ProcView {
                mode: "enforce".into(),
                allow: vec!["git".into(), "npm".into()],
                deny: vec!["curl".into()],
            }),
            notify: Some(NotifyView {
                events: vec![
                    ("net-refusal".into(), "once".into()),
                    ("fs-refusal".into(), "off".into()),
                ],
                repeat_after: "5m".into(),
            }),
            secrets: vec![
                SecretView {
                    header: "Authorization".into(),
                    to: "api.example.com".into(),
                    shape: "bearer".into(),
                    sources: "env:DEMO_TOKEN".into(),
                    optional: false,
                    by: vec![],
                    by_other: "bare",
                    layer: None,
                },
                SecretView {
                    header: "X-Api-Key".into(),
                    to: "registry.example.org".into(),
                    shape: "raw".into(),
                    sources: "file:~/.demo/key".into(),
                    optional: false,
                    by: vec!["npm".into()],
                    by_other: "deny",
                    layer: None,
                },
            ],
            notes: vec![
                "the project is untrusted, so its `binds` were dropped".into(),
                "`caps` is not a field sbx accepts".into(),
            ],
            home_scope: "project (one home per directory)".into(),
            ..blank_app_view("beta")
        };
        let opened_out = AppView {
            network: Some(NetworkView::Shared),
            gui: Some(GuiView::None),
            gpu: Some(false),
            allow_insecure_http: Some(false),
            audio: Some(false),
            dbus: Some(false),
            fs_scan_max_kb: Some(64),
            fs_git_writable: Some(false),
            ssh_agent_confirm: true,
            proc: Some(ProcView {
                mode: "off".into(),
                allow: vec![],
                deny: vec![],
            }),
            limits: Some(AppLimitsView {
                memory_high: None,
                memory_max: None,
                tasks_max: Some("256".into()),
            }),
            ..blank_app_view("gamma")
        };
        let closed_in = AppView {
            network: Some(NetworkView::Isolated),
            gui: Some(GuiView::Offscreen),
            limits: Some(AppLimitsView {
                memory_high: Some("2G".into()),
                memory_max: Some("3G".into()),
                tasks_max: None,
            }),
            ..blank_app_view("delta")
        };
        // The roster receives the sanitized copy, where a script's line breaks have become `\x0a`;
        // the shape beside it is what the compact view prints instead.
        let scripted = AppView {
            cmd: Some("bash -c 'set -e\\x0aagent --serve\\x0a'".into()),
            cmd_summary: Some("bash -c (3 lines)".into()),
            ..blank_app_view("epsilon")
        };
        vec![minimal, loaded, opened_out, closed_in, scripted]
    }

    /// The whole `apps:` block, byte for byte, under both palettes and both settings of
    /// `--details`.
    ///
    /// Every other assertion on this section is a substring check, so a block that moved, one that
    /// stopped rendering, or a line that changed hue passes them all. The colored palette is
    /// rendered as well as the plain one for the last of those: under `Palette::plain` every span
    /// is the empty string, so a line whose color changed renders identically and a snapshot taken
    /// there could not see it.
    #[test]
    fn the_apps_section_renders_its_fixture_byte_for_byte() {
        let expected = [
            include_str!("snapshots/apps_section.plain.txt"),
            include_str!("snapshots/apps_section.plain.details.txt"),
            include_str!("snapshots/apps_section.colored.txt"),
            include_str!("snapshots/apps_section.colored.details.txt"),
        ];
        let apps = sample_apps();
        for (p, (paint, pal)) in [
            ("plain", style::Palette::plain()),
            ("colored", style::Palette::colored()),
        ]
        .into_iter()
        .enumerate()
        {
            for (d, details) in [false, true].into_iter().enumerate() {
                let suffix = if details { ".details" } else { "" };
                let out = apps_section(&apps, &pal, details)
                    .expect("a non-empty roster renders a section");
                assert_snapshot(
                    &format!("apps_section.{paint}{suffix}"),
                    expected[p * 2 + d],
                    &out,
                );
            }
        }
    }

    /// An empty roster renders nothing at all — the section's early return, which no snapshot can
    /// pin because there is no document to compare.
    #[test]
    fn the_apps_section_is_silent_without_a_single_app() {
        assert!(apps_section(&[], &style::Palette::plain(), false).is_none());
        assert!(apps_section(&[], &style::Palette::colored(), true).is_none());
    }

    /// Every cage has a clock, a redaction floor and a session record posture, so a line for each
    /// on every `sbx config show` would never vary. What the view tells is that a layer *set* one,
    /// even to the value it had.
    #[test]
    fn what_every_cage_has_is_silent_until_a_layer_sets_it() {
        use config::view::ProvenanceView;
        let plain = style::Palette::plain();
        let mut view = sample_config_view();
        let out = render_config(&view, &plain, true);
        for name in ["timezone:", "redact:", "observe:"] {
            assert!(!out.contains(name), "{name} {out}");
        }

        view.baseline.timezone_origin = ProvenanceView::Global;
        view.baseline.redact_min_len_origin = ProvenanceView::Global;
        view.baseline.observe_record_origin = ProvenanceView::Project;
        let out = render_config(&view, &plain, false);
        for line in [
            "  timezone: UTC  (global)\n",
            "  redact: a secret under 8 bytes is not scanned for  (global)\n",
            "  observe: each lens's session record is not kept on disk  (project)\n",
        ] {
            assert!(out.contains(line), "{line}: {out}");
        }
        view.baseline.observe_record = true;
        let out = render_config(&view, &plain, false);
        assert!(out.contains("record is kept on disk  (project)\n"), "{out}");
    }

    /// A section renders on its own, which is the point of splitting the renderer up: without that,
    /// asking "what does `limits` print when nothing overrode it?" would mean building a whole
    /// view, rendering every section, and searching the result.
    ///
    /// `limits` is the case worth pinning because **both** of its answers are meaningful: silence
    /// when every field is a built-in default (a config that tuned nothing must not grow a line
    /// saying so), and one line naming each field's own layer when any was overridden. A `contains`
    /// check on the whole render can see the second; only calling the section can see the first.
    #[test]
    fn the_limits_section_is_silent_until_a_layer_overrides_one() {
        use config::view::{LimitView, LimitsView, ProvenanceView};
        let plain = style::Palette::plain();
        let mut view = sample_config_view();

        view.limits = LimitsView {
            memory_high: LimitView {
                value: "80%".into(),
                origin: ProvenanceView::Default,
            },
            memory_max: LimitView {
                value: "90%".into(),
                origin: ProvenanceView::Default,
            },
            tasks_max: LimitView {
                value: "16384".into(),
                origin: ProvenanceView::Default,
            },
        };
        assert_eq!(
            limits_section(&view, &plain),
            None,
            "a config that tuned no limit must print no limits line"
        );

        view.limits.tasks_max = LimitView {
            value: "4096".into(),
            origin: ProvenanceView::Project,
        };
        let shown = limits_section(&view, &plain).expect("an overridden limit is shown");
        assert_eq!(
            shown,
            "  limits: MemoryHigh=80% (default), MemoryMax=90% (default), TasksMax=4096 (project)\n",
            "each field carries its own provenance, so the line says which one was tuned"
        );
    }

    /// The collection sections state their emptiness the same way, and nothing else checks it: the
    /// render assertions pin the absence of a `limits` and a `redact` line, but a `secrets`,
    /// `plugins`, `tasks` or `apps` header that started appearing on a config declaring none would
    /// pass every one of them. Calling the four with empty inputs is the only place that says a
    /// config which declared nothing announces nothing.
    ///
    /// `secrets` then carries the second half, compared whole rather than by fragment, because what
    /// it must print is exactly a locator: header, destination, shape and source name, and no value.
    #[test]
    fn a_collection_section_stays_silent_on_an_empty_collection() {
        let plain = style::Palette::plain();
        assert_eq!(secrets_section(&[], &plain), None, "no secret, no header");
        assert_eq!(plugins_section(&[], &plain), None, "no plugin, no header");
        assert_eq!(tasks_section(&[], &plain), None, "no task, no header");
        assert_eq!(
            apps_section(&[], &plain, true),
            None,
            "no app profile, no roster"
        );

        let secrets = vec![config::view::SecretView {
            header: "Authorization".into(),
            to: "https://api.example.com".into(),
            shape: "bearer".into(),
            sources: "env EXAMPLE_TOKEN".into(),
            optional: false,
            by: vec![],
            by_other: "bare",
            layer: None,
        }];
        assert_eq!(
            secrets_section(&secrets, &plain).expect("a declared secret is listed"),
            "  secrets (injected host-side by the egress proxy):\n    \
             Authorization -> https://api.example.com  (bearer, from env EXAMPLE_TOKEN)\n",
            "a credential is shown by destination and locator, never by value"
        );
    }

    #[test]
    fn config_render_is_plain_text_when_uncolored() {
        // The OFF path the `sbx config show` integration assertions stand on: empty spans, so the
        // wording and spacing are exactly today's — a withheld note, a channel line (with and
        // without a locked revision), and a deny rule.
        let out = render_config(&sample_config_view(), &style::Palette::plain(), false);
        assert!(
            out.contains("    jq -> nix:jq  (withheld: the project is untrusted)"),
            "{out}"
        );
        assert!(
            out.contains("  mise:  .mise.toml (withheld: the project is untrusted)"),
            "{out}"
        );
        assert!(
            out.contains("  nixpkgs: nixos-23.11 @ 9ae611a  (project pin)"),
            "{out}"
        );
        assert!(out.contains("  engine: nixos-unstable  (default)"), "{out}");
        assert!(out.contains("    deny  evil.com"), "{out}");
        // The free-field provenance tag is plain parenthesized text on its line.
        assert!(out.contains("    EDITOR=vim  (project)"), "{out}");
        assert!(out.contains("    /data  (global)"), "{out}");
        // A read-only bind carries no mode marker.
        assert!(
            !out.contains("/data (rw)"),
            "a read-only bind must not be marked:\n{out}"
        );
    }

    #[test]
    fn config_render_names_the_pool_grant_only_when_a_project_made_it() {
        // A security field honoured but never rendered is one an audit cannot find, and this one
        // says an app may run a tool another app installed. Shown only when it is on, with the
        // layer that granted it, and silent otherwise -- off is the default and says nothing.
        let out = render_config(&sample_config_view(), &style::Palette::plain(), false);
        assert!(
            !out.contains("[apps] share_install_pools"),
            "an ungranted config must not mention the grant:\n{out}"
        );

        let mut view = sample_config_view();
        view.baseline.apps_share_install_pools = true;
        view.baseline.apps_share_install_pools_origin = config::view::ProvenanceView::Project;
        let out = render_config(&view, &style::Palette::plain(), false);
        let line = out
            .lines()
            .find(|l| l.contains("[apps] share_install_pools"))
            .unwrap_or_else(|| panic!("the grant must be rendered:\n{out}"));
        assert!(
            line.contains("enabled") && line.contains("another app") && line.contains("(project)"),
            "the grant must say what it opens and which layer opened it: {line}"
        );
    }

    #[test]
    fn config_render_names_the_rules_every_app_shares_only_when_a_project_adds_some() {
        // The rules are folded into each app's policy, where no project-level view looks: this
        // line is where an audit of the project meets them.
        let out = render_config(&sample_config_view(), &style::Palette::plain(), false);
        assert!(
            !out.contains("[apps.network]"),
            "none added, none named:\n{out}"
        );

        let mut view = sample_config_view();
        view.apps_network = vec![
            "allow downloads.example.com".into(),
            "deny tracker.example.com".into(),
        ];
        view.apps_network_origin = config::view::ProvenanceView::Project;
        let out = render_config(&view, &style::Palette::plain(), false);
        let line = out
            .lines()
            .find(|l| l.contains("[apps.network]"))
            .unwrap_or_else(|| panic!("the table must be rendered:\n{out}"));
        assert!(
            line.contains("every app") && line.contains("(project)"),
            "{line}"
        );
        for entry in ["allow downloads.example.com", "deny tracker.example.com"] {
            assert!(
                out.lines().any(|l| l.trim() == entry),
                "{entry} is listed:\n{out}"
            );
        }
    }

    #[test]
    fn config_render_names_the_project_pool_grant_only_when_a_project_made_it() {
        // The same audit for the grant that lets an app run what the project's shell installed.
        let out = render_config(&sample_config_view(), &style::Palette::plain(), false);
        assert!(
            !out.contains("[apps] read_project_pool"),
            "an ungranted config must not mention the grant:\n{out}"
        );

        let mut view = sample_config_view();
        view.baseline.apps_read_project_pool = true;
        view.baseline.apps_read_project_pool_origin = config::view::ProvenanceView::Project;
        let out = render_config(&view, &style::Palette::plain(), false);
        let line = out
            .lines()
            .find(|l| l.contains("[apps] read_project_pool"))
            .unwrap_or_else(|| panic!("the grant must be rendered:\n{out}"));
        assert!(
            line.contains("enabled") && line.contains("`sbx run`") && line.contains("(project)"),
            "the grant must say what it opens and which layer opened it: {line}"
        );
    }

    #[test]
    fn config_render_marks_a_writable_bind() {
        // The `(rw)` marker: a writable bind is flagged so a host write-through hole is
        // visible in `sbx config show`; the marker precedes the provenance tag. A read-only bind
        // (the default, covered above) carries none.
        let mut view = sample_config_view();
        view.binds = vec![config::view::BindView {
            path: "/data".into(),
            writable: true,
            layer: Some(config::view::ProvenanceView::Global),
        }];
        let out = render_config(&view, &style::Palette::plain(), false);
        assert!(
            out.contains("    /data (rw)  (global)"),
            "a writable bind must be marked (rw) before its provenance tag:\n{out}"
        );
    }

    /// A broker is a host resource put in front of a cage, so the view leads with the **socket**:
    /// that path is the whole of what is exposed, and it is what a reader auditing the config is
    /// checking. The provenance tag is the policy's, since the socket is always the global
    /// config's.
    #[test]
    fn config_render_leads_a_broker_with_the_host_resource_it_exposes() {
        let mut view = sample_config_view();
        view.baseline.brokers = vec![config::view::BrokerView {
            name: "gpg-agent".into(),
            socket: "/run/user/1000/gnupg/S.gpg-agent".into(),
            allow: vec!["sign".into()],
            secret: Vec::new(),
            origin: config::view::ProvenanceView::Project,
        }];
        let out = render_config(&view, &style::Palette::plain(), false);
        let line = out
            .lines()
            .find(|l| l.contains("broker:"))
            .expect("the broker is shown");
        let socket_at = line
            .find("/run/user/1000/gnupg/S.gpg-agent")
            .expect("the socket is shown");
        let arrow_at = line
            .find('→')
            .expect("the socket is followed by the plugin it feeds");
        assert!(
            socket_at < arrow_at,
            "the socket leads, the plugin follows: {line}"
        );
        assert!(line.contains("sign"), "the policy is shown: {line}");
        assert!(line.contains("(project)"), "the policy's layer: {line}");
    }

    /// A config with no broker says nothing about brokers — the common case stays uncluttered.
    #[test]
    fn config_render_says_nothing_when_no_broker_is_bound() {
        let out = render_config(&sample_config_view(), &style::Palette::plain(), false);
        assert!(!out.contains("broker:"), "{out}");
    }

    #[test]
    fn config_render_colors_the_gating_outcome_and_the_channel_provenance() {
        // The ON path: a withheld value takes the warn hue (the trust gate dropped it), a channel's
        // provenance origin is hued by level (a project pin green) and its source rides the name
        // span, its short revision is dim, and the deny keyword is warn — the inheritance/gating
        // story a swapped hue would hide.
        let p = style::Palette::colored();
        let out = render_config(&sample_config_view(), &p, false);
        assert!(
            out.contains(&format!(
                "{}(withheld: the project is untrusted){}",
                p.warn, p.reset
            )),
            "a withheld package must take the warn hue:\n{out}"
        );
        assert!(
            out.contains(&format!("{}nixos-23.11{}", p.name, p.reset)),
            "a channel source must ride the name span:\n{out}"
        );
        assert!(
            out.contains(&format!("({}project pin{})", p.ok, p.reset)),
            "a channel origin must be hued by provenance level — a project pin is green:\n{out}"
        );
        assert!(
            out.contains(&format!("{}9ae611a{}", p.dim, p.reset)),
            "a locked revision must be dimmed:\n{out}"
        );
        assert!(
            out.contains(&format!("{}deny{}", p.warn, p.reset)),
            "the deny keyword must take the caution hue:\n{out}"
        );
        // The provenance tag is hued by level: a project source is green, a global source is cyan
        // (a default/inherited one stays dim). The env value here is project-supplied, the bind
        // global-supplied, so the two tags carry their respective hues.
        assert!(
            out.contains(&format!("{}(project){}", p.ok, p.reset)),
            "a project provenance tag must take the green hue:\n{out}"
        );
        assert!(
            out.contains(&format!("{}(global){}", p.name, p.reset)),
            "a global provenance tag must take the cyan hue:\n{out}"
        );
    }

    #[test]
    fn declared_operations_render_with_their_origin_and_no_command() {
        // The static view of `[task]`, and the reason it exists: `sbx task ls` reads a *running*
        // session, so without this view a declared operation would have no surface at all until a
        // cage is launched. What it must NOT print is the command — an operation is a fixed program
        // plus a credential the caller never holds, and putting that argv in the layered config
        // view invites reading it as something the user may edit here.
        use config::view::TaskView;
        let plain = style::Palette::plain();
        let mut view = sample_config_view();
        view.tasks = vec![
            TaskView {
                name: "build".into(),
                description: Some("Build the project".into()),
                origin: "project".into(),
            },
            TaskView {
                name: "deploy".into(),
                description: None,
                origin: "app:demo".into(),
            },
        ];
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("tasks (declared operations a cage may run):"),
            "the section is titled:\n{out}"
        );
        assert!(
            out.contains("build") && out.contains("Build the project") && out.contains("(project)"),
            "name, description and origin:\n{out}"
        );
        // An operation with no description still lists, with its origin — absent is not empty.
        assert!(
            out.contains("deploy") && out.contains("(app:demo)"),
            "a description-less operation still shows:\n{out}"
        );

        // No operations, no section: an empty heading would read like something was dropped.
        let mut none = sample_config_view();
        none.tasks = Vec::new();
        assert!(
            !render_config(&none, &plain, false).contains("tasks ("),
            "no section when nothing is declared"
        );
    }

    #[test]
    fn config_render_tags_the_network_and_gui_posture_with_their_origin() {
        use config::view::{GuiView, ProvenanceView};
        let plain = style::Palette::plain();

        // The headline of the provenance work: the always-shown `network` line names where its
        // posture came from. The sample's allowlist is project-supplied, so it reads `(project)`.
        let out = render_config(&sample_config_view(), &plain, false);
        assert!(
            out.contains("network: deny  (project)"),
            "the network posture must carry its project origin:\n{out}"
        );

        // A posture no config set reads `(default)` — the distinction the user could not see
        // before (is the network open because I chose it, or because nothing set it?).
        let mut view = sample_config_view();
        view.network = config::view::NetworkView::Shared;
        view.network_origin = ProvenanceView::Default;
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("network: shared (host network)  (default)"),
            "an unset network posture must read default:\n{out}"
        );

        // The GUI line, shown only when opened, names its origin too.
        view.gui = GuiView::Wayland;
        view.gui_origin = ProvenanceView::Global;
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("gui: wayland (exposure depends on your compositor)  (global)"),
            "the gui posture must carry its global origin:\n{out}"
        );
    }

    /// `pool`, `ca_roots` and `dns_cache_ttl` decide how a permitted request is carried, and a
    /// trusted layer can set any of them for a project that has no reason to look: no client sees
    /// whether its connection was reused or how old the address it reached was, and a trust store is
    /// read without being examined until the day a tool refuses its shape. So each is shown when a
    /// layer moved it off the product default, and stays out of the way when nothing did.
    #[test]
    fn config_render_shows_the_network_transport_settings_only_when_a_layer_set_them() {
        use config::view::NetworkView;
        let plain = style::Palette::plain();

        let out = render_config(&sample_config_view(), &plain, false);
        assert!(
            !out.contains("connection reuse")
                && !out.contains("dns cache")
                && !out.contains("cage ca"),
            "none earns a line at its default:\n{out}"
        );

        let mut view = sample_config_view();
        if let NetworkView::Allowlist {
            pool,
            ca_roots,
            dns_cache_ttl,
            ..
        } = &mut view.network
        {
            *pool = false;
            *ca_roots = false;
            *dns_cache_ttl = Some(30);
        }
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("connection reuse: off"),
            "a launch that gave up reuse must say so:\n{out}"
        );
        assert!(
            out.contains("cage ca: session CA only"),
            "a launch that dropped the public roots must say so:\n{out}"
        );
        assert!(
            out.contains("dns cache: 30s"),
            "a layer-set resolver cache must name its duration:\n{out}"
        );

        // Zero is a decision, not an absent value: it turns the cache off. A render that showed it
        // as `0s` would read as "cached for no time", which is the same thing said worse.
        if let NetworkView::Allowlist { dns_cache_ttl, .. } = &mut view.network {
            *dns_cache_ttl = Some(0);
        }
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("dns cache: off (every request re-resolves)"),
            "a disabled resolver cache must read as disabled:\n{out}"
        );
    }

    /// The baseline view's silence means "both are at their default", which only helps a reader who
    /// already knows what the defaults are. `--details` reports the effective posture instead, so
    /// the resolver cache a launch actually gets is a number on the screen rather than product
    /// knowledge the reader is assumed to have.
    #[test]
    fn config_render_details_names_the_transport_defaults_it_otherwise_leaves_silent() {
        use config::view::NetworkView;
        let plain = style::Palette::plain();

        let out = render_config(&sample_config_view(), &plain, true);
        assert!(
            out.contains("connection reuse: on"),
            "the reuse default must be named under --details:\n{out}"
        );
        for expected in [
            format!(
                "dns cache: {}s (built-in default;",
                crate::allowlist::DEFAULT_DNS_CACHE_TTL.as_secs()
            ),
            format!(
                "idle timeout: {}s (built-in default;",
                crate::allowlist::DEFAULT_IDLE_TIMEOUT.as_secs()
            ),
            format!(
                "max connections: {} (built-in default;",
                crate::allowlist::DEFAULT_MAX_CONNECTIONS
            ),
            format!(
                "body ceiling: {} MiB (built-in default;",
                crate::allowlist::DEFAULT_BODY_MAX / (1024 * 1024)
            ),
        ] {
            assert!(
                out.contains(&expected),
                "each built-in must be named, and marked as the built-in — missing \
                 `{expected}`:\n{out}"
            );
        }

        // A layer-set value keeps its own wording: it is not a default and must not read as one,
        // even where the number happens to match.
        let mut view = sample_config_view();
        if let NetworkView::Allowlist {
            dns_cache_ttl,
            idle_timeout,
            max_connections,
            body_max_mb,
            ..
        } = &mut view.network
        {
            *dns_cache_ttl = Some(crate::allowlist::DEFAULT_DNS_CACHE_TTL.as_secs());
            *idle_timeout = Some(crate::allowlist::DEFAULT_IDLE_TIMEOUT.as_secs());
            *max_connections = Some(crate::allowlist::DEFAULT_MAX_CONNECTIONS);
            *body_max_mb = Some(crate::allowlist::DEFAULT_BODY_MAX / (1024 * 1024));
        }
        let out = render_config(&view, &plain, true);
        assert!(
            !out.contains("built-in default"),
            "a value a layer set must not be reported as the built-in:\n{out}"
        );
        for expected in [
            format!(
                "dns cache: {}s (a resolved address",
                crate::allowlist::DEFAULT_DNS_CACHE_TTL.as_secs()
            ),
            format!(
                "idle timeout: {}s (a connection with nothing",
                crate::allowlist::DEFAULT_IDLE_TIMEOUT.as_secs()
            ),
            format!(
                "max connections: {} (one beyond it",
                crate::allowlist::DEFAULT_MAX_CONNECTIONS
            ),
            format!(
                "body ceiling: {} MiB (the most of one",
                crate::allowlist::DEFAULT_BODY_MAX / (1024 * 1024)
            ),
        ] {
            assert!(
                out.contains(&expected),
                "a layer-set value must still name itself — missing `{expected}`:\n{out}"
            );
        }
    }

    #[test]
    fn config_render_shows_limits_only_when_overridden() {
        let p = style::Palette::colored();
        // A default-profile config prints no `limits:` line — the section surfaces a custom cap,
        // not the documented defaults (which `sbx doctor` shows).
        let out = render_config(&sample_config_view(), &p, false);
        assert!(
            !out.contains("limits:"),
            "a default profile must not print a limits line:\n{out}"
        );

        // An override of the ceiling and task cap prints the line, tagging each field with its
        // provenance: the overridden ones name their layer (`global`/`project`), the untouched
        // throttle reads `(default)` and keeps its default value.
        use config::view::ProvenanceView;
        let mut view = sample_config_view();
        view.limits = config::view::LimitsView {
            memory_high: config::view::LimitView {
                value: "80%".into(),
                origin: ProvenanceView::Default,
            },
            memory_max: config::view::LimitView {
                value: "8G".into(),
                origin: ProvenanceView::Global,
            },
            tasks_max: config::view::LimitView {
                value: "4096".into(),
                origin: ProvenanceView::Project,
            },
        };
        let out = render_config(&view, &p, false);
        assert!(
            out.contains("limits:"),
            "an override prints the line:\n{out}"
        );
        assert!(
            out.contains("MemoryMax=8G"),
            "the overridden ceiling shows:\n{out}"
        );
        assert!(
            out.contains("TasksMax=4096"),
            "the overridden task cap shows:\n{out}"
        );
        // Each field names its source, hued by level: the global-set ceiling (cyan), the
        // project-set task cap (green), and the untouched throttle's default (dim).
        assert!(
            out.contains(&format!("MemoryMax=8G {}(global){}", p.name, p.reset)),
            "the overridden ceiling is tagged global (cyan):\n{out}"
        );
        assert!(
            out.contains(&format!("TasksMax=4096 {}(project){}", p.ok, p.reset)),
            "the overridden task cap is tagged project (green):\n{out}"
        );
        assert!(
            out.contains(&format!("MemoryHigh=80% {}(default){}", p.dim, p.reset)),
            "the untouched throttle shows its default value, tagged default (dim):\n{out}"
        );
    }

    #[test]
    fn config_render_shows_the_redaction_floor_only_when_a_layer_moved_it() {
        let p = style::Palette::colored();
        // At the built-in floor there is nothing to report: the line would say what every launch
        // already does, and this section exists to surface what someone changed.
        let out = render_config(&sample_config_view(), &p, false);
        assert!(
            !out.contains("redact:"),
            "the default floor prints no line:\n{out}"
        );

        let mut view = sample_config_view();
        view.baseline.redact_min_len = 4;
        view.baseline.redact_min_len_origin = config::view::ProvenanceView::Project;
        let out = render_config(&view, &p, false);
        assert!(
            out.contains(&format!(
                "a secret under {}4{} bytes is not scanned for  {}(project){}",
                p.name, p.reset, p.ok, p.reset
            )),
            "the moved floor names the length and the layer it came from:\n{out}"
        );
    }

    /// The egress audit toggle and the signature confirmation each name the layer that decided
    /// them, the confirmation on its own line only when that layer is not the one that granted the
    /// keys: it merges by its own rule, so the two can differ.
    #[test]
    fn config_render_names_the_layer_behind_the_audit_toggle_and_the_confirmation() {
        use config::view::ProvenanceView;
        let plain = style::Palette::plain();
        let mut view = sample_config_view();
        view.baseline.egress_stats = false;
        view.baseline.egress_stats_origin = ProvenanceView::Project;
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("stats: off  (project)"),
            "the toggle is tagged with its layer:\n{out}"
        );

        view.ssh_agent = vec!["id_ed25519".into()];
        view.ssh_agent_confirm = true;
        view.ssh_agent_origin = ProvenanceView::Project;
        view.ssh_agent_confirm_origin = ProvenanceView::Global;
        let out = render_config(&view, &plain, false);
        assert!(
            out.contains("confirmation asked for by:  (global)"),
            "a prompt the global asked for, over keys the project granted, is named:\n{out}"
        );
        view.ssh_agent_confirm_origin = ProvenanceView::Project;
        let out = render_config(&view, &plain, false);
        assert!(
            !out.contains("confirmation asked for by"),
            "the same layer as the keys' tag says nothing more:\n{out}"
        );
    }

    /// An install step is a command that runs inside the app's cage before its `cmd`, which is what
    /// `AppView::provisions` says it is carried for: "someone reading an app's resolved shape is
    /// entitled to see it here". An aggregate listing that did not read the field would show an
    /// app's shape with the commands left out, visible only under `sbx config show --app <name>`.
    #[test]
    fn the_apps_section_names_the_install_steps_that_run_before_cmd() {
        use config::view::*;
        let p = style::Palette::plain();
        let app = AppView {
            provisions: vec![AppProvisionView {
                bundle: "demo-agent".into(),
                cmd: "npm install -g demo".into(),
            }],
            ..blank_app_view("demo-app")
        };
        let listed = apps_section(std::slice::from_ref(&app), &p, false).expect("one app");
        assert!(
            listed.contains("install: 1 step(s) run before cmd"),
            "the count belongs beside the command:\n{listed}"
        );
        let detailed = apps_section(std::slice::from_ref(&app), &p, true).expect("one app");
        assert!(
            detailed.contains("npm install -g demo") && detailed.contains("from bundle demo-agent"),
            "and `--details` names the command and where it came from:\n{detailed}"
        );

        // An app with no steps says nothing: the line is about what will run, not about a field.
        let mut quiet = app;
        quiet.provisions = Vec::new();
        let out = apps_section(std::slice::from_ref(&quiet), &p, true).expect("one app");
        assert!(
            !out.contains("install:"),
            "nothing to run, nothing to say:\n{out}"
        );
    }

    /// A command carrying an inline script is named by its shape in the compact roster — printing
    /// it whole would put a page of escaped line breaks on the row and swallow the fields that
    /// follow — and shown whole under `--details`, where every value is shown. The script laid out
    /// for reading is `config show --app`, which the docs name.
    #[test]
    fn an_app_command_with_an_inline_script_is_named_by_shape() {
        use config::view::*;
        let p = style::Palette::plain();
        let app = AppView {
            cmd: Some("bash -c 'set -e\\x0aagent --serve\\x0a'".into()),
            cmd_summary: Some("bash -c (3 lines)".into()),
            ..blank_app_view("demo")
        };
        let compact = apps_section(std::slice::from_ref(&app), &p, false).expect("one app");
        assert!(compact.contains("demo: bash -c (3 lines)"), "{compact}");
        assert!(!compact.contains("\\x0a"), "{compact}");
        let detailed = apps_section(std::slice::from_ref(&app), &p, true).expect("one app");
        assert!(
            detailed.contains("demo: bash -c 'set -e\\x0aagent --serve\\x0a'"),
            "{detailed}"
        );
    }

    #[test]
    fn config_render_shows_an_app_limits_override() {
        use config::view::*;
        let p = style::Palette::plain();
        let app = |name: &str, limits: Option<AppLimitsView>| AppView {
            limits,
            ..blank_app_view(name)
        };
        let mut view = sample_config_view();
        view.apps = vec![
            app(
                "capped",
                Some(AppLimitsView {
                    memory_high: None,
                    memory_max: None,
                    tasks_max: Some("4096".into()),
                }),
            ),
            app("plain", None),
        ];
        let out = render_config(&view, &p, false);
        // The tuning app prints only the field it set — its task cap.
        assert!(out.contains("      limits: TasksMax=4096"), "{out}");
        // A field the app left unset is absent (it inherits the baseline, not shown per-app); the
        // baseline itself is default here, so it prints no limits line either.
        assert!(
            !out.contains("MemoryHigh"),
            "an unset app field is not rendered:\n{out}"
        );
        // Exactly one app limits line: the app that tunes nothing prints none.
        assert_eq!(
            out.matches("      limits:").count(),
            1,
            "only the tuning app shows a limits line:\n{out}"
        );
    }

    /// A tool of a withheld mise file is said to be withheld, for the file's own reason, and one of
    /// a trusted file to be equipped or to lack the network. The reason goes before the network: a
    /// tool that is both is not equipped by opening it.
    #[test]
    fn a_tool_of_a_withheld_mise_file_is_not_said_to_be_equipped() {
        use config::view::{MiseView, NonNixToolView, ToolsView};
        let p = style::Palette::plain();
        let row = |withheld: Option<&str>, equipped: bool| {
            let mise = MiseView {
                name: "mise.toml".into(),
                trusted: withheld.is_none(),
                withheld_reason: withheld.map(str::to_string),
            };
            let tools = ToolsView {
                non_nix: vec![NonNixToolView {
                    token: "node".into(),
                    version: "20".into(),
                    equipped,
                }],
                ..ToolsView::default()
            };
            tools_section(&tools, Some(&mise), &p).expect("one tool")
        };
        let reason = "untrusted — run `sbx trust`";
        let withheld = format!("  tools:\n    node = 20  (withheld: {reason})\n");
        assert_eq!(row(Some(reason), false), withheld);
        assert_eq!(
            row(None, true),
            "  tools:\n    node = 20  (equipped in-cage via mise)\n"
        );
        assert_eq!(
            row(None, false),
            "  tools:\n    node = 20  (needs network — not equipped under `network = \"none\"`)\n"
        );
    }

    #[test]
    fn config_render_shows_flake_pins_and_floating_state() {
        // A pinned `flake:` package shows its short revision and `pinned`; an unpinned one shows
        // `floating`, so the absence of a rev reads as a state, not a gap. The same pin appears
        // compactly in an app's package list — the motivating case (a flake package in an app
        // overlay, not the baseline).
        use config::view::*;
        let rev = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        let view = ConfigView {
            packages: vec![
                PackageView {
                    name: "pinned-tool".into(),
                    backend: "flake".into(),
                    locator: "github:example/pinned-tool#default".into(),
                    realised: "in-cage via nix build, fetched at launch".into(),
                    trusted: true,
                    withheld_reason: None,
                    pinned_rev: Some(rev.into()),
                    layer: None,
                    table: Default::default(),
                },
                PackageView {
                    name: "floating-tool".into(),
                    backend: "flake".into(),
                    locator: "github:example/floating-tool".into(),
                    realised: "in-cage via nix build, fetched at launch".into(),
                    trusted: true,
                    withheld_reason: None,
                    pinned_rev: None,
                    layer: None,
                    table: Default::default(),
                },
            ],
            apps: vec![AppView {
                packages: vec![PackageView {
                    name: "pinned-tool".into(),
                    backend: "flake".into(),
                    locator: "github:example/pinned-tool#default".into(),
                    realised: "in-cage via nix build, fetched at launch".into(),
                    trusted: true,
                    withheld_reason: None,
                    pinned_rev: Some(rev.into()),
                    layer: None,
                    table: Default::default(),
                }],
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };
        let out = render_config(&view, &style::Palette::plain(), false);
        assert!(
            out.contains(
                "    pinned-tool -> flake:github:example/pinned-tool#default  \
                 @ a1b2c3d (in-cage via nix build, fetched at launch, pinned)"
            ),
            "a pinned flake package must show its short rev and `pinned`:\n{out}"
        );
        assert!(
            out.contains(
                "    floating-tool -> flake:github:example/floating-tool  \
                 (in-cage via nix build, fetched at launch, floating)"
            ),
            "an unpinned flake package must read as `floating`:\n{out}"
        );
        assert!(
            out.contains("      packages: pinned-tool @ a1b2c3d"),
            "an app's pinned flake package must show its rev compactly:\n{out}"
        );
    }

    #[test]
    fn config_render_shows_an_app_allowlist_compactly_then_expands_under_details() {
        // An app overlay's allowlist is a one-line count by default and expands to its rules under
        // `--details`. The expansion includes the built-in set, which the baseline
        // `network` section does not show here (the baseline is `shared`), so this is the only place
        // a profile's app-overlay allowlist surfaces what `sbx app <name>` can actually reach.
        use config::view::*;
        let view = ConfigView {
            apps: vec![AppView {
                network: Some(NetworkView::test_allowlist(
                    config::view::NetDefaultView::Deny,
                    &["api.example.com", "github.com"],
                    &["github.com/secret"],
                    &["cache.nixos.org"],
                )),
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };

        // Default: a compact count, both numbers present even at zero deny, no expanded rule.
        let compact = render_config(&view, &style::Palette::plain(), false);
        assert!(
            compact.contains("      network: deny (2 allow, 1 deny)"),
            "the default app allowlist must read as compact counts:\n{compact}"
        );
        assert!(
            !compact.contains("allow api.example.com"),
            "the default must not expand the rules:\n{compact}"
        );

        // --details: the individual rules and the always-allowed built-in set.
        let expanded = render_config(&view, &style::Palette::plain(), true);
        assert!(
            expanded.contains("        allow api.example.com")
                && expanded.contains("        allow github.com"),
            "--details must list the allow rules:\n{expanded}"
        );
        assert!(
            expanded.contains("        deny  github.com/secret"),
            "--details must list the deny rules:\n{expanded}"
        );
        assert!(
            expanded.contains("built-in (always allowed, so self-equip works):")
                && expanded.contains("          allow cache.nixos.org"),
            "--details must surface the always-allowed built-in set:\n{expanded}"
        );
        // The overlay's allowlist closes with the same `deny wins over allow` reminder the baseline
        // `network` section shows — security-field parity between the overlay and the baseline.
        assert!(
            expanded.contains("        (deny wins over allow)"),
            "--details must explain that deny wins, as the baseline allowlist does:\n{expanded}"
        );
    }

    /// The refusals an app keeps out of the log are counted in its row, as the hosts it speaks
    /// HTTP/2 to are, and listed under `--details`.
    #[test]
    fn an_app_overlays_mute_and_http2_rules_are_counted_then_listed() {
        use config::view::*;
        let mut network =
            NetworkView::test_allowlist(NetDefaultView::Deny, &["api.example.com"], &[], &[]);
        if let NetworkView::Allowlist { mute, http2, .. } = &mut network {
            *mute = vec!["logs.example.com".into(), "beacon.example.com".into()];
            *http2 = vec!["grpc.example.com".into()];
        }
        let view = ConfigView {
            apps: vec![AppView {
                network: Some(network),
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };
        let compact = render_config(&view, &style::Palette::plain(), false);
        assert!(
            compact.contains("      network: deny (1 allow, 0 deny, 2 mute, 1 http2)"),
            "{compact}"
        );
        let expanded = render_config(&view, &style::Palette::plain(), true);
        for line in [
            "        mute  logs.example.com",
            "        mute  beacon.example.com",
            "        http2 grpc.example.com",
        ] {
            assert!(expanded.contains(line), "{line}: {expanded}");
        }
    }

    /// Each setting of how an app's requests are carried that is off its default is listed under
    /// `--details` with what the app sets, and one at its default is not.
    #[test]
    fn an_app_overlays_transport_is_listed_with_its_rules() {
        use config::view::*;
        let shown = |change: fn(&mut NetworkView), details| {
            let mut network =
                NetworkView::test_allowlist(NetDefaultView::Deny, &["api.example.com"], &[], &[]);
            change(&mut network);
            let view = ConfigView {
                apps: vec![AppView {
                    network: Some(network),
                    ..blank_app_view("demo-app")
                }],
                ..blank_config_view()
            };
            render_config(&view, &style::Palette::plain(), details)
        };
        let of_defaults = shown(|_| (), true);
        type Change = fn(&mut NetworkView);
        let settings: [(&str, Change); 6] = [
            ("connection reuse: off", |net| {
                if let NetworkView::Allowlist { pool, .. } = net {
                    *pool = false;
                }
            }),
            ("cage ca: session CA only", |net| {
                if let NetworkView::Allowlist { ca_roots, .. } = net {
                    *ca_roots = false;
                }
            }),
            ("dns cache: 30s", |net| {
                if let NetworkView::Allowlist { dns_cache_ttl, .. } = net {
                    *dns_cache_ttl = Some(30);
                }
            }),
            ("idle timeout: 45s", |net| {
                if let NetworkView::Allowlist { idle_timeout, .. } = net {
                    *idle_timeout = Some(45);
                }
            }),
            ("max connections: 4", |net| {
                if let NetworkView::Allowlist {
                    max_connections, ..
                } = net
                {
                    *max_connections = Some(4);
                }
            }),
            ("body ceiling: 8 MiB", |net| {
                if let NetworkView::Allowlist { body_max_mb, .. } = net {
                    *body_max_mb = Some(8);
                }
            }),
        ];
        for (line, change) in settings {
            let (name, _) = line.split_once(':').unwrap();
            assert!(!of_defaults.contains(name), "{line}: {of_defaults}");
            let out = shown(change, true);
            assert!(out.contains(&format!("\n        {line}")), "{line}: {out}");
        }
    }

    /// An app overlay that captures traffic, or closes a tunnel carrying a secret, says so in the
    /// roster's compact form as under `--details`, in the baseline's words; the groups a credential
    /// may travel across, and the programs a rule is reserved for, come with the rules under
    /// `--details`.
    #[test]
    fn an_app_overlays_capture_is_stated_in_the_roster() {
        use config::view::*;
        let mut net =
            NetworkView::test_allowlist(NetDefaultView::Deny, &["api.example.com"], &[], &[]);
        if let NetworkView::Allowlist {
            capture,
            capture_max_kb,
            ..
        } = &mut net
        {
            *capture = "bodies".into();
            *capture_max_kb = Some(64);
        }
        if let NetworkView::Allowlist {
            websocket_secret,
            shared_credential,
            reserve,
            ..
        } = &mut net
        {
            *reserve = vec![ReserveView {
                rule: "api.example.com:443".into(),
                by: vec!["git".into()],
            }];
            *websocket_secret = "block".into();
            *shared_credential = vec![vec!["a.example.com".into(), "b.example.com".into()]];
        }
        let view = ConfigView {
            apps: vec![AppView {
                network: Some(net),
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };
        for details in [false, true] {
            let out = render_config(&view, &style::Palette::plain(), details);
            assert!(
                out.contains("capture: bodies (up to 64 KiB per body)"),
                "details={details}:\n{out}"
            );
            assert!(
                out.contains("websocket secret: block"),
                "details={details}:\n{out}"
            );
            assert_eq!(
                out.contains("a.example.com, b.example.com"),
                details,
                "the credential groups are listed with the rules:\n{out}"
            );
            assert_eq!(
                out.contains("        reserve api.example.com:443 for git\n"),
                details,
                "a reserved rule reads as open to every program without it:\n{out}"
            );
        }
    }

    #[test]
    fn config_render_app_overlay_postures_carry_the_baseline_parentheticals() {
        // An app overlay's simple postures read with the same parentheticals the baseline sections
        // carry, so `sbx app <name>` explains them identically: `network: shared` notes the host
        // network, `network: none` notes the isolation, and a `wayland` gui carries the
        // compositor-exposure caveat. None of these is an expandable list, so they render the same
        // with or without `--details` — the default render is enough to pin them.
        use config::view::*;
        let app = |name: &str, network: Option<NetworkView>, gui: Option<GuiView>| AppView {
            network,
            gui,
            ..blank_app_view(name)
        };
        let view = ConfigView {
            apps: vec![
                app("shared-app", Some(NetworkView::Shared), None),
                app("none-app", Some(NetworkView::Isolated), None),
                app("gui-app", None, Some(GuiView::Wayland)),
                AppView {
                    gpu: Some(true),
                    ..blank_app_view("gpu-app")
                },
            ],
            gpu: true,
            ..blank_config_view()
        };

        let out = render_config(&view, &style::Palette::plain(), false);
        let covers = "gpu: enabled (mesa: Intel/AMD/nouveau; NVIDIA through the host's own driver)";
        assert_eq!(
            out.matches(covers).count(),
            2,
            "the baseline and an app must name the hardware `gpu` covers alike:\n{out}"
        );
        // Each app line is six-space-indented, so these substrings match the overlay, not the
        // two-space baseline `network: shared (host network)` line.
        assert!(
            out.contains("      network: shared (host network)"),
            "an app's shared network must carry the baseline parenthetical:\n{out}"
        );
        assert!(
            out.contains("      network: none (isolated — no network)"),
            "an app's none network must carry the baseline parenthetical:\n{out}"
        );
        assert!(
            out.contains("      gui: wayland (exposure depends on your compositor)"),
            "an app's wayland gui must carry the baseline compositor caveat:\n{out}"
        );
    }

    #[test]
    fn config_render_shows_app_secrets_compactly_then_expands_under_details() {
        // An app overlay's injected credentials are a one-line count by default and expand to each
        // by destination and source under `--details` — the same metadata the baseline section
        // shows. The shipped profiles put their secret in the overlay, so this is the only place a
        // profile's credential surfaces in `sbx config` (the baseline `secrets` section is empty).
        use config::view::*;
        let view = ConfigView {
            apps: vec![AppView {
                secrets: vec![
                    SecretView {
                        header: "x-api-key".into(),
                        to: "api.example.com".into(),
                        shape: "raw".into(),
                        sources: "env DEMO_API_KEY".into(),
                        optional: false,
                        by: vec![],
                        by_other: "bare",
                        layer: None,
                    },
                    SecretView {
                        header: "authorization".into(),
                        to: "api2.example.com".into(),
                        shape: "bearer".into(),
                        sources: "env DEMO_TOKEN".into(),
                        optional: false,
                        by: vec![],
                        by_other: "bare",
                        layer: None,
                    },
                ],
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };

        // Default: a compact count, no destination or source expanded.
        let compact = render_config(&view, &style::Palette::plain(), false);
        assert!(
            compact.contains("      secrets: 2 injected host-side"),
            "the default app secrets line must read as a compact count:\n{compact}"
        );
        assert!(
            !compact.contains("api.example.com"),
            "the default must not expand the destinations:\n{compact}"
        );

        // --details: each credential by destination and source — never the value.
        let expanded = render_config(&view, &style::Palette::plain(), true);
        assert!(
            expanded.contains("      secrets (injected host-side):"),
            "--details must head the expanded secrets block:\n{expanded}"
        );
        assert!(
            expanded.contains("        x-api-key -> api.example.com  (raw, from env DEMO_API_KEY)")
                && expanded.contains(
                    "        authorization -> api2.example.com  (bearer, from env DEMO_TOKEN)"
                ),
            "--details must list each credential by destination and source:\n{expanded}"
        );
    }

    /// `[env]` is the one table a project supplies that applies **without** trust, so neither its
    /// key nor its value may reach this render verbatim. A `.sbx.toml` from a repository nobody
    /// approved could otherwise paint the terminal of anyone who runs `sbx config show` in it, and
    /// `\x1b[2K` erases the lines above, which on this surface are the warnings saying the project
    /// is untrusted.
    #[test]
    fn an_env_value_cannot_paint_the_terminal_of_whoever_reads_the_config() {
        let pal = style::Palette::plain();
        let env = vec![
            config::view::EnvVar {
                key: "K\u{1b}[31m".to_string(),
                value: "v\u{1b}[2Kwiped".to_string(),
                layer: None,
            },
            config::view::EnvVar {
                key: "PLAIN".to_string(),
                value: "ordinary value".to_string(),
                layer: None,
            },
        ];
        let out = env_section(&env, &pal);
        assert!(
            !out.contains('\u{1b}'),
            "no escape reaches the terminal: {out:?}"
        );
        // Witness: an ordinary pair is untouched, so the render is not mangling values.
        assert!(out.contains("PLAIN=ordinary value"), "{out}");
    }

    /// A value is shown whole however long it is, by each of the views that print one: cut, it would
    /// read as what the config holds. An `[fs]` entry is a path, and a cut one is another path.
    #[test]
    fn a_long_value_is_shown_whole() {
        use config::view::{AppEnvVar, EnvVar};
        let p = style::Palette::plain();
        let long = "x".repeat(2 * crate::sandbox::SANITIZED_CHARS);
        let (key, value, layer) = (|| "LONG".to_string(), || long.clone(), None);

        let mut view = blank_config_view();
        view.env = vec![EnvVar {
            key: key(),
            value: value(),
            layer,
        }];
        view.fs_deny = vec![value()];
        let mut app = blank_app_view("demo-app");
        app.env = vec![AppEnvVar {
            key: key(),
            value: value(),
            layer,
        }];
        app.fs_deny = vec![value()];
        view.apps = vec![app];
        let out = render_config(&view, &p, true);
        assert_eq!(out.matches(&format!("LONG={long}\n")).count(), 2, "{out}");
        assert_eq!(out.matches(&format!("fs deny: {long}")).count(), 2, "{out}");

        let mut detail = app_detail::sample_app_detail_view();
        detail.env = vec![AppEnvVar {
            key: key(),
            value: value(),
            layer,
        }];
        detail.fs_deny = vec![value()];
        let out = app_detail::render_app_detail(&detail, &p, true);
        assert!(out.contains(&format!("LONG={long}\n")), "{out}");
        assert!(out.contains(&format!("fs deny: {long}")), "{out}");
    }

    #[test]
    fn config_render_shows_app_env_and_binds_compactly_then_expands_under_details() {
        // An app overlay's env and binds are one-line counts by default and expand under
        // `--details` — env to each `KEY=value` (the value is the in-cage placeholder, never
        // an injected secret) and binds to each path. This is the only place a profile's overlay
        // env/binds surface, mirroring the baseline `env`/`binds` sections.
        use config::view::*;
        let view = ConfigView {
            apps: vec![AppView {
                env: vec![
                    AppEnvVar {
                        key: "DEMO_API_KEY".into(),
                        value: "placeholder".into(),
                        layer: None,
                    },
                    AppEnvVar {
                        key: "EDITOR".into(),
                        value: "vim".into(),
                        layer: None,
                    },
                ],
                binds: vec![BindView {
                    path: "/data/cache".into(),
                    writable: false,
                    layer: None,
                }],
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };

        // Default: compact counts, no values or paths expanded.
        let compact = render_config(&view, &style::Palette::plain(), false);
        assert!(
            compact.contains("      env: 2 set") && compact.contains("      binds: 1"),
            "the default must show compact env and bind counts:\n{compact}"
        );
        assert!(
            !compact.contains("DEMO_API_KEY=placeholder") && !compact.contains("/data/cache"),
            "the default must not expand the env values or bind paths:\n{compact}"
        );

        // --details: each env entry by `KEY=value` and each bind path.
        let expanded = render_config(&view, &style::Palette::plain(), true);
        assert!(
            expanded.contains("        DEMO_API_KEY=placeholder")
                && expanded.contains("        EDITOR=vim"),
            "--details must list each env entry as KEY=value:\n{expanded}"
        );
        assert!(
            expanded.contains("      binds:") && expanded.contains("        /data/cache"),
            "--details must list each bind path:\n{expanded}"
        );
    }

    #[test]
    fn config_render_shows_app_packages_compactly_then_expands_under_details() {
        // An app overlay's packages are a compact name list by default — a withheld one marked
        // `(withheld)` and a pinned `flake:` one carrying ` @ <rev>`, so the trust verdict (which
        // governs whether the package is admitted at launch) and the pin are visible without
        // `--details`. `--details` expands to the full per-package line — the same one the baseline
        // `packages` section renders, just indented under the app — so the backend is visible there.
        use config::view::*;
        let rev = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        let view = ConfigView {
            apps: vec![AppView {
                packages: vec![
                    PackageView {
                        name: "admitted-tool".into(),
                        backend: "nix".into(),
                        locator: "ripgrep".into(),
                        realised: "host-side, durable".into(),
                        trusted: true,
                        withheld_reason: None,
                        pinned_rev: None,
                        layer: None,
                        table: Default::default(),
                    },
                    PackageView {
                        name: "withheld-tool".into(),
                        backend: "nix".into(),
                        locator: "foo".into(),
                        realised: "host-side, durable".into(),
                        trusted: false,
                        withheld_reason: Some("the project is untrusted".into()),
                        pinned_rev: None,
                        layer: None,
                        table: Default::default(),
                    },
                    PackageView {
                        name: "pinned-tool".into(),
                        backend: "flake".into(),
                        locator: "github:example/pinned-tool#default".into(),
                        realised: "in-cage via nix build, fetched at launch".into(),
                        trusted: true,
                        withheld_reason: None,
                        pinned_rev: Some(rev.into()),
                        layer: None,
                        table: Default::default(),
                    },
                ],
                ..blank_app_view("demo-app")
            }],
            ..blank_config_view()
        };

        // Default: one compact line — the withheld marker and the flake pin inline, no full lines.
        let compact = render_config(&view, &style::Palette::plain(), false);
        assert!(
            compact.contains(
                "      packages: admitted-tool, withheld-tool (withheld), pinned-tool @ a1b2c3d"
            ),
            "the default must show a compact name list with the withheld marker and the pin:\n{compact}"
        );
        assert!(
            !compact.contains("-> nix:ripgrep"),
            "the default must not expand to the full package line:\n{compact}"
        );

        // --details: each package on its own full line, mirroring the baseline section — a withheld
        // one carries its reason, the flake one its pin, every other its realisation.
        let expanded = render_config(&view, &style::Palette::plain(), true);
        assert!(
            expanded.contains("        admitted-tool -> nix:ripgrep  (host-side, durable)"),
            "--details must expand an admitted package to its full backend line:\n{expanded}"
        );
        assert!(
            expanded
                .contains("        withheld-tool -> nix:foo  (withheld: the project is untrusted)"),
            "--details must show a withheld package's reason:\n{expanded}"
        );
        assert!(
            expanded.contains(
                "        pinned-tool -> flake:github:example/pinned-tool#default  \
                 @ a1b2c3d (in-cage via nix build, fetched at launch, pinned)"
            ),
            "--details must show a pinned flake package's rev:\n{expanded}"
        );
    }

    #[test]
    fn the_per_app_notify_row_names_the_repeat_window_like_the_baseline_row() {
        // A notify policy carries a quiet period between repeats of one problem, and both views
        // name it. Without it, an app announcing one refusal per window would read exactly like an
        // app announcing every occurrence, and a reader asking "why was I told about this only
        // once" would find nothing to explain it. Both rows render through one writer, so they
        // cannot state the field differently.
        let p = style::Palette::plain();
        let notify = || config::view::NotifyView {
            events: vec![
                ("egress".to_string(), "always".to_string()),
                ("exec".to_string(), "always".to_string()),
            ],
            repeat_after: "300s".to_string(),
        };

        let mut view = app_detail::sample_app_detail_view();
        view.notify = notify();
        view.notify_origin = config::view::ProvenanceView::Inherited;
        let out = app_detail::render_app_detail(&view, &p, false);
        assert!(
            out.contains("notify:  always (a repeat waits 300s)  (inherited)"),
            "the per-app notify row must name the repeat window:\n{out}"
        );

        // The same fact on the baseline view, whose rendering this one now shares.
        let mut base = sample_config_view();
        base.notify = notify();
        base.notify_origin = config::view::ProvenanceView::Project;
        let baseline = render_config(&base, &p, false);
        assert!(
            baseline.contains("notify: always (a repeat waits 300s)  (project)"),
            "the baseline notify row must name the repeat window:\n{baseline}"
        );
    }

    /// `[fs]` is honored from a project nobody approved, and each of its three lists is printed
    /// by the three views that show it. The loader refuses an entry that carries a control
    /// character or one that reorders a line; each view escapes the list again, so a list a second
    /// producer builds cannot rewrite the grants it is printed among either.
    #[test]
    fn no_fs_list_can_rewrite_or_reorder_the_view_it_is_printed_in() {
        let p = style::Palette::plain();
        let hostile = || {
            vec![
                "a\u{1b}[2K\nfs deny: none".to_string(),
                "x\u{202e}vne.\u{202c}".to_string(),
            ]
        };
        let lines_of = |out: &str, label: &str| -> Vec<String> {
            out.lines()
                .filter(|l| l.trim_start().starts_with(label))
                .map(str::to_string)
                .collect()
        };

        let mut base = blank_config_view();
        base.fs_deny = hostile();
        base.fs_readonly = hostile();
        base.fs_scan = hostile();
        let grants = grants_section(&base, &p).expect("the view holds grants");

        let mut app = blank_app_view("x");
        app.fs_deny = hostile();
        app.fs_readonly = hostile();
        app.fs_scan = hostile();
        let mut row = String::new();
        app_row_fs(&mut row, &app, &p);

        let mut detail = app_detail::sample_app_detail_view();
        detail.fs_deny = hostile();
        detail.fs_readonly = hostile();
        detail.fs_scan = hostile();
        let detailed = app_detail::render_app_detail(&detail, &p, false);

        for (view, out) in [
            ("grants", &grants),
            ("app row", &row),
            ("detail", &detailed),
        ] {
            for label in ["fs deny:", "fs readonly:", "fs scan:"] {
                let lines = lines_of(out, label);
                assert_eq!(lines.len(), 1, "{view}: one `{label}` line:\n{out}");
                assert!(
                    !lines[0]
                        .chars()
                        .any(|c| c.is_control() || crate::diag::reorders(c)),
                    "{view}: {:?}",
                    lines[0]
                );
                assert!(
                    lines[0].contains(r"x\u{202e}vne.\u{202c}"),
                    "{view}: {:?}",
                    lines[0]
                );
            }
            assert!(!out.contains("\nfs deny: none"), "{view}: {out}");
        }
    }
}

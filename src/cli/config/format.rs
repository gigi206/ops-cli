//! The line-level formatters both `config show` documents share.
//!
//! The provenance vocabulary lives here — the one level to hue mapping behind every ` (global)` /
//! ` (project)` tag, in the baseline spelling and in the per-app one — together with the entry
//! lines a service, a package or a channel renders as. The network-posture preamble and the
//! `notify:` row are here for the same reason: the baseline view and the per-app view state the
//! same posture over the same data and differ only in the listing that follows it, so keeping the
//! shared half in one place is what stops the two from drifting, which they had already done.

use crate::{config, style};
use crate::{net_mode_word, short_rev};

/// The ` (default)` / ` (global)` / ` (project)` / ` (inherited)` provenance tag a line carries,
/// hued by level so a configured source stands out (global cyan, project green) while a built-in
/// default or an inherited baseline value stays dim. The *label text* is always emitted — color is
/// additive and (like every span) vanishes under a non-terminal — so captured output keeps the
/// bare `(global)` the integration tests pin.
pub(super) fn provenance_tag(origin: config::view::ProvenanceView, pal: &style::Palette) -> String {
    let (label, span) = provenance_parts(origin, pal);
    format!("  {span}({label}){r}", r = pal.reset)
}

/// The label and color span for a provenance level — the one place the level→hue mapping lives, so
/// the end-of-line [`provenance_tag`] and any inline use (the per-field `limits` cells) cannot
/// drift. A configured source is hued (global cyan, project green); a default or inherited value
/// stays dim.
pub(super) fn provenance_parts(
    origin: config::view::ProvenanceView,
    pal: &style::Palette,
) -> (&'static str, &'static str) {
    use config::view::ProvenanceView;
    match origin {
        ProvenanceView::Default => ("default", pal.dim),
        ProvenanceView::Global => ("global", pal.name),
        ProvenanceView::Project => ("project", pal.ok),
        ProvenanceView::Inherited => ("inherited", pal.dim),
        // A one-shot override is the final word for this invocation — flagged in warn hue so it
        // stands out from the persisted config layers.
        ProvenanceView::Override => ("override", pal.warn),
    }
}

/// The provenance tag for a field in the per-app detail view, hued by the same level scale but
/// labelled in the app's vocabulary: a value the app declaration set reads `app:global`/`app:project`
/// (not the baseline `global`/`project`), one it left to the baseline reads `inherited`.
pub(super) fn app_provenance_tag(
    origin: config::view::ProvenanceView,
    pal: &style::Palette,
) -> String {
    let (label, span) = app_provenance_parts(origin, pal);
    format!("  {span}({label}){r}", r = pal.reset)
}

/// The label and color span for a provenance level in the per-app view — the one place the app
/// vocabulary lives (so the inline `limits` cells and the end-of-line tag cannot drift). Same hues
/// as [`provenance_parts`]: a configured source is cyan/green, a default or inherited value dim.
pub(super) fn app_provenance_parts(
    origin: config::view::ProvenanceView,
    pal: &style::Palette,
) -> (&'static str, &'static str) {
    use config::view::ProvenanceView;
    match origin {
        ProvenanceView::Default => ("default", pal.dim),
        ProvenanceView::Global => ("app:global", pal.name),
        ProvenanceView::Project => ("app:project", pal.ok),
        ProvenanceView::Inherited => ("inherited", pal.dim),
        ProvenanceView::Override => ("override", pal.warn),
    }
}

/// The provenance tag for an optional origin — a per-entry value (an `env` variable, a bind) whose
/// declaring layer may not be recorded (an app overlay's binds carry none). Empty when unknown.
pub(super) fn opt_provenance_tag(
    origin: Option<config::view::ProvenanceView>,
    pal: &style::Palette,
) -> String {
    origin.map_or_else(String::new, |o| provenance_tag(o, pal))
}

/// The mode marker appended after a bind path: a warning-hued ` (rw)` for a read-write bind
/// (the more-privileged, exceptional case worth flagging), nothing for the read-only default.
pub(super) fn bind_mode_tag(writable: bool, pal: &style::Palette) -> String {
    if writable {
        format!(" {}(rw){}", pal.warn, pal.reset)
    } else {
        String::new()
    }
}

/// The settings of a filtering launch that decide how a permitted request is carried rather than
/// whether it is, each on a line of its own behind `indent`. Any other posture carries none.
///
/// The whole `[network]` table is trusted/global-only, and none of these is observable from inside
/// the cage: a client cannot see that its connection was reused, nor how old the address it reached
/// was. `sbx config` is where a project learns that a trusted layer set them.
///
/// Only what a layer moved off its default is named, in the same spirit as the capture line — never
/// a silent property of a launch, never noise for the common posture.
///
/// `defaults` names the **effective** posture instead, because that silence is ambiguous to a
/// reader who does not already know the product defaults: nothing printed means "reuse is on and
/// the cache is the built-in one", which is what someone asking for the details of a launch wants
/// spelled out. Only the settings the view keeps unset (`None`) can say *which* of the two they
/// are; `pool` and `ca_roots` arrive already collapsed to a `bool`.
pub(super) fn write_net_transport(
    o: &mut String,
    network: &config::view::NetworkView,
    indent: &str,
    defaults: bool,
    pal: &style::Palette,
) {
    use std::fmt::Write as _;
    let &config::view::NetworkView::Allowlist {
        pool,
        ca_roots,
        dns_cache_ttl,
        idle_timeout,
        max_connections,
        body_max_mb,
        ..
    } = network
    else {
        return;
    };
    let mut line = |s: &str| {
        let _ = writeln!(o, "{indent}{}", style::dim_prose(s, pal));
    };
    if !pool {
        line(
            "connection reuse: off (every request opens and validates its own upstream connection)",
        );
    } else if defaults {
        line(
            "connection reuse: on (a request may ride an upstream connection an earlier one left behind)",
        );
    }
    // The minimal anchor is the state worth naming unasked: it is what a tool that refuses a
    // one-certificate trust store trips over, and its own error blames the bundle.
    if !ca_roots {
        line(
            "cage ca: session CA only (no public roots; a tool that checks the store's shape may refuse it)",
        );
    } else if defaults {
        line("cage ca: session CA + public roots (an ordinary, full trust store)");
    }
    match dns_cache_ttl {
        Some(0) => line("dns cache: off (every request re-resolves)"),
        Some(secs) => line(&format!(
            "dns cache: {secs}s (a resolved address stands for that long)"
        )),
        None if defaults => line(&format!(
            "dns cache: {}s (built-in default; a resolved address stands for that long)",
            crate::allowlist::DEFAULT_DNS_CACHE_TTL.as_secs()
        )),
        None => {}
    }
    // Only meaningful where something is kept: `pool = false` holds nothing to age out, and the
    // line above already said so.
    if pool {
        match idle_timeout {
            Some(secs) => line(&format!(
                "idle timeout: {secs}s (a connection with nothing to carry is closed after that)"
            )),
            None if defaults => line(&format!(
                "idle timeout: {}s (built-in default; a connection with nothing to carry is \
                 closed after that)",
                crate::allowlist::DEFAULT_IDLE_TIMEOUT.as_secs()
            )),
            None => {}
        }
    }
    match max_connections {
        Some(max) => line(&format!(
            "max connections: {max} (one beyond it is refused `connection-cap`, not queued)"
        )),
        None if defaults => line(&format!(
            "max connections: {} (built-in default; one beyond it is refused `connection-cap`, \
             not queued)",
            crate::allowlist::DEFAULT_MAX_CONNECTIONS
        )),
        None => {}
    }
    match body_max_mb {
        Some(mb) => line(&format!(
            "body ceiling: {mb} MiB (the most of one request body held; a larger streamed upload \
             is refused)"
        )),
        None if defaults => line(&format!(
            "body ceiling: {} MiB (built-in default; the most of one request body held; a larger \
             streamed upload is refused)",
            crate::allowlist::DEFAULT_BODY_MAX / (1024 * 1024)
        )),
        None => {}
    }
}

/// Write the `notify:` row into `o`: the uniform mode (or the per-event breakdown when the events
/// disagree), followed by the repeat window whenever one is configured.
///
/// Written once because `sbx config show` and the per-app view state the same posture over the same
/// data and differ only in column spacing and in how they spell provenance. Keeping it in one place
/// is what stops them from drifting: they already had, on the repeat window, which this view named
/// and the app view dropped — so a reader of one app's configuration could not see that a repeated
/// refusal waits out a quiet period before it is reported again.
///
/// `pad` is the caller's spacing after the label and `tag` its rendered provenance, because the two
/// views align their columns differently and tag them from different vocabularies
/// ([`provenance_tag`] vs [`app_provenance_tag`]).
///
/// `head` is what the line opens with, its indent and its label; `indent` is that of the events
/// under it.
pub(super) fn write_notify(
    o: &mut String,
    n: &config::view::NotifyView,
    (head, indent): (&str, &str),
    tag: &str,
    pal: &style::Palette,
) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    let uniform = n
        .events
        .first()
        .filter(|(_, first)| n.events.iter().all(|(_, m)| m == first))
        .map(|(_, m)| m.clone());
    let every = if n.repeat_after.is_empty() {
        String::new()
    } else {
        format!(" {dim}(a repeat waits {}){r}", n.repeat_after)
    };
    match uniform {
        Some(mode) => {
            let _ = writeln!(o, "{head}{mode}{every}{tag}");
        }
        None => {
            let _ = writeln!(o, "{head}{dim}per event{r}{every}{tag}");
            for (event, mode) in &n.events {
                let _ = writeln!(o, "{indent}{dim}{event}{r} {mode}");
            }
        }
    }
}

/// Declared operations, a line each: the name, what it says it does, and which layer declared it.
/// Not the command, which is the whole contract `sbx task show` prints. Shared by the baseline
/// section and both views of an app, so an operation reads the same wherever it is declared.
pub(super) fn write_tasks(
    o: &mut String,
    tasks: &[config::view::TaskView],
    indent: &str,
    pal: &style::Palette,
) {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let width = tasks.iter().map(|t| t.name.len()).max().unwrap_or(0);
    for t in tasks {
        let described = match &t.description {
            Some(d) => format!("  {d}"),
            None => String::new(),
        };
        let _ = writeln!(
            o,
            "{indent}{n}{:<width$}{r}{described}  {dim}({}){r}",
            t.name,
            t.origin,
            width = width
        );
    }
}

/// The line naming the packages whose new releases are installed with no cooling-off period, or
/// `None` when every package waits for it.
pub(super) fn fresh_releases_line(names: &[String], pal: &style::Palette) -> Option<String> {
    let (dim, r) = (pal.dim, pal.reset);
    (!names.is_empty()).then(|| {
        format!(
            "{} {dim}(a new release is installed with no cooling-off period){r}",
            names.join(", ")
        )
    })
}

/// The line naming a traffic capture, or `None` when the posture captures nothing. A capture
/// retains the plaintext of every inspected exchange, so wherever a posture is shown it is stated —
/// never a silent property of a launch — in these words.
pub(super) fn capture_line(capture: &str, capture_max_kb: Option<u64>) -> Option<String> {
    if capture == "off" {
        return None;
    }
    let cap = match capture_max_kb {
        Some(kb) => format!("capture: {capture} (up to {kb} KiB per body)"),
        None => format!("capture: {capture}"),
    };
    Some(format!("{cap} — read it with `sbx net logs --with-body`"))
}

/// The line naming what a configured secret seen leaving through a WebSocket does, or `None` at the
/// default (`warn`). Stated for the reason a capture is: a tunnel closed on a sighting looks from
/// inside the cage exactly like one its peer closed.
pub(super) fn websocket_secret_line(websocket_secret: &str) -> Option<&'static str> {
    (websocket_secret != "warn")
        .then_some("websocket secret: block (a tunnel carrying one out is closed)")
}

/// The `network:` line and the posture preamble that precedes any rule listing: the mode word and
/// its provenance tag, the ask-timeout and ask-notice lines, the capture and websocket-secret
/// statements, and the transport block.
///
/// Written once because both views state the same posture and only their *rule listing* differs —
/// `sbx config show` groups rules by default action, the per-app view lists them flat. Keeping the
/// preamble in one place is what stops the two from drifting: one could otherwise explain a value,
/// `ask timeout: none` for instance, that the other prints bare.
///
/// `net_tag` is the caller's, because the provenance tag is rendered differently in the two views
/// (`provenance_tag` vs `app_provenance_tag`).
pub(super) fn write_net_posture_head(
    o: &mut String,
    network: &config::view::NetworkView,
    net_tag: &str,
    details: bool,
    pal: &style::Palette,
) {
    use config::view::NetworkView;
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    match network {
        NetworkView::Shared => {
            let _ = writeln!(o, "  {h}network:{r} shared {dim}(host network){r}{net_tag}");
        }
        NetworkView::Isolated => {
            let _ = writeln!(
                o,
                "  {h}network:{r} none {dim}(isolated — no network){r}{net_tag}"
            );
        }
        NetworkView::Allowlist {
            default_action,
            ask_timeout,
            ask_notice,
            capture,
            capture_max_kb,
            websocket_secret,
            ..
        } => {
            let _ = writeln!(
                o,
                "  {h}network:{r} {}{net_tag}",
                net_mode_word(*default_action)
            );
            if let Some(t) = ask_timeout {
                let shown = if t == "none" {
                    "none (wait indefinitely until answered)".to_string()
                } else {
                    t.clone()
                };
                let _ = writeln!(o, "    {dim}ask timeout: {shown}{r}");
            }
            if matches!(ask_notice, Some(false)) {
                let _ = writeln!(
                    o,
                    "    {}",
                    style::dim_prose(
                        "ask notice: off (parked requests are silent — answer via \
                         `sbx net pending`)",
                        pal
                    )
                );
            }
            if let Some(cap) = capture_line(capture, *capture_max_kb) {
                let _ = writeln!(o, "    {}", style::dim_prose(&cap, pal));
            }
            if let Some(line) = websocket_secret_line(websocket_secret) {
                let _ = writeln!(o, "    {}", style::dim_prose(line, pal));
            }
            write_net_transport(o, network, "    ", details, pal);
        }
    }
}

/// One `service:` line: the name, the command it runs, and the two qualifiers that change whether
/// and when it runs. Shared by the baseline section (four spaces) and an app overlay's expansion
/// (eight), so the two render identically and cannot drift.
///
/// The readiness gate is shown because its absence is the interesting half: a service with no gate
/// means the app starts without waiting for it, which is what someone debugging a race needs to
/// read. The enable condition is shown because it is the switch — the way to turn this off for one
/// launch without editing anything.
pub(super) fn service_line(
    s: &config::view::ServiceView,
    pal: &style::Palette,
    indent: &str,
) -> String {
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let mut line = format!("{indent}{n}{}{r} {}", s.name, s.cmd);
    if let Some(ready) = &s.ready {
        line.push_str(&format!(
            " {dim}(waits for :{} up to {}s){r}",
            ready.tcp, ready.timeout_secs
        ));
    }
    if let Some(cond) = &s.enable {
        line.push_str(&format!(" {dim}[only when {cond}]{r}"));
    }
    line
}

/// One package's detail line, indented by `indent`: `<name> -> <backend>:<locator>  (<detail>)`,
/// with the trust verdict and any `flake:` pin folded in. A withheld package takes the caution hue
/// and carries its reason; an admitted `flake:` package shows its pinned revision and `pinned`, or
/// `floating` when unpinned; every other backend shows its plain realisation. Shared by the
/// baseline `packages` section (indented four spaces) and an app overlay's `--details` expansion
/// (eight), so the two render identically and cannot drift. The identifier rides the name span, a
/// secondary detail is dimmed, a withheld reason is yellow — every span empty under a non-terminal.
pub(super) fn package_line(
    p: &config::view::PackageView,
    pal: &style::Palette,
    indent: &str,
) -> String {
    let (n, warn, dim, r) = (pal.name, pal.warn, pal.dim, pal.reset);
    match &p.withheld_reason {
        Some(reason) => format!(
            "{indent}{n}{}{r} -> {}:{}  {warn}(withheld: {reason}){r}",
            p.name, p.backend, p.locator
        ),
        None => match &p.pinned_rev {
            Some(rev) => format!(
                "{indent}{n}{}{r} -> {}:{}  {dim}@ {} ({}, pinned){r}",
                p.name,
                p.backend,
                p.locator,
                short_rev(rev),
                p.realised
            ),
            None if p.backend == "flake" => format!(
                "{indent}{n}{}{r} -> {}:{}  {dim}({}, floating){r}",
                p.name, p.backend, p.locator, p.realised
            ),
            None => format!(
                "{indent}{n}{}{r} -> {}:{}  {dim}({}){r}",
                p.name, p.backend, p.locator, p.realised
            ),
        },
    }
}

/// What a package's own table says, a line for each key it sets, under the package's line indented
/// by `indent`. Shown by `--details` alone, in the baseline section and in an app's, for a withheld
/// package like any other: it is what its approval would have run.
pub(super) fn write_package_table(
    o: &mut String,
    p: &config::view::PackageView,
    pal: &style::Palette,
    indent: &str,
) {
    use std::fmt::Write as _;
    let (dim, r) = (pal.dim, pal.reset);
    let under = format!("{indent}    ");
    if let Some(main) = &p.table.main {
        let _ = writeln!(
            o,
            "{under}{dim}main:{r} {main} {dim}(the program inside the artefact){r}"
        );
    }
    if !p.table.libs.is_empty() {
        let libs = p.table.libs.join(", ");
        let _ = writeln!(
            o,
            "{under}{dim}libs:{r} {libs} {dim}(the build patches against them too){r}"
        );
    }
    if let Some(resolve) = &p.table.resolve {
        let command = laid_out(resolve, &format!("{under}         "));
        let _ = writeln!(o, "{under}{dim}resolve:{r} {command}");
    }
}

/// `text`, a command that may carry an inline script, with each line after the first indented by
/// `indent`, so that none begins a line of the document it is shown in. An empty line stays empty:
/// it cannot pass for anything, and the document is left without trailing spaces.
pub(super) fn laid_out(text: &str, indent: &str) -> String {
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().to_string();
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(indent);
            out.push_str(line);
        }
    }
    out
}

/// One channel line's text (without the colored label): `<source> @ <short-rev>  (<origin>)`, or
/// `<source>  (<origin>)` when no revision has been locked. The source rides the name span (it is
/// the channel identifier), the shortened revision is dimmed (secondary detail), and the origin —
/// the per-channel provenance — is hued by level like every other provenance tag (default gray,
/// global cyan, project green), so a channel reads consistently with its neighbors while keeping
/// its richer wording (`project pin`). The revision is shortened here, a presentation choice; the
/// view model carries the full revision.
pub(super) fn channel_text(c: &config::view::ChannelView, pal: &style::Palette) -> String {
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let (_, span) = provenance_parts(channel_origin_kind(&c.origin), pal);
    match &c.locked_rev {
        Some(rev) => format!(
            "{n}{}{r} @ {dim}{}{r}  ({span}{}{r})",
            c.source,
            short_rev(rev),
            c.origin
        ),
        None => format!("{n}{}{r}  ({span}{}{r})", c.source, c.origin),
    }
}

/// A comma-joined list whose entries are written as [`crate::diag::visible`] writes them, for a field
/// a project supplies without a trust gate.
///
/// `[fs]` is honored from any source, so its lists reach this document from a repository nobody
/// approved. Each entry is screened where it is read — a control character is refused at load —
/// and this is the second wall on the surface itself. Nothing is cut: a path shown short would read
/// as another path.
pub(super) fn visible_list(entries: &[String]) -> String {
    entries
        .iter()
        .map(|e| crate::diag::visible(e))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Map a channel's origin *label* to its provenance level for coloring. The channel view carries
/// its origin as the richer display string `store::Origin::label` emits (`default`/`global`/`project
/// pin`), a closed, stable set; this colors it on the same gray/cyan/green scale as the other
/// provenance tags. The coupling to those exact labels is pinned by a test that routes the real
/// `Origin::label()` strings through here, so a rename fails loudly rather than silently degrading a
/// channel's origin to the dim default — which is also the safe fallback for any unrecognized label.
fn channel_origin_kind(label: &str) -> config::view::ProvenanceView {
    use config::view::ProvenanceView;
    match label {
        "global" => ProvenanceView::Global,
        "project pin" => ProvenanceView::Project,
        "override" => ProvenanceView::Override,
        _ => ProvenanceView::Default,
    }
}

/// Assert a rendered document is byte-for-byte its stored snapshot, naming the first line that
/// differs.
///
/// A bare `assert_eq!` over two multi-line documents prints each of them Debug-escaped on a single
/// line, where a one-character difference is unfindable. Reporting the line number with the
/// expected and the rendered text is what makes a failing snapshot say what changed, which is the
/// whole value of pinning the output rather than a substring of it.
#[cfg(test)]
pub(super) fn assert_snapshot(name: &str, expected: &str, actual: &str) {
    if expected == actual {
        return;
    }
    let expected_lines: Vec<&str> = expected.lines().collect();
    let actual_lines: Vec<&str> = actual.lines().collect();
    for (i, (e, a)) in expected_lines.iter().zip(actual_lines.iter()).enumerate() {
        assert!(
            e == a,
            "{name}: line {} differs\n  expected: {e:?}\n  rendered: {a:?}",
            i + 1
        );
    }
    panic!(
        "{name}: the snapshot has {} lines, the render {}\n  first unmatched: {:?}",
        expected_lines.len(),
        actual_lines.len(),
        expected_lines
            .get(actual_lines.len())
            .or_else(|| actual_lines.get(expected_lines.len()))
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;

    #[test]
    fn channel_origin_kind_tracks_the_real_store_origin_labels() {
        // `channel_origin_kind` colors by matching the channel's origin *label* — a string coupling
        // to `store::Origin::label()`. Route the REAL labels through it so a rename in
        // store/channel.rs fails here loudly, instead of silently degrading that channel's origin
        // to the dim default.
        use config::view::ProvenanceView;
        assert_eq!(
            channel_origin_kind(store::Origin::Default.label()),
            ProvenanceView::Default
        );
        assert_eq!(
            channel_origin_kind(store::Origin::Global.label()),
            ProvenanceView::Global
        );
        assert_eq!(
            channel_origin_kind(store::Origin::ProjectPin.label()),
            ProvenanceView::Project
        );
        assert_eq!(
            channel_origin_kind(store::Origin::Override.label()),
            ProvenanceView::Override
        );
    }
}

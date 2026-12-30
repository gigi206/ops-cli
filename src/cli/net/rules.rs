//! `sbx net rules` and the rule writers — everything that reads or writes one egress rule.
//!
//! The effective-policy listing and its manual-source variant, the config writers behind
//! `allow`/`unallow`/`deny`/`undeny`/`mute`/`unmute` with the trust gate they pass through, the
//! live-overlay injection a `--session` write performs, and the two rule presenters.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::{
    ALL_NEEDS_SESSION, FOR_NEEDS_SESSION, SESSION_IGNORES_FILE_SCOPE, admit_egress_rule,
    already_held, config_cwd, egress_dir_or_fail, fold_app_overlay, held_for, in_scope,
    net_mode_word, pending_session_context, persist_egress_rule, report_rule_write,
    session_scope_pids, split_for_flag, split_one_rule, split_session_flags,
};
use crate::{config, diag, sandbox, style};
use sandbox::given::Held;

use super::write_session_header;
use crate::cli::take_back::{self, Removal, TakeBack};

/// `sbx net rules [--source config|builtin|session] [--filter <substr>] [--json]`: list the effective
/// egress rules, each tagged by source, optionally filtered. Reflects the trust gate (an untrusted
/// project's rules are dropped), and does no launch / nix / network — the read-only posture of
/// `sbx config show` and `sbx test net`.
pub(super) fn net_rules(args: &[OsString]) -> ExitCode {
    use config::view::RuleSourceView;
    let mut source: Option<RuleSourceView> = None;
    let mut filter: Option<String> = None;
    let mut app: Option<String> = None;
    let mut json = false;
    let mut expand = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--expand") | Some("-e") => expand = true,
            Some("--app") | Some("-a") => {
                match crate::cli::option_value(it.next(), "net rules", "--app", "an app name") {
                    Ok(v) => app = Some(v.to_string()),
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                }
            }
            Some("--source") | Some("-s") => {
                let v = match crate::cli::option_value(
                    it.next(),
                    "net rules",
                    "--source",
                    "a value (config, builtin, session)",
                ) {
                    Ok(v) => v,
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                };
                source = Some(match rule_source(v) {
                    Ok(s) => s,
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                });
            }
            Some("--filter") | Some("-f") => {
                match crate::cli::option_value(it.next(), "net rules", "--filter", "a substring") {
                    Ok(v) => filter = Some(v.to_lowercase()),
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                }
            }
            _ => {
                diag::error(&format!(
                    "sbx: net rules: {}",
                    crate::cli::unexpected_argument(arg, &["net", "rules"])
                ));
                return ExitCode::from(2);
            }
        }
    }

    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    // `--source session` is live runtime state, not config: query the running sessions for the rules
    // loaded into their live overlay, rather than reading the static config policy. Scoped to this
    // project by default, or — with `-a <app>` — to that app's session(s), mirroring how
    // `sbx net allow --session -a <app>` scopes the load (`--app` here filters *which sessions* to
    // query, it does not fold a config overlay the way it does for the config/builtin sources).
    if source == Some(RuleSourceView::Manual) {
        return net_rules_manual(&cwd, app.as_deref(), filter.as_deref(), json);
    }

    let mut resolved = config::load(&cwd);
    for w in &resolved.warnings {
        diag::warn_config(w);
    }
    // Fold a named app's overlay so the rules listed are the *effective* set `sbx app <name>` would
    // launch with (its own posture, allow/deny, credentials), not the bare baseline — the same path
    // `sbx test net --app` uses, so the two read the same policy.
    if let Some(name) = &app
        && let Err(e) = fold_app_overlay(&mut resolved, name)
    {
        diag::error(&format!("sbx: net rules: {e}"));
        return ExitCode::from(2);
    }

    // A `--filter` is a search for a host, so it forces expansion: otherwise the substring would run
    // against a collapsed `@<group>` row and a host *inside* a group would be reported absent though
    // it is allowed — a filter must never hide a matching rule. (`sbx test net <url>` is the
    // authoritative "does this resolve" check regardless.)
    let expand = expand || filter.is_some();

    // The effective posture decides the mode word and whether there are rules at all. The built-in
    // built-in set is unioned by the proxy, which runs only under a filtering posture, so it is
    // absent (with every other rule) under `shared`/`none`.
    let (mode, all_rules) = match &resolved.network {
        config::NetworkPolicy::Shared => ("shared", Vec::new()),
        config::NetworkPolicy::Isolated => ("none", Vec::new()),
        config::NetworkPolicy::Allowlist(policy) => (
            net_mode_word(policy.default_action().into()),
            config::view::net_rules_view(policy, expand),
        ),
    };

    // Apply the source and substring filters (the substring is matched case-insensitively against
    // the rule text). `total` is the unfiltered count, so an empty result reads as "nothing matched
    // your filter" rather than "no rules at all".
    let total = all_rules.len();
    let shown: Vec<&config::view::NetRuleView> = all_rules
        .iter()
        .filter(|r| source.is_none_or(|s| r.source == s))
        .filter(|r| {
            filter
                .as_ref()
                .is_none_or(|f| r.rule.to_lowercase().contains(f))
        })
        .collect();

    if json {
        let value = serde_json::json!({
            "mode": mode,
            "rules": shown.iter().map(|r| (*r).clone()).collect::<Vec<_>>(),
        });
        crate::cli::print_document(&format!("{value}\n"));
        return ExitCode::SUCCESS;
    }

    // Name the posture in view: the baseline, or one app's effective overlay (matching the label
    // `sbx test net --app` prints, so the two commands read the same).
    let scope = app
        .as_ref()
        .map(|n| format!(" (app {n})"))
        .unwrap_or_default();
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    crate::cli::print_document(&render_net_rules(mode, &scope, &shown, total, &pal));
    ExitCode::SUCCESS
}

/// The rule source a `--source` value names, or the usage error that refuses it. The refused value
/// is quoted in its `Debug` form: [`diag::error`] keeps line breaks, and a value carrying one would
/// put a line of its own on stderr.
fn rule_source(value: &str) -> Result<config::view::RuleSourceView, String> {
    use config::view::RuleSourceView;
    match value {
        "config" => Ok(RuleSourceView::Config),
        "builtin" => Ok(RuleSourceView::Builtin),
        // `session` is the live `--session`-answered overlay; `manual` is kept as an accepted alias
        // for the same source.
        "session" | "manual" => Ok(RuleSourceView::Manual),
        other => Err(format!(
            "sbx: unknown rule source {other:?} (known: config, builtin, session)"
        )),
    }
}

/// The live overlay rules the sessions `pids` carry, merged and deduped, and whether any of them
/// could not be read: one that did not answer in full, or could not be asked at all, is named on
/// stderr rather than read as holding none. A session gone between the registry read and the query
/// is passed over in silence.
fn manual_rules_of(
    data_dir: &Path,
    pids: impl IntoIterator<Item = u32>,
) -> (Vec<config::view::NetRuleView>, bool) {
    use config::view::{NetRuleKind, NetRuleView, RuleSourceView};
    let mut rules: Vec<NetRuleView> = Vec::new();
    // Where each rule is listed, so one several sessions hold is listed once without a scan of the
    // list per row.
    let mut listed: std::collections::HashMap<(NetRuleKind, String), usize> =
        std::collections::HashMap::new();
    let mut unanswered = false;
    for pid in pids {
        let rows = match sandbox::control::query_manual(data_dir, pid) {
            Ok(rows) => rows,
            // The session ended between the registry read and the query.
            Err(e) if sandbox::control::session_gone(&e) => continue,
            // Reached or not, it answered nothing about its rules, so it is named rather than read
            // as holding none.
            Err(e) => {
                crate::cli::warn_unread("net rules", pid, &e, "its rules are not listed");
                unanswered = true;
                continue;
            }
        };
        for row in rows {
            // A live rule crosses the control socket as text, so its reach is re-derived here
            // through the same classifier that admitted it. An unclassifiable row cannot be in the
            // overlay (the loader validates first), so the fallback is unreachable in practice and
            // errs toward the unlabelled, never toward a false "opens every host".
            let catch_all = crate::allowlist::classify(&row.rule)
                .map(|r| r.opens_every_host())
                .unwrap_or(false);
            let view = NetRuleView {
                kind: match row.kind {
                    sandbox::control::ManualKind::Allow => NetRuleKind::Allow,
                    sandbox::control::ManualKind::Deny => NetRuleKind::Deny,
                    sandbox::control::ManualKind::Mute => NetRuleKind::Mute,
                },
                source: RuleSourceView::Manual,
                rule: row.rule,
                group: None,
                catch_all,
                left: row.left,
            };
            match listed.entry((view.kind, view.rule.clone())) {
                std::collections::hash_map::Entry::Vacant(free) => {
                    free.insert(rules.len());
                    rules.push(view);
                }
                // Listed with the time of the session that holds it longest, which none outlives.
                std::collections::hash_map::Entry::Occupied(at) => {
                    let left = &mut rules[*at.get()].left;
                    *left = left.zip(view.left).map(|(one, other)| one.max(other));
                }
            }
        }
    }

    (rules, unanswered)
}

/// `sbx net rules --source session`: the live overlay rules this project's running sessions carry —
/// loaded with `sbx net allow|deny --session` or remembered from a `sbx net pending … --session`
/// answer. These live in the sessions' memory (not config) and are gone when the sessions end. The
/// proxy folds them into its effective policy, so they apply in any filtering posture, not only
/// `ask`. Cross-references the registry to find the sessions for this project (by the
/// canonical project root the registry keys on), queries each one's control socket, and lists the
/// merged, deduped rules. No config read, no launch, no nix.
fn net_rules_manual(cwd: &Path, app: Option<&str>, filter: Option<&str>, json: bool) -> ExitCode {
    use config::view::NetRuleView;
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    // Which sessions to query, resolved as a `--session` load resolves the sessions it loads into:
    // `-a <app>` selects that app's session(s) across projects (an app's live rules are the same
    // wherever it runs), otherwise this project's, keyed by the canonical project root. A cwd that
    // cannot be canonicalized is an error rather than a project no session runs in, which would
    // list nothing and succeed.
    let (project_pids, app_pids) = match session_scope_pids(&data_dir, app.is_some(), app, cwd) {
        Ok(filters) => filters,
        Err(code) => return code,
    };
    let pids = sandbox::control::session_pids(&data_dir)
        .into_iter()
        .filter(|pid| in_scope(*pid, &project_pids, &app_pids));
    let scope = app
        .map(|name| format!(" (app: {})", diag::visible(name)))
        .unwrap_or_default();

    // Merge + dedup the manual rules across this project's sessions.
    let (rules, unanswered) = manual_rules_of(&data_dir, pids);

    let listed = if unanswered {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    let total = rules.len();
    let shown: Vec<&NetRuleView> = rules
        .iter()
        .filter(|r| filter.is_none_or(|f| r.rule.to_lowercase().contains(f)))
        .collect();

    if json {
        let value = serde_json::json!({
            "mode": "session",
            "rules": shown.iter().map(|r| (*r).clone()).collect::<Vec<_>>(),
        });
        crate::cli::print_document(&format!("{value}\n"));
        return listed;
    }

    // An empty listing is a claim about every session in reach, so it is not printed while one of
    // them did not answer; the warnings above say which.
    if total == 0 && unanswered {
        return listed;
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    crate::cli::print_document(&render_net_rules("session", &scope, &shown, total, &pal));
    listed
}

/// Render the egress rule listing — a pure presenter (so its colored layout is asserted in a test):
/// a header naming the effective mode, then one line per shown rule (`allow`/`deny` keyword, the
/// rule as a cyan identifier matching `sbx config`, the source dim). `shared`/`none` carry no rules
/// and say so; an empty result distinguishes "no rules declared" from "nothing matched the filter".
fn render_net_rules(
    mode: &str,
    scope: &str,
    shown: &[&config::view::NetRuleView],
    total: usize,
    pal: &style::Palette,
) -> String {
    use config::view::{NetRuleKind, RuleSourceView};
    use std::fmt::Write as _;
    let (h, n, ok, err, dim, r) = (pal.head, pal.name, pal.ok, pal.err, pal.dim, pal.reset);
    let mut o = String::new();

    match mode {
        "shared" => {
            let _ = writeln!(
                o,
                "{h}network{scope}:{r} shared {dim}— no egress rules (host network, no proxy){r}"
            );
            return o;
        }
        "none" => {
            let _ = writeln!(
                o,
                "{h}network{scope}:{r} none {dim}— no egress rules (no network){r}"
            );
            return o;
        }
        // A filtering posture: name it and frame what the rules mean.
        "allow" => {
            let _ = writeln!(
                o,
                "{h}network{scope}:{r} allow {dim}— denylist: every public host reaches except the deny rules{r}"
            );
        }
        "ask" => {
            let _ = writeln!(
                o,
                "{h}network{scope}:{r} ask {}",
                style::dim_prose(
                    "— an unmatched host parks for a live `sbx net pending` decision; \
                     allow rules auto-pass, deny rules auto-fail",
                    pal
                )
            );
        }
        // The live session-rule listing (`--source session`): runtime rules from `--session`
        // answers, not config — framed as such so they are not mistaken for the static policy.
        "session" => {
            // `scope` is ` (app: <name>)` when `-a` narrowed the query, else empty (this project).
            let where_ = if scope.is_empty() {
                "this project's running sessions".to_string()
            } else {
                format!("that app's running sessions{scope}")
            };
            let _ = writeln!(
                o,
                "{h}session egress rules{r} {}",
                style::dim_prose(
                    &format!(
                        "— live, loaded with `sbx net allow|deny --session` \
                         (or a `sbx net pending … --session` answer) into {where_} (gone when they end)"
                    ),
                    pal
                )
            );
        }
        _ => {
            let _ = writeln!(
                o,
                "{h}network{scope}:{r} deny {dim}— allowlist: only the listed and built-in hosts reach{r}"
            );
        }
    }

    if shown.is_empty() {
        let note = if total == 0 {
            "(no rules declared)"
        } else {
            "(no rules match the filter)"
        };
        let _ = writeln!(o, "  {dim}{note}{r}");
        return o;
    }

    for rule in shown {
        let source = match rule.source {
            RuleSourceView::Config => "config",
            RuleSourceView::Builtin => "builtin",
            RuleSourceView::Manual => "session",
        };
        // A group-expanded rule notes its origin `@<group>` beside the source — but only in the
        // expanded view: a collapsed row's text is already `@<group>`, so the annotation would just
        // repeat it.
        let tag = match &rule.group {
            Some(g) if rule.rule != format!("@{g}") => format!("{source}, @{g}"),
            _ => source.to_string(),
        };
        let tag = match rule.left {
            Some(secs) => format!("{tag}, {} left", crate::format_age(secs)),
            None => tag,
        };
        // A catch-all regex is the one rule whose text does not show its reach — `re:.*`, a bare
        // `re:`, `re:^https://` all read as "a pattern" and mean "every host". The grammar refuses a
        // bare `*` so that a policy reads as what it does; saying so here keeps that promise for the
        // spelling it does accept. Verdict-neutral: the rule is listed exactly as declared.
        let tag = if rule.catch_all {
            format!("{tag}, matches every host")
        } else {
            tag
        };
        // Escaped on the way out, not on the way in: the classifier refuses a control byte in a
        // rule, which is where that fact belongs, but this listing renders whatever a config file
        // holds and a file is not re-classified when it is read. A newline would put a rule on two
        // lines here and an escape sequence would repaint the rows around it, so the render does
        // not rest on the writer's gate. A character that reorders the line is shown for what it
        // is, as `sbx config show` and a review show it. The comparison that built `tag` above is
        // on the declared text, because that is a decision rather than a rendering.
        let text = diag::visible(&rule.rule);
        match rule.kind {
            NetRuleKind::Allow => {
                let _ = writeln!(o, "  {ok}allow{r} {n}{text}{r}  {dim}({tag}){r}");
            }
            NetRuleKind::Deny => {
                let _ = writeln!(o, "  {err}deny{r}  {n}{text}{r}  {dim}({tag}){r}");
            }
            // A `mute` (`dontaudit`) rule suppresses the log line of a request that is *denied*
            // anyway — dim, so it never reads as a third verdict beside allow/deny.
            NetRuleKind::Mute => {
                let _ = writeln!(o, "  {dim}mute{r}  {n}{text}{r}  {dim}({tag}){r}");
            }
        }
    }
    o
}

/// `sbx net allow|deny <rule> [--local|--global] [--app <name>]`: persist an egress rule
/// to a config file. The rule is validated up front (fail-closed), then `manage::add_egress_rule`
/// places it per the posture matrix. A write to the project `.sbx.toml` is trust-gated: it must be
/// absent or already trusted (else refuse — never bless an unreviewed file by appending), and is
/// re-trusted after the write so the rule takes effect. The global config is trusted by location
/// (no gate). `--app <name>` targets the app's own `[app.<name>.network]`.
pub(super) fn net_add_rule(list: config::manage::EgressList, args: &[OsString]) -> ExitCode {
    // The list is also the rule's classification slot: a refused `*` catch-all then names the escape
    // hatch this verb's author was reaching for, rather than one shared pointer that fits only
    // `allow` (and tells a `deny` author to open the network — the exact opposite of the intent).
    let slot = list.slot();
    let verb = slot.label();

    let (time, rest) = match split_for_flag(args) {
        Ok(split) => split,
        Err(e) => {
            diag::error(&format!("sbx: net {verb}: {e}"));
            return ExitCode::from(2);
        }
    };
    if time.is_some() && matches!(list, config::manage::EgressList::Mute) {
        diag::error("sbx: net mute: --for does not apply (a session holds a mute until it ends)");
        return ExitCode::from(2);
    }
    let (session, all, rest) = split_session_flags(&rest);
    let (parsed, rule) = match split_one_rule("net", verb, &rest) {
        Ok(v) => v,
        Err(code) => return code,
    };
    // Admitted before touching any file or session (fail-closed), through the same definition the
    // shared writer applies — this call is what covers the `--session` path, which writes no config
    // and so never reaches that writer.
    let is_group = rule.trim().starts_with('@');
    if let Err(e) = admit_egress_rule(&rule, slot) {
        diag::error(&format!("sbx: {e}"));
        return ExitCode::from(2);
    }

    if session {
        // `--session` writes no config file, so the file-scope flags do not apply — point at the
        // session-scope flags instead of silently ignoring a `--global` the user expected to matter.
        if parsed.scope_explicit {
            diag::error(SESSION_IGNORES_FILE_SCOPE);
            return ExitCode::from(2);
        }
        // A `@group` is expanded from the config at launch; the live overlay has no group vocabulary,
        // so it cannot carry one. Point at the two ways to use a group.
        if is_group {
            diag::error(
                "sbx: --session cannot load a @group (a group is expanded from the config at launch) \
                 — pass the concrete rules, or add the group to the config without --session",
            );
            return ExitCode::from(2);
        }
        let cwd = match config_cwd() {
            Ok(d) => d,
            Err(code) => return code,
        };
        let held = time.unwrap_or(Held::Session);
        return net_inject_session(list, &rule, held, all, parsed.app.as_deref(), &cwd);
    }

    if time.is_some() {
        diag::error(FOR_NEEDS_SESSION);
        return ExitCode::from(2);
    }

    // `--all` is a session-scope widener, meaningless for a config write (which targets one file).
    if all {
        diag::error(ALL_NEEDS_SESSION);
        return ExitCode::from(2);
    }

    // `sbx net allow|deny` resolves a `--local` scope against the cwd, as one expects of a command
    // run in a project.
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let written = persist_egress_rule(list, &rule, &parsed.scope, parsed.app.as_deref(), &cwd);
    report_rule_write(written.map_err(|failed| (failed.code, failed.message)))
}

/// `sbx net unallow|undeny|unmute <rule> [--local|--global] [-a <app>]`: remove one egress
/// rule from a config file — the inverse of `sbx net allow|deny|mute`, so a rule is undone with the
/// vocabulary it was written in. Idempotent (removing a rule that is not there is a reported no-op,
/// not an error); a project `.sbx.toml` write is trust-gated and re-trusted exactly like the add
/// path. `--session` takes it back from the running sessions that were given it instead
/// ([`net_retract_session`]).
///
/// The posture is deliberately left alone. `sbx net allow` sets one because a rule without it
/// decides nothing; taking the rule back out cannot leave that inert state behind, so removing the
/// last `allow` leaves the closed posture in place — an empty allowlist under `deny`, which is
/// stricter than what was there before, never looser.
pub(super) fn net_remove_rule(list: config::manage::EgressList, args: &[OsString]) -> ExitCode {
    let (verb, _) = removal_words(list);
    let Removal {
        scope: parsed,
        rule,
        from,
    } = match take_back::removal("net", verb, args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    if let take_back::From::Sessions { all } = from {
        return net_retract_session(list, &rule, all, parsed.app.as_deref(), &cwd);
    }
    report_rule_write(persist_egress_removal(
        list,
        &rule,
        &parsed.scope,
        parsed.app.as_deref(),
        &cwd,
    ))
}

/// `sbx net unallow|undeny|unmute <rule> --session [-a <app>] [--all]`: have the running session(s) in
/// scope, as [`net_inject_session`] scopes them, let go of a rule they were given, by `--session` or
/// by the answer to a request. Their next request is decided without it; what it let through runs on.
///
/// The rule is not validated, as a config file's is not on its way out: the text a session lists may
/// be one no rule could be written as, and one it does not hold is reported as such.
fn net_retract_session(
    list: config::manage::EgressList,
    rule: &str,
    all: bool,
    app: Option<&str>,
    cwd: &Path,
) -> ExitCode {
    use sandbox::control;
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let asked = TakeBack {
        noun: removal_words(list).1,
        rule,
        all,
        app,
        cwd,
        holding: "egress filtering",
    };
    take_back::take_back(&asked, &data_dir, control::session_pids(&data_dir), |pid| {
        control::retract_rule(&data_dir, pid, list.into(), rule)
    })
}

/// `sbx net allow|deny <rule> --session [--for <time>] [-a <app>] [--all]`: load a rule into the
/// **live overlay** of the running session(s) instead of a config file — the proactive sibling of
/// `sbx net pending allow|deny <id> --session`, which remembers a decision for a request that already
/// parked. It writes no file (so it never re-trusts a project the way a config write does) and the
/// rule dies with the session, or before it when `held` is a time. Scope: by default the **current
/// project's** sessions; `-a <app>` narrows to that app's; `--all` widens to every reachable session. The proxy folds the overlay into its effective policy
/// in every filtering posture (allowlist, denylist, `ask`), so a loaded rule decides immediately
/// wherever it lands; a session running an sbx whose control server predates `REMEMBER` refuses the
/// load and is named in the report rather than silently skipped. The exit code is
/// [`crate::session_load_code`]'s.
fn net_inject_session(
    list: config::manage::EgressList,
    rule: &str,
    held: Held,
    all: bool,
    app: Option<&str>,
    cwd: &Path,
) -> ExitCode {
    use config::manage::EgressList;
    // `allow`/`deny` load a verdict rule; `mute` loads a log-suppression rule (a different overlay
    // and control verb), so the injection call is dispatched per-list in the loop below.
    let verb = match list {
        EgressList::Allow => "allow",
        EgressList::Deny => "deny",
        EgressList::Mute => "mute",
    };
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (project_pids, app_pids) = match session_scope_pids(&data_dir, all, app, cwd) {
        Ok(filters) => filters,
        Err(code) => return code,
    };

    let context = pending_session_context(&data_dir);
    let mut report = LoadReport::default();
    for pid in sandbox::control::session_pids(&data_dir) {
        if !in_scope(pid, &project_pids, &app_pids) {
            continue;
        }
        // A mute loads through the dedicated mute overlay (`REMEMBER MUTE`); allow/deny load a
        // verdict rule (`REMEMBER ALLOW|DENY`).
        let injected = match list {
            EgressList::Mute => sandbox::control::inject_mute(&data_dir, pid, rule),
            EgressList::Allow => sandbox::control::inject_rule(
                &data_dir,
                pid,
                sandbox::control::Verdict::Allow,
                rule,
                held,
            ),
            EgressList::Deny => sandbox::control::inject_rule(
                &data_dir,
                pid,
                sandbox::control::Verdict::Deny,
                rule,
                held,
            ),
        };
        match injected {
            Ok(sandbox::control::InjectOutcome::Loaded) => report.loaded.push(pid),
            Ok(sandbox::control::InjectOutcome::Kept) => report.kept.push(pid),
            Ok(sandbox::control::InjectOutcome::Refused) => report.refused.push(pid),
            Ok(sandbox::control::InjectOutcome::Unconfirmed) => report.unconfirmed.push(pid),
            // The session ended between the directory read and the load.
            Err(e) if sandbox::control::session_gone(&e) => {}
            // Reached or not, it did not say whether it took the rule: named, so a load that may not
            // be in force there does not read as one that reached nothing.
            Err(e) => report.unread.push((pid, e)),
        }
    }
    // What was loaded is the answer, on stdout; what was not is said on stderr, as the `[proc]` load
    // and a config write say it, so a script reading stdout never takes a shortfall for a load.
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    out!(
        "{}",
        render_inject(verb, rule, held, &report.loaded, &context, &pal)
    );
    if !report.kept.is_empty() {
        diag::warn(&already_held(verb, &report.kept));
    }
    let (errors, hint) = inject_shortfall(verb, rule, all, app, &report);
    for error in &errors {
        diag::error(error);
    }
    if let Some(hint) = hint {
        diag::hint(&hint);
    }
    // A session in scope that does not hold the rule, or a load that reached none, is not a success
    // a script may go on from. One that could not be asked is in the state an unconfirmed one is in:
    // whether the rule decides its requests is not known, and running the load again settles it.
    crate::session_load_code(
        report.loaded.len() + report.kept.len(),
        report.refused.len(),
        report.unconfirmed.len() + report.unread.len(),
    )
}

/// How the sessions in scope answered one `--session` rule load, each pid in one list.
#[derive(Default)]
struct LoadReport {
    /// Took the rule: their proxy decides requests by it.
    loaded: Vec<u32>,
    /// Already held it until they end, so the time asked for changed nothing.
    kept: Vec<u32>,
    /// Refused it: an older server, or a rule it could not classify.
    refused: Vec<u32>,
    /// Kept it, and their proxy did not confirm it decides requests.
    unconfirmed: Vec<u32>,
    /// Could not be asked, each with why: whether they hold the rule is not known.
    unread: Vec<(u32, std::io::Error)>,
}

/// Render what a `--session` rule load loaded: the live sessions that took the rule, with their
/// agent/project context so a cross-agent reach is visible, and where the rule can be seen. Empty
/// when none took it; what was not applied is [`inject_shortfall`]'s. A pure presenter, its palette
/// comes from the caller.
fn render_inject(
    verb: &str,
    rule: &str,
    held: Held,
    loaded: &[u32],
    context: &[(u32, PathBuf, String)],
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (h, r) = (pal.head, pal.reset);
    let mut o = String::new();
    if !loaded.is_empty() {
        // The grammar that admitted the rule refuses a control byte but not a character that
        // reorders a line (U+202E), which a `re:` pattern may carry; standard output writes text as
        // given, so the rule is written as the listing writes it.
        let rule = diag::visible(rule);
        let time = held_for(held);
        let _ = writeln!(
            o,
            "{}",
            style::paint_spans(
                &format!(
                    "{h}loaded {verb} rule `{rule}` into {} live session(s){time}:{r}",
                    loaded.len()
                ),
                pal.name,
                pal.head,
                pal
            )
        );
        for pid in loaded {
            write_session_header(&mut o, *pid, context, pal);
        }
        // The rule is live-only, never written to config — so plain `sbx net rules` (the config
        // policy) will not show it. Point at where it *is* visible.
        let _ = writeln!(
            o,
            "  {}",
            style::dim_prose(
                "see it with `sbx net rules --source session` (it is not in the config)",
                pal
            )
        );
    }
    o
}

/// What a `--session` rule load did not apply ([`LoadReport`]), as the errors and the hint stderr
/// carries: the sessions an older server refused it in, the ones that kept it without their proxy
/// confirming it decides requests, the ones that could not be asked, each with why, and, when no
/// session in scope took it at all, that fact and the config write that persists the rule instead. The hint carries the `--app <name>` scope when one was given, so
/// it can be pasted as it is.
fn inject_shortfall(
    verb: &str,
    rule: &str,
    all: bool,
    app: Option<&str>,
    report: &LoadReport,
) -> (Vec<String>, Option<String>) {
    let LoadReport {
        loaded,
        kept,
        refused,
        unconfirmed,
        unread,
    } = report;
    let pids = |pids: &[u32]| {
        pids.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut errors = Vec::new();
    if !refused.is_empty() {
        errors.push(format!(
            "sbx: session(s) {} refused the rule (an older sbx without --session rule support, or \
             without --for).",
            pids(refused)
        ));
    }
    if !unconfirmed.is_empty() {
        errors.push(format!(
            "sbx: session(s) {} kept the rule, but their proxy did not confirm it decides requests \
             — run the command again to push it once more.",
            pids(unconfirmed)
        ));
    }
    for (pid, e) in unread {
        errors.push(crate::cli::unread_rule(*pid, "load", e));
    }
    if !loaded.is_empty() || !kept.is_empty() {
        return (errors, None);
    }
    // Nothing took the rule: no session with egress filtering is running in scope.
    if refused.is_empty() && unconfirmed.is_empty() && unread.is_empty() {
        let scope = crate::cli::session_scope_named(app, all);
        errors.push(format!(
            "sbx: no reachable session with egress filtering for {scope} — nothing to load the \
             rule into."
        ));
    }
    // Each word as a shell reads it back, so the command can be pasted: a `*.example.com` or a
    // `re:` pattern with a space in it would otherwise be expanded or split by the shell.
    let word = config::view::shell_word;
    let app_flag = app
        .map(|a| format!(" --app {}", word(a)))
        .unwrap_or_default();
    let hint = format!(
        "     to pre-decide it for the next launch, persist it: sbx net {verb} {}{app_flag}",
        word(rule)
    );
    (errors, Some(hint))
}

/// The removal verb and the rule noun for one egress list: `sbx net unallow` takes an `allow` rule
/// back out, `undeny` a `deny`, `unmute` a `mute`. One spelling for all of it, so the usage errors,
/// the help lookup and the confirmation sentence cannot drift from the verb the user actually typed.
///
/// Its `[proc]` twin is `cli::proc::removal_words`, deliberately a separate function: the two match
/// over unrelated enums, and a trait to share five lines would cost more than it saves.
fn removal_words(list: config::manage::EgressList) -> (&'static str, &'static str) {
    match list {
        config::manage::EgressList::Allow => ("unallow", "allow"),
        config::manage::EgressList::Deny => ("undeny", "deny"),
        config::manage::EgressList::Mute => ("unmute", "mute"),
    }
}

/// Remove an egress `rule` from the scoped config file — the removal sibling of
/// [`persist_egress_rule`], behind `sbx net unallow|undeny|unmute`. A rule that is not present is a
/// reported no-op (no write, no re-trust). Same scope vocabulary, trust-gate, and error codes as the
/// add path: a `-c <file>` scope or an untrusted project config is code `2`; a trust-store/write/
/// re-trust failure is code `1`.
fn persist_egress_removal(
    list: config::manage::EgressList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, (u8, String)> {
    // A project `.sbx.toml` edit is trust-gated and re-trusted, exactly like the add path — removing
    // a rule still rewrites the file, so it must not silently bless an untrusted one.
    crate::persist_removal(
        "net",
        removal_words(list),
        rule,
        scope,
        app,
        base,
        |path, app_key| config::manage::remove_egress_rule(path, app_key, list, rule),
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    /// A [`LoadReport`] of the four lists.
    fn report<const N: usize>(
        loaded: &[u32],
        refused: &[u32],
        unconfirmed: &[u32],
        unread: [(u32, std::io::Error); N],
    ) -> LoadReport {
        LoadReport {
            loaded: loaded.to_vec(),
            kept: Vec::new(),
            refused: refused.to_vec(),
            unconfirmed: unconfirmed.to_vec(),
            unread: unread.into(),
        }
    }

    /// A session gone between the registry read and the query is passed over in silence; one that
    /// could not be asked for another reason is named and makes the listing incomplete, rather than
    /// being read as holding no rules. The second is a socket path too long to connect to, an error
    /// that is neither a session gone nor one that answered short.
    #[test]
    fn a_session_that_cannot_be_asked_is_named_and_one_gone_is_not() {
        let tmp = crate::testutil::TmpDir::new();
        let (rules, unanswered) = manual_rules_of(tmp.path(), [4242]);
        assert!(rules.is_empty());
        assert!(!unanswered, "a session with no socket has ended");

        let deep = tmp.path().join("d".repeat(120));
        std::fs::create_dir_all(&deep).unwrap();
        let (rules, unanswered) = manual_rules_of(&deep, [4242]);
        assert!(rules.is_empty());
        assert!(
            unanswered,
            "a session that could not be asked leaves the listing incomplete"
        );
    }

    /// A rule several sessions hold is listed once, and the same text under another kind is a rule of
    /// its own.
    #[test]
    fn a_rule_several_sessions_hold_is_listed_once() {
        let data = crate::testutil::TmpDir::new();
        let sessions = [
            stand_in_session(
                data.path(),
                424_270,
                "manual allow a.test\nmanual deny a.test\nok".to_string(),
            ),
            stand_in_session(
                data.path(),
                424_271,
                "manual allow a.test\nmanual allow b.test\nok".to_string(),
            ),
        ];
        let (rules, unanswered) = manual_rules_of(data.path(), [424_270, 424_271]);
        for (socket, session) in sessions {
            assert_eq!(received(&socket, session), "RULES");
        }
        assert!(!unanswered);
        let listed: Vec<_> = rules
            .iter()
            .map(|r| (r.kind == config::view::NetRuleKind::Allow, r.rule.as_str()))
            .collect();
        assert_eq!(
            listed,
            [(true, "a.test"), (false, "a.test"), (true, "b.test")]
        );
    }

    /// A rule given for a time is listed with what is left of it, the longest where several sessions
    /// hold it, and with none where one holds it until it ends: it decides somewhere until then.
    #[test]
    fn a_rule_held_for_a_time_is_listed_with_the_longest_left() {
        let data = crate::testutil::TmpDir::new();
        let answers = [
            "left=60\nmanual allow a.test\nleft=60\nmanual allow b.test\nok",
            "left=5400\nmanual allow a.test\nmanual allow b.test\nok",
            "left=5\nmanual allow a.test\nleft=5\nmanual allow b.test\nok",
        ];
        let sessions: Vec<_> = (424_280u32..)
            .zip(answers)
            .map(|(pid, answer)| (pid, stand_in_session(data.path(), pid, answer.to_string())))
            .collect();
        let pids: Vec<u32> = sessions.iter().map(|(pid, _)| *pid).collect();
        let (rules, unanswered) = manual_rules_of(data.path(), pids);
        for (_, (socket, session)) in sessions {
            assert_eq!(received(&socket, session), "RULES");
        }
        assert!(!unanswered);
        let listed: Vec<_> = rules.iter().map(|r| (r.rule.as_str(), r.left)).collect();
        assert_eq!(listed, [("a.test", Some(5400)), ("b.test", None)]);

        let refs: Vec<_> = rules.iter().collect();
        let out = render_net_rules("deny", "", &refs, refs.len(), &style::Palette::plain());
        assert!(out.contains("allow a.test  (session, 1h30m left)"), "{out}");
        assert!(out.contains("allow b.test  (session)"), "{out}");
        let row = |at: usize| serde_json::to_value(&rules[at]).unwrap();
        assert_eq!(row(0)["left"], 5400);
        assert_eq!(row(1).get("left"), None);
    }

    /// A load for a time asks each session for it. One that already holds the rule until it ends has
    /// it in force, so the load succeeds, though the time changed nothing there; one whose sbx knows
    /// no such time refuses the load rather than hold the rule for good.
    #[test]
    fn a_rule_loaded_for_a_time_reaches_the_session_with_it() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};

        let _lock = env_lock();
        for (reply, code) in [("ok", 0), ("ok kept", 0), ("err bad-request", 1)] {
            let data = TmpDir::new();
            let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
            let (socket, session) = stand_in_session(data.path(), 424_290, reply.to_string());
            let got = net_inject_session(
                config::manage::EgressList::Allow,
                "api.test",
                crate::sandbox::given::tests::HOUR,
                true,
                None,
                data.path(),
            );
            assert_eq!(
                received(&socket, session),
                "REMEMBER FOR 3600 ALLOW api.test"
            );
            let want = format!("{:?}", ExitCode::from(code));
            assert_eq!(format!("{got:?}"), want, "{reply}");
        }
        let plain = style::Palette::plain();
        let hour = crate::sandbox::given::tests::HOUR;
        assert!(
            render_inject("allow", "a.test", hour, &[7], &[], &plain)
                .starts_with("loaded allow rule `a.test` into 1 live session(s) for 1h00m:")
        );
    }

    /// A stand-in for session `pid` under `data`: its egress control socket answers the one rule
    /// load it accepts with `reply`, and the thread hands back the command it received.
    fn stand_in_session(
        data: &Path,
        pid: u32,
        reply: String,
    ) -> (PathBuf, std::thread::JoinHandle<String>) {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let egress = data.join("egress");
        std::fs::create_dir_all(&egress).expect("create the control directory");
        let socket = egress.join(format!("control-{pid}.sock"));
        let listener = UnixListener::bind(&socket).expect("bind the stand-in control socket");
        let session = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept the rule load");
            let mut cmd = String::new();
            BufReader::new(&stream)
                .read_line(&mut cmd)
                .expect("read the command");
            (&stream)
                .write_all(format!("{reply}\n").as_bytes())
                .expect("write the reply");
            cmd.trim_end().to_string()
        });
        (socket, session)
    }

    /// The command a stand-in session received. A stand-in still waiting on `accept` (the load never
    /// reached it) is unblocked first, so a failure reports itself instead of hanging the suite.
    fn received(socket: &Path, session: std::thread::JoinHandle<String>) -> String {
        use std::io::Write;
        if let Ok(poke) = std::os::unix::net::UnixStream::connect(socket) {
            let _ = (&poke).write_all(b"QUIT\n");
        }
        session.join().expect("the stand-in session thread")
    }

    /// Each removal verb has the sessions in scope let go of its own kind of rule, and a config file
    /// is left alone.
    #[test]
    fn a_removal_verb_takes_a_rule_back_from_the_sessions() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use config::manage::EgressList;

        let _lock = env_lock();
        for (list, sent, reply, code) in [
            (EgressList::Allow, "FORGET ALLOW a.test", "ok", 0),
            (EgressList::Deny, "FORGET DENY a.test", "ok not-held", 0),
            (EgressList::Mute, "FORGET MUTE a.test", "err bad-request", 1),
            (EgressList::Deny, "FORGET DENY a.test", "err unconfirmed", 2),
        ] {
            let data = TmpDir::new();
            let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
            let (socket, session) = stand_in_session(data.path(), 424_295, reply.to_string());
            let args = ["a.test", "--session", "--all"].map(OsString::from);
            let got = net_remove_rule(list, &args);
            assert_eq!(received(&socket, session), sent);
            assert_eq!(
                format!("{got:?}"),
                format!("{:?}", ExitCode::from(code)),
                "{reply}"
            );
        }
    }

    /// A `--session` rule that a session's proxy did not confirm exits 2, so a script does not go
    /// on as if the rule decided its requests there.
    #[test]
    fn a_session_rule_the_proxy_did_not_confirm_exits_2() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};

        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
        let (socket, session) = stand_in_session(
            data.path(),
            424_244,
            sandbox::control::UNCONFIRMED.to_string(),
        );

        let code = net_inject_session(
            config::manage::EgressList::Deny,
            "api.test",
            Held::Session,
            true,
            None,
            data.path(),
        );
        assert_eq!(received(&socket, session), "REMEMBER DENY api.test");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    /// What a `--session` load did not apply goes to stderr and what it loaded to stdout, so a
    /// script reading the answer never takes a shortfall for a load. The hint to persist the rule
    /// comes only when no session took it, and carries the `--app` scope it was given.
    #[test]
    fn a_session_load_says_on_stderr_what_it_did_not_apply() {
        // Loaded everywhere: nothing to say on stderr.
        assert_eq!(
            inject_shortfall("allow", "a.test", false, None, &report(&[7], &[], &[], [])),
            (Vec::new(), None)
        );
        // Loaded in one, refused and unconfirmed in others: both named, no hint.
        let (errors, hint) =
            inject_shortfall("deny", "a.test", true, None, &report(&[7], &[8], &[9], []));
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].starts_with("sbx: session(s) 8 refused the rule"));
        assert!(errors[1].starts_with("sbx: session(s) 9 kept the rule"));
        assert_eq!(hint, None);
        // Reached none: the scope it looked in, then the config write that persists the rule.
        let (errors, hint) = inject_shortfall(
            "mute",
            "a.test",
            false,
            Some("agent"),
            &report(&[], &[], &[], []),
        );
        assert_eq!(
            errors,
            [
                "sbx: no reachable session with egress filtering for app `agent` — nothing to load \
              the rule into."
            ]
        );
        assert_eq!(
            hint.as_deref(),
            Some(
                "     to pre-decide it for the next launch, persist it: sbx net mute a.test --app agent"
            )
        );
        // A rule the shell would expand or split is quoted, so the hint can be pasted as it is.
        let (_, hint) =
            inject_shortfall("allow", "*.a.test", false, None, &report(&[], &[], &[], []));
        assert_eq!(
            hint.as_deref(),
            Some("     to pre-decide it for the next launch, persist it: sbx net allow '*.a.test'")
        );
        // Refused everywhere it reached: the refusal stands for "no session", the hint still follows.
        let (errors, hint) =
            inject_shortfall("allow", "a.test", false, None, &report(&[], &[8], &[], []));
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(hint.is_some());
        // Stdout carries the load alone, and nothing when none took the rule.
        let plain = style::Palette::plain();
        assert_eq!(
            render_inject("allow", "a.test", Held::Session, &[], &[], &plain),
            ""
        );
        assert!(
            render_inject("allow", "a.test", Held::Session, &[7], &[], &plain)
                .starts_with("loaded allow rule `a.test` into 1 live session(s):")
        );
    }

    /// A session in scope that refused a `--session` rule does not hold it, whether the others took
    /// it or there were none: the load exits 1, so `sbx net deny X --session && …` does not go on as
    /// if X were denied in a session whose sbx is too old to load it.
    #[test]
    fn a_session_rule_a_session_refused_exits_1() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};

        let _lock = env_lock();
        for replies in [&["err unknown command"][..], &["ok", "err unknown command"]] {
            let data = TmpDir::new();
            let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
            let sessions: Vec<_> = (424_250u32..)
                .zip(replies)
                .map(|(pid, reply)| stand_in_session(data.path(), pid, reply.to_string()))
                .collect();

            let code = net_inject_session(
                config::manage::EgressList::Deny,
                "api.test",
                Held::Session,
                true,
                None,
                data.path(),
            );
            for (socket, session) in sessions {
                assert_eq!(received(&socket, session), "REMEMBER DENY api.test");
            }
            assert_eq!(code, ExitCode::FAILURE, "sessions answering {replies:?}");
        }
    }

    /// A cwd that cannot be resolved to a project is an error for the session listing, not a project
    /// no session runs in: the listing would otherwise say nothing and succeed.
    #[test]
    fn a_session_listing_from_an_unresolvable_directory_fails() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};

        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
        let gone = data.path().join("gone");
        assert_eq!(
            net_rules_manual(&gone, None, None, false),
            ExitCode::FAILURE
        );
    }

    /// A session in scope that could not be asked to load the rule is named on stderr and exits 2,
    /// and the load does not say no session was reachable: whether the rule decides that session's
    /// requests is not known. The session is a socket nobody may connect to, an error that is not a
    /// session gone.
    #[test]
    fn a_session_that_could_not_be_asked_to_load_a_rule_is_named_and_exits_2() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::os::unix::fs::PermissionsExt as _;

        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
        let egress = data.path().join("egress");
        std::fs::create_dir_all(&egress).expect("create the control directory");
        let socket = egress.join("control-424260.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&socket).expect("bind the stand-in socket");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000))
            .expect("close the socket to every connect");

        let code = net_inject_session(
            config::manage::EgressList::Deny,
            "api.test",
            Held::Session,
            true,
            None,
            data.path(),
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));

        let unread = [(
            424_260,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path too long"),
        )];
        let (errors, hint) = inject_shortfall(
            "deny",
            "api.test",
            true,
            None,
            &report(&[], &[], &[], unread),
        );
        assert_eq!(
            errors,
            [
                "sbx: session 424260 could not be asked to load the rule (path too long), so \
                 whether it holds it is not known — run the command again once it answers."
            ]
        );
        assert!(hint.is_some());
    }

    #[test]
    fn net_rules_render_tags_each_rule_by_source_and_kind() {
        use config::view::{NetRuleKind, NetRuleView, RuleSourceView};
        let p = style::Palette::plain();
        let mk = |kind, source, rule: &str| NetRuleView {
            kind,
            source,
            rule: rule.into(),
            group: None,
            catch_all: false,
            left: None,
        };
        let rules = [
            mk(NetRuleKind::Allow, RuleSourceView::Config, "github.com"),
            mk(NetRuleKind::Deny, RuleSourceView::Config, "evil.com"),
            mk(
                NetRuleKind::Allow,
                RuleSourceView::Builtin,
                "cache.nixos.org",
            ),
            // A live `--session`-answered rule is tagged `session`, not `manual`.
            mk(NetRuleKind::Deny, RuleSourceView::Manual, "adhoc.test"),
        ];
        let refs: Vec<&NetRuleView> = rules.iter().collect();

        // deny mode: header frames it as an allowlist; each rule carries its kind + source.
        let out = render_net_rules("deny", "", &refs, refs.len(), &p);
        assert!(out.contains("network: deny"), "{out}");
        assert!(out.contains("allow github.com  (config)"), "{out}");
        assert!(out.contains("deny  evil.com  (config)"), "{out}");
        assert!(out.contains("allow cache.nixos.org  (builtin)"), "{out}");
        assert!(out.contains("deny  adhoc.test  (session)"), "{out}");

        // Colored: `allow` carries the green span, `deny` the red one.
        let c = render_net_rules("deny", "", &refs, refs.len(), &style::Palette::colored());
        assert!(c.contains("\x1b[32mallow\x1b[0m"), "allow is green: {c:?}");
        assert!(c.contains("\x1b[1;31mdeny\x1b[0m"), "deny is red: {c:?}");

        // allow mode frames it as a denylist.
        assert!(render_net_rules("allow", "", &refs, refs.len(), &p).contains("network: allow"));

        // A `--app` scope labels the header exactly as `sbx test net --app` does, on every posture.
        assert!(
            render_net_rules("deny", " (app demo)", &refs, refs.len(), &p)
                .contains("network (app demo): deny"),
            "the app scope must label the header"
        );
        assert!(
            render_net_rules("shared", " (app demo)", &[], 0, &p).contains("network (app demo):"),
            "the app scope must label a non-filtering posture too"
        );

        // shared/none carry no rules, with an explanatory one-liner (no rule list).
        assert!(render_net_rules("shared", "", &[], 0, &p).contains("no egress rules"));
        assert!(render_net_rules("none", "", &[], 0, &p).contains("no egress rules"));

        // An empty result distinguishes "nothing declared" from "the filter matched nothing".
        assert!(render_net_rules("deny", "", &[], 0, &p).contains("no rules declared"));
        assert!(render_net_rules("deny", "", &[], 3, &p).contains("no rules match the filter"));
    }

    /// A rule's text reaches the terminal through this listing, so it is escaped on the way out.
    ///
    /// The classifier refuses a control byte in a rule, which is where the fact belongs. This
    /// listing renders whatever a config file holds, and a file written by hand, by another tool
    /// or by an older sbx is not re-classified when it is read. A newline in a rule paints a line
    /// of its own here, and an escape sequence repaints the rows around it, so the render is not
    /// left resting on the writer's gate.
    #[test]
    fn a_listed_rule_cannot_paint_the_terminal() {
        use config::view::{NetRuleKind, NetRuleView, RuleSourceView};
        let p = style::Palette::plain();
        let rules = [NetRuleView {
            kind: NetRuleKind::Allow,
            source: RuleSourceView::Config,
            rule: "ctl.test/a\nb\u{1b}[31m\u{202e}".into(),
            group: None,
            catch_all: false,
            left: None,
        }];
        let refs: Vec<&NetRuleView> = rules.iter().collect();
        let out = render_net_rules("deny", "", &refs, refs.len(), &p);

        assert!(
            !out.lines()
                .any(|l| l.contains('\u{1b}') || l.contains('\u{7}')),
            "no control byte may reach the terminal: {out:?}"
        );
        assert!(
            out.contains(r"allow ctl.test/a\x0ab\x1b[31m\u{202e}  (config)"),
            "the rule is still shown, each of these written for what it is: {out:?}"
        );
        assert_eq!(
            out.lines().filter(|l| l.contains("ctl.test")).count(),
            1,
            "and one rule stays one line: {out:?}"
        );
    }

    /// A rule a `--session` load reports on standard output reaches it with no character that
    /// reorders the line: the rule grammar admits U+202E in a `re:` pattern, and nothing between the
    /// render and the terminal filters it.
    #[test]
    fn a_loaded_rule_cannot_reorder_the_line_that_reports_it() {
        let rule = "re:^https://a\u{202e}b";
        assert!(
            crate::allowlist::classify_in(rule, crate::allowlist::Slot::Allow).is_ok(),
            "the premise: the grammar admits the character"
        );
        let out = render_inject(
            "allow",
            rule,
            Held::Session,
            &[7],
            &[],
            &style::Palette::plain(),
        );
        assert!(!out.contains('\u{202e}'), "{out:?}");
        assert!(
            out.starts_with(r"loaded allow rule `re:^https://a\u{202e}b` into 1 live session(s):"),
            "{out:?}"
        );
    }

    /// A refused `--source` value stays on the one line of the usage error that names it.
    #[test]
    fn a_refused_rule_source_is_quoted_on_one_line() {
        assert!(matches!(
            rule_source("session"),
            Ok(config::view::RuleSourceView::Manual)
        ));
        assert_eq!(
            rule_source("a\nsbx: FAKE").err().as_deref(),
            Some("sbx: unknown rule source \"a\\nsbx: FAKE\" (known: config, builtin, session)")
        );
    }

    #[test]
    fn render_net_rules_annotates_only_an_expanded_group_rule() {
        use config::view::{NetRuleKind, NetRuleView, RuleSourceView};
        let p = style::Palette::plain();

        // A collapsed group row — the rule text is already `@mcp`, so the origin note would just
        // repeat it and is omitted.
        let collapsed = NetRuleView {
            kind: NetRuleKind::Allow,
            source: RuleSourceView::Config,
            rule: "@mcp".into(),
            group: Some("mcp".into()),
            catch_all: false,
            left: None,
        };
        let out = render_net_rules("deny", "", &[&collapsed], 1, &p);
        assert!(out.contains("allow @mcp  (config)"), "{out}");
        assert!(
            !out.contains("@mcp, @mcp"),
            "no redundant annotation:\n{out}"
        );

        // A catch-all regex — listed exactly as declared (the tag never changes a verdict), with
        // its reach spelled out beside the source, since `re:.*` does not read as "every host".
        let wide = NetRuleView {
            kind: NetRuleKind::Allow,
            source: RuleSourceView::Config,
            rule: "re:.*".into(),
            group: None,
            catch_all: true,
            left: None,
        };
        let out = render_net_rules("deny", "", &[&wide], 1, &p);
        assert!(
            out.contains("allow re:.*  (config, matches every host)"),
            "a catch-all must carry its reach in the listing:\n{out}"
        );

        // An expanded group row — the rule is the host, so the source tag notes its `@mcp` origin.
        let expanded = NetRuleView {
            kind: NetRuleKind::Allow,
            source: RuleSourceView::Config,
            rule: "{*} https://a.example.com".into(),
            group: Some("mcp".into()),
            catch_all: false,
            left: None,
        };
        let out = render_net_rules("deny", "", &[&expanded], 1, &p);
        assert!(
            out.contains("(config, @mcp)"),
            "an expanded group rule must note its origin:\n{out}"
        );
    }
}

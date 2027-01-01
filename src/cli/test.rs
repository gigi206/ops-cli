//! `sbx test <kind> <target>`: probe whether an access would be allowed and explain why — a
//! diagnostic surface over the access controls a launch enforces: `net <url>` against the egress
//! allowlist, `fs <path>` against the `[fs]` masks, `proc <program>` against the `[proc]` exec
//! policy. No launch, no nix, no network. The app-overlay fold and the `net_mode_word` keyword it
//! shares with `sbx net`/`sbx config` stay at the crate root, referenced via crate::.
//!
//! Every kind answers by calling the **same** decision the enforcing path calls — `l4_decision` and
//! the allowlist for egress, [`crate::sandbox::fsmask::expand`] and
//! [`crate::sandbox::fsmask::Expanded::covering`] for the filesystem,
//! [`crate::proc_policy::ProcPolicy::decide`] for exec — rather than re-deriving a verdict here. A
//! tester with its own copy of the rule would eventually disagree with the wire, and it would
//! disagree silently, which is worse than not having one.

use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use crate::fold_app_overlay;
use crate::{allowlist, config, config_cwd, diag, help, sandbox, style};

/// `sbx test <kind> <target>`: probe whether an access would be allowed and explain why —
/// a diagnostic surface meant to grow with sbx's access controls (currently the network
/// egress allowlist). No launch, no nix, no network.
pub(crate) fn test_cmd(args: &[OsString]) -> ExitCode {
    match args.first().and_then(|a| a.to_str()) {
        Some("net") => net_test(&args[1..]),
        Some("fs") => fs_test(&args[1..]),
        Some("proc") => proc_test(&args[1..]),
        // Unknown or no kind: name the mistake (if any), then print the full page so its
        // Subcommands list guides, like bare `sbx net`/`sbx config`.
        _ => {
            // The token itself, not its UTF-8 reading: one that has none was typed too, and is
            // named rather than answered as a bare `sbx test`.
            if let Some(tok) = args.first() {
                diag::error(&format!("sbx: test: unknown kind {tok:?}"));
            }
            err!("{}", help::page_usage(&["test"]).unwrap_or_default());
            ExitCode::from(2)
        }
    }
}

/// The parsed form of `sbx test net`: which app's overlay to fold in, the HTTP method to test, and
/// the positional target.
#[derive(Debug)]
struct NetTestArgs<'a> {
    app: Option<String>,
    method: String,
    target: &'a str,
}

/// The configuration a verb that answers for a launch reports against, the three `sbx test` ones,
/// `sbx secret` and `sbx net rules`: the project's, plus a named app's overlay, plus the ambient
/// one-shot override.
///
/// One function for them all because they answer one question in several places, and the
/// override was missing from every `test` verb at once. Such a verb exists to predict what a launch
/// would do, so it has to be resolved the way a launch resolves it: the app overlay first, the
/// override after, which is the order [`crate::config::Resolved::apply_override`] documents and
/// the reason an override beats an overlay.
///
/// Only the ambient `SBX_*` variables are folded, never command-line values: those reach a launch
/// through flags this verb does not take, and inventing them here would be reporting on a launch
/// nobody asked for.
///
/// Folding an environment-supplied policy into a diagnostic widens nothing. The variables read
/// here are the ones a launch from the same shell would read, so the verb discloses only what its
/// caller could learn by launching, and an override remains trusted by invocation exactly as it
/// is at launch. What changes is that the answer stops disagreeing with the launch it predicts.
///
/// Fail-closed like a launch: a malformed blob, an unreadable `@file`, or a restriction the launch
/// would refuse over (the configuration's, or the named app's) is reported and nothing is tested,
/// rather than a verdict computed from a policy that would never have run.
pub(super) fn resolved_for(
    verb: &str,
    cwd: &Path,
    app: Option<&String>,
) -> Result<config::Resolved, ExitCode> {
    let mut resolved = config::load(cwd);
    for w in &resolved.warnings {
        diag::warn_config(w);
    }
    // Read before the overlay is folded, which takes the app out of `apps`.
    let own = app.and_then(|name| resolved.apps.get(name));
    let refusals: Vec<&String> = resolved
        .refusals
        .iter()
        .chain(own.into_iter().flat_map(|a| &a.refusals))
        .collect();
    if !refusals.is_empty() {
        for why in refusals {
            diag::error(&format!("sbx: {verb}: {why}"));
        }
        return Err(ExitCode::from(2));
    }
    if let Some(name) = app
        && let Err(e) = fold_app_overlay(&mut resolved, name)
    {
        diag::error(&format!("sbx: {verb}: {e}"));
        return Err(ExitCode::from(2));
    }
    let ov =
        config::overrides::collect(&config::overrides::CliOverrides::default()).map_err(|e| {
            diag::error(&format!("sbx: {verb}: {e}"));
            ExitCode::from(2)
        })?;
    // What a launch says of the override as it collects it ([`crate::build_override`]): a key or a
    // table of it that goes unread changes no verdict, and is taken for applied unless named.
    for notice in ov.notices() {
        diag::warn_config(notice);
    }
    let before = resolved.warnings.len();
    let applied = resolved.apply_override(ov, Some(cwd)).map_err(|errs| {
        for e in &errs {
            diag::error(&format!("sbx: {verb}: {e}"));
        }
        ExitCode::from(2)
    });
    // The same rule as the launch path: the load's warnings were printed above, so the ones this
    // step adds are printed by this step or by nobody.
    for w in &resolved.warnings[before..] {
        diag::warn_config(w);
    }
    applied?;
    Ok(resolved)
}

/// Parse `sbx test net`'s arguments: an optional `--app/-a <name>`, an optional `--method/-X <verb>`
/// (the HTTP method to test, default GET), and the positional target (a URL or a bare host), in any
/// order. Pure — it returns its refusal as the lines to print rather than printing them — so the
/// grammar and the wording of its usage line are unit-tested.
///
/// A `-`-prefixed token is refused rather than taken for the target. Without that check the first
/// unknown flag became the URL and the *next* argument was blamed, so
/// `sbx test net --app=claude https://api.anthropic.com` reported the one argument that was
/// correct — and the `--app=` spelling is one `sbx upgrade` accepts, so reaching for it here is an
/// ordinary mistake rather than a contrived one.
///
/// The missing-target usage line names **this** verb. Printing the parent's grammar
/// (`sbx test <subcommand> <target>`) told the user to supply a subcommand they had already
/// supplied, and showed neither `--app`, nor `-X`, nor the `tcp://` form.
fn parse_net_test_args(args: &[OsString]) -> Result<NetTestArgs<'_>, Vec<String>> {
    let usage = || format!("sbx: usage: {}", help::synopsis_of(&["test", "net"]));
    let mut app: Option<String> = None;
    let mut method: String = "GET".to_string();
    let mut target: Option<&str> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--app") | Some("-a") => {
                let name = crate::cli::option_value(it.next(), "test net", "--app", "an app name")
                    .map_err(|why| vec![why])?;
                app = Some(name.to_string());
            }
            Some("--method") | Some("-X") => {
                let verb = "an HTTP verb (e.g. GET, POST)";
                method = crate::cli::option_value(it.next(), "test net", "--method", verb)
                    .map_err(|why| vec![why])?
                    .to_ascii_uppercase();
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(vec![
                    format!("sbx: test net: unknown flag `{}`", diag::visible(flag)),
                    usage(),
                ]);
            }
            Some(s) if target.is_none() => target = Some(s),
            Some(s) => {
                return Err(vec![format!(
                    "sbx: test net: unexpected argument `{}`",
                    diag::visible(s)
                )]);
            }
            None => {
                return Err(vec![
                    "sbx: test net: an argument is not valid UTF-8".to_string(),
                ]);
            }
        }
    }
    let Some(target) = target else {
        return Err(vec![usage()]);
    };
    Ok(NetTestArgs {
        app,
        method,
        target,
    })
}

/// `sbx test net [--app <name>] <url>`: test a URL against the egress policy a launch serves and
/// report the rule that decides it. A diagnostic for the egress allowlist — it reflects the trust
/// gate (an untrusted project's policy is dropped, so the *effective* posture is shown), folds in a
/// named app's overlay when `--app` is given, includes the built-in allow-set the proxy
/// always unions, and notes a credential the proxy would inject (by header and source, never its
/// value). A bare host with no scheme is completed to `https://`. No launch, no nix, no network.
/// Exit status is informational only (success), since "the URL would be denied" is a valid answer.
fn net_test(args: &[OsString]) -> ExitCode {
    let NetTestArgs {
        app,
        method,
        target,
    } = match parse_net_test_args(args) {
        Ok(parsed) => parsed,
        Err(lines) => {
            for line in lines {
                diag::error(&line);
            }
            return ExitCode::from(2);
        }
    };

    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let resolved = match resolved_for("test net", &cwd, app.as_ref()) {
        Ok(r) => r,
        Err(code) => return code,
    };

    // A bare host (no scheme) is completed to https — the common case for a quick check.
    let url = if target.contains("://") {
        target.to_string()
    } else {
        format!("https://{target}")
    };

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, r) = (pal.head, pal.reset);
    // Names which posture is in view: the baseline, or one app's effective overlay.
    let scope = match &app {
        Some(name) => format!(" (app {name})"),
        None => String::new(),
    };
    match &resolved.network {
        config::NetworkPolicy::Shared => {
            outln!(
                "{h}network{scope}:{r} shared (host network) — every URL is reachable; no allowlist to test"
            );
            ExitCode::SUCCESS
        }
        config::NetworkPolicy::Isolated => {
            outln!("{h}network{scope}:{r} none (isolated) — no URL is reachable");
            ExitCode::SUCCESS
        }
        config::NetworkPolicy::Allowlist(policy) => {
            // Build the *effective* policy a launch serves: the user rules plus the built-in
            // allow-set the proxy always unions — the single source of truth, so the verdict here
            // matches the wire (e.g. a cache host reads as allowed, not deny-default).
            let effective = sandbox::union_with_builtin((**policy).clone());
            // A one-line header so an ALLOWED/DENIED verdict on an arbitrary URL is
            // self-explanatory — it names the default the policy applies to an unmatched request.
            let mode = match effective.default_action() {
                allowlist::DefaultAction::Deny => {
                    "deny (allowlist — only listed and built-in hosts reach)"
                }
                allowlist::DefaultAction::Allow => {
                    "allow (denylist — every public host reaches except the deny rules)"
                }
                allowlist::DefaultAction::Ask => {
                    "ask (an unmatched host parks for a live `sbx net pending` decision)"
                }
            };
            outln!("{h}network{scope}:{r} {mode}");
            // A `tcp://` target is a raw-splice question, decided on host:port alone through the same
            // `l4_decision` the proxy uses (so the tester cannot drift from the wire). The L7 default
            // action above does not apply to it — a raw splice is strictly opt-in via a `tcp://` rule.
            if target.starts_with("tcp://") {
                let (host, port) = match allowlist::parse_tcp_target(target) {
                    Ok(t) => t,
                    Err(e) => {
                        diag::error(&format!("sbx: {}", diag::visible(&e)));
                        return ExitCode::from(2);
                    }
                };
                let l4 = effective.l4_decision(&host, port);
                // A spliced connection meets the same post-resolution address guard as an inspected
                // one, so replay it on an IP literal (no resolution needed) rather than report a
                // splice the proxy would refuse. The rule that allows the splice goes with it: a
                // private address is reachable only under one that names it exactly, and a
                // never-reachable one (a link-local, the cloud metadata one, multicast) under none.
                if let allowlist::L4Decision::Splice(rule) = &l4
                    && let Some(refusal) = literal_addr_refusal(&host, Some(rule))
                {
                    out!(
                        "{}",
                        render_addr_refusal(
                            target,
                            &format!("a tcp:// rule allows the splice ({})", shown_rule(rule)),
                            &refusal,
                            &pal
                        )
                    );
                    return ExitCode::SUCCESS;
                }
                let mut verdict = render_l4_decision(target, &l4, &pal);
                match l4 {
                    allowlist::L4Decision::Splice(_) => {
                        verdict.push_str(&render_reservations(&effective, &host, port, &pal));
                    }
                    // Where the connection goes instead has rules of its own, so it is asked rather
                    // than told from the deny that suppressed the splice.
                    allowlist::L4Decision::Suppressed(_) => {
                        let secrets = &resolved.secrets;
                        match render_inspected(&host, port, &effective, policy, secrets, &pal) {
                            Ok(inspected) => verdict.push_str(&inspected),
                            Err(e) => {
                                diag::error(&format!("sbx: {}", diag::visible(&e)));
                                return ExitCode::from(2);
                            }
                        }
                    }
                    allowlist::L4Decision::NoMatch => {}
                }
                crate::cli::print_document(&verdict);
                return ExitCode::SUCCESS;
            }
            // The whole verdict is assembled by one presenter, so what this command prints for a
            // URL — and the order its checks run in, which *is* the answer — is asserted in a test
            // rather than only the pieces it is built from.
            match render_url_verdict(&url, &effective, policy, &method, &resolved.secrets, &pal) {
                Ok(out) => {
                    out!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    diag::error(&format!("sbx: {}", diag::visible(&e)));
                    ExitCode::from(2)
                }
            }
        }
    }
}

/// The verdict of the inspected path for a `GET` of the root of `host` and `port`, the plane a
/// connection takes once a deny suppressed its splice, set under the answer about the splice.
fn render_inspected(
    host: &str,
    port: u16,
    effective: &allowlist::EgressPolicy,
    user: &allowlist::EgressPolicy,
    secrets: &[config::HeaderSecret],
    pal: &style::Palette,
) -> Result<String, String> {
    let host = allowlist::display_host(host);
    let url = match port {
        443 => format!("https://{host}/"),
        port => format!("https://{host}:{port}/"),
    };
    let verdict = render_sent_url_verdict(&url, effective, user, "GET", secrets, pal)?;
    let (dim, r) = (pal.dim, pal.reset);
    Ok(format!(
        "  {dim}over HTTPS, a GET:{r} {}\n",
        verdict.trim_end().replace('\n', "\n  ")
    ))
}

/// [`render_sent_url_verdict`] for the URL a client would send: one carrying a `#fragment` is
/// tested without it, since a client keeps the fragment to itself, and a line after the verdict
/// says what was left out. Read with it, the policy would answer for a request no client makes, and
/// one the proxy's planes refuse outright.
fn render_url_verdict(
    url: &str,
    effective: &allowlist::EgressPolicy,
    user: &allowlist::EgressPolicy,
    method: &str,
    secrets: &[config::HeaderSecret],
    pal: &style::Palette,
) -> Result<String, String> {
    let Some((sent, fragment)) = url.split_once('#') else {
        return render_sent_url_verdict(url, effective, user, method, secrets, pal);
    };
    let mut o = render_sent_url_verdict(sent, effective, user, method, secrets, pal)?;
    let (dim, r) = (pal.dim, pal.reset);
    o.push_str(&format!(
        "  {dim}note: the fragment `#{}` stays with the client and is not sent, so this is the \
         verdict for `{}`{r}\n",
        crate::diag::visible(fragment),
        crate::diag::visible(sent)
    ));
    Ok(o)
}

/// Render every line `sbx test net` prints for an `https://`/`http://` target: the verdict, the
/// notes that qualify it, and any credential the proxy would inject.
///
/// A presenter rather than inline printing, because the *order* of the checks is the answer this
/// command exists to give and is therefore what a test has to be able to read. The proxy answers an
/// IP-literal CONNECT before it consults the allowlist, so the refusal is rendered here ahead of the
/// policy verdict; a rule allowing the address does not get to speak first. Every span is empty
/// under a non-terminal palette, so a capture is plain text.
///
/// `Err` carries the message for a target this command cannot parse as a URL; the caller reports it
/// as a usage error.
fn render_sent_url_verdict(
    url: &str,
    effective: &allowlist::EgressPolicy,
    user: &allowlist::EgressPolicy,
    method: &str,
    secrets: &[config::HeaderSecret],
    pal: &style::Palette,
) -> Result<String, String> {
    let (host, port, path) = allowlist::parse_url_target(url)?;
    // The URL as the verdict lines show it: its path is the operator's to spell.
    let shown = crate::diag::visible(url);
    let mut o = String::new();
    // An `http://` URL is a cleartext (L7Clear) question, decided through the same
    // `explain_clear` the proxy's absolute-form handler uses (so the tester cannot drift from
    // the wire). Cleartext is strictly opt-in: only an explicit `http://` allow permits it —
    // the L7 default action does not open it, so a bare host stays HTTPS-only here too.
    let clear = url.starts_with("http://");
    // Decided **before** the policy verdict, because that is where the proxy decides it: an
    // IP-literal CONNECT is answered `403 ip-literal` ahead of the allowlist entirely, so a
    // rule allowing the address made this command print ALLOWED for a request the wire
    // refuses — the one answer a tester exists to prevent.
    if refused_as_ip_literal(&host, clear, &effective.l4_decision(&host, port)) {
        // Whether a rule already names the address. If one does, the absolute-form plane reaches it
        // — inspected, under that rule — and saying so is what keeps an operator from reaching for
        // a `tcp://` splice they do not need.
        let named = matches!(
            effective.explain(&host, port, &path, method),
            allowlist::Decision::AllowedBy(_) | allowlist::Decision::AllowedDefault
        );
        o.push_str(&render_ip_literal_refusal(&shown, &host, port, named, pal));
        return Ok(o);
    }
    // Decided ahead of the policy too, on every plane.
    if let Some(why) = sandbox::refused_target(&path) {
        o.push_str(&render_refused_target(&shown, why, pal));
        return Ok(o);
    }
    let decision = if clear {
        effective.explain_clear(&host, port, &path, method)
    } else {
        effective.explain(&host, port, &path, method)
    };
    // Tag a request allowed *only* by the built-in set (not the user's own
    // rules), so "why does this pass — I never allowed it?" is answerable. The union adds
    // only allow rules, so an effective `AllowedBy` the user policy does not also allow can
    // only be the built-in set. Discriminate on the user verdict's own variant (definitely
    // "the user allowed it") rather than a separate predicate. The `clear` question is
    // decided through the same `explain_clear`, so the tag matches the wire (the built-in set
    // is all `https://` hosts, so a cleartext allow is always the user's own).
    let user_decision = if clear {
        user.explain_clear(&host, port, &path, method)
    } else {
        user.explain(&host, port, &path, method)
    };
    let user_allowed = matches!(
        user_decision,
        allowlist::Decision::AllowedBy(_) | allowlist::Decision::AllowedDefault
    );
    let builtin = matches!(decision, allowlist::Decision::AllowedBy(_)) && !user_allowed;
    // The policy verdict is only half of what the wire does: the proxy resolves the host and
    // runs the address guard before connecting. Replay that guard here so the tester does not
    // promise a pass the proxy refuses. On an **IP literal** the answer is exact and needs no
    // resolution, so it replaces the verdict — which on this path means a cleartext one,
    // since an inspected IP literal was already answered `ip-literal` above; on a **name**
    // the tester resolves nothing (no network), so it can only note the condition, and only
    // when the deciding rule does not name the host exactly (the one shape the guard admits
    // for a private address).
    let deciding = match &decision {
        allowlist::Decision::AllowedBy(rule) => Some(*rule),
        _ => None,
    };
    let allowed = matches!(
        decision,
        allowlist::Decision::AllowedBy(_) | allowlist::Decision::AllowedDefault
    );
    if allowed && let Some(refusal) = literal_addr_refusal(&host, deciding) {
        let by = match deciding {
            Some(rule) => format!("the policy allows it (allow rule: {})", shown_rule(rule)),
            None => "the policy allows it (allow-by-default)".to_string(),
        };
        o.push_str(&render_addr_refusal(&shown, &by, &refusal, pal));
        return Ok(o);
    }
    let unmatched = unmatched(clear, method);
    o.push_str(&render_net_decision(
        &shown, &decision, unmatched, builtin, pal,
    ));
    // The proxy asks who holds the connection once the request is let through, by a rule or by the
    // answer to a prompt.
    if allowed || matches!(decision, allowlist::Decision::Ask) {
        o.push_str(&render_reservations(effective, &host, port, pal));
    }
    if allowed
        && host.parse::<std::net::IpAddr>().is_err()
        && !sandbox::names_exact_host(&host, deciding)
    {
        o.push_str(&render_private_name_note(pal));
    }
    // The policy permitting an inspected request is not the same as the cage being able to
    // make it: a loopback host is exempt from the cage's proxy and gets no in-cage listener,
    // so nothing inside takes this rule. Said here because this command is what an author
    // checks before concluding the host's loopback is unreachable.
    if allowed && sandbox::egress::proxy_exempt(&host) {
        o.push_str(&render_loopback_note(&host, port, pal));
    }
    // On an allowed request, surface any credential the proxy would inject for this exact
    // destination — by header and source locator only, never the value, and with no I/O. A
    // **cleartext** (`http://`) request never receives an injection (a bearer is not sent in
    // the clear — the proxy skips injection wholesale), so no note is shown for it.
    if !clear && allowed {
        for secret in injected_for(secrets, &host, port, &path) {
            o.push_str(&render_injection_note(secret, pal));
        }
    }
    Ok(o)
}

/// The credentials of `secrets` a request to this destination may receive, as the proxy chooses
/// them ([`sandbox::one_writer_a_header`]). Which program sends the request is not known here, so a
/// credential held for some (`by`) is counted for them, beside the one another program receives.
fn injected_for<'a>(
    secrets: &'a [config::HeaderSecret],
    host: &str,
    port: u16,
    path: &str,
) -> Vec<&'a config::HeaderSecret> {
    let matched: Vec<usize> = (0..secrets.len())
        .filter(|&i| allowlist::rule_matches(&secrets[i].to, host, port, path))
        .collect();
    let mut received = std::collections::BTreeSet::new();
    for holders in std::iter::once(&[][..]).chain(matched.iter().map(|&i| &secrets[i].by[..])) {
        let sent = matched
            .iter()
            .copied()
            .filter(|&i| secrets[i].by.is_empty() || secrets[i].by == holders)
            .collect();
        received.extend(sandbox::one_writer_a_header(
            sent,
            |i| secrets[i].to.narrowness(),
            |i| secrets[i].headers(),
        ));
    }
    received.into_iter().map(|i| &secrets[i]).collect()
}

/// Why a `method` request no rule matches is refused, on the cleartext plane when `clear` holds.
///
/// The mode of the policy answers for a request over HTTPS. Two kinds of request are opened by a
/// rule that names them and by nothing else, so they are refused under every mode.
fn unmatched(clear: bool, method: &str) -> &'static str {
    if clear {
        "no allow rule matches: cleartext opens only on an `http://` rule, whatever the mode"
    } else if method.eq_ignore_ascii_case("WS") {
        "no allow rule matches: a WebSocket opens only on a rule that names `WS`, whatever the mode"
    } else {
        "no allow rule matches (deny-by-default)"
    }
}

/// Render an egress allowlist decision — a pure presenter (so its colored layout is asserted in a
/// test): the verdict (`ALLOWED` green / `DENIED` red), the URL and the deciding rule as
/// identifiers (cyan, matching how `sbx config` renders allow/deny rules), and the reason as
/// de-emphasized prose, `unmatched` being the one for a refusal no rule took ([`unmatched`]). Every
/// span is empty under a non-terminal, so a capture is plain text.
fn render_net_decision(
    url: &str,
    decision: &allowlist::Decision,
    unmatched: &str,
    builtin: bool,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (n, ok, err, dim, r) = (pal.name, pal.ok, pal.err, pal.dim, pal.reset);
    let mut o = String::new();
    match decision {
        allowlist::Decision::AllowedBy(rule) => {
            let _ = writeln!(o, "{ok}ALLOWED{r}  {n}{url}{r}");
            // Name the source when the allow came from the built-in self-equip set rather than a
            // user rule, so a pass the config did not declare is explained, not surprising.
            if builtin {
                let _ = writeln!(
                    o,
                    "  {dim}by allow rule (built-in):{r} {n}{}{r}",
                    shown_rule(rule)
                );
            } else {
                let _ = writeln!(o, "  {dim}by allow rule:{r} {n}{}{r}", shown_rule(rule));
            }
            // Testing one URL against a catch-all proves nothing about *this* URL: the rule admits
            // every host, so the pass would look identical for a destination the author never meant
            // to open. Say it here, where a reader is asking exactly "why did this pass".
            if rule.opens_every_host() {
                let _ = writeln!(
                    o,
                    "  {dim}note: that rule matches every host — this URL is not what makes it \
                     pass{r}"
                );
            }
        }
        allowlist::Decision::DeniedBy(rule) => {
            let _ = writeln!(o, "{err}DENIED{r}   {n}{url}{r}");
            let _ = writeln!(
                o,
                "  {dim}by deny rule (deny wins):{r} {n}{}{r}",
                shown_rule(rule)
            );
        }
        allowlist::Decision::DeniedDefault => {
            let _ = writeln!(o, "{err}DENIED{r}   {n}{url}{r}");
            let _ = writeln!(o, "  {}", style::dim_prose(unmatched, pal));
        }
        allowlist::Decision::AllowedDefault => {
            let _ = writeln!(o, "{ok}ALLOWED{r}  {n}{url}{r}");
            let _ = writeln!(o, "  {dim}no deny rule matches (allow-by-default){r}");
        }
        allowlist::Decision::Ask => {
            // No static verdict: at launch this request would park for a live decision. Use the
            // dim hue (neither pass nor fail) so a tester reading the column is not misled.
            let _ = writeln!(o, "{dim}WOULD ASK{r} {n}{url}{r}");
            let _ = writeln!(
                o,
                "  {}",
                style::dim_prose(
                    "no rule matches (ask-by-default — it would park for `sbx net pending`)",
                    pal
                )
            );
        }
    }
    o
}

/// Who may have a destination that `[network.reserve]` holds for named programs: a line for each
/// reservation covering it, whatever the plane, and what they come to together, since the proxy
/// wants a program every one of them names. Without it, the verdict reads as an answer for every
/// program in the cage.
fn render_reservations(
    policy: &allowlist::EgressPolicy,
    host: &str,
    port: u16,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    for held in policy.reserved_for(host, port) {
        let by: Vec<String> = held
            .by()
            .iter()
            .map(|program| diag::visible(program))
            .collect();
        let _ = writeln!(
            o,
            "  {dim}reserved by{r} {n}{}{r} {dim}for:{r} {n}{}{r}",
            shown_rule(held.rule()),
            by.join(", ")
        );
    }
    let together = match o.lines().count() {
        0 => return o,
        1 => "any other program is refused",
        _ => "a program is refused unless every reservation above names it",
    };
    let _ = writeln!(o, "  {dim}{together}{r}");
    o
}

/// Render an L4 (`tcp://`) raw-splice decision for `sbx test net tcp://host:port` — a pure presenter
/// (its color is asserted in a test). A raw splice is strictly opt-in, so the verdict is binary:
/// SPLICED (a `tcp://` allow rule covers this host:port and no host-level deny suppresses it — the
/// proxy tunnels it uninspected) or NOT SPLICED (the connection would instead take the inspected L7
/// path, which a non-HTTP protocol cannot satisfy). What that path answers is
/// [`render_inspected`]'s to say. Every span is empty under a non-terminal, so a capture is plain
/// text.
fn render_l4_decision(target: &str, l4: &allowlist::L4Decision, pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (n, ok, err, dim, r) = (pal.name, pal.ok, pal.err, pal.dim, pal.reset);
    let mut o = String::new();
    match l4 {
        allowlist::L4Decision::Splice(rule) => {
            let _ = writeln!(
                o,
                "{ok}SPLICED{r}  {n}{target}{r} {dim}(raw L4 — uninspected){r}"
            );
            let _ = writeln!(o, "  {dim}by allow rule:{r} {n}{}{r}", shown_rule(rule));
        }
        allowlist::L4Decision::Suppressed(rule) => {
            let _ = writeln!(o, "{err}NOT SPLICED{r} {n}{target}{r}");
            let _ = writeln!(
                o,
                "  {dim}a deny rule suppressed the raw splice (deny wins): the connection takes the \
                 inspected L7 path, which decides each request (and where the handshake of a \
                 non-TLS protocol fails closed). To allow raw access, drop or narrow the deny.{r}"
            );
            let _ = writeln!(o, "  {dim}by deny rule:{r} {n}{}{r}", shown_rule(rule));
        }
        allowlist::L4Decision::NoMatch => {
            let _ = writeln!(o, "{err}NOT SPLICED{r} {n}{target}{r}");
            let _ = writeln!(
                o,
                "  {}",
                style::dim_prose(
                    "no tcp:// rule covers this host:port — a raw tunnel needs an explicit \
                     `tcp://host:port` allow (a bare/https:// rule is inspected L7, which a \
                     non-HTTP protocol cannot satisfy)",
                    pal
                )
            );
        }
    }
    o
}

/// Whether the proxy would refuse this target with `ip-literal` before any rule decided it.
///
/// The inspected path terminates TLS with a leaf minted for the CONNECT target's name, and an IP
/// literal carries no name to mint one for — so `src/sandbox/proxy` answers `403 ip-literal` there,
/// ahead of the allowlist.
///
/// **The CONNECT plane only.** A client that proxies `https://` in absolute form — the
/// secure-web-proxy shape, `POST https://1.2.3.4/token` with no tunnel to open — is handled by
/// `handle_https_forward`, which carries no IP-literal refusal and decides the request by the
/// ordinary policy. That is the overwhelmingly rare shape (a browser, curl and every HTTP client
/// library open a tunnel), so the verdict stays the tunnelled one, but the rendered sentence says
/// which plane it is true of rather than implying the address is unreachable whatever the policy
/// says: an operator who read it that way was pushed toward declaring a `tcp://` splice, a strictly
/// wider rule than the one already in place.
///
/// [`render_ip_literal_refusal`] carries that the rest of the way. When a rule already names the
/// address, the render says so and names the plane that reaches it under that rule, inspected —
/// because the harm here is not the headline being the tunnelled answer, it is an operator reading
/// a bare DENIED and widening their policy to a splice that inspects nothing.
///
/// The one way an address is reached without a name is the **raw splice**,
/// which inspects nothing and so needs none: a `tcp://host:port` allow rule, checked here through
/// the same [`allowlist::EgressPolicy::l4_decision`] the proxy consults first. A `Suppressed`
/// splice is not one — a deny put that connection back on the inspected path, where this refusal is
/// what meets it.
///
/// Cleartext is a different shape and is deliberately not judged here: an `http://` request is
/// proxied absolute-form with no tunnel to terminate, so an IP literal there is decided by the
/// address guard alone ([`literal_addr_refusal`]).
///
/// Nor is a **proxy-exempt** address, which is a refusal this command must not attribute to the
/// proxy: a client honoring the cage's `no_proxy` dials its own loopback directly and never asks
/// the proxy anything, so what is true of `127.0.0.1` is what [`render_loopback_note`] already
/// says, not `ip-literal`.
fn refused_as_ip_literal(host: &str, clear: bool, l4: &allowlist::L4Decision) -> bool {
    !clear
        && host.parse::<std::net::IpAddr>().is_ok()
        && !sandbox::egress::proxy_exempt(host)
        && !matches!(l4, allowlist::L4Decision::Splice(_))
}

/// Render the wire's answer for an IP-literal target on the tunnelled (CONNECT) path — a pure
/// presenter (its color is asserted in a test), shaped like [`render_addr_refusal`]: the verdict is
/// the proxy's (DENIED), and the reason carries the `ip-literal` token it logs and answers with,
/// names the plane that answers it, and points at the rule that would actually reach the address.
/// Every span is empty under a non-terminal, so a capture is plain text.
fn render_ip_literal_refusal(
    target: &str,
    host: &str,
    port: u16,
    named_by_a_rule: bool,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (n, err, r) = (pal.name, pal.err, pal.reset);
    let mut o = String::new();
    let _ = writeln!(o, "{err}DENIED{r}   {n}{target}{r}");
    let _ = writeln!(
        o,
        "  {}",
        style::dim_prose(
            &format!(
                "the proxy answers an IP-literal CONNECT with `ip-literal` ahead of the \
                 allowlist: there is no hostname to mint a certificate for, so no rule opens \
                 this tunnel. Only the tunnelled path answers that — a client that proxies the \
                 request in absolute form instead, with no CONNECT, is decided by the policy \
                 like any other. Declare `tcp://{host}:{port}` to reach the address raw, or name \
                 the host"
            ),
            pal
        )
    );
    if named_by_a_rule {
        let _ = writeln!(
            o,
            "  {}",
            style::dim_prose(
                &format!(
                    "a rule already names {host}:{port}, so the absolute-form plane reaches it \
                     under that rule, inspected. A `tcp://` splice would be a wider rule than the \
                     one you have, and would inspect nothing"
                ),
                pal
            )
        );
    }
    o
}

/// Render the wire's answer for a target no plane decides ([`sandbox::refused_target`]), shaped like
/// [`render_ip_literal_refusal`]: `why` is the sentence the proxy answers with.
fn render_refused_target(target: &str, why: &str, pal: &style::Palette) -> String {
    let (n, err, r) = (pal.name, pal.err, pal.reset);
    let reason = format!("the proxy answers `400 bad-request` ahead of the allowlist: {why}");
    format!(
        "{err}DENIED{r}   {n}{target}{r}\n  {}\n",
        style::dim_prose(&reason, pal)
    )
}

/// The post-resolution address guard's verdict for a target whose host is an **IP literal**, or
/// `None` when the host is a name (nothing to classify without resolving it, which this command
/// never does) or the address is reachable. Delegates to the same `ip_refusal` the proxy's connect
/// paths use, so the tester cannot drift from the wire.
fn literal_addr_refusal(
    host: &str,
    deciding: Option<&allowlist::Rule>,
) -> Option<sandbox::AddrRefusal> {
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    sandbox::ip_refusal(ip, host, deciding)
}

/// Render a target the policy permits but the proxy's address guard refuses before connecting — a
/// pure presenter (its color is asserted in a test). The verdict line is the *wire's* answer
/// (DENIED), and the reason carries both halves: which rule permitted it, and why the address is
/// refused anyway. Every span is empty under a non-terminal, so a capture is plain text.
fn render_addr_refusal(
    target: &str,
    permitted_by: &str,
    refusal: &sandbox::AddrRefusal,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (n, err, r) = (pal.name, pal.err, pal.reset);
    let why = match refusal {
        sandbox::AddrRefusal::PrivateWithoutExactHost => {
            "an address that is not the public Internet's (loopback, private, or a range IANA \
             set aside) is reachable only when the deciding rule names that exact host and the \
             operator wrote it: a built-in rule never opens one"
        }
        sandbox::AddrRefusal::NeverReachable => {
            "a link-local (the cloud metadata address among them), multicast or unspecified \
             address is never reachable, however the policy is written"
        }
    };
    let mut o = String::new();
    let _ = writeln!(o, "{err}DENIED{r}   {n}{target}{r}");
    let _ = writeln!(
        o,
        "  {}",
        style::dim_prose(
            &format!("{permitted_by}, but the proxy refuses the address at connect time: {why}"),
            pal
        )
    );
    o
}

/// Render the dim "this name may resolve to an address the guard refuses" note — the honest answer
/// for a **name** under a rule that does not name it exactly, since resolving it is the one thing
/// this command will not do. A pure presenter (its color is asserted in a test).
fn render_private_name_note(pal: &style::Palette) -> String {
    format!(
        "  {}\n",
        style::dim_prose(
            "note: if this name resolves to a private or loopback address, the proxy refuses it at \
             connect time (no rule names this exact host)",
            pal
        )
    )
}

/// Render the dim "the policy allows it, the cage cannot take it" note for an inspected request to a
/// loopback host — the one shape where an `ALLOWED` verdict is true of the proxy and false of every
/// client inside the cage. Names the way through (a `tcp://` rule, which does get a listener) rather
/// than only the obstacle. A pure presenter (its color is asserted in a test); every span is empty
/// under a non-terminal, so a capture is plain text.
fn render_loopback_note(host: &str, port: u16, pal: &style::Palette) -> String {
    format!(
        "  {}\n",
        style::dim_prose(
            &format!(
                "note: the proxy would allow this, but nothing in the cage asks it — {host} is \
                 exempt from the cage's proxy (`no_proxy`) and an inspected rule gets no in-cage \
                 listener; declare `tcp://{host}:{port}` to reach the service on your own loopback"
            ),
            pal
        )
    )
}

/// Render the dim "+ a credential would be injected" note for a secret whose destination matches
/// the tested request — by header name and source locator only (never the plaintext, and with no
/// I/O), mirroring how `sbx config` describes a credential. A pure presenter (its color is asserted
/// in a test); every span is empty under a non-terminal, so a capture is plain text.
fn render_injection_note(secret: &config::HeaderSecret, pal: &style::Palette) -> String {
    let (dim, n, r) = (pal.dim, pal.name, pal.reset);
    let held = match &secret.by[..] {
        [] => String::new(),
        by => format!(", for {} only", diag::visible(&by.join(", "))),
    };
    format!(
        "  {dim}+ a credential would be injected:{r} {n}{}{r} {dim}(from {}{held}){r}\n",
        diag::visible(&secret.headers().join(", ")),
        diag::visible(&secret.describe_sources())
    )
}

/// A rule as a verdict names it, written as text by [`diag::visible`]: a rule's URL path and a
/// `re:` pattern are held by `allowlist::classify` to no control character, not to the characters
/// that reorder a line, and `sbx config show` writes the same rules escaped.
fn shown_rule(rule: &allowlist::Rule) -> String {
    diag::visible(&rule.to_string())
}

/// The parsed form of `sbx test proc`: which app's overlay to fold in, the caller chain to decide
/// under, and the positional program.
#[derive(Debug)]
struct ProcTestArgs<'a> {
    app: Option<String>,
    /// The chain of programs that led to this exec, outermost first, as `--caller` gave them. Empty
    /// is the ordinary case: the flat policy ignores it, and only a `[proc.callers]` graph reads it.
    caller: Vec<String>,
    program: &'a str,
}

/// Parse `sbx test proc`'s arguments: an optional `--app/-a <name>`, a repeatable `--caller <path>`,
/// and the positional program, in any order. Pure — it returns its refusal as the lines to print —
/// so the grammar and the wording of its usage line are unit-tested, on the same terms as
/// [`parse_net_test_args`].
fn parse_proc_test_args(args: &[OsString]) -> Result<ProcTestArgs<'_>, Vec<String>> {
    let usage = || {
        vec![
            "sbx: test proc: a program is required".to_string(),
            format!("sbx: usage: {}", help::synopsis_of(&["test", "proc"])),
        ]
    };
    // The value of the option at `at`: one that is empty names nothing.
    let value_of = |at: usize, flag: &str, what: &str| {
        let why = match crate::cli::option_value(args.get(at + 1), "test proc", flag, what) {
            Ok("") => format!("sbx: test proc: `{flag}` needs {what}"),
            Ok(value) => return Ok(value.to_string()),
            Err(why) => why,
        };
        Err(vec![
            why,
            format!("sbx: usage: {}", help::synopsis_of(&["test", "proc"])),
        ])
    };
    let mut app: Option<String> = None;
    let mut caller: Vec<String> = Vec::new();
    let mut program: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-a") | Some("--app") => {
                app = Some(value_of(i, "--app", "an app name")?);
                i += 2;
            }
            Some("--caller") => {
                caller.push(value_of(i, "--caller", "a program path")?);
                i += 2;
            }
            // Refused rather than taken for the program, like its egress sibling: a mistyped flag
            // must not silently become the thing under test.
            Some(flag) if flag.starts_with('-') => {
                return Err(vec![
                    format!("sbx: test proc: unknown option `{}`", diag::visible(flag)),
                    format!("sbx: usage: {}", help::synopsis_of(&["test", "proc"])),
                ]);
            }
            Some(value) => {
                if program.is_some() {
                    return Err(vec![
                        format!(
                            "sbx: test proc: at most one program, and {value:?} is a second one"
                        ),
                        format!("sbx: usage: {}", help::synopsis_of(&["test", "proc"])),
                    ]);
                }
                program = Some(value);
                i += 1;
            }
            None => {
                return Err(vec![
                    "sbx: test proc: argument is not valid UTF-8".to_string(),
                ]);
            }
        }
    }
    match program {
        Some(program) => Ok(ProcTestArgs {
            app,
            caller,
            program,
        }),
        None => Err(usage()),
    }
}

/// `sbx test proc <program> [-a <app>] [--caller <path>]...`: report whether the resolved `[proc]`
/// policy would let `<program>` exec, and under which mode — the exec sibling of `sbx test net`.
///
/// It calls [`crate::proc_policy::ProcPolicy::decide`], which is the function the supervisor calls
/// on a real `execve`, so the verdict here is the verdict on the wire. What it cannot answer is the
/// part that needs a live process: the supervisor resolves the target through the caller's `/proc`
/// entry, follows a `#!` line and a dynamic loader's argument to the program they really run, and
/// decides each. Those are read off a running cage; here the program is taken as given.
fn proc_test(args: &[OsString]) -> ExitCode {
    let ProcTestArgs {
        app,
        caller,
        program,
    } = match parse_proc_test_args(args) {
        Ok(parsed) => parsed,
        Err(lines) => {
            for line in lines {
                diag::error(&line);
            }
            return ExitCode::from(2);
        }
    };

    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let resolved = match resolved_for("test proc", &cwd, app.as_ref()) {
        Ok(r) => r,
        Err(code) => return code,
    };

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, r) = (pal.head, pal.reset);
    let scope = match &app {
        Some(name) => format!(" (app {name})"),
        None => String::new(),
    };
    let policy = &resolved.proc;
    let mode = match policy.mode {
        crate::proc_policy::ProcMode::Off => {
            outln!("{h}proc{scope}:{r} off — nothing is enforced; every program runs");
            return ExitCode::SUCCESS;
        }
        crate::proc_policy::ProcMode::Observe => {
            outln!(
                "{h}proc{scope}:{r} observe — every program runs; execs are recorded, not decided"
            );
            return ExitCode::SUCCESS;
        }
        crate::proc_policy::ProcMode::Enforce => "enforce (denylist — everything not denied runs)",
        crate::proc_policy::ProcMode::Ask => {
            "ask (an unmatched program parks for a live `sbx proc pending` decision)"
        }
        // Not reachable from `[proc] mode` — it is the posture a declared operation runs under,
        // where the declaration enumerates what may run. Named rather than folded into `enforce`,
        // whose default is the opposite: here an unmatched program is refused.
        crate::proc_policy::ProcMode::Confine => {
            "confine (allowlist — only a declared program runs)"
        }
    };
    outln!("{h}proc{scope}:{r} {mode}");

    let verdict = policy.decide(&caller, program);
    let (word, hue) = match verdict {
        crate::proc_policy::Verdict::Allow => ("ALLOWED", pal.ok),
        crate::proc_policy::Verdict::Deny => ("DENIED", pal.err),
        crate::proc_policy::Verdict::Ask => ("PARKED", pal.warn),
    };
    outln!("  {hue}{word}{r}  {}", diag::visible(program));
    if !caller.is_empty() {
        outln!(
            "  {dim}called by: {}{r}",
            caller
                .iter()
                .map(|c| diag::visible(c))
                .collect::<Vec<_>>()
                .join(" -> "),
            dim = pal.dim
        );
    }
    // A caller graph decides by *who* is running the program, so a verdict read without naming a
    // caller answers a different question than the one a real exec asks. Said once, here, rather
    // than left for the reader to infer from an unexpected DENIED.
    if policy.graph.is_some() && caller.is_empty() {
        diag::warn(
            "this policy carries a caller graph, so what may run depends on who runs it — name the \
             chain with `--caller <path>` (outermost first) to ask the question a real exec asks",
        );
    }
    // A real `execve` carries a path, and a name typed here carries none.
    let left_out: Vec<String> = policy
        .left_out(&caller, program)
        .iter()
        .map(|rule| format!("`{}`", crate::open_policy::quoted(rule.as_str())))
        .collect();
    if !left_out.is_empty() {
        diag::warn(&format!(
            "a name alone is not compared with a rule that holds a path, and this policy has one \
             that could decide `{}`: {} — give the full in-cage path, which is what a real exec \
             carries",
            diag::visible(program),
            diag::first_named(&left_out, 5)
        ));
    }
    ExitCode::SUCCESS
}

/// The parsed form of `sbx test fs`: which app's overlay to fold in, and the path to ask about.
#[derive(Debug)]
struct FsTestArgs<'a> {
    app: Option<String>,
    target: &'a OsStr,
}

/// Parse `sbx test fs`'s arguments: an optional `--app/-a <name>` and the positional path.
///
/// The target stays an [`OsStr`] rather than becoming a `&str`. A mask compares *paths*, so a file
/// whose name is not valid UTF-8 is closed by a literal `deny` entry naming it — refusing to ask
/// about it here would make the tester answer "cannot" where the cage answers `EACCES`. Options
/// still have to be UTF-8: they are compared against literals, and a byte string that is not one
/// of them is a path.
fn parse_fs_test_args(args: &[OsString]) -> Result<FsTestArgs<'_>, Vec<String>> {
    let usage = || format!("sbx: usage: {}", help::synopsis_of(&["test", "fs"]));
    let mut app: Option<String> = None;
    let mut target: Option<&OsStr> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-a") | Some("--app") => {
                match crate::cli::option_value(args.get(i + 1), "test fs", "--app", "an app name") {
                    Ok(name) if !name.is_empty() => {
                        app = Some(name.to_string());
                        i += 2;
                    }
                    refused => {
                        return Err(vec![
                            refused.err().unwrap_or_else(|| {
                                "sbx: test fs: `--app` needs an app name".to_string()
                            }),
                            usage(),
                        ]);
                    }
                }
            }
            // Refused rather than taken for the path, like its siblings: a mistyped flag must not
            // silently become the thing under test.
            Some(flag) if flag.starts_with('-') => {
                return Err(vec![
                    format!("sbx: test fs: unknown option `{}`", diag::visible(flag)),
                    usage(),
                ]);
            }
            _ => {
                if target.is_some() {
                    return Err(vec![
                        format!(
                            "sbx: test fs: at most one path, and {:?} is a second one",
                            args[i]
                        ),
                        usage(),
                    ]);
                }
                target = Some(args[i].as_os_str());
                i += 1;
            }
        }
    }
    match target {
        Some(target) => Ok(FsTestArgs { app, target }),
        None => Err(vec![
            "sbx: test fs: a path is required".to_string(),
            usage(),
        ]),
    }
}

/// Resolve `target` to the absolute path a mask would be compared against, or say why it cannot be
/// one.
///
/// Two things make this more than a `join`. Symlinks are followed, because the expansion resolves
/// every entry it admits and a mask therefore names the *target* of a link rather than the link;
/// and a path that does not exist is still answered, because a denied **directory** covers names
/// that appear inside it later in the session — reporting "no such file, so it is open" would be
/// the one answer the cage never gives. So the longest existing prefix is canonicalized and the
/// remainder is appended verbatim.
///
/// A `..` that lands in that remainder is refused rather than folded away: with nothing on disk to
/// resolve it against, folding it would be this function's guess at a path, and a guess that climbs
/// out of the project is the one guess that must not be made quietly. It is recognised by looking
/// at the component, not at the popped name, because [`Path::file_name`] answers `None` for `..` —
/// so a check on the name alone would never fire and would read like a guard while being none.
///
/// The path a refusal quotes is written out: it is typed, and a line break in it would otherwise
/// start a line of its own on the terminal.
fn resolve_under_project(project: &Path, target: &OsStr) -> Result<PathBuf, String> {
    let raw = Path::new(target);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        project.join(raw)
    };

    let shown = crate::diag::visible_path(&joined);
    let mut tail: Vec<&OsStr> = Vec::new();
    let mut head = joined.as_path();
    let resolved = loop {
        match head.canonicalize() {
            Ok(canon) => break canon,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if head.components().next_back() == Some(Component::ParentDir) {
                    return Err(format!(
                        "`{shown}` climbs with `..` through a path that does not exist — say the \
                         path it means"
                    ));
                }
                let Some(name) = head.file_name() else {
                    return Err(format!("cannot resolve `{shown}`"));
                };
                tail.push(name);
                let Some(parent) = head.parent() else {
                    return Err(format!("cannot resolve `{shown}`"));
                };
                head = parent;
            }
            Err(e) => {
                let head = crate::diag::visible_path(head);
                return Err(format!("cannot resolve `{head}` ({e})"));
            }
        }
    };

    let mut out = resolved;
    for name in tail.iter().rev() {
        out.push(name);
    }
    Ok(out)
}

/// What is said of `path` when nothing is there yet and an entry of `policy` names it, or a
/// directory above it. The masks are laid on what the launch finds, so what is created later is
/// open until the next one. `root` is the canonical project and `path` is as
/// [`resolve_under_project`] gives it.
///
/// `deny` is looked through first, since it is what holds where both name a path.
fn once_it_is_there(
    root: &Path,
    policy: &config::fspolicy::FsPolicy,
    path: &Path,
) -> Option<String> {
    let absent = |at: &&Path| {
        std::fs::symlink_metadata(at).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    let to_come: Vec<&Path> = path.ancestors().take_while(absent).collect();
    let named_by = |entry: &str| {
        let body = entry.trim_end_matches('/');
        let (dir, last) = body.rsplit_once('/').unwrap_or(("", body));
        let dir = resolve_under_project(root, OsStr::new(dir)).ok()?;
        to_come.iter().find(|at| {
            at.parent() == Some(&*dir)
                && (at.file_name().and_then(OsStr::to_str))
                    .is_some_and(|name| config::fspolicy::matches_component(last, name))
        })
    };
    let lists = [
        ("deny", &policy.deny, "closes it"),
        ("readonly", &policy.readonly, "makes it read-only"),
    ];
    lists.into_iter().find_map(|(field, entries, does)| {
        entries.iter().find_map(|entry| {
            let named = named_by(entry)?;
            // An entry that ends in `/` names a directory alone.
            let created = match entry.ends_with('/') && *named == path {
                true => "created as a directory",
                false => "created",
            };
            Some(format!(
                "nothing is there yet. `[fs] {field}` entry `{}` names it: {created} during a \
                 session, it is open until that session ends, and the next launch {does}",
                sandbox::lens::shown_entry(entry)
            ))
        })
    })
}

/// `sbx test fs <path>`: report what the `[fs]` masks do to one project path, and which entry
/// decides it.
fn fs_test(args: &[OsString]) -> ExitCode {
    let FsTestArgs { app, target } = match parse_fs_test_args(args) {
        Ok(parsed) => parsed,
        Err(lines) => {
            for line in lines {
                diag::error(&line);
            }
            return ExitCode::from(2);
        }
    };

    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let resolved = match resolved_for("test fs", &cwd, app.as_ref()) {
        Ok(r) => r,
        Err(code) => return code,
    };

    let policy = &resolved.fs;
    // Where the cage writes decides which of git's files are held, so the tester reads it the way
    // the launch does: the resolved binds and sbx's data directory.
    let layout = crate::store::Layout::from_env();
    let data = layout.as_ref().map(|l| l.data_dir());
    let expanded = crate::sandbox::fsmask::expand(&cwd, policy, &resolved.binds, data);
    // The launch treats this as fatal, so the tester does too: a refusal means the masks the config
    // names cannot be placed, and an answer computed from the paths that survived would describe a
    // cage no launch will build.
    if let Some(reason) = &expanded.refused {
        diag::error(&format!("sbx: test fs: {reason}"));
        return ExitCode::FAILURE;
    }
    // The expansion's own prose is the diagnostic half of this verb: an entry that matched nothing,
    // a second hard link to a closed file, a path git tracks, a project whose root is itself a git
    // directory. A launch prints these through
    // `warn_config`, and so does this, for the reason that function states: every one of them names
    // an `[fs]` entry the project spelled, so the text is the project's — control bytes and escape
    // sequences included — and it lands on the terminal at the moment the user is reading it.
    for w in &expanded.warnings {
        diag::warn_config(w);
    }

    let path = match resolve_under_project(&cwd, target) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: test fs: {e}"));
            return ExitCode::from(2);
        }
    };

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, r) = (pal.head, pal.reset);
    let scope = match &app {
        Some(name) => format!(" (app {name})"),
        None => String::new(),
    };
    outln!(
        "{h}fs{scope}:{r} {} denied, {} read-only",
        expanded.denied.len(),
        expanded.readonly.len()
    );

    // `[fs]` closes paths of the project it is declared in and nothing else, which is the same
    // sentence the expansion refuses an outside entry with. Said before the verdict, because "OPEN"
    // for a path no mask could ever reach would read as a policy decision.
    // Every path printed below is the project's to spell: `resolve_under_project` follows the
    // project's own symlinks, so the name that comes back can be one a file in the tree chose, and
    // the covering path comes straight out of that tree. Filtered on the way to the terminal for
    // the reason [`diag::warn_config`] states and `sbx config show` already applies to the names it
    // lists: a control byte here lands at the moment the user is reading a verdict, which is the
    // moment worth forging.
    let shown = |p: &Path| crate::sandbox::sanitize(&p.display().to_string());

    let root = cwd.canonicalize().unwrap_or_else(|_| cwd.clone());
    // A read-write bind is answered too: the files the project's git reads there are held like
    // the project's own, and nothing else in it is.
    let in_bind = !path.starts_with(&root)
        && crate::sandbox::fsmask::Reach::of(&root, &resolved.binds, data).writes(&path);
    if !path.starts_with(&root) && !in_bind {
        outln!("  {dim}{}{r}", shown(&path), dim = pal.dim);
        diag::error(
            "sbx: test fs: that path is outside the project and its read-write binds: `[fs]` \
             closes paths of the project it is declared in, and nothing else",
        );
        return ExitCode::from(2);
    }

    // The launch mounts such a project read-only, whatever the masks say of a path in it.
    let own_root = (!in_bind)
        .then(|| config::control_plane_root_of(&root))
        .flatten();
    let (word, hue, why) = match expanded.covering(&path) {
        Some(crate::sandbox::fsmask::Cover::Denied(m)) => ("DENIED", pal.err, Some(("deny", m))),
        Some(crate::sandbox::fsmask::Cover::ReadOnly(m)) => {
            ("READ-ONLY", pal.warn, Some(("readonly", m)))
        }
        None if own_root.is_some() => ("READ-ONLY", pal.warn, None),
        None => ("OPEN", pal.ok, None),
    };
    outln!("  {hue}{word}{r}  {}", shown(&path));
    match why {
        // An entry sbx added itself is named as such: pointing at a `[fs]` line would send the
        // reader to look for, or remove, a line that is in no config.
        Some((_, m)) if m.builtin => outln!(
            "  {dim}by sbx itself: the project config, its mise files, and what the project's git \
             reads where the cage writes (its hooks, its configuration, a `.git` file, the \
             directory of its submodules' repositories) are \
             read-only in the cage by default{r}",
            dim = pal.dim
        ),
        Some((field, m)) if m.path == path => {
            outln!(
                "  {dim}by `[fs] {field}` entry `{}`{r}",
                m.shown_entry(),
                dim = pal.dim
            );
        }
        // Naming the *covering* path, not just the entry: under a denied directory the pattern
        // alone does not say why this name is closed, and the answer holds for names that do not
        // exist yet. The verb follows the field, because the two masks do different things: one
        // takes the contents away, the other leaves them and refuses the write.
        Some((field, m)) => {
            let verb = if field == "deny" {
                "closes"
            } else {
                "protects"
            };
            outln!(
                "  {dim}by `[fs] {field}` entry `{}`, which {verb} `{}` above it{r}",
                m.shown_entry(),
                shown(&m.path),
                dim = pal.dim
            )
        }
        None if in_bind => outln!(
            "  {dim}in a read-write bind, which `[fs]` entries do not name: the cage writes it{r}",
            dim = pal.dim
        ),
        None => {
            let why = match &own_root {
                Some(own) => format!(
                    "by sbx itself: the project is in its own control plane `{}`, where a launch \
                     mounts it read-only",
                    shown(own)
                ),
                None => once_it_is_there(&root, policy, &path)
                    .unwrap_or_else(|| "no `[fs]` entry names it".to_string()),
            };
            outln!("  {dim}{why}{r}", dim = pal.dim);
        }
    }

    // The content lens is the part of the same table this verb cannot answer: it decides at each
    // open, on what the file holds, so there is no verdict to report without the file's bytes and
    // the launch that reads them. Named rather than left out, since a reader who declared `scan`
    // would otherwise take "OPEN" for the whole `[fs]` answer.
    if !policy.scan.is_empty() {
        outln!(
            "  {dim}`[fs] scan` also closes files by content at each open ({} shape{}) — not \
             answered here{r}",
            policy.scan.len(),
            if policy.scan.len() == 1 { "" } else { "s" },
            dim = pal.dim
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(xs: &[&str]) -> Vec<OsString> {
        xs.iter().map(OsString::from).collect()
    }

    /// The `fs` grammar refuses a mistyped flag instead of testing it as a path.
    ///
    /// The failure this closes is silent: `sbx test fs --ap claude secrets/token` would otherwise
    /// report on a file named `--ap` and then blame the second argument, so the one answer printed
    /// would be about a path the user never asked about.
    #[test]
    fn fs_test_refuses_an_unknown_flag_rather_than_testing_it_as_a_path() {
        let err = parse_fs_test_args(&os(&["--ap", "claude", "secrets/token"])).unwrap_err();
        assert!(err[0].contains("unknown option `--ap`"), "{err:?}");
        assert!(
            err[1].contains("sbx test fs"),
            "the usage names this verb: {err:?}"
        );

        let missing = parse_fs_test_args(&os(&[])).unwrap_err();
        assert!(missing[0].contains("a path is required"), "{missing:?}");

        let two = parse_fs_test_args(&os(&["a", "b"])).unwrap_err();
        assert_eq!(
            two[0],
            r#"sbx: test fs: at most one path, and "b" is a second one"#
        );
    }

    /// A path argument that is not valid UTF-8 is still asked about.
    ///
    /// A mask compares paths, so a literal `deny` entry closes a file whose name is not UTF-8, and
    /// a tester that refused the argument would answer "cannot" where the cage answers `EACCES`.
    /// The sibling verbs take programs and URLs and can refuse; this one must not.
    #[test]
    fn fs_test_accepts_a_path_that_is_not_valid_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(vec![b'b', 0xff, b'.', b'k', b'e', b'y']);
        let args = [raw.clone()];
        let parsed = parse_fs_test_args(&args).expect("a non-UTF-8 path is a path");
        assert_eq!(parsed.target, raw.as_os_str());
        assert!(parsed.app.is_none());
    }

    /// A path that does not exist resolves to the name it would have, so a denied directory can
    /// answer for it — and a `..` below that point is refused rather than guessed at.
    #[test]
    fn resolving_a_path_keeps_a_name_nothing_bears_yet() {
        let tmp = crate::testutil::TmpDir::new();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        let canon = root.canonicalize().unwrap();

        let future = resolve_under_project(&root, OsStr::new("secrets/written-later")).unwrap();
        assert_eq!(future, canon.join("secrets/written-later"));

        // An existing path still canonicalizes, which is what makes a symlinked entry compare
        // against the same target the expansion admitted.
        let here = resolve_under_project(&root, OsStr::new("secrets")).unwrap();
        assert_eq!(here, canon.join("secrets"));

        // Nothing on disk resolves this one, so folding it would be a guess, and the guess that
        // climbs out of the project is the one that must not be made quietly.
        let climb = resolve_under_project(&root, OsStr::new("nope/../../elsewhere")).unwrap_err();
        assert!(climb.contains("climbs with `..`"), "{climb}");
    }

    /// The path `test fs` is given is written out where it cannot be resolved: it is typed, so a
    /// line break in it would otherwise start a line of its own, one that can pass for sbx's.
    #[test]
    fn a_path_the_fs_test_cannot_resolve_is_written_out() {
        let tmp = crate::testutil::TmpDir::new();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("f"), b"").unwrap();
        let forged = "sbx: note: forged";
        let rows = [
            ("climbs with `..`", format!("odd\n{forged}/..")),
            ("cannot resolve", format!("f/odd\n{forged}")),
        ];
        for (phrase, target) in rows {
            let text = resolve_under_project(&root, OsStr::new(&target)).unwrap_err();
            assert!(
                text.contains(phrase) && !text.lines().any(|l| l.starts_with(forged)),
                "{phrase}: {text}"
            );
        }
    }

    #[test]
    fn parse_proc_test_args_takes_the_program_the_app_and_a_caller_chain() {
        let bare = os(&["curl"]);
        let p = parse_proc_test_args(&bare).expect("a bare program parses");
        assert_eq!(p.program, "curl");
        assert!(p.app.is_none());
        assert!(p.caller.is_empty());

        // Flags in any order, and `--caller` accumulates in the order given (outermost first).
        let full = os(&[
            "--caller",
            "/bin/sh",
            "-a",
            "claude",
            "--caller",
            "/bin/make",
            "git",
        ]);
        let p = parse_proc_test_args(&full).expect("flags parse in any order");
        assert_eq!(p.program, "git");
        assert_eq!(p.app.as_deref(), Some("claude"));
        assert_eq!(p.caller, ["/bin/sh", "/bin/make"]);
    }

    #[test]
    fn parse_proc_test_args_refuses_what_would_answer_a_different_question() {
        let refused = |xs: &[&str]| -> Vec<String> {
            let args = os(xs);
            parse_proc_test_args(&args).err().unwrap_or_else(|| {
                panic!("`{xs:?}` must be refused");
            })
        };

        // No program: the usage, not a verdict on nothing.
        let e = parse_proc_test_args(&[]).expect_err("a program is required");
        assert!(e.iter().any(|l| l.contains("required")), "{e:?}");

        // An unknown flag must not become the program under test: a typo would otherwise read as a
        // verdict about a program nobody asked about.
        let e = refused(&["--nope", "curl"]);
        assert!(e.iter().any(|l| l.contains("--nope")), "{e:?}");

        // A second positional is refused rather than silently ignored, and named.
        assert_eq!(
            refused(&["curl", "git"])[0],
            r#"sbx: test proc: at most one program, and "git" is a second one"#
        );
        // A flag with no value is refused rather than swallowing the program.
        for (flag, needs) in [("--caller", "a program path"), ("--app", "an app name")] {
            for args in [
                &["curl", flag][..],
                &["curl", flag, ""],
                &[flag, "--json", "curl"],
            ] {
                let why = &refused(args)[0];
                let said = format!("sbx: test proc: `{flag}` needs {needs}");
                assert!(why.starts_with(&said), "{args:?}: {why}");
            }
        }
    }

    #[test]
    fn net_decision_is_plain_text_when_uncolored() {
        // The OFF path the integration capture relies on: empty spans, byte-identical plain text.
        let p = style::Palette::plain();
        let allowed = render_net_decision(
            "https://x/y",
            &allowlist::Decision::DeniedDefault,
            unmatched(false, "GET"),
            false,
            &p,
        );
        assert_eq!(
            allowed,
            "DENIED   https://x/y\n  no allow rule matches (deny-by-default)\n"
        );
    }

    /// A request no rule matches is told what would open it. The mode answers for one over HTTPS; a
    /// WebSocket and a cleartext request are refused under every mode, so a reason that names the
    /// default would contradict the mode printed above it.
    #[test]
    fn a_request_no_mode_opens_is_told_the_rule_that_does() {
        use allowlist::DefaultAction::{Allow, Ask, Deny};
        let p = style::Palette::plain();
        for (mode, url, method, says) in [
            (Deny, "https://h.test/", "GET", "(deny-by-default)"),
            (Allow, "https://h.test/", "WS", "names `WS`, whatever"),
            (Ask, "https://h.test/", "ws", "names `WS`, whatever"),
            (
                Allow,
                "http://h.test/",
                "GET",
                "an `http://` rule, whatever",
            ),
            (Ask, "http://h.test/", "WS", "an `http://` rule, whatever"),
        ] {
            let policy = allowlist::EgressPolicy::new(vec![], vec![]).with_default(mode);
            let said = render_url_verdict(url, &policy, &policy, method, &[], &p).unwrap();
            assert!(
                said.starts_with("DENIED"),
                "{mode:?} {method} {url}: {said}"
            );
            assert!(said.contains(says), "{mode:?} {method} {url}: {said}");
            let default = said.contains("deny-by-default");
            assert_eq!(default, mode == Deny, "{mode:?} {method} {url}: {said}");
        }
    }

    /// Where a deny suppresses a splice, what the connection meets instead is the verdict of the
    /// inspected path itself, and not one read off the deny: a deny that names another plane
    /// refuses nothing there, and an address is refused there whatever a rule says.
    #[test]
    fn a_suppressed_splice_is_told_with_the_verdict_of_the_path_it_takes() {
        use allowlist::DefaultAction::{Allow, Ask, Deny};
        let p = style::Palette::plain();
        let rule = |text: &str| allowlist::classify(text).unwrap();
        for (mode, host, port, more, deny, says) in [
            (
                Allow,
                "h.test",
                443,
                None,
                "tcp://h.test:443",
                "ALLOWED  https://h.test/\n",
            ),
            (
                Ask,
                "h.test",
                443,
                None,
                "http://h.test:443",
                "WOULD ASK https://h.test/\n",
            ),
            (
                Deny,
                "h.test",
                443,
                Some("h.test"),
                "http://h.test:443",
                "ALLOWED  https://h.test/\n",
            ),
            (
                Deny,
                "h.test",
                8443,
                None,
                "tcp://h.test:*",
                "DENIED   https://h.test:8443/\n",
            ),
            (
                Allow,
                "h.test",
                8443,
                None,
                "h.test:*",
                "DENIED   https://h.test:8443/\n",
            ),
            (
                Allow,
                "2001:db8::1",
                443,
                None,
                "tcp://[2001:db8::1]:443",
                "DENIED   https://[2001:db8::1]/\n",
            ),
        ] {
            let shown = allowlist::display_host(host);
            let allow = [
                Some(format!("tcp://{shown}:{port}")),
                more.map(str::to_string),
            ];
            let allow = allow.iter().flatten().map(|text| rule(text)).collect();
            let policy = allowlist::EgressPolicy::new(allow, vec![rule(deny)]).with_default(mode);
            let l4 = policy.l4_decision(host, port);
            assert!(matches!(l4, allowlist::L4Decision::Suppressed(_)), "{deny}");
            let splice = render_l4_decision("tcp://t", &l4, &p);
            assert!(!splice.contains("is denied"), "{splice}");
            let said = render_inspected(host, port, &policy, &policy, &[], &p).unwrap();
            let expected = format!("  over HTTPS, a GET: {says}    ");
            assert!(said.starts_with(&expected), "{deny}: {said}");
            assert!(
                said.lines().skip(1).all(|l| l.starts_with("    ")),
                "{said}"
            );
            // An address is refused ahead of the policy, whatever the mode would have said.
            assert_eq!(said.contains("ip-literal"), host.contains("::"), "{said}");
        }
    }

    /// The rule a verdict names and the credential it would inject are the config's: a rule's URL
    /// path is held to no control character, not to the characters that reorder a line, a header
    /// name likewise, and a `file://` path to neither. The lines write them as text, as
    /// `sbx config show` writes the same values.
    #[test]
    fn a_verdict_names_its_rule_and_credential_as_text_that_drives_nothing() {
        let p = style::Palette::plain();
        let rule = allowlist::classify("api.test/T01\u{202e}X\u{2028}Y")
            .expect("a rule the grammar admits");
        let allowed = render_net_decision(
            "https://api.test/T01",
            &allowlist::Decision::AllowedBy(&rule),
            unmatched(false, "GET"),
            false,
            &p,
        );
        let denied = render_net_decision(
            "https://api.test/T01",
            &allowlist::Decision::DeniedBy(&rule),
            unmatched(false, "GET"),
            false,
            &p,
        );
        let secret = config::HeaderSecret {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            name: "api.test".into(),
            description: None,
            sources: vec![config::SecretSource::File(
                "/S02\u{1b}[7m\nforged\u{202e}X".into(),
            )],
            to: rule.clone(),
            header: "X-H03\u{202e}X\u{2028}Y".into(),
            shape: config::HeaderShape::new("Bearer ", false),
            signer: None,
            optional: false,
        };
        let note = render_injection_note(&secret, &p);
        for text in [&allowed, &denied, &note] {
            assert!(
                !text.chars().any(|c| (c.is_control() && c != '\n')
                    || crate::diag::reorders(c)
                    || crate::diag::separates_lines(c)),
                "{text:?}"
            );
        }
        for text in [&allowed, &denied, &note] {
            assert!(
                text.contains("\\u{2028}"),
                "a line separator is written out as an escape: {text:?}"
            );
        }
        assert!(
            allowed.contains("T01") && denied.contains("T01"),
            "{allowed}{denied}"
        );
        assert_eq!(note.lines().count(), 1, "the note stays one line: {note:?}");
        assert!(note.contains("S02") && note.contains("X-H03"), "{note}");
    }

    /// The credentials announced for a request are those the proxy sends: of two that write one
    /// header, the one for the narrower destination. One held for some programs is announced as
    /// theirs, beside the one any other receives.
    #[test]
    fn the_credentials_announced_are_those_the_proxy_chooses() {
        let secret = |to: &str, header: &str, env: &str, by: &[&str]| config::HeaderSecret {
            by_other: crate::config::ByOther::Bare,
            by: by.iter().map(|b| b.to_string()).collect(),
            name: env.into(),
            description: None,
            sources: vec![config::SecretSource::Env(env.into())],
            to: allowlist::classify(to).unwrap(),
            header: header.into(),
            shape: config::HeaderShape::new("", false),
            signer: None,
            optional: false,
        };
        let policy = allowlist::EgressPolicy::new(
            vec![allowlist::classify("api.test").unwrap()],
            Vec::new(),
        );
        let announced = |secrets: &[config::HeaderSecret], url: &str| -> Vec<String> {
            let p = style::Palette::plain();
            render_url_verdict(url, &policy, &policy, "GET", secrets, &p)
                .unwrap()
                .lines()
                .filter(|l| l.contains("a credential would be injected"))
                .map(|l| {
                    l.split("(from env ")
                        .nth(1)
                        .unwrap()
                        .trim_end_matches(')')
                        .to_string()
                })
                .collect()
        };
        let wide = secret("api.test", "Authorization", "WIDE", &[]);
        let narrow = secret("api.test/v1/*", "authorization", "NARROW", &[]);
        let both = [
            narrow,
            wide.clone(),
            secret("api.test", "X-Key", "KEY", &[]),
        ];
        assert_eq!(announced(&both, "https://api.test/v1/x"), ["NARROW", "KEY"]);
        assert_eq!(announced(&both, "https://api.test/v2"), ["WIDE", "KEY"]);
        let held = secret("api.test/v1/*", "Authorization", "HELD", &["curl", "git"]);
        assert_eq!(
            announced(&[held, wide], "https://api.test/v1/x"),
            ["HELD, for curl, git only", "WIDE"]
        );
    }

    #[test]
    fn an_allow_by_catch_all_says_the_url_is_not_what_made_it_pass() {
        // Testing a URL against `re:.*` reads as a green light for *that* URL; it is a green light
        // for every URL. The tester says so, or it quietly certifies a destination nobody vetted.
        let p = style::Palette::plain();
        let wide = allowlist::classify("re:.*").unwrap();
        let out = render_net_decision(
            "https://anything.example.test/x",
            &allowlist::Decision::AllowedBy(&wide),
            unmatched(false, "GET"),
            false,
            &p,
        );
        assert!(
            out.contains("matches every host"),
            "a catch-all pass must be qualified:\n{out}"
        );

        // A rule that names its host carries no such note — it passed *because of* this URL.
        let exact = allowlist::classify("github.com").unwrap();
        let out = render_net_decision(
            "https://github.com/x",
            &allowlist::Decision::AllowedBy(&exact),
            unmatched(false, "GET"),
            false,
            &p,
        );
        assert!(
            !out.contains("matches every host"),
            "an exact-host pass must stay unqualified:\n{out}"
        );
    }

    #[test]
    fn net_decision_colors_the_verdict_and_resets() {
        // The ON path: DENIED is wrapped in the error span and closed with a reset, the URL in
        // the name span — a mis-mapped verdict or a dropped reset would only ever show here.
        let p = style::Palette::colored();
        let denied = render_net_decision(
            "https://x/y",
            &allowlist::Decision::DeniedDefault,
            unmatched(false, "GET"),
            false,
            &p,
        );
        assert!(
            denied.contains(&format!("{}DENIED{}", p.err, p.reset)),
            "DENIED must be wrapped in the error span and reset:\n{denied}"
        );
        assert!(
            denied.contains(&format!("{}https://x/y{}", p.name, p.reset)),
            "the URL must be wrapped in the name span:\n{denied}"
        );
    }

    #[test]
    fn literal_addr_refusal_replays_the_proxy_guard_only_on_an_ip_literal() {
        // The tester resolves nothing, so a name is never classified (no verdict to give), while an
        // IP literal is classified exactly as the proxy's connect paths do.
        let catch_all = allowlist::classify("re:.*").unwrap();
        assert!(
            literal_addr_refusal("intranet.example.com", Some(&catch_all)).is_none(),
            "a name must stay unclassified: resolving it is what this command does not do"
        );
        // A private address under a rule that does not name the host exactly: refused, as the wire
        // refuses it (a 403 at CONNECT).
        assert!(matches!(
            literal_addr_refusal("192.168.1.10", Some(&catch_all)),
            Some(sandbox::AddrRefusal::PrivateWithoutExactHost)
        ));
        // The same address named exactly is the deliberate internal target the guard admits.
        let exact = allowlist::classify("192.168.1.10").unwrap();
        assert!(literal_addr_refusal("192.168.1.10", Some(&exact)).is_none());
        // The cloud metadata address is refused however the policy is written, exact rule included.
        let meta = allowlist::classify("169.254.169.254").unwrap();
        assert!(matches!(
            literal_addr_refusal("169.254.169.254", Some(&meta)),
            Some(sandbox::AddrRefusal::NeverReachable)
        ));
        // An allow-by-default verdict has no deciding rule, so the exception never applies.
        assert!(matches!(
            literal_addr_refusal("127.0.0.1", None),
            Some(sandbox::AddrRefusal::PrivateWithoutExactHost)
        ));
        // A public address is the ordinary pass: no refusal to report.
        assert!(literal_addr_refusal("93.184.216.34", Some(&catch_all)).is_none());
    }

    /// The proxy refuses an IP-literal CONNECT with `ip-literal` **before** it consults the
    /// allowlist, because the inspected path has no name to mint a leaf certificate for, and this
    /// command says so too. Reading the policy alone, it would print ALLOWED for exactly that
    /// request: an author who writes `allow = ["10.0.0.5"]` and checks it here would be told the
    /// address is reachable, and every inspected request to it would be refused at run time with a
    /// token this output never names.
    #[test]
    fn an_inspected_ip_literal_is_denied_however_the_policy_reads_it() {
        // A policy that plainly allows the address on the inspected plane…
        let exact = allowlist::classify("10.0.0.5").unwrap();
        let policy = allowlist::EgressPolicy::new(vec![exact], Vec::new());
        assert!(
            matches!(
                policy.explain("10.0.0.5", 443, "/", "GET"),
                allowlist::Decision::AllowedBy(_)
            ),
            "the rule allows it — the refusal below is the proxy's, not the policy's"
        );
        // …is still refused, since no `tcp://` rule splices it.
        assert!(refused_as_ip_literal(
            "10.0.0.5",
            false,
            &policy.l4_decision("10.0.0.5", 443)
        ));

        // A `tcp://` rule is the way an address is reached, and it must keep working — the guard
        // cannot be satisfied by refusing every IP.
        let spliced = allowlist::EgressPolicy::new(
            vec![allowlist::classify("tcp://10.0.0.5:443").unwrap()],
            Vec::new(),
        );
        assert!(matches!(
            spliced.l4_decision("10.0.0.5", 443),
            allowlist::L4Decision::Splice(_)
        ));
        assert!(!refused_as_ip_literal(
            "10.0.0.5",
            false,
            &spliced.l4_decision("10.0.0.5", 443)
        ));
        // …but only for the host:port it names.
        assert!(refused_as_ip_literal(
            "10.0.0.5",
            false,
            &spliced.l4_decision("10.0.0.5", 8443)
        ));

        // A loopback address is exempt from the cage's proxy, so the proxy is not what refuses it:
        // that verdict stays the address guard's, with the note that names the `tcp://` way in.
        assert!(!refused_as_ip_literal(
            "127.0.0.1",
            false,
            &policy.l4_decision("127.0.0.1", 443)
        ));

        // A name is not this shape (it has SNI), and neither is cleartext (no tunnel to terminate).
        assert!(!refused_as_ip_literal(
            "api.example.com",
            false,
            &policy.l4_decision("api.example.com", 443)
        ));
        assert!(!refused_as_ip_literal(
            "10.0.0.5",
            true,
            &policy.l4_decision("10.0.0.5", 80)
        ));

        // And the verdict a reader sees is the wire's, naming the proxy's own token, the plane the
        // refusal is confined to, and the rule that would reach the address. Naming the plane is
        // what keeps the line true: the absolute-form request the same URL can be sent as carries
        // no CONNECT, so it is decided by the policy like any other and this refusal never applies
        // to it.
        // No rule names this address here, so the second line does not appear and the whole
        // rendering is still one exact string a reader can be shown.
        let out = render_ip_literal_refusal(
            "https://10.0.0.5/v1",
            "10.0.0.5",
            443,
            false,
            &style::Palette::plain(),
        );
        assert_eq!(
            out,
            "DENIED   https://10.0.0.5/v1\n  the proxy answers an IP-literal CONNECT with \
             `ip-literal` ahead of the allowlist: there is no hostname to mint a certificate for, \
             so no rule opens this tunnel. Only the tunnelled path answers that — a client that \
             proxies the request in absolute form instead, with no CONNECT, is decided by the \
             policy like any other. Declare `tcp://10.0.0.5:443` to reach the address raw, or name \
             the host\n"
        );
    }
    /// A URL carrying a fragment is tested as a client sends it, without the fragment, which a
    /// client keeps to itself, and a line after the verdict says what was left out. The policy
    /// allows the host and denies `re:frag$`, so a fragment read as part of the request would turn
    /// the verdict around.
    #[test]
    fn a_fragment_is_left_out_of_the_url_tested_as_a_client_leaves_it_out() {
        let p = style::Palette::plain();
        let policy = allowlist::EgressPolicy::new(
            vec![allowlist::classify("x.test").unwrap()],
            vec![allowlist::classify("re:frag$").unwrap()],
        );
        let out = render_url_verdict("https://x.test/a#frag", &policy, &policy, "GET", &[], &p)
            .expect("a URL with a fragment parses");
        assert!(
            out.starts_with("ALLOWED  https://x.test/a\n"),
            "the verdict is for the URL a client sends: {out}"
        );
        assert!(
            out.contains("note: the fragment `#frag` stays with the client and is not sent"),
            "the line names what was left out: {out}"
        );
    }

    /// A destination held for named programs is reported with them, on every plane and whichever
    /// rule or prompt lets it through: the proxy refuses it to any other program. A denied one is
    /// not.
    #[test]
    fn a_reserved_destination_is_reported_with_the_programs_it_is_held_for() {
        let p = style::Palette::plain();
        let rule = |raw: &str| allowlist::classify(raw).unwrap();
        let held = |raw: &str, by: &str| {
            allowlist::Reservation::new(rule(raw), vec![by.to_string()]).unwrap()
        };
        let policy = allowlist::EgressPolicy::new(
            vec![
                rule("*.example.com"),
                rule("http://git.example.com"),
                rule("tcp://git.example.com:22"),
            ],
            vec![rule("shut.example.com")],
        )
        .with_reserved(vec![
            held("git.example.com", "git-remote-http"),
            held("http://git.example.com", "gi\x1b[31mt"),
            held("tcp://git.example.com:22", "ssh"),
            held("shut.example.com", "curl"),
        ]);
        let said = |url: &str| render_url_verdict(url, &policy, &policy, "GET", &[], &p).unwrap();
        let line = "  reserved by https://git.example.com for: git-remote-http\n  \
                    any other program is refused\n";
        let https = said("https://git.example.com/x");
        assert!(https.starts_with("ALLOWED"), "{https}");
        assert!(https.contains(line), "{https}");
        let clear = said("http://git.example.com/x");
        assert!(clear.contains("for: gi\\x1b[31mt\n"), "{clear}");
        for free in ["https://other.example.com/", "https://shut.example.com/"] {
            assert!(!said(free).contains("reserved"), "{}", said(free));
        }
        assert!(
            render_reservations(&policy, "git.example.com", 22, &p).contains("for: ssh\n"),
            "a raw splice is held as well"
        );

        // Reserved for a raw splice alone, the destination is prompted for over HTTPS, and the
        // answer opens it to the same programs only.
        let asking = allowlist::EgressPolicy::new(vec![rule("tcp://git.example.com:443")], vec![])
            .with_default(allowlist::DefaultAction::Ask)
            .with_reserved(vec![held("tcp://git.example.com:443", "ssh")]);
        let asked = render_url_verdict(
            "https://git.example.com/x",
            &asking,
            &asking,
            "GET",
            &[],
            &p,
        )
        .unwrap();
        assert!(asked.starts_with("WOULD ASK"), "{asked}");
        assert!(asked.contains("for: ssh\n"), "{asked}");

        // Of two reservations covering one destination, each has to name the program.
        let both =
            allowlist::EgressPolicy::new(vec![rule("*.example.com")], vec![]).with_reserved(vec![
                held("*.example.com", "git"),
                held("api.example.com", "curl"),
            ]);
        assert_eq!(
            render_reservations(&both, "api.example.com", 443, &p),
            "  reserved by https://*.example.com for: git\n  \
             reserved by https://api.example.com for: curl\n  \
             a program is refused unless every reservation above names it\n"
        );
        assert!(
            render_reservations(&both, "www.example.com", 443, &p)
                .ends_with("for: git\n  any other program is refused\n"),
        );
    }

    /// A URL whose path a server may read otherwise than the policy does is reported as the proxy
    /// answers it, on either plane, whatever a rule says of it.
    #[test]
    fn a_target_read_two_ways_is_reported_as_the_proxy_refuses_it() {
        let p = style::Palette::plain();
        let policy = allowlist::EgressPolicy::new(
            vec![
                allowlist::classify("x.test/public/*").unwrap(),
                allowlist::classify("http://x.test/public/*").unwrap(),
            ],
            Vec::new(),
        );
        let verdict = |url: &str| {
            render_url_verdict(url, &policy, &policy, "GET", &[], &p).expect("the URL parses")
        };
        for scheme in ["https", "http"] {
            for path in ["/public/..\\admin", "/admin%2f..%2fpublic/x"] {
                let out = verdict(&format!("{scheme}://x.test{path}"));
                assert!(
                    out.starts_with(&format!("DENIED   {scheme}://x.test{path}\n"))
                        && out.contains("the proxy answers `400 bad-request`"),
                    "{out}"
                );
            }
            let out = verdict(&format!("{scheme}://x.test/public/a/../b"));
            assert!(out.starts_with("ALLOWED"), "{out}");
        }
    }

    /// The refusal above is only worth having if the command consults it. Were the policy verdict
    /// rendered first, a rule naming the address would answer it, and
    /// `sbx test net https://10.0.0.5/v1` would print ALLOWED; the proxy refuses that request with
    /// `ip-literal` before it ever reads the allowlist. This asserts the whole rendered answer, so
    /// dropping the pre-check from the verdict path is caught, not only a weakened predicate.
    #[test]
    fn the_verdict_answers_an_ip_literal_before_the_policy_speaks() {
        let p = style::Palette::plain();
        // A policy that plainly allows the address on the inspected plane, and a name beside it.
        let policy = allowlist::EgressPolicy::new(
            vec![
                allowlist::classify("10.0.0.5").unwrap(),
                allowlist::classify("api.example.com").unwrap(),
            ],
            Vec::new(),
        );
        let out = render_url_verdict("https://10.0.0.5/v1", &policy, &policy, "GET", &[], &p)
            .expect("an IP-literal host is a URL this command parses");
        assert!(
            out.starts_with("DENIED   https://10.0.0.5/v1\n"),
            "the verdict for an inspected IP literal is the wire's, whatever the rules say: {out}"
        );
        assert!(
            out.contains("`ip-literal`"),
            "the reason names the token the proxy answers and logs: {out}"
        );
        assert!(
            !out.contains("ALLOWED"),
            "an allow rule for the address must not reach the reader as a green light: {out}"
        );

        // The guard is not "refuse every literal, and never mind the rest": a name the same policy
        // allows still reads ALLOWED.
        let named = render_url_verdict(
            "https://api.example.com/v1",
            &policy,
            &policy,
            "GET",
            &[],
            &p,
        )
        .expect("a named host parses");
        assert!(
            named.starts_with("ALLOWED  https://api.example.com/v1\n"),
            "an allowed name is unaffected by the IP-literal pre-check: {named}"
        );
    }

    #[test]
    fn addr_refusal_reads_as_the_wire_verdict_with_both_halves_of_the_reason() {
        // The verdict line is what the launch would do (DENIED), and the reason names the rule that
        // permitted it *and* the guard that refuses it — a bare ALLOWED here would mispredict.
        let p = style::Palette::plain();
        let out = render_addr_refusal(
            "https://127.0.0.1/",
            "the policy allows it (allow rule: re:.*)",
            &sandbox::AddrRefusal::PrivateWithoutExactHost,
            &p,
        );
        assert_eq!(
            out,
            "DENIED   https://127.0.0.1/\n  the policy allows it (allow rule: re:.*), but the \
             proxy refuses the address at connect time: an address that is not the public \
             Internet's (loopback, private, or a range IANA set aside) is reachable only when the \
             deciding rule names that exact host and the operator wrote it: a built-in rule never \
             opens one\n"
        );
        let colored = render_addr_refusal(
            "https://127.0.0.1/",
            "the policy allows it (allow-by-default)",
            &sandbox::AddrRefusal::NeverReachable,
            &style::Palette::colored(),
        );
        let c = style::Palette::colored();
        assert!(
            colored.contains(&format!("{}DENIED{}", c.err, c.reset)),
            "the refusal must wear the error span, like every other DENIED:\n{colored}"
        );
        assert!(
            colored.contains("never reachable"),
            "the never-reachable class must say so:\n{colored}"
        );
    }

    #[test]
    fn private_name_note_states_the_condition_it_cannot_resolve() {
        // For a name the honest answer is conditional: the note must say what would refuse it and
        // why the tester cannot tell, without claiming a verdict.
        let p = style::Palette::plain();
        let note = render_private_name_note(&p);
        assert_eq!(
            note,
            "  note: if this name resolves to a private or loopback address, the proxy refuses it \
             at connect time (no rule names this exact host)\n"
        );
    }

    #[test]
    fn loopback_note_names_the_tcp_rule_that_would_actually_carry_the_request() {
        // An ALLOWED verdict on a loopback host is true of the proxy and false of every client in
        // the cage. The note has to carry both halves — why nothing takes it, and the one rule shape
        // that does — because this command is where an author checks before giving up on the
        // filtered posture entirely.
        let p = style::Palette::plain();
        let note = render_loopback_note("localhost", 11434, &p);
        assert_eq!(
            note,
            "  note: the proxy would allow this, but nothing in the cage asks it — localhost is \
             exempt from the cage's proxy (`no_proxy`) and an inspected rule gets no in-cage \
             listener; declare `tcp://localhost:11434` to reach the service on your own loopback\n"
        );
    }

    #[test]
    fn net_decision_tags_a_built_in_allow_only_when_asked() {
        // The built-in flag controls one phrase on the ALLOWED rule line, in both directions, so a
        // user-rule pass and a built-in-only pass read differently.
        let p = style::Palette::plain();
        let rule = allowlist::classify("cache.nixos.org").unwrap();
        let d = allowlist::Decision::AllowedBy(&rule);
        let tagged = render_net_decision("https://cache.nixos.org/x", &d, "", true, &p);
        assert!(
            tagged.contains("ALLOWED") && tagged.contains("(built-in)"),
            "a built-in allow must be named:\n{tagged}"
        );
        let plain = render_net_decision("https://cache.nixos.org/x", &d, "", false, &p);
        assert!(
            plain.contains("ALLOWED") && !plain.contains("built-in"),
            "a user-rule allow must not claim the built-in source:\n{plain}"
        );
    }

    /// The refusal that fires ahead of the policy has to say which plane it is true of. The
    /// `403 ip-literal` is the CONNECT handler's answer; a client that proxies the same request in
    /// absolute form reaches `handle_https_forward`, which has no such check and decides by the
    /// policy. Told the address is refused "whatever the policy says", an operator whose rule
    /// already allows it would be steered toward declaring a `tcp://` splice — a strictly wider
    /// rule.
    #[test]
    fn the_ip_literal_refusal_names_the_plane_whose_answer_it_is() {
        let out = render_ip_literal_refusal(
            "https://10.0.0.5/token",
            "10.0.0.5",
            443,
            false,
            &style::Palette::plain(),
        );
        assert!(out.contains("DENIED"), "{out}");
        assert!(
            out.contains("CONNECT"),
            "the sentence must name the plane that answers `ip-literal`: {out}"
        );
        assert!(
            !out.contains("whatever the policy says"),
            "and must not claim the refusal holds on every plane: {out}"
        );
        // The remedy still names the way an address is legitimately reached.
        assert!(out.contains("tcp://10.0.0.5:443"), "{out}");
        // With no rule naming the address there is no inspected route to point at, so the note
        // that would name one must not appear.
        assert!(!out.contains("inspected"), "{out}");

        // A rule that DOES name it: both answers are shown, so an operator whose policy already
        // reaches the address is not pushed toward a `tcp://` splice that is wider than what they
        // have and inspects nothing. That push is the harm this whole render exists to avoid.
        let named = render_ip_literal_refusal(
            "https://10.0.0.5/token",
            "10.0.0.5",
            443,
            true,
            &style::Palette::plain(),
        );
        assert!(
            named.contains("absolute-form") && named.contains("inspected"),
            "the inspected route a rule already opens must be named: {named}"
        );
        assert!(
            named.contains("DENIED"),
            "the tunnelled verdict is still the headline, since that is the shape every ordinary \
             client sends: {named}"
        );
    }

    /// `sbx test net` takes no flag it does not know, and says so about its own verb. Taken for the
    /// target, a `-`-prefixed token would make `--app=claude https://api.anthropic.com` blame the
    /// URL — the one argument that is right. And a forgotten URL must not print the parent's
    /// grammar, `sbx test <subcommand> <target>`, which names a subcommand the user has given and
    /// shows none of the flags they have just typed.
    #[test]
    fn net_test_refuses_an_unknown_flag_and_points_at_its_own_grammar() {
        let v = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };

        // The ordinary line still parses, in any order.
        let args = v(&["-X", "post", "--app", "claude", "1.2.3.4"]);
        let p = parse_net_test_args(&args).expect("a well-formed line parses");
        assert_eq!(p.target, "1.2.3.4");
        assert_eq!(p.method, "POST", "the verb is normalized");
        assert_eq!(p.app.as_deref(), Some("claude"));

        // An unknown flag is refused rather than taken for the URL, and the URL after it is not
        // what gets blamed.
        let args = v(&["--app=claude", "https://api.anthropic.com"]);
        let err = parse_net_test_args(&args).expect_err("an unknown flag is a usage error");
        assert!(err[0].contains("--app=claude"), "{err:?}");
        assert!(
            !err.iter().any(|l| l.contains("api.anthropic.com")),
            "the correct argument must not be blamed: {err:?}"
        );

        // A missing target prints this verb's grammar, not the parent's.
        let args = v(&["-X", "POST", "-a", "claude"]);
        let err = parse_net_test_args(&args).expect_err("a missing target is a usage error");
        let usage = err.join("\n");
        assert!(
            usage.contains("sbx test net"),
            "the usage line names the verb that was run: {usage}"
        );
        assert!(
            !usage.contains("<subcommand>"),
            "and does not ask again for the subcommand already given: {usage}"
        );
    }
}

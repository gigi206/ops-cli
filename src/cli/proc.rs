//! `sbx proc <subcommand>`: observe and govern what a running sandbox does inside its cage —
//! snapshot its process tree (`ls`), follow live exec events (`live`), read the exec log (`logs`),
//! and manage the `[proc]` allow/deny rules (`rules`/`allow`/`deny`/`pending`). Read-only and
//! host-side except the rule writes, which are trust-gated like `sbx net`. The session-resolution
//! and rule-persistence primitives it drives stay at the crate root (shared with `sbx fs`).

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use crate::cli::logs;
use crate::cli::take_back::{self, Removal, TakeBack};
use crate::{
    ALL_NEEDS_SESSION, FOR_NEEDS_SESSION, SESSION_IGNORES_FILE_SCOPE, ScopeFilter, already_held,
    egress_dir_or_fail, format_age, format_log_time, held_for, in_scope, interval_seconds,
    persist_proc_rule, pids_of_app, report_rule_write, resolve_session_target, session_scope_pids,
    sessions_of_project, split_for_flag, split_one_rule, split_scope_without_trust,
    split_session_flags,
};
use crate::{
    config, config_cwd, diag, help, layout_or_fail, live_sessions, observe, proc_policy, sandbox,
    style,
};
use config::manage::{ProcList, Scope};
use sandbox::given::Held;

/// `sbx proc <subcommand>`: observe what a running sandbox is doing inside its cage. `ls` snapshots
/// a session's process tree. Read-only and host-side — the observability sibling of `sbx net`.
pub(crate) fn proc_cmd(args: &[OsString]) -> ExitCode {
    if let Some(code) = help::maybe_help("proc", args) {
        return code;
    }
    match args.first().and_then(|a| a.to_str()) {
        Some("ls") | Some("list") => proc_ls(&args[1..]),
        Some("live") => proc_live(&args[1..]),
        Some("logs") | Some("log") => proc_logs(&args[1..]),
        Some("pending") => proc_pending(&args[1..]),
        Some("rules") => proc_rules(&args[1..]),
        // Each list is added to and taken back out with one vocabulary, so undoing a rule never
        // means dropping to the schema key it was written under. `--session` is that vocabulary for
        // the rules a running session holds, both ways.
        Some("allow") => proc_add_rule(config::manage::ProcList::Allow, &args[1..]),
        Some("unallow") => proc_remove_rule(config::manage::ProcList::Allow, &args[1..]),
        Some("deny") => proc_add_rule(config::manage::ProcList::Deny, &args[1..]),
        Some("undeny") => proc_remove_rule(config::manage::ProcList::Deny, &args[1..]),
        // The bare verb prints the page, and a word that names no subcommand, UTF-8 or not, is
        // refused by name.
        _ => crate::cli::unknown_subcommand(&["proc"], args),
    }
}

/// `sbx proc allow|deny <rule> [--local|--global] [-a <app>]`: add a process/exec rule to a
/// config file's `[proc]` allow/deny list. On a fresh project a `deny` bootstraps `mode = "enforce"`
/// (the denylist posture) so it takes effect at once; an `allow` requires `mode = "ask"` (it is inert
/// otherwise). A project `.sbx.toml` write is trust-gated and re-trusted, exactly like
/// `sbx net allow|deny`.
fn proc_add_rule(list: config::manage::ProcList, args: &[OsString]) -> ExitCode {
    let verb = match list {
        config::manage::ProcList::Allow => "allow",
        config::manage::ProcList::Deny => "deny",
    };
    let (time, rest) = match split_for_flag(args) {
        Ok(split) => split,
        Err(e) => {
            diag::error(&format!("sbx: proc {verb}: {e}"));
            return ExitCode::from(2);
        }
    };
    let (session, all, rest) = split_session_flags(&rest);
    let (parsed, rule) = match split_one_rule("proc", verb, &rest) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if let Err(e) = proc_policy::validate_rule(&rule) {
        diag::error(&format!("sbx: invalid rule {rule:?}: {e}"));
        return ExitCode::from(2);
    }
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };

    if session {
        // `--session` writes no config file, so the file-scope flags do not apply — point at the
        // session-scope flags rather than silently ignore a `--global` the user expected to matter.
        if parsed.scope_explicit {
            diag::error(SESSION_IGNORES_FILE_SCOPE);
            return ExitCode::from(2);
        }
        let held = time.unwrap_or(Held::Session);
        return proc_inject_session(list, &rule, held, all, parsed.app.as_deref(), &cwd);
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

    report_rule_write(persist_proc_rule(
        list,
        &rule,
        &parsed.scope,
        parsed.app.as_deref(),
        &cwd,
    ))
}

/// The removal verb and the rule noun for one process/exec list: `sbx proc unallow` takes an `allow`
/// rule back out, `undeny` a `deny`. One spelling, so the usage errors, the help lookup and the
/// confirmation sentence cannot drift from the verb the user actually typed.
///
/// Its egress twin is `cli::net::rules::removal_words`, deliberately a separate function: the two
/// match over unrelated enums, and a trait to share five lines would cost more than it saves.
fn removal_words(list: config::manage::ProcList) -> (&'static str, &'static str) {
    match list {
        config::manage::ProcList::Allow => ("unallow", "allow"),
        config::manage::ProcList::Deny => ("undeny", "deny"),
    }
}

/// `sbx proc unallow|undeny <rule> [--local|--global] [-a <app>]`: remove one exec rule
/// from a config file — the inverse of `sbx proc allow|deny`, so a rule is undone with the
/// vocabulary it was written in. Idempotent (removing a rule that is not there is a reported no-op,
/// not an error); a project `.sbx.toml` write is trust-gated and re-trusted exactly like the add
/// path. `--session` takes it back from the running sessions that were given it instead
/// ([`proc_retract_session`]).
///
/// The posture is deliberately left alone. The add path refuses a rule that would sit inert under
/// the current mode; taking one back out cannot create that state, so `mode` is untouched.
fn proc_remove_rule(list: config::manage::ProcList, args: &[OsString]) -> ExitCode {
    let (verb, _) = removal_words(list);
    let Removal {
        scope: parsed,
        rule,
        from,
    } = match take_back::removal("proc", verb, args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    if let take_back::From::Sessions { all } = from {
        return proc_retract_session(list, &rule, all, parsed.app.as_deref(), &cwd);
    }
    // The rule is NOT validated here, unlike the add path. A config file may already hold a rule a
    // later grammar would refuse, and refusing to remove it would leave the user no way out but a
    // hand edit; matching is an exact string compare, so an invalid rule simply matches nothing.
    report_rule_write(persist_proc_removal(
        list,
        &rule,
        &parsed.scope,
        parsed.app.as_deref(),
        &cwd,
    ))
}

/// Remove a process/exec `rule` from the scoped config file — the removal sibling of
/// [`crate::persist_proc_rule`]. A rule that is not present is a reported no-op (no write, no
/// re-trust). Same scope vocabulary, trust gate, and error codes as the add path: a `-c <file>`
/// scope or an untrusted project config is code `2`; a trust-store/write/re-trust failure is code
/// `1`.
fn persist_proc_removal(
    list: config::manage::ProcList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, (u8, String)> {
    crate::persist_removal(
        "proc",
        removal_words(list),
        rule,
        scope,
        app,
        base,
        |path, app_key| config::manage::remove_proc_rule(path, app_key, list, rule),
    )
}

/// `sbx proc unallow|undeny <rule> --session [-a <app>] [--all]`: have the running enforcing
/// session(s) in scope, as [`proc_inject_session`] scopes them, let go of a rule they were given, by
/// `--session` or by the answer to a parked start. The next start is decided without it; a program it
/// let start runs on. The rule is not validated, as a config file's is not on its way out.
fn proc_retract_session(
    list: config::manage::ProcList,
    rule: &str,
    all: bool,
    app: Option<&str>,
    cwd: &Path,
) -> ExitCode {
    use sandbox::proc_control;
    let verdict = match list {
        config::manage::ProcList::Allow => proc_policy::Verdict::Allow,
        config::manage::ProcList::Deny => proc_policy::Verdict::Deny,
    };
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let sessions = match live_sessions(&data_dir) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let asked = TakeBack {
        noun: removal_words(list).1,
        rule,
        all,
        app,
        cwd,
        holding: "`[proc]` enforcement",
    };
    let sessions = sessions.into_iter().map(|session| session.pid);
    take_back::take_back(&asked, &data_dir, sessions, |pid| {
        let socket = proc_control::proc_control_socket(&data_dir, pid);
        proc_control::retract_proc_rule(&socket, verdict, rule)
    })
}

/// `sbx proc allow|deny <rule> --session [--for <time>] [-a <app>] [--all]`: load a rule into the
/// **live overlay** of the running enforcing session(s) instead of a config file — the proactive
/// sibling of `sbx proc pending`, and the proc analogue of `sbx net allow|deny --session`. The
/// supervisor folds the overlay into every decision (deny wins over any allow), so a `--session deny`
/// cuts a target immediately and a `--session allow` lets one run unasked under `ask`; an `execve`
/// already parked stays so. It writes no config (no re-trust) and dies with the session, or before it
/// when `held` is a time. Scopes to the current project; `-a <app>` narrows, `--all` widens it.
fn proc_inject_session(
    list: config::manage::ProcList,
    rule: &str,
    held: Held,
    all: bool,
    app: Option<&str>,
    cwd: &Path,
) -> ExitCode {
    let verdict = match list {
        config::manage::ProcList::Allow => proc_policy::Verdict::Allow,
        config::manage::ProcList::Deny => proc_policy::Verdict::Deny,
    };
    let verb = match list {
        config::manage::ProcList::Allow => "allow",
        config::manage::ProcList::Deny => "deny",
    };
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (project_pids, app_pids) = match session_scope_pids(&data_dir, all, app, cwd) {
        Ok(filters) => filters,
        Err(code) => return code,
    };

    let sessions = match live_sessions(&data_dir) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let mut loaded: Vec<u32> = Vec::new();
    let mut kept: Vec<u32> = Vec::new();
    let mut inert: Vec<u32> = Vec::new();
    let mut refused: Vec<u32> = Vec::new();
    let mut unread: Vec<(u32, std::io::Error)> = Vec::new();
    for s in sessions {
        let pid = s.pid;
        if !in_scope(pid, &project_pids, &app_pids) {
            continue;
        }
        let socket = sandbox::proc_control::proc_control_socket(&data_dir, pid);
        match sandbox::proc_control::inject_proc_rule(&socket, verdict, rule, held) {
            Ok(sandbox::proc_control::InjectOutcome::Loaded) => loaded.push(pid),
            Ok(sandbox::proc_control::InjectOutcome::Kept) => kept.push(pid),
            Ok(sandbox::proc_control::InjectOutcome::Inert) => inert.push(pid),
            Ok(sandbox::proc_control::InjectOutcome::Refused) => refused.push(pid),
            // An observing session applies no `[proc]` rule, so there is nothing to load into: it
            // is passed over as one with no socket is, rather than named as a refusal.
            Ok(sandbox::proc_control::InjectOutcome::NotEnforcing) => {}
            // A dead socket, or a session that does not enforce `[proc]`: nothing to load into.
            Err(e) if sandbox::control::session_gone(&e) => {}
            // Reached or not, it did not say whether it took the rule: named, so a load that may not
            // be in force there does not read as one that reached nothing, or as a refusal.
            Err(e) => unread.push((pid, e)),
        }
    }

    if !loaded.is_empty() {
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        outln!(
            "{}",
            style::prose(
                &format!(
                    "loaded {verb} rule `{}` into {} live session(s){}: {}",
                    diag::visible(rule),
                    loaded.len(),
                    held_for(held),
                    loaded
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                &pal
            )
        );
    }
    if !kept.is_empty() {
        diag::warn(&already_held(verb, &kept));
    }
    if !inert.is_empty() {
        diag::warn(&format!(
            "an `allow` is inert in {} non-`ask` session(s) ({}) — under `enforce` everything not \
             denied already runs; use `deny`, or run those sessions in `ask` mode",
            inert.len(),
            inert
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for (pid, e) in &unread {
        diag::error(&crate::cli::unread_rule(*pid, "load", e));
    }
    if !refused.is_empty() {
        diag::error(&format!(
            "sbx: session(s) {} refused the rule (an older sbx without --session rule support or \
             without --for, or a rule its server cannot load): it is not in force there",
            refused
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else if loaded.is_empty() && kept.is_empty() && inert.is_empty() && unread.is_empty() {
        diag::error(
            "sbx: no enforcing session in scope to load the rule into — launch one with `[proc] mode \
             = \"enforce\"`/`\"ask\"`, or write it to config (drop --session)",
        );
    }
    // An inert `allow` holds its effect already: under `enforce` everything not denied runs. A
    // session that could not be asked is in the state an unconfirmed egress load is in: whether the
    // rule is in force there is not known, and running the load again settles it.
    let holding = loaded.len() + kept.len() + inert.len();
    crate::session_load_code(holding, refused.len(), unread.len())
}

/// `sbx proc rules [-a <app>] [--all]`: list the live `--session` rule overlay of the running
/// enforcing session(s). Config-file rules are shown by `sbx config show`; this lists only the
/// session-scoped rules loaded with `sbx proc allow|deny --session`, which nothing else surfaces.
fn proc_rules(args: &[OsString]) -> ExitCode {
    let (all, rest) = crate::split_flag(args, "--all");
    let (json, rest) = crate::split_json_flag(&rest);
    let parsed = match split_scope_without_trust(&rest) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: {e}"));
            return ExitCode::from(2);
        }
    };
    if !parsed.positionals.is_empty() {
        diag::error(&format!(
            "sbx: proc rules: unexpected argument `{}`",
            diag::visible(&parsed.positionals[0])
        ));
        return ExitCode::from(2);
    }
    if parsed.scope_explicit {
        diag::error(
            "sbx: proc rules lists live session rules, not a config file — use -a <app>/--all to \
             scope, and `sbx config show` for the config policy",
        );
        return ExitCode::from(2);
    }
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let project = if all {
        None
    } else {
        // Refused, not swallowed. `None` here means "no filter", so an identity that could not be
        // resolved widened this listing to **every** session on the machine — other projects' among
        // them — which is what `--all` is for asking. Its two siblings (`sbx proc pending` above and
        // `sbx net rules`) already refuse; this one used `.ok()`.
        match sandbox::project_identity(&cwd) {
            Ok((_, canonical)) => Some(canonical),
            Err(e) => {
                diag::error(&format!(
                    "sbx: cannot resolve the current project directory: {e}"
                ));
                diag::hint("       use `--all` to list every session regardless of project.");
                return ExitCode::FAILURE;
            }
        }
    };
    // One read of the registry serves the listing and both filters, so a registry that cannot be
    // read is said once, as the error it is, before any filter could narrow the listing to nothing.
    let sessions = match live_sessions(&data_dir) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let project_pids: ScopeFilter = project.map(|canonical| {
        sessions_of_project(&sessions, &canonical)
            .into_iter()
            .map(|s| s.pid)
            .collect()
    });
    let app_pids: ScopeFilter = parsed.app.as_deref().map(|n| pids_of_app(&sessions, n));
    let mut rows: Vec<LiveRule> = Vec::new();
    // A session that decides no exec holds no rule; one that could not be read may hold some, so it
    // is named rather than left out.
    let mut unread = false;
    for s in sessions {
        let pid = s.pid;
        if !in_scope(pid, &project_pids, &app_pids) {
            continue;
        }
        let socket = sandbox::proc_control::proc_control_socket(&data_dir, pid);
        match sandbox::proc_control::read_overlay_rules(&socket) {
            Ok(overlay) => {
                rows.extend(overlay.into_iter().map(|rule| (pid, rule)));
            }
            Err(e) if sandbox::proc_control::decides_nothing(&e) => {}
            Err(e) => {
                crate::cli::warn_unread("proc rules", pid, &e, "its rules are not listed");
                unread = true;
            }
        }
    }
    let listed = if unread {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    if json {
        let rows: Vec<_> = rows.iter().map(live_rule_json).collect();
        if let Err(code) = crate::print_json("proc rules", &serde_json::json!({ "rules": rows })) {
            return code;
        }
        return listed;
    }
    if rows.is_empty() {
        if !unread {
            outln!("no live session rules");
        }
        return listed;
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    outln!("{}live session rules{}", pal.head, pal.reset);
    for row in &rows {
        outln!("{}", live_rule_line(row, &pal));
    }
    listed
}

/// A rule a running session holds, with that session's pid.
type LiveRule = (u32, sandbox::proc_control::OverlayRule);

/// A live rule as `sbx proc rules --json` lists it: `left`, in seconds, comes with one given for a
/// time alone.
fn live_rule_json((pid, held): &LiveRule) -> serde_json::Value {
    let (verdict, rule) = (held.verdict, &held.rule);
    let mut row = serde_json::json!({ "session_pid": pid, "verdict": verdict, "rule": rule });
    if let Some(secs) = held.left {
        row["left"] = secs.into();
    }
    row
}

/// A live rule as `sbx proc rules` lists it. Shown escaped, as the load that put it there names it: a
/// pattern may carry a character that reorders a line.
fn live_rule_line((pid, held): &LiveRule, pal: &style::Palette) -> String {
    let (dim, r) = (pal.dim, pal.reset);
    let verdict = held.verdict;
    let hue = if verdict == "deny" { pal.err } else { pal.ok };
    let rule = diag::visible(&held.rule);
    let left = held
        .left
        .map(|secs| format!("  {dim}({} left){r}", format_age(secs)))
        .unwrap_or_default();
    format!("  {dim}{pid}{r}  {hue}{verdict}{r}  {rule}{left}")
}

/// `sbx proc pending [allow|deny <id>]`: list the `execve`s an `ask`-mode session has parked awaiting a
/// decision, or decide one by its id. An id is `<session-pid>.<notif-id>` (as the listing shows), or
/// `<session-pid>.*` to decide every parked `execve` in that session at once.
fn proc_pending(args: &[OsString]) -> ExitCode {
    match args.first().and_then(|a| a.to_str()) {
        Some("allow") => proc_pending_answer(&args[1..], true),
        Some("deny") => proc_pending_answer(&args[1..], false),
        _ => proc_pending_list(args),
    }
}

/// List every parked `execve` across the live observed sessions, or those of one app's with `-a`.
fn proc_pending_list(args: &[OsString]) -> ExitCode {
    let mut json = false;
    let mut app: Option<&str> = None;
    let mut extra: Vec<OsString> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("-a" | "--app") => {
                match crate::cli::option_value(it.next(), "proc pending", "--app", "an app name") {
                    Ok(name) => app = Some(name),
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                }
            }
            _ => extra.push(arg.clone()),
        }
    }
    // Every argument, not just the flag-shaped ones: with a stray positional dropped in silence,
    // `proc pending <something>` would print the full list and read as filtered by it.
    if let Err(code) = crate::cli::reject_extra(&["proc", "pending"], &extra) {
        return code;
    }
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let mut sessions = match live_sessions(layout.data_dir()) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if let Some(name) = app {
        sessions.retain(|s| s.app() == Some(name));
    }
    // Read once, for both renderings. A session that decides no exec parks nothing; one that could
    // not be read may hold parked execs, so it is named rather than read as holding none.
    let mut parked: Vec<Parked> = Vec::new();
    let mut unread = false;
    for s in &sessions {
        let socket = sandbox::proc_control::proc_control_socket(layout.data_dir(), s.pid);
        match sandbox::proc_control::read_pending(&socket) {
            Ok(rows) if rows.is_empty() => {}
            Ok(rows) => parked.push((s, rows)),
            Err(e) if sandbox::proc_control::decides_nothing(&e) => {}
            Err(e) => {
                let missing = "what it has parked is not listed";
                crate::cli::warn_unread("proc pending", s.pid, &e, missing);
                unread = true;
            }
        }
    }
    let listed = if unread {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    if json {
        let out: Vec<_> = parked.iter().flat_map(parked_json).collect();
        if let Err(code) = crate::print_json("proc pending", &serde_json::json!({ "parked": out }))
        {
            return code;
        }
        return listed;
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    if !parked.is_empty() {
        out!("{}", render_parked(&parked, &pal));
    } else if !unread {
        // Said only when every session in reach answered: with one unread, "nothing is parked" is
        // a claim this listing cannot make, and the warning above says why.
        let (dim, r) = (pal.dim, pal.reset);
        let whose = app.map_or_else(String::new, |name| {
            format!(" in a session of app `{}`", diag::visible(name))
        });
        outln!("{dim}no exec is parked awaiting a decision{whose}.{r}");
    }
    listed
}

/// A session and what it has parked.
type Parked<'a> = (
    &'a crate::session::Session,
    Vec<sandbox::proc_control::ParkedView>,
);

/// What a session has parked as `sbx proc pending --json` lists it. `project` and `label` say which
/// agent waits, under the names `sbx net pending --json` gives them.
fn parked_json((session, rows): &Parked) -> Vec<serde_json::Value> {
    let (project, label) = (session.project.display().to_string(), session.label());
    rows.iter()
        .map(|p| {
            serde_json::json!({
                // The id a `sbx proc pending allow|deny` takes, pre-assembled: a consumer that
                // had to join the two numbers itself would be re-deriving a format this command
                // owns.
                "id": format!("{}.{}", session.pid, p.id),
                "session_pid": session.pid,
                "project": project,
                "label": label,
                "notif_id": p.id,
                "pid": p.pid,
                "waiting_seconds": p.waiting_secs,
                "path": p.path,
            })
        })
        .collect()
}

/// The parked execs under a header for each session, as `sbx net pending` lists its requests.
fn render_parked(parked: &[Parked], pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = format!("{h}parked exec — awaiting a decision{r}\n");
    for (session, rows) in parked {
        let context = [(session.pid, session.project.clone(), session.label())];
        super::net::write_session_header(&mut o, session.pid, &context, pal);
        for p in rows {
            let _ = writeln!(
                o,
                "    {}.{}  {dim}pid {} · {}s{r}  {}",
                session.pid, p.id, p.pid, p.waiting_secs, p.path
            );
        }
    }
    o
}

/// Decide one (or, with `*`, all) parked `execve` by id `<session-pid>.<notif-id>`.
///
/// `--session` has the session decide that program by itself from then on, and `--save` writes the
/// rule for the launches to come. An answer cannot be taken back, so whatever can refuse one of the
/// two is met before it is given ([`Answer::keeping`]), and the program still waits after such a
/// refusal.
fn proc_pending_answer(args: &[OsString], allow: bool) -> ExitCode {
    let list = match allow {
        true => ProcList::Allow,
        false => ProcList::Deny,
    };
    let verb = list.key();
    let refuse = |why: &str| {
        diag::error(&format!("sbx: proc pending {verb}: {why}"));
        ExitCode::from(2)
    };
    let (time, rest) = match split_for_flag(args) {
        Ok(split) => split,
        Err(e) => return refuse(&e),
    };
    let (session, rest) = crate::split_flag(&rest, "--session");
    let (save, rest) = crate::split_flag(&rest, "--save");
    let parsed = match split_scope_without_trust(&rest) {
        Ok(parsed) => parsed,
        Err(e) => return refuse(&e),
    };
    let id = match parsed.positionals.as_slice() {
        [id] => id.as_str(),
        [] => {
            return refuse("an id is required (`<session-pid>.<notif-id>`, or `<session-pid>.*`)");
        }
        // A second id would otherwise be dropped, and the command would answer one exec while
        // reading as if it had answered both.
        [_, extra, ..] => {
            let code = refuse(&format!(
                "takes a single id, so `{}` is not honoured",
                diag::visible(extra)
            ));
            diag::hint(&format!(
                "       usage: {}",
                help::synopsis_of(&["proc", "pending", verb])
            ));
            return code;
        }
    };
    let Some((pid_s, notif_s)) = id.split_once('.') else {
        diag::error(
            "sbx: proc pending: id must be `<session-pid>.<notif-id>` (from `sbx proc pending`)",
        );
        return ExitCode::from(2);
    };
    let Ok(pid) = pid_s.parse::<u32>() else {
        diag::error(&format!(
            "sbx: proc pending: `{}` is not a session pid",
            diag::visible(pid_s)
        ));
        return ExitCode::from(2);
    };
    let one = match notif_s {
        "*" => None,
        _ => match notif_s.parse::<u64>() {
            Ok(notif_id) => Some(notif_id),
            Err(_) => {
                diag::error(&format!(
                    "sbx: proc pending: `{}` is not a notification id",
                    diag::visible(notif_s)
                ));
                return ExitCode::from(2);
            }
        },
    };
    if one.is_none() && (session || save) {
        return refuse(&format!(
            "`{id}` answers every exec parked there and keeps no rule: name one of them with \
             --session or --save"
        ));
    }
    if time.is_some() && (save || !session) {
        return refuse(
            "--for only applies with --session (it is how long the session remembers the answer), \
             and not with --save, which keeps a rule",
        );
    }
    match parsed.scope {
        Scope::File(_) => {
            return refuse("takes --local or --global (with `--save`), not `-c <file>`");
        }
        Scope::Local if parsed.scope_explicit && !save => {
            return refuse("--local only applies with --save (it names where the rule is written)");
        }
        Scope::Global if !save => {
            return refuse(
                "--global only applies with --save (it names where the rule is written)",
            );
        }
        Scope::Local | Scope::Global => {}
    }

    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let data_dir = layout.data_dir();
    if let Some(name) = parsed.app.as_deref() {
        let recorded = crate::session_app_of(data_dir, pid);
        match super::net::app_assertion(recorded, id, name, save) {
            Ok(None) => {}
            Ok(Some(why)) => crate::say_unread_registry(data_dir, &why),
            Err((code, message)) => {
                diag::error(&message);
                return ExitCode::from(code);
            }
        }
    }
    let answer = Answer {
        socket: sandbox::proc_control::proc_control_socket(data_dir, pid),
        pid,
        id,
        list,
    };
    let Some(notif_id) = one else {
        return answer.every();
    };
    let asked = Asked {
        session: session.then(|| time.unwrap_or(Held::Session)),
        save: save.then_some(&parsed),
    };
    let kept = match asked.session.is_some() || save {
        true => match answer.keeping(notif_id, &asked, data_dir) {
            Ok(kept) => Some(kept),
            Err(code) => return code,
        },
        false => None,
    };
    answer.give(notif_id, kept.as_ref(), time.is_some())
}

/// An answer to what session `pid` has parked, under the `id` that was typed.
struct Answer<'a> {
    socket: PathBuf,
    pid: u32,
    id: &'a str,
    list: ProcList,
}

/// What an answer is asked to leave behind.
struct Asked<'a> {
    /// How long the session is to go on deciding the program as it was answered.
    session: Option<Held>,
    /// The scope and the app the rule is saved to, where it is.
    save: Option<&'a crate::ScopeArgs>,
}

/// What an answer leaves behind, once nothing refused it.
struct Kept {
    /// The rule of the program, which is the path it was listed at.
    rule: String,
    /// How its session holds the rule.
    held: Option<Held>,
    save: Option<Saving>,
}

impl Answer<'_> {
    fn allow(&self) -> bool {
        self.list == ProcList::Allow
    }

    /// How the answer reads once given: `allowed`, `denied`.
    fn done(&self) -> &'static str {
        match self.allow() {
            true => "allowed",
            false => "denied",
        }
    }

    /// Say that nothing was answered, and why.
    fn refuse(&self, why: &str) -> ExitCode {
        diag::error(&format!(
            "sbx: proc pending {}: {why}, so nothing was answered",
            self.list.key()
        ));
        ExitCode::from(2)
    }

    /// Say that the id names nothing parked.
    fn not_parked(&self) -> ExitCode {
        diag::error(&format!(
            "sbx: proc pending: no parked exec `{}` (already decided, timed out, or its program is \
             gone)",
            self.id
        ));
        ExitCode::from(2)
    }

    /// Say that the session did not decide `what`.
    fn failed(&self, what: &str, e: &std::io::Error) -> ExitCode {
        diag::error(&answer_failure(self.pid, what, e));
        ExitCode::from(2)
    }

    /// Answer everything the session has parked.
    fn every(&self) -> ExitCode {
        match sandbox::proc_control::answer_all_pending(&self.socket, self.allow()) {
            Ok(paths) if !paths.is_empty() => {
                for p in paths {
                    outln!("{} {p}", self.done());
                }
                ExitCode::SUCCESS
            }
            Ok(_) => {
                diag::error(&format!(
                    "sbx: proc pending: nothing parked in session {}",
                    self.pid
                ));
                ExitCode::from(2)
            }
            Err(e) => self.failed("its parked execs", &e),
        }
    }

    /// The rule the program parked as `notif_id` is to leave behind, in force in its session where
    /// that is `asked`, and with the place it is saved to settled; or the exit code once the reason
    /// it cannot be kept has been said. The rule is the path that was listed, the one a person
    /// read, and no wider one.
    ///
    /// The save is settled ahead of the session's rule, since a refusal there leaves nothing
    /// behind.
    fn keeping(&self, notif_id: u64, asked: &Asked, data_dir: &Path) -> Result<Kept, ExitCode> {
        use sandbox::proc_control::{InjectOutcome, inject_proc_rule, read_pending};
        let named = format!("`{}`", self.id);
        let rows = read_pending(&self.socket).map_err(|e| match sandbox::lens::unanswered(&e) {
            true => self.refuse(&format!(
                "session {} did not list in full what it has parked ({e})",
                self.pid
            )),
            false => self.failed(&named, &e),
        })?;
        let listed = rows.into_iter().find(|row| row.id == notif_id);
        let listed = listed.ok_or_else(|| self.not_parked())?.path;
        let path = sandbox::ProcGranularity::Path;
        let rule = sandbox::proclearn::rule_for_listed(&listed, path)
            .map_err(|why| {
                self.refuse(&format!(
                    "no rule names `{}` alone ({why})",
                    diag::visible(&listed)
                ))
            })?
            .to_string();
        let save = match asked.save {
            Some(to) => Some(self.saving(&rule, to, data_dir)?),
            None => None,
        };
        let mut held = None;
        if let Some(wanted) = asked.session {
            let verdict = match self.allow() {
                true => proc_policy::Verdict::Allow,
                false => proc_policy::Verdict::Deny,
            };
            held = match inject_proc_rule(&self.socket, verdict, &rule, wanted) {
                Ok(InjectOutcome::Loaded) => Some(wanted),
                Ok(InjectOutcome::Kept) => Some(Held::Session),
                Ok(_) => {
                    return Err(self.refuse(&format!(
                        "session {} refused to remember it{}",
                        self.pid,
                        match wanted {
                            Held::Session => "",
                            Held::For(_) => " for a time, which an older sbx does",
                        }
                    )));
                }
                Err(e) if sandbox::lens::unanswered(&e) => {
                    return Err(self.refuse(&format!(
                        "session {} did not confirm that it remembers the answer to {named} ({e}): \
                         run the command again",
                        self.pid
                    )));
                }
                Err(e) => return Err(self.failed(&named, &e)),
            };
        }
        Ok(Kept { rule, held, save })
    }

    /// Where the rule is saved, once its write would not be refused; or the exit code once the
    /// reason it would be has been said, with the global file named where the posture is declared
    /// there and the project's file was not asked for by name.
    fn saving(
        &self,
        rule: &str,
        to: &crate::ScopeArgs,
        data_dir: &Path,
    ) -> Result<Saving, ExitCode> {
        let named = to.app.as_deref();
        let refused = |(code, why): (u8, String)| {
            diag::error(&format!(
                "sbx: proc pending {}: nothing was answered, as the rule cannot be saved: {why}",
                self.list.key()
            ));
            ExitCode::from(code)
        };
        let scope = match to.scope {
            Scope::Global => Scope::Global,
            _ => Scope::Local,
        };
        let saving = Saving::of(data_dir, self.pid, self.list, scope, named)
            .map_err(|why| refused((1, why)))?;
        saving.admitted(rule).map_err(|why| {
            let code = refused(why);
            if !to.scope_explicit
                && let Ok(above) = Saving::of(data_dir, self.pid, self.list, Scope::Global, named)
                && above.is_read_as_it_stands()
                && let Ok(target) = above.admitted(rule)
            {
                diag::hint(&format!(
                    "       with `-g`, the rule goes to {target}, which every project reads"
                ));
            }
            code
        })?;
        Ok(saving)
    }

    /// Give the answer, and then write the rule it leaves behind where one is saved. `timed` says
    /// that the session was to hold the rule for a time.
    fn give(&self, notif_id: u64, kept: Option<&Kept>, timed: bool) -> ExitCode {
        let held = kept.and_then(|kept| kept.held);
        let remembered = held.map(crate::remembered);
        let saves = kept.is_some_and(|kept| kept.save.is_some());
        match sandbox::proc_control::answer_pending(&self.socket, notif_id, self.allow()) {
            Ok(Some(path)) => match remembered {
                Some(how) => outln!("{} {path} (remembered{how})", self.done()),
                None => outln!("{} {path}", self.done()),
            },
            // The program left while its rule was being put in force, which its next start meets.
            Ok(None) => match kept.zip(remembered) {
                Some((kept, how)) => outln!(
                    "{} {}{how}; {} itself was no longer waiting (it timed out, or another answer \
                     came first)",
                    self.done(),
                    kept.rule,
                    self.id
                ),
                None => {
                    let code = self.not_parked();
                    if saves {
                        diag::hint("       its rule was not saved");
                    }
                    return code;
                }
            },
            Err(e) => {
                let code = self.failed(&format!("`{}`", self.id), &e);
                if let Some(how) = remembered {
                    diag::hint(&format!("       the session remembers the answer{how}"));
                }
                if saves {
                    diag::hint("       its rule was not saved");
                }
                return code;
            }
        }
        if timed && matches!(held, Some(Held::Session)) {
            diag::warn(&already_held(self.list.key(), &[self.pid]));
        }
        match kept.and_then(|kept| Some((&kept.rule, kept.save.as_ref()?))) {
            Some((rule, save)) => save.write(rule, self.done()),
            None => ExitCode::SUCCESS,
        }
    }
}

/// Where the rule of an answer is saved, settled before the answer is given.
struct Saving {
    list: ProcList,
    scope: Scope,
    /// The directory a project's file is resolved against.
    base: PathBuf,
    /// The launches the rule is for, which say whose `[proc]` takes it.
    launches: super::net::Launches,
}

impl Saving {
    /// The place for an answer to session `pid`: in `scope`, for the app `named` with `-a` or the
    /// one the session runs where that app has a `[proc]` of its own. `Err` says what about the
    /// session is not known.
    fn of(
        data_dir: &Path,
        pid: u32,
        list: ProcList,
        scope: Scope,
        named: Option<&str>,
    ) -> Result<Saving, String> {
        let sessions = crate::asked_sessions(data_dir);
        let base = super::net::save_base(&sessions, pid, &scope, std::env::current_dir().ok())?;
        let asking = sessions.iter().flatten().find(|s| s.pid == pid);
        let own = |app: &config::ResolvedApp| app.proc.is_some();
        let launches = super::net::Launches::of(asking, &scope, named, own);
        Ok(Saving {
            list,
            scope,
            base,
            launches,
        })
    }

    /// Whether the launches the rule is for run under the `[proc]` the global files give them,
    /// which their project leaves as it is.
    fn is_read_as_it_stands(&self) -> bool {
        let of = |read| self.launches.policy(read).map(|under| under.proc);
        of(config::Source::All).is_some_and(|all| Some(all) == of(config::Source::Global))
    }

    /// The file the write of `rule` lands in, as a message names it, or why it would be refused.
    fn admitted(&self, rule: &str) -> Result<String, (u8, String)> {
        let table = self.launches.table.as_deref();
        crate::admitted_proc_rule(self.list, rule, &self.scope, table, &self.base)
    }

    /// Write `rule` and say so. The answer before it, `done`, stands whatever becomes of the write,
    /// so a failure is a warning, with the code of the failure.
    fn write(&self, rule: &str, done: &str) -> ExitCode {
        let table = self.launches.table.as_deref();
        let written = persist_proc_rule(self.list, rule, &self.scope, table, &self.base);
        let message = match written {
            Ok(message) => message,
            Err(failed) => {
                diag::warn(&failed.after_answer(|why| {
                    crate::exec_rule_left(why, self.list, rule, &self.scope, table, &self.base)
                }));
                return ExitCode::from(failed.code);
            }
        };
        let code = report_rule_write(Ok::<_, (u8, String)>(message));
        if rule.starts_with("/nix/store/") {
            diag::note(&format!(
                "the path of this program changes when its package is updated, and the rule no \
                 longer names it then; one of its name alone, `{}`, still would, with every other \
                 program called that",
                diag::visible(proc_policy::basename(rule))
            ));
        }
        let allow = self.list == ProcList::Allow;
        let under = self.launches.policy(config::Source::All);
        if under.is_some_and(|under| !under.proc.settles(allow, rule)) {
            let test = format!("proc {}", config::view::shell_word(&diag::visible(rule)));
            diag::warn(&self.launches.still_not(rule, done, &test));
        }
        code
    }
}

/// What `sbx proc pending allow|deny` says when session `pid` gave no decision about `what` (an id,
/// or its parked execs), by why. A session with no control socket is not enforcing. One that was
/// reached and did not answer in full may have decided before it was cut, so the decision is
/// unknown rather than refused. One that answered `err …` refused the verb, as an observing session
/// does. Anything else is said in its own words.
fn answer_failure(pid: u32, what: &str, e: &std::io::Error) -> String {
    if sandbox::control::session_gone(e) {
        format!("sbx: proc pending: session {pid} is not enforcing (no control socket)")
    } else if sandbox::lens::unanswered(e) {
        format!(
            "sbx: proc pending: session {pid} did not answer in full ({e}), so whether {what} \
             was decided is not known — `sbx proc pending` lists what is still parked"
        )
    } else if e.kind() == std::io::ErrorKind::InvalidData {
        format!(
            "sbx: proc pending: session {pid} decides no parked exec ({e}) — only a session in \
             `[proc] mode = \"ask\"` parks one"
        )
    } else {
        format!("sbx: proc pending: session {pid} could not be asked ({e})")
    }
}

/// `sbx proc ls [<id>] [--json]`: snapshot the process tree of a running session — what the agent
/// has spawned inside the cage, read host-side from `/proc` (no privilege, no cage cooperation).
/// `<id>` is the PID `sbx session ls` shows, of any project; with no id this project's sole live
/// session is used, otherwise the live sessions are listed so one can be named.
fn proc_ls(args: &[OsString]) -> ExitCode {
    let mut json = false;
    let mut id: Option<&str> = None;
    for a in args {
        match a.to_str() {
            Some("--json") => json = true,
            Some(s) if !s.starts_with('-') => {
                if id.is_some() {
                    diag::error(&format!(
                        "sbx: proc ls: at most one session id, and {s:?} is a second one"
                    ));
                    return ExitCode::from(2);
                }
                id = Some(s);
            }
            // The token itself, not its UTF-8 reading: one that has none would be named `""`.
            _ => {
                diag::error(&format!("sbx: proc ls: unexpected argument {a:?}"));
                err!("{}", help::page_usage(&["proc", "ls"]).unwrap_or_default());
                return ExitCode::from(2);
            }
        }
    }

    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let sessions = match live_sessions(layout.data_dir()) {
        Ok(s) => s,
        Err(code) => return code,
    };

    let project = match crate::current_project() {
        Ok(p) => p,
        Err(code) => return code,
    };
    let target = match resolve_session_target(&sessions, id, "proc", &project) {
        Ok(t) => t,
        Err(code) => return code,
    };

    let Some(tree) = observe::tree(target.pid, json) else {
        diag::error(&format!(
            "sbx: proc ls: session {} has no readable process tree (it may have just exited).",
            target.pid
        ));
        return ExitCode::from(2);
    };

    if json {
        let session = serde_json::json!({
            "pid": target.pid,
            "label": target.label(),
            "project": target.project.display().to_string(),
        });
        return match observe::document(session, &tree) {
            Ok(obj) => {
                crate::cli::print_document(&format!("{obj}\n"));
                ExitCode::SUCCESS
            }
            Err(e) => {
                diag::error(&format!("sbx: proc ls: cannot serialize: {e}"));
                ExitCode::FAILURE
            }
        };
    }

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, r) = (pal.head, pal.reset);
    // The project as text: a directory name can carry a sequence that paints over the terminal of
    // whoever reads the tree. `--json` above keeps the path as it is.
    outln!(
        "{h}process tree — session {} [{}] {}{r}",
        target.pid,
        target.label(),
        diag::visible_path(&target.project)
    );
    crate::cli::print_document(&observe::render_human(&tree));
    ExitCode::SUCCESS
}

/// Parsed `sbx proc live` arguments. The parser is pure (no I/O) so its reject paths are
/// unit-testable without a terminal.
#[derive(Debug)]
struct ProcLiveArgs {
    id: Option<String>,
    interval: Duration,
    json: bool,
}

/// Parse `live [<id>] [-i|--interval <secs>] [--json]`. The refresh defaults to 1 second; a
/// zero/non-numeric interval, an unknown flag, or a second id is an error.
fn parse_proc_live_args(args: &[OsString]) -> Result<ProcLiveArgs, String> {
    let mut interval_secs: u64 = 1;
    let mut json = false;
    let mut id: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-i") | Some("--interval") => interval_secs = interval_seconds(it.next())?,
            Some("--json") => json = true,
            Some(s) if !s.starts_with('-') => {
                if id.is_some() {
                    return Err(format!(
                        "proc live: at most one session id, and {s:?} is a second one"
                    ));
                }
                id = Some(s.to_string());
            }
            _ => {
                return Err(format!(
                    "proc live: {}",
                    crate::cli::unexpected_argument(a, &["proc", "live"])
                ));
            }
        }
    }
    Ok(ProcLiveArgs {
        id,
        interval: Duration::from_secs(interval_secs),
        json,
    })
}

/// `sbx proc live [<id>] [-i|--interval <secs>] [--json]`: watch a running session's process tree,
/// redrawn in place on an interval (default 1s) until the session ends or you interrupt — the
/// `top`-style live view of `sbx proc ls`, so you see the agent spawn and finish processes in real
/// time. Requires a terminal; `--json` emits one snapshot object per tick and works in a pipe. No
/// launch / nix / network — it just polls `/proc`.
fn proc_live(args: &[OsString]) -> ExitCode {
    use std::io::Write as _;
    let parsed = match parse_proc_live_args(args) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: {e}"));
            return ExitCode::from(2);
        }
    };
    let is_tty = std::io::stdout().is_terminal();
    if !parsed.json && !is_tty {
        diag::error(
            "sbx: `proc live` needs a terminal — use `--json` to script it (one snapshot per tick)",
        );
        return ExitCode::from(2);
    }
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let sessions = match live_sessions(layout.data_dir()) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let project = match crate::current_project() {
        Ok(p) => p,
        Err(code) => return code,
    };
    let target = match resolve_session_target(&sessions, parsed.id.as_deref(), "proc", &project) {
        Ok(t) => t,
        Err(code) => return code,
    };
    // Resolve once, then poll `/proc` by pid while the session still runs as the one resolved. Its
    // pid alone outlasts it: a session that ended stays in `/proc` as a zombie until something
    // reaps it, and a process that takes the pid afterwards has a tree of its own, so the session
    // is asked each tick and the loop ends once it has.
    let session = target.clone();
    let (pid, label, project) = (target.pid, target.label(), target.project.clone());
    // The frame's project line, as text, as `proc ls` writes it; the JSON keeps the path itself.
    let shown = diag::visible_path(&project);
    let pal = style::Palette::for_stream(is_tty);
    let (dim, r) = (pal.dim, pal.reset);
    let secs = parsed.interval.as_secs();
    loop {
        let tree = if session.is_running() {
            observe::tree(pid, parsed.json)
        } else {
            None
        };
        let mut out = std::io::stdout().lock();
        let wrote = match &tree {
            Some(tree) if parsed.json => {
                let session = serde_json::json!({
                    "pid": pid,
                    "label": label.as_str(),
                    "project": project.display().to_string(),
                });
                observe::document(session, tree)
                    .map_err(std::io::Error::from)
                    .and_then(|obj| writeln!(out, "{obj}"))
                    .and_then(|()| out.flush())
            }
            Some(tree) => {
                let header = format!(
                    "{dim}live process tree · session {pid} [{label}] · refresh {secs}s · Ctrl-C \
                     to quit{r}"
                );
                let body = format!("{shown}\n{}", observe::render_human(tree));
                crate::cli::draw_frame(&mut out, &header, &body)
            }
            None => {
                // The session ended: stop cleanly rather than spin on an empty tree.
                drop(out);
                if !parsed.json {
                    outln!("session {pid} ended.");
                }
                return ExitCode::SUCCESS;
            }
        };
        drop(out);
        // What the failure makes of the exit code is decided where every verb's output failure is
        // (`note_output_failure`): 0 for a reader gone from a pipe, 1 for anything else, since what
        // reached the destination is not the view.
        if let Err(e) = wrote {
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(parsed.interval);
    }
}

/// `sbx proc logs [<id>] [-n|--lines <N>] [-f|--follow] [--json]`: the exec-event feed of a running
/// observed session — the processes the agent has spawned in the cage, in order, read host-side
/// from the session's process-observation ring over its per-session control socket. Only a session
/// launched with observation on (`--observe`) has a ring; one without is reported as unobserved
/// rather than empty. See [`crate::cli::logs::run`] for the flags and the follow loop it shares
/// with its sibling lenses.
fn proc_logs(args: &[OsString]) -> ExitCode {
    logs::run(
        args,
        &logs::LogView {
            verb: "proc logs",
            page: &["proc", "logs"],
            session_verb: "proc",
            feed: "process feed",
            socket: sandbox::proc_control::proc_control_socket,
            dir: sandbox::proc_control::proc_control_dir,
            read: sandbox::proc_control::read_exec_log,
            absent: |pid| {
                format!(
                    "sbx: proc logs: session {pid} is not being observed — relaunch it with \
                     `--observe` to record the processes it spawns."
                )
            },
            write_event: write_exec_event,
        },
    )
}

/// Write one exec event to `out`: a human line (`hh:mm:ss  pid  command`) or a JSON object (one per
/// line, so a `--follow` stream is valid NDJSON). Returns the write result so the caller ends cleanly
/// on a closed downstream pipe rather than panicking. Shared by the tail and follow reads.
fn write_exec_event(
    out: &mut dyn std::io::Write,
    session_pid: u32,
    e: &sandbox::proc_control::ExecEvent,
    json: bool,
    pal: &style::Palette,
) -> std::io::Result<()> {
    if json {
        let obj = serde_json::json!({
            "session_pid": session_pid,
            "seq": e.seq,
            "at_epoch_ms": crate::cli::json_epoch_ms(e.at_epoch_ms),
            "pid": e.pid,
            "verdict": e.verdict,
            "command": e.command,
        });
        writeln!(out, "{obj}")
    } else {
        let (dim, r) = (pal.dim, pal.reset);
        let time = format_log_time(e.at_epoch_ms);
        // Colour the enforcement verdict: allow=ok, deny=err, ask=warn; the poll `observe` tag is dim
        // (it records what ran, not a decision). A short, fixed-width column so the paths align.
        let hue = match e.verdict.as_str() {
            "allow" => pal.ok,
            "deny" => pal.err,
            "ask" => pal.warn,
            _ => pal.dim,
        };
        writeln!(
            out,
            "  {dim}{time}{r}  {hue}{:<7}{r} {}  {}",
            e.verdict, e.pid, e.command
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A live rule given for a time is listed with what is left of it, and one held until the session
    /// ends with nothing said of a time. A character that reorders a line is not written as it is.
    #[test]
    fn a_live_rule_is_listed_with_what_is_left_of_its_time() {
        let row = |rule: &str, left| {
            let verdict = "deny";
            let rule = rule.to_string();
            (
                7,
                sandbox::proc_control::OverlayRule {
                    verdict,
                    rule,
                    left,
                },
            )
        };
        let line = |row| live_rule_line(&row, &style::Palette::plain());
        assert_eq!(line(row("curl", None)), "  7  deny  curl");
        assert_eq!(
            line(row("curl", Some(5400))),
            "  7  deny  curl  (1h30m left)"
        );
        assert!(!line(row("cu\u{202e}rl", Some(5))).contains('\u{202e}'));
        assert_eq!(
            live_rule_json(&row("curl", None)),
            serde_json::json!({ "session_pid": 7, "verdict": "deny", "rule": "curl" })
        );
        assert_eq!(live_rule_json(&row("curl", Some(5400)))["left"], 5400);
    }

    /// `sbx proc rules` takes every session it lists from the registry, `--all` included, so a
    /// registry that cannot be read fails the listing rather than showing no rules. Against a
    /// registry that does not exist yet the same listing succeeds with nothing to show.
    #[test]
    fn the_rules_listing_fails_on_an_unreadable_registry() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _env = env_lock();
        let data = TmpDir::new();
        let _dir = EnvVar::set("SBX_DATA_DIR", data.path());
        assert!(
            crate::store::Layout::from_env().is_some(),
            "the data directory is one sbx accepts"
        );
        let all = [OsString::from("--all")];
        assert!(
            proc_rules(&all) == ExitCode::SUCCESS,
            "no sessions, no rules"
        );
        std::fs::write(data.join("sessions"), b"not a directory").unwrap();
        assert!(proc_rules(&all) == ExitCode::FAILURE);
    }

    /// A `--all` after a bare `--` is an argument like any other, which this listing takes none
    /// of, as it takes no `--json` there: the flag widens the listing to every session on the
    /// machine, and a word the terminator protects is never read as it.
    #[test]
    fn a_flag_after_the_terminator_is_an_argument_the_rules_listing_refuses() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _env = env_lock();
        let data = TmpDir::new();
        let _dir = EnvVar::set("SBX_DATA_DIR", data.path());
        for args in [["--", "--all"], ["--", "--json"]] {
            let args = args.map(OsString::from);
            assert!(proc_rules(&args) == ExitCode::from(2), "{args:?}");
        }
        assert!(proc_rules(&[OsString::from("--all")]) == ExitCode::SUCCESS);
    }

    #[test]
    fn parse_proc_live_args_defaults_id_and_flags() {
        let osv = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();

        // No args → 1s default, no id, human output.
        let d = parse_proc_live_args(&[]).expect("bare proc live parses");
        assert_eq!(d.interval, Duration::from_secs(1));
        assert!(d.id.is_none());
        assert!(!d.json);

        // A positional id plus both flag spellings.
        let a = parse_proc_live_args(&osv(&["12345", "-i", "2", "--json"])).unwrap();
        assert_eq!(a.id.as_deref(), Some("12345"));
        assert_eq!(a.interval, Duration::from_secs(2));
        assert!(a.json);
        let b = parse_proc_live_args(&osv(&["--interval", "4"])).unwrap();
        assert_eq!(b.interval, Duration::from_secs(4));
        assert!(b.id.is_none());
    }

    #[test]
    fn parse_proc_live_args_rejects_bad_input() {
        let osv = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(
            parse_proc_live_args(&osv(&["-i", "0"])).is_err(),
            "zero interval busy-loops"
        );
        assert!(
            parse_proc_live_args(&osv(&["-i", "soon"]))
                .unwrap_err()
                .contains("soon")
        );
        assert!(
            parse_proc_live_args(&osv(&["-i"])).is_err(),
            "missing value"
        );
        // An unknown flag and a token that is not UTF-8 are each named on the
        // refusal's first line, the verb's usage under it.
        use std::os::unix::ffi::OsStrExt as _;
        for (token, named) in [
            (OsString::from("--nope"), r#""--nope""#),
            (
                std::ffi::OsStr::from_bytes(b"\xff").to_os_string(),
                r#""\xFF""#,
            ),
        ] {
            let said = parse_proc_live_args(&[token]).unwrap_err();
            let mut lines = said.lines();
            assert!(lines.next().is_some_and(|l| l.contains(named)), "{said}");
            assert!(
                lines
                    .next()
                    .is_some_and(|l| l.starts_with("sbx: usage: sbx proc live")),
                "{said}"
            );
        }
        // A second id is named, under the verb's head, as the one too many.
        assert_eq!(
            parse_proc_live_args(&osv(&["1", "2"])).unwrap_err(),
            r#"proc live: at most one session id, and "2" is a second one"#
        );
    }

    /// The `[proc]` twin of the egress load: a session in scope that refused a `--session` rule does
    /// not hold it, so the load exits 1 even though another session took it.
    #[test]
    fn a_session_rule_a_session_refused_exits_1() {
        assert_eq!(
            load_into_two_sessions([Some("ok"), Some("err unknown command")]),
            ExitCode::FAILURE
        );
    }

    /// A session that read the load and closed without answering may hold the rule or not: it is
    /// named as one that could not be asked, and the load exits 2, the code an unconfirmed egress
    /// load gives. Read as a refusal, it would say the rule is not in force there, and exit 1.
    #[test]
    fn a_session_rule_load_left_unanswered_exits_2() {
        assert_eq!(
            load_into_two_sessions([Some("ok"), None]),
            ExitCode::from(2)
        );
    }

    /// Load `curl` into two live sessions, this process and a child, each answered by a stand-in
    /// socket with its reply (`None` closes without one), and return the exit code. Each stand-in
    /// must have been asked for exactly that rule.
    fn load_into_two_sessions(replies: [Option<&'static str>; 2]) -> ExitCode {
        use crate::session::{self, Kind, Registry, Session, SessionRuntime};
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::{UnixListener, UnixStream};

        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
        // Two live sessions: this process, and a child that outlives the load.
        let mut child = crate::testutil::waiting_with(&[]);
        let me = Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        let other = Session {
            pid: child.id(),
            start_ticks: session::read_start_ticks(child.id()).expect("the child's start time"),
            ..me.clone()
        };
        let registry = Registry::at(data.path());
        let mut stand_ins = Vec::new();
        for (s, reply) in [&me, &other].into_iter().zip(replies) {
            registry.register(s).expect("register the session");
            let socket = sandbox::proc_control::proc_control_socket(data.path(), s.pid);
            std::fs::create_dir_all(socket.parent().unwrap())
                .expect("create the control directory");
            let listener = UnixListener::bind(&socket).expect("bind the stand-in control socket");
            let session = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept the rule load");
                let mut cmd = String::new();
                BufReader::new(&stream)
                    .read_line(&mut cmd)
                    .expect("read the command");
                if let Some(reply) = reply {
                    (&stream)
                        .write_all(format!("{reply}\n").as_bytes())
                        .expect("write the reply");
                }
                cmd.trim_end().to_string()
            });
            stand_ins.push((socket, session));
        }

        let code = proc_inject_session(
            config::manage::ProcList::Deny,
            "curl",
            Held::Session,
            true,
            None,
            data.path(),
        );
        let _ = child.kill();
        let _ = child.wait();
        for (socket, session) in stand_ins {
            // Unblock a stand-in the load never reached, so a failure reports itself.
            if let Ok(poke) = UnixStream::connect(&socket) {
                let _ = (&poke).write_all(b"QUIT\n");
            }
            let received = session.join().expect("the stand-in session thread");
            assert_eq!(received, "REMEMBER DENY curl");
        }
        code
    }

    /// `sbx proc pending allow|deny` exits 2 whatever kept the decision from being made, so only its
    /// words tell the cases apart: no socket, a cut answer (the exec may have been decided), a
    /// refusal (an observing session decides nothing), and anything else in its own words.
    #[test]
    fn a_decision_that_was_not_made_says_why() {
        use std::io::{Error, ErrorKind};
        let says = |e: Error| answer_failure(12, "`12.7`", &e);
        let gone = says(Error::from(ErrorKind::NotFound));
        assert!(
            gone.contains("is not enforcing (no control socket)"),
            "{gone}"
        );
        let cut = says(Error::new(ErrorKind::UnexpectedEof, "cut"));
        assert!(
            cut.contains("whether `12.7` was decided is not known"),
            "{cut}"
        );
        let refused = says(Error::new(
            ErrorKind::InvalidData,
            "the session answered `err bad-request`",
        ));
        assert!(refused.contains("decides no parked exec"), "{refused}");
        assert!(refused.contains("err bad-request"), "{refused}");
        let other = says(Error::from(ErrorKind::PermissionDenied));
        assert!(other.contains("could not be asked"), "{other}");
    }
}

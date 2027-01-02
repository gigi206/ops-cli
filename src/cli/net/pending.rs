//! `sbx net pending` — the live control plane for the `ask` egress posture.
//!
//! Listing the requests parked across every reachable session, watching that listing refresh,
//! answering one request by id, draining a whole session at once, and persisting the matching
//! rules when the answer asks for them. Everything that writes an irreversible answer into a live
//! session is here, next to the presenters that report what was answered.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use crate::{
    SavedRule, already_held, asked_sessions, config_cwd, egress_dir_or_fail, egress_write_target,
    in_scope, interval_seconds, pending_session_context, persist_egress_rule, persist_egress_rules,
    precheck_local_save, rules_left, say_unread_registry, session, session_app_of,
    session_pids_for_app, session_pids_for_project, split_for_flag, split_scope_without_trust,
};
use crate::{config, diag, help, sandbox, style};
use config::manage::AddOutcome;
use sandbox::control::DrainedRequest;
use sandbox::given::Held;

use super::{write_session_header, write_unanswered};

/// Query the live control sockets for the parked requests, scoped to one app's session(s) when
/// `app` is set, and pair them with their registry context (`(pid, project, label)`). The shared
/// gather step behind both the one-shot listing and the `watch` loop. No launch / nix / network.
/// `Err` is the line to print when `app` is set and the registry cannot say which sessions run it:
/// an empty listing would claim nothing is parked there.
fn collect_pending(
    data_dir: &Path,
    app: Option<&str>,
) -> Result<super::Gathered<sandbox::control::SessionPending>, String> {
    // `--app <name>` scopes the listing to that app's session(s) (the registry maps pid → app),
    // the ones that did not answer as well as the ones that did.
    let app_pids = app
        .map(|name| session_pids_for_app(data_dir, name))
        .transpose()?;
    let mut swept = sandbox::control::list_all(data_dir);
    if let Some(pids) = app_pids {
        swept.read.retain(|s| pids.contains(&s.pid));
        swept.unread.retain(|(pid, _)| pids.contains(pid));
    }
    let context = pending_session_context(data_dir);
    Ok((swept, context))
}

/// The rule `--save` writes for `request`, which a launch of `app` parked: one that decides the same
/// request in the launches to come. A host no rule can name takes a pattern
/// ([`sandbox::rule_for`]), and one no request names is left as it is, for the write to refuse.
///
/// A request parks inside TLS whatever its port, so the rule names the port and never the
/// `http://` plane. A rule that names no method decides them all, except an allow rule of an app,
/// which its `default_methods` narrow: where they leave out the method that parked, the rule
/// names them all.
///
/// A request whose port is not known is taken for one on port 443, and one whose method is not for
/// one the app's rules admit: it was no longer parked when it was read, or its session does not
/// say them.
fn saved_rule(
    verdict: sandbox::control::Verdict,
    request: &DrainedRequest,
    app: Option<&config::ResolvedApp>,
) -> String {
    let https = sandbox::control::Proto::Https;
    let destination = sandbox::rule_for(https, &request.host, request.port.unwrap_or(443))
        .unwrap_or_else(|| destination(request));
    match (verdict, &request.method, app) {
        (sandbox::control::Verdict::Allow, Some(method), Some(app))
            if !app.default_methods.admits(method) =>
        {
            every_method(&destination)
        }
        _ => destination,
    }
}

/// The destination of `request`, as a rule names it where one can.
fn destination(request: &DrainedRequest) -> String {
    let port = request.port.unwrap_or(443);
    sandbox::rule_destination(sandbox::control::Proto::Https, &request.host, port)
}

/// The rule that names `destination` under every method.
fn every_method(destination: &str) -> String {
    format!("{{*}} {destination}")
}

/// The launches a saved answer is for: those of the session it was given to.
pub(crate) struct Launches {
    /// The project they run in, or `None` for a session the registry does not know.
    project: Option<PathBuf>,
    /// The app they run, or `None` for those of the project itself.
    app: Option<String>,
    /// The app whose own table the rule is written to, or `None` for the one of the scope's own
    /// file ([`rule_table`]).
    pub(crate) table: Option<String>,
}

/// Whether an app has the table of its own that a saved rule is for, which its launches read in
/// place of any other.
type HasItsOwn = fn(&config::ResolvedApp) -> bool;

/// [`HasItsOwn`] for a network rule: a `[network]` that filters.
fn filters_its_own(app: &config::ResolvedApp) -> bool {
    matches!(app.network, Some(config::NetworkPolicy::Allowlist(_)))
}

impl Launches {
    /// The launches of `session`, for a rule written to `scope` and to the app `named` with `-a`
    /// when one is. `None` is a session the registry does not know, whose rule goes where it was
    /// told to and no further. `own` is asked of the app they run, as [`rule_table`] asks it.
    pub(crate) fn of(
        session: Option<&session::Session>,
        scope: &config::manage::Scope,
        named: Option<&str>,
        own: HasItsOwn,
    ) -> Launches {
        let project = session.map(|s| s.project.clone());
        let app = session.and_then(|s| s.app()).map(str::to_string);
        let table = match (named, &project, &app) {
            (Some(named), _, _) => Some(named.to_string()),
            (None, Some(project), Some(app)) => rule_table(app, scope, project, own),
            _ => None,
        };
        Launches {
            project,
            app,
            table,
        }
    }

    /// The layers they run under, as the configuration stands, or `None` when their project is not
    /// known.
    fn layers(&self) -> Option<config::Resolved> {
        let project = self.project.as_deref()?;
        Some(config::load_scoped(project, config::Source::All))
    }

    /// What they run under, of the layers `read` names, or `None` when their project is not known.
    pub(crate) fn policy(&self, read: config::Source) -> Option<config::Resolved> {
        let layers = config::load_scoped(self.project.as_deref()?, read);
        Some(config::launched(layers, self.app.as_deref()))
    }

    /// What a person is told when the rule just saved does not have them decide `what` as it was
    /// answered: that it is still not `done`, which is `allowed` or `denied`, and the `sbx test`
    /// command, of the words `test`, that says what does.
    pub(crate) fn still_not(&self, what: &str, done: &str, test: &str) -> String {
        let app = match &self.app {
            Some(app) => format!(" --app {}", config::view::shell_word(&diag::visible(app))),
            None => String::new(),
        };
        let there = match self.project.as_deref() {
            Some(project) if !crate::is_current_dir(project) => {
                format!("cd {} && ", config::manage::path_word(project))
            }
            _ => String::new(),
        };
        format!(
            "`{}` is still not {done} in the launches to come: the rule saved does not decide it \
             there, and `{there}sbx test {test}{app}` says what does",
            diag::visible(what),
        )
    }

    /// Why a rule just saved for `requests` leaves one of them undecided, `None` when they are all
    /// answered as they were, each with the path it named where that is known. The rule can be one
    /// that its launches do not read: the project's `[network]` replaces the global one, and a
    /// `deny` wins over an `allow` wherever it is written.
    ///
    /// Where their project or the method of a request is not known, there is nothing to tell.
    fn undecided(
        &self,
        verdict: sandbox::control::Verdict,
        requests: &[(&DrainedRequest, &str)],
    ) -> Option<String> {
        let network = self.policy(config::Source::All)?.network;
        let allow = matches!(verdict, sandbox::control::Verdict::Allow);
        let (request, method, path) = requests.iter().find_map(|&(request, path)| {
            let method = request.method.as_deref()?;
            let to = (request.host.as_str(), request.port?);
            let https = sandbox::control::Proto::Https;
            (!sandbox::netlearn::settles(&network, allow, https, to, path, method))
                .then_some((request, method, path))
        })?;
        let word = |text: &str| config::view::shell_word(&diag::visible(text)).to_string();
        let url = word(&format!("https://{}{path}", destination(request)));
        Some(self.still_not(
            &format!("{method} {}{path}", destination(request)),
            past_tense(verdict),
            &format!("net --method {} {url}", word(method)),
        ))
    }
}

/// The app whose own table a rule saved in `scope` for a launch of `app` in `project` goes to:
/// `app` itself where the layers the rule lands among give it one (`own`), which its launches read
/// in place of any other, and `None` where they read the one of the scope's own file.
fn rule_table(
    app: &str,
    scope: &config::manage::Scope,
    project: &Path,
    own: HasItsOwn,
) -> Option<String> {
    let layers = config::load_scoped(project, crate::layers_of(scope));
    own(layers.apps.get(app)?).then(|| app.to_string())
}

/// One parked request, or `None` when it is no longer parked (already answered, or timed out) or
/// its session cannot be reached. Read from the same `LIST` the listing uses, so it sees exactly
/// what `sbx net pending` would show.
fn parked_request(data_dir: &Path, pid: u32, seq: u64) -> Option<sandbox::control::PendingRow> {
    sandbox::control::list_all(data_dir)
        .read
        .into_iter()
        .find(|s| s.pid == pid)?
        .rows
        .into_iter()
        .find(|r| r.seq == seq)
}

/// `sbx net pending [-a|--app <name>] [--json]`: list every reachable ask-mode session's parked
/// requests, grouped by session (with its agent/project context); identical retries of one URL
/// collapse to a single destination carrying the `<pid>.<seq>` id to answer it (and, in `--json`, a
/// `count`). `--app <name>` limits the listing to that app's session(s). No launch / nix / network —
/// it just queries the live control sockets. An empty result is a clean success (nothing is waiting)
/// only when every session in reach answered in full; one that did not is named, and the listing
/// exits 1.
pub(super) fn net_pending_list(args: &[OsString]) -> ExitCode {
    let mut json = false;
    let mut app: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--json") => json = true,
            Some("--app") | Some("-a") => {
                match crate::cli::option_value(it.next(), "net pending", "--app", "an app name") {
                    Ok(name) => app = Some(name.to_string()),
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                }
            }
            // Named before the usage, by the token itself rather than its UTF-8 reading, so a
            // misspelt verb (`alow`) or a token that is not UTF-8 is said for what it is.
            _ => {
                diag::error(&format!("sbx: net pending: unexpected argument {a:?}"));
                help::suggest("sbx", &["net", "pending"], a);
                diag::error(&format!(
                    "sbx: usage: {}",
                    help::synopsis_of(&["net", "pending"])
                ));
                return ExitCode::from(2);
            }
        }
    }
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (swept, context) = match collect_pending(&data_dir, app.as_deref()) {
        Ok(collected) => collected,
        Err(message) => {
            diag::error(&message);
            return ExitCode::FAILURE;
        }
    };
    let sessions = swept.read;
    for (pid, e) in &swept.unread {
        crate::cli::warn_unanswered("net pending", *pid, e, "what it has parked is not listed");
    }
    let listed = if swept.unread.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    let ctx_of = |pid: u32| context.iter().find(|(p, _, _)| *p == pid);

    if json {
        // Grouped like the human listing — one object per request, not per connection — because
        // `allow <id>` answers every retry of it: exposing every individually-addressable seq
        // would mislead a consumer into per-seq answering (the first answers the group, the rest are
        // NotFound). `count` carries how many connections collapsed; `id` is the representative.
        let rows: Vec<_> = sessions
            .iter()
            .flat_map(|s| {
                let ctx = ctx_of(s.pid);
                let project = ctx.map(|(_, p, _)| p.display().to_string());
                let label = ctx.map(|(_, _, l)| l.clone());
                group_pending(&s.rows)
                    .into_iter()
                    .map(move |g| {
                        serde_json::json!({
                            "id": sandbox::control::format_id(s.pid, g.seq, s.incarnation),
                            "pid": s.pid,
                            "project": project,
                            "label": label,
                            "host": g.request.host,
                            "port": g.request.port,
                            "method": g.request.method,
                            "path": g.request.path,
                            "count": g.count,
                            "gave_up": g.gave_up,
                            "waiting_secs": g.waiting_secs,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        crate::cli::print_document(&format!("{}\n", serde_json::json!({ "pending": rows })));
        return listed;
    }

    // "None parked" is a claim about every session in reach, so it is not made while one of them
    // did not answer; the warnings above say which.
    let nothing = sessions.iter().all(|s| s.rows.is_empty());
    if nothing && !swept.unread.is_empty() {
        return listed;
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    out!(
        "{}",
        render_pending(&sessions, &[], &context, app.as_deref(), &pal)
    );
    listed
}

/// The parsed `sbx net pending watch` flags: how often to refresh, and an optional app scope.
#[derive(Debug)]
struct WatchArgs {
    interval: Duration,
    app: Option<String>,
}

/// Parse `watch [-i|--interval <secs>] [-a|--app <name>]`. Pure (no I/O), so every reject path is
/// unit-testable without a terminal or entering the loop: a missing value, a non-numeric or zero
/// interval, or an unknown flag is an error. The refresh defaults to 2 seconds.
fn parse_watch_args(args: &[OsString]) -> Result<WatchArgs, String> {
    let mut interval_secs: u64 = 2;
    let mut app: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-i") | Some("--interval") => interval_secs = interval_seconds(it.next())?,
            Some("-a") | Some("--app") => {
                let name = crate::cli::option_value(
                    it.next(),
                    "net pending watch",
                    "--app",
                    "an app name",
                )?;
                app = Some(name.to_string());
            }
            _ => {
                return Err(format!(
                    "net pending watch: {}",
                    crate::cli::unexpected_argument(a, &["net", "pending", "watch"])
                ));
            }
        }
    }
    Ok(WatchArgs {
        interval: Duration::from_secs(interval_secs),
        app,
    })
}

/// `sbx net pending watch [-i|--interval <secs>] [-a|--app <name>]`: redraw the parked-request
/// listing in place on an interval (default 2s) until interrupted. A `top`-style poll of the same
/// live control sockets `sbx net pending` queries — no launch, nix, or network, and nothing is held
/// open between ticks. Requires a terminal (the frame is redrawn in place); the one-shot listing
/// (optionally `--json`) is the path for a pipe or a script.
pub(super) fn net_pending_watch(args: &[OsString]) -> ExitCode {
    let parsed = match parse_watch_args(args) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: {e}"));
            return ExitCode::from(2);
        }
    };
    let is_tty = std::io::stdout().is_terminal();
    if !is_tty {
        diag::error(
            "sbx: `watch` needs a terminal — use `sbx net pending` for a one-shot listing, \
             or `--json` to script it",
        );
        return ExitCode::from(2);
    }
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let pal = style::Palette::for_stream(is_tty);
    let (dim, r) = (pal.dim, pal.reset);
    let secs = parsed.interval.as_secs();
    loop {
        let (swept, context) = match collect_pending(&data_dir, parsed.app.as_deref()) {
            Ok(collected) => collected,
            Err(message) => {
                diag::error(&message);
                return ExitCode::FAILURE;
            }
        };
        let body = render_pending(
            &swept.read,
            &swept.unread,
            &context,
            parsed.app.as_deref(),
            &pal,
        );
        // Interrupting mid-watch just leaves the last frame on screen — no cleanup is owed.
        let header = format!("{dim}watching · refresh {secs}s · Ctrl-C to quit{r}");
        let mut out = std::io::stdout().lock();
        let wrote = crate::cli::draw_frame(&mut out, &header, &body);
        drop(out);
        // A frame that cannot be written ends the watch. A terminal that closes hangs up the
        // processes it controls, but a watch the hangup does not reach, or that ignores it, learns
        // the terminal is gone only from this failure, and would otherwise go on polling every
        // session and drawing into nothing. What the failure makes of the exit code is decided where
        // every verb's output failure is (`note_output_failure`).
        if let Err(e) = wrote {
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(parsed.interval);
    }
}

/// One collapsed group of identical pending requests (same verb, same URL): the representative id
/// (the lowest seq — the id to answer, which wakes the whole group), how many were collapsed, how
/// many of them are of a client seen to have stopped waiting, and the longest wait (the oldest
/// still parked).
pub(crate) struct PendingGroup<'a> {
    pub(crate) seq: u64,
    pub(crate) request: &'a sandbox::control::PendingRow,
    pub(crate) count: usize,
    pub(crate) gave_up: usize,
    pub(crate) waiting_secs: u64,
}

/// Collapse a session's parked requests by verb and URL, preserving first-seen (lowest-seq) order. A
/// tool that retries one request re-parks it many times; those are a single decision, so the listing
/// shows one line per request rather than one per connection.
pub(crate) fn group_pending(rows: &[sandbox::control::PendingRow]) -> Vec<PendingGroup<'_>> {
    let mut groups: Vec<PendingGroup> = Vec::new();
    for row in rows {
        match groups.iter_mut().find(|g| g.request.is_retried_by(row)) {
            Some(g) => {
                g.count += 1;
                g.gave_up += usize::from(row.gave_up);
                g.seq = g.seq.min(row.seq);
                g.waiting_secs = g.waiting_secs.max(row.waiting_secs);
            }
            None => groups.push(PendingGroup {
                seq: row.seq,
                request: row,
                count: 1,
                gave_up: usize::from(row.gave_up),
                waiting_secs: row.waiting_secs,
            }),
        }
    }
    groups
}

/// Render the pending-request listing — a pure presenter (its layout is asserted in a
/// test): the parked requests grouped under a per-session header (the registry label + project, so
/// several sessions are told apart; a session with nothing parked contributes no header), each
/// request a `<pid>.<seq>` id, verb and target, and wait time. Identical retries collapse to a
/// single `×N` line, which says how many of them no program waits for any more, as far as that can
/// be told. An empty listing says so and points at how requests arrive (an `ask`-posture launch);
/// under an `--app` filter it names the app, so an empty result is not mistaken for "nothing parked
/// anywhere" when other apps do have requests.
///
/// A session in `unread` was reached and did not answer in full. The `watch` frame names it below
/// the parked requests, and while one is, the frame never says nothing is parked. The one-shot
/// listing passes none: it names such a session on standard error and exits 1.
fn render_pending(
    sessions: &[sandbox::control::SessionPending],
    unread: &[(u32, std::io::Error)],
    context: &[(u32, PathBuf, String)],
    app: Option<&str>,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    let total: usize = sessions.iter().map(|s| s.rows.len()).sum();
    if total == 0 && unread.is_empty() {
        match app {
            Some(name) => {
                let name = diag::visible(name);
                let _ = writeln!(
                    o,
                    "{h}pending egress requests:{r} {}",
                    style::dim_prose(
                        &format!(
                            "(none for app `{name}` — nothing parked in its `ask`-mode session(s))"
                        ),
                        pal
                    )
                );
            }
            None => {
                let _ = writeln!(
                    o,
                    "{h}pending egress requests:{r} {}",
                    style::dim_prose(
                        "(none — a request parks here only under `[network] mode = \"ask\"`)",
                        pal
                    )
                );
            }
        }
        return o;
    }
    let _ = writeln!(o, "{h}pending egress requests:{r}");
    let mut some_gave_up = false;
    for session in sessions {
        // Every reachable control socket answers `LIST`, including a session with nothing parked
        // (the control plane runs under every filtering posture, not only `ask`). A header claims
        // the requests below belong to that session, so one with no rows contributes no line at
        // all — the same skip the live-flow and log listings make.
        if session.rows.is_empty() {
            continue;
        }
        // A per-session header from the registry, so with several agents the user can tell which one
        // each request belongs to (the literal reason the control plane is multi-session).
        write_session_header(&mut o, session.pid, context, pal);
        // Collapse identical requests: a tool that retries one re-parks it many times, and they are
        // a single decision. `×N` is itself a signal — an agent hammering one endpoint.
        for group in group_pending(&session.rows) {
            let id = sandbox::control::format_id(session.pid, group.seq, session.incarnation);
            let times = if group.count > 1 {
                format!("×{}, ", group.count)
            } else {
                String::new()
            };
            let left = match group.gave_up {
                0 => String::new(),
                all if all == group.count => ", gave up".to_string(),
                some => format!(", {some} gave up"),
            };
            some_gave_up |= group.gave_up > 0;
            let _ = writeln!(
                o,
                "    {n}{id}{r}  {}  {dim}({times}waiting {}s{left}){r}",
                group.request.target(),
                group.waiting_secs
            );
        }
    }
    write_unanswered(
        &mut o,
        unread,
        context,
        "what it has parked is not in this frame",
        pal,
    );
    if total > 0 {
        let _ = writeln!(
            o,
            "  {dim}answer: sbx net pending allow <id> [--save --local|--global|--app <name>]{r}"
        );
        let _ = writeln!(
            o,
            "  {dim}        sbx net pending allow|deny --all  (drain every parked request at once){r}"
        );
    }
    if some_gave_up {
        let _ = writeln!(
            o,
            "  {dim}gave up: its program stopped waiting, so allowing it sends nothing; a rule kept \
             with --session or --save decides the next one{r}"
        );
    }
    o
}

/// What a drain across sessions did, session by session.
#[derive(Default)]
struct Drain {
    /// The requests answered per session, in `session_pids` order, sessions with nothing parked
    /// omitted.
    answered: Vec<(u32, Vec<DrainedRequest>)>,
    /// Sessions running an sbx too old to understand the command. Their requests stay parked, so
    /// they are named rather than folded into a misleading "nothing parked".
    unsupported: Vec<u32>,
    /// Sessions whose proxy did not confirm the `--session` rules. Nothing was answered there, and
    /// their requests stay parked.
    unconfirmed: Vec<u32>,
    /// Sessions the drain reached that did not answer it in full, each with why: the answer was
    /// cut, or the session closed without reading the drain. Some of their parked requests may have
    /// been answered by then, so what was answered there is not known.
    unread: Vec<(u32, std::io::Error)>,
}

impl Drain {
    /// Whether some session in scope may still have requests this drain did not answer.
    fn left_parked(&self) -> bool {
        !self.unsupported.is_empty() || !self.unconfirmed.is_empty() || !self.unread.is_empty()
    }

    /// 2 when a session's proxy did not confirm the `--session` rules, or a session did not answer
    /// the drain in full, so a script does not go on as if its requests there were decided; success
    /// otherwise.
    fn exit_code(&self) -> ExitCode {
        match self.unconfirmed.is_empty() && self.unread.is_empty() {
            true => ExitCode::SUCCESS,
            false => ExitCode::from(2),
        }
    }
}

/// Answer every parked request in each session `keep` accepts, and report what happened. A dead or
/// stale socket is a session that went away and is skipped; any other failure is a session that was
/// reached, and is reported with why.
///
/// `keep` is evaluated **before** the drain, never after: this writes, and answering a parked
/// request cannot be undone, so a session the caller meant to skip must not be drained first and
/// filtered afterwards. Written once for that reason — `sbx net pending allow/deny` and the
/// drain-and-save path differ only in which scopes they compose into `keep`.
fn drain_sessions(
    data_dir: &Path,
    verdict: sandbox::control::Verdict,
    session: bool,
    keep: impl Fn(u32) -> bool,
) -> Drain {
    let mut drain = Drain::default();
    for pid in sandbox::control::session_pids(data_dir) {
        if !keep(pid) {
            continue;
        }
        match sandbox::control::drain_session(data_dir, pid, verdict, session) {
            Ok(sandbox::control::DrainOutcome::Drained(requests)) if !requests.is_empty() => {
                drain.answered.push((pid, requests))
            }
            Ok(sandbox::control::DrainOutcome::Drained(_)) => {}
            Ok(sandbox::control::DrainOutcome::Unsupported) => drain.unsupported.push(pid),
            Ok(sandbox::control::DrainOutcome::Unconfirmed) => drain.unconfirmed.push(pid),
            Err(e) if sandbox::control::session_gone(&e) => {}
            Err(e) => drain.unread.push((pid, e)),
        }
    }
    drain
}

/// Check `--app <name>` on an answer by id against the app the registry records for the session
/// (`recorded`, from [`session_app_of`]).
///
/// The id already names the exact session, so this is a consistency check, not a filter: a session
/// the registry knows as a *different* app is refused (exit 2), since with `--save` the rule would
/// land in the wrong app's config. A session the registry does not know, or a plain shell, is given
/// the benefit of the doubt — the id is authoritative. A registry that could not be read is that
/// doubt too, and `Ok(Some(why))` hands the caller the reason to warn with — except under `--save`,
/// where the name decides which config the rule is written to: there the check that could not be
/// made refuses (exit 1) before anything is answered.
///
/// `name` is typed, so the refusals write it out.
pub(crate) fn app_assertion(
    recorded: Result<Option<String>, String>,
    id: &str,
    name: &str,
    save: bool,
) -> Result<Option<String>, (u8, String)> {
    match recorded {
        Ok(Some(actual)) if actual != name => Err((
            2,
            format!(
                "sbx: {id} is a session of app `{actual}`, not `{}`",
                diag::visible(name)
            ),
        )),
        Ok(_) => Ok(None),
        Err(why) if save => Err((
            1,
            format!(
                "sbx: {why} — whether {id} is a session of app `{}` is not known, so nothing \
                 was answered or saved",
                diag::visible(name)
            ),
        )),
        Err(why) => Ok(Some(why)),
    }
}

/// The directory a `--save` of the answer to session `pid`'s request is resolved against.
///
/// A `--local` save belongs in the project the agent runs in, which may not be where the user is
/// standing, so it is the answered session's project as the registry records it, and the cwd only
/// for a session the registry does not know. A registry that could not be read is not that: it
/// leaves the project unknown rather than absent, and falling back to the cwd would write the rule
/// into whatever project the user stands in, so the save is refused with the reason. So is a global
/// one, which needs no project: the app the session runs, which says whose rules take this one
/// ([`rule_table`]), is not known either.
pub(crate) fn save_base(
    sessions: &Result<Vec<session::Session>, String>,
    pid: u32,
    scope: &config::manage::Scope,
    cwd: Option<PathBuf>,
) -> Result<PathBuf, String> {
    let recorded = match (sessions, scope) {
        (Ok(live), _) => live
            .iter()
            .find(|s| s.pid == pid)
            .map(|s| s.project.clone()),
        (Err(why), config::manage::Scope::Local) => {
            return Err(format!(
                "{why}, so the project session {pid} runs in is not known"
            ));
        }
        (Err(why), _) => {
            return Err(format!(
                "{why}, so whether session {pid} runs an app, whose own rules would take this one \
                 with `-a <app>`, is not known"
            ));
        }
    };
    Ok(recorded.or(cwd).unwrap_or_else(|| PathBuf::from(".")))
}

/// `sbx net pending allow|deny <id> [--save --local|--global|--app <name>]`: answer one parked
/// request live. The unblock is the primary action; `--save` additionally persists a matching rule
/// (the request's host) through the shared writer so the same host is pre-decided next launch — a
/// secondary step whose failure is a warning, never undoing the answer. `<id>` is `<pid>.<seq>`.
pub(super) fn net_pending_answer(
    verdict: sandbox::control::Verdict,
    args: &[OsString],
) -> ExitCode {
    use config::manage::EgressList;
    let verb = match verdict {
        sandbox::control::Verdict::Allow => "allow",
        sandbox::control::Verdict::Deny => "deny",
    };
    let (time, args) = match split_for_flag(args) {
        Ok(split) => split,
        Err(e) => {
            diag::error(&format!("sbx: net pending {verb}: {e}"));
            return ExitCode::from(2);
        }
    };
    // `--all`, `--save` and `--session` are extracted before `split_scope`, which rejects any flag
    // it does not know. The id is the lone positional; the scope flags (--local/--global/--app) ride
    // `split_scope` and apply only with `--save`. `--session` remembers the decision for the live
    // session (no config write); the two combine.
    //
    // The lookup stops at a bare `--`, as it does in [`crate::split_session_flags`] and in
    // `split_scope`, which this runs before: after the terminator a token is a positional whatever
    // it looks like, so `sbx net pending allow -- --all` names an (invalid) id rather than draining
    // every parked request. The `--` itself stays in `rest` for `split_scope` to read, so the
    // terminator keeps working for the flags that ride that call.
    let upto = args
        .iter()
        .position(|a| a.to_str() == Some("--"))
        .unwrap_or(args.len());
    let all = args[..upto].iter().any(|a| a.to_str() == Some("--all"));
    let save = args[..upto].iter().any(|a| a.to_str() == Some("--save"));
    let session = args[..upto].iter().any(|a| a.to_str() == Some("--session"));
    let rest: Vec<OsString> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            *i >= upto
                || !matches!(
                    a.to_str(),
                    Some("--save") | Some("--session") | Some("--all")
                )
        })
        .map(|(_, a)| a.clone())
        .collect();

    if time.is_some() && (all || save || !session) {
        diag::error(&format!(
            "sbx: net pending {verb}: --for only applies to one <id> with --session (it is how long \
             its session remembers the answer), and not with --save, which keeps a rule"
        ));
        return ExitCode::from(2);
    }
    let remember = session.then(|| time.unwrap_or(Held::Session));

    let parsed = match split_scope_without_trust(&rest) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: {e}"));
            return ExitCode::from(2);
        }
    };
    // No answer saves into a `-c` file, as no rule verb writes one. Refused here, before any
    // session is asked, since an answer cannot be taken back once the save is refused.
    if matches!(parsed.scope, config::manage::Scope::File(_)) {
        diag::error(&format!(
            "sbx: `sbx net pending {verb}` takes --local or --global (with `--save`), \
             not `-c <file>`"
        ));
        return ExitCode::from(2);
    }

    // `--all` drains every parked request across every reachable session (or, with `--app <name>`,
    // that one app's session(s)). With `--save` it also persists a rule per answered host; the drain
    // is then scoped to match the save target — `--local` (the default) writes the *current project's*
    // config and so restricts the drain to that project, which is what makes a bulk local save
    // unambiguous (it can never answer one project's requests into another's config). Without `--save`,
    // a scope flag is meaningless (there is no file to write), so it is refused.
    if all {
        if !parsed.positionals.is_empty() {
            diag::error(
                "sbx: `--all` answers every parked request and takes no id \
                 (use `--app <name>` to limit it to one app; `--session` to remember)",
            );
            return ExitCode::from(2);
        }
        if save {
            return net_pending_drain_and_save(
                verdict,
                session,
                &parsed.scope,
                parsed.app.as_deref(),
            );
        }
        if parsed.scope_explicit {
            diag::error(
                "sbx: `--all` without `--save` takes no scope (--local/--global) — add `--save` \
                 to persist a rule per host, or use `--app <name>` to limit the drain to one app",
            );
            return ExitCode::from(2);
        }
        return net_pending_answer_all(verdict, session, parsed.app.as_deref());
    }
    let id = match parsed.positionals.as_slice() {
        [id] => id.as_str(),
        [_, extra, ..] => {
            diag::error(&format!(
                "sbx: net pending {verb}: {}",
                crate::cli::unexpected_argument(extra.as_ref(), &["net", "pending", verb])
            ));
            return ExitCode::from(2);
        }
        [] => {
            diag::error(&format!(
                "sbx: usage: {}",
                help::synopsis_of(&["net", "pending", verb])
            ));
            return ExitCode::from(2);
        }
    };
    let Some((pid, seq, incarnation)) = sandbox::control::parse_id(id) else {
        diag::error(&format!(
            "sbx: invalid pending id '{}' (expected <pid>.<seq> or <pid>.<seq>@<ticks>, \
             e.g. 12345.1)",
            diag::visible(id)
        ));
        return ExitCode::from(2);
    };
    // A *config* scope typed without `--save` is meaningless — there is no rule to write, so flag it
    // rather than answer the request and leave the reader to believe a rule was saved. `--app` is
    // deliberately *not* here: it doubles as a session scope, so it is honored without `--save` too
    // (a natural carry-over from `sbx net pending -a <app>`) and validated against the id below.
    if !save && parsed.scope_explicit {
        let scope = match parsed.scope {
            config::manage::Scope::Local => "--local",
            _ => "--global",
        };
        diag::error(&format!(
            "sbx: {scope} only applies with --save (it names where to persist the rule)"
        ));
        return ExitCode::from(2);
    }

    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    // `--app <name>` on the by-id path asserts the id belongs to that app; see [`app_assertion`].
    if let Some(name) = parsed.app.as_deref() {
        match app_assertion(session_app_of(&data_dir, pid), id, name, save) {
            Ok(None) => {}
            Ok(Some(why)) => say_unread_registry(&data_dir, &why),
            Err((code, message)) => {
                diag::error(&message);
                return ExitCode::from(code);
            }
        }
    }
    // With `--save`, the request has to be read **before** the answer: it leaves the queue the
    // moment the answer lands, and the reply names only its host, while the rule needs its port and
    // its method — see [`saved_rule`].
    let parked = save.then(|| parked_request(&data_dir, pid, seq)).flatten();
    // The id's own incarnation tag travels with the verdict: it is what keeps this answer from
    // being applied by a later session that was given the same pid — see `control::format_id`.
    let (host, count, held) = match sandbox::control::answer_request(
        &data_dir,
        pid,
        seq,
        incarnation,
        verdict,
        remember,
    ) {
        Ok(sandbox::control::AnswerOutcome::Answered { host, count, held }) => (host, count, held),
        Ok(sandbox::control::AnswerOutcome::NotFound) => {
            diag::error(&format!(
                "sbx: no pending request '{id}' (it may have been answered already or timed out)"
            ));
            return ExitCode::from(2);
        }
        Ok(sandbox::control::AnswerOutcome::Unconfirmed) => {
            diag::error(&format!(
                "sbx: the session did not confirm the --session rule for '{id}', so nothing was \
                 answered (run the command again: it pushes the rule once more)"
            ));
            return ExitCode::from(2);
        }
        Err(e) if sandbox::control::session_gone(&e) => {
            diag::error(&format!(
                "sbx: no live session for '{id}' (the launch may have ended, or its socket is \
                 stale)"
            ));
            return ExitCode::from(2);
        }
        // Reached, and the answer did not arrive whole: cut, or closed before the verdict was read.
        // The verdict may have landed, so neither "answered" nor "no such request" is true, and a
        // `--save` has no host to write.
        Err(e) => {
            diag::error(&format!(
                "sbx: session {pid} did not answer '{id}' in full ({e}), so whether it was \
                 answered is not known — `sbx net pending` lists what is still parked"
            ));
            return ExitCode::from(2);
        }
    };
    crate::cli::print_document(&render_answer(verdict, &host, count, id, held));
    match (time, held) {
        (Some(_), Some(Held::Session)) => diag::warn(&already_held(verb, &[pid])),
        (Some(_), None) => diag::warn(&format!(
            "session {pid} runs an older sbx that remembers nothing for a time, so only this request \
             was answered"
        )),
        _ => {}
    }

    // `--save` persists a matching rule (the host) so the same destination is pre-decided next
    // launch: an allow becomes an allow rule, a deny a deny rule. The live answer already stuck, so
    // a save failure is a warning, never a hard failure that would imply the answer was undone.
    if save {
        let list = match verdict {
            sandbox::control::Verdict::Allow => EgressList::Allow,
            sandbox::control::Verdict::Deny => EgressList::Deny,
        };
        let (scope, named) = (&parsed.scope, parsed.app.as_deref());
        let cwd = std::env::current_dir().ok();
        let sessions = asked_sessions(&data_dir);
        let (request, path) = match parked {
            Some(row) => (
                DrainedRequest {
                    host,
                    port: Some(row.port),
                    method: row.method,
                },
                row.path,
            ),
            None => (
                DrainedRequest {
                    host,
                    port: None,
                    method: None,
                },
                String::new(),
            ),
        };
        let base = match save_base(&sessions, pid, scope, cwd) {
            Ok(base) => base,
            Err(why) => {
                let rule = saved_rule(verdict, &request, None);
                // The answer stuck, so this is the save failure the line below reports, not an
                // error that would read as the answer undone.
                let left = rules_left(&why, list, &[rule], scope, named, None);
                diag::warn(&format!("answered, but could not save the rule: {left}"));
                return ExitCode::FAILURE;
            }
        };
        let asking = sessions
            .as_ref()
            .ok()
            .and_then(|live| live.iter().find(|s| s.pid == pid));
        let launches = Launches::of(asking, scope, named, filters_its_own);
        // The app that asked reads the rule wherever it is saved, and the one `-a` names stands for
        // it where the registry does not know the session.
        let reader = launches.app.as_deref().or(named).and_then(|name| {
            config::load_scoped(&base, config::Source::All)
                .apps
                .remove(name)
        });
        let rule = saved_rule(verdict, &request, reader.as_ref());
        let app = launches.table.as_deref();
        match persist_egress_rule(list, &rule, scope, app, &base) {
            Ok(message) => {
                outln!(
                    "{}",
                    style::prose(
                        &message,
                        &style::Palette::for_stream(std::io::stdout().is_terminal())
                    )
                );
                if let Some(why) = launches.undecided(verdict, &[(&request, &path)]) {
                    diag::warn(&why);
                }
            }
            Err(failed) => {
                // The persister's own code, not a flat failure: a refusal (an unwritable scope, an
                // untrusted project config, a rule the grammar does not admit) is a `2` and an
                // operational problem is a `1`, exactly as `sbx net allow` reports them. A script
                // that answers and saves can tell "this rule was refused" from "the write broke".
                // Still a warning rather than an error line: the live answer stuck, and saying
                // otherwise would read as if it had been undone.
                diag::warn(
                    &failed.after_answer(|why| {
                        rules_left(why, list, &[rule], scope, app, Some(&base))
                    }),
                );
                return ExitCode::from(failed.code);
            }
        }
    }
    ExitCode::SUCCESS
}

/// `sbx net pending allow|deny --all [-a|--app <name>] [--session]`: drain every parked request
/// across every reachable ask-mode session in one shot — or, with `--app <name>`, only that app's
/// session(s). A point-in-time bulk answer — a request that parks *after* the drain still waits. It
/// reports per session what it answered, so a cross-agent grant (one keystroke can open egress for
/// several agents at once) is visible rather than a silent aggregate count. `--session` remembers
/// each answered host for its session. A session that vanished between the socket glob and the drain
/// is skipped (best-effort, mirroring the listing).
fn net_pending_answer_all(
    verdict: sandbox::control::Verdict,
    session: bool,
    app: Option<&str>,
) -> ExitCode {
    let past = past_tense(verdict);
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    // `--app <name>` scopes the drain to that app's session pids (from the registry); an unregistered
    // session has no known app, so it is excluded under a filter. A registry that cannot be read is
    // refused before anything is answered, rather than draining nothing and reporting the app had
    // nothing parked.
    let app_pids = match app
        .map(|name| session_pids_for_app(&data_dir, name))
        .transpose()
    {
        Ok(pids) => pids,
        Err(message) => {
            diag::error(&message);
            return ExitCode::FAILURE;
        }
    };
    let context = pending_session_context(&data_dir);
    let drain = drain_sessions(&data_dir, verdict, session, |pid| {
        app_pids.as_ref().is_none_or(|pids| pids.contains(&pid))
    });
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    out!(
        "{}",
        render_drain(past, session, app, &drain, &context, &pal)
    );
    drain.exit_code()
}

/// Collapse the requests a session answered into its hosts, in first-seen order, each with how many
/// of them it was asked. A burst of retries (or several paths) to one destination then reads as a
/// single `host ×N` line instead of N identical lines. The fold is host-granular, as the answer by
/// id names the host alone: two ports or two methods of one host add to the one count.
fn collapse_hosts(requests: &[DrainedRequest]) -> Vec<(&str, usize)> {
    let mut order: Vec<(&str, usize)> = Vec::new();
    for request in requests {
        match order.iter_mut().find(|(h, _)| *h == request.host) {
            Some(entry) => entry.1 += 1,
            None => order.push((&request.host, 1)),
        }
    }
    order
}

/// How an answer reports `verdict` done: `allowed`, `denied`.
fn past_tense(verdict: sandbox::control::Verdict) -> &'static str {
    match verdict {
        sandbox::control::Verdict::Allow => "allowed",
        sandbox::control::Verdict::Deny => "denied",
    }
}

/// Render the answer to one request by id: the host it was for, how many parked requests it woke,
/// and how its session holds it, `None` when nothing was remembered. A pure presenter.
fn render_answer(
    verdict: sandbox::control::Verdict,
    host: &str,
    count: usize,
    id: &str,
    held: Option<Held>,
) -> String {
    let past = past_tense(verdict);
    let remembered = held.map(crate::remembered);
    // `<id>` names one parked request, but identical retries of the same URL collapse to one decision
    // — so the answer may have woken several. `×N` mirrors the grouped listing.
    let times = if count > 1 {
        format!(" (×{count})")
    } else {
        String::new()
    };
    if count == 0 {
        // The request was gone while its `--session` rule was being confirmed: the rule is in
        // force, and only a retry is left for it to decide.
        let remembered = remembered.unwrap_or_default();
        format!(
            "{past} {host}{remembered}; {id} itself was no longer waiting (it timed out, or \
             another answer came first)\n"
        )
    } else if let Some(remembered) = remembered {
        format!("{past} {host}{times} for {id} (remembered{remembered})\n")
    } else {
        format!("{past} {host}{times} for {id}\n")
    }
}

/// Render a bulk `--all` drain: a per-session breakdown of the hosts it answered (so the user sees
/// exactly what was granted/refused, across which agents), then a total. An empty drain says nothing
/// was parked (naming the `--app` filter when one narrowed the scope, so an empty result is not
/// mistaken for "nothing anywhere"). A pure presenter — its palette comes from the caller (plain on a
/// captured stream).
fn render_drain(
    past: &str,
    session: bool,
    app: Option<&str>,
    drain: &Drain,
    context: &[(u32, PathBuf, String)],
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    let total: usize = drain.answered.iter().map(|(_, hosts)| hosts.len()).sum();
    if total == 0 {
        // Nothing answered. Distinguish "every session is healthy but empty" from sessions that
        // still hold parked requests this drain could not answer — an older sbx that does not
        // understand `--all`, or a proxy that did not confirm the `--session` rules — which would
        // otherwise read as "nothing parked" while requests are in fact still blocked.
        if !drain.left_parked() {
            match app {
                Some(name) => {
                    let name = diag::visible(name);
                    let _ = writeln!(
                        o,
                        "{}",
                        style::dim_prose(
                            &format!(
                                "no pending requests for app `{name}` (nothing parked in its \
                                 ask-mode session(s))"
                            ),
                            pal
                        )
                    );
                }
                None => {
                    let _ = writeln!(
                        o,
                        "{dim}no pending requests (nothing parked across any ask-mode session){r}"
                    );
                }
            }
        }
        write_left_parked_notes(&mut o, drain, pal);
        return o;
    }
    let _ = writeln!(o, "{h}{past} {total} parked request(s):{r}");
    for (pid, hosts) in &drain.answered {
        // A per-session header from the registry, so with several agents the user can tell which one
        // each grant belongs to — the cross-agent reach made visible, not silent.
        write_session_header(&mut o, *pid, context, pal);
        // One parked request emits one host, so a burst of retries (or several paths) to one
        // destination would print that host once per request. Fold the repeats into `host ×N`.
        for (host, count) in collapse_hosts(hosts) {
            if count > 1 {
                let _ = writeln!(o, "    {n}{host}{r} {dim}×{count}{r}");
            } else {
                let _ = writeln!(o, "    {n}{host}{r}");
            }
        }
    }
    if session {
        let _ = writeln!(o, "  {dim}(remembered for each session — not re-asked){r}");
    }
    write_left_parked_notes(&mut o, drain, pal);
    o
}

/// Append to a drain report the sessions whose parked requests it left parked, or may have, each
/// with why.
fn write_left_parked_notes(o: &mut String, drain: &Drain, pal: &style::Palette) {
    write_unsupported_note(o, &drain.unsupported, pal);
    write_unconfirmed_note(o, &drain.unconfirmed, pal);
    write_unread_note(o, &drain.unread, pal);
}

/// Append to a drain report the sessions it reached that did not answer it in full, each with why.
/// Some of their parked requests may have been answered before the cut, so the report cannot say
/// which, and points at the listing that can.
fn write_unread_note(o: &mut String, unread: &[(u32, std::io::Error)], pal: &style::Palette) {
    use std::fmt::Write as _;
    if unread.is_empty() {
        return;
    }
    let (warn, r) = (pal.warn, pal.reset);
    for (pid, e) in unread {
        let _ = writeln!(
            o,
            "{warn}session {pid} did not answer the drain in full ({e}), so what it answered there \
             is not known.{r}"
        );
    }
    let _ = writeln!(
        o,
        "  {}",
        style::dim_prose("`sbx net pending` lists what is still parked.", pal)
    );
}

/// Append the unconfirmed-rules warning to a drain report: name the sessions whose proxy did not
/// confirm the `--session` rules, which therefore answered nothing, and say that running the command
/// again pushes the rules once more.
fn write_unconfirmed_note(o: &mut String, unconfirmed: &[u32], pal: &style::Palette) {
    use std::fmt::Write as _;
    if unconfirmed.is_empty() {
        return;
    }
    let (warn, r) = (pal.warn, pal.reset);
    let pids = unconfirmed
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        o,
        "{warn}session(s) {pids} did not confirm the --session rules, so nothing was answered \
         there — their parked requests stay blocked.{r}"
    );
    let _ = writeln!(
        o,
        "  {}",
        style::dim_prose(
            "run the command again: it pushes the rules to the session once more.",
            pal
        )
    );
}

/// Append the older-session warning to a drain report: name the sessions whose control server is too
/// old to understand `--all`, and point at the only fix (relaunch the agent). Answering their requests
/// by id is deliberately *not* offered — destination grouping is server-side, so an old server's
/// `ALLOW <seq>` wakes one connection of a retried group and leaves the rest blocked.
fn write_unsupported_note(o: &mut String, unsupported: &[u32], pal: &style::Palette) {
    use std::fmt::Write as _;
    if unsupported.is_empty() {
        return;
    }
    let (warn, r) = (pal.warn, pal.reset);
    let pids = unsupported
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        o,
        "{}",
        style::paint_spans(
            &format!(
                "{warn}session(s) {pids} were launched by an older sbx without `--all` support — \
                 their parked requests stay blocked.{r}"
            ),
            pal.code,
            pal.warn,
            pal
        )
    );
    let _ = writeln!(
        o,
        "  {}",
        style::dim_prose(
            "relaunch the agent with the current sbx to drain them in bulk.",
            pal
        )
    );
}

/// The scope clause an empty `--all --save` drain reports: which sessions were eligible to be
/// drained in the first place.
///
/// The project scope of a `--local` save and the `-a <app>` filter **compose** in the drain
/// predicate rather than override one another, so both belong in the sentence. Naming only the
/// project would state that this project has nothing parked when an app filter was the sole reason
/// nothing was answered — and the operator, reading a true-sounding sentence, stops looking at a
/// queue that is not empty.
fn drain_scope_note(local: bool, app: Option<&str>) -> String {
    match (local, app) {
        (true, Some(name)) => format!("for app `{}` in this project", diag::visible(name)),
        (true, None) => "for this project".to_string(),
        (false, Some(name)) => format!("for app `{}`", diag::visible(name)),
        (false, None) => "across any ask-mode session".to_string(),
    }
}

/// `sbx net pending allow|deny --all --save [-l|-g|-a <app>]`: drain parked requests *and* persist a
/// rule for each ([`saved_rule`]), in the `[network]` the launches of its session read
/// ([`rule_table`]), so the same requests are pre-decided next launch. The drain is scoped to match
/// the save target: a `--local` save (the default) writes the **current project's** config,
/// so it drains only that project's sessions — never machine-wide — which is what makes a bulk local
/// save unambiguous (one project's requests can never land in another's config). `--global` writes the
/// one global file and so may drain across projects; `-a <app>` narrows by app and composes with the
/// project scope. The drain is irreversible, so a `--local` save pre-flights the trust gate first,
/// and the caller has refused a `-c` scope, which no rule write takes.
fn net_pending_drain_and_save(
    verdict: sandbox::control::Verdict,
    session: bool,
    scope: &config::manage::Scope,
    app: Option<&str>,
) -> ExitCode {
    use config::manage::{EgressList, Scope};
    let (list, verb, past) = match verdict {
        sandbox::control::Verdict::Allow => (EgressList::Allow, "allow", "allowed"),
        sandbox::control::Verdict::Deny => (EgressList::Deny, "deny", "denied"),
    };
    let local = matches!(scope, Scope::Local);

    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };

    // For a `--local` save, resolve the current project up front — its canonical root scopes the drain
    // AND is the save base — and pre-flight the trust gate before the irreversible drain.
    let cwd = match config_cwd() {
        Ok(c) => c,
        Err(code) => return code,
    };
    // The rules need a file to land in, whatever the scope, and one that is not a link: the drain
    // cannot be taken back, and the write after it would be refused.
    if let Err((code, msg)) = crate::precheck_rule_file(scope, app, &cwd) {
        diag::error(&format!("sbx: {msg}"));
        return ExitCode::from(code);
    }
    let project_canonical = if local {
        if let Err((code, msg)) = precheck_local_save(&cwd) {
            diag::error(&format!("sbx: {msg}"));
            return ExitCode::from(code);
        }
        match sandbox::project_identity(&cwd) {
            Ok((_, canonical)) => Some(canonical),
            Err(e) => {
                diag::error(&format!(
                    "sbx: cannot resolve the current project directory: {e}"
                ));
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // Two composing pid filters: the project (a `--local` save) and the app (`-a`). A session must
    // pass every active filter to be drained. A registry that cannot be read leaves either unknown,
    // and is refused before the drain, which cannot be taken back.
    let filters = app
        .map(|name| session_pids_for_app(&data_dir, name))
        .transpose()
        .and_then(|app_pids| {
            let project_pids = project_canonical
                .as_deref()
                .map(|canon| session_pids_for_project(&data_dir, canon))
                .transpose()?;
            Ok((app_pids, project_pids))
        });
    let (app_pids, project_pids) = match filters {
        Ok(filters) => filters,
        Err(message) => {
            diag::error(&message);
            return ExitCode::FAILURE;
        }
    };
    // Where each session's rules go is settled before the drain too: the app it runs says which file
    // takes them, and each of those files must take a rule for the reasons above.
    let launches: Vec<(u32, Launches)> = match asked_sessions(&data_dir) {
        Ok(live) => live
            .iter()
            .filter(|s| in_scope(s.pid, &project_pids, &app_pids))
            .map(|s| (s.pid, Launches::of(Some(s), scope, app, filters_its_own)))
            .collect(),
        Err(why) => {
            diag::error(&format!(
                "sbx: {why}, so which app each session runs, and with it where its rules go, is not \
                 known: nothing was answered or saved"
            ));
            return ExitCode::FAILURE;
        }
    };
    let held = sandbox::control::session_pids(&data_dir);
    let tables: std::collections::BTreeSet<&str> = launches
        .iter()
        .filter(|(pid, _)| held.contains(pid))
        .filter_map(|(_, launches)| launches.table.as_deref())
        .collect();
    for table in tables {
        if let Err((code, msg)) = crate::precheck_rule_file(scope, Some(table), &cwd) {
            diag::error(&format!("sbx: {msg}"));
            return ExitCode::from(code);
        }
    }

    let context = pending_session_context(&data_dir);
    // Both filters must pass: `--app` and `--local` compose rather than override, so a session is
    // drained only when every active scope accepts it.
    let drain = drain_sessions(&data_dir, verdict, session, |pid| {
        in_scope(pid, &project_pids, &app_pids)
    });

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let total: usize = drain.answered.iter().map(|(_, h)| h.len()).sum();
    if total == 0 {
        let mut out = String::new();
        if !drain.left_parked() {
            let scope_note = drain_scope_note(local, app);
            out.push_str(&style::dim_prose(
                &format!("no pending requests {scope_note} — nothing to answer or save"),
                &pal,
            ));
            out.push('\n');
        }
        write_left_parked_notes(&mut out, &drain, &pal);
        out!("{out}");
        return drain.exit_code();
    }

    // Each table takes the rules of the sessions that read it, and is written on its own: one that
    // refuses its rules keeps none from another. The base of a `--local` write is the cwd, since
    // every drained session is in this project. The live answers already stuck, so a save failure is
    // a warning, not a rollback.
    let unknown = Launches::of(None, scope, app, filters_its_own);
    let launches_of = |pid: u32| {
        let known = launches.iter().find(|(p, _)| *p == pid);
        known.map_or(&unknown, |(_, launches)| launches)
    };
    let saves = Save::of(verdict, &drain.answered, launches_of);
    let written: Vec<_> = saves
        .iter()
        .map(|save| persist_egress_rules(list, &save.rules, scope, save.table, &cwd))
        .collect();

    out!(
        "{}",
        render_drain(past, session, app, &drain, &context, &pal)
    );
    let mut code = None;
    let mut undecided = std::collections::BTreeSet::new();
    for (save, (said, failed)) in saves.iter().zip(&written) {
        let Some(failed) = failed else {
            // Name the real write target, by the resolution the write itself used, so a global app's
            // save is reported as its profile file, where the rule landed. The target already carries
            // the app. Resolving cannot fail on this success path; the fallback covers only the
            // theoretical no-config-dir case.
            let target = egress_write_target(scope, save.table, &cwd)
                .map(|(_, _, t)| t)
                .unwrap_or_else(|_| {
                    if local {
                        "the project config".to_string()
                    } else {
                        "the global config".to_string()
                    }
                });
            outln!("  {}", saved_line(verb, said, &target, local));
            for (pid, requests) in &save.answered {
                let requests: Vec<_> = requests.iter().map(|request| (request, "/")).collect();
                undecided.extend(launches_of(*pid).undecided(verdict, &requests));
            }
            continue;
        };
        // The persister's own code, for the reason the by-id save states. What it stopped on and what
        // follows is what the drain leaves to write, less a rule written but not yet trusted.
        let left = &save.rules[said.len() + usize::from(failed.written)..];
        let why = rules_left(&failed.message, list, left, scope, save.table, Some(&cwd));
        let answered: usize = save.answered.iter().map(|(_, r)| r.len()).sum();
        let (saved, held) = saved_and_held(said);
        let held = match held {
            0 => String::new(),
            held => format!(", {held} already there"),
        };
        diag::warn(&format!(
            "answered {answered} request(s), {}saved {saved} of {} rule(s){held}, then stopped: \
             {why}",
            mode_set(said),
            save.rules.len()
        ));
        code.get_or_insert(failed.code);
    }
    // A session launched by an older sbx names the hosts it answered and nothing more. The line says
    // what its rules leave out, rather than leaving it to be discovered on the next launch.
    let mut requests = drain.answered.iter().flat_map(|(_, requests)| requests);
    if requests.any(|request| request.port.is_none()) {
        let (methods, rule) = match verdict {
            sandbox::control::Verdict::Allow => (
                " and, in an app, its `default_methods`",
                "\"{*} <host>:<port>\"",
            ),
            sandbox::control::Verdict::Deny => ("", "<host>:<port>"),
        };
        outln!(
            "{}  a session launched by an older sbx names the host alone, and so does its rule, which \
             covers port 443{methods} — a request answered outside that needs `sbx net {verb} {rule}` \
             as well{}",
            pal.dim,
            pal.reset
        );
    }
    for why in undecided {
        diag::warn(&why);
    }
    if let Some(code) = code {
        return ExitCode::from(code);
    }
    if local {
        outln!(
            "{}  scoped to this project — other projects' sessions are untouched \
             (use --global to widen){}",
            pal.dim,
            pal.reset
        );
    }
    drain.exit_code()
}

/// The rules a drain saves into one table, and the requests they decide.
struct Save<'a> {
    /// The app whose `[network]` takes them, as in [`Launches::table`].
    table: Option<&'a str>,
    /// Each once, in the order the first of its requests was answered.
    rules: Vec<String>,
    answered: Vec<&'a (u32, Vec<DrainedRequest>)>,
}

impl<'a> Save<'a> {
    /// What a drain that `answered` those requests saves, table by table. `launches_of` a session
    /// says which table its rules go to and which app reads them ([`saved_rule`]). A rule that names
    /// every method of a destination stands for the one that names none.
    fn of(
        verdict: sandbox::control::Verdict,
        answered: &'a [(u32, Vec<DrainedRequest>)],
        launches_of: impl Fn(u32) -> &'a Launches,
    ) -> Vec<Save<'a>> {
        let mut saves: Vec<Save> = Vec::new();
        for given in answered {
            let launches = launches_of(given.0);
            let table = launches.table.as_deref();
            let reader = launches.app.as_deref().and_then(|name| {
                let mut layers = launches.layers()?;
                layers.apps.remove(name)
            });
            let at = saves.iter().position(|save| save.table == table);
            let at = at.unwrap_or_else(|| {
                saves.push(Save {
                    table,
                    rules: Vec::new(),
                    answered: Vec::new(),
                });
                saves.len() - 1
            });
            let save = &mut saves[at];
            save.answered.push(given);
            for request in &given.1 {
                let rule = saved_rule(verdict, request, reader.as_ref());
                if !save.rules.contains(&rule) {
                    save.rules.push(rule);
                }
            }
        }
        for save in &mut saves {
            let all = save.rules.clone();
            save.rules.retain(|rule| !all.contains(&every_method(rule)));
        }
        saves
    }
}

/// How many of `rules` a save wrote, and how many its file held already.
fn saved_and_held(rules: &[SavedRule]) -> (usize, usize) {
    let wrote = |rule: &&SavedRule| rule.outcome.wrote_anything();
    let saved = rules.iter().filter(wrote).count();
    (saved, rules.len() - saved)
}

/// The mode of the `[network]` a save wrote where its file had none of its own, said before what it
/// saved. Empty when it wrote none.
fn mode_set(rules: &[SavedRule]) -> String {
    let mode = rules.iter().find_map(|rule| match &rule.outcome {
        AddOutcome::Added { created_mode } => created_mode.as_deref(),
        AddOutcome::AlreadyPresent => None,
    });
    mode.map_or_else(String::new, |mode| {
        format!("set network mode `{mode}` and ")
    })
}

/// The report of a drain's save of `rules` to `target`, a file whose approval is renewed by a write
/// when it is `gated`.
fn saved_line(verb: &str, rules: &[SavedRule], target: &str, gated: bool) -> String {
    let (saved, held) = saved_and_held(rules);
    if saved == 0 && held > 0 {
        return format!("{held} {verb} rule(s) already in {target}, nothing written");
    }
    let mode = mode_set(rules);
    let mut line = format!("{mode}saved {saved} {verb} rule(s) to {target}");
    if gated {
        line.push_str(" (re-trusted)");
    }
    if held > 0 {
        line.push_str(&format!("; {held} already there"));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request on `host` as a session launched by an older sbx answers it: the host alone.
    fn named(host: &str) -> DrainedRequest {
        DrainedRequest {
            host: host.into(),
            port: None,
            method: None,
        }
    }

    /// A drain narrowed to an app answers nothing when the session registry cannot be read, and
    /// says so with a failure, rather than draining no session and reporting the app had nothing
    /// parked. Nor does one that saves, narrowed or not: the app each session runs says where its
    /// rules go. The same command against a registry that does not exist yet drains nothing and
    /// succeeds, which is what ties the failure to the registry rather than to the data directory.
    #[test]
    fn a_drain_that_needs_the_registry_refuses_an_unreadable_one() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _env = env_lock();
        let data = TmpDir::new();
        let _dir = EnvVar::set("SBX_DATA_DIR", data.path());
        // Two of the drains save to the global config, looked at before anything is drained.
        let config = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", config.path());
        assert!(
            crate::store::Layout::from_env().is_some(),
            "the data directory is one sbx accepts"
        );
        let argv = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
        let drains = [
            argv(&["--all", "-a", "demo"]),
            argv(&["--all", "--save", "-g", "-a", "demo"]),
            argv(&["--all", "--save", "-g"]),
        ];
        for args in &drains {
            assert!(
                net_pending_answer(sandbox::control::Verdict::Allow, args) == ExitCode::SUCCESS,
                "no registry yet is no sessions, and nothing to drain: {args:?}"
            );
        }
        std::fs::write(data.join("sessions"), b"not a directory").unwrap();
        for args in &drains {
            assert!(
                net_pending_answer(sandbox::control::Verdict::Allow, args) == ExitCode::FAILURE,
                "{args:?}"
            );
        }
    }

    /// `-a <app>` on `net pending`, with a session registry that cannot be read, reports the registry
    /// instead of an empty listing that would read as the app having nothing parked. Without the filter
    /// the registry only labels the listing, and the gather goes ahead.
    #[test]
    fn an_app_filter_the_registry_cannot_resolve_is_refused_by_net_pending() {
        use crate::testutil::TmpDir;
        let data = TmpDir::new();
        std::fs::write(data.join("sessions"), b"not a directory").unwrap();
        let why = collect_pending(data.path(), Some("demo"))
            .err()
            .expect("the app's sessions are not known");
        assert!(
            why.contains("cannot read the session registry") && why.contains("`demo`"),
            "{why}"
        );
        assert!(collect_pending(data.path(), None).is_ok());
    }

    /// `--app <name>` on an answer by id: a session the registry knows as another app is refused,
    /// one it does not know is given the benefit of the doubt, and an unreadable registry is that
    /// doubt only when nothing is saved. With `--save` the name picks the config the rule is
    /// written to, so the check that could not be made refuses before anything is answered.
    #[test]
    fn an_app_check_the_registry_cannot_make_refuses_only_a_save() {
        let unread = || Err("cannot read the session registry: Not a directory".to_string());
        assert!(app_assertion(Ok(Some("demo".into())), "1.1", "demo", true) == Ok(None));
        assert!(app_assertion(Ok(None), "1.1", "demo", true) == Ok(None));
        assert!(matches!(
            app_assertion(Ok(Some("other".into())), "1.1", "demo", false),
            Err((2, m)) if m.contains("`other`, not `demo`")
        ));
        assert!(matches!(
            app_assertion(unread(), "1.1", "demo", false),
            Ok(Some(why)) if why.contains("session registry")
        ));
        assert!(matches!(
            app_assertion(unread(), "1.1", "demo", true),
            Err((1, m)) if m.contains("session registry") && m.contains("nothing was answered")
        ));
    }

    /// The app name `--app` is given is typed, so both refusals that quote it write it out: a line
    /// break in it would otherwise start a line of its own on the terminal.
    #[test]
    fn the_app_name_an_answer_check_refuses_is_written_out() {
        let forged = "sbx: note: forged";
        let name = format!("odd\n{forged}");
        let unread = || Err("cannot read the session registry: Not a directory".to_string());
        let rows = [
            (
                "is a session of app",
                app_assertion(Ok(Some("demo".into())), "1.1", &name, false),
            ),
            (
                "nothing was answered",
                app_assertion(unread(), "1.1", &name, true),
            ),
        ];
        for (phrase, outcome) in rows {
            let Err((_, text)) = outcome else {
                panic!("{phrase}: {outcome:?}");
            };
            assert!(
                text.contains(phrase) && !text.lines().any(|l| l.starts_with(forged)),
                "{phrase}: {text}"
            );
        }
    }

    /// A `--local` save of an answer lands in the project the answered session runs in, and in the
    /// cwd only for a session the registry does not know. An unreadable registry leaves that
    /// project unknown, so the local save is refused instead of written into the cwd's project. It
    /// leaves the app unknown as well, which says whose rules take a global save, and that one is
    /// refused too.
    #[test]
    fn a_save_is_refused_when_the_registry_cannot_say_whose_session_was_answered() {
        use config::manage::Scope;
        let project = PathBuf::from("/home/u/agent-project");
        let cwd = Some(PathBuf::from("/home/u/elsewhere"));
        let me = std::process::id();
        let recorded = || {
            Ok(vec![
                session::Session::current(
                    project.clone(),
                    session::Kind::Run,
                    session::SessionRuntime::Project,
                )
                .expect("read this process's session identity"),
            ])
        };
        let unread = || Err("cannot read the session registry: Not a directory".to_string());

        assert_eq!(
            save_base(&recorded(), me, &Scope::Local, cwd.clone()),
            Ok(project.clone()),
            "the session's own project, not where the user stands"
        );
        assert_eq!(
            save_base(&recorded(), me + 1, &Scope::Local, cwd.clone()),
            Ok(PathBuf::from("/home/u/elsewhere")),
            "a session the registry does not know falls back to the cwd"
        );
        let refused = save_base(&unread(), me, &Scope::Local, cwd.clone())
            .expect_err("an unknown project is not the cwd's");
        assert!(
            refused.contains("session registry") && refused.contains(&me.to_string()),
            "{refused}"
        );
        let refused = save_base(&unread(), me, &Scope::Global, cwd)
            .expect_err("an unknown app may have rules of its own");
        assert!(
            refused.contains("session registry") && refused.contains("-a <app>"),
            "{refused}"
        );
    }

    /// The `watch` frame names a session reached that did not answer in full, under its own header,
    /// and does not say nothing is parked while one is: left out, it read like a session with
    /// nothing parked. With nothing listed, the answer hints, which name ids to answer, are not
    /// shown either.
    #[test]
    fn the_watch_frame_names_a_session_that_did_not_answer() {
        use sandbox::control::{PendingRow, SessionPending};
        let p = style::Palette::plain();
        let unread = || {
            vec![(
                5151u32,
                std::io::Error::from(std::io::ErrorKind::ConnectionReset),
            )]
        };
        let context = vec![(
            5151u32,
            PathBuf::from("/home/u/other"),
            "app:demo-tool".to_string(),
        )];

        for app in [None, Some("demo-tool")] {
            let alone = render_pending(&[], &unread(), &context, app, &p);
            assert!(
                alone.contains("session 5151 [app:demo-tool] /home/u/other"),
                "{app:?}: under its own header:\n{alone}"
            );
            assert!(
                alone.contains("did not answer in full")
                    && alone.contains("what it has parked is not in this frame"),
                "{app:?}: named, with what is missing:\n{alone}"
            );
            assert!(!alone.contains("none"), "{app:?}: no empty claim:\n{alone}");
            assert!(
                !alone.contains("answer:"),
                "{app:?}: nothing to answer:\n{alone}"
            );
        }

        let parked = [SessionPending {
            pid: 4242,
            incarnation: None,
            rows: vec![PendingRow {
                seq: 1,
                host: "api.example.com".into(),
                port: 443,
                method: None,
                path: "/v1".into(),
                waiting_secs: 3,
                gave_up: false,
            }],
        }];
        let both = render_pending(&parked, &unread(), &context, None, &p);
        assert!(both.contains("api.example.com:443/v1"), "{both}");
        assert!(both.contains("did not answer in full"), "{both}");
        assert!(
            both.contains("answer:"),
            "the hints follow a listed request:\n{both}"
        );
    }

    #[test]
    fn render_pending_groups_requests_under_a_session_header() {
        use sandbox::control::{PendingRow, SessionPending};
        let p = style::Palette::plain();

        // Empty → the "none" line with the how-it-arrives hint.
        assert!(render_pending(&[], &[], &[], None, &p).contains("none"));
        // An empty listing under an `--app` filter names the app (not "nothing anywhere").
        let scoped = render_pending(&[], &[], &[], Some("demo-app"), &p);
        assert!(
            scoped.contains("none for app `demo-app`"),
            "the empty filtered listing must name the app:\n{scoped}"
        );

        let row = |seq, host: &str, path: &str, waiting| PendingRow {
            seq,
            host: host.into(),
            port: 443,
            method: Some("GET".into()),
            path: path.into(),
            waiting_secs: waiting,
            gave_up: false,
        };
        let sessions = [
            SessionPending {
                pid: 12345,
                incarnation: Some(9_657_137),
                rows: vec![
                    row(1, "api.example.com", "/v1/x", 12),
                    // A retry of the SAME request: it must collapse onto the lowest-seq line as
                    // `×2` with the *largest* wait, not show as its own row.
                    row(4, "api.example.com", "/v1/x", 5),
                    // Another verb on that URL is another decision, on a line of its own.
                    PendingRow {
                        method: Some("DELETE".into()),
                        ..row(5, "api.example.com", "/v1/x", 2)
                    },
                ],
            },
            SessionPending {
                pid: 67890,
                incarnation: None,
                rows: vec![row(1, "files.example.org", "/dl", 3)],
            },
        ];
        // Only the first session is in the registry context, so the two render differently.
        let context = vec![(
            12345u32,
            std::path::PathBuf::from("/home/u/proj"),
            "app:demo".to_string(),
        )];

        let out = render_pending(&sessions, &[], &context, None, &p);
        // The collapsed destination: the lowest-seq id, the target, `×2`, and the largest wait.
        // The id carries its session's incarnation, because that is the form an operator copies
        // and the form the answer path refuses to apply to a later session holding that pid.
        assert!(
            out.contains("12345.1@9657137")
                && out.contains("GET api.example.com:443/v1/x  (×2, waiting 12s)"),
            "{out}"
        );
        assert!(
            out.contains("12345.5@9657137  DELETE api.example.com:443/v1/x  (waiting 2s)"),
            "{out}"
        );
        // The other session reports no incarnation (an `sbx` predating the field), and its id is
        // rendered untagged rather than with an empty tag — both shapes live in one listing.
        assert!(
            out.contains("67890.1 ") || out.contains("67890.1\n"),
            "an untagged id keeps its old shape: {out}"
        );
        // The retry collapsed — its higher seq is not a line of its own.
        assert!(!out.contains("12345.4"), "{out}");
        // A lone request carries no `×N` prefix.
        assert!(
            out.contains("67890.1")
                && out.contains("files.example.org:443/dl")
                && out.contains("(waiting 3s)"),
            "{out}"
        );
        // The registered session shows its label + project; the other is flagged — so two sessions
        // are told apart (the literal multi-session ask).
        assert!(
            out.contains("session 12345 [app:demo] /home/u/proj"),
            "{out}"
        );
        assert!(out.contains("session 67890 (unregistered)"), "{out}");
        assert!(out.contains("sbx net pending allow <id>"), "{out}");
        // The footer also advertises the bulk drain.
        assert!(out.contains("sbx net pending allow|deny --all"), "{out}");
        assert!(!out.contains("gave up"), "{out}");
    }

    /// A line says how many of its requests no program waits for any more, and the listing then
    /// says what that means, once.
    #[test]
    fn a_request_no_program_waits_for_any_more_says_so_on_its_line() {
        use sandbox::control::{PendingRow, SessionPending};
        let row = |seq, path: &str, gave_up| PendingRow {
            seq,
            host: "api.test".into(),
            port: 443,
            method: Some("POST".into()),
            path: path.into(),
            waiting_secs: 9,
            gave_up,
        };
        let sessions = [SessionPending {
            pid: 42,
            incarnation: None,
            rows: vec![
                row(1, "/some", true),
                row(2, "/some", false),
                row(3, "/some", true),
                row(4, "/alone", true),
                row(5, "/all", true),
                row(6, "/all", true),
                row(7, "/none", false),
            ],
        }];
        let out = render_pending(&sessions, &[], &[], None, &style::Palette::plain());
        for line in [
            "POST api.test:443/some  (×3, waiting 9s, 2 gave up)",
            "POST api.test:443/alone  (waiting 9s, gave up)",
            "POST api.test:443/all  (×2, waiting 9s, gave up)",
            "POST api.test:443/none  (waiting 9s)",
        ] {
            assert!(out.contains(line), "{line}:\n{out}");
        }
        assert_eq!(
            out.matches("so allowing it sends nothing").count(),
            1,
            "{out}"
        );
    }

    /// A reachable session with nothing parked contributes no line at all. The session header means
    /// "the requests below belong to this agent", so a bare one under `pending egress requests:`
    /// claims a queue the session does not have. Every reachable control socket answers the listing
    /// query — the control plane runs under every filtering posture, not only `ask` — so an idle
    /// session beside a busy one is the ordinary multi-session case, not a corner.
    #[test]
    fn render_pending_leaves_out_a_session_that_has_nothing_parked() {
        use sandbox::control::{PendingRow, SessionPending};
        let p = style::Palette::plain();

        let sessions = [
            // Reachable, registered, and empty: it answered the query with no rows.
            SessionPending {
                pid: 4242,
                incarnation: None,
                rows: Vec::new(),
            },
            SessionPending {
                pid: 4243,
                incarnation: None,
                rows: vec![PendingRow {
                    seq: 1,
                    host: "api.example.com".into(),
                    port: 443,
                    method: None,
                    path: "/v1/x".into(),
                    waiting_secs: 12,
                    gave_up: false,
                }],
            },
        ];
        let context = vec![
            (
                4242u32,
                std::path::PathBuf::from("/home/u/other-proj"),
                "app:builder".to_string(),
            ),
            (
                4243u32,
                std::path::PathBuf::from("/home/u/proj"),
                "app:agent".to_string(),
            ),
        ];

        let out = render_pending(&sessions, &[], &context, None, &p);
        assert!(
            !out.contains("session 4242"),
            "a session with nothing parked must not get a header:\n{out}"
        );
        // The session that does hold a request still reads exactly as before.
        assert!(
            out.contains("session 4243 [app:agent] /home/u/proj")
                && out.contains("4243.1")
                && out.contains("api.example.com:443/v1/x"),
            "{out}"
        );
    }

    #[test]
    fn parse_watch_args_defaults_and_overrides() {
        let osv = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();

        // No flags → the 2s default, no app scope.
        let d = parse_watch_args(&[]).expect("bare watch parses");
        assert_eq!(d.interval, Duration::from_secs(2));
        assert!(d.app.is_none());

        // `-i` / `--interval` set the refresh; `-a` / `--app` set the scope; both spellings work.
        let a = parse_watch_args(&osv(&["-i", "5", "-a", "demo-app"])).unwrap();
        assert_eq!(a.interval, Duration::from_secs(5));
        assert_eq!(a.app.as_deref(), Some("demo-app"));
        let b = parse_watch_args(&osv(&["--interval", "10", "--app", "demo-tool"])).unwrap();
        assert_eq!(b.interval, Duration::from_secs(10));
        assert_eq!(b.app.as_deref(), Some("demo-tool"));
    }

    #[test]
    fn parse_watch_args_rejects_bad_input() {
        let osv = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();

        // A zero interval would busy-loop — refused, not silently clamped.
        assert!(parse_watch_args(&osv(&["-i", "0"])).is_err());
        // A non-numeric interval is an error naming the offending value.
        assert!(
            parse_watch_args(&osv(&["-i", "soon"]))
                .unwrap_err()
                .contains("soon")
        );
        // A flag missing its value is an error, not a panic.
        assert!(parse_watch_args(&osv(&["-i"])).is_err());
        assert!(parse_watch_args(&osv(&["--app"])).is_err());
        // An unknown flag, a surplus word and a token that is not UTF-8 are each named on the
        // refusal's first line, the verb's usage under it.
        use std::os::unix::ffi::OsStrExt as _;
        for (token, named) in [
            (OsString::from("--json"), r#""--json""#),
            (OsString::from("bogus"), r#""bogus""#),
            (
                std::ffi::OsStr::from_bytes(b"\xff").to_os_string(),
                r#""\xFF""#,
            ),
        ] {
            let said = parse_watch_args(&[token]).unwrap_err();
            let mut lines = said.lines();
            assert!(lines.next().is_some_and(|l| l.contains(named)), "{said}");
            assert!(
                lines
                    .next()
                    .is_some_and(|l| l.starts_with("sbx: usage: sbx net pending watch")),
                "{said}"
            );
        }
    }

    /// The rule a save writes decides what the rule a session remembers decides: the request that
    /// was answered, on its port, whatever the spelling of its host, and nothing sent in the clear.
    #[test]
    fn a_saved_rule_decides_what_the_session_would_remember() {
        use crate::allowlist::{Decision, DefaultAction, EgressPolicy, classify, host_port_rule};
        for verdict in [
            sandbox::control::Verdict::Allow,
            sandbox::control::Verdict::Deny,
        ] {
            let under = |rule| {
                let (allow, deny) = match verdict {
                    sandbox::control::Verdict::Allow => (vec![rule], vec![]),
                    sandbox::control::Verdict::Deny => (vec![], vec![rule]),
                };
                EgressPolicy::new(allow, deny).with_default(DefaultAction::Ask)
            };
            for (host, port, text) in [
                ("api.test", 443, "api.test"),
                ("api.test", 80, "api.test:80"),
                ("api.test", 8443, "api.test:8443"),
                ("2001:db8::1", 443, "[2001:db8::1]"),
                ("2001:db8::1", 8443, "[2001:db8::1]:8443"),
                ("h_t.test", 443, r"re:^https://h_t\.test/"),
                ("h_t.test", 8443, r"re:^https://h_t\.test:8443/"),
            ] {
                let request = DrainedRequest {
                    host: host.into(),
                    port: Some(port),
                    method: Some("POST".into()),
                };
                let saved = saved_rule(verdict, &request, None);
                assert_eq!(saved, text);
                let saved = under(classify(&saved).expect("the rule is one a config takes"));
                let remembered = under(host_port_rule(host, port));
                for asked in [443, 80, 8443] {
                    let decided = |policy: &EgressPolicy| {
                        let decision = policy.explain(host, asked, "/v1", "POST");
                        !matches!(decision, Decision::Ask)
                    };
                    assert_eq!(decided(&remembered), asked == port, "{text} on {asked}");
                    assert_eq!(decided(&saved), decided(&remembered), "{text} on {asked}");
                    assert!(
                        !matches!(
                            saved.explain_clear(host, asked, "/v1", "POST"),
                            Decision::AllowedBy(_)
                        ),
                        "{text} opens {asked} in the clear"
                    );
                }
            }
            assert_eq!(saved_rule(verdict, &named("api.test"), None), "api.test");
        }
    }

    #[test]
    fn a_by_id_save_persists_the_port_the_stand_in_session_parked_the_request_on() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        // What is at stake is the `--save` call site, not the mapping above: the answer reply names
        // the host and nothing else, so the port has to be read off the parked row (`LIST`)
        // *before* the answer clears it from the queue. This drives the whole verb —
        // `net pending allow <id> --save --global` — against a stand-in session parking one request
        // on 8443, and asserts on the rule the global config ends up carrying.
        let _lock = env_lock();
        let data = TmpDir::new();
        let config_home = TmpDir::new();
        let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
        let _config_var = EnvVar::set("XDG_CONFIG_HOME", config_home.path());

        let pid = 424_242u32; // no live session: the socket is the whole session, as far as sbx sees
        let egress = data.path().join("egress");
        std::fs::create_dir_all(&egress).expect("create the control directory");
        let socket = egress.join(format!("control-{pid}.sock"));
        let listener = UnixListener::bind(&socket).expect("bind the stand-in control socket");

        // The stand-in serves one command per connection and returns once the answer lands, so it
        // ends whether or not the reader asked for the listing first.
        let session = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("accept a control connection");
                let mut cmd = String::new();
                BufReader::new(&stream)
                    .read_line(&mut cmd)
                    .expect("read the command");
                let cmd = cmd.trim_end().to_string();
                if cmd == "LIST" {
                    (&stream)
                        .write_all(
                            b"pending seq=1 port=8443 waiting=3 host=api.test path=/v1/x\nok\n",
                        )
                        .expect("write the pending row");
                    continue;
                }
                let reply: &[u8] = if cmd.starts_with("ALLOW ") {
                    b"ok host=api.test count=1\n"
                } else {
                    b"err bad-request\n"
                };
                (&stream).write_all(reply).expect("write the reply");
                return cmd;
            }
            String::new()
        });

        let _code = net_pending_answer(
            sandbox::control::Verdict::Allow,
            &[
                OsString::from(format!("{pid}.1")),
                OsString::from("--save"),
                OsString::from("--global"),
            ],
        );
        // Unblock a stand-in still waiting on `accept` (the answer never reached it), so a failure
        // reports itself instead of hanging the suite.
        if let Ok(poke) = std::os::unix::net::UnixStream::connect(&socket) {
            let _ = (&poke).write_all(b"QUIT\n");
        }
        let answered = session.join().expect("the stand-in session thread");
        assert_eq!(answered, "ALLOW 1", "the request must have been answered");

        let global = std::fs::read_to_string(config_home.path().join("sbx").join("sbx.toml"))
            .expect("`--save --global` must have written the global config");
        assert!(
            global.contains("\"api.test:8443\""),
            "the saved rule must carry the port the request was answered on, or it cannot match \
             that request next launch:\n{global}"
        );
    }

    /// A drain that a session's proxy did not confirm exits 2, so a script does not go on as if the
    /// `--session` rules decided its requests there.
    #[test]
    fn a_drain_whose_session_did_not_confirm_its_rules_exits_2() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_var = EnvVar::set("SBX_DATA_DIR", data.path());
        let pid = 424_243u32;
        let egress = data.path().join("egress");
        std::fs::create_dir_all(&egress).expect("create the control directory");
        let socket = egress.join(format!("control-{pid}.sock"));
        let listener = UnixListener::bind(&socket).expect("bind the stand-in control socket");
        let session = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept the drain");
            let mut cmd = String::new();
            BufReader::new(&stream)
                .read_line(&mut cmd)
                .expect("read the command");
            let reply = format!("{}\n", sandbox::control::UNCONFIRMED);
            (&stream)
                .write_all(reply.as_bytes())
                .expect("write the reply");
            cmd.trim_end().to_string()
        });

        let code = net_pending_answer(
            sandbox::control::Verdict::Deny,
            &[OsString::from("--all"), OsString::from("--session")],
        );
        // Unblock a stand-in still waiting on `accept` (the drain never reached it), so a failure
        // reports itself instead of hanging the suite.
        if let Ok(poke) = std::os::unix::net::UnixStream::connect(&socket) {
            let _ = (&poke).write_all(b"QUIT\n");
        }
        let drained = session.join().expect("the stand-in session thread");
        assert_eq!(drained, "DENY * session");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    /// The answer by id reads in the verdict's past tense, a deny's included, and says what it did:
    /// how many requests it woke, whether it was remembered, and a request gone before its
    /// `--session` rule was confirmed.
    #[test]
    fn render_answer_says_what_the_answer_did() {
        use sandbox::control::Verdict;
        assert_eq!(
            render_answer(Verdict::Deny, "api.test", 1, "7.3@9", None),
            "denied api.test for 7.3@9\n"
        );
        assert_eq!(
            render_answer(Verdict::Allow, "api.test", 3, "7.3@9", Some(Held::Session)),
            "allowed api.test (×3) for 7.3@9 (remembered for this session)\n"
        );
        let hour = crate::sandbox::given::tests::HOUR;
        assert_eq!(
            render_answer(Verdict::Allow, "api.test", 1, "7.3@9", Some(hour)),
            "allowed api.test for 7.3@9 (remembered for 1h00m)\n"
        );
        assert_eq!(
            render_answer(Verdict::Deny, "api.test", 0, "7.3@9", Some(hour)),
            "denied api.test for 1h00m; 7.3@9 itself was no longer waiting (it timed out, or \
             another answer came first)\n"
        );
        assert_eq!(
            render_answer(Verdict::Deny, "api.test", 0, "7.3@9", Some(Held::Session)),
            "denied api.test for this session; 7.3@9 itself was no longer waiting (it timed out, \
             or another answer came first)\n"
        );
    }

    /// A session whose proxy did not confirm the `--session` rules answered nothing, so a drain
    /// that reached only it must not read as "nothing parked": it names the session and says the
    /// command can be run again.
    #[test]
    fn render_drain_names_a_session_that_did_not_confirm_its_rules() {
        let p = style::Palette::plain();
        let out = render_drain(
            "allowed",
            true,
            None,
            &Drain {
                unconfirmed: vec![4242],
                ..Drain::default()
            },
            &[],
            &p,
        );
        assert!(
            !out.contains("no pending requests")
                && out.contains("4242")
                && out.contains("did not confirm")
                && out.contains("run the command again"),
            "an unconfirmed drain must name the session and the retry, not claim emptiness:\n{out}"
        );
    }

    #[test]
    fn render_drain_reports_each_session_and_a_total() {
        let p = style::Palette::plain();

        // Empty drain → the "nothing parked" line, no total.
        assert!(
            render_drain("allowed", false, None, &Drain::default(), &[], &p)
                .contains("no pending requests")
        );
        // An empty drain under an `--app` filter names the app (not "nothing anywhere").
        let scoped = render_drain(
            "allowed",
            false,
            Some("demo-app"),
            &Drain::default(),
            &[],
            &p,
        );
        assert!(
            scoped.contains("for app `demo-app`"),
            "the empty filtered drain must name the app:\n{scoped}"
        );

        // An empty drain whose only sessions are too old to understand `--all` does NOT say "nothing
        // parked" — it names the older sessions and points at relaunching.
        let old = render_drain(
            "allowed",
            false,
            None,
            &Drain {
                unsupported: vec![99999],
                ..Drain::default()
            },
            &[],
            &p,
        );
        assert!(
            !old.contains("no pending requests")
                && old.contains("99999")
                && old.contains("older sbx")
                && old.contains("relaunch the agent"),
            "an unsupported-only drain must name the older session and the fix, not claim emptiness:\n{old}"
        );

        let answered = Drain {
            answered: vec![
                (
                    12345u32,
                    vec![named("api.example.com"), named("cdn.example.com")],
                ),
                (67890u32, vec![named("files.example.org")]),
            ],
            ..Drain::default()
        };
        // Only the first session is registered, so the two headers render differently.
        let context = vec![(
            12345u32,
            std::path::PathBuf::from("/home/u/proj"),
            "app:demo".to_string(),
        )];

        let out = render_drain("allowed", true, None, &answered, &context, &p);
        // The total counts every answered host across every session.
        assert!(out.contains("allowed 3 parked request(s)"), "{out}");
        // Each session is named (the cross-agent grant made visible), and each host listed.
        assert!(
            out.contains("session 12345 [app:demo] /home/u/proj"),
            "{out}"
        );
        assert!(
            out.contains("api.example.com") && out.contains("cdn.example.com"),
            "{out}"
        );
        assert!(out.contains("session 67890 (unregistered)"), "{out}");
        assert!(out.contains("files.example.org"), "{out}");
        // `--session` adds the remembered-for-each note.
        assert!(out.contains("remembered for each session"), "{out}");

        // Without `--session`, no remembered note; "denied" past tense for a deny drain.
        let out = render_drain("denied", false, None, &answered, &context, &p);
        assert!(out.contains("denied 3 parked request(s)"), "{out}");
        assert!(!out.contains("remembered for each session"), "{out}");

        // Duplication collapse: a session that retried one destination many times must list that
        // host ONCE with a ×count, not once per request.
        let mut hosts = vec![named("ziglang.org"); 20];
        hosts.push(named("downloads.example.com"));
        let bursty = Drain {
            answered: vec![(285706u32, hosts)],
            ..Drain::default()
        };
        let out = render_drain("allowed", false, None, &bursty, &[], &p);
        // Without the folding, the host would be listed once per request.
        assert_eq!(
            out.matches("ziglang.org").count(),
            1,
            "a repeated host must be listed once, not once per request:\n{out}"
        );
        assert!(
            out.contains("×20"),
            "the collapsed host must carry its occurrence count:\n{out}"
        );
        // The header still counts every request (21), and the singleton host gets no ×1 noise.
        assert!(out.contains("allowed 21 parked request(s)"), "{out}");
        assert!(
            out.contains("downloads.example.com") && !out.contains("×1"),
            "a single-request host must not get a ×1 suffix:\n{out}"
        );
    }

    /// The empty `--all --save` drain must name every filter that could have emptied it. `--local`
    /// is the *default* scope, so a lone `-a <app>` composes with it rather than replacing it: a
    /// note that named only the project would state this project has nothing parked while another
    /// app in the same project holds parked requests, and an operator reading a true-sounding
    /// sentence stops looking.
    #[test]
    fn the_empty_drain_note_names_the_app_filter_beside_the_default_project_scope() {
        // The default scope plus `-a`: both filters were active, so both are named.
        let both = drain_scope_note(true, Some("agent"));
        assert!(
            both.contains("agent") && both.contains("this project"),
            "both active filters must be named: {both:?}"
        );
        // The three single-scope spellings still say exactly what they scoped to.
        assert_eq!(drain_scope_note(true, None), "for this project");
        assert_eq!(drain_scope_note(false, Some("agent")), "for app `agent`");
        let any = drain_scope_note(false, None);
        assert_eq!(any, "across any ask-mode session");
    }

    #[test]
    fn collapse_hosts_folds_repeats_in_first_seen_order_and_preserves_the_total() {
        let hosts = vec![
            named("a.test"),
            named("b.test"),
            named("a.test"),
            named("a.test"),
        ];
        let folded = collapse_hosts(&hosts);
        // First-seen order, each host once, with its count.
        assert_eq!(folded, vec![("a.test", 3), ("b.test", 1)]);
        // The counts sum back to the request total — the invariant the drain header relies on.
        assert_eq!(folded.iter().map(|(_, n)| n).sum::<usize>(), hosts.len());
    }
}

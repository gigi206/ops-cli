//! `sbx net logs` — the egress decisions a session recorded, and the traffic captured with them.
//!
//! The view model every function here branches on ([`LogView`]), the argument parser, the reader
//! and its filters, the one-shot render, the `--follow` stream, the per-event line, the
//! captured-traffic block and both JSON emitters. Events and captures are one file because they
//! interleave inside [`render_logs`] and [`net_logs_follow`] rather than layering.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::{diag, sandbox, style};
use crate::{
    egress_dir_or_fail, format_log_time, interval_seconds, pending_session_context,
    session_pids_for_app,
};

use super::{write_session_header, write_session_header_line};

/// The parsed `sbx net logs` display options.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct LogView {
    json: bool,
    app: Option<String>,
    host: Option<String>,
    verdict: Option<sandbox::control::LogVerdict>,
    limit: Option<usize>,
    with_query: bool,
    /// `--with-status`: show the captured upstream HTTP status (200/404/…) — for completed L7
    /// requests only; blank/absent for an L4 splice, a refusal, or an error.
    with_status: bool,
    /// `--follow`: after the initial listing, keep polling and append new events (a `tail -f`).
    follow: bool,
    /// The `--follow` poll interval in seconds (`-i`), default 1. Ignored without `--follow`.
    interval_secs: u64,
    /// `--all`: also show refusals a `mute` (`dontaudit`) rule suppressed from the default view —
    /// tagged `muted`. They live in a separate ring and are still counted in `sbx net stats`; the
    /// default view omits them.
    all: bool,
    /// `--with-headers`: show each exchange's request and response heads, when the session captured
    /// them (`[network] capture`).
    with_headers: bool,
    /// `--with-body`: show the captured bodies too — implies `--with-headers`, since a body without
    /// its head names nothing.
    with_body: bool,
}

impl LogView {
    /// Whether this view needs the captured traffic — the single predicate the reader and the
    /// renderer branch on, so the two can never disagree about whether to ask for it.
    fn wants_capture(&self) -> bool {
        self.with_headers || self.with_body
    }

    /// What a follow asks a session to send again once it arrives after the event, past the
    /// amendment cursor `cursor`: everything under `--with-status`, `--with-headers` or
    /// `--with-body`, and otherwise only what every view shows, a secret seen crossing the tunnel
    /// and the program that held the connection. A completion this view does not show would repeat
    /// the line unchanged.
    fn amended_past(&self, cursor: u64) -> sandbox::control::Amended {
        match self.with_status || self.wants_capture() {
            true => sandbox::control::Amended::Any(cursor),
            false => sandbox::control::Amended::Noted(cursor),
        }
    }
}

/// The `--verdict` values, as the flag's own messages spell them. Derived from the verdict set so
/// a new one is offered the moment it is accepted, instead of being a filter nobody can find.
fn verdict_choices() -> String {
    sandbox::control::LogVerdict::TOKENS.join("|")
}

/// Parse `sbx net logs [-a|--app <name>] [--host <h>] [--verdict <v>]
/// [-n <N>] [--with-query] [--with-status] [--follow] [-i|--interval <secs>] [--json]`. Pure (no
/// I/O), so every reject path is unit-testable — a missing value, an unknown verdict, a non-numeric
/// count or interval, a zero interval, or an unknown flag is an error.
fn parse_log_args(args: &[OsString]) -> Result<LogView, String> {
    let mut v = LogView {
        interval_secs: 1,
        ..LogView::default()
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--json") => v.json = true,
            Some("--all") => v.all = true,
            Some("--with-query") => v.with_query = true,
            Some("--with-status") => v.with_status = true,
            Some("--with-headers") => v.with_headers = true,
            // A body is unreadable without the head that names it, so `--with-body` turns both on.
            Some("--with-body") => {
                v.with_body = true;
                v.with_headers = true;
            }
            Some("--follow") | Some("-f") => v.follow = true,
            Some("-i") | Some("--interval") => v.interval_secs = interval_seconds(it.next())?,
            Some("-a") | Some("--app") => {
                v.app =
                    Some(crate::cli::option_text(it.next(), "--app", "an app name")?.to_string());
            }
            Some("--host") => {
                v.host =
                    Some(crate::cli::option_text(it.next(), "--host", "a hostname")?.to_string());
            }
            Some("--verdict") => {
                let val = it
                    .next()
                    .ok_or_else(|| format!("`--verdict` needs one of {}", verdict_choices()))?;
                let parsed = val
                    .to_str()
                    .and_then(sandbox::control::LogVerdict::parse)
                    .ok_or_else(|| {
                        format!(
                            "invalid verdict `{}` — expected {}",
                            crate::diag::visible(&val.to_string_lossy()),
                            verdict_choices()
                        )
                    })?;
                v.verdict = Some(parsed);
            }
            Some("-n") => {
                let val = it.next().ok_or("`-n` needs a count")?;
                let n: usize = val.to_str().and_then(|s| s.parse().ok()).ok_or_else(|| {
                    format!(
                        "invalid count `{}` — expected a whole number",
                        crate::diag::visible(&val.to_string_lossy())
                    )
                })?;
                v.limit = Some(n);
            }
            _ => return Err(crate::cli::unexpected_argument(a, &["net", "logs"])),
        }
    }
    Ok(v)
}

/// Query the live control sockets for each session's recent egress events, scoped to one app's
/// session(s) when `app` is set, and pair them with their registry context. The read-only gather
/// step behind `sbx net logs` — the log's analogue of `pending::collect_pending`, private to that
/// sibling and so named rather than linked. No launch / nix / network.
///
/// The muted (`dontaudit`) ring is always folded in, whatever the view shows: a session keeps its
/// muted refusals in a *separate* ring that shares one sequence counter with the main one, so the
/// default view's sequence numbers have a hole at every muted event — and [`snapshot_evicted`] reads
/// the retained window's first sequence number as the count of what fell off. Asking for the merged
/// view is what makes that sequence contiguous again. What the reader sees is decided in
/// [`filtered_log_events`], which drops the muted events unless `--all` asked for them.
///
/// `follow` names the `--follow` reader this listing seeds, `None` for the one-shot listing. `Err`
/// is the line to print when `app` is set and the registry cannot say which sessions run it: an
/// empty listing would claim the app logged nothing.
fn collect_logs(
    data_dir: &Path,
    app: Option<&str>,
    with_capture: bool,
    follow: Option<sandbox::control::Follow>,
) -> Result<super::Gathered<sandbox::control::SessionLog>, String> {
    let app_pids = app
        .map(|name| session_pids_for_app(data_dir, name))
        .transpose()?;
    let mut swept = sandbox::control::log_all(data_dir, true, with_capture, follow);
    if let Some(pids) = app_pids {
        swept.read.retain(|s| pids.contains(&s.pid));
        swept.unread.retain(|(pid, _)| pids.contains(pid));
    }
    let context = pending_session_context(data_dir);
    Ok((swept, context))
}

/// Whether one event passes the ongoing `--host`/`--verdict` filters (the `-n` limit is separate —
/// it caps the initial listing, and the first read of a session that listing could not read, not
/// the followed stream). Shared by the one-shot listing and the
/// `--follow` stream so a filter behaves identically in both. A host matches whatever its case, as
/// a DNS name does.
fn event_passes_filters(e: &sandbox::control::LogEvent, view: &LogView) -> bool {
    view.host
        .as_deref()
        .is_none_or(|h| e.host.eq_ignore_ascii_case(h))
        && view.verdict.is_none_or(|v| e.verdict == v)
}

/// The events of one session that pass the `--host`/`--verdict` filters, then the `-n` limit (the
/// most recent N, since the ring is oldest-first). Borrowed, so the render/JSON share one filter.
///
/// This is also where a muted (`dontaudit`) refusal is suppressed. [`collect_logs`] asks every
/// session for its muted ring as well — the eviction count is only derivable from the two merged —
/// so the gate that keeps those events out of the default view lives here, on the one path the
/// listing and the `--follow` seed both render through.
fn filtered_log_events<'a>(
    events: &'a [sandbox::control::LogEvent],
    view: &LogView,
) -> Vec<&'a sandbox::control::LogEvent> {
    let mut out: Vec<&sandbox::control::LogEvent> = events
        .iter()
        .filter(|e| (view.all || !e.muted) && event_passes_filters(e, view))
        .collect();
    if let Some(n) = view.limit
        && out.len() > n
    {
        out = out.split_off(out.len() - n);
    }
    out
}

/// The path as displayed: the query string is dropped by default (a token can ride in a query, and
/// the terminal scrollback is itself "at rest"), kept only under `--with-query` — where it is
/// already secret-redacted, since the proxy masks configured needles before the event enters the ring.
fn display_log_path(path: &str, with_query: bool) -> &str {
    if with_query {
        path
    } else {
        path.split('?').next().unwrap_or(path)
    }
}

/// How many of a session's oldest events fell off the ring before the retained window. Sequence
/// numbers start at 1, so the oldest retained event's `seq - 1` is the evicted count — surfaced (not
/// silently truncated) even for the one-shot listing, distinct from any `-n`/`--host`/`--verdict` the
/// user applied. Computed from the **unfiltered** snapshot.
///
/// That arithmetic only holds while the window is contiguous, which is why [`collect_logs`] always
/// asks for the muted ring: muted refusals are numbered from the same counter but kept in a ring of
/// their own, so on the default view every muted event left a hole that read here as an event
/// evicted. A session with a single `mute` rule and a chatty muted host was told it had lost
/// hundreds of events it still had. Counted over the merged rings the number is what it claims to
/// be: how many events the session recorded before the oldest one it still holds.
fn snapshot_evicted(snapshot: &sandbox::control::LogSnapshot) -> u64 {
    snapshot
        .events
        .first()
        .map(|e| e.seq.saturating_sub(1))
        .unwrap_or(0)
}

/// `sbx net logs [-a|--app <name>] [--host <h>] [--verdict …] [-n <N>] [--with-query] [--json]`:
/// the live egress event log — a chronological, per-session record of every egress decision the
/// proxy made, read from the same control sockets `sbx net pending` uses. Live-only: it shows a
/// running session's egress; a finished session's, when `[observe] record` kept it, is read through
/// `sbx logs <id>`. No launch / nix / network.
pub(super) fn net_logs(args: &[OsString]) -> ExitCode {
    let view = match parse_log_args(args) {
        Ok(v) => v,
        Err(e) => {
            diag::error(&format!("sbx: net logs: {e}"));
            return ExitCode::from(2);
        }
    };
    let data_dir = match egress_dir_or_fail() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    if view.follow {
        return net_logs_follow(&data_dir, &view, &pal);
    }

    let (swept, context) =
        match collect_logs(&data_dir, view.app.as_deref(), view.wants_capture(), None) {
            Ok(collected) => collected,
            Err(message) => {
                diag::error(&message);
                return ExitCode::FAILURE;
            }
        };
    let sessions = swept.read;
    warn_unanswered_logs(&swept.unread);
    let listed = if swept.unread.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };

    if view.json {
        let ctx_of = |pid: u32| context.iter().find(|(p, _, _)| *p == pid);
        let rows: Vec<_> = sessions
            .iter()
            .flat_map(|s| {
                let ctx = ctx_of(s.pid);
                let project = ctx.map(|(_, p, _)| p.display().to_string());
                let label = ctx.map(|(_, _, l)| l.clone());
                // Capture `view` by reference (it is used again below), the owned project/label by move.
                let view = &view;
                filtered_log_events(&s.snapshot.events, view)
                    .into_iter()
                    .map(move |e| {
                        let cap = capture_of(&s.snapshot, e.seq, view);
                        log_event_json(e, s.pid, project.as_deref(), label.as_deref(), view, cap)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        // Per-session ring-eviction counts (only where >0) — the overflow surfaced, not silent.
        let evicted: Vec<_> = sessions
            .iter()
            .filter_map(|s| {
                let n = snapshot_evicted(&s.snapshot);
                (n > 0).then(|| serde_json::json!({ "pid": s.pid, "count": n }))
            })
            .collect();
        crate::cli::print_document(&format!(
            "{}\n",
            serde_json::json!({ "logs": rows, "evicted": evicted })
        ));
        warn_evicted_captures(&sessions, &view);
        return listed;
    }

    // "Nothing to show" is a claim about every session in reach, so it is not made while one of
    // them did not answer; the warnings above say which.
    let nothing = sessions
        .iter()
        .all(|s| filtered_log_events(&s.snapshot.events, &view).is_empty());
    if nothing && listed != ExitCode::SUCCESS {
        return listed;
    }
    crate::cli::print_document(&render_logs(&sessions, &context, &view, &pal, true));
    listed
}

/// Name each session `sbx net logs` reached and did not get its whole answer from, so its events
/// are not read as absent.
fn warn_unanswered_logs(unread: &[(u32, std::io::Error)]) {
    for (pid, e) in unread {
        crate::cli::warn_unanswered("net logs", *pid, e, "its events are not shown");
    }
}

/// `sbx net logs --follow`: after seeding with the current listing, poll each reachable session on
/// the interval and **append** the events past a per-session seq cursor — a `tail -f` for egress. A
/// ring overflow between polls (`dropped` > 0) is announced, never dropped silently. A session that
/// ends (its control socket vanishes) is noted once; a new one is picked up. Runs until interrupted
/// (Ctrl-C); the append shape is pipe-friendly (unlike `pending watch`'s in-place redraw), so it
/// needs no terminal. The `--follow` NDJSON stream (`--json`) emits one event object per line. An
/// event the session sends again once its status, its traffic or a sighting arrived is marked as
/// such ([`render_followed`]).
fn net_logs_follow(data_dir: &Path, view: &LogView, pal: &style::Palette) -> ExitCode {
    use std::collections::HashMap;
    use std::fmt::Write as _;

    let interval = std::time::Duration::from_secs(view.interval_secs.max(1));
    // How this follow names itself on every read, so a session that ends waits for its next read
    // rather than taking with it what arrived since the last one.
    let follow = sandbox::control::Follow {
        reader: std::process::id(),
        interval,
        amended: view.amended_past(0),
    };
    // A per-session cursor: the last seq already shown, plus the amendment cursor (for what arrives
    // after an event) and the incarnation the session named. Seeded from the initial listing so the
    // follow only ever appends genuinely new events.
    let mut cursor: HashMap<u32, (u64, u64, Option<u64>)> = HashMap::new();
    // Per session the listing started, the oldest event it printed: `-n` keeps older ones out of
    // it, and an update of an event this stream never printed is not printed either, unless it
    // carries a secret seen crossing that event's tunnel.
    let mut printed_from: HashMap<u32, u64> = HashMap::new();
    // How many captures each session had evicted by its last read, so that a read can tell whether
    // its budget let go of some since.
    let mut captures_evicted: HashMap<u32, u64> = HashMap::new();
    let (dim, r) = (pal.dim, pal.reset);
    let ctx_of = |ctx: &[(u32, PathBuf, String)], pid: u32| {
        ctx.iter()
            .find(|(p, _, _)| *p == pid)
            .map(|(_, proj, label)| (proj.display().to_string(), label.clone()))
    };

    // Seed: the current listing (human render, or NDJSON of the retained events), respecting `-n`.
    // Only actual events are written — the one-shot's "nothing to show" line is skipped, so a follow
    // that pipes to `head` on an idle session emits no spurious line then spins.
    let (swept, context) = match collect_logs(
        data_dir,
        view.app.as_deref(),
        view.wants_capture(),
        Some(follow),
    ) {
        Ok(collected) => collected,
        Err(message) => {
            diag::error(&message);
            return ExitCode::FAILURE;
        }
    };
    // Named for the seed, and again by a poll only when a session stops answering after it had
    // answered: a session that goes on not answering is named once, not on every round.
    warn_unanswered_logs(&swept.unread);
    let mut unanswering = crate::cli::Unanswering::new();
    // The sessions the listing reached and could not read. Their rings predate the follow like
    // those it did read, so the first poll that reads one holds it to `-n` as the listing would have.
    let mut missed: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for (pid, _) in &swept.unread {
        unanswering.stalled(*pid);
        missed.insert(*pid);
    }
    let sessions = swept.read;
    let has_events = sessions
        .iter()
        .any(|s| !filtered_log_events(&s.snapshot.events, view).is_empty());
    let mut seed = String::new();
    if view.json {
        for s in &sessions {
            let c = ctx_of(&context, s.pid);
            for e in filtered_log_events(&s.snapshot.events, view) {
                let cap = capture_of(&s.snapshot, e.seq, view);
                seed.push_str(&render_followed(
                    e,
                    s.pid,
                    false,
                    c.as_ref(),
                    cap,
                    view,
                    pal,
                ));
            }
        }
    } else if has_events {
        // No footer in the seed — events append below it, so the live-only note would land mid-stream.
        seed = render_logs(&sessions, &context, view, pal, false);
    }
    for s in &sessions {
        cursor.insert(
            s.pid,
            (
                s.snapshot.head,
                s.snapshot.amend_head,
                s.snapshot.incarnation,
            ),
        );
        let oldest = filtered_log_events(&s.snapshot.events, view)
            .first()
            .map_or(s.snapshot.head + 1, |e| e.seq);
        printed_from.insert(s.pid, oldest);
        captures_evicted.insert(s.pid, s.snapshot.capture_evicted);
    }
    // The first write that fails ends the follow — Rust ignores SIGPIPE, so a write to a gone reader
    // (`… | head`) returns an error we must act on rather than spin forever. What the failure makes
    // of the exit code is decided where every verb's output failure is (`note_output_failure`).
    if let Err(e) = flush_stream(&seed) {
        crate::cli::note_output_failure(&e);
        return ExitCode::SUCCESS;
    }
    // The line view said it in the seed, under each session's header.
    if view.json {
        warn_evicted_captures(&sessions, view);
    }
    diag::error("sbx: following egress (Ctrl-C to quit)");

    let mut last_pid: Option<u32> = None; // the session whose header was last printed (human view)
    loop {
        std::thread::sleep(interval);
        let context = pending_session_context(data_dir);
        let mut pids = sandbox::control::session_pids(data_dir);
        if let Some(name) = view.app.as_deref() {
            // The registry was read for the seed; one that cannot be read now ends the follow
            // rather than going on as if the app's sessions had all ended.
            let allowed = match session_pids_for_app(data_dir, name) {
                Ok(allowed) => allowed,
                Err(message) => {
                    diag::error(&message);
                    return ExitCode::FAILURE;
                }
            };
            pids.retain(|p| allowed.contains(p));
        }

        // Build this tick's output into a buffer, then write it once — so a broken pipe is detected on
        // the single write and ends the follow, and the ordering of every line is deterministic.
        let mut tick = String::new();

        // A session that had a cursor but no longer has a socket has ended — note it once and forget.
        let live: std::collections::HashSet<u32> = pids.iter().copied().collect();
        let ended: Vec<u32> = cursor
            .keys()
            .copied()
            .filter(|p| !live.contains(p))
            .collect();
        // A session that has gone is forgotten here too, so a later one under its pid that does
        // not answer is named.
        unanswering.retain(|pid| live.contains(pid));
        missed.retain(|pid| live.contains(pid));
        for pid in ended {
            cursor.remove(&pid);
            printed_from.remove(&pid);
            captures_evicted.remove(&pid);
            if !view.json {
                let _ = writeln!(tick, "  {dim}session {pid} ended{r}");
                if last_pid == Some(pid) {
                    last_pid = None;
                }
            }
        }

        for pid in pids {
            let entry = cursor.get(&pid).copied();
            let after = entry.map(|(seq, _, _)| seq);
            // Ask again only for what this view shows (`LogView::amended_past`). A status and the
            // traffic arrive as ONE amendment per exchange, so an event is re-shown once for them.
            // A session read for the first time is asked from amendment 0, which re-sends nothing
            // and tells it what this follow shows.
            let after_amend = view.amended_past(entry.map_or(0, |(_, amend, _)| amend));
            let snap = match sandbox::control::read_log(
                &sandbox::control::control_socket(data_dir, pid),
                after,
                Some(after_amend),
                view.all,
                view.wants_capture(),
                Some(follow),
            ) {
                Ok(snap) => snap,
                // A session that vanished mid-read is noted as ended by the next tick.
                Err(e) if sandbox::control::session_gone(&e) => continue,
                // Reached, and its whole answer did not arrive: cut short, refused, answered with
                // an error, or not in time, the cases the listing names too. Its cursor stays where
                // it was, so what it holds past it is shown when it answers again.
                Err(e) => {
                    if unanswering.stalled(pid) {
                        crate::cli::warn_unanswered(
                            "net logs",
                            pid,
                            &e,
                            "its events are shown when it answers again",
                        );
                    }
                    continue;
                }
            };
            unanswering.answered(&pid);
            // Another session took the pid of the one this cursor belongs to between two polls: the
            // earlier one has ended, and the later one is read from the start of its ring on the
            // next tick, as a session a poll finds. What this read returned is past a cursor that
            // was never this session's, so none of it is shown.
            if let (Some((_, _, Some(was))), Some(now)) = (entry, snap.incarnation)
                && was != now
            {
                cursor.remove(&pid);
                printed_from.remove(&pid);
                captures_evicted.remove(&pid);
                if !view.json {
                    let _ = writeln!(tick, "  {dim}session {pid} ended{r}");
                    if last_pid == Some(pid) {
                        last_pid = None;
                    }
                }
                continue;
            }
            // A gap between polls (the ring overflowed) — surfaced, never silent.
            if snap.dropped > 0 {
                if view.json {
                    let _ = writeln!(
                        tick,
                        "{}",
                        serde_json::json!({ "pid": pid, "dropped": snap.dropped })
                    );
                } else {
                    let _ = writeln!(
                        tick,
                        "  {dim}[{pid}] {} event(s) dropped — the ring overflowed between polls{r}",
                        snap.dropped
                    );
                }
            }
            let new: Vec<&sandbox::control::LogEvent> = if entry.is_none() && missed.remove(&pid) {
                // The first read of a session the listing missed: its events as the listing
                // would have printed them, `-n` included, and its updates from the oldest of them.
                let new = filtered_log_events(&snap.events, view);
                let oldest = new.first().map_or(snap.head + 1, |e| e.seq);
                printed_from.insert(pid, oldest);
                new
            } else {
                let oldest = printed_from.get(&pid).copied().unwrap_or(0);
                snap.events
                    .iter()
                    .filter(|e| event_passes_filters(e, view))
                    .filter(|e| {
                        !is_update(e, after) || e.seq >= oldest || !e.secrets_seen.is_empty()
                    })
                    .collect()
            };
            let evicted_before = captures_evicted
                .insert(pid, snap.capture_evicted)
                .unwrap_or(0);
            let bare = match snap.capture_evicted > evicted_before {
                true => without_traffic(&new, &snap, view),
                false => 0,
            };
            if !new.is_empty() {
                let c = ctx_of(&context, pid);
                for e in new {
                    // A session header only when the stream switches sessions, so a single-session
                    // follow does not repeat it every event.
                    if !view.json && last_pid != Some(pid) {
                        write_session_header_line(
                            &mut tick,
                            pid,
                            c.as_ref()
                                .map(|(proj, label)| (label.as_str(), proj.as_str())),
                            pal,
                        );
                        last_pid = Some(pid);
                    }
                    let cap = capture_of(&snap, e.seq, view);
                    let update = is_update(e, after);
                    tick.push_str(&render_followed(e, pid, update, c.as_ref(), cap, view, pal));
                }
            }
            if bare > 0 {
                let said = format!(
                    "{bare} exchange(s) shown without their traffic: the capture budget let some \
                     go between polls"
                );
                match view.json {
                    true => diag::warn(&format!("net logs: session {pid}: {said}")),
                    false => {
                        let _ = writeln!(tick, "  {dim}[{pid}] {said}{r}");
                    }
                }
            }
            cursor.insert(pid, (snap.head, snap.amend_head, snap.incarnation));
        }
        if let Err(e) = flush_stream(&tick) {
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
    }
}

/// Say on standard error, for the `--json` views, how many captures each session's budget has let go
/// of: the line view writes it under the session's header, and an object whose `capture` is `null`
/// reads as an exchange that carried nothing.
fn warn_evicted_captures(sessions: &[sandbox::control::SessionLog], view: &LogView) {
    for s in sessions {
        if view.wants_capture() && s.snapshot.capture_evicted > 0 {
            diag::warn(&format!(
                "net logs: session {}: {} earlier capture(s) evicted, the capture budget is \
                 bounded, so their exchanges are shown without their traffic",
                s.pid, s.snapshot.capture_evicted
            ));
        }
    }
}

/// How many of `events` had a response and come with no captured traffic in `snapshot`, when the
/// view asked for it. A refusal or an L4 splice has no status, and never had traffic to keep.
fn without_traffic(
    events: &[&sandbox::control::LogEvent],
    snapshot: &sandbox::control::LogSnapshot,
    view: &LogView,
) -> usize {
    let bare = |e: &&&sandbox::control::LogEvent| {
        e.status.is_some() && capture_of(snapshot, e.seq, view).is_none()
    };
    match view.wants_capture() {
        true => events.iter().filter(bare).count(),
        false => 0,
    }
}

/// Write `s` to stdout and flush, returning the I/O result — a broken pipe (a closed `… | head`
/// downstream) surfaces here rather than being swallowed, so a `--follow` loop can stop instead of
/// spinning forever (Rust ignores SIGPIPE). An empty string is a successful no-op.
fn flush_stream(s: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    if s.is_empty() {
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    out.write_all(s.as_bytes())?;
    out.flush()
}

/// Whether a `--follow` read handed back an event the stream has already printed. The session sends
/// an event again when its status, its traffic or a sighting arrived after the stream passed it, and
/// such an event is at or behind the cursor the read was made with, where a new one is past it. A
/// session the stream reads for the first time (`after` is `None`) has shown nothing yet.
fn is_update(e: &sandbox::control::LogEvent, after: Option<u64>) -> bool {
    after.is_some_and(|cursor| e.seq <= cursor)
}

/// One event as the `--follow` stream appends it: an NDJSON object, or the human line with its
/// sightings and captured traffic under it. `context` is the session's project and label.
///
/// `update` marks an event the stream has already printed ([`is_update`]). The copy is marked so it
/// reads as the same exchange rather than as a second request: the JSON object carries
/// `"update": true`, and the line ends with an `update` tag. Every object the stream writes carries
/// the field, so a consumer can keep `update == false` to count requests.
fn render_followed(
    e: &sandbox::control::LogEvent,
    pid: u32,
    update: bool,
    context: Option<&(String, String)>,
    capture: Option<&sandbox::control::Capture>,
    view: &LogView,
    pal: &style::Palette,
) -> String {
    if view.json {
        let mut obj = log_event_json(
            e,
            pid,
            context.map(|(project, _)| project.as_str()),
            context.map(|(_, label)| label.as_str()),
            view,
            capture,
        );
        obj["update"] = update.into();
        return format!("{obj}\n");
    }
    let (dim, r) = (pal.dim, pal.reset);
    let mut out = render_log_line(e, pid, view, pal);
    if update {
        out.push_str(&format!("  {dim}update{r}"));
    }
    out.push('\n');
    out.push_str(&render_sightings(e, pal));
    if let Some(cap) = capture {
        out.push_str(&render_capture(cap, view, pal));
    }
    out
}

/// The ANSI span for a verdict: green for `allow`, red for a refusal (`deny`/`blocked`), yellow for
/// `error` (allowed but failed) — so a scan of the log reads at a glance. `resolved` is dim: it is
/// an observation, not a decision, and colouring it like an allow would say the allowlist had
/// permitted something it was never asked about.
fn verdict_color(verdict: sandbox::control::LogVerdict, pal: &style::Palette) -> &str {
    use sandbox::control::LogVerdict::*;
    match verdict {
        Allow => pal.ok,
        Deny | Blocked => pal.err,
        Error => pal.warn,
        Resolved => pal.dim,
    }
}

/// The ANSI span for an upstream HTTP status class: green for 2xx, red for 4xx/5xx, yellow for the
/// rest (1xx/3xx) — so a failing response stands out under `--with-status`.
fn status_color(code: u16, pal: &style::Palette) -> &str {
    match code {
        200..=299 => pal.ok,
        400..=599 => pal.err,
        _ => pal.warn,
    }
}

/// Render the live egress log — a pure presenter (its colored layout is asserted in a test): a
/// header, then per session a context line and one line per event
/// (`time · host:port · method path · verdict · reason`), oldest first. The `reason` is dropped for a
/// plain `allow` or a `resolved` (each would just repeat its own verdict). An empty result explains
/// the log is live-only. `footer` appends that note — on for the one-shot listing, off for the seed
/// of a `--follow` (where events append below it, so the note would land mid-stream).
fn render_logs(
    sessions: &[sandbox::control::SessionLog],
    context: &[(u32, PathBuf, String)],
    view: &LogView,
    pal: &style::Palette,
    footer: bool,
) -> String {
    use std::fmt::Write as _;
    let (h, dim, r) = (pal.head, pal.dim, pal.reset);
    let mut o = String::new();
    let total: usize = sessions
        .iter()
        .map(|s| filtered_log_events(&s.snapshot.events, view).len())
        .sum();
    if total == 0 {
        let scope = view
            .app
            .as_deref()
            .map(|a| format!(" for app `{}`", diag::visible(a)))
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "{h}egress log:{r} {dim}(nothing to show{scope} — the log is live while a filtering \
             posture (allowlist/ask) runs; a finished session's is read with `sbx logs <id>` when \
             `[observe] record` kept it){r}"
        );
        return o;
    }
    let _ = writeln!(o, "{h}egress log:{r}");
    for session in sessions {
        let events = filtered_log_events(&session.snapshot.events, view);
        if events.is_empty() {
            continue;
        }
        write_session_header(&mut o, session.pid, context, pal);
        // The ring is bounded; if it evicted older events, say so rather than truncate silently.
        let evicted = snapshot_evicted(&session.snapshot);
        if evicted > 0 {
            let _ = writeln!(
                o,
                "    {dim}({evicted} earlier event(s) evicted from the ring){r}"
            );
        }
        // The capture ring is bounded on its own (a byte budget), so an exchange can be listed with
        // its traffic already evicted — say so rather than let a missing body read as "none sent".
        if view.wants_capture() && session.snapshot.capture_evicted > 0 {
            let _ = writeln!(
                o,
                "    {dim}({} earlier capture(s) evicted — the capture budget is bounded){r}",
                session.snapshot.capture_evicted
            );
        }
        for e in events {
            let _ = writeln!(o, "{}", render_log_line(e, session.pid, view, pal));
            o.push_str(&render_sightings(e, pal));
            if let Some(cap) = capture_of(&session.snapshot, e.seq, view) {
                o.push_str(&render_capture(cap, view, pal));
            }
        }
        // Asked for traffic and this session has none at all: say why rather than print the same
        // listing as without the flag, which reads as "nothing was sent". Both causes are named,
        // because the reader cannot tell them apart from here: a session that does not capture, and
        // a capturing session none of whose exchanges had traffic to keep (every one refused, or a
        // `tcp://` splice, which never has a head to read).
        if view.wants_capture() && session.snapshot.captures.is_empty() {
            let _ = writeln!(
                o,
                "    {dim}(no captured traffic here — either this session is not capturing (set \
                 `[network] capture = \"bodies\"`, or launch with \
                 `--config 'network.capture = \"bodies\"'`), or nothing it did carried any: a \
                 refused request and a `tcp://` splice never do){r}"
            );
        }
    }
    if footer {
        let _ = writeln!(
            o,
            "  {dim}live view — a session's log goes when it exits; `sbx logs <id>` reads one \
             that `[observe] record` kept{r}"
        );
    }
    o
}

/// One event's display line (indented, no trailing newline): `session-id · time · host:port ·
/// method path · verdict · reason`. The `pid` is the session id (the one `sbx session ls`/`attach`/`stop`
/// use), led so a line is self-contained when scanned or piped. The `reason` is dropped for a plain
/// `allow` or a `resolved` (each would just repeat its own verdict); a blank host (a malformed
/// handshake) shows `-`. Shared
/// by the one-shot render and the `--follow` stream so a line looks identical in both.
fn render_log_line(
    e: &sandbox::control::LogEvent,
    pid: u32,
    view: &LogView,
    pal: &style::Palette,
) -> String {
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let hostport = if e.host.is_empty() {
        "-".to_string()
    } else {
        format!("{}:{}", e.host, e.port)
    };
    let time = format_log_time(e.at_epoch_ms);
    let method = e
        .method
        .as_deref()
        .map(|m| format!("{m} "))
        .unwrap_or_default();
    let path = e
        .path
        .as_deref()
        .map(|p| display_log_path(p, view.with_query))
        .unwrap_or("");
    // The transport the request used (`https`/`http`/`tcp`, or `-` when refused before it was
    // known) — shown because the port alone does not name it (a `tcp://` splice can ride 443) —
    // suffixed with the HTTP version for an inspected request (`https/h1` vs `https/h2`), so the
    // transport-security axis is preserved while the h1-vs-h2 axis is added beside it.
    let proto = format!("{}{}", e.proto.as_str(), e.http_ver.suffix());
    // The RPC framing recognized from the request `Content-Type` (`grpc`/`grpc-web`/`connect`), shown
    // as a compact tag; empty for a plain request (Connect *unary* is byte-identical to plain protobuf
    // and is deliberately not tagged).
    let rpc = if e.rpc == sandbox::control::RpcKind::None {
        String::new()
    } else {
        format!("  {n}{}{r}", e.rpc.as_str())
    };
    let vc = verdict_color(e.verdict, pal);
    // `allow` and `resolved` carry no parenthetical, by the verdict's own rule — shared with the
    // unified `sbx logs` feed, which renders the same events.
    let reason = if e.verdict.reason_restates_verdict() {
        String::new()
    } else {
        format!("  {dim}({}){r}", e.reason)
    };
    // A WebSocket shows a `101` status (set only by the upgrade relay; the normal path never records
    // a 1xx), so flag it explicitly — a long-lived bidirectional tunnel reads differently from a
    // one-shot request, and the marker shows even without `--with-status`.
    let ws = if e.status == Some(101) {
        format!("  {n}ws{r}")
    } else {
        String::new()
    };
    // A refusal shown only because of `--all` — flag it so a suppressed (`mute`/`dontaudit`) line is
    // never mistaken for one the default view would have shown.
    let muted = if e.muted {
        format!("  {dim}muted{r}")
    } else {
        String::new()
    };
    // The upstream status, only under `--with-status`: the code (colored by class) for a completed
    // L7 request, or `-` where none was captured (an L4 splice, a refusal, or a not-yet-returned
    // response) so the column is legible rather than mysteriously blank.
    let status = if view.with_status {
        match e.status {
            Some(code) => format!("  {}{code}{r}", status_color(code, pal)),
            None => format!("  {dim}-{r}"),
        }
    } else {
        String::new()
    };
    // The program the supervisor named as holding the connection, where a credential held for
    // named programs asked: whose request this was, which is the question `by` is about.
    let caller = match &e.caller {
        Some(exe) => format!("  {dim}by{r} {}", crate::diag::visible(exe)),
        None => String::new(),
    };
    format!(
        "    {dim}{pid}{r}  {dim}{time}{r}  {dim}{proto}{r}  {n}{hostport}{r}  {method}{path}{rpc}  {vc}{}{r}{reason}{ws}{muted}{status}{caller}",
        e.verdict.as_str()
    )
}

/// Render the configured secrets seen crossing an exchange's WebSocket tunnel, one line each, or
/// nothing when none were.
///
/// Shown on every view, not behind `--with-headers`/`--with-body`: a capture is a debugging
/// convenience the reader opts into, while a credential crossing a tunnel is a fact about the
/// session that has to reach a plain `sbx net logs`. It reads as a warning rather than as traffic,
/// because unlike the two HTTP tripwires nothing was refused or masked — the bytes crossed, and this
/// says so. Only the credential's NAME is printed; its value never leaves the host.
fn render_sightings(e: &sandbox::control::LogEvent, pal: &style::Palette) -> String {
    let (warn, r) = (pal.warn, pal.reset);
    let mut out = String::new();
    for seen in &e.secrets_seen {
        let way = match seen.way {
            sandbox::control::SecretWay::Out => "cage → upstream",
            sandbox::control::SecretWay::Back => "upstream → cage",
        };
        out.push_str(&format!(
            "      {warn}! secret `{}` crossed this websocket ({way}); it was NOT blocked or \
             masked{r}\n",
            seen.name
        ));
    }
    out
}

/// The capture belonging to event `seq` in `snapshot`, or `None` when the view did not ask for one
/// or the session retained none for that exchange.
fn capture_of<'a>(
    snapshot: &'a sandbox::control::LogSnapshot,
    seq: u64,
    view: &LogView,
) -> Option<&'a sandbox::control::Capture> {
    view.wants_capture()
        .then(|| snapshot.captures.iter().find(|c| c.seq == seq))
        .flatten()
}

/// Render one exchange's captured traffic as an indented block under its event line: `>` lines for
/// what the cage sent, `<` lines for what came back — the direction convention `curl -v` uses.
///
/// Bodies appear only under `--with-body`; a part that was cut is marked, never trimmed in silence.
/// The marker names the fact rather than a cause: a part is cut when it reached its cap, and also
/// when the exchange was filed while more was still arriving (an HTTP/2 request body whose pump is
/// still running). Every configured secret was masked out of these bytes by the session that
/// captured them.
fn render_capture(cap: &sandbox::control::Capture, view: &LogView, pal: &style::Palette) -> String {
    use sandbox::control::CapturePart;
    use std::fmt::Write as _;
    let (dim, n, r) = (pal.dim, pal.name, pal.reset);
    let mut o = String::new();
    for (part, bytes) in cap.parts() {
        // A WebSocket's frames are payload like a body, so they answer to the same flag: `--with-headers`
        // alone shows the handshake, and the transcript needs `--with-body`.
        let body = matches!(
            part,
            CapturePart::ReqBody | CapturePart::ResBody | CapturePart::WsUp | CapturePart::WsDown
        );
        if body && !view.with_body {
            continue;
        }
        let arrow = match part {
            CapturePart::ReqHead
            | CapturePart::Injected
            | CapturePart::ReqBody
            | CapturePart::WsUp => ">",
            CapturePart::ResHead | CapturePart::ResBody | CapturePart::WsDown => "<",
        };
        if part == CapturePart::Injected {
            // The names of the credentials sbx added for the upstream. Their values are never
            // captured, so name them rather than let the head read as the whole of what was sent.
            // Shown as text like every captured line: the proxy reports them, and a header name a
            // config chose is held to no control character, not to the ones that reorder a line.
            for name in String::from_utf8_lossy(&bytes.bytes).lines() {
                let name = crate::diag::visible(name);
                let _ = writeln!(
                    o,
                    "      {dim}{arrow}{r} {n}{name}{r}{dim}: <injected by sbx>{r}"
                );
            }
            continue;
        }
        for line in render_bytes(&bytes.bytes) {
            let _ = writeln!(o, "      {dim}{arrow}{r} {line}");
        }
        if bytes.truncated {
            let _ = writeln!(
                o,
                "      {dim}{arrow} … truncated, more followed ({} byte(s) shown){r}",
                bytes.bytes.len()
            );
        }
    }
    o
}

/// The lines to print for one captured part: its text, split on newlines and shown through
/// [`crate::diag::visible`] (control characters and the characters that reorder a line written as
/// escapes, a carriage return dropped, a tab widened to four spaces), or a single summary line when
/// the bytes are not text at all (a compressed or binary body, which would otherwise print as
/// noise). Trailing blank lines are dropped: an HTTP head's terminator would render as one.
fn render_bytes(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    if !is_mostly_text(bytes) {
        return vec![format!("<{} byte(s) of binary data>", bytes.len())];
    }
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<String> = text
        .split('\n')
        .map(|l| crate::diag::visible(&l.replace('\r', "").replace('\t', "    ")))
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines
}

/// Whether `bytes` read as text worth printing: no NUL, and at most one byte in ten that is a
/// control character or part of no UTF-8 character. A trailing partial character, which a capped
/// capture will often end on, does not count. A compressed or protobuf body fails this and is
/// summarized instead; the slack keeps a head or a page in another encoding, whose few accented
/// letters are not UTF-8, readable.
fn is_mostly_text(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    let mut chunks = bytes.utf8_chunks().peekable();
    let mut noise = 0;
    while let Some(chunk) = chunks.next() {
        noise += chunk
            .valid()
            .bytes()
            .filter(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        let cut_short = chunks.peek().is_none()
            && std::str::from_utf8(chunk.invalid()).is_err_and(|e| e.error_len().is_none());
        if !cut_short {
            noise += chunk.invalid().len();
        }
    }
    noise * 10 <= bytes.len()
}

/// One event as a JSON object (for `--json` and the `--follow` NDJSON stream). Epoch-ms is a number
/// (it fits u64); the path honors `--with-query`. The `status` field is included only under
/// `--with-status` (a number for a completed L7 request, else null) — parity with `--with-query`.
/// Shared so the two JSON paths cannot diverge.
///
/// `seq` is the event's number within its session, so `pid` and `seq` together name one event: the
/// key a consumer of the `--follow` stream pairs a shown-again event with its first appearance by.
fn log_event_json(
    e: &sandbox::control::LogEvent,
    pid: u32,
    project: Option<&str>,
    label: Option<&str>,
    view: &LogView,
    capture: Option<&sandbox::control::Capture>,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "pid": pid,
        "seq": e.seq,
        "project": project,
        "label": label,
        "at_epoch_ms": crate::cli::json_epoch_ms(e.at_epoch_ms),
        "host": e.host,
        "port": e.port,
        "method": e.method,
        "path": e.path.as_deref().map(|p| display_log_path(p, view.with_query)),
        "verdict": e.verdict.as_str(),
        "proto": e.proto.as_str(),
        // The HTTP version of an inspected request (`h1`/`h2`), or null for a refusal / raw splice.
        "http_version": (e.http_ver != sandbox::control::HttpVer::Unknown).then(|| e.http_ver.as_wire()),
        // The RPC framing from the `Content-Type` (`grpc`/`grpc-web`/`connect`), or null.
        "rpc": (e.rpc != sandbox::control::RpcKind::None).then(|| e.rpc.as_str()),
        "reason": e.reason,
        "muted": e.muted,
        // Configured secrets seen crossing this exchange's websocket tunnel, by NAME and direction
        // (`out` = cage to upstream, `back` = upstream to cage). Empty for everything else. Present
        // unconditionally, like `muted`: it is a fact about the session, not a view option.
        "secrets_seen": e.secrets_seen.iter().map(|s| serde_json::json!({
            "name": s.name,
            "way": s.way.as_str(),
        })).collect::<Vec<_>>(),
        // The executable inside the cage the supervisor named as holding the connection, or null
        // where nothing asked (only a launch with a `[secret] by` or a `[network.reserve]` does).
        "caller": e.caller,
    });
    if view.with_status {
        obj["status"] = e
            .status
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null);
    }
    if view.wants_capture() {
        // The captured traffic, present only when the session retained some for this exchange.
        // Each part carries its bytes **base64-encoded**: a body is arbitrary binary (and may be
        // compressed), so encoding it is the only lossless choice — a lossy-UTF8 string field would
        // silently corrupt what the consumer is inspecting.
        obj["capture"] = match capture {
            Some(cap) => capture_json(cap, view),
            None => serde_json::Value::Null,
        };
    }
    obj
}

/// One capture as a JSON object: one field per non-empty part, each `{"b64": …, "truncated": bool}`,
/// plus `injected` as a plain list of header names (never values). Bodies and a WebSocket's frames
/// are included only under `--with-body`, matching the human view.
fn capture_json(cap: &sandbox::control::Capture, view: &LogView) -> serde_json::Value {
    use sandbox::control::CapturePart;
    let mut obj = serde_json::Map::new();
    for (part, bytes) in cap.parts() {
        let body = matches!(
            part,
            CapturePart::ReqBody | CapturePart::ResBody | CapturePart::WsUp | CapturePart::WsDown
        );
        if body && !view.with_body {
            continue;
        }
        if part == CapturePart::Injected {
            let names = String::from_utf8_lossy(&bytes.bytes);
            let names: Vec<&str> = names.lines().collect();
            obj.insert("injected".into(), serde_json::json!(names));
            continue;
        }
        obj.insert(
            part.as_str().replace('-', "_"),
            serde_json::json!({
                "b64": crate::config::base64_encode(&bytes.bytes),
                "truncated": bytes.truncated,
            }),
        );
    }
    serde_json::Value::Object(obj)
}

#[cfg(test)]
mod tests;

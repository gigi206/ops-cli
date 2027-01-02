//! The `sbx <lens> logs` views, and the merged `sbx logs` that reads them all at once.
//!
//! Two things live here. [`run`] is the per-lens view, once for the three observation lenses: the
//! files a session writes (`sbx fs logs`), the processes it execs (`sbx proc logs`), and what its
//! ssh-agent broker decided (`sbx ssh-agent logs`). [`run_merged`] is `sbx logs`, which reads those
//! three plus every feed with no verb of its own — the egress decisions, what a broker plugin ruled
//! on, what a signer plugin formed, and the task invocations — and interleaves them in time.
//!
//! They share this module for the output discipline described below, and because the merged view is
//! the same read loop with one cursor per feed instead of one in total.
//!
//! All three read a bounded ring host-side over a per-session control socket — see
//! [`crate::sandbox::lens`] for the substrate under them — and all three present it the same way: a
//! tail of the retained window, then optionally a `--follow` that polls past a cursor until the
//! session ends. What differs is the words and the two functions that reach the socket, and that is
//! what [`LogView`] carries.
//!
//! A session that has **ended** has no socket, and is read from the record its lenses left under the
//! data dir when the launch asked for one ([`crate::sandbox::lens::Recorder`]). Which of the two
//! answers is decided by whether the session is running, never by a flag: while it runs its ring
//! holds what its record does and what has not reached the disk yet. The one thing a finished
//! session needs that a live one does not is a way to be *named* — it is gone from `sbx session ls`,
//! and a foreground `sbx run` never printed its pid — so a view with nothing live lists this
//! project's records instead of reporting that there is nothing.
//!
//! The output discipline is the reason this is worth having in one place rather than three. Rust
//! ignores `SIGPIPE`, so a bare `println!` into a closed downstream pipe (`… | head`) panics; every
//! write here goes through a locked, error-checked stdout and a failed write ends the view cleanly
//! at exit 0. Getting that wrong in one of three copies would be invisible until someone piped it.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use crate::sandbox::lens::{Gap, Snapshot};
use crate::{diag, help, layout_or_fail, live_sessions, style};

/// How often a `--follow` view asks the session for what is new. Short enough to read as live,
/// long enough that watching a busy agent is not itself a load.
const FOLLOW_INTERVAL: Duration = Duration::from_millis(400);

/// What tells one lens's `logs` view from another. Everything not here — the flags, the session
/// resolution, the header, the follow loop, the broken-pipe handling — is the same view three times
/// over and lives in [`run`].
pub(crate) struct LogView<E: 'static> {
    /// How the command names itself in its own argument errors (`fs logs`).
    pub(crate) verb: &'static str,
    /// The help page printed on a usage error.
    pub(crate) page: &'static [&'static str],
    /// What the session resolver calls this command, in `no live session '<id>'` and in the listing
    /// it prints when several are live. Deliberately not derived from [`verb`](LogView::verb): the
    /// three spell it differently today, and it is user-visible text.
    pub(crate) session_verb: &'static str,
    /// The feed's name in the header line (`file-write feed`).
    pub(crate) feed: &'static str,
    /// Where this lens's socket for a session pid lives.
    pub(crate) socket: fn(&Path, u32) -> PathBuf,
    /// This lens's own directory under the data dir: the socket's parent, and where the session
    /// records ([`crate::sandbox::lens::Recorder`]) sit beside it.
    pub(crate) dir: fn(&Path) -> PathBuf,
    /// Read the retained window, or everything past a cursor.
    pub(crate) read: fn(&Path, Option<u64>) -> std::io::Result<Snapshot<E>>,
    /// What to say when a **live** session's socket does not answer. This is the message that has to
    /// teach: a lens that was never stood up and a lens with nothing to report both come back
    /// empty-handed, and only this text tells them apart — so each lens says why *it* in particular
    /// might not be there. A finished session never reaches this: it was resolved by finding its
    /// record, so there is one to read.
    pub(crate) absent: fn(u32) -> String,
    /// Write one event: a JSON object per line (so a `--follow` stream is valid NDJSON), or this
    /// lens's human row. Returns the write result so the caller ends cleanly on a closed pipe.
    pub(crate) write_event:
        fn(&mut dyn Write, u32, &E, bool, &style::Palette) -> std::io::Result<()>,
}

/// Where one view's events come from, once a target has been resolved.
///
/// The two are not variants of a preference: a live session's ring is the only place its newest
/// events exist, and a finished session's record is the only place any of them still do. Which one
/// answers is decided by whether the session is running, never by a flag.
enum Source {
    /// A running session, read over its control socket.
    Live { pid: u32, header: String },
    /// A session that has ended, read from the file its lens left behind. `ticks` is the
    /// incarnation the pid resolved to, which is how a second lens opens the same session's file
    /// rather than its own newest; `reused` marks a pid that named more than one session, so the
    /// view can say a choice was made.
    Record {
        pid: u32,
        path: PathBuf,
        ticks: u64,
        reused: bool,
    },
}

/// What a view of one lens was asked for.
#[derive(Default, Clone, Copy)]
struct Asked {
    /// Show the last this many events of the first read. What a follow reads after it is shown
    /// whole.
    limit: Option<usize>,
    follow: bool,
    json: bool,
}

/// `sbx <lens> logs [<id>] [-n|--lines <N>] [-f|--follow] [--json]`. `<id>` is the PID
/// `sbx session ls` shows, or one a session left a record under; with no id this project's sole
/// live session is used, otherwise its live ones are listed so one can be named, and with none of
/// them live its records are.
pub(crate) fn run<E: crate::sandbox::lens::Event>(
    args: &[OsString],
    view: &LogView<E>,
) -> ExitCode {
    let mut asked = Asked::default();
    let mut id: Option<&str> = None;
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        match a.to_str() {
            Some("--json") => asked.json = true,
            Some("-f") | Some("--follow") => asked.follow = true,
            Some(flag @ ("-n" | "--lines")) => match crate::cli::line_count(rest.next(), flag) {
                Ok(n) => asked.limit = Some(n),
                Err(why) => {
                    diag::error(&format!("sbx: {}: {why}", view.verb));
                    return ExitCode::from(2);
                }
            },
            Some(s) if !s.starts_with('-') => {
                if id.is_some() {
                    diag::error(&format!(
                        "sbx: {}: at most one session id, and {s:?} is a second one",
                        view.verb
                    ));
                    return ExitCode::from(2);
                }
                id = Some(s);
            }
            // The token itself, not its UTF-8 reading: one that has none would be named `""`.
            _ => {
                diag::error(&format!("sbx: {}: unexpected argument {a:?}", view.verb));
                err!("{}", help::page_usage(view.page).unwrap_or_default());
                return ExitCode::from(2);
            }
        }
    }

    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let data_dir = layout.data_dir();
    let dir = (view.dir)(data_dir);
    // The project this reader stands in: its live sessions are matched on the path, its records on
    // the key a launch derived from that path for the `project=` header it wrote
    // ([`resolve_source`]).
    let project = match crate::current_project() {
        Ok(canon) => canon,
        Err(code) => return code,
    };
    let sessions = match live_sessions(data_dir) {
        Ok(s) => s,
        Err(code) => return code,
    };

    let source = match resolve_source(
        view.verb,
        view.session_verb,
        &sessions,
        id,
        std::slice::from_ref(&dir),
        &record_dirs(data_dir),
        &project,
    ) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());

    match source {
        Source::Live { pid, header } => live_view(view, data_dir, pid, &header, asked, &pal),
        Source::Record {
            pid, path, reused, ..
        } => record_view(view, pid, &path, reused, asked, &pal),
    }
}

/// Which session this invocation is about, and where its events are.
///
/// A live session is preferred over a record of the same pid: while a session runs its ring holds
/// what its record does *and* what has not been written yet, so reading the file would answer with
/// a lag nobody asked for.
///
/// With no id and nothing live, the answer is not an error but a **list**: a finished session is not
/// in `sbx session ls` any more, and a foreground `sbx run` never printed its pid, so a user with a
/// record to read has no way to name it. Listing what is there is the only thing that makes the
/// record reachable at all.
///
/// "Nothing live" means nothing live **of this project**. A reader standing in one project is not
/// asking about another one's session, and answering with it costs more than a surprising header:
/// it takes the listing above out of reach, because on a machine where any other project has a
/// session running the empty case is never reached and a finished session here can never be named.
///
/// A pid given explicitly is answered whatever project it belongs to, which is the one place the
/// two halves differ: `sbx session ls` lists every live session on the machine with its project
/// beside it, so that pid is one the user was shown and chose. A record is in no such listing — it
/// is only ever reached through this project's own — so a pid naming another project's record
/// stays absent, as [`crate::sandbox::lens::records_for_project`] has it.
///
/// `dirs` are those whose records the view shows, and `lenses` every lens's: a record of the view's
/// own that cannot be read says nothing of whose it is, but one of another lens can place the
/// session in this project, and the record is then named rather than the session called unknown.
fn resolve_source(
    verb: &str,
    session_verb: &str,
    sessions: &[crate::session::Session],
    id: Option<&str>,
    dirs: &[PathBuf],
    lenses: &[PathBuf],
    project: &Path,
) -> Result<Source, ExitCode> {
    if let Some(id) = id {
        // Every live session is weighed, not the first match: a derived cage name is not unique
        // among them, and answering from one of several would show another session's output under
        // the header of the one the reader asked for.
        match crate::session::answering(sessions, id) {
            Ok(live) => {
                return Ok(Source::Live {
                    pid: live.pid,
                    header: format!(
                        "session {} [{}] {}",
                        live.pid,
                        live.label(),
                        diag::visible_path(&live.project)
                    ),
                });
            }
            Err(many) if !many.is_empty() => {
                crate::session::report_ambiguous_id(verb, id, &many);
                return Err(ExitCode::from(2));
            }
            Err(_) => {}
        }
        // Not live. A pid that named a record of *this* project is answered from it; one that named
        // a record of another project is not there at all, which is the same answer as a pid that
        // named nothing (see `records_for_project`).
        if let Ok(pid) = id.parse::<u32>() {
            if let Some((path, ticks, reused)) = first_record(dirs, project, pid) {
                return Ok(Source::Record {
                    pid,
                    path,
                    ticks,
                    reused,
                });
            }
            if let Some((_, ticks, _)) = first_record(lenses, project, pid)
                && let Some((path, e)) = dirs
                    .iter()
                    .find_map(|dir| crate::sandbox::lens::unreadable_record(dir, pid, ticks))
            {
                diag::error(&unread_record(verb, &path, &e));
                return Err(ExitCode::FAILURE);
            }
        }
        diag::error(&format!(
            "sbx: {verb}: no live session '{}' and no record of one — run `sbx session ls` for \
             the live ones, or `sbx {verb}` for this project's records.",
            diag::visible(id)
        ));
        return Err(ExitCode::from(2));
    }
    match crate::sessions_of_project(sessions, project).as_slice() {
        [one] => Ok(Source::Live {
            pid: one.pid,
            header: format!(
                "session {} [{}] {}",
                one.pid,
                one.label(),
                diag::visible_path(&one.project)
            ),
        }),
        [] => Err(list_records(verb, dirs, project)),
        many => {
            errln!(
                "sbx: {session_verb}: {} live sessions — name one by its PID:",
                many.len()
            );
            for s in many {
                errln!("{}", s.choice_line());
            }
            Err(ExitCode::from(2))
        }
    }
}

/// What a view of one lens says of a record that is there and cannot be read.
fn unread_record(verb: &str, path: &Path, e: &std::io::Error) -> String {
    format!(
        "sbx: {verb}: cannot read the session record {}: {e}",
        diag::visible_path(path)
    )
}

/// The empty case: nothing is running, so say what *was*. Returns the exit code the caller ends on,
/// which is `2` either way — the invocation named no session and produced no events — but the two
/// texts differ in the only thing that matters, whether there is anything to ask for.
fn list_records(verb: &str, dirs: &[PathBuf], project: &Path) -> ExitCode {
    err!("{}", project_listing(verb, dirs, project));
    ExitCode::from(2)
}

/// The text [`list_records`] prints for the project at `project`: its records in `dirs`, found
/// under the key a launch filed them under ([`crate::sandbox::egress_stats::project_key`]), or why
/// there are none when that path has no key.
fn project_listing(verb: &str, dirs: &[PathBuf], project: &Path) -> String {
    match crate::sandbox::egress_stats::project_key(project) {
        Some(key) => records_listing(verb, &crate::sandbox::lens::records_across(dirs, key)),
        None => format!(
            "sbx: {verb}: no live session in this project, and no record: a launch keeps none for \
             a project whose path is not UTF-8 text.\n"
        ),
    }
}

/// The session `pid` names, and the file the first of `dirs` holds for it — the single-lens view
/// then reads that file, which is the only one it shows. For the merged view the directories are
/// every lens's, so a session that recorded only a broker is found by its broker record; the merged
/// reader opens each feed under the incarnation resolved here, never one each lens picks for itself.
fn first_record(dirs: &[PathBuf], project: &Path, pid: u32) -> Option<(PathBuf, u64, bool)> {
    let key = crate::sandbox::egress_stats::project_key(project)?;
    let (ticks, reused) = crate::sandbox::lens::session_of_pid(dirs, key, pid)?;
    let path = dirs
        .iter()
        .find_map(|dir| crate::sandbox::lens::record_of_session(dir, key, pid, ticks))?;
    Some((path, ticks, reused))
}

/// The text [`list_records`] prints, built apart from the printing so it can be asserted.
///
/// A finished session is gone from `sbx session ls` and a foreground `sbx run` never printed its
/// pid, so this listing is the only thing that makes a record nameable. When there is none, the
/// text says **this project** rather than borrowing the machine-wide "no active sandbox sessions"
/// the live-only views use: the scope here is the project, so another one's session can be running
/// and listed by `sbx session ls` while this reader has nothing, and the shared sentence would read
/// as a contradiction of a listing the user just saw. The second line answers the question the
/// first raises, which is why there is no record to fall back on.
fn records_listing(verb: &str, records: &[crate::sandbox::lens::RecordEntry]) -> String {
    use std::fmt::Write as _;
    if records.is_empty() {
        return format!(
            "sbx: {verb}: no live session in this project, and no record of a finished one.\n       \
             a launch keeps one when its config sets `[observe] record`.\n"
        );
    }
    let mut out = format!(
        "sbx: {verb}: no live session in this project — {} finished session(s) recorded here:\n",
        records.len()
    );
    for r in records {
        let when =
            r.at.duration_since(std::time::UNIX_EPOCH)
                .map(|d| crate::paths::civil_date(std::time::UNIX_EPOCH + d))
                .unwrap_or_else(|_| "?".to_string());
        let _ = writeln!(out, "       {}  {}", r.pid, when);
    }
    let _ = writeln!(out, "     read one with `sbx {verb} <id>`.");
    out
}

/// A running session: the retained ring, then optionally a poll past a cursor until it ends.
fn live_view<E>(
    view: &LogView<E>,
    data_dir: &Path,
    pid: u32,
    header: &str,
    asked: Asked,
    pal: &style::Palette,
) -> ExitCode {
    let Asked {
        limit,
        follow,
        json,
    } = asked;
    let socket = (view.socket)(data_dir, pid);

    // The first read is a tail of the whole retained window. A connect failure means this lens was
    // never stood up for this session — there is no ring to read, which is a different thing from
    // an empty one, and the lens says which in its own words. An answer that did not arrive in full
    // is neither: the session is there, and cut its answer, refused the reader or did not answer in
    // time, so that is what the error says.
    let first = match (view.read)(&socket, None) {
        Ok(s) => s,
        Err(e) if crate::sandbox::control::session_gone(&e) => {
            diag::error(&(view.absent)(pid));
            return ExitCode::from(2);
        }
        Err(e) => {
            diag::error(&format!(
                "sbx: {}: session {pid} did not answer in full, so none of it is shown: {e}",
                view.verb
            ));
            return ExitCode::from(2);
        }
    };

    // Write the header and the tail batch through a locked, error-checked stdout: a closed
    // downstream pipe (`… | head`) ends the view cleanly (exit 0) rather than panicking on the
    // broken pipe.
    {
        let mut out = std::io::stdout().lock();
        let wrote = (|| -> std::io::Result<()> {
            if !json {
                let (h, dim, r) = (pal.head, pal.dim, pal.reset);
                writeln!(out, "{h}{} — {header}{r}", view.feed)?;
                if first.dropped > 0 {
                    writeln!(
                        out,
                        "  {dim}({} earlier event(s) evicted from the ring before this read){r}",
                        first.dropped
                    )?;
                }
                write_gaps(&mut out, "", &first.gaps, pal)?;
            }
            for e in crate::cli::latest(&first.events, limit) {
                (view.write_event)(&mut out, pid, e, json, pal)?;
            }
            out.flush()
        })();
        if let Err(e) = wrote {
            // A reader gone ends the view cleanly; any other failure is a failure of the verb's
            // output, exit 1 ([`crate::cli::note_output_failure`]).
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
    }
    if json {
        warn_evicted(view.verb, pid, first.dropped);
        warn_gaps(view.verb, pid, &first.gaps);
    }

    if !follow {
        return ExitCode::SUCCESS;
    }

    // Follow: poll past the cursor until the session ends. Whoever stood the lens up unlinks its
    // socket on drop, so a connect failure *after* the first successful read is the clean
    // end-of-session signal (a local UDS connect does not fail transiently); Ctrl+C stops it before
    // then, and a closed downstream pipe ends it cleanly too. An answer that did not arrive in full
    // moves nothing: the next poll asks again from the same cursor, and a session that has really
    // gone fails that poll's connect. It is named on standard error when the session stops
    // answering, once for each run of such polls rather than on every one.
    let mut cursor = first.head;
    let mut gaps = first.gaps;
    let mut unanswering = crate::cli::Unanswering::new();
    loop {
        std::thread::sleep(FOLLOW_INTERVAL);
        let snap = match (view.read)(&socket, Some(cursor)) {
            Ok(s) => {
                unanswering.answered(&pid);
                s
            }
            // Only a session that is gone ends the follow, as for `sbx net logs`: one that was
            // reached and answered with an error, or could not be asked this time, has stalled,
            // and its events are shown when it answers again.
            Err(e) if !crate::sandbox::control::session_gone(&e) => {
                if unanswering.stalled(pid) {
                    crate::cli::warn_unanswered(
                        view.verb,
                        pid,
                        &e,
                        "its events are shown when it answers again",
                    );
                }
                continue;
            }
            Err(_) => {
                if !json {
                    let mut out = std::io::stdout().lock();
                    let (dim, r) = (pal.dim, pal.reset);
                    let _ = writeln!(out, "  {dim}(session {pid} ended){r}");
                }
                return ExitCode::SUCCESS;
            }
        };
        let found = new_gaps(&mut gaps, snap.gaps);
        let mut out = std::io::stdout().lock();
        let wrote = (|| -> std::io::Result<()> {
            if snap.dropped > 0 && !json {
                let (dim, r) = (pal.dim, pal.reset);
                writeln!(
                    out,
                    "  {dim}({} earlier event(s) evicted from the ring before this poll){r}",
                    snap.dropped
                )?;
            }
            if !json {
                write_gaps(&mut out, "", &found, pal)?;
            }
            for e in &snap.events {
                (view.write_event)(&mut out, pid, e, json, pal)?;
            }
            out.flush()
        })();
        drop(out);
        if let Err(e) = wrote {
            // A closed downstream pipe (`… | head`) ends the follow cleanly; any other failure is a
            // failure of the verb's output, exit 1 ([`crate::cli::note_output_failure`]).
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
        if json {
            warn_evicted(view.verb, pid, snap.dropped);
            warn_gaps(view.verb, pid, &found);
        }
        cursor = snap.head;
    }
}

/// Say on standard error what the header of a finished session's view says of its record, for a
/// read under `--json`, which writes no header: that `pid` names more than one session and this is
/// the latest, and that the record stopped before the session did. The objects alone read as the
/// whole of the one session there is.
fn warn_of_record(verb: &str, pid: u32, reused: bool, truncated: bool) {
    if reused {
        diag::warn(&format!(
            "{verb}: more than one session recorded under pid {pid}; showing the most recent"
        ));
    }
    if truncated {
        diag::warn(&format!(
            "{verb}: {}",
            cut_short(&format!("the record of session {pid}"))
        ));
    }
}

/// What a view says of `record`, one the session went on without.
fn cut_short(record: &str) -> String {
    format!(
        "{record} stops before the session does, at its size cap or where it could not be written, \
         so its last events are missing"
    )
}

/// Say on standard error that `n` events of session `pid` were evicted before a read under `--json`
/// could see them, and nothing when there are none. The human view says it in the stream; an object
/// stream has no line for it, and one that starts late or skips reads as the whole record.
fn warn_evicted(verb: &str, pid: u32, n: u64) {
    if n > 0 {
        diag::warn(&format!(
            "{verb}: {n} earlier event(s) of session {pid} were evicted from the ring before this \
             read, so they are not shown"
        ));
    }
}

/// Write, for the merged view, each feed of `evicted` whose ring let events go before this
/// `asking`, a read or a poll, could see them, with how many. Named as its gaps are: what was lost
/// of the files an agent wrote says nothing of what was decided about its requests.
fn write_evicted(
    out: &mut dyn Write,
    evicted: &[(&str, u64)],
    asking: &str,
    pal: &style::Palette,
) -> std::io::Result<()> {
    let (dim, r) = (pal.dim, pal.reset);
    for (name, n) in evicted {
        writeln!(
            out,
            "  {dim}{name}: {n} earlier event(s) evicted from its ring before this {asking}{r}"
        )?;
    }
    Ok(())
}

/// Write a line for each gap of a feed ([`crate::sandbox::lens::Gap`]), the time it was found and
/// what is missing, led by `feed` where a view shows several.
fn write_gaps(
    out: &mut dyn Write,
    feed: &str,
    gaps: &[Gap],
    pal: &style::Palette,
) -> std::io::Result<()> {
    let (warn, r) = (pal.warn, pal.reset);
    gaps.iter().try_for_each(|gap| {
        let at = crate::format_log_time(gap.at_epoch_ms);
        writeln!(out, "  {warn}{feed}! {at}  {}{r}", diag::visible(&gap.said))
    })
}

/// [`write_gaps`] for a read under `--json`, whose objects are events: on standard error.
fn warn_gaps(verb: &str, pid: u32, gaps: &[Gap]) {
    for gap in gaps {
        let at = crate::format_log_time(gap.at_epoch_ms);
        let said = diag::visible(&gap.said);
        diag::warn(&format!("{verb}: session {pid}, at {at}: {said}"));
    }
}

/// The gaps of `now` that `held` does not have, which it then has. A session gives all of its gaps
/// at every read, so a follow says each of them once.
fn new_gaps(held: &mut Vec<Gap>, now: Vec<Gap>) -> Vec<Gap> {
    let new: Vec<Gap> = now.into_iter().filter(|gap| !held.contains(gap)).collect();
    held.extend(new.iter().cloned());
    new
}

/// A finished session: its record, read once.
///
/// `--follow` is accepted and says why it did nothing rather than being refused. A file whose writer
/// is gone will never grow, so polling it would be a spinner over a fixed answer; refusing the flag
/// outright would break the ordinary habit of leaving `-f` on a command one re-runs.
///
/// A `truncated=` record is announced the way an eviction gap is on the live path: the events shown
/// are true, and what is missing is stated rather than left to be inferred from a tail that stops.
fn record_view<E: crate::sandbox::lens::Event>(
    view: &LogView<E>,
    pid: u32,
    path: &Path,
    reused: bool,
    asked: Asked,
    pal: &style::Palette,
) -> ExitCode {
    let Asked {
        limit,
        follow,
        json,
    } = asked;
    let record = match crate::sandbox::lens::read_record::<E>(path) {
        Ok(r) => r,
        Err(e) => {
            diag::error(&unread_record(view.verb, path, &e));
            return ExitCode::FAILURE;
        }
    };
    let mut out = std::io::stdout().lock();
    let wrote = (|| -> std::io::Result<()> {
        if !json {
            let (h, dim, r) = (pal.head, pal.dim, pal.reset);
            writeln!(
                out,
                "{h}{} — session {pid} (ended) {}{r}",
                view.feed,
                diag::visible(&record.project)
            )?;
            if reused {
                writeln!(
                    out,
                    "  {dim}(more than one session recorded under pid {pid}; showing the most \
                     recent){r}"
                )?;
            }
            if record.truncated {
                writeln!(out, "  {dim}({}){r}", cut_short("this record"))?;
            }
            write_gaps(&mut out, "", &record.gaps, pal)?;
            if follow {
                writeln!(
                    out,
                    "  {dim}(nothing is writing this record any more, so there is nothing to \
                     follow){r}"
                )?;
            }
        }
        for e in crate::cli::latest(&record.events, limit) {
            (view.write_event)(&mut out, pid, e, json, pal)?;
        }
        out.flush()
    })();
    if let Err(e) = wrote {
        // A closed downstream pipe (`… | head`) ends the view cleanly; any other failure is a
        // failure of the verb's output, exit 1 ([`crate::cli::note_output_failure`]).
        crate::cli::note_output_failure(&e);
        return ExitCode::SUCCESS;
    }
    if json {
        warn_of_record(view.verb, pid, reused, record.truncated);
        warn_gaps(view.verb, pid, &record.gaps);
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------------------------
// The merged view: `sbx logs`
// ---------------------------------------------------------------------------------------------

/// One event of one session, flattened out of whichever feed saw it.
///
/// The feeds record different things and none of them is reshaped here: what they share is
/// already the same shape — a stamp, a short fixed token, and one field of free text — because each
/// was built to put its verbatim field last on the wire. This is that shape named, so every feed can
/// be sorted into one column of time.
pub(crate) struct Row {
    /// When the event **happened**, in epoch milliseconds. The merge key, and the reason every feed
    /// was brought to one unit first: sorting a second-resolution stamp against millisecond ones
    /// misplaces rows silently. For a task invocation this is when it *began*, not when its entry
    /// was written — an invocation is recorded at its end, and filing it there would put a slow one
    /// after everything that ran while it was still going.
    pub(crate) at_epoch_ms: u128,
    /// Which feed saw it, as the column prints it.
    pub(crate) feed: &'static str,
    /// The feed's own short verdict/kind token, unchanged: `deny`, `exec`, `write`, `sign`, `exit=0`.
    pub(crate) token: String,
    /// The feed's verbatim field: a host, a command, a path, a key comment, an operation name.
    pub(crate) subject: String,
    /// The event itself, where a view can act on what was decided about it.
    pub(crate) about: Option<About>,
}

/// The event a [`Row`] was made from, whole: the text of a row is for a person to read, and holds
/// neither what a rule is made of nor whose refusal it was.
pub(crate) enum About {
    /// A request, and what the network rules decided of it.
    Request(Box<crate::sandbox::control::LogEvent>),
    /// A program that started, or was kept from it.
    Program(crate::sandbox::proc_control::ExecEvent),
}

/// What the token of a [`Row`] says of the event, whichever feed wrote it: a refusal has to read as
/// one at a glance in a column mixing every source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    /// It was let through.
    Let,
    /// It was refused, or failed.
    Refused,
    /// It waits, or waited, for a person, or it is for one to look into.
    Asked,
    /// It is what happened, and nothing was decided about it.
    Seen,
}

/// The token of a credential seen where it is not covered, in a WebSocket or in a cleartext request:
/// a report, not a decision.
const SECRET: &str = "secret";

impl Row {
    /// What this row's token says of its event. The decision feeds share their verdict words, so one
    /// reading serves them all.
    pub(crate) fn tone(&self) -> Tone {
        match self.token.as_str() {
            "allow" => Tone::Let,
            "deny" | "blocked" | "error" | "refuse" | "refused" => Tone::Refused,
            "ask" | SECRET => Tone::Asked,
            _ => Tone::Seen,
        }
    }
}

/// Read one feed past a cursor, its session given a time to answer.
type FeedRead = fn(&Path, Option<u64>, Duration) -> std::io::Result<FeedRows>;

/// What a feed that answered hands back.
#[derive(Default)]
pub(crate) struct FeedRows {
    /// Its rows past the cursor.
    pub(crate) rows: Vec<Row>,
    /// The cursor to come back with, `None` when this feed cannot be followed: it answered, and its
    /// rows are good, but it handed back no cursor. Reading that as zero would re-ask for everything
    /// on every poll and print the same rows again; declining to follow shows them once and stops
    /// polling it, which is the honest reading of a source that cannot tell us what is new. It is not
    /// the feed ending, and the view says so: see [`FollowEnd`].
    pub(crate) head: Option<u64>,
    /// How many events it evicted before this read could see them.
    pub(crate) evicted: u64,
    /// What it did not see, all of it whatever the cursor.
    pub(crate) gaps: Vec<Gap>,
}

/// What a feed left on disk of a session that has ended.
pub(crate) struct RecordRows {
    pub(crate) rows: Vec<Row>,
    /// Whether the record was cut short, by the size cap or a failed write, which a view states
    /// rather than letting a reader infer it from a tail that stops.
    pub(crate) cut: bool,
    /// What the feed did not see while the session ran.
    pub(crate) gaps: Vec<Gap>,
}

impl RecordRows {
    /// The rows `map` makes of each event of `record`.
    fn of<E, R: IntoIterator<Item = Row>>(
        record: crate::sandbox::lens::Record<E>,
        map: impl Fn(E) -> R,
    ) -> Self {
        RecordRows {
            rows: record.events.into_iter().flat_map(map).collect(),
            cut: record.truncated,
            gaps: record.gaps,
        }
    }
}

/// How long a feed is given to answer the command line, which a person can interrupt.
const ANSWERS_WITHIN: Duration = Duration::from_secs(10);

/// How a feed answers for a session that has ended: where its records live, and how to turn one into
/// merged rows.
type RecordRead = (
    fn(&Path) -> PathBuf,
    fn(&Path) -> std::io::Result<RecordRows>,
);

/// One feed of the merged view, and where it stands.
pub(crate) struct Feed {
    pub(crate) name: &'static str,
    socket: PathBuf,
    /// Why this feed might not be there — the sentence that separates "nothing happened" from
    /// "nothing was ever watching", which is the single most misleading thing a merged view can get
    /// wrong. Each feed keeps its own wording, because the remedy differs.
    pub(crate) absent: &'static str,
    read: FeedRead,
    /// Why this feed has nothing for a session that has **ended** — a different sentence from
    /// [`absent`](Feed::absent), which explains a live session with no such lens. A feed that keeps
    /// no record says so here, so its silence is never read as a quiet session.
    pub(crate) no_record: &'static str,
    /// Where this feed's directory is, and how to read a record out of it. Every feed has one; the
    /// `Option` is what a feed added later, before it records anything, would use.
    record: Option<RecordRead>,
    /// The cursor to read past, or `None` once this feed is gone: either it was never stood up, or
    /// it ended while the others ran on. A gone feed is never polled again.
    cursor: Option<u64>,
    /// The gaps this view has said already ([`new_gaps`]).
    gaps: Vec<Gap>,
}

/// What one feed of a running session answered.
pub(crate) enum Answered {
    /// It answered whole.
    Whole(FeedRows),
    /// Nobody serves it: nothing stood it up, or it ended.
    Gone,
    /// It was reached and did not answer in full. Its events past the cursor are still to be read.
    Cut(std::io::Error),
}

/// What one feed left on disk of a session that has ended.
pub(crate) enum Recorded {
    /// It left a record, and this is what it holds.
    Rows(RecordRows),
    /// It left none, for the reason [`Feed::no_record`] gives.
    Nothing,
    /// Its record is there and cannot be read, which is not the same as one the lens never wrote:
    /// the file and what failed, for a person.
    Unreadable(String),
}

impl Feed {
    /// Read what this feed recorded of the session `pid` was at `ticks`, in the project filed under
    /// `project`. The incarnation is the caller's to resolve, once for every feed, so that a pid the
    /// kernel has reused cannot hand one lens's file from one session and another lens's from the
    /// next.
    pub(crate) fn recorded(
        &self,
        data_dir: &Path,
        project: &str,
        pid: u32,
        ticks: u64,
    ) -> Recorded {
        let Some((dir, read)) = self.record else {
            return Recorded::Nothing;
        };
        let dir = dir(data_dir);
        // The file this lens holds for that session, read; failing that, the file and what failed,
        // when the lookup answered none because the file is there and its header cannot be read.
        let opened = match crate::sandbox::lens::record_of_session(&dir, project, pid, ticks) {
            Some(path) => read(&path).map_err(|e| Some((path, e))),
            None => Err(crate::sandbox::lens::unreadable_record(&dir, pid, ticks)),
        };
        match opened {
            Ok(held) => Recorded::Rows(held),
            // One gone since it was found is absent like any other.
            Err(Some((path, e))) if e.kind() != std::io::ErrorKind::NotFound => {
                Recorded::Unreadable(format!(
                    "cannot read the session record {}: {e}",
                    diag::visible_path(&path)
                ))
            }
            Err(_) => Recorded::Nothing,
        }
    }

    /// Ask this feed for what is past `after`, or for its whole window, giving its session `within`
    /// to answer.
    pub(crate) fn ask(&self, after: Option<u64>, within: Duration) -> Answered {
        match (self.read)(&self.socket, after, within) {
            Ok(rows) => Answered::Whole(rows),
            // Whoever stood a feed up unlinks its socket as it goes, and a connect on this machine
            // does not fail in passing.
            Err(e) if crate::sandbox::control::session_gone(&e) => Answered::Gone,
            Err(e) => Answered::Cut(e),
        }
    }
}

/// One lens feed of a running session as merged rows, read over its control socket.
fn lens_rows<E: crate::sandbox::lens::Event>(
    socket: &Path,
    after: Option<u64>,
    within: Duration,
    map: fn(E) -> Row,
) -> std::io::Result<FeedRows> {
    let snap = crate::sandbox::lens::read_log_within::<E>(socket, after, within)?;
    Ok(FeedRows {
        rows: snap.events.into_iter().map(map).collect(),
        head: Some(snap.head),
        evicted: snap.dropped,
        gaps: snap.gaps,
    })
}

/// One feed's session record read into merged rows: the same mapping its socket read makes, over
/// the file instead of the ring.
fn record_rows<E: crate::sandbox::lens::Event>(
    path: &Path,
    map: fn(E) -> Row,
) -> std::io::Result<RecordRows> {
    let record = crate::sandbox::lens::read_record::<E>(path)?;
    Ok(RecordRows::of(record, |e| [map(e)]))
}

/// One `fs` event as a merged row. Named rather than inlined because the socket read and the
/// record read make the same mapping, and a view where the two diverged would show one session two
/// ways depending on whether it was still running.
fn fs_row(e: crate::sandbox::fs_control::FsEvent) -> Row {
    Row {
        at_epoch_ms: e.at_epoch_ms,
        feed: "fs",
        token: e.kind.token().to_string(),
        subject: e.path,
        about: None,
    }
}

/// The `fs` feed of a session that has ended, read from the record it left behind.
fn record_fs_rows(path: &Path) -> std::io::Result<RecordRows> {
    record_rows(path, fs_row)
}

/// One `proc` event as a merged row. Named rather than inlined because the socket read and the
/// record read make the same mapping, and a view where the two diverged would show one session two
/// ways depending on whether it was still running.
fn proc_row(e: crate::sandbox::proc_control::ExecEvent) -> Row {
    Row {
        at_epoch_ms: e.at_epoch_ms,
        feed: "proc",
        token: e.verdict.clone(),
        subject: e.command.clone(),
        about: Some(About::Program(e)),
    }
}

/// The `proc` feed of a session that has ended, read from the record it left behind.
fn record_proc_rows(path: &Path) -> std::io::Result<RecordRows> {
    record_rows(path, proc_row)
}

/// One `ssh` event as a merged row. Named rather than inlined because the socket read and the
/// record read make the same mapping, and a view where the two diverged would show one session two
/// ways depending on whether it was still running.
fn ssh_row(e: crate::sandbox::sshagent_control::AgentEvent) -> Row {
    Row {
        at_epoch_ms: e.at_epoch_ms,
        feed: "ssh",
        token: e.kind.token().to_string(),
        subject: e.detail,
        about: None,
    }
}

/// The `ssh` feed of a session that has ended, read from the record it left behind.
fn record_ssh_rows(path: &Path) -> std::io::Result<RecordRows> {
    record_rows(path, ssh_row)
}

/// One `broker` event as a merged row. Named rather than inlined because the socket read and the
/// record read make the same mapping, and a view where the two diverged would show one session two
/// ways depending on whether it was still running.
fn broker_row(e: crate::sandbox::broker_control::BrokerEvent) -> Row {
    Row {
        at_epoch_ms: e.at_epoch_ms,
        feed: "broker",
        token: e.kind.token().to_string(),
        subject: e.detail,
        about: None,
    }
}

/// The `broker` feed of a session that has ended, read from the record it left behind.
fn record_broker_rows(path: &Path) -> std::io::Result<RecordRows> {
    record_rows(path, broker_row)
}

/// One `signer` event as a merged row. Named rather than inlined because the socket read and the
/// record read make the same mapping, and a view where the two diverged would show one session two
/// ways depending on whether it was still running.
fn signer_row(e: crate::sandbox::signer_control::SignerEvent) -> Row {
    Row {
        at_epoch_ms: e.at_epoch_ms,
        feed: "signer",
        token: e.kind.token().to_string(),
        subject: e.detail,
        about: None,
    }
}

/// The `signer` feed of a session that has ended, read from the record it left behind.
fn record_signer_rows(path: &Path) -> std::io::Result<RecordRows> {
    record_rows(path, signer_row)
}

/// One egress decision as merged rows: its own, then one for each configured secret seen crossing
/// its WebSocket. Named rather than inlined for the reason the lens feeds' twins are: the socket
/// read and the record read make the same mapping, and a view where the two diverged would show one
/// session two ways depending on whether it was still running.
///
/// A secret has a row of its own because the decision's says nothing of it: an `allow` in its
/// column of allows is where nobody looks for a leak. It carries the decision's time, the only one
/// known of it, and its destination, since a view of the last rows can hold it without the other.
///
/// The decision's row ends with what arrived after it was made and is known by the time of this
/// read: the upstream status, then the program that held the connection. A finished session's
/// record is read through this view alone, so what it carries is shown here or nowhere. The query
/// of the URL is the one part left out, as `sbx net logs` leaves it out unless it is asked for
/// ([`super::net::display_log_path`]); the event the row is about keeps it.
fn net_rows(e: crate::sandbox::control::LogEvent) -> Vec<Row> {
    let destination = format!("{}:{}", e.host, e.port);
    let mut subject = destination.clone();
    if let (Some(method), Some(path)) = (&e.method, &e.path) {
        let path = super::net::display_log_path(path, false);
        subject.push_str(&format!("  {method} {path}"));
    }
    // The reason is a stable category token, never a rule's text or a secret's name — and it is the
    // whole value of a refusal line: `deny` alone does not say what to change. The verdicts whose
    // reason only spells the verdict again are the type's own rule, so this view and `sbx net logs`
    // cannot drift into rendering one event two ways.
    if !e.verdict.reason_restates_verdict() {
        subject.push_str(&format!("  ({})", e.reason));
    }
    if let Some(status) = e.status {
        subject.push_str(&format!("  {status}"));
    }
    if let Some(exe) = &e.caller {
        subject.push_str(&format!("  by {exe}"));
    }
    let row = |token: &str, subject| Row {
        at_epoch_ms: e.at_epoch_ms,
        feed: "net",
        token: token.to_string(),
        subject,
        about: None,
    };
    let mut rows = vec![row(e.verdict.as_str(), subject)];
    rows.extend(
        e.secrets_seen
            .iter()
            .map(|seen| row(SECRET, format!("{destination}  {}", secret_crossing(seen)))),
    );
    let credential = [credential_in_clear(&e), credential_given_up(&e)];
    let said = credential.into_iter().flatten();
    rows.extend(said.map(|said| row(SECRET, format!("{destination}  {said}"))));
    rows[0].about = Some(About::Request(Box::new(e)));
    rows
}

/// What every view says of an allowed `http://` request that carried a credential, `None` for any
/// other event. The request went out, so this is a report as [`secret_crossing`] is.
pub(crate) fn credential_in_clear(e: &crate::sandbox::control::LogEvent) -> Option<&'static str> {
    (e.reason == crate::sandbox::control::CREDENTIAL_IN_CLEAR).then_some(
        "a credential went out unencrypted: `http://` lets anyone on the way to this host read it",
    )
}

/// What every view says of a request whose credential was refused and is given up, `None` for any
/// other event. Why is in the warning the launch printed, which names the credential.
pub(crate) fn credential_given_up(e: &crate::sandbox::control::LogEvent) -> Option<&'static str> {
    e.credential_not_renewed.then_some(
        "the destination refused the credential sbx put on this request, and sbx could not renew it",
    )
}

/// What every view says of a configured secret seen crossing a WebSocket. It names the credential,
/// never its value, and says what was not done: unlike the two HTTP tripwires, nothing was refused
/// or masked.
pub(crate) fn secret_crossing(seen: &crate::sandbox::control::SecretSighting) -> String {
    let way = match seen.way {
        crate::sandbox::control::SecretWay::Out => "cage → upstream",
        crate::sandbox::control::SecretWay::Back => "upstream → cage",
    };
    format!(
        "secret `{}` crossed this websocket ({way}); it was NOT blocked or masked",
        seen.name
    )
}

/// A finished session's egress decisions, read from the record the proxy left behind. Muted refusals
/// are absent by construction: `mute` is `dontaudit`, so they are counted and never written.
fn record_net_rows(path: &Path) -> std::io::Result<RecordRows> {
    let record = crate::sandbox::control::read_record(path)?;
    Ok(RecordRows::of(record, net_rows))
}

fn read_net_rows(socket: &Path, after: Option<u64>, within: Duration) -> std::io::Result<FeedRows> {
    // Muted refusals and captured traffic stay out: this view is the shape of a session's activity.
    // One request is opened up with `sbx net logs --all --with-body`, or from its line in the
    // console. Asking for neither keeps the read cheap and the column honest about what the default
    // egress view shows.
    //
    // A first read asks from the start rather than for the tail: the session counts what it evicted
    // against a cursor alone, and a tail read would pass what is left of the log for all of it.
    let from = Some(after.unwrap_or(0));
    let snap =
        crate::sandbox::control::read_log_within(socket, from, None, false, false, None, within)?;
    Ok(FeedRows {
        rows: snap.events.into_iter().flat_map(net_rows).collect(),
        head: Some(snap.head),
        evicted: snap.dropped,
        gaps: Vec::new(),
    })
}

/// One task invocation as a merged row, shared by the socket read and the record read.
fn task_row(e: crate::sandbox::task_control::LogEntry) -> Row {
    Row {
        at_epoch_ms: e.started_epoch_ms,
        feed: "task",
        token: match (e.refused.is_some(), e.cut) {
            (true, _) => "refused".to_string(),
            (_, true) => "cut".to_string(),
            _ => format!("exit={}", e.exit),
        },
        subject: match e.refused {
            Some(reason) => format!("{}  ({reason})", e.task),
            None if e.cut => format!("{}  (the session ended before it did)", e.task),
            None => e.task,
        },
        about: None,
    }
}

/// A finished session's task invocations, read from the record the plane left behind.
fn record_task_rows(path: &Path) -> std::io::Result<RecordRows> {
    let record = crate::sandbox::task_control::read_record(path)?;
    Ok(RecordRows::of(record, |e| [task_row(e)]))
}

fn read_task_rows(
    socket: &Path,
    after: Option<u64>,
    within: Duration,
) -> std::io::Result<FeedRows> {
    let (entries, head, evicted) =
        crate::sandbox::task_control::read_entries_within(socket, after, within)?;
    let rows: Vec<Row> = entries.into_iter().map(task_row).collect();
    // A plane that predates the append cursor answers with no `head=`, and rows all the same. Zero
    // with nothing to show is simply an empty log and follows fine; zero *with* rows is that older
    // plane, which has no way to say what is new — so it is read once and not followed.
    let head = match head == 0 && !rows.is_empty() {
        true => None,
        false => Some(head),
    };
    Ok(FeedRows {
        rows,
        head,
        evicted,
        gaps: Vec::new(),
    })
}

/// The feed names `--feed` selects from, in the order [`feeds_for`] builds them.
///
/// Named separately because completion needs the vocabulary without a session to read: a feed
/// carries a socket path, which takes a data directory and a pid that a shell completing a flag
/// has neither of. `feeds_and_names_agree` pins the two together, so a feed added to one cannot
/// become a value the CLI accepts and the completion never offers.
pub(crate) const FEED_NAMES: &[&str] = &["proc", "signer", "net", "fs", "ssh", "broker", "task"];

/// Every feed of one session, in the order their columns read best when two events share a
/// millisecond: what the agent reached for, then what was decided about it.
///
/// That is why `signer` precedes `net`, which reads oddly until the order the proxy works in is
/// spelled out: a request's credential is formed *before* its allow is recorded, on all three
/// planes, and a refusal to form one is recorded before the `blocked` it causes. Two events of the
/// same request can share a millisecond, and the pair must not read as the effect preceding its
/// cause.
pub(crate) fn feeds_for(data_dir: &Path, pid: u32) -> Vec<Feed> {
    vec![
        Feed {
            name: "proc",
            socket: crate::sandbox::proc_control::proc_control_socket(data_dir, pid),
            absent: "not observed — relaunch with `--observe`, a `[proc] mode` other than `off` or an `[fs] scan` to record what it execs",
            read: |socket, after, within| lens_rows(socket, after, within, proc_row),
            no_record: "no record — the exec lens did not run (`--observe`, a `[proc] mode` or an `[fs] scan`), or the launch had no `[observe] record`",
            record: Some((
                crate::sandbox::proc_control::proc_control_dir,
                record_proc_rows,
            )),
            cursor: Some(0),
            gaps: Vec::new(),
        },
        Feed {
            name: "signer",
            socket: crate::sandbox::signer_control::signer_control_socket(data_dir, pid),
            absent: "no signer plugin — no credential in this config declares `sign`",
            read: |socket, after, within| lens_rows(socket, after, within, signer_row),
            no_record: "no record — no credential in that config declared `sign`, or the launch had no `[observe] record`",
            record: Some((
                crate::sandbox::signer_control::signer_control_dir,
                record_signer_rows,
            )),
            cursor: Some(0),
            gaps: Vec::new(),
        },
        Feed {
            name: "net",
            socket: crate::sandbox::control::control_socket(data_dir, pid),
            absent: "no filtering egress posture — `[network] mode` decides nothing to record",
            read: read_net_rows,
            no_record: "no record — that config had no filtering `[network] mode`, or the launch \
                        had no `[observe] record`",
            record: Some((crate::sandbox::control::control_dir, record_net_rows)),
            cursor: Some(0),
            gaps: Vec::new(),
        },
        Feed {
            name: "fs",
            socket: crate::sandbox::fs_control::fs_control_socket(data_dir, pid),
            absent: "not observed — relaunch with `--observe` to record what it writes",
            read: |socket, after, within| lens_rows(socket, after, within, fs_row),
            no_record: "no record — the file lens did not run (`--observe`), or the launch had no `[observe] record`",
            record: Some((crate::sandbox::fs_control::fs_control_dir, record_fs_rows)),
            cursor: Some(0),
            gaps: Vec::new(),
        },
        Feed {
            name: "ssh",
            socket: crate::sandbox::sshagent_control::agent_control_socket(data_dir, pid),
            absent: "no ssh-agent broker — this config has no `[ssh_agent] allow`, or its launch said why none stands",
            read: |socket, after, within| lens_rows(socket, after, within, ssh_row),
            no_record: "no record — that config granted no key (`[ssh_agent] allow`), or the launch had no `[observe] record`",
            record: Some((
                crate::sandbox::sshagent_control::agent_control_dir,
                record_ssh_rows,
            )),
            cursor: Some(0),
            gaps: Vec::new(),
        },
        Feed {
            name: "broker",
            socket: crate::sandbox::broker_control::broker_control_socket(data_dir, pid),
            absent: "no broker plugin — this config has no `[broker.<name>]`",
            read: |socket, after, within| lens_rows(socket, after, within, broker_row),
            no_record: "no record — that config declared no `[broker.<name>]`, or the launch had no `[observe] record`",
            record: Some((
                crate::sandbox::broker_control::broker_control_dir,
                record_broker_rows,
            )),
            cursor: Some(0),
            gaps: Vec::new(),
        },
        Feed {
            name: "task",
            socket: crate::sandbox::task_control::log_socket(data_dir, pid),
            absent: "no declared operations — this config has no `[task]`",
            read: read_task_rows,
            no_record: "no record — that config declared no `[task]`, or the launch had no \
                        `[observe] record`",
            record: Some((crate::sandbox::task_control::tasks_dir, record_task_rows)),
            cursor: Some(0),
            gaps: Vec::new(),
        },
    ]
}

/// Where every lens keeps its records, under `data_dir`.
pub(crate) fn record_dirs(data_dir: &Path) -> Vec<PathBuf> {
    feeds_for(data_dir, 0)
        .iter()
        .filter_map(|feed| feed.record.map(|(dir, _)| dir(data_dir)))
        .collect()
}

/// Width of the token column: the widest token any feed emits (`blocked`, `observe`, `exit=-1`),
/// so the verbatim subjects line up whatever mix of feeds a session has.
const TOKEN_WIDTH: usize = 8;

/// Write one merged row: a JSON object per line (so a `--follow` stream is valid NDJSON), or the
/// human row. Returns the write result so the caller ends cleanly on a closed pipe.
fn write_row(
    out: &mut dyn Write,
    session_pid: u32,
    row: &Row,
    json: bool,
    pal: &style::Palette,
) -> std::io::Result<()> {
    if json {
        let obj = serde_json::json!({
            "session_pid": session_pid,
            "at_epoch_ms": crate::cli::json_epoch_ms(row.at_epoch_ms),
            "feed": row.feed,
            "token": row.token,
            "subject": row.subject,
        });
        writeln!(out, "{obj}")
    } else {
        let (dim, r) = (pal.dim, pal.reset);
        let time = crate::format_log_time(row.at_epoch_ms);
        let hue = match row.tone() {
            Tone::Let => pal.ok,
            Tone::Refused => pal.err,
            Tone::Asked => pal.warn,
            Tone::Seen => pal.dim,
        };
        writeln!(
            out,
            "  {dim}{time}{r}  {dim}{:<4}{r}  {hue}{:<TOKEN_WIDTH$}{r}  {}",
            row.feed, row.token, row.subject
        )
    }
}

/// The refusal for a merged view in which every feed that was read turned out to be absent.
///
/// `--feed` narrows the list *before* the read, so with a filter in play the unfiltered sentence
/// would state a property of the whole session on the strength of a subset of it — telling an
/// operator that a session records nothing while the very next `sbx logs` prints its egress rows.
/// The filtered wording names what was consulted and claims nothing about the rest.
fn nothing_recorded_message(pid: u32, filtered: bool, consulted: &[&str]) -> String {
    if filtered {
        return format!(
            "sbx: logs: session {pid} is not recording {}.",
            consulted.join(", ")
        );
    }
    format!("sbx: logs: session {pid} is recording nothing.")
}

/// `sbx logs [<id>] [--feed <a,b,…>] [-n|--lines <N>] [-f|--follow] [--json]`: one session's feeds,
/// interleaved in time.
///
/// This reads; it stands nothing up. Every feed it shows is one a launch already decided to run, and
/// a feed that is not running is *named* rather than passed over — an empty column and an absent one
/// look identical, and telling them apart is most of what this view is for.
pub(crate) fn run_merged(args: &[OsString]) -> ExitCode {
    let mut json = false;
    let mut follow = false;
    let mut id: Option<&str> = None;
    let mut limit: Option<usize> = None;
    let mut only: Option<Vec<String>> = None;
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        match a.to_str() {
            Some("--json") => json = true,
            Some("-f") | Some("--follow") => follow = true,
            Some(flag @ ("-n" | "--lines")) => match crate::cli::line_count(rest.next(), flag) {
                Ok(n) => limit = Some(n),
                Err(why) => {
                    diag::error(&format!("sbx: logs: {why}"));
                    return ExitCode::from(2);
                }
            },
            Some("--feed") => {
                let names = "a comma-separated list of feed names";
                match crate::cli::option_value(rest.next(), "logs", "--feed", names) {
                    Ok(v) => only = Some(v.split(',').map(|s| s.trim().to_string()).collect()),
                    Err(why) => {
                        diag::error(&why);
                        return ExitCode::from(2);
                    }
                }
            }
            Some(s) if !s.starts_with('-') => {
                if id.is_some() {
                    diag::error(&format!(
                        "sbx: logs: at most one session id, and {s:?} is a second one"
                    ));
                    return ExitCode::from(2);
                }
                id = Some(s);
            }
            // The token itself, as in the per-lens views.
            _ => {
                diag::error(&format!("sbx: logs: unexpected argument {a:?}"));
                err!("{}", help::page_usage(&["logs"]).unwrap_or_default());
                return ExitCode::from(2);
            }
        }
    }

    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let data_dir = layout.data_dir();
    let project = match crate::current_project() {
        Ok(canon) => canon,
        Err(code) => return code,
    };
    let sessions = match live_sessions(data_dir) {
        Ok(s) => s,
        Err(code) => return code,
    };
    // Resolved through the same door one lens's view uses, so `sbx logs` and `sbx proc logs` accept
    // exactly the same ids. Every lens's directory is consulted, not just one: no single lens is the
    // one every session records — a launch with a broker and no `--observe` writes a broker record
    // and no exec record — so resolving on one directory would make such a session unnameable.
    let dirs = record_dirs(data_dir);
    let (pid, live, header, reused, ticks) =
        match resolve_source("logs", "logs", &sessions, id, &dirs, &dirs, &project) {
            Ok(Source::Live { pid, header }) => (pid, true, header, false, None),
            Ok(Source::Record {
                pid, reused, ticks, ..
            }) => (
                pid,
                false,
                format!("session {pid} (ended) {}", diag::visible_path(&project)),
                reused,
                Some(ticks),
            ),
            Err(code) => return code,
        };

    let mut feeds = feeds_for(data_dir, pid);
    if let Some(names) = &only {
        // A name nobody answers to is a typo, and silently showing fewer feeds than asked for is the
        // one failure this view cannot afford — the reader would read absence as quiet. The name is
        // typed, so the refusal writes it out.
        let known: Vec<&str> = feeds.iter().map(|f| f.name).collect();
        if let Some(bad) = names.iter().find(|n| !known.contains(&n.as_str())) {
            diag::error(&format!(
                "sbx: logs: no feed named `{}`",
                diag::visible(bad)
            ));
            diag::hint(&format!("       the feeds are: {}.", known.join(", ")));
            return ExitCode::from(2);
        }
        feeds.retain(|f| names.contains(&f.name.to_string()));
    }

    // The first read is the whole retained window of every feed. A connect failure here means that
    // feed was never stood up for this session, which each feed says in its own words below.
    let mut rows = Vec::new();
    let mut absent: Vec<(&str, &str)> = Vec::new();
    // Feeds that answered but handed back no cursor: shown once, then not polled again.
    let mut unfollowable: Vec<&str> = Vec::new();
    // Feeds whose ring no longer holds all of the session, each with how many events are missing.
    let mut evicted: Vec<(&str, u64)> = Vec::new();
    // What each feed did not see, by its own account.
    let mut gaps: Vec<(&str, Vec<Gap>)> = Vec::new();
    // Records that were cut short: named once, beside the feeds that are missing entirely.
    let mut truncated: Vec<&str> = Vec::new();
    // Feeds that were reached and did not answer in full: there, but nothing of theirs is shown,
    // since part of an answer would pass for all of it. A follow keeps their cursor at the start and
    // asks them again on every poll.
    let mut cut: Vec<(&'static str, std::io::Error)> = Vec::new();
    // Finished feeds whose record is there and cannot be read, each with why: none of their rows is
    // shown, and the view exits 1 as the single-feed view does.
    let mut unreadable: Vec<(&'static str, String)> = Vec::new();
    for feed in &mut feeds {
        // A running session is read from its ring, which holds what its record does and what has
        // not reached the disk yet; a finished one only exists as a file.
        let read = if live {
            match feed.ask(None, ANSWERS_WITHIN) {
                Answered::Whole(told) => {
                    if told.evicted > 0 {
                        evicted.push((feed.name, told.evicted));
                    }
                    if told.head.is_none() {
                        unfollowable.push(feed.name);
                    }
                    gaps.push((feed.name, new_gaps(&mut feed.gaps, told.gaps)));
                    Some((told.rows, told.head))
                }
                Answered::Gone => None,
                Answered::Cut(e) => {
                    cut.push((feed.name, e));
                    continue;
                }
            }
        } else {
            let key = crate::sandbox::egress_stats::project_key(&project);
            let recorded = match key.zip(ticks) {
                Some((key, ticks)) => feed.recorded(data_dir, key, pid, ticks),
                None => Recorded::Nothing,
            };
            match recorded {
                Recorded::Rows(held) => {
                    if held.cut {
                        truncated.push(feed.name);
                    }
                    gaps.push((feed.name, held.gaps));
                    // No cursor: a record nobody is writing has nothing to poll for.
                    Some((held.rows, None))
                }
                Recorded::Unreadable(why) => {
                    unreadable.push((feed.name, why));
                    feed.cursor = None;
                    continue;
                }
                Recorded::Nothing => None,
            }
        };
        match read {
            Some((batch, head)) => {
                rows.extend(batch);
                feed.cursor = head;
            }
            None => {
                absent.push((feed.name, if live { feed.absent } else { feed.no_record }));
                feed.cursor = None;
            }
        }
    }
    // "Recording nothing" is about feeds that did not **answer**, not about feeds that answered
    // without a cursor. A cursor is what `--follow` polls with; an older session's plane hands back
    // none and still returns its whole retained window, which the loop above has already collected.
    // Reading the missing cursor as a missing feed threw those rows away and told the reader the
    // session was recording nothing while holding its record in hand.
    if absent.len() == feeds.len() {
        let consulted: Vec<&str> = absent.iter().map(|(name, _)| *name).collect();
        diag::error(&nothing_recorded_message(pid, only.is_some(), &consulted));
        for (name, why) in &absent {
            diag::hint(&format!("       {name}: {why}"));
        }
        if only.is_some() {
            diag::hint(
                "       `--feed` narrowed the read to those; this session's other feeds were not \
                 consulted.",
            );
        }
        return ExitCode::from(2);
    }
    // A record that cannot be read beside feeds that hold nothing: nothing to show, and the reason
    // is the record, which is named rather than counted among the lenses that did not run.
    if !unreadable.is_empty() && absent.len() + unreadable.len() == feeds.len() {
        diag::error(&format!(
            "sbx: logs: session {pid}'s record of {} cannot be read, so nothing is shown.",
            unreadable
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        for (name, why) in &unreadable {
            diag::hint(&format!("       {name}: {why}"));
        }
        for (name, why) in &absent {
            diag::hint(&format!("       {name}: {why}"));
        }
        if only.is_some() {
            diag::hint(
                "       `--feed` narrowed the read to those; this session's other feeds were not \
                 consulted.",
            );
        }
        return ExitCode::FAILURE;
    }
    // Every feed is there or not, but none answered in full: what could be shown is nothing, and
    // saying so plainly beats a header over an empty column.
    if absent.len() + cut.len() == feeds.len() {
        diag::error(&format!(
            "sbx: logs: session {pid} did not answer in full on {}, so none of it is shown.",
            cut.iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        // Each cut feed with what it met, as the single-feed view names it: a refusal in the
        // session's own words, an answer cut short, or none in time.
        for (name, e) in &cut {
            diag::hint(&format!("       {name}: {e}"));
        }
        for (name, why) in &absent {
            diag::hint(&format!("       {name}: {why}"));
        }
        return ExitCode::from(2);
    }

    // Stable, so two events sharing a millisecond keep the order `feeds_for` puts them in — what the
    // agent reached for before what was decided about it.
    rows.sort_by_key(|r| r.at_epoch_ms);

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    {
        let mut out = std::io::stdout().lock();
        let wrote = (|| -> std::io::Result<()> {
            if !json {
                let (h, d, r) = (pal.head, pal.dim, pal.reset);
                let answered: Vec<&str> = feeds
                    .iter()
                    .filter(|f| !absent.iter().any(|(name, _)| *name == f.name))
                    .filter(|f| !cut.iter().any(|(name, _)| *name == f.name))
                    .filter(|f| !unreadable.iter().any(|(name, _)| *name == f.name))
                    .map(|f| f.name)
                    .collect();
                writeln!(out, "{h}feeds — {header}{r}")?;
                if reused {
                    writeln!(
                        out,
                        "  {d}(more than one session recorded under pid {pid}; showing the most \
                         recent){r}"
                    )?;
                }
                writeln!(
                    out,
                    "  {d}{}: {}{r}",
                    if live { "recording" } else { "recorded" },
                    answered.join(", ")
                )?;
                for (name, why) in &absent {
                    writeln!(out, "  {d}{name}: {why}{r}")?;
                }
                // A record that was cut short shows true events and stops early; saying which feed
                // was cut is the only thing that separates that from a session that went quiet.
                for name in &truncated {
                    writeln!(out, "  {d}{name}: {}{r}", cut_short("this record"))?;
                }
                write_evicted(&mut out, &evicted, "read", &pal)?;
                for (name, gaps) in &gaps {
                    write_gaps(&mut out, &format!("{name}: "), gaps, &pal)?;
                }
                for (name, _) in &unreadable {
                    writeln!(
                        out,
                        "  {d}{name}: its record cannot be read, so none of it is shown{r}"
                    )?;
                }
                for (name, _) in &cut {
                    writeln!(
                        out,
                        "  {d}{name}: its answer did not arrive in full, so none of it is shown{}{r}",
                        if follow {
                            " until a poll gets it whole"
                        } else {
                            ""
                        }
                    )?;
                }
                // Said out loud rather than left to look like a quiet feed: this one answered, and
                // what it showed is the whole of what it has to say here.
                for name in &unfollowable {
                    writeln!(
                        out,
                        "  {d}{name}: shown once, not followed — this session's plane predates the \
                         cursor `--follow` needs (it was launched by an earlier sbx){r}"
                    )?;
                }
            }
            for row in crate::cli::latest(&rows, limit) {
                write_row(&mut out, pid, row, json, &pal)?;
            }
            out.flush()
        })();
        if let Err(e) = wrote {
            // A reader gone ends the view cleanly; any other failure is a failure of the verb's
            // output, exit 1 ([`crate::cli::note_output_failure`]).
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
    }
    // `--json` writes no header, so what the header says is missing is named on standard error
    // instead: an object stream with none of a feed's rows reads as a quiet feed. A feed that is
    // not there is named when `--feed` asked for it; most sessions stand up two or three of them,
    // and naming the others at every read would bury the rest.
    if json {
        warn_of_record("logs", pid, reused, false);
        for name in &truncated {
            warn_of_record(&format!("logs: {name}"), pid, false, true);
        }
        if only.is_some() {
            for (name, why) in &absent {
                diag::warn(&format!("logs: {name}: {why}"));
            }
        }
        if follow {
            for name in &unfollowable {
                diag::warn(&format!(
                    "logs: {name}: session {pid} was launched by an earlier sbx, whose answer \
                     carries no cursor, so it is shown once and not followed"
                ));
            }
        }
        for (name, n) in &evicted {
            warn_evicted(&format!("logs: {name}"), pid, *n);
        }
        for (name, gaps) in &gaps {
            warn_gaps(&format!("logs: {name}"), pid, gaps);
        }
    }

    // Named on standard error whatever the format, with what failed: the header says only that the
    // feed is missing, it goes where the rows go, and `--json` writes none. A view that ends here
    // without one of its feeds exits 1, as a listing that could not read a session does.
    for (name, e) in &cut {
        crate::cli::warn_unanswered(
            "logs",
            pid,
            e,
            &format!(
                "its {name} rows are not shown{}",
                if follow {
                    " until a poll gets them whole"
                } else {
                    ""
                }
            ),
        );
    }
    for (name, why) in &unreadable {
        diag::error(&format!("sbx: logs: {name}: {why}"));
    }
    let shown = if unreadable.is_empty() && cut.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    if !follow {
        return shown;
    }

    // A finished session was read from files nobody is writing, so there is nothing to poll and
    // nothing *ended* while this view ran. Said in the record's own words rather than falling into
    // the loop below, whose `(session … ended)` is about a socket that closed under a live read.
    if !live {
        if !json {
            let mut out = std::io::stdout().lock();
            let (dim, r) = (pal.dim, pal.reset);
            let _ = writeln!(
                out,
                "  {dim}(nothing is writing these records any more, so there is nothing to \
                 follow){r}"
            );
        }
        return shown;
    }

    // Nothing left to poll before the first sleep: every feed either was not there or answered
    // without a cursor, and what was printed above is the whole of their record. Saying the session
    // ended here would report a live session as finished, so the follow declines instead. A feed
    // that did not answer in full still carries its cursor, so it is polled.
    if let Some(end) = follow_end(&feeds, !unfollowable.is_empty()) {
        if !json {
            let mut out = std::io::stdout().lock();
            let (dim, r) = (pal.dim, pal.reset);
            let _ = writeln!(out, "  {dim}({}){r}", end.note(pid));
        }
        return ExitCode::SUCCESS;
    }

    // Follow: poll every live feed past its own cursor, sort each round together, and stop when the
    // last one ends. The feeds are independent by construction — each owns its ring and its socket —
    // so one ending is not the session ending, and dropping it while the others run on is the whole
    // reason a cursor can go `None` here rather than the loop returning.
    //
    // The round's rows are written **before** its end is acted on. A feed can lose its cursor on a
    // *successful* read that handed back rows, so returning first discarded the batch just
    // collected and closed the view with a verdict about a session whose record it was holding.
    //
    // A feed that stops answering in full is named on standard error, once for each run of such
    // polls. One cut at the first read was named there already, so its run started there.
    let mut unanswering = crate::cli::Unanswering::new();
    for (name, _) in &cut {
        unanswering.stalled(*name);
    }
    loop {
        std::thread::sleep(FOLLOW_INTERVAL);
        let round = follow_round(&mut feeds, &mut unanswering);
        for (name, e) in &round.stalled {
            crate::cli::warn_unanswered(
                "logs",
                pid,
                e,
                &format!("its {name} rows are shown when that feed answers again"),
            );
        }
        let mut out = std::io::stdout().lock();
        let wrote = (|| -> std::io::Result<()> {
            if !json {
                write_evicted(&mut out, &round.evicted, "poll", &pal)?;
            }
            for (name, gaps) in round.gaps.iter().filter(|_| !json) {
                write_gaps(&mut out, &format!("{name}: "), gaps, &pal)?;
            }
            for row in &round.rows {
                write_row(&mut out, pid, row, json, &pal)?;
            }
            out.flush()
        })();
        drop(out);
        if let Err(e) = wrote {
            // A reader gone ends the view cleanly; any other failure is a failure of the verb's
            // output, exit 1 ([`crate::cli::note_output_failure`]).
            crate::cli::note_output_failure(&e);
            return ExitCode::SUCCESS;
        }
        if json {
            for (name, n) in &round.evicted {
                warn_evicted(&format!("logs: {name}"), pid, *n);
            }
            for (name, gaps) in &round.gaps {
                warn_gaps(&format!("logs: {name}"), pid, gaps);
            }
        }
        if let Some(end) = round.end {
            if !json {
                let mut out = std::io::stdout().lock();
                let (dim, r) = (pal.dim, pal.reset);
                let _ = writeln!(out, "  {dim}({}){r}", end.note(pid));
            }
            return ExitCode::SUCCESS;
        }
    }
}

/// Why a merged `--follow` stops: there is a difference between the feeds *ending* and their never
/// having been followable, and only one of them says anything about the session.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum FollowEnd {
    /// Every feed stopped answering — its socket was unlinked when whoever stood it up went away,
    /// which is the session ending.
    SessionEnded,
    /// A feed answered and handed back no cursor: its plane predates the append cursor `--follow`
    /// polls with, so it is read once and not followed. The session may still be running.
    NothingFollowable,
}

impl FollowEnd {
    /// The parenthetical the view closes with.
    fn note(self, pid: u32) -> String {
        match self {
            FollowEnd::SessionEnded => format!("session {pid} ended"),
            FollowEnd::NothingFollowable => {
                format!("nothing further to follow for session {pid}")
            }
        }
    }
}

/// Whether every feed has stopped carrying a cursor, and what that means — `None` while at least
/// one is still followable.
///
/// `lost_cursor` says whether any feed dropped out on a **successful** read. One that answered and
/// handed back no cursor was never followable, which is a statement about that plane rather than
/// about the session, so it must not close the view by declaring the session over.
fn follow_end(feeds: &[Feed], lost_cursor: bool) -> Option<FollowEnd> {
    if feeds.iter().any(|f| f.cursor.is_some()) {
        return None;
    }
    Some(match lost_cursor {
        true => FollowEnd::NothingFollowable,
        false => FollowEnd::SessionEnded,
    })
}

/// What one round of the merged follow produced.
struct FollowRound {
    /// The rows every polled feed handed back, merged and sorted on their own timestamps. They are
    /// carried out of the round rather than written inside it, so a round that also ends the follow
    /// cannot end it without them.
    rows: Vec<Row>,
    /// The feeds whose ring let events go before this poll could see them, with how many.
    evicted: Vec<(&'static str, u64)>,
    /// What each feed said for the first time that it did not see.
    gaps: Vec<(&'static str, Vec<Gap>)>,
    /// Set when no feed is left to poll, with the reason.
    end: Option<FollowEnd>,
    /// The feeds that stopped answering in full this round after answering whole, each with why:
    /// the ones to name. A feed that goes on not answering is not here again.
    stalled: Vec<(&'static str, std::io::Error)>,
}

/// Poll every feed that still carries a cursor, past that cursor.
///
/// A feed drops out in two ways and they are not the same answer: a connect failure is that feed
/// ending (whoever stood it up unlinks its socket on drop, and a local UDS connect does not fail
/// transiently), while a successful read that hands back no cursor is a feed that cannot say what
/// is new and so is read once and not followed. When the last cursor goes, only the first of those
/// is the session ending. A read whose answer did not arrive in full is neither: the feed keeps its
/// cursor and is asked again from it next round, and `unanswering` decides whether this round is
/// the one that names it.
fn follow_round(
    feeds: &mut [Feed],
    unanswering: &mut crate::cli::Unanswering<&'static str>,
) -> FollowRound {
    let mut rows = Vec::new();
    let mut evicted = Vec::new();
    let mut gaps = Vec::new();
    let mut lost_cursor = false;
    let mut stalled = Vec::new();
    for feed in feeds.iter_mut() {
        let Some(cursor) = feed.cursor else { continue };
        match feed.ask(Some(cursor), ANSWERS_WITHIN) {
            Answered::Whole(told) => {
                unanswering.answered(&feed.name);
                rows.extend(told.rows);
                if told.evicted > 0 {
                    evicted.push((feed.name, told.evicted));
                }
                gaps.push((feed.name, new_gaps(&mut feed.gaps, told.gaps)));
                lost_cursor |= told.head.is_none();
                feed.cursor = told.head;
            }
            // Asked again from the same cursor next round.
            Answered::Cut(e) => {
                if unanswering.stalled(feed.name) {
                    stalled.push((feed.name, e));
                }
            }
            Answered::Gone => feed.cursor = None,
        }
    }
    rows.sort_by_key(|r| r.at_epoch_ms);
    let end = follow_end(feeds, lost_cursor);
    FollowRound {
        rows,
        evicted,
        gaps,
        end,
        stalled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A finished session's egress record is read through this view alone, so everything it carries
    /// is in the rows: the decision, what arrived after it, and a secret that crossed its
    /// WebSocket, which stands on a row of its own with a tone that is not the one of an allow.
    #[test]
    fn a_finished_sessions_egress_shows_all_its_record_carries() {
        use crate::sandbox::control::{
            Filed, HttpVer, LogRing, LogVerdict, Plane, Proto, RpcKind, SecretWay,
        };
        let dir = crate::testutil::TmpDir::new();
        let wiring = crate::sandbox::lens::RecordWiring::new(
            Path::new("/work/shop"),
            None,
            Default::default(),
        )
        .expect("a path that is text has a record");
        let ring = LogRing::new(8).with_record(wiring.open(dir.path()));
        let push = |host, method, path, verdict, reason| {
            Filed::under(ring.push(
                false,
                host,
                443,
                Some(method),
                Some(path),
                verdict,
                reason,
                Proto::Https,
                HttpVer::H1,
                RpcKind::None,
                Plane::Agent,
            ))
        };
        let mut chat = push("chat.test", "WS", "/socket", LogVerdict::Allow, "allowed");
        ring.set_status(chat.seq, 101);
        ring.set_caller(chat.seq, "/usr/bin/node");
        ring.secret_seen(&mut chat, "demo token", SecretWay::Out);
        push("b.test", "GET", "/x?token=abc", LogVerdict::Deny, "no-rule");
        let clear = crate::sandbox::control::CREDENTIAL_IN_CLEAR;
        push("c.test", "GET", "/y", LogVerdict::Allow, clear);
        let refused = push("d.test", "GET", "/z", LogVerdict::Allow, "allowed");
        ring.set_status(refused.seq, 401);
        ring.credential_not_renewed(refused.seq);

        let record = crate::sandbox::lens::records_in(dir.path());
        let read = record_net_rows(&record[0].path).expect("the record reads back");
        let (rows, truncated) = (read.rows, read.cut);
        let told: Vec<_> = rows
            .iter()
            .map(|r| (r.token.as_str(), r.tone(), r.subject.as_str()))
            .collect();
        assert_eq!(
            told,
            [
                (
                    "allow",
                    Tone::Let,
                    "chat.test:443  WS /socket  101  by /usr/bin/node"
                ),
                (
                    "secret",
                    Tone::Asked,
                    "chat.test:443  secret `demo token` crossed this websocket (cage → upstream); \
                     it was NOT blocked or masked"
                ),
                ("deny", Tone::Refused, "b.test:443  GET /x  (no-rule)"),
                ("allow", Tone::Let, "c.test:443  GET /y"),
                (
                    "secret",
                    Tone::Asked,
                    "c.test:443  a credential went out unencrypted: `http://` lets anyone on the way \
                     to this host read it"
                ),
                ("allow", Tone::Let, "d.test:443  GET /z  401"),
                (
                    "secret",
                    Tone::Asked,
                    "d.test:443  the destination refused the credential sbx put on this request, and \
                     sbx could not renew it"
                ),
            ]
        );
        assert!(!truncated);
        // The event itself keeps the query, which a `re:` rule may match.
        let Some(About::Request(of)) = &rows[2].about else {
            panic!("the row of a request is about it");
        };
        assert_eq!(of.path.as_deref(), Some("/x?token=abc"));
        // The ring answers with the same rows, so a session reads alike before and after it ends.
        let live = ring.snapshot(None, None, false).events;
        let live: Vec<_> = live.into_iter().flat_map(net_rows).collect();
        assert_eq!(
            live.iter().map(|r| &r.subject).collect::<Vec<_>>(),
            rows.iter().map(|r| &r.subject).collect::<Vec<_>>()
        );
    }

    /// The vocabulary completion offers and the feeds this command actually reads are one list.
    /// Held together here because they cannot be one expression: a feed carries a socket path,
    /// and completion has no session to derive one from. A feed added to `feeds_for` and
    /// not to `FEED_NAMES` would be accepted by the CLI and offered by nothing.
    #[test]
    fn feeds_and_names_agree() {
        let built: Vec<&str> = feeds_for(Path::new("/nonexistent"), 1)
            .iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(built, FEED_NAMES);
    }

    /// An invocation the session ended before has no exit code to show: nothing saw it end, and the
    /// one its line carries is that of an invocation that was stopped. A record whose lines do not
    /// say whether the session ended first is of invocations that ended by themselves.
    #[test]
    fn a_task_the_session_ended_before_shows_no_exit_code() {
        let row = |head: &str, tail: &str| {
            let line = format!(
                "event seq=4 cur=1 at=1785445489004 started=1785445489000 redacted=0 \
                 truncated=0 timed_out=0 detached=1 elapsed_ms=4 {head} task=slow-count{tail}"
            );
            let entry = crate::sandbox::task_control::LogEntry::from_line(&line);
            let row = task_row(entry.expect("the line reads"));
            assert_eq!(row.at_epoch_ms, 1785445489000, "placed where it started");
            (row.token, row.subject)
        };
        let told = |token: &str, subject: &str| (token.to_string(), subject.to_string());
        assert_eq!(
            row("exit=137 stopped=1 cut=1", ""),
            told("cut", "slow-count  (the session ended before it did)")
        );
        for seen in ["exit=137 stopped=1 cut=0", "exit=137 stopped=1"] {
            assert_eq!(row(seen, ""), told("exit=137", "slow-count"), "{seen}");
        }
        assert_eq!(
            row("exit=-1 stopped=0 cut=0", " refused=no such task"),
            told("refused", "slow-count  (no such task)")
        );
    }

    /// `--feed` narrows the read before it happens, so the refusal that follows it may only speak
    /// for what it consulted. A session with a filtering `[network] mode` and no `--observe`
    /// records its egress and not its file writes: if `sbx logs <pid> --feed fs` said that the
    /// session records nothing, the next `sbx logs <pid>` would print its egress rows.
    #[test]
    fn a_filtered_read_that_found_nothing_does_not_speak_for_the_whole_session() {
        // Unfiltered, the sentence is about the session, and it is true: every feed was consulted.
        assert_eq!(
            nothing_recorded_message(4242, false, &["proc", "fs"]),
            "sbx: logs: session 4242 is recording nothing."
        );

        let filtered = nothing_recorded_message(4242, true, &["fs"]);
        assert!(
            !filtered.contains("recording nothing"),
            "a partial reading must not deliver a whole-session verdict: {filtered}"
        );
        assert!(
            filtered.contains("fs") && filtered.contains("4242"),
            "the refusal names what was consulted: {filtered}"
        );
    }

    /// A feed read that succeeds and hands back no cursor is a plane that cannot say what is new,
    /// not a feed that ended — and its rows are as good as any other's. A follow loop that tested
    /// the cursors and returned before writing the batch would discard the rows of the last such
    /// read, and close the view with "(session ended)" for a session that is still running.
    #[test]
    fn a_round_that_ends_the_follow_still_carries_the_rows_it_just_read() {
        fn answers_without_a_cursor(
            _socket: &Path,
            _after: Option<u64>,
            _within: Duration,
        ) -> std::io::Result<FeedRows> {
            Ok(FeedRows {
                rows: vec![Row {
                    at_epoch_ms: 7,
                    feed: "task",
                    token: "exit=0".to_string(),
                    subject: "sync".to_string(),
                    about: None,
                }],
                ..FeedRows::default()
            })
        }

        let mut feeds = vec![Feed {
            name: "task",
            socket: PathBuf::from("/nonexistent"),
            absent: "no declared operations",
            read: answers_without_a_cursor,
            no_record: "no session record",
            record: None,
            cursor: Some(0),
            gaps: Vec::new(),
        }];
        let round = follow_round(&mut feeds, &mut crate::cli::Unanswering::new());
        assert_eq!(round.rows.len(), 1, "the rows this round read are carried");
        assert_eq!(round.rows[0].subject, "sync");
        assert_eq!(
            round.end,
            Some(FollowEnd::NothingFollowable),
            "a plane that cannot be followed is not the session ending"
        );
        assert_eq!(
            round.end.unwrap().note(4242),
            "nothing further to follow for session 4242"
        );

        // A feed that stops answering at all *is* the session ending, and keeps that wording.
        fn refuses(
            _socket: &Path,
            _after: Option<u64>,
            _within: Duration,
        ) -> std::io::Result<FeedRows> {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        }
        let mut feeds = vec![Feed {
            name: "net",
            socket: PathBuf::from("/nonexistent"),
            absent: "no filtering egress posture",
            read: refuses,
            no_record: "no session record",
            record: None,
            cursor: Some(0),
            gaps: Vec::new(),
        }];
        let round = follow_round(&mut feeds, &mut crate::cli::Unanswering::new());
        assert!(round.rows.is_empty());
        assert_eq!(round.end, Some(FollowEnd::SessionEnded));
        assert_eq!(round.end.unwrap().note(4242), "session 4242 ended");

        // While one feed still carries a cursor the follow does not end, whatever the others did.
        fn answers_with_a_cursor(
            _socket: &Path,
            _after: Option<u64>,
            _within: Duration,
        ) -> std::io::Result<FeedRows> {
            Ok(FeedRows {
                head: Some(3),
                ..FeedRows::default()
            })
        }
        let mut feeds = vec![
            Feed {
                name: "task",
                socket: PathBuf::from("/nonexistent"),
                absent: "no declared operations",
                read: answers_without_a_cursor,
                no_record: "no session record",
                record: None,
                cursor: Some(0),
                gaps: Vec::new(),
            },
            Feed {
                name: "net",
                socket: PathBuf::from("/nonexistent"),
                absent: "no filtering egress posture",
                read: answers_with_a_cursor,
                no_record: "no session record",
                record: None,
                cursor: Some(0),
                gaps: Vec::new(),
            },
        ];
        let round = follow_round(&mut feeds, &mut crate::cli::Unanswering::new());
        assert_eq!(round.rows.len(), 1);
        assert_eq!(round.end, None);
    }

    /// An answer that did not arrive in full is neither a feed ending nor one with nothing new: the
    /// feed keeps its cursor and is asked again from it, so the events past it are not skipped. A
    /// session that closed the connection before reading the request is one such answer.
    #[test]
    fn a_cut_follow_read_keeps_the_feeds_cursor() {
        let cut_short: FeedRead = |_, _, _| Err(std::io::ErrorKind::UnexpectedEof.into());
        let refused: FeedRead = |_, _, _| Err(std::io::ErrorKind::ConnectionReset.into());
        for (shape, read) in [("cut short", cut_short), ("refused", refused)] {
            let mut feeds = vec![Feed {
                name: "proc",
                socket: PathBuf::from("/nonexistent"),
                absent: "not observed",
                read,
                no_record: "no session record",
                record: None,
                cursor: Some(5),
                gaps: Vec::new(),
            }];
            let mut unanswering = crate::cli::Unanswering::new();
            let round = follow_round(&mut feeds, &mut unanswering);
            assert!(round.rows.is_empty());
            assert_eq!(
                feeds[0].cursor,
                Some(5),
                "{shape}: the cursor stays where the last whole answer put it"
            );
            assert_eq!(round.end, None, "{shape}: not the session ending");
            let named: Vec<&str> = round.stalled.iter().map(|(name, _)| *name).collect();
            assert_eq!(
                named,
                ["proc"],
                "{shape}: the feed is named when it stops answering"
            );
            let again = follow_round(&mut feeds, &mut unanswering);
            assert!(
                again.stalled.is_empty(),
                "{shape}: a feed that goes on not answering is not named on every round"
            );
        }
    }

    /// A feed is named each time it stops answering, not once for the whole follow: after a round it
    /// answered whole, the next one that does not answer is named again. Every follow shares this
    /// tracker, so the order of reads below stands for theirs too.
    #[test]
    fn a_feed_that_answers_and_then_stops_again_is_named_again() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static READS: AtomicUsize = AtomicUsize::new(0);
        fn read(_: &Path, after: Option<u64>, _: Duration) -> std::io::Result<FeedRows> {
            match READS.fetch_add(1, Ordering::SeqCst) {
                1 => Ok(FeedRows {
                    head: after,
                    ..FeedRows::default()
                }),
                _ => Err(std::io::ErrorKind::ConnectionReset.into()),
            }
        }
        let mut feeds = vec![Feed {
            name: "proc",
            socket: PathBuf::from("/nonexistent"),
            absent: "not observed",
            read,
            no_record: "no session record",
            record: None,
            cursor: Some(5),
            gaps: Vec::new(),
        }];
        let mut unanswering = crate::cli::Unanswering::new();
        let named: Vec<usize> = (0..4)
            .map(|_| follow_round(&mut feeds, &mut unanswering).stalled.len())
            .collect();
        assert_eq!(
            named,
            [1, 0, 1, 0],
            "refused, answered, refused, refused: named on the first refusal of each run"
        );
    }

    /// The single-lens view does the same: after a cut answer, and after a refused one, it asks
    /// again from the cursor it held, and it is the failed connect that follows which ends the
    /// view.
    #[test]
    fn a_cut_follow_read_asks_again_from_the_same_cursor() {
        use crate::sandbox::lens::Snapshot;
        use crate::sandbox::proc_control::ExecEvent;
        use std::sync::Mutex;
        static ASKED: Mutex<Vec<Option<u64>>> = Mutex::new(Vec::new());
        fn read(_socket: &Path, after: Option<u64>) -> std::io::Result<Snapshot<ExecEvent>> {
            let mut asked = ASKED.lock().expect("the ask record");
            asked.push(after);
            match asked.len() {
                1 => Ok(Snapshot {
                    events: Vec::new(),
                    dropped: 0,
                    head: 5,
                    gaps: Vec::new(),
                }),
                2 => Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
                3 => Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
                _ => Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            }
        }
        let view = LogView {
            verb: "proc logs",
            page: &[],
            session_verb: "proc",
            feed: "process feed",
            socket: |dir, _| dir.join("control.sock"),
            dir: |dir| dir.to_path_buf(),
            read,
            absent: |pid| format!("session {pid} is not observed"),
            write_event: |_, _, _, _, _| Ok(()),
        };
        let pal = style::Palette::for_stream(false);
        let asked = Asked {
            follow: true,
            json: true,
            ..Asked::default()
        };
        let _ = live_view(&view, Path::new("/nonexistent"), 7, "", asked, &pal);
        assert_eq!(
            *ASKED.lock().expect("the ask record"),
            [None, Some(5), Some(5), Some(5)],
            "the polls after a cut and a refusal ask from the same cursor"
        );
    }
    /// A finished session is gone from `sbx session ls`, and a foreground `sbx run` never printed
    /// its pid, so this listing is the only way a record can be named. It has to carry the id and
    /// the day, and say what to type next.
    #[test]
    fn the_empty_case_lists_what_can_still_be_read() {
        let records = vec![
            crate::sandbox::lens::RecordEntry {
                pid: 148820,
                ticks: 1,
                path: PathBuf::from("/d/proc/record-148820-1.log"),
                at: std::time::UNIX_EPOCH + Duration::from_secs(1_757_376_000),
            },
            crate::sandbox::lens::RecordEntry {
                pid: 147311,
                ticks: 1,
                path: PathBuf::from("/d/proc/record-147311-1.log"),
                at: std::time::UNIX_EPOCH + Duration::from_secs(1_757_289_600),
            },
        ];
        let out = records_listing("proc logs", &records);
        assert!(out.contains("2 finished session(s)"), "{out}");
        assert!(out.contains("  148820  2025-09-09\n"), "{out}");
        assert!(out.contains("  147311  2025-09-08\n"), "{out}");
        assert!(out.contains("`sbx proc logs <id>`"), "{out}");
        // The suggestion is what the user types, so it is built from the verb and never from the
        // session-resolver's word for the command: `logs` and `ssh-agent logs` both carry `logs`
        // already, and a second one would print `sbx logs logs`.
        assert!(!out.contains("logs logs"), "{out}");
        assert!(!records_listing("logs", &records).contains("logs logs"));
        assert!(
            !records_listing("ssh-agent logs", &records).contains("logs logs"),
            "{}",
            records_listing("ssh-agent logs", &records)
        );
    }

    /// With no record either, the text names **this project**. The machine-wide sentence the
    /// live-only views use would contradict a `sbx session ls` the user may have just run: another
    /// project's session can be live while this reader has nothing at all.
    #[test]
    fn the_empty_case_names_the_project_it_is_empty_for() {
        let out = records_listing("proc logs", &[]);
        assert!(
            out.contains("proc logs: no live session in this project"),
            "{out}"
        );
        assert!(
            !out.contains("no active sandbox sessions"),
            "the machine-wide wording would deny a session `sbx session ls` still lists: {out}"
        );
        assert!(
            out.contains("`[observe] record`"),
            "and it says why there is no record to fall back on: {out}"
        );
    }

    /// A project whose path is not UTF-8 text is matched on the path itself for its live sessions,
    /// and has no key for its records ([`crate::sandbox::egress_stats::project_key`]). Matched on
    /// the path's rendering, it would find no live session of its own, and answer with the record
    /// of a neighbour whose path renders alike.
    #[test]
    fn a_project_whose_path_is_not_text_finds_its_own_session_and_no_neighbours_record() {
        use std::os::unix::ffi::OsStrExt as _;
        let here = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/p\xff"));
        let there = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/p\xfe"));
        let session = crate::session::Session {
            project: here.clone(),
            pid: 4242,
            start_ticks: 7,
            kind: crate::session::Kind::Run,
            runtime: crate::session::SessionRuntime::Project,
            detached: false,
        };
        assert!(
            matches!(
                resolve_source("logs", "logs", &[session], None, &[], &[], &here),
                Ok(Source::Live { pid: 4242, .. })
            ),
            "the project's own live session was not found"
        );

        let dir = crate::testutil::TmpDir::new();
        let dirs = [dir.path().to_path_buf()];
        std::fs::write(
            crate::sandbox::lens::record_path(dir.path(), 7, 100),
            format!("project={}\n", there.display()),
        )
        .unwrap();
        assert!(
            resolve_source("logs", "logs", &[], Some("7"), &dirs, &dirs, &here).is_err(),
            "a neighbour's record was answered under the path's rendering"
        );
        let listing = project_listing("logs", &dirs, &here);
        assert!(
            !listing.contains('7') && listing.contains("not UTF-8"),
            "the listing of this project named a neighbour's record: {listing:?}"
        );
        // A project whose path is text still finds its own record by pid.
        std::fs::write(
            crate::sandbox::lens::record_path(dir.path(), 8, 100),
            "project=/tmp/p\n",
        )
        .unwrap();
        assert!(matches!(
            resolve_source(
                "logs",
                "logs",
                &[],
                Some("8"),
                &dirs,
                &dirs,
                Path::new("/tmp/p")
            ),
            Ok(Source::Record { pid: 8, .. })
        ));
    }

    /// With no id the scope is this project. A neighbouring project's live session is not the
    /// answer, and letting it be one costs more than a surprising header: it takes the record
    /// listing out of reach, because on a machine where any other project has a session running the
    /// empty case that makes a finished session nameable is never reached.
    #[test]
    fn with_no_id_a_neighbouring_projects_live_session_is_not_the_answer() {
        let here = PathBuf::from("/tmp/demo-app");
        let elsewhere = PathBuf::from("/tmp/other-app");
        let session = |project: &Path| crate::session::Session {
            project: project.to_path_buf(),
            pid: 4242,
            start_ticks: 7,
            kind: crate::session::Kind::Run,
            runtime: crate::session::SessionRuntime::Project,
            detached: false,
        };
        let project = here.clone();

        // Standing in this project, its own live session answers.
        let mine = [session(&here)];
        assert!(matches!(
            resolve_source("logs", "logs", &mine, None, &[], &[], &project),
            Ok(Source::Live { pid: 4242, .. })
        ));

        // A neighbour's does not: with no record here either, the answer is the empty listing.
        let theirs = [session(&elsewhere)];
        assert!(
            resolve_source("logs", "logs", &theirs, None, &[], &[], &project).is_err(),
            "another project's session must not stand in for this project's"
        );

        // A pid given explicitly is answered whatever project it belongs to: `sbx session ls`
        // lists every live session on the machine with its project beside it, so that is a pid the
        // user was shown and chose.
        assert!(matches!(
            resolve_source("logs", "logs", &theirs, Some("4242"), &[], &[], &project),
            Ok(Source::Live { pid: 4242, .. })
        ));
    }
}

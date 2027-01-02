//! `sbx task <subcommand>`: the declared-operation surface — list what a session offers, invoke one,
//! and read the host-side invocation log.
//!
//! This is the **host** side of that surface. The verbs read the same inside a cage, but nothing
//! here runs there: what a cage holds is a generated client that speaks the same wire and can
//! express nothing else (see [`crate::sandbox::task_shim`]). Two callers, one plane, and only one of
//! them gets a binary.
//!
//! On the host the verbs resolve a live session and talk to its socket, so a human can try an
//! operation exactly as the agent would see it — the value of that is that a task is testable
//! without an agent. `logs` is host-only, by construction first: the invocation log lives on a
//! socket that is never bound into a cage, and that socket also refuses a caller outside sbx's own
//! PID namespace, should a mount show it to a cage. The recorded party does not get to read the
//! record.
//!
//! No policy lives here. The client sends a name, bounded values, and allowed variable names; every
//! decision — the program, the bounds, the credential, the ceilings — is the host-side engine's.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{Value, json};

use crate::cli::json_epoch_ms;
use crate::sandbox::task_control::{TASK_SOCKET_ENV, client};
use std::io::IsTerminal;

use crate::style::{Align, print_table};
use crate::{diag, help, layout_or_fail, print_json, sandbox, store, style};

/// The exit code `sbx task run` returns when the plane **refused** an invocation — an unknown
/// operation, a value outside its declared bound, an unlisted variable, an exhausted quota. Distinct
/// from any code the wrapped command could plausibly return, so a script can tell "nothing ran" from
/// "it ran and failed"; 125 is the convention `env` and `docker` use for the same distinction.
const REFUSED_EXIT: u8 = 125;

/// `sbx task <subcommand>`: `list`, `secrets`, `run`, `status`, `show`, `stop`, or `logs`.
pub(crate) fn task_cmd(args: &[OsString]) -> ExitCode {
    if let Some(code) = help::maybe_help("task", args) {
        return code;
    }
    match args.first().and_then(|a| a.to_str()) {
        Some("list") | Some("ls") => task_list(&args[1..]),
        Some("secrets") => task_secrets(&args[1..]),
        Some("run") => task_run(&args[1..]),
        Some("result") => task_result(&args[1..]),
        Some("status") => task_status(&args[1..]),
        Some("show") => task_show(&args[1..]),
        Some("stop") => task_stop(&args[1..]),
        Some("logs") | Some("log") => task_logs(&args[1..]),
        // The bare verb prints the page, and a word that names no subcommand, UTF-8 or not, is
        // refused by name.
        _ => crate::cli::unknown_subcommand(&["task"], args),
    }
}

/// Which session a verb is talking to, and the socket to reach it on.
///
/// The session is carried alongside the socket because a listing has to say **whose** operations it
/// is showing: a plane belongs to one project, and a reader with two sessions open cannot tell which
/// answered from the rows alone.
struct Plane {
    socket: PathBuf,
    /// Where the operation *inventory* is served — the crossing socket. The same socket for the
    /// verbs that already talk to it, and the sibling of the log socket for the host-only ones,
    /// which need it to tell a misspelled operation from an empty answer.
    inventory: PathBuf,
    /// The host-only socket, when there is one — absent in a cage, which cannot reach it. It is what
    /// lets the inventory say which operations are running right now.
    host: Option<PathBuf>,
    /// The session's pid and project, when one was resolved. Absent in a cage, where there is no
    /// session to resolve — the socket is the one the environment names, and it is the only one.
    session: Option<(u32, PathBuf)>,
}

impl Plane {
    /// Where this plane is reached from: a session resolved on this host, which has a host-only
    /// socket, or the one plane the environment names inside a cage, which has none.
    fn reach(&self) -> client::Reach {
        match self.host {
            Some(_) => client::Reach::Host,
            None => client::Reach::Environment,
        }
    }

    /// Print which session answered, above the listing it answered with.
    fn announce(&self) {
        let Some((pid, project)) = &self.session else {
            return;
        };
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        outln!(
            "{}session {pid} — {}{}",
            pal.dim,
            diag::visible_path(project),
            pal.reset
        );
    }

    /// The directory this plane's session was launched from, as a document holds it: none in a
    /// cage, and none where no record of the session says.
    fn project(&self) -> Value {
        match &self.session {
            Some((_, project)) => said(&project.display().to_string()),
            None => Value::Null,
        }
    }

    /// This plane's session id as a table cell.
    fn cell(&self) -> String {
        self.session
            .as_ref()
            .map(|(pid, _)| pid.to_string())
            .unwrap_or_else(|| NONE.to_string())
    }

    /// This plane's session as a line under a refusal: the id to hand `--session`, and the project
    /// that tells one session from another. The same shape [`sole_session`] lists.
    fn describe(&self) -> String {
        match &self.session {
            Some((pid, project)) => session_line(*pid, project),
            None => NONE.to_string(),
        }
    }
}

/// A session as a refusal lists it: the id to hand `--session`, and its project, written out. The
/// project is the directory the session was launched from, whoever made it spelled it, and a line
/// break in it would start a line of its own that reads as sbx's.
fn session_line(pid: u32, project: &std::path::Path) -> String {
    format!("{pid}  {}", diag::visible_path(project))
}

/// Which of a session's two sockets a verb speaks to.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    /// The crossing socket: the inventory and the invocations. Reachable from a cage.
    Cage,
    /// The host-only socket: the log, what is running, and the stop.
    Host,
}

/// Every plane a **listing** should read: the one named, or all of them.
///
/// A read-only listing across sessions is strictly better than a refusal. Ambiguity is only
/// dangerous where it decides *what runs*: `run` and `stop` make the caller name one, because
/// guessing there would run a real command with a real credential, or end someone else's
/// invocation. Reading answers no such question, so a reader with two sessions open is shown both.
fn planes_for(id: Option<&str>, verb: &str, side: Side) -> Result<Vec<Plane>, ExitCode> {
    refuse_host_side_in_a_cage(verb, side)?;
    if let Some(one) = env_plane(id, verb)? {
        return Ok(vec![one]);
    }
    let layout = layout_or_fail()?;
    if let Some(id) = id {
        return Ok(vec![one_plane(
            &layout,
            resolve_named(layout.data_dir(), id, verb)?,
            side,
        )]);
    }
    let pids = sandbox::task_control::session_pids(layout.data_dir());
    if pids.is_empty() {
        return Err(no_sessions(verb));
    }
    Ok(pids
        .into_iter()
        .map(|pid| one_plane(&layout, pid, side))
        .collect())
}

/// The plane the environment names, when this sbx is talking to one rather than owning it.
fn env_plane(id: Option<&str>, verb: &str) -> Result<Option<Plane>, ExitCode> {
    let Some(path) = std::env::var_os(TASK_SOCKET_ENV) else {
        return Ok(None);
    };
    // A cage reaches exactly one plane — its own — so `--session` names something that cannot be
    // selected from here. Refused rather than dropped: a flag a caller believes it set must never
    // silently become nothing, least of all one that chooses which credentials an operation runs
    // with.
    if id.is_some() {
        diag::error(&format!(
            "sbx: task {verb}: `--session` cannot be used here — a cage reaches one plane, its own"
        ));
        return Err(ExitCode::from(2));
    }
    let socket = PathBuf::from(path);
    Ok(Some(Plane {
        inventory: socket.clone(),
        socket,
        host: None,
        session: None,
    }))
}

fn one_plane(layout: &store::Layout, pid: u32, side: Side) -> Plane {
    let inventory = sandbox::task_control::cage_socket(layout.data_dir(), pid);
    let host = sandbox::task_control::log_socket(layout.data_dir(), pid);
    Plane {
        socket: match side {
            Side::Cage => inventory.clone(),
            Side::Host => host.clone(),
        },
        inventory,
        host: Some(host),
        session: Some((pid, session_project(layout.data_dir(), pid))),
    }
}

/// The session a `--session` value names.
///
/// A number no live session answers to is a usage error (2), the exit every verb gives a name that
/// names nothing: it was read as a pid and handed to the plane, whose missing socket then reported
/// "cannot reach the task plane" at 1, the answer for a session that is there and declares no
/// operation. That second case still goes through: the session is live, so what is missing is its
/// plane, and [`unreachable_plane`] says so. A registry that cannot be read refuses nothing, since
/// "no such session" is not something it has said.
fn resolve_named(data_dir: &std::path::Path, id: &str, verb: &str) -> Result<u32, ExitCode> {
    let pid = id.parse::<u32>().map_err(|_| {
        diag::error(&format!(
            "sbx: task {verb}: `{}` is not a session id",
            diag::visible(id)
        ));
        diag::hint("       `sbx session ls` lists them; the id is the session's PID.");
        ExitCode::from(2)
    })?;
    if sandbox::task_control::session_pids(data_dir).contains(&pid) {
        return Ok(pid);
    }
    let live = crate::session::Registry::at(data_dir).live();
    if live.is_ok_and(|sessions| sessions.iter().all(|s| s.pid != pid)) {
        diag::error(&format!("sbx: task {verb}: no live session '{id}'"));
        diag::hint("       `sbx session ls` lists them; the id is the session's PID.");
        return Err(ExitCode::from(2));
    }
    Ok(pid)
}

/// No session offers a plane at all. A failure (1) rather than a usage error: nothing the caller
/// typed names something absent, and the same command succeeds once a session declaring
/// `[task.<name>]` is running.
fn no_sessions(verb: &str) -> ExitCode {
    diag::error(&format!(
        "sbx: task {verb}: no session is offering declared operations"
    ));
    diag::hint("       a session offers them when its config declares `[task.<name>]`.");
    ExitCode::FAILURE
}

/// Refuse a host-side verb inside a cage, where there is no host plane to speak it to.
///
/// The socket the cage advertises is the crossing one, which offers the inventory and the
/// invocations and nothing else: the log, what is running, and the stop are deliberately elsewhere
/// (`task_control::serve_host` states why). Without this, [`env_plane`] would hand those verbs the
/// crossing socket anyway — `side` is not a thing it looks at — and the caller would get
/// `err unknown command` for a verb that is not missing but withheld.
///
/// It is the message that changes, not the boundary: the host socket is never bound into a cage, so
/// nothing in there could reach these verbs however it asked.
fn refuse_host_side_in_a_cage(verb: &str, side: Side) -> Result<(), ExitCode> {
    if side == Side::Host && std::env::var_os(TASK_SOCKET_ENV).is_some() {
        diag::error(&format!(
            "sbx: task {verb}: this is host-side only — a cage may invoke operations, not watch or \
             collect them"
        ));
        return Err(ExitCode::from(2));
    }
    Ok(())
}

/// The one plane a verb that **acts** must be given: exactly one, this project's, or the one named.
///
/// `$SBX_TASK_SOCKET` short-circuits the search, which is how a specific plane can be addressed
/// without resolving a session. It is also the discovery handle the cage advertises, so a tool that
/// wants to find the plane looks in one place whichever side it is on.
fn plane_for(id: Option<&str>, verb: &str, side: Side) -> Result<Plane, ExitCode> {
    refuse_host_side_in_a_cage(verb, side)?;
    if let Some(one) = env_plane(id, verb)? {
        return Ok(one);
    }
    let layout = layout_or_fail()?;
    let pid = match id {
        Some(id) => resolve_named(layout.data_dir(), id, verb)?,
        None => sole_session(layout.data_dir(), &crate::current_project()?, verb)?,
    };
    Ok(one_plane(&layout, pid, side))
}

/// The project a session runs in, from the session registry. A plane whose registry record is gone
/// still answers, so a missing project is a blank rather than a failure.
fn session_project(data_dir: &std::path::Path, pid: u32) -> PathBuf {
    crate::session::Registry::at(data_dir)
        .list()
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.pid == pid)
        .map(|s| s.project)
        .unwrap_or_default()
}

/// The session whose task plane a verb addresses when the user named none: the sole one that has a
/// plane, when it runs in `project`. Anything else is an error rather than a guess — invoking an
/// operation against the wrong session would run a real command with a real credential.
///
/// A sole session of another project is a guess like any other. Which one is there depends on what
/// runs elsewhere on the machine, so the same command would run this project's operation while its
/// session is up and a neighbour's of the same name once it has ended. The comparison is the one
/// [`crate::sessions_of_project`] makes; a session with no record there is of no known project.
fn sole_session(
    data_dir: &std::path::Path,
    project: &std::path::Path,
    verb: &str,
) -> Result<u32, ExitCode> {
    let pids = sandbox::task_control::session_pids(data_dir);
    match pids.as_slice() {
        [] => Err(no_sessions(verb)),
        [one] => {
            let theirs = session_project(data_dir, *one);
            if theirs == project {
                return Ok(*one);
            }
            let elsewhere = match theirs.as_os_str().is_empty() {
                true => "a directory sbx has no record of",
                false => "another directory",
            };
            diag::error(&format!(
                "sbx: task {verb}: the one session offering operations was launched from \
                 {elsewhere} — name it with `--session` to use it"
            ));
            diag::hint(&format!("       {}", session_line(*one, &theirs)));
            Err(ExitCode::from(2))
        }
        many => {
            diag::error(&format!(
                "sbx: task {verb}: {} sessions are offering operations — name one with `--session`",
                many.len()
            ));
            for pid in many {
                diag::hint(&format!(
                    "       {}",
                    session_line(*pid, &session_project(data_dir, *pid))
                ));
            }
            Err(ExitCode::from(2))
        }
    }
}

/// The value shown for a field an operation does not have. A dash rather than a blank, so an empty
/// cell is visibly "none" instead of something the renderer dropped.
const NONE: &str = "-";

/// Split one wire row into its `key=value` fields and its trailing free text. The description is
/// always last and may itself contain `=`, so it is taken by position, not by parsing.
pub(crate) fn split_fields(fields: &[String]) -> (BTreeMap<&str, &str>, String) {
    match fields.split_last() {
        Some((tail, head)) => (key_values(head), tail.to_string()),
        None => (BTreeMap::new(), String::new()),
    }
}

/// The `key=value` fields of one wire row, by key. A field without `=` is not one.
pub(crate) fn key_values(fields: &[String]) -> BTreeMap<&str, &str> {
    fields.iter().filter_map(|f| f.split_once('=')).collect()
}

/// The operation a `secrets` row belongs to: its `task=` field, read among the fields between the
/// variable's name and the trailing description. The description is free text the operator wrote
/// and may itself read `task=<name>`, so it is never searched.
fn secret_row_task(row: &str) -> Option<String> {
    let fields: Vec<String> = row.split('\t').skip(1).map(str::to_string).collect();
    let (head, _description) = split_fields(&fields);
    head.get("task").map(|task| task.to_string())
}

/// The DELIVERY cell of one `secrets` row, from its fields.
///
/// A variable the environment carries comes with its `encode` field, and an injection with the `to`
/// it is sent to, so the fields tell the two apart. The trailing text never does: it is the
/// description the operator wrote, for one as for the other.
fn secret_delivery(fields: &BTreeMap<&str, &str>) -> String {
    match (fields.get("encode"), fields.get("to")) {
        (Some(encode), _) => format!("env ({encode})"),
        (None, Some(to)) => format!("wire -> {to}"),
        (None, None) => NONE.to_string(),
    }
}

/// One `secrets` row, as a reader has it.
pub(crate) struct CarriedSecret {
    pub(crate) name: String,
    /// The operation that carries it.
    pub(crate) task: Option<String>,
    /// The encoding it is rendered with, for one the command has in its environment.
    encode: Option<String>,
    /// Where it is sent, for one put on the wire, which the command never holds.
    to: Option<String>,
    /// Which of the two it is, as a reader is told it.
    pub(crate) delivery: String,
    pub(crate) description: String,
}

impl CarriedSecret {
    /// Read a row of the plane. The trailing field is the description and may itself contain `=`,
    /// so the row is split by position rather than parsed.
    pub(crate) fn from_row(row: &str) -> Self {
        let mut fields = row.split('\t');
        let name = fields.next().unwrap_or_default().to_string();
        let rest: Vec<String> = fields.map(str::to_string).collect();
        let (map, description) = split_fields(&rest);
        CarriedSecret {
            name,
            task: map.get("task").map(|task| task.to_string()),
            encode: map.get("encode").map(|form| form.to_string()),
            to: map.get("to").map(|to| to.to_string()),
            delivery: secret_delivery(&map),
            description,
        }
    }
}

/// `sbx task list [<operation>] [--session <id>] [--json]`: the operations on offer, with their
/// parameters and ceilings — across every session that offers any, unless one is named.
///
/// Only the columns that carry something are printed. Every operation shows its stream dispositions
/// and none of them declares an output directory in the common case, so fixed columns would spend
/// most of the width on `show  show` — the noise that makes a listing unreadable is the part that is
/// the same on every line.
fn task_list(args: &[OsString]) -> ExitCode {
    let listing = match listing_args(args, "list") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let planes = match planes_for(listing.session.as_deref(), "list", Side::Cage) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let found = match gather(&planes, |p| client::list(&p.socket, p.reach())) {
        Ok(found) => found,
        Err(code) => return code,
    };
    if !listing.json {
        found.announce();
    }
    let Gathered {
        rows: all,
        answered,
        unread,
    } = found;
    let document = |rows: Vec<Value>| {
        let found = json!({ "operations": rows });
        print_listing("list", found, &answered, &unread, ExitCode::SUCCESS)
    };
    if all.is_empty() && (unread.is_empty() || listing.operation.is_none()) {
        if listing.json {
            return document(Vec::new());
        }
        if unread.is_empty() {
            outln!("no declared operations");
        }
        return ExitCode::SUCCESS;
    }
    let rows: Vec<(String, client::TaskRow)> = match &listing.operation {
        None => all,
        Some(name) => {
            let kept: Vec<_> = all
                .iter()
                .filter(|(_, r)| &r.name == name)
                .cloned()
                .collect();
            if kept.is_empty() {
                if !unread.is_empty() {
                    return not_known_declared(&unread, "list", name);
                }
                return no_match("list", name, all.into_iter().map(|(_, r)| r.name));
            }
            kept
        }
    };

    let sessions: Vec<String> = rows.iter().map(|(s, _)| s.clone()).collect();
    let inventory: Vec<client::TaskRow> = rows.into_iter().map(|(_, r)| r).collect();
    let (running, uncounted) = running_now(&answered);
    // Said, and the listing still exits 0: what it lists, the declared operations, was read whole,
    // and only the count beside them is missing.
    for (plane, e) in &uncounted {
        let how = if sandbox::lens::unanswered(e) {
            "did not answer in full"
        } else {
            "could not be read"
        };
        diag::warn(&format!(
            "task ls: session {} {how} ({e}), so its running invocations are not counted",
            plane.describe()
        ));
    }
    if listing.json {
        // A count is given where a session gave one: none reads as not known, and never as zero.
        let counted = |session: &str| {
            let this = |plane: &Plane| plane.cell() == session;
            answered
                .iter()
                .any(|plane| plane.host.is_some() && this(plane))
                && !uncounted.iter().any(|(plane, _)| this(plane))
        };
        let rows = inventory.iter().zip(&sessions).map(|(row, session)| {
            let count = running.get(&(session.clone(), row.name.clone()));
            let count = counted(session).then(|| count.copied().unwrap_or(0));
            operation_row(session, row, count)
        });
        return document(rows.collect());
    }
    let mut table = list_table(&inventory, &running, &sessions);
    with_session_column(
        spans_sessions(&planes),
        &mut table.headers,
        &mut table.align,
        &mut table.rows,
        &sessions,
    );
    print_table(&table.headers, &table.align, &table.rows);

    // The two columns whose meaning does not fit in a cell, said once under the table rather than
    // repeated on every line.
    if table.output {
        diag::note(&format!(
            "an operation marked OUTPUT writes into {}/<operation>",
            sandbox::task::TASK_OUT_AGENT
        ));
    }
    if table.missing {
        diag::warn(
            "an operation with MISSING TOOLS is refused or fails at exec — the tool pool lacks one \
             that it declares",
        );
    }
    ExitCode::SUCCESS
}

/// The session of a row as a document names it, from its cell: `null` in a cage, which reaches the
/// one plane the environment names.
fn session_pid(cell: &str) -> Value {
    cell.parse::<u32>().map_or(Value::Null, Value::from)
}

/// A text as a document holds it, `null` for one there is none of.
fn said(text: &str) -> Value {
    match text {
        "" => Value::Null,
        text => text.into(),
    }
}

/// The names of a comma-separated field.
fn names(list: Option<&&str>) -> Vec<String> {
    let list = list.copied().unwrap_or_default();
    (list.split(',').filter(|name| !name.is_empty()))
        .map(str::to_string)
        .collect()
}

/// A number the plane wrote, `null` where it wrote none. One wider than the document holds is its
/// ceiling ([`json_epoch_ms`]).
fn number(text: &str) -> Value {
    match (text.parse::<u128>(), text.parse::<i64>()) {
        (Ok(n), _) => json_epoch_ms(n).into(),
        (_, Ok(n)) => n.into(),
        _ => Value::Null,
    }
}

/// Print the document of a listing: `found`, its rows under their name, and beside them the
/// sessions they are from, those that hold none included, and the sessions that are there and did
/// not give theirs (`unanswered`), so that a partial listing never reads as a whole one. `code` is
/// the exit the listing earned.
fn print_listing(
    verb: &str,
    mut found: Value,
    answered: &[&Plane],
    unread: &Unread,
    code: ExitCode,
) -> ExitCode {
    found["sessions"] = (answered.iter())
        .map(|plane| json!({ "pid": session_pid(&plane.cell()), "project": plane.project() }))
        .collect();
    found["unanswered"] = unanswered(unread);
    match print_json(&format!("task {verb}"), &found) {
        Ok(()) => code,
        Err(code) => code,
    }
}

/// The sessions that are there and did not answer, each with why.
fn unanswered(unread: &Unread) -> Value {
    unread
        .iter()
        .map(|(plane, e)| json!({ "pid": session_pid(&plane.cell()), "error": e.to_string() }))
        .collect()
}

/// One operation of `session`, for `list --json`. `running` is how many of its invocations are
/// live, or none where the session did not say.
fn operation_row(session: &str, row: &client::TaskRow, running: Option<usize>) -> Value {
    let (fields, description) = split_fields(&row.fields);
    let text = |key: &str| said(fields.get(key).copied().unwrap_or_default());
    let timeout = fields.get("timeout").copied().unwrap_or_default();
    json!({
        "session_pid": session_pid(session),
        "name": row.name,
        "description": said(&description),
        "params": names(fields.get("params")),
        "timeout_s": number(timeout.trim_end_matches('s')),
        "stdout": text("stdout"),
        "stderr": text("stderr"),
        "output": text("output"),
        "missing_tools": names(fields.get("missing-tools")),
        "declared_in": text("declared-in"),
        "running": running,
    })
}

/// The inventory laid out in columns, with the two facts the table can only gesture at.
struct ListTable {
    headers: Vec<&'static str>,
    align: Vec<Align>,
    rows: Vec<Vec<String>>,
    /// Whether any operation declares an output directory, or is missing a declared tool.
    output: bool,
    missing: bool,
}

/// How many invocations of each `(session, operation)` are running right now, and the sessions that
/// were reached and did not answer in full, with why.
///
/// The inventory is a listing of what is *declared*, but `ls` is the word this product uses for what
/// is **live** (`sbx session ls`), so a reader typing it is often asking the other question. Answering
/// both costs one read of the host socket and a column that only appears when something is running.
/// A cage cannot reach that socket — it has no `host` — so there the listing stays what it always
/// was.
///
/// A session that did not answer is handed back rather than skipped: left out silently, its column
/// read as nothing running.
fn running_now<'a>(planes: &[&'a Plane]) -> (RunningCounts, Unread<'a>) {
    let mut counts = BTreeMap::new();
    let mut unread = Vec::new();
    for &plane in planes {
        let Some(host) = &plane.host else { continue };
        let rows = match sandbox::task_control::read_status(host) {
            Ok(rows) => rows,
            // Gone between the listing and the read: there is nothing running there.
            Err(e) if sandbox::control::session_gone(&e) => continue,
            // Reached or not, it said nothing about what runs there, so it is handed back.
            Err(e) => {
                unread.push((plane, e));
                continue;
            }
        };
        for row in rows {
            if let Some(task) = key_values(&row.fields).get("task") {
                *counts
                    .entry((plane.cell(), (*task).to_string()))
                    .or_insert(0) += 1;
            }
        }
    }
    (counts, unread)
}

/// How many invocations of each `(session, operation)` are running.
type RunningCounts = BTreeMap<(String, String), usize>;

/// Lay the inventory out, keeping only the columns that carry something.
fn list_table(
    rows: &[client::TaskRow],
    running: &BTreeMap<(String, String), usize>,
    sessions: &[String],
) -> ListTable {
    let parsed: Vec<(&str, BTreeMap<&str, &str>, String)> = rows
        .iter()
        .map(|row| {
            let (fields, description) = split_fields(&row.fields);
            (row.name.as_str(), fields, description)
        })
        .collect();
    let any = |key: &str, test: &dyn Fn(&str) -> bool| {
        parsed
            .iter()
            .any(|(_, f, _)| f.get(key).is_some_and(|v| test(v)))
    };
    // A stream disposition is worth a column only when one of them is not the default: two columns
    // reading `show  show` on every line are exactly the noise that makes a listing unreadable.
    let streams = any("stdout", &|v| v != "show") || any("stderr", &|v| v != "show");
    let output = any("output", &|_| true);
    let missing = any("missing-tools", &|_| true);
    let described = parsed.iter().any(|(_, _, d)| !d.is_empty());
    // Where each operation is declared, by the same rule: worth a column when the rows disagree, and
    // noise when a project's whole set comes from one file. The two never overlap — rows disagree
    // exactly when more than one source contributed, which is exactly when `sbx session ls` (which
    // names the app and the project, but no bundle) cannot answer it. `sbx task show <name>` says it
    // either way.
    let origins: Vec<&str> = parsed
        .iter()
        .map(|(_, f, _)| f.get("declared-in").copied().unwrap_or_default())
        .collect();
    let mixed_origins = origins.windows(2).any(|w| w[0] != w[1]);

    // How many invocations of each row are live, in the order the rows are in. Zero everywhere means
    // no column: the listing is back to what is declared, which is all there is to say.
    let live: Vec<usize> = parsed
        .iter()
        .enumerate()
        .map(|(i, (name, _, _))| {
            let session = sessions.get(i).cloned().unwrap_or_default();
            running
                .get(&(session, (*name).to_string()))
                .copied()
                .unwrap_or(0)
        })
        .collect();
    let any_live = live.iter().any(|n| *n > 0);

    let mut headers = vec!["NAME", "PARAMS", "TIMEOUT"];
    let mut align = vec![Align::Left, Align::Left, Align::Right];
    if any_live {
        headers.push("RUNNING");
        align.push(Align::Right);
    }
    for (wanted, label) in [
        (mixed_origins, "DECLARED IN"),
        (streams, "STDOUT"),
        (streams, "STDERR"),
        (output, "OUTPUT"),
        (missing, "MISSING TOOLS"),
        (described, "DESCRIPTION"),
    ] {
        if wanted {
            headers.push(label);
            align.push(Align::Left);
        }
    }

    let rows = parsed
        .iter()
        .enumerate()
        .map(|(i, (name, f, description))| {
            let cell = |key: &str| match f.get(key).copied() {
                None | Some("") => NONE.to_string(),
                Some(v) => v.to_string(),
            };
            let mut row = vec![(*name).to_string(), cell("params"), cell("timeout")];
            if any_live {
                row.push(match live[i] {
                    0 => NONE.to_string(),
                    n => n.to_string(),
                });
            }
            if mixed_origins {
                row.push(cell("declared-in"));
            }
            if streams {
                row.push(cell("stdout"));
                row.push(cell("stderr"));
            }
            if output {
                // The path is one per operation and derivable from its name, so the cell says
                // *whether*, and the note under the table says where.
                row.push(
                    if f.contains_key("output") {
                        "yes"
                    } else {
                        NONE
                    }
                    .to_string(),
                );
            }
            if missing {
                row.push(cell("missing-tools"));
            }
            if described {
                row.push(description.clone());
            }
            row
        })
        .collect();
    ListTable {
        headers,
        align,
        rows,
        output,
        missing,
    }
}

/// `sbx task secrets [<operation>] [--session <id>] [--json]`: the credentials the operations carry
/// — names and descriptions only.
fn task_secrets(args: &[OsString]) -> ExitCode {
    let listing = match listing_args(args, "secrets") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let planes = match planes_for(listing.session.as_deref(), "secrets", Side::Cage) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let found = match gather(&planes, |p| client::secrets(&p.socket, p.reach())) {
        Ok(found) => found,
        Err(code) => return code,
    };
    if !listing.json {
        found.announce();
    }
    let Gathered {
        rows: all,
        answered,
        unread,
    } = found;
    let document = |rows: Vec<Value>, code: ExitCode| {
        print_listing(
            "secrets",
            json!({ "credentials": rows }),
            &answered,
            &unread,
            code,
        )
    };
    let rows: Vec<(String, String)> = match &listing.operation {
        None => all,
        Some(name) => all
            .iter()
            .filter(|(_, r)| secret_row_task(r).as_deref() == Some(name.as_str()))
            .cloned()
            .collect(),
    };
    if rows.is_empty() {
        let asked = match &listing.operation {
            Some(name) => Asked::Operation(name),
            None => Asked::All,
        };
        let code = match found_nothing(&planes, &unread, "secrets", asked) {
            Ok(code) => code,
            Err(refused) => return refused,
        };
        if listing.json {
            return document(Vec::new(), code);
        }
        if unread.is_empty() {
            match &listing.operation {
                Some(name) => outln!("`{}` carries no credentials", diag::visible(name)),
                None => outln!("no credentials are carried by the declared operations"),
            }
        }
        return code;
    }
    if listing.json {
        let rows = rows.iter().map(|(session, row)| {
            let carried = CarriedSecret::from_row(row);
            json!({
                "session_pid": session_pid(session),
                "name": carried.name,
                "operation": carried.task,
                "encode": carried.encode,
                "to": carried.to,
                "description": said(&carried.description),
            })
        });
        return document(rows.collect(), ExitCode::SUCCESS);
    }
    let sessions: Vec<String> = rows.iter().map(|(s, _)| s.clone()).collect();
    let rows: Vec<String> = rows.into_iter().map(|(_, r)| r).collect();
    // Two shapes cross the wire — a variable the operation's environment carries, and a value
    // injected into a request the operation never sees — and DELIVERY is where they differ. That is
    // the field a reader is actually after: whether the command holds the credential at all.
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let carried = CarriedSecret::from_row(row);
            vec![
                carried.name,
                carried.task.unwrap_or_else(|| NONE.to_string()),
                carried.delivery,
                carried.description,
            ]
        })
        .collect();
    let mut table = table;
    let mut headers = vec!["NAME", "OPERATION", "DELIVERY", "DESCRIPTION"];
    let mut align = vec![Align::Left; 4];
    with_session_column(
        spans_sessions(&planes),
        &mut headers,
        &mut align,
        &mut table,
        &sessions,
    );
    print_table(&headers, &align, &table);
    ExitCode::SUCCESS
}

/// `sbx task run <name> [--param k=v]… [--env K=V]… [--session <id>] [--json]`: invoke one operation.
///
/// The exit code is the command's own, so a task composes in a script exactly like the program it
/// wraps; a *refusal* (an unknown task, a value outside its bound) is [`REFUSED_EXIT`], which the
/// wrapped command could not plausibly return, so a caller can tell it from the command having run
/// and failed.
fn task_run(args: &[OsString]) -> ExitCode {
    let mut name: Option<String> = None;
    let mut id: Option<String> = None;
    let mut params = BTreeMap::new();
    let mut env = BTreeMap::new();
    let mut json = false;
    let mut detach = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--param") | Some("-p") => match pair(args.get(i + 1), "--param") {
                Ok((k, v)) => {
                    params.insert(k, v);
                    i += 2;
                }
                Err(code) => return code,
            },
            Some("--env") | Some("-e") => match pair(args.get(i + 1), "--env") {
                Ok((k, v)) => {
                    env.insert(k, v);
                    i += 2;
                }
                Err(code) => return code,
            },
            Some("--json") => {
                json = true;
                i += 1;
            }
            Some("--detach") => {
                detach = true;
                i += 1;
            }
            Some("--session") => {
                match crate::cli::option_value(
                    args.get(i + 1),
                    "task run",
                    "--session",
                    "a session id",
                ) {
                    Ok(v) => {
                        id = Some(v.to_string());
                        i += 2;
                    }
                    Err(why) => {
                        diag::error(&why);
                        return ExitCode::from(2);
                    }
                }
            }
            Some(s) if !s.starts_with('-') && name.is_none() => {
                name = Some(s.to_string());
                i += 1;
            }
            _ => {
                diag::error(&format!("sbx: task run: unexpected argument {:?}", args[i]));
                err!("{}", help::page_usage(&["task", "run"]).unwrap_or_default());
                return ExitCode::from(2);
            }
        }
    }
    let Some(name) = name else {
        diag::error("sbx: task run: name the operation to run");
        err!("{}", help::page_usage(&["task", "run"]).unwrap_or_default());
        return ExitCode::from(2);
    };
    if detach {
        return run_detached(id.as_deref(), &name, &params, &env, json);
    }
    let plane = match plane_for(id.as_deref(), "run", Side::Cage) {
        Ok(p) => p,
        Err(code) => return code,
    };
    // No announcement here, unlike the listings: `run` returns the command's own streams, and a line
    // of sbx's own above them would end up in whatever the caller piped this into.
    let result = match client::run(&plane.socket, plane.reach(), &name, &params, &env) {
        Ok(r) => r,
        Err(e) if client::may_have_run(&e) => {
            return answer_stopped_early("the operation may have run; its result is unknown.");
        }
        Err(e) => return unreachable_plane(&e),
    };
    render_result("run", Some(&name), &result, json)
}

/// `sbx task run --detach`: start an operation and return its invocation id without waiting.
///
/// Host-only, and on the session's host-only socket rather than the crossing one. A detached
/// invocation can only be watched with `status`, ended with `stop` and collected with `result` — all
/// three host-only — so a cage that could start one could create invocations it can neither see nor
/// end. It would also be able to hold several at once, which having to wait for each is what prevents.
fn run_detached(
    session: Option<&str>,
    name: &str,
    params: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
    json: bool,
) -> ExitCode {
    if std::env::var_os(TASK_SOCKET_ENV).is_some() {
        diag::error(
            "sbx: task run: `--detach` is host-side only — a detached invocation is watched, \
             stopped and collected from the host",
        );
        return ExitCode::from(2);
    }
    let plane = match plane_for(session, "run", Side::Host) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let result = match client::run_detached(&plane.socket, name, params, env) {
        Ok(r) => r,
        Err(e) if client::may_have_run(&e) => {
            return answer_stopped_early(
                "the operation may have started; `sbx task status` lists what is running.",
            );
        }
        Err(e) => return unreachable_plane(&e),
    };
    if json {
        let view = DetachView {
            task: name,
            id: (result.id != 0).then_some(result.id),
            detached: result.error.is_none(),
            error: result.error.as_deref(),
        };
        if let Err(code) = print_json("task run", &view) {
            return code;
        }
        return match result.error {
            Some(_) => ExitCode::from(REFUSED_EXIT),
            None => ExitCode::SUCCESS,
        };
    }
    if let Some(error) = &result.error {
        return refused("run", result.id, error);
    }
    // The id alone on stdout, so `id=$(sbx task run --detach <name>)` is the whole of it. Everything
    // else a person needs goes to stderr, where it cannot end up in that variable.
    outln!("{}", result.id);
    diag::note(&format!(
        "invocation {} is running detached — `sbx task status` watches it, `sbx task result {}` \
         collects what it produced",
        result.id, result.id
    ));
    ExitCode::SUCCESS
}

/// `sbx task result <invocation>`: what a detached invocation produced.
///
/// Deliberately the same rendering as a foreground `run`, down to the exit code, so that detaching
/// changes *when* a result arrives and nothing about what it is.
fn task_result(args: &[OsString]) -> ExitCode {
    let mut target: Option<String> = None;
    let mut session: Option<String> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--json") => {
                json = true;
                i += 1;
            }
            Some("--session") => {
                match crate::cli::option_value(
                    args.get(i + 1),
                    "task result",
                    "--session",
                    "a session id",
                ) {
                    Ok(v) => {
                        session = Some(v.to_string());
                        i += 2;
                    }
                    Err(why) => {
                        diag::error(&why);
                        return ExitCode::from(2);
                    }
                }
            }
            Some(s) if !s.starts_with('-') && target.is_none() => {
                target = Some(s.to_string());
                i += 1;
            }
            _ => {
                diag::error(&format!(
                    "sbx: task result: unexpected argument {:?}",
                    args[i]
                ));
                err!(
                    "{}",
                    help::page_usage(&["task", "result"]).unwrap_or_default()
                );
                return ExitCode::from(2);
            }
        }
    }
    let Some(target) = target else {
        diag::error("sbx: task result: name the invocation to collect");
        err!(
            "{}",
            help::page_usage(&["task", "result"]).unwrap_or_default()
        );
        return ExitCode::from(2);
    };
    // An invocation, never an operation. The listings take either because narrowing by name is
    // useful there; a result belongs to one run, and an operation name would name several.
    let Ok(id) = target.parse::<u64>() else {
        diag::error(&format!(
            "sbx: task result: `{}` is not an invocation id",
            diag::visible(&target)
        ));
        diag::hint("       it is the number `sbx task run --detach` returned.");
        return ExitCode::from(2);
    };
    let plane = match plane_for(session.as_deref(), "result", Side::Host) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let mut result = match client::result(&plane.socket, id) {
        Ok(r) => r,
        Err(e) => return unreachable_plane(&e),
    };
    // A refusal of `RESULT` carries no id, and here the caller named the invocation.
    result.id = id;
    let name = invocation_operation(&plane.socket, &target);
    render_result("result", name.as_deref(), &result, json)
}

/// The operation invocation `target` ran, asked of the session rather than of the caller, who named
/// an invocation and has no reason to also remember what it ran. `None` when the session no longer
/// knows: the id in its place would read, in the `--json` document, as an operation's name.
fn invocation_operation(socket: &std::path::Path, target: &str) -> Option<String> {
    sandbox::task_control::read_info(socket, target)
        .ok()
        .flatten()
        .and_then(|fields| {
            fields
                .into_iter()
                .find(|(key, _)| key == "operation")
                .map(|(_, value)| value)
        })
}

/// Report that the plane answered `verb` with `error` instead of a result.
///
/// The number of the invocation follows when there is one, the way `sbx task logs` takes it: the
/// log keeps the whole reason, and what else the session was asked. A request declined before it
/// was admitted has no number, and its line in the log shows none.
fn refused(verb: &str, id: u64, error: &str) -> ExitCode {
    diag::error(&format!("sbx: task {verb}: {error}"));
    if id != 0 {
        diag::note(&format!(
            "recorded as invocation {id}, which `sbx task logs {id}` shows"
        ));
    }
    // Not 2: that is a plausible exit code for the wrapped command itself, and a caller must be
    // able to tell "sbx refused to run it" from "it ran and exited 2". 125 is the convention
    // `env`/`docker` use for exactly this — the runner refused, nothing was executed.
    ExitCode::from(REFUSED_EXIT)
}

/// Print one invocation's result — as prose on the real streams, or as one JSON document.
///
/// `verb` names the subcommand a refusal is reported under: the same answer reaches this from `run`
/// (the plane declined to run anything) and from `result` (there is nothing here to give you), and a
/// message prefixed with the wrong one sends a reader to the wrong page.
fn render_result(
    verb: &str,
    name: Option<&str>,
    result: &client::RunResult,
    json: bool,
) -> ExitCode {
    if json {
        return run_as_json(verb, name, result);
    }
    if let Some(error) = &result.error {
        return refused(verb, result.id, error);
    }
    // Streams go to their own channels, so a caller can pipe stdout while still seeing stderr.
    // Written as bytes: a redirect holds exactly what the command printed, text or not.
    if let Some(out) = &result.stdout {
        super::print_bytes(out);
    }
    if let Some(err) = &result.stderr {
        diag::emit_bytes(err);
    }
    if result.timed_out {
        diag::warn(&format!(
            "the operation was killed at its timeout after {}ms",
            result.elapsed_ms
        ));
    }
    // Said for the same reason as the timeout: what came back is a partial result, and the exit
    // code alone would read as the command having failed on its own.
    if result.stopped {
        diag::warn(&format!(
            "invocation {} was stopped after {}ms",
            result.id, result.elapsed_ms
        ));
    }
    if result.truncated {
        diag::warn("the output reached the operation's `max_output` and was truncated");
    }
    if let Some((path, bytes)) = &result.output {
        diag::note(&format!("the operation wrote {bytes} byte(s) to {path}"));
    }
    // What `spawn` refused. Reported for the same reason as truncation: the refusal leaves no trace
    // in the result — the program that was refused decides whether to mention it, and many do not,
    // so an empty output would otherwise read as a command that simply found nothing.
    if !result.refused.named.is_empty() {
        diag::warn("the operation was not allowed to run:");
        // Caller first, then what it reached for. Under a policy where what may run depends on who
        // is running it, the target alone misleads: a program can be declared and still refused —
        // to whoever reached for it — and a reader told only the target goes to add an entry that
        // is already there.
        for refusal in &result.refused.named {
            match refusal.caller.is_empty() {
                true => errln!("  {}", refusal.target),
                false => errln!("  {}  ->  {}", refusal.caller, refusal.target),
            }
        }
        if result.refused.more {
            errln!("  {}", sandbox::task_control::refused_more());
        }
        diag::note(
            "this operation declares `spawn`; list the target there when the caller is the command \
             itself, and under `[task.<name>.exec.<caller>]` otherwise.",
        );
    }
    if result.redacted > 0 {
        let named = match &result.nonce {
            // With the nonce on, report it: a `${NAME@nonce}` in the text is only unforgeable
            // because the nonce arrives out of band, here.
            Some(nonce) => format!(" (this invocation's nonce is {nonce})"),
            None => String::new(),
        };
        diag::warn(&format!(
            "{} credential value(s) were substituted out of the output{named}",
            result.redacted
        ));
    }
    ExitCode::from(exit_byte(result.exit))
}

/// The byte `sbx task run` returns for the command's exit code `exit`. A code no process returns, a
/// negative one or one past 255, is a failure, never clamped into the success `0` is.
pub(crate) fn exit_byte(exit: i32) -> u8 {
    u8::try_from(exit).unwrap_or(1)
}

/// One invocation as a machine reads it: everything the prose path says in warnings, as fields.
///
/// The streams live **inside** the document rather than on the real ones. A caller that asked for
/// JSON asked for one parseable thing on stdout, and a command that writes to stdout would otherwise
/// interleave with it — so under `--json` stdout carries the document and nothing else.
#[derive(serde::Serialize)]
pub(crate) struct RunView<'a> {
    /// The operation invoked, as the caller named it. `null` only from `task result` when the
    /// session no longer knows which operation the invocation ran.
    task: Option<&'a str>,
    /// This invocation's id — what `sbx task show`/`stop`/`logs` take. `null` only from `task run`,
    /// when the plane refused before admitting the request (an exhausted quota, an operation it does
    /// not declare), where no invocation exists to name. From `task result` it is the id asked for,
    /// refused or not.
    id: Option<u64>,
    /// The command's own exit status, or `null` when there is no result (`error` says why).
    exit: Option<i32>,
    /// The captured streams, **after** credential substitution. `null` is a stream the declaration
    /// withholds (`stdout = "hide"`), which is not the same as an empty one. A JSON string holds
    /// text alone, so a byte that is not UTF-8 is U+FFFD here; the prose path writes the bytes.
    stdout: Option<std::borrow::Cow<'a, str>>,
    stderr: Option<std::borrow::Cow<'a, str>>,
    /// The command was killed at the operation's `timeout`.
    timed_out: bool,
    /// `sbx task stop` ended it, or its caller going away. Distinct from `timed_out`: same lever,
    /// different event.
    stopped: bool,
    /// A stream reached `max_output` and what follows it is missing.
    truncated: bool,
    elapsed_ms: u64,
    /// How many credential values were substituted out of the output.
    redacted: usize,
    /// This invocation's substitution nonce, when the operation enabled it — the out-of-band half of
    /// an unforgeable `${NAME@nonce}` placeholder.
    nonce: Option<&'a str>,
    /// What `spawn` refused, each as the program that reached and the one it reached for. Empty
    /// unless the operation confines exec.
    refused: Vec<RunRefusalView<'a>>,
    /// Whether `spawn` refused others, past the ones `refused` names.
    refused_more: bool,
    /// Where the invocation left its artifacts, when the operation declares `output`.
    output: Option<RunOutputView<'a>>,
    /// Why there is no result, or `null`. From `task run`, nothing was executed. From `task result`,
    /// the invocation may be running still, or have finished with its result held no longer.
    error: Option<&'a str>,
}

#[derive(serde::Serialize)]
struct RunOutputView<'a> {
    path: &'a str,
    bytes: u64,
}

/// A detached start, as a machine reads it. Its own document rather than a [`RunView`] with most
/// fields empty: nothing has run yet, so an `exit` of `0` and an `elapsed_ms` of `0` would be
/// answers to questions that have not been asked. What exists at this point is the id.
#[derive(serde::Serialize)]
struct DetachView<'a> {
    task: &'a str,
    /// The invocation to collect with `sbx task result`. `null` when the plane refused before
    /// admitting the request, where no invocation exists to name.
    id: Option<u64>,
    /// True once the invocation is running; false alongside an `error`, where nothing started.
    detached: bool,
    /// Why the plane refused, or `null`.
    error: Option<&'a str>,
}

/// One refused `execve`. Two fields rather than one rendered string, because a reader that parses
/// this is deciding which node to add the target to, and that is `caller`'s answer.
#[derive(serde::Serialize)]
struct RunRefusalView<'a> {
    /// The program that issued it, or `null` where the policy decided by target alone.
    caller: Option<&'a str>,
    target: &'a str,
}

/// The document's model. Pure, so what the fields mean is pinned by a test rather than by a live
/// invocation: every value is already substituted and redacted host-side by the time it arrives here,
/// which is what makes encoding it safe — a credential containing a quote would survive escaping,
/// and the needles that find it match raw bytes.
pub(crate) fn run_view<'a>(name: Option<&'a str>, result: &'a client::RunResult) -> RunView<'a> {
    RunView {
        task: name,
        // Drawn after admission, so a zero is the plane declining before any invocation existed.
        id: (result.id != 0).then_some(result.id),
        exit: result.error.is_none().then_some(result.exit),
        stdout: result.stdout.as_deref().map(String::from_utf8_lossy),
        stderr: result.stderr.as_deref().map(String::from_utf8_lossy),
        timed_out: result.timed_out,
        stopped: result.stopped,
        truncated: result.truncated,
        elapsed_ms: result.elapsed_ms,
        redacted: result.redacted,
        nonce: result.nonce.as_deref(),
        refused: result
            .refused
            .named
            .iter()
            .map(|r| RunRefusalView {
                caller: (!r.caller.is_empty()).then_some(r.caller.as_str()),
                target: &r.target,
            })
            .collect(),
        refused_more: result.refused.more,
        output: result.output.as_ref().map(|(path, bytes)| RunOutputView {
            path,
            bytes: *bytes,
        }),
        error: result.error.as_deref(),
    }
}

/// Print one invocation as a JSON document and return the same exit code the prose path would.
///
/// A refusal is a document too — a caller that parses stdout must not have to fall back to reading
/// prose off stderr to learn that nothing ran.
fn run_as_json(verb: &str, name: Option<&str>, result: &client::RunResult) -> ExitCode {
    let view = run_view(name, result);
    if let Err(code) = print_json(&format!("task {verb}"), &view) {
        return code;
    }
    match result.error {
        Some(_) => ExitCode::from(REFUSED_EXIT),
        None => ExitCode::from(exit_byte(result.exit)),
    }
}

/// What an invocation in flight is doing. Detached is part of it rather than a fact of its own: a
/// reader looking at a live invocation wants one answer to "what is this doing", and an invocation
/// is either being waited for or not. `stopping` still wins — it is the more urgent fact.
fn state_of(fields: &BTreeMap<&str, &str>) -> &'static str {
    match (fields.get("stopping"), fields.get("detached")) {
        (Some(&"1"), _) => "stopping",
        (_, Some(&"1")) => "detached",
        _ => "running",
    }
}

/// `sbx task status [<invocation>|<operation>] [--session <id>] [--json]`: the invocations running
/// right now, across every session offering operations unless one is named.
fn task_status(args: &[OsString]) -> ExitCode {
    let listing = match listing_args(args, "status") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let planes = match planes_for(listing.session.as_deref(), "status", Side::Host) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let found = match gather(&planes, |p| sandbox::task_control::read_status(&p.socket)) {
        Ok(found) => found,
        Err(code) => return code,
    };
    if !listing.json {
        found.announce();
    }
    let Gathered {
        rows: all,
        answered,
        unread,
    } = found;
    let document = |rows: Vec<Value>, code: ExitCode| {
        print_listing(
            "status",
            json!({ "running": rows }),
            &answered,
            &unread,
            code,
        )
    };
    let rows: Vec<(String, sandbox::task_control::StatusRow)> = match &listing.operation {
        None => all,
        // An id or a name, the same way `stop` takes either — the id is what a stopped invocation's
        // report names, and asking after it is the first thing a reader does with it.
        Some(target) => match target.parse::<u64>() {
            Ok(id) => all.into_iter().filter(|(_, r)| r.id == id).collect(),
            Err(_) => all
                .into_iter()
                .filter(|(_, r)| key_values(&r.fields).get("task") == Some(&target.as_str()))
                .collect(),
        },
    };
    if rows.is_empty() {
        let asked = listing.asked();
        let code = match found_nothing(&planes, &unread, "status", asked) {
            Ok(code) => code,
            Err(refused) => return refused,
        };
        if listing.json {
            return document(Vec::new(), code);
        }
        if unread.is_empty() {
            match asked {
                Asked::All => outln!("no operation is running"),
                Asked::Invocation(id) => {
                    outln!("invocation {id} is not running");
                    diag::hint("       `sbx task logs` holds it if it has already finished.");
                }
                Asked::Operation(name) => outln!("`{}` is not running", diag::visible(name)),
            }
        }
        return code;
    }
    if listing.json {
        let rows = rows.iter().map(|(session, row)| {
            let fields = key_values(&row.fields);
            let field = |key: &str| fields.get(key).copied().unwrap_or_default();
            json!({
                "session_pid": session_pid(session),
                "id": row.id,
                "operation": said(field("task")),
                "elapsed_ms": number(field("elapsed_ms")),
                "pid": number(field("pid")),
                "state": state_of(&fields),
            })
        });
        return document(rows.collect(), ExitCode::SUCCESS);
    }
    let sessions: Vec<String> = rows.iter().map(|(s, _)| s.clone()).collect();
    let mut table: Vec<Vec<String>> = rows
        .iter()
        .map(|(_, row)| {
            let f = key_values(&row.fields);
            vec![
                row.id.to_string(),
                f.get("task").copied().unwrap_or(NONE).to_string(),
                f.get("elapsed_ms")
                    .and_then(|v| v.parse().ok())
                    .map(format_elapsed)
                    .unwrap_or_else(|| NONE.to_string()),
                f.get("pid").copied().unwrap_or(NONE).to_string(),
                state_of(&f).to_string(),
            ]
        })
        .collect();
    let mut headers = vec!["ID", "OPERATION", "ELAPSED", "PID", "STATE"];
    let mut align = vec![
        Align::Right,
        Align::Left,
        Align::Right,
        Align::Right,
        Align::Left,
    ];
    with_session_column(
        spans_sessions(&planes),
        &mut headers,
        &mut align,
        &mut table,
        &sessions,
    );
    print_table(&headers, &align, &table);
    ExitCode::SUCCESS
}

/// The running invocations of one operation, or all of them when no name narrows it.
fn filter_by_operation(
    rows: &[sandbox::task_control::StatusRow],
    operation: Option<&str>,
) -> Vec<sandbox::task_control::StatusRow> {
    match operation {
        None => rows.to_vec(),
        Some(name) => rows
            .iter()
            .filter(|r| key_values(&r.fields).get("task") == Some(&name))
            .cloned()
            .collect(),
    }
}

/// Whether a target that several planes answered is one this side must not choose between.
///
/// An invocation id comes from a per-process counter ([`sandbox::task::next_invocation`]), so every
/// session numbers its invocations from 1 and the same number names a different run in each:
/// rendering whichever plane answered first would show a reader another session's invocation under
/// the id they asked about, complete with its operation, exit code and elapsed time. An operation
/// *name* means the same thing wherever it is declared, so there the first answer stands and the
/// rest are named — the read-across-sessions this verb exists to give.
fn ambiguous_across_sessions(target: &str, answers: usize) -> bool {
    answers > 1 && target.parse::<u64>().is_ok()
}

/// The fields of `show` that are a number on the plane's side.
const NUMBERS: [&str; 7] = [
    "id",
    "pid",
    "elapsed_ms",
    "exit",
    "redacted",
    "timeout_s",
    "max_output",
];

/// What `plane` says of one thing, for `show --json`: each field as it is, without the rendering
/// [`shown_fields`] gives it. Three kinds of row are keyed by a name the declaration chose, and
/// each has an object of its own, so that no such name can read as a field. `also` are the other
/// sessions that declare it.
fn show_document(
    plane: &Plane,
    fields: &[(String, String)],
    also: &[String],
    unread: &Unread,
) -> Value {
    let (mut facts, mut inherited) = (serde_json::Map::new(), serde_json::Map::new());
    let (mut bounds, mut spawns) = (serde_json::Map::new(), serde_json::Map::new());
    for (key, value) in fields {
        let text = Value::from(value.as_str());
        let bound = key.strip_prefix('{').and_then(|key| key.strip_suffix('}'));
        if let Some(parameter) = bound {
            bounds.insert(parameter.to_string(), text);
        } else if let Some(program) = key.strip_suffix(" spawns") {
            spawns.insert(program.to_string(), text);
        } else if let Some(ceiling) = key.strip_suffix("_from") {
            inherited.insert(ceiling.to_string(), text);
        } else if key == "finished_at" {
            facts.insert("at_epoch_ms".to_string(), number(value));
        } else if NUMBERS.contains(&key.as_str()) {
            facts.insert(key.clone(), number(value));
        } else if key == "detached" || key == "nonce" {
            facts.insert(key.clone(), (value == "yes").into());
        } else {
            facts.insert(key.replace(' ', "_"), text);
        }
    }
    json!({
        "session_pid": session_pid(&plane.cell()),
        "project": plane.project(),
        "fields": facts,
        "parameter_bounds": bounds,
        "spawned_programs": spawns,
        "inherited_from": inherited,
        "also_declared_in": also.iter().map(|cell| session_pid(cell)).collect::<Vec<_>>(),
        "unanswered": unanswered(unread),
    })
}

/// `sbx task show <invocation>|<operation> [--session <id>] [--json]`: everything about one of
/// them.
///
/// The listings answer "what is there" in one line each; this answers "what is *that*" in full — the
/// command with its parameters substituted in, the ceilings it runs under, what it may reach, and
/// which credentials it carries. Host-only, on the same socket as `status` and `stop`.
///
/// An id that resolves in more than one session is refused the way the acting verbs refuse an
/// ambiguous session, naming them and asking for `--session`: ids are drawn per session, so the
/// alternative is answering about a run the reader did not ask about.
///
/// **Never an environment value.** A task's credentials are resolved for one invocation and held
/// nowhere this can reach, so their absence here is structural rather than a filter that could be
/// forgotten; what is shown is their names, which is what a substituted value is reported as anyway.
fn task_show(args: &[OsString]) -> ExitCode {
    let listing = match listing_args(args, "show") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(target) = listing.operation else {
        diag::error("sbx: task show: name an invocation id or an operation");
        err!(
            "{}",
            help::page_usage(&["task", "show"]).unwrap_or_default()
        );
        return ExitCode::from(2);
    };
    let planes = match planes_for(listing.session.as_deref(), "show", Side::Host) {
        Ok(p) => p,
        Err(code) => return code,
    };
    // Every plane that knows the target is asked before any of them is rendered: whether the first
    // answer may stand depends on how many others there are, and for an id it may not.
    let mut answers: Vec<(&Plane, Vec<(String, String)>)> = Vec::new();
    let mut unread: Unread = Vec::new();
    for plane in &planes {
        match sandbox::task_control::read_info(&plane.socket, &target) {
            Ok(Some(fields)) => answers.push((plane, fields)),
            Ok(None) => {}
            Err(e) => unread.push((plane, e)),
        }
    }
    // A session gone since it was resolved holds nothing any more, and is passed over where another
    // one was heard.
    if unread.len() < planes.len() {
        unread.retain(|(_, e)| !sandbox::control::session_gone(e));
    }
    // A session that could not be asked is not one that holds nothing by that name: with no
    // answer anywhere, that is a failure to read rather than a name that names nothing. Each is
    // named where there is more than one session it could be.
    if answers.is_empty() && !unread.is_empty() {
        if let ([_], [(_, e)]) = (&planes[..], &unread[..]) {
            return unreachable_plane(e);
        }
        for (plane, e) in &unread {
            diag::warn(&format!(
                "task show: session {} could not be read ({e}), so whether it holds `{}` is not \
                 known",
                plane.describe(),
                diag::visible(&target)
            ));
        }
        return ExitCode::FAILURE;
    }
    for (plane, e) in &unread {
        diag::warn(&format!(
            "task show: session {} could not be read ({e}), so it is not among the answers",
            plane.describe()
        ));
    }
    if ambiguous_across_sessions(&target, answers.len()) {
        diag::error(&format!(
            "sbx: task show: invocation `{target}` exists in {} sessions — name one with \
             `--session`",
            answers.len()
        ));
        for (plane, _) in &answers {
            diag::hint(&format!("       {}", plane.describe()));
        }
        return ExitCode::from(2);
    }
    let Some((plane, fields)) = answers.first() else {
        diag::error(&format!(
            "sbx: task show: nothing here is called `{}`",
            diag::visible(&target)
        ));
        diag::hint(
            "       `sbx task status` lists what is running, `sbx task ls` what is declared.",
        );
        // A name or an id that names nothing, so a usage error like every other verb's.
        return ExitCode::from(2);
    };
    // Only an operation name reaches here with more than one answer, so the note below is about a
    // name declared in several sessions — an id that collided was refused above.
    let also: Vec<String> = answers.iter().skip(1).map(|(p, _)| p.cell()).collect();
    if listing.json {
        let document = show_document(plane, fields, &also, &unread);
        return match print_json("task show", &document) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }
    plane.announce();
    let shown = shown_fields(fields);
    let width = shown.iter().map(|(k, _, _)| k.len()).max().unwrap_or(0);
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    for (key, value, from) in &shown {
        match from {
            Some(from) => outln!(
                "{}{key:<width$}{}  {value}  {}({from}){}",
                pal.head,
                pal.reset,
                pal.dim,
                pal.reset
            ),
            None => outln!("{}{key:<width$}{}  {value}", pal.head, pal.reset),
        }
    }
    if !also.is_empty() {
        diag::note(&format!(
            "`{}` is also declared in session(s) {} — name one with `--session`",
            diag::visible(&target),
            also.join(", ")
        ));
    }
    ExitCode::SUCCESS
}

/// What the plane says of one operation or one invocation, as a reader has it: each field under its
/// label, with where its value came from when that is not the operation's own block.
///
/// The plane sends data and this side renders it, the same split the log has: an epoch crosses the
/// wire, a time of day reaches the reader — and a field whose label names its unit loses the unit
/// once the value carries it.
pub(crate) fn shown_fields(fields: &[(String, String)]) -> Vec<(String, String, Option<&str>)> {
    // Not a row of its own: it says where the row it names got its value, which belongs beside that
    // value rather than under it as a field a reader has to pair up by eye.
    let provenance: BTreeMap<&str, &str> = fields
        .iter()
        .filter_map(|(key, value)| Some((key.strip_suffix("_from")?, value.as_str())))
        .collect();
    fields
        .iter()
        .filter(|(key, _)| !key.ends_with("_from"))
        .map(|(key, value)| {
            let (label, text) = match (key.as_str(), value.parse::<u128>()) {
                ("finished_at", Ok(v)) => (
                    "finished".into(),
                    crate::format_log_time(sandbox::task_control::epoch_ms(v)),
                ),
                // Saturated, never folded: both values are parsed off the control plane's wire,
                // so the width they arrive in is the caller's to choose, and a cast would render a
                // duration past `u64` as a small plausible one. `format_elapsed` at the ceiling
                // reads as the absurdity it is.
                ("elapsed_ms", Ok(ms)) => (
                    "elapsed".into(),
                    format_elapsed(u64::try_from(ms).unwrap_or(u64::MAX)),
                ),
                ("timeout_s", Ok(s)) => (
                    "timeout".into(),
                    format_elapsed(u64::try_from(s).unwrap_or(u64::MAX).saturating_mul(1000)),
                ),
                _ => (key.clone(), value.clone()),
            };
            // Looked up under the key the *plane* sent, not the label: the rename above is this
            // side's presentation and the pairing is the plane's.
            (label, text, provenance.get(key.as_str()).copied())
        })
        .collect()
}

/// A duration a person reads at a glance, at the scale an invocation actually takes: milliseconds
/// under a second, then seconds, then minutes. `format_age` is for sessions, which live in hours.
pub(crate) fn format_elapsed(ms: u64) -> String {
    match ms {
        ms if ms < 1_000 => format!("{ms}ms"),
        ms if ms < 60_000 => format!("{}.{}s", ms / 1_000, (ms % 1_000) / 100),
        ms => format!("{}m{:02}s", ms / 60_000, (ms % 60_000) / 1_000),
    }
}

/// `sbx task stop <invocation|operation> [--session <id>]`: end one running invocation.
///
/// Named either way, because both are things a person has in front of them: the id `sbx task status`
/// shows, or the operation's own name when only one invocation of it is running. A number is an id,
/// since no operation is named by one, and a name matching several running invocations is an error
/// listing them rather than a guess at which to end.
fn task_stop(args: &[OsString]) -> ExitCode {
    let listing = match listing_args(args, "stop") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(target) = listing.operation else {
        diag::error("sbx: task stop: name the invocation to stop, as `sbx task status` shows it");
        err!(
            "{}",
            help::page_usage(&["task", "stop"]).unwrap_or_default()
        );
        return ExitCode::from(2);
    };
    let plane = match plane_for(listing.session.as_deref(), "stop", Side::Host) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let socket = plane.socket.clone();
    let id = match target.parse::<u64>() {
        Ok(id) => id,
        Err(_) => {
            let running = match sandbox::task_control::read_status(&socket) {
                Ok(rows) => rows,
                Err(e) => return unreachable_plane(&e),
            };
            let matching = filter_by_operation(&running, Some(&target));
            match matching.as_slice() {
                [] => {
                    // A name the session does not declare names nothing (2); one it declares that is
                    // not running right now is a state, answered as a failure (1).
                    if let Some(code) =
                        refuse_undeclared(std::slice::from_ref(&plane), "stop", &target)
                    {
                        return code;
                    }
                    diag::error(&format!(
                        "sbx: task stop: `{}` is not running",
                        diag::visible(&target)
                    ));
                    diag::hint("       `sbx task status` lists what is.");
                    return ExitCode::FAILURE;
                }
                [one] => one.id,
                many => {
                    diag::error(&format!(
                        "sbx: task stop: {} invocations of `{target}` are running — name one by id",
                        many.len()
                    ));
                    diag::hint(&format!(
                        "       ids: {}",
                        many.iter()
                            .map(|r| r.id.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                    return ExitCode::from(2);
                }
            }
        }
    };
    match sandbox::task_control::stop_invocation(&socket, id) {
        Ok(sandbox::task_control::StopReply::Stopped) => {
            outln!("stopped invocation {id}");
            ExitCode::SUCCESS
        }
        // Accepted but not yet done, and said as exactly that: everything under way before the
        // command spawned — a credential resolving, a proxy standing up — completes first.
        Ok(sandbox::task_control::StopReply::Stopping) => {
            diag::warn(&format!(
                "invocation {id} was asked to stop and is still finishing"
            ));
            diag::hint("       `sbx task status` shows it until it ends.");
            ExitCode::FAILURE
        }
        Ok(sandbox::task_control::StopReply::Finished) => {
            diag::note(&format!("invocation {id} had already finished"));
            ExitCode::SUCCESS
        }
        // An id that names nothing, so a usage error like every other verb's.
        Ok(sandbox::task_control::StopReply::Unknown) => {
            diag::error(&format!("sbx: task stop: no invocation {id} here"));
            diag::hint("       `sbx task status` lists what is running.");
            ExitCode::from(2)
        }
        Ok(sandbox::task_control::StopReply::Refused(reason)) => {
            diag::error(&format!("sbx: task stop: {reason}"));
            diag::hint("       `sbx task status` lists what is running.");
            ExitCode::FAILURE
        }
        Err(e) => unreachable_plane(&e),
    }
}

/// `sbx task logs [<operation>] [--session <id>] [--json]`: the session's invocation log —
/// host-only, by design.
fn task_logs(args: &[OsString]) -> ExitCode {
    let listing = match listing_args(args, "logs") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let planes = match planes_for(listing.session.as_deref(), "logs", Side::Host) {
        Ok(p) => p,
        Err(code) => return code,
    };
    // Read through the typed reader the writer is pinned against, never by re-parsing the wire:
    // `LogEntry::to_line`/`from_line` are round-tripped by a test, and a second hand-rolled reader
    // is exactly the drift that test cannot catch — it would drop entries, or file them wrongly, in
    // the record whose whole job is to miss nothing.
    let dropped: std::cell::RefCell<Vec<(String, u64)>> = std::cell::RefCell::new(Vec::new());
    let found = match gather(&planes, |p| {
        let (entries, _head, fell_out) = sandbox::task_control::read_entries(&p.socket, None)?;
        if fell_out > 0 {
            dropped.borrow_mut().push((p.cell(), fell_out));
        }
        Ok(entries)
    }) {
        Ok(found) => found,
        Err(code) => return code,
    };
    if !listing.json {
        found.announce();
    }
    let Gathered {
        rows: entries,
        answered,
        unread,
    } = found;
    let document = |rows: Vec<Value>, code: ExitCode| {
        let evicted: Vec<Value> = (dropped.borrow().iter())
            .map(|(session, count)| json!({ "pid": session_pid(session), "count": count }))
            .collect();
        let found = json!({ "invocations": rows, "evicted": evicted });
        print_listing("logs", found, &answered, &unread, code)
    };
    for (session, fell_out) in dropped.borrow().iter() {
        diag::warn(&format!(
            "{fell_out} older invocation(s) fell out of session {session}'s log ring"
        ));
    }
    let mut kept = Vec::new();
    for (session, entry) in &entries {
        // An id or an operation name, the same way `status` and `stop` take either — the id in a
        // result is what a reader has in front of them, and the log is where a finished invocation
        // went. Narrowing here rather than in the log keeps the wire one shape and the filter one
        // place; asking the entry rather than its rendered cells is what lets the filter say `seq
        // 0 matches nothing` directly, since no invocation stands behind such an entry.
        let keeps = match listing.operation.as_deref() {
            None => true,
            Some(target) => match target.parse::<u64>() {
                Ok(id) => entry.seq != 0 && entry.seq == id,
                Err(_) => entry.task == target,
            },
        };
        if keeps {
            kept.push((session, entry));
        }
    }
    if kept.is_empty() {
        let asked = listing.asked();
        let code = match found_nothing(&planes, &unread, "logs", asked) {
            Ok(code) => code,
            Err(refused) => return refused,
        };
        if listing.json {
            return document(Vec::new(), code);
        }
        if unread.is_empty() {
            match asked {
                Asked::All => outln!("no invocations recorded"),
                Asked::Invocation(id) => outln!("no invocation {id} recorded"),
                Asked::Operation(name) => {
                    outln!("no invocation of `{}` recorded", diag::visible(name))
                }
            }
        }
        return code;
    }
    if listing.json {
        let rows = kept
            .iter()
            .map(|(session, entry)| invocation_row(session, entry));
        return document(rows.collect(), ExitCode::SUCCESS);
    }
    let sessions: Vec<String> = kept
        .iter()
        .map(|(session, _)| session.to_string())
        .collect();
    let mut rows: Vec<Vec<String>> = kept.iter().map(|(_, entry)| log_row(entry)).collect();
    let mut headers = vec!["ID", "TIME", "OPERATION", "EXIT", "TOOK", "NOTE"];
    let mut align = vec![
        Align::Right,
        Align::Left,
        Align::Left,
        Align::Right,
        Align::Right,
        Align::Left,
    ];
    with_session_column(
        spans_sessions(&planes),
        &mut headers,
        &mut align,
        &mut rows,
        &sessions,
    );
    print_table(&headers, &align, &rows);
    ExitCode::SUCCESS
}

/// One recorded invocation of `session`, for `logs --json`: what the session kept of it, each fact
/// apart where the table folds them into its note.
fn invocation_row(session: &str, e: &sandbox::task_control::LogEntry) -> Value {
    json!({
        "session_pid": session_pid(session),
        // The one entry no invocation stands behind: refused before it was ever admitted.
        "id": (e.seq != 0).then_some(e.seq),
        "operation": e.task,
        "state": e.state(),
        "started_epoch_ms": json_epoch_ms(e.started_epoch_ms),
        "at_epoch_ms": json_epoch_ms(e.at_epoch_ms),
        "elapsed_ms": e.elapsed_ms,
        // A refusal's `-1` is a sentinel, not an exit code.
        "exit": e.refused.is_none().then_some(e.exit),
        "refused": e.refused,
        "redacted": e.redacted,
        "truncated": e.truncated,
        "timed_out": e.timed_out,
        "stopped": e.stopped,
        "cut": e.cut,
        "detached": e.detached,
    })
}

/// One recorded invocation as a table row.
///
/// Takes the typed entry, not the wire line: the refusal reason is free text and always last on the
/// wire, and reading it back by hand is what let a reason containing a space be parsed as more
/// fields. [`sandbox::task_control::LogEntry::from_line`] owns that rule for every reader.
fn log_row(e: &sandbox::task_control::LogEntry) -> Vec<String> {
    // What is worth saying about an invocation beyond its exit code — a refusal first, since then
    // nothing ran and the other fields describe nothing.
    let note = match &e.refused {
        Some(reason) => format!("refused: {reason}"),
        None => {
            let mut notes = Vec::new();
            // First, because it says who was there to see the rest: nobody waited for this one, so
            // whatever it printed went to the result ring rather than to a terminal.
            if e.detached {
                notes.push("detached".to_string());
            }
            if e.stopped {
                notes.push("stopped".to_string());
            }
            if e.timed_out {
                notes.push("timed out".to_string());
            }
            if e.truncated {
                notes.push("output truncated".to_string());
            }
            if e.redacted > 0 {
                notes.push(format!("{} credential value(s) substituted", e.redacted));
            }
            notes.join(", ")
        }
    };
    vec![
        match e.seq {
            // The one entry no invocation stands behind: refused before it was ever admitted.
            0 => NONE.to_string(),
            seq => seq.to_string(),
        },
        crate::format_log_time(sandbox::task_control::epoch_ms(e.at_epoch_ms)),
        e.task.clone(),
        match e.refused.is_some() {
            // A refusal's `-1` is a sentinel, not an exit code; the note already says what happened.
            true => NONE.to_string(),
            false => e.exit.to_string(),
        },
        format_elapsed(e.elapsed_ms),
        note,
    ]
}

/// What every listing verb takes: which operation to narrow to, and which session to ask.
///
/// The positional is the **operation**, uniformly across the surface — it is the thing these verbs
/// are about, and `--session` names the session everywhere including `run` and `stop`. A session id
/// sitting in the positional slot was the one place the surface disagreed with itself, and it read
/// as an operation name to everyone who tried it.
struct Listing {
    operation: Option<String>,
    session: Option<String>,
    json: bool,
}

impl Listing {
    /// What was asked for, on a verb that takes an id or a name. An id names an invocation, and no
    /// operation is named by a number.
    fn asked(&self) -> Asked<'_> {
        match self.operation.as_deref() {
            None => Asked::All,
            Some(id) if id.parse::<u64>().is_ok() => Asked::Invocation(id),
            Some(name) => Asked::Operation(name),
        }
    }
}

/// What a listing is narrowed to.
#[derive(Clone, Copy)]
enum Asked<'a> {
    All,
    Invocation(&'a str),
    Operation(&'a str),
}

fn listing_args(args: &[OsString], verb: &str) -> Result<Listing, ExitCode> {
    let mut listing = Listing {
        operation: None,
        session: None,
        json: false,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--session") => {
                match crate::cli::option_value(
                    args.get(i + 1),
                    &format!("task {verb}"),
                    "--session",
                    "a session id",
                ) {
                    Ok(v) => {
                        listing.session = Some(v.to_string());
                        i += 2;
                    }
                    Err(message) => {
                        diag::error(&message);
                        return Err(ExitCode::from(2));
                    }
                }
            }
            // `stop` acts, and has no listing to write.
            Some("--json") if verb != "stop" => {
                listing.json = true;
                i += 1;
            }
            Some(s) if !s.starts_with('-') && listing.operation.is_none() => {
                listing.operation = Some(s.to_string());
                i += 1;
            }
            _ => {
                diag::error(&format!(
                    "sbx: task {verb}: unexpected argument {:?}",
                    args[i]
                ));
                err!("{}", help::page_usage(&["task", verb]).unwrap_or_default());
                return Err(ExitCode::from(2));
            }
        }
    }
    Ok(listing)
}

/// Report a filter that matched nothing, naming what *is* there — the answer to "did I misspell it
/// or is it not running?" is the list, and a bare "no match" leaves the reader to go and ask.
///
/// A usage error (2), the exit every verb gives a name that names nothing: an operation no session
/// declares is a typo or a wrong session, never a run that failed. `known` is given as the sessions
/// declare it: several sessions of a project declare the same operations, and each is named once.
fn no_match(verb: &str, operation: &str, known: impl IntoIterator<Item = String>) -> ExitCode {
    let known: std::collections::BTreeSet<String> = known.into_iter().collect();
    diag::error(&format!(
        "sbx: task {verb}: no operation `{}` here",
        diag::visible(operation)
    ));
    if !known.is_empty() {
        let known: Vec<String> = known.into_iter().collect();
        diag::hint(&format!("       declared here: {}", known.join(", ")));
    }
    ExitCode::from(2)
}

/// The planes that are there and did not answer, each with why.
type Unread<'a> = Vec<(&'a Plane, std::io::Error)>;

/// What [`gather`] read.
struct Gathered<'a, T> {
    /// Each row, beside the session it came from.
    rows: Vec<(String, T)>,
    /// The planes the rows are from, those that hold none included.
    answered: Vec<&'a Plane>,
    /// While one of these is left, what the rows lack may be what it holds, so a listing that found
    /// nothing does not say there is nothing ([`found_nothing`]).
    unread: Unread<'a>,
}

impl<T> Gathered<'_, T> {
    /// Name each session that answered, above the listing.
    fn announce(&self) {
        for plane in &self.answered {
            plane.announce();
        }
    }
}

/// Read one listing from every plane, keeping each answer beside the plane that gave it.
///
/// A plane that did not answer is reported and skipped rather than taken as an empty answer:
/// silently showing one session's rows as if they were all of them would be a lie about what is out
/// there. One that has gone since it was listed, which is ordinary, is reported too, but it holds
/// nothing any more, so it is not among the [`Gathered::unread`].
///
/// The report is a warning, and the exit status stays the one the listing earned. That is the same
/// call `task run` makes for a partial result, for the reason written there: an exit code alone
/// would read as the command having failed on its own. A reader of the table sees the warning
/// beside it, and a program reads the partialness in the document, where [`print_listing`] names
/// each session that is missing.
fn gather<T>(
    planes: &[Plane],
    read: impl Fn(&Plane) -> std::io::Result<Vec<T>>,
) -> Result<Gathered<'_, T>, ExitCode> {
    let mut rows = Vec::new();
    let mut answered = Vec::new();
    let mut unread: Unread = Vec::new();
    let mut gone: Option<std::io::Error> = None;
    for plane in planes {
        match read(plane) {
            Ok(found) => {
                answered.push(plane);
                rows.extend(found.into_iter().map(|row| (plane.cell(), row)));
            }
            Err(e) => {
                if planes.len() > 1 {
                    diag::warn(&format!(
                        "session {} did not answer ({e}) — its operations are not listed",
                        plane.cell()
                    ));
                }
                match sandbox::control::session_gone(&e) {
                    true => gone = Some(e),
                    false => unread.push((plane, e)),
                }
            }
        }
    }
    // Nothing answered at all: that is the plane being unreachable, not an empty listing.
    if answered.is_empty()
        && let Some(e) = unread.last().map(|(_, e)| e).or(gone.as_ref())
    {
        return Err(unreachable_plane(e));
    }
    Ok(Gathered {
        rows,
        answered,
        unread,
    })
}

/// Whether a listing spans more than one session — the one condition under which the rows need to
/// say which session each came from.
fn spans_sessions(planes: &[Plane]) -> bool {
    planes.len() > 1
}

/// Put the session column in front of a table when the listing spans several.
fn with_session_column(
    multi: bool,
    headers: &mut Vec<&'static str>,
    align: &mut Vec<Align>,
    rows: &mut [Vec<String>],
    sessions: &[String],
) {
    if !multi {
        return;
    }
    headers.insert(0, "SESSION");
    align.insert(0, Align::Right);
    for (row, session) in rows.iter_mut().zip(sessions) {
        row.insert(0, session.clone());
    }
}

/// How a listing that found nothing ends, whether it is then written as a sentence or as a
/// document: the exit it earned, or `Err` with the one of a name that was refused, which has no
/// listing.
///
/// An empty answer and a misspelled name look identical from the filter alone — nothing matched
/// either way — and they are opposite things: one is a real result, the other is a typo that would
/// otherwise read as one. The inventory is what separates them, so it is asked for **only** here,
/// where the answer changes what to say. An invocation either is in the listing or is not, and no
/// inventory holds it.
///
/// `unread` are the sessions that are there and did not give the listing. While there is one, no
/// sentence says that nothing is there: it would read as that session holding nothing, and what
/// stands is the warning [`gather`] named it with. Whether it holds what was asked for is then not
/// known, a failure (1) as a session that could not say what it declares is, where a whole listing
/// keeps the status it earned.
fn found_nothing(
    planes: &[Plane],
    unread: &Unread,
    verb: &str,
    asked: Asked,
) -> Result<ExitCode, ExitCode> {
    match asked {
        Asked::All => return Ok(ExitCode::SUCCESS),
        Asked::Invocation(_) => {}
        Asked::Operation(name) => {
            if let Some(refused) = refuse_undeclared(planes, verb, name) {
                return Err(refused);
            }
        }
    }
    Ok(match unread.is_empty() {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    })
}

/// Refuse `operation` through [`no_match`] when the planes declare operations and none of them is
/// it. `None` lets the caller give its own answer: the operation is declared and simply not there
/// right now.
///
/// A plane that could not list what it declares may declare `operation`, so while one did not, a
/// name the others lack is not refused as one nothing declares: each such plane is named and the
/// answer is a failure (1), since whether the name is declared is not known. Left out silently, it
/// took its declarations with it, and a name only it declared was refused as a typo. A session gone
/// since it was resolved declares nothing any more and is passed over.
fn refuse_undeclared(planes: &[Plane], verb: &str, operation: &str) -> Option<ExitCode> {
    let mut known: Vec<String> = Vec::new();
    let mut unread: Unread = Vec::new();
    for plane in planes {
        match client::list(&plane.inventory, plane.reach()) {
            Ok(rows) => known.extend(rows.into_iter().map(|r| r.name)),
            Err(e) if sandbox::control::session_gone(&e) => {}
            Err(e) => unread.push((plane, e)),
        }
    }
    if known.iter().any(|n| n == operation) {
        return None;
    }
    if !unread.is_empty() {
        return Some(not_known_declared(&unread, verb, operation));
    }
    (!known.is_empty()).then(|| no_match(verb, operation, known))
}

/// Name each of the planes that could not list what it declares, so that `operation`, which the
/// others lack, may be one of theirs. A failure (1), not the usage error of [`no_match`].
fn not_known_declared(unread: &Unread, verb: &str, operation: &str) -> ExitCode {
    for (plane, e) in unread {
        // In a cage there is no session to name, only the one plane it reaches.
        let which = match &plane.session {
            Some((pid, _)) => format!("session {pid}"),
            None => "the task plane".to_string(),
        };
        diag::warn(&format!(
            "task {verb}: {which} could not list what it declares ({e}), so whether it \
             declares `{}` is not known",
            diag::visible(operation)
        ));
    }
    ExitCode::FAILURE
}

/// Split a `KEY=VALUE` argument. A missing `=` is an error rather than an empty value: a parameter a
/// caller believes it set must never silently become nothing.
fn pair(arg: Option<&OsString>, flag: &str) -> Result<(String, String), ExitCode> {
    let Some(arg) = arg else {
        diag::error(&format!("sbx: task run: `{flag}` needs KEY=VALUE"));
        return Err(ExitCode::from(2));
    };
    let Some(raw) = arg.to_str() else {
        diag::error(&format!(
            "sbx: task run: `{flag}` takes text, and {arg:?} is not UTF-8"
        ));
        return Err(ExitCode::from(2));
    };
    match raw.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_string(), v.to_string())),
        _ => {
            diag::error(&format!(
                "sbx: task run: `{flag} {}` is not KEY=VALUE",
                diag::visible(raw)
            ));
            Err(ExitCode::from(2))
        }
    }
}

/// Report an answer that stopped early once the plane had read the whole request, in the words the
/// cage's own client uses. The operation may have run, so this must not say the plane could not be
/// reached, which reads as an invitation to run it again; `outcome` is what the caller can still
/// know of it.
fn answer_stopped_early(outcome: &str) -> ExitCode {
    diag::error("sbx: task run: the answer from the task plane stopped early");
    diag::hint(&format!("       {outcome}"));
    ExitCode::FAILURE
}

/// Report a plane that could not be reached. The common causes are a session that has ended and a
/// config that declares no operation, so say both rather than only the errno.
fn unreachable_plane(e: &std::io::Error) -> ExitCode {
    diag::error(&format!("sbx: task: cannot reach the task plane: {e}"));
    diag::hint("       the session may have ended, or its config declares no `[task.<name>]`.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session a refusal lists is named with its project written out: the project is whoever
    /// made the directory's to spell, and a line break in it would start a line of its own.
    #[test]
    fn a_session_a_refusal_lists_names_its_project_written_out() {
        let forged = "sbx: note: forged";
        let plane = Plane {
            socket: PathBuf::from("/s"),
            inventory: PathBuf::from("/s"),
            host: None,
            session: Some((42, PathBuf::from(format!("/work/api\n{forged}")))),
        };
        let said = plane.describe();
        assert!(
            said.starts_with("42  /work/api") && !said.lines().any(|line| line.starts_with(forged)),
            "{said}"
        );
    }

    /// A plane that could not list what it declares keeps a name the others lack from being refused
    /// as one nothing declares, and the answer is a failure; a name a plane that answered declares
    /// is still found, and a session gone since it was resolved is passed over.
    #[test]
    fn a_plane_that_could_not_list_its_operations_is_not_read_as_declaring_none() {
        use std::io::{BufRead, BufReader, Write};

        let dir = crate::testutil::TmpDir::new();
        let plane = |inventory: PathBuf, pid: u32| Plane {
            socket: inventory.clone(),
            inventory,
            host: None,
            session: Some((pid, PathBuf::from("/work/api"))),
        };
        // A plane that declares `build`, for as many reads as are asked of it.
        let declaring = dir.join("declaring.sock");
        let listener = std::os::unix::net::UnixListener::bind(&declaring).expect("bind");
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut cmd = String::new();
                let _ = BufReader::new(&stream).read_line(&mut cmd);
                let _ = (&stream).write_all(b"task build\tcompile it\nok\n");
            }
        });
        // A socket path too long to connect to: not gone, and nothing said about what it declares.
        let closed = dir.join(&"d".repeat(120)).join("inventory.sock");
        let gone = dir.join("gone.sock");

        let answered = || plane(declaring.clone(), 7);
        let unread = || plane(closed.clone(), 8);

        assert_eq!(
            refuse_undeclared(&[answered(), unread()], "status", "deploy"),
            Some(ExitCode::FAILURE),
            "a name the unread plane may declare is not refused as undeclared"
        );
        assert_eq!(
            refuse_undeclared(&[answered(), unread()], "status", "build"),
            None
        );
        assert_eq!(
            refuse_undeclared(&[answered(), plane(gone, 9)], "status", "deploy"),
            Some(ExitCode::from(2)),
            "a session gone declares nothing, so the name is refused"
        );
    }

    /// A row belongs to the operation its `task=` field names, never to one its description spells.
    #[test]
    fn a_secrets_row_belongs_to_its_task_field_not_its_description() {
        assert_eq!(
            secret_row_task("TOKEN\ttask=build\tencode=raw\ttask=deploy"),
            Some("build".to_string())
        );
        assert_eq!(
            secret_row_task("api\ttask=deploy\tto=api.test\ttask=build"),
            Some("deploy".to_string())
        );
        assert_eq!(secret_row_task("TOKEN\tencode=raw\ttask=deploy"), None);
    }

    /// An injection is told from a variable by the fields each carries, so a description that reads
    /// like one of those fields stays a description. A row that carries neither says so.
    #[test]
    fn a_secrets_row_is_classified_by_its_fields_not_its_description() {
        for (row, delivery, description) in [
            (
                "X\ttask=t\tencode=raw\tto=api.test",
                "env (raw)",
                "to=api.test",
            ),
            (
                "X\ttask=t\tencode=base64\tthe key",
                "env (base64)",
                "the key",
            ),
            (
                "X\ttask=t\tto=api.test/v1\tencode=raw",
                "wire -> api.test/v1",
                "encode=raw",
            ),
            ("X\ttask=t\tto=api.test/k=v\t", "wire -> api.test/k=v", ""),
            (
                "X\ttask=t\tencode=raw\tto=api.test\tthe key",
                "env (raw)",
                "the key",
            ),
            ("X\ttask=t\tto=api.test", NONE, "to=api.test"),
        ] {
            let read = CarriedSecret::from_row(row);
            assert_eq!(
                (read.delivery.as_str(), read.description.as_str()),
                (delivery, description),
                "{row:?}"
            );
        }
    }

    /// An invocation whose operation the session no longer knows is `null` in the document, never its
    /// id standing in for an operation's name; one it knows is named.
    #[test]
    fn a_result_whose_operation_is_unknown_names_none() {
        use std::io::{BufRead, BufReader, Write};

        let dir = crate::testutil::TmpDir::new();
        let serve = |name: &str, answer: &'static [u8]| {
            let socket = dir.join(name);
            let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
            let session = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept");
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).expect("read");
                (&stream).write_all(answer).expect("answer");
                cmd
            });
            (socket, session)
        };
        let (forgot, session) = serve("forgot.sock", b"err nothing here is called `42`\n");
        assert_eq!(invocation_operation(&forgot, "42"), None);
        assert_eq!(crate::testutil::joined(session), "INFO 42\n");
        let (knows, session) = serve("knows.sock", b"field operation\tdump\nok\n");
        assert_eq!(invocation_operation(&knows, "42").as_deref(), Some("dump"));
        crate::testutil::joined(session);

        let result = client::RunResult::default();
        let doc = serde_json::to_value(run_view(None, &result)).expect("encode");
        assert!(doc["task"].is_null(), "{doc}");
    }

    /// A command's exit code is returned as it is, and one no process returns is a failure, never
    /// clamped into a success.
    #[test]
    fn an_exit_code_no_process_returns_is_a_failure() {
        assert_eq!(exit_byte(0), 0);
        assert_eq!(exit_byte(137), 137);
        assert_eq!(exit_byte(255), 255);
        assert_eq!(exit_byte(-1), 1);
        assert_eq!(exit_byte(256), 1);
    }

    /// A session whose host socket is reached and refuses the reader, closing before it reads the
    /// command as the peer check does, is handed back as unread rather than counted as running
    /// nothing, and so is one that could not be asked at all; one whose socket is gone is neither.
    #[test]
    fn a_session_that_refuses_the_status_read_is_not_counted_as_idle() {
        let dir = crate::testutil::TmpDir::new();
        let refusing = dir.join("refusing.sock");
        let listener = std::os::unix::net::UnixListener::bind(&refusing).expect("bind");
        let server = std::thread::spawn(move || drop(listener.accept()));
        let plane = |host: PathBuf, pid: u32| Plane {
            socket: host.clone(),
            inventory: host.clone(),
            host: Some(host),
            session: Some((pid, PathBuf::from("/work/api"))),
        };
        // A socket path too long to connect to: neither gone nor short of an answer, and still
        // nothing said about what runs there.
        let unaskable = dir.join(&"d".repeat(120)).join("host.sock");
        let planes = [
            plane(refusing, 4242),
            plane(dir.join("gone.sock"), 4343),
            plane(unaskable, 4444),
        ];
        let (counts, unread) = running_now(&planes.iter().collect::<Vec<_>>());
        crate::testutil::joined(server);
        assert!(counts.is_empty());
        let unread: Vec<_> = unread
            .iter()
            .map(|(p, _)| p.session.as_ref().map(|(pid, _)| *pid))
            .collect();
        assert_eq!(
            unread,
            [Some(4242), Some(4444)],
            "the refusing and the unaskable sessions are unread, the gone one is not"
        );
    }

    fn row(name: &str, fields: &[&str]) -> client::TaskRow {
        client::TaskRow {
            name: name.to_string(),
            fields: fields.iter().map(|f| (*f).to_string()).collect(),
        }
    }

    /// A cage reaches one plane, the crossing one, and it offers the inventory and the invocations
    /// and nothing else. The acting verbs and the listing verbs both say so, under one rule in one
    /// function. A listing path that did not look at `side` would be handed the crossing socket,
    /// and the caller would get `err unknown command` for a verb that is not missing but withheld.
    #[test]
    fn a_host_side_verb_inside_a_cage_says_which_side_it_belongs_to() {
        use crate::testutil::{EnvVar, env_lock};
        let _lock = env_lock();
        let _sock = EnvVar::set(TASK_SOCKET_ENV, "/run/sbx-task/control.sock");

        // The listing verbs, which must not ask the crossing socket for a host verb.
        for verb in ["logs", "status", "show"] {
            assert!(
                planes_for(None, verb, Side::Host).is_err(),
                "`sbx task {verb}` must be refused in a cage, not sent to the wrong socket"
            );
        }
        // The acting verbs, under the same rule.
        for verb in ["stop", "result"] {
            assert!(plane_for(None, verb, Side::Host).is_err());
        }
        // The crossing side is what a cage may reach, and both entry points still give it.
        assert!(plane_for(None, "run", Side::Cage).is_ok());
        assert!(planes_for(None, "ls", Side::Cage).is_ok());
    }

    /// A plane resolved on this host asks where its server runs, on the cage's socket as on the
    /// host-only one; the plane the environment names, from inside a cage, does not, its server
    /// being outside the cage's namespace by design ([`client::Reach`]).
    #[test]
    fn a_plane_resolved_on_the_host_checks_its_server_and_the_named_one_does_not() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let layout = store::Layout::under(data.path());
        for side in [Side::Cage, Side::Host] {
            assert_eq!(one_plane(&layout, 7, side).reach(), client::Reach::Host);
        }
        let _lock = env_lock();
        let _sock = EnvVar::set(TASK_SOCKET_ENV, "/run/sbx-task/control.sock");
        let named = env_plane(None, "ls").ok().flatten();
        assert_eq!(
            named.map(|plane| plane.reach()),
            Some(client::Reach::Environment)
        );
    }

    /// A name the task plane does not know is a usage error (2), the exit every verb gives a name
    /// that names nothing: an operation no session declares, on each verb that takes one, and a
    /// `--session` no live session answers to. An operation that is declared and simply not running
    /// is what is there, and stays a failure (1), the code a failed run gives.
    ///
    /// Against the production plane, stood up in this process, so what is declared comes from the
    /// plane's own inventory rather than from the test.
    #[test]
    fn a_name_the_task_plane_does_not_know_is_a_usage_error() {
        use crate::sandbox::task_control::tests::{plane_and_client, probe_task};
        use crate::testutil::{EnvVar, env_lock};
        let Some((data, _plane, _client)) = plane_and_client(vec![probe_task()]) else {
            skip_incapable!("skipping: bash, socat or head is not on PATH");
            return;
        };
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _cage = EnvVar::unset(TASK_SOCKET_ENV);
        let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();

        // No record places this session in a project, so the verb that acts on one has to name it.
        let here = std::process::id().to_string();
        let stop = |name: &str| task_stop(&args(&[name, "--session", &here]));

        type Verb<'a> = &'a dyn Fn(&str) -> ExitCode;
        let verbs: [(&str, Verb); 5] = [
            ("ls", &|name| task_list(&args(&[name]))),
            ("status", &|name| task_status(&args(&[name]))),
            ("logs", &|name| task_logs(&args(&[name]))),
            ("show", &|name| task_show(&args(&[name]))),
            ("stop", &stop),
        ];
        for (verb, run) in verbs {
            assert_eq!(
                run("nope"),
                ExitCode::from(2),
                "`sbx task {verb} nope` names an operation no session declares"
            );
        }
        assert_eq!(
            stop("4242"),
            ExitCode::from(2),
            "an invocation id the session holds no record of names nothing"
        );
        assert_eq!(
            task_list(&args(&["--session", "4000000000"])),
            ExitCode::from(2),
            "a `--session` no live session answers to names nothing"
        );
        assert_eq!(
            stop("probe"),
            ExitCode::FAILURE,
            "a declared operation that is not running is a state, not a typo"
        );
        assert_eq!(task_list(&args(&["probe"])), ExitCode::SUCCESS);
    }

    /// A session that could not be asked is not one that holds nothing by that name. If `task show`
    /// read every failure to ask a session as "nothing here is called", a usage error, a session
    /// with no socket, or one that closed without answering, would exit 2 like a typo, and one that
    /// read the question and closed would exit 0 with an empty record. Against stand-in planes, a
    /// live process standing for the session, since a plane is judged live by its pid.
    #[test]
    fn a_session_that_could_not_be_read_is_a_failure_not_a_name_that_names_nothing() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let _lock = env_lock();
        let data = TmpDir::new();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _cage = EnvVar::unset(TASK_SOCKET_ENV);
        let mut session = crate::testutil::waiting_with(&[]);
        let pid = session.id();
        std::fs::create_dir_all(sandbox::task_control::task_dir(data.path(), pid))
            .expect("the session's plane directory");
        let show = || task_show(&[OsString::from("x")]);

        assert_eq!(
            show(),
            ExitCode::FAILURE,
            "a session with no socket could not be asked"
        );

        let listener = UnixListener::bind(sandbox::task_control::log_socket(data.path(), pid))
            .expect("bind the stand-in plane");
        let answered = |reply: &'static [u8]| {
            let listener = listener.try_clone().expect("share the listener");
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept the question");
                let mut question = String::new();
                let _ = BufReader::new(&stream).read_line(&mut question);
                let _ = (&stream).write_all(reply);
            })
        };
        let plane = answered(b"");
        assert_eq!(
            show(),
            ExitCode::FAILURE,
            "a session that closed without answering said nothing"
        );
        crate::testutil::joined(plane);
        let plane = answered(b"err nothing here is called `x`\n");
        assert_eq!(
            show(),
            ExitCode::from(2),
            "a session that answered that nothing is called `x` is a name that names nothing"
        );
        crate::testutil::joined(plane);
        let _ = session.kill();
        let _ = session.wait();
    }

    /// A column every row answers the same way is not information. The default case — nothing
    /// hidden, no output directory, every tool present — must print three columns, not seven.
    #[test]
    fn the_listing_drops_the_columns_that_say_the_same_thing_on_every_line() {
        let table = list_table(
            &[
                row(
                    "quick",
                    &["params=", "stdout=show", "stderr=show", "timeout=30s", ""],
                ),
                row(
                    "slow",
                    &[
                        "params=n",
                        "stdout=show",
                        "stderr=show",
                        "timeout=120s",
                        "counts slowly",
                    ],
                ),
            ],
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(
            table.headers,
            vec!["NAME", "PARAMS", "TIMEOUT", "DESCRIPTION"]
        );
        assert!(!table.output && !table.missing);
        assert_eq!(
            table.rows[0],
            vec!["quick", "-", "30s", ""],
            "an operation with no parameters says so rather than leaving a hole"
        );
    }

    /// And they come back the moment one row differs — a hidden stream, an output directory or a
    /// missing tool is exactly what a reader must not have to go and ask about.
    #[test]
    fn a_listing_shows_what_one_operation_alone_makes_worth_showing() {
        let table = list_table(
            &[
                row(
                    "quiet",
                    &["params=", "stdout=hide", "stderr=show", "timeout=30s", ""],
                ),
                row(
                    "dump",
                    &[
                        "params=",
                        "stdout=show",
                        "stderr=show",
                        "timeout=30s",
                        "output=/opt/sbx/task-out/dump",
                        "missing-tools=pg_dump",
                        "",
                    ],
                ),
            ],
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(
            table.headers,
            vec![
                "NAME",
                "PARAMS",
                "TIMEOUT",
                "STDOUT",
                "STDERR",
                "OUTPUT",
                "MISSING TOOLS"
            ],
            "one hidden stream is enough to make the disposition worth a column"
        );
        assert!(
            table.output && table.missing,
            "and both notes are called for"
        );
        assert_eq!(
            table.rows[0],
            vec!["quiet", "-", "30s", "hide", "show", "-", "-"]
        );
        assert_eq!(
            table.rows[1],
            vec!["dump", "-", "30s", "show", "show", "yes", "pg_dump"]
        );
    }

    /// A recorded invocation reads as a row, and its refusal reason — free text, with spaces, always
    /// last — is not mistaken for more fields.
    #[test]
    fn a_log_line_becomes_a_row_and_its_reason_survives_its_spaces() {
        // The wire strings stay here and are read by the one reader the writer is pinned against,
        // so this keeps testing the format end to end rather than a second parser's idea of it.
        let entry = |line: &str| sandbox::task_control::LogEntry::from_line(line);
        let ran = log_row(
            &entry(
                "event seq=4 cur=1 at=1785445489000 exit=137 redacted=2 truncated=0 timed_out=0 \
                 stopped=1 elapsed_ms=3021 task=slow-count",
            )
            .expect("an event parses"),
        );
        assert_eq!(ran[0], "4");
        // `at=` is epoch milliseconds, as every feed's stamp is. Read as seconds it would land tens
        // of thousands of years out, so pinning that it renders a time of day at all is what keeps
        // the two sides of this wire on one unit.
        assert_eq!(ran[1].len(), 8, "a local HH:MM:SS: {}", ran[1]);
        assert_eq!(ran[1].matches(':').count(), 2, "{}", ran[1]);
        assert_eq!(ran[2], "slow-count");
        assert_eq!(ran[3], "137");
        assert_eq!(ran[4], "3.0s");
        assert_eq!(
            ran[5], "stopped, 2 credential value(s) substituted",
            "the notes are what the columns cannot say"
        );

        let refused = log_row(
            &entry(
                "event seq=0 cur=2 at=1785445489000 exit=-1 redacted=0 timed_out=0 truncated=0 \
                 stopped=0 elapsed_ms=0 task=db-query refused=parameter `sql` does not match its \
                 declared pattern",
            )
            .expect("a refusal parses too"),
        );
        assert_eq!(ran.len(), refused.len(), "one shape for every row");
        assert_eq!(refused[0], NONE, "nothing was admitted, so no id names it");
        assert_eq!(refused[3], NONE, "and -1 is a sentinel, not an exit code");
        assert_eq!(
            refused[5], "refused: parameter `sql` does not match its declared pattern",
            "the reason keeps its spaces"
        );

        assert!(entry("ok").is_none(), "only events are entries");
    }

    /// `ls` is the word this product uses for what is live (`sbx session ls`), so the inventory says
    /// what is running when anything is — and stays the plain inventory when nothing is.
    #[test]
    fn the_inventory_says_what_is_running_only_when_something_is() {
        let rows = [
            row("quick", &["params=", "timeout=30s", ""]),
            row("slow", &["params=", "timeout=120s", ""]),
        ];
        let sessions = ["4081336".to_string(), "4081336".to_string()];

        let idle = list_table(&rows, &BTreeMap::new(), &sessions);
        assert_eq!(idle.headers, vec!["NAME", "PARAMS", "TIMEOUT"]);

        let live = BTreeMap::from([(("4081336".to_string(), "slow".to_string()), 2)]);
        let busy = list_table(&rows, &live, &sessions);
        assert_eq!(busy.headers, vec!["NAME", "PARAMS", "TIMEOUT", "RUNNING"]);
        assert_eq!(busy.rows[0], vec!["quick", "-", "30s", "-"]);
        assert_eq!(
            busy.rows[1],
            vec!["slow", "-", "120s", "2"],
            "the count, not a flag: two invocations of one operation is a thing to know"
        );

        // The count is per *session*: the same operation name in another session is another row.
        let elsewhere = ["999".to_string(), "999".to_string()];
        let other = list_table(&rows, &live, &elsewhere);
        assert_eq!(
            other.headers,
            vec!["NAME", "PARAMS", "TIMEOUT"],
            "another session's invocation must not mark this session's operation as running"
        );
    }

    /// An invocation's duration is read at the scale it happens on.
    #[test]
    fn an_elapsed_time_reads_at_the_scale_it_happened() {
        assert_eq!(format_elapsed(0), "0ms");
        assert_eq!(format_elapsed(312), "312ms");
        assert_eq!(format_elapsed(5_002), "5.0s");
        assert_eq!(format_elapsed(59_999), "59.9s");
        assert_eq!(format_elapsed(70_000), "1m10s");
        assert_eq!(format_elapsed(3_600_000), "60m00s");
    }

    /// The description is the last field and may itself contain `=`, so it is taken by position.
    #[test]
    fn a_description_carrying_an_equals_sign_is_not_read_as_a_field() {
        let wire = [
            "params=sql".to_string(),
            "timeout=30s".to_string(),
            "run with LANG=C".to_string(),
        ];
        let (fields, description) = split_fields(&wire);
        assert_eq!(fields.get("params"), Some(&"sql"));
        assert_eq!(fields.len(), 2, "the trailing text is not a field");
        assert_eq!(description, "run with LANG=C");
    }

    /// Where each operation is declared earns a column when the rows disagree, and only then — one
    /// project whose whole set comes from one file gets the same table it always had, and
    /// `sbx task show <name>` says it either way.
    #[test]
    fn the_listing_names_where_an_operation_is_declared_only_when_the_rows_disagree() {
        let same = list_table(
            &[
                row("a", &["params=", "timeout=30s", "declared-in=project", ""]),
                row("b", &["params=", "timeout=30s", "declared-in=project", ""]),
            ],
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(
            same.headers,
            vec!["NAME", "PARAMS", "TIMEOUT"],
            "one origin on every line says nothing a reader did not already know"
        );

        let mixed = list_table(
            &[
                row("a", &["params=", "timeout=30s", "declared-in=project", ""]),
                row(
                    "b",
                    &["params=", "timeout=30s", "declared-in=bundle:psql", ""],
                ),
                row(
                    "c",
                    &["params=", "timeout=30s", "declared-in=app:agent", ""],
                ),
            ],
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(
            mixed.headers,
            vec!["NAME", "PARAMS", "TIMEOUT", "DECLARED IN"]
        );
        assert_eq!(mixed.rows[0], vec!["a", "-", "30s", "project"]);
        assert_eq!(mixed.rows[1], vec!["b", "-", "30s", "bundle:psql"]);
        assert_eq!(mixed.rows[2], vec!["c", "-", "30s", "app:agent"]);
    }

    /// What `spawn` refused is told on the terminal by name, each caller beside its target, and a
    /// report that leaves some out says that there were others.
    #[test]
    fn a_result_told_on_the_terminal_names_what_was_refused() {
        let ran = crate::testutil::run_alone(concat!(module_path!(), "::two_results_are_told"));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        let told: Vec<&str> = ran.stderr.lines().map(str::trim).collect();
        let said = |line: &str| told.iter().filter(|told| **told == line).count();
        assert_eq!(said("/bin/psql  ->  /bin/sh"), 2, "{}", ran.stderr);
        assert_eq!(said("/bin/base64"), 2, "{}", ran.stderr);
        let others = sandbox::task_control::refused_more();
        assert_eq!(said(&others), 1, "by one of the two: {}", ran.stderr);
    }

    /// The body of [`a_result_told_on_the_terminal_names_what_was_refused`]: a report writes on the
    /// standard error of the process.
    #[test]
    #[ignore = "run alone by `a_result_told_on_the_terminal_names_what_was_refused`"]
    fn two_results_are_told() {
        crate::testutil::when_run_alone(|_| {
            let refusal = |caller: &str, target: &str| crate::sandbox::proc_enforce::Refusal {
                caller: caller.to_string(),
                target: target.to_string(),
            };
            for more in [false, true] {
                let result = client::RunResult {
                    refused: crate::sandbox::proc_enforce::Refused {
                        named: vec![refusal("/bin/psql", "/bin/sh"), refusal("", "/bin/base64")],
                        more,
                    },
                    ..Default::default()
                };
                let _ = render_result("run", Some("dump"), &result, false);
            }
            Ok(())
        });
    }

    /// A ran invocation as a document: the streams inside it, and everything the prose path would
    /// have said on stderr as a field beside them.
    #[test]
    fn a_json_result_carries_the_streams_and_every_prose_warning_as_a_field() {
        let result = client::RunResult {
            id: 7,
            exit: 3,
            stdout: Some(b"id\n1\n".to_vec()),
            stderr: Some(b"caf\xe9".to_vec()),
            redacted: 2,
            truncated: true,
            timed_out: true,
            stopped: false,
            elapsed_ms: 412,
            nonce: Some("a91f3c".to_string()),
            error: None,
            refused: crate::sandbox::proc_enforce::Refused {
                named: vec![crate::sandbox::proc_enforce::Refusal {
                    caller: "/nix/store/x/bin/bash".to_string(),
                    target: "/nix/store/x/bin/curl".to_string(),
                }],
                more: true,
            },
            output: Some(("/opt/sbx/task-out/dump".to_string(), 4096)),
        };
        let doc: serde_json::Value = serde_json::from_str(
            &serde_json::to_string(&run_view(Some("dump"), &result)).expect("encode"),
        )
        .expect("decode");
        assert_eq!(doc["task"], "dump");
        assert_eq!(doc["id"], 7);
        assert_eq!(doc["exit"], 3);
        assert_eq!(doc["stdout"], "id\n1\n");
        assert_eq!(
            doc["stderr"], "caf\u{fffd}",
            "a JSON string holds text alone"
        );
        assert_eq!(doc["elapsed_ms"], 412);
        assert_eq!(doc["redacted"], 2);
        assert_eq!(doc["nonce"], "a91f3c");
        assert_eq!(doc["timed_out"], true);
        assert_eq!(doc["truncated"], true);
        assert_eq!(doc["stopped"], false);
        // Two fields, not one rendered line: a reader parsing this is deciding which node the
        // target belongs under, and that is what `caller` answers.
        assert_eq!(doc["refused"][0]["target"], "/nix/store/x/bin/curl");
        assert_eq!(doc["refused"][0]["caller"], "/nix/store/x/bin/bash");
        assert_eq!(doc["refused_more"], true);
        assert_eq!(doc["output"]["path"], "/opt/sbx/task-out/dump");
        assert_eq!(doc["output"]["bytes"], 4096);
        assert!(doc["error"].is_null());
    }

    /// A detached start is its own document, carrying what exists at that point and nothing more.
    ///
    /// The absent fields are the assertion. Reusing the result document would print `"exit": 0` and
    /// `"elapsed_ms": 0` for a command that has not run — answers to questions nobody asked, and
    /// the first one reads as success.
    #[test]
    fn a_detached_start_reports_its_id_and_claims_no_result() {
        let doc: serde_json::Value = serde_json::from_str(
            &serde_json::to_string(&DetachView {
                task: "nightly-dump",
                id: Some(7),
                detached: true,
                error: None,
            })
            .expect("encode"),
        )
        .expect("decode");
        assert_eq!(doc["task"], "nightly-dump");
        assert_eq!(doc["id"], 7);
        assert_eq!(doc["detached"], true);
        assert!(doc["error"].is_null());
        assert!(
            doc.get("exit").is_none() && doc.get("stdout").is_none(),
            "nothing has run, so there is no exit code and no output to report: {doc}"
        );
    }

    /// A refusal is a document too, and it says plainly that nothing started — `detached` is false
    /// beside the reason, so a reader that only checks that field is not misled.
    #[test]
    fn a_refused_detach_says_nothing_started() {
        let doc: serde_json::Value = serde_json::from_str(
            &serde_json::to_string(&DetachView {
                task: "nightly-dump",
                id: None,
                detached: false,
                error: Some("this session's task quota is exhausted"),
            })
            .expect("encode"),
        )
        .expect("decode");
        assert!(doc["id"].is_null());
        assert_eq!(doc["detached"], false);
        assert_eq!(doc["error"], "this session's task quota is exhausted");
    }

    /// A withheld stream is `null` and a stream that ran and printed nothing is `""` — the whole
    /// reason the field is nullable rather than always a string.
    #[test]
    fn a_withheld_stream_is_null_and_an_empty_one_is_a_string() {
        let result = client::RunResult {
            stdout: None,
            stderr: Some(Vec::new()),
            ..Default::default()
        };
        let doc = serde_json::to_value(run_view(Some("quiet"), &result)).expect("encode");
        assert!(doc["stdout"].is_null(), "hidden is not the same as empty");
        assert_eq!(doc["stderr"], "");
    }

    /// A refusal is a document too: `error` says why, `exit` is null because nothing ran, and the
    /// pre-admission id (a zero on the wire) is null because no invocation stands behind it.
    #[test]
    fn a_refusal_is_a_document_with_a_null_exit_and_no_invocation() {
        let result = client::RunResult {
            id: 0,
            error: Some("the session's invocation quota is exhausted".to_string()),
            ..Default::default()
        };
        let doc = serde_json::to_value(run_view(Some("dump"), &result)).expect("encode");
        assert_eq!(doc["error"], "the session's invocation quota is exhausted");
        assert!(
            doc["exit"].is_null(),
            "nothing ran, so there is no exit code"
        );
        assert!(doc["id"].is_null());

        // An id drawn *after* admission is a real invocation, and survives a refusal that names it.
        let admitted = client::RunResult {
            id: 4,
            error: Some("`sql` does not satisfy its declared bound".to_string()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(run_view(Some("q"), &admitted)).expect("encode")["id"],
            4
        );
    }

    /// An invocation id is per session, so `task show <id>` must not answer from whichever plane
    /// replied first.
    ///
    /// Ids are drawn from a per-process counter and every session starts at 1, so the same number
    /// names a different run in each. Taking the first answer — the lowest pid, since the planes
    /// come sorted — would show the reader another project's operation, exit code and elapsed time
    /// under the id they asked about. An operation *name* carries no such collision: it means the
    /// same thing wherever it is declared, and reading across sessions is what this verb is for, so
    /// only the id is refused.
    #[test]
    fn an_invocation_id_that_several_sessions_answer_is_refused_rather_than_guessed() {
        assert!(ambiguous_across_sessions("7", 2));
        // One answer is not a choice, and no answer is the miss.
        assert!(!ambiguous_across_sessions("7", 1));
        assert!(!ambiguous_across_sessions("7", 0));
        // A name declared in several sessions still reads across them, the others named in a note.
        assert!(!ambiguous_across_sessions("nightly-dump", 2));
        // A number is an id whatever it is: no operation is named by one.
        assert!(ambiguous_across_sessions("42", 3));
    }
}

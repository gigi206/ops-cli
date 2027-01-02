//! The sessions of this machine, and what each of them waits for a person to decide.
//!
//! What a session has parked is chosen from inside its cage, so an answer reaches only what the
//! page showed. Each request or program is answered by the id it was listed under, which its
//! session gives once, in the session it was listed for; the forms that answer whatever is parked
//! by then are not used here. What an answer has the session remember is read from what that id
//! holds, and names that destination or that program alone; so is the rule offered with it for the
//! launches to come ([`always`]).

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::always::{self, Asked, Launches};
use super::api::{Answer, shown};
use super::http::Response;
use crate::allowlist::Slot;
use crate::cli::net::group_pending;
use crate::cli::session::{STOP_DEFAULT_DELAY, age_seconds};
use crate::config::manage::admit_egress_rule;
use crate::proc_policy;
use crate::sandbox::given::{Held, LetGo};
use crate::sandbox::proc_control::{self, proc_control_socket};
use crate::sandbox::proc_enforce::ASK_TIMEOUT;
use crate::sandbox::proclearn::rule_naming;
use crate::sandbox::{self, ProcGranularity, control, task_control};
use crate::session::{Registry, Session, StopOutcome};
use crate::{diag, observe};

/// How long a session is given to say what it holds. The page asks every few seconds, and a
/// session that is stopped or stuck must hold neither the answer of the others for long, nor what
/// is known of it without asking it.
pub(super) const SAYS_WITHIN: Duration = Duration::from_secs(1);

/// The most open connections of a session that are listed. The page asks for them every second, and
/// what a session opens is chosen from inside its cage.
const OPEN_MAX: usize = 200;

/// The most processes of a session that are listed, for the same reason.
const PROCESSES_MAX: usize = 500;

/// Why a session did not answer, for a person: the system reports a wait that ran out as a resource
/// that is unavailable.
pub(super) fn silence(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "no answer in time".into(),
        _ => diag::visible(&e.to_string()),
    }
}

/// The session a call is about: its pid, and the start time that tells it from a later process
/// given the same pid.
#[derive(Deserialize)]
pub(super) struct OnSession {
    pub(super) pid: u32,
    start: String,
}

impl OnSession {
    /// The live session this names, or `None` when it has ended.
    pub(super) fn find(&self, data_dir: &Path) -> Result<Option<Session>, Response> {
        Ok(self.among(&live_sessions(data_dir)?).cloned())
    }

    /// The start time, which is also what the files a session leaves behind are named for.
    pub(super) fn ticks(&self) -> Result<u64, Response> {
        let unread = |_| Response::refusal(400, "a session is named by its pid and start time");
        self.start.parse().map_err(unread)
    }

    /// The one of `live` this names.
    fn among<'a>(&self, live: &'a [Session]) -> Option<&'a Session> {
        live.iter()
            .find(|s| s.pid == self.pid && s.start_ticks.to_string() == self.start)
    }

    /// [`Self::find`], for a call that has nothing to say about a session that has ended.
    pub(super) fn found(&self, data_dir: &Path) -> Result<Session, Response> {
        self.find(data_dir)?
            .ok_or_else(|| Response::refusal(409, "this session has ended"))
    }
}

/// The sessions registered under `data_dir` whose process is alive.
pub(super) fn live_sessions(data_dir: &Path) -> Result<Vec<Session>, Response> {
    crate::asked_sessions(data_dir).map_err(|why| Response::refusal(500, &why))
}

/// What `ask` gets from each of `asks`, in their order, all of them asked at once: a session that is
/// stopped or stuck answers nothing, and is waited for once however many of them there are. An
/// error is a question that could not be asked.
pub(super) fn at_once<T: Send, R: Send>(
    asks: impl IntoIterator<Item = T>,
    ask: impl Fn(T) -> R + Sync,
) -> Vec<io::Result<R>> {
    let ask = &ask;
    std::thread::scope(|scope| {
        let asked: Vec<_> = asks
            .into_iter()
            .map(|of| std::thread::Builder::new().spawn_scoped(scope, move || ask(of)))
            .collect();
        asked
            .into_iter()
            .map(|asking| {
                asking?
                    .join()
                    .map_err(|_| io::Error::other("its answer could not be read"))
            })
            .collect()
    })
}

/// What one session said it has parked.
enum Said {
    Requests(control::SessionPending),
    Programs(Vec<proc_control::ParkedView>),
}

/// What runs now, and what waits, under `data_dir` or, with none, nowhere. A session that was reached
/// and did not say what it has parked is named in `unread`, so that the page never takes it for one
/// with nothing parked.
pub(super) fn now(data_dir: Option<&Path>) -> Answer {
    let Some(data_dir) = data_dir else {
        return Ok(json!({ "sessions": [], "requests": [], "programs": [], "unread": [] }));
    };
    let sessions = live_sessions(data_dir)?;
    // A session can hold requests with no record of it, and is then found by its socket alone.
    let holding = control::session_pids(data_dir);
    let asks: Vec<(u32, Option<&Session>)> = holding
        .into_iter()
        .map(|pid| (pid, None))
        .chain(sessions.iter().map(|s| (s.pid, Some(s))))
        .collect();
    let said = at_once(&asks, |(pid, session)| match session {
        None => {
            let socket = control::control_socket(data_dir, *pid);
            control::session_pending(*pid, &socket, SAYS_WITHIN).map(Said::Requests)
        }
        Some(_) => {
            let socket = proc_control_socket(data_dir, *pid);
            proc_control::read_pending_within(&socket, SAYS_WITHIN).map(Said::Programs)
        }
    });
    let mut unread = BTreeMap::new();
    let (mut requests, mut programs) = (Vec::new(), Vec::new());
    for ((pid, session), said) in asks.iter().zip(said) {
        match (said.flatten(), session) {
            (Ok(Said::Requests(held)), _) => {
                requests.extend(group_pending(&held.rows).iter().map(|group| {
                    json!({
                        "session": pid,
                        "id": control::format_id(*pid, group.seq, held.incarnation),
                        "host": diag::visible(&group.request.host),
                        "port": group.request.port,
                        "method": group.request.method.as_deref().map(diag::visible),
                        "path": diag::visible(&group.request.path),
                        "count": group.count,
                        "gave_up": group.gave_up,
                        "waiting": group.waiting_secs,
                    })
                }));
            }
            (Ok(Said::Programs(rows)), session) => programs.extend(rows.iter().map(|row| {
                json!({
                    "session": pid,
                    "start": session.map(|s| s.start_ticks.to_string()),
                    // Text: the kernel gives ids past what a number of the page can hold.
                    "id": row.id.to_string(),
                    "path": diag::visible(&row.path),
                    "left": ASK_TIMEOUT.as_secs().saturating_sub(row.waiting_secs),
                    "rules": {
                        "path": rule_for(&row.path, ProcGranularity::Path).ok(),
                        "name": rule_for(&row.path, ProcGranularity::Name).ok(),
                    },
                })
            })),
            // No program is ever parked there: the session decides none, or has ended.
            (Err(e), Some(_)) if proc_control::decides_nothing(&e) => {}
            (Err(e), None) if control::session_gone(&e) => {}
            (Err(e), _) => {
                unread.insert(*pid, silence(&e));
            }
        }
    }
    Ok(json!({
        "sessions": sessions.iter().map(|s| session_json(data_dir, s)).collect::<Vec<_>>(),
        "requests": requests,
        "programs": programs,
        "unread": unread
            .iter()
            .map(|(pid, why)| json!({ "session": pid, "why": why }))
            .collect::<Vec<_>>(),
    }))
}

/// A session as the page lists it, under the name `sbx session ls` gives it.
fn session_json(data_dir: &Path, s: &Session) -> Json {
    json!({
        "pid": s.pid,
        "start": s.start_ticks.to_string(),
        "name": sandbox::cage_name(s.app(), &s.project),
        "app": s.app(),
        "kind": s.kind.as_str(),
        "detached": s.detached,
        // A launch stands that socket up for the tasks it declares, and for nothing else.
        "tasks": task_control::log_socket(data_dir, s.pid).exists(),
        "age": age_seconds(s),
        "project": shown(&s.project),
    })
}

/// The rule that has a session decide by itself the program it listed as `listed`, or why none
/// does. A script or a loader whose own program is what waits is listed with that program behind
/// it, and a name cut or cleaned on its way here is not the file's: the first holds a space, and so
/// does whatever a character was taken out of.
pub(super) fn rule_for(listed: &str, width: ProcGranularity) -> Result<&str, String> {
    let whole = listed.chars().count() < sandbox::SANITIZED_CHARS;
    if !listed.starts_with('/') || listed.contains(char::is_whitespace) || !whole {
        return Err("it is not listed as one program".into());
    }
    rule_naming(listed, width)
}

/// What a session is running, and the rules it was given since it started.
pub(super) fn inside(data_dir: &Path, args: &OnSession) -> Answer {
    let session = args.found(data_dir)?;
    let table = observe::read_proc_table();
    let tree = observe::build_tree(&table, session.pid);
    // The launch around the command is told apart, never left out: part of what tells it is chosen
    // by the processes themselves.
    let own = observe::own(&table, session.pid, |pid| {
        observe::runs_the_file_of(pid, session.pid)
    });
    let lines = tree.as_ref().map(observe::lines).unwrap_or_default();
    let processes: Vec<Json> = lines
        .iter()
        .take(PROCESSES_MAX)
        .map(|line| {
            json!({
                "depth": line.depth, "pid": line.pid, "command": diag::visible(&line.command),
                "own": own.contains(&line.pid),
            })
        })
        .collect();
    // `left`, in seconds, comes with a rule given for a time alone. The rule is as its session holds
    // it, to be named by when it is taken back; the page writes out what it must not be read raw.
    let rule = |about: &str, verdict: &str, rule: &str, left: Option<u64>| {
        let mut row = json!({ "about": about, "verdict": verdict, "rule": rule });
        if let Some(left) = left {
            row["left"] = left.into();
        }
        row
    };
    let mut rules = Vec::new();
    let mut unread = Vec::new();
    let mut missing = |e: io::Error| {
        if !proc_control::decides_nothing(&e) {
            unread.push(silence(&e));
        }
    };
    let network = control::query_manual_within(data_dir, session.pid, SAYS_WITHIN);
    let programs = proc_control::read_overlay_rules_within(
        &proc_control_socket(data_dir, session.pid),
        SAYS_WITHIN,
    );
    // One that filters no network, or decides of no program, has nothing to be given a rule in.
    let takes = json!({ "network": network.is_ok(), "programs": programs.is_ok() });
    // One that did not say its rules in time is not waited for a second time.
    let mut open = None;
    if network.is_ok() {
        let socket = control::control_socket(data_dir, session.pid);
        match control::read_flows_within(&socket, SAYS_WITHIN) {
            Ok(flows) => open = Some(flows),
            Err(e) => missing(e),
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis());
    let connection = |flow: &control::FlowSnapshot| {
        json!({
            "host": diag::visible(&flow.host),
            "port": flow.port,
            "proto": flow.proto.as_str(),
            "seconds": (now.saturating_sub(flow.start_epoch_ms) / 1000) as u64,
            "up": flow.up,
            "down": flow.down,
        })
    };
    // None at all is not the same as none that is known.
    let connections: Option<Vec<Json>> = open
        .as_ref()
        .map(|flows| flows.iter().take(OPEN_MAX).map(connection).collect());
    match network {
        Ok(held) => rules.extend(held.iter().map(|row| {
            let verdict = match row.kind {
                control::ManualKind::Allow => "allow",
                control::ManualKind::Deny => "deny",
                control::ManualKind::Mute => "mute",
            };
            rule("network", verdict, &row.rule, row.left)
        })),
        Err(e) => missing(e),
    }
    match programs {
        Ok(held) => rules.extend(
            held.iter()
                .map(|row| rule("programs", row.verdict, &row.rule, row.left)),
        ),
        Err(e) => missing(e),
    }
    Ok(json!({
        "processes": processes,
        // The ones too deep to be placed among them.
        "more": lines.len().saturating_sub(PROCESSES_MAX) + tree.map_or(0, |tree| tree.deeper),
        "open": connections,
        "unlisted": open.map_or(0, |flows| flows.len().saturating_sub(OPEN_MAX)),
        "rules": rules,
        "takes": takes,
        "unread": unread,
    }))
}

/// A rule for a running session, which decides from then on and goes when the session does, or when
/// its time is over.
#[derive(Deserialize)]
pub(super) struct Given {
    #[serde(flatten)]
    of: OfSession,
    /// How long the session holds it, or until it ends.
    #[serde(default)]
    seconds: Option<u64>,
}

/// A rule of one running session.
#[derive(Deserialize)]
pub(super) struct OfSession {
    #[serde(flatten)]
    session: OnSession,
    about: About,
    verdict: Does,
    rule: String,
}

/// How long a session holds what it is asked to for `seconds`, or until it ends for none.
fn held_for(seconds: Option<u64>) -> Result<Held, Response> {
    let held = seconds.map_or(Some(Held::Session), Held::for_secs);
    held.ok_or_else(|| {
        let why = "a session holds a rule for a second at least, and for a year at most";
        Response::refusal(422, why)
    })
}

/// What a rule decides of.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum About {
    Network,
    Programs,
}

/// What a rule does to what it names.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Does {
    Allow,
    Deny,
    /// Leaves a refused address out of the log.
    Mute,
}

impl Does {
    /// The list a rule of what filters the network is in.
    fn listed(self) -> control::ManualKind {
        match self {
            Does::Allow => control::ManualKind::Allow,
            Does::Deny => control::ManualKind::Deny,
            Does::Mute => control::ManualKind::Mute,
        }
    }

    /// What a rule about a program does, or the refusal of one that leaves it out of a log.
    fn of_a_program(self) -> Result<proc_policy::Verdict, Response> {
        match self {
            Does::Allow => Ok(proc_policy::Verdict::Allow),
            Does::Deny => Ok(proc_policy::Verdict::Deny),
            Does::Mute => {
                let why = "a program is allowed or refused, and always logged";
                Err(Response::refusal(422, why))
            }
        }
    }
}

/// What a session that did not say it took, or let go of, a rule leaves unknown.
fn unsaid(e: &io::Error) -> Response {
    let why = silence(e);
    let why = format!("its session did not answer ({why}), so whether it holds it is not known");
    Response::refusal(500, &why)
}

/// Take back a rule a running session was given, as `sbx net` and `sbx proc` do it with `--session`.
/// The rule is named as [`inside`] lists it.
pub(super) fn forget(data_dir: &Path, args: &OfSession) -> Answer {
    if args.rule.trim().is_empty() {
        return Err(Response::refusal(422, "no rule is named"));
    }
    let pid = args.session.found(data_dir)?.pid;
    let said = match args.about {
        About::Network => {
            control::retract_rule(data_dir, pid, args.verdict.listed(), args.rule.trim())
        }
        About::Programs => {
            let verdict = args.verdict.of_a_program()?;
            let socket = proc_control_socket(data_dir, pid);
            proc_control::retract_proc_rule(&socket, verdict, args.rule.trim())
        }
    };
    match said {
        Ok(LetGo::Done) => Ok(json!({ "note": null })),
        Ok(LetGo::NotHeld) => Ok(json!({ "note": "The session was not holding it any more." })),
        Ok(LetGo::Unconfirmed) => Err(Response::refusal(
            500,
            "what filters its network did not confirm it, so the session still holds it",
        )),
        Ok(LetGo::Refused) => Err(Response::refusal(
            422,
            "its session refused: it may run an older sbx, whose rules go with it alone",
        )),
        Err(e) if control::session_gone(&e) => Err(Response::refusal(
            409,
            "the session holds no rule: it is ending, or decides nothing",
        )),
        Err(e) => Err(unsaid(&e)),
    }
}

/// Give a running session a rule, as `sbx net` and `sbx proc` do it with `--session`.
pub(super) fn give(data_dir: &Path, args: &Given) -> Answer {
    let unfit = |why: String| Response::refusal(422, &why);
    let OfSession {
        session,
        about,
        verdict: does,
        rule,
    } = &args.of;
    let rule = rule.trim();
    let held = held_for(args.seconds)?;
    let refused = || {
        let why = "its session refused this rule, which is not in force there";
        unfit(match held {
            Held::Session => why.into(),
            Held::For(_) => format!("{why}: it may run an older sbx, which holds none for a time"),
        })
    };
    let mut note = None;
    let already = "The session already holds it until it ends, so the time changes nothing.";
    match about {
        About::Network => {
            let slot = match does {
                Does::Allow => Slot::Allow,
                Does::Deny => Slot::Deny,
                Does::Mute => Slot::Mute,
            };
            admit_egress_rule(rule, slot).map_err(unfit)?;
            if matches!((does, held), (Does::Mute, Held::For(_))) {
                let why = "a session leaves an address out of its log until it ends";
                return Err(unfit(why.into()));
            }
            if rule.starts_with('@') {
                let why = "a group is read from the settings when a session starts: give the rules \
                           it holds one by one";
                return Err(unfit(why.into()));
            }
            let pid = session.found(data_dir)?.pid;
            let load = |verdict| control::inject_rule(data_dir, pid, verdict, rule, held);
            let given = match does {
                Does::Allow => load(control::Verdict::Allow),
                Does::Deny => load(control::Verdict::Deny),
                Does::Mute => control::inject_mute(data_dir, pid, rule),
            };
            match given {
                Ok(control::InjectOutcome::Loaded) => {}
                Ok(control::InjectOutcome::Kept) => note = Some(already),
                Ok(control::InjectOutcome::Unconfirmed) => {
                    note = Some(
                        "The session kept it, and what filters its network did not confirm that it \
                         applies it.",
                    );
                }
                Ok(control::InjectOutcome::Refused) => return Err(refused()),
                Err(e) if control::session_gone(&e) => {
                    let why =
                        "nothing filters the network of this session, so no rule decides there";
                    return Err(Response::refusal(409, why));
                }
                Err(e) => return Err(unsaid(&e)),
            }
        }
        About::Programs => {
            let verdict = does.of_a_program()?;
            proc_policy::validate_rule(rule).map_err(unfit)?;
            let pid = session.found(data_dir)?.pid;
            let socket = proc_control_socket(data_dir, pid);
            let nothing = || {
                let why = "this session decides of no program, so no rule applies there";
                Response::refusal(409, why)
            };
            match proc_control::inject_proc_rule(&socket, verdict, rule, held) {
                Ok(proc_control::InjectOutcome::Loaded) => {}
                Ok(proc_control::InjectOutcome::Kept) => note = Some(already),
                Ok(proc_control::InjectOutcome::Inert) => {
                    let why = "this session runs every program it does not refuse, so there is \
                               nothing to allow: a refusal alone changes what it does";
                    return Err(Response::refusal(409, why));
                }
                Ok(proc_control::InjectOutcome::Refused) => return Err(refused()),
                Ok(proc_control::InjectOutcome::NotEnforcing) => return Err(nothing()),
                Err(e) if control::session_gone(&e) => return Err(nothing()),
                Err(e) => return Err(unsaid(&e)),
            }
        }
    }
    Ok(json!({ "note": note }))
}

/// Stop a session as `sbx session stop` does, and say how it ended.
pub(super) fn stop(data_dir: &Path, args: &OnSession) -> Answer {
    let session = args.found(data_dir)?;
    match sandbox::end_session(&Registry::at(data_dir), &session, STOP_DEFAULT_DELAY) {
        StopOutcome::Terminated => Ok(json!({ "ended": "stopped" })),
        StopOutcome::Killed => Ok(json!({ "ended": "killed" })),
        StopOutcome::AlreadyGone => Ok(json!({ "ended": "gone" })),
        StopOutcome::StillRunning => Err(outlived()),
        StopOutcome::NotSignalled(errno) => Err(unsignalled(errno)),
    }
}

/// The answer about a process SIGKILL did not end in the time a stop gives it.
pub(super) fn outlived() -> Response {
    Response::refusal(
        500,
        "SIGKILL was sent and it had not ended yet: it may still be running",
    )
}

/// The answer about a process that no signal could be sent to.
pub(super) fn unsignalled(errno: i32) -> Response {
    let e = io::Error::from_raw_os_error(errno);
    let why = format!("it could not be signalled ({e}), and may still be running");
    Response::refusal(500, &why)
}

/// One thing the page showed as parked, and what its answer is to be remembered as.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Parked {
    /// A network request, by the id `sbx net pending` lists it under.
    Request {
        id: String,
        /// Whether the session decides its destination the same way from now on.
        #[serde(default)]
        remember: bool,
        /// How long it does, or until it ends.
        #[serde(default)]
        seconds: Option<u64>,
    },
    /// A program, by its session and the id the kernel gave its start.
    Program {
        #[serde(flatten)]
        session: OnSession,
        id: String,
        /// Whether the session decides its file (`path`), or every program of its name (`name`),
        /// the same way from now on.
        remember: Option<String>,
        /// How long it does, or until it ends.
        #[serde(default)]
        seconds: Option<u64>,
    },
}

/// The answer to some of what the page showed.
#[derive(Deserialize)]
pub(super) struct Decision {
    allow: bool,
    parked: Vec<Parked>,
    /// Whether the page offers the rule that has later launches answer the same way. What is
    /// parked is then one destination, or one program.
    #[serde(default)]
    always: bool,
}

/// What came of answering one thing: how many it released, whether its session holds the answer,
/// and what a person must know besides.
#[derive(Default)]
struct Outcome {
    answered: usize,
    held: bool,
    /// Why nothing was answered.
    why: Option<String>,
    /// How its session holds the answer, when that is not as it was asked to.
    note: Option<&'static str>,
    /// Whether its session was given the time to answer and did not.
    silent: bool,
}

impl Outcome {
    /// Answered by a session `asked` to hold the answer, which it holds as `now` says.
    fn answered(answered: usize, asked: Option<Held>, now: Option<Held>) -> Self {
        let note = match (asked, now) {
            (Some(Held::For(_)), Some(Held::Session)) => Some(
                "its session already answers this way until it ends, so the time changes nothing",
            ),
            (Some(Held::For(_)), None) => Some(
                "its session runs an older sbx, which holds no answer for a time, so this was \
                 answered once: the next one asks again",
            ),
            _ => None,
        };
        Outcome {
            answered,
            note,
            ..Outcome::default()
        }
    }

    fn not(why: impl Into<String>) -> Self {
        Outcome {
            why: Some(why.into()),
            ..Outcome::default()
        }
    }

    /// Nothing is known of it, for the `e` its session gave in place of an answer.
    fn after(e: &io::Error, why: String) -> Self {
        Outcome {
            silent: matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            ..Outcome::not(why)
        }
    }

    /// Nothing was waiting any more, and the session decides `what` by itself all the same.
    fn late(what: &str, held: Held) -> Self {
        let time = held.secs().map_or("from now on".to_string(), |secs| {
            format!("for {}", crate::format_age(secs))
        });
        Outcome {
            held: true,
            ..Outcome::not(format!(
                "it was no longer waiting; its session decides that {what} this way {time}"
            ))
        }
    }
}

const GONE: &str = "it is no longer waiting: it was answered elsewhere, ran out of time, or what \
                    asked is gone";
const ENDED: &str = "its session has ended";
const NOT_SENT: &str = "it was not answered: its session did not answer about the one before";

/// A session reached that did not answer in full may have acted on what it was sent.
fn unsure(e: &io::Error) -> Outcome {
    let why = format!(
        "its session did not answer in full ({}), so whether it was answered is not known",
        silence(e)
    );
    Outcome::after(e, why)
}

/// One thing to answer, once what names it was read.
enum Named<'a> {
    Request {
        pid: u32,
        seq: u64,
        incarnation: Option<u64>,
        remember: Option<Held>,
    },
    Program {
        session: &'a OnSession,
        id: u64,
        remember: Option<(ProcGranularity, Held)>,
    },
}

impl<'a> Named<'a> {
    fn read(parked: &'a Parked) -> Result<Self, Response> {
        match parked {
            Parked::Request {
                id,
                remember,
                seconds,
            } => {
                let (pid, seq, incarnation) = control::parse_id(id).ok_or_else(|| not_an_id(id))?;
                Ok(Named::Request {
                    pid,
                    seq,
                    incarnation,
                    remember: remember.then(|| held_for(*seconds)).transpose()?,
                })
            }
            Parked::Program {
                session,
                id,
                remember,
                seconds,
            } => {
                let read = |width: &str| {
                    let width = ProcGranularity::parse(width);
                    let width = width.map_err(|why| Response::refusal(400, &why))?;
                    Ok((width, held_for(*seconds)?))
                };
                Ok(Named::Program {
                    session,
                    id: id.parse().map_err(|_| not_an_id(id))?,
                    remember: remember.as_deref().map(read).transpose()?,
                })
            }
        }
    }

    /// What holds it: a session answers about its requests and about its programs apart.
    fn holder(&self) -> (u32, bool) {
        match self {
            Named::Request { pid, .. } => (*pid, false),
            Named::Program { session, .. } => (session.pid, true),
        }
    }
}

/// Answer what `args` names, each on its own, and say what came of each in the same order. The rule
/// for later launches comes with it, once something was answered: what waits is not kept waiting
/// for a person to read it.
pub(super) fn answer(data_dir: &Path, args: &Decision) -> Answer {
    let parked: Vec<Named> = args
        .parked
        .iter()
        .map(Named::read)
        .collect::<Result<_, _>>()?;
    let live = live_sessions(data_dir)?;
    // Read first: what is answered is no longer listed.
    let asked = args.always.then(|| asked(data_dir, &args.parked));
    let outcomes = answer_each(data_dir, &live, &parked, args.allow);
    let rule = asked
        .filter(|_| outcomes.iter().any(|of| of.answered > 0 || of.held))
        .map(|asked| match asked {
            Ok((session, asked)) => {
                always::plan(&Launches::asking_like(&session), args.allow, &asked)
            }
            Err(why) => always::none(&why),
        });
    let outcomes: Vec<Json> = outcomes
        .iter()
        .map(|of| {
            let why = of.why.as_deref().map(diag::visible);
            json!({ "answered": of.answered, "why": why, "note": of.note })
        })
        .collect();
    Ok(json!({ "outcomes": outcomes, "rule": rule }))
}

/// What came of each of `parked`, in order. The sessions are answered at once, and what one of them
/// holds in turn, up to the first thing it does not answer about: it would keep the person waiting
/// for each of the others too.
fn answer_each(data_dir: &Path, live: &[Session], parked: &[Named], allow: bool) -> Vec<Outcome> {
    let mut held: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for (at, of) in parked.iter().enumerate() {
        held.entry(of.holder()).or_default().push(at);
    }
    let answers = at_once(held.values(), |ats| {
        let mut silent = false;
        ats.iter()
            .map(|at| {
                if silent {
                    return Outcome::not(NOT_SENT);
                }
                let outcome = match &parked[*at] {
                    Named::Request {
                        pid,
                        seq,
                        incarnation,
                        remember,
                    } => answer_request(data_dir, (*pid, *seq, *incarnation), allow, *remember),
                    Named::Program { session, .. } if session.among(live).is_none() => {
                        Outcome::not(ENDED)
                    }
                    Named::Program {
                        session,
                        id,
                        remember,
                    } => answer_program(data_dir, session.pid, *id, allow, *remember),
                };
                silent = outcome.silent;
                outcome
            })
            .collect::<Vec<_>>()
    });
    let mut outcomes: Vec<_> = parked.iter().map(|_| Outcome::not(NOT_SENT)).collect();
    for (ats, answered) in held.values().zip(answers) {
        for (at, outcome) in ats.iter().zip(answered.into_iter().flatten()) {
            outcomes[*at] = outcome;
        }
    }
    outcomes
}

/// What `parked` names, as its session lists it, and that session; or why no rule can be made of it.
fn asked(data_dir: &Path, parked: &[Parked]) -> Result<(Session, Asked), String> {
    const SEVERAL: &str = "a rule names one destination or one program";
    match parked {
        [
            Parked::Program {
                session,
                id,
                remember: Some(width),
                ..
            },
        ] => {
            let found = session.found(data_dir).map_err(|_| ENDED)?;
            let id = id.parse().map_err(|_| GONE)?;
            let path = listed_program(&proc_control_socket(data_dir, found.pid), id)
                .map_err(|e| silence(&e))?
                .ok_or(GONE)?;
            let rule = rule_for(&path, ProcGranularity::parse(width)?)?.to_string();
            Ok((found, Asked::Program { path, rule }))
        }
        [Parked::Request { id, .. }, ..] => {
            let (pid, ..) = control::parse_id(id).ok_or(GONE)?;
            let found = live_sessions(data_dir)
                .map_err(|refused| refused.why().unwrap_or_default())?
                .into_iter()
                .find(|session| session.pid == pid)
                .ok_or(ENDED)?;
            let socket = control::control_socket(data_dir, pid);
            let held =
                control::session_pending(pid, &socket, SAYS_WITHIN).map_err(|e| silence(&e))?;
            let mut rows = Vec::new();
            for parked in parked {
                let Parked::Request { id, .. } = parked else {
                    return Err(SEVERAL.into());
                };
                rows.extend(
                    held.rows
                        .iter()
                        .find(|row| *id == control::format_id(held.pid, row.seq, held.incarnation)),
                );
            }
            let first = rows.first().ok_or(GONE)?;
            if rows
                .iter()
                .any(|row| (&row.host, row.port) != (&first.host, first.port))
            {
                return Err(SEVERAL.into());
            }
            let asked = Asked::Requests {
                // What is asked about on any port is a request inside TLS.
                proto: control::Proto::Https,
                host: first.host.clone(),
                port: first.port,
                each: rows
                    .iter()
                    .map(|row| (row.method.clone().unwrap_or_default(), row.path.clone()))
                    .collect(),
            };
            Ok((found, asked))
        }
        _ => Err(SEVERAL.into()),
    }
}

/// Answer a parked request, and with it the identical retries waiting beside it.
fn answer_request(
    data_dir: &Path,
    (pid, seq, incarnation): (u32, u64, Option<u64>),
    allow: bool,
    remember: Option<Held>,
) -> Outcome {
    let verdict = match allow {
        true => control::Verdict::Allow,
        false => control::Verdict::Deny,
    };
    match control::answer_request(data_dir, pid, seq, incarnation, verdict, remember) {
        Ok(control::AnswerOutcome::Answered { count: 0, held, .. }) => held.map_or_else(
            || Outcome::not(GONE),
            |held| Outcome::late("destination", held),
        ),
        Ok(control::AnswerOutcome::Answered { count, held, .. }) => {
            Outcome::answered(count, remember, held)
        }
        Ok(control::AnswerOutcome::NotFound) => Outcome::not(GONE),
        Ok(control::AnswerOutcome::Unconfirmed) => Outcome::not(
            "its session did not confirm that it remembers the answer, so nothing was \
                 answered; try again",
        ),
        Err(e) if control::session_gone(&e) => Outcome::not(ENDED),
        Err(e) => unsure(&e),
    }
}

/// Answer a parked program. What is to be remembered is in force before the program is let go or
/// refused, so that the same one started again meets the rule.
fn answer_program(
    data_dir: &Path,
    pid: u32,
    id: u64,
    allow: bool,
    remember: Option<(ProcGranularity, Held)>,
) -> Outcome {
    let socket = proc_control_socket(data_dir, pid);
    let mut now = None;
    if let Some((width, held)) = remember {
        match remember_program(&socket, id, allow, width, held) {
            Ok(held) => now = Some(held),
            Err(outcome) => return outcome,
        }
    }
    match proc_control::answer_pending(&socket, id, allow) {
        Ok(Some(_)) => Outcome::answered(1, remember.map(|(_, held)| held), now),
        Ok(None) => now.map_or_else(|| Outcome::not(GONE), |held| Outcome::late("program", held)),
        Err(e) if control::session_gone(&e) => Outcome::not(ENDED),
        Err(e) => unsure(&e),
    }
}

/// Have the session behind `socket` decide the program parked as `id` by itself from now on, held as
/// asked, and give how it holds that; or say why nothing was remembered, in which case nothing is
/// answered either.
fn remember_program(
    socket: &Path,
    id: u64,
    allow: bool,
    width: ProcGranularity,
    held: Held,
) -> Result<Held, Outcome> {
    let not_asked = |e: io::Error| match control::session_gone(&e) {
        true => Outcome::not(ENDED),
        false => {
            let why = format!(
                "its session could not be asked to remember it ({}), so nothing was answered",
                silence(&e)
            );
            Outcome::after(&e, why)
        }
    };
    let listed = listed_program(socket, id)
        .map_err(not_asked)?
        .ok_or_else(|| Outcome::not(GONE))?;
    let rule = rule_for(&listed, width).map_err(|why| {
        Outcome::not(format!(
            "no rule names it alone ({why}), so nothing was answered"
        ))
    })?;
    let verdict = match allow {
        true => proc_policy::Verdict::Allow,
        false => proc_policy::Verdict::Deny,
    };
    match proc_control::inject_proc_rule(socket, verdict, rule, held).map_err(not_asked)? {
        proc_control::InjectOutcome::Loaded => Ok(held),
        proc_control::InjectOutcome::Kept => Ok(Held::Session),
        _ => Err(Outcome::not(match held {
            Held::Session => "its session refused to remember it, so nothing was answered",
            Held::For(_) => {
                "its session refused to remember it for a time, which an older sbx does, so nothing \
                 was answered"
            }
        })),
    }
}

/// The program parked as `id` in the session behind `socket`, as it lists it.
fn listed_program(socket: &Path, id: u64) -> io::Result<Option<String>> {
    let rows = proc_control::read_pending_within(socket, SAYS_WITHIN)?;
    let row = rows.into_iter().find(|row| row.id == id);
    Ok(row.map(|row| row.path))
}

/// The refusal of an id no listing gives.
fn not_an_id(id: &str) -> Response {
    Response::refusal(400, &format!("`{id}` is not the id of anything parked"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::api;
    use super::*;
    use crate::proc_policy::ProcMode;
    use crate::sandbox::proc_enforce::{PendingExec, ProcOverlay};
    use crate::session::{Kind, SessionRuntime, read_start_ticks};
    use crate::testutil::TmpDir;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    /// A data directory with one session in it, which is this process: its control sockets are
    /// served by the servers a launch serves them with.
    pub(crate) struct Machine {
        pub(crate) data: TmpDir,
        pub(in crate::web) requests: Arc<control::PendingState>,
        programs: Arc<PendingExec>,
        pub(crate) overlay: Arc<ProcOverlay>,
        /// What the session records of its connections, and of the programs it starts.
        pub(in crate::web) log: Arc<control::LogRing>,
        pub(in crate::web) execs: Arc<proc_control::ExecRing>,
        /// What the session is connected to.
        pub(in crate::web) flows: Arc<control::FlowRegistry>,
    }

    impl Machine {
        pub(crate) fn new() -> Self {
            Self::on(Path::new("/work/shop"))
        }

        /// [`Self::new`], with the session in `project`.
        pub(in crate::web) fn on(project: &Path) -> Self {
            Self::keeping(project, None)
        }

        /// [`Self::on`], with a session that keeps its traffic in `capture` where there is one.
        pub(in crate::web) fn keeping(
            project: &Path,
            capture: Option<Arc<control::CaptureRing>>,
        ) -> Self {
            let machine = Machine {
                data: TmpDir::new(),
                requests: Arc::new(control::PendingState::new()),
                programs: Arc::new(PendingExec::new()),
                overlay: Arc::new(ProcOverlay::new()),
                log: Arc::new(control::LogRing::new(4)),
                execs: Arc::new(proc_control::ExecRing::new(4)),
                flows: Arc::new(control::FlowRegistry::new()),
            };
            let me = registered(machine.data.path(), project);
            let planes = control::Planes {
                state: machine.requests.clone(),
                manual: Arc::new(control::ManualRules::new()),
                log: machine.log.clone(),
                flows: machine.flows.clone(),
                capture,
            };
            let listener = bound(&control::control_socket(machine.data.path(), me.pid));
            std::thread::spawn(move || {
                let _ = control::serve(listener, planes, Arc::new(AtomicBool::new(false)));
            });
            let listener = bound(&proc_control_socket(machine.data.path(), me.pid));
            let (programs, overlay) = (machine.programs.clone(), machine.overlay.clone());
            let ring = machine.execs.clone();
            std::thread::spawn(move || {
                let _ =
                    proc_control::serve_enforced(listener, ring, programs, overlay, ProcMode::Ask);
            });
            machine
        }

        /// Park a request, and give what its answer arrives on.
        pub(in crate::web) fn request(&self, method: &str, path: &str) -> control::Parked {
            self.requests
                .enqueue("api.test", 443, method, path, 16)
                .expect("the queue has room")
        }

        /// Park a program under `id`. Its answer goes nowhere: no process waits for it.
        pub(in crate::web) fn program(&self, id: u64, path: &str) {
            let nobody = std::fs::File::open("/dev/null").unwrap();
            self.programs.park(nobody.as_raw_fd(), id, 1, path);
        }

        pub(in crate::web) fn call(&self, name: &str, args: Json) -> (u16, Json) {
            call(self.data.path(), name, args)
        }

        /// The answer of a call that is let through.
        pub(in crate::web) fn get(&self, name: &str, args: Json) -> Json {
            let (status, answer) = self.call(name, args);
            assert_eq!(status, 200, "{name}: {answer}");
            answer
        }

        /// What came of answering `parked`.
        fn answer(&self, allow: bool, parked: Json) -> Json {
            let args = json!({ "allow": allow, "parked": [parked] });
            self.get("answer", args)["outcomes"][0].clone()
        }

        /// The ids of the programs still parked.
        pub(in crate::web) fn waiting(&self) -> Vec<u64> {
            self.programs.list().iter().map(|(id, ..)| *id).collect()
        }
    }

    /// What the page is answered to the call `name`, about what runs under `data_dir`.
    pub(in crate::web) fn call(data_dir: &Path, name: &str, args: Json) -> (u16, Json) {
        let body = args.to_string();
        let state = api::State::new(Some(data_dir.into()));
        let answer = api::call(name, body.as_bytes(), &state).expect("the call exists");
        let status = answer.status();
        (status, serde_json::from_slice(answer.body()).unwrap())
    }

    /// A text that clears a screen and turns the reading order around, which no session of sbx puts
    /// in an answer: each one cleans what it repeats.
    pub(in crate::web) const TRAP: &str = "a\u{1b}[2J\u{202e}b";

    /// Serve `socket` as a session that cleans nothing. Each question is answered with the text
    /// beside the first of `answers` it starts with.
    pub(in crate::web) fn says(socket: &Path, answers: Vec<(&'static str, String)>) {
        use std::io::{BufRead as _, BufReader, Write as _};
        let listener = bound(socket);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let mut lines = BufReader::new(&client).lines().map_while(Result::ok);
                let Some(question) = lines.next() else {
                    continue;
                };
                // The one question of several lines, the last of which is `run`.
                if question.starts_with("DETACH ") {
                    let _ = lines.find(|line| line == "run");
                }
                let asked = |(verb, _): &&(&str, String)| question.starts_with(verb);
                if let Some((_, answer)) = answers.iter().find(asked) {
                    let _ = (&client).write_all(answer.as_bytes());
                }
            }
        });
    }

    /// Hold that each of `fields` of `told` is [`TRAP`] written out, and that no other text of it
    /// alters the line it is put on but those under `raw`, which the page sends back.
    pub(in crate::web) fn written_out(told: &Json, fields: &[&str], raw: &[&str]) {
        fn altering(told: &Json, raw: &[&str]) -> bool {
            match told {
                Json::String(text) => text.contains(diag::alters_its_line),
                Json::Array(of) => of.iter().any(|one| altering(one, raw)),
                Json::Object(of) => of
                    .iter()
                    .any(|(key, one)| !raw.contains(&key.as_str()) && altering(one, raw)),
                _ => false,
            }
        }
        for field in fields {
            let text = told.pointer(field).and_then(Json::as_str);
            let text = text.unwrap_or_else(|| panic!("no text at {field}: {told}"));
            assert!(text.contains("a\\x1b[2J\\u{202e}b"), "{field}: {text:?}");
        }
        assert!(!altering(told, raw), "{told}");
    }

    /// This process as a session of `project` registered under `data_dir`.
    pub(in crate::web) fn registered(data_dir: &Path, project: &Path) -> Session {
        let runtime = SessionRuntime::GlobalApp("demo".into());
        let me = Session::current(project.to_path_buf(), Kind::Run, runtime).unwrap();
        Registry::at(data_dir).register(&me).unwrap();
        me
    }

    /// A session of the shell registered under `data_dir`, which stands for a launch: it runs its own
    /// file again as a helper would, and `sleep` as a command. All of it goes with this.
    pub(in crate::web) struct Launched(pub(in crate::web) std::process::Child);

    impl Launched {
        pub(in crate::web) fn under(data_dir: &Path, project: &Path) -> Self {
            let helper = "i=0; while [ $i -lt 600 ]; do sleep 0.2; i=$((i+1)); done";
            std::fs::write(data_dir.join("__net-tap"), helper).unwrap();
            Self::running(data_dir, project, "sh __net-tap & sleep 121 & wait")
        }

        /// One that comes to run a process more than is listed.
        pub(in crate::web) fn crowded(data_dir: &Path, project: &Path) -> Self {
            let script = format!("for i in $(seq {PROCESSES_MAX}); do sleep 121 & done; wait");
            Self::running(data_dir, project, &script)
        }

        fn running(data_dir: &Path, project: &Path, script: &str) -> Self {
            let child = Command::new("sh")
                .current_dir(data_dir)
                .args(["-c", script])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap();
            let runtime = SessionRuntime::Project;
            let mut session = Session::current(project.to_path_buf(), Kind::Run, runtime).unwrap();
            session.pid = child.id();
            session.start_ticks = read_start_ticks(child.id()).unwrap();
            let launched = Launched(child);
            Registry::at(data_dir).register(&session).unwrap();
            launched
        }
    }

    impl Drop for Launched {
        fn drop(&mut self) {
            // SAFETY: a signal to the group this process gave the child it holds, not reaped yet.
            unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
            let _ = self.0.wait();
        }
    }

    pub(in crate::web) fn bound(socket: &Path) -> UnixListener {
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        UnixListener::bind(socket).unwrap()
    }

    /// A listed program as the page names it to answer it.
    fn named(listed: &Json, remember: Option<&str>) -> Json {
        json!({
            "kind": "program", "pid": listed["session"], "start": listed["start"],
            "id": listed["id"], "remember": remember,
        })
    }

    #[test]
    fn what_waits_is_listed_under_the_session_it_waits_in() {
        let machine = Machine::new();
        let _parked = [
            machine.request("GET", "/v1"),
            machine.request("GET", "/v1"),
            machine.request("POST", "/v1"),
        ];
        // An id past what a number of the page holds without rounding it.
        machine.program(u64::MAX - 1, "/usr/bin/git");
        let now = machine.get("live", json!({}));
        assert_eq!(now["unread"], json!([]));
        let session = &now["sessions"][0];
        assert_eq!(session["app"], "demo");
        assert_eq!(session["project"], "/work/shop");
        let asked: Vec<_> = now["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["session"] == session["pid"],
                    r["method"].clone(),
                    r["count"].clone(),
                )
            })
            .collect();
        assert_eq!(
            asked,
            [
                (true, json!("GET"), json!(2)),
                (true, json!("POST"), json!(1))
            ]
        );
        let program = &now["programs"][0];
        assert_eq!(program["id"], (u64::MAX - 1).to_string());
        assert_eq!(
            program["rules"],
            json!({ "path": "/usr/bin/git", "name": "git" })
        );
    }

    #[test]
    fn an_answer_leaves_what_was_parked_after_the_page_was_drawn() {
        let machine = Machine::new();
        let shown = machine.request("GET", "/shown");
        machine.program(1, "/usr/bin/git");
        let now = machine.get("live", json!({}));
        let since = machine.request("GET", "/since");
        machine.program(2, "/usr/bin/curl");

        let request = json!({ "kind": "request", "id": now["requests"][0]["id"] });
        assert_eq!(machine.answer(true, request.clone())["answered"], 1);
        assert_eq!(machine.requests.wait(shown, None), control::Verdict::Allow);
        assert_eq!(
            machine.answer(false, named(&now["programs"][0], None))["answered"],
            1
        );

        let left = machine.get("live", json!({}));
        assert_eq!(left["requests"].as_array().unwrap().len(), 1);
        assert_eq!(left["requests"][0]["path"], "/since");
        assert_eq!(machine.waiting(), [2]);
        assert_eq!(machine.overlay.snapshot(), []);
        // What was answered once is not answered again, and says so.
        let again = machine.answer(true, request);
        assert_eq!(
            (&again["answered"], &again["why"]),
            (&json!(0), &json!(GONE))
        );
        drop(since);
    }

    #[test]
    fn an_answer_for_the_session_is_remembered_as_what_was_shown_alone() {
        let machine = Machine::new();
        let _parked = machine.request("GET", "/v1");
        for (id, path) in [(1, "/usr/bin/git"), (2, "/usr/bin/curl")] {
            machine.program(id, path);
        }
        let now = machine.get("live", json!({}));
        let request =
            json!({ "kind": "request", "id": now["requests"][0]["id"], "remember": true });
        assert_eq!(machine.answer(true, request)["answered"], 1);
        assert_eq!(
            machine.answer(true, named(&now["programs"][0], Some("name")))["answered"],
            1
        );
        assert_eq!(
            machine.answer(false, named(&now["programs"][1], Some("path")))["answered"],
            1
        );

        let session = &now["sessions"][0];
        let about = json!({ "pid": session["pid"], "start": session["start"] });
        let detail = machine.get("inside", about);
        assert_eq!(
            detail["rules"],
            json!([
                { "about": "network", "verdict": "allow", "rule": "https://api.test" },
                { "about": "programs", "verdict": "allow", "rule": "git" },
                { "about": "programs", "verdict": "deny", "rule": "/usr/bin/curl" },
            ])
        );
        assert_eq!(detail["processes"][0]["pid"], session["pid"]);
    }

    /// An answer for a time is held for it, and is listed with what is left. One the session holds
    /// until it ends stays so, and the page is told; a time no rule is held for answers nothing.
    #[test]
    fn an_answer_for_a_time_is_held_that_long() {
        let machine = Machine::new();
        let _parked = machine.request("GET", "/v1");
        machine.program(1, "/usr/bin/git");
        let now = machine.get("live", json!({}));
        let request = |seconds: u64| json!({ "kind": "request", "id": now["requests"][0]["id"], "remember": true, "seconds": seconds });
        let git = |seconds: u64| {
            let mut git = named(&now["programs"][0], Some("name"));
            git["seconds"] = seconds.into();
            git
        };
        for parked in [request(0), git(0), request(u64::MAX), git(u64::MAX)] {
            let args = json!({ "allow": true, "parked": [parked] });
            assert_eq!(machine.call("answer", args.clone()).0, 422, "{args}");
        }
        assert_eq!(machine.requests.list().len(), 1);
        assert_eq!(machine.waiting(), [1]);

        let taken = json!({ "answered": 1, "why": null, "note": null });
        assert_eq!(machine.answer(true, request(3600)), taken);
        assert_eq!(machine.answer(false, git(3600)), taken);
        let about =
            json!({ "pid": now["sessions"][0]["pid"], "start": now["sessions"][0]["start"] });
        let rules = machine.get("inside", about.clone())["rules"].clone();
        let row = |at: usize| {
            let left = rules[at]["left"].as_u64().unwrap();
            assert!((3500..=3600).contains(&left), "{rules}");
            (&rules[at]["verdict"], &rules[at]["rule"])
        };
        assert_eq!(row(0), (&json!("allow"), &json!("https://api.test")));
        assert_eq!(row(1), (&json!("deny"), &json!("git")));

        // Held until the session ends, they are given no end.
        let give = |about: &str, verdict: &str, rule: &str, seconds: Option<u64>| {
            let args = json!({
                "pid": now["sessions"][0]["pid"], "start": now["sessions"][0]["start"],
                "about": about, "verdict": verdict, "rule": rule, "seconds": seconds,
            });
            machine.call("give", args)
        };
        for (about, verdict, rule) in [
            ("network", "allow", "api.test"),
            ("programs", "deny", "git"),
        ] {
            assert_eq!(
                give(about, verdict, rule, None),
                (200, json!({ "note": null }))
            );
            let (status, kept) = give(about, verdict, rule, Some(60));
            let note = kept["note"].as_str().unwrap_or_default();
            assert!(status == 200 && note.contains("already"), "{status} {kept}");
            assert_eq!(give(about, verdict, rule, Some(0)).0, 422);
        }
        assert_eq!(give("network", "mute", "a.test", Some(60)).0, 422);
        let _parked = machine.request("GET", "/v1");
        machine.program(2, "/usr/bin/git");
        let listed = machine.get("live", json!({}));
        let mut again = request(3600);
        again["id"] = listed["requests"][0]["id"].clone();
        let mut git = git(3600);
        git["id"] = listed["programs"][0]["id"].clone();
        for (allow, parked) in [(true, again), (false, git)] {
            let of = machine.answer(allow, parked);
            let note = of["note"].as_str().unwrap_or_default();
            assert!(of["answered"] == 1 && note.contains("already"), "{of}");
        }
        let rules = machine.get("inside", about)["rules"].clone();
        assert!(
            rules
                .as_array()
                .unwrap()
                .iter()
                .all(|rule| rule.get("left").is_none()),
            "{rules}"
        );
    }

    /// Each rule the session lists is taken back by naming it as it is listed, whatever it is about
    /// and even where it holds a character the page writes out.
    #[test]
    fn a_rule_is_taken_back_as_it_is_listed() {
        let machine = Machine::new();
        let session = machine.get("live", json!({}))["sessions"][0].clone();
        let of = |rule: &Json| {
            let mut args = rule.clone();
            args["pid"] = session["pid"].clone();
            args["start"] = session["start"].clone();
            args
        };
        let listed = || machine.get("inside", of(&json!({})))["rules"].clone();
        let given = [
            ("network", "allow", "{GET} api.test/v1"),
            ("network", "deny", "re:^https://a\u{202e} b"),
            ("network", "mute", "ads.test"),
            ("programs", "allow", "git"),
            ("programs", "deny", "/opt/my tool"),
        ];
        for (about, verdict, rule) in given {
            let rule = json!({ "about": about, "verdict": verdict, "rule": rule });
            assert_eq!(machine.call("give", of(&rule)).0, 200, "{rule}");
        }
        let rules = listed();
        let rules = rules.as_array().unwrap();
        assert_eq!(rules.len(), given.len());
        for (at, rule) in rules.iter().enumerate() {
            assert_eq!(machine.get("forget", of(rule)), json!({ "note": null }));
            assert_eq!(listed().as_array().unwrap(), &rules[at + 1..]);
            let again = machine.get("forget", of(rule));
            let note = again["note"].as_str().unwrap_or_default();
            assert!(note.contains("not holding it"), "{again}");
        }

        let mute = json!({ "about": "programs", "verdict": "mute", "rule": "git" });
        assert_eq!(machine.call("forget", of(&mute)).0, 422);
        let mut other = of(&json!({ "about": "network", "verdict": "deny", "rule": "a.test" }));
        other["start"] = "1".into();
        assert_ne!(machine.call("forget", other).0, 200, "another session");
    }

    /// A session that does not let go of a rule leaves it in force, which the page is told, with what
    /// can be done about it.
    #[test]
    fn a_rule_that_is_not_let_go_of_is_told_as_such() {
        use std::io::{BufRead as _, BufReader, Write as _};
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let forget = |about: &str, rule: &str| {
            let args = json!({
                "pid": me.pid, "start": me.start_ticks.to_string(),
                "about": about, "verdict": "deny", "rule": rule,
            });
            let answer = forget(data.path(), &serde_json::from_value(args).unwrap());
            let refused = answer.expect_err("it was not let go of");
            (
                refused.status(),
                String::from_utf8_lossy(refused.body()).into_owned(),
            )
        };
        for about in ["network", "programs"] {
            let (status, why) = forget(about, "a.test");
            assert!(status == 409 && why.contains("holds no rule"), "{why}");
            let (status, why) = forget(about, " ");
            assert!(status == 422 && why.contains("no rule is named"), "{why}");
        }
        let socket = control::control_socket(data.path(), me.pid);
        for (reply, status, says) in [
            ("err unconfirmed\n", 500, "still holds it"),
            ("err bad-request\n", 422, "older sbx"),
            ("", 500, "not known"),
        ] {
            let _ = std::fs::remove_file(&socket);
            let listener = bound(&socket);
            let session = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).unwrap();
                (&stream).write_all(reply.as_bytes()).unwrap();
                cmd
            });
            let (got, why) = forget("network", "a.test");
            assert_eq!(session.join().unwrap(), "FORGET DENY a.test\n");
            assert!(
                got == status && why.contains(says),
                "{reply:?}: {got} {why}"
            );
        }
    }

    /// A session of an older sbx reads no time: it answers a request alone, which is told as such,
    /// and refuses the rule of a program, which is then left waiting.
    #[test]
    fn an_older_session_holds_nothing_for_a_time_and_the_page_is_told() {
        use std::io::{BufRead as _, BufReader, Write as _};
        let data = TmpDir::new();
        let says = |socket: PathBuf, replies: &'static [&'static str]| {
            let listener = bound(&socket);
            std::thread::spawn(move || {
                for reply in replies {
                    let (stream, _) = listener.accept().unwrap();
                    let mut cmd = String::new();
                    BufReader::new(&stream).read_line(&mut cmd).unwrap();
                    (&stream).write_all(reply.as_bytes()).unwrap();
                }
            })
        };
        let hour = crate::sandbox::given::tests::HOUR;
        let session = says(
            control::control_socket(data.path(), 7),
            &["ok host=api.test count=1\n"],
        );
        let of = answer_request(data.path(), (7, 1, None), true, Some(hour));
        assert_eq!((of.answered, of.why), (1, None));
        assert!(of.note.unwrap().contains("the next one asks again"));
        session.join().unwrap();

        let socket = proc_control_socket(data.path(), 7);
        let session = says(
            socket,
            &[
                "pending id=3 pid=9 waiting=1 path=/usr/bin/git\nok\n",
                "err bad-request\n",
            ],
        );
        let of = answer_program(data.path(), 7, 3, true, Some((ProcGranularity::Name, hour)));
        assert_eq!(of.answered, 0);
        assert!(of.why.unwrap().contains("nothing was answered"));
        session.join().unwrap();
    }

    /// What a session is connected to is what is open now, and no more of it than a page can hold.
    #[test]
    fn a_session_tells_what_it_is_connected_to_now() {
        let machine = Machine::new();
        let session = machine.get("live", json!({}))["sessions"][0].clone();
        let inside = || {
            let about = json!({ "pid": session["pid"], "start": session["start"] });
            machine.get("inside", about)
        };
        assert_eq!(inside()["open"], json!([]));

        machine
            .flows
            .open(0, "db.internal", 5432, control::Proto::Tcp);
        machine.flows.count(0, 2048, 5);
        let mut told = inside();
        assert!(told["open"][0]["seconds"].take().as_u64().unwrap() < 60);
        assert_eq!(
            told["open"],
            json!([{ "host": "db.internal", "port": 5432, "proto": "tcp", "seconds": null, "up": 2048, "down": 5 }])
        );
        assert_eq!(told["unlisted"], 0);

        for id in 1..=OPEN_MAX as u64 {
            machine
                .flows
                .open(id, "api.test", 443, control::Proto::Https);
        }
        let told = inside();
        assert_eq!(told["open"].as_array().unwrap().len(), OPEN_MAX);
        assert_eq!(told["unlisted"], 1);

        for id in 0..=OPEN_MAX as u64 {
            machine.flows.close(id);
        }
        assert_eq!(inside()["open"], json!([]));
    }

    /// What a session repeats of its sandbox is written out for the page, whether or not the
    /// session cleaned it. The rule a program would be given is the one text left as it is: it
    /// names a file.
    #[test]
    fn what_waits_and_what_is_open_is_written_out_for_the_page() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let request = format!(
            "pending seq=1 inc=7 port=443 waiting=0 host={TRAP} method={TRAP} path=/{TRAP}\nok\n"
        );
        let flow = format!("flow proto=tcp port=5432 start=1 up=0 down=0 host={TRAP}\nok\n");
        says(
            &control::control_socket(data.path(), me.pid),
            vec![("LIST", request), ("RULES", "ok\n".into()), ("FLOWS", flow)],
        );
        let program = format!("pending id=7 pid=1 waiting=0 path=/{TRAP}\nok\n");
        says(
            &proc_control_socket(data.path(), me.pid),
            vec![("LIST", program), ("RULES", "ok\n".into())],
        );

        let (status, told) = call(data.path(), "live", json!({}));
        assert_eq!(status, 200, "{told}");
        written_out(
            &told,
            &[
                "/requests/0/host",
                "/requests/0/method",
                "/requests/0/path",
                "/programs/0/path",
            ],
            &["rules"],
        );
        let about = json!({ "pid": me.pid, "start": me.start_ticks.to_string() });
        let (status, told) = call(data.path(), "inside", about);
        assert_eq!(status, 200, "{told}");
        written_out(&told, &["/open/0/host"], &[]);
    }

    /// What waits is let go before anything is shown, and the rule shown is for what that was.
    #[test]
    fn an_answer_for_good_is_given_at_once_and_comes_with_the_rule_that_keeps_it() {
        let desk = super::super::api::tests::Desk::new();
        let apps = desk.config_dir().join("apps");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(
            apps.join("demo.toml"),
            "cmd = \"demo\"\nnetwork = \"ask\"\n",
        )
        .unwrap();
        let machine = Machine::on(&desk.project());
        let parked = [
            machine.request("GET", "/v1"),
            machine.request("POST", "/v1"),
        ];
        machine.program(1, "/usr/bin/git");
        let now = machine.get("live", json!({}));
        let ids: Vec<Json> = (0..2)
            .map(|i| json!({ "kind": "request", "id": now["requests"][i]["id"], "remember": true }))
            .collect();
        let always = |parked: Json| {
            machine.get(
                "answer",
                json!({ "allow": true, "always": true, "parked": parked }),
            )
        };

        let answer = always(json!(ids));
        for (outcome, parked) in answer["outcomes"].as_array().unwrap().iter().zip(parked) {
            assert_eq!(outcome["answered"], 1, "{answer}");
            assert_eq!(machine.requests.wait(parked, None), control::Verdict::Allow);
        }
        assert_eq!(answer["rule"]["rule"], "{*} api.test", "{answer}");
        assert!(
            !desk.config().exists(),
            "nothing is written with the answer"
        );
        let session = &now["sessions"][0];
        let about = json!({ "pid": session["pid"], "start": session["start"] });
        assert_eq!(
            machine.get("inside", about)["rules"][0]["rule"],
            "https://api.test"
        );

        // What is answered no longer waits, so there is nothing to make a rule of.
        assert_eq!(always(json!(ids))["rule"], Json::Null);
        // The configuration lets every program run, and only this session asked.
        let answer = always(json!([named(&now["programs"][0], Some("name"))]));
        assert_eq!(answer["rule"], json!({ "already": true }), "{answer}");
        assert_eq!(answer["outcomes"][0]["answered"], 1);
    }

    #[test]
    fn a_rule_is_offered_for_one_destination_or_one_program() {
        let machine = Machine::new();
        let _parked = machine.request("GET", "/v1");
        machine.program(1, "/usr/bin/git");
        let now = machine.get("live", json!({}));
        let both = json!([
            { "kind": "request", "id": now["requests"][0]["id"], "remember": true },
            named(&now["programs"][0], Some("name")),
        ]);
        let args = json!({ "allow": true, "always": true, "parked": both });
        let answer = machine.get("answer", args);
        assert_eq!(answer["outcomes"][1]["answered"], 1);
        let several = json!("a rule names one destination or one program");
        assert_eq!(answer["rule"]["why"], several, "{answer}");
        for (host, port) in [("other.test", 443), ("api.test", 8443)] {
            let machine = Machine::new();
            let _here = machine.request("GET", "/v1");
            let _there = machine
                .requests
                .enqueue(host, port, "GET", "/v1", 16)
                .expect("the queue has room");
            let now = machine.get("live", json!({}));
            let rows = now["requests"].as_array().unwrap().iter();
            let parked: Vec<_> = rows
                .map(|row| json!({ "kind": "request", "id": row["id"], "remember": true }))
                .collect();
            assert_eq!(parked.len(), 2, "{now}");
            let args = json!({ "allow": true, "always": true, "parked": parked });
            let answer = machine.get("answer", args);
            assert_eq!(answer["rule"]["why"], several, "{host}:{port}: {answer}");
        }
    }

    /// The cage names its own programs, and a rule reads `*` as any name.
    #[test]
    fn a_program_no_rule_names_alone_is_neither_remembered_nor_answered() {
        let machine = Machine::new();
        let listed = [
            "/tmp/*",
            "/tmp/a b",
            "/tmp/run (#! /bin/sh)",
            "tool",
            "<unreadable>",
            // It reads as another name on screen.
            "/tmp/\u{202e}tig",
        ];
        for (id, path) in (1..).zip(listed) {
            machine.program(id, path);
        }
        let now = machine.get("live", json!({}));
        for (program, path) in now["programs"].as_array().unwrap().iter().zip(listed) {
            assert_eq!(
                program["rules"],
                json!({ "path": null, "name": null }),
                "{path}"
            );
            for width in ["path", "name"] {
                let outcome = machine.answer(true, named(program, Some(width)));
                assert_eq!(outcome["answered"], 0, "{path} as a {width}");
                assert!(outcome["why"].is_string(), "{path} as a {width}");
            }
        }
        assert_eq!(machine.overlay.snapshot(), []);
        assert_eq!(machine.waiting(), [1, 2, 3, 4, 5, 6]);
        // It can still be answered this once.
        assert_eq!(
            machine.answer(true, named(&now["programs"][0], None))["answered"],
            1
        );
    }

    /// A pid is given again once its process has ended, and the answer or the stop meant for one
    /// session must not reach the next.
    #[test]
    fn a_session_is_reached_under_the_start_time_it_was_listed_with() {
        let machine = Machine::new();
        let _parked = machine.request("GET", "/v1");
        machine.program(1, "/usr/bin/git");
        let now = machine.get("live", json!({}));
        let session = &now["sessions"][0];
        let other = json!({ "pid": session["pid"], "start": "1" });
        for name in ["inside", "stop"] {
            assert_eq!(machine.call(name, other.clone()).0, 409, "{name}");
        }
        let mut program = now["programs"][0].clone();
        program["start"] = json!("1");
        assert_eq!(machine.answer(true, named(&program, None))["why"], ENDED);
        let request = json!({ "kind": "request", "id": format!("{}.1@1", session["pid"]) });
        assert_eq!(machine.answer(true, request)["why"], GONE);
        assert_eq!(machine.waiting(), [1]);
        assert_eq!(machine.requests.list().len(), 1);
    }

    #[test]
    fn a_running_session_is_given_a_rule_it_did_not_ask_for() {
        let machine = Machine::new();
        let now = machine.get("live", json!({}));
        let session = &now["sessions"][0];
        let give = |about: &str, verdict: &str, rule: &str| {
            let args = json!({
                "pid": session["pid"], "start": session["start"],
                "about": about, "verdict": verdict, "rule": rule,
            });
            machine.call("give", args)
        };
        let taken = (200, json!({ "note": null }));
        for (about, verdict, rule) in [
            ("network", "allow", " api.example.com "),
            ("network", "deny", "{GET} https://cdn.example.com/v1/*"),
            ("network", "mute", "*.example.org"),
            ("programs", "allow", "git"),
            ("programs", "deny", "/usr/bin/curl"),
        ] {
            assert_eq!(
                give(about, verdict, rule),
                taken,
                "{about} {verdict} {rule}"
            );
        }
        for (about, verdict, rule) in [
            ("network", "allow", ""),
            ("network", "deny", "*"),
            ("network", "allow", "@hosts"),
            ("network", "allow", "a.test\nb.test"),
            ("programs", "mute", "git"),
            ("programs", "allow", "  "),
            ("programs", "allow", "git\nREMEMBER ALLOW *"),
        ] {
            let (status, why) = give(about, verdict, rule);
            assert_eq!(status, 422, "{about} {verdict} {rule}: {why}");
        }
        let detail = machine.get(
            "inside",
            json!({ "pid": session["pid"], "start": session["start"] }),
        );
        assert_eq!(
            detail["takes"],
            json!({ "network": true, "programs": true })
        );
        assert_eq!(
            detail["rules"],
            json!([
                { "about": "network", "verdict": "allow", "rule": "https://api.example.com" },
                { "about": "network", "verdict": "deny", "rule": "{GET} https://cdn.example.com/v1/*" },
                { "about": "network", "verdict": "mute", "rule": "https://*.example.org" },
                { "about": "programs", "verdict": "allow", "rule": "git" },
                { "about": "programs", "verdict": "deny", "rule": "/usr/bin/curl" },
            ])
        );
        let gone = json!({
            "pid": session["pid"], "start": "1", "about": "programs", "verdict": "deny", "rule": "x",
        });
        assert_eq!(machine.call("give", gone).0, 409);
    }

    /// A rule that would decide nothing is refused with why, and never told as one that decides.
    #[test]
    fn a_session_with_nothing_to_apply_a_rule_says_so() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let session = || OnSession {
            pid: me.pid,
            start: me.start_ticks.to_string(),
        };
        let give = |about, verdict| {
            let of = OfSession {
                session: session(),
                about,
                verdict,
                rule: "git".into(),
            };
            let given = Given { of, seconds: None };
            match give(data.path(), &given) {
                Ok(_) => panic!("the rule was taken"),
                Err(why) => (
                    why.status(),
                    String::from_utf8_lossy(why.body()).into_owned(),
                ),
            }
        };
        let takes = || inside(data.path(), &session()).ok().unwrap()["takes"].clone();
        assert_eq!(takes(), json!({ "network": false, "programs": false }));
        for about in [About::Network, About::Programs] {
            let (status, why) = give(about, Does::Deny);
            assert!(status == 409 && why.contains("no rule"), "{status} {why}");
        }

        let listener = bound(&proc_control_socket(data.path(), me.pid));
        std::thread::spawn(move || {
            let _ = proc_control::serve_enforced(
                listener,
                Arc::new(proc_control::ExecRing::new(4)),
                Arc::new(PendingExec::new()),
                Arc::new(ProcOverlay::new()),
                ProcMode::Enforce,
            );
        });
        assert_eq!(takes(), json!({ "network": false, "programs": true }));
        let (status, why) = give(About::Programs, Does::Allow);
        assert!(
            status == 409 && why.contains("nothing to allow"),
            "{status} {why}"
        );
    }

    #[test]
    fn a_session_that_does_not_say_what_it_parked_is_named() {
        let machine = Machine::new();
        // It takes the question and never answers it, as a stopped process does.
        let silent = 1 << 30;
        let _held = bound(&control::control_socket(machine.data.path(), silent));
        let now = machine.get("live", json!({}));
        assert_eq!(now["unread"].as_array().unwrap().len(), 1);
        assert_eq!(now["unread"][0]["session"], silent);
        assert_eq!(now["unread"][0]["why"], "no answer in time");
    }

    /// A session that cannot be asked is not one with nothing parked and no rule. A socket of
    /// another kind stands in for one that is refused before anything is sent.
    #[test]
    fn a_session_that_cannot_be_asked_is_named() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let socket = proc_control_socket(data.path(), me.pid);
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let _other = std::os::unix::net::UnixDatagram::bind(&socket).unwrap();
        let Ok(now) = now(Some(data.path())) else {
            panic!("the sessions are listed");
        };
        assert_eq!(now["unread"][0]["session"], me.pid, "{now}");
        let session = OnSession {
            pid: me.pid,
            start: me.start_ticks.to_string(),
        };
        let Ok(found) = inside(data.path(), &session) else {
            panic!("a live session is looked into");
        };
        assert_eq!(found["unread"].as_array().unwrap().len(), 1, "{found}");
    }

    /// What is known of a session without asking it is what shows that it is stuck, and is not
    /// kept waiting for the answers it does not give.
    #[test]
    fn a_session_that_does_not_answer_is_still_looked_into() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let _held = [
            bound(&control::control_socket(data.path(), me.pid)),
            bound(&proc_control_socket(data.path(), me.pid)),
        ];
        let session = OnSession {
            pid: me.pid,
            start: me.start_ticks.to_string(),
        };
        let asked = Instant::now();
        let Ok(found) = inside(data.path(), &session) else {
            panic!("a live session is looked into");
        };
        assert!(asked.elapsed() < Duration::from_secs(8));
        assert_eq!(found["processes"][0]["pid"], me.pid);
        assert_eq!(
            found["unread"],
            json!(["no answer in time", "no answer in time"])
        );
    }

    #[test]
    fn what_a_session_runs_is_told_from_the_launch_around_it() {
        let data = TmpDir::new();
        let launched = Launched::under(data.path(), Path::new("/work/shop"));
        let pid = launched.0.id();
        let start = read_start_ticks(pid).unwrap().to_string();
        let asked = Instant::now();
        // The helper is a shell until it has started, and starts another `sleep` at each turn.
        loop {
            let session = OnSession {
                pid,
                start: start.clone(),
            };
            let Ok(found) = inside(data.path(), &session) else {
                panic!("a live session is looked into");
            };
            let told: Vec<(&str, &Json)> = found["processes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|of| of["command"] != "sleep 0.2")
                .map(|of| (of["command"].as_str().unwrap(), &of["own"]))
                .collect();
            let root = "sh -c sh __net-tap & sleep 121 & wait";
            let (yes, no) = (json!(true), json!(false));
            if told == [(root, &yes), ("sh __net-tap", &yes), ("sleep 121", &no)] {
                break;
            }
            assert!(asked.elapsed() < Duration::from_secs(10), "{told:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The page draws them again each second, and the cage chooses how many there are.
    #[test]
    fn the_first_processes_of_a_session_are_listed_and_the_others_counted() {
        let data = TmpDir::new();
        let launched = Launched::crowded(data.path(), Path::new("/work/shop"));
        let pid = launched.0.id();
        let session = OnSession {
            pid,
            start: read_start_ticks(pid).unwrap().to_string(),
        };
        let asked = Instant::now();
        loop {
            let Ok(found) = inside(data.path(), &session) else {
                panic!("a live session is looked into");
            };
            let listed = found["processes"].as_array().unwrap().len();
            if (listed, &found["more"]) == (PROCESSES_MAX, &json!(1)) {
                break;
            }
            assert!(
                asked.elapsed() < Duration::from_secs(20),
                "{listed} and {}",
                found["more"]
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Each would otherwise be waited for in turn, and the page asks again every few seconds.
    #[test]
    fn sessions_that_do_not_answer_are_waited_for_once() {
        let data = TmpDir::new();
        let silent = [1 << 30, (1 << 30) + 1, (1 << 30) + 2, (1 << 30) + 3];
        let _held = silent.map(|pid| bound(&control::control_socket(data.path(), pid)));
        let asked = Instant::now();
        let Ok(now) = now(Some(data.path())) else {
            panic!("the sessions are listed");
        };
        assert!(asked.elapsed() < SAYS_WITHIN * 3, "{:?}", asked.elapsed());
        let named: Vec<_> = now["unread"].as_array().unwrap().iter().collect();
        assert_eq!(named.len(), silent.len(), "{now}");
    }

    #[test]
    fn what_a_silent_session_holds_is_asked_about_once() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let silent = [
            bound(&proc_control_socket(data.path(), me.pid)),
            bound(&control::control_socket(data.path(), me.pid)),
        ];
        let request = |seq: u64| {
            let id = control::format_id(me.pid, seq, Some(1));
            json!({ "kind": "request", "id": id })
        };
        let program = |id: &str| {
            json!({
                "kind": "program", "pid": me.pid, "start": me.start_ticks.to_string(),
                "id": id, "remember": "name",
            })
        };
        let gone = json!({ "kind": "request", "id": format!("{}.1@1", 1 << 30) });
        let args = json!({
            "allow": false,
            "parked": [
                program("1"), gone, program("2"), request(1), program("3"), request(2), request(3),
            ],
        });
        let Ok(said) = answer(data.path(), &serde_json::from_value(args).unwrap()) else {
            panic!("each is answered for");
        };
        let why = |at: usize| said["outcomes"][at]["why"].as_str().unwrap().to_string();
        assert!(why(0).contains("no answer in time"), "{said}");
        assert_eq!(why(1), ENDED);
        assert!(why(3).contains("no answer in time"), "{said}");
        for at in [2, 4, 5, 6] {
            assert_eq!(why(at), NOT_SENT, "{at}");
        }
        for socket in silent {
            socket.set_nonblocking(true).unwrap();
            assert_eq!(std::iter::from_fn(|| socket.accept().ok()).count(), 1);
        }
    }

    #[test]
    fn a_session_is_stopped_and_leaves_the_list() {
        let machine = Machine::new();
        let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = child.id();
        let session = Session {
            project: PathBuf::from("/work/other"),
            pid,
            start_ticks: read_start_ticks(pid).unwrap(),
            kind: Kind::Shell,
            runtime: SessionRuntime::Project,
            detached: true,
        };
        Registry::at(machine.data.path())
            .register(&session)
            .unwrap();
        let stop = json!({ "pid": pid, "start": session.start_ticks.to_string() });
        assert_eq!(machine.get("stop", stop.clone())["ended"], "stopped");
        child.wait().unwrap();
        assert_eq!(
            machine.get("live", json!({}))["sessions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(machine.call("stop", stop).0, 409);
    }
}

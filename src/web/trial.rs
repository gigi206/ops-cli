//! What a change of the settings of a project makes of the requests its sessions already sent.
//!
//! The requests come from the log of each session that runs, and from the record an ended one left
//! when its settings had it keep one (`[observe] record`). Each is put to the rules as they are
//! saved and to the change, through what a launch decides by. What its session answered is not
//! compared: it may have run under other rules, or a person may have answered for them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use super::always::at_launch;
use super::api::{self, Answer, Edit, Target, project_key};
use super::http::Response;
use super::live::{SAYS_WITHIN, at_once, live_sessions, silence};
use crate::allowlist::{Decision, L4Decision, Rule};
use crate::config::{NetworkPolicy, Resolved};
use crate::diag;
use crate::sandbox::control::{
    LogEvent, LogVerdict, Plane, Proto, control_dir, control_socket, read_log_within, read_record,
};
use crate::sandbox::netlearn::decision;
use crate::sandbox::{lens, rule_destination};
use crate::session::Session;

/// The most changes one answer lists, those that touch the most requests.
const CHANGES_MAX: usize = 200;

/// What the rules make of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fate {
    Refused,
    Asked,
    /// A raw connection no rule lets through as it is: sbx reads it as HTTPS, which another
    /// protocol does not survive.
    Read,
    Allowed,
}

impl Fate {
    fn as_str(self) -> &'static str {
        match self {
            Fate::Refused => "refused",
            Fate::Asked => "asked",
            Fate::Read => "read",
            Fate::Allowed => "allowed",
        }
    }
}

/// A rule as the page names it. One that sbx brings is told apart: no file holds it.
fn named(rule: &Rule) -> String {
    match rule.builtin {
        true => format!("{rule} (built-in)"),
        false => rule.to_string(),
    }
}

/// What a launch under `policy` makes of the request `of`, and the rule that decides it.
fn fate(policy: &Resolved, of: &LogEvent) -> (Fate, Option<String>) {
    let egress = match &policy.network {
        NetworkPolicy::Shared => return (Fate::Allowed, None),
        NetworkPolicy::Isolated => return (Fate::Refused, None),
        NetworkPolicy::Allowlist(egress) => egress,
    };
    let to = (of.host.as_str(), of.port);
    if of.proto == Proto::Tcp
        && let L4Decision::Splice(rule) = egress.l4_decision(to.0, to.1)
    {
        return (Fate::Allowed, Some(named(rule)));
    }
    // A raw connection has neither, and is judged by its host.
    let (method, path) = match of.proto {
        Proto::Tcp => ("GET", "/"),
        _ => (
            of.method.as_deref().unwrap_or("GET"),
            of.path.as_deref().unwrap_or("/"),
        ),
    };
    match decision(egress, of.proto, to, path, method) {
        Decision::DeniedBy(rule) => (Fate::Refused, Some(named(rule))),
        Decision::DeniedDefault => (Fate::Refused, None),
        // The commands that build an image are refused what a session would ask about.
        Decision::Ask if of.plane == Plane::Build => (Fate::Refused, None),
        Decision::Ask => (Fate::Asked, None),
        _ if of.proto == Proto::Tcp => (Fate::Read, None),
        Decision::AllowedBy(rule) => (Fate::Allowed, Some(named(rule))),
        Decision::AllowedDefault => (Fate::Allowed, None),
    }
}

/// What tells one change from another: the app that ran, the request as it is shown, and what the
/// rules make of it before and after.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Change {
    app: Option<String>,
    to: String,
    method: String,
    was: Fate,
    will: Fate,
    /// The rule that decides it after the change.
    by: Option<String>,
}

/// What was made of the past requests of a project.
#[derive(Default)]
struct Tried {
    changes: BTreeMap<Change, u64>,
    sessions: usize,
    requests: u64,
    /// The requests whose session does not say whether the sandbox asked for them.
    unknown: u64,
    /// The apps that ran and that the settings no longer hold.
    gone: BTreeSet<String>,
}

/// The settings of a project before and after a change.
struct Settings {
    before: Resolved,
    after: Resolved,
}

impl Tried {
    /// Put the requests of one session, which ran `app`, to the rules of `settings`.
    fn session(&mut self, settings: &Settings, app: Option<&str>, events: &[LogEvent]) {
        let decided = |of: &&LogEvent| {
            // A guard stops a request whatever the rules say, and a name that was looked up is no
            // request.
            matches!(of.verdict, LogVerdict::Allow | LogVerdict::Deny)
                && matches!(of.proto, Proto::Https | Proto::Http | Proto::Tcp)
        };
        let known = |of: &Resolved| app.is_none_or(|name| of.apps.contains_key(name));
        if let Some(name) = app
            && !(known(&settings.before) && known(&settings.after))
        {
            self.gone.insert(name.to_string());
            return;
        }
        let [before, after] =
            [&settings.before, &settings.after].map(|of| at_launch(of.clone(), app));
        let mut asked = 0;
        for of in events.iter().filter(decided) {
            match of.plane {
                // The rules of a launch are those of the build it starts with.
                Plane::Agent | Plane::Build => asked += 1,
                Plane::Unknown => {
                    self.unknown += 1;
                    continue;
                }
                // What a task reaches is set with the task.
                Plane::Task => continue,
            }
            let ((was, _), (will, by)) = (fate(&before, of), fate(&after, of));
            if was == will {
                continue;
            }
            let path = of.path.as_deref().unwrap_or_default();
            let path = path.split('?').next().unwrap_or_default();
            let to = match of.proto {
                Proto::Tcp => format!(
                    "tcp://{}:{}",
                    crate::allowlist::display_host(&of.host),
                    of.port
                ),
                proto => format!("{}{path}", rule_destination(proto, &of.host, of.port)),
            };
            let change = Change {
                app: app.map(str::to_string),
                to,
                method: of.method.clone().unwrap_or_default(),
                was,
                will,
                by,
            };
            *self.changes.entry(change).or_default() += 1;
        }
        self.sessions += usize::from(asked > 0);
        self.requests += asked;
    }
}

/// What an edit of the settings of a project makes of the requests its sessions already sent.
pub(super) fn trial(data_dir: &Path, args: &Edit) -> Answer {
    let unfit = |why: &str| Response::refusal(422, why);
    if !matches!(args.target, Target::Project) {
        return Err(unfit("only a change of the settings of a project is tried"));
    }
    let (project, found, text) = api::drafted(args)?;
    if found.waits() {
        let why = "the settings saved here are not approved, so no launch reads them yet, and there \
                   is nothing to compare this change with. Review them on the Trust page first";
        return Err(Response::refusal(409, why));
    }
    let unread = |why: String| unfit(&format!("the settings do not read: {why}"));
    let settings = match api::before_and_after(&project, &found, &text) {
        Some([before, after]) => Settings {
            before: before.map_err(unread)?,
            after: after.map_err(unread)?,
        },
        None => return Err(unfit("the settings of this project cannot be read")),
    };

    let key = project_key(&args.project)?;
    let mut tried = Tried::default();
    let mut silent = Vec::new();
    let mut cut = false;
    let kept = lens::sessions_recorded(&[control_dir(data_dir)], &key);
    for record in &kept {
        match read_record(&record.path) {
            Ok(held) => {
                cut |= held.truncated;
                tried.session(&settings, held.app.as_deref(), &held.events);
            }
            Err(e) => silent.push(format!("{}: {}", record.pid, silence(&e))),
        }
    }
    // The record of a session that runs has all it did, and its log the latest alone.
    let recorded: BTreeSet<_> = kept
        .iter()
        .map(|record| (record.pid, record.ticks))
        .collect();
    let mut running = live_sessions(data_dir)?;
    running.retain(|s| !recorded.contains(&(s.pid, s.start_ticks)));
    let (running, untold) = those_of(&project, running, api::real_paths);
    silent.extend(untold);
    let logs = at_once(&running, |s| {
        let socket = control_socket(data_dir, s.pid);
        read_log_within(&socket, None, None, true, false, None, SAYS_WITHIN)
    });
    for (session, log) in running.iter().zip(logs) {
        match log.and_then(|log| log) {
            Ok(log) => {
                // Its latest number is how many it had, with the ones a `mute` rule silences.
                cut |= log.head > log.events.len() as u64;
                tried.session(&settings, session.app(), &log.events);
            }
            // Nothing filters its network, so it has no log of it.
            Err(e) if crate::sandbox::control::session_gone(&e) => {}
            Err(e) => silent.push(format!("{}: {}", session.pid, silence(&e))),
        }
    }
    Ok(told(tried, silent, cut))
}

/// The sessions of `running` that are of `project`, and why it is not known of the others. A
/// session is registered under the path it was started from, which may be a link to the project.
/// `real` gives what each path leads to, or `None` for one whose disk does not answer: only the
/// paths that are not the project's own are looked at, since any of them can be on such a disk.
fn those_of(
    project: &Path,
    running: Vec<Session>,
    real: impl FnOnce(Vec<PathBuf>) -> Vec<Option<Option<PathBuf>>>,
) -> (Vec<Session>, Vec<String>) {
    let (mut here, others): (Vec<_>, Vec<_>) =
        running.into_iter().partition(|s| s.project == project);
    let leads = real(others.iter().map(|s| s.project.clone()).collect());
    let mut untold = Vec::new();
    for (session, leads) in others.into_iter().zip(leads) {
        match leads {
            Some(at) if at.as_deref() == Some(project) => here.push(session),
            Some(_) => {}
            None => {
                let folder = diag::visible(&session.project.to_string_lossy());
                let pid = session.pid;
                untold.push(format!(
                    "{pid}: its folder, {folder}, was not looked at in time"
                ));
            }
        }
    }
    (here, untold)
}

/// The answer the page shows, the changes that touch the most requests first.
fn told(tried: Tried, silent: Vec<String>, cut: bool) -> Json {
    let changed: u64 = tried.changes.values().sum();
    let mut changes: Vec<_> = tried.changes.into_iter().collect();
    // One refused is what stops a launch from working, so it is read first.
    changes.sort_by_key(|(change, times)| (change.will, std::cmp::Reverse(*times)));
    let more = changes.len().saturating_sub(CHANGES_MAX);
    let list = |(change, times): &(Change, u64)| {
        json!({
            "app": change.app.as_deref().map(diag::visible),
            "to": diag::visible(&change.to),
            "method": diag::visible(&change.method),
            "was": change.was.as_str(),
            "will": change.will.as_str(),
            "by": change.by.as_deref().map(diag::visible),
            "times": times,
        })
    };
    json!({
        "sessions": tried.sessions,
        "requests": tried.requests,
        "changed": changed,
        "changes": changes.iter().take(CHANGES_MAX).map(list).collect::<Vec<_>>(),
        "more": more,
        "unknown": tried.unknown,
        "gone": tried.gone.iter().map(|name| diag::visible(name)).collect::<Vec<_>>(),
        "silent": silent,
        "cut": cut,
    })
}

#[cfg(test)]
mod tests {
    use super::super::api::tests::Desk;
    use super::super::finished::tests::Was;
    use super::super::live::tests::{Launched, Machine, TRAP, bound, written_out};
    use super::*;
    use crate::sandbox::control::{HttpVer, LogRing, RpcKind};
    use crate::session::{Kind, SessionRuntime};

    /// Record a request of `method` to `host` on `proto`, which `plane` asked for.
    fn asked(log: &LogRing, method: &str, host: &str, proto: Proto, plane: Plane) {
        decided(log, method, host, proto, plane, LogVerdict::Allow);
    }

    fn decided(
        log: &LogRing,
        method: &str,
        host: &str,
        proto: Proto,
        plane: Plane,
        verdict: LogVerdict,
    ) {
        answered(log, method, (host, "/v1?key=1"), proto, plane, verdict);
    }

    fn answered(
        log: &LogRing,
        method: &str,
        (host, path): (&str, &str),
        proto: Proto,
        plane: Plane,
        verdict: LogVerdict,
    ) {
        let port = if proto == Proto::Http { 80 } else { 443 };
        log.push(
            false,
            host,
            port,
            Some(method),
            Some(path),
            verdict,
            "allowed",
            proto,
            HttpVer::H1,
            RpcKind::None,
            plane,
        );
    }

    /// What `text` makes of the past requests of the project of `desk`, in the words of the answer:
    /// one line for each change.
    fn tried(desk: &Desk, machine: &Machine, text: &str) -> (Json, Vec<String>) {
        let args = json!({
            "project": desk.project(),
            "target": { "kind": "project" },
            "base": desk.get("document", json!({ "target": { "kind": "project" } }))["base"],
            "text": text,
        });
        let said = machine.get("trial", args);
        let word = |change: &Json, key: &str| change[key].as_str().unwrap_or("-").to_string();
        let lines = said["changes"].as_array().unwrap().iter().map(|change| {
            let keys = ["app", "method", "to", "was", "will", "by"];
            let words: Vec<_> = keys.iter().map(|key| word(change, key)).collect();
            format!("{} x{}", words.join(" "), change["times"])
        });
        let lines = lines.collect();
        (said, lines)
    }

    const SAVED: &str =
        "[network]\nmode = \"deny\"\nallow = [\"api.test\", \"tcp://raw.test:443\"]\n";

    /// A session of the project of a new desk, whose saved settings are [`SAVED`].
    fn at_work() -> (Desk, Machine) {
        let desk = Desk::new();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved(SAVED);
        let machine = Machine::on(&desk.project());
        (desk, machine)
    }

    /// What a sandbox asked for, and the names a past session holds, are written out for the page.
    #[test]
    fn what_was_asked_for_is_written_out_for_the_page() {
        let change = Change {
            app: Some(TRAP.into()),
            to: TRAP.into(),
            method: TRAP.into(),
            was: Fate::Allowed,
            will: Fate::Refused,
            by: Some(TRAP.into()),
        };
        let tried = Tried {
            changes: [(change, 1)].into(),
            gone: [TRAP.to_string()].into(),
            ..Tried::default()
        };
        let mut elsewhere = Session::current(
            PathBuf::from(format!("/work/{TRAP}")),
            Kind::Run,
            SessionRuntime::Project,
        )
        .unwrap();
        elsewhere.pid = 7;
        let silent = |paths: Vec<PathBuf>| vec![None; paths.len()];
        let (_, untold) = those_of(Path::new("/work/shop"), vec![elsewhere], silent);
        written_out(
            &told(tried, untold, false),
            &[
                "/changes/0/app",
                "/changes/0/to",
                "/changes/0/method",
                "/changes/0/by",
                "/gone/0",
                "/silent/0",
            ],
            &[],
        );
    }

    /// Each request whose answer changes is told once, with how many times it was asked for, and
    /// without the query, which may hold a key. What no rule decides is no part of it.
    #[test]
    fn a_change_is_told_by_the_requests_it_answers_another_way() {
        let (desk, machine) = at_work();
        let log = &machine.log;
        asked(log, "GET", "api.test", Proto::Https, Plane::Agent);
        asked(log, "GET", "api.test", Proto::Https, Plane::Build);
        asked(log, "GET", "new.test", Proto::Http, Plane::Agent);
        asked(log, "CONNECT", "raw.test", Proto::Tcp, Plane::Agent);
        let same = tried(&desk, &machine, SAVED);
        assert_eq!((same.0["requests"].as_u64(), same.1.len()), (Some(4), 0));

        let text = "[network]\nmode = \"ask\"\nallow = [\"http://new.test\", \"raw.test\"]\n";
        let (said, lines) = tried(&desk, &machine, text);
        assert_eq!(
            lines,
            [
                "demo GET api.test/v1 allowed refused - x1",
                "demo GET api.test/v1 allowed asked - x1",
                "demo CONNECT tcp://raw.test:443 allowed read - x1",
                "demo GET http://new.test/v1 refused allowed {GET,HEAD} http://new.test x1",
            ]
        );
        assert_eq!(
            (&said["changed"], &said["sessions"]),
            (&json!(4), &json!(1))
        );
        assert_eq!(said["cut"], false);
    }

    /// An address sbx opens by itself is open under every mode that filters, until a `deny` closes
    /// it, and no change is told of it before.
    #[test]
    fn an_address_sbx_opens_by_itself_is_judged_as_a_launch_judges_it() {
        let own = "GET cache.nixos.org/v1";
        let with = |rule: &str| format!("[network]\nmode = \"deny\"\n{rule}\n");
        let shut = with("deny = [\"cache.nixos.org\"]");
        let cases = [
            (
                with(""),
                shut.clone(),
                vec![format!(
                    "demo {own} allowed refused https://cache.nixos.org x1"
                )],
            ),
            (
                shut,
                with(""),
                vec![format!(
                    "demo {own} refused allowed {{GET,HEAD}} https://cache.nixos.org (built-in) x1"
                )],
            ),
            (with(""), with("allow = [\"cache.nixos.org\"]"), vec![]),
            (with("").replace("deny", "allow"), with(""), vec![]),
            (
                with("").replace("deny", "allow"),
                with("").replace("deny", "ask"),
                vec![],
            ),
        ];
        for (saved, text, told) in cases {
            let desk = Desk::new();
            desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
            desk.approved(&saved);
            let machine = Machine::on(&desk.project());
            let log = &machine.log;
            asked(log, "GET", "cache.nixos.org", Proto::Https, Plane::Agent);
            let (said, lines) = tried(&desk, &machine, &text);
            assert_eq!(lines, told, "{saved} -> {text}");
            assert_eq!(said["requests"], 1);
        }
    }

    /// A refusal a `mute` rule keeps out of the log was one all the same, and a change may let it
    /// through. It takes a number of the log, which leaves no hole in it.
    #[test]
    fn a_refusal_kept_out_of_the_log_is_tried_too() {
        let (desk, machine) = at_work();
        machine.log.push(
            true,
            "quiet.test",
            443,
            Some("GET"),
            Some("/v1"),
            LogVerdict::Deny,
            "denied-default",
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
        asked(&machine.log, "GET", "api.test", Proto::Https, Plane::Agent);
        let text = SAVED.replace("[\"api.test\"", "[\"quiet.test\", \"api.test\"");
        let (said, lines) = tried(&desk, &machine, &text);
        assert_eq!(
            lines,
            ["demo GET quiet.test/v1 refused allowed {GET,HEAD} https://quiet.test x1"]
        );
        assert_eq!(
            (&said["requests"], &said["cut"]),
            (&json!(2), &json!(false))
        );
    }

    #[test]
    fn what_no_rule_of_the_project_decides_is_left_out() {
        let (desk, machine) = at_work();
        let log = &machine.log;
        asked(log, "GET", "api.test", Proto::Https, Plane::Task);
        asked(log, "GET", "api.test", Proto::Https, Plane::Unknown);
        let guard = LogVerdict::Blocked;
        decided(log, "GET", "api.test", Proto::Https, Plane::Agent, guard);
        let (said, lines) = tried(&desk, &machine, "[network]\nmode = \"none\"\n");
        assert_eq!(lines, Vec::<String>::new());
        assert_eq!(
            (&said["requests"], &said["unknown"]),
            (&json!(0), &json!(1))
        );

        // The log keeps the last four events: the first of these is gone, and is told as such.
        for _ in 0..4 {
            asked(log, "GET", "api.test", Proto::Https, Plane::Agent);
        }
        let (said, lines) = tried(&desk, &machine, "[network]\nmode = \"none\"\n");
        assert_eq!(lines, ["demo GET api.test/v1 allowed refused - x4"]);
        assert_eq!(said["cut"], true);
    }

    /// A session that ended is read from the record it left, under the rules of the app it ran. One
    /// that runs and keeps a record is read once.
    #[test]
    fn the_records_of_the_sessions_are_read_too() {
        let (desk, machine) = at_work();
        let project = desk.project();
        let me = &machine.get("live", json!({}))["sessions"][0];
        let mine = me["start"].as_str().unwrap().parse().unwrap();
        let record = |app, pid, ticks| {
            let was = Was {
                project: &project,
                app,
                pid,
                ticks,
            };
            LogRing::new(4).with_record(Some(was.record(control_dir(machine.data.path()))))
        };
        asked(&machine.log, "GET", "api.test", Proto::Https, Plane::Agent);
        let running = record(Some("demo"), std::process::id(), mine);
        asked(&running, "GET", "api.test", Proto::Https, Plane::Agent);
        let shell = record(None, 1, 7);
        asked(&shell, "GET", "api.test", Proto::Https, Plane::Agent);
        asked(
            &record(Some("lost"), 1, 8),
            "GET",
            "api.test",
            Proto::Https,
            Plane::Agent,
        );

        let text = format!("{SAVED}\n[app.demo.network]\nmode = \"none\"\n");
        let (said, lines) = tried(&desk, &machine, &text);
        assert_eq!(lines, ["demo GET api.test/v1 allowed refused - x1"]);
        assert_eq!(
            (&said["requests"], &said["sessions"]),
            (&json!(2), &json!(2))
        );
        assert_eq!(said["gone"], json!(["lost"]));
    }

    /// The answer is not about such a session, which may have sent what the change refuses.
    #[test]
    fn a_session_that_cannot_be_read_is_named() {
        use std::io::Write as _;
        let (desk, machine) = at_work();
        let (project, data) = (desk.project(), machine.data.path());
        asked(&machine.log, "GET", "api.test", Proto::Https, Plane::Agent);
        // One that ended, whose record is not text past the lines that say what it is of.
        let was = Was {
            project: &project,
            app: None,
            pid: 1,
            ticks: 7,
        };
        drop(was.record(control_dir(data)));
        let record = lens::record_path(&control_dir(data), was.pid, was.ticks);
        let mut record = std::fs::OpenOptions::new()
            .append(true)
            .open(record)
            .unwrap();
        record.write_all(b"\xff\n").unwrap();
        // One that runs, and never says what it did.
        let mute = Launched::under(data, &project);
        let _listens = bound(&control_socket(data, mute.0.id()));

        let (said, lines) = tried(&desk, &machine, "[network]\nmode = \"none\"\n");
        assert_eq!(lines, ["demo GET api.test/v1 allowed refused - x1"]);
        let silent = said["silent"].as_array().unwrap();
        assert_eq!(silent.len(), 2, "{said}");
        let unread = silent[0].as_str().unwrap();
        assert!(unread.starts_with("1: invalid utf-8"), "{unread}");
        assert_eq!(silent[1], format!("{}: no answer in time", mute.0.id()));
        assert_eq!(said["sessions"], 1);
    }

    /// The page lists so many changes, and says how many it leaves out.
    #[test]
    fn the_changes_past_those_listed_are_counted() {
        let (desk, machine) = at_work();
        let project = desk.project();
        let was = Was {
            project: &project,
            app: None,
            pid: 1,
            ticks: 7,
        };
        let record = was.record(control_dir(machine.data.path()));
        let log = LogRing::new(4).with_record(Some(record));
        let asks = |n: usize| {
            let (path, plane) = (format!("/{n}"), Plane::Agent);
            let to = ("api.test", &*path);
            answered(&log, "GET", to, Proto::Https, plane, LogVerdict::Allow);
        };
        for (more, asked) in [(0, 0..CHANGES_MAX), (1, CHANGES_MAX..CHANGES_MAX + 1)] {
            asked.for_each(asks);
            let (said, lines) = tried(&desk, &machine, "[network]\nmode = \"none\"\n");
            assert_eq!((lines.len(), &said["more"]), (CHANGES_MAX, &json!(more)));
            assert_eq!(said["changed"], CHANGES_MAX + more);
        }
    }

    /// The page names a project by its real path, and a session may have been started through a link
    /// to it.
    #[test]
    fn a_session_started_through_a_link_is_one_of_the_project() {
        let desk = Desk::new();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved(SAVED);
        let link = desk.config_dir().join("link");
        std::os::unix::fs::symlink(desk.project(), &link).unwrap();
        let machine = Machine::on(&link);
        asked(&machine.log, "GET", "api.test", Proto::Https, Plane::Agent);
        assert_eq!(tried(&desk, &machine, SAVED).0["requests"], 1);
        let elsewhere = Machine::on(&desk.config_dir());
        asked(
            &elsewhere.log,
            "GET",
            "api.test",
            Proto::Https,
            Plane::Agent,
        );
        assert_eq!(tried(&desk, &elsewhere, SAVED).0["requests"], 0);
    }

    /// The folder of a session can be on a share whose server is gone, where a look never ends. The
    /// sessions whose folder needs none are tried, and the others are told as left out.
    #[test]
    fn a_folder_not_looked_at_in_time_is_told_and_keeps_no_other_from_being_tried() {
        let of = |project: &str| {
            let runtime = SessionRuntime::Project;
            Session::current(project.into(), Kind::Run, runtime).unwrap()
        };
        let running = || vec![of("/work/shop"), of("/share/far"), of("/gone")];
        let sorted = |real: fn(&Path) -> Option<Option<PathBuf>>| {
            let looked = |dirs: Vec<PathBuf>| dirs.iter().map(|dir| real(dir)).collect();
            let (here, untold) = those_of(Path::new("/work/shop"), running(), looked);
            let here: Vec<_> = here.into_iter().map(|s| s.project).collect();
            (here, untold.join("\n"))
        };
        let [shop, far] = ["/work/shop", "/share/far"].map(PathBuf::from);
        let me = std::process::id();
        let silent = ["/share/far", "/gone"]
            .map(|dir| format!("{me}: its folder, {dir}, was not looked at in time"));
        assert_eq!(sorted(|_| None), (vec![shop.clone()], silent.join("\n")));
        let leads = |dir: &Path| Some(dir.ends_with("far").then(|| "/work/shop".into()));
        assert_eq!(sorted(leads), (vec![shop, far], String::new()));
    }

    /// Settings no launch reads yet are no base to compare with: each request would seem to change,
    /// for the approval and not for the edit.
    #[test]
    fn a_change_over_settings_that_wait_for_an_approval_is_not_tried() {
        let (desk, machine) = at_work();
        std::fs::write(desk.config(), format!("{SAVED}# more\n")).unwrap();
        let base = desk.get("document", json!({ "target": { "kind": "project" } }))["base"].clone();
        let args = json!({
            "project": desk.project(), "target": { "kind": "project" }, "base": base, "text": SAVED,
        });
        let (status, answer) = machine.call("trial", args);
        assert_eq!(status, 409, "{answer}");
        assert!(answer.to_string().contains("not approved"), "{answer}");
    }

    #[test]
    fn only_the_settings_of_a_project_are_tried() {
        let (desk, machine) = at_work();
        let args = json!({
            "project": desk.project(), "target": { "kind": "global" }, "base": "", "text": "",
        });
        assert_eq!(machine.call("trial", args).0, 422);
    }
}

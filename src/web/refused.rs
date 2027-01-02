//! Why a session was refused something, and the rule that would let it through; or, of something
//! it was let do, the rule that would refuse it.
//!
//! A line of the activity that says so comes with what a rule is made of ([`told`]), and the page
//! gives that back when the person asks about the line ([`about`], [`block`]). Nothing is written,
//! and the session is not asked: the rule is laid as the one of an answer is ([`always`]), for the
//! person to read before it is saved.
//!
//! A rule is offered for what the rules of the project decide, and for nothing else. No rule lets
//! through what a guard stopped. What a task or a build asked for is declared with it, and a rule of
//! the project would open to the sandbox what nobody asked about the sandbox. The programs a task
//! runs are never among the lines: each run of one keeps a log of its own, which its session does
//! not serve or record.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::always::{self, Asked, Launches};
use super::api::{Answer, project_dir};
use super::http::Response;
use crate::allowlist::is_request_host;
use crate::cli::logs::{About, Row, Tone};
use crate::sandbox::control::{Plane, Proto};
use crate::sandbox::proclearn::rule_for_listed;
use crate::sandbox::{ProcGranularity, reason_in_words};

/// The reasons that come from the rules of a session, or from the person they ask. A rule changes
/// these, and no other.
const RULED: [&str; 6] = [
    "denied-default",
    "denied-method",
    "http2-ask-unsupported",
    ASKED,
    LATE,
    BY_RULE,
];

/// The reason of what a `deny` rule names, which no rule given to the session beats.
const BY_RULE: &str = "denied-by-rule";

/// The reason of what a person refused, or left without an answer. The session may hold a `deny`
/// since, and asks about the next one otherwise.
const ASKED: &str = "asked-denied";

/// The reason of what a person allowed once the program had given up on it. It was not sent, and the
/// next try is asked about again unless a rule lets it through.
const LATE: &str = "asked-abandoned";

/// How many addresses and programs a page is told about at once.
const SORTED_MAX: usize = 100;

/// What the page gives back to ask about `row`, for a request or a program that was refused, or
/// that was let through and that a rule can refuse.
pub(super) fn told(row: &Row) -> Json {
    match &row.about {
        Some(of) if row.tone() == Tone::Let && deniable(of) => {}
        _ if row.tone() == Tone::Refused => {}
        _ => return Json::Null,
    }
    match &row.about {
        Some(About::Request(of)) => json!({
            "kind": "request",
            "host": of.host,
            "port": of.port,
            "proto": of.proto.as_str(),
            "method": of.method,
            "path": of.path,
            "reason": of.reason,
            "plane": of.plane.as_wire(),
        }),
        Some(About::Program(of)) => json!({
            "kind": "program", "path": of.command,
        }),
        None => Json::Null,
    }
}

/// Whether a rule of the project can refuse what the sandbox was let do.
fn deniable(of: &About) -> bool {
    match of {
        About::Request(of) => {
            matches!(of.proto, Proto::Https | Proto::Http)
                && of.plane == Plane::Agent
                && is_request_host(&of.host)
        }
        About::Program(of) => rule_for_listed(&of.command, ProcGranularity::Name).is_ok(),
    }
}

/// What a session was refused or let do, as [`told`] gave it, and the launches a rule for it is for.
#[derive(Deserialize)]
pub(super) struct Decided {
    project: String,
    app: Option<String>,
    #[serde(flatten)]
    what: What,
}

impl Decided {
    fn launches<'a>(&'a self, project: &'a Path) -> Launches<'a> {
        launches(project, self.app.as_deref())
    }
}

impl Refusals {
    fn launches<'a>(&'a self, project: &'a Path) -> Launches<'a> {
        launches(project, self.app.as_deref())
    }
}

/// The launches a rule for what a session did is for: those of its `project`, or of its `app` there.
fn launches<'a>(project: &'a Path, app: Option<&'a str>) -> Launches<'a> {
    Launches {
        project,
        app,
        asked: false,
    }
}

/// The request or the program a line is about.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum What {
    Request {
        host: String,
        port: u16,
        proto: String,
        method: Option<String>,
        path: Option<String>,
        reason: String,
        plane: Option<String>,
    },
    Program {
        path: String,
    },
}

impl What {
    /// Why it was refused, whether rules decided of that, and whether one given to its session beats
    /// what did.
    fn refusal(&self) -> (&'static str, bool, bool) {
        match self {
            What::Request { reason, .. } => (
                reason_in_words(reason),
                RULED.contains(&reason.as_str()),
                reason != BY_RULE && reason != ASKED,
            ),
            // One is refused by a `deny` rule alone, which no rule given to the session beats.
            What::Program { .. } => {
                let why = "the program rules of its session do not let it start";
                (why, true, false)
            }
        }
    }

    /// What a rule that lets it through is made of, or what the page is told where none does.
    fn opened(&self) -> Result<Asked, Json> {
        let (_, ruled, _) = self.refusal();
        if ruled {
            return self.asked();
        }
        let Some(why) = self.set_elsewhere() else {
            return Err(Json::Null);
        };
        Err(match self.asked() {
            Ok(asked) if asked.never_reached() => always::none(always::NEVER_REACHED),
            Err(said) if !said.is_null() => said,
            _ => why,
        })
    }

    /// Of what a guard stopped, what the page is told where the settings have a say in it all the
    /// same: no rule is offered, and it is not said that none would do.
    fn set_elsewhere(&self) -> Option<Json> {
        let What::Request { reason, .. } = self else {
            return None;
        };
        Some(match reason.as_str() {
            "ssrf-blocked" => always::none_but_at(
                "one that names this exact host opens a private address, and none opens a \
                 link-local one",
                "network",
            ),
            "ip-literal" => always::none_but_at(
                "a `tcp://` rule would open this address raw, and sbx would read nothing of what \
                 goes through",
                "network",
            ),
            "by-mismatch" => always::none(
                "the settings hold this address for the programs they name, in \
                 `[network.reserve]` or with the credential for it",
            ),
            _ => return None,
        })
    }

    /// What a rule for this is made of, or, where the rules of the project have none for it, what the
    /// page is told in its place.
    fn asked(&self) -> Result<Asked, Json> {
        let (host, port, proto, method, path, plane) = match self {
            What::Request {
                host,
                port,
                proto,
                method,
                path,
                plane,
                ..
            } => (host, *port, proto, method, path, plane),
            What::Program { path } => {
                let rule =
                    rule_for_listed(path, ProcGranularity::Path).map_err(|no| always::none(&no))?;
                return Ok(Asked::Program {
                    path: path.clone(),
                    rule: rule.to_string(),
                });
            }
        };
        let (not_its_own, section) = match Plane::parse(plane.as_deref().unwrap_or_default()) {
            Plane::Agent => ("", ""),
            Plane::Task => (
                "one of its tasks asked for it, and what a task reaches is set with the task",
                "tasks",
            ),
            Plane::Build => (
                "it was asked for while its image was built, and a rule would apply to the sandbox \
                 as well",
                "network",
            ),
            Plane::Unknown => (
                "its session does not say whether the sandbox asked for it, or one of its tasks",
                "network",
            ),
        };
        if !not_its_own.is_empty() {
            return Err(always::none_but_at(not_its_own, section));
        }
        let proto = Proto::parse(proto);
        if !matches!(proto, Proto::Https | Proto::Http) {
            return Err(Json::Null);
        }
        if !is_request_host(host) {
            return Err(always::none("no rule can name its host"));
        }
        let each = vec![(
            method.clone().unwrap_or_default(),
            path.clone().unwrap_or_else(|| "/".into()),
        )];
        Ok(Asked::Requests {
            proto,
            host: host.clone(),
            port,
            each,
        })
    }
}

/// Why it was refused, the rule that has later launches let it through, and the one that has its
/// session do so, where there are any.
pub(super) fn about(args: &Decided) -> Answer {
    let project = project_dir(&args.project)?;
    let (why, _, given) = args.what.refusal();
    let asked = match args.what.opened() {
        Ok(asked) => asked,
        Err(rule) => return Ok(json!({ "why": why, "rule": rule, "session": null })),
    };
    let rule = always::plan(&args.launches(&project), true, &asked);
    let given = given.then(|| for_session(&rule, &asked));
    Ok(json!({ "why": why, "rule": rule, "session": given }))
}

/// The rule that has a session allow `asked`, where `rule` is what later launches are offered for it.
/// The one that is written reads the methods the same way in the session, and so does the one that
/// lets the later launches through already. None beats a `deny` of the configuration.
fn for_session(rule: &Json, asked: &Asked) -> Option<String> {
    let written = rule["rule"].as_str().map(str::to_string);
    let free = rule["by"].is_null();
    free.then(|| written.or_else(|| asked.rules(true).last()))
        .flatten()
}

/// All that a session was refused and that is looked at together, and the launches the rules for it
/// are for.
#[derive(Deserialize)]
pub(super) struct Refusals {
    project: String,
    app: Option<String>,
    of: Vec<What>,
}

/// One address or one program among the refusals.
struct Gathered {
    whys: Vec<&'static str>,
    asked: Result<Asked, Json>,
    /// Whether a rule given to the session beats what refused each of them.
    given: bool,
    /// Which of the refusals are about it.
    of: Vec<usize>,
}

/// The addresses and the programs `of` is about, each once, in the order they come. What a rule lets
/// through is kept apart from what none does, and a WebSocket from the requests to the same address:
/// one rule does not open both.
fn gathered(of: &[What]) -> Vec<Gathered> {
    let mut items: Vec<Gathered> = Vec::new();
    let mut places = HashMap::new();
    for (at, what) in of.iter().enumerate() {
        let (why, _, given) = what.refusal();
        let asked = what.opened();
        let named = match what {
            What::Request {
                host,
                port,
                proto,
                method,
                ..
            } => (host, Some((*port, proto, method.as_deref() == Some("WS")))),
            What::Program { path } => (path, None),
        };
        let none = asked.as_ref().err().map(|none| (why, none.to_string()));
        let place = *places.entry((named, none)).or_insert(items.len());
        let Some(item) = items.get_mut(place) else {
            items.push(Gathered {
                whys: vec![why],
                asked,
                given,
                of: vec![at],
            });
            continue;
        };
        item.of.push(at);
        item.given &= given;
        if !item.whys.contains(&why) {
            item.whys.push(why);
        }
        if let (Ok(Asked::Requests { each, .. }), Ok(Asked::Requests { each: more, .. })) =
            (&mut item.asked, asked)
        {
            each.extend(more);
        }
    }
    items
}

/// Each address and program among the refusals, with the rule that has later launches let it through
/// and the one that has its session do so, where there are any.
pub(super) fn sorted(args: &Refusals) -> Answer {
    let project = project_dir(&args.project)?;
    let mut items = gathered(&args.of);
    let left = items.len().saturating_sub(SORTED_MAX);
    items.truncate(SORTED_MAX);
    let asked = items.iter().filter_map(|item| item.asked.as_ref().ok());
    let (rules, none) = match always::rules_for(&args.launches(&project), asked) {
        Ok(rules) => (rules, Json::Null),
        Err(none) => (Vec::new(), none),
    };
    let mut rules = rules.into_iter();
    let told: Vec<Json> = items
        .iter()
        .map(|item| {
            let (rule, session) = match &item.asked {
                Ok(asked) => {
                    let rule = rules.next().unwrap_or_default();
                    let session = item.given.then(|| for_session(&rule, asked));
                    (rule, session.flatten())
                }
                Err(none) => (none.clone(), None),
            };
            json!({ "why": item.whys, "rule": rule, "session": session, "of": item.of })
        })
        .collect();
    Ok(json!({ "items": told, "none": none, "left": left }))
}

/// What writing the rules for all these refusals at once would do, or why none can be.
pub(super) fn laid(args: &Refusals) -> Answer {
    let project = project_dir(&args.project)?;
    let items = gathered(&args.of);
    if items.len() > SORTED_MAX {
        let why =
            format!("rules are written for {SORTED_MAX} addresses and programs at most at once");
        return Err(Response::refusal(422, &why));
    }
    let asked: Result<Vec<Asked>, Json> = items.into_iter().map(|item| item.asked).collect();
    Ok(match asked {
        Ok(asked) => always::plan_all(&args.launches(&project), &asked),
        Err(Json::Null) => always::none("no rule lets one of these through"),
        Err(why) => why,
    })
}

/// The rule that has later launches refuse what the session was let do, and the one that has its
/// session refuse it from then on: a `deny` wins over whatever let it through.
///
/// A program is refused by its name, which holds wherever its file is. A name is looked for in one
/// folder after the other, and the session logs each try alike: the line may be about a file that is
/// not there, which a rule for that path alone would refuse to no effect. That narrower rule comes
/// as `file`, where there is one.
pub(super) fn block(args: &Decided) -> Answer {
    let project = project_dir(&args.project)?;
    let refusing = |asked: Result<Asked, Json>| match asked {
        Ok(asked) => json!({
            "rule": always::plan(&args.launches(&project), false, &asked),
            "session": asked.rules(false).last(),
        }),
        Err(rule) => json!({ "rule": rule, "session": null }),
    };
    if let What::Program { path } = &args.what {
        let mut said = refusing(any_named(path));
        said["file"] = args
            .what
            .asked()
            .map_or(Json::Null, |one| refusing(Ok(one)));
        return Ok(said);
    }
    let mut asked = args.what.asked();
    // The rule is for the address: launches that would refuse this method alone, and still read
    // there, are not told to refuse it already.
    if let Ok(Asked::Requests { each, .. }) = &mut asked {
        let read = each.iter().map(|(_, path)| ("GET".into(), path.clone()));
        each.extend(read.collect::<Vec<_>>());
    }
    Ok(refusing(asked))
}

/// What a rule for every program that has the name of `path` is made of. The rules in force are
/// asked about the name alone: one for a single file does not speak for the others.
fn any_named(path: &str) -> Result<Asked, Json> {
    let name = rule_for_listed(path, ProcGranularity::Name).map_err(|no| always::none(&no))?;
    Ok(Asked::Program {
        path: name.to_string(),
        rule: name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::api::tests::Desk;
    use super::super::live::tests::Machine;
    use super::*;
    use crate::sandbox::control::{HttpVer, LogVerdict, RpcKind};

    /// The line of a request of `method` to `api.test` that was refused, as the page has it.
    fn request(proto: Proto, port: u16, method: &str, reason: &str, plane: Plane) -> Json {
        let verdict = match RULED.contains(&reason) && reason != LATE {
            true => LogVerdict::Deny,
            false => LogVerdict::Blocked,
        };
        logged(
            "api.test",
            verdict,
            proto,
            port,
            Some(method),
            reason,
            plane,
        )
    }

    /// The line of one to `host` that was let through.
    fn passed(host: &str, proto: Proto, port: u16, method: &str, plane: Plane) -> Json {
        let allow = LogVerdict::Allow;
        logged(host, allow, proto, port, Some(method), "allowed", plane)
    }

    /// The line of what was asked with `method`, or of a connection that was stopped before any
    /// request was read on it.
    fn logged(
        host: &str,
        verdict: LogVerdict,
        proto: Proto,
        port: u16,
        method: Option<&str>,
        reason: &str,
        plane: Plane,
    ) -> Json {
        let machine = Machine::new();
        machine.log.push(
            false,
            host,
            port,
            method,
            method.map(|_| "/v1"),
            verdict,
            reason,
            proto,
            HttpVer::H1,
            RpcKind::None,
            plane,
        );
        line(&machine)["about"].clone()
    }

    /// The last line of what `machine` did.
    fn line(machine: &Machine) -> Json {
        let session = &machine.get("live", json!({}))["sessions"][0];
        let args = json!({ "pid": session["pid"], "start": session["start"] });
        let told = machine.get("journal", args);
        told["rows"].as_array().unwrap().last().unwrap().clone()
    }

    impl Desk {
        /// What is said of `about`, asked by a session of `app` or of the project itself.
        fn refused(&self, app: Option<&str>, about: &Json) -> Json {
            let mut args = about.clone();
            args["app"] = json!(app);
            self.get("refused", args)
        }

        /// What refuses `about`, which was let through.
        fn block(&self, app: Option<&str>, about: &Json) -> Json {
            let mut args = about.clone();
            args["app"] = json!(app);
            self.get("block", args)
        }

        /// Save the rule that was `said`, as the page does.
        fn saves(&self, said: &Json) {
            let write = json!({
                "target": { "kind": "project" }, "base": said["rule"]["base"],
                "text": said["rule"]["text"], "trust": true,
            });
            assert_eq!(self.call("apply", write).0, 200, "{said}");
        }
    }

    const REFUSES: &str = "[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";

    #[test]
    fn what_the_rules_refuse_comes_with_the_rule_that_lets_it_through() {
        for (proto, port, method, reason, rule, session) in [
            (
                Proto::Https,
                443,
                "GET",
                "denied-default",
                "api.test",
                "api.test",
            ),
            (
                Proto::Https,
                8443,
                "POST",
                "denied-default",
                "api.test:8443",
                "api.test:8443",
            ),
            // In the clear, which a rule that names no scheme never opens.
            (
                Proto::Http,
                80,
                "GET",
                "denied-default",
                "http://api.test",
                "http://api.test",
            ),
            (
                Proto::Http,
                8080,
                "GET",
                "denied-default",
                "http://api.test:8080",
                "http://api.test:8080",
            ),
            // A rule that opens the address does not open a WebSocket there.
            (
                Proto::Https,
                443,
                "WS",
                "denied-method",
                "{WS} api.test",
                "{WS} api.test",
            ),
            // Nobody is asked about a request over HTTP/2: the rule is the one answer there is.
            (
                Proto::Https,
                443,
                "GET",
                "http2-ask-unsupported",
                "api.test",
                "api.test",
            ),
        ] {
            let desk = Desk::new();
            desk.approved(REFUSES);
            let about = request(proto, port, method, reason, Plane::Agent);
            let said = desk.refused(None, &about);
            assert_eq!(said["rule"]["rule"], rule, "{said}");
            assert_eq!(said["session"], session, "{said}");
            assert_eq!(said["rule"]["stops"], json!([]), "{said}");
            assert!(
                !said["rule"]["notes"].to_string().contains("does not ask"),
                "the rules refuse, and are not said to have to ask: {said}"
            );
            desk.saves(&said);
            let now = desk.refused(None, &about);
            let written = crate::allowlist::classify(rule).unwrap().to_string();
            let already = json!({ "already": true, "rule": written });
            assert_eq!(now["rule"], already, "{now}");
            assert_eq!(now["session"], written, "{now}");
        }
    }

    /// The session keeps the rules it was started with, and is given the one that was written, which
    /// may be narrower than any that is offered.
    #[test]
    fn a_session_is_given_the_rule_that_lets_later_launches_through() {
        let desk = Desk::new();
        desk.approved("[network]\nmode = \"deny\"\nallow = [\"{GET} api.test/v1\"]\n");
        let mut about = request(Proto::Https, 443, "GET", "denied-default", Plane::Agent);
        about["path"] = json!("/v1");
        let said = desk.refused(None, &about);
        assert_eq!(said["rule"]["already"], true, "{said}");
        assert_eq!(said["session"], "{GET} https://api.test/v1", "{said}");
    }

    #[test]
    fn a_method_an_address_is_not_open_to_takes_a_rule_for_every_method() {
        let desk = Desk::new();
        desk.approved("[network]\nmode = \"deny\"\nallow = [\"{GET} api.test\"]\n");
        let about = request(Proto::Https, 443, "POST", "denied-method", Plane::Agent);
        let said = desk.refused(None, &about);
        assert_eq!(said["rule"]["rule"], "api.test", "{said}");
        assert_eq!(said["why"], reason_in_words("denied-method"));

        desk.write_global(
            "apps/demo.toml",
            "cmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"api.test\"]\n",
        );
        let said = desk.refused(Some("demo"), &about);
        assert_eq!(said["rule"]["rule"], "{*} api.test", "{said}");
        assert_eq!(said["session"], "{*} api.test", "{said}");
    }

    /// A rule for what a guard stopped would do nothing, or undo what the guard is for.
    #[test]
    fn what_no_rule_decides_is_explained_and_nothing_is_offered() {
        let desk = Desk::new();
        desk.approved(REFUSES);
        for reason in ["outbound-secret", "host-mismatch"] {
            let about = request(Proto::Https, 443, "GET", reason, Plane::Agent);
            let said = desk.refused(None, &about);
            assert_eq!(said["why"], reason_in_words(reason));
            assert_eq!(
                (&said["rule"], &said["session"]),
                (&Json::Null, &Json::Null)
            );
        }
    }

    /// A guard stopped it, and the settings are what the guard goes by: that no rule is offered is
    /// not that none would do.
    #[test]
    fn what_a_guard_stopped_and_the_settings_can_open_is_told_apart() {
        let desk = Desk::new();
        desk.approved(REFUSES);
        let asks = |(reason, proto, method), plane, host: &str| {
            let stopped = LogVerdict::Blocked;
            let about = [logged(host, stopped, proto, 443, method, reason, plane)];
            let said = desk.refused(None, &about[0]);
            let sorted = &desk.several("sort", None, &about)["items"][0];
            assert_eq!(said["rule"], sorted["rule"], "{said}");
            assert_eq!(said["session"], Json::Null, "{said}");
            assert!(said["rule"]["rule"].is_null(), "{said}");
            let all = desk.several("lay", None, &about);
            assert_eq!(all, said["rule"], "{said}");
            said["rule"].clone()
        };
        let (network, get) = (Some("network"), Some("GET"));
        for (host, line, says, section) in [
            (
                "api.test",
                ("ssrf-blocked", Proto::Https, get),
                "names this exact host",
                network,
            ),
            (
                "10.0.0.5",
                ("ssrf-blocked", Proto::Http, get),
                "names this exact host",
                network,
            ),
            (
                "api.test",
                ("ssrf-blocked", Proto::Tcp, None),
                "names this exact host",
                network,
            ),
            (
                "192.0.2.7",
                ("ip-literal", Proto::Https, None),
                "`tcp://` rule",
                network,
            ),
            (
                "2001:db8::7",
                ("ip-literal", Proto::Https, None),
                "`tcp://` rule",
                network,
            ),
            (
                "api.test",
                ("by-mismatch", Proto::Https, get),
                "`[network.reserve]`",
                None,
            ),
            (
                "api.test",
                ("by-mismatch", Proto::Https, None),
                "`[network.reserve]`",
                None,
            ),
            (
                "api.test",
                ("by-mismatch", Proto::Tcp, None),
                "`[network.reserve]`",
                None,
            ),
        ] {
            let told = asks(line, Plane::Agent, host);
            assert!(
                told["why"].as_str().unwrap().contains(says),
                "{line:?}: {told}"
            );
            assert_eq!(told["at"]["section"].as_str(), section, "{line:?}: {told}");
            // What a task reaches is set with the task, whatever stopped it.
            let task = asks(line, Plane::Task, host);
            assert_eq!(task["at"]["section"], "tasks", "{line:?}: {task}");
            // No rule of any kind opens these.
            for never in ["169.254.169.254", "fe80::1"] {
                if line.1 != Proto::Tcp {
                    let told = asks(line, Plane::Agent, never);
                    assert_eq!(told["why"], always::NEVER_REACHED, "{line:?}: {told}");
                }
            }
        }
    }

    #[test]
    fn what_the_sandbox_did_not_ask_for_itself_gets_no_rule_of_the_project() {
        let desk = Desk::new();
        desk.approved(REFUSES);
        for (plane, says) in [
            (Plane::Task, "tasks"),
            (Plane::Build, "image"),
            (Plane::Unknown, "does not say"),
        ] {
            let about = request(Proto::Https, 443, "GET", "denied-default", plane);
            let said = desk.refused(None, &about);
            let why = said["rule"]["why"].as_str().unwrap();
            assert!(why.contains(says), "{why}");
            assert!(said["rule"]["text"].is_null(), "{said}");
            assert_eq!(said["session"], Json::Null, "{said}");
        }
    }

    /// The next one is asked about, or decided by the `deny` the person had the session hold: an
    /// `allow` given to it would be of no use, or of no effect.
    #[test]
    fn what_a_person_refused_gets_a_rule_for_later_launches_alone() {
        let desk = Desk::new();
        desk.approved("network = \"ask\"\n");
        let about = request(Proto::Https, 443, "GET", ASKED, Plane::Agent);
        let said = desk.refused(None, &about);
        assert_eq!(said["rule"]["rule"], "api.test", "{said}");
        assert_eq!(said["session"], Json::Null, "{said}");
    }

    /// The person let it through, too late for the program that asked: a rule lets its next try
    /// through, in the session and in later launches.
    #[test]
    fn what_was_allowed_too_late_gets_a_rule_for_the_next_try() {
        let desk = Desk::new();
        desk.approved("network = \"ask\"\n");
        let about = request(Proto::Https, 443, "POST", LATE, Plane::Agent);
        let said = desk.refused(None, &about);
        assert!(
            said["why"].as_str().unwrap().contains("stopped waiting"),
            "{said}"
        );
        assert_eq!(said["rule"]["rule"], "api.test", "{said}");
        assert_eq!(said["session"], "api.test", "{said}");
    }

    /// An `allow` given to a session loses to the `deny` it was started with, as one that is saved
    /// does.
    #[test]
    fn what_a_deny_rule_names_is_not_offered_an_allow() {
        let desk = Desk::new();
        desk.approved(
            "[network]\nmode = \"deny\"\ndeny = [\"*.test\"]\n[proc]\nmode = \"enforce\"\ndeny = [\"gi?\"]\n",
        );
        let about = request(Proto::Https, 443, "GET", "denied-by-rule", Plane::Agent);
        let program = json!({ "kind": "program", "path": "/usr/bin/git" });
        for (about, by, section) in [
            (about, "https://*.test", "network"),
            (program, "gi?", "programs"),
        ] {
            let said = desk.refused(None, &about);
            assert_eq!(said["rule"]["by"], by, "{said}");
            assert!(said["rule"]["why"].as_str().unwrap().contains(by), "{said}");
            let at = json!({ "scope": { "kind": "project" }, "section": section });
            assert_eq!(said["rule"]["at"], at, "{said}");
            assert_eq!(said["session"], Json::Null, "{said}");
        }
    }

    /// Its session refused it by a rule: one that is gone, or one given to that session alone.
    #[test]
    fn a_program_no_rule_names_any_more_is_said_to_start_or_to_be_asked_about() {
        let machine = Machine::new();
        machine.execs.push_verdict(1, "", "/usr/bin/jq", "deny");
        let about = line(&machine)["about"].clone();
        assert_eq!(about, json!({ "kind": "program", "path": "/usr/bin/jq" }));
        let desk = Desk::new();
        desk.approved("[proc]\nmode = \"enforce\"\ndeny = [\"git\"]\n");
        let said = desk.refused(None, &about);
        assert_eq!(said["rule"], json!({ "already": true }), "{said}");
        assert_eq!(said["session"], Json::Null, "{said}");
        desk.approved("[proc]\nmode = \"ask\"\n");
        assert_eq!(desk.refused(None, &about)["rule"]["rule"], "/usr/bin/jq");
        // A loader is listed with the program it was to run, which is the name of no file.
        let listed = json!({ "kind": "program", "path": "/lib/ld.so /usr/bin/jq" });
        let said = desk.refused(None, &listed);
        assert!(said["rule"]["why"].is_string(), "{said}");
    }

    /// The host of a request was chosen from inside the cage.
    #[test]
    fn a_host_no_rule_can_name_gets_none() {
        let desk = Desk::new();
        desk.approved(REFUSES);
        for host in ["*.test", "api.test/v1", "{*} api.test", ""] {
            let mut about = request(Proto::Https, 443, "GET", "denied-default", Plane::Agent);
            about["host"] = json!(host);
            let said = desk.refused(None, &about);
            assert!(said["rule"]["text"].is_null(), "{host}: {said}");
            assert_eq!(said["session"], Json::Null, "{host}: {said}");
        }
    }

    /// The proxy connects to none of these, whatever rule names them, and to a private address that
    /// one names. What later launches would let through already is told the same way.
    #[test]
    fn an_address_no_rule_opens_gets_none() {
        for (rules, host, opens) in [
            (REFUSES, "169.254.169.254", false),
            (REFUSES, "fe80::1", false),
            (REFUSES, "224.0.0.1", false),
            (REFUSES, "0.0.0.0", false),
            ("[network]\nmode = \"allow\"\n", "169.254.169.254", false),
            (REFUSES, "10.0.0.5", true),
        ] {
            let desk = Desk::new();
            desk.approved(rules);
            let mut about = request(Proto::Http, 80, "GET", "denied-default", Plane::Agent);
            about["host"] = json!(host);
            let said = desk.refused(None, &about);
            let sorted = &desk.several("sort", None, &[about.clone()])["items"][0];
            for said in [&said, sorted] {
                assert_eq!(said["rule"]["rule"].is_string(), opens, "{host}: {said}");
                assert_eq!(said["session"].is_string(), opens, "{host}: {said}");
                let why = said["rule"]["why"].as_str().unwrap_or_default();
                assert_eq!(why.contains("link-local"), !opens, "{host}: {said}");
            }
            // One that was let through all the same is denied like any other.
            let mut let_out = passed(host, Proto::Http, 80, "GET", Plane::Agent);
            let_out["host"] = json!(host);
            let denies = desk.block(None, &let_out);
            assert!(denies["session"].is_string(), "{host}: {denies}");
            assert_eq!(denies["rule"]["why"], Json::Null, "{host}: {denies}");
        }
    }

    /// The rule covers the whole of the address, whatever let the request through, and later launches
    /// refuse it once it is written.
    #[test]
    fn what_was_let_through_comes_with_the_rule_that_refuses_it() {
        let lets = |rule: &str| format!("[network]\nmode = \"deny\"\nallow = [\"{rule}\"]\n");
        let any = "[network]\nmode = \"allow\"\ndeny = [\"evil.test\"]\n".to_string();
        let (https, http) = (Proto::Https, Proto::Http);
        for (host, proto, port, method, under, rule) in [
            ("api.test", https, 443, "GET", lets("api.test"), "api.test"),
            (
                "api.test",
                https,
                8443,
                "POST",
                lets("*.test:*"),
                "api.test:8443",
            ),
            (
                "api.test",
                http,
                80,
                "GET",
                lets("http://api.test"),
                "http://api.test",
            ),
            (
                "api.test",
                https,
                443,
                "WS",
                lets("{WS} api.test"),
                "api.test",
            ),
            ("api.test", https, 443, "GET", any, "api.test"),
            // One sbx opens by itself, which no `allow` names.
            (
                "github.com",
                https,
                443,
                "GET",
                lets("api.test"),
                "github.com",
            ),
        ] {
            let desk = Desk::new();
            desk.approved(&under);
            let about = passed(host, proto, port, method, Plane::Agent);
            let said = desk.block(None, &about);
            assert_eq!(said["rule"]["rule"], rule, "{under}: {said}");
            assert_eq!(said["session"], rule, "{said}");
            assert_eq!(said["rule"]["stops"], json!([]), "{said}");
            desk.saves(&said);
            let now = desk.block(None, &about);
            assert_eq!(now["rule"], json!({ "already": true }), "{under}: {now}");
            // Its session keeps the rules it was started with.
            assert_eq!(now["session"], rule, "{now}");
        }
    }

    #[test]
    fn a_program_that_was_let_start_comes_with_the_rule_that_refuses_it() {
        let machine = Machine::new();
        machine.execs.push_verdict(1, "", "/usr/bin/jq", "allow");
        let about = line(&machine)["about"].clone();
        let desk = Desk::new();
        desk.approved("[proc]\nmode = \"ask\"\nallow = [\"jq\"]\n");
        let said = desk.block(None, &about);
        for (said, rule) in [(&said, "jq"), (&said["file"], "/usr/bin/jq")] {
            assert_eq!(said["rule"]["rule"], rule, "{said}");
            assert_eq!(said["session"], rule, "{said}");
        }
        let already = json!({ "already": true });
        // The rule for one file leaves the others of that name, and the one for the name none.
        desk.saves(&said["file"]);
        let one = desk.block(None, &about);
        assert_eq!(one["file"]["rule"], already, "{one}");
        assert_eq!(one["rule"]["rule"], "jq", "{one}");
        desk.saves(&one);
        let all = desk.block(None, &about);
        assert_eq!(all["file"]["rule"], already, "{all}");
        assert_eq!(all["rule"], already, "{all}");
    }

    /// A mode that enforces nothing lets a program start whatever the rules beside it name: they
    /// refuse nothing already, and one more would refuse nothing either.
    #[test]
    fn a_deny_rule_that_nothing_enforces_is_not_said_to_refuse() {
        let desk = Desk::new();
        for mode in ["observe", "off"] {
            desk.approved(&format!("[proc]\nmode = \"{mode}\"\ndeny = [\"curl\"]\n"));
            let said = desk.block(None, &started("/usr/bin/curl"));
            for said in [&said, &said["file"]] {
                let why = said["rule"]["why"].as_str().unwrap_or_default();
                let told = format!("the `[proc]` mode is `{mode}`, which ignores allow/deny rules");
                assert!(why.starts_with(&told), "{said}");
            }
            // One its session refused starts in the launches to come.
            let said = desk.refused(None, &started("/usr/bin/curl"));
            assert_eq!(said["rule"], json!({ "already": true }), "{said}");
        }
        desk.approved("[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n");
        let said = desk.block(None, &started("/usr/bin/curl"));
        assert_eq!(said["rule"], json!({ "already": true }), "{said}");
    }

    /// The grammar of the rules has no way to write a `*` of a path. The name is refused all the
    /// same, and what has neither has no button.
    #[test]
    fn a_program_whose_path_no_rule_can_name_is_refused_by_its_name() {
        let machine = Machine::new();
        machine.execs.push_verdict(1, "", "/opt/*/jq", "allow");
        let about = line(&machine)["about"].clone();
        let desk = Desk::new();
        desk.approved("[proc]\nmode = \"enforce\"\n");
        let said = desk.block(None, &about);
        assert_eq!(said["rule"]["rule"], "jq", "{said}");
        assert_eq!(said["session"], "jq", "{said}");
        assert_eq!(said["file"], Json::Null, "{said}");
        machine.execs.push_verdict(1, "", "/opt/bin/j*", "allow");
        assert_eq!(line(&machine)["about"], Json::Null);
        let said = desk.block(None, &started("/opt/bin/j*"));
        assert!(said["rule"]["why"].is_string(), "{said}");
        assert_eq!(said["session"], Json::Null, "{said}");
    }

    /// The rule is written for the app alone, which keeps the ones of its own file. Without a rule for
    /// later launches there is still the one for the session.
    #[test]
    fn what_an_app_was_let_do_is_refused_to_that_app() {
        let desk = Desk::new();
        desk.write_global(
            "apps/demo.toml",
            "cmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"api.test\"]\n",
        );
        desk.approved("[network]\nmode = \"deny\"\n");
        // Its rule opens the address to `GET` and `HEAD` alone, and the session had one of its own.
        let about = passed("api.test", Proto::Https, 443, "POST", Plane::Agent);
        let said = desk.block(Some("demo"), &about);
        let table = json!({ "demo": { "network": { "deny": ["api.test"] } } });
        assert_eq!(said["rule"]["value"]["app"], table, "{said}");
        desk.saves(&said);
        let now = desk.block(Some("demo"), &about);
        assert_eq!(now["rule"], json!({ "already": true }), "{now}");

        let gone = desk.block(Some("gone"), &about);
        let why = gone["rule"]["why"].as_str().unwrap();
        assert!(why.contains("no app is named `gone`"), "{why}");
        assert_eq!(gone["session"], "api.test", "{gone}");
    }

    /// The line of a request to `host`, over HTTPS, that was refused for `reason`.
    fn denied(host: &str, port: u16, method: &str, path: &str, reason: &str) -> Json {
        let mut about = logged(
            host,
            LogVerdict::Deny,
            Proto::Https,
            port,
            Some(method),
            reason,
            Plane::Agent,
        );
        about["path"] = json!(path);
        about
    }

    fn started(path: &str) -> Json {
        json!({ "kind": "program", "path": path })
    }

    impl Desk {
        fn several(&self, call: &str, app: Option<&str>, of: &[Json]) -> Json {
            self.get(call, json!({ "app": app, "of": of }))
        }
    }

    /// One line stands for all the refusals one rule ends, and what no rule ends is told apart.
    #[test]
    fn refusals_are_sorted_by_what_one_rule_lets_through() {
        let desk = Desk::new();
        let rules = "allow = [\"{GET} half.test\", \"now.test\"]\ndeny = [\"never.test\"]\n";
        desk.approved(&format!(
            "[network]\nmode = \"deny\"\n{rules}[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n"
        ));
        let mut build = denied("api.test", 443, "GET", "/v1", "denied-default");
        build["plane"] = json!(Plane::Build.as_wire());
        let of = [
            denied("api.test", 443, "GET", "/v1", "denied-default"),
            denied("half.test", 443, "GET", "/", "denied-default"),
            denied("api.test", 443, "POST", "/v2", "denied-method"),
            denied("api.test", 8443, "GET", "/v1", "denied-default"),
            denied("api.test", 443, "WS", "/v1", "denied-default"),
            denied("never.test", 443, "GET", "/", BY_RULE),
            denied("api.test", 443, "GET", "/v1", "outbound-secret"),
            denied("now.test", 443, "GET", "/", "denied-default"),
            started("/usr/bin/curl"),
            build,
            denied("held.test", 443, "GET", "/", "denied-default"),
            denied("held.test", 443, "GET", "/", ASKED),
            denied("half.test", 443, "POST", "/", "denied-method"),
        ];
        let said = desk.several("sort", None, &of);
        assert_eq!((&said["none"], &said["left"]), (&Json::Null, &json!(0)));
        let items = said["items"].as_array().unwrap();
        let brief: Vec<Json> = items
            .iter()
            .map(|item| json!([item["of"], item["rule"]["rule"], item["session"]]))
            .collect();
        assert_eq!(
            brief,
            [
                json!([[0, 2], "api.test", "api.test"]),
                json!([[1, 12], "half.test", "half.test"]),
                json!([[3], "api.test:8443", "api.test:8443"]),
                json!([[4], "{WS} api.test", "{WS} api.test"]),
                json!([[5], null, null]),
                json!([[6], null, null]),
                json!([[7], "https://now.test", "https://now.test"]),
                json!([[8], null, null]),
                json!([[9], null, null]),
                json!([[10, 11], "held.test", null]),
            ],
            "{said}"
        );
        let whys = |at: usize| items[at]["why"].as_array().unwrap().len();
        assert_eq!((whys(0), whys(2)), (2, 1), "{said}");
        assert_eq!(items[4]["rule"]["by"], "https://never.test", "{said}");
        assert_eq!(items[5]["rule"], Json::Null, "{said}");
        assert_eq!(items[6]["rule"]["already"], true, "{said}");
        assert_eq!(items[7]["rule"]["by"], "curl", "{said}");
        assert_eq!(items[8]["rule"]["at"]["section"], "network", "{said}");
    }

    /// They are written together and shown as one change, over the contents the file has.
    #[test]
    fn the_rules_for_several_refusals_are_written_at_once() {
        let desk = Desk::new();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved(
            "[network]\nmode = \"deny\"\nallow = [\"example.com\"] # kept\n[proc]\nmode = \"ask\"\n",
        );
        for (app, program) in [(Some("demo"), "/usr/bin/jq"), (None, "/usr/bin/git")] {
            let of = [
                denied("api.test", 443, "GET", "/v1", "denied-default"),
                denied("b.test", 443, "POST", "/", "denied-default"),
                started(program),
                denied("c.test", 443, "POST", "/", "denied-default"),
                denied("api.test", 443, "WS", "/v1", "denied-default"),
                denied("api.test", 443, "GET", "/v2", "denied-default"),
            ];
            let before = std::fs::read_to_string(desk.config()).unwrap();
            let said = desk.several("lay", app, &of);
            assert_eq!(std::fs::read_to_string(desk.config()).unwrap(), before);
            let every = if app.is_some() { "{*} " } else { "" };
            assert_eq!(
                said["rules"],
                json!([
                    "api.test",
                    format!("{every}b.test"),
                    program,
                    format!("{every}c.test"),
                    "{WS} api.test"
                ]),
                "{said}"
            );
            assert_eq!(said["stops"], json!([]), "{said}");
            // What two rules have to say alike is said once.
            let told = said["notes"]
                .to_string()
                .matches("stands for every method")
                .count();
            assert_eq!(told, usize::from(app.is_some()), "{said}");
            desk.saves(&json!({ "rule": said }));
            let now = desk.several("lay", app, &of);
            assert_eq!(now, json!({ "already": true }), "{now}");
        }
        let kept = std::fs::read_to_string(desk.config()).unwrap();
        assert!(
            kept.contains("[\"example.com\"") && kept.contains("# kept"),
            "{kept}"
        );
    }

    #[test]
    fn several_refusals_get_no_rule_where_one_of_them_can_have_none() {
        let desk = Desk::new();
        desk.approved("[network]\nmode = \"deny\"\ndeny = [\"never.test\"]\n");
        let open = denied("api.test", 443, "GET", "/", "denied-default");
        for (other, why) in [
            (denied("never.test", 443, "GET", "/", BY_RULE), "never.test"),
            (
                denied("leak.test", 443, "GET", "/", "outbound-secret"),
                "no rule lets one of these through",
            ),
        ] {
            let said = desk.several("lay", None, &[open.clone(), other]);
            assert!(said["text"].is_null(), "{said}");
            assert!(said["why"].as_str().unwrap().contains(why), "{said}");
        }
    }

    /// The page is told of as many as it can show, and how many there are besides.
    #[test]
    fn no_more_are_sorted_at_once_than_a_page_shows() {
        let desk = Desk::new();
        desk.approved("network = \"deny\"\n");
        let first = denied("h0.test", 443, "GET", "/", "denied-default");
        let of: Vec<Json> = (0..SORTED_MAX + 2)
            .map(|n| {
                let mut about = first.clone();
                about["host"] = json!(format!("h{n}.test"));
                about
            })
            .collect();
        let said = desk.several("sort", None, &of);
        assert_eq!(said["items"].as_array().unwrap().len(), SORTED_MAX);
        assert_eq!(said["left"], 2);
        let args = json!({ "project": desk.project(), "app": null, "of": of });
        let (status, refused) = desk.call("lay", args);
        assert_eq!(status, 422, "{refused}");
        let said = desk.several("lay", None, &of[..SORTED_MAX]);
        assert_eq!(said["rules"].as_array().unwrap().len(), SORTED_MAX);
    }

    /// A policy with a `deny` rule for some addresses and one for some programs.
    const DENIES_NEVER: &str = "[network]\nmode = \"deny\"\ndeny = [\"*.never.test\"]\n\
                                [proc]\nmode = \"ask\"\ndeny = [\"never-*\"]\n";

    /// The configuration is read whole each time it is resolved, and a page asks about a hundred
    /// addresses at once: each costs the rule that is tried for it, and nothing where a `deny`
    /// already says that none is of use.
    #[test]
    fn an_address_costs_one_look_at_the_configuration_and_a_denied_one_none() {
        use crate::config::LOADS;
        let desk = Desk::new();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved(DENIES_NEVER);
        for app in [None, Some("demo")] {
            let cost = |call: &str, of: Vec<Json>| {
                LOADS.set(0);
                let said = desk.several(call, app, &of);
                (LOADS.get(), said)
            };
            for (one, denied_ones) in [
                (
                    (|n| denied(&format!("h{n}.test"), 443, "GET", "/", "denied-default"))
                        as fn(usize) -> Json,
                    (|n| denied(&format!("h{n}.never.test"), 443, "GET", "/", BY_RULE))
                        as fn(usize) -> Json,
                ),
                (
                    |n| started(&format!("/usr/bin/p{n}")),
                    |n| started(&format!("/usr/bin/never-{n}")),
                ),
            ] {
                let (few, _) = cost("sort", (0..2).map(one).collect());
                let (many, said) = cost("sort", (0..9).map(one).collect());
                assert!(said["items"][8]["rule"]["rule"].is_string(), "{said}");
                assert_eq!(many - few, 7, "{app:?}: {said}");
                let (few, _) = cost("lay", (0..2).map(one).collect());
                let (many, said) = cost("lay", (0..9).map(one).collect());
                assert_eq!(said["rules"].as_array().map(Vec::len), Some(9), "{said}");
                assert_eq!(many - few, 7, "{app:?}: {said}");
                let (few, _) = cost("sort", (0..2).map(denied_ones).collect());
                let (many, said) = cost("sort", (0..9).map(denied_ones).collect());
                assert!(said["items"][8]["rule"]["by"].is_string(), "{said}");
                assert_eq!(many, few, "{app:?}: {said}");
            }
        }
    }

    /// Where the `deny` rule stands decides of nothing but where the page leads.
    #[test]
    fn a_deny_rule_is_named_wherever_it_stands() {
        for (global, project, scope) in [
            ("", DENIES_NEVER, json!({ "kind": "project" })),
            (
                DENIES_NEVER,
                "[env]\nKEPT = \"1\"\n",
                json!({ "kind": "global" }),
            ),
        ] {
            let desk = Desk::new();
            desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
            desk.write_global("sbx.toml", global);
            desk.approved(project);
            for app in [None, Some("demo")] {
                for (of, by) in [
                    (
                        denied("h.never.test", 443, "GET", "/", BY_RULE),
                        "*.never.test",
                    ),
                    (started("/usr/bin/never-1"), "never-*"),
                ] {
                    let rule = &desk.refused(app, &of)["rule"];
                    assert!(rule["by"].as_str().unwrap().contains(by), "{app:?}: {rule}");
                    assert_eq!(rule["at"]["scope"], scope, "{app:?}: {rule}");
                }
            }
        }
    }

    /// A `deny` rule for a part of what was asked leaves no rule that lets all of it through, and
    /// is the one that is named.
    #[test]
    fn a_deny_rule_for_one_of_several_paths_is_the_one_named() {
        let desk = Desk::new();
        desk.approved("[network]\nmode = \"deny\"\ndeny = [\"https://api.test/admin/*\"]\n");
        let of = [
            denied("api.test", 443, "GET", "/v1", "denied-default"),
            denied("api.test", 443, "GET", "/admin/x", BY_RULE),
        ];
        let said = desk.several("sort", None, &of);
        let item = &said["items"][0];
        assert_eq!(item["of"], json!([0, 1]), "{said}");
        assert_eq!(item["rule"]["by"], "https://api.test/admin/*", "{said}");
        assert!(item["rule"]["rule"].is_null(), "{said}");
    }

    /// The rules are read against the whole address, its query with it, which a `re:` rule may
    /// match. What is offered names the destination alone: a query can hold a token, and a rule is
    /// kept.
    #[test]
    fn the_query_of_an_address_is_judged_and_is_not_written_in_a_rule() {
        let desk = Desk::new();
        desk.approved("[network]\nmode = \"deny\"\ndeny = [\"re:held=1\"]\n");
        let of = |path| denied("api.test", 443, "GET", path, "denied-default");
        let said = desk.refused(None, &of("/x?token=abc"));
        assert_eq!(said["rule"]["rule"], "api.test", "{said}");
        assert_eq!(said["session"], "api.test", "{said}");
        assert!(!said.to_string().contains("token"), "{said}");
        let said = desk.refused(None, &of("/x?token=abc&held=1"));
        assert_eq!(said["rule"]["by"], "re:held=1", "{said}");
        assert!(!said.to_string().contains("token"), "{said}");
    }

    /// Nothing is written to a config nobody approved, and the session can still be given its rules.
    #[test]
    fn refusals_of_a_project_nobody_approved_are_for_its_session_alone() {
        let desk = Desk::new();
        std::fs::write(desk.config(), "network = \"deny\"\n").unwrap();
        let said = desk.several(
            "sort",
            None,
            &[denied("api.test", 443, "GET", "/", "denied-default")],
        );
        assert_eq!(said["none"]["at"], json!({ "trust": true }), "{said}");
        assert_eq!(said["items"][0]["rule"], Json::Null, "{said}");
        assert_eq!(said["items"][0]["session"], "{*} api.test", "{said}");
    }

    /// A line is asked about when a rule of the project decides of what it tells.
    #[test]
    fn only_what_a_rule_decides_of_can_be_asked_about() {
        for (command, verdict, asked) in [
            ("/usr/bin/jq", "allow", true),
            // A loader is listed with the program it was to run, which is the name of no file.
            ("/lib/ld.so /usr/bin/jq", "allow", false),
            ("/usr/bin/jq", "observe", false),
            ("/lib/ld.so /usr/bin/jq", "deny", true),
        ] {
            let machine = Machine::new();
            machine.execs.push_verdict(1, "", command, verdict);
            let about = &line(&machine)["about"];
            assert_eq!(!about.is_null(), asked, "{command} {verdict}: {about}");
        }
        for (host, proto, plane, asked) in [
            ("api.test", Proto::Https, Plane::Agent, true),
            ("api.test", Proto::Http, Plane::Agent, true),
            ("api.test", Proto::Tcp, Plane::Agent, false),
            ("api.test", Proto::Https, Plane::Task, false),
            ("api.test", Proto::Https, Plane::Build, false),
            ("api.test", Proto::Https, Plane::Unknown, false),
            ("*.test", Proto::Https, Plane::Agent, false),
        ] {
            let about = passed(host, proto, 443, "GET", plane);
            let of = (host, proto.as_str(), plane.as_wire());
            assert_eq!(!about.is_null(), asked, "{of:?}: {about}");
        }
        // The page has none of these to send, and one that is sent gets no rule.
        let desk = Desk::new();
        desk.approved(REFUSES);
        let mut about = passed("api.test", Proto::Https, 443, "GET", Plane::Agent);
        about["plane"] = json!(Plane::Task.as_wire());
        let said = desk.block(None, &about);
        assert!(said["rule"]["text"].is_null(), "{said}");
        assert_eq!(said["session"], Json::Null, "{said}");
    }
}

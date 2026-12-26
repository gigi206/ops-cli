//! Why a session was refused something, and the rule that would let it through.
//!
//! A line of the activity that says so comes with what a rule is made of ([`told`]), and the page
//! gives that back when the person asks about the line ([`about`]). Nothing is written, and the
//! session is not asked: the rule is laid as the one of an answer is ([`always`]), for the person to
//! read before it is saved.
//!
//! A rule is offered for what the rules of the project decide, and for nothing else. No rule lets
//! through what a guard stopped. What a task or a build asked for is declared with it, and a rule of
//! the project would open to the sandbox what nobody asked about the sandbox. The programs a task
//! runs are never among the lines: each run of one keeps a log of its own, which its session does
//! not serve or record.

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::always::{self, Asked, Launches};
use super::api::{Answer, project_dir};
use super::live::rule_for;
use crate::allowlist::is_request_host;
use crate::cli::logs::{About, Row, Tone};
use crate::sandbox::control::{Plane, Proto};
use crate::sandbox::{ProcGranularity, reason_in_words};

/// The reasons that come from the rules of a session, or from the person they ask. A rule changes
/// these, and no other.
const RULED: [&str; 5] = [
    "denied-default",
    "denied-method",
    "http2-ask-unsupported",
    ASKED,
    BY_RULE,
];

/// The reason of what a `deny` rule names, which no rule given to the session beats.
const BY_RULE: &str = "denied-by-rule";

/// The reason of what a person refused, or left without an answer. The session may hold a `deny`
/// since, and asks about the next one otherwise.
const ASKED: &str = "asked-denied";

/// What the page gives back to ask about `row`, for a request or a program that was refused.
pub(super) fn told(row: &Row) -> Json {
    match &row.about {
        _ if row.tone() != Tone::Refused => Json::Null,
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

/// What a session was refused, as [`told`] gave it, and the launches a rule for it is for.
#[derive(Deserialize)]
pub(super) struct Refused {
    project: String,
    app: Option<String>,
    #[serde(flatten)]
    what: What,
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

/// Why it was refused, the rule that has later launches let it through, and the one that has its
/// session do so, where there are any.
pub(super) fn about(args: &Refused) -> Answer {
    let project = project_dir(&args.project)?;
    let launches = Launches {
        project: &project,
        app: args.app.as_deref(),
        asked: false,
    };
    let (why, asked, given) = match &args.what {
        What::Request {
            host,
            port,
            proto,
            method,
            path,
            reason,
            plane,
        } => {
            let why = reason_in_words(reason);
            let alone = |rule| Ok(json!({ "why": why, "rule": rule, "session": null }));
            let proto = Proto::parse(proto);
            if !RULED.contains(&reason.as_str()) || !matches!(proto, Proto::Https | Proto::Http) {
                return alone(Json::Null);
            }
            let (not_its_own, section) = match Plane::parse(plane.as_deref().unwrap_or_default()) {
                Plane::Agent => ("", ""),
                Plane::Task => (
                    "one of its tasks asked for it, and what a task reaches is set with the task",
                    "tasks",
                ),
                Plane::Build => (
                    "it was asked for while its image was built, and a rule would open it to the \
                     sandbox as well",
                    "network",
                ),
                Plane::Unknown => (
                    "its session does not say whether the sandbox asked for it, or one of its tasks",
                    "network",
                ),
            };
            if !not_its_own.is_empty() {
                return alone(always::none_but_at(not_its_own, section));
            }
            if !is_request_host(host) {
                return alone(always::none("no rule can name its host"));
            }
            let each = vec![(
                method.clone().unwrap_or_default(),
                path.clone().unwrap_or_else(|| "/".into()),
            )];
            let asked = Asked::Requests {
                proto,
                host: host.clone(),
                port: *port,
                each,
            };
            (why, asked, reason != BY_RULE && reason != ASKED)
        }
        // One is refused by a `deny` rule alone, which no rule given to the session beats.
        What::Program { path } => {
            let why = "the program rules of its session do not let it start";
            let rule = match rule_for(path, ProcGranularity::Path) {
                Ok(rule) => rule.to_string(),
                Err(no) => {
                    let rule = always::none(&no);
                    return Ok(json!({ "why": why, "rule": rule, "session": null }));
                }
            };
            let path = path.clone();
            (why, Asked::Program { path, rule }, false)
        }
    };
    let rule = always::plan(&launches, true, &asked);
    // The one that is written reads the methods the same way in the session, and so does the one
    // that lets the later launches through already.
    let given = (given && rule["by"].is_null())
        .then(|| rule["rule"].as_str().map(str::to_string))
        .map(|written| written.or_else(|| asked.rules(true).last()));
    Ok(json!({ "why": why, "rule": rule, "session": given }))
}

#[cfg(test)]
mod tests {
    use super::super::api::tests::Desk;
    use super::super::live::tests::Machine;
    use super::*;
    use crate::sandbox::control::{HttpVer, LogVerdict, RpcKind};

    /// The line of a request of `method` to `api.test`, as the page has it.
    fn request(proto: Proto, port: u16, method: &str, reason: &str, plane: Plane) -> Json {
        let machine = Machine::new();
        let verdict = match RULED.contains(&reason) {
            true => LogVerdict::Deny,
            false => LogVerdict::Blocked,
        };
        machine.log.push(
            false,
            "api.test",
            port,
            Some(method),
            Some("/v1"),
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
            let write = json!({
                "target": { "kind": "project" }, "base": said["rule"]["base"],
                "text": said["rule"]["text"], "trust": true,
            });
            assert_eq!(desk.call("apply", write).0, 200);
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
        for reason in ["outbound-secret", "ssrf-blocked", "host-mismatch"] {
            let about = request(Proto::Https, 443, "GET", reason, Plane::Agent);
            let said = desk.refused(None, &about);
            assert_eq!(said["why"], reason_in_words(reason));
            assert_eq!(
                (&said["rule"], &said["session"]),
                (&Json::Null, &Json::Null)
            );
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

    #[test]
    fn only_a_line_that_says_something_was_refused_can_be_asked_about() {
        let machine = Machine::new();
        machine.execs.push_verdict(1, "", "/usr/bin/jq", "allow");
        assert_eq!(line(&machine)["about"], Json::Null);
        machine.execs.push(1, "jq .");
        assert_eq!(line(&machine)["about"], Json::Null);
    }
}

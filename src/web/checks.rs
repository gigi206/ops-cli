//! What a person asks `sbx`: whether a launch would let an access through, whether the credentials
//! are found, whether this machine can run a sandbox, which package holds a tool, and what the home
//! of an app holds.
//!
//! Each is the command a person types (`sbx test`, `sbx secret check`, `sbx doctor`, `sbx search`,
//! `sbx app show`), so the answer is the one a terminal gives: it reads the files as they are saved,
//! under the variables the console was started with, which are the ones its sessions start with.
//!
//! Nothing is asked until the person does: a search is sent to nixhub, and a credential is read where
//! it is kept, which can ask to unlock a vault.

use std::ffi::OsString;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::api::{Answer, project_dir};
use super::http::Response;
use super::reports::{Question, Reports};
use super::told::Form;
use crate::{config, diag};

/// The last answer to each kind of question.
pub(super) struct Checks {
    tools: Reports,
    access: Reports,
    credentials: Reports,
    machine: Reports,
    homes: Reports,
}

/// A kind of question. One of a kind is asked at a time, and another takes its place.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Tools,
    Access,
    Credentials,
    Machine,
    Homes,
}

/// The kind a call is about.
#[derive(Deserialize)]
pub(super) struct Of {
    kind: Kind,
}

/// What is asked, and the project it is asked for.
#[derive(Deserialize)]
pub(super) struct Ask {
    project: String,
    of: What,
}

/// One question. With an `app`, it is asked for what that app starts with.
#[derive(Deserialize, Serialize)]
#[serde(tag = "what", rename_all = "lowercase")]
enum What {
    /// The packages a word finds, and the versions of the one it names.
    Tool { word: String },
    /// Whether a request is let through.
    Site {
        app: Option<String>,
        method: String,
        url: String,
    },
    /// Whether a file of the project is open to the sandbox.
    File { app: Option<String>, path: String },
    /// Whether a program may run, started by `callers`, the outermost first.
    Program {
        app: Option<String>,
        program: String,
        callers: Vec<String>,
    },
    /// Whether the credentials are found, or the one `reference` names.
    Credentials {
        app: Option<String>,
        reference: Option<String>,
    },
    /// Whether this machine can run a sandbox.
    Machine,
    /// What the homes of an app hold, and what each part of it takes.
    Home { app: String },
}

impl What {
    fn kind(&self) -> Kind {
        match self {
            What::Tool { .. } => Kind::Tools,
            What::Site { .. } | What::File { .. } | What::Program { .. } => Kind::Access,
            What::Credentials { .. } => Kind::Credentials,
            What::Machine => Kind::Machine,
            What::Home { .. } => Kind::Homes,
        }
    }

    /// The command that answers, and how it does, or why there is nothing to ask.
    fn line(&self) -> Result<(Vec<OsString>, Form), String> {
        let app = |app: &Option<String>| match app {
            Some(app) => named(app, "an app").map(|app| vec!["--app".to_string(), app]),
            None => Ok(Vec::new()),
        };
        let words = |verb: &[&str]| verb.iter().map(ToString::to_string).collect::<Vec<_>>();
        let (line, form) = match self {
            What::Tool { word } => (
                [words(&["search", "--json"]), vec![named(word, "a tool")?]].concat(),
                Form::Document,
            ),
            What::Site {
                app: of,
                method,
                url,
            } => {
                let method = vec!["--method".to_string(), named(method, "a method")?];
                let url = vec![named(url, "an address")?];
                (
                    [words(&["test", "net"]), app(of)?, method, url].concat(),
                    Form::Lines,
                )
            }
            What::File { app: of, path } => {
                let mut line = [words(&["test", "fs"]), app(of)?].concat();
                // The line is shown to the person, who needs the separator for such a name alone.
                if path.starts_with('-') {
                    line.push("--".to_string());
                }
                line.push(stated(path, "a file")?);
                (line, Form::Lines)
            }
            What::Program {
                app: of,
                program,
                callers,
            } => {
                let mut line = [words(&["test", "proc"]), app(of)?].concat();
                for caller in callers {
                    line.extend(["--caller".to_string(), named(caller, "a program")?]);
                }
                line.push(named(program, "a program")?);
                (line, Form::Lines)
            }
            What::Credentials { app: of, reference } => {
                let mut line = [words(&["secret", "check", "--json"]), app(of)?].concat();
                if let Some(reference) = reference {
                    // Refused here as the command refuses it, before it is held or run: with no
                    // scheme it may be the secret itself.
                    config::split_ref(reference)?;
                    line.push(named(reference, "a credential")?);
                }
                (line, Form::Verdict)
            }
            What::Machine => (words(&["doctor", "--json"]), Form::Verdict),
            What::Home { app } => (
                [
                    words(&["app", "show"]),
                    vec![named(app, "an app")?, "--json".into()],
                ]
                .concat(),
                Form::Document,
            ),
        };
        Ok((line.into_iter().map(OsString::from).collect(), form))
    }
}

/// `word`, given to a command as what it is about, or why it is not one: it names nothing.
fn stated(word: &str, what: &str) -> Result<String, String> {
    if word.trim().is_empty() {
        return Err(format!("{what} has to be named"));
    }
    Ok(word.to_string())
}

/// [`stated`], for a word that would be read as an option if it opened with a dash.
fn named(word: &str, what: &str) -> Result<String, String> {
    let word = stated(word, what)?;
    if word.starts_with('-') {
        return Err(format!(
            "`{word}` does not name {what}: it begins with a dash, which `sbx` reads as an option"
        ));
    }
    Ok(word)
}

impl Checks {
    /// Nothing asked yet, to be asked of the `sbx` at `exe`.
    pub(super) fn with(exe: &std::path::Path) -> Self {
        let reports = || Reports::with(PathBuf::from(exe));
        Checks {
            tools: reports(),
            access: reports(),
            credentials: reports(),
            machine: reports(),
            homes: reports(),
        }
    }

    fn of(&self, kind: Kind) -> &Reports {
        match kind {
            Kind::Tools => &self.tools,
            Kind::Access => &self.access,
            Kind::Credentials => &self.credentials,
            Kind::Machine => &self.machine,
            Kind::Homes => &self.homes,
        }
    }

    /// Ask what `args` hold, in the place of the last question of its kind.
    pub(super) fn ask(&self, args: &Ask) -> Answer {
        let project = project_dir(&args.project)?;
        let unfit = |why: String| Response::refusal(422, &diag::visible(&why));
        let (line, form) = args.of.line().map_err(unfit)?;
        self.of(args.of.kind()).ask_instead(
            project,
            Question {
                name: ANSWER,
                args: line,
                form,
                of: json!({ "project": args.project, "asked": args.of }),
            },
        )
    }

    /// Whether the last question of a kind is still being asked, and its answer once it has one.
    pub(super) fn told(&self, args: &Of) -> Answer {
        let told = self.of(args.kind).told();
        Ok(json!({
            "asking": !told["asking"].is_null(),
            "answer": told["made"][ANSWER],
        }))
    }

    /// Ask no more, and wait for no answer.
    pub(super) fn stop(&self, args: &Of) -> Answer {
        Ok(self.of(args.kind).stop())
    }
}

/// What the one answer of a kind is known by.
const ANSWER: &str = "answer";

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    use serde_json::Value as Json;

    use super::super::runs::tests::{Bench, WITHIN};
    use super::*;

    /// A `sbx` that answers with its own command line, as a document or as lines.
    const ECHO: &str = "case \"$*\" in *--json*) echo \"\\\"$0 $*\\\"\";; *) echo \"$0 $*\"; echo \"in $PWD\";; esac";

    impl Bench {
        fn ask(&self, of: Json) -> (u16, Json) {
            self.call("ask", json!({ "project": self.project(), "of": of }))
        }

        /// The answer to the last question of `kind`, once there is one.
        fn answer(&self, kind: &str) -> Json {
            let told = self.once("asked", &json!({ "kind": kind }), |now| {
                now["asking"] == false
            });
            told["answer"].clone()
        }
    }

    /// The page draws a verdict from the word its line begins with, so it knows every one `sbx test`
    /// writes, and none it does not.
    #[test]
    fn the_page_knows_every_verdict() {
        let (verdicts, _) = include_str!("../cli/test.rs")
            .split_once("\nmod tests {")
            .expect("its tests come last");
        let word = |text: &str| {
            let end = text
                .find(|c: char| !(c.is_ascii_uppercase() || " -".contains(c)))
                .unwrap_or(text.len());
            (end > 2).then(|| (text[..end].to_string(), text[end..].to_string()))
        };
        // Written in its colour, or chosen with it.
        let coloured = ["{ok}", "{err}", "{dim}", "{warn}"]
            .iter()
            .flat_map(|hue| verdicts.split(hue).skip(1))
            .filter_map(word)
            .filter(|(_, after)| after.starts_with("{r}"));
        let chosen = verdicts
            .split("(\"")
            .skip(1)
            .filter_map(word)
            .filter(|(_, after)| after.starts_with("\", pal."));
        let written: BTreeSet<String> = coloured.chain(chosen).map(|(word, _)| word).collect();
        let (_, answers) = include_str!("assets/app.js")
            .split_once("\nconst ANSWERS = {\n")
            .expect("the page has its verdicts");
        let (answers, _) = answers.split_once("\n};").unwrap();
        let known: BTreeSet<String> = answers
            .lines()
            .map(|line| line.split('"').nth(1).unwrap().to_string())
            .collect();
        assert!(written.len() > 5, "{written:?}");
        assert_eq!(known, written);
    }

    #[test]
    fn what_is_asked_is_the_command_a_person_types() {
        let bench = Bench::new(ECHO);
        let within = format!("in {}", bench.project().display());
        for (kind, of, line) in [
            (
                "tools",
                json!({ "what": "tool", "word": "ripgrep" }),
                "search --json ripgrep",
            ),
            (
                "access",
                json!({ "what": "site", "app": null, "method": "GET", "url": "example.org" }),
                "test net --method GET example.org",
            ),
            (
                "access",
                json!({ "what": "site", "app": "claude", "method": "POST", "url": "example.org" }),
                "test net --app claude --method POST example.org",
            ),
            (
                "access",
                json!({ "what": "file", "app": "claude", "path": "certs/a b" }),
                "test fs --app claude certs/a b",
            ),
            (
                "access",
                json!({ "what": "file", "app": "claude", "path": "--all" }),
                "test fs --app claude -- --all",
            ),
            (
                "access",
                json!({ "what": "program", "app": null, "program": "rm", "callers": ["/bin/sh", "make"] }),
                "test proc --caller /bin/sh --caller make rm",
            ),
            (
                "credentials",
                json!({ "what": "credentials", "app": "claude", "reference": null }),
                "secret check --json --app claude",
            ),
            (
                "credentials",
                json!({ "what": "credentials", "app": null, "reference": "env://A" }),
                "secret check --json env://A",
            ),
            ("machine", json!({ "what": "machine" }), "doctor --json"),
            (
                "homes",
                json!({ "what": "home", "app": "claude" }),
                "app show claude --json",
            ),
        ] {
            let (status, answer) = bench.ask(of.clone());
            assert_eq!(status, 200, "{answer}");
            let answer = bench.answer(kind);
            let told = match kind {
                "access" => json!([line, within]),
                _ => json!(line),
            };
            assert_eq!(answer["told"], told, "{answer}");
            assert_eq!(answer["of"]["asked"], of);
        }
    }

    /// The two checks answer and exit 1 when something is wrong, which is when the answer matters
    /// most. A command that answers nothing says why there.
    #[test]
    fn an_answer_that_tells_what_is_wrong_is_an_answer() {
        let bench = Bench::new("");
        let runs = |verb: &str, script: &str| {
            std::fs::write(bench.project().join(verb), script).unwrap();
        };
        let machine = json!({ "what": "machine" });
        let credentials = json!({ "what": "credentials", "app": null, "reference": null });
        for (verb, kind, of) in [
            ("doctor", "machine", machine),
            ("secret", "credentials", credentials),
        ] {
            runs(verb, "echo '{\"ok\": false}'; echo held >&2; exit 1");
            bench.ask(of.clone());
            let answer = bench.answer(kind);
            assert_eq!(answer["told"], json!({ "ok": false }));
            assert_eq!(answer["unread"], Json::Null);
            assert_eq!(answer["said"], json!(["held"]));

            for (script, why) in [
                ("echo 'cannot read it' >&2; exit 1", "cannot read it"),
                ("echo '{}'; echo 'not so' >&2; exit 2", "not so"),
                ("exit 1", "exit status: 1"),
            ] {
                runs(verb, script);
                bench.ask(of.clone());
                let answer = bench.answer(kind);
                assert_eq!(answer["told"], Json::Null, "{script}");
                assert_eq!(answer["unread"], why, "{script}");
            }
        }

        // What a refused question printed before it was is no verdict.
        runs(
            "test",
            "echo ' /etc/hosts'; echo 'outside the project' >&2; exit 2",
        );
        bench.ask(json!({ "what": "file", "app": null, "path": "/etc/hosts" }));
        let answer = bench.answer("access");
        assert_eq!(answer["told"], Json::Null);
        assert_eq!(answer["unread"], "outside the project");

        // A document of a search that failed is no answer.
        runs("search", "echo '{}'; echo offline >&2; exit 1");
        bench.ask(json!({ "what": "tool", "word": "jq" }));
        assert_eq!(bench.answer("tools")["unread"], "offline");
    }

    #[test]
    fn what_names_nothing_is_refused_before_it_is_run() {
        let bench = Bench::new("touch ran");
        let site = |url: &str| json!({ "what": "site", "app": null, "method": "GET", "url": url });
        let program = |callers: Json| json!({ "what": "program", "app": null, "program": "rm", "callers": callers });
        for (of, why) in [
            (
                json!({ "what": "tool", "word": " " }),
                "a tool has to be named",
            ),
            (
                json!({ "what": "tool", "word": "--help" }),
                "`--help` does not name a tool",
            ),
            (site("-X"), "`-X` does not name an address"),
            (
                json!({ "what": "file", "app": null, "path": " " }),
                "a file has to be named",
            ),
            (
                json!({ "what": "program", "app": null, "program": "-x", "callers": [] }),
                "`-x` does not name a program",
            ),
            (
                json!({ "what": "file", "app": "-a", "path": "x" }),
                "`-a` does not name an app",
            ),
            (program(json!(["-c"])), "`-c` does not name a program"),
        ] {
            let (status, answer) = bench.ask(of);
            assert_eq!(status, 422);
            let told = answer["error"].as_str().unwrap();
            assert!(told.starts_with(why), "{told}");
        }

        // What has no scheme may be the secret itself.
        let secret = "ghp_0123456789";
        let of = json!({ "what": "credentials", "app": null, "reference": secret });
        let (status, answer) = bench.ask(of);
        assert_eq!(status, 422);
        assert!(!answer.to_string().contains(secret), "{answer}");
        let held = bench.call("asked", json!({ "kind": "credentials" })).1;
        assert_eq!(held["answer"], Json::Null);
        assert!(!bench.project().join("ran").exists());
    }

    /// The processes that wrote their pid in `file`, once there are `count` of them.
    fn begun(bench: &Bench, file: &str, count: usize) -> Vec<u32> {
        let limit = Instant::now() + WITHIN;
        loop {
            let held = std::fs::read_to_string(bench.project().join(file)).unwrap_or_default();
            let pids: Vec<u32> = held.lines().filter_map(|line| line.parse().ok()).collect();
            if pids.len() == count {
                return pids;
            }
            assert!(Instant::now() < limit, "{file} holds {held:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn gone(pids: &[u32]) {
        let limit = Instant::now() + WITHIN;
        while pids
            .iter()
            .any(|pid| crate::session::read_start_ticks(*pid).is_some())
        {
            assert!(Instant::now() < limit, "{pids:?} still run");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A question a person gave up can wait on a program of its own, such as one that asks for a
    /// password, which is ended with it.
    #[test]
    fn a_question_that_is_stopped_leaves_nothing_running() {
        let bench = Bench::new("sleep 60 & echo $! >> began; echo $$ >> began; wait");
        bench.ask(json!({ "what": "credentials", "app": null, "reference": null }));
        let pids = begun(&bench, "began", 2);
        bench.call("unask", json!({ "kind": "credentials" }));
        assert_eq!(bench.answer("credentials"), Json::Null);
        gone(&pids);
    }

    /// The answer to a question is never told as the answer to the next one.
    #[test]
    fn a_question_takes_the_place_of_the_one_before() {
        let slow = "case \"$*\" in *slow*) echo $$ >> began; exec sleep 60;; esac; echo \"$*\"";
        let bench = Bench::new(slow);
        let of = |url: &str| json!({ "what": "site", "app": null, "method": "GET", "url": url });
        bench.ask(of("first"));
        assert_eq!(
            bench.answer("access")["told"],
            json!(["net --method GET first"])
        );

        bench.ask(of("slow"));
        let pids = begun(&bench, "began", 1);
        let (_, now) = bench.call("asked", json!({ "kind": "access" }));
        assert_eq!(now, json!({ "asking": true, "answer": null }));

        bench.ask(of("last"));
        let answer = bench.answer("access");
        assert_eq!(answer["told"], json!(["net --method GET last"]));
        assert_eq!(answer["of"]["asked"]["url"], "last");
        gone(&pids);
        assert_eq!(bench.answer("access"), answer);
    }

    /// What is asked changes nothing, and holds nothing back: the kinds are asked side by side, and
    /// a session starts meanwhile.
    #[test]
    fn a_question_stands_in_the_way_of_nothing() {
        let bench = Bench::new("echo '\"told\"'");
        std::fs::write(
            bench.project().join("secret"),
            "echo $$ >> began; exec sleep 60",
        )
        .unwrap();
        bench.ask(json!({ "what": "credentials", "app": null, "reference": null }));
        let pids = begun(&bench, "began", 1);
        bench.ask(json!({ "what": "machine" }));
        assert_eq!(bench.answer("machine")["told"], "told");
        let start = json!({ "project": bench.project(), "words": ["true"], "observe": false });
        assert_eq!(bench.call("start", start).0, 200);
        let (_, now) = bench.call("asked", json!({ "kind": "credentials" }));
        assert_eq!(now["asking"], true);
        bench.call("unask", json!({ "kind": "credentials" }));
        gone(&pids);
    }
}

//! The declared tasks of a running session (`sbx task`): what it offers, and each run of one.
//!
//! A run started here is always a detached one. It is answered with its id at once, it is stopped
//! and collected by that id, and it belongs to its session: nothing of it is held by the console,
//! and the values it was given are not kept, since any of them may be a secret.
//!
//! The page follows a run by what the session lists as running, and asks for its result once it has
//! left that list. The session stores the result first, so a run that is over has one to read.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::Answer;
use super::http::Response;
use super::live::{OnSession, SAYS_WITHIN, silence};
use super::output;
use crate::cli::json_epoch_ms;
use crate::cli::task::{
    CarriedSecret, format_elapsed, key_values, run_view, shown_fields, split_fields,
};
use crate::diag;
use crate::sandbox::task_control::client::{self, Reach};
use crate::sandbox::task_control::{self, StopReply};
use crate::sandbox::{control, lens};

/// How many of the runs that are over are listed, the latest ones.
const OVER_MAX: usize = 50;

/// A task of a session.
#[derive(Deserialize)]
pub(super) struct Named {
    #[serde(flatten)]
    session: OnSession,
    task: String,
}

/// A task to run, with the values given to it.
#[derive(Deserialize)]
pub(super) struct Asked {
    #[serde(flatten)]
    of: Named,
    params: BTreeMap<String, String>,
    env: BTreeMap<String, String>,
}

/// One run of a task, by the number its session gave it.
#[derive(Deserialize)]
pub(super) struct Run {
    #[serde(flatten)]
    session: OnSession,
    id: u64,
}

/// The sockets a session answers for its tasks on.
struct Planes<'a> {
    data_dir: &'a Path,
    session: &'a OnSession,
    /// What lists the tasks, which its cage reaches as well.
    inventory: PathBuf,
    /// What starts, lists and ends the runs, which is out of its cage's reach.
    host: PathBuf,
}

impl<'a> Planes<'a> {
    /// The ones of a live session.
    fn of(data_dir: &'a Path, session: &'a OnSession) -> Result<Self, Response> {
        let pid = session.found(data_dir)?.pid;
        Ok(Planes {
            data_dir,
            session,
            inventory: task_control::cage_socket(data_dir, pid),
            host: task_control::log_socket(data_dir, pid),
        })
    }

    /// Why a question to it was not answered.
    fn unanswered(&self, e: &io::Error) -> Response {
        if control::session_gone(e) {
            // It may have ended since it was found, which closes them as well.
            return match self.session.found(self.data_dir) {
                Ok(_) => Response::refusal(409, "this session declares no task"),
                Err(ended) => ended,
            };
        }
        let why = match lens::unanswered(e) {
            true => format!("its session did not answer ({})", silence(e)),
            false => diag::visible(&e.to_string()),
        };
        Response::refusal(500, &why)
    }
}

/// The tasks a session offers, in the order it declares them.
pub(super) fn offered(data_dir: &Path, args: &OnSession) -> Answer {
    let planes = Planes::of(data_dir, args)?;
    let rows = client::list_within(&planes.inventory, Reach::Host, SAYS_WITHIN)
        .map_err(|e| planes.unanswered(&e))?;
    let tasks: Vec<Json> = rows
        .iter()
        .map(|row| {
            let (fields, description) = split_fields(&row.fields);
            json!({
                "name": row.name,
                "description": diag::visible(&description),
                // The tools not installed as it declares them: it fails until they are.
                "missing": fields.get("missing-tools").map(|tools| diag::visible(tools)),
            })
        })
        .collect();
    Ok(json!({ "tasks": tasks }))
}

/// What one task declares, and what it takes.
pub(super) fn one(data_dir: &Path, args: &Named) -> Answer {
    let planes = Planes::of(data_dir, &args.session)?;
    let unanswered = |e: io::Error| planes.unanswered(&e);
    let takes = task_control::read_takes_within(&planes.host, &args.task, SAYS_WITHIN)
        .map_err(unanswered)?;
    // A number is read there as the one of a run, so a task called so is not described.
    let fields = match args.task.parse::<u64>() {
        Ok(_) => None,
        Err(_) => task_control::read_info_within(&planes.host, &args.task, SAYS_WITHIN)
            .map_err(unanswered)?,
    };
    let facts: Vec<Json> = shown_fields(&fields.unwrap_or_default())
        .into_iter()
        .map(|(label, value, from)| json!([label, diag::visible(&value), from.map(diag::visible)]))
        .collect();
    let secrets: Vec<Json> = client::secrets_within(&planes.inventory, Reach::Host, SAYS_WITHIN)
        .map_err(unanswered)?
        .iter()
        .map(|row| CarriedSecret::from_row(row))
        .filter(|carried| carried.task.as_deref() == Some(args.task.as_str()))
        .map(|carried| {
            json!({
                "name": diag::visible(&carried.name),
                // Where it is added to the requests, for one the command itself is not given.
                "to": carried.delivery.strip_prefix("wire -> ").map(diag::visible),
                "description": diag::visible(&carried.description),
            })
        })
        .collect();
    Ok(json!({
        "facts": facts,
        "secrets": secrets,
        "params": takes.params,
        "env": takes.env,
    }))
}

/// What a session is running of its tasks, and the last runs that are over, each group the latest
/// first.
pub(super) fn invocations(data_dir: &Path, args: &OnSession) -> Answer {
    if args.find(data_dir)?.is_none() {
        return Ok(json!({ "ended": true }));
    }
    let planes = Planes::of(data_dir, args)?;
    let unanswered = |e: io::Error| planes.unanswered(&e);
    // What runs is read first: a run that ends in between is then in both, and not in neither.
    let running =
        task_control::read_status_within(&planes.host, SAYS_WITHIN).map_err(unanswered)?;
    let (over, ..) =
        task_control::read_entries_within(&planes.host, None, SAYS_WITHIN).map_err(unanswered)?;
    let still: HashSet<u64> = running.iter().map(|row| row.id).collect();
    let over: Vec<_> = over
        .iter()
        .filter(|run| !still.contains(&run.seq))
        .collect();
    let running: Vec<Json> = running
        .iter()
        .rev()
        .map(|row| {
            let fields = key_values(&row.fields);
            let of = |key| fields.get(key).copied().unwrap_or_default();
            json!({
                "id": row.id,
                "task": diag::visible(of("task")),
                "for": format_elapsed(of("elapsed_ms").parse().unwrap_or(0)),
                "stopping": of("stopping") == "1",
                "detached": of("detached") == "1",
            })
        })
        .collect();
    let earlier = over.len().saturating_sub(OVER_MAX);
    let over: Vec<Json> = over
        .iter()
        .rev()
        .take(OVER_MAX)
        .map(|run| {
            json!({
                // None for a request that was refused before it was one.
                "id": (run.seq != 0).then_some(run.seq),
                "entry": run.cursor,
                "task": diag::visible(&run.task),
                "state": run.state(),
                "exit": run.exit,
                "for": format_elapsed(run.elapsed_ms),
                "at": json_epoch_ms(run.at_epoch_ms),
                "refused": run.refused.as_deref().map(diag::visible),
                "detached": run.detached,
            })
        })
        .collect();
    Ok(json!({ "ended": false, "running": running, "over": over, "earlier": earlier }))
}

/// Start a task, and give the number of its run.
pub(super) fn invoke(data_dir: &Path, args: &Asked) -> Answer {
    let planes = Planes::of(data_dir, &args.of.session)?;
    let started = client::run_detached(&planes.host, &args.of.task, &args.params, &args.env);
    let started = started.map_err(|e| match client::may_have_run(&e) {
        true => {
            let why = format!(
                "its session did not say whether it started ({})",
                silence(&e)
            );
            Response::refusal(500, &why)
        }
        false => planes.unanswered(&e),
    })?;
    match &started.error {
        // The words of the session name what it refuses, and never a value it was given.
        Some(why) => Err(Response::refusal(422, &diag::visible(why))),
        None => Ok(json!({ "id": started.id })),
    }
}

/// What a detached run left, which its session keeps for a while after it is over.
pub(super) fn result(data_dir: &Path, args: &Run) -> Answer {
    let planes = Planes::of(data_dir, &args.session)?;
    let mut left = client::result_within(&planes.host, args.id, SAYS_WITHIN)
        .map_err(|e| planes.unanswered(&e))?;
    let told = |stream: Option<Vec<u8>>| {
        stream.map(|bytes| {
            let (text, cut) = output::printed(&bytes);
            json!({ "text": text, "cut": cut })
        })
    };
    let streams = [
        ("stdout", left.stdout.take()),
        ("stderr", left.stderr.take()),
    ];
    left.error = left.error.as_deref().map(diag::visible);
    for refusal in &mut left.refused.named {
        refusal.caller = diag::visible(&refusal.caller);
        refusal.target = diag::visible(&refusal.target);
    }
    let mut view = json!(run_view(None, &left));
    for (name, stream) in streams {
        view[name] = json!(told(stream));
    }
    Ok(view)
}

/// End a run.
pub(super) fn halt(data_dir: &Path, args: &Run) -> Answer {
    let planes = Planes::of(data_dir, &args.session)?;
    // Not held to the time of a question: the session waits for the run to end before it answers.
    let now = match task_control::stop_invocation(&planes.host, args.id) {
        Ok(StopReply::Stopped) => "stopped",
        Ok(StopReply::Stopping) => "stopping",
        Ok(StopReply::Finished) => "finished",
        Ok(StopReply::Unknown) => {
            return Err(Response::refusal(409, "its session knows no such run"));
        }
        Ok(StopReply::Refused(why)) => return Err(Response::refusal(422, &diag::visible(&why))),
        Err(e) => return Err(planes.unanswered(&e)),
    };
    Ok(json!({ "now": now }))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::live::tests::{Machine, TRAP, call, registered, says, written_out};
    use super::*;
    use crate::config::{
        ByOther, Encoding, HeaderSecret, HeaderShape, ParamBound, TaskParam, TaskSecret, TaskSpec,
    };
    use crate::sandbox::task_control::TaskPlane;
    use crate::sandbox::task_control::tests::{plane_at, probe_task};
    use crate::session::read_start_ticks;
    use crate::testutil::TmpDir;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    /// What a caller must not read back: a value it gave, which may be a secret.
    const GIVEN: &str = "hunter2 --force";

    /// A task called `name`, which takes a table to read and how much of it.
    pub(in crate::web) fn task(name: &str) -> TaskSpec {
        let param = |name: &str, bound, default: Option<&str>| TaskParam {
            name: name.into(),
            bound,
            default: default.map(str::to_string),
        };
        TaskSpec {
            name: name.into(),
            description: Some(format!("What {name} does")),
            cmd: vec!["dump".into(), "{depth}".into(), "{table}".into()],
            params: vec![
                param(
                    "depth",
                    ParamBound::Choices(vec!["all".into(), "last day".into()]),
                    Some("last day"),
                ),
                param("table", ParamBound::Pattern("[a-z\n]+".into()), None),
            ],
            env_allow: vec!["PAGER".into()],
            ..probe_task()
        }
    }

    /// The tasks of the session of `machine`, whose cage is the script `cage`.
    pub(in crate::web) fn offers(
        machine: &Machine,
        tasks: Vec<TaskSpec>,
        cage: &str,
    ) -> Option<TaskPlane> {
        let plane = plane_at(machine.data.path(), std::process::id(), tasks, Some(cage));
        if plane.is_none() {
            skip_incapable!("skipping: bash, socat or head is not on PATH");
        }
        plane
    }

    /// The arguments of a call about the session of a machine, `more` with them.
    fn about(more: Json) -> Json {
        let pid = std::process::id();
        let mut args = json!({ "pid": pid, "start": read_start_ticks(pid).unwrap().to_string() });
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        args
    }

    /// What the page is told of the runs, once `there` says it holds what is waited for.
    fn until(machine: &Machine, there: impl Fn(&Json) -> bool) -> Json {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let told = machine.get("invocations", about(json!({})));
            if there(&told) {
                return told;
            }
            assert!(Instant::now() < deadline, "still {told}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn over(told: &Json) -> bool {
        told["running"] == json!([]) && told["over"][0]["id"].is_u64()
    }

    /// Each task is listed with what it is for, and says what it runs and what it takes.
    #[test]
    fn a_task_says_what_it_declares_and_what_it_takes() {
        let machine = Machine::new();
        let mut other = task("42");
        other.packages = vec!["aqua:cli/gh".into()];
        other.secrets = vec![TaskSecret {
            var: "PGPASSWORD".into(),
            sources: Vec::new(),
            encode: Encoding::Raw,
            description: Some("wire -> nowhere".into()),
        }];
        other.injections = vec![HeaderSecret {
            name: "forge".into(),
            description: None,
            sources: Vec::new(),
            to: crate::allowlist::classify("https://api.test/v1").unwrap(),
            header: "Authorization".into(),
            shape: HeaderShape::new("Bearer ", false),
            by: Vec::new(),
            by_other: ByOther::Bare,
            signer: None,
            optional: false,
        }];
        let Some(_plane) = offers(&machine, vec![task("dump"), other], "exit 0") else {
            return;
        };
        assert_eq!(machine.get("live", json!({}))["sessions"][0]["tasks"], true);
        assert_eq!(
            machine.get("tasks", about(json!({}))),
            json!({ "tasks": [
                { "name": "dump", "description": "What dump does", "missing": null },
                { "name": "42", "description": "What 42 does", "missing": "aqua:cli/gh" },
            ] })
        );
        let told = machine.get("task", about(json!({ "task": "dump" })));
        let facts = told["facts"].as_array().unwrap();
        assert!(
            facts.contains(&json!(["declared", "dump {depth} {table}", null])),
            "{told}"
        );
        assert!(facts.contains(&json!(["timeout", "30.0s", null])), "{told}");
        let takes = json!([
            { "name": "depth", "choices": ["all", "last day"], "default": "last day" },
            { "name": "table", "pattern": "[a-z\n]+", "default": null },
        ]);
        assert_eq!((&told["params"], &told["env"]), (&takes, &json!(["PAGER"])));
        // Read as a number, its name is the one of a run.
        let told = machine.get("task", about(json!({ "task": "42" })));
        assert_eq!((&told["params"], &told["facts"]), (&takes, &json!([])));
        let secrets = json!([
            { "name": "PGPASSWORD", "to": null, "description": "wire -> nowhere" },
            { "name": "forge", "to": "https://api.test/v1", "description": "" },
        ]);
        assert_eq!(told["secrets"], secrets);
        let (status, told) = machine.call("task", about(json!({ "task": "drop" })));
        assert_eq!(status, 500);
        assert!(
            told["error"]
                .as_str()
                .unwrap()
                .contains("nothing here is called `drop`")
        );
    }

    /// A run is followed from its start to what it left, which is read as often as asked for.
    #[test]
    fn a_run_is_started_followed_and_its_result_read() {
        let machine = Machine::new();
        let go = machine.data.path().join("go");
        let cage = format!(
            "until [ -e {} ]; do sleep 0.05; done\nprintf '\\033[32m%s|\\033[0m' \"${{@: -2}}\"\n\
             printf broken >&2\nends 3",
            go.display()
        );
        let Some(_plane) = offers(&machine, vec![task("dump")], &cage) else {
            return;
        };
        let asked = json!({ "task": "dump", "params": { "table": "users\nroles" }, "env": {} });
        let id = machine.get("invoke", about(asked))["id"].clone();
        let told = machine.get("invocations", about(json!({})));
        let run = &told["running"][0];
        assert_eq!(
            (&run["id"], &run["task"], &run["detached"], &run["stopping"]),
            (&id, &json!("dump"), &json!(true), &json!(false))
        );
        assert_eq!((&told["over"], &told["earlier"]), (&json!([]), &json!(0)));

        std::fs::write(go, "").unwrap();
        let told = until(&machine, over);
        let run = &told["over"][0];
        assert_eq!(
            (
                &run["id"],
                &run["state"],
                &run["exit"],
                &run["detached"],
                &run["refused"]
            ),
            (
                &id,
                &json!("finished"),
                &json!(3),
                &json!(true),
                &Json::Null
            )
        );
        for _ in 0..2 {
            let left = machine.get("result", about(json!({ "id": id })));
            assert_eq!((&left["error"], &left["exit"]), (&Json::Null, &json!(3)));
            let text = json!({ "text": "last day|users\nroles|", "cut": false });
            assert_eq!(left["stdout"], text);
            assert_eq!(left["stderr"], json!({ "text": "broken", "cut": false }));
        }
    }

    /// A stream the declaration hides is told apart from an empty one.
    #[test]
    fn a_stream_that_is_hidden_is_not_an_empty_one() {
        let machine = Machine::new();
        let mut hides = task("dump");
        hides.stderr = crate::config::OutputDisposition::Hide;
        let Some(_plane) = offers(&machine, vec![hides], "echo secret >&2") else {
            return;
        };
        let asked = json!({ "task": "dump", "params": { "table": "users" }, "env": {} });
        let id = machine.get("invoke", about(asked))["id"].clone();
        until(&machine, over);
        let left = machine.get("result", about(json!({ "id": id })));
        assert_eq!(left["stdout"], json!({ "text": "", "cut": false }));
        assert_eq!(left["stderr"], Json::Null);
    }

    /// A run is ended by its number, and what is not running is said to be over or unknown.
    #[test]
    fn a_run_is_stopped_by_its_number() {
        let machine = Machine::new();
        let Some(_plane) = offers(&machine, vec![task("dump")], "exec sleep 30") else {
            return;
        };
        let asked = json!({ "task": "dump", "params": { "table": "users" }, "env": {} });
        let id = machine.get("invoke", about(asked))["id"].clone();
        let left = machine.get("result", about(json!({ "id": id })));
        assert!(
            left["error"].as_str().unwrap().contains("still running"),
            "{left}"
        );
        let halt = |id: &Json| machine.call("halt", about(json!({ "id": id })));
        assert_eq!(halt(&id), (200, json!({ "now": "stopped" })));
        assert_eq!(until(&machine, over)["over"][0]["state"], "stopped");
        assert_eq!(halt(&id), (200, json!({ "now": "finished" })));
        assert_eq!(halt(&json!(4242)).0, 409);
    }

    /// What a session refuses is answered in its words, which hold no value it was given.
    #[test]
    fn a_refusal_says_why_and_never_what_was_given() {
        let machine = Machine::new();
        let Some(_plane) = offers(&machine, vec![task("dump")], "exit 0") else {
            return;
        };
        for (params, env, why) in [
            (json!({}), json!({}), "parameter `table` is required"),
            (
                json!({ "table": GIVEN }),
                json!({}),
                "does not match its declared pattern",
            ),
            (
                json!({ "table": "a", "depth": GIVEN }),
                json!({}),
                "not one of its declared values",
            ),
            (
                json!({ "table": "a" }),
                json!({ "LD_PRELOAD": GIVEN }),
                "`LD_PRELOAD` is not settable",
            ),
        ] {
            let asked = json!({ "task": "dump", "params": params, "env": env });
            let (status, told) = machine.call("invoke", about(asked));
            let said = told["error"].as_str().unwrap();
            assert_eq!(status, 422, "{said}");
            assert!(said.contains(why) && !said.contains(GIVEN), "{said}");
        }
        let told = machine.get("invocations", about(json!({})));
        assert_eq!(told["over"].as_array().unwrap().len(), 4);
        assert!(!told.to_string().contains(GIVEN), "{told}");
        assert_eq!(told["over"][3]["refused"], "parameter `table` is required");
        assert_eq!(told["over"][3]["state"], "refused");
    }

    /// What a session says of its tasks and of their runs is written out for the page, whether or
    /// not the session cleaned it.
    #[test]
    fn what_a_session_says_of_its_tasks_is_written_out_for_the_page() {
        let data = TmpDir::new();
        let pid = registered(data.path(), Path::new("/work/shop")).pid;
        says(
            &task_control::cage_socket(data.path(), pid),
            vec![
                (
                    "LIST",
                    format!("task dump\tmissing-tools={TRAP}\t{TRAP}\nok\n"),
                ),
                (
                    "SECRETS",
                    format!("secret {TRAP}\ttask=dump\tto={TRAP}\t{TRAP}\nok\n"),
                ),
            ],
        );
        let over = format!("event seq=2 cur=1 at=1 exit=-1 task={TRAP} refused={TRAP}");
        says(
            &task_control::log_socket(data.path(), pid),
            vec![
                ("TAKES", "ok\n".into()),
                (
                    "INFO",
                    format!("field command\t{TRAP}\nfield command_from\t{TRAP}\nok\n"),
                ),
                ("STATUS", format!("running 3\ttask={TRAP}\nok\n")),
                ("LOG", format!("{over}\nok\n")),
                ("DETACH", format!("err {TRAP}\n")),
                ("STOP", format!("err {TRAP}\n")),
                (
                    "RESULT",
                    format!("refused-exec {TRAP} {TRAP}\nerr {TRAP}\n"),
                ),
            ],
        );

        let run = json!({ "id": 2 });
        let asked = json!({ "task": "dump", "params": {}, "env": {} });
        let fields: [(&str, Json, u16, &[&str]); 6] = [
            (
                "tasks",
                json!({}),
                200,
                &["/tasks/0/description", "/tasks/0/missing"],
            ),
            (
                "task",
                json!({ "task": "dump" }),
                200,
                &[
                    "/facts/0/1",
                    "/facts/0/2",
                    "/secrets/0/name",
                    "/secrets/0/to",
                    "/secrets/0/description",
                ],
            ),
            (
                "invocations",
                json!({}),
                200,
                &["/running/0/task", "/over/0/task", "/over/0/refused"],
            ),
            ("invoke", asked, 422, &["/error"]),
            ("halt", run.clone(), 422, &["/error"]),
            (
                "result",
                run,
                200,
                &["/error", "/refused/0/caller", "/refused/0/target"],
            ),
        ];
        for (name, args, status, fields) in fields {
            let (got, told) = call(data.path(), name, about(args));
            assert_eq!(got, status, "{name}: {told}");
            written_out(&told, fields, &[]);
        }
    }

    /// What runs is asked for first, and a run that ends before the other answer is listed as running
    /// and not as over too.
    #[test]
    fn a_run_that_ends_between_the_two_answers_is_listed_once() {
        let machine = Machine::new();
        let socket = task_control::log_socket(machine.data.path(), std::process::id());
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let session = UnixListener::bind(socket).unwrap();
        let event = |id| {
            format!(
                "event seq={id} cur={id} at=2 started=1 exit=0 redacted=0 truncated=0 timed_out=0 \
                 stopped=0 detached=1 elapsed_ms=1 task=dump\n"
            )
        };
        let answers = [
            ("STATUS\n", "running 7\ttask=dump\n".to_string()),
            ("LOG\n", event(6) + &event(7)),
        ];
        // One that is asked something else closes, which leaves the call without its answer.
        std::thread::spawn(move || {
            for (question, answer) in answers {
                let (mut stream, _) = session.accept().unwrap();
                let mut asked = String::new();
                BufReader::new(&stream).read_line(&mut asked).unwrap();
                assert_eq!(asked, question);
                writeln!(stream, "{answer}ok").unwrap();
            }
        });
        let told = machine.get("invocations", about(json!({})));
        let ids = |of: &str| -> Vec<Json> {
            let runs = told[of].as_array().unwrap();
            runs.iter().map(|run| run["id"].clone()).collect()
        };
        assert_eq!(
            (ids("running"), ids("over")),
            (vec![json!(7)], vec![json!(6)])
        );
    }

    /// The latest runs are the ones listed, and the others are counted.
    #[test]
    fn the_latest_runs_are_listed_first_and_the_others_counted() {
        let machine = Machine::new();
        let Some(_plane) = offers(&machine, vec![task("dump")], "exit 0") else {
            return;
        };
        for _ in 0..OVER_MAX + 2 {
            let asked = json!({ "task": "dump", "params": {}, "env": {} });
            assert_eq!(machine.call("invoke", about(asked)).0, 422);
        }
        let told = machine.get("invocations", about(json!({})));
        let ids: Vec<u64> = told["over"]
            .as_array()
            .unwrap()
            .iter()
            .map(|run| run["id"].as_u64().unwrap())
            .collect();
        assert_eq!((ids.len(), &told["earlier"]), (OVER_MAX, &json!(2)));
        assert!(ids.is_sorted_by(|a, b| a > b), "{ids:?}");
    }

    /// A session without a task says so, and one that has ended is not taken for it.
    #[test]
    fn a_session_with_no_task_is_told_from_one_that_has_ended() {
        let machine = Machine::new();
        assert_eq!(
            machine.get("live", json!({}))["sessions"][0]["tasks"],
            false
        );
        for (name, more) in [
            ("tasks", json!({})),
            ("task", json!({ "task": "dump" })),
            ("invocations", json!({})),
            ("invoke", json!({ "task": "dump", "params": {}, "env": {} })),
            ("result", json!({ "id": 1 })),
            ("halt", json!({ "id": 1 })),
        ] {
            let (status, told) = machine.call(name, about(more.clone()));
            assert_eq!(
                (status, &told["error"]),
                (409, &json!("this session declares no task")),
                "{name}"
            );
            let mut gone = about(more);
            gone["start"] = json!("1");
            let answer = machine.call(name, gone);
            let expected = match name {
                "invocations" => (200, json!({ "ended": true })),
                _ => (409, json!({ "error": "this session has ended" })),
            };
            assert_eq!(answer, expected, "{name}");
        }
    }
}

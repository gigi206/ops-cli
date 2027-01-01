//! Starting a session: `sbx run --detach` and `sbx app run --detach`, run for the person ([`Runs`]).
//!
//! The launch is a command of its own and not a call into it: the daemon is forked, which takes a
//! process of a single thread.
//!
//! A launch in the background is cancelled as a run is stopped ([`Runs::stop`]): its daemon is among
//! the processes the command has started, and ends with them before it has run anything. One in a
//! terminal ends with its terminal.

use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{Answer, project_dir};
use super::http::Response;
use super::live::OnSession;
use super::runs::{Asked, Ended, Kind, Runs, Seen};
use super::terminal::{self, Size, Terminals};
use super::volume::Kept;
use super::{live, output};
use crate::cli::app::launch_args;
use crate::config::view::display_argv;
use crate::{config, diag, sandbox, session};

/// What to start, and where.
#[derive(Deserialize)]
pub(super) struct Start {
    project: String,
    /// The app to start. Without one, `words` is a command.
    app: Option<String>,
    /// The words of the command, or the arguments given to the app after its own.
    words: Vec<String>,
    /// Whether the session records the programs it starts and the files of the project it writes.
    observe: bool,
    /// The size of the terminal to run it in. Without one it runs in the background.
    terminal: Option<Size>,
    /// What this launch alone is given.
    #[serde(default)]
    once: Once,
    /// What it learns of what its app needs.
    learn: Option<Learn>,
}

/// The override flags of one launch, each with its value, in the order they were given.
pub(super) type Once = Vec<(String, String)>;

/// `once`, read as a launch reads its flags, or why it holds something that is not one of them.
pub(super) fn overrides(once: &Once) -> Result<config::CliOverrides, Response> {
    let mut cli = config::CliOverrides::default();
    for (flag, value) in once {
        let known = cli.values_of(flag).ok_or_else(|| {
            let flag = diag::visible(flag);
            Response::refusal(422, &format!("`{flag}` sets nothing for one launch"))
        })?;
        if value.contains('\0') {
            let why = format!("the value of `{flag}` cannot hold a NUL character");
            return Err(Response::refusal(422, &why));
        }
        known.push(value.clone());
    }
    Ok(cli)
}

/// What a launch learns from its run, and where the rules that come of it go.
#[derive(Deserialize)]
struct Learn {
    /// How wide a rule is for an address it was refused, when it learns them.
    net: Option<String>,
    /// How wide a rule is for a program it ran, when it learns them.
    proc: Option<String>,
    keep: Keep,
}

/// Where what was learned is written.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Keep {
    /// Nowhere: it is told alone.
    Nowhere,
    /// The settings of the project.
    Project,
    /// The settings of the app, for every project.
    App,
}

impl Learn {
    /// The flags that ask for it, or why nothing would be learned.
    fn flags(&self) -> Result<Vec<String>, Response> {
        let unfit = |why: String| Response::refusal(422, &why);
        let mut flags = Vec::new();
        if let Some(width) = &self.net {
            sandbox::NetGranularity::parse(width).map_err(unfit)?;
            flags.push(format!("--net-learn={width}"));
        }
        if let Some(width) = &self.proc {
            sandbox::ProcGranularity::parse(width).map_err(unfit)?;
            flags.push(format!("--proc-learn={width}"));
        }
        if flags.is_empty() {
            return Err(unfit(
                "there is nothing to learn: ask for one of the two".into(),
            ));
        }
        let keep = match self.keep {
            Keep::Nowhere => "--dry-run",
            Keep::Project => "--local",
            Keep::App => "--global",
        };
        flags.push(keep.into());
        Ok(flags)
    }
}

/// A running session to open a shell in, and the size of the terminal it is given.
#[derive(Deserialize)]
pub(super) struct Attach {
    #[serde(flatten)]
    session: OnSession,
    terminal: Size,
}

/// Start a session, or say why nothing was run.
pub(super) fn start(runs: &Runs, terminals: &Terminals, kept: &Kept, args: &Start) -> Answer {
    let unfit = |why: &str| Err(Response::refusal(422, why));
    let project = project_dir(&args.project)?;
    let first = args.words.first();
    if let Some(name) = &args.app
        && !config::is_valid_app_name(name)
    {
        let name = diag::visible(name);
        return unfit(&format!("no app is named `{name}`: {}", config::NAME_RULE));
    }
    // With no command, `sbx run` opens a shell, which takes a terminal.
    let no_program = first.map_or(args.terminal.is_none(), |word| word.is_empty());
    if args.app.is_none() && no_program {
        return unfit("a command begins with the program to run");
    }
    if args.words.iter().any(|word| word.contains('\0')) {
        return unfit("a word of a command cannot hold a NUL character");
    }
    let named = args.app.iter().chain(&args.words).cloned();
    let what = match args.app.is_none() && first.is_none() {
        true => "A shell".into(),
        false => diag::visible(&display_argv(&named.collect::<Vec<_>>())),
    };
    let of = json!({ "app": args.app });
    let asked = [
        (args.terminal.is_none(), "--detach"),
        (args.observe, "--observe"),
    ];
    let asked = asked.into_iter().filter(|(on, _)| *on);
    let mut flags: Vec<String> = asked.map(|(_, flag)| flag.into()).collect();
    if let Some(learn) = &args.learn {
        // It reads what it learned to the person, once the app has ended.
        if args.app.is_none() || args.terminal.is_none() {
            return unfit("only an app that is started in a terminal learns what it needs");
        }
        flags.extend(learn.flags()?);
    }
    overrides(&args.once)?;
    let once = args.once.iter();
    flags.extend(once.map(|(flag, value)| format!("{flag}={value}")));
    let words = launch_args(args.app.as_deref(), &args.words, &flags);
    if let Some(size) = args.terminal {
        // It would run from a place the data is leaving.
        let asked = terminal::Asked {
            project,
            what,
            of,
            args: words,
            size,
            // The first launch in a terminal adopts a volume, where this console would not find its
            // session. A directory that is named is kept.
            data_dir: kept.plain().map(Path::to_path_buf),
        };
        let Some(opened) = runs.unless(Kind::Volume, || terminals.open(asked)) else {
            let why = "the volume of sbx is being changed: start it once that has ended";
            return Err(Response::refusal(409, why));
        };
        return Ok(json!({ "terminal": opened? }));
    }
    let id = runs.run(Asked {
        kind: Kind::Launch,
        project,
        of,
        what,
        args: words,
        may_stop: true,
    })?;
    Ok(json!({ "id": id }))
}

/// Open a shell in a running session, in a terminal of its own: the session goes on when it closes.
pub(super) fn attach(data_dir: &Path, terminals: &Terminals, args: &Attach) -> Answer {
    let session = args.session.found(data_dir)?;
    let name = sandbox::cage_name(session.app(), &session.project);
    // The shell is opened from the folder of the project when it is still there, and from any other
    // when it is not: the session is named by its pid alone.
    let project = match session.project.is_dir() {
        true => session.project.clone(),
        false => "/".into(),
    };
    let pid = session.pid.to_string();
    let id = terminals.open(terminal::Asked {
        project,
        what: format!("A shell in {name}"),
        of: json!({ "session": session.pid, "start": session.start_ticks.to_string() }),
        args: ["session", "attach", &pid].map(OsString::from).into(),
        size: args.terminal,
        data_dir: None,
    })?;
    Ok(json!({ "terminal": id }))
}

/// How the last launch goes: what it said past what the page has, and what came of it.
pub(super) fn progress(data_dir: &Path, runs: &Runs, args: &Seen) -> Answer {
    let Some(launch) = runs.last(Kind::Launch) else {
        return Ok(json!({ "run": null }));
    };
    launch.progress(args, |ended| match ended {
        None => Ok(json!({ "state": "starting" })),
        Some(ended) if launch.was_stopped(ended) => Ok(json!({ "state": "cancelled" })),
        Some(ended) => came_of(data_dir, &launch.project, ended),
    })
}

/// The last launch in a word, for the page that lists the sessions: one that is under way or failed
/// is not among them.
pub(super) fn last(runs: &Runs) -> Json {
    runs.last(Kind::Launch).map_or(Json::Null, |launch| {
        let state = match launch.ended() {
            None => "starting",
            Some(ended) if launch.was_stopped(ended) => "cancelled",
            Some(Ended { session: None, .. }) => "failed",
            Some(_) => "started",
        };
        json!({ "what": launch.what, "state": state })
    })
}

/// What came of a launch in `project`, as it is now: a session may be over by the time the page asks.
///
/// The pid was read from what the launch said, and what sets the cage up says things there too. The
/// page is sent only to a session this launch can have started.
fn came_of(data_dir: &Path, project: &Path, ended: &Ended) -> Answer {
    let Some((pid, start)) = ended.session else {
        let why = ended.status.as_ref().map(ToString::to_string);
        let why = why.unwrap_or_else(Clone::clone);
        return Ok(json!({ "state": "failed", "why": why }));
    };
    if let Some(start) = start {
        let is_it = |s: &session::Session| {
            (s.pid, s.start_ticks) == (pid, start) && s.detached && s.project == project
        };
        let state = match live::live_sessions(data_dir)?.iter().any(is_it) {
            true => "running",
            false if session::incarnation_is_live(pid, start) => "unlisted",
            false => return Ok(printed(data_dir, pid, ended.at)),
        };
        return Ok(json!({ "state": state, "pid": pid, "start": start.to_string() }));
    }
    Ok(printed(data_dir, pid, ended.at))
}

/// A session that is over, and what it printed.
///
/// A log is named by the pid alone. One whose last session began after the launch ended is by then
/// the log of another, and is not read.
fn printed(data_dir: &Path, pid: u32, launched: SystemTime) -> Json {
    let log = sandbox::detach_log_path(data_dir, pid);
    let mut last = None;
    let found = output::headers(&log, pid, 0, |header, lines| {
        last = Some((header.started, lines.end));
        true
    });
    let read = found.ok().and(last).and_then(|(started, at)| {
        let started = UNIX_EPOCH.checked_add(Duration::from_secs(started))?;
        (started <= launched).then(|| output::read_ended(&log, pid, at).ok())?
    });
    let (text, cut) = read.map_or((None, false), |(text, cut)| (Some(text), cut));
    json!({ "state": "over", "pid": pid, "printed": text, "cut": cut })
}

#[cfg(test)]
mod tests {
    use super::super::api::{self, tests::Desk};
    use super::super::live::tests::registered;
    use super::super::runs::WARNINGS_MAX;
    use super::super::runs::tests::{Bench, WITHIN};
    use super::super::terminal::tests::rows;
    use super::*;
    use crate::cli::app::learning_of;
    use crate::config::manage::Scope;
    use crate::session::{self, Registry, Session, SessionRuntime};
    use std::time::Instant;

    impl Bench {
        /// Let the script go past where it waits for the file `name`.
        fn let_go(&self, name: &str) {
            std::fs::write(self.project().join(name), "").unwrap();
        }

        fn start(&self, app: Option<&str>, words: &[&str]) -> (u16, Json) {
            let args = json!({
                "project": self.project(), "app": app, "words": words, "observe": true,
            });
            self.call("start", args)
        }

        /// How the last launch goes, read from `from`, once `ready` says it is where the test wants
        /// it.
        fn goes(&self, id: &Json, from: &Json, ready: impl Fn(&Json) -> bool) -> Json {
            self.once("starting", &json!({ "id": id, "from": from }), ready)
        }

        fn came(&self, id: &Json, state: &str) -> Json {
            self.goes(id, &json!(0), |now| now["run"]["came"]["state"] == state)
        }
    }

    /// The shell that waits for the file `name`, for as long as a test may take.
    fn wait_for(name: &str) -> String {
        format!("for i in $(seq 600); do [ -e {name} ] && break; sleep 0.05; done")
    }

    fn announce(pid: impl std::fmt::Display) -> String {
        format!("echo 'sbx: started `it` as detached session '{pid}' (logs: /l)' >&2")
    }

    #[test]
    fn a_launch_is_followed_to_the_session_it_names() {
        let me = std::process::id();
        let bench = Bench::new(&format!("echo one; {}; {}", wait_for("go"), announce(me)));
        let my =
            Session::current(bench.project(), session::Kind::Run, SessionRuntime::Project).unwrap();
        let start = my.start_ticks.to_string();
        Registry::at(&bench.data())
            .register(&my.detached())
            .unwrap();
        assert_eq!(bench.call("starting", json!({})).1["run"], Json::Null);

        let (status, begun) = bench.start(None, &["npm", "run", "a b"]);
        assert_eq!(status, 200, "{begun}");
        let id = &begun["id"];
        let first = bench.goes(id, &json!(0), |now| now["text"] != "");
        assert_eq!(first["text"], "one\n");
        assert_eq!(first["run"]["what"], "npm run 'a b'");
        assert_eq!(first["run"]["came"], json!({ "state": "starting" }));
        let (status, refused) = bench.start(None, &["true"]);
        assert_eq!(status, 409, "{refused}");
        let listed = json!({ "what": "npm run 'a b'", "state": "starting" });
        assert_eq!(bench.call("live", json!({})).1["starting"], listed);

        // Leaving it now would let another start beside it, and lose why it failed if it does.
        bench.call("leave", json!({ "id": id }));
        assert_eq!(bench.start(None, &["true"]).0, 409);

        bench.let_go("go");
        let came = json!({ "state": "running", "pid": me, "start": start });
        let last = bench.goes(id, &first["next"], |now| now["run"]["came"] == came);
        assert!(
            last["text"].as_str().unwrap().starts_with("sbx: started"),
            "{last}"
        );
        // A page that has read nothing of this launch is given it whole, whatever it had read.
        let (_, whole) = bench.call("starting", json!({ "id": 99, "from": first["next"] }));
        assert!(
            whole["text"].as_str().unwrap().starts_with("one"),
            "{whole}"
        );

        bench.call("leave", json!({ "id": 99 }));
        assert_eq!(bench.call("starting", json!({})).1["run"]["id"], *id);
        bench.call("leave", json!({ "id": id }));
        assert_eq!(bench.call("starting", json!({})).1["run"], Json::Null);
    }

    /// The pid of a session is given again once it has ended, and a session outlives the folder of
    /// its project.
    #[test]
    fn a_shell_is_opened_in_the_session_that_is_named_wherever_its_project_went() {
        let tmp = crate::testutil::TmpDir::new();
        let [data, project] = ["data", "shop"].map(|name| tmp.path().join(name));
        for dir in [&data, &project] {
            std::fs::create_dir(dir).unwrap();
        }
        let project = project.canonicalize().unwrap();
        let exe = tmp.path().join("sbx");
        crate::testutil::write_script(&exe, "echo \"$@\"\npwd -P");
        let state = api::State::starting_with(Some(data.clone()), exe);
        let asks = |name: &str, args: Json| -> (u16, Json) {
            let answer = api::call(name, args.to_string().as_bytes(), &state).unwrap();
            (
                answer.status(),
                serde_json::from_slice(answer.body()).unwrap(),
            )
        };
        let me = registered(&data, &project);
        let attach = |start: u64| {
            let size = json!({ "columns": 300, "rows": 5 });
            let start = start.to_string();
            asks(
                "attach",
                json!({ "pid": me.pid, "start": start, "terminal": size }),
            )
        };
        let (status, refused) = attach(me.start_ticks + 1);
        assert_eq!(status, 409, "{refused}");
        assert_eq!(asks("live", json!({})).1["terminals"], json!([]));

        let runs_from = |dir: &Path| {
            let (status, opened) = attach(me.start_ticks);
            assert_eq!(status, 200, "{opened}");
            let seen = json!({ "id": opened["terminal"], "seen": 0, "past": 0 });
            let by = Instant::now() + WITHIN;
            let told = loop {
                let (_, told) = asks("screen", seen.clone());
                if !told["over"].is_null() {
                    break told;
                }
                assert!(Instant::now() < by, "still {told}");
                std::thread::sleep(Duration::from_millis(10));
            };
            let ran = [
                format!("session attach {}", me.pid),
                dir.display().to_string(),
            ];
            assert_eq!(rows(&told)[..2], ran);
            let of = json!({ "session": me.pid, "start": me.start_ticks.to_string() });
            assert_eq!(told["of"], of);
        };
        runs_from(&project);
        std::fs::remove_dir(&project).unwrap();
        runs_from(Path::new("/"));
    }

    /// The daemon of a launch is a session of its own, and is what sets the sandbox up.
    #[test]
    fn a_launch_is_cancelled_with_the_daemon_it_forked() {
        let bench = Bench::new(&format!(
            "echo one; setsid sh -c '{}; echo ran > ran' & {}; echo late",
            wait_for("go"),
            wait_for("never"),
        ));
        let (_, begun) = bench.start(Some("claude"), &[]);
        let id = &begun["id"];
        bench.goes(id, &json!(0), |now| now["text"] != "");
        let (status, stopped) = bench.call("interrupt", json!({ "id": id }));
        assert_eq!(status, 200, "{stopped}");
        bench.came(id, "cancelled");
        let listed = json!({ "what": "claude", "state": "cancelled" });
        assert_eq!(bench.call("live", json!({})).1["starting"], listed);

        bench.let_go("go");
        std::thread::sleep(Duration::from_millis(500));
        assert!(!bench.project().join("ran").exists(), "its daemon went on");
        bench.call("leave", json!({ "id": id }));
        assert_eq!(bench.start(None, &["true"]).0, 200);
    }

    /// The page has the button until it learns that the launch failed, which says why.
    #[test]
    fn a_launch_that_failed_before_it_was_cancelled_is_told_as_it_ended() {
        let bench = Bench::new("exit 1");
        let (_, begun) = bench.start(Some("claude"), &[]);
        bench.came(&begun["id"], "failed");
        bench.call("interrupt", json!({ "id": begun["id"] }));
        let failed = bench.came(&begun["id"], "failed");
        assert_eq!(failed["run"]["came"]["why"], "exit status: 1");
        let listed = &bench.call("live", json!({})).1["starting"];
        assert_eq!(listed["state"], "failed");
    }

    /// The command is over when it ends, and not when all it started has let go of its output.
    #[test]
    fn a_launch_that_fails_says_what_it_said() {
        let late = format!("({}; echo late) &", wait_for("go"));
        let bench = Bench::new(&format!(
            "echo \"$@\"; pwd; readlink /proc/$$/fd/0; cut -d' ' -f6 /proc/$$/stat; echo $$; \
             {late} echo cause >&2; exit 2"
        ));
        let (_, begun) = bench.start(Some("claude"), &["--detach=no", "-c"]);
        let failed = bench.came(&begun["id"], "failed");
        assert_eq!(failed["run"]["of"]["app"], "claude");
        assert_eq!(failed["run"]["what"], "claude --detach=no -c");
        assert_eq!(failed["run"]["came"]["why"], "exit status: 2");
        assert_eq!(
            bench.call("live", json!({})).1["starting"]["state"],
            "failed"
        );
        let said: Vec<&str> = failed["text"].as_str().unwrap().lines().collect();
        let project = bench.project();
        assert_eq!(
            said[..3],
            [
                "run claude --detach --observe -- --detach=no -c",
                project.to_str().unwrap(),
                "/dev/null"
            ]
        );
        assert_eq!(said[3], said[4], "it leads a session of its own");
        assert_eq!(said[5..], ["cause"]);

        bench.let_go("go");
        bench.goes(&begun["id"], &failed["next"], |now| now["text"] == "late\n");
        let (status, again) = bench.start(None, &["true"]);
        assert_eq!(status, 200, "nothing is under way: {again}");
        assert_ne!(again["id"], begun["id"]);
    }

    /// A program with nothing to wait for is over before the page can open its session.
    #[test]
    fn a_session_that_is_over_already_is_told_with_what_it_printed() {
        let bench = Bench::new(&format!(
            "mkdir -p ../data/logs; \
             printf '=== sbx session %s started=%s ===\\nbye\\n' $$ $(date +%s) \
             > ../data/logs/$$.log; {}",
            announce("$$")
        ));
        let (_, begun) = bench.start(None, &["true"]);
        let over = bench.came(&begun["id"], "over");
        assert_eq!(over["run"]["came"]["printed"], "bye\n");

        let pid = over["run"]["came"]["pid"].as_u64().unwrap();
        let log = sandbox::detach_log_path(&bench.data(), pid as u32);
        let own = std::fs::read_to_string(&log).unwrap();
        // It can make its log as long as it likes, and the page is told the end of that.
        let long = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
        long.set_len(32 << 30).unwrap();
        let printing = std::fs::OpenOptions::new().append(true).open(&log);
        std::io::Write::write_all(&mut printing.unwrap(), b"\nlast\n").unwrap();
        let told = || bench.came(&begun["id"], "over");
        let (over, took) = crate::testutil::time_of_this_thread(told);
        assert!(took < Duration::from_secs(10), "{took:?}");
        let came = &over["run"]["came"];
        assert_eq!(
            (&came["printed"], &came["cut"]),
            (&json!("last\n"), &json!(true))
        );

        // Another session is given the pid, and prints to the same log. What runs in a session can
        // print such a line as well, with a time no clock holds.
        for started in [99_999_999_999, u64::MAX] {
            let another = format!("=== sbx session {pid} started={started} ===\nof another\n");
            std::fs::write(&log, own.clone() + &another).unwrap();
            let over = bench.came(&begun["id"], "over");
            assert_eq!(over["run"]["came"]["printed"], Json::Null, "{started}");
        }
    }

    /// The session a page opens is one this launch can have started: in the background, and in its
    /// project.
    #[test]
    fn a_session_that_no_listing_shows_as_the_launchs_own_is_told_as_unlisted() {
        let me = std::process::id();
        let bench = Bench::new(&announce(me));
        let of = |project: &Path| {
            Session::current(project.into(), session::Kind::Run, SessionRuntime::Project).unwrap()
        };
        let elsewhere = of(Path::new("/work/other")).detached();
        for listed in [None, Some(of(&bench.project())), Some(elsewhere)] {
            if let Some(listed) = &listed {
                Registry::at(&bench.data()).register(listed).unwrap();
            }
            let (_, begun) = bench.start(None, &["true"]);
            let unlisted = bench.came(&begun["id"], "unlisted");
            assert_eq!(unlisted["run"]["came"]["pid"], me);
        }
    }

    #[test]
    fn what_a_launch_warned_of_is_told_apart_from_what_it_said() {
        let bench = Bench::new(&format!(
            "echo 'sbx: warning: `fs` is set aside' >&2; echo 'sbx: warning: {}not here'; \
             echo 'sbx: note: no'; yes copying a path of the store | head -n 20000; \
             printf 'sbx: warning: \\033[31mred\\n'; {}",
            sandbox::OBSERVE_FEED_ABSENT,
            announce(std::process::id())
        ));
        let (_, begun) = bench.start(None, &["true"]);
        let unlisted = bench.came(&begun["id"], "unlisted");
        let warned = json!(["`fs` is set aside", "\\x1b[31mred"]);
        assert_eq!(unlisted["run"]["warned"], warned);
        assert_eq!(unlisted["cut"], true);
    }

    #[test]
    fn no_more_warnings_are_told_apart_than_a_page_can_show() {
        let bench = Bench::new("for i in $(seq 50); do echo \"sbx: warning: $i\"; done; exit 1");
        let (_, begun) = bench.start(None, &["true"]);
        let failed = bench.came(&begun["id"], "failed");
        let warned = failed["run"]["warned"].as_array().unwrap();
        assert_eq!(warned.len(), WARNINGS_MAX);
        assert_eq!(warned[0], "1");
    }

    /// A step of the launch may open its error output again by name, which empties it: what is said
    /// next follows what is there.
    #[test]
    fn what_is_said_after_the_output_was_emptied_follows_it() {
        let bench = Bench::new("echo a; echo two, longer > /proc/$$/fd/2; echo three; exit 1");
        let (_, begun) = bench.start(None, &["true"]);
        let failed = bench.came(&begun["id"], "failed");
        assert_eq!(failed["text"], "two, longer\nthree\n");
    }

    /// The page offers what a launch takes, all of it, and nothing a launch would not read.
    #[test]
    fn the_page_offers_every_override_and_every_width_a_launch_takes() {
        let desk = Desk::new();
        let set_aside = |flag: &str, value: &str| {
            let once = vec![(flag.to_string(), value.to_string())];
            let cli = overrides(&once).ok().unwrap();
            let told = config::one_shot(&desk.project(), None, &cli).unwrap();
            [told.refused, told.notes].concat()
        };
        let page = include_str!("assets/app.js");
        let catalogue: Json = serde_json::from_str(include_str!("assets/catalogue.json")).unwrap();
        let offered: Vec<&str> = page
            .lines()
            .filter_map(|line| line.strip_prefix("  { flag: \"")?.split('"').next())
            .collect();
        let taken = crate::help::options_of(&["run"])
            .iter()
            .filter_map(|(option, _)| {
                let name = option.split([' ', '[', '=', ',']).next()?;
                let of_one_launch = config::CliOverrides::default().values_of(name).is_some();
                assert!(
                    of_one_launch
                        || !name.starts_with("--")
                        || ["--", "--detach", "--observe"].contains(&name),
                    "`{name}` is neither an override nor a choice of the page"
                );
                of_one_launch.then_some(name)
            });
        let sorted = |mut names: Vec<&'static str>| {
            names.sort_unstable();
            names
        };
        assert_eq!(sorted(offered), sorted(taken.collect()));

        // A choice of a setting is one of the values its option takes.
        let mut choices = 0;
        for line in page.lines().filter(|line| line.contains(", of: [\"")) {
            let words: Vec<&str> = line.split('"').collect();
            let (flag, table, key) = (words[1], words[5], words[7]);
            let fields = catalogue["types"][table]["fields"].as_array().unwrap();
            let field = fields.iter().find(|field| field["key"] == key).expect(line);
            let options = match field["options"].as_array() {
                Some(options) => options
                    .iter()
                    .map(|o| o["value"].as_str().unwrap())
                    .collect(),
                None => vec!["true", "false"],
            };
            for option in options {
                assert_eq!(set_aside(flag, option), [""; 0], "{flag}={option}");
                choices += 1;
            }
        }
        assert!(choices > 18, "{choices}");

        // So is what a field shows as an example, and what its help says it takes.
        let mut shown: Vec<(&str, String)> = page
            .lines()
            .filter(|line| line.starts_with("  { flag: \""))
            .filter_map(|line| {
                let (_, example) = line.split_once("placeholder: ")?;
                let quote = example.chars().next()?;
                let example = example[1..].split(quote).next()?.replace("\\n", "\n");
                Some((line.split('"').nth(1)?, example))
            })
            .collect();
        assert_eq!(shown.len(), 10, "{shown:?}");
        shown.push(("--bind", "~/data:rw".into()));
        shown.push(("--fs", "readonly=prod.key".into()));
        // The folder of the example is there on the machine of who types it.
        let folder = desk.project().with_file_name("folder");
        std::fs::create_dir(&folder).unwrap();
        let folder = folder.display().to_string();
        for (flag, example) in shown {
            let example = example.replace("~/data", &folder);
            assert_eq!(set_aside(flag, &example), [""; 0], "{flag}={example}");
        }

        let widths = |of: &str| {
            let line = page
                .lines()
                .find(|line| line.contains(&format!("flag: \"{of}\"")))
                .unwrap();
            let (_, widths) = line.split_once("widths: {").unwrap();
            let named = widths
                .split(", ")
                .map(|width| width.split(':').next().unwrap().trim());
            named.map(String::from).collect::<Vec<_>>()
        };
        let (net, proc) = (widths("--net-learn"), widths("--proc-learn"));
        assert!(
            net.iter()
                .all(|width| sandbox::NetGranularity::parse(width).is_ok()),
            "{net:?}"
        );
        assert!(
            proc.iter()
                .all(|width| sandbox::ProcGranularity::parse(width).is_ok()),
            "{proc:?}"
        );
        assert_eq!((net.len(), proc.len()), (3, 2));
    }

    #[test]
    fn what_is_asked_for_one_launch_reaches_it_as_it_was_typed() {
        let bench = Bench::new("printf '%s|' \"$@\"; exit 1");
        let start = |more: Json| {
            let mut args = json!({
                "project": bench.project(), "app": "claude", "words": ["-c"], "observe": false,
            });
            args.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            bench.call("start", args)
        };
        for (more, why) in [
            (json!({ "once": [["--detach", "no"]] }), "sets nothing"),
            (json!({ "once": [["--env", "A=\u{0}"]] }), "NUL"),
            (
                json!({ "learn": { "net": "path", "keep": "nowhere" } }),
                "in a terminal",
            ),
        ] {
            let (status, refused) = start(more);
            assert!(
                status == 422 && refused.to_string().contains(why),
                "{refused}"
            );
        }
        let (status, begun) =
            start(json!({ "once": [["--env", "A=b c"], ["--config", "x = 1\ny = 2"]] }));
        assert_eq!(status, 200, "{begun}");
        let failed = bench.came(&begun["id"], "failed");
        assert_eq!(
            failed["text"],
            "run|claude|--detach|--env=A=b c|--config=x = 1\ny = 2|--|-c|"
        );
    }

    #[test]
    fn what_a_launch_learns_is_asked_for_in_the_words_it_reads() {
        let learn = |net: Option<&str>, proc: Option<&str>, keep| Learn {
            net: net.map(String::from),
            proc: proc.map(String::from),
            keep,
        };
        for keep in [Keep::Nowhere, Keep::Project, Keep::App] {
            let mut flags = learn(Some("path"), Some("name"), keep)
                .flags()
                .ok()
                .unwrap();
            flags.push("--observe".into());
            let line = launch_args(Some("demo"), &[], &flags);
            let (net, proc, scope, dry_run) = learning_of(&line[2..]).unwrap();
            assert_eq!(net, Some(sandbox::NetGranularity::Path));
            assert_eq!(proc, Some(sandbox::ProcGranularity::Name));
            assert!(match keep {
                Keep::Nowhere => dry_run,
                Keep::Project => !dry_run && matches!(scope, Scope::Local),
                Keep::App => !dry_run && matches!(scope, Scope::Global),
            });
        }
        for (net, proc) in [(None, None), (Some("wide"), None), (None, Some("domain"))] {
            assert!(
                learn(net, proc, Keep::Nowhere).flags().is_err(),
                "{net:?} {proc:?}"
            );
        }
    }

    #[test]
    fn what_cannot_be_a_command_or_an_app_runs_nothing() {
        let bench = Bench::new("touch ran");
        for (app, words) in [
            (None, &[][..]),
            (None, &[""]),
            (None, &["echo", "a\0b"]),
            (Some("--help"), &[]),
            (Some("../shop"), &[]),
            (Some(""), &[]),
        ] {
            let (status, refused) = bench.start(app, words);
            assert_eq!(status, 422, "{app:?} {words:?}: {refused}");
        }
        let nowhere = json!({
            "project": bench.project().join("gone"), "words": ["true"], "observe": false,
        });
        assert_eq!(bench.call("start", nowhere).0, 422);
        assert_eq!(bench.call("starting", json!({})).1["run"], Json::Null);
        assert!(!bench.project().join("ran").exists());
    }
}

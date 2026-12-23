//! Starting a session: `sbx run --detach` and `sbx app run --detach`, run for the person.
//!
//! The launch is a command of its own and not a call into it: the daemon is forked, which takes a
//! process of a single thread. It is the command a person would type, so what it refuses is refused
//! here in the same words.
//!
//! A first launch may fetch and build for minutes, so [`start`] answers once the command runs, and
//! the page asks how it goes ([`progress`]). The console holds one launch, the last. Another is
//! refused while that one is under way: two first launches would set up the same store at once.
//! Nothing here ends a launch, as an interrupt at a terminal would not: its daemon left the
//! terminal before it began to build. One that has ended is held until the page is done with it
//! ([`leave`]), so that why it failed is still told to a person who was on another page.

use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{Answer, project_dir, shown};
use super::http::Response;
use super::{live, output};
use crate::cli::app::detached_launch;
use crate::cli::session::{last_header_at, tail_bytes};
use crate::config::view::display_argv;
use crate::sandbox::locks::locked;
use crate::{config, diag, sandbox, session};

/// How much of the end of what a launch said is searched for the session it announces, which its
/// last lines name.
const ANNOUNCED_WITHIN: u64 = 64 * 1024;

/// How many warnings of a launch are told apart from the rest of what it said, which holds them all.
const WARNINGS_MAX: usize = 20;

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
}

/// How far the page has read what a launch says.
#[derive(Deserialize)]
pub(super) struct Seen {
    /// The launch it read, if it has read one.
    id: Option<u64>,
    #[serde(default)]
    from: u64,
}

/// The launch the page is done with.
#[derive(Deserialize)]
pub(super) struct Leave {
    id: u64,
}

/// What this console has started, of which it holds the last.
pub(super) struct Starts {
    /// The `sbx` a launch runs.
    exe: PathBuf,
    held: Mutex<Held>,
}

/// The last launch, and how many there were: the number names one to the page.
///
/// It is kept to be read, so it is taken back after a panic: a number may then have named no launch.
#[derive(Default)]
struct Held {
    count: u64,
    last: Option<Arc<Launch>>,
}

/// One launch.
struct Launch {
    id: u64,
    began: Instant,
    project: PathBuf,
    app: Option<String>,
    /// The app and its arguments, or the command, as one line.
    what: String,
    /// All that is said until the session runs, by sbx and by what it runs to set it up.
    said: File,
    ended: OnceLock<Ended>,
}

/// How the command of a launch ended.
struct Ended {
    at: SystemTime,
    came: Came,
    /// The first [`WARNINGS_MAX`] warnings it gave. What was set aside on the way is said there and
    /// nowhere else, and downloads may have pushed it far up.
    warned: Vec<String>,
}

/// What came of a launch.
enum Came {
    /// A session: its pid, and its start time unless it was over by then.
    Session(u32, Option<u64>),
    /// None, and how the command ended.
    Nothing(String),
}

impl Starts {
    /// A console that starts sessions with the `sbx` at `exe`.
    pub(super) fn with(exe: PathBuf) -> Self {
        Starts {
            exe,
            held: Mutex::default(),
        }
    }

    /// The command that starts what `args` ask for in `project`, saying all it says in `said`.
    ///
    /// A file and not a pipe: the launch goes on when the console stops, and would be stopped by a
    /// pipe nobody reads any more. It is written at its end, wherever that is by then.
    fn command(&self, args: &Start, project: &Path, said: &File) -> std::io::Result<Command> {
        let said = OpenOptions::new().append(true).open(path_of(said))?;
        let mut command = Command::new(&self.exe);
        command
            .args(detached_launch(
                args.app.as_deref(),
                &args.words,
                args.observe,
            ))
            .current_dir(project)
            .stdin(Stdio::null())
            .stdout(said.try_clone()?)
            .stderr(said);
        sandbox::away_from_the_terminal(&mut command);
        Ok(command)
    }
}

/// Where this process opens `file` again, for a handle with an offset and a mode of its own.
fn path_of(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

impl Launch {
    /// Wait for the command to end, and tell what came of it.
    ///
    /// The start time of the session is read at once, so that a process given its pid later is
    /// never taken for it.
    fn wait(&self, mut command: Child) {
        let status = command.wait();
        let at = SystemTime::now();
        let session = status.as_ref().is_ok_and(|s| s.success()).then(|| {
            let (said, ..) = tail_bytes(&path_of(&self.said), ANNOUNCED_WITHIN).ok()?;
            sandbox::announced_session(&String::from_utf8_lossy(&said))
        });
        let came = match (session.flatten(), status) {
            (Some(pid), _) => Came::Session(pid, session::read_start_ticks(pid)),
            (None, Ok(status)) => Came::Nothing(status.to_string()),
            (None, Err(e)) => Came::Nothing(e.to_string()),
        };
        let warned = self.warnings();
        let _ = self.ended.set(Ended { at, came, warned });
    }

    /// The warnings in what was said, but for the one about `--observe`: it tells that a terminal
    /// is not shown the programs as they start, and the page reads them elsewhere.
    fn warnings(&self) -> Vec<String> {
        let Ok(said) = File::open(path_of(&self.said)) else {
            return Vec::new();
        };
        let lines = BufReader::new(said).split(b'\n').map_while(Result::ok);
        lines
            .filter_map(|line| {
                let line = String::from_utf8_lossy(&line);
                diag::warning_in(&line).map(diag::visible)
            })
            .filter(|warning| !warning.starts_with(sandbox::OBSERVE_FEED_ABSENT))
            .take(WARNINGS_MAX)
            .collect()
    }
}

/// Start a session, or say why nothing was run.
pub(super) fn start(starts: &Starts, args: &Start) -> Answer {
    let unfit = |why: &str| Err(Response::refusal(422, why));
    let project = project_dir(&args.project)?;
    let first = args.words.first();
    if let Some(name) = &args.app
        && !config::is_valid_app_name(name)
    {
        let name = diag::visible(name);
        return unfit(&format!("no app is named `{name}`: {}", config::NAME_RULE));
    }
    if args.app.is_none() && first.is_none_or(|word| word.is_empty()) {
        return unfit("a command begins with the program to run");
    }
    if args.words.iter().any(|word| word.contains('\0')) {
        return unfit("a word of a command cannot hold a NUL character");
    }

    let mut held = locked(&starts.held);
    if let Some(last) = held.last.as_ref().filter(|last| last.ended.get().is_none()) {
        return Err(Response::refusal(
            409,
            &format!("`{}` is still being started: one at a time", last.what),
        ));
    }
    let not_run = |e: std::io::Error| {
        let why = format!("sbx could not be run: {e}");
        Response::refusal(500, &diag::visible(&why))
    };
    let said = sandbox::memfd::empty(c"sbx-launch").map_err(not_run)?;
    let command = starts
        .command(args, &project, &said)
        .and_then(|mut command| command.spawn())
        .map_err(not_run)?;
    let named = args.app.iter().chain(&args.words).cloned();
    held.count += 1;
    let launch = Arc::new(Launch {
        id: held.count,
        began: Instant::now(),
        project,
        app: args.app.clone(),
        what: diag::visible(&display_argv(&named.collect::<Vec<_>>())),
        said,
        ended: OnceLock::new(),
    });
    let own = Arc::clone(&launch);
    std::thread::Builder::new()
        .spawn(move || own.wait(command))
        .map_err(|e| {
            let why = format!("the launch goes on, and this console cannot follow it: {e}");
            Response::refusal(500, &why)
        })?;
    let id = launch.id;
    held.last = Some(launch);
    Ok(json!({ "id": id }))
}

/// How the last launch goes: what it said past what the page has, and what came of it.
pub(super) fn progress(data_dir: &Path, starts: &Starts, args: &Seen) -> Answer {
    let Some(launch) = locked(&starts.held).last.clone() else {
        return Ok(json!({ "launch": null }));
    };
    // Looked at before what was said is read, so that nothing said before the end is left out.
    let ended = launch.ended.get();
    let from = match args.id {
        Some(id) if id == launch.id => args.from,
        _ => 0,
    };
    let (text, next, cut) =
        output::read(&path_of(&launch.said), Some(from), false).map_err(|e| {
            let why = format!("what the launch says could not be read: {e}");
            Response::refusal(500, &diag::visible(&why))
        })?;
    let came = match ended {
        None => json!({ "state": "starting" }),
        Some(ended) => came_of(data_dir, &launch.project, ended)?,
    };
    Ok(json!({
        "launch": {
            "id": launch.id,
            "project": shown(&launch.project),
            "app": launch.app,
            "what": launch.what,
            "age": launch.began.elapsed().as_secs(),
            "came": came,
            "warned": ended.map(|ended| &ended.warned),
        },
        "text": text,
        "next": next,
        "cut": cut,
    }))
}

/// The last launch in a word, for the page that lists the sessions: one that is under way or failed
/// is not among them.
pub(super) fn last(starts: &Starts) -> Json {
    let last = locked(&starts.held).last.clone();
    last.map_or(Json::Null, |launch| {
        let state = match launch.ended.get().map(|ended| &ended.came) {
            None => "starting",
            Some(Came::Nothing(_)) => "failed",
            Some(Came::Session(..)) => "started",
        };
        json!({ "what": launch.what, "state": state })
    })
}

/// What came of a launch in `project`, as it is now: a session may be over by the time the page asks.
///
/// The pid was read from what the launch said, and what sets the cage up says things there too. The
/// page is sent only to a session this launch can have started.
fn came_of(data_dir: &Path, project: &Path, ended: &Ended) -> Answer {
    let (pid, start) = match &ended.came {
        Came::Session(pid, start) => (*pid, *start),
        Came::Nothing(why) => return Ok(json!({ "state": "failed", "why": why })),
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
    let its_own = last_header_at(&log).is_ok_and(|(header, _)| {
        header
            .and_then(|h| UNIX_EPOCH.checked_add(Duration::from_secs(h.started)))
            .is_some_and(|started| started <= launched)
    });
    let read = its_own
        .then(|| output::read(&log, None, true).ok())
        .flatten();
    let (text, cut) = read.map_or((None, false), |(text, _, cut)| (Some(text), cut));
    json!({ "state": "over", "pid": pid, "printed": text, "cut": cut })
}

/// Forget the launch `args` name, for a page that is done with it. One still under way is kept: what
/// comes of it has not been told.
pub(super) fn leave(starts: &Starts, args: &Leave) -> Answer {
    let mut held = locked(&starts.held);
    held.last
        .take_if(|last| last.id == args.id && last.ended.get().is_some());
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::super::api::{State, call};
    use super::*;
    use crate::session::{Kind, Registry, Session, SessionRuntime};
    use crate::testutil::TmpDir;

    /// A project, and a console whose `sbx` is a script of the test: the shell reads the word that
    /// names the verb as the file to run, and finds it in the project the launch is made from.
    struct Bench {
        tmp: TmpDir,
        state: State,
    }

    impl Bench {
        fn new(script: &str) -> Self {
            let tmp = TmpDir::new();
            std::fs::create_dir_all(tmp.path().join("shop")).unwrap();
            for verb in ["run", "app"] {
                std::fs::write(tmp.path().join("shop").join(verb), script).unwrap();
            }
            let state = State::starting_with(Some(tmp.path().join("data")), "/bin/sh".into());
            Bench { tmp, state }
        }

        fn project(&self) -> PathBuf {
            self.tmp.path().join("shop").canonicalize().unwrap()
        }

        fn data(&self) -> PathBuf {
            self.tmp.path().join("data")
        }

        /// Let the script go past where it waits for the file `name`.
        fn let_go(&self, name: &str) {
            std::fs::write(self.project().join(name), "").unwrap();
        }

        fn call(&self, name: &str, args: Json) -> (u16, Json) {
            let answer = call(name, args.to_string().as_bytes(), &self.state).unwrap();
            let body = serde_json::from_slice(answer.body()).unwrap();
            (answer.status(), body)
        }

        fn start(&self, app: Option<&str>, words: &[&str]) -> (u16, Json) {
            let args = json!({
                "project": self.project(), "app": app, "words": words, "observe": true,
            });
            self.call("start", args)
        }

        /// How the last launch goes, once `ready` says it is where the test wants it.
        fn once(&self, id: &Json, from: &Json, ready: impl Fn(&Json) -> bool) -> Json {
            let limit = Instant::now() + Duration::from_secs(30);
            loop {
                let (status, answer) = self.call("starting", json!({ "id": id, "from": from }));
                assert_eq!(status, 200, "{answer}");
                if ready(&answer) {
                    return answer;
                }
                assert!(Instant::now() < limit, "still {answer}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn came(&self, id: &Json, state: &str) -> Json {
            self.once(id, &json!(0), |now| now["launch"]["came"]["state"] == state)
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
        let my = Session::current(bench.project(), Kind::Run, SessionRuntime::Project).unwrap();
        let start = my.start_ticks.to_string();
        Registry::at(&bench.data())
            .register(&my.detached())
            .unwrap();
        assert_eq!(bench.call("starting", json!({})).1["launch"], Json::Null);

        let (status, begun) = bench.start(None, &["npm", "run", "a b"]);
        assert_eq!(status, 200, "{begun}");
        let id = &begun["id"];
        let first = bench.once(id, &json!(0), |now| now["text"] != "");
        assert_eq!(first["text"], "one\n");
        assert_eq!(first["launch"]["what"], "npm run 'a b'");
        assert_eq!(first["launch"]["came"], json!({ "state": "starting" }));
        let (status, refused) = bench.start(None, &["true"]);
        assert_eq!(status, 409, "{refused}");
        let listed = json!({ "what": "npm run 'a b'", "state": "starting" });
        assert_eq!(bench.call("live", json!({})).1["starting"], listed);

        // Leaving it now would let another start beside it, and lose why it failed if it does.
        bench.call("leave", json!({ "id": id }));
        assert_eq!(bench.start(None, &["true"]).0, 409);

        bench.let_go("go");
        let came = json!({ "state": "running", "pid": me, "start": start });
        let last = bench.once(id, &first["next"], |now| now["launch"]["came"] == came);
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
        assert_eq!(bench.call("starting", json!({})).1["launch"]["id"], *id);
        bench.call("leave", json!({ "id": id }));
        assert_eq!(bench.call("starting", json!({})).1["launch"], Json::Null);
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
        assert_eq!(failed["launch"]["app"], "claude");
        assert_eq!(failed["launch"]["what"], "claude --detach=no -c");
        assert_eq!(failed["launch"]["came"]["why"], "exit status: 2");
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
        bench.once(&begun["id"], &failed["next"], |now| now["text"] == "late\n");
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
        assert_eq!(over["launch"]["came"]["printed"], "bye\n");

        // Another session is given the pid, and prints to the same log. What runs in a session can
        // print such a line as well, with a time no clock holds.
        let pid = over["launch"]["came"]["pid"].as_u64().unwrap();
        let log = sandbox::detach_log_path(&bench.data(), pid as u32);
        let own = std::fs::read_to_string(&log).unwrap();
        for started in [99_999_999_999, u64::MAX] {
            let another = format!("=== sbx session {pid} started={started} ===\nof another\n");
            std::fs::write(&log, own.clone() + &another).unwrap();
            let over = bench.came(&begun["id"], "over");
            assert_eq!(over["launch"]["came"]["printed"], Json::Null, "{started}");
        }
    }

    /// The session a page opens is one this launch can have started: in the background, and in its
    /// project.
    #[test]
    fn a_session_that_no_listing_shows_as_the_launchs_own_is_told_as_unlisted() {
        let me = std::process::id();
        let bench = Bench::new(&announce(me));
        let of = |project: &Path| {
            Session::current(project.into(), Kind::Run, SessionRuntime::Project).unwrap()
        };
        let elsewhere = of(Path::new("/work/other")).detached();
        for listed in [None, Some(of(&bench.project())), Some(elsewhere)] {
            if let Some(listed) = &listed {
                Registry::at(&bench.data()).register(listed).unwrap();
            }
            let (_, begun) = bench.start(None, &["true"]);
            let unlisted = bench.came(&begun["id"], "unlisted");
            assert_eq!(unlisted["launch"]["came"]["pid"], me);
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
        assert_eq!(unlisted["launch"]["warned"], warned);
        assert_eq!(unlisted["cut"], true);
    }

    #[test]
    fn no_more_warnings_are_told_apart_than_a_page_can_show() {
        let bench = Bench::new("for i in $(seq 50); do echo \"sbx: warning: $i\"; done; exit 1");
        let (_, begun) = bench.start(None, &["true"]);
        let failed = bench.came(&begun["id"], "failed");
        let warned = failed["launch"]["warned"].as_array().unwrap();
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
        assert_eq!(bench.call("starting", json!({})).1["launch"], Json::Null);
        assert!(!bench.project().join("ran").exists());
    }
}

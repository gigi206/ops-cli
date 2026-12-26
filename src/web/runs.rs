//! Running `sbx` for the person: a command of its own, away from the terminal of the console, whose
//! progress the page follows.
//!
//! It is a command and not a call, so what it refuses is refused in the words a terminal shows. One
//! may fetch and build for minutes, so [`Runs::run`] answers once it is started, and the page asks
//! how it goes ([`Run::progress`]).
//!
//! The console holds the last of each [`Kind`]. Another of any kind is refused while one is under
//! way: they build in the store of the project or sweep it, and two first ones would set it up at
//! once. One that has ended is held until the page is done with it ([`Runs::leave`]), so that why it
//! failed is still told to a person who was on another page.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read};
use std::os::fd::AsRawFd as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Instant, SystemTime};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{Answer, shown};
use super::http::Response;
use super::{live, output};
use crate::cli::session::{STOP_DEFAULT_DELAY, tail_bytes};
use crate::config::view::display_argv;
use crate::sandbox::locks::locked;
use crate::session::StopOutcome;
use crate::{diag, sandbox, session};

/// How much of the end of what a command said is searched for the session it announces, which its
/// last lines name.
const ANNOUNCED_WITHIN: u64 = 64 * 1024;

/// How many warnings of a command are told apart from the rest of what it said, which holds them
/// all.
pub(super) const WARNINGS_MAX: usize = 20;

/// How far the page has read what a command says.
#[derive(Deserialize)]
pub(super) struct Seen {
    /// The run it read, if it has read one.
    id: Option<u64>,
    #[serde(default)]
    from: u64,
}

/// A run the page names: the one it is done with, or the one to stop.
#[derive(Deserialize)]
pub(super) struct Named {
    id: u64,
}

/// How far into what a command says its warnings are looked for, and the most bytes read of a line.
/// What a command runs may write there too, without end.
const WARNED_WITHIN: u64 = 64 * 1024 * 1024;
const LINE_MAX: u64 = 16 * 1024;

/// What a command is run for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    /// To start a session, which goes on by itself: the command ends once it runs.
    Launch,
    /// To roll what is pinned forward: the work is the command, which ends with it.
    Roll,
    /// To free room, or to tell what would be freed.
    Clean,
    /// To install, change or remove a plugin or a store.
    Plugins,
    /// To change the volume the data is kept in.
    Volume,
}

/// What this console has run, of which it holds the last of each kind.
pub(super) struct Runs {
    /// The `sbx` that is run.
    exe: PathBuf,
    held: Mutex<Held>,
}

/// The last runs, and how many there were: the number names one to the page.
///
/// They are kept to be read, so they are taken back after a panic: a number may then have named no
/// run.
#[derive(Default)]
struct Held {
    count: u64,
    last: BTreeMap<Kind, Arc<Run>>,
}

/// What is asked of `sbx`, and where.
pub(super) struct Asked {
    pub(super) kind: Kind,
    pub(super) project: PathBuf,
    /// What a person calls it, as one line.
    pub(super) what: String,
    /// What the page asked for, given back to it with the progress.
    pub(super) of: Json,
    pub(super) args: Vec<OsString>,
    /// Whether the page may end it before its end. Not what removes a tree, which would be left
    /// neither whole nor gone.
    pub(super) may_stop: bool,
}

/// One command.
pub(super) struct Run {
    id: u64,
    kind: Kind,
    began: Instant,
    pub(super) project: PathBuf,
    pub(super) what: String,
    of: Json,
    may_stop: bool,
    /// The process of the command, and its start time: a pid alone may be another's by the time it
    /// is stopped.
    process: (u32, Option<u64>),
    /// Whether the page has asked for its end.
    stopped: AtomicBool,
    /// All that is said until the command ends, by sbx and by what it runs.
    said: File,
    ended: OnceLock<Ended>,
}

/// The warnings among the lines of `said`, but for the one about `--observe` ([`Run::warnings`]).
fn warnings_in(said: impl Read) -> Vec<String> {
    let mut said = BufReader::new(said.take(WARNED_WITHIN));
    let (mut warned, mut line, mut begins) = (Vec::new(), Vec::new(), true);
    while warned.len() < WARNINGS_MAX {
        line.clear();
        match said.by_ref().take(LINE_MAX).read_until(b'\n', &mut line) {
            Ok(n) if n > 0 => {}
            _ => break,
        }
        let whole = line.pop_if(|last| *last == b'\n').is_some();
        if std::mem::replace(&mut begins, whole)
            && let Some(warning) = diag::warning_in(&String::from_utf8_lossy(&line))
            && !warning.starts_with(sandbox::OBSERVE_FEED_ABSENT)
        {
            warned.push(diag::visible(warning));
        }
    }
    warned
}

/// How a command ended.
pub(super) struct Ended {
    pub(super) at: SystemTime,
    /// Its status, or why that is not known.
    pub(super) status: Result<ExitStatus, String>,
    /// The session a launch that succeeded announced: its pid, and its start time unless it was
    /// over by then.
    pub(super) session: Option<(u32, Option<u64>)>,
    /// The first [`WARNINGS_MAX`] warnings it gave. What was set aside on the way is said there and
    /// nowhere else, and downloads may have pushed it far up.
    warned: Vec<String>,
}

impl Runs {
    /// A console that runs the `sbx` at `exe`.
    pub(super) fn with(exe: PathBuf) -> Self {
        Runs {
            exe,
            held: Mutex::default(),
        }
    }

    /// The command that runs sbx with `asked`, saying all it says in `said`.
    ///
    /// A file and not a pipe: the command goes on when the console stops, and would be stopped by a
    /// pipe nobody reads any more. It is written at its end, wherever that is by then.
    fn command(&self, asked: &Asked, said: &File) -> std::io::Result<Command> {
        let said = OpenOptions::new().append(true).open(path_of(said))?;
        let mut command = Command::new(&self.exe);
        command
            .args(&asked.args)
            .current_dir(&asked.project)
            .stdin(Stdio::null())
            .stdout(said.try_clone()?)
            .stderr(said);
        sandbox::away_from_the_terminal(&mut command);
        Ok(command)
    }

    /// Run what is `asked`, or say why nothing was run. The answer is the number of the run.
    pub(super) fn run(&self, asked: Asked) -> Result<u64, Response> {
        self.run_if(asked, || Ok(()))
    }

    /// [`Self::run`], unless `may` says why not. Nothing begins between the two, here or by
    /// [`Self::unless`], and every page waits meanwhile: `may` looks at nothing that takes time.
    pub(super) fn run_if(
        &self,
        asked: Asked,
        may: impl FnOnce() -> Result<(), Response>,
    ) -> Result<u64, Response> {
        let mut held = locked(&self.held);
        if let Some(last) = held.last.values().find(|last| last.ended().is_none()) {
            let still = match last.kind {
                Kind::Launch => "still being started",
                Kind::Roll | Kind::Clean | Kind::Plugins | Kind::Volume => "still under way",
            };
            return Err(Response::refusal(
                409,
                &format!("`{}` is {still}: one at a time", last.what),
            ));
        }
        may()?;
        let not_run = |e: std::io::Error| {
            let why = format!("sbx could not be run: {e}");
            Response::refusal(500, &diag::visible(&why))
        };
        let said = sandbox::memfd::empty(c"sbx-run").map_err(not_run)?;
        let follows = once_given(|(run, command): (Arc<Run>, Child)| run.wait(command));
        let follows = follows.map_err(not_run)?;
        let command = self
            .command(&asked, &said)
            .and_then(|mut command| command.spawn())
            .map_err(not_run)?;
        held.count += 1;
        let run = Arc::new(Run {
            id: held.count,
            kind: asked.kind,
            began: Instant::now(),
            project: asked.project,
            what: asked.what,
            of: asked.of,
            may_stop: asked.may_stop,
            process: (command.id(), session::read_start_ticks(command.id())),
            stopped: AtomicBool::new(false),
            said,
            ended: OnceLock::new(),
        });
        // It waits for it, so it is there to take it.
        let _ = follows.send((Arc::clone(&run), command));
        let id = run.id;
        held.last.insert(asked.kind, run);
        Ok(id)
    }

    /// Do `act` unless something of `kind` is under way, which then does not begin before it is done.
    /// Every page waits meanwhile.
    pub(super) fn unless<T>(&self, kind: Kind, act: impl FnOnce() -> T) -> Option<T> {
        let held = locked(&self.held);
        let under_way = held
            .last
            .get(&kind)
            .is_some_and(|run| run.ended().is_none());
        (!under_way).then(act)
    }

    /// The last run of `kind`, unless the page is done with it.
    pub(super) fn last(&self, kind: Kind) -> Option<Arc<Run>> {
        locked(&self.held).last.get(&kind).cloned()
    }

    /// Forget the run `args` name, for a page that is done with it. One still under way is kept:
    /// what comes of it has not been told.
    pub(super) fn leave(&self, args: &Named) -> Answer {
        let mut held = locked(&self.held);
        held.last
            .retain(|_, last| last.id != args.id || last.ended().is_none());
        Ok(json!({}))
    }

    /// Stop the run `args` name, and the cage a step of it runs in, as a session is stopped.
    pub(super) fn stop(&self, args: &Named) -> Answer {
        let held = locked(&self.held);
        let named = held.last.values().find(|run| run.id == args.id).cloned();
        drop(held);
        let Some(run) = named else {
            return Err(Response::refusal(404, "this run is not held any more"));
        };
        if !run.may_stop {
            let why = format!("`{}` goes on to its end once it is started", run.what);
            return Err(Response::refusal(422, &why));
        }
        end(run.process, || run.stopped.store(true, Ordering::SeqCst))?;
        Ok(json!({}))
    }

    /// How the last run of `kind` goes, for one whose work is the command: what it said past what
    /// the page has, and how it ended.
    pub(super) fn follow(&self, kind: Kind, args: &Seen) -> Answer {
        let Some(run) = self.last(kind) else {
            return Ok(json!({ "run": null }));
        };
        run.progress(args, |ended| {
            let Some(ended) = ended else {
                return Ok(json!({ "state": "under way" }));
            };
            let status = ended.status.as_ref();
            Ok(json!({
                "state": if run.was_stopped(ended) { "stopped" } else { "ended" },
                "code": status.ok().and_then(|s| s.code()),
                "why": status.map_or_else(Clone::clone, ToString::to_string),
            }))
        })
    }

    /// The last run of `kind` in a word, for the other pages: what it is, and whether it is under
    /// way.
    pub(super) fn in_a_word(&self, kind: Kind) -> Json {
        self.last(kind).map_or(
            Json::Null,
            |run| json!({ "what": run.what, "ended": run.ended().is_some() }),
        )
    }
}

/// The command that runs sbx with `args`, as a person types it.
pub(super) fn as_typed(args: &[OsString]) -> String {
    let words = args.iter().map(|word| word.to_string_lossy().into_owned());
    let line: Vec<String> = std::iter::once("sbx".into()).chain(words).collect();
    diag::visible(&display_argv(&line))
}

/// Where this process opens `file` again, for a handle with an offset and a mode of its own.
fn path_of(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

impl Run {
    pub(super) fn ended(&self) -> Option<&Ended> {
        self.ended.get()
    }

    /// Whether this run `ended` because the page asked for it. It may have ended by itself as it was
    /// asked to stop, and is then told as it ended.
    pub(super) fn was_stopped(&self, ended: &Ended) -> bool {
        let signalled = |status: &ExitStatus| status.signal().is_some();
        self.stopped.load(Ordering::SeqCst) && ended.status.as_ref().is_ok_and(signalled)
    }

    /// Wait for the command to end, and note how it did.
    ///
    /// The start time of the session is read at once, so that a process given its pid later is
    /// never taken for it.
    fn wait(&self, mut command: Child) {
        let status = command.wait().map_err(|e| e.to_string());
        let at = SystemTime::now();
        let launched = self.kind == Kind::Launch && status.as_ref().is_ok_and(|s| s.success());
        let announced = launched.then(|| {
            let (said, ..) = tail_bytes(&path_of(&self.said), ANNOUNCED_WITHIN).ok()?;
            sandbox::announced_session(&String::from_utf8_lossy(&said))
        });
        let session = announced
            .flatten()
            .map(|pid| (pid, session::read_start_ticks(pid)));
        let _ = self.ended.set(Ended {
            at,
            status,
            session,
            warned: self.warnings(),
        });
    }

    /// The warnings in what was said, but for the one about `--observe`: it tells that a terminal
    /// is not shown the programs as they start, and the page reads them elsewhere.
    fn warnings(&self) -> Vec<String> {
        let Ok(said) = File::open(path_of(&self.said)) else {
            return Vec::new();
        };
        warnings_in(said)
    }

    /// How the command goes: what it said past what the page has, and `came`, which tells what came
    /// of it from how it ended.
    pub(super) fn progress(
        &self,
        args: &Seen,
        came: impl FnOnce(Option<&Ended>) -> Answer,
    ) -> Answer {
        // Looked at before what was said is read, so that nothing said before the end is left out.
        let ended = self.ended();
        let from = match args.id {
            Some(id) if id == self.id => args.from,
            _ => 0,
        };
        let since = output::Since::Offset(from);
        let (text, next, cut) = output::read(&path_of(&self.said), since).map_err(|e| {
            let why = format!("what the command says could not be read: {e}");
            Response::refusal(500, &diag::visible(&why))
        })?;
        Ok(json!({
            "run": {
                "id": self.id,
                "project": shown(&self.project),
                "of": self.of,
                "what": self.what,
                "age": self.began.elapsed().as_secs(),
                "came": came(ended)?,
                "warned": ended.map(|ended| &ended.warned),
            },
            "text": text,
            "next": next,
            "cut": cut,
        }))
    }
}

/// A thread that does `work` on what it is given, and ends when it is given nothing. It is made
/// before the command it is for, which would run with nobody to follow it if the system refused the
/// thread after that.
pub(super) fn once_given<T: Send + 'static>(
    work: impl FnOnce(T) + Send + 'static,
) -> std::io::Result<mpsc::Sender<T>> {
    let (gives, given) = mpsc::channel();
    std::thread::Builder::new().spawn(move || given.recv().map(work))?;
    Ok(gives)
}

/// End a process this console started, by its pid and its start time, as a session is stopped, or
/// say why it goes on. `asked` is called once it is known which process that is.
pub(super) fn end(process: (u32, Option<u64>), asked: impl FnOnce()) -> Result<(), Response> {
    let (pid, Some(start)) = process else {
        return Err(Response::refusal(500, "its process could not be named"));
    };
    asked();
    match session::stop_process(pid, start, STOP_DEFAULT_DELAY) {
        StopOutcome::StillRunning => Err(live::outlived()),
        StopOutcome::NotSignalled(errno) => Err(live::unsignalled(errno)),
        StopOutcome::Terminated | StopOutcome::Killed | StopOutcome::AlreadyGone => Ok(()),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::time::Duration;

    use super::super::api::{State, call};
    use super::super::volume::Kept;
    use super::*;
    use crate::testutil::TmpDir;

    /// What a command runs writes among its lines, as much as it wants.
    #[test]
    fn warnings_are_looked_for_in_a_bounded_part_of_what_is_said() {
        struct Endless(u64);
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(self.0 <= WARNED_WITHIN, "it is read without end");
                buf.fill(b'x');
                self.0 += buf.len() as u64;
                Ok(buf.len())
            }
        }
        let long = "x".repeat(LINE_MAX as usize * 2);
        let said = format!(
            "sbx: warning: one\n{long}sbx: warning: no\nsbx: warning: {long}\nsbx: warning: two\n"
        );
        let warned = warnings_in(said.as_bytes().chain(Endless(0)));
        assert_eq!((warned.len(), &*warned[0], &*warned[2]), (3, "one", "two"));
        assert!(warned[1].len() < LINE_MAX as usize, "{}", warned[1].len());

        // A line read in parts begins once.
        let part = "x".repeat(LINE_MAX as usize);
        assert!(warnings_in(format!("{part}sbx: warning: no\n").as_bytes()).is_empty());
    }

    /// What the start of a run was allowed on still holds once it has begun.
    #[test]
    fn nothing_begins_between_the_look_at_what_a_run_needs_and_the_run() {
        let dir = TmpDir::new();
        let runs = Runs::with("/bin/sh".into());
        let asked = Asked {
            kind: Kind::Volume,
            project: dir.path().to_path_buf(),
            what: "a test".into(),
            of: Json::Null,
            args: ["-c", "until [ -e go ]; do sleep 0.01; done"]
                .map(OsString::from)
                .into(),
            may_stop: false,
        };
        let ((asks, looking), (lets, may)) = (mpsc::channel(), mpsc::channel());
        assert_eq!(runs.unless(Kind::Volume, || 1), Some(1));
        std::thread::scope(|scope| {
            let runs = &runs;
            let begins = scope.spawn(move || {
                let looks = || {
                    asks.send(()).unwrap();
                    may.recv_timeout(WITHIN).unwrap();
                    Ok(())
                };
                runs.run_if(asked, looks).is_ok()
            });
            looking.recv_timeout(WITHIN).unwrap();
            let other = scope.spawn(move || runs.unless(Kind::Volume, || 1));
            std::thread::sleep(Duration::from_millis(100));
            assert!(!other.is_finished(), "it did not wait for the look to end");
            lets.send(()).unwrap();
            assert!(begins.join().unwrap());
            assert_eq!(other.join().unwrap(), None);
        });
        assert_eq!(runs.unless(Kind::Clean, || 1), Some(1));
        std::fs::write(dir.path().join("go"), "").unwrap();
        let from = Instant::now();
        while runs.unless(Kind::Volume, || ()).is_none() {
            assert!(from.elapsed() < WITHIN, "it goes on");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// How long a test waits for what is bound to come.
    pub(in crate::web) const WITHIN: Duration = Duration::from_secs(30);

    /// A project, and a console whose `sbx` is a script of the test: the shell reads the word that
    /// names the verb as the file to run, and finds it in the project the command is run from.
    pub(in crate::web) struct Bench {
        tmp: TmpDir,
        state: State,
    }

    impl Bench {
        pub(in crate::web) fn new(script: &str) -> Self {
            let tmp = TmpDir::new();
            std::fs::create_dir_all(tmp.path().join("shop")).unwrap();
            for verb in [
                "run", "app", "upgrade", "gc", "projects", "store", "plugins", "search", "test",
                "secret", "doctor", "storage",
            ] {
                std::fs::write(tmp.path().join("shop").join(verb), script).unwrap();
            }
            let state = State::starting_with(Some(tmp.path().join("data")), "/bin/sh".into());
            Bench { tmp, state }
        }

        /// The bench, with its data where `kept` says.
        pub(in crate::web) fn keeping(self, kept: Kept) -> Self {
            let state = self.state.keeping(kept);
            Bench { state, ..self }
        }

        /// The bench, whose console found its data in `data_dir` when it started.
        pub(in crate::web) fn reading(self, data_dir: Option<PathBuf>) -> Self {
            let state = self.state.reading(data_dir);
            Bench { state, ..self }
        }

        pub(in crate::web) fn project(&self) -> PathBuf {
            self.tmp.path().join("shop").canonicalize().unwrap()
        }

        pub(in crate::web) fn data(&self) -> PathBuf {
            self.tmp.path().join("data")
        }

        pub(in crate::web) fn call(&self, name: &str, args: Json) -> (u16, Json) {
            let answer = call(name, args.to_string().as_bytes(), &self.state).unwrap();
            let body = serde_json::from_slice(answer.body()).unwrap();
            (answer.status(), body)
        }

        /// What the call `name` answers, once `ready` says it is where the test wants it.
        pub(in crate::web) fn once(
            &self,
            name: &str,
            args: &Json,
            ready: impl Fn(&Json) -> bool,
        ) -> Json {
            let limit = Instant::now() + WITHIN;
            loop {
                let (status, answer) = self.call(name, args.clone());
                assert_eq!(status, 200, "{answer}");
                if ready(&answer) {
                    return answer;
                }
                assert!(Instant::now() < limit, "still {answer}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

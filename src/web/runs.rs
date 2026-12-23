//! Running `sbx` for the person: a command of its own, away from the terminal of the console, whose
//! progress the page follows.
//!
//! It is a command and not a call, so what it refuses is refused in the words a terminal shows. One
//! may fetch and build for minutes, so [`Runs::run`] answers once it is started, and the page asks
//! how it goes ([`Run::progress`]).
//!
//! The console holds one, the last. Another is refused while that one is under way: two first ones
//! would set up the same store at once. One that has ended is held until the page is done with it
//! ([`Runs::leave`]), so that why it failed is still told to a person who was on another page.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader};
use std::os::fd::AsRawFd as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

use serde::Deserialize;
use serde_json::json;

use super::api::{Answer, shown};
use super::http::Response;
use super::output;
use crate::cli::session::tail_bytes;
use crate::sandbox::locks::locked;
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

/// The run the page is done with.
#[derive(Deserialize)]
pub(super) struct Leave {
    id: u64,
}

/// What this console has run, of which it holds the last.
pub(super) struct Runs {
    /// The `sbx` that is run.
    exe: PathBuf,
    held: Mutex<Held>,
}

/// The last run, and how many there were: the number names one to the page.
///
/// It is kept to be read, so it is taken back after a panic: a number may then have named no run.
#[derive(Default)]
struct Held {
    count: u64,
    last: Option<Arc<Run>>,
}

/// What is asked of `sbx`, and where.
pub(super) struct Asked {
    pub(super) project: PathBuf,
    pub(super) app: Option<String>,
    /// What a person calls it, as one line.
    pub(super) what: String,
    pub(super) args: Vec<OsString>,
}

/// One command.
pub(super) struct Run {
    id: u64,
    began: Instant,
    pub(super) project: PathBuf,
    app: Option<String>,
    pub(super) what: String,
    /// All that is said until the command ends, by sbx and by what it runs.
    said: File,
    ended: OnceLock<Ended>,
}

/// How a command ended.
pub(super) struct Ended {
    pub(super) at: SystemTime,
    /// Its status, or why that is not known.
    pub(super) status: Result<ExitStatus, String>,
    /// The session a command that succeeded announced: its pid, and its start time unless it was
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
        let mut held = locked(&self.held);
        if let Some(last) = held.last.as_ref().filter(|last| last.ended().is_none()) {
            return Err(Response::refusal(
                409,
                &format!("`{}` is still being started: one at a time", last.what),
            ));
        }
        let not_run = |e: std::io::Error| {
            let why = format!("sbx could not be run: {e}");
            Response::refusal(500, &diag::visible(&why))
        };
        let said = sandbox::memfd::empty(c"sbx-run").map_err(not_run)?;
        let command = self
            .command(&asked, &said)
            .and_then(|mut command| command.spawn())
            .map_err(not_run)?;
        held.count += 1;
        let run = Arc::new(Run {
            id: held.count,
            began: Instant::now(),
            project: asked.project,
            app: asked.app,
            what: asked.what,
            said,
            ended: OnceLock::new(),
        });
        let own = Arc::clone(&run);
        std::thread::Builder::new()
            .spawn(move || own.wait(command))
            .map_err(|e| {
                let why = format!("the command goes on, and this console cannot follow it: {e}");
                Response::refusal(500, &why)
            })?;
        let id = run.id;
        held.last = Some(run);
        Ok(id)
    }

    pub(super) fn last(&self) -> Option<Arc<Run>> {
        locked(&self.held).last.clone()
    }

    /// Forget the run `args` name, for a page that is done with it. One still under way is kept:
    /// what comes of it has not been told.
    pub(super) fn leave(&self, args: &Leave) -> Answer {
        let mut held = locked(&self.held);
        held.last
            .take_if(|last| last.id == args.id && last.ended().is_some());
        Ok(json!({}))
    }
}

/// Where this process opens `file` again, for a handle with an offset and a mode of its own.
fn path_of(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

impl Run {
    pub(super) fn ended(&self) -> Option<&Ended> {
        self.ended.get()
    }

    /// Wait for the command to end, and note how it did.
    ///
    /// The start time of the session is read at once, so that a process given its pid later is
    /// never taken for it.
    fn wait(&self, mut command: Child) {
        let status = command.wait().map_err(|e| e.to_string());
        let at = SystemTime::now();
        let announced = status.as_ref().is_ok_and(|s| s.success()).then(|| {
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
        let (text, next, cut) =
            output::read(&path_of(&self.said), Some(from), false).map_err(|e| {
                let why = format!("what the command says could not be read: {e}");
                Response::refusal(500, &diag::visible(&why))
            })?;
        Ok(json!({
            "launch": {
                "id": self.id,
                "project": shown(&self.project),
                "app": self.app,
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

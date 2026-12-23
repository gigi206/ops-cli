//! What sbx keeps on this machine, and what it takes.
//!
//! Where the data is kept is read when it is asked for ([`place`]). What each part of it takes is
//! known only by walking every file, which goes from an instant to minutes with what is there, so
//! it is measured when the person asks for it ([`Reports::measure`]) and held with its age.
//!
//! The measures are the commands a person would run (`sbx store`, `sbx projects list`,
//! `sbx app list`), read from their `--json`. They change nothing of what is kept, so they stand
//! apart from what [`super::runs`] runs one at a time: measuring keeps nobody from starting a
//! session.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Seek as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use super::api::{Answer, OnProject, project_dir, shown};
use super::http::Response;
use crate::sandbox::locks::locked;
use crate::sandbox::memfd;
use crate::{cli, diag, storage, store};

/// The measures, each with the command that makes it. The quickest comes first, and each is told as
/// soon as it is made.
const MEASURES: [(&str, &[&str]); 3] = [
    ("trees", &["projects", "list", "--json"]),
    ("apps", &["app", "list", "--json"]),
    ("whole", &["store", "--json"]),
];

/// How often a measure under way is looked at, for its end or for the person who stops it.
const LOOKED_AT_EVERY: Duration = Duration::from_millis(50);

/// The last measures this console made.
pub(super) struct Reports {
    /// The `sbx` that is run.
    exe: PathBuf,
    held: Arc<Mutex<Held>>,
}

/// What is known, and what is being measured.
#[derive(Default)]
struct Held {
    /// The one under way, which its thread alone keeps: none is once that thread has ended, however
    /// it did.
    under_way: Weak<UnderWay>,
    made: BTreeMap<&'static str, Made>,
}

/// A measure under way.
#[derive(Default)]
struct UnderWay {
    /// The one of [`MEASURES`] being made.
    at: AtomicUsize,
    stopped: AtomicBool,
}

/// One measure.
struct Made {
    began: Instant,
    took: Duration,
    /// What the command answered, or why it did not.
    told: Result<Json, String>,
    /// What it said beside its answer, which can be that a part of it is not known.
    said: Vec<String>,
}

impl Reports {
    /// Nothing measured yet, to be measured by the `sbx` at `exe`.
    pub(super) fn with(exe: PathBuf) -> Self {
        Reports {
            exe,
            held: Arc::default(),
        }
    }

    /// Measure all there is again, from the project `args` name, unless that is under way.
    pub(super) fn measure(&self, args: &OnProject) -> Answer {
        let project = project_dir(&args.project)?;
        let mut held = locked(&self.held);
        if held.under_way.strong_count() > 0 {
            return Ok(json!({}));
        }
        let under_way = Arc::new(UnderWay::default());
        held.under_way = Arc::downgrade(&under_way);
        let (exe, known) = (self.exe.clone(), Arc::clone(&self.held));
        std::thread::Builder::new()
            .spawn(move || {
                for (at, (name, args)) in MEASURES.iter().enumerate() {
                    under_way.at.store(at, Ordering::SeqCst);
                    let mut command = Command::new(&exe);
                    command.args(*args).current_dir(&project);
                    let Some(made) = made_by(command, &under_way.stopped) else {
                        return;
                    };
                    locked(&known).made.insert(name, made);
                }
            })
            .map_err(|e| Response::refusal(500, &format!("nothing can be measured: {e}")))?;
        Ok(json!({}))
    }

    /// End the measure under way. What it had measured by then is kept.
    pub(super) fn stop(&self) -> Json {
        if let Some(under_way) = locked(&self.held).under_way.upgrade() {
            under_way.stopped.store(true, Ordering::SeqCst);
        }
        json!({})
    }

    /// What was measured, how long ago, and what is being measured.
    pub(super) fn told(&self) -> Json {
        let held = locked(&self.held);
        let measuring = held.under_way.upgrade();
        let measuring = measuring.map(|now| MEASURES[now.at.load(Ordering::SeqCst)].0);
        let made: BTreeMap<_, _> = held
            .made
            .iter()
            .map(|(name, made)| {
                let told = json!({
                    "age": made.began.elapsed().as_secs(),
                    "took": made.took.as_secs(),
                    "told": made.told.as_ref().ok(),
                    "unread": made.told.as_ref().err(),
                    "said": made.said,
                });
                (name, told)
            })
            .collect();
        json!({ "measuring": measuring, "made": made })
    }
}

/// What `command` answers, once it has, or `None` when it was `stopped` before.
///
/// It is left in the group of the terminal the console runs in, so that Ctrl-C there ends it too:
/// nobody is left to read it.
fn made_by(mut command: Command, stopped: &AtomicBool) -> Option<Made> {
    let began = Instant::now();
    let (told, said) = match answer_of(&mut command, stopped) {
        Ok(None) => return None,
        Ok(Some((status, answer, said))) => {
            let said = lines_of(&said);
            let told = if status.success() {
                serde_json::from_slice(&answer)
                    .map_err(|e| format!("its answer does not read: {e}"))
            } else if said.is_empty() {
                Err(status.to_string())
            } else {
                Err(said.join("\n"))
            };
            (told, said)
        }
        Err(e) => (
            Err(diag::visible(&format!("sbx could not be run: {e}"))),
            vec![],
        ),
    };
    Some(Made {
        began,
        took: began.elapsed(),
        told,
        said,
    })
}

/// How a command ended, what it answered, and what it said beside.
type Ended = (std::process::ExitStatus, Vec<u8>, Vec<u8>);

/// Run `command` to its end, or to the moment it is `stopped`, which is `None`.
///
/// Both of its outputs are files: neither fills up and holds it while the other is waited for.
fn answer_of(command: &mut Command, stopped: &AtomicBool) -> std::io::Result<Option<Ended>> {
    let answer = memfd::empty(c"sbx-measure")?;
    let said = memfd::empty(c"sbx-measure-said")?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(answer.try_clone()?)
        .stderr(said.try_clone()?)
        .spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some((status, whole(answer)?, whole(said)?)));
        }
        if stopped.load(Ordering::SeqCst) {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(LOOKED_AT_EVERY);
    }
}

/// All that `file` holds.
fn whole(mut file: File) -> std::io::Result<Vec<u8>> {
    let mut held = Vec::new();
    file.rewind()?;
    file.read_to_end(&mut held)?;
    Ok(held)
}

/// The lines of what a command `said`, as a person is to read them, but for its notes: they tell of
/// what sbx tidied on the way, and nothing about the answer.
fn lines_of(said: &[u8]) -> Vec<String> {
    let said = String::from_utf8_lossy(said);
    said.lines()
        .filter(|line| diag::note_in(line).is_none())
        .map(diag::visible)
        .collect()
}

/// Where the data is kept, and what the disk that holds it has left.
pub(super) fn place(data_dir: &Path) -> Answer {
    // An override names the directory itself, and the volume sbx would follow without it is not
    // where the data is.
    let (volume, unread) = if store::data_dir_overridden() {
        (None, None)
    } else {
        match cli::storage::status_view(None) {
            Ok(volume) => (Some(volume).filter(|volume| volume.is_in_use()), None),
            Err(e) => (None, Some(diag::visible(&e))),
        }
    };
    let on_disk = volume.as_ref().map_or(data_dir, |volume| volume.image());
    Ok(json!({
        "dir": shown(data_dir),
        "free": storage::free_bytes(on_disk),
        "volume": volume,
        "image": volume.as_ref().map(|volume| shown(volume.image())),
        "trim": volume.as_ref().and_then(|volume| volume.trim_command()),
        "unread": unread,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::runs::tests::{Bench, WITHIN};
    use super::*;

    /// A `sbx` that answers each measure with the arguments it was given, and the project it was
    /// given them in.
    const ECHO: &str = "echo \"{\\\"ran\\\": \\\"$0 $*\\\", \\\"in\\\": \\\"$PWD\\\"}\"";

    impl Bench {
        fn measure(&self) -> (u16, Json) {
            self.call("measure", json!({ "project": self.project() }))
        }

        /// What was measured, once nothing is being measured.
        fn measured(&self) -> Json {
            self.once("measured", &json!({}), |now| now["measuring"].is_null())
        }
    }

    #[test]
    fn what_is_measured_is_what_the_commands_answer() {
        let bench = Bench::new(ECHO);
        let before = bench.measured();
        assert_eq!(before["made"], json!({}));
        assert_eq!(bench.measure().0, 200);
        let made = &bench.measured()["made"];
        for (name, ran) in [
            ("trees", "projects list --json"),
            ("apps", "app list --json"),
            ("whole", "store --json"),
        ] {
            assert_eq!(
                made[name]["told"],
                json!({ "ran": ran, "in": bench.project() })
            );
            assert_eq!(made[name]["unread"], Json::Null);
            assert_eq!(made[name]["said"], json!([]));
            assert!(made[name]["age"].is_u64() && made[name]["took"].is_u64());
        }
    }

    /// The commands say beside their answer what of it is not known, which must not spoil it.
    #[test]
    fn what_a_command_says_beside_its_answer_is_told_apart_from_it() {
        let bench = Bench::new(&format!(
            "echo 'sbx: note: pruned 1' >&2; echo 'held\x1b[31m' >&2; {ECHO}"
        ));
        bench.measure();
        let trees = &bench.measured()["made"]["trees"];
        assert_eq!(trees["told"]["ran"], "projects list --json");
        assert_eq!(trees["said"], json!(["held\\x1b[31m"]));
    }

    #[test]
    fn a_measure_that_fails_says_why_and_the_others_are_made() {
        let bench = Bench::new(ECHO);
        let projects = bench.project().join("projects");
        let failing = [
            (
                "echo '[]'; echo 'cannot read it' >&2; exit 1",
                "cannot read it",
            ),
            ("exit 3", "exit status: 3"),
            ("echo 'not json'", "its answer does not read: "),
        ];
        for (script, why) in failing {
            std::fs::write(&projects, script).unwrap();
            bench.measure();
            let made = &bench.measured()["made"];
            assert_eq!(made["trees"]["told"], Json::Null);
            let told = made["trees"]["unread"].as_str().unwrap();
            assert!(told.starts_with(why), "{told}");
            assert_eq!(made["whole"]["told"]["ran"], "store --json");
        }
    }

    /// A measure can take minutes: it neither holds a session back nor is made twice at once, and
    /// what it had measured by the time it is stopped is kept.
    #[test]
    fn a_measure_stands_in_the_way_of_nothing_and_can_be_stopped() {
        let bench = Bench::new(ECHO);
        let slow = "echo $$ >> began; exec sleep 60";
        std::fs::write(bench.project().join("app"), slow).unwrap();
        bench.measure();
        let now = bench.once("measured", &json!({}), |now| now["measuring"] == "apps");
        assert_eq!(now["made"]["trees"]["told"]["ran"], "projects list --json");
        let began = bench.project().join("began");
        let limit = Instant::now() + WITHIN;
        while !began.exists() {
            assert!(Instant::now() < limit, "it never began");
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(bench.measure().0, 200);
        let start = json!({ "project": bench.project(), "words": ["true"], "observe": false });
        assert_eq!(bench.call("start", start).0, 200);

        bench.call("unmeasure", json!({}));
        let ended = bench.measured();
        assert_eq!(ended["made"].as_object().unwrap().len(), 1, "{ended}");
        let pids = std::fs::read_to_string(&began).unwrap();
        let pid: u32 = pids.trim().parse().expect("it began once");
        assert_eq!(crate::session::read_start_ticks(pid), None);

        // It can be measured again since.
        std::fs::write(bench.project().join("app"), ECHO).unwrap();
        bench.measure();
        assert_eq!(bench.measured()["made"].as_object().unwrap().len(), 3);
    }

    #[test]
    fn the_place_is_the_directory_the_console_answers_from() {
        let bench = Bench::new(ECHO);
        std::fs::create_dir_all(bench.data()).unwrap();
        let (status, place) = bench.call("storage", json!({}));
        assert_eq!(status, 200, "{place}");
        assert_eq!(place["dir"], json!(bench.data()));
        assert!(place["free"].as_u64().unwrap() > 0, "{place}");
    }
}

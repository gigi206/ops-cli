//! What the console asks of `sbx` that changes nothing: commands run to their end, whose answers are
//! held with their age until the same is asked again.
//!
//! One can take minutes, so asking answers at once, and the page asks how it goes
//! ([`Reports::told`]). They stand apart from what [`super::runs`] runs one at a time: asking keeps
//! nobody from starting a session.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use super::api::Answer;
use super::http::Response;
use super::told::{Form, Told, told_by};
use crate::sandbox::locks::locked;

/// One command to ask.
pub(super) struct Question {
    /// What its answer is known by.
    pub(super) name: &'static str,
    pub(super) args: Vec<OsString>,
    pub(super) form: Form,
    /// What the page asked for, given back to it with the answer.
    pub(super) of: Json,
}

/// The last answers to some questions that are asked together.
pub(super) struct Reports {
    /// The `sbx` that is run.
    exe: PathBuf,
    held: Arc<Mutex<Held>>,
}

/// What is known, and what is being asked.
#[derive(Default)]
struct Held {
    /// The questions under way, which their thread alone keeps: none are once that thread has ended,
    /// however it did.
    under_way: Weak<UnderWay>,
    /// What to ask once they are answered.
    next: Option<Batch>,
    made: BTreeMap<&'static str, Made>,
}

/// Questions asked together, one after the other, and the project they are asked from.
struct Batch {
    project: PathBuf,
    questions: Vec<Question>,
}

/// Questions under way.
struct UnderWay {
    names: Vec<&'static str>,
    /// The one of `names` being asked.
    at: AtomicUsize,
    stopped: AtomicBool,
}

/// One answer.
struct Made {
    of: Json,
    began: Instant,
    took: Duration,
    told: Told,
}

impl Held {
    /// End what is under way, whose answer is not kept, and forget what was to be asked next.
    fn stop(&mut self) {
        self.next = None;
        if let Some(under_way) = self.under_way.upgrade() {
            under_way.stopped.store(true, Ordering::SeqCst);
        }
    }

    /// Have the questions of `batch` be the ones under way, for as long as the answer is kept.
    fn begins(&mut self, batch: &Batch) -> Arc<UnderWay> {
        let under_way = Arc::new(UnderWay {
            names: batch.questions.iter().map(|one| one.name).collect(),
            at: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        });
        self.under_way = Arc::downgrade(&under_way);
        under_way
    }

    /// What to ask after `done`, which is then no longer under way: nothing when other questions
    /// took its place.
    fn after(&mut self, done: Arc<UnderWay>) -> Option<(Arc<UnderWay>, Batch)> {
        let current = std::ptr::eq(self.under_way.as_ptr(), Arc::as_ptr(&done));
        drop(done);
        let batch = self.next.take_if(|_| current)?;
        Some((self.begins(&batch), batch))
    }
}

impl Reports {
    /// Nothing asked yet, to be asked of the `sbx` at `exe`.
    pub(super) fn with(exe: PathBuf) -> Self {
        Reports {
            exe,
            held: Arc::default(),
        }
    }

    /// Ask `questions` one after the other from `project`. While some are being asked, they are
    /// asked once those are answered, in the place of any that waited for it: what they are about may
    /// have changed since the first of those was. The answers of before are held until each has a new
    /// one.
    pub(super) fn ask(&self, project: PathBuf, questions: Vec<Question>) -> Answer {
        let batch = Batch { project, questions };
        let mut held = locked(&self.held);
        if held.under_way.strong_count() > 0 {
            held.next = Some(batch);
            return Ok(json!({}));
        }
        self.begin(&mut held, batch)
    }

    /// Ask `question` from `project` in the place of what was asked before, whose answer is of no
    /// use any more.
    pub(super) fn ask_instead(&self, project: PathBuf, question: Question) -> Answer {
        let mut held = locked(&self.held);
        held.stop();
        held.made.clear();
        let questions = vec![question];
        self.begin(&mut held, Batch { project, questions })
    }

    fn begin(&self, held: &mut Held, batch: Batch) -> Answer {
        held.next = None;
        let mut now = Some((held.begins(&batch), batch));
        let (exe, known) = (self.exe.clone(), Arc::clone(&self.held));
        std::thread::Builder::new()
            .spawn(move || {
                while let Some((under_way, batch)) = now.take() {
                    answer(&exe, &known, &under_way, batch);
                    now = locked(&known).after(under_way);
                }
            })
            .map_err(|e| Response::refusal(500, &format!("nothing can be asked: {e}")))?;
        Ok(json!({}))
    }

    /// End what is under way. What was answered by then is kept.
    pub(super) fn stop(&self) -> Json {
        locked(&self.held).stop();
        json!({})
    }

    /// What was answered, how long ago, and what is being asked, which one that was stopped is until
    /// its command has ended.
    pub(super) fn told(&self) -> Json {
        let held = locked(&self.held);
        let under_way = held.under_way.upgrade();
        let asking = under_way.map(|now| now.names[now.at.load(Ordering::SeqCst)]);
        let made: BTreeMap<_, _> = held
            .made
            .iter()
            .map(|(name, made)| {
                let mut told = made.told.document();
                told["of"] = made.of.clone();
                told["age"] = made.began.elapsed().as_secs().into();
                told["took"] = made.took.as_secs().into();
                (name, told)
            })
            .collect();
        json!({ "asking": asking, "made": made })
    }
}

/// Ask the questions of `batch` of the `sbx` at `exe`, and hold each answer in `known`, until they are
/// `under_way` no more.
fn answer(exe: &Path, known: &Mutex<Held>, under_way: &UnderWay, batch: Batch) {
    for (at, question) in batch.questions.into_iter().enumerate() {
        under_way.at.store(at, Ordering::SeqCst);
        let mut command = Command::new(exe);
        command.args(question.args).current_dir(&batch.project);
        let began = Instant::now();
        let told = told_by(command, question.form, &under_way.stopped);
        let took = began.elapsed();
        // Looked at with the answers in hand: once another question took its place, the answer to
        // this one is not told as the answer to that one.
        let mut held = locked(known);
        let Some(told) = told.filter(|_| !under_way.stopped.load(Ordering::SeqCst)) else {
            return;
        };
        let of = question.of;
        held.made.insert(
            question.name,
            Made {
                of,
                began,
                took,
                told,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::runs::tests::WITHIN;
    use super::*;
    use crate::testutil::TmpDir;

    fn once(what: &str, ready: impl Fn() -> bool) {
        let from = Instant::now();
        while !ready() {
            assert!(from.elapsed() < WITHIN, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// What waits is for the questions under way, and not for the ones they took the place of, whose
    /// command may end long after.
    #[test]
    fn what_waits_is_asked_after_the_questions_under_way_alone() {
        let dir = TmpDir::new();
        let reports = Reports::with("/bin/sh".into());
        let until = |name: &'static str| Question {
            name,
            args: [
                "-c",
                "until [ -e \"$0\" ]; do sleep 0.01; done; echo 1",
                name,
            ]
            .map(OsString::from)
            .into(),
            form: Form::Document,
            of: Json::Null,
        };
        let project = || dir.path().to_path_buf();
        let asked = |answer: Answer| assert!(answer.is_ok());
        asked(reports.ask(project(), vec![until("first")]));
        let first = locked(&reports.held).under_way.clone();
        asked(reports.ask_instead(project(), until("second")));
        asked(reports.ask(project(), vec![until("third")]));
        once("the first ends", || first.strong_count() == 0);
        assert_eq!(reports.told()["asking"], "second");
        std::fs::write(dir.path().join("second"), "").unwrap();
        once("the third is asked", || reports.told()["asking"] == "third");
        std::fs::write(dir.path().join("third"), "").unwrap();
        once("all are answered", || reports.told()["asking"].is_null());
        let made = &reports.told()["made"];
        assert_eq!(
            (&made["first"], &made["third"]["told"]),
            (&Json::Null, &json!(1))
        );
    }
}

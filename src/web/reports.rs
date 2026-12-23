//! What the console asks of `sbx` that changes nothing: commands run to their end, whose answers are
//! held with their age until the same is asked again.
//!
//! One can take minutes, so asking answers at once, and the page asks how it goes
//! ([`Reports::told`]). They stand apart from what [`super::runs`] runs one at a time: asking keeps
//! nobody from starting a session.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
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
    made: BTreeMap<&'static str, Made>,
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
    /// End what is under way: its answer is not kept.
    fn stop(&self) {
        if let Some(under_way) = self.under_way.upgrade() {
            under_way.stopped.store(true, Ordering::SeqCst);
        }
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

    /// Ask `questions` one after the other from `project`, unless some are being asked. The answers
    /// of before are held until each has a new one.
    pub(super) fn ask(&self, project: PathBuf, questions: Vec<Question>) -> Answer {
        let mut held = locked(&self.held);
        if held.under_way.strong_count() > 0 {
            return Ok(json!({}));
        }
        self.begin(&mut held, project, questions)
    }

    /// Ask `question` from `project` in the place of what was asked before, whose answer is of no
    /// use any more.
    pub(super) fn ask_instead(&self, project: PathBuf, question: Question) -> Answer {
        let mut held = locked(&self.held);
        held.stop();
        held.made.clear();
        self.begin(&mut held, project, vec![question])
    }

    fn begin(&self, held: &mut Held, project: PathBuf, questions: Vec<Question>) -> Answer {
        let under_way = Arc::new(UnderWay {
            names: questions.iter().map(|question| question.name).collect(),
            at: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        });
        held.under_way = Arc::downgrade(&under_way);
        let (exe, known) = (self.exe.clone(), Arc::clone(&self.held));
        std::thread::Builder::new()
            .spawn(move || {
                for (at, question) in questions.into_iter().enumerate() {
                    under_way.at.store(at, Ordering::SeqCst);
                    let mut command = Command::new(&exe);
                    command.args(question.args).current_dir(&project);
                    let began = Instant::now();
                    let told = told_by(command, question.form, &under_way.stopped);
                    let took = began.elapsed();
                    // Looked at with the answers in hand: once another question took its place, the
                    // answer to this one is not told as the answer to that one.
                    let mut held = locked(&known);
                    let Some(told) = told.filter(|_| !under_way.stopped.load(Ordering::SeqCst))
                    else {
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

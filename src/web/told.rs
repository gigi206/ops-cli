//! What `sbx` tells the console when it is asked for a document: a command of its own, run to its end,
//! whose `--json` is read, and whose warnings are kept beside it.
//!
//! It is a command and not a call, so that what it warns of is told to the person on the page, and
//! not to the terminal the console was started from.

use std::fs::File;
use std::io::{Read as _, Seek as _};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value as Json, json};

use crate::diag;
use crate::sandbox::memfd;

/// How often a command is looked at, for its end or for the person who stops it.
const LOOKED_AT_EVERY: Duration = Duration::from_millis(10);

/// What a command told.
pub(super) struct Told {
    /// What it answered, or why it did not.
    answer: Result<Json, String>,
    /// What it said beside its answer, which can be that a part of it is not known.
    said: Vec<String>,
}

impl Told {
    /// As the page is given it: `told`, or why there is none in `unread`, and what was `said`.
    pub(super) fn document(&self) -> Json {
        json!({
            "told": self.answer.as_ref().ok(),
            "unread": self.answer.as_ref().err(),
            "said": self.said,
        })
    }
}

/// What `command` tells, once it has, or `None` when it was `stopped` before.
///
/// It is left in the group of the terminal the console runs in, so that Ctrl-C there ends it too:
/// nobody is left to read it.
pub(super) fn told_by(mut command: Command, stopped: &AtomicBool) -> Option<Told> {
    match answer_of(&mut command, stopped) {
        Ok(None) => None,
        Ok(Some((status, answer, said))) => {
            let said = lines_of(&said);
            let answer = if status.success() {
                serde_json::from_slice(&answer)
                    .map_err(|e| format!("its answer does not read: {e}"))
            } else if said.is_empty() {
                Err(status.to_string())
            } else {
                Err(said.join("\n"))
            };
            Some(Told { answer, said })
        }
        Err(e) => Some(Told {
            answer: Err(diag::visible(&format!("sbx could not be run: {e}"))),
            said: Vec::new(),
        }),
    }
}

/// How a command ended, what it answered, and what it said beside.
type Ended = (std::process::ExitStatus, Vec<u8>, Vec<u8>);

/// Run `command` to its end, or to the moment it is `stopped`, which is `None`.
///
/// Both of its outputs are files: neither fills up and holds it while the other is waited for.
fn answer_of(command: &mut Command, stopped: &AtomicBool) -> std::io::Result<Option<Ended>> {
    let answer = memfd::empty(c"sbx-answer")?;
    let said = memfd::empty(c"sbx-said")?;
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

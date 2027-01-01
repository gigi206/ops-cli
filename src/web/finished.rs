//! The sessions of a project that have ended, by what each of them left on disk.
//!
//! A session leaves the registry as it ends, so what is known of it then is what its files say: the
//! records its lenses kept, when its settings had them kept (`[observe] record`), and the log its
//! output went to, when it was detached.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::SystemTime;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{Answer, project_key};
use crate::cli::logs::record_dirs;
use crate::sandbox::{self, lens};
use crate::session::incarnation_is_live;

/// The project the sessions are of.
#[derive(Deserialize)]
pub(super) struct Of {
    project: String,
}

/// What is left on disk of one session.
struct Left {
    app: Option<String>,
    /// When it last wrote any of it.
    at: SystemTime,
    /// Whether a record of what it did is part of it.
    did: bool,
    /// Whether what it printed is.
    printed: bool,
}

/// What is left of each session of `project`, by its pid and its start time, whether it has ended
/// or not.
///
/// A log is listed for the session it was opened for. The one that was given the same pid later,
/// and prints to the same log, is listed when it left a record.
fn left(data_dir: &Path, project: &str) -> BTreeMap<(u32, u64), Left> {
    let recorded = lens::sessions_recorded(&record_dirs(data_dir), project);
    let mut all: BTreeMap<_, _> = recorded
        .into_iter()
        .map(|record| {
            let left = Left {
                app: lens::record_app(&record.path),
                at: record.at,
                did: true,
                printed: false,
            };
            ((record.pid, record.ticks), left)
        })
        .collect();
    for (header, at) in sandbox::logged_sessions(data_dir) {
        let Some(launched) = header.launched.filter(|l| l.project == project) else {
            continue;
        };
        let left = all
            .entry((header.pid, launched.ticks))
            .or_insert_with(|| Left {
                app: launched.app,
                at,
                did: false,
                printed: true,
            });
        left.printed = true;
        left.at = left.at.max(at);
    }
    all
}

/// The sessions that ended, the last one to have written anything first.
pub(super) fn finished(data_dir: &Path, args: &Of) -> Answer {
    let project = project_key(&args.project)?;
    let mut all: Vec<_> = left(data_dir, &project).into_iter().collect();
    all.retain(|((pid, ticks), _)| !incarnation_is_live(*pid, *ticks));
    all.sort_by_key(|(_, left)| std::cmp::Reverse(left.at));
    let sessions: Vec<Json> = all
        .iter()
        .map(|(session, left)| told(*session, left, &project))
        .collect();
    Ok(json!({ "sessions": sessions }))
}

/// The session `pid` was at `ticks`, when it left something in `project`.
pub(super) fn known(data_dir: &Path, project: &str, pid: u32, ticks: u64) -> Option<Json> {
    let left = left(data_dir, project).remove(&(pid, ticks))?;
    Some(told((pid, ticks), &left, project))
}

/// A session as the page lists it, under the name it had while it ran.
fn told((pid, ticks): (u32, u64), left: &Left, project: &str) -> Json {
    json!({
        "pid": pid,
        "start": ticks.to_string(),
        "name": sandbox::cage_name(left.app.as_deref(), Path::new(project)),
        "app": left.app.as_deref().map(crate::diag::visible),
        // Nothing dates the end itself: this is when it last did, or printed, something.
        "age": SystemTime::now().duration_since(left.at).map_or(0, |ago| ago.as_secs()),
        "did": left.did,
        "printed": left.printed,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::api;
    use super::super::live::tests::registered;
    use super::*;
    use crate::sandbox::control::control_dir;
    use crate::sandbox::lens::{Recorder, record_path};
    use crate::sandbox::proc_control::{ExecRing, proc_control_dir};
    use crate::testutil::TmpDir;
    use std::path::PathBuf;

    /// Which session a record is of.
    pub(in crate::web) struct Was<'a> {
        pub(in crate::web) project: &'a Path,
        pub(in crate::web) app: Option<&'a str>,
        pub(in crate::web) pid: u32,
        pub(in crate::web) ticks: u64,
    }

    impl Was<'_> {
        /// The record a lens keeps of it in `dir`, as a launch opens it.
        pub(in crate::web) fn record(&self, dir: PathBuf) -> Recorder {
            std::fs::create_dir_all(&dir).unwrap();
            let path = record_path(&dir, self.pid, self.ticks);
            let project = self.project.to_str().unwrap();
            Recorder::create(&path, project, self.app, Default::default()).unwrap()
        }

        /// The programs it starts, which go to its record.
        pub(in crate::web) fn execs(&self, data_dir: &Path) -> ExecRing {
            ExecRing::new(8).with_record(Some(self.record(proc_control_dir(data_dir))))
        }
    }

    #[test]
    fn the_sessions_of_the_project_that_ended_are_listed_once_each() {
        let (data, project, other) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let here = project.path().canonicalize().unwrap();
        let there = other.path().canonicalize().unwrap();
        let me = registered(data.path(), &here);
        let was = |project, app, pid, ticks| Was {
            project,
            app,
            pid,
            ticks,
        };
        // One pid was given to two sessions, of which one left two records.
        let one = was(&here, Some("agent"), me.pid, 1);
        one.execs(data.path()).push(1, "git status");
        one.record(control_dir(data.path()));
        was(&here, None, me.pid, 2).execs(data.path());
        // Neither the one that runs nor the one of another project is among them.
        was(&here, None, me.pid, me.start_ticks).execs(data.path());
        was(&there, None, me.pid, 3).execs(data.path());
        // One was detached and recorded nothing, another did both, and two are not of the project:
        // the one a log says, and the one a session printed in its own.
        let logged = |pid, ticks, project: &Path, rest: &str| {
            let launched = sandbox::Launched {
                ticks,
                app: Some("printer".to_string()),
                project: project.to_str().unwrap().to_string(),
            };
            let log = sandbox::detach_log_path(data.path(), pid);
            std::fs::create_dir_all(log.parent().unwrap()).unwrap();
            let header = sandbox::session_header(pid, 2, Some(&launched));
            std::fs::write(log, format!("{header}\n{rest}")).unwrap();
            header
        };
        let forged = logged(11, 9, &here, "");
        logged(10, 4, &here, "ready\n");
        logged(11, 5, &there, &format!("{forged}\n"));
        was(&here, Some("printer"), 12, 6).execs(data.path());
        logged(12, 6, &here, "");
        // Nor is a log that does not say, nor one under a name that is not its own.
        let log = |name: &str| data.path().join("logs").join(name);
        std::fs::write(log("13.log"), "=== sbx session 13 started=2 ===\n").unwrap();
        logged(14, 7, &here, "");
        std::fs::rename(log("14.log"), log("15.log")).unwrap();

        let body = json!({ "project": here }).to_string();
        let state = api::State::new(Some(data.path().into()));
        let answer = api::call("finished", body.as_bytes(), &state).unwrap();
        let told: Json = serde_json::from_slice(answer.body()).unwrap();
        let mut listed: Vec<_> = told["sessions"].as_array().unwrap().iter().collect();
        listed.sort_by_key(|session| session["start"].as_str());
        let of = |key: &str| listed.iter().map(|s| s[key].clone()).collect::<Vec<_>>();
        assert_eq!(of("start"), ["1", "2", "4", "6"], "{told}");
        let printer = json!("printer");
        assert_eq!(
            of("app"),
            [json!("agent"), Json::Null, printer.clone(), printer]
        );
        assert_eq!(of("did"), [true, true, false, true]);
        assert_eq!(of("printed"), [false, false, true, true]);
        assert_eq!(of("name")[0], "sbx-agent");
        assert_eq!(of("name")[1], sandbox::cage_name(None, &here));
        assert!(listed[0]["age"].as_u64().unwrap() < 60, "{told}");
    }

    /// The session someone comes back to is the one that wrote last, whichever of them started
    /// first, and whether it left a record, what it printed, or both.
    #[test]
    fn the_last_session_to_have_written_anything_is_listed_first() {
        let (data, project) = (TmpDir::new(), TmpDir::new());
        let here = project.path().canonicalize().unwrap();
        // A pid of this process at other start times: none of them is a session that runs.
        let pid = std::process::id();
        let record = |ticks| {
            let of = Was {
                project: &here,
                app: None,
                pid,
                ticks,
            };
            of.record(proc_control_dir(data.path()));
            record_path(&proc_control_dir(data.path()), pid, ticks)
        };
        let launched = sandbox::Launched {
            ticks: 3,
            app: None,
            project: here.to_str().unwrap().to_string(),
        };
        let log = sandbox::detach_log_path(data.path(), pid);
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        let header = sandbox::session_header(pid, 2, Some(&launched));
        std::fs::write(&log, format!("{header}\nready\n")).unwrap();
        // The third left both, and what it printed is what it wrote last.
        let left = [record(1), record(2), record(3), log];
        let now = SystemTime::now();
        for (ago, order) in [
            ([30, 10, 40, 20], ["2", "3", "1"]),
            ([10, 30, 40, 20], ["1", "3", "2"]),
            ([30, 20, 40, 10], ["3", "2", "1"]),
            ([30, 20, 10, 40], ["3", "2", "1"]),
        ] {
            for (file, ago) in left.iter().zip(ago) {
                let file = std::fs::File::options().append(true).open(file).unwrap();
                file.set_modified(now - std::time::Duration::from_secs(ago))
                    .unwrap();
            }
            let body = json!({ "project": here }).to_string();
            let state = api::State::new(Some(data.path().into()));
            let answer = api::call("finished", body.as_bytes(), &state).unwrap();
            let told: Json = serde_json::from_slice(answer.body()).unwrap();
            let sessions = told["sessions"].as_array().unwrap();
            let listed: Vec<_> = sessions.iter().map(|one| one["start"].clone()).collect();
            assert_eq!(listed, order, "{ago:?}: {told}");
        }
    }
}

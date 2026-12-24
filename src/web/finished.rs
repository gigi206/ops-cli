//! The sessions of a project that have ended, by what each of them left on disk.
//!
//! A session leaves the registry as it ends, so what is known of it then is what its files say: the
//! records its lenses kept, when its settings had them kept (`[observe] record`).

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

/// The sessions that ended, the last one to have recorded anything first.
pub(super) fn finished(data_dir: &Path, args: &Of) -> Answer {
    let project = project_key(&args.project)?;
    let sessions: Vec<Json> = lens::sessions_recorded(&record_dirs(data_dir), &project)
        .iter()
        .filter(|session| !incarnation_is_live(session.pid, session.ticks))
        .map(|session| told(session, &project))
        .collect();
    Ok(json!({ "sessions": sessions }))
}

/// The session `pid` was at `ticks`, when one of its lenses kept a record of it in `project`.
pub(super) fn recorded(data_dir: &Path, project: &str, pid: u32, ticks: u64) -> Option<Json> {
    lens::sessions_recorded(&record_dirs(data_dir), project)
        .iter()
        .find(|session| (session.pid, session.ticks) == (pid, ticks))
        .map(|session| told(session, project))
}

/// A session as the page lists it, under the name it had while it ran.
fn told(session: &lens::RecordEntry, project: &str) -> Json {
    let app = lens::record_app(&session.path);
    json!({
        "pid": session.pid,
        "start": session.ticks.to_string(),
        "name": sandbox::cage_name(app.as_deref(), Path::new(project)),
        "app": app.as_deref().map(crate::diag::visible),
        // Nothing dates the end itself: this is when it last did something that is recorded.
        "age": SystemTime::now().duration_since(session.at).map_or(0, |ago| ago.as_secs()),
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

        let body = json!({ "project": here }).to_string();
        let state = api::State::new(Some(data.path().into()));
        let answer = api::call("finished", body.as_bytes(), &state).unwrap();
        let told: Json = serde_json::from_slice(answer.body()).unwrap();
        let mut listed: Vec<_> = told["sessions"].as_array().unwrap().iter().collect();
        listed.sort_by_key(|session| session["start"].as_str());
        let of = |key: &str| listed.iter().map(|s| s[key].clone()).collect::<Vec<_>>();
        assert_eq!(of("start"), ["1", "2"], "{told}");
        assert_eq!(of("app"), [json!("agent"), Json::Null]);
        assert_eq!(of("name")[0], "sbx-agent");
        assert_eq!(of("name")[1], sandbox::cage_name(None, &here));
        assert!(listed[0]["age"].as_u64().unwrap() < 60, "{told}");
    }
}

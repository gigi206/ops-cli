//! Where the sandboxes of a project asked to connect, and what was decided, as `sbx net stats`
//! counts it.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{Answer, project_key};
use super::http::Response;
use crate::diag;
use crate::sandbox::egress_stats::{self, Counts, Missed};

/// How long clearing the counters may take before the page is told that it goes on without it. It
/// waits for a launch that is folding them, which is short unless that launch is stopped.
const CLEARED_WITHIN: Duration = Duration::from_secs(5);

/// The project the counters are of, and the app of it they are narrowed to.
#[derive(Deserialize)]
pub(super) struct Of {
    project: String,
    app: Option<String>,
}

/// The files a pass could not get through, each with why.
fn named(missed: &Missed) -> Vec<String> {
    missed
        .iter()
        .map(|(path, e)| format!("{}: {e}", diag::visible_path(path)))
        .collect()
}

/// What was decided for each address, the most asked for first, with what is in none of the rows,
/// so that they add up to every request, and the files that could not be read.
pub(super) fn counts(data_dir: &Path, args: &Of) -> Answer {
    let project = project_key(&args.project)?;
    let dir = data_dir.join("egress");
    let (tally, missed) = egress_stats::aggregate(&dir, &project, args.app.as_deref());
    let mut hosts: Vec<_> = tally.hosts.iter().collect();
    hosts.sort_by(|(a, of_a), (b, of_b)| of_b.total().cmp(&of_a.total()).then(a.cmp(b)));
    let hosts: Vec<Json> = hosts
        .into_iter()
        .map(|(host, counts)| {
            let mut row = counts_json(counts);
            row["host"] = json!(diag::visible(host));
            row
        })
        .collect();
    Ok(json!({
        "hosts": hosts,
        "others": (tally.overflow.total() > 0).then(|| counts_json(&tally.overflow)),
        "resolutions": tally.resolutions,
        "apps": egress_stats::apps(&dir, &project),
        "unread": named(&missed),
    }))
}

/// The counts of one row, by the names `sbx net stats --json` gives them.
fn counts_json(counts: &Counts) -> Json {
    json!({ "allow": counts.allow, "deny": counts.deny, "blocked": counts.blocked })
}

/// Clear the counters [`counts`] shows, as `sbx net stats --reset` does it, and name the files that
/// were not cleared.
pub(super) fn clear(data_dir: &Path, args: &Of) -> Answer {
    let project = project_key(&args.project)?;
    let (dir, app) = (data_dir.join("egress"), args.app.clone());
    let (tell, told) = mpsc::channel();
    let clearing = std::thread::Builder::new().spawn(move || {
        let (_, missed) = egress_stats::reset(&dir, &project, app.as_deref());
        let _ = tell.send(named(&missed));
    });
    if let Err(e) = clearing {
        let why = format!("the counters could not be cleared: {e}");
        return Err(Response::refusal(500, &why));
    }
    let kept = told.recv_timeout(CLEARED_WITHIN).ok();
    Ok(json!({ "done": kept.is_some(), "kept": kept.unwrap_or_default() }))
}

#[cfg(test)]
pub(super) mod tests {
    use std::os::fd::AsRawFd as _;

    use super::super::live::tests::Machine;
    use super::*;
    use crate::sandbox::egress_stats::{EgressStats, StatKind};
    use crate::testutil::TmpDir;

    /// Count `asked`, as a session of `project` that runs `app` does.
    pub(in crate::web) fn counted(
        data: &Path,
        project: &Path,
        app: Option<&str>,
        asked: &[(&str, StatKind)],
    ) {
        static SESSIONS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        let n = SESSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = data.join("egress");
        std::fs::create_dir_all(&dir).unwrap();
        // One file for each session, under a pid no process has.
        let file = dir.join(format!("stats-{}-1-{n}", u32::MAX));
        let stats = EgressStats::new(file, project, app.map(str::to_string));
        for (host, kind) in asked {
            stats.record(host, *kind);
        }
        // A name looked up is counted beside them, and is no request.
        stats.record_resolution();
        stats.flush_final();
    }

    const ASKED: &[(&str, StatKind)] = &[
        ("quiet.test", StatKind::Allow),
        ("busy.test", StatKind::Allow),
        ("busy.test", StatKind::Deny),
        ("busy.test", StatKind::Blocked),
    ];

    fn hosts(answer: &Json) -> Vec<&str> {
        let rows = answer["hosts"].as_array().unwrap().iter();
        rows.map(|row| row["host"].as_str().unwrap()).collect()
    }

    #[test]
    fn what_each_address_was_answered_is_told_by_project_and_by_app() {
        let project = TmpDir::new();
        let here = project.path().canonicalize().unwrap();
        let machine = Machine::on(&here);
        let data = machine.data.path();
        counted(data, &here, Some("agent"), ASKED);
        counted(data, &here, None, &[("quiet.test", StatKind::Allow)]);
        counted(data, Path::new("/elsewhere"), Some("other"), ASKED);

        let whole = machine.get("counts", json!({ "project": here }));
        assert_eq!(hosts(&whole), ["busy.test", "quiet.test"]);
        assert_eq!(
            whole["hosts"][0],
            json!({ "host": "busy.test", "allow": 1, "deny": 1, "blocked": 1 })
        );
        assert_eq!(whole["hosts"][1]["allow"], 2);
        assert_eq!(whole["apps"], json!(["agent"]));
        assert_eq!(whole["others"], Json::Null);
        let one = machine.get("counts", json!({ "project": here, "app": "agent" }));
        assert_eq!(one["hosts"][1]["allow"], 1, "{one}");
        // The apps stay the ones there are to choose from.
        assert_eq!(one["apps"], json!(["agent"]));
    }

    /// Past the addresses one session keeps a row for, the total is still every request.
    #[test]
    fn what_is_in_no_row_is_told_beside_them() {
        let project = TmpDir::new();
        let here = project.path().canonicalize().unwrap();
        let machine = Machine::on(&here);
        let names: Vec<String> = (0..300).map(|n| format!("h{n}.test")).collect();
        let asked: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), StatKind::Deny))
            .collect();
        counted(machine.data.path(), &here, None, &asked);
        let answer = machine.get("counts", json!({ "project": here }));
        let rows = hosts(&answer).len();
        assert!(rows > 0 && rows < 300, "{rows}");
        assert_eq!(answer["others"]["deny"], 300 - rows);
        assert_eq!(answer["others"]["allow"], 0);
        assert_eq!(answer["resolutions"], 1);
    }

    #[test]
    fn the_counters_cleared_are_those_of_the_project_and_the_app() {
        let project = TmpDir::new();
        let here = project.path().canonicalize().unwrap();
        let machine = Machine::on(&here);
        let data = machine.data.path();
        for app in [Some("agent"), Some("other"), None] {
            counted(data, &here, app, ASKED);
        }
        counted(data, Path::new("/elsewhere"), None, ASKED);
        let left = |dir: &str| {
            let (tally, _) = egress_stats::aggregate(&data.join("egress"), dir, None);
            tally.hosts["busy.test"].allow
        };

        let one = json!({ "project": here, "app": "agent" });
        assert_eq!(machine.get("clear", one)["done"], true);
        assert_eq!(left(here.to_str().unwrap()), 2);
        assert_eq!(
            machine.get("clear", json!({ "project": here }))["done"],
            true
        );
        let after = machine.get("counts", json!({ "project": here }));
        assert_eq!(hosts(&after), Vec::<&str>::new());
        assert_eq!(left("/elsewhere"), 1);
    }

    /// What a file that cannot be read counts is not known, so the total is not given as whole, nor
    /// the counters as cleared.
    #[test]
    fn a_file_that_cannot_be_read_is_named_beside_the_counts() {
        let project = TmpDir::new();
        let here = project.path().canonicalize().unwrap();
        let machine = Machine::on(&here);
        counted(machine.data.path(), &here, None, ASKED);
        let about = || json!({ "project": here });
        assert_eq!(machine.get("counts", about())["unread"], json!([]));
        let unread = machine.data.path().join("egress/stats-1-1-1");
        std::fs::create_dir(&unread).unwrap();
        let names = |told: &Json| {
            let told = told.as_array().unwrap();
            assert_eq!(told.len(), 1, "{told:?}");
            assert!(
                told[0]
                    .as_str()
                    .unwrap()
                    .starts_with(unread.to_str().unwrap())
            );
        };
        let answer = machine.get("counts", about());
        names(&answer["unread"]);
        assert_eq!(hosts(&answer), ["busy.test", "quiet.test"]);
        let answer = machine.get("clear", about());
        names(&answer["kept"]);
        assert_eq!(answer["done"], true);
        assert_eq!(hosts(&machine.get("counts", about())), Vec::<&str>::new());
    }

    /// A launch that is folding the counters, and is stopped as it does, holds them for good.
    #[test]
    fn clearing_that_has_to_wait_does_not_hold_the_page() {
        let project = TmpDir::new();
        let here = project.path().canonicalize().unwrap();
        let machine = Machine::on(&here);
        counted(machine.data.path(), &here, None, ASKED);
        let lock = std::fs::File::create(machine.data.path().join("egress/.compact.lock")).unwrap();
        // SAFETY: `flock` on a descriptor this test holds open.
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        let asked = std::time::Instant::now();
        assert_eq!(
            machine.get("clear", json!({ "project": here }))["done"],
            false
        );
        assert!(asked.elapsed() < CLEARED_WITHIN * 2);
        drop(lock);
        let gone = || machine.get("counts", json!({ "project": here }))["hosts"] == json!([]);
        let until = std::time::Instant::now() + CLEARED_WITHIN;
        while !gone() {
            assert!(
                std::time::Instant::now() < until,
                "they are cleared once it can be"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_project_the_counters_cannot_name_is_said_to_be_uncounted() {
        let dir = TmpDir::new();
        let broken = dir.path().join("two\nlines");
        std::fs::create_dir(&broken).unwrap();
        let machine = Machine::new();
        for call in ["counts", "clear"] {
            let (status, answer) = machine.call(call, json!({ "project": broken }));
            assert_eq!(status, 422, "{answer}");
            assert!(
                answer["error"]
                    .as_str()
                    .unwrap()
                    .contains("nothing is kept of its sessions")
            );
        }
    }
}

//! What sbx keeps on this machine, and what it takes.
//!
//! Where the data is kept is read when it is asked for ([`place`]). What each part of it takes is
//! known only by walking every file, which goes from an instant to minutes with what is there, so
//! it is measured when the person asks for it ([`measure`]) and held with its age ([`Reports`]).
//!
//! The measures are the commands a person would run (`sbx store`, `sbx projects list`,
//! `sbx app list`), read from their `--json`.

use std::ffi::OsString;
use std::path::Path;

use serde_json::{Value as Json, json};

use super::api::{Answer, OnProject, project_dir, shown};
use super::reports::{Question, Reports};
use super::told::Form;
use super::volume::Kept;
use crate::{cli, diag, storage};

/// The measures, each with the command that makes it. The quickest comes first, and each is told as
/// soon as it is made.
const MEASURES: [(&str, &[&str]); 3] = [
    ("trees", &["projects", "list", "--json"]),
    ("apps", &["app", "list", "--json"]),
    ("whole", &["store", "--json"]),
];

/// Measure all there is again, from the project `args` name, once more when that is under way: what a
/// cleaning removed meanwhile may have been measured before it went.
pub(super) fn measure(reports: &Reports, args: &OnProject) -> Answer {
    let measure = |(name, line): &(&'static str, &[&str])| Question {
        name,
        args: line.iter().map(OsString::from).collect(),
        form: Form::Document,
        of: Json::Null,
    };
    reports.ask(
        project_dir(&args.project)?,
        MEASURES.iter().map(measure).collect(),
    )
}

/// Where the data is kept, what the disk that holds it has left, and what can change that.
pub(super) fn place(data_dir: &Path, kept: &Kept) -> Answer {
    let volume = kept
        .image()
        .map(|image| cli::storage::status_view(Some(image.into())));
    let (volume, unread) = match volume {
        None => (None, None),
        Some(Ok(volume)) => (Some(volume).filter(|volume| volume.is_in_use()), None),
        Some(Err(e)) => (None, Some(diag::visible(&e))),
    };
    let on_disk = volume.as_ref().map_or(data_dir, |volume| volume.image());
    Ok(json!({
        "dir": shown(data_dir),
        "free": storage::free_bytes(on_disk),
        "volume": volume,
        "image": volume.as_ref().map(|volume| shown(volume.image())),
        "trim": volume.as_ref().and_then(|volume| volume.trim_command()),
        "read_only": volume.as_ref().and_then(|volume| volume.read_only_line()),
        "unread": unread,
        "volumes": kept.offered(),
    }))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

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
            self.once("measured", &json!({}), |now| now["asking"].is_null())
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

    /// What the page reads to tell a volume that takes no write is in the answer, and tells nothing
    /// of a plain folder.
    #[test]
    fn the_answer_says_whether_the_data_takes_no_write() {
        let (code, told) = Bench::new(ECHO).call("storage", json!({}));
        assert_eq!((code, told.get("read_only")), (200, Some(&Json::Null)));
    }

    /// What was measured first may be from before what the person asks it again for.
    #[test]
    fn a_measure_asked_for_during_another_is_made_after_it() {
        let bench = Bench::new(
            "echo x >> ran; while [ -e hold ]; do sleep 0.01; done; echo \"[$(wc -l < ran)]\"",
        );
        let (hold, ran) = (bench.project().join("hold"), bench.project().join("ran"));
        let begun = |times: usize| {
            let from = Instant::now();
            let count = || std::fs::read_to_string(&ran).map_or(0, |ran| ran.lines().count());
            while count() < times {
                assert!(from.elapsed() < WITHIN, "{} of {times}", count());
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        std::fs::write(&hold, "").unwrap();
        bench.measure();
        begun(1);
        // Twice is once: neither had begun.
        bench.measure();
        bench.measure();
        std::fs::remove_file(&hold).unwrap();
        let made = &bench.measured()["made"];
        let told = ["trees", "apps", "whole"].map(|name| made[name]["told"].clone());
        assert_eq!(told, [json!([4]), json!([5]), json!([6])]);

        // Stopped, it is not made again.
        std::fs::write(&hold, "").unwrap();
        bench.measure();
        begun(7);
        bench.measure();
        bench.call("unmeasure", json!({}));
        assert_eq!(bench.measured()["made"], *made);
        std::fs::remove_file(&hold).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(std::fs::read_to_string(&ran).unwrap().lines().count(), 7);
        // Asked for again before the one that was stopped has ended, it is.
        std::fs::write(&hold, "").unwrap();
        bench.measure();
        begun(8);
        bench.call("unmeasure", json!({}));
        bench.measure();
        std::fs::remove_file(&hold).unwrap();
        bench.once("measured", &json!({}), |now| {
            now["made"]["whole"]["told"] == json!([11])
        });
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
        let now = bench.once("measured", &json!({}), |now| now["asking"] == "apps");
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

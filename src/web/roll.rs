//! Rolling what a project pins forward: `sbx upgrade`, run for the person ([`Runs`]).
//!
//! The report of a roll is prose for a person, and is shown as it is. What the page tells of its
//! own is how the command ended, which is how it ends in a terminal: `1` when a part of the roll
//! failed, whatever the others moved, and `2` when nothing was rolled at all.
//!
//! A dry run is asked for by the person and never by the page: it questions every source afresh,
//! and the ones on GitHub answer a limited number of times an hour.

use std::os::unix::process::ExitStatusExt as _;

use serde::Deserialize;
use serde_json::{Map, Value as Json, json};

use super::api::{Answer, OnProject, project_dir};
use super::http::Response;
use super::runs::{Asked, Kind, Runs, Seen};
use crate::cli::upgrade::{TARGETS, app_selector_refusal, roll_args};
use crate::config::view::display_argv;
use crate::{config, diag, help};

/// What to roll, and where.
#[derive(Deserialize)]
pub(super) struct Roll {
    project: String,
    /// One of [`TARGETS`].
    target: String,
    /// The one app to roll, across every channel it rides.
    app: Option<String>,
    /// Whether to say what would move, and move nothing.
    check: bool,
}

/// A refusal of the command as the page shows it, which names the command itself.
fn as_shown(refusal: &str) -> String {
    let bare = refusal.strip_prefix("sbx: ").unwrap_or(refusal);
    diag::visible(bare.strip_prefix("upgrade: ").unwrap_or(bare))
}

/// What can be rolled for a project: the targets, and for each of its apps the ones that select no
/// work, with the reason `sbx upgrade` gives.
pub(super) fn choices(args: &OnProject) -> Answer {
    let project = project_dir(&args.project)?;
    let cfg = config::load(&project);
    let targets = || {
        TARGETS
            .iter()
            .filter(|name| roll_args(name, None, false).is_ok())
    };
    let about = |name: &str| {
        let options = help::options_of(&["upgrade"]);
        options.iter().find(|(option, _)| *option == name)
    };
    let told: Vec<Json> = targets()
        .map(|name| {
            json!({
                "name": name,
                "about": about(name).map(|(_, about)| about),
                "uncheckable": roll_args(name, None, true).err().map(|why| as_shown(&why)),
            })
        })
        .collect();
    let apps: Vec<Json> = cfg
        .apps
        .iter()
        .map(|(app, declared)| {
            let refused: Map<String, Json> = targets()
                .filter_map(|target| {
                    let why = app_selector_refusal(&cfg, app, target, "upgrade")?;
                    Some((target.to_string(), as_shown(&why).into()))
                })
                .collect();
            json!({
                "name": app,
                "refused": refused,
                "installs": !declared.provisions.is_empty(),
            })
        })
        .collect();
    Ok(json!({ "targets": told, "apps": apps }))
}

/// Roll what is asked, or say what it would move, or why nothing was run.
pub(super) fn roll(runs: &Runs, args: &Roll) -> Answer {
    let unfit = |why: &str| Response::refusal(422, why);
    let project = project_dir(&args.project)?;
    if let Some(name) = &args.app
        && !config::is_valid_app_name(name)
    {
        let name = diag::visible(name);
        let why = format!("no app is named `{name}`: {}", config::NAME_RULE);
        return Err(unfit(&why));
    }
    let line = roll_args(&args.target, args.app.as_deref(), args.check)
        .map_err(|why| unfit(&as_shown(&why)))?;
    let words = std::iter::once("sbx".into()).chain(line.iter().map(|w| w.to_string_lossy()));
    let words: Vec<String> = words.map(std::borrow::Cow::into_owned).collect();
    let id = runs.run(Asked {
        kind: Kind::Roll,
        project,
        what: display_argv(&words),
        of: json!({ "target": args.target, "app": args.app, "check": args.check }),
        args: line,
    })?;
    Ok(json!({ "id": id }))
}

/// How the last roll goes: what it said past what the page has, and how it ended.
pub(super) fn progress(runs: &Runs, args: &Seen) -> Answer {
    let Some(roll) = runs.last(Kind::Roll) else {
        return Ok(json!({ "run": null }));
    };
    roll.progress(args, |ended| {
        let Some(ended) = ended else {
            return Ok(json!({ "state": "under way" }));
        };
        let status = ended.status.as_ref();
        // It may have ended by itself as it was asked to stop, and is told as it ended.
        let stopped = roll.is_stopped() && status.is_ok_and(|s| s.signal().is_some());
        Ok(json!({
            "state": if stopped { "stopped" } else { "ended" },
            "code": status.ok().and_then(|s| s.code()),
            "why": status.map_or_else(Clone::clone, ToString::to_string),
        }))
    })
}

/// The last roll in a word, for the other pages: what it is, and whether it is under way.
pub(super) fn last(runs: &Runs) -> Json {
    runs.last(Kind::Roll).map_or(
        Json::Null,
        |roll| json!({ "what": roll.what, "ended": roll.ended().is_some() }),
    )
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::super::api::tests::Desk;
    use super::super::runs::tests::{Bench, WITHIN};
    use super::*;

    impl Bench {
        fn roll(&self, target: &str, app: Option<&str>, check: bool) -> (u16, Json) {
            let project = self.project();
            self.call(
                "roll",
                json!({ "project": project, "target": target, "app": app, "check": check }),
            )
        }

        /// The last roll, once it has ended.
        fn rolled(&self) -> Json {
            self.once("rolling", &json!({}), |now| {
                now["run"]["came"]["state"] != "under way"
            })
        }
    }

    #[test]
    fn a_roll_is_the_command_asked_for_and_ends_as_it_does() {
        let bench = Bench::new("echo \"$0 $@\"; pwd; echo 'sbx: warning: held'; exit $(cat code)");
        for code in ["0", "1", "2"] {
            std::fs::write(bench.project().join("code"), code).unwrap();
            let (status, begun) = bench.roll("mise", Some("claude"), true);
            assert_eq!(status, 200, "{begun}");
            let ended = bench.rolled();
            let shop = bench.project();
            assert_eq!(
                ended["text"],
                format!(
                    "upgrade mise --app claude --dry-run\n{}\nsbx: warning: held\n",
                    shop.display()
                )
            );
            let run = &ended["run"];
            assert_eq!(run["id"], begun["id"]);
            assert_eq!(run["what"], "sbx upgrade mise --app claude --dry-run");
            let of = json!({ "target": "mise", "app": "claude", "check": true });
            assert_eq!(run["of"], of);
            assert_eq!(run["warned"], json!(["held"]));
            let came = json!({
                "state": "ended", "code": code.parse::<i32>().unwrap(),
                "why": format!("exit status: {code}"),
            });
            assert_eq!(run["came"], came);
        }
    }

    #[test]
    fn what_the_command_would_refuse_runs_nothing() {
        let bench = Bench::new("echo run");
        for (target, app, check, why) in [
            ("provision", None, true, "nothing to report"),
            ("self", None, false, "from a terminal"),
            ("nixpkgs", None, false, "unknown upgrade target"),
            ("--help", None, false, "nothing is upgraded as `--help`"),
            ("--project=/", None, false, "nothing is upgraded as"),
            ("all", Some("--dry-run"), false, "no app is named"),
            ("all", Some("a b"), false, "no app is named"),
        ] {
            let (status, refused) = bench.roll(target, app, check);
            assert_eq!(status, 422, "{target}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(told.contains(why), "{target}: {told}");
            assert!(!told.starts_with("sbx:"), "{told}");
        }
        assert_eq!(bench.call("rolling", json!({})).1["run"], Json::Null);
    }

    /// Both build in the store of the project, so one waits for the other, and neither hides what
    /// came of the other.
    #[test]
    fn a_session_is_not_started_beside_a_roll_nor_told_in_its_place() {
        let bench = Bench::new("while [ -e \"$0.hold\" ]; do sleep 0.05; done; echo $0; exit 3");
        let start = || {
            bench.call(
                "start",
                json!({ "project": bench.project(), "words": ["true"], "observe": false }),
            )
        };
        let hold = |verb: &str| bench.project().join(format!("{verb}.hold"));

        std::fs::write(hold("upgrade"), "").unwrap();
        assert_eq!(bench.roll("all", None, false).0, 200);
        let (status, refused) = start();
        assert_eq!(status, 409, "{refused}");
        let told = refused["error"].as_str().unwrap();
        assert_eq!(told, "`sbx upgrade all` is still under way: one at a time");
        assert_eq!(bench.roll("nix", None, false).0, 409);
        let live = bench.call("live", json!({})).1;
        assert_eq!(live["starting"], Json::Null);
        let under_way = json!({ "what": "sbx upgrade all", "ended": false });
        assert_eq!(live["rolling"], under_way);

        std::fs::remove_file(hold("upgrade")).unwrap();
        let rolled = bench.rolled();
        std::fs::write(hold("run"), "").unwrap();
        assert_eq!(start().0, 200);
        assert_eq!(bench.roll("all", None, false).0, 409);
        assert_eq!(bench.call("rolling", json!({})).1["text"], rolled["text"]);
        std::fs::remove_file(hold("run")).unwrap();
        bench.once("starting", &json!({}), |now| {
            now["run"]["came"]["state"] == "failed"
        });

        // Only the one that is named is left.
        bench.call("leave", json!({ "id": rolled["run"]["id"] }));
        assert_eq!(bench.call("rolling", json!({})).1["run"], Json::Null);
        assert_ne!(bench.call("starting", json!({})).1["run"], Json::Null);
    }

    /// What a step of the roll started ends with it, though it is in a session of its own and does
    /// not end at the first request. It would end by itself within minutes, so that a stop that
    /// misses it leaves nothing running for good.
    #[test]
    fn a_roll_that_is_stopped_ends_with_what_it_started() {
        let bench = Bench::new(
            "setsid sh -c 'trap \"\" TERM; echo $$ > step; for i in $(seq 1200); do sleep 0.05; done' & \
             echo begun; wait",
        );
        let (_, begun) = bench.roll("all", None, false);
        let step = bench.project().join("step");
        let limit = Instant::now() + WITHIN;
        let pid: u32 = loop {
            let read = std::fs::read_to_string(&step).unwrap_or_default();
            if let Ok(pid) = read.trim().parse() {
                break pid;
            }
            assert!(Instant::now() < limit, "the step never began");
            std::thread::sleep(Duration::from_millis(10));
        };
        let start = crate::session::read_start_ticks(pid).unwrap();
        assert_eq!(bench.call("interrupt", json!({ "id": 99 })).0, 404);
        assert!(crate::session::incarnation_is_live(pid, start));

        let (status, answer) = bench.call("interrupt", json!({ "id": begun["id"] }));
        assert_eq!(status, 200, "{answer}");
        let ended = bench.rolled();
        assert_eq!(ended["run"]["came"]["state"], "stopped");
        assert_eq!(ended["text"], "begun\n");
        while crate::session::incarnation_is_live(pid, start) {
            assert!(Instant::now() < limit, "the step outlived the roll");
            std::thread::sleep(Duration::from_millis(10));
        }

        // One that is over is told as it ended, whatever is asked of it since.
        std::fs::write(bench.project().join("upgrade"), "exit 0").unwrap();
        let (_, begun) = bench.roll("all", None, false);
        bench.rolled();
        bench.call("interrupt", json!({ "id": begun["id"] }));
        let came = &bench.rolled()["run"]["came"];
        assert_eq!(
            (&came["state"], &came["code"]),
            (&json!("ended"), &json!(0))
        );
    }

    #[test]
    fn the_choices_are_those_of_the_command_and_of_the_apps() {
        let desk = Desk::new();
        desk.write_global("bundles/tool.toml", "provision = [\"true\"]\n");
        desk.write_global("apps/built.toml", "cmd = [\"true\"]\nuse = [\"tool\"]\n");
        desk.write_global("apps/plain.toml", "cmd = [\"true\"]\n");
        let told = desk.get("upgrades", json!({}));

        let targets = told["targets"].as_array().unwrap();
        let names: Vec<&str> = targets
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, TARGETS[..TARGETS.len() - 1]);
        for target in targets {
            assert!(target["about"].is_string(), "{target}");
            let uncheckable = target["name"] == "provision";
            assert_eq!(target["uncheckable"].is_string(), uncheckable, "{target}");
        }

        let apps = told["apps"].as_array().unwrap();
        let of = |name: &str| apps.iter().find(|app| app["name"] == name).unwrap();
        assert_eq!(of("built")["installs"], true);
        assert_eq!(of("built")["refused"]["all"], Json::Null);
        assert_eq!(of("plain")["installs"], false);
        let why = of("plain")["refused"]["all"].as_str().unwrap();
        assert!(why.starts_with("app `plain` declares no packages"), "{why}");
    }
}

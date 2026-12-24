//! Freeing room: `sbx gc`, `sbx projects rm` and `sbx app prune`, run for the person ([`Runs`]).
//!
//! What a sweep or a prune would take is worked out by the command, so it is asked for first, as a
//! check. A project tree is taken by the id it was listed under and in the state it was listed in:
//! the list is read from every file there is, and is as old as the last measure.
//!
//! How much was freed is told by the command, in what it says. The way it ends does not tell it:
//! `sbx gc --all` ends well over a store it had to leave alone.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::api::{Answer, project_dir};
use super::http::Response;
use super::live;
use super::runs::{Asked, Kind, Runs, as_typed};
use crate::cli::app::{Taken, prune_args};
use crate::cli::gc::{Sweep, gc_args};
use crate::cli::projects::rm_args;
use crate::sandbox::gc::{TreeState, classify_tree};
use crate::{diag, sandbox};

/// What to free, and from which project.
#[derive(Deserialize)]
pub(super) struct Clean {
    project: String,
    /// Whether to say what would go, and take nothing.
    check: bool,
    of: What,
}

/// What is freed.
#[derive(Deserialize, Serialize)]
#[serde(tag = "what", rename_all = "lowercase")]
enum What {
    /// What nothing uses any more in the store of the project, and with `all` in the shared one and
    /// among what past sessions left.
    Unused { all: bool },
    /// The copies of identical files in the same stores.
    Copies { all: bool },
    /// The trees of projects.
    Trees { trees: Vec<Tree> },
    /// The tools an app's configuration does not declare and the versions nothing asks for, or
    /// those of every app.
    Tools { app: Option<String> },
    /// All that the homes of an app hold.
    Home { app: String },
}

/// A project tree, as the page listed it.
#[derive(Deserialize, Serialize)]
struct Tree {
    id: String,
    state: String,
}

/// Free what is asked, or say what that would take, or why nothing was run.
pub(super) fn clean(data_dir: &Path, runs: &Runs, args: &Clean) -> Answer {
    let unfit = |why: &str| Response::refusal(422, why);
    let project = project_dir(&args.project)?;
    let apply = !args.check;
    let line = match &args.of {
        What::Unused { all } => gc_args(Sweep {
            all: *all,
            prune: apply,
            optimise: false,
        }),
        What::Copies { .. } | What::Trees { .. } if args.check => {
            return Err(unfit("this is done or not, and has nothing to check"));
        }
        What::Copies { all } => gc_args(Sweep {
            all: *all,
            prune: false,
            optimise: true,
        }),
        What::Trees { trees } => {
            let ids: Vec<String> = trees.iter().map(|tree| tree.id.clone()).collect();
            let line = rm_args(&ids).map_err(|why| unfit(&why))?;
            as_listed(data_dir, &project, trees)?;
            line
        }
        What::Tools { app } => {
            prune_args(Taken::Unused(app.as_deref()), apply).map_err(|why| unfit(&why))?
        }
        What::Home { app } => {
            prune_args(Taken::Everything(app), apply).map_err(|why| unfit(&why))?
        }
    };
    let id = runs.run(Asked {
        kind: Kind::Clean,
        project,
        what: as_typed(&line),
        of: json!({ "check": args.check, "of": args.of }),
        args: line,
        may_stop: args.check,
    })?;
    Ok(json!({ "id": id }))
}

/// Refuse the removal of `trees` unless each is as it was listed, and none is the one of `project`:
/// the command refuses the tree of the directory it is run from.
fn as_listed(data_dir: &Path, project: &Path, trees: &[Tree]) -> Result<(), Response> {
    let own = sandbox::project_id(project);
    let live: BTreeSet<String> = live::live_sessions(data_dir)?
        .iter()
        .map(|session| sandbox::project_id(&session.project))
        .collect();
    for tree in trees {
        let refuse = |why: &str| {
            let why = format!("project tree `{}` {why}", diag::visible(&tree.id));
            Err(Response::refusal(409, &why))
        };
        let dir = data_dir.join("projects").join(&tree.id);
        if tree.id == own {
            return refuse("is the one of the project this page is on: open another to remove it");
        }
        if !dir.is_dir() {
            return refuse("is not there any more: measure again");
        }
        let now = classify_tree(&dir, Some(&live)).state;
        if now == TreeState::Live {
            return refuse("is in use by a session: stop it first");
        }
        if now.label() != tree.state {
            return refuse("is not as it was when it was measured: measure again");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::Value as Json;

    use super::super::live::tests::registered;
    use super::super::runs::tests::Bench;
    use super::*;

    impl Bench {
        fn clean(&self, check: bool, of: Json) -> (u16, Json) {
            let project = self.project();
            let args = json!({ "project": project, "check": check, "of": of });
            self.call("clean", args)
        }

        /// The last cleaning, once it has ended.
        fn cleaned(&self) -> Json {
            self.once("cleaning", &json!({}), |now| {
                now["run"]["came"]["state"] != "under way"
            })
        }

        /// The tree of `project`, set down as a launch there does, and its id.
        fn tree_of(&self, project: &Path) -> String {
            let id = sandbox::project_id(project);
            let dir = self.data().join("projects").join(&id);
            std::fs::create_dir_all(&dir).unwrap();
            let marker = dir.join(sandbox::PROJECT_MARKER);
            std::fs::write(marker, project.as_os_str().as_encoded_bytes()).unwrap();
            id
        }
    }

    #[test]
    fn a_cleaning_is_the_command_asked_for_and_a_check_takes_nothing() {
        let bench = Bench::new("echo \"$0\" \"$@\"; pwd");
        let dead = bench.tree_of(&bench.project().join("gone"));
        let trees = json!([{ "id": dead, "state": "dead" }]);
        for (of, checked, applied) in [
            (
                json!({ "what": "unused", "all": false }),
                Some("gc"),
                "gc --prune",
            ),
            (
                json!({ "what": "unused", "all": true }),
                Some("gc --all"),
                "gc --all --prune",
            ),
            (
                json!({ "what": "copies", "all": false }),
                None,
                "gc --optimise",
            ),
            (
                json!({ "what": "copies", "all": true }),
                None,
                "gc --all --optimise",
            ),
            (
                json!({ "what": "trees", "trees": trees }),
                None,
                &format!("projects rm {dead}"),
            ),
            (
                json!({ "what": "tools", "app": null }),
                Some("app prune --all --stale"),
                "app prune --all --stale --yes",
            ),
            (
                json!({ "what": "tools", "app": "claude" }),
                Some("app prune claude --stale"),
                "app prune claude --stale --yes",
            ),
            (
                json!({ "what": "home", "app": "claude" }),
                Some("app prune claude --reset"),
                "app prune claude --reset --yes",
            ),
        ] {
            for (check, line) in [(true, checked), (false, Some(applied))] {
                let (status, begun) = bench.clean(check, of.clone());
                let Some(line) = line else {
                    assert_eq!(status, 422, "{of}: {begun}");
                    continue;
                };
                assert_eq!(status, 200, "{of}: {begun}");
                let ended = bench.cleaned();
                let shop = bench.project();
                assert_eq!(ended["text"], format!("{line}\n{}\n", shop.display()));
                let run = &ended["run"];
                assert_eq!(run["id"], begun["id"]);
                assert_eq!(run["what"], format!("sbx {line}"));
                assert_eq!(run["of"], json!({ "check": check, "of": of }));
            }
        }
    }

    /// `sbx gc --all` ends with 0 over a store it left alone, and says so: the page is given what
    /// it said, and the code alone.
    #[test]
    fn what_was_left_alone_is_told_though_the_command_ends_well() {
        let bench = Bench::new("echo 'sbx gc: cannot lock the shared store' >&2");
        bench.clean(false, json!({ "what": "unused", "all": true }));
        let ended = bench.cleaned();
        assert_eq!(ended["text"], "sbx gc: cannot lock the shared store\n");
        let came = json!({ "state": "ended", "code": 0, "why": "exit status: 0" });
        assert_eq!(ended["run"]["came"], came);
    }

    #[test]
    fn what_names_nothing_that_can_be_cleaned_runs_nothing() {
        let bench = Bench::new("echo run");
        let tree = |id: &str| json!({ "what": "trees", "trees": [{ "id": id, "state": "dead" }] });
        for (of, why) in [
            (
                json!({ "what": "trees", "trees": [] }),
                "no project tree is named",
            ),
            (tree("--markerless"), "`--markerless` names no project tree"),
            (tree("-y"), "`-y` names no project tree"),
            (tree("../apps"), "`../apps` names no project tree"),
            (
                json!({ "what": "tools", "app": "--all" }),
                "no app is named `--all`",
            ),
            (
                json!({ "what": "home", "app": "--all" }),
                "no app is named `--all`",
            ),
        ] {
            let (status, refused) = bench.clean(false, of.clone());
            assert_eq!(status, 422, "{of}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(told.starts_with(why), "{of}: {told}");
        }
        assert_eq!(bench.call("cleaning", json!({})).1["run"], Json::Null);
    }

    /// The list a tree is removed from may be hours old: what became of the tree since is looked at
    /// before anything is run, and one that is refused holds back the others named with it.
    #[test]
    fn a_tree_is_removed_only_as_it_was_listed() {
        let bench = Bench::new("echo run");
        let shop = bench.project();
        let kept: PathBuf = shop.join("kept");
        std::fs::create_dir(&kept).unwrap();
        let (idle, dead) = (bench.tree_of(&kept), bench.tree_of(&shop.join("gone")));
        let own = bench.tree_of(&shop);
        let held = bench.tree_of(Path::new("/work/shop"));
        registered(&bench.data(), Path::new("/work/shop"));
        let old = "0123456789abcdef";
        std::fs::create_dir(bench.data().join("projects").join(old)).unwrap();

        for (id, state, why) in [
            (
                idle.as_str(),
                "dead",
                "is not as it was when it was measured",
            ),
            (&dead, "idle", "is not as it was when it was measured"),
            (&dead, "", "is not as it was when it was measured"),
            (&held, "idle", "is in use by a session"),
            (&held, "live", "is in use by a session"),
            (&own, "idle", "is the one of the project this page is on"),
            ("fedcba9876543210", "dead", "is not there any more"),
        ] {
            let trees = json!([{ "id": dead, "state": "dead" }, { "id": id, "state": state }]);
            let (status, refused) = bench.clean(false, json!({ "what": "trees", "trees": trees }));
            assert_eq!(status, 409, "{id} {state}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(
                told.starts_with(&format!("project tree `{id}` {why}")),
                "{told}"
            );
        }
        assert_eq!(bench.call("cleaning", json!({})).1["run"], Json::Null);

        let as_listed = json!([
            { "id": idle, "state": "idle" },
            { "id": dead, "state": "dead" },
            { "id": old, "state": "markerless" },
        ]);
        let (status, begun) = bench.clean(false, json!({ "what": "trees", "trees": as_listed }));
        assert_eq!(status, 200, "{begun}");
        let what = format!("sbx projects rm {idle} {dead} {old}");
        assert_eq!(bench.cleaned()["run"]["what"], what);
    }

    /// A tree cut short in its removal is neither whole nor gone, so only a check can be stopped.
    #[test]
    fn a_check_can_be_stopped_and_a_cleaning_goes_to_its_end() {
        let bench = Bench::new("while [ ! -e done ]; do sleep 0.05; done");
        let of = json!({ "what": "unused", "all": false });
        let (_, begun) = bench.clean(true, of.clone());
        let live = bench.call("live", json!({})).1;
        assert_eq!(
            live["cleaning"],
            json!({ "what": "sbx gc", "ended": false })
        );
        assert_eq!(bench.call("interrupt", json!({ "id": begun["id"] })).0, 200);
        assert_eq!(bench.cleaned()["run"]["came"]["state"], "stopped");

        let (_, begun) = bench.clean(false, of.clone());
        let (status, refused) = bench.call("interrupt", json!({ "id": begun["id"] }));
        assert_eq!(status, 422, "{refused}");
        assert_eq!(
            refused["error"],
            "`sbx gc --prune` goes on to its end once it is started"
        );
        let (status, refused) = bench.clean(true, of);
        assert_eq!(status, 409, "{refused}");
        std::fs::write(bench.project().join("done"), "").unwrap();
        let came = &bench.cleaned()["run"]["came"];
        assert_eq!(
            (&came["state"], &came["code"]),
            (&json!("ended"), &json!(0))
        );
    }
}

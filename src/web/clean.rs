//! Freeing room: `sbx gc`, `sbx projects rm`, `sbx app prune` and `sbx app rm --purge`, run for the
//! person ([`Runs`]).
//!
//! What a sweep or a prune would take is worked out by the command, so it is asked for first, as a
//! check. A project tree is taken by the id it was listed under and in the state it was listed in:
//! the list is read from every file there is, and is as old as the last measure. So is that of what
//! the home of an app holds, whose entry is looked for again before anything is run.
//!
//! How much was freed is told by the command, in what it says. The way it ends does not tell it:
//! `sbx gc --all` ends well over a store it had to leave alone.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::api::{Answer, Target, changed_since, find, project_dir};
use super::http::Response;
use super::live;
use super::runs::{Asked, Kind, Runs, as_typed};
use crate::cli::app::{Taken, prune_args, purge_args};
use crate::cli::gc::{Sweep, gc_args};
use crate::cli::projects::rm_args;
use crate::sandbox::gc::{TreeState, classify_tree};
use crate::sandbox::inspect::app_home_dirs;
use crate::{config, diag, sandbox};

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
    /// One entry of the homes of an app, named as `sbx app show` lists it.
    Entry { app: String, entry: String },
    /// All that the homes of an app hold.
    Home { app: String },
    /// An app: its file, and its homes with all they hold.
    App { app: String, file: Shown },
}

/// What the page showed of the file of an app it asks to remove.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Shown {
    /// Whether there was one, when what is stored was measured.
    There(bool),
    /// What it held, as [`super::api::Found::base`] says it.
    Base(String),
}

impl What {
    /// The one app it is about.
    fn app(&self) -> Option<&str> {
        match self {
            What::Tools { app } => app.as_deref(),
            What::Entry { app, .. } | What::Home { app } | What::App { app, .. } => Some(app),
            What::Unused { .. } | What::Copies { .. } | What::Trees { .. } => None,
        }
    }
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
            ..Sweep::default()
        }),
        What::Copies { .. } | What::Trees { .. } | What::App { .. } if args.check => {
            return Err(unfit("this is done or not, and has nothing to check"));
        }
        What::Copies { all } => gc_args(Sweep {
            all: *all,
            optimise: true,
            ..Sweep::default()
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
        What::Entry { app, entry } => {
            let line = prune_args(Taken::Entry(app, entry), apply).map_err(|why| unfit(&why))?;
            held(data_dir, app, entry)?;
            line
        }
        What::Home { app } => {
            prune_args(Taken::Everything(app), apply).map_err(|why| unfit(&why))?
        }
        What::App { app, file } => {
            let line = purge_args(app).map_err(|why| unfit(&why))?;
            as_shown(&project, app, file)?;
            line
        }
    };
    if let Some(app) = args.of.app().filter(|_| apply) {
        idle(data_dir, app)?;
    }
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

/// Refuse to remove `app` unless its file is as it was `shown`: it is removed with the homes, and
/// the person agreed to what the page said of it.
fn as_shown(project: &Path, app: &str, shown: &Shown) -> Result<(), Response> {
    let why = match shown {
        Shown::Base(base) => {
            let found = find(&Target::App { name: app.into() }, project)?;
            return match *base == found.base {
                true => Ok(()),
                false => Err(changed_since()),
            };
        }
        // Whether it is there, as the list of the apps says it and the command removes it: one that
        // does not read, or that leads nowhere, is removed too.
        Shown::There(there) => {
            let path = config::profile_path(app);
            match (
                there,
                path.is_some_and(|path| path.is_symlink() || path.exists()),
            ) {
                (true, false) => "has no file any more",
                (false, true) => "has a file now, which would go too",
                _ => return Ok(()),
            }
        }
    };
    let why = format!("`{app}` {why}: measure again");
    Err(Response::refusal(409, &why))
}

/// Refuse to take `entry` from the homes of `app` unless it is in one of them: the command says
/// nothing of a name none of them holds, or that leads out of them.
fn held(data_dir: &Path, app: &str, entry: &str) -> Result<(), Response> {
    let homes = app_home_dirs(data_dir, app)
        .map_err(|e| Response::refusal(500, &diag::visible(&e.to_string())))?;
    let mut parts = Path::new(entry).components().peekable();
    let within = parts.peek().is_some() && parts.all(|part| matches!(part, Component::Normal(_)));
    let there = |home: &Path| home.join(entry).symlink_metadata().is_ok();
    if within && homes.iter().any(|home| there(&home.dir)) {
        return Ok(());
    }
    let entry = diag::visible(entry);
    let why = format!("`{entry}` is in no home of `{app}`: look again at what it holds");
    Err(Response::refusal(409, &why))
}

/// Refuse to take anything from the homes of `app` while a session runs it, as the command does.
fn idle(data_dir: &Path, app: &str) -> Result<(), Response> {
    let live = live::live_sessions(data_dir)?;
    if live.iter().all(|session| session.app() != Some(app)) {
        return Ok(());
    }
    let why = format!("`{app}` is running: stop its sessions first");
    Err(Response::refusal(409, &why))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::Value as Json;

    use super::super::api::tests::Desk;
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

        /// A home of `app` that holds `entry`.
        fn home_with(&self, app: &str, entry: &str) {
            let entry = self.data().join("apps").join(app).join("home").join(entry);
            std::fs::create_dir_all(entry).unwrap();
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
        // The apps of this machine are not the test's.
        let _desk = Desk::new();
        let bench = Bench::new("echo \"$0\" \"$@\"; pwd");
        let dead = bench.tree_of(&bench.project().join("gone"));
        let trees = json!([{ "id": dead, "state": "dead" }]);
        bench.home_with("claude", ".cache");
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
            (
                json!({ "what": "entry", "app": "claude", "entry": ".cache" }),
                Some("app prune claude --drop .cache"),
                "app prune claude --drop .cache --yes",
            ),
            (
                json!({ "what": "app", "app": "claude", "file": false }),
                None,
                "app rm claude --purge",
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

    /// The file goes with the homes, whatever became of it since the page told of it.
    #[test]
    fn an_app_is_removed_as_the_page_showed_it() {
        let (desk, bench) = (Desk::new(), Bench::new("echo run"));
        let clean =
            |file: &Json| bench.clean(false, json!({ "what": "app", "app": "demo", "file": file }));
        let base = || {
            let target = json!({ "kind": "app", "name": "demo" });
            desk.get("document", json!({ "target": target }))["base"].clone()
        };
        let (status, refused) = clean(&json!(true));
        assert_eq!(status, 409, "{refused}");
        assert!(
            refused["error"]
                .to_string()
                .contains("has no file any more")
        );
        let none = base();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        for (file, why) in [
            (json!(false), "`demo` has a file now"),
            (none, "the file changed since"),
        ] {
            let (status, refused) = clean(&file);
            assert_eq!(status, 409, "{refused}");
            assert!(
                refused["error"].as_str().unwrap().starts_with(why),
                "{refused}"
            );
        }
        let shown = base();
        desk.write_global("apps/demo.toml", "cmd = \"other\"\n");
        assert_eq!(clean(&shown).0, 409);
        assert_eq!(bench.call("cleaning", json!({})).1["run"], Json::Null);
        assert_eq!(clean(&base()).0, 200);
        assert_eq!(bench.cleaned()["run"]["what"], "sbx app rm demo --purge");
    }

    /// The page that measures what is stored lists it, and it is what a person wants gone.
    #[test]
    fn an_app_whose_file_does_not_read_can_be_removed() {
        for broken in ["bytes", "link"] {
            let (desk, bench) = (Desk::new(), Bench::new("echo run"));
            desk.write_global("apps/other.toml", "cmd = \"other\"\n");
            let file = desk.config_dir().join("apps/demo.toml");
            match broken {
                "bytes" => std::fs::write(&file, b"cmd = \"\xff\"").unwrap(),
                _ => std::os::unix::fs::symlink("/nonexistent/demo.toml", &file).unwrap(),
            }
            let of = json!({ "what": "app", "app": "demo", "file": true });
            let (status, said) = bench.clean(false, of);
            assert_eq!(status, 200, "{broken}: {said}");
            bench.cleaned();
        }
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
            (
                json!({ "what": "app", "app": "../claude", "file": false }),
                "no app is named `../claude`",
            ),
            (
                json!({ "what": "entry", "app": "../claude", "entry": "x" }),
                "no app is named `../claude`",
            ),
        ] {
            let (status, refused) = bench.clean(false, of.clone());
            assert_eq!(status, 422, "{of}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(told.starts_with(why), "{of}: {told}");
        }
        assert_eq!(bench.call("cleaning", json!({})).1["run"], Json::Null);
    }

    /// The command says nothing of an entry it does not find, nor of one outside the home.
    #[test]
    fn an_entry_is_taken_only_where_a_home_holds_it() {
        let bench = Bench::new("echo run");
        bench.home_with("claude", ".local/share");
        bench.home_with("codex", ".codex");
        bench.home_with("claude", "-x");
        for entry in [
            ".codex",
            "",
            ".",
            "..",
            "../../codex/home",
            ".local/../.local",
            "/",
            &bench.data().join("apps").display().to_string(),
        ] {
            let of = json!({ "what": "entry", "app": "claude", "entry": entry });
            for check in [true, false] {
                let (status, refused) = bench.clean(check, of.clone());
                let told = refused["error"].as_str().unwrap_or_default();
                assert_eq!(status, 409, "{entry}: {refused}");
                assert!(told.contains("is in no home of `claude`"), "{told}");
            }
        }
        assert_eq!(bench.call("cleaning", json!({})).1["run"], Json::Null);
        for (entry, named) in [(".local/share", ".local/share"), ("-x", "./-x")] {
            let of = json!({ "what": "entry", "app": "claude", "entry": entry });
            let (status, begun) = bench.clean(true, of);
            assert_eq!(status, 200, "{begun}");
            let what = format!("sbx app prune claude --drop {named}");
            assert_eq!(bench.cleaned()["run"]["what"], what);
        }
    }

    /// What a session uses is not taken from under it, and can still be looked at.
    #[test]
    fn nothing_is_taken_from_an_app_that_runs() {
        // The apps of this machine are not the test's.
        let _desk = Desk::new();
        let bench = Bench::new("echo run");
        bench.home_with("demo", ".cache");
        bench.home_with("codex", ".cache");
        registered(&bench.data(), Path::new("/work/shop"));
        for what in ["tools", "entry", "home", "app"] {
            let of =
                |app: &str| json!({ "what": what, "app": app, "entry": ".cache", "file": false });
            let (status, refused) = bench.clean(false, of("demo"));
            assert_eq!(status, 409, "{what}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert_eq!(told, "`demo` is running: stop its sessions first");
            if what != "app" {
                assert_eq!(bench.clean(true, of("demo")).0, 200, "{what}");
                bench.cleaned();
            }
            assert_eq!(bench.clean(false, of("codex")).0, 200, "{what}");
            bench.cleaned();
        }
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

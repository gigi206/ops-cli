//! The plugins of this machine and the stores they come from: what is installed, what a store lists,
//! and the verbs of `sbx plugins` run for the person ([`Runs`]).
//!
//! What is there is read from the `--json` of the commands that list it ([`known`]), so whether an
//! entry of a store can be installed, whether it lists another build than the one in place, and
//! whether a plugin changed since it was installed are judged by them.
//!
//! Two verbs are left to the terminal: `store publish`, which signs with a private key, and
//! `store rekey`, which replaces the one thing a store is known by.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

use super::api::{Answer, OnProject, project_dir, shown};
use super::http::Response;
use super::runs::{Asked, Kind, Runs, as_typed};
use super::told::{Form, told_by};
use crate::cli::plugins::{Anchor, Ask, plugin_args};
use crate::diag;

/// What to do, and the project it is done from: its settings name the programs a plugin is given.
#[derive(Deserialize)]
pub(super) struct Act {
    project: String,
    of: What,
}

/// One use of a plugin verb. No `plugin` is each one installed, and no `store` each one configured.
#[derive(Deserialize, Serialize)]
#[serde(tag = "what", rename_all = "kebab-case")]
enum What {
    /// Install the plugin in a directory of this machine.
    Install {
        dir: String,
    },
    /// Install a plugin a store lists.
    Take {
        store: String,
        plugin: String,
    },
    Remove {
        plugin: String,
    },
    Upgrade {
        plugin: Option<String>,
    },
    /// Configure a store trusted by `key`, or by the one it ships when `shipped`, or look at that one
    /// with neither.
    AddStore {
        name: String,
        url: String,
        key: Option<String>,
        shipped: bool,
    },
    UpdateStore {
        store: Option<String>,
    },
    ConfirmKey {
        store: String,
        key: String,
    },
    RemoveStore {
        store: String,
    },
}

impl What {
    /// The verb and what it is given, or why the two ways to trust a store cannot both be meant.
    fn ask(&self) -> Result<Ask<'_>, String> {
        Ok(match self {
            What::Install { dir } => Ask::Install(dir),
            What::Take { store, plugin } => Ask::Take { store, plugin },
            What::Remove { plugin } => Ask::Remove(plugin),
            What::Upgrade { plugin } => Ask::Upgrade(plugin.as_deref()),
            What::AddStore {
                name,
                url,
                key,
                shipped,
            } => Ask::AddStore {
                name,
                url,
                trust: match (key, shipped) {
                    (None, false) => Anchor::None,
                    (None, true) => Anchor::Shipped,
                    (Some(key), false) => Anchor::Key(key),
                    (Some(_), true) => {
                        return Err(
                            "a store is trusted by one key: the one given, or its own".into()
                        );
                    }
                },
            },
            What::UpdateStore { store } => Ask::UpdateStore(store.as_deref()),
            What::ConfirmKey { store, key } => Ask::ConfirmKey { store, key },
            What::RemoveStore { store } => Ask::RemoveStore(store),
        })
    }
}

/// Do what is asked, or say why nothing was run.
pub(super) fn act(runs: &Runs, args: &Act) -> Answer {
    let unfit = |why: String| Response::refusal(422, &diag::visible(&why));
    let project = project_dir(&args.project)?;
    let line = args.of.ask().and_then(plugin_args).map_err(unfit)?;
    let id = runs.run(Asked {
        kind: Kind::Plugins,
        project,
        what: as_typed(&line),
        of: json!(args.of),
        args: line,
        may_stop: false,
    })?;
    Ok(json!({ "id": id }))
}

/// What is installed, what the stores list, and the directory the plugins are in.
pub(super) fn known(data_dir: &Path, exe: &Path, args: &OnProject) -> Answer {
    let project = project_dir(&args.project)?;
    let told = |line: &[&str]| told_in(&project, exe, line);
    Ok(json!({
        "dir": shown(&data_dir.join("plugins")),
        "installed": told(&["plugins", "list", "--json"]),
        "stores": told(&["plugins", "store", "list", "--json"]),
    }))
}

/// A plugin to detail.
#[derive(Deserialize)]
pub(super) struct Detail {
    project: String,
    /// The scheme it resolves, or its name.
    key: String,
}

/// All that an installed plugin declares, and what it may reach.
pub(super) fn detail(exe: &Path, args: &Detail) -> Answer {
    let project = project_dir(&args.project)?;
    if args.key.is_empty() || args.key.starts_with('-') {
        let why = format!("`{}` names no plugin", diag::visible(&args.key));
        return Err(Response::refusal(422, &why));
    }
    Ok(told_in(
        &project,
        exe,
        &["plugins", "info", &args.key, "--json"],
    ))
}

/// What the `sbx` at `exe` tells when it is run with `line` in `project`.
fn told_in(project: &Path, exe: &Path, line: &[&str]) -> Json {
    let mut command = Command::new(exe);
    command.args(line).current_dir(project);
    told_by(command, Form::Document, &AtomicBool::new(false))
        .map_or(Json::Null, |told| told.document())
}

#[cfg(test)]
mod tests {
    use super::super::runs::tests::Bench;
    use super::*;

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    impl Bench {
        fn act(&self, of: Json) -> (u16, Json) {
            self.call("act", json!({ "project": self.project(), "of": of }))
        }

        /// The last use of a plugin verb, once it has ended.
        fn acted(&self) -> Json {
            self.once("acting", &json!({}), |now| {
                now["run"]["came"]["state"] != "under way"
            })
        }
    }

    #[test]
    fn what_is_asked_is_the_verb_a_person_types() {
        let bench = Bench::new("echo \"$0\" \"$@\"; pwd");
        let url = "https://example.org/x";
        for (of, line) in [
            (
                json!({ "what": "install", "dir": "/work/kp" }),
                "plugins install /work/kp".to_string(),
            ),
            (
                json!({ "what": "take", "store": "mine", "plugin": "kp" }),
                "plugins store install mine kp".into(),
            ),
            (
                json!({ "what": "remove", "plugin": "kp" }),
                "plugins rm kp".into(),
            ),
            (
                json!({ "what": "upgrade", "plugin": null }),
                "plugins upgrade".into(),
            ),
            (
                json!({ "what": "upgrade", "plugin": "kp" }),
                "plugins upgrade kp".into(),
            ),
            (
                json!({ "what": "add-store", "name": "mine", "url": url, "key": null, "shipped": false }),
                format!("plugins store add --name mine --url {url}"),
            ),
            (
                json!({ "what": "add-store", "name": "mine", "url": url, "key": null, "shipped": true }),
                format!("plugins store add --name mine --url {url} --trust"),
            ),
            (
                json!({ "what": "add-store", "name": "mine", "url": url, "key": KEY, "shipped": false }),
                format!("plugins store add --name mine --url {url} --key {KEY}"),
            ),
            (
                json!({ "what": "update-store", "store": null }),
                "plugins store update".into(),
            ),
            (
                json!({ "what": "confirm-key", "store": "mine", "key": KEY }),
                format!("plugins store verify mine --key {KEY}"),
            ),
            (
                json!({ "what": "remove-store", "store": "mine" }),
                "plugins store rm mine".into(),
            ),
        ] {
            let (status, begun) = bench.act(of.clone());
            assert_eq!(status, 200, "{of}: {begun}");
            let ended = bench.acted();
            let shop = bench.project();
            assert_eq!(ended["text"], format!("{line}\n{}\n", shop.display()));
            let run = &ended["run"];
            assert_eq!(run["id"], begun["id"]);
            assert_eq!(run["what"], format!("sbx {line}"));
            assert_eq!(run["of"], of);
        }
    }

    #[test]
    fn what_a_verb_could_take_for_something_else_runs_nothing() {
        let bench = Bench::new("echo run");
        let store = |key: Json, shipped: bool| {
            json!({
                "what": "add-store",
                "name": "mine",
                "url": "https://example.org/x",
                "key": key,
                "shipped": shipped,
            })
        };
        for (of, why) in [
            (json!({ "what": "install", "dir": "kp" }), "full path"),
            (json!({ "what": "remove", "plugin": "--all" }), "--all"),
            (
                store(json!("@/etc/hostname"), false),
                "64 hexadecimal characters",
            ),
            (store(json!(KEY), true), "trusted by one key"),
        ] {
            let (status, refused) = bench.act(of.clone());
            assert_eq!(status, 422, "{of}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(told.contains(why), "{of}: {told}");
        }
        assert_eq!(bench.call("acting", json!({})).1["run"], Json::Null);
    }

    /// An install cut short is neither there nor gone.
    #[test]
    fn what_is_begun_goes_to_its_end_and_holds_the_others_back() {
        let bench = Bench::new("while [ ! -e done ]; do sleep 0.05; done");
        let (_, begun) = bench.act(json!({ "what": "remove", "plugin": "kp" }));
        let live = bench.call("live", json!({})).1;
        assert_eq!(
            live["acting"],
            json!({ "what": "sbx plugins rm kp", "ended": false })
        );
        let (status, refused) = bench.call("interrupt", json!({ "id": begun["id"] }));
        assert_eq!(status, 422, "{refused}");
        let (status, _) = bench.act(json!({ "what": "upgrade", "plugin": null }));
        assert_eq!(status, 409);
        std::fs::write(bench.project().join("done"), "").unwrap();
        assert_eq!(bench.acted()["run"]["came"]["code"], 0);
    }

    #[test]
    fn what_is_there_is_what_the_commands_answer() {
        let bench = Bench::new(
            "case \"$1\" in list) echo 'a plugin was left out' >&2; echo '{\"resolvers\": []}';; \
             store) echo 'cannot read the stores' >&2; exit 1;; \
             info) echo \"{\\\"asked\\\": \\\"$2 $3\\\"}\";; esac",
        );
        let on_project = json!({ "project": bench.project() });
        let (status, known) = bench.call("plugins", on_project);
        assert_eq!(status, 200, "{known}");
        assert_eq!(known["dir"], json!(bench.data().join("plugins")));
        assert_eq!(known["installed"]["told"], json!({ "resolvers": [] }));
        assert_eq!(known["installed"]["said"], json!(["a plugin was left out"]));
        assert_eq!(known["stores"]["told"], Json::Null);
        assert_eq!(known["stores"]["unread"], "cannot read the stores");

        let about =
            |key: &str| bench.call("plugin", json!({ "project": bench.project(), "key": key }));
        assert_eq!(about("kp").1["told"], json!({ "asked": "kp --json" }));
        for key in ["", "--json"] {
            assert_eq!(about(key).0, 422, "{key}");
        }
    }
}

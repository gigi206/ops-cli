//! The plugins of this machine and the stores they come from: what is installed, what a store lists,
//! and the verbs of `sbx plugins` run for the person ([`Runs`]).
//!
//! What is there is read from the `--json` of the commands that list it ([`known`]), so whether an
//! entry of a store can be installed, whether it lists another build than the one in place, and
//! whether a plugin changed since it was installed are judged by them.
//!
//! Two verbs decide what a store is known by, and are run as the page showed them and no other way:
//! `store rekey` with the key that was written out, never with the one the store ships, and
//! `store publish` as the revision and with the key file that were looked at ([`ahead`]).

use std::path::Path;
use std::sync::atomic::AtomicBool;

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

use super::api::{Answer, OnProject, project_dir, shown};
use super::http::Response;
use super::runs::{Asked, Kind, Runs, as_typed};
use super::told::{Form, told_by};
use crate::cli::plugins::{Anchor, Ask, plugin_args};
use crate::diag;
use crate::plugins::stores;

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
    /// Replace the key a store is known by with `key`.
    ChangeKey {
        store: String,
        key: String,
    },
    RemoveStore {
        store: String,
    },
    /// Sign the plugins of a directory into a store: the revision `asked` for, or the next, which was
    /// told to be `rev`, with a key that was told to be made or not.
    Publish {
        dir: String,
        key_file: String,
        asked: Option<u64>,
        rev: u64,
        new_key: bool,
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
            What::ChangeKey { store, key } => Ask::ChangeKey { store, key },
            What::RemoveStore { store } => Ask::RemoveStore(store),
            What::Publish {
                dir, key_file, rev, ..
            } => Ask::Publish {
                dir,
                key_file,
                rev: *rev,
            },
        })
    }
}

/// A directory to sign, and the file its key is in.
#[derive(Deserialize)]
pub(super) struct Signing {
    project: String,
    dir: String,
    key_file: String,
    rev: Option<u64>,
}

/// What signing a directory is about to do, and who could read the key where it is.
pub(super) fn ahead(args: &Signing) -> Answer {
    let project = project_dir(&args.project)?;
    let unfit = |why: String| Response::refusal(422, &diag::visible_lines(&why));
    let (dir, key_file) = (Path::new(&args.dir), Path::new(&args.key_file));
    // Refused here as it would be when it is run.
    let ask = Ask::Publish {
        dir: &args.dir,
        key_file: &args.key_file,
        rev: 0,
    };
    plugin_args(ask).map_err(unfit)?;
    let ahead = stores::ahead(dir, key_file, args.rev).map_err(unfit)?;
    // Where it leads when it is a link, and the directory it is made in when there is none yet.
    let kept = key_file.canonicalize();
    let kept = kept.or_else(|_| key_file.parent().unwrap_or(key_file).canonicalize());
    let kept =
        kept.map_err(|e| unfit(format!("cannot keep the key at `{}`: {e}", args.key_file)))?;
    let within = |dir: &Path| dir.canonicalize().is_ok_and(|dir| kept.starts_with(dir));
    Ok(json!({
        "rev": ahead.rev,
        "past": ahead.past,
        "new_key": ahead.new_key,
        "in_dir": within(dir),
        "in_project": within(&project),
    }))
}

/// Do what is asked, or say why nothing was run.
pub(super) fn act(runs: &Runs, args: &Act) -> Answer {
    let unfit = |why: String| Response::refusal(422, &diag::visible(&why));
    let project = project_dir(&args.project)?;
    let line = args.of.ask().and_then(plugin_args).map_err(unfit)?;
    if let What::Publish {
        dir,
        key_file,
        asked,
        rev,
        new_key,
    } = &args.of
    {
        let now = stores::ahead(Path::new(dir), Path::new(key_file), *asked).map_err(unfit)?;
        if (now.rev, now.new_key) != (*rev, *new_key) {
            let why = "the folder or its key is not as it was when this page looked: look again";
            return Err(Response::refusal(409, why));
        }
    }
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
    let told = |line: &[&str], form| told_in(&project, exe, line, form);
    Ok(json!({
        "dir": shown(&data_dir.join("plugins")),
        // The document of what could be read comes with a failure when not all could.
        "installed": told(&["plugins", "list", "--json"], Form::Verdict),
        "stores": told(&["plugins", "store", "list", "--json"], Form::Document),
    }))
}

/// A plugin to detail.
#[derive(Deserialize)]
pub(super) struct Detail {
    project: String,
    /// The store that lists it, for one that is not installed.
    store: Option<String>,
    /// The scheme it resolves, as `<scheme>://`, or its name: the one its store lists it by.
    key: String,
}

/// All that a plugin declares, and what it may reach: of one that is installed, or of one a store
/// lists.
pub(super) fn detail(exe: &Path, args: &Detail) -> Answer {
    let project = project_dir(&args.project)?;
    let named = [
        ("store", args.store.as_deref()),
        ("plugin", Some(args.key.as_str())),
    ];
    for (what, name) in named {
        if let Some(name) = name.filter(|name| name.is_empty() || name.starts_with('-')) {
            let why = format!("`{}` names no {what}", diag::visible(name));
            return Err(Response::refusal(422, &why));
        }
    }
    let line = match &args.store {
        Some(store) => vec!["plugins", "store", "info", store, &args.key, "--json"],
        None => vec!["plugins", "info", &args.key, "--json"],
    };
    Ok(told_in(&project, exe, &line, Form::Document))
}

/// What the `sbx` at `exe` tells, in this `form`, when it is run with `line` in `project`.
fn told_in(project: &Path, exe: &Path, line: &[&str], form: Form) -> Json {
    let mut command = super::sbx_in(exe, project);
    command.args(line);
    told_by(command, form, &AtomicBool::new(false)).map_or(Json::Null, |told| told.document())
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
                json!({ "what": "change-key", "store": "mine", "key": KEY.to_uppercase() }),
                format!("plugins store rekey mine --key {KEY} --yes"),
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
            (
                json!({ "what": "change-key", "store": "mine", "key": "@/etc/hostname" }),
                "64 hexadecimal characters",
            ),
            (
                json!({ "what": "publish", "dir": "x", "key_file": "/k", "asked": null, "rev": 1, "new_key": true }),
                "the directory of a store is named by its full path",
            ),
            (
                json!({ "what": "publish", "dir": "/x", "key_file": "--rev", "asked": null, "rev": 1, "new_key": true }),
                "the signing key is named by its full path",
            ),
        ] {
            let (status, refused) = bench.act(of.clone());
            assert_eq!(status, 422, "{of}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(told.contains(why), "{of}: {told}");
        }
        assert_eq!(bench.call("acting", json!({})).1["run"], Json::Null);
    }

    /// The key is what a store is known by: whether one is made, and the revision it signs, are the
    /// ones that were shown.
    #[test]
    fn a_folder_is_signed_as_it_was_looked_at() {
        let bench = Bench::new("echo \"$0\" \"$@\"");
        let (dir, keys) = (bench.project().join("mine"), bench.data().join("keys"));
        let ahead_at = |key: &Path, rev: Json| {
            let args =
                json!({ "project": bench.project(), "dir": dir, "key_file": key, "rev": rev });
            bench.call("ahead", args)
        };
        let ahead = |key: &Path| ahead_at(key, Json::Null);
        let key = keys.join("store.key");
        let (status, refused) = ahead(&key);
        assert_eq!(status, 422, "{refused}");
        std::fs::create_dir_all(dir.join("plugins")).unwrap();
        let (status, refused) = ahead(&key);
        assert!(
            status == 422
                && refused["error"]
                    .as_str()
                    .unwrap()
                    .contains("cannot keep the key"),
            "{refused}"
        );
        std::fs::create_dir_all(&keys).unwrap();
        let told = |rev: u64, new: bool, dir: bool, project: bool| {
            let told = json!({ "rev": rev, "past": null, "new_key": new, "in_dir": dir,
                "in_project": project });
            (200, told)
        };
        assert_eq!(ahead(&key), told(1, true, false, false));
        assert_eq!(ahead(&dir.join("k")), told(1, true, true, true));
        let beside = bench.project().join("k");
        assert_eq!(ahead(&beside), told(1, true, false, true));
        std::os::unix::fs::symlink(dir.join("plugins"), &beside).unwrap();
        assert_eq!(ahead(&beside), told(1, false, true, true));

        let sign_as = |asked: Json, rev: u64, new_key: bool| {
            json!({ "what": "publish", "dir": dir, "key_file": key, "asked": asked, "rev": rev,
                "new_key": new_key })
        };
        let sign = |rev: u64, new_key: bool| sign_as(Json::Null, rev, new_key);
        std::fs::write(&key, "").unwrap();
        std::fs::write(dir.join("catalogue.toml"), "rev = 4\n").unwrap();
        assert_eq!(ahead(&key), told(5, false, false, false));
        for (rev, new_key) in [(1, true), (5, true), (4, false)] {
            let (status, refused) = bench.act(sign(rev, new_key));
            assert_eq!(status, 409, "{rev} {new_key}: {refused}");
        }
        assert_eq!(bench.call("acting", json!({})).1["run"], Json::Null);
        let line = |rev: u64| {
            let (dir, key) = (dir.display(), key.display());
            format!("plugins store publish {dir} --key {key} --rev {rev}\n")
        };
        assert_eq!(bench.act(sign(5, false)).0, 200);
        assert_eq!(bench.acted()["text"], line(5));

        // One asked for is told what it goes back from, and needs no list that can be read.
        let back = ahead_at(&key, json!(3)).1;
        assert_eq!((&back["rev"], &back["past"]), (&json!(3), &json!(4)));
        assert_eq!(ahead_at(&key, json!(4)).1["past"], Json::Null);
        std::fs::write(dir.join("catalogue.toml"), "rev = ").unwrap();
        assert_eq!(ahead(&key).0, 422);
        assert_eq!(ahead_at(&key, json!(9)).1["rev"], 9);
        assert_eq!(bench.act(sign_as(json!(9), 9, false)).0, 200);
        assert_eq!(bench.acted()["text"], line(9));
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

    /// What could be read is told with the failure that says not all could.
    #[test]
    fn what_is_there_is_what_the_commands_answer() {
        let bench = Bench::new(
            "case \"$1\" in list) echo 'a plugin was left out' >&2; echo '{\"resolvers\": []}'; \
             exit 1;; \
             store) test \"$2\" = info && echo \"{\\\"asked\\\": \\\"$*\\\"}\" && exit; \
             echo 'cannot read the stores' >&2; exit 1;; \
             info) echo \"{\\\"asked\\\": \\\"$*\\\"}\";; esac",
        );
        let on_project = json!({ "project": bench.project() });
        let (status, known) = bench.call("plugins", on_project);
        assert_eq!(status, 200, "{known}");
        assert_eq!(known["dir"], json!(bench.data().join("plugins")));
        assert_eq!(known["installed"]["told"], json!({ "resolvers": [] }));
        assert_eq!(known["installed"]["said"], json!(["a plugin was left out"]));
        assert_eq!(known["stores"]["told"], Json::Null);
        assert_eq!(known["stores"]["unread"], "cannot read the stores");

        let about = |store: Option<&str>, key: &str| {
            let asked = json!({ "project": bench.project(), "store": store, "key": key });
            bench.call("plugin", asked)
        };
        for (store, asked) in [
            (None, "info kp --json"),
            (Some("mine"), "store info mine kp --json"),
        ] {
            assert_eq!(about(store, "kp").1["told"], json!({ "asked": asked }));
        }
        for (store, key) in [
            (None, ""),
            (None, "--json"),
            (Some("mine"), ""),
            (Some("mine"), "--json"),
            (Some(""), "kp"),
            (Some("--json"), "kp"),
        ] {
            assert_eq!(about(store, key).0, 422, "{store:?} {key:?}");
        }
    }
}

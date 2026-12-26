//! The files of a project that usually hold credentials, and the `[fs] deny` entries that close them.
//!
//! The project is looked through for the names in [`SETS`], and each folder that holds some gets an
//! entry of its own: an entry reads one folder, and one that matches nothing is warned about at every
//! launch. What an entry closes is what [`fsmask::expand`] says it does over the settings as they are
//! being edited, which is what a launch would do. Nothing is written: the entries go to the page,
//! which adds the chosen ones to its draft.
//!
//! The project is written by a cage, so it is not trusted to be of a reasonable size or depth: the
//! look goes folder by folder without following links, and stops at [`NAMES_MAX`].

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{self, Answer, Edit, Target};
use super::http::Response;
use crate::config::fspolicy::{FsPolicy, has_wildcard, matches_component, validate_entry};
use crate::config::{self, Resolved, launched};
use crate::diag;
use crate::sandbox::fsmask::{self, Cover, Expanded, MASK_MAX};
use crate::trust::TrustState;

/// The files that are looked for, under the word the page has for each kind of them.
const SETS: [(&str, &[&str]); 3] = [
    ("environment", &[".env", ".env.*", ".envrc"]),
    (
        "keys",
        &[
            "*.pem",
            "*.key",
            "*.p12",
            "*.pfx",
            "*.jks",
            "*.keystore",
            "id_rsa",
            "id_ecdsa",
            "id_ed25519",
        ],
    ),
    (
        "tools",
        &[
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
            "credentials.json",
            "kubeconfig",
            "*.tfvars",
            "*.tfstate",
        ],
    ),
];

/// How a file ends that shows which values to fill in and holds none of them. A sandbox works from
/// it, so no entry offered here closes one.
const TEMPLATES: [&str; 4] = [".example", ".sample", ".template", ".dist"];

/// The folders that are not looked through: git's own, and those that hold what was installed or
/// built, whose certificates and keys are samples that came with it.
const PASSED_OVER: [&str; 9] = [
    ".git",
    ".direnv",
    ".terraform",
    ".tox",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
    "venv",
];

/// How many names are looked at in all.
const NAMES_MAX: usize = 100_000;

/// How many files, or entries, one line of the page names.
const NAMED_MAX: usize = 5;

/// The settings of a project as they are being edited, and the entries a person chose to add.
#[derive(Deserialize)]
pub(super) struct Drafted {
    #[serde(flatten)]
    edit: Edit,
    /// The app whose settings are being edited, or `None` for those of the project itself.
    app: Option<String>,
    #[serde(default)]
    chosen: Vec<String>,
}

impl Drafted {
    /// The project, and what a launch would run under with the draft saved.
    fn launch(&self) -> Result<(PathBuf, Resolved), Response> {
        let unfit = |why: &str| Response::refusal(422, why);
        if !matches!(self.edit.target, Target::Project) {
            return Err(unfit("an entry names a file of one project"));
        }
        let (project, _, text) = api::drafted(&self.edit)?;
        let layers = config::load_as(&project, text.as_bytes(), TrustState::Trusted)
            .map_err(|why| unfit(&format!("the settings do not read: {why}")))?;
        Ok((project, launched(layers, self.app.as_deref())))
    }
}

/// What `policy` closes in `project`, with `more` entries added to it.
fn closed(project: &Path, policy: &Resolved, more: &[String], data: Option<&Path>) -> Expanded {
    let mut fs = policy.fs.clone();
    fs.union(FsPolicy {
        deny: more.to_vec(),
        ..FsPolicy::default()
    });
    fsmask::expand(project, &fs, &policy.binds, data)
}

/// The entries that would close what the project holds of [`SETS`] and the draft leaves open, with
/// the files each one closes. A launch refuses more mounts than it can lay, so those past what it
/// takes with this draft are named apart.
pub(super) fn found(data: Option<&Path>, args: &Drafted) -> Answer {
    let (project, policy) = args.launch()?;
    let root = project.canonicalize().unwrap_or(project);
    let look = Look::through(&root, NAMES_MAX);
    let now = closed(&root, &policy, &[], data);
    if let Some(why) = now.refused {
        let why = format!(
            "no sandbox starts with these settings: {}",
            diag::visible(&why)
        );
        return Err(Response::refusal(409, &why));
    }
    let mut state: BTreeMap<&Path, State> = BTreeMap::new();
    for file in look.found.iter().flat_map(|found| &found.files) {
        state.entry(file).or_insert_with(|| {
            match root.join(file).canonicalize() {
                Ok(at) if matches!(now.covering(&at), Some(Cover::Denied(_))) => State::Closed,
                Ok(at) if at.starts_with(&root) => State::Open,
                // What a link leads to out of the project is not the project's to close.
                _ => State::Elsewhere,
            }
        });
    }
    let already = state.values().filter(|state| **state == State::Closed);
    let already = already.count();
    let open = |found: &&Found| {
        let mut files = found.files.iter();
        files.any(|file| state[file.as_path()] == State::Open)
    };
    let mut offered: Vec<(&str, usize)> = Vec::new();
    let mut unnamed = Vec::new();
    for found in look.found.iter().filter(open) {
        match &found.entry {
            Some(entry) => offered.push((entry, found.files.len())),
            None => unnamed.extend(found.files.iter().map(|file| visible(file))),
        }
    }
    // Those that close the fewest files first, since each file is a mount: one folder full of them
    // would otherwise leave no room for the others.
    offered.sort_by_key(|(_, files)| *files);
    let mut entries: Vec<String> = offered.iter().map(|(entry, _)| entry.to_string()).collect();
    let past = entries.split_off(entries.len().min(MASK_MAX));
    let laid = |many: usize| closed(&root, &policy, &entries[..many], data);
    let mut with = laid(entries.len());
    let mut fit = entries.len();
    if with.refused.is_some() {
        let (mut low, mut high) = (0, entries.len().saturating_sub(1));
        while low < high {
            let middle = (low + high).div_ceil(2);
            if laid(middle).refused.is_none() {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        fit = low;
        with = laid(fit);
    }
    let mut files: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for mask in &with.denied {
        let name = visible(mask.path.strip_prefix(&root).unwrap_or(&mask.path));
        let end = if mask.is_dir { "/" } else { "" };
        let closes = files.entry(&mask.pattern).or_default();
        closes.push(format!("{name}{end}"));
    }
    let mut sets = Vec::new();
    for (set, (kind, _)) in SETS.iter().enumerate() {
        let of = look.found.iter().filter(|found| found.set == set);
        let of = of.filter(open).filter_map(|found| {
            let entry = found.entry.as_ref()?;
            let closes = files.get(entry.as_str())?;
            let mut said = first(closes, "files", "more");
            said["entry"] = json!(entry);
            Some(said)
        });
        let of: Vec<Json> = of.collect();
        if !of.is_empty() {
            sets.push(json!({ "kind": kind, "entries": of }));
        }
    }
    let left: Vec<String> = entries[fit..].iter().chain(&past).cloned().collect();
    Ok(json!({
        "sets": sets,
        "already": already,
        "left": first(&left, "names", "more"),
        "unnamed": first(&unnamed, "names", "more"),
        "unread": look.unread,
        "cut": look.cut,
        "passed_over": PASSED_OVER,
    }))
}

/// The first [`NAMED_MAX`] of `all` as `names`, and how many others there are as `more`.
fn first(all: &[String], names: &str, more: &str) -> Json {
    let named = &all[..all.len().min(NAMED_MAX)];
    json!({ names: named, more: all.len() - named.len() })
}

/// `path` as a page shows it.
fn visible(path: &Path) -> String {
    diag::visible(&path.to_string_lossy())
}

/// Whether a launch still starts with the chosen entries in the draft, and what it would say of them
/// that it does not say already.
pub(super) fn tried(data: Option<&Path>, args: &Drafted) -> Answer {
    let (project, policy) = args.launch()?;
    let chosen: Result<Vec<String>, String> = args
        .chosen
        .iter()
        .map(|entry| validate_entry(entry))
        .collect();
    let chosen = chosen.map_err(|why| Response::refusal(422, &format!("an entry {why}")))?;
    let before = closed(&project, &policy, &[], data);
    let after = closed(&project, &policy, &chosen, data);
    let new = after
        .warnings
        .iter()
        .filter(|said| !before.warnings.contains(said));
    Ok(json!({
        "refused": after.refused.as_deref().map(diag::visible),
        "warnings": new.map(|said| diag::visible(said)).collect::<Vec<_>>(),
    }))
}

/// Where a file that was found stands with the settings of the draft.
#[derive(PartialEq)]
enum State {
    Open,
    Closed,
    /// Out of the project, or nowhere.
    Elsewhere,
}

/// Files of one folder that one entry would close.
struct Found {
    /// The place of its set in [`SETS`].
    set: usize,
    /// `None` for a file whose path no entry can be written for.
    entry: Option<String>,
    /// Relative to the project.
    files: Vec<PathBuf>,
}

/// What a look through a project came upon.
#[derive(Default)]
struct Look {
    found: Vec<Found>,
    /// How many folders could not be read.
    unread: usize,
    /// Whether it stopped before the end.
    cut: bool,
}

impl Look {
    /// Look through `project`, the folders nearest its top first, until `most` names are seen.
    fn through(project: &Path, most: usize) -> Self {
        let mut look = Look::default();
        let mut seen = 0;
        let mut ahead = VecDeque::from([PathBuf::new()]);
        while let Some(folder) = ahead.pop_front() {
            let Ok(listing) = std::fs::read_dir(project.join(&folder)) else {
                look.unread += 1;
                continue;
            };
            let (mut names, mut folders) = (Vec::new(), Vec::new());
            for entry in listing.flatten() {
                seen += 1;
                if seen > most {
                    look.cut = true;
                    break;
                }
                let name = entry.file_name();
                if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    names.push(name);
                } else if !PASSED_OVER.iter().any(|over| name == *over) {
                    folders.push(folder.join(name));
                }
            }
            names.sort();
            folders.sort();
            ahead.extend(folders);
            look.take(&folder, &names);
            if look.cut {
                break;
            }
        }
        look
    }

    /// Take from `names`, the files of `folder`, those that are looked for. A pattern closes at the
    /// next launch the ones added there since, and stands for them all unless it would close a template
    /// with them. None matches a name that is not text.
    fn take(&mut self, folder: &Path, names: &[OsString]) {
        let template = |name: &str| TEMPLATES.iter().any(|end| name.ends_with(end));
        for (set, (_, patterns)) in SETS.iter().enumerate() {
            for pattern in *patterns {
                let mut add = |entry, files| self.found.push(Found { set, entry, files });
                let mut whole = entry_for(&folder.join(pattern));
                let mut held = Vec::new();
                for name in names {
                    let said = name.to_string_lossy();
                    if !matches_component(pattern, &said) {
                        continue;
                    }
                    let file = folder.join(name);
                    if template(&said) {
                        whole = None;
                    } else if name.to_str().is_none() {
                        add(None, vec![file]);
                    } else {
                        held.push(file);
                    }
                }
                if held.is_empty() {
                    continue;
                }
                if whole.is_some() {
                    add(whole, held);
                    continue;
                }
                for file in held {
                    let name = file.file_name().unwrap_or_default().to_string_lossy();
                    let entry = entry_for(&file).filter(|_| !has_wildcard(&name));
                    add(entry, vec![file]);
                }
            }
        }
    }
}

/// The entry that reads as `path`, where one can be written.
fn entry_for(path: &Path) -> Option<String> {
    let path = path.to_str()?;
    validate_entry(path).ok().filter(|entry| entry == path)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use super::super::api::tests::Desk;
    use super::*;

    impl Desk {
        /// Put `files` in the project, each with the folders it is in.
        pub(in crate::web) fn holds(&self, files: &[&str]) {
            for file in files {
                let file = self.project().join(file);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, "x").unwrap();
            }
        }

        /// Ask `call` about the project's config with `text` in it.
        fn drafts(&self, call: &str, app: Option<&str>, text: &str, chosen: &[String]) -> Json {
            let target = json!({ "kind": "project" });
            let base = self.get("document", json!({ "target": target }))["base"].clone();
            let args = json!({
                "target": target, "base": base, "text": text, "app": app, "chosen": chosen,
            });
            self.get(call, args)
        }
    }

    /// Each entry with the files it closes, in one line, under its kind.
    fn told(said: &Json) -> Vec<String> {
        let sets = said["sets"].as_array().unwrap().iter();
        sets.flat_map(|set| {
            let kind = set["kind"].as_str().unwrap();
            let entries = set["entries"].as_array().unwrap().iter();
            entries.map(move |entry| {
                let files = entry["files"].as_array().unwrap().iter();
                let files: Vec<_> = files.map(|file| file.as_str().unwrap()).collect();
                let entry = entry["entry"].as_str().unwrap();
                format!("{kind} {entry}: {}", files.join(" "))
            })
        })
        .collect()
    }

    fn entries(look: &Look) -> Vec<&str> {
        let entries = look.found.iter();
        entries.filter_map(|found| found.entry.as_deref()).collect()
    }

    #[test]
    fn files_that_hold_credentials_are_found_where_they_are() {
        let desk = Desk::new();
        desk.holds(&[
            ".env",
            ".env.local",
            "api/.env.local",
            "api/.env.test",
            "api/.env.example",
            "certs/deep/a.pem",
            "certs/deep/b.pem",
            "infra/main.tf",
            "infra/prod.tfvars",
            ".npmrc",
            "node_modules/tls/test.pem",
            ".direnv/x.key",
            "src/main.rs",
        ]);
        let said = desk.drafts("exposed", None, "", &[]);
        assert_eq!(
            told(&said),
            [
                "environment .env: .env",
                "environment .env.*: .env.local",
                // The one that shows what to fill in stays open.
                "environment api/.env.local: api/.env.local",
                "environment api/.env.test: api/.env.test",
                "keys certs/deep/*.pem: certs/deep/a.pem certs/deep/b.pem",
                "tools .npmrc: .npmrc",
                "tools infra/*.tfvars: infra/prod.tfvars",
            ],
            "{said}"
        );
        assert_eq!((&said["already"], &said["cut"]), (&json!(0), &json!(false)));
        assert_eq!(said["unnamed"], json!({ "names": [], "more": 0 }));
    }

    /// What the settings close already is counted and not offered, whichever layer closes it.
    #[test]
    fn what_is_closed_already_is_not_offered_again() {
        let desk = Desk::new();
        desk.holds(&[
            ".env",
            ".npmrc",
            "secrets/a.key",
            "secrets/b.key",
            "x.pem",
            "y.p12",
        ]);
        desk.write_global("sbx.toml", "[fs]\ndeny = [\"y.p12\"]\n");
        let text = "[fs]\ndeny = [\"secrets/\", \".npmrc\"]\n[app.demo]\ncmd = \"demo\"\n[app.demo.fs]\ndeny = [\"x.pem\"]\n";
        let said = desk.drafts("exposed", None, text, &[]);
        assert_eq!(told(&said), ["environment .env: .env", "keys *.pem: x.pem"]);
        assert_eq!(said["already"], 4, "{said}");
        let said = desk.drafts("exposed", Some("demo"), text, &[]);
        assert_eq!(told(&said), ["environment .env: .env"]);
        assert_eq!(said["already"], 5, "{said}");
    }

    /// A link is taken for what it leads to, and is no way out of the project.
    #[test]
    fn links_are_not_followed_out_of_the_project() {
        let desk = Desk::new();
        desk.holds(&["conf/env", "../outside/a.pem"]);
        let link = |to: &str, at: &str| {
            std::os::unix::fs::symlink(to, desk.project().join(at)).unwrap();
        };
        link("conf/env", ".env");
        link("../outside", "elsewhere");
        link("../outside/a.pem", "out.pem");
        link(".", "again");
        std::fs::create_dir(desk.project().join("f[1]")).unwrap();
        link("../../outside/a.pem", "f[1]/x.pem");
        link("nowhere", "f[1]/y.pem");
        let said = desk.drafts("exposed", None, "", &[]);
        assert_eq!(told(&said), ["environment .env: conf/env"], "{said}");
        assert_eq!(said["unnamed"]["names"], json!([]), "{said}");
        assert_eq!(said["cut"], false);
        // Beside a file of the project, one that is not does not keep a launch from closing it.
        desk.holds(&["k/a.pem"]);
        link("../../outside/a.pem", "k/out.pem");
        link("nowhere", "k/gone.pem");
        let said = desk.drafts("exposed", None, "", &[]);
        assert_eq!(
            told(&said),
            ["environment .env: conf/env", "keys k/*.pem: k/a.pem"],
            "{said}"
        );
        assert_eq!(said["left"]["names"], json!([]));
        let said = desk.drafts("shielded", None, "", &["k/*.pem".into()]);
        assert_eq!(said["refused"], Json::Null, "{said}");
    }

    #[test]
    fn a_file_no_entry_can_name_is_told() {
        let desk = Desk::new();
        desk.holds(&[
            "a[1]/.env",
            "b/.env.[x]",
            "b/.env.example",
            "c/.env.[x]",
            "c/.env.example",
        ]);
        let raw = OsStr::from_bytes(b"d\xff.key");
        std::fs::write(desk.project().join(raw), "x").unwrap();
        // The entry that closes the folder closes the file in it, named or not.
        let text = "[fs]\ndeny = [\"c/\"]\n";
        let said = desk.drafts("exposed", None, text, &[]);
        assert_eq!(told(&said), Vec::<String>::new());
        let names = json!(["d\u{fffd}.key", "a[1]/.env", "b/.env.[x]"]);
        assert_eq!(
            said["unnamed"],
            json!({ "names": names, "more": 0 }),
            "{said}"
        );
        assert_eq!(said["already"], 1);
    }

    /// The folders nearest the top come first, and the page is told that the look stopped.
    #[test]
    fn a_project_too_large_is_looked_through_in_part() {
        let desk = Desk::new();
        desk.holds(&["a/b/c/.env", "z/.env"]);
        let look = Look::through(&desk.project(), 5);
        assert!(look.cut);
        assert_eq!(entries(&look), ["z/.env"]);
        let whole = Look::through(&desk.project(), 6);
        assert!(!whole.cut);
        assert_eq!(entries(&whole), ["z/.env", "a/b/c/.env"]);
    }

    /// Entries that would stop every launch are refused before they reach the draft, and what a launch
    /// would newly say of the others is told.
    #[test]
    fn chosen_entries_are_tried_as_a_launch_would() {
        let desk = Desk::new();
        desk.holds(&[".env"]);
        let text = "[fs]\ndeny = [\"gone\"]\n";
        let said = desk.drafts("shielded", None, text, &[".env".into()]);
        assert_eq!(said, json!({ "refused": null, "warnings": [] }));
        let said = desk.drafts("shielded", None, text, &["other".into()]);
        let warnings = said["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1, "{said}");
        assert!(
            warnings[0]
                .as_str()
                .unwrap()
                .contains("`other` matches nothing")
        );

        let many: Vec<String> = (0..300).map(|n| format!("d{n}/.env")).collect();
        desk.holds(&many.iter().map(String::as_str).collect::<Vec<_>>());
        let said = desk.drafts("shielded", None, text, &many);
        assert!(
            said["refused"].as_str().unwrap().contains("is the ceiling"),
            "{said}"
        );
        // An entry that is not one is refused as the config that would hold it is.
        let args = json!({
            "project": desk.project(), "target": { "kind": "project" }, "text": text,
            "base": desk.get("document", json!({ "target": { "kind": "project" } }))["base"],
            "chosen": ["../out"],
        });
        assert_eq!(desk.call("shielded", args).0, 422);
    }

    /// What is proposed, all of it ticked, starts a sandbox, and what is past that is told. A folder
    /// full of keys costs a mount for each, and does not take the place of the others.
    #[test]
    fn no_more_is_proposed_than_a_launch_takes() {
        let desk = Desk::new();
        let one = |n: u32| format!("d{n}/.env");
        let mut files: Vec<String> = (0..300).map(one).collect();
        files.extend((0..300).map(|n| format!("a/{n}.pem")));
        desk.holds(&files.iter().map(String::as_str).collect::<Vec<_>>());
        let full: Vec<String> = (0..100).map(one).collect();
        for (deny, closes) in [(vec![], 100), (full, 20)] {
            let text = format!("[fs]\ndeny = {deny:?}\n");
            let found = desk.drafts("exposed", None, &text, &[]);
            let told = told(&found);
            assert!(told.len() >= closes, "{}", told.len());
            assert!(!told.iter().any(|line| line.contains("a/*.pem")));
            let more = found["left"]["more"].as_u64().unwrap() as usize;
            assert_eq!(told.len() + NAMED_MAX + more, 301 - deny.len());
            let chosen: Vec<String> = told
                .iter()
                .map(|line| line.rsplit(' ').next().unwrap().to_string())
                .collect();
            let tried = |more: &[String]| {
                let all = [&chosen, more].concat();
                desk.drafts("shielded", None, &text, &all)["refused"].clone()
            };
            assert_eq!(tried(&[]), Json::Null);
            // One more would be too many.
            let next = found["left"]["names"][0].as_str().unwrap().to_string();
            assert!(tried(&[next]).is_string());
        }
    }

    /// An entry of the global config would be about every project.
    #[test]
    fn entries_are_offered_for_a_project_alone() {
        let desk = Desk::new();
        for call in ["exposed", "shielded"] {
            let args = json!({
                "project": desk.project(), "target": { "kind": "global" }, "base": "", "text": "",
            });
            assert_eq!(desk.call(call, args).0, 422, "{call}");
        }
    }
}

//! Bringing apps, bundles and network groups in from files, and giving one out as a file: what the
//! `import` and `export` of `sbx app`, `sbx bundle` and `sbx net groups` do.
//!
//! A browser gives the page what a file holds and not where it was, so what an app needs beside it
//! is told by name, and comes with it when its file is chosen too. Which of the three a file is
//! shows in what it holds, so several are brought in at once.
//!
//! They are all judged before any is written, and each is written over the contents it was shown
//! against. The groups go first and the apps last, so nothing names what is not there yet.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{self, Answer, Found, OnTarget, Target, Write, project_dir};
use super::http::Response;
use crate::cli::bundle::{bundle_groups, grants_of};
use crate::cli::{keep_replaced, link_in_the_way};
use crate::config;
use crate::config::manage::{self, DocumentVerdict};
use crate::diag;

/// The files to bring in.
#[derive(Deserialize)]
pub(super) struct Bring {
    project: String,
    files: Vec<Brought>,
    /// Whether to write them, over what each was shown against.
    write: bool,
}

/// One file, as the browser gave it.
#[derive(Deserialize)]
struct Brought {
    /// What it is to be called here, which the page takes from the name of the file.
    name: String,
    text: String,
    /// The contents it was shown against, as [`Found`] names them.
    base: Option<String>,
}

/// What a file declares. The order is the one they are written in.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    Group,
    Bundle,
    App,
}

impl Shape {
    fn word(self) -> &'static str {
        match self {
            Shape::Group => "group",
            Shape::Bundle => "bundle",
            Shape::App => "app",
        }
    }

    /// What a sentence calls it.
    fn noun(self) -> &'static str {
        match self {
            Shape::Group => "network group",
            Shape::Bundle => "bundle",
            Shape::App => "app",
        }
    }

    fn target(self, name: String) -> Target {
        match self {
            Shape::Group => Target::Group { name },
            Shape::Bundle => Target::Bundle { name },
            Shape::App => Target::App { name },
        }
    }
}

/// A file that reads as what it is.
struct Read {
    shape: Shape,
    /// What it brings, in the words of the command that imports it.
    brings: Vec<String>,
    /// The bundles and the groups it names.
    bundles: Vec<String>,
    groups: Vec<String>,
}

/// Read a file as the one of the three it is, and hold it to what the import of that one asks. An
/// app has a command and a group has entries, which neither of the others can have.
fn read(file: &Brought) -> Result<Read, String> {
    let bytes = file.text.as_bytes();
    let doc = file.text.parse::<toml_edit::DocumentMut>();
    let doc = doc.map_err(|e| e.to_string())?;
    if doc.contains_key("cmd") {
        let app = config::validate_profile(bytes)?;
        return Ok(Read {
            shape: Shape::App,
            brings: app.summary,
            bundles: app.uses,
            groups: app.groups,
        });
    }
    if doc.contains_key("entries") {
        return Ok(Read {
            shape: Shape::Group,
            brings: config::validate_group_file(bytes)?,
            bundles: Vec::new(),
            groups: Vec::new(),
        });
    }
    let bundle = config::validate_bundle(bytes).map_err(|why| {
        format!(
            "it has neither the `cmd` of an app nor the `entries` of a network group, and it is no \
             bundle: {why}"
        )
    })?;
    Ok(Read {
        shape: Shape::Bundle,
        brings: grants_of(&bundle),
        bundles: Vec::new(),
        groups: bundle_groups(&BTreeMap::from([(file.name.clone(), bundle)])),
    })
}

/// A file with a place here, what is there now, and what writing it over that would do.
struct Fit {
    read: Read,
    found: Found,
    verdict: DocumentVerdict,
}

/// Find the place of a file and judge it there, beside the groups that come with it. `alone` is
/// whether no other of its kind has its name.
fn fit(
    project: &Path,
    file: &Brought,
    read: Read,
    alone: bool,
    coming: &BTreeMap<String, Vec<String>>,
) -> Result<Fit, String> {
    if !alone {
        return Err("another of these files has the same name".into());
    }
    let target = read.shape.target(file.name.clone());
    let found = api::find(&target, project).map_err(|e| e.why().unwrap_or_default())?;
    if let Some(why) = link_in_the_way(&found.place.entry, read.shape.noun(), &file.name) {
        return Err(why);
    }
    let at = &found.place.file;
    let verdict = manage::judge_document_beside(at, &found.text, &file.text, coming);
    Ok(Fit {
        read,
        found,
        verdict,
    })
}

/// Say what each file is and what writing it would do, or write them all, or none where one of them
/// cannot be.
pub(super) fn bring(args: &Bring) -> Answer {
    let project = project_dir(&args.project)?;
    let reads: Vec<Result<Read, String>> = args.files.iter().map(read).collect();
    let here = |shape: Shape, had: Vec<String>| -> BTreeSet<String> {
        let brought = args.files.iter().zip(&reads);
        let of = brought.filter(|(_, read)| read.as_ref().is_ok_and(|read| read.shape == shape));
        had.into_iter()
            .chain(of.map(|(file, _)| file.name.clone()))
            .collect()
    };
    let bundles = here(Shape::Bundle, config::bundles().0.into_keys().collect());
    let groups = here(Shape::Group, config::net_groups().0.into_keys().collect());

    let coming = args.files.iter().zip(&reads).filter_map(|(file, read)| {
        let read = read.as_ref().ok()?;
        // What a group brings is its entries.
        (read.shape == Shape::Group).then(|| (file.name.clone(), read.brings.clone()))
    });
    let coming: BTreeMap<String, Vec<String>> = coming.collect();

    let mut names = BTreeSet::new();
    let fits = args.files.iter().zip(reads).map(|(file, read)| {
        let read = read?;
        let alone = names.insert((read.shape, &file.name));
        fit(&project, file, read, alone, &coming)
    });
    let fits: Vec<Result<Fit, String>> = fits.collect();
    if args.write {
        return written(args, fits);
    }
    let told = args.files.iter().zip(fits).map(|(file, fit)| match fit {
        Err(why) => json!({ "unfit": diag::visible_lines(&why) }),
        Ok(Fit {
            read,
            found,
            verdict,
        }) => {
            let absent = |kind: &str, names: &[String], here: &BTreeSet<String>| -> Vec<Json> {
                let absent = names.iter().filter(|name| !here.contains(*name));
                absent
                    .map(|name| json!({ "kind": kind, "name": diag::visible(name) }))
                    .collect()
            };
            let mut missing = absent("bundle", &read.bundles, &bundles);
            missing.extend(absent("group", &read.groups, &groups));
            json!({
                "kind": read.shape.word(),
                "brings": api::visible(&read.brings),
                "missing": missing,
                "base": found.base,
                "replaces": found.read.exists(),
                "outcome": api::outcome_of(&project, &found, &file.text, verdict),
            })
        }
    });
    Ok(json!({ "files": told.collect::<Vec<Json>>() }))
}

/// Write the files, once each is found fit to be and nothing moved since the page was shown what is
/// there. What was written before one that then could not be is named beside it.
fn written(args: &Bring, fits: Vec<Result<Fit, String>>) -> Answer {
    let held = |status: u16, name: &str, why: &str| {
        let name = diag::visible(name);
        let why = format!("nothing was imported: `{name}`: {why}");
        Err(Response::refusal(status, &why))
    };
    let mut order = Vec::new();
    for (file, fit) in args.files.iter().zip(fits) {
        let Fit {
            read,
            found,
            verdict,
        } = match fit {
            Ok(fit) => fit,
            Err(why) => return held(422, &file.name, &why),
        };
        if file.base.as_ref() != Some(&found.base) {
            let why = "what is here changed since this page read it, so look at it again";
            return held(409, &file.name, why);
        }
        if let Some(why) = verdict.brought.first() {
            return held(422, &file.name, why);
        }
        order.push((read.shape, file, found));
    }
    order.sort_by_key(|(shape, ..)| *shape);
    let (mut done, mut stops, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    let mut failed = Json::Null;
    for (shape, file, found) in order {
        // The bytes it was shown against, which are the ones that are written over or nothing is.
        let previous = found.read.exists().then(|| found.read.bytes());
        let previous = previous.filter(|previous| *previous != file.text.as_bytes());
        let mut left = None;
        if let (Some(previous), Some(dir)) = (previous, found.place.entry.parent()) {
            let (kept, done) = keep_replaced(dir, &file.name, previous);
            let kept = diag::visible_path(&kept);
            let noun = shape.noun();
            if let Err(e) = done {
                let why = format!("the {noun} it replaces cannot be kept at {kept}: {e}");
                failed = json!({ "name": diag::visible(&file.name), "why": diag::visible(&why) });
                break;
            }
            let name = diag::visible(&file.name);
            left = Some(format!(
                "the {noun} `{name}` that was here is kept at {kept}"
            ));
        }
        let base = found.base;
        let write = Write {
            project: args.project.clone(),
            target: shape.target(file.name.clone()),
            base,
            text: file.text.clone(),
            trust: false,
        };
        match api::apply(&write) {
            Ok(said) => {
                done.push(json!({ "kind": shape.word(), "name": file.name }));
                notes.extend(left.map(Json::from));
                for (all, new) in [(&mut stops, &said["stops"]), (&mut notes, &said["notes"])] {
                    all.extend(new.as_array().into_iter().flatten().cloned());
                }
            }
            Err(e) => {
                failed = json!({ "name": diag::visible(&file.name), "why": e.why() });
                break;
            }
        }
    }
    Ok(json!({ "written": done, "stops": stops, "notes": notes, "failed": failed }))
}

/// An app, a bundle or a network group as the file that holds it, or for an app the project alone
/// declares, as the one it would have.
pub(super) fn export(args: &OnTarget) -> Answer {
    let project = project_dir(&args.project)?;
    let (name, text, notes) = match &args.target {
        Target::App { name } => {
            let mut warnings = Vec::new();
            let unfit = |why: &str| Response::refusal(422, &diag::visible_lines(why));
            let bytes = config::export_profile(&project, name, &mut warnings)
                .map_err(|why| unfit(&why))?
                .ok_or_else(|| unfit(&config::nothing_to_export(name)))?;
            let text = String::from_utf8(bytes).map_err(|_| unfit("it is not UTF-8 text"))?;
            (name, text, warnings)
        }
        Target::Bundle { name } | Target::Group { name } => {
            let found = api::find(&args.target, &project)?;
            if !found.read.exists() {
                return Err(Response::refusal(422, "it has no file yet: save it first"));
            }
            (name, found.text, Vec::new())
        }
        Target::Project | Target::Global => {
            let why = "only an app, a bundle or a network group is given out as a file";
            return Err(Response::refusal(422, why));
        }
    };
    Ok(json!({ "file": format!("{name}.toml"), "text": text, "notes": api::visible(&notes) }))
}

#[cfg(test)]
mod tests {
    use super::super::api::tests::Desk;
    use super::*;

    const APP: &str = "# Mine.\ncmd = [\"agent\"]\nuse = [\"tools\"]\n\n[network]\n\
                       mode = \"allow\"\ndeny = [\"@hosts\"]\n";
    const BUNDLE: &str = "allow = [\"@hosts\", \"@more\"]\n\n[packages]\njq = \"nix:jq\"\n";
    const GROUP: &str = "entries = [\"a.example.com\"]\n";

    impl Desk {
        /// The answer to the import of these files, each a name and its text, over what is there.
        fn brings(&self, files: &[(&str, &str)], write: bool) -> (u16, Json) {
            let mut files: Vec<Json> = files
                .iter()
                .map(|(name, text)| json!({ "name": name, "text": text }))
                .collect();
            if write {
                let (_, told) = self.call("import", json!({ "files": files, "write": false }));
                for (file, told) in files.iter_mut().zip(told["files"].as_array().unwrap()) {
                    file["base"] = told["base"].clone();
                }
            }
            self.call("import", json!({ "files": files, "write": write }))
        }

        /// What each of the three directories holds, and the one they are in.
        fn library(&self) -> Vec<String> {
            let dirs = ["apps", "bundles", "net-groups", ""].map(|dir| self.config_dir().join(dir));
            let files = dirs.iter().filter_map(|dir| std::fs::read_dir(dir).ok());
            files
                .flatten()
                .map(|file| file.unwrap().path())
                .filter(|file| file.is_file())
                .map(|file| std::fs::read_to_string(file).unwrap())
                .collect()
        }
    }

    /// An app comes in with the bundle and the group it names, whatever the order they were chosen
    /// in, and what none of them brings is told.
    #[test]
    fn an_app_and_what_it_names_come_in_together() {
        let desk = Desk::new();
        let (status, told) = desk.brings(&[("agent", APP)], false);
        assert_eq!(status, 200, "{told}");
        let absent = |kind: &str, name: &str| json!({ "kind": kind, "name": name });
        let file = &told["files"][0];
        assert_eq!(
            (&file["kind"], &file["replaces"]),
            (&json!("app"), &json!(false))
        );
        assert_eq!(
            file["missing"],
            json!([absent("bundle", "tools"), absent("group", "hosts")])
        );
        assert_eq!(file["brings"][0], "command: agent");

        let all = [("agent", APP), ("tools", BUNDLE), ("hosts", GROUP)];
        let (_, told) = desk.brings(&all, false);
        let missing = |at: usize| told["files"][at]["missing"].clone();
        assert_eq!(
            [missing(0), missing(1), missing(2)],
            [json!([]), json!([absent("group", "more")]), json!([])]
        );
        for file in told["files"].as_array().unwrap() {
            assert_eq!(file["outcome"]["refused"], json!([]), "{file}");
        }
        assert_eq!(desk.library(), [""; 0], "a look writes nothing");

        let (status, done) = desk.brings(&all, true);
        assert_eq!(status, 200, "{done}");
        let kinds = done["written"].as_array().unwrap().iter();
        let kinds: Vec<&Json> = kinds.map(|one| &one["kind"]).collect();
        assert_eq!(kinds, ["group", "bundle", "app"]);
        assert_eq!((&done["failed"], &done["stops"]), (&Json::Null, &json!([])));
        let notes = done["notes"].as_array().unwrap();
        assert!(
            notes.len() == 1 && notes[0].as_str().unwrap().contains("`@more`"),
            "{notes:?}"
        );
        // Each is its file as it was given, comments included.
        assert_eq!(desk.library(), [APP, BUNDLE, GROUP]);
    }

    /// One that cannot be written holds the others back.
    #[test]
    fn nothing_is_written_when_one_of_them_cannot_be() {
        let desk = Desk::new();
        for (bad, why) in [
            (
                ("odd", "colour = 1\n"),
                "`colour` is not a field of a bundle",
            ),
            (("odd", "cmd = [\n"), "TOML parse error"),
            (("odd", "cmd = []\n"), "must declare a `cmd`"),
            (("../odd", BUNDLE), "cannot name a file"),
            (("../odd", APP), "cannot name a file"),
            (("--force", "entries = []\n"), "cannot name a file"),
            (("", "entries = []\n"), "cannot name a file"),
            (("hosts", GROUP), "has the same name"),
            (("odd", "cmd = [\"a\"]\nhome_scope = \"moon\"\n"), "moon"),
        ] {
            let files = [("hosts", GROUP), bad];
            let (_, told) = desk.brings(&files, false);
            let file = &told["files"][1];
            let said = format!("{}{}", file["unfit"], file["outcome"]["refused"]);
            assert!(said.contains(why), "{said}");
            let (status, told) = desk.brings(&files, true);
            let said = told["error"].as_str().unwrap();
            assert!(status == 422 && said.contains(why), "{status} {said}");
            assert_eq!(desk.library(), [""; 0], "{why}");
        }
    }

    /// What is replaced is kept beside it, as `sbx app import --force` keeps it, for as long as the
    /// file is there.
    #[test]
    fn what_an_import_replaces_is_kept_beside_it() {
        let desk = Desk::new();
        desk.write_global("net-groups/hosts.toml", GROUP);
        let kept = desk.config_dir().join("net-groups/hosts.toml.replaced");
        let (status, done) = desk.brings(&[("hosts", GROUP)], true);
        assert_eq!(status, 200, "{done}");
        assert_eq!(done["notes"], json!([]));
        assert!(!kept.exists(), "the same bytes leave nothing to keep");

        let other = "entries = [\"b.example.com\"]\n";
        let (_, done) = desk.brings(&[("hosts", other)], true);
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), GROUP);
        let note = done["notes"][0].as_str().unwrap();
        assert!(
            note.starts_with("the network group `hosts` that was here is kept at "),
            "{note}"
        );
        assert!(note.ends_with("/net-groups/hosts.toml.replaced"), "{note}");

        // One that cannot be kept is not replaced.
        std::fs::remove_file(&kept).unwrap();
        std::fs::create_dir(&kept).unwrap();
        let (status, done) = desk.brings(&[("hosts", GROUP)], true);
        assert_eq!(
            (status, &done["written"], &done["notes"]),
            (200, &json!([]), &json!([]))
        );
        let why = done["failed"]["why"].as_str().unwrap();
        assert!(
            why.starts_with("the network group it replaces cannot be kept at "),
            "{why}"
        );
        let file = desk.config_dir().join("net-groups/hosts.toml");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), other);
        std::fs::remove_dir(&kept).unwrap();

        // It goes with the file.
        std::fs::write(&kept, GROUP).unwrap();
        let target = json!({ "kind": "group", "name": "hosts" });
        let base = desk.get("document", json!({ "target": target }))["base"].clone();
        desk.get("remove", json!({ "target": target, "base": base }));
        assert!(!file.exists() && !kept.exists());
    }

    /// Import an app, the bundle it uses and the group it names, which stops at the bundle for a
    /// reason that says `why`: what an app would be given without is written before it.
    fn stops_at_the_bundle(desk: &Desk, why: &str) {
        let all = [("agent", APP), ("tools", BUNDLE), ("hosts", GROUP)];
        let (status, done) = desk.brings(&all, true);
        let written = json!([{ "kind": "group", "name": "hosts" }]);
        assert_eq!((status, &done["written"]), (200, &written), "{done}");
        assert_eq!(done["failed"]["name"], "tools", "{done}");
        assert!(
            done["failed"]["why"].as_str().unwrap().contains(why),
            "{done}"
        );
        let here = |file: &str| desk.config_dir().join(file);
        let group = std::fs::read_to_string(here("net-groups/hosts.toml"));
        assert_eq!(group.unwrap(), GROUP);
        assert!(!here("apps/agent.toml").exists(), "the app was written");
    }

    #[test]
    fn an_import_ends_at_a_file_whose_copy_cannot_be_kept() {
        let desk = Desk::new();
        desk.write_global("bundles/tools.toml", "allow = []\n");
        let here = desk.config_dir().join("bundles/tools.toml");
        std::fs::create_dir(here.with_extension("toml.replaced")).unwrap();
        stops_at_the_bundle(&desk, "the bundle it replaces cannot be kept at ");
        assert_eq!(std::fs::read_to_string(&here).unwrap(), "allow = []\n");
    }

    #[test]
    fn an_import_ends_at_a_file_that_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;
        let desk = Desk::new();
        let dir = desk.config_dir().join("bundles");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o555)).unwrap();
        if std::fs::write(dir.join("probe"), "").is_ok() {
            std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();
            skip_incapable!("skipping: this user writes in a directory that is closed to writes");
            return;
        }
        stops_at_the_bundle(&desk, "bundles/tools.toml");
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();
    }

    /// A file kept elsewhere and linked to is not written from here.
    #[test]
    fn an_import_does_not_replace_a_link() {
        let desk = Desk::new();
        let elsewhere = desk.project().join("hosts.toml");
        std::fs::write(&elsewhere, GROUP).unwrap();
        desk.write_global("net-groups/other.toml", GROUP);
        let link = desk.config_dir().join("net-groups/hosts.toml");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let files = [("hosts", "entries = []\n")];
        let (_, told) = desk.brings(&files, false);
        let why = told["files"][0]["unfit"].as_str().unwrap();
        assert!(why.contains("an import does not replace a link"), "{why}");
        let (status, told) = desk.brings(&files, true);
        assert_eq!(status, 422, "{told}");
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), GROUP);
    }

    /// What is here is replaced only as it was shown.
    #[test]
    fn a_file_takes_the_place_of_the_one_it_was_shown_against() {
        let desk = Desk::new();
        desk.write_global("net-groups/hosts.toml", GROUP);
        let other = "entries = [\"b.example.com\"]\n";
        let (_, told) = desk.brings(&[("hosts", other)], false);
        let file = &told["files"][0];
        assert_eq!(file["replaces"], true);
        assert_eq!(file["outcome"]["diff"].as_array().unwrap().len(), 2);
        let mut files = json!([{ "name": "hosts", "text": other, "base": file["base"] }]);
        desk.write_global("net-groups/hosts.toml", "entries = []\n");
        let bring = |files: &Json| desk.call("import", json!({ "files": files, "write": true }));
        let (status, told) = bring(&files);
        assert_eq!(status, 409, "{told}");
        files[0].as_object_mut().unwrap().remove("base");
        assert_eq!(bring(&files).0, 409);
        assert_eq!(desk.library(), ["entries = []\n"]);
        // One that is refused holds the others back, and nothing is kept of what stays.
        let with_odd = [("hosts", other), ("odd", "cmd = [\n")];
        assert_eq!(desk.brings(&with_odd, true).0, 422);
        assert_eq!(desk.library(), ["entries = []\n"]);
        assert_eq!(desk.brings(&[("hosts", other)], true).0, 200);
        let mut held = desk.library();
        held.sort();
        assert_eq!(
            held,
            [other, "entries = []\n"],
            "it, and the one it replaced"
        );
    }

    /// Each is given out as the file it is, and an app of the project alone as the one it would have.
    #[test]
    fn what_is_given_out_is_its_file() {
        let desk = Desk::new();
        desk.write_global("apps/agent.toml", APP);
        desk.write_global("bundles/tools.toml", BUNDLE);
        desk.write_global("net-groups/hosts.toml", GROUP);
        desk.approved("[app.mine]\ncmd = [\"mine\"]\n\n[app.agent.env]\nA = \"1\"\n");
        let export = |kind: &str, name: &str| {
            desk.call(
                "export",
                json!({ "target": { "kind": kind, "name": name } }),
            )
        };
        for (kind, name, text) in [
            ("app", "agent", APP),
            ("bundle", "tools", BUNDLE),
            ("group", "hosts", GROUP),
            ("app", "mine", "cmd = [\"mine\"]\n"),
        ] {
            let given = json!({ "file": format!("{name}.toml"), "text": text, "notes": [] });
            assert_eq!(export(kind, name), (200, given));
        }
        for (kind, name) in [
            ("app", "none"),
            ("bundle", "none"),
            ("group", "../sbx"),
            ("global", ""),
        ] {
            assert_eq!(export(kind, name).0, 422, "{kind} {name}");
        }
    }
}

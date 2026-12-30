//! What one entry of an `[fs]` list does.
//!
//! `deny` and `readonly` name paths, looked up once as a sandbox starts. `scan` names contents,
//! looked for each time a file is opened. An entry sbx cannot apply stops every launch, since going
//! on without it would leave open what it was written to close.

use serde::Deserialize;
use serde_json::Value as Json;

use super::{fault, row};
use crate::config::fspolicy::{has_wildcard, validate_entry};
use crate::open_policy::validate_pattern;

/// The list an entry stands in.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum List {
    Deny,
    Readonly,
    Scan,
}

/// The entries of one list to describe.
#[derive(Deserialize)]
pub(in crate::web) struct Listed {
    list: List,
    rules: Vec<String>,
}

/// Describe each entry of a list, in the order given.
pub(super) fn describe(args: &Listed) -> Vec<Json> {
    let rules = args.rules.iter();
    rules
        .map(|text| match args.list {
            List::Scan => content(text),
            List::Deny | List::Readonly => path(text, args.list == List::Deny),
        })
        .collect()
}

/// An entry that stops every launch for as long as the file holds it.
fn refused(text: &str, why: &str) -> Json {
    let why = why.trim_end_matches('.');
    let why = format!("{why}. No sandbox starts while the file holds this entry.");
    fault(text, "stops every launch", &why)
}

/// One path: which files it names, and what the sandbox makes of them.
fn path(text: &str, closed: bool) -> Json {
    let entry = match validate_entry(text) {
        Ok(entry) => entry,
        Err(why) => return refused(text, &format!("The entry {why}")),
    };
    let folder_only = entry.ends_with('/');
    let (gist, covers) = covered(&entry);
    let sees = match (closed, folder_only) {
        (true, false) => "a file shows its name and does not open. A folder is empty",
        (true, true) => "the folder is empty",
        (false, _) => "it can be read, and not changed",
    };
    let when = match folder_only {
        true => {
            "looked up when a sandbox starts, so the folder has to be there. What is added to it \
             later is covered too"
        }
        false => {
            "looked up when a sandbox starts. A file added later is not covered, unless its folder \
             is"
        }
    };
    let held = if closed { "closed" } else { "protected" };
    let link = format!(
        "what it leads to is {held}, if that is in the project. Nothing is if it is not, and a \
         session can put another file in the place of the link"
    );
    let facts = [
        ("Covers", covers),
        ("In the sandbox", sees.into()),
        ("When", when.into()),
        ("For a link", link),
    ];
    row(text, &gist, false, &facts)
}

/// The files a path entry names, for its line and in full.
pub(super) fn covered(entry: &str) -> (String, String) {
    let folder_only = entry.ends_with('/');
    let body = entry.trim_end_matches('/');
    let (place, name) = match body.rsplit_once('/') {
        Some((folder, name)) => (format!("in {folder}"), name),
        None => ("at the top of the project".to_string(), body),
    };
    let wild = has_wildcard(name);
    let hidden = match wild && name.starts_with(['*', '?']) {
        true => ", hidden or not",
        false => "",
    };
    let covers = match (wild, folder_only) {
        (false, false) => format!("the file or folder {name}, {place} and nowhere else"),
        (false, true) => {
            format!("the folder {name}, {place} and nowhere else, with everything in it")
        }
        (true, false) => {
            format!("every file or folder whose name matches{hidden}, {place} and nowhere else")
        }
        (true, true) => format!(
            "every folder whose name matches{hidden}, {place} and nowhere else, with everything in \
             it"
        ),
    };
    let gist = match (wild, folder_only) {
        (false, false) => place,
        (false, true) => "a folder and all it holds".into(),
        (true, false) => format!("names that match, {place}"),
        (true, true) => format!("folders that match, {place}"),
    };
    (gist, covers)
}

/// The characters a pattern reads as something else than themselves.
const SPECIAL: &[char] = &[
    '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$',
];

/// One pattern of content.
fn content(text: &str) -> Json {
    if let Err(why) = validate_pattern(text) {
        return refused(text, &format!("Not a pattern sbx can look for: {why}"));
    }
    let (gist, held) = match text.contains(SPECIAL) {
        true => ("a pattern", "a match"),
        false => ("this text", "this text"),
    };
    let facts = [
        ("Covers", format!("every project file that holds {held}")),
        ("In the sandbox", "the file does not open".into()),
        (
            "When",
            "looked for each time a file is opened, so one that takes on such content later closes \
             too. A long file is judged on its start"
                .into(),
        ),
    ];
    row(text, gist, false, &facts)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::super::api::tests::Desk;
    use super::super::tests::fact;
    use super::*;
    use crate::config::fspolicy::FsPolicy;
    use crate::open_policy::{MAX_SCAN_DEFAULT, OpenPolicy};
    use crate::sandbox::fsmask::{Cover, expand};
    use crate::testutil::TmpDir;

    /// One entry, what is said of it, and the paths it covers and leaves.
    struct Case {
        entry: &'static str,
        gist: &'static str,
        covers_fact: &'static str,
        covers: &'static [&'static str],
        leaves: &'static [&'static str],
    }

    /// The files of the project the cases are held to. What is not among them is a file added once
    /// the sandbox runs.
    const FILES: &[&str] = &[
        ".env",
        "a.pem",
        "secrets/key",
        "certs/a.pem",
        "certs/.b.pem",
        "certs/old.pem/inner",
        "sub/.env",
        "sub/secrets/key",
    ];

    const CASES: &[Case] = &[
        Case {
            entry: ".env",
            gist: "at the top of the project",
            covers_fact: "the file or folder .env, at the top of the project and nowhere else",
            covers: &[".env"],
            leaves: &["sub/.env"],
        },
        Case {
            entry: "sub/.env",
            gist: "in sub",
            covers_fact: "the file or folder .env, in sub and nowhere else",
            covers: &["sub/.env"],
            leaves: &[".env"],
        },
        Case {
            entry: "secrets/",
            gist: "a folder and all it holds",
            covers_fact: "the folder secrets, at the top of the project and nowhere else, with \
                          everything in it",
            covers: &["secrets", "secrets/key", "secrets/later"],
            leaves: &["sub/secrets/key"],
        },
        Case {
            entry: "secrets",
            gist: "at the top of the project",
            covers_fact: "the file or folder secrets, at the top of the project and nowhere else",
            covers: &["secrets/key", "secrets/later"],
            leaves: &["sub/secrets/key"],
        },
        Case {
            entry: "certs/*.pem",
            gist: "names that match, in certs",
            covers_fact: "every file or folder whose name matches, hidden or not, in certs and \
                          nowhere else",
            covers: &["certs/a.pem", "certs/.b.pem", "certs/old.pem/later"],
            leaves: &["a.pem", "certs/later.pem"],
        },
        Case {
            entry: "certs/[a-o]*.pem/",
            gist: "folders that match, in certs",
            covers_fact: "every folder whose name matches, in certs and nowhere else, with \
                          everything in it",
            covers: &["certs/old.pem/inner", "certs/old.pem/later"],
            leaves: &["certs/a.pem", "certs/.b.pem"],
        },
    ];

    #[test]
    fn a_file_entry_is_told_by_the_files_it_covers() {
        let desk = Desk::new();
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        for file in FILES {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        for case in CASES {
            for list in ["deny", "readonly"] {
                let at = format!("{list} {}", case.entry);
                let told = &desk.told("files", list, json!({}), &[case.entry])[0];
                assert_eq!(told["gist"], case.gist, "{at}");
                assert_eq!(fact(told, "Covers"), Some(case.covers_fact), "{at}");
                let sees = fact(told, "In the sandbox").unwrap();
                assert_eq!(
                    sees.contains("not changed"),
                    list == "readonly",
                    "{at}: {sees}"
                );
                let mut policy = FsPolicy::default();
                let entries = match list {
                    "deny" => &mut policy.deny,
                    _ => &mut policy.readonly,
                };
                entries.push(validate_entry(case.entry).unwrap());
                let expanded = expand(&root, &policy, &[], None);
                assert_eq!(expanded.refused, None, "{at}");
                for path in case.covers {
                    let cover = expanded.covering(&root.join(path));
                    let held = match list {
                        "deny" => matches!(cover, Some(Cover::Denied(_))),
                        _ => matches!(cover, Some(Cover::ReadOnly(_))),
                    };
                    assert!(held, "{at} covers {path}: {cover:?}");
                }
                for path in case.leaves {
                    let cover = expanded.covering(&root.join(path));
                    assert_eq!(cover, None, "{at} leaves {path}");
                }
            }
        }
    }

    #[test]
    fn an_entry_that_names_a_link_is_told_to_be_about_what_it_leads_to() {
        let desk = Desk::new();
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap().join("shop");
        for file in ["shop/conf/env", "outside"] {
            let file = tmp.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        std::os::unix::fs::symlink("conf/env", root.join(".env")).unwrap();
        std::os::unix::fs::symlink("../outside", root.join(".out")).unwrap();
        for (list, held) in [("deny", "is closed"), ("readonly", "is protected")] {
            let told = &desk.told("files", list, json!({}), &[".env"])[0];
            let said = fact(told, "For a link").unwrap();
            assert!(
                said.starts_with(&format!("what it leads to {held}")),
                "{said}"
            );
            let covers = |entry: &str, path: &str| {
                let mut policy = FsPolicy::default();
                let entries = match list {
                    "deny" => &mut policy.deny,
                    _ => &mut policy.readonly,
                };
                entries.push(validate_entry(entry).unwrap());
                let expanded = expand(&root, &policy, &[], None);
                expanded.covering(&root.join(path)).is_some()
            };
            assert!(covers(".env", "conf/env"), "{list}");
            assert!(!covers(".out", "../outside"), "{list}");
            assert!(!covers(".out", ".out"), "{list}");
        }
    }

    #[test]
    fn a_content_entry_is_told_by_what_it_looks_for() {
        let desk = Desk::new();
        for (pattern, gist, closes, leaves) in [
            ("sk-live_", "this text", "key = sk-live_1", "key = sk-live"),
            ("AKIA[0-9]{4}", "a pattern", "AKIA1234", "AKIA[0-9]{4}"),
            ("a.b", "a pattern", "axb", "ab"),
        ] {
            let told = &desk.told("files", "scan", json!({}), &[pattern])[0];
            assert_eq!(told["gist"], gist, "{pattern}");
            let policy = OpenPolicy::compile(&[pattern.to_string()], MAX_SCAN_DEFAULT);
            let policy = policy.unwrap().unwrap();
            assert!(policy.verdict(closes.as_bytes()).matched(), "{pattern}");
            assert!(!policy.verdict(leaves.as_bytes()).matched(), "{pattern}");
        }
        // A text said to be looked for as it is holds no character that means something else.
        for special in SPECIAL {
            let told = &desk.told("files", "scan", json!({}), &[&format!("a{special}b")])[0];
            assert_ne!(told["gist"], "this text", "{special}");
        }
    }

    #[test]
    fn an_entry_that_stops_a_launch_is_told_why_and_paints_nothing() {
        let desk = Desk::new();
        for (list, entries) in [
            ("deny", ["/etc/passwd", "**/.env", "../x", "a\u{202e}b"]),
            ("readonly", ["", ".", "a*/b", "a\nb"]),
            ("scan", ["", ".*", "(", "a\u{202e}b"]),
        ] {
            for told in desk.told("files", list, json!({}), &entries) {
                assert_eq!(told["gist"], "stops every launch", "{told}");
                let why = told["fault"].as_str().unwrap();
                assert!(why.ends_with("No sandbox starts while the file holds this entry."));
                assert!(!told.to_string().contains(['\u{202e}', '\n']), "{told}");
            }
        }
    }
}

//! The files a session wrote in its project, one line for each, for the person who reads them once
//! it has worked.
//!
//! The changes are those of the `fs` feed, which `sbx fs logs` lists one by one. The files a command
//! of the person's runs later, with no sandbox around it, are told apart ([`LATER`]). A list of names
//! can only say which files to read first: whatever else the person runs in the project counts as
//! much, so the page never says that the others are safe.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value as Json, json};

use super::api::Answer;
use super::journal::{self, Since, Told};
use crate::cli::json_epoch_ms;
use crate::cli::logs::Row;
use crate::diag;
use crate::sandbox::fs_watch::IGNORED_COMPONENTS;

/// The most files one answer names, those that run later first, then the latest ones.
const FILES_MAX: usize = 2000;

/// The files something runs outside the sandbox once the session is over, and what runs them. The
/// guide holds the same list, by the same groups (`concepts/security-model.md`).
///
/// A name is one of a file wherever it is in the project, in any case; `*` stands for the start of
/// one, and a folder, which ends in `/`, for all it holds.
const LATER: &[(&str, &[&str])] = &[
    (
        "your next install or run with npm, pnpm or yarn",
        &[
            "package.json",
            ".npmrc",
            ".pnpmfile.cjs",
            ".pnpmfile.mjs",
            ".yarnrc.yml",
            ".yarn/releases/",
            ".yarn/plugins/",
        ],
    ),
    (
        "the next make, just or task you type",
        &[
            "makefile",
            "gnumakefile",
            "*.mk",
            "justfile",
            ".justfile",
            "*.just",
            "taskfile.yml",
            "taskfile.yaml",
            "taskfile.dist.yml",
            "taskfile.dist.yaml",
        ],
    ),
    (
        "your next commit, push or checkout",
        &[
            ".husky/",
            ".githooks/",
            "lefthook.yml",
            ".lefthook.yml",
            ".pre-commit-config.yaml",
        ],
    ),
    (
        "the CI runner, which holds the secrets of the repository",
        &[
            ".github/workflows/",
            ".github/actions/",
            ".gitlab-ci.yml",
            ".gitea/workflows/",
            ".forgejo/workflows/",
            ".circleci/",
            ".buildkite/",
            ".woodpecker/",
            ".woodpecker.yml",
            ".travis.yml",
            "azure-pipelines.yml",
            "bitbucket-pipelines.yml",
            "jenkinsfile",
        ],
    ),
    (
        "your shell or your editor, as it opens the folder",
        &[
            ".envrc",
            "mise.toml",
            ".mise.toml",
            "mise.local.toml",
            ".mise/config.toml",
            "mise/config.toml",
            ".vscode/",
            "*.code-workspace",
            ".idea/",
            ".zed/",
            ".devcontainer/",
            ".exrc",
            ".nvim.lua",
            ".dir-locals.el",
        ],
    ),
    (
        "your next build or test",
        &[
            "build.rs",
            ".cargo/config.toml",
            "setup.py",
            "pyproject.toml",
            "conftest.py",
            "tox.ini",
            "noxfile.py",
            "cmakelists.txt",
            "build.gradle",
            "build.gradle.kts",
            "rakefile",
            "flake.nix",
            "shell.nix",
        ],
    ),
    (
        "an agent you start there without sbx",
        &[
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude/hooks/",
            ".claude/commands/",
            ".claude/agents/",
            ".claude/skills/",
            "claude.md",
            "agents.md",
            ".mcp.json",
            ".cursor/mcp.json",
            ".cursor/hooks.json",
            ".codex/config.toml",
            ".gemini/settings.json",
        ],
    ),
];

/// The kinds of a change that leave nothing at the path: it was deleted, or moved from there.
const GONE: [&str; 2] = ["remove", "rename"];

/// What runs the file at `path` later, outside the sandbox, when its name tells.
fn runs_later(path: &str) -> Option<&'static str> {
    let path = format!("/{}", path.to_ascii_lowercase());
    let is = |name: &str| match (name.strip_prefix('*'), name.ends_with('/')) {
        (Some(end), _) => path.ends_with(end),
        (None, true) => path.contains(&format!("/{name}")),
        (None, false) => path.ends_with(&format!("/{name}")),
    };
    let found = LATER
        .iter()
        .find(|(_, names)| names.iter().any(|name| is(name)));
    found.map(|(by, _)| *by)
}

/// Whether `row` tells of a folder of `project`, or `None` where nothing tells. What is written is a
/// file. What is created may be either, and a file can take the place a folder had, so the disk is
/// asked. The way there is walked with every link refused: the tree is the cage's, and a link in it
/// leads anywhere.
fn is_folder(project: Option<&Path>, row: &Row) -> Option<bool> {
    match row.token.as_str() {
        "write" => Some(false),
        "create" => crate::sandbox::is_dir_beneath(project?, Path::new(&row.subject)).ok(),
        _ => None,
    }
}

/// The files `rows` name, each with the last of its changes: those that run later first, then the
/// latest, at most [`FILES_MAX`]; and whether some are left out. A folder of `project` is among
/// them, and told as one.
fn files(rows: &[Row], project: Option<&Path>) -> (Vec<Json>, bool) {
    let mut last: BTreeMap<&str, &Row> = BTreeMap::new();
    for row in rows {
        let held = last.entry(&row.subject).or_insert(row);
        if row.at_epoch_ms >= held.at_epoch_ms {
            *held = row;
        }
    }
    let mut files: Vec<_> = last
        .into_iter()
        .map(|(path, row)| {
            let gone = GONE.contains(&row.token.as_str());
            (runs_later(path).filter(|_| !gone), path, row)
        })
        .collect();
    files.sort_by_key(|(by, _, row)| (by.is_none(), std::cmp::Reverse(row.at_epoch_ms)));
    let more = files.len() > FILES_MAX;
    files.truncate(FILES_MAX);
    let told = files.into_iter().map(|(by, path, row)| {
        json!({
            "path": diag::visible(path),
            "change": row.token,
            "gone": GONE.contains(&row.token.as_str()),
            "folder": is_folder(project, row),
            "at": json_epoch_ms(row.at_epoch_ms),
            "later": by,
        })
    });
    (told.collect(), more)
}

/// The files a session wrote past what the page has, and what the list does not hold.
pub(super) fn written(data_dir: &Path, args: &Since) -> Answer {
    let Told {
        ended,
        session,
        project,
        feeds,
        rows,
        missed,
    } = journal::read(data_dir, args, |feed| feed.name == "fs")?;
    let (files, more) = files(&rows, project.as_deref());
    Ok(json!({
        "ended": ended,
        "session": session,
        "feed": feeds.into_iter().next(),
        "files": files,
        "most": FILES_MAX,
        "more": more,
        "missed": missed,
        "unwatched": IGNORED_COMPONENTS,
    }))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::finished::tests::Was;
    use super::super::live::tests::{Machine, bound};
    use super::*;
    use crate::sandbox::fs_control::{self, FsKind, FsRing};
    use std::path::PathBuf;
    use std::sync::Arc;

    /// Have the session `pid` tell the files it writes, of which it holds the latest four.
    pub(in crate::web) fn writes(data_dir: &Path, pid: u32) -> Arc<FsRing> {
        let ring = Arc::new(FsRing::new(4));
        let socket = fs_control::fs_control_socket(data_dir, pid);
        let (listener, served) = (bound(&socket), ring.clone());
        std::thread::spawn(move || fs_control::serve(listener, served));
        ring
    }

    fn row(at: u128, token: &str, path: &str) -> Row {
        Row {
            at_epoch_ms: at,
            feed: "fs",
            token: token.into(),
            subject: path.into(),
            about: None,
        }
    }

    /// Each file listed, with whether something runs it later.
    fn told(files: &Json) -> Vec<(&str, bool)> {
        let files = files.as_array().unwrap().iter();
        files
            .map(|file| (file["path"].as_str().unwrap(), !file["later"].is_null()))
            .collect()
    }

    #[test]
    fn a_file_that_runs_later_is_told_by_its_name_wherever_it_is() {
        for path in [
            "package.json",
            "web/package.json",
            "Makefile",
            "rules/common.mk",
            ".github/workflows/ci.yml",
            "sub/.github/actions/build/action.yml",
            ".husky/pre-commit",
            ".vscode/tasks.json",
            "shop.code-workspace",
            ".claude/settings.local.json",
            ".claude/commands/ship.md",
            ".claude/agents/reviewer.md",
            ".claude/skills/release/SKILL.md",
            "CLAUDE.md",
            "sub/AGENTS.md",
            ".npmrc",
            ".yarn/releases/yarn-4.5.0.cjs",
            ".yarn/plugins/audit.cjs",
            ".mise/config.toml",
            ".config/mise/config.toml",
            "crates/a/build.rs",
            "pyproject.toml",
            "tox.ini",
            "noxfile.py",
            "flake.nix",
            "nix/shell.nix",
        ] {
            assert!(runs_later(path).is_some(), "{path}");
        }
        for path in [
            "src/main.rs",
            "my-package.json",
            "package.json.md",
            "Makefile/notes",
            ".github/workflows",
            ".github/ISSUE_TEMPLATE/bug.md",
            "vscode/tasks.json",
            "src/build.rs.bak",
            ".claude/projects/notes.md",
            ".claude/worktrees/fix/src/main.rs",
            "CLAUDE.md.bak",
            ".yarn/cache/left-pad.zip",
            "premise/config.toml",
            "flake.lock",
        ] {
            assert_eq!(runs_later(path), None, "{path}");
        }
    }

    /// The names are compared in lower case, and a rooted or an empty one would match nothing or all.
    #[test]
    fn the_names_are_written_as_they_are_compared() {
        for name in LATER.iter().flat_map(|(_, names)| *names) {
            assert_eq!(**name, name.to_ascii_lowercase());
            let bare = name.trim_start_matches('*').trim_end_matches('/');
            assert!(!bare.is_empty() && !bare.contains('*'), "{name}");
            assert!(!name.starts_with('/'), "{name}");
        }
    }

    /// The table of the guide and the list the page goes by are of the same kinds of files: each row
    /// names files of one group, and each group has a row that says the same of what runs them. The
    /// hooks git keeps in `.git` are the one row no file can be listed for, since nothing tells of
    /// what is written there.
    #[test]
    fn the_guide_names_the_same_kinds_of_files() {
        /// What the table quotes that is no file: two scripts of a manifest, and two settings.
        const NO_FILE: [&str; 4] = ["postinstall", "prepare", "script-shell", "yarnPath"];
        let page = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("docs-site/docs/guide/concepts/security-model.md");
        let page = std::fs::read_to_string(page).unwrap();
        let (_, table) = page
            .split_once("| What the agent can write | What runs it, outside the cage |\n")
            .expect("the guide keeps its table");
        let rows = table
            .lines()
            .skip(1)
            .take_while(|line| line.starts_with('|'));
        let mut told: Vec<&str> = Vec::new();
        for row in rows {
            let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
            let names: Vec<&str> = cells[0].split('`').skip(1).step_by(2).collect();
            if names.iter().any(|name| name.starts_with(".git/")) {
                continue;
            }
            let of = |name: &&str| {
                let file = if name.ends_with('/') {
                    format!("{name}x")
                } else {
                    name.to_string()
                };
                runs_later(&file).unwrap_or_else(|| panic!("{name}, of the guide, is not listed"))
            };
            let files = names.iter().filter(|name| !NO_FILE.contains(name));
            let by: Vec<_> = files.map(of).collect();
            assert!(!by.is_empty(), "this row names no file: {row}");
            assert!(by.iter().all(|one| *one == by[0]), "{row}: {by:?}");
            assert_eq!(cells[1].replace('`', ""), by[0], "{row}");
            told.push(by[0]);
        }
        let groups: Vec<&str> = LATER.iter().map(|(by, _)| *by).collect();
        assert_eq!(told, groups);
    }

    #[test]
    fn a_file_is_listed_once_by_the_last_of_its_changes() {
        let (files, more) = files(
            &[
                row(1, "create", "src/a.rs"),
                row(2, "write", "src/a.rs"),
                row(3, "write", "Makefile"),
                row(4, "write", "src/b.rs"),
                row(5, "write", "package.json"),
                row(6, "remove", "package.json"),
                row(7, "create", "x\u{202e}y"),
            ],
            None,
        );
        let files = Json::from(files);
        // What was deleted runs nothing.
        let listed = [
            ("Makefile", true),
            ("x\\u{202e}y", false),
            ("package.json", false),
            ("src/b.rs", false),
            ("src/a.rs", false),
        ];
        assert_eq!(told(&files), listed);
        assert_eq!(files[0]["later"], "the next make, just or task you type");
        assert_eq!(
            (&files[2]["change"], &files[2]["gone"]),
            (&json!("remove"), &json!(true))
        );
        assert_eq!(
            (&files[4]["change"], &files[4]["at"]),
            (&json!("write"), &json!(2))
        );
        assert!(!more);
    }

    /// What stands at a path is what tells a folder: a file that took the place of one is a file,
    /// and so is a link to one. Where nothing stands there any more, or the way is not one to walk,
    /// nothing is told.
    #[test]
    fn a_folder_is_told_from_a_file_that_took_its_place() {
        let project = crate::testutil::TmpDir::new();
        std::fs::create_dir_all(project.path().join("src/deep")).unwrap();
        std::fs::write(project.path().join("Makefile"), "").unwrap();
        std::os::unix::fs::symlink("src", project.path().join("link")).unwrap();
        let here = Some(project.path());
        for (project, kind, path, folder) in [
            (here, "create", "src", Some(true)),
            (here, "create", "src/deep", Some(true)),
            (here, "create", "Makefile", Some(false)),
            (here, "create", "link", Some(false)),
            (here, "create", "link/deep", None),
            (here, "create", "../src", None),
            (here, "create", "/", None),
            (here, "create", "/tmp", None),
            (here, "create", "", None),
            (here, "create", "left", None),
            (here, "remove", "src", None),
            (here, "rename", "src", None),
            (here, "write", "left", Some(false)),
            (None, "create", "src", None),
            (None, "write", "Makefile", Some(false)),
        ] {
            let (files, _) = files(&[row(1, kind, path)], project);
            assert_eq!(files[0]["folder"], json!(folder), "{kind} {path}");
        }
    }

    #[test]
    fn a_long_list_keeps_what_runs_later_and_says_it_is_cut() {
        let mut rows = vec![row(0, "write", "Makefile")];
        rows.extend((1..=FILES_MAX as u128).map(|at| row(at, "write", &format!("f{at}"))));
        let (files, more) = files(&rows, None);
        assert_eq!((files.len(), more), (FILES_MAX, true));
        assert_eq!(files[0]["path"], "Makefile");
        assert_eq!(files[FILES_MAX - 1]["path"], "f2");
    }

    #[test]
    fn a_session_is_read_past_what_the_page_has_and_says_what_it_missed() {
        let project = crate::testutil::TmpDir::new();
        std::fs::create_dir(project.path().join("src")).unwrap();
        let machine = Machine::on(project.path());
        let about = |machine: &Machine, after: Json| {
            let session = machine.get("live", json!({}))["sessions"][0].clone();
            json!({ "pid": session["pid"], "start": session["start"], "after": after })
        };
        let none = machine.get("written", about(&machine, json!({})));
        assert_eq!(none["feed"]["state"], "absent");
        assert!(none["feed"]["why"].as_str().unwrap().contains("--observe"));

        let ring = writes(machine.data.path(), std::process::id());
        ring.push(FsKind::Create, "src");
        ring.push(FsKind::Write, "Makefile");
        machine.execs.push(1, "make");
        let first = machine.get("written", about(&machine, json!({})));
        assert_eq!(told(&first["files"]), [("Makefile", true), ("src", false)]);
        assert_eq!(first["files"][1]["folder"], true);
        assert_eq!(
            (&first["ended"], &first["missed"]),
            (&json!(false), &json!(0))
        );
        assert_eq!(first["unwatched"], json!(IGNORED_COMPONENTS));

        for n in 0..6 {
            ring.push(FsKind::Create, &format!("f{n}"));
        }
        let after = json!({ "fs": first["feed"]["cursor"] });
        let next = machine.get("written", about(&machine, after));
        assert_eq!(next["files"].as_array().unwrap().len(), 4, "{next}");
        assert_eq!(next["missed"], 2);
        assert_eq!(next["feed"]["gaps"], json!([]));

        // What it could not see is told at every read, whatever went by since.
        ring.gap("the watch stopped");
        for after in [json!({}), json!({ "fs": next["feed"]["cursor"] })] {
            let told = machine.get("written", about(&machine, after));
            assert_eq!(
                told["feed"]["gaps"][0]["said"], "the watch stopped",
                "{told}"
            );
        }
    }

    #[test]
    fn a_session_that_ended_is_read_from_the_record_it_left() {
        let machine = Machine::new();
        let project = crate::testutil::TmpDir::new();
        let here = project.path().canonicalize().unwrap();
        let was = Was {
            project: &here,
            app: Some("agent"),
            pid: std::process::id(),
            ticks: 1,
        };
        let record = was.record(fs_control::fs_control_dir(machine.data.path()));
        let ring = FsRing::new(4).with_record(Some(record));
        for path in ["a", "b", "c", ".envrc", "d"] {
            ring.push(FsKind::Write, path);
        }
        std::fs::create_dir(here.join("src")).unwrap();
        ring.push(FsKind::Create, "src");
        ring.gap("the watch stopped");
        was.execs(machine.data.path()).push(1, "sh");
        let ask = |after: Json| {
            let args = json!({ "pid": was.pid, "start": "1", "project": here, "after": after });
            machine.get("written", args)
        };
        let whole = ask(json!({}));
        assert_eq!(
            (&whole["ended"], &whole["feed"]["cut"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(whole["session"]["name"], "sbx-agent");
        assert_eq!(whole["feed"]["gaps"][0]["said"], "the watch stopped");
        // The record holds more than the session did.
        assert_eq!(whole["files"].as_array().unwrap().len(), 6);
        assert_eq!(whole["files"][0]["path"], ".envrc");
        let folders = whole["files"].as_array().unwrap().iter();
        assert_eq!(folders.filter(|file| file["folder"] == true).count(), 1);
        // A page that was reading it is told that it ended, and what it left.
        let more = ask(json!({ "fs": 2 }));
        assert_eq!((&more["feed"], &more["files"]), (&Json::Null, &json!([])));
        assert_eq!(more["session"]["did"], true);
    }
}

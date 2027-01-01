//! Tests that the two runs claiming to exercise the cage name every suite that needs one.
//!
//! `cargo test` counts a test that returns early as **passed**, so a suite whose prerequisites are
//! absent reports green over work it never did. Two runs exist to answer that — `mise run test-cage`
//! locally and the `Cage` workflow on a runner given the prerequisites — and both name their suites
//! in a written-out list rather than globbing the directory. That choice is deliberate and stated in
//! both files: a new suite should be a deliberate addition, not a silent inclusion.
//!
//! What the choice does not do by itself is notice an **omission**. The lists are hand-kept in two
//! places, and a comment asking that they be held in step does not stop a suite added after them
//! from being left out of both, silently.
//!
//! So the list stays written out, and this is what makes forgetting it impossible. The addition is
//! still deliberate; only the silence is gone.

use crate::testutil::{files_under, read_listed};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The repository root, so a test reads the same files a reader would open.
fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The suites that carry a host-capability skip: the population both runs mean to name.
///
/// A host-capability skip, and not an off-host one — the distinction is the whole rule. The first
/// says *this host* lacks userns, bwrap, nix or systemd, exactly what these runs provide, so a
/// suite carrying one belongs in them. The second says something outside the host is unavailable (a
/// cache, a registry, the network), which no runner setting makes dependable and which therefore
/// says nothing about whether the cage was exercised.
///
/// The host kind is written two ways and both are read here. `skip_incapable!` is the macro itself;
/// `probe_or_skip!` is the gate the integration suites write around it, which runs a launch that
/// does nothing and reports that launch's own refusal through `skip_incapable!` when it fails. A
/// launch that failed on a download goes to `skip_unreachable!` instead, but every other refusal
/// is still the host's. A suite that adopted the gate did not stop needing a cage, and a scan
/// reading only the inner spelling would drop four suites and then report the omission against the
/// runs rather than against itself.
///
/// **The distinction selects nothing different in the current tree.** Every suite that carries an
/// off-host skip (`skip_unreachable!`, `need_reachable!`) carries host-capability skips besides, so
/// relaxing this predicate to any skip at all selects the same suites and a mutation doing so
/// survives. The rule is still the right one — it is the one both runs state — and it starts to
/// bite once a suite carries only the off-host kind. Until then this test cannot tell the two
/// apart, and a reader should not assume it can.
fn suites_carrying_a_cage_skip() -> BTreeSet<String> {
    let dir = root().join("tests");
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).expect("the integration test directory is readable") {
        let path: PathBuf = entry.expect("a readable directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("an integration suite is readable");
        if (text.contains("skip_incapable!") || text.contains("probe_or_skip!"))
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            out.insert(stem.to_string());
        }
    }
    assert!(
        out.len() > 5,
        "the scan found only {} suite(s) carrying a cage skip, so it has stopped matching the \
         source's shape and this test would pass vacuously",
        out.len()
    );
    out
}

/// The suites a run spells out, read from its single `for suite in … ; do` line.
///
/// Both files write that loop the same way, so one reader serves both. A file that stops carrying
/// the line fails here rather than returning an empty set that would agree with nothing.
fn named_suites(relative: &str) -> BTreeSet<String> {
    let path = root().join(relative);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{relative} is readable: {e}"));
    let mut found: Option<BTreeSet<String>> = None;
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("for suite in ") else {
            continue;
        };
        // The names end at the `;` before `do`, or with the line when the loop is written without one.
        let names = rest.split_once(';').map_or(rest, |(names, _)| names);
        let set: BTreeSet<String> = names.split_whitespace().map(str::to_string).collect();
        assert!(
            found.is_none(),
            "{relative} carries more than one `for suite in` line, so this reader cannot tell \
             which one runs the suites"
        );
        found = Some(set);
    }
    found.unwrap_or_else(|| {
        panic!("{relative} carries no `for suite in … ; do` line — the reader has gone stale")
    })
}

/// Every fully qualified test path a CI file names, as the file that names it and the path.
///
/// Read from `.github/` and `mise.toml` together because a filter and the prose describing it have
/// drifted apart before, and a reader looking for one finds the other.
fn test_paths_named_by_ci() -> Vec<(String, String)> {
    let mut files = files_under(&root().join(".github"), &["yml", "yaml"]);
    files.push(root().join("mise.toml"));

    let mut found = Vec::new();
    for file in files {
        let Some(text) = read_listed(&file) else {
            continue;
        };
        let name = file
            .strip_prefix(root())
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        for token in test_paths_in(&text) {
            found.push((name.clone(), token.to_string()));
        }
    }
    found
}

/// The test paths written in `text`: each path that goes through a test module ([`holds_tests`])
/// and on to a name.
fn test_paths_in(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
        .filter(|token| {
            let mut segments: Vec<&str> = token.split("::").collect();
            let leaf = segments.pop();
            leaf.is_some_and(|leaf| !leaf.is_empty()) && segments.into_iter().any(holds_tests)
        })
        .collect()
}

/// Whether a module of this name holds tests: `tests`, or a name that says which ones, such as
/// `smoke_tests`.
fn holds_tests(segment: &str) -> bool {
    segment == "tests" || segment.ends_with("_tests")
}

/// A filter names a test through the module that holds it, whichever name that module has.
#[test]
fn a_test_path_is_read_through_any_test_module() {
    let text =
        "run: cargo test -- --skip a::tests::b\nt=c::smoke_tests::d # not a::b, nor e::tests";
    assert_eq!(test_paths_in(text), ["a::tests::b", "c::smoke_tests::d"]);
}

/// A CI filter that names a test which does not exist silences nothing, and says so to no one.
///
/// `cargo test -- --skip <path>` treats a path matching no test as satisfied, so a filter keeps
/// reading as though it still excludes something while the run it guards has quietly changed. That
/// is not hypothetical here: the systemd dollar test was renamed in 358bd4b, five places were
/// realigned in c0136ad, and the composite build action kept the old name because it had been
/// written days earlier and nobody was looking at it. The filter had stopped excluding anything,
/// and the only reason nothing broke is that the test also refuses itself on a host without a user
/// session, which is a second mechanism doing the first one's job by accident.
///
/// **The limit.** This reads fully qualified paths, which is what a live filter is written as. A
/// bare function name in prose is not matched, because an unqualified identifier cannot be told
/// from any other snake_case word without guessing, and a guard that guesses reports drift where
/// there is none.
///
/// The **module** half is checked too, not only the leaf. A filter names a path, and `--skip` reads
/// the whole of it: a test that keeps its name and moves to another module leaves the filter
/// excluding nothing, which is the same silence this guard exists for. The module a source file
/// declares is derived from its path under `src/` — the crate is a binary, so that path *is* the
/// module path — and the segment of a test module ([`holds_tests`]) is dropped from both sides
/// before the comparison, from the filter because a test module's own nesting is not visible from
/// the file tree, and from the declared path because a module written as `<name>/tests.rs` spells
/// that segment in the tree.
#[test]
fn every_test_a_ci_file_names_exists() {
    // Every test a source declares, with the module its file spells. `mod.rs` names the directory
    // it sits in; any other file names itself.
    let mut declared: Vec<(String, String)> = Vec::new();
    for (path, text) in walk_sources_with_paths() {
        let module = module_path_of(&path);
        declared.extend(
            declared_tests(&text)
                .into_iter()
                .map(|name| (module.clone(), name.to_string())),
        );
    }

    let mut missing = Vec::new();
    for (file, path) in test_paths_named_by_ci() {
        let leaf = path.rsplit("::").next().unwrap_or_default();
        // The filter's module half: everything before the leaf, without the test modules.
        let named: Vec<&str> = path
            .split("::")
            .take(path.split("::").count().saturating_sub(1))
            .filter(|seg| !holds_tests(seg))
            .collect();
        let hit = declared.iter().any(|(module, name)| {
            name == leaf && {
                let have: Vec<&str> = module
                    .split("::")
                    .filter(|s| !s.is_empty() && !holds_tests(s))
                    .collect();
                // The filter may name the module from any depth (`cgroup::tests::x` and
                // `sandbox::cgroup::tests::x` both reach it), so a suffix match is the question.
                named.is_empty() || have.ends_with(&named[..])
            }
        });
        if !hit {
            let where_it_is: Vec<String> = declared
                .iter()
                .filter(|(_, name)| name == leaf)
                .map(|(module, name)| match module.ends_with("tests") {
                    true => format!("{module}::{name}"),
                    false => format!("{module}::tests::{name}"),
                })
                .collect();
            missing.push(match where_it_is.as_slice() {
                [] => format!("  {file} names `{path}`, and no test is called `{leaf}`"),
                found => format!(
                    "  {file} names `{path}`, but that test is at {}",
                    found.join(", ")
                ),
            });
        }
    }
    assert!(
        missing.is_empty(),
        "a CI file filters on a test that does not exist, so the filter excludes nothing:\n{}",
        missing.join("\n")
    );
}

/// The names of the tests `text` declares: each `fn` a `#[test]` line stands over, past the other
/// attributes, comments and blank lines between them. A filter that names a function no attribute
/// makes a test excludes nothing, so a helper of that name answers nothing here, and neither does
/// `fn ` met in a comment or in a string on one line. A `proptest!` block writes its `#[test]` the
/// same way. The scan reads lines, not tokens: a string spanning lines, one reading `#[test]` and a
/// later one `fn x(`, would declare `x`.
fn declared_tests(text: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut marked = false;
    for line in text.lines() {
        let code = line.trim();
        if code == "#[test]" {
            marked = true;
        } else if code.is_empty() || code.starts_with("#[") || code.starts_with("//") {
            continue;
        } else {
            if marked && let Some(name) = declared_fn(code) {
                names.push(name);
            }
            marked = false;
        }
    }
    names
}

/// The name of the function `code`, one line of source, declares, past its visibility and its
/// qualifiers; `None` when the line declares none.
fn declared_fn(code: &str) -> Option<&str> {
    // A restricted visibility first, whole: `pub(in crate::x)` holds a space of its own.
    let mut rest = match code.strip_prefix("pub(") {
        Some(scope) => scope.split_once(')')?.1.trim_start(),
        None => code,
    };
    loop {
        rest = match rest.split_once(' ') {
            Some((word, after))
                if word.starts_with("pub")
                    || ["const", "async", "unsafe", "extern", "\"C\""].contains(&word) =>
            {
                after
            }
            _ => break,
        };
    }
    let rest = rest.strip_prefix("fn ")?;
    let end = rest.find(['(', '<'])?;
    Some(&rest[..end])
}

/// Only a function a `#[test]` line stands over is a test the filters can name, whatever lies
/// between the two, and `fn ` in a comment or a string declares nothing.
#[test]
fn only_a_function_a_test_attribute_stands_over_is_a_test() {
    // One line of source per line of text, so that this module's own scan reads no test in it.
    let text = [
        "/// Calls `fn ghost()`.",
        "fn helper() {}",
        "const S: &str = \"fn quoted() {}\";",
        "#[test]",
        "fn plain() {}",
        "",
        "#[test]",
        "#[ignore = \"run by hand\"]",
        "/// A measurement.",
        "pub(crate) async fn qualified<T>() {}",
        "    #[test]",
        "    fn in_a_block(a in 0u8..) {}",
        "#[test]",
        "pub(in crate::sandbox) unsafe fn scoped() {}",
        "// fn other(",
    ]
    .join("\n");
    assert_eq!(
        declared_tests(&text),
        ["plain", "qualified", "in_a_block", "scoped"]
    );
}

/// The module path a source file spells, as a filter would write it: its path under `src/` with
/// the extension dropped, `mod.rs` naming the directory it sits in, and separators as `::`. A file
/// under `tests/` is its own integration crate and has no module path, so it answers empty and any
/// filter naming it matches on the leaf alone.
fn module_path_of(path: &Path) -> String {
    let Ok(rel) = path.strip_prefix(root().join("src")) else {
        return String::new();
    };
    let mut parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    match parts.pop() {
        Some(last) => {
            let stem = last.trim_end_matches(".rs");
            if stem != "mod" && stem != "main" {
                parts.push(stem.to_string());
            }
        }
        None => return String::new(),
    }
    parts.join("::")
}

/// Every `.rs` file under `src/` and `tests/`, with its path.
fn walk_sources_with_paths() -> Vec<(PathBuf, String)> {
    ["src", "tests"]
        .iter()
        .flat_map(|dir| files_under(&root().join(dir), &["rs"]))
        .filter_map(|path| Some((path.clone(), read_listed(&path)?)))
        .collect()
}

/// A directory or a file these guards cannot read fails them by its name, rather than leaving them
/// to pass on the part of the tree they read.
#[test]
fn what_the_walk_cannot_read_fails_it_by_name() {
    use std::os::unix::fs::PermissionsExt;
    // Root reads either regardless of its mode.
    // SAFETY: `geteuid` takes no argument and only reads this process's effective uid.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let tmp = crate::testutil::TmpDir::new();
    let shut = tmp.join("shut");
    std::fs::create_dir(&shut).unwrap();
    let sealed = tmp.join("sealed.rs");
    std::fs::write(&sealed, "").unwrap();
    for path in [&shut, &sealed] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let message = |outcome: std::thread::Result<()>| -> String {
        let payload = outcome.expect_err("an unreadable entry must fail the walk");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    };
    let dir = tmp.path().to_path_buf();
    let walked = std::panic::catch_unwind(|| drop(files_under(&dir, &["rs"])));
    let read = std::panic::catch_unwind(|| drop(read_listed(&sealed)));
    // Given back before anything is asserted, so a failing run leaves a fixture it can remove.
    for path in [&shut, &sealed] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (walked, read) = (message(walked), message(read));
    assert!(
        walked.contains(&format!("`{}` cannot be read", shut.display())),
        "{walked}"
    );
    assert!(
        read.contains(&format!("`{}` cannot be read", sealed.display())),
        "{read}"
    );
    assert_eq!(
        read_listed(&tmp.join("gone.rs")),
        None,
        "a file gone since it was listed is no failure"
    );
}

/// A link back up the tree is not followed: the walk lists each file once and ends.
#[test]
fn the_walk_does_not_follow_a_link_back_up_the_tree() {
    let tmp = crate::testutil::TmpDir::new();
    std::fs::write(tmp.join("f.rs"), "").unwrap();
    for name in ["up", "again"] {
        std::os::unix::fs::symlink(".", tmp.join(name)).unwrap();
    }
    let dir = tmp.path().to_path_buf();
    let found = crate::testutil::returns_within(
        std::time::Duration::from_secs(15),
        "a walk of a tree with two links back up it",
        move || files_under(&dir, &["rs"]),
    );
    assert_eq!(found, [tmp.join("f.rs")]);
}

/// The text of the workflow `name`.
fn workflow(name: &str) -> String {
    let path = root().join(".github/workflows").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The change-driven selection reads every changed file. Its `case` says what each one selects, and
/// a list of paths on the diff itself hides from it the files that list forgot.
#[test]
fn the_change_driven_selection_reads_every_changed_file() {
    let ci = workflow("ci.yml");
    let diffs: Vec<&str> = ci
        .lines()
        .filter(|l| l.contains("git diff --name-only"))
        .collect();
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert!(
        diffs[0].contains(r#"git diff --name-only "$BASE" HEAD)"#),
        "the diff leaves files out: {}",
        diffs[0].trim()
    );
}

/// The script of the step `name` of a workflow, as its `run: |` block gives it to the shell once
/// each `${{ expression }}` has become what `value` says it is.
fn step(workflow: &str, name: &str, value: impl Fn(&str) -> String) -> String {
    let heading = format!("- name: {name}");
    let indent = |line: &str| line.len() - line.trim_start().len();
    let mut lines = (workflow.lines())
        .skip_while(|line| line.trim() != heading)
        .skip_while(|line| line.trim() != "run: |");
    let run = lines
        .next()
        .unwrap_or_else(|| panic!("no step `{name}` with a script"));
    let inner = indent(run) + 2;
    let mut script = String::new();
    for line in lines.take_while(|line| line.trim().is_empty() || indent(line) >= inner) {
        script.push_str(line.get(inner..).unwrap_or_default());
        script.push('\n');
    }
    while let Some((before, rest)) = script.split_once("${{") {
        let (expression, after) = rest.split_once("}}").expect("an expression ends");
        script = format!("{before}{}{after}", value(expression.trim()));
    }
    script
}

/// What the change-driven run plays, read on its own script in a repository whose one green run is
/// at the first commit: what the change reaches, and everything where nothing says what it reaches.
/// The commit pushed before is no base to stand on, since nothing says a run measured it.
#[test]
fn the_change_driven_selection_plays_what_a_change_reaches() {
    use crate::testutil::{TmpDir, write_script};
    use crate::testutil::{git, pin_host_git};
    if !git()
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        skip_incapable!("skipping the change-driven selection: git does not run here");
        return;
    }
    let ci = workflow("ci.yml");
    let tmp = TmpDir::new();
    let (repo, bin) = (tmp.join("repo"), tmp.join("bin"));
    std::fs::create_dir(&bin).unwrap();
    write_script(&bin.join("cargo"), "echo \"$*\" >> \"$CALLS\"");
    let mut path = vec![bin.clone()];
    path.extend(std::env::split_paths(
        &std::env::var_os("PATH").expect("a PATH"),
    ));
    let path = std::env::join_paths(path).unwrap();
    let in_repo = |args: &[&str]| {
        let out = git()
            .current_dir(&repo)
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let commit = || {
        in_repo(&["add", "-A"]);
        in_repo(&["commit", "-q", "-m", "x"]);
    };
    // The arguments of each `cargo` the script runs, without what it skips, when `gh` answers for
    // the last green run.
    let played = |gh: &str| -> Vec<String> {
        let value = |expression: &str| -> String {
            panic!("the script reads `{expression}`, which this test gives no value")
        };
        let script = step(&ci, "Select and run tests for the changed files", value);
        // The runs asked for are those of this branch, whatever characters its name holds.
        let asked = "case \"$*\" in *' -f branch=a&b#c '*) ;; *) exit 1 ;; esac";
        write_script(&bin.join("gh"), &format!("{asked}\n{gh}"));
        let calls = tmp.join("calls");
        let _ = std::fs::remove_file(&calls);
        let out = pin_host_git(&mut std::process::Command::new("bash"))
            .args(["-eo", "pipefail", "-c", &script])
            .current_dir(&repo)
            .env("PATH", &path)
            .env("CALLS", &calls)
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_REPOSITORY", "owner/name")
            .env("GITHUB_REF_NAME", "a&b#c")
            .env("GITHUB_BASE_REF", "")
            .env("SBX_SKIP_LOG", tmp.join("skips"))
            .env("GITHUB_STEP_SUMMARY", tmp.join("summary"))
            .output()
            .expect("run the selection");
        assert!(out.status.success(), "{out:?}");
        let calls = std::fs::read_to_string(&calls).unwrap();
        let args = |line: &str| line.split(" -- ").next().unwrap_or_default().to_string();
        calls.lines().map(args).collect()
    };

    for file in [
        "README.md",
        "src/main.rs",
        "proc-shim/src/main.rs",
        "mise/lib/a.lua",
        "tests/common/mod.rs",
        "tests/kept.rs",
        "tests/gone.rs",
        "examples/app/a.toml",
        "install.sh",
    ] {
        let at = repo.join(file);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, "before\n").unwrap();
    }
    in_repo(&["init", "-q"]);
    commit();
    let green = in_repo(&["rev-parse", "HEAD"]);
    let green = format!("echo {green}");

    let whole = vec!["test --no-fail-fast".to_string()];
    let units = |suites: &[&str]| -> Vec<String> {
        let suites = suites
            .iter()
            .map(|s| format!("test --test {s} --no-fail-fast"));
        ["test --bins --no-fail-fast".to_string()]
            .into_iter()
            .chain(suites)
            .collect()
    };
    for (file, wanted) in [
        ("README.md", units(&[])),
        ("src/main.rs", whole.clone()),
        ("proc-shim/src/main.rs", whole.clone()),
        ("mise/lib/a.lua", whole.clone()),
        ("tests/common/mod.rs", whole.clone()),
        ("tests/kept.rs", units(&["kept"])),
        ("examples/app/a.toml", units(&["config"])),
        ("install.sh", units(&["install"])),
    ] {
        std::fs::write(repo.join(file), "after\n").unwrap();
        commit();
        assert_eq!(played(&green), wanted, "{file}");
        in_repo(&["revert", "--no-edit", "HEAD"]);
    }
    std::fs::remove_file(repo.join("tests/gone.rs")).unwrap();
    commit();
    assert_eq!(
        played(&green),
        units(&[]),
        "a suite that is gone is not run"
    );

    // No green run to start from: none was made, the service did not say, or the commit is not
    // here. The one before the last changed the sources, which the last alone does not show.
    std::fs::write(repo.join("src/main.rs"), "after\n").unwrap();
    commit();
    std::fs::write(repo.join("README.md"), "after\n").unwrap();
    commit();
    let absent = format!("echo {}", "01".repeat(20));
    for gh in ["echo", "echo null", "exit 1", &absent] {
        assert_eq!(played(gh), whole, "{gh}");
    }
}

/// A change under a directory the build embeds in every binary starts each run that a change under
/// `src/` starts by its path.
#[test]
fn what_the_build_embeds_starts_the_runs_that_play_it() {
    let build = read_listed(&root().join("build.rs")).expect("the build script");
    let embedded: BTreeSet<&str> = build
        .split("manifest.join(\"")
        .skip(1)
        .filter_map(|rest| Some(rest.split_once('"')?.0))
        .filter(|name| root().join(name).is_dir())
        .collect();
    assert_eq!(embedded, BTreeSet::from(["mise", "proc-shim"]));
    let starts = |run: &str, dir: &str| {
        let path = format!("- {dir}/**");
        workflow(run).lines().any(|line| line.trim() == path)
    };
    let mut runs = Vec::new();
    for entry in std::fs::read_dir(root().join(".github/workflows")).unwrap() {
        let run = entry.unwrap().file_name().into_string().unwrap();
        if starts(&run, "src") {
            for dir in &embedded {
                assert!(starts(&run, dir), "{run} misses a change under {dir}/");
            }
            runs.push(run);
        }
    }
    assert!(runs.len() > 1, "{runs:?}");
}

/// A step that judges a command itself says what the command said when it failed: the shell of a
/// step ends at the first failure, and a status or a text read on the line after is never read.
#[test]
fn a_step_that_judges_a_failure_says_what_failed() {
    use crate::testutil::{TmpDir, write_script};
    for (run, name, told) in [
        (
            "macos.yml",
            "The preflight must pass inside the guest",
            true,
        ),
        (
            "macos.yml",
            "A real cage must launch, as the sandbox user, in the directory the Mac stood in",
            true,
        ),
        (
            "macos.yml",
            "The guest must have a compositor on its display and a sound card behind its sink",
            false,
        ),
        (
            "macos.yml",
            "The Mac's filesystem must be absent from the cage",
            false,
        ),
        ("wsl.yml", "The preflight must pass on this platform", true),
        (
            "wsl.yml",
            "A real cage must launch and be the sandbox user",
            true,
        ),
        (
            "wsl.yml",
            "The host filesystem must be absent from the cage",
            false,
        ),
        (
            "wsl.yml",
            "A config bind must reach the cage through the source the launch held",
            true,
        ),
    ] {
        let tmp = TmpDir::new();
        for dir in ["project", "ci-projects/project", "bin", "dist/macos"] {
            std::fs::create_dir_all(tmp.join(dir)).unwrap();
        }
        let fails = "echo the cause >&2; exit 3";
        for sbx in ["sbx", "dist/macos/sbx"] {
            write_script(
                &tmp.join(sbx),
                &format!("[ \"$1\" != trust ] || exit 0; {fails}"),
            );
        }
        write_script(
            &tmp.join("bin/limactl"),
            &format!("case \"$*\" in *wpctl*) {fails} ;; esac"),
        );
        let mut path = tmp.join("bin").into_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").expect("a PATH"));
        let out = std::process::Command::new("bash")
            .args(["-e", "-c", &step(&workflow(run), name, |_| String::new())])
            .current_dir(tmp.path())
            .env("HOME", tmp.path())
            .env("GITHUB_WORKSPACE", tmp.path())
            .env("PATH", path)
            // Where this runs in a job, these are that job's own.
            .envs(
                ["GITHUB_STEP_SUMMARY", "GITHUB_ENV", "GITHUB_OUTPUT"]
                    .map(|name| (name, tmp.join("of-the-job"))),
            )
            .output()
            .expect("run the step");
        let said = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "{run}, {name}: {out:?}");
        assert!(said.contains("the cause"), "{run}, {name}: {said}");
        let summary = std::fs::read_to_string(tmp.join("summary.md")).unwrap_or_default();
        assert_eq!(
            summary.contains("the cause"),
            told,
            "{run}, {name}: {summary}"
        );
    }
}

/// Each workflow, and the action they share, by its path in the repository, with its text.
fn workflows_and_action() -> Vec<(String, String)> {
    let found: Vec<_> = files_under(&root().join(".github"), &["yml", "yaml"])
        .into_iter()
        .filter_map(|path| {
            let text = read_listed(&path)?;
            let name = path.strip_prefix(root()).expect("a file of the repository");
            Some((name.display().to_string(), text))
        })
        .filter(|(_, text)| text.lines().any(|l| l.trim() == "steps:"))
        .collect();
    assert!(found.len() > 9, "{} workflows read", found.len());
    found
}

/// The lines of `text` a step gives to a shell, each with its number: those of every `run:`.
fn script_lines(text: &str) -> Vec<(usize, &str)> {
    let mut inside = None;
    let mut found = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let (key, indent) = {
            let bare = line.trim_start();
            let item = bare.strip_prefix("- ").unwrap_or(bare);
            (item, line.len() - item.len())
        };
        if inside.is_some_and(|run| {
            !line.trim().is_empty() && line.len() - line.trim_start().len() <= run
        }) {
            inside = None;
        }
        if inside.is_some() {
            found.push((at + 1, line));
        } else if let Some(script) = key.strip_prefix("run:") {
            inside = Some(indent);
            found.push((at + 1, script));
        }
    }
    found
}

/// No script is written with a value of the run that started it: the runner gives each as a
/// variable, which the shell expands without reading it as part of the script. Whoever opens a pull
/// request or pushes a branch names it.
#[test]
fn no_script_holds_a_value_of_the_run_that_started_it() {
    let example = "steps:\n  - run: echo ${{ github.sha }}\n    env:\n      A: ${{ github.ref }}\n  \
                   - name: b\n    run: |\n      echo ${{ github.actor }}\n\n      echo\n    shell: sh\n";
    let told = |text: &str| -> Vec<usize> {
        let lines = script_lines(text).into_iter();
        let held =
            lines.filter(|(_, line)| line.contains("${{ github.") || line.contains("${{github."));
        held.map(|(at, _)| at).collect()
    };
    assert_eq!(told(example), [2, 7]);
    let mut scripts = 0;
    for (name, text) in workflows_and_action() {
        scripts += script_lines(&text).len();
        assert_eq!(
            told(&text),
            [0; 0],
            "{name}: a script holds a value at these lines"
        );
    }
    assert!(scripts > 500, "{scripts} lines of script read");
}

/// Every job names the image it runs on by its version: GitHub moves the `-latest` label of an
/// image to the next one, and a job would change host with no commit that says so.
#[test]
fn no_job_runs_on_a_label_that_moves() {
    // `ubuntu-latest`, and not the option `--latest`.
    let moves = |line: &str| {
        line.match_indices("-latest")
            .any(|(at, _)| line[..at].ends_with(|c: char| c.is_ascii_alphanumeric()))
    };
    let mut jobs = 0;
    for (name, text) in workflows_and_action() {
        for (at, line) in text.lines().enumerate() {
            let line = line.trim_start();
            jobs += usize::from(line.starts_with("runs-on:"));
            assert!(
                line.starts_with('#') || !moves(line),
                "{name}:{}: {line}",
                at + 1
            );
        }
    }
    assert!(jobs > 15, "{jobs} jobs read");
}

/// What every job of a workflow may do is to read the repository. A job that writes, or reads
/// anything else, asks for it: one that builds runs what its dependencies bring.
#[test]
fn no_workflow_gives_every_job_more_than_the_repository_to_read() {
    let dir = root().join(".github/workflows");
    let mut read = 0;
    for entry in std::fs::read_dir(&dir).expect("the workflows are readable") {
        let name = entry.expect("a readable directory entry").file_name();
        let name = name.to_str().expect("a workflow's name is text");
        let text = workflow(name);
        let shared: Vec<&str> = text
            .lines()
            .skip_while(|l| !l.starts_with("permissions:"))
            .enumerate()
            .take_while(|(i, l)| *i == 0 || l.starts_with(' '))
            .map(|(_, l)| l)
            .collect();
        assert_eq!(shared, ["permissions:", "  contents: read"], "{name}");
        read += 1;
    }
    assert!(read > 5, "{read} workflows read");
}

/// The run that builds every shipped package takes a launch that failed for one that stopped on
/// whatever sbx said, but for the lines of a launch that goes on. An error that reads as one of
/// those would pass for a package that built, so each error the pattern matches is named here.
#[test]
fn the_catalogue_run_excuses_only_what_a_launch_that_goes_on_says() {
    let run = workflow("catalogue-build.yml");
    let goes_on = run
        .lines()
        .find_map(|l| l.trim().strip_prefix("goes_on='")?.strip_suffix('\''))
        .expect("what a launch that goes on prints");
    let goes_on = regex::Regex::new(goes_on).expect("the pattern reads the same here");
    let mut excused = BTreeSet::new();
    let mut read = 0;
    for path in files_under(&root().join("src/sandbox"), &["rs"]) {
        let Some(text) = read_listed(&path) else {
            continue;
        };
        for error in text.split("diag::error(").skip(1) {
            // The first literal of the call, up to where a value is put in it.
            let Some(said) = error.split('"').nth(1) else {
                continue;
            };
            read += 1;
            if goes_on.is_match(said) {
                excused.insert(said.split(' ').take(5).collect::<Vec<_>>().join(" "));
            }
        }
    }
    assert!(read > 50, "{read} errors read");
    let going_on = [
        "sbx: building inline flakes in-cage",
        "sbx: egress proxy: accept error:",
        "sbx: egress reports: {e}",
        "sbx: equipping non-nix tools in-cage",
        "sbx: netns holder unavailable ({e});",
        "sbx: {who}: accept error: {e}",
        "sbx: {who}: could not start",
    ];
    assert_eq!(excused, going_on.map(String::from).into());
}

/// A shipped profile says under the name of sbx how far its own script has got. The run that builds
/// every package takes none of those lines for what a launch stopped on, and still finds that one
/// among them.
#[test]
fn the_catalogue_run_does_not_take_a_profile_for_sbx() {
    let run = workflow("catalogue-build.yml");
    let mut judge = String::new();
    let mut last = false;
    for line in run
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("goes_on='"))
    {
        judge.push_str(line);
        judge.push('\n');
        last |= line.trim_start().starts_with("never_ran()");
        if last && line.trim() == "}" {
            break;
        }
    }
    let tmp = crate::testutil::TmpDir::new();
    // What a launch that exited 1 after printing `said` is taken to have stopped on.
    let stopped_on = |said: &str| {
        let out = std::process::Command::new("bash")
            .args(["-euo", "pipefail", "-c"])
            .arg(format!(
                "{judge}\nif never_ran 1 \"$1\"; then stopped_on \"$1\"; fi"
            ))
            .args(["judge", said])
            .env("RUNNER_TEMP", tmp.path())
            .current_dir(root())
            .output()
            .expect("run the judge");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(err, "", "the judge complains");
        String::from_utf8(out.stdout).expect("text")
    };

    let mut says = Vec::new();
    for dir in ["examples/app", "examples/bundle"] {
        for path in files_under(&root().join(dir), &["toml"]) {
            for line in read_listed(&path).unwrap_or_default().lines() {
                let line = line.trim();
                let prints = line.contains("echo ") || line.contains("printf ");
                if line.starts_with('#') || !prints {
                    continue;
                }
                if let Some((_, said)) = line.split_once("sbx: ") {
                    says.push(format!("sbx: {said}"));
                }
            }
        }
    }
    assert!(says.len() > 5, "{} lines read", says.len());
    let launching = "sbx: launching app `x`";
    for said in &says {
        assert_eq!(
            stopped_on(&format!("{launching}\n{said}\nunknown option")),
            "",
            "a profile's own line"
        );
    }
    let stop = "sbx: cannot provision deb package `x` (https://example.test/x.deb): refused";
    assert_eq!(
        stopped_on(&format!("{launching}\n{}\n{stop}", says.join("\n"))),
        format!("{stop}\n")
    );
}

#[test]
fn both_cage_runs_name_every_suite_that_carries_a_cage_skip() {
    // Both lists are pinned to the same set in both directions, which is also what makes them
    // equal to each other: a separate "the two runs agree" test was written here and removed, having
    // no state in which it could fail while this one passed. A test that cannot go red on its own is
    // not a second guarantee, it is a second thing to read.
    let expected = suites_carrying_a_cage_skip();
    for run in [".github/workflows/cage.yml", "mise.toml"] {
        let named = named_suites(run);
        let missing: Vec<_> = expected.difference(&named).cloned().collect();
        let extra: Vec<_> = named.difference(&expected).cloned().collect();
        assert!(
            missing.is_empty(),
            "{run} does not name {missing:?}, which carry a host-capability skip and so are \
             exactly the suites a hosted runner passes without running. Add them to its list."
        );
        assert!(
            extra.is_empty(),
            "{run} names {extra:?}, which carry no `skip_incapable!` and no `probe_or_skip!`. \
             Either the suite lost its skip and the name should go, or the skip was spelled \
             `skip_unreachable!`, which no runner setting can satisfy."
        );
    }
}

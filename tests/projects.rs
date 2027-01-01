//! Integration tests for `sbx projects`: the built binary lists and removes the per-project
//! runtime trees under `<data>/projects/<id>`. Mostly host-side filesystem work — no sandbox and no
//! network — against redirected XDG dirs and fabricated trees (a directory with a `project` marker
//! whose recorded path is present = `idle`, absent = `dead`, or no marker = `markerless`). They
//! never touch the shared store, so `--gc` is exercised only in its no-op branch here; its real
//! shared-store collection is proven end-to-end in `run.rs`.
//!
//! One test is not host-side: what a sweep does *not* provision can only be read off a real
//! preparation, so it seeds a project store with a launch first and skips where the host cannot
//! sandbox. The registry it declares is a refusing loopback port, so it still reaches no network of
//! its own.
//!
//! One test does read the *order* of `sbx gc --all`'s two passes, and the second of those passes
//! needs `nix-store` to run at all. It skips where the tool is absent rather than reading the
//! collection's own "skipping" line as a missing report.
//!
//! Some tests take a permission away — the mode of a file or a directory, or the search of the
//! working directory's parent — and skip where this process keeps it anyway, as root does: the
//! refusal they read cannot be provoked there.
//!
//! The same host-side-only harness also covers `sbx gc`'s sweep of the per-launch **runtime files**
//! (fabricated under a redirected data dir and keyed by a reaped pid), including the dry run's
//! must-touch-nothing contract.

#[macro_use]
mod common;
use common::project::Project;

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

impl Project {
    fn projects_dir(&self) -> PathBuf {
        self.data_home.path().join("sbx/projects")
    }

    /// Fabricate a project runtime tree with some on-disk content (so it has a size). `marker` is
    /// the absolute path recorded in the `project` file — `Some(existing)` reads back `idle`,
    /// `Some(absent-under-present-parent)` reads back `dead`; `None` writes no marker (`markerless`).
    fn make_tree(&self, id: &str, marker: Option<&Path>) -> PathBuf {
        let dir = self.projects_dir().join(id);
        std::fs::create_dir_all(dir.join("store/nix")).unwrap();
        std::fs::write(dir.join("store/nix/blob"), vec![b'x'; 4096]).unwrap();
        if let Some(p) = marker {
            assert!(p.is_absolute(), "a marker path must be absolute");
            std::fs::write(dir.join("project"), p.as_os_str().as_bytes()).unwrap();
        }
        dir
    }

    /// Fabricate a store gcroot `<data>/sbx/gcroots/projects/<tree_id>/<name>` — the realized-package
    /// signal `sbx projects show` reads.
    fn make_gcroot(&self, tree_id: &str, name: &str) {
        let dir = self
            .data_home
            .path()
            .join("sbx/gcroots/projects")
            .join(tree_id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), b"x").unwrap();
    }
}

fn text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// The registry's self-healing pass runs first in every `sbx projects` verb, and the notice of its
/// pruning belongs on stderr with every other diagnostic. On **stdout**, one stale record — a
/// session whose process is gone, which is the ordinary state of a data directory after a crash or
/// a reboot — would put a line of prose ahead of the JSON document, so `sbx projects --json | jq`
/// would fail on a run that has done nothing wrong.
#[test]
fn a_pruned_session_record_does_not_land_in_the_json_document() {
    let fx = Project::new("projects");
    fx.make_tree("aaaaaaaaaaaaaaaa", Some(fx.proj.path()));
    // A record for a pid that cannot be live: pid 0 is the scheduler, never a session — it reads
    // dead by the start-tick mismatch rather than by a signal. `project` is hex-encoded because
    // that is the on-disk format every writer produces and `parse_record` decodes; a raw path is
    // pruned as a *corrupt* record instead, which would take this fixture past the reason it names.
    let sessions = fx.data_home.path().join("sbx/sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let project: String = fx
        .proj
        .path()
        .as_os_str()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(
        sessions.join("0-1"),
        format!("kind=run\npid=0\nstart=1\nruntime=project\ndetached=false\nproject={project}\n"),
    )
    .unwrap();

    let out = fx.run(&["projects", "list", "--json"]);
    assert!(
        out.status.success(),
        "sbx projects --json failed: {}",
        text(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str::<serde_json::Value>(&stdout)
        .unwrap_or_else(|e| panic!("stdout must be one JSON document ({e}):\n{stdout}"));
    // The notice itself is not lost, only moved.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("stale session record"),
        "the pruning must still be reported, on stderr:\n{stderr}"
    );
}

/// A size whose walk met a directory it could not read is given as a minimum, on its row, in the
/// total and in `show`, with the number of entries left out: `home/` is writable in the cage, which
/// can take the read permission off a directory of it. A tree read whole keeps its plain figure.
#[test]
fn a_size_that_leaves_out_what_could_not_be_read_is_given_as_a_minimum() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("projects");
    let whole = fx.make_tree("aaaaaaaaaaaaaaaa", Some(fx.proj.path()));
    let short = fx.make_tree("bbbbbbbbbbbbbbbb", Some(fx.proj.path()));
    for tree in [&whole, &short] {
        std::fs::create_dir_all(tree.join("home/kept")).unwrap();
        std::fs::write(tree.join("home/kept/blob"), vec![b'x'; 300 * 1024]).unwrap();
    }
    let shut = short.join("home/kept");
    let mode = |m| std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    if std::fs::read_dir(&shut).is_ok() {
        mode(0o700);
        skip_incapable!("running as root, which reads a directory its mode refuses");
        return;
    }
    let runs = [
        &["projects", "list"][..],
        &["projects", "list", "--json"],
        &["projects", "show", "bbbbbbbbbbbbbbbb"],
        &["projects", "show", "bbbbbbbbbbbbbbbb", "--json"],
        &["projects", "show", "aaaaaaaaaaaaaaaa"],
        &["projects", "show", "aaaaaaaaaaaaaaaa", "--json"],
    ]
    .map(|args| fx.run(args));
    mode(0o700);
    for out in &runs {
        assert!(out.status.success(), "{}", text(out));
    }
    let said = |i: usize| String::from_utf8_lossy(&runs[i].stdout).into_owned();
    const LEFT_OUT: &str = "1 entry could not be read; its bytes are missing from these figures.";

    let list = said(0);
    let row = |id: &str| list.lines().find(|l| l.contains(id)).expect("a row");
    assert!(row("bbbbbbbbbbbbbbbb").contains("at least "), "{list}");
    assert!(!row("aaaaaaaaaaaaaaaa").contains("at least"), "{list}");
    let head = list.lines().next().expect("the header");
    assert_eq!(head.matches("at least ").count(), 2, "both totals: {list}");
    assert!(list.contains(LEFT_OUT), "{list}");

    let rows: serde_json::Value = serde_json::from_str(&said(1)).unwrap();
    let left_out: Vec<_> = rows
        .as_array()
        .expect("an array")
        .iter()
        .map(|row| row["unreadable"].as_u64())
        .collect();
    assert_eq!(left_out, [Some(0), Some(1)], "{rows}");

    // The part that holds the directory, and the sum it is in; the other parts are read whole.
    let show = said(2);
    let disk = show.lines().find(|l| l.contains("disk:")).expect("a line");
    assert!(
        disk.contains("disk:     at least ") && disk.contains("home at least "),
        "{show}"
    );
    assert_eq!(show.matches("at least ").count(), 2, "{show}");
    assert!(show.contains(LEFT_OUT), "{show}");
    let doc: serde_json::Value = serde_json::from_str(&said(3)).unwrap();
    assert_eq!(doc["unreadable"], 1, "{doc}");

    let show = said(4);
    assert!(
        !show.contains("at least") && !show.contains("could not be read"),
        "{show}"
    );
    let doc: serde_json::Value = serde_json::from_str(&said(5)).unwrap();
    assert_eq!(doc["unreadable"], 0, "{doc}");
}

#[test]
fn list_classifies_and_sizes_each_tree() {
    let fx = Project::new("projects");
    fx.make_tree("aaaaaaaaaaaaaaaa", Some(fx.proj.path())); // idle: marker path exists
    fx.make_tree("bbbbbbbbbbbbbbbb", Some(&fx.proj.path().join("gone"))); // dead: parent present
    fx.make_tree("cccccccccccccccc", None); // markerless

    let out = fx.run(&["projects", "list"]);
    assert!(
        out.status.success(),
        "sbx projects list failed: {}",
        text(&out)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    // Each on the row of its tree: the sentence that ends the listing names a state too.
    for (id, state) in [
        ("aaaaaaaaaaaaaaaa", "idle"),
        ("bbbbbbbbbbbbbbbb", "dead"),
        ("cccccccccccccccc", "markerless"),
    ] {
        let row = s.lines().find(|line| line.contains(id));
        assert!(
            row.is_some_and(|row| row.split_whitespace().any(|word| word == state)),
            "tree {id} is listed as {state}:\n{s}"
        );
    }
    // The size column: 4 KiB of content per tree renders a KiB figure, not 0.
    assert!(
        s.contains("KiB"),
        "the size column should show a KiB figure:\n{s}"
    );
    // The column is what a tree holds on its own, with the seeded store left out of it: a store
    // seeded by reflink shares its blocks with the shared store, so counting it against the tree
    // overstates a cleanup by the whole seed. The listing has to say which figure it is showing,
    // since a reader who plans around the number is the person a bare total misleads.
    assert!(
        s.contains("own") && s.contains("seeded"),
        "the listing must say the column is what the tree holds on its own:\n{s}"
    );
}

#[test]
fn show_reports_store_roots_and_declared_but_not_built() {
    let fx = Project::new("projects");
    let proj = fx.proj.path().canonicalize().unwrap();
    // A tree that belongs to the project directory (idle), with one realized nix package.
    let tree = "1111111111111111";
    fx.make_tree(tree, Some(&proj));
    fx.make_gcroot(tree, "built"); // the `built` package's gcroot
    // What an app scoped to the project keeps in the tree is its home, and no mise pool.
    let app_home = fx.projects_dir().join(tree).join("apps/scoped/home");
    std::fs::create_dir_all(&app_home).unwrap();
    std::fs::write(app_home.join("f"), vec![b'x'; 65536]).unwrap();
    // The project declares two nix packages: one is realized (`built`), one is not (`absent`).
    std::fs::write(
        proj.join(".sbx.toml"),
        "[packages]\nbuilt = \"nix:hello\"\nabsent = \"nix:missing\"\n",
    )
    .unwrap();
    // Trust the config so its packages resolve as trusted (declared, not withheld).
    let out = fx.run(&["trust", "--yes"]);
    assert!(out.status.success(), "trust failed: {}", text(&out));

    let out = fx.run(&["projects", "show", tree]);
    assert!(out.status.success(), "projects show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    // The realized package shows as a store root; the size breakdown is present.
    assert!(
        s.contains("store roots") && s.contains("built"),
        "the realized package should be a store root:\n{s}"
    );
    // Anchored on text only the breakdown lines carry. `store ` alone was implied by the
    // `store roots` assertion above, so the conjunct could not fail and the two figures whose
    // saturating arithmetic it was meant to guard were unwatched.
    assert!(
        s.contains("seeded from the shared store")
            && s.contains("built here")
            && s.contains("(apps ")
            && s.contains("home "),
        "size breakdown:\n{s}"
    );
    // The unrealized declared package shows as `not built yet` (trusted, so not `withheld`).
    assert!(
        s.contains("declared but not built:") && s.contains("absent"),
        "the unrealized package should be listed:\n{s}"
    );
    assert!(
        s.contains("not built yet") && !s.contains("withheld"),
        "a trusted unbuilt package reads `not built yet`, not `withheld`:\n{s}"
    );

    // --json carries the same distinction.
    let out = fx.run_ok(&["projects", "show", tree, "--json"]);
    let v = common::json_of(&out);
    assert!(
        v["store_roots"]["nix"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "built")
    );
    let unbuilt = v["unbuilt"].as_array().expect("unbuilt array");
    assert_eq!(unbuilt.len(), 1, "one unbuilt package: {v}");
    assert!(unbuilt[0]["locator"].as_str().unwrap().contains("absent"));
    assert_eq!(unbuilt[0]["withheld"], false);

    // A gcroot's prefix says which backend built it, and every prefix the realized-signal check
    // looks for has to be one this grouping strips, `tarball-` and `binary-` included. Left
    // unstripped, those roots would fall into the `nix` bucket and be reported as `nix:` packages
    // the project does not declare.
    fx.make_gcroot(tree, "tarball-rolled");
    fx.make_gcroot(tree, "binary-shipped");
    let out = fx.run_ok(&["projects", "show", tree, "--json"]);
    let v = common::json_of(&out);
    let bucket = |kind: &str| -> Vec<String> {
        v["store_roots"][kind]
            .as_array()
            .unwrap_or_else(|| panic!("no `{kind}` bucket: {v}"))
            .iter()
            .map(|x| x.as_str().unwrap_or_default().to_string())
            .collect()
    };
    assert_eq!(bucket("tarball"), vec!["rolled".to_string()]);
    assert_eq!(bucket("binary"), vec!["shipped".to_string()]);
    let nix = bucket("nix");
    assert!(
        !nix.iter()
            .any(|n| n.contains("rolled") || n.contains("shipped")),
        "a prebuilt output must not read as a `nix:` package: {nix:?}"
    );
}

/// An app's launch roots its builds in a directory of its own: they are listed among the tree's
/// store roots, and say nothing of what the project's own launch built, which may be another
/// program under the same name.
#[test]
fn show_lists_an_apps_roots_without_reading_them_as_the_projects() {
    let fx = Project::new("projects");
    let proj = fx.proj.path().canonicalize().unwrap();
    let tree = "1111111111111111";
    fx.make_tree(tree, Some(&proj));
    let app = fx
        .data_home
        .path()
        .join("sbx/gcroots/projects")
        .join(tree)
        .join("apps/alpha");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("core"), b"x").unwrap();
    std::fs::write(app.join("deb-viewer"), b"x").unwrap();
    std::fs::write(proj.join(".sbx.toml"), "[packages]\ncore = \"nix:hello\"\n").unwrap();
    let out = fx.run(&["trust", "--yes"]);
    assert!(out.status.success(), "trust failed: {}", text(&out));

    let v = common::json_of(&fx.run_ok(&["projects", "show", tree, "--json"]));
    assert_eq!(v["store_roots"]["nix"], serde_json::json!(["core"]), "{v}");
    assert_eq!(
        v["store_roots"]["deb"],
        serde_json::json!(["viewer"]),
        "{v}"
    );
    let unbuilt = v["unbuilt"].as_array().expect("unbuilt array");
    assert!(
        unbuilt
            .iter()
            .any(|u| u["locator"].as_str().is_some_and(|l| l.contains("core"))),
        "the project's own launch built no `core`: {v}"
    );
}

/// A tree's store roots that cannot be listed are not a tree with none: the verb names the
/// directory and fails, rather than report `store roots: none` and every declared package unbuilt.
#[test]
fn show_fails_when_the_trees_store_roots_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("projects");
    let proj = fx.proj.path().canonicalize().unwrap();
    let tree = "1111111111111111";
    fx.make_tree(tree, Some(&proj));
    fx.make_gcroot(tree, "built");
    let roots = fx.data_home.path().join("sbx/gcroots/projects").join(tree);
    let mode = |m| std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(m));
    mode(0o000).unwrap();
    if std::fs::read_dir(&roots).is_ok() {
        mode(0o700).unwrap();
        skip_incapable!("running as root, which reads a directory its mode refuses");
        return;
    }
    let out = fx.run(&["projects", "show", tree]);
    mode(0o700).unwrap();

    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot read"),
        "the directory that was not read must be named: {}",
        text(&out)
    );
}

#[test]
fn show_counts_a_remote_flake_built_into_the_store_as_realized() {
    let fx = Project::new("projects");
    let proj = fx.proj.path().canonicalize().unwrap();
    let tree = "4444444444444444";
    fx.make_tree(tree, Some(&proj));
    // The project declares a remote flake; it builds host-side into the per-project store, gcrooted
    // by its declared name (like `nix:`), so the per-tree gcroot is its realized signal.
    std::fs::write(
        proj.join(".sbx.toml"),
        "[packages]\nagent = \"flake:github:foo/bar#default\"\n",
    )
    .unwrap();
    fx.make_gcroot(tree, "agent");
    let out = fx.run(&["trust", "--yes"]);
    assert!(out.status.success(), "trust failed: {}", text(&out));

    let out = fx.run(&["projects", "show", tree, "--json"]);
    assert!(out.status.success(), "projects show failed: {}", text(&out));
    let v = common::json_of(&out);
    // The flake is realized (its per-project store gcroot), so it is NOT in the "declared but not
    // built" set.
    assert!(
        v["unbuilt"].as_array().unwrap().is_empty(),
        "a flake built into the per-project store must not read as unbuilt: {v}"
    );
}

#[test]
fn show_marks_an_untrusted_declaration_withheld() {
    let fx = Project::new("projects");
    let proj = fx.proj.path().canonicalize().unwrap();
    let tree = "2222222222222222";
    fx.make_tree(tree, Some(&proj));
    // Declared, but the config is never trusted.
    std::fs::write(
        proj.join(".sbx.toml"),
        "[packages]\nabsent = \"nix:missing\"\n",
    )
    .unwrap();

    let out = fx.run(&["projects", "show", tree]);
    assert!(out.status.success(), "projects show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("absent") && s.contains("withheld"),
        "an untrusted declaration should read `withheld`:\n{s}"
    );
}

#[test]
fn show_of_a_dead_tree_reports_realized_state_only() {
    let fx = Project::new("projects");
    // A marker pointing at a project directory that no longer exists.
    let tree = "3333333333333333";
    fx.make_tree(tree, Some(&fx.proj.path().join("gone")));
    fx.make_gcroot(tree, "somepkg");

    let out = fx.run(&["projects", "show", tree]);
    assert!(out.status.success(), "projects show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    // Realized state (the gcroot) is shown…
    assert!(s.contains("somepkg"), "realized root should show:\n{s}");
    // …but with no config to compare against, there is no declared section — just the note.
    assert!(
        s.contains("project directory is gone") && !s.contains("declared but not built"),
        "a dead tree shows realized state only:\n{s}"
    );

    let out = fx.run_ok(&["projects", "show", tree, "--json"]);
    let v = common::json_of(&out);
    assert_eq!(v["config_available"], false);
    assert!(v["unbuilt"].as_array().unwrap().is_empty());
}

#[test]
fn show_of_an_unknown_tree_fails() {
    let fx = Project::new("projects");
    let out = fx.run(&["projects", "show", "deadbeefdeadbeef"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unknown tree is a usage error"
    );
    assert!(
        text(&out).contains("no runtime tree"),
        "missing not-found message:\n{}",
        text(&out)
    );
}

#[test]
fn show_without_an_id_is_a_usage_error() {
    let fx = Project::new("projects");
    let out = fx.run(&["projects", "show"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "bare `projects show` should exit 2"
    );
    assert!(
        text(&out).contains("sbx projects show <id>"),
        "should print the synopsis:\n{}",
        text(&out)
    );
}

#[test]
fn bare_projects_prints_the_page_and_does_not_list() {
    let fx = Project::new("projects");
    fx.make_tree("aaaaaaaaaaaaaaaa", Some(fx.proj.path()));

    // Bare `sbx projects` (no subcommand) prints the help page and exits 2 — it does NOT list, so
    // it never runs the sweep, mirroring bare `sbx app`/`sbx session`.
    let out = fx.run(&["projects"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "bare `sbx projects` should exit 2: {}",
        text(&out)
    );
    let s = text(&out);
    assert!(
        s.contains("sbx projects list"),
        "the page should show the `list` synopsis:\n{s}"
    );
    assert!(
        !s.contains("aaaaaaaaaaaaaaaa"),
        "bare `sbx projects` must not list any tree:\n{s}"
    );

    // A leading flag with no subcommand (e.g. `--json`) also prints the page rather than listing.
    let out = fx.run(&["projects", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "`sbx projects --json` (no subcommand) should exit 2: {}",
        text(&out)
    );
}

/// `list` and `rm` each have a page of their own: `sbx help` reaches it under either spelling,
/// `--help` behind the verb shows it, and a word the verb refuses points at it.
#[test]
fn each_projects_verb_has_a_page_of_its_own() {
    let fx = Project::new("projects");
    let pages: &[(&[&str], &str)] = &[
        (&["help", "projects", "list"], "list"),
        (&["help", "projects", "ls"], "list"),
        (&["projects", "list", "--help"], "list"),
        (&["projects", "ls", "--help"], "list"),
        (&["help", "projects", "rm"], "rm"),
        (&["help", "projects", "remove"], "rm"),
        (&["projects", "rm", "--help"], "rm"),
    ];
    for (words, verb) in pages {
        let out = fx.run(words);
        let said = text(&out);
        let head = format!("sbx projects {verb} \u{2014} ");
        assert!(
            out.status.success() && said.lines().next().is_some_and(|l| l.starts_with(&head)),
            "{words:?} does not show the `{verb}` page:\n{said}"
        );
    }
    for verb in ["list", "rm"] {
        let out = fx.run(&["projects", verb, "--bogus"]);
        let said = text(&out);
        assert!(
            out.status.code() == Some(2)
                && said.contains(&format!("run `sbx help projects {verb}` for usage.")),
            "a refused word of `{verb}` does not point at its page:\n{said}"
        );
    }
}

/// A word `sbx projects` does not take is named in its refusal, a token that is not UTF-8 as much
/// as a misspelt one, so neither is answered as the bare verb, which alone prints the page.
#[test]
fn a_projects_word_that_is_not_utf8_is_named_in_the_refusal() {
    let fx = Project::new("projects");
    let not_utf8 = Path::new(std::ffi::OsStr::from_bytes(b"x\xff"));
    let out = fx.run_with_path(&["projects"], not_utf8, &[]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(
        said.contains("sbx: projects: unknown subcommand \"x\\xFF\""),
        "the token is not named:\n{said}"
    );
    assert!(
        said.contains("run `sbx help projects` for usage."),
        "the refusal points at the page:\n{said}"
    );

    // A misspelt word keeps its wording, and the bare verb its page, with no refusal line.
    let bogus = fx.run(&["projects", "bogus"]);
    assert_eq!(bogus.status.code(), Some(2), "{}", text(&bogus));
    assert!(
        text(&bogus).contains("sbx: projects: unknown subcommand `bogus`"),
        "{}",
        text(&bogus)
    );
    let bare = fx.run(&["projects"]);
    let said = text(&bare);
    assert_eq!(bare.status.code(), Some(2), "{said}");
    assert!(
        said.contains("sbx projects list"),
        "the bare verb prints the page:\n{said}"
    );
    assert!(
        !said.contains("unknown subcommand"),
        "and refuses nothing:\n{said}"
    );
}

#[test]
fn list_json_is_an_array_carrying_state_and_size() {
    let fx = Project::new("projects");
    fx.make_tree("deadfeeddeadfeed", Some(&fx.proj.path().join("gone")));

    let out = fx.run(&["projects", "list", "--json"]);
    assert!(
        out.status.success(),
        "sbx projects --json failed: {}",
        text(&out)
    );
    let v = common::json_of(&out);
    let rows = v.as_array().expect("a JSON array");
    let row = rows
        .iter()
        .find(|r| r["id"] == "deadfeeddeadfeed")
        .expect("the fabricated tree in the JSON");
    assert_eq!(row["state"], "dead");
    assert!(
        row["bytes"].as_u64().unwrap() > 0,
        "bytes should be non-zero: {row}"
    );
    assert!(
        row["size"].is_string(),
        "a human-readable size string: {row}"
    );
    assert_eq!(row["current"], false);
}

#[test]
fn list_is_empty_when_there_are_no_trees() {
    let fx = Project::new("projects");
    let out = fx.run(&["projects", "list"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no per-project runtime trees"),
        "an empty listing should say so:\n{}",
        text(&out)
    );
}

#[test]
fn rm_a_named_tree_removes_it_immediately() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));

    let out = fx.run(&["projects", "rm", "1234567890abcdef"]);
    assert!(out.status.success(), "rm failed: {}", text(&out));
    assert!(!dir.exists(), "the tree should be gone:\n{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("removed"),
        "should report the removal:\n{}",
        text(&out)
    );
}

/// A tree named twice in one removal is removed once: a second pass would find nothing left, and
/// would make the removal that succeeded a usage error, at exit 2.
#[test]
fn rm_a_tree_named_twice_removes_it_once() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));
    let out = fx.run(&["projects", "rm", "1234567890abcdef", "1234567890abcdef"]);
    let said = text(&out);
    assert!(
        out.status.success(),
        "a removal that succeeded fails:\n{said}"
    );
    assert!(!dir.exists(), "the tree should be gone:\n{said}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .matches("removed:")
            .count(),
        1,
        "the tree is reported removed once:\n{said}"
    );

    // An id with no tree behind it is still a usage error beside one that is removed.
    let other = fx.make_tree("abcdef1234567890", Some(&fx.proj.path().join("gone")));
    let out = fx.run(&["projects", "rm", "abcdef1234567890", "0000000000000000"]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(!other.exists(), "the tree named first is removed:\n{said}");
}

#[test]
fn rm_dry_run_previews_without_removing() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));

    let out = fx.run(&["projects", "rm", "1234567890abcdef", "--dry-run"]);
    assert!(out.status.success(), "dry-run rm failed: {}", text(&out));
    assert!(
        dir.exists(),
        "a dry run must not remove the tree:\n{}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("removable"),
        "should report it as removable:\n{}",
        text(&out)
    );
}

#[test]
fn rm_refuses_when_the_session_registry_cannot_be_read() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));
    // A plain file where the registry's directory belongs, so `read_dir` answers `ENOTDIR`. That is
    // neither of the two states the scan already absorbs: a missing directory means no sessions,
    // and a single unreadable record is skipped so one bad entry cannot blank the answer. What is
    // left is the guard being unable to know — and there is exactly one gate between an id and the
    // removal, so reading that as an all-clear deletes the home and store of a project a session is
    // still running in.
    let sessions = fx.data_home.path().join("sbx/sessions");
    std::fs::create_dir_all(sessions.parent().unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&sessions);
    std::fs::write(&sessions, b"not a directory").unwrap();

    let out = fx.run(&["projects", "rm", "1234567890abcdef"]);
    assert!(
        !out.status.success(),
        "an unreadable registry must refuse the removal: {}",
        text(&out)
    );
    assert!(
        text(&out).contains("cannot read the session registry"),
        "and say what it could not know: {}",
        text(&out)
    );
    assert!(
        dir.exists(),
        "nothing may be removed while liveness is unknown"
    );

    // The bulk selectors reach the same removal through the same set, so the one read holds them
    // too — a sweep is the reading that would delete the most under a running agent.
    let dead = fx.run(&["projects", "rm", "--dead", "--yes"]);
    assert!(
        !dead.status.success(),
        "the sweep must refuse on the same unreadable registry: {}",
        text(&dead)
    );
    assert!(dir.exists(), "the sweep removed a tree it could not clear");

    // The preview removes nothing, so it stays available on exactly the host where a user goes
    // looking for what happened — and it says outright that it could not tell.
    let preview = fx.run(&["projects", "rm", "1234567890abcdef", "--dry-run"]);
    assert!(
        preview.status.success(),
        "the preview must still work: {}",
        text(&preview)
    );
    assert!(
        String::from_utf8_lossy(&preview.stdout).contains("removable"),
        "the preview must still name what would go: {}",
        text(&preview)
    );
    assert!(
        text(&preview).contains("cannot read the session registry"),
        "and it must not present that plan as verified: {}",
        text(&preview)
    );
    assert!(dir.exists());
}

/// A preview that could not read the registry still names what would go, but not as free: no
/// session was ruled out, and the applied form it would otherwise point at refuses until the
/// registry reads. `sbx projects list` reports the same trees' liveness as `unknown`.
#[test]
fn a_preview_without_the_registry_does_not_present_a_tree_as_free() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));
    let markerless = fx.make_tree("fedcba0987654321", None);
    let sessions = fx.data_home.path().join("sbx/sessions");
    std::fs::create_dir_all(sessions.parent().unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&sessions);
    std::fs::write(&sessions, b"not a directory").unwrap();

    for args in [
        &["projects", "rm", "1234567890abcdef", "--dry-run"][..],
        &["projects", "rm", "--dead"][..],
        &["projects", "rm", "--markerless"][..],
    ] {
        let out = fx.run(args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{args:?}: {}", text(&out));
        // Each tree's own line carries the qualifier: a bare `removable:` or `reclaimable:` is
        // the label of a tree a session was ruled out of holding.
        assert!(
            stdout.contains("unless a session holds it")
                && !stdout.contains("removable: ")
                && !stdout.contains("reclaimable: "),
            "{args:?} presented a tree as free: {}",
            text(&out)
        );
        assert!(
            !stdout.contains(" to remove") && !stdout.contains(" to reclaim"),
            "{args:?} pointed at an applied form that refuses: {}",
            text(&out)
        );
    }
    assert!(dir.exists() && markerless.exists());
}

/// A marker that is there and cannot be read names a project nothing can read back: the tree is
/// `unreadable`, and no sweep removes it, not even `--markerless`, which is for trees that predate
/// the marker. Each sweep names it and fails.
#[test]
fn a_tree_whose_marker_cannot_be_read_is_never_swept() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(fx.proj.path()));
    let marker = dir.join("project");
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&marker).is_ok() {
        skip_incapable!("running as root, which reads a file its mode refuses");
        return;
    }

    let list = fx.run(&["projects", "list", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&list.stdout).expect("valid JSON");
    assert_eq!(v[0]["state"], "unreadable", "{}", text(&list));
    let list = fx.run(&["projects", "list"]);
    assert!(
        String::from_utf8_lossy(&list.stdout).contains("(marker unreadable)"),
        "the listing read an unreadable marker as an absent one: {}",
        text(&list)
    );
    for args in [
        &["projects", "rm", "--markerless", "--yes"][..],
        &["projects", "rm", "--dead", "--yes"][..],
        &["projects", "rm", "--markerless"][..],
    ] {
        let out = fx.run(args);
        assert!(
            dir.exists(),
            "{args:?} removed a tree whose project it could not read"
        );
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
        assert!(
            text(&out).contains("cannot read the marker"),
            "{args:?}: {}",
            text(&out)
        );
    }
    // The removal the sweeps point at needs no marker.
    let by_id = fx.run(&["projects", "rm", "1234567890abcdef"]);
    assert!(by_id.status.success(), "{}", text(&by_id));
    assert!(!dir.exists(), "the removal by id left the tree");
}

/// A marker holding a NUL byte names no path a launch could record. Read as a path, it named a file
/// that cannot exist, so a tree whose project is there read as dead and the sweep removed it.
#[test]
fn a_marker_naming_no_usable_path_is_never_swept() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(fx.proj.path()));
    let mut bytes = fx.proj.path().as_os_str().as_bytes().to_vec();
    bytes.extend_from_slice(b"\0x");
    std::fs::write(dir.join("project"), &bytes).unwrap();

    let list = fx.run(&["projects", "list", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&list.stdout).expect("valid JSON");
    assert_eq!(v[0]["state"], "unreadable", "{}", text(&list));
    let out = fx.run(&["projects", "rm", "--dead", "--yes"]);
    assert!(
        dir.exists(),
        "the sweep removed a tree whose project is there: {}",
        text(&out)
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
}

/// The project path a tree's marker records names a directory whatever its creator called it: the
/// listing and the dead-tree sweep write it as text that drives nothing, and `--json` keeps it.
#[test]
fn a_marker_path_is_written_as_text_that_drives_nothing() {
    let fx = Project::new("projects");
    let gone = fx.proj.path().join("gone\x1b[2J");
    fx.make_tree("1234567890abcdef", Some(&gone));

    for args in [&["projects", "list"][..], &["projects", "rm", "--dead"][..]] {
        let out = fx.run(args);
        assert!(out.status.success(), "{args:?}: {}", text(&out));
        assert!(
            !out.stdout.contains(&0x1b),
            "{args:?} wrote the escape raw: {}",
            text(&out)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("gone\\x1b[2J"),
            "{args:?} did not name the path: {}",
            text(&out)
        );
    }
    let json = fx.run(&["projects", "list", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).expect("valid JSON");
    assert_eq!(v[0]["project"], gone.to_str().unwrap(), "{}", text(&json));
}

/// What `sbx projects` and `sbx projects rm` write on stdout about a tree is written out: a tree is
/// named by its id, a directory's name under the data directory, and by that directory's path, so a
/// line break in the id would start a line that reads as sbx's own and an escape sequence would
/// reach the terminal. One row per sentence, each against a fresh fixture: the listing, a named
/// preview with the session registry read and without it, a dead sweep's markerless tree, and a
/// markerless sweep.
#[test]
fn what_projects_names_a_tree_by_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let mut failed = Vec::new();
    for (phrase, args, marked, registry) in [
        ("(1 tree(s)", &["projects", "list"][..], true, true),
        (
            "on its own to remove it",
            &["projects", "rm", "<id>", "--dry-run"][..],
            true,
            true,
        ),
        (
            "refuses until the session registry",
            &["projects", "rm", "<id>", "--dry-run"][..],
            true,
            false,
        ),
        (
            "unidentified",
            &["projects", "rm", "--dead"][..],
            false,
            true,
        ),
        (
            "deadness unverified",
            &["projects", "rm", "--markerless", "--yes"][..],
            false,
            true,
        ),
    ] {
        let fx = Project::new("projects");
        let gone = fx.proj.path().join("gone");
        fx.make_tree(&odd, marked.then_some(gone.as_path()));
        if !registry {
            let sessions = fx.data_home.path().join("sbx/sessions");
            let _ = std::fs::remove_dir_all(&sessions);
            std::fs::write(&sessions, b"not a directory").unwrap();
        }
        let args: Vec<&str> = args
            .iter()
            .map(|a| if *a == "<id>" { odd.as_str() } else { a })
            .collect();
        let out = fx.run(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success()
            || !stdout.contains(phrase)
            || !stdout.contains("o\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b')
        {
            failed.push(format!("{phrase}: {:?}", text(&out)));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `sbx projects show` writes on stdout is written out: the tree's id is a directory's name
/// under the data directory, the nixpkgs pin is read from a lock file in the tree, and a store root
/// is named by a file under the data directory's gcroots, so a line break in the id or a root would
/// start a line that reads as sbx's own and an escape sequence in any of them would reach the
/// terminal. One run carries the three lines, and each is required to be there.
#[test]
fn what_projects_show_names_is_written_out() {
    let fx = Project::new("projects");
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let dir = fx.make_tree(&odd, Some(&fx.proj.path().join("gone")));
    std::fs::write(dir.join("nixpkgs.lock"), "s\u{1b}[31m\n\u{1b}[32mabcdef\n").unwrap();
    fx.make_gcroot(&odd, &format!("g\n{forged}\u{1b}[33m"));
    let out = fx.run(&["projects", "show", &odd]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let missing: Vec<String> = [
        "project o\\x0asbx: note: forged\\x1b[31m".to_string(),
        "nixpkgs:  s\\x1b[31m @ \\x1b[32mabc".to_string(),
        format!("{:<9} g\\x0asbx: note: forged\\x1b[33m", "nix"),
    ]
    .into_iter()
    .filter(|line| !stdout.contains(line.as_str()))
    .collect();
    assert!(
        out.status.success()
            && missing.is_empty()
            && !stdout.lines().any(|l| l.starts_with(forged))
            && !stdout.contains('\x1b'),
        "missing {missing:?}: {:?}",
        text(&out)
    );
}

/// A listing answers rather than deletes, so it keeps answering — but `idle` is a finding, and one
/// stated off a registry nothing could read would be a claim nothing checked.
#[test]
fn a_listing_reports_liveness_as_unknown_when_the_registry_cannot_be_read() {
    let fx = Project::new("projects");
    fx.make_tree("deadfeeddeadfeed", Some(fx.proj.path()));
    let sessions = fx.data_home.path().join("sbx/sessions");
    std::fs::create_dir_all(sessions.parent().unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&sessions);
    std::fs::write(&sessions, b"not a directory").unwrap();

    let out = fx.run(&["projects", "list", "--json"]);
    assert!(
        out.status.success(),
        "the listing must still answer: {}",
        text(&out)
    );
    let v = common::json_of(&out);
    let row = v
        .as_array()
        .expect("a JSON array")
        .iter()
        .find(|r| r["id"] == "deadfeeddeadfeed")
        .expect("the fabricated tree in the JSON")
        .clone();
    assert_eq!(
        row["state"], "unknown",
        "an unreadable registry was reported as a finding about the tree: {row}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot read the session registry"),
        "the reason belongs on stderr, where `| jq` does not read it: {}",
        text(&out)
    );
}

/// The third branch of the same rule: `sbx gc --all --prune` drops the gcroot of every holder it
/// does not find live, then removes the unpacked distribution nothing holds any more. An empty live
/// set is not a no-op here — it is the whole sweep, run against a cage that may still be reading
/// the tree. Two reads of the registry stand in front of it, and either one stops the sweep: the
/// command's, before it starts, and the sweep's own, before it drops a root.
#[test]
fn gc_all_leaves_a_distribution_tree_alone_when_the_registry_cannot_be_read() {
    let fx = Project::new("projects");
    let digest = format!("sha256-{}", "ab".repeat(32));
    let tree = fx.data_home.path().join("sbx/distro").join(&digest);
    std::fs::create_dir_all(tree.join("roots")).unwrap();
    std::fs::write(tree.join("rootfs"), vec![b'x'; 4096]).unwrap();
    let root = tree.join("roots/1234567890abcdef");
    std::fs::write(&root, b"x").unwrap();

    // What an unfinished removal left is swept by the same pass, and waits with it.
    let aside = fx
        .data_home
        .path()
        .join("sbx/apps/demo")
        .join(format!(".sbx-removing-{}", "0a".repeat(16)));
    std::fs::create_dir_all(&aside).unwrap();

    let sessions = fx.data_home.path().join("sbx/sessions");
    std::fs::create_dir_all(sessions.parent().unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&sessions);
    std::fs::write(&sessions, b"not a directory").unwrap();

    let out = fx.run(&["gc", "--all", "--prune"]);
    assert!(aside.is_dir(), "{}", text(&out));
    assert!(
        root.exists(),
        "the gcroot of a holder whose liveness was never established was dropped: {}",
        text(&out)
    );
    assert!(
        tree.exists(),
        "the distribution tree went out from under a session that could not be ruled out: {}",
        text(&out)
    );
    assert!(
        text(&out).contains("cannot read the session registry"),
        "the sweep must say it could not clear the holders: {}",
        text(&out)
    );
}

/// An id named beside a bulk selector previews with the sweep, and every preview of a named id
/// points at the command that removes it on its own, which holds whatever made it a preview: a
/// pointer that named `--dry-run` would name a flag nobody typed when the preview comes from
/// `--dead` or `--markerless`.
#[test]
fn a_named_id_previewed_points_at_its_own_removal() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(fx.proj.path()));
    let mut wrong = Vec::new();
    for flag in ["--dead", "--markerless", "--dry-run"] {
        let out = fx.run(&["projects", "rm", "1234567890abcdef", flag]);
        let said = text(&out);
        if !out.status.success() || !dir.exists() {
            wrong.push(format!("{flag}: not a preview:\n{said}"));
        } else if !said.contains("run `sbx projects rm 1234567890abcdef` on its own to remove it") {
            wrong.push(format!("{flag}: no pointer at the removal alone:\n{said}"));
        } else if flag != "--dry-run" && said.contains("--dry-run") {
            wrong.push(format!("{flag}: names a flag nobody typed:\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn rm_dead_previews_by_default_and_reaps_with_yes() {
    let fx = Project::new("projects");
    let dead = fx.make_tree("deaddeaddeaddead", Some(&fx.proj.path().join("gone")));
    let idle = fx.make_tree("keepkeepkeepkeep", Some(fx.proj.path())); // idle: must survive

    // Default is a preview — nothing removed.
    let preview = fx.run(&["projects", "rm", "--dead"]);
    assert!(preview.status.success());
    assert!(
        dead.exists(),
        "a --dead preview must not remove:\n{}",
        text(&preview)
    );

    // --yes applies, reaping only the dead tree.
    let apply = fx.run(&["projects", "rm", "--dead", "--yes"]);
    assert!(
        apply.status.success(),
        "--dead --yes failed: {}",
        text(&apply)
    );
    assert!(
        !dead.exists(),
        "the dead tree should be reaped:\n{}",
        text(&apply)
    );
    assert!(
        idle.exists(),
        "the idle tree must survive a --dead sweep:\n{}",
        text(&apply)
    );
}

#[test]
fn rm_markerless_needs_yes_and_leaves_marked_trees() {
    let fx = Project::new("projects");
    let markerless = fx.make_tree("nomarkernomarker", None);
    let idle = fx.make_tree("keepkeepkeepkeep", Some(fx.proj.path()));

    let out = fx.run(&["projects", "rm", "--markerless", "--yes"]);
    assert!(
        out.status.success(),
        "--markerless --yes failed: {}",
        text(&out)
    );
    assert!(
        !markerless.exists(),
        "the markerless tree should be reaped:\n{}",
        text(&out)
    );
    assert!(
        idle.exists(),
        "a marked tree must survive a --markerless sweep:\n{}",
        text(&out)
    );
}

/// The preview of `--markerless` points at the apply form; a listing nobody asked `--markerless`
/// for points at a manual removal, which is the fail-closed stance.
///
/// Each selector reaches the report apart from its already-applied flag. Folded into that flag at
/// the call site, it would leave the report unable to tell "you asked for this and it is a preview"
/// from "you did not ask": a preview would say "remove by hand", and the branch written for it
/// could not be reached at all, since with the flag set the trees are reaped and the list it reads
/// is empty.
#[test]
fn a_markerless_preview_points_at_the_apply_form() {
    let fx = Project::new("projects");
    let markerless = fx.make_tree("nomarkernomarker", None);

    let preview = fx.run(&["projects", "rm", "--markerless"]);
    assert!(
        preview.status.success(),
        "preview failed: {}",
        text(&preview)
    );
    assert!(
        markerless.exists(),
        "a preview reclaims nothing:\n{}",
        text(&preview)
    );
    let said = text(&preview);
    assert!(
        said.contains("--markerless --yes"),
        "the preview of the opt-in must point at its apply form:\n{said}"
    );

    // The default listing, where nobody asked for the hatch, still points at a by-hand removal.
    let plain = fx.run(&["projects", "rm", "--dead"]);
    let said = text(&plain);
    assert!(
        said.contains("remove by hand"),
        "an unasked-for markerless tree keeps the fail-closed hint:\n{said}"
    );
    assert!(
        !said.contains("--markerless --yes"),
        "and is not pointed at an opt-in it did not ask for:\n{said}"
    );
}

/// `Path::join` replaces the base with an absolute argument and walks out of it for a `../`, so an
/// id taken from the caller has to be one ordinary component before it is joined. `show` checks as
/// `rm` does: otherwise `sbx projects show /etc` would size and read that directory and report it
/// as a runtime tree.
#[test]
fn show_refuses_an_id_that_is_a_path() {
    let fx = Project::new("projects");
    fx.make_tree("aaaaaaaaaaaaaaaa", Some(fx.proj.path()));
    for bad in ["/etc", "../..", "a/b", "."] {
        let out = fx.run(&["projects", "show", bad]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "`{bad}` must be refused as an id, not joined: {}",
            text(&out)
        );
        assert!(
            text(&out).contains("invalid project id"),
            "and named as what it is: {}",
            text(&out)
        );
    }
    // A real id still works.
    let ok = fx.run(&["projects", "show", "aaaaaaaaaaaaaaaa"]);
    assert!(ok.status.success(), "{}", text(&ok));
}

#[test]
fn rm_with_no_target_is_a_usage_error() {
    let fx = Project::new("projects");
    let out = fx.run(&["projects", "rm"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "no target should be a usage error"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("name a project id"),
        "should explain what to pass:\n{}",
        text(&out)
    );
}

#[test]
fn rm_dry_run_and_yes_together_are_contradictory() {
    let fx = Project::new("projects");
    fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));
    let out = fx.run(&["projects", "rm", "1234567890abcdef", "--dry-run", "--yes"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "contradictory flags should be a usage error"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("contradictory"),
        "should name the contradiction:\n{}",
        text(&out)
    );
}

#[test]
fn rm_an_unknown_id_fails_without_touching_other_trees() {
    let fx = Project::new("projects");
    let keep = fx.make_tree("keepkeepkeepkeep", Some(fx.proj.path()));
    let out = fx.run(&["projects", "rm", "0000000000000000"]);
    assert_eq!(out.status.code(), Some(2), "an unknown id is a usage error");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no project tree for id"),
        "should report the missing id:\n{}",
        text(&out)
    );
    assert!(
        keep.exists(),
        "an unrelated tree must be untouched:\n{}",
        text(&out)
    );
}

/// The data directory the refusal names is `$XDG_DATA_HOME`'s to spell, and one carrying a line
/// break, printed as it came, ended the refusal partway and opened a line of its own, in sbx's
/// voice, that sbx never wrote. It is written out, so the refusal stays one line.
#[test]
fn rm_an_unknown_id_writes_out_the_data_directory_it_names() {
    let fx = Project::new("projects");
    // Short, since the data directory and the `sbx` under it must stay inside the 74 bytes the
    // socket paths leave: a line break and the start of a line in sbx's voice are enough.
    let forged = "sbx:";
    let data = fx.data_home.path().join(format!("\n{forged}"));
    std::fs::create_dir_all(&data).expect("a data directory with a line break");
    let out = fx
        .cmd(&["projects", "rm", "0000000000000000"])
        .env("XDG_DATA_HOME", &data)
        .output()
        .expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("no project tree for id"), "{err}");
    assert!(!err.lines().any(|l| l.starts_with(forged)), "{err}");
}

/// A refusal of `sbx projects rm` that cannot rule out the current project writes out both what it
/// names: the id as typed, and the working directory that could not be resolved. A directory whose
/// parent may no longer be searched stays the process's working directory, and a line break in
/// either would start a line that reads as sbx's own.
#[test]
fn a_working_directory_projects_rm_cannot_resolve_is_written_out() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::process::CommandExt as _;
    let forged = "sbx: note: forged";
    let fx = Project::new("projects");
    let parent = fx.proj.path().join(format!("o\n{forged}"));
    let cwd = parent.join("in");
    std::fs::create_dir_all(&cwd).expect("a working directory under a line break");
    let search = |mode| {
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // Root searches a directory whatever its mode, and then the working directory resolves.
    search(0o000);
    let blocked = std::fs::canonicalize(&cwd).is_err();
    search(0o700);
    if !blocked {
        skip_incapable!("skipping: this process searches a directory whose mode refuses it");
        return;
    }
    let id = format!("x\n{forged}");
    let mut cmd = fx.cmd_in(&cwd, &["projects", "rm", &id, "--dry-run"]);
    // The child enters `cwd` before this runs, and then loses the search of its parent, as it would
    // to a `chmod` from another shell.
    let lock = std::ffi::CString::new(parent.as_os_str().as_bytes()).unwrap();
    // SAFETY: `chmod` is async-signal-safe, and `lock` is owned by the closure.
    unsafe {
        cmd.pre_exec(move || match libc::chmod(lock.as_ptr(), 0o000) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
    let out = cmd.output();
    search(0o700);
    let out = out.expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot be resolved"), "{err}");
    assert!(!err.lines().any(|l| l.starts_with(forged)), "{err}");
}

/// What `sbx projects` names on stderr is written out. A tree is a directory under the data
/// directory, so its name can hold a line break when made by hand, as can an id as typed and the
/// data directory itself; each would otherwise start a line that reads as sbx's own.
#[test]
fn what_sbx_projects_names_on_stderr_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("x\n{forged}");
    let stderr = |out: std::process::Output| String::from_utf8_lossy(&out.stderr).into_owned();
    let mut rows = Vec::new();

    // A `projects` that is not a directory fails the listing and the sweep, which name the
    // directory they could not read. The data directory is short, so it stays inside what a socket
    // path leaves it, and the line it would start reads `sbx:/…`.
    for (verb, phrase) in [
        (&["projects", "list"][..], "cannot be listed"),
        (&["projects", "rm", "--dead"], "cannot be swept"),
    ] {
        let fx = Project::new("projects");
        let data = fx.data_home.path().join("\nsbx:");
        std::fs::create_dir_all(data.join("sbx")).unwrap();
        std::fs::write(data.join("sbx/projects"), b"").unwrap();
        let mut cmd = fx.cmd(verb);
        cmd.env("XDG_DATA_HOME", &data);
        rows.push((phrase, "sbx:", stderr(cmd.output().expect("spawn sbx"))));
    }

    // A marker that is there and names nothing leaves its tree to a removal by name, which the line
    // spells with the tree's directory and its id.
    let fx = Project::new("projects");
    let tree = fx.make_tree(&odd, None);
    std::fs::write(tree.join("project"), b"").unwrap();
    let out = fx.run(&["projects", "rm", "--dead"]);
    rows.push(("cannot read the marker of", forged, stderr(out)));

    // Store roots that cannot be listed are named by the id as typed.
    let fx = Project::new("projects");
    fx.make_tree(&odd, None);
    let roots = fx.data_home.path().join("sbx/gcroots/projects");
    std::fs::create_dir_all(&roots).unwrap();
    std::fs::write(roots.join(&odd), b"").unwrap();
    let out = fx.run(&["projects", "show", &odd]);
    rows.push(("has built cannot be shown", forged, stderr(out)));

    // So is a store lock that cannot be taken.
    let fx = Project::new("projects");
    let tree = fx.make_tree(&odd, None);
    std::fs::create_dir(tree.join("store.lock")).unwrap();
    let out = fx.run(&["projects", "rm", &odd]);
    rows.push(("cannot lock its store", forged, stderr(out)));

    // A launch holding that lock is waited for, by the lock's path.
    let fx = Project::new("projects");
    let tree = fx.make_tree(&odd, None);
    let cmd = fx.cmd(&["projects", "rm", &odd]);
    let err = common::behind_a_held_lock(cmd, &tree.join("store.lock"));
    rows.push(("waiting for the project's store lock", forged, err));

    let failed: Vec<_> = rows
        .into_iter()
        .filter(|(phrase, marker, err)| {
            !err.contains(phrase) || err.lines().any(|line| line.starts_with(marker))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A tree `sbx projects rm` cannot remove is named written out, whether a sweep found it or its id
/// was named: a directory under the data directory, whose name can hold a line break when made by
/// hand. A `projects` directory that refuses writes keeps each tree in it.
#[test]
fn a_tree_sbx_projects_rm_cannot_remove_is_written_out() {
    use std::os::unix::fs::PermissionsExt as _;
    let forged = "sbx: note: forged";
    let odd = format!("x\n{forged}");
    let swept = Project::new("projects");
    swept.make_tree(&odd, Some(&swept.proj.path().join("gone")));
    let named = Project::new("projects");
    named.make_tree(&odd, None);
    let mode = |m| {
        for fx in [&swept, &named] {
            let dir = fx.projects_dir();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
        }
    };
    mode(0o500);
    if std::fs::File::create(swept.projects_dir().join("probe")).is_ok() {
        mode(0o700);
        skip_incapable!("running as root, which removes from a directory its mode refuses");
        return;
    }
    let rows = [
        (
            swept.run(&["projects", "rm", "--dead", "--yes"]),
            "could not remove ",
        ),
        (named.run(&["projects", "rm", &odd]), "could not remove `"),
    ];
    mode(0o700);
    let failed: Vec<String> = rows
        .iter()
        .filter(|(out, phrase)| {
            let err = String::from_utf8_lossy(&out.stderr);
            !err.contains(phrase) || err.lines().any(|line| line.starts_with(forged))
        })
        .map(|(out, phrase)| format!("`{phrase}`: {}", text(out)))
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A path-shaped id is refused before any join reaches a recursive delete, and before any tree of
/// the batch goes: it is a usage error, as `show` reads the same ids, and a removal is destructive,
/// so a typo at the end must not cost the ids named ahead of it. Every shape is tried behind a real
/// id, and each wrong answer is collected before the test fails.
#[test]
fn rm_refuses_a_path_shaped_id_before_removing_anything() {
    let fx = Project::new("projects");
    let gone = fx.proj.path().join("gone");
    let mut wrong = Vec::new();
    for bad in ["../escape", "/etc", "../..", "a/b", "."] {
        let keep = fx.make_tree("keepkeepkeepkeep", Some(&gone));
        let out = fx.run(&["projects", "rm", "keepkeepkeepkeep", bad]);
        if out.status.code() != Some(2) || !text(&out).contains("invalid project id") {
            wrong.push(format!(
                "`{bad}`: exit {:?}, not a named usage error:\n{}",
                out.status.code(),
                text(&out)
            ));
        }
        if !keep.exists() {
            wrong.push(format!(
                "`{bad}`: the real id named ahead of it was removed"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The pid of a process that has run and been reaped — dead by construction, so a liveness check
/// classifies anything keyed by it as a leftover.
///
/// The program is resolved through `PATH` rather than named at `/bin/true`: the pid's only job is
/// to have existed and been reaped, and an FHS-less host (a nix profile, the sandbox this crate
/// builds) carries no `/bin`, where the hardcoded path failed the test before it asserted anything.
fn reaped_pid() -> u32 {
    let mut child = Command::new("true").spawn().expect("spawn true");
    let pid = child.id();
    let _ = child.wait();
    pid
}

/// The per-launch runtime files of a dead launch are swept by `sbx gc --all --prune`, and left
/// **untouched** by the dry run that merely reports them.
///
/// A unit test cannot hold the second half. The sweep function can be correct and still be called
/// from the wrong place: a launch-path helper `sbx gc` also runs would have a dry run delete what
/// it claims is merely reclaimable. Only driving the real binary pins it.
#[test]
fn gc_sweeps_dead_launch_runtime_files_but_never_on_a_dry_run() {
    let fx = Project::new("projects");
    let pid = reaped_pid();
    let sbx_data = fx.data_home.path().join("sbx");
    let egress = sbx_data.join("egress");
    let portal = sbx_data.join("portal").join(pid.to_string());
    std::fs::create_dir_all(&egress).unwrap();
    std::fs::create_dir_all(&portal).unwrap();

    // What a launch leaves when it ends on a signal: the MITM CA and its two sockets, plus the
    // portal's runtime directory. The stats file shares the directory and is what this test guards
    // the sweep against: the sweep classifies by name and pid alone, so it must never claim a
    // `stats-*` entry however dead that pid is.
    //
    // Folding a stats file into the rollup `sbx net stats` reads is a separate pass of the same
    // command, with its own coverage. The body written below is deliberately unparseable so that
    // pass leaves the file where it is, which keeps this test about the sweep and keeps it from
    // turning into a false alarm if the parser is ever loosened.
    let ca = egress.join(format!("ca-{pid}.pem"));
    let proxy = egress.join(format!("proxy-{pid}.sock"));
    let control = egress.join(format!("control-{pid}.sock"));
    let stats = egress.join(format!("stats-{pid}-12345"));
    for f in [&ca, &proxy, &control, &stats] {
        std::fs::write(f, b"x").unwrap();
    }

    // The dry run identifies them and changes nothing.
    let out = fx.run(&["gc", "--all"]);
    assert!(
        text(&out).contains("runtime files"),
        "a dry run should report the leftovers:\n{}",
        text(&out)
    );
    for f in [&ca, &proxy, &control, &stats, &portal] {
        assert!(
            f.exists(),
            "a dry run must remove nothing, but {} is gone:\n{}",
            f.display(),
            text(&out)
        );
    }

    // The prune removes exactly the four identified entries — file and directory alike.
    let out = fx.run(&["gc", "--all", "--prune"]);
    for f in [&ca, &proxy, &control, &portal] {
        assert!(
            !f.exists(),
            "the prune should have removed {}:\n{}",
            f.display(),
            text(&out)
        );
    }
    assert!(
        stats.exists(),
        "the sweep must never claim a `stats-*` name, whatever the pid:\n{}",
        text(&out)
    );
}

/// What a removal cut short left aside is counted by `sbx gc --all` and removed by `--prune`, in a
/// project's tree and in an app's: nothing launches there any more to do it.
#[test]
fn gc_all_removes_what_an_unfinished_removal_left() {
    let fx = Project::new("projects");
    let sbx_data = fx.data_home.path().join("sbx");
    let aside = ["projects/0123456789abcdef", "apps/demo"].map(|tree| {
        let aside = sbx_data
            .join(tree)
            .join(format!(".sbx-removing-{}", "0a".repeat(16)));
        std::fs::create_dir_all(aside.join("nix")).unwrap();
        std::fs::write(aside.join("nix/f"), vec![b'x'; 8192]).unwrap();
        aside
    });
    let home = sbx_data.join("apps/demo/home");
    std::fs::create_dir_all(&home).unwrap();

    let out = fx.run(&["gc", "--all"]);
    assert!(
        text(&out).contains("unfinished removals — 2 tree(s) left aside would be removed"),
        "{}",
        text(&out)
    );
    assert!(aside.iter().all(|dir| dir.join("nix/f").is_file()));

    let out = fx.run(&["gc", "--all", "--prune"]);
    assert!(
        text(&out).contains("unfinished removals — 2 tree(s) left aside removed, "),
        "{}",
        text(&out)
    );
    assert!(aside.iter().all(|dir| !dir.exists()), "{}", text(&out));
    assert!(home.is_dir(), "{}", text(&out));

    let out = fx.run(&["gc", "--all", "--prune"]);
    assert!(!text(&out).contains("unfinished"), "{}", text(&out));
}

/// The btrfs-progs a volume creation cut short left is counted by `sbx gc --all` and removed by
/// `--prune`: on a host that has settled where its data lives, no creation comes to clear it.
#[test]
fn gc_all_removes_what_an_unfinished_volume_creation_left() {
    let fx = Project::new("projects");
    let tools = fx.data_home.path().join("sbx/storage-tools");
    let left = tools.join("store/f");
    std::fs::create_dir_all(tools.join("store")).unwrap();
    std::fs::write(&left, vec![b'x'; 8192]).unwrap();

    let told = "unfinished volume creation — the btrfs-progs it left";
    let out = fx.run(&["gc", "--all"]);
    let said = text(&out);
    assert!(
        said.contains(&format!("{told} would be removed, ")),
        "{said}"
    );
    assert!(left.is_file(), "{said}");

    let out = fx.run(&["gc", "--all", "--prune"]);
    let said = text(&out);
    assert!(said.contains(&format!("{told} removed, ")), "{said}");
    assert!(!tools.exists(), "{said}");

    let out = fx.run(&["gc", "--all", "--prune"]);
    assert!(!text(&out).contains("volume creation"), "{}", text(&out));
}

/// Under `--all` a project store that was not swept does not fail a run that collected the shared
/// one. Where neither was, the run says so by its exit, and never that the collection ran: what
/// keeps both from being read here is the directory of the project trees.
#[test]
fn a_gc_that_collected_no_store_at_all_fails() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("projects");
    let trees = fx.projects_dir();
    std::fs::create_dir_all(&trees).unwrap();
    let mode = |m| std::fs::set_permissions(&trees, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    if std::fs::read_dir(&trees).is_ok() {
        skip_incapable!("running as root, which reads what its mode refuses");
        mode(0o700);
        return;
    }
    let out = fx.run(&["gc", "--all"]);
    mode(0o700);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains("collection ran"), "{}", text(&out));
}

/// `sbx gc --all` sweeps the **current project first** and collects the **shared store last**.
///
/// The order is load-bearing, not cosmetic. The sweep provisions this project's declared tools in
/// order to re-root them, and that provisioning re-materializes the pinned channel's flake source —
/// a large tree no gc root holds — in the shared store. Collecting the shared store first would
/// therefore measure a state the same command goes on to invalidate: the sweep would put back the
/// source the collection has just taken, so every run would leave an orphan behind and the next
/// `sbx gc --all` would report the very same reclaimable bytes.
///
/// Pinned on the two passes' own output, since nothing else observes which ran first. Only
/// **stdout** is read: `text()` concatenates stderr after stdout, which would not be chronological,
/// while both of these lines are `println!`s on the one stream.
#[test]
fn the_current_project_sweep_runs_before_the_shared_collection() {
    let fx = Project::new("projects");
    let out = fx.run(&["gc", "--all"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();

    // The sweep's own line, not the shared pass's: both are prefixed `sbx gc`, so key on the
    // sweep-only wording. The cwd is a bare fixture directory, so the sweep finds no store here.
    // That is found out before anything is asked of the host, so a sweep that does not say it is a
    // failure on every one of them.
    let Some(sweep) = stdout.find("no per-project store yet") else {
        panic!("the sweep should report itself:\n{}", text(&out));
    };
    let Some(shared) = stdout.find("shared store") else {
        // The mirror of the branch above, for the other pass. The collection needs `nix-store` to
        // read the store database at all and says so when it is absent; with only one of the two
        // passes able to run there is again no order to observe. The run reports this itself, so
        // the skip is keyed on its words rather than on the test probing the host separately.
        if text(&out).contains("nix-store not found") {
            skip_incapable!(
                "skipping the gc pass-ordering check: nix-store is not installed, so the \
                 shared-store collection cannot run"
            );
            return;
        }
        panic!(
            "the shared-store collection should report itself:\n{}",
            text(&out)
        );
    };
    assert!(
        sweep < shared,
        "the sweep must run before the shared collection, else it re-materializes what the \
         collection just took:\n{}",
        text(&out)
    );
}

/// The project `sbx gc` names is the directory it runs from, and a directory's name is any bytes:
/// a line break in it must not start a line that reads as sbx's own, and an escape sequence must
/// not reach the terminal. Run where no store was ever made, so the sweep stops at the line that
/// says so, before anything is provisioned.
#[test]
fn the_project_sbx_gc_names_is_written_out() {
    const FORGED: &str = "sbx: note: forged";
    let fx = Project::new("projects");
    let dir = fx.proj.path().join(format!("o\n{FORGED}\u{1b}[31m"));
    std::fs::create_dir(&dir).unwrap();
    let out = fx.run_in(&dir, &["gc"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success()
            && stdout.contains(&format!(
                "o\\x0a{FORGED}\\x1b[31m: no per-project store yet"
            ))
            && !stdout.lines().any(|line| line.starts_with(FORGED))
            && !stdout.contains('\x1b'),
        "{}",
        text(&out)
    );
}

/// `sbx gc` does not provision in order to discover it has nothing to reclaim.
///
/// The sweep needs a provisioned, re-rooted store to report truthfully — but only when there *is* a
/// store. For a project never launched there is nothing to reclaim, and the check that says so runs
/// before the preparation that provisions the base userland: after it, on a cold data directory,
/// `sbx gc` would download an entire toolchain and then print "nothing to reclaim".
///
/// Keyed on the base userland's gcroot directory, which provisioning creates and nothing else does.
#[test]
fn gc_provisions_nothing_for_a_project_that_has_no_store() {
    let fx = Project::new("projects");
    let out = fx.run(&["gc", "--all"]);
    assert!(
        text(&out).contains("no per-project store yet"),
        "a project with no store should report exactly that:\n{}",
        text(&out)
    );
    // Having nothing to reclaim is not an error. Pinned because the check returns before the
    // preparation runs, so this does not inherit the exit code of a host that cannot sandbox.
    assert!(
        out.status.success(),
        "nothing to reclaim should exit 0:\n{}",
        text(&out)
    );
    let base_roots = fx.data_home.path().join("sbx/gcroots/base");
    assert!(
        !base_roots.exists(),
        "gc provisioned the base userland ({}) only to report there was nothing to reclaim:\n{}",
        base_roots.display(),
        text(&out)
    );
}

/// `sbx gc` reclaims without provisioning the distribution a project declares.
///
/// The sweep decides what to keep from the locks on disk and the sessions that are live, so it
/// needs no userland at all. Fetching an image and running a project's build commands in order to
/// free space would be work done for a question that never asked for it, and on a project whose
/// derived tree does not exist yet it would create one before deciding whether it was worth
/// keeping.
///
/// Driven against a registry that cannot answer, which is what makes the two arms decisive. A
/// launch does stand on that userland, so it fails naming the refused connection; the sweep, in the
/// same project against the same declaration, exits cleanly. The control arm is what says the
/// declaration was in force at all: without it a sweep that provisioned nothing would be
/// indistinguishable from a configuration the launcher never read.
#[test]
fn gc_reclaims_without_provisioning_the_declared_distribution() {
    let fx = Project::new("projects");
    // Seeds the project store, which is what carries the sweep past its "no per-project store yet"
    // early return and into the preparation this test is about.
    probe_or_skip!(
        "the gc-provisions-no-distribution check",
        fx.run(&["run", "--", "true"])
    );

    // A registry that refuses rather than one that is slow: port 1 on loopback answers
    // `Connection refused` at once, so nothing here waits on a network or reaches one.
    fx.write_project("distro = \"oci:127.0.0.1:1/nope:latest\"\n");
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "sbx trust failed:\n{}",
        text(&trusted)
    );

    // The control arm. A launch runs *on* that userland, so the declaration reaches the provisioner
    // and the refusal is what comes back.
    let launched = fx.run(&["run", "--", "true"]);
    let launch_output = text(&launched);
    assert!(
        !launched.status.success(),
        "a launch on an unreachable image must fail:\n{launch_output}"
    );
    assert!(
        launch_output.contains("cannot provision") && launch_output.contains("Connection refused"),
        "the launch must fail on the refused registry connection:\n{launch_output}"
    );

    // And the sweep does not.
    let swept = fx.run(&["gc"]);
    let sweep_output = text(&swept);
    assert!(
        swept.status.success(),
        "a sweep must not need the declared userland:\n{sweep_output}"
    );
    assert!(
        !String::from_utf8_lossy(&swept.stderr).contains("cannot provision"),
        "the sweep provisioned the declared distribution:\n{sweep_output}"
    );
    // ...and it did run: a sweep that returned before deciding anything would also print no
    // provisioning error.
    assert!(
        String::from_utf8_lossy(&swept.stdout).contains("collectable now"),
        "the sweep must report what it would reclaim:\n{sweep_output}"
    );
}

#[test]
fn gc_is_inert_on_a_dry_run() {
    let fx = Project::new("projects");
    let dir = fx.make_tree("1234567890abcdef", Some(&fx.proj.path().join("gone")));
    // --gc with a preview must not run the shared-store collection; it says so and removes nothing.
    let out = fx.run(&["projects", "rm", "1234567890abcdef", "--dry-run", "--gc"]);
    assert!(out.status.success(), "dry-run --gc failed: {}", text(&out));
    assert!(dir.exists(), "a dry run must not remove:\n{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--gc runs the shared-store collection only when"),
        "should explain --gc is deferred on a preview:\n{}",
        text(&out)
    );
}

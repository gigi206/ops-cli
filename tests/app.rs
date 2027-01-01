//! Integration tests for the host-side `sbx app` verbs: what they report about an app, and what
//! they remove.
//!
//! `show` reports one app's realized-on-disk detail — its profile source, home size, and each
//! declared package annotated with whether it is actually installed (a `mise:` tool from the app
//! home, a `deb:` build from a project tree's pins, a `nix:` package from the project trees that
//! gcrooted it). `rm --purge` takes the installed homes away again, and must take exactly those:
//! not a second app's, and not the shared per-project store, which belongs to `sbx gc`.
//!
//! None of it launches a cage, so none of it needs a capable host: every fixture is fabricated
//! files under a redirected data dir. Which is what makes the reports and the removals assertable
//! here at all — an e2e that had to provision first could only skip on most machines.

#[macro_use]
mod common;
use common::project::Project;

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

impl Project {
    /// Fabricate a global app home with a mise tool installed at `<munged>/<version>/`.
    fn install_mise_tool(&self, app: &str, munged: &str, version: &str) {
        let ver = self.data_home.path().join(format!(
            "sbx/apps/{app}/home/.local/share/mise/installs/{munged}/{version}"
        ));
        std::fs::create_dir_all(&ver).unwrap();
        // Some bytes so the home has a non-zero size.
        std::fs::write(ver.join("bin"), vec![b'x'; 2048]).unwrap();
    }

    /// The global app home's mise installs dir.
    fn installs_dir(&self, app: &str) -> PathBuf {
        self.data_home
            .path()
            .join(format!("sbx/apps/{app}/home/.local/share/mise/installs"))
    }

    /// Record a tool's real backend token in its `.mise.backend.toml` (what mise writes).
    fn set_tool_token(&self, app: &str, munged: &str, token: &str) {
        let dir = self.installs_dir(app).join(munged);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".mise.backend.toml"),
            format!("short = \"{token}\"\nfull = \"{token}\"\n"),
        )
        .unwrap();
    }

    /// The global app home itself, the directory a cage runs with as `$HOME`.
    fn app_home(&self, app: &str) -> PathBuf {
        self.data_home.path().join(format!("sbx/apps/{app}/home"))
    }

    /// Fabricate a cache entry of a known size under the global app home's `.cache`.
    fn write_cache_entry(&self, app: &str, name: &str, bytes: usize) {
        let dir = self.app_home(app).join(".cache").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("blob"), vec![b'x'; bytes]).unwrap();
    }

    /// Fabricate a global app's per-project mise pool with a tool installed at `version`. The pool
    /// dir *is* mise's data dir, so `installs/` sits directly under it.
    fn install_pool_tool(&self, app: &str, tree: &str, munged: &str, version: &str) {
        let ver = self.data_home.path().join(format!(
            "sbx/projects/{tree}/apps/{app}/mise/installs/{munged}/{version}"
        ));
        std::fs::create_dir_all(&ver).unwrap();
        std::fs::write(ver.join("bin"), vec![b'x'; 2048]).unwrap();
    }

    /// Write the app home's mise `config.toml` (the `mise use` record).
    fn write_home_mise_config(&self, app: &str, body: &str) {
        let dir = self
            .data_home
            .path()
            .join(format!("sbx/apps/{app}/home/.config/mise"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), body).unwrap();
    }

    /// Fabricate a project tree whose `deb-packages.lock` pins `url`.
    fn pin_deb(&self, tree_id: &str, url: &str, hash: &str) {
        let dir = self.data_home.path().join("sbx/projects").join(tree_id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("deb-packages.lock"), format!("{url}\t{hash}\n")).unwrap();
    }

    /// Fabricate a warm flake out-link in a global app home — `home/.local/state/sbx/flake/<name>`
    /// pointing at a store path — the realized signal for a `flake:` package (the out-link symlink the
    /// launch leaves in the home; its target store path lives in the per-project store). The path
    /// mirrors the launch's write path (`binds::FLAKE_ROOTS_REL`).
    fn build_flake(&self, app: &str, name: &str, store_leaf: &str) {
        let dir = self
            .data_home
            .path()
            .join(format!("sbx/apps/{app}/home/.local/state/sbx/flake"));
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(format!("/nix/store/{store_leaf}"), dir.join(name)).unwrap();
    }

    /// Write one file of a portable catalogue laid out the way this repository ships its examples:
    /// `app/`, `bundle/` and `net-groups/` as siblings under one root. The import suggestions are
    /// derived from exactly that shape, so a fixture that flattened it would not exercise them.
    fn catalogue(&self, kind: &str, name: &str, body: &str) -> PathBuf {
        let dir = self.proj.path().join("catalogue").join(kind);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.toml"));
        std::fs::write(&path, body).unwrap();
        path
    }

    /// Fabricate a `nix:` package gcroot an app's launch left in a project tree —
    /// `gcroots/projects/<tree_id>/apps/<app>/<name>`, the per-tree realized signal for a
    /// host-provisioned `nix:` package. The gcroot is keyed on the package's **declared name** (the
    /// `[packages]` key), not its nixpkgs attribute, in the directory of the app that built it.
    fn build_nix(&self, tree_id: &str, app: &str, name: &str) {
        let dir = self
            .data_home
            .path()
            .join("sbx/gcroots/projects")
            .join(tree_id)
            .join("apps")
            .join(app);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), "").unwrap();
    }
}

/// Both streams, for a failure message and for an assertion that something appears on neither. A
/// refusal or a note is asserted on stderr itself, where a script reading stdout does not take it
/// for the verb's answer.
fn text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// `sbx app show <app> --json`, parsed, from a run that succeeded.
fn show_json(fx: &Project, app: &str) -> serde_json::Value {
    let out = fx.run(&["app", "show", app, "--json"]);
    assert!(
        out.status.success(),
        "sbx app show --json failed: {}",
        text(&out)
    );
    common::json_of(&out)
}

/// The array at `key` in an `app show --json` document, failing with the whole document when there
/// is none.
fn array<'a>(v: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("no `{key}` array in {v}"))
}

/// The package `backend` names in an `app show --json` document, failing with the whole document
/// when there is none.
fn package<'a>(v: &'a serde_json::Value, backend: &str) -> &'a serde_json::Value {
    array(v, "packages")
        .iter()
        .find(|p| p["backend"] == backend)
        .unwrap_or_else(|| panic!("no {backend} package in {v}"))
}

/// Assert that an `app show --json` document reads the package `backend` names as installed, with
/// `detail` in what it says about it, failing with the whole document.
fn assert_installed(v: &serde_json::Value, backend: &str, detail: &str) {
    let installed = &package(v, backend)["installed"];
    assert!(
        installed["state"] == "installed"
            && installed["detail"]
                .as_str()
                .is_some_and(|d| d.contains(detail)),
        "the {backend} package should read installed, `{detail}`: {v}"
    );
}

const DEB_URL: &str = "https://example.com/demo-app.deb";

/// A profile mixing all three "installed" cases: a `mise:` tool (app-home-scoped), a `deb:` build
/// (per-project, pinned), and a `nix:` package (per-project).
fn demo_profile() -> String {
    format!(
        "cmd = \"demo\"\n\n\
         [packages]\n\
         tool = \"mise:aqua:demo/tool\"\n\
         gui = \"deb:{DEB_URL}\"\n\
         core = \"nix:hello\"\n"
    )
}

/// A task that lists an interpreter is loaded and warned about where its app is shown, once for
/// each list that holds one: the task's own `spawn`, and a program's in its `[exec.<program>]`
/// section.
#[test]
fn an_interpreter_a_task_may_run_is_warned_about_under_the_list_that_holds_it() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo",
        "cmd = \"demo\"\n[task.t]\ncmd = [\"make\"]\nspawn = [\"ls\", \"/bin/bash\"]\n\
         [task.t.exec.ls]\nspawn = [\"python3\", \"cat\"]\n",
    );
    let out = fx.run_ok(&["app", "show", "demo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warned: Vec<_> = stderr
        .lines()
        .filter_map(|l| l.split_once("task `t`: "))
        .filter_map(|(_, said)| said.split_once(" — an interpreter concedes"))
        .map(|(list, _)| list)
        .collect();
    assert_eq!(
        warned,
        [
            "`spawn` lists `bash`",
            "`[exec.ls]`'s `spawn` lists `python3`"
        ],
        "{stderr}"
    );

    // It is that app's alone.
    fx.write_profile("other", "cmd = \"other\"\n");
    let other = fx.run_ok(&["app", "show", "other"]);
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(!stderr.contains("an interpreter concedes"), "{stderr}");
}

#[test]
fn show_reports_declared_vs_installed_across_backends() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());
    // mise:aqua:demo/tool munges to aqua-demo-tool on disk.
    fx.install_mise_tool("demo-app", "aqua-demo-tool", "1.2.3");
    fx.pin_deb("aaaaaaaaaaaaaaaa", DEB_URL, "sha256-DEADBEEFcafef00d");
    // The `nix:hello` package is keyed on its declared name `core`; gcroot it in the one tree.
    fx.build_nix("aaaaaaaaaaaaaaaa", "demo-app", "core");

    let out = fx.run(&["app", "show", "demo-app"]);
    assert!(out.status.success(), "sbx app show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);

    // The profile source is shown.
    assert!(s.contains("demo-app.toml"), "profile path missing:\n{s}");
    // The mise tool is installed at its concrete version (matched through the munge).
    assert!(
        s.contains("mise:aqua:demo/tool") && s.contains("installed 1.2.3"),
        "mise install status missing:\n{s}"
    );
    // The deb build is pinned in the one project tree, with its short hash.
    assert!(
        s.contains("pinned in 1 tree (DEADBEEF)"),
        "deb pin status missing:\n{s}"
    );
    // The nix package reports the concrete tree it is built in — the per-tree realized signal, not a
    // vague "per-project" deferral.
    assert!(
        s.contains("nix:hello") && s.contains("built in 1 tree"),
        "nix per-tree status missing:\n{s}"
    );
    // The size breakdown is present, and it is the home's own composition rather than a total: a
    // location line, then at least one entry carrying its share of the home.
    assert!(
        s.contains("disk:") && s.contains("global \u{b7} "),
        "size breakdown missing:\n{s}"
    );
    assert!(
        s.lines()
            .any(|l| l.trim_start().starts_with('.') && l.trim_end().ends_with('%')),
        "the home's composition is missing its entries:\n{s}"
    );
}

#[test]
fn show_json_carries_each_packages_installed_state() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());
    fx.install_mise_tool("demo-app", "aqua-demo-tool", "1.2.3");
    fx.pin_deb("bbbbbbbbbbbbbbbb", DEB_URL, "sha256-00112233abcdef");
    fx.build_nix("bbbbbbbbbbbbbbbb", "demo-app", "core");

    let v = show_json(&fx, "demo-app");

    assert_eq!(v["name"], "demo-app", "{v}");
    assert_installed(&v, "mise", "1.2.3");
    assert_eq!(package(&v, "deb")["installed"]["state"], "installed", "{v}");
    assert_installed(&v, "nix", "built in 1 tree");
    // The one installed tool is declared, so nothing is orphaned.
    assert!(
        array(&v, "orphans").is_empty(),
        "a declared installed tool must not be an orphan: {v}"
    );
}

#[test]
fn show_detects_a_remote_flake_built_into_the_per_project_store() {
    let fx = Project::new("app");
    // A profile whose only package is a remote flake. A remote `flake:` builds host-side into the
    // per-project store, gcrooted by its declared name (like `nix:`), not the cage home — so its
    // realized signal is the per-tree gcroot, which `sbx app show` reads via `nix_built_trees`.
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nagent = \"flake:github:foo/bar#default\"\n",
    );
    fx.build_nix("aaaaaaaaaaaaaaaa", "demo-app", "agent");

    let out = fx.run(&["app", "show", "demo-app"]);
    assert!(out.status.success(), "sbx app show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("flake:github:foo/bar#default") && s.contains("built in 1 tree"),
        "a store-built remote flake should read `built in <n> tree(s)`:\n{s}"
    );
    assert!(
        !s.contains("not installed"),
        "the flake must not read `not installed`:\n{s}"
    );

    assert_installed(&show_json(&fx, "demo-app"), "flake", "tree");
}

/// Two apps that give one name to two programs are each told what was built for them: one app's
/// root, or one the project's own launch left, says nothing of the other's program.
#[test]
fn show_reads_a_nix_package_as_built_only_for_the_app_that_rooted_it() {
    let fx = Project::new("app");
    fx.write_profile(
        "alpha",
        "cmd = \"hello\"\n\n[packages]\ncore = \"nix:hello\"\n",
    );
    fx.write_profile(
        "beta",
        "cmd = \"cowsay\"\n\n[packages]\ncore = \"nix:cowsay\"\n",
    );
    fx.build_nix("aaaaaaaaaaaaaaaa", "alpha", "core");
    let project_root = fx
        .data_home
        .path()
        .join("sbx/gcroots/projects/aaaaaaaaaaaaaaaa/core");
    std::fs::write(project_root, "").unwrap();

    let core = |app: &str| {
        let out = fx.run(&["app", "show", app]);
        assert!(out.status.success(), "sbx app show {app}: {}", text(&out));
        let s = String::from_utf8_lossy(&out.stdout).into_owned();
        s.lines()
            .find(|l| l.contains("core -> nix:"))
            .unwrap_or_else(|| panic!("no core line for {app}:\n{s}"))
            .to_string()
    };
    let alpha = core("alpha");
    assert!(alpha.contains("built in 1 tree"), "{alpha}");
    let beta = core("beta");
    assert!(
        beta.contains("not installed"),
        "`beta` built nothing under `core`, whatever `alpha` or the project rooted there: {beta}"
    );
}

/// The project trees' `nix:` roots that cannot be listed are not trees where nothing is built:
/// `app show` names the directory and fails, rather than report a built package `not installed`.
#[test]
fn show_fails_when_the_nix_roots_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\ncore = \"nix:hello\"\n",
    );
    fx.build_nix("aaaaaaaaaaaaaaaa", "demo-app", "core");
    let roots = fx.data_home.path().join("sbx/gcroots/projects");
    let mode = |m| std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(m));
    mode(0o000).unwrap();
    if std::fs::read_dir(&roots).is_ok() {
        mode(0o700).unwrap();
        skip_incapable!("running as root, which reads a directory its mode refuses");
        return;
    }
    let out = fx.run(&["app", "show", "demo-app"]);
    mode(0o700).unwrap();

    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("cannot read {}: ", roots.display())),
        "the directory that was not read must be named: {}",
        text(&out)
    );
}

/// The same for one tree whose roots cannot be read, among trees that can.
#[test]
fn show_fails_when_a_trees_nix_roots_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\ncore = \"nix:hello\"\n",
    );
    fx.build_nix("aaaaaaaaaaaaaaaa", "demo-app", "core");
    let tree = fx
        .data_home
        .path()
        .join("sbx/gcroots/projects/aaaaaaaaaaaaaaaa");
    let mode = |m| std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(m));
    mode(0o000).unwrap();
    if std::fs::read_dir(&tree).is_ok() {
        mode(0o700).unwrap();
        skip_incapable!("running as root, which reads a directory its mode refuses");
        return;
    }
    let out = fx.run(&["app", "show", "demo-app"]);
    mode(0o700).unwrap();

    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!(
            "cannot read {}: ",
            tree.join("apps/demo-app").display()
        )),
        "the directory that was not read must be named: {}",
        text(&out)
    );
}

#[test]
fn show_detects_an_inline_flake_built_into_the_home() {
    let fx = Project::new("app");
    // An inline `[flakes.<name>]` flake builds in-cage into a home out-link exactly like a `flake:`
    // package (keyed `<name>-<hash>`), so its realized signal is that warm out-link — not the vague
    // "per-project" the catch-all would otherwise report.
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[flakes.agent]\nattr = \"default\"\nflake = \"{ outputs = { self }: {}; }\"\n",
    );
    // The launch names an inline flake's out-link `<name>-<hash>`, the hash sixteen lowercase hex
    // digits; `flake_built` matches it by the declared name and that shape, so a hash-suffixed link
    // stands in for a real build.
    fx.build_flake(
        "demo-app",
        "agent-0f1e2d3c4b5a6978",
        "abcd1234abcd1234abcd1234abcd1234abcd1234-agent-2.0",
    );

    let out = fx.run(&["app", "show", "demo-app"]);
    assert!(out.status.success(), "sbx app show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("built agent-2.0"),
        "an inline flake's warm out-link should read `built <pname-version>`, not per-project:\n{s}"
    );

    // `installed`, not `per-project` — the decisive check that FlakeInline is read via its out-link.
    assert_installed(&show_json(&fx, "demo-app"), "flake", "agent-2.0");
}

#[test]
fn show_lists_installed_tools_no_declaration_accounts_for() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());
    // The declared tool is installed…
    fx.install_mise_tool("demo-app", "aqua-demo-tool", "1.2.3");
    // …and a second tool sits in the home that the profile does not declare (a leftover or a
    // dependency mise pulled in), with its real backend token recorded.
    fx.install_mise_tool("demo-app", "npm-extra-thing", "9.9.9");
    fx.set_tool_token("demo-app", "npm-extra-thing", "npm:extra-thing");

    let out = fx.run(&["app", "show", "demo-app"]);
    assert!(out.status.success(), "sbx app show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("installed (undeclared):"),
        "the undeclared section should appear:\n{s}"
    );
    // Shown with the `mise:` backend prefix and its real provider token, like the packages section.
    assert!(
        s.contains("mise:npm:extra-thing") && s.contains("9.9.9"),
        "the undeclared tool should read `mise:<token>` with its version:\n{s}"
    );
    // The declared tool stays in the packages section, not repeated as undeclared.
    let undeclared = s.split("installed (undeclared):").nth(1).unwrap_or("");
    assert!(
        !undeclared.contains("aqua:demo/tool"),
        "a declared tool must not appear as undeclared:\n{s}"
    );

    // --json carries the orphan by the same `mise:`-prefixed name.
    let v = show_json(&fx, "demo-app");
    let orphans = array(&v, "orphans");
    assert_eq!(orphans.len(), 1, "one orphan: {v}");
    assert_eq!(orphans[0]["name"], "mise:npm:extra-thing", "{v}");
}

/// Each package line opens on the package's name: two `*:resolve` packages write the same
/// `backend:locator`, and only the name tells their lines apart, in the text as in `--json`.
#[test]
fn show_names_each_package_on_its_line() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nalpha-viewer = \"tarball:resolve\"\n\
         beta-editor = \"tarball:resolve\"\n\n\
         [tarball.alpha-viewer]\nresolve = [\"printf\", \"a\"]\n\n\
         [tarball.beta-editor]\nresolve = [\"printf\", \"b\"]\n",
    );

    let out = fx.run(&["app", "show", "demo-app"]);
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s
        .lines()
        .map(str::trim_start)
        .filter(|l| l.contains("tarball:resolve"))
        .collect();
    let unnamed: Vec<&str> = ["alpha-viewer", "beta-editor"]
        .into_iter()
        .filter(|name| {
            let head = format!("{name} -> tarball:resolve  ");
            lines.iter().filter(|l| l.starts_with(&head)).count() != 1
        })
        .collect();
    assert!(
        out.status.success() && lines.len() == 2 && unnamed.is_empty(),
        "unnamed {unnamed:?}: {}",
        text(&out)
    );

    let v = show_json(&fx, "demo-app");
    let mut names: Vec<&str> = array(&v, "packages")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["alpha-viewer", "beta-editor"], "{v}");
}

#[test]
fn show_marks_a_declared_but_unbuilt_package_not_installed() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());
    // No mise install, no deb pin: the launchable-but-unrealized state.

    let out = fx.run(&["app", "show", "demo-app"]);
    assert!(out.status.success(), "sbx app show failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("mise:aqua:demo/tool") && s.contains("not installed"),
        "an unbuilt mise tool should read `not installed`:\n{s}"
    );
    // A `nix:` package no tree has gcrooted reads `not installed` too — not a false "built
    // per-project" for a build that never happened.
    let nix_line = s
        .lines()
        .find(|l| l.contains("nix:hello"))
        .unwrap_or_else(|| panic!("no nix:hello line:\n{s}"));
    assert!(
        nix_line.contains("not installed"),
        "an unbuilt nix package should read `not installed`, got: {nix_line}"
    );
    assert!(
        s.contains("not launched yet"),
        "an app with no home should report it:\n{s}"
    );
}

#[test]
fn show_of_an_unknown_app_fails_and_lists_the_declared_ones() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());

    let out = fx.run(&["app", "show", "nope"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unknown app is a usage error: {}",
        text(&out)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    let s = text(&out);
    assert!(
        err.contains("no app named"),
        "missing not-found message:\n{s}"
    );
    assert!(
        err.contains("demo-app"),
        "should list the declared apps:\n{s}"
    );
}

/// A profile the load dropped leaves its app undeclared, and the verbs that then refuse the name
/// say why: the file is there, and `sbx app ls` lists it.
#[test]
fn an_app_whose_profile_could_not_be_loaded_is_refused_with_the_reason() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());
    fx.write_profile("broken", "cmd = [\"true\"\n");

    for args in [
        &["config", "show", "--app", "broken"][..],
        &["app", "show", "broken"],
        &["app", "prune", "broken"],
        &["app", "run", "broken"],
    ] {
        let out = fx.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
        assert!(
            err.contains("no app named") && err.contains("demo-app"),
            "{args:?} refuses the name and lists the apps declared: {err}"
        );
        assert!(
            err.lines()
                .any(|l| l.contains("ignoring profile") && l.contains("broken.toml")),
            "{args:?} says which file was dropped: {err}"
        );
    }

    // With every file loaded, the same refusals have nothing more to say.
    std::fs::remove_file(fx.profile_path("broken")).unwrap();
    for args in [
        &["config", "show", "--app", "broken"][..],
        &["app", "show", "broken"],
        &["app", "run", "broken"],
    ] {
        let err = fx.run(args).stderr;
        let err = String::from_utf8_lossy(&err);
        assert!(
            err.contains("no app named") && !err.contains("warning"),
            "{args:?}: {err}"
        );
    }
}

/// `app show` on the home of an app whose profile the load dropped reports the home, and says that
/// what the app declares is not known rather than nothing. The home of an app no file declares is
/// reported as before.
#[test]
fn show_of_a_home_whose_profile_could_not_be_loaded_does_not_say_nothing_is_declared() {
    let fx = Project::new("app");
    fx.write_profile("broken", "cmd = [\"true\"\n");
    fx.install_mise_tool("broken", "pipx-demo", "1.0.0");
    fx.install_mise_tool("removed", "pipx-demo", "1.0.0");

    let out = fx.run_ok(&["app", "show", "broken"]);
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(
        shown.contains("packages: none read\n")
            && shown.contains("refused:  app `broken` has a profile")
            && shown.contains("  installed:\n"),
        "{shown}"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("ignoring profile") && err.contains("broken.toml"),
        "{err}"
    );

    let doc = common::json_of(&fx.run_ok(&["app", "show", "broken", "--json"]));
    assert!(
        doc["refused"]
            .as_str()
            .is_some_and(|why| why.contains("broken.toml")),
        "{doc}"
    );

    let out = fx.run_ok(&["app", "show", "removed"]);
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(
        shown.contains("packages: none declared")
            && shown.contains("installed (undeclared):")
            && !shown.contains("refused:"),
        "{shown}"
    );

    // Nor is it known while the project's own file cannot be read, which may declare the app.
    fx.write_project("[app.removed]\ncmd = [\"true\"\n");
    let shown = fx.run_ok(&["app", "show", "removed"]);
    let shown = String::from_utf8_lossy(&shown.stdout);
    assert!(
        shown.contains("packages: none read\n")
            && shown.contains("refused:  the project config exists but cannot be read")
            && shown.contains("  installed:\n"),
        "{shown}"
    );
}

/// An app a trusted layer defines with no command, and an untrusted project gives one, is refused
/// for want of a command with the trust gate's reason beside it.
#[test]
fn an_app_whose_command_the_trust_gate_held_back_is_refused_with_the_reason() {
    let fx = Project::new("app");
    fx.write_profile("ghost", "[network]\nmode = \"deny\"\n");
    fx.write_project("[app.ghost]\ncmd = [\"true\"]\n");

    let out = fx.run(&["app", "run", "ghost"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        err.contains("declares no command")
            && err.contains("`cmd` for an app a trusted layer defines"),
        "{err}"
    );
}

/// A profile with no `cmd` is told where a command goes — in the file the profile is actually in.
///
/// `sbx app import` refuses a `cmd`-less profile, but a launch reads the profile *directory*, not
/// the import record, so a file dropped there by hand reaches this refusal. Its remedy therefore has
/// to fit a profile's own shape: the fields sit at the top level, and asking for an `[app.<name>]`
/// table would ask for the very wrapper `validate_profile` tells the author to remove. The check is
/// on the file being named, which is what a reader opens.
#[test]
fn a_profile_with_no_command_is_told_where_the_command_goes() {
    let fx = Project::new("app");
    fx.write_profile("ghost", "[network]\nmode = \"deny\"\n");

    let out = fx.run(&["app", "run", "ghost"]);
    let err = String::from_utf8_lossy(&out.stderr);
    let s = text(&out);
    assert!(
        err.contains("declares no command"),
        "a profile with no cmd must be refused, not launched:\n{s}"
    );
    assert!(
        err.contains("apps/ghost.toml"),
        "the refusal must name the file that carries the profile:\n{s}"
    );

    // A `cmd` that names no program is none.
    for cmd in ["[]", "\"\"", "[\"\", \"--flag\"]"] {
        fx.write_profile(
            "ghost",
            &format!("cmd = {cmd}\n[network]\nmode = \"deny\"\n"),
        );
        let out = fx.run(&["app", "run", "ghost"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{cmd}: {}", text(&out));
        assert!(err.contains("declares no command"), "{cmd}: {err}");
    }

    // The project's table is named as TOML reads it: a dot in the name is the name's own.
    fx.write_profile("my.ghost", "[network]\nmode = \"deny\"\n");
    let out = fx.run(&["app", "run", "my.ghost"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("declares no command") && err.contains("`[app.\"my.ghost\"]` table"),
        "{err}"
    );
}

/// A learning flag does not soften a refusal. A learning run that ran exits with what its learning
/// did, whatever the app's status, but a launch refused before its app ran learned nothing, and the
/// refusal's own code is the answer. Exit 0 with the refusal on stderr would let
/// `sbx app run nope --net-learn && …` carry on as though rules had been reviewed.
#[test]
fn a_learning_run_refused_before_its_app_ran_keeps_the_refusals_code() {
    let fx = Project::new("app");
    fx.write_profile("ghost", "[network]\nmode = \"deny\"\n");

    for (args, code, said) in [
        (
            &["app", "run", "nope", "--net-learn"][..],
            2,
            "no app named `nope`",
        ),
        (
            &["app", "run", "nope", "--proc-learn", "--dry-run"][..],
            2,
            "no app named `nope`",
        ),
        (
            &["app", "run", "ghost", "--proc-learn"][..],
            1,
            "declares no command",
        ),
    ] {
        let out = fx.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(code),
            "`sbx {}` must keep its refusal's code:\n{stderr}",
            args.join(" ")
        );
        assert!(
            stderr.contains(said) && out.stdout.is_empty(),
            "`sbx {}` must be refused for its own reason, with nothing learned on stdout:\n{}",
            args.join(" "),
            text(&out)
        );
    }
}

/// A learning run whose rules the project config would not take is refused before its app is looked
/// at, whichever lens learns: what it learned would be lost with the run. The refusal names the two
/// flags that learn without that write, and neither they nor a plain launch meet it.
///
/// The app declares no command, so a run this gate lets through stops there, short of any cage.
#[test]
fn a_learning_run_that_could_not_write_its_rules_is_refused_before_its_launch() {
    let fx = Project::new("app");
    fx.write_profile("ghost", "[network]\nmode = \"deny\"\n");
    let config = fx.proj.path().join(".sbx.toml");
    let mise = fx.proj.path().join("mise.toml");
    let learning = [
        &["--net-learn"][..],
        &["--proc-learn", "-l"],
        &["--net-learn", "--proc-learn"],
    ];
    let writing_elsewhere = [
        &[][..],
        &["--net-learn", "--dry-run"],
        &["--proc-learn", "-g"],
    ];
    let mut failed = Vec::new();
    for (state, refused) in [
        ("absent", None),
        ("beside a mise file", Some("also trusts mise.toml")),
        ("untrusted", Some("is not trusted")),
        ("trusted", None),
    ] {
        let _ = std::fs::remove_file(&mise);
        match state {
            "beside a mise file" => std::fs::write(&mise, "[env]\nA = \"1\"\n").unwrap(),
            "untrusted" => std::fs::write(&config, "gpu = false\n").unwrap(),
            "trusted" => assert!(fx.run(&["trust", "--yes"]).status.success()),
            _ => {}
        }
        for (flags, refused) in learning
            .iter()
            .map(|flags| (flags, refused))
            .chain(writing_elsewhere.iter().map(|flags| (flags, None)))
        {
            let out = fx.run(&[&["app", "run", "ghost"][..], flags].concat());
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            let launched = err.contains("declares no command");
            let told = match refused {
                None => launched && out.status.code() == Some(1),
                Some(why) => {
                    !launched
                        && out.status.code() == Some(2)
                        && [why, "`-g`", "`--dry-run`"]
                            .iter()
                            .all(|said| err.contains(said))
                }
            };
            if !told || !out.stdout.is_empty() {
                failed.push(format!(
                    "{state}, {flags:?}: {}\n{}",
                    out.status,
                    text(&out)
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A learning run whose rules have no file to go to, under a name no profile can carry or with no
/// config directory, is refused before its app is looked up, as one the project config would refuse
/// is. A preview writes nothing, and goes on to the lookup.
#[test]
fn a_learning_run_whose_rules_have_no_file_is_refused_before_its_launch() {
    let fx = Project::new("app");
    let mut failed = Vec::new();
    for (name, homeless, said) in [
        ("a b", false, "cannot name one"),
        ("nope", true, "no global config directory"),
    ] {
        for flag in ["--net-learn", "--proc-learn"] {
            for preview in [false, true] {
                let mut args = vec!["app", "run", name, flag];
                args.push(if preview { "--dry-run" } else { "-g" });
                let mut cmd = fx.cmd(&args);
                if homeless {
                    cmd.env_remove("HOME").env_remove("XDG_CONFIG_HOME");
                }
                let out = cmd.output().expect("spawn sbx");
                let err = String::from_utf8_lossy(&out.stderr).into_owned();
                let refused = err.contains(said) && err.contains("the app was not launched");
                let told = match preview {
                    false => refused && out.status.code() == Some(1),
                    true => !refused && !err.contains("the app was not launched"),
                };
                if !told || !out.stdout.is_empty() {
                    failed.push(format!("{args:?}: {}\n{}", out.status, text(&out)));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// Each token `app run` refuses in its head is named, under the verb's own name: a second name,
/// text or not, an app name that is not text, whole or after an `=`, and a flag whose name is not
/// text. A refusal that only said what was wrong would leave the user to find which token it read;
/// one read through `to_str` could not name a token that is not text. Each refusal comes from the
/// parser, before any app is looked up or launched, and every case is checked before the test
/// fails.
#[test]
fn app_run_names_each_token_it_refuses() {
    use std::os::unix::ffi::OsStrExt as _;
    let fx = Project::new("app");
    let token = |bytes: &'static [u8]| std::ffi::OsStr::from_bytes(bytes);
    let rows: [(&[&std::ffi::OsStr], &str); 5] = [
        (
            &[token(b"nope"), token(b"zzz")],
            "sbx: app run takes a single name, and \"zzz\" is a second one",
        ),
        (
            &[token(b"nope"), token(b"caf\xe9")],
            "sbx: app run takes a single name, and \"caf\\xE9\" is a second one",
        ),
        (
            &[token(b"caf\xe9")],
            "sbx: app run: an app name must be valid text, and \"caf\\xE9\" is not",
        ),
        (
            &[token(b"a=\xe9")],
            "sbx: app run: an app name must be valid text, and \"a=\\xE9\" is not",
        ),
        (
            &[token(b"nope"), token(b"--x\xe9")],
            "sbx: unknown flag \"--x\\xE9\"",
        ),
    ];
    let mut wrong = Vec::new();
    for (args, said) in rows {
        let out = fx
            .cmd(&["app", "run"])
            .args(args)
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(2) || !stderr.contains(said) {
            wrong.push(format!("{args:?}: {}", text(&out)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n---\n"));
}

/// A demo-app fixture with one declared mise tool installed and one undeclared leftover, plus a home
/// mise config listing both — the shape `sbx app prune` acts on.
fn fixture_with_a_leftover() -> Project {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nkeep = \"mise:aqua:demo/keep\"\n",
    );
    // The declared tool (aqua:demo/keep munges to aqua-demo-keep) and an undeclared leftover.
    fx.install_mise_tool("demo-app", "aqua-demo-keep", "1.0.0");
    fx.set_tool_token("demo-app", "aqua-demo-keep", "aqua:demo/keep");
    fx.install_mise_tool("demo-app", "pipx-orphan", "0.9.0");
    fx.set_tool_token("demo-app", "pipx-orphan", "pipx:orphan");
    fx.write_home_mise_config(
        "demo-app",
        "[tools]\n\"aqua:demo/keep\" = \"latest\"\n\"pipx:orphan\" = \"latest\"\n",
    );
    fx
}

#[test]
fn prune_previews_the_undeclared_tool_by_provider_and_removes_nothing() {
    let fx = fixture_with_a_leftover();
    let out = fx.run(&["app", "prune", "demo-app"]);
    assert!(out.status.success(), "prune preview failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    // The undeclared tool is named by its real provider token, not the munged dir.
    assert!(
        s.contains("pipx:orphan") && s.contains("would prune"),
        "preview should list the undeclared tool: {s}"
    );
    assert!(
        !s.contains("aqua:demo/keep"),
        "the declared tool must not be pruned: {s}"
    );
    // Nothing was removed by the preview.
    assert!(
        fx.installs_dir("demo-app").join("pipx-orphan").is_dir(),
        "preview must not delete the install"
    );
}

/// The undeclared tools `sbx app show` lists for `app`.
fn undeclared(fx: &Project, app: &str) -> Vec<String> {
    let shown = common::json_of(&fx.run(&["app", "show", app, "--json"]));
    let orphans = shown["orphans"].as_array().unwrap();
    orphans
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect()
}

/// A launch equips what the baseline declares in the home of the app it runs, so neither `prune` nor
/// `show` takes such a tool for a leftover. A home whose app nothing declares any more is launched
/// over no baseline, and all it holds is one.
#[test]
fn a_tool_the_baseline_declares_is_no_leftover_of_an_app() {
    let fx = fixture_with_a_leftover();
    fx.write_global("[packages]\nshared = \"mise:pipx:orphan\"\n");
    fx.install_mise_tool("demo-app", "pipx-other", "0.1.0");
    fx.set_tool_token("demo-app", "pipx-other", "pipx:other");
    fx.install_mise_tool("former-app", "pipx-orphan", "0.9.0");
    fx.set_tool_token("former-app", "pipx-orphan", "pipx:orphan");

    assert_eq!(undeclared(&fx, "demo-app"), ["mise:pipx:other"]);
    assert_eq!(undeclared(&fx, "former-app"), ["mise:pipx:orphan"]);
    for (app, tool, kept) in [
        ("demo-app", "pipx-orphan", true),
        ("demo-app", "pipx-other", false),
        ("former-app", "pipx-orphan", false),
    ] {
        let out = fx.run(&["app", "prune", app, "--yes"]);
        assert!(out.status.success(), "{}", text(&out));
        let there = fx.installs_dir(app).join(tool).exists();
        assert_eq!(there, kept, "{app} {tool}: {}", text(&out));
    }
}

/// A tool declared with an alias or a version, or with `[options]`, is filed under its name alone by
/// mise, in the home and in its config. `show` reads it as installed and `prune` keeps it, its config
/// entry included, while the leftover beside it goes.
#[test]
fn a_tool_declared_with_options_or_a_version_is_no_leftover() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\n\
         opt = \"mise:github:Example-Org/opt-tool[version_prefix=v]\"\n\
         runtime = \"mise:demo-runtime@lts\"\n",
    );
    for (dir, token, version) in [
        (
            "github-example-org-opt-tool",
            "github:Example-Org/opt-tool",
            "7.8.27",
        ),
        ("demo-runtime", "demo-runtime", "24.22.3"),
        ("pipx-orphan", "pipx:orphan", "0.9.0"),
    ] {
        fx.install_mise_tool("demo-app", dir, version);
        fx.set_tool_token("demo-app", dir, token);
    }
    fx.write_home_mise_config(
        "demo-app",
        "[tools]\n\"github:Example-Org/opt-tool\" = { version = \"7.8.27\", version_prefix = \"v\" }\n\
         demo-runtime = \"lts\"\n\"pipx:orphan\" = \"0.9.0\"\n",
    );

    let shown = show_json(&fx, "demo-app");
    let details: Vec<&str> = array(&shown, "packages")
        .iter()
        .map(|p| p["installed"]["detail"].as_str().unwrap_or("not installed"))
        .collect();
    assert_eq!(
        details,
        ["installed 7.8.27", "installed 24.22.3"],
        "{shown}"
    );
    assert_eq!(undeclared(&fx, "demo-app"), ["mise:pipx:orphan"]);

    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    let installs = fx.installs_dir("demo-app");
    assert!(installs.join("github-example-org-opt-tool/7.8.27").is_dir());
    assert!(installs.join("demo-runtime/24.22.3").is_dir());
    assert!(!installs.join("pipx-orphan").exists());
    let config = fx.app_home("demo-app").join(".config/mise/config.toml");
    let config: toml::Table = std::fs::read_to_string(config).unwrap().parse().unwrap();
    let kept: Vec<&String> = config["tools"].as_table().unwrap().keys().collect();
    assert_eq!(kept, ["demo-runtime", "github:Example-Org/opt-tool"]);
}

/// An app's home is swept from whatever directory the verb runs in, and what is declared there is
/// what the projects it is launched in declare: the project of a home of its own, every project an
/// app was launched in for its global one, approved or not: as it stands, and as its approval would
/// have it. One whose configuration cannot be read, or that its tree names in no readable way,
/// leaves the home alone, and so does a home of a project that is gone; the global home does not
/// wait for a project that launches nothing any more.
#[test]
fn a_tool_another_project_declares_is_no_leftover_of_an_app() {
    let packages = "[packages]\nshared = \"mise:pipx:orphan\"\n";
    let bundled = "[app.demo-app]\nuse = [\"tools\"]\n";
    // What another launch of the project would equip in place of the shared package.
    let replaced = "[packages]\nshared = \"mise:pipx:another\"\n";
    let nothing = "gpu = true\n";
    #[derive(Debug)]
    enum Tree {
        /// The project's config, approved first in this other form when there is one.
        Config(&'static str, Option<&'static str>),
        NoConfig,
        Gone,
        Unnamed,
        UnreadableName,
    }
    use Tree::*;
    for global in [true, false] {
        // The baseline declares it as well where `replaced` is what the project says.
        for (project, baseline, kept, said) in [
            (Config(packages, None), false, true, None),
            (Config(bundled, None), false, true, None),
            (Config(replaced, None), true, true, None),
            (Config(nothing, None), false, false, None),
            (Config(packages, Some(nothing)), false, true, None),
            (Config(nothing, Some(packages)), false, false, None),
            (
                Config("gpu = [", None),
                false,
                true,
                Some((".sbx.toml", false)),
            ),
            (NoConfig, false, false, None),
            (
                Gone,
                false,
                !global,
                (!global).then_some(("gone or unknown", true)),
            ),
            (
                Unnamed,
                false,
                !global,
                (!global).then_some(("gone or unknown", true)),
            ),
            (
                UnreadableName,
                false,
                true,
                Some(("names no project", false)),
            ),
        ] {
            let fx = fixture_with_a_leftover();
            let bundles = fx.config_home.path().join("sbx/bundles");
            std::fs::create_dir_all(&bundles).unwrap();
            std::fs::write(bundles.join("tools.toml"), packages).unwrap();
            // The one the baseline declares is declared here too, unless this project replaces it.
            if baseline {
                fx.write_global(packages);
                std::fs::write(fx.proj.path().join(".sbx.toml"), replaced).unwrap();
                assert!(fx.run(&["trust", "--yes"]).status.success());
            }
            let other = fx.data_home.path().join("other");
            if !matches!(project, Gone) {
                std::fs::create_dir(&other).unwrap();
            }
            if let Config(config, approved) = project {
                let file = other.join(".sbx.toml");
                if let Some(approved) = approved {
                    std::fs::write(&file, approved).unwrap();
                    let trusted = fx.run(&["trust", file.to_str().unwrap(), "--yes"]);
                    assert!(trusted.status.success(), "{}", text(&trusted));
                }
                std::fs::write(&file, config).unwrap();
            }
            let tree = fx.data_home.path().join("sbx/projects/other");
            let app = tree.join("apps/demo-app");
            let installs = if global {
                // What every launch of the app leaves in the project's tree, whatever it equips.
                std::fs::create_dir_all(app.join("mise")).unwrap();
                fx.installs_dir("demo-app")
            } else {
                app.join("home/.local/share/mise/installs")
            };
            let tool = installs.join("pipx-orphan");
            std::fs::create_dir_all(tool.join("0.9.0")).unwrap();
            let token = "short = \"pipx:orphan\"\n";
            std::fs::write(tool.join(".mise.backend.toml"), token).unwrap();
            let name: Option<&[u8]> = match project {
                Unnamed => None,
                UnreadableName => Some(b""),
                _ => Some(other.as_os_str().as_bytes()),
            };
            if let Some(name) = name {
                std::fs::write(tree.join("project"), name).unwrap();
            }

            let shown = common::json_of(&fx.run(&["app", "show", "demo-app", "--json"]));
            let page = common::stdout_of(&fx.run(&["app", "show", "demo-app"]));
            let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
            let case = format!("global {global}, {project:?}: {}", text(&out));
            assert_eq!(tool.exists(), kept, "{case}");
            let fails = said.is_some_and(|(_, succeeds)| !succeeds);
            assert_eq!(out.status.success(), !fails, "{case}");
            let untold: Vec<_> = shown["untold"]
                .as_array()
                .unwrap()
                .iter()
                .map(|home| home["location"].as_str().unwrap())
                .collect();
            if let Some((word, _)) = said {
                let err = String::from_utf8_lossy(&out.stderr);
                let note = "undeclared mise tools are left alone";
                assert!(err.contains(word) && err.contains(note), "{case}");
                let home = if global { "global" } else { "project other" };
                assert_eq!(untold, [home], "{case}");
                // Listed apart, with the reason, since it may be one the project declares.
                let mut apart = page.lines().skip_while(|line| {
                    !line.starts_with(&format!("  installed ({home} home, may be declared): "))
                });
                assert!(
                    apart.next().is_some_and(|line| line.contains(word)),
                    "{page}"
                );
                assert!(
                    apart
                        .next()
                        .is_some_and(|line| line.contains("mise:pipx:orphan")),
                    "{page}"
                );
            } else {
                assert!(untold.is_empty(), "{case}: {shown}");
            }
            // Nothing is wrong with the app here, and what is listed as a leftover is one: in the
            // global home of the fixture it stays one whatever a project with its own home says.
            assert!(shown["refused"].is_null(), "{case}: {shown}");
            let listed = shown["orphans"].as_array().unwrap();
            assert_eq!(listed.is_empty(), global && kept, "{case}: {shown}");
        }
    }
}

/// Register a live session of `app` in the fixture's registry: a record for *this* process, which
/// is alive, so it survives the liveness pruning the registry does on every read.
#[track_caller]
fn register_live_session(fx: &Project, app: &str) {
    common::write_session_record(
        fx.data_home.path(),
        std::process::id(),
        &format!("global-app:{app}"),
        fx.proj.path(),
    );
}

#[test]
fn reset_yes_refuses_while_a_session_of_that_app_is_live() {
    // The most destructive form of the verb answers to the same guard as the narrowest one, and
    // the preview stays available under it because it deletes nothing.
    let fx = fixture_with_a_leftover();
    register_live_session(&fx, "demo-app");

    let out = fx.run(&["app", "prune", "demo-app", "--reset", "--yes"]);
    assert!(
        !out.status.success(),
        "a reset under a live session must refuse: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("live session"),
        "and say why: {}",
        text(&out)
    );
    assert!(
        fx.installs_dir("demo-app").join("pipx-orphan").is_dir(),
        "nothing may be deleted under the running agent"
    );

    let preview = fx.run(&["app", "prune", "demo-app", "--reset"]);
    assert!(
        preview.status.success(),
        "the preview deletes nothing, so a live session has nothing to refuse: {}",
        text(&preview)
    );
}

#[test]
fn reset_empties_every_home_and_pool_and_keeps_the_profile() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    // The declaration itself: an imported profile beside the global config, which is where an app
    // is declared — not a file under its data home.
    fx.write_profile("demo", &demo_profile());
    touch_under(&sbx_dir.join("apps/demo/home/.config/creds"));
    touch_under(&sbx_dir.join("apps/demo/home/.rustup/toolchain/bin/rustc"));
    // The per-project mise pool a global app self-equips into: part of "everything", or the app
    // comes back equipped in one project and bare in the next.
    touch_under(&sbx_dir.join("projects/testproj/apps/demo/mise/installs/node/22/bin/node"));
    // Another app, which the reset must not reach.
    touch_under(&sbx_dir.join("apps/other/home/.config/creds"));

    let out = fx.run(&["app", "prune", "demo", "--reset", "--yes"]);
    assert!(out.status.success(), "reset failed: {}", text(&out));

    let home = sbx_dir.join("apps/demo/home");
    assert!(home.is_dir(), "the home itself must survive its reset");
    assert_eq!(
        std::fs::read_dir(&home).unwrap().count(),
        0,
        "the home still holds something: {}",
        text(&out)
    );
    assert!(
        !sbx_dir
            .join("projects/testproj/apps/demo/mise/installs/node")
            .exists(),
        "the per-project mise pool survived the reset: {}",
        text(&out)
    );
    assert!(
        fx.profile_path("demo").exists(),
        "a reset keeps the declaration — removing it is `app rm --purge`"
    );
    assert!(
        sbx_dir.join("apps/other/home/.config/creds").exists(),
        "the reset reached another app"
    );
}

/// A prune deletes trees out of the very home a running session of this app is using: its `PATH`
/// entries and interpreters live in `installs/`, so a build in flight loses its tool mid-command.
/// The applying form is refused while such a session exists; the preview stays safe and stays
/// available.
#[test]
fn prune_yes_refuses_while_a_session_of_that_app_is_live() {
    let fx = fixture_with_a_leftover();
    register_live_session(&fx, "demo-app");

    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(
        !out.status.success(),
        "a prune under a live session must refuse: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("live session"),
        "and say why: {}",
        text(&out)
    );
    assert!(
        fx.installs_dir("demo-app").join("pipx-orphan").is_dir(),
        "nothing may be deleted under the running agent"
    );

    // The preview is unaffected: it deletes nothing, so there is nothing to refuse.
    let preview = fx.run(&["app", "prune", "demo-app"]);
    assert!(
        preview.status.success()
            && String::from_utf8_lossy(&preview.stdout).contains("would prune"),
        "the preview must still work: {}",
        text(&preview)
    );
}

#[test]
fn prune_yes_refuses_when_the_session_registry_cannot_be_read() {
    let fx = fixture_with_a_leftover();
    // A plain file where the registry's directory belongs, so `read_dir` answers `ENOTDIR`. That is
    // neither of the two states the scan already absorbs: a missing directory means no sessions,
    // and a single unreadable record is skipped so one bad entry cannot blank the answer. What is
    // left is the guard being unable to know, and the applying form has to refuse rather than read
    // it as an all-clear — the alternative deletes a running agent's interpreters.
    let sessions = fx.data_home.path().join("sbx/sessions");
    std::fs::create_dir_all(sessions.parent().unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&sessions);
    std::fs::write(&sessions, b"not a directory").unwrap();

    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(
        !out.status.success(),
        "an unreadable registry must refuse the apply: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot read the session registry"),
        "and say what it could not know: {}",
        text(&out)
    );
    assert!(
        fx.installs_dir("demo-app").join("pipx-orphan").is_dir(),
        "nothing may be deleted while liveness is unknown"
    );

    // `--all` refuses too. Its live-app semantics is skip-and-name, and naming requires knowing
    // which app is live: an unreadable registry cannot answer that for any of them, so sweeping
    // every app is the one reading that would delete the most under a running agent.
    let all = fx.run(&["app", "prune", "--all", "--yes"]);
    assert!(
        !all.status.success(),
        "the sweep must refuse on the same unreadable registry: {}",
        text(&all)
    );

    // The preview is unaffected: it deletes nothing, so it never asks the registry.
    let preview = fx.run(&["app", "prune", "demo-app"]);
    assert!(
        preview.status.success()
            && String::from_utf8_lossy(&preview.stdout).contains("would prune"),
        "the preview must still work: {}",
        text(&preview)
    );
}

#[test]
fn prune_yes_removes_the_undeclared_tool_and_its_config_entry_only() {
    let fx = fixture_with_a_leftover();
    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(out.status.success(), "prune --yes failed: {}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("pruned 1"),
        "should report the removal: {}",
        text(&out)
    );
    // The undeclared install is gone; the declared one stays.
    assert!(
        !fx.installs_dir("demo-app").join("pipx-orphan").exists(),
        "the undeclared install should be removed"
    );
    assert!(
        fx.installs_dir("demo-app").join("aqua-demo-keep").is_dir(),
        "the declared install must be kept"
    );
    // The config `[tools]` dropped the undeclared token, kept the declared one.
    let config = std::fs::read_to_string(
        fx.data_home
            .path()
            .join("sbx/apps/demo-app/home/.config/mise/config.toml"),
    )
    .unwrap();
    assert!(
        !config.contains("pipx:orphan"),
        "the undeclared token should be dropped from config:\n{config}"
    );
    assert!(
        config.contains("aqua:demo/keep"),
        "the declared token must remain in config:\n{config}"
    );
}

#[test]
fn prune_reports_nothing_when_all_installed_tools_are_declared() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nkeep = \"mise:aqua:demo/keep\"\n",
    );
    fx.install_mise_tool("demo-app", "aqua-demo-keep", "1.0.0");
    fx.set_tool_token("demo-app", "aqua-demo-keep", "aqua:demo/keep");

    let out = fx.run(&["app", "prune", "demo-app"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no undeclared mise tools"),
        "should report nothing to prune: {}",
        text(&out)
    );
}

/// An empty `--all` sweep names what it swept. Over apps that have a home and nothing to prune it
/// says every app with an installed home had nothing, and with no home at all it says there is
/// none. A sweep that left an app alone, here one a live session holds, says neither: its notes say
/// why, and "nothing to prune" would claim the app it did not look at. "no app" as the subject of a
/// sweep that found apps would read as there being none.
#[test]
fn an_empty_sweep_of_every_app_names_what_it_swept() {
    let fx = Project::new("app");
    let none = fx.run(&["app", "prune", "--all"]);
    let said = String::from_utf8_lossy(&none.stdout).into_owned();
    let mut wrong = Vec::new();
    if !none.status.success() || !said.contains("no app has an installed home") {
        wrong.push(format!("with no home: {}", text(&none)));
    }

    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nkeep = \"mise:aqua:demo/keep\"\n",
    );
    fx.install_mise_tool("demo-app", "aqua-demo-keep", "1.0.0");
    fx.set_tool_token("demo-app", "aqua-demo-keep", "aqua:demo/keep");
    let some = fx.run(&["app", "prune", "--all"]);
    let said = String::from_utf8_lossy(&some.stdout).into_owned();
    if !some.status.success()
        || !said.contains("every app with an installed home: no undeclared mise tools to prune.")
        || said.contains("no app")
    {
        wrong.push(format!("with a home: {}", text(&some)));
    }

    register_live_session(&fx, "demo-app");
    let held = fx.run(&["app", "prune", "--all", "--yes"]);
    if held.status.code() != Some(1)
        || String::from_utf8_lossy(&held.stdout).contains("to prune")
        || !String::from_utf8_lossy(&held.stderr).contains("a live session holds that home")
    {
        wrong.push(format!("with a live session: {}", text(&held)));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n---\n"));
}

/// Which tools are undeclared is read from the configuration, so a project file a launch refuses
/// as it stands says nothing about them: one that cannot be read declares no tool at all. The sweep
/// is left alone and says why, in the preview as with `--yes`; once the file reads again, the same
/// command sweeps.
#[test]
fn prune_leaves_the_tools_alone_while_the_file_that_declares_them_is_refused() {
    let fx = Project::new("app");
    let project = |extra: &str| {
        fx.write_project(&format!(
            "[app.demo-app]\ncmd = [\"demo\"]\n{extra}\n[app.demo-app.packages]\n\
             keep = \"mise:aqua:demo/keep\"\n"
        ));
        let out = fx.run(&["trust", "--yes"]);
        assert!(out.status.success(), "trust failed: {}", text(&out));
    };
    project("gpu = \"no\"");
    fx.install_mise_tool("demo-app", "aqua-demo-keep", "1.0.0");
    fx.set_tool_token("demo-app", "aqua-demo-keep", "aqua:demo/keep");
    fx.install_mise_tool("demo-app", "pipx-orphan", "0.9.0");
    fx.set_tool_token("demo-app", "pipx-orphan", "pipx:orphan");

    for args in [
        &["app", "prune", "demo-app"][..],
        &["app", "prune", "demo-app", "--yes"],
        &["app", "prune", "--all", "--yes"],
    ] {
        let out = fx.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        let s = text(&out);
        assert!(!out.status.success(), "{args:?}:\n{s}");
        assert!(
            err.contains(".sbx.toml"),
            "{args:?}: the file is named:\n{s}"
        );
        assert!(
            err.contains("the undeclared mise tools of demo-app are left alone"),
            "{args:?}:\n{s}"
        );
        assert!(
            !s.contains("would prune") && !s.contains("pruned"),
            "{args:?}:\n{s}"
        );
        assert!(!s.contains("no undeclared mise tools"), "{args:?}:\n{s}");
        for tool in ["aqua-demo-keep", "pipx-orphan"] {
            assert!(
                fx.installs_dir("demo-app").join(tool).is_dir(),
                "{args:?}: {tool}"
            );
        }
    }

    project("");
    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!fx.installs_dir("demo-app").join("pipx-orphan").exists());
    assert!(fx.installs_dir("demo-app").join("aqua-demo-keep").is_dir());
}

/// An app whose profile is there and could not be loaded is missing from the configuration, and
/// would read as declaring nothing: its sweep is left alone, by name and with `--all`, rather than
/// take the tools the profile declares.
#[test]
fn prune_leaves_alone_an_app_whose_profile_cannot_be_loaded() {
    let fx = fixture_with_a_leftover();
    fx.write_profile("demo-app", "cmd = \"demo\"\n\n[packages\n");
    for args in [
        &["app", "prune", "demo-app", "--yes"][..],
        &["app", "prune", "--all", "--yes"][..],
    ] {
        let out = fx.run(args);
        let s = text(&out);
        assert!(!out.status.success(), "{args:?}: {s}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("could not be loaded")
                && fx.installs_dir("demo-app").join("aqua-demo-keep").is_dir(),
            "{args:?} pruned the tools of an app it could not read: {s}"
        );
    }
}

/// The same app, declared by the project too: what the project adds is not what the app declares,
/// so its sweep is left alone, its launch is refused, and `app show` does not call what it declares
/// known. The project writes no `cmd`, so none of this can stand up a cage.
#[test]
fn an_app_whose_profile_cannot_be_loaded_is_not_the_projects_to_declare() {
    let fx = fixture_with_a_leftover();
    fx.write_profile("demo-app", "cmd = \"demo\"\n\n[packages\n");
    fx.write_project("[app.demo-app.env]\nX = \"1\"\n");

    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(
        !out.status.success() && fx.installs_dir("demo-app").join("aqua-demo-keep").is_dir(),
        "prune took the tools of an app it could not read: {}",
        text(&out)
    );

    let out = fx.run(&["app", "run", "demo-app"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        err.contains("app `demo-app`: has a profile")
            && err
                .lines()
                .any(|l| l.contains("ignoring profile") && l.contains("demo-app.toml")),
        "the refusal names the profile, and the reason it was not loaded: {err}"
    );

    let shown = fx.run_ok(&["app", "show", "demo-app"]);
    let shown = String::from_utf8_lossy(&shown.stdout);
    assert!(
        shown.contains("packages: none read") && shown.contains("refused:  app `demo-app` has"),
        "{shown}"
    );
}

/// An app whose bundle cannot be resolved is missing the tools the bundle declares, so its sweep is
/// left alone, while `--all` still sweeps the apps whose configuration reads whole.
#[test]
fn prune_all_leaves_alone_only_the_app_whose_bundle_is_missing() {
    let fx = fixture_with_a_leftover();
    fx.write_project("[app.bundled]\ncmd = [\"demo\"]\nuse = [\"tools\"]\n");
    let out = fx.run(&["trust", "--yes"]);
    assert!(out.status.success(), "trust failed: {}", text(&out));
    // What the missing bundle would have declared.
    fx.install_mise_tool("bundled", "aqua-demo-tool", "1.0.0");
    fx.set_tool_token("bundled", "aqua-demo-tool", "aqua:demo/tool");

    let out = fx.run(&["app", "prune", "--all", "--yes"]);
    let err = String::from_utf8_lossy(&out.stderr);
    let s = text(&out);
    assert!(!out.status.success(), "{s}");
    assert!(err.contains("bundled: uses bundle `tools`"), "{s}");
    assert!(
        err.contains("the undeclared mise tools of bundled are left alone"),
        "{s}"
    );
    assert!(fx.installs_dir("bundled").join("aqua-demo-tool").is_dir());
    assert!(
        !fx.installs_dir("demo-app").join("pipx-orphan").exists(),
        "{s}"
    );
    assert!(fx.installs_dir("demo-app").join("aqua-demo-keep").is_dir());
}

/// A named entry goes and the app stays signed in: `--drop` takes what it is told and reaches
/// nothing else, so login and session state under `.config` and `.local/share` survives. A declared
/// tool is not an entry anybody named, and stays installed.
#[test]
fn drop_yes_takes_the_named_entry_and_keeps_login_state() {
    let fx = fixture_with_a_leftover();
    fx.write_cache_entry("demo-app", "mise", 4096);
    let home = fx.app_home("demo-app");
    std::fs::create_dir_all(home.join(".local/share/demo-app")).unwrap();
    std::fs::write(home.join(".local/share/demo-app/session"), b"signed-in").unwrap();

    let out = fx.run(&["app", "prune", "demo-app", "--drop", ".cache/mise", "--yes"]);
    assert!(out.status.success(), "prune failed: {}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("home entry(ies)"),
        "the applied line must account for the entry: {}",
        text(&out)
    );
    assert!(
        !home.join(".cache/mise").exists(),
        "the cache entry must be gone"
    );
    assert!(
        home.join(".local/share/demo-app/session").exists(),
        "login state must survive a targeted drop"
    );
    assert!(
        fx.installs_dir("demo-app").join("aqua-demo-keep").is_dir(),
        "a declared tool is not an entry anybody named, and stays installed"
    );
}

/// `--all` stands instead of a name and covers every app that has an installed home, so the sweep
/// reaches an app the command line never mentions. Each line is attributed, since a report over
/// several apps that does not name them cannot be acted on.
#[test]
fn prune_all_sweeps_every_app_that_has_a_home() {
    let fx = fixture_with_a_leftover();
    fx.write_cache_entry("demo-app", "mise", 4096);
    fx.write_cache_entry("other-app", "npm", 2048);

    let out = fx.run(&["app", "prune", "--all", "--drop", ".cache"]);
    assert!(out.status.success(), "sweep failed: {}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("demo-app") && s.contains("other-app"),
        "each app's lines must be attributed to it: {s}"
    );
    assert!(
        s.contains("2 home entry(ies)"),
        "the sweep totals both apps' entries in one line: {s}"
    );
}

/// A sweep must not stop at the first app it may not touch: an app whose session is live is skipped
/// and named, the rest are still pruned, and the run exits non-zero so a script sees that the sweep
/// was not complete. Refusing outright, as the named form does, would let one running agent stand
/// between the user and every other app's home.
#[test]
fn prune_all_skips_a_live_app_names_it_and_still_sweeps_the_rest() {
    let fx = fixture_with_a_leftover();
    fx.write_cache_entry("demo-app", "mise", 4096);
    fx.write_cache_entry("other-app", "npm", 2048);
    register_live_session(&fx, "demo-app");

    let out = fx.run(&["app", "prune", "--all", "--drop", ".cache", "--yes"]);

    assert_eq!(
        out.status.code(),
        Some(1),
        "an incomplete sweep must exit non-zero: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .any(|l| l.contains("demo-app") && l.contains("live session")),
        "the skipped app must be named, with the reason: {}",
        text(&out)
    );
    assert!(
        fx.app_home("demo-app").join(".cache/mise/blob").exists(),
        "the live app's home must be left alone"
    );
    assert!(
        !fx.app_home("other-app").join(".cache").exists(),
        "every other app is still swept: {}",
        text(&out)
    );
}

/// Every verb that prints a size prints one counted from `st_blocks`, which is the data held and
/// not the space a removal returns. A figure read without that is a plan against a number that will
/// not materialise, so each surface that shows one has to carry the caveat: this pins the two that
/// report an app's footprint, alongside the prune total and the `sbx projects` footer.
#[test]
fn the_size_reporting_verbs_say_the_figure_is_data_not_reclaimed_space() {
    let fx = fixture_with_a_leftover();
    fx.write_cache_entry("demo-app", "mise", 4096);

    for args in [
        vec!["app", "list"],
        vec!["app", "show", "demo-app"],
        vec!["app", "prune", "demo-app", "--drop", ".cache"],
    ] {
        let out = fx.run(&args);
        assert!(out.status.success(), "{args:?} failed: {}", text(&out));
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains("sbx storage status"),
            "{args:?} prints sizes without saying what they mean:\n{s}"
        );
    }

    // Not in the JSON: a consumer reads `bytes` and compares them, and a sentence in a document is
    // something it would have to skip rather than something it can act on.
    let json = fx.run(&["app", "list", "--json"]);
    assert!(json.status.success(), "{}", text(&json));
    assert!(
        !String::from_utf8_lossy(&json.stdout).contains("storage status"),
        "the caveat is prose for a reader, not a field for a script"
    );
}

/// `--shared` replaces the caveat with the measurement: each app's `exclusive` bytes, read from the
/// file extents of the trees a purge removes. An app whose data no other tree references holds all
/// of it alone, and the plain listing carries no such figure, since it never read the extents.
#[test]
fn app_list_shared_reports_what_purging_each_app_frees() {
    let fx = fixture_with_a_leftover();
    // Large enough to sit in a data extent rather than inline in the metadata.
    fx.write_cache_entry("demo-app", "mise", 256 * 1024);

    let out = fx.run(&["app", "list", "--shared", "--json"]);
    // A filesystem without FIEMAP has no extents to report, and the listing refuses rather than
    // printing zeros that would read as a measurement. That is a host the measurement cannot run
    // on, so it is a skip, counted as one; any other failure is a failure.
    if !out.status.success()
        && String::from_utf8_lossy(&out.stderr).contains("does not report file extents (FIEMAP)")
    {
        skip_incapable!(
            "skipping: the fixtures' filesystem has no FIEMAP: {}",
            text(&out)
        );
        return;
    }
    assert!(out.status.success(), "{}", text(&out));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("a JSON document");
    assert_eq!(v["unreadable"], 0, "{v}");
    let demo = array(&v, "apps")
        .iter()
        .find(|a| a["name"] == "demo-app")
        .expect("demo-app is listed");
    let exclusive = demo["exclusive_bytes"].as_u64().expect("measured");
    assert!(
        exclusive >= 256 * 1024,
        "the blob is the app's alone, so its bytes are in the figure: {demo}"
    );

    let plain = fx.run(&["app", "list", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&plain.stdout).expect("a JSON document");
    assert!(
        array(&v, "apps")
            .iter()
            .all(|a| a["exclusive_bytes"].is_null()),
        "without --shared nothing was measured: {v}"
    );

    let human = fx.run(&["app", "list", "--shared"]);
    let s = String::from_utf8_lossy(&human.stdout);
    assert!(
        s.contains("exclusive") && s.contains("frees inside the filesystem"),
        "the row carries the figure and the footer says what it is:\n{s}"
    );
}

/// A global app's install pool is per project, so a version it equipped there stays behind when the
/// app's own activation record moves on: the tool is still declared and still current, and an older
/// copy of it sits in a pool nothing reaches. `--stale` is the only thing that reaches it, since
/// plain `prune` asks whether the *tool* is declared and this one is.
#[test]
fn prune_stale_drops_a_pool_version_no_activation_asks_for() {
    let fx = fixture_with_a_leftover();
    // The app's record names 2.0.0. Its home and its pool in a project each hold it, beside the 1.0.0
    // of an earlier launch.
    fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
    fx.install_mise_tool("demo-app", "aqua-demo-keep", "2.0.0");
    fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
    fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "2.0.0");
    let in_pool = fx
        .data_home
        .path()
        .join("sbx/projects/testproj/apps/demo-app/mise/installs/aqua-demo-keep");
    let pool = in_pool.join("1.0.0");
    let in_home = fx.installs_dir("demo-app").join("aqua-demo-keep");
    // The tree has to name a project that exists, or the pool is skipped: what that project's mise
    // file asks for is part of the answer, and it cannot be read once the directory is gone.
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();

    let preview = fx.run(&["app", "prune", "demo-app", "--stale"]);
    assert!(preview.status.success(), "{}", text(&preview));
    let s = String::from_utf8_lossy(&preview.stdout);
    // Under the heading of the pool, and not anywhere in the report: the home's own 1.0.0 is stale
    // too, and is named in it.
    let lines: Vec<&str> = s.lines().collect();
    let named = lines.windows(2).any(|pair| {
        pair[0] == "project testproj mise pool:"
            && pair[1].trim_start().starts_with("aqua-demo-keep@1.0.0 ")
            && pair[1].ends_with("(no activation asks for it)")
    });
    assert!(
        named && s.contains(" 2 stale version(s)"),
        "the preview must name the pool's version and why:\n{s}"
    );
    assert!(
        pool.exists() && in_home.join("1.0.0").exists(),
        "a preview removes nothing"
    );

    let applied = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(
        !pool.exists(),
        "the applied run removes it: {}",
        text(&applied)
    );
    assert!(
        !in_home.join("1.0.0").exists(),
        "and the home's own: {}",
        text(&applied)
    );
    for current in [&in_home, &in_pool] {
        assert!(
            current.join("2.0.0/bin").is_file(),
            "the version the record asks for is untouched in {}: {}",
            current.display(),
            text(&applied)
        );
    }
}

/// What a prune said of the apps it was run over: the lines naming a home and what went from it, and
/// the closing count and size, spelled alike for a preview and for the run that applies it.
fn prune_report(out: &std::process::Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| !line.starts_with("that is the size"))
        .map(|line| match line.strip_prefix("would prune ") {
            Some(rest) => rest
                .replace(" of data) — re-run with `--yes` to apply.", "")
                .replace(" (", " / "),
            None => line
                .trim_start_matches("pruned ")
                .replace(", freeing ", " / ")
                .replace(" of data.", ""),
        })
        .collect()
}

/// The preview is the number to look at before deciding, so each of its lines and its total are the
/// ones `--yes` gives. The steps of one prune each take from what the ones before left: an entry
/// inside a tool or a directory already taken is not counted again, and the record that says which
/// versions to keep is read before a step rewrites or removes it.
#[test]
fn a_prune_preview_says_what_the_applied_run_takes() {
    let blob = |dir: &std::path::Path| {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("blob"), vec![b'x'; 64 * 1024]).unwrap();
    };
    let fixture = || {
        let fx = fixture_with_a_leftover();
        fx.write_home_mise_config(
            "demo-app",
            "[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n\"pipx:orphan\" = \"0.9.0\"\n",
        );
        for version in [
            "aqua-demo-keep/1.0.0",
            "aqua-demo-keep/0.5.0/share",
            "pipx-orphan/0.8.0",
        ] {
            blob(&fx.installs_dir("demo-app").join(version));
        }
        let project = fx.data_home.path().join("sbx/projects/testproj");
        for version in [
            "demo-app/mise/installs/aqua-demo-keep/1.0.0",
            "demo-app/mise/installs/aqua-demo-keep/0.5.0",
            "next-app/mise/installs/pipx-orphan/0.9.0",
            "next-app/mise/installs/pipx-orphan/0.7.0",
            "next-app/mise/installs/pipx-orphan/0.6.0",
        ] {
            blob(&project.join("apps").join(version));
        }
        std::fs::write(
            project.join("project"),
            fx.proj.path().as_os_str().as_bytes(),
        )
        .unwrap();
        fx.write_profile("next-app", "cmd = \"demo\"\n");
        fx.write_home_mise_config("next-app", "[tools]\n\"pipx:orphan\" = \"0.7.0\"\n");
        fx
    };
    let orphan = "  pipx:orphan  ";
    let stale = |version: &str| format!("  aqua:demo/keep@{version}  ");
    let pool = |version: &str| format!("  pipx-orphan@{version}  ");
    let drop_in = ".local/share/mise/installs/aqua-demo-keep/0.5.0/share";
    let mut wrong = Vec::new();
    // Each selection, what its report has to name, with how many times, and what it may not.
    for (args, named, unnamed) in [
        (
            &["demo-app", "--stale"][..],
            vec![
                (orphan.to_string(), 1),
                (stale("0.5.0"), 1),
                ("  aqua-demo-keep@0.5.0  ".into(), 1),
            ],
            vec!["  pipx:orphan@".to_string()],
        ),
        (
            &["demo-app", "--stale", "--drop", ".local"],
            vec![
                (orphan.to_string(), 1),
                ("  .local  ".into(), 1),
                ("  aqua-demo-keep@0.5.0  ".into(), 1),
            ],
            vec!["  aqua:demo/keep@".to_string()],
        ),
        (
            &["demo-app", "--stale", "--drop", ".config"],
            vec![(stale("0.5.0"), 1), ("  aqua-demo-keep@0.5.0  ".into(), 1)],
            vec!["@1.0.0".to_string()],
        ),
        (
            &["demo-app", "--stale", "--drop", drop_in],
            vec![(format!("  {drop_in}  "), 1), (stale("0.5.0"), 1)],
            vec![],
        ),
        (
            &[
                "demo-app",
                "--drop",
                ".local/share/mise/installs/pipx-orphan/0.9.0",
            ],
            vec![(orphan.to_string(), 1)],
            vec!["pipx-orphan/0.9.0".to_string()],
        ),
        (
            &["--all", "--stale"],
            vec![(pool("0.6.0"), 1)],
            vec![pool("0.9.0"), pool("0.7.0")],
        ),
    ] {
        let fx = fixture();
        let args = [&["app", "prune"], args].concat();
        let preview = fx.run(&args);
        let applied = fx.run(&[&args[..], &["--yes"]].concat());
        let (said, done) = (prune_report(&preview), prune_report(&applied));
        let count = |what: &str| said.iter().filter(|line| line.contains(what)).count();
        if !preview.status.success()
            || !applied.status.success()
            || said != done
            || named.iter().any(|(what, times)| count(what) != *times)
            || unnamed.iter().any(|what| count(what) > 0)
        {
            wrong.push(format!(
                "{args:?}\npreview:\n{}applied:\n{}",
                text(&preview),
                text(&applied)
            ));
        }
        // Under `--all`, the record of an app pruned here may have been what kept a version of
        // another's: that version is for the next prune to say.
        let left = fx.run(&args);
        if args[2] != "--all" && !String::from_utf8_lossy(&left.stdout).contains("to prune.") {
            wrong.push(format!("{args:?} left something behind:\n{}", text(&left)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The note on the project's store does not claim a sweep: there may be no store to sweep yet, and a
/// sweep that could not run is said by its own message.
#[test]
fn sbx_app_rm_gc_claims_no_sweep_of_a_store_that_is_not_there() {
    let fx = Project::new("app");
    touch_under(&fx.data_home.path().join("sbx/apps/agent-one/home/state"));
    let out = fx.run(&["app", "rm", "agent-one", "--purge", "--gc"]);
    assert!(out.status.success(), "{}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("nothing to reclaim")
            && said.contains("run `sbx gc --prune` in the apps' other"),
        "{said}"
    );
    assert!(!said.contains("swept"), "{said}");
}

/// `--stale` deletes from a home the cage writes, and the cage writes both of its inputs: the pool
/// and the activation that says what is stale. A link planted above the pool must not point the
/// sweep at a directory of the host, so the verb reads the pool below the home following none.
#[test]
fn prune_stale_does_not_follow_a_link_planted_above_the_pool() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", "cmd = \"demo\"\n");
    let outside = fx.scratch().join("outside");
    std::fs::create_dir_all(outside.join("installs/victim/v1")).unwrap();
    std::fs::write(outside.join("installs/victim/v1/keep.txt"), b"mine").unwrap();
    let mise = fx
        .data_home
        .path()
        .join("sbx/apps/demo-app/home/.local/share/mise");
    std::fs::create_dir_all(mise.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&outside, &mise).unwrap();
    // Every version under `victim` is stale by this activation, which names one that is not there.
    fx.write_home_mise_config("demo-app", "[tools]\nvictim = \"none\"\n");

    let preview = fx.run(&["app", "prune", "demo-app", "--stale"]);
    assert!(preview.status.success(), "{}", text(&preview));
    assert!(
        !String::from_utf8_lossy(&preview.stdout).contains("victim"),
        "the preview must not offer a directory reached through the link: {}",
        text(&preview)
    );
    let applied = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(
        outside.join("installs/victim/v1/keep.txt").exists(),
        "the directory the link pointed at was deleted: {}",
        text(&applied)
    );
}

/// A pool's kept versions are the union of several files, the project's mise file among them. One
/// that is there and cannot be read leaves the pool alone and says so: reading it as empty would
/// narrow the union and delete the version it asks to keep.
#[test]
fn prune_stale_leaves_a_pool_alone_when_a_file_that_says_what_to_keep_is_refused() {
    let fx = fixture_with_a_leftover();
    fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
    fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();
    // The project asks for 1.0.0, in a file past the bound its mise files are read within.
    let mut asks = String::from("[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n#");
    asks.push_str(&"#".repeat(1024 * 1024));
    std::fs::write(fx.proj.path().join("mise.toml"), asks).unwrap();

    let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    assert!(
        fx.data_home
            .path()
            .join("sbx/projects/testproj/apps/demo-app/mise/installs/aqua-demo-keep/1.0.0")
            .exists(),
        "the version the refused file asks for was deleted: {}",
        text(&out)
    );
    assert!(!out.status.success(), "a sweep left undone is a failure");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("mise.toml") && err.contains("left alone"),
        "the note must name the file and what was not done: {err}"
    );
}

/// The project's `.sbx.toml` says which other files mise reads there, so one that cannot be read, or
/// does not parse, leaves the pool alone as a mise file does, and so does a file in a directory that
/// cannot be searched. A project with no `.sbx.toml`, or where a name of the way to a mise file is
/// a plain file, asks for nothing there and holds nothing back.
#[test]
fn prune_stale_leaves_a_pool_alone_when_the_config_that_names_a_mise_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let named = "mise_files = [\"tools/dev.toml\"]\n";
    for (config, mode, left_alone) in [
        (Some(named.to_string()), 0o755, None),
        (Some(format!("{named}gpu = [")), 0o755, Some(".sbx.toml")),
        (
            Some(format!("{named}#{}", "#".repeat(1024 * 1024))),
            0o755,
            Some(".sbx.toml"),
        ),
        (None, 0o755, None),
        (Some(named.to_string()), 0o000, Some("tools/dev.toml")),
    ] {
        let fx = fixture_with_a_leftover();
        let project = fx.proj.path();
        fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
        for version in ["0.5.0", "1.0.0"] {
            fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", version);
        }
        let tree = fx.data_home.path().join("sbx/projects/testproj");
        std::fs::write(tree.join("project"), project.as_os_str().as_bytes()).unwrap();
        // The added file asks for 1.0.0.
        let tools = project.join("tools");
        std::fs::create_dir(&tools).unwrap();
        let asks = "[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n";
        std::fs::write(tools.join("dev.toml"), asks).unwrap();
        std::fs::write(project.join("mise"), "a program\n").unwrap();
        match &config {
            Some(config) => std::fs::write(project.join(".sbx.toml"), config).unwrap(),
            None => _ = std::fs::remove_file(project.join(".sbx.toml")),
        }
        let set = |mode| std::fs::set_permissions(&tools, std::fs::Permissions::from_mode(mode));
        set(mode).unwrap();
        if mode == 0o000 && tools.join("dev.toml").exists() {
            set(0o755).unwrap();
            skip_incapable!("running as root, which searches a directory its mode refuses");
            return;
        }

        let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
        set(0o755).unwrap();
        let installs = tree.join("apps/demo-app/mise/installs/aqua-demo-keep");
        let kept = ["0.5.0", "1.0.0"].map(|version| installs.join(version).exists());
        let expected = match (&config, left_alone) {
            (_, Some(_)) => [true, true],
            (Some(_), None) => [false, true],
            (None, None) => [false, false],
        };
        assert_eq!(kept, expected, "{}", text(&out));
        assert_eq!(out.status.success(), left_alone.is_none(), "{}", text(&out));
        if let Some(file) = left_alone {
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains(file) && err.contains("left alone"), "{err}");
        }
    }
}

/// A tree whose record of its project is there and names none may belong to one that launches: its
/// pool and the app's home are left alone, with the record named. A tree with no record leaves its
/// own pool alone, and does not hold back the home.
#[test]
fn prune_stale_leaves_the_pools_alone_when_a_project_cannot_be_told() {
    for unreadable in [true, false] {
        let fx = fixture_with_a_leftover();
        fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
        fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
        let tree = fx.data_home.path().join("sbx/projects/testproj");
        if unreadable {
            std::fs::write(tree.join("project"), "").unwrap();
        }

        let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
        let pool = tree.join("apps/demo-app/mise/installs/aqua-demo-keep/1.0.0");
        let home = fx.installs_dir("demo-app").join("aqua-demo-keep/1.0.0");
        let kept = (pool.exists(), home.exists());
        assert_eq!(kept, (true, unreadable), "{}", text(&out));
        assert_eq!(out.status.success(), !unreadable, "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        let said = if unreadable {
            "testproj/project: the marker is empty"
        } else {
            "gone or unknown"
        };
        assert!(err.contains(said), "{err}");
    }
}

/// mise names a tool's directory by its own rule, which a token with capitals does not survive as
/// written: `github:vinhnx/VTCode` is installed as `github-vinhnx-vt-code`. With no recorded token
/// beside it, the declared tool is still recognised, and kept.
#[test]
fn prune_keeps_a_declared_tool_whose_directory_mise_named_from_capitals() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nvt = \"mise:github:vinhnx/VTCode\"\n",
    );
    fx.install_mise_tool("demo-app", "github-vinhnx-vt-code", "1.0.0");
    fx.write_home_mise_config(
        "demo-app",
        "[tools]\n\"github:vinhnx/VTCode\" = \"latest\"\n",
    );

    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        fx.installs_dir("demo-app")
            .join("github-vinhnx-vt-code")
            .is_dir(),
        "a declared tool was pruned: {}",
        text(&out)
    );
}

/// The same tool's specs are found for its pool's versions: one no activation asks for goes.
#[test]
fn prune_stale_reads_the_specs_of_a_tool_whose_directory_mise_named_from_capitals() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nvt = \"mise:github:vinhnx/VTCode\"\n",
    );
    fx.write_home_mise_config(
        "demo-app",
        "[tools]\n\"github:vinhnx/VTCode\" = \"2.0.0\"\n",
    );
    fx.install_pool_tool("demo-app", "testproj", "github-vinhnx-vt-code", "1.0.0");
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();

    let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        !fx.data_home
            .path()
            .join("sbx/projects/testproj/apps/demo-app/mise/installs/github-vinhnx-vt-code/1.0.0")
            .exists(),
        "a version no activation asks for was left: {}",
        text(&out)
    );
}

/// A pool the sweep keeps for a neighbour: `[apps] share_install_pools` lets another app of the
/// project resolve a tool out of this pool, and the app that depends on that most is one that never
/// installed anything itself, whose own pool holds no `installs` at all — most pools a launch
/// leaves hold only mise's `plugins`. What that neighbour's activation asks for is kept.
#[test]
fn prune_stale_keeps_what_a_neighbour_with_nothing_installed_asks_for() {
    let fx = fixture_with_a_leftover();
    fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
    fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();
    // The neighbour ran in the project and installed nothing of its own there.
    std::fs::create_dir_all(
        fx.data_home
            .path()
            .join("sbx/projects/testproj/apps/other-app/mise/plugins"),
    )
    .unwrap();
    fx.write_home_mise_config("other-app", "[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n");

    let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        fx.data_home
            .path()
            .join("sbx/projects/testproj/apps/demo-app/mise/installs/aqua-demo-keep/1.0.0")
            .exists(),
        "the version the neighbour asks for was deleted: {}",
        text(&out)
    );
}

/// The home of `demo-app` after a launch in the project of `fx`: its global one, or that of the
/// project.
fn home_after_a_launch(fx: &Project, global: bool) -> std::path::PathBuf {
    let tree = fx.data_home.path().join("sbx/projects/testproj");
    let home = if global {
        // What says the app was launched in the project: its pool there.
        std::fs::create_dir_all(tree.join("apps/demo-app/mise/plugins")).unwrap();
        fx.app_home("demo-app")
    } else {
        std::fs::create_dir_all(&tree).unwrap();
        tree.join("apps/demo-app/home")
    };
    std::fs::write(tree.join("project"), fx.proj.path().as_os_str().as_bytes()).unwrap();
    home
}

/// A tool the project's mise file asks for is no leftover of a home that serves the project, though
/// no `[packages]` names it: the next launch would look for it there. `show` does not list it as
/// undeclared, and `prune` keeps it, until no file asks. A file that is there and cannot be read
/// leaves the home as it is.
#[test]
fn prune_keeps_in_a_home_the_tools_a_projects_mise_file_asks_for() {
    for global in [true, false] {
        let fx = Project::new("app");
        fx.write_profile("demo-app", "cmd = \"demo\"\n");
        let home = home_after_a_launch(&fx, global);
        let installs = home.join(".local/share/mise/installs");
        let hold = |tool: &str| {
            std::fs::create_dir_all(installs.join(tool).join("1.0.0")).unwrap();
            std::fs::write(installs.join(tool).join("1.0.0/bin"), "x").unwrap();
        };
        let held = |tool: &str| installs.join(tool).exists();
        let asks = fx.proj.path().join("mise.toml");
        let prune = || fx.run(&["app", "prune", "demo-app", "--yes"]);

        for asked in [
            "\"aqua:demo/keep\" = \"1.0.0\"",
            "\"aqua:demo/keep[exe=demo]\" = \"latest\"",
        ] {
            hold("aqua-demo-keep");
            hold("aqua-demo-other");
            std::fs::write(&asks, "[tools\n").unwrap();
            let out = prune();
            assert!(!out.status.success(), "{asked}, {global}: {}", text(&out));
            assert!(text(&out).contains("mise.toml"), "{}", text(&out));
            assert!(held("aqua-demo-keep") && held("aqua-demo-other"));

            std::fs::write(&asks, format!("[tools]\n{asked}\n")).unwrap();
            let shown = text(&fx.run_ok(&["app", "show", "demo-app"]));
            assert!(shown.contains("aqua-demo-other"), "{asked}: {shown}");
            assert!(!shown.contains("aqua-demo-keep"), "{asked}: {shown}");
            let out = prune();
            assert!(out.status.success(), "{asked}, {global}: {}", text(&out));
            assert!(held("aqua-demo-keep"), "{asked}, {global}: {}", text(&out));
            assert!(!held("aqua-demo-other"), "{asked}: {}", text(&out));
        }

        std::fs::remove_file(&asks).unwrap();
        let out = prune();
        assert!(out.status.success(), "{global}: {}", text(&out));
        assert!(!held("aqua-demo-keep"), "{global}: {}", text(&out));
    }
}

/// A launch looks for the tools of its project's mise file in the app's home: a per-project home
/// holds them, and a global app takes one from its home before it installs its own. A version that
/// file asks for is kept in either, though the home's own record names another; without the file, the
/// record alone answers.
#[test]
fn prune_stale_keeps_in_a_home_what_a_projects_mise_file_asks_for() {
    for global in [true, false] {
        let fx = Project::new("app");
        fx.write_profile(
            "demo-app",
            "cmd = \"demo\"\n\n[packages]\nkeep = \"mise:aqua:demo/keep\"\n",
        );
        let home = home_after_a_launch(&fx, global);
        let tool = home.join(".local/share/mise/installs/aqua-demo-keep");
        for version in ["1.0.0", "2.0.0"] {
            std::fs::create_dir_all(tool.join(version)).unwrap();
            std::fs::write(tool.join(version).join("bin"), "x").unwrap();
        }
        std::fs::create_dir_all(home.join(".config/mise")).unwrap();
        std::fs::write(
            home.join(".config/mise/config.toml"),
            "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n",
        )
        .unwrap();
        let asks = fx.proj.path().join("mise.toml");
        std::fs::write(&asks, "[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n").unwrap();

        let prune = || fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
        let out = prune();
        assert!(out.status.success(), "global {global}: {}", text(&out));
        assert!(
            tool.join("1.0.0").is_dir(),
            "global {global}: the version the project asks for was deleted: {}",
            text(&out)
        );
        std::fs::remove_file(&asks).unwrap();
        let out = prune();
        assert!(out.status.success(), "global {global}: {}", text(&out));
        assert!(
            !tool.join("1.0.0").exists() && tool.join("2.0.0").is_dir(),
            "global {global}: {}",
            text(&out)
        );
    }
}

/// What `--yes` could not remove is named and fails the run, wherever it is and whichever form of
/// `prune` came to it: an app whose state is all still there is not one with nothing to prune.
#[test]
fn a_prune_names_what_it_could_not_remove_and_fails() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |at: &std::path::Path, m| {
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let home = "sbx/apps/demo-app/home";
    let installs = "sbx/apps/demo-app/home/.local/share/mise/installs";
    let keep = "sbx/apps/demo-app/home/.local/share/mise/installs/aqua-demo-keep";
    let pool = "sbx/projects/testproj/apps/demo-app/mise";
    let pool_keep = "sbx/projects/testproj/apps/demo-app/mise/installs/aqua-demo-keep";
    for (args, closed, named) in [
        (
            &["--reset"][..],
            home,
            "global home: cannot remove `.local`",
        ),
        (
            &["--drop", ".local"],
            home,
            "global home: cannot remove `.local`",
        ),
        (&[], installs, "global home: cannot remove `pipx:orphan`"),
        (
            &["--stale"],
            keep,
            "global home: cannot remove `aqua:demo/keep@1.0.0`",
        ),
        (
            &["--reset"],
            pool,
            "project testproj mise pool: cannot remove `installs`",
        ),
        (
            &["--stale"],
            pool_keep,
            "project testproj mise pool: cannot remove `aqua-demo-keep@1.0.0`",
        ),
    ] {
        let fx = fixture_with_a_leftover();
        fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
        fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
        let marker = fx.data_home.path().join("sbx/projects/testproj/project");
        std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();
        let closed = fx.data_home.path().join(closed);
        mode(&closed, 0o500);
        if std::fs::write(closed.join("probe"), "").is_ok() {
            skip_incapable!("running as root, which writes in a directory its mode refuses");
            return;
        }
        let out = fx.run(&[&["app", "prune", "demo-app", "--yes"], args].concat());
        mode(&closed, 0o700);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("sbx app prune: demo-app, {named}")),
            "{args:?}: {err}"
        );
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("to prune."),
            "{args:?}: {}",
            text(&out)
        );
    }
}

/// The project's apps are listed to find those neighbours. A listing that cannot be read leaves the
/// pool alone and says so: read as no neighbours, it would delete what one of them asks to keep.
#[test]
fn prune_stale_leaves_a_pool_alone_when_the_projects_apps_cannot_be_listed() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = fixture_with_a_leftover();
    fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
    fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
    fx.install_pool_tool("other-app", "testproj", "aqua-demo-keep", "1.0.0");
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();
    fx.write_home_mise_config("other-app", "[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n");
    // Searchable, so each app's pool is still reached by its name, but not readable.
    let apps = fx.data_home.path().join("sbx/projects/testproj/apps");
    let mode = |m| std::fs::set_permissions(&apps, std::fs::Permissions::from_mode(m));
    mode(0o300).unwrap();
    if std::fs::read_dir(&apps).is_ok() {
        mode(0o700).unwrap();
        skip_incapable!("running as root, which reads a directory its mode refuses");
        return;
    }
    let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    mode(0o700).unwrap();

    assert!(
        apps.join("demo-app/mise/installs/aqua-demo-keep/1.0.0")
            .exists(),
        "the version a neighbour asks for was deleted: {}",
        text(&out)
    );
    assert!(!out.status.success(), "a sweep left undone is a failure");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("cannot read {}: ", apps.display())) && err.contains("left alone"),
        "the note must name the listing and what was not done: {err}"
    );
}

/// The home's activation is the cage's to replace, with a FIFO among other things. `--stale` and
/// the tool sweep both read it; neither waits on it, and the pool is left alone.
#[test]
fn prune_stale_returns_when_the_activation_is_a_fifo() {
    let fx = fixture_with_a_leftover();
    let config = fx.app_home("demo-app").join(".config/mise/config.toml");
    std::fs::remove_file(&config).unwrap();
    common::make_fifo(&config);

    let mut child = fx
        .cmd(&["app", "prune", "demo-app", "--stale", "--yes"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sbx");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("`sbx app prune --stale` waited on the FIFO the cage left as its activation");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("is not a regular file"),
        "{}",
        text(&out)
    );
    assert!(
        fx.installs_dir("demo-app")
            .join("aqua-demo-keep/1.0.0")
            .is_dir(),
        "the home's own version is kept: {}",
        text(&out)
    );
}

/// An app can have a home in each project besides its global one, and `--stale` sweeps them all:
/// each version is listed under the home it is in, so the line says which project it comes from.
#[test]
fn prune_stale_lists_a_version_under_the_project_home_it_is_in() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\n[packages]\nkeep = \"mise:aqua:demo/keep\"\n",
    );
    let home = fx
        .data_home
        .path()
        .join("sbx/projects/testproj/apps/demo-app/home");
    let version = home.join(".local/share/mise/installs/aqua-demo-keep/1.0.0");
    std::fs::create_dir_all(&version).unwrap();
    std::fs::write(version.join("bin"), vec![b'x'; 2048]).unwrap();
    std::fs::create_dir_all(home.join(".config/mise")).unwrap();
    std::fs::write(
        home.join(".config/mise/config.toml"),
        "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n",
    )
    .unwrap();
    // What the project asks for is part of the answer. A tree that does not name its project cannot
    // be asked, so its version is left alone, and the run says that it was.
    let out = fx.run(&["app", "prune", "demo-app", "--stale", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(version.is_dir(), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("project testproj home: the project"),
        "{}",
        text(&out)
    );
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();

    let out = fx.run(&["app", "prune", "demo-app", "--stale"]);
    assert!(out.status.success(), "{}", text(&out));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("project testproj home:") && s.contains("1.0.0"),
        "the version must be listed under the project home it is in:\n{s}"
    );
    assert!(
        !s.contains("global home"),
        "there is no global home here:\n{s}"
    );
}

/// Without `--stale` the pool version is not in scope: the flag is what widens the verb, and a
/// `prune` that dropped versions by default would delete on a line that asked about tools.
#[test]
fn prune_leaves_a_stale_pool_version_alone_unless_asked() {
    let fx = fixture_with_a_leftover();
    fx.write_home_mise_config("demo-app", "[tools]\n\"aqua:demo/keep\" = \"2.0.0\"\n");
    fx.install_pool_tool("demo-app", "testproj", "aqua-demo-keep", "1.0.0");
    let marker = fx.data_home.path().join("sbx/projects/testproj/project");
    std::fs::write(&marker, fx.proj.path().as_os_str().as_bytes()).unwrap();

    let out = fx.run(&["app", "prune", "demo-app", "--yes"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        fx.data_home
            .path()
            .join("sbx/projects/testproj/apps/demo-app/mise/installs/aqua-demo-keep/1.0.0")
            .exists(),
        "a prune without --stale must not touch a pool version: {}",
        text(&out)
    );
}

/// The two selectors are alternatives, and a line carrying both leaves it unsaid which governs —
/// so it is refused rather than resolved by a precedence nobody can see on the command line.
#[test]
fn prune_refuses_a_name_and_all_together() {
    let fx = fixture_with_a_leftover();
    let out = fx.run(&["app", "prune", "demo-app", "--all"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not both"),
        "the refusal must say why: {}",
        text(&out)
    );
}

/// A profile is not self-contained: it names a bundle, and it may reference an egress group. Both
/// resolve against the global config, and an undeclared one is silent in the way that matters — an
/// absent tool, or dropped egress rules. These four exercise what the import says about it.
#[test]
fn import_names_the_bundle_file_that_sits_beside_the_profile() {
    let fx = Project::new("app");
    let bundle = fx.catalogue("bundle", "demo-tool", "[packages]\ntool = \"nix:hello\"\n");
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");

    let out = fx.run_with_path(&["app", "import"], &profile, &[]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    let t = text(&out);
    // The command as the reader must type it, with the file — not a `<file>` placeholder they then
    // have to go find. Assert the whole command, so a path that lost its directory still fails.
    assert!(
        err.contains(&format!("sbx bundle import {}", bundle.display())),
        "the remedy should name the sibling bundle file:\n{t}"
    );
}

#[test]
fn import_keeps_the_placeholder_when_no_file_backs_the_reference() {
    let fx = Project::new("app");
    // A file IS at the path the layout implies — it is just not a bundle. This is the case the
    // content gate exists for: the guess is plausible, and the import it would suggest fails. A
    // bundle carries no `cmd`, so an app profile filed under `bundle/` is refused.
    fx.catalogue(
        "bundle",
        "demo-tool",
        "cmd = \"demo\"\n[packages]\ntool = \"nix:hello\"\n",
    );
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");

    let out = fx.run_with_path(&["app", "import"], &profile, &[]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    let t = text(&out);
    assert!(
        err.contains("sbx bundle import <file>"),
        "an unbacked guess must fall back to the placeholder:\n{t}"
    );
    assert!(
        !t.contains("bundle/demo-tool.toml"),
        "the file that does not declare it must not be named:\n{t}"
    );
}

#[test]
fn import_reports_an_egress_group_the_profile_references_and_nothing_defines() {
    let fx = Project::new("app");
    let group = fx.catalogue(
        "net-groups",
        "demo-lane",
        "entries = [\"api.example.com\"]\n",
    );
    let profile = fx.catalogue(
        "app",
        "demo-app",
        "cmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"@demo-lane\"]\n",
    );

    let out = fx.run_with_path(&["app", "import"], &profile, &[]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    let t = text(&out);
    assert!(
        err.contains("@demo-lane")
            && err.contains(&format!("sbx net groups import {}", group.display())),
        "an undefined group must be named with the file that defines it:\n{t}"
    );
    // A table of that name in `sbx.toml` is ignored: what defines a group is its file.
    assert!(
        err.contains("`net-groups/`") && !err.contains("[network.groups]"),
        "the note names where a group is declared:\n{t}"
    );

    // Control: once the group is defined, the same import says nothing about it. Without this the
    // test above would pass on a warning printed unconditionally.
    assert!(
        fx.run_with_path(&["net", "groups", "import"], &group, &[])
            .status
            .success()
    );
    let again = fx.run_with_path(&["app", "import", "--force"], &profile, &[]);
    let t = text(&again);
    assert!(again.status.success(), "{t}");
    // Discriminate on the remedy, not on the group's name: the granted posture legitimately prints
    // `allow @demo-lane` on every import, so asserting the name is absent would assert nothing.
    assert!(
        !t.contains("sbx net groups import"),
        "a defined group must not be reported as missing:\n{t}"
    );
}

/// A `--force` import keeps the bytes it is about to drop, and refuses the whole import when it
/// cannot: for a copy it cannot *write*, and for one it cannot *read*. If the unreadable case fell
/// into the arm meaning "there is nothing to keep", the file would be overwritten with no copy and
/// nothing said — which is the one outcome the copy exists to prevent.
#[test]
fn a_forced_import_refuses_when_the_profile_it_would_replace_cannot_be_read() {
    let fx = Project::new("app");
    let dest = fx.profile_path("demo-app");
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    // Present and unreadable, for every uid: a read of a directory is `EISDIR`, where a mode of
    // `0o000` is simply ignored for root and would make this test a no-op there.
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("marker"), b"still here").unwrap();

    // Named so the import targets the very profile staged above (the stem is the app name).
    let source = fx.proj.path().join("demo-app.toml");
    std::fs::write(&source, "cmd = \"new\"\n").unwrap();

    let out = fx.run_with_path(&["app", "import", "--force"], &source, &[]);
    assert!(
        !out.status.success(),
        "a profile that cannot be read must refuse the import: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nothing was overwritten"),
        "and say what was left alone: {}",
        text(&out)
    );
    assert!(
        dest.join("marker").exists(),
        "what was there must be exactly as it was"
    );
}

/// A file whose name begins with `-` would import as an app every `sbx app` verb reads as an
/// option, so that not even `sbx app rm` could name it again. The import refuses the name, says how
/// to give it another, and takes the one it is given.
#[test]
fn an_import_refuses_a_name_that_begins_with_a_dash() {
    let fx = Project::new("app");
    let source = fx.proj.path().join("-x.toml");
    std::fs::write(&source, "cmd = \"true\"\n").unwrap();

    let out = fx.run_with_path(&["app", "import", "--"], &source, &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a name beginning with `-` must be refused: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--as <name>"),
        "and the refusal must say how to name it: {}",
        text(&out)
    );
    assert!(!fx.profile_path("-x").exists(), "nothing was written");

    let renamed = fx.run_with_path(&["app", "import", "--as", "dashless", "--"], &source, &[]);
    assert!(
        renamed.status.success(),
        "the name `--as` gives is taken: {}",
        text(&renamed)
    );
    assert!(fx.profile_path("dashless").exists());
}

/// A `.sbx.toml` is a project's config wherever it sits, so no verb files a profile, a bundle or a
/// group under it, and none removes or lists one there: an import refuses the name, whether the
/// file or `--as` gives it, a global write for an app of that name is refused with the reason, and
/// a removal by that name leaves the project's file where it is.
#[test]
fn no_verb_files_or_removes_an_entry_under_a_project_configs_name() {
    for (import, dir, body) in [
        (&["app", "import"][..], "apps", "cmd = \"true\"\n"),
        (
            &["bundle", "import"][..],
            "bundles",
            "[packages]\ntool = \"nix:hello\"\n",
        ),
        (
            &["net", "groups", "import"][..],
            "net-groups",
            "entries = [\"api.example.com\"]\n",
        ),
    ] {
        let fx = Project::new("app");
        let dir = fx.config_home.path().join("sbx").join(dir);
        for (file, flags) in [(".sbx.toml", &[][..]), ("x.toml", &["--as", ".sbx"][..])] {
            let source = fx.proj.path().join(file);
            std::fs::write(&source, body).unwrap();
            let out = fx.run_with_path(&[import, flags].concat(), &source, &[]);
            assert_eq!(
                out.status.code(),
                Some(2),
                "{import:?} {file}: {}",
                text(&out)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("`.`/`..`/`.sbx`"),
                "{import:?} {file}: {}",
                text(&out)
            );
            assert!(!dir.exists(), "{import:?} {file}");
        }
    }

    let fx = Project::new("app");
    let sbx = fx.config_home.path().join("sbx");
    let out = fx.run(&["config", "set", "-g", "--app", ".sbx", "cmd", "x"]);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("`.sbx` cannot name one"),
        "{}",
        text(&out)
    );
    assert!(!sbx.join("apps").exists());
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
        std::fs::write(sbx.join(dir).join(".sbx.toml"), "gpu = true\n").unwrap();
    }
    let listed = fx.run(&["app", "list"]);
    assert!(listed.status.success(), "{}", text(&listed));
    assert!(!text(&listed).contains(".sbx"), "{}", text(&listed));
    let shown = fx.run(&["app", "show", ".sbx"]);
    assert_eq!(shown.status.code(), Some(2), "{}", text(&shown));
    assert!(
        String::from_utf8_lossy(&shown.stderr).contains("no app named \".sbx\"")
            && !text(&shown).contains(".sbx.toml"),
        "no profile is shown for it: {}",
        text(&shown)
    );
    for rm in [
        &["app", "rm", ".sbx"][..],
        &["app", "rm", ".sbx", "--purge"][..],
        &["bundle", "rm", ".sbx"][..],
    ] {
        let out = fx.run(rm);
        assert!(!out.status.success(), "{rm:?}: {}", text(&out));
    }
    for dir in ["apps", "bundles"] {
        assert!(sbx.join(dir).join(".sbx.toml").exists(), "{dir}");
    }

    // An app a project declares inline has no file of its own: the name is written, shown, and the
    // home such an app left is purged, the project's file beside the profiles untouched.
    let set = fx.run(&["config", "set", "--app", ".sbx", "cmd", "x"]);
    assert!(set.status.success(), "{}", text(&set));
    let shown = fx.run(&["app", "show", ".sbx"]);
    assert!(
        shown.status.success() && text(&shown).contains("inline (no imported profile)"),
        "{}",
        text(&shown)
    );
    let home = fx.data_home.path().join("sbx/apps/.sbx/home");
    std::fs::create_dir_all(&home).unwrap();
    let purged = fx.run(&["app", "rm", ".sbx", "--purge"]);
    assert!(purged.status.success(), "{}", text(&purged));
    assert!(!home.exists(), "{}", text(&purged));
    assert!(sbx.join("apps/.sbx.toml").exists());
}

/// A removal tells a name that has no profile, a usage error, from a profile it could not take off
/// the disk, a run that failed.
#[test]
fn app_rm_tells_an_absent_profile_from_one_it_cannot_remove() {
    let fx = Project::new("app");
    let absent = fx.run(&["app", "rm", "never-there"]);
    assert_eq!(absent.status.code(), Some(2), "{}", text(&absent));
    let err = String::from_utf8_lossy(&absent.stderr);
    assert!(
        err.contains("no imported profile 'never-there'")
            && err.contains("a project [app.never-there] overlay")
            && !err.contains("cannot remove"),
        "{err}"
    );
    let dotted = fx.run(&["app", "rm", "never.there"]);
    let err = String::from_utf8_lossy(&dotted.stderr);
    assert!(
        err.contains("a project [app.\"never.there\"] overlay"),
        "the table is named as TOML reads it: {err}"
    );

    std::fs::create_dir_all(fx.profile_path("in-the-way")).unwrap();
    let held = fx.run(&["app", "rm", "in-the-way"]);
    assert_eq!(held.status.code(), Some(1), "{}", text(&held));
    let err = String::from_utf8_lossy(&held.stderr);
    assert!(
        err.contains("cannot remove") && !err.contains("no imported profile"),
        "{err}"
    );
}

/// `--with-deps` takes a bundle's and a group's name from the profile it reads, not from the
/// command line. A profile that references one under a project config's name is refused before
/// anything is written, the file of that name beside it in the catalogue being no bundle and no
/// group.
#[test]
fn with_deps_writes_nothing_for_a_reference_to_a_project_configs_name() {
    for (body, what) in [
        ("cmd = \"x\"\nuse = [\".sbx\"]\n", "bundle name"),
        (
            "cmd = \"x\"\n[network]\nmode = \"deny\"\nallow = [\"@.sbx\"]\n",
            "group name",
        ),
    ] {
        let fx = Project::new("app");
        fx.catalogue("bundle", ".sbx", "[packages]\ntool = \"nix:hello\"\n");
        fx.catalogue("net-groups", ".sbx", "entries = [\"api.example.com\"]\n");
        let profile = fx.catalogue("app", "demo-app", body);
        let out = fx.run_with_path(&["app", "import", "--with-deps"], &profile, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{what}: {}", text(&out));
        assert!(
            err.contains(&format!("invalid {what} `.sbx`")) && err.contains("`.`/`..`/`.sbx`"),
            "{what}: {err}"
        );
        for dir in ["apps", "bundles", "net-groups"] {
            let dir = fx.config_home.path().join("sbx").join(dir);
            assert!(!dir.exists(), "{what}: {}", dir.display());
        }
    }
}

/// The same trap on the two other files an import names: a bundle or a group whose file name begins
/// with `-` would be filed under a name `sbx bundle` and `sbx net groups` read as an option. Both
/// imports refuse it and point at `--as`, take the name that gives, and refuse one it gives that is
/// no better, without pointing back at it.
#[test]
fn a_bundle_or_group_import_refuses_a_name_that_begins_with_a_dash() {
    for (verb, dir, body) in [
        (
            &["bundle", "import"][..],
            "bundles",
            "[packages]\ntool = \"nix:hello\"\n",
        ),
        (
            &["net", "groups", "import"][..],
            "net-groups",
            "entries = [\"api.example.com\"]\n",
        ),
    ] {
        let fx = Project::new("app");
        let source = fx.proj.path().join("-x.toml");
        std::fs::write(&source, body).unwrap();
        let dir = fx.config_home.path().join("sbx").join(dir);
        for (flags, points) in [(&["--"][..], true), (&["--as=.", "--"][..], false)] {
            let out = fx.run_with_path(&[verb, flags].concat(), &source, &[]);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.code(),
                Some(2),
                "`{verb:?} {flags:?}` must refuse the name: {}",
                text(&out)
            );
            assert!(
                err.contains("not beginning with `-`"),
                "`{verb:?} {flags:?}` must say why: {err}"
            );
            assert_eq!(
                err.contains("--as <name>"),
                points,
                "`{verb:?} {flags:?}` points at `--as` for a name the file gave: {err}"
            );
            assert!(!dir.exists(), "`{verb:?} {flags:?}` wrote nothing");
        }

        let renamed = fx.run_with_path(&[verb, &["--as", "dashless", "--"]].concat(), &source, &[]);
        assert!(
            renamed.status.success(),
            "the name `--as` gives is taken: {}",
            text(&renamed)
        );
        assert!(dir.join("dashless.toml").exists());
    }
}

#[test]
fn bundle_import_reports_the_groups_the_bundle_itself_references() {
    let fx = Project::new("app");
    // The majority case in the shipped catalogue: the group is referenced by the BUNDLE, which an
    // app profile cannot see into — `validate_profile` resolves nothing from disk. If this import
    // stays silent, the reference surfaces only as an app quietly reaching less than it names.
    let group = fx.catalogue(
        "net-groups",
        "demo-lane",
        "entries = [\"api.example.com\"]\n",
    );
    let bundle = fx.catalogue(
        "bundle",
        "demo-tool",
        "allow = [\"@demo-lane\"]\n[packages]\ntool = \"nix:hello\"\n",
    );

    let out = fx.run_with_path(&["bundle", "import"], &bundle, &[]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    let t = text(&out);
    assert!(
        err.contains("@demo-lane")
            && err.contains(&format!("sbx net groups import {}", group.display())),
        "the bundle's own group reference must be reported at its import:\n{t}"
    );
    assert!(
        err.contains("`net-groups/`") && !err.contains("[network.groups]"),
        "the note names where a group is declared:\n{t}"
    );
}

/// A bundle or a group file the configuration holds but the safety gate refuses is absent from what
/// an import resolves against, so the import names it as missing. The refusal is said first and
/// once, or the suggestion to import that file again would stand alone with nothing saying why it
/// was not read. Each shape refuses the bundle, the group, or both, since either alone reads as
/// missing; an import that finds nothing missing says nothing of the refusals.
#[test]
fn an_import_says_why_a_bundle_or_group_it_names_as_missing_was_not_read() {
    use std::os::unix::fs::PermissionsExt as _;
    for refused in [
        &["bundles"][..],
        &["net-groups"],
        &["bundles", "net-groups"],
    ] {
        let fx = Project::new("app");
        let sbx_dir = fx.config_home.path().join("sbx");
        for (dir, name, body) in [
            ("bundles", "demo-tool", "allow = [\"@demo-lane\"]\n"),
            (
                "net-groups",
                "demo-lane",
                "entries = [\"api.example.com\"]\n",
            ),
        ] {
            let path = sbx_dir.join(dir);
            std::fs::create_dir_all(&path).unwrap();
            let file = path.join(format!("{name}.toml"));
            std::fs::write(&file, body).unwrap();
            if refused.contains(&dir) {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
            }
        }
        let profile = fx.catalogue(
            "app",
            "demo-app",
            concat!(
                "cmd = \"demo\"\nuse = [\"demo-tool\"]\n",
                "[network]\nmode = \"deny\"\nallow = [\"@demo-lane\"]\n",
            ),
        );
        let bundle = fx.catalogue("bundle", "other-tool", "allow = [\"@demo-lane\"]\n");
        // The bundle import resolves only groups, so a refused bundle file alone leaves it nothing
        // missing to explain.
        let group_refused = refused.contains(&"net-groups");
        for (verb, file, explains) in [("app", &profile, true), ("bundle", &bundle, group_refused)]
        {
            let out = fx.run_with_path(&[verb, "import"], file, &[]);
            assert!(out.status.success(), "{}", text(&out));
            let err = String::from_utf8_lossy(&out.stderr);
            let said = err.matches("refusing to load config").count();
            if !explains {
                assert_eq!(
                    said, 0,
                    "`{verb} import` names nothing missing yet repeats:\n{err}"
                );
                continue;
            }
            let refusal = err.find("refusing to load config");
            let missing = err.find("import it too");
            assert!(
                matches!((refusal, missing), (Some(r), Some(m)) if r < m),
                "`{verb} import` names a refused file ({refused:?}) as missing without saying \
                 why:\n{err}"
            );
            assert_eq!(
                said,
                refused.len(),
                "`{verb} import` says each refusal ({refused:?}) once:\n{err}"
            );
        }
        // Control: an import that finds nothing missing does not repeat the load's warnings.
        let plain = fx.catalogue("app", "plain-app", "cmd = \"demo\"\n");
        let out = fx.run_with_path(&["app", "import"], &plain, &[]);
        assert!(out.status.success(), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.contains("refusing to load config"),
            "an import that names nothing missing repeats the load's warnings:\n{err}"
        );
    }
}

/// A name an imported file references is that file's to spell, line feed included, and the warning
/// that names it as missing keeps line breaks. Each name is written as an escape on the line it
/// belongs to, so none starts a line that reads as sbx's own: a bundle in an app's `use`, a group in
/// an app's egress list, and a group in a bundle's.
#[test]
fn a_missing_reference_is_named_on_the_line_it_belongs_to() {
    let fx = Project::new("app");
    let forged = "sbx: note: forged";
    let profile = fx.catalogue(
        "app",
        "demo-app",
        &format!(
            "cmd = \"demo\"\nuse = [\"ghost\\n{forged}\"]\n[network]\nallow = [\"@lane\\n{forged}\"]\n"
        ),
    );
    let bundle = fx.catalogue(
        "bundle",
        "demo-tool",
        &format!("allow = [\"@lane\\n{forged}\"]\n"),
    );
    for (verb, file, named) in [
        (
            "app",
            &profile,
            &["ghost\\x0asbx: note", "@lane\\x0asbx: note"][..],
        ),
        ("bundle", &bundle, &["@lane\\x0asbx: note"][..]),
    ] {
        let out = fx.run_with_path(&[verb, "import"], file, &[]);
        assert!(out.status.success(), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.lines().any(|line| line.starts_with(forged)),
            "`{verb} import` let a name start a line:\n{err}"
        );
        for name in named {
            assert!(
                err.contains(name),
                "`{verb} import` does not name `{name}`:\n{err}"
            );
        }
    }
}

/// What an import refuses or suggests quotes names and paths that the imported files, and the place
/// they were unpacked to, chose; the refusal and the warning keep line breaks. Each is written as an
/// escape on its line, so none starts a line that reads as sbx's own: the directory a catalogue was
/// unpacked into, in the path the remedy suggests and in the profile path a refusal quotes; a
/// bundle or a group name `--with-deps` refuses; and an `--as` name each import refuses.
#[test]
fn what_an_import_quotes_stays_on_its_line() {
    let fx = Project::new("app");
    let forged = "sbx: note: forged";
    let unpacked = fx.proj.path().join(format!("unpacked\n{forged}"));
    for kind in ["app", "net-groups"] {
        std::fs::create_dir_all(unpacked.join(kind)).unwrap();
    }
    std::fs::write(
        unpacked.join("net-groups/lane.toml"),
        "entries = [\"api.example.com\"]\n",
    )
    .unwrap();
    let laned = unpacked.join("app/laned.toml");
    std::fs::write(&laned, "cmd = \"demo\"\n[network]\nallow = [\"@lane\"]\n").unwrap();
    // A profile that is no profile, and one naming a bundle no file beside it declares: each refusal
    // quotes the profile's path, under the unpacked directory.
    let invalid = unpacked.join("app/invalid.toml");
    std::fs::write(&invalid, "use = [\"demo-tool\"]\n").unwrap();
    let nobody = unpacked.join("app/nobody.toml");
    std::fs::write(&nobody, "cmd = \"demo\"\nuse = [\"nobody\"]\n").unwrap();
    // A bundle and a group file holding a key their shape does not have: each verb's refusal quotes
    // the file's path, under the unpacked directory.
    std::fs::create_dir_all(unpacked.join("bundle")).unwrap();
    let stray_bundle = unpacked.join("bundle/stray.toml");
    std::fs::write(&stray_bundle, "stray = 1\n").unwrap();
    let stray_group = unpacked.join("net-groups/stray.toml");
    std::fs::write(&stray_group, "stray = 1\n").unwrap();
    let ghost = fx.catalogue(
        "app",
        "ghost-app",
        &format!("cmd = \"demo\"\nuse = [\"ghost\\n{forged}\"]\n"),
    );
    let bundle = fx.catalogue("bundle", "demo-tool", "allow = [\"api.example.com\"]\n");
    let group = fx.catalogue(
        "net-groups",
        "demo-lane",
        "entries = [\"api.example.com\"]\n",
    );
    let grouped = fx.catalogue(
        "app",
        "grouped-app",
        &format!("cmd = \"demo\"\n[network]\nallow = [\"@lane\\n{forged}\"]\n"),
    );
    let renamed = format!("x\n{forged}");
    for (args, file, rest, quoted) in [
        (
            &["app", "import"][..],
            &laned,
            &[][..],
            "unpacked\\x0asbx: note",
        ),
        (
            &["app", "import"][..],
            &ghost,
            &["--with-deps"][..],
            "ghost\\x0asbx: note",
        ),
        (
            &["app", "import"][..],
            &invalid,
            &[][..],
            "unpacked\\x0asbx: note",
        ),
        (
            &["app", "import"][..],
            &nobody,
            &["--with-deps"][..],
            "unpacked\\x0asbx: note",
        ),
        (
            &["app", "import"][..],
            &grouped,
            &["--with-deps"][..],
            "lane\\x0asbx: note",
        ),
        (
            &["bundle", "import"][..],
            &bundle,
            &["--as", renamed.as_str()][..],
            "x\\x0asbx: note",
        ),
        (
            &["bundle", "import"][..],
            &stray_bundle,
            &[][..],
            "unpacked\\x0asbx: note",
        ),
        (
            &["net", "groups", "import"][..],
            &stray_group,
            &[][..],
            "unpacked\\x0asbx: note",
        ),
        (
            &["net", "groups", "import"][..],
            &group,
            &["--as", renamed.as_str()][..],
            "x\\x0asbx: note",
        ),
        (
            &["app", "import"][..],
            &ghost,
            &["--as", renamed.as_str()][..],
            "x\\x0asbx: note",
        ),
    ] {
        let out = fx.run_with_path(args, file, rest);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.lines().any(|line| line.starts_with(forged)),
            "`{args:?} {rest:?}` let a quoted value start a line:\n{err}"
        );
        assert!(
            err.contains(quoted),
            "`{args:?} {rest:?}` does not quote `{quoted}`:\n{err}"
        );
    }
}

/// Every import says what it found wrong in each file it installed, the ones `--with-deps` wrote
/// included, and the command it recommends reaches that file. The import itself goes through: the
/// file is the one its author wrote, and nothing it holds is applied before a launch reads it.
#[test]
fn every_import_says_what_a_launch_will_not_read_of_the_file_it_installed() {
    let faulty = "allow = [\"@demo-lane\", \"bad!!!\"]\n[packages]\ntool = \"nix:hello\"\n";
    let fx = Project::new("app");
    fx.catalogue("net-groups", "demo-lane", "entries = [\"bad!!!\"]\n");
    let bundle = fx.catalogue("bundle", "demo-tool", faulty);
    let profile = fx.catalogue(
        "app",
        "demo-app",
        "cmd = \"demo\"\nuse = [\"demo-tool\"]\nhome_scope = \"bogus\"\n",
    );
    // What names the file at fault, then the command that repairs it, by the file it names.
    let says = |err: &str, file: &Path| {
        let file = file.display();
        err.contains(&format!("{file} is refused as it stands"))
            && err.contains(&format!("`sbx config unset <key> -c {file}`"))
    };
    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(says(&err, &fx.profile_path("demo-app")), "{err}");
    assert!(says(&err, &fx.bundle_path("demo-tool")), "{err}");
    assert!(
        err.contains("some entries will not resolve in `demo-lane`"),
        "{err}"
    );

    let out = fx.run_with_path(&["bundle", "import"], &bundle, &["--as", "by-hand"]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(says(&err, &fx.bundle_path("by-hand")), "{err}");

    // A rule of a bundle that a launch stops on rather than go without: before its group is there,
    // and once it is.
    let by_hand = |body: &str| {
        let bundle = fx.catalogue("bundle", "closes", body);
        let out = fx.run_with_path(&["bundle", "import"], &bundle, &["--force"]);
        assert!(out.status.success(), "{}", text(&out));
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    for (body, why) in [
        ("deny = [\"@later\"]\n", "undefined group `@later`"),
        (
            "reserve.\"@later\".by = [\"git\"]\n",
            "undefined group `@later`",
        ),
        ("reserve.\"a.test\".by = []\n", "names no program"),
    ] {
        let err = by_hand(body);
        assert!(says(&err, &fx.bundle_path("closes")), "{body}{err}");
        assert_eq!(err.matches(why).count(), 1, "{body}{err}");
    }
    let group = fx.catalogue("net-groups", "later", "entries = [\"a.test\"]\n");
    let out = fx.run_with_path(&["net", "groups", "import"], &group, &[]);
    assert!(out.status.success(), "{}", text(&out));
    let err = by_hand("deny = [\"@later\"]\nreserve.\"@later\".by = [\"git\"]\n");
    assert!(!err.contains("is refused as it stands"), "{err}");
}

/// An import says which tables of a file it installed the load leaves out whole, in the words of
/// the load, for a profile, for a bundle and for a bundle `--with-deps` brings: a task, a service
/// and a link handler with no `cmd`. A `contract` the launch ignores is said once, by the posture
/// the import prints, and a file that holds none of them gets no warning.
#[test]
fn an_import_says_which_tables_the_load_leaves_out() {
    let left_out = [
        ("[task.t]\ndescription = \"a\"\n", "ignoring task `t`"),
        (
            "[service.s]\nready = { tcp = 80 }\n",
            "ignoring `[service]` entry `s`",
        ),
        (
            "[open.web]\nmode = \"detach\"\n",
            "ignoring `[open]` entry `web`",
        ),
    ];
    let sound = "[task.t]\ncmd = [\"make\"]\n[service.s]\ncmd = [\"true\"]\n\
                 [open.web]\ncmd = [\"true\"]\n";
    let cases = left_out
        .into_iter()
        .map(|(table, said)| (table, Some(said)))
        .chain([(sound, None)]);
    for (table, said) in cases {
        let fx = Project::new("app");
        let app = fx.catalogue("app", "demo", &format!("cmd = \"x\"\n{table}"));
        let bundle = fx.catalogue("bundle", "b", table);
        let uses = fx.catalogue("app", "other", "cmd = \"x\"\nuse = [\"b\"]\n");
        let runs = [
            (&["app", "import"][..], &app, &[][..]),
            (&["bundle", "import"], &bundle, &["--as", "c"]),
            (&["app", "import"], &uses, &["--with-deps"]),
        ];
        for (verb, file, flags) in runs {
            let out = fx.run_with_path(verb, file, flags);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{verb:?} {flags:?}: {err}");
            let named = err.matches("ignoring ").count();
            assert_eq!(
                named,
                usize::from(said.is_some()),
                "{verb:?} {flags:?}: {err}"
            );
            assert!(
                said.is_none_or(|said| err.contains(said)),
                "{verb:?} {flags:?}: {err}"
            );
        }
    }
    let fx = Project::new("app");
    let contract = "cmd = \"x\"\ncontract = { flag = \"--x\" }\n";
    let app = fx.catalogue("app", "demo", contract);
    let out = fx.run_with_path(&["app", "import"], &app, &[]);
    let said = text(&out);
    assert!(said.contains("contract: ignored at launch"), "{said}");
    assert!(!said.contains("ignoring `contract`"), "{said}");
}

/// An import names each credential and each task the load leaves out of the file installed for what
/// another file decides, which no check of the file alone can tell: a `header` no
/// `[secret.defaults]` gives, a scheme no plugin claims. A bundle's is said through the app that
/// uses it, and one the file itself shows at fault once, by the fault that names it.
#[test]
fn an_import_names_the_credential_the_load_leaves_out() {
    let given = "[secret.defaults]\nheader = \"X-A\"\ntype = \"raw\"\n";
    let source = "[secret.\"a.test\"]\nfrom = \"env://X\"\n";
    let task = "[task.t]\ncmd = [\"sh\"]\nsecret = { K = \"zzz://x\" }\n";
    let wild = "[secret.\"*.test\"]\nfrom = \"env://X\"\n";
    for (global, table, why) in [
        ("", source, Some("set `header`")),
        (given, source, None),
        ("", task, Some("unknown secret resolver scheme `zzz://`")),
        ("", wild, Some("must be a concrete host")),
    ] {
        let fx = Project::new("app");
        fx.write_global(global);
        let app = fx.catalogue("app", "demo", &format!("cmd = \"x\"\n{table}"));
        let bundle = fx.catalogue("bundle", "b", table);
        let uses = fx.catalogue("app", "other", "cmd = \"x\"\nuse = [\"b\"]\n");
        for (verb, file, flags) in [
            (&["app", "import"][..], &app, &[][..]),
            (&["app", "import"], &uses, &["--with-deps"]),
            (&["bundle", "import"], &bundle, &["--force"]),
        ] {
            let out = fx.run_with_path(verb, file, flags);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{verb:?} {flags:?}: {err}");
            // The bundle written again over itself changes nothing a launch reads.
            let again = verb[0] == "bundle" && why != Some("must be a concrete host");
            let times = usize::from(why.is_some() && !again);
            let why = why.unwrap_or("ignoring ");
            assert_eq!(err.matches(why).count(), times, "{verb:?} {flags:?}: {err}");
        }
    }
    // A bundle that gains one, under an app that uses it.
    let fx = Project::new("app");
    fx.catalogue("bundle", "b", "deny = []\n");
    let uses = fx.catalogue("app", "other", "cmd = \"x\"\nuse = [\"b\"]\n");
    let out = fx.run_with_path(&["app", "import"], &uses, &["--with-deps"]);
    assert!(out.status.success(), "{}", text(&out));
    for (table, why, through) in [
        (source, "set `header`", true),
        (wild, "must be a concrete host", false),
    ] {
        let bundle = fx.catalogue("bundle", "b", table);
        let out = fx.run_with_path(&["bundle", "import"], &bundle, &["--force"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert_eq!(err.contains("app `other`: "), through, "{err}");
        assert_eq!(err.matches(why).count(), 1, "{err}");
    }
}

/// An import says what the profile's `network` leaves behind of the global config, in the words
/// `sbx config show -a` gives it: the settings and the `deny` rules a posture laid over it
/// replaces, and the posture a table with no `mode` does not take up. So for the exec `deny` rules
/// its `proc` replaces. It is said of the app as it now stands, so again by `--force` over the same
/// file, and once the bundles `--with-deps` brings are there, whose `deny` may close the same hosts.
/// Nothing is said where nothing is left behind.
#[test]
fn an_import_says_what_its_network_leaves_behind() {
    let open = "[network]\nmode = \"allow\"\ndeny = [\"bad.test\"]\ncapture = \"headers\"\n";
    let no_mode = "[network]\nallow = [\"x.test\"]\n";
    let table = "[network]\nmode = \"allow\"\ncapture = \"headers\"\n";
    let (mode, setting) = ("names no `mode`", "the setting it carried");
    let deny = "`https://bad.test`";
    let closes = "use = [\"b\"]\n[network]\nmode = \"allow\"\ncapture = \"headers\"\n";
    let deps = &["--with-deps"][..];
    let execs = "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n";
    for (global, profile, flags, says) in [
        (open, no_mode, &[][..], &[mode, setting, deny][..]),
        (open, "network = \"shared\"\n", &[], &[deny]),
        (open, table, &[], &[deny]),
        (open, "network = \"none\"\n", &[], &[]),
        (open, "", &[], &[]),
        (open, closes, deps, &[]),
        ("network = \"shared\"\n", no_mode, &[], &[mode]),
        ("network = \"ask\"\n", no_mode, &[], &[]),
        ("", no_mode, &[], &[]),
        (execs, "[proc]\nmode = \"ask\"\n", &[], &["`curl`"]),
        (execs, execs, &[], &[]),
    ] {
        let fx = Project::new("app");
        fx.write_global(global);
        fx.catalogue("bundle", "b", "deny = [\"bad.test\"]\n");
        let file = fx.catalogue("app", "my", &format!("cmd = \"x\"\n{profile}"));
        let again = [flags, &["--force"]].concat();
        for flags in [flags, &again] {
            let at = format!("{global:?}, {profile:?}, {flags:?}");
            let out = fx.run_with_path(&["app", "import"], &file, flags);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{at}: {err}");
            let path = fx.profile_path("my").display().to_string();
            let label = format!("sbx: warning: {path}: ");
            let said: Vec<&str> = err.lines().filter_map(|l| l.strip_prefix(&label)).collect();
            assert_eq!(said.len(), says.len(), "{at}: {err}");
            for (said, says) in said.iter().zip(says) {
                assert!(said.contains(says), "{at}: {said}");
            }
            let shown = text(&fx.run(&["config", "show", "-a", "my"]));
            for said in said.iter().filter(|said| !said.contains(mode)) {
                assert!(shown.contains(said), "{at}: {said}\n{shown}");
            }
            // Where the posture printed is the rule for a table with no `mode`, what runs is in it.
            let printed = text(&out);
            let printed = printed
                .lines()
                .find(|l| l.contains("    network: "))
                .unwrap_or("");
            assert!(!printed.contains("inherited"), "{at}: {printed}");
            if profile == no_mode {
                let runs = if global.contains("ask") {
                    "ask"
                } else {
                    "deny"
                };
                assert!(shown.contains(&format!("network: {runs}")), "{at}: {shown}");
                assert!(
                    printed.contains(&format!("`{runs}`")) && printed.contains("x.test"),
                    "{at}: {printed}"
                );
            }
        }
    }
}

/// An import run in a project whose approved `[app.<name>]` lays a posture over the profile says
/// which `deny` rules of the profile do not apply to the app there, with the command that adds one.
#[test]
fn an_import_says_which_deny_the_project_leaves_behind() {
    let fx = Project::new("app");
    fx.write_project("[app.my]\nnetwork = \"allow\"\n");
    assert!(fx.run(&["trust", "--yes"]).status.success());
    let body = "cmd = \"x\"\n[network]\nmode = \"allow\"\ndeny = [\"bad.test\"]\n";
    let file = fx.catalogue("app", "my", body);
    for flags in [&[][..], &["--force"]] {
        let err = fx.run_with_path(&["app", "import"], &file, flags).stderr;
        let err = String::from_utf8_lossy(&err);
        assert!(
            err.contains("do not apply to this app in this project: `https://bad.test`")
                && err.contains("`sbx net deny https://bad.test -a my`"),
            "{flags:?}: {err}"
        );
    }
}

/// A profile at fault on its own is said so once, by the warning that names the key and the
/// commands that repair it: the launch it stops is its own, and is not named again for that fault.
/// A second fault, which that warning leaves out, is, and so is another app that the import stops
/// for the same reason.
#[test]
fn an_import_says_each_fault_of_its_profile_once() {
    // The lines of the import's warnings that hold `word`.
    let naming = |err: &str, word: &str| err.lines().filter(|l| l.contains(word)).count();
    let app = |name: &str| format!("sbx: warning: app `{name}`: ");
    // The profile, what each warning of a fault says once, and how many name the launch.
    for (body, said, stops) in [
        ("network = \"bogus\"\n", &["policy `bogus`"][..], 0),
        (
            "gui = \"zz\"\nnetwork = \"bogus\"\n",
            &["policy `bogus`", "posture `zz`"],
            1,
        ),
        (
            "[network]\nmode = \"deny\"\ndeny = [\"*\", \"*:443\"]\n",
            &["invalid rule \"*\""],
            1,
        ),
        (
            "[network]\nmode = \"deny\"\ndeny = [\"*\"]\n",
            &["`*` matches every host"],
            0,
        ),
        (
            "[network]\nmode = \"deny\"\ndeny = [\"a.test:99999\"]\n",
            &["invalid port"],
            0,
        ),
        (
            "[network]\nmode = \"deny\"\nallow = [\"a:99999\"]\ndeny = [\"b:99999\"]\n",
            &["it would be dropped at load", "a launch stops rather than"],
            1,
        ),
        ("[fs]\ndenny = [\".env\"]\n", &["unknown key `denny`"], 0),
        (
            "[network]\nmode = \"deny\"\n[network.reserve.\"a.test\"]\nby = []\n",
            &["`by` names no program"],
            0,
        ),
        (
            "[network]\nmode = \"deny\"\ndeny = [\"@ghost\"]\n",
            &["undefined group `@ghost`"],
            0,
        ),
    ] {
        let fx = Project::new("app");
        let profile = fx.catalogue("app", "demo", &format!("cmd = \"demo\"\n{body}"));
        let out = fx.run_with_path(&["app", "import"], &profile, &[]);
        assert!(out.status.success(), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(naming(&err, "is refused as it stands"), 1, "{body}{err}");
        assert_eq!(naming(&err, &app("demo")), stops, "{body}{err}");
        for word in said {
            assert_eq!(naming(&err, word), 1, "{body}{err}");
        }
    }

    // A bundle already there holds a `deny` refused for the reason an entry of the profile is: an
    // `allow`, which stops no launch, or a reservation, which stops one of its own. The bundle's is
    // another file's to answer for either way, and is named.
    for body in [
        "allow = [\"a.test:99999\"]\n",
        "[network.reserve.\"a.test:99999\"]\nby = [\"git\"]\n",
    ] {
        let fx = Project::new("app");
        fx.write_bundle("tool", "deny = [\"b.test:99999\"]\n");
        let network = format!("[network]\nmode = \"deny\"\n{body}");
        let profile = format!("cmd = \"demo\"\nuse = [\"tool\"]\n{network}");
        let profile = fx.catalogue("app", "demo", &profile);
        let out = fx.run_with_path(&["app", "import"], &profile, &[]);
        assert!(out.status.success(), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(naming(&err, "is refused as it stands"), 1, "{err}");
        assert_eq!(naming(&err, &app("demo")), 1, "{err}");
        assert_eq!(naming(&err, "app `demo`: bundle `tool`: "), 1, "{err}");
    }

    // The group comes short of an entry: the app imported with it and one already there both stop.
    let fx = Project::new("app");
    let denies = "cmd = \"demo\"\n[network]\nmode = \"deny\"\ndeny = [\"@lane\"]\n";
    fx.write_profile("other", denies);
    fx.catalogue("net-groups", "lane", "entries = [\"bad!!!\"]\n");
    let profile = fx.catalogue("app", "demo", denies);
    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(naming(&err, "is refused as it stands"), 1, "{err}");
    assert_eq!(naming(&err, &app("demo")), 0, "{err}");
    assert_eq!(naming(&err, &app("other")), 1, "{err}");
}

/// `--with-deps` judges what it installed once all of it is there: a group the profile or its
/// bundle relies on, written by the same import, is not said to be undefined.
#[test]
fn with_deps_finds_no_fault_in_a_reference_it_resolves() {
    let reserve = "[network]\nmode = \"deny\"\n[network.reserve.\"@lane\"]\nby = [\"git\"]\n";
    for (body, bundle) in [
        ("[network]\nmode = \"deny\"\ndeny = [\"@lane\"]\n", ""),
        (reserve, ""),
        (
            "use = [\"tool\"]\n[network]\nmode = \"deny\"\n",
            "deny = [\"@lane\"]\n",
        ),
    ] {
        let fx = Project::new("app");
        fx.catalogue("net-groups", "lane", "entries = [\"evil.example\"]\n");
        fx.catalogue("bundle", "tool", bundle);
        let profile = fx.catalogue("app", "demo", &format!("cmd = \"demo\"\n{body}"));
        let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
        assert!(out.status.success(), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        for word in ["undefined", "is refused as it stands", "stops"] {
            assert!(!err.contains(word), "{body}{err}");
        }
    }
}

/// An import names each launch it stops that it did not find stopped: the app whose profile it
/// wrote, with the bundle that profile names already there or written by `--with-deps`, and every
/// app that uses the bundle or the group it replaced, one the project declares included. An import
/// that changes nothing to the launch of another app's says nothing of it, and a bundle the
/// profile names and nothing declares is said once, by the warning that names its file.
#[test]
fn every_import_names_the_launches_it_stops() {
    // The apps `out` says a launch of is stopped, in order, with the words that say why.
    let stops = |out: &std::process::Output| -> Vec<(String, String)> {
        assert!(out.status.success(), "{}", text(out));
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .filter_map(|line| line.strip_prefix("sbx: warning: app `"))
            .filter_map(|rest| rest.split_once("`: "))
            .map(|(app, why)| (app.to_string(), why.to_string()))
            .collect()
    };
    let named = |out: &std::process::Output, app: &str, why: &str| {
        let said = stops(out);
        assert!(
            matches!(&said[..], [(a, w)] if a == app && w.contains(why) && w.contains("stops")),
            "{said:?}\n{}",
            text(out)
        );
    };
    const NO_TABLE: &str = "`deny` entries (`evil.example`) have no table to land in";
    let denies = "deny = [\"evil.example\"]\n";
    let uses = "cmd = \"demo\"\nnetwork = \"allow\"\nuse = [\"tool\"]\n";

    let fx = Project::new("app");
    let profile = fx.catalogue("app", "demo", uses);
    let bundle = fx.catalogue("bundle", "tool", denies);
    let import = |fx: &Project, kind: &[&str], file: &Path, rest: &[&str]| {
        fx.run_with_path(&[kind, &["import"]].concat(), file, rest)
    };
    let out = import(&fx, &["app"], &profile, &[]);
    assert!(stops(&out).is_empty(), "{}", text(&out));
    assert!(text(&out).contains("or the app does not launch"));
    // The bundle comes second, and stops the app no more than its absence did, in other words.
    named(&import(&fx, &["bundle"], &bundle, &[]), "demo", NO_TABLE);
    let again = import(&fx, &["bundle"], &bundle, &["--force"]);
    assert!(stops(&again).is_empty(), "{}", text(&again));
    named(
        &import(&fx, &["app"], &profile, &["--force"]),
        "demo",
        NO_TABLE,
    );

    let fx = Project::new("app");
    let profile = fx.catalogue("app", "demo", uses);
    let bundle = fx.catalogue("bundle", "tool", denies);
    named(
        &import(&fx, &["app"], &profile, &["--with-deps"]),
        "demo",
        NO_TABLE,
    );
    fx.write_bundle("tool", "allow = [\"ok.example\"]\n");
    fx.write_profile("demo", "cmd = \"demo\"\n");
    fx.write_project("[app.inline]\ncmd = \"x\"\nnetwork = \"allow\"\nuse = [\"tool\"]\n");
    assert!(fx.run(&["trust", "--yes"]).status.success());
    named(
        &import(&fx, &["bundle"], &bundle, &["--force"]),
        "inline",
        NO_TABLE,
    );

    let fx = Project::new("app");
    let table = |list: &str| format!("[network]\nmode = \"allow\"\n{list} = [\"@lane\"]\n");
    fx.write_group("lane", &["evil.example"]);
    fx.write_profile("demo", &format!("cmd = \"demo\"\n{}", table("deny")));
    fx.write_profile("wider", &format!("cmd = \"wider\"\n{}", table("allow")));
    let group = fx.catalogue("net-groups", "lane", "entries = [\"bad!!!\"]\n");
    named(
        &import(&fx, &["net", "groups"], &group, &["--force"]),
        "demo",
        "deny references group `@lane`",
    );
}

/// The warning on a group nothing defines says what the missing entries cost, which a `deny` or a
/// reservation makes a launch that stops rather than one that reaches less.
#[test]
fn a_missing_group_is_said_to_stop_the_launch_a_deny_relies_on() {
    let fx = Project::new("app");
    let profile = fx.catalogue(
        "app",
        "demo",
        "cmd = \"demo\"\n[network]\nmode = \"allow\"\ndeny = [\"@lane\"]\n",
    );
    let bundle = fx.catalogue("bundle", "tool", "deny = [\"@lane\"]\n");
    for (verb, file) in [("app", &profile), ("bundle", &bundle)] {
        let out = fx.run_with_path(&[verb, "import"], file, &[]);
        assert!(out.status.success(), "{}", text(&out));
        assert!(
            text(&out).contains("or does not launch where one is a `deny` or a reservation"),
            "{verb}: {}",
            text(&out)
        );
    }
}

/// A dependency that cannot be written leaves in place those written before it, and what they give
/// is said all the same: the bundle is there, for any app that names it.
#[test]
fn what_a_bundle_gives_is_said_when_the_group_after_it_cannot_be_written() {
    let fx = Project::new("app");
    fx.catalogue("net-groups", "demo-lane", "entries = [\"a.example.com\"]\n");
    fx.catalogue("bundle", "demo-tool", "allow = [\"@demo-lane\"]\n");
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");
    // A file where the directory of the groups goes: nothing can be written under it.
    let groups = fx.group_path("demo-lane").parent().unwrap().to_path_buf();
    std::fs::create_dir_all(groups.parent().unwrap()).unwrap();
    std::fs::write(&groups, "").unwrap();

    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(fx.bundle_path("demo-tool").is_file(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("an app that names these gains everything they declare: demo-tool ("),
        "{}",
        text(&out)
    );
}

/// A bundle whose own file could not be written is left out of what the ones before it give.
#[test]
fn a_bundle_that_could_not_be_written_is_said_to_give_nothing() {
    use std::os::unix::process::CommandExt as _;
    let fx = Project::new("app");
    fx.catalogue("bundle", "demo-a", "allow = [\"a.example.com\"]\n");
    let long = format!("# {}\nallow = [\"b.example.com\"]\n", "x".repeat(8192));
    fx.catalogue("bundle", "demo-b", &long);
    let uses = "cmd = \"demo\"\nuse = [\"demo-a\", \"demo-b\"]\n";
    let profile = fx.catalogue("app", "demo-app", uses);
    let mut import = fx.cmd(&["app", "import", "--with-deps"]);
    import.arg(&profile);
    // No file larger than 4 KiB can be written, and the write that tries says so: the signal that
    // would end the process there is ignored.
    // SAFETY: the closure runs between fork and exec and calls `signal` and `setrlimit` alone.
    unsafe {
        import.pre_exec(|| {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let small = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            match libc::setrlimit(libc::RLIMIT_FSIZE, &small) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let out = import.output().expect("spawn sbx");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(fx.bundle_path("demo-a").is_file(), "{}", text(&out));
    assert!(!fx.bundle_path("demo-b").exists(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("declare: demo-a ("), "{}", text(&out));
    assert!(!err.contains("demo-b ("), "{}", text(&out));
}

/// `--with-deps` is the opt-in half of the same finding: instead of naming what is missing, the
/// import follows the reference and merges it. It writes into the file the user maintains by hand,
/// which is why it is a flag and not the default.
#[test]
fn with_deps_imports_the_bundle_and_the_group_it_reaches_through_it() {
    let fx = Project::new("app");
    fx.catalogue(
        "net-groups",
        "demo-lane",
        "entries = [\"api.example.com\"]\n",
    );
    fx.catalogue(
        "bundle",
        "demo-tool",
        "allow = [\"@demo-lane\"]\n[packages]\ntool = \"nix:hello\"\n",
    );
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");

    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert!(out.status.success(), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    let t = text(&out);
    let bundle = std::fs::read_to_string(fx.bundle_path("demo-tool")).unwrap_or_default();
    assert!(
        bundle.contains("nix:hello"),
        "the bundle the profile names should be filed under bundles/:\n{bundle}"
    );
    // The group is reached THROUGH the bundle — nothing in the profile's own bytes names it. A plan
    // built from the profile alone would write the bundle and leave its reference dead, which is the
    // majority case in the shipped catalogue.
    //
    // Assert the group's ENTRY, not its name: `demo-lane` also appears as the bundle's own `allow`
    // reference, and now as a file name besides, so a test that looked for the name would pass with
    // the group's own file never written.
    let group = std::fs::read_to_string(fx.group_path("demo-lane")).unwrap_or_default();
    assert!(
        group.contains("api.example.com"),
        "the group the bundle references should be defined too, not just referenced:\n{group}"
    );
    // The grant belongs to the bytes, not to the verb: this is the one import where the reader did
    // not name the bundle themselves, so a silent credential or egress rule would be least expected.
    assert!(
        err.contains("egress rule(s)"),
        "the grant must still be announced:\n{t}"
    );

    // Nothing is left to ask for afterwards — the warnings and the writes agree on what "missing"
    // means, which they cannot if each side keeps its own filter.
    let again = fx.run_with_path(&["app", "import", "--force", "--with-deps"], &profile, &[]);
    let t = text(&again);
    assert!(again.status.success(), "{t}");
    assert!(
        !t.contains("sbx bundle import") && !t.contains("sbx net groups import"),
        "a second import has nothing left to report:\n{t}"
    );

    // Renaming the app does not rename what it references: the plan follows `use` and the source
    // path, never the name the profile is being filed under. Two names in play, only one of which
    // the references answer to.
    let fx = Project::new("app");
    fx.catalogue("bundle", "demo-tool", "[packages]\ntool = \"nix:hello\"\n");
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");
    let out = fx.run_with_path(
        &["app", "import"],
        &profile,
        &["--as", "renamed", "--with-deps"],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(fx.profile_path("renamed").exists(), "{}", text(&out));
    assert!(
        fx.bundle_path("demo-tool").exists(),
        "the bundle the profile names still lands under its own name:\n{}",
        fx.global_config()
    );
}

/// A profile that names a bundle twice asks for one file of it: `--with-deps` writes it once, and
/// what comes after it, and the plain import names one command for it.
#[test]
fn a_bundle_a_profile_names_twice_is_imported_once() {
    let fx = Project::new("app");
    fx.catalogue(
        "net-groups",
        "demo-lane",
        "entries = [\"api.example.com\"]\n",
    );
    fx.catalogue(
        "bundle",
        "demo-tool",
        "allow = [\"@demo-lane\"]\n[packages]\ntool = \"nix:hello\"\n",
    );
    let profile = fx.catalogue(
        "app",
        "demo-app",
        "cmd = \"demo\"\nuse = [\"demo-tool\", \"demo-tool\"]\n",
    );
    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(fx.bundle_path("demo-tool").exists(), "{}", text(&out));
    assert!(fx.group_path("demo-lane").exists(), "{}", text(&out));

    std::fs::remove_file(fx.bundle_path("demo-tool")).unwrap();
    let plain = fx.run_with_path(&["app", "import", "--force"], &profile, &[]);
    assert_eq!(
        text(&plain).matches("sbx bundle import").count(),
        1,
        "{}",
        text(&plain)
    );
}

/// The copy a forced import keeps goes back under the name it was kept from, for the three kinds of
/// file an import writes, and the file it replaces is kept in its turn. A bundle's goes away with
/// the bundle, as a profile's does with the app.
#[test]
fn importing_the_kept_copy_puts_the_previous_file_back() {
    let fx = Project::new("app");
    let kinds: [(&str, &[&str], std::path::PathBuf, [&str; 2]); 3] = [
        (
            "app",
            &["app", "import"],
            fx.profile_path("demo"),
            ["cmd = \"one\"\n", "cmd = \"two\"\n"],
        ),
        (
            "bundle",
            &["bundle", "import"],
            fx.bundle_path("demo"),
            [
                "[packages]\none = \"nix:hello\"\n",
                "[packages]\ntwo = \"nix:hello\"\n",
            ],
        ),
        (
            "net-groups",
            &["net", "groups", "import"],
            fx.group_path("demo"),
            [
                "entries = [\"one.example.com\"]\n",
                "entries = [\"two.example.com\"]\n",
            ],
        ),
    ];
    for (kind, verb, dest, [first, second]) in &kinds {
        for body in [first, second] {
            let file = fx.catalogue(kind, "demo", body);
            let out = fx.run_with_path(&[*verb, &["--force"]].concat(), &file, &[]);
            assert!(out.status.success(), "{}", text(&out));
        }
        let kept = dest.with_extension("toml.replaced");
        let out = fx.run_with_path(&[*verb, &["--force"]].concat(), &kept, &[]);
        assert!(out.status.success(), "{kind}: {}", text(&out));
        let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(
            (read(dest).as_str(), read(&kept).as_str()),
            (*first, *second),
            "{kind}: {}",
            text(&out)
        );
        assert!(
            !dest.with_extension("toml.toml").exists(),
            "{kind}: a second file was written: {}",
            text(&out)
        );
    }
    for (verb, dest) in [("app", &kinds[0].2), ("bundle", &kinds[1].2)] {
        let out = fx.run(&[verb, "rm", "demo"]);
        assert!(out.status.success(), "{}", text(&out));
        assert!(
            !dest.exists() && !dest.with_extension("toml.replaced").exists(),
            "`sbx {verb} rm` left the copy: {}",
            text(&out)
        );
    }
}

/// A file that is not what its import reads is a bad argument, exit `2`, for the three kinds.
#[test]
fn an_import_of_the_wrong_file_is_a_usage_error() {
    let fx = Project::new("app");
    for (kind, verb) in [
        ("app", &["app", "import"][..]),
        ("bundle", &["bundle", "import"]),
        ("net-groups", &["net", "groups", "import"]),
    ] {
        let file = fx.catalogue(kind, "demo", "no_such_key = = 1\n");
        let out = fx.run_with_path(verb, &file, &[]);
        assert_eq!(out.status.code(), Some(2), "{kind}: {}", text(&out));
    }
}

#[test]
fn with_deps_writes_nothing_at_all_when_a_reference_has_no_file() {
    let fx = Project::new("app");
    // A file IS at the implied path; it is not a bundle (it carries a `cmd`). The reference cannot
    // be followed, and following the rest would leave the app short of exactly what it names.
    fx.catalogue(
        "bundle",
        "demo-tool",
        "cmd = \"demo\"\n[packages]\ntool = \"nix:hello\"\n",
    );
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");

    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unfollowable reference must refuse:\n{}",
        text(&out)
    );
    // The assertion that separates all-or-nothing from a half-implementation: the refusal lands
    // before the profile does, so the user is left exactly where they were.
    assert!(
        !fx.profile_path("demo-app").exists(),
        "the profile must not have been written:\n{}",
        text(&out)
    );
    assert!(
        fx.global_config().is_empty() && !fx.bundle_path("demo-tool").exists(),
        "nor may anything have reached the global config or the bundles directory"
    );
}

/// The global config reads back as the empty string only when there is none: an assertion that a
/// verb left it alone would otherwise hold just as well over a file that could not be read. A
/// directory in its place and bytes that are not UTF-8 each fail the read instead.
#[test]
fn the_global_config_reads_back_empty_only_when_there_is_none() {
    let absent = Project::new("app");
    assert_eq!(absent.global_config(), "", "no file reads as empty");

    let in_the_way = Project::new("app");
    std::fs::create_dir_all(in_the_way.config_home.path().join("sbx/sbx.toml")).unwrap();
    let not_utf8 = Project::new("app");
    std::fs::create_dir_all(not_utf8.config_home.path().join("sbx")).unwrap();
    std::fs::write(
        not_utf8.config_home.path().join("sbx/sbx.toml"),
        b"\xff\xfe\n",
    )
    .unwrap();

    let read_as_text: Vec<String> = [
        ("a directory in its place", &in_the_way),
        ("bytes that are not UTF-8", &not_utf8),
    ]
    .into_iter()
    .filter_map(|(shape, fx)| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fx.global_config()))
            .ok()
            .map(|body| format!("{shape}: read as {body:?}"))
    })
    .collect();
    assert!(
        read_as_text.is_empty(),
        "a global config that cannot be read must not read as text:\n{}",
        read_as_text.join("\n")
    );
}

/// The scratch directory carries the label of the four beside it, so a leftover of it still names
/// the suite that left it.
#[test]
fn the_scratch_directory_carries_the_fixture_label() {
    let fx = Project::new("app");
    // A fixture is named `<label>-<pid>-<n>`: the label is what precedes the last two fields.
    let label = |dir: &Path| {
        let name = dir.file_name().and_then(|n| n.to_str());
        name.and_then(|n| n.rsplitn(3, '-').nth(2))
            .map(str::to_owned)
    };
    assert!(
        label(fx.proj.path()).is_some(),
        "{}",
        fx.proj.path().display()
    );
    assert_eq!(
        label(fx.scratch()),
        label(fx.proj.path()),
        "{}",
        fx.scratch().display()
    );
}

#[test]
fn with_deps_refuses_a_name_that_would_be_dropped_at_load() {
    let fx = Project::new("app");
    // Nothing upstream refuses this: a profile's `use` is not validated against the name charset,
    // and the fragment declares what it declares. Merged as-is, the bundle would be dropped when the
    // config is read and the app would launch short of the tool it names, with nothing said — the
    // silent shortfall this whole path exists to remove.
    fx.catalogue("bundle", "bad name!", "[packages]\ntool = \"nix:hello\"\n");
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"bad name!\"]\n");

    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unusable name must refuse:\n{}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid bundle name"),
        "and must name why:\n{}",
        text(&out)
    );
    assert!(
        !fx.profile_path("demo-app").exists(),
        "the refusal lands before the profile does"
    );

    // The same rule on the other name source, which is a separate check over a separate loop: a
    // group name comes from an `@<name>` entry, not from `use`. Deleting one guard leaves the other
    // one's tests green, so both are pinned here.
    let fx = Project::new("app");
    fx.catalogue(
        "net-groups",
        "bad name!",
        "entries = [\"api.example.com\"]\n",
    );
    let profile = fx.catalogue(
        "app",
        "demo-app",
        "cmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"@bad name!\"]\n",
    );
    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unusable group name must refuse too:\n{}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid group name"),
        "and must name why:\n{}",
        text(&out)
    );
    assert!(
        !fx.profile_path("demo-app").exists(),
        "the refusal lands before the profile does"
    );
}

/// `--with-deps` refuses a dependency whose file name is already taken, by a bundle or a group file
/// the load drops and so declares nothing, and says nothing was written. The refusal lands before
/// the profile does: a profile written first would stay installed short of what it names, the
/// half-installed state the flag exists to avoid. One row per kind.
#[test]
fn with_deps_refuses_a_taken_dependency_before_the_profile_lands() {
    let mut failed = Vec::new();
    for kind in ["bundle", "net-groups"] {
        let fx = Project::new("app");
        let (taken, dep, profile) = if kind == "bundle" {
            (
                fx.bundle_path("dep"),
                "[env]\nA = \"1\"\n",
                "cmd = \"demo\"\nuse = [\"dep\"]\n",
            )
        } else {
            (
                fx.group_path("dep"),
                "entries = [\"api.example.com\"]\n",
                "cmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"@dep\"]\n",
            )
        };
        std::fs::create_dir_all(taken.parent().unwrap()).unwrap();
        std::fs::write(&taken, "not toml =\n").unwrap();
        fx.catalogue(kind, "dep", dep);
        let profile = fx.catalogue("app", "demo-app", profile);
        let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
        if out.status.code() != Some(1)
            || !String::from_utf8_lossy(&out.stderr).contains("already exists at")
            || fx.profile_path("demo-app").exists()
        {
            failed.push(format!(
                "{kind}: profile left behind: {}\n{}",
                fx.profile_path("demo-app").exists(),
                text(&out)
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn with_deps_merges_only_the_referenced_name_from_a_fragment() {
    let fx = Project::new("app");
    // Two bundles sit in the catalogue; only the one the profile names may land. A catalogue is not
    // a manifest of what the reader asked for, and writing the rest widens the import past the
    // reference, the very thing that made this opt-in.
    fx.catalogue("bundle", "demo-tool", "[packages]\ntool = \"nix:hello\"\n");
    fx.catalogue(
        "bundle",
        "demo-spare",
        "[packages]\nspare = \"nix:hello\"\n",
    );
    let profile = fx.catalogue("app", "demo-app", "cmd = \"demo\"\nuse = [\"demo-tool\"]\n");

    let out = fx.run_with_path(&["app", "import"], &profile, &["--with-deps"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        fx.bundle_path("demo-tool").exists(),
        "the referenced bundle should land:\n{}",
        text(&out)
    );
    assert!(
        !fx.bundle_path("demo-spare").exists(),
        "the rest of the catalogue must not:\n{}",
        text(&out)
    );
}

#[test]
fn show_without_a_name_is_a_usage_error() {
    let fx = Project::new("app");
    let out = fx.run(&["app", "show"]);
    assert_eq!(out.status.code(), Some(2), "bare `app show` should exit 2");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("sbx app show <name>"),
        "should print the synopsis:\n{}",
        text(&out)
    );
}

// --- `sbx app rm --purge`: the host-side removal of an app's installed homes.
//
// These tests neither launch nor need a capable host: they stand up fabricated app homes on disk
// and ask what the management verb does with them, from an empty project directory.

/// Materialize a non-empty file at `path`, creating parents. A helper for the app-purge e2es, which
/// stand up fake app homes on disk (the purge is host-side filesystem work — no sandbox needed).
fn touch_under(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"x").unwrap();
}

/// The purge reads the registry to prove no session of the app is live. It must not *tidy* it while
/// it asks: `Registry::list` is the reclaiming walk — it unlinks every record it finds dead — and
/// that work belongs to the verbs that mean it and report the count (`sbx session ls`, `sbx session
/// stop`, `sbx gc`). A guard that took it silently left gc's count as whatever a concurrent reader
/// had happened to do.
#[test]
fn sbx_app_rm_purge_asks_the_registry_without_reclaiming_it() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("apps/claude/home/state"));

    // A record that reads dead without depending on a pid being free: pid 1 is always taken, and its
    // start ticks are never this, so the pair fails and the record becomes exactly what a reclaiming
    // walk removes. `project` is the path in hex (`/nowhere`).
    let record = sbx_dir.join("sessions/1-999999999999");
    std::fs::create_dir_all(record.parent().unwrap()).unwrap();
    std::fs::write(
        &record,
        b"kind=run\npid=1\nstart=999999999999\nproject=2f6e6f7768657265\n",
    )
    .unwrap();

    let purged = fx.run(&["app", "rm", "claude", "--purge"]);
    assert!(
        purged.status.success(),
        "purge failed ({}): {}",
        purged.status,
        text(&purged)
    );
    assert!(
        !sbx_dir.join("apps/claude").exists(),
        "the purge did not do its own job, so this proves nothing about how it asked"
    );
    assert!(
        record.exists(),
        "the guard reclaimed the registry it was questioning"
    );
}

#[test]
fn sbx_app_rm_purge_removes_the_installed_homes_and_lists_them() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    // The target app 'claude': a global home (with a sibling etc) and one per-project home.
    touch_under(&sbx_dir.join("apps/claude/home/state"));
    touch_under(&sbx_dir.join("apps/claude/etc/passwd"));
    touch_under(&sbx_dir.join("projects/testproj/apps/claude/home/state"));
    // A different app and unrelated project state that must all survive the purge.
    touch_under(&sbx_dir.join("apps/codex/home/state"));
    touch_under(&sbx_dir.join("projects/testproj/store/nix/keepme"));

    // `sbx app list` shows one row per app with its installed home, so a user can see what there is
    // to purge. The unified table carries the `HOME` column header and a row for each installed app.
    let listed = fx.run(&["app", "list"]);
    assert!(
        listed.status.success(),
        "app list failed ({}): {}",
        listed.status,
        text(&listed)
    );
    let list_out = String::from_utf8_lossy(&listed.stdout);
    assert!(
        list_out.contains("HOME") && list_out.contains("claude") && list_out.contains("codex"),
        "app list did not report the installed homes:\n{list_out}"
    );

    // Purge 'claude': profile absent (fine), both homes removed, everything else intact.
    let purged = fx.run(&["app", "rm", "claude", "--purge"]);
    assert!(
        purged.status.success(),
        "purge failed ({}): {}",
        purged.status,
        text(&purged)
    );
    let purge_out = String::from_utf8_lossy(&purged.stdout);
    assert!(
        purge_out.contains("purged"),
        "no purge summary:\n{purge_out}"
    );
    assert!(
        !sbx_dir.join("apps/claude").exists(),
        "global home survived"
    );
    assert!(
        !sbx_dir.join("projects/testproj/apps/claude").exists(),
        "per-project home survived"
    );
    assert!(
        sbx_dir.join("apps/codex/home/state").exists(),
        "codex was collateral"
    );
    assert!(
        sbx_dir.join("projects/testproj/store/nix/keepme").exists(),
        "the shared per-project store was touched — purge must leave it to `sbx gc`"
    );

    // A second purge finds nothing and says so (a typo/no-op must not report success).
    let again = fx.run(&["app", "rm", "claude", "--purge"]);
    assert!(!again.status.success(), "a no-op purge reported success");
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("nothing to purge"),
        "no-op purge did not explain itself: {}",
        text(&again)
    );
}

/// A file where a project's `apps` directory belongs is a place the purge cannot read, though no
/// home can be in it: the purge fails and names it as unsearched, and does not speak of a home it
/// failed to find.
#[test]
fn sbx_app_rm_purge_names_a_file_in_the_place_of_a_projects_homes() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("projects/testproj/apps"));
    touch_under(&sbx_dir.join("apps/claude/home/state"));
    let purged = fx.run(&["app", "rm", "claude", "--purge"]);
    let err = String::from_utf8_lossy(&purged.stderr);
    assert_eq!(purged.status.code(), Some(1), "{}", text(&purged));
    assert!(
        err.contains("projects/testproj/apps/claude: Not a directory")
            && err
                .contains(", so it was not searched for a home of 'claude', and any there is left")
            && !err.contains("could not be found"),
        "{err}"
    );
    assert!(!sbx_dir.join("apps/claude").exists(), "{err}");
}

/// How a listing names what it could not read once `dir` is at the mode `refused`: `dir` itself
/// when it cannot be listed, and what is under it when it is listed but not entered.
fn unread(dir: &Path, refused: u32) -> String {
    let end = if refused == 0 { ": " } else { "/" };
    format!("cannot read {}{end}", dir.display())
}

/// Every per-project home of an app is in a project tree under `projects/`: a purge that cannot
/// read that directory, or the tree a home is in, has not removed the homes there, and says so
/// rather than announcing the app purged. With no home left where it can look, it does not say
/// there is nothing to purge, which it could not have found out.
#[test]
fn sbx_app_rm_purge_over_an_unreadable_projects_directory_is_not_clean() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("projects/testproj/apps/claude/home/state"));
    touch_under(&sbx_dir.join("apps/codex/home/state"));
    // The directory of trees refused whole, listed but not entered, and one tree's apps refused.
    for (hidden, refused) in [
        ("projects", 0o000),
        ("projects", 0o444),
        ("projects/testproj/apps", 0o000),
    ] {
        touch_under(&sbx_dir.join("apps/claude/home/state"));
        let dir = sbx_dir.join(hidden);
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
        mode(refused).unwrap();
        if std::fs::read_dir(sbx_dir.join("projects/testproj/apps")).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        // What an app holds alone counts its per-project trees, which this listing cannot see.
        let shared = fx.run(&["app", "list", "--shared"]);
        let purged = fx.run(&["app", "rm", "claude", "--purge"]);
        let again = fx.run(&["app", "rm", "claude", "--purge"]);
        mode(0o700).unwrap();
        let shape = format!("{hidden} at {refused:o}");

        assert!(
            !shared.status.success()
                && String::from_utf8_lossy(&shared.stderr).contains(&unread(&dir, refused)),
            "{shape}: --shared measured the apps without their per-project trees: {}",
            text(&shared)
        );

        assert_eq!(purged.status.code(), Some(1), "{shape}: {}", text(&purged));
        assert!(
            String::from_utf8_lossy(&purged.stdout).contains("purged with errors")
                && String::from_utf8_lossy(&purged.stderr)
                    .contains("so it was not searched for a home of 'claude'"),
            "{shape}: the purge read as clean: {}",
            text(&purged)
        );
        assert!(
            !sbx_dir.join("apps/claude").exists(),
            "{shape}: the global home is the app's whatever projects/ holds, and is still purged"
        );
        assert!(
            sbx_dir
                .join("projects/testproj/apps/claude/home/state")
                .exists(),
            "{shape}"
        );
        assert!(!again.status.success(), "{shape}: {}", text(&again));
        assert!(
            !String::from_utf8_lossy(&again.stderr).contains("nothing to purge"),
            "{shape}: a purge that could not look said there was nothing to purge: {}",
            text(&again)
        );
    }
}

/// An app's homes are found under `projects/`, in a project's tree, and under `apps/`: a listing,
/// or a prune of every installed app, that cannot read one of those fails rather than saying an app
/// has nothing on disk.
#[test]
fn sbx_app_list_and_prune_fail_over_an_unreadable_projects_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("projects/testproj/apps/claude/home/state"));
    touch_under(&sbx_dir.join("apps/codex/home/state"));
    // Each directory of homes refused whole, `projects/` listed but not entered, and one tree's
    // apps refused.
    for (hidden, refused) in [
        ("projects", 0o000),
        ("apps", 0o000),
        ("projects", 0o444),
        ("projects/testproj/apps", 0o000),
    ] {
        let dir = sbx_dir.join(hidden);
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
        mode(refused).unwrap();
        let shut = if hidden == "apps" {
            dir.clone()
        } else {
            sbx_dir.join("projects/testproj/apps")
        };
        if std::fs::read_dir(&shut).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let shapes = [
            &["app", "list"][..],
            &["app", "list", "--shared"][..],
            &["app", "prune", "--all"][..],
        ];
        let outs: Vec<_> = shapes.iter().map(|args| fx.run(args)).collect();
        mode(0o700).unwrap();

        for (args, out) in shapes.iter().zip(&outs) {
            assert!(
                out.status.code() == Some(1)
                    && String::from_utf8_lossy(&out.stderr).contains(&unread(&dir, refused)),
                "{args:?} read {hidden} at {refused:o} as holding no home: {}",
                text(out)
            );
        }
    }
}

/// The size of an app whose home holds a directory that cannot be read is given as a minimum, on its
/// row and in the total, whether the directory is in the global home or in a project's tree, with
/// the number of entries left out. A home read whole keeps its plain figure.
#[test]
fn sbx_app_list_and_show_give_a_size_they_could_not_read_whole_as_a_minimum() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("apps/claude/home/kept/state"));
    touch_under(&sbx_dir.join("projects/testproj/apps/claude/home/kept/state"));
    touch_under(&sbx_dir.join("apps/codex/home/state"));
    const LEFT_OUT: &str = "1 entry could not be read; its bytes are missing from these figures.";
    for hidden in [
        "apps/claude/home/kept",
        "projects/testproj/apps/claude/home/kept",
    ] {
        let dir = sbx_dir.join(hidden);
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        if std::fs::read_dir(&dir).is_ok() {
            mode(0o700);
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let runs = [
            &["app", "list"][..],
            &["app", "list", "--shared"],
            &["app", "list", "--json"],
            &["app", "show", "claude"],
            &["app", "show", "claude", "--json"],
        ]
        .map(|args| fx.run(args));
        mode(0o700);
        for out in &runs[..2] {
            assert!(out.status.success(), "{hidden}: {}", text(out));
            let list = String::from_utf8_lossy(&out.stdout);
            let row = |name: &str| list.lines().find(|l| l.contains(name)).expect("a row");
            assert!(row("claude").contains("at least "), "{hidden}: {list}");
            assert!(!row("codex").contains("at least"), "{hidden}: {list}");
            let head = list.lines().next().expect("the header");
            assert!(head.contains("at least "), "the total, {hidden}: {list}");
            assert!(list.contains(LEFT_OUT), "{hidden}: {list}");
        }
        let doc: serde_json::Value = serde_json::from_slice(&runs[2].stdout).unwrap();
        let left_out: Vec<_> = doc["apps"]
            .as_array()
            .expect("an array")
            .iter()
            .map(|app| (app["name"].as_str(), app["unreadable"].as_u64()))
            .collect();
        assert_eq!(
            left_out,
            [(Some("claude"), Some(1)), (Some("codex"), Some(0))],
            "{hidden}: {doc}"
        );

        // `show` marks the total, the home that holds the directory and the entry it is under, and
        // no other figure.
        let show = String::from_utf8_lossy(&runs[3].stdout);
        let line = |what: &str| show.lines().find(|l| l.contains(what)).expect("a line");
        assert!(line("disk:").contains("at least "), "{hidden}: {show}");
        let (short, full) = match hidden.starts_with("apps/") {
            true => ("    global ·", "    project testproj ·"),
            false => ("    project testproj ·", "    global ·"),
        };
        assert!(line(short).contains("at least "), "{hidden}: {show}");
        assert!(!line(full).contains("at least "), "{hidden}: {show}");
        assert_eq!(show.matches("at least ").count(), 3, "{hidden}: {show}");
        assert!(show.contains(LEFT_OUT), "{hidden}: {show}");
        let doc: serde_json::Value = serde_json::from_slice(&runs[4].stdout).unwrap();
        assert_eq!(doc["unreadable"], 1, "{hidden}: {doc}");
    }
    for args in [&["app", "list"][..], &["app", "show", "claude"]] {
        let out = fx.run(args);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            !said.contains("at least") && !said.contains("could not be read"),
            "{args:?}: {said}"
        );
    }

    // A project's mise pool, which has a line of its own.
    let kept = sbx_dir.join("projects/testproj/apps/codex/mise/installs/jq/1.7.1");
    touch_under(&kept.join("bin"));
    let mode = |m| std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    let out = fx.run(&["app", "show", "codex"]);
    mode(0o700);
    let show = String::from_utf8_lossy(&out.stdout);
    let pool = show.lines().find(|l| l.contains("(mise pool)"));
    assert!(pool.expect("a line").contains("at least "), "{show}");
}

/// The verbs that name one app look for its homes under `apps/` and `projects/` too, and in each
/// project's tree: a place among them that cannot be read stops `app prune <name>` and `app show
/// <name>`, rather than sweep or show part of the app as all of it, as `--all` already does.
#[test]
fn sbx_app_named_verbs_fail_over_an_unreadable_home_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("apps/claude/home/state"));
    touch_under(&sbx_dir.join("projects/testproj/apps/claude/home/state"));
    // Each directory of homes refused whole, `projects/` listed but not entered, and one tree's
    // apps refused.
    for (hidden, refused) in [
        ("projects", 0o000),
        ("apps", 0o000),
        ("projects", 0o444),
        ("projects/testproj/apps", 0o000),
    ] {
        let dir = sbx_dir.join(hidden);
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
        mode(refused).unwrap();
        let shut = if hidden == "apps" {
            dir.clone()
        } else {
            sbx_dir.join("projects/testproj/apps")
        };
        if std::fs::read_dir(&shut).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let shapes = [
            &["app", "prune", "claude"][..],
            &["app", "show", "claude"][..],
        ];
        let outs: Vec<_> = shapes.iter().map(|args| fx.run(args)).collect();
        mode(0o700).unwrap();

        for (args, out) in shapes.iter().zip(&outs) {
            assert!(
                out.status.code() == Some(1)
                    && String::from_utf8_lossy(&out.stderr)
                        .contains(&format!("cannot read {}", dir.display())),
                "{args:?} read {hidden} at {refused:o} as holding no home: {}",
                text(out)
            );
        }
    }
}

#[test]
fn sbx_app_rm_purges_several_apps_in_one_call() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    // Two target apps, one with a global home and one with a per-project home, plus a third that
    // is not named and must survive.
    touch_under(&sbx_dir.join("apps/agent-one/home/state"));
    touch_under(&sbx_dir.join("projects/testproj/apps/agent-two/home/state"));
    touch_under(&sbx_dir.join("apps/agent-three/home/state"));

    // Three names with an absent one in the middle: each app is purged on its own, so the failing
    // name is reported without stopping the one after it, and the call exits non-zero.
    let out = fx.run(&[
        "app",
        "rm",
        "agent-one",
        "absent-app",
        "agent-two",
        "--purge",
    ]);
    assert!(
        !out.status.success(),
        "an app with nothing to purge must colour the exit code ({}): {}",
        out.status,
        text(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nothing to purge for 'absent-app'"),
        "the failing name is not the one reported: {}",
        text(&out)
    );
    assert!(
        !sbx_dir.join("apps/agent-one").exists(),
        "the app named before the failing one was not purged"
    );
    assert!(
        !sbx_dir.join("projects/testproj/apps/agent-two").exists(),
        "the failing name stopped the batch — the name after it was skipped"
    );
    assert!(
        sbx_dir.join("apps/agent-three/home/state").exists(),
        "an app that was not named was collateral"
    );
    // Each purged app reports its own summary…
    assert_eq!(
        stdout.matches("purged app").count(),
        2,
        "one summary line per purged app expected:\n{stdout}"
    );
    // …while the closing store note is batch-level: the store it points at is shared by every app
    // in the project, so one call prints it once however many apps it purged.
    assert_eq!(
        stdout.matches("nix:/flake: tool closures").count(),
        1,
        "the shared-store note must be printed once per call:\n{stdout}"
    );
}

#[test]
fn sbx_app_rm_counts_a_repeated_name_once() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("apps/agent-one/home/state"));

    // The same app named twice is one removal: a second pass would find nothing left and report a
    // phantom "nothing to purge" over work that in fact succeeded.
    let out = fx.run(&["app", "rm", "agent-one", "agent-one", "--purge"]);
    assert!(
        out.status.success(),
        "a repeated name reported a failure ({}): {}",
        out.status,
        text(&out)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("nothing to purge"),
        "the repeat was purged twice: {}",
        text(&out)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .matches("purged app")
            .count(),
        1,
        "the repeat produced a second summary line: {}",
        text(&out)
    );
    assert!(
        !sbx_dir.join("apps/agent-one").exists(),
        "the home survived the purge"
    );
}

#[test]
fn sbx_app_rm_gc_is_skipped_when_the_call_purged_nothing() {
    // Nothing on disk for any name: the sweep has no reclamation to make, so it must not run —
    // which is also what keeps this test free of nix and of a capable host.
    let fx = Project::new("app");
    let out = fx.run(&["app", "rm", "absent-app", "--purge", "--gc"]);
    assert!(
        !out.status.success(),
        "a call that purged nothing must not report success ({}): {}",
        out.status,
        text(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("this project's store"),
        "the sweep ran for a call that purged nothing:\n{stdout}"
    );
    assert!(
        !stdout.contains("nix:/flake: tool closures"),
        "a store note was printed with no purge to point it at:\n{stdout}"
    );
}

#[test]
fn sbx_app_rm_gc_requires_purge() {
    // `--gc` sweeps the store a purged home referenced, so it is meaningless without `--purge`.
    // This errors before any work, so it needs no capable host and no data setup.
    let fx = Project::new("app");
    let out = fx.run(&["app", "rm", "agent", "--gc"]);
    assert!(
        !out.status.success(),
        "`--gc` without `--purge` should be a usage error"
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "usage error should exit 2: {}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("requires `--purge`"),
        "the error should explain the --gc/--purge relationship: {}",
        text(&out)
    );
}

#[test]
fn sbx_app_rm_purge_refuses_while_a_session_is_live() {
    let fx = Project::new("app");
    let sbx_dir = fx.data_home.path().join("sbx");
    touch_under(&sbx_dir.join("apps/agent/home/state"));
    register_live_session(&fx, "agent");

    let out = fx.run(&["app", "rm", "agent", "--purge"]);
    assert!(
        !out.status.success(),
        "purge did not refuse a live app ({}): {}",
        out.status,
        text(&out)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("running session"),
        "refusal did not name the live session: {err}"
    );
    // Nothing was removed — the home is still there for a retry after the session stops.
    assert!(
        sbx_dir.join("apps/agent/home/state").exists(),
        "purge removed the home despite the live session"
    );
}

/// A purge names what it took off the disk and nothing else: an app imported and never launched
/// has its profile alone, and one pinned to a channel and never launched has the pin besides.
#[test]
fn a_purge_names_what_it_removed() {
    for (pinned, removed) in [(false, "(profile)"), (true, "(profile + channel pin)")] {
        let fx = Project::new("app");
        fx.write_profile("demo-app", &demo_profile());
        if pinned {
            touch_under(&fx.data_home.path().join("sbx/apps/demo-app/nixpkgs.lock"));
        }
        let out = common::output_ok(&mut fx.cmd(&["app", "rm", "demo-app", "--purge"]));
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(removed), "{removed}: {}", text(&out));
    }
}

/// `sbx app export --out` goes, like the two other exporters that compose a config file
/// (`bundle export --out`, `net groups export --out`), through the writer that lands a temporary
/// beside the destination and renames. A straight write truncates first, so an interrupted export
/// would leave a fragment at a path whose whole purpose is to be imported back; and it follows a
/// symlink at the destination, so `--out` into a directory the cage can write would turn into a
/// write through somebody else's name.
#[test]
fn app_export_does_not_write_through_a_symlink_at_its_destination() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());

    let victim = fx.proj.path().join("victim.toml");
    std::fs::write(&victim, b"original\n").unwrap();
    let out_path = fx.proj.path().join("export.toml");
    std::os::unix::fs::symlink(&victim, &out_path).unwrap();

    let out = fx.run_with_path(&["app", "export", "demo-app", "--out"], &out_path, &[]);
    assert!(
        out.status.success(),
        "sbx app export failed: {}",
        text(&out)
    );
    assert!(
        std::fs::read_to_string(&victim).unwrap() == "original\n",
        "the link's target was written through: {}",
        text(&out)
    );
    // The rename replaced the link itself: the profile now sits at the path that was named, as a
    // file of its own. An export that wrote nowhere would leave the link standing.
    assert!(
        std::fs::symlink_metadata(&out_path)
            .unwrap()
            .file_type()
            .is_file(),
        "the link at the destination is still there: {}",
        text(&out)
    );
    let written = std::fs::read_to_string(&out_path).unwrap();
    assert!(written.contains("cmd = \"demo\""), "{written}");
}

/// `--out` writes the profile as its file holds it, as standard output does: one saved in an
/// encoding sbx does not read is handed on as it is, and not repaired into another profile.
#[test]
fn app_export_writes_the_bytes_of_the_profile_at_its_destination() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", "");
    let held = b"# caf\xe9\ncmd = \"demo\"\n";
    std::fs::write(fx.profile_path("demo-app"), held).unwrap();

    let printed = common::output_ok(&mut fx.cmd(&["app", "export", "demo-app"]));
    assert_eq!(printed.stdout, held);
    let to = fx.proj.path().join("export.toml");
    let out = fx.run_with_path(&["app", "export", "demo-app", "--out"], &to, &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(std::fs::read(&to).unwrap(), held, "{}", text(&out));
}

/// The destination an export is given is typed, so a line break in it must not start a line of its
/// own when the write is refused, and the refusal names it a single time. The writer's own error
/// names it written out, and `sbx net groups export` prints that error alone; the other two
/// exporters do the same.
#[test]
fn the_destination_an_export_cannot_write_is_written_out() {
    let fx = Project::new("app");
    fx.write_profile("demo-app", &demo_profile());
    fx.write_bundle("demo", "packages = { demo = \"mise:aqua:example/demo\" }\n");
    let forged = "sbx: note: forged";
    // A file where the destination's directory should be: the writer is refused before it writes.
    let odd = fx.proj.path().join(format!("odd\n{forged}"));
    std::fs::write(&odd, b"").unwrap();
    let inside = odd.join("x.toml");
    let rows: [(&[&str], &Path); 3] = [
        (&["app", "export", "demo-app", "--out"], &inside),
        (&["bundle", "export", "demo", "--out"], &inside),
        (&["bundle", "export", "demo", "--out-dir"], &odd),
    ];
    for (args, dest) in rows {
        let out = fx.run_with_path(args, dest, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.code() == Some(1)
                && err.matches("cannot write").count() == 1
                && !err.lines().any(|l| l.starts_with(forged)),
            "{args:?}: {}",
            text(&out)
        );
    }
}

/// The config directory is `XDG_CONFIG_HOME`'s to name, so a line break in it would start a line of
/// its own wherever a message names a file under it: an import refused, or one that overwrites a
/// file and says where the previous one is kept, a removal refused, a listing that cannot read the
/// profiles. Each names the file written out; a row per message, each run against a fresh fixture.
#[test]
fn a_config_directory_a_message_names_is_written_out() {
    let forged = "sbx: note: forged";
    let mut failed = Vec::new();
    for row in 0..10 {
        let fx = Project::new("app");
        let config = fx.config_home.path().join(format!("o\n{forged}"));
        let apps = config.join("sbx/apps");
        let bundles = config.join("sbx/bundles");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(&bundles).unwrap();
        let src = fx.scratch().join("demo.toml");
        std::fs::write(&src, "cmd = \"demo\"\n").unwrap();
        let cmd = |args: &[&str]| {
            let mut cmd = fx.cmd(args);
            cmd.env("XDG_CONFIG_HOME", &config);
            cmd
        };
        let (mut cmd, phrase) = match row {
            0 => {
                std::fs::write(apps.join("demo.toml"), "cmd = \"demo\"\n").unwrap();
                (cmd(&["app", "import"]), "(use --force to overwrite)")
            }
            1 => {
                std::fs::write(apps.join("demo.toml"), "cmd = \"other\"\n").unwrap();
                std::fs::create_dir(apps.join("demo.toml.replaced")).unwrap();
                (
                    cmd(&["app", "import", "--force"]),
                    "cannot keep the profile being replaced",
                )
            }
            2 => {
                std::fs::create_dir(apps.join("demo.toml")).unwrap();
                (
                    cmd(&["app", "import", "--force"]),
                    "cannot read the profile being replaced",
                )
            }
            3 => {
                std::fs::write(apps.join("demo.toml"), "cmd = \"other\"\n").unwrap();
                (
                    cmd(&["app", "import", "--force"]),
                    "the previous one is kept at",
                )
            }
            4 => {
                let body = "packages = { demo = \"mise:aqua:example/demo\" }\n";
                std::fs::write(bundles.join("demo.toml"), body).unwrap();
                std::fs::write(&src, body.replace("demo =", "other =")).unwrap();
                (
                    cmd(&["bundle", "import", "--force"]),
                    "the previous one is kept at",
                )
            }
            5 => {
                // A bundle file the load drops declares nothing, yet its name is taken: the one
                // `--with-deps` would write collides with it.
                std::fs::write(bundles.join("bb.toml"), "not toml =\n").unwrap();
                let catalogue = fx.scratch().join("catalogue");
                for kind in ["app", "bundle"] {
                    std::fs::create_dir_all(catalogue.join(kind)).unwrap();
                }
                std::fs::write(catalogue.join("bundle/bb.toml"), "[env]\nA = \"1\"\n").unwrap();
                let profile = catalogue.join("app/demo.toml");
                std::fs::write(&profile, "use = [\"bb\"]\ncmd = \"demo\"\n").unwrap();
                let mut with_deps = cmd(&["app", "import", "--with-deps"]);
                with_deps.arg(&profile);
                failed.extend(forged_or_missing(
                    &mut with_deps,
                    "--with-deps: the bundle",
                    forged,
                ));
                continue;
            }
            6 => {
                std::fs::create_dir(apps.join("demo.toml")).unwrap();
                (cmd(&["app", "rm", "demo"]), "cannot remove")
            }
            7 => {
                std::fs::create_dir(apps.join("demo.toml")).unwrap();
                (cmd(&["app", "rm", "demo", "--purge"]), "cannot remove")
            }
            8 => {
                std::fs::create_dir(bundles.join("demo.toml")).unwrap();
                (cmd(&["bundle", "rm", "demo"]), "cannot remove")
            }
            _ => {
                std::fs::remove_dir(&apps).unwrap();
                std::fs::write(&apps, b"").unwrap();
                (cmd(&["app", "list"]), "cannot read")
            }
        };
        if row < 6 {
            cmd.arg(&src);
        }
        failed.extend(forged_or_missing(&mut cmd, phrase, forged));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `bundle export` and `bundle import` write on stdout names a path, written out: an export's
/// destination is the caller's to spell and an import lands under the config home, so a line break
/// in either would start a line that reads as sbx's own and an escape sequence would reach the
/// terminal. One row per sentence: a file exported, a directory exported, a bundle imported.
#[test]
fn the_path_a_bundle_export_or_import_names_is_written_out() {
    let fx = Project::new("app");
    fx.write_bundle("demo", "packages = { demo = \"mise:aqua:example/demo\" }\n");
    let frag = fx.proj.path().join("demo.toml");
    let out = fx.run_with_path(&["bundle", "export", "demo", "--out"], &frag, &[]);
    assert!(out.status.success(), "{}", text(&out));
    let forged = "sbx: note: forged";
    let odd = fx.scratch().join(format!("o\n{forged}\u{1b}[31m"));
    let mut to_file = fx.cmd(&["bundle", "export", "demo", "--out"]);
    to_file.arg(odd.join("demo.toml"));
    let mut to_dir = fx.cmd(&["bundle", "export", "demo", "--out-dir"]);
    to_dir.arg(odd.join("out"));
    let mut import = fx.cmd(&["bundle", "import"]);
    import.arg(&frag).env("XDG_CONFIG_HOME", odd.join("config"));
    let failed: Vec<String> = [
        ("exported bundle `demo` to", to_file),
        ("exported 1 bundle(s) to", to_dir),
        ("imported bundle `demo` into", import),
    ]
    .into_iter()
    .filter_map(|(phrase, mut cmd)| {
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        (!out.status.success()
            || !stdout.contains(phrase)
            || !stdout.contains("o\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b'))
        .then(|| format!("{phrase}: {:?}", text(&out)))
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `app import --with-deps` and `app show` write on stdout names a file under the config
/// home, written out: `XDG_CONFIG_HOME` is the environment's to spell, so a line break in it would
/// start a line that reads as sbx's own and an escape sequence would reach the terminal. One row
/// per sentence: a dependency imported beside the profile, and the profile `app show` reads.
#[test]
fn the_config_home_an_app_import_or_show_names_is_written_out() {
    let fx = Project::new("app");
    let forged = "sbx: note: forged";
    let config = fx.scratch().join(format!("o\n{forged}\u{1b}[31m"));
    let catalogue = fx.scratch().join("catalogue");
    for kind in ["app", "bundle"] {
        std::fs::create_dir_all(catalogue.join(kind)).unwrap();
    }
    std::fs::write(catalogue.join("bundle/bb.toml"), "[env]\nA = \"1\"\n").unwrap();
    let profile = catalogue.join("app/demo.toml");
    std::fs::write(&profile, "use = [\"bb\"]\ncmd = \"demo\"\n").unwrap();
    let mut with_deps = fx.cmd(&["app", "import", "--with-deps"]);
    with_deps.arg(&profile).env("XDG_CONFIG_HOME", &config);
    let mut show = fx.cmd(&["app", "show", "demo"]);
    show.env("XDG_CONFIG_HOME", &config);
    let failed: Vec<String> = [("imported bundle `bb` into", with_deps), ("profile:", show)]
        .into_iter()
        .filter_map(|(phrase, mut cmd)| {
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            (!out.status.success()
                || !stdout.contains(phrase)
                || !stdout.contains("o\\x0asbx: note: forged\\x1b[31m")
                || stdout.lines().any(|l| l.starts_with(forged))
                || stdout.contains('\x1b'))
            .then(|| format!("{phrase}: {:?}", text(&out)))
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The summary line `sbx bundle` prints for a bundle names an unknown section by its key, written
/// out: the key is the bytes of a file under `bundles/`, held to no charset, so a line break in it
/// would start a line that reads as sbx's own and an escape sequence would reach the terminal.
#[test]
fn the_section_a_bundle_summary_names_is_written_out() {
    let fx = Project::new("app");
    fx.write_bundle("x", "\"k\\nsbx: note: forged\\u001b[31m\" = 1\n");
    let forged = "sbx: note: forged";
    let out = fx.run(&["bundle"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success()
            && stdout.contains("section")
            && stdout.contains("k\\x0asbx: note: forged\\x1b[31m")
            && !stdout.lines().any(|l| l.starts_with(forged))
            && !stdout.contains('\x1b'),
        "{:?}",
        text(&out)
    );
}

/// What `app prune --drop` and `app rm --purge` write on stdout about what they remove is written
/// out: the entry `--drop` names is the caller's to spell and a removed home's path sits under the
/// data directory, which is `XDG_DATA_HOME`'s to name, so a line break in either would start a
/// line that reads as sbx's own and an escape sequence would reach the terminal. One row per
/// sentence: an entry a drop would take, and a home a purge removed. The forged line is short: the
/// purge row puts it in the data directory, which is held to the length a socket path leaves it.
#[test]
fn what_an_app_verb_removes_is_written_out() {
    let fx = Project::new("app");
    fx.write_profile("demo", "cmd = \"demo\"\n");
    let forged = "sbx: x";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let entry = fx.data_home.path().join("sbx/apps/demo/home").join(&odd);
    std::fs::create_dir_all(&entry).unwrap();
    std::fs::write(entry.join("f"), b"x").unwrap();
    let data = fx.scratch().join(&odd);
    let home = data.join("sbx/apps/demo/home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("state"), b"x").unwrap();
    let drop = fx.cmd(&["app", "prune", "demo", "--drop", &odd]);
    let mut purge = fx.cmd(&["app", "rm", "demo", "--purge"]);
    purge.env("XDG_DATA_HOME", &data);
    let failed: Vec<String> = [("global home", drop), ("removed home", purge)]
        .into_iter()
        .filter_map(|(phrase, mut cmd)| {
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            (!out.status.success()
                || !stdout.contains(phrase)
                || !stdout.contains("o\\x0asbx: x\\x1b[31m")
                || stdout.lines().any(|l| l.starts_with(forged))
                || stdout.contains('\x1b'))
            .then(|| format!("{phrase}: {:?}", text(&out)))
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The app `app prune --all` names above each home or pool it would sweep is written out: under
/// `--all` the names are the directories found under the data directory, not names a declaration
/// was held to, so a line break in one would start a line that reads as sbx's own and an escape
/// sequence would reach the terminal. One row per heading: a home's undeclared tool, and a pool's
/// stale version, each against a fresh fixture.
#[test]
fn the_app_an_all_prune_names_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let mut failed = Vec::new();
    for (phrase, flags) in [
        ("global home:", &[][..]),
        ("(no activation asks for it)", &["--stale"][..]),
    ] {
        let fx = Project::new("app");
        let sbx = fx.data_home.path().join("sbx");
        let version = sbx.join(format!("apps/{odd}/home/.local/share/mise/installs/t/1.0"));
        std::fs::create_dir_all(&version).unwrap();
        std::fs::write(version.join("f"), b"x").unwrap();
        let config = sbx.join(format!("apps/{odd}/home/.config/mise"));
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("config.toml"), "[tools]\nt = \"2.0\"\n").unwrap();
        fx.install_pool_tool(&odd, "testproj", "t", "1.0");
        let marker = sbx.join("projects/testproj/project");
        std::fs::write(marker, fx.proj.path().as_os_str().as_bytes()).unwrap();
        let mut args = vec!["app", "prune", "--all"];
        args.extend_from_slice(flags);
        let out = fx.run(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success()
            || !stdout.contains(phrase)
            || !stdout.contains("o\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b')
        {
            failed.push(format!("{flags:?}: {:?}", text(&out)));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `app list` writes on stdout is written out: its rows are named by the directories under
/// the data directory and the profile files under the config directory, neither of which the
/// listing holds to the app name rule, and its heading names the profiles directory, which is
/// `XDG_CONFIG_HOME`'s to spell. A line break in any of them would start a line that reads as
/// sbx's own and an escape sequence would reach the terminal. One row per source, each against a
/// fresh fixture: an installed home, an imported profile, and the profiles directory. The profile
/// row also holds the NAME column to the width of the form printed: its `yes` sits under the
/// heading's `PROFILE`.
#[test]
fn what_app_list_names_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let mut failed = Vec::new();
    for (phrase, row) in [("(global)", 0), ("yes", 1), ("profiles in", 2)] {
        let fx = Project::new("app");
        let sbx = fx.data_home.path().join("sbx");
        let app = if row == 0 { odd.as_str() } else { "demo" };
        let home = sbx.join("apps").join(app).join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("f"), b"x").unwrap();
        if row == 1 {
            let profiles = fx.config_home.path().join("sbx/apps");
            std::fs::create_dir_all(&profiles).unwrap();
            std::fs::write(profiles.join(format!("{odd}.toml")), "cmd = \"x\"\n").unwrap();
        }
        let mut cmd = fx.cmd(&["app", "list"]);
        if row == 2 {
            cmd.env("XDG_CONFIG_HOME", fx.scratch().join(&odd));
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let column = |line: &str, word: &str| {
            stdout
                .lines()
                .find(|l| l.contains(line))
                .and_then(|l| l.find(word))
        };
        let aligned = row != 1
            || (column("PROFILE", "PROFILE").is_some()
                && column("PROFILE", "PROFILE") == column("forged", "yes"));
        if !out.status.success()
            || !stdout.contains(phrase)
            || !stdout.contains("o\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b')
            || !aligned
        {
            failed.push(format!("{phrase}: {:?}", text(&out)));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The project tree id `app show` names on stdout, beside a per-project home's size, a pool's size
/// and each tool a pool self-equipped, is written out: the id is a directory's name under the data
/// directory, so a line break in it would start a line that reads as sbx's own and an escape
/// sequence would reach the terminal. One run carries the three lines, and each is required to be
/// there, so a line that was not printed cannot pass for one that was written out.
#[test]
fn the_project_an_app_show_names_is_written_out() {
    let fx = Project::new("app");
    fx.write_profile("demo", "cmd = \"demo\"\n");
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let tree = fx
        .data_home
        .path()
        .join("sbx/projects")
        .join(&odd)
        .join("apps/demo");
    std::fs::create_dir_all(tree.join("home")).unwrap();
    std::fs::write(tree.join("home/f"), b"x").unwrap();
    let version = tree.join("mise/installs/t/1.0");
    std::fs::create_dir_all(&version).unwrap();
    std::fs::write(version.join("f"), b"x").unwrap();
    let out = fx.run(&["app", "show", "demo"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let shown = "project o\\x0asbx: note: forged\\x1b[31m";
    let missing: Vec<&str> = [" · ", " (mise pool) · ", "  mise:t"]
        .into_iter()
        .filter(|tail| {
            !stdout
                .lines()
                .any(|l| l.contains(&format!("{shown}{tail}")))
        })
        .collect();
    assert!(
        out.status.success()
            && missing.is_empty()
            && stdout.contains("per-project self-equips:")
            && !stdout.lines().any(|l| l.starts_with(forged))
            && !stdout.contains('\x1b'),
        "missing {missing:?}: {:?}",
        text(&out)
    );
}

/// The pin `app show` names beside a prebuilt package is written out: it is read from a lock file
/// under the data directory and only shortened, so an escape sequence in it would reach the
/// terminal. The lock is read line by line, so the pin cannot carry a line break; the locator
/// beside it is held to an ASCII set when the declaration is read.
#[test]
fn the_pin_an_app_show_names_is_written_out() {
    let fx = Project::new("app");
    fx.write_profile(
        "demo",
        &format!("cmd = \"demo\"\n\n[packages]\ngui = \"deb:{DEB_URL}\"\n"),
    );
    fx.pin_deb("aaaaaaaaaaaaaaaa", DEB_URL, "\u{1b}[31mab");
    let out = fx.run(&["app", "show", "demo"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success()
            && stdout.contains("pinned in 1 tree (\\x1b[31mab)")
            && !stdout.contains('\x1b'),
        "{:?}",
        text(&out)
    );
}

/// Run `cmd`, whose refusal is to print `phrase`: what failed, naming the command, when the phrase
/// is missing or a line starts with `forged`, and nothing otherwise.
fn forged_or_missing(
    cmd: &mut std::process::Command,
    phrase: &str,
    forged: &str,
) -> Option<String> {
    let out = cmd.output().expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    (!err.contains(phrase) || err.lines().any(|l| l.starts_with(forged))).then(|| {
        format!(
            "{:?} `{phrase}`: {}",
            cmd.get_args().collect::<Vec<_>>(),
            text(&out)
        )
    })
}

/// The writes a directory's mode refuses name what they could not write, written out: an import
/// into a profiles directory under `XDG_CONFIG_HOME`, and a purge of a home whose directory sits
/// under a data directory from `XDG_DATA_HOME`.
#[test]
fn a_directory_a_refused_write_names_is_written_out() {
    use std::os::unix::fs::PermissionsExt as _;
    let forged = "sbx: note: forged";
    let fx = Project::new("app");
    let config = fx.config_home.path().join(format!("o\n{forged}"));
    let apps = config.join("sbx/apps");
    std::fs::create_dir_all(&apps).unwrap();
    // Short, so the data directory stays inside what a socket path leaves it.
    let data = fx.data_home.path().join(format!("o\n{forged}"));
    let homes = data.join("sbx/apps");
    std::fs::create_dir_all(homes.join("demo/home")).unwrap();
    let src = fx.scratch().join("demo.toml");
    std::fs::write(&src, "cmd = \"demo\"\n").unwrap();
    let mode = |m| {
        for dir in [&apps, &homes] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
        }
    };
    mode(0o500);
    if std::fs::File::create(apps.join("probe")).is_ok() {
        mode(0o700);
        skip_incapable!("running as root, which writes into a directory its mode refuses");
        return;
    }
    let mut import = fx.cmd(&["app", "import"]);
    import.arg(&src).env("XDG_CONFIG_HOME", &config);
    let mut purge = fx.cmd(&["app", "rm", "demo", "--purge"]);
    purge
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_DATA_HOME", &data);
    let failed: Vec<String> = [
        (&mut import, "cannot write"),
        (&mut purge, "could not remove"),
    ]
    .into_iter()
    .filter_map(|(cmd, phrase)| forged_or_missing(cmd, phrase, forged))
    .collect();
    mode(0o700);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A file an import cannot take a name from is named written out: a path that ends in `..` has no
/// file name, and a line break in it would start a line that reads as sbx's own. The three import
/// verbs share the refusal, so each is a row.
#[test]
fn a_file_an_import_cannot_name_is_written_out() {
    let forged = "sbx: note: forged";
    let fx = Project::new("app");
    let file = format!("o\n{forged}/..");
    let failed: Vec<String> = [
        &["app", "import"][..],
        &["bundle", "import"],
        &["net", "groups", "import"],
    ]
    .into_iter()
    .filter_map(|verb| {
        let mut cmd = fx.cmd(verb);
        cmd.arg(&file);
        forged_or_missing(&mut cmd, "cannot derive a name from", forged)
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `app prune --all` names on stderr is written out. Every app it sweeps is a directory under
/// the data directory and every project a tree id there, so either can hold a line break when made
/// by hand, as can the data directory itself; each would otherwise start a line that reads as sbx's
/// own.
#[test]
fn what_a_prune_of_every_app_names_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("x\n{forged}");
    let data = |fx: &Project| fx.data_home.path().join("sbx");
    let stderr = |out: std::process::Output| String::from_utf8_lossy(&out.stderr).into_owned();
    let mut rows = Vec::new();

    // A project config that cannot be read holds back every app's undeclared tools, by name.
    let fx = Project::new("app");
    std::fs::create_dir_all(data(&fx).join("apps").join(&odd).join("home")).unwrap();
    fx.write_project("x = \n");
    rows.push((
        "cannot be read whole",
        stderr(fx.run(&["app", "prune", "--all"])),
    ));

    // An activation record that cannot be read leaves a home's stale versions alone, by app and by
    // project.
    for home in [
        format!("apps/{odd}/home"),
        format!("projects/{odd}/apps/demo/home"),
    ] {
        let fx = Project::new("app");
        std::fs::create_dir_all(data(&fx).join(home).join(".config/mise/config.toml")).unwrap();
        let out = fx.run(&["app", "prune", "--all", "--stale"]);
        rows.push(("Its stale versions are left alone", stderr(out)));
    }

    // So does one that governs a project's pool, which is named by the project.
    let fx = Project::new("app");
    let tree = data(&fx).join("projects").join(&odd);
    std::fs::create_dir_all(tree.join("apps/demo/mise")).unwrap();
    std::fs::write(tree.join("project"), fx.proj.path().as_os_str().as_bytes()).unwrap();
    std::fs::create_dir_all(data(&fx).join("apps/demo/home/.config/mise/config.toml")).unwrap();
    let out = fx.run(&["app", "prune", "--all", "--stale"]);
    rows.push(("mise pool: ", stderr(out)));

    // A home whose mise config cannot be rewritten after a prune is named by its path.
    let fx = Project::new("app");
    fx.install_mise_tool(&odd, "jq", "1.7");
    let config = data(&fx)
        .join("apps")
        .join(&odd)
        .join("home/.config/mise/config.toml");
    std::fs::create_dir_all(config).unwrap();
    let out = fx.run(&["app", "prune", "--all", "--yes"]);
    rows.push(("the pruned tools are still listed", stderr(out)));

    // A project store that cannot be locked is named by the app that has a tree in it.
    let fx = Project::new("app");
    let tree = data(&fx).join("projects/p1");
    std::fs::create_dir_all(tree.join("apps").join(&odd).join("home")).unwrap();
    std::fs::create_dir(tree.join("store.lock")).unwrap();
    let out = fx.run(&["app", "prune", "--all", "--yes"]);
    rows.push(("cannot lock a project store", stderr(out)));

    // A launch holding that lock is waited for, by the app's name and the lock's path.
    let fx = Project::new("app");
    let tree = data(&fx).join("projects/p1");
    std::fs::create_dir_all(tree.join("apps").join(&odd).join("home")).unwrap();
    let cmd = fx.cmd(&["app", "prune", "--all", "--yes"]);
    rows.push((
        "waiting for the project's store lock",
        common::behind_a_held_lock(cmd, &tree.join("store.lock")),
    ));
    let fx = Project::new("app");
    let dir = fx.scratch().join(&odd);
    let tree = dir.join("projects/p1");
    std::fs::create_dir_all(tree.join("apps/demo/home")).unwrap();
    let mut cmd = fx.cmd(&["app", "prune", "--all", "--yes"]);
    cmd.env("SBX_DATA_DIR", &dir);
    rows.push((
        "waiting for the project's store lock",
        common::behind_a_held_lock(cmd, &tree.join("store.lock")),
    ));

    let failed: Vec<_> = rows
        .into_iter()
        .filter(|(phrase, err)| {
            !err.contains(phrase) || err.lines().any(|line| line.starts_with(forged))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The notes `app prune` prints carry sbx's prefix once: `diag::note` writes `sbx: note:`, so a
/// note that opened with `sbx:` again would read it twice. Each note is a row: an app a live
/// session holds, a home whose mise config cannot be read, a project config that cannot be read, an
/// app whose bundle is missing, an app whose profile cannot be loaded, and the tools these leave
/// alone.
#[test]
fn the_notes_a_prune_prints_carry_one_prefix() {
    let stderr = |out: std::process::Output| String::from_utf8_lossy(&out.stderr).into_owned();
    let mut rows = Vec::new();

    let fx = fixture_with_a_leftover();
    register_live_session(&fx, "demo-app");
    let out = fx.run(&["app", "prune", "--all", "--yes"]);
    rows.push(("a live session holds that home", stderr(out)));

    let fx = Project::new("app");
    let config = fx
        .data_home
        .path()
        .join("sbx/apps/demo/home/.config/mise/config.toml");
    std::fs::create_dir_all(config).unwrap();
    let out = fx.run(&["app", "prune", "--all", "--stale"]);
    rows.push(("Its stale versions are left alone", stderr(out)));

    let fx = fixture_with_a_leftover();
    fx.write_project("x = \n");
    let unread = stderr(fx.run(&["app", "prune", "--all"]));
    rows.push((
        "the project config exists but cannot be read",
        unread.clone(),
    ));
    rows.push((
        "the undeclared mise tools of demo-app are left alone",
        unread,
    ));

    let fx = fixture_with_a_leftover();
    fx.write_project("[app.bundled]\ncmd = [\"demo\"]\nuse = [\"tools\"]\n");
    let out = fx.run(&["trust", "--yes"]);
    assert!(out.status.success(), "trust failed: {}", text(&out));
    fx.install_mise_tool("bundled", "aqua-demo-tool", "1.0.0");
    let out = fx.run(&["app", "prune", "--all", "--yes"]);
    rows.push(("bundled: uses bundle `tools`", stderr(out)));

    let fx = fixture_with_a_leftover();
    fx.write_profile("demo-app", "cmd = \"demo\"\n\n[packages\n");
    let out = fx.run(&["app", "prune", "--all", "--yes"]);
    rows.push(("could not be loaded", stderr(out)));

    let failed: Vec<_> = rows
        .into_iter()
        .filter(|(phrase, err)| {
            let noted = err
                .lines()
                .any(|line| line.starts_with("sbx: note: app prune: ") && line.contains(phrase));
            !noted || err.contains("sbx: note: sbx: ")
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A purge waits for a launch of the app that holds a project's store lock, and names the lock: a
/// path under the data directory, which can hold a line break that would otherwise start a line
/// that reads as sbx's own.
#[test]
fn a_purge_names_the_lock_it_waits_for_written_out() {
    let forged = "sbx: note: forged";
    let fx = Project::new("app");
    let dir = fx.scratch().join(format!("x\n{forged}"));
    let tree = dir.join("projects/p1");
    std::fs::create_dir_all(tree.join("apps/demo/home")).unwrap();
    let mut cmd = fx.cmd(&["app", "rm", "demo", "--purge"]);
    cmd.env("SBX_DATA_DIR", &dir);
    let err = common::behind_a_held_lock(cmd, &tree.join("store.lock"));
    assert!(
        err.contains("waiting for the project's store lock")
            && !err.lines().any(|line| line.starts_with(forged)),
        "{err}"
    );
}

/// An app name a verb refuses as invalid is written out on the refusal's line: it failed the
/// charset, so it may hold anything, and a line break in it would start a line that reads as sbx's
/// own.
#[test]
fn an_app_name_a_verb_refuses_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("x\n{forged}");
    let fx = Project::new("app");
    let mut failures = Vec::new();
    for (phrase, args) in [
        ("is not a valid app name", vec!["app", "export", &odd]),
        ("is not a valid app name", vec!["app", "rm", &odd]),
        ("app show: ", vec!["app", "show", &odd]),
        (
            "invalid app name",
            vec!["net", "allow", "-a", &odd, "example.com"],
        ),
    ] {
        let err = String::from_utf8_lossy(&fx.run(&args).stderr).into_owned();
        if !err.contains(phrase) || err.lines().any(|line| line.starts_with(forged)) {
            failures.push(format!("{args:?}: {err}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// An import does not replace a file that is a link where the file goes, `--force` or not, and
/// whether the link leads to a file or nowhere yet: the file it leads to would stay as it was. So
/// for a profile, a bundle and an egress group. The refusal names the link to remove; once it is
/// removed, the import lands as a file of its own. A dependency `--with-deps` would write onto a
/// link is refused before the profile is written, so that nothing is.
#[test]
fn an_import_refuses_a_link_where_the_file_goes() {
    let is_link = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
    };
    // The verb, the directory it writes in, and the file it imports.
    let kinds = [
        (["app", "import"], "apps", "cmd = [\"true\"]\n"),
        (["bundle", "import"], "bundles", "env = { A = \"2\" }\n"),
        (
            ["net", "groups"],
            "net-groups",
            "entries = [\"a.example\"]\n",
        ),
    ];
    for (verb, dir, body) in kinds {
        for (exists, force) in [(false, false), (true, false), (true, true)] {
            let at = format!("{verb:?}, exists {exists}, force {force}");
            let fx = Project::new("app");
            let into = fx.config_home.path().join("sbx").join(dir);
            let dot = fx.config_home.path().join("dot");
            std::fs::create_dir_all(&into).unwrap();
            std::fs::create_dir_all(&dot).unwrap();
            let (file, link) = (dot.join("x.toml"), into.join("x.toml"));
            const KEPT: &str = "# kept\n";
            if exists {
                std::fs::write(&file, KEPT).unwrap();
            }
            std::os::unix::fs::symlink(&file, &link).unwrap();
            let incoming = fx.scratch().join("x.toml");
            std::fs::write(&incoming, body).unwrap();
            let incoming = incoming.to_str().expect("a UTF-8 fixture path");
            let mut import: Vec<&str> = verb.to_vec();
            if verb[0] == "net" {
                import.push("import");
            }
            import.push(incoming);
            import.extend(force.then_some("--force"));
            let refused = fx.run(&import);
            let said = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(1), "{at}: {said}");
            assert!(
                said.contains("an import does not replace a link"),
                "{at}: {said}"
            );
            assert!(is_link(&link), "{at}: the link was replaced");
            assert_eq!(
                std::fs::read_to_string(&file).ok().as_deref(),
                exists.then_some(KEPT),
                "{at}: the file the link leads to was changed"
            );
            let rm = said
                .split_once("(`rm ")
                .and_then(|(_, rest)| rest.split_once("`)"))
                .unwrap_or_else(|| panic!("{at}: no link named to remove: {said}"))
                .0;
            std::fs::remove_file(rm).unwrap();
            let landed = fx.run(&import);
            assert!(
                landed.status.success(),
                "{at}: {}",
                String::from_utf8_lossy(&landed.stderr)
            );
            assert!(!is_link(&link), "{at}");
            assert_eq!(std::fs::read_to_string(&link).unwrap(), body, "{at}");
        }
    }

    // `--with-deps`: the bundle the profile uses would land on a link that leads nowhere.
    let fx = Project::new("app");
    let catalogue = fx.scratch().join("cat");
    std::fs::create_dir_all(catalogue.join("app")).unwrap();
    std::fs::create_dir_all(catalogue.join("bundle")).unwrap();
    std::fs::write(
        catalogue.join("app/y.toml"),
        "cmd = [\"true\"]\nuse = [\"bz\"]\n",
    )
    .unwrap();
    std::fs::write(catalogue.join("bundle/bz.toml"), "env = { A = \"2\" }\n").unwrap();
    let sbx = fx.config_home.path().join("sbx");
    std::fs::create_dir_all(sbx.join("bundles")).unwrap();
    let link = sbx.join("bundles/bz.toml");
    std::os::unix::fs::symlink(fx.config_home.path().join("nowhere/bz.toml"), &link).unwrap();
    let profile = catalogue.join("app/y.toml");
    let refused = fx.run(&["app", "import", profile.to_str().unwrap(), "--with-deps"]);
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "--with-deps: {said}");
    assert!(
        said.contains("an import does not replace a link"),
        "--with-deps: {said}"
    );
    assert!(is_link(&link), "--with-deps: the link was replaced");
    assert!(
        !sbx.join("apps/y.toml").exists(),
        "--with-deps: the profile was written"
    );
}

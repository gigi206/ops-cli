//! Integration tests for `sbx path`: the built binary lists every on-disk
//! location sbx uses, grouped by XDG base, marks which exist, and enumerates the
//! per-project / per-app / per-profile entries actually on disk. Read-only: no
//! trust gate, no network — so the assertions exercise the layout against
//! redirected XDG data/config/state dirs and a temp project as the cwd.

#[macro_use]
mod common;
use common::project::Project;

/// Whether `line` holds a `YYYY-MM-DD` date: four digits, a dash, two, a dash, two, with no digit
/// on either side. A digit pair alone, a `20` in a path or a pid, proves nothing.
fn holds_a_civil_date(line: &str) -> bool {
    let b = line.as_bytes();
    (0..b.len().saturating_sub(9)).any(|i| {
        let w = &b[i..i + 10];
        let digits = |r: std::ops::Range<usize>| w[r].iter().all(u8::is_ascii_digit);
        let before = i == 0 || !b[i - 1].is_ascii_digit();
        let after = i + 10 == b.len() || !b[i + 10].is_ascii_digit();
        digits(0..4)
            && w[4] == b'-'
            && digits(5..7)
            && w[7] == b'-'
            && digits(8..10)
            && before
            && after
    })
}

#[test]
fn path_lists_the_three_bases_with_present_absent_markers() {
    let fx = Project::new("path");
    // Nothing has run yet, so an entry is there only where it is made here.
    let (data, config) = (
        fx.data_home.path().join("sbx"),
        fx.config_home.path().join("sbx"),
    );
    std::fs::create_dir_all(data.join("plugins")).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("sbx.toml"), "").unwrap();
    let made = ["plugins/", "sbx.toml"];
    let out = fx.run(&["path"]);
    assert!(out.status.success(), "sbx path must exit 0");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("sbx on-disk locations"), "header:\n{s}");
    // All three bases are listed, each with its XDG-contract hint.
    assert!(
        s.contains("data:") && s.contains("config:") && s.contains("state:"),
        "bases:\n{s}"
    );
    assert!(s.contains("$XDG_DATA_HOME/sbx"), "data env hint:\n{s}");
    assert!(s.contains("$XDG_CONFIG_HOME/sbx"), "config env hint:\n{s}");
    assert!(s.contains("$XDG_STATE_HOME/sbx"), "state env hint:\n{s}");
    // Every known entry appears, and each carries a present/absent tag — never
    // a bare path with no state.
    for entry in [
        "store/",
        "engine/",
        "plugins/",
        "stores/",
        "sessions/",
        "egress/",
        "mise/",
        "gcroots/",
        "projects/",
        "apps/",
        "sbx.toml",
        "trusted/",
    ] {
        // On its own line: a tag anywhere else in the output, a base's own, says nothing about it.
        let line = s
            .lines()
            .find(|l| l.trim_start().starts_with(entry))
            .unwrap_or_else(|| panic!("entry {entry} listed:\n{s}"));
        let state = match made.contains(&entry) {
            true => "(present)",
            false => "(absent)",
        };
        assert!(
            line.contains(state),
            "entry {entry} is {state}: {line:?}\n{s}"
        );
    }
    // The cross-reference to the config-files overview is shown.
    assert!(s.contains("sbx config path"), "cross-ref:\n{s}");
}

#[test]
fn path_enumerates_per_project_per_app_and_per_profile_entries() {
    let fx = Project::new("path");
    // A project runtime tree, a global app home (data), and an imported profile
    // (config) — the three enumeration axes.
    std::fs::create_dir_all(fx.data_home.path().join("sbx/projects/abcdef")).unwrap();
    std::fs::create_dir_all(fx.data_home.path().join("sbx/apps/myagent")).unwrap();
    let cfg_apps = fx.config_home.path().join("sbx/apps");
    std::fs::create_dir_all(&cfg_apps).unwrap();
    std::fs::write(cfg_apps.join("codex.toml"), "").unwrap();
    // A non-.toml file in the profiles dir is ignored by the Profiles filter.
    std::fs::write(cfg_apps.join("README.txt"), "").unwrap();

    let out = fx.run(&["path"]);
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    // Each enumerated child appears indented under its parent.
    assert!(s.contains("    abcdef"), "project id enumerated:\n{s}");
    // A markerless project (no `project` file) is annotated with its state, and the line carries a
    // YYYY-MM-DD date, the "is this stale?" signal a cleanup decision rests on.
    assert!(
        s.contains("(markerless)"),
        "markerless state shown for a project:\n{s}"
    );
    let project_line = s
        .lines()
        .find(|l| l.contains("abcdef") && l.contains("(markerless)"))
        .unwrap_or_else(|| panic!("the project's line:\n{s}"));
    assert!(
        holds_a_civil_date(project_line),
        "a YYYY-MM-DD date is rendered beside the state: {project_line:?}"
    );
    assert!(
        s.contains("    myagent"),
        "global app home enumerated:\n{s}"
    );
    assert!(
        s.contains("    codex"),
        "profile enumerated (suffix stripped):\n{s}"
    );
    // The non-profile file is not shown as a profile.
    assert!(!s.contains("    README"), "non-.toml excluded:\n{s}");
    // A project child's full path is shown beside its name.
    assert!(
        s.contains(
            fx.data_home
                .path()
                .join("sbx/projects/abcdef")
                .to_str()
                .unwrap()
        ),
        "project child path:\n{s}"
    );
    assert!(
        s.contains(
            fx.config_home
                .path()
                .join("sbx/apps/codex.toml")
                .to_str()
                .unwrap()
        ),
        "profile child keeps .toml in path:\n{s}"
    );
}

#[test]
fn path_json_is_a_valid_document_carrying_the_layout() {
    let fx = Project::new("path");
    std::fs::create_dir_all(fx.data_home.path().join("sbx/projects/abcdef")).unwrap();
    std::fs::create_dir_all(fx.data_home.path().join("sbx/apps/myagent")).unwrap();
    let cfg_apps = fx.config_home.path().join("sbx/apps");
    std::fs::create_dir_all(&cfg_apps).unwrap();
    std::fs::write(cfg_apps.join("codex.toml"), "").unwrap();

    let out = fx.run(&["path", "--json"]);
    assert!(out.status.success(), "sbx path --json must exit 0");
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("path --json must emit valid JSON");

    let bases = doc["bases"].as_array().expect("bases array");
    assert_eq!(bases.len(), 3, "three bases");
    assert_eq!(bases[0]["label"], "data");
    assert_eq!(bases[1]["label"], "config");
    assert_eq!(bases[2]["label"], "state");

    // The data root is reflected, and a present project is enumerated as a child.
    let data = &bases[0];
    assert_eq!(
        data["root"],
        fx.data_home.path().join("sbx").to_str().unwrap()
    );
    let projects = data["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "projects/")
        .unwrap();
    let kids = projects["children"].as_array().expect("projects children");
    assert!(
        kids.iter().any(|c| c["name"] == "abcdef"),
        "project child: {kids:?}"
    );
    let apps = data["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "apps/")
        .unwrap();
    assert!(
        apps["children"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "myagent"),
        "app child: {:?}",
        apps["children"]
    );

    // A profile child's path keeps the .toml suffix; the name drops it.
    let config = &bases[1];
    let profiles = config["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "apps/")
        .unwrap();
    let pkids = profiles["children"].as_array().expect("profile children");
    let codex = pkids.iter().find(|c| c["name"] == "codex").unwrap();
    assert!(
        codex["path"].as_str().unwrap().ends_with("/codex.toml"),
        "profile path keeps suffix: {:?}",
        codex["path"]
    );
}

/// Every directory of the config root sbx reads is listed, the bundles and the host groups with the
/// app profiles, each with the files it holds.
#[test]
fn path_lists_the_bundles_and_the_host_groups() {
    let fx = Project::new("path");
    for (dir, name) in [("bundles", "rust"), ("net-groups", "crates")] {
        let at = fx.config_home.path().join("sbx").join(dir);
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join(format!("{name}.toml")), "").unwrap();
    }
    let out = fx.run(&["path", "--json"]);
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("a JSON document");
    let entries = doc["bases"][1]["entries"].as_array().unwrap();
    for (label, name) in [("bundles/", "rust"), ("net-groups/", "crates")] {
        let entry = entries.iter().find(|e| e["label"] == label);
        let entry = entry.unwrap_or_else(|| panic!("no `{label}` in {entries:?}"));
        assert_eq!(entry["exists"], true, "{label}");
        assert_eq!(entry["children"][0]["name"], name, "{label}");
    }
}

#[test]
fn path_rejects_an_unknown_flag() {
    let fx = Project::new("path");
    let out = fx.run(&["path", "--bogus"]);
    assert!(!out.status.success(), "unknown flag must not succeed");
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("unknown argument"), "stderr:\n{s}");
}

/// A data directory sbx *refused* is not a machine with nowhere to put a store, and `sbx path` must
/// not report it as one.
///
/// `Layout::from_env` collapses both into `None`, and the render draws `(no base)` either way — so
/// the exit code is the only thing separating "nothing is configured here" from "sbx declined the
/// directory you named, and said so on stderr". The corner that needs its own case is a refused
/// `$SBX_DATA_DIR` with no default base behind it: nothing resolves, so a check that only asks
/// whether a default base exists calls the refusal an absence. It is refused as it is written, or
/// once its links are followed.
#[test]
fn path_fails_when_the_data_directory_was_refused_rather_than_absent() {
    let fx = Project::new("path");
    let to_the_root = fx.scratch().join("root");
    std::os::unix::fs::symlink("/", &to_the_root).expect("a link");
    let to_the_root = to_the_root.to_str().expect("utf-8 fixture path");
    for (named, why) in [
        ("rel/data", "SBX_DATA_DIR must be an absolute path"),
        (to_the_root, "below `/`"),
    ] {
        let out = fx
            .cmd(&["path"])
            .env("SBX_DATA_DIR", named)
            .env_remove("XDG_DATA_HOME")
            .env_remove("HOME")
            .output()
            .expect("spawn sbx");
        assert!(
            !out.status.success(),
            "a refused data directory must not exit 0:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(why),
            "the refusal says which directory and why:\n{err}"
        );
    }
}

/// An exported `SBX_DATA_DIR` wins over the `XDG_DATA_HOME` a fixture names, so a suite run on a
/// machine that exports it reads and writes that machine's data directory. Every shared launcher
/// removes the variable, as `get_envs` reports it, and a test that wants one sets it afterwards,
/// as the test above does.
#[test]
fn every_shared_launcher_leaves_an_inherited_data_dir_out() {
    let fx = Project::new("path");
    let launchers = [
        ("common::sbx", common::sbx_command(&[])),
        ("common::isolated_sbx", common::isolated_sbx("")),
        ("Project::cmd_in", fx.cmd(&[])),
    ];
    let through: Vec<&str> = launchers
        .iter()
        .filter(|(_, cmd)| {
            !cmd.get_envs()
                .any(|(var, value)| var == "SBX_DATA_DIR" && value.is_none())
        })
        .map(|(name, _)| *name)
        .collect();
    assert!(
        through.is_empty(),
        "an inherited SBX_DATA_DIR reaches sbx through {through:?}"
    );
}

/// No shared launcher falls back on a directory of whoever runs the suite. Reading a configuration
/// resolves the data directory and mounts the volume it points at, so a launcher that names none
/// mounts the developer's own.
#[test]
fn every_shared_launcher_names_the_directories_sbx_works_in() {
    let fx = Project::new("path");
    let launchers = [
        ("common::sbx", common::sbx_command(&[])),
        ("common::isolated_sbx", common::isolated_sbx("")),
        ("Project::cmd_in", fx.cmd(&[])),
    ];
    let mut unnamed = Vec::new();
    for (name, cmd) in &launchers {
        for wanted in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"] {
            let named = cmd
                .get_envs()
                .any(|(var, value)| var == wanted && value.is_some());
            if !named {
                unnamed.push(format!("{name}: {wanted}"));
            }
        }
    }
    assert!(unnamed.is_empty(), "{unnamed:?}");
}

/// A one-shot override the shell of whoever runs the suite carries reaches no `sbx` a test starts:
/// each would answer for that posture, and not for the configuration the test wrote. The engines of
/// the machine, and what the suite is run under, are left as they are.
#[test]
fn an_override_left_in_the_environment_reaches_no_test() {
    let mut command = std::process::Command::new("sbx");
    let inherited = [
        "SBX_NET",
        "SBX_CONFIG",
        "SBX_ENV_TOKEN",
        "SBX_LIMIT_TASKS_MAX",
        "SBX_PACKAGE_JQ",
        "SBX_DATA_DIR",
        "SBX_AN_OVERRIDE_ADDED_LATER",
        "SBX_NIX_BIN",
        "SBX_BWRAP_BIN",
        "SBX_REQUIRE_CAPABLE",
        "SBX_SKIP_LOG",
        "SBX_TEST_TMPDIR",
        "PATH",
    ];
    common::pin_environment(&mut command, inherited.into_iter().map(Into::into));
    let mut removed: Vec<_> = command
        .get_envs()
        .filter(|(_, value)| value.is_none())
        .filter_map(|(name, _)| name.to_str())
        .filter(|name| name.starts_with("SBX_"))
        .collect();
    removed.sort_unstable();
    let mut wanted = inherited[..7].to_vec();
    wanted.sort_unstable();
    assert_eq!(removed, wanted);
}

/// No shared launcher reaches the desktop of whoever runs the suite: a refusal a test provokes
/// would be raised there.
#[test]
fn no_shared_launcher_reaches_the_desktop() {
    let fx = Project::new("path");
    for (name, cmd) in [
        ("common::sbx", common::sbx_command(&[])),
        ("common::isolated_sbx", common::isolated_sbx("")),
        ("Project::cmd", fx.cmd(&[])),
    ] {
        let bus = cmd
            .get_envs()
            .find_map(|(key, value)| (key == "DBUS_SESSION_BUS_ADDRESS").then_some(value));
        assert_eq!(
            bus.flatten(),
            Some(common::NO_SESSION_BUS.as_ref()),
            "{name}"
        );
    }
}

/// The host's git that sbx asks what a project's repository reads finds a global configuration
/// through the inherited `HOME`, and a `core.hooksPath` there turns a path of the project
/// read-only: a test of the mask would pass or fail on the configuration of whoever runs the suite.
/// Every shared launcher holds that git to none, so a home whose `.gitconfig` names `.githooks`
/// leaves that directory open. The repository is laid out by hand, so the test runs no git of its
/// own.
#[test]
fn every_shared_launcher_holds_the_hosts_git_to_no_global_configuration() {
    let fx = Project::new("path");
    let root = fx.proj.path();
    for dir in [".git/hooks", ".git/objects", ".git/refs"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let home = fx.scratch();
    std::fs::write(home.join(".gitconfig"), "[core]\n\thooksPath = .githooks\n").unwrap();
    let args = ["test", "fs", ".githooks"];
    let mut isolated = common::isolated_sbx("");
    isolated.args(args);
    let launchers = [
        ("common::sbx", common::sbx_command(&args)),
        ("common::isolated_sbx", isolated),
        ("Project::cmd_in", fx.cmd(&args)),
    ];
    let mut held = Vec::new();
    for (name, mut cmd) in launchers {
        let out = cmd
            .current_dir(root)
            .env("HOME", home)
            .output()
            .expect("spawn sbx");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let open = stdout
            .lines()
            .any(|line| line.trim_start().starts_with("OPEN") && line.ends_with(".githooks"));
        if !out.status.success() || !open {
            held.push(format!(
                "{name}:\n{stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(
        held.is_empty(),
        "a `.gitconfig` in the home reaches the host's git through {held:#?}"
    );
}

/// A git hook exports `GIT_DIR` to what it runs, and a shell may export any other `GIT_*`
/// variable. The pin removes each one by its prefix, whatever its name, and sets both configuration
/// files after the removal, so an inherited `GIT_CONFIG_GLOBAL` does not take the pin with it.
#[test]
fn the_host_git_pin_drops_every_inherited_git_variable() {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    let parent = [
        ("GIT_DIR", "/elsewhere/.git"),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_GLOBAL", "/home/someone/.gitconfig"),
        ("GIT_SOMETHING_LATER", "x"),
        ("HOME", "/home/someone"),
    ]
    .map(|(key, value)| (OsString::from(key), OsString::from(value)));
    let mut cmd = std::process::Command::new("git");
    common::pin_host_git_over(&mut cmd, parent);
    let envs: BTreeMap<String, Option<String>> = cmd
        .get_envs()
        .map(|(key, value)| {
            let text = |s: &std::ffi::OsStr| s.to_string_lossy().into_owned();
            (text(key), value.map(text))
        })
        .collect();
    let expected: BTreeMap<String, Option<String>> = [
        ("GIT_CONFIG_COUNT", None),
        ("GIT_CONFIG_GLOBAL", Some("/dev/null")),
        ("GIT_CONFIG_NOSYSTEM", Some("1")),
        ("GIT_CONFIG_SYSTEM", Some("/dev/null")),
        ("GIT_DIR", None),
        ("GIT_SOMETHING_LATER", None),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.map(str::to_owned)))
    .collect();
    assert_eq!(envs, expected);
}

/// A fixture builds its repository with `common::git`, which holds that git as the shared launchers
/// hold the one sbx asks.
#[test]
fn the_fixture_git_is_held_as_the_launchers_are() {
    let cmd = common::git();
    let global = cmd
        .get_envs()
        .find(|(key, _)| *key == "GIT_CONFIG_GLOBAL")
        .and_then(|(_, value)| value);
    assert_eq!(global, Some(std::ffi::OsStr::new("/dev/null")));
}

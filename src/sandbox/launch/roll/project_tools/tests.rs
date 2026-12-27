use super::*;
use crate::config::AppHomeScope;

/// A trusted project whose mise file declares one tool the roll handles and one `nix:` tool it
/// leaves to the `nix:` roll, with four apps: a global one, a project-scoped one, one with no
/// command and one whose own `[env]` disables the tool.
fn fixture(reads_project_pool: bool) -> Resolved {
    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.mise = Some(crate::config::MiseConfig {
        name: "mise.toml".into(),
        state: crate::trust::TrustState::Trusted,
        files: vec![(
            "mise.toml".into(),
            b"[tools]\n\"nix:jq\" = \"latest\"\n\"core:demo-runtime\" = \"2\"\n".to_vec(),
        )],
    });
    cfg.apps_read_project_pool = reads_project_pool;
    let app = |scope: AppHomeScope, cmd: &[&str], env: &[(&str, &str)]| {
        let mut app = crate::testutil::app_with(Vec::new());
        app.home_scope = scope;
        app.cmd = cmd.iter().map(|s| s.to_string()).collect();
        app.env = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        app
    };
    cfg.apps
        .insert("global-app".into(), app(AppHomeScope::Global, &["x"], &[]));
    cfg.apps
        .insert("scoped-app".into(), app(AppHomeScope::Project, &["x"], &[]));
    cfg.apps
        .insert("no-cmd".into(), app(AppHomeScope::Global, &[], &[]));
    cfg.apps.insert(
        "disabling".into(),
        app(
            AppHomeScope::Global,
            &["x"],
            &[("MISE_DISABLE_TOOLS", "demo-runtime")],
        ),
    );
    cfg
}

/// A pool that holds nothing.
fn no_copies(_: &str) -> Vec<InstalledTool> {
    Vec::new()
}

fn names(plan: &ProjectToolsPlan) -> (Vec<String>, Vec<String>) {
    (
        plan.groups.iter().map(|g| g.home.label()).collect(),
        plan.following.clone(),
    )
}

/// The roll walks the project's home and each launchable app's, with the tokens each one equips; a
/// global app that reads the project's pool follows it instead, and only where this host's
/// bubblewrap can mount the pool.
#[test]
fn the_project_tools_roll_walks_each_home_that_keeps_its_own_copy() {
    let project = "project".to_string();
    let global = "app: global-app".to_string();
    let scoped = "app: scoped-app".to_string();

    // Not granted: every launchable app with a token keeps its own copy.
    let plan = project_tools_plan(&fixture(false), None, true, &no_copies);
    assert_eq!(
        names(&plan),
        (
            vec![project.clone(), global.clone(), scoped.clone()],
            vec![]
        )
    );
    assert_eq!(
        plan.groups[0].tokens,
        ["core:demo-runtime@2"],
        "no `nix:` tool"
    );

    // Granted: the global app follows the project's pool; a project-scoped app cannot read it.
    let plan = project_tools_plan(&fixture(true), None, true, &no_copies);
    assert_eq!(
        names(&plan),
        (
            vec![project.clone(), scoped.clone()],
            vec!["global-app".to_string()]
        )
    );

    // Granted on a bubblewrap that cannot mount the pool: the app reads nothing, so it is rolled.
    let plan = project_tools_plan(&fixture(true), None, false, &no_copies);
    assert_eq!(
        names(&plan),
        (
            vec![project.clone(), global.clone(), scoped.clone()],
            vec![]
        )
    );

    // `--app` narrows to that app's home and leaves the project's alone.
    let plan = project_tools_plan(&fixture(false), Some("global-app"), true, &no_copies);
    assert_eq!(names(&plan), (vec![global], vec![]));
    let plan = project_tools_plan(&fixture(true), Some("global-app"), true, &no_copies);
    assert_eq!(names(&plan), (vec![], vec!["global-app".to_string()]));
}

/// An app that reads the project's pool is rolled for the tools its own pool holds a copy of, which
/// are the ones it runs, and for no other: handed one the home does not hold, mise installs it. A
/// tool the project does not ask for, and one with no version installed, make no copy.
#[test]
fn an_app_that_reads_the_projects_pool_is_rolled_for_its_own_copies() {
    let mut cfg = fixture(true);
    let mise = cfg.mise.as_mut().expect("the fixture's mise file");
    mise.files[0]
        .1
        .extend(b"\"npm:@demo/kept\" = \"latest\"\n\"pipx:followed\" = \"1\"\n");
    // A tool of the app's pool: its directory, the token mise recorded there, its versions.
    type Held<'a> = (&'a str, Option<&'a str>, &'a [&'a str]);
    let cases: [(&[Held], &[&str]); 3] = [
        // Told by the token mise recorded, and by the directory's name.
        (
            &[("npm-demo-kept", Some("npm:@demo/kept"), &["1.0"])],
            &["npm:@demo/kept@latest"],
        ),
        (
            &[
                ("demo-runtime", None, &["2.1"]),
                ("npm-demo-kept", None, &["1.0"]),
            ],
            &["core:demo-runtime@2", "npm:@demo/kept@latest"],
        ),
        (
            &[
                ("npm-other", Some("npm:other"), &["1.0"]),
                ("pipx-followed", Some("pipx:followed"), &[]),
            ],
            &[],
        ),
    ];
    for (held, rolled) in cases {
        let own = |app: &str| match app {
            "global-app" => held
                .iter()
                .map(|(name, token, versions)| InstalledTool {
                    name: name.to_string(),
                    dir_name: name.into(),
                    token: token.map(str::to_string),
                    versions: versions.iter().map(|v| v.to_string()).collect(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let plan = project_tools_plan(&cfg, Some("global-app"), true, &own);
        let (groups, following) = names(&plan);
        match plan.groups.as_slice() {
            [] => {
                assert_eq!(rolled, &[] as &[&str]);
                assert_eq!(following, ["global-app"]);
            }
            [group] => {
                assert_eq!(group.tokens, rolled);
                assert_eq!(groups, ["app: global-app"]);
                assert_eq!(following, Vec::<String>::new());
            }
            _ => panic!("one app was selected: {groups:?}"),
        }
    }
    // One that does not read the pool is rolled for every tool, whatever it holds.
    cfg.apps_read_project_pool = false;
    let plan = project_tools_plan(&cfg, Some("global-app"), true, &no_copies);
    assert_eq!(plan.groups[0].tokens.len(), 3);
}

/// A stand-in `mise` that appends its argv and the two variables the roll sets to
/// `$SBX_TEST_RECORD`, one line per call.
fn recording_mise(path: &Path) {
    crate::testutil::write_executable(
        path,
        "#!/bin/sh\necho \"trusted=${MISE_TRUSTED_CONFIG_PATHS-unset} \
         prune=${MISE_UPGRADE_AUTO_PRUNE-unset} mise $*\" >> \"$SBX_TEST_RECORD\"\n",
    );
}

/// The roll's command trusts the project's mise file, which mise otherwise ignores and then reports
/// every tool up to date; passes the tokens after a `--`; asks a dry run with `--dry-run`; and keeps
/// mise from scheduling a deletion in a global app's pool, whose state other projects share.
#[test]
fn the_project_tools_roll_trusts_the_file_and_schedules_no_deletion_in_a_global_app() {
    let bash = PathBuf::from("/bin/bash");
    if !bash.is_file() {
        skip_incapable!("skipping project tools roll run: no /bin/bash on this host");
        return;
    }
    let dir = crate::testutil::TmpDir::new();
    recording_mise(&dir.path().join("mise"));
    let tokens = vec!["--help".to_string(), "core:demo-runtime@2".to_string()];
    for (runtime, mode, called) in [
        (
            binds::Runtime::ProjectDefault,
            RollMode::Apply,
            "trusted=/demo/project prune=unset mise -C /demo/project upgrade -- --help core:demo-runtime@2",
        ),
        (
            binds::Runtime::GlobalApp("demo-app"),
            RollMode::Apply,
            "trusted=/demo/project prune=0 mise -C /demo/project upgrade -- --help core:demo-runtime@2\n\
             trusted=/demo/project prune=0 mise -C /demo/project outdated --json -- --help\n\
             trusted=/demo/project prune=0 mise -C /demo/project outdated --json -- core:demo-runtime@2",
        ),
        (
            binds::Runtime::ProjectApp("demo-app"),
            RollMode::DryRun,
            "trusted=/demo/project prune=unset mise -C /demo/project upgrade --dry-run -- --help core:demo-runtime@2",
        ),
    ] {
        let record = dir.path().join("record");
        let _ = std::fs::remove_file(&record);
        let argv = project_tools_upgrade_cmd(
            runtime,
            Path::new("./mise"),
            &bash,
            Path::new("/usr/bin/env"),
            Path::new("/demo/project"),
            &tokens,
            mode,
        );
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(dir.path())
            .env("SBX_TEST_RECORD", &record)
            .env_remove("MISE_UPGRADE_AUTO_PRUNE")
            .output()
            .expect("run the generated roll script");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("the stand-in recorded its call"),
            format!("{called}\n")
        );
    }
}

/// mise says it upgraded a tool whose new version another pool holds, and installs nothing. A global
/// app's roll then installs in the app's own pool each tool `mise outdated` still names, at that
/// version, its options kept, and exits as that install did. A tool that could not be looked up then
/// is reported as one, whatever mise said it moved to. It asks nothing after an upgrade that
/// failed, nor in a dry run, nor in a home that reads no other pool.
#[test]
fn a_global_apps_roll_installs_the_version_mise_only_said_it_moved_to() {
    let bash = PathBuf::from("/bin/bash");
    if !bash.is_file() {
        skip_incapable!("skipping project tools roll run: no /bin/bash on this host");
        return;
    }
    let dir = crate::testutil::TmpDir::new();
    let outdated = |latest: &str| {
        format!(
            "{{\n  \"tool\": {{\n    \"requested\": \"latest\",\n    \"current\": \"1.5.0\",\n    \
             \"latest\": \"{latest}\"\n  }}\n}}\n"
        )
    };
    std::fs::write(dir.path().join("behind"), outdated("1.6.0")).unwrap();
    std::fs::write(dir.path().join("named"), outdated("ref:main")).unwrap();
    std::fs::write(dir.path().join("current"), "{}\n").unwrap();
    crate::testutil::write_executable(
        &dir.path().join("mise"),
        "#!/bin/sh\nshift 2\necho \"$*\" >> record\n\
         case \"$1 $4\" in\n\
         upgrade*) exit \"$SBX_TEST_UPGRADE\";;\n\
         install*) exit 5;;\n\
         *behind*) exec cat behind;;\n\
         *named*) exec cat named;;\n\
         *refused*) echo 'mise WARN  Error getting latest version for npm:refused: 403' 1>&2;;\n\
         *) exec cat current;;\n\
         esac\n",
    );
    let tokens = [
        "npm:current@latest",
        "npm:behind@latest",
        "pipx:behind[extras=a@b]@1",
        "npm:named@latest",
        "npm:refused@latest",
    ]
    .map(String::from);
    let asked = tokens.join(" ");
    let each: String = tokens
        .iter()
        .map(|token| format!("outdated --json -- {token}\n"))
        .collect();
    let app = binds::Runtime::GlobalApp("demo-app");
    for (runtime, mode, upgrade, code, calls) in [
        (
            app,
            RollMode::Apply,
            "0",
            5,
            format!(
                "upgrade -- {asked}\n{each}\
                 install --force -- npm:behind@1.6.0 pipx:behind[extras=a@b]@1.6.0\n"
            ),
        ),
        (
            app,
            RollMode::Apply,
            "3",
            3,
            format!("upgrade -- {asked}\n"),
        ),
        (
            app,
            RollMode::DryRun,
            "0",
            0,
            format!("upgrade --dry-run -- {asked}\n"),
        ),
        (
            binds::Runtime::ProjectDefault,
            RollMode::Apply,
            "0",
            0,
            format!("upgrade -- {asked}\n"),
        ),
        (
            binds::Runtime::ProjectApp("demo-app"),
            RollMode::Apply,
            "0",
            0,
            format!("upgrade -- {asked}\n"),
        ),
    ] {
        let _ = std::fs::remove_file(dir.path().join("record"));
        let argv = project_tools_upgrade_cmd(
            runtime,
            Path::new("./mise"),
            &bash,
            Path::new("/usr/bin/env"),
            Path::new("/demo/project"),
            &tokens,
            mode,
        );
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(dir.path())
            .env("SBX_TEST_UPGRADE", upgrade)
            .env("MISE_DATA_DIR", dir.path())
            .output()
            .expect("run the generated roll script");
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("record")).expect("the stand-in's calls"),
            calls,
            "{said}"
        );
        assert_eq!(out.status.code(), Some(code), "{said}");
        let refused: Vec<String> = project_tools_unchecked(&said, &tokens)
            .into_iter()
            .map(|(tool, _)| tool)
            .collect();
        match calls.contains("outdated") {
            true => assert_eq!(refused, ["npm:refused"], "{said}"),
            false => assert_eq!(refused, Vec::<String>::new(), "{said}"),
        }
    }
}

/// A roll leaves the links of what it installed relative, so an app that reads the pool at another
/// path runs the version it moved to, and exits as mise did. A dry run writes nothing.
#[test]
fn the_project_tools_roll_leaves_its_links_readable_from_another_path() {
    let bash = PathBuf::from("/bin/bash");
    if !bash.is_file() {
        skip_incapable!("skipping project tools roll run: no /bin/bash on this host");
        return;
    }
    let dir = crate::testutil::TmpDir::new();
    crate::testutil::write_executable(&dir.path().join("mise"), "#!/bin/sh\nexit 7\n");
    let install = dir.path().join("installs/aqua-demo/1.0.0");
    std::fs::create_dir_all(install.join(".mise-bins")).unwrap();
    let absolute = install.join("demo");
    let link = install.join(".mise-bins/demo");
    std::os::unix::fs::symlink(&absolute, &link).unwrap();
    for (mode, leads) in [
        (RollMode::DryRun, absolute.as_path()),
        (RollMode::Apply, Path::new("../../../aqua-demo/1.0.0/demo")),
    ] {
        let argv = project_tools_upgrade_cmd(
            binds::Runtime::ProjectDefault,
            Path::new("./mise"),
            &bash,
            Path::new("/usr/bin/env"),
            Path::new("/demo/project"),
            &["aqua:demo@latest".to_string()],
            mode,
        );
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(dir.path())
            .env("MISE_DATA_DIR", dir.path())
            .output()
            .expect("run the generated roll script");
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(7), "mise's own status: {said}");
        assert_eq!(std::fs::read_link(&link).unwrap(), leads, "{said}");
    }
}

/// The roll report reads what mise prints, in the shapes it prints them: an applied move as a
/// `<token> <from> → <to>` line, nothing to do as `All tools are up to date`, and a dry run's moves
/// as `Would install` lines beside the deletions it would schedule.
#[test]
fn the_project_tools_report_reads_mise_s_own_lines() {
    let applied = "mise by @jdx – installing 1 tool\n\nUpgraded 1 tool:\n  aqua:example/demo-tool 1.0.0 → 1.1.0\n";
    assert_eq!(
        project_tools_moves(applied, RollMode::Apply),
        (
            vec!["aqua:example/demo-tool 1.0.0 → 1.1.0".to_string()],
            false
        )
    );
    let current = "mise ████ 1/1 · resolved 1 tool in 0ms\nmise All tools are up to date\n";
    assert_eq!(
        project_tools_moves(current, RollMode::Apply),
        (vec![], true)
    );
    // A pin the project holds back is current: mise mentions the newer version and installs nothing.
    let held = "mise ████ 1/1 · resolved 1 tool in 1ms\n\
                mise Newer versions are available but do not match the configured version ranges:\n  \
                github:example/pinned-tool 0.25.0 → 0.25.1 (--runtime)\n";
    assert_eq!(project_tools_moves(held, RollMode::Apply), (vec![], true));
    let dry = "Would schedule aqua:example/demo-tool@1.0.0 for pruning after 24h\n\
               Would install aqua:example/demo-tool@1.1.0\n";
    assert_eq!(
        project_tools_moves(dry, RollMode::DryRun),
        (vec!["aqua:example/demo-tool@1.1.0".to_string()], false)
    );
    assert_eq!(project_tools_moves("", RollMode::DryRun), (vec![], true));
}

/// A tool mise could not look up is named with why, whichever mode asked: mise says everything is up
/// to date beside it, and exits 0.
#[test]
fn a_project_tool_that_could_not_be_looked_up_is_named() {
    let tokens = ["npm:prettier@3", "npm:prettier@3", "npm:pre"].map(String::from);
    let out = "mise WARN  Failed to resolve tool version list for npm:prettier: [/p/mise.toml] \
               npm:prettier@3: timed out after 3.00s\nmise All tools are up to date\n";
    assert_eq!(
        project_tools_unchecked(out, &tokens),
        vec![(
            "npm:prettier".to_string(),
            "[/p/mise.toml] npm:prettier@3: timed out after 3.00s".to_string()
        )]
    );
    let current = "mise All tools are up to date\n";
    assert_eq!(project_tools_unchecked(current, &tokens), vec![]);
}

/// A home counts as having equipped the project's tools when the pool the project's lane installs
/// into holds an `installs` directory: the home's own mise data for the project's shell and a
/// project-scoped app, a global app's per-project pool for a global app. A home with none is never
/// rolled, so a roll does not install the project's toolchain into an app never launched there.
#[test]
fn a_home_is_rolled_only_once_it_equipped_the_project_tools() {
    let data = crate::testutil::TmpDir::new();
    let project = crate::testutil::TmpDir::new();
    let id = binds::project_id(&project.path().canonicalize().unwrap());
    let base = data.path().join("projects").join(&id);
    let global = binds::Runtime::GlobalApp("demo-app");
    for runtime in [binds::Runtime::ProjectDefault, global] {
        assert!(
            !equipped(data.path(), project.path(), runtime),
            "nothing equipped yet"
        );
    }
    std::fs::create_dir_all(base.join("home/.local/share/mise/installs")).unwrap();
    assert!(equipped(
        data.path(),
        project.path(),
        binds::Runtime::ProjectDefault
    ));
    assert!(
        !equipped(data.path(), project.path(), global),
        "the project's pool is not the app's own"
    );
    std::fs::create_dir_all(base.join("apps/demo-app/mise/installs")).unwrap();
    assert!(equipped(data.path(), project.path(), global));
}

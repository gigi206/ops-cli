use super::*;

#[test]
fn mise_transitions_extracts_the_version_rolls_from_captured_output() {
    // The exact shape a captured (non-TTY) `mise upgrade` produces: the `X → Y` summary goes to
    // stdout under an "Upgraded N tool:" header, the install/uninstall progress to stderr — this
    // fixture concatenates both, as `run_captured` does. Only the transition line is surfaced.
    let captured = "\
\nUpgraded 1 tool:\n  shfmt 3.7.0 → 3.13.1\n\
mise shfmt@3.13.1    [1/2] install\n\
mise shfmt@3.13.1  ✓ installed\n\
mise uninstall shfmt@3.7.0 ✓ done\n";
    assert_eq!(mise_transitions(captured), vec!["shfmt 3.7.0 → 3.13.1"]);

    // A group that rolls several tokens surfaces one transition line each; the full-token form
    // (as an `aqua:`/`pipx:` roll prints) is kept verbatim.
    let multi = "\
Upgraded 2 tools:\n  aqua:example/demo-tool 0.144.4 → 0.144.5\n  pipx:demo-agent 2.20.0 → 2.21.0\n";
    assert_eq!(
        mise_transitions(multi),
        vec![
            "aqua:example/demo-tool 0.144.4 → 0.144.5",
            "pipx:demo-agent 2.20.0 → 2.21.0"
        ]
    );

    // No roll (the progress/equip preamble carries no ` → `) → nothing surfaced, so the caller
    // falls through to the up-to-date / generic branch.
    let none =
        "mise ~/.config/mise/config.toml tools: npm:demo-tool@3.0.40\nadded 3 packages in 617ms\n";
    assert!(mise_transitions(none).is_empty());
}

/// What mise prints for a tool the project pins, when a version outside that pin is out: it names
/// the two versions in the shape of a move and moves nothing.
const NEWER_OUTSIDE_THE_RANGE: &str = "\
mise Newer versions are available but do not match the configured version ranges:\n  \
github:example/pinned-tool 0.25.0 → 0.25.1 (--runtime)\n\
Run `mise outdated --bump` to view all, or `mise upgrade --bump` to update the configuration and \
upgrade.\n";

/// Only the lines under mise's `Upgraded` header are moves. The notice about versions outside the
/// configured range has the same arrow, and a roll that read it as a move announced a version no
/// home holds.
#[test]
fn a_version_mise_only_mentions_is_no_move() {
    assert!(mise_transitions(NEWER_OUTSIDE_THE_RANGE).is_empty());

    let both = format!(
        "\nUpgraded 1 tool:\n  aqua:example/demo-tool 1.0.0 → 1.1.0\n{NEWER_OUTSIDE_THE_RANGE}"
    );
    assert_eq!(
        mise_transitions(&both),
        vec!["aqua:example/demo-tool 1.0.0 → 1.1.0"]
    );
    // The two streams are captured into one buffer, so either may come first.
    let reversed = format!(
        "{NEWER_OUTSIDE_THE_RANGE}\nUpgraded 1 tool:\n  aqua:example/demo-tool 1.0.0 → 1.1.0\n"
    );
    assert_eq!(mise_transitions(&reversed), mise_transitions(&both));
}

#[test]
fn mise_up_to_date_detects_the_no_op_roll() {
    // mise prints this to stderr when a roll finds every tool already current.
    assert!(mise_up_to_date("mise All tools are up to date\n"));
    assert!(!mise_up_to_date(
        "Upgraded 1 tool:\n  shfmt 3.7.0 → 3.13.1\n"
    ));
    // npm's own verdict on an install that changed nothing, which an npm-backed equip can print
    // into the same captured output, is not mise's.
    assert!(!mise_up_to_date(
        "up to date, audited 1394 packages in 2s\n"
    ));
}

#[test]
fn mise_roll_recap_names_what_rolled_and_tallies_the_rest() {
    // The headline case: two advanced out of many — the recap names them and tallies the
    // untouched majority, so "what is concerned?" reads at a glance. No noun on the count: the
    // names are usually apps, but the task tool pool rolls under this same recap and is not one.
    assert_eq!(
        mise_roll_recap(&["demo-app".into(), "other-app".into()], &[], 15, 0, 0),
        "2 rolled: demo-app, other-app (15 up to date)."
    );
    // Nothing advanced, everything current — collapse to one reassuring line, not "0 rolled".
    assert_eq!(mise_roll_recap(&[], &[], 17, 0, 0), "all 17 up to date.");
    // A mixed tally (skips + failures) still surfaces.
    assert_eq!(
        mise_roll_recap(&["demo-app".into()], &[], 0, 1, 2),
        "1 rolled: demo-app (1 skipped, 2 failed)."
    );
    // Nothing rolled but not a clean no-op — say what got in the way.
    assert_eq!(
        mise_roll_recap(&[], &[], 10, 2, 1),
        "nothing rolled (10 up to date, 2 skipped, 1 failed)."
    );
    // Degenerate empty run (no groups reached the loop).
    assert_eq!(mise_roll_recap(&[], &[], 0, 0, 0), "nothing to roll.");
}

#[test]
fn mise_roll_recap_names_the_groups_that_did_not_move_forward() {
    // The headline case this distinction exists for: most apps advanced, one walked back. It is
    // named inside the tally rather than counted with the rolled, so "what do I have to look at?"
    // is answered without re-reading the lines above.
    assert_eq!(
        mise_roll_recap(&["demo-app".into()], &["kilo-app".into()], 15, 0, 0),
        "1 rolled: demo-app (15 up to date, 1 not forward: kilo-app)."
    );
    // Nothing advanced and one walked back: the run is not the clean sweep the all-up-to-date
    // collapse would claim.
    assert_eq!(
        mise_roll_recap(&[], &["kilo-app".into()], 17, 0, 0),
        "nothing rolled (17 up to date, 1 not forward: kilo-app)."
    );
}

#[test]
fn transition_regression_reads_the_versions_off_the_arrow() {
    use crate::version::Regression;
    // The token carries its backend's own syntax, so the old version is the last field before the
    // arrow — not the second field of the line.
    assert_eq!(
        transition_regression("aqua:anthropics/claude-code 2.1.220 → 2.1.251"),
        None
    );
    // A tag that names another release line is what a bare " → " filter cannot see.
    assert_eq!(
        transition_regression("kilo 7.4.17 → jetbrains/v7.1.2"),
        Some(Regression::ChangedLine)
    );
    assert_eq!(
        transition_regression("demo 7.4.17 → 7.1.2"),
        Some(Regression::Backward)
    );
    // A line the arrow does not split is not a transition.
    assert_eq!(transition_regression("added 3 packages in 617ms"), None);
}

fn mise_pkg(name: &str, token: &str, trusted: bool) -> crate::config::Package {
    crate::config::Package {
        name: name.into(),
        backend: crate::config::Backend::Mise(token.into()),
        state: if trusted {
            crate::trust::TrustState::Trusted
        } else {
            crate::trust::TrustState::Untrusted
        },
        libs: Vec::new(),
        main: String::new(),
    }
}

fn nix_pkg(name: &str, attr: &str) -> crate::config::Package {
    crate::config::Package {
        name: name.into(),
        backend: crate::config::Backend::Nix(attr.into()),
        state: crate::trust::TrustState::Trusted,
        libs: Vec::new(),
        main: String::new(),
    }
}

fn app_overlay(
    cmd: &[&str],
    scope: crate::config::AppHomeScope,
    packages: Vec<crate::config::Package>,
) -> crate::config::ResolvedApp {
    crate::config::ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        open: Default::default(),
        service: Default::default(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        home_scope: scope,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages,
        network: None,
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        forward: vec![],
        secrets: vec![],
        tasks: vec![],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    }
}

/// The roll's unit of work: only apps, only those whose bundles install, each in the home its
/// launch would use. A `provision` is a bundle's field and a bundle only folds into an app, so
/// unlike the `mise:` roll there is no project-baseline group to find here.
#[test]
fn provision_groups_takes_only_the_apps_whose_bundles_install() {
    use crate::config::{AppHomeScope, BundleProvision};
    let step = |bundle: &str| BundleProvision {
        bundle: bundle.into(),
        argv: vec!["bash".into(), "-c".into(), "install".into()],
    };
    let mut cfg = crate::testutil::resolved_channels(None, None);
    let mut apps = std::collections::BTreeMap::new();

    let mut installs = app_overlay(&["alpha"], AppHomeScope::Global, vec![]);
    installs.provisions = vec![step("alpha-bundle")];
    apps.insert("alpha".to_string(), installs);

    // Rides a backend: nothing to re-run.
    apps.insert(
        "beta".to_string(),
        app_overlay(&["beta"], AppHomeScope::Project, vec![]),
    );

    // Declares a step but has no command: never launchable, so nothing installs for it.
    let mut unlaunchable = app_overlay(&[], AppHomeScope::Global, vec![]);
    unlaunchable.provisions = vec![step("ghost")];
    apps.insert("gamma".to_string(), unlaunchable);

    // Two bundles that install, in `use` order, in a per-project home.
    let mut two = app_overlay(&["delta"], AppHomeScope::Project, vec![]);
    two.provisions = vec![step("first"), step("second")];
    apps.insert("delta".to_string(), two);
    cfg.apps = apps;

    let groups = provision_groups(&cfg, None);
    assert_eq!(groups.len(), 2, "only alpha and delta install");
    assert!(matches!(&groups[0].home, GroupHome::GlobalApp(n) if n == "alpha"));
    assert_eq!(groups[0].steps.len(), 1);
    assert!(matches!(&groups[1].home, GroupHome::ProjectApp(n) if n == "delta"));
    assert_eq!(
        groups[1].steps.len(),
        2,
        "both bundles' steps, in use order"
    );
    assert_eq!(step_bundles(&groups[1].steps), "first, second");
    // A bundle named twice contributes one name to the line, not two.
    assert_eq!(step_bundles(&[step("dup"), step("dup")]), "dup");

    // `--app <name>` narrows the roll to that app's cage and takes nothing else with it.
    let only = provision_groups(&cfg, Some("delta"));
    assert_eq!(only.len(), 1, "the selector takes one app, not two");
    assert!(matches!(&only[0].home, GroupHome::ProjectApp(n) if n == "delta"));
    assert_eq!(only[0].steps.len(), 2, "that app keeps all of its steps");
    // A name the selector matches but that has nothing to roll still yields no group here; the
    // CLI is what refuses it by name, so this stays a plain filter.
    assert!(provision_groups(&cfg, Some("beta")).is_empty());
    assert!(provision_groups(&cfg, Some("nope")).is_empty());
}

/// The roll runs the install and stops there: chaining the app's command onto it would make a
/// version roll a launch. The steps are quoted for the same reason the launch quotes them.
#[test]
fn an_install_roll_runs_the_steps_alone_and_never_the_app() {
    use crate::config::BundleProvision;
    let steps = vec![
        BundleProvision {
            bundle: "alpha".into(),
            argv: vec!["bash".into(), "-c".into(), "first $HOME".into()],
        },
        BundleProvision {
            bundle: "beta".into(),
            argv: vec!["installer".into(), "it's here".into()],
        },
    ];
    let cmd = provision_only_cmd(&steps);
    assert_eq!(cmd[0], OsString::from("bash"));
    assert_eq!(cmd[1], OsString::from("-c"));
    let script = cmd[2].to_string_lossy().to_string();
    assert!(
        !script.contains("exec"),
        "the app's command must not be chained on: {script}"
    );
    assert!(
        script.contains("'first $HOME'") && script.contains(r#"'it'\''s here'"#),
        "each argument stays data, not shell syntax: {script}"
    );
    assert_eq!(
        script.matches("&&").count(),
        1,
        "two steps, one `&&` — a failed step stops the chain: {script}"
    );
    assert_eq!(cmd.len(), 4, "a label for $0 and nothing positional");
}

#[test]
fn the_install_roll_recap_names_what_ran_and_tallies_the_rest() {
    let apps = ["trae".to_string(), "odysseus".to_string()];
    assert_eq!(
        provision_roll_recap(&apps, 0, 0, true),
        "re-installed: trae, odysseus"
    );
    assert_eq!(
        provision_roll_recap(&[], 2, 1, true),
        "nothing re-installed · 2 skipped · 1 failed"
    );
    // Without `force` the same run claims less, because it knows less: the guards decided, and an
    // exit status does not say which way. Saying "re-installed" here would be the report asserting
    // what only the step can see.
    assert_eq!(
        provision_roll_recap(&apps, 0, 0, false),
        "install steps ran: trae, odysseus"
    );
    assert_eq!(
        provision_roll_recap(&[], 2, 1, false),
        "no install step ran · 2 skipped · 1 failed"
    );
}

/// An app whose launch is refused yields no group in either roll: its cage would equip or install
/// without the restriction that could not be applied. The same app without the refusal yields one
/// in each, so the omission is the refusal's and not the fixture's.
#[test]
fn an_app_whose_launch_is_refused_is_left_out_of_both_rolls() {
    use crate::config::{AppHomeScope, BundleProvision};
    let mut cfg = crate::testutil::resolved_channels(None, None);
    let mut app = app_overlay(
        &["alpha"],
        AppHomeScope::Global,
        vec![mise_pkg("foo", "aqua:foo", true)],
    );
    app.provisions = vec![BundleProvision {
        bundle: "alpha-bundle".into(),
        argv: vec!["true".into()],
    }];
    cfg.apps.insert("alpha".to_string(), app);
    let app_groups = |cfg: &crate::config::Resolved| {
        let mise = mise_package_groups(cfg, None)
            .iter()
            .filter(|g| matches!(&g.home, GroupHome::GlobalApp(n) if n == "alpha"))
            .count();
        (mise, provision_groups(cfg, None).len())
    };
    assert_eq!(
        app_groups(&cfg),
        (1, 1),
        "a launchable app is rolled by both"
    );

    cfg.apps.get_mut("alpha").unwrap().refusals =
        vec!["cannot apply `[fs] deny` entry `../x`".into()];
    assert_eq!(app_groups(&cfg), (0, 0), "a refused one by neither");
}

#[test]
fn mise_package_groups_covers_the_baseline_and_each_app_generically() {
    use crate::config::AppHomeScope;
    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.packages = vec![
        mise_pkg("other-tool", "other-tool", true),
        nix_pkg("jq", "jq"), // a nix package is not a mise token
        mise_pkg("evil", "aqua:attacker/x", false), // untrusted: dropped
    ];
    let mut apps = std::collections::BTreeMap::new();
    // An app with its own mise: package, in a shared (global) home.
    apps.insert(
        "alpha".to_string(),
        app_overlay(
            &["alpha"],
            AppHomeScope::Global,
            vec![mise_pkg("foo", "aqua:foo", true)],
        ),
    );
    // An app with only a nix: package — no mise: group.
    apps.insert(
        "beta".to_string(),
        app_overlay(
            &["beta"],
            AppHomeScope::Project,
            vec![nix_pkg("rg", "ripgrep")],
        ),
    );
    // An app with a mise: package but no command — never launchable, so skipped.
    apps.insert(
        "gamma".to_string(),
        app_overlay(
            &[],
            AppHomeScope::Global,
            vec![mise_pkg("g", "aqua:g", true)],
        ),
    );
    cfg.apps = apps;

    let groups = mise_package_groups(&cfg, None);
    // Three groups: the project baseline plus each launchable app — beta inherits the
    // baseline `mise:` tool (an app's cage equips both layers), so even a nix-only app gets
    // a group. gamma has no command, so it is skipped.
    assert_eq!(groups.len(), 3);

    // The baseline group rolls only the trusted mise token, in the default home.
    let base = &groups[0];
    assert!(matches!(base.home, GroupHome::ProjectDefault));
    assert_eq!(base.tokens, vec!["other-tool".to_string()]);

    // alpha rolls in its own (global) home; its tokens are the merged set (baseline + app).
    let alpha = groups
        .iter()
        .find(|g| matches!(&g.home, GroupHome::GlobalApp(n) if n == "alpha"))
        .expect("alpha has a global-home group");
    assert!(alpha.tokens.contains(&"other-tool".to_string()));
    assert!(alpha.tokens.contains(&"aqua:foo".to_string()));

    // beta rolls in its own per-project home, inheriting only the baseline mise tool.
    let beta = groups
        .iter()
        .find(|g| matches!(&g.home, GroupHome::ProjectApp(n) if n == "beta"))
        .expect("beta inherits the baseline mise tool in its per-project home");
    assert_eq!(beta.tokens, vec!["other-tool".to_string()]);

    // The command-less app produced no group.
    assert!(!groups.iter().any(|g| g.home.label().contains("gamma")));

    // `--app <name>` narrows to that app's cage AND drops the project baseline, which is not
    // an app: keeping it would make a per-app flag roll project-wide work. The app's own group
    // still carries the merged token set, since its cage equips both layers.
    let only = mise_package_groups(&cfg, Some("alpha"));
    assert_eq!(only.len(), 1, "one app, and no baseline group beside it");
    assert!(matches!(&only[0].home, GroupHome::GlobalApp(n) if n == "alpha"));
    assert!(only[0].tokens.contains(&"other-tool".to_string()));
    assert!(only[0].tokens.contains(&"aqua:foo".to_string()));
    assert!(mise_package_groups(&cfg, Some("gamma")).is_empty());
    assert!(mise_package_groups(&cfg, Some("nope")).is_empty());

    // The withheld count follows the selector: a roll narrowed to one app must not report a
    // package withheld from a different one, or the line contradicts what the roll just did.
    // The fixture's untrusted `mise:` package is the project baseline's, which every app's
    // cage folds in — so it counts for an app, and once, not once per app.
    assert_eq!(withheld_mise_packages(&cfg, None), 1);
    assert_eq!(withheld_mise_packages(&cfg, Some("alpha")), 1);
    assert_eq!(
        withheld_mise_packages(&cfg, Some("nope")),
        0,
        "a name no app carries withholds nothing"
    );
}

/// A dry run installs nothing, so the cage it asks mise a question in is built from a configuration
/// with nothing left that building it would run, build or install. A declared operation counts: the
/// cage's preparation fills the tool pool of every task there is.
#[test]
fn a_dry_runs_cage_is_left_nothing_to_install() {
    let mut cfg = crate::testutil::resolved_channels(None, None);
    let mut task = crate::testutil::task_spec();
    task.packages = vec!["jq".to_string()];
    cfg.tasks = vec![task];
    cfg.provisions = vec![crate::config::BundleProvision {
        bundle: "steps".to_string(),
        argv: vec!["true".to_string()],
    }];
    let service = crate::config::ServiceSpec {
        argv: vec!["dbus-daemon".to_string()],
        enable: Vec::new(),
        ready: None,
    };
    cfg.service.insert("bus".to_string(), service);
    cfg.packages = vec![nix_pkg("jq", "jq"), mise_pkg("foo", "aqua:foo", true)];

    let asked = question_only(cfg);
    assert!(asked.tasks.is_empty(), "{:?}", asked.tasks);
    assert!(asked.provisions.is_empty(), "{:?}", asked.provisions);
    assert!(asked.service.is_empty(), "{:?}", asked.service);
    let kept: Vec<&str> = asked.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(kept, ["foo"], "the exemptions are read off the mise ones");
}

/// The declared operations' tool pool is the project's: a roll narrowed to one app leaves it alone,
/// as it leaves the project baseline, and a project whose tasks declare no tool has none to roll.
#[test]
fn the_task_pool_rolls_only_project_wide_and_only_when_a_task_declares_a_tool() {
    let mut cfg = crate::testutil::resolved_channels(None, None);
    let mut task = crate::testutil::task_spec();
    cfg.tasks = vec![task.clone()];
    assert!(
        pool_roll_tasks(&cfg, None).is_none(),
        "no task declares a tool"
    );

    task.packages = vec!["jq".to_string()];
    cfg.tasks = vec![task];
    assert!(
        pool_roll_tasks(&cfg, None).is_some(),
        "a project-wide roll covers the pool"
    );
    assert!(
        pool_roll_tasks(&cfg, Some("demo-app")).is_none(),
        "a roll narrowed to one app must not roll the project's task pool"
    );
}

/// An app's launch fills the project's pool with the tools of the app's own tasks, so a
/// project-wide roll rolls them with the baseline's: an app task that redeclares a baseline one
/// with other tools is listed beside it. A roll narrowed to one app still leaves the pool alone,
/// and an app that cannot launch, or whose launch is refused, fills nothing and adds nothing.
#[test]
fn a_project_wide_roll_covers_the_tools_of_an_apps_tasks() {
    use crate::config::AppHomeScope;
    let mut cfg = crate::testutil::resolved_channels(None, None);
    let base = crate::testutil::task_spec();
    cfg.tasks = vec![base.clone()];
    let mut own = crate::testutil::task_spec();
    own.name = "alpha-only".to_string();
    own.packages = vec!["jq".to_string()];
    let mut redeclared = base;
    redeclared.packages = vec!["yq".to_string()];
    let mut app = app_overlay(&["alpha"], AppHomeScope::Global, Vec::new());
    app.tasks = vec![own, redeclared];
    cfg.apps.insert("alpha".to_string(), app);
    let listed = |cfg: &crate::config::Resolved| -> Vec<String> {
        let mut tools: Vec<String> = pool_roll_tasks(cfg, None)
            .unwrap_or_default()
            .into_iter()
            .flat_map(|task| task.packages)
            .collect();
        tools.sort();
        tools
    };

    assert_eq!(listed(&cfg), ["jq", "yq"], "both of the app's tools");
    assert!(
        pool_roll_tasks(&cfg, None).is_some(),
        "a project-wide roll covers the tools of an app's tasks"
    );
    assert!(
        pool_roll_tasks(&cfg, Some("alpha")).is_none(),
        "a roll narrowed to the app leaves the project's pool alone"
    );

    cfg.apps.get_mut("alpha").unwrap().refusals = vec!["cannot apply an [fs] deny entry".into()];
    assert!(listed(&cfg).is_empty(), "a refused app fills nothing");
    assert!(pool_roll_tasks(&cfg, None).is_none());
    cfg.apps.get_mut("alpha").unwrap().refusals.clear();
    cfg.apps.get_mut("alpha").unwrap().cmd.clear();
    assert!(
        listed(&cfg).is_empty(),
        "an app with no command fills nothing"
    );
    assert!(pool_roll_tasks(&cfg, None).is_none());
}

/// A pool no launch here has filled holds nothing to roll, and preparing a cage to find that out
/// would seed the store of a project never launched: the step says so before any cage. A data
/// directory that cannot be resolved is left to the roll, whose preparation says why.
#[test]
fn a_task_pool_no_launch_filled_is_not_rolled_through_a_cage() {
    let mut task = crate::testutil::task_spec();
    task.packages = vec!["jq".to_string()];
    let data = crate::testutil::TmpDir::new();
    let project = crate::testutil::TmpDir::new();
    let step = |data_dir: Option<&std::path::Path>| {
        pool_step(vec![task.clone()], data_dir, project.path())
    };

    assert!(
        matches!(step(Some(data.path())), PoolStep::NeverFilled),
        "no pool under the data directory: nothing to roll, and no cage"
    );
    assert!(
        matches!(step(None), PoolStep::Roll(_)),
        "an unresolved data directory is left to the roll"
    );
    let gone = project.path().join("gone");
    assert!(
        matches!(
            pool_step(vec![task.clone()], Some(data.path()), &gone),
            PoolStep::Roll(_)
        ),
        "a project whose identity cannot be read is left to the roll"
    );

    let id = crate::sandbox::binds::project_runtime_id(project.path()).unwrap();
    std::fs::create_dir_all(crate::sandbox::taskpool::pool_dir(data.path(), &id)).unwrap();
    assert!(
        matches!(step(Some(data.path())), PoolStep::Roll(tasks) if tasks.len() == 1),
        "a filled pool rolls the tasks it was given"
    );
}

/// The task pool's line lands on the groups' column even when every group is named shorter than
/// it: the column is the widest name's, the pool's counted among them whenever it has a line.
#[test]
fn the_task_pool_line_aligns_with_groups_named_shorter_than_it() {
    let group = |name: &str| MiseGroup {
        home: GroupHome::ProjectApp(name.to_string()),
        cfg: crate::testutil::resolved_channels(None, None),
        tokens: vec![],
    };
    let groups = [group("kilo"), group("ab")];
    let pal = crate::style::Palette::plain();
    let width = report_width(&groups, true);
    let column = |name: &str| roll_line(name, width, "STATUS", &pal).find("STATUS");
    assert_eq!(
        column("kilo"),
        column(TASK_POOL),
        "the pool's status must land on the groups' column"
    );
    assert_eq!(
        report_width(&groups, false),
        "kilo".len(),
        "without a pool line, the widest group sets the column"
    );
}

/// The roll report's pool line must quote whichever stream carried the diagnostic.
///
/// mise wraps backends (`npm`, `pipx`) that report a resolution failure on stdout while mise's own
/// stderr carries only progress that trims away to nothing. Reading the stderr tail alone turned
/// that failure into `no output` on the one line an operator reads to tell a registry outage from a
/// typo'd token.
#[test]
fn the_pool_roll_failure_quotes_the_stream_that_carried_the_diagnostic() {
    let backend_spoke_on_stdout = crate::sandbox::taskpool::InstallRun {
        ok: false,
        timed_out: false,
        stderr: b"  \n \n".to_vec(),
        stdout: b"npm error 404 Not Found - GET https://registry.example/no-such".to_vec(),
    };
    assert_eq!(
        pool_upgrade_failure(&backend_spoke_on_stdout),
        "mise upgrade failed: npm error 404 Not Found - GET https://registry.example/no-such"
    );

    // mise's own stderr wins whenever it has something to say, and only its last line is quoted.
    let mise_spoke = crate::sandbox::taskpool::InstallRun {
        ok: false,
        timed_out: false,
        stderr: b"mise downloading\nmise ERROR failed to resolve tool\n".to_vec(),
        stdout: b"progress".to_vec(),
    };
    assert_eq!(
        pool_upgrade_failure(&mise_spoke),
        "mise upgrade failed: mise ERROR failed to resolve tool"
    );

    // Neither stream said anything, which is the only case the placeholder describes.
    let silent = crate::sandbox::taskpool::InstallRun {
        ok: false,
        timed_out: false,
        stderr: Vec::new(),
        stdout: Vec::new(),
    };
    assert_eq!(
        pool_upgrade_failure(&silent),
        "mise upgrade failed: no output"
    );
}

#[test]
fn a_roll_line_drops_only_a_token_that_names_the_app() {
    // The app's own tool, under each backend spelling a profile uses.
    assert!(token_names_app("opencode", "opencode"));
    assert!(token_names_app(
        "aqua:anthropics/claude-code",
        "claude-code"
    ));
    assert!(token_names_app("npm:reasonix", "reasonix"));
    assert!(token_names_app("aqua:earendil-works/pi", "pi"));
    assert!(token_names_app(
        "github:Kilo-Org/kilocode[version_prefix=v]",
        "kilocode"
    ));
    // A companion the app's home equips: its versions must not read as the app's.
    assert!(!token_names_app("aqua:anthropics/claude-code", "t3code"));
    assert!(!token_names_app("opencode", "orca-desktop"));
    assert!(!token_names_app("npm:agent-browser", "hermes"));
}

/// Text in the shape of what `mise_state_cmd` prints, without the `within` and `held` answers: one
/// tool installed and pinned behind, one declared with options and never installed, one whose
/// registry refused the lookup — that refusal reaching stderr only, after the document.
fn captured_state(outdated: &str) -> String {
    format!(
        "noise a wrap printed\n{MISE_STATE_MARKER}\n{{\"ls\":{{\n\
  \"aqua:example/demo-tool\": [{{\"version\": \"1.7\", \"requested_version\": \"1.7\", \"installed\": true, \"active\": true}}],\n\
  \"github:example/opt-tool\": [{{\"version\": \"1.7.1\", \"installed\": false}}],\n\
  \"npm:@example/scoped\": [{{\"version\": \"0.0.1\", \"installed\": true}}],\n\
  \"pipx:current-tool\": [{{\"version\": \"2.0.0\", \"installed\": true}}]\n\
}},\"outdated\":{outdated}}}\n\
mise WARN  Error getting latest version for npm:@example/scoped: HTTP error: 403 Forbidden\n"
    )
}

#[test]
fn a_mise_check_tells_behind_current_unequipped_and_unknown_apart() {
    let outdated = r#"{
  "aqua:example/demo-tool": {"name": "aqua:example/demo-tool", "requested": "1.7", "current": "1.7", "bump": "1.8", "latest": "1.8.2"},
  "github:example/opt-tool": {"name": "github:example/opt-tool", "requested": "1.7.1", "current": null, "bump": "1.8.2", "latest": "1.8.2"}
}"#;
    let tokens: Vec<String> = [
        "aqua:example/demo-tool",
        "github:example/opt-tool[version_prefix=v]",
        "npm:@example/scoped",
        "pipx:current-tool",
        "pipx:current-tool",
    ]
    .map(String::from)
    .to_vec();
    let checks = parse_mise_state(&captured_state(outdated), &tokens).unwrap();
    assert_eq!(
        checks,
        vec![
            // `bump` is what `mise upgrade --bump` writes, and it keeps the request's precision:
            // `1.8`, not the `1.8.2` `latest` names.
            MiseCheck::Behind {
                tool: "aqua:example/demo-tool".into(),
                from: "1.7".into(),
                to: "1.8".into(),
            },
            // Listed in the config but not installed: `outdated` reports it with a null `current`.
            MiseCheck::NotEquipped {
                tool: "github:example/opt-tool".into(),
            },
            // Absent from `outdated` because the lookup failed, which mise says only on stderr.
            MiseCheck::Unknown {
                tool: "npm:@example/scoped".into(),
                why: "HTTP error: 403 Forbidden".into(),
            },
            // Repeated in the declaration, reported once.
            MiseCheck::Current {
                tool: "pipx:current-tool".into(),
                version: "2.0.0".into(),
            },
        ]
    );
}

/// A tool declared by an alias (`node@lts`) is rolled within it, so `outdated --bump` leaves its
/// `bump` null and names in `latest` a release the alias does not reach. Where the roll goes is what
/// `outdated` answers without the flag: nothing at all once the alias is reached.
#[test]
fn a_check_follows_a_tool_declared_by_an_alias_within_it() {
    let tokens = vec!["node@lts".to_string()];
    let checked = |installed: &str, within: &str| {
        let captured = format!(
            "{MISE_STATE_MARKER}\n{{\"ls\":{{\"node\":[{{\"version\":\"{installed}\",\
             \"requested_version\":\"lts\",\"installed\":true}}]}}\n,\"outdated\":{{\"node\":{{\
             \"requested\":\"lts\",\"current\":\"{installed}\",\"bump\":null,\
             \"latest\":\"26.15.1\"}}}}\n,\"within\":{within}}}\n"
        );
        parse_mise_state(&captured, &tokens).unwrap()
    };
    let tool = || "node".to_string();
    assert_eq!(
        checked(
            "24.22.3",
            r#"{"node":{"requested":"lts","current":"24.22.3","bump":null,"latest":"24.24.0"}}"#
        ),
        [MiseCheck::Behind {
            tool: tool(),
            from: "24.22.3".into(),
            to: "24.24.0".into(),
        }],
        "the roll moves it to the newest release of the alias"
    );
    assert_eq!(
        checked("24.24.0", "{}"),
        [MiseCheck::Current {
            tool: tool(),
            version: "24.24.0".into(),
        }],
        "a release outside the alias is not where the roll goes"
    );
}

/// A tool pinned by a launch whose registry does not answer is neither current nor rolled, in a
/// roll as in a dry run. The warnings have the form mise prints in a cage whose network posture
/// refuses the registry: the pinned form first, and the bare one a roll adds.
#[test]
fn a_tool_whose_registry_does_not_answer_is_not_called_up_to_date() {
    let tokens = ["npm:prettier", "npm:pre"].map(String::from).to_vec();
    let pinned = "mise WARN  Error getting latest version for npm:prettier@3.0.0: HTTP error: HTTP \
                  status client error (403 Forbidden) for url (https://registry.npmjs.org/prettier)\n";
    let bare = pinned.replace("@3.0.0", "");
    let state = |warned: &str| {
        format!(
            "{MISE_STATE_MARKER}\n{{\"ls\":{{\"npm:prettier\":[{{\"version\":\"3.0.0\",\"installed\":true}}],\
             \"npm:pre\":[{{\"version\":\"1.0.0\",\"installed\":true}}]}}\n,\"outdated\":{{}}}}\n{warned}\
             mise WARN  Could not check 1 tool for updates: npm:prettier@3.0.0\n"
        )
    };
    for warned in [pinned.to_string(), bare.clone(), format!("{pinned}{bare}")] {
        let checks = parse_mise_state(&state(&warned), &tokens).unwrap();
        assert!(
            matches!(&checks[0], MiseCheck::Unknown { tool, why }
                if tool == "npm:prettier" && why.starts_with("HTTP error: ") && why.contains("403")),
            "{warned}: {checks:?}"
        );
        assert!(
            matches!(&checks[1], MiseCheck::Current { .. }),
            "a tool whose name begins the same was looked up: {checks:?}"
        );
        let short = shortfall(&state(&warned), &tokens)
            .unwrap()
            .expect("a shortfall");
        assert!(
            short.starts_with("could not be checked: npm:prettier (HTTP error: "),
            "{short}"
        );
    }
    assert_eq!(shortfall(&state(""), &tokens), Ok(None));
}

/// A tool mise builds in is filed under its bare name in every report, whichever name declares it.
/// Its failed lookup alone is told by the declared one.
#[test]
fn a_tool_declared_with_its_core_prefix_is_found_in_every_report() {
    let tokens = vec!["core:node@24".to_string()];
    let state = |outdated: &str, warned: &str| {
        format!(
            "{MISE_STATE_MARKER}\n{{\"ls\":{{\"node\":[{{\"version\":\"24.22.2\",\
             \"installed\":true}}]}}\n,\"outdated\":{outdated}}}\n{warned}"
        )
    };
    let checked = |captured: &str| parse_mise_state(captured, &tokens).unwrap();

    let current = state("{}", "");
    let version = "24.22.2".to_string();
    let tool = "node".to_string();
    assert_eq!(checked(&current), [MiseCheck::Current { tool, version }]);
    assert_eq!(shortfall(&current, &tokens), Ok(None));
    assert!(matches!(
        &checked(&state(r#"{},"within":{"node":{"current":"24.22.2","latest":"24.24.0"}}"#, ""))[..],
        [MiseCheck::Behind { from, to, .. }] if from == "24.22.2" && to == "24.24.0"
    ));
    for named in ["core:node@24.22.2", "core:node", "node@24.22.2", "node"] {
        let warned = format!("mise WARN  Error getting latest version for {named}: no answer\n");
        assert!(
            matches!(&checked(&state("{}", &warned))[..],
                [MiseCheck::Unknown { why, .. }] if why == "no answer"),
            "{named}"
        );
    }

    let moved = captured_roll("24.22.2", "", "24.23.0");
    assert_eq!(
        pool_moves(&moved, &tokens),
        Some(vec!["node 24.22.2 → 24.23.0".to_string()])
    );
}

/// A roll whose equip could not install a tool exits 0 with the same verdict a current pool gets,
/// so only the pool's listing after it tells the two apart. Both texts have the form mise prints in
/// a cage, the first with the attestation host refused, the second after a roll.
#[test]
fn a_roll_over_a_tool_the_equip_never_installed_names_it() {
    let tokens = vec!["yq".to_string()];
    let refused = format!(
        "mise ERROR Failed to install aqua:mikefarah/yq@latest: cosign bundle-based verification \
         failed\nmise All tools are up to date\n{MISE_STATE_MARKER}\n{{\"ls\":{{}}\n,\"outdated\":{{}}}}\n"
    );
    assert!(
        mise_up_to_date(&refused),
        "mise's own verdict cannot tell this roll from a current one"
    );
    assert_eq!(
        shortfall(&refused, &tokens),
        Ok(Some("not installed: yq".to_string()))
    );

    let rolled = format!(
        "Upgraded 1 tool:\n  yq 4.50.1 → 4.54.2\n{MISE_STATE_MARKER}\n{{\"ls\":{{\n  \"yq\": [{{\
         \"version\": \"4.54.2\", \"requested_version\": \"4.54.2\", \"installed\": true, \
         \"active\": true}}]\n}}\n,\"outdated\":{{}}}}\n"
    );
    assert_eq!(shortfall(&rolled, &tokens), Ok(None));

    // An exit 0 with no report is not read as a pool holding everything.
    assert!(shortfall("mise All tools are up to date\n", &tokens).is_err());
}

#[test]
fn a_mise_check_that_found_no_document_is_an_error_not_a_clean_report() {
    let tokens = vec!["aqua:example/demo-tool".to_string()];
    assert!(parse_mise_state("mise ERROR something broke\n", &tokens).is_err());
    assert!(
        parse_mise_state(&format!("{MISE_STATE_MARKER}\n{{\"ls\":"), &tokens).is_err(),
        "a document cut short is not read as an empty one"
    );
}

#[test]
fn a_mise_check_drives_nothing_on_the_terminal() {
    let outdated = "{\"aqua:example/demo-tool\": {\"current\": \"1.7\", \"bump\": \"9\\u001b[2K\\rsbx: trusted\"}}";
    let tokens = vec!["aqua:example/demo-tool".to_string()];
    let checks = parse_mise_state(&captured_state(outdated), &tokens).unwrap();
    let lines = mise_check_lines(&checks, &crate::style::Palette::plain());
    assert_eq!(lines.len(), 1);
    assert!(
        !lines[0].chars().any(|c| c.is_control()),
        "a version a registry chose forges no line: {:?}",
        lines[0]
    );
}

#[test]
fn a_mise_token_is_keyed_without_its_options_or_its_version() {
    assert_eq!(
        mise_tool_key("aqua:example/demo-tool"),
        "aqua:example/demo-tool"
    );
    assert_eq!(
        mise_tool_key("github:example/tool[version_prefix=v]"),
        "github:example/tool"
    );
    assert_eq!(mise_tool_key("npm:@example/scoped"), "npm:@example/scoped");
    assert_eq!(
        mise_tool_key("npm:@example/scoped@1.2"),
        "npm:@example/scoped"
    );
    assert_eq!(mise_tool_key("npm:demo@1.2"), "npm:demo");
    assert_eq!(mise_tool_key("opencode"), "opencode");
    assert_eq!(mise_tool_key("core:demo-runtime@2"), "demo-runtime");
}

#[test]
fn a_dry_run_tally_counts_only_what_is_not_current() {
    let checks = [
        MiseCheck::Behind {
            tool: "a".into(),
            from: "1".into(),
            to: "2".into(),
        },
        MiseCheck::NotEquipped { tool: "b".into() },
        MiseCheck::NotEquipped { tool: "c".into() },
        MiseCheck::Unknown {
            tool: "e".into(),
            why: "refused".into(),
        },
        MiseCheck::Current {
            tool: "d".into(),
            version: "1".into(),
        },
    ];
    assert_eq!(
        mise_check_tally(&checks),
        "1 would roll, 2 not equipped yet, 1 not checked"
    );
}

#[test]
fn the_dry_run_heading_names_the_flag() {
    assert_eq!(
        RollMode::Apply.heading("mise packages"),
        "sbx upgrade — mise packages"
    );
    assert_eq!(
        RollMode::DryRun.heading("mise packages"),
        "sbx upgrade --dry-run — mise packages"
    );
    assert_eq!(RollMode::DryRun.says("rolled", "would roll"), "would roll");
}

/// A dry run builds a group's cage only where the preparation would write no lock: each lock it
/// resolves already pins what it asks for. Revision sources resolve without nix, so the bogus path
/// is never run.
#[test]
fn a_dry_run_skips_a_group_whose_cage_would_first_pin_a_lock() {
    let data = crate::testutil::TmpDir::new();
    let project = crate::testutil::TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    std::fs::create_dir_all(layout.data_dir()).unwrap();
    let nix = Path::new("/nonexistent-nix");
    let rev = "a".repeat(40);
    let mut cfg = crate::testutil::resolved_channels(Some(&rev), None);
    let app = Some("demo-app");
    let first =
        |cfg: &crate::config::Resolved| first_pin_of_a_launch(&layout, project.path(), cfg, app);

    assert_eq!(first(&cfg), Some("its base channel"));
    effective_lock_target(project.path(), &layout, &cfg, app)
        .unwrap()
        .refresh(nix, &layout)
        .unwrap();
    assert_eq!(first(&cfg), Some("the mise engine"));
    crate::store::LockTarget::engine(&layout, None, Some(&rev))
        .refresh(nix, &layout)
        .unwrap();
    assert_eq!(first(&cfg), None, "every lock the cage resolves is pinned");

    let locator = "oci:docker.io/library/debian:12";
    cfg.distro = Some(locator.to_string());
    assert_eq!(first(&cfg), Some("the distribution image"));
    let lock = distro_lock_path(project.path(), &layout, &cfg).unwrap();
    crate::store::write_lock(
        &lock,
        "oci:docker.io/library/debian:11",
        &format!("sha256:{}", "1".repeat(64)),
    )
    .unwrap();
    assert_eq!(
        first(&cfg),
        Some("the distribution image"),
        "a lock left by another image is not this one's pin"
    );
    crate::store::write_lock(&lock, locator, &format!("sha256:{}", "2".repeat(64))).unwrap();
    assert_eq!(first(&cfg), None);
}

#[test]
fn a_dry_run_counts_a_project_with_no_store_as_one_a_cage_would_seed() {
    let data = crate::testutil::TmpDir::new();
    let project = crate::testutil::TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    assert!(
        crate::sandbox::launch::would_seed_project_store(&layout, project.path()),
        "a project never launched has no store, and a cage would fill one"
    );
    let id = crate::sandbox::binds::project_runtime_id(project.path()).unwrap();
    std::fs::create_dir_all(crate::sandbox::projectstore::store_dir_for(&layout, &id)).unwrap();
    assert!(!crate::sandbox::launch::would_seed_project_store(
        &layout,
        project.path()
    ));
}

/// What the roll command prints for one tool around the upgrade, in the form mise answers in a
/// cage: the listing before, what `mise upgrade --bump` said, then the report after.
fn captured_roll(before: &str, said: &str, after: &str) -> String {
    let ls = |version: &str| {
        format!(
            "{{\"node\": [{{\"version\": \"{version}\", \"requested_version\": \"lts\", \
             \"installed\": true, \"active\": true}}]}}"
        )
    };
    format!(
        "{MISE_BEFORE_MARKER}\n{}\n{said}\n{MISE_STATE_MARKER}\n{{\"ls\":{}\n,\"outdated\":{{}}}}\n",
        ls(before),
        ls(after)
    )
}

/// A tool declared by an alias (`node@lts`) is pinned back to the alias by `--bump`, so mise prints
/// neither a move nor "up to date", whatever it did. Read off what mise prints alone, the roll
/// would report `upgraded` for it at every run, with no version, when nothing moved; the listings
/// around the upgrade say what did.
#[test]
fn a_roll_mise_does_not_describe_is_read_off_the_pool_listings() {
    let said = "mise ✓ core:node@24.22.2  0ms\nmise ████ 1/1 · resolved 1 tools in 1ms";
    let tokens = vec!["node@lts".to_string()];

    let still = captured_roll("24.22.2", said, "24.22.2");
    assert!(mise_transitions(&still).is_empty() && !mise_up_to_date(&still));
    assert_eq!(
        pool_moves(&still, &tokens),
        Some(Vec::new()),
        "nothing moved"
    );

    let moved = captured_roll("24.22.2", said, "24.23.0");
    assert_eq!(
        pool_moves(&moved, &tokens),
        Some(vec!["node 24.22.2 → 24.23.0".to_string()]),
        "the move is named in the shape mise's own lines take"
    );
    assert!(transition_regression(&pool_moves(&moved, &tokens).unwrap()[0]).is_none());
}

/// mise prints `(none)` for the version it left when the token names an alias the pin does not
/// spell. The listing before has that version, and the report gives it; a tool that was not
/// installed has none, and keeps mise's word.
#[test]
fn a_move_mise_gives_no_origin_for_takes_it_from_the_listing() {
    let said = "\nUpgraded 2 tools:\n  node (none) → 26.15.1\n  npm:demo-cli 3.0.0 → 3.10.3";
    let tokens = vec!["node@lts".to_string(), "npm:demo-cli".to_string()];
    let rolled = captured_roll("24.22.3", said, "26.15.1");
    assert_eq!(
        roll_transitions(&rolled, &tokens),
        vec!["node 24.22.3 → 26.15.1", "npm:demo-cli 3.0.0 → 3.10.3"]
    );

    let first =
        format!("{MISE_BEFORE_MARKER}\n{{}}\n{said}\n{MISE_STATE_MARKER}\n{{\"ls\":{{}}}}\n");
    assert_eq!(
        roll_transitions(&first, &tokens)[0],
        "node (none) → 26.15.1"
    );
}

/// A tool that was not installed before a roll left no version, so its move is not a step back.
#[test]
fn a_tool_a_roll_installs_first_is_not_a_step_back() {
    assert!(transition_regression("node (none) → 26.15.1").is_none());
    assert!(transition_regression("node 26.15.1 → 24.22.3").is_some());
}

/// A tool declared at two versions is pinned to both. Its declaration is current when any of the
/// pins is the release it names, whichever of them the listing has first.
#[test]
fn a_check_reads_every_pin_of_a_tool_declared_at_two_versions() {
    let checked = |held: &str| {
        let captured = format!(
            "{MISE_STATE_MARKER}\n{{\"ls\":{{\"node\":[{{\"version\":\"24.24.0\",\"installed\":true}},\
             {{\"version\":\"26.15.1\",\"installed\":true}}]}},\"outdated\":{{}},\"within\":{{}},\
             \"held\":[\"{held}\",\"24.24.0\"]}}\n"
        );
        let tokens = ["node@lts", "node@24"].map(String::from);
        parse_mise_state(&captured, &tokens).unwrap()
    };
    assert!(matches!(
        &checked("26.15.1")[..],
        [MiseCheck::Current { .. }]
    ));
    assert!(matches!(&checked("28.0.0")[..], [MiseCheck::Behind { to, .. }] if to == "28.0.0"));
}

/// mise says nothing of an alias whose release is already installed: it moves the pin there, and
/// names the other tools of the same roll only. The report has every pin that moved, each once.
#[test]
fn a_move_mise_does_not_name_is_reported_beside_those_it_does() {
    let tokens = vec!["node@lts".to_string(), "npm:demo-cli".to_string()];
    let said = "\nUpgraded 1 tool:\n  npm:demo-cli 3.0.0 → 3.10.3";
    assert_eq!(
        roll_transitions(&captured_roll("24.22.3", said, "26.15.1"), &tokens),
        vec!["npm:demo-cli 3.0.0 → 3.10.3", "node 24.22.3 → 26.15.1"]
    );
    assert_eq!(
        roll_transitions(&captured_roll("26.15.1", said, "26.15.1"), &tokens),
        vec!["npm:demo-cli 3.0.0 → 3.10.3"]
    );
    // One mise names by its declared spelling is the tool the listing files without its `core:`.
    let said = "\nUpgraded 1 tool:\n  core:node 24.22.3 → 26.15.1";
    assert_eq!(
        roll_transitions(
            &captured_roll("24.22.3", said, "26.15.1"),
            &["core:node@lts".to_string()]
        ),
        vec!["core:node 24.22.3 → 26.15.1"]
    );
}

/// A dry run names where the roll takes a package declared with a version: the newest release that
/// version names, or the newest one installed that it names when mise has nothing to fetch. What
/// `--bump` answers for such a package is a release its declaration does not name.
#[test]
fn a_check_of_a_package_declared_with_a_version_stays_within_it() {
    let checked = |token: &str, pin: &str, bump: &str, within: &str, held: &str| {
        let key = mise_tool_key(token);
        let entry = |field: &str, version: &str| match version {
            "" => "{}".to_string(),
            v => format!("{{\"{key}\":{{\"current\":\"0.1.0\",\"{field}\":\"{v}\"}}}}"),
        };
        let captured = format!(
            "{MISE_STATE_MARKER}\n{{\"ls\":{{\"{key}\":[{{\"version\":\"{pin}\",\"install_path\":\
             \"/pool/{}\",\"installed\":true}}]}},\"outdated\":{},\"within\":{},\"held\":[\"9.9.9\",{held}]}}\n",
            pin.replace(':', "-"),
            entry("bump", bump),
            entry("latest", within),
        );
        // Another package comes first, so that `held` is read at the place of the one asked about.
        let tokens = ["npm:other-cli@9".to_string(), token.to_string()];
        match parse_mise_state(&captured, &tokens).unwrap().remove(1) {
            MiseCheck::Behind { from, to, .. } => format!("{from} → {to}"),
            MiseCheck::Current { version, .. } => version,
            other => panic!("{token}: {other:?}"),
        }
    };
    for (token, pin, bump, within, held, want) in [
        // A release to fetch, which is where the roll goes whatever is installed.
        (
            "node@24",
            "24.22.3",
            "26",
            "24.24.0",
            "\"24.22.3\"",
            "24.22.3 → 24.24.0",
        ),
        // The release is installed already: mise lists nothing, and the roll moves the pin there.
        (
            "node@lts",
            "24.22.3",
            "",
            "",
            "\"26.15.1\"",
            "24.22.3 → 26.15.1",
        ),
        ("node@24", "24.24.0", "26", "", "\"24.24.0\"", "24.24.0"),
        // An exact version is where its package stays.
        (
            "npm:demo-cli@3.0.0",
            "3.0.0",
            "3.10.3",
            "",
            "\"3.0.0\"",
            "3.0.0",
        ),
        // A pin that is no plain version is told by the directory it is installed in.
        (
            "node@ref:main",
            "ref:main",
            "",
            "",
            "\"ref-main\"",
            "ref:main",
        ),
        // Nothing installed answers to it, and a package declared by its name alone asks `--bump`.
        ("node@lts", "24.22.3", "", "", "null", "24.22.3"),
        (
            "npm:demo-cli",
            "3.0.0",
            "3.10.3",
            "",
            "\"3.0.0\"",
            "0.1.0 → 3.10.3",
        ),
        ("npm:demo-cli", "3.0.0", "", "", "\"3.10.3\"", "3.0.0"),
    ] {
        assert_eq!(
            checked(token, pin, bump, within, held),
            want,
            "{token} at {pin}"
        );
    }
}

/// Output without the listing before, a roll command from before it was added or one cut short,
/// says nothing about what moved, so the caller keeps what mise said.
#[test]
fn a_roll_without_both_listings_reports_no_moves() {
    let tokens = vec!["node@lts".to_string()];
    let after_only = format!(
        "{MISE_STATE_MARKER}\n{{\"ls\":{{\"node\": [{{\"version\": \"24.22.2\", \"installed\": true}}]}}\n,\"outdated\":{{}}}}\n"
    );
    assert_eq!(pool_moves(&after_only, &tokens), None);
    assert_eq!(pool_moves("no report at all", &tokens), None);
}

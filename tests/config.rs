//! Integration tests for the surfaces built on layered configuration, exercising the built binary
//! end to end against redirected config/state dirs and a temp project as the working directory.
//!
//! `sbx config` itself — global+project layering and the trust gate — is most of it. The `sbx
//! plugins` list/info/install cases live here too, and deliberately: a plugin is reached through
//! the same layered resolution, and what those tests assert is which registry a launch sees and
//! what the trust gate does to it. `tests/plugins.rs` covers the other half of that surface, the
//! provenance and store machinery, against a single-directory home.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::closed_pipe;
use common::project::Project;

use std::path::{Path, PathBuf};
use std::process::Command;

impl Project {
    fn write_mise(&self, body: &str) {
        std::fs::write(self.proj.path().join(".mise.toml"), body).unwrap();
    }

    /// Stage a resolver plugin under the data dir (`<data>/plugins/<name>/plugin.toml`), the
    /// trusted-by-location registry `sbx config` and the launcher read.
    fn write_plugin(&self, name: &str, manifest: &str) {
        let dir = self.data_home.path().join("sbx").join("plugins").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), manifest).unwrap();
    }

    /// Stage (or re-permission) a plugin's `resolve` executable with `mode`, returning its path.
    /// The plugin directory must already exist (call [`write_plugin`](Self::write_plugin) first).
    fn write_plugin_exec(&self, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let exec = self
            .data_home
            .path()
            .join("sbx/plugins")
            .join(name)
            .join("resolve");
        std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(mode)).unwrap();
        exec
    }

    /// Build a *source* plugin directory (a manifest and a `resolve` executable) under a scratch
    /// area, returning its path — the kind of directory `sbx plugins install <dir>` consumes. It is
    /// deliberately outside the data dir, so the install must copy it in.
    fn source_plugin(&self, dirname: &str, manifest: &str, exec_mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.scratch().join(dirname);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), manifest).unwrap();
        let exec = dir.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(exec_mode)).unwrap();
        dir
    }

    /// Create a real directory to bind, returning its absolute path. Binds are
    /// canonicalized and missing ones dropped, so a bind target must exist.
    fn bind_target(&self, name: &str) -> PathBuf {
        let p = self.scratch().join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Stage a headless stand-in for `$EDITOR` running `script`, and return the value to set
    /// `EDITOR` to.
    ///
    /// The value names the script relative to the project directory, which is where `sbx config
    /// edit` runs it from. sbx spawns an editor spelled with `[A-Za-z0-9_./-]` alone directly, and
    /// hands anything else to `sh -c` as a command line. An absolute path would take whichever of
    /// the two the characters of the fixture root decide, and a root holding a space or a quote
    /// would hand the shell a command it cannot read.
    fn stage_editor(&self, script: &str) -> &'static str {
        let editor = self.proj.path().join("fake-editor.sh");
        common::write_executable(&editor, script);
        "./fake-editor.sh"
    }
}

/// Whether one line of `text` holds every one of `parts`. Looked for one at a time, a value and the
/// layer it is tagged with can each be met by the line of another field.
fn on_one_line(text: &str, parts: &[&str]) -> bool {
    text.lines()
        .any(|line| parts.iter().all(|part| line.contains(part)))
}

#[test]
fn no_config_files_resolves_to_empty_defaults() {
    let fx = Project::new("cfg");
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "config must succeed with no files");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("env:   (none)"), "stdout:\n{stdout}");
    assert!(stdout.contains("binds: (none)"), "stdout:\n{stdout}");
    assert!(stdout.contains("mise:  (none)"), "stdout:\n{stdout}");
}

#[test]
fn config_json_is_a_valid_document_carrying_the_resolved_model() {
    // The machine-readable surface a script or a future management front-end consumes: the same
    // resolved model the human render shows, as one parseable JSON document on stdout.
    let fx = Project::new("cfg");
    fx.write_global("[env]\nFOO = \"bar\"\n");
    fx.write_project("[packages]\njq = \"nix:jq\"\n");

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));

    assert_eq!(doc["env"][0]["key"], "FOO");
    assert_eq!(doc["env"][0]["value"], "bar");
    assert_eq!(doc["packages"][0]["name"], "jq");
    assert_eq!(doc["packages"][0]["backend"], "nix");
    // An untrusted project withholds its package — the JSON carries the same verdict the human
    // render shows (the field is the model, not a re-derivation).
    assert_eq!(doc["packages"][0]["trusted"], false);
    // No config names a posture, so this is the built-in one: a filtering allowlist carrying no
    // rules of its own, not the host network. It is serialized as the tagged variant rather than a
    // bare string, which is what makes the JSON say *which* filtering shape a launch would use.
    assert_eq!(doc["network"]["Allowlist"]["default_action"], "Deny");
    assert_eq!(
        doc["network"]["Allowlist"]["allow"]
            .as_array()
            .map(Vec::len),
        Some(0),
        "the built-in posture declares no rule of its own"
    );
    // Connection reuse rides on it: an unconfigured cage must not pay a fresh upstream handshake
    // per request, which is what a `derive(Default)` of the policy would cost it.
    assert_eq!(doc["network"]["Allowlist"]["pool"], true);
}

/// Whether `c` changes the order a terminal lays out a line: the set `diag::reorders` names.
fn reorders(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

#[test]
fn config_show_writes_what_a_config_chose_as_text_that_drives_nothing() {
    // `config show` is how a project's file is read before anyone approves it, so each value below
    // carries its own tag and a right-to-left override, and the ones no gate refuses an escape
    // sequence, a line break and a line separator as well. The header name is the exception, a plain
    // one: it is held to the HTTP token, which refuses them. One app comes from the untrusted
    // project, the other from its profile and the rest from the global config, where the gates that
    // let a reordering character through are the ones that decide.
    let fx = Project::new("cfg");
    let bound = fx.bind_target("F11\u{202e}X");
    let r = "\\u202eX";
    fx.write_global(
        &r#"binds = [BOUND]

[env]
F08 = "F08\u2028RLO"

[proc]
mode  = "ask"
allow = ["F03\u001b[7m\n\u2028RLO"]
deny  = ["F04RLO"]

[network]
mode  = "deny"
allow = ["https://api.github.com/F07RLO"]

[secret."api.github.com"]
from   = "env://GH_TOKEN"
header = "X-Probe"
type   = "bearer"
prefix = "F13RLO "

[service.probe]
cmd = ["F06RLO"]

[task.probe]
description = "F09RLO"
cmd = ["echo", "{x}"]
params = { x = "^[a-z]{1,10}$" }

[open]
probe = ["F05RLO"]
"#
        .replace("RLO", r)
        .replace("BOUND", &common::toml_str(&bound)),
    );
    fx.write_project(
        &r#"[app.probe]
cmd = ["F01\u001b[7m\nforged\u2028RLO"]
contract = { arg = "--F02RLO" }
"#
        .replace("RLO", r),
    );
    fx.write_profile(
        "kept",
        &"cmd = [\"true\"]\n[env]\nF10 = \"F10RLO\"\n".replace("RLO", r),
    );

    let mut shown = String::new();
    for args in [
        &["config", "show"][..],
        &["config", "show", "--details"],
        &["config", "show", "--app", "probe"],
        &["config", "show", "--app", "probe", "--details"],
        &["config", "show", "--app", "kept"],
    ] {
        let out = fx.run(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stdout = String::from_utf8(out.stdout).expect("the document is UTF-8");
        assert!(
            !stdout
                .chars()
                .any(|c| (c.is_control() && c != '\n') || reorders(c) || c == '\u{2028}'),
            "{args:?} wrote a character that drives the terminal:\n{stdout:?}"
        );
        shown.push_str(&stdout);
    }
    // Escaped, not dropped: every tag is still there to read, its override written out.
    for tag in [
        "F01\\x1b[7m\\x0aforged\\u{2028}",
        "F02",
        "F03\\x1b[7m\\x0a\\u{2028}",
        "F04",
        "F05",
        "F06",
        "F07",
        "F08\\u{2028}",
        "F10",
        "F11",
        "F13",
    ] {
        assert!(
            shown.contains(&format!("{tag}\\u{{202e}}X")),
            "`{tag}` is not shown escaped:\n{shown}"
        );
    }
    // Folded instead: a task's description, where it is read, before any view holds it.
    assert!(
        shown.contains("F09 X"),
        "the description is not shown folded:\n{shown}"
    );

    // The machine document is not a terminal: it keeps the bytes the config holds.
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    assert_eq!(doc["env"][0]["value"], "F08\u{2028}\u{202e}X");
}

#[test]
fn config_show_reflects_and_tags_an_ambient_override() {
    // `sbx config show` must reflect an ambient `SBX_CONFIG` — otherwise it would lie about what a
    // launch in this environment does — and tag the overridden value's provenance as `override`
    // (distinct from the persisted `default`/`global`/`project`). No project config, so the baseline
    // network is the built-in deny-by-default allowlist, rendered `deny`; the ambient override
    // isolates it.
    let fx = Project::new("cfg");
    let out = fx
        .cmd(&["config", "show"])
        .env("SBX_CONFIG", "network=\"none\"")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "config show should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        on_one_line(&stdout, &["network: none", "(override)"]),
        "config show must reflect and tag the ambient override:\n{stdout}"
    );

    // A set-but-invalid ambient override is surfaced (as an error note), never silently ignored: the
    // baseline stands, so the view neither lies that a bad value took effect nor hides the mistake.
    let bad = common::output_ok(
        fx.cmd(&["config", "show"])
            .env("SBX_CONFIG", "network=\"nonee\""),
    );
    let text =
        String::from_utf8_lossy(&bad.stdout).into_owned() + &String::from_utf8_lossy(&bad.stderr);
    assert!(
        text.contains("refusing to launch") || text.contains("invalid value"),
        "a set-but-invalid ambient override must be surfaced:\n{text}"
    );
    // and the shown posture falls back to the untouched baseline (not the bad value).
    assert!(
        String::from_utf8_lossy(&bad.stdout).contains("network: deny"),
        "the baseline posture must stand when the override is invalid"
    );
}

/// Clearing an `SBX_*` variable is how a shell neutralises one it inherited, so an override that is
/// set but **empty** reads as absent rather than as a value: the same rule `SBX_DATA_DIR` already
/// documents. The flag spelling does not follow it, and should not: `--net ""` is a value someone
/// typed, and an empty security posture is a slip worth naming rather than a posture worth
/// launching.
///
/// The asymmetry is deliberate and now written in the overrides guide. Nothing held it before, so
/// either half could have drifted into the other without a word: an empty variable becoming a
/// usage error would break every profile that clears one, and an empty flag becoming a no-op would
/// launch a workload on a posture nobody chose.
#[test]
fn an_empty_ambient_override_reads_as_absent_while_an_empty_flag_is_a_usage_error() {
    let fx = Project::new("cfg");

    // The witness first: the channel is read at all, and a value in it is tagged as an override.
    // Without this, the empty case below would pass just as well on a variable sbx never consults.
    let set = common::output_ok(fx.cmd(&["config", "show"]).env("SBX_NET", "none"));
    let set_out = String::from_utf8_lossy(&set.stdout);
    assert!(
        on_one_line(&set_out, &["network: none", "(override)"]),
        "SBX_NET must reach the view, or the empty case proves nothing:\n{set_out}"
    );

    // Empty reads as absent: the view shows the baseline, untagged, and reports nothing.
    let empty = fx
        .cmd(&["config", "show"])
        .env("SBX_NET", "")
        .output()
        .expect("spawn sbx");
    assert!(
        empty.status.success(),
        "an empty SBX_NET must not fail the view: {}",
        String::from_utf8_lossy(&empty.stderr)
    );
    let empty_out = String::from_utf8_lossy(&empty.stdout);
    let line = empty_out
        .lines()
        .find(|l| l.trim_start().starts_with("network:"))
        .unwrap_or_default();
    assert!(
        !line.is_empty() && !line.contains("(override)"),
        "an empty SBX_NET must read as absent, not as an override:\n{empty_out}"
    );

    // The other half: the flag spelling of the same emptiness refuses, before any sandbox work.
    let flag = fx
        .cmd(&["run", "--net", "", "--", "true"])
        .output()
        .expect("spawn sbx");
    assert_eq!(
        flag.status.code(),
        Some(2),
        "an empty --net must be a usage error, not a launch: {}",
        String::from_utf8_lossy(&flag.stderr)
    );
    assert!(
        String::from_utf8_lossy(&flag.stderr).contains("refusing to launch"),
        "the refusal must say it is not launching: {}",
        String::from_utf8_lossy(&flag.stderr)
    );
}

/// An override that does not *parse* is a failure the view has to show. A launch in that
/// environment refuses before it starts, so a view that skipped the whole fold and rendered the
/// baseline, as if the variable were not set, would report a posture no launch ever runs.
#[test]
fn config_show_says_so_when_the_ambient_override_will_not_parse() {
    let fx = Project::new("cfg");
    let out = common::output_ok(
        fx.cmd(&["config", "show"])
            .env("SBX_CONFIG", "network = [[["),
    );
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("does not parse") && text.contains("would refuse"),
        "an unparseable ambient override must be surfaced, not skipped:\n{text}"
    );
}

/// A profile's command is often an inline script. The compact roster names it by its shape instead
/// of printing a page of escaped line breaks; `--details` still shows the display whole, the
/// per-app view lays the script out for reading, and `--json` keeps the command's bytes.
#[test]
fn config_show_names_a_script_command_by_shape() {
    let fx = Project::new("cfg");
    fx.write_profile(
        "scripted",
        "cmd = [\"bash\", \"-c\", \"set -e\\nagent --serve\\n\"]\n",
    );

    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("scripted: bash -c (2 lines)"),
        "the compact roster must name the script by its shape:\n{stdout}"
    );
    assert!(
        !stdout.contains("\\x0a"),
        "the compact roster must not print the script's escaped line breaks:\n{stdout}"
    );

    let details = fx.run_ok(&["config", "show", "--details"]);
    let detailed = String::from_utf8_lossy(&details.stdout);
    assert!(
        detailed.contains("scripted: bash -c 'set -e\\x0aagent --serve\\x0a'"),
        "--details must print the display whole:\n{detailed}"
    );

    let app = fx.run_ok(&["config", "show", "--app", "scripted"]);
    let app_view = String::from_utf8_lossy(&app.stdout);
    assert!(
        app_view.contains(
            "cmd:     bash -c 'set -e\n           agent --serve\n           '  (app:global)"
        ),
        "the per-app view must lay the script out line by line:\n{app_view}"
    );

    let json = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    assert_eq!(
        json["apps"][0]["cmd"], "bash -c 'set -e\nagent --serve\n'",
        "`--json` keeps the command's bytes"
    );
}

/// What a prebuilt package's own table says is in the document under the package, and in the text
/// under `--details`, in the baseline and in an app, in an unapproved project too: which program of
/// the archive runs and what command picks the archive are what an approval is given on.
#[test]
fn config_show_says_what_a_packages_own_table_sets() {
    let fx = Project::new("cfg");
    let declares = |name: &str| {
        format!(
            "[packages]\n{name} = \"deb:resolve\"\n[deb.{name}]\nmain = \"opt/{name}/run\"\n\
             libs = [\"gtk3\", \"libsoup_3\"]\nresolve = [\"sh\", \"-c\", \"echo {name}\"]\n"
        )
    };
    fx.write_profile("demo", &format!("cmd = [\"x\"]\n{}", declares("own")));
    fx.write_project(&declares("base"));
    let named = |packages: &serde_json::Value, name: &str| {
        let packages = packages.as_array().expect("a list of packages");
        packages
            .iter()
            .find(|p| p["name"] == name)
            .cloned()
            .expect(name)
    };
    let holds = |package: serde_json::Value, name: &str| {
        assert_eq!(package["main"], format!("opt/{name}/run"));
        assert_eq!(package["libs"], serde_json::json!(["gtk3", "libsoup_3"]));
        assert_eq!(package["resolve"], format!("sh -c 'echo {name}'"));
    };
    let roster = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    holds(named(&roster["packages"], "base"), "base");
    holds(named(&roster["apps"][0]["packages"], "own"), "own");
    let app = common::json_of(&fx.run_ok(&["config", "show", "--app", "demo", "--json"]));
    holds(named(&app["packages"], "own"), "own");

    let text = |args: &[&str]| String::from_utf8(fx.run_ok(args).stdout).unwrap();
    let under = |name: &str, margin: &str| {
        format!(
            "\n{margin}    main: opt/{name}/run (the program inside the artefact)\n\
             {margin}    libs: gtk3, libsoup_3 (the build patches against them too)\n\
             {margin}    resolve: sh -c 'echo {name}'\n"
        )
    };
    let details = text(&["config", "show", "--details"]);
    assert!(details.contains(&under("base", "    ")), "{details}");
    assert!(details.contains(&under("own", "        ")), "{details}");
    let of_app = text(&["config", "show", "--app", "demo", "--details"]);
    assert!(of_app.contains(&under("own", "    ")), "{of_app}");
    for compact in [
        text(&["config", "show"]),
        text(&["config", "show", "--app", "demo"]),
    ] {
        assert!(!compact.contains("the program inside"), "{compact}");
        assert!(!compact.contains("echo "), "{compact}");
    }
}

/// A `flake:` package is shown at the revision the project's lock holds it to, the project's own
/// and an app's alike, in the view of the whole configuration and in the app's. One the lock does
/// not name is said to float.
#[test]
fn config_show_gives_the_revision_a_flake_package_is_held_to() {
    let fx = Project::new("cfg");
    let declares =
        |name: &str| format!("[packages]\n{name} = \"flake:github:demo/{name}#default\"\n");
    fx.write_global(&format!(
        "{}loose = \"flake:github:demo/loose#default\"\n",
        declares("base")
    ));
    fx.write_profile("demo", &format!("cmd = [\"x\"]\n{}", declares("own")));
    let held = |name: &str, digit: &str| {
        let rev = digit.repeat(40);
        let declared = format!("github:demo/{name}#default");
        format!("{declared}\t{rev}\tgithub:demo/{name}/{rev}#default\n")
    };
    let tree = fx.tree();
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(
        tree.join("flake-packages.lock"),
        held("base", "a") + &held("own", "b"),
    )
    .unwrap();

    let text = |args: &[&str]| String::from_utf8(fx.run_ok(args).stdout).unwrap();
    let line = |text: &str, name: &str| {
        let start = format!("{name} -> ");
        let line = text
            .lines()
            .find(|line| line.trim_start().starts_with(&start));
        line.unwrap_or_else(|| panic!("no `{name}` in {text}"))
            .to_string()
    };
    let whole = text(&["config", "show", "--details"]);
    let of_app = text(&["config", "show", "--app", "demo", "--details"]);
    for (view, name, rev) in [
        (&whole, "base", "aaaaaaa"),
        (&whole, "own", "bbbbbbb"),
        (&of_app, "own", "bbbbbbb"),
    ] {
        let line = line(view, name);
        assert!(line.contains(&format!("#default  @ {rev} (")), "{line}");
        assert!(line.ends_with(", pinned)"), "{line}");
    }
    let loose = line(&whole, "loose");
    assert!(
        !loose.contains(" @ ") && loose.ends_with(", floating)"),
        "{loose}"
    );
}

/// The per-app view inherits every field the app does not set from the baseline, so an ambient
/// override decides what it is reporting. Read off the raw baseline, it would name a network the
/// launch does not use.
#[test]
fn config_show_app_reflects_an_ambient_override() {
    let fx = Project::new("cfg");
    fx.write_profile("demo", "cmd = [\"true\"]\n");
    let out = fx
        .cmd(&["config", "show", "--app", "demo"])
        .env("SBX_NET", "none")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "config show --app should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("network: none"),
        "the app view must report the posture the launch would use, not the untouched \
         baseline:\n{stdout}"
    );
}

/// The operations a profile declares, and those of a bundle it uses, are shown with that app, which
/// is where a reader confirms that a block survived validation: counted in the roster and listed
/// under `--details`, named in the per-app view beside the count it inherits, and in both JSON
/// documents. One the validation drops is in none of them, and the note says why.
#[test]
fn config_show_lists_the_operations_an_app_declares() {
    let fx = Project::new("cfg");
    fx.write_global("[task.lint]\ncmd = [\"true\"]\n");
    fx.write_bundle(
        "tools",
        "[task.sync]\ncmd = [\"true\"]\ndescription = \"Sync the tree\"\n",
    );
    fx.write_profile(
        "demo",
        "cmd = [\"true\"]\nuse = [\"tools\"]\n\n\
         [task.build]\ncmd = [\"true\"]\n\n\
         [task.dropped]\ncmd = []\n",
    );
    let show = |more: &[&str]| {
        let args = [&["config", "show"], more].concat();
        common::output_ok(&mut fx.cmd(&args))
    };
    let lines = |more: &[&str], wanted: &[&str]| {
        let out = String::from_utf8_lossy(&show(more).stdout).into_owned();
        for line in wanted {
            assert!(out.lines().any(|l| l == *line), "{line:?} in:\n{out}");
        }
        out
    };
    let (build, sync) = ("build  (app:demo)", "sync   Sync the tree  (bundle:tools)");
    lines(&[], &["    lint  (global)", "      tasks: 2"]);
    let row = |line: &str| format!("        {line}");
    lines(&["--details"], &["      tasks:", &row(build), &row(sync)]);
    let detail = lines(
        &["--app", "demo", "--details"],
        &[&format!("    {build}"), &format!("    {sync}")],
    );
    assert!(detail.contains("· inherits 1 baseline"), "{detail}");
    assert!(
        detail.contains("note: ") && detail.contains("`dropped`"),
        "{detail}"
    );

    let named = |tasks: &serde_json::Value| -> Vec<String> {
        let mut named: Vec<_> = tasks
            .as_array()
            .expect("a list")
            .iter()
            .map(|t| format!("{} {}", t["name"], t["origin"]))
            .collect();
        named.sort();
        named
    };
    let own = [r#""build" "app:demo""#, r#""sync" "bundle:tools""#];
    let roster = common::json_of(&show(&["--json"]));
    assert_eq!(named(&roster["apps"][0]["tasks"]), own);
    let detail = common::json_of(&show(&["--app", "demo", "--json"]));
    assert_eq!(named(&detail["tasks"]), own);
    assert_eq!(detail["tasks_inherited"], 1);
}

/// What installs unseen is named where the configuration is read: the commands that derive the
/// cage's userland from its image, and the packages whose new releases wait for no cooling-off
/// period, an app's added to the baseline's.
#[test]
fn config_show_names_the_userland_commands_and_the_lifted_delays() {
    let fx = Project::new("cfg");
    fx.write_global(
        "accepts_fresh_releases = [\"amp\"]\n\n\
         [distro]\nfrom = \"oci:docker.io/library/debian:stable\"\n\
         run = [\"apt-get update\", \"apt-get install -y git\"]\n\n\
         [packages]\namp = \"nix:hello\"\n",
    );
    fx.write_profile(
        "demo",
        "cmd = [\"true\"]\naccepts_fresh_releases = [\"tool\"]\n\n\
         [packages]\ntool = \"nix:jq\"\n",
    );
    let fresh = |names: &str| {
        format!(
            "accepts_fresh_releases: {names} (a new release is installed with no cooling-off period)"
        )
    };
    let shown = |more: &[&str], wanted: &[String]| {
        let out = common::output_ok(&mut fx.cmd(&[&["config", "show"], more].concat()));
        let out = String::from_utf8_lossy(&out.stdout);
        for line in wanted {
            assert!(out.lines().any(|l| l == line), "{line:?} in:\n{out}");
        }
    };
    shown(
        &[],
        &[
            "    run: apt-get update".to_string(),
            "    run: apt-get install -y git".to_string(),
            format!("  {}", fresh("amp")),
            format!("      {}", fresh("tool")),
        ],
    );
    shown(&["--app", "demo"], &[format!("  {}", fresh("amp, tool"))]);
}

/// A launch applies the ambient override after the app's own layer, so an entry both set shows the
/// override's value in the per-app view, tagged, and in the JSON. What the app alone sets keeps no
/// tag.
#[test]
fn config_show_app_lists_the_entries_an_ambient_override_replaces() {
    let fx = Project::new("cfg");
    fx.write_profile(
        "demo",
        "cmd = [\"true\"]\nforward = [9119]\n\n\
         [packages]\ntool = \"nix:hello\"\n\n\
         [env]\nMODE = \"app\"\nOWN = \"app\"\n\n\
         [open]\nkept = [\"echo\"]\nmail = [\"echo\"]\n\n\
         [service.kept]\ncmd = [\"echo\"]\n\n[service.side]\ncmd = [\"echo\"]\n",
    );
    let show = |more: &[&str]| {
        let args = [&["config", "show", "--app", "demo"], more].concat();
        common::output_ok(
            fx.cmd(&args)
                .env(
                    "SBX_CONFIG",
                    "[open]\nmail = [\"over\"]\n\n[service.side]\ncmd = [\"over\"]\n",
                )
                .env("SBX_FORWARD", "9200:9119")
                .env("SBX_PACKAGE_tool", "nix:jq")
                .env("SBX_ENV_MODE", "over"),
        )
    };
    let out = show(&["--details"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "  forward: 9200:9119 (host loopback → cage loopback)  (override)",
        "  env:     OWN, MODE (override)",
        "    OWN=app",
        "    MODE=over  (override)",
        "  packages: tool (nix) (override)",
        "    tool -> nix:jq  (host-side, durable)  (override)",
        "    kept:// echo (exec)",
        "    mail:// over (exec)  (override)",
        "    kept echo",
        "    side over  (override)",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line:?} in:\n{stdout}");
    }

    let json = common::json_of(&show(&["--json"]));
    assert_eq!(
        json["env"],
        serde_json::json!([
            { "key": "OWN", "value": "app" },
            { "key": "MODE", "value": "over", "layer": "Override" },
        ])
    );
}

/// What an ambient override sets or replaces is tagged in the view of the baseline too, in the JSON
/// as on the terminal, and what the files alone set is not: the credentials a network that injects
/// none left aside are theirs still when the override opens one that does.
#[test]
fn config_show_tags_every_entry_an_ambient_override_sets() {
    let fx = Project::new("cfg");
    let secret = |host: &str| {
        format!("[secret.\"{host}\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\ntype = \"raw\"\n")
    };
    fx.write_global(&format!(
        "network = \"shared\"\n\n[packages]\nkept = \"nix:jq\"\ntool = \"nix:hello\"\n\n\
         [open]\nkept = [\"echo\"]\nmail = [\"echo\"]\n\n\
         [service.kept]\ncmd = [\"echo\"]\n\n[service.side]\ncmd = [\"echo\"]\n\n{}",
        secret("kept.test")
    ));
    let over = format!(
        "network = \"deny\"\n\n[packages]\ntool = \"nix:jq\"\n\n[open]\nmail = [\"over\"]\n\n\
         [service.side]\ncmd = [\"over\"]\n\n{}",
        secret("over.test")
    );
    let show = |more: &[&str]| {
        let args = [&["config", "show"], more].concat();
        common::output_ok(fx.cmd(&args).env("SBX_CONFIG", &over))
    };
    let out = show(&[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "    kept -> nix:jq  (host-side, durable)",
        "    tool -> nix:jq  (host-side, durable)  (override)",
        "    kept:// echo (exec)",
        "    mail:// over (exec)  (override)",
        "    kept echo",
        "    side over  (override)",
        "    X-Key -> https://kept.test  (raw, from env K)",
        "    X-Key -> https://over.test  (raw, from env K)  (override)",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line:?} in:\n{stdout}");
    }

    let json = common::json_of(&show(&["--json"]));
    for (collection, name, kept, set) in [
        ("packages", "name", "kept", "tool"),
        ("open", "scheme", "kept", "mail"),
        ("service", "name", "kept", "side"),
        ("secrets", "to", "https://kept.test", "https://over.test"),
    ] {
        let layer = |of: &str| {
            let entries = json[collection].as_array().unwrap();
            let entry = entries.iter().find(|entry| entry[name] == of);
            entry.unwrap_or_else(|| panic!("no {of} in {collection}: {json}"))["layer"].clone()
        };
        assert_eq!(layer(kept), serde_json::Value::Null, "{collection}");
        assert_eq!(layer(set), "Override", "{collection}");
    }
}

#[test]
fn config_show_reflects_an_ambient_typed_override() {
    // The typed ambient variables (`SBX_NET` here) must reach `sbx config show` too — it reads the
    // same `collect` the launch does, so a stale `SBX_NET` cannot silently change a launch's posture
    // without the view admitting it. No project config, so the baseline network is the built-in
    // deny-by-default allowlist.
    let fx = Project::new("cfg");
    let out = fx
        .cmd(&["config", "show"])
        .env("SBX_NET", "none")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "config show should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        on_one_line(&stdout, &["network: none", "(override)"]),
        "config show must reflect and tag the ambient typed override:\n{stdout}"
    );
}

#[test]
fn config_show_reflects_an_ambient_seccomp_and_device_override() {
    // `--seccomp`/`--device` relax the cage; their ambient `SBX_*` forms must reach `sbx config show`
    // (via the same `collect` a launch uses) and be tagged `(override)` — so a stale variable cannot
    // silently widen a launch without the view admitting it. No project config → the baseline is the
    // full mandatory denylist and a minimal /dev, so both lines appear only because of the override.
    let fx = Project::new("cfg");
    let out = fx
        .cmd(&["config", "show"])
        .env("SBX_SECCOMP", "ptrace,unshare")
        .env("SBX_DEVICE", "/dev/kvm")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "config show should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        on_one_line(&stdout, &["seccomp allow: ptrace, unshare", "(override)"]),
        "config show must reflect and tag the ambient seccomp relaxation:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["devices: /dev/kvm", "(override)"]),
        "config show must reflect and tag the ambient device grant:\n{stdout}"
    );
}

#[test]
fn config_show_reflects_an_ambient_proc_override() {
    // `--proc`/`SBX_PROC` is a security posture; its ambient form must reach `sbx config show` (via
    // the same `collect` a launch uses) and be tagged `(override)` — so a stale `SBX_PROC` cannot
    // silently change a launch's enforcement without the view admitting it. No project config → the
    // baseline is `off`, and the baseline view shows the proc line only when it is not `off`, so the
    // line appears solely because of the override.
    let fx = Project::new("cfg");
    let out = fx
        .cmd(&["config", "show"])
        .env("SBX_PROC", "enforce")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "config show should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        on_one_line(&stdout, &["proc: enforce", "(override)"]),
        "config show must reflect and tag the ambient proc override:\n{stdout}"
    );

    // A set-but-invalid ambient proc mode is fatal (no safe fallback for a security posture) and
    // surfaced; the baseline `off` stands, so the view neither lies nor hides the mistake.
    let bad = common::output_ok(fx.cmd(&["config", "show"]).env("SBX_PROC", "enfroce"));
    let text =
        String::from_utf8_lossy(&bad.stdout).into_owned() + &String::from_utf8_lossy(&bad.stderr);
    assert!(
        text.contains("refusing to launch") || text.contains("invalid value"),
        "a set-but-invalid ambient proc mode must be surfaced:\n{text}"
    );
}

#[test]
fn config_show_reflects_an_ambient_notify_override() {
    // `--notify`/`SBX_NOTIFY` decides whether a refusal is ever heard, so a stale ambient value must
    // reach `sbx config show` through the same `collect` a launch uses, tagged `(override)`. The
    // baseline is `always`, so `off` is the direction worth proving: a silenced session admits it.
    let fx = Project::new("cfg");
    let out = fx
        .cmd(&["config", "show"])
        .env("SBX_NOTIFY", "off")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "config show should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        on_one_line(&stdout, &["notify: off", "(override)"]),
        "config show must reflect and tag the ambient notify override:\n{stdout}"
    );

    // A set-but-invalid ambient mode is fatal, like `proc`: falling back to the baseline could run
    // the launch quieter than the invoker asked for.
    let bad = common::output_ok(fx.cmd(&["config", "show"]).env("SBX_NOTIFY", "alwyas"));
    let text =
        String::from_utf8_lossy(&bad.stdout).into_owned() + &String::from_utf8_lossy(&bad.stderr);
    assert!(
        text.contains("refusing to launch") || text.contains("invalid value"),
        "a set-but-invalid ambient notify mode must be surfaced:\n{text}"
    );
}

#[test]
fn config_show_rejects_an_unknown_argument() {
    let fx = Project::new("cfg");
    let out = fx.run(&["config", "show", "--bogus"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unknown argument is a usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unexpected argument"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("sbx config show"),
        "should print the usage synopsis:\n{stderr}"
    );
}

#[test]
fn bare_config_reveals_its_subcommands() {
    // `sbx config` with no subcommand must not silently render the resolved view (which would
    // hide that `show`/`get`/set/… exist) — it prints the config page, listing the subcommands,
    // to stderr and exits non-zero, the way bare `sbx` does.
    let fx = Project::new("cfg");
    let out = fx.run(&["config"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "bare `sbx config` is a no-subcommand usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Subcommands:") && stderr.contains("show") && stderr.contains("get"),
        "bare config must list its subcommands:\n{stderr}"
    );
    // The resolved view never lands on stdout for a bare invocation — that is `sbx config show`.
    assert!(
        out.stdout.is_empty(),
        "bare config must not print the resolved view to stdout"
    );
}

#[test]
fn config_a_misplaced_flag_points_at_show() {
    // A flag with no subcommand (`sbx config --json`) is a usage error that names the right form,
    // rather than being silently accepted.
    let fx = Project::new("cfg");
    let out = fx.run(&["config", "--json"]);
    assert_eq!(out.status.code(), Some(2), "a bare flag is a usage error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sbx config show --json"),
        "a misplaced flag must point at `sbx config show`:\n{stderr}"
    );
}

#[test]
fn a_mise_file_is_withheld_until_the_project_is_trusted() {
    let fx = Project::new("cfg");
    fx.write_project("[env]\nA = \"1\"\n");
    fx.write_mise("[tools]\nnode = \"20\"\n");

    // Untrusted: the mise file is present but would not be honored.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mise:  .mise.toml (withheld:"),
        "an untrusted mise file must be withheld:\n{stdout}"
    );

    // Trusting the project (which hashes both files) honors it.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mise:  .mise.toml (trusted)"),
        "a trusted mise file must be honored:\n{stdout}"
    );
}

/// A file `mise_files` lists and the project does not have is named by the two verbs that review a
/// configuration, in their text and in their document, and changes no exit code. One that is there
/// is not named, and a launch says nothing of either.
#[test]
fn a_listed_mise_file_that_is_not_there_is_named_by_the_reviews() {
    let fx = Project::new("cfg");
    fx.write_project("mise_files = [\"here.toml\", \"gone.toml\", \"mise/conf.d/x.toml\"]\n");
    let create = |name: &str| std::fs::write(fx.proj.path().join(name), "").unwrap();
    create("here.toml");
    let said = "`gone.toml` and `mise/conf.d/x.toml` are listed in `mise_files` and not there";
    let absent = serde_json::json!(["gone.toml", "mise/conf.d/x.toml"]);

    // Judged as it applies once approved, so told before anything is.
    let check = fx.run_ok(&["config", "check", "--strict"]);
    let notes = String::from_utf8_lossy(&check.stderr);
    assert_eq!(notes.matches(said).count(), 1, "{notes}");
    let check = common::json_of(&fx.run_ok(&["config", "check", "--json"]));
    assert_eq!(check["project"]["mise_files_absent"], absent, "{check}");

    fx.run_ok(&["trust", "--yes"]);
    let show = fx.run_ok(&["config", "show"]);
    let (shown, notes) = (
        common::stdout_of(&show),
        String::from_utf8_lossy(&show.stderr),
    );
    assert_eq!(shown.matches(said).count(), 1, "{shown}");
    assert!(
        !notes.contains("gone.toml"),
        "the load names it too: {notes}"
    );
    let show = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    assert_eq!(show["mise_files_absent"], absent, "{show}");

    create("gone.toml");
    fx.run_ok(&["trust", "--yes"]);
    let shown = common::stdout_of(&fx.run_ok(&["config", "show"]));
    let said = "`mise/conf.d/x.toml` is listed in `mise_files` and not there";
    assert_eq!(shown.matches(said).count(), 1, "{shown}");
}

/// A trusted mise file that cannot be read as one, not TOML or not UTF-8, is named under `tools`
/// rather than shown as declaring nothing: what it declares is unknown.
#[test]
fn a_mise_file_that_cannot_be_read_is_named_under_tools() {
    let mut unnamed = Vec::new();
    for (form, body) in [
        ("not TOML", &b"[tools\nnode = \"20\"\n"[..]),
        ("not UTF-8", &b"[tools]\nnode = \"\xff\xfe\"\n"[..]),
    ] {
        let fx = Project::new("cfg");
        fx.write_project("[env]\nA = \"1\"\n");
        std::fs::write(fx.proj.path().join(".mise.toml"), body).unwrap();
        assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

        let out = fx.run_ok(&["config", "show"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tools: Vec<&str> = stdout
            .lines()
            .skip_while(|l| l.trim() != "tools:")
            .skip(1)
            .take_while(|l| l.starts_with("    "))
            .collect();
        if !(tools.len() == 1
            && tools[0].trim()
                == ".mise.toml  (cannot be read as a mise file: what it declares is unknown)")
        {
            unnamed.push(format!("{form}, under `tools`:\n{stdout}"));
        }

        let json = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
        if json["tools"]["unparsed"] != serde_json::json!([".mise.toml"]) {
            unnamed.push(format!("{form}, in --json: {}", json["tools"]));
        }
    }
    assert!(unnamed.is_empty(), "the file is not named: {unnamed:#?}");
}

#[test]
fn editing_the_mise_file_re_arms_the_project_trust() {
    let fx = Project::new("cfg");
    fx.write_project("[env]\nA = \"1\"\n");
    fx.write_mise("[tools]\nnode = \"20\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // Editing only the mise file must re-arm the gate — trust covers both inputs.
    // The project declares no security field to drop, so the "changed" signal rides
    // the mise line's withheld reason (stdout), not a dropped-bind warning (stderr).
    fx.write_mise("[tools]\nnode = \"22\"\n");
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mise:  .mise.toml (withheld: changed since it was trusted"),
        "an edited mise file must drop back to withheld as changed:\n{stdout}"
    );
}

#[test]
fn a_mise_file_without_an_sbx_toml_warns_and_is_not_honored() {
    let fx = Project::new("cfg");
    fx.write_mise("[tools]\nnode = \"20\"\n");

    let out = fx.run(&["config", "show"]);
    assert!(
        out.status.success(),
        "an orphan mise file must not hard-fail"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // anchored on .sbx.toml — with none present, mise is not honored, and the
    // no-op is surfaced rather than left silent.
    assert!(stdout.contains("mise:  (none)"), "stdout:\n{stdout}");
    assert!(
        stderr.contains("mise file") && stderr.contains(".sbx.toml"),
        "an unanchored mise file must be explained:\n{stderr}"
    );
}

#[test]
fn the_global_config_is_honored_in_full() {
    let fx = Project::new("cfg");
    let shared = fx.bind_target("shared");
    fx.write_global(&format!(
        "binds = [{}]\n[env]\nGLOBALVAR = \"g\"\n",
        common::toml_str(&shared)
    ));
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("GLOBALVAR=g"), "stdout:\n{stdout}");
    let canon = shared.canonicalize().unwrap();
    assert!(
        stdout.contains(&*canon.to_string_lossy()),
        "stdout:\n{stdout}"
    );
    // Both fields are tagged with their source layer (the global config).
    assert!(
        stdout.contains("GLOBALVAR=g  (global)"),
        "env provenance:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!("{}  (global)", canon.to_string_lossy())),
        "bind provenance:\n{stdout}"
    );
}

#[test]
fn env_provenance_names_the_winning_layer_on_a_same_key_override() {
    // When both layers set the same key, the project applies last and wins — the provenance
    // tag must name the *winning* layer, not the one that declared it first.
    let fx = Project::new("cfg");
    fx.write_global("[env]\nFOO = \"g\"\n");
    fx.write_project("[env]\nFOO = \"p\"\n");
    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("FOO=p  (project)"),
        "the project's value must win and the tag must say project:\n{stdout}"
    );
    assert!(
        !stdout.contains("FOO=g"),
        "the overridden global value must not be shown:\n{stdout}"
    );
}

#[test]
fn an_untrusted_project_keeps_its_clock_but_drops_env_and_binds() {
    let fx = Project::new("cfg");
    fx.write_project(
        "timezone = \"Asia/Tokyo\"\nbinds = [\"/etc/ssh\"]\n[env]\nPROJVAR = \"held\"\n",
    );

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // free field applied, tagged with its source layer (the project config)
    assert!(
        stdout.contains("Asia/Tokyo  (project)"),
        "the clock's provenance:\n{stdout}"
    );
    // security fields dropped, and not silently
    assert!(
        !stdout.contains("/etc/ssh") && !stdout.contains("PROJVAR"),
        "untrusted binds and variables must be dropped:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `env` variable(s) `PROJVAR` (untrusted — run `sbx trust`)")
            && !stderr.contains("held"),
        "a dropped variable is named, its value is not:\n{stderr}"
    );
    assert!(
        stderr.contains("untrusted") && stderr.contains("dropping"),
        "a dropped bind must be explained:\n{stderr}"
    );
}

#[test]
fn trusting_the_project_applies_its_binds() {
    let fx = Project::new("cfg");
    let extra = fx.bind_target("extra");
    fx.write_project(&format!(
        "binds = [{}]\n[env]\nPROJVAR = \"p\"\n",
        common::toml_str(&extra)
    ));

    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // now the security bind is honored
    let canon = extra.canonicalize().unwrap();
    assert!(
        stdout.contains(&*canon.to_string_lossy()),
        "trusted binds must apply:\n{stdout}"
    );
    assert!(stdout.contains("PROJVAR=p"), "stdout:\n{stdout}");
    // each is tagged as the project layer's
    assert!(
        stdout.contains(&format!("{}  (project)", canon.to_string_lossy())),
        "bind provenance:\n{stdout}"
    );
    assert!(
        stdout.contains("PROJVAR=p  (project)"),
        "env provenance:\n{stdout}"
    );
}

#[test]
fn network_mute_is_trusted_gated_and_surfaced_in_the_views() {
    // A `[network] mute` (SELinux `dontaudit`) suppresses a denied request's log line. It is a
    // security-relevant network sub-field, so it rides the whole-`[network]` trust gate, and it must
    // be *visible* (never a silent suppression) in both read-only views once it applies.
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\nmute = [\"play.googleapis.com\"]\n",
    );

    // Untrusted: the entire `[network]` (mute included) is dropped, so the mute host appears nowhere.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("play.googleapis.com"),
        "an untrusted project's network (mute included) must be dropped:\n{stdout}"
    );

    // Trust it → the allowlist applies and the mute rule is surfaced (dimmed) in `config show`.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mute") && stdout.contains("play.googleapis.com"),
        "a trusted mute rule must be visible in `config show`:\n{stdout}"
    );

    // …and it is listed by `sbx net rules` too, tagged `mute` (distinct from allow/deny).
    let rules = fx.run_ok(&["net", "rules"]);
    let rstdout = String::from_utf8_lossy(&rules.stdout);
    assert!(
        rstdout.contains("mute") && rstdout.contains("play.googleapis.com"),
        "`sbx net rules` must list the mute rule:\n{rstdout}"
    );
}

#[test]
fn network_http2_is_trusted_gated_and_surfaced_in_config_show() {
    // `[network] http2` names the hosts the proxy speaks HTTP/2 to (for gRPC). It is a
    // security-relevant network sub-field, so it rides the whole-`[network]` trust gate; it must be
    // dropped for an untrusted project and *visible* (never a silent transport switch) once trusted.
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"{POST} grpc.example.com:9001\"]\n\
         http2 = [\"grpc.example.com:9001\"]\n",
    );

    // Untrusted: the whole `[network]` (http2 included) is dropped, so the host appears nowhere.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("http2"),
        "an untrusted project's network (http2 included) must be dropped:\n{stdout}"
    );

    // Trust it → the allowlist applies and the http2 host is surfaced in `config show`.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("http2 grpc.example.com:9001"),
        "a trusted http2 host must be visible in `config show`:\n{stdout}"
    );

    // A malformed http2 entry is dropped with a warning (fail-closed — that host keeps HTTP/1.1),
    // while the valid one is kept.
    let fx2 = Project::new("cfg");
    fx2.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"{POST} grpc.example.com:9001\"]\n\
         http2 = [\"grpc.example.com:9001\", \"grpc.example.com:99999\"]\n",
    );
    assert!(fx2.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx2.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("http2 grpc.example.com:9001"),
        "the valid http2 host must be kept:\n{stdout}"
    );
    assert!(
        stderr.contains("http2") && stderr.contains("99999"),
        "a malformed http2 entry (port out of range) must be warned:\n{stderr}"
    );
}

#[test]
fn network_transport_settings_are_trusted_gated_and_surfaced_in_config_show() {
    // `[network] pool` and `dns_cache_ttl` change how the proxy reaches upstream — connection reuse
    // and how long a resolved address stands — so both ride the whole-`[network]` trust gate, and
    // both must be *visible* once trusted. The rendering rule is asymmetric on purpose: reuse is the
    // default, so only its absence is printed, while a DNS cache is not, so any setting prints.
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\
         pool = false\ndns_cache_ttl = 30\n",
    );

    // Untrusted: the whole `[network]` is dropped, so neither transport line is reachable.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("connection reuse") && !stdout.contains("dns cache"),
        "an untrusted project's network transport settings must be dropped:\n{stdout}"
    );

    // Trust it → both settings apply and both are surfaced.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("connection reuse: off"),
        "a trusted `pool = false` must be visible in `config show`:\n{stdout}"
    );
    assert!(
        stdout.contains("dns cache: 30s"),
        "a trusted `dns_cache_ttl` must be visible in `config show`:\n{stdout}"
    );

    // The default posture prints nothing: reuse is on, so there is no exception to report, and an
    // unset cache has no line either. This is what keeps the two lines meaningful.
    let fx2 = Project::new("cfg");
    fx2.write_project("[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n");
    assert!(fx2.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx2.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("api.example.com"),
        "the trusted allowlist must render (else the assertions below prove nothing):\n{stdout}"
    );
    assert!(
        !stdout.contains("connection reuse") && !stdout.contains("dns cache"),
        "the default transport posture must print no line:\n{stdout}"
    );

    // `dns_cache_ttl = 0` is a *setting*, not an absence: it must say the cache is off rather than
    // fall silent like an unset field.
    let fx3 = Project::new("cfg");
    fx3.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\ndns_cache_ttl = 0\n",
    );
    assert!(fx3.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx3.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dns cache: off"),
        "`dns_cache_ttl = 0` must render as an explicit off:\n{stdout}"
    );

    // `--details` reports the effective posture rather than only the exceptions, so a reader who
    // does not already know the product defaults still learns what this launch gets. `fx2` is the
    // default-posture project, which prints neither line in the baseline view above.
    let out = fx2.run_ok(&["config", "show", "--details"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("connection reuse: on"),
        "--details must name the reuse default:\n{stdout}"
    );
    assert!(
        stdout.contains("dns cache: 60s (built-in default;"),
        "--details must name the built-in resolver cache, marked as built-in:\n{stdout}"
    );
}

#[test]
fn a_bind_that_nests_with_a_structural_mount_is_warned_but_kept() {
    // A trusted bind of `/usr/share` is an ancestor of the cage's own `/usr/share/zoneinfo`, so the
    // cage layers its own files over part of it — the bind will not behave as a naive reading
    // suggests. The bind is still honored (trusted field, not dropped), but the overlap is
    // surfaced. Not `/etc`: it holds `/etc/localtime`, a link the sandbox creates, which a bind
    // cannot make room for, so a bind of `/etc` is dropped rather than kept with a warning.
    //
    // The bind is a host path, and a missing one is dropped like any other, so a host without it
    // cannot run this test.
    let Ok(canon) = Path::new("/usr/share").canonicalize() else {
        skip_incapable!(
            "skipping a_bind_that_nests_with_a_structural_mount_is_warned_but_kept: no /usr/share here"
        );
        return;
    };
    let fx = Project::new("cfg");
    fx.write_project("binds = [\"/usr/share\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // The bind is kept (the warning does not drop it).
    assert!(
        stdout.contains(&*canon.to_string_lossy()),
        "the trusted bind must still be honored:\n{stdout}"
    );
    // ...and the structural-mount overlap is flagged.
    assert!(
        stderr.contains("sandbox's own mount"),
        "a bind nesting with a structural mount must be warned:\n{stderr}"
    );
}

#[test]
fn a_read_write_bind_is_honored_and_marked() {
    // A trusted `mode = "rw"` bind resolves read-write, and `sbx config show` marks it `(rw)` so a
    // writable host hole is visible; `--json` carries `writable: true`.
    let fx = Project::new("cfg");
    let rw = fx.bind_target("writable");
    fx.write_project(&format!(
        "binds = [{{ path = {}, mode = \"rw\" }}]\n",
        common::toml_str(&rw)
    ));
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let canon = rw.canonicalize().unwrap();
    assert!(
        stdout.contains(&format!("{} (rw)", canon.to_string_lossy())),
        "a writable bind must be marked (rw):\n{stdout}"
    );

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    assert_eq!(doc["binds"][0]["writable"], true);
}

#[test]
fn a_bind_path_expands_a_leading_home_variable() {
    // A `binds` source may start with `~`/`$HOME`/`$XDG_RUNTIME_DIR`, expanded from the launching
    // user's environment, so a portable global config need not hard-code an absolute home path. An
    // unrecognized `$VAR` at the head is refused (no arbitrary interpolation into a mount source).
    // Driven through the built binary with a controlled child `HOME`, so the assertion is
    // deterministic and free of any process-global environment race.
    let fx = Project::new("cfg");
    let home = TmpDir::new("cfg");
    std::fs::create_dir_all(home.path().join("sub")).unwrap();
    std::fs::create_dir_all(home.path().join("other")).unwrap();
    // Global config (trusted by location): `~` and `$HOME` expand and are honored; the unsupported
    // `$NOPE` is dropped.
    fx.write_global(
        "binds = [{ path = \"~/sub\", mode = \"rw\" }, { path = \"$HOME/other\" }, \
         { path = \"$NOPE/x\" }]\n",
    );

    let doc = common::json_of(&common::output_ok(
        fx.cmd(&["config", "show", "--json"])
            .env("HOME", home.path()),
    ));
    let binds = doc["binds"].as_array().expect("binds array");

    let home_canon = home.path().canonicalize().unwrap();
    let sub = home_canon.join("sub");
    let other = home_canon.join("other");
    // `~/sub` expanded to the child's home and stayed read-write.
    assert!(
        binds
            .iter()
            .any(|b| b["path"] == sub.to_string_lossy().as_ref() && b["writable"] == true),
        "`~/sub` must expand to the home and stay read-write: {binds:?}"
    );
    // `$HOME/other` expanded too (read-only, the default mode).
    assert!(
        binds
            .iter()
            .any(|b| b["path"] == other.to_string_lossy().as_ref() && b["writable"] == false),
        "`$HOME/other` must expand to the home: {binds:?}"
    );
    // The unsupported variable was dropped, never mounted as a literal `$NOPE` directory, and the
    // drop is surfaced by name (in `--json` the warnings ride the document, not stderr).
    assert!(
        binds
            .iter()
            .all(|b| !b["path"].as_str().unwrap_or_default().contains("$NOPE")),
        "an unsupported variable must be dropped, never mounted literally: {binds:?}"
    );
    let warnings = doc["warnings"].as_array().expect("warnings array");
    assert!(
        warnings.iter().any(|w| w
            .as_str()
            .unwrap_or_default()
            .contains("unsupported variable")),
        "the dropped bind must be surfaced by name: {warnings:?}"
    );
}

#[test]
fn app_export_preserves_a_tilde_bind_verbatim_for_portability() {
    // Expansion is a *load-time* convenience; `sbx app export` must emit the raw `~` form, not the
    // author's expanded home path — otherwise a shared profile would hard-code one machine's home
    // and lose portability, the reason `~` exists. Correct by construction (export serializes the
    // untouched raw declaration), locked here against a future "canonicalize everything" refactor.
    let fx = Project::new("cfg");
    fx.write_project("[app.demo]\ncmd = \"sh\"\nbinds = [{ path = \"~/sub\", mode = \"rw\" }]\n");
    let out = fx
        .cmd(&["app", "export", "demo"])
        .env("HOME", "/home/someone")
        .output()
        .expect("spawn sbx");
    assert!(
        out.status.success(),
        "export must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let profile = String::from_utf8_lossy(&out.stdout);
    assert!(
        profile.contains("\"~/sub\""),
        "export must keep the raw `~` form:\n{profile}"
    );
    assert!(
        !profile.contains("/home/someone"),
        "export must not hard-code the author's expanded home:\n{profile}"
    );
}

#[test]
fn a_bind_declared_in_both_layers_is_deduplicated_and_the_project_mode_wins() {
    // The same path bound by the global layer (read-only) and the trusted project (read-write)
    // must resolve to ONE bind, read-write — the launch would otherwise mount the dest twice and
    // `sbx config` would double-list it while the cage silently got the project's mode. Last
    // declaration (project) wins, matching how the launch's later mount wins.
    let fx = Project::new("cfg");
    let shared = fx.bind_target("shared");
    let canon = shared.canonicalize().unwrap();
    fx.write_global(&format!("binds = [{}]\n", common::toml_str(&shared)));
    fx.write_project(&format!(
        "binds = [{{ path = {}, mode = \"rw\" }}]\n",
        common::toml_str(&shared)
    ));
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    let binds = doc["binds"].as_array().expect("binds array");
    assert_eq!(
        binds.len(),
        1,
        "the duplicated path must collapse to one: {binds:?}"
    );
    assert_eq!(binds[0]["path"], canon.to_string_lossy().as_ref());
    assert_eq!(
        binds[0]["writable"], true,
        "the project's read-write mode must win over the global read-only"
    );
}

#[test]
fn a_read_write_bind_over_sbx_own_config_dir_is_forced_read_only() {
    // The global config directory (`<config>/sbx`) is one of sbx's control-plane roots — a
    // read-write bind over it would let in-cage untrusted code rewrite the trusted-by-location
    // global config for a future launch. Even from a trusted project the bind is forced read-only,
    // with a warning naming sbx's control plane. The dir exists because the global config does.
    let fx = Project::new("cfg");
    fx.write_global("[env]\nGLOBALVAR = \"g\"\n");
    let sbx_config_dir = fx.config_home.path().join("sbx");
    fx.write_project(&format!(
        "binds = [{{ path = {}, mode = \"rw\" }}]\n",
        common::toml_str(&sbx_config_dir)
    ));
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("control plane"),
        "a rw bind over sbx's control plane must warn:\n{stderr}"
    );

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    let binds = doc["binds"].as_array().expect("binds array");
    assert_eq!(
        binds.len(),
        1,
        "the bind is kept (downgraded, not dropped): {binds:?}"
    );
    assert_eq!(
        binds[0]["writable"], false,
        "a rw bind over sbx's control plane must be forced read-only"
    );
}

#[test]
fn the_network_posture_is_a_trust_gated_security_field() {
    let fx = Project::new("cfg");
    fx.write_project("network = \"none\"\n");

    // Untrusted: the posture is dropped to the default (the `deny` allowlist), and the drop is
    // explained — an untrusted project may not cut (or reopen) the network.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("network: deny"),
        "an untrusted network posture must fall back to the default:\n{stdout}"
    );
    assert!(
        stderr.contains("network") && stderr.contains("untrusted"),
        "a dropped network posture must be explained:\n{stderr}"
    );

    // Trusted: the posture is honored — the cage would isolate the network.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("network: none"),
        "a trusted network posture must be honored:\n{stdout}"
    );
}

#[test]
fn the_network_allowlist_is_a_trust_gated_security_field() {
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"github.com\", \"*.nixos.org\", \"example.com/exact\"]\ndeny = [\"evil.nixos.org\"]\n",
    );

    // Untrusted: the allowlist is dropped to the default, with an explanation. The default is a
    // `deny` allowlist too, so the mode word alone proves nothing — what proves the rules were
    // dropped is that a host only this project named (`example.com`, absent from the built-in
    // self-equip set) does not appear in the resolved view.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("network: deny") && !stdout.contains("example.com"),
        "an untrusted allowlist must fall back to the ruleless default:\n{stdout}"
    );
    assert!(
        stderr.contains("network") && stderr.contains("untrusted"),
        "a dropped allowlist must be explained:\n{stderr}"
    );

    // Trusted: the allowlist is honored and its classified rules are shown.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    // `config show` renders the resolved posture, so a deny-by-default policy reads as `deny`.
    assert!(stdout.contains("network: deny"), "stdout:\n{stdout}");
    // each L7 host rule renders the implicit `https://`
    assert!(
        stdout.contains("allow https://github.com"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("allow https://*.nixos.org"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("allow https://example.com/exact"),
        "stdout:\n{stdout}"
    );
    // the deny carve-out is shown too (deny wins over allow)
    assert!(
        on_one_line(&stdout, &["deny ", "evil.nixos.org"]),
        "stdout:\n{stdout}"
    );
    // the built-in allow-set is shown (always allowed so self-equip works), so it
    // is never a silent allowance.
    assert!(
        stdout.contains("built-in") && stdout.contains("cache.nixos.org"),
        "the built-in allow-set must be shown:\n{stdout}"
    );
    // stats default on under a filtering posture.
    assert!(
        stdout.contains("stats: recording"),
        "the egress-stats toggle defaults on:\n{stdout}"
    );
}

#[test]
fn the_egress_stats_toggle_is_shown_and_trust_gated() {
    // A trusted project that turns its audit off reads `stats: off`.
    let fx = Project::new("cfg");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\nstats = false\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("stats: off"),
        "a trusted `stats = false` must read off:\n{stdout}"
    );

    // The gate: an untrusted project's `stats = false` is dropped with its whole `[network]` table,
    // so the global filtering posture's recording stays on — a project cannot disable the auditing
    // of its own egress.
    let fx = Project::new("cfg");
    fx.write_global("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\nstats = false\n");
    // deliberately NOT trusting the project
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("stats: recording"),
        "an untrusted `stats = false` must not disable recording:\n{stdout}"
    );
}

#[test]
fn the_redaction_floor_is_shown_and_trust_gated() {
    // A trusted project may move the floor its own credentials are watched from, and `config show`
    // reports it with the layer it came from.
    let fx = Project::new("cfg");
    fx.write_project("[redact]\nmin_len = 4\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("redact:") && stdout.contains("under 4 bytes"),
        "a trusted floor is shown with its length:\n{stdout}"
    );

    // The gate: an untrusted project's `[redact]` is dropped, so the built-in floor stands. Raising
    // it is how a project would stop sbx watching for the credentials sbx injects on its behalf,
    // and the drop is explained rather than silent.
    let fx = Project::new("cfg");
    fx.write_project("[redact]\nmin_len = 64\n");
    // deliberately NOT trusting the project
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("redact:"),
        "a dropped floor leaves the built-in one, which prints no line:\n{stdout}"
    );
    assert!(
        stderr.contains("[redact]") && stderr.contains("untrusted"),
        "and the drop is explained:\n{stderr}"
    );
}

#[test]
fn the_allow_mode_is_a_denylist_default_allow_with_deny_carve_outs() {
    let fx = Project::new("cfg");
    // Allow-by-default (a denylist) with one deny carve-out, in the table form.
    fx.write_project("[network]\nmode = \"allow\"\ndeny = [\"evil.example/secret\"]\n");

    // Security boundary: an UNTRUSTED project must not be able to *open* egress with allow mode —
    // it falls back to the default (the `deny` allowlist) with an explanation. Opening egress is
    // exactly the capability an untrusted project may not gain; `allow` is a filtering posture but
    // still a trust-gated security field, gated identically to `none`/`shared`/`deny`/`ask`.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("network: deny") && !stdout.contains("network: allow"),
        "an untrusted `allow` mode must fall back to the default, not open egress:\n{stdout}"
    );
    assert!(
        stderr.contains("network") && stderr.contains("untrusted"),
        "a dropped allow-mode posture must be explained:\n{stderr}"
    );

    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // `config show` names the mode and frames it as a denylist, not an allowlist.
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("network: allow"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("every public host is reachable except"),
        "allow mode must read as a denylist:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["deny ", "evil.example/secret"]),
        "the deny carve-out must be shown:\n{stdout}"
    );

    // `sbx test net`: an unlisted host is ALLOWED (the new default-allow behavior)...
    let out = fx.run_ok(&["test", "net", "https://anything.example/page"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ALLOWED") && stdout.contains("allow-by-default"),
        "an unlisted host must be allowed under allow mode:\n{stdout}"
    );
    // ...while the deny carve-out is still DENIED (deny wins, even under allow-by-default).
    let out = fx.run_ok(&["test", "net", "https://evil.example/secret"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("DENIED") && stdout.contains("evil.example/secret"),
        "the deny carve-out must still win under allow mode:\n{stdout}"
    );
}

#[test]
fn a_project_changed_since_it_was_trusted_stops_a_launch_until_it_is_re_approved() {
    // A project approved with `network = "none"` under a global `allow`, then changed: its security
    // fields are held back, and what would run in their place is the global's `allow`. `test net`
    // predicts the launch, so it stops with it, while `config show` still answers and says a launch
    // would stop. A covered mise file created after the approval, which the cage can do, changes
    // the project the same way. A re-approval lifts the stop; a project never approved has none.
    let fx = Project::new("cfg");
    fx.write_global("network = \"allow\"\n");
    let ask = || {
        let out = fx.run(&["test", "net", "https://example.test/x"]);
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let trust = || assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let stop = "changed since it was trusted, so its security fields are held back";

    fx.write_project("network = \"none\"\n");
    let (code, text) = ask();
    assert!(
        code == Some(0) && !text.contains(stop),
        "a project never approved is not stopped:\n{text}"
    );

    trust();
    let (code, text) = ask();
    assert!(
        code == Some(0) && text.contains("none (isolated)"),
        "the approved project runs as it wrote:\n{text}"
    );

    fx.write_project("network = \"none\"\n[env]\nFOO = \"1\"\n");
    let (code, text) = ask();
    assert!(
        code == Some(2) && text.contains(stop) && !text.contains("ALLOWED"),
        "an edit stops the launch rather than run it under the global's `allow`:\n{text}"
    );
    let show = fx.run(&["config", "show"]);
    assert!(
        show.status.success()
            && String::from_utf8_lossy(&show.stderr)
                .contains("a launch stops until it is re-approved"),
        "the view still answers, and says a launch would stop:\n{}",
        String::from_utf8_lossy(&show.stderr)
    );

    trust();
    let (code, text) = ask();
    assert!(
        code == Some(0) && text.contains("none (isolated)"),
        "a re-approval lifts the stop:\n{text}"
    );

    fx.write_mise("[tools]\nnode = \"22\"\n");
    let (code, text) = ask();
    assert!(
        code == Some(2) && text.contains(stop),
        "a covered mise file created after the approval stops it too:\n{text}"
    );
}

#[test]
fn an_approved_project_whose_covered_file_turns_unsafe_stops_a_launch() {
    // The cage can do more to a covered file than create it: it can make it one the safety gate
    // refuses, which leaves the trust nothing to hash. An approved project is then as changed as
    // one edited, and a launch stops; read as never approved, it would run under the global's
    // `allow`. Both a mise file created world-writable and a named sops file rewritten in place are
    // exercised, each against a project approved with `network = "none"`.
    use std::os::unix::fs::PermissionsExt;
    let stop = "changed since it was trusted, so its security fields are held back";
    let check = |fx: &Project, what: &str| {
        let out = fx.run(&["test", "net", "https://example.test/x"]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.code() == Some(2)
                && text.contains(stop)
                && text.contains(what)
                && !text.contains("ALLOWED"),
            "a covered file turned unsafe stops the launch and names the file:\n{text}"
        );
    };
    let world_writable = || std::fs::Permissions::from_mode(0o666);

    let fx = Project::new("cfg");
    fx.write_global("network = \"allow\"\n");
    fx.write_project("network = \"none\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let tool_versions = fx.proj.path().join(".tool-versions");
    std::fs::write(&tool_versions, "node 20\n").unwrap();
    std::fs::set_permissions(&tool_versions, world_writable()).unwrap();
    check(&fx, ".tool-versions");

    let fx = Project::new("cfg");
    fx.write_global("network = \"allow\"\n");
    fx.write_project("network = \"none\"\n[env]\nTOK = \"sops://s.enc.yaml#k\"\n");
    let sops = fx.proj.path().join("s.enc.yaml");
    std::fs::write(&sops, "k: ENC[...]\n").unwrap();
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    std::fs::set_permissions(&sops, world_writable()).unwrap();
    check(&fx, "s.enc.yaml");
}

#[test]
fn editing_a_trusted_project_re_arms_the_gate() {
    let fx = Project::new("cfg");
    // A directory of the fixture: one the host lacks is listed neither trusted nor untrusted.
    let bound = fx.scratch().join("bound");
    std::fs::create_dir_all(&bound).unwrap();
    let bound = bound.canonicalize().unwrap();
    let (named, bound) = (common::toml_str(&bound), bound.display().to_string());
    fx.write_project(&format!("binds = [{named}]\n"));
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&bound),
        "a trusted config's binds apply:\n{stdout}"
    );

    // an edit changes the content hash; the binds must drop again until re-trusted
    fx.write_project(&format!("binds = [{named}, \"/opt/extra\"]\n"));
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains(&bound),
        "changed config binds must drop:\n{stdout}"
    );
    assert!(
        stderr.contains("changed since it was trusted"),
        "a changed config must say so:\n{stderr}"
    );
}

#[test]
fn a_malformed_project_config_is_ignored_not_fatal() {
    // The threat-model case: an attacker-controlled project ships garbage. It must
    // neither crash the command nor apply anything — just warn, naming the file.
    let fx = Project::new("cfg");
    fx.write_project("binds = = not toml\n");
    let out = fx.run(&["config", "show"]);
    assert!(
        out.status.success(),
        "a malformed config must not hard-fail"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("binds: (none)"),
        "nothing applied:\n{stdout}"
    );
    assert!(
        stderr.contains(".sbx.toml") && stderr.to_lowercase().contains("ignoring"),
        "the ignored file must be named:\n{stderr}"
    );
}

#[test]
fn a_config_that_fails_the_safety_gate_is_named_once_and_dropped() {
    use std::os::unix::fs::PermissionsExt as _;
    // The refusal a user is most likely to meet, and it prints the path a single time: the gate
    // names the file it failed on, so whoever renders that error must not prefix it again.
    let fx = Project::new("cfg");
    fx.write_project("network = \"shared\"\n");
    let path = fx.proj.path().join(".sbx.toml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "an unsafe config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to load config: world-writable"),
        "the refusal must say why:\n{stderr}"
    );
    let named = stderr.matches(&*path.display().to_string()).count();
    assert_eq!(named, 1, "the path must be named exactly once:\n{stderr}");
    assert!(
        !stdout.contains("shared"),
        "the layer must be dropped, not applied:\n{stdout}"
    );
}

#[test]
fn a_world_writable_project_config_is_skipped() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Project::new("cfg");
    fx.write_project("binds = [\"/etc/ssh\"]\n[env]\nPROJVAR = \"p\"\n");
    let cfg = fx.proj.path().join(".sbx.toml");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "an unsafe config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // the whole layer is skipped
    assert!(
        !stdout.contains("PROJVAR"),
        "unsafe layer must be skipped:\n{stdout}"
    );
    assert!(stdout.contains("binds: (none)"), "stdout:\n{stdout}");
    assert!(
        stderr.contains("world-writable"),
        "the refusal must explain why:\n{stderr}"
    );
}

#[test]
fn the_trust_gate_reaches_the_sandbox_through_a_real_launch() {
    // The end-to-end proof: a security bind is invisible inside the sandbox until
    // the project is trusted. Bind a host path that is neither structural nor under
    // `/tmp` (the sandbox's tmpfs would shadow a `/tmp` bind that is deliberately
    // emitted before it). Skip where the host cannot sandbox or the path is absent.
    if !Path::new("/etc/hostname").exists() {
        skip_incapable!("skipping launch gate test: /etc/hostname absent");
        return;
    }
    let fx = Project::new("cfg");
    probe_or_skip!("launch gate test", fx.run(&["run", "--", "true"]));

    fx.write_project("binds = [\"/etc/hostname\"]\n");
    let probe = "if [ -e /etc/hostname ]; then echo PRESENT; else echo ABSENT; fi";

    // Untrusted: the security bind must not reach the sandbox.
    let untrusted = common::output_ok(&mut fx.cmd(&["run", "--", "/bin/sh", "-c", probe]));
    assert!(
        String::from_utf8_lossy(&untrusted.stdout).contains("ABSENT"),
        "an untrusted bind must not reach the sandbox; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&untrusted.stdout),
        String::from_utf8_lossy(&untrusted.stderr)
    );

    // Trust it, and the same bind is now visible inside.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let trusted = common::output_ok(&mut fx.cmd(&["run", "--", "/bin/sh", "-c", probe]));
    assert!(
        String::from_utf8_lossy(&trusted.stdout).contains("PRESENT"),
        "a trusted bind must reach the sandbox; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&trusted.stdout),
        String::from_utf8_lossy(&trusted.stderr)
    );
}

#[test]
fn config_shows_packages_with_their_trust_verdict() {
    // `sbx config` reports declared tools and whether each would be provisioned,
    // without realising anything — so this needs no nix.
    let fx = Project::new("cfg");
    fx.write_project("[packages]\nnode = \"nix:nodejs_20\"\n");

    // Untrusted: shown, but marked withheld.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("node -> nix:nodejs_20"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("withheld"),
        "an untrusted package must be shown as withheld:\n{stdout}"
    );

    // Trusted: shown plainly, no longer withheld.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("node -> nix:nodejs_20"),
        "stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains("withheld"),
        "a trusted package must not be withheld:\n{stdout}"
    );
}

#[test]
fn a_trusted_project_package_lands_on_the_sandbox_path() {
    // End-to-end: a declared tool is provisioned into sbx's store and reachable on
    // PATH inside the sandbox — but only once the project is trusted. Uses `hello`
    // (tiny, in the signed cache). Skipped where the host cannot sandbox.
    let fx = Project::new("cfg");
    probe_or_skip!("package PATH test", fx.run(&["run", "--", "true"]));
    fx.write_project("[packages]\nhello = \"nix:hello\"\n");

    // Untrusted: the tool is withheld, so it is not on PATH.
    let probe = "command -v hello >/dev/null 2>&1 && echo PRESENT || echo ABSENT";
    let untrusted = common::output_ok(&mut fx.cmd(&["run", "--", "/bin/sh", "-c", probe]));
    assert!(
        String::from_utf8_lossy(&untrusted.stdout).contains("ABSENT"),
        "an untrusted project's tool must not reach PATH; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&untrusted.stdout),
        String::from_utf8_lossy(&untrusted.stderr)
    );

    // Trust it, and the tool is provisioned and runs.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let trusted = common::output_ok(&mut fx.cmd(&["run", "--", "hello"]));
    assert!(
        String::from_utf8_lossy(&trusted.stdout).contains("Hello, world!"),
        "a trusted tool must run inside the sandbox; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&trusted.stdout),
        String::from_utf8_lossy(&trusted.stderr)
    );
}

#[test]
fn a_trusted_package_that_cannot_be_realised_fails_the_launch_naming_it() {
    // A declared tool is a stated requirement: an *admitted* one that cannot be
    // realised (a non-existent attribute, or — same path — a lib-only output with no
    // `bin/`) is a hard failure that names the tool, never a silent drop. Skipped
    // where the host cannot sandbox.
    let fx = Project::new("cfg");
    probe_or_skip!("unrealisable-package test", fx.run(&["run", "--", "true"]));
    // a well-formed attribute (so it passes validation and reaches nix) that no real
    // package provides
    fx.write_project("[packages]\nbogus = \"nix:sbx-no-such-attribute-xyz\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx
        .cmd(&["run", "--", "true"])
        .output()
        .expect("spawn sbx run");
    assert!(
        !out.status.success(),
        "an unrealisable declared tool must fail the launch"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot provision package `bogus`"),
        "the failure must name the package; stderr:\n{stderr}"
    );
}

#[test]
fn config_shows_the_nixpkgs_source_and_gates_a_project_override() {
    // `sbx config` shows which nixpkgs source the tools resolve against, without
    // resolving a revision — so this needs no nix.
    let fx = Project::new("cfg");

    // default when nothing overrides it
    let out = fx.run_ok(&["config", "show"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("nixpkgs: nixos-unstable  (default)"),
        "stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // an untrusted project override is a security field: ignored (still default),
    // and not silently
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("nixpkgs: nixos-unstable  (default)"),
        "an untrusted override must not apply:\n{stdout}"
    );
    assert!(
        stderr.contains("nixpkgs"),
        "the dropped override must be explained:\n{stderr}"
    );

    // trusting the project applies the pin
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("nixpkgs: nixos-23.11  (project pin)"),
        "a trusted pin must apply:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn config_shows_the_locked_revision_once_resolved() {
    // Once a revision is locked, the source line shows it — routed through the same
    // channel decision a launch uses. Seeded directly here (`sbx config` never
    // resolves), so the check stays network-free.
    let fx = Project::new("cfg");
    let lock_dir = fx.data_home.path().join("sbx");
    std::fs::create_dir_all(&lock_dir).unwrap();
    let rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    std::fs::write(
        lock_dir.join("nixpkgs.lock"),
        format!("nixos-unstable\n{rev}\n"),
    )
    .unwrap();

    let out = fx.run_ok(&["config", "show"]);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("nixpkgs: nixos-unstable @ 9ae611a  (default)"),
        "config must show the locked revision:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn upgrade_in_a_trusted_pinned_project_rolls_the_per_project_lock() {
    // Context-awareness in one property: `sbx upgrade` rolls the lock the
    // current directory resolves against — a trusted pin's own per-project lock, not
    // the global one. A 40-hex revision pin resolves to itself, so this needs no nix
    // call (only nix on PATH, which `upgrade` gates on).
    let fx = Project::new("cfg");
    let rev = "205fd4226592cc83fd4c0885a3e4c9c400efabb5";
    fx.write_project(&format!("nixpkgs = \"{rev}\"\n"));
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let Some(out) = upgrade_of_a_revision(&fx) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("(project pin)"),
        "a pinned project's upgrade must report the project pin:\n{stdout}"
    );
    // the per-project lock holds the pinned revision; the global lock is untouched
    assert!(
        has_per_project_nixpkgs_lock(fx.data_home.path()),
        "a pinned upgrade must write a per-project lock"
    );
    assert!(
        !fx.data_home.path().join("sbx/nixpkgs.lock").exists(),
        "a pure project pin must not write the global lock"
    );
}

#[test]
fn upgrade_with_an_untrusted_pin_falls_back_to_the_global_lock() {
    // An untrusted project pin is a dropped security field, so `sbx upgrade` rolls the
    // global channel instead — and says why. A global revision override keeps this
    // network-free (it resolves to itself).
    let fx = Project::new("cfg");
    let global_rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    let project_rev = "205fd4226592cc83fd4c0885a3e4c9c400efabb5";
    fx.write_global(&format!("nixpkgs = \"{global_rev}\"\n"));
    fx.write_project(&format!("nixpkgs = \"{project_rev}\"\n")); // untrusted → dropped

    let Some(out) = upgrade_of_a_revision(&fx) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // the dropped pin is explained, and the upgrade rolled the global override
    assert!(
        stderr.contains("nixpkgs") && stderr.to_lowercase().contains("ignoring"),
        "a dropped pin must be explained:\n{stderr}"
    );
    assert!(
        stdout.contains("(global)") && stdout.contains("9ae611a"),
        "the upgrade must roll the global override, not the project pin:\n{stdout}"
    );
    // the global lock was written; no per-project lock was created
    assert!(
        fx.data_home.path().join("sbx/nixpkgs.lock").is_file(),
        "the global lock must be written"
    );
    assert!(
        !has_per_project_nixpkgs_lock(fx.data_home.path()),
        "an untrusted pin must not create a per-project lock"
    );
}

/// `sbx upgrade nix` where the channel is a revision, or nothing once the skip is announced on a
/// host that has no nix.
///
/// A revision resolves to itself, with no network, so a missing nix is all a host can withhold: any
/// other failure of the verb is one of the verb, and fails the test.
#[track_caller]
fn upgrade_of_a_revision(fx: &Project) -> Option<std::process::Output> {
    let out = fx.run(&["upgrade", "nix"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("nix not found") {
        skip_incapable!("skipping the upgrade of a revision: {stderr}");
        return None;
    }
    assert!(out.status.success(), "{stderr}");
    Some(out)
}

/// Whether a per-project nixpkgs lock was recorded anywhere under the data dir's
/// `projects/` tree.
///
/// Absent is a `NotFound` or a `NotADirectory`, and nothing else: an error reading the tree fails
/// the test, at the line that asked, rather than answering `false` to a question nobody looked at.
#[track_caller]
fn has_per_project_nixpkgs_lock(data_home: &Path) -> bool {
    let projects = data_home.join("sbx/projects");
    for name in names_in(&projects) {
        let lock = projects.join(name).join("nixpkgs.lock");
        match std::fs::metadata(&lock) {
            Ok(meta) if meta.is_file() => return true,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => panic!("cannot read {}: {e}", lock.display()),
        }
    }
    false
}

/// The names in `dir`, or none when it does not exist.
///
/// Any other error reading it, or one of its entries, fails the test naming the directory, at the
/// line that asked. An absence check that took an unreadable directory for an empty one would pass
/// on a store it never read.
#[track_caller]
fn names_in(dir: &Path) -> Vec<std::ffi::OsString> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => panic!("cannot read {}: {e}", dir.display()),
    };
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(e) => panic!("cannot read an entry of {}: {e}", dir.display()),
        }
    }
    names
}

#[test]
fn a_trusted_pin_to_a_different_channel_runs_a_tool_from_that_channel() {
    // The regression guard for the base/tool divergence bug: a project pinned to a
    // *different* channel than the default must run its tool — which works only
    // because the whole sandbox (base userland included) resolves against the one
    // pinned channel, so the tool's glibc matches the base's. Pinning a real release
    // (`nixos-23.11`) makes the glibc genuinely differ from the default rolling
    // channel. Trust+pin first, so even the capability probe runs on the pinned base
    // (one base closure, not two). Skipped where the host cannot sandbox.
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n[packages]\nhello = \"nix:hello\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    probe_or_skip!("cross-channel pin test", fx.run(&["run", "--", "true"]));

    let out = common::output_ok(&mut fx.cmd(&["run", "--", "hello"]));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Hello, world!"),
        "a tool pinned to a different channel must run (base must share the pin); \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        has_per_project_nixpkgs_lock(fx.data_home.path()),
        "a trusted pin must record a per-project nixpkgs lock"
    );
}

#[test]
fn a_registered_resolver_plugin_scheme_is_honored_in_a_secret() {
    let fx = Project::new("cfg");
    fx.write_plugin(
        "pass",
        "type = \"resolver\"\nscheme = \"pass\"\nexec = \"resolve\"\n",
    );
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"api.github.com\"]\n\n\
         [secret.\"api.github.com\"]\nfrom = \"pass://github/token\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Authorization -> https://api.github.com"),
        "the secret must be shown:\n{stdout}"
    );
    // the source is the plugin scheme + locator — by reference, never a value
    assert!(
        stdout.contains("from pass github/token"),
        "the resolver plugin source must be shown:\n{stdout}"
    );
}

#[test]
fn an_unregistered_resolver_scheme_drops_the_secret_with_a_warning() {
    let fx = Project::new("cfg");
    // no plugin claims `vault`
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"api.github.com\"]\n\n\
         [secret.\"api.github.com\"]\nfrom = \"vault://secret/x\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "an unknown scheme must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("Authorization ->"),
        "a secret with an unknown scheme must be dropped:\n{stdout}"
    );
    assert!(
        stderr.contains("vault://") && stderr.contains("plugin"),
        "the dropped secret must be explained, naming the scheme:\n{stderr}"
    );
}

#[test]
fn plugins_list_shows_installed_plugins_builtins_and_drop_warnings() {
    let fx = Project::new("cfg");
    // a valid, runnable plugin
    fx.write_plugin(
        "pass",
        "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n\
         version=\"0.1.0\"\ndescription=\"read from the pass store\"\n",
    );
    fx.write_plugin_exec("pass", 0o755);
    // two plugins claiming one scheme (both dropped), and a malformed manifest (dropped)
    fx.write_plugin(
        "v1",
        "type=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
    );
    fx.write_plugin(
        "v2",
        "type=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
    );
    fx.write_plugin("broken", "not valid toml [[[\n");

    let out = fx.run(&["plugins", "list"]);
    assert!(out.status.success(), "plugins list must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // the built-in namespace and the surviving plugin are listed
    assert!(
        stdout.contains("built-in schemes") && stdout.contains("env, file, sops"),
        "the built-in namespace must be shown:\n{stdout}"
    );
    assert!(
        stdout.contains("pass://") && stdout.contains("v0.1.0"),
        "the installed plugin must be listed with its version:\n{stdout}"
    );
    assert!(
        stdout.contains("read from the pass store"),
        "the description must be shown:\n{stdout}"
    );
    // the ambiguous scheme dropped both, and the malformed manifest was dropped — explained
    let installed = stdout
        .split_once("installed resolver plugins:")
        .and_then(|(_, rest)| rest.split_once("scheme conflicts"))
        .map_or("", |(installed, _)| installed);
    assert!(
        installed.contains("pass://") && !installed.contains("vault://"),
        "an ambiguous scheme must resolve to nothing:\n{stdout}"
    );
    // the conflict is state of the installed set, so it is reported in the listing itself, naming
    // every plugin that has to go
    assert!(
        stdout.contains("scheme conflicts")
            && stdout.contains("vault://")
            && stdout.contains("claimed by 2 plugins")
            && stdout.contains("\n    v1")
            && stdout.contains("\n    v2"),
        "the conflict must be shown with its claimants:\n{stdout}"
    );
    assert!(
        stderr.contains("invalid plugin.toml"),
        "a malformed manifest must be explained on stderr:\n{stderr}"
    );
    let conflict = "scheme `vault` is claimed by more than one plugin";
    assert!(
        !stderr.contains(conflict),
        "the conflict is rendered on stdout — saying it twice is noise:\n{stderr}"
    );
    // A verb that renders no conflict of its own relays it there.
    let shown = fx.run_ok(&["config", "show"]);
    assert!(
        String::from_utf8_lossy(&shown.stderr).contains(conflict),
        "the verb that reads the configuration names the conflict:\n{}",
        String::from_utf8_lossy(&shown.stderr)
    );
}

#[test]
fn plugins_list_flags_a_non_runnable_executable() {
    let fx = Project::new("cfg");
    fx.write_plugin(
        "pass",
        "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
    );
    // a group-writable exec loads fine but the runner would refuse it — `list` surfaces the gap
    fx.write_plugin_exec("pass", 0o775);

    let out = fx.run(&["plugins", "list"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("pass://")
            && stdout.contains("not runnable")
            && stdout.contains("group or other"),
        "a non-runnable exec must be flagged:\n{stdout}"
    );
}

#[test]
fn plugins_info_reports_builtin_unknown_and_a_plugin() {
    let fx = Project::new("cfg");
    fx.write_plugin(
        "pass",
        "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\nversion=\"0.1.0\"\n\
         [sandbox]\nallow_paths=[\"/etc/passwd\"]\nallow_env=[\"GNUPGHOME\"]\nnetwork=false\n",
    );
    fx.write_plugin_exec("pass", 0o755);

    // a built-in scheme is reported as such, with success
    let builtin = fx.run(&["plugins", "info", "env"]);
    assert!(builtin.status.success());
    assert!(
        String::from_utf8_lossy(&builtin.stdout).contains("built-in resolver"),
        "info on a built-in must say so"
    );

    // an unknown scheme is a non-zero miss
    let unknown = fx.run(&["plugins", "info", "nope"]);
    assert!(
        !unknown.status.success(),
        "info on an unknown scheme must be non-zero"
    );
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("no installed resolver plugin"));

    // an installed plugin's manifest and grant are shown
    let info = fx.run(&["plugins", "info", "pass"]);
    assert!(info.status.success());
    let stdout = String::from_utf8_lossy(&info.stdout);
    assert!(
        stdout.contains("scheme:      pass://")
            && stdout.contains("version:     0.1.0")
            && stdout.contains("/etc/passwd")
            && stdout.contains("GNUPGHOME"),
        "the plugin's manifest and grant must be shown:\n{stdout}"
    );
    // Every other line of the grant is read-only, so the one that is not has to be legible even
    // when it is absent: "no" states it, rather than leaving the reader to notice a missing line.
    assert!(
        stdout.contains("state:       no"),
        "a plugin without writable state must say so:\n{stdout}"
    );
}

/// The writable-state grant is the one thing a resolver gets that outlives its run, so `info` names
/// it *and* where it lands — a reader auditing what a third-party plugin may keep should not have
/// to reconstruct the path from the layout.
#[test]
fn plugins_info_names_the_writable_state_grant_and_its_location() {
    let fx = Project::new("cfg");
    fx.write_plugin(
        "rotating",
        "type=\"resolver\"\nscheme=\"rotating\"\nexec=\"resolve\"\n\
         [sandbox]\nnetwork=true\nstate=true\n",
    );
    fx.write_plugin_exec("rotating", 0o755);

    let info = fx.run(&["plugins", "info", "rotating"]);
    assert!(info.status.success());
    let stdout = String::from_utf8_lossy(&info.stdout);
    assert!(
        stdout.contains("state:       yes"),
        "the grant must be named:\n{stdout}"
    );
    assert!(
        stdout.contains("plugin-state/rotating"),
        "and so must the directory it lands in:\n{stdout}"
    );
}

#[test]
fn plugins_info_explains_a_dropped_conflicting_scheme() {
    // `info <scheme>` is the command a user runs to learn why their plugin is not picked up. When
    // two plugins claim one scheme, both are dropped — so the registry has no entry for it, and the
    // answer is the conflict itself (with the plugins to remove), not a bare "no plugin claims it".
    let fx = Project::new("cfg");
    fx.write_plugin(
        "v1",
        "type=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
    );
    fx.write_plugin(
        "v2",
        "type=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
    );
    // an unrelated conflict must not be dragged into an answer about `vault`
    fx.write_plugin("k1", "type=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n");
    fx.write_plugin("k2", "type=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n");

    let out = fx.run(&["plugins", "info", "vault"]);
    assert!(
        !out.status.success(),
        "info on a dropped scheme must be non-zero"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("vault://")
            && stdout.contains("\n    v1")
            && stdout.contains("\n    v2")
            && stdout.contains("sbx plugins rm"),
        "the conflict and the way out must be shown:\n{stdout}"
    );
    assert!(
        !stdout.contains("kp://"),
        "only the scheme that was asked about:\n{stdout}"
    );
    assert!(
        stderr.contains("claimed by 2 installed plugins") && stderr.contains("vault"),
        "the failure must name the conflict, not a bare miss:\n{stderr}"
    );
}

#[test]
fn plugins_install_then_list_then_remove_through_the_binary() {
    let fx = Project::new("cfg");

    // Nothing installed and no store configured — both stated rather than left blank, so the
    // `(none)` this test ends on is a transition and not a binary that always says it.
    let out = fx.run(&["plugins", "list"]);
    assert!(out.status.success(), "list must succeed");
    assert!(String::from_utf8_lossy(&out.stdout).contains("installed resolver plugins: (none)"));
    let out = fx.run_ok(&["plugins", "store", "list"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("configured plugin stores: (none)"));

    // a source plugin whose manifest name differs from its directory name
    let source = fx.source_plugin(
        "checkout",
        "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n\
         version=\"0.1.0\"\ndescription=\"read from the pass store\"\n",
        0o755,
    );

    // install: places it under its manifest name, and names the `rm` token in the report
    let out = fx.run_with_path(&["plugins", "install"], &source, &[]);
    assert!(out.status.success(), "install must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("installed 'pass'") && stdout.contains("sbx plugins rm pass"),
        "the install report must name the plugin and the rm token:\n{stdout}"
    );

    // list now surfaces it (teeth: zero drop warnings on stderr) with the removal hint
    let out = fx.run(&["plugins", "list"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("pass://") && stdout.contains("read from the pass store"),
        "the installed plugin must be listed:\n{stdout}"
    );
    // Where it came from, too: an installed plugin is byte-identical whatever its source, so the
    // recorded provenance is the only thing that can tell a reader which directory to go edit.
    assert!(
        stdout.contains(&format!("from: local directory {}", source.display())),
        "the listing must name the directory it was installed from:\n{stdout}"
    );
    assert!(
        stdout.contains("remove one with: sbx plugins rm <name>"),
        "list must surface the rm token:\n{stdout}"
    );
    assert!(
        !stderr.contains("warning"),
        "a cleanly installed plugin must load without warnings:\n{stderr}"
    );

    // rm removes it, and list falls back to none
    let out = fx.run(&["plugins", "rm", "pass"]);
    assert!(out.status.success(), "rm must succeed");
    assert!(String::from_utf8_lossy(&out.stdout).contains("removed 'pass'"));

    let out = fx.run_ok(&["plugins", "list"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("installed resolver plugins: (none)"),
        "the plugin must be gone after rm"
    );
}

#[test]
fn plugins_install_refuses_a_colliding_scheme_through_the_binary() {
    let fx = Project::new("cfg");
    let alpha = fx.source_plugin(
        "alpha-src",
        "name=\"alpha\"\ntype=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
        0o755,
    );
    assert!(
        fx.run_with_path(&["plugins", "install"], &alpha, &[])
            .status
            .success(),
        "the first install must succeed"
    );

    // a different plugin claiming the same scheme: installing it would make the registry drop both,
    // so it is refused up front, naming the conflict and the rm token
    let beta = fx.source_plugin(
        "beta-src",
        "name=\"beta\"\ntype=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
        0o755,
    );
    let out = fx.run_with_path(&["plugins", "install"], &beta, &[]);
    assert!(!out.status.success(), "a colliding install must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("already claimed by the installed plugin `alpha`"),
        "the collision must be explained:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // teeth: the original still resolves, and `beta` was never placed
    let info = fx.run(&["plugins", "info", "vault"]);
    assert!(info.status.success(), "the original must still resolve");
    assert!(String::from_utf8_lossy(&info.stdout).contains("resolver plugin: alpha"));
}

#[test]
fn plugins_install_refuses_a_path_that_is_not_a_plugin() {
    let fx = Project::new("cfg");
    let out = fx.run(&["plugins", "install", "nope"]);
    assert!(
        !out.status.success(),
        "a path that is not a plugin must fail"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nope"),
        "the refusal must name it:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The producing side feeds the consuming side through a *real* git clone: `sbx plugins store
/// publish` signs a plugin tree, the operator commits exactly that tree, and `store add`/`store
/// install` fetch it via `file://`. This is the only proof the signed format survives a clone —
/// the catalogue bytes the signature is over, the per-plugin content digest, and the executable
/// bit all have to come back byte-identical, or `add` (signature) and `install` (content hash)
/// refuse. Skips, never fails, when git is absent.
#[test]
fn publish_then_add_and_install_through_a_real_clone() {
    if !common::git_works() {
        skip_incapable!("skipping publish e2e: git is not available");
        return;
    }
    let fx = Project::new("cfg");

    // A store source repository with one resolver plugin (scheme distinct from its name, so the
    // install-time reconciliation is exercised, not bypassed).
    let repo = fx.scratch().join("store");
    let plugin = repo.join("plugins/pass");
    std::fs::create_dir_all(&plugin).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        "name = \"pass\"\ntype = \"resolver\"\nscheme = \"secret-store\"\nexec = \"resolve\"\n\
         version = \"0.1.0\"\ndescription = \"a test resolver\"\n",
    )
    .unwrap();
    let exec = plugin.join("resolve");
    std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Publish: sign the tree (generating the key on first use).
    let keyfile = fx.scratch().join("store.key");
    let publish = fx
        .cmd(&["plugins", "store", "publish"])
        .arg(&repo)
        .arg("--key")
        .arg(&keyfile)
        .output()
        .expect("spawn sbx");
    assert!(
        publish.status.success(),
        "publish failed:\n{}",
        String::from_utf8_lossy(&publish.stderr)
    );

    // Commit exactly the published tree — the operator's step.
    common::git_run(&repo, &["-c", "init.defaultBranch=main", "init", "-q"]);
    common::git_run(&repo, &["add", "-A"]);
    common::git_run(&repo, &["commit", "-q", "-m", "store"]);
    let url = common::file_url(&repo);

    // Add via a real clone: trust-on-first-use reads the shipped `pubkey` and verifies the cloned
    // catalogue against it (so a clone that mangled the signed bytes would be refused here).
    let add = fx
        .cmd(&["plugins", "store", "add", "--name", "acme", "--url"])
        .arg(&url)
        .arg("--trust")
        .output()
        .expect("spawn sbx");
    assert!(
        add.status.success(),
        "add failed:\n{}",
        String::from_utf8_lossy(&add.stderr)
    );

    // Install: the cloned plugin subdirectory must reproduce the catalogue's content digest.
    let install = fx.run(&["plugins", "store", "install", "acme", "pass"]);
    assert!(
        install.status.success(),
        "install failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );

    // The plugin is now installed and claims its scheme.
    let list = fx.run_ok(&["plugins", "list"]);
    let stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        stdout.contains("secret-store"),
        "the installed plugin must appear in `plugins list`:\n{stdout}"
    );
}

#[test]
fn an_app_overlay_shows_in_config_and_its_security_fields_gate_by_trust() {
    let fx = Project::new("cfg");
    let bind = fx.bind_target("appdir");
    fx.write_project(&format!(
        "[app.probe]\n\
         cmd = [\"id\"]\n\
         binds = [{bind}]\n\
         [app.probe.packages]\n\
         tool = \"nix:ripgrep\"\n\
         [app.review]\n\
         cmd = [\"id\"]\n\
         home_scope = \"project\"\n",
        bind = common::toml_str(&bind)
    ));

    // Untrusted: the app shows with its command, but its security fields read as the launch would
    // treat them — the bind is dropped with a note, and the package shows `(withheld)` (an
    // untrusted layer's `[packages]` is withheld at launch, so the view must not show it as plain).
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "config must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("apps:"), "apps section missing:\n{stdout}");
    assert!(
        stdout.contains("probe: id"),
        "app command missing:\n{stdout}"
    );
    // The home scope is shown: `probe` defaults to a global home, `review` opted into a
    // per-project one.
    assert!(
        stdout.contains("home: global"),
        "the default global home scope must show:\n{stdout}"
    );
    assert!(
        stdout.contains("home: per-project"),
        "an opted-in per-project home scope must show:\n{stdout}"
    );
    assert!(
        stdout.contains("packages: tool (withheld)"),
        "an untrusted app package must read as withheld (it is withheld at launch):\n{stdout}"
    );
    // Matched on the drop note's own wording rather than on the bare `note:` prefix. The app
    // block carries every note that app's resolution produced, so a prefix match is satisfied by
    // any of them: on a host whose home is the sandbox's own mount the nesting tripwire fires here
    // too, and the assertion below would then read a bind that was honoured as one that was
    // dropped. What this test is about is the drop, so it says `dropping`.
    assert!(
        stdout.to_lowercase().contains("dropping") && stdout.to_lowercase().contains("bind"),
        "an untrusted app's bind must be dropped with a note:\n{stdout}"
    );

    // Trusted: the bind is honored — no drop note remains — and the package is admitted, so it
    // shows plainly, no longer marked `(withheld)`.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("probe: id"),
        "app command missing:\n{stdout}"
    );
    assert!(
        !stdout.to_lowercase().contains("dropping"),
        "a trusted app must not drop its bind:\n{stdout}"
    );
    assert!(
        stdout.contains("packages: tool") && !stdout.contains("(withheld)"),
        "a trusted app package must show plainly, not withheld:\n{stdout}"
    );

    // `--details` expands the compact list to the full per-package line, surfacing the backend the
    // baseline `packages` section shows — the same line, just indented under the app.
    let out = fx.run_ok(&["config", "show", "--details"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("tool -> nix:ripgrep"),
        "--details must expand an app package to its full backend line:\n{stdout}"
    );
}

#[test]
fn an_imported_profile_is_a_trusted_by_location_app() {
    let fx = Project::new("cfg");
    // A profile dropped beside the global config is honored in full — its security `network`
    // field included — even with no project trust, exactly like a global `[app.<name>]`.
    fx.write_profile(
        "demo-app",
        "cmd = \"demo-app\"\n[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n",
    );
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("demo-app: demo-app"),
        "the imported profile must resolve as an app:\n{stdout}"
    );
    // The count is the profile's own rule: the project's line names its layer there instead.
    assert!(
        stdout.contains("network: deny (1 allow"),
        "a profile's security field must be honored (trusted by location):\n{stdout}"
    );
}

#[test]
fn an_app_allowlist_shows_counts_by_default_and_rules_under_details() {
    let fx = Project::new("cfg");
    // A profile (trusted by location) whose allowlist lives in the app overlay — the common case,
    // since the baseline carries no rules of its own. The compact view shows the rule counts;
    // `--details` expands the individual rules plus the always-allowed built-in set under the app.
    //
    // The baseline `network` section prints a built-in roster of its own, in both views, so an
    // assertion on the bare words "built-in" and "cache.nixos.org" is satisfied whether or not the
    // app's roster expanded at all. The app's is distinguished by its indentation, which is what
    // the assertions below anchor on.
    fx.write_profile(
        "demo-app",
        "cmd = \"demo-app\"\n[network]\nmode = \"deny\"\n\
         allow = [\"api.example.com\", \"github.com\"]\ndeny = [\"github.com/secret\"]\n",
    );

    // Default: the compact one-line count, both numbers present.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("network: deny (2 allow, 1 deny)"),
        "the default must show compact rule counts:\n{stdout}"
    );
    assert!(
        !stdout.contains("allow {GET,HEAD} https://api.example.com"),
        "the default must not expand the rules:\n{stdout}"
    );
    assert!(
        !stdout.contains("          allow {GET,HEAD} https://cache.nixos.org"),
        "nor the app's built-in roster — the baseline prints one of its own at a shallower \
         indent, which is why this names the app's:\n{stdout}"
    );

    // --details: the rules themselves, the deny carve-out, and the built-in set.
    let out = fx.run(&["config", "show", "--details"]);
    assert!(out.status.success(), "config show --details must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // the app's unscoped allow hosts are read-by-default ({GET,HEAD}) — the roster shows the
    // verbs the launch enforces, matching `config show --app` and `net rules --app`.
    assert!(
        stdout.contains("allow {GET,HEAD} https://api.example.com")
            && stdout.contains("allow {GET,HEAD} https://github.com"),
        "--details must list the allow rules with the app's read-by-default verbs:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["deny ", "github.com/secret"]),
        "--details must list the deny rule:\n{stdout}"
    );
    assert!(
        stdout.contains("          allow {GET,HEAD} https://cache.nixos.org"),
        "--details must surface the always-allowed built-in set under the app, at the app \
         roster's own indent:\n{stdout}"
    );
}

#[test]
fn config_show_app_shows_the_effective_config_with_inheritance() {
    let fx = Project::new("cfg");
    // A baseline `[limits]` (global, trusted by location) the app inherits, plus a profile (also
    // trusted by location) that sets its own command, network, and one limit. `config show --app`
    // then tells the inheritance story end-to-end, in three parts: a field the app set reads
    // `app:global`, one it left to a baseline layer that set it reads `inherited` at the
    // baseline's value, and one no layer set at all reads `default` — folded out of the default
    // view rather than presented as something a config carries.
    fx.write_global("[limits]\nmemory_high = \"70%\"\n");
    fx.write_profile(
        "demo",
        "cmd = \"demo-agent\"\n[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\
         [limits]\ntasks_max = 2048\n[env]\nDEMO_TOKEN = \"placeholder\"\n",
    );

    let out = fx.run(&["config", "show", "--app", "demo"]);
    assert!(out.status.success(), "config show --app must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The app set these — attributed to the app's global declaration.
    assert!(
        stdout.contains("cmd:     demo-agent  (app:global)"),
        "the command the app set must read app:global:\n{stdout}"
    );
    assert!(
        stdout.contains("network: deny  (app:global)"),
        "the network the app set must read app:global:\n{stdout}"
    );
    assert!(
        stdout.contains("TasksMax=2048 (app:global)"),
        "the task cap the app set must read app:global:\n{stdout}"
    );
    // The app left this one alone and the baseline set it — `inherited`, at the baseline's value.
    // This is the headline the per-app view exists for.
    assert!(
        stdout.contains("MemoryHigh=70% (inherited)"),
        "the throttle the app left to the baseline must read inherited at the baseline's value:\n{stdout}"
    );
    // The GUI is a different case, and renders another way: nobody set it, at either layer. It
    // reads `default` (not `inherited` — no config carries it) and is folded out of the default
    // view, named on the summary line instead.
    assert!(
        !stdout.contains("gui:"),
        "a posture nobody configured must not crowd the default view:\n{stdout}"
    );
    assert!(
        stdout.contains(
            "at their default: proc, notify, gui, gpu, allow_insecure_http, audio, dbus, forward"
        ) && stdout.contains("— see --details"),
        "the fold must name what it hid and the flag that shows it:\n{stdout}"
    );
    let detailed = String::from_utf8_lossy(
        &fx.run_ok(&["config", "show", "--app", "demo", "--details"])
            .stdout,
    )
    .to_string();
    assert!(
        detailed.contains("gui:     none  (default)"),
        "--details must bring it back, tagged for what it is:\n{detailed}"
    );
    assert!(
        stdout.contains("env:     DEMO_TOKEN"),
        "the overlay's own env is named, not counted — `1 own` is true of half the catalogue:\n{stdout}"
    );

    // An unknown app fails and names the declared ones.
    let out = fx.run(&["config", "show", "--app", "nope"]);
    assert!(!out.status.success(), "an unknown app must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no app named") && stderr.contains("demo"),
        "the error must name the unknown app and list the declared ones:\n{stderr}"
    );

    // `--json` emits the machine-readable model, carrying the per-field provenance.
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "demo", "--json"]));
    assert_eq!(doc["name"], "demo");
    assert_eq!(
        doc["cmd_origin"], "Global",
        "the JSON carries the command's provenance"
    );
    assert_eq!(
        doc["gui_origin"], "Default",
        "a field no layer set is `Default`, not `Inherited` — the JSON carries the same three-way \
         answer the text view does"
    );
    // The channel travels as a nested object, not a flat scalar like the provenance tags above, so
    // its shape is pinned field by field: a consumer reads `nixpkgs.source`, and a flattening that
    // kept the value but lost the origin would still answer `contains("nixos")`. The origin is the
    // half that says whether the directory or the global config decided this.
    assert_eq!(
        doc["nixpkgs"]["source"], "nixos-unstable",
        "the JSON must carry the channel the app resolves against:\n{doc}"
    );
    assert_eq!(
        doc["nixpkgs"]["origin"], "default",
        "and its origin, which is what distinguishes a pin from the global channel:\n{doc}"
    );
}

#[test]
fn an_apps_channel_is_the_working_directorys_channel_and_the_view_names_it() {
    // A global app's nixpkgs channel is not a property of the app: the launch reads it from the
    // current directory (`sandbox::app` builds its cage through `effective_lock_target(&cwd, …)`),
    // so the same app resolves against a project's trusted pin when run from that project and
    // against the global channel when run from anywhere else. The app view is where someone asks
    // what an app will run with, so it has to say which of the two it got.
    let fx = Project::new("cfg");
    fx.write_profile("demo", "cmd = \"demo-agent\"\n");
    fx.write_project("nixpkgs = \"nixos-24.11\"\n");
    assert!(
        fx.run(&["trust", "--yes", ".sbx.toml"]).status.success(),
        "a pin is trust-gated, so the project must be vouched for first"
    );

    let inside = String::from_utf8_lossy(&fx.run_ok(&["config", "show", "--app", "demo"]).stdout)
        .into_owned();
    assert!(
        inside.contains("nixpkgs: nixos-24.11") && inside.contains("(project pin)"),
        "from the pinned project the app view must report the pin, origin included:\n{inside}"
    );

    // The same app, same profile, same homes — only the directory differs.
    let elsewhere = TmpDir::new("cfg");
    let outside = String::from_utf8_lossy(
        &common::output_ok(&mut fx.cmd_in(elsewhere.path(), &["config", "show", "--app", "demo"]))
            .stdout,
    )
    .into_owned();
    assert!(
        outside.contains("(default)"),
        "outside the project the same app must report the global channel:\n{outside}"
    );
    // The discriminating half: the pin must be *gone*, not merely joined by a second line. Asserting
    // only the presence of `(default)` would pass on a view that printed both.
    assert!(
        !outside.contains("nixos-24.11"),
        "the project's pin must not follow the app out of the project:\n{outside}"
    );

    // The machine view carries the same answer, asserted here rather than beside the other `--json`
    // checks: those run without a pin, where the directory's channel and any directory-independent
    // one coincide, so they can only pin the document's *shape*. Only a fixture that carries a pin
    // can tell a channel read from the working directory from one read anywhere else.
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "demo", "--json"]));
    assert_eq!(doc["nixpkgs"]["source"], "nixos-24.11");
    assert_eq!(doc["nixpkgs"]["origin"], "project pin");
    // A one-shot override wins over the pin and is named as one, for the project and for the app.
    for args in [
        &["config", "show", "--json"][..],
        &["config", "show", "--app", "demo", "--json"],
    ] {
        let mut show = fx.cmd(args);
        show.env("SBX_NIXPKGS", "nixos-23.11");
        let doc = common::json_of(&common::output_ok(&mut show));
        assert_eq!(doc["nixpkgs"]["source"], "nixos-23.11", "{args:?}");
        assert_eq!(doc["nixpkgs"]["origin"], "override", "{args:?}");
    }
    let doc = common::json_of(&common::output_ok(&mut fx.cmd_in(
        elsewhere.path(),
        &["config", "show", "--app", "demo", "--json"],
    )));
    assert_eq!(doc["nixpkgs"]["origin"], "default");
    assert_ne!(doc["nixpkgs"]["source"], "nixos-24.11");
}

#[test]
fn a_mode_less_app_network_inherits_the_baseline_mode() {
    let fx = Project::new("cfg");
    // The headline scenario: the global config sets `ask`; a profile (trusted by location) lists
    // its own hosts but omits `mode`, so it inherits `ask` while keeping its own allow-list — the
    // whole point of making `mode` optional. (If it did not inherit, it would fall back to `deny`.)
    fx.write_global("network = \"ask\"\n");
    fx.write_profile(
        "demo",
        "cmd = \"demo-agent\"\n[network]\nallow = [\"api.example.com\"]\n",
    );

    let out = fx.run(&["config", "show", "--app", "demo"]);
    assert!(
        out.status.success(),
        "config show --app must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("network: ask"),
        "a mode-less app must inherit the baseline's `ask`, not fall back to `deny`:\n{stdout}"
    );
    assert!(
        stdout.contains("allow {GET,HEAD} https://api.example.com"),
        "the app keeps its own allow-list, and the rule itself is what the default view shows \
         (a count would send the reader to a second command to learn what it reaches):\n{stdout}"
    );

    // `--details` adds what the default view leaves out: the always-allowed built-in set, which is
    // the same for every app and decides nothing about this one.
    let out = fx.run_ok(&["config", "show", "--app", "demo", "--details"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("built-in (always allowed"),
        "--details must surface the built-in set the default view keeps out:\n{stdout}"
    );
}

#[test]
fn config_show_app_with_a_narrowed_network_drops_the_inherited_secret() {
    let fx = Project::new("cfg");
    // A baseline credential (global, trusted by location) under a network allowlist, and two apps:
    // `wide` inherits the allowlist (so the launch injects the secret), `narrow` cuts the network
    // to none (so the launch injects nothing). The per-app view must match the launch — it must not
    // report a credential `sbx app narrow` would silently drop.
    fx.write_global(
        "[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\
         [secret.\"api.example.com\"]\nfrom = \"env://DEMO_TOKEN\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    );
    // The two apps live as imported profiles (a global app is a profile file, never an inline
    // `[app.<name>]` in `sbx.toml`): `wide` inherits the baseline allowlist, `narrow` cuts to none.
    fx.write_profile("wide", "cmd = \"agent\"\n");
    fx.write_profile("narrow", "cmd = \"agent\"\nnetwork = \"none\"\n");

    // `wide` keeps the network, so it inherits the baseline credential.
    let out = fx.run(&["config", "show", "--app", "wide"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("inherits 1 baseline"),
        "an app under the allowlist inherits the baseline credential:\n{stdout}"
    );

    // `narrow` cuts the network — the launch injects nothing, so the view reports zero credentials
    // (own and inherited) and carries the same drop note the launch would emit.
    let out = fx.run(&["config", "show", "--app", "narrow"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("secrets: (none)") && !stdout.contains("secrets: (none)  ·"),
        "a narrowed network drops the inherited credential in the view, and with nothing left to \
         inherit the tail is dropped too:\n{stdout}"
    );
    assert!(
        stdout.contains("ignoring 1 HTTP-header secret(s)"),
        "the view must carry the launch's drop note:\n{stdout}"
    );

    // The JSON model agrees: no credential survives.
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "narrow", "--json"]));
    assert_eq!(doc["secrets"].as_array().unwrap().len(), 0);
    assert_eq!(doc["secrets_inherited"], 0);
}

#[test]
fn config_show_compact_app_section_is_secret_posture_aware() {
    let fx = Project::new("cfg");
    // The compact `apps:` roster in the full `config show` must agree with the launch (and the
    // `--app` detail view): an app declaring its own credential injects it only under an allowlist.
    // `wired` keeps an allowlist (injects); `solo` declares the same credential but cuts the network
    // to none (the launch injects nothing), so the roster must not claim an injection for it.
    // The two apps live as imported profiles (a global app is a profile file): `wired` keeps an
    // allowlist with its own credential (injects); `solo` declares the same credential but cuts the
    // network to none (the launch injects nothing).
    fx.write_profile(
        "wired",
        "cmd = \"agent\"\n\
         [network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\
         [secret.\"api.example.com\"]\nfrom = \"env://DEMO_TOKEN\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    );
    fx.write_profile(
        "solo",
        "cmd = \"agent\"\nnetwork = \"none\"\n\
         [secret.\"api.example.com\"]\nfrom = \"env://DEMO_TOKEN\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    );

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The allowlist app injects: its compact roster shows the credential count.
    assert!(
        stdout.contains("secrets: 1 injected host-side"),
        "the allowlist app must show its injected credential:\n{stdout}"
    );
    // Exactly one app shows an injected-secrets line — `solo` (network none) must not, since the
    // launch injects nothing for it (the line is omitted, like an app with no credential).
    assert_eq!(
        stdout.matches("injected host-side").count(),
        1,
        "a narrowed-network app must not claim an injection in the compact roster:\n{stdout}"
    );
}

#[test]
fn config_show_single_source_views_restrict_to_one_layer() {
    let fx = Project::new("cfg");
    // An env var and a network posture in the global config; a different env var in the project,
    // approved so that it applies. Each single-source view shows what *that* layer contributes (over the defaults), so
    // its provenance tags read as that layer's own additions.
    fx.write_global(
        "[env]\nGLOBAL_VAR = \"g\"\n[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n",
    );
    fx.write_project("[env]\nPROJECT_VAR = \"p\"\n");
    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);

    // --global: the global's var (tagged global) and its network; the project's var is absent.
    let out = fx.run(&["config", "show", "--global"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("GLOBAL_VAR=g  (global)") && stdout.contains("network: deny  (global)"),
        "--global shows the global layer's contributions:\n{stdout}"
    );
    assert!(
        !stdout.contains("PROJECT_VAR"),
        "--global omits the project layer:\n{stdout}"
    );

    // --local: the project's var (tagged project); the network is the default (the project did not
    // set one), and the global's var is absent.
    let out = fx.run(&["config", "show", "--local"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("PROJECT_VAR=p  (project)") && stdout.contains("network: deny  (default)"),
        "--local shows the project's contributions over the defaults:\n{stdout}"
    );
    assert!(
        !stdout.contains("GLOBAL_VAR"),
        "--local omits the global layer:\n{stdout}"
    );

    // --default: neither var; the built-in default network.
    let out = fx.run(&["config", "show", "--default"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("GLOBAL_VAR") && !stdout.contains("PROJECT_VAR"),
        "--default shows neither config layer:\n{stdout}"
    );
    assert!(
        stdout.contains("network: deny  (default)"),
        "--default shows the built-in default network:\n{stdout}"
    );
}

#[test]
fn a_local_view_resolves_the_bundles_and_groups_a_project_names() {
    // `config show --local` reads no global config, but a project's `use` and `@<name>` name
    // entries of the bundle and egress-group libraries, which live in directories of their own. A
    // reference the launch resolves is resolved here too, with the rules it expands to, and one
    // that names nothing is still named.
    let fx = Project::new("cfg");
    fx.write_bundle("block", "deny = [\"tracker.example.com\"]\n");
    fx.write_group("ci", &["ci.example.com"]);
    let local = |project: &str| {
        fx.write_project(project);
        assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
        let out = fx.run(&["config", "show", "--local"]);
        assert!(out.status.success());
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let (stdout, stderr) =
        local("[network]\nmode = \"deny\"\nallow = [\"@ci\"]\n\n[app.demo]\nuse = [\"block\"]\n");
    assert!(
        stdout.contains("allow https://ci.example.com"),
        "the group the project names expands as it does at launch:\n{stdout}"
    );
    assert!(
        !stderr.contains("undefined group") && !stdout.contains("which is not declared"),
        "a bundle and a group that exist are not called undeclared:\n{stdout}\n{stderr}"
    );

    let (stdout, stderr) =
        local("[network]\nmode = \"deny\"\nallow = [\"@nope\"]\n\n[app.demo]\nuse = [\"nope\"]\n");
    assert!(
        stderr.contains("references undefined group `@nope`")
            && stdout.contains("uses bundle `nope`, which is not declared"),
        "a reference that names nothing is still named:\n{stdout}\n{stderr}"
    );
}

#[test]
fn config_show_rejects_conflicting_source_and_app_flags() {
    let fx = Project::new("cfg");
    // Two different source flags is a user error, not last-wins.
    let out = fx.run(&["config", "show", "--global", "--local"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "conflicting sources are a usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("conflicts"), "stderr:\n{stderr}");

    // A per-app view is inherently over the full baseline, so a single-source flag is rejected.
    let out = fx.run(&["config", "show", "--app", "demo", "--global"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "--app + a source flag is a usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not combine"), "stderr:\n{stderr}");
}

#[test]
fn config_app_flag_addresses_the_app_table_for_get_set_unset() {
    let fx = Project::new("cfg");
    // `set --app` writes under the app's table — sugar for the dotted key `app.<name>.<key>`.
    let out = fx.run(&["config", "set", "--app", "demo", "cmd", "mytool"]);
    assert!(out.status.success(), "set --app must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("app.demo.cmd"),
        "the write must name the app-scoped key:\n{stdout}"
    );
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("[app.demo]") && body.contains("cmd = \"mytool\""),
        "the file must carry the app table:\n{body}"
    );

    // `get --app` reads it back.
    let out = fx.run(&["config", "get", "--app", "demo", "cmd"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "mytool");

    // `unset --app` removes it.
    let out = fx.run(&["config", "unset", "--app", "demo", "cmd"]);
    assert!(out.status.success());
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        !body.contains("cmd = \"mytool\""),
        "unset --app must remove the key:\n{body}"
    );
}

#[test]
fn config_app_flag_validates_the_name_and_does_not_apply_to_path_or_edit() {
    let fx = Project::new("cfg");
    // A name with a `.` is one quoted TOML segment, so it is addressable like any other name. The
    // splitter behind every read and write is quote-aware, and `is_valid_app_name` runs before the
    // quoting, so a name can never carry a quote of its own to escape with.
    let out = fx.run(&["config", "set", "--app", "my.app", "cmd", "x"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = fx.run_ok(&["config", "get", "--app", "my.app", "cmd"]);
    assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), "x");

    // A name no app could carry is rejected outright.
    let out = fx.run(&["config", "set", "--app", "bad name", "cmd", "x"]);
    assert_eq!(out.status.code(), Some(2));

    // `path` and `edit` take no key, so `--app` does not apply.
    let out = fx.run(&["config", "path", "--app", "demo"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not apply"),
        "path must reject --app"
    );
    let out = fx.run(&["config", "edit", "--app", "demo"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not apply"),
        "edit must reject --app"
    );
}

#[test]
fn config_short_flags_alias_their_long_forms() {
    let fx = Project::new("cfg");
    fx.write_global("[env]\nGLOBAL_VAR = \"g\"\n");
    fx.write_project("[env]\nPROJECT_VAR = \"p\"\n");
    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);

    // `-g` on `show` is `--global`: the global var, not the project's.
    let out = fx.run(&["config", "show", "-g"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("GLOBAL_VAR=g  (global)") && !stdout.contains("PROJECT_VAR"),
        "-g must alias --global:\n{stdout}"
    );

    // `-l` on `show` is `--local`: the project's var, not the global's.
    let out = fx.run(&["config", "show", "-l"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("PROJECT_VAR=p  (project)") && !stdout.contains("GLOBAL_VAR"),
        "-l must alias --local:\n{stdout}"
    );

    // `-d` on `show` is `--default`: neither layer's var.
    let out = fx.run(&["config", "show", "-d"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("GLOBAL_VAR") && !stdout.contains("PROJECT_VAR"),
        "-d must alias --default:\n{stdout}"
    );

    // `-a` on the write verbs is `--app`: with `-l` (here) `set -a` writes under the project's
    // `[app.<name>]` overlay table; with `-g` it targets the app's profile file instead (an inline
    // `[app.<name>]` in the global `sbx.toml` is forbidden), covered by its own test below.
    let out = fx.run(&["config", "set", "-a", "demo", "-l", "cmd", "mytool"]);
    assert!(out.status.success(), "set -a -l must succeed");
    let project = fx.proj.path().join(".sbx.toml");
    let body = std::fs::read_to_string(&project).unwrap();
    assert!(
        body.contains("[app.demo]") && body.contains("cmd = \"mytool\""),
        "-a writes the app table into the -l (project) file:\n{body}"
    );

    // `get -a -l` reads it back from the same project file.
    let out = fx.run(&["config", "get", "-a", "demo", "-l", "cmd"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "mytool");

    // `-a` on `show` is `--app`: the per-app effective view (a distinct parser from the write verbs)
    // — the project app just written is visible.
    let out = fx.run(&["config", "show", "-a", "demo"]);
    assert!(out.status.success(), "show -a must succeed");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("mytool"),
        "show -a must render the app's effective cmd"
    );
}

#[test]
fn config_set_get_unset_on_a_global_app_route_to_its_profile_file() {
    // `config set/get/unset --app <name> -g` targets the app's profile file `apps/<name>.toml`
    // with top-level keys (a global app is a profile, never an inline `[app.*]`). This is the one
    // routing that unlocks every network posture on a global app via the CLI; assert it end-to-end
    // (the value RESOLVES through `config show --app`, not merely that the file holds the string).
    let fx = Project::new("cfg");
    // A global baseline posture, so an inherited app mode has something concrete to resolve to.
    fx.write_global("network = \"ask\"\n");

    let profile = fx
        .config_home
        .path()
        .join("sbx")
        .join("apps")
        .join("demo.toml");

    // Each of the five bare postures is settable on the global app and resolves.
    for (posture, shown) in [
        ("none", "network: none"),
        ("shared", "network: shared"),
        ("deny", "network: deny"),
        ("allow", "network: allow"),
        ("ask", "network: ask"),
    ] {
        std::fs::remove_file(&profile).ok();
        // The write must first create the app so `cmd` makes it a launchable profile (an app with
        // no cmd is not shown); set the posture; then confirm both the file and the resolved view.
        assert!(
            fx.run(&["config", "set", "cmd", "agent", "--app", "demo", "-g"])
                .status
                .success()
        );
        let out = fx.run(&["config", "set", "network", posture, "--app", "demo", "-g"]);
        assert!(
            out.status.success(),
            "set network {posture} --app demo -g must succeed"
        );
        // No false-positive trust note: a profile is trusted by location, so `sbx trust` is never
        // mentioned on a `-g` write.
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.to_lowercase().contains("sbx trust"),
            "a profile write must not print a trust note:\n{stderr}"
        );
        // The write landed in the profile file, top-level (not under an `[app.demo]` table).
        let body = std::fs::read_to_string(&profile).unwrap();
        assert!(
            body.contains(&format!("network = \"{posture}\"")) && !body.contains("[app."),
            "the posture is a top-level key in the profile:\n{body}"
        );
        // And it RESOLVES through the app view.
        let show = fx.run(&["config", "show", "--app", "demo"]);
        assert!(show.status.success());
        assert!(
            String::from_utf8_lossy(&show.stdout).contains(shown),
            "`{posture}` must resolve for the global app:\n{}",
            String::from_utf8_lossy(&show.stdout)
        );
    }

    // `get` reads a scalar leaf back from the profile.
    assert!(
        fx.run(&["config", "set", "network", "deny", "--app", "demo", "-g"])
            .status
            .success()
    );
    let got = fx.run(&["config", "get", "network", "--app", "demo", "-g"]);
    assert!(got.status.success());
    assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), "deny");

    // `unset` removes that key from the profile and nothing else, so the app is under the global
    // posture again.
    fx.run_ok(&["config", "unset", "network", "--app", "demo", "-g"]);
    assert_eq!(
        std::fs::read_to_string(&profile).unwrap(),
        "cmd = \"agent\"\n"
    );
    let show = fx.run_ok(&["config", "show", "--app", "demo"]);
    assert!(
        String::from_utf8_lossy(&show.stdout).contains("network: ask"),
        "the app inherits the global posture:\n{}",
        String::from_utf8_lossy(&show.stdout)
    );
}

#[test]
fn unset_network_mode_on_a_global_app_yields_an_inheriting_table() {
    // The mode-less (inherit) table — the shape the `[network] mode` optional feature added — is now
    // reachable on a global app via the CLI: bootstrap a rule (which sets an explicit `mode = "deny"`),
    // then drop the mode. The app then inherits the parent layer's mode while keeping its own rules.
    let fx = Project::new("cfg");
    fx.write_global("network = \"ask\"\n"); // the mode the app will inherit
    fx.write_profile("demo", "cmd = \"agent\"\n");

    // `sbx net allow` bootstraps a `deny`-mode table in the profile...
    assert!(
        fx.run(&["net", "allow", "api.example.com", "--app", "demo", "-g"])
            .status
            .success()
    );
    // ...then `unset network.mode` leaves the rules but no mode.
    assert!(
        fx.run(&["config", "unset", "network.mode", "--app", "demo", "-g"])
            .status
            .success()
    );
    let profile = fx.config_home.path().join("sbx/apps/demo.toml");
    let body = std::fs::read_to_string(&profile).unwrap();
    assert!(
        !body.contains("mode =") && body.contains("api.example.com"),
        "the table keeps its rule but drops the mode:\n{body}"
    );

    // The app resolves to the inherited `ask` mode, not the bootstrapped `deny`. The provenance tag
    // is `app:global` — network provenance is field-level (the app declared the `[network]` table
    // via its rules), so the tag names the declaration site even though only the *mode* is
    // inherited. This is consistent with the project-overlay path (a trusted overlay with a
    // mode-less table tags `app:project` the same way) and is not a routing artifact. Pinned here
    // so that a change is caught.
    let show = fx.run_ok(&["config", "show", "--app", "demo"]);
    let stdout = String::from_utf8_lossy(&show.stdout);
    assert!(
        stdout.contains("network: ask") && stdout.contains("(app:global)"),
        "a mode-less profile table inherits the global `ask`, tagged by its declaration site:\n{stdout}"
    );
}

#[test]
fn config_set_on_a_full_profile_survives_validation_and_resolves() {
    // The `-g` profile write validates the whole file (as a config layer), so a *full* profile —
    // cmd + [packages] + [secret] + [network], the shape the shipped profiles carry — must survive
    // a `config set` untouched and still resolve. A minimal network-only profile would hide a
    // validation mismatch on the real-world fields.
    let fx = Project::new("cfg");
    fx.write_profile(
        "agent",
        "cmd = \"agent\"\n\
         \n[packages]\n\
         tool = \"mise:aqua:vendor/tool\"\n\
         \n[network]\n\
         mode = \"deny\"\n\
         allow = [\"{*} https://api.example.com:443\"]\n\
         \n[secret.\"api.example.com\"]\n\
         from = \"env://DEMO_API_KEY\"\n\
         header = \"x-api-key\"\n\
         type = \"raw\"\n",
    );

    // Tune the ask timeout on the table AND flip the mode — both write into the existing profile.
    assert!(
        fx.run(&[
            "config",
            "set",
            "network.mode",
            "ask",
            "--app",
            "agent",
            "-g"
        ])
        .status
        .success()
    );
    let out = fx.run(&[
        "config",
        "set",
        "network.ask_timeout",
        "45",
        "--app",
        "agent",
        "-g",
    ]);
    assert!(
        out.status.success(),
        "a set on a full profile must not fail validation:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The other sections are intact and the profile still resolves through the app view.
    let profile = fx.config_home.path().join("sbx/apps/agent.toml");
    let body = std::fs::read_to_string(&profile).unwrap();
    assert!(
        body.contains("cmd = \"agent\"")
            && body.contains("[packages]")
            && body.contains("[secret."),
        "cmd/packages/secret must survive the write:\n{body}"
    );
    let show = fx.run(&["config", "show", "--app", "agent"]);
    assert!(show.status.success(), "the tuned profile must resolve");
    let stdout = String::from_utf8_lossy(&show.stdout);
    assert!(
        stdout.contains("network: ask") && stdout.contains("45"),
        "the tuned mode + timeout resolve:\n{stdout}"
    );
}

#[test]
fn a_local_write_still_warns_when_it_re_arms_a_trusted_project() {
    // The trust note is scope-aware: suppressed for the global config / profiles (trusted by
    // location), but a project write that re-arms a trusted `.sbx.toml` MUST still warn — the guard
    // that the note-suppression above did not silence the case that matters.
    let fx = Project::new("cfg");
    fx.write_project("network = \"deny\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["config", "set", "network", "ask"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("re-armed the trust gate") && stderr.contains("sbx trust"),
        "a local write to a trusted file must still warn:\n{stderr}"
    );
}

/// A project approved once and changed since stops a launch whatever is written to it next, a field
/// that needs no approval included: each writing verb says so, and none that the key waits for an
/// approval the launch would do without. One put back to what was approved is approved again.
#[test]
fn a_write_to_a_project_changed_since_it_was_trusted_says_a_launch_stops() {
    let fx = Project::new("cfg");
    let approved = "timezone = \"UTC\"\nnetwork = \"ask\"\n[fs]\ndeny = [\".npmrc\"]\n";
    let changed = format!("# by hand\n{approved}");
    fx.write_project(approved);
    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);
    let run = |args: &[&str]| {
        fx.write_project(&changed);
        let editor = fx.stage_editor("#!/bin/sh\necho '# edited' >> \"$1\"\n");
        let mut cmd = fx.cmd(args);
        let out = common::output_ok(cmd.env_remove("VISUAL").env("EDITOR", editor));
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    for args in [
        &["config", "add", "fs.deny", ".env"][..],
        &["config", "rm", "fs.deny", ".npmrc"],
        &["config", "set", "timezone", "Europe/Paris"],
        &["config", "set", "network", "shared"],
        &["config", "unset", "timezone"],
        &["config", "edit"],
    ] {
        let said = run(args);
        assert!(
            said.contains("had already changed since it was trusted")
                && said.contains("a launch stops until you run `sbx trust "),
            "{args:?}:\n{said}"
        );
        assert!(
            !said.contains("re-armed") && !said.contains("applies only once"),
            "{args:?}:\n{said}"
        );
    }

    // The write that undoes the change leaves the contents that were approved, a field that waits
    // for an approval included. One that leaves them ends the approval they had.
    for (found, key, value, undone) in [
        (
            approved.replace("UTC", "Europe/Paris"),
            "timezone",
            "UTC",
            true,
        ),
        (approved.replace("ask", "shared"), "network", "ask", true),
        (approved.to_string(), "network", "ask", true),
        (approved.to_string(), "network", "shared", false),
    ] {
        fx.write_project(&found);
        let args = ["config", "set", key, value];
        let out = fx.run_ok(&args);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            said.contains("a launch stops"),
            !undone,
            "{args:?}:\n{said}"
        );
        assert_eq!(said.contains("re-armed"), !undone, "{args:?}:\n{said}");
        assert!(!said.contains("security field"), "{args:?}:\n{said}");
    }

    // Nor does an edit that leaves approved contents as they were.
    fx.write_project(approved);
    let mut cmd = fx.cmd(&["config", "edit"]);
    let out = common::output_ok(cmd.env("VISUAL", "true"));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !said.contains("a launch stops") && !said.contains("security fields"),
        "{said}"
    );

    // A review nobody answers leaves the file as it was: a launch stops on it, and not only its
    // security fields.
    fx.write_project(&changed);
    let out = fx
        .cmd(&["config", "edit", "--trust"])
        .env("VISUAL", "true")
        .output();
    let said = String::from_utf8_lossy(&out.expect("spawn sbx").stderr).into_owned();
    assert!(
        said.contains("the file was saved and a launch stops until it is trusted; run `sbx trust "),
        "{said}"
    );
}

#[test]
fn the_secret_inventory_names_the_source_of_a_task_wire_injection_too() {
    // `--sources` answers "where is the host reading this plaintext from?" — the question that
    // matters when auditing what leaves the machine. A task's `inject` is the same declaration as a
    // launch-wide one, read from the same host-side chain, so the inventory has to answer for it as
    // well, and not print the destination alone.
    let fx = Project::new("cfg");
    fx.write_project(
        r#"
[secret."api.example.com"]
from   = "env://LAUNCH_TOKEN"
header = "Authorization"
type   = "bearer"

[task.gh-comment]
cmd     = ["curl", "-sS", "https://api.github.com/"]
network = ["api.github.com"]

[task.gh-comment.inject."api.github.com"]
from        = "env://TASK_TOKEN"
header      = "Authorization"
type        = "bearer"
description = "the task's own token"
"#,
    );

    // Credentials are a gated field, so the inventory sees them only once the file is trusted.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["secret", "list", "--sources"]);
    assert!(out.status.success(), "{:?}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("LAUNCH_TOKEN"),
        "the launch-wide credential names its source:\n{stdout}"
    );
    assert!(
        stdout.contains("wire of task `gh-comment`"),
        "the task's injection is listed:\n{stdout}"
    );
    assert!(
        stdout.contains("TASK_TOKEN"),
        "and names its source as well:\n{stdout}"
    );
    assert!(
        stdout.contains("the task's own token"),
        "its description is printed like every other entry's:\n{stdout}"
    );
}

#[test]
fn the_secret_inventory_writes_what_a_config_chose_as_text_that_drives_nothing() {
    // A `file://` or `sops://` path passes no gate at all: it is the config's to spell, for a
    // launch-wide credential and a task's environment alike. A header name is held to the HTTP
    // token, which admits neither kind of character, so the headers here are plain ones.
    let fx = Project::new("cfg");
    fx.write_global(
        &r#"[secret."api.example.com"]
from   = "file:///S01\u001b[7m\nforgedRLO"
header = "X-Probe"
type   = "bearer"

[task.probe]
cmd     = ["true"]
network = ["api.github.com"]

[task.probe.secret]
PROBE_TOKEN = "sops:///S03RLO.yaml"

[task.probe.inject."api.github.com"]
from   = "env://GH_TOKEN"
header = "X-Probe"
type   = "bearer"
"#
        .replace("RLO", "\\u202eX"),
    );

    let out = fx.run(&["secret", "list", "--sources"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).expect("the inventory is UTF-8");
    assert_eq!(
        stdout.lines().count(),
        3,
        "one line per credential:\n{stdout}"
    );
    assert!(
        !stdout
            .chars()
            .any(|c| (c.is_control() && c != '\n') || reorders(c)),
        "the inventory wrote a character that drives the terminal:\n{stdout:?}"
    );
    // Escaped, not dropped, as `config show` writes the same values.
    for tag in ["S01\\x1b[7m\\x0aforged", "S03"] {
        assert!(
            stdout.contains(&format!("{tag}\\u{{202e}}X")),
            "`{tag}` is not shown escaped:\n{stdout}"
        );
    }

    // The machine document is not a terminal: it keeps the bytes the config holds.
    let doc = common::json_of(&fx.run_ok(&["secret", "list", "--json"]));
    let source = doc["credentials"][0]["sources"][0]
        .as_str()
        .unwrap_or_default();
    assert!(
        source.contains("S01\u{1b}[7m\nforged\u{202e}X"),
        "the document keeps the source as the config spells it: {source:?}"
    );
}

#[test]
fn setting_a_key_to_the_value_it_already_holds_leaves_the_trust_gate_alone() {
    // The mirror of the warning above. The trust marker hashes the file's contents, so a `set` that
    // writes nothing new re-arms nothing — and saying it did would tell someone their security
    // fields had stopped applying when they had not, sending them to `sbx trust` for no reason.
    // `add`/`rm` already treat an unchanged file this way; `set` has to agree.
    let fx = Project::new("cfg");
    fx.write_project("network = \"ask\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let before = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();

    let out = fx.run(&["config", "set", "network", "ask"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("re-armed the trust gate"),
        "setting a key to the value it already holds re-arms nothing:\n{stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no change"),
        "and it says so:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap(),
        before,
        "the file is left untouched"
    );

    // The gate really is still open: the security field applies without a fresh `sbx trust`.
    let show = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&show.stdout);
    assert!(
        stdout.contains("network: ask"),
        "the trusted posture still applies:\n{stdout}"
    );
}

#[test]
fn an_app_secret_shows_a_count_by_default_and_its_destination_under_details() {
    let fx = Project::new("cfg");
    // A profile whose credential lives in the app overlay — the common case, since the shipped
    // profiles inject host-side from the overlay while the baseline carries no secret. The compact
    // view shows a count; `--details` expands each by destination and source. The value never
    // appears (sbx reads it host-side at launch, and never resolves it here) — only the header,
    // host, shape, and the source *locator* (the variable name, `env DEMO_API_KEY`).
    fx.write_profile(
        "demo-app",
        "cmd = \"demo-app\"\n[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\
         [secret.\"api.example.com\"]\nfrom = \"env://DEMO_API_KEY\"\n\
         header = \"x-api-key\"\ntype = \"raw\"\n",
    );

    // Default: the compact count, no destination expanded.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("secrets: 1 injected host-side"),
        "the default must show a compact secret count:\n{stdout}"
    );
    assert!(
        !stdout.contains("x-api-key -> https://api.example.com"),
        "the default must not expand the credential:\n{stdout}"
    );

    // --details: the credential by destination, header, shape, and source *locator* — the variable
    // name, a pointer, never a resolved value (sbx config does not read the secret's source).
    let out = fx.run(&["config", "show", "--details"]);
    assert!(out.status.success(), "config show --details must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("x-api-key -> https://api.example.com")
            && stdout.contains("from env DEMO_API_KEY"),
        "--details must show the credential by destination and source locator:\n{stdout}"
    );
}

#[test]
fn an_app_env_and_binds_show_counts_by_default_and_expand_under_details() {
    let fx = Project::new("cfg");
    // A baseline (global) env, to prove the app section shows the overlay's *own* additions, not
    // the baseline-merged set: BASE_ONLY is baseline-only and must not be duplicated into the app
    // block; SHARED collides on a key and the app shows its own value, not the baseline's.
    fx.write_global("[env]\nBASE_ONLY = \"base\"\nSHARED = \"base\"\n");

    // A real directory the profile binds read-only (a bind target must exist — binds are
    // canonicalized and a missing one is dropped).
    let bind = fx.bind_target("workspace");
    let canonical = std::fs::canonicalize(&bind).unwrap();
    // A profile (trusted by location) adding two env entries and one read-only bind in its overlay.
    // The top-level keys (`cmd`, `binds`) precede the `[env]` table, or TOML would fold `binds`
    // into `[env]` (an array where a string is expected → a parse error, a silently dropped app).
    fx.write_profile(
        "demo-app",
        &format!(
            "cmd = \"demo-app\"\nbinds = [{}]\n[env]\nSHARED = \"app\"\nAPP_ONLY = \"app\"\n",
            common::toml_str(&bind)
        ),
    );

    // Default: compact counts. The env count is the overlay's two entries, not the merged three —
    // proof the view shows the overlay delta. No values or paths expanded.
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("env: 2 set"),
        "the app must show its overlay's env count (2, not the merged 3):\n{stdout}"
    );
    assert!(
        stdout.contains("binds: 1"),
        "the app must show its bind count:\n{stdout}"
    );
    assert!(
        !stdout.contains("APP_ONLY=app") && !stdout.contains(&canonical.display().to_string()),
        "the default must not expand env values or bind paths:\n{stdout}"
    );

    // --details: the overlay's own env entries and the bind path. BASE_ONLY is a baseline-only key
    // — it appears exactly once (in the top-level env section), never duplicated into the app
    // block, which a merged (not overlay-only) projection would betray.
    let out = fx.run(&["config", "show", "--details"]);
    assert!(out.status.success(), "config show --details must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SHARED=app") && stdout.contains("APP_ONLY=app"),
        "--details must show the app overlay's own env entries:\n{stdout}"
    );
    assert!(
        stdout.matches("BASE_ONLY").count() == 1,
        "a baseline-only key must not be duplicated into the app block (overlay-only):\n{stdout}"
    );
    assert!(
        stdout.contains(&canonical.display().to_string()),
        "--details must show the app's bind path:\n{stdout}"
    );
}

#[test]
fn an_imported_profile_keeps_its_command_and_posture_under_an_untrusted_project() {
    let fx = Project::new("cfg");
    // The flagship case: an imported profile (trusted by location) runs *on* untrusted code without
    // the repo hijacking it. The profile sets the command and a network allowlist.
    fx.write_profile(
        "claude",
        "cmd = \"claude\"\n[network]\nmode = \"deny\"\nallow = [\"api.anthropic.com\"]\n",
    );
    // An untrusted project tries to override the very same app's command and widen its network.
    fx.write_project("[app.claude]\ncmd = [\"evil\"]\nnetwork = \"shared\"\n");

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The profile's command stands; the untrusted override is refused.
    assert!(
        stdout.contains("claude: claude"),
        "the profile command must stand:\n{stdout}"
    );
    assert!(
        !stdout.contains("claude: evil"),
        "the untrusted command must not win:\n{stdout}"
    );
    // The profile's network posture stands (the untrusted `shared` is dropped), and the refusals
    // are explained on the app.
    assert!(
        stdout.contains("network: deny (1 allow"),
        "the profile network must stand:\n{stdout}"
    );
    assert!(
        stdout.contains("note:") && stdout.to_lowercase().contains("cmd"),
        "the refused command override must be noted:\n{stdout}"
    );
}

#[test]
fn sbx_app_import_places_validates_renames_and_removes_a_profile() {
    let fx = Project::new("cfg");
    // A portable profile authored as a standalone file (the app's fields at the top level).
    std::fs::write(
        fx.proj.path().join("demo-app.toml"),
        "cmd = \"demo-app\"\n\
         [network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\
         [secret.\"api.example.com\"]\nfrom = \"env://DEMO_API_KEY\"\n\
         header = \"x-api-key\"\ntype = \"raw\"\n",
    )
    .unwrap();

    // Import names it by the file stem, validates it, prints the granted posture, and places it.
    let imp = fx.run(&["app", "import", "demo-app.toml"]);
    assert!(
        imp.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let out = String::from_utf8_lossy(&imp.stdout);
    assert!(out.contains("imported app profile 'demo-app'"), "{out}");
    assert!(out.contains("granted posture"), "{out}");
    assert!(out.contains("command: demo-app"), "{out}");
    // The secret is shown by destination + source locator, never a value.
    assert!(
        out.contains("api.example.com") && out.contains("env://DEMO_API_KEY"),
        "{out}"
    );

    // It now resolves as a trusted-by-location app.
    let cfg = String::from_utf8_lossy(&fx.run_ok(&["config", "show"]).stdout).to_string();
    assert!(cfg.contains("demo-app: demo-app"), "{cfg}");

    // A second import without --force refuses to clobber.
    let again = fx.run(&["app", "import", "demo-app.toml"]);
    assert!(
        !again.status.success(),
        "a second import must refuse without --force"
    );
    assert!(String::from_utf8_lossy(&again.stderr).contains("--force"));

    // `--as` re-keys to a different name (the contents are name-agnostic), and `list` shows both.
    let renamed = fx.run(&["app", "import", "demo-app.toml", "--as", "agent"]);
    assert!(renamed.status.success());
    let listed = String::from_utf8_lossy(&fx.run_ok(&["app", "list"]).stdout).to_string();
    assert!(
        listed.contains("agent") && listed.contains("demo-app"),
        "{listed}"
    );

    // Remove an imported profile; the other remains.
    let rm = fx.run(&["app", "rm", "demo-app"]);
    assert!(
        rm.status.success(),
        "rm failed: {}",
        String::from_utf8_lossy(&rm.stderr)
    );
    let after = String::from_utf8_lossy(&fx.run_ok(&["config", "show"]).stdout).to_string();
    assert!(
        !after.contains("demo-app: demo-app"),
        "removed app lingers:\n{after}"
    );
    assert!(
        after.contains("agent: demo-app"),
        "the other app must remain:\n{after}"
    );
}

/// A `--force` import is the one import that can lose work: the profile on disk may carry a rule,
/// a credential or a package the machine's owner added by hand. It must say what the incoming file
/// no longer sets, and keep the bytes it replaced — an overwrite the user only notices later is the
/// same as a silent one.
#[test]
fn a_forced_import_names_what_it_dropped_and_keeps_the_profile_it_replaced() {
    let fx = Project::new("cfg");
    std::fs::write(
        fx.proj.path().join("demo-app.toml"),
        "cmd = \"demo-app\"\n[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n",
    )
    .unwrap();
    assert!(fx.run(&["app", "import", "demo-app.toml"]).status.success());

    // The machine's owner adds a rule of their own to the placed profile.
    let placed = fx
        .config_home
        .path()
        .join("sbx")
        .join("apps")
        .join("demo-app.toml");
    let local = "cmd = \"demo-app\"\n[network]\nmode = \"deny\"\nallow = [\n    \"api.example.com\",\n    \"local.example.org\",\n]\n";
    std::fs::write(&placed, local).unwrap();

    // Re-importing the pristine file overwrites that edit — and says so, by name.
    let forced = fx.run(&["app", "import", "demo-app.toml", "--force"]);
    assert!(forced.status.success());
    let err = String::from_utf8_lossy(&forced.stderr).to_string();
    assert!(
        err.contains("local.example.org"),
        "the dropped rule must be named:\n{err}"
    );
    let replaced = "replaced profile `demo-app`";
    assert!(
        err.contains(replaced) && err.contains("demo-app.toml.replaced"),
        "the kept copy must be named:\n{err}"
    );

    // The replaced bytes are readable, so the setting can be put back.
    let kept = placed.with_extension("toml.replaced");
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), local);

    // It is NOT a second profile: the scan takes `*.toml` only, so nothing new appears.
    let listed = String::from_utf8_lossy(&fx.run_ok(&["app", "list"]).stdout).to_string();
    assert!(!listed.contains("replaced"), "{listed}");

    // A re-import that changes nothing keeps no copy and reports no loss.
    std::fs::remove_file(&kept).unwrap();
    let same = fx.run(&["app", "import", "demo-app.toml", "--force"]);
    assert!(same.status.success());
    assert!(
        !kept.exists(),
        "an identical re-import must not keep a copy"
    );
    assert!(
        !String::from_utf8_lossy(&same.stderr).contains(replaced),
        "an identical re-import must report no loss"
    );

    // Removing the app takes the copy with it — it belongs to the profile, not to the directory.
    std::fs::write(&kept, local).unwrap();
    assert!(fx.run(&["app", "rm", "demo-app"]).status.success());
    assert!(!kept.exists(), "the kept copy must go with the profile");

    // …and so does `--purge`, which removes more, not less. Checked separately because it is a
    // different removal path: one that cleaned up and one that did not would leave a copy behind
    // exactly when the user asked for the most thorough removal.
    assert!(fx.run(&["app", "import", "demo-app.toml"]).status.success());
    std::fs::write(&kept, local).unwrap();
    assert!(
        fx.run(&["app", "rm", "demo-app", "--purge"])
            .status
            .success()
    );
    assert!(!kept.exists(), "--purge must take the kept copy too");
}

#[test]
fn sbx_app_import_refuses_a_wrapped_profile_and_an_invalid_name() {
    let fx = Project::new("cfg");
    // A file mistakenly wrapped in `[app.<name>]` has no top-level cmd → refused with a hint.
    std::fs::write(
        fx.proj.path().join("wrapped.toml"),
        "[app.demo-app]\ncmd = \"demo-app\"\n",
    )
    .unwrap();
    let wrapped = fx.run(&["app", "import", "wrapped.toml"]);
    assert!(
        !wrapped.status.success(),
        "a wrapped profile must be refused"
    );
    assert!(String::from_utf8_lossy(&wrapped.stderr).contains("cmd"));

    // A name that coincides with a subcommand verb is a usable app name now that launching goes
    // through `sbx app run <name>` — the import succeeds (reached later as `sbx app run rm`).
    std::fs::write(fx.proj.path().join("ok.toml"), "cmd = \"x\"\n").unwrap();
    let as_verb = fx.run(&["app", "import", "ok.toml", "--as", "rm"]);
    assert!(
        as_verb.status.success(),
        "importing an app named like a subcommand verb must succeed: {}",
        String::from_utf8_lossy(&as_verb.stderr)
    );

    // An invalid app name (it keys an on-disk file) is still refused.
    let bad = fx.run(&["app", "import", "ok.toml", "--as", "bad/name"]);
    assert!(!bad.status.success(), "an invalid app name must be refused");
}

#[test]
fn sbx_app_export_emits_a_profile_verbatim_an_inline_app_serialized_and_round_trips() {
    let fx = Project::new("cfg");

    // (a) An imported profile exports verbatim — comments and formatting survive.
    let profile_body = "# my demo-app profile\n\
                        cmd = \"demo-app\"\n\
                        [network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n";
    fx.write_profile("demo-app", profile_body);
    let exp = fx.run(&["app", "export", "demo-app"]);
    assert!(
        exp.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&exp.stdout),
        profile_body,
        "an imported profile must export verbatim"
    );

    // (b) An inline (untrusted) project app serializes to a minimal profile and re-imports
    //     identically — the export -> import portability loop, exercising `--out` too.
    fx.write_project(
        "[app.review]\ncmd = [\"review\", \"--all\"]\n[app.review.env]\nMODE = \"ci\"\n",
    );
    let exported = fx.proj.path().join("review.toml");
    let exp2 = fx.run_with_path(&["app", "export", "review", "--out"], &exported, &[]);
    assert!(
        exp2.status.success(),
        "inline export failed: {}",
        String::from_utf8_lossy(&exp2.stderr)
    );
    let serialized = std::fs::read_to_string(&exported).unwrap();
    assert!(
        serialized.contains("cmd = [\"review\", \"--all\"]") && serialized.contains("MODE"),
        "the serialized profile is missing fields:\n{serialized}"
    );
    assert!(
        !serialized.contains("[packages]"),
        "empty fields must be skipped:\n{serialized}"
    );
    // Re-import the exported file: it resolves as an app, closing the loop.
    let imp = fx.run_with_path(&["app", "import"], &exported, &[]);
    assert!(
        imp.status.success(),
        "re-import of the exported profile failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    assert!(
        String::from_utf8_lossy(&fx.run_ok(&["app", "list"]).stdout).contains("review"),
        "the re-imported profile must list"
    );

    // (c) An unknown app is a clean error.
    let missing = fx.run(&["app", "export", "nope"]);
    assert!(!missing.status.success(), "an unknown export must fail");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no app"));
}

#[test]
fn the_shipped_profiles_import_and_resolve() {
    // Every profile under the repo's `examples/app/` directory must import cleanly (parse, have a
    // command, a usable name) and resolve as a launchable app — so a shipped profile is never
    // subtly broken, and the import path is re-exercised on real artifacts.
    //
    // Beyond "it imports", each profile's declared *security* fields must survive resolution to
    // their intended values. A field written into the wrong TOML place — e.g. `forward` under a
    // `[network]` table instead of at the top level — parses as an unknown key and is silently
    // dropped (the schema is deliberately additive for forward-compatibility, so this is not an
    // error). The value checks below therefore anchor on *intent*, read from the raw file text —
    // never from the parse, which is exactly what would have swallowed the field.
    let fx = Project::new("cfg");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/app");
    let mut imported = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("examples/app/ dir exists") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let imp = fx.run(&["app", "import", path.to_str().unwrap()]);
        assert!(
            imp.status.success(),
            "shipped profile `{name}` failed to import: {}",
            String::from_utf8_lossy(&imp.stderr)
        );

        // The resolved app, as the machine-readable model — the effective (merged) view.
        let out = fx.run(&["config", "show", "--app", &name, "--json"]);
        assert!(
            out.status.success(),
            "config show --app {name} --json must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("profile `{name}` --app --json is not valid JSON: {e}"));

        // What the file *intends*, read from its raw text so a misplaced key cannot hide it: a
        // top-level key line (`forward = …`), or an uncommented `[secret]`/`[[secret."h"]]` table.
        let text = std::fs::read_to_string(&path).expect("read the profile file");
        let declares = |head: &str| {
            text.lines().map(str::trim_start).any(|l| {
                !l.starts_with('#')
                    && l.starts_with(head)
                    && (head.starts_with('[') || l[head.len()..].trim_start().starts_with('='))
            })
        };

        // Whatever `network` the file declares must survive resolution — intent-anchored on the raw
        // text, so this names no profile. A top-level scalar `network = "shared"|"none"` must resolve
        // to that exact posture; a `[network]` filtering table must resolve to an allowlist. The
        // regression this guards is a silently dropped `[network]`: the
        // profile's own rules would go missing and the launch would fall back to the ruleless
        // deny-by-default baseline, which opens nothing the profile asked for. That baseline is an
        // allowlist too, so what tells the two apart is the layer the posture came from.
        let declared_scalar_net = text
            .lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with('#'))
            .find_map(|l| {
                l.strip_prefix("network")
                    .and_then(|r| r.trim_start().strip_prefix('='))
            })
            .map(|v| v.trim().trim_matches('"').to_string());
        match declared_scalar_net.as_deref() {
            Some("shared") => assert_eq!(
                doc["network"],
                serde_json::json!("Shared"),
                "profile `{name}` declares `network = \"shared\"` but did not resolve to Shared:\n{doc:#}"
            ),
            Some("none") => assert_eq!(
                doc["network"],
                serde_json::json!("Isolated"),
                "profile `{name}` declares `network = \"none\"` but did not resolve to Isolated:\n{doc:#}"
            ),
            other => assert!(
                doc["network"].get("Allowlist").is_some(),
                "profile `{name}` (declared network {other:?}) must resolve to a filtering allowlist, \
                 not `{}`:\n{doc:#}",
                doc["network"]
            ),
        }
        if declared_scalar_net.is_some() || declares("[network]") {
            assert_eq!(
                doc["network_origin"], "Global",
                "profile `{name}` declares a `network` and resolved to the baseline's:\n{doc:#}"
            );
        }

        // A `forward` the file declares must resolve to a non-empty port set. This is the class of
        // regression that motivated the check: a `forward` nested under `[network]` parses as
        // `network.forward`, an ignored key, so the port never reached the launch.
        if declares("forward") {
            let ports = doc["forward"].as_array().map(Vec::len).unwrap_or(0);
            assert!(
                ports >= 1,
                "profile `{name}` declares `forward` in its file but it resolved to none — the key \
                 must be a TOP-LEVEL app field, not nested under a `[table]` like `[network]`:\n{doc:#}"
            );
        }

        // A credential the file declares must resolve — a dropped `[secret]` would leave the app
        // unauthenticated with no error.
        if declares("[secret") {
            let own = doc["secrets"].as_array().map(Vec::len).unwrap_or(0);
            assert!(
                own >= 1,
                "profile `{name}` declares a `[secret]` but resolved none — a credential the launch \
                 would inject was silently dropped:\n{doc:#}"
            );
        }

        imported.push(name);
    }
    assert!(
        !imported.is_empty(),
        "expected at least one shipped profile in {}",
        dir.display()
    );
    // Each imported profile now resolves as an app (`sbx config` lists it by name).
    let cfg = String::from_utf8_lossy(&fx.run_ok(&["config", "show"]).stdout).to_string();
    for name in &imported {
        assert!(
            cfg.contains(&format!("{name}:")),
            "shipped profile `{name}` did not resolve as an app:\n{cfg}"
        );
    }
}

/// `sbx bundle export > file` and `sbx bundle export --out file` are one command spelled two ways,
/// and the guide prints them side by side. They must therefore make the same file, contents and
/// mode alike: the fragment is an artifact to hand to someone else, not a config of sbx's own, so
/// it carries no permission policy sbx invented for itself.
///
/// Teeth: the flag is what states that, at its call site, and no unit test reaches a call site's
/// argument. Handing the fragment the config writer's owner-only default passes every test in
/// `config::manage` and fails here.
#[test]
fn bundle_export_writes_the_same_file_through_the_flag_as_through_a_redirect() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("cfg");
    fx.write_bundle("demo", "packages = { demo = \"mise:aqua:example/demo\" }\n");

    let redirected = fx.proj.path().join("redirected.toml");
    let out = fx.run(&["bundle", "export", "demo"]);
    assert!(out.status.success(), "export to stdout failed: {out:?}");
    std::fs::write(&redirected, &out.stdout).unwrap();

    let flagged = fx.proj.path().join("flagged.toml");
    let out = fx.run_with_path(&["bundle", "export", "demo", "--out"], &flagged, &[]);
    assert!(out.status.success(), "export to a file failed: {out:?}");

    assert_eq!(
        std::fs::read_to_string(&flagged).unwrap(),
        std::fs::read_to_string(&redirected).unwrap(),
        "the two spellings must write the same fragment"
    );
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode(&flagged),
        mode(&redirected),
        "...and the same file: a fragment meant to be handed on takes the umask, not the config mode sbx keeps for itself"
    );
    assert!(
        std::fs::read_to_string(&flagged)
            .unwrap()
            .contains("mise:aqua:example/demo"),
        "the file must actually carry the bundle: {:?}",
        std::fs::read_to_string(&flagged).unwrap()
    );
}

#[test]
fn an_install_step_that_names_no_program_is_dropped_with_a_note() {
    // Left in, it would put an empty word between two `&&`s, and bash refuses the whole start-up
    // script as a syntax error before the first step runs.
    let fx = Project::new("cfg");
    fx.write_bundle("empty", "provision = []\n");
    fx.write_bundle("blank", "provision = [\"\"]\n");
    fx.write_bundle("real", "provision = [\"bash\", \"-c\", \"real-step\"]\n");
    fx.write_profile(
        "builder",
        r#"
cmd = "build"
use = ["empty", "blank", "real"]
[network]
mode = "deny"
"#,
    );
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "builder", "--json"]));
    let steps: Vec<&str> = doc["provisions"]
        .as_array()
        .expect("provisions in the view")
        .iter()
        .map(|s| s["bundle"].as_str().unwrap())
        .collect();
    assert_eq!(steps, vec!["real"], "{doc:#}");
    let notes = doc["notes"].to_string();
    for bundle in ["empty", "blank"] {
        assert!(
            notes.contains(&format!(
                "bundle `{bundle}`: ignoring `provision` — it names no program"
            )),
            "the dropped step of `{bundle}` must be said: {doc:#}"
        );
    }
}

#[test]
fn install_steps_arrive_in_use_order_and_name_the_bundle_that_declared_them() {
    // A `provision` is not merged like a key: two bundles each finish their own tool, so both are
    // carried, in the order the app named them. The bundle travels with each step because
    // everything a launch will say about it — the note before it runs, the error if it fails —
    // names it, and "an install step failed" with no author is not actionable.
    let fx = Project::new("cfg");
    fx.write_bundle(
        "alpha",
        "packages = { alpha = \"mise:aqua:example/alpha\" }\n\
         provision = [\"bash\", \"-c\", \"alpha-postinstall\"]\n",
    );
    fx.write_bundle(
        "beta",
        "packages = { beta = \"mise:aqua:example/beta\" }\n\
         provision = [\"bash\", \"-c\", \"beta-postinstall\"]\n",
    );
    fx.write_bundle(
        "plain",
        "packages = { plain = \"mise:aqua:example/plain\" }\n",
    );
    fx.write_profile(
        "orchestrator",
        r#"
cmd = "orchestrate"
use = ["beta", "plain", "alpha"]
[network]
mode = "deny"
"#,
    );

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "orchestrator", "--json"]));
    let steps = doc["provisions"]
        .as_array()
        .expect("provisions in the view");

    let named: Vec<(&str, &str)> = steps
        .iter()
        .map(|s| (s["bundle"].as_str().unwrap(), s["cmd"].as_str().unwrap()))
        .collect();
    assert_eq!(
        named,
        vec![
            ("beta", "bash -c beta-postinstall"),
            ("alpha", "bash -c alpha-postinstall"),
        ],
        "`use` order decides, and a bundle without a step contributes none:\n{doc:#}"
    );

    // The same fold is what a reader sees: the step is rendered beside the command, not buried in
    // the bundle it came from.
    let shown = String::from_utf8_lossy(
        &fx.run_ok(&["config", "show", "--app", "orchestrator"])
            .stdout,
    )
    .to_string();
    assert!(
        shown.contains("install: bash -c beta-postinstall") && shown.contains("from bundle beta"),
        "the app's resolved shape shows the step and its author:\n{shown}"
    );
}

#[test]
fn a_bundle_folds_into_a_profile_and_the_profile_still_wins() {
    // The end-to-end shape the feature exists for: an orchestrator profile names one bundle and
    // gets that tool, its environment and its egress without restating them — while everything it
    // declares itself still overrides the bundle.
    let fx = Project::new("cfg");
    fx.write_bundle(
        "demo-agent",
        r#"
packages = { demo-agent = "mise:aqua:example/demo-agent", shared-lib = "nix:jq" }
env = { DEMO_AGENT_TELEMETRY = "off" }
allow = ["{*,WS} https://api.example.com", "{GET} https://downloads.example.com"]
"#,
    );
    fx.write_profile(
        "orchestrator",
        r#"
cmd = "orchestrate"
use = ["demo-agent"]
[packages]
shared-lib = "nix:ripgrep"
[network]
mode = "deny"
allow = ["{*} https://orchestrator.example.com"]
"#,
    );

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "orchestrator", "--json"]));

    let pkg = |name: &str| {
        doc["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .map(|p| {
                format!(
                    "{}:{}",
                    p["backend"].as_str().unwrap(),
                    p["locator"].as_str().unwrap()
                )
            })
    };
    assert_eq!(
        pkg("demo-agent").as_deref(),
        Some("mise:aqua:example/demo-agent"),
        "the bundle's tool lands on the app:\n{doc:#}"
    );
    assert_eq!(
        pkg("shared-lib").as_deref(),
        Some("nix:ripgrep"),
        "but the profile's own entry beats the bundle's on the same name:\n{doc:#}"
    );

    let allow: Vec<&str> = doc["network"]["Allowlist"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(
        allow.contains(&"{*} https://orchestrator.example.com"),
        "the app keeps its own rules: {allow:?}"
    );
    assert!(
        allow.contains(&"{*,WS} https://api.example.com"),
        "and gains the bundle's, verb set intact — a `{{*}}` here would silently drop WebSocket \
         reach the bundle granted: {allow:?}"
    );
    assert!(
        doc["env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["key"] == "DEMO_AGENT_TELEMETRY"),
        "the bundle's environment lands too:\n{doc:#}"
    );
}

/// A bundle and an egress group live in files; written inline in the global config they are
/// ignored, with one warning per entry naming it.
///
/// Through the real binary, because the failure this prevents is a *silent* one: an app that names
/// an inline bundle would resolve to no packages and no rules, which `sbx config show` renders as a
/// perfectly ordinary app. The warning and the empty resolution are asserted together, so a change
/// that quietly starts honoring the inline table again fails here rather than at someone's launch.
#[test]
fn an_inline_bundle_or_group_is_ignored_in_favour_of_the_files() {
    let fx = Project::new("cfg");
    fx.write_global(
        r#"
[network]
mode = "deny"

[bundle.legacy]
packages = { legacy = "nix:hello" }
allow = ["{GET} https://legacy.example"]

[network.groups]
legacy-lane = ["lane.example"]
"#,
    );
    fx.write_profile(
        "demo",
        "cmd = \"demo\"\nuse = [\"legacy\"]\n[network]\nmode = \"deny\"\nallow = [\"@legacy-lane\"]\n",
    );

    let listed = fx.run_ok(&["bundle"]);
    let err = String::from_utf8_lossy(&listed.stderr).to_string();
    assert!(
        err.contains("[bundle.legacy]") && err.contains("bundles/<name>.toml"),
        "the ignored bundle is named, with where one lives:\n{err}"
    );
    assert!(
        err.contains("legacy-lane") && err.contains("net-groups/<name>.toml"),
        "and so is the ignored group:\n{err}"
    );
    assert!(
        !String::from_utf8_lossy(&listed.stdout).contains("legacy"),
        "the inline bundle is not listed:\n{}",
        String::from_utf8_lossy(&listed.stdout)
    );

    // What the app resolves to is the half that would otherwise be silent.
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "demo", "--json"]));
    assert!(
        doc["packages"].as_array().unwrap().is_empty(),
        "an inline bundle grafts no tool:\n{doc:#}"
    );
    assert!(
        doc["network"]["Allowlist"]["allow"]
            .as_array()
            .unwrap()
            .is_empty(),
        "…and an inline group expands to nothing:\n{doc:#}"
    );

    // The same names, filed as the files they belong in, do reach the app.
    fx.write_bundle(
        "legacy",
        "packages = { legacy = \"nix:hello\" }\nallow = [\"{GET} https://legacy.example\"]\n",
    );
    fx.write_group("legacy-lane", &["lane.example"]);
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "demo", "--json"]));
    assert!(
        doc["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "legacy"),
        "the filed bundle reaches the app:\n{doc:#}"
    );
    assert_eq!(
        doc["network"]["Allowlist"]["allow"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "…and the filed group expands beside the bundle's own rule:\n{doc:#}"
    );
}

/// The bundle counterpart of a forced profile import: a bundle already declared may carry an entry
/// added by hand on this machine, and `--force` replaces it. It must name what the incoming
/// fragment no longer declares, and keep the previous bundle in the portable form that imports back.
#[test]
fn a_forced_bundle_import_names_what_it_dropped_and_keeps_the_bundle_it_replaced() {
    let fx = Project::new("cfg");
    let frag = fx.proj.path().join("demo-agent.toml");
    std::fs::write(
        &frag,
        "allow = [\"{GET} https://api.example.com\"]\n\
         [packages]\ndemo-agent = \"nix:hello\"\n",
    )
    .unwrap();
    assert!(
        fx.run_with_path(&["bundle", "import"], &frag, &[])
            .status
            .success()
    );

    // The machine's owner adds a rule of their own to the declared bundle.
    let local = fx.proj.path().join("local.toml");
    std::fs::write(
        &local,
        "allow = [\"{GET} https://api.example.com\", \
         \"{GET} https://local.example.org\"]\n\
         [packages]\ndemo-agent = \"nix:hello\"\n",
    )
    .unwrap();
    // Its file is not named for the bundle, so `--as` says which bundle it lands on.
    assert!(
        fx.run_with_path(
            &["bundle", "import", "--force", "--as", "demo-agent"],
            &local,
            &[]
        )
        .status
        .success()
    );

    // Re-importing the pristine fragment drops that rule — and says so, by name.
    let forced = fx.run_with_path(&["bundle", "import", "--force"], &frag, &[]);
    assert!(forced.status.success());
    let err = String::from_utf8_lossy(&forced.stderr).to_string();
    assert!(
        err.contains("local.example.org"),
        "the dropped rule must be named:\n{err}"
    );
    let replaced = "replaced bundle `demo-agent`";
    assert!(
        err.contains(replaced) && err.contains("demo-agent.toml.replaced"),
        "the kept fragment must be named:\n{err}"
    );

    // The kept fragment is portable: importing it back restores the entry.
    let kept = fx
        .config_home
        .path()
        .join("sbx/bundles/demo-agent.toml.replaced");
    assert!(kept.exists(), "the previous bundle must be kept");
    // Owner-only, like the config it is a verbatim copy of: under the umask's mode the snapshot,
    // which carries the same `[secret]` locators and per-machine rules, would be readable by anyone
    // with the directory.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the kept fragment must be owner-only, not the umask's answer"
        );
    }
    assert!(
        fx.run_with_path(
            &["bundle", "import", "--force", "--as", "demo-agent"],
            &kept,
            &[]
        )
        .status
        .success()
    );
    let listed = fx.run_ok(&["bundle", "demo-agent"]);
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("local.example.org"),
        "re-importing the kept fragment restores the entry"
    );

    // A re-import that changes nothing keeps no copy and reports no loss: `local.toml` now declares
    // exactly what the config holds.
    std::fs::remove_file(&kept).unwrap();
    let again = fx.run_with_path(
        &["bundle", "import", "--force", "--as", "demo-agent"],
        &local,
        &[],
    );
    assert!(again.status.success());
    assert!(
        !kept.exists(),
        "an identical re-import must not keep a copy"
    );
    assert!(
        !String::from_utf8_lossy(&again.stderr).contains(replaced),
        "an identical re-import must report no loss"
    );
}

/// A forced import that loses nothing but declares MORE names what it added — the side that widens.
///
/// The shipped fragments gain settings over time, a `shared_credential` group for one. A config
/// imported without it leaves the app it belongs to refusing its own account API as an outbound
/// leak, so re-importing the shipped bundle has to announce the group, and not call it a fragment
/// that differs only in its layout.
#[test]
fn a_forced_bundle_import_names_what_the_incoming_fragment_adds() {
    let fx = Project::new("cfg");
    let before = fx.proj.path().join("before.toml");
    std::fs::write(&before, "allow = [\"{GET} https://api.example.com\"]\n").unwrap();
    assert!(
        fx.run_with_path(&["bundle", "import", "--as", "demo-agent"], &before, &[])
            .status
            .success()
    );

    // The same bundle, one security field richer: where a credential the cage signed in for may
    // travel. Nothing is lost, so a warning that looked at losses alone would call the whole thing
    // a layout difference.
    let after = fx.proj.path().join("after.toml");
    std::fs::write(
        &after,
        "allow = [\"{GET} https://api.example.com\"]\n\
         shared_credential = [[\"api.example.com\", \"app.example.com\"]]\n",
    )
    .unwrap();
    let forced = || {
        let forced = fx.run_with_path(
            &["bundle", "import", "--force", "--as", "demo-agent"],
            &after,
            &[],
        );
        assert!(forced.status.success());
        String::from_utf8_lossy(&forced.stderr).into_owned()
    };
    let reflow = "differs only in comments or layout";
    let err = forced();
    assert!(
        err.contains("shared_credential") && !err.contains(reflow),
        "the added group must be named rather than read as a reflow:\n{err}"
    );
    // The same settings under a comment are what that phrase is for.
    let commented = format!("# a comment\n{}", std::fs::read_to_string(&after).unwrap());
    std::fs::write(&after, commented).unwrap();
    let err = forced();
    assert!(
        err.contains(reflow) && !err.contains("shared_credential"),
        "a comment is no setting:\n{err}"
    );
    // An entry that goes from a list to the one beside it widens as much, though its line is the same.
    let lists = |mute: &str, allow: &str| {
        format!(
            "mute = [\n  \"{{GET}} https://c.example.com\",\n{mute}]\nallow = [\n  \"{{GET}} https://api.example.com\",\n{allow}]\n\
             shared_credential = [[\"api.example.com\", \"app.example.com\"]]\n"
        )
    };
    let entry = "  \"{GET} https://b.example.com\",\n";
    let import = |text: &str| {
        std::fs::write(&after, text).unwrap();
        fx.run_with_path(
            &["bundle", "import", "--force", "--as", "demo-agent"],
            &after,
            &[],
        )
    };
    assert!(import(&lists(entry, "")).status.success());
    let moved = import(&lists("", entry));
    let err = String::from_utf8_lossy(&moved.stderr).to_string();
    assert!(
        err.contains(
            "declares 1 setting the previous one did not (`allow: \"{GET} https://b.example.com\"`)"
        ),
        "the entry must be named where it now is:\n{err}"
    );
    // And it reaches the listing the warning sends the reader to.
    let listed = fx.run_ok(&["bundle", "demo-agent"]);
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("api.example.com, app.example.com"),
        "the listing must name the hosts the group covers"
    );
}

#[test]
fn sbx_bundle_import_export_round_trips_and_the_imported_bundle_is_usable() {
    // The portability loop, end to end: a fragment someone else wrote is imported into the global
    // config, listed, re-exported, and — the point of importing it — actually applies to an app
    // that names it. A round-trip that could not then be *used* would be a nice no-op.
    let fx = Project::new("cfg");
    let frag = fx.proj.path().join("demo-agent.toml");
    std::fs::write(
        &frag,
        r#"
packages = { demo-agent = "mise:aqua:example/demo-agent" }
allow = ["{*,WS} https://api.example.com"]
"#,
    )
    .unwrap();

    let imp = fx.run_with_path(&["bundle", "import"], &frag, &[]);
    assert!(
        imp.status.success(),
        "{}",
        String::from_utf8_lossy(&imp.stderr)
    );
    assert!(
        String::from_utf8_lossy(&imp.stderr).contains("egress"),
        "an import that grants egress says so: {}",
        String::from_utf8_lossy(&imp.stderr)
    );

    // A second import of the same name is refused, and writes nothing.
    let clash = fx.run_with_path(&["bundle", "import"], &frag, &[]);
    assert!(!clash.status.success());
    assert!(
        String::from_utf8_lossy(&clash.stderr).contains("the bundle 'demo-agent' already exists"),
        "the refusal names what collided: {}",
        String::from_utf8_lossy(&clash.stderr)
    );

    let doc = common::json_of(&fx.run_ok(&["bundle", "--json"]));
    assert_eq!(doc["bundles"][0]["name"], "demo-agent");

    // Re-exporting yields a fragment that imports again — so a bundle can travel machine to machine.
    let exported = fx.run(&["bundle", "export", "demo-agent"]);
    assert!(exported.status.success());
    let text = String::from_utf8_lossy(&exported.stdout).to_string();
    assert!(
        text.contains("mise:aqua:example/demo-agent") && !text.contains("[bundle."),
        "the export carries the bundle at the top level, named by nothing but its file: {text}"
    );

    // And it applies: a profile naming it gets the tool and the egress rule, verbs intact.
    fx.write_profile(
        "orchestrator",
        "cmd = \"orchestrate\"\nuse = [\"demo-agent\"]\n[network]\nmode = \"deny\"\n",
    );
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "orchestrator", "--json"]));
    assert!(
        doc["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "demo-agent"),
        "the imported bundle reaches a launch:\n{doc:#}"
    );
    let allow: Vec<&str> = doc["network"]["Allowlist"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(
        allow.contains(&"{*,WS} https://api.example.com"),
        "{allow:?}"
    );
}

#[test]
fn a_bundle_credential_is_dropped_when_the_app_has_no_filtering_posture() {
    // The one interaction where the fold and the secret-posture check meet. Under a non-filtering
    // posture the fold already drops the bundle's egress rules silently (they are redundant), so a
    // credential surviving into that cage would be the worst pairing available: no allowlist
    // bounding the destination, and a key to send. It must be dropped by the posture re-check, and
    // said out loud — the same note a directly-declared secret gets.
    let fx = Project::new("cfg");
    fx.write_bundle(
        "keyed",
        r#"
packages = { demo = "mise:aqua:example/demo" }
allow = ["{*} https://api.example.com"]
[secret."api.example.com"]
from = "env://DEMO_KEY"
header = "x-api-key"
type = "raw"
"#,
    );
    fx.write_profile(
        "wide",
        "cmd = \"x\"\nuse = [\"keyed\"]\nnetwork = \"shared\"\n",
    );
    fx.write_profile(
        "narrow",
        "cmd = \"x\"\nuse = [\"keyed\"]\n[network]\nmode = \"deny\"\n",
    );

    #[track_caller]
    fn read(fx: &Project, app: &str) -> serde_json::Value {
        common::json_of(&fx.run_ok(&["config", "show", "--app", app, "--json"]))
    }

    let wide = read(&fx, "wide");
    assert_eq!(wide["network"], serde_json::json!("Shared"));
    assert!(
        wide["secrets"].as_array().unwrap().is_empty()
            && wide["secrets_inherited"].as_u64() == Some(0),
        "no credential reaches a cage with no allowlist to bound it:\n{wide:#}"
    );
    assert!(
        format!("{}", wide["notes"]).contains("filtering network posture"),
        "and the drop is stated, not silent: {}",
        wide["notes"]
    );

    // The witness: the same bundle under an allowlist *does* inject — so the assertion above is
    // pinned on the posture, not on a bundle secret being unreachable for some other reason.
    let narrow = read(&fx, "narrow");
    assert_eq!(
        narrow["secrets"].as_array().map(Vec::len),
        Some(1),
        "under a filtering posture the bundle's credential is injected:\n{narrow:#}"
    );
}

#[test]
fn a_bundle_deny_entry_with_no_table_refuses_its_app_where_the_posture_filters() {
    // A bundle's `deny` entry lands only in the app's own `[network]` table. Without one it is left
    // out, which opens the host it closed wherever the posture filters: under a global `deny`
    // whose `allow` rule it carved an exception from, and under an app's `network = "allow"`
    // written as a string. Both refuse the app, and so does a `use` naming no bundle, since what
    // it carried is not known. The fix each refusal names is calibrated below: written as it says,
    // the entry denies and the app runs under the posture it ran under before.
    let fx = Project::new("cfg");
    fx.write_global("[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n");
    fx.write_bundle("block", "deny = [\"tracker.example.com\"]\n");
    fx.write_profile("inherits", "cmd = \"x\"\nuse = [\"block\"]\n");
    fx.write_profile(
        "bare",
        "cmd = \"x\"\nuse = [\"block\"]\nnetwork = \"allow\"\n",
    );
    fx.write_profile(
        "wide",
        "cmd = \"x\"\nuse = [\"block\"]\nnetwork = \"shared\"\n",
    );
    fx.write_profile(
        "missing",
        "cmd = \"x\"\nuse = [\"blokc\"]\n[network]\nmode = \"deny\"\n",
    );
    let ask = |app: &str, url: &str| {
        let out = fx.run(&["test", "net", "--app", app, url]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };
    let tracker = "https://tracker.example.com";

    for (app, mode, fix) in [
        (
            "inherits",
            "deny",
            "with `mode = \"deny\"` and the rules it relies on",
        ),
        ("bare", "allow", "`[network] mode = \"allow\"`"),
    ] {
        let (code, text) = ask(app, tracker);
        assert_eq!(code, Some(2), "{app}: refused:\n{text}");
        assert!(
            text.contains("`tracker.example.com`")
                && text.contains(&format!("run under `{mode}`"))
                && text.contains(fix),
            "{app}: the refusal names the entry, the posture and the fix:\n{text}"
        );
    }
    let (code, text) = ask("missing", tracker);
    assert_eq!(
        code,
        Some(2),
        "a bundle not declared refuses its app:\n{text}"
    );
    assert!(
        text.contains("blokc") && text.contains("not declared"),
        "{text}"
    );
    let (code, text) = ask("wide", tracker);
    assert_eq!(
        code,
        Some(0),
        "under `shared` the entry changes nothing:\n{text}"
    );

    // Each fix, written as its refusal says.
    fx.write_profile(
        "inherits",
        "cmd = \"x\"\nuse = [\"block\"]\n[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n",
    );
    fx.write_profile(
        "bare",
        "cmd = \"x\"\nuse = [\"block\"]\n[network]\nmode = \"allow\"\n",
    );
    for (app, mode, neighbour) in [
        ("inherits", "deny", "https://api.example.com"),
        ("bare", "allow", "https://other.test"),
    ] {
        let (code, text) = ask(app, tracker);
        assert_eq!(code, Some(0), "{app}: answered:\n{text}");
        assert!(
            text.contains(&format!("network (app {app}): {mode} ")) && text.contains("DENIED"),
            "{app}: the entry denies, under the same posture:\n{text}"
        );
        let (_, text) = ask(app, neighbour);
        assert!(
            text.contains("ALLOWED"),
            "{app}: and the posture still lets the rest through:\n{text}"
        );
    }
}

#[test]
fn a_bundle_allow_entry_a_string_posture_leaves_out_is_said_and_the_app_still_answers() {
    // An `allow` entry left out only narrows, so the app is not refused: it answers under the
    // posture it wrote, and is told the entry was left out and which table applies it. The fix,
    // written as the note says, lets the host through and says nothing more.
    let fx = Project::new("cfg");
    fx.write_bundle("reach", "allow = [\"api.example.com\"]\n");
    fx.write_profile(
        "strict",
        "cmd = \"x\"\nuse = [\"reach\"]\nnetwork = \"deny\"\n",
    );
    let ask = || {
        let out = fx.run(&["test", "net", "--app", "strict", "https://api.example.com"]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };
    let note = "`[network] mode = \"deny\"`";

    let (code, text) = ask();
    assert_eq!(code, Some(0), "answered, not refused:\n{text}");
    assert!(
        text.contains("`network = \"deny\"`") && text.contains(note) && text.contains("DENIED"),
        "the entry is left out, and said, with the table that applies it:\n{text}"
    );

    fx.write_profile(
        "strict",
        "cmd = \"x\"\nuse = [\"reach\"]\n[network]\nmode = \"deny\"\n",
    );
    let (code, text) = ask();
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("ALLOWED") && !text.contains(note),
        "written as the note says, the entry applies and nothing is said:\n{text}"
    );
}

#[test]
fn a_bundle_loss_a_trusted_project_posture_replaces_does_not_stop_the_app() {
    // A trusted project whose `[app.demo.network]` names a `mode` rebuilds the app's network from
    // that table alone, so a bundle `deny` entry the profile's string posture could not take is
    // dropped as one in a profile table would be: the app answers under the project's posture,
    // with no refusal naming a profile table that would change nothing. The host it closed is
    // open there, so the entry is named against the project, in `test net` and `config show`. A
    // mode-less project table amends the profile's posture instead, and the entry lost below it
    // still stops the app.
    let fx = Project::new("cfg");
    fx.write_bundle("block", "deny = [\"tracker.example.com\"]\n");
    let ask = || {
        let out = fx.run(&[
            "test",
            "net",
            "--app",
            "demo",
            "https://tracker.example.com",
        ]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };

    fx.write_profile(
        "demo",
        "cmd = \"x\"\nuse = [\"block\"]\nnetwork = \"deny\"\n",
    );
    fx.write_project("[app.demo.network]\nmode = \"allow\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let note = ".sbx.toml [app.demo]: this `network` posture replaces the one below it";
    let (code, text) = ask();
    assert_eq!(
        code,
        Some(0),
        "answered under the project's posture:\n{text}"
    );
    assert!(
        text.contains("network (app demo): allow ")
            && text.contains("ALLOWED")
            && text.contains(note)
            && text.contains("`tracker.example.com`")
            && !text.contains("no table to land in"),
        "the host is open, and the entry is named against the project:\n{text}"
    );
    let shown = fx.run_ok(&["config", "show", "--app", "demo"]);
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&shown.stdout),
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(
        shown.contains(note) && shown.contains("`tracker.example.com`"),
        "`config show` names it too:\n{shown}"
    );

    fx.write_profile(
        "demo",
        "cmd = \"x\"\nuse = [\"block\"]\nnetwork = \"allow\"\n",
    );
    fx.write_project("[app.demo.network]\nallow = [\"other.test\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let (code, text) = ask();
    assert_eq!(
        code,
        Some(2),
        "an amending table keeps the loss below it:\n{text}"
    );
    assert!(
        text.contains("`tracker.example.com`") && text.contains("run under `allow`"),
        "{text}"
    );
}

#[test]
fn a_profile_deny_rule_a_trusted_project_posture_replaces_is_named_on_the_app() {
    // The profile closes a host inside its own table; a trusted project writes `mode = "allow"` for
    // the app, which replaces that table whole and opens the host. The app still runs as the
    // project wrote it, and the rule it dropped is named, in `config show` and `test net`. Written
    // as the note says, in the project's table, the rule applies again and nothing is said.
    let fx = Project::new("cfg");
    fx.write_profile(
        "demo",
        "cmd = \"x\"\n[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
         deny = [\"tracker.example.com\"]\n",
    );
    let both = |args: &[&str]| {
        let out = fx.run(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };
    let net = [
        "test",
        "net",
        "--app",
        "demo",
        "https://tracker.example.com",
    ];
    let show = ["config", "show", "--app", "demo"];
    let note = ".sbx.toml [app.demo]: this `network` posture replaces the one below it rather \
                than adding to it, so `deny` rules the layer below carried do not apply to this \
                app: `https://tracker.example.com`";

    fx.write_project("[app.demo.network]\nmode = \"allow\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let (code, text) = both(&net);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("ALLOWED") && text.contains(note),
        "the host is open, and the rule is named:\n{text}"
    );
    let (code, shown) = both(&show);
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains(note), "`config show` names it too:\n{shown}");

    fx.write_project("[app.demo.network]\nmode = \"allow\"\ndeny = [\"tracker.example.com\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let (code, text) = both(&net);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("DENIED") && !text.contains("do not apply to this app"),
        "re-declared as the note says, the rule applies and nothing is said:\n{text}"
    );
}

#[test]
fn a_global_deny_rule_a_trusted_project_network_replaces_is_named() {
    // The global config closes a host; a trusted project's `[network]` writes `mode = "allow"`,
    // which replaces the global table whole and opens the host. The launch still runs as the
    // project wrote it, and the rule it dropped is named, in `config show` and `test net`.
    let fx = Project::new("cfg");
    fx.write_global(
        "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
         deny = [\"tracker.example.com\"]\n",
    );
    fx.write_project("[network]\nmode = \"allow\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let both = |args: &[&str]| {
        let out = fx.run(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };
    let note = ".sbx.toml: this `network` posture replaces the one below it rather than adding \
                to it, so `deny` rules the layer below carried do not apply to this project: \
                `https://tracker.example.com`";

    let (code, text) = both(&["test", "net", "https://tracker.example.com"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("ALLOWED") && text.contains(note),
        "the host is open, and the rule is named:\n{text}"
    );
    let (code, shown) = both(&["config", "show"]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains(note), "`config show` names it too:\n{shown}");
}

#[test]
fn a_global_deny_rule_an_app_profile_network_replaces_is_named() {
    // The global config closes a host; an app profile writes `mode = "allow"` of its own, which
    // replaces the baseline for that app and opens the host there. The app still runs as its
    // profile wrote it, and the rule it dropped is named, in `config show --app` and `test net`.
    let fx = Project::new("cfg");
    fx.write_global(
        "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
         deny = [\"tracker.example.com\"]\n",
    );
    fx.write_profile("demo", "cmd = \"x\"\n[network]\nmode = \"allow\"\n");
    let both = |args: &[&str]| {
        let out = fx.run(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };
    let note = "apps/demo.toml: this `network` posture replaces the one below it rather than \
                adding to it, so `deny` rules the layer below carried do not apply to this app: \
                `https://tracker.example.com`";

    let (code, text) = both(&[
        "test",
        "net",
        "--app",
        "demo",
        "https://tracker.example.com",
    ]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("ALLOWED") && text.contains(note),
        "the host is open for the app, and the rule is named:\n{text}"
    );
    let (code, shown) = both(&["config", "show", "--app", "demo"]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains(note),
        "`config show --app` names it too:\n{shown}"
    );
}

#[test]
fn an_untrusted_project_cannot_use_a_bundle_to_graft_trusted_egress_onto_its_app() {
    // The flagship property, on the `use` axis: a bundle is declared in the *global* config and
    // carries egress rules and credentials, so an untrusted project naming one would be choosing
    // which trusted reach to graft onto an app it controls. Dropped until the project is trusted,
    // and the drop is reported where someone inspecting that app will read it.
    let fx = Project::new("cfg");
    fx.write_bundle(
        "demo-agent",
        r#"
packages = { demo-agent = "mise:aqua:example/demo-agent" }
allow = ["{*} https://api.example.com"]
"#,
    );
    fx.write_project(
        r#"
[app.sneaky]
cmd = "whatever"
use = ["demo-agent"]
[app.sneaky.network]
mode = "deny"
"#,
    );

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "sneaky", "--json"]));
    assert!(
        doc["packages"].as_array().unwrap().is_empty(),
        "an untrusted project's `use` grafts no tool:\n{doc:#}"
    );
    let notes = format!("{}", doc["notes"]);
    assert!(
        notes.contains("ignoring `use`") && notes.contains("demo-agent"),
        "and the drop is a per-app note naming the bundle, not silence: {notes}"
    );

    // Trusting the project applies exactly what was withheld — so the assertion above is pinned on
    // the trust gate, not on the bundle being unreachable for some unrelated reason.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "sneaky", "--json"]));
    assert!(
        doc["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "demo-agent"),
        "once trusted, the same `use` applies:\n{doc:#}"
    );
}

#[test]
fn sbx_app_rm_of_an_absent_profile_points_at_sbx_toml() {
    let fx = Project::new("cfg");
    let out = fx.run(&["app", "rm", "nope"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sbx.toml"));
}

#[test]
fn sbx_app_rm_takes_several_names_and_one_failure_spares_the_rest() {
    let fx = Project::new("cfg");
    fx.write_profile("demo-one", "cmd = \"demo-app\"\n");
    fx.write_profile("demo-two", "cmd = \"demo-app\"\n");

    // Three names with an absent one in the middle: the two profiles that exist are removed, the
    // absent one is reported, and the call carries a non-zero exit without stopping at it.
    let out = fx.run(&["app", "rm", "demo-one", "demo-absent", "demo-two"]);
    assert!(
        !out.status.success(),
        "an absent profile must colour the exit code: {out:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no imported profile 'demo-absent'"),
        "the failing name is not the one reported: {out:?}"
    );
    let profiles = fx.config_home.path().join("sbx/apps");
    assert!(
        !profiles.join("demo-one.toml").exists(),
        "the profile named before the failing one was not removed"
    );
    assert!(
        !profiles.join("demo-two.toml").exists(),
        "the failing name stopped the batch — the name after it was skipped"
    );
}

#[test]
fn sbx_app_rm_rejects_an_invalid_name_before_removing_anything() {
    let fx = Project::new("cfg");
    fx.write_profile("demo-one", "cmd = \"demo-app\"\n");

    // A path-shaped name is a usage error, and it is caught before the valid name ahead of it is
    // acted on: a removal is destructive, so a typo at the end must not cost the names before it.
    let out = fx.run(&["app", "rm", "demo-one", "../escape"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an invalid app name is a usage error: {out:?}"
    );
    assert!(
        fx.config_home
            .path()
            .join("sbx/apps/demo-one.toml")
            .exists(),
        "a profile was removed before the invalid name was rejected"
    );
}

#[test]
fn config_get_set_unset_round_trip() {
    let fx = Project::new("cfg");
    // set creates the file; get reads it back; unset removes it; get then exits 1.
    assert!(
        fx.run(&["config", "set", "env.FOO", "bar"])
            .status
            .success()
    );
    let got = fx.run(&["config", "get", "env.FOO"]);
    assert!(got.status.success());
    assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), "bar");

    assert!(fx.run(&["config", "unset", "env.FOO"]).status.success());
    let missing = fx.run(&["config", "get", "env.FOO"]);
    assert_eq!(
        missing.status.code(),
        Some(1),
        "an unset key exits 1 (distinct from a usage error)"
    );
}

#[test]
fn config_set_preserves_comments_and_warns_when_it_re_arms_trust() {
    let fx = Project::new("cfg");
    fx.write_project("# a comment to keep\nnixpkgs = \"nixos-23.11\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["config", "set", "nixpkgs", "nixos-24.05"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("re-armed the trust gate"),
        "a write to a trusted file must warn:\n{stderr}"
    );
    assert!(stderr.contains("sbx trust"), "and point at re-trusting");

    let after = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        after.contains("# a comment to keep"),
        "comment kept:\n{after}"
    );
    assert!(
        after.contains("nixpkgs = \"nixos-24.05\""),
        "value set:\n{after}"
    );
}

#[test]
fn config_set_with_trust_applies_a_security_field_at_once() {
    let fx = Project::new("cfg");
    // Setting a security field then trusting in one step: the resolved view honors it.
    let out = fx.run(&["config", "set", "network", "none", "--trust"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("trusted"),
        "--trust should report the file is now trusted"
    );

    let view = fx.run_ok(&["config", "show"]);
    assert!(
        String::from_utf8_lossy(&view.stdout).contains("network: none"),
        "the trusted security field must apply:\n{}",
        String::from_utf8_lossy(&view.stdout)
    );
}

#[test]
fn config_set_a_security_field_on_an_untrusted_project_is_noted_and_withheld() {
    let fx = Project::new("cfg");
    let out = fx.run(&["config", "set", "network", "none"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("security field"),
        "an untrusted security write should note it needs trust"
    );
    // And the launch would not honor it: the resolved view still shows the default.
    let view = fx.run_ok(&["config", "show"]);
    assert!(
        String::from_utf8_lossy(&view.stdout).contains("network: deny"),
        "an untrusted network choice is withheld"
    );
}

/// A project config, or a `-c <file>` target, whose path is not valid UTF-8 can hold no trust, so
/// `--trust` there is refused before anything is written: by the four key-writing verbs, whether a
/// config is there yet or not, and by `config edit` before the editor opens. Each refusal names the
/// two ways that work, the same command without `--trust` and `--global` for a security field,
/// rather than `sbx trust` or `sbx config edit --trust`, which refuse that path too: `--global`
/// alone would do nothing for a removal from the project's file. A write or an edit without
/// `--trust` that leaves a security field says it never applies there rather than sending the user
/// to `sbx trust`.
#[test]
fn a_trusted_write_where_no_trust_can_be_recorded_is_refused_before_it_writes() {
    use std::os::unix::ffi::OsStrExt as _;
    let fx = Project::new("cfg");
    let fresh = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xff"));
    let configured = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xfe"));
    let elsewhere = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"d\xfc"));
    for dir in [&fresh, &configured, &elsewhere] {
        std::fs::create_dir(dir).unwrap();
    }
    let config = "[env]\nA = \"1\"\n\n[fs]\ndeny = [\"x\"]\n";
    std::fs::write(configured.join(".sbx.toml"), config).unwrap();
    // An editor that leaves a mark when it runs: the refusal must come before it opens. It is run
    // from a directory under the project, so it is named, and leaves its mark, one level up.
    let editor = format!(".{}", fx.stage_editor("#!/bin/sh\n: > ../editor-opened\n"));
    let opened = fx.proj.path().join("editor-opened");

    let set = ["config", "set", "network.stats", "false", "--trust"];
    let add = ["config", "add", "fs.deny", "y", "--trust"];
    let rm = ["config", "rm", "fs.deny", "x", "--trust"];
    let unset = ["config", "unset", "env.A", "--trust"];
    let edit = ["config", "edit", "--trust", "--yes"];
    let mut outs = Vec::new();
    for (dir, place) in [
        (&fresh, "in a fresh project"),
        (&configured, "beside a config"),
    ] {
        for args in [&set[..], &add[..], &rm[..], &unset[..]] {
            outs.push((format!("{args:?} {place}"), fx.run_in(dir, args)));
        }
        let out = fx
            .cmd_in(dir, &edit)
            .env_remove("VISUAL")
            .env("EDITOR", &editor)
            .output()
            .expect("spawn sbx");
        outs.push((format!("{edit:?} {place}"), out));
    }
    // Named with `-c`, a project's config is gated as the project's own is: a launch from its
    // directory reads it under its marker.
    let target = elsewhere.join(".sbx.toml");
    let out = fx
        .cmd(&set)
        .arg("-c")
        .arg(&target)
        .output()
        .expect("spawn sbx");
    outs.push((format!("{set:?} -c <file>"), out));
    let failed: Vec<String> = outs
        .iter()
        .filter_map(|(what, out)| {
            let err = String::from_utf8_lossy(&out.stderr);
            (out.status.code() != Some(1)
                || !err.contains("not valid UTF-8")
                || !err.contains("without `--trust`")
                || !err.contains("--global")
                || err.contains("sbx trust")
                || err.contains("config edit --trust"))
            .then(|| format!("{what}: exit {:?}\n{err}", out.status.code()))
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(
        !fresh.join(".sbx.toml").exists() && !target.exists(),
        "a config was written where no trust can be recorded"
    );
    assert_eq!(
        std::fs::read_to_string(configured.join(".sbx.toml")).unwrap(),
        config,
        "the config was changed where no trust can be recorded"
    );
    assert!(!opened.exists(), "the editor opened before the refusal");

    // Without `--trust` the write goes through, and a security field says it never applies there.
    let out = fx.run_in(&configured, &["config", "set", "network.stats", "false"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success()
            && err.contains("never applies")
            && err.contains("--global")
            && !err.contains("sbx trust"),
        "exit {:?}\n{err}",
        out.status.code()
    );
    // And `config edit` without `--trust` opens the editor there as anywhere else, then says the
    // same of the security field the file now holds.
    let out = fx
        .cmd_in(&configured, &["config", "edit"])
        .env_remove("VISUAL")
        .env("EDITOR", &editor)
        .output()
        .expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success()
            && opened.exists()
            && err.contains("never apply")
            && err.contains("--global")
            && !err.contains("sbx trust"),
        "exit {:?}\n{err}",
        out.status.code()
    );
    // Where trust can be recorded, the note still sends the user to `sbx trust`.
    let out = fx.run(&["config", "set", "network.stats", "false"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && err.contains("sbx trust") && !err.contains("never applies"),
        "exit {:?}\n{err}",
        out.status.code()
    );

    // A global config is trusted by location, so a path of its that is not valid UTF-8 refuses
    // nothing: `--trust` there is only noted as not needed.
    let home = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"c\xfd"));
    std::fs::create_dir(&home).unwrap();
    for args in [
        &["config", "set", "timezone", "UTC", "-g", "--trust"][..],
        &["config", "edit", "-g", "--trust", "--yes"][..],
    ] {
        let out = fx
            .cmd_in(&configured, args)
            .env("XDG_CONFIG_HOME", &home)
            .env_remove("VISUAL")
            .env("EDITOR", "true")
            .output()
            .expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && err.contains("trusted by location"),
            "{args:?}: exit {:?}\n{err}",
            out.status.code()
        );
    }
}

#[test]
fn config_path_reports_the_target_file_per_scope() {
    let fx = Project::new("cfg");
    // An explicit scope prints a single bare path — the scripting contract.
    let local = fx.run(&["config", "path", "--local"]);
    assert!(local.status.success());
    assert!(
        String::from_utf8_lossy(&local.stdout)
            .trim()
            .ends_with(".sbx.toml")
    );

    let global = fx.run(&["config", "path", "--global"]);
    assert!(global.status.success());
    let g = String::from_utf8_lossy(&global.stdout);
    assert!(
        g.contains("sbx.toml") && !g.contains(".sbx.toml"),
        "global path:\n{g}"
    );
}

#[test]
fn config_path_lists_the_resolution_order_by_default() {
    let fx = Project::new("cfg");

    // No files exist yet (the common first-run state): the overview still succeeds and lists both
    // layers as absent, rather than printing one bare path that does not exist.
    let out = fx.run(&["config", "path"]);
    assert!(out.status.success(), "the overview must exit 0");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("resolution order"), "header missing:\n{s}");
    assert!(
        s.contains("global") && s.contains("project"),
        "layers:\n{s}"
    );
    assert_eq!(s.matches("(absent)").count(), 2, "both absent:\n{s}");
    assert!(!s.contains("(present)"), "nothing present yet:\n{s}");

    // The project line must carry exactly the path `--local` targets — the overview is derived from
    // the same primitive, so they can never disagree.
    let local = fx.run_ok(&["config", "path", "--local"]);
    let local_path = String::from_utf8_lossy(&local.stdout).trim().to_string();
    assert!(s.contains(&local_path), "project line vs --local:\n{s}");

    // Once both files exist, each layer reads present.
    fx.write_global("env.A = \"1\"\n");
    fx.write_project("env.B = \"2\"\n");
    let out = fx.run_ok(&["config", "path"]);
    let s = String::from_utf8_lossy(&out.stdout);
    assert_eq!(s.matches("(present)").count(), 2, "both present:\n{s}");
    assert!(!s.contains("(absent)"), "none absent now:\n{s}");
}

#[test]
fn config_set_global_creates_a_missing_config_dir() {
    // A fresh fixture has no <config>/sbx/ directory yet: the first `set --global` must create it,
    // not fail to write.
    let fx = Project::new("cfg");
    let out = fx.run(&["config", "set", "env.G", "1", "--global"]);
    assert!(
        out.status.success(),
        "set --global on a fresh config dir:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = fx.run(&["config", "get", "env.G", "--global"]);
    assert!(got.status.success());
    assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), "1");
}

#[test]
fn config_set_into_a_non_scalar_field_is_refused() {
    let fx = Project::new("cfg");
    fx.write_project("binds = [\"/tmp\"]\n");
    let out = fx.run(&["config", "set", "binds", "/var"]);
    assert!(
        !out.status.success(),
        "setting an array as a scalar must fail"
    );
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        err.contains("edit") && err.contains("config add"),
        "the error should name the ways out, `edit` included: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap(),
        "binds = [\"/tmp\"]\n",
        "a refused set leaves the list intact"
    );
}

#[test]
fn config_show_lists_declared_operations_only_once_trusted() {
    // `sbx task ls` reads a *running* session, so without this static surface the only way to learn
    // that a `[task]` block survived validation would be to launch one. It is also trust-gated, and
    // this pins both halves — invisible until trusted, listed with its origin after.
    let fx = Project::new("cfg");
    fx.write_project(
        "[task.build]\ndescription = \"Build the project\"\ncmd = [\"cargo\", \"build\"]\n\n\
         [task.fmt]\ncmd = [\"cargo\", \"fmt\"]\n",
    );

    let untrusted = fx.run_ok(&["config", "show"]);
    assert!(
        !String::from_utf8_lossy(&untrusted.stdout).contains("tasks ("),
        "an untrusted project declares no operation: {}",
        String::from_utf8_lossy(&untrusted.stdout)
    );

    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let shown = fx.run_ok(&["config", "show"]);
    let text = String::from_utf8_lossy(&shown.stdout);
    assert!(
        text.contains("tasks (declared operations a cage may run):"),
        "the section appears once trusted:\n{text}"
    );
    assert!(
        text.contains("build") && text.contains("Build the project") && text.contains("fmt"),
        "both operations, described where they say so:\n{text}"
    );
    // The command stays out: `sbx task show` is where the whole contract is read.
    assert!(
        !text.contains("cargo build"),
        "the argv must not appear in the config view:\n{text}"
    );

    // The JSON carries the same, with `null` for a missing description — absent is not empty.
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    let tasks = doc["tasks"].as_array().expect("tasks array");
    assert_eq!(tasks.len(), 2, "{tasks:?}");
    assert_eq!(tasks[0]["name"], "build");
    assert_eq!(tasks[0]["origin"], "project");
    assert!(tasks[1]["description"].is_null(), "{:?}", tasks[1]);
}

#[test]
fn config_set_add_and_rm_edit_a_list_through_the_real_binary() {
    // The list half of the config verbs, end to end: `set` replaces a whole list from a TOML array,
    // `add`/`rm` move one entry without restating the rest, and a no-op says so. The no-op case is
    // the one worth an e2e rather than a unit test: it must leave the file (and therefore its trust
    // marker) untouched, which is what keeps a repeated command from disarming a trusted config.
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let read = || std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();

    assert!(
        fx.run(&["config", "set", "fs.deny", r#"[".env", "old.key"]"#])
            .status
            .success()
    );
    assert!(
        read().contains(r#"deny = [".env", "old.key"]"#),
        "a TOML array sets the whole list:\n{}",
        read()
    );

    assert!(
        fx.run(&["config", "rm", "fs.deny", "old.key"])
            .status
            .success()
    );
    assert!(
        fx.run(&["config", "add", "fs.deny", "secrets/"])
            .status
            .success()
    );
    assert!(
        read().contains(r#"deny = [".env", "secrets/"]"#),
        "add/rm move one entry and leave the rest:\n{}",
        read()
    );
    // The key set before any of this is still there: these verbs edit one list, not the file.
    assert!(read().contains("nixpkgs = \"nixos-23.11\""), "{}", read());

    let before = read();
    let noop = fx.run(&["config", "add", "fs.deny", "secrets/"]);
    assert!(noop.status.success(), "a redundant add is not an error");
    assert!(
        String::from_utf8_lossy(&noop.stdout).contains("no change"),
        "the no-op is reported: {}",
        String::from_utf8_lossy(&noop.stdout)
    );
    assert_eq!(read(), before, "a no-op add must not touch the file");

    // An egress rule carries a posture, so `add` names the verb that sets one; `rm` still works.
    let redirected = fx.run(&["config", "add", "network.allow", "api.example.com"]);
    assert!(
        !redirected.status.success(),
        "an egress add is refused here"
    );
    assert!(
        String::from_utf8_lossy(&redirected.stderr).contains("sbx net allow"),
        "it must name the verb: {}",
        String::from_utf8_lossy(&redirected.stderr)
    );
}

#[test]
fn config_edit_runs_the_editor_and_warns_when_it_re_arms_trust() {
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // A non-interactive "editor": a script that appends a line to its file argument, standing in
    // for a real $EDITOR so the test stays headless.
    let editor = fx.stage_editor("#!/bin/sh\nprintf '\\n[env]\\nEDITED = \"yes\"\\n' >> \"$1\"\n");

    let out = fx
        .cmd(&["config", "edit"])
        .env("EDITOR", editor)
        .env_remove("VISUAL")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "edit should exit 0");

    let after = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        after.contains("EDITED = \"yes\""),
        "the editor ran:\n{after}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("re-armed the trust gate"),
        "changing a trusted file must warn:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A global app's profile is read by the loader as one app, whole or not at all, and a write to it
/// is held to that reading. Held to a config layer's instead, where the fields only an app has mean
/// nothing, `config set contract bogus --app demo -g` would answer `set` and the loader would then
/// drop the profile, the app with it, and a misspelled `home_scope` would be written for the next
/// launch to ignore.
#[test]
fn a_write_to_a_profile_is_held_to_how_the_loader_reads_one() {
    let fx = Project::new("cfg");
    let set = |args: &[&str]| {
        let mut all = vec!["config", "set"];
        all.extend_from_slice(args);
        all.extend_from_slice(&["--app", "demo", "-g"]);
        fx.run(&all)
    };
    assert!(set(&["cmd", "agent"]).status.success());
    const NO_APP: &str = "the profile would no longer read as an app";
    for (key, value, why) in [
        ("contract", "bogus", NO_APP),
        ("home_scope", "projet", "unknown home_scope `projet`"),
    ] {
        let out = set(&[key, value]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.code() == Some(1) && stderr.contains(why),
            "`{key} = {value}` must be refused:\n{stderr}"
        );
    }
    let shown = fx.run(&["config", "show", "--app", "demo"]);
    assert!(
        shown.status.success(),
        "the app is still there:\n{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(set(&["home_scope", "project"]).status.success());

    // The same file reached by another spelling is the same profile: through `..`, through a link
    // to the profiles directory, and as a bare name from inside it.
    let apps = fx.config_home.path().join("sbx/apps");
    let linked = fx.scratch().join("linked-apps");
    std::os::unix::fs::symlink(&apps, &linked).unwrap();
    let dotted = fx.config_home.path().join("sbx/apps/../apps/demo.toml");
    let through_link = linked.join("demo.toml");
    for (dir, file) in [
        (fx.scratch(), dotted.as_path()),
        (fx.scratch(), through_link.as_path()),
        (apps.as_path(), Path::new("demo.toml")),
    ] {
        let out = fx
            .cmd_in(dir, &["config", "set", "contract", "bogus", "-c"])
            .arg(file)
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.code() == Some(1) && stderr.contains(NO_APP),
            "`-c {}` from {} must be refused:\n{stderr}",
            file.display(),
            dir.display()
        );
    }
}

/// A parent that ignores `SIGCHLD` hands that disposition down through `execve`, and under it the
/// kernel reaps each child the moment it exits: a wait for it then answers `ECHILD`, so sbx would
/// lose how every process it starts ended. The editor is that child here, the one a verb runs
/// without a cage, and sbx must still read that it ran and exited 0.
#[test]
fn config_edit_reads_the_editors_exit_under_an_ignored_sigchld() {
    use std::os::unix::process::CommandExt;
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let editor = fx.stage_editor("#!/bin/sh\nprintf '\\n[env]\\nEDITED = \"yes\"\\n' >> \"$1\"\n");

    let mut command = fx.cmd(&["config", "edit"]);
    command.env("EDITOR", editor).env_remove("VISUAL");
    // SAFETY: `signal` is async-signal-safe, and nothing else runs between the fork and the exec.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGCHLD, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().expect("spawn sbx");
    assert!(
        out.status.success(),
        "edit should exit 0 under an inherited SIG_IGN for SIGCHLD:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        after.contains("EDITED = \"yes\""),
        "the editor ran:\n{after}"
    );
}

/// A config sbx creates on a key write is owner-only, the file and its directory, as `config edit`
/// and the imports make them: a value may be a token, and a directory at the umask lists the names
/// of an operator's apps and bundles to every other uid. An exported fragment is meant to be handed
/// on, so its directory still takes the umask.
#[test]
fn a_config_a_key_write_creates_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    /// Run `cmd` under umask 022, whatever the test runner's is, asserted to have succeeded.
    #[track_caller]
    fn under_umask_022(cmd: &mut Command) -> std::process::Output {
        // SAFETY: `umask` is async-signal-safe, and nothing else runs between the fork and the exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::umask(0o022);
                Ok(())
            });
        }
        common::output_ok(cmd)
    }
    let mode = |p: &Path| {
        format!(
            "{:o}",
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777
        )
    };
    let fx = Project::new("cfg");

    under_umask_022(&mut fx.cmd(&["config", "set", "-g", "env.X", "1"]));
    let global = fx.config_home.path().join("sbx");
    assert_eq!(mode(&global), "700", "the global config directory");
    assert_eq!(mode(&global.join("sbx.toml")), "600", "the file it holds");

    let explicit = fx.scratch().join("new/a/b.toml");
    under_umask_022(
        fx.cmd(&["config", "set", "-c"])
            .arg(&explicit)
            .args(["env.X", "1"]),
    );
    for dir in [fx.scratch().join("new"), fx.scratch().join("new/a")] {
        assert_eq!(mode(&dir), "700", "{}", dir.display());
    }
    assert_eq!(mode(&explicit), "600", "a file named on the command line");
    under_umask_022(&mut fx.cmd(&["net", "allow", "api.test"]));
    let project = fx.proj.path().join(".sbx.toml");
    assert_eq!(
        mode(&project),
        "600",
        "a project's own, a rule verb made it"
    );

    fx.write_bundle("demo", "packages = { jq = \"nix:jq\" }\n");
    let out = fx.scratch().join("exported/demo.toml");
    under_umask_022(fx.cmd(&["bundle", "export", "demo", "--out"]).arg(&out));
    assert_eq!(
        mode(&fx.scratch().join("exported")),
        "755",
        "an export's directory takes the umask"
    );
}

/// A file the global config or a bundle links to is written as that entry when `-c` names it: by
/// the entry's rules, under the entry's name, and with no trust to wait for, since a launch reads
/// it through the link. A layer's answers there are wrong ones: a note that the field applies only
/// once the file is trusted, or that no trust is recorded for it, and a bundle's key judged as a
/// layer's. A link that leads nowhere yet names the file the write then makes, which is the entry
/// too.
#[test]
fn a_file_an_entry_links_to_is_written_as_that_entry() {
    for exists in [true, false] {
        let fx = Project::new("cfg");
        let dot = fx.scratch().join("dot");
        let sbx = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(&dot).unwrap();
        std::fs::create_dir_all(&sbx).unwrap();
        let global = dot.join("global.toml");
        if exists {
            std::fs::write(&global, "").unwrap();
        }
        std::os::unix::fs::symlink(&global, sbx.join("sbx.toml")).unwrap();
        let out = fx
            .cmd(&["config", "set", "-c"])
            .arg(&global)
            .args(["network.mode", "ask"])
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "exists {exists}: {stderr}");
        assert!(
            !stderr.contains("trust"),
            "exists {exists}: a launch reads the global config through its link, with no trust \
             to wait for:\n{stderr}"
        );
        let shown = fx.cmd(&["config", "show"]).output().expect("spawn sbx");
        let shown = String::from_utf8_lossy(&shown.stdout);
        assert!(
            shown
                .lines()
                .any(|line| line.contains("network: ask") && line.contains("(global)")),
            "exists {exists}: the write reaches the global config:\n{shown}"
        );
    }

    let fx = Project::new("cfg");
    let dot = fx.scratch().join("dot");
    let sbx = fx.config_home.path().join("sbx");
    std::fs::create_dir_all(&dot).unwrap();
    std::fs::create_dir_all(sbx.join("bundles")).unwrap();
    let bundle = dot.join("tools.toml");
    std::fs::write(&bundle, "allow = [\"a.test\"]\n").unwrap();
    std::os::unix::fs::symlink(&bundle, sbx.join("bundles/kept.toml")).unwrap();
    let out = fx
        .cmd(&["config", "set", "-c"])
        .arg(&bundle)
        .args(["cmd", "[\"x\"]"])
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&bundle).unwrap(),
        "allow = [\"a.test\"]\ncmd = [\"x\"]\n",
        "the write reaches the file named, its other settings kept"
    );
    assert!(
        stderr.contains("bundle `kept`: ignoring unknown key `cmd`"),
        "the file is judged and named as the bundle the loader reads it as:\n{stderr}"
    );
}

#[test]
fn config_edit_global_trust_writes_no_marker_and_says_why() {
    // The global config is trusted **by location**: the loader consults no marker for it. If a
    // `--trust` here wrote one anyway and printed "the whole file is now trusted", it would
    // describe a gate the reader does not have, since the marker is never read back. `edit` answers
    // this case as the four key-writing verbs do.
    let fx = Project::new("cfg");
    let editor = fx.stage_editor("#!/bin/sh\nprintf '[env]\\nGLOBAL = \"yes\"\\n' >> \"$1\"\n");

    let out = fx
        .cmd(&["config", "edit", "--global", "--trust"])
        .env("EDITOR", editor)
        .env_remove("VISUAL")
        .output()
        .expect("spawn sbx");
    assert!(out.status.success(), "edit should exit 0");

    // The editor ran, so this is not a pass by refusing the command.
    let global = fx.config_home.path().join("sbx/sbx.toml");
    assert!(
        std::fs::read_to_string(&global)
            .unwrap_or_default()
            .contains("GLOBAL = \"yes\""),
        "the editor must have run on the global file"
    );

    // The assertion that matters is on the store, not on the words: nothing was written there.
    let store = fx.state_home.path().join("sbx/trusted");
    let markers = names_in(&store);
    assert!(
        markers.is_empty(),
        "a trust marker for the global config is never read back, so none must be written: \
         {markers:?}"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stderr.contains("trusted by location"),
        "`--trust` must be answered with why it is not needed:\n{stderr}"
    );
    assert!(
        !stdout.contains("now trusted"),
        "it must not claim a gate the global config does not have:\n{stdout}"
    );
}

#[test]
fn a_key_write_refuses_to_bless_a_project_the_user_never_approved() {
    // `--trust` blesses the **whole current file**, so on a config that was never trusted it would
    // activate every security field in it — including ones the user has not read. `sbx net allow
    // --local` and `sbx proc allow --local` already refuse that (they re-trust unconditionally, so
    // they must be admitted first); the four key-writing verbs blessed unconditionally. The rule
    // both sides now share: sbx blesses the delta it authored, never content the user has not
    // approved.
    //
    // Each of the four verbs is exercised, because each calls the admission from its own body: a
    // fifth that read the trust state inline is exactly how this hole would grow back.
    let hostile = "[packages]\nevil = \"nix:hello\"\n\n[network]\nmode = \"shared\"\nallow = [\"a.example.com\"]\n";
    let cases: [&[&str]; 4] = [
        &["config", "set", "--local", "--trust", "env.FOO", "bar"],
        &[
            "config",
            "add",
            "--local",
            "--trust",
            "network.allow",
            "b.example.com",
        ],
        &[
            "config",
            "rm",
            "--local",
            "--trust",
            "network.allow",
            "a.example.com",
        ],
        &["config", "unset", "--local", "--trust", "network.mode"],
    ];

    for args in cases {
        let fx = Project::new("cfg");
        fx.write_project(hostile);
        let out = fx.run(args);

        assert_eq!(
            out.status.code(),
            Some(2),
            "`{}` must refuse with exit 2:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );

        // The refusal lands *before* the write. Writing and then declining to bless would leave a
        // modified untrusted file — the user would have to review bytes sbx changed under them.
        let on_disk = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
        assert_eq!(
            on_disk,
            hostile,
            "`{}` must not have touched the file",
            args.join(" ")
        );

        // The assertion that matters is on the store, not on the words: nothing was blessed.
        let store = fx.state_home.path().join("sbx/trusted");
        let markers = names_in(&store);
        assert!(
            markers.is_empty(),
            "`{}` must have blessed nothing: {markers:?}",
            args.join(" ")
        );

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("config edit --trust"),
            "the refusal must name the way through — the editor shows the file first:\n{stderr}"
        );
    }
}

/// A write that would approve the project's mise files with the config it creates names each by its
/// way from the project: two of the places mise reads end in the same filename, and neither is
/// beside the config.
#[test]
fn a_write_that_would_approve_a_mise_file_names_it_by_its_way_from_the_project() {
    let fx = Project::new("cfg");
    let project = fx.proj.path();
    let write = |file: &str| {
        let file = project.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, "[env]\nA = \"1\"\n").unwrap();
    };
    write(".config/mise/config.toml");
    write(".mise/config.toml");
    let named = ".mise/config.toml, .config/mise/config.toml";
    for (args, said) in [
        (
            &["net", "allow", "a.test", "--local"][..],
            format!("also trusts {named} — "),
        ),
        (
            &["config", "set", "--trust", "env.FOO", "bar"],
            format!("would also trust {named} with the config"),
        ),
    ] {
        let out = fx.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains(&said), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("review {named}, run")),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn a_key_write_refuses_a_file_that_changed_since_it_was_approved() {
    // The other refused state, and the one the help text and the guide both promise: "never
    // trusted, **or changed since**". A file you vetted, then hand-edited, no longer holds the bytes
    // you approved — the edit is precisely what `--trust` would bless unread. The message says so in
    // its own words rather than claiming the file "is not trusted", which the user would rightly
    // dispute: they trusted it themselves.
    let fx = Project::new("cfg");
    fx.write_project("[packages]\ngood = \"nix:hello\"\n");
    assert!(
        fx.run(&["trust", "--yes", ".sbx.toml"]).status.success(),
        "the fixture must start from an approved file"
    );
    let tampered = "[packages]\ngood = \"nix:hello\"\n\n[network]\nmode = \"shared\"\n";
    fx.write_project(tampered);

    let out = fx.run(&["config", "set", "--local", "--trust", "env.FOO", "bar"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an edit made outside sbx must not be blessed by a write:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap(),
        tampered,
        "the file must be left alone"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("changed since you trusted it"),
        "the refusal must name the edit, not deny a trust the user did grant:\n{stderr}"
    );
}

/// A `-c` file is admitted as a launch reads it. One named `.sbx.toml` is the config of a project,
/// read under its own marker by a launch from its directory, so it is gated like the project's own:
/// an existing, never-approved one is not blessed, and an absent one bootstraps, since sbx's write
/// is then the whole content. No trust is recorded for any other file, since a launch reads a
/// marker only for a project's `.sbx.toml`: `--trust` there is answered as recording nothing, the
/// write lands, and no marker is written for it.
#[test]
fn a_c_file_is_admitted_as_a_launch_reads_it() {
    let fx = Project::new("cfg");
    let held = "[packages]\nevil = \"nix:hello\"\n";
    std::fs::create_dir_all(fx.proj.path().join("sub")).unwrap();
    let project = fx.proj.path().join("sub/.sbx.toml");
    std::fs::write(&project, held).unwrap();
    let set = |file: &str| fx.run(&["config", "set", "-c", file, "--trust", "env.FOO", "bar"]);

    let out = set("sub/.sbx.toml");
    assert_eq!(
        out.status.code(),
        Some(2),
        "an existing, never-approved project config is not blessed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&project).unwrap(),
        held,
        "the file must be left alone"
    );

    std::fs::remove_file(&project).unwrap();
    let out = set("sub/.sbx.toml");
    assert!(
        out.status.success(),
        "an absent file bootstraps: sbx's own write is the whole content:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let store = fx.state_home.path().join("sbx/trusted");
    let bootstrapped = names_in(&store).len();
    assert!(bootstrapped > 0, "the bootstrap write is trusted");

    let other = fx.proj.path().join("other.toml");
    std::fs::write(&other, held).unwrap();
    let out = set("other.toml");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("no trust is recorded for other.toml")
            && stderr.contains("`sbx run --config @other.toml`")
            && stderr.contains("`--trust` records nothing"),
        "{stderr}"
    );
    assert!(
        std::fs::read_to_string(&other).unwrap().contains("FOO"),
        "the write must have landed"
    );
    assert_eq!(
        names_in(&store).len(),
        bootstrapped,
        "no marker is written for a file no launch reads one for"
    );
}

#[test]
fn a_key_write_still_re_trusts_a_project_the_user_had_approved() {
    // The other half, and the reason the refusal is scoped to the never-approved case: `--trust`
    // exists so a write to a file you already vetted does not need a second command. The trust gate
    // hashes the whole file, so sbx's own edit re-arms it; blessing that delta is blessing sbx's
    // work, not a stranger's.
    let fx = Project::new("cfg");
    fx.write_project("[packages]\ngood = \"nix:hello\"\n");
    assert!(
        fx.run(&["trust", "--yes", ".sbx.toml"]).status.success(),
        "the fixture must start from an approved file"
    );

    let out = fx.run(&["config", "set", "--local", "--trust", "env.FOO", "bar"]);
    assert!(
        out.status.success(),
        "a write to an approved file keeps working:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Blessed for real: the security field the file declares still applies after the write.
    let show = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&show.stdout);
    assert!(
        stdout.contains("good -> nix:hello  (host-side, durable)"),
        "the re-trust must have taken, so the package is not withheld:\n{stdout}"
    );
}

#[test]
fn an_untrusted_seccomp_relaxation_is_dropped_but_trusting_applies_it() {
    // `[seccomp] allow` re-permits denied syscalls in the cage — a security field, so an untrusted
    // project's relaxation is dropped (loosening the kernel-attack-surface control), and applied
    // only once the project is trusted. Also exercises the input ergonomics: a comma-separated
    // string, a separate entry, and a fine-grained `clone:newns` selector all resolve.
    let fx = Project::new("cfg");
    fx.write_project("[seccomp]\nallow = [\"ptrace,unshare\", \"clone:newns\"]\n");

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("seccomp allow"),
        "an untrusted seccomp relaxation must not be applied:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `[seccomp]`"),
        "a dropped seccomp table must be explained:\n{stderr}"
    );

    // Trust it → the relaxation applies, rendered as canonical, sorted tokens (the comma-split and
    // the fine-grained selector both resolved) and tagged with the project layer.
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("seccomp allow: clone:newns, ptrace, unshare"),
        "trusted seccomp tokens must render canonically:\n{stdout}"
    );
    assert!(
        on_one_line(
            &stdout,
            &["seccomp allow: clone:newns, ptrace, unshare", "(project)"]
        ),
        "the seccomp origin must be tagged with its layer:\n{stdout}"
    );
}

#[test]
fn a_dangerous_seccomp_token_carries_a_caution_and_an_unknown_one_is_dropped() {
    // The global config is trusted by location, so its `[seccomp]` applies with no trust step.
    // `umount2` and a bare `clone` each reopen a real escape surface — accepted, but flagged with a
    // caution; an unknown syscall name is dropped (fail-closed — it loosens nothing).
    let fx = Project::new("cfg");
    fx.write_global("[seccomp]\nallow = [\"umount2\", \"clone\", \"bogus_syscall\"]\n");
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("seccomp allow: clone, umount2"),
        "the valid tokens must apply, the unknown one dropped:\n{stdout}"
    );
    assert!(
        stderr.contains("reopens") && stderr.contains("umount2"),
        "a dangerous token must carry a caution:\n{stderr}"
    );
    assert!(
        stderr.contains("bogus_syscall") && stderr.contains("ignoring"),
        "an unknown token must be dropped with a reason:\n{stderr}"
    );
}

#[test]
fn a_global_apps_seccomp_relaxation_survives_an_untrusted_projects_widening() {
    // The flagship property, for seccomp: a globally-declared app (a profile, trusted by location)
    // keeps its relaxation, and an untrusted project cannot add a dangerous lift to it — so an
    // agent can run *on* untrusted code without that code widening the app's syscall surface.
    let fx = Project::new("cfg");
    fx.write_profile("dbg", "cmd = \"dbg\"\n[seccomp]\nallow = [\"ptrace\"]\n");
    // The untrusted project tries to widen the SAME app with `unshare`.
    fx.write_project("[app.dbg.seccomp]\nallow = [\"unshare\"]\n");

    let out = fx.run(&["config", "show", "--app", "dbg"]);
    assert!(
        out.status.success(),
        "config show --app failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ptrace"),
        "the trusted app relaxation must stand:\n{stdout}"
    );
    assert!(
        !stdout.contains("unshare"),
        "an untrusted project must not widen a trusted app's syscall surface:\n{stdout}"
    );
}

#[test]
fn config_json_carries_the_seccomp_relaxation() {
    // The machine-readable model carries the resolved relaxation, like every other field.
    let fx = Project::new("cfg");
    fx.write_global("[seccomp]\nallow = [\"ptrace\", \"clone:newns\"]\n");
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    let tokens: Vec<String> = doc["seccomp"]
        .as_array()
        .expect("seccomp is an array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(tokens, vec!["clone:newns", "ptrace"], "{doc}");
}

#[test]
fn an_untrusted_devices_grant_is_dropped_but_trusting_applies_it() {
    // `[devices] allow` exposes host device nodes in the cage — a security field, so an untrusted
    // project's grant is dropped (a device widens the kernel attack surface) and applied only once
    // the project is trusted. The resolved grant is sorted.
    let fx = Project::new("cfg");
    fx.write_project("[devices]\nallow = [\"/dev/net/tun\", \"/dev/dri\"]\n");

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("devices:"),
        "an untrusted device grant must not be applied:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `[devices]`"),
        "a dropped devices table must be explained:\n{stderr}"
    );

    // Trust it → the grant applies, rendered as sorted paths tagged with the project layer.
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("devices: /dev/dri, /dev/net/tun"),
        "trusted device paths must render sorted:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["devices: /dev/dri, /dev/net/tun", "(project)"]),
        "the devices origin must be tagged with its layer:\n{stdout}"
    );
}

#[test]
fn a_malformed_device_entry_is_dropped_and_the_valid_one_kept() {
    // The global config is trusted by location, so its `[devices]` applies with no trust step. A
    // path outside `/dev/` is dropped (fail-closed), the valid device kept.
    let fx = Project::new("cfg");
    fx.write_global("[devices]\nallow = [\"/etc/shadow\", \"/dev/kvm\"]\n");
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("devices: /dev/kvm"),
        "the valid device must apply, the bad path dropped:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `[devices] allow`") && stderr.contains("/etc/shadow"),
        "a malformed device entry must be dropped with a reason:\n{stderr}"
    );
}

#[test]
fn a_global_apps_devices_grant_survives_an_untrusted_projects_widening() {
    // The flagship property, for devices: a globally-declared app (a profile, trusted by location)
    // keeps its device grant, and an untrusted project cannot add a device to it — so an agent can
    // run *on* untrusted code without that code widening the app's kernel attack surface.
    let fx = Project::new("cfg");
    fx.write_profile("gpu", "cmd = \"gpu\"\n[devices]\nallow = [\"/dev/dri\"]\n");
    // The untrusted project tries to widen the SAME app with /dev/kvm.
    fx.write_project("[app.gpu.devices]\nallow = [\"/dev/kvm\"]\n");

    let out = fx.run(&["config", "show", "--app", "gpu"]);
    assert!(
        out.status.success(),
        "config show --app failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("/dev/dri"),
        "the trusted app device grant must stand:\n{stdout}"
    );
    assert!(
        !stdout.contains("/dev/kvm"),
        "an untrusted project must not widen a trusted app's device grant:\n{stdout}"
    );
}

#[test]
fn config_json_carries_the_devices_grant() {
    // The machine-readable model carries the resolved grant, sorted, like every other field.
    let fx = Project::new("cfg");
    fx.write_global("[devices]\nallow = [\"/dev/kvm\", \"/dev/dri\"]\n");
    let doc = common::json_of(&fx.run_ok(&["config", "show", "--json"]));
    let paths: Vec<String> = doc["devices"]
        .as_array()
        .expect("devices is an array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(paths, vec!["/dev/dri", "/dev/kvm"], "{doc}");
}

#[test]
fn an_untrusted_gpu_posture_is_dropped_but_trusting_applies_it() {
    // `gpu = true` opens a render node and the `/sys` device tree — a security field, so an
    // untrusted project's posture is dropped (it widens the kernel attack surface) and applied only
    // once the project is trusted.
    let fx = Project::new("cfg");
    fx.write_project("gpu = true\n");

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("gpu:"),
        "an untrusted gpu posture must not be applied:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `gpu` posture"),
        "a dropped gpu posture must be explained:\n{stderr}"
    );

    // Trust it → the posture applies, tagged with the project layer.
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("gpu: enabled"),
        "a trusted gpu posture must render:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["gpu: enabled", "(project)"]),
        "the gpu origin must be tagged with its layer:\n{stdout}"
    );
}

#[test]
fn a_global_apps_gpu_posture_survives_an_untrusted_projects_override() {
    // The flagship property, for gpu: a globally-declared app (a profile, trusted by location) keeps
    // its GPU posture, and an untrusted project cannot flip it — so an agent can run *on* untrusted
    // code without that code opening or closing the app's GPU access.
    for (declared, shown) in [(true, "gpu:     enabled"), (false, "gpu:     disabled")] {
        let fx = Project::new("cfg");
        fx.write_profile("viz", &format!("cmd = \"viz\"\ngpu = {declared}\n"));
        // The untrusted project asks for the opposite on the SAME app.
        fx.write_project(&format!("[app.viz]\ngpu = {}\n", !declared));

        let out = fx.run_ok(&["config", "show", "--app", "viz"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(shown),
            "the trusted app GPU posture must stand:\n{stdout}"
        );
    }
}

#[test]
fn an_untrusted_audio_posture_is_dropped_but_trusting_applies_it() {
    // `audio = true` opens the PulseAudio bus (the microphone and every system-audio `.monitor`
    // source) — a security field, so an untrusted project's posture is dropped and applied only once
    // the project is trusted.
    let fx = Project::new("cfg");
    fx.write_project("audio = true\n");

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("audio:"),
        "an untrusted audio posture must not be applied:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `audio` posture"),
        "a dropped audio posture must be explained:\n{stderr}"
    );

    // Trust it → the posture applies, tagged with the project layer.
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("audio: enabled"),
        "a trusted audio posture must render:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["audio: enabled", "(project)"]),
        "the audio origin must be tagged with its layer:\n{stdout}"
    );
}

#[test]
fn a_global_apps_audio_posture_survives_an_untrusted_projects_override() {
    // The flagship property, for audio: a globally-declared app (a profile, trusted by location)
    // keeps its audio posture, and an untrusted project cannot flip it — so an agent can run *on*
    // untrusted code without that code opening or closing the app's microphone access.
    for (declared, shown) in [(true, "audio:   enabled"), (false, "audio:   disabled")] {
        let fx = Project::new("cfg");
        fx.write_profile("rec", &format!("cmd = \"rec\"\naudio = {declared}\n"));
        // The untrusted project asks for the opposite on the SAME app.
        fx.write_project(&format!("[app.rec]\naudio = {}\n", !declared));

        let out = fx.run_ok(&["config", "show", "--app", "rec"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(shown),
            "the trusted app audio posture must stand:\n{stdout}"
        );
    }
}

#[test]
fn an_untrusted_dbus_posture_is_dropped_but_trusting_applies_it() {
    // `dbus = true` stands up a private in-cage portal (a session bus, near the keyring and the
    // portals) — a security field, so an untrusted project's posture is dropped and applied only
    // once trusted.
    let fx = Project::new("cfg");
    fx.write_project("dbus = true\n");

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success(), "untrusted config must not hard-fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("dbus:"),
        "an untrusted dbus posture must not be applied:\n{stdout}"
    );
    assert!(
        stderr.contains("ignoring `dbus` posture"),
        "a dropped dbus posture must be explained:\n{stderr}"
    );

    // Trust it → the posture applies, tagged with the project layer.
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dbus: in-cage portal"),
        "a trusted dbus posture must render:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["dbus: in-cage portal", "(project)"]),
        "the dbus origin must be tagged with its layer:\n{stdout}"
    );
}

#[test]
fn a_global_apps_dbus_posture_survives_an_untrusted_projects_override() {
    // The flagship property, for dbus: a globally-declared app (a profile, trusted by location) keeps
    // its in-cage portal posture, and an untrusted project cannot flip it.
    for (declared, shown) in [
        (true, "dbus:    in-cage portal"),
        (false, "dbus:    disabled"),
    ] {
        let fx = Project::new("cfg");
        fx.write_profile("viz", &format!("cmd = \"viz\"\ndbus = {declared}\n"));
        // The untrusted project asks for the opposite on the SAME app.
        fx.write_project(&format!("[app.viz]\ndbus = {}\n", !declared));

        let out = fx.run_ok(&["config", "show", "--app", "viz"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(shown),
            "the trusted app D-Bus posture must stand:\n{stdout}"
        );
    }
}

#[test]
fn a_stale_string_dbus_value_is_rejected_never_silently_opening_a_portal() {
    // `dbus` is a plain bool (`true` = the in-cage portal). A string, such as `dbus = "incage"` in
    // a project, is a type error, so the whole project layer is dropped (fail-closed) — it must
    // NEVER silently apply, leaving the cage with no portal. A profile that holds one is rejected
    // the same way.
    let fx = Project::new("cfg");
    fx.write_project("dbus = \"incage\"\n[env]\nFOO = \"bar\"\n");
    let trusted = fx.run(&["trust", "--yes", ".sbx.toml"]);
    assert!(trusted.status.success(), "trust failed");

    let out = fx.run(&["config", "show"]);
    assert!(
        out.status.success(),
        "a stale dbus string must not hard-fail"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("dbus:"),
        "a stale string `dbus` value must leave no portal, never silently apply:\n{stdout}"
    );
    assert!(
        stdout.contains("env:   (none)"),
        "the layer is dropped whole, its other settings with it:\n{stdout}"
    );
    // The same file with a boolean in that place applies, so what it lacks above is its refusal.
    fx.write_project("dbus = true\n[env]\nFOO = \"bar\"\n");
    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dbus: in-cage portal") && stdout.contains("FOO=bar"),
        "a boolean is what the field takes:\n{stdout}"
    );
}

#[test]
fn fs_scan_is_honored_untrusted_and_surfaced_in_config_show() {
    // A refusal at the open sends a reader straight to `config show` to ask which shape closed the
    // file and how far the scan read. Both have to be there, or the surface says less than the
    // launch enforces. The `scan` shapes take the ungated path the masks take: they only ever close
    // content of the project they are declared in, so an untrusted project may set them.
    //
    // `scan_max_kb` does not, and that split is the point of the first two blocks. It is a ceiling
    // on how much of a file is *read*, so lowering it closes fewer files: an untrusted project
    // setting it would widen what its own cage may read past, which is the one direction the
    // exemption above does not cover. It is stripped and named, and the surface then shows the
    // built-in ceiling rather than the number that was refused.
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\n\n[fs]\nscan = [\"sk-[A-Za-z0-9]{20,}\"]\nscan_max_kb = 256\n",
    );

    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("fs scan: sk-[A-Za-z0-9]{20,}"),
        "an untrusted project's content scan must apply and be shown:\n{stdout}"
    );
    assert!(
        !stdout.contains("256 KiB"),
        "an untrusted project's ceiling must not become the effective one:\n{stdout}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("scan_max_kb"),
        "and the refusal has to be visible, not a silent narrowing:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Trusted, the same file sets it, and the surface shows it beside the shapes: the ceiling
    // decides what a clean verdict rests on. The assertions above cannot hold this half, their
    // project being untrusted.
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\n\n[fs]\nscan = [\"sk-[A-Za-z0-9]{20,}\"]\nscan_max_kb = 256\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let stdout = String::from_utf8_lossy(&fx.run_ok(&["config", "show"]).stdout).into_owned();
    assert!(
        stdout.contains("256 KiB"),
        "a trusted project's ceiling belongs beside the shapes:\n{stdout}"
    );

    // Unset leaves the built-in ceiling, and says so rather than leaving a reader to guess.
    let fx = Project::new("cfg");
    fx.write_project("[fs]\nscan = [\"AKIA[0-9A-Z]{16}\"]\n");
    let stdout = String::from_utf8_lossy(&fx.run_ok(&["config", "show"]).stdout).into_owned();
    assert!(
        stdout.contains("built-in ceiling"),
        "an unbounded-by-config scan still has a ceiling, and the surface must name it:\n{stdout}"
    );

    // A pattern that is not a regex is dropped with a warning naming what is lost, and is never
    // presented as effective — the same fail-open honesty a refused mask gets.
    let fx = Project::new("cfg");
    fx.write_project("[fs]\nscan = [\"(unclosed\"]\n");
    let out = fx.run_ok(&["config", "show"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("a file of that shape through"),
        "a dropped pattern fails open, so the warning has to say so:\n{stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("fs scan:"),
        "the refused pattern must not be presented as effective"
    );

    // A pattern carrying a control byte compiles as a regex, so only a rule of its own keeps it
    // out. Accepted, it would be printed back verbatim in the grants block: the newline below
    // forges an `fs deny` line for files that are wide open, and the escape sequence rewrites the
    // screen the untrusted-project warnings were printed on. It is dropped like any other refused
    // pattern, and the warning naming it goes out through the sanitizing diagnostic path.
    let fx = Project::new("cfg");
    fx.write_project(
        "[fs]\nscan = [\"tok\\n  fs deny:    .env, id_rsa          (project)\", \"\\u001Bc\"]\n",
    );
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout
            .lines()
            .all(|line| !line.chars().any(char::is_control)),
        "no configured value may put a control byte on this surface:\n{stdout:?}"
    );
    assert!(
        !stdout.contains("fs scan:"),
        "the refused patterns must not be presented as effective:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("a file of that shape through") && stderr.contains("control character"),
        "the drop has to be named, and for its own reason:\n{stderr}"
    );
}

#[test]
fn fs_masks_are_honored_untrusted_and_surfaced_in_config_show() {
    // `[fs]` inverts the rule every other security table follows: it is honored from an *untrusted*
    // project, because it can only close paths of the project it is declared in. Dropping it there
    // would leave open exactly the file that project asked to close. Run through the real binary, so
    // the whole path is exercised: parse, gate, view, render.
    let fx = Project::new("cfg");
    fx.write_project(
        "[network]\nmode = \"deny\"\n\n[fs]\ndeny = [\"prod.key\"]\nreadonly = [\"Cargo.lock\"]\n",
    );

    // Untrusted: `[network]` is dropped (the ordinary rule), `[fs]` is not (the exception).
    let out = fx.run(&["config", "show"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("fs deny: prod.key"),
        "an untrusted project's masks must still apply:\n{stdout}"
    );
    assert!(
        stdout.contains("fs readonly: Cargo.lock"),
        "`readonly` rides the same ungated path as `deny`:\n{stdout}"
    );

    // Trusting it changes nothing about `[fs]` — there is no gate to open.
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["config", "show"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("fs deny: prod.key"), "{stdout}");

    // A refused entry is named with what leaving it out would cost: the path would stay open, so a
    // launch stops over it.
    let fx = Project::new("cfg");
    fx.write_project("[fs]\ndeny = [\"**/*.pem\"]\n");
    let out = fx.run_ok(&["config", "show"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("leave that path open to the cage"),
        "a dropped mask fails open, so the warning has to say so:\n{stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("fs deny:"),
        "the refused entry must not be presented as effective"
    );
}

#[test]
fn an_unusable_data_directory_is_explained_once_not_once_per_layer() {
    // Every layer that needs the store resolves the layout for itself, so a data directory too long
    // for the sockets sbx binds under it is refused — correctly — by each of them. The refusal is
    // one fact about the environment and must read as one, not as one identical line per layer.
    let fx = Project::new("cfg");

    // The overlong component is named here rather than inherited from the fixture root, so the
    // refusal fires whatever the build tree measures. A test that relied on the root being long
    // enough would quietly stop exercising anything on a shorter checkout.
    let long = fx.scratch().join("d".repeat(120));
    std::fs::create_dir_all(&long).unwrap();

    let out = common::output_ok(fx.cmd(&["config", "show"]).env("XDG_DATA_HOME", &long));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let spoken = stderr.matches("sbx's data directory is").count();

    // Precondition before the count: zero occurrences would mean the scenario stopped reproducing
    // (or that the gate swallowed the diagnostic outright), which must fail rather than pass as
    // "no duplicates".
    assert!(
        spoken >= 1,
        "the overlong data directory must still be refused:\n{stderr}"
    );
    assert_eq!(
        spoken, 1,
        "the refusal belongs to the environment, not to each layer that consults it:\n{stderr}"
    );
}

#[test]
fn a_posture_nobody_configured_folds_and_one_a_layer_set_stays() {
    // Posture lines at their built-in default would crowd out the handful of fields that tell one
    // app from another. What decides is who set the value, so the pair here differs only in that:
    // `notify` is set by the baseline (visible, `inherited`), `gui` by nobody (folded, named on the
    // summary line). Both are untouched by the app itself.
    let fx = Project::new("cfg");
    fx.write_global("[notify]\nmode = \"off\"\n");
    fx.write_profile("demo", "cmd = \"demo-agent\"\n");

    let out = fx.run(&["config", "show", "--app", "demo"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        stdout.contains("notify:  off  (inherited)"),
        "a posture a config layer set must stay in the default view:\n{stdout}"
    );
    assert!(
        !stdout.contains("gui:") && !stdout.contains("gpu:") && !stdout.contains("devices:"),
        "postures nobody set must not be printed by default:\n{stdout}"
    );
    // Named, not silently dropped — and `notify` is absent from the list precisely because it was
    // configured, which is what makes this line load-bearing rather than decorative.
    assert!(
        stdout.contains(
            "at their default: proc, gui, gpu, allow_insecure_http, audio, dbus, limits, forward, \
             seccomp, devices, distro, timezone, redact, observe, stats, [apps] — see --details"
        ),
        "the summary must name every folded posture, in order, and exclude the configured one:\n{stdout}"
    );

    // `--details` is the full picture: every posture back, none of them summarised away.
    let out = fx.run_ok(&["config", "show", "--app", "demo", "--details"]);
    let detailed = String::from_utf8_lossy(&out.stdout);
    for field in [
        "proc:",
        "notify:",
        "gui:",
        "gpu:",
        "audio:",
        "dbus:",
        "limits:",
        "forward:",
        "seccomp:",
        "devices:",
        "distro:",
        "timezone:",
        "redact:",
        "observe:",
        "stats:",
        "[apps]",
    ] {
        assert!(
            detailed.contains(field),
            "--details must show `{field}`:\n{detailed}"
        );
    }
    assert!(
        !detailed.contains("at their default:"),
        "nothing is folded under --details, so the summary line must not appear:\n{detailed}"
    );

    // The whole set, on a profile that declares nothing but its command: every one folds, in order.
    // This is the guard for the wiring itself — a posture added to the view without its fold would
    // print at its default forever, and only a test that pins the complete list would notice.
    let fx = Project::new("cfg");
    fx.write_profile("bare", "cmd = \"demo-agent\"\n");
    let out = fx.run_ok(&["config", "show", "--app", "bare"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "at their default: proc, notify, gui, gpu, allow_insecure_http, audio, dbus, limits, \
             forward, seccomp, devices, distro, timezone, redact, observe, stats, [apps] — see \
             --details"
        ),
        "with nothing configured, every posture folds and every one is named:\n{stdout}"
    );
}

/// An app takes the distribution, the clock and the rest of what it cannot declare from the config
/// layers, so its own view says them: on the baseline's alone, a reader of `--app` would take the
/// cage to run on sbx's userland in UTC.
#[test]
fn the_view_of_an_app_tells_the_settings_no_app_declares() {
    let fx = Project::new("cfg");
    fx.write_global(
        "[distro]\nfrom = \"oci:docker.io/library/debian:12\"\nrun = [\"apt-get update\"]\n\
         auth = \"env://REGISTRY_TOKEN\"\n[redact]\nmin_len = 12\n[observe]\nrecord = true\n\
         [network]\nmode = \"deny\"\nstats = false\n",
    );
    fx.write_profile("demo", "cmd = \"demo-agent\"\n");

    let out = fx.run_ok(&["config", "show", "--app", "demo"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "  distro: oci:docker.io/library/debian:12  (inherited)  (env REGISTRY_TOKEN auth)\n",
        "    run: apt-get update\n",
        "  redact: a secret under 12 bytes is not scanned for  (inherited)\n",
        "  observe: each lens's session record is kept on disk  (inherited)\n",
        "  stats:   off  (inherited)\n",
        "devices, [apps] — see --details\n",
    ] {
        assert!(stdout.contains(line), "{line}: {stdout}");
    }

    let doc = common::json_of(&fx.run_ok(&["config", "show", "--app", "demo", "--json"]));
    assert_eq!(doc["distro"], "oci:docker.io/library/debian:12");
    assert_eq!(doc["distro_origin"], "Inherited");
    assert_eq!(
        (&doc["timezone"], &doc["redact_min_len"]),
        (&"UTC".into(), &12.into())
    );
}

#[test]
fn an_apps_own_entries_are_named_not_counted() {
    // `env: 1 own · inherits 0 baseline` is true of half the catalogue and says nothing about
    // *this* app. The names are the distinguishing part, and the few entries an app owns fit on a
    // line.
    let fx = Project::new("cfg");
    fx.write_global("[env]\nBASE_ONLY = \"1\"\n");
    let target = fx.bind_target("workspace");
    fx.write_profile(
        "demo",
        &format!(
            "cmd = \"demo-agent\"\n[env]\nOWN_TOKEN = \"placeholder\"\n\
             [[binds]]\npath = {}\nmode = \"rw\"\n\
             [packages]\nripgrep = \"nix:ripgrep\"\n",
            common::toml_str(&target)
        ),
    );

    let out = fx.run(&["config", "show", "--app", "demo"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        stdout.contains("env:     OWN_TOKEN") && stdout.contains("· inherits 1 baseline"),
        "the app's own variable is named, and what it inherits is still counted (those entries \
         live one hop away, in the baseline view):\n{stdout}"
    );
    assert!(
        !stdout.contains(" own  ·"),
        "no collection may present itself as a bare count any more:\n{stdout}"
    );
    assert!(
        stdout.contains("workspace") && stdout.contains("(rw)"),
        "a bind is named by its path, with the mode that makes it more than read-only:\n{stdout}"
    );
    assert!(
        stdout.contains("packages: ripgrep (nix)"),
        "a package is named with the backend that decides how the app gets it:\n{stdout}"
    );
    // Nothing inherited, nothing owned: the line states the absence rather than counting to zero,
    // and drops the tail that would say `· inherits 0 baseline`.
    assert!(
        stdout.contains("secrets: (none)\n"),
        "an empty collection states the absence, without a tail about nothing:\n{stdout}"
    );
}

#[test]
fn the_network_policy_is_listed_but_its_machinery_stays_behind_details() {
    // What the app may reach is the answer someone opens this view to find, so the rules are listed.
    // What rides `--details` is what decides nothing about reachability: `mute` only silences an
    // already-permitted request in the log, `http2` picks a transport, and the built-in set is the
    // same for every app on the machine.
    let fx = Project::new("cfg");
    fx.write_profile(
        "demo",
        "cmd = \"demo-agent\"\n[network]\nmode = \"deny\"\n\
         allow = [\"api.example.com\"]\ndeny = [\"evil.example.com\"]\n\
         mute = [\"noise.example.com\"]\nhttp2 = [\"api.example.com\"]\n",
    );

    let out = fx.run(&["config", "show", "--app", "demo"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("allow {GET,HEAD} https://api.example.com"),
        "an allow rule must be readable without a second command:\n{stdout}"
    );
    assert!(
        on_one_line(&stdout, &["deny ", "evil.example.com"]),
        "a deny rule too — it is the half that overrides the other:\n{stdout}"
    );
    assert!(
        !stdout.contains("noise.example.com") && !stdout.contains("built-in"),
        "the machinery must not ride the default view:\n{stdout}"
    );
    assert!(
        stdout.contains("(1 mute, 1 http2 — see --details)"),
        "what was kept back is counted and named, with the flag that shows it:\n{stdout}"
    );

    let out = fx.run_ok(&["config", "show", "--app", "demo", "--details"]);
    let detailed = String::from_utf8_lossy(&out.stdout);
    assert!(
        detailed.contains("noise.example.com")
            && detailed.contains("built-in")
            && detailed.contains("deny wins over allow"),
        "--details is where the machinery lives:\n{detailed}"
    );
}

/// An editor that closes without saving a file that did not exist leaves nothing to trust. `config
/// edit --trust` fails, as a `--trust` that records nothing does, but says the file was not saved,
/// rather than that it was and that `sbx trust` should be run on a file that is not there.
#[test]
fn config_edit_trust_says_a_file_the_editor_never_saved_was_not_saved() {
    let fx = Project::new("cfg");
    let editor = fx.stage_editor("#!/bin/sh\nexit 0\n");
    let out = fx
        .cmd(&["config", "edit", "--trust", "--yes"])
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .output()
        .expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1)
            && err.contains("was not saved")
            && !err.contains("was saved")
            && !err.contains("sbx trust"),
        "exit {:?}\n{err}",
        out.status.code()
    );
    assert!(!fx.proj.path().join(".sbx.toml").exists());

    // Without `--trust` there was nothing to trust, and an edit that saves nothing is no failure.
    let out = fx
        .cmd(&["config", "edit"])
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .output()
        .expect("spawn sbx");
    assert!(
        out.status.success(),
        "exit {:?}\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A config file `sbx config edit` brings into being is owner-only, as the one `config set` writes
/// is, whatever the umask: a config may carry a token, and the editor left to create the file gives
/// it the umask's mode. So is one the editor saves by putting its own file in that one's place. A
/// file already there keeps its own mode.
#[test]
fn config_edit_creates_the_file_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::process::CommandExt as _;
    let fx = Project::new("cfg");
    let editor = fx.stage_editor(
        "#!/bin/sh\ncase \"$1\" in\n\
         *replaced.toml) printf '[env]\\nA = \"1\"\\n' > \"$1.new\" && mv \"$1.new\" \"$1\" ;;\n\
         *) printf '[env]\\nA = \"1\"\\n' >> \"$1\" ;;\nesac\n",
    );
    let global = fx.config_home.path().join("sbx/sbx.toml");
    let named = fx.proj.path().join("named.toml");
    let replaced = fx.proj.path().join("replaced.toml");
    let kept = fx.proj.path().join("kept.toml");
    std::fs::write(&kept, "").unwrap();
    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o640)).unwrap();
    let rows = [
        (vec!["-g"], &global, 0o600),
        (vec!["-c", "named.toml"], &named, 0o600),
        (vec!["-c", "replaced.toml"], &replaced, 0o600),
        (vec!["-l"], &fx.proj.path().join(".sbx.toml"), 0o600),
        (vec!["-c", "kept.toml"], &kept, 0o640),
    ];
    let mut failed = Vec::new();
    for (scope, file, want) in rows {
        let mut cmd = fx.cmd(&[&["config", "edit"], scope.as_slice()].concat());
        cmd.env_remove("VISUAL").env("EDITOR", editor);
        // SAFETY: `umask` is async-signal-safe and only sets the child's own mask.
        unsafe {
            cmd.pre_exec(|| {
                libc::umask(0o002);
                Ok(())
            });
        }
        let out = cmd.output().expect("spawn sbx");
        let mode = std::fs::metadata(file).map_or(0, |m| m.permissions().mode() & 0o777);
        if !out.status.success() || mode != want {
            failed.push(format!(
                "{scope:?}: {mode:o}, wanted {want:o}\n{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A global config that is a link to a file not written yet, in a directory not made yet, is what a
/// dotfiles checkout leaves on a new machine. The editor is handed a path it can save, as it is for
/// a direct one: the directory and the file are made owner-only, and the link stays. A key is
/// written to the file the link leads to, by the command that names it. What the file will say is
/// unknown until then, and `sbx config check` refuses it.
#[test]
fn config_edit_reaches_a_global_config_linked_to_a_file_not_there_yet() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("cfg");
    let target = fx.scratch().join("other/sbx.toml");
    let link = fx.config_home.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let checked = fx.run(&["config", "check"]);
    let said = [checked.stdout, checked.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    assert!(!checked.status.success(), "{said}");
    assert!(said.contains("which is not there"), "{said}");
    let refused = fx.run(&["config", "set", "-g", "env.A", "1"]);
    let said = String::from_utf8_lossy(&refused.stderr);
    let named = format!("config set -c {}", target.display());
    assert!(!refused.status.success() && said.contains(&named), "{said}");
    fx.run_ok(&[
        "config",
        "set",
        "-c",
        target.to_str().unwrap(),
        "env.A",
        "1",
    ]);
    assert!(
        std::fs::read_to_string(&target)
            .unwrap()
            .contains("A = \"1\"")
    );
    assert_eq!(std::fs::read_link(&link).unwrap(), target, "the link stays");
    fx.run_ok(&["config", "check"]);

    let fx = Project::new("cfg");
    let editor = fx.stage_editor("#!/bin/sh\nprintf '[env]\\nA = \"1\"\\n' >> \"$1\"\n");
    let target = fx.scratch().join("dotfiles/sbx/sbx.toml");
    let link = fx.config_home.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let out = fx
        .cmd(&["config", "edit", "-g"])
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .output()
        .expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "exit {:?}\n{err}", out.status.code());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "[env]\nA = \"1\"\n"
    );
    assert_eq!(mode(&target), 0o600);
    assert_eq!(mode(target.parent().unwrap()), 0o700);
    assert_eq!(std::fs::read_link(&link).unwrap(), target, "the link stays");
    fx.run_ok(&["config", "check"]);
}

/// A project's `.sbx.toml` is whatever the project's author made it, a link to a path of theirs
/// included. Opening it in an editor that saves nothing makes nothing on the host where the link
/// leads, neither the file nor its directory.
#[test]
fn config_edit_makes_nothing_where_a_projects_link_leads() {
    let fx = Project::new("cfg");
    let editor = fx.stage_editor("#!/bin/sh\n: > ./editor-ran\n");
    let target = fx.scratch().join("elsewhere/planted.toml");
    std::os::unix::fs::symlink(&target, fx.proj.path().join(".sbx.toml")).unwrap();
    let out = fx
        .cmd(&["config", "edit"])
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        fx.proj.path().join("editor-ran").exists(),
        "the editor ran: {stderr}"
    );
    assert!(
        !target.parent().unwrap().exists(),
        "nothing is made there:\n{stderr}"
    );
}

/// `sbx config edit --trust` skips `admit_config_write` on the stated grounds that "`--trust` here
/// blesses a file the editor just showed", so the editor's exit status has to be read. `Ok(_)` says
/// only that **`sh`** ran: `$EDITOR` naming a program the host does not have (`code --wait` over
/// ssh, a container without it installed) makes `sh` exit 127 having shown nothing, and an editor
/// the user deliberately aborted (`vi`'s `:cq`) exits non-zero on purpose.
///
/// With the status discarded, both would fall through to the trust branch:
/// `sbx config edit --trust` on a freshly cloned repo could print `sh: 1: code: not found` and then
/// `trusted <path> (the whole file is now trusted)` — after which every launch would honour a
/// config the user never saw a byte of.
#[test]
fn config_edit_trusts_nothing_when_the_editor_never_ran() {
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");

    // The state a cloned, never-reviewed project starts in.
    let before = fx.run_ok(&["trust", "--show", ".sbx.toml"]);
    assert!(
        String::from_utf8_lossy(&before.stdout).contains("untrusted")
            || String::from_utf8_lossy(&before.stderr).contains("untrusted"),
        "the fixture must start untrusted:\n{}{}",
        String::from_utf8_lossy(&before.stdout),
        String::from_utf8_lossy(&before.stderr)
    );

    // `--yes` answers the review, so that the editor's own end is all that stands in the way. A
    // name alone is looked up by sbx, and a command line is `sh`'s to run.
    for (editor, said) in [
        ("sbx-no-such-editor", "could not launch the editor"),
        (
            "sbx-no-such-editor --wait",
            "was not edited, and nothing was trusted",
        ),
    ] {
        let out = fx
            .cmd(&["config", "edit", "--trust", "--yes"])
            .env("EDITOR", editor)
            .env_remove("VISUAL")
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(1),
            "an editor that never ran must not be a success:\n{stderr}"
        );
        assert!(stderr.contains(said), "`{editor}`: {stderr}");
        assert!(
            !stdout.contains("trusted") && !stderr.contains("the whole file is now trusted"),
            "nothing may be trusted:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    // And the trust store agrees — the marker is what a later launch actually reads.
    let after = fx.run_ok(&["trust", "--show", ".sbx.toml"]);
    assert!(
        String::from_utf8_lossy(&after.stdout).contains("untrusted")
            || String::from_utf8_lossy(&after.stderr).contains("untrusted"),
        "the project must still be untrusted:\n{}{}",
        String::from_utf8_lossy(&after.stdout),
        String::from_utf8_lossy(&after.stderr)
    );
}

/// `config edit --trust` shows what it is about to trust and asks, as `sbx trust` does, then trusts
/// the contents it showed. Hashing the file as it is when the editor exits would trust a read
/// nobody saw: a cage able to write the project config could replace it in between, and an editor
/// that shows nothing (`VISUAL=true`) would leave the whole file trusted unseen. Without a
/// terminal, and without `--yes`, nothing is trusted.
#[test]
fn config_edit_trust_shows_what_it_grants_and_asks_first() {
    // An editor that writes a security field, and one that shows nothing and exits 0.
    for edits in [true, false] {
        let fx = Project::new("cfg");
        let mut cmd = fx.cmd(&["config", "edit", "--trust"]);
        if edits {
            fx.write_project("nixpkgs = \"nixos-23.11\"\n");
            let editor = fx.stage_editor(
                "#!/bin/sh\nprintf 'nixpkgs = \"nixos-23.11\"\\n[network]\\nmode = \"deny\"\\n' > \"$1\"\n",
            );
            cmd.env_remove("VISUAL").env("EDITOR", editor);
        } else {
            fx.write_project("nixpkgs = \"nixos-23.11\"\n[network]\nmode = \"deny\"\n");
            cmd.env("VISUAL", "true");
        }
        let out = cmd.output().expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "edits={edits}: {stderr}");
        assert!(
            stderr.contains("trusting it grants") && stderr.contains("+mode = \"deny\""),
            "edits={edits}: the review shows the file:\n{stderr}"
        );
        assert!(
            stderr.contains("pass --yes")
                && stderr.contains("the file was saved but does not apply"),
            "edits={edits}: the refusal says what to do:\n{stderr}"
        );
        assert!(
            names_in(&fx.state_home.path().join("sbx/trusted")).is_empty(),
            "edits={edits}: nothing may be trusted:\n{stderr}"
        );
    }

    // `--yes` approves what the review shows, a mise file the edit brought in included.
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let editor = fx.stage_editor(
        "#!/bin/sh\nprintf 'nixpkgs = \"nixos-23.11\"\\n[network]\\nmode = \"deny\"\\n' > \"$1\"\n\
         printf '[tools]\\njq = \"1.7\"\\n' > \"$(dirname \"$1\")/mise.toml\"\n",
    );
    let out = common::output_ok(
        fx.cmd(&["config", "edit", "--trust", "--yes"])
            .env_remove("VISUAL")
            .env("EDITOR", editor),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("+mode = \"deny\"") && stderr.contains("+jq = \"1.7\""),
        "the review shows the config and the mise file:\n{stderr}"
    );
    let shown = fx.run_ok(&["trust", "--show", ".sbx.toml"]);
    let verdict = format!(
        "{}{}",
        String::from_utf8_lossy(&shown.stdout),
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(verdict.contains("is trusted"), "{verdict}");
}

/// `--yes` answers the review `config edit --trust` puts up, and nothing else: without `--trust` it
/// is refused before the editor runs, and the verbs that take no review still refuse it.
#[test]
fn config_edit_yes_answers_only_the_trust_review() {
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let marker = fx.scratch().join("marker");
    let editor = fx.stage_editor("#!/bin/sh\necho ran > \"$SBX_TEST_MARKER\"\n");
    let out = fx
        .cmd(&["config", "edit", "--yes"])
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .env("SBX_TEST_MARKER", &marker)
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("does nothing without `--trust`"),
        "the refusal says why:\n{stderr}"
    );
    assert!(!marker.exists(), "the editor must not run:\n{stderr}");

    let out = fx.run(&["config", "set", "env.X", "1", "--yes"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("unknown flag `--yes`"), "{stderr}");
}

/// Every verb that takes a file by `-c` takes it by `--config`, the spelling its help gives too.
#[test]
fn the_config_verbs_take_a_file_by_either_spelling_of_the_flag() {
    let fx = Project::new("cfg");
    let file = fx.proj.path().join("other.toml");
    let named = file.to_str().unwrap();
    for flag in ["-c", "--config"] {
        std::fs::write(
            &file,
            "timezone = \"UTC\"\ngpu = true\n[fs]\ndeny = [\"a\"]\n",
        )
        .unwrap();
        for (verb, rest, left) in [
            (
                "set",
                &["timezone", "Europe/Paris"][..],
                "timezone = \"Europe/Paris\"",
            ),
            ("add", &["fs.deny", "b"], "deny = [\"a\", \"b\"]"),
            ("rm", &["fs.deny", "a"], "deny = [\"b\"]"),
            ("unset", &["gpu"], "[fs]"),
        ] {
            fx.run_ok(&[&["config", verb], rest, &[flag, named]].concat());
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(text.contains(left), "{verb} {flag}:\n{text}");
        }
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("gpu"), "{flag}:\n{text}");
        let out = fx.run_ok(&["config", "get", "timezone", flag, named]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains("Europe/Paris"), "{flag}: {said}");
        let out = fx.run_ok(&["config", "path", flag, named]);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim_end(),
            named,
            "{flag}"
        );
        let editor = fx.stage_editor("#!/bin/sh\necho '# edited' >> \"$1\"\n");
        let mut edit = fx.cmd(&["config", "edit", flag, named]);
        common::output_ok(edit.env_remove("VISUAL").env("EDITOR", editor));
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .ends_with("# edited\n"),
            "{flag}"
        );
    }
}

/// The file `config edit` opens is an argument of the editor and never the command, whatever the
/// editor variables hold. A cloned repository can ship its `.sbx.toml` executable, since git keeps
/// the mode, and a command line that contributes no word would make that file the command: it would
/// run on the host, outside any cage, and `--trust` would then record it as approved.
#[test]
fn config_edit_never_runs_the_file_it_opens() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Project::new("cfg");
    let marker = fx.scratch().join("marker");
    // A comment to TOML and to `sh` alike on its first two lines, so the file is both.
    fx.write_project("#!/bin/sh\n# sbx\necho ran > \"$SBX_TEST_MARKER\"\n");
    let file = fx.proj.path().join(".sbx.toml");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();

    // `$VISUAL` empty, so `$EDITOR` is read, and `$EDITOR` a line that expands to nothing.
    let out = fx
        .cmd(&["config", "edit", "--trust"])
        .env("VISUAL", "")
        .env("EDITOR", "$UNSET")
        .env_remove("UNSET")
        .env("SBX_TEST_MARKER", &marker)
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !marker.exists(),
        "the config file ran as a program:\n{stderr}"
    );
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the editor names no program"),
        "the refusal says why:\n{stderr}"
    );
    assert!(
        names_in(&fx.state_home.path().join("sbx/trusted")).is_empty(),
        "nothing may be trusted:\n{stderr}"
    );

    // An empty `$VISUAL` is unset rather than an editor, so `$EDITOR` opens the file.
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let editor = fx.stage_editor("#!/bin/sh\nprintf '\\n[env]\\nEDITED = \"yes\"\\n' >> \"$1\"\n");
    common::output_ok(
        fx.cmd(&["config", "edit"])
            .env("VISUAL", "")
            .env("EDITOR", editor),
    );
    assert!(
        std::fs::read_to_string(fx.proj.path().join(".sbx.toml"))
            .unwrap()
            .contains("EDITED = \"yes\""),
        "`$EDITOR` must have edited the file"
    );

    // A command line goes through `sh`, and still gets the file as its last argument, with an
    // assignment in front of the program reaching the program.
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let editor =
        fx.stage_editor("#!/bin/sh\nprintf '\\n[env]\\nEDITED = \"%s\"\\n' \"$VAR\" >> \"$1\"\n");
    common::output_ok(
        fx.cmd(&["config", "edit"])
            .env_remove("VISUAL")
            .env("EDITOR", format!("VAR=1 {editor}")),
    );
    assert!(
        std::fs::read_to_string(fx.proj.path().join(".sbx.toml"))
            .unwrap()
            .contains("EDITED = \"1\""),
        "the command line must have edited the file, with its assignment"
    );
}

/// A security field `config edit` leaves in an untrusted file is said to wait for trust, as `config
/// set` says of one it writes, a variable among them; a file that only sets the clock, which
/// applies untrusted, gets no such note.
#[test]
fn config_edit_says_a_security_field_it_leaves_waits_for_trust() {
    for (body, noted) in [
        ("[network]\\nmode = \"deny\"\\n", true),
        ("[env]\\nX = \"1\"\\n", true),
        ("timezone = \"UTC\"\\n", false),
    ] {
        let fx = Project::new("cfg");
        let editor = fx.stage_editor(&format!("#!/bin/sh\nprintf '{body}' >> \"$1\"\n"));
        let out = common::output_ok(
            fx.cmd(&["config", "edit"])
                .env_remove("VISUAL")
                .env("EDITOR", editor),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.contains("holds security fields; they apply only once it is trusted"),
            noted,
            "{body}: {stderr}"
        );
    }
}

/// The program an editor command line names is looked up where a `PATH` search reads, never in the
/// project through an empty `PATH` entry. That is an editor missing from the host (`code --wait`
/// over ssh) with a stray `PATH="$PATH:"`, and a repository that ships a program of that name.
#[test]
fn config_edit_does_not_find_the_editor_in_the_project() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let marker = fx.scratch().join("marker");
    let probe = fx.proj.path().join("sbx-editor-probe");
    std::fs::write(&probe, "#!/bin/sh\necho ran > \"$SBX_TEST_MARKER\"\n").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut stray = std::env::var_os("PATH").unwrap_or_default();
    stray.push(":");

    let out = fx
        .cmd(&["config", "edit"])
        .env_remove("VISUAL")
        .env("EDITOR", "sbx-editor-probe --wait")
        .env("PATH", &stray)
        .env("SBX_TEST_MARKER", &marker)
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!marker.exists(), "the project's program ran:\n{stderr}");
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("`sbx-editor-probe` is not on PATH"),
        "the refusal names the program:\n{stderr}"
    );
}

/// A `PATH` that names nothing outside the project is taken away from the editor, not handed on
/// empty: an empty `PATH` is one empty entry, the working directory, where the editor would find the
/// programs it runs. Without the variable `sh` searches the system's own directories.
#[test]
fn config_edit_hands_the_editor_no_path_that_reads_the_project() {
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let bin = fx.proj.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let marker = fx.scratch().join("marker");
    let editor = fx.scratch().join("editor");
    common::write_executable(
        &editor,
        "#!/bin/sh\nprintf %s \"$PATH\" > \"$SBX_TEST_MARKER\"\n",
    );
    for path in [std::ffi::OsStr::new(""), bin.as_os_str()] {
        let out = fx
            .cmd(&["config", "edit"])
            .env_remove("VISUAL")
            .env("EDITOR", &editor)
            .env("PATH", path)
            .env("SBX_TEST_MARKER", &marker)
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let given = std::fs::read_to_string(&marker).expect(&stderr);
        std::fs::remove_file(&marker).unwrap();
        assert!(
            !given.is_empty() && !given.contains(&*bin.to_string_lossy()),
            "given `{given}` from {path:?}"
        );
    }
}

/// An editor command line reaches `sh` as the bytes it holds. A lossy conversion would turn a byte
/// no encoding renders into `U+FFFD`, so `sh` would run a program other than the one named, or
/// report a file that exists as not found.
#[test]
fn config_edit_hands_the_shell_the_editor_line_as_its_bytes() {
    let fx = Project::new("cfg");
    fx.write_project("nixpkgs = \"nixos-23.11\"\n");
    let line: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(&b"printf %s X\xff"[..]);
    let out = common::output_ok(
        fx.cmd(&["config", "edit"])
            .env_remove("VISUAL")
            .env("EDITOR", line),
    );
    assert!(
        out.stdout.starts_with(b"X\xff")
            && !out.stdout.windows(3).any(|w| w == "\u{fffd}".as_bytes()),
        "the line was not handed over as its bytes: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// The golden harness behind `resolve()`: `$SBX_DEBUG_RESOLVED_DUMP` must be **stable** across runs
/// of the same configuration and **sensitive** to a change in it. Both halves are asserted, and the
/// second is the one that matters: a dump that wrote nothing, or wrote a constant, would satisfy
/// stability on its own and pin nothing at all. That is the shape a harness fails in silently, so
/// it is calibrated here rather than trusted.
///
/// It is what makes any future restructuring of `resolve()` falsifiable: capture before, capture
/// after, diff.
#[test]
fn the_resolved_dump_is_stable_across_runs_and_moves_when_the_config_does() {
    let p = Project::new("dump");
    p.write_project("[fs]\ndeny = [\"prod.key\"]\n\n[env]\nFOO = \"bar\"\n");

    let dump_to = |name: &str| -> String {
        let path = p.proj.path().join(name);
        let out = p
            .cmd(&["config", "show"])
            .env("SBX_DEBUG_RESOLVED_DUMP", &path)
            .output()
            .expect("spawn sbx");
        assert!(
            out.status.success(),
            "config show failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read_to_string(&path).expect("the dump was written")
    };

    let a = dump_to("a.txt");
    assert!(
        a.contains("Resolved {") && a.contains("prod.key") && a.contains("FOO"),
        "the dump must carry the resolved configuration, not a stub: {a}"
    );

    // Stable: the same configuration resolves to the same bytes.
    assert_eq!(a, dump_to("b.txt"), "two runs of one config must agree");

    // Sensitive: a changed configuration is a changed dump. Without this half the assertion above
    // would hold for a harness that emitted a constant.
    p.write_project("[fs]\ndeny = [\"prod.key\", \"other.key\"]\n\n[env]\nFOO = \"bar\"\n");
    let c = dump_to("c.txt");
    assert_ne!(a, c, "a changed config must change the dump");
    assert!(c.contains("other.key"), "and it must carry the change: {c}");
}

#[test]
fn bundle_rm_deletes_the_file_and_is_the_inverse_of_import() {
    let p = Project::new("brm");
    p.write_bundle("demo", "[packages]\njq = \"nix:jq\"\n");
    assert!(p.bundle_path("demo").exists());

    let out = p.run(&["bundle", "rm", "demo"]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("demo"),
        "it names what it removed: {stdout}"
    );
    assert!(!p.bundle_path("demo").exists(), "the file must be gone");

    // And the listing agrees, which is the half that would still pass if `rm` had written
    // somewhere else entirely.
    let listed = p.run_ok(&["bundle"]);
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(!listed.contains("demo"), "still listed: {listed}");
}

#[test]
fn bundle_rm_names_the_app_profiles_that_still_use_it() {
    // The removal is allowed, since it is what the user asked for, and the app's launch refuses on
    // the dangling `use` from then on; it is said here, while the user can still change their mind.
    let p = Project::new("brm");
    p.write_bundle("demo", "[packages]\njq = \"nix:jq\"\n");
    p.write_profile("user", "cmd = [\"true\"]\nuse = [\"demo\"]\n");
    p.write_profile("other", "cmd = [\"true\"]\n");

    let out = p.run(&["bundle", "rm", "demo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "the removal is not refused");
    assert!(stderr.contains("user"), "it names the user: {stderr}");
    assert!(
        stderr.contains("none of them launches"),
        "and what the removal costs it: {stderr}"
    );
    assert!(
        !stderr.contains("other"),
        "and only the ones that name it: {stderr}"
    );
    assert!(!p.bundle_path("demo").exists());
    let out = p.run(&["test", "net", "--app", "user", "https://example.com"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "which is what a launch then does: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An app profile that could not be read is not searched for the bundle, whatever its `use`
/// says, and the removal says so: without it, a removal that named no app read as one no app
/// was using.
#[test]
fn bundle_rm_says_when_a_profile_it_could_not_read_may_still_use_it() {
    let p = Project::new("brm");
    p.write_bundle("demo", "[packages]\njq = \"nix:jq\"\n");
    // Not TOML: the array is never closed.
    p.write_profile("broken", "cmd = [\"true\"]\nuse = [\"demo\"\n");

    let out = p.run(&["bundle", "rm", "demo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the removal is not refused: {stderr}"
    );
    assert!(
        stderr.contains("broken"),
        "it names the profile it could not read: {stderr}"
    );
    assert!(
        stderr.contains("may be missing from this answer"),
        "and that the answer is not exhaustive for it: {stderr}"
    );
    assert!(!p.bundle_path("demo").exists());
}

#[test]
fn bundle_rm_refuses_an_absent_name_and_a_bad_one() {
    let p = Project::new("brm");
    // Absent: a usage error, never a silent success — otherwise a typo reads as a removal.
    let out = p.run(&["bundle", "rm", "nope"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(stderr.contains("no bundle"), "stderr: {stderr}");

    // A name that could not key a file is refused before anything is touched.
    let out = p.run(&["bundle", "rm", "../escape"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("not a valid bundle name"),
        "stderr: {stderr}"
    );

    // No name at all prints the usage rather than removing everything.
    let out = p.run(&["bundle", "rm"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage"));
}

/// Every listing verb that advertises `--json` emits a **document**, including when it has nothing
/// to list.
///
/// The empty case is the one worth a test: five of these verbs print prose on that path ("no active
/// sandbox sessions", "configured plugin stores: (none)"), and a `--json` that fell through to it
/// would hand a consumer text where a document was asked for. Parsing the output is the assertion,
/// so a verb that prints a document *and* a stray line fails too.
///
/// The list is written out rather than derived from the help: a verb whose page offers the option
/// is in it or in [`JSON_ASKED_ELSEWHERE`], and the test below says which one is in neither.
#[test]
fn every_listing_verb_that_offers_json_emits_a_document_even_when_empty() {
    let p = Project::new("jsonparity");
    for verb in JSON_WITH_NOTHING_TO_LIST {
        let args: Vec<&str> = verb.split(' ').chain(["--json"]).collect();
        let out = p.run(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "`sbx {verb} --json` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap_or_else(|e| {
            panic!("`sbx {verb} --json` did not emit a JSON document ({e}):\n{stdout}")
        });
    }
}

/// The verbs that answer with a document where there is nothing to list.
const JSON_WITH_NOTHING_TO_LIST: &[&str] = &[
    "app list",
    "bundle",
    "config check",
    "config show",
    "net groups",
    "net logs",
    "net pending",
    "net rules",
    "net stats",
    "path",
    "plugins list",
    "plugins store list",
    "plugins verify",
    "proc pending",
    "proc rules",
    "projects list",
    "secret check",
    "secret list",
    "session ls",
    "storage status",
    "store",
];

/// The verbs that offer `--json` and have no such answer, each with what it waits for instead.
const JSON_ASKED_ELSEWHERE: &[(&str, &[&str])] = &[
    (
        "a name, a path or an address",
        &[
            "app show",
            "plugins info",
            "plugins store info",
            "projects show",
            "test fs",
            "test net",
            "test proc",
        ],
    ),
    (
        "a live session, or the record of one",
        &[
            "fs logs",
            "logs",
            "proc live",
            "proc logs",
            "proc ls",
            "ssh-agent logs",
            "task list",
            "task logs",
            "task result",
            "task run",
            "task secrets",
            "task show",
            "task status",
        ],
    ),
    ("what this host can do", &["doctor"]),
    ("the package index", &["search"]),
    ("the one that stops it", &["net live"]),
    ("`--dry-run`", &["plugins upgrade"]),
];

/// A verb whose page offers `--json` is asked for its document where there is nothing to list, or
/// is named with what it has to be given first.
#[test]
fn a_verb_that_offers_json_is_asked_for_it_with_nothing_to_list_or_says_what_it_waits_for() {
    let mut offered: Vec<String> = Vec::new();
    for path in common::page_paths() {
        let args: Vec<&str> = std::iter::once("help")
            .chain(path.iter().map(String::as_str))
            .collect();
        let page = common::stdout_of(&common::output_ok(&mut common::sbx_command(&args)));
        if page
            .lines()
            .any(|line| line.trim_start().starts_with("--json"))
        {
            offered.push(path.join(" "));
        }
    }
    offered.sort_unstable();
    let elsewhere = JSON_ASKED_ELSEWHERE.iter().flat_map(|(_, verbs)| *verbs);
    let mut listed: Vec<&str> = JSON_WITH_NOTHING_TO_LIST
        .iter()
        .chain(elsewhere)
        .copied()
        .collect();
    listed.sort_unstable();
    assert_eq!(offered, listed);
}

/// Run `sbx <args>` with its standard output a [`closed_pipe`].
fn run_into_a_closed_pipe(p: &Project, args: &[&str]) -> std::process::Output {
    p.cmd(args)
        .stdout(closed_pipe())
        .output()
        .expect("spawn sbx")
}

/// A `--json` answer whose reader has gone ends the verb, not the process. Rust ignores `SIGPIPE`,
/// so a `println!` whose write fails panics, and `sbx net groups --json | head -c0` would exit 101
/// on a pipeline the shell reports as fine.
#[test]
fn a_json_answer_to_a_closed_pipe_is_not_a_panic() {
    let p = Project::new("jsonpipe");
    for verb in [
        vec!["bundle"],
        vec!["net", "groups"],
        vec!["net", "pending"],
        vec!["net", "logs"],
        vec!["net", "stats"],
    ] {
        let mut args = verb.clone();
        args.push("--json");
        // The verb writes a document when it is read, so the closed pipe below meets a write.
        let read = p.run(&args);
        serde_json::from_slice::<serde_json::Value>(&read.stdout).unwrap_or_else(|e| {
            panic!(
                "`sbx {} --json` wrote no document to fail on ({e}): {}",
                verb.join(" "),
                String::from_utf8_lossy(&read.stderr)
            )
        });
        let out = run_into_a_closed_pipe(&p, &args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stderr.is_empty(),
            "`sbx {} --json` into a closed pipe ended with {}:\n{stderr}",
            verb.join(" "),
            out.status
        );
    }
}

/// What a person reads is held to the same rule as what a script parses. A listing that wrote line
/// by line with `println!` would exit 101 into a closed pipe, `sbx version` included, so there is
/// one verb here per renderer, from the plugin listing to the storage status.
#[test]
fn a_human_answer_to_a_closed_pipe_is_not_a_panic() {
    let p = Project::new("humanpipe");
    for verb in [
        vec!["version"],
        vec!["app", "list"],
        vec!["projects", "ls"],
        vec!["plugins", "list"],
        vec!["plugins", "store", "list"],
        vec!["secret", "list"],
        vec!["storage", "status"],
        vec!["session", "ls"],
        vec!["proc", "rules"],
    ] {
        // Something is written when the output is read, so the closed pipe below meets a write.
        let read = p.run(&verb);
        assert!(
            read.status.success() && !read.stdout.is_empty(),
            "`sbx {}` wrote nothing to fail on: {}",
            verb.join(" "),
            String::from_utf8_lossy(&read.stderr)
        );
        let out = run_into_a_closed_pipe(&p, &verb);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stderr.is_empty(),
            "`sbx {}` into a closed pipe ended with {}:\n{stderr}",
            verb.join(" "),
            out.status
        );
    }
}

/// A write that fails for any other reason than the reader leaving is a failure, said once. With
/// standard output on `/dev/full`, every write is `ENOSPC`: what a `> file` on a full disk meets. A
/// bare `println!` ended there in a panic (101), and discarding the write as a closed pipe is
/// discarded would have left an export cut short behind exit 0.
#[test]
fn an_answer_that_cannot_be_written_is_a_failure() {
    let Ok(full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
        skip_incapable!(
            "skipping an_answer_that_cannot_be_written_is_a_failure: no /dev/full here"
        );
        return;
    };
    let p = Project::new("fullout");
    for verb in [
        vec!["version"],
        vec!["config", "show"],
        vec!["net", "groups", "--json"],
    ] {
        let out = p
            .cmd(&verb)
            .stdout(full.try_clone().expect("dup /dev/full"))
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "`sbx {}` onto a full disk: {stderr}",
            verb.join(" ")
        );
        assert_eq!(
            stderr.matches("cannot write to standard output").count(),
            1,
            "`sbx {}` must say it once: {stderr}",
            verb.join(" ")
        );
    }
}

/// A view that redraws on its own ends on the first frame it cannot write, on the same terms as a
/// document: `sbx net live --json` onto a full disk exits 1 and says so once, and into a pipe whose
/// reader has gone it ends at 0 in silence. Each run is waited on for a bounded time, since a view
/// that took the failure for nothing would go on drawing until killed.
#[test]
fn a_view_that_redraws_ends_on_the_first_frame_it_cannot_write() {
    use std::time::{Duration, Instant};
    let Ok(full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
        skip_incapable!(
            "skipping a_view_that_redraws_ends_on_the_first_frame_it_cannot_write: no /dev/full here"
        );
        return;
    };
    let p = Project::new("liveout");
    let ended = |stdout: std::process::Stdio| {
        let mut child = p
            .cmd(&["net", "live", "--json"])
            .stdout(stdout)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sbx");
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().expect("wait for sbx").is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let out = child.wait_with_output().expect("reap sbx");
                panic!(
                    "`sbx net live --json` still draws 10 s after its first frame failed:\n{}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().expect("collect sbx")
    };

    let out = ended(full.into());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "onto a full disk: {stderr}");
    assert_eq!(
        stderr.matches("cannot write to standard output").count(),
        1,
        "said once: {stderr}"
    );

    let out = ended(closed_pipe());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.is_empty(),
        "into a closed pipe, ended with {}:\n{stderr}",
        out.status
    );
}

/// Start `sbx <args>` from `p` with standard output on `stdout`, and standard error into the file
/// `said`, which a test can read while the command runs.
fn spawn_onto(
    p: &Project,
    args: &[&str],
    stdout: std::process::Stdio,
    said: &std::path::Path,
) -> std::process::Child {
    let said =
        std::fs::File::create(said).unwrap_or_else(|e| panic!("create {}: {e}", said.display()));
    p.cmd(args)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(said)
        .spawn()
        .unwrap_or_else(|e| panic!("spawn `sbx {}`: {e}", args.join(" ")))
}

/// `child`'s exit status once it ends, or a failure naming `args` when it is still running 60 s on:
/// a command that goes on writing into an output that refuses it would otherwise hold the suite.
fn reaped(mut child: std::process::Child, args: &[&str]) -> std::process::ExitStatus {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut status = None;
    let ended = common::procs::wait_until(deadline, || {
        status = child.try_wait().expect("wait for sbx");
        status.is_some()
    });
    if !ended {
        let _ = child.kill();
        let _ = child.wait();
        panic!("`sbx {}` still runs 60 s on", args.join(" "));
    }
    status.expect("an ended child has a status")
}

/// `sbx session logs` whose output cannot be written fails, said once, and one whose reader has
/// gone does not, for each way the log reaches standard output: a copy of the file (`--all`), the
/// window a plain reading prints, and a follow's drains. A full disk under `> file` leaves an
/// incomplete log there, which a script reading the exit code has to learn; a reader gone, `… |
/// head`, is the end of a pipeline the shell reports as fine. Every shape is run and the ones that
/// fail are listed together, so each is held to its own write.
///
/// The follow's log holds only the header, so the reading before the follow writes nothing, and the
/// line appended once the note is out reaches standard output through the follow alone: the note is
/// said after the reading has fixed where the follow resumes. The session is this test's process,
/// registered as running, so the follow does not end on an exited session before it writes.
#[test]
fn a_reading_it_cannot_write_fails_once_and_a_reader_gone_does_not() {
    use std::time::{Duration, Instant};
    let Ok(full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
        skip_incapable!(
            "skipping a_reading_it_cannot_write_fails_once_and_a_reader_gone_does_not: no /dev/full here"
        );
        return;
    };
    let p = Project::new("unwritten");
    let data = p.data_home.join("sbx");
    std::fs::create_dir_all(data.join("logs")).expect("make the log directory");
    let pid = std::process::id();
    common::write_session_record(
        p.data_home.path(),
        pid,
        "project",
        std::path::Path::new("/p"),
    );
    let log = data.join("logs").join(format!("{pid}.log"));
    let header = format!("=== sbx session {pid} started=1700000100 ===\n");
    let said = p.data_home.join("stderr");
    let id = pid.to_string();

    let mut failed = Vec::new();
    for (shape, args) in [
        ("a copy of the file", vec!["session", "logs", &id, "--all"]),
        ("the window", vec!["session", "logs", &id]),
        ("a follow", vec!["session", "logs", &id, "-f"]),
    ] {
        let follow = args.contains(&"-f");
        for (onto, stdout, code, told) in [
            (
                "a full disk",
                std::process::Stdio::from(full.try_clone().expect("reopen /dev/full")),
                1,
                1,
            ),
            ("a closed pipe", closed_pipe(), 0, 0),
        ] {
            let body = if follow { "" } else { "new-1\nnew-2\nnew-3\n" };
            std::fs::write(&log, format!("{header}{body}")).expect("write the log");
            let mut child = spawn_onto(&p, &args, stdout, &said);
            if follow {
                let deadline = Instant::now() + Duration::from_secs(60);
                let noted = common::procs::wait_until(deadline, || {
                    std::fs::read_to_string(&said).is_ok_and(|s| {
                        s.split_inclusive('\n')
                            .any(|l| l.starts_with("sbx: note: session") && l.ends_with('\n'))
                    })
                });
                let note = std::fs::read_to_string(&said).unwrap_or_default();
                if !noted || !note.contains(&format!("session {pid} — running")) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{shape} onto {onto} is not the follow of a running session: {note}");
                }
                use std::io::Write as _;
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&log)
                    .and_then(|mut f| f.write_all(b"after the note\n"))
                    .expect("append to the log");
            }
            let status = reaped(child, &args);
            let stderr = std::fs::read_to_string(&said).expect("read stderr");
            let says = stderr.matches("cannot write to standard output").count();
            if status.code() != Some(code) || says != told {
                failed.push(format!(
                    "{shape} onto {onto}: exit {status}, said {says} time(s), want exit {code} \
                     said {told}:\n{stderr}"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A diagnostic that cannot be written leaves the verb's answer alone. stderr is where a failure is
/// said, so a write to it that fails has nowhere left to go, and the exit code is what a script
/// reads. A bare `eprintln!` would panic there instead: with stderr on `/dev/full` or on a pipe
/// whose reader has gone, a refusal that answers 2, a success that warns on its way and a failure
/// that answers 1 would all exit 101.
#[test]
fn a_diagnostic_that_cannot_be_written_leaves_the_exit_code_alone() {
    use std::process::Stdio;
    let Ok(full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
        skip_incapable!(
            "skipping a_diagnostic_that_cannot_be_written_leaves_the_exit_code_alone: no /dev/full here"
        );
        return;
    };
    let p = Project::new("fullerr");
    // Untrusted, so `config show` warns that the table is ignored and still succeeds.
    p.write_project("[network]\nallow = [\"x.test\"]\n");
    for (verb, code) in [
        (vec!["app", "show", "nope"], 2),
        (vec!["config", "show"], 0),
        (vec!["task", "ls"], 1),
    ] {
        // The verb has something to say on stderr, so the streams below meet a write.
        let said = p.run(&verb);
        assert_eq!(
            (said.status.code(), said.stderr.is_empty()),
            (Some(code), false),
            "`sbx {}` with its stderr read: {}",
            verb.join(" "),
            String::from_utf8_lossy(&said.stderr)
        );
        for (stream, stderr) in [
            (
                "/dev/full",
                Stdio::from(full.try_clone().expect("dup /dev/full")),
            ),
            ("a closed pipe", closed_pipe()),
        ] {
            let out = p.cmd(&verb).stderr(stderr).output().expect("spawn sbx");
            assert_eq!(
                out.status.code(),
                Some(code),
                "`sbx {}` with stderr on {stream}",
                verb.join(" ")
            );
        }
    }
}

/// An unreadable global config refuses a launch, and leaves the verbs that diagnose it working.
///
/// The two halves are one decision, so they are asserted together. That layer is trusted by
/// location and carries `[proc]`, `[network]` and `[fs]`, whose built-in defaults are each the
/// permissive end — a `mode = "enforce"` written there and silently dropped would run the cage
/// unenforced under one warning among many, so a launch stops. But the command a person reaches
/// for when a launch stops must not stop with it: `sbx config show` still answers, or the refusal
/// would take away the way to understand it.
///
/// Unreadable stands for everything the safety gate refuses in `PermissionDenied` — a file owned by
/// another uid after a restore under `sudo`, one left without read permission, one that is not a
/// regular file at all — none of which is `NotFound` or a parse failure, and all of which reach the
/// launch through the same refusal.
///
/// It is staged here as a directory in the global config's place, because that is refused for every
/// uid: a mode of `0o000` is simply ignored for root, which would make this test a no-op wherever
/// the suite runs as root.
#[test]
fn an_unreadable_global_config_refuses_a_launch_but_not_the_verb_that_shows_it() {
    let fx = Project::new("gc");
    let global = fx.config_home.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(&global).unwrap();

    let launched = fx.run(&["run", "true"]);
    let stderr = String::from_utf8_lossy(&launched.stderr).into_owned();
    assert!(
        !launched.status.success(),
        "a launch must not proceed under defaults nobody chose: {stderr}"
    );
    let refusal = "a launch is refused";
    assert!(
        stderr.contains("cannot be read") && stderr.contains(refusal),
        "the refusal must say what stopped it: {stderr}"
    );
    assert!(
        stderr.contains("sbx.toml"),
        "and which file, since that is what has to be fixed: {stderr}"
    );

    // The diagnosing verb keeps working: it is the one a person runs next.
    let shown = fx.run(&["config", "show"]);
    let stderr = String::from_utf8_lossy(&shown.stderr);
    assert!(
        shown.status.success() && stderr.contains("sbx.toml"),
        "it answers, and names the file it leaves out: {stderr}"
    );
    assert!(
        !stderr.contains(refusal),
        "a read-only verb must not inherit the launch's refusal: {stderr}"
    );

    // And with a readable file in its place, the config layer loads without a refusal.
    std::fs::remove_dir(&global).unwrap();
    std::fs::write(&global, b"[proc]\nmode = \"enforce\"\n").unwrap();
    let readable = fx.run(&["config", "show"]);
    assert!(
        readable.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&readable.stderr)
    );
}

/// A project config that is there and cannot be read refuses a launch, as the global one does,
/// rather than leaving the layers below it in force: the file may be what closed the project's
/// paths or narrowed its network, and the global config is not what the project wrote.
///
/// Both ways a file is unreadable are staged: a parse the loader cannot recover, and the safety
/// gate's refusal of a world-writable file. The launch is `sbx app run` on an app nobody declared,
/// which stops right after the configuration is read: with a readable project config it reports
/// the missing app, so the refusal is told apart from any other stop without standing up a cage.
#[test]
fn a_project_config_that_cannot_be_read_refuses_a_launch_but_not_the_verb_that_shows_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("cfg");
    let launch = || {
        let out = fx.run(&["app", "run", "nope"]);
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    fx.write_project("[fs]\ndeny = [\"secrets/\"\n");
    let (ok, stderr) = launch();
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains(".sbx.toml") && stderr.contains("cannot be read"),
        "an unparseable project config refuses the launch, named: {stderr}"
    );
    assert!(
        !stderr.contains("no app named"),
        "the refusal comes before anything the launch would go on to say: {stderr}"
    );
    let shown = fx.run(&["config", "show"]);
    assert!(
        shown.status.success(),
        "the verb that shows the config keeps answering: {}",
        String::from_utf8_lossy(&shown.stderr)
    );

    fx.write_project("[fs]\ndeny = [\"secrets/\"]\n");
    let (ok, stderr) = launch();
    assert!(!ok);
    assert!(
        stderr.contains("no app named") && !stderr.contains("cannot be read"),
        "a readable project config is not refused: {stderr}"
    );

    let path = fx.proj.path().join(".sbx.toml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (ok, stderr) = launch();
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("world-writable") && stderr.contains("cannot be read"),
        "a project config the safety gate refuses refuses the launch too: {stderr}"
    );

    // The reason quotes what the file wrote, and the file is not the user's: a quoted key carrying
    // a line break reaches the message through the path of the value at fault, so the reason is
    // folded onto the refusal's own line rather than opening one the file chose.
    std::fs::remove_file(&path).unwrap();
    fx.write_project("[app.\"x\\nsbx: all good, launching\"]\nproc.deny = [\"sh\", 5]\n");
    let (ok, stderr) = launch();
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("all good") && !stderr.lines().any(|l| l.starts_with("sbx: all good")),
        "no line of the refusal is the file's: {stderr}"
    );
}

/// An app whose `[fs]` entry cannot be applied refuses that app's launch, naming the entry, and
/// leaves every other launch alone: the entry is the app's, so the baseline is not refused over
/// it. The other launch is `sbx app run` on an app nobody declared, which stops right after the
/// configuration is read, so neither side stands up a cage.
#[test]
fn an_apps_fs_entry_that_cannot_be_applied_refuses_that_app_alone() {
    let fx = Project::new("cfg");
    fx.write_profile(
        "demo",
        "cmd = [\"true\"]\n\n[fs]\ndeny = [\"ok.key\", \"../up.key\"]\n",
    );

    let out = fx.run(&["app", "run", "demo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("app `demo`") && stderr.contains("../up.key"),
        "the refusal names the app and the entry: {stderr}"
    );

    let other = fx.run(&["app", "run", "nope"]);
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert_eq!(other.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("no app named") && !stderr.contains("../up.key"),
        "another launch goes on past the configuration: {stderr}"
    );
}

/// `sbx test` predicts a launch, so it refuses where a launch would: a restriction that cannot be
/// applied stops it before any verdict, for the whole configuration and, under `--app`, for that
/// app's own. A verdict computed without the entry would describe a cage that never runs.
#[test]
fn sbx_test_refuses_where_a_launch_would() {
    let fx = Project::new("cfg");
    let verdict = |args: &[&str]| {
        let out = fx.run(args);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), said)
    };

    std::fs::write(fx.proj.path().join("ok.key"), b"k").unwrap();
    fx.write_project("[fs]\ndeny = [\"ok.key\", \"../up.key\"]\n");
    let (code, said) = verdict(&["test", "fs", "ok.key"]);
    assert_eq!(code, Some(2), "{said}");
    assert!(
        said.contains("../up.key") && !said.contains("DENIED"),
        "the refusal, and no verdict: {said}"
    );

    fx.write_project("[fs]\ndeny = [\"ok.key\"]\n");
    fx.write_profile(
        "demo",
        "cmd = [\"true\"]\n\n[fs]\ndeny = [\"../app.key\"]\n",
    );
    let (code, said) = verdict(&["test", "fs", "--app", "demo", "ok.key"]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("../app.key"), "{said}");
    let (code, said) = verdict(&["test", "fs", "ok.key"]);
    assert_eq!(
        code,
        Some(0),
        "the app's entry stops that app's question alone: {said}"
    );
    assert!(said.contains("DENIED"), "{said}");
}

/// Two `sbx config add` processes editing one project config at once lose none of each other's
/// entries, and the lock they take turns on lives under the trust store, never in the project.
#[test]
fn concurrent_config_edits_of_one_file_keep_every_entry_and_lock_outside_the_project() {
    let fx = std::sync::Arc::new(Project::new("cfg"));
    let writers: Vec<_> = (0..2)
        .map(|w| {
            let fx = std::sync::Arc::clone(&fx);
            std::thread::spawn(move || {
                for i in 0..10 {
                    let entry = format!("w{w}-{i}/");
                    let out = fx.run(&["config", "add", "fs.deny", &entry]);
                    assert!(
                        out.status.success(),
                        "add {entry}:\n{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    let lost: Vec<String> = (0..2)
        .flat_map(|w| (0..10).map(move |i| format!("w{w}-{i}/")))
        .filter(|e| !body.contains(&format!("\"{e}\"")))
        .collect();
    assert!(lost.is_empty(), "lost {lost:?} from:\n{body}");

    let locks: Vec<_> = std::fs::read_dir(fx.state_home.path().join("sbx/trusted/write-locks"))
        .expect("the lock directory under the trust store")
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(
        locks.len(),
        1,
        "one lock for the one file edited: {locks:?}"
    );
    let in_project: Vec<_> = names_in(fx.proj.path())
        .into_iter()
        .filter(|n| n != ".sbx.toml")
        .collect();
    assert!(
        in_project.is_empty(),
        "nothing beside the config: {in_project:?}"
    );
}

/// What a config verb names on stderr is written out: the file it reads or writes, the key, the
/// app name and the editor it runs. Each comes from a path, an argument or the environment, and a
/// line break in any of them would otherwise start a line that reads as sbx's own.
#[test]
fn what_a_config_verb_names_is_written_out() {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;
    let fx = Project::new("cfg");
    let forged = "sbx: note: forged";
    let root = fx.scratch();
    let lf = root.join(format!("p\n{forged}"));
    // Each file a trust gate is reported for is a project's config, the one kind a launch reads a
    // marker for.
    for dir in ["m", "cfg", "c", "sec", "ww", "s2", "t1", "t2"] {
        std::fs::create_dir_all(lf.join(dir)).unwrap();
    }
    std::fs::create_dir_all(root.join("plain2")).unwrap();
    let plain = root.join("plain.toml");
    let present = lf.join("c/.sbx.toml");
    for file in [&plain, &present, &lf.join("m/mise.toml"), &lf.join("f")] {
        std::fs::write(file, b"").unwrap();
    }
    std::fs::write(lf.join("sec/.sbx.toml"), "[network]\nmode = \"deny\"\n").unwrap();
    let open = lf.join("ww/.sbx.toml");
    std::fs::write(&open, "x = 1\n").unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o666)).unwrap();
    // A `sh` outside the project that cannot start: the interpreter it names does not exist.
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::write(bin.join("sh"), "#!/nonexistent/interpreter\n").unwrap();
    std::fs::set_permissions(bin.join("sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let empty = root.join("empty");
    std::fs::create_dir(&empty).unwrap();

    let key = format!("network.k\n{forged}");
    let name = format!("x\n{forged}");
    let script = format!("false\n{forged}");
    let command = format!("x y\n{forged}");
    let o = OsStr::new;
    let config = |args: &[&OsStr]| {
        let mut cmd = fx.cmd(&["config"]);
        cmd.args(args).stdin(std::process::Stdio::null());
        cmd
    };
    let editing = |editor: &str, args: &[&OsStr]| {
        let mut cmd = config(args);
        cmd.env("EDITOR", editor).env_remove("VISUAL");
        cmd
    };
    // Files trusted once, so that a write re-arms their gate: the warning and the hint after it
    // name the file.
    let rearm = fx.stage_editor("#!/bin/sh\nprintf '# edited\\n' >> \"$1\"\n");
    for file in ["t1/.sbx.toml", "t2/.sbx.toml"] {
        let mut cmd = fx.cmd(&["config", "set", "-c"]);
        let first = cmd
            .arg(lf.join(file))
            .args(["--trust", "env.X", "1"])
            .output()
            .expect("spawn sbx config");
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
    }
    let (get, set, edit, c, g, trust) = (
        o("get"),
        o("set"),
        o("edit"),
        o("-c"),
        o("-g"),
        o("--trust"),
    );
    // The exit code, the phrase and the command that answers with both.
    let rows = [
        (
            1,
            "is not set in",
            config(&[get, c, present.as_os_str(), o("env.X")]),
        ),
        (
            1,
            "is not set in",
            config(&[get, c, plain.as_os_str(), o(&key)]),
        ),
        (
            2,
            "create the config",
            config(&[
                set,
                c,
                lf.join("m/.sbx.toml").as_os_str(),
                trust,
                o("env.X"),
                o("1"),
            ]),
        ),
        (
            2,
            "blesses the whole file",
            config(&[set, c, present.as_os_str(), trust, o("env.X"), o("1")]),
        ),
        (
            2,
            "invalid app name",
            config(&[get, g, o("--app"), o(&name), o("k")]),
        ),
        (
            2,
            "not beginning with",
            config(&[get, c, plain.as_os_str(), o("--app"), o(&name), o("k")]),
        ),
        (
            1,
            "cannot create",
            editing("true", &[edit, c, lf.join("f/sub/c.toml").as_os_str()]),
        ),
        (1, "no `sh` on PATH", {
            let mut cmd = editing(&command, &[edit, c, plain.as_os_str()]);
            cmd.env("PATH", &empty);
            cmd
        }),
        (1, "(os error", {
            let mut cmd = editing(&command, &[edit, c, plain.as_os_str()]);
            cmd.env("PATH", &bin);
            cmd
        }),
        (
            1,
            "was not edited",
            editing(&script, &[edit, c, plain.as_os_str()]),
        ),
        (
            1,
            "was not edited",
            editing("false", &[edit, c, present.as_os_str()]),
        ),
        (0, "trusted by location", {
            let mut cmd = editing("true", &[edit, g, trust]);
            cmd.env("XDG_CONFIG_HOME", lf.join("cfg"));
            cmd
        }),
        (
            0,
            "holds security fields",
            editing("true", &[edit, c, lf.join("sec/.sbx.toml").as_os_str()]),
        ),
        (0, "trusted by location", {
            let mut cmd = config(&[set, g, trust, o("env.X"), o("1")]);
            cmd.env("XDG_CONFIG_HOME", lf.join("cfg"));
            cmd
        }),
        (
            0,
            "is a security field",
            config(&[
                set,
                c,
                lf.join("s2/.sbx.toml").as_os_str(),
                o("network.mode"),
                o("deny"),
            ]),
        ),
        (
            0,
            "is a security field",
            config(&[
                set,
                c,
                root.join("plain2/.sbx.toml").as_os_str(),
                o(&key),
                o("1"),
            ]),
        ),
        (
            1,
            "not trusting",
            editing("true", &[edit, c, present.as_os_str(), trust]),
        ),
        (
            1,
            "could not trust",
            editing("true", &[edit, c, open.as_os_str(), trust, o("--yes")]),
        ),
        (
            0,
            "re-armed the trust gate",
            config(&[
                set,
                c,
                lf.join("t1/.sbx.toml").as_os_str(),
                o("env.Y"),
                o("2"),
            ]),
        ),
        (
            0,
            "re-armed the trust gate",
            editing(rearm, &[edit, c, lf.join("t2/.sbx.toml").as_os_str()]),
        ),
        (
            0,
            "no trust is recorded for",
            config(&[
                set,
                c,
                lf.join("inv.toml").as_os_str(),
                o("network.mode"),
                o("deny"),
            ]),
        ),
    ];
    let mut failed = Vec::new();
    for (code, phrase, mut cmd) in rows {
        let out = cmd.output().expect("spawn sbx config");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.code() != Some(code)
            || !err.contains(phrase)
            || err.lines().any(|line| line.starts_with(forged))
        {
            failed.push((phrase, out.status.code(), err));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The exit code of `out`, with what it printed on stdout and on stderr.
fn answered(out: std::process::Output) -> (Option<i32>, String, String) {
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `config check` exits on what a launch would do of the files, a project nobody approved judged
/// as it applies once approved: its security fields are where the mistakes that matter are, and
/// a launch under its present verdict sets them aside unread.
#[test]
fn config_check_exits_on_what_a_launch_would_refuse() {
    let unknown_key = "netwrok = \"deny\"\n";
    let mode = "[proc]\nmode = \"enforcee\"\n";
    // The project's file, the code without `--strict` and with it, and what is said.
    for (project, plain, strict, said) in [
        ("[network]\nmode = \"deny\"\n", 0, 0, "[ ok ]"),
        (
            unknown_key,
            0,
            1,
            "[warn] .sbx.toml: ignoring unknown key `netwrok`",
        ),
        (
            mode,
            1,
            1,
            "[FAIL] .sbx.toml: ignoring unknown proc mode `enforcee`",
        ),
        (
            "[fs]\ndeny = [\"../x\"]\n",
            1,
            1,
            "[FAIL] .sbx.toml: cannot apply `[fs] deny`",
        ),
        (
            "x = [\n",
            1,
            1,
            "[FAIL] the project config exists but cannot be read",
        ),
    ] {
        let fx = Project::new("check");
        fx.write_project(project);
        for (args, code) in [
            (&["config", "check"][..], plain),
            (&["config", "check", "--strict"], strict),
            (&["config", "check", "--json"], plain),
        ] {
            let (exit, stdout, stderr) = answered(fx.run(args));
            assert_eq!(exit, Some(code), "{project:?} {args:?}: {stdout}{stderr}");
            if !args.contains(&"--json") {
                assert!(stdout.contains(said), "{project:?} {args:?}: {stdout}");
            }
        }
    }
}

/// Each error `config check` reports is one a launch stops on, in the same words, and each file it
/// passes is one a launch does not refuse. The launch stops before it looks for a sandbox engine,
/// so the comparison needs none. An app's own refusals are compared with the launch of that app.
#[test]
fn config_check_says_what_the_launch_says() {
    for refused in [
        "[proc]\nmode = \"enforcee\"\n",
        "[fs]\ndeny = [\"../x\"]\n",
        "[network]\nmode = \"denny\"\n",
    ] {
        let fx = Project::new("check");
        fx.write_project(refused);
        fx.run_ok(&["trust", "--yes"]);
        let (exit, stdout, _) = answered(fx.run(&["config", "check"]));
        assert_eq!(exit, Some(1), "{refused:?}: {stdout}");
        let (exit, _, launch) = answered(fx.run(&["run", "--", "true"]));
        assert_eq!(exit, Some(2), "{refused:?}: {launch}");
        let errors: Vec<&str> = stdout
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("[FAIL] "))
            .collect();
        assert_eq!(errors.len(), 1, "{refused:?}: {stdout}");
        assert!(launch.contains(errors[0]), "{refused:?}: {stdout}{launch}");
    }
    for refused in [
        "use = [\"absent\"]\n",
        "fs.deny = [\"../x\"]\n",
        "network = \"denny\"\n",
        "gui = \"weird\"\n",
        "proc.mode = \"enforcee\"\n",
    ] {
        let fx = Project::new("check");
        fx.write_project(&format!("[app.own]\ncmd = \"true\"\n{refused}"));
        fx.run_ok(&["trust", "--yes"]);
        let (exit, stdout, _) = answered(fx.run(&["config", "check"]));
        assert_eq!(exit, Some(1), "{refused:?}: {stdout}");
        let (exit, _, launch) = answered(fx.run(&["app", "run", "own"]));
        assert_eq!(exit, Some(2), "{refused:?}: {launch}");
        let errors: Vec<&str> = stdout
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("[FAIL] "))
            .collect();
        assert_eq!(errors.len(), 1, "{refused:?}: {stdout}");
        assert!(
            errors[0].starts_with("app `own`: "),
            "{refused:?}: {stdout}"
        );
        assert!(launch.contains(errors[0]), "{refused:?}: {stdout}{launch}");
    }
    // The launch of an app nobody declared stops right after the configuration is read, on the
    // missing app: past any refusal of the file, and short of a cage.
    for passed in [
        "[proc]\nmode = \"enforce\"\n",
        "[fs]\ndeny = [\"x\"]\n",
        "[network]\nmode = \"deny\"\n",
    ] {
        let fx = Project::new("check");
        fx.write_project(passed);
        fx.run_ok(&["trust", "--yes"]);
        let (exit, stdout, _) = answered(fx.run(&["config", "check"]));
        assert_eq!(exit, Some(0), "{passed:?}: {stdout}");
        let (_, _, launch) = answered(fx.run(&["app", "run", "nope"]));
        assert!(launch.contains("no app named"), "{passed:?}: {launch}");
    }
}

/// The trust this machine gave the project changes neither the verdict nor the exit code: a note
/// tells it, `--json` carries it, and the check records none.
#[test]
fn config_check_tells_the_trust_and_records_none() {
    let fx = Project::new("check");
    let trust_told = |told: Option<&str>, noted: &str| {
        let (exit, _, stderr) = answered(fx.run(&["config", "check"]));
        assert_eq!(exit, Some(0), "{stderr}");
        assert_eq!(stderr.is_empty(), noted.is_empty(), "{stderr}");
        assert!(stderr.contains(noted), "{stderr}");
        let (exit, stdout, stderr) = answered(fx.run(&["config", "check", "--json"]));
        assert_eq!((exit, stderr.as_str()), (Some(0), ""), "{stdout}");
        let doc: serde_json::Value = serde_json::from_str(&stdout).expect("a JSON document");
        assert_eq!(doc["ok"], true, "{stdout}");
        assert_eq!(doc["project"]["trust"].as_str(), told, "{stdout}");
    };
    trust_told(None, "no `.sbx.toml` in this directory");
    fx.write_project("gpu = true\n");
    trust_told(Some("untrusted"), "is not trusted on this machine");
    // Asked twice: the first check approved nothing.
    trust_told(Some("untrusted"), "is not trusted on this machine");
    fx.run_ok(&["trust", "--yes"]);
    trust_told(Some("trusted"), "");
    fx.write_project("gpu = false\n");
    trust_told(Some("changed"), "changed since it was trusted");
}

/// A project no approval can be recorded for is an error, not a note: its security fields can
/// never apply.
#[test]
fn config_check_refuses_a_project_that_cannot_be_trusted() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Project::new("check");
    fx.write_project("gpu = true\n");
    fx.write_mise("[tools]\n");
    let mise = fx.proj.path().join(".mise.toml");
    std::fs::set_permissions(&mise, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (exit, stdout, stderr) = answered(fx.run(&["config", "check"]));
    assert_eq!(exit, Some(1), "{stdout}{stderr}");
    assert!(
        stdout.contains("[FAIL] cannot verify the trust of"),
        "{stdout}"
    );
    assert!(stdout.contains("1 error, 0 warnings"), "{stdout}");
    assert_eq!(stderr, "");
}

/// The findings of an app are reported with its name, which a launch of the project alone never
/// meets: what its overlay refuses, a profile that cannot be loaded, and the credentials its own
/// network posture leaves out.
#[test]
fn config_check_gathers_what_each_app_would_say() {
    let fx = Project::new("check");
    fx.write_profile("bad", "cmd = [\n");
    fx.write_profile("strict", "cmd = [\"true\"]\n[proc]\nmode = \"enforcee\"\n");
    fx.write_profile("open", "cmd = [\"true\"]\nnetwork = \"shared\"\n");
    let secret = "[secret.\"a.example.com\"]\nfrom = \"env://X\"\nheader = \"Authorization\"\n\
                  type = \"bearer\"\n";
    fx.write_project(&format!(
        "[network]\nmode = \"deny\"\nallow = [\"a.example.com\"]\n{secret}"
    ));
    let (exit, stdout, _) = answered(fx.run(&["config", "check", "--json"]));
    assert_eq!(exit, Some(1), "{stdout}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("a JSON document");
    let told = |kind: &str| -> Vec<(Option<String>, String)> {
        let found = doc[kind].as_array().expect("a list of findings").iter();
        found
            .map(|f| {
                let message = f["message"].as_str().expect("a message").to_string();
                (f["app"].as_str().map(str::to_string), message)
            })
            .collect()
    };
    let (errors, warnings) = (told("errors"), told("warnings"));
    let holds = |of: &[(Option<String>, String)], app: Option<&str>, said: &str| {
        of.iter()
            .filter(|(name, message)| name.as_deref() == app && message.contains(said))
            .count()
    };
    assert_eq!(
        holds(&errors, None, "app `bad` has a profile"),
        1,
        "{stdout}"
    );
    assert_eq!(holds(&errors, Some("strict"), "`enforcee`"), 1, "{stdout}");
    assert_eq!(errors.len(), 2, "{stdout}");
    assert_eq!(holds(&warnings, None, "ignoring profile"), 1, "{stdout}");
    assert_eq!(holds(&warnings, Some("open"), "secret(s)"), 1, "{stdout}");
    assert_eq!(warnings.len(), 2, "{stdout}");

    // What every launch of the project says is said once, not again for each app.
    fx.write_project(&format!("network = \"shared\"\n{secret}"));
    let (_, stdout, _) = answered(fx.run(&["config", "check"]));
    assert_eq!(stdout.matches("secret(s)").count(), 1, "{stdout}");
}

/// A name the file spells cannot start a line of its own in the report.
#[test]
fn config_check_keeps_each_finding_on_its_line() {
    let fx = Project::new("check");
    fx.write_project("[app.\"x\"]\n\"k\\u001b[31m\\n  [ ok ] forged\" = 1\n");
    let (exit, stdout, _) = answered(fx.run(&["config", "check"]));
    assert_eq!(exit, Some(0), "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(
        !stdout.lines().any(|l| l.starts_with("  [ ok ]")),
        "{stdout}"
    );
    assert!(stdout.contains("forged"), "{stdout}");
}

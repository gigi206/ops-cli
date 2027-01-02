//! Integration tests for `sbx net` — the egress-policy listing/management surface — exercising
//! the built binary end to end against redirected config/state/data dirs and a temp project as
//! the working directory. Host-side: no cage, no nix, no network.

#[macro_use]
mod common;
use common::procs::Reaped;
use common::project::Project;
use common::table_at;

use std::process::Output;

impl Project {
    /// An `sbx net` run with no resolvable trust store: a relative `XDG_STATE_HOME` is ignored
    /// rather than resolved against the cwd, and with `HOME` cleared there is no absolute base
    /// left. This is the only way to reach the trust-store branch of a `--local` write from the
    /// outside.
    fn run_without_a_trust_store(&self, args: &[&str]) -> Output {
        self.cmd(args)
            .env("XDG_STATE_HOME", "relative/state")
            .env_remove("HOME")
            .output()
            .expect("spawn sbx")
    }
}

#[test]
fn net_rules_lists_config_and_builtin_rules_tagged_by_source() {
    let fx = Project::new("net");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"github.com\", \"*.nixos.org\"]\ndeny = [\"evil.nixos.org\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run(&["net", "rules"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // the mode header, the config allow/deny rules each tagged, and the built-in self-equip set
    assert!(stdout.contains("network: deny"), "{stdout}");
    // each L7 host rule renders the implicit `https://`, so the layer is visible at a glance
    assert!(
        stdout.contains("allow https://github.com  (config)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("allow https://*.nixos.org  (config)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("deny  https://evil.nixos.org  (config)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("allow {GET,HEAD} https://cache.nixos.org  (builtin)"),
        "the built-in self-equip set must be listed and tagged (read-only hosts scoped):\n{stdout}"
    );

    // `--source builtin` shows only the built-in set; the config rules are gone.
    let out = fx.run_ok(&["net", "rules", "--source", "builtin"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("(builtin)") && !stdout.contains("github.com  (config)"),
        "--source builtin must filter to the built-in set:\n{stdout}"
    );

    // `--source config` shows only the config rules; the built-in set is gone.
    let out = fx.run_ok(&["net", "rules", "-s", "config"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("github.com  (config)") && !stdout.contains("(builtin)"),
        "--source config must filter to the config rules:\n{stdout}"
    );

    // `--filter` substring-matches the rule text (case-insensitive).
    let out = fx.run_ok(&["net", "rules", "--filter", "EVIL"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("evil.nixos.org") && !stdout.contains("github.com"),
        "--filter must substring-match case-insensitively:\n{stdout}"
    );

    // a filter that matches nothing reports it (not silent empty output).
    let out = fx.run_ok(&["net", "rules", "--filter", "zzz-no-match"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("no rules match the filter"));
}

#[test]
fn net_rules_json_emits_the_mode_and_tagged_rules() {
    let fx = Project::new("net");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let json = common::json_of(&fx.run_ok(&["net", "rules", "--source", "config", "--json"]));
    assert_eq!(json["mode"], "deny");
    assert_eq!(json["rules"][0]["rule"], "https://github.com");
    assert_eq!(json["rules"][0]["kind"], "Allow");
    assert_eq!(json["rules"][0]["source"], "Config");
}

/// The listing is the one of a launch from the same shell, an app's included: a variable that
/// brings rules of its own shows them, one that ends the filtering leaves none, and a configuration
/// a launch refuses has no listing.
#[test]
fn net_rules_reads_the_overrides_a_launch_reads() {
    let fx = Project::new("net");
    fx.write_global(
        "[network]\nmode = \"deny\"\nallow = [\"api.example.test\"]\n\
         deny = [\"tracker.example.test\"]\n",
    );
    fx.write_profile("tool", "cmd = [\"true\"]\n");
    let rules = |args: &[&str], set: &[(&str, &str)]| {
        let mut cmd = fx.cmd(&["net", "rules", "--source", "config"]);
        let out = cmd.args(args).envs(set.iter().copied()).output();
        let out = out.expect("spawn sbx");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let set = [("SBX_NET", "deny=ads.example.test")];
    // An app reads by default, which its own listing shows on the rule it inherits.
    for (args, allowed) in [
        (&[][..], "allow https://api.example.test"),
        (
            &["--app", "tool"],
            "allow {GET,HEAD} https://api.example.test",
        ),
    ] {
        let (exit, stdout, stderr) = rules(args, &[]);
        assert_eq!(exit, Some(0), "{args:?}: {stderr}");
        assert!(stdout.contains(allowed), "{stdout}");

        let (exit, stdout, stderr) = rules(args, &set);
        assert_eq!(exit, Some(0), "{args:?}: {stderr}");
        assert!(
            stdout.contains("deny  https://ads.example.test  (config)")
                && !stdout.contains("api.example.test"),
            "{args:?}: {stdout}"
        );
        assert!(
            stderr.contains("do not apply to this launch: `https://tracker.example.test`"),
            "{args:?}: what the override leaves behind is said: {stderr}"
        );
    }

    let (exit, stdout, stderr) = rules(&[], &[("SBX_NET", "shared")]);
    assert_eq!(exit, Some(0), "{stderr}");
    assert!(stdout.contains("network: shared"), "{stdout}");

    let (exit, stdout, stderr) = rules(&[], &[("SBX_NET", "nope")]);
    assert_eq!(exit, Some(2), "{stdout}{stderr}");
    assert!(
        stdout.is_empty() && stderr.contains("sbx: net rules: "),
        "{stderr}"
    );
}

#[test]
fn net_rules_under_a_non_filtering_posture_has_no_rules() {
    let fx = Project::new("net");
    fx.write_project("network = \"shared\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["net", "rules"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    // No rules at all — not even the built-in set, which the proxy unions only under a filtering
    // posture (it does not run under `shared`).
    assert!(
        stdout.contains("network: shared")
            && stdout.contains("no egress rules")
            && !stdout.contains("(builtin)"),
        "shared must list no rules, including no built-in set:\n{stdout}"
    );

    fx.write_project("network = \"none\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["net", "rules"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("network: none") && stdout.contains("no egress rules"),
        "none must list no rules:\n{stdout}"
    );
}

#[test]
fn net_rules_reflects_the_trust_gate() {
    // The gate teeth: a GLOBAL filtering posture (trusted by location) stands, while an UNTRUSTED
    // project's attempt to add its own rule is dropped — so the listing shows the global rule and
    // the built-in set, but never the untrusted project's rule.
    let fx = Project::new("net");
    fx.write_global("[network]\nmode = \"deny\"\nallow = [\"global.example\"]\n");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"project.example\"]\n");
    // deliberately NOT trusting the project.

    let out = fx.run(&["net", "rules"]);
    assert!(
        out.status.success(),
        "an untrusted project must not hard-fail"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("allow https://global.example  (config)"),
        "the global (trusted-by-location) rule must stand:\n{stdout}"
    );
    assert!(
        !stdout.contains("project.example"),
        "an untrusted project's rule must never appear:\n{stdout}"
    );
    assert!(
        stderr.contains("network") && stderr.contains("untrusted"),
        "the dropped project posture must be explained:\n{stderr}"
    );
}

#[test]
fn net_rejects_an_unknown_subcommand_and_source() {
    let fx = Project::new("net");
    // an unknown `net` subcommand
    let out = fx.run(&["net", "bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("rules"));

    // an unknown rule source (`config`/`builtin`/`session` are the known ones)
    fx.write_project("network = \"deny\"\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run(&["net", "rules", "--source", "bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("config, builtin, session"),
        "an unknown source must name the known ones"
    );
}

#[test]
fn net_rules_source_session_is_accepted_and_empty_without_live_sessions() {
    let fx = Project::new("net");
    // `--source session` is a live query, valid even with no config and no running sessions: it
    // succeeds with an empty listing under the session header (not the unknown-source error).
    let out = fx.run(&["net", "rules", "--source", "session"]);
    assert!(out.status.success(), "session is a valid source");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("session egress rules"), "{stdout}");
    assert!(stdout.contains("no rules declared"), "{stdout}");

    // `--json` is a clean empty list tagged `session`.
    let v = common::json_of(&fx.run_ok(&["net", "rules", "--source", "session", "--json"]));
    assert_eq!(v["mode"], "session");
    assert_eq!(v["rules"].as_array().map(|a| a.len()), Some(0));

    // A source has one name, the one the refusal of any other gives.
    let refused = fx.run(&["net", "rules", "--source", "manual"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("unknown rule source \"manual\" (known: config, builtin, session)"),
        "{refused:?}"
    );
}

#[test]
fn net_pending_session_flag_without_a_live_session_is_refused() {
    let fx = Project::new("net");
    // `--session` (like a bare answer) needs a live session; absent one it is a pointed refusal, not
    // a crash. Combined `--session --save` parses too (both extracted before the scope parser).
    let out = fx.run(&[
        "net",
        "pending",
        "allow",
        "4294967295.1",
        "--session",
        "--save",
        "-l",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no live session"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn net_allow_bootstraps_a_local_allowlist_retrusts_and_rules_shows_it() {
    let fx = Project::new("net");
    // A fresh project (no .sbx.toml): `allow` bootstraps a deny-by-default allowlist and re-trusts.
    let out = fx.run(&["net", "allow", "github.com"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mode `deny`")
            && stdout.contains("github.com")
            && stdout.contains("re-trusted"),
        "bootstrap must report the created posture and the re-trust:\n{stdout}"
    );
    // The round-trip: the project is now trusted, so the rule is honored and `sbx net rules` lists
    // it as a config rule (a re-trust failure would have left it untrusted and dropped).
    let rules = fx.run_ok(&["net", "rules"]);
    assert!(
        String::from_utf8_lossy(&rules.stdout).contains("allow https://github.com  (config)"),
        "the persisted, re-trusted rule must appear in `sbx net rules`:\n{}",
        String::from_utf8_lossy(&rules.stdout)
    );

    // A second add of the same rule is an idempotent no-op.
    let again = fx.run_ok(&["net", "allow", "github.com"]);
    assert!(String::from_utf8_lossy(&again.stdout).contains("already present"));
}

#[test]
fn net_mute_and_unmute_round_trip_through_config() {
    let fx = Project::new("net");
    // A mute needs a filtering posture (nothing to suppress otherwise) — bootstrap one first.
    assert!(
        fx.run(&["net", "allow", "api.example.com"])
            .status
            .success()
    );

    // Mute a noisy denied host: it persists to `[network] mute` and re-trusts the project.
    let muted = fx.run(&["net", "mute", "play.googleapis.com"]);
    assert!(
        muted.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&muted.stderr)
    );
    let stdout = String::from_utf8_lossy(&muted.stdout);
    assert!(
        stdout.contains("play.googleapis.com") && stdout.contains("re-trusted"),
        "mute must persist and re-trust:\n{stdout}"
    );

    // It reloads and `sbx net rules` lists it as a config mute rule (tagged `mute`, not allow/deny).
    let rules = fx.run_ok(&["net", "rules"]);
    assert!(
        String::from_utf8_lossy(&rules.stdout)
            .contains("mute  https://play.googleapis.com  (config)"),
        "the persisted mute must appear in `sbx net rules`:\n{}",
        String::from_utf8_lossy(&rules.stdout)
    );

    // `unmute` removes it; a second `unmute` is an idempotent reported no-op.
    let unmuted = fx.run(&["net", "unmute", "play.googleapis.com"]);
    assert!(
        unmuted.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&unmuted.stderr)
    );
    assert!(
        String::from_utf8_lossy(&unmuted.stdout).contains("removed"),
        "unmute must report the removal:\n{}",
        String::from_utf8_lossy(&unmuted.stdout)
    );
    let rules = fx.run_ok(&["net", "rules"]);
    assert!(
        !String::from_utf8_lossy(&rules.stdout).contains("play.googleapis.com"),
        "the mute rule is gone after unmute:\n{}",
        String::from_utf8_lossy(&rules.stdout)
    );
    let again = fx.run_ok(&["net", "unmute", "play.googleapis.com"]);
    assert!(
        String::from_utf8_lossy(&again.stdout).contains("no change"),
        "a redundant unmute is a reported no-op:\n{}",
        String::from_utf8_lossy(&again.stdout)
    );
}

/// `net rules` lists the full form of a rule, which is not how the file holds it. Asked for by that
/// form, a removal names the entry that is for the same destination, written out, and leaves the
/// file as it is.
#[test]
fn a_removal_by_the_listed_form_names_the_entry_as_it_is_written() {
    let fx = Project::new("net");
    let config = "[network]\nmode = \"deny\"\nallow = [\"api.test\"]\ndeny = [\"{POST} b.test\"]\n\
                  mute = [\"{GET} re:^https://c`\\\\x1b\"]\n";
    fx.write_project(config);
    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);
    let rules = fx.run_ok(&["net", "rules"]);
    let rules = String::from_utf8_lossy(&rules.stdout).into_owned();
    assert!(rules.contains("https://api.test"), "{rules}");

    for (verb, listed, noun, held) in [
        ("unallow", "https://api.test", "allow", "`api.test`"),
        ("undeny", "{POST} https://b.test", "deny", "`{POST} b.test`"),
        (
            "unmute",
            "re:^https://c`\\x1b",
            "mute",
            "`{GET} re:^https://c\\x60\\x1b`",
        ),
    ] {
        let out = fx.run_ok(&["net", verb, listed]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = format!("its {noun} list holds {held} for the same destination");
        assert!(stdout.contains("no change"), "{verb}: {stdout}");
        assert!(stdout.contains(&line), "{verb}: no `{line}` in: {stdout}");
    }
    let left = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert_eq!(left, config);

    // A rule the list holds in no form is named with nothing beside it.
    let out = fx.run_ok(&["net", "unallow", "https://b.test"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no change") && !stdout.contains("list holds"),
        "{stdout}"
    );
}

/// A rule is taken back out with the vocabulary it was written in: `unallow` undoes `allow`,
/// `undeny` undoes `deny`. Both arms of the removal path are exercised here.
#[test]
fn net_unallow_and_undeny_round_trip_through_config() {
    let fx = Project::new("net");
    // `allow` bootstraps the filtering posture a `deny` then needs.
    assert!(
        fx.run(&["net", "allow", "api.example.com"])
            .status
            .success()
    );
    assert!(
        fx.run(&["net", "deny", "tracker.example.com"])
            .status
            .success()
    );
    let rules = String::from_utf8_lossy(&fx.run_ok(&["net", "rules"]).stdout).into_owned();
    assert!(
        rules.contains("api.example.com") && rules.contains("tracker.example.com"),
        "both rules must be in effect before they are removed:\n{rules}"
    );

    for (verb, rule) in [
        ("unallow", "api.example.com"),
        ("undeny", "tracker.example.com"),
    ] {
        let out = fx.run(&["net", verb, rule]);
        assert!(
            out.status.success(),
            "`net {verb}` failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("removed") && stdout.contains("re-trusted"),
            "`net {verb}` must report the removal and the re-trust:\n{stdout}"
        );
        // Idempotent, exactly like `unmute`: a rule that is not there is a reported no-op, and the
        // absence of a re-trust line is the visible half of "nothing was written".
        let again = fx.run_ok(&["net", verb, rule]);
        let stdout = String::from_utf8_lossy(&again.stdout);
        assert!(
            stdout.contains("no change") && !stdout.contains("re-trusted"),
            "a redundant `net {verb}` must change nothing:\n{stdout}"
        );
    }

    let rules = String::from_utf8_lossy(&fx.run_ok(&["net", "rules"]).stdout).into_owned();
    assert!(
        !rules.contains("api.example.com") && !rules.contains("tracker.example.com"),
        "neither rule may survive its removal:\n{rules}"
    );

    // An emptied list is dropped, not left as `allow = []`. This is the one visible difference from
    // `sbx config rm`, which keeps the empty list on purpose, so it is documented and pinned rather
    // than left to be discovered in a config file.
    // Matched as `<key> =`, not as a bare word: `deny` alone would also match a `mode = "deny"`
    // posture, so the assertion would pass for a reason that has nothing to do with the key.
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        !body.contains("allow =") && !body.contains("deny ="),
        "an emptied rule list must leave no residue behind:\n{body}"
    );
    assert!(
        body.contains("mode = \"deny\""),
        "the posture survives the removal of every rule it governed:\n{body}"
    );
}

/// The removal verbs go through the same admission as every other rule write: an existing project
/// config nobody has trusted is refused, and nothing is written. Worth pinning on `unallow`
/// specifically: the add path has a test of its own, and the removal path is another.
#[test]
fn net_unallow_refuses_an_untrusted_existing_project() {
    let fx = Project::new("net");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"a.com\", \"b.com\"]\n");
    let out = fx.run(&["net", "unallow", "b.com"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not trusted")
            && String::from_utf8_lossy(&out.stderr).contains("sbx trust"),
        "an untrusted existing config must be refused, pointing at `sbx trust`:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("b.com"),
        "a refused removal must leave the rule in place:\n{body}"
    );
}

/// The `-a <app>` scopes the help pages promise, on both of their branches: the project's own
/// `[app.<name>.network]` table, and the separate `apps/<name>.toml` profile file a `--global` app
/// write lands in. The removal navigates to those tables without creating them, so a mis-navigation
/// would report a no-op for a rule that is plainly there.
#[test]
fn a_removal_reaches_an_app_scope_in_the_project_and_in_its_profile() {
    let fx = Project::new("net");

    // The project's own app table.
    assert!(
        fx.run(&["net", "allow", "api.example.com", "--app", "demo-app"])
            .status
            .success()
    );
    let out = fx.run(&["net", "unallow", "api.example.com", "--app", "demo-app"]);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("removed"),
        "an app-scoped removal must reach the project's app table:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        !body.contains("api.example.com"),
        "the rule must be gone from the app's table:\n{body}"
    );

    // The profile file beside the global config, with fields the removal must not disturb.
    fx.write_profile(
        "demo-app",
        "cmd = \"demo\"\n\
         \n\
         [env]\nDEMO_MODE = \"1\"\n\
         \n\
         [network]\nmode = \"deny\"\nallow = [\"keep.example.com\", \"drop.example.com\"]\n",
    );
    let out = fx.run(&[
        "net",
        "unallow",
        "drop.example.com",
        "--app",
        "demo-app",
        "--global",
    ]);
    assert!(
        out.status.success(),
        "a profile removal must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let profile = fx
        .config_home
        .path()
        .join("sbx")
        .join("apps")
        .join("demo-app.toml");
    let body = std::fs::read_to_string(&profile).unwrap();
    assert!(
        !body.contains("drop.example.com")
            && body.contains("keep.example.com")
            && body.contains("DEMO_MODE")
            && body.contains("cmd = \"demo\""),
        "the removal must take one rule and leave the rest of the profile intact:\n{body}"
    );
}

/// `--for` says how long a running session holds a rule, so every command it says nothing for
/// refuses it, and none of them writes the rule for good instead.
#[test]
fn a_time_is_refused_where_no_session_holds_the_rule_for_it() {
    let fx = Project::new("net");
    for (args, says) in [
        (&["net", "allow", "a.test", "--for", "1h"][..], "--session"),
        (&["net", "deny", "a.test", "--for", "1h"], "--session"),
        (
            &["net", "allow", "a.test", "--session", "--for", "0"],
            "--for",
        ),
        (
            &["net", "allow", "a.test", "--session", "--for", "soon"],
            "soon",
        ),
        (&["net", "allow", "a.test", "--session", "--for"], "--for"),
        (
            &["net", "mute", "a.test", "--session", "--for", "1h"],
            "until it ends",
        ),
        (&["net", "mute", "a.test", "--for", "1h"], "until it ends"),
        (&["net", "unallow", "a.test", "--for", "1h"], "--for"),
        (
            &["net", "pending", "allow", "1.1", "--for", "1h"],
            "--session",
        ),
        (
            &[
                "net",
                "pending",
                "allow",
                "--all",
                "--session",
                "--for",
                "1h",
            ],
            "<id>",
        ),
        (
            &["net", "pending", "deny", "1.1", "--session", "--for", "0"],
            "--for",
        ),
        (
            &[
                "net",
                "pending",
                "allow",
                "1.1",
                "--session",
                "--for",
                "1h",
                "--save",
            ],
            "--save",
        ),
    ] {
        let out = fx.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains(says), "{args:?}: {err}");
        assert!(
            !fx.proj.path().join(".sbx.toml").exists(),
            "{args:?} wrote the rule"
        );
    }
    // The same load with a time reaches the sessions in scope, of which there are none here.
    let out = fx.run(&["net", "allow", "a.test", "--session", "--for", "1h"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

/// A session that already holds a rule until it ends keeps it so when it is given again for a time,
/// and says it. The command then succeeds, since the rule is in force, and warns that the rule will
/// outlast the time asked for: nothing else says it.
#[test]
fn a_rule_held_until_the_session_ends_is_told_when_it_is_asked_for_a_time() {
    for (plane, args, reply, asked_for) in [
        (
            "egress",
            &["net", "allow", "a.test", "--session", "--for", "1h"][..],
            &b"ok kept\n"[..],
            "REMEMBER FOR 3600 ALLOW a.test",
        ),
        (
            "proc",
            &["proc", "allow", "curl", "--session", "--for", "1h"],
            b"ok kept\n",
            "REMEMBER FOR 3600 ALLOW curl",
        ),
        (
            "egress",
            &["net", "pending", "allow", "ID", "--session", "--for", "1h"],
            b"ok host=a.test count=1 session\n",
            "ALLOW 1 for=3600",
        ),
    ] {
        let fx = Project::new("net");
        let pid = std::process::id();
        let here = fx.proj.path().canonicalize().unwrap();
        common::write_session_record(fx.data_home.path(), pid, "project", &here);
        let session = StandIn::serve_on(&fx, plane, pid, &[Reply::Bytes(reply)]);
        let id = format!("{pid}.1");
        let args: Vec<&str> = args
            .iter()
            .map(|arg| if *arg == "ID" { &id } else { *arg })
            .collect();
        let out = fx.run(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {err}");
        assert!(
            err.contains(&format!(
                "session(s) {pid} already hold this allow rule until they end, so --for changed \
                 nothing there"
            )),
            "{args:?}: {err}"
        );
        let asked = session.asked();
        assert!(asked[0].starts_with(asked_for), "{args:?}: {asked:?}");
    }
}

/// What an answer asks a session to hold is what was typed, and no more: nothing, the rest of the
/// session, or a time. One that runs an sbx which reads no time answers the one request, and the
/// command says that is all it did.
#[test]
fn an_answer_asks_the_session_to_hold_what_was_typed() {
    const ONE: &[u8] = b"ok host=a.test count=1\n";
    const ALONE: &str = "remembers nothing for a time, so only this request was answered";
    for (args, reply, asked, warned) in [
        (&["allow"][..], ONE, "ALLOW 1", false),
        (&["deny", "--session"], ONE, "DENY 1 session", false),
        (
            &["deny", "--session", "--for", "1h"],
            b"ok host=a.test count=1 for=3600\n",
            "DENY 1 for=3600",
            false,
        ),
        (
            &["allow", "--session", "--for", "90s"],
            ONE,
            "ALLOW 1 for=90",
            true,
        ),
    ] {
        let fx = Project::new("net");
        let pid = std::process::id();
        let session = StandIn::serve_on(&fx, "egress", pid, &[Reply::Bytes(reply)]);
        let id = format!("{pid}.1");
        let out = fx.run_ok(&[&["net", "pending", args[0], &id], &args[1..]].concat());
        assert_eq!(session.asked(), [asked], "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(err.contains(ALONE), warned, "{args:?}: {err}");
    }
}

/// `--session` takes a rule back from the running sessions and touches no file: with none in scope
/// it fails and leaves the config as it is, and what only fits the other form is refused with it.
#[test]
fn a_removal_with_session_reaches_the_running_sessions_and_no_file() {
    let fx = Project::new("net");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"a.test\"]\n");
    assert!(fx.run(&["trust", "--yes"]).status.success());
    let before = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    for verb in ["unallow", "undeny", "unmute"] {
        for (args, code, says) in [
            (
                &["a.test", "--session"][..],
                1,
                "no reachable session with egress filtering for this project",
            ),
            (&["a.test", "--session", "--global"], 2, "--global"),
            (&["a.test", "--all"], 2, "--session"),
            (&["--session"], 2, "usage: sbx net"),
        ] {
            let args = [&["net", verb], args].concat();
            let out = fx.run(&args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{args:?}: {stderr}");
            assert!(stderr.contains(says), "{args:?}: {stderr}");
        }
    }
    let after = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert_eq!(after, before);
}

/// The removal path re-trusts only after it actually changed the file. This is the case that makes
/// the asymmetry observable rather than merely tidy: with no project config at all there is nothing
/// to re-trust, and re-trusting an absent path fails — which would turn an idempotent no-op into an
/// operational error. The add path has no equivalent, since it creates the file it then trusts.
#[test]
fn a_removal_with_no_project_config_is_a_no_op_that_re_trusts_nothing() {
    let fx = Project::new("net");
    let out = fx.run(&["net", "unmute", "play.example.com"]);
    assert!(
        out.status.success(),
        "`sbx net unmute` on a project with no config must not fail:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no change"),
        "`sbx net unmute` must report the no-op:\n{stdout}"
    );
    assert!(
        !stdout.contains("re-trusted"),
        "`sbx net unmute` changed nothing, so it must not re-trust:\n{stdout}"
    );
    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "a removal that found nothing must not have created a config"
    );
}

/// Every `--local` write is trust-gated, so an unresolvable trust store refuses it before anything
/// is written -- and the add and removal paths say so in different words, deliberately: the add
/// path explains the consequence (the rule would be written but never take effect), the removal
/// path states the fact alone. Nothing else reaches this branch, and the two phrasings are only a
/// field apart in the shared gate, so pin each to the path that owns it.
#[test]
fn an_unresolvable_trust_store_refuses_a_local_write_in_that_path_s_own_words() {
    let fx = Project::new("net");

    let add = fx.run_without_a_trust_store(&["net", "allow", "api.example.com"]);
    assert_eq!(add.status.code(), Some(1), "a missing store is operational");
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(
        stderr.contains("cannot determine the trust store")
            && stderr.contains("could not be trusted"),
        "the add path must explain that the rule would not take effect:\n{stderr}"
    );

    let remove = fx.run_without_a_trust_store(&["net", "unmute", "api.example.com"]);
    assert_eq!(
        remove.status.code(),
        Some(1),
        "a missing store is operational"
    );
    let stderr = String::from_utf8_lossy(&remove.stderr);
    assert!(
        stderr.contains("cannot determine the trust store")
            && !stderr.contains("could not be trusted"),
        "the removal path states the fact alone:\n{stderr}"
    );

    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "a refused write must not have touched the config"
    );
}

#[test]
fn net_mute_with_no_posture_is_refused() {
    // A mute on a fresh project (no filtering posture) is inert, so it is refused with guidance —
    // never a silently-written rule that suppresses nothing.
    let fx = Project::new("net");
    let refused = fx.run(&["net", "mute", "play.googleapis.com"]);
    assert!(
        !refused.status.success(),
        "a posture-less mute must not succeed"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("posture"),
        "the refusal must point at setting a posture:\n{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    // `--session` mute is supported (a live log filter): it is a load, not the posture refusal above.
    // With no running session it reaches none and exits 1 like every `--session` load that applied
    // nothing, says so, and never touches a config file.
    let sess = fx.run(&["net", "mute", "x.test", "--session"]);
    assert_eq!(
        sess.status.code(),
        Some(1),
        "a --session mute that reached no session applied nothing:\n{}",
        String::from_utf8_lossy(&sess.stderr)
    );
    // What a load did not apply is said on stderr, and nothing reaches stdout: it loaded nothing.
    let sess_err = String::from_utf8_lossy(&sess.stderr);
    assert!(
        sess_err.contains("no reachable session") && !sess_err.contains("posture"),
        "a --session mute must be taken as a load, not refused for its posture:\n{sess_err}"
    );
    assert!(
        sess.stdout.is_empty(),
        "a load that applied nothing has nothing to answer on stdout:\n{}",
        String::from_utf8_lossy(&sess.stdout)
    );
    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "a --session mute must write no config file"
    );
}

#[test]
fn net_allow_persists_a_tcp_rule_that_reloads_as_a_splice() {
    let fx = Project::new("net");
    // `net allow tcp://…` is a security-rule write: it must validate, persist, re-trust, and reload
    // as a raw-splice rule. Bootstrap a fresh project with the tcp:// rule.
    let out = fx.run(&["net", "allow", "tcp://ssh.example.com:22"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The round-trip: it persists with its scheme and reloads as a config rule (the layer visible).
    let rules = fx.run_ok(&["net", "rules"]);
    assert!(
        String::from_utf8_lossy(&rules.stdout).contains("allow tcp://ssh.example.com:22  (config)"),
        "the persisted tcp:// rule must reload and show its scheme:\n{}",
        String::from_utf8_lossy(&rules.stdout)
    );

    // And it decides a raw splice — the reloaded rule drives `l4_decision`, not just display.
    let hit = fx.run_ok(&["test", "net", "tcp://ssh.example.com:22"]);
    assert!(
        String::from_utf8_lossy(&hit.stdout).contains("\nSPLICED"),
        "the persisted tcp:// rule must splice its host:port:\n{}",
        String::from_utf8_lossy(&hit.stdout)
    );
}

/// `test net` names the programs a reserved destination is held for, over HTTPS and for a raw
/// splice: the proxy refuses it to any other, which `ALLOWED` or `SPLICED` alone does not say.
#[test]
fn test_net_names_the_programs_a_reserved_destination_is_held_for() {
    let fx = Project::new("net");
    fx.write_global(
        "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
         [network.reserve.\"git.example.com\"]\nby = [\"git-remote-http\"]\n\
         [network.reserve.\"tcp://git.example.com:22\"]\nby = [\"ssh\"]\n",
    );
    for (target, verdict, programs) in [
        (
            "https://git.example.com/x",
            "ALLOWED",
            Some("git-remote-http"),
        ),
        ("tcp://git.example.com:22", "\nSPLICED", Some("ssh")),
        ("https://www.example.com/x", "ALLOWED", None),
    ] {
        let out = fx.run_ok(&["test", "net", target]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(verdict), "{target}: {said}");
        match programs {
            Some(by) => assert!(
                said.contains(&format!("for: {by}\n  any other program is refused")),
                "{target}: {said}"
            ),
            None => assert!(!said.contains("reserved"), "{target}: {said}"),
        }
    }
}

#[test]
fn net_allow_rejects_a_portless_tcp_rule() {
    // A raw splice must name the port it opens — a port-less `tcp://` rule is refused at the CLI
    // (exit 2), with a message pointing at the fix. (A bare L7 host, by contrast, defaults to 443.)
    let fx = Project::new("net");
    let out = fx.run(&["net", "allow", "tcp://ssh.example.com"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a port-less tcp:// rule must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("explicit `:port`"),
        "the error must point at the missing port:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // `tcp://host:*` (every port) is accepted — the explicit way to open all ports and protocols.
    assert!(
        fx.run(&["net", "allow", "tcp://ssh.example.com:*"])
            .status
            .success()
    );
}

#[test]
fn a_host_with_both_a_tcp_and_an_l7_rule_warns() {
    let fx = Project::new("net");
    // The same host:port carries a raw tcp:// allow AND an inspected (L7) path deny — the splice is
    // uninspected, so the L7 deny silently does not apply. The config load must warn about it.
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"tcp://api.example.com:443\"]\ndeny = [\"api.example.com/secret\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run_ok(&["net", "rules"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("api.example.com")
            && stderr.contains("tcp://")
            && stderr.contains("splice is uninspected"),
        "a host with both an L4 and an L7 rule must warn that the splice bypasses inspection:\n{stderr}"
    );

    // A deny of the host closes the splice, as the guide says to do it: nothing to warn of.
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"tcp://api.example.com:443\"]\ndeny = [\"api.example.com:*\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let closed = fx.run_ok(&["net", "rules"]);
    assert!(
        !String::from_utf8_lossy(&closed.stderr).contains("splice is uninspected"),
        "a deny that closes the splice must not be told to be without effect:\n{}",
        String::from_utf8_lossy(&closed.stderr)
    );

    // A host reached by only one layer does not warn (no false positive).
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"tcp://ssh.example.com:22\", \"api.example.com\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let clean = fx.run_ok(&["net", "rules"]);
    assert!(
        !String::from_utf8_lossy(&clean.stderr).contains("splice is uninspected"),
        "disjoint single-layer hosts must not warn:\n{}",
        String::from_utf8_lossy(&clean.stderr)
    );
}

#[test]
fn net_deny_on_a_fresh_project_is_refused_with_guidance() {
    let fx = Project::new("net");
    let out = fx.run(&["net", "deny", "evil.com"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("posture") && stderr.contains("sbx config set network"),
        "a deny on a fresh project must refuse and point at setting a posture:\n{stderr}"
    );
}

#[test]
fn net_allow_refuses_an_untrusted_existing_project() {
    let fx = Project::new("net");
    // A pre-existing, never-trusted project config: appending must not silently bless it.
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"a.com\"]\n");
    let out = fx.run(&["net", "allow", "b.com"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not trusted")
            && String::from_utf8_lossy(&out.stderr).contains("sbx trust"),
        "an untrusted existing config must be refused, pointing at `sbx trust`:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The file is untouched (b.com was never written).
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        !body.contains("b.com"),
        "a refused write must not touch the file:\n{body}"
    );
}

#[test]
fn net_allow_global_writes_the_global_config_without_a_trust_gate() {
    let fx = Project::new("net");
    // `--global` is trusted by location: no re-trust line, and it works from an untrusted project.
    let out = fx.run(&["net", "allow", "cdn.example.com", "--global"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("global config") && !stdout.contains("re-trusted"),
        "{stdout}"
    );
    let global = fx.config_home.path().join("sbx").join("sbx.toml");
    let body = std::fs::read_to_string(&global).unwrap();
    assert!(
        body.contains("[network]") && body.contains("cdn.example.com"),
        "{body}"
    );
}

#[test]
fn net_allow_accepts_a_group_reference_and_persists_it_verbatim() {
    let fx = Project::new("net");
    // A `@<group>` reference is an alias for a `[network.groups]` group (expanded at load time), not a
    // classifiable host rule, so the write path validates it as a group *name* rather than through
    // `classify` (which rejects the `@`) and persists it verbatim — a group can be added the same
    // way a host is.
    let out = fx.run(&["net", "allow", "@mcp", "--global"]);
    assert!(
        out.status.success(),
        "a group reference must be accepted: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let global = fx.config_home.path().join("sbx").join("sbx.toml");
    let body = std::fs::read_to_string(&global).unwrap();
    assert!(
        body.contains("\"@mcp\""),
        "the reference lands verbatim in the allow list:\n{body}"
    );
    // No file defines the group yet, which the load would say and the write says too, once.
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        said.matches("allow references undefined group `@mcp`")
            .count(),
        1,
        "{said}"
    );
    let again = fx.run(&["net", "allow", "@mcp", "--global"]);
    let said = String::from_utf8_lossy(&again.stderr);
    assert!(
        again.status.success() && !said.contains("undefined group"),
        "{said}"
    );
    // An invalid group name is refused (fail-closed), like a malformed host rule — nothing is
    // written that a later load could not resolve to a legal reference.
    let bad = fx.run(&["net", "allow", "@bad name", "--global"]);
    assert!(
        !bad.status.success(),
        "an invalid group name must be refused"
    );
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("group name"),
        "the error names the group-name rule: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn a_net_table_defines_no_group_and_is_named_as_an_unknown_section() {
    // One network namespace: groups live under the posture, in `[network]`. A `[net]` table is an
    // unknown section like any other — named, ignored, and pointed nowhere in particular.
    let fx = Project::new("net");
    fx.write_global("[net.groups]\nmcp = [\"{*} mcp.context7.com:443\"]\n");

    let out = fx.run(&["net", "groups"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("mcp"),
        "nothing under `[net]` is read:\n{stdout}"
    );

    // And the resolved view names the section it passed over, with no hint pointing anywhere.
    let shown = fx.run_ok(&["config", "show"]);
    let stderr = String::from_utf8_lossy(&shown.stderr);
    assert!(
        stderr.contains("unknown key `net`"),
        "the section must be named:\n{stderr}"
    );
    assert!(
        !stderr.contains("network.groups"),
        "and given no migration hint:\n{stderr}"
    );
}

/// A group written by the fixture holds each entry as the test gave it, whatever its characters.
/// Rust's `{:?}` writes NUL as `\0`, and another control character, a zero-width space or a
/// combining mark as `\u{…}`, escapes TOML refuses: a group so written does not parse, and a test
/// asserting about its entry would be asserting about a file sbx cannot parse.
#[test]
fn a_group_written_by_the_fixture_holds_its_entries_as_given() {
    let fx = Project::new("net");
    let mut not_held = Vec::new();
    for (i, entry) in ["a\u{1b}b", "a\u{0}b", "a\u{7f}b", "a\u{200b}b", "a\u{301}b"]
        .into_iter()
        .enumerate()
    {
        let name = format!("shape{i}");
        fx.write_group(&name, &[entry]);
        let body = std::fs::read_to_string(fx.group_path(&name)).unwrap();
        let held = toml::from_str::<toml::Table>(&body)
            .ok()
            .and_then(|t| t.get("entries").cloned())
            .and_then(|v| v.as_array().cloned())
            .map(|a| {
                a.iter()
                    .map(|v| v.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            });
        if held != Some(vec![Some(entry.to_owned())]) {
            not_held.push(format!("{entry:?}: {body:?}"));
        }
    }
    assert!(
        not_held.is_empty(),
        "each entry must read back as written:\n{}",
        not_held.join("\n")
    );
}

#[test]
fn net_groups_lists_resolves_and_errors_on_unknown() {
    let fx = Project::new("net");
    fx.write_group("mcp", &["{*} mcp.context7.com:443", "{*} mcp.exa.ai:443"]);
    fx.write_group("telemetry", &["*.datadoghq.com:*"]);

    // List: both groups with their entry counts.
    let out = fx.run(&["net", "groups"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mcp") && stdout.contains("(2 entries)"),
        "the list names each group and its count:\n{stdout}"
    );
    assert!(
        stdout.contains("telemetry") && stdout.contains("(1 entry)"),
        "{stdout}"
    );

    // Resolve: the named group expands to its authored entries under a `@name` header.
    let out = fx.run(&["net", "groups", "mcp"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("@mcp"), "{stdout}");
    assert!(
        stdout.contains("{*} mcp.context7.com:443") && stdout.contains("{*} mcp.exa.ai:443"),
        "the group resolves to its entries:\n{stdout}"
    );
    assert!(
        !stdout.contains("telemetry"),
        "only the named group is shown:\n{stdout}"
    );

    // Unknown name: an explicit error (exit 2) that lists what is defined, never a blank success.
    let out = fx.run(&["net", "groups", "nope"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no such group: nope") && stderr.contains("mcp"),
        "the error names the miss and lists the defined groups:\n{stderr}"
    );

    // JSON carries the resolved entries, under the group they belong to.
    let v = common::json_of(&fx.run_ok(&["net", "groups", "mcp", "--json"]));
    let group = &v["groups"][0];
    let entries: Vec<&serde_json::Value> = group["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("an entries array: {v}"))
        .iter()
        .map(|e| &e["entry"])
        .collect();
    assert!(
        group["name"] == "mcp" && entries.contains(&&serde_json::json!("{*} mcp.context7.com:443")),
        "the JSON view carries the group and its entries:\n{v}"
    );
}

#[test]
fn net_rules_collapses_a_group_and_expands_on_demand() {
    let fx = Project::new("net");
    // A group defined globally, referenced by an app profile beside it.
    fx.write_group("mcp", &["{*} mcp.context7.com:443", "{*} mcp.exa.ai:443"]);
    fx.write_profile(
        "demo",
        "cmd = \"true\"\n\
         [network]\nmode = \"deny\"\nallow = [\"@mcp\", \"{*} api.anthropic.com:443\"]\n",
    );

    // Default (collapsed): the group is one `@mcp` row; its hosts are not spelled out.
    let out = fx.run(&["net", "rules", "-a", "demo", "--source", "config"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("allow @mcp  (config)"),
        "the group collapses to a `@mcp` row:\n{stdout}"
    );
    assert!(
        !stdout.contains("mcp.context7.com"),
        "the collapsed view must not spell out the group's hosts:\n{stdout}"
    );
    assert!(
        stdout.contains("api.anthropic.com"),
        "a non-group rule is shown as itself:\n{stdout}"
    );

    // `--expand`: the group unfolds to its hosts, each noting its `@mcp` origin.
    let out = fx.run_ok(&[
        "net", "rules", "-a", "demo", "--source", "config", "--expand",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mcp.context7.com") && stdout.contains("mcp.exa.ai"),
        "--expand spells out the group's hosts:\n{stdout}"
    );
    assert!(
        stdout.contains("(config, @mcp)"),
        "an expanded group host notes its origin:\n{stdout}"
    );

    // `--filter` by a host *inside* the group must find it (a filter implies --expand, so a group
    // never hides a matching host behind its collapsed `@mcp` row).
    let out = fx.run_ok(&["net", "rules", "-a", "demo", "--filter", "context7"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mcp.context7.com") && stdout.contains("(config, @mcp)"),
        "filtering by a group's host must find it (forced expansion):\n{stdout}"
    );
}

/// Having nothing to export is a failure and not a misuse, for a group as for a bundle: the command
/// was well formed. Naming one there is none of is a misuse.
#[test]
fn an_export_of_nothing_is_a_failure_and_not_a_misuse() {
    let fx = Project::new("net");
    for (verb, what) in [
        (
            &["net", "groups", "export"][..],
            "no egress groups to export",
        ),
        (&["bundle", "export"], "no bundles to export"),
    ] {
        for (named, code, said) in [(&[][..], 1, what), (&["nope"], 2, "nope")] {
            let out = fx.run(&[verb, named].concat());
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains(said), "{verb:?} {named:?}: {err}");
            assert_eq!(out.status.code(), Some(code), "{verb:?} {named:?}: {err}");
        }
    }
}

#[test]
fn net_groups_export_import_round_trips_between_configs() {
    let src = Project::new("net");
    src.write_group("mcp", &["{*} mcp.context7.com:443"]);
    src.write_group("telemetry", &["*.datadoghq.com:*"]);
    // Export just `mcp` to a file. Its name travels as the file name, so the destination reads it
    // back under `mcp` without the fragment saying so.
    let frag = src.proj.path().join("mcp.toml");
    let out = src.run_with_path(&["net", "groups", "export", "mcp", "--out"], &frag, &[]);
    assert!(
        out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Import it into a *different* config, then it resolves there.
    let dst = Project::new("net");
    let out = dst.run_with_path(&["net", "groups", "import"], &frag, &[]);
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resolved = dst.run_ok(&["net", "groups", "mcp"]);
    assert!(
        String::from_utf8_lossy(&resolved.stdout).contains("mcp.context7.com"),
        "the imported group must resolve in the destination:\n{}",
        String::from_utf8_lossy(&resolved.stdout)
    );

    // Re-import → a collision is refused (nothing written); `--force` overwrites.
    let again = dst.run_with_path(&["net", "groups", "import"], &frag, &[]);
    assert!(!again.status.success());
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("already exists"),
        "a collision must be refused: {}",
        String::from_utf8_lossy(&again.stderr)
    );
    let forced = dst.run_with_path(&["net", "groups", "import"], &frag, &["--force"]);
    assert!(
        forced.status.success(),
        "--force must overwrite: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
}

/// A group removed by name goes with the copy a forced import kept of it, whatever its name, and a
/// name there is no group of is refused without keeping the others from being removed.
#[test]
fn net_groups_rm_deletes_the_file_and_the_copy_an_import_kept() {
    let fx = Project::new("net");
    for name in ["ci", "other", "rm"] {
        fx.write_group(name, &["https://api.example.com"]);
    }
    let kept = fx.group_path("ci").with_extension("toml.replaced");
    std::fs::write(&kept, "entries = []\n").unwrap();

    // A name given twice is one removal, and a group named as the verb is removed like another.
    let out = fx.run(&["net", "groups", "rm", "ci", "ci", "rm"]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        stdout, "removed group 'ci'\nremoved group 'rm'\n",
        "one line for each"
    );
    assert_eq!(stderr, "", "nothing names either");
    assert!(!fx.group_path("ci").exists() && !fx.group_path("rm").exists());
    assert!(!kept.exists(), "the copy belongs to the file that is gone");
    let listed = fx.run_ok(&["net", "groups", "--json"]);
    let listed = common::json_of(&listed);
    let names: Vec<&serde_json::Value> = listed["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| &group["name"])
        .collect();
    assert_eq!(names, ["other"], "and no other is touched");

    // A name there is no group of beside one there is: the one is removed, and the other refused.
    let out = fx.run(&["net", "groups", "rm", "ci", "other"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("sbx: no group 'ci'") && stderr.contains("`sbx net groups` lists"),
        "{stderr}"
    );
    assert!(!fx.group_path("other").exists());

    let out = fx.run(&["net", "groups", "rm"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("usage: sbx net groups rm <name>..."),
        "no name is no request to remove every group"
    );
}

/// The removal is what was asked for: what still names the group is told with what a launch does
/// without it, and the launch it stops is named with its refusal.
#[test]
fn net_groups_rm_says_what_still_names_the_group() {
    let fx = Project::new("net");
    for name in ["ci", "unused"] {
        fx.write_group(name, &["https://api.example.com"]);
    }
    fx.write_global("[network]\nallow = [\"@ci\"]\n");
    fx.write_profile(
        "closed",
        "cmd = [\"true\"]\n[network]\nallow = [\"https://example.org\"]\ndeny = [\"@ci\"]\n",
    );
    fx.write_profile("open", "cmd = [\"true\"]\n");
    fx.write_bundle("tool", "allow = [\"@ci\"]\n");

    let out = fx.run(&["net", "groups", "rm", "unused"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(stderr, "", "nothing names it, and no launch changes");

    let out = fx.run(&["net", "groups", "rm", "ci"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the removal is not refused: {stderr}"
    );
    let (named, rest): (Vec<&str>, Vec<&str>) = stderr
        .lines()
        .partition(|line| line.contains("`@ci` is still named in the rules of"));
    assert_eq!(named.len(), 1, "said once: {stderr}");
    for holder in [
        "the settings of every project",
        "the app closed",
        "the bundle tool",
        "reaches less than it names, or does not launch",
    ] {
        assert!(named[0].contains(holder), "{holder}: {stderr}");
    }
    assert!(!named[0].contains("the app open"), "{stderr}");
    assert!(
        rest.iter()
            .any(|line| line.contains("`closed`") && line.contains("ci")),
        "the launch it stops is named: {stderr}"
    );
    // Which is what a launch then does.
    let refused = fx.run(&["test", "net", "--app", "closed", "https://example.org"]);
    assert_eq!(refused.status.code(), Some(2));
}

/// The project the removal is run in is searched too, for the apps it declares as well. The name
/// of one is shown with what it holds written out, since nobody has approved that file.
#[test]
fn net_groups_rm_names_an_app_of_the_project_with_its_name_written_out() {
    let fx = Project::new("net");
    fx.write_group("ci", &["https://api.example.com"]);
    fx.write_project("[app.\"a\\u001b[2J\\nb\".network]\nallow = [\"@ci\"]\n");

    let out = fx.run(&["net", "groups", "rm", "ci"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("the rules of the app a\\x1b[2J\\x0ab in this project:"),
        "{stderr}"
    );
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
}

/// A config file that could not be read is not searched, and the removal says so rather than read
/// as one nothing was naming.
#[test]
fn net_groups_rm_says_when_a_file_it_could_not_read_may_still_name_the_group() {
    let fx = Project::new("net");
    fx.write_group("ci", &["https://api.example.com"]);
    // Not TOML: the array is never closed.
    fx.write_profile("broken", "cmd = [\"true\"\n");

    let out = fx.run(&["net", "groups", "rm", "ci"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("broken.toml") && stderr.contains("may be missing from this answer"),
        "{stderr}"
    );
    assert!(!fx.group_path("ci").exists());
}

/// The name of an app a project declares is text that project chose: the warning gives it with its
/// control characters written out.
#[test]
fn net_groups_rm_writes_out_the_name_a_project_gives_an_app() {
    let fx = Project::new("net");
    fx.write_group("ci", &["https://api.example.com"]);
    fx.write_project(
        "[app.\"a\\u001b[2Kb\"]\ncmd = [\"true\"]\n[app.\"a\\u001b[2Kb\".network]\nallow = [\"@ci\"]\n",
    );

    let out = fx.run(&["net", "groups", "rm", "ci"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(r"the app a\x1b[2Kb in this project") && !stderr.contains('\u{1b}'),
        "{stderr:?}"
    );
}

/// An egress group is policy: an entry added by hand on this machine widens or narrows what an app
/// may reach, and `--force` replaces the whole group. It must name what the incoming fragment no
/// longer declares, and keep the previous group in the portable form that imports back — the same
/// contract `sbx app import` and `sbx bundle import` carry.
#[test]
fn a_forced_group_import_names_what_it_dropped_and_keeps_the_group_it_replaced() {
    let fx = Project::new("net");
    let frag = fx.proj.path().join("ci.toml");
    std::fs::write(&frag, "entries = [\"{GET} https://api.example.com\"]\n").unwrap();
    assert!(
        fx.run_with_path(&["net", "groups", "import"], &frag, &[])
            .status
            .success()
    );

    // The machine's owner adds an entry of their own.
    let local = fx.proj.path().join("local.toml");
    std::fs::write(
        &local,
        "entries = [\"{GET} https://api.example.com\", \"{GET} https://local.example.org\"]\n",
    )
    .unwrap();
    // The file is not named `ci.toml`, so the name it lands under is the one `--as` gives.
    assert!(
        fx.run_with_path(
            &["net", "groups", "import", "--force", "--as", "ci"],
            &local,
            &[]
        )
        .status
        .success()
    );

    // Re-importing the pristine fragment drops that entry — and says so, by name.
    let forced = fx.run_with_path(&["net", "groups", "import", "--force"], &frag, &[]);
    assert!(forced.status.success());
    let err = String::from_utf8_lossy(&forced.stderr).to_string();
    assert!(
        err.contains("local.example.org"),
        "the dropped entry must be named:\n{err}"
    );
    let replaced = "replaced egress group `ci`";
    assert!(
        err.contains(replaced) && err.contains("ci.toml.replaced"),
        "the kept fragment must be named:\n{err}"
    );

    // The kept fragment is portable: importing it back restores the entry.
    let kept = fx
        .config_home
        .path()
        .join("sbx/net-groups/ci.toml.replaced");
    assert!(kept.exists(), "the previous group must be kept");
    // Owner-only, like the config it is a copy of: see the bundle test's note.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the kept fragment must be owner-only");
    }
    assert!(
        fx.run_with_path(
            &["net", "groups", "import", "--force", "--as", "ci"],
            &kept,
            &[]
        )
        .status
        .success()
    );
    let listed = fx.run_ok(&["net", "groups", "ci"]);
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("local.example.org"),
        "re-importing the kept fragment restores the entry"
    );

    // A re-import that changes nothing keeps no copy and reports no loss.
    std::fs::remove_file(&kept).unwrap();
    let again = fx.run_with_path(
        &["net", "groups", "import", "--force", "--as", "ci"],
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

#[test]
fn net_groups_import_flags_entries_that_will_not_resolve() {
    let fx = Project::new("net");
    // A fragment whose group carries a malformed and a nested entry — the import succeeds (names are
    // valid), but the consent moment flags that those entries will not resolve.
    let good = fx.proj.path().join("good.toml");
    std::fs::write(&good, "entries = [\"github.com:443\"]\n").unwrap();
    let bad = fx.proj.path().join("bad.toml");
    std::fs::write(&bad, "entries = [\"https://*\", \"@nested\"]\n").unwrap();

    let clean = fx.run_with_path(&["net", "groups", "import"], &good, &[]);
    assert!(clean.status.success());
    assert!(
        !String::from_utf8_lossy(&clean.stderr).contains("will not resolve"),
        "a clean group is not flagged:\n{}",
        String::from_utf8_lossy(&clean.stderr)
    );

    let out = fx.run_with_path(&["net", "groups", "import"], &bad, &[]);
    assert!(
        out.status.success(),
        "import itself succeeds (the name is valid)"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("will not resolve") && stderr.contains("bad"),
        "the dead-entry group is flagged by name:\n{stderr}"
    );
}

#[test]
fn net_allow_app_writes_the_apps_network_table_and_retrusts() {
    let fx = Project::new("net");
    let out = fx.run(&["net", "allow", "api.anthropic.com", "--app", "claude"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("re-trusted"),
        "a local --app write must re-trust the project config"
    );
    // A second --app add must SUCCEED (it hits the Trusted branch) — proving the first add's
    // re-trust took. Had it not, the project would be Untrusted and this would re-refuse. This is
    // the one path that is three gates at once: app + local + trust.
    let second = fx.run(&["net", "deny", "telemetry.example.com", "--app", "claude"]);
    assert!(
        second.status.success(),
        "a second --app add must not re-refuse (the first re-trusted): {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("[app.claude.network]")
            && body.contains("api.anthropic.com")
            && body.contains("telemetry.example.com"),
        "both rules must land in the app's own network table:\n{body}"
    );
    // The table written here is mode-less, so it AMENDS the app's profile rather than replacing it:
    // see `net_allow_app_local_amends_the_profile_rather_than_replacing_it`. A project
    // `[app.<name>.network]` that names a `mode` still replaces, which is the intended shape.
}

#[test]
fn net_allow_app_save_global_writes_to_profile_and_preserves_profile_fields() {
    let fx = Project::new("net");
    // A full claude-code-style profile: cmd, packages, binds, env, and an `[network] mode="ask"`
    // allowlist of 7 hosts. An app-scoped `--save -g` must AMEND the profile's allow array in place
    // — preserving mode/cmd/packages/binds/env — and must NOT write a shadowing
    // `[app.claude-code…]` into the global sbx.toml.
    fx.write_global("[network]\nmode = \"shared\"\n");
    fx.write_profile(
        "claude-code",
        "cmd = \"claude\"\n\
         \n\
         [packages]\nclaude-code = \"mise:aqua:anthropics/claude-code\"\n\
         \n\
         [env]\nHOME = \"/home/gigi\"\nDISABLE_TELEMETRY = \"1\"\n\
         \n\
         [[binds]]\npath = \"/home/gigi/.claude\"\nmode = \"rw\"\n\
         \n\
         [network]\nmode = \"ask\"\nallow = [\n\
         \t\"{*} api.anthropic.com:443\",\n\
         \t\"{*} platform.claude.com:443\",\n\
         \t\"{*} console.anthropic.com:443\",\n\
         \t\"{*} mcp-proxy.anthropic.com:443\",\n\
         \t\"claude.ai:443\",\n\
         \t\"{GET,HEAD} downloads.claude.ai:443\",\n\
         \t\"{GET,HEAD} storage.googleapis.com:443/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/*\",\n\
         ]\n",
    );

    let out = fx.run(&["net", "allow", "new.host.com", "--app", "claude-code", "-g"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The rule landed in the PROFILE's `[network].allow`, mode="ask" preserved, and every other
    // profile field (cmd/packages/env/binds) is untouched.
    let profile = std::fs::read_to_string(
        fx.config_home
            .path()
            .join("sbx")
            .join("apps")
            .join("claude-code.toml"),
    )
    .unwrap();
    assert!(
        profile.contains("new.host.com") && profile.contains("mode = \"ask\""),
        "the new host must append to the profile's allowlist with the mode preserved:\n{profile}"
    );
    assert!(
        profile.contains("cmd = \"claude\"")
            && profile.contains("mise:aqua:anthropics/claude-code")
            && profile.contains("DISABLE_TELEMETRY")
            && profile.contains("/home/gigi/.claude"),
        "the profile's cmd/packages/env/binds must be preserved:\n{profile}"
    );

    // The global sbx.toml must NOT carry a shadowing `[app.claude-code…]` stub.
    let global =
        std::fs::read_to_string(fx.config_home.path().join("sbx").join("sbx.toml")).unwrap();
    assert!(
        !global.contains("[app.claude-code"),
        "no inline app stub must be written to the global config:\n{global}"
    );

    // The effective policy reflects the amended allowlist: 8 hosts, mode ask.
    let rules = fx.run(&["net", "rules", "--app", "claude-code"]);
    assert!(rules.status.success());
    let r = String::from_utf8_lossy(&rules.stdout);
    assert!(
        r.contains("network (app claude-code): ask"),
        "the app's mode stays ask:\n{r}"
    );
    assert!(
        r.contains("new.host.com") && r.contains("api.anthropic.com"),
        "both the new host and a profile host must be in the effective rules:\n{r}"
    );
}

#[test]
fn net_allow_app_save_global_creates_profile_when_absent() {
    let fx = Project::new("net");
    fx.write_global("[network]\nmode = \"shared\"\n");
    // No profile exists for `newapp`. An app-scoped `--save -g` creates a minimal profile carrying
    // a deny-by-default allowlist with the host (the Absent bootstrap).
    let out = fx.run(&["net", "allow", "host.com", "--app", "newapp", "-g"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let profile = std::fs::read_to_string(
        fx.config_home
            .path()
            .join("sbx")
            .join("apps")
            .join("newapp.toml"),
    )
    .unwrap();
    assert!(
        profile.contains("[network]")
            && profile.contains("mode = \"deny\"")
            && profile.contains("host.com"),
        "a fresh profile is created with a deny allowlist carrying the host:\n{profile}"
    );
    let rules = fx.run(&["net", "rules", "--app", "newapp"]);
    assert!(rules.status.success());
    assert!(
        String::from_utf8_lossy(&rules.stdout).contains("host.com"),
        "the new app's rule is visible"
    );
}

#[test]
fn inline_app_in_global_sbx_toml_is_dropped_with_a_warning() {
    let fx = Project::new("net");
    // A hand-written `[app.foo]` in the global config. It must be
    // dropped inert (never shadow a profile of the same name) with a warning naming the app, and
    // `sbx net rules --app foo` must report no such app rather than launch a half-stub.
    fx.write_global(
        "[app.foo]\ncmd = \"true\"\n\
         [app.foo.network]\nmode = \"deny\"\nallow = [\"api.foo.test\"]\n",
    );
    let rules = fx.run_ok(&["net", "rules"]);
    let stderr = String::from_utf8_lossy(&rules.stderr);
    assert!(
        stderr.contains("app `foo`") && stderr.contains("The inline declaration is ignored."),
        "the dropped inline must be named:\n{stderr}"
    );
    let bad = fx.run(&["net", "rules", "--app", "foo"]);
    assert_eq!(
        bad.status.code(),
        Some(2),
        "the inline app is inert — it is not a resolvable app"
    );
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("no app named"),
        "the inline app must not be launchable:\n{}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn net_allow_app_save_local_still_writes_project_sbx_toml() {
    let fx = Project::new("net");
    fx.write_global("[network]\nmode = \"shared\"\n");
    fx.write_profile(
        "claude",
        "cmd = \"claude\"\n[network]\nmode = \"ask\"\nallow = [\"api.anthropic.com\"]\n",
    );
    // `--save -l -a <app>` targets the project `.sbx.toml [app.<app>.network]` (a project overlay is
    // still allowed). Here we only pin that the write lands in the project; that it *amends* the
    // profile rather than replacing it is pinned by
    // `net_allow_app_local_amends_the_profile_rather_than_replacing_it`.
    let out = fx.run(&["net", "allow", "h.com", "--app", "claude", "-l"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("[app.claude.network]") && body.contains("h.com"),
        "the project overlay must land in .sbx.toml:\n{body}"
    );
}

#[test]
fn net_allow_app_local_amends_the_profile_rather_than_replacing_it() {
    let fx = Project::new("net");
    fx.write_global("[network]\nmode = \"shared\"\n");
    // A profile that carries a posture, a scalar setting, and three rules — the shape a shipped app
    // profile has, and one a single `sbx net allow --app` must not reduce to one rule.
    fx.write_profile(
        "demo",
        "cmd = \"true\"\n[network]\nmode = \"ask\"\nask_timeout = \"45s\"\n         allow = [\"a.test\", \"b.test\", \"c.test\"]\n",
    );
    // Each verb is legitimate here: the app inherits a filtering posture from its profile, so a
    // `deny` has something to tighten and a `mute` has denials to suppress.
    for (verb, rule) in [
        ("allow", "x.test"),
        ("deny", "evil.test"),
        ("mute", "noisy.test"),
    ] {
        let out = fx.run(&["net", verb, rule, "--app", "demo", "-l"]);
        assert!(
            out.status.success(),
            "`net {verb}` on an app inheriting a posture must be accepted: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let said = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            !said.contains("set network mode"),
            "no mode may be invented: naming one turns the overlay into a replacing table\n{said}"
        );
    }

    let body = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
    for rule in ["x.test", "evil.test", "noisy.test"] {
        assert!(body.contains(rule), "`{rule}` was not written:\n{body}");
    }
    assert!(
        body.contains("[app.demo.network]") && !body.contains("mode ="),
        "the overlay must stay mode-less, which is what makes it amend:\n{body}"
    );

    let shown = fx.run_ok(&["config", "show", "--app", "demo"]);
    let text = String::from_utf8_lossy(&shown.stdout).to_string();
    for kept in ["a.test", "b.test", "c.test", "45s"] {
        assert!(
            text.contains(kept),
            "the profile's `{kept}` must survive the overlay:\n{text}"
        );
    }
    for added in ["x.test", "evil.test"] {
        assert!(
            text.contains(added),
            "the overlay's `{added}` must be added to them:\n{text}"
        );
    }
    assert!(
        text.contains("ask"),
        "and the profile's posture must not be replaced by an invented one:\n{text}"
    );
}

#[test]
fn net_allow_rejects_an_explicit_file_scope() {
    let fx = Project::new("net");
    // `-c <file>` is neither the trusted-by-location global nor the trust-gated project path, so a
    // write to it would be silently dropped at launch — refuse it outright.
    let out = fx.run(&["net", "allow", "github.com", "-c", ".sbx.toml"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--local"),
        "the refusal must point at the supported scopes:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn net_allow_rejects_an_invalid_rule_before_writing() {
    let fx = Project::new("net");
    // A `*` catch-all is refused by classification (the fail-closed validation), no file written.
    let out = fx.run(&["net", "allow", "*"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid rule"));
    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "an invalid rule must not create the config"
    );
}

#[test]
fn a_catch_all_rule_carries_its_reach_from_the_config_to_the_listing() {
    // The whole chain, through the real binary: a `re:` in the config, classified, projected into
    // the listing view, rendered, and serialized. `re:` rather than `re:.*` on purpose — the empty
    // pattern is the spelling a reader is least likely to recognise as "every host", which is the
    // reason the label exists at all.
    let fx = Project::new("net");
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"re:\", \"github.com\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run_ok(&["net", "rules"]);
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("allow re:  (config, matches every host)"),
        "the catch-all must carry its reach in the listing:\n{s}"
    );
    assert!(
        s.contains("allow https://github.com  (config)"),
        "a rule that names its host stays unlabelled:\n{s}"
    );

    // The same fact in the machine-readable view, where a reader is a script. The flag is omitted
    // where it is false, so a rule is flagged exactly when it carries `true`.
    let v = common::json_of(&fx.run_ok(&["net", "rules", "--json"]));
    let flagged: Vec<&serde_json::Value> = v["rules"]
        .as_array()
        .unwrap_or_else(|| panic!("a rules array: {v}"))
        .iter()
        .filter(|r| r["catch_all"].as_bool() == Some(true))
        .map(|r| &r["rule"])
        .collect();
    assert_eq!(
        flagged,
        ["re:"],
        "exactly the catch-all rule is flagged in --json:\n{v}"
    );

    // And the tester qualifies a pass it decided: the URL is not what made it through.
    let tested = fx.run_ok(&["test", "net", "https://anything.example.test"]);
    let t = String::from_utf8_lossy(&tested.stdout);
    assert!(
        t.contains("matches every host"),
        "a catch-all pass must be qualified by the tester:\n{t}"
    );
}

#[test]
fn the_catch_all_refusal_names_each_verbs_own_way_out() {
    // One syntax check serves four entry points, and each must send its author the way *they* were
    // going. Pinned through the real binary because the wiring is what breaks: the grammar knows
    // how to phrase each refusal only if the CLI hands it the verb it was called with.
    // Each is a usage refusal: exit 2, with the way out on stderr.
    #[track_caller]
    fn refusal(p: &Project, args: &[&str]) -> String {
        let out = p.run(args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(
            out.status.code(),
            Some(2),
            "sbx {} must be refused:\n{stderr}",
            args.join(" ")
        );
        stderr
    }
    let fx = Project::new("net");

    // `allow *` wants everything open, and is pointed at the posture that really opens it.
    let allow = refusal(&fx, &["net", "allow", "*"]);
    assert!(
        allow.contains("mode = \"shared\""),
        "an allow catch-all is pointed at opening the network:\n{allow}"
    );

    // `deny *` wants everything closed. Pointing *this* author at `shared` would tell them to open
    // the network they just asked to shut.
    let deny = refusal(&fx, &["net", "deny", "*"]);
    assert!(
        deny.contains("mode = \"none\"") && !deny.contains("shared"),
        "a deny catch-all is pointed at closing the network, never at opening it:\n{deny}"
    );

    // A mute changes no verdict, so no posture switch answers it at all.
    let mute = refusal(&fx, &["net", "mute", "*"]);
    assert!(
        mute.contains("re:.*") && !mute.contains("mode ="),
        "a mute catch-all gets the log-filter answer, not a posture:\n{mute}"
    );

    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "every one of these is refused before any write"
    );

    // And a tested target is a request, not a declaration: there is no list to advise about. This
    // needs its own project with a **filtering** posture: the default is `shared`, where the tester
    // answers "every URL is reachable" without ever looking at the target it was handed.
    let filtered = Project::new("net");
    filtered.write_project("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    assert!(
        filtered
            .run(&["trust", "--yes", ".sbx.toml"])
            .status
            .success()
    );
    let target = refusal(&filtered, &["test", "net", "https://*"]);
    assert!(
        target.contains("not a host") && !target.contains("mode ="),
        "a test target is refused as a request:\n{target}"
    );
}

// ── the `ask` posture + the live pending control plane ─────────────────────────────────────────

#[test]
fn ask_mode_renders_across_config_rules_and_the_tester() {
    let fx = Project::new("net");
    // A trusted `ask` posture with a timeout and one auto-allow / one auto-deny carve-out.
    fx.write_project(
        "[network]\nmode = \"ask\"\nask_timeout = \"90s\"\nallow = [\"github.com\"]\ndeny = [\"evil.com\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // `sbx config show` names the ask posture and surfaces the configured timeout.
    let show = fx.run_ok(&["config", "show"]);
    let s = String::from_utf8_lossy(&show.stdout);
    assert!(s.contains("network: ask"), "config show:\n{s}");
    assert!(s.contains("ask timeout: 90s"), "config show:\n{s}");

    // `sbx net rules` frames the ask posture and still tags the carve-out rules.
    let rules = fx.run_ok(&["net", "rules"]);
    let r = String::from_utf8_lossy(&rules.stdout);
    assert!(r.contains("network: ask"), "net rules:\n{r}");
    assert!(
        r.contains("allow https://github.com  (config)"),
        "net rules:\n{r}"
    );
    assert!(
        r.contains("deny  https://evil.com  (config)"),
        "net rules:\n{r}"
    );

    // `sbx test net` reports an unmatched host as "would ask" (no static verdict).
    let test = fx.run_ok(&["test", "net", "https://unlisted.example.com/x"]);
    let t = String::from_utf8_lossy(&test.stdout);
    assert!(t.contains("WOULD ASK"), "test net:\n{t}");
    // A carve-out host still resolves statically: the allow rule auto-passes.
    let allowed = fx.run_ok(&["test", "net", "https://github.com/x"]);
    assert!(
        String::from_utf8_lossy(&allowed.stdout).contains("ALLOWED"),
        "an ask-mode allow rule must still pass: {:?}",
        String::from_utf8_lossy(&allowed.stdout)
    );
}

/// `--json` prints one document and no line beside it, for the project and for an app, for a raw
/// connection, and under the two postures that read no rule. Where no verdict can be given,
/// standard output stays empty.
#[test]
fn test_net_json_prints_the_verdict_and_nothing_beside_it() {
    use serde_json::json;
    let fx = Project::new("net");
    fx.write_global(
        "[network]\nmode = \"ask\"\nallow = [\"github.com\", \"tcp://db.test:443\"]\n\
         deny = [\"http://db.test:443\"]\n",
    );
    fx.write_profile("open", "cmd = [\"sh\"]\nnetwork = \"shared\"\n");
    fx.write_profile("shut", "cmd = [\"sh\"]\nnetwork = \"none\"\n");
    fx.write_profile(
        "keyed",
        "cmd = [\"sh\"]\n[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n\
         [secret.\"github.com\"]\nfrom = \"env://DEMO_KEY\"\nheader = \"x-api-key\"\n\
         type = \"raw\"\n",
    );
    for (args, fields) in [
        (
            &["github.com/x"][..],
            json!({
                "app": null, "mode": "ask", "target": "https://github.com/x", "plane": "https",
                "method": "GET", "verdict": "allowed", "rule": "https://github.com",
                "source": "config", "injected": [],
            }),
        ),
        (
            &["https://later.test/", "-X", "post"],
            json!({"mode": "ask", "method": "POST", "verdict": "ask", "rule": null}),
        ),
        (
            &["github.com", "--app", "keyed"],
            json!({
                "app": "keyed", "mode": "deny", "verdict": "allowed",
                "injected": [
                    {"headers": ["x-api-key"], "sources": ["env DEMO_KEY"], "by": []}
                ],
            }),
        ),
        (
            &["https://later.test/", "-a", "keyed"],
            json!({"mode": "deny", "verdict": "denied", "reason": "denied-default"}),
        ),
        (
            &["later.test/a#b", "-a", "open"],
            json!({
                "app": "open", "mode": "shared", "target": "https://later.test/a",
                "fragment": "b", "verdict": "allowed", "reason": null, "rule": null,
            }),
        ),
        (
            &["tcp://db.test:443", "-a", "shut"],
            json!({
                "app": "shut", "mode": "none", "target": "tcp://db.test:443", "plane": "tcp",
                "method": null, "verdict": "denied", "reason": null,
            }),
        ),
    ] {
        let mut line = vec!["test", "net", "--json"];
        line.extend_from_slice(args);
        let out = fx.run_ok(&line);
        let answer = common::json_of(&out);
        for (key, value) in fields.as_object().unwrap() {
            assert_eq!(&answer[key], value, "{args:?}, {key}: {answer}");
        }
    }

    // A splice a deny took away, with what the connection meets instead.
    let answer = common::json_of(&fx.run_ok(&["test", "net", "--json", "tcp://db.test:443"]));
    assert_eq!(answer["verdict"], "not-spliced", "{answer}");
    assert_eq!(answer["rule"], "http://db.test:443", "{answer}");
    assert_eq!(answer["over_https"]["verdict"], "ask", "{answer}");

    for target in ["https://", "tcp://db.test"] {
        let out = fx.run(&["test", "net", "--json", target]);
        assert_eq!(out.status.code(), Some(2), "{target}: {out:?}");
        assert!(out.stdout.is_empty(), "{target}: {out:?}");
        assert!(!out.stderr.is_empty(), "{target}: {out:?}");
    }
}

#[test]
fn net_pending_lists_nothing_when_no_session_is_parked() {
    let fx = Project::new("net");
    let out = fx.run(&["net", "pending"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("none"),
        "an empty queue says so: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    // `--json` is a clean empty list — the contract a front-end relies on.
    let v = common::json_of(&fx.run_ok(&["net", "pending", "--json"]));
    assert_eq!(v["pending"].as_array().map(|a| a.len()), Some(0));
}

/// A word `sbx net` or `sbx net pending` does not take is named in the refusal, a misspelt verb as
/// much as a token that is not UTF-8, so neither reads as the bare command it is answered like.
#[test]
fn an_unknown_net_word_is_named_in_the_refusal() {
    use std::os::unix::ffi::OsStrExt as _;
    let fx = Project::new("net");
    let not_utf8 = std::path::Path::new(std::ffi::OsStr::from_bytes(b"x\xff"));
    for (args, word, named) in [
        (&["net"][..], not_utf8, "unknown subcommand \"x\\xFF\""),
        (
            &["net", "pending"][..],
            not_utf8,
            "unexpected argument \"x\\xFF\"",
        ),
        (
            &["net", "pending"][..],
            std::path::Path::new("alow"),
            "unexpected argument \"alow\"",
        ),
    ] {
        let out = fx.run_with_path(args, word, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?} {word:?}: {err}");
        assert!(
            err.contains(named),
            "{args:?} {word:?} is not named:\n{err}"
        );
    }
}

#[test]
fn net_pending_answer_rejects_a_malformed_id() {
    let fx = Project::new("net");
    let out = fx.run(&["net", "pending", "allow", "not-an-id"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid pending id"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn net_pending_answer_reads_no_flag_from_behind_the_terminator() {
    let fx = Project::new("net");
    // `--` says "what follows is a positional, whatever it looks like", so `--all` behind it names
    // an id and is refused as one -- it must not select the drain path, which would answer every
    // parked request on the machine in one shot.
    for verb in ["allow", "deny"] {
        let out = fx.run(&["net", "pending", verb, "--", "--all"]);
        assert_eq!(out.status.code(), Some(2), "{verb}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid pending id '--all'"),
            "{verb}: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Same for `--save`: behind the terminator it is a second positional, not a request to persist
    // a rule, so the verb answers with its usage line rather than reaching a session.
    let out = fx.run(&["net", "pending", "allow", "4294967295.1", "--", "--save"]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("usage:"), "{err:?}");
    assert!(!err.contains("no live session"), "{err:?}");
}

#[test]
fn net_pending_answer_an_absent_session_is_refused() {
    let fx = Project::new("net");
    // A well-formed id whose session does not exist (no control socket) → a pointed refusal, exit 2.
    let out = fx.run(&["net", "pending", "allow", "4294967295.1"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no live session"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn net_pending_answer_rejects_a_scope_without_save() {
    let fx = Project::new("net");
    // A typed scope is meaningless without --save, the default one included: flagged, not silently
    // ignored, and before the session is asked anything.
    for scope in ["--global", "--local"] {
        let out = fx.run(&["net", "pending", "allow", "123.1", scope]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{stderr}");
        assert!(
            stderr.contains(&format!("{scope} only applies with --save")),
            "{stderr}"
        );
    }
}

#[test]
fn net_pending_all_drains_nothing_when_no_session_is_parked() {
    let fx = Project::new("net");
    // With no live session, `--all` is a clean no-op (exit 0), not an error — it answered nothing.
    let out = fx.run(&["net", "pending", "allow", "--all"]);
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no pending requests"),
        "{:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    // `deny --all` is symmetric.
    let out = fx.run(&["net", "pending", "deny", "--all"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no pending requests"));
}

#[test]
fn net_pending_all_rejects_a_stray_id_a_scope_without_save_and_a_file_scope() {
    let fx = Project::new("net");

    // A stray positional id alongside `--all` is a usage error (the two address different things).
    let out = fx.run(&["net", "pending", "deny", "--all", "123.1"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("takes no id"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A scope flag WITHOUT `--save` is meaningless (there is no file to write) — refused, pointing at
    // `--save` (to persist) or `--app` (to narrow the drain).
    let out = fx.run(&["net", "pending", "allow", "--all", "--global"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("without `--save` takes no scope"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `--all --save` does NOT take a `-c <file>` scope (the vocabulary is --local/--global).
    let out = fx.run(&[
        "net",
        "pending",
        "allow",
        "--all",
        "--save",
        "-c",
        "/tmp/x.toml",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--local or --global"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// No answer saves into a `-c` file: the rule verbs write the project's config or the global one.
/// It is refused before the session is asked anything, since an answer cannot be taken back, and
/// without a `--save` the refusal does not send the user to one that is refused too.
#[test]
fn an_answer_that_names_a_file_to_save_into_is_refused_before_it_lands() {
    let fx = Project::new("net");
    let file = fx.scratch().join("x.toml");
    let file = file.to_str().expect("a UTF-8 fixture path");
    let pid = std::process::id();
    let id = format!("{pid}.1");
    let session = StandIn::serve(&fx, pid, &["pong\n"]);
    for verb in ["allow", "deny"] {
        for args in [
            &[&id, "--save"][..],
            &[&id],
            &["--all", "--save"],
            &["--all"],
        ] {
            let args = [&["net", "pending", verb, "-c", file][..], args].concat();
            let out = fx.run(&args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
            assert!(
                err.contains("not `-c <file>`") && !err.contains("add `--save`"),
                "{args:?}: {err}"
            );
            assert!(out.stdout.is_empty(), "{args:?}: {:?}", out.stdout);
        }
    }
    assert!(session.left_alone(), "a refused answer reached the session");
}

#[test]
fn net_pending_all_save_local_refuses_an_untrusted_project_before_draining() {
    let fx = Project::new("net");
    // An untrusted project config in the cwd: a `--local` bulk save must refuse UP FRONT — before the
    // irreversible drain — rather than answer everything then fail to save with nothing persisted.
    fx.write_project("[network]\nmode = \"ask\"\nallow = [\"x.test\"]\n");
    let before = std::fs::read(fx.proj.path().join(".sbx.toml")).unwrap();

    let out = fx.run(&["net", "pending", "allow", "--all", "--save", "--local"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not trusted"),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The untrusted config is byte-for-byte untouched — not silently blessed by the refused save.
    assert_eq!(
        std::fs::read(fx.proj.path().join(".sbx.toml")).unwrap(),
        before,
        "the untrusted config must not be modified"
    );
}

/// A project config a `--local` save refuses as untrusted is named written out: a line break in the
/// project's path would start a line that reads as sbx's own. The single-rule write and the bulk
/// save's pre-flight share the refusal, so each is a row.
#[test]
fn an_untrusted_project_config_a_local_save_refuses_is_written_out() {
    let forged = "sbx: note: forged";
    let fx = Project::new("net");
    let dir = fx.proj.path().join(format!("o\n{forged}"));
    std::fs::create_dir(&dir).expect("a project directory with a line break");
    std::fs::write(
        dir.join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"a.com\"]\n",
    )
    .unwrap();
    let failed: Vec<String> = [
        &["net", "allow", "b.com", "--local"][..],
        &["net", "pending", "allow", "--all", "--save", "--local"],
    ]
    .into_iter()
    .filter_map(|args| {
        let out = fx.run_in(&dir, args);
        let err = String::from_utf8_lossy(&out.stderr);
        (!err.contains("is not trusted") || err.lines().any(|l| l.starts_with(forged)))
            .then(|| format!("{args:?}: exit {:?}\n{err}", out.status.code()))
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A project whose path is not valid UTF-8 can hold no trust, so a `--local` save there would write
/// a rule no launch honours. The bulk save refuses before its drain, which cannot be taken back,
/// and the single-rule write before it writes, whether a config is there yet or not; each refusal
/// names `--global` rather than `sbx trust`, which refuses that path too.
#[test]
fn a_local_save_in_a_project_whose_path_is_not_text_refuses_before_it_answers_or_writes() {
    use std::io::{Read as _, Write as _};
    use std::os::unix::ffi::OsStrExt as _;
    let fx = Project::new("net");
    let fresh = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xff"));
    let configured = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xfe"));
    std::fs::create_dir(&fresh).unwrap();
    std::fs::create_dir(&configured).unwrap();
    let config = "[network]\nmode = \"ask\"\n";
    std::fs::write(configured.join(".sbx.toml"), config).unwrap();
    let beside_mise = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xfd"));
    std::fs::create_dir(&beside_mise).unwrap();
    std::fs::write(beside_mise.join("mise.toml"), "[tools]\n").unwrap();

    // A live session of the fresh project with one request parked: a drain there answers it.
    let pid = std::process::id();
    common::write_session_record(
        fx.data_home.path(),
        pid,
        "project",
        &fresh.canonicalize().unwrap(),
    );
    let session = StandIn::serve(&fx, pid, &["answered host=blocked.example\nok\n"]);
    let drain = ["net", "pending", "allow", "--all", "--save", "--local"];
    let single = ["net", "allow", "b.com", "--local"];
    let proc = ["proc", "deny", "/bin/false", "--local"];
    let mut outs = vec![(
        format!("{drain:?} in a fresh project"),
        fx.run_in(&fresh, &drain),
    )];
    // When the drain did not connect, a probe takes the stand-in's one reply, so the first thing
    // it was asked is what reached it.
    let socket = fx
        .data_home
        .path()
        .join("sbx")
        .join("egress")
        .join(format!("control-{pid}.sock"));
    if let Ok(mut probe) = std::os::unix::net::UnixStream::connect(&socket) {
        let _ = probe.write_all(b"PROBE\n");
        let _ = probe.read_to_end(&mut Vec::new());
    }
    let asked = session.asked();
    for args in [&single[..], &proc[..]] {
        outs.push((
            format!("{args:?} in a fresh project"),
            fx.run_in(&fresh, args),
        ));
    }
    for args in [&drain[..], &single[..], &proc[..]] {
        outs.push((
            format!("{args:?} beside a config"),
            fx.run_in(&configured, args),
        ));
    }

    assert_eq!(
        asked,
        ["PROBE"],
        "the drain answered the session: {}",
        String::from_utf8_lossy(&outs[0].1.stderr)
    );
    let failed: Vec<String> = outs
        .iter()
        .filter_map(|(what, out)| {
            let err = String::from_utf8_lossy(&out.stderr);
            (out.status.code() != Some(1)
                || !err.contains("not valid UTF-8")
                || !err.contains("--global")
                || err.contains("sbx trust"))
            .then(|| format!("{what}: exit {:?}\n{err}", out.status.code()))
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    // Beside the config, or beside a mise file with no config yet, a write that goes on as before
    // still meets the trust gate, whose re-trust such a path cannot take: the refusal names what
    // edits the file, not `sbx trust`.
    let gated: Vec<String> = [
        (&configured, &["fs", "deny", "other", "--local"][..]),
        (&configured, &["net", "unallow", "b.com", "--local"]),
        (&beside_mise, &["fs", "deny", "other", "--local"]),
    ]
    .into_iter()
    .filter_map(|(dir, args)| {
        let out = fx.run_in(dir, args);
        let err = String::from_utf8_lossy(&out.stderr);
        (out.status.code() != Some(2)
            || err.contains("sbx trust")
            || !err.contains("sbx config add"))
        .then(|| {
            format!(
                "{args:?} in {}: exit {:?}\n{err}",
                dir.display(),
                out.status.code()
            )
        })
    })
    .collect();
    assert!(gated.is_empty(), "{}", gated.join("\n"));
    assert!(
        !fresh.join(".sbx.toml").exists(),
        "a rule was written where no trust can be recorded"
    );
    assert_eq!(
        std::fs::read_to_string(configured.join(".sbx.toml")).unwrap(),
        config
    );
    assert!(
        !beside_mise.join(".sbx.toml").exists(),
        "a mask was written beside a mise file no trust can be recorded for"
    );
    // The way out those refusals name: `config add` and `config rm` edit the file and leave its
    // trust alone.
    for (args, kept) in [
        (["config", "add", "fs.deny", "other"], true),
        (["config", "rm", "fs.deny", "other"], false),
    ] {
        let out = fx.run_in(&configured, &args);
        let text = std::fs::read_to_string(configured.join(".sbx.toml")).unwrap();
        assert!(
            out.status.success() && text.contains("other") == kept,
            "{args:?}: {out:?}\n{text}"
        );
    }

    // What takes effect without trust is not refused: a removal adds nothing, and is a no-op where
    // there is no config, and an `[fs]` mask is honoured from an untrusted project too.
    let removed = fx.run_in(&fresh, &["net", "unallow", "b.com", "--local"]);
    assert!(
        removed.status.success() && !fresh.join(".sbx.toml").exists(),
        "a removal with nothing to remove: {removed:?}"
    );
    let masked = fx.run_in(&fresh, &["fs", "deny", "secret", "--local"]);
    let err = String::from_utf8_lossy(&masked.stderr);
    assert!(
        !err.contains("sbx trust") && err.contains("applies without trust"),
        "{err}"
    );
    assert!(
        std::fs::read_to_string(fresh.join(".sbx.toml")).is_ok_and(|c| c.contains("secret")),
        "the mask was not written: {err}"
    );
}

/// A `--local` bulk save drains only this project's sessions, and which sessions run in it is read
/// from the session registry. A registry that cannot be read refuses the drain, which cannot be
/// taken back, rather than draining no session and reporting that this project had nothing parked.
/// The same command against a registry not created yet drains nothing and succeeds, which ties the
/// failure to the registry rather than to the data directory.
///
/// A `sessions` entry that is a plain file is the unreadable registry: reading it as a directory
/// fails with an error that is not `NotFound`, the one failure the registry reads as no sessions.
#[test]
fn net_pending_all_save_local_refuses_an_unreadable_session_registry() {
    let fx = Project::new("net");
    let drain = ["net", "pending", "allow", "--all", "--save", "--local"];
    let quiet = fx.run(&drain);
    assert!(
        quiet.status.success()
            && String::from_utf8_lossy(&quiet.stdout)
                .contains("no pending requests for this project"),
        "no registry yet is no sessions, and nothing to drain: {quiet:?}"
    );

    fx.break_the_registry();
    let refused = fx.run(&drain);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("which sessions run in this project is not known"),
        "{stderr}"
    );
    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "nothing was saved"
    );
}

/// Join `thread`, which finishes on its own once what it serves or reads has ended: a stand-in
/// session's replies spent, or a killed follow's pipe closed. One still running after a few seconds
/// fails the test with `what` rather than holding it in `accept` or `read` for good.
#[track_caller]
fn join_within<T>(thread: std::thread::JoinHandle<T>, what: impl FnOnce() -> String) -> T {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(10);
    while !thread.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(thread.is_finished(), "{}", what());
    thread.join().expect("the thread ended without panicking")
}

/// How a [`StandIn`] handles one connection: the bytes it writes once it has read the command, or a
/// close before the command is read, which is what a server does to a peer it refuses.
enum Reply<'a> {
    Bytes(&'a [u8]),
    CloseUnread,
}

/// A stand-in for session `pid`: its egress control socket under `fx`'s data directory answers one
/// connection per entry of `replies`, in order, and keeps the command line each connection sent.
///
/// Once the replies are spent the socket's file stays, with nothing listening on it, so a test can
/// run sbx again to show that a second run is refused before it would connect.
struct StandIn {
    pid: u32,
    socket: std::path::PathBuf,
    replies: usize,
    asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    server: std::thread::JoinHandle<()>,
}

/// Wait until nothing takes a connection on `socket`, whose listener has been dropped.
fn no_longer_served(socket: &std::path::Path) {
    let gone = common::procs::wait_until(
        std::time::Instant::now() + std::time::Duration::from_secs(30),
        || std::os::unix::net::UnixStream::connect(socket).is_err(),
    );
    assert!(gone, "{} is still served", socket.display());
}

impl StandIn {
    fn serve(fx: &Project, pid: u32, replies: &[&str]) -> StandIn {
        let replies: Vec<Reply> = replies.iter().map(|r| Reply::Bytes(r.as_bytes())).collect();
        Self::serve_with(fx, pid, &replies)
    }

    /// [`StandIn::serve`], with each connection handled as its [`Reply`] says. A connection closed
    /// before its command is read leaves no command line behind.
    fn serve_with(fx: &Project, pid: u32, replies: &[Reply]) -> StandIn {
        Self::serve_on(fx, "egress", pid, replies)
    }

    /// [`StandIn::serve_with`], on the control socket the session holds under `plane`, the directory
    /// of one of the planes a session is controlled through: `egress`, or `proc`.
    fn serve_on(fx: &Project, plane: &str, pid: u32, replies: &[Reply]) -> StandIn {
        use std::io::{BufRead, BufReader, Write};
        let sockets = fx.data_home.path().join("sbx").join(plane);
        std::fs::create_dir_all(&sockets).unwrap();
        let socket = sockets.join(format!("control-{pid}.sock"));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&asked);
        let replies: Vec<Option<Vec<u8>>> = replies
            .iter()
            .map(|r| match r {
                Reply::Bytes(bytes) => Some(bytes.to_vec()),
                Reply::CloseUnread => None,
            })
            .collect();
        let count = replies.len();
        let server = std::thread::spawn(move || {
            for reply in replies {
                let (stream, _) = listener.accept().unwrap();
                let Some(reply) = reply else {
                    drop(stream);
                    continue;
                };
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).unwrap();
                seen.lock().unwrap().push(cmd.trim_end().to_string());
                (&stream).write_all(&reply).unwrap();
            }
        });
        StandIn {
            pid,
            socket,
            replies: count,
            asked,
            server,
        }
    }

    /// Whether no sbx run connected to this session, which has one reply to give: it is still there
    /// for a probe of the test's own.
    #[track_caller]
    fn left_alone(self) -> bool {
        use std::io::{Read as _, Write as _};
        if let Ok(mut probe) = std::os::unix::net::UnixStream::connect(&self.socket) {
            probe.write_all(b"PROBE\n").unwrap();
            probe.read_to_end(&mut Vec::new()).unwrap();
        }
        self.asked() == ["PROBE"]
    }

    /// The command line of each connection, once the sbx run that was to make them has exited. A
    /// reply never asked for fails the test here.
    ///
    /// A session with no reply to give is one whose socket nobody serves, and it is handed back
    /// once that is so: a child a neighbouring test forked may hold a copy of the listener until it
    /// execs, and takes a connection for as long as it does.
    #[track_caller]
    fn asked(self) -> Vec<String> {
        let StandIn {
            pid,
            socket,
            replies,
            asked,
            server,
        } = self;
        join_within(server, || {
            format!(
                "session {pid} was asked {:?}, and {replies} connection(s) were expected",
                asked.lock().unwrap()
            )
        });
        if replies == 0 {
            no_longer_served(&socket);
        }
        asked.lock().unwrap().clone()
    }
}

/// A drain that a session did not answer in full names that session and exits 2: some of its parked
/// requests may have been answered before the cut, so "nothing parked" is not what the drain can
/// say. Two shapes, each its own run: a session that closes without reading the drain, as a server
/// refusing its peer does, and an answer cut inside a character.
///
/// The exit code holds where another session's hosts were answered and saved, and a socket nobody
/// serves any more is still a session gone, passed over in silence.
#[test]
fn net_pending_all_names_a_session_that_did_not_answer_the_drain_in_full() {
    let mut misreported = Vec::new();
    for (shape, reply) in [
        ("closed without reading the drain", Reply::CloseUnread),
        (
            "cut inside a character",
            Reply::Bytes(b"answered host=a.test\nanswered host=b.t\xc3"),
        ),
    ] {
        let fx = Project::new("net");
        let pid = 46_001;
        let session = StandIn::serve_with(&fx, pid, &[reply]);
        let out = fx.run(&["net", "pending", "allow", "--all"]);
        session.asked();
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.code() != Some(2)
            || stdout.contains("no pending requests")
            || !stdout.contains(&format!("session {pid} did not answer the drain in full"))
        {
            misreported.push(format!("{shape}: exit {:?}\n{stdout}", out.status.code()));
        }
    }
    assert!(
        misreported.is_empty(),
        "a drain not answered in full must name the session and exit 2:\n{}",
        misreported.join("\n---\n")
    );

    // Beside a session whose host was answered and saved, the unanswered one still sets the code.
    let fx = Project::new("net");
    let answered = StandIn::serve(&fx, 46_002, &["answered host=saved.example\nok\n"]);
    let cut = StandIn::serve_with(&fx, 46_003, &[Reply::CloseUnread]);
    let out = fx.run(&["net", "pending", "allow", "--all", "--save", "--global"]);
    answered.asked();
    cut.asked();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("saved 1 allow rule(s)")
            && stdout.contains("session 46003 did not answer the drain in full"),
        "{stdout}"
    );
    assert_eq!(out.status.code(), Some(2), "{stdout}");

    // A socket nobody serves any more: the session went away, and the drain says nothing of it.
    let fx = Project::new("net");
    StandIn::serve(&fx, 46_004, &[]).asked();
    let out = fx.run(&["net", "pending", "allow", "--all"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("no pending requests"), "{stdout}");
}

/// An answer by id that the session did not give in full says so, and not that the session is
/// gone: the verdict may have landed before the cut, so whether the request was answered is not
/// known. Two shapes, each its own run: a session that closes without reading the verdict, and an
/// answer cut inside a character. A socket nobody serves any more is still a session gone.
#[test]
fn net_pending_allow_by_id_says_a_session_that_did_not_answer_in_full_is_not_known() {
    let mut misreported = Vec::new();
    for (shape, reply) in [
        ("closed without reading the verdict", Reply::CloseUnread),
        ("cut inside a character", Reply::Bytes(b"ok host=a.t\xc3")),
    ] {
        let fx = Project::new("net");
        let pid = 46_011;
        let session = StandIn::serve_with(&fx, pid, &[reply]);
        let out = fx.run(&["net", "pending", "allow", &format!("{pid}.1")]);
        session.asked();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(2)
            || stderr.contains("no live session")
            || !stderr.contains(&format!("session {pid} did not answer '{pid}.1' in full"))
            || !stderr.contains("is not known")
        {
            misreported.push(format!("{shape}: exit {:?}\n{stderr}", out.status.code()));
        }
    }
    assert!(
        misreported.is_empty(),
        "an answer not given in full must say it is not known:\n{}",
        misreported.join("\n---\n")
    );

    let fx = Project::new("net");
    StandIn::serve(&fx, 46_012, &[]).asked();
    let out = fx.run(&["net", "pending", "allow", "46012.1"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("no live session for '46012.1'"), "{stderr}");
}

/// `watch` ends once the terminal it draws on is gone, as `net live` does, rather than polling every
/// session and drawing into nothing until it is killed. A terminal that closes hangs up the
/// processes it controls, and the one here does not control the watch: nothing but its failed
/// redraws tells it the terminal is gone, as for a watch the hangup does not reach or that ignores
/// it. The frame it could not write is output that could not be written, which exits 1 as it does
/// for any verb (only a reader gone from a pipe, `EPIPE`, is not a failure).
#[test]
fn net_pending_watch_ends_once_its_terminal_is_gone() {
    use std::time::{Duration, Instant};
    let fx = Project::new("net");
    let mut pty = common::pty::Pty::open(None);
    let mut cmd = fx.cmd(&["net", "pending", "watch", "-i", "1"]);
    cmd.stdin(pty.stdio())
        .stdout(pty.stdio())
        .stderr(pty.stdio());
    let mut watch = Reaped(cmd.spawn().expect("spawn sbx"));
    pty.release_slave();
    let mut frame = Vec::new();
    // Two frames, a second apart: a watch that ended after its first, whatever the reason, does not
    // draw the second, and the end this test is about is the one the closed terminal brings.
    let drawn = pty.read_until(&mut frame, Instant::now() + Duration::from_secs(10), |o| {
        String::from_utf8_lossy(o).matches("watching").count() >= 2
    });
    assert!(drawn, "two frames:\n{}", String::from_utf8_lossy(&frame));
    drop(pty);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = watch.0.try_wait().expect("wait for the watch") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let status = status.expect("the watch is still running 10 s after its terminal closed");
    assert_eq!(
        status.code(),
        Some(1),
        "a frame that could not be written exits as an answer that could not be: {status:?}"
    );
}

/// Every view that redraws in place erases what the screen held between its header and its body, so
/// no row keeps the end of a longer one it replaces.
#[test]
fn a_view_that_redraws_erases_the_screen_below_its_header() {
    use std::time::{Duration, Instant};
    let fx = Project::new("net");
    let pid = std::process::id();
    common::write_session_record(fx.data_home.path(), pid, "project", fx.proj.path());
    let mut kept = Vec::new();
    for view in [
        &["net", "live"][..],
        &["net", "pending", "watch"],
        &["proc", "live", &pid.to_string()],
    ] {
        let mut pty = common::pty::Pty::open(Some((24, 200)));
        let mut cmd = fx.cmd(view);
        cmd.stdin(pty.stdio())
            .stdout(pty.stdio())
            .stderr(pty.stdio());
        let _view = Reaped(cmd.spawn().expect("spawn sbx"));
        pty.release_slave();
        let mut drawn = Vec::new();
        let whole = pty.read_until(&mut drawn, Instant::now() + Duration::from_secs(20), |o| {
            o.windows(8).any(|w| w == b"\x1b[?2026l")
        });
        let drawn = String::from_utf8_lossy(&drawn).into_owned();
        let header = drawn.lines().next().unwrap_or_default().trim_end();
        if !whole || !header.contains("Ctrl-C to quit") || !header.ends_with("\x1b[J") {
            kept.push(format!("sbx {}: {drawn:?}", view.join(" ")));
        }
    }
    assert!(kept.is_empty(), "{}", kept.join("\n"));
}

/// The session header every cross-session listing writes shows the project as text: a directory
/// name is any bytes, and one carrying an escape would otherwise paint over the terminal of whoever
/// lists what that session holds. Written escaped, as `sbx projects list` writes the same path.
/// Two shapes, each its own session: an ESC that clears the screen, and a mark that reverses the
/// text after it.
#[test]
fn a_session_header_writes_its_project_as_text() {
    let mut painted = Vec::new();
    for (shape, name, escaped) in [
        ("a screen clear", "proj\u{1b}[2J", "proj\\x1b[2J"),
        (
            "a right-to-left override",
            "proj\u{202e}txt",
            "proj\\u{202e}txt",
        ),
    ] {
        let fx = Project::new("net");
        let project = fx.proj.path().join(name);
        std::fs::create_dir(&project).unwrap();
        let pid = std::process::id();
        common::write_session_record(fx.data_home.path(), pid, "project", &project);
        let session = StandIn::serve(
            &fx,
            pid,
            &["pending seq=1 port=443 waiting=1 host=api.test path=/\nok\n"],
        );
        let out = fx.run(&["net", "pending"]);
        session.asked();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let raw = name.chars().nth(4).expect("the shape's character");
        if stdout.contains(raw) || !stdout.contains(escaped) {
            painted.push(format!("{shape}: {stdout:?}"));
        }
    }
    assert!(
        painted.is_empty(),
        "the project must be written as text:\n{}",
        painted.join("\n")
    );
}

/// `sbx session ls` writes a session's project as text, the way the session header above writes
/// it: a directory name is any bytes, and one carrying an escape would otherwise paint over the
/// terminal of whoever lists the live sessions. The same two shapes, each its own session. The
/// `--json` form keeps the path itself, which a JSON string carries escaped on its own.
#[test]
fn a_session_listing_writes_its_project_as_text() {
    let mut painted = Vec::new();
    for (shape, name, escaped) in [
        ("a screen clear", "proj\u{1b}[2J", "proj\\x1b[2J"),
        (
            "a right-to-left override",
            "proj\u{202e}txt",
            "proj\\u{202e}txt",
        ),
    ] {
        let fx = Project::new("sessls");
        let project = fx.proj.path().join(name);
        std::fs::create_dir(&project).unwrap();
        common::write_session_record(fx.data_home.path(), std::process::id(), "project", &project);
        let out = fx.run_ok(&["session", "ls"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let raw = name.chars().nth(4).expect("the shape's character");
        if stdout.contains(raw) || !stdout.contains(escaped) {
            painted.push(format!("{shape}: {stdout:?}"));
        }
        let listed = common::json_of(&fx.run_ok(&["session", "ls", "--json"]));
        let kept = listed["sessions"][0]["project"].as_str();
        if kept != project.to_str() {
            painted.push(format!("{shape}, --json: {kept:?}"));
        }
    }
    assert!(
        painted.is_empty(),
        "the project must be written as text, and kept as itself in JSON:\n{}",
        painted.join("\n")
    );
}

#[test]
fn net_pending_all_save_global_drains_and_persists_each_host() {
    let fx = Project::new("net");
    // A fake session (--global drains every socket, no registry/project filter) answers the bulk
    // drain with one host.
    let session = StandIn::serve(&fx, 55555, &["answered host=blocked.example\nok\n"]);

    let out = fx.run(&["net", "pending", "allow", "--all", "--save", "--global"]);
    let asked = session.asked();
    assert!(asked == ["ALLOW *"], "expected a bulk drain, got {asked:?}");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("blocked.example")
            && stdout.contains(
                "  set network mode `deny` and saved 1 allow rule(s) to the global config\n"
            ),
        "the drain and the save must both be reported:\n{stdout}"
    );

    // The global config now carries the allow rule for the drained host (the durable half).
    let global =
        std::fs::read_to_string(fx.config_home.path().join("sbx").join("sbx.toml")).unwrap();
    assert!(
        global.contains("blocked.example"),
        "the rule must be persisted to the global config:\n{global}"
    );
}

/// The report of a drain's save is what its writes did. The `[network]` a project had none of is
/// written in `deny` mode, where its sessions were asking, and that is said. A rule the file held
/// already is not one it saved, and a file left as it was is not said to be trusted again.
#[test]
fn a_drain_says_what_its_save_did_to_the_file() {
    let asking = || {
        let fx = Project::new("net");
        fx.write_global("network = \"ask\"\n");
        fx
    };
    let fx = asking();
    let drain = |fx: &Project, hosts: &[&str]| {
        let root = fx.proj.path().canonicalize().unwrap();
        let answered = hosts.iter().map(|host| format!("answered host={host}\n"));
        let reply = answered.collect::<String>() + "ok\n";
        let (session, _process) = live_session(fx, "project", &root, &reply);
        let out = fx.run(&["net", "pending", "allow", "--all", "--save"]);
        session.asked();
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        said + &String::from_utf8_lossy(&out.stderr)
    };
    let verdict = |host: &str| {
        let out = fx.run(&["test", "net", &format!("https://{host}/")]);
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(verdict("z.test").contains("WOULD ASK"));

    let said = drain(&fx, &["a.test"]);
    let saved = "saved 1 allow rule(s) to the project config (re-trusted)";
    let mode = "set network mode `deny` and";
    assert!(said.contains(&format!("  {mode} {saved}\n")), "{said}");
    assert!(verdict("z.test").contains("DENIED"));

    let said = drain(&fx, &["a.test"]);
    let held = "1 allow rule(s) already in the project config, nothing written\n";
    assert!(said.contains(held), "{said}");
    assert!(!said.contains("re-trusted"), "{said}");

    let said = drain(&fx, &["a.test", "b.test"]);
    assert!(
        said.contains(&format!("  {saved}; 1 already there\n")),
        "{said}"
    );

    // One that stops on a rule the file cannot take counts as much.
    let said = drain(&fx, &["a.test", "c.test", "*"]);
    let stopped = "saved 1 of 3 rule(s), 1 already there, then stopped";
    assert!(said.contains(stopped), "{said}");
    let said = drain(&asking(), &["a.test", "*"]);
    let stopped = "set network mode `deny` and saved 1 of 2 rule(s), then stopped";
    assert!(said.contains(stopped), "{said}");
}

/// A save that stops names each rule it leaves to write, by the command that writes it: the one it
/// stopped on when that one can be written, and those after it, never one already in the file. The
/// requests are answered by then, so no answer can be given again to save them. What the refusal
/// asks for is done first, and the commands then leave no rule out.
#[test]
fn a_save_that_stops_names_the_rules_left_to_write() {
    let posture = "[network]\nmode = \"deny\"\n";
    let three = "answered host=a.test\nanswered host=b.test\nanswered host=c.test\nok\n";
    let stray = "answered host=a.test\nanswered host=*\nanswered host=c.test\nok\n";
    for (held, reply, scope, saved, left) in [
        (
            "network = \"shared\"\n",
            three,
            &["-g"][..],
            0,
            &[
                "sbx net allow a.test -g",
                "sbx net allow b.test -g",
                "sbx net allow c.test -g",
            ][..],
        ),
        (
            "",
            "answered host=a.test\nok\n",
            &["-g", "-a", "my"],
            0,
            &["sbx net allow a.test -a my -g"],
        ),
        (posture, stray, &["-g"], 1, &["sbx net allow c.test -g"]),
        (
            posture,
            "answered host=a.test\nanswered host=*\nok\n",
            &["-g"],
            1,
            &[],
        ),
    ] {
        let at = format!("{reply:?} {scope:?} over {held:?}");
        let fx = Project::new("net");
        let global = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(global.join("apps")).unwrap();
        std::fs::write(global.join("sbx.toml"), held).unwrap();
        std::fs::write(global.join("apps/my.toml"), "network = \"shared\"\n").unwrap();
        let pid = std::process::id();
        common::write_session_record(fx.data_home.path(), pid, "global-app:my", fx.proj.path());
        let session = StandIn::serve(&fx, pid, &[reply]);
        let out = fx.run(&[&["net", "pending", "allow", "--all", "--save"], scope].concat());
        session.asked();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{at}: {err}");
        assert!(err.contains(&format!("saved {saved} of ")), "{at}: {err}");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains("covers port 443"), "{at}: {said}");
        assert!(!err.contains("retry"), "{at}: {err}");
        let quoted: Vec<&str> = err.split('`').skip(1).step_by(2).collect();
        let rules: Vec<&str> = quoted
            .iter()
            .copied()
            .filter(|span| span.starts_with("sbx net "))
            .collect();
        assert_eq!(rules, left, "{at}: {err}");
        if let Some(posture) = quoted.iter().find(|s| s.starts_with("sbx config set ")) {
            run_as_a_shell_reads_it(&fx, posture, "", &at);
        }
        for rule in rules {
            run_as_a_shell_reads_it(&fx, rule, "", &at);
        }
    }
}

/// A rule written into a project config whose trust could not be recorded is in the file: the
/// answer says it was written and what trusts it, and only the rules after it are left to write.
///
/// A directory stands where the config's trust marker goes, which no marker can replace.
#[test]
fn a_saved_rule_that_could_not_be_trusted_is_not_left_to_write() {
    let fx = Project::new("net");
    let config = fx.proj.path().join(".sbx.toml");
    std::fs::write(&config, "gpu = false\n").unwrap();
    assert!(fx.run(&["trust", "--yes"]).status.success());
    let store = fx.state_home.path().join("sbx/trusted");
    let markers: Vec<_> = std::fs::read_dir(&store)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file() && path.extension().is_none())
        .collect();
    let [marker] = &markers[..] else {
        panic!("one marker, for the one config trusted: {markers:?}");
    };
    std::fs::remove_file(marker).unwrap();
    std::fs::create_dir(marker).unwrap();
    let pid = std::process::id();
    common::write_session_record(
        fx.data_home.path(),
        pid,
        "run",
        &fx.proj.path().canonicalize().unwrap(),
    );
    let id = format!("{pid}.1");
    let socket = fx.data_home.path().join("sbx/egress");
    let socket = socket.join(format!("control-{pid}.sock"));
    let mut failed = Vec::new();
    for (args, replies, left) in [
        (
            &[&id, "--save"][..],
            &[
                "pending seq=1 port=443 waiting=3 host=a.test path=/\nok\n",
                "ok host=a.test count=1\n",
            ][..],
            "",
        ),
        (
            &["--all", "--save"],
            &["answered host=a.test\nanswered host=b.test\nok\n"],
            "the rule left to write: `sbx net allow b.test`",
        ),
    ] {
        let _ = std::fs::remove_file(&config);
        let _ = std::fs::remove_file(&socket);
        let session = StandIn::serve(&fx, pid, replies);
        let out = fx.run(&[&["net", "pending", "allow"][..], args].concat());
        session.asked();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let written = std::fs::read_to_string(&config).unwrap_or_default();
        let told = out.status.code() == Some(1)
            && written.contains("allow = [\"a.test\"]")
            && err.contains("wrote the rule but could not re-trust")
            && !err.contains("could not save")
            && err.contains(left)
            && err.matches("sbx net allow").count() == usize::from(!left.is_empty());
        if !told {
            failed.push(format!("{args:?}: {written}\n{err}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The project of an answered session that the registry cannot name is not guessed at: the rule is
/// not saved, and what is said names the command that writes it, the rule quoted where a shell
/// would read it otherwise, and that it is run in that project. Saved globally, the rule needs no
/// project but the app the session runs, whose own `[network]` would take it, and is not saved
/// either.
#[test]
fn a_rule_saved_for_an_unknown_project_names_the_command_to_run_there() {
    for (scope, host, port, rule) in [
        (&[][..], "a.test", 80, "a.test:80"),
        (&[], "::1", 8443, "'[::1]:8443'"),
        (&[], "*", 443, ""),
        (&["-g"], "a.test", 80, "a.test:80"),
    ] {
        let fx = Project::new("net");
        let data = fx.data_home.path().join("sbx");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("sessions"), "").unwrap();
        let pid = std::process::id();
        let session = StandIn::serve(
            &fx,
            pid,
            &[
                &format!("pending seq=1 port={port} waiting=3 host={host} path=/\nok\n"),
                &format!("ok host={host} count=1\n"),
            ],
        );
        let id = format!("{pid}.1");
        let out = fx.run(&[&["net", "pending", "allow", &id, "--save"], scope].concat());
        session.asked();
        let err = String::from_utf8_lossy(&out.stderr);
        let global = fx.config_home.path().join("sbx/sbx.toml");
        assert!(!global.exists(), "{scope:?}: {err}");
        assert_eq!(out.status.code(), Some(1), "{err}");
        let command = match (rule, scope) {
            ("", _) => String::new(),
            (_, []) => format!("`sbx net allow {rule}` (run in that project)"),
            _ => format!("is not known — the rule left to write: `sbx net allow {rule} -g`"),
        };
        let there = err.contains("in that project");
        assert_eq!(there, command.contains("in that project"), "{err}");
        for said in ["is not known", &command] {
            assert!(err.contains(said), "{err}");
        }
        assert!(!fx.proj.path().join(".sbx.toml").exists(), "{scope:?}");
    }
}

/// A save into a project no trust can be recorded for is refused with `--global` named instead, and
/// the rule left to write is the one the global config takes: a project whose path is not UTF-8,
/// and any project where no trust store is found. Run as a shell reads it, the command writes it.
#[test]
fn a_save_no_project_can_take_names_the_rule_the_global_config_does() {
    use std::os::unix::ffi::OsStrExt as _;
    for stored in [true, false] {
        let fx = Project::new("net");
        let name: &[u8] = if stored { b"p\xff" } else { b"p" };
        let project = fx.proj.path().join(std::ffi::OsStr::from_bytes(name));
        std::fs::create_dir(&project).unwrap();
        let pid = std::process::id();
        common::write_session_record(
            fx.data_home.path(),
            pid,
            "run",
            &project.canonicalize().unwrap(),
        );
        let session = StandIn::serve(
            &fx,
            pid,
            &[
                "pending seq=1 port=443 waiting=3 host=a.test path=/\nok\n",
                "ok host=a.test count=1\n",
            ],
        );
        let mut save = fx.cmd(&["net", "pending", "allow", &format!("{pid}.1"), "--save"]);
        if !stored {
            save.env_remove("XDG_STATE_HOME").env_remove("HOME");
        }
        let out = save.output().expect("spawn sbx");
        session.asked();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(
            err.contains("use --global") && !err.contains("`cd "),
            "{err}"
        );
        let command = err
            .split('`')
            .skip(1)
            .step_by(2)
            .find(|span| span.starts_with("sbx net "));
        assert_eq!(command, Some("sbx net allow a.test -g"), "{err}");
        run_as_a_shell_reads_it(&fx, "sbx net allow a.test -g", "", "globally");
        let global = std::fs::read_to_string(fx.config_home.path().join("sbx/sbx.toml")).unwrap();
        assert!(global.contains("a.test"), "{global}");
    }
}

/// `sbx net pending --save` refuses exactly what `sbx net allow` refuses, and writes nothing.
///
/// The rule this path saves is composed from a destination the cage named, not from anything a user
/// typed, so it has to meet the grammar every other writer applies before it goes into a config
/// file. Without that, a bare `*` would be written as an `allow` entry, the file re-trusted, and
/// the command would report success — for an entry the loader then drops with a warning, so the
/// next session would park the same request again. Both arms of the comparison are run here,
/// because the claim is that they agree: the same string through `sbx net allow` and through
/// `--save` must reach the same verdict, the same exit code, and leave the same file.
#[test]
fn net_pending_save_refuses_the_rule_sbx_net_allow_refuses() {
    let fx = Project::new("net");
    // The fake session answers the drain with the one destination a rule cannot be made from.
    let session = StandIn::serve(&fx, 55556, &["answered host=*\nok\n"]);

    let saved = fx.run(&["net", "pending", "allow", "--all", "--save", "--global"]);
    session.asked();
    let save_err = String::from_utf8_lossy(&saved.stderr).into_owned();

    // The control arm: the same string typed at the verb whose grammar this must match.
    let typed = fx.run(&["net", "allow", "--global", "*"]);
    let typed_err = String::from_utf8_lossy(&typed.stderr).into_owned();

    assert_eq!(
        saved.status.code(),
        Some(2),
        "a refused rule is a refusal, not a success:\n{save_err}"
    );
    assert_eq!(
        typed.status.code(),
        Some(2),
        "the control arm must refuse:\n{typed_err}"
    );
    for (arm, text) in [("--save", &save_err), ("net allow", &typed_err)] {
        assert!(
            text.contains("matches every host"),
            "{arm} must name why the catch-all is refused:\n{text}"
        );
    }

    // Nothing was written. The global config is either absent or carries no allow entry: a refusal
    // that leaves a re-trusted file holding the entry is the half of such a defect the exit code
    // hides.
    let global = std::fs::read_to_string(fx.config_home.path().join("sbx").join("sbx.toml"))
        .unwrap_or_default();
    assert!(
        !global.contains('*'),
        "a refused rule must reach no file:\n{global}"
    );
}

#[test]
fn net_pending_all_save_global_app_writes_the_profile_and_names_it_not_the_global_config() {
    // `net pending allow --all --save -g --app <name>`: the drained host must land in the app's
    // PROFILE file (`apps/<name>.toml`), amending its `[network].allow` with `mode = "ask"` and
    // every other field preserved — NOT a shadowing `[app.<name>.network]` stub in the global
    // sbx.toml — and the summary must NAME the profile, never "the global config under app <name>",
    // which is not where the rule goes.
    let fx = Project::new("net");
    // A global baseline exists (so the "no inline stub" assertion is meaningful), plus the app's real
    // profile: a cmd and an ask-mode allowlist the drain must preserve.
    fx.write_global("[network]\nmode = \"shared\"\n");
    fx.write_profile(
        "claude-code",
        "cmd = \"claude\"\n\
         \n\
         [network]\n\
         mode = \"ask\"\n\
         allow = [\"api.anthropic.com:443\"]\n",
    );

    // Register THIS process as a live GlobalApp session of `claude-code` so the `--app` filter finds
    // it (liveness pruning keeps it — the process is alive and its start_ticks match).
    let pid = std::process::id();
    common::write_session_record(
        fx.data_home.path(),
        pid,
        "global-app:claude-code",
        &fx.proj.path().canonicalize().unwrap(),
    );

    // The fake session answers the bulk drain with one host to be saved into the profile.
    let session = StandIn::serve(&fx, pid, &["answered host=mcp.context7.com\nok\n"]);

    let out = fx.run(&[
        "net",
        "pending",
        "allow",
        "--all",
        "--save",
        "--global",
        "--app",
        "claude-code",
    ]);
    let asked = session.asked();
    assert!(asked == ["ALLOW *"], "expected a bulk drain, got {asked:?}");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The summary names the PROFILE, and never claims the global config.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mcp.context7.com")
            && stdout.contains("saved 1 allow rule(s) to the app profile `claude-code`"),
        "the drain must report the profile as the target:\n{stdout}"
    );
    assert!(
        !stdout.contains("to the global config"),
        "the summary must not claim the rule went to the global config:\n{stdout}"
    );

    // The rule appended to the profile's allowlist, with mode ask and cmd preserved.
    let profile = std::fs::read_to_string(
        fx.config_home
            .path()
            .join("sbx")
            .join("apps")
            .join("claude-code.toml"),
    )
    .unwrap();
    assert!(
        profile.contains("mcp.context7.com")
            && profile.contains("mode = \"ask\"")
            && profile.contains("cmd = \"claude\""),
        "the host must append to the profile's allowlist, preserving mode and cmd:\n{profile}"
    );

    // No shadowing inline app stub was written to the global sbx.toml.
    let global =
        std::fs::read_to_string(fx.config_home.path().join("sbx").join("sbx.toml")).unwrap();
    assert!(
        !global.contains("[app.claude-code"),
        "no inline app stub must be written to the global config:\n{global}"
    );
}

#[test]
fn net_pending_all_save_local_drains_this_project_and_writes_its_config() {
    // The headline, proven end to end: `--all --save --local` drains THIS project's session and
    // persists the host to THIS project's `.sbx.toml`; that it leaves the others alone is
    // `a_command_scoped_to_some_sessions_asks_the_others_nothing`. The project filter needs a *live* registered
    // session, so register THIS test process (alive → survives liveness pruning) as a project session
    // of fx.proj, and bind its control socket; the child `fx.run` then drains it via the project
    // filter. The one coupling is the registry record format, which `common::write_session_record`
    // writes, the project canonical.
    let fx = Project::new("net");
    let pid = std::process::id();
    common::write_session_record(
        fx.data_home.path(),
        pid,
        "project",
        &fx.proj.path().canonicalize().unwrap(),
    );

    let session = StandIn::serve(&fx, pid, &["answered host=blocked.example\nok\n"]);

    // No initial `.sbx.toml` → the precheck passes (absent is fine) and the local save bootstraps it.
    let out = fx.run(&["net", "pending", "allow", "--all", "--save", "--local"]);
    let asked = session.asked();
    assert!(asked == ["ALLOW *"], "expected a bulk drain, got {asked:?}");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("blocked.example") && stdout.contains("scoped to this project"),
        "the local drain must report the host and the project scope:\n{stdout}"
    );

    // THIS project's config was created (and trusted) with the allow rule — the durable local half,
    // proving drain-filtered-to-project + persist-local composed correctly.
    let cfg = std::fs::read_to_string(fx.proj.path().join(".sbx.toml"))
        .expect("the project config must be created");
    assert!(
        cfg.contains("blocked.example"),
        "the rule must be persisted to THIS project's config:\n{cfg}"
    );
}

/// A command that acts on this project's sessions, or on one app's, reaches no other: what it does
/// there cannot be taken back, a parked request answered or a live rule loaded or let go. Three
/// sessions stand out of reach beside the one in scope: one of the same app in another project, one
/// of another app in this project, and one the registry does not know. Each row names those it must
/// leave alone.
#[test]
fn a_command_scoped_to_some_sessions_asks_the_others_nothing() {
    const DRAINED: &str = "answered host=blocked.example\nok\n";
    const APP: [&str; 2] = ["-a", "claude-code"];
    let (elsewhere, other_app, unknown) = ("another project", "another app", "unregistered");
    let load = |verb| vec!["net", verb, "x.test", "--session"];
    let drain = vec!["net", "pending", "allow", "--all"];
    let with = |args: &[&'static str], more: &[&'static str]| [args, more].concat();
    let rows = [
        (
            "egress",
            with(&drain, &["--save", "--local"]),
            DRAINED,
            "ALLOW *",
            vec![elsewhere, unknown],
        ),
        (
            "egress",
            with(&drain, &with(&APP, &["--session"])),
            DRAINED,
            "ALLOW *",
            vec![other_app, unknown],
        ),
        (
            "egress",
            with(&drain, &with(&APP, &["--save", "--local"])),
            DRAINED,
            "ALLOW *",
            vec![elsewhere, other_app, unknown],
        ),
        (
            "egress",
            load("allow"),
            "ok\n",
            "REMEMBER ALLOW",
            vec![elsewhere, unknown],
        ),
        (
            "egress",
            load("deny"),
            "ok\n",
            "REMEMBER DENY",
            vec![elsewhere, unknown],
        ),
        (
            "egress",
            load("mute"),
            "ok\n",
            "REMEMBER MUTE",
            vec![elsewhere, unknown],
        ),
        (
            "egress",
            with(&load("allow"), &APP),
            "ok\n",
            "REMEMBER ALLOW",
            vec![elsewhere, other_app, unknown],
        ),
        (
            "egress",
            load("unallow"),
            "ok\n",
            "FORGET ALLOW",
            vec![elsewhere, unknown],
        ),
        (
            "egress",
            load("undeny"),
            "ok\n",
            "FORGET DENY",
            vec![elsewhere, unknown],
        ),
        (
            "egress",
            with(&load("unmute"), &APP),
            "ok\n",
            "FORGET MUTE",
            vec![elsewhere, other_app, unknown],
        ),
        (
            "proc",
            vec!["proc", "unallow", "curl", "--session"],
            "ok\n",
            "FORGET ALLOW",
            vec![elsewhere, unknown],
        ),
        (
            "proc",
            with(&["proc", "undeny", "curl", "--session"], &APP),
            "ok\n",
            "FORGET DENY",
            vec![elsewhere, other_app, unknown],
        ),
        (
            "proc",
            vec!["proc", "deny", "curl", "--session"],
            "ok\n",
            "REMEMBER DENY",
            vec![elsewhere, unknown],
        ),
        (
            "proc",
            with(&["proc", "deny", "curl", "--session"], &APP),
            "ok\n",
            "REMEMBER DENY",
            vec![elsewhere, other_app, unknown],
        ),
    ];
    let mut failed = Vec::new();
    for (plane, args, reply, command, outside) in rows {
        let fx = Project::new("net");
        fx.write_profile("claude-code", "cmd = \"x\"\nnetwork = \"ask\"\n");
        let here = fx.proj.path().canonicalize().unwrap();
        let there = fx.scratch().canonicalize().unwrap();
        let reply = [Reply::Bytes(reply.as_bytes())];
        let register = |pid, app: &str, project| {
            let runtime = format!("global-app:{app}");
            common::write_session_record(fx.data_home.path(), pid, &runtime, project);
        };
        let pid = std::process::id();
        register(pid, "claude-code", &here);
        let session = StandIn::serve_on(&fx, plane, pid, &reply);
        // Each under a live process of its own, which the registry asks for.
        let others: Vec<_> = outside
            .into_iter()
            .map(|which| {
                let sleep = std::process::Command::new("sleep").arg("120").spawn();
                let process = Reaped(sleep.expect("spawn sleep"));
                let pid = process.0.id();
                if which == elsewhere {
                    register(pid, "claude-code", &there);
                } else if which == other_app {
                    register(pid, "other", &here);
                }
                (which, StandIn::serve_on(&fx, plane, pid, &reply), process)
            })
            .collect();
        let out = fx.run(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {err}");
        let asked = session.asked();
        assert!(asked[0].starts_with(command), "{args:?}: {asked:?}");
        for (which, other, _process) in others {
            if !other.left_alone() {
                failed.push(format!("{args:?} reached the session of {which}"));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn net_pending_all_accepts_an_app_filter_and_lists_accept_it_too() {
    let fx = Project::new("net");

    // `-a <app> --all --session` is accepted. With no live session for that app it is a clean no-op
    // that names the app, so an empty result is not mistaken for "nothing parked anywhere".
    let out = fx.run(&[
        "net",
        "pending",
        "allow",
        "-a",
        "claude-code",
        "--all",
        "--session",
    ]);
    assert!(
        out.status.success(),
        "an app-scoped --all must be accepted:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("for app `claude-code`"),
        "the empty drain must name the app:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // `-a <app>` is accepted on the listing too. No session → the clean empty line, which names the
    // app (not "nothing anywhere"), exit 0.
    let out = fx.run(&["net", "pending", "-a", "claude-code"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("none for app `claude-code`"),
        "{:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    // A bare `--app` with no name is a usage error, and an unknown flag is rejected rather than
    // silently ignored.
    assert_eq!(fx.run(&["net", "pending", "--app"]).status.code(), Some(2));
    assert_eq!(
        fx.run(&["net", "pending", "--bogus"]).status.code(),
        Some(2)
    );
}

/// What `net pending` writes about the app it was scoped to is written out: the name is the one
/// typed after `--app`, so a line break in it would start a line of the report that reads as
/// sbx's own and an escape sequence would reach the terminal. One row per sentence that names it:
/// the listing, a drain, and the two scopes of a drain that would save.
#[test]
fn the_app_a_pending_report_names_is_written_out() {
    let fx = Project::new("net");
    let forged = "sbx: note: forged";
    let app = format!("x\n{forged}\u{1b}[31m");
    let failed: Vec<String> = [
        (vec!["net", "pending", "-a", &app], "none for app"),
        (
            vec!["net", "pending", "allow", "-a", &app, "--all", "--session"],
            "no pending requests for app",
        ),
        (
            vec![
                "net", "pending", "allow", "--all", "--save", "--local", "-a", &app,
            ],
            "in this project",
        ),
    ]
    .into_iter()
    .filter_map(|(args, phrase)| {
        let out = fx.run(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        (!stdout.contains(phrase)
            || !stdout.contains("x\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b'))
        .then(|| {
            format!(
                "{args:?}: exit {:?}\nstdout: {stdout:?}\nstderr: {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A bulk answer cannot be taken back, so a save that has nowhere to land is refused before it: a
/// global app is a profile file, and a name no file can carry has none. The refusal writes the name
/// out, a line break in it included, and nothing is said of a queue that was not asked.
#[test]
fn a_bulk_answer_whose_rules_no_profile_can_hold_is_refused_before_it_answers() {
    let fx = Project::new("net");
    let forged = "sbx: note: forged";
    let app = format!("x\n{forged}\u{1b}[31m");
    let failed: Vec<String> = ["allow", "deny"]
        .into_iter()
        .filter_map(|verdict| {
            let out = fx.run(&[
                "net", "pending", verdict, "--all", "--save", "--global", "-a", &app,
            ]);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            (out.status.success()
                || !stdout.is_empty()
                || !stderr.contains("cannot name one")
                || !stderr.contains("x\\x0asbx: note: forged\\x1b[31m")
                || stderr.lines().any(|l| l.starts_with(forged))
                || stderr.contains('\x1b'))
            .then(|| {
                format!(
                    "{verdict}: exit {:?}\nstdout: {stdout:?}\nstderr: {stderr:?}",
                    out.status.code()
                )
            })
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The app a `net logs` or `net rules` report is scoped to is written out, as `net pending` writes
/// it: the name is the one typed after `--app`, so a line break in it would start a line that
/// reads as sbx's own and an escape sequence would reach the terminal.
#[test]
fn the_app_a_net_view_names_is_written_out() {
    let fx = Project::new("net");
    let forged = "sbx: note: forged";
    let app = format!("x\n{forged}\u{1b}[31m");
    let failed: Vec<String> = [
        (vec!["net", "logs", "-a", &app], "nothing to show for app"),
        (
            vec!["net", "rules", "--source", "session", "-a", &app],
            "(app: ",
        ),
    ]
    .into_iter()
    .filter_map(|(args, phrase)| {
        let out = fx.run(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        (!stdout.contains(phrase)
            || !stdout.contains("x\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b'))
        .then(|| {
            format!(
                "{args:?}: exit {:?}\nstdout: {stdout:?}\nstderr: {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `test net` and `test proc` echo of their target is written out: a URL's path, a fragment,
/// a program and a caller are the operator's to spell, so a line break in one would start a line of
/// the verdict that reads as sbx's own and an escape sequence would reach the terminal. One row per
/// presenter that echoes it: a policy verdict, an IP-literal refusal, an address-guard refusal, the
/// note on a fragment, and the program and the caller of a proc verdict.
#[test]
fn the_target_a_policy_test_names_is_written_out() {
    let fx = Project::new("net");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"h.test\", \"http://169.254.169.254\"]\n\n\
         [proc]\nmode = \"enforce\"\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let forged = "sbx: note: forged";
    let odd = format!("x\n{forged}\u{1b}[31m");
    let failed: Vec<String> = [
        (
            vec!["net".to_string(), format!("https://h.test/{odd}")],
            "ALLOWED",
        ),
        (
            vec!["net".to_string(), format!("https://10.0.0.1/{odd}")],
            "IP-literal",
        ),
        (
            vec!["net".to_string(), format!("http://169.254.169.254/{odd}")],
            "connect",
        ),
        (
            vec!["net".to_string(), format!("https://h.test/{odd}#f")],
            "fragment",
        ),
        (vec!["proc".to_string(), odd.clone()], "ALLOWED"),
        (
            vec![
                "proc".to_string(),
                "ls".to_string(),
                "--caller".to_string(),
                odd.clone(),
            ],
            "called by:",
        ),
    ]
    .into_iter()
    .filter_map(|(args, phrase)| {
        let mut argv = vec!["test"];
        argv.extend(args.iter().map(String::as_str));
        let out = fx.run(&argv);
        let stdout = String::from_utf8_lossy(&out.stdout);
        (!stdout.contains(phrase)
            || !stdout.contains("x\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b'))
        .then(|| {
            format!(
                "{args:?}: exit {:?}\nstdout: {stdout:?}\nstderr: {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The app profile a global rule write names is written out: its path is under the config home,
/// which is the environment's to spell, so a line break in it would start a line of the success
/// message that reads as sbx's own and an escape sequence would reach the terminal. One row per
/// writer that reports into it: an egress rule added and removed, and an exec rule added.
#[test]
fn the_app_profile_a_global_rule_write_names_is_written_out() {
    let fx = Project::new("net");
    let forged = "sbx: note: forged";
    let home = fx.scratch().join(format!("o\n{forged}\u{1b}[31m"));
    std::fs::create_dir_all(&home).unwrap();
    let failed: Vec<String> = [
        ["net", "allow", "h.test", "-g", "-a", "demo"],
        ["net", "unallow", "h.test", "-g", "-a", "demo"],
        ["proc", "deny", "curl", "-g", "-a", "demo"],
    ]
    .into_iter()
    .filter_map(|args| {
        let out = fx
            .cmd(&args)
            .env("XDG_CONFIG_HOME", &home)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        (!out.status.success()
            || !stdout.contains("the app profile `demo`")
            || !stdout.contains("o\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\x1b'))
        .then(|| {
            format!(
                "{args:?}: exit {:?}\nstdout: {stdout:?}\nstderr: {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What `net groups export` and `net groups import` write on stdout names a path, written out: an
/// export's destination is the caller's to spell and an import lands under the config home, so a
/// line break in either would start a line that reads as sbx's own and an escape sequence would
/// reach the terminal. One row per sentence: a file exported, a directory exported, a group
/// imported.
#[test]
fn the_path_a_group_export_or_import_names_is_written_out() {
    let fx = Project::new("net");
    fx.write_group("mcp", &["{*} mcp.context7.com:443"]);
    let frag = fx.proj.path().join("mcp.toml");
    let out = fx.run_with_path(&["net", "groups", "export", "mcp", "--out"], &frag, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let forged = "sbx: note: forged";
    let odd = fx.scratch().join(format!("o\n{forged}\u{1b}[31m"));
    let mut to_file = fx.cmd(&["net", "groups", "export", "mcp", "--out"]);
    to_file.arg(odd.join("mcp.toml"));
    let mut to_dir = fx.cmd(&["net", "groups", "export", "mcp", "--out-dir"]);
    to_dir.arg(odd.join("out"));
    let mut import = fx.cmd(&["net", "groups", "import"]);
    import.arg(&frag).env("XDG_CONFIG_HOME", odd.join("config"));
    let failed: Vec<String> = [
        ("exported egress group `mcp` to", to_file),
        ("exported 1 egress group(s) to", to_dir),
        ("imported egress group `mcp` into", import),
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
        .then(|| {
            format!(
                "{phrase}: exit {:?}\nstdout: {stdout:?}\nstderr: {:?}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn net_stats_aggregates_a_projects_sessions_and_filters_by_app() {
    // Hand-author session stat files keyed by this project's canonical path (the header
    // `egress::start` writes), then prove `sbx net stats` sums them for the project, scopes to an
    // app, carries the counts in `--json`, and `--reset` clears only this project's files.
    let fx = Project::new("net");
    let egress = fx.data_home.path().join("sbx").join("egress");
    std::fs::create_dir_all(&egress).unwrap();
    let proj = fx.proj.path().canonicalize().unwrap();
    let proj = proj.display().to_string();

    // Two sessions of this project (one tagged `app=demo`), one of an unrelated project.
    std::fs::write(
        egress.join("stats-1"),
        format!("project={proj}\ncache.nixos.org\t10\t0\t0\nevil.test\t0\t3\t1\n"),
    )
    .unwrap();
    std::fs::write(
        egress.join("stats-2"),
        format!("project={proj}\napp=demo\ncache.nixos.org\t5\t0\t0\n"),
    )
    .unwrap();
    std::fs::write(
        egress.join("stats-3"),
        "project=/somewhere/else\nother.test\t99\t0\t0\n",
    )
    .unwrap();

    // Project-wide table: the two sessions sum, the other project is excluded.
    let out = fx.run(&["net", "stats"]);
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("ALLOW") && s.contains("DENY") && s.contains("BLOCKED"),
        "{s}"
    );
    let rows: Vec<Vec<&str>> = (s.lines())
        .map(|line| line.split_whitespace().collect())
        .collect();
    for row in [
        ["cache.nixos.org", "15", "0", "0"],
        ["evil.test", "0", "3", "1"],
    ] {
        assert!(rows.iter().any(|told| told == &row), "{row:?}: {s}");
    }
    assert!(
        !s.contains("other.test"),
        "another project's hosts must not appear:\n{s}"
    );

    // `--json` carries exact counts: cache.nixos.org allow = 10 + 5 = 15.
    let v = common::json_of(&fx.run_ok(&["net", "stats", "--json"]));
    let cache = v["stats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["host"] == "cache.nixos.org")
        .expect("cache.nixos.org row");
    assert_eq!(cache["allow"], 15);
    let evil = v["stats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["host"] == "evil.test")
        .expect("evil.test row");
    assert_eq!(evil["deny"], 3);
    assert_eq!(evil["blocked"], 1);
    // Nothing was folded and no tap answered: both keys say so as `null`, present rather than
    // absent, the shape the observability page documents for a reader of either.
    for key in ["overflow", "resolutions"] {
        assert!(
            v.get(key).is_some_and(serde_json::Value::is_null),
            "`{key}` is null when there is nothing to report: {v}"
        );
    }

    // Of the dates several sessions first let a host out at, the earliest holds, and a host let out
    // at a time nobody kept has none.
    assert_eq!(cache["first_allowed"], serde_json::Value::Null, "{v}");
    for (name, at) in [("stats-4", 1_767_225_600_u64), ("stats-5", 1_767_225_000)] {
        let body = format!("project={proj}\napp=dated\nnew.test\t1\t0\t0\nfirst=new.test\t{at}\n");
        std::fs::write(egress.join(name), body).unwrap();
    }
    let dated = common::json_of(&fx.run_ok(&["net", "stats", "--app", "dated", "--json"]));
    assert_eq!(
        dated["stats"][0]["first_allowed"], 1_767_225_000_u64,
        "{dated}"
    );

    // `--app demo`: only the tagged session (allow 5), the untagged session's evil.test is gone.
    let v = common::json_of(&fx.run_ok(&["net", "stats", "--app", "demo", "--json"]));
    let rows = v["stats"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "only the app session's host: {rows:?}");
    assert_eq!(rows[0]["host"], "cache.nixos.org");
    assert_eq!(rows[0]["allow"], 5);

    // `--reset` clears this project's four files; the unrelated project's file is untouched.
    let out = fx.run(&["net", "stats", "--reset"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("reset 4"),
        "{:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!egress.join("stats-1").exists() && !egress.join("stats-2").exists());
    assert!(
        egress.join("stats-3").exists(),
        "another project's file must survive --reset"
    );

    // A file that cannot be removed is named and the reset is a failure, never a success that
    // cleared nothing; one that cannot be read is named the same way, beside what the others count.
    let mode = |mode| {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&egress, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::fs::write(
        egress.join("stats-4"),
        format!("project={proj}\nkept.test\t1\t0\t0\n"),
    )
    .unwrap();
    mode(0o500);
    let out = fx.run(&["net", "stats", "--reset"]);
    mode(0o700);
    let (said, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(1), "{said}{err}");
    assert!(said.contains("reset 0"), "{said}");
    assert!(
        err.contains("stats-4") && err.contains("not reset"),
        "{err}"
    );
    std::fs::create_dir(egress.join("stats-5")).unwrap();
    for args in [&["net", "stats"][..], &["net", "stats", "--json"]] {
        let out = fx.run(args);
        let (said, err) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(1), "{args:?}: {said}{err}");
        assert!(said.contains("kept.test"), "{args:?}: {said}");
        assert!(err.contains("stats-5"), "{args:?}: {err}");
        assert!(!err.contains("stats-4"), "{args:?}: {err}");
    }
    std::fs::remove_dir(egress.join("stats-5")).unwrap();

    // The scope `--reset` names is written out: an app name carrying a newline stays on the one
    // line the report is.
    let out = fx.run(&["net", "stats", "--reset", "--app", "x\ny"]);
    assert!(out.status.success());
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(said.lines().count(), 1, "{said:?}");
    assert!(said.contains("for app x\\x0ay"), "{said:?}");
}

/// Two projects whose paths differ only in bytes that are not UTF-8 render to the same text, so a
/// key built on that rendering hands one project the other's counters, and its `--reset` the
/// other's files. A project whose path is not text has no key: `sbx net stats` standing in it
/// reads none of a neighbour's files, removes none, and says why it has nothing.
#[test]
fn net_stats_in_a_project_whose_path_is_not_text_reads_and_resets_no_other_projects_file() {
    use std::os::unix::ffi::OsStrExt as _;
    let fx = Project::new("net");
    let egress = fx.data_home.path().join("sbx").join("egress");
    std::fs::create_dir_all(&egress).unwrap();
    let here = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xff"));
    let there = fx.proj.path().join(std::ffi::OsStr::from_bytes(b"p\xfe"));
    std::fs::create_dir(&here).unwrap();
    std::fs::create_dir(&there).unwrap();
    // The file a launch in the neighbour wrote when the key was the path's rendering.
    let rendered = there.canonicalize().unwrap().display().to_string();
    let neighbours = egress.join("stats-1");
    std::fs::write(
        &neighbours,
        format!("project={rendered}\nneighbour.test\t7\t0\t0\n"),
    )
    .unwrap();

    let failed: Vec<String> = [&["net", "stats"][..], &["net", "stats", "--json"]]
        .into_iter()
        .filter_map(|args| {
            let out = fx.run_in(&here, args);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let told = out.status.code() == Some(1) && stderr.contains("not UTF-8");
            (stdout.contains("neighbour.test") || !told)
                .then(|| format!("{args:?}: {}, {stdout:?}, {stderr:?}", out.status))
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));

    let out = fx.run_in(&here, &["net", "stats", "--reset"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1) && err.contains("not UTF-8"),
        "`--reset` says why it has nothing to reset: {err}"
    );
    assert!(
        neighbours.exists(),
        "`--reset` removed another project's file: {err}"
    );
}

#[test]
fn net_pending_all_drains_a_live_session_through_the_socket() {
    // The headline non-empty drain, proven end to end through the real binary — no cage needed,
    // since the control plane is just a bound Unix socket + a server thread (the same seam the
    // in-process round-trip test stands up). The unit tests cover only with synthetic data the path
    // this one drives: the CLI's glob → drain → per-session render orchestration.
    let fx = Project::new("net");
    // The control socket lives at <data>/egress/control-<pid>.sock, and <data> is $XDG_DATA_HOME/sbx
    // (the dir `fx.run` redirects). Binding it at the right place is itself the proof the path wiring
    // is correct — a wrong path yields an empty drain ("no pending requests") and the assert fails.
    let pid = 33333u32; // not in the session registry → the `(unregistered)` header path
    // A one-shot fake session: one connection, which must be the bulk drain, answered with two hosts.
    let session = StandIn::serve(
        &fx,
        pid,
        &["answered host=a.test\nanswered host=b.test\nok\n"],
    );

    let out = fx.run(&["net", "pending", "allow", "--all"]);
    let asked = session.asked();
    assert!(
        asked == ["ALLOW *"],
        "the CLI must send a bulk drain, got: {asked:?}"
    );
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The total over every session, both answered hosts, and the per-session breakdown (so the
    // cross-agent reach is visible, not a silent count).
    assert!(
        stdout.contains("allowed 2 parked request(s)"),
        "the drain total must be reported:\n{stdout}"
    );
    assert!(
        stdout.contains("a.test") && stdout.contains("b.test"),
        "every answered host must be listed:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!("session {pid}")),
        "the answering session must be named:\n{stdout}"
    );
}

#[test]
fn net_pending_all_app_scoped_drains_a_registered_app_session() {
    // The app-scoped live drain, with a session to answer (the app-filter test above covers only
    // the empty case). Register THIS process as a `global-app:claude-code` session, bind its
    // control socket, then drive `-a claude-code --all --session` and assert it actually answers.
    let fx = Project::new("net");
    let pid = std::process::id();
    // The crux: an APP session (`global-app:claude-code`), so `session.app() == Some("claude-code")`.
    common::write_session_record(
        fx.data_home.path(),
        pid,
        "global-app:claude-code",
        &fx.proj.path().canonicalize().unwrap(),
    );

    let session = StandIn::serve(&fx, pid, &["answered host=claude.ai\nok\n"]);

    let out = fx.run_ok(&[
        "net",
        "pending",
        "allow",
        "-a",
        "claude-code",
        "--all",
        "--session",
    ]);
    let asked = session.asked();
    assert!(
        asked == ["ALLOW * session"],
        "expected a bulk drain, got {asked:?}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("claude.ai") && !stdout.contains("no pending requests"),
        "the app-scoped drain must answer the parked host, got:\n{stdout}"
    );
}

#[test]
fn net_pending_all_names_an_older_session_instead_of_claiming_empty() {
    // A control server speaking the OLD protocol (one predating `--all`) replies `err bad-request`
    // to a bulk drain. The CLI must NOT swallow it as "no pending requests" (which would mislead) —
    // it names the older session and points at the only real fix, relaunching the agent.
    let fx = Project::new("net");
    // An old server does not understand `ALLOW *`.
    let session = StandIn::serve(&fx, 44444, &["err bad-request\n"]);
    let out = fx.run_ok(&["net", "pending", "allow", "--all"]);
    session.asked();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("no pending requests")
            && stdout.contains("44444")
            && stdout.contains("older sbx")
            && stdout.contains("relaunch the agent"),
        "the drain must surface the older session, not claim emptiness:\n{stdout}"
    );
}

#[test]
fn net_pending_all_save_names_an_older_session_and_saves_nothing() {
    // The `--save` drain site must surface an older session too — and, since nothing was answered,
    // persist nothing (no false "saved a rule" against a session it could not actually drain).
    let fx = Project::new("net");
    let session = StandIn::serve(&fx, 45454, &["err bad-request\n"]);
    // `--global` avoids the project filter so the unsupported session is reached.
    let out = fx.run_ok(&["net", "pending", "allow", "--all", "--save", "--global"]);
    session.asked();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("older sbx") && stdout.contains("relaunch the agent"),
        "the --save drain must name the older session:\n{stdout}"
    );
    assert!(
        !stdout.contains("saved"),
        "nothing was answered, so nothing must be reported saved:\n{stdout}"
    );
    // The global config must not have been written (no rule to persist).
    assert!(
        !fx.config_home.path().join("sbx").join("sbx.toml").exists(),
        "an unsupported-only drain must not write any config"
    );
}

#[test]
fn net_pending_by_id_accepts_an_app_scope_and_rejects_a_mismatch() {
    // `-a <app>` on the by-id path is a session scope (the natural carry-over from
    // `sbx net pending -a <app>`), honored without `--save`: it answers the id when the registry
    // confirms that session is that app, and refuses when the id belongs to a *different* app.
    let fx = Project::new("net");
    let pid = std::process::id();
    common::write_session_record(
        fx.data_home.path(),
        pid,
        "global-app:claude-code",
        &fx.proj.path().canonicalize().unwrap(),
    );

    // Only the matching-app case reaches the socket (the mismatch is refused before any answer).
    let session = StandIn::serve(&fx, pid, &["ok host=claude.ai count=1\n"]);

    // Matching app → answered.
    let ok = fx.run(&[
        "net",
        "pending",
        "allow",
        "-a",
        "claude-code",
        &format!("{pid}.1"),
        "--session",
    ]);
    let asked = session.asked();
    assert!(
        asked == ["ALLOW 1 session"],
        "expected the answer to request 1, got {asked:?}"
    );
    assert!(
        ok.status.success() && String::from_utf8_lossy(&ok.stdout).contains("claude.ai"),
        "an app-scoped by-id answer must work:\nout={}\nerr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    // A different app → refused before contacting the session, naming the actual app.
    let bad = fx.run(&[
        "net",
        "pending",
        "allow",
        "-a",
        "some-other-app",
        &format!("{pid}.1"),
    ]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("is a session of app `claude-code`"),
        "the mismatch must name the actual app:\n{}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn net_pending_list_collapses_identical_retries_in_text_and_json() {
    // A tool that retries one request re-parks it many times; the listing must show one line per
    // request (with a count), not one per connection — proven through the real binary against a
    // fake control socket that replies with duplicate LIST rows. The same grouping holds in `--json`
    // (so a consumer is not handed individually-addressable seqs that `allow` no longer answers one
    // at a time).
    let fx = Project::new("net");
    // Two LISTs are served (one per `sbx net pending` invocation below): four parked rows each — two
    // identical retries of one request (seqs 1 and 4), another verb on that URL (seq 3), and a
    // different destination that names no verb (seq 2). The session is not registered → the
    // `(unregistered)` header path; irrelevant to grouping.
    let rows = "pending seq=1 port=443 waiting=80 host=dl.test method=GET path=/latest\n\
                pending seq=4 port=443 waiting=20 host=dl.test method=GET path=/latest\n\
                pending seq=3 port=443 waiting=30 host=dl.test method=DELETE path=/latest\n\
                pending seq=2 port=443 waiting=50 host=logs.test path=/api\n\
                ok\n";
    let session = StandIn::serve(&fx, 44444, &[rows, rows]);

    // Text: the two dl.test retries collapse to one `×2` line at the lowest seq (44444.1) with the
    // largest wait (80s); the different destination keeps its own line; the higher seq is gone.
    let text = fx.run_ok(&["net", "pending"]);
    let t = String::from_utf8_lossy(&text.stdout);
    assert!(
        t.contains("44444.1  GET dl.test:443/latest  (×2, waiting 80s)"),
        "identical retries must collapse to one ×2 line:\n{t}"
    );
    assert!(
        !t.contains("44444.4"),
        "the retry must not be a line of its own:\n{t}"
    );
    assert!(
        t.contains("44444.3  DELETE dl.test:443/latest  (waiting 30s)"),
        "another verb on that URL is a decision of its own:\n{t}"
    );
    assert!(t.contains("44444.2  logs.test:443/api"), "{t}");

    // JSON: grouped the same way — one object per destination, dl.test carrying count=2.
    let json = fx.run_ok(&["net", "pending", "--json"]);
    let asked = session.asked();
    assert!(
        asked.iter().all(|cmd| cmd.starts_with("LIST")),
        "expected two LISTs, got {asked:?}"
    );
    let v = common::json_of(&json);
    let arr = v["pending"].as_array().unwrap();
    assert_eq!(arr.len(), 3, "three requests, not four connections: {v}");
    let of = |id: &str| arr.iter().find(|r| r["id"] == id).unwrap();
    let dl = of("44444.1");
    assert_eq!(dl["host"], "dl.test", "{v}");
    assert_eq!(dl["method"], "GET", "{v}");
    assert_eq!(of("44444.3")["method"], "DELETE", "{v}");
    assert!(of("44444.2")["method"].is_null(), "{v}");
    assert_eq!(dl["count"], 2, "{v}");
    assert_eq!(dl["waiting_secs"], 80, "{v}");
}

// ── `sbx test net` enrichments: app targeting, launch fidelity, scheme-optional ─────────────────

#[test]
fn a_test_verb_answers_under_the_one_shot_override_a_launch_would_carry() {
    // `sbx test net` exists to predict a launch, and a launch honors the ambient `SBX_*` override.
    // A verb that reported the project's posture while the shell carried an override answered a
    // question nobody asked: the operator tests, reads DENIED, launches, and reaches the host.
    let fx = Project::new("net");
    fx.write_global("[network]\nmode = \"deny\"\n");

    let base = fx.run_ok(&["test", "net", "https://example.test/x"]);
    let b = String::from_utf8_lossy(&base.stdout);
    assert!(
        b.contains("DENIED"),
        "the project posture denies, with nothing in the environment:\n{b}"
    );

    let under = common::output_ok(
        fx.cmd(&["test", "net", "https://example.test/x"])
            .env("SBX_NET", "allow"),
    );
    let u = String::from_utf8_lossy(&under.stdout);
    assert!(
        u.contains("ALLOWED"),
        "the same URL under the override a launch would carry must report what that launch \
         serves:\n{u}"
    );
}

#[test]
fn a_deny_rule_a_one_shot_override_with_rules_of_its_own_drops_is_named() {
    // A one-shot value that brings rules of its own replaces the configuration's, `deny` included,
    // so the host that `deny` closed is reachable for the launch. `test net` predicts the launch,
    // so it names the rule the override leaves behind; a value that restates it names nothing.
    let fx = Project::new("net");
    fx.write_global(
        "[network]\nmode = \"deny\"\nallow = [\"*.example.test\"]\n\
         deny = [\"tracker.example.test\"]\n",
    );
    let under = |value: &str| {
        let out = common::output_ok(
            fx.cmd(&["test", "net", "https://tracker.example.test/x"])
                .env("SBX_NET", value),
        );
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let (out, err) = under("deny=ads.example.test");
    assert!(
        out.contains("ALLOWED"),
        "the override's own denylist does not carry the configuration's:\n{out}"
    );
    assert!(
        err.contains("override: this `network` posture replaces the one below it")
            && err.contains("do not apply to this launch: `https://tracker.example.test`")
            && err.contains("restate them through `--config`"),
        "the rule left behind is named, with the way to keep it:\n{err}"
    );

    let (out, err) = under("deny=ads.example.test,tracker.example.test");
    assert!(
        out.contains("DENIED"),
        "a restated rule still closes its host:\n{out}"
    );
    assert!(
        !err.contains("do not apply to this launch"),
        "a rule the override restates is not named:\n{err}"
    );
}

#[test]
fn the_override_reaches_every_test_verb_and_not_only_the_one_that_wanted_it() {
    // The three verbs resolve their configuration through one function, so the override cannot
    // reach `test net` and miss the others. `test fs` is the witness: its mask arrives by a whole
    // schema blob rather than a typed flag, which is the other shape an override takes.
    let fx = Project::new("net");
    std::fs::write(fx.proj.path().join("secret.txt"), b"").expect("stage the file the mask names");

    let base = fx.run_ok(&["test", "fs", "./secret.txt"]);
    let b = String::from_utf8_lossy(&base.stdout);
    assert!(
        b.contains("OPEN"),
        "nothing closes the file with an empty project:\n{b}"
    );

    let under = common::output_ok(
        fx.cmd(&["test", "fs", "./secret.txt"])
            .env("SBX_CONFIG", "[fs]\ndeny = [\"secret.txt\"]\n"),
    );
    let u = String::from_utf8_lossy(&under.stdout);
    assert!(
        u.contains("DENIED") && u.contains("secret.txt"),
        "the blob's mask must reach `test fs` the way it reaches a launch:\n{u}"
    );
}

/// What a launch says of the ambient override, each `test` verb says too: a key of it sbx does not
/// know, a table an override does not carry, and a security field read from the environment. The
/// verdict is the launch's, and without the notice the part that went unread is taken for applied.
#[test]
fn every_test_verb_says_what_a_launch_says_of_the_ambient_override() {
    let fx = Project::new("net");
    for (args, blob, said) in [
        (
            &["test", "net", "https://a.test"][..],
            "bindz = []\n",
            "`bindz`",
        ),
        (
            &["test", "fs", "./x"],
            "[mise]\nengine = \"x\"\n",
            "`[mise]`",
        ),
        (
            &["test", "proc", "sh"],
            "network = \"deny\"\n",
            "security field `network`",
        ),
    ] {
        for (blob, times) in [(Some(blob), 1), (None, 0)] {
            let mut cmd = fx.cmd(args);
            if let Some(blob) = blob {
                cmd.env("SBX_CONFIG", blob);
            }
            let out = common::output_ok(&mut cmd);
            let err = String::from_utf8_lossy(&out.stderr);
            let named = err.lines().filter(|l| l.contains(said)).count();
            assert_eq!(named, times, "{args:?} {blob:?}: {err}");
        }
    }
}

#[test]
fn test_net_targets_an_app_effective_policy() {
    let fx = Project::new("net");
    // A global config (trusted by location, so no `sbx trust` needed): a baseline allowlist that
    // does NOT list the app's host. The app itself lives as an imported profile `apps/demo.toml`
    // (a global app is a profile file, never an inline `[app.demo]` in `sbx.toml`), whose own
    // overlay allows the host and injects a key.
    fx.write_global("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    fx.write_profile(
        "demo",
        "cmd = \"true\"\n\
         \n\
         [network]\n\
         mode = \"deny\"\n\
         allow = [\"api.demo.test\"]\n\
         \n\
         [secret.\"api.demo.test\"]\n\
         from = \"env://DEMO_API_KEY\"\n\
         header = \"x-api-key\"\n\
         type = \"raw\"\n",
    );

    // Baseline: the app's host is not in the baseline allowlist → DENIED.
    let base = fx.run(&["test", "net", "https://api.demo.test/v1"]);
    assert!(base.status.success());
    let b = String::from_utf8_lossy(&base.stdout);
    assert!(
        b.contains("DENIED"),
        "baseline must deny the app host:\n{b}"
    );

    // Same host under the app: ALLOWED by the app's own rule, with the injection noted by header
    // and source (never the value).
    let app = fx
        .cmd(&["test", "net", "--app", "demo", "https://api.demo.test/v1"])
        .env("DEMO_API_KEY", "the-value-of-the-key")
        .output()
        .expect("spawn sbx");
    assert!(app.status.success());
    let a = String::from_utf8_lossy(&app.stdout);
    assert!(
        a.contains("network (app demo):"),
        "the header must name the app scope:\n{a}"
    );
    assert!(
        a.contains("ALLOWED") && a.contains("api.demo.test"),
        "the app's own allow rule must pass:\n{a}"
    );
    assert!(
        a.contains("a credential would be injected")
            && a.contains("x-api-key")
            && a.contains("env DEMO_API_KEY"),
        "the injection note must name the header and source, never the value:\n{a}"
    );
    assert!(
        !a.contains("the-value-of-the-key"),
        "the value may not appear:\n{a}"
    );

    // A bare host (no scheme) is completed to https and decides the same way.
    let bare = fx.run(&["test", "net", "--app", "demo", "api.demo.test"]);
    assert!(bare.status.success());
    let r = String::from_utf8_lossy(&bare.stdout);
    assert!(
        r.contains("ALLOWED") && r.contains("https://api.demo.test"),
        "a bare host must be completed to https and allowed:\n{r}"
    );

    // An unknown app is a pointed, exit-2 error that lists what exists.
    let bad = fx.run(&["test", "net", "--app", "nope", "https://api.demo.test/v1"]);
    assert_eq!(bad.status.code(), Some(2));
    let e = String::from_utf8_lossy(&bad.stderr);
    assert!(
        e.contains("no app named") && e.contains("demo"),
        "the error must name the missing app and list the declared one:\n{e}"
    );
}

#[test]
fn net_rules_targets_an_app_effective_policy() {
    let fx = Project::new("net");
    // A global config (trusted by location): a baseline allowlist listing one host. The app lives
    // as an imported profile `apps/demo.toml` (a global app is a profile file), whose OWN network
    // overlay lists a different host and a path-scoped deny. `--app` must list the app's effective
    // rules (its overlay replaces the baseline posture), not the baseline's.
    fx.write_global("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    fx.write_profile(
        "demo",
        "cmd = \"true\"\n\
         \n\
         [network]\n\
         mode = \"deny\"\n\
         allow = [\"api.demo.test\"]\n\
         deny = [\"api.demo.test/secret\"]\n",
    );

    // Bare `net rules`: the baseline only — github.com, and NOT the app's host. This is the teeth:
    // it proves the `--app` listing below took the overlay, not coincidentally echoed the baseline.
    let base = fx.run(&["net", "rules"]);
    assert!(base.status.success());
    let b = String::from_utf8_lossy(&base.stdout);
    assert!(
        b.contains("allow https://github.com  (config)") && !b.contains("api.demo.test"),
        "the baseline listing must be the baseline, not the app:\n{b}"
    );

    // `--app demo`: the app's effective policy. The header names the scope; its own allow/deny
    // appear; the baseline's github.com is GONE (the app's network replaces it); the built-in
    // built-in set is still unioned (app-invariant).
    let app = fx.run(&["net", "rules", "--app", "demo"]);
    assert!(app.status.success());
    let a = String::from_utf8_lossy(&app.stdout);
    assert!(
        a.contains("network (app demo): deny"),
        "the header must name the app scope:\n{a}"
    );
    // the app's unscoped allow host is read-by-default ({GET,HEAD}); the deny is left broad.
    assert!(
        a.contains("allow {GET,HEAD} https://api.demo.test  (config)"),
        "{a}"
    );
    assert!(
        a.contains("deny  https://api.demo.test/secret  (config)"),
        "{a}"
    );
    assert!(
        !a.contains("github.com  (config)"),
        "the app's network overlay replaces the baseline's, so github.com must be gone:\n{a}"
    );
    assert!(
        a.contains("allow {GET,HEAD} https://cache.nixos.org  (builtin)"),
        "the built-in self-equip set is app-invariant and still listed:\n{a}"
    );

    // `--source config` + `--app`: the app's config rules only, no built-in set.
    let cfg = fx.run_ok(&["net", "rules", "--app", "demo", "--source", "config"]);
    let c = String::from_utf8_lossy(&cfg.stdout);
    assert!(
        c.contains("api.demo.test") && !c.contains("(builtin)"),
        "--source config must filter to the app's own rules:\n{c}"
    );

    // `--json` + `--app`: the effective rules as JSON (the {mode, rules} contract is unchanged).
    let v = common::json_of(&fx.run_ok(&["net", "rules", "--app", "demo", "--json"]));
    assert_eq!(v["mode"], "deny");
    assert!(
        v["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rule"] == "{GET,HEAD} https://api.demo.test"),
        "the app's rule must be in the JSON (read-by-default):\n{v}"
    );

    // An unknown app is a pointed, exit-2 error listing what exists.
    let bad = fx.run(&["net", "rules", "--app", "nope"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("no app named"),
        "an unknown app must error"
    );

    // `--app` combines with `--source session`: it filters the live query to that app's session(s)
    // (not a config overlay). With no running sessions it is a clean, empty, app-scoped listing.
    let scoped = fx.run(&["net", "rules", "--app", "demo", "--source", "session"]);
    assert!(scoped.status.success(), "--app + --source session is valid");
    assert!(
        String::from_utf8_lossy(&scoped.stdout).contains("app: demo"),
        "the session listing must name the app scope: {}",
        String::from_utf8_lossy(&scoped.stdout)
    );
}

#[test]
fn test_net_reflects_the_built_in_set_both_directions() {
    let fx = Project::new("net");
    // A trusted project allowlist that lists one host which is ALSO a built-in self-equip host.
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // A built-in host the user did NOT list: allowed only by the built-in union, and tagged so.
    let cache = fx.run(&["test", "net", "https://cache.nixos.org/nix-cache-info"]);
    assert!(cache.status.success());
    let c = String::from_utf8_lossy(&cache.stdout);
    assert!(
        c.contains("ALLOWED") && c.contains("(built-in)"),
        "a cache host must pass via the built-in set and be tagged:\n{c}"
    );

    // A host the user explicitly listed: allowed by the user's own rule — no built-in tag, even
    // though github.com is also in the built-in set (the user rule is what decides).
    let user = fx.run(&["test", "net", "https://github.com/x"]);
    assert!(user.status.success());
    let u = String::from_utf8_lossy(&user.stdout);
    assert!(
        u.contains("ALLOWED") && !u.contains("(built-in)"),
        "a user-listed host must not be tagged built-in:\n{u}"
    );
}

#[test]
fn test_net_method_scopes_a_rule_to_its_verbs() {
    let fx = Project::new("net");
    // a GET/HEAD-only allow for the host
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"{GET,HEAD} api.test:443\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // the prefix is shown in the rule listing, with the implicit scheme (443 is the default → bare)
    let rules = fx.run_ok(&["net", "rules", "--source", "config"]);
    assert!(
        String::from_utf8_lossy(&rules.stdout).contains("{GET,HEAD} https://api.test"),
        "the method prefix and scheme must be listed"
    );

    // GET (and the default verb) reach; POST does not
    let get = fx.run_ok(&["test", "net", "--method", "GET", "https://api.test/x"]);
    assert!(
        String::from_utf8_lossy(&get.stdout).contains("ALLOWED"),
        "GET must be allowed by a GET/HEAD rule"
    );
    let dflt = fx.run_ok(&["test", "net", "https://api.test/x"]);
    assert!(
        String::from_utf8_lossy(&dflt.stdout).contains("ALLOWED"),
        "the default verb (GET) must be allowed"
    );
    let post = fx.run_ok(&["test", "net", "-X", "POST", "https://api.test/x"]);
    assert!(
        String::from_utf8_lossy(&post.stdout).contains("DENIED"),
        "POST must be denied by a GET/HEAD-only rule"
    );
}

#[test]
fn test_net_reports_a_tcp_rule_as_a_raw_splice() {
    let fx = Project::new("net");
    // a tcp:// (raw L4) allow for a specific host:port
    fx.write_project("[network]\nmode = \"deny\"\nallow = [\"tcp://ssh.example.com:22\"]\n");
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // the rule listing shows the `tcp://` scheme, so the layer (the proto) is visible
    let rules = fx.run_ok(&["net", "rules", "--source", "config"]);
    assert!(
        String::from_utf8_lossy(&rules.stdout).contains("tcp://ssh.example.com:22"),
        "the tcp:// scheme must be shown in the rule listing:\n{}",
        String::from_utf8_lossy(&rules.stdout)
    );

    // the exact host:port is SPLICED (raw L4)
    let hit = fx.run_ok(&["test", "net", "tcp://ssh.example.com:22"]);
    let h = String::from_utf8_lossy(&hit.stdout);
    assert!(
        h.contains("\nSPLICED"),
        "the tcp:// rule must splice its host:port:\n{h}"
    );

    // a different port on the same host is NOT spliced (it would take the inspected L7 path)
    let other_port = fx.run_ok(&["test", "net", "tcp://ssh.example.com:2222"]);
    assert!(
        String::from_utf8_lossy(&other_port.stdout).contains("NOT SPLICED"),
        "a port the tcp:// rule does not cover must not splice"
    );

    // a different host is not spliced
    let other_host = fx.run_ok(&["test", "net", "tcp://other.example.com:22"]);
    assert!(
        String::from_utf8_lossy(&other_host.stdout).contains("NOT SPLICED"),
        "an unlisted host must not splice"
    );
}

#[test]
fn test_net_reports_a_deny_suppressed_splice() {
    // deny wins even over a `tcp://` allow: a host-level deny suppresses the raw splice, and the
    // tester says *why* (a covered host that does not splice must not read as "no rule covers it").
    let fx = Project::new("net");
    fx.write_project(
        "[network]\nmode = \"deny\"\n\
         allow = [\"tcp://evil.com:443\"]\ndeny = [\"re:^https://evil\\\\.com\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    let out = fx.run_ok(&["test", "net", "tcp://evil.com:443"]);
    let o = String::from_utf8_lossy(&out.stdout);
    assert!(
        o.contains("NOT SPLICED") && o.contains("deny rule suppressed"),
        "a deny must suppress the splice and the tester must explain it:\n{o}"
    );
    // What the connection meets instead: here the same deny, which another plane's would not be.
    assert!(
        o.contains("  over HTTPS, a GET: DENIED   https://evil.com/\n"),
        "{o}"
    );
    let spliced = "[network]\nmode = \"allow\"\nallow = [\"tcp://evil.com:443\"]\n\
                   deny = [\"tcp://evil.com:443\"]\n";
    fx.write_project(spliced);
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
    let out = fx.run_ok(&["test", "net", "tcp://evil.com:443"]);
    let o = String::from_utf8_lossy(&out.stdout);
    assert!(
        o.contains("  over HTTPS, a GET: ALLOWED  https://evil.com/\n"),
        "{o}"
    );
}

#[test]
fn an_app_is_read_by_default_while_the_baseline_shell_stays_open() {
    // The Mode-A vs Mode-B contrast: a trusted baseline allowlist is all-verbs for `sbx run`/`sbx
    // shell` (Mode A), but an app (Mode B) that inherits that same allowlist is read-by-default
    // ({GET,HEAD}) — so a POST the bare `sbx test net` allows is denied under `--app`.
    let fx = Project::new("net");
    fx.write_project(
        "[network]\nmode = \"deny\"\nallow = [\"shared.test\"]\n\
         [app.agent]\ncmd = \"true\"\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // Baseline (no --app): all verbs — a POST is allowed.
    let base_post = fx.run_ok(&["test", "net", "-X", "POST", "https://shared.test/x"]);
    assert!(
        String::from_utf8_lossy(&base_post.stdout).contains("ALLOWED"),
        "the baseline shell is all-verbs (Mode A open):\n{}",
        String::from_utf8_lossy(&base_post.stdout)
    );

    // The app inherits the same allowlist but is read-by-default: GET passes, POST is denied.
    let app_get = fx.run_ok(&[
        "test",
        "net",
        "--app",
        "agent",
        "-X",
        "GET",
        "https://shared.test/x",
    ]);
    assert!(
        String::from_utf8_lossy(&app_get.stdout).contains("ALLOWED"),
        "GET under the app passes"
    );
    let app_post = fx.run_ok(&[
        "test",
        "net",
        "--app",
        "agent",
        "-X",
        "POST",
        "https://shared.test/x",
    ]);
    assert!(
        String::from_utf8_lossy(&app_post.stdout).contains("DENIED"),
        "POST under the app is denied — the agent is read-by-default:\n{}",
        String::from_utf8_lossy(&app_post.stdout)
    );
}

#[test]
fn an_app_declares_a_write_host_with_a_star_prefix() {
    // An app's own allowlist: an unscoped host inherits the {GET,HEAD} default; a `{*}` host opts
    // back out to every verb (the way a profile declares its API/write hosts).
    let fx = Project::new("net");
    fx.write_project(
        "[app.agent]\ncmd = \"true\"\n\
         [app.agent.network]\nmode = \"deny\"\nallow = [\"read.test\", \"{*} write.test\"]\n",
    );
    assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());

    // `net rules --app` shows the unscoped host narrowed and the {*} host kept.
    let rules = fx.run_ok(&["net", "rules", "--app", "agent"]);
    let r = String::from_utf8_lossy(&rules.stdout);
    assert!(
        r.contains("allow {GET,HEAD} https://read.test"),
        "an unscoped host is read-by-default:\n{r}"
    );
    assert!(
        r.contains("allow {*} https://write.test"),
        "a {{*}} host keeps every verb:\n{r}"
    );

    // The verdicts follow: POST denied on the read host, allowed on the write host.
    let read_post = fx.run_ok(&[
        "test",
        "net",
        "--app",
        "agent",
        "-X",
        "POST",
        "https://read.test/x",
    ]);
    assert!(
        String::from_utf8_lossy(&read_post.stdout).contains("DENIED"),
        "POST to the read-by-default host is denied"
    );
    let write_post = fx.run_ok(&[
        "test",
        "net",
        "--app",
        "agent",
        "-X",
        "POST",
        "https://write.test/x",
    ]);
    assert!(
        String::from_utf8_lossy(&write_post.stdout).contains("ALLOWED"),
        "POST to the {{*}} write host is allowed"
    );
}

// `--session` loads a rule into a running session's live overlay instead of a config file. These
// exercise the host-side argument handling and the no-session path (no live cage needed); the
// overlay decision itself is proven by the proxy/control unit tests. All fail-closed cases stay
// exit 2 with a pointed message; a load that reaches no session applied nothing and exits 1, with a
// hint to persist the rule.
#[test]
fn net_allow_session_validates_flags_and_reports_when_no_session_is_reachable() {
    let fx = Project::new("net");

    // A config-scope flag has no meaning with `--session` (it writes no file) → refused, pointing at
    // the session-scope flags.
    let out = fx.run(&["net", "allow", "github.com", "--session", "--global"]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--session") && err.contains("--local/--global/-c do not apply"),
        "a config scope with --session must be refused: {err}"
    );

    // A `@group` is a config-load concept; the live overlay has no group vocabulary → refused.
    let out = fx.run(&["net", "allow", "@ci", "--session"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot load a @group"),
        "a @group with --session must be refused"
    );

    // `--all` widens the session scope, so it is meaningless for a config write → refused.
    let out = fx.run(&["net", "allow", "github.com", "--all"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("only applies with --session"),
        "--all without --session must be refused"
    );

    // With no live session in scope, a `--session` load applied nothing: it exits 1, says so for the
    // scope and points at the persistent alternative, and it must NOT write the config.
    let out = fx.run(&["net", "allow", "github.com", "--session"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a load that reached no session is not a success: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no reachable session with egress filtering for this project")
            && stderr.contains("sbx net allow github.com"),
        "the no-session load must explain and point at the config write, on stderr: {stderr}"
    );
    assert!(
        out.stdout.is_empty(),
        "a load that applied nothing has nothing to answer on stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !fx.proj.path().join(".sbx.toml").exists(),
        "a --session load must not write the project config"
    );
}

/// A follow whose output cannot be written ends there and exits 1, as any verb's does, whether the
/// opening listing or a poll meets the failure first; a reader gone from a pipe ends it at 0.
#[test]
fn a_follow_whose_output_cannot_be_written_says_so() {
    use std::time::{Duration, Instant};
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let event = "head=1\namended=0\nevent seq=1 at=1700000000000 port=443 verdict=allow \
                 proto=https reason=allowed method=GET host=api.test path=/\nok\n";
    let nothing = "head=0\namended=0\nok\n";
    let mut failed = Vec::new();
    for (met_at, replies) in [
        ("the opening listing", &[event][..]),
        ("a poll", &[nothing, event]),
    ] {
        for (onto, code, told) in [("a full disk", 1, 1), ("a closed pipe", 0, 0)] {
            let stdout = match code {
                0 => common::procs::closed_pipe(),
                _ => std::process::Stdio::from(full.try_clone().expect("reopen /dev/full")),
            };
            let fx = Project::new("net");
            let session = StandIn::serve(&fx, 46_021, replies);
            let said = fx.data_home.path().join("stderr");
            let mut follow = Reaped(
                fx.cmd(&["net", "logs", "--follow", "--json", "-i", "1"])
                    .stdin(std::process::Stdio::null())
                    .stdout(stdout)
                    .stderr(std::fs::File::create(&said).expect("the stderr file"))
                    .spawn()
                    .expect("spawn sbx net logs --follow"),
            );
            let mut status = None;
            common::procs::wait_until(Instant::now() + Duration::from_secs(20), || {
                status = follow.0.try_wait().expect("wait for sbx");
                status.is_some()
            });
            let stderr = std::fs::read_to_string(&said).expect("read stderr");
            let says = stderr.matches("cannot write to standard output").count();
            if status.and_then(|s| s.code()) != Some(code) || says != told {
                failed.push(format!(
                    "{met_at} onto {onto}: {status:?}, said {says} time(s), want exit {code} said \
                     {told}:\n{stderr}"
                ));
                continue;
            }
            session.asked();
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// `--with-headers` and `--with-body` ask a session for the traffic it captured on every read: the
/// listing, the one a follow opens with, and each poll of that follow. What comes back is shown under
/// the exchange it was captured for and under no other. Without either flag no read asks for it.
///
/// The second and the fourth of the four exchanges have a captured body, each its own.
#[test]
fn captured_traffic_is_asked_for_on_every_read_and_shown_under_its_exchange() {
    use std::time::{Duration, Instant};
    const SECOND: (&str, &str) = ("captured-second", "Y2FwdHVyZWQtc2Vjb25k");
    const FOURTH: (&str, &str) = ("captured-fourth", "Y2FwdHVyZWQtZm91cnRo");
    let event = |seq: u32, captured: Option<(&str, &str)>| {
        let event = format!(
            "event seq={seq} at=1700000000000 port=443 verdict=allow proto=https reason=allowed \
             status=200 method=GET host=api.test path=/exchange-{seq}\n"
        );
        let body =
            captured.map(|(_, b64)| format!("cap seq={seq} part=res-body trunc=0 b64={b64}\n"));
        event + &body.unwrap_or_default()
    };
    let opening = format!(
        "head=2\namended=0\n{}{}ok\n",
        event(1, None),
        event(2, Some(SECOND))
    );
    let polled = format!(
        "head=4\namended=0\n{}{}ok\n",
        event(3, None),
        event(4, Some(FOURTH))
    );
    let asks = |command: &str| command.split(' ').any(|word| word == "capture");

    for (flags, asked_for, shown) in [
        (&[][..], false, false),
        (&["--with-headers"], true, false),
        (&["--with-body"], true, true),
    ] {
        let fx = Project::new("net");
        let session = StandIn::serve(&fx, 46_031, &[&opening]);
        let out = fx.run_ok(&[&["net", "logs"], flags].concat());
        let asked = session.asked();
        assert_eq!(asks(&asked[0]), asked_for, "{flags:?}: {asked:?}");
        let said = String::from_utf8_lossy(&out.stdout);
        let after: Vec<bool> = said
            .split("/exchange-")
            .skip(1)
            .map(|exchange| exchange.contains(SECOND.0))
            .collect();
        assert_eq!(after, [false, shown], "{flags:?}: {said}");
    }

    let fx = Project::new("net");
    let session = StandIn::serve(&fx, 46_032, &[&opening]);
    let out = fx.run_ok(&["net", "logs", "--with-body", "--json"]);
    session.asked();
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one document");
    assert!(document["logs"][0]["capture"].is_null(), "{document}");
    assert_eq!(
        document["logs"][1]["capture"]["res_body"]["b64"], SECOND.1,
        "{document}"
    );

    for json in [false, true] {
        let fx = Project::new("net");
        let session = StandIn::serve(&fx, 46_033, &[&opening, &polled]);
        let said = fx.data_home.path().join("said");
        let mut args = vec!["net", "logs", "--follow", "--with-body", "-i", "1"];
        let (second, fourth) = match json {
            true => {
                args.push("--json");
                (SECOND.1, FOURTH.1)
            }
            false => (SECOND.0, FOURTH.0),
        };
        let follow = Reaped(
            fx.cmd(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::fs::File::create(&said).expect("the output file"))
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn sbx net logs --follow"),
        );
        let read = || std::fs::read_to_string(&said).unwrap_or_default();
        common::procs::wait_until(Instant::now() + Duration::from_secs(20), || {
            read().contains(fourth)
        });
        drop(follow);
        let said = read();
        let asked = session.asked();
        assert!(asked.iter().all(|command| asks(command)), "{asked:?}");
        let exchanges: Vec<&str> = match json {
            true => said.lines().collect(),
            false => said.split("/exchange-").skip(1).collect(),
        };
        let under: Vec<(bool, bool)> = exchanges
            .iter()
            .map(|exchange| (exchange.contains(second), exchange.contains(fourth)))
            .collect();
        assert_eq!(
            under,
            [(false, false), (true, false), (false, false), (false, true)],
            "--json {json}: {said}"
        );
    }
}

/// Traffic asked for and let go of by the session's bounded budget is said missing, so an exchange
/// shown without it does not read as one that carried none: on standard error beside a JSON
/// document, and by a follow for what went between two polls.
#[test]
fn traffic_the_capture_budget_let_go_of_is_said_missing() {
    use std::time::{Duration, Instant};
    let event = |seq: u32| {
        format!(
            "event seq={seq} at=1700000000000 port=443 verdict=allow proto=https reason=allowed \
             status=200 method=GET host=api.test path=/\n"
        )
    };
    let fx = Project::new("net");
    let one = format!("head=1\namended=0\ncapture-evicted=3\n{}ok\n", event(1));
    let session = StandIn::serve(&fx, 46_022, &[&one]);
    let out = fx.run(&["net", "logs", "--json", "--with-headers"]);
    session.asked();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("session 46022: 3 earlier capture(s) evicted"),
        "{stderr}"
    );
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one document");
    assert!(document["logs"][0]["capture"].is_null(), "{document}");

    for json in [false, true] {
        let fx = Project::new("net");
        let kept = format!("head=1\namended=0\n{}ok\n", event(1));
        let gone = format!("head=2\namended=0\ncapture-evicted=2\n{}ok\n", event(2));
        let session = StandIn::serve(&fx, 46_023, &[&kept, &gone]);
        let said = fx.data_home.path().join("said");
        let file = std::fs::File::create(&said).expect("the output file");
        let mut args = vec!["net", "logs", "--follow", "--with-headers", "-i", "1"];
        if json {
            args.push("--json");
        }
        let follow = Reaped(
            fx.cmd(&args)
                .stdin(std::process::Stdio::null())
                .stdout(file.try_clone().expect("one file for both streams"))
                .stderr(file)
                .spawn()
                .expect("spawn sbx net logs --follow"),
        );
        let told = common::procs::wait_until(Instant::now() + Duration::from_secs(20), || {
            let said = std::fs::read_to_string(&said).unwrap_or_default();
            said.contains("1 exchange(s) shown without their traffic")
        });
        drop(follow);
        let said = std::fs::read_to_string(&said).expect("read what the follow wrote");
        assert!(told, "--json {json}: {said}");
        session.asked();
    }
}

/// A follow says how many events a session let go of before its first read of it, whatever the
/// filters keep of the others: for a session the opening listing read, and for one a later round
/// found. Between two reads it says that the log overflowed.
#[test]
fn a_follow_says_what_was_let_go_of_before_its_first_read() {
    use std::time::{Duration, Instant};
    let reply = |dropped: u32, seq: u32| {
        format!(
            "dropped={dropped}\nhead={seq}\namended=0\n\
             event seq={seq} at=1700000000000 port=443 verdict=allow proto=https reason=allowed \
             method=GET host=api.test path=/\nok\n"
        )
    };
    for json in [false, true] {
        let fx = Project::new("net");
        let listed = StandIn::serve(&fx, 46_024, &[&reply(5, 6), &reply(2, 9)]);
        let said = fx.data_home.path().join("said");
        let file = std::fs::File::create(&said).expect("the output file");
        let mut args = vec!["net", "logs", "--follow", "--host", "absent.test"];
        if json {
            args.push("--json");
        }
        let follow = Reaped(
            fx.cmd(&args)
                .stdin(std::process::Stdio::null())
                .stdout(file.try_clone().expect("one file for both streams"))
                .stderr(file)
                .spawn()
                .expect("spawn sbx net logs --follow"),
        );
        let read = || std::fs::read_to_string(&said).unwrap_or_default();
        let until = |what: &str| {
            let end = Instant::now() + Duration::from_secs(20);
            assert!(
                common::procs::wait_until(end, || read().contains(what)),
                "--json {json}, `{what}`: {}",
                read()
            );
        };
        until("following egress");
        let found = StandIn::serve(&fx, 46_025, &[&reply(7, 8)]);
        let expected = match json {
            true => [
                r#"{"dropped":5,"pid":46024}"#,
                r#"{"dropped":2,"pid":46024}"#,
                r#"{"dropped":7,"pid":46025}"#,
            ],
            false => [
                "(5 earlier event(s) evicted from the ring)",
                "[46024] 2 event(s) dropped — the ring overflowed between polls",
                "[46025] 7 event(s) evicted from the ring before this read",
            ],
        };
        for line in expected {
            until(line);
        }
        drop(follow);
        for line in expected {
            assert_eq!(read().matches(line).count(), 1, "{}", read());
        }
        assert!(!read().contains("nothing to show"), "{}", read());
        assert!(!read().contains("api.test"), "{}", read());
        listed.asked();
        found.asked();
    }
}

/// `sbx net logs --follow` marks an event the session sends again as the same exchange, in the line
/// view and in the NDJSON stream alike.
///
/// A stand-in session answers the reads a follow makes, in order. The opening listing holds one
/// event with no status yet. The next read hands back a new event past the cursor, then the first
/// one again, now carrying its status. Then the socket goes, which is how a session ends. The
/// follow prints three lines for two requests, and exactly one of them is marked.
#[test]
fn a_followed_event_sent_again_with_its_status_is_marked_as_an_update() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let event = |seq: u32, status: &str, path: &str| {
        format!(
            "event seq={seq} at=1700000000000 port=443 verdict=allow proto=https reason=allowed\
             {status} method=GET host=api.test path={path}\n"
        )
    };
    for json in [false, true] {
        let fx = Project::new("net");
        let egress = fx.data_home.path().join("sbx").join("egress");
        std::fs::create_dir_all(&egress).unwrap();
        let pid = 55561u32;
        let socket = egress.join(format!("control-{pid}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let replies = [
            format!("head=1\namended=0\n{}ok\n", event(1, "", "/slow")),
            format!(
                "head=2\namended=1\n{}{}ok\n",
                event(2, "", "/next"),
                event(1, " status=200", "/slow")
            ),
        ];
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let server = std::thread::spawn(move || {
            for reply in replies {
                let (stream, _) = listener.accept().unwrap();
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).unwrap();
                seen.lock().unwrap().push(cmd.trim_end().to_string());
                (&stream).write_all(reply.as_bytes()).unwrap();
            }
            // The session ends: its socket goes, and the next read of the follow finds nothing.
            std::fs::remove_file(&socket).unwrap();
        });

        let mut args = vec!["net", "logs", "--follow", "--with-status"];
        if json {
            args.push("--json");
        }
        let mut follower = fx
            .cmd(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sbx net logs --follow");
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&lines);
        let stdout = follower.stdout.take().expect("piped stdout");
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                sink.lock().unwrap().push(line);
            }
        });
        // The line view says when the session ended; the NDJSON stream carries events only.
        let done = |ls: &[String]| match json {
            false => ls.iter().any(|l| l.contains("ended")),
            true => ls.len() >= 3,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done(&lines.lock().unwrap()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = follower.kill();
        let _ = follower.wait();
        join_within(server, || {
            format!(
                "the stand-in was asked {:?} of its two reads",
                asked.lock().unwrap()
            )
        });
        // The reader ends at the end of the killed follow's output, so once it is joined the lines
        // the assertions read are all the follow wrote.
        join_within(reader, || {
            "the follow's stdout stayed open after it was killed".to_string()
        });
        let lines = lines.lock().unwrap().clone();
        let all = lines.join("\n");

        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(
            asked[1].contains("after=1") && asked[1].contains("amended=0"),
            "the second read carries both cursors: {asked:?}"
        );
        if json {
            let objs: Vec<serde_json::Value> = lines
                .iter()
                .map(|l| serde_json::from_str(l).expect("one object per line"))
                .collect();
            let shape: Vec<(u64, &str, bool)> = objs
                .iter()
                .map(|o| {
                    (
                        o["seq"].as_u64().unwrap(),
                        o["path"].as_str().unwrap(),
                        o["update"].as_bool().unwrap(),
                    )
                })
                .collect();
            assert_eq!(
                shape,
                [(1, "/slow", false), (2, "/next", false), (1, "/slow", true)],
                "{all}"
            );
            assert_eq!(objs[2]["status"], serde_json::json!(200), "{all}");
        } else {
            let events: Vec<&String> = lines
                .iter()
                .filter(|l| l.contains("api.test:443"))
                .collect();
            assert_eq!(events.len(), 3, "{all}");
            let marked: Vec<&&String> = events.iter().filter(|l| l.ends_with("update")).collect();
            assert_eq!(marked.len(), 1, "exactly one line is the update:\n{all}");
            assert!(
                marked[0].contains("/slow") && marked[0].contains("200"),
                "the update is the first request, with its status:\n{all}"
            );
        }
    }
}

/// `sbx net logs --follow` names itself on every read of a session, from the first one on, so a
/// session that ends can wait for its next read: whether the listing that starts the follow found
/// the session, or a later poll did. It also asks from that first read on for the amendments its
/// view shows: all of them (`amended=0`) with a flag that shows a status, and with none only what
/// every view shows (`noted=0`).
///
/// Every read asks for the refusals a rule mutes under `--all` alone.
#[test]
fn a_follow_names_itself_on_every_read_of_a_session() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    type Asked = Arc<Mutex<Vec<String>>>;
    // A session that answers `reads` reads with nothing new, then ends.
    let stand_in = |egress: &std::path::Path, pid: u32, reads: usize| {
        let socket = egress.join(format!("control-{pid}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let asked: Asked = Arc::default();
        let seen = Arc::clone(&asked);
        let server = std::thread::spawn(move || {
            for _ in 0..reads {
                let (stream, _) = listener.accept().unwrap();
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).unwrap();
                seen.lock().unwrap().push(cmd.trim_end().to_string());
                (&stream).write_all(b"head=0\namended=0\nok\n").unwrap();
            }
            std::fs::remove_file(&socket).unwrap();
        });
        (server, asked)
    };
    let until = |what: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !what() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    for (with_status, all) in [(true, false), (false, false), (false, true)] {
        let fx = Project::new("net");
        let egress = fx.data_home.path().join("sbx").join("egress");
        std::fs::create_dir_all(&egress).unwrap();
        // Found by the listing that starts the follow, then read once more by a poll.
        let (seeded, seeded_asked) = stand_in(&egress, 55563, 2);

        let mut args = vec!["net", "logs", "--follow"];
        if with_status {
            args.push("--with-status");
        }
        if all {
            args.push("--all");
        }
        let mut follower = fx
            .cmd(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sbx net logs --follow");
        let started = Arc::new(Mutex::new(false));
        let flag = Arc::clone(&started);
        let stderr = follower.stderr.take().expect("piped stderr");
        let watcher = std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if line.contains("following egress") {
                    *flag.lock().unwrap() = true;
                }
            }
        });
        until(&|| *started.lock().unwrap());
        // Found by a poll, once the follow has started.
        let (polled, polled_asked) = stand_in(&egress, 55564, 1);
        until(&|| seeded.is_finished() && polled.is_finished());
        let reader = follower.id();
        let _ = follower.kill();
        let _ = follower.wait();
        join_within(watcher, || {
            "the follow's stderr stayed open after it was killed".to_string()
        });

        let seeded_asked = seeded_asked.lock().unwrap().clone();
        let polled_asked = polled_asked.lock().unwrap().clone();
        assert_eq!(seeded_asked.len(), 2, "{seeded_asked:?}");
        assert_eq!(polled_asked.len(), 1, "{polled_asked:?}");
        let name = format!("follow={reader}:1000");
        for cmd in seeded_asked.iter().chain(&polled_asked) {
            assert!(cmd.split(' ').any(|t| t == name), "`{name}` in {cmd:?}");
            assert_eq!(
                (cmd.contains("amended="), cmd.contains("noted=")),
                (with_status, !with_status),
                "the amendments asked for are the ones shown: {cmd:?}"
            );
        }
        for first in [&seeded_asked[0], &polled_asked[0]] {
            assert!(!first.contains("after="), "a first read: {first:?}");
            let asked = match with_status {
                true => "amended=0",
                false => "noted=0",
            };
            assert!(first.contains(asked), "{first:?}");
        }
        assert!(seeded_asked[1].contains("after=0"), "{seeded_asked:?}");
        let muted = |command: &str| command.split(' ').any(|word| word == "all");
        for read in seeded_asked.iter().chain(&polled_asked) {
            assert_eq!(muted(read), all, "{read:?}");
        }
    }
}

/// Under `--follow -n`, an event the opening listing left out is not printed later as an update
/// when the session sends it again: the stream never showed it, so there is nothing for an update
/// to complete. An event it did show is still completed.
#[test]
fn an_update_of_an_event_the_follow_never_printed_is_not_printed() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let event = |seq: u32, status: &str, path: &str| {
        format!(
            "event seq={seq} at=1700000000000 port=443 verdict=allow proto=https reason=allowed\
             {status} method=GET host=api.test path={path}\n"
        )
    };
    let fx = Project::new("net");
    let egress = fx.data_home.path().join("sbx").join("egress");
    std::fs::create_dir_all(&egress).unwrap();
    let socket = egress.join("control-55565.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let replies = [
        format!(
            "head=2\namended=0\n{}{}ok\n",
            event(1, "", "/old"),
            event(2, "", "/new")
        ),
        format!(
            "head=2\namended=2\n{}{}ok\n",
            event(1, " status=200", "/old"),
            event(2, " status=200", "/new")
        ),
    ];
    let server = std::thread::spawn(move || {
        for reply in replies {
            let (stream, _) = listener.accept().unwrap();
            let mut cmd = String::new();
            BufReader::new(&stream).read_line(&mut cmd).unwrap();
            (&stream).write_all(reply.as_bytes()).unwrap();
        }
        std::fs::remove_file(&socket).unwrap();
    });

    let mut follower = fx
        .cmd(&[
            "net",
            "logs",
            "--follow",
            "-n",
            "1",
            "--with-status",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sbx net logs --follow");
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let stdout = follower.stdout.take().expect("piped stdout");
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            sink.lock().unwrap().push(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !server.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    // The poll after the last reply finds the socket gone: by then the reply is written out.
    std::thread::sleep(Duration::from_millis(1500));
    let _ = follower.kill();
    let _ = follower.wait();
    join_within(server, || {
        "the stand-in was not asked for both of its replies".to_string()
    });
    join_within(reader, || {
        "the follow's stdout stayed open after it was killed".to_string()
    });

    let lines = lines.lock().unwrap().clone();
    let shape: Vec<(u64, bool)> = lines
        .iter()
        .map(|l| {
            let o: serde_json::Value = serde_json::from_str(l).expect("one object per line");
            (o["seq"].as_u64().unwrap(), o["update"].as_bool().unwrap())
        })
        .collect();
    assert_eq!(shape, [(2, false), (2, true)], "{}", lines.join("\n"));
}

/// `net logs --follow -a <app>` reads the session registry again on every round, to know which
/// sessions run the app. A registry that can no longer be read ends the follow with a failure,
/// rather than letting it go on as if the app's sessions had all ended. The opening listing is
/// taken against a registry not created yet, which is no sessions, so it is the round that fails.
#[test]
fn a_follow_narrowed_to_an_app_ends_once_the_registry_cannot_be_read() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let fx = Project::new("net");
    let mut follower = fx
        .cmd(&["net", "logs", "--follow", "-a", "demo", "-i", "1"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sbx net logs --follow");
    // Lines arrive over a channel, so a deadline bounds the wait rather than a blocking read.
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = follower.stderr.take().expect("piped stderr");
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut said = String::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !said.contains("following egress") {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => said.push_str(&format!("{line}\n")),
            Err(_) => break,
        }
    }

    fx.break_the_registry();
    let deadline = Instant::now() + Duration::from_secs(10);
    let ended = loop {
        if let Some(status) = follower.try_wait().expect("poll the follow") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = follower.kill();
    let _ = follower.wait();
    while let Ok(line) = rx.recv_timeout(Duration::from_secs(1)) {
        said.push_str(&format!("{line}\n"));
    }

    assert!(
        said.contains("following egress"),
        "the follow started: {said}"
    );
    assert_eq!(
        ended.and_then(|status| status.code()),
        Some(1),
        "the round that cannot read the registry ends the follow: {said}"
    );
    assert!(
        said.contains("which sessions run app `demo` is not known"),
        "{said}"
    );
}

/// A stand-in session for a `sbx net logs --follow` run: its pid, its replies in order (`None`
/// closes a connection without reading it), and whether it appears only once the follow has
/// started, so a poll rather than the opening listing finds it. One with no replies is a socket a
/// session left behind: its file stays, and nothing serves it.
struct FollowStandIn {
    pid: u32,
    replies: Vec<Option<String>>,
    late: bool,
}

/// Run `sbx net logs --follow` with `extra` against `stand_ins` until each has served its replies
/// and gone, and return its standard output, its standard error, and each stand-in's commands.
fn follow_against(
    extra: &[&str],
    stand_ins: Vec<FollowStandIn>,
) -> (String, String, Vec<Vec<String>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let fx = Project::new("net");
    let egress = fx.data_home.path().join("sbx").join("egress");
    std::fs::create_dir_all(&egress).unwrap();
    let serve = |s: FollowStandIn| {
        let socket = egress.join(format!("control-{}.sock", s.pid));
        let listener = UnixListener::bind(&socket).unwrap();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        if s.replies.is_empty() {
            drop(listener);
            no_longer_served(&socket);
            return (std::thread::spawn(|| {}), asked);
        }
        let seen = Arc::clone(&asked);
        let server = std::thread::spawn(move || {
            for reply in s.replies {
                let (stream, _) = listener.accept().unwrap();
                let Some(reply) = reply else {
                    drop(stream);
                    continue;
                };
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).unwrap();
                seen.lock().unwrap().push(cmd.trim_end().to_string());
                let _ = (&stream).write_all(reply.as_bytes());
            }
            std::fs::remove_file(&socket).unwrap();
        });
        (server, asked)
    };
    let (early, late): (Vec<_>, Vec<_>) = stand_ins.into_iter().partition(|s| !s.late);
    let mut served: Vec<_> = early.into_iter().map(serve).collect();

    let mut args = vec!["net", "logs", "--follow"];
    args.extend_from_slice(extra);
    let mut follower = fx
        .cmd(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sbx net logs --follow");
    let err = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&err);
    let mut stderr = follower.stderr.take().expect("piped stderr");
    let err_reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    let mut stdout = follower.stdout.take().expect("piped stdout");
    let out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !err.lock().unwrap().contains("following egress") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    served.extend(late.into_iter().map(serve));
    while !served.iter().all(|(s, _)| s.is_finished()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    // The poll after the last reply finds the socket gone: by then the reply is written out.
    std::thread::sleep(Duration::from_millis(1500));
    let _ = follower.kill();
    let _ = follower.wait();
    // Each reader ends at the end of the killed follow's output, so once both are joined what the
    // assertions read is all the follow wrote.
    let stdout = join_within(out, || {
        "the follow's stdout stayed open after it was killed".to_string()
    });
    join_within(err_reader, || {
        "the follow's stderr stayed open after it was killed".to_string()
    });
    let stderr = err.lock().unwrap().clone();
    // A stand-in still waiting for a read the follow never made fails the test here rather than
    // holding it in `accept`.
    let asked = served
        .into_iter()
        .map(|(server, asked)| {
            let asked = asked.lock().unwrap().clone();
            assert!(
                server.is_finished(),
                "a reply was never asked for: {asked:?}\n{stderr}"
            );
            server.join().unwrap();
            asked
        })
        .collect();
    (stdout, stderr, asked)
}

/// One `event` line of a stand-in's reply.
fn follow_event(seq: u32, path: &str) -> String {
    format!(
        "event seq={seq} at=1700000000000 port=443 verdict=allow proto=https reason=allowed \
         method=GET host=api.test path={path}\n"
    )
}

/// A secret seen crossing a WebSocket after the follow printed the tunnel's line is reported while
/// the tunnel is open, with no flag asked for: the follow asks the session for it, and prints the
/// tunnel's line again with the alert under it. So is one that crosses a tunnel `-n` left out of
/// the opening listing.
#[test]
fn a_follow_reports_a_secret_that_crosses_a_tunnel_it_has_shown() {
    let tunnel = follow_event(1, "/realtime");
    let seen = format!("{tunnel}seen seq=1 way=out name=API_TOKEN\n");
    let next = follow_event(2, "/next");
    // What the opening listing holds, the flags, and the events the stream then prints: their
    // number, whether each is an update, and whether each carries the alert.
    type Shown = Vec<(u64, bool, bool)>;
    let cases: [(String, u64, &[&str], Shown); 2] = [
        (
            tunnel.clone(),
            1,
            &[],
            vec![(1, false, false), (1, true, true)],
        ),
        (
            format!("{tunnel}{next}"),
            2,
            &["-n", "1"],
            vec![(2, false, false), (1, true, true)],
        ),
    ];
    for (listed, head, flags, shown) in cases {
        for json in [false, true] {
            let mut extra = flags.to_vec();
            if json {
                extra.push("--json");
            }
            let (stdout, stderr, asked) = follow_against(
                &extra,
                vec![FollowStandIn {
                    pid: 55569,
                    replies: vec![
                        Some(format!("head={head}\namended=0\n{listed}ok\n")),
                        Some(format!("head={head}\namended=1\n{seen}ok\n")),
                    ],
                    late: false,
                }],
            );
            let second = &asked[0][1];
            assert!(
                second.contains(&format!("after={head} ")) && second.contains(" noted=0 "),
                "{extra:?}: the read carries the cursor of what every view shows: {second}"
            );
            if json {
                let objects: Shown = stdout
                    .lines()
                    .map(|l| {
                        let o: serde_json::Value =
                            serde_json::from_str(l).expect("one object per line");
                        let named = o["secrets_seen"][0]["name"] == "API_TOKEN";
                        (
                            o["seq"].as_u64().unwrap(),
                            o["update"].as_bool().unwrap(),
                            named,
                        )
                    })
                    .collect();
                assert_eq!(objects, shown, "{extra:?}\n{stdout}\n{stderr}");
            } else {
                let lines: Vec<&str> = stdout.lines().collect();
                let updated = lines
                    .iter()
                    .position(|l| l.contains("/realtime") && l.ends_with("update"))
                    .unwrap_or_else(|| panic!("{extra:?}: no update:\n{stdout}\n{stderr}"));
                assert!(
                    lines[updated + 1].contains("! secret `API_TOKEN` crossed this websocket"),
                    "{extra:?}: the alert is under the tunnel's line:\n{stdout}"
                );
            }
        }
    }
}

/// A session a poll finds that answers with an error is named on standard error, once, as the
/// opening listing names one: passed over, it would read as a session with nothing new.
#[test]
fn a_follow_names_a_session_that_answers_with_an_error() {
    let refused = || Some("err refused\n".to_string());
    let (_, stderr, asked) = follow_against(
        &[],
        vec![FollowStandIn {
            pid: 55566,
            replies: vec![refused(), refused(), refused()],
            late: true,
        }],
    );
    assert_eq!(asked[0].len(), 3, "{:?}", asked[0]);
    assert_eq!(
        stderr
            .matches("session 55566 did not answer in full")
            .count(),
        1,
        "{stderr}"
    );
}

/// A socket a session left behind, which refuses every connection, is passed over in silence by
/// every poll, as the opening listing passes over it: it is a session gone, not one that did not
/// answer.
#[test]
fn a_follow_passes_over_a_socket_left_behind_in_silence() {
    let quiet = || Some("head=0\namended=0\nok\n".to_string());
    let (_, stderr, _) = follow_against(
        &[],
        vec![
            FollowStandIn {
                pid: 55569,
                replies: Vec::new(),
                late: true,
            },
            FollowStandIn {
                pid: 55570,
                replies: vec![quiet(), quiet(), quiet()],
                late: true,
            },
        ],
    );
    assert!(!stderr.contains("55569"), "{stderr}");
}

/// A session whose pid a later one took between two polls is read as ended, and the later one from
/// the start of its ring: the earlier one's cursor would have hidden the later one's first events.
#[test]
fn a_follow_reads_a_session_that_took_an_ended_ones_pid_from_its_start() {
    let reply = |inc: u32, seq: u32, path: &str| {
        Some(format!(
            "inc={inc}\nhead={seq}\namended=0\n{}ok\n",
            follow_event(seq, path)
        ))
    };
    let (stdout, _, asked) = follow_against(
        &[],
        vec![FollowStandIn {
            pid: 55567,
            replies: vec![
                reply(11, 1, "/first"),
                reply(11, 2, "/more"),
                reply(22, 1, "/second"),
                reply(22, 1, "/second"),
            ],
            late: false,
        }],
    );
    let asked = &asked[0];
    assert_eq!(asked.len(), 4, "{asked:?}");
    assert!(asked[1].contains("after=1"), "{asked:?}");
    assert!(
        asked[2].contains("after=2"),
        "the same session goes on: {asked:?}"
    );
    assert!(
        !asked[3].contains("after="),
        "read from its start: {asked:?}"
    );
    // Ended once when the later session takes its pid, and once more when that one goes.
    let ended = stdout.find("session 55567 ended").expect("noted as ended");
    assert!(ended < stdout.find("/second").unwrap(), "{stdout}");
    assert_eq!(stdout.matches("session 55567 ended").count(), 2, "{stdout}");
    for path in ["/more", "/second"] {
        let shown: Vec<&str> = stdout.lines().filter(|l| l.contains(path)).collect();
        assert_eq!(shown.len(), 1, "{path}: {stdout}");
        assert!(!shown[0].ends_with("update"), "{path}: {stdout}");
    }
}

/// A session the opening listing could not read is held to `-n` when a poll first reads it, like
/// every session the listing did read: its ring predates the follow.
#[test]
fn a_follow_holds_a_session_the_listing_missed_to_its_limit() {
    let events: String = (1..=3)
        .map(|seq| follow_event(seq, &format!("/e{seq}")))
        .collect();
    let (stdout, _, _) = follow_against(
        &["-n", "1", "--json"],
        vec![FollowStandIn {
            pid: 55568,
            replies: vec![None, Some(format!("head=3\namended=0\n{events}ok\n"))],
            late: false,
        }],
    );
    let seqs: Vec<u64> = stdout
        .lines()
        .map(|l| {
            let o: serde_json::Value = serde_json::from_str(l).expect("one object per line");
            o["seq"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(seqs, [3], "{stdout}");
}

/// A token a `net` verb does not take is named on the refusal's own line, by its debug form, and
/// the verb's usage line follows, at the usage exit. A refusal that printed the usage alone would
/// leave the caller re-reading their own command line for what is wrong.
#[test]
fn a_net_verb_names_the_token_it_refuses() {
    let fx = Project::new("net");
    let cases: &[(&str, &[&str])] = &[
        ("net rules", &["--zzz"]),
        ("net rules", &["zzz"]),
        ("net stats", &["--zzz"]),
        ("net stats", &["zzz"]),
        ("net pending allow", &["1.1", "zzz"]),
        ("net pending deny", &["1.1", "zzz"]),
        ("net pending watch", &["--zzz"]),
        ("net live", &["--zzz"]),
        ("net logs", &["--zzz"]),
    ];
    let mut unnamed = Vec::new();
    for (verb, rest) in cases {
        let args: Vec<&str> = verb.split(' ').chain(rest.iter().copied()).collect();
        let out = fx.run(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        let refusal = format!(
            "sbx: {verb}: unexpected argument {:?}",
            rest[rest.len() - 1]
        );
        let usage = format!("sbx: usage: sbx {verb} ");
        let named = err.lines().any(|l| l == refusal);
        let followed = err.lines().any(|l| l.starts_with(&usage));
        if out.status.code() != Some(2) || !named || !followed {
            unnamed.push(format!(
                "sbx {} (exit {:?})\n{err}",
                args.join(" "),
                out.status.code()
            ));
        }
    }
    assert!(
        unnamed.is_empty(),
        "these refusals do not name their token:\n{}",
        unnamed.join("\n")
    );
}

/// `--source` and `--filter` take their value by the rule every option of the surface follows: a
/// value that is not UTF-8 is said to be so, rather than refused as a value never given, and an
/// option standing in the value's place is refused. If `--filter --json` took `--json` for the
/// substring, it would match no rule and exit 0, its `--json` never taking effect.
#[test]
fn net_rules_holds_source_and_filter_to_the_shared_value_rule() {
    use std::os::unix::ffi::OsStrExt as _;

    let fx = Project::new("net");
    for flag in ["--source", "--filter"] {
        let out = fx
            .cmd(&["net", "rules", flag])
            .arg(std::ffi::OsStr::from_bytes(b"\xff"))
            .output()
            .expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{flag} <not UTF-8>:\n{err}");
        assert!(
            err.contains(&format!("sbx: net rules: `{flag}` needs"))
                && err.contains("its value is not valid UTF-8"),
            "{flag} <not UTF-8>:\n{err}"
        );

        let out = fx.run(&["net", "rules", flag, "--json"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{flag} --json:\n{err}");
        assert!(
            err.contains("`--json` is an option"),
            "{flag} --json:\n{err}"
        );
    }
}

/// A config write names each launch refusal it introduces, in the words a launch stops with,
/// whichever verb writes and whichever file holds what stops it: `use` written into a profile, a
/// `deny` entry added to a bundle an app with no table folds in, the table `unset` takes away, the
/// file an editor saved, and `use` written into the app a project declares, approved, re-armed by
/// an earlier write, never approved, or approved by the write itself: the stop its approval
/// brings. A bundle that only narrows, and a write beside a stop that was already there, say
/// nothing; nor does a write to a project repeat, as a refusal, the gate it re-arms.
#[test]
fn a_config_write_names_the_launch_refusal_it_introduces() {
    const STOP: &str = "note: app `my`: uses a bundle whose `deny` entries (`evil.example`)";
    const HELD: &str = "changed since it was trusted";
    let profiled = |profile: &str, args: &[&str], stops: bool| {
        let fx = Project::new("net");
        fx.write_bundle("b", "deny = [\"evil.example\"]\n");
        fx.write_bundle("c", "allow = [\"ok.example\"]\n");
        fx.write_profile("my", profile);
        let out = fx.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?} over {profile:?}:\n{err}");
        assert_eq!(
            err.matches(STOP).count(),
            usize::from(stops),
            "{args:?} over {profile:?}:\n{err}"
        );
    };
    let set_use = ["config", "set", "use", "[\"b\"]", "--app", "my", "-g"];
    profiled("cmd = \"true\"\nnetwork = \"allow\"\n", &set_use, true);
    profiled("cmd = \"true\"\n", &set_use, true);
    profiled(
        "cmd = \"true\"\nuse = [\"b\"]\n[network]\nmode = \"deny\"\n",
        &["config", "unset", "network", "--app", "my", "-g"],
        true,
    );
    profiled(
        "cmd = \"true\"\nnetwork = \"allow\"\n",
        &["config", "set", "use", "[\"c\"]", "--app", "my", "-g"],
        false,
    );
    profiled(
        "cmd = \"true\"\nnetwork = \"allow\"\nuse = [\"b\"]\n",
        &["config", "set", "gpu", "true", "--app", "my", "-g"],
        false,
    );

    let fx = Project::new("net");
    fx.write_bundle("b", "packages = {}\n");
    fx.write_profile("my", "cmd = \"true\"\nuse = [\"b\"]\n");
    let out = fx.run_with_path(
        &["config", "add", "deny", "evil.example", "-c"],
        &fx.bundle_path("b"),
        &[],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(err.matches(STOP).count(), 1, "{err}");

    for (args, stops) in [
        (&["config", "set", "app.my.use", "[\"b\"]"][..], true),
        (
            &["config", "set", "app.my.use", "[\"b\"]", "--trust"][..],
            true,
        ),
        (&["config", "set", "gpu", "true"][..], false),
        (
            &["config", "set", "gpu", "true", "-c", ".sbx.toml"][..],
            false,
        ),
    ] {
        let fx = Project::new("net");
        fx.write_bundle("b", "deny = [\"evil.example\"]\n");
        fx.write_project("[app.my]\ncmd = \"true\"\nnetwork = \"allow\"\n");
        assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
        let out = fx.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}:\n{err}");
        assert_eq!(
            err.matches(STOP).count(),
            usize::from(stops),
            "{args:?}:\n{err}"
        );
        assert!(!err.contains(HELD), "{args:?}:\n{err}");
    }

    // A project re-armed by an earlier write, and one never approved: the stop is the one its next
    // approval brings.
    for approved in [true, false] {
        let fx = Project::new("net");
        fx.write_bundle("b", "deny = [\"evil.example\"]\n");
        fx.write_project("[app.my]\ncmd = \"true\"\nnetwork = \"allow\"\n");
        if approved {
            assert!(fx.run(&["trust", "--yes", ".sbx.toml"]).status.success());
            assert!(fx.run(&["config", "set", "gpu", "true"]).status.success());
        }
        let out = fx.run(&["config", "set", "app.my.use", "[\"b\"]"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "approved {approved}:\n{err}");
        assert_eq!(err.matches(STOP).count(), 1, "approved {approved}:\n{err}");
        // The gate an earlier write re-armed is told once, as that.
        let held = usize::from(approved);
        assert_eq!(
            err.matches(HELD).count(),
            held,
            "approved {approved}:\n{err}"
        );
    }

    // A project config created by an approved write, over the profile it amends.
    let fx = Project::new("net");
    fx.write_bundle("b", "deny = [\"evil.example\"]\n");
    fx.write_profile("my", "cmd = \"true\"\nnetwork = \"allow\"\n");
    let out = fx.run(&["config", "set", "app.my.use", "[\"b\"]", "--trust"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(err.matches(STOP).count(), 1, "{err}");

    // The file an editor saved, through `config edit`.
    let fx = Project::new("net");
    fx.write_bundle("b", "deny = [\"evil.example\"]\n");
    fx.write_profile("my", "cmd = \"true\"\nnetwork = \"allow\"\n");
    let out = fx
        .cmd(&["config", "edit", "-c"])
        .arg(fx.profile_path("my"))
        .env(
            "VISUAL",
            "sh -c 'printf \"use = [\\\"b\\\"]\\\\n\" >> \"$1\"' sh",
        )
        .output()
        .expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(err.matches(STOP).count(), 1, "{err}");
}

/// Whether `path` is itself a link.
fn is_link(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// The command `said` quotes first among those opening with `open`, as it is quoted there.
fn named_command(said: &str, open: &str) -> String {
    said.split('`')
        .skip(1)
        .step_by(2)
        .find(|span| span.starts_with(open))
        .unwrap_or_else(|| panic!("nothing opening with `{open}` named: {said}"))
        .to_string()
}

/// A key verb never replaces a config that is a link, which would leave the file a launch reads
/// through it as it was: it is refused, the link and that file left alone, naming the command that
/// writes that file by name, and that command, run as a shell reads it from another directory,
/// writes the key there. So for `set`, `add`, `rm` and `unset`, at `-g` and for an app inline in a
/// project's config, whose key the command names as the file holds it, the file in a directory a
/// shell would split and a value with a space in it; after the write, the project reads as changed
/// since it was trusted. So too for a global config whose file is not there yet, one reached
/// through a relative link to a link, and an app's profile, whose key is written at its top level.
/// The refusal names a global config, a profile, a bundle and an egress group as what the loader
/// reads them as. `config edit` writes through a link, whether its file is there yet or not.
#[test]
fn a_key_verb_refuses_a_link_and_names_the_command_that_writes_the_file_it_leads_to() {
    // What each verb is given after the scope, and what the file then holds at the table the
    // scope reaches.
    type Holds = fn(&toml::Table) -> bool;
    let verbs: [(&[&str], Holds); 5] = [
        (&["set", "network.mode", "ask"], |t| {
            t["network"]["mode"].as_str() == Some("ask")
        }),
        (&["add", "fs.deny", "c d"], |t| {
            t["fs"]["deny"]
                .as_array()
                .is_some_and(|deny| deny.len() == 2)
        }),
        // A value that begins with `-`, which the command named must not hand over as an option.
        (&["add", "fs.deny", "--", "-x"], |t| {
            t["fs"]["deny"]
                .as_array()
                .is_some_and(|deny| deny.iter().any(|name| name.as_str() == Some("-x")))
        }),
        (&["rm", "fs.deny", "a b"], |t| {
            t["fs"]["deny"].as_array().is_some_and(Vec::is_empty)
        }),
        (&["unset", "network.mode"], |t| {
            t["network"].get("mode").is_none()
        }),
    ];
    let held = "[network]\nmode = \"deny\"\n\n[fs]\ndeny = [\"a b\"]\n";
    // Refused, with the link and its file left alone: the command it names.
    let refused = |fx: &Project, args: &[&str], link: &std::path::Path, file: &std::path::Path| {
        let before = std::fs::read_to_string(file).ok();
        let out = fx.run(args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
        assert!(is_link(link), "{args:?}: the link was replaced");
        assert_eq!(std::fs::read_to_string(file).ok(), before, "{args:?}");
        (
            named_command(&said, &format!("sbx config {} -c ", args[1])),
            said,
        )
    };
    for (words, holds) in verbs {
        for inline in [false, true] {
            let at = format!("{words:?}, inline {inline}");
            let fx = Project::new("net");
            let (link, file, scope, base): (_, _, &[&str], &[&str]) = if inline {
                let file = fx.proj.path().join("sh ared/x.toml");
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                let indented = held.replace("[network]", "[app.my.network]");
                let text = indented.replace("[fs]", "[app.my.fs]");
                std::fs::write(&file, format!("[app.my]\ncmd = \"true\"\n\n{text}")).unwrap();
                let link = fx.proj.path().join(".sbx.toml");
                std::os::unix::fs::symlink("sh ared/x.toml", &link).unwrap();
                assert!(fx.run(&["trust", "--yes"]).status.success(), "{at}");
                (link, file, &["-a", "my"], &["app", "my"])
            } else {
                let file = fx.config_home.path().join("dot files/global.toml");
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(&file, held).unwrap();
                let link = fx.config_home.path().join("sbx/sbx.toml");
                std::fs::create_dir_all(link.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&file, &link).unwrap();
                (link, file, &["-g"], &[])
            };
            let args = [&["config", words[0]][..], scope, &words[1..]].concat();
            let (named, _) = refused(&fx, &args, &link, &file);
            assert_eq!(
                named.contains(" -- "),
                words.contains(&"--"),
                "{at}: {named}"
            );
            let ran = in_a_shell(&fx, fx.scratch(), &named, "");
            let said = String::from_utf8_lossy(&ran.stderr);
            assert!(ran.status.success(), "{at}: {named}: {said}");
            assert!(is_link(&link), "{at}: the link was replaced");
            assert!(holds(&table_at(&file, base)), "{at}: {named}");
            if inline {
                let shown = fx.run(&["trust", "--show"]);
                let shown =
                    String::from_utf8_lossy(&[shown.stdout, shown.stderr].concat()).into_owned();
                assert!(
                    shown.contains(".sbx.toml is changed since it was trusted"),
                    "{at}: {shown}"
                );
            } else {
                assert!(!said.contains("trust"), "{at}: the global config: {said}");
            }
        }
    }

    // A global config whose file is not there yet, and one reached through a relative link to a
    // link: the command names the file from the root, and the editor writes through the link.
    for relative in [false, true] {
        let at = format!("relative {relative}");
        let fx = Project::new("net");
        let sbx = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(&sbx).unwrap();
        let file = fx.config_home.path().join("dot files/global.toml");
        let link = sbx.join("sbx.toml");
        if relative {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, held).unwrap();
            std::os::unix::fs::symlink("../dot files/global.toml", sbx.join("hop.toml")).unwrap();
            std::os::unix::fs::symlink("hop.toml", &link).unwrap();
        } else {
            std::os::unix::fs::symlink(&file, &link).unwrap();
        }
        let args = ["config", "set", "-g", "network.mode", "ask"];
        let (named, said) = refused(&fx, &args, &link, &file);
        assert!(
            said.contains(", the global config: sbx writes no config over a link"),
            "{at}: {said}"
        );
        let ran = in_a_shell(&fx, fx.scratch(), &named, "");
        assert!(
            ran.status.success(),
            "{at}: {named}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(is_link(&link), "{at}: the link was replaced");
        assert!(holds_mode(&file, "ask"), "{at}");
        let edited = in_a_shell(&fx, fx.scratch(), "sbx config edit -g", "gpu = false\n");
        assert!(
            edited.status.success(),
            "{at}: {}",
            String::from_utf8_lossy(&edited.stderr)
        );
        assert!(is_link(&link), "{at}: the editor replaced the link");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "gpu = false\n",
            "{at}"
        );
    }
    // The editor writes through a link whose file is not there yet, in a directory that is.
    let fx = Project::new("net");
    let file = fx.config_home.path().join("dot files/global.toml");
    let link = fx.config_home.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let edited = in_a_shell(&fx, fx.scratch(), "sbx config edit -g", "gpu = false\n");
    assert!(
        edited.status.success(),
        "{}",
        String::from_utf8_lossy(&edited.stderr)
    );
    assert!(is_link(&link), "the editor replaced the link");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "gpu = false\n");

    // An app's profile: the command names the key as the profile holds it, at its top level, with
    // no `--app` that would put it under an `[app.<name>]` of the profile.
    let fx = Project::new("net");
    let file = fx.scratch().join("x.toml");
    std::fs::write(&file, "cmd = [\"true\"]\n").unwrap();
    let link = fx.profile_path("x");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let args = ["config", "set", "-a", "x", "-g", "network", "ask"];
    let (named, said) = refused(&fx, &args, &link, &file);
    assert!(said.contains(", the profile of app `x`: "), "{said}");
    let ran = in_a_shell(&fx, fx.scratch(), &named, "");
    assert!(
        ran.status.success(),
        "{named}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "cmd = [\"true\"]\nnetwork = \"ask\"\n"
    );

    // A bundle, an egress group, and a project's config that leads to the global config are named
    // as what the loader reads them as.
    let fx = Project::new("net");
    fx.write_global("gpu = false\n");
    let global = fx.config_home.path().join("sbx/sbx.toml");
    std::os::unix::fs::symlink(&global, fx.proj.path().join(".sbx.toml")).unwrap();
    let out = fx.run(&["config", "set", "gpu", "true"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains(", the global config: "), "{said}");
    for (dir, named) in [
        ("bundles", ", bundle `b`: "),
        ("net-groups", ", egress group `b`: "),
    ] {
        let entry = fx.config_home.path().join("sbx").join(dir);
        std::fs::create_dir_all(&entry).unwrap();
        let file = fx.scratch().join(format!("{dir}.toml"));
        std::fs::write(&file, "").unwrap();
        let link = entry.join("b.toml");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let link = link.to_str().expect("a UTF-8 fixture path");
        let out = fx.run(&["config", "set", "-c", link, "env.A", "1"]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{dir}: {said}");
        assert!(said.contains(named), "{dir}: {said}");
    }
}

/// Whether the TOML file at `path` sets `network.mode` to `mode`.
fn holds_mode(path: &std::path::Path, mode: &str) -> bool {
    table_at(path, &["network"])["mode"].as_str() == Some(mode)
}

/// A rule verb never replaces a config that is a link, which would leave the file a launch reads
/// through it as it was: it is refused, the link and that file left alone, naming the editor
/// command that opens that file, where the rule is added by hand, since a rule verb takes no `-c`.
/// So for an egress, an exec and a path rule at `-g`, for an app's profile, and for a link whose
/// file is not there yet, which the editor creates. A bulk drain that would save its answers to a
/// link is refused before it drains anything, at `-g` as at the project. A project's config that
/// is a link and was never approved is refused for the link, before the trust the write would
/// need, which approving would not make writable; once approved, a drain that would save to it is
/// refused for the link alone.
#[test]
fn a_rule_verb_refuses_a_link_and_names_the_editor_for_the_file_it_leads_to() {
    // The command, the entry that is a link, and what the file it leads to holds, if it is there.
    let global = Some("[env]\nA = \"1\"\n");
    for (args, entry, held) in [
        (vec!["net", "allow", "a.example", "-g"], "sbx.toml", global),
        (vec!["proc", "deny", "curl", "-g"], "sbx.toml", global),
        (vec!["fs", "deny", "x", "-g"], "sbx.toml", global),
        (
            vec!["net", "allow", "a.example", "-a", "x", "-g"],
            "apps/x.toml",
            Some("cmd = \"true\"\n"),
        ),
        (vec!["net", "allow", "a.example", "-g"], "sbx.toml", None),
        (
            vec!["net", "pending", "allow", "--all", "--save", "-g"],
            "sbx.toml",
            global,
        ),
    ] {
        let at = format!("{args:?}, held {}", held.is_some());
        let fx = Project::new("net");
        let file = fx.config_home.path().join("dot files/f.toml");
        let link = fx.config_home.path().join("sbx").join(entry);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        if let Some(held) = held {
            std::fs::write(&file, held).unwrap();
        }
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let refused = fx.run(&args);
        let said = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{at}: {said}");
        assert!(
            said.contains("sbx writes no config over a link"),
            "{at}: {said}"
        );
        assert!(is_link(&link), "{at}: the link was replaced");
        assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), held, "{at}");
        if args[1] == "pending" {
            continue;
        }
        let edit = named_command(&said, "sbx config edit -c ");
        let body = "[network]\nmode = \"deny\"\nallow = [\"a.example\"]\n";
        let edited = in_a_shell(&fx, fx.scratch(), &edit, body);
        assert!(
            edited.status.success(),
            "{at}: {edit}: {}",
            String::from_utf8_lossy(&edited.stderr)
        );
        assert!(is_link(&link), "{at}: the editor replaced the link");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), body, "{at}");
    }

    let fx = Project::new("net");
    let shared = fx.proj.path().join("shared.toml");
    std::fs::write(&shared, "[env]\nA = \"1\"\n").unwrap();
    std::os::unix::fs::symlink("shared.toml", fx.proj.path().join(".sbx.toml")).unwrap();
    let refused = fx.run(&["net", "allow", "a.example"]);
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "project: {said}");
    assert!(
        said.contains("sbx writes no config over a link"),
        "project: {said}"
    );
    assert!(fx.run(&["trust", "--yes"]).status.success());
    let refused = fx.run(&["net", "pending", "allow", "--all", "--save"]);
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "project drain: {said}");
    assert!(
        said.contains("sbx writes no config over a link"),
        "project drain: {said}"
    );
}

/// Each command a refused write recommends reaches the file the write named. Run as a shell reads
/// it, the `unset` the refusal names takes the key at fault out of that file, and the `config edit`
/// it names opens that file, so the write refused before passes after, and the project's own
/// `.sbx.toml` is not touched by a write aimed elsewhere. Whatever the scope: the project, `-g`, a
/// global app's profile, an inline app of the project, a `-c` file whose path a shell would split,
/// and `-c` naming the global config. And whatever the fault: one whose own description names the
/// `unset` that repairs it (an unknown `[fs]` key), and one whose description does not (a secret
/// with no source), where only the end of the refusal names it. Every `unset` the refusal names is
/// the same command once its `<key>` is filled in. No recommended command carries `--trust`; the
/// one a refused `--trust` names instead, `sbx config edit --trust`, opens the file it refused.
#[test]
fn a_command_a_refusal_recommends_reaches_the_refused_file() {
    let commands = |err: &str| -> Vec<String> {
        err.split('`')
            .skip(1)
            .step_by(2)
            .filter(|span| span.starts_with("sbx config "))
            .map(str::to_string)
            .collect()
    };
    let faults = [
        ("[fs]\ndenny = [\".env\"]\n", "fs.denny"),
        ("[secret.GH]\nhosts = [\"api.github.com\"]\n", "secret.GH"),
    ];
    for (fault, fault_key) in faults {
        for row in 0..6 {
            for by_edit in [false, true] {
                let fx = Project::new("net");
                let project = fx.proj.path().join(".sbx.toml");
                let global = fx.config_home.path().join("sbx/sbx.toml");
                let spaced = fx.scratch().join("a b").join("x.toml");
                let spaced_arg = spaced.to_str().expect("a UTF-8 fixture path").to_string();
                let global_arg = global.to_str().expect("a UTF-8 fixture path").to_string();
                let app = "cmd = \"true\"\n";
                let inline = "[app.my]\ncmd = \"true\"\n";
                let (target, scope, faulty, clean, key): (_, Vec<&str>, String, &str, String) =
                    match row {
                        0 => (project.clone(), vec![], fault.into(), "", fault_key.into()),
                        1 => (
                            global.clone(),
                            vec!["-g"],
                            fault.into(),
                            "",
                            fault_key.into(),
                        ),
                        2 => (
                            fx.profile_path("my"),
                            vec!["--app", "my", "-g"],
                            format!("{app}{fault}"),
                            app,
                            fault_key.into(),
                        ),
                        3 => (
                            project.clone(),
                            vec!["--app", "my"],
                            format!("{inline}[app.my.{}", &fault[1..]),
                            inline,
                            format!("app.my.{fault_key}"),
                        ),
                        4 => (
                            spaced.clone(),
                            vec!["-c", &spaced_arg],
                            fault.into(),
                            "",
                            fault_key.into(),
                        ),
                        _ => (
                            global.clone(),
                            vec!["-c", &global_arg],
                            fault.into(),
                            "",
                            fault_key.into(),
                        ),
                    };
                let at = format!("{fault_key} row {row} by_edit {by_edit}");
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::write(&target, &faulty).unwrap();
                let write = [&["config", "set", "gpu", "true"][..], &scope].concat();
                let refused = fx.run(&write);
                let err = String::from_utf8_lossy(&refused.stderr);
                assert!(!refused.status.success(), "{at}: {err}");
                let said = commands(&err);
                assert!(
                    said.iter().all(|c| !c.contains("--trust")),
                    "{at}: {said:?}"
                );
                let unsets: Vec<String> = said
                    .iter()
                    .filter(|c| c.starts_with("sbx config unset "))
                    .map(|c| c.replace("<key>", &key))
                    .collect();
                let tail = said.iter().any(|c| c.starts_with("sbx config unset <key>"));
                let edit = said.iter().find(|c| c.starts_with("sbx config edit"));
                let (true, Some(edit)) = (tail, edit) else {
                    panic!("{at}: no unset and edit recommended: {err}");
                };
                assert!(unsets.iter().all(|c| *c == unsets[0]), "{at}: {unsets:?}");
                run_as_a_shell_reads_it(&fx, if by_edit { edit } else { &unsets[0] }, clean, &at);
                let again = fx.run(&write);
                assert!(
                    again.status.success(),
                    "{at}: {}",
                    String::from_utf8_lossy(&again.stderr)
                );
                if target != project {
                    assert!(!project.exists(), "{at}: the project was written");
                }
            }
        }
    }
    // A refused `--trust` needs a file a launch reads a marker for: a project's config.
    let fx = Project::new("net");
    let spaced = fx.scratch().join("a b").join(".sbx.toml");
    std::fs::create_dir_all(spaced.parent().unwrap()).unwrap();
    std::fs::write(&spaced, "gpu = false\n").unwrap();
    let spaced_arg = spaced.to_str().expect("a UTF-8 fixture path");
    let refused = fx.run(&["config", "set", "gpu", "true", "-c", spaced_arg, "--trust"]);
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{err}");
    assert!(
        err.contains(&format!("`sbx config edit --trust -c '{spaced_arg}'`")),
        "{err}"
    );
}

/// A rule written to an app's profile is weighed against the configuration the profile sits on, the
/// global one, and not against what the project of the current directory gives the app: the same
/// command gets the same answer and leaves the same profile from a project and from outside one.
/// The app then runs under the posture it had, or the one the answer names. From the project, a
/// note is added when its overlay leaves the `deny` behind, which changes nothing of the answer.
#[test]
fn a_rule_for_a_profile_is_weighed_without_the_project_it_is_written_from() {
    let mine = |posture: &str| format!("[app.my]\ncmd = \"x\"\nnetwork = \"{posture}\"\n");
    // The global posture, the project's text, the verbs whose rule is written, and whether it finds
    // a posture to join.
    for (global, project, writes, joins) in [
        ("shared", mine("deny"), &["allow"][..], false),
        ("deny", mine("shared"), &["allow", "deny", "mute"], true),
        (
            "allow",
            "network = \"none\"\n".to_string(),
            &["allow"],
            true,
        ),
    ] {
        for verb in ["allow", "deny", "mute"] {
            let at = format!("{verb} over {global}");
            let write = |text: &str| {
                let fx = Project::new("net");
                fx.write_global(&format!("network = \"{global}\"\n"));
                fx.write_profile("my", "cmd = \"x\"\n");
                if !text.is_empty() {
                    fx.write_project(text);
                    assert!(fx.run(&["trust", "--yes"]).status.success());
                }
                let out = fx.run(&["net", verb, "e.test", "-a", "my", "-g"]);
                let home = fx.config_home.path().display().to_string();
                let said = String::from_utf8_lossy(&out.stdout).into_owned()
                    + &String::from_utf8_lossy(&out.stderr);
                let opened = denies_not_reaching(&said).map(|(line, _)| format!("{line}\n"));
                let opens = text.contains("shared") && verb == "deny" && writes.contains(&verb);
                assert_eq!(opened.is_some(), opens, "{at}: {said}");
                let said = said.replace(&opened.unwrap_or_default(), "");
                let profile = std::fs::read_to_string(fx.profile_path("my")).unwrap();
                (out.status.code(), said.replace(&home, "~"), profile)
            };
            let (code, said, profile) = write(&project);
            assert_eq!((code, said.clone(), profile.clone()), write(""), "{at}");
            assert_eq!(code == Some(0), writes.contains(&verb), "{at}: {said}");
            assert_eq!(
                profile.contains("mode = \"deny\""),
                !joins && verb == "allow",
                "{at}: {profile}"
            );
        }
    }
}

/// The command a rule verb's refusal recommends reaches the file the rule verb named, though the
/// verb spells the app with `-a` and the config verbs with `--app`: `sbx net deny` where neither
/// the file nor what an app inherits holds a filtering posture names the `sbx config set network
/// allow` that gives the file one, and once that command has run as a shell reads it, the same `sbx
/// net deny` passes, with the project's own `.sbx.toml` untouched.
#[test]
fn a_command_a_rule_verb_refusal_recommends_reaches_the_refused_file() {
    for (scope, body) in [
        (&["-g"][..], "gpu = true\n"),
        (&["-a", "my", "-g"][..], "cmd = \"true\"\n"),
    ] {
        let fx = Project::new("net");
        let project = fx.proj.path().join(".sbx.toml");
        let target = if scope.len() == 1 {
            fx.config_home.path().join("sbx/sbx.toml")
        } else {
            fx.profile_path("my")
        };
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, body).unwrap();
        if scope.len() > 1 {
            std::fs::write(
                fx.config_home.path().join("sbx/sbx.toml"),
                "network = \"shared\"\n",
            )
            .unwrap();
        }
        let write = [&["net", "deny", "evil.example"][..], scope].concat();
        let refused = fx.run(&write);
        let err = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{scope:?}: {err}");
        let Some(command) = err
            .split('`')
            .skip(1)
            .step_by(2)
            .find(|span| span.starts_with("sbx config set network "))
        else {
            panic!("{scope:?}: no posture command recommended: {err}");
        };
        run_as_a_shell_reads_it(&fx, command, "", &format!("{scope:?}"));
        let again = fx.run(&write);
        assert!(
            again.status.success(),
            "{scope:?} {command}: {}",
            String::from_utf8_lossy(&again.stderr)
        );
        assert!(
            !project.exists(),
            "{scope:?} {command}: the project was written"
        );
    }
}

/// What a note of `err` says of `deny` rules that do not reach a posture laid over theirs: the line
/// and the commands it names. Panics when more than one line says it.
#[track_caller]
fn denies_not_reaching(err: &str) -> Option<(&str, Vec<&str>)> {
    let mut lines = err
        .lines()
        .filter(|l| l.contains("posture laid over this one"));
    let line = lines.next()?;
    assert!(lines.next().is_none(), "{err}");
    let spans = line.split('`').skip(1).step_by(2);
    Some((line, spans.filter(|s| s.starts_with("sbx ")).collect()))
}

/// A `deny` added to one config file does not close its host for what lays a `network` of its own
/// over it: the project and the profiles over the global config, the profiles over a project, a
/// project's overlay over a profile. The write names each, with the command that adds the rule
/// there, which run as a shell reads it closes the host for it as well.
#[test]
fn a_deny_names_what_it_does_not_reach_and_the_command_that_does() {
    let opens = "network = \"allow\"\n";
    let table = "[network]\nmode = \"allow\"\n";
    let overlay = "[app.my]\nnetwork = \"allow\"\n";
    for (project, profile, write, whom, commands) in [
        (
            opens,
            opens,
            &["-g"][..],
            "this project and the app `my`: ",
            &[
                "sbx net deny https://bad.test",
                "sbx net deny https://bad.test -a my -g",
            ][..],
        ),
        (
            "gpu = false\n",
            opens,
            &["-g"],
            "the app `my`: ",
            &["sbx net deny https://bad.test -a my -g"],
        ),
        (
            opens,
            "",
            &["-g"],
            "this project: ",
            &["sbx net deny https://bad.test"],
        ),
        (
            table,
            opens,
            &[],
            "the app `my`: ",
            &["sbx net deny https://bad.test -a my -g"],
        ),
        (
            overlay,
            "[network]\nmode = \"allow\"\ndeny = [\"old.test\"]\n",
            &["-a", "my", "-g"],
            "this app in this project: ",
            &["sbx net deny https://bad.test -a my"],
        ),
    ] {
        let at = format!("{project:?}, {profile:?}, {write:?}");
        let fx = Project::new("net");
        let global = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(global.join("apps")).unwrap();
        std::fs::write(global.join("sbx.toml"), table).unwrap();
        std::fs::write(
            global.join("apps/my.toml"),
            format!("cmd = \"x\"\n{profile}"),
        )
        .unwrap();
        fx.write_project(project);
        assert!(fx.run(&["trust", "--yes"]).status.success(), "{at}");
        let out = fx.run(&[&["net", "deny", "bad.test"], write].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{at}: {err}");
        let Some((line, named)) = denies_not_reaching(&err) else {
            panic!("{at}: nothing said: {err}");
        };
        assert!(
            line.contains(&format!("{whom}`https://bad.test`")),
            "{at}: {line}"
        );
        assert_eq!(named, commands, "{at}: {line}");
        for command in named {
            run_as_a_shell_reads_it(&fx, command, "", &at);
        }
        // A rule of the app alone is not one of the project's.
        let views = [&["net", "rules", "--app", "my"][..], &["net", "rules"]];
        for rules in &views[..if write.contains(&"my") { 1 } else { 2 }] {
            let out = fx.run(rules);
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(
                said.contains("deny  https://bad.test"),
                "{at} {rules:?}: {said}"
            );
        }
    }
}

/// Under `network = "shared"`, which reads no rule, `sbx net deny` is refused: the note of a `deny`
/// that does not reach it names no command, and says to change the posture first. What filters
/// beside it keeps its own note and its command.
#[test]
fn a_deny_over_a_shared_network_names_no_command_that_is_refused_there() {
    let opens = "network = \"allow\"\n";
    let shared = "network = \"shared\"\n";
    for (project, profile, write, whom, there, filtered) in [
        (shared, "", &["-g"][..], "this project: ", &[][..], None),
        (
            opens,
            shared,
            &[],
            "the app `my`: ",
            &["-a", "my", "-g"],
            None,
        ),
        (
            "[app.my]\nnetwork = \"shared\"\n",
            opens,
            &["-a", "my", "-g"],
            "this app in this project: ",
            &["-a", "my"],
            None,
        ),
        (
            opens,
            shared,
            &["-g"],
            "the app `my`: ",
            &["-a", "my", "-g"],
            Some("sbx net deny https://bad.test"),
        ),
    ] {
        let at = format!("{project:?}, {profile:?}, {write:?}");
        let fx = Project::new("net");
        fx.write_global("[network]\nmode = \"allow\"\n");
        fx.write_profile("my", &format!("cmd = \"x\"\n{profile}"));
        fx.write_project(project);
        assert!(fx.run(&["trust", "--yes"]).status.success(), "{at}");
        let out = fx.run(&[&["net", "deny", "bad.test"], write].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{at}: {err}");
        let (open, rest): (Vec<&str>, Vec<&str>) = err
            .lines()
            .filter(|l| l.contains("posture laid over this one"))
            .partition(|l| l.contains("`shared` reads no rule"));
        let [open] = open[..] else {
            panic!("{at}: not one line for `shared`: {err}");
        };
        assert!(
            open.contains(&format!("{whom}`https://bad.test`")) && !open.contains("`sbx "),
            "{at}: {open}"
        );
        let refused = fx.run(&[&["net", "deny", "bad.test"], there].concat());
        assert!(!refused.status.success(), "{at}: the rule is taken there");
        assert_eq!(rest.len(), usize::from(filtered.is_some()), "{at}: {err}");
        for (line, command) in rest.iter().zip(filtered) {
            let (_, named) = denies_not_reaching(line).unwrap();
            assert_eq!(named, [command], "{at}: {line}");
        }
    }
}

/// A `deny` that reaches every launch from here is written with no note: what lies over it lays no
/// posture, or one that takes it up, closes the host itself or admits nothing. Neither is a project
/// not approved, whose posture no launch applies, nor a rule the file already held, nor an `allow`.
/// An app the same file declares is named by the note of its own table, and not again.
#[test]
fn a_deny_that_reaches_every_launch_is_written_without_a_note() {
    let open = "network = \"allow\"\n";
    let held = "[network]\nmode = \"allow\"\ndeny = [\"bad.test\"]\n";
    let table = "[network]\nmode = \"allow\"\n";
    for (global, project, trusted, profile, write) in [
        (
            table,
            "gpu = false\n",
            true,
            "",
            &["net", "deny", "bad.test", "-g"][..],
        ),
        (
            table,
            "gpu = false\n",
            true,
            "network = \"none\"\n",
            &["net", "deny", "bad.test", "-g"],
        ),
        (table, held, true, "", &["net", "deny", "bad.test", "-g"]),
        (
            table,
            "[network]\nmode = \"allow\"\ndeny = [\"*.test\"]\n",
            true,
            "",
            &["net", "deny", "bad.test", "-g"],
        ),
        (table, open, false, "", &["net", "deny", "bad.test", "-g"]),
        (held, open, true, open, &["net", "deny", "bad.test", "-g"]),
        (table, open, true, open, &["net", "allow", "bad.test", "-g"]),
        (
            table,
            "[network]\nmode = \"allow\"\n[app.my]\nnetwork = \"allow\"\n",
            true,
            "",
            &["net", "deny", "bad.test"],
        ),
    ] {
        let at = format!("{global:?}, {project:?}, {profile:?}, {write:?}");
        let fx = Project::new("net");
        let dir = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(dir.join("apps")).unwrap();
        std::fs::write(dir.join("sbx.toml"), global).unwrap();
        std::fs::write(dir.join("apps/my.toml"), format!("cmd = \"x\"\n{profile}")).unwrap();
        fx.write_project(project);
        if trusted {
            assert!(fx.run(&["trust", "--yes"]).status.success(), "{at}");
        }
        let out = fx.run(write);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{at}: {err}");
        assert_eq!(denies_not_reaching(&err), None, "{at}");
    }
}

/// The note stays one line, whatever it has to name: past three apps the others are counted, and
/// several rules or apps are named by a command to fill in. A drain that saves several rules says
/// it once for all of them, those it saved before it stopped included, and an edit of the global
/// config says it as the rule verbs do.
#[test]
fn a_deny_that_reaches_few_launches_is_noted_on_one_line() {
    let fx = Project::new("net");
    let dir = fx.config_home.path().join("sbx");
    std::fs::create_dir_all(dir.join("apps")).unwrap();
    let table = "[network]\nmode = \"allow\"\n";
    std::fs::write(dir.join("sbx.toml"), table).unwrap();
    for app in ["a", "b", "c", "d", "e"] {
        let profile = "cmd = \"x\"\nnetwork = \"allow\"\n";
        std::fs::write(dir.join(format!("apps/{app}.toml")), profile).unwrap();
    }
    let apps = "the apps `a`, `b`, `c` (and 2 more): ";
    let pid = std::process::id();
    let session = StandIn::serve(
        &fx,
        pid,
        &[
            "answered host=x.test\nanswered host=y.test\nanswered host=z.test\nok\n",
            "answered host=p.test\nanswered host=*\nanswered host=q.test\nok\n",
        ],
    );
    let drain = ["net", "pending", "deny", "--all", "--save", "-g"];
    let three = "`https://x.test`, `https://y.test`, `https://z.test`";
    let one = fx.run(&["net", "deny", "bad.test", "-g"]);
    let all = fx.run(&drain);
    let stopped = fx.run(&drain);
    session.asked();
    let edited = format!("{table}deny = [\"edited.test\"]\n");
    let edited_to = fx.scratch().join("edited.toml");
    std::fs::write(&edited_to, edited).unwrap();
    let edit = fx
        .cmd(&["config", "edit", "-g"])
        .env("VISUAL", format!("cp {}", common::sh(&edited_to)))
        .output()
        .expect("spawn sbx");
    for (out, code, rules, command) in [
        (
            one,
            0,
            "`https://bad.test`",
            "sbx net deny https://bad.test -a <app> -g",
        ),
        (all, 0, three, "sbx net deny <rule> -a <app> -g"),
        (
            stopped,
            2,
            "`https://p.test`",
            "sbx net deny https://p.test -a <app> -g",
        ),
        (
            edit,
            0,
            "`https://edited.test`",
            "sbx net deny https://edited.test -a <app> -g",
        ),
    ] {
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{err}");
        let Some((line, named)) = denies_not_reaching(&err) else {
            panic!("nothing said: {err}");
        };
        assert!(line.contains(&format!("{apps}{rules}. ")), "{line}");
        assert_eq!(named, [command], "{line}");
    }
}

/// A rule saved with an answer goes to the project of the session answered, which may not be the
/// one the user stands in. What is said of it then names that project's file, and each command a
/// refusal recommends reaches it from where the user stands: the posture a deny needs, the trust of
/// a config never approved, and the config to create beside a mise file. The last one writes the
/// rule itself, since the request answered is no longer there to answer again, and when that one is
/// refused for a reason of its own, it names what to do where it took the user. Run in turn as a
/// shell reads them, they write it, and the project the user stands in is left alone.
#[test]
fn a_save_into_another_project_recommends_commands_that_reach_it() {
    let pid = std::process::id();
    for (held, mise, trusted, verb) in [
        (Some("network = \"deny\"\n"), false, true, "allow"),
        (Some("network = \"deny\"\n"), false, false, "allow"),
        (Some("gpu = false\n"), false, true, "deny"),
        (None, true, false, "allow"),
        (None, true, false, "deny"),
    ] {
        let at = format!("{verb} over {held:?}, mise file: {mise}, trusted: {trusted}");
        let fx = Project::new("net");
        let other = fx.scratch().join("a b");
        std::fs::create_dir_all(&other).unwrap();
        let config = other.canonicalize().unwrap().join(".sbx.toml");
        if let Some(text) = held {
            std::fs::write(&config, text).unwrap();
        }
        if mise {
            std::fs::write(other.join("mise.toml"), "[tools]\n").unwrap();
        }
        if trusted {
            assert!(
                fx.run_in(&other, &["trust", "--yes"]).status.success(),
                "{at}"
            );
        }
        common::write_session_record(fx.data_home.path(), pid, "run", config.parent().unwrap());
        let session = StandIn::serve(
            &fx,
            pid,
            &[
                "pending seq=1 port=8443 waiting=3 host=e.test path=/\nok\n",
                "ok host=e.test count=1\n",
            ],
        );
        let out = fx.run(&["net", "pending", verb, &format!("{pid}.1"), "--save"]);
        session.asked();
        let said = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), trusted && verb == "allow", "{at}");
        if out.status.success() {
            assert!(said.contains(&config.display().to_string()), "{at}: {said}");
        } else {
            assert!(!err.contains("retry"), "{at}: {err}");
            let commands = |said: &str| -> Vec<String> {
                said.split('`')
                    .skip(1)
                    .step_by(2)
                    .filter_map(|span| match span.split(' ').next() {
                        Some("touch") => Some(span.to_string()),
                        Some("sbx") if span.starts_with("sbx trust ") => {
                            Some(format!("{span} --yes"))
                        }
                        Some("sbx" | "cd") => Some(span.to_string()),
                        _ => None,
                    })
                    .collect()
            };
            let mut todo = commands(&err);
            let rule = todo.pop().expect("a command that writes the rule");
            for command in &todo {
                run_as_a_shell_reads_it(&fx, command, "", &at);
            }
            let ran = in_a_shell(&fx, fx.proj.path(), &rule, "");
            if !ran.status.success() {
                for command in commands(&String::from_utf8_lossy(&ran.stderr)) {
                    let ran = in_a_shell(&fx, &other, &command, "");
                    let err = String::from_utf8_lossy(&ran.stderr);
                    assert!(ran.status.success(), "{at}: {command}: {err}");
                }
                run_as_a_shell_reads_it(&fx, &rule, "", &at);
            }
        }
        let written = std::fs::read_to_string(&config).unwrap();
        assert!(
            written.contains(&format!("{verb} = [\"e.test:8443\"]")),
            "{at}: {written}"
        );
        assert!(
            !fx.proj.path().join(".sbx.toml").exists(),
            "{at}: the project the user stands in was written"
        );
    }
}

/// A saved answer decides the request it answered in the launches to come. An app reads a rule that
/// names no method as its `default_methods`, whether the rule is its own or its project's, so one
/// saved for another method names them all. A request parks inside TLS whatever its port, so a rule
/// for port 80 names that port, and not the `http://` plane. A save that is refused names the
/// command that writes the same rule.
#[test]
fn a_saved_answer_decides_its_request_in_the_launches_to_come() {
    let pid = std::process::id();
    let own = "cmd = \"demo\"\nnetwork = \"ask\"\n";
    let reads_all = "cmd = \"demo\"\n[network]\nmode = \"ask\"\ndefault_methods = [\"*\"]\n";
    let under_project = "cmd = \"demo\"\n";
    let mut missed = Vec::new();
    for (app, verb, method, port, rule) in [
        (None, "allow", "POST", 443, "api.test"),
        (None, "allow", "GET", 80, "api.test:80"),
        (None, "deny", "GET", 80, "api.test:80"),
        (Some(own), "allow", "GET", 443, "api.test"),
        (Some(own), "allow", "POST", 443, "{*} api.test"),
        (Some(own), "allow", "POST", 80, "{*} api.test:80"),
        (Some(own), "deny", "POST", 443, "api.test"),
        (Some(reads_all), "allow", "POST", 443, "api.test"),
        (Some(under_project), "allow", "POST", 443, "{*} api.test"),
    ] {
        for trusted in [true, false] {
            let at = format!("{verb} {method} on {port} for {app:?}, trusted: {trusted}");
            let fx = Project::new("net");
            fx.write_project("network = \"ask\"\n");
            if trusted {
                fx.run_ok(&["trust", "--yes"]);
            }
            let runtime = match app {
                Some(profile) => {
                    fx.write_profile("demo", profile);
                    "global-app:demo"
                }
                None => "project",
            };
            let project = fx.proj.path().canonicalize().unwrap();
            common::write_session_record(fx.data_home.path(), pid, runtime, &project);
            let parked = format!(
                "pending seq=1 port={port} waiting=3 host=api.test method={method} path=/v1\nok\n"
            );
            let session = StandIn::serve(&fx, pid, &[&parked, "ok host=api.test count=1\n"]);
            let id = format!("{pid}.1");
            // The rule of an app that runs under its project's policy is saved there.
            let scope: &[&str] = match app {
                Some(profile) if profile != under_project => &["-a", "demo"],
                _ => &[],
            };
            let out = fx.run(&[&["net", "pending", verb, &id, "--save"], scope].concat());
            session.asked();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.success(), trusted, "{at}: {err}");
            if !trusted {
                let command = err
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .find(|span| span.starts_with("sbx net "))
                    .unwrap_or_else(|| panic!("{at}: no command in {err}"));
                fx.run_ok(&["trust", "--yes"]);
                run_as_a_shell_reads_it(&fx, command, "", &at);
            }
            let written = std::fs::read_to_string(project.join(".sbx.toml")).unwrap();
            let url = format!("https://api.test:{port}/v1");
            let mut test = vec!["test", "net", "--method", method, &url];
            if app.is_some() {
                test.extend(["--app", "demo"]);
            }
            let tested = fx.run(&test);
            let said = String::from_utf8_lossy(&tested.stdout);
            let decided = if verb == "allow" { "ALLOWED" } else { "DENIED" };
            if !written.contains(&format!("{verb} = [\"{rule}\"]")) || !said.contains(decided) {
                missed.push(format!("{at}:\n{written}{said}"));
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n---\n"));
}

/// A saved answer goes to the rules that the launches of the app that asked read, though no `-a`
/// names it: its own `[network]` where it has one, in the project or in its profile as the scope
/// says, and its project's where it has none. The rules it already had stay. An answer by id and a
/// drain save the same rule.
#[test]
fn a_saved_answer_lands_where_the_app_that_asked_reads_it() {
    let pid = std::process::id();
    let own = "cmd = \"demo\"\n[network]\nmode = \"ask\"\nallow = [\"old.test\"]\n";
    let inline = "[app.demo]\ncmd = \"demo\"\n[app.demo.network]\nmode = \"ask\"\n\
                  allow = [\"old.test\"]\n";
    let shared = "network = \"ask\"\n";
    let under = "[network]\nmode = \"ask\"\nallow = [\"old.test\"]\n";
    let bare = "cmd = \"demo\"\n";
    let (project, profile) = (".sbx.toml", "demo.toml");
    let mut missed = Vec::new();
    for (app, config, scope, verb, method, port, file, rule) in [
        (
            Some(own),
            shared,
            "-l",
            "allow",
            "GET",
            443,
            project,
            "api.test",
        ),
        (
            Some(own),
            shared,
            "-l",
            "allow",
            "POST",
            8443,
            project,
            "{*} api.test:8443",
        ),
        (
            Some(own),
            shared,
            "-l",
            "deny",
            "POST",
            443,
            project,
            "api.test",
        ),
        (
            Some(own),
            shared,
            "-g",
            "allow",
            "POST",
            443,
            profile,
            "{*} api.test",
        ),
        (
            Some(own),
            shared,
            "-g",
            "deny",
            "GET",
            8443,
            profile,
            "api.test:8443",
        ),
        (
            Some(own),
            "gpu = false\n",
            "-l",
            "allow",
            "GET",
            443,
            project,
            "api.test",
        ),
        (
            None,
            inline,
            "-l",
            "allow",
            "POST",
            443,
            project,
            "{*} api.test",
        ),
        (
            Some(bare),
            under,
            "-l",
            "allow",
            "POST",
            8443,
            project,
            "{*} api.test:8443",
        ),
    ] {
        for drained in [false, true] {
            let at = format!(
                "{verb} {method} on {port} {scope}, drained: {drained}, of {app:?} over {config:?}"
            );
            let fx = Project::new("net");
            fx.write_project(config);
            fx.run_ok(&["trust", "--yes"]);
            if let Some(app) = app {
                fx.write_profile("demo", app);
            }
            let root = fx.proj.path().canonicalize().unwrap();
            common::write_session_record(fx.data_home.path(), pid, "global-app:demo", &root);
            let id = format!("{pid}.1");
            let (which, replies): (&str, &[String]) = match drained {
                false => (
                    &id,
                    &[
                        format!(
                            "pending seq=1 port={port} waiting=3 host=api.test method={method} \
                             path=/v1\nok\n"
                        ),
                        "ok host=api.test count=1\n".to_string(),
                    ],
                ),
                true => (
                    "--all",
                    &[format!(
                        "answered host=api.test port={port} method={method}\nok\n"
                    )],
                ),
            };
            let replies: Vec<&str> = replies.iter().map(String::as_str).collect();
            let session = StandIn::serve(&fx, pid, &replies);
            let out = fx.run(&["net", "pending", verb, which, "--save", scope]);
            session.asked();
            let err = String::from_utf8_lossy(&out.stderr);
            let written = match file {
                ".sbx.toml" => std::fs::read_to_string(root.join(file)).unwrap(),
                _ => std::fs::read_to_string(fx.profile_path("demo")).unwrap(),
            };
            let tested = |method: &str, url: &str| {
                let tested = fx.run(&["test", "net", "--method", method, url, "--app", "demo"]);
                String::from_utf8_lossy(&tested.stdout).into_owned()
            };
            let said = tested(method, &format!("https://api.test:{port}/v1"));
            let kept = tested("GET", "https://old.test/");
            let decided = if verb == "allow" { "ALLOWED" } else { "DENIED" };
            if !out.status.success()
                || !written.contains(&format!("\"{rule}\""))
                || !said.contains(decided)
                || !kept.contains("ALLOWED")
            {
                missed.push(format!("{at}:\n{err}{written}{said}{kept}"));
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n---\n"));
}

/// A drain of several sessions saves each answer where the launches of the session it was given to
/// read it: the app with a `[network]` of its own, the app that runs under its project's, and the
/// project itself, each with the methods it reads a rule under. One destination asked under several
/// methods takes one rule, which decides them all.
#[test]
fn a_drain_saves_each_answer_where_the_session_it_was_given_to_reads_it() {
    let fx = Project::new("net");
    fx.write_project("network = \"ask\"\n");
    fx.run_ok(&["trust", "--yes"]);
    fx.write_profile("own", "cmd = \"x\"\nnetwork = \"ask\"\n");
    fx.write_profile("under", "cmd = \"x\"\n");
    let root = fx.proj.path().canonicalize().unwrap();
    let sessions: Vec<_> = [
        (
            "global-app:own",
            "answered host=own.test port=443 method=GET\n\
             answered host=own.test port=443 method=POST\n\
             answered host=own.test port=8443 method=GET\nok\n",
        ),
        (
            "global-app:under",
            "answered host=under.test port=443 method=PUT\nok\n",
        ),
        (
            "project",
            "answered host=bare.test port=80 method=POST\nok\n",
        ),
    ]
    .into_iter()
    .map(|(runtime, reply)| live_session(&fx, runtime, &root, reply))
    .collect();
    let out = fx.run(&["net", "pending", "allow", "--all", "--save"]);
    for (session, _process) in sessions {
        session.asked();
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{err}");
    assert!(!said.contains("covers port 443"), "{said}");
    assert!(
        said.contains("saved 2 allow rule(s) to the project config (app `own`)")
            && said.contains("saved 2 allow rule(s) to the project config (re-trusted)"),
        "{said}"
    );
    let written = std::fs::read_to_string(root.join(".sbx.toml")).unwrap();
    let undecided: Vec<String> = [
        (Some("own"), "GET", "https://own.test/"),
        (Some("own"), "POST", "https://own.test/"),
        (Some("own"), "GET", "https://own.test:8443/"),
        (Some("under"), "PUT", "https://under.test/"),
        (None, "POST", "https://bare.test:80/"),
    ]
    .into_iter()
    .filter_map(|(app, method, url)| {
        let mut args = vec!["test", "net", "--method", method, url];
        args.extend(app.into_iter().flat_map(|app| ["--app", app]));
        let said = String::from_utf8_lossy(&fx.run(&args).stdout).into_owned();
        (!said.contains("ALLOWED")).then(|| format!("{args:?}: {said}"))
    })
    .collect();
    assert!(undecided.is_empty(), "{written}\n{}", undecided.join("\n"));
    let rules = written.matches("own.test\"").count();
    assert_eq!(rules, 1, "one rule for the two methods: {written}");
}

/// An app whose `[network]` does not take a rule stops at that rule for itself alone: the rules of
/// the other sessions are saved, whichever was answered first. The drain fails, and what it says is
/// left to write names the app those rules go to, which was not typed. Run as a shell reads it, the
/// command writes the rule there.
#[test]
fn a_drain_saves_the_rules_of_the_others_when_one_app_takes_none() {
    let own = (
        "global-app:own",
        "answered host=a.test port=443 method=GET\n\
         answered host=* port=443 method=GET\n\
         answered host=later.test port=443 method=GET\nok\n",
    );
    let project = (
        "project",
        "answered host=bare.test port=443 method=GET\nok\n",
    );
    for order in [[own, project], [project, own]] {
        let at = format!("{} first", order[0].0);
        let fx = Project::new("net");
        fx.write_project("network = \"ask\"\n");
        fx.run_ok(&["trust", "--yes"]);
        fx.write_profile("own", "cmd = \"x\"\nnetwork = \"ask\"\n");
        let root = fx.proj.path().canonicalize().unwrap();
        let sessions = order.map(|(runtime, reply)| live_session(&fx, runtime, &root, reply));
        let out = fx.run(&["net", "pending", "allow", "--all", "--save"]);
        for (session, _process) in sessions {
            session.asked();
        }
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{at}: {err}");
        assert!(
            err.contains("answered 3 request(s), saved 1 of 3 rule(s), then stopped"),
            "{at}: {err}"
        );
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            said.contains("saved 1 allow rule(s) to the project config (re-trusted)"),
            "{at}: {said}"
        );
        let left: Vec<&str> = err
            .split('`')
            .skip(1)
            .step_by(2)
            .filter(|span| span.starts_with("sbx net "))
            .collect();
        assert_eq!(left, ["sbx net allow later.test -a own"], "{at}: {err}");
        run_as_a_shell_reads_it(&fx, left[0], "", &at);
        for args in [
            &["test", "net", "https://bare.test/"][..],
            &["test", "net", "https://a.test/", "--app", "own"],
            &["test", "net", "https://later.test/", "--app", "own"],
        ] {
            let said = String::from_utf8_lossy(&fx.run(args).stdout).into_owned();
            assert!(said.contains("ALLOWED"), "{at}: {args:?}: {said}");
        }
    }
}

/// A drain that would save to the profile of an app nobody named, which is a link sbx writes nothing
/// over, is refused before any session is asked: an answer could not be taken back.
#[test]
fn a_drain_that_would_save_to_a_linked_profile_answers_nothing() {
    let fx = Project::new("net");
    let file = fx.scratch().join("own.toml");
    std::fs::write(&file, "cmd = \"x\"\nnetwork = \"ask\"\n").unwrap();
    let link = fx.profile_path("own");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let root = fx.proj.path().canonicalize().unwrap();
    let sessions = ["global-app:own", "project"]
        .map(|runtime| live_session(&fx, runtime, &root, "answered host=a.test\nok\n"));
    let out = fx.run(&["net", "pending", "allow", "--all", "--save", "-g"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("sbx writes no config over a link"), "{err}");
    for (session, _process) in sessions {
        assert!(session.left_alone(), "{err}");
    }
}

/// A session of `runtime` running in `project`, which gives `reply` to the one drain it is asked
/// for. Its process is one of its own, so several stand at once.
fn live_session(
    fx: &Project,
    runtime: &str,
    project: &std::path::Path,
    reply: &str,
) -> (StandIn, Reaped) {
    let sleep = std::process::Command::new("sleep").arg("120").spawn();
    let process = Reaped(sleep.expect("spawn sleep"));
    let pid = process.0.id();
    common::write_session_record(fx.data_home.path(), pid, runtime, project);
    (StandIn::serve(fx, pid, &[reply]), process)
}

/// A save says that the rule it wrote does not decide the request it answered, where no rule of the
/// scope it was given can: the project's own `[network]` replaces the global one, and an app that
/// the project declares reads nothing global. The command it names tells what decides instead. A
/// rule that decides the request is saved with no such line.
#[test]
fn a_save_says_when_its_rule_leaves_the_request_undecided() {
    let pid = std::process::id();
    let ask = "network = \"ask\"\n";
    let inline = "[app.demo]\ncmd = \"demo\"\n[app.demo.network]\nmode = \"ask\"\n";
    for (runtime, config, scope, undecided) in [
        ("project", ask, "-g", true),
        ("project", ask, "-l", false),
        ("project", "gpu = false\n", "-g", false),
        ("project-app:demo", inline, "-g", true),
        ("project-app:demo", inline, "-l", false),
    ] {
        for drained in [false, true] {
            let at = format!("{runtime} {scope}, drained: {drained}, over {config:?}");
            let fx = Project::new("net");
            fx.write_project(config);
            fx.run_ok(&["trust", "--yes"]);
            let root = fx.proj.path().canonicalize().unwrap();
            common::write_session_record(fx.data_home.path(), pid, runtime, &root);
            let id = format!("{pid}.1");
            let (which, replies): (&str, &[&str]) = match drained {
                false => (
                    &id,
                    &[
                        "pending seq=1 port=8443 waiting=3 host=api.test method=POST path=/v1\nok\n",
                        "ok host=api.test count=1\n",
                    ],
                ),
                true => (
                    "--all",
                    &["answered host=api.test port=8443 method=POST\nok\n"],
                ),
            };
            let session = StandIn::serve(&fx, pid, replies);
            let out = fx.run(&["net", "pending", "allow", which, "--save", scope]);
            session.asked();
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{at}: {err}");
            let told = err
                .split('`')
                .skip(1)
                .step_by(2)
                .find(|span| span.starts_with("sbx test net "));
            assert_eq!(told.is_some(), undecided, "{at}: {err}");
            if let Some(command) = told {
                let ran = in_a_shell(&fx, &root, command, "");
                let said = String::from_utf8_lossy(&ran.stdout);
                assert!(command.contains("--method POST"), "{at}: {command}");
                assert!(
                    said.contains("WOULD ASK"),
                    "{at}: {command}: {said}{}",
                    String::from_utf8_lossy(&ran.stderr)
                );
            }
            assert!(
                !fx.profile_path("demo").exists(),
                "{at}: a profile was made of an app the project declares"
            );
        }
    }
}

/// A launch stops on a `deny` that references a group whose file has a key sbx does not know, and
/// the command its refusal names, `sbx net groups <name>`, says which.
#[test]
fn a_group_left_short_by_an_unknown_key_is_told_by_the_command_the_refusal_names() {
    let fx = Project::new("net");
    let sbx = fx.config_home.path().join("sbx");
    std::fs::create_dir_all(sbx.join("net-groups")).unwrap();
    std::fs::write(sbx.join("net-groups/ads.toml"), "allow = [\"a.test\"]\n").unwrap();
    std::fs::write(
        sbx.join("sbx.toml"),
        "[network]\nmode = \"allow\"\ndeny = [\"@ads\"]\n",
    )
    .unwrap();
    let run = fx.run(&["run", "--", "true"]);
    let said = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status.code(), Some(2), "{said}");
    assert!(said.contains("`sbx net groups ads` names each"), "{said}");
    let told = fx.run(&["net", "groups", "ads"]);
    let said = String::from_utf8_lossy(&told.stderr);
    assert!(
        said.contains("group `ads`: ignoring unknown key `allow`"),
        "{said}"
    );
}

/// `sbx config edit` names each value the edit left that the load drops for its type, as a write of
/// its key does, with the command that repairs one a list field was given alone: run as a shell
/// reads it, the load keeps the value. A value the file already held so is not named again, though
/// the edit moved it to another line; one changed for another the load drops as well is, and so is
/// the one left of two, which had the file refused whole.
#[test]
fn a_config_edit_names_the_values_the_load_drops_for_their_type() {
    let stats = "[network]\nmode = \"deny\"\nstats = \"bad\"\n";
    for (before, after, named) in [
        (Some("gpu = true\n"), stats, &["network.stats"][..]),
        (
            Some("gpu = true\n"),
            "forward = \"8080:80\"\n",
            &["forward"],
        ),
        (
            Some("forward = \"8080:80\"\n[network]\nmode = \"deny\"\nstats = \"bad\"\n"),
            stats,
            &["network.stats"],
        ),
        (None, stats, &["network.stats"]),
        (Some("[network\n"), stats, &["network.stats"]),
        (
            Some(stats),
            "gpu = true\n\n[network]\nmode = \"deny\"\nstats = \"bad\"\n",
            &[],
        ),
        (
            Some(stats),
            "[network]\nmode = \"deny\"\nstats = 3\n",
            &["network.stats"],
        ),
    ] {
        let at = format!("{before:?} to {after:?}");
        let fx = Project::new("net");
        let file = fx.config_home.path().join("sbx/sbx.toml");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        if let Some(text) = before {
            std::fs::write(&file, text).unwrap();
        }
        let edited = fx
            .cmd(&["config", "edit", "-g"])
            .env("VISUAL", "sh -c 'printf %s \"$FIX_BODY\" > \"$1\"' sh")
            .env("FIX_BODY", after)
            .output()
            .expect("spawn sbx");
        let said = String::from_utf8_lossy(&edited.stderr);
        assert!(edited.status.success(), "{at}: {said}");
        let dropped: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("it is not the type this field takes"))
            .collect();
        assert_eq!(dropped.len(), named.len(), "{at}: {said}");
        for key in named {
            assert!(
                dropped.iter().any(|line| {
                    line.starts_with(&format!("sbx: note: {}: ", file.display()))
                        && line.contains(&format!("ignoring `{key}` (line "))
                }),
                "{at}: {said}"
            );
        }
        if named == ["forward"] {
            let Some(repair) = said
                .split('`')
                .find(|span| span.starts_with("sbx config set forward "))
            else {
                panic!("{at}: no repair recommended: {said}");
            };
            run_as_a_shell_reads_it(&fx, &repair.replace("<entry>", "8080:80"), "", &at);
            let kept = std::fs::read_to_string(&file).unwrap();
            assert!(
                kept.contains("forward = [\"8080:80\"]"),
                "{at}: {repair}: {kept}"
            );
            assert!(!fx.proj.path().join(".sbx.toml").exists(), "{at}");
        }
    }
}

/// A rule added to an app's table that names no `mode`, over a profile or a global config with no
/// network, is refused: the app keeps none, so nothing would read it. So it is for an app only the
/// project declares. The refusal names the command that sets the posture, and the rule is taken
/// once it has run.
#[test]
fn a_rule_for_an_app_with_no_network_is_refused_until_its_table_names_a_mode() {
    const TABLE: &str = "[app.my.network]\ncapture = \"headers\"\n";
    let of_the_project = format!("[app.my]\ncmd = \"x\"\n{TABLE}");
    for (global, profile, project) in [
        ("", "cmd = \"x\"\nnetwork = \"none\"\n", TABLE),
        ("network = \"none\"\n", "cmd = \"x\"\n", TABLE),
        ("network = \"none\"\n", "", &of_the_project),
    ] {
        let fx = Project::new("net");
        fx.write_global(global);
        if !profile.is_empty() {
            fx.write_profile("my", profile);
        }
        fx.write_project(project);
        fx.run_ok(&["trust", "--yes"]);
        let file = fx.proj.path().join(".sbx.toml");
        for verb in ["allow", "deny", "mute"] {
            let out = fx.run(&["net", verb, "a.test", "-a", "my", "-l"]);
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{verb}: {said}");
            let opens = |mode| format!("`sbx config set app.my.network.mode {mode}`");
            assert!(
                said.contains("keeps the `none` of the layer below")
                    && said.contains(&opens("deny"))
                    && said.contains(&opens("ask")),
                "{verb}: {said}"
            );
            assert!(!said.contains(&opens("allow")), "{verb}: {said}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), project, "{verb}");
        }
        fx.run_ok(&["config", "set", "app.my.network.mode", "deny", "-l"]);
        fx.run_ok(&["trust", "--yes"]);
        fx.run_ok(&["net", "allow", "a.test", "-a", "my", "-l"]);
        let kept = std::fs::read_to_string(&file).unwrap();
        assert!(kept.contains("allow = [\"a.test\"]"), "{kept}");
    }
}

/// An `allow` written under a `deny` that covers it opens nothing, and the write says so, naming that
/// `deny` and, where the file written holds it, the command that takes it out. Once it is out, the
/// same write says nothing of it. A `deny` that covers only part of the rule is not named, and
/// neither is one of a policy the rule is not read in.
#[test]
fn an_allow_a_deny_keeps_closed_says_which() {
    let wide = "[network]\nmode = \"deny\"\ndeny = [\"*.held.test\"]\n";
    let bare = "cmd = \"x\"\n";
    let posed = format!("{bare}{wide}");
    let overlay = "[app.my.network]\ndeny = [\"a.held.test\"]\n";
    let elsewhere = "not written in this file: `sbx config show -a my` says";
    // The global config, the profile, the project, the rule and the scope of the write, and what it
    // says: the flags of the command that opens it, or that the `deny` is another file's.
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a [&'a str],
        Option<&'a str>,
    );
    let cases: &[Case] = &[
        (
            wide,
            "",
            "",
            "a.held.test",
            &["-g"],
            Some("'*.held.test' -g"),
        ),
        ("", "", wide, "a.held.test", &[], Some("'*.held.test'")),
        (
            "",
            &posed,
            "",
            "a.held.test",
            &["-a", "my", "-g"],
            Some("'*.held.test' -a my -g"),
        ),
        (wide, bare, "", "a.held.test", &["-a", "my", "-g"], None),
        (
            "",
            bare,
            overlay,
            "a.held.test",
            &["-a", "my"],
            Some("a.held.test -a my"),
        ),
        (
            "",
            &posed,
            "gpu = false\n",
            "a.held.test",
            &["-a", "my"],
            Some(elsewhere),
        ),
        (wide, "", "", "*.test", &["-g"], None),
        (wide, "", "", "tcp://a.held.test:22", &["-g"], None),
        (wide, "", "gpu = false\n", "a.held.test", &[], None),
    ];
    for (global, profile, project, rule, scope, said) in cases {
        let at = format!("{rule} {scope:?} over {global:?}, {profile:?}, {project:?}");
        let fx = Project::new("net");
        let config = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(config.join("apps")).unwrap();
        std::fs::write(config.join("sbx.toml"), global).unwrap();
        if !profile.is_empty() {
            std::fs::write(config.join("apps/my.toml"), profile).unwrap();
        }
        if !project.is_empty() {
            std::fs::write(fx.proj.path().join(".sbx.toml"), project).unwrap();
            fx.run_ok(&["trust", "--yes"]);
        }
        let write = [&["net", "allow", rule], *scope].concat();
        let told = || {
            let out = fx.run_ok(&write);
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let mut notes = stderr.lines().filter(|line| line.contains("opens nothing"));
            let note = notes.next().map(str::to_string);
            assert_eq!(notes.next(), None, "{at}: {stderr}");
            note
        };
        let Some(said) = said else {
            assert_eq!(told(), None, "{at}");
            continue;
        };
        let note = told().unwrap_or_else(|| panic!("{at}: the write says nothing of the `deny`"));
        assert!(
            note.contains(&format!("`{rule}` opens nothing")),
            "{at}: {note}"
        );
        assert_eq!(
            told().as_ref(),
            Some(&note),
            "{at}: a rule already there is as closed"
        );
        if *said == elsewhere {
            assert!(
                note.contains(said) && !note.contains("undeny"),
                "{at}: {note}"
            );
            continue;
        }
        assert!(
            note.ends_with(&format!("`sbx net undeny {said}`")),
            "{at}: {note}"
        );
        let undeny = said.replace('\'', "");
        let undeny: Vec<&str> = ["net", "undeny"]
            .into_iter()
            .chain(undeny.split(' '))
            .collect();
        fx.run_ok(&undeny);
        assert_eq!(told(), None, "{at}: nothing closes it any more");
    }
}

/// A write that lays a `network` over the layer below says what that leaves behind: the posture a
/// table with no `mode` does not take up, the settings and the `deny` rules the layer below
/// carried. Each is said once, by the write that brings it, under the path of the file that lays
/// it, whichever verb wrote it and wherever it was typed; a profile is weighed against the global
/// config alone. An overlay that amends leaves nothing behind. The `mode` a note names keeps the
/// posture below when it is written there.
#[test]
fn a_write_says_what_the_network_it_lays_leaves_behind() {
    const PROJECT: &str = "PROJECT/.sbx.toml: ";
    const PROFILE: &str = "CONFIG/apps/my.toml: ";
    const OVERLAY: &str = "PROJECT/.sbx.toml [app.my]: ";
    const ELSEWHERE: &str = "other/.sbx.toml: ";
    const HELD: &str =
        "[network]\nmode = \"ask\"\n[network.reserve.\"held.test\"]\nby = [\"git\"]\n";
    let mode = "names no `mode`";
    let deny = "`deny` rules the layer below carried";
    let held = "`reserve` entries the layer below carried do not apply to this project: \
                `https://held.test`";
    let setting = "the setting it carried does not apply here: `capture`";
    let rules = |mode: &str| {
        format!(
            "[network]\nmode = \"{mode}\"\nallow = [\"a.test\"]\ndeny = [\"bad.test\"]\n\
             capture = \"headers\"\n"
        )
    };
    let (asks, denies, allows) = (rules("ask"), rules("deny"), rules("allow"));
    let bare = "cmd = \"x\"\n".to_string();
    let posed = format!("{bare}{asks}");
    let verbs = format!("{bare}[network]\nmode = \"deny\"\ndefault_methods = [\"*\"]\n");
    let methods = "the setting it carried does not apply here: `default_methods`";
    let closed = format!("{bare}network = \"none\"\n");
    let watched = "[app.my.network]\nstats = false\n";
    let unread = |keys: &str| format!("ignoring {keys} under `[network]` — this table names no");
    let unread_one = unread("`capture`");
    let watched_twice = format!("{watched}capture = \"headers\"\n");
    let shut = "[app.my.network]\nmode = \"none\"\n";
    let stats = ["config", "set", "network.stats", "false", "-l"];
    let elsewhere = [
        "config",
        "set",
        "network.stats",
        "false",
        "-c",
        "other/.sbx.toml",
    ];
    let modeless = "[network]\nstats = false\n";
    let beside = format!("{asks}[app.my]\ncmd = \"x\"\nnetwork = \"allow\"\n");
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a [&'a str],
        &'a str,
        &'a [&'a str],
    );
    let cases: &[Case] = &[
        (
            "network = \"allow\"\n",
            "",
            "gpu = false\n",
            &stats,
            PROJECT,
            &[mode],
        ),
        (
            "network = \"none\"\n",
            "",
            "gpu = false\n",
            &stats,
            PROJECT,
            &[mode],
        ),
        (
            &asks,
            "",
            "gpu = false\n",
            &stats,
            PROJECT,
            &[setting, deny],
        ),
        (&asks, "", "", &stats, PROJECT, &[setting, deny]),
        (
            &asks,
            "",
            "gpu = false\n",
            &["config", "edit", "-l"],
            PROJECT,
            &[setting, deny],
        ),
        (
            &denies,
            "",
            "gpu = false\n",
            &["net", "allow", "x.test", "-l"],
            PROJECT,
            &[setting, deny],
        ),
        (
            &denies,
            "",
            "[network]\nmode = \"deny\"\ndeny = [\"bad.test\"]\ncapture = \"headers\"\n",
            &["net", "undeny", "bad.test", "-l"],
            PROJECT,
            &[deny],
        ),
        (
            &allows,
            &bare,
            "",
            &["net", "allow", "x.test", "-a", "my", "-g"],
            PROFILE,
            &[mode, setting, deny],
        ),
        (
            "network = \"allow\"\n",
            &bare,
            "network = \"deny\"\n",
            &["config", "set", "network.stats", "false", "-a", "my", "-g"],
            PROFILE,
            &[mode],
        ),
        (
            &denies,
            &posed,
            "gpu = false\n",
            &["config", "set", "app.my.network.mode", "allow", "-l"],
            OVERLAY,
            &[setting, deny],
        ),
        (
            &denies,
            &posed,
            "gpu = false\n",
            &["config", "set", "app.my.network.stats", "false", "-l"],
            OVERLAY,
            &[],
        ),
        (
            "network = \"allow\"\n",
            "",
            modeless,
            &["config", "set", "network.ask_notice", "false", "-l"],
            PROJECT,
            &[],
        ),
        (
            &asks,
            "",
            modeless,
            &["config", "set", "env.A", "1", "-l"],
            PROJECT,
            &[],
        ),
        (
            &asks,
            "",
            modeless,
            &["net", "unallow", "y.test", "-l"],
            PROJECT,
            &[],
        ),
        (
            &asks,
            "",
            "",
            &["config", "set", "network", "ask", "-l"],
            PROJECT,
            &[setting, deny],
        ),
        (
            "",
            &verbs,
            "gpu = false\n",
            &["config", "set", "app.my.network.mode", "deny", "-l"],
            OVERLAY,
            &[methods],
        ),
        (
            "",
            &verbs,
            "gpu = false\n",
            &["config", "set", "app.my.network.stats", "false", "-l"],
            OVERLAY,
            &[],
        ),
        (
            "",
            &verbs,
            "[app.my.network]\ndefault_methods = [\"GET\", \"HEAD\"]\n",
            &["config", "set", "app.my.network.mode", "deny", "-l"],
            OVERLAY,
            &[],
        ),
        (
            HELD,
            "",
            "",
            &["config", "set", "network", "ask", "-l"],
            PROJECT,
            &[held],
        ),
        (
            &allows,
            "",
            "",
            &["net", "allow", "x.test", "-l"],
            PROJECT,
            &[setting, deny],
        ),
        (
            &asks,
            "",
            "[network\n",
            &["config", "edit", "-l"],
            PROJECT,
            &[setting, deny],
        ),
        (
            "network = \"allow\"\n",
            "",
            "",
            &["config", "set", "network", "deny", "-l"],
            PROJECT,
            &[],
        ),
        (
            &asks,
            "",
            modeless,
            &["net", "allow", "y.test", "-l"],
            PROJECT,
            &[],
        ),
        (
            &denies,
            "",
            &beside,
            &["net", "deny", "worse.test", "-l"],
            OVERLAY,
            &["do not apply to this app: `https://worse.test`."],
        ),
        ("network = \"shared\"\n", "", "", &stats, PROJECT, &[mode]),
        (
            "",
            &closed,
            "gpu = false\n",
            &["config", "set", "app.my.network.capture", "headers", "-l"],
            OVERLAY,
            &[&unread_one],
        ),
        (
            "network = \"none\"\n",
            &bare,
            watched,
            &["config", "set", "app.my.network.capture", "headers", "-l"],
            OVERLAY,
            &[&unread_one],
        ),
        (
            "",
            &closed,
            watched,
            &["config", "set", "app.my.network.stats", "true", "-l"],
            OVERLAY,
            &[],
        ),
        (
            "",
            &closed,
            &watched_twice,
            &["config", "unset", "app.my.network.capture", "-l"],
            OVERLAY,
            &[],
        ),
        (
            "",
            &closed,
            shut,
            &["config", "set", "app.my.network.capture", "headers", "-l"],
            OVERLAY,
            &[],
        ),
        (
            "",
            &closed,
            watched,
            &["config", "set", "app.my.network.mode", "deny", "-l"],
            OVERLAY,
            &[],
        ),
        (
            &denies,
            &posed,
            "network = \"deny\"\n",
            &["config", "set", "app.my.network.mode", "allow", "-l"],
            OVERLAY,
            &[setting, deny],
        ),
        (
            &allows,
            "",
            "",
            &elsewhere,
            ELSEWHERE,
            &[mode, setting, deny],
        ),
    ];
    for (global, profile, project, write, label, said) in cases {
        let at = format!("{write:?} over {global:?}, {profile:?}, {project:?}");
        let fx = Project::new("net");
        let config = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(config.join("apps")).unwrap();
        std::fs::create_dir(fx.proj.path().join("other")).unwrap();
        let label = label
            .replace("PROJECT", &fx.proj.path().display().to_string())
            .replace("CONFIG", &config.display().to_string());
        std::fs::write(config.join("sbx.toml"), global).unwrap();
        if !profile.is_empty() {
            std::fs::write(config.join("apps/my.toml"), profile).unwrap();
        }
        if !project.is_empty() {
            std::fs::write(fx.proj.path().join(".sbx.toml"), project).unwrap();
            // Only a rule verb refuses a file no one approved.
            let trusted = write[0] != "net" || fx.run(&["trust", "--yes"]).status.success();
            assert!(trusted, "{at}");
        }
        let out = fx
            .cmd(write)
            .env("VISUAL", "sh -c 'printf %s \"$FIX_BODY\" > \"$1\"' sh")
            .env("FIX_BODY", modeless)
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{at}: {stderr}");
        let notes: Vec<&str> = stderr
            .lines()
            .filter(|line| {
                let kinds = [mode, deny, setting, held, methods];
                kinds.iter().any(|n| line.contains(n))
            })
            .collect();
        assert_eq!(notes.len(), said.len(), "{at}: {stderr}");
        for (note, said) in notes.iter().zip(*said) {
            assert!(
                note.starts_with(&format!("sbx: note: {label}")) && note.contains(said),
                "{at}: {stderr}"
            );
        }
        let kept = stderr.split_once("write `mode = \"").map(|(_, kept)| kept);
        assert_eq!(kept.is_some(), said.contains(&mode), "{at}: {stderr}");
        let Some(kept) = kept else {
            continue;
        };
        let kept = kept.split('"').next().unwrap();
        let scope = write.iter().position(|arg| arg.starts_with('-')).unwrap();
        let repair = [&["config", "set", "network.mode", kept], &write[scope..]].concat();
        let repaired = fx.run_ok(&repair);
        let more = String::from_utf8_lossy(&repaired.stderr);
        let unexpected = more
            .lines()
            .find(|line| line.starts_with("sbx: note: ") && !line.contains("is a security field"));
        assert_eq!(unexpected, None, "{at}: {repair:?}");
        let show: &[&str] = match write[scope] {
            "-l" => &["config", "show"],
            "-a" => &["config", "show", "-a", "my"],
            _ => continue,
        };
        if fx.proj.path().join(".sbx.toml").exists() {
            fx.run_ok(&["trust", "--yes"]);
        }
        let shown = fx.run_ok(show);
        let shown = String::from_utf8_lossy(&shown.stdout);
        assert!(shown.contains(&format!("network: {kept}")), "{at}: {shown}");
    }
}

/// A `[network]` or a `[proc]` a removal leaves with no key still replaces the one below. The write
/// says so, once and for that table alone, with the command that takes it out: run as it is
/// printed, it gives back the file without the table. Nothing is said where the table changes
/// nothing of what is below: there is nothing there, the table adds to it, or it keeps its `mode`.
#[test]
fn a_removal_that_empties_a_table_names_the_command_that_takes_it_out() {
    const PROJECT: &str = "PROJECT/.sbx.toml: ";
    const PROFILE: &str = "CONFIG/apps/my.toml: ";
    const OVERLAY: &str = "PROJECT/.sbx.toml [app.my]: ";
    let (denies, asks, allows, execs) = (
        "[network]\nmode = \"deny\"\nallow = [\"a.test\"]\n",
        "[network]\nmode = \"ask\"\nallow = [\"a.test\"]\n",
        "network = \"allow\"\n",
        "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n",
    );
    let bare = "cmd = \"x\"\n";
    let of_app = |table: &str| format!("{bare}\n{table}");
    let one = |table: &str, list: &str| format!("[{table}]\n{list} = [\"x.test\"]\n");
    let (allowed, git) = (
        of_app(&one("network", "allow")),
        "[proc]\ndeny = [\"git\"]\n",
    );
    let app = "[app.my]\ncmd = \"x\"\n";
    let (both, alone) = (format!("{denies}{execs}"), one("network", "allow"));
    type Said<'a> = Option<(&'a str, &'a str, &'a str, String)>;
    type Case<'a> = (&'a str, String, String, &'a str, Said<'a>);
    let none = String::new;
    let to_bare = |table, mode| Some((PROFILE, table, mode, bare.to_string()));
    let cases: Vec<Case> = vec![
        (
            denies,
            allowed.clone(),
            none(),
            "net unallow x.test -a my -g",
            to_bare("network", "deny"),
        ),
        // The rule as the verb wrote it.
        (
            denies,
            bare.to_string(),
            none(),
            "net allow x.test -a my -g; net unallow x.test -a my -g",
            to_bare("network", "deny"),
        ),
        (
            asks,
            of_app(&one("network", "deny")),
            none(),
            "net undeny x.test -a my -g",
            to_bare("network", "ask"),
        ),
        (
            denies,
            of_app(&one("network", "mute")),
            none(),
            "net unmute x.test -a my -g",
            to_bare("network", "deny"),
        ),
        (
            denies,
            format!("{bare}network = {{ allow = [\"x.test\"] }}\n"),
            none(),
            "net unallow x.test -a my -g",
            to_bare("network", "deny"),
        ),
        (
            denies,
            none(),
            format!("gpu = false\n\n{}", one("network", "allow")),
            "net unallow x.test -l",
            Some((PROJECT, "network", "deny", "gpu = false\n".to_string())),
        ),
        (
            denies,
            allowed.clone(),
            none(),
            "config unset network.allow -a my -g",
            to_bare("network", "deny"),
        ),
        // The posture below is no longer to be written in it: it is said once.
        (
            allows,
            of_app("[network]\nmode = \"deny\"\n"),
            none(),
            "config unset network.mode -a my -g",
            to_bare("network", "deny"),
        ),
        (
            execs,
            of_app(git),
            none(),
            "proc undeny git -a my -g",
            to_bare("proc", "enforce"),
        ),
        (
            "",
            none(),
            format!("{execs}\n{app}\n[app.my.proc]\ndeny = [\"git\"]\n"),
            "proc undeny git -a my -l",
            Some((OVERLAY, "proc", "enforce", format!("{execs}\n{app}"))),
        ),
        // It held nothing before the write, and the posture below is still not taken up.
        (
            allows,
            of_app("[network]\n"),
            none(),
            "net allow y.test -a my -g",
            None,
        ),
        // The table beside it held nothing before the write.
        (
            &both,
            of_app(&format!("[network]\n\n{git}")),
            none(),
            "proc undeny git -a my -g",
            Some((PROFILE, "proc", "enforce", of_app("[network]\n"))),
        ),
        (&alone, none(), none(), "net unallow x.test -g", None),
        (
            "",
            allowed.clone(),
            none(),
            "net unallow x.test -a my -g",
            None,
        ),
        ("", of_app(git), none(), "proc undeny git -a my -g", None),
        (
            denies,
            of_app("[network]\nmode = \"deny\"\nallow = [\"x.test\"]\n"),
            none(),
            "net unallow x.test -a my -g",
            None,
        ),
        (
            denies,
            of_app("network = \"deny\"\n"),
            "[app.my.network]\nallow = [\"x.test\"]\n".to_string(),
            "net unallow x.test -a my -l",
            None,
        ),
    ];
    for (global, profile, project, line, said) in &cases {
        let at = format!("{line:?} over {global:?}, {profile:?}, {project:?}");
        let fx = Project::new("net");
        let config = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(config.join("apps")).unwrap();
        std::fs::write(config.join("sbx.toml"), global).unwrap();
        if !profile.is_empty() {
            std::fs::write(config.join("apps/my.toml"), profile).unwrap();
        }
        let local = fx.proj.path().join(".sbx.toml");
        if !project.is_empty() {
            std::fs::write(&local, project).unwrap();
            assert!(fx.run(&["trust", "--yes"]).status.success(), "{at}");
        }
        let run = |line: &str| fx.run_ok(&line.split(' ').collect::<Vec<_>>());
        let (first, write) = line.split_once("; ").unzip();
        first.map(run);
        let out = run(write.unwrap_or(line));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let notes: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains("holds nothing") || line.contains("names no `mode`"))
            .collect();
        let Some((label, table, mode, without)) = said else {
            assert!(notes.is_empty(), "{at}: {stderr}");
            continue;
        };
        let label = label
            .replace("PROJECT", &fx.proj.path().display().to_string())
            .replace("CONFIG", &config.display().to_string());
        let [note] = notes[..] else {
            panic!("{at}: {stderr}");
        };
        let starts = format!("sbx: note: {label}this `[{table}]` table holds nothing and still");
        assert!(note.starts_with(&starts), "{at}: {note}");
        assert!(
            note.contains(&format!("runs under `{mode}`")),
            "{at}: {note}"
        );
        let undo = note.split_once("To go back to that one: `sbx ");
        let undo = undo.and_then(|(_, undo)| undo.strip_suffix('`'));
        let undo = undo.unwrap_or_else(|| panic!("{at}: {note}"));
        // The file as the reader names it: an app by its name, a project by its path.
        let named = if project.is_empty() {
            " --app my -g"
        } else {
            "/.sbx.toml"
        };
        assert!(undo.ends_with(named), "{at}: {undo}");
        run(undo);
        let file = if project.is_empty() {
            config.join("apps/my.toml")
        } else {
            local
        };
        assert_eq!(
            &std::fs::read_to_string(file).unwrap(),
            without,
            "{at}: {undo}"
        );
    }
}

/// A `deny` or a `mute` aimed at an app that runs under an inherited denylist is refused, in each
/// file it can be written to: the table it needs would take the app to `deny`, closing every host
/// the gesture was not about. Nothing is written, and the command the refusal gives keeps the
/// posture: the rule then goes in and the app still runs under `allow`. An app with a posture of
/// its own, one under a mode a table inherits, and an `allow` rule are written as before.
#[test]
fn a_rule_that_would_close_an_app_under_a_denylist_is_refused() {
    let open = "[network]\nmode = \"allow\"\ndeny = [\"worse.test\"]\n";
    let (bare, posed) = ("cmd = \"x\"\n", "cmd = \"x\"\nnetwork = \"allow\"\n");
    let asks = "network = \"ask\"\n";
    let cases = [
        (open, "", bare, "deny", "-g", true),
        (open, "", bare, "mute", "-g", true),
        ("network = \"allow\"\n", "", bare, "deny", "-g", true),
        (open, "", bare, "deny", "-l", true),
        ("", "network = \"allow\"\n", bare, "mute", "-l", true),
        (open, "", bare, "allow", "-g", false),
        (open, "", posed, "deny", "-g", false),
        (open, "", posed, "deny", "-l", false),
        (asks, "", bare, "deny", "-g", false),
        ("network = \"deny\"\n", "", bare, "mute", "-g", false),
    ];
    let mut failed = Vec::new();
    for (global, project, profile, verb, scope, refused) in cases {
        let fx = Project::new("net");
        let config = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(config.join("apps")).unwrap();
        std::fs::write(config.join("sbx.toml"), global).unwrap();
        std::fs::write(config.join("apps/my.toml"), profile).unwrap();
        let local = fx.proj.path().join(".sbx.toml");
        if !project.is_empty() {
            std::fs::write(&local, project).unwrap();
            assert!(fx.run(&["trust", "--yes"]).status.success());
        }
        let held = || {
            let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();
            (read(&config.join("apps/my.toml")), read(&local))
        };
        let before = held();
        let rule = ["net", verb, "bad.test", "-a", "my", scope];
        let at = format!("{rule:?} over {global:?}, {project:?}, {profile:?}");
        let out = fx.run(&rule);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if !refused {
            let written = held();
            let written = if scope == "-l" { written.1 } else { written.0 };
            if !out.status.success() || !written.contains("bad.test") {
                failed.push(format!("{at}: {}, {written:?}\n{err}", out.status));
            }
            continue;
        }
        let (Some(2), true, true) = (
            out.status.code(),
            held() == before,
            err.contains("would run under `deny`"),
        ) else {
            failed.push(format!("{at}: {}, {:?}\n{err}", out.status, held()));
            continue;
        };
        let repair = err
            .split('`')
            .find(|quoted| quoted.starts_with("sbx config set "));
        let repair = repair.unwrap_or_else(|| panic!("{at}: no command in {err}"));
        run_as_a_shell_reads_it(&fx, repair, "", &at);
        if scope == "-l" {
            fx.run_ok(&["trust", "--yes"]);
        }
        fx.run_ok(&rule);
        let shown = fx.run_ok(&["config", "show", "-a", "my"]);
        let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
        let written = held();
        if !shown.contains("network: allow")
            || !(written.0.contains("bad.test") || written.1.contains("bad.test"))
        {
            failed.push(format!("{at}: after {repair}: {written:?}\n{shown}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A write to a `[broker.<name>]` of a project says when the load leaves the table out because no
/// `socket` of the global config binds it, whichever verb wrote it and wherever it was typed, and
/// on every write to the table; a write of another key, one that takes a key out, and an edit that
/// leaves the table as it was do not say it again. Nothing is said where the global config binds
/// the broker, where it holds the table itself, or where it does not read, which is another fault.
/// The note that the key waits for the trust of the file stands beside it.
#[test]
fn a_write_names_a_project_broker_no_socket_binds() {
    const BOUND: &str = "[broker.x]\nsocket = \"/run/x.sock\"\n";
    const HELD: &str = "[broker.x]\nallow = [\"a\"]\n";
    let allow = ["config", "set", "broker.x.allow", "[\"b\"]", "-l"];
    let elsewhere = [
        "config",
        "set",
        "broker.x.allow",
        "[\"b\"]",
        "-c",
        "other/.sbx.toml",
    ];
    let edit = ["config", "edit", "-l"];
    let dotted = r#"broker."a.b".allow"#;
    type Case<'a> = (&'a str, &'a str, &'a [&'a str], Option<&'a str>);
    let cases: &[Case] = &[
        ("", "gpu = false\n", &allow, Some("x")),
        ("", "", &allow, Some("x")),
        (
            "[broker.y]\nsocket = \"/run/y.sock\"\n",
            "",
            &allow,
            Some("x"),
        ),
        (
            "",
            "",
            &["config", "add", "broker.x.allow", "a", "-l"],
            Some("x"),
        ),
        (
            "",
            "",
            &["config", "set", "broker.x.socket", "/run/x.sock", "-l"],
            Some("x"),
        ),
        (
            "",
            "",
            &["config", "set", dotted, "[\"b\"]", "-l"],
            Some("\"a.b\""),
        ),
        ("", "", &elsewhere, Some("x")),
        ("", "gpu = false\n", &edit, Some("x")),
        ("", HELD, &allow, Some("x")),
        ("", HELD, &["config", "set", "env.A", "1", "-l"], None),
        ("", HELD, &["config", "set", "env.x", "1", "-l"], None),
        (
            "",
            HELD,
            &["config", "set", "broker.y.allow", "[\"b\"]", "-l"],
            Some("y"),
        ),
        (
            "",
            "[broker.x]\nallow = [\"a\", \"b\"]\n",
            &["config", "rm", "broker.x.allow", "b", "-l"],
            None,
        ),
        (
            "",
            "[broker.x]\nallow = [\"a\"]\nsocket = \"/s\"\n",
            &["config", "unset", "broker.x.socket", "-l"],
            None,
        ),
        ("", HELD, &edit, None),
        (BOUND, "gpu = false\n", &allow, None),
        (BOUND, "gpu = false\n", &edit, None),
        (HELD, "gpu = false\n", &allow, None),
        (
            "",
            HELD,
            &["config", "add", "broker.x.allow", "c", "-l"],
            Some("x"),
        ),
        (
            "",
            "",
            &[
                "config",
                "set",
                "broker.x.allow",
                "[\"b\"]",
                "-c",
                "other/plain.toml",
            ],
            None,
        ),
        ("[broker.x\n", "gpu = false\n", &allow, None),
        (
            "",
            "",
            &["config", "set", "broker.x.allow", "[\"b\"]", "-g"],
            None,
        ),
    ];
    for (global, project, write, named) in cases {
        let at = format!("{write:?} over {global:?}, {project:?}");
        let fx = Project::new("net");
        let config = fx.config_home.path().join("sbx");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir(fx.proj.path().join("other")).unwrap();
        std::fs::write(config.join("sbx.toml"), global).unwrap();
        if !project.is_empty() {
            fx.write_project(project);
        }
        let out = fx
            .cmd(write)
            .env(
                "VISUAL",
                "sh -c 'printf \"# reworded\\n%s\" \"$FIX_BODY\" > \"$1\"' sh",
            )
            .env("FIX_BODY", HELD)
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{at}: {stderr}");
        let notes: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains("nothing binds that broker"))
            .collect();
        let file = match write.last() {
            Some(&"other/.sbx.toml") => "other/.sbx.toml".to_string(),
            _ => fx.proj.path().join(".sbx.toml").display().to_string(),
        };
        let expected: Vec<String> = named
            .iter()
            .map(|name| format!("sbx: note: {file}: ignoring `[broker.{name}]` — "))
            .collect();
        assert_eq!(notes.len(), expected.len(), "{at}: {stderr}");
        for (note, expected) in notes.iter().zip(&expected) {
            assert!(note.starts_with(expected), "{at}: {stderr}");
        }
        if *write == allow {
            assert!(stderr.contains("is a security field"), "{at}: {stderr}");
        }
    }
}

/// Run `command`, a command a message recommended, as a shell reads it: in the project of `fx`
/// ([`in_a_shell`]). Panics, naming `at`, unless the command succeeds.
fn run_as_a_shell_reads_it(fx: &Project, command: &str, body: &str, at: &str) {
    let ran = in_a_shell(fx, fx.proj.path(), command, body);
    assert!(
        ran.status.success(),
        "{at}: {command}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

/// What `command` did, run by a shell in `dir` under the config, state and data homes of `fx`,
/// `sbx` standing for the binary under test. An editor the command opens writes `body` over the
/// file it is given; it is a shell line rather than a script written for the test, which a test
/// forking beside this one could leave busy at its `execve`.
fn in_a_shell(fx: &Project, dir: &std::path::Path, command: &str, body: &str) -> Output {
    let mut shell = std::process::Command::new("/bin/sh");
    shell
        .arg("-c")
        .arg(format!("sbx() {{ \"$SBX_BIN\" \"$@\"; }}\n{command}"))
        .current_dir(dir)
        .env("SBX_BIN", env!("CARGO_BIN_EXE_sbx"))
        .env("XDG_CONFIG_HOME", fx.config_home.path())
        .env("XDG_STATE_HOME", fx.state_home.path())
        .env("XDG_DATA_HOME", fx.data_home.path())
        .env("VISUAL", "sh -c 'printf %s \"$FIX_BODY\" > \"$1\"' sh")
        .env("FIX_BODY", body);
    common::pin_inherited_environment(&mut shell);
    shell.output().expect("spawn sh")
}

/// The command a note of a write that succeeded recommends, and the one a refused read
/// recommends, reach the file the invocation named: a value of an inline app in a `-c` file that
/// the load drops for its type is noted with the `set` that writes the type the field takes,
/// which, run as a shell reads it, writes that file; `sbx config get fs -g` on a table names the
/// `config edit` that opens the global config. The project's own `.sbx.toml` is not touched.
#[test]
fn a_command_a_note_or_a_read_recommends_reaches_its_file() {
    let quoted = |said: &str, start: &str| -> Option<String> {
        said.split('`')
            .skip(1)
            .step_by(2)
            .find(|span| span.starts_with(start))
            .map(str::to_string)
    };
    let fx = Project::new("net");
    let project = fx.proj.path().join(".sbx.toml");
    let file = fx.scratch().join("a b").join("x.toml");
    let file_arg = file.to_str().expect("a UTF-8 fixture path");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "[app.my]\ncmd = \"x\"\nforward = 80\n").unwrap();
    let wrote = fx.run(&["config", "set", "app.my.forward", "81", "-c", file_arg]);
    let said = String::from_utf8_lossy(&wrote.stderr);
    assert!(wrote.status.success(), "{said}");
    let Some(set) = quoted(&said, "sbx config set ") else {
        panic!("no `set` noted: {said}");
    };
    let set = set.replace("<entry>", "8080:80");
    run_as_a_shell_reads_it(&fx, &set, "", "the note");
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("8080:80"), "{set}:\n{written}");
    assert!(!project.exists(), "{set}: the project was written");

    let global = fx.config_home.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(global.parent().unwrap()).unwrap();
    std::fs::write(&global, "[fs]\ndeny = [\".env\"]\n").unwrap();
    let read = fx.run(&["config", "get", "fs", "-g"]);
    let said = String::from_utf8_lossy(&read.stderr);
    assert!(!read.status.success(), "{said}");
    let Some(edit) = quoted(&said, "sbx config edit") else {
        panic!("no `config edit` named: {said}");
    };
    run_as_a_shell_reads_it(&fx, &edit, "gpu = true\n", "the read");
    assert_eq!(
        std::fs::read_to_string(&global).unwrap(),
        "gpu = true\n",
        "{edit}"
    );
    assert!(!project.exists(), "{edit}: the project was written");
}

/// A write that re-trusts the project config, refused because a file that trust covers cannot be
/// read, names the file, what is wrong with it and its repair. It does not send the user to `sbx
/// trust`, which refuses the file for the same reason. For the config itself and for a mise file
/// beside a config that was approved, that never was, or that is not there yet; from each verb that
/// re-trusts what it writes. Once the file is gone the same write meets the ordinary gate.
#[test]
fn a_write_over_a_file_no_trust_can_cover_names_the_file_and_not_sbx_trust() {
    use std::os::unix::fs::PermissionsExt as _;
    let within = |cmd: &mut std::process::Command, at: &str| {
        common::procs::output_within(cmd, std::time::Duration::from_secs(20))
            .unwrap_or_else(|| panic!("{at}: still running after 20 s"))
    };
    let writes: [&[&str]; 6] = [
        &["net", "deny", "e.test"],
        &["net", "undeny", "e.test"],
        &["fs", "deny", "x"],
        &["proc", "deny", "x"],
        &["net", "pending", "allow", "--all", "--save"],
        &["config", "set", "gpu", "true", "--trust"],
    ];
    // The file at fault, what is wrong with it, the project config beside a mise file and whether
    // it is approved, and whether the write passes once the file is gone.
    for (file, wrong, config, approved, then) in [
        (".sbx.toml", "not a regular file", None, false, true),
        (".sbx.toml", "world-writable", None, false, true),
        (
            "mise.toml",
            "not a regular file",
            Some("gpu = false\n"),
            true,
            true,
        ),
        (
            "mise.toml",
            "not a regular file",
            Some("gpu = false\n"),
            false,
            false,
        ),
        ("mise.toml", "not a regular file", None, false, true),
    ] {
        let fx = Project::new("net");
        let at = format!("{file} {wrong}, beside {config:?}, approved: {approved}");
        if let Some(text) = config {
            fx.write_project(text);
        }
        if approved {
            assert!(fx.run(&["trust", "--yes"]).status.success(), "{at}");
        }
        let path = fx.proj.path().join(file);
        if wrong == "world-writable" {
            std::fs::write(&path, "gpu = false\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        } else {
            common::make_fifo(&path);
        }
        for write in writes {
            let at = format!("{at}: {write:?}");
            let out = within(&mut fx.cmd(write), &at);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{at}: {err}");
            assert!(
                err.contains(&format!("cannot trust {}: ", path.display()))
                    && err.contains(wrong)
                    && err.contains("fix it or remove it, then retry"),
                "{at}: {err}"
            );
            assert!(
                !err.contains("`sbx"),
                "{at}: a command that cannot help: {err}"
            );
        }
        if config.is_some() || file == ".sbx.toml" {
            let mut edit = fx.cmd(&["config", "edit", "--trust", "--yes"]);
            let out = within(edit.env("VISUAL", "true"), &at);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{at}: {err}");
            assert!(
                err.contains(wrong) && err.contains("see to that, then run `sbx trust "),
                "{at}: {err}"
            );
        }
        std::fs::remove_file(&path).unwrap();
        let out = within(&mut fx.cmd(writes[5]), &at);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), then, "{at}, once it is gone: {err}");
        assert_eq!(err.contains("run `sbx trust "), !then, "{at}: {err}");
    }
}

/// A config verb that meets a config file that is a FIFO ends rather than waiting for a writer:
/// every read of it, the one a launch note compares and the one after an editor saved it as much
/// as the write's own, goes through the safety gate, whose open does not block and which refuses a
/// file that is not a regular one. For each verb on a project config, `config edit` on the global
/// config and on a `-c` file, and `set -g` beside them: the editor runs and the edit succeeds
/// with a note naming the file as not a regular one, and a write is refused saying so.
#[test]
fn a_config_verb_does_not_wait_on_a_config_that_is_a_fifo() {
    let rows: [(&str, &[&str]); 8] = [
        ("project", &["config", "set", "gpu", "true"]),
        ("project", &["config", "add", "fs.deny", "/x"]),
        ("project", &["config", "rm", "fs.deny", "/x"]),
        ("project", &["config", "unset", "gpu"]),
        ("project", &["config", "edit"]),
        ("global", &["config", "edit", "-g"]),
        ("global", &["config", "set", "gpu", "true", "-g"]),
        ("file", &["config", "edit", "-c"]),
    ];
    for (target, args) in rows {
        let fx = Project::new("net");
        let fifo = match target {
            "project" => fx.proj.path().join(".sbx.toml"),
            "global" => fx.config_home.path().join("sbx/sbx.toml"),
            _ => fx.scratch().join("f.toml"),
        };
        common::make_fifo(&fifo);
        let mut cmd = fx.cmd(args);
        if target == "file" {
            cmd.arg(&fifo);
        }
        cmd.env("VISUAL", "true");
        let Some(out) = common::procs::output_within(&mut cmd, std::time::Duration::from_secs(20))
        else {
            panic!("{target} {args:?}: still waiting on the FIFO after 20 s");
        };
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.success(),
            args[1] == "edit",
            "{target} {args:?}: {err}"
        );
        assert!(
            err.contains("not a regular file"),
            "{target} {args:?}: {err}"
        );
    }
}

/// A key-writing verb names, with the load's own note, what no load reads in the file it writes: a
/// group declared inline under a `[network]`, the global config's, a profile's or a project's, and
/// a project's broker `socket` or `secret`. It adds that the key applies once the file is trusted
/// only where the write created a table the load reads, a `[network]`, or a key the load reads:
/// under a table the file held, in the inline groups, or in a broker table created for its
/// `socket` or its `secret` alone, the key is one the load ignores, as an unknown key is.
#[test]
fn a_config_write_names_a_group_or_a_broker_field_no_load_reads() {
    const TRUST: &str = "applies only once";
    let write = |fx: &Project, args: &[&str]| -> String {
        let out = fx.cmd(args).output().expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}:\n{err}");
        err
    };
    let naming = |err: &str, word: &str| err.lines().filter(|l| l.contains(word)).count();
    let group = r#"["a.test"]"#;
    let set = |key: &'static str, value: &'static str| vec!["config", "set", key, value, "-l"];
    for (held, args, said, trust) in [
        (
            None,
            set("network.groups.g", group),
            "ignoring group `g`",
            1,
        ),
        (
            Some("gpu = true\n"),
            set("network.groups.g", group),
            "ignoring group `g`",
            1,
        ),
        (
            Some("[network]\nmode = \"deny\"\n"),
            set("network.groups.g", group),
            "ignoring group `g`",
            0,
        ),
        (
            Some("[network]\nmode = \"none\"\n"),
            set("network.groups.g", group),
            "ignoring group `g`",
            0,
        ),
        (
            Some("[network.groups]\ng = [\"a.test\"]\n"),
            set("network.groups.h", group),
            "ignoring group `h`",
            0,
        ),
        (
            Some("[network.groups]\ng = [\"a.test\"]\n"),
            set("network.groups.g", r#"["b.test"]"#),
            "ignoring group `g`",
            0,
        ),
        (
            Some("[broker.x]\nallow = [\"a\"]\n"),
            set("broker.x.socket", "/tmp/s.sock"),
            "ignoring `[broker.x] socket`",
            0,
        ),
        (
            Some("[broker.x]\nallow = [\"a\"]\n"),
            set("broker.x.secret", "env://X"),
            "ignoring `[broker.x] secret`",
            0,
        ),
        (
            Some("gpu = true\n"),
            set("broker.x.socket", "/tmp/s.sock"),
            "ignoring `[broker.x] socket`",
            0,
        ),
        (
            Some("gpu = true\n"),
            set("broker.x.allow", r#"["a"]"#),
            "is a security field",
            1,
        ),
        (
            Some("[network]\nmode = \"deny\"\n"),
            set("network.alow", "x"),
            "unknown key `alow`",
            0,
        ),
    ] {
        let fx = Project::new("net");
        if let Some(held) = held {
            fx.write_project(held);
        }
        let err = write(&fx, &args);
        assert_eq!(naming(&err, said), 1, "{held:?} {args:?}:\n{err}");
        assert_eq!(naming(&err, TRUST), trust, "{held:?} {args:?}:\n{err}");
    }

    // The global config reads a broker's socket and no group of its own, and a profile no group.
    let fx = Project::new("net");
    let dir = fx.config_home.path().join("sbx");
    std::fs::create_dir_all(dir.join("apps")).unwrap();
    std::fs::write(dir.join("sbx.toml"), "").unwrap();
    std::fs::write(dir.join("apps/my.toml"), "cmd = \"true\"\n").unwrap();
    for (args, said) in [
        (
            vec!["config", "set", "network.groups.g", group, "-g"],
            "ignoring group `g`",
        ),
        (
            vec![
                "config",
                "set",
                "network.groups.g",
                group,
                "--app",
                "my",
                "-g",
            ],
            "ignoring group `g`",
        ),
    ] {
        let err = write(&fx, &args);
        assert_eq!(naming(&err, said), 1, "{args:?}:\n{err}");
        assert!(err.contains("net-groups/<name>.toml"), "{args:?}:\n{err}");
    }
    let err = write(
        &fx,
        &["config", "set", "broker.x.socket", "/tmp/s.sock", "-g"],
    );
    assert!(!err.contains("sbx: note:"), "{err}");
}

/// A `[broker.<name>]` of the global config the load would start no broker from is told where it is
/// written. A value at fault by itself is refused and the file left as it was: a name longer than a
/// socket path leaves room for, a `socket` that is neither an absolute path nor a
/// `tcp://host:port`, a `secret` that is an empty list or holds a ref no scheme reads. A `socket`
/// whose variable this session does not set is taken, as a launch expands it in its own, with a note
/// that one from here would not: the writes run without `XDG_RUNTIME_DIR`. A table left with no `socket` is written with a note, whether a
/// key made it or the `socket` was taken out, since the keys of a table are written one at a time.
#[test]
fn a_write_names_a_global_broker_the_load_would_not_start() {
    const BOUND: &str = "[broker.x]\nsocket = \"/run/x.sock\"\n";
    const UNBOUND: &str = "`[broker.x]` names no `socket`";
    let long = format!("broker.{}.socket", "a".repeat(13));
    let fits = format!("broker.{}.socket", "a".repeat(12));
    let set = |key: &str, value: &str| {
        let args = ["config", "set", key, value, "-g"];
        args.map(str::to_string).to_vec()
    };
    let unset = |key: &str| ["config", "unset", key, "-g"].map(str::to_string).to_vec();
    let fx = Project::new("net");
    let global = fx.config_home.path().join("sbx/sbx.toml");
    let write = |before: &str, args: &[String]| {
        fx.write_global(before);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut write = fx.cmd(&args);
        write.env_remove("XDG_RUNTIME_DIR");
        let out = write.output().expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let held = std::fs::read_to_string(&global).unwrap();
        (out.status.success(), err, held)
    };
    for (before, args, why) in [
        (
            "",
            set("broker.x.socket", "run/x.sock"),
            "neither an absolute path nor",
        ),
        (
            "",
            set("broker.x.socket", "tcp://db.test"),
            "needs an explicit `:port`",
        ),
        (
            "",
            set("broker.x.socket", "$TMPDIR/x.sock"),
            "uses an unsupported variable",
        ),
        ("", set(&long, "/run/x.sock"), "has a name of 13 characters"),
        (BOUND, set("broker.x.secret", "TOKEN"), "needs a scheme"),
        (
            BOUND,
            set("broker.x.secret", "[\"env://T\", \"env://A=B\"]"),
            "`A=B` is not a valid environment variable name",
        ),
        (
            BOUND,
            set("broker.x.secret", "[]"),
            "`secret` is an empty list",
        ),
    ] {
        let (done, err, held) = write(before, &args);
        assert!(
            !done && err.contains(why) && err.contains("the broker is not started"),
            "{args:?}: {err}"
        );
        assert_eq!(held, before, "{args:?}");
    }
    for (before, args) in [
        ("", set("broker.x.socket", "~/x.sock")),
        ("", set("broker.x.socket", "tcp://db.test:5432")),
        ("", set(&fits, "/run/x.sock")),
        (BOUND, set("broker.x.allow", "[\"a\"]")),
        (BOUND, set("broker.x.secret", "env://T")),
        (BOUND, unset("broker.x")),
        // A table the file already held so is not named again by a write that is not about it.
        (
            "[broker.x]\nallow = [\"a\"]\n",
            set("broker.x.allow", "[\"b\"]"),
        ),
    ] {
        let (done, err, _) = write(before, &args);
        assert!(done && !err.contains("sbx: note:"), "{args:?}: {err}");
    }
    let (done, err, held) = write("", &set("broker.x.socket", "$XDG_RUNTIME_DIR/x.sock"));
    assert!(done && held.contains("$XDG_RUNTIME_DIR/x.sock"), "{err}");
    let unset_here = "needs `$XDG_RUNTIME_DIR`, which is not set";
    assert_eq!(err.matches(unset_here).count(), 1, "{err}");
    for (before, args) in [
        ("", set("broker.x.allow", "[\"a\"]")),
        (BOUND, unset("broker.x.socket")),
    ] {
        let (done, err, held) = write(before, &args);
        assert!(done && held != before, "{args:?}: {err}");
        assert_eq!(err.matches(UNBOUND).count(), 1, "{args:?}: {err}");
    }
    // A file already at fault is repaired by the write that takes the value out or sets it right.
    for args in [set("broker.x.socket", "/run/x.sock"), unset("broker.x")] {
        let (done, err, _) = write("[broker.x]\nsocket = \"run/x.sock\"\n", &args);
        assert!(done && !err.contains("sbx: note:"), "{args:?}: {err}");
    }
}

/// A value written as a table is refused where the field takes a table as well as a name, which the
/// text would be read as: a link, a service, a task's credential, an entry of a `spawn`. Nothing is
/// written, and each key of the table is given the command that sets it, which run as a shell reads
/// them, in the order given, write what the table said: a key another one is refused without comes
/// first, and a value the field holds is taken out before them. A table with a value of the wrong
/// type is sent to the editor. A field that takes no table keeps the text: an `[env]` value may be
/// written so.
#[test]
fn a_table_given_as_one_value_is_not_stored_as_text() {
    let task = "[task.t]\ncmd = [\"sh\"]\n";
    for (before, args, commands, left) in [
        (
            "",
            &[
                "set",
                "open.web",
                r#"{ cmd = ["a", "b c"], mode = "detach" }"#,
            ][..],
            &[
                r#"sbx config set open.web.cmd '["a", "b c"]' -g"#,
                "sbx config set open.web.mode detach -g",
            ][..],
            "[open.web]\ncmd = [\"a\", \"b c\"]\nmode = \"detach\"\n",
        ),
        (
            "",
            &[
                "set",
                "service.s",
                r#" { cmd = "a", ready = { tcp = 80 } } "#,
            ],
            &[
                "sbx config set service.s.cmd a -g",
                "sbx config set service.s.ready.tcp 80 -g",
            ],
            "[service.s]\ncmd = \"a\"\n\n[service.s.ready]\ntcp = 80\n",
        ),
        (
            task,
            &["set", "task.t.secret.K", r#"{ from = "env://X" }"#],
            &["sbx config set task.t.secret.K.from env://X -g"],
            "[task.t]\ncmd = [\"sh\"]\n\n[task.t.secret.K]\nfrom = \"env://X\"\n",
        ),
        (
            task,
            &[
                "set",
                "task.t.secret.K",
                r#"{ encode = "base64", from = "env://X" }"#,
            ],
            &[
                "sbx config set task.t.secret.K.from env://X -g",
                "sbx config set task.t.secret.K.encode base64 -g",
            ],
            "[task.t]\ncmd = [\"sh\"]\n\n[task.t.secret.K]\nfrom = \"env://X\"\nencode = \"base64\"\n",
        ),
        (
            "[open]\nweb = \"b\"\n",
            &["set", "open.web", r#"{ cmd = ["a"], mode = "detach" }"#],
            &[
                "sbx config unset open.web -g",
                r#"sbx config set open.web.cmd '["a"]' -g"#,
                "sbx config set open.web.mode detach -g",
            ],
            "[open]\n\n[open.web]\ncmd = [\"a\"]\nmode = \"detach\"\n",
        ),
        (
            "[open]\npdf = \"b\"\n",
            &["set", "open.web", r#"{ cmd = ["a"] }"#],
            &[r#"sbx config set open.web.cmd '["a"]' -g"#],
            "[open]\npdf = \"b\"\n\n[open.web]\ncmd = [\"a\"]\n",
        ),
        ("", &["set", "open.web", "{ cmd = 5 }"], &[], ""),
        (
            "[open]\nweb = \"b\"\n",
            &["set", "open.web", "{ }"],
            &[],
            "[open]\nweb = \"b\"\n",
        ),
        (
            "",
            &["set", "open.web", r#"{ cmd = ["a"], mode = 5 }"#],
            &[],
            "",
        ),
        ("", &["set", "open.web", r#"{"cmd": ["a"]}"#], &[], ""),
        ("", &["set", "open.web", "{}"], &[], ""),
        (
            task,
            &["add", "task.t.spawn", r#"{ ls = ["sh"] }"#],
            &[],
            task,
        ),
        (
            task,
            &["set", "task.t.spawn", r#"{ ls = ["sh"] }"#],
            &[],
            task,
        ),
    ] {
        let fx = Project::new("net");
        fx.write_global(before);
        let global = fx.config_home.path().join("sbx/sbx.toml");
        let out = fx.run(&[&["config"], args, &["-g"]].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?}: {err}");
        assert_eq!(
            std::fs::read_to_string(&global).unwrap(),
            before,
            "{args:?}"
        );
        assert!(err.contains("is written as a table"), "{args:?}: {err}");
        let named = err.split('`').skip(1).step_by(2);
        let named: Vec<&str> = named
            .filter(|s| s.starts_with("sbx config ") && !s.contains(" edit "))
            .collect();
        assert_eq!(named, commands, "{args:?}: {err}");
        if commands.is_empty() {
            assert!(err.contains("`sbx config edit -g`"), "{args:?}: {err}");
        }
        for command in named {
            run_as_a_shell_reads_it(&fx, command, "", &format!("{args:?}"));
        }
        assert_eq!(std::fs::read_to_string(&global).unwrap(), left, "{args:?}");
    }
    // A field that takes text alone, whether or not the file holds there a value of another type
    // already, which the table would be dropped in place of.
    for (before, app, key, value) in [
        ("", None, "env.A", "{ a = 1 }"),
        ("", None, "env.A", r#"{"a": 1}"#),
        (
            "[flakes.f]\nflake = 5\n",
            None,
            "flakes.f.flake",
            "{ outputs = 1 }",
        ),
        ("", Some("my"), "cmd", "{ a = 1 }"),
        ("", Some("my"), "env.A", "{ a = 1 }"),
    ] {
        let fx = Project::new("net");
        fx.write_global(before);
        let app = app.map_or(vec![], |app| vec!["--app", app]);
        let out = fx.run(&[&["config", "set", key, value, "-g"], &app[..]].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{key} {value} over {before:?}: {err}");
    }
}

/// A write that leaves the load without a credential, a task or a broker it read before says so, in
/// the words of the load: what decides it may be in another layer, or in a plugin not installed, so
/// the write is not refused. Said once where the write's own note of the file says it too, and of
/// any file the removal reaches: an app's profile and an approved project both lose what the
/// `[secret.defaults]` of the global config gave them. Nothing is said where the other layer gives
/// what is missing, nor of what the load left out already.
#[test]
fn a_write_names_the_credential_the_load_now_leaves_out() {
    const GIVEN: &str = "[secret.defaults]\nheader = \"X-A\"\ntype = \"raw\"\n";
    const TASK: &str = "[task.t]\ncmd = [\"sh\"]\nnetwork = [\"https://api.test/\"]\n";
    const FROM: &str = r#"task.t.inject."api.test".from"#;
    let inject = format!("{TASK}[task.t.inject.\"api.test\"]\nfrom = \"env://X\"\n");
    let source = "[secret.\"api.test\"]\nfrom = \"env://X\"\n";
    let profile = format!("cmd = \"sh\"\n{source}");
    let socket = "[broker.x]\nsocket = \"/run/x.sock\"\n";
    let no_header = "set `header` (or a `[secret.defaults] header`)";
    let no_scheme = "unknown secret resolver scheme `zzz://`";
    // The global config, the project, the profile of the app `my`, the write, and what it says is
    // left out, by whom and why.
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a [&'a str],
        &'a [(&'a str, &'a str)],
    );
    let cases: [Case; 16] = [
        (
            "",
            TASK,
            "",
            &["set", FROM, "env://X", "-l"],
            &[("task `t`", no_header)],
        ),
        (GIVEN, TASK, "", &["set", FROM, "env://X", "-l"], &[]),
        (
            "",
            TASK,
            "",
            &["set", "task.t.secret.K.key", "k", "-l"],
            &[("task `t`", "no resolver for key `k`")],
        ),
        (
            "",
            TASK,
            "",
            &["set", "task.t.secret.K.from", "zzz://k", "-l"],
            &[("task `t`", no_scheme)],
        ),
        (
            "",
            "gpu = false\n",
            "",
            &["set", r#"secret."api.test".from"#, "env://X", "-l"],
            &[("secret for `api.test`", no_header)],
        ),
        (
            GIVEN,
            "",
            "",
            &["set", r#"secret."api.test".from"#, "zzz://X", "-g"],
            &[("secret for `api.test`", no_scheme)],
        ),
        (
            "",
            "",
            "cmd = \"sh\"\n",
            &[
                "set",
                r#"secret."api.test".from"#,
                "env://X",
                "--app",
                "my",
                "-g",
            ],
            &[("app `my`: ", no_header)],
        ),
        (
            socket,
            "",
            "",
            &["set", "broker.x.secret", "zzz://k", "-g"],
            &[("`[broker.x] secret`", no_scheme)],
        ),
        (
            GIVEN,
            &inject,
            &profile,
            &["unset", "secret.defaults.header", "-g"],
            &[("task `t`", no_header), ("app `my`: ", no_header)],
        ),
        // Said by the write's own note of the file, and not again.
        (
            "",
            TASK,
            "",
            &["unset", "task.t.cmd", "-l"],
            &[("task `t`", "set `cmd`")],
        ),
        (
            socket,
            "",
            "",
            &["unset", "broker.x.socket", "-g"],
            &[("`[broker.x]`", "names no `socket`")],
        ),
        (
            "",
            "gpu = false\n",
            "",
            &["set", "task.n.description", "a", "-l"],
            &[("task `n`", "set `cmd`")],
        ),
        (
            "",
            "gpu = false\n",
            "",
            &["add", "task.n.network", "https://a.test/", "-l"],
            &[("task `n`", "set `cmd`")],
        ),
        // Left out before the write, for the same reason.
        (
            "",
            &inject,
            "",
            &["set", "task.t.description", "a", "-l"],
            &[],
        ),
        ("", &inject, "", &["add", "fs.deny", ".env", "-l"], &[]),
        // Another reason is said.
        (
            "",
            &inject,
            "",
            &["set", r#"task.t.inject."api.test".header"#, "X-A", "-l"],
            &[("task `t`", "missing `type`")],
        ),
    ];
    for (global, project, app, args, said) in cases {
        let fx = Project::new("net");
        fx.write_global(global);
        if !app.is_empty() {
            let dir = fx.config_home.path().join("sbx/apps");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("my.toml"), app).unwrap();
        }
        if !project.is_empty() {
            fx.write_project(project);
            let out = fx.run(&["trust", "--yes"]);
            assert!(out.status.success(), "{args:?}");
        }
        let out = fx.run(&[&["config"], args].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {err}");
        let left: Vec<&str> = err
            .lines()
            .filter(|l| {
                ["ignoring secret", "ignoring task", "not started"]
                    .iter()
                    .any(|w| l.contains(w))
            })
            .collect();
        assert_eq!(left.len(), said.len(), "{args:?}: {err}");
        for (what, why) in said {
            assert!(
                left.iter().any(|l| l.contains(what) && l.contains(why)),
                "{args:?}: {what} {why}: {err}"
            );
        }
    }
    // `config edit` says it as well, once, beside the fault of a file it leaves refused.
    for (body, why) in [
        (source, no_header),
        ("[secret.\"*.test\"]\nfrom = \"env://X\"\n", "concrete host"),
    ] {
        let fx = Project::new("net");
        fx.write_global("");
        let out = fx
            .cmd(&["config", "edit", "-g"])
            .env("VISUAL", "sh -c 'printf %s \"$FIX_BODY\" > \"$1\"' sh")
            .env("FIX_BODY", body)
            .output()
            .expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{body}: {err}");
        assert_eq!(err.matches(why).count(), 1, "{body}: {err}");
    }
}

/// A project's `[broker.<name>]` is never read for its `socket` or its `secret`: one of no readable
/// form there is written with the note that the load ignores it, and not refused for its form.
#[test]
fn a_project_broker_socket_is_ignored_whatever_its_form() {
    let fx = Project::new("net");
    for (key, value) in [("socket", "run/x.sock"), ("secret", "TOKEN")] {
        fx.write_project("gpu = false\n");
        let key = format!("broker.x.{key}");
        let out = fx.run(&["config", "set", &key, value, "-l"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{key}: {err}");
        assert!(err.contains("ignoring `[broker.x]"), "{key}: {err}");
        assert!(!err.contains("is not started"), "{key}: {err}");
    }
}

/// `sbx config edit` says of the file an editor saved what a key-writing verb would say of it, as
/// notes over an edit that succeeds. A fault the file held is named once, as refused as it stands,
/// with the commands that repair it reaching the file edited, whether the edit kept it where it
/// was, moved it, or changed nothing; so is a fault the edit brought to a profile the load leaves
/// out without stopping a launch. A fault the edit brought that a launch now stops on is named by
/// the launch's note alone, even where the file held another one before. A key the load ignores is
/// named when the edit brings it and not on the next edit; a file the safety gate refuses is named
/// as `set` names it; a file that is not TOML, or not text, is named with the one command that
/// repairs it. Two faults brought at once, or one held beside one brought, are each named once; a
/// sound file, or one the editor did not save, gets no note, whatever another layer holds; and
/// under `--trust` the note comes before the review.
#[test]
fn a_config_edit_notes_what_a_write_would_refuse_or_ignore() {
    const STANDS: &str = "is refused as it stands";
    const NOT_TOML: &str = "is not valid TOML";
    const NOTE: &str = "sbx: note:";
    let edit = |fx: &Project, args: &[&str], body: Option<&str>| -> String {
        let mut cmd = fx.cmd(args);
        match body {
            Some(body) => cmd
                .env("VISUAL", "sh -c 'printf %s \"$FIX_BODY\" > \"$1\"' sh")
                .env("FIX_BODY", body),
            None => cmd.env("VISUAL", "true"),
        };
        let out = cmd.output().expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?} {body:?}:\n{err}");
        err
    };
    let naming = |err: &str, word: &str| err.lines().filter(|l| l.contains(word)).count();
    let global = |held: &str| {
        let fx = Project::new("net");
        let path = fx.config_home.path().join("sbx/sbx.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, held).unwrap();
        fx
    };
    let denny = "[fs]\ndenny = [\".env\"]\n";
    let moved = |body: &str| format!("# edited\n{body}");

    // Held by the global config: named on an edit that keeps it, on one that moves it, and on one
    // that changes nothing, with commands that reach the global config.
    for (held, body) in [
        (denny.to_string(), Some(moved(denny))),
        (denny.to_string(), None),
        (
            "gpu = \"yes\"\n".to_string(),
            Some(moved("gpu = \"yes\"\n")),
        ),
    ] {
        let fx = global(&held);
        let err = edit(&fx, &["config", "edit", "-g"], body.as_deref());
        assert_eq!(naming(&err, STANDS), 1, "{held:?} {body:?}:\n{err}");
        assert_eq!(naming(&err, NOTE), 1, "{held:?} {body:?}:\n{err}");
        assert!(
            err.contains("`sbx config unset <key> -g`") && err.contains("`sbx config edit -g`"),
            "{held:?} {body:?}:\n{err}"
        );
    }
    let err = edit(&global(denny), &["config", "edit", "-g"], None);
    assert_eq!(naming(&err, "`denny`"), 1, "{err}");

    // Held by the project config, whose commands take no flag.
    let fx = Project::new("net");
    fx.write_project(denny);
    let err = edit(&fx, &["config", "edit"], None);
    assert_eq!(naming(&err, STANDS), 1, "{err}");
    assert!(err.contains("`sbx config unset <key>` takes"), "{err}");

    // Brought by the edit, and stopping a launch from here: the launch's note alone, whether the
    // file was sound or held another fault the edit took out.
    for held in ["", "gpu = \"yes\"\n"] {
        let err = edit(&global(held), &["config", "edit", "-g"], Some(denny));
        assert_eq!(naming(&err, "`denny`"), 1, "{held:?}:\n{err}");
        assert_eq!(naming(&err, STANDS), 0, "{held:?}:\n{err}");
    }

    // Brought by the edit, one kind of fault at a time, whether a launch, the gate, or both see it:
    // one note, the loader and the gate wording a rule they both refuse each their own way.
    for brought in [
        "gui = \"bogus\"\n",
        "proc = \"bogus\"\n",
        "network = \"nonee\"\n",
        "[network]\nmode = \"bogus\"\n",
        "[network]\nmode = \"deny\"\ndeny = [\"*\"]\n",
        "[network]\nmode = \"deny\"\ndeny = [\"re:(\"]\n",
        "[network]\nmode = \"deny\"\ndeny = [\"@bad name\"]\n",
        "[network]\nmode = \"deny\"\n[network.reserve.\"bad!!!\"]\nby = [\"x\"]\n",
        "[fs]\nscan = [\"[\"]\n",
        "[fs]\nscan = [\"(?:a{500}){2000}\", \"(?:b{500}){2000}\"]\n",
        "[fs]\ndeny = [\"/abs\"]\n",
        "[secret.GH]\nheader = \"X\"\n",
        "gpu = \"yes\"\n",
    ] {
        let err = edit(&global(""), &["config", "edit", "-g"], Some(brought));
        assert_eq!(naming(&err, NOTE), 1, "{brought:?}:\n{err}");
    }

    // Brought to the project config, and to a profile a launch from here reads: one note about the
    // fault, the project's own note on fields that wait for trust aside.
    let star = "[network]\nmode = \"deny\"\ndeny = [\"*\"]\n";
    let err = edit(&Project::new("net"), &["config", "edit"], Some(star));
    assert_eq!(naming(&err, "`*` matches every host"), 1, "{err}");
    assert_eq!(naming(&err, STANDS), 0, "{err}");
    let fx = Project::new("net");
    fx.write_profile("my", "cmd = \"true\"\n");
    let profile = fx.profile_path("my");
    let err = edit(
        &fx,
        &["config", "edit", "-c", profile.to_str().unwrap()],
        Some(&format!("cmd = \"true\"\n{star}")),
    );
    assert_eq!(naming(&err, NOTE), 1, "{err}");

    // Brought to an app's profile, which the load then leaves out with a warning: no launch from
    // here stops on it.
    let fx = Project::new("net");
    fx.write_profile("my", "cmd = \"true\"\n");
    let profile = fx.profile_path("my");
    let err = edit(
        &fx,
        &["config", "edit", "-c", profile.to_str().unwrap()],
        Some("cmd = \"true\"\ncontract = \"bogus\"\n"),
    );
    assert_eq!(naming(&err, STANDS), 1, "{err}");
    assert!(
        err.contains(&format!("`sbx config edit -c {}`", profile.display())),
        "{err}"
    );

    // A key the load ignores: named when the edit brings it, not on the next edit.
    let fx = global("");
    let err = edit(&fx, &["config", "edit", "-g"], Some("gpuu = true\n"));
    assert_eq!(naming(&err, "`gpuu`"), 1, "{err}");
    let err = edit(&fx, &["config", "edit", "-g"], None);
    assert!(err.trim().is_empty(), "{err}");

    // Not TOML. Held, whether the edit moved it or changed nothing: the one command that repairs
    // it. Brought by the edit: the launch's note alone.
    for body in [Some(moved("gpu = \n")), None] {
        let err = edit(
            &global("gpu = \n"),
            &["config", "edit", "-g"],
            body.as_deref(),
        );
        assert_eq!(naming(&err, NOT_TOML), 1, "{body:?}:\n{err}");
        assert_eq!(naming(&err, NOTE), 1, "{body:?}:\n{err}");
        assert!(
            err.contains("until `sbx config edit -g` repairs it"),
            "{body:?}:\n{err}"
        );
    }
    let err = edit(&global(""), &["config", "edit", "-g"], Some("gpu = \n"));
    assert_eq!(naming(&err, NOT_TOML), 0, "{err}");
    assert_eq!(naming(&err, "cannot be read"), 1, "{err}");

    // Refused by the safety gate, as `set` refuses it.
    let fx = Project::new("net");
    let loose = fx.scratch().join("loose.toml");
    std::fs::write(&loose, "gpu = true\n").unwrap();
    std::fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
    let err = edit(
        &fx,
        &["config", "edit", "-c", loose.to_str().unwrap()],
        None,
    );
    assert!(
        err.contains("cannot read") && err.contains("world-writable"),
        "{err}"
    );

    // Two faults brought to a bundle: the one a launch now stops on, named by its note, and the one
    // only the gate sees, named as refused as it stands.
    let fx = Project::new("net");
    fx.write_profile("my", "cmd = \"true\"\nnetwork = \"allow\"\nuse = [\"b\"]\n");
    fx.write_bundle("b", "allow = [\"ok.example\"]\n");
    let bundle = fx.bundle_path("b");
    let err = edit(
        &fx,
        &["config", "edit", "-c", bundle.to_str().unwrap()],
        Some("deny = [\"evil.example\"]\nallow = [\"bad!!!\"]\n"),
    );
    assert_eq!(
        naming(&err, "uses a bundle whose `deny` entries"),
        1,
        "{err}"
    );
    assert_eq!(naming(&err, STANDS), 1, "{err}");
    assert_eq!(naming(&err, "`bad!!!`"), 1, "{err}");

    // A fault a bundle held, and one a launch now stops on that the edit brought beside it: each
    // named once.
    let fx = Project::new("net");
    fx.write_profile("my", "cmd = \"true\"\nnetwork = \"allow\"\nuse = [\"b\"]\n");
    fx.write_bundle("b", "allow = [\"bad!!!\"]\n");
    let bundle = fx.bundle_path("b");
    let err = edit(
        &fx,
        &["config", "edit", "-c", bundle.to_str().unwrap()],
        Some("allow = [\"bad!!!\"]\ndeny = [\"evil.example\"]\n"),
    );
    assert_eq!(
        naming(&err, "uses a bundle whose `deny` entries"),
        1,
        "{err}"
    );
    assert_eq!(naming(&err, STANDS), 1, "{err}");
    assert_eq!(naming(&err, NOTE), 2, "{err}");

    // A sound bundle edited under a global config that holds a fault: nothing about the global.
    let fx = global(denny);
    fx.write_bundle("b", "allow = [\"ok.example\"]\n");
    let bundle = fx.bundle_path("b");
    let err = edit(
        &fx,
        &["config", "edit", "-c", bundle.to_str().unwrap()],
        Some("allow = [\"ok2.example\"]\n"),
    );
    assert!(err.trim().is_empty(), "{err}");

    // A project config the editor did not save: nothing to say.
    let fx = Project::new("net");
    let err = edit(&fx, &["config", "edit"], None);
    assert!(err.trim().is_empty(), "{err}");
    assert!(!fx.proj.path().join(".sbx.toml").exists());

    // Saved as bytes that are not text: not TOML.
    let fx = global("");
    let out = fx
        .cmd(&["config", "edit", "-g"])
        .env("VISUAL", r#"sh -c 'printf "\377gpu = true\n" > "$1"' sh"#)
        .output()
        .expect("spawn sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(
        naming(&err, "is not valid TOML: not UTF-8 text"),
        1,
        "{err}"
    );

    // Trusted with `--trust --yes`: the note comes before the review of what trusting it grants.
    let fx = Project::new("net");
    fx.write_project(denny);
    let err = edit(&fx, &["config", "edit", "--trust", "--yes"], None);
    let stands = err.find(STANDS).expect(&err);
    let review = err.find("trusting it grants").expect(&err);
    assert!(stands < review, "{err}");

    // Sound before and after.
    let err = edit(
        &global("gpu = true\n"),
        &["config", "edit", "-g"],
        Some("gpu = false\n"),
    );
    assert!(err.trim().is_empty(), "{err}");
}

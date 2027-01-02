//! `sbx secret check` end to end against redirected homes: which credentials it resolves, what it
//! says of each, and that no value it read is printed.
//!
//! The sources here are the ones sbx reads itself, so no test needs a host that can sandbox. The
//! half that runs a resolver plugin, and compares the answer with a launch's, is in `tests/run.rs`.

#[macro_use]
mod common;
use common::project::Project;
use common::toml_text;

use std::path::Path;
use std::process::Output;

/// What every credential of these tests resolves to, which nothing the verb prints may hold.
const PLAINTEXT: &str = "sck-plaintext-4f1b";

/// A wire credential of the global config, for `host`, read from `from`.
fn wire(host: &str, from: &str, more: &str) -> String {
    format!(
        "[secret.\"{host}\"]\nfrom = {from}\nheader = \"Authorization\"\ntype = \"bearer\"\n{more}"
    )
}

/// The `file://` reference to `path`, as the TOML string that holds it.
fn file_ref(path: &Path) -> String {
    toml_text(&format!("file://{}", path.display()))
}

/// Run `sbx secret check <args>` with `SCK_SET` holding [`PLAINTEXT`] and `SCK_UNSET` absent, and
/// hold both streams to never showing it.
#[track_caller]
fn check(fx: &Project, args: &[&str]) -> (Option<i32>, String, String) {
    let mut cmd = fx.cmd(&["secret", "check"]);
    cmd.args(args)
        .env("SCK_SET", PLAINTEXT)
        .env_remove("SCK_UNSET");
    answered(&cmd.output().expect("spawn sbx"))
}

/// Put the broker plugin `fence` in the data directory of `fx`, under the directory `dir`, with
/// `manifest` at the end of its manifest.
fn install_broker(fx: &Project, dir: &str, manifest: &str) {
    let plugin = fx.data_home.path().join("sbx/plugins").join(dir);
    std::fs::create_dir_all(&plugin).unwrap();
    let manifest = format!(
        "name = \"fence\"\ntype = \"broker\"\nexec = \"broker\"\n[broker]\n\
         framing = \"line\"\nmax_frame = 64\n{manifest}"
    );
    std::fs::write(plugin.join("plugin.toml"), manifest).unwrap();
    common::write_executable(&plugin.join("broker"), "#!/bin/sh\nexit 1\n");
}

/// What the manifest of a broker that places a credential adds.
const PLACES: &str = "cage_env = [\"FENCE_SOCK\"]\nuses_secret = true\n";

/// The exit code and the two streams of `out`, held to not showing [`PLAINTEXT`].
#[track_caller]
fn answered(out: &Output) -> (Option<i32>, String, String) {
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        !stdout.contains(PLAINTEXT) && !stderr.contains(PLAINTEXT),
        "the value was printed:\n{stdout}{stderr}"
    );
    (out.status.code(), stdout, stderr)
}

/// The exit code is whether a launch would get every credential it needs: 1 when one does not
/// resolve, 0 when the ones that do not are optional, and the line says which source answered or
/// why none did.
#[test]
fn secret_check_exits_on_a_credential_that_does_not_resolve() {
    let fx = Project::new("secret");
    let held = fx.scratch().join("held");
    std::fs::write(&held, format!("{PLAINTEXT}\n")).unwrap();
    let two_lines = fx.scratch().join("two-lines");
    std::fs::write(&two_lines, format!("{PLAINTEXT}\n{PLAINTEXT}\n")).unwrap();
    let (held, two_lines) = (file_ref(&held), file_ref(&two_lines));

    // Where the credential is read from, what its entry adds, the code, and what is said.
    for (from, more, code, said) in [
        ("\"env://SCK_SET\"", "", 0, "from env SCK_SET"),
        (
            "\"env://SCK_UNSET\"",
            "",
            1,
            "no source resolved the secret for `Authorization` (tried: env SCK_UNSET)",
        ),
        (
            "[\"env://SCK_UNSET\", \"env://SCK_SET\"]",
            "",
            0,
            "from env SCK_SET",
        ),
        (
            "\"env://SCK_UNSET\"",
            "optional = true\n",
            0,
            "a run goes on with this destination denied",
        ),
        (held.as_str(), "", 0, "from file "),
        (two_lines.as_str(), "", 1, "control character"),
    ] {
        fx.write_global(&format!(
            "network = \"deny\"\n{}",
            wire("api.example.test", from, more)
        ));
        let tag = match (code, more.is_empty()) {
            (0, true) => "[ ok ]",
            (0, false) => "[warn]",
            _ => "[FAIL]",
        };
        let (exit, stdout, stderr) = check(&fx, &[]);
        assert_eq!(exit, Some(code), "{from}: {stdout}{stderr}");
        assert!(
            stdout.contains(&format!(
                "  {tag} api.example.test  wire -> https://api.example.test"
            )) && stdout.contains(said),
            "{from}: {stdout}{stderr}"
        );
        assert_eq!(
            stdout.lines().count(),
            1,
            "one credential, one line: {stdout}"
        );

        let (exit, stdout, _) = check(&fx, &["--json"]);
        assert_eq!(exit, Some(code), "{from}: {stdout}");
        let report: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
        assert_eq!(report["ok"], code == 0, "{from}: {report}");
        let one = &report["credentials"][0];
        assert_eq!(one["optional"], !more.is_empty(), "{from}: {report}");
        assert_eq!(one["ok"], tag == "[ ok ]", "{from}: {report}");
        assert_eq!(one["source"].is_null(), tag != "[ ok ]", "{from}: {report}");
        assert_eq!(one["error"].is_null(), tag == "[ ok ]", "{from}: {report}");
    }
}

/// Every credential a launch reads is checked: the wire ones, an operation's two kinds, a broker's
/// and the image registry's, each named as what it is for.
#[test]
fn secret_check_covers_every_credential_a_launch_reads() {
    let fx = Project::new("secret");
    install_broker(&fx, "fence", PLACES);
    fx.write_global(&format!(
        "network = \"deny\"\n\
         distro = {{ image = \"oci:registry.example.test/base:1\", auth = \"env://SCK_SET\" }}\n\
         {}\
         [broker.fence]\nsocket = \"/dev/null\"\nsecret = \"env://SCK_SET\"\n\
         [task.dump]\ncmd = [\"true\"]\nnetwork = [\"db.example.test\"]\n\
         [task.dump.secret]\nPGPASSWORD = \"env://SCK_UNSET\"\n\
         [task.dump.inject.\"db.example.test\"]\nfrom = \"env://SCK_SET\"\n\
         header = \"x-api-key\"\ntype = \"raw\"\n",
        wire(
            "api.example.test",
            "\"env://SCK_SET\"",
            "name = \"token\"\n"
        )
    ));
    let (exit, stdout, stderr) = check(&fx, &["--json"]);
    assert_eq!(exit, Some(1), "{stdout}{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
    let seen: Vec<(&str, &str, &str, bool)> = report["credentials"]
        .as_array()
        .expect("credentials")
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap(),
                c["kind"].as_str().unwrap(),
                c["scope"].as_str().unwrap(),
                c["ok"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("token", "wire", "project", true),
            ("PGPASSWORD", "task-env", "task dump", false),
            ("db.example.test", "wire", "task dump", true),
            ("fence", "broker", "broker fence", true),
            ("auth", "registry", "distro", true),
        ],
        "{stderr}"
    );

    // One that does not resolve is named as a launch names it.
    for (table, why) in [
        (
            "[broker.fence]\nsocket = \"/dev/null\"\nsecret = \"env://SCK_UNSET\"\n",
            "the secret for `fence`",
        ),
        (
            "distro = { image = \"oci:registry.example.test/base:1\", auth = \"env://SCK_UNSET\" }\n",
            "the secret for `the distribution registry`",
        ),
    ] {
        let alone = Project::new("secret");
        install_broker(&alone, "fence", PLACES);
        alone.write_global(table);
        let (exit, stdout, stderr) = check(&alone, &[]);
        assert_eq!(exit, Some(1), "{stdout}{stderr}");
        assert!(stdout.contains(why), "{stdout}");
    }

    // The inventory names the same ones, in the same order.
    let listed = common::json_of(&fx.run_ok(&["secret", "list", "--json"]));
    let named = |report: &serde_json::Value| -> Vec<[String; 3]> {
        let all = report["credentials"].as_array().expect("credentials");
        all.iter()
            .map(|c| ["name", "kind", "scope"].map(|key| c[key].as_str().unwrap().to_string()))
            .collect()
    };
    assert_eq!(named(&listed), named(&report));
    let sources: Vec<_> = listed["credentials"].as_array().unwrap()[3..]
        .iter()
        .map(|c| c["sources"].clone())
        .collect();
    assert_eq!(
        sources,
        [
            serde_json::json!(["env SCK_SET"]),
            serde_json::json!(["env SCK_SET"])
        ]
    );
    let listed = String::from_utf8(fx.run_ok(&["secret", "list", "--sources"]).stdout).unwrap();
    assert!(
        listed.ends_with(
            "\nfence  the credential this broker places  from env SCK_SET\n\
             auth  the credential of the `[distro]` registry  from env SCK_SET\n"
        ),
        "{listed}"
    );

    let (_, stdout, _) = check(&fx, &[]);
    for line in [
        "  [ ok ] token  wire -> https://api.example.test  from env SCK_SET\n",
        "  [FAIL] PGPASSWORD  env of task `dump`: no source",
        "  [ ok ] db.example.test  wire of task `dump` -> https://db.example.test  from env",
        "  [ ok ] fence  the credential this broker places  from env SCK_SET\n",
        "  [ ok ] auth  the credential of the `[distro]` registry  from env SCK_SET\n",
        "\n4 of 5 credentials resolved\n",
    ] {
        assert!(stdout.contains(line), "`{line}` in:\n{stdout}");
    }
}

/// A launch that stands no broker up, or one whose plugin places no credential, goes on without
/// reading the `secret`. So does the check: it says why, in the words of that launch, answers for
/// no source, and its exit code is the one of the other credentials.
#[test]
fn secret_check_reads_no_credential_of_a_broker_a_launch_does_without() {
    let fx = Project::new("secret");
    let host = fx.scratch().join("host.sock");
    let _host = std::os::unix::net::UnixListener::bind(&host).expect("bind the host resource");
    let inside = fx.proj.path().join("host.sock");
    let _inside = std::os::unix::net::UnixListener::bind(&inside).expect("bind in the project");
    let link = fx.proj.path().join("link.sock");
    std::os::unix::fs::symlink(&host, &link).unwrap();
    let at = |path: &Path| path.to_str().expect("a path in UTF-8").to_string();
    let absent = at(&fx.scratch().join("absent.sock"));
    let at_host_path = "at_host_path = true\nuses_secret = true\n";
    let places_none = "cage_env = [\"FENCE_SOCK\"]\n";
    // The manifests installed, the socket bound, and the reason, if the launch has one.
    for (manifests, socket, why) in [
        (&[PLACES][..], at(&host), None),
        (&[], at(&host), Some("names no installed broker plugin")),
        (
            &[PLACES, PLACES],
            at(&host),
            Some("claimed by more than one installed plugin"),
        ),
        (&[PLACES], absent, Some("which does not exist")),
        (
            &[PLACES],
            at(&link),
            Some("is a symlink where a cage writes"),
        ),
        (&[PLACES], at(&inside), Some("is where a cage writes")),
        (
            &[PLACES],
            "tcp://db.example.test:5432".into(),
            Some("which the network allowlist does not admit"),
        ),
        (
            &[at_host_path],
            "tcp://db.example.test:5432".into(),
            Some("find the socket at a fixed path"),
        ),
        (
            &[places_none],
            at(&host),
            Some("does not declare `uses_secret`"),
        ),
        (
            &[places_none],
            at(&inside),
            Some("does not declare `uses_secret`"),
        ),
    ] {
        let plugins = fx.data_home.path().join("sbx/plugins");
        if plugins.exists() {
            std::fs::remove_dir_all(&plugins).unwrap();
        }
        for (n, manifest) in manifests.iter().enumerate() {
            install_broker(&fx, &format!("fence-{n}"), manifest);
        }
        // Whether the source would answer makes no difference to one that is not asked.
        for source in ["SCK_SET", "SCK_UNSET"] {
            fx.write_global(&format!(
                "network = \"deny\"\n[broker.fence]\nsocket = {}\nsecret = \"env://{source}\"\n",
                toml_text(&socket)
            ));
            let said = format!("{why:?} {source}");
            let resolves = why.is_none() && source == "SCK_SET";
            let (exit, stdout, stderr) = check(&fx, &["--json"]);
            let code = i32::from(why.is_none() && !resolves);
            assert_eq!(exit, Some(code), "{said}: {stdout}{stderr}");
            let report: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
            assert_eq!(report["ok"], code == 0, "{said}: {report}");
            let one = &report["credentials"][0];
            assert_eq!(one["ok"], resolves, "{said}: {report}");
            assert_eq!(one["source"].is_string(), resolves, "{said}: {report}");
            assert_eq!(one["error"].is_string(), code == 1, "{said}: {report}");
            let unread = one["unread"].as_str();
            match why {
                Some(why) => assert!(unread.unwrap_or_default().contains(why), "{said}: {report}"),
                None => assert_eq!(unread, None, "{said}: {report}"),
            }

            let (exit, stdout, stderr) = check(&fx, &[]);
            assert_eq!(exit, Some(code), "{said}: {stdout}{stderr}");
            let Some(unread) = unread else { continue };
            let line = "  [warn] fence  the credential this broker places: \
                        a launch does not read it. ";
            assert_eq!(stdout, format!("{line}{unread}\n"), "{said}");
            assert!(!stderr.contains(unread), "said twice, {said}: {stderr}");
        }
    }

    // Nothing is made ready for it either, where the plugin its source asks for needs a cage to run
    // in: the engine named here is a directory, which is refused as soon as an engine is asked for.
    // And a credential that is not a broker's is read under whatever name the broker has.
    std::fs::remove_dir_all(fx.data_home.path().join("sbx/plugins")).unwrap();
    let vault = fx.data_home.path().join("sbx/plugins/vault");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::write(
        vault.join("plugin.toml"),
        "name = \"vault\"\ntype = \"resolver\"\nscheme = \"vault\"\nexec = \"resolve\"\n",
    )
    .unwrap();
    common::write_executable(&vault.join("resolve"), "#!/bin/sh\nexit 1\n");
    fx.write_global(&format!(
        "network = \"deny\"\n\
         distro = {{ image = \"oci:registry.example.test/base:1\", auth = \"env://SCK_SET\" }}\n\
         [broker.auth]\nsocket = {}\nsecret = \"vault://token\"\n",
        toml_text(&at(&host))
    ));
    let mut cmd = fx.cmd(&["secret", "check", "--json"]);
    cmd.env("SCK_SET", PLAINTEXT)
        .env("SBX_BWRAP_BIN", fx.scratch());
    let (exit, stdout, stderr) = answered(&cmd.output().expect("spawn sbx"));
    assert_eq!(exit, Some(0), "{stdout}{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
    let read: Vec<_> = report["credentials"]
        .as_array()
        .expect("the credentials")
        .iter()
        .map(|one| {
            (
                one["kind"].clone(),
                one["unread"].is_string(),
                one["ok"].clone(),
            )
        })
        .collect();
    let want = [("broker", true, false), ("registry", false, true)];
    assert_eq!(
        read,
        want.map(|(kind, unread, ok)| (kind.into(), unread, ok.into()))
    );
}

/// A credential sbx uses on the host is a declared one: a configuration whose only one is a
/// broker's or the registry's is not said to have none. A broker with no `secret` declares none.
#[test]
fn secret_list_names_a_credential_only_sbx_reads() {
    let fx = Project::new("secret");
    for (table, line) in [
        (
            "[broker.fence]\nsocket = \"/dev/null\"\nsecret = \"env://SCK_SET\"\n",
            "fence  the credential this broker places\n",
        ),
        (
            "distro = { image = \"oci:registry.example.test/base:1\", auth = \"env://SCK_SET\" }\n",
            "auth  the credential of the `[distro]` registry\n",
        ),
        (
            "[broker.fence]\nsocket = \"/dev/null\"\n",
            "no credentials are declared for this project\n",
        ),
    ] {
        fx.write_global(table);
        let out = fx.run_ok(&["secret", "list"]);
        let (_, stdout, stderr) = answered(&out);
        assert_eq!(stdout, line, "{table}{stderr}");
    }
}

/// `list` says which credential a launch goes on without, in the words of `config show`, for the
/// launch's own and for one of an operation. Each entry of the document answers, one the host alone
/// uses included, as `check` has it.
#[test]
fn secret_list_says_which_credential_a_launch_goes_on_without() {
    let fx = Project::new("secret");
    fx.write_global(&format!(
        "network = \"deny\"\n\
         distro = {{ image = \"oci:registry.example.test/base:1\", auth = \"env://SCK_SET\" }}\n\
         {}{}\
         [task.dump]\ncmd = [\"true\"]\nnetwork = [\"db.example.test\"]\n\
         [task.dump.secret.PGPASSWORD]\nfrom = \"env://SCK_SET\"\n\
         [task.dump.inject.\"db.example.test\"]\n\
         from = \"env://SCK_SET\"\nheader = \"Authorization\"\ntype = \"bearer\"\noptional = true\n",
        wire("api.example.test", "\"env://SCK_SET\"", "optional = true\n"),
        wire("needed.example.test", "\"env://SCK_SET\"", ""),
    ));
    let said = |args: &[&str]| {
        let out = fx.run_ok(args);
        common::stdout_of(&out)
    };
    let listed = said(&["secret", "list"]);
    let marked: Vec<&str> = listed
        .lines()
        .filter(|line| line.ends_with("(Authorization)  optional (destination denied)"))
        .filter_map(|line| line.split("  ").next())
        .collect();
    assert_eq!(marked, ["api.example.test", "db.example.test"], "{listed}");
    assert_eq!(listed.matches("optional").count(), 2, "{listed}");
    let sources = said(&["secret", "list", "--sources"]);
    let line = "(Authorization)  optional (destination denied)  from env SCK_SET\n";
    assert_eq!(sources.matches(line).count(), 2, "{sources}");

    let answers = |args: &[&str]| -> Vec<(String, serde_json::Value)> {
        let all = common::json_of(
            &fx.cmd(args)
                .env("SCK_SET", "x")
                .output()
                .expect("spawn sbx"),
        );
        let all = all["credentials"].as_array().expect("credentials").clone();
        all.into_iter()
            .map(|c| {
                (
                    c["name"].as_str().unwrap().to_string(),
                    c["optional"].clone(),
                )
            })
            .collect()
    };
    let listed = answers(&["secret", "list", "--json"]);
    let optional = |name: &str| {
        listed
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, o)| o.clone())
    };
    assert_eq!(optional("api.example.test"), Some(true.into()));
    assert_eq!(optional("needed.example.test"), Some(false.into()));
    assert_eq!(optional("PGPASSWORD"), Some(false.into()));
    assert_eq!(optional("auth"), Some(false.into()));
    assert_eq!(listed, answers(&["secret", "check", "--json"]));
}

/// `list` names what a launch from the same shell hands out. A variable that adds a credential adds
/// it to the listing, one that ends the filtering takes them out with a word on it, and a
/// configuration a launch refuses has no listing.
#[test]
fn secret_list_reads_the_overrides_a_launch_reads() {
    let fx = Project::new("secret");
    fx.write_global(&format!(
        "network = \"deny\"\n{}",
        wire("api.example.test", "\"env://SCK_SET\"", "")
    ));
    let list = |args: &[&str], set: &[(&str, &str)]| {
        let mut cmd = fx.cmd(&["secret", "list"]);
        cmd.args(args).envs(set.iter().copied());
        answered(&cmd.output().expect("spawn sbx"))
    };
    let own = "api.example.test  wire -> https://api.example.test (Authorization)\n";
    let (exit, stdout, stderr) = list(&[], &[]);
    assert_eq!((exit, stdout.as_str()), (Some(0), own), "{stderr}");

    let added = wire("added.example.test", "\"env://SCK_SET\"", "");
    let (exit, stdout, stderr) = list(&[], &[("SBX_CONFIG", &added)]);
    assert_eq!(exit, Some(0), "{stderr}");
    assert!(
        stdout.contains("added.example.test  wire -> https://added.example.test"),
        "{stdout}{stderr}"
    );
    let (_, stdout, _) = list(&["--json"], &[("SBX_CONFIG", &added)]);
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
    let names: Vec<_> = doc["credentials"].as_array().unwrap().iter().collect();
    assert!(
        names.iter().any(|c| c["name"] == "added.example.test"),
        "{doc}"
    );

    let (exit, stdout, stderr) = list(&[], &[("SBX_NET", "none")]);
    assert_eq!(exit, Some(0), "{stderr}");
    assert_eq!(stdout, "no credentials are declared for this project\n");
    assert!(
        stderr.contains("ignoring 1 HTTP-header secret(s)"),
        "what was left out is said: {stderr}"
    );

    let (exit, stdout, stderr) = list(&[], &[("SBX_NET", "nope")]);
    assert_eq!(exit, Some(2), "{stdout}{stderr}");
    assert!(
        stdout.is_empty() && stderr.contains("sbx: secret list: "),
        "{stderr}"
    );
}

/// A reference typed on the command line is resolved whether or not anything declares it, alone. One
/// that is none is a usage error, and one with no scheme is refused without being repeated: it may
/// be the secret, typed where its reference goes.
#[test]
fn secret_check_resolves_the_one_reference_it_is_given() {
    let fx = Project::new("secret");
    fx.write_global(&format!(
        "network = \"deny\"\n{}",
        wire("api.example.test", "\"env://SCK_UNSET\"", "")
    ));
    let (exit, stdout, stderr) = check(&fx, &["env://SCK_SET"]);
    assert_eq!(exit, Some(0), "{stdout}{stderr}");
    assert_eq!(stdout, "  [ ok ] env://SCK_SET  from env SCK_SET\n");

    let (exit, stdout, stderr) = check(&fx, &["env://SCK_UNSET"]);
    assert_eq!(exit, Some(1), "{stdout}{stderr}");
    assert!(
        stdout.starts_with("  [FAIL] env://SCK_UNSET: ") && stdout.contains("tried: env SCK_UNSET"),
        "{stdout}"
    );

    for (typed, said) in [
        ("sck-bare-token-9c2", "needs a scheme"),
        ("nope://x", "unknown secret resolver scheme `nope://`"),
        ("file://relative", "absolute path"),
    ] {
        let (exit, stdout, stderr) = check(&fx, &[typed]);
        assert_eq!(exit, Some(2), "{typed}: {stdout}{stderr}");
        assert!(
            stdout.is_empty() && stderr.contains(said),
            "{typed}: {stderr}"
        );
        assert!(
            !stderr.contains("sck-bare-token"),
            "a word with no scheme is repeated: {stderr}"
        );
    }
}

/// The sources read are the ones a launch reads: none that a project nobody approved declares, all
/// of them once it is approved, and none at all where a launch stops, on a project that changed.
#[test]
fn secret_check_reads_no_source_a_launch_would_not() {
    let fx = Project::new("secret");
    let declared = format!(
        "network = \"deny\"\n{}",
        wire("api.example.test", "\"env://SCK_UNSET\"", "")
    );
    fx.write_project(&declared);
    let (exit, stdout, stderr) = check(&fx, &[]);
    assert_eq!(exit, Some(0), "{stdout}{stderr}");
    assert_eq!(stdout, "no credentials are declared for this project\n");
    assert!(
        stderr.contains("sbx trust"),
        "the declaration left out is said: {stderr}"
    );

    fx.run_ok(&["trust", "--yes", ".sbx.toml"]);
    let (exit, stdout, stderr) = check(&fx, &[]);
    assert_eq!(exit, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("tried: env SCK_UNSET"), "{stdout}");

    fx.write_project(&declared.replace("SCK_UNSET", "SCK_SET"));
    let (exit, stdout, stderr) = check(&fx, &[]);
    assert_eq!(exit, Some(2), "{stdout}{stderr}");
    assert!(
        stdout.is_empty() && stderr.contains("changed since"),
        "{stdout}{stderr}"
    );

    // An entry the load leaves out is one a launch does not read: it is named, and not counted.
    std::fs::remove_file(fx.proj.path().join(".sbx.toml")).unwrap();
    fx.write_global(&format!(
        "network = \"deny\"\n{}",
        wire("api.example.test", "\"nope://x\"", "")
    ));
    let (exit, stdout, stderr) = check(&fx, &[]);
    assert_eq!(exit, Some(0), "{stdout}{stderr}");
    assert_eq!(stdout, "no credentials are declared for this project\n");
    assert!(
        stderr.contains("ignoring secret for `api.example.test`"),
        "{stderr}"
    );

    // A file of the project is one its cage can rewrite, which a launch refuses to read.
    let inside = fx.proj.path().join("token");
    std::fs::write(&inside, PLAINTEXT).unwrap();
    let (exit, stdout, stderr) = answered(
        &fx.cmd(&["secret", "check"])
            .arg(format!("file://{}", inside.display()))
            .output()
            .expect("spawn sbx"),
    );
    assert_eq!(exit, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("which is in the project"), "{stdout}");
}

/// `--app` checks what that app's launch resolves, the credentials of its profile among them, and an
/// app nothing declares is a usage error.
#[test]
fn secret_check_folds_the_app_it_is_given() {
    let fx = Project::new("secret");
    fx.write_profile(
        "demo",
        &format!(
            "cmd = \"true\"\nnetwork = \"deny\"\n{}",
            wire("api.example.test", "\"env://SCK_UNSET\"", "")
        ),
    );
    let (exit, stdout, stderr) = check(&fx, &[]);
    assert_eq!(exit, Some(0), "{stdout}{stderr}");
    assert_eq!(stdout, "no credentials are declared for this project\n");

    let (exit, stdout, stderr) = check(&fx, &["--app", "demo"]);
    assert_eq!(exit, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("[FAIL] api.example.test"), "{stdout}");

    let (exit, stdout, stderr) = check(&fx, &["-a", "nope"]);
    assert_eq!(exit, Some(2), "{stdout}{stderr}");
    assert!(
        stdout.is_empty() && stderr.contains("no app named"),
        "{stderr}"
    );
}

/// A path is the configuration's to spell, a line break and an escape sequence included: it is
/// written out on the line of the credential it belongs to, whether that resolves or not.
#[test]
fn secret_check_writes_out_what_a_locator_holds() {
    let fx = Project::new("secret");
    let odd = fx.scratch().join("a\n  [ ok ] forged\u{1b}[2J\u{202e}");
    for there in [false, true] {
        if there {
            std::fs::write(&odd, PLAINTEXT).unwrap();
        }
        fx.write_global(&format!(
            "network = \"deny\"\n{}",
            wire("api.example.test", &file_ref(&odd), "")
        ));
        let (exit, stdout, stderr) = check(&fx, &[]);
        assert_eq!(exit, Some(i32::from(!there)), "{stdout}{stderr}");
        assert_eq!(stdout.lines().count(), 1, "{stdout}");
        assert!(
            stdout.contains("a\\x0a  [ ok ] forged\\x1b[2J\\u{202e}")
                && !stdout.contains(['\u{1b}', '\u{202e}']),
            "{stdout:?}"
        );
    }
}

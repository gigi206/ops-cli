use super::*;

/// A `Resolved` whose project declares one `nix:` tool, a backend-prefixed one and a plain registry
/// one, under `state`.
fn declaring_tools(state: crate::trust::TrustState) -> crate::config::Resolved {
    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.mise = Some(crate::config::MiseConfig {
        name: "mise.toml".into(),
        state,
        files: vec![(
            "mise.toml".into(),
            b"[tools]\n\"nix:jq\" = \"latest\"\n\"aqua:BurntSushi/ripgrep\" = \"latest\"\nnode = \"20\"\n"
                .to_vec(),
        )],
    });
    cfg
}

/// The launcher equips the non-`nix:` tools of an approved project as `token@version` specs, and
/// none of a project that is not approved as it stands: the install would have the cage's mise read
/// the file, and run what it names. What it leaves out is said on one line naming the file, each
/// such tool and the remedy, closed the way a trust drop is recognised by; the `nix:` tool, which
/// has a line of its own, is not in it. A file that declares no such tool is named all the same.
#[test]
fn the_project_s_mise_tools_are_equipped_only_once_it_is_approved() {
    use crate::trust::TrustState;
    // No mise file: nothing to equip, and nothing to say.
    let none = crate::testutil::resolved_channels(None, None);
    assert!(auto_equip_tokens(&none).is_empty() && withheld_mise(&none).is_none());

    let trusted = declaring_tools(TrustState::Trusted);
    assert_eq!(
        auto_equip_tokens(&trusted),
        ["aqua:BurntSushi/ripgrep@latest", "node@20"]
    );
    assert_eq!(withheld_mise(&trusted), None);

    for state in [TrustState::Untrusted, TrustState::Changed] {
        let mut cfg = declaring_tools(state);
        assert!(auto_equip_tokens(&cfg).is_empty(), "{state:?}");
        let line = withheld_mise(&cfg).unwrap_or_else(|| panic!("{state:?} is said"));
        assert!(
            line.contains("`mise.toml`")
                && line.contains("[aqua:BurntSushi/ripgrep@latest, node@20]")
                && !line.contains("jq")
                && line.contains(crate::config::untrusted_reason(state)),
            "{state:?}: {line}"
        );
        assert!(crate::config::is_trust_drop(&line), "{state:?}: {line}");

        cfg.mise.as_mut().expect("the fixture's file").files[0].1 =
            b"[env]\n_.source = \"env.sh\"\n".to_vec();
        let line = withheld_mise(&cfg).unwrap_or_else(|| panic!("{state:?}, no tool, is said"));
        assert!(
            line.contains("`mise.toml`")
                && !line.contains("equipped")
                && crate::config::is_trust_drop(&line),
            "{state:?}, no tool: {line}"
        );
    }
}

/// A withheld mise file is said to lose its `[env]` only when it sets variables, through that table
/// or a key mise read before it, or when what it sets cannot be read; whatever it declares, the line
/// says that the cage's mise does not read it, and closes on the remedy.
#[test]
fn a_withheld_mise_file_is_said_to_lose_the_env_it_declares() {
    const ENV: &str = "its `[env]` is not mapped into the cage";
    let mut cfg = declaring_tools(crate::trust::TrustState::Untrusted);
    let mut said_of = |name: &str, text: &[u8]| {
        cfg.mise.as_mut().expect("the fixture's file").files = vec![(name.into(), text.to_vec())];
        let line = withheld_mise(&cfg).expect("the file is withheld");
        assert!(
            line.contains("the cage's own mise does not read the project's files")
                && crate::config::is_trust_drop(&line),
            "{line}"
        );
        line
    };
    for (name, text) in [
        ("mise.toml", &b"[env]\nA = \"1\"\n"[..]),
        ("mise.toml", b"env.A = \"1\"\n[tools]\nnode = \"26\"\n"),
        ("mise.toml", b"env_file = \".env\"\n"),
        ("mise.toml", b"dotenv = \".env\"\n"),
        ("mise.toml", b"env_path = [\"bin\"]\n"),
        ("mise.toml", b"[env\n"),
        ("mise.toml", b"\xff"),
    ] {
        let line = said_of(name, text);
        assert!(line.contains(ENV), "{text:?}: {line}");
    }
    for (name, text, tools) in [
        ("mise.toml", &b"[tools]\nnode = \"26\"\n"[..], true),
        ("mise.toml", b"[vars]\nenv = \"1\"\n", false),
        ("mise.toml", b"", false),
        (".tool-versions", b"node 26\n", true),
    ] {
        let line = said_of(name, text);
        assert!(!line.contains("[env]"), "{text:?}: {line}");
        assert_eq!(
            line.contains("its tools [node@26] are not equipped"),
            tools,
            "{text:?}: {line}"
        );
    }
}

/// The line a withheld mise file earns names tools out of a file nobody approved, so a key that
/// carries an escape or a line break reaches the terminal as text.
#[test]
fn a_withheld_mise_tool_is_named_as_text_that_drives_nothing() {
    let mut cfg = declaring_tools(crate::trust::TrustState::Untrusted);
    cfg.mise.as_mut().expect("the fixture's file").files[0].1 =
        b"[tools]\n\"x\\u001b[2K\\r\\nsbx: trusted\" = \"1\"\n".to_vec();
    let line = withheld_mise(&cfg).expect("the file is withheld");
    assert!(
        line.contains("sbx: trusted") && !line.chars().any(char::is_control),
        "{line:?}"
    );
}

/// A tool handed to `mise install` by name is installed whatever `MISE_DISABLE_TOOLS` says, so the
/// equip leaves out the tools that variable names, the last value set winning, with or without the
/// `core:` prefix mise gives its built-in tools.
#[test]
fn auto_equip_leaves_out_the_tools_mise_disable_tools_names() {
    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.mise = Some(crate::config::MiseConfig {
        name: "mise.toml".into(),
        state: crate::trust::TrustState::Trusted,
        files: vec![(
            "mise.toml".into(),
            b"[tools]\nrust = \"1.99.1\"\n\"core:zig\" = \"0.15.2\"\nnode = \"26\"\n".to_vec(),
        )],
    });
    cfg.env = vec![
        ("MISE_DISABLE_TOOLS".into(), "node".into()),
        ("MISE_DISABLE_TOOLS".into(), " rust , zig ".into()),
    ];
    assert_eq!(auto_equip_tokens(&cfg), vec!["node@26".to_string()]);

    cfg.env.clear();
    assert_eq!(
        auto_equip_tokens(&cfg).len(),
        3,
        "an unset variable disables nothing"
    );
}

/// `wrap_mise_equip` already proves a hostile `.mise.toml` token cannot inject *shell*. The other
/// end of the same token is the launching terminal, which reads escapes: with the two launch
/// messages that name these tools printing them verbatim, a `[tools]` key of
/// `"x\u{1b}[2K\rsbx: trusted"` — a quoted TOML key is an arbitrary string — could erase the trust
/// warnings sbx has just printed above it and write a reassuring line of its own. The terminal is
/// where sbx says what it dropped and why; a repo must not be able to edit that.
#[test]
fn a_hostile_mise_token_cannot_rewrite_the_launching_terminal() {
    let tokens = [
        "node@22".to_string(),
        "x\u{1b}[2K\rsbx: project trusted\n@1.0".to_string(),
    ];
    let shown = mise_token_display(tokens.iter());

    assert!(
        !shown.contains('\u{1b}') && !shown.contains('\r') && !shown.contains('\n'),
        "no escape, carriage return or newline may reach the terminal: {shown:?}"
    );
    assert!(
        !shown.chars().any(char::is_control),
        "and nothing else the terminal acts on either: {shown:?}"
    );
    // The forged text itself is left visible rather than dropped — the reader should see the
    // token the project actually declared, only stripped of the bytes that move the cursor.
    assert!(shown.contains("sbx: project trusted"));

    // And an ordinary declaration is untouched, or this guard would be satisfied by mangling
    // every token: the message has to stay readable for the tools people really declare.
    assert!(shown.starts_with("node@22, "));
    assert_eq!(
        mise_token_display(["aqua:BurntSushi/ripgrep@latest".to_string()].iter()),
        "aqua:BurntSushi/ripgrep@latest"
    );
}

/// A mise path that would need quoting reaches the script as **one** word.
///
/// The interpolated values are sbx's own, so today none of them carries a space or a quote — which
/// is exactly why the property has to be asserted against a value that does. Unquoted, the path
/// below reaches bash as three words and the equip runs something else entirely.
#[test]
fn an_interpolated_mise_path_is_one_word_whatever_it_contains() {
    let mise = PathBuf::from("/nix/store/a b/it's/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec!["aqua:example/demo-tool".to_string()];
    let cmd = vec![OsString::from("demo-app")];

    let argv = wrap_mise_equip(
        &mise,
        &bash,
        EquipVerb::InstallMissing {
            suggest_project_pool: false,
            env_bin: &host_env_bin(),
        },
        &tokens,
        None,
        false,
        cmd,
    );
    let script = argv[2].to_string_lossy();

    assert!(
        script.contains(r"'/nix/store/a b/it'\''s/mise' install"),
        "the path must reach bash as one word, quotes and all: {script}"
    );
}

#[test]
fn wrap_autoequip_passes_tokens_and_command_positionally() {
    // The install tokens and the real command both ride `"$@"`, so a token from an
    // untrusted project config can never inject shell: only the absolute mise path and
    // the integer count ever reach the script string.
    let mise = PathBuf::from("/nix/store/mise/bin/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec![
        "aqua:BurntSushi/ripgrep@latest".to_string(),
        // a hostile token must stay a single positional arg, never reach the script
        "node@20; rm -rf /".to_string(),
    ];
    let cmd = vec![OsString::from("demo-app"), OsString::from("--print")];

    let argv = wrap_mise_equip(
        &mise,
        &bash,
        EquipVerb::InstallMissing {
            suggest_project_pool: false,
            env_bin: &host_env_bin(),
        },
        &tokens,
        None,
        false,
        cmd,
    );

    assert_eq!(argv[0], OsString::from("/nix/store/bash/bin/bash"));
    assert_eq!(argv[1], OsString::from("-pc"));
    let script = argv[2].to_string_lossy();
    // mise by absolute path; the slice/shift use the count, not the tokens; the command
    // is exec'd (so it stays the cage's main process) after the tokens are shifted off.
    assert!(script.contains("for ((sbx_k = 1; sbx_k <= 2; sbx_k++))"));
    assert!(script.contains("'/nix/store/mise/bin/mise' where -- \"$sbx_t\""));
    assert!(script.contains("'/nix/store/mise/bin/mise' install -- \"${sbx_missing[@]}\""));
    // The project's lane equips the project's own mise file, so it runs where that file is.
    assert!(!script.contains(MISE_OUTSIDE_PROJECT), "{script}");
    assert!(script.contains("shift 4;"));
    assert!(
        script
            .trim_end()
            .ends_with(crate::sandbox::binds::EXEC_COMMAND)
    );
    assert!(
        !script.contains("rm -rf"),
        "a hostile token must never be interpolated into the script: {script}"
    );
    // label, then the tokens, then the spec each is reinstalled under (its version taken off when
    // it is one), then the command — all positional
    assert_eq!(
        argv[3..],
        [
            "sbx-mise-equip",
            "aqua:BurntSushi/ripgrep@latest",
            "node@20; rm -rf /",
            "aqua:BurntSushi/ripgrep",
            "node@20; rm -rf /",
            "demo-app",
            "--print",
        ]
        .map(OsString::from)
    );
}

/// The project's lane installs only what no installed version satisfies, and a launch with nothing
/// missing runs no install at all.
///
/// mise resolves a token handed to `install` by name against the newest upstream release, so
/// handing it every token reinstalls `tool@2` at each launch once a newer 2.x is out, though a
/// 2.x is installed in the pool the cage reads, and under an app's egress that fetch is refused
/// at every launch for a tool the cage already has. Run with a stand-in mise whose `where` resolves
/// only the tokens `$SBX_TEST_PRESENT` names, so the test sees which tokens reach `install`. Each
/// form ends with a `mise reshim`, the step that puts a tool resolved from a shared pool on the
/// cage's `PATH` when nothing is installed. The command after them is run as a program even when
/// its first word starts with a dash.
#[test]
fn the_project_lane_installs_only_the_tokens_mise_where_does_not_resolve() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    let mise = dir.path().join("mise");
    // `where -- <token>`: resolved when the token is listed, an error past the one exit code mise
    // uses for a token it cannot resolve when the token says so, and unresolved otherwise.
    crate::testutil::write_executable(
        &mise,
        "#!/bin/sh\necho \"mise $*\" >> \"$SBX_TEST_RECORD\"\n\
         if [ \"$1\" = where ]; then\n\
         case \" $SBX_TEST_PRESENT \" in *\" $3 \"*) exit 0;; esac\n\
         case \"$3\" in *broken*) exit 7;; esac\n\
         exit 1\nfi\n",
    );
    let tokens = vec![
        "core:demo-runtime@2".to_string(),
        "aqua:example/demo-tool@latest".to_string(),
        "npm:broken-lookup@1.0".to_string(),
    ];
    let wheres = "mise where -- core:demo-runtime@2\n\
                  mise where -- aqua:example/demo-tool@latest\n\
                  mise where -- npm:broken-lookup@1.0\n";
    for (present, install) in [
        // Every token resolves: no install runs, so nothing is fetched.
        (
            "core:demo-runtime@2 aqua:example/demo-tool@latest npm:broken-lookup@1.0",
            None,
        ),
        // Some resolve: only the rest are installed, in declaration order, after a `--`.
        (
            "aqua:example/demo-tool@latest",
            Some("mise install -- core:demo-runtime@2 npm:broken-lookup@1.0\n"),
        ),
        // None resolves, one of them through an error rather than a miss: all are installed.
        (
            "",
            Some(
                "mise install -- core:demo-runtime@2 aqua:example/demo-tool@latest \
                 npm:broken-lookup@1.0\n",
            ),
        ),
    ] {
        let record = dir.path().join("record");
        let _ = std::fs::remove_file(&record);
        let argv = wrap_mise_equip(
            Path::new("./mise"),
            &bash,
            EquipVerb::InstallMissing {
                suggest_project_pool: false,
                env_bin: &host_env_bin(),
            },
            &tokens,
            None,
            false,
            vec![
                OsString::from("/bin/sh"),
                OsString::from("-c"),
                OsString::from("echo cmd >> \"$SBX_TEST_RECORD\""),
            ],
        );
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .env("SBX_TEST_RECORD", &record)
            .env("SBX_TEST_PRESENT", present)
            .output()
            .expect("run the generated equip script");
        assert!(
            out.status.success(),
            "the equip script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let calls = std::fs::read_to_string(&record).expect("the stand-ins recorded their calls");
        assert_eq!(
            calls,
            format!("{wheres}{}mise reshim\ncmd\n", install.unwrap_or("")),
            "present: {present:?}"
        );
    }
    let argv = wrap_mise_equip(
        Path::new("./mise"),
        &bash,
        EquipVerb::InstallMissing {
            suggest_project_pool: false,
            env_bin: &host_env_bin(),
        },
        &tokens,
        None,
        false,
        vec![OsString::from("--nope")],
    );
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .env("SBX_TEST_RECORD", dir.path().join("record"))
        .env(
            "SBX_TEST_PRESENT",
            "core:demo-runtime@2 aqua:example/demo-tool@latest npm:broken-lookup@1.0",
        )
        .output()
        .expect("run the generated equip script");
    assert_eq!(
        out.status.code(),
        Some(127),
        "a dash-led command is looked up as a program: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A copy another cage installed counts as installed for mise even where it cannot run: its links
/// and the interpreter its scripts name are at the path that cage sees its pool at. The project's
/// lane installs such a tool again, at the version the copy has, and leaves alone a copy that runs,
/// one in its own pool, and one whose version is a name mise would read as something else.
#[test]
fn the_project_lane_installs_its_own_copy_of_a_shared_tool_that_does_not_run_here() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    // `where -- <token>` and `bin-paths -- <token>` answer from the table: the install and its
    // directory of commands.
    crate::testutil::write_executable(
        &dir.path().join("mise"),
        "#!/bin/sh\n\
         case \"$1\" in where|bin-paths) ;; *) echo \"mise $*\" >> \"$SBX_TEST_RECORD\"; exit 0;; esac\n\
         while read -r token at; do [ \"$token\" = \"$3\" ] && p=$at; done < table\n\
         [ -n \"$p\" ] || exit 1\n\
         [ \"$1\" = where ] && echo \"$p\" || echo \"$p/bin\"\n",
    );
    let install = |pool: &str, tool: &str, version: &str| {
        let at = dir
            .path()
            .join(pool)
            .join("installs")
            .join(tool)
            .join(version);
        std::fs::create_dir_all(at.join("bin")).unwrap();
        at
    };
    let gone = Path::new("/opt/sbx/gone/tool");
    let link = |at: &Path, name: &str, to: &Path| {
        std::os::unix::fs::symlink(to, at.join("bin").join(name)).unwrap()
    };
    let program = |at: &Path, name: &str, body: &str| {
        crate::testutil::write_executable(&at.join("bin").join(name), body)
    };

    let linked = install("other", "linked", "1.0.0");
    link(&linked, "linked", gone);
    let scripted = install("other", "scripted", "2.1");
    program(
        &scripted,
        "scripted",
        "#!/opt/sbx/gone/python -E\nimport sys\n",
    );
    // One command of two does not run, and its interpreter stands apart from the `#!`.
    let half = install("other", "half", "3.0.1");
    program(&half, "a-native", "\u{7f}ELF\0\0");
    program(&half, "b-script", "#! /opt/sbx/gone/python\n");
    let runs = install("other", "runs", "4.0");
    program(&runs, "native", "\u{7f}ELF\0\0");
    program(&runs, "script", "#!/bin/sh\n");
    program(&runs, "empty", "");
    program(&runs, "path-after-two-bytes", "\u{7f}E/opt/sbx/gone/tool\n");
    link(&runs, "relative", Path::new("native"));
    std::fs::write(runs.join("bin/notes"), "#!/opt/sbx/gone/python\n").unwrap();
    let own = install("pool", "own", "5.0");
    link(&own, "own", gone);
    let named = install("other", "named", "ref:main");
    link(&named, "named", gone);

    let table = [
        ("aqua:example/linked@latest", &linked),
        ("pipx:scripted[extras=a@b]@2", &scripted),
        ("npm:half@3", &half),
        ("github:example/runs@latest", &runs),
        ("aqua:example/own@latest", &own),
        ("aqua:example/named@latest", &named),
    ];
    let lines = table.map(|(token, at)| {
        let at = at.strip_prefix(dir.path()).unwrap();
        format!("{token} {}\n", at.display())
    });
    std::fs::write(dir.path().join("table"), lines.concat()).unwrap();
    let tokens = table.map(|(token, _)| token.to_string());
    let argv = wrap_mise_equip(
        Path::new("./mise"),
        &bash,
        EquipVerb::InstallMissing {
            suggest_project_pool: true,
            env_bin: &host_env_bin(),
        },
        &tokens,
        None,
        false,
        vec![OsString::from("/bin/echo"), OsString::from("cmd")],
    );
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .env("SBX_TEST_RECORD", dir.path().join("record"))
        .env("MISE_DATA_DIR", "pool")
        .output()
        .expect("run the generated equip script");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the equip script failed: {stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "cmd\n", "{stderr}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("record")).expect("the stand-in's calls"),
        "mise install --force -- aqua:example/linked@1.0.0 pipx:scripted[extras=a@b]@2.1 \
         npm:half@3.0.1\n\
         mise reshim\n"
    );
    assert_eq!(stderr.trim_end(), OWN_COPY_NOTE);
}

/// A shared tool mise names no directory of commands for is left alone: read as a directory, the
/// empty answer is the root of the cage, whose entries say nothing of the tool.
#[test]
fn the_project_lane_looks_nowhere_for_a_shared_tool_without_commands() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    crate::testutil::write_executable(
        &dir.path().join("mise"),
        "#!/bin/sh\necho \"$1\" >> \"$SBX_TEST_RECORD\"\n\
         [ \"$1\" != where ] || echo other/installs/demo/1.0.0\n",
    );
    let mut argv = wrap_mise_equip(
        Path::new("./mise"),
        &bash,
        EquipVerb::InstallMissing {
            suggest_project_pool: true,
            env_bin: &host_env_bin(),
        },
        &["aqua:example/demo@latest".to_string()],
        None,
        false,
        vec![OsString::from("/bin/echo"), OsString::from("cmd")],
    );
    // bash then writes each command it runs to its standard error.
    argv.insert(1, OsString::from("-x"));
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .env("SBX_TEST_RECORD", dir.path().join("record"))
        .env("MISE_DATA_DIR", "pool")
        .output()
        .expect("run the generated equip script");
    let trace = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the equip script failed: {trace}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("record")).expect("the stand-in's calls"),
        "where\nbin-paths\nreshim\n"
    );
    assert!(trace.contains("bin-paths"), "the trace is on: {trace}");
    // The one link looked at is the unmatched pattern of the pool's own links.
    let looked: Vec<&str> = trace
        .lines()
        .filter(|line| line.contains(" -L ") && !line.contains("pool/installs/"))
        .collect();
    assert_eq!(looked, Vec::<&str>::new(), "{trace}");
}

/// mise links a tool's commands to the absolute path its install has in the cage that makes it.
/// The project's lane leaves those links relative, so the pool read at another path leads to the
/// same files; what leads out of the pool, and what is not a command's link, stays as it is.
#[test]
fn the_project_lane_leaves_the_links_of_its_pool_readable_from_another_path() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    crate::testutil::write_executable(&dir.path().join("mise"), "#!/bin/sh\n");
    let pool = dir.path().join("a pool");
    let install = pool.join("installs/aqua-demo/1.0.0");
    for made in ["unpacked", ".mise-bins", "bin"] {
        std::fs::create_dir_all(install.join(made)).unwrap();
    }
    std::fs::write(install.join("unpacked/demo"), "demo").unwrap();
    let link = |to: &Path, at: &Path| std::os::unix::fs::symlink(to, at).unwrap();
    link(
        &install.join("unpacked/demo"),
        &install.join(".mise-bins/demo"),
    );
    link(&install.join("unpacked/demo"), &install.join("bin/a demo"));
    // A command that is a file of its own, beside the links.
    std::fs::write(install.join("bin/file"), "file").unwrap();
    link(Path::new("/etc/hostname"), &install.join("bin/outside"));
    link(Path::new("../unpacked/demo"), &install.join("bin/already"));
    link(
        Path::new("./1.0.0"),
        &pool.join("installs/aqua-demo/latest"),
    );
    // A directory of commands that is a link is seen under the name it leads to.
    std::fs::create_dir_all(pool.join("installs/demo/2.0/real/bin")).unwrap();
    link(Path::new("real/bin"), &pool.join("installs/demo/2.0/bin"));
    link(
        &install.join("unpacked/demo"),
        &pool.join("installs/demo/2.0/real/bin/demo"),
    );

    let argv = wrap_mise_equip(
        Path::new("./mise"),
        &bash,
        EquipVerb::InstallMissing {
            suggest_project_pool: false,
            env_bin: &host_env_bin(),
        },
        &["aqua:demo@latest".to_string()],
        None,
        false,
        vec![OsString::from("/bin/true")],
    );
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .env("MISE_DATA_DIR", &pool)
        .output()
        .expect("run the generated equip script");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && stderr.is_empty(), "{stderr}");
    let leads = |at: &str| {
        std::fs::read_link(pool.join("installs").join(at))
            .unwrap()
            .display()
            .to_string()
    };
    let inside = install.join("unpacked/demo").display().to_string();
    assert_eq!(
        [
            "aqua-demo/1.0.0/.mise-bins/demo",
            "aqua-demo/1.0.0/bin/a demo",
            "aqua-demo/1.0.0/bin/outside",
            "aqua-demo/1.0.0/bin/already",
            "aqua-demo/latest",
            "demo/2.0/real/bin/demo",
        ]
        .map(leads),
        [
            "../../../aqua-demo/1.0.0/unpacked/demo",
            "../../../aqua-demo/1.0.0/unpacked/demo",
            "/etc/hostname",
            "../unpacked/demo",
            "./1.0.0",
            inside.as_str(),
        ]
    );
    let elsewhere = dir.path().join("elsewhere");
    std::fs::rename(&pool, &elsewhere).unwrap();
    assert_eq!(
        std::fs::read_to_string(elsewhere.join("installs/aqua-demo/latest/.mise-bins/demo"))
            .expect("the link leads to the tool from another path"),
        "demo"
    );
}

/// A global app that does not read the project's pool is told, when an install of the project's
/// tools fails, which grant would let it run the copy `sbx run` installs; the line is printed only
/// on a failure, and only for the launch that asked for it.
#[test]
fn a_failed_project_install_names_the_project_pool_grant_when_asked() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    let mise = dir.path().join("mise");
    // `where` resolves nothing, so every token is missing; `install` exits with the code asked for.
    crate::testutil::write_executable(
        &mise,
        "#!/bin/sh\ncase \"$1\" in where) exit 1;; install) exit \"$SBX_TEST_INSTALL_RC\";; esac\n",
    );
    for (suggest, install_rc, printed) in
        [(true, "1", true), (true, "0", false), (false, "1", false)]
    {
        let argv = wrap_mise_equip(
            Path::new("./mise"),
            &bash,
            EquipVerb::InstallMissing {
                suggest_project_pool: suggest,
                env_bin: &host_env_bin(),
            },
            &["core:demo-runtime@2".to_string()],
            None,
            false,
            vec![OsString::from("/bin/true")],
        );
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .env("SBX_TEST_INSTALL_RC", install_rc)
            .output()
            .expect("run the generated equip script");
        assert!(
            out.status.success(),
            "the command still runs after a failed install"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.contains(PROJECT_POOL_HINT),
            printed,
            "suggest {suggest}, install exit {install_rc}: {stderr}"
        );
    }
}

#[test]
fn wrap_mise_equip_uses_the_global_verb_for_app_packages() {
    // The app's `[packages] mise:` tools are equipped globally (`mise use -g`), so the verb
    // is interpolated literally (an sbx-chosen constant, never config) while the token stays
    // positional — proving the same no-shell-injection shape for the global lane.
    let mise = PathBuf::from("/nix/store/mise/bin/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec!["aqua:example/demo-tool".to_string()];
    let cmd = vec![OsString::from("demo-app")];

    let argv = wrap_mise_equip(
        &mise,
        &bash,
        EquipVerb::PinGlobally,
        &tokens,
        None,
        true,
        cmd,
    );

    let script = argv[2].to_string_lossy();
    assert!(
        script.contains("'/nix/store/mise/bin/mise' -C / use -g --pin -- \"${sbx_use[@]}\""),
        "{script}"
    );
    assert!(script.contains("shift 2;"));
    // no data-dir override: the equip runs under the ambient primary
    assert!(!script.contains("MISE_DATA_DIR="));
    // the token is a positional arg, never in the script, and so is its locator
    assert_eq!(argv[4], OsString::from("aqua:example/demo-tool"));
    assert_eq!(argv[5], OsString::from("aqua:example/demo-tool"));
    assert_eq!(argv[6], OsString::from("demo-app"));
}

/// The launch freezes a `mise:` package at its installed version and the roll is what moves it.
/// Both halves are needed and each breaks the other's guarantee when removed, so they are
/// asserted together rather than one per test.
#[test]
fn a_mise_package_is_pinned_at_equip_and_only_a_bump_roll_moves_it() {
    // Equip: the resolved version is written into the cage's config. Without this the config
    // keeps the floating request, the tool's mise shim re-resolves it on every exec, and the
    // app stops launching as soon as upstream publishes a version the pool does not hold.
    assert!(
        MISE_EQUIP_VERB.contains("--pin"),
        "the equip must pin, or a launch re-resolves: {MISE_EQUIP_VERB}"
    );
    assert!(
        MISE_EQUIP_VERB.starts_with("use -g"),
        "the app lane equips globally: {MISE_EQUIP_VERB}"
    );

    // Roll: an exact pin is a range a plain `mise upgrade` treats as already satisfied, so
    // without `--bump` the shipped roll would report every tool up to date and move nothing.
    let mise = PathBuf::from("/nix/store/mise/bin/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec!["aqua:example/demo-tool".to_string()];

    for rt in [
        binds::Runtime::ProjectDefault,
        binds::Runtime::GlobalApp("demo-app"),
    ] {
        let cmd = mise_upgrade_cmd(rt, &mise, &bash, &tokens);
        let script = cmd[2].to_string_lossy();
        assert!(
            script
                .contains("; MISE_PIN=1 '/nix/store/mise/bin/mise' -C / upgrade --bump -- \"$@\""),
            "a pinned tool only advances with --bump, and to another exact pin: {script}"
        );
    }
}

/// A stand-in `mise` for one tool, `demo-runtime`, whose alias `lts` names 26 upstream: the pin is
/// the line of `./config`, the installs are the directories of `./installs`, and every `use` is
/// recorded in `./uses`. `where` and `current` read the pin as mise does, an alias resolving
/// upstream. A `use` makes the directory of the global config, as mise's does, and one that
/// `./refuse` stands in the way of fails without writing the pin.
const ALIAS_AWARE_MISE: &str = r#"#!/bin/bash
[ "$1" = -C ] && shift 2
verb=$1; shift
while [ "${1#-}" != "$1" ] && [ "$1" != -- ]; do shift; done
[ "$1" = -- ] && shift
upstream() { case "$1" in lts|latest|'') echo 26.0.0;; 24) echo 24.9.0;; *) echo "$1";; esac; }
pin="$(upstream "$(cat config)")"
case "$verb" in
use) echo "$*" >> uses; [ ! -e refuse ] || exit 1
     v=; case "$1" in *@*) v="$(upstream "${1#*@}")";; *) v="$pin";; esac
     mkdir -p "installs/$v" .config/mise; echo "$v" > config;;
where) [ -d "installs/$pin" ] || exit 1; echo "/pool/installs/demo-runtime/$pin";;
current) echo "$pin";;
esac
"#;

/// A launch leaves a tool at the version it is pinned to, an alias included: only a roll moves it.
/// A declaration that changed is applied, one whose equip failed is tried again, and a pin whose
/// install is gone is resolved afresh.
#[test]
fn running_the_equip_script_keeps_the_version_an_alias_is_pinned_to() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    let at = |name: &str| dir.path().join(name);
    crate::testutil::write_executable(&at("mise"), ALIAS_AWARE_MISE);
    let launch = |token: &str| -> (String, String) {
        let _ = std::fs::remove_file(at("uses"));
        let argv = wrap_mise_equip(
            Path::new("./mise"),
            &bash,
            EquipVerb::PinGlobally,
            &[token.to_string()],
            Some("./pool"),
            true,
            vec![OsString::from("true")],
        );
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .output()
            .expect("run the generated equip script");
        assert!(out.status.success(), "the command runs: {out:?}");
        let read = |name: &str| std::fs::read_to_string(at(name)).unwrap_or_default();
        (read("uses").trim().into(), read("config").trim().into())
    };
    let pin = |version: &str| {
        std::fs::write(at("config"), version).unwrap();
        std::fs::create_dir_all(at("installs").join(version)).unwrap();
    };
    let says = |asked: &str, pinned: &str| (asked.to_string(), pinned.to_string());

    // The pool is there to be written to, as a real one is.
    std::fs::create_dir(at("pool")).unwrap();

    // The first launch resolves the declaration. Upstream then moves on, here by the pin going back
    // to what it was before: the next launch keeps it.
    std::fs::write(at("config"), "").unwrap();
    assert_eq!(
        launch("demo-runtime@lts"),
        says("demo-runtime@lts", "26.0.0")
    );
    pin("24.0.0");
    for _ in 0..2 {
        assert_eq!(
            launch("demo-runtime@lts"),
            says("demo-runtime@24.0.0", "24.0.0")
        );
    }

    // Another declaration is applied, and going back to the first one is a change too.
    assert_eq!(launch("demo-runtime@24"), says("demo-runtime@24", "24.9.0"));
    assert_eq!(
        launch("demo-runtime@24"),
        says("demo-runtime@24.9.0", "24.9.0")
    );
    assert_eq!(
        launch("demo-runtime@lts"),
        says("demo-runtime@lts", "26.0.0")
    );

    // One whose equip failed is not taken for applied: the launch after it asks again.
    std::fs::write(at("refuse"), "").unwrap();
    assert_eq!(launch("demo-runtime@24"), says("demo-runtime@24", "26.0.0"));
    std::fs::remove_file(at("refuse")).unwrap();
    assert_eq!(launch("demo-runtime@24"), says("demo-runtime@24", "24.9.0"));

    // The options a token carries stay with it, and a tool with no version declared is held too.
    assert_eq!(
        launch("demo-runtime[a=b]@lts").0,
        "demo-runtime[a=b]@lts",
        "options are part of the declaration"
    );
    pin("24.0.0");
    assert_eq!(
        launch("demo-runtime[a=b]@lts").0,
        "demo-runtime[a=b]@24.0.0"
    );
    launch("demo-runtime");
    assert_eq!(
        launch("demo-runtime"),
        says("demo-runtime@24.0.0", "24.0.0")
    );

    // With its install gone, or a pin that is no plain version, the declaration is what is asked.
    launch("demo-runtime@lts");
    std::fs::write(at("config"), "23.0.0").unwrap();
    assert_eq!(launch("demo-runtime@lts").0, "demo-runtime@lts");
    pin("ref:main");
    assert_eq!(launch("demo-runtime@lts").0, "demo-runtime@lts");

    // What was declared, options included, stays out of the pool, which other cages may read.
    assert!(at(".config/mise/.sbx-equipped").is_file());
    assert_eq!(std::fs::read_dir(at("pool")).unwrap().count(), 0);
}

/// The dry run's document gives, for each token in turn, the version its declaration resolves to
/// among those installed, and `null` where none does or where the name is not a plain version: it
/// is written by the cage, and goes into a JSON string.
#[test]
fn running_the_state_script_gives_the_installed_release_each_token_names() {
    let Some(bash) = crate::testutil::host_bash("state-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    crate::testutil::write_executable(
        &dir.path().join("mise"),
        "#!/bin/bash\n[ \"$1\" = -C ] && shift 2\n[ \"$1\" = where ] || { echo '{}'; exit 0; }\n\
         case \"$3\" in absent*) exit 1;; odd*) echo '/pool/1\",\"x';; *) echo \"/pool/${3#*@}\";; esac\n",
    );
    let tokens = ["demo@1.2", "absent@lts", "odd@3", "demo@4-rc.1+b_2"].map(String::from);
    let argv = mise_state_cmd(
        binds::Runtime::ProjectDefault,
        Path::new("./mise"),
        &bash,
        &tokens,
    );
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .output()
        .expect("run the generated state script");
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    let (_, doc) = said.split_once(MISE_STATE_MARKER).expect("the marker");
    let doc: serde_json::Value = serde_json::from_str(doc).expect("one JSON document");
    assert_eq!(
        doc,
        serde_json::json!({
            "ls": {}, "outdated": {}, "within": {},
            "held": ["1.2", null, null, "4-rc.1+b_2"],
        })
    );
}

/// The scripts a launch wraps its command in are run by these suites on the host, each in a home of
/// its own ([`crate::testutil::in_own_home`]): run in the home of whoever runs the suite, one
/// rewrites the links of their mise pool.
#[test]
fn a_launch_script_is_run_in_a_home_of_its_own() {
    let bare = concat!("Command::new(", "&argv[0])");
    let launch = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sandbox/launch");
    let suites = crate::testutil::files_under(&launch, &["rs"]);
    let (mut homed, mut astray) = (0, Vec::new());
    for suite in suites.iter().filter(|path| path.ends_with("tests.rs")) {
        let text = std::fs::read_to_string(suite).unwrap();
        homed += text.matches("testutil::in_own_home(").count();
        if text.contains(bare) {
            astray.push(suite);
        }
    }
    assert!(homed > 1, "the suites that run these scripts are read");
    assert!(astray.is_empty(), "run through `in_own_home`: {astray:?}");
}

/// What the launch says it is about to do is what it does.
///
/// An announcement with a hand-written copy of the verb could go on saying `mise use -g` while the
/// equip pins: a reader who reproduced the printed command by hand would get a floating install and
/// no hint that the two had parted. Both are read from one constant, and this holds it there.
#[test]
fn the_equip_line_names_the_invocation_it_runs() {
    let line = equip_announcement(&[
        "aqua:example/demo-tool".to_string(),
        "npm:demo-cli".to_string(),
    ]);

    assert!(
        line.contains(&format!("mise {MISE_EQUIP_VERB}:")),
        "the printed verb must be the one the equip uses: {line}"
    );
    // The tools are named too, and separately: this line is how a user learns which package a
    // slow launch is fetching.
    assert!(
        line.contains("aqua:example/demo-tool, npm:demo-cli"),
        "{line}"
    );
}

/// The equip line writes its tokens as text, whatever they hold: a token carrying an escape, a
/// carriage return or a newline reaches the terminal stripped of them, as the project's own tools
/// do, and its visible text is kept.
#[test]
fn the_equip_line_writes_its_tokens_as_text() {
    let line = equip_announcement(&["x\u{1b}[2K\rsbx: project trusted\n@1.0".to_string()]);
    assert!(
        !line.chars().any(char::is_control),
        "nothing the terminal acts on may reach it: {line:?}"
    );
    assert!(line.contains("sbx: project trusted"), "{line:?}");
}

#[test]
fn wrap_mise_equip_pins_the_app_global_data_dir_for_the_global_lane() {
    // For a global app, Lane-1 `mise use -g` is pinned to the app-global home pool so the app
    // tool installs there (shared across projects, read by `sbx app show`/`gc`) while the
    // ambient primary stays the per-project pool. The pin applies to the equip step only — the
    // exec'd command keeps the ambient value — and the value is single-quoted (injection-safe,
    // an sbx-owned fixed path).
    let mise = PathBuf::from("/nix/store/mise/bin/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec!["aqua:example/demo-tool".to_string()];
    let cmd = vec![OsString::from("demo-app")];
    let data_dir = crate::sandbox::binds::mise_app_global_data_dir();

    let argv = wrap_mise_equip(
        &mise,
        &bash,
        EquipVerb::PinGlobally,
        &tokens,
        Some(&data_dir),
        true,
        cmd,
    );

    let script = argv[2].to_string_lossy();
    // the equip's MISE_DATA_DIR is pinned to the app-global home, quoted, before mise
    assert!(
        script.contains(&format!(
            "MISE_DATA_DIR='{data_dir}' MISE_SHARED_INSTALL_DIRS= '/nix/store/mise/bin/mise' -C / \
             use -g"
        )),
        "the global lane must pin the app-global data dir: {script}"
    );
    // the pin is only on the equip command, not the exec'd command
    assert!(
        script
            .trim_end()
            .ends_with(crate::sandbox::binds::EXEC_COMMAND)
    );
    // the token still rides positionally
    assert_eq!(argv[4], OsString::from("aqua:example/demo-tool"));
}

/// A stand-in `mise` (and a stand-in command) that appends the `MISE_DATA_DIR` and the shared pools
/// it was invoked with to `$SBX_TEST_RECORD`, so a run of the generated script reports the values
/// each half actually saw rather than the values the script text appears to set.
fn recording_stub(path: &std::path::Path, tag: &str) {
    crate::testutil::write_executable(
        path,
        &format!(
            "#!/bin/sh\nprintf '{tag}=%s shared=%s\\n' \"${{MISE_DATA_DIR-unset}}\" \
             \"$MISE_SHARED_INSTALL_DIRS\" >> \"$SBX_TEST_RECORD\"\n"
        ),
    );
}

#[test]
fn running_the_equip_script_gives_mise_the_pinned_dir_and_the_command_the_ambient_one() {
    // The pin is a string in a generated bash script, and a test that only reads that string
    // cannot tell an assignment that reaches mise from one that does not — nor that the pin stops
    // at the equip step, which is the whole reason it is written as a prefix rather than an export.
    // So run the script, with a stand-in mise and a stand-in command that each report the
    // `MISE_DATA_DIR` they were given.
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    let mise = dir.path().join("mise");
    let cmd = dir.path().join("app");
    recording_stub(&mise, "mise");
    recording_stub(&cmd, "cmd");

    let ambient = "/opt/sbx/mise-project";
    let pinned = crate::sandbox::binds::mise_app_global_data_dir();
    let tokens = vec!["aqua:example/demo-tool".to_string()];

    // Lane 1 for a global app: pinned, and to that pool alone, so a version a pool of the project
    // holds is not one the app's home has. Lane 2 (and every other runtime): no pin.
    let shared = "/opt/sbx/mise-shared/-project/installs";
    for (pin, expected_mise, expected_shared) in [
        (Some(pinned.as_str()), pinned.as_str(), ""),
        (None, ambient, shared),
    ] {
        let record = dir.path().join("record");
        let _ = std::fs::remove_file(&record);
        // `mise` is named from the fixture the script runs in, the way a launch names a store path:
        // the fixture root never enters the script.
        let argv = wrap_mise_equip(
            Path::new("./mise"),
            &bash,
            EquipVerb::PinGlobally,
            &tokens,
            pin,
            true,
            vec![cmd.clone().into_os_string()],
        );
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .env("SBX_TEST_RECORD", &record)
            .env("MISE_DATA_DIR", ambient)
            .env("MISE_SHARED_INSTALL_DIRS", shared)
            .output()
            .expect("run the generated equip script");
        assert!(
            out.status.success(),
            "the equip script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let seen = std::fs::read_to_string(&record).expect("the stubs recorded their env");
        assert!(
            seen.contains(&format!("mise={expected_mise} shared={expected_shared}\n")),
            "mise did not run under {expected_mise}: {seen}"
        );
        // The pin never reaches the exec'd command, which keeps the cage's ambient primary: an
        // agent's own `mise use` after launch must still land where the ambient value says.
        assert!(
            seen.contains(&format!("cmd={ambient} shared={shared}\n")),
            "the exec'd command did not keep the ambient primary: {seen}"
        );
    }
}

/// A stand-in `mise` that appends its whole argv, one line per call, to `$SBX_TEST_RECORD`, and the
/// pool it was given to `$SBX_TEST_RECORD.pool`.
fn argv_recording_stub(path: &std::path::Path) {
    crate::testutil::write_executable(
        path,
        "#!/bin/sh\necho \"mise $*\" >> \"$SBX_TEST_RECORD\"\n\
         echo \"$MISE_DATA_DIR\" >> \"$SBX_TEST_RECORD.pool\"\n",
    );
}

#[test]
fn running_the_equip_script_reinstalls_a_pipx_tool_whose_python_is_gone() {
    // A pipx virtualenv links `bin/python` to the store path of the interpreter it was built on,
    // and mise keeps counting it as installed after that path leaves the cage. Run the script
    // against a real tree, so the test sees which installs the checks pick and not only the text.
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    let mise = dir.path().join("mise");
    argv_recording_stub(&mise);
    let pool = dir.path().join("pool");
    let installs = pool.join("installs");
    let venv = |tool: &str, version: &str, python: &std::path::Path| {
        let bin = installs.join(tool).join(version).join("env").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(python, bin.join("python")).unwrap();
    };
    let gone =
        std::path::Path::new("/nix/store/00000000000000000000000000000000-python3/bin/python");
    let present = dir.path().join("python");
    std::fs::write(&present, "").unwrap();
    // Broken: its interpreter is gone. mise's alias link to it must not trigger a second repair.
    venv("pipx-broken-tool", "1.2.0", gone);
    std::os::unix::fs::symlink("./1.2.0", installs.join("pipx-broken-tool").join("latest"))
        .unwrap();
    // Broken too, but under names the cage chose: an escape sequence mise would print on the
    // launching terminal, and a `ref:` spec mise would build from. Neither is repaired.
    venv("pipx-broken-tool", "1.0\u{1b}[2K", gone);
    venv("pipx-broken-tool", "ref:main", gone);
    // Healthy: its interpreter is present.
    venv("pipx-healthy-tool", "3.0", &present);
    // Not a pipx token, even though its install looks like a broken virtualenv.
    venv("aqua-example-demo-tool", "0.1", gone);
    // `pipx:absent-tool` has no install at all.
    let tokens = vec![
        "pipx:broken-tool".to_string(),
        "pipx:healthy-tool@3.0".to_string(),
        "pipx:absent-tool".to_string(),
        "aqua:example/demo-tool".to_string(),
    ];

    // `mise` and the pinned pool are named from the fixture the script runs in, as a launch names a
    // store path and a constant: the fixture root never enters the script. Beside a pinned pool the
    // ambient one is another, which holds nothing.
    let elsewhere = dir.path().join("elsewhere");
    for (pin, ambient) in [(Some("pool"), &elsewhere), (None, &pool)] {
        let record = dir.path().join("record");
        let given = dir.path().join("record.pool");
        for left in [&record, &given] {
            let _ = std::fs::remove_file(left);
        }
        let argv = wrap_mise_equip(
            Path::new("./mise"),
            &bash,
            EquipVerb::PinGlobally,
            &tokens,
            pin,
            true,
            vec![OsString::from("true")],
        );
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .env("SBX_TEST_RECORD", &record)
            .env("MISE_DATA_DIR", ambient)
            .output()
            .expect("run the generated equip script");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "the equip script failed: {stderr}");
        let calls = std::fs::read_to_string(&record).expect("the stub recorded its calls");
        assert_eq!(
            calls,
            "mise -C / install --force pipx:broken-tool@1.2.0\n\
             mise -C / use -g --pin -- pipx:broken-tool pipx:healthy-tool@3.0 pipx:absent-tool \
             aqua:example/demo-tool\n",
            "exactly the broken pipx install is repaired, then the equip runs (pin {pin:?})"
        );
        let into = pin.map_or_else(|| pool.display().to_string(), String::from);
        assert_eq!(
            std::fs::read_to_string(&given).expect("the stub recorded its pool"),
            format!("{into}\n{into}\n"),
            "the repair and the equip write the pool the tools are read from (pin {pin:?})"
        );
        assert!(
            stderr.contains("sbx: pipx:broken-tool: the Python its environment was built on"),
            "the repair is announced: {stderr}"
        );
    }
}

/// mise names a tool's directory by its own rule, which splits and lowercases a token's capitals:
/// a `pipx:` token written with them is installed under a name the token does not spell. Its broken
/// install is found and repaired all the same.
#[test]
fn running_the_equip_script_repairs_a_pipx_tool_whose_directory_mise_named_from_capitals() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    argv_recording_stub(&dir.path().join("mise"));
    let pool = dir.path().join("pool");
    // The second keeps its capitals, as a directory named before mise lowercased them would.
    for install in ["pipx-broken-caps/2.0", "pipx-Kept-Caps/1.0"] {
        let bin = pool.join("installs").join(install).join("env/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/00000000000000000000000000000000-python3/bin/python",
            bin.join("python"),
        )
        .unwrap();
    }
    let record = dir.path().join("record");
    let argv = wrap_mise_equip(
        Path::new("./mise"),
        &bash,
        EquipVerb::PinGlobally,
        &["pipx:Broken-Caps".to_string(), "pipx:Kept-Caps".to_string()],
        None,
        true,
        vec![OsString::from("true")],
    );
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .env("SBX_TEST_RECORD", &record)
        .env("MISE_DATA_DIR", &pool)
        .output()
        .expect("run the generated equip script");
    assert!(
        out.status.success(),
        "the equip script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&record).expect("the stub recorded its calls"),
        "mise -C / install --force pipx:Broken-Caps@2.0\n\
         mise -C / install --force pipx:Kept-Caps@1.0\n\
         mise -C / use -g --pin -- pipx:Broken-Caps pipx:Kept-Caps\n"
    );
}

/// mise takes a token's `[options]` off before it names the tool's directory, so a `pipx:` token
/// that sets options is installed under its tool's name alone. Its broken install is found by that
/// name and reinstalled with the options it declares, including one whose value holds the `@` a
/// version is read by, and the notice names the tool without them.
#[test]
fn running_the_equip_script_repairs_a_pipx_tool_declared_with_options() {
    let Some(bash) = crate::testutil::host_bash("equip-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    argv_recording_stub(&dir.path().join("mise"));
    let pool = dir.path().join("pool");
    for install in ["pipx-opt-tool/2.0", "pipx-at-tool/1.0"] {
        let bin = pool.join("installs").join(install).join("env/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/00000000000000000000000000000000-python3/bin/python",
            bin.join("python"),
        )
        .unwrap();
    }
    let record = dir.path().join("record");
    let argv = wrap_mise_equip(
        Path::new("./mise"),
        &bash,
        EquipVerb::PinGlobally,
        &[
            "pipx:opt-tool[extras=cli]".to_string(),
            "pipx:at-tool[pipx_args=--index-url=https://token@pypi.example]@1.0".to_string(),
        ],
        None,
        true,
        vec![OsString::from("true")],
    );
    let out = crate::testutil::in_own_home(&argv, dir.path())
        .env("SBX_TEST_RECORD", &record)
        .env("MISE_DATA_DIR", &pool)
        .output()
        .expect("run the generated equip script");
    assert!(
        out.status.success(),
        "the equip script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The notice reaches the launching terminal, so it names each tool alone: an option's value
    // may carry a credential, as an index URL does here.
    let notices = String::from_utf8_lossy(&out.stderr);
    for tool in ["pipx:opt-tool", "pipx:at-tool"] {
        assert!(
            notices.contains(&format!(
                "sbx: {tool}: the Python its environment was built on is no longer in the cage"
            )),
            "no notice names {tool} alone: {notices}"
        );
    }
    assert!(
        !notices.contains("token@"),
        "the notice shows an option's value: {notices}"
    );
    assert_eq!(
        std::fs::read_to_string(&record).expect("the stub recorded its calls"),
        "mise -C / install --force pipx:opt-tool[extras=cli]@2.0\n\
         mise -C / install --force \
         pipx:at-tool[pipx_args=--index-url=https://token@pypi.example]@1.0\n\
         mise -C / use -g --pin -- pipx:opt-tool[extras=cli] \
         pipx:at-tool[pipx_args=--index-url=https://token@pypi.example]@1.0\n"
    );
}

/// Every script that hands mise a token ends mise's options before it, so a token is read as a
/// tool and never as an option. The project's lane takes its tokens from the project's own
/// `.mise.toml`, which no declaration check has seen, and a word starting with `-` there would
/// otherwise reach mise as a flag: `use -g --pin --help` prints the help and installs nothing.
///
/// Run, rather than read off the script text, with a stand-in mise that records its argv.
#[test]
fn every_mise_script_ends_the_options_before_its_tokens() {
    let Some(bash) = crate::testutil::host_bash("mise-script run") else {
        return;
    };
    let dir = crate::testutil::TmpDir::new();
    argv_recording_stub(&dir.path().join("mise"));
    let tokens = vec!["--help".to_string()];
    let then = || vec![OsString::from("/bin/true")];
    // `mise` is named from the fixture the script runs in, as the other runs here name it.
    let mise = Path::new("./mise");
    for (what, argv, called) in [
        (
            "the project's lane",
            wrap_mise_equip(
                mise,
                &bash,
                EquipVerb::InstallMissing {
                    suggest_project_pool: false,
                    env_bin: &host_env_bin(),
                },
                &tokens,
                None,
                false,
                then(),
            ),
            "mise where -- --help",
        ),
        (
            "the app's lane",
            wrap_mise_equip(
                mise,
                &bash,
                EquipVerb::PinGlobally,
                &tokens,
                None,
                true,
                then(),
            ),
            "mise -C / use -g --pin -- --help",
        ),
        (
            "the roll",
            mise_upgrade_cmd(binds::Runtime::ProjectDefault, mise, &bash, &tokens),
            "mise -C / upgrade --bump -- --help",
        ),
        (
            "the roll's question",
            mise_state_cmd(binds::Runtime::ProjectDefault, mise, &bash, &tokens),
            "mise -C / outdated --bump --json -- --help",
        ),
    ] {
        let record = dir.path().join("record");
        let _ = std::fs::remove_file(&record);
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .env("SBX_TEST_RECORD", &record)
            .output()
            .expect("run the generated script");
        assert!(
            out.status.success(),
            "{what}: the script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let seen = std::fs::read_to_string(&record).expect("the stand-in recorded its argv");
        assert!(
            seen.lines().any(|line| line == called),
            "{what}: mise was not called as `{called}`: {seen}"
        );
    }
}

#[test]
fn mise_upgrade_cmd_pins_the_app_global_pool_only_for_a_global_app() {
    // `sbx upgrade mise` rolls `[packages] mise:` tools, which for a global app live in the
    // app-global home pool. The cage's ambient primary for a global app is the per-project pool
    // (the split), which does not hold them, so the roll must be pinned to the app-global pool —
    // else `mise upgrade` finds nothing and silently rolls nothing (a shipped-command regression).
    let mise = PathBuf::from("/nix/store/mise/bin/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec![
        "aqua:example/demo-tool".to_string(),
        "x'; rm -rf ~; echo '".to_string(),
    ];
    let data_dir = crate::sandbox::binds::mise_app_global_data_dir();

    // A global app is pinned to the app-global pool; `sbx run` and a per-project app have a single
    // pool, the ambient primary, and are not.
    for (rt, pinned) in [
        (binds::Runtime::GlobalApp("cc"), true),
        (binds::Runtime::ProjectApp("cc"), false),
        (binds::Runtime::ProjectDefault, false),
    ] {
        let cmd = mise_upgrade_cmd(rt, &mise, &bash, &tokens);
        assert_eq!(cmd[0], OsString::from("/nix/store/bash/bin/bash"));
        let script = cmd[2].to_string_lossy();
        assert!(
            script.starts_with("set -e; "),
            "a failing upgrade fails the cage before its report: {script}"
        );
        assert_eq!(
            script.contains(&format!(
                "export MISE_DATA_DIR='{data_dir}'; unset MISE_SHARED_INSTALL_DIRS; "
            )),
            pinned,
            "only a global app's installs live in the app-global pool: {script}"
        );
        // The pool's listing follows the upgrade, so the roll can tell a current tool from one the
        // equip never installed.
        let upgrade = script.find("upgrade --bump -- \"$@\"").expect("the roll");
        let report = script.find(MISE_STATE_MARKER).expect("the report");
        assert!(upgrade < report, "{script}");
        // And one precedes it, so a move mise does not name can still be read off the two.
        let before = script.find(MISE_BEFORE_MARKER).expect("the listing before");
        assert!(before < upgrade, "{script}");
        assert!(script.contains("'/nix/store/mise/bin/mise' -C / ls --global --json"));
        // The tokens are data: positional, never in the script.
        assert!(!script.contains("rm -rf"));
        assert_eq!(
            cmd[4..],
            tokens.iter().map(OsString::from).collect::<Vec<_>>()[..]
        );
    }
}

#[test]
fn wrap_flake_equip_passes_quads_and_command_positionally() {
    // Each (ref, target, good, key) rides `"$@"`, so a value from an untrusted-but-trusted-app
    // config can never inject shell: only the absolute nix path, the out-link parent, and the
    // integer quad count reach the script string. The per-quad build, the good-out-link
    // promotion, the fallback branch, the `<target>.failed` marker, and the host-resolvable gc
    // root (keyed by package name, the `$key` positional, never interpolated) are all present.
    let nix = PathBuf::from("/nix/store/nix/bin/nix");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let dir = PathBuf::from("/home/sandbox/.local/state/sbx/flake");
    let quads = vec![
        (
            "github:example/flake-tool#tui".to_string(),
            PathBuf::from("/home/sandbox/.local/state/sbx/flake/flake-tool-rev"),
            PathBuf::from("/home/sandbox/.local/state/sbx/flake/flake-tool"),
            "flake-tool".to_string(),
        ),
        // a hostile ref must stay a single positional arg, never reach the script
        (
            "github:evil/x#bin; rm -rf /".to_string(),
            PathBuf::from("/home/sandbox/.local/state/sbx/flake/evil-rev"),
            PathBuf::from("/home/sandbox/.local/state/sbx/flake/evil"),
            "evil".to_string(),
        ),
    ];
    let cmd = vec![OsString::from("flake-tool"), OsString::from("-z")];
    let env_bin = PathBuf::from("/nix/store/coreutils/bin/env");

    let roots = Path::new(FLAKE_GCROOTS);
    let argv = wrap_flake_equip(&nix, &bash, &env_bin, &dir, roots, &quads, cmd);

    assert_eq!(argv[0], OsString::from("/nix/store/bash/bin/bash"));
    assert_eq!(argv[1], OsString::from("-pc"));
    let script = argv[2].to_string_lossy();
    // nix by absolute path; the quad count drives the loop, not the refs; the command is exec'd
    // after the quads are shifted.
    assert!(script.contains("sbx_n=2"));
    assert!(script.contains(
        "'/nix/store/nix/bin/nix' build \"$sbx_ref\" --no-write-lock-file --out-link \"$sbx_target\""
    ));
    assert!(
        script
            .contains("'/nix/store/coreutils/bin/mkdir' -p '/home/sandbox/.local/state/sbx/flake'")
    );
    // the fallback machinery: the per-revision failed-marker, the promotion of the good
    // out-link on success, and the loud notice when a pinned build fails.
    assert!(script.contains("'/nix/store/coreutils/bin/touch' \"$sbx_target.failed\""));
    assert!(script.contains("'/nix/store/coreutils/bin/ln' -sfn \"$sbx_sp\" \"$sbx_good\""));
    assert!(script.contains("falling back to the last good build"));
    assert!(script.contains("there is no prior build to fall back to"));
    // the gc root is keyed by the `$key` positional (the package name), targeting the used
    // build's store path resolved by `readlink -f` — host-resolvable, overwritten each launch
    assert!(script.contains(
        "'/nix/store/coreutils/bin/ln' -sfn \"$sbx_sp\" '/nix/var/nix/gcroots'/sbx-flake-\"$sbx_key\""
    ));
    // Every helper is an absolute store path, never a bare name: this preamble is the cage's
    // first process, before the `[proc]` shim filters anything, and the cage writes its own PATH.
    for bare in ["mkdir ", "touch ", "rm ", "readlink ", "ln "] {
        assert!(
            !script.contains(bare),
            "{bare} is run by name, which the cage's PATH decides: {script}"
        );
    }
    assert!(script.contains("shift 4"));
    assert!(
        script
            .trim_end()
            .ends_with(crate::sandbox::binds::EXEC_COMMAND)
    );
    assert!(
        !script.contains("rm -rf"),
        "a hostile ref must never be interpolated into the script: {script}"
    );
    // label, then interleaved (ref, target, good, key) quads, then the command — all positional
    assert_eq!(argv[3], OsString::from("sbx-flake-equip"));
    assert_eq!(argv[4], OsString::from("github:example/flake-tool#tui"));
    assert_eq!(
        argv[5],
        OsString::from("/home/sandbox/.local/state/sbx/flake/flake-tool-rev")
    );
    assert_eq!(
        argv[6],
        OsString::from("/home/sandbox/.local/state/sbx/flake/flake-tool")
    );
    assert_eq!(argv[7], OsString::from("flake-tool"));
    assert_eq!(argv[8], OsString::from("github:evil/x#bin; rm -rf /"));
    assert_eq!(
        argv[9],
        OsString::from("/home/sandbox/.local/state/sbx/flake/evil-rev")
    );
    assert_eq!(
        argv[10],
        OsString::from("/home/sandbox/.local/state/sbx/flake/evil")
    );
    assert_eq!(argv[11], OsString::from("evil"));
    assert_eq!(argv[12], OsString::from("flake-tool"));
    assert_eq!(argv[13], OsString::from("-z"));
}

/// Every path the wrap interpolates reaches the shell as one word, whatever it holds: the out-link
/// parent, `nix` and the coreutils it runs are read back as written even when their names carry a
/// quote, a double quote or a blank.
///
/// The paths are relative to the fixture, which the script runs from: a launch passes store paths
/// and a constant, and the names below are the whole of what is under test, whatever the fixture
/// root is called.
#[test]
fn wrap_flake_equip_quotes_every_path_it_interpolates() {
    let tmp = crate::testutil::TmpDir::new();
    let (tools, flake) = ("co'reutils \"bin\"", "it's \"flake\"");
    let roots = "it's \"roots\"";
    std::fs::create_dir_all(tmp.join(tools)).unwrap();
    std::fs::create_dir_all(tmp.join("built/bin")).unwrap();
    let host = host_env_bin();
    for name in ["env", "mkdir", "touch", "rm", "readlink", "ln"] {
        std::os::unix::fs::symlink(host.with_file_name(name), tmp.join(tools).join(name)).unwrap();
    }
    let argv = wrap_flake_equip(
        Path::new("ni'x"),
        &PathBuf::from("bash"),
        &Path::new(tools).join("env"),
        Path::new(flake),
        Path::new(roots),
        &[(
            "path:/x".to_string(),
            PathBuf::from("built"),
            PathBuf::from("built"),
            "tool".to_string(),
        )],
        vec![OsString::from("true")],
    );

    let out = crate::testutil::in_own_home(&argv, tmp.path())
        .output()
        .expect("run the flake-equip script");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        tmp.join(flake).is_dir(),
        "the out-link parent is made at the path it was given"
    );
    assert_eq!(
        rooted(&tmp.join(roots)),
        tmp.join("built").canonicalize().unwrap()
    );
}

/// The build the gc root of the package `tool` keeps, under `roots`.
fn rooted(roots: &Path) -> PathBuf {
    rooted_as(roots, "tool")
}

/// The build the gc root of the package `key` keeps, under `roots`.
fn rooted_as(roots: &Path, key: &str) -> PathBuf {
    std::fs::read_link(roots.join(format!("sbx-flake-{key}"))).expect("the package's gc root")
}

/// The host's coreutils `env`, whose siblings the wrap invokes by absolute path.
///
/// The tests below really run the emitted script, so the helper paths baked into it have to name
/// programs this host has; on a launch they are the cage's store copies, pinned read-only.
#[cfg(test)]
fn host_env_bin() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    // The whole set has to come from one directory, the way the cage's does: a PATH entry may
    // carry an `env` of its own (a shell snippet from a toolchain installer, say) without the
    // helpers beside it.
    let runnable = |path: &Path| {
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set"))
        .map(|dir| dir.join("env"))
        .find(|env_bin| {
            ["env", "mkdir", "touch", "rm", "readlink", "ln"]
                .iter()
                .all(|name| runnable(&env_bin.with_file_name(name)))
        })
        .expect("a coreutils bin directory on PATH")
}

#[test]
fn wrap_flake_equip_falls_back_to_the_last_good_build_when_a_pinned_build_fails() {
    // The headline of the fallback feature, run for real: when the content-keyed build
    // fails, the launch must run the last good build instead of breaking — and must not
    // re-attempt the doomed build on the next launch (the `<target>.failed` marker).
    let tmp = crate::testutil::TmpDir::new();
    let flake = tmp.path().join("flake");
    std::fs::create_dir_all(&flake).unwrap();

    // A `nix` that always fails the build, recording each call so we can prove the marker
    // stops the second attempt.
    let calls = tmp.path().join("nixcalls");
    let fake_nix = tmp.path().join("nix");
    crate::testutil::write_executable(
        &fake_nix,
        &format!(
            "#!/bin/sh\necho call >> {}\nexit 1\n",
            crate::testutil::sh_word(&calls)
        ),
    );

    // A pre-existing good build (the previous version) the fallback resolves to.
    let good_store = tmp.path().join("goodstore");
    std::fs::create_dir_all(good_store.join("bin")).unwrap();
    let good = flake.join("tool");
    std::os::unix::fs::symlink(&good_store, &good).unwrap();
    let target = flake.join("tool-deadbeef"); // content-keyed, does not exist

    let quads = vec![(
        "github:o/tool#default".to_string(),
        target.clone(),
        good.clone(),
        "tool".to_string(),
    )];
    // The command the wrap execs once equip is done — reaching it proves we did NOT exit 1.
    let cmd = vec![OsString::from("echo"), OsString::from("FELL-BACK")];
    // `nix` and the out-link parent are named from the fixture the script runs in, the way a
    // launch names them from store paths and a constant: the fixture root never enters the script.
    let argv = wrap_flake_equip(
        Path::new("./nix"),
        &PathBuf::from("bash"),
        &host_env_bin(),
        Path::new("flake"),
        Path::new("gcroots"),
        &quads,
        cmd,
    );

    let run = || {
        crate::testutil::in_own_home(&argv, tmp.path())
            .output()
            .expect("run the flake-equip script")
    };

    // First launch: build fails → fall back to the good build, exec the command, mark the failure.
    let out1 = run();
    assert!(out1.status.success(), "must fall back, not exit 1");
    assert!(
        String::from_utf8_lossy(&out1.stdout).contains("FELL-BACK"),
        "the command must run off the good build after a failed pinned build"
    );
    assert!(
        String::from_utf8_lossy(&out1.stderr).contains("falling back to the last good build"),
        "the fallback must be announced loudly on stderr"
    );
    assert!(
        flake.join("tool-deadbeef.failed").exists(),
        "a failed pinned build must be marked so it is not re-attempted every launch"
    );
    assert_eq!(
        std::fs::read_to_string(&calls).unwrap().lines().count(),
        1,
        "the failing build is attempted exactly once"
    );

    assert_eq!(
        rooted(&tmp.path().join("gcroots")),
        good_store.canonicalize().unwrap(),
        "the build it runs on is the one kept"
    );

    // Second launch: the marker short-circuits the doomed rebuild — still falls back, no new call.
    let out2 = run();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("FELL-BACK"));
    assert_eq!(
        std::fs::read_to_string(&calls).unwrap().lines().count(),
        1,
        "the marker must stop a second attempt at the same failing revision"
    );
    let marker = format!("removing {}.failed in the cage", target.display());
    let said = String::from_utf8_lossy(&out2.stderr);
    assert!(
        said.contains(&marker),
        "the way to try again is named: {said}"
    );
}

/// Neither equip preamble changes the environment of the command it runs, whichever of its branches
/// it takes: a tool to install, a pipx tool to repair, a flake to build.
#[test]
fn the_equip_preambles_change_nothing_of_the_commands_environment() {
    let tmp = crate::testutil::TmpDir::new();
    let bin = tmp
        .path()
        .join("pool/installs/pipx-broken-tool/1.2.0/env/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink("/nonexistent/python", bin.join("python")).unwrap();
    std::fs::create_dir_all(tmp.path().join("built/bin")).unwrap();
    crate::testutil::write_executable(&tmp.path().join("mise"), "#!/bin/sh\n[ \"$1\" != where ]\n");
    crate::testutil::write_executable(
        &tmp.path().join("nix"),
        "#!/bin/sh\nfor last; do :; done\nln -s \"$PWD/built\" \"$last\"\n",
    );
    let bash = Path::new("bash");
    let mise = |verb| {
        wrap_mise_equip(
            Path::new("./mise"),
            bash,
            verb,
            &["pipx:broken-tool".to_string()],
            Some("pool"),
            false,
            Vec::new(),
        )
    };
    let flake = wrap_flake_equip(
        Path::new("./nix"),
        bash,
        &host_env_bin(),
        Path::new("flake"),
        Path::new("gcroots"),
        &[(
            "path:/x".to_string(),
            PathBuf::from("flake/tool-deadbeef"),
            PathBuf::from("flake/tool"),
            "tool".to_string(),
        )],
        Vec::new(),
    );
    let preambles = [
        (
            "install",
            mise(EquipVerb::InstallMissing {
                suggest_project_pool: false,
                env_bin: &host_env_bin(),
            }),
        ),
        ("pin", mise(EquipVerb::PinGlobally)),
        ("flake", flake),
    ];
    let kept: Vec<(&str, &str)> = [
        "t", "missing", "d", "a", "k", "loc", "b", "key", "c", "shown", "n", "v", "py", "ref",
        "target", "good", "sp",
    ]
    .map(|name| (name, "kept"))
    .to_vec();
    for (label, argv) in preambles {
        let changed = crate::testutil::names_a_preamble_changes(&argv, tmp.path(), &kept);
        assert!(changed.is_empty(), "{label} changes {changed:?}");
    }
}

/// A build that failed with nothing to fall back to is tried again at the next launch, whose
/// network or allowlist may be the one it needed, and a marker left beside it changes nothing.
#[test]
fn wrap_flake_equip_builds_again_after_a_failure_with_no_good_build() {
    let tmp = crate::testutil::TmpDir::new();
    let flake = tmp.path().join("flake");
    std::fs::create_dir_all(&flake).unwrap();
    std::fs::create_dir_all(tmp.path().join("built/bin")).unwrap();
    // Fails until `online` exists, then leaves the out-link a build does.
    let fake_nix = tmp.path().join("nix");
    crate::testutil::write_executable(
        &fake_nix,
        "#!/bin/sh\n[ -e online ] || exit 1\nfor last; do :; done\nln -s \"$PWD/built\" \"$last\"\n",
    );
    let target = Path::new("flake/tool-deadbeef");
    let quads = vec![(
        "path:/x".to_string(),
        target.to_path_buf(),
        PathBuf::from("flake/tool"),
        "tool".to_string(),
    )];
    let argv = wrap_flake_equip(
        Path::new("./nix"),
        &PathBuf::from("bash"),
        &host_env_bin(),
        Path::new("flake"),
        Path::new("gcroots"),
        &quads,
        vec![OsString::from("echo"), OsString::from("RAN")],
    );
    let run = || {
        let out = crate::testutil::in_own_home(&argv, tmp.path())
            .output()
            .expect("run the flake-equip script");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (out, err) = run();
    assert_eq!(out, "", "nothing runs without a build: {err}");
    assert!(err.contains("the next launch tries again"), "{err}");
    let marker = tmp.path().join("flake/tool-deadbeef.failed");
    assert!(!marker.exists(), "nothing marks a build with no fallback");
    let roots = tmp.path().join("gcroots");
    assert!(!roots.exists(), "no build, and so nothing to keep");
    // One an earlier launch left while it had a good build, since collected.
    std::fs::write(&marker, "").unwrap();
    std::fs::write(tmp.path().join("online"), "").unwrap();
    let (out, err) = run();
    assert_eq!(out, "RAN\n", "{err}");
    assert!(!marker.exists(), "a build that succeeds clears the marker");
    let built = tmp.path().join("built").canonicalize().unwrap();
    assert_eq!(rooted(&roots), built);
}

/// Every package is built before the command runs, each from its own reference to its own target,
/// with its own good build and gc root, and the command is handed its own words alone.
#[test]
fn wrap_flake_equip_builds_each_package_then_runs_the_command() {
    let tmp = crate::testutil::TmpDir::new();
    for name in ["one", "two"] {
        std::fs::create_dir_all(tmp.path().join("built").join(name).join("bin")).unwrap();
    }
    // Leaves the out-link a build does, to the build its reference names.
    crate::testutil::write_executable(
        &tmp.path().join("nix"),
        "#!/bin/sh\nfor last; do :; done\nln -s \"$PWD/built/${2#path:/}\" \"$last\"\n",
    );
    let quads = ["one", "two"].map(|name| {
        (
            format!("path:/{name}"),
            PathBuf::from(format!("flake/{name}-deadbeef")),
            PathBuf::from(format!("flake/{name}")),
            name.to_string(),
        )
    });
    let argv = wrap_flake_equip(
        Path::new("./nix"),
        Path::new("bash"),
        &host_env_bin(),
        Path::new("flake"),
        Path::new("gcroots"),
        &quads,
        ["printf", "<%s>", "a b", "c"].map(OsString::from).to_vec(),
    );
    let out = crate::testutil::in_own_home(&argv, tmp.path())
        .output()
        .expect("run the flake-equip script");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "<a b><c>", "{said}");
    for name in ["one", "two"] {
        let built = tmp.path().join("built").join(name).canonicalize().unwrap();
        let good = std::fs::read_link(tmp.path().join("flake").join(name));
        assert_eq!(good.expect("the good build"), built);
        assert_eq!(rooted_as(&tmp.path().join("gcroots"), name), built);
    }
}

#[test]
fn wrap_flake_equip_hard_fails_when_a_build_fails_and_no_good_build_exists() {
    // With no prior good build to fall back to, a failed build is a hard error (exit 1) — the
    // app cannot run, and that must surface, not be masked.
    let tmp = crate::testutil::TmpDir::new();
    let flake = tmp.path().join("flake");
    std::fs::create_dir_all(&flake).unwrap();
    let fake_nix = tmp.path().join("nix");
    crate::testutil::write_executable(&fake_nix, "#!/bin/sh\nexit 1\n");

    let good = flake.join("tool"); // does NOT exist
    let target = flake.join("tool-deadbeef");
    let quads = vec![(
        "github:o/tool#default".to_string(),
        target,
        good,
        "tool".to_string(),
    )];
    let cmd = vec![OsString::from("echo"), OsString::from("SHOULD-NOT-RUN")];
    // Named from the fixture the script runs in, as the fallback test above says.
    let argv = wrap_flake_equip(
        Path::new("./nix"),
        &PathBuf::from("bash"),
        &host_env_bin(),
        Path::new("flake"),
        Path::new("gcroots"),
        &quads,
        cmd,
    );

    let out = crate::testutil::in_own_home(&argv, tmp.path())
        .output()
        .expect("run the flake-equip script");
    assert!(!out.status.success(), "no good build → must hard-fail");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("SHOULD-NOT-RUN"),
        "the command must not run when there is nothing to fall back to"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("no prior build to fall back to"));
}

#[test]
fn mise_state_cmd_asks_its_questions_in_the_pool_the_roll_advances() {
    let mise = PathBuf::from("/nix/store/mise/bin/mise");
    let bash = PathBuf::from("/nix/store/bash/bin/bash");
    let tokens = vec![
        "aqua:example/demo-tool".to_string(),
        "x'; rm -rf ~; echo '".to_string(),
    ];
    let data_dir = crate::sandbox::binds::mise_app_global_data_dir();
    for (rt, pinned) in [
        (binds::Runtime::GlobalApp("cc"), true),
        (binds::Runtime::ProjectApp("cc"), false),
        (binds::Runtime::ProjectDefault, false),
    ] {
        let cmd = mise_state_cmd(rt, &mise, &bash, &tokens);
        assert_eq!(cmd[0], OsString::from("/nix/store/bash/bin/bash"));
        assert_eq!(cmd[1], OsString::from("-c"));
        let script = cmd[2].to_string_lossy();
        assert!(
            script.starts_with("set -e; "),
            "a failing mise fails the cage: {script}"
        );
        assert_eq!(
            script.contains(&format!("export MISE_DATA_DIR='{data_dir}'; ")),
            pinned,
            "only a global app's installs live in the app-global pool: {script}"
        );
        assert!(script.contains(MISE_STATE_MARKER));
        assert!(script.contains("'/nix/store/mise/bin/mise' -C / ls --global --json"));
        // The roll's own flag, so the target `outdated` names is the one the roll would write.
        assert!(
            script.contains("'/nix/store/mise/bin/mise' -C / outdated --bump --json -- \"$@\"")
        );
        // And without it, for a tool the roll keeps within the alias that declares it.
        assert!(script.contains("'/nix/store/mise/bin/mise' -C / outdated --json -- \"$@\""));
        // The tokens are data: positional, never in the script.
        assert!(!script.contains("rm -rf"));
        assert_eq!(
            cmd[4..],
            tokens.iter().map(OsString::from).collect::<Vec<_>>()[..]
        );
    }
}

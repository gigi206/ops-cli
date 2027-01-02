//! Integration tests for `sbx proc` — the process-observation CLI wiring: session resolution and the
//! error paths for `ls`/`live`/`logs`, plus cage-backed e2e for the `/proc` walk (`ls`), the inline
//! `--observe` feed (`run`/`app run`), and the detached exec-event ring read over the control socket
//! (`logs`). The pure error paths run against an isolated (empty) data directory (no sandbox); the
//! cage-backed ones skip where the host cannot sandbox.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::Reaped;
use common::project::Project;
use common::sandbox_probe;
use common::standin::{Reply, StandIn};

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Run `sbx <args>` with an isolated, empty data directory so the session registry is empty and
/// the outcome is deterministic regardless of the host's real sessions.
fn sbx(args: &[impl AsRef<std::ffi::OsStr>], data: &Path, cwd: &Path) -> Output {
    sbx_isolated()
        .args(args)
        .current_dir(cwd)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run sbx")
}

/// A project scope that cannot be resolved is a refusal, not a widening.
///
/// The filter is an `Option`, and `None` means "every session". Swallowing the resolution error
/// therefore listed every session on the machine — other projects' among them — which is precisely
/// what `--all` is for asking. Both siblings (`sbx proc pending`, `sbx net rules`) already refuse.
#[test]
fn proc_rules_refuses_a_project_it_cannot_resolve_rather_than_listing_everything() {
    let base = TmpDir::new("p");
    let (work, data) = (base.path().join("work"), base.path().join("data"));
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&data).unwrap();

    // A process whose working directory has been unlinked: `getcwd` then fails, which is the state
    // this branch is about. Reached through a shell because the directory has to go *after* the
    // `cd` and before the exec.
    let out = common::pin_inherited_environment(&mut Command::new("/bin/sh"))
        .arg("-c")
        .arg("cd work && rm -rf ../work && exec \"$SBX\" proc rules")
        .current_dir(base.path())
        .env("SBX", env!("CARGO_BIN_EXE_sbx"))
        .env("XDG_DATA_HOME", &data)
        .output()
        .expect("run sbx");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    assert!(
        err.contains("cannot resolve the current project directory"),
        "the refusal must name what could not be resolved: {err}"
    );
    assert!(
        err.contains("--all"),
        "and point at the flag that asks for every session: {err}"
    );
}

#[test]
fn proc_ls_with_no_sessions_reports_none_and_exits_2() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "ls"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    // Scoped to the project, like `proc logs`: it says so rather than denying sessions that may be
    // live elsewhere, and points at the listing that names them.
    assert!(
        err.contains("no live session in this project"),
        "got: {err}"
    );
    assert!(err.contains("sbx session ls"), "got: {err}");
}

#[test]
fn proc_ls_unknown_pid_is_a_pointed_error() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    // A pid above the kernel ceiling cannot name a live session.
    let out = sbx(&["proc", "ls", "4294967295"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("no live session '4294967295'"), "got: {err}");
    assert!(
        err.contains("sbx session ls"),
        "should point at the lister: {err}"
    );
}

#[test]
fn proc_ls_rejects_a_second_id() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "ls", "1", "2"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("at most one session id"), "got: {err}");
}

/// A session with two programs parked, `path` listed last, under the id returned with the session.
/// It answers what it is asked after that listing with `then`, in order.
fn parked(fx: &Project, path: &str, then: &[&str]) -> (StandIn, String) {
    let pid = std::process::id();
    let listed = format!(
        "pending id=6 pid=39 waiting=4 path=/usr/bin/rm\n\
         pending id=7 pid=40 waiting=3 path={path}\nok\n"
    );
    let replies: Vec<Reply> = std::iter::once(listed.as_str())
        .chain(then.iter().copied())
        .map(|reply| Reply::Bytes(reply.as_bytes()))
        .collect();
    (
        StandIn::serve_on(fx, "proc", pid, &replies),
        format!("{pid}.7"),
    )
}

/// What a session answers for the program of these tests once it has decided it.
const ANSWERED: &str = "ok path=/usr/bin/jq\n";

/// `--session` has the session hold the rule of the program before the answer is given, for as long
/// as was asked, and the answer says so. Alone, an answer asks for nothing more than itself.
#[test]
fn an_answer_has_the_session_remember_the_program_for_as_long_as_asked() {
    let alone = Project::new("proc");
    let pid = std::process::id();
    let session = StandIn::serve_on(&alone, "proc", pid, &[Reply::Bytes(ANSWERED.as_bytes())]);
    let out = alone.run_ok(&["proc", "pending", "allow", &format!("{pid}.7")]);
    assert_eq!(common::stdout_of(&out), "allowed /usr/bin/jq\n");
    assert_eq!(session.asked(), ["ALLOW 7"]);

    for (args, took, rule, said, warned) in [
        (
            &["allow", "--session"][..],
            "ok\n",
            "REMEMBER ALLOW /usr/bin/jq",
            "allowed /usr/bin/jq (remembered for this session)\n",
            false,
        ),
        (
            &["deny", "--session", "--for", "10m"],
            "ok\n",
            "REMEMBER FOR 600 DENY /usr/bin/jq",
            "denied /usr/bin/jq (remembered for 10m00s)\n",
            false,
        ),
        (
            &["allow", "--session", "--for", "10m"],
            "ok kept\n",
            "REMEMBER FOR 600 ALLOW /usr/bin/jq",
            "allowed /usr/bin/jq (remembered for this session)\n",
            true,
        ),
    ] {
        let fx = Project::new("proc");
        let (session, id) = parked(&fx, "/usr/bin/jq", &[took, ANSWERED]);
        let out = fx.run_ok(&[&["proc", "pending", args[0], &id], &args[1..]].concat());
        assert_eq!(common::stdout_of(&out), said, "{args:?}");
        let answer = format!("{} 7", args[0].to_uppercase());
        assert_eq!(session.asked(), ["LIST", rule, &answer], "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            err.contains("--for changed nothing there"),
            warned,
            "{args:?}: {err}"
        );
    }
}

/// An answer cannot be taken back, so what keeps its rule from being kept is met before it is
/// given: the program goes on waiting, and the refusal says why.
#[test]
fn an_answer_whose_rule_cannot_be_kept_is_not_given() {
    const SESSION: &[&str] = &["--session"];
    for (path, then, args, says) in [
        (
            "/w/run.sh (/bin/sh)",
            &[][..],
            SESSION,
            "no rule names `/w/run.sh (/bin/sh)` alone (it is not listed as one program)",
        ),
        ("/w/a*b", &[], &["--save"], "no rule names `/w/a*b` alone"),
        (
            "/usr/bin/jq",
            &["err inert\n"],
            SESSION,
            "refused to remember it, so nothing was answered",
        ),
        (
            "/usr/bin/jq",
            &["err bad-request\n"],
            &["--session", "--for", "10m"],
            "refused to remember it for a time, which an older sbx does, so nothing was answered",
        ),
        (
            "/usr/bin/jq",
            &[""],
            SESSION,
            "did not confirm that it remembers the answer",
        ),
    ] {
        for verb in ["allow", "deny"] {
            let fx = Project::new("proc");
            let (session, id) = parked(&fx, path, then);
            let out = fx.run(&[&["proc", "pending", verb, &id], args].concat());
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{verb} {path} {args:?}: {err}");
            assert!(err.contains(says), "{verb} {path} {args:?}: {err}");
            let asked = session.asked();
            assert!(
                !asked.iter().any(|command| command.ends_with(" 7")),
                "{verb} {path} {args:?} was answered: {asked:?}"
            );
            assert_eq!(common::stdout_of(&out), "", "{verb} {path} {args:?}");
        }
    }
    // What the session has parked is asked for first: an id it does not list, and a listing cut
    // short, which may have held it.
    for (listed, says) in [
        ("ok\n", "no parked exec `"),
        (
            "pending id=6 pid=39 waiting=4 path=/usr/bin/rm\nok\n",
            "no parked exec `",
        ),
        (
            "pending id=7 pid=40 waiting=3 path=/usr/bin/jq\n",
            "did not list in full what it has parked",
        ),
        ("err bad-request\n", "decides no parked exec"),
    ] {
        let fx = Project::new("proc");
        let pid = std::process::id();
        let session = StandIn::serve_on(&fx, "proc", pid, &[Reply::Bytes(listed.as_bytes())]);
        let id = format!("{pid}.7");
        let out = fx.run(&["proc", "pending", "allow", &id, "--session"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{listed:?}: {err}");
        assert!(err.contains(says), "{listed:?}: {err}");
        assert_eq!(session.asked(), ["LIST"], "{listed:?}");
    }
}

/// What does not go together is refused before the session is asked anything.
#[test]
fn an_answer_to_a_parked_program_refuses_what_it_cannot_honour_before_it_asks() {
    let fx = Project::new("proc");
    let pid = std::process::id();
    let session = StandIn::serve_on(&fx, "proc", pid, &[Reply::Bytes(b"ok\n")]);
    common::write_session_record(fx.data_home.path(), pid, "global-app:demo", fx.proj.path());
    let one = format!("{pid}.7");
    let every = format!("{pid}.*");
    for (args, says) in [
        (&[&every, "--session"][..], "keeps no rule"),
        (&[&every, "--save"], "keeps no rule"),
        (&[&one, "--for", "10m"], "--for only applies with --session"),
        (
            &[&one, "--session", "--save", "--for", "10m"],
            "not with --save",
        ),
        (&[&one, "--local"], "--local only applies with --save"),
        (
            &[&one, "-g", "--session"],
            "--global only applies with --save",
        ),
        (&[&one, "--save", "-c", "x.toml"], "not `-c <file>`"),
        (&[&one, "--save", "--trust"], "unknown flag `--trust`"),
        (&[&one, "--json"], "unknown flag `--json`"),
        (
            &[&one, "-a", "other"],
            "is a session of app `demo`, not `other`",
        ),
        (&["--session"], "an id is required"),
        (
            &[&one, "12.9"],
            "`12.9` is not honoured\n       usage: sbx proc pending ",
        ),
    ] {
        for verb in ["allow", "deny"] {
            let out = fx.run(&[&["proc", "pending", verb], args].concat());
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{verb} {args:?}: {err}");
            assert!(err.contains(says), "{verb} {args:?}: {err}");
        }
    }
    assert!(session.left_alone(), "the session was asked something");
}

/// A program may be gone by the time the answer reaches it. The rule its session took meanwhile
/// decides its next start, and is said for what it is; without one, nothing was done and nothing is
/// saved.
#[test]
fn an_answer_that_comes_too_late_says_what_it_left() {
    const LATE: &str = "err not-found\n";
    let trusted = || {
        let fx = Project::new("proc");
        fx.write_project("[proc]\nmode = \"ask\"\n");
        fx.run_ok(&["trust", "--yes"]);
        fx
    };
    let saved = |fx: &Project| {
        std::fs::read_to_string(fx.proj.path().join(".sbx.toml"))
            .unwrap()
            .contains("/usr/bin/jq")
    };

    let fx = trusted();
    let (session, id) = parked(&fx, "/usr/bin/jq", &["ok\n", LATE]);
    let out = fx.run_ok(&["proc", "pending", "allow", &id, "--session", "--save"]);
    session.asked();
    let said = common::stdout_of(&out);
    assert!(
        said.starts_with(&format!(
            "allowed /usr/bin/jq for this session; {id} itself was no longer waiting"
        )),
        "{said}"
    );
    assert!(saved(&fx), "the rule is still worth keeping");

    // The answer that is not known to have landed is the other way to be too late.
    for (then, says) in [
        (&[LATE][..], "no parked exec `"),
        (&["ok path="], "did not answer in full"),
    ] {
        let fx = trusted();
        let (session, id) = parked(&fx, "/usr/bin/jq", then);
        let out = fx.run(&["proc", "pending", "allow", &id, "--save"]);
        session.asked();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{then:?}: {err}");
        assert!(
            err.contains(says) && err.contains("its rule was not saved"),
            "{then:?}: {err}"
        );
        assert!(!saved(&fx), "{then:?}");
    }
    let fx = trusted();
    let (session, id) = parked(&fx, "/usr/bin/jq", &["ok\n", "ok path="]);
    let out = fx.run(&["proc", "pending", "deny", &id, "--session"]);
    session.asked();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("the session remembers the answer for this session"),
        "{err}"
    );
}

/// `--save` writes the rule where the launches of the session that asked read it, whichever
/// directory the command is run from: its project's file, the global one, or the table of its app
/// where that app has its own.
#[test]
fn a_saved_answer_writes_the_rule_where_its_session_reads_it() {
    const ASK: &str = "[proc]\nmode = \"ask\"\n";
    const OWN: &str = "[app.demo]\ncmd = \"demo\"\n\n[app.demo.proc]\nmode = \"ask\"\n";
    for (project, app, runtime, args, file, table) in [
        (ASK, "", "project", &[][..], "project", &["proc"][..]),
        (ASK, "", "project", &["-l"], "project", &["proc"]),
        (
            ASK,
            "cmd = \"demo\"\n",
            "global-app:demo",
            &[],
            "project",
            &["proc"],
        ),
        (
            &[ASK, OWN].join("\n"),
            "",
            "project-app:demo",
            &[],
            "project",
            &["app", "demo", "proc"],
        ),
        ("", "", "project", &["-g"], "global", &["proc"]),
        (
            "",
            &["cmd = \"demo\"\n", ASK].join("\n"),
            "global-app:demo",
            &["--global"],
            "profile",
            &["proc"],
        ),
    ] {
        for (verb, list) in [("allow", "allow"), ("deny", "deny")] {
            let at = format!("{verb} {args:?} for {runtime} over {project:?} and {app:?}");
            let fx = Project::new("proc");
            fx.write_global(ASK);
            if !app.is_empty() {
                fx.write_profile("demo", app);
            }
            if !project.is_empty() {
                fx.write_project(project);
                fx.run_ok(&["trust", "--yes"]);
            }
            let pid = std::process::id();
            common::write_session_record(fx.data_home.path(), pid, runtime, fx.proj.path());
            let (session, id) = parked(&fx, "/usr/bin/jq", &[ANSWERED]);
            let elsewhere = fx.scratch();
            let out = fx.run_in(
                elsewhere,
                &[&["proc", "pending", verb, &id, "--save"], args].concat(),
            );
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{at}: {err}");
            assert!(!err.contains("is still not"), "{at}: {err}");
            session.asked();
            let of = |name: &str| match name {
                "project" => fx.proj.path().join(".sbx.toml"),
                "global" => fx.global_path(),
                _ => fx.profile_path("demo"),
            };
            let rules = common::table_at(&of(file), table);
            assert_eq!(
                rules[list].as_array().unwrap(),
                &vec![toml::Value::from("/usr/bin/jq")],
                "{at}"
            );
            for other in ["project", "global", "profile"] {
                let text = std::fs::read_to_string(of(other)).unwrap_or_default();
                assert_eq!(text.contains("/usr/bin/jq"), other == file, "{at}: {other}");
            }
        }
    }
}

/// A save a config file refuses is refused before the answer, with its reason, and the global file
/// is named where the posture comes from it, as it does over a project file that is not trusted,
/// nobody named the project's, and the global file takes the rule.
#[test]
fn a_save_no_file_takes_leaves_the_program_waiting() {
    const ASK: &str = "[proc]\nmode = \"ask\"\n";
    const ENFORCE: &str = "proc = \"enforce\"\n";
    const DENIES: &str = "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n";
    let hint = "with `-g`, the rule goes to the global config, which every project reads";
    for (global, project, trusted, args, says, hinted) in [
        (ASK, ASK, false, &["--save"][..], "sbx trust", true),
        (
            ASK,
            "gpu = false\n",
            true,
            &["--save"],
            "replace the posture",
            true,
        ),
        (
            ASK,
            "gpu = false\n",
            true,
            &["--save", "-l"],
            "replace the posture",
            false,
        ),
        (
            DENIES,
            "gpu = false\n",
            true,
            &["--save"],
            "replace the posture",
            false,
        ),
        (
            ENFORCE,
            "gpu = false\n",
            true,
            &["--save"],
            "`sbx config set proc ask`",
            false,
        ),
        (
            ASK,
            ENFORCE,
            true,
            &["--save"],
            "`sbx config set proc ask`",
            false,
        ),
        (
            "",
            ENFORCE,
            true,
            &["--save"],
            "`sbx config set proc ask`",
            false,
        ),
    ] {
        let at = format!("{args:?} over {global:?} and {project:?}, trusted: {trusted}");
        let fx = Project::new("proc");
        fx.write_global(global);
        fx.write_project(project);
        if trusted {
            fx.run_ok(&["trust", "--yes"]);
        }
        let pid = std::process::id();
        common::write_session_record(fx.data_home.path(), pid, "project", fx.proj.path());
        let (session, id) = parked(&fx, "/usr/bin/jq", &[]);
        let before = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
        let out = fx.run(&[&["proc", "pending", "allow", &id, "--session"], args].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{at}: {err}");
        assert!(
            err.contains("nothing was answered, as the rule cannot be saved") && err.contains(says),
            "{at}: {err}"
        );
        assert_eq!(err.contains(hint), hinted, "{at}: {err}");
        assert_eq!(err.contains("the rule goes to"), hinted, "{at}: {err}");
        assert_eq!(session.asked(), ["LIST"], "{at}");
        let after = std::fs::read_to_string(fx.proj.path().join(".sbx.toml")).unwrap();
        assert_eq!(after, before, "{at}");
    }
}

/// A rule saved for an answer may not be enough: a `deny` stands over it, and the command that says
/// so is named. That of a program of the store holds until its package is updated, which is said.
#[test]
fn a_saved_answer_says_what_its_rule_does_not_do() {
    const STORED: &str = "/nix/store/abc-jq-1.7/bin/jq";
    for (path, deny, undecided, moves) in [
        ("/usr/bin/jq", "[]", false, false),
        ("/usr/bin/jq", "[\"jq\"]", true, false),
        (STORED, "[]", false, true),
    ] {
        let fx = Project::new("proc");
        fx.write_project(&format!("[proc]\nmode = \"ask\"\ndeny = {deny}\n"));
        fx.run_ok(&["trust", "--yes"]);
        let pid = std::process::id();
        common::write_session_record(fx.data_home.path(), pid, "project", fx.proj.path());
        let (session, id) = parked(&fx, path, &[&format!("ok path={path}\n")]);
        let out = fx.run_ok(&["proc", "pending", "allow", &id, "--save"]);
        session.asked();
        let err = String::from_utf8_lossy(&out.stderr);
        let warning = format!(
            "`{path}` is still not allowed in the launches to come: the rule saved does not decide \
             it there, and `sbx test proc {path}` says what does"
        );
        assert_eq!(err.contains(&warning), undecided, "{path} {deny}: {err}");
        assert_eq!(
            err.contains("changes when its package is updated")
                && err.contains("its name alone, `jq`"),
            moves,
            "{path} {deny}: {err}"
        );
    }
}

/// A save that fails once the answer is given leaves the answer as it is, and names the command
/// that writes the rule. Run as it is named, it does.
#[test]
fn a_save_that_fails_after_the_answer_names_the_rule_left_to_write() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Project::new("proc");
    fx.write_global("[proc]\nmode = \"ask\"\n");
    let (session, id) = parked(&fx, "/usr/bin/jq", &[ANSWERED]);
    let dir = fx.global_path().parent().unwrap().to_path_buf();
    let mode = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    mode(0o555).unwrap();
    let through = std::fs::write(dir.join("probe"), "").is_ok();
    let out = (!through).then(|| fx.run(&["proc", "pending", "allow", &id, "--save", "-g"]));
    mode(0o755).unwrap();
    let Some(out) = out else {
        skip_incapable!("skipping: this user writes in a directory that is closed to writes");
        return;
    };
    session.asked();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert_eq!(common::stdout_of(&out), "allowed /usr/bin/jq\n");
    let left = "`sbx proc allow /usr/bin/jq -g`";
    assert!(
        err.contains("answered, but could not save the rule: ") && err.contains(left),
        "{err}"
    );
    fx.run_ok(&["proc", "allow", "/usr/bin/jq", "-g"]);
    assert!(fx.global_config().contains("/usr/bin/jq"));
}

/// A token that is not UTF-8 is named in the refusal rather than read as nothing.
///
/// Read through its UTF-8 form, such a token is `""` to `proc ls` and nothing at all to
/// `proc pending allow|deny`, which would then ask for an id that was typed.
#[test]
fn an_argument_that_is_not_utf8_is_named_in_the_refusal() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    for verb in [
        &["proc", "ls"][..],
        &["proc", "pending", "allow"],
        &["proc", "pending", "deny"],
    ] {
        let mut args: Vec<OsString> = verb.iter().map(OsString::from).collect();
        args.push(OsString::from_vec(b"caf\xe9".to_vec()));
        let out = sbx(&args, data.path(), proj.path());
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{verb:?}: {err}");
        assert!(
            err.contains(r#""caf\xE9""#),
            "{verb:?} names the token it refuses: {err}"
        );
    }
}

#[test]
fn proc_with_no_subcommand_prints_usage() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("sbx proc"),
        "usage should name `sbx proc`: {err}"
    );
}

#[test]
fn proc_unknown_subcommand_is_an_error() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "bogus"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("unknown subcommand"), "got: {err}");
}

#[test]
fn proc_live_needs_a_terminal_without_json() {
    // Captured stdout is a pipe, not a tty, so the human redraw is refused with a pointer to --json.
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "live"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("needs a terminal"), "got: {err}");
}

#[test]
fn proc_live_json_with_no_session_exits_2() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "live", "--json"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("no live session in this project"),
        "got: {err}"
    );
}

#[test]
fn proc_live_rejects_a_zero_interval() {
    // The interval is parsed before anything else, so a zero busy-loop is refused up front.
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(
        &["proc", "live", "--json", "-i", "0"],
        data.path(),
        proj.path(),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("at least 1 second"), "got: {err}");
}

/// `sbx proc ls` writes the session's project as text: a directory named with a terminal sequence
/// or a character that reorders a line is shown as an escape, as `sbx session ls` shows it, and
/// `--json` keeps the path as it is. The session is this test's own process, so it has a tree.
#[test]
fn proc_ls_writes_the_sessions_project_as_text() {
    let id = std::process::id().to_string();
    let mut painted = Vec::new();
    for (shape, name, escaped) in [
        ("a screen clear", "proj\u{1b}[2J", "proj\\x1b[2J"),
        (
            "a right-to-left override",
            "proj\u{202e}txt",
            "proj\\u{202e}txt",
        ),
    ] {
        let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
        let project = proj.path().join(name);
        std::fs::create_dir(&project).expect("the project directory");
        common::write_session_record(data.path(), std::process::id(), "project", &project);
        let out = sbx(&["proc", "ls", &id], data.path(), proj.path());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let raw = name.chars().nth(4).expect("the shape's character");
        if !out.status.success() || stdout.contains(raw) || !stdout.contains(escaped) {
            painted.push(format!(
                "{shape}: exit {}, {stdout:?} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let listed = sbx(&["proc", "ls", &id, "--json"], data.path(), proj.path());
        let doc: serde_json::Value =
            serde_json::from_slice(&listed.stdout).expect("`proc ls --json` is JSON");
        if doc["session"]["project"].as_str() != project.to_str() {
            painted.push(format!("{shape}, --json: {:?}", doc["session"]["project"]));
        }
    }
    assert!(
        painted.is_empty(),
        "the project must be written as text, and kept as itself in JSON:\n{}",
        painted.join("\n")
    );
}

/// `sbx proc live` ends once the session it watches has, though the session's pid is still in
/// `/proc`. Here the session is a child of this test, killed once the view has drawn it and not
/// reaped until the view is done: a zombie, whose entry still reads as a one-process
/// tree. Following the pid alone, the view would go on drawing that entry, as it would draw a
/// process that takes the pid afterwards.
#[test]
fn proc_live_ends_with_its_session_though_the_pid_lingers() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    // The sweep backs the kill below for a panic before it: a fingerprint unique across the suites
    // ([`common::procs`]).
    let _sweep = common::procs::FingerprintCleanup(vec!["120.367"]);
    let mut session = Command::new("sleep")
        .arg("120.367")
        .stdin(Stdio::null())
        .spawn()
        .expect("a session to watch");
    common::write_session_record(data.path(), session.id(), "project", proj.path());
    let id = session.id().to_string();
    let mut view = sbx_isolated()
        .args(["proc", "live", &id, "--json"])
        .current_dir(proj.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run sbx");
    let mut frames = std::io::BufReader::new(view.stdout.take().expect("a piped stdout"));
    let (drew, drawn) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead as _;
        let mut read = String::new();
        while frames.read_line(&mut read).is_ok_and(|n| n > 0) {
            let _ = drew.send(());
        }
        read
    });
    let drawn = drawn.recv_timeout(Duration::from_secs(60)).is_ok();
    let _ = session.kill();
    let ended = common::procs::wait_until(Instant::now() + Duration::from_secs(20), || {
        matches!(view.try_wait(), Ok(Some(_)))
    });
    if !ended {
        let _ = view.kill();
    }
    let out = view.wait_with_output().expect("the view's output");
    let _ = session.wait();
    let stdout = reader.join().expect("the view's frames");
    assert!(
        drawn,
        "`sbx proc live` never drew the running session {id}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        ended,
        "`sbx proc live` still drew session {id} 20 s on, after it had ended; its last frame:\n{}",
        stdout.lines().last().unwrap_or_default()
    );
    assert!(
        out.status.success(),
        "the view of a session that ended exits 0, got {}:\n{stdout}{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The two listings across sessions name one they could not ask and exit 1, as `sbx net rules`
/// does: passed over, it reads as one that parks nothing and holds no rule. A socket of another kind
/// stands in for a session refused before anything is sent. One that has none, or left it behind,
/// decides no exec and is passed over.
#[test]
fn the_listings_name_a_session_they_could_not_ask() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let pid = std::process::id();
    common::write_session_record(data.path(), pid, "project", proj.path());
    let dir = data.path().join("sbx").join("proc");
    std::fs::create_dir_all(&dir).expect("the control directory");
    let socket = dir.join(format!("control-{pid}.sock"));
    let listings = [
        (["proc", "rules"], "its rules are not listed"),
        (["proc", "pending"], "what it has parked is not listed"),
    ];
    let quiet = |shape: &str| {
        for (args, _) in listings {
            let out = sbx(&args, data.path(), proj.path());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{shape}, {args:?}: {stderr}");
            assert!(!stderr.contains("could not"), "{shape}, {args:?}: {stderr}");
        }
    };
    quiet("no socket");
    drop(std::os::unix::net::UnixListener::bind(&socket).expect("a session's socket"));
    quiet("a socket left behind");
    std::fs::remove_file(&socket).expect("the socket left behind");

    let _other = std::os::unix::net::UnixDatagram::bind(&socket).expect("a socket of another kind");
    for (args, missing) in listings {
        let out = sbx(&args, data.path(), proj.path());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("session {pid} could not be read"))
                && stderr.contains(missing),
            "{args:?}: {stderr}"
        );
    }
}

/// `sbx proc deny --session` passes over a session that only observes: it applies no `[proc]`
/// rule, so there is nothing to load the rule into, and it is not named as having refused it. The
/// session is a stand-in answering the load as an observing session does.
#[test]
fn a_session_load_passes_over_a_session_that_only_observes() {
    use std::io::{BufRead, BufReader, Write};
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let pid = std::process::id();
    common::write_session_record(data.path(), pid, "project", proj.path());
    let dir = data.path().join("sbx").join("proc");
    std::fs::create_dir_all(&dir).expect("the control directory");
    let listener = std::os::unix::net::UnixListener::bind(dir.join(format!("control-{pid}.sock")))
        .expect("the stand-in socket");
    listener
        .set_nonblocking(true)
        .expect("a listener that polls");
    let session = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(60);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => return format!("never asked: {e}"),
            }
        };
        stream.set_nonblocking(false).expect("a blocking stream");
        let mut cmd = String::new();
        BufReader::new(&stream)
            .read_line(&mut cmd)
            .expect("the command");
        (&stream)
            .write_all(b"err not-enforcing\n")
            .expect("the answer");
        cmd
    });
    let out = sbx(
        &["proc", "deny", "curl", "--session", "--all"],
        data.path(),
        proj.path(),
    );
    let asked = session.join().expect("the stand-in session");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(asked.starts_with("REMEMBER DENY curl"), "asked {asked:?}");
    assert!(
        !err.contains("refused the rule"),
        "an observing session is named as a refusal: {err}"
    );
    assert!(err.contains("no enforcing session in scope"), "got: {err}");
    assert_eq!(out.status.code(), Some(1), "got: {err}");
}

/// `sbx test proc` gives no verdict where nothing is decided: every program runs under `observe`, one
/// a `deny` rule names included.
#[test]
fn a_program_is_given_no_verdict_where_programs_are_recorded_alone() {
    let base = TmpDir::new("p");
    let config = base.path().join("config");
    std::fs::create_dir_all(config.join("sbx")).unwrap();
    for (mode, refused) in [("observe", false), ("enforce", true)] {
        let text = format!("[proc]\nmode = \"{mode}\"\ndeny = [\"curl\"]\n");
        std::fs::write(config.join("sbx/sbx.toml"), text).unwrap();
        let out = common::isolated_sbx("")
            .args(["test", "proc", "curl"])
            .current_dir(base.path())
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", base.path())
            .output()
            .expect("run sbx");
        let said = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{mode}: {said}");
        assert_eq!(said.contains("DENIED"), refused, "{mode}: {said}");
        assert_eq!(
            said.contains("every program runs"),
            !refused,
            "{mode}: {said}"
        );
    }
}

/// `sbx proc live --json` whose snapshot cannot be written fails, said once, and one whose reader
/// has gone does not. A full disk under `> file` leaves a stream cut short there, which a script
/// reading the exit code has to learn; a reader gone, `… | head`, is the end of a pipeline the
/// shell reports as fine. The session is this test's own process, registered as running, so the
/// view has a tree to write on its first tick.
#[test]
fn proc_live_that_cannot_write_fails_once_and_a_reader_gone_does_not() {
    let Ok(full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
        skip_incapable!(
            "skipping proc_live_that_cannot_write_fails_once_and_a_reader_gone_does_not: no /dev/full here"
        );
        return;
    };
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let pid = std::process::id();
    common::write_session_record(data.path(), pid, "project", proj.path());
    let id = pid.to_string();
    let said = data.path().join("stderr");

    let mut failed = Vec::new();
    for (onto, stdout, code, told) in [
        (
            "a full disk",
            Stdio::from(full.try_clone().expect("reopen /dev/full")),
            1,
            1,
        ),
        ("a closed pipe", common::procs::closed_pipe(), 0, 0),
    ] {
        let stderr = std::fs::File::create(&said).expect("the stderr file");
        let mut child = sbx_isolated()
            .args(["proc", "live", &id, "--json"])
            .current_dir(proj.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .expect("run sbx");
        let mut status = None;
        let ended = common::procs::wait_until(Instant::now() + Duration::from_secs(60), || {
            status = child.try_wait().expect("wait for sbx");
            status.is_some()
        });
        if !ended {
            let _ = child.kill();
            let _ = child.wait();
            panic!("`sbx proc live` onto {onto} still runs 60 s on");
        }
        let status = status.expect("an ended child has a status");
        let stderr = std::fs::read_to_string(&said).expect("read stderr");
        let says = stderr.matches("cannot write to standard output").count();
        if status.code() != Some(code) || says != told {
            failed.push(format!(
                "onto {onto}: exit {status}, said {says} time(s), want exit {code} said {told}:\n\
                 {stderr}"
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A `Command` for the built binary with this suite's isolated global config and trust store
/// ([`common::isolated_sbx`]), so no test depends on the developer's `~/.config/sbx` or
/// `~/.local/state/sbx`, and with the data directory they export left out: it wins over the
/// `XDG_DATA_HOME` a test sets, and a verb given `--all` then acts on their live sessions.
fn sbx_isolated() -> Command {
    common::isolated_sbx("proc-")
}

/// `sbx <args>` in `project`, on the data directory `data` and with the trust store kept beside it,
/// so that an approval given this way is read by the launches run this way and by nothing else.
fn sbx_in(project: &TmpDir, data: &TmpDir, args: &[&str]) -> Command {
    let mut cmd = sbx_isolated();
    cmd.args(args)
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", data.path())
        .stdin(Stdio::null());
    cmd
}

#[test]
fn proc_logs_with_no_sessions_reports_none_and_exits_2() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "logs"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    // Scoped to the project, like `proc ls`: both verbs resolve a no-id session through the same
    // project filter, so both say so rather than denying sessions that may well be live elsewhere
    // on the machine.
    assert!(
        err.contains("no live session in this project"),
        "got: {err}"
    );
}

#[test]
fn proc_logs_rejects_a_second_id() {
    let (data, proj) = (TmpDir::new("p"), TmpDir::new("p"));
    let out = sbx(&["proc", "logs", "1", "2"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("at most one session id"), "got: {err}");
}

#[test]
fn proc_logs_reports_an_unobserved_session() {
    // A live session that was NOT launched with observation has no control socket, so `proc logs`
    // reports it as unobserved (exit 2) rather than showing an empty feed. Fabricate a record
    // pointing at a plain live process (a `sleep`) — no cage, no socket — to isolate the
    // socket-missing path from the launch machinery. No sandbox needed.
    let (data, project) = (TmpDir::new("p"), TmpDir::new("p"));
    // The sweep is the backstop for a panic before the kill below: a fingerprint unique across the
    // suites ([`common::procs`]), so nothing but this test's `sleep` is signalled. Two minutes
    // bound what a test binary killed outright, which runs no sweep, leaves behind.
    let _sweep = common::procs::FingerprintCleanup(vec!["120.363"]);
    let mut child = Command::new("sleep")
        .arg("120.363")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();
    common::write_session_record(data.path(), pid, "project", project.path());

    let out = sbx_isolated()
        .args(["proc", "logs", &pid.to_string()])
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run sbx proc logs");
    let _ = child.kill();
    let _ = child.wait();

    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("is not being observed"),
        "an unobserved session should be named as such, not shown empty: {err}"
    );
}

/// Whether `listing` shows the cage's `sleep <secs>` by the pid it runs as on the host. The
/// launching `sbx run -- sleep <secs>` carries the same words, and is listed before the walk reaches
/// the cage at all; a fingerprint names the process itself ([`common::procs`]).
fn shows_the_cage_sleeping_for(listing: &str, secs: &str) -> bool {
    common::procs::pids_sleeping_for(secs)
        .into_iter()
        .any(|pid| u32::try_from(pid).is_ok_and(|pid| common::procs::lists_pid(listing, pid)))
}

/// Whether the inline `--observe` feed in `stderr` records an exec of `program` itself: a
/// `[sbx:exec]` line whose command starts with it, rather than any line that mentions the word.
fn feed_records_exec_of(stderr: &str, program: &str) -> bool {
    stderr
        .lines()
        .filter_map(|line| line.strip_prefix("[sbx:exec] "))
        .any(|command| {
            command
                .split_whitespace()
                .next()
                .and_then(|first| first.rsplit('/').next())
                == Some(program)
        })
}

#[test]
fn detached_observe_records_exec_events_for_proc_logs() {
    // The load-bearing property: a DETACHED session — which has no terminal for an inline feed —
    // still records exec events, readable from a separate process via `sbx proc logs` over the
    // per-session control socket. Launch a detached observed run that spawns a recognizable child,
    // then read its ring back and assert the child appears. This exercises the whole chain the
    // inline `--observe` feed cannot cover: force-supervision on the detached path, the ring, the
    // bound socket, and the `sbx proc logs` client. Skipped, not failed, where the host cannot
    // sandbox.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    probe_or_skip!(
        "detached --observe e2e",
        sandbox_probe(project.path(), data.path())
    );

    // Detached + observed: spawns a `sleep` that lives well past the poll tick and our reads. Its
    // duration is a fingerprint unique across the suites ([`common::procs`]), so the sweep that
    // backs the `session stop` below, for a panic before it, signals nothing but this cage's. Two
    // minutes outlast the polling and bound what a test binary killed outright, which runs no
    // sweep, leaves behind.
    let _sweep = common::procs::FingerprintCleanup(vec!["120.361"]);
    let started = sbx_isolated()
        .args([
            "run",
            "--detach",
            "--observe",
            "--",
            "sh",
            "-c",
            "sleep 120.361",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("run --detach --observe");
    let msg = String::from_utf8_lossy(&started.stderr).into_owned();
    assert!(started.status.success(), "detached launch failed:\n{msg}");
    let pid = common::procs::parse_detach_pid(&started.stderr)
        .unwrap_or_else(|| panic!("no detached session pid in:\n{msg}"));

    // Poll `sbx proc logs <pid>` until the spawned `sleep` appears in the ring — read over the socket,
    // the ONLY channel for a detached session. A stunted observer never converges and the assertion
    // below fires with the last output.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last = String::new();
    let mut ok = false;
    while Instant::now() < deadline {
        let out = sbx_isolated()
            .args(["proc", "logs", &pid.to_string()])
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run sbx proc logs");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.code() == Some(0) && shows_the_cage_sleeping_for(&last, "120.361") {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    // Stop the detached session before asserting, so a failure never leaks a background cage.
    let _ = sbx_isolated()
        .args(["session", "stop", &pid.to_string()])
        .env("XDG_DATA_HOME", data.path())
        .output();

    assert!(
        ok,
        "the detached observed session's spawned `sleep` must appear in `sbx proc logs` (read over \
         the control socket — a detached session has no inline feed). Last output:\n{last}"
    );
}

#[test]
fn proc_ls_shows_a_real_cage_process_tree() {
    // The load-bearing property: the `/proc` descendant walk from the recorded session pid reaches
    // the cage's processes ACROSS the pid namespace and the transient systemd scope. Launch a real
    // cage running `sleep` (the exec chain is sbx -> systemd-run --scope -> bwrap -> sleep, and
    // `sleep` is a descendant of the recorded pid in host pid-space), give it a fabricated session
    // record, and assert `sbx proc ls` shows the cage's `sleep`. Teeth: a stunted walk — e.g. if
    // the scope reparented the cage away from the recorded pid — would not list the cage's `sleep`
    // by its host pid, whatever the launching command line says. Skipped, not failed, where the
    // host cannot sandbox; but once the probe proves it can, a missing `sleep` is a real failure of
    // the walk, not a skip.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    probe_or_skip!(
        "proc-ls cage e2e",
        sandbox_probe(project.path(), data.path())
    );

    // A fingerprint unique across the suites ([`common::procs`]): the sweep backs the kill below
    // for a panic before it, and signals nothing but this cage's `sleep`. Two minutes outlast the
    // polling and bound what a test binary killed outright, which runs no sweep, leaves behind.
    let _sweep = common::procs::FingerprintCleanup(vec!["120.362"]);
    let mut cage = sbx_isolated()
        .args(["run", "--", "sleep", "120.362"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sbx run -- sleep");
    let pid = cage.id();
    common::write_session_record(data.path(), pid, "project", project.path());

    // Poll `sbx proc ls` until the cage has exec-chained into `sleep` (host `/proc` reflects it once
    // bubblewrap starts it), then assert. `proc ls` re-reads `/proc` each call, so a broken walk
    // never converges and the assertion below fires with the last output.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last = String::new();
    let mut ok = false;
    while Instant::now() < deadline {
        let out = sbx_isolated()
            .args(["proc", "ls", &pid.to_string()])
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run sbx proc ls");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.code() == Some(0) && shows_the_cage_sleeping_for(&last, "120.362") {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    let _ = cage.kill();
    let _ = cage.wait();

    assert!(
        ok,
        "the cage's `sleep` must appear in `sbx proc ls` — a stunted walk across the pid-ns/scope \
         boundary would miss it. Last output:\n{last}"
    );
}

/// The script of a launch observed by [`observed_until_asleep`]: a `sleep <secs>` that lasts until
/// the input of the shell ends. `secs` is a fingerprint ([`common::procs`]).
fn asleep_until_told(secs: &str) -> String {
    format!("sleep {secs} & read -r line; kill $!")
}

/// What `cmd` wrote on its standard error, and how it ended, once its feed has shown the `sleep` of
/// its [`asleep_until_told`] script: the script is told to end then, and not after a time a loaded
/// machine could spend between two ticks of the feed. One whose feed never shows it is told after
/// thirty seconds, and the caller's assertion fails on what it wrote.
fn observed_until_asleep(cmd: &mut Command) -> (String, std::process::ExitStatus) {
    use std::io::BufRead as _;
    let mut child = Reaped(
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn an observed launch"),
    );
    let mut told = child.0.stdin.take();
    let stderr = child.0.stderr.take().expect("its standard error");
    let (lines, read) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).split(b'\n') {
            let _ = lines.send(line.expect("read the feed"));
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut said = String::new();
    loop {
        let left = match told {
            Some(_) => deadline.saturating_duration_since(Instant::now()),
            // What is left to write once it is told ends with the launch.
            None => Duration::from_secs(60),
        };
        match read.recv_timeout(left) {
            Ok(line) => said.push_str(&format!("{}\n", String::from_utf8_lossy(&line))),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if told.is_some() => told = None,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("the launch outlived its input:\n{said}")
            }
        }
        if feed_records_exec_of(&said, "sleep") {
            told = None;
        }
    }
    reader.join().expect("the feed's reader");
    (said, child.0.wait().expect("wait for the launch"))
}

#[test]
fn run_observe_streams_exec_events() {
    // `sbx run --observe` forces the supervised path and streams a `[sbx:exec]` line to stderr for
    // each process the command spawns. Teeth: a run WITHOUT `--observe` (the exec-replace path, no
    // observer) emits no feed. Its input is no terminal, so it takes the foreground path, not the
    // pty one. Skipped, not failed, where the host cannot sandbox.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    probe_or_skip!(
        "run --observe e2e",
        sandbox_probe(project.path(), data.path())
    );

    let _sweep = common::procs::FingerprintCleanup(vec!["120.365"]);
    let (err, status) = observed_until_asleep(
        sbx_isolated()
            .args(["run", "--observe", "--", "sh", "-c"])
            .arg(asleep_until_told("120.365"))
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
    );
    assert!(status.success(), "the observed run failed:\n{err}");
    assert!(
        err.contains("[sbx:exec]"),
        "the observe feed is missing from stderr:\n{err}"
    );
    assert!(
        feed_records_exec_of(&err, "sleep"),
        "the spawned `sleep` should appear in the feed:\n{err}"
    );

    // Teeth: no `--observe`, no feed, for a child that lives past the ~300ms poll tick.
    let plain = sbx_isolated()
        .args(["run", "--", "sh", "-c", "sleep 1"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("run");
    let err2 = String::from_utf8_lossy(&plain.stderr);
    assert!(plain.status.success(), "the plain run failed:\n{err2}");
    assert!(
        !err2.contains("[sbx:exec]"),
        "a run without --observe must emit no feed:\n{err2}"
    );
}

/// A `#!` line's interpreter is decided in a real cage, where the script is named relatively.
///
/// The unit tests for this run the supervisor in the harness's own mount namespace, so they say
/// nothing about the walk that reaches the file: here the target is inside the cage's own mounts and
/// is spelled `./s.sh`, which is resolved against the caller's working directory rather than from a
/// path the supervisor could read straight off the syscall. Denying `sh` must stop it all the same,
/// and a policy that denies something else must let it run.
#[test]
fn enforce_decides_the_interpreter_a_shebang_names_in_a_real_cage() {
    let script = "#!/bin/sh\necho SHEBANG-RAN\n";
    // One data directory for the probe and both launches: what a cage is built from is fetched
    // once, by the launch whose failure is a skip.
    let data = TmpDir::new("p");
    let run_with = |deny: &str| {
        let project = TmpDir::new("p");
        std::fs::write(
            project.path().join(".sbx.toml"),
            format!("[proc]\nmode = \"enforce\"\ndeny = [\"{deny}\"]\n"),
        )
        .unwrap();
        let path = project.path().join("s.sh");
        std::fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        common::output_ok(&mut sbx_in(&project, &data, &["trust", "--yes"]));
        let run = sbx_in(&project, &data, &["run", "--", "./s.sh"])
            .output()
            .expect("run sbx");
        (
            String::from_utf8_lossy(&run.stdout).into_owned(),
            format!("{}: {}", run.status, String::from_utf8_lossy(&run.stderr)),
        )
    };

    {
        let project = TmpDir::new("p");
        probe_or_skip!(
            "proc shebang e2e",
            sandbox_probe(project.path(), data.path())
        );
    }

    // The witness: under a policy denying something else the script runs and prints. Every cage has a
    // `/bin/sh`, so one that does not run was refused.
    let (out, err) = run_with("id");
    assert!(
        out.contains("SHEBANG-RAN"),
        "a script no rule names must run: stdout={out:?} stderr={err:?}"
    );

    // A `deny` on the interpreter stops the script, though the syscall names `./s.sh`.
    let (out, err) = run_with("sh");
    assert!(
        !out.contains("SHEBANG-RAN"),
        "a denied interpreter must not run because a `#!` line named it: stdout={out:?} stderr={err:?}"
    );
    // Which exec was refused matters as much as that one was: naming the script proves the refusal
    // landed on the target the syscall carried, rather than on some launcher in front of it that
    // would make this pass without the `#!` line ever being read.
    assert!(
        err.contains("s.sh"),
        "the refusal must name the script the exec carried: {err:?}"
    );
}

#[test]
fn enforce_blocks_a_denied_binary_in_a_real_cage() {
    // `[proc] mode = "enforce"` blocks a denied exec target *before the syscall runs*, in a real
    // cage, via the seccomp user-notification shim + supervisor. A trusted project denies `id`; the
    // allowed `echo` runs, but `id` is refused with EPERM and never produces its output. `[proc]`
    // is security-gated, so the project must be trusted (an untrusted config drops it — proven
    // separately). Skipped, not failed, where the host cannot sandbox; once it can, a denied `id`
    // that still runs is a real enforcement failure.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[proc]\nmode = \"enforce\"\ndeny = [\"id\"]\n",
    )
    .unwrap();
    probe_or_skip!(
        "proc enforce e2e",
        sandbox_probe(project.path(), data.path())
    );

    // Trust the project so the security-gated `[proc]` applies; isolate the trust state alongside the
    // data dir so the run below reads the same marker.
    common::output_ok(&mut sbx_in(&project, &data, &["trust", "--yes"]));

    // Allowed: `echo` is not denied, so it runs and prints.
    let allowed = sbx_in(&project, &data, &["run", "--", "echo", "ENFORCE-OK"])
        .output()
        .expect("run sbx");
    assert!(
        String::from_utf8_lossy(&allowed.stdout).contains("ENFORCE-OK"),
        "an allowed command must run under enforce; stderr:\n{}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    // Denied: `id` traps to the supervisor, is refused with EPERM (the syscall never runs), so the
    // command fails and its real output (`uid=…`) never appears.
    let denied = sbx_in(&project, &data, &["run", "--", "id"])
        .output()
        .expect("run sbx");
    let out = String::from_utf8_lossy(&denied.stdout);
    let err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        !denied.status.success(),
        "the denied `id` must fail (blocked): stdout={out:?} stderr={err:?}"
    );
    assert!(
        !out.contains("uid="),
        "the denied `id` must never run — its output leaked: {out:?}"
    );
    assert!(
        err.contains("Operation not permitted") || err.contains("cannot execute id"),
        "the block should surface a reason: {err:?}"
    );
}

/// The supervisor of a cage's calls opens descriptors to read them, and refuses the calls it is too
/// short to read, so it raises its own limit; the cage keeps the one sbx was started under, which
/// is part of what its programs are given. Read from inside for the one, and from the host for the
/// other, while the cage is held open on its input.
#[test]
fn a_supervisor_raises_its_own_descriptor_limit_and_not_the_cages() {
    use std::io::BufRead as _;
    use std::os::unix::process::CommandExt as _;

    const STARTED_UNDER: libc::rlim_t = 512;

    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    probe_or_skip!(
        "supervisor descriptor limit e2e",
        sandbox_probe(project.path(), data.path())
    );

    let mut run = sbx_isolated();
    run.args(["run", "--config", "[proc]\nmode = \"enforce\"\n", "--"])
        .args(["sh", "-c", "ulimit -Sn; read -r _"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    // SAFETY: the closure runs between fork and exec and calls `getrlimit` and `setrlimit` alone.
    unsafe {
        run.pre_exec(|| {
            let mut limit: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            limit.rlim_cur = STARTED_UNDER;
            match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let mut child = run.spawn().expect("spawn sbx run");
    let mut inside = String::new();
    std::io::BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut inside)
        .expect("read the cage's limit");
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
    drop(child.stdin.take());
    child.wait().expect("the cage ends once its input does");

    assert_eq!(inside.trim(), STARTED_UNDER.to_string(), "the cage's own");
    let raised = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<libc::rlim_t>().ok())
        .expect("the supervisor's limit");
    assert!(raised > STARTED_UNDER, "the supervisor's: {raised}");
}

/// A launch says that its filter does not cover what the configuration has sbx's own steps load,
/// where one of those steps really starts ahead of the command: the forwarder of a filtered
/// network, or the check of a declared bind alone. One with no such step has nothing to say, nor
/// one with no filter. The directory the variable names does not exist.
#[test]
fn a_launch_says_what_a_configured_loader_path_takes_out_of_the_filter() {
    let (project, data, bound) = (TmpDir::new("p"), TmpDir::new("p"), TmpDir::new("p"));
    probe_or_skip!(
        "steered steps e2e",
        sandbox_probe(project.path(), data.path())
    );
    let bind = format!("--bind={}:ro", bound.path().display());
    let filter = "[proc]\nmode = \"enforce\"\ndeny = [\"id\"]\n";
    let steered = "[env]\nLD_LIBRARY_PATH = \"lib\"\n";
    let offline = "[network]\nmode = \"none\"\n";
    for (row, config, bind, told) in [
        ("a forwarder", format!("{filter}{steered}"), None, true),
        (
            "the check of a bind",
            format!("{filter}{steered}{offline}"),
            Some(&bind),
            true,
        ),
        (
            "no step",
            format!("{filter}{steered}{offline}"),
            None,
            false,
        ),
        ("no filter", steered.to_string(), None, false),
        ("no such variable", filter.to_string(), None, false),
    ] {
        let out = sbx_isolated()
            .args(["run", "--config", &config])
            .args(bind)
            .args(["--", "echo", "RAN"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", data.path())
            .stdin(Stdio::null())
            .output()
            .expect("run echo");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("RAN"),
            "{row}: the command runs: {said}"
        );
        assert_eq!(
            said.contains("`[proc]` does not cover what sbx's own steps load")
                && said.contains("`LD_LIBRARY_PATH`"),
            told,
            "{row}: {said}"
        );
    }
}

#[test]
fn an_override_config_proc_enforces_without_trusting_the_project() {
    // An override's `[proc]` is honored: a one-shot `--config` blob is trusted *by invocation*, so
    // its `[proc] mode = "enforce"` blocks a denied exec in a real cage **without any `sbx trust`**
    // — the invoker outranks the config layer. Teeth: the control run (no override) runs `id` (it
    // prints `uid=…`), so the block appears *only* because the override reached the cage. Skipped,
    // not failed, where the host cannot sandbox.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    probe_or_skip!(
        "override-proc enforce e2e",
        sandbox_probe(project.path(), data.path())
    );

    // Control: no override, no project `[proc]` → `id` runs and prints its uid.
    let control = sbx_in(&project, &data, &["run", "--", "id"])
        .output()
        .expect("run sbx");
    assert!(
        String::from_utf8_lossy(&control.stdout).contains("uid="),
        "the control `id` must run (no enforcement); stderr:\n{}",
        String::from_utf8_lossy(&control.stderr)
    );

    // Override: a `--config` blob enforces a deny of `id`, with the project untrusted (never
    // `sbx trust`ed) — trusted by invocation. `id` traps to the supervisor and is refused with EPERM.
    let denied = sbx_isolated()
        .args([
            "run",
            "--config",
            "[proc]\nmode = \"enforce\"\ndeny = [\"id\"]\n",
            "--",
            "id",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("run id under override");
    let out = String::from_utf8_lossy(&denied.stdout);
    let err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        !denied.status.success() && !out.contains("uid="),
        "the override must block `id` without trust: stdout={out:?} stderr={err:?}"
    );
    assert!(
        err.contains("Operation not permitted") || err.contains("cannot execute id"),
        "the block should surface a reason: {err:?}"
    );
}

#[test]
fn a_typed_proc_off_override_disables_a_trusted_projects_enforcement() {
    // The typed `--proc` flag, threaded end-to-end with real teeth in the *disable* direction: an
    // invoker may turn off a trusted project's `enforce` for one launch (top authority by invocation,
    // the parity with `--gpu=false`). A trusted project denies `id`; the baseline run blocks it, but
    // `--proc off` lets it run — proving the typed flag reached the cage. Skipped, not failed, where
    // the host cannot sandbox.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[proc]\nmode = \"enforce\"\ndeny = [\"id\"]\n",
    )
    .unwrap();
    probe_or_skip!(
        "typed-proc-off e2e",
        sandbox_probe(project.path(), data.path())
    );
    common::output_ok(&mut sbx_in(&project, &data, &["trust", "--yes"]));

    // Baseline: the trusted `enforce` blocks `id`.
    let blocked = sbx_in(&project, &data, &["run", "--", "id"])
        .output()
        .expect("run sbx");
    assert!(
        !blocked.status.success() && !String::from_utf8_lossy(&blocked.stdout).contains("uid="),
        "the trusted enforce must block `id`; stderr:\n{}",
        String::from_utf8_lossy(&blocked.stderr)
    );

    // `--proc off` disables enforcement for this one launch → `id` runs and prints its uid.
    let re_enabled = sbx_in(&project, &data, &["run", "--proc", "off", "--", "id"])
        .output()
        .expect("run sbx");
    assert!(
        String::from_utf8_lossy(&re_enabled.stdout).contains("uid="),
        "`--proc off` must disable the trusted enforcement so `id` runs; stderr:\n{}",
        String::from_utf8_lossy(&re_enabled.stderr)
    );
}

#[test]
fn app_run_observe_streams_exec_events() {
    // The feed reaches the primary target — agents launched via `sbx app run`. `--observe` threads
    // through the app path the same way, forcing supervision and streaming `[sbx:exec]`. Teeth: an
    // app run without `--observe` emits no feed. Skipped, not failed, where the host cannot
    // sandbox.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    std::fs::write(
        project.path().join(".sbx.toml"),
        format!(
            "[app.probe]\ncmd = [\"sh\", \"-c\", \"{}\"]\n\
             [app.plain]\ncmd = [\"sh\", \"-c\", \"sleep 1\"]\n",
            asleep_until_told("120.366")
        ),
    )
    .unwrap();
    probe_or_skip!(
        "app run --observe e2e",
        sandbox_probe(project.path(), data.path())
    );

    let _sweep = common::procs::FingerprintCleanup(vec!["120.366"]);
    let (err, status) = observed_until_asleep(
        sbx_isolated()
            .args(["app", "run", "--observe", "probe"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
    );
    assert!(status.success(), "the observed app run failed:\n{err}");
    assert!(
        feed_records_exec_of(&err, "sleep"),
        "the app's spawned `sleep` should appear in the feed:\n{err}"
    );

    // Teeth: no `--observe`, no feed, for a child that lives past the ~300ms poll tick.
    let plain = sbx_isolated()
        .args(["app", "run", "plain"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("app run");
    let err2 = String::from_utf8_lossy(&plain.stderr);
    assert!(plain.status.success(), "the plain app run failed:\n{err2}");
    assert!(
        !err2.contains("[sbx:exec]"),
        "an app run without --observe must emit no feed:\n{err2}"
    );
}

/// Run `sbx <args>` for a `[proc]` config-write test: cwd = `proj`, with an isolated trust store,
/// global config, and data dir, so `sbx proc allow|deny` writes and re-trusts against redirected
/// dirs (never the developer's real home). Read-only and host-side: no launch, no nix.
fn sbx_config_write(
    args: &[&str],
    proj: &Path,
    state: &Path,
    config: &Path,
    data: &Path,
) -> Output {
    sbx_isolated()
        .args(args)
        .current_dir(proj)
        .env("XDG_STATE_HOME", state)
        .env("XDG_CONFIG_HOME", config)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx")
}

#[test]
fn proc_deny_bootstraps_enforce_writes_the_config_and_retrusts() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    let out = sbx_config_write(
        &["proc", "deny", "curl"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("enforce"), "stdout: {stdout}");
    assert!(stdout.contains("re-trusted"), "must re-trust: {stdout}");
    let body = std::fs::read_to_string(proj.path().join(".sbx.toml")).unwrap();
    assert!(body.contains("mode = \"enforce\""), "{body}");
    assert!(body.contains("deny = [\"curl\"]"), "{body}");
    // A second deny appends against the now-trusted config (the trust pre-check must pass).
    let again = sbx_config_write(
        &["proc", "deny", "ssh"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    assert_eq!(again.status.code(), Some(0), "second deny should append");
    let body = std::fs::read_to_string(proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("\"curl\"") && body.contains("\"ssh\""),
        "{body}"
    );
}

/// A first `sbx proc deny` is refused where the `[proc]` it would write replaces a posture that
/// stops something, for each file it writes and each layer the posture may come from: the global
/// config under a project or an app's profile, the profile under a project's overlay, the project
/// under an app. Nothing is written, and the same rule goes in where the posture is declared.
#[test]
fn proc_deny_is_refused_where_it_would_lift_the_posture_below() {
    let ask = "[proc]\nmode = \"ask\"\ndeny = [\"ssh\"]\n";
    for (global, profile, project, args, lost) in [
        (ask, "", None, &["--local"][..], true),
        (ask, "", None, &["-a", "demo"], true),
        (ask, "", None, &["-g", "-a", "demo"], true),
        ("", ask, None, &["-a", "demo"], true),
        ("", "", Some(ask), &["-a", "demo"], true),
        // What stands elsewhere is not below the file: a project over the global config or over a
        // profile, a profile beside a baseline.
        ("", "", Some(ask), &["-g"], false),
        ("", "", Some(ask), &["-g", "-a", "demo"], false),
        ("", ask, None, &["--local"], false),
        // Where the posture is declared, the rule joins it.
        (ask, "", None, &["-g"], false),
        ("", ask, None, &["-g", "-a", "demo"], false),
        ("", "", Some(ask), &["--local"], false),
    ] {
        let at = format!("global {global:?}, profile {profile:?}, project {project:?}, {args:?}");
        let (proj, state, config, data) = (
            TmpDir::new("p"),
            TmpDir::new("p"),
            TmpDir::new("p"),
            TmpDir::new("p"),
        );
        let sbx = |args: &[&str]| {
            sbx_config_write(args, proj.path(), state.path(), config.path(), data.path())
        };
        let own = config.path().join("sbx");
        std::fs::create_dir_all(own.join("apps")).unwrap();
        std::fs::write(own.join("sbx.toml"), global).unwrap();
        let app = own.join("apps/demo.toml");
        std::fs::write(&app, format!("cmd = [\"true\"]\n{profile}")).unwrap();
        if let Some(text) = project {
            std::fs::write(proj.path().join(".sbx.toml"), text).unwrap();
            let trusted = sbx(&["trust", "--yes"]);
            assert!(trusted.status.success(), "{at}: {trusted:?}");
        }
        let held = || {
            [
                own.join("sbx.toml"),
                app.clone(),
                proj.path().join(".sbx.toml"),
            ]
            .map(|file| std::fs::read_to_string(file).unwrap_or_default())
        };
        let before = held();
        let out = sbx(&[&["proc", "deny", "curl"], args].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        if lost {
            assert_eq!(out.status.code(), Some(2), "{at}: {err}");
            assert!(
                err.contains("its mode `ask` and its `deny` (`ssh`) would no longer apply"),
                "{at}: {err}"
            );
            assert_eq!(held(), before, "{at}: a refused write touches no file");
        } else {
            assert_eq!(out.status.code(), Some(0), "{at}: {err}");
            assert!(held().concat().contains("\"curl\""), "{at}: {:?}", held());
        }
    }
}

/// A write that lays a `[proc]` over a layer below names each `deny` rule of that layer it no longer
/// enforces: a program blocked there runs here. It is said once, by the write that brings it, under
/// the path of the file, whichever verb wrote it, and of a project's baseline, an app's overlay and
/// an app's profile alike. Under a mode that enforces no rule, it names the mode to write beside
/// them. Nothing is said of a rule the table keeps or covers, nor of one nothing enforced below.
#[test]
fn a_write_names_the_exec_deny_rules_it_leaves_behind() {
    const PROJECT: &str = "PROJECT/.sbx.toml: ";
    const PROFILE: &str = "CONFIG/apps/my.toml: ";
    const OVERLAY: &str = "PROJECT/.sbx.toml [app.my]: ";
    let below = "[proc]\nmode = \"enforce\"\ndeny = [\"curl\", \"ssh\"]\n";
    let app = "cmd = \"x\"\n";
    let posed = format!("{app}{below}");
    let (both, one) = ("`curl`, `ssh`. To keep them", "`curl`. To keep them");
    let beside = ", beside `mode = \"enforce\"`";
    let set_ask = ["config", "set", "proc.mode", "ask", "-l"];
    let keeps = "[proc]\nmode = \"ask\"\ndeny = [\"cur*\", \"ssh\"]\n";
    let dropped = "[proc]\nmode = \"ask\"\ndeny = [\"ssh\"]\n";
    type Case<'a> = (&'a str, &'a str, &'a str, &'a [&'a str], &'a str, &'a str);
    let cases: &[Case] = &[
        (below, "", "", &set_ask, PROJECT, both),
        (
            below,
            "",
            "",
            &["config", "set", "proc.mode", "off", "-l"],
            PROJECT,
            beside,
        ),
        (
            below,
            "",
            below,
            &["config", "unset", "proc.deny", "-l"],
            PROJECT,
            both,
        ),
        (
            below,
            "",
            below,
            &["config", "rm", "proc.deny", "curl", "-l"],
            PROJECT,
            one,
        ),
        (
            below,
            "",
            below,
            &["proc", "undeny", "curl", "-l"],
            PROJECT,
            one,
        ),
        (
            below,
            app,
            "",
            &["config", "set", "proc.mode", "ask", "-a", "my", "-g"],
            PROFILE,
            both,
        ),
        (
            below,
            &posed,
            "",
            &["proc", "undeny", "curl", "-a", "my", "-g"],
            PROFILE,
            one,
        ),
        (
            "",
            &posed,
            "",
            &["config", "set", "app.my.proc.mode", "ask", "-l"],
            OVERLAY,
            both,
        ),
        (
            below,
            app,
            "",
            &["config", "set", "app.my.proc.mode", "ask", "-l"],
            OVERLAY,
            both,
        ),
        (below, "", "", &["config", "edit", "-l"], PROJECT, both),
        // Left behind before the write, kept, covered, or below nothing that enforces it.
        (
            below,
            "",
            dropped,
            &["config", "set", "proc.mode", "enforce", "-l"],
            PROJECT,
            "",
        ),
        (
            below,
            "",
            keeps,
            &["config", "set", "proc.mode", "enforce", "-l"],
            PROJECT,
            "",
        ),
        (
            below,
            "",
            below,
            &["config", "unset", "proc", "-l"],
            PROJECT,
            "",
        ),
        (
            "[proc]\nmode = \"observe\"\ndeny = [\"curl\"]\n",
            "",
            "",
            &set_ask,
            PROJECT,
            "",
        ),
        (
            below,
            "",
            dropped,
            &["config", "set", "env.A", "1", "-l"],
            PROJECT,
            "",
        ),
    ];
    for (global, profile, project, write, label, said) in cases {
        let at = format!("{write:?} over {global:?}, {profile:?}, {project:?}");
        let fx = Project::new("proc");
        fx.write_global(global);
        if !profile.is_empty() {
            fx.write_profile("my", profile);
        }
        if !project.is_empty() {
            fx.write_project(project);
            fx.run_ok(&["trust", "--yes"]);
        }
        let config = fx.config_home.path().join("sbx");
        let label = label
            .replace("PROJECT", &fx.proj.path().display().to_string())
            .replace("CONFIG", &config.display().to_string());
        let out = fx
            .cmd(write)
            .env("VISUAL", "sh -c 'printf %s \"$FIX_BODY\" > \"$1\"' sh")
            .env("FIX_BODY", "[proc]\nmode = \"ask\"\n")
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{at}: {stderr}");
        let notes: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains("this `proc` posture replaces the one below it"))
            .collect();
        assert_eq!(notes.len(), usize::from(!said.is_empty()), "{at}: {stderr}");
        for note in notes {
            assert!(
                note.starts_with(&format!("sbx: note: {label}")) && note.contains(said),
                "{at}: {stderr}"
            );
            assert_eq!(note.contains(beside), *said == beside, "{at}: {stderr}");
        }
    }
}

/// The `--local` trust gate covers the proc plane exactly as it covers egress: a pre-existing,
/// never-trusted project config must not be blessed by an appended rule -- the user reviews and
/// trusts it first. The gate is one shared admission, so this also pins that `sbx proc deny` really
/// goes through it.
#[test]
fn proc_deny_refuses_an_untrusted_existing_project() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    std::fs::write(
        proj.path().join(".sbx.toml"),
        "[proc]\nmode = \"enforce\"\ndeny = [\"ssh\"]\n",
    )
    .unwrap();
    let out = sbx_config_write(
        &["proc", "deny", "curl"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not trusted") && err.contains("sbx trust"),
        "an untrusted existing config must be refused, pointing at `sbx trust`:\n{err}"
    );
    let body = std::fs::read_to_string(proj.path().join(".sbx.toml")).unwrap();
    assert!(
        !body.contains("curl"),
        "a refused write must not touch the file:\n{body}"
    );
}

/// A `[proc]` rule is taken back out with the vocabulary it was written in. Verified by reading the
/// file, not by `sbx proc rules` — that lists the live `--session` overlay and never the config
/// layer these verbs edit, so it could not see the change either way.
#[test]
fn proc_unallow_and_undeny_round_trip_through_config() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    // `ask` is the one posture that carries both lists: an `allow` is inert (and refused) under
    // `enforce`. Trusted up front, because a pre-existing untrusted config is refused by design.
    std::fs::write(
        proj.path().join(".sbx.toml"),
        "[proc]\nmode = \"ask\"\nallow = [\"git\", \"curl\"]\ndeny = [\"ssh\"]\n",
    )
    .unwrap();
    let trusted = sbx_config_write(
        &["trust", "--yes", ".sbx.toml"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    assert!(
        trusted.status.success(),
        "the fixture must start trusted: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    for (verb, rule) in [("unallow", "git"), ("undeny", "ssh"), ("unallow", "curl")] {
        let out = sbx_config_write(
            &["proc", verb, rule],
            proj.path(),
            state.path(),
            config.path(),
            data.path(),
        );
        assert!(
            out.status.success(),
            "`proc {verb} {rule}` failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("removed") && stdout.contains("re-trusted"),
            "`proc {verb}` must report the removal and the re-trust:\n{stdout}"
        );
        // Idempotent: a rule that is not there is a reported no-op, and the missing re-trust line is
        // the visible half of "nothing was written".
        let again = sbx_config_write(
            &["proc", verb, rule],
            proj.path(),
            state.path(),
            config.path(),
            data.path(),
        );
        let stdout = String::from_utf8_lossy(&again.stdout);
        assert!(
            stdout.contains("no change") && !stdout.contains("re-trusted"),
            "a redundant `proc {verb}` must change nothing:\n{stdout}"
        );
    }

    // Both lists emptied: their keys are dropped rather than left as `allow = []`, and the posture
    // survives every rule it governed. Emptying the deny list under an enforcing posture would leave
    // enforcement on and blocking nothing, which is exactly why the mode is not touched here.
    let body = std::fs::read_to_string(proj.path().join(".sbx.toml")).unwrap();
    // Matched as `<key> =`, not as a bare word: `deny` alone would also match a `mode = "deny"`
    // posture, so the assertion would pass for a reason that has nothing to do with the key.
    assert!(
        !body.contains("allow =") && !body.contains("deny =") && !body.contains("git"),
        "an emptied rule list must leave no residue behind:\n{body}"
    );
    assert!(
        body.contains("mode = \"ask\""),
        "the posture survives the removal of every rule it governed:\n{body}"
    );
}

/// The removal path goes through the same admission as every other rule write: an existing project
/// config nobody has trusted is refused, and nothing is written.
#[test]
fn proc_unallow_refuses_an_untrusted_existing_project() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    std::fs::write(
        proj.path().join(".sbx.toml"),
        "[proc]\nmode = \"ask\"\nallow = [\"git\"]\n",
    )
    .unwrap();
    let out = sbx_config_write(
        &["proc", "unallow", "git"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not trusted") && err.contains("sbx trust"),
        "an untrusted existing config must be refused, pointing at `sbx trust`:\n{err}"
    );
    let body = std::fs::read_to_string(proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("git"),
        "a refused removal must leave the rule in place:\n{body}"
    );
}

/// `--session` takes a rule back from the running sessions: with none in scope it fails, and what
/// only fits a config file is refused with it.
#[test]
fn a_proc_removal_with_session_reaches_the_running_sessions() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    for verb in ["unallow", "undeny"] {
        for (args, code, says) in [
            (
                &["curl", "--session"][..],
                1,
                "no reachable session with `[proc]` enforcement for this project",
            ),
            (&["curl", "--session", "--global"], 2, "--global"),
            (&["curl", "--all"], 2, "--session"),
        ] {
            let args = [&["proc", verb], args].concat();
            let out =
                sbx_config_write(&args, proj.path(), state.path(), config.path(), data.path());
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
            assert!(err.contains(says), "{args:?}: {err}");
        }
    }
}

#[test]
fn proc_allow_with_no_posture_is_refused_and_writes_nothing() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    let out = sbx_config_write(
        &["proc", "allow", "git"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("ask"), "should point at mode=ask: {err}");
    assert!(
        !proj.path().join(".sbx.toml").exists(),
        "a refused allow must write no config"
    );
}

/// A rule written as a path is added with what that shape is worth less, in the direction of its
/// list, and for that rule alone: neither one the file held nor one it holds already is named.
#[test]
fn an_exec_rule_written_as_a_path_is_added_with_what_it_does_not_cover() {
    let fx = Project::new("proc");
    fx.write_global("[proc]\nmode = \"ask\"\ndeny = [\"/usr/bin/ssh\"]\n");
    let says = |args: &[&str]| {
        let out = fx.run_ok(&[&["proc"][..], args, &["-g"]].concat());
        let err = String::from_utf8(out.stderr).unwrap();
        let notes = err
            .lines()
            .filter(|line| line.contains("written as a path"));
        notes.map(str::to_string).collect::<Vec<_>>()
    };
    let named = says(&["deny", "/usr/bin/curl"]);
    assert_eq!(named.len(), 1, "{named:?}");
    let of_deny = "`proc.deny` has `/usr/bin/curl` written as a path, which matches that spelling";
    assert!(named[0].contains(of_deny), "{named:?}");
    let named = says(&["allow", "/usr/bin/git"]);
    assert_eq!(named.len(), 1, "{named:?}");
    let of_allow = "`proc.allow` has `/usr/bin/git` written as a path. Allowing a named path";
    assert!(named[0].contains(of_allow), "{named:?}");
    for silent in [
        ["deny", "/usr/bin/curl"],
        ["deny", "wget"],
        ["allow", "make"],
    ] {
        assert_eq!(says(&silent), Vec::<String>::new(), "{silent:?}");
    }
}

/// A rule refused for the mode it would stand under is refused with the command that sets one, in
/// the file the rule was for and under the key that file holds it by: run as it is written, it lets
/// the same rule through. An unapproved project is approved again between the two, as the refusal
/// says.
#[test]
fn a_refused_exec_rule_names_the_command_that_lets_it_through() {
    let profile = "cmd = \"true\"\n";
    for (list, scope, body, key) in [
        ("allow", &["-g"][..], "gpu = false\n", "proc ask -g"),
        ("allow", &["-g"], "proc = \"enforce\"\n", "proc ask -g"),
        (
            "allow",
            &["-g"],
            "[proc]\nmode = \"off\"\n",
            "proc.mode ask -g",
        ),
        (
            "allow",
            &["-g"],
            "proc = { deny = [\"ssh\"] }\n",
            "proc.mode ask -g",
        ),
        ("deny", &["-g"], "proc = \"observe\"\n", "proc enforce -g"),
        (
            "deny",
            &["-g"],
            "[proc]\ndeny = [\"ssh\"]\n",
            "proc.mode enforce -g",
        ),
        (
            "allow",
            &["-a", "my", "-g"],
            profile,
            "proc ask --app my -g",
        ),
        ("allow", &["-l"], "gpu = false\n", "proc ask"),
        (
            "deny",
            &["-l"],
            "[proc]\nmode = \"off\"\n",
            "proc.mode enforce",
        ),
        (
            "allow",
            &["-a", "my", "-l"],
            "[app.my]\ncmd = [\"x\"]\n",
            "app.my.proc ask",
        ),
    ] {
        let fx = Project::new("proc");
        let project = scope.contains(&"-l");
        match (project, scope.contains(&"-a")) {
            (true, _) => fx.write_project(body),
            (false, true) => fx.write_profile("my", body),
            (false, false) => fx.write_global(body),
        }
        let approve = || {
            if project {
                fx.run_ok(&["trust", "--yes"]);
            }
        };
        approve();
        let write = [&["proc", list, "curl"][..], scope].concat();
        let refused = fx.run(&write);
        let err = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{write:?} {body:?}: {err}");
        let command = format!("config set {key}");
        assert!(
            err.contains(&format!("`sbx {command}`")),
            "{write:?} {body:?}: {err}"
        );
        assert_eq!(err.contains("then `sbx trust"), project, "{write:?}: {err}");
        fx.run_ok(&command.split(' ').collect::<Vec<_>>());
        approve();
        fx.run_ok(&write);
    }
}

#[test]
fn proc_deny_session_with_a_config_scope_flag_is_refused() {
    // `--session` writes no file, so a file-scope flag does not apply — refuse rather than silently
    // ignore it (mirrors `sbx net`). No launch needed.
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    let out = sbx_config_write(
        &["proc", "deny", "curl", "--session", "--local"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("--session"),
        "should explain the flag clash: {err}"
    );
}

/// `--for` says how long a running session holds a rule: without `--session`, or as no time at all,
/// it is refused, and the rule is not written for good instead.
#[test]
fn proc_deny_for_a_time_needs_a_session_and_a_time() {
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    for (args, code, says) in [
        (&["proc", "deny", "curl", "--for", "1h"][..], 2, "--session"),
        (
            &["proc", "deny", "curl", "--session", "--for", "0"],
            2,
            "--for",
        ),
        (&["proc", "undeny", "curl", "--for", "1h"], 2, "--for"),
        (
            &["proc", "deny", "curl", "--session", "--for", "1h"],
            1,
            "no enforcing session in scope",
        ),
    ] {
        let out = sbx_config_write(args, proj.path(), state.path(), config.path(), data.path());
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        assert!(err.contains(says), "{args:?}: {err}");
        assert!(
            !proj.path().join(".sbx.toml").exists(),
            "{args:?} wrote the rule"
        );
    }
}

#[test]
fn proc_deny_session_with_no_live_session_is_reported() {
    // With no enforcing session in scope, a `--session` load has nothing to reach — exit 1 with a
    // pointer to launching one or writing config. Deterministic (empty data dir → empty registry).
    let (proj, state, config, data) = (
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
        TmpDir::new("p"),
    );
    let out = sbx_config_write(
        &["proc", "deny", "curl", "--session"],
        proj.path(),
        state.path(),
        config.path(),
        data.path(),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    assert!(
        err.contains("no enforcing session in scope"),
        "should report no session: {err}"
    );
}

#[test]
fn deny_session_loads_a_rule_into_a_running_enforcing_cage() {
    // `--session` end to end: a rule injected through the real binary reaches a *running* enforcing
    // cage's live overlay. A trusted `[proc] mode = "enforce"` detached cage stays alive; injecting
    // a `--session deny` must load into that one session, and the program it names then stops being
    // run there, until the rule is taken back. Skipped, not failed, where the host cannot sandbox.
    //
    // A second rule carries a character that reorders a line, which the exec-rule grammar admits:
    // the line reporting its load and the `proc rules` listing of the overlay both name it escaped.
    let (project, data) = (TmpDir::new("p"), TmpDir::new("p"));
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[proc]\nmode = \"enforce\"\n",
    )
    .unwrap();
    probe_or_skip!(
        "proc --session e2e",
        sandbox_probe(project.path(), data.path())
    );
    common::output_ok(&mut sbx_in(&project, &data, &["trust", "--yes"]));

    // A long-running detached enforce cage: it registers a session and binds its proc control
    // socket. Its `sleep` carries a fingerprint unique across the suites ([`common::procs`]), so
    // the sweep that backs the teardown below, for a panic before it, signals nothing but this
    // cage's. Two minutes outlast the injections and bound what a test binary killed outright,
    // which runs no sweep, leaves behind.
    let _sweep = common::procs::FingerprintCleanup(vec!["120.364"]);
    // Beside it, a loop runs `awk` each time it is asked to through a file of the project, and
    // writes what came of it in another: the status it ends with, or the shell's own for a program
    // it could not execute.
    let script = "n=0; while :; do if [ -e ask-$n ]; then awk 'BEGIN { exit 3 }' 2>/dev/null; \
                  echo $? > said-$n; n=$((n + 1)); fi; sleep 0.1; done & exec sleep 120.364";
    let launched = sbx_in(
        &project,
        &data,
        &["run", "--detach", "--", "sh", "-c", script],
    )
    .output()
    .expect("run sbx");
    assert!(
        launched.status.success(),
        "detach failed: {}",
        String::from_utf8_lossy(&launched.stderr)
    );

    // Inject a `--session deny`; poll briefly for the session to be reachable (the socket binds before
    // the detach returns, but allow for scheduling slack).
    let mut loaded = false;
    let mut last = String::new();
    for _ in 0..10 {
        let injected = sbx_isolated()
            .args(["proc", "deny", "curl", "--session"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", data.path())
            .output()
            .expect("inject");
        last = format!(
            "stdout={} stderr={}",
            String::from_utf8_lossy(&injected.stdout),
            String::from_utf8_lossy(&injected.stderr)
        );
        if injected.status.success()
            && String::from_utf8_lossy(&injected.stdout).contains("loaded deny rule `curl` into 1")
        {
            loaded = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let in_project = |args: &[&str]| {
        sbx_isolated()
            .args(args)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", data.path())
            .output()
            .expect("sbx proc")
    };
    let awk_ends = |n: u8| {
        let file = |name: &str| project.path().join(format!("{name}-{n}"));
        std::fs::write(file("ask"), "").unwrap();
        let mut said = String::new();
        common::procs::wait_until(Instant::now() + Duration::from_secs(30), || {
            said = std::fs::read_to_string(file("said")).unwrap_or_default();
            said.ends_with('\n')
        });
        said.trim().to_string()
    };
    let before = awk_ends(0);
    let awk_denied = in_project(&["proc", "deny", "awk", "--session"]);
    let under_it = awk_ends(1);
    let awk_back = in_project(&["proc", "undeny", "awk", "--session"]);
    let after = awk_ends(2);
    let reordering = in_project(&["proc", "deny", "cu\u{202e}rl", "--session"]);
    let listing = in_project(&["proc", "rules"]);
    let taken_back = in_project(&["proc", "undeny", "curl", "--session"]);
    let again = in_project(&["proc", "undeny", "curl", "--session"]);
    let left = in_project(&["proc", "rules"]);

    // Best-effort teardown before asserting, so a failure does not leave the cage running.
    let _ = sbx_isolated()
        .args(["session", "stop", "--all"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", data.path())
        .output();

    assert!(
        loaded,
        "the --session deny did not load into the live cage: {last}"
    );
    for (out, expected) in [
        (&awk_denied, "loaded deny rule `awk` into 1"),
        (&awk_back, "took deny rule `awk` back from 1"),
        (&reordering, "loaded deny rule `cu\\u{202e}rl` into 1"),
        (&listing, "deny  cu\\u{202e}rl"),
        (&taken_back, "took deny rule `curl` back from 1"),
        (&again, "deny rule `curl` was not held by"),
        (&left, "deny  cu\\u{202e}rl"),
    ] {
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains(expected) && !stdout.contains('\u{202e}'),
            "stdout={stdout} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let left = String::from_utf8_lossy(&left.stdout);
    assert!(
        !left.contains("deny  curl"),
        "the rule taken back is listed no more: {left}"
    );
    assert_eq!(
        [&*before, &*under_it, &*after],
        ["3", "126", "3"],
        "`awk` runs, is refused under the rule, and runs again once it is taken back"
    );
}

// ---------------------------------------------------------------------------
// `sbx test proc` — the exec-policy tester. Host-side: no cage, no nix.
// ---------------------------------------------------------------------------

#[test]
fn test_proc_reports_the_verdict_the_policy_would_reach() {
    let p = Project::new("tproc");
    p.write_project("[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n");
    // The project config must be trusted for its security fields to apply, exactly as a launch
    // requires — otherwise this would test the empty baseline and pass for the wrong reason.
    assert!(
        p.run(&["trust", "--yes"]).status.success(),
        "trust the fixture"
    );

    let verdict = |program: &str| -> String {
        let out = p.run(&["test", "proc", program]);
        assert!(
            out.status.success(),
            "test proc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let denied = verdict("curl");
    assert!(denied.contains("DENIED"), "{denied}");
    assert!(denied.contains("enforce"), "the mode is named: {denied}");

    // The other direction, so a tester that printed DENIED for everything would fail here. Under
    // `enforce` anything unmatched runs.
    let allowed = verdict("git");
    assert!(allowed.contains("ALLOWED"), "{allowed}");
}

/// `--json` prints one document and no line beside it, warnings on the verdict included: they are
/// fields of it. It is given under a mode that decides nothing as well.
#[test]
fn test_proc_json_prints_the_verdict_and_nothing_beside_it() {
    use serde_json::json;
    let p = Project::new("tproc");
    p.write_global("[proc]\nmode = \"enforce\"\ndeny = [\"curl\", \"/usr/bin/git\"]\n");
    p.write_profile("quiet", "cmd = [\"sh\"]\n[proc]\nmode = \"observe\"\n");
    for (args, want) in [
        (
            &["curl", "--caller", "/bin/sh"][..],
            json!({
                "app": null, "mode": "enforce", "program": "curl", "caller": ["/bin/sh"],
                "verdict": "denied", "caller_needed": false, "path_needed": [],
            }),
        ),
        (
            &["git"],
            json!({
                "app": null, "mode": "enforce", "program": "git", "caller": [],
                "verdict": "allowed", "caller_needed": false, "path_needed": ["/usr/bin/git"],
            }),
        ),
        (
            &["curl", "--app", "quiet"],
            json!({
                "app": "quiet", "mode": "observe", "program": "curl", "caller": [],
                "verdict": "allowed", "caller_needed": false, "path_needed": [],
            }),
        ),
    ] {
        let mut line = vec!["test", "proc", "--json"];
        line.extend_from_slice(args);
        let out = p.run_ok(&line);
        assert_eq!(common::json_of(&out), want, "{args:?}: {out:?}");
    }
}

/// A rule written as a path is not compared with a name typed alone, so the verdict on the name
/// says which one was left out, and the verdict on the path has nothing to add.
#[test]
fn test_proc_names_the_path_rule_a_bare_name_was_not_compared_with() {
    let p = Project::new("tproc");
    p.write_project("[proc]\nmode = \"enforce\"\ndeny = [\"/usr/bin/curl\"]\n");
    assert!(p.run(&["trust", "--yes"]).status.success());
    for (program, verdict, told) in [
        ("curl", "ALLOWED", true),
        ("/usr/bin/curl", "DENIED", false),
        ("git", "ALLOWED", false),
    ] {
        let out = p.run(&["test", "proc", program]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(verdict), "{program}: {said}");
        let warned = String::from_utf8_lossy(&out.stderr);
        let names = warned.contains("could decide `curl`: `/usr/bin/curl` — give the full");
        assert_eq!(names, told, "{program}: {warned}");
    }
}

#[test]
fn test_proc_reflects_the_trust_gate_like_a_launch_would() {
    // An untrusted project's `[proc]` is dropped at load, so the tester must report the baseline
    // rather than the policy the file asks for. A tester that read the file directly would say
    // DENIED where the launch would say allowed, which is the failure mode that matters: it would
    // let someone believe a program is blocked when it is not.
    let p = Project::new("tproc");
    p.write_project("[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n");

    let out = p.run(&["test", "proc", "curl"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("off"),
        "an untrusted policy is dropped, so the baseline is off: {stdout}"
    );
    assert!(!stdout.contains("DENIED"), "{stdout}");
}

#[test]
fn test_proc_refuses_a_line_it_cannot_answer() {
    let p = Project::new("tproc");
    // No program: usage, exit 2 — never a verdict about nothing.
    let out = p.run(&["test", "proc"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("required"));

    // An unknown kind still names itself rather than falling through to a verdict.
    let out = p.run(&["test", "bogus", "curl"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown kind"));
}

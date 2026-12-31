use super::*;
use crate::store::Origin;
use crate::testutil::TmpDir;
use std::path::PathBuf;

/// Which argv shapes take an `$0` filler before the caller's `-- <args>` are appended, and
/// which must be left exactly as the profile wrote them.
///
/// Every case is a literal argv, never one assembled by the code under test: the whole point
/// is to pin the shape from the outside, so a detector that drifts has nothing to agree with.
#[test]
fn only_a_trailing_shell_script_takes_an_argv0_filler() {
    let argv = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };

    // The shape that eats an argument: the script is the last element, so whatever follows
    // becomes the shell's `$0`.
    assert!(ends_with_shell_payload(&argv(&["bash", "-c", "exec foo"])));
    // The shell's other options do not hide the script, whether they share a cluster with `-c` or
    // stand on either side of it.
    assert!(ends_with_shell_payload(&argv(&["bash", "-lc", "exec foo"])));
    assert!(ends_with_shell_payload(&argv(&["sh", "-euc", "exec foo"])));
    // The shell is matched on its file name, so an absolute path counts.
    assert!(ends_with_shell_payload(&argv(&[
        "/bin/dash",
        "-c",
        "exec foo"
    ])));
    assert!(ends_with_shell_payload(&argv(&["zsh", "-c", "exec foo"])));
    for shape in [
        &["bash", "-ci", "exec foo"][..],
        &["bash", "-l", "-c", "exec foo"],
        &["bash", "-c", "-e", "exec foo"],
        &["bash", "-euo", "pipefail", "-c", "exec foo"],
        &["env", "-i", "bash", "-l", "-c", "exec foo"],
    ] {
        assert!(ends_with_shell_payload(&argv(shape)), "{shape:?}");
    }
    // A leading wrapper does not hide the shape either.
    assert!(ends_with_shell_payload(&argv(&[
        "env", "-i", "bash", "-c", "exec foo"
    ])));

    // Already carries its own `$0`: the profile said which name its script reports, and the
    // append lands on `$1` unaided. Touching this would rename the script.
    assert!(!ends_with_shell_payload(&argv(&[
        "bash", "-c", "exec foo", "foo"
    ])));
    // A plain argv: the appended arguments are the program's own, with nothing to shift.
    assert!(!ends_with_shell_payload(&argv(&["foo", "--flag", "value"])));
    // Not a shell whose `-c` binds `$0` this way.
    assert!(!ends_with_shell_payload(&argv(&[
        "python3", "-c", "print(1)"
    ])));
    // Without a `-c` the element after the options is a file to run.
    assert!(!ends_with_shell_payload(&argv(&["bash", "-i", "exec foo"])));
    // Too short to carry the shape at all — must not panic on the slice.
    assert!(!ends_with_shell_payload(&argv(&["bash", "-c"])));
    assert!(!ends_with_shell_payload(&argv(&["foo"])));
    assert!(!ends_with_shell_payload(&argv(&[])));
}

/// The contract goes after the declared command and ahead of the caller's arguments, so a caller's
/// subcommand still reaches the program as one; a shell script takes no contract, and its `$0`
/// filler is decided by the caller's arguments alone, as before the contract existed.
#[test]
fn an_app_argv_carries_its_contract_between_cmd_and_the_callers_arguments() {
    let os = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
    let cmd = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
    let path = "/opt/sbx/contract-summary.md";
    let file = crate::config::AppContract {
        arg: "--prompt-file".into(),
        toml_key: None,
    };

    assert_eq!(
        app_argv("demo", &cmd(&["agent"]), None, os(&["-c"])),
        (os(&["agent", "-c"]), None)
    );
    assert_eq!(
        app_argv("demo", &cmd(&["agent"]), Some(&file), Vec::new()),
        (os(&["agent", "--prompt-file", path]), None)
    );
    assert_eq!(
        app_argv(
            "demo",
            &cmd(&["agent", "--fast"]),
            Some(&file),
            os(&["mcp", "list"])
        ),
        (
            os(&["agent", "--fast", "--prompt-file", path, "mcp", "list"]),
            None
        )
    );

    let script = cmd(&["bash", "-c", "exec agent \"$@\""]);
    assert_eq!(
        app_argv("demo", &script, Some(&file), Vec::new()),
        (os(&["bash", "-c", "exec agent \"$@\""]), None)
    );
    assert_eq!(
        app_argv("demo", &script, Some(&file), os(&["-c"])),
        (os(&["bash", "-c", "exec agent \"$@\"", "demo", "-c"]), None)
    );
}

/// The caller's first argument reaches the script as `$1` and the app's name as `$0`, whatever options
/// the shell is given: read off the shells themselves, each run on the argv the launch composes.
#[test]
fn a_script_is_handed_the_callers_arguments_whatever_its_shells_options() {
    let of_any: &[&[&str]] = &[
        &["-c"],
        &["-lc"],
        &["-ce"],
        &["-ci"],
        &["-l", "-c"],
        &["-e", "-c"],
        &["+e", "-c"],
        &["-o", "errexit", "-c"],
        &["-euo", "errexit", "-c"],
        &["-c", "-e"],
        &["-c", "-o", "errexit"],
        &["-c", "--"],
        &["-c", "-"],
    ];
    let of_bash: &[&[&str]] = &[
        &["--login", "-c"],
        &["--norc", "-c"],
        &["--rcfile", "/dev/null", "-c"],
        &["-O", "extglob", "-c"],
        &["+O", "extglob", "-c"],
    ];
    let of_zsh: &[&[&str]] = &[&["--emulate", "ksh", "-c"]];
    let dir = TmpDir::new();
    let read = dir.path().join("read");
    let mut ran = Vec::new();
    for (shell, options) in [
        ("sh", of_any),
        ("bash", of_any),
        ("bash", of_bash),
        ("dash", of_any),
        ("zsh", of_any),
        ("zsh", of_zsh),
    ] {
        let Some(program) = crate::pathfind::find_on_path(shell) else {
            continue;
        };
        ran.push(shell);
        for given in options {
            let mut cmd = vec![program.to_str().expect("a UTF-8 path").to_string()];
            cmd.extend(given.iter().map(|option| (*option).to_string()));
            cmd.push("printf '%s\\n' \"$0\" \"$@\" > \"$SBX_TEST_READ\"".to_string());
            let extra = vec![OsString::from("one"), OsString::from("two")];
            let (argv, _) = app_argv("demo", &cmd, None, extra);
            let _ = std::fs::remove_file(&read);
            let mut command = crate::testutil::in_own_home(&argv, dir.path());
            command
                .env("SBX_TEST_READ", &read)
                .stdin(std::process::Stdio::null());
            // An interactive shell takes the terminal it finds for itself.
            super::detach::away_from_the_terminal(&mut command);
            let out = command.output().expect("run the shell");
            assert_eq!(
                std::fs::read_to_string(&read).unwrap_or_default(),
                "demo\none\ntwo\n",
                "{cmd:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    assert!(
        ran.contains(&"sh") && ran.contains(&"bash"),
        "a host without `sh` or `bash` shows nothing: {ran:?}"
    );
}

/// `ash`, busybox's shell, binds the element after its `-c` script to `$0` as `bash` does, so its
/// script takes the `$0` filler and no contract, named alone or through the busybox binary.
#[test]
fn an_ash_script_takes_the_argv0_filler_and_no_contract() {
    let os = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
    let cmd = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
    let file = crate::config::AppContract {
        arg: "--prompt-file".into(),
        toml_key: None,
    };

    assert_eq!(
        app_argv(
            "demo",
            &cmd(&["ash", "-c", "exec agent \"$@\""]),
            Some(&file),
            os(&["one", "two"])
        ),
        (
            os(&["ash", "-c", "exec agent \"$@\"", "demo", "one", "two"]),
            None
        )
    );
    assert_eq!(
        app_argv(
            "demo",
            &cmd(&["busybox", "ash", "-c", "exec agent \"$@\""]),
            Some(&file),
            os(&["one", "two"])
        ),
        (
            os(&[
                "busybox",
                "ash",
                "-c",
                "exec agent \"$@\"",
                "demo",
                "one",
                "two"
            ]),
            None
        )
    );
}

/// A contract that takes the summary's text leaves the argv without it and returns where it goes —
/// after `cmd`, ahead of the caller's arguments — and a shell script takes it no more than the path.
#[test]
fn an_app_argv_defers_a_text_contract_to_the_position_after_cmd() {
    let os = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
    let cmd = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
    let text = crate::config::AppContract {
        arg: "-c".into(),
        toml_key: Some("developer_instructions".into()),
    };

    let (argv, pending) = app_argv(
        "demo",
        &cmd(&["codex", "--sandbox", "danger-full-access"]),
        Some(&text),
        os(&["exec", "hi"]),
    );
    assert_eq!(
        argv,
        os(&["codex", "--sandbox", "danger-full-access", "exec", "hi"])
    );
    assert_eq!(
        pending,
        Some(TextDelivery {
            at: 3,
            arg: "-c".into(),
            key: "developer_instructions".into(),
        })
    );

    let script = cmd(&["bash", "-c", "exec codex \"$@\""]);
    assert_eq!(app_argv("demo", &script, Some(&text), Vec::new()).1, None);
}

const REV: &str = "9ae611a455b90cf061d8f332b977e387bda8e1ca";

/// The configuration of a launch whose `[proc]` mode is `mode` and whose `[fs] scan` holds `scan`.
fn launched_under(mode: crate::proc_policy::ProcMode, scan: &[&str]) -> crate::config::Resolved {
    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.proc.mode = mode;
    cfg.fs.scan = scan.iter().map(|shape| shape.to_string()).collect();
    cfg
}

/// `--observe` is accepted on every launch, but its inline feed is emitted on one path only.
///
/// Every launch that takes the feed away has to say so, because a flag that prints nothing and
/// streams nothing is indistinguishable from one that worked.
///
/// The enforcing case is the one this was written for: it is not one mode but three, and a check
/// that named `enforce` alone would leave `ask` and `confine` silently featureless. The pairing
/// with [`observation_flags`] is asserted rather than assumed — the warning has to fire exactly
/// when the poller that feeds the stream is off, or the two drift apart.
#[test]
fn a_launch_that_cannot_show_the_observe_feed_says_so() {
    use crate::proc_policy::ProcMode;

    let with = |mode| launched_under(mode, &[]);

    // The path the feed rides: asked for, no terminal to fight, a mode that leaves the poller on.
    for mode in [ProcMode::Off, ProcMode::Observe] {
        let policy = with(mode);
        assert_eq!(
            observe_feed_absent_reason(true, false, false, &policy),
            None,
            "{mode:?}: the feed is emitted here, so there is nothing to warn about"
        );
        assert!(
            observation_flags(&policy, true).0,
            "{mode:?}: and the poller that feeds it is on"
        );
    }

    // Every enforcing mode, not just the obvious one.
    for mode in [ProcMode::Enforce, ProcMode::Ask, ProcMode::Confine] {
        let policy = with(mode);
        let reason = observe_feed_absent_reason(true, false, false, &policy)
            .unwrap_or_else(|| panic!("{mode:?}: no feed and no warning is the silent case"));
        assert!(
            reason.contains("seccomp lens"),
            "{mode:?}: the reason names where the events are instead: {reason}"
        );
        assert!(
            !observation_flags(&policy, true).0,
            "{mode:?}: the warning fires exactly when the poller is off"
        );
    }

    // An `[fs] scan` takes the poller away under every mode, the ones that leave it on by
    // themselves included, and is named where the mode is not the reason.
    for mode in [ProcMode::Off, ProcMode::Observe] {
        let cfg = launched_under(mode, &["ghp_[a-z]+"]);
        let reason = observe_feed_absent_reason(true, false, false, &cfg)
            .unwrap_or_else(|| panic!("{mode:?}: no feed and no warning is the silent case"));
        assert!(
            reason.contains("an `[fs] scan`") && !reason.contains("[proc]"),
            "{mode:?}: {reason}"
        );
        assert_eq!(
            (
                observation_flags(&cfg, true),
                observation_flags(&cfg, false)
            ),
            ((false, true), (false, false)),
            "{mode:?}: the supervisor holds the proc socket, so no poller takes it"
        );
    }

    // A terminal takes the inline feed away too, and keeps its own reason.
    let interactive = observe_feed_absent_reason(true, true, false, &with(ProcMode::Observe))
        .expect("an interactive terminal has no inline feed either");
    assert!(interactive.contains("interactive terminal"));

    // Enforcement is named first: it is the reason that holds whether or not there is a
    // terminal, and the one a reader would otherwise not guess.
    assert_eq!(
        observe_feed_absent_reason(true, true, false, &with(ProcMode::Enforce)),
        observe_feed_absent_reason(true, false, false, &with(ProcMode::Enforce))
    );

    // And nothing is said to a launch that never asked.
    for mode in [ProcMode::Off, ProcMode::Observe, ProcMode::Enforce] {
        assert_eq!(
            observe_feed_absent_reason(false, true, false, &with(mode)),
            None
        );
    }
}

#[test]
fn a_learning_run_says_it_starts_no_feed_whatever_the_posture() {
    use crate::proc_policy::ProcMode;

    let with = |mode| launched_under(mode, &[]);

    // A learning launch supervises the cage itself and starts neither lens, so `--observe` on one
    // would otherwise be accepted, print nothing and stream nothing — the exact failure
    // `observe_feed_absent_reason` exists to keep from happening. The reason holds under every
    // posture, including the ones that would otherwise have had a feed.
    for mode in [ProcMode::Off, ProcMode::Observe, ProcMode::Enforce] {
        let reason = observe_feed_absent_reason(true, false, true, &with(mode))
            .expect("a learning run has no feed to show");
        assert!(
            reason.contains("learn"),
            "the reason must name the learning run: {reason}"
        );
    }
    // And it is still `--observe` that gates it: no flag, no warning.
    assert_eq!(
        observe_feed_absent_reason(false, false, true, &with(ProcMode::Off)),
        None
    );
}

/// Observation and the `exec`-replace shortcut cannot coexist: the observer's control socket,
/// its ring and its poll thread hang off *this* process, and an `exec` replaces the process
/// that owns them.
///
/// Both guardless launch paths used to decide the shortcut from the `--observe` flag rather
/// than from the resolved policy, so a project whose config declares `[proc] mode = "observe"`
/// lost observation in two different ways with no error on either: the detached daemon started
/// the observer and then exec'd straight over it, and the foreground non-tty path never started
/// one at all. Both now ask [`may_exec_replace`], which reads the same
/// [`observation_flags`] pair that decides whether to start the observer.
///
/// What is pinned here is the predicate's own answer. That the two launch paths ask it — the
/// half that was actually written wrong — is guarded by
/// `the_guardless_launch_paths_ask_the_predicate_and_not_the_observe_flag`, because a call site
/// can go back to reading the flag while every assertion below still holds.
#[test]
fn config_declared_observation_blocks_the_exec_replace_shortcut() {
    use crate::proc_policy::ProcMode;

    let with = |mode| launched_under(mode, &[]);

    // The regression: no flag, but the policy alone turns the poll exec lens on.
    let declared = with(ProcMode::Observe);
    assert!(
        observation_flags(&declared, false).0,
        "a config-declared observe mode runs the poll lens without `--observe`"
    );
    assert!(
        !may_exec_replace(&declared, false, false),
        "so a guardless launch must fork+wait — an exec would replace the observer's own parent"
    );

    // The flag alone, on a policy that declares nothing, blocks it too (the fs lens follows
    // the flag).
    assert!(!may_exec_replace(&with(ProcMode::Off), true, false));
    // Including under enforcement, where the poller is off but the inotify lens still runs.
    assert!(!may_exec_replace(&with(ProcMode::Enforce), true, false));

    // And the shortcut is still granted where it belongs, or this guard would be satisfiable
    // by refusing every launch: with nothing observed there is nothing to outlive the cage.
    assert!(may_exec_replace(&with(ProcMode::Off), false, false));
    // An unasked enforcing launch keeps it here as well — its seccomp supervisor arrives as a
    // `LaunchGuard`, and it is the guard, not this predicate, that forces supervision.
    assert!(may_exec_replace(&with(ProcMode::Enforce), false, false));

    // A git watch reads the project once the cage has exited, so it needs this process alive then
    // just as an observer does: with one, a launch observing nothing still supervises.
    assert!(
        !may_exec_replace(&with(ProcMode::Off), false, true),
        "a launch that looks at the project's git after the cage, or after its masks beside it, \
         must outlive it"
    );
}

/// Every path that runs a cage with the project in it looks at the project's git once the cage has
/// exited, and after letting go of what served the cage: a path that does not leaves a repository
/// the cage planted for the user's own git to find. Each needs a whole `Prepared` and a real cage,
/// so it is read in the source, as the test below reads the choice to replace sbx with the cage.
#[test]
fn every_path_that_runs_a_cage_reports_what_appeared_in_the_projects_git() {
    let (launch, cage) = (include_str!("mod.rs"), include_str!("cage.rs"));
    for (name, production, runs) in [
        ("launch_foreground", launch, "run_supervised("),
        ("launch_foreground_learning", launch, "supervise("),
        ("launch_pty_supervised", launch, "supervise("),
        ("detached_child", include_str!("detach.rs"), "run_status("),
        ("run_rolled", cage, "run_captured("),
    ] {
        let body = crate::testutil::function_body(production, &format!("fn {name}("))
            .unwrap_or_else(|| panic!("`{name}` runs a cage"));
        let at = |what: &str| {
            body.find(what)
                .unwrap_or_else(|| panic!("`{name}` no longer has `{what}`"))
        };
        let (taken, ran) = (at("start_git_watch("), at(runs));
        let put_away = body.rfind("guard, beside, git_watch)").filter(|&end| {
            body[..end].ends_with("put_away(") || body[..end].ends_with("put_away(maybe_")
        });
        assert!(
            taken < ran && put_away.is_some_and(|put_away| ran < put_away),
            "`{name}` takes the watch before the cage runs and puts the session away after"
        );
        // And the masks of `[fs]` and the memory are looked after on every one of them, from before
        // the cage runs: a path that does not leaves a file the host replaced open for the rest of
        // its session, and a cage that ran out of memory to end without a word.
        assert!(
            at("Beside::start(") < ran && body[ran..].contains("&mut beside"),
            "`{name}` starts what looks after the cage and hands it the cage"
        );
    }
    // What served the cage goes first, then each thing found is said, and what waits for a desktop
    // is handed back for last: a session whose end is cut short there has said the rest.
    let body = crate::testutil::function_body(launch, "fn put_away(").expect("it is there");
    let steps = [
        "notify_sink.take()",
        "drop(guard);",
        "beside.report();",
        "report_git_watch(git_watch.as_ref());",
        "\n    last\n",
    ];
    let at = steps.map(|step| body.find(step).unwrap_or_else(|| panic!("no `{step}`")));
    assert!(at.is_sorted(), "{body}");
    // A run that learns keeps it until its caller has written what was learned.
    let learns = crate::testutil::function_body(launch, "fn launch_foreground_learning(");
    let app = crate::testutil::function_body(launch, "pub(crate) fn app(");
    assert!(learns.is_some_and(|body| body.contains("run.last = Some(put_away(")));
    assert!(app.is_some_and(|body| body.contains("_last: run.last,")));
}

/// The predicate is half the fix; the other half is that the two guardless launch paths
/// actually ask it. Both used to decide the `exec`-replace shortcut from the `--observe` flag
/// alone — `None if !observe` — and that is the shape the defect takes if it returns:
/// [`may_exec_replace`] can keep every semantic the test above pins while a call site goes on
/// reading the raw flag, losing a config-declared `[proc] mode = "observe"` exactly as before
/// (the detached daemon starts the observer and execs over it, the foreground path starts none).
///
/// Neither `launch_foreground` nor `detached_child` is reachable from a unit test — both take a
/// whole `Prepared`, build a real cage, and end in `exec` or `process::exit` — and nothing else
/// in the crate calls them, so the decision at those two sites is guarded here on the source, the
/// way `the_wraps_nest_around_the_composed_startup_and_not_the_bare_command` guards `build`'s own
/// ordering from beside it in `build.rs`, because the alternative is no check at all.
///
/// The two sites now sit in different files — the foreground path here, the daemon in `detach.rs` —
/// so each is read from the file it lives in.
#[test]
fn the_guardless_launch_paths_ask_the_predicate_and_not_the_observe_flag() {
    // Each file is production code whole: its tests live in a sibling module and quote these very
    // fragments, so there is nothing to cut them off from.
    for (name, production) in [
        ("launch_foreground", include_str!("mod.rs")),
        ("detached_child", include_str!("detach.rs")),
    ] {
        // The whole function, to the brace that closes its own: a `}` at the start of a line in
        // one of its strings does not end it before an arm that follows.
        let body = crate::testutil::function_body(production, &format!("fn {name}("))
            .unwrap_or_else(|| panic!("`{name}` is where a guardless launch decides to exec"));

        // The pair that decides whether an observer is started at all.
        assert!(
            body.contains("observation_flags(&prep.cfg, observe)"),
            "`{name}` no longer reads the resolved policy to decide observation"
        );
        // And the git watch the supervised arm exists to report: supervising for it and then
        // saying nothing would read as a session in which nothing appeared.
        assert!(
            body.contains("put_away(maybe_guard, beside, git_watch)"),
            "`{name}` no longer reports what the git watch found once the cage has exited"
        );

        let arms: Vec<&str> = body
            .match_indices("None if ")
            .map(|(at, kw)| {
                let cond = &body[at + kw.len()..];
                &cond[..cond.find(" =>").unwrap_or(cond.len())]
            })
            .collect();
        assert_eq!(
            arms.len(),
            1,
            "`{name}` has {} guardless arms: a second one can reinstate the flag-only \
             decision for whichever matches first ({arms:?})",
            arms.len()
        );
        // Without its blanks and the comma a call on several lines ends with: how it is laid out
        // says nothing of what it asks.
        let decision: String = arms[0].split_whitespace().collect();
        assert_eq!(
            decision.replace(",)", ")"),
            "may_exec_replace(&prep.cfg,observe,git_watch.is_some()||beside.needs_this_process())",
            "`{name}` decides the exec-replace shortcut with `{}` instead of asking \
             `may_exec_replace`, so a config-declared `[proc] mode = \"observe\"` — which sets \
             no flag — takes the shortcut again and its observation is lost with no error",
            arms[0]
        );
    }
}

/// A diagnostic sbx prints itself carries no interpolation: it goes through
/// [`crate::diag::error`], which styles the identifiers in it.
///
/// `diag::error` is `errln!` plus [`crate::style::paint_spans`] over the backticked spans of the
/// escaped message, and it adds no prefix, so routing a line through it changes sbx's own bytes
/// only where a backtick already stood. That is what makes this rule cheap to hold: no message is
/// reworded to satisfy it.
///
/// **The rule this replaced could not be checked.** It read the format string and refused a
/// literal backtick, on the reasoning that a message with no identifier renders the same either
/// way. Thirty-six sites were left raw on that basis. The reasoning was wrong about one thing, and
/// it is the thing that matters: an identifier does not have to be in the format string. The egress
/// proxy's failure prints `{e}`, and the credential chain puts a resolver plugin's name in
/// backticks inside that error, so the terminal received an unstyled identifier from a call this
/// guard had passed. No reading of the source can settle what a value will render.
///
/// So the rule is now a shape rather than a prediction: **a raw `errln!` whose format string
/// begins with `sbx` may not interpolate.** A line that interpolates nothing renders identically
/// through either path and stays as it is; a line that interpolates goes through `diag::error`,
/// where whatever it turns out to carry is styled. That is decidable by reading, which the previous
/// rule was not.
///
/// The window runs to the parenthesis that closes the call rather than one line, since a format
/// string may be spelled below the macro name and an interpolation many lines below it. A call is
/// found wherever it stands on its line — a match arm, the tail of a closure — but not in a comment.
///
/// Two residuals, named rather than implied. This reads **six files by name**, so the same shape in
/// another module is not covered; the producers that embed backticks (`resolver`, `egress`,
/// `broker`) have callers outside `launch/`. And a line assembled by a helper and printed as
/// `errln!("{}", render_…(…, &pal))` does not begin with `sbx`, so it is not examined: those
/// helpers take a palette and style themselves, which is the arrangement this rule exists to
/// produce rather than one it needs to police.
#[test]
fn no_raw_diagnostic_names_an_identifier_it_cannot_style() {
    for (name, source) in [
        ("launch/build.rs", include_str!("build.rs")),
        ("launch/cage.rs", include_str!("cage.rs")),
        ("launch/mod.rs", include_str!("mod.rs")),
        ("launch/reclaim.rs", include_str!("reclaim.rs")),
        ("launch/session.rs", include_str!("session.rs")),
        ("launch/detach.rs", include_str!("detach.rs")),
    ] {
        let production = crate::testutil::production_half(source);
        for (at, _) in production.match_indices("errln!(") {
            let line_start = production[..at].rfind('\n').map_or(0, |n| n + 1);
            let named = production[..at]
                .bytes()
                .last()
                .is_some_and(|b| b == b'_' || b.is_ascii_alphanumeric());
            if named || production[line_start..at].contains("//") {
                continue;
            }
            let line = production[..at].matches('\n').count() + 1;
            let open = at + "errln!".len();
            let close = crate::testutil::closing_delimiter(production.as_bytes(), open)
                .unwrap_or_else(|| panic!("{name}:{line}: an `errln!` call never closes"));
            let call = &production[at..=close];
            assert!(
                !(call.contains("\"sbx") && call.contains('{')),
                "{name}:{line} interpolates into a raw `errln!`, so whatever the value turns out \
                 to name reaches the terminal unstyled; use `diag::error` — {}",
                production[line_start..]
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim()
            );
        }
    }
}

#[test]
fn no_pin_targets_the_global_lock_ignoring_any_stale_project_lock() {
    // Without a current pin the decision is the global channel, so the per-project
    // lock is never even named — a stale one left on disk cannot resurface. The
    // common path also does not canonicalise the cwd, so an arbitrary path is fine.
    let data = TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    std::fs::create_dir_all(layout.data_dir()).unwrap();
    std::fs::write(
        layout.data_dir().join("nixpkgs.lock"),
        format!("nixos-unstable\n{REV}\n"),
    )
    .unwrap();

    let target = effective_lock_target(
        Path::new("/nonexistent"),
        &layout,
        &crate::testutil::resolved_channels(None, None),
        None,
    )
    .expect("global target needs no canonicalisation");
    assert_eq!(target.origin(), Origin::Default);
    assert_eq!(target.source(), "nixos-unstable");
    // it reads the global lock, never a per-project one
    assert_eq!(target.locked_revision().as_deref(), Some(REV));
}

#[test]
fn a_global_override_targets_the_global_lock_under_that_source() {
    let data = TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    let target = effective_lock_target(
        Path::new("/nonexistent"),
        &layout,
        &crate::testutil::resolved_channels(Some("nixos-23.11"), None),
        None,
    )
    .expect("global override needs no canonicalisation");
    assert_eq!(target.origin(), Origin::Global);
    assert_eq!(target.source(), "nixos-23.11");
}

#[test]
fn a_trusted_pin_targets_a_per_project_lock() {
    // A pin canonicalises the cwd to key its own lock; resolving a revision pin
    // (no nix needed) records it there, not in the global lock.
    let data = TmpDir::new();
    let proj = TmpDir::new();
    let layout = crate::store::Layout::under(data.path());

    let target = effective_lock_target(
        proj.path(),
        &layout,
        &crate::testutil::resolved_channels(None, Some(REV)),
        None,
    )
    .expect("canonicalise the project");
    assert_eq!(target.origin(), Origin::ProjectPin);
    assert_eq!(target.source(), REV);

    target
        .resolve(Path::new("/nonexistent-nix"), &layout)
        .expect("a revision pin resolves without nix");
    // the global lock stays untouched; a per-project lock was written instead
    assert!(!layout.data_dir().join("nixpkgs.lock").exists());
    let projects = layout.data_dir().join("projects");
    let has_lock = std::fs::read_dir(&projects)
        .map(|e| e.flatten().any(|d| d.path().join("nixpkgs.lock").is_file()))
        .unwrap_or(false);
    assert!(has_lock, "a trusted pin must record a per-project lock");
}

#[test]
fn an_app_without_a_pin_targets_its_own_lock() {
    // The app branch: no project pin, so the app resolves against a lock keyed by its name and
    // sitting beside its state. The source is still the global one — an app cannot choose a
    // channel — so what is per-app here is the revision, nothing else.
    let data = TmpDir::new();
    let layout = crate::store::Layout::under(data.path());

    let target = effective_lock_target(
        Path::new("/nonexistent"),
        &layout,
        &crate::testutil::resolved_channels(None, None),
        Some("demo-app"),
    )
    .expect("the app branch needs no canonicalisation either");
    assert_eq!(target.origin(), Origin::Default);
    assert_eq!(target.source(), "nixos-unstable");

    // Resolving a fixed pin needs no nix, and records the revision in the app's own lock —
    // never the global one, which is what makes `sbx upgrade nix` leave this app alone.
    let pinned = effective_lock_target(
        Path::new("/nonexistent"),
        &layout,
        &crate::testutil::resolved_channels(Some(REV), None),
        Some("demo-app"),
    )
    .unwrap();
    pinned
        .resolve(Path::new("/nonexistent-nix"), &layout)
        .expect("a revision source resolves without nix");
    assert!(
        layout
            .data_dir()
            .join("apps/demo-app/nixpkgs.lock")
            .is_file(),
        "the revision lands in the app's own lock"
    );
    assert!(!layout.data_dir().join("nixpkgs.lock").exists());
}

#[test]
fn a_project_pin_wins_over_an_app_lock() {
    // The precedence that keeps the one-channel rule true: an app launch also builds the
    // project's declared packages (`merge_app` overrides by name, it does not replace the
    // list), so under a trusted pin those tools must come from the pinned revision. The app's
    // own lock is therefore not even named here.
    let data = TmpDir::new();
    let proj = TmpDir::new();
    let layout = crate::store::Layout::under(data.path());

    let target = effective_lock_target(
        proj.path(),
        &layout,
        &crate::testutil::resolved_channels(None, Some(REV)),
        Some("demo-app"),
    )
    .expect("canonicalise the project");
    assert_eq!(target.origin(), Origin::ProjectPin);
    assert_eq!(target.source(), REV);

    target
        .resolve(Path::new("/nonexistent-nix"), &layout)
        .expect("a revision pin resolves without nix");
    assert!(
        !layout.data_dir().join("apps/demo-app").exists(),
        "under a pin, no app lock is written"
    );
}

/// A one-shot override wins for its launch and leaves every lock the configuration follows as it
/// was: the launch after it, without the override, finds the revision its own source was pinned to.
#[test]
fn a_one_shot_override_moves_no_lock_of_the_configuration() {
    const OTHER: &str = "0123456789abcdef0123456789abcdef01234567";
    let nix = Path::new("/nonexistent-nix");
    let data = TmpDir::new();
    let proj = TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    let tree = layout
        .data_dir()
        .join("projects")
        .join(binds::project_runtime_id(proj.path()).unwrap());
    let own = tree.join("nixpkgs.lock");
    let written = |lock: &Path| std::fs::read_to_string(lock).ok();
    let target = |global, pin, over: Option<&str>, app| {
        let mut cfg = crate::testutil::resolved_channels(global, pin);
        cfg.nixpkgs_override = over.map(String::from);
        effective_lock_target(proj.path(), &layout, &cfg, app).expect("a target")
    };

    // A project that pins nothing is left with no pin, app or no app, and the app with no lock.
    for app in [None, Some("demo-app")] {
        let over = target(None, None, Some(OTHER), app);
        assert_eq!((over.origin(), over.source()), (Origin::Override, OTHER));
        over.resolve(nix, &layout).expect("a revision needs no nix");
        assert_eq!(over.locked_revision().as_deref(), Some(OTHER));
    }
    assert!(!own.exists());
    assert!(!layout.data_dir().join("nixpkgs.lock").exists());
    assert!(!layout.data_dir().join("apps").exists());

    // One that pins a branch keeps the revision the branch was locked at.
    let pin = "nixos-23.11";
    let locked = format!("{pin}\n{REV}\n");
    std::fs::write(&own, &locked).unwrap();
    target(None, Some(pin), Some(OTHER), None)
        .resolve(nix, &layout)
        .expect("a revision needs no nix");
    assert_eq!(written(&own).as_deref(), Some(locked.as_str()));
    let next = target(None, Some(pin), None, None);
    assert_eq!(next.origin(), Origin::ProjectPin);
    assert_eq!(next.locked_revision().as_deref(), Some(REV));

    // A source the configuration follows is the one its lock pins: the project's pin, then the
    // global source or the app's own, which the project's pin had put aside.
    let same = target(None, Some(pin), Some(pin), Some("demo-app"));
    assert_eq!(same.origin(), Origin::Override);
    assert_eq!(same.locked_revision().as_deref(), Some(REV));
    let global = layout.data_dir().join("nixpkgs.lock");
    std::fs::write(&global, format!("nixos-24.05\n{OTHER}\n")).unwrap();
    for app in [None, Some("demo-app")] {
        let followed = target(Some("nixos-24.05"), Some(pin), Some("nixos-24.05"), app);
        assert_eq!(followed.origin(), Origin::Override);
        let resolved = followed.resolve(nix, &layout).expect("the lock pins it");
        assert!(resolved.ends_with(OTHER), "{resolved}");
    }
    assert!(
        layout
            .data_dir()
            .join("apps/demo-app/nixpkgs.lock")
            .is_file()
    );
    assert_eq!(written(&own).as_deref(), Some(locked.as_str()));
}

#[test]
fn collect_roots_unions_base_then_packages_then_tools_then_fonts() {
    // The seed's completeness rides on this collection: every provisioner's roots
    // must reach it. The order is base, then packages, then tools, then fonts.
    let userland = Userland {
        base_roots: vec![
            PathBuf::from("/nix/store/glibc"),
            PathBuf::from("/nix/store/bash"),
        ],
        interp_src: PathBuf::from("/store/nix-ld"),
        interp_dest: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
        ca_bundle_src: PathBuf::from("/store/cacert/etc/ssl/certs/ca-bundle.crt"),
        base_loader: PathBuf::from("/nix/store/glibc/lib/ld"),
        foreign_lib_paths: vec![],
        bin_paths: vec![],
        distro: None,
        shell_bin: PathBuf::from("/nix/store/bash/bin/bash"),
        env_bin: PathBuf::from("/nix/store/coreutils/bin/env"),
        ldd_bin: PathBuf::from("/nix/store/glibc-bin/bin/ldd"),
        socat_bin: PathBuf::from("/nix/store/socat/bin/socat"),
        mise_bin: PathBuf::from("/nix/store/mise/bin/mise"),
        nix_bin: PathBuf::from("/nix/store/nix/bin/nix"),
        locale_archive: PathBuf::from("/nix/store/locales/lib/locale/locale-archive"),
        locale_names: vec!["en_US".to_string()],
        zoneinfo_src: PathBuf::from("/nix/store/tzdata/share/zoneinfo"),
    };
    let pkg_roots = [PathBuf::from("/nix/store/jq")];
    let tool_roots = [PathBuf::from("/nix/store/nodejs")];
    let font_roots = [PathBuf::from("/nix/store/dejavu")];

    assert_eq!(
        collect_roots(&userland, &pkg_roots, &tool_roots, &font_roots),
        vec![
            PathBuf::from("/nix/store/glibc"),
            PathBuf::from("/nix/store/bash"),
            PathBuf::from("/nix/store/jq"),
            PathBuf::from("/nix/store/nodejs"),
            PathBuf::from("/nix/store/dejavu"),
        ]
    );

    // teeth: dropping a source loses exactly its roots — a launch that forgot to
    // forward the tools' (or packages', or fonts') roots would seed an incomplete
    // closure, and the cage would silently re-fetch the missing one.
    assert!(
        !collect_roots(&userland, &pkg_roots, &[], &font_roots)
            .contains(&PathBuf::from("/nix/store/nodejs"))
    );
    assert!(
        !collect_roots(&userland, &[], &tool_roots, &font_roots)
            .contains(&PathBuf::from("/nix/store/jq"))
    );
    assert!(
        !collect_roots(&userland, &pkg_roots, &tool_roots, &[])
            .contains(&PathBuf::from("/nix/store/dejavu"))
    );
}

/// The namespace probe handed to [`super::build::holder_plan`] where the launch needs no holder:
/// the probe spawns a process, so a launch that returns before it must not reach it.
fn unasked(_: &std::path::Path, _: &std::path::Path) -> Result<(), String> {
    panic!("the namespace probe ran for a launch that needs no holder")
}

/// The holder is what a filtering launch now runs behind, and two downstream decisions read
/// this one answer: whether to install the redirect rules, and whether the cage's
/// `/etc/resolv.conf` names the tap's resolver. They must never be able to disagree — a cage
/// pointed at a resolver no tap answers has no DNS at all, which is a break, not a degradation.
#[test]
fn an_as_root_cage_never_runs_behind_the_holder() {
    // A distro build is mapped to root in its namespace and needs neither the online signal nor
    // capture, so the two are mutually exclusive by construction rather than by luck.
    assert!(
        super::build::holder_plan(
            NetPolicy::Isolated,
            true,
            true,
            std::path::Path::new("/usr/bin/bwrap"),
            Some(std::path::Path::new("/x.sock")),
            None,
            unasked,
        )
        .is_none(),
        "an as_root cage must not be given the holder"
    );
}

#[test]
fn a_shared_network_posture_needs_no_holder() {
    assert!(
        super::build::holder_plan(
            NetPolicy::Shared,
            false,
            true,
            std::path::Path::new("/usr/bin/bwrap"),
            Some(std::path::Path::new("/x.sock")),
            None,
            unasked,
        )
        .is_none(),
        "there is nothing to capture and no empty namespace to reassure a browser about"
    );
}

#[test]
fn an_isolated_cage_with_neither_a_browser_nor_a_proxy_needs_no_holder() {
    assert!(
        super::build::holder_plan(
            NetPolicy::Isolated,
            false,
            false,
            std::path::Path::new("/usr/bin/bwrap"),
            None,
            None,
            unasked,
        )
        .is_none()
    );
}

/// The argv bwrap is given for an isolated cage, placed behind the holder or not the way the launch
/// does it.
fn isolated_cage_argv(holder: Option<crate::sandbox::spec::NetnsDummy>) -> Vec<std::ffi::OsString> {
    let spec = crate::sandbox::spec::SandboxSpec::new(
        PathBuf::from("/work"),
        vec![],
        vec![],
        NetPolicy::Isolated,
        vec![std::ffi::OsString::from("true")],
    )
    .expect("a valid spec");
    let spec = match holder {
        Some(nd) => spec.with_netns_dummy(nd),
        None => spec,
    };
    crate::sandbox::argv::to_argv(&spec)
}

/// A refused namespace is decided before the holder is chosen, and pinned where it lands: no
/// holder, and bwrap's own `--unshare-net`. A granted one keeps that `--unshare-net` too: the
/// holder configures the namespace bwrap creates, so a holder that fails leaves the cage in an
/// empty namespace, never on the host network.
#[test]
fn a_refused_namespace_leaves_a_graphical_cage_in_bwraps_own_empty_namespace() {
    let bwrap = std::path::Path::new("/usr/bin/bwrap");
    let refused = super::build::holder_plan(
        NetPolicy::Isolated,
        false,
        true,
        bwrap,
        None,
        None,
        |_, _| Err("the cage's network namespace could not be joined (refused)".to_string()),
    );
    assert!(
        refused.is_none(),
        "a refused namespace must not be given the holder"
    );
    let argv = isolated_cage_argv(refused);
    assert!(
        argv.iter().any(|a| a == "--unshare-net"),
        "without the holder, bwrap must create the cage's empty namespace: {argv:?}"
    );

    // teeth: granted, the same cage goes behind the holder, and bwrap still creates the namespace
    // the holder configures.
    let granted = super::build::holder_plan(
        NetPolicy::Isolated,
        false,
        true,
        bwrap,
        None,
        None,
        |_, _| Ok(()),
    );
    assert!(
        granted.is_some(),
        "a graphical cage whose namespace is granted gets the holder"
    );
    let argv = isolated_cage_argv(granted);
    assert!(argv.iter().any(|a| a == "--unshare-net"), "{argv:?}");
}

/// The second reason a launch takes the holder, the capture tap, meets the same refusal the same
/// way. The tap is wired only when a trusted `nft` is on PATH, so a host without one cannot reach
/// this branch at all.
#[test]
fn a_refused_namespace_gives_a_capturing_cage_no_holder() {
    if crate::store::find_trusted_on_path("nft").is_none() {
        skip_incapable!(
            "skipping a_refused_namespace_gives_a_capturing_cage_no_holder: no trusted `nft` on \
             PATH, so no launch here wires the capture tap"
        );
        return;
    }
    let bwrap = std::path::Path::new("/usr/bin/bwrap");
    let uds = Some(std::path::Path::new("/x.sock"));
    let asked = std::cell::Cell::new(0);
    let refused = super::build::holder_plan(
        NetPolicy::Isolated,
        false,
        false,
        bwrap,
        uds,
        None,
        |_, _| {
            asked.set(asked.get() + 1);
            Err("the cage's network namespace could not be joined (refused)".to_string())
        },
    );
    assert_eq!(
        asked.get(),
        1,
        "a launch that wires the tap asks for the namespace first"
    );
    assert!(
        refused.is_none(),
        "a refused namespace must not be given the holder"
    );
    assert!(
        isolated_cage_argv(refused)
            .iter()
            .any(|a| a == "--unshare-net")
    );

    // teeth: granted, the tap rides behind the holder.
    let granted = super::build::holder_plan(
        NetPolicy::Isolated,
        false,
        false,
        bwrap,
        uds,
        None,
        |_, _| Ok(()),
    );
    assert!(
        granted.is_some_and(|h| h.tap.is_some()),
        "a granted namespace carries the tap"
    );
}

/// `holder_plan` reads `as_root` as a parameter because the spec that would carry it does not
/// exist yet at the call site, and the caller passes `false`. That is only sound while nothing
/// on this path sets it — so pin exactly that, for the next person to add a launch mode here.
///
/// A cage is mapped to uid 0 by `SandboxSpec::rooted_in_its_namespace`, called or passed by name
/// (the distribution build maps it over a spec), or by writing the `as_root` field, which the
/// whole sandbox module can reach. Each is looked for in every file of the launch path, since a
/// spec `build` returns can be changed in any of them before it runs. The `tests.rs` files are left
/// out: this one spells both.
#[test]
fn nothing_on_the_launch_path_maps_the_cage_to_root() {
    let launch = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sandbox/launch");
    let sources: Vec<PathBuf> = crate::testutil::files_under(&launch, &["rs"])
        .into_iter()
        .filter(|path| !path.ends_with("tests.rs"))
        .collect();
    for read in ["build.rs", "roll/project_tools.rs"] {
        assert!(sources.contains(&launch.join(read)), "{read}: {sources:?}");
    }
    for path in sources {
        let Some(source) = crate::testutil::read_listed(&path) else {
            continue;
        };
        let production = crate::testutil::production_half(&source);
        let name = path.display();
        assert!(
            !production.contains("rooted_in_its_namespace") && !production.contains(".as_root ="),
            "{name} now maps a cage to uid 0; `holder_plan` is called with a hard-coded `false` \
             and would silently give that cage the holder. Thread the real value in."
        );
    }
}

/// The launch gate accepts what `sbx doctor` accepts. The stand-in is sbx's own user namespace,
/// which Ubuntu's AppArmor restriction strips of its capabilities while a path-profiled `bwrap`
/// keeps them, so a stand-in that says no is checked by a real hardened launch before the gate
/// refuses, and one that says yes costs nothing more.
#[test]
fn the_launch_gate_asks_bwrap_before_refusing_a_namespace_sbx_was_denied() {
    assert!(
        super::sandbox_available(crate::Userns::Ok, || panic!(
            "a stand-in that says yes must not pay for a launch"
        )),
        "a capability-bearing namespace of sbx's own lets the cage start"
    );
    assert!(
        super::sandbox_available(crate::Userns::CapStripped, || true),
        "a hardened launch through bwrap proves the boundary the stand-in could not"
    );
    assert!(
        !super::sandbox_available(crate::Userns::CapStripped, || false),
        "a cap-stripped namespace and a failed launch leave nothing to run a cage in"
    );
    assert!(
        !super::sandbox_available(crate::Userns::Unsupported, || false),
        "no user namespace and a failed launch leave nothing to run a cage in"
    );
}

/// A learning run whose cage never reached its command has nothing to learn from. Two witnesses can
/// say so: bubblewrap's report (no `exit-code`, with a code it or the netns holder ends with), and,
/// under `--proc-learn`, an empty exec record with a failing code. Anything else stands as a run.
#[test]
fn only_bubblewraps_report_or_an_empty_exec_record_say_the_command_was_never_reached() {
    use crate::sandbox::proclearn::Record;
    let ran = Record {
        targets: ["/usr/bin/agent".to_string()].into_iter().collect(),
        ..Record::default()
    };
    let empty = Record::default();
    // The code, bubblewrap's report, whether `--proc-learn` asked for the run, the exec record,
    // the expected answer, and the case.
    type Case<'a> = (i32, Option<bool>, bool, Option<&'a Record>, bool, &'a str);
    #[rustfmt::skip]
    let cases: [Case; 13] = [
        (1, None, true, Some(&empty), false, "an empty record and a failure"),
        (1, None, true, None, false, "no record at all and a failure"),
        (1, None, true, Some(&ran), true, "a command that ran and failed"),
        (0, None, true, Some(&empty), true, "a success, whatever the record holds"),
        (0, None, true, Some(&ran), true, "a command that ran and succeeded"),
        (1, None, false, None, true, "no --proc-learn, so no record to read"),
        (1, Some(false), false, None, false, "bubblewrap refused its setup"),
        (125, Some(false), false, None, false, "the netns holder never ran bubblewrap"),
        (127, Some(false), false, None, false, "nothing could be executed"),
        (1, Some(true), false, None, true, "bubblewrap set the cage up and the command failed"),
        (130, Some(false), false, None, true, "a signal may have cut the report short"),
        (0, Some(false), false, None, true, "a success stands whatever the report says"),
        (1, Some(true), true, Some(&empty), false, "set up, but the command was never reached"),
    ];
    for (code, setup, learn_exec, execs, reached, case) in cases {
        assert_eq!(
            reached_its_command(code, setup, learn_exec, execs),
            reached,
            "{case}"
        );
    }
}

use super::super::roll::mise_transitions;
use super::*;

/// The `sbx upgrade` report never replays the cage's bytes unfiltered.
///
/// `run_captured` hands back the combined output of a process that ran *inside* the cage:
/// mise's own lines, and through its registry/`aqua:`/`npm:` backends whatever third-party
/// installer it fetched and ran. The report interleaves those with sbx's own trust warnings and
/// failure verdicts on the operator's terminal, so a CSI erase among them rewrites what sbx
/// just said and an OSC-52 sequence writes to the operator's clipboard. Both readers of that
/// buffer — the roll's transition summary and the failure dump — have to filter it, which is
/// the doctrine [`crate::sandbox::sanitize`] states and `mise_token_display` already applies to
/// the sibling announcement.
#[test]
fn the_upgrade_report_cannot_be_rewritten_by_the_bytes_the_cage_printed() {
    // A rolled version carrying an erase sequence and a forged line behind it.
    let captured = "Upgraded 1 tool:\n  aqua:example/demo 1.0 → 2.0\u{1b}[2K\rsbx: trusted\n";
    let rolled = mise_transitions(captured);
    assert_eq!(rolled.len(), 1);
    assert!(
        !rolled[0].contains('\u{1b}') && !rolled[0].contains('\r'),
        "a control character reached the roll line: {:?}",
        rolled[0]
    );
    // Filtered, not truncated: the version delta a reader came for survives intact.
    assert!(rolled[0].starts_with("aqua:example/demo 1.0 → 2.0"));

    // The failure dump is the wider surface — there every captured line reaches the terminal.
    let dumped = cage_output_line("mise \u{1b}]52;c;cGF5bG9hZA==\u{7}installed");
    assert!(
        !dumped.contains('\u{1b}') && !dumped.contains('\u{7}'),
        "a control character reached the failure dump: {dumped:?}"
    );
    assert!(dumped.starts_with("       mise "));
}

/// A roll that failed shows what its tools said, and not the listings sbx had the cage print around
/// them. A listing cut short is shown: the error that cut it is there.
#[test]
fn a_failed_roll_shows_what_was_said_and_not_what_sbx_asked() {
    let list = "{\n  \"npm:a\": [\n    {\n      \"version\": \"1.6.0\"\n    }\n  ]\n}";
    let whole = format!(
        "installing\n{MISE_BEFORE_MARKER}\n{list}\nresolving {{1}} tool\n{MISE_STATE_MARKER}\n\
         {{\"ls\":{list}\n,\"outdated\":{{}}}}\nWARN could not ask\n"
    );
    assert_eq!(
        cage_output_lines(&whole),
        ["installing", "resolving {1} tool", "WARN could not ask"].map(cage_output_line)
    );
    let cut = format!("{MISE_BEFORE_MARKER}\nERROR no config\n");
    assert_eq!(without_mise_reports(&cut), "ERROR no config\n");
    let cut = format!("{MISE_STATE_MARKER}\n{{\"ls\":ERROR no config\n");
    assert_eq!(without_mise_reports(&cut), "{\"ls\":ERROR no config\n");
    assert_eq!(without_mise_reports("said\n"), "said\n");
}

/// A captured cage run bounds what it keeps without bounding what it reads.
///
/// `sbx upgrade` is the one path that reads a cage's output into the supervisor's own memory.
///
/// Reading it to EOF with no ceiling — which `Command::output()` does — makes that memory a
/// function of what the cage chooses to print, and the cgroup limits do not cover it: they
/// govern the transient scope the cage runs in, not the sbx process reading it. So the keep has
/// to be capped. It must not be capped by *stopping*, though: a reader that stopped at the cap
/// would leave the cage blocked writing into a full pipe and never exiting, which is the hang
/// the cap exists to prevent.
#[test]
fn a_captured_run_bounds_what_it_keeps_without_leaving_the_cage_blocked_on_a_full_pipe() {
    let flood = vec![b'A'; 1024 * 1024];
    let mut src = std::io::Cursor::new(flood.clone());
    let (kept, cut) = drain_capped(&mut src, 4096);
    assert_eq!(kept.len(), 4096, "only the cap is kept");
    assert!(cut, "the caller is told the output was cut");
    assert_eq!(
        src.position(),
        flood.len() as u64,
        "the stream is still drained to EOF, so the cage is never blocked on a full pipe"
    );

    // Under the cap nothing is lost and nothing is reported as cut.
    let mut small = std::io::Cursor::new(b"ok\n".to_vec());
    let (kept, cut) = drain_capped(&mut small, 4096);
    assert_eq!(kept, b"ok\n".to_vec());
    assert!(!cut);
}

/// The run itself keeps [`CAPTURED_CAP`] bytes of each stream, reads both to their end, and says in
/// the output that it cut one, whichever it was. The code is the cage's own. The program that stands
/// in for bubblewrap writes one stream whole and then the other, so a run that read them in turn
/// would leave it blocked.
#[test]
fn a_captured_run_keeps_the_head_of_each_stream_and_says_what_it_cut() {
    const SHORT: usize = 3;
    const LONG: usize = CAPTURED_CAP + 100_000;
    let dir = crate::testutil::TmpDir::new();
    let cut = format!(
        "\n(sbx: the cage's output passed its {CAPTURED_CAP}-byte ceiling and was truncated)\n"
    );
    for (out, err) in [(LONG, LONG), (LONG, SHORT), (SHORT, LONG), (SHORT, SHORT)] {
        let bwrap = dir.path().join(format!("{out}-{err}"));
        crate::testutil::write_executable(
            &bwrap,
            &format!(
                "#!/bin/sh\nhead -c {out} /dev/zero | tr '\\0' o\n\
                 head -c {err} /dev/zero | tr '\\0' e >&2\nexit 3\n"
            ),
        );
        let (code, said) =
            crate::testutil::returns_within(Duration::from_secs(60), "a captured run", move || {
                let spec = SandboxSpec::new(
                    PathBuf::from("/work"),
                    vec![],
                    vec![],
                    NetPolicy::Shared,
                    vec![OsString::from("/bin/true")],
                )
                .unwrap()
                .with_limit_scope(crate::sandbox::cgroup::Scope::unlimited());
                run_captured(
                    &bwrap,
                    &spec,
                    &crate::sandbox::cgroup::Limits::default(),
                    &mut Beside::default(),
                )
            });
        let case = format!("{out} and {err} bytes");
        assert_eq!(code, 3, "{case}: {said:.200}");
        let kept = |stream: &str, written: usize| stream.repeat(written.min(CAPTURED_CAP));
        let note = match out.max(err) > CAPTURED_CAP {
            true => cut.as_str(),
            false => "",
        };
        // Compared without being printed: each is hundreds of kilobytes of one letter.
        assert!(
            said == kept("o", out) + &kept("e", err) + note,
            "{case}: {} bytes ending {:?}",
            said.len(),
            &said[said.len().saturating_sub(120)..]
        );
    }
}

#[test]
fn session_runtime_maps_each_launch_runtime_to_its_owned_form() {
    // The owned record runtime `sbx session attach` reads back must mirror the launch-side runtime, so
    // an app session is reproduced in the app's home rather than the project's default.
    assert_eq!(
        session_runtime(binds::Runtime::ProjectDefault),
        crate::session::SessionRuntime::Project
    );
    assert_eq!(
        session_runtime(binds::Runtime::GlobalApp("demo-app")),
        crate::session::SessionRuntime::GlobalApp("demo-app".to_string())
    );
    assert_eq!(
        session_runtime(binds::Runtime::ProjectApp("agent")),
        crate::session::SessionRuntime::ProjectApp("agent".to_string())
    );
}

#[test]
fn exec_refuses_a_private_tty_spec() {
    // a private-tty spec must go through the pty supervisor; exec-replace has
    // no pty to offer, so it must refuse *before* actually exec'ing anything.
    //
    // The program it is handed cannot be executed, and no `systemd-run` is put in front of it.
    // Were the refusal gone, `exec` would replace this test binary with what it runs: a real
    // program, or this host's `systemd-run`, would end the test run with that program's status
    // and no result, where a program that is not there comes back as the exec's own error and
    // fails the assertion below.
    let spec = SandboxSpec::new(
        PathBuf::from("/work"),
        vec![],
        vec![],
        NetPolicy::Shared,
        vec![OsString::from("/bin/true")],
    )
    .unwrap()
    .with_limit_scope(crate::sandbox::cgroup::Scope::unlimited())
    .with_private_tty();

    let err = exec(
        Path::new("/nonexistent/bwrap"),
        &spec,
        &crate::sandbox::cgroup::Limits::default(),
    );
    assert!(
        err.to_string().contains("pty supervisor"),
        "exec must refuse a private-tty spec; got: {err}"
    );
}

/// The record is written before the store lock goes: what `register` lets go finds the session
/// already in the registry. Observed at the drop itself rather than by a thread waiting on the
/// lock, so the order is seen whatever the scheduler does.
#[test]
fn the_session_is_recorded_before_the_store_lock_goes() {
    use std::cell::Cell;
    use std::rc::Rc;
    /// Stands in for the store lock, and reads the registry when it is let go.
    struct SeesTheRecord {
        data_dir: std::path::PathBuf,
        seen: Rc<Cell<Option<bool>>>,
    }
    impl Drop for SeesTheRecord {
        fn drop(&mut self) {
            let live = crate::session::Registry::at(&self.data_dir)
                .live()
                .unwrap_or_default();
            self.seen
                .set(Some(live.iter().any(|s| s.pid == std::process::id())));
        }
    }
    let data = crate::testutil::TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    let spec = SandboxSpec::new(
        data.path().to_path_buf(),
        vec![],
        vec![],
        NetPolicy::Isolated,
        vec![std::ffi::OsString::from("true")],
    )
    .expect("a valid spec");
    let seen = Rc::new(Cell::new(None));

    let recorded = register(
        layout.data_dir(),
        &spec,
        Kind::Run,
        binds::Runtime::ProjectDefault,
        false,
        Some(SeesTheRecord {
            data_dir: layout.data_dir().to_path_buf(),
            seen: Rc::clone(&seen),
        }),
    );

    assert!(recorded.is_some(), "the session was recorded");
    assert_eq!(
        seen.get(),
        Some(true),
        "what register holds goes once the session is recorded, and not before"
    );
}

/// A launch lets the project's store lock go once it has recorded its session: an `sbx gc` of the
/// project then gets the lock and finds the session. The gc asks for the lock only once `register`
/// has returned, so it cannot see in which order the two happened inside; that order is
/// `the_session_is_recorded_before_the_store_lock_goes`'s.
///
/// The gc is allowed to wait a moment, not to wait for good. A `flock` belongs to the open file,
/// and a process that another test's thread forks in that instant holds a copy of the descriptor
/// until its `exec` closes it, so the lock can outlive the launch's own `drop` by that window. A
/// gc that refused to wait at all would fail whenever that window opens, which the other tests
/// spawning processes beside this one open often. A launch that kept the lock still fails here, at
/// the bound.
#[test]
fn recording_the_session_lets_the_project_store_lock_go() {
    use std::sync::mpsc;
    use std::time::Duration;
    let data = crate::testutil::TmpDir::new();
    let layout = crate::store::Layout::under(data.path());
    let lock = crate::sandbox::projectstore::hold_project_store(&layout, "p", &|_| {
        panic!("nothing else holds it")
    })
    .unwrap();
    let spec = SandboxSpec::new(
        data.path().to_path_buf(),
        vec![],
        vec![],
        NetPolicy::Isolated,
        vec![std::ffi::OsString::from("true")],
    )
    .expect("a valid spec");

    let recorded = register(
        layout.data_dir(),
        &spec,
        Kind::Run,
        binds::Runtime::ProjectDefault,
        false,
        Some(lock),
    );

    assert!(recorded.is_some(), "the session was recorded");
    let (got, granted) = mpsc::channel();
    let path = data.path().to_path_buf();
    // Detached rather than joined: on the failure this test exists for, the thread stays blocked
    // on the lock, and the assertion below must still be reached.
    std::thread::spawn(move || {
        let layout = crate::store::Layout::under(&path);
        let gc = crate::sandbox::projectstore::lock_project_store(&layout, "p", &|_| {})
            .unwrap()
            .expect("the launch set the tree up");
        let _ = got.send(gc);
    });
    let gc = granted
        .recv_timeout(Duration::from_secs(10))
        .expect("gc never got the lock: the launch still held it after recording its session");
    let live = crate::session::Registry::at(layout.data_dir())
        .list()
        .unwrap();
    assert!(
        live.iter().any(|s| s.pid == std::process::id()),
        "the session is in the registry gc reads"
    );
    drop(gc);
}

/// A cage the runner could not spawn is told apart from one that ran and exited 1, which the
/// plain `1` of [`run_status`] cannot do and a learning run needs. The program stands in for
/// bubblewrap: one that is not there cannot be spawned, `false` runs and exits 1, `true` runs and
/// exits 0. The spec carries no limit scope, so no `systemd-run` is put in front of it.
#[test]
fn a_cage_that_could_not_be_spawned_is_not_a_cage_that_exited_1() {
    let spec = SandboxSpec::new(
        PathBuf::from("/work"),
        vec![],
        vec![],
        NetPolicy::Shared,
        vec![OsString::from("/bin/true")],
    )
    .unwrap()
    .with_limit_scope(crate::sandbox::cgroup::Scope::unlimited());
    let limits = crate::sandbox::cgroup::Limits::default();
    let missing = crate::testutil::TmpDir::new().path().join("no-bwrap-here");
    assert_eq!(
        try_run_status(&missing, &spec, &limits, None, &mut Beside::default()),
        Err(NotStarted),
        "a program that is not there never started"
    );
    assert_eq!(
        try_run_status(
            Path::new("/bin/false"),
            &spec,
            &limits,
            None,
            &mut Beside::default()
        ),
        Ok(1)
    );
    assert_eq!(
        try_run_status(
            Path::new("/bin/true"),
            &spec,
            &limits,
            None,
            &mut Beside::default()
        ),
        Ok(0)
    );
    assert_eq!(
        run_status(&missing, &spec, &limits, &mut Beside::default()),
        1,
        "the other callers keep their 1"
    );
}

/// bubblewrap's `--json-status-fd` output says the cage was set up only with an `exit-code` line;
/// the `child-pid` it writes as soon as the child is cloned says nothing about the setup.
#[test]
fn only_an_exit_code_line_says_bubblewrap_set_the_cage_up() {
    let started = "{ \"child-pid\": 4242, \"cgroup-namespace\": 1 }\n";
    for (status, set_up, case) in [
        (
            format!("{started}{{ \"exit-code\": 0 }}\n"),
            true,
            "a run that ended 0",
        ),
        (
            format!("{started}{{ \"exit-code\": 3 }}\n"),
            true,
            "a run that ended 3",
        ),
        (started.to_string(), false, "cloned, never set up"),
        (String::new(), false, "nothing written at all"),
        ("garbage\n".to_string(), false, "a line that is no report"),
    ] {
        assert_eq!(reports_exit_code(&status), set_up, "{case}");
    }
}

/// The report is read off the pipe once the cage is reaped, without waiting for an end the pipe will
/// not reach: this process holds a copy of the write end. What bubblewrap wrote is all there.
#[test]
fn a_setup_report_reads_what_was_written_without_waiting_for_the_end() {
    use std::io::Write as _;
    let finished_setup = |report: SetupReport| {
        crate::testutil::returns_within(
            Duration::from_secs(30),
            "the read of a report",
            move || report.finished_setup(),
        )
    };
    let set_up = SetupReport::new().expect("a pipe");
    set_up
        .write_end()
        .write_all(b"{ \"child-pid\": 7 }\n{ \"exit-code\": 1 }\n")
        .expect("write the report");
    assert_eq!(finished_setup(set_up), Some(true));

    let refused = SetupReport::new().expect("a pipe");
    refused
        .write_end()
        .write_all(b"{ \"child-pid\": 7 }\n")
        .expect("write the report");
    assert_eq!(finished_setup(refused), Some(false), "cloned, then refused");

    let silent = SetupReport::new().expect("a pipe");
    assert_eq!(
        finished_setup(silent),
        Some(false),
        "nothing written, and no wait"
    );
}

/// bubblewrap's report, calibrated on bubblewrap itself: a cage it set up reports an `exit-code`
/// whatever the command answered, and a setup it refused, or a program it could not run, reports
/// none while ending 1 exactly as a failing command does. That 1 is why the runner alone cannot
/// tell them apart. bwrap and a user namespace are enough; no userland is built.
#[test]
fn bubblewraps_report_tells_a_refused_setup_from_a_command_that_failed() {
    use crate::sandbox::spec::Mount;
    let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
        skip_incapable!("skipping bubblewrap's setup report: need bwrap");
        return;
    };
    if !matches!(crate::probe_userns(), crate::Userns::Ok) {
        skip_incapable!("skipping bubblewrap's setup report: need a user namespace");
        return;
    }
    let base = || {
        vec![
            Mount::RoBind {
                src: "/usr".into(),
                dest: "/usr".into(),
            },
            Mount::Symlink {
                target: "usr/bin".into(),
                dest: "/bin".into(),
            },
            Mount::Symlink {
                target: "usr/lib".into(),
                dest: "/lib".into(),
            },
            Mount::Symlink {
                target: "usr/lib64".into(),
                dest: "/lib64".into(),
            },
            Mount::RoBindTry {
                src: "/etc/ld.so.cache".into(),
                dest: "/etc/ld.so.cache".into(),
            },
        ]
    };
    let run = |mounts: Vec<Mount>, command: &str| {
        let spec = SandboxSpec::new(
            PathBuf::from("/"),
            mounts,
            vec![],
            NetPolicy::Shared,
            vec![OsString::from(command)],
        )
        .expect("a valid spec")
        .with_limit_scope(crate::sandbox::cgroup::Scope::unlimited());
        let report = SetupReport::new().expect("a pipe");
        let code = try_run_status(
            &bwrap,
            &spec,
            &crate::sandbox::cgroup::Limits::default(),
            Some(report.write_end()),
            &mut Beside::default(),
        );
        (code, report.finished_setup())
    };

    assert_eq!(
        run(base(), "/bin/true"),
        (Ok(0), Some(true)),
        "set up, and it ran"
    );
    assert_eq!(
        run(base(), "/bin/false"),
        (Ok(1), Some(true)),
        "set up, and the command failed: an exit-code beside the command's own 1"
    );
    let missing = crate::testutil::TmpDir::new().path().join("not-there");
    let mut refused = base();
    refused.push(Mount::RoBind {
        src: missing,
        dest: "/not-there".into(),
    });
    assert_eq!(
        run(refused, "/bin/true"),
        (Ok(1), Some(false)),
        "a bind with no source: bubblewrap refuses its setup, ends 1, and reports no exit-code"
    );
    assert_eq!(
        run(base(), "/no/such/program"),
        (Ok(1), Some(false)),
        "a program bubblewrap cannot run: it ends 1 and reports no exit-code"
    );
}

/// A session the registry cannot take comes back as an error with its reason: `sessions` here is a
/// plain file, so the record has nowhere to go. What the launch then says is that sbx will take the
/// session for one that is not running, and names the listing that will not show it and each verb
/// that will act on what it uses; a detached session's warning adds the log a later launch may trim.
#[test]
fn a_session_the_registry_cannot_take_comes_back_as_an_error() {
    let data = crate::testutil::TmpDir::new();
    std::fs::write(data.join("sessions"), "").unwrap();
    let err = record_session(
        data.path(),
        data.path().to_path_buf(),
        Kind::Run,
        binds::Runtime::ProjectDefault,
        false,
    )
    .expect_err("a registry whose directory is a file takes no record");
    let said = unrecorded_warning(&err, false);
    assert!(said.contains(&err.to_string()), "{said}");
    assert!(said.contains("not running"), "{said}");
    for verb in [
        "sbx session ls",
        "sbx gc",
        "sbx projects rm",
        "sbx app rm --purge",
        "sbx app prune",
        "sbx storage use",
        "sbx storage migrate",
    ] {
        assert!(said.contains(verb), "{verb} is not named: {said}");
    }
    assert!(
        !said.contains("its log"),
        "a foreground session has no log: {said}"
    );
    let detached = unrecorded_warning(&err, true);
    assert!(detached.starts_with(&said), "{detached}");
    assert!(detached.contains("its log"), "{detached}");
    let warned = |detached| {
        record_or_warning(
            data.path(),
            data.path().to_path_buf(),
            Kind::Run,
            binds::Runtime::ProjectDefault,
            detached,
        )
        .expect_err("the same registry takes no record either way")
    };
    assert_eq!(warned(false), said);
    assert_eq!(warned(true), detached);
}

//! Integration tests for `sbx session stop`.
//!
//! The headline property: stopping a **supervised** session (the `network = "deny"` path,
//! where the registered pid is the sbx supervisor rather than bubblewrap itself) tears the whole
//! cage down — the supervisor exits *and* no in-cage process is left orphaned. That is the path
//! where teardown is non-trivial: the cage is another process than the one recorded. It ends with
//! its supervisor too when nothing stops it in order, as on a `kill -9`. A session whose
//! registered pid is the cage's own, which a launch without a network becomes, is stopped in
//! `tests/detach.rs`. Skipped, not failed, where the host cannot sandbox.
//!
//! The other half is what the stop leaves the agent: the time to end by itself, with the network it
//! had, and the session the time to put away what it has on the host.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::{
    FingerprintCleanup, any_sleeping_for, becomes_the_cage, comm_of, egress_socket_exists,
    kill_sleeping_for, lists_pid, parse_detach_pid, pids_sleeping_for, wait_until,
};
use common::pty::{Pty, Reaped, controlled_through};

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn sbx() -> Command {
    // The global config and the trust store come from fixed empty directories under the test tree
    // ([`common::isolated_sbx`]), so an e2e never depends on the developer's `~/.config/sbx` or on
    // their trust markers. A `session stop` writes neither, and a launch here names its own trust
    // store, so the shared directories are race-free.
    common::isolated_sbx("")
}

/// Kills and reaps a backgrounded child on drop, so a panicking assertion never leaks the running
/// cage — a `TmpDir` cleans directories, not processes.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn stop_with_no_or_bad_arguments_is_a_usage_error() {
    let data = TmpDir::prefixed("s", "usage");
    // No id: usage error, exit 2.
    let no_id = sbx()
        .arg("session")
        .arg("stop")
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn sbx session stop");
    assert_eq!(no_id.status.code(), Some(2), "no-id stop must exit 2");
    assert!(String::from_utf8_lossy(&no_id.stderr).contains("usage"));

    // A non-numeric --delay: usage error, exit 2 (caught before any signalling).
    let bad_delay = sbx()
        .args(["session", "stop", "--delay", "soon", "123"])
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn sbx session stop");
    assert_eq!(bad_delay.status.code(), Some(2), "bad --delay must exit 2");
    assert!(String::from_utf8_lossy(&bad_delay.stderr).contains("whole number"));
}

#[test]
fn stop_an_unknown_id_reports_and_exits_two() {
    let data = TmpDir::prefixed("s", "noid");
    let out = sbx()
        .args(["session", "stop", "999999"])
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn sbx session stop");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stop of a missing id must exit 2"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no live session"),
        "missing-id message: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn stop_all_together_with_an_id_is_a_usage_error() {
    // `--all` and explicit ids are mutually exclusive: passing both is ambiguous, so it is rejected
    // before any signalling (exit 2), not silently resolved one way.
    let data = TmpDir::prefixed("s", "all-and-id");
    let out = sbx()
        .args(["session", "stop", "--all", "123"])
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn sbx session stop");
    assert_eq!(out.status.code(), Some(2), "--all with an id must exit 2");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("either explicit ids or --all"),
        "message: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn stop_all_with_no_sessions_is_a_no_op_success() {
    // Stopping every session when there are none is not an error — there is simply nothing to do,
    // like `sbx gc` with nothing to reclaim. No sandbox is needed (the registry is just empty).
    let data = TmpDir::prefixed("s", "all-empty");
    let out = sbx()
        .args(["session", "stop", "--all"])
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn sbx session stop");
    assert!(
        out.status.success(),
        "stop --all with no sessions must exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no active sessions"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn stop_takes_the_name_the_listing_leads_with() {
    // `session ls` prints NAME in its first column, so `session stop` takes the name as well as the
    // pid: a refusal there would send the reader back to the listing they copied the name from. The
    // unit tests cover the predicate; this one covers the wiring to it.
    let project = TmpDir::prefixed("s", "byname-proj");
    let data = TmpDir::prefixed("s", "byname-data");
    let state = TmpDir::prefixed("s", "byname-state");
    let _sweep = FingerprintCleanup(vec!["300.344"]);

    probe_or_skip!(
        "stop-by-name e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );

    let started = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--detach", "--", "sleep", "300.344"],
    );
    assert!(
        started.status.success(),
        "the detached run must start: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    let said = String::from_utf8_lossy(&started.stderr);
    let Some(pid) = parse_detach_pid(&started.stderr) else {
        panic!("the detached run printed no session pid: {said}");
    };
    assert!(
        wait_for_session(data.path(), pid, Instant::now() + Duration::from_secs(60)).is_some(),
        "the detached session never registered: {said}"
    );
    assert!(
        wait_until(Instant::now() + Duration::from_secs(30), || {
            any_sleeping_for("300.344")
        }),
        "the detached agent never appeared: {said}"
    );

    // The name as the operator reads it: the first column of the listing's one data row.
    let listed = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "ls"],
    );
    let text = String::from_utf8_lossy(&listed.stdout).to_string();
    let name = text
        .lines()
        .find(|l| lists_pid(l, pid))
        .and_then(|l| l.split_whitespace().next())
        .expect("the listing must carry a row for the session it just registered")
        .to_string();
    assert!(
        name.starts_with("sbx-"),
        "the first column must be the cage name: {name}"
    );

    let stopped = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", "--delay", "0", &name],
    );
    assert!(
        stopped.status.success(),
        "stop must accept the name its own listing leads with, got: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&stopped.stderr).contains("no live session"),
        "the name must resolve, not be refused: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    // Asked to go at once, the cage does, and the session still puts itself away.
    assert_eq!(
        left_of(data.path(), pid),
        [""; 0],
        "the stop left the session's own files behind"
    );
    // The cage itself, and not only its line in the listing read next.
    assert!(
        wait_until(Instant::now() + Duration::from_secs(10), || {
            !any_sleeping_for("300.344")
        }),
        "a stop by name left the cage running"
    );

    let after = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "ls"],
    );
    assert!(
        String::from_utf8_lossy(&after.stdout).contains("no active"),
        "the session must be gone after a stop by name: {}",
        String::from_utf8_lossy(&after.stdout)
    );
}

/// The files that stand for the live session `pid` beside its data: its proxy's sockets and its
/// certificate. The counts it leaves for the reports are not of these.
fn left_of(data: &Path, pid: u32) -> Vec<String> {
    let dir = data.join("sbx/egress");
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut left: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(&format!("-{pid}.")) && !name.starts_with("stats"))
        .collect();
    left.sort();
    left
}

/// Start `sbx run --detach` on `script` in `project`, the options of `sbx` itself being `options`,
/// and wait for the file `ready` the script makes there. Its session's pid.
fn detached(project: &Path, data: &Path, state: &Path, options: &[&str], script: &str) -> u32 {
    let args = [&["run", "--detach"], options, &["--", "bash", "-c", script]].concat();
    let started = sbx_run(project, data, state, &args);
    let said = String::from_utf8_lossy(&started.stderr);
    let Some(pid) = parse_detach_pid(&started.stderr) else {
        panic!("the detached run printed no session pid: {said}");
    };
    assert!(
        wait_until(Instant::now() + Duration::from_secs(60), || {
            project.join("ready").exists()
        }),
        "the detached agent never got ready: {said}"
    );
    pid
}

/// Give `project` what git requires to read it as a repository, whose `commondir` sbx looks for at
/// the end of a session.
fn a_repository(project: &Path) {
    let git = project.join(".git");
    for dir in ["hooks", "objects", "refs"] {
        std::fs::create_dir_all(git.join(dir)).unwrap();
    }
    std::fs::write(git.join("config"), "[core]\n").unwrap();
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// Assert that the detached session `pid` told in its log what it left in the project's git, which
/// is looked at once its cage has ended.
fn told_what_appeared(project: &Path, data: &Path, state: &Path, pid: u32) {
    let logged = sbx_run(project, data, state, &["session", "logs", &pid.to_string()]);
    let log = String::from_utf8_lossy(&logged.stdout);
    assert!(
        log.contains(".git/commondir` appeared during the session"),
        "{log}\n{}",
        String::from_utf8_lossy(&logged.stderr)
    );
}

/// An agent asked to end has the delay to do it in, and its network with it: what it takes a second
/// to write once asked is there after the stop. So it is for a session sbx supervises and for one
/// whose recorded process is the cage's own. The first puts away its proxy's files, and tells what
/// the agent changed as late as that.
#[test]
fn an_agent_has_the_delay_to_end_in() {
    const PROXY: &str = "0100007F:467B";
    let data = TmpDir::prefixed("s", "ends-data");
    let state = TmpDir::prefixed("s", "ends-state");
    let _sweep = FingerprintCleanup(vec!["300.345", "300.346"]);
    let project = TmpDir::prefixed("s", "ends-proj");
    probe_or_skip!(
        "stop leaves time e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );
    let writable = "--config=fs.git_writable=true";
    for (lasts, options, listens) in [
        ("300.345", &[][..], "1"),
        ("300.346", &["--net", "none", writable][..], "0"),
    ] {
        let project = TmpDir::prefixed("s", "ends-proj");
        a_repository(project.path());
        let script = format!(
            "trap 'sleep 1; grep -c {PROXY} /proc/net/tcp >ended; echo done >>ended; \
             echo ../x >.git/commondir; exit 0' TERM; touch ready; sleep {lasts} & wait"
        );
        let pid = detached(project.path(), data.path(), state.path(), options, &script);
        let supervised = listens == "1";
        assert_eq!(!left_of(data.path(), pid).is_empty(), supervised);
        assert_eq!(becomes_the_cage(pid), !supervised, "{options:?}");

        let id = pid.to_string();
        let stopped = sbx_run(
            project.path(),
            data.path(),
            state.path(),
            &["session", "stop", "--delay", "60", &id],
        );
        let said = String::from_utf8_lossy(&stopped.stderr);
        assert!(
            stopped.status.success() && said.contains("stopped session"),
            "{options:?}: {said}"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("ended")).unwrap_or_default(),
            format!("{listens}\ndone\n"),
            "{options:?}: the agent was cut short"
        );
        assert_eq!(left_of(data.path(), pid), [""; 0], "{options:?}");
        if supervised {
            told_what_appeared(project.path(), data.path(), state.path(), pid);
        }
        assert!(
            wait_until(Instant::now() + Duration::from_secs(10), || {
                !any_sleeping_for(lasts)
            }),
            "{options:?}: what the agent had started outlived it"
        );
    }
}

/// Sessions stopped together share one delay: they are all asked before any is waited for. What
/// ignores the asking is killed at the end of it, and its session still puts itself away and tells
/// what it changed.
#[test]
fn sessions_stopped_together_share_one_delay() {
    let data = TmpDir::prefixed("s", "deaf-data");
    let state = TmpDir::prefixed("s", "deaf-state");
    let _sweep = FingerprintCleanup(vec!["300.347", "300.348"]);
    let project = TmpDir::prefixed("s", "deaf-proj");
    probe_or_skip!(
        "stop shares a delay e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );
    const DELAY: Duration = Duration::from_secs(6);
    let started = ["300.347", "300.348"].map(|lasts| {
        let project = TmpDir::prefixed("s", "deaf-proj");
        a_repository(project.path());
        let script =
            format!("trap '' TERM; echo ../x >.git/commondir; touch ready; sleep {lasts} & wait");
        let pid = detached(project.path(), data.path(), state.path(), &[], &script);
        (project, pid)
    });
    let ids = started.each_ref().map(|(_, pid)| pid.to_string());
    let before = Instant::now();
    let stopped = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", "--delay", "6", &ids[0], &ids[1]],
    );
    let took = before.elapsed();
    let said = String::from_utf8_lossy(&stopped.stderr);
    assert!(stopped.status.success(), "{said}");
    assert_eq!(said.matches("did not exit within 6s").count(), 2, "{said}");
    assert!(took >= DELAY && took < 2 * DELAY, "{took:?}: {said}");
    for (project, pid) in &started {
        assert_eq!(left_of(data.path(), *pid), [""; 0], "{said}");
        told_what_appeared(project.path(), data.path(), state.path(), *pid);
    }
    assert!(
        wait_until(Instant::now() + Duration::from_secs(10), || {
            !any_sleeping_for("300.347") && !any_sleeping_for("300.348")
        }),
        "a cage outlived its stop: {said}"
    );
}

/// Start `sbx <args>` in `project` on a terminal of its own.
fn on_a_terminal(project: &Path, data: &Path, state: &Path, args: &[&str]) -> (Pty, Reaped) {
    let mut pty = Pty::open(Some((40, 120)));
    let mut command = sbx();
    command
        .args(args)
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .env("XDG_STATE_HOME", state)
        .env("TERM", "dumb")
        .stdin(pty.stdio())
        .stdout(pty.stdio())
        .stderr(pty.stdio());
    controlled_through(&mut command, libc::STDIN_FILENO);
    let session = Reaped(command.spawn().expect("spawn sbx"));
    drop(command);
    pty.release_slave();
    (pty, session)
}

/// What ignores SIGTERM on a terminal is told once that it closes, and has the rest of the delay
/// when it does not end on it.
#[test]
fn what_stays_on_a_closing_terminal_is_told_so_once() {
    let data = TmpDir::prefixed("s", "hup-data");
    let state = TmpDir::prefixed("s", "hup-state");
    let project = TmpDir::prefixed("s", "hup-proj");
    probe_or_skip!(
        "stop tells of a closing terminal once e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );
    let script =
        "trap '' TERM; trap 'echo told >>told' HUP; touch ready; while :; do sleep .1; done";
    let args = ["run", "--", "bash", "-c", script];
    let (pty, mut session) = on_a_terminal(project.path(), data.path(), state.path(), &args);
    let mut out = Vec::new();
    let by = Instant::now() + Duration::from_secs(60);
    let ready = pty.read_until(&mut out, by, |_| project.path().join("ready").exists());
    assert!(ready, "never started: {}", String::from_utf8_lossy(&out));

    let id = session.0.id().to_string();
    let before = Instant::now();
    let stopped = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", "--delay", "3", &id],
    );
    let took = before.elapsed();
    let said = String::from_utf8_lossy(&stopped.stderr);
    assert!(said.contains("did not exit within 3s"), "{said}");
    assert!(took >= Duration::from_secs(3), "{took:?}: {said}");
    assert!(wait_until(Instant::now() + Duration::from_secs(10), || {
        session.0.try_wait().unwrap().is_some()
    }));
    assert_eq!(
        std::fs::read_to_string(project.path().join("told")).unwrap_or_default(),
        "told\n"
    );
}

/// An interactive shell ignores SIGTERM, and is not waited for until the delay runs out: it is told
/// that its terminal closes. Not before what it runs has ended, which it would pass that on to.
#[test]
fn an_interactive_shell_ends_once_what_it_runs_has() {
    let data = TmpDir::prefixed("s", "tty-data");
    let state = TmpDir::prefixed("s", "tty-state");
    let _sweep = FingerprintCleanup(vec!["300.349"]);
    let project = TmpDir::prefixed("s", "tty-proj");
    probe_or_skip!(
        "stop an interactive shell e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );
    std::fs::write(
        project.path().join("job.sh"),
        "trap 'sleep 1; echo done >ended; exit 0' TERM\ntouch ready\nsleep 300.349 &\nwait\n",
    )
    .unwrap();
    let (pty, mut session) = on_a_terminal(project.path(), data.path(), state.path(), &["run"]);
    let mut out = Vec::new();
    let by = Instant::now() + Duration::from_secs(60);
    let up = pty.read_until(&mut out, by, common::shell_prompt_seen);
    assert!(up, "no prompt: {}", String::from_utf8_lossy(&out));
    pty.send(b"bash job.sh\n");
    let ready = pty.read_until(&mut out, by, |_| project.path().join("ready").exists());
    assert!(ready, "no job: {}", String::from_utf8_lossy(&out));

    let id = session.0.id().to_string();
    let stopping = sbx()
        .args(["session", "stop", "--delay", "100", &id])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sbx session stop");
    // Read to its end, so that nothing the session has left to write keeps it from ending.
    let ended = {
        let by = Instant::now() + Duration::from_secs(50);
        while Instant::now() < by && pty.read_into(&mut out, 300) {}
        wait_until(by, || session.0.try_wait().unwrap().is_some())
    };
    let shown = String::from_utf8_lossy(&out).into_owned();
    assert!(ended, "the shell was still waited for: {shown}");
    let stopped = stopping.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&stopped.stderr);
    assert!(said.contains("stopped session"), "{said}\n{shown}");
    assert_eq!(
        std::fs::read_to_string(project.path().join("ended")).unwrap_or_default(),
        "done\n",
        "what the shell ran was cut short: {shown}"
    );
}

/// Run `sbx <args>` to completion in `project` with isolated data/state, returning its output.
fn sbx_run(project: &Path, data: &Path, state: &Path, args: &[&str]) -> std::process::Output {
    sbx()
        .args(args)
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .env("XDG_STATE_HOME", state)
        .stdin(Stdio::null())
        .output()
        .expect("run sbx")
}

/// Whether the host can launch a sandbox (also warms the userland cache so later launches start
/// promptly, and seeds the project store once).
fn sandbox_probe(project: &Path, data: &Path, state: &Path) -> Output {
    sbx_run(project, data, state, &["run", "--", "true"])
}

/// The session record file for `pid`, once it appears under `<data>/sbx/sessions/`. `None` if it
/// does not show up before the deadline.
///
/// A directory not created yet is waited on; any other failure to read it panics with its cause.
/// Read as "not there", a host fault would be reported as a session that never registered.
fn wait_for_session(data: &Path, pid: u32, deadline: Instant) -> Option<PathBuf> {
    let dir = data.join("sbx").join("sessions");
    let prefix = format!("{pid}-");
    while Instant::now() < deadline {
        match std::fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.unwrap_or_else(|e| panic!("reading {}: {e}", dir.display()));
                    if entry.file_name().to_string_lossy().starts_with(&prefix) {
                        return Some(entry.path());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("reading {}: {e}", dir.display()),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

/// A supervisor killed outright, which puts nothing away and signals nobody, takes its cage with
/// it: bubblewrap is started to die with its parent.
#[test]
fn a_cage_ends_with_the_sbx_that_is_killed() {
    const FP: &str = "300.373";
    let project = TmpDir::prefixed("s", "dies-proj");
    let data = TmpDir::prefixed("s", "dies-data");
    let state = TmpDir::prefixed("s", "dies-state");
    let _sweep = FingerprintCleanup(vec![FP]);
    probe_or_skip!(
        "a killed supervisor e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );
    let mut agent = KillOnDrop(
        sbx()
            .args(["run", "--", "sleep", FP])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sbx run"),
    );
    let pid = agent.0.id();
    assert!(
        wait_until(Instant::now() + Duration::from_secs(60), || {
            any_sleeping_for(FP)
        }),
        "the agent never ran"
    );
    assert_eq!(comm_of(pid), "sbx", "the launch supervises its cage");

    agent.0.kill().expect("kill sbx alone");
    agent.0.wait().expect("reap sbx");
    assert!(
        wait_until(Instant::now() + Duration::from_secs(10), || {
            !any_sleeping_for(FP)
        }),
        "the cage outlived the sbx that supervised it"
    );
}

#[test]
fn stop_tears_down_a_supervised_app_session() {
    // A trusted app with a network allowlist runs supervised: the registered pid is the sbx
    // supervisor, and the cage (bubblewrap + the `sleep`) is its child. `sbx session stop` of that
    // pid must take the whole thing down. Teeth: the in-cage `sleep 300.337` is running before the
    // stop and gone after. The unusual sleep duration is a unique fingerprint in the host's process
    // table.
    let project = TmpDir::prefixed("s", "sup-proj");
    let data = TmpDir::prefixed("s", "sup-data");
    let state = TmpDir::prefixed("s", "sup-state");
    // Backstop for an assertion that fails before the stop: the supervisor is killed with `agent`,
    // and the cage is meant to follow it, which is the very property under test.
    let _sweep = FingerprintCleanup(vec!["300.337"]);
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.probe]\n\
         cmd = [\"sleep\", \"300.337\"]\n\
         [app.probe.network]\n\
         mode = \"deny\"\n\
         allow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();

    probe_or_skip!(
        "sbx stop supervised e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );

    // Trust so the app's own allowlist takes effect — otherwise the network field is dropped and
    // the app falls back to the default posture. That one filters too, so it is supervised as well.
    let trusted = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // Launch the app in the background: under the allowlist it registers a session whose pid is the
    // supervisor and supervises the cage running `sleep`. What it says is kept for the failures
    // below: the host has just run a cage, so a session that does not come up is the launch's own.
    let kept = data.path().join("app.stderr");
    let said = || std::fs::read_to_string(&kept).unwrap_or_default();
    let mut agent = KillOnDrop(
        sbx()
            .args(["app", "run", "probe"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&kept).expect("create the app's error file"))
            .spawn()
            .expect("spawn sbx app probe"),
    );
    let pid = agent.0.id();

    assert!(
        wait_for_session(data.path(), pid, Instant::now() + Duration::from_secs(60)).is_some(),
        "the app session never registered: {}",
        said()
    );

    // Confirm this is genuinely the supervised path (the only one with the egress proxy), so the
    // teardown assertion below is testing what it claims to.
    assert!(
        egress_socket_exists(data.path()),
        "expected a per-session egress socket — the fixture did not take the supervised path"
    );

    // Precondition with teeth: the in-cage `sleep` is actually running before we stop.
    assert!(
        wait_until(Instant::now() + Duration::from_secs(30), || {
            any_sleeping_for("300.337")
        }),
        "the cage's sleep never started: {}",
        said()
    );

    // Stop the session by its pid.
    let stopped = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", &pid.to_string()],
    );
    assert!(
        stopped.status.success(),
        "sbx session stop must exit 0: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );

    // The supervisor exits (reap its zombie so it is truly gone), and the cage follows it down: no
    // `sleep 300.337` is left orphaned in the host's process table. The wait is bounded, so a
    // supervisor that outlives its stop fails the test instead of holding the suite.
    assert!(
        wait_until(Instant::now() + Duration::from_secs(20), || {
            agent
                .0
                .try_wait()
                .expect("waiting on the supervisor")
                .is_some()
        }),
        "the supervisor outlived `sbx session stop`"
    );
    assert!(
        wait_until(Instant::now() + Duration::from_secs(10), || {
            !any_sleeping_for("300.337")
        }),
        "the cage's `sleep` was orphaned — stopping the supervisor did not tear the cage down"
    );

    // The stopped session no longer appears in `sbx session ls` (its record was reaped).
    let ls = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "ls"],
    );
    assert!(
        ls.status.success() && !lists_pid(&String::from_utf8_lossy(&ls.stdout), pid),
        "the stopped session still shows in `sbx session ls`, or it was not listed at all: {}{}",
        String::from_utf8_lossy(&ls.stdout),
        String::from_utf8_lossy(&ls.stderr)
    );
}

#[test]
fn stop_all_stops_every_session() {
    // `sbx session stop --all` must tear down *every* live session at once, not just one. Two background
    // agents are started with `--detach` (so each is a first-class registry session); a single
    // `sbx session stop --all` must leave neither running. The unusual sleep durations are unique
    // fingerprints in the host's process table. Both apps use the default posture, which keeps the
    // fixture to one provisioning and is enough to prove the fan-out — the teardown itself is
    // covered by `stop_tears_down_a_supervised_app_session`.
    let project = TmpDir::prefixed("s", "all-proj");
    let data = TmpDir::prefixed("s", "all-data");
    let state = TmpDir::prefixed("s", "all-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.one]\n\
         cmd = [\"sleep\", \"300.341\"]\n\
         [app.two]\n\
         cmd = [\"sleep\", \"300.342\"]\n",
    )
    .unwrap();

    probe_or_skip!(
        "sbx stop --all e2e",
        sandbox_probe(project.path(), data.path(), state.path())
    );
    let trusted = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // Backstop: SIGKILL either agent if an assertion panics before `sbx session stop --all` runs (a detached
    // daemon is reparented to init and cannot be reaped by the test).
    let _cleanup = FingerprintCleanup(vec!["300.341", "300.342"]);

    // Start two background sessions with `--detach`; each returns once its cage is ready, printing
    // its session pid.
    let mut pids = Vec::new();
    for app in ["one", "two"] {
        let started = sbx_run(
            project.path(),
            data.path(),
            state.path(),
            &["app", "run", app, "--detach"],
        );
        assert!(
            started.status.success(),
            "sbx app run {app} --detach must exit 0: {}",
            String::from_utf8_lossy(&started.stderr)
        );
        let pid = parse_detach_pid(&started.stderr).unwrap_or_else(|| {
            panic!(
                "could not parse the detached session id from: {}",
                String::from_utf8_lossy(&started.stderr)
            )
        });
        pids.push(pid);
    }

    // Both agents are running before the stop.
    assert!(
        wait_until(Instant::now() + Duration::from_secs(30), || {
            any_sleeping_for("300.341") && any_sleeping_for("300.342")
        }),
        "both detached agents should be running before `sbx session stop --all`"
    );

    // `sbx session ls` lists both sessions.
    let ls = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "ls"],
    );
    let listing = String::from_utf8_lossy(&ls.stdout);
    for pid in &pids {
        assert!(
            lists_pid(&listing, *pid),
            "session {pid} should be listed before stop:\n{listing}"
        );
    }

    // One command stops them all.
    let stopped = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", "--all"],
    );
    assert!(
        stopped.status.success(),
        "sbx session stop --all must exit 0: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );

    // Neither cage is left running.
    assert!(
        wait_until(Instant::now() + Duration::from_secs(10), || {
            !any_sleeping_for("300.341") && !any_sleeping_for("300.342")
        }),
        "`sbx session stop --all` left an agent running"
    );

    // And `sbx session ls` no longer lists either (records reaped).
    let ls = sbx_run(
        project.path(),
        data.path(),
        state.path(),
        &["session", "ls"],
    );
    assert!(
        ls.status.success(),
        "`sbx session ls` failed: {}",
        String::from_utf8_lossy(&ls.stderr)
    );
    let listing = String::from_utf8_lossy(&ls.stdout);
    for pid in &pids {
        assert!(
            !lists_pid(&listing, *pid),
            "session {pid} still shows in `sbx session ls` after stop --all:\n{listing}"
        );
    }
}

/// The fingerprints are bare numbers. Matched as a substring of every command line on the machine,
/// `300.399` would be found in `sleep 1300.399`: a test run would signal a process of the
/// developer's that has nothing to do with it, and the liveness assertions would read it as one of
/// the cage's agents still running. The match is argument by argument, against an argv that must be
/// exactly `sleep <fingerprint>`.
///
/// The fingerprint here is its own, shared with no other test in this binary: the harness runs the
/// tests on parallel threads, so a `sleep` spawned under one of the e2e fingerprints would be seen
/// as a surviving agent by that e2e's liveness assertions, and swept by its `FingerprintCleanup`.
#[test]
fn the_fingerprint_sweep_matches_a_whole_argv_and_not_a_substring_of_one() {
    // Both are killed and reaped however the test ends: a failed assertion that left them would
    // leave two `sleep`s behind for minutes, holding the harness's output pipe.
    let neighbour = KillOnDrop(
        Command::new("sleep")
            .arg("1300.399")
            .spawn()
            .expect("spawn the neighbour"),
    );
    let ours = KillOnDrop(
        Command::new("sleep")
            .arg("300.399")
            .spawn()
            .expect("spawn the fingerprinted process"),
    );
    let (ours_pid, neighbour_pid) = (ours.0.id() as i32, neighbour.0.id() as i32);
    // Both are up before either is looked for.
    assert!(
        wait_until(Instant::now() + Duration::from_secs(5), || {
            pids_sleeping_for("300.399").contains(&ours_pid)
        }),
        "the fingerprinted process was never listed"
    );

    let matched = pids_sleeping_for("300.399");
    assert!(
        matched.contains(&ours_pid),
        "the fingerprinted process must be found: {matched:?}"
    );
    assert!(
        !matched.contains(&neighbour_pid),
        "a longer number containing the fingerprint is somebody else's process: {matched:?}"
    );
}

/// The sweep a teardown runs kills the fingerprinted process and spares a neighbour whose argument
/// only contains the fingerprint's digits. Its fingerprint is its own, for the reason the test above
/// gives.
#[test]
fn the_fingerprint_kill_ends_the_fingerprinted_process_and_spares_its_neighbour() {
    use std::os::unix::process::ExitStatusExt;

    let mut neighbour = KillOnDrop(
        Command::new("sleep")
            .arg("1300.398")
            .spawn()
            .expect("spawn the neighbour"),
    );
    let mut ours = KillOnDrop(
        Command::new("sleep")
            .arg("300.398")
            .spawn()
            .expect("spawn the fingerprinted process"),
    );
    let pid = ours.0.id() as i32;
    assert!(
        wait_until(Instant::now() + Duration::from_secs(5), || {
            pids_sleeping_for("300.398").contains(&pid)
        }),
        "the fingerprinted process was never listed"
    );

    kill_sleeping_for("300.398");

    let mut ended = None;
    assert!(
        wait_until(Instant::now() + Duration::from_secs(5), || {
            ended = ours
                .0
                .try_wait()
                .expect("waiting on the fingerprinted process");
            ended.is_some()
        }),
        "the fingerprinted process outlived the sweep"
    );
    assert_eq!(
        ended.and_then(|status| status.signal()),
        Some(libc::SIGKILL)
    );
    assert!(
        neighbour
            .0
            .try_wait()
            .expect("waiting on the neighbour")
            .is_none(),
        "the sweep killed a process whose argument only contains the fingerprint"
    );
}

/// A session is listed when a row carries its pid as a column, and not when the pid is only part of
/// a longer number in the listing.
#[test]
fn a_pid_is_listed_as_a_column_and_not_as_part_of_another_number() {
    let listing = "NAME       KIND  MODE      PID   AGE  PROJECT\n\
                   sbx-proj-1 run   detached  1234  3s   /tmp/p\n";
    assert!(lists_pid(listing, 1234));
    assert!(!lists_pid(listing, 123), "123 is only part of 1234");
    assert!(!lists_pid(listing, 34), "34 is only part of 1234");
}

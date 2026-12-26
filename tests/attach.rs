//! Integration tests for `sbx session attach`.
//!
//! The headline property: attaching to a running **app** (agent) session drops a new interactive
//! shell into the agent's *isolated* home — not the project's shared home — so "attach to a running
//! agent" really means the same environment it works in. Driven through a pty (attach, like
//! `shell`, needs a controlling terminal). Skipped, not failed, where the host cannot sandbox.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::pty::{Pty, Reaped};

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn sbx() -> Command {
    // The global config and the trust store come from fixed empty directories under the test tree
    // ([`common::isolated_sbx`]), so an e2e never depends on the developer's `~/.config/sbx` or on
    // their trust markers, which the app launch below looks its project config up in. No test here
    // writes either, so the shared directories are race-free.
    common::isolated_sbx("")
}

#[test]
fn attach_to_an_unknown_id_reports_and_exits_two() {
    // No tty needed: `attach` resolves the target before the terminal check, so an unknown id is a
    // clean exit-2 with a pointer to `sbx session ls` — never a panic or a misparse of garbage.
    let data = TmpDir::prefixed("a", "noid");
    for id in ["999999", "not-a-pid"] {
        let out = sbx()
            .arg("session")
            .arg("attach")
            .arg(id)
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .output()
            .expect("spawn sbx session attach");
        assert_eq!(
            out.status.code(),
            Some(2),
            "attach to a missing id must exit 2 ({id})"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("no live session")
                && String::from_utf8_lossy(&out.stderr).contains("`sbx session ls`"),
            "missing-id message: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Whether the host can launch a sandbox (also warms the userland cache so later launches start
/// promptly, and creates the project's default home).
fn sandbox_probe(project: &Path, data: &Path) -> Output {
    sbx()
        .arg("run")
        .arg("--")
        .arg("true")
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx run")
}

/// The session record file for `pid`, once it appears under `<data>/sbx/sessions/` (the launch
/// registers it after seeding). `None` if it does not show up before the deadline.
fn wait_for_session(data: &Path, pid: u32, deadline: Instant) -> Option<PathBuf> {
    let dir = data.join("sbx").join("sessions");
    let prefix = format!("{pid}-");
    while Instant::now() < deadline {
        // Absent until the first session registers; once there, an entry that cannot be read is an
        // error to report rather than a reason to keep waiting.
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries {
                let entry =
                    entry.unwrap_or_else(|e| panic!("{} cannot be read: {e}", dir.display()));
                if entry.file_name().to_string_lossy().starts_with(&prefix) {
                    return Some(entry.path());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

/// Drive an interactive `sbx session attach <pid>` through a pty: wait for the shell's prompt, send
/// `script`, and read until the session ends or the deadline. Returns the captured output.
fn drive_attach(pid: u32, data: &Path, script: &[u8]) -> String {
    let mut pty = Pty::open(None);
    let _child = Reaped(
        sbx()
            .arg("session")
            .arg("attach")
            .arg(pid.to_string())
            .env("XDG_DATA_HOME", data)
            .stdin(pty.stdio())
            .stdout(pty.stdio())
            .stderr(pty.stdio())
            .spawn()
            .expect("spawn sbx session attach"),
    );
    pty.release_slave();

    let mut out = Vec::new();
    // Generous: the setns join into a live cage plus the in-cage shell startup can be slow under
    // heavy parallel load (the whole test suite). It is not what made this test flaky — a run that
    // never sent its script had seen the whole prompt and not recognised it, which is what
    // `common::shell_prompt_seen` now answers in one place.
    let deadline = Instant::now() + Duration::from_secs(120);
    // Readiness is "a prompt appeared": see `common::shell_prompt_seen` for why the last
    // character is `$` or `#` and never only one of the two. An attach refused before any shell
    // started prints no prompt, and what it printed is handed back for the caller to read.
    if pty.read_until(&mut out, deadline, common::shell_prompt_seen) {
        pty.send(script);
        pty.read_until(&mut out, deadline, |_| false);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn attach_to_a_running_app_lands_in_the_apps_isolated_home() {
    // A running `sbx app` agent uses its own isolated home. `sbx session attach <pid>` must drop the new
    // shell into THAT home, not the project's shared one — the property that makes attaching to a
    // running agent mean "the same environment". Teeth: a marker the attached shell writes to
    // `$HOME` must land in the app's home (`<data>/apps/probe/home`) and NOT in the project's
    // default home (which the warm-up launch created). A naive attach would use the project home
    // and fail both halves.
    let project = TmpDir::prefixed("a", "proj");
    let data = TmpDir::prefixed("a", "data");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.probe]\ncmd = [\"sleep\", \"300.381\"]\n",
    )
    .unwrap();

    probe_or_skip!(
        "sbx attach app e2e",
        sandbox_probe(project.path(), data.path())
    );

    // The agent's `sleep` carries a fingerprint unique across the suites ([`common::procs`]), so the
    // sweep that backs the kill below, for a panic before it, signals nothing but this cage's. Five
    // minutes outlast the registration and attach waits, and bound what a test binary killed
    // outright, which runs no sweep, leaves behind.
    let _sweep = common::procs::FingerprintCleanup(vec!["300.381"]);
    // Launch the app in the background: it registers a global-app session under the spawned pid,
    // which supervises the cage running `sleep`.
    let mut agent = sbx()
        .arg("app")
        .arg("run")
        .arg("probe")
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sbx app probe");
    let pid = agent.id();

    // The probe above has shown this host can build a cage, so a session that never registers is
    // a failure of the launch, not a host that cannot sandbox. The wait is the one `drive_attach`
    // allows a shell, so a slow runner is not mistaken for that failure.
    let waited = Instant::now();
    let record = wait_for_session(data.path(), pid, waited + Duration::from_secs(120));
    if record.is_none() {
        let _ = agent.kill();
        let _ = agent.wait();
        panic!(
            "the app session {pid} never registered within {:?}, on a host the probe showed can sandbox",
            waited.elapsed()
        );
    }

    // Attach and have the shell drop a marker into its $HOME.
    //
    // A session record appears as soon as the launch registers it, but a cage only becomes
    // *enterable* once a process is running inside its namespaces — and the app's first launch
    // provisions its toolset before it ever reaches `sleep`. That gap is startup, not a defect, so
    // retry across it — and only across it: any other attach failure still fails on the first try.
    let attachable_by = Instant::now() + Duration::from_secs(60);
    let log = loop {
        // `$HOME` is echoed before the write so a failure says *where* the marker went: without
        // it, the assertion can only report that the file is absent from where it was expected,
        // which is the one thing already known.
        let log = drive_attach(
            pid,
            data.path(),
            b"echo \"ATTACH_HOME=[$HOME]\"\nprintf done > \"$HOME/ATTACH_OK\"\nexit\n",
        );
        if !log.contains("has no live process to enter") || Instant::now() >= attachable_by {
            break log;
        }
        std::thread::sleep(Duration::from_millis(500));
    };

    let app_home_marker = data.path().join("sbx/apps/probe/home/ATTACH_OK");
    // Allow a brief window for the in-cage write to become observable on the host-bound home after
    // the attached shell exits — a slow flush under load must not flake the assertion. The marker
    // lives in the app's persistent home, so it survives killing the agent below.
    let poll_until = Instant::now() + Duration::from_secs(15);
    while !app_home_marker.exists() && Instant::now() < poll_until {
        std::thread::sleep(Duration::from_millis(200));
    }

    let _ = agent.kill();
    let _ = agent.wait();

    // On failure, say what the host actually holds: which of the two candidate homes exists, and
    // what each contains. The shell's own `$HOME` is in `log`, so the two sides can be compared.
    let survey = |label: &str, dir: &std::path::Path| {
        let listing = std::fs::read_dir(dir).map_or_else(
            |e| format!("<unreadable: {e}>"),
            |entries| {
                let mut names: Vec<String> = entries
                    .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
                    .collect();
                names.sort();
                if names.is_empty() {
                    "<empty>".to_string()
                } else {
                    names.join(", ")
                }
            },
        );
        format!("{label} {}: {listing}", dir.display())
    };
    assert!(
        app_home_marker.exists(),
        "the attached shell did not land in the app's isolated home ({app_home_marker:?})\n{}\n{}\n{log}",
        survey("app home", &data.path().join("sbx/apps/probe/home")),
        survey("apps dir", &data.path().join("sbx/apps")),
    );

    // Teeth: the project's default home (created by the warm-up `sbx run -- true`) must NOT have
    // received the marker — proving attach reproduced the app's home, not the project's.
    // Read loudly, and required to name at least one home: a check over nothing would pass however
    // attach behaved, and an unreadable or renamed directory reads as nothing.
    let projects = data.path().join("sbx/projects");
    let project_homes: Vec<PathBuf> = std::fs::read_dir(&projects)
        .unwrap_or_else(|e| panic!("{} cannot be read: {e}", projects.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|e| panic!("{} cannot be read: {e}", projects.display()))
                .path()
                .join("home")
        })
        .filter(|home| home.is_dir())
        .collect();
    assert!(
        !project_homes.is_empty(),
        "the warm-up launch left no project home under {}, so the check below would hold of nothing",
        projects.display()
    );
    for home in &project_homes {
        let m = home.join("ATTACH_OK");
        assert!(
            !m.exists(),
            "the marker landed in the project's shared home — attach used the wrong runtime: {m:?}\n{log}"
        );
    }
}

/// A command attached without a terminal ends with the `sbx session attach` that ran it, however
/// that one is stopped: it is in a session of its own, which no signal sent to sbx reaches. And a
/// session with `[proc]` rules has its attach say that they do not cover what it runs.
#[test]
fn an_attached_command_ends_with_its_client_and_is_told_what_does_not_cover_it() {
    let (project, data) = (TmpDir::prefixed("a", "tie"), TmpDir::prefixed("a", "data"));
    probe_or_skip!(
        "attach without a terminal",
        sandbox_probe(project.path(), data.path())
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    let agent = |config: &str, secs: &str| {
        let child = sbx()
            .args(["run", "--config", config, "--", "sleep", secs])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the session");
        let child = Reaped(child);
        wait_for_session(data.path(), child.0.id(), deadline).expect("the session registers");
        assert!(
            common::procs::wait_until(deadline, || common::procs::any_sleeping_for(secs)),
            "the agent runs"
        );
        child
    };
    let attach = |pid: u32, command: &[&str]| {
        let mut sbx = sbx();
        sbx.args(["session", "attach", &pid.to_string(), "--"])
            .args(command)
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        sbx
    };

    let plain = agent("network = \"none\"", "300.617");
    let mut client = attach(plain.0.id(), &["sleep", "300.618"])
        .spawn()
        .expect("spawn the attach");
    let started =
        common::procs::wait_until(deadline, || common::procs::any_sleeping_for("300.618"));
    // SAFETY: the client this test spawned and has not reaped.
    unsafe { libc::kill(client.id() as libc::pid_t, libc::SIGTERM) };
    let _ = client.wait();
    let soon = Instant::now() + Duration::from_secs(10);
    let ended = common::procs::wait_until(soon, || !common::procs::any_sleeping_for("300.618"));
    common::procs::kill_sleeping_for("300.618");
    assert!(started && ended, "started {started}, ended {ended}");
    let said = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
    let quiet = attach(plain.0.id(), &["true"]).output().expect("attach");
    assert!(
        quiet.status.success() && !said(&quiet).contains("[proc]"),
        "no rule to be outside of: {}",
        said(&quiet)
    );

    let filtered = agent(
        "network = \"none\"\nproc = { mode = \"enforce\", deny = [\"uname\"] }",
        "300.619",
    );
    let warned = attach(filtered.0.id(), &["true"]).output().expect("attach");
    assert!(
        warned.status.success() && said(&warned).contains("not what you run here"),
        "the rules it is outside of are named: {}",
        said(&warned)
    );
}

/// What the agent leaves running does not stand between an attach and the session: one whose
/// environment tells nothing is passed over, and one with an environment of its own does not lend
/// it to the command. The agent's is the one it gets, and another's only where the agent has none.
#[test]
fn an_attach_takes_the_environment_of_the_agent_and_not_of_what_it_left_running() {
    let (project, data) = (TmpDir::prefixed("a", "left"), TmpDir::prefixed("a", "data"));
    probe_or_skip!(
        "attach beside what the agent left running",
        sandbox_probe(project.path(), data.path())
    );
    let _sweep = common::procs::FingerprintCleanup(vec![
        "300.621", "300.622", "300.623", "300.624", "300.625",
    ]);
    let deadline = Instant::now() + Duration::from_secs(120);
    // What is left is left by a shell that exits, so the cage's first process takes it over: beside
    // the agent and started after it, as a daemon is.
    for (script, secs, from) in [
        (
            "export FROM=agent; S=$(command -v sleep); \
             (env -i FROM=left $S 300.622 &); (env -i $S 300.623 &); exec $S 300.621",
            &["300.621", "300.622", "300.623"][..],
            "agent\n",
        ),
        (
            "S=$(command -v sleep); (FROM=left $S 300.625 &); exec env -i $S 300.624",
            &["300.624", "300.625"][..],
            "left\n",
        ),
    ] {
        let child = sbx()
            .args(["run", "--config", "network = \"none\"", "--", "sh", "-c"])
            .arg(script)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the session");
        let child = Reaped(child);
        wait_for_session(data.path(), child.0.id(), deadline).expect("the session registers");
        let all = || secs.iter().all(|s| common::procs::any_sleeping_for(s));
        assert!(common::procs::wait_until(deadline, all), "all of them run");

        let attached = sbx()
            .args(["session", "attach", &child.0.id().to_string(), "--"])
            .args(["bash", "-c", "echo \"$FROM\""])
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .output()
            .expect("attach");
        let said = String::from_utf8_lossy(&attached.stderr);
        assert!(attached.status.success(), "{said}");
        assert_eq!(String::from_utf8_lossy(&attached.stdout), from, "{said}");
    }
}

/// The prompt a cage whose user is root prints counts as a prompt.
///
/// The two transcripts are real: the first is what a hosted runner produced when this suite's
/// sibling in `tests/run.rs` failed — the shell was up and waiting, and the wait for it did not
/// recognise the line, so the script was never written and the failure read as a shell that never
/// came up. The second is the attach banner alone, which is what the wait sees before any shell
/// has spoken; a predicate that answered "ready" to it would send the script into nothing. The
/// third is what an interactive launch prints before its shell, a flake reference and a variable
/// among it: a predicate that took either character anywhere fired there, and the script it sent
/// was discarded with the type-ahead when the supervisor took the terminal.
#[test]
fn a_prompt_is_recognised_whichever_character_the_shell_ends_it_with() {
    let banner = "sbx: attaching to session 84845 (run) (a shell in its live cage \u{2014} type exit \
         to leave the agent running)\r\n";
    assert!(
        !common::shell_prompt_seen(banner.as_bytes()),
        "the banner is not a prompt: nothing has been asked of the shell yet"
    );
    // What an interactive launch prints before its shell is up: both characters, and no prompt.
    let launch = "\r\x1b[K'github:NixOS/nixpkgs/4975466d324710c576dc11ad614684e6bd8cad8e#fd'\
         \x1b[0m\x1b[K\r\nsbx: set $SBX_DATA_DIR to a shorter path\r\n";
    assert!(
        !common::shell_prompt_seen(launch.as_bytes()),
        "a launch's own output is not a prompt, whatever characters it carries"
    );
    for prompt in [
        format!("{launch}(sbx-sh-proj-2914738-0) /work/sh-proj$ "),
        format!("{banner}root@runnervm:~/.cache/sbx/test-tmp/r-attach-pro-28391-200# "),
        format!("{banner}(sbx-r-attach-pro-756913-0) /$ "),
        format!("{banner}bash-5.3$ "),
    ] {
        assert!(
            common::shell_prompt_seen(prompt.as_bytes()),
            "a shell that printed a prompt is ready to be driven: {prompt:?}"
        );
    }
}

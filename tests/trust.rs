//! Integration tests for `sbx trust` / `sbx untrust`, exercising the built
//! binary end to end against a redirected trust store.

#[macro_use]
mod common;
use common::fixture::TmpDir;

use std::path::Path;
use std::process::Command;

fn sbx() -> Command {
    // The global config and the default trust store are directories of the test tree
    // ([`common::isolated_sbx`]): a launch that reads the developer's own `~/.config/sbx` measures
    // that machine rather than sbx. Every test here names the trust store it writes, so the default
    // one stays empty, and its own prefix keeps it apart from the suites that only read one.
    common::isolated_sbx("trust-")
}

/// The marker files under a redirected trust store: the entries named as a marker is, by the 64 hex
/// digits of a hash. Not the `.approved` record of what each approved, which sits beside it and
/// goes with it, nor a temporary an atomic write stages beside it, which would stand in for a
/// marker that was never written.
///
/// A store that does not exist holds none. One that cannot be read fails the test instead: read
/// as empty, it would pass every assertion that nothing was trusted.
fn markers(state_home: &Path) -> Vec<std::path::PathBuf> {
    let trusted = state_home.join("sbx/trusted");
    let unreadable = |e: std::io::Error| -> ! {
        panic!("cannot read the trust store {}: {e}", trusted.display())
    };
    let entries = match std::fs::read_dir(&trusted) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => unreadable(e),
    };
    entries
        .map(|e| e.unwrap_or_else(|e| unreadable(e)))
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(|e| e.path())
        .collect()
}

/// How many markers a redirected trust store holds ([`markers`]).
fn marker_count(state_home: &Path) -> usize {
    markers(state_home).len()
}

/// Without a terminal and without `--yes`, `sbx trust` shows what it would grant and records
/// nothing: an unattended run is not an approval.
#[test]
fn trust_without_a_terminal_or_yes_shows_the_contents_and_records_nothing() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"binds = [\"/srv/data\"]\n").unwrap();

    let out = sbx()
        .arg("trust")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sbx trust");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "no terminal, no --yes: refused\n{stderr}"
    );
    assert!(stderr.contains("+binds = [\"/srv/data\"]"), "{stderr}");
    assert!(
        stderr.contains("pass --yes"),
        "the refusal names the way through:\n{stderr}"
    );
    assert_eq!(marker_count(state.path()), 0, "nothing was trusted");
}

/// Run `sbx trust` on `cfg` at a terminal, call `answer` once it asks, and hand back its exit code
/// with what the terminal showed.
fn trust_at_a_terminal(
    cfg: &Path,
    state: &Path,
    answer: impl FnOnce(&common::pty::Pty),
) -> (Option<i32>, String) {
    let mut pty = common::pty::Pty::open(None);
    let mut trust = sbx();
    trust
        .arg("trust")
        .arg(cfg)
        .env("XDG_STATE_HOME", state)
        .stdin(pty.stdio())
        .stderr(pty.stdio())
        .stdout(std::process::Stdio::null());
    let mut child = common::pty::Reaped(trust.spawn().expect("spawn sbx trust"));
    // The command holds copies of the terminal for its streams, and the session ends only once
    // every copy outside the child is closed.
    drop(trust);
    pty.release_slave();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut seen = Vec::new();
    let asked = pty.read_until(&mut seen, deadline, |o| {
        String::from_utf8_lossy(o).contains("trust these contents? [y/N]")
    });
    assert!(asked, "{}", String::from_utf8_lossy(&seen));
    answer(&pty);
    let code = loop {
        if let Some(status) = child.0.try_wait().expect("the command's status") {
            break status.code();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the answer ends the question: {}",
            String::from_utf8_lossy(&seen)
        );
        if !pty.read_into(&mut seen, 50) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    // What it said last is still in the terminal, whose end is the end of the session.
    pty.read_until(&mut seen, deadline, |_| false);
    (code, String::from_utf8_lossy(&seen).into_owned())
}

/// A person approves by typing `y` or `yes`, in any case, and by nothing else: an empty line,
/// another word, a line that is no text and the end of the input all leave the project untrusted.
#[test]
fn only_an_explicit_yes_at_the_terminal_records_trust() {
    for (typed, approves) in [
        (&b"y\n"[..], true),
        (b" YES \n", true),
        (b"\n", false),
        (b"n\n", false),
        (b"yep\n", false),
        (b"\x04", false),
        (b"\xff\n", false),
    ] {
        let (state, proj) = (TmpDir::new("trust"), TmpDir::new("trust"));
        let cfg = proj.path().join(".sbx.toml");
        std::fs::write(&cfg, b"binds = [\"/srv/data\"]\n").unwrap();
        let (code, seen) = trust_at_a_terminal(&cfg, state.path(), |pty| pty.send(typed));
        let case = format!("{}: {seen}", typed.escape_ascii());
        assert_eq!(code, Some(i32::from(!approves)), "{case}");
        assert_eq!(marker_count(state.path()), usize::from(approves), "{case}");
        assert_eq!(seen.contains("not trusting"), !approves, "{case}");
    }
}

/// An approval is of what was shown: a file rewritten while the question stands is not approved by
/// the answer to it.
#[test]
fn a_file_rewritten_during_the_question_is_not_what_was_approved() {
    let (state, proj) = (TmpDir::new("trust"), TmpDir::new("trust"));
    let cfg = proj.path().join(".sbx.toml");
    let shown = "binds = [\"/srv/data\"]\n";
    std::fs::write(&cfg, shown).unwrap();
    let (code, seen) = trust_at_a_terminal(&cfg, state.path(), |pty| {
        std::fs::write(&cfg, "binds = [\"/srv/other\"]\n").unwrap();
        pty.send(b"y\n");
    });
    assert_eq!(code, Some(0), "{seen}");
    assert!(!seen.contains("/srv/other"), "{seen}");
    let verdict = || {
        let mut show = sbx();
        show.args(["trust", "--show"]).arg(&cfg);
        let out = show.env("XDG_STATE_HOME", state.path()).output();
        String::from_utf8_lossy(&out.expect("spawn sbx trust --show").stdout).into_owned()
    };
    let rewritten = verdict();
    assert!(
        rewritten.contains("changed since it was trusted"),
        "{rewritten}"
    );
    std::fs::write(&cfg, shown).unwrap();
    let as_shown = verdict();
    assert!(!as_shown.contains("changed"), "{as_shown}");
}

/// A `y` is an answer where a person was asked: with a pipe in place of the terminal on either
/// side, the question is not put, and a script says `--yes`.
#[test]
fn a_yes_that_comes_through_a_pipe_approves_nothing() {
    use std::io::Write as _;
    for typed in [false, true] {
        let (state, proj) = (TmpDir::new("trust"), TmpDir::new("trust"));
        let cfg = proj.path().join(".sbx.toml");
        std::fs::write(&cfg, b"binds = [\"/srv/data\"]\n").unwrap();
        let pty = common::pty::Pty::open(None);
        let mut trust = sbx();
        trust
            .arg("trust")
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path());
        // Typed at a terminal nobody reads the question on, or piped below one where it would show.
        let code = if typed {
            pty.send(b"y\n");
            let out = trust.stdin(pty.stdio()).output().expect("spawn sbx trust");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("pass --yes"), "{said}");
            out.status.code()
        } else {
            trust
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(pty.stdio());
            let mut child = common::pty::Reaped(trust.spawn().expect("spawn sbx trust"));
            let mut pipe = child.0.stdin.take().expect("piped");
            // The command may have ended without reading it.
            let _ = pipe.write_all(b"y\n");
            drop(pipe);
            child.0.wait().expect("the command's status").code()
        };
        assert_eq!(code, Some(1), "typed: {typed}");
        assert_eq!(marker_count(state.path()), 0, "typed: {typed}");
    }
}

/// An editor can save the file and then fail, so what is said of the file comes from the file: one
/// that was changed is not said to be as it was, and a trusted one is said to need a new approval.
/// Either way the command fails and nothing is trusted.
#[test]
fn an_editor_that_fails_is_not_taken_for_one_that_saved_nothing() {
    for (held, script, left, rearmed) in [
        (Some("gpu = true\n"), ":", "was not edited", false),
        (None, ":", "was not edited", false),
        (
            Some("gpu = true\n"),
            "echo 'gpu = false' > \"$1\"",
            "was changed all the same",
            true,
        ),
        // A config that is gone has nothing to approve again.
        (
            Some("gpu = true\n"),
            "rm \"$1\"",
            "was changed all the same",
            false,
        ),
        (
            None,
            "echo 'gpu = true' > \"$1\"",
            "was changed all the same",
            false,
        ),
    ] {
        let (state, proj) = (TmpDir::new("trust"), TmpDir::new("trust"));
        let run = |args: &[&str]| {
            sbx()
                .args(args)
                .current_dir(proj.path())
                .env("XDG_STATE_HOME", state.path())
                .env_remove("VISUAL")
                .env("EDITOR", "sh ./editor.sh")
                .output()
                .expect("spawn sbx")
        };
        if let Some(held) = held {
            std::fs::write(proj.path().join(".sbx.toml"), held).unwrap();
            assert!(run(&["trust", "--yes"]).status.success());
        }
        let approved = marker_count(state.path());
        std::fs::write(proj.path().join("editor.sh"), format!("{script}\nexit 3\n")).unwrap();
        let out = run(&["config", "edit", "--trust", "--yes"]);
        let said = String::from_utf8_lossy(&out.stderr);
        let case = format!("{held:?}, `{script}`:\n{said}");
        assert_eq!(out.status.code(), Some(1), "{case}");
        assert!(said.contains("failed (exit status: 3)"), "{case}");
        assert!(
            said.contains(&format!("{left}, and nothing was trusted")),
            "{case}"
        );
        assert_eq!(said.contains("re-armed the trust gate"), rearmed, "{case}");
        assert_eq!(marker_count(state.path()), approved, "{case}");
    }
}

/// The scenario the review exists for, end to end: a trusted config gains a bind it was not
/// approved with; the launch-time warning names the path, and the re-approval shows the line.
#[test]
fn re_trusting_a_changed_config_shows_the_added_line_only() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"network = \"none\"\n").unwrap();
    let trust = || {
        sbx()
            .args(["trust", "--yes"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust")
    };
    assert!(trust().status.success());

    std::fs::write(&cfg, b"network = \"none\"\nbinds = [\"/srv/decoy\"]\n").unwrap();
    let show = sbx()
        .args(["config", "show"])
        .current_dir(proj.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx config show");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&show.stdout),
        String::from_utf8_lossy(&show.stderr)
    );
    assert!(
        text.contains("dropping 1 bind(s) (/srv/decoy)"),
        "the dropped bind is named:\n{text}"
    );

    let again = trust();
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success(), "{stderr}");
    assert!(stderr.contains("changed since it was trusted"), "{stderr}");
    assert!(stderr.contains("+binds = [\"/srv/decoy\"]"), "{stderr}");
    assert!(
        !stderr.contains("network = \"none\""),
        "an unchanged line is not shown:\n{stderr}"
    );
}

/// The review leads with what the change grants, in the policy's own terms: a wildcard and a
/// credential are flagged with why, and a reworded comment grants nothing.
#[test]
fn re_trusting_names_each_grant_and_flags_the_risky_ones() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let base = "[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";
    std::fs::write(&cfg, base).unwrap();
    let trust = || {
        sbx()
            .args(["trust", "--yes"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust")
    };
    assert!(trust().status.success());

    std::fs::write(&cfg, format!("# reworded\n{base}")).unwrap();
    let again = trust();
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success(), "{stderr}");
    assert!(stderr.contains("no security field changes"), "{stderr}");

    std::fs::write(
        &cfg,
        "[network]\nmode = \"deny\"\nallow = [\"example.com\", \"*.amazonaws.com\"]\n\n\
         [secret.\"api.example.com\"]\nfrom = \"env://TOKEN\"\nheader = \"Authorization\"\n\
         type = \"bearer\"\n",
    )
    .unwrap();
    let again = trust();
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "!! secret: https://api.example.com (Authorization) — a credential is injected here"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("!  network: allow https://*.amazonaws.com — every subdomain"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("allow https://example.com"),
        "a rule already approved is not a grant:\n{stderr}"
    );
}

#[test]
fn trust_then_untrust_records_and_revokes_a_marker() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"network = \"none\"\n").unwrap();

    assert_eq!(marker_count(state.path()), 0, "no markers before trust");

    let trust = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    assert!(
        trust.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trust.stderr)
    );
    assert_eq!(marker_count(state.path()), 1, "one marker after trust");

    let untrust = sbx()
        .arg("untrust")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx untrust");
    assert!(untrust.status.success(), "untrust should succeed");
    assert_eq!(marker_count(state.path()), 0, "marker gone after untrust");

    // A second untrust is a no-op success that says so.
    let again = sbx()
        .arg("untrust")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx untrust");
    assert!(again.status.success());
    assert!(String::from_utf8_lossy(&again.stdout).contains("was not trusted"));
}

#[test]
fn show_reports_untrusted_then_trusted_then_changed() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"network = \"none\"\n").unwrap();

    let show = |label: &str| {
        let out = sbx()
            .args(["trust", "--show"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust --show");
        assert!(
            out.status.success(),
            "{label}: --show should always succeed"
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    assert!(show("before").contains("untrusted"));

    let trusted = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    assert!(
        trusted.status.success(),
        "{}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    assert!(show("after trust").contains("is trusted"));

    std::fs::write(&cfg, b"network = \"none\"\nbinds = [\"/etc/ssh\"]\n").unwrap();
    let edited = show("after edit");
    assert!(edited.contains("changed since it was trusted"), "{edited}");
    assert!(
        edited.contains("!  binds: /etc/ssh (ro) — readable from the cage"),
        "--show names what approving the change would grant:\n{edited}"
    );
    assert_eq!(marker_count(state.path()), 1, "--show records nothing new");
}

/// A tool a mise file gains is named among the grants, beside the config's own.
#[test]
fn a_tool_a_mise_file_gains_is_named_among_the_grants() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let mise = proj.path().join("mise.toml");
    std::fs::write(&cfg, b"network = \"none\"\n").unwrap();
    std::fs::write(&mise, b"[tools]\nnode = \"20\"\n").unwrap();
    let trust = || {
        sbx()
            .args(["trust", "--yes"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust")
    };
    assert!(trust().status.success());

    std::fs::write(&mise, b"[tools]\nnode = \"22\"\n").unwrap();
    let again = trust();
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success(), "{stderr}");
    assert!(
        stderr.contains("   mise: node@22 — installed for the cage"),
        "{stderr}"
    );
}

/// A mise file that gains a variable and a hook is not a change that touches nothing: both are named
/// in the review, the value left to the diff.
#[test]
fn what_a_mise_file_gains_beside_its_tools_is_named_among_the_grants() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let mise = proj.path().join("mise.toml");
    let tools = "[tools]\nnode = \"20\"\n";
    std::fs::write(&cfg, b"network = \"none\"\n").unwrap();
    std::fs::write(&mise, tools).unwrap();
    let trust = |how: &str| {
        let out = sbx()
            .args(["trust", how])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    trust("--yes");

    let more = "[env]\nLD_PRELOAD = \"x\"\nPLAIN = \"y\"\n[hooks]\nenter = \"true\"\n";
    std::fs::write(&mise, format!("{tools}{more}")).unwrap();
    for how in ["--show", "--yes"] {
        let said = trust(how);
        for line in [
            "!  mise: env.LD_PRELOAD — can change what the cage's programs load, run or reach",
            "!  mise: hooks — can change what the cage's mise loads, runs or sets",
            "   mise: env.PLAIN — set in the cage's environment",
        ] {
            assert!(said.contains(line), "{how}: {line}\n{said}");
        }
        assert!(!said.contains("no security field changes"), "{how}: {said}");
        assert!(!said.contains("mise: node@20"), "{how}: {said}");
    }
}

/// A review with no grant to name tells a change no launch reads from one that takes something
/// away: what a file no longer declares was approved, and is no longer what applies.
#[test]
fn a_change_that_only_takes_away_is_not_said_to_change_nothing() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let mise = proj.path().join("mise.toml");
    let binds = "binds = [\"/opt/tools\"]\n";
    let hooks = "[hooks]\nenter = \"true\"\n";
    let review = |sbx_toml: &str, mise_toml: &str| {
        std::fs::write(&cfg, sbx_toml).unwrap();
        std::fs::write(&mise, mise_toml).unwrap();
        let out = sbx()
            .args(["trust", "--yes"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let (unread, taken) = (
        "  no security field changes\n",
        "  nothing more is granted\n",
    );
    for (sbx_toml, mise_toml, said) in [
        (format!("# why\n{binds}"), hooks.to_string(), unread),
        (binds.to_string(), format!("# why\n{hooks}"), unread),
        (String::new(), hooks.to_string(), taken),
        (binds.to_string(), String::new(), taken),
        (
            format!("{binds}timezone = \"UTC\"\n"),
            hooks.to_string(),
            taken,
        ),
    ] {
        review(binds, hooks);
        let got = review(&sbx_toml, &mise_toml);
        assert!(got.contains(said), "{sbx_toml:?} {mise_toml:?}\n{got}");
        let other = if said == taken { unread } else { taken };
        assert!(!got.contains(other), "{sbx_toml:?} {mise_toml:?}\n{got}");
    }

    // With no approved contents to say the same as, a first approval that brings nothing says that.
    let untouched = TmpDir::new("trust");
    let own_pool = "[apps]\nread_project_pool = false\n";
    std::fs::write(untouched.path().join(".sbx.toml"), own_pool).unwrap();
    let out = sbx()
        .args(["trust", "--show"])
        .current_dir(untouched.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust --show");
    let got = String::from_utf8_lossy(&out.stdout);
    assert!(got.contains(taken) && !got.contains(unread), "{got}");
}

/// A sops file a config names decides which keys the host's `sops` asks for, so one that changed is
/// named in the review though the config names it as it did.
#[test]
fn a_sops_file_that_changes_is_named_among_the_grants() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let sops = proj.path().join("s.yaml");
    std::fs::write(
        &cfg,
        "[secret.\"api.example.com\"]\nfrom = \"sops://s.yaml#k\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    )
    .unwrap();
    let review = |contents: &str| {
        std::fs::write(&sops, contents).unwrap();
        let out = sbx()
            .args(["trust", "--yes"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let first = review("k: one\n");
    assert!(
        first.contains("  !  sops: s.yaml — the host's sops decrypts it"),
        "{first}"
    );
    let again = review("k: two\n");
    assert!(
        again.contains("  !  sops: s.yaml — its values, or the keys"),
        "{again}"
    );
    assert!(!again.contains("  secret: "), "{again}");
}

/// A write trusted as it lands may not extend the trust to a file nobody approved, and says so
/// before it writes: the project stays as it was, and approved. One that only lets go of a file is
/// trusted as any other.
#[test]
fn a_trusted_write_covers_no_file_that_was_not_approved() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let run = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .current_dir(proj.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx");
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        (
            out.status.code(),
            said + &String::from_utf8_lossy(&out.stderr),
        )
    };
    let trusted = || run(&["trust", "--show"]).1.contains("is trusted");
    let base = "binds = [\"/opt/tools\"]\n";
    std::fs::write(&cfg, base).unwrap();
    std::fs::write(proj.path().join("dev.toml"), "[env]\nA = \"1\"\n").unwrap();
    std::fs::write(proj.path().join("s.yaml"), "k: one\n").unwrap();
    assert_eq!(run(&["trust", "--yes"]).0, Some(0));

    for (args, file) in [
        (["add", "mise_files", "dev.toml"], "`dev.toml`"),
        (["set", "mise_files", "[\"dev.toml\"]"], "`dev.toml`"),
        (["set", "env.KEY", "sops://s.yaml#k"], "`s.yaml`"),
    ] {
        let (code, said) = run(&["config", args[0], args[1], args[2], "--trust"]);
        assert_eq!(code, Some(1), "{args:?}: {said}");
        for word in [file, "nothing was written", "without `--trust`"] {
            assert!(said.contains(word), "{args:?}: {said}");
        }
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), base, "{args:?}");
        assert!(trusted(), "{args:?}: {said}");
    }

    // One no trust can cover is told as `sbx trust` would tell it.
    let open_to_all = |mode| {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(proj.path().join("dev.toml"), mode).unwrap();
    };
    open_to_all(0o666);
    let (code, said) = run(&["config", "add", "mise_files", "dev.toml", "--trust"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("dev.toml: refusing") && said.contains("nothing was written"),
        "{said}"
    );
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), base);
    open_to_all(0o644);

    // Without the flag the write lands, and the review then shows the file.
    assert_eq!(run(&["config", "add", "mise_files", "dev.toml"]).0, Some(0));
    let (code, said) = run(&["trust", "--yes"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("mise_files: dev.toml"), "{said}");

    // A write that keeps the files as they were approved, then one that lets go of the added one.
    for args in [
        ["add", "binds", "/opt/more"],
        ["rm", "mise_files", "dev.toml"],
    ] {
        let (code, said) = run(&["config", args[0], args[1], args[2], "--trust"]);
        assert_eq!(code, Some(0), "{args:?}: {said}");
        assert!(trusted(), "{args:?}: {said}");
    }
}

#[test]
fn trust_covers_a_sibling_mise_file_and_editing_it_re_arms() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let mise = proj.path().join(".mise.toml");
    std::fs::write(&cfg, b"[env]\nA = \"1\"\n").unwrap();
    std::fs::write(&mise, b"[tools]\nnode = \"20\"\n").unwrap();

    let show = |label: &str| {
        let out = sbx()
            .args(["trust", "--show"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust --show");
        assert!(out.status.success(), "{label}: --show should succeed");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let trusted = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    assert!(
        trusted.status.success(),
        "{}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    assert!(show("after trust").contains("is trusted"));

    // Editing only the mise file must re-arm the gate: trust is the single
    // authority over both declarative inputs.
    std::fs::write(&mise, b"[tools]\nnode = \"22\"\n").unwrap();
    assert!(show("after mise edit").contains("changed since it was trusted"));
}

#[test]
fn trust_refuses_a_world_writable_mise_file() {
    use std::os::unix::fs::PermissionsExt;
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    let mise = proj.path().join(".mise.toml");
    std::fs::write(&cfg, b"x = 1\n").unwrap();
    std::fs::write(&mise, b"[tools]\nnode = \"20\"\n").unwrap();
    std::fs::set_permissions(&mise, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a world-writable mise file must block recording trust: {stderr}"
    );
    assert!(stderr.contains("world-writable"), "{stderr}");
    assert_eq!(marker_count(state.path()), 0, "nothing trusted");
}

/// A path a trust cannot be recorded for is written out: a line break in the project's directory,
/// or in the state directory the store sits under, would start a line that reads as sbx's own. Each
/// refusal `sbx trust` prints for it is a row: the sops files the config names coming to more than
/// their ceiling, a store that cannot be created, and a path that is not valid UTF-8.
#[test]
fn a_path_a_trust_cannot_be_recorded_for_is_written_out() {
    use std::os::unix::ffi::OsStrExt;
    let forged = "sbx: note: forged";
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let project = |name: &[u8]| {
        let dir = proj.path().join(std::ffi::OsStr::from_bytes(name));
        std::fs::create_dir(&dir).expect("a project directory with a line break");
        dir
    };
    // Eight spellings of one 512 KiB file come to the 4 MiB the sops files a config names may
    // total together, and the byte of `tail.enc` goes past it.
    let sops = project(format!("s\n{forged}").as_bytes());
    std::fs::write(sops.join("secret.enc"), vec![b'x'; 512 * 1024]).unwrap();
    std::fs::write(sops.join("tail.enc"), b"x").unwrap();
    let mut refs = String::from("x = [\n");
    for i in 0..8 {
        std::fs::create_dir(sops.join(format!("d{i}"))).unwrap();
        refs.push_str(&format!("  \"sops://d{i}/../secret.enc#k\",\n"));
    }
    std::fs::write(
        sops.join(".sbx.toml"),
        format!("{refs}  \"sops://tail.enc#k\",\n]\n"),
    )
    .unwrap();
    // The store's parent is a regular file, so its `mkdir` is refused whatever the uid.
    let store = project(format!("m\n{forged}").as_bytes());
    let blocked = state.path().join(format!("b\n{forged}"));
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("sbx"), b"not a directory\n").unwrap();
    let mut invalid = format!("u\n{forged}").into_bytes();
    invalid.push(0xff);
    let invalid = project(&invalid);
    for dir in [&store, &invalid] {
        std::fs::write(dir.join(".sbx.toml"), b"x = 1\n").unwrap();
    }

    let failed: Vec<String> = [
        (&sops, state.path().to_path_buf(), "come to more than"),
        (&store, blocked, "cannot write its trust marker under"),
        (&invalid, state.path().to_path_buf(), "not valid UTF-8"),
    ]
    .into_iter()
    .filter_map(|(dir, state_home, phrase)| {
        let out = sbx()
            .arg("trust")
            .arg("--yes")
            .arg(dir.join(".sbx.toml"))
            .env("XDG_STATE_HOME", &state_home)
            .output()
            .expect("spawn sbx trust");
        let err = String::from_utf8_lossy(&out.stderr);
        let told = out.status.code() == Some(1) && err.contains(phrase);
        (!told || err.lines().any(|l| l.starts_with(forged)))
            .then(|| format!("{phrase}: exit {:?}\n{err}", out.status.code()))
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert_eq!(marker_count(state.path()), 0, "nothing trusted");
}

/// A path `sbx trust` or `sbx untrust` reports on is written out: a line break in the directory a
/// config sits in, a project's or the config directory, would start a line that reads as sbx's own.
/// Each report is a row: a trust nobody approved, a file trusted by location under either verb, and
/// a marker that cannot be removed.
#[test]
fn a_path_trust_or_untrust_reports_on_is_written_out() {
    let forged = "sbx: note: forged";
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let config_home = TmpDir::new("trust");
    let project = |name: &str| {
        let dir = proj.path().join(format!("{name}\n{forged}"));
        std::fs::create_dir(&dir).expect("a project directory with a line break");
        let config = dir.join(".sbx.toml");
        std::fs::write(&config, b"x = 1\n").unwrap();
        config
    };
    let declined = project("d");
    let config_dir = config_home.path().join(format!("c\n{forged}"));
    std::fs::create_dir_all(config_dir.join("sbx")).unwrap();
    let global = config_dir.join("sbx/sbx.toml");
    // A directory where the marker was: no `unlink` removes it, whatever the uid.
    let stuck = project("r");
    let out = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&stuck)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let [marker] = markers(state.path()).try_into().expect("one marker");
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();

    let failed: Vec<String> = [
        ("trust", &declined, 1, "not trusting"),
        ("trust", &global, 0, "`sbx trust` is not needed"),
        ("untrust", &global, 0, "there is no marker to revoke"),
        ("untrust", &stuck, 1, "cannot revoke trust for"),
    ]
    .into_iter()
    .filter_map(|(verb, path, code, phrase)| {
        let out = sbx()
            .arg(verb)
            .arg(path)
            .env("XDG_CONFIG_HOME", &config_dir)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr);
        let told = out.status.code() == Some(code) && err.contains(phrase);
        (!told || err.lines().any(|l| l.starts_with(forged)))
            .then(|| format!("{verb} {phrase}: exit {:?}\n{err}", out.status.code()))
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A refusal quotes the path a project's `.sbx.toml` names, and the project chose every byte of
/// it. `sbx trust` prints that refusal before any review, so a name carrying an escape sequence or
/// a right-to-left override must reach the terminal written out rather than obeyed.
#[test]
fn a_refusal_prints_the_path_a_project_names_in_a_form_that_drives_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, "[env]\nX = \"sops://evil\\u001b[2J\\u202e.yaml\"\n").unwrap();
    let sops = proj.path().join("evil\u{1b}[2J\u{202e}.yaml");
    std::fs::write(&sops, b"a: 1\n").unwrap();
    std::fs::set_permissions(&sops, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("world-writable"), "{stderr}");
    assert!(
        stderr.contains("evil\\x1b[2J\\u{202e}.yaml"),
        "the path is shown as written: {stderr:?}"
    );
    assert!(
        !stderr.contains('\u{1b}') && !stderr.contains('\u{202e}'),
        "the refusal carries what the project wrote into it: {stderr:?}"
    );
    assert_eq!(marker_count(state.path()), 0, "nothing trusted");
}

#[test]
fn trust_refuses_a_world_writable_config() {
    use std::os::unix::fs::PermissionsExt;
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"x = 1\n").unwrap();
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a world-writable config must be refused: {stderr}"
    );
    assert!(stderr.contains("world-writable"), "{stderr}");
    assert_eq!(marker_count(state.path()), 0, "nothing trusted");
}

#[test]
fn an_unresolvable_store_is_a_hard_failure() {
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"x = 1\n").unwrap();

    // A relative XDG_STATE_HOME must be ignored (never resolved against the cwd);
    // with HOME also cleared there is no absolute base, so trust must fail loudly
    // rather than write a marker somewhere unexpected.
    let cwd = TmpDir::new("trust");
    let out = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .current_dir(cwd.path())
        .env("XDG_STATE_HOME", "relative/state")
        .env_remove("HOME")
        .output()
        .expect("spawn sbx trust");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("cannot locate the trust store"), "{stderr}");
    assert!(
        !cwd.path().join("relative").exists(),
        "nothing is written under the relative path"
    );
}

/// A rule write that changes nothing leaves the project trusted, whatever its line endings, and
/// with a byte-order mark as without.
///
/// `Written` carries the document text on a no-op as well, and that text is `toml_edit`'s rendering
/// rather than the bytes on disk: it normalises CRLF to LF and drops a byte-order mark. Attesting
/// to it after a no-op would record a marker for a file that was never written, so the next launch
/// would read the project as changed since it was trusted and drop every security field, and every
/// later `--local` write would be refused until `sbx trust` is run again. All of it on a command
/// that prints "no change" and leaves the file byte-identical.
#[test]
fn a_rule_write_that_changes_nothing_leaves_the_project_trusted() {
    for (label, bytes) in [
        (
            "CRLF",
            b"[network]\r\nmode = \"deny\"\r\nallow = [\"a.example.test\"]\r\n".to_vec(),
        ),
        (
            "LF",
            b"[network]\nmode = \"deny\"\nallow = [\"a.example.test\"]\n".to_vec(),
        ),
        (
            "byte-order mark",
            b"\xef\xbb\xbf[network]\nmode = \"deny\"\nallow = [\"a.example.test\"]\n".to_vec(),
        ),
    ] {
        let state = TmpDir::new("trust");
        let data = TmpDir::new("trust");
        let proj = TmpDir::new("trust");
        let cfg = proj.path().join(".sbx.toml");
        std::fs::write(&cfg, &bytes).unwrap();

        let trusted = sbx()
            .arg("trust")
            .arg("--yes")
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust");
        assert!(trusted.status.success(), "{label}: trust failed");

        let again = sbx()
            .args(["net", "allow", "a.example.test", "--local"])
            .current_dir(proj.path())
            .env("XDG_STATE_HOME", state.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx net allow");
        let said = String::from_utf8_lossy(&again.stdout).into_owned()
            + &String::from_utf8_lossy(&again.stderr);
        assert!(again.status.success(), "{label}: {said}");
        assert!(
            said.contains("no change"),
            "{label}: the rule is already there, so the write is a no-op: {said}"
        );
        assert_eq!(
            std::fs::read(&cfg).unwrap(),
            bytes,
            "{label}: and the file is untouched"
        );

        let show = sbx()
            .args(["trust", "--show"])
            .arg(&cfg)
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust --show");
        let verdict = String::from_utf8_lossy(&show.stdout).into_owned()
            + &String::from_utf8_lossy(&show.stderr);
        assert!(
            verdict.contains("is trusted"),
            "{label}: a write that changed nothing must not re-arm the gate: {verdict}"
        );
    }
}

/// The files trusted by location are answered, not given a marker.
///
/// The global config and the profiles under `apps/` carry no per-file gate: no reader looks for a
/// marker on either, nor on the bundles and egress groups beside them
/// ([`every_file_trusted_by_location_is_answered_so_by_each_trust_verb`]). If `sbx trust` wrote one
/// anyway and said "trusted", `--show` would then report a verdict about a gate the loader never
/// opens — and "changed since it was trusted" after the next edit of a file whose fields apply as
/// soon as they are read. The editing verbs answer the same way. The witness is a project config in
/// the same run, which still records one.
#[test]
fn a_file_trusted_by_location_is_told_so_rather_than_given_a_marker() {
    let state = TmpDir::new("trust");
    let config = TmpDir::new("trust");
    let sbx_dir = config.path().join("sbx");
    std::fs::create_dir_all(sbx_dir.join("apps")).unwrap();
    let global = sbx_dir.join("sbx.toml");
    std::fs::write(&global, b"network = \"deny\"\n").unwrap();
    let profile = sbx_dir.join("apps/demo.toml");
    std::fs::write(&profile, b"cmd = \"true\"\n").unwrap();

    for path in [&global, &profile] {
        let out = sbx()
            .arg("trust")
            .arg("--yes")
            .arg(path)
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{}: {said}", path.display());
        assert!(
            said.contains("trusted by location"),
            "{}: {said}",
            path.display()
        );
        assert_eq!(
            marker_count(state.path()),
            0,
            "{}: nothing to record",
            path.display()
        );
    }

    // The witness: an ordinary project config still gets its marker.
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    std::fs::write(&cfg, b"network = \"deny\"\n").unwrap();
    let out = sbx()
        .arg("trust")
        .arg("--yes")
        .arg(&cfg)
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    assert!(out.status.success());
    assert_eq!(marker_count(state.path()), 1);
}

/// A config write says that its field waits for trust only where trusting the file would change
/// what a load reads. A key the loader ignores, written under tables the file already held,
/// applies no more once the file is trusted, and the write's own note has named it as ignored; so
/// does a value the loader drops for its type, written over one it already dropped. A key the load
/// reads, and a table the write creates, still wait for trust and say so. Taking a key out answers
/// as writing it would, and prints the note the load gives what is left; taking out what a load
/// reads nothing of, such as an entry it leaves out whole, does not wait for trust either. `set`,
/// `add`, `rm` and `unset` answer alike.
#[test]
fn a_write_the_load_ignores_is_not_said_to_wait_for_trust() {
    let state = TmpDir::new("trust");
    let proj = TmpDir::new("trust");
    let cfg = proj.path().join(".sbx.toml");
    for (start, verb, key, value, waits) in [
        ("gpuu = true\n", "unset", "gpuu", "", false),
        ("gpu = true\n", "unset", "gpu", "", true),
        ("[network]\nalow = 1\n", "unset", "network", "", true),
        (
            "[app.my]\ncmd = \"x\"\n[app.my.contract]\narg = \"--s\"\n",
            "unset",
            "app.my.cmd",
            "",
            true,
        ),
        ("listx = [\"a\"]\n", "rm", "listx", "a", false),
        (
            "[task.\"a b\"]\ncmd = [\"x\"]\n",
            "unset",
            "task.\"a b\"",
            "",
            false,
        ),
        (
            "[task.t]\ndescription = \"x\"\n",
            "unset",
            "task.t",
            "",
            false,
        ),
        ("[task.t]\ncmd = [\"x\"]\n", "unset", "task.t", "", true),
        ("[task.t]\ncmd = [\"x\"]\n", "unset", "task.t.cmd", "", true),
        (
            "[service.s]\nready = { tcp = 80 }\n",
            "unset",
            "service.s",
            "",
            false,
        ),
        ("binds = [\"a\", \"/opt\"]\n", "rm", "binds", "a", false),
        // An entry added where nothing is read yet waits for trust all the same: the global config
        // may bind the broker later, and the list then applies to it.
        (
            "[broker.x]\nallow = [\"a\"]\n",
            "add",
            "broker.x.allow",
            "b",
            true,
        ),
        (
            "[broker.x]\nallow = [\"a\", \"b\"]\n",
            "rm",
            "broker.x.allow",
            "b",
            false,
        ),
        ("binds = [\"/opt\"]\n", "rm", "binds", "/opt", true),
        ("gpu = true\n", "set", "gpuu", "1", false),
        ("listx = [\"a\"]\n", "add", "listx", "b", false),
        ("gpu = true\n", "set", "gpu", "false", true),
        ("gpu = true\n", "set", "network.alow", "x", true),
        ("gpu = true\n", "add", "seccomp.allow", "ptrace", true),
        ("gpu = true\n", "set", "timezone", "UTC", false),
        ("gpu = true\n", "set", "env.FOO", "1", true),
        ("gpu = true\n", "add", "fs.deny", ".env", false),
        ("gpu = true\n", "add", "fs.readonly", "a", false),
        ("gpu = true\n", "set", "fs.scan_max_kb", "64", true),
        ("[fs]\ndeny = [\".env\"]\n", "unset", "fs", "", false),
        ("forward = 80\n", "set", "forward", "81", false),
        ("forward = 80\n", "set", "forward", "[81]", true),
    ] {
        std::fs::write(&cfg, start).unwrap();
        let out = sbx()
            .args(["config", verb, key])
            .args((!value.is_empty()).then_some(value))
            .arg("--local")
            .current_dir(proj.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx config");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{verb} {key}: {said}");
        assert_eq!(
            said.contains("is a security field"),
            waits,
            "{verb} {key} over {start:?}: {said}"
        );
        assert_eq!(
            said.contains("sbx: note: ") && said.contains("ignoring `contract`"),
            key == "app.my.cmd",
            "{verb} {key} over {start:?}: {said}"
        );
        if key == "forward" {
            assert_eq!(
                said.contains("ignoring `forward`"),
                !waits,
                "{verb} {key} over {start:?}: {said}"
            );
        }
    }
}

/// Taking a field trust gates out of a project not approved says that it waits for trust, as its
/// removal changes what a launch reads: the comparison the note is decided on has to hold each
/// field below, one of every gated table a project may carry and every key of `[network]` a load
/// reads there: a group is declared in a file of its own, and `default_methods` is an app's. A
/// field added to the configuration is added here, which a unit test of `sbx config` holds.
#[test]
fn every_gated_field_taken_out_waits_for_trust() {
    let (state, home, proj) = (
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
    );
    std::fs::create_dir_all(home.path().join("sbx")).unwrap();
    let global = "[broker.x]\nsocket = \"/run/x.sock\"\n";
    std::fs::write(home.path().join("sbx/sbx.toml"), global).unwrap();
    let cfg = proj.path().join(".sbx.toml");
    let network = |field: &str| format!("[network]\nmode = \"ask\"\n{field}\n");
    let cases = [
        ("allow_insecure_http", "true"),
        ("audio", "true"),
        ("binds", "[\"/opt\"]"),
        ("distro", "\"oci:docker.io/library/debian:12\""),
        ("forward", "[80]"),
        ("gpu", "true"),
        ("gui", "\"offer\""),
        ("mise_files", "[\"mise.dev.toml\"]"),
        ("network", "\"allow\""),
        ("nixpkgs", "\"nixos-25.05\""),
        ("notify", "\"off\""),
        ("proc", "\"enforce\""),
        ("accepts_fresh_releases", "[\"x\"]"),
    ]
    .map(|(key, value)| (key, format!("{key} = {value}\n")));
    let networks = [
        ("network.mode", ""),
        (
            "network.capture_max_kb",
            "capture = \"bodies\"\ncapture_max_kb = 4",
        ),
        ("network.allow", "allow = [\"a.test\"]"),
        ("network.ask_notice", "ask_notice = false"),
        ("network.ask_timeout", "ask_timeout = \"5s\""),
        ("network.body_max_mb", "body_max_mb = 3"),
        ("network.ca_roots", "ca_roots = false"),
        ("network.capture", "capture = \"headers\""),
        ("network.deny", "deny = [\"a.test\"]"),
        ("network.dns_cache_ttl", "dns_cache_ttl = 5"),
        ("network.http2", "http2 = [\"a.test\"]"),
        ("network.idle_timeout", "idle_timeout = \"5s\""),
        ("network.max_connections", "max_connections = 3"),
        ("network.mute", "mute = [\"a.test\"]"),
        ("network.pool", "pool = false"),
        (
            "network.reserve",
            "reserve = { \"a.test\" = { by = [\"t\"] } }",
        ),
        (
            "network.shared_credential",
            "shared_credential = [[\"a.test\", \"b.test\"]]",
        ),
        ("network.stats", "stats = false"),
        ("network.websocket_secret", "websocket_secret = \"allow\""),
    ]
    .map(|(key, field)| (key, network(field)));
    let secret = "[secret.defaults]\nheader = \"X-A\"\n\
                  [secret.\"a.test\"]\nfrom = \"env://X\"\ntype = \"raw\"\n";
    let task = "[task.defaults]\ntimeout = \"5s\"\n[task.t]\ncmd = [\"x\"]\n";
    let tables = [
        ("app.my", "[app.my]\ncmd = \"x\"\n"),
        ("apps", "[apps]\nshare_install_pools = true\n"),
        (
            "apps.read_project_pool",
            "[apps]\nread_project_pool = true\n",
        ),
        ("broker.x", "[broker.x]\nallow = [\"a\"]\n"),
        (
            "app.my.home_scope",
            "[app.my]\ncmd = \"x\"\nhome_scope = \"project\"\n",
        ),
        (
            "app.my.network.default_methods",
            "[app.my]\ncmd = \"x\"\n[app.my.network]\ndefault_methods = [\"GET\"]\n",
        ),
        ("dbus", "[dbus]\ntalk = [\"a.b\"]\n"),
        ("devices", "[devices]\nallow = [\"/dev/kvm\"]\n"),
        ("env.LD_PRELOAD", "[env]\nLD_PRELOAD = \"/x\"\n"),
        ("flakes.f", "[flakes.f]\nflake = \"{ }\"\n"),
        ("fs.scan_max_kb", "[fs]\ndeny = [\"a\"]\nscan_max_kb = 64\n"),
        (
            "fs.git_writable",
            "[fs]\ndeny = [\"a\"]\ngit_writable = true\n",
        ),
        ("limits.memory_max", "[limits]\nmemory_max = \"1G\"\n"),
        ("observe", "[observe]\nrecord = true\n"),
        ("open.web", "[open.web]\ncmd = [\"x\"]\n"),
        ("packages.jq", "[packages]\njq = \"nix:jq\"\n"),
        ("plugin.x", "[plugin.x]\nenv = { A = \"1\" }\n"),
        ("redact.min_len", "[redact]\nmin_len = 12\n"),
        ("seccomp", "[seccomp]\nallow = [\"ptrace\"]\n"),
        ("secret.\"a.test\"", secret),
        ("secret.defaults", secret),
        ("service.s", "[service.s]\ncmd = [\"x\"]\n"),
        ("ssh_agent", "[ssh_agent]\nallow = [\"k\"]\n"),
        (
            "ssh_agent.confirm",
            "[ssh_agent]\nallow = [\"k\"]\nconfirm = true\n",
        ),
        ("task.defaults.timeout", task),
        ("task.t", task),
    ]
    .map(|(key, text)| (key, text.to_string()));
    let resolvers = ["appimage", "binary", "deb", "tarball"].map(|kind| {
        let text = format!(
            "[packages]\nx = \"{kind}:resolve\"\n[{kind}.x]\nresolve = [\"sh\", \"-c\", \"true\"]\n"
        );
        (format!("{kind}.x"), text)
    });
    let resolvers = resolvers
        .iter()
        .map(|(key, text)| (key.as_str(), text.clone()));
    let cases = cases.into_iter().chain(networks).chain(tables);
    for (key, text) in cases.chain(resolvers) {
        std::fs::write(&cfg, &text).unwrap();
        let out = sbx()
            .args(["config", "unset", key, "--local"])
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx config");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{key}: {err}");
        assert!(
            err.contains("is a security field"),
            "{key} of {text:?}: {err}"
        );
    }
}

/// The file a config verb writes may be one no launch from here reads: what a launch reads here
/// says nothing of it, and a key taken out of it waits for trust as it would over there, even when
/// what is left of it is what the approved project here holds.
#[test]
fn a_key_taken_out_of_another_project_still_waits_for_trust() {
    let (state, proj, other) = (
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
    );
    let cfg = other.path().join(".sbx.toml");
    std::fs::write(&cfg, "gpu = true\nforward = [80]\n").unwrap();
    std::fs::write(proj.path().join(".sbx.toml"), "forward = [80]\n").unwrap();
    let run = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .current_dir(proj.path())
            .env("XDG_STATE_HOME", state.path())
            .output();
        out.expect("spawn sbx")
    };
    assert!(run(&["trust", "--yes"]).status.success());
    let out = run(&["config", "unset", "gpu", "-c", cfg.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("`gpu` is a security field"), "{err}");
}

/// The review says what a launch stops on once the contents are approved, and did not stop on
/// before: over the copy on record when there is one, and over the same contents left untrusted
/// when there is none. `--show` says it too. The refusal a launch met before the approval is not
/// named again, nor one the new contents lift.
#[test]
fn a_review_names_what_the_approval_stops_a_launch_on() {
    const STOPS: &str = "a launch then stops: app `my`: uses a bundle whose `deny` entries";
    let (state, home, proj) = (
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
    );
    let bundles = home.path().join("sbx/bundles");
    std::fs::create_dir_all(&bundles).unwrap();
    std::fs::write(bundles.join("b.toml"), "deny = [\"evil.example\"]\n").unwrap();
    let cfg = proj.path().join(".sbx.toml");
    let sbx = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .arg(&cfg)
            .env("XDG_CONFIG_HOME", home.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx trust");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    let plain = "[app.my]\ncmd = \"true\"\nnetwork = \"allow\"\n";
    let uses = format!("{plain}use = [\"b\"]\n");
    let reworded = format!("# reworded\n{uses}");
    // No copy on record, then over one that did not stop, over one that did, and back.
    for (text, stops) in [
        (&uses, true),
        (&plain.to_string(), false),
        (&uses, true),
        (&reworded, false),
    ] {
        std::fs::write(&cfg, text).unwrap();
        let shown = sbx(&["trust", "--show"]);
        assert_eq!(shown.contains(STOPS), stops, "{text}: {shown}");
        let said = sbx(&["trust", "--yes"]);
        assert_eq!(said.contains(STOPS), stops, "{text}: {said}");
        let lines = said.matches("a launch then stops").count();
        assert_eq!(lines, usize::from(stops), "{text}: {said}");
    }
}

/// `config edit --trust` says once what a launch stops on since the edit: the review says it, as
/// part of what the approval brings, and a note says it only where the review does not. That is a
/// refusal the contents meet whether or not they are approved, or one of contents that need no
/// review or cannot be given one.
#[test]
fn an_edit_that_trusts_names_a_launch_it_stops_once() {
    use std::os::unix::fs::PermissionsExt;
    const REVIEW: &str = "a launch then stops: ";
    const NOTE: &str = "sbx: note: ";
    let bogus = "network = \"bogus\"\n";
    let denny = "[fs]\ndenny = [\".env\"]\n";
    let both = format!("{bogus}{denny}");
    // What the edit saves, what was approved before it, the mode of the project's `mise.toml`, the
    // refusal, and the line that says it.
    for (saved, approved, mise, refusal, said_by) in [
        (bogus, None, 0o644, "policy `bogus`", REVIEW),
        (denny, None, 0o644, "`denny`", NOTE),
        (&both, None, 0o644, "policy `bogus`", REVIEW),
        (&both, None, 0o644, "`denny`", NOTE),
        (bogus, Some(bogus), 0o644, "policy `bogus`", NOTE),
        (bogus, None, 0o666, "policy `bogus`", NOTE),
    ] {
        let (state, home, proj) = (
            TmpDir::new("trust"),
            TmpDir::new("trust"),
            TmpDir::new("trust"),
        );
        let run = |args: &[&str]| {
            let out = sbx()
                .args(args)
                .current_dir(proj.path())
                .env("XDG_CONFIG_HOME", home.path())
                .env("XDG_STATE_HOME", state.path())
                .env("VISUAL", "sh -c 'printf %s \"$SAVED\" > \"$1\"' sh")
                .env("SAVED", saved)
                .output()
                .expect("spawn sbx");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let cfg = proj.path().join(".sbx.toml");
        let tools = proj.path().join("mise.toml");
        std::fs::write(&tools, "").unwrap();
        if let Some(approved) = approved {
            std::fs::write(&cfg, approved).unwrap();
            run(&["trust", "--yes"]);
        }
        std::fs::write(&cfg, "gpu = true\n").unwrap();
        std::fs::set_permissions(&tools, std::fs::Permissions::from_mode(mise)).unwrap();
        let err = run(&["config", "edit", "--trust", "--yes"]);
        let naming: Vec<&str> = err
            .lines()
            .filter(|line| line.contains(refusal) && !line.starts_with('+'))
            .collect();
        assert!(
            matches!(naming[..], [line] if line.contains(said_by)),
            "{saved:?} after {approved:?}, {mise:o}:\n{err}"
        );
    }

    // No review follows: the global config is trusted by its place, and with no state directory
    // there is no store to record a trust in.
    for (scope, stored) in [(&["-g"][..], true), (&[], false)] {
        let (state, home, proj) = (
            TmpDir::new("trust"),
            TmpDir::new("trust"),
            TmpDir::new("trust"),
        );
        let saved = proj.path().join("saved.toml");
        std::fs::write(&saved, bogus).unwrap();
        let mut cmd = sbx();
        cmd.args(["config", "edit", "--trust", "--yes"])
            .args(scope)
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env("VISUAL", format!("cp {}", common::sh(&saved)));
        match stored {
            true => cmd.env("XDG_STATE_HOME", state.path()),
            false => cmd.env_remove("XDG_STATE_HOME").env_remove("HOME"),
        };
        let out = cmd.output().expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr);
        let named = err.lines().filter(|line| line.contains("policy `bogus`"));
        assert!(
            matches!(named.collect::<Vec<_>>()[..], [line] if line.contains(NOTE)),
            "{scope:?}, stored: {stored}:\n{err}"
        );
    }
}

/// A project that filters its network over a global config that has none opens one, and its review
/// says so rather than that no security field changes.
#[test]
fn a_review_names_the_network_a_project_opens_over_none() {
    let (state, home, proj) = (
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
    );
    std::fs::create_dir_all(home.path().join("sbx")).unwrap();
    std::fs::write(home.path().join("sbx/sbx.toml"), "network = \"none\"\n").unwrap();
    for body in ["network = \"deny\"\n", "[network]\nstats = true\n"] {
        std::fs::write(proj.path().join(".sbx.toml"), body).unwrap();
        let out = sbx()
            .args(["trust", "--show"])
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx");
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(said.contains("network: mode = deny — "), "{body}{said}");
        assert!(!said.contains("no security field"), "{body}{said}");
    }
}

/// Each `config` verb that says a file waits for trust prints the command that trusts that very
/// file: run as a shell reads it, from where the verb ran, it records the one marker the file
/// needs. After a `-c` naming another project's config, the project's own `.sbx.toml` stays
/// untrusted, and a space in the path does not split it.
#[test]
fn the_trust_command_a_config_write_prints_trusts_the_file_it_wrote() {
    const GPU: &[&str] = &["set", "gpu", "true"];
    const SAVE: &[&str] = &["set", "gpu", "true", "--trust"];
    const OTHER: &str = "su b/.sbx.toml";
    // The verb's arguments, the file, what it holds before, and whether that was approved.
    for (verb, file, held, approved) in [
        (GPU, OTHER, "", false),
        (&["edit"], OTHER, "", false),
        (GPU, OTHER, "audio = true\n", true),
        (&["edit"], OTHER, "audio = true\n", true),
        (SAVE, OTHER, "audio = true\n", false),
        (&["edit", "--trust"], OTHER, "", false),
        (SAVE, ".sbx.toml", "audio = true\n", false),
        (SAVE, ".sbx.toml", "", false),
    ] {
        let (state, other) = (TmpDir::new("trust"), TmpDir::new("trust"));
        let saved = other.path().join("saved.toml");
        std::fs::write(&saved, "gpu = true\n").unwrap();
        let proj = other.path().join("pr oj");
        std::fs::create_dir_all(proj.join("su b")).unwrap();
        std::fs::write(proj.join("mise.toml"), "").unwrap();
        if file == OTHER {
            std::fs::write(proj.join(".sbx.toml"), "gpu = true\n").unwrap();
        }
        if !held.is_empty() {
            std::fs::write(proj.join(file), held).unwrap();
        }
        let run = |mut cmd: Command| {
            let out = cmd
                .current_dir(&proj)
                .env("XDG_STATE_HOME", state.path())
                .env("EDITOR", format!("cp {}", common::sh(&saved)))
                .env_remove("VISUAL")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("spawn sbx");
            let said = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            (out.status.success(), said)
        };
        if approved {
            let mut cmd = sbx();
            cmd.args(["trust", "--yes", file]);
            assert!(run(cmd).0);
        }
        let mut cmd = sbx();
        cmd.arg("config").args(verb);
        if file == OTHER {
            cmd.args(["-c", file]);
        }
        let (_, said) = run(cmd);
        let commands: Vec<&str> = said
            .split('`')
            .filter(|span| span.starts_with("touch ") || span.starts_with("sbx trust"))
            .collect();
        assert!(
            commands.iter().any(|c| c.starts_with("sbx trust")),
            "{verb:?} {file}: {said}"
        );
        for command in commands {
            let program = sbx();
            let mut sh = Command::new("sh");
            sh.arg("-c")
                .arg(format!("sbx() {{ \"$SBX\" \"$@\" --yes; }}; {command}"))
                .env("SBX", program.get_program());
            for (var, value) in program.get_envs() {
                match value {
                    Some(value) => sh.env(var, value),
                    None => sh.env_remove(var),
                };
            }
            let (ran, answered) = run(sh);
            assert!(ran, "{verb:?} {file}: `{command}`: {answered}");
        }
        for (path, trusted) in [(file, true), (".sbx.toml", file != OTHER)] {
            let mut cmd = sbx();
            cmd.args(["trust", "--show", path]);
            let shown = run(cmd).1;
            assert_eq!(
                shown.contains("is trusted"),
                trusted,
                "{verb:?} {file}, {path}: {said}{shown}"
            );
        }
    }
}

/// A `--trust` whose marker could not be recorded names the file it wrote as the command does that
/// trusts it.
#[test]
fn a_trust_that_could_not_be_recorded_names_the_file_to_trust() {
    let (state, proj) = (TmpDir::new("trust"), TmpDir::new("trust"));
    let file = proj.path().join("su b/.sbx.toml");
    std::fs::create_dir(file.parent().unwrap()).unwrap();
    let run = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .arg("su b/.sbx.toml")
            .current_dir(proj.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), said)
    };
    // A directory stands where the marker goes, so none can be written there.
    std::fs::write(&file, "gpu = true\n").unwrap();
    assert!(run(&["trust", "--yes"]).0);
    let [marker] = &markers(state.path())[..] else {
        panic!("one marker for one file");
    };
    std::fs::remove_file(marker).unwrap();
    std::fs::create_dir(marker).unwrap();
    std::fs::remove_file(&file).unwrap();
    let (ok, said) = run(&["config", "set", "gpu", "true", "--trust", "-c"]);
    assert!(!ok && file.exists(), "{said}");
    assert!(said.contains("run `sbx trust 'su b/.sbx.toml'`"), "{said}");
}

/// A `-c` file that is no project's config and no file of the config directory is answered by each
/// verb that writes or records trust as one no trust is recorded for: a launch reads a marker only
/// for a project's `.sbx.toml`, and one that names the file (`sbx run --config @<file>`) applies it
/// as written, so no marker is written. A security field written there says so instead of waiting
/// for a trust, `--trust` and `config edit --trust` say they record nothing, and `trust` and
/// `untrust` that there is nothing to record or revoke. A field that applies untrusted is written
/// with nothing said of trust. A marker that stands for such a file all the same is read by nothing
/// either: an edit of the file re-arms no gate.
#[test]
fn a_file_no_launch_reads_a_marker_for_has_no_trust_recorded() {
    use std::ffi::OsStr;
    let (state, config, proj) = (
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
    );
    let run = |args: &[&OsStr]| {
        let out = sbx()
            .args(args)
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_STATE_HOME", state.path())
            .env("EDITOR", "true")
            .env_remove("VISUAL")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn sbx");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), said)
    };
    let o = |s: &'static str| OsStr::new(s);
    const SAID: &str = "no trust is recorded for other.toml: a launch reads a marker only for a \
                        project's `.sbx.toml`, and one that names the file \
                        (`sbx run --config @other.toml`) applies it as written";
    // A file each verb below changes, so that every one of them writes.
    const HELD: &str = "gpu = false\n\n[fs]\ndeny = [\"x\"]\n";
    let file = proj.path().join("other.toml");
    std::fs::write(&file, HELD).unwrap();
    let c = [o("-c"), o("other.toml"), o("--trust")];
    let set = [
        o("config"),
        o("set"),
        o("gpu"),
        o("true"),
        o("-c"),
        o("other.toml"),
    ];
    let (ok, said) = run(&set);
    assert!(ok, "{said}");
    assert!(
        said.contains(SAID) && !said.contains("is a security field"),
        "a security field: {said}"
    );
    for (args, tail) in [
        (
            [&set[..], &[o("--trust")]].concat(),
            "`--trust` records nothing",
        ),
        (
            [&[o("config"), o("add"), o("fs.deny"), o("y")][..], &c].concat(),
            "`--trust` records nothing",
        ),
        (
            [&[o("config"), o("rm"), o("fs.deny"), o("x")][..], &c].concat(),
            "`--trust` records nothing",
        ),
        (
            [&[o("config"), o("unset"), o("gpu")][..], &c].concat(),
            "`--trust` records nothing",
        ),
        (
            vec![
                o("config"),
                o("edit"),
                o("-c"),
                o("other.toml"),
                o("--trust"),
                o("--yes"),
            ],
            "`--trust` records nothing",
        ),
        (
            vec![o("trust"), o("--yes"), o("other.toml")],
            "`sbx trust` records nothing",
        ),
        (
            vec![o("untrust"), o("other.toml")],
            "there is no marker to revoke",
        ),
    ] {
        std::fs::write(&file, HELD).unwrap();
        let (ok, said) = run(&args);
        assert!(ok, "{args:?}: {said}");
        assert!(
            said.contains(&format!("{SAID}; {tail}")),
            "{args:?}: {said}"
        );
        if args[0] == "config" && args[1] != "edit" {
            assert_ne!(
                std::fs::read_to_string(&file).unwrap(),
                HELD,
                "{args:?}: no write"
            );
        }
    }
    let (ok, said) = run(&[
        o("config"),
        o("set"),
        o("timezone"),
        o("UTC"),
        o("-c"),
        o("other.toml"),
    ]);
    assert!(ok && !said.contains("trust"), "a free field: {said}");
    std::fs::write(&file, "gpu = true\n").unwrap();
    let (ok, said) = run(&[o("config"), o("edit"), o("-c"), o("other.toml")]);
    assert!(
        ok && said.contains(SAID),
        "an edit leaving a security field: {said}"
    );
    assert_eq!(marker_count(state.path()), 0, "no marker for such a file");

    // The project's own marker, copied to the name a marker for `other.toml` takes: the content
    // hash it holds does not depend on the path, so it approves the same bytes there.
    std::fs::write(proj.path().join(".sbx.toml"), "gpu = true\n").unwrap();
    let (ok, said) = run(&[o("trust"), o("--yes")]);
    assert!(ok, "{said}");
    let key = |name: &str| -> String {
        use sha2::Digest as _;
        let path = std::fs::canonicalize(proj.path()).unwrap().join(name);
        sha2::Sha256::digest(path.to_str().unwrap().as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let store = state.path().join("sbx/trusted");
    for suffix in ["", ".approved"] {
        let from = store.join(format!("{}{suffix}", key(".sbx.toml")));
        let to = store.join(format!("{}{suffix}", key("other.toml")));
        std::fs::copy(&from, &to).unwrap_or_else(|e| panic!("{}: {e}", from.display()));
    }
    let editor = config.path().join("append");
    common::write_executable(&editor, "#!/bin/sh\nprintf '# edited\\n' >> \"$1\"\n");
    let out = sbx()
        .args(["config", "edit", "-c", "other.toml"])
        .current_dir(proj.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_STATE_HOME", state.path())
        .env("EDITOR", common::sh(&editor))
        .env_remove("VISUAL")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sbx");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert!(
        std::fs::read_to_string(&file).unwrap().contains("# edited"),
        "the editor ran"
    );
    assert!(
        !said.contains("re-armed") && said.contains(SAID),
        "an edit under an old marker: {said}"
    );
}

/// A file a project's `.sbx.toml` links to is written under the gate of that link: a launch from the
/// project reads it by the link, under the link's marker. Named by `-c` from the project, a write to
/// it says which gate it re-arms or waits on, and `--trust` is admitted and recorded there, by the
/// editor's review too, also where the link leads to a file the write creates. The file has no trust
/// of its own all the same: `sbx trust` and `sbx untrust` of it say so, and so does a write to it
/// from anywhere else.
#[test]
fn a_file_the_projects_config_links_to_is_written_under_the_links_gate() {
    const STOP: &str = "app `my`: uses a bundle whose `deny` entries (`evil.example`)";
    let (state, config, proj, away) = (
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
        TmpDir::new("trust"),
    );
    std::fs::create_dir_all(config.path().join("sbx/bundles")).unwrap();
    std::fs::write(
        config.path().join("sbx/bundles/b.toml"),
        "deny = [\"evil.example\"]\n",
    )
    .unwrap();
    let kept = proj.path().join("shared/x.toml");
    std::fs::create_dir(proj.path().join("shared")).unwrap();
    std::fs::write(&kept, "gpu = false\n").unwrap();
    let link = proj.path().join(".sbx.toml");
    std::os::unix::fs::symlink("shared/x.toml", &link).unwrap();
    // An editor that saves an app folding in a bundle with `deny` entries, which a launch stops on.
    let editor = config.path().join("save");
    common::write_executable(
        &editor,
        "#!/bin/sh\nprintf '[app.my]\\ncmd = \"true\"\\nuse = [\"b\"]\\n' >> \"$1\"\n",
    );
    let run_in = |dir: &std::path::Path, args: &[&str]| {
        let out = sbx()
            .args(args)
            .current_dir(dir)
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_STATE_HOME", state.path())
            .env("EDITOR", common::sh(&editor))
            .env_remove("VISUAL")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn sbx");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), said)
    };
    let run = |args: &[&str]| run_in(proj.path(), args);
    let approved = || {
        let (_, said) = run(&["trust", "--show"]);
        said.starts_with("sbx: .sbx.toml is trusted\n")
    };
    // Named as it resolves, whatever link the fixture root is reached by.
    let gate = std::fs::canonicalize(proj.path()).unwrap();
    let gate = gate.join(".sbx.toml").display().to_string();
    let waits = |said: &str| {
        let words = [gate.clone(), common::sh_word(&gate)];
        said.contains(&format!("it applies only once {gate} is trusted"))
            && words
                .iter()
                .any(|word| said.contains(&format!("(`sbx trust {word}`)")))
    };
    let c = ["-c", "shared/x.toml"];

    // Never approved, then approved, then changed since.
    let (code, said) = run(&[&["config", "set", "gpu", "true"][..], &c].concat());
    assert!(code == Some(0) && waits(&said), "{said}");
    let (code, said) = run(&[&["config", "set", "gpu", "false", "--trust"][..], &c].concat());
    assert!(
        code == Some(2) && said.contains(&format!("{gate} is not trusted")),
        "{said}"
    );
    let (code, said) = run(&["trust", "--yes"]);
    assert!(code == Some(0) && approved(), "the project: {said}");
    let (code, said) = run(&[&["config", "set", "gpu", "false"][..], &c].concat());
    assert!(
        code == Some(0) && said.contains(&format!("re-armed the trust gate for {gate}")),
        "{said}"
    );
    assert!(!approved(), "the write changed what the project approved");
    let (code, said) = run(&[&["config", "set", "gpu", "true", "--trust"][..], &c].concat());
    assert!(
        code == Some(2) && said.contains(&format!("{gate} changed since you trusted it")),
        "{said}"
    );
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "gpu = false\n");

    // Approved again, each verb that writes keeps the project approved with `--trust`.
    let (code, said) = run(&["trust", "--yes"]);
    assert_eq!(code, Some(0), "{said}");
    for write in [
        &["config", "set", "gpu", "true"][..],
        &["config", "add", "seccomp.allow", "ptrace"],
        &["config", "rm", "seccomp.allow", "ptrace"],
        &["config", "unset", "gpu"],
    ] {
        let before = std::fs::read_to_string(&kept).unwrap();
        let (code, said) = run(&[write, &["--trust"], &c].concat());
        assert!(
            code == Some(0) && said.contains(&format!("trusted {gate}")),
            "{write:?}: {said}"
        );
        assert!(approved(), "{write:?} left the project approved");
        assert_ne!(std::fs::read_to_string(&kept).unwrap(), before, "{write:?}");
    }

    // The editor's save, reviewed and recorded on the project, with the stop it introduces.
    let (code, said) = run(&["config", "edit", "-c", "shared/x.toml", "--trust", "--yes"]);
    assert!(code == Some(0) && approved(), "{said}");
    assert!(said.contains(STOP), "the stop the edit introduces: {said}");
    let (code, said) = run(&["config", "edit", "-c", "shared/x.toml"]);
    assert!(
        code == Some(0) && said.contains(&format!("re-armed the trust gate for {gate}")),
        "{said}"
    );

    // The file itself carries none, for the verbs that record trust and from another directory.
    std::fs::write(&kept, "gpu = false\n").unwrap();
    let far = kept.display().to_string();
    let none = |file: &str| {
        format!("no trust is recorded for {file}: a launch reads a marker only for a project's")
    };
    for (dir, args, file) in [
        (
            proj.path(),
            vec!["trust", "--yes", "shared/x.toml"],
            "shared/x.toml",
        ),
        (
            proj.path(),
            vec!["untrust", "shared/x.toml"],
            "shared/x.toml",
        ),
        (
            away.path(),
            vec!["config", "set", "gpu", "true", "-c", &far],
            &far,
        ),
    ] {
        let (code, said) = run_in(dir, &args);
        assert!(
            code == Some(0) && said.contains(&none(file)),
            "{args:?}: {said}"
        );
    }
    assert_eq!(marker_count(state.path()), 1, "the project's marker alone");

    // A link to a file not there yet, which the write creates.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("shared/new.toml", &link).unwrap();
    let (code, said) = run(&[
        "config",
        "set",
        "gpu",
        "true",
        "--trust",
        "-c",
        "shared/new.toml",
    ]);
    assert!(code == Some(0) && approved(), "{said}");
}

/// Every file the loader reads for where it sits is answered as trusted by location by each verb
/// that writes or records trust, however its path is spelled: the global config and the files of
/// `apps/`, `bundles/` and `net-groups/` beside it. Reached by `-c`, a write there says nothing of
/// trust, `--trust` and `config edit --trust` say it is not needed, and `trust` and `untrust` that
/// there is nothing to record or revoke. No marker is written: no reader consults one there, and a
/// later write would read it as a gate a launch never stops at.
///
/// Two witnesses keep the gate where it is: another project's `.sbx.toml` named with `-c`, and a
/// project's `.sbx.toml` inside `apps/`, which a launch from that directory reads as its project,
/// under its own marker.
#[test]
fn every_file_trusted_by_location_is_answered_so_by_each_trust_verb() {
    use std::ffi::OsStr;
    let state = TmpDir::new("trust");
    let config = TmpDir::new("trust");
    let sbx_dir = config.path().join("sbx");
    for dir in ["apps", "bundles", "net-groups"] {
        std::fs::create_dir_all(sbx_dir.join(dir)).unwrap();
    }
    let run = |cwd: &Path, args: &[&OsStr]| {
        let out = sbx()
            .args(args)
            .current_dir(cwd)
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_STATE_HOME", state.path())
            .env("EDITOR", "true")
            .env("VISUAL", "true")
            .output()
            .expect("spawn sbx");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.success(), said)
    };
    let o = OsStr::new;
    for (label, file, start, write) in [
        (
            "global",
            "sbx.toml",
            "gpu = false\n",
            ["set", "gpu", "true"],
        ),
        (
            "profile",
            "apps/demo.toml",
            "cmd = \"true\"\n",
            ["set", "home_scope", "project"],
        ),
        (
            "bundle",
            "bundles/demo.toml",
            "allow = [\"a.example.test\"]\n",
            ["add", "deny", "b.example.test"],
        ),
        (
            "group",
            "net-groups/demo.toml",
            "entries = [\"a.example.test\"]\n",
            ["add", "entries", "b.example.test"],
        ),
    ] {
        let full = sbx_dir.join(file);
        let dir = full.parent().unwrap().to_path_buf();
        let name = full.file_name().unwrap().to_owned();
        let dotted = config.path().join("sbx/../sbx").join(file);
        for (spelling, cwd, path) in [
            ("full path", config.path(), full.clone()),
            ("bare name", dir.as_path(), std::path::PathBuf::from(&name)),
            ("`..` path", config.path(), dotted),
        ] {
            let at = format!("{label}, {spelling}");
            let path = path.as_os_str();
            let set = [
                o("config"),
                o(write[0]),
                o(write[1]),
                o(write[2]),
                o("-c"),
                path,
            ];
            std::fs::write(&full, start).unwrap();
            let (ok, said) = run(cwd, &set);
            assert!(ok, "{at}: write: {said}");
            assert!(!said.contains("is a security field"), "{at}: write: {said}");
            for args in [
                [&set[..], &[o("--trust")]].concat(),
                vec![
                    o("config"),
                    o("edit"),
                    o("-c"),
                    path,
                    o("--trust"),
                    o("--yes"),
                ],
                vec![o("trust"), o("--yes"), path],
                vec![o("untrust"), path],
            ] {
                // From the start again, so a write is never one that changes nothing.
                std::fs::write(&full, start).unwrap();
                let (ok, said) = run(cwd, &args);
                assert!(ok, "{at}: {args:?}: {said}");
                assert!(
                    said.contains("trusted by location"),
                    "{at}: {args:?}: {said}"
                );
            }
            std::fs::remove_file(&full).unwrap();
            let (ok, said) = run(cwd, &[&set[..], &[o("--trust")]].concat());
            assert!(ok, "{at}: absent file, `--trust`: {said}");
            assert_eq!(
                marker_count(state.path()),
                0,
                "{at}: no marker for a file trusted by location"
            );
        }
    }

    // Another project's config named with `-c` is gated: the write says so, and `sbx trust`
    // records its marker.
    let proj = TmpDir::new("trust");
    std::fs::create_dir_all(proj.path().join("other")).unwrap();
    std::fs::write(proj.path().join("other/.sbx.toml"), "gpu = false\n").unwrap();
    let (ok, said) = run(
        proj.path(),
        &[
            o("config"),
            o("set"),
            o("gpu"),
            o("true"),
            o("-c"),
            o("other/.sbx.toml"),
        ],
    );
    assert!(
        ok && said.contains("is a security field"),
        "other project's config: {said}"
    );
    let (ok, said) = run(proj.path(), &[o("trust"), o("--yes"), o("other/.sbx.toml")]);
    assert!(
        ok && !said.contains("by location"),
        "other project's config: {said}"
    );
    assert_eq!(
        marker_count(state.path()),
        1,
        "other project's config: its marker"
    );

    // A project's config inside `apps/` is read as that project's by a launch from there.
    let apps = sbx_dir.join("apps");
    let (ok, said) = run(
        &apps,
        &[o("config"), o("set"), o("gpu"), o("true"), o("-l")],
    );
    assert!(
        ok && said.contains("is a security field"),
        "apps/.sbx.toml: {said}"
    );
    let (ok, said) = run(&apps, &[o("trust"), o("--yes")]);
    assert!(
        ok && !said.contains("by location"),
        "apps/.sbx.toml: {said}"
    );
    assert_eq!(marker_count(state.path()), 2, "apps/.sbx.toml: its marker");
}

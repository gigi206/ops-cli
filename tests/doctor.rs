//! Integration tests for `sbx doctor`, exercising the built binary end to end.

#[macro_use]
mod common;
use common::fixture::TmpDir;

use std::process::{Command, Output};

/// The built binary, with the global config and the trust store isolated by the shared
/// [`common::isolated_sbx`], so a report never depends on the developer's own `~/.config/sbx`. No
/// test here writes either, so the suite's fixed empty directories are shared without a race.
fn sbx() -> Command {
    common::isolated_sbx("doctor-")
}

/// One check of the human report: its tag (`ok`, `warn` or `FAIL`), the text after the tag, which is
/// the name and then the detail, and the `·` notes printed under it.
struct Reported<'a> {
    tag: &'a str,
    text: &'a str,
    notes: Vec<&'a str>,
}

/// The checks of a human report, in the order it printed them.
///
/// A report names the same words in more than one place: a note under one check can quote what
/// another check was about, and a path can hold a check's name. An assertion that searches the whole
/// report for a word is satisfied by whichever line holds it, so each check is read here with only
/// what was printed under it.
fn reported(report: &str) -> Vec<Reported<'_>> {
    let mut checks: Vec<Reported<'_>> = Vec::new();
    for line in report.lines() {
        if let Some((tag, text)) = line.strip_prefix("  [").and_then(|l| l.split_once("] ")) {
            checks.push(Reported {
                tag: tag.trim(),
                text,
                notes: Vec::new(),
            });
        } else if let (Some(note), Some(check)) =
            (line.trim_start().strip_prefix("· "), checks.last_mut())
        {
            check.notes.push(note);
        }
    }
    checks
}

/// The detail of a check's `text` when the check is `name`, whatever the padding between the two.
fn detail<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let after = text.strip_prefix(name)?;
    (after.is_empty() || after.starts_with(' ')).then(|| after.trim_start())
}

/// The one check of `report` named `name`, failing the test when there is none or more than one.
#[track_caller]
fn the_check<'a>(report: &'a str, name: &str) -> Reported<'a> {
    let mut found = reported(report)
        .into_iter()
        .filter(|c| detail(c.text, name).is_some());
    match (found.next(), found.next()) {
        (Some(check), None) => check,
        _ => panic!("the report has not exactly one `{name}` check:\n{report}"),
    }
}

/// The exit status a human `doctor` run took, asserted to agree with what it printed.
///
/// `0` and `1` are both legitimate, depending on the host, so a status read alone passes a run that
/// failed with every check green, or one that succeeded over a failed check. Every failed check
/// records the remediation the summary prints, so a `1` comes with a `[FAIL]` check and the
/// missing-prerequisites header on stderr, and a `0` with neither, and the all-clear on stdout.
#[track_caller]
fn verdict(out: &Output) -> i32 {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let says = format!(
        "{}; stdout was:\n{stdout}\nstderr was:\n{stderr}",
        out.status
    );
    let failed = reported(&stdout).iter().any(|c| c.tag == "FAIL");
    let all_clear = stdout.contains("sbx: prerequisites OK.");
    let missing = stderr.contains("sbx: missing prerequisite(s)");
    match out.status.code() {
        Some(0) => {
            assert!(
                !failed,
                "a run that succeeded printed a failed check: {says}"
            );
            assert!(all_clear, "a run that succeeded did not say so: {says}");
            assert!(
                !missing,
                "a run that succeeded named a missing prerequisite: {says}"
            );
            0
        }
        Some(1) => {
            assert!(failed, "a run that failed printed no failed check: {says}");
            assert!(
                missing,
                "a run that failed did not name what is missing: {says}"
            );
            assert!(
                !all_clear,
                "a run that failed said the prerequisites are OK: {says}"
            );
            1
        }
        _ => panic!("doctor exits 0 or 1: {says}"),
    }
}

#[test]
fn doctor_prints_the_preflight_structure() {
    // Redirect sbx's data dir to a throwaway location so the asserted store path
    // is deterministic and independent of the real `$HOME`.
    let data = TmpDir::new("dr");
    let out = sbx()
        .arg("doctor")
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("runtime preflight"), "stdout was: {stdout}");
    the_check(&stdout, "bubblewrap");
    // A check of its own where the boundary failed, a note under the launch that proved it
    // elsewhere, so it is looked for as a phrase.
    assert!(stdout.contains("user namespaces"), "stdout was: {stdout}");
    // The settings of this host that bear on it are told as the kernel gives them, where it has
    // them: they also choose what is proposed on a host that refuses the namespace.
    for name in [
        "kernel.apparmor_restrict_unprivileged_userns",
        "kernel.unprivileged_userns_clone",
    ] {
        let setting = std::path::Path::new("/proc/sys").join(name.replace('.', "/"));
        if let Ok(value) = std::fs::read_to_string(setting) {
            let note = format!("· {name} = {}\n", value.trim());
            assert!(stdout.contains(&note), "no `{note}` in: {stdout}");
        }
    }
    the_check(&stdout, "nix");
    // the channel line is present; with a fresh data dir nothing is locked yet
    assert!(
        detail(the_check(&stdout, "channel").text, "channel")
            .is_some_and(|d| d.starts_with("not yet resolved")),
        "a fresh data dir has no locked channel: {stdout}"
    );

    // the store line points at our redirected data dir; doctor is read-only, so
    // it reports the path without creating it.
    let store_path = data.path().join("sbx/store");
    assert!(
        detail(the_check(&stdout, "store").text, "store")
            .is_some_and(|d| d.starts_with(&*store_path.to_string_lossy())),
        "store line should name {}; stdout was: {stdout}",
        store_path.display()
    );
    // Absent is a `NotFound` or a `NotADirectory`, and nothing else: `exists()` answers no to any
    // error, so a store created under a directory made unreadable, or a link left dangling in its
    // place, would pass for one never created.
    match std::fs::symlink_metadata(&store_path) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) => {}
        Ok(_) => panic!(
            "doctor must not create the store (read-only); found {}",
            store_path.display()
        ),
        Err(e) => panic!("cannot tell whether {} exists: {e}", store_path.display()),
    }

    // 0 (all prerequisites OK) or 1 (a hard requirement missing), depending on the host, and
    // either one agreeing with the report.
    verdict(&out);
}

/// A mise shim named `bwrap` or `nix` ahead on `PATH` is not the engine: the next one is, and where
/// the shim is all there is, the engine is missing and the shim is named with the reason. What to
/// install is said of each. One named `git` gives way to the next one too, and is the git where
/// there is no other: a launch has to ask one what the host's git reads.
///
/// The next ones are programs of the fixture's, which the checks take on their owner and their
/// mode: they then name them on every host, whatever the checks after them make of a `bwrap` that
/// sandboxes nothing.
#[test]
fn a_mise_shim_is_never_an_engine() {
    use std::os::unix::fs::PermissionsExt as _;
    let data = TmpDir::new("dr");
    let tools = TmpDir::new("dr-mise");
    let mise = tools.path().join("mise");
    std::fs::write(&mise, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&mise, std::fs::Permissions::from_mode(0o755)).unwrap();
    let shims = tools.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    std::fs::create_dir(tools.path().join("bin")).unwrap();
    let [(shim, next), (nix_shim, next_nix), (git_shim, next_git)] =
        ["bwrap", "nix", "git"].map(|name| {
            let shim = shims.join(name);
            std::os::unix::fs::symlink(&mise, &shim).unwrap();
            let next = tools.path().join("bin").join(name);
            common::write_executable(&next, "#!/bin/sh\nexit 0\n");
            (shim.display().to_string(), next.display().to_string())
        });
    let mut ahead = shims.clone().into_os_string();
    ahead.push(":");
    ahead.push(tools.path().join("bin"));
    for (path, alone) in [(ahead, false), (shims.into_os_string(), true)] {
        let out = sbx()
            .arg("doctor")
            // Not where the suite runs: a program of the current project's is no engine either.
            .current_dir(data.path())
            .env("XDG_DATA_HOME", data.path())
            // An engine named there is taken before any is looked for on `PATH`.
            .env_remove("SBX_BWRAP_BIN")
            .env_remove("SBX_NIX_BIN")
            .env("PATH", path)
            .output()
            .expect("spawn sbx doctor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let engine = the_check(&stdout, "bubblewrap");
        assert!(!engine.text.contains(&shim), "{stdout}");
        let git = the_check(&stdout, "git");
        let first = if alone { &git_shim } else { &next_git };
        assert_eq!(
            (git.tag, detail(git.text, "git")),
            ("ok", Some(first.as_str())),
            "{stdout}"
        );
        let nix = the_check(&stdout, "nix");
        if !alone && !cfg!(feature = "bundled-nix") {
            assert!(
                nix.text.contains(&next_nix) && !stderr.contains("mise shim"),
                "the program behind the shim is the engine: {stdout}{stderr}"
            );
        }
        if alone && !cfg!(feature = "bundled-nix") {
            assert!(
                stderr.contains(&format!("`{nix_shim}` is a mise shim")),
                "{stderr}"
            );
            assert_eq!(
                (nix.tag, detail(nix.text, "nix")),
                ("FAIL", Some("not found"))
            );
            assert_eq!(verdict(&out), 1, "{stdout}");
            assert!(
                stderr.contains("install nix (the store engine sbx drives daemonlessly)"),
                "{stderr}"
            );
        }
        if cfg!(feature = "bundled-bwrap") {
            continue;
        }
        if alone {
            assert_eq!(engine.tag, "FAIL", "{stdout}");
            assert_eq!(verdict(&out), 1, "{stdout}");
            for said in [
                &format!("`{shim}` is a mise shim"),
                "install bubblewrap (the sandbox engine)",
            ] {
                assert!(stderr.contains(said), "{stderr}");
            }
        } else {
            assert_eq!(engine.tag, "ok", "{stdout}");
            assert!(
                engine.text.contains(&next),
                "the program behind the shim is the engine: {stdout}"
            );
        }
    }
}

/// A `bwrap` a `PATH` entry of the current project holds is not the engine, whether the entry is a
/// directory there or a link there that leads out: the next one is, and the one passed over is named
/// with the reason.
///
/// Nothing is run: the engine's check takes a program on its owner and its mode.
#[test]
fn a_program_of_the_current_project_is_never_the_sandbox_engine() {
    if cfg!(feature = "bundled-bwrap") {
        return;
    }
    let data = TmpDir::new("dr");
    let project = TmpDir::new("dr-proj");
    let tools = TmpDir::new("dr-tools");
    for dir in [project.path().join(".direnv"), tools.path().to_path_buf()] {
        std::fs::create_dir_all(dir.join("bin")).unwrap();
    }
    std::os::unix::fs::symlink(tools.path(), project.path().join(".venv")).unwrap();
    let next = tools.path().join("sound/bwrap");
    std::fs::create_dir(tools.path().join("sound")).unwrap();
    for bwrap in [
        &project.path().join(".direnv/bin/bwrap"),
        &tools.path().join("bin/bwrap"),
        &next,
    ] {
        common::write_executable(bwrap, "#!/bin/sh\nexit 0\n");
    }
    for (entry, why) in [
        (".direnv/bin", "it lies in the project"),
        (".venv/bin", "the way to it goes through the project"),
    ] {
        let entry = project.path().join(entry);
        let path = std::env::join_paths([&entry, &tools.path().join("sound")]).unwrap();
        let out = sbx()
            .arg("doctor")
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env_remove("SBX_BWRAP_BIN")
            .env("PATH", path)
            .output()
            .expect("spawn sbx doctor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let engine = the_check(&stdout, "bubblewrap");
        assert!(
            engine.text.contains(&next.display().to_string()),
            "the program outside the project is the engine: {stdout}"
        );
        assert!(
            stderr.contains(&format!(
                "`{}` on your PATH is not used: {why}",
                entry.join("bwrap").display()
            )),
            "{stderr}"
        );
    }
}

/// A project sbx was launched in is one its cages wrote: from any other directory too, a program
/// there is passed over for the next one on `PATH`, and the message says which project, and how to
/// have it forgotten. The programs `doctor` starts are not handed that entry either.
#[test]
fn a_program_of_a_project_launched_before_is_passed_over() {
    let data = TmpDir::new("dr");
    let before = TmpDir::new("dr-before");
    let tools = TmpDir::new("dr-tools");
    let elsewhere = TmpDir::new("dr-here");
    let project = before.path().canonicalize().unwrap();
    let ran = |dir: &str| tools.path().join(format!("{dir}-ran"));
    let sound = tools.path().join("sound");
    for (dir, at) in [("before", &project.join("bin")), ("sound", &sound)] {
        std::fs::create_dir(at).unwrap();
        common::write_executable(
            &at.join("git"),
            &format!(
                "#!/bin/sh\nprintf %s \"$PATH\" > {}\n",
                common::sh(&ran(dir))
            ),
        );
    }
    let run = |at: &std::path::Path| {
        sbx()
            .arg("doctor")
            .current_dir(at)
            .env("XDG_DATA_HOME", data.path())
            .env(
                "PATH",
                std::env::join_paths([&project.join("bin"), &sound]).unwrap(),
            )
            .output()
            .expect("spawn sbx")
    };
    // Nothing was launched there yet, so its program is the one run.
    let out = run(elsewhere.path());
    assert!(
        ran("before").exists(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_file(ran("before")).unwrap();

    // The tree a launch leaves, named by the id sbx derives from the project's path. sbx writes that
    // derivation out itself, so that no release of std moves it: were std's to, this would find the
    // project not known and fail.
    let id = {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};
        let mut hasher = DefaultHasher::new();
        project.hash(&mut hasher);
        format!("{:016x}", hasher.finish())
    };
    std::fs::create_dir_all(data.path().join("sbx/projects").join(&id)).unwrap();
    let out = run(elsewhere.path());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !ran("before").exists(),
        "the project's is not run: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(ran("sound")).expect("the next one is run"),
        sound.display().to_string(),
        "and is not handed the project's entry"
    );
    assert!(
        stderr.contains(&format!(
            "`{}` on your PATH is not used: it lies in `{}`, a project sbx was launched in",
            project.join("bin/git").display(),
            project.display()
        )) && stderr.contains(&format!("`sbx projects rm {id}`")),
        "{stderr}"
    );
}

/// A host tool anyone may write is passed over for the next one on `PATH`, and named with the reason.
///
/// Read through `git`, which `doctor` asks one setting: each stand-in leaves a file when it is run.
#[test]
fn a_host_tool_anyone_may_write_is_passed_over() {
    use std::os::unix::fs::PermissionsExt as _;
    let data = TmpDir::new("dr");
    let tools = TmpDir::new("dr-tools");
    let ran = |dir: &str| tools.path().join(format!("{dir}-ran"));
    for (dir, mode) in [("open", 0o757), ("sound", 0o755)] {
        let git = tools.path().join(dir).join("git");
        std::fs::create_dir(git.parent().unwrap()).unwrap();
        common::write_executable(&git, &format!("#!/bin/sh\n: > {}\n", common::sh(&ran(dir))));
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let open = tools.path().join("open");
    let out = sbx()
        .arg("doctor")
        .current_dir(data.path())
        .env("XDG_DATA_HOME", data.path())
        .env(
            "PATH",
            std::env::join_paths([&open, &tools.path().join("sound")]).unwrap(),
        )
        .output()
        .expect("spawn sbx doctor");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(ran("sound").exists(), "the sound one is run: {stderr}");
    assert!(!ran("open").exists(), "the other is not: {stderr}");
    assert!(
        stderr.contains(&format!(
            "ignoring {} for `git` (world-writable)",
            open.join("git").display()
        )),
        "{stderr}"
    );
}

/// A program sbx starts on the host is given the `PATH` sbx itself searches. `nix` looks its `git`
/// up there and `sops` its `gpg`, so an entry of the project left in it, or an empty one, which is
/// the working directory, would have them run what a session wrote.
///
/// Read through `git`, which `doctor` asks one setting: the stand-in writes down what it was given.
#[test]
fn a_program_started_on_the_host_is_given_no_path_entry_of_the_project() {
    let data = TmpDir::new("dr");
    let project = TmpDir::new("dr-proj");
    let tools = TmpDir::new("dr-tools");
    let venv = project.path().join(".venv/bin");
    let bin = tools.path().join("bin");
    std::fs::create_dir_all(&venv).unwrap();
    std::fs::create_dir(&bin).unwrap();
    let seen = tools.path().join("seen");
    common::write_executable(
        &bin.join("git"),
        &format!("#!/bin/sh\nprintf %s \"$PATH\" > {}\n", common::sh(&seen)),
    );
    let path = [
        venv.as_path(),
        std::path::Path::new(""),
        std::path::Path::new("bin"),
        &bin,
        std::path::Path::new("/usr/bin"),
    ];
    sbx()
        .arg("doctor")
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("PATH", std::env::join_paths(path).unwrap())
        .output()
        .expect("spawn sbx doctor");
    let given = std::fs::read_to_string(&seen).expect("doctor asks `git` its setting");
    assert_eq!(
        given,
        format!("{}:/usr/bin", bin.display()),
        "the entries of the project are not handed on"
    );
}

#[test]
fn doctor_proves_the_boundary_by_a_real_launch_where_supported() {
    // Where the host can actually sandbox, doctor decides the security boundary
    // from a real bwrap launch — not the `unshare` stand-in — and says so. Gate
    // on a real `sbx run`: if that succeeds, the engine, the namespace, and nix
    // are all present, so doctor must be fully green. Skipped, not failed,
    // elsewhere.
    let data = TmpDir::new("dr");
    // The probe launches in a directory of its own: where the suite runs, it would read the crate's
    // own configuration and repository, and a file being edited there would turn it into a skip.
    let project = TmpDir::new("dr-proj");
    probe_or_skip!(
        "doctor launch-proof",
        sbx()
            .args(["run", "--", "true"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx run")
    );

    let out = sbx()
        .arg("doctor")
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        verdict(&out),
        0,
        "doctor should be green on a host that can sandbox; stdout was:\n{stdout}"
    );
    assert!(
        stdout.contains("proven by the launch"),
        "the boundary should be decided by a real launch; stdout was:\n{stdout}"
    );
}

/// An engine override sbx refuses is not a missing engine, and `doctor` must not report it as one.
///
/// `SBX_NIX_BIN` naming a world-writable binary is a deliberate choice sbx declines to honour: it
/// will not silently substitute another engine against the same store. The binary is installed and
/// sitting at the named path, so "not found" plus "install nix" sends the user after a package they
/// already have, instead of the file mode that was actually refused.
#[test]
fn doctor_reports_a_refused_engine_override_as_refused_not_missing() {
    use std::os::unix::fs::PermissionsExt;
    let data = TmpDir::new("dr");
    let bin_dir = TmpDir::new("dr");
    let nix = bin_dir.path().join("nix");
    std::fs::write(&nix, "#!/bin/sh\nexit 0\n").expect("write the override nix");
    std::fs::set_permissions(&nix, std::fs::Permissions::from_mode(0o777))
        .expect("make it world-writable");

    let out = sbx()
        .arg("doctor")
        .env("SBX_NIX_BIN", &nix)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // One nix check, a failed one, whose whole detail is the refusal: a refused override is not a
    // missing engine. Read whatever the padding between the name and the detail.
    let nix_check = the_check(&stdout, "nix");
    assert_eq!(
        nix_check.tag, "FAIL",
        "a refused engine is a failed check; stdout was:\n{stdout}"
    );
    assert_eq!(
        detail(nix_check.text, "nix"),
        Some(&*format!("refused: SBX_NIX_BIN={}", nix.display())),
        "the nix line must name the refusal and the path; stdout was:\n{stdout}"
    );
    assert!(
        !stderr.contains("install nix"),
        "the remedy is the file's mode, not an install; stderr was:\n{stderr}"
    );
    assert!(
        stderr.contains("unset SBX_NIX_BIN"),
        "the remediation must name the way out; stderr was:\n{stderr}"
    );
    assert_eq!(
        verdict(&out),
        1,
        "a refused engine is a missing prerequisite"
    );
}

/// A data directory sbx refused is not a missing one. With `$XDG_DATA_HOME` set to a path too long
/// for the sockets sbx binds under it, the store check does not say that no `$XDG_DATA_HOME` is
/// set: it is a failed check that points at the refusal, which stderr names.
#[test]
fn doctor_reports_a_refused_data_directory_as_refused_not_unset() {
    let data = TmpDir::new("dr");
    let long = data.path().join("d".repeat(120));
    let out = sbx()
        .arg("doctor")
        .env("XDG_DATA_HOME", &long)
        .output()
        .expect("spawn sbx doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let store = the_check(&stdout, "store");
    assert_eq!(store.tag, "FAIL", "stdout was:\n{stdout}");
    assert_eq!(
        detail(store.text, "store"),
        Some("refused (the reason is printed above)"),
        "stdout was:\n{stdout}"
    );
    assert!(
        stderr.contains("sbx's data directory is"),
        "the refusal names the directory; stderr was:\n{stderr}"
    );
    assert_eq!(verdict(&out), 1, "a refused data directory stops sbx");
}

/// The other half of that refusal: a verb that needs the store stops on it and points back at it.
/// It does not add that none of `$SBX_DATA_DIR`, `$XDG_DATA_HOME` and `$HOME` is set, the very
/// absence the line above it rules out.
#[test]
fn a_verb_stopped_by_a_refused_data_directory_points_at_the_refusal() {
    let data = TmpDir::new("dr");
    let long = data.path().join("d".repeat(120));
    // The stores a listing is asked for are in that directory, so it does not answer that there are
    // none.
    for args in [
        &["store"][..],
        &["plugins", "store", "list"],
        &["plugins", "store", "list", "--json"],
        &["plugins", "store", "list", "--installed", "--json"],
    ] {
        let out = sbx()
            .args(args)
            .env("XDG_DATA_HOME", &long)
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{args:?}; stderr was:\n{stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?} answers: {:?}", out.stdout);
        assert!(
            stderr.contains("sbx's data directory is"),
            "the refusal names the directory; {args:?}; stderr was:\n{stderr}"
        );
        assert!(
            stderr.contains("the data directory refused above"),
            "the verb points at the refusal; {args:?}; stderr was:\n{stderr}"
        );
        assert!(
            !stderr.contains("no $SBX_DATA_DIR"),
            "a refusal is not an unset environment; {args:?}; stderr was:\n{stderr}"
        );
    }
}

/// The data directory `sbx store` cannot list is named written out. The environment places it, so a
/// line break in its name would start a line that reads as sbx's own.
#[test]
fn the_data_directory_a_store_report_cannot_list_is_written_out() {
    let forged = "sbx: note: forged";
    let data = TmpDir::new("dr");
    // A file where the data directory goes: its listing fails without a mode to defeat. Named by
    // `$SBX_DATA_DIR`, which a volume pointer does not redirect, so no pointer is read in it first.
    let dir = data.path().join(format!("o\n{forged}"));
    std::fs::write(&dir, "").unwrap();
    let out = sbx()
        .arg("store")
        .env("SBX_DATA_DIR", &dir)
        .output()
        .expect("spawn sbx store");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr was:\n{stderr}");
    assert!(
        stderr.contains("so what it holds cannot be measured")
            && !stderr.lines().any(|l| l.starts_with(forged)),
        "stderr was:\n{stderr}"
    );
}

/// What the report names is written out: the data directory the environment places, where a line
/// break would start a line of the report that reads as sbx's own, and the version line the engine
/// answers, which an escape sequence would carry to the terminal. A check's detail and a note, one
/// row each. The document `--json` prints keeps both as they are: JSON escapes them there.
#[test]
fn the_data_directory_a_doctor_report_names_is_written_out() {
    let forged = "sbx: note: forged";
    let data = TmpDir::new("dr");
    let dir = data.path().join(format!("o\n{forged}"));
    std::fs::create_dir_all(&dir).unwrap();
    // A nix that answers on any host, unlike the launch probe, whose stderr reaches a note only
    // where the host lets a stand-in engine run. Written by a child shell, so no descriptor open on
    // it here is inherited by a test that forks meanwhile and execs it busy.
    let nix = data.path().join("nix");
    let written = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
        ])
        .arg("#!/bin/sh\nprintf 'nix (Nix) 2.0\\033[31m\\n'\n")
        .arg(&nix)
        .status()
        .expect("spawn /bin/sh");
    assert!(written.success(), "writing the stand-in nix");
    let run = |json: bool| {
        let mut cmd = sbx();
        cmd.arg("doctor")
            .env("SBX_DATA_DIR", &dir)
            .env("SBX_NIX_BIN", &nix);
        if json {
            cmd.arg("--json");
        }
        cmd.output().expect("run sbx doctor")
    };
    let human = common::stdout_of(&run(false));
    let store = the_check(&human, "store");
    assert!(
        detail(store.text, "store").is_some_and(
            |d| d.contains("o\\x0asbx: note: forged") && d.contains("via $SBX_DATA_DIR")
        ) && !human.lines().any(|l| l.starts_with(forged)),
        "stdout was:\n{human}"
    );
    let engine = the_check(&human, "nix");
    assert!(
        engine.notes.contains(&"nix (Nix) 2.0\\x1b[31m") && !human.contains('\x1b'),
        "stdout was:\n{human:?}"
    );
    let doc = common::json_of(&run(true));
    let named = doc["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|c| c["name"] == "store"))
        .and_then(|c| c["detail"].as_str())
        .is_some_and(|d| d.contains(&format!("o\n{forged}")));
    assert!(named, "the document names the directory as it is: {doc:#}");
}

/// The override a report refuses is written out: `$SBX_NIX_BIN` is the environment's to spell, so a
/// line break in it would start a line that reads as sbx's own, and an escape sequence would reach
/// the terminal. Each refusal is a row, read on both streams: a relative path, a binary anyone may
/// write, and one behind a link that points at itself, which cannot be resolved.
#[test]
fn an_engine_override_a_report_refuses_is_written_out() {
    use std::os::unix::fs::PermissionsExt;
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let root = TmpDir::new("dr");
    let data = root.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let open = root.path().join("w").join(&odd);
    std::fs::create_dir_all(&open).unwrap();
    let writable = open.join("nix");
    std::fs::write(&writable, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
    let looped = root.path().join("l").join(&odd);
    std::fs::create_dir_all(&looped).unwrap();
    std::os::unix::fs::symlink("loop", looped.join("loop")).unwrap();

    let failed: Vec<String> = [
        (
            std::path::PathBuf::from(format!("{odd}/nix")),
            &["an engine override must be an absolute path"][..],
        ),
        (
            writable,
            &[
                "untrusted engine binary",
                "sbx will not silently substitute",
            ][..],
        ),
        (looped.join("loop/nix"), &["cannot be read"][..]),
    ]
    .into_iter()
    .filter_map(|(nix, phrases)| {
        let out = sbx()
            .arg("doctor")
            .env("SBX_DATA_DIR", &data)
            .env("SBX_NIX_BIN", &nix)
            .output()
            .expect("run sbx doctor");
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let painted = [&stdout, &stderr]
            .iter()
            .any(|s| s.lines().any(|l| l.starts_with(forged)) || s.contains('\x1b'));
        (painted || phrases.iter().any(|p| !stderr.contains(p)))
            .then(|| format!("{phrases:?}:\nstdout: {stdout:?}\nstderr: {stderr:?}"))
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// Whether an unprivileged process gets a capability-bearing user namespace here, asked the way
/// `doctor`'s own stand-in asks before it classifies a failed launch: a forked child creates a user
/// namespace, then a mount namespace inside it, which needs `CAP_SYS_ADMIN` there.
///
/// A host that restricts unprivileged user namespaces (Ubuntu's AppArmor restriction) answers no
/// even where a launch works: the launch goes through a `bwrap` its profile names, and the question
/// is asked of a binary none does.
///
/// A fork or a wait that fails is no answer, so it fails the test: read as a refused namespace, it
/// would send the test after a `[FAIL] user namespaces` the report never had reason to print.
fn unprivileged_namespace_bears_capabilities() -> bool {
    // SAFETY: the child calls only `unshare` and `_exit`, both async-signal-safe, so forking from
    // the multithreaded test harness is sound; the parent only reaps it.
    unsafe {
        match libc::fork() {
            0 => {
                let ok = libc::unshare(libc::CLONE_NEWUSER) == 0
                    && libc::unshare(libc::CLONE_NEWNS) == 0;
                libc::_exit(if ok { 0 } else { 1 })
            }
            -1 => panic!(
                "fork the namespace probe: {}",
                std::io::Error::last_os_error()
            ),
            pid => {
                let mut status = 0;
                // A signal caught while the child is being reaped interrupts the wait without
                // ending it, so it is asked again, as `doctor`'s own probe does.
                while libc::waitpid(pid, &mut status, 0) != pid {
                    let e = std::io::Error::last_os_error();
                    assert_eq!(
                        e.raw_os_error(),
                        Some(libc::EINTR),
                        "reap the namespace probe: {e}"
                    );
                }
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
            }
        }
    }
}

#[test]
fn a_failed_launch_with_a_working_namespace_blames_bubblewrap() {
    // The crux: a capability-bearing namespace plus a failed launch means
    // the *engine* is at fault, so doctor must blame bubblewrap and surface its
    // stderr — never the namespace. Force it with a stub bwrap that always fails.
    // Gate on a real sandbox working first (with the unmodified PATH), so the
    // host can sandbox at all. Skipped, not failed, where it cannot.
    //
    // Whether the namespace counts as working for the stub is the host's answer, not the gate's:
    // on a host that restricts unprivileged user namespaces, the gate's launch goes through a
    // `bwrap` the host's AppArmor profile names, while the stub runs from a path none does, so the
    // namespace is refused to it as it is to sbx's own probe. There the verdict to pin is the
    // other one: the namespace, and what lifts the restriction.
    let data = TmpDir::new("dr");
    // The probe launches in a directory of its own: where the suite runs, it would read the crate's
    // own configuration and repository, and a file being edited there would turn it into a skip.
    let project = TmpDir::new("dr-proj");
    probe_or_skip!(
        "bubblewrap-fault attribution",
        sbx()
            .args(["run", "--", "true"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx run")
    );

    // A stub bwrap that always fails with a recognizable message. Its second line carries an escape
    // sequence, which the note quoting it writes out: the engine's stderr is relayed line by line,
    // so a line break cannot reach the report this way, and an escape can.
    //
    // Named by the variable, which is read before `PATH` and before an engine the binary carries.
    let stub_dir = TmpDir::new("dr");
    let stub = stub_dir.path().join("bwrap");
    common::write_executable(
        &stub,
        "#!/bin/sh\necho boom >&2\nprintf 'tilt\\033[31m\\n' >&2\nexit 1\n",
    );

    let out = sbx()
        .arg("doctor")
        .env("SBX_BWRAP_BIN", &stub)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        verdict(&out),
        1,
        "a failed launch is a hard failure; stdout was:\n{stdout}"
    );
    if !unprivileged_namespace_bears_capabilities() {
        assert!(
            stdout.contains("[FAIL] user namespaces"),
            "a namespace the host refuses the stub is the fault; stdout was:\n{stdout}"
        );
        assert!(
            !stdout.contains("the failure is in bubblewrap"),
            "the engine must not be blamed for a namespace the host refuses; stdout was:\n{stdout}"
        );
        let restricted =
            std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                .is_ok_and(|v| v.trim() != "0");
        if restricted {
            assert!(
                stdout.contains("apparmor_parser") && stdout.contains("  userns,"),
                "the AppArmor restriction is the stated cause, so its remedy is printed; stdout \
                 was:\n{stdout}"
            );
        }
        return;
    }
    // Read under the failed launch alone: the capture check probes through the same stub, and its
    // own note quotes the stub's stderr too.
    let sandbox = the_check(&stdout, "sandbox");
    assert_eq!(
        sandbox.tag, "FAIL",
        "a launch that failed is a failed check; stdout was:\n{stdout}"
    );
    assert!(
        sandbox
            .notes
            .iter()
            .any(|n| n.contains("the failure is in bubblewrap")),
        "the fault must be attributed to the engine, not the namespace; stdout was:\n{stdout}"
    );
    assert!(
        sandbox.notes.contains(&"boom"),
        "bwrap's own stderr should be surfaced under the failed launch; stdout was:\n{stdout}"
    );
    assert!(
        sandbox.notes.contains(&"tilt\\x1b[31m") && !stdout.contains('\x1b'),
        "bwrap's stderr is quoted written out; stdout was:\n{stdout:?}"
    );
}

#[test]
fn doctor_reports_the_locked_channel_revision() {
    // With a channel lock present, doctor surfaces its source and revision read-only, so the
    // resolved revision is in the report. Seeded directly (doctor never resolves), so this needs no
    // nix.
    let data = TmpDir::new("dr");
    let lock_dir = data.path().join("sbx");
    std::fs::create_dir_all(&lock_dir).unwrap();
    let rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    std::fs::write(
        lock_dir.join("nixpkgs.lock"),
        format!("nixos-unstable\n{rev}\n"),
    )
    .unwrap();

    let out = sbx()
        .arg("doctor")
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx doctor");
    // Whatever the host lacks: the code says what the report does, and the report is whole.
    verdict(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("nixos-unstable @ 9ae611a"),
        "doctor must show the locked channel revision:\n{stdout}"
    );
}

/// A pinned base image is reported by its locator, its digest and whether its tree is there, the
/// tree of one built upon it being found under the name the store gives it. A pin that cannot be
/// read is a warning naming the file, and a machine with none has no such line.
#[test]
fn doctor_reports_the_pinned_base_image() {
    let data = TmpDir::new("dr");
    let sbx_dir = data.path().join("sbx");
    std::fs::create_dir_all(&sbx_dir).unwrap();
    let report = || {
        let out = sbx()
            .arg("doctor")
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx doctor");
        verdict(&out);
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let named = |report: &str| {
        reported(report)
            .iter()
            .filter(|check| detail(check.text, "distro").is_some())
            .count()
    };
    assert_eq!(named(&report()), 0, "nothing is pinned");

    let lock = sbx_dir.join("distro.lock");
    let digest = "0123456789abcdef".repeat(4);
    for (key, tree) in [
        (format!("sha256:{digest}"), format!("sha256-{digest}")),
        (
            format!("derived:sha256:{digest}"),
            format!("derived-sha256-{digest}"),
        ),
    ] {
        std::fs::write(&lock, format!("oci:demo.test/base:1\n{key}\n")).unwrap();
        let rootfs = sbx_dir.join("distro").join(tree).join("rootfs");
        for state in ["not unpacked — fetched on the next launch", "unpacked"] {
            let text = report();
            let check = the_check(&text, "distro");
            assert_eq!(
                (check.tag, detail(check.text, "distro")),
                (
                    "ok",
                    Some(&format!("oci:demo.test/base:1 @ 0123456 ({state})")[..])
                ),
                "{key}"
            );
            std::fs::create_dir_all(&rootfs).unwrap();
        }
    }

    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let text = report();
    let check = the_check(&text, "distro");
    assert_eq!(check.tag, "warn");
    assert!(check.text.contains("distro.lock"), "{}", check.text);
}

#[test]
fn no_arguments_is_a_usage_error() {
    let out = sbx().output().expect("spawn sbx");
    assert_eq!(out.status.code(), Some(2));
    // No command prints the command list to stderr (an error path) and exits non-zero.
    assert!(String::from_utf8_lossy(&out.stderr).contains("Usage:"));
}

#[test]
fn unknown_command_is_rejected() {
    let out = sbx().arg("bogus").output().expect("spawn sbx bogus");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command"));
}

#[test]
fn doctor_json_carries_every_check_the_report_prints() {
    // The document and the report come from one pass, so the two must agree on *what was checked*.
    // Asserting that correspondence is what keeps a future check from being added to one and not
    // the other: the `Report` makes that hard, and this makes it visible if it happens anyway.
    //
    // Both runs read the same data directory, which is what makes them comparable: the store's
    // check names its path, and doctor creates nothing there. They are still two launches of the
    // host, so the checks are paired by name, in order, and not by status or detail.
    let data = TmpDir::new("dr");
    let run = |json: bool| {
        let mut cmd = sbx();
        cmd.arg("doctor").env("XDG_DATA_HOME", data.path());
        if json {
            cmd.arg("--json");
        }
        cmd.output().expect("run sbx doctor")
    };

    let human = common::stdout_of(&run(false));
    let out = run(true);
    let doc = document(&out);

    let checks = doc["checks"]
        .as_array()
        .unwrap_or_else(|| panic!("a checks array: {doc:#}"));
    assert!(
        checks.len() >= 5,
        "a preflight reports more than a handful of checks: {checks:?}"
    );
    let printed = reported(&human);
    assert_eq!(
        printed.len(),
        checks.len(),
        "the report and the document list different checks:\n{human}\n{doc:#}"
    );
    for (c, line) in checks.iter().zip(&printed) {
        let name = c["name"].as_str().expect("each check is named");
        assert!(
            detail(line.text, name).is_some(),
            "`{name}` is in the document where the report prints `{}`:\n{human}",
            line.text
        );
        assert!(
            matches!(c["status"].as_str(), Some("ok" | "warn" | "fail")),
            "unexpected status on `{name}`: {}",
            c["status"]
        );
    }
}

/// The document a `doctor --json` run printed, its `ok` and its exit status asserted to agree with
/// what it says is missing.
///
/// A gate reads one or the other, and no remediation means nothing is missing. The list is read as
/// one, so a document that lost it is not taken for a failing run that has nothing to say.
#[track_caller]
fn document(out: &Output) -> serde_json::Value {
    let doc = common::json_of(out);
    let remediation = doc["remediation"]
        .as_array()
        .unwrap_or_else(|| panic!("a remediation array: {doc:#}"));
    assert_eq!(
        doc["ok"].as_bool(),
        Some(remediation.is_empty()),
        "`ok` must mean `remediation` is empty: {doc:#}"
    );
    assert_eq!(
        out.status.code(),
        Some(if remediation.is_empty() { 0 } else { 1 }),
        "the exit status must say what `ok` says: {doc:#}"
    );
    doc
}

/// The document of a host with a prerequisite missing says so in `ok` and in the exit status, which
/// is all a gate that parses nothing reads. A refused engine is one on every host.
#[test]
fn doctor_json_fails_where_a_prerequisite_is_missing() {
    use std::os::unix::fs::PermissionsExt as _;
    let data = TmpDir::new("dr");
    let bin_dir = TmpDir::new("dr");
    let nix = bin_dir.path().join("nix");
    std::fs::write(&nix, "#!/bin/sh\nexit 0\n").expect("write the override nix");
    std::fs::set_permissions(&nix, std::fs::Permissions::from_mode(0o777))
        .expect("make it world-writable");
    let out = sbx()
        .args(["doctor", "--json"])
        .env("SBX_NIX_BIN", &nix)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run sbx doctor --json");
    assert_eq!(document(&out)["ok"].as_bool(), Some(false));
}

#[test]
fn doctor_json_prints_no_prose_beside_the_document() {
    // The whole point of the flag: one output, parseable end to end. A stray banner or summary
    // line would leave a caller to strip it, and stripping is what a format exists to avoid.
    let data = TmpDir::new("dr");
    let out = sbx()
        .arg("doctor")
        .arg("--json")
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run sbx doctor --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("runtime preflight") && !stdout.contains("prerequisites OK"),
        "the human banner and summary must not ride along:\n{stdout}"
    );
    // Parsed whole: a byte before or after the document fails it, with both streams printed.
    common::json_of(&out);
}

//! Integration tests for `sbx completion <shell>` and the hidden `__complete` oracle.
//!
//! Two properties matter here and neither is visible to a unit test. First, **silence**: a
//! completion script is `eval`'d at shell startup and its oracle runs on every completion
//! request, so a stray byte on either stream would corrupt the eval or spatter the user's
//! prompt. Second, the emitted text has to be **valid shell** and actually complete something
//! — a script that parses and completes nothing looks identical to a working one until a
//! human presses Tab. The bash case is therefore driven for real (`COMPREPLY` is inspected),
//! and the zsh case is checked to register itself with the completion system.
//!
//! Shell-driven cases skip, rather than fail, where the shell is not installed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::Reaped;
use common::pty::{Pty, controlled_through};
use common::{sbx, sbx_command, sh, sh_word, stdout_of, walk};

/// The directory holding the test binary, so a driven shell finds `sbx` on its `PATH` —
/// the emitted scripts call the command by name, exactly as an installed one would.
fn bin_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_sbx"))
        .parent()
        .expect("binary directory")
        .to_path_buf()
}

/// A scratch directory for one test, under the suites' shared fixture root and removed when it
/// drops — on a failed assertion as well as on success.
fn scratch(tag: &str) -> TmpDir {
    TmpDir::prefixed("cmpl", tag)
}

/// One line per case for a shell driver: `expected US cursor US words-before-the-cursor`.
///
/// The field separator is the ASCII unit separator, not a tab: a tab is IFS *whitespace*, so
/// both shells collapse a run of them into one delimiter and drop the empty cursor field,
/// silently shifting every column by one.
const US: char = '\x1f';

fn cases(paths: &[Vec<String>]) -> String {
    let mut out = String::new();
    for path in paths {
        let (name, parent) = path.split_last().expect("a walked path is never empty");
        // The name is offered where it belongs, from an empty cursor word.
        out.push_str(&format!("{name}{US}{US}{}\n", parent.join(" ")));
        // And the flags of that command are reachable: every page accepts `--help`.
        out.push_str(&format!("--help{US}-{US}{}\n", path.join(" ")));
    }
    out
}

/// The oracle runs on a keystroke, so it must not **write**. This file holds that rule for the
/// store — the layout is resolved without mounting, since completing an argument would otherwise
/// attach a loop device and mount a filesystem — and the session registry is its other half:
/// `Registry::list` is the reclaiming walk, unlinking every record it finds dead. Offering a pid
/// through it would reap the registry behind the prompt, taking the work `sbx gc` reports.
///
/// That the value path is reached at all is what the live record beside it shows, offered by its
/// pid. The dead one reads so without depending on a pid being free — pid 1 is always taken and its
/// start ticks are never this, so the pair fails — which is exactly what such a walk removes.
#[test]
fn the_oracle_reads_the_session_registry_without_reclaiming_it() {
    let dir = scratch("registry");
    let record = dir.join("sbx/sessions/1-999999999999");
    std::fs::create_dir_all(record.parent().unwrap()).unwrap();
    // `project` is the path in hex (`/nowhere`).
    std::fs::write(
        &record,
        b"kind=run\npid=1\nstart=999999999999\nproject=2f6e6f7768657265\n",
    )
    .unwrap();

    let live = std::process::id();
    common::write_session_record(dir.path(), live, "project", Path::new("/nowhere"));

    let out = sbx_command(&["__complete", "--", "session", "logs", ""])
        .env("XDG_DATA_HOME", dir.path())
        .output()
        .expect("spawn sbx");

    assert!(out.status.success(), "the oracle failed: {out:?}");
    let offered = stdout_of(&out);
    assert!(
        offered
            .lines()
            .any(|l| l.split('\t').next() == Some(live.to_string().as_str())),
        "the registry was not read: {offered:?}"
    );
    assert!(
        record.exists(),
        "a keystroke reclaimed the session registry: {out:?}"
    );
}

fn shell_available(shell: &str) -> bool {
    Command::new(shell)
        .arg("-c")
        .arg("exit 0")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Run a script through `shell`, with the sbx under test first on `PATH`.
fn run_shell(shell: &str, script: &str) -> Output {
    shell_command(shell, script)
        .output()
        .unwrap_or_else(|e| panic!("spawn {shell}: {e}"))
}

/// The command [`run_shell`] runs. The `PATH` is set by the script and not by the environment alone:
/// both shells read a startup file first (`~/.zshenv`, `$BASH_ENV`), and one that puts a directory
/// in front would have the emitted script ask an installed `sbx`.
fn shell_command(shell: &str, script: &str) -> Command {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let path =
        std::env::join_paths(std::iter::once(bin_dir()).chain(std::env::split_paths(&inherited)))
            .expect("a PATH entry holds a `:`");
    let mut cmd = Command::new(shell);
    common::isolate(&mut cmd, "");
    cmd.arg("-c")
        .arg(format!("export PATH={}\n{script}", sh(Path::new(&path))));
    cmd
}

/// A shell driven here asks the binary under test, whatever a startup file does to `PATH`.
#[test]
fn a_driven_shell_reaches_the_binary_under_test_past_a_startup_file() {
    let dir = scratch("startup");
    let installed = dir.join("installed");
    std::fs::create_dir(&installed).unwrap();
    common::write_executable(&installed.join("sbx"), "#!/bin/sh\nexit 0\n");
    let startup = dir.join(".zshenv");
    std::fs::write(&startup, format!("PATH={}:$PATH\n", sh(&installed))).unwrap();
    let (mut asked, mut astray) = (0, Vec::new());
    for shell in ["bash", "zsh"] {
        if !shell_available(shell) {
            continue;
        }
        asked += 1;
        let out = shell_command(shell, "command -v sbx")
            .env("BASH_ENV", &startup)
            .env("ZDOTDIR", dir.path())
            .output()
            .unwrap_or_else(|e| panic!("spawn {shell}: {e}"));
        if Path::new(stdout_of(&out).trim_end()) != Path::new(env!("CARGO_BIN_EXE_sbx")) {
            astray.push((shell, out));
        }
    }
    assert!(astray.is_empty(), "{astray:?}");
    if asked == 0 {
        skip_incapable!("skipping the driven shells: neither bash nor zsh is installed");
    }
}

#[test]
fn every_supported_shell_emits_a_script_in_silence() {
    for shell in ["bash", "zsh"] {
        let out = sbx(&["completion", shell]);
        assert!(
            out.status.success(),
            "`sbx completion {shell}` should exit 0"
        );
        assert!(
            !out.stdout.is_empty(),
            "`sbx completion {shell}` emitted nothing"
        );
        // The script is `eval`'d: anything on stderr lands in the user's terminal at shell
        // startup, and anything unexpected on stdout is evaluated as shell code.
        assert!(
            out.stderr.is_empty(),
            "`sbx completion {shell}` wrote to stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn the_oracle_answers_in_silence() {
    // Called on every completion request, so silence on stderr is load-bearing, and the
    // answer must be one plain `name<TAB>description` line per candidate.
    let out = sbx(&["__complete", "--", ""]);
    assert!(out.status.success());
    assert!(
        out.stderr.is_empty(),
        "the oracle wrote to stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_of(&out);
    assert!(stdout.lines().count() > 10, "expected the command list");
    for line in stdout.lines() {
        assert_eq!(
            line.matches('\t').count(),
            1,
            "a candidate line carries exactly one separator: {line:?}"
        );
        let name = line.split('\t').next().unwrap();
        assert!(!name.is_empty(), "empty candidate in {line:?}");
        assert!(
            !name.contains(' '),
            "a candidate is a single word: {name:?}"
        );
    }
    let names: Vec<&str> = stdout
        .lines()
        .filter_map(|l| l.split('\t').next())
        .collect();
    assert!(names.contains(&"run"));
    assert!(names.contains(&"completion"));
}

/// Behind `projects list` and `projects rm` the oracle offers what that verb takes: the trees
/// behind `rm`, under either spelling, and neither verb's flags behind the other.
#[test]
fn each_projects_verb_completes_its_own_words() {
    let dir = scratch("projects");
    std::fs::create_dir_all(dir.join("sbx/projects/0123456789abcdef/home")).unwrap();
    let names = |args: &[&str]| -> Vec<String> {
        let out = sbx_command(&[&["__complete", "--"][..], args].concat())
            .env("XDG_DATA_HOME", dir.path())
            .output()
            .expect("spawn sbx");
        stdout_of(&out)
            .lines()
            .filter_map(|l| l.split('\t').next().map(str::to_string))
            .collect()
    };
    for verb in ["rm", "remove"] {
        assert_eq!(
            names(&["projects", verb, ""]),
            ["0123456789abcdef"],
            "behind `projects {verb}`"
        );
    }
    assert_eq!(names(&["projects", "list", "--"]), ["--help", "--json"]);
    let rm = names(&["projects", "rm", "--"]);
    assert!(
        rm.contains(&"--dead".to_string()) && !rm.contains(&"--json".to_string()),
        "behind `projects rm`: {rm:?}"
    );
}

/// Behind each `storage` verb the oracle offers the flags that verb reads, and no other. The seven
/// verbs share one option parser, which refuses a flag the verb does not read, so offering the
/// flags of the whole namespace completed commands that are refused.
#[test]
fn each_storage_verb_completes_its_own_flags() {
    let flags = |verb: &str| -> Vec<String> {
        let mut offered: Vec<String> =
            stdout_of(&sbx(&["__complete", "--", "storage", verb, "--"]))
                .lines()
                .filter_map(|l| l.split('\t').next().map(str::to_string))
                .collect();
        offered.sort();
        offered
    };
    let mut wrong = Vec::new();
    for (verb, reads) in [
        (
            "init",
            &["--image", "--label", "--metadata-dup", "--size"][..],
        ),
        ("migrate", &["--force", "--image"][..]),
        ("use", &["--force", "--image"][..]),
        ("status", &["--image", "--json"][..]),
        ("up", &["--image"][..]),
        ("down", &["--image"][..]),
        ("unuse", &[][..]),
    ] {
        let mut want: Vec<String> = reads.iter().map(|f| (*f).to_string()).collect();
        want.push("--help".to_string());
        want.sort();
        let offered = flags(verb);
        if offered != want {
            wrong.push(format!(
                "behind `storage {verb}`: {offered:?}, not {want:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Each kind of `sbx test` offers the flags it reads, and no other's.
#[test]
fn each_kind_of_test_completes_its_own_flags() {
    let mut wrong = Vec::new();
    for (kind, want) in [
        (
            "net",
            &["--app", "--help", "--json", "--method", "-X", "-a"][..],
        ),
        ("fs", &["--app", "--help", "--json", "-a"]),
        ("proc", &["--app", "--caller", "--help", "--json", "-a"]),
    ] {
        let listed = stdout_of(&sbx(&["__complete", "--", "test", kind, "-"]));
        let mut offered: Vec<&str> = listed
            .lines()
            .filter_map(|line| line.split('\t').next())
            .collect();
        offered.sort();
        if offered != want {
            wrong.push(format!("behind `test {kind}`: {offered:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Each verb of `plugins` that answers a document offers the flag that asks for it.
#[test]
fn the_plugin_verbs_complete_their_json_flag() {
    for (path, want) in [
        (&["plugins", "verify"][..], &["--help", "--json"][..]),
        (&["plugins", "upgrade"], &["--dry-run", "--help", "--json"]),
        (&["plugins", "store", "info"], &["--help", "--json"]),
    ] {
        let listed = stdout_of(&sbx(&[&["__complete", "--"], path, &["--"]].concat()));
        let mut offered: Vec<&str> = listed
            .lines()
            .filter_map(|line| line.split('\t').next())
            .collect();
        offered.sort();
        assert_eq!(offered, want, "behind `{}`", path.join(" "));
    }
}

/// Each listing of the task plane offers `--json` beside its other flags, and `stop`, which lists
/// nothing, does not.
#[test]
fn the_listings_of_the_task_plane_complete_their_json_flag() {
    let mut wrong = Vec::new();
    for (verb, listing) in [
        ("list", true),
        ("secrets", true),
        ("status", true),
        ("show", true),
        ("logs", true),
        ("stop", false),
    ] {
        let listed = stdout_of(&sbx(&["__complete", "--", "task", verb, "--"]));
        let mut offered: Vec<&str> = listed
            .lines()
            .filter_map(|line| line.split('\t').next())
            .collect();
        offered.sort();
        let want = match listing {
            true => &["--help", "--json", "--session"][..],
            false => &["--help", "--session"],
        };
        if offered != want {
            wrong.push(format!("behind `task {verb}`: {offered:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `proc pending` offers its two verbs beside its own flags, and behind either verb those it takes
/// are offered, `--json` of the listing left out.
#[test]
fn each_proc_pending_verb_completes_its_own_words() {
    const KEEPING: &[&str] = &[
        "--app",
        "--for",
        "--global",
        "--help",
        "--local",
        "--save",
        "--session",
    ];
    let names = |args: &[&str]| -> Vec<String> {
        let mut argv = vec!["__complete", "--"];
        argv.extend_from_slice(args);
        let mut offered: Vec<String> = stdout_of(&sbx(&argv))
            .lines()
            .filter_map(|l| l.split('\t').next().map(str::to_string))
            .collect();
        offered.sort();
        offered
    };
    let mut wrong = Vec::new();
    for (line, want) in [
        (
            &["proc", "pending", ""][..],
            &["--app", "--help", "--json", "-a", "allow", "deny"][..],
        ),
        (&["proc", "pending", "allow", "--"], KEEPING),
        (&["proc", "pending", "deny", "--"], KEEPING),
    ] {
        let offered = names(line);
        if offered != want {
            wrong.push(format!("behind {line:?}: {offered:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_oracle_narrows_as_the_path_deepens() {
    let names = |args: &[&str]| -> Vec<String> {
        let mut argv = vec!["__complete", "--"];
        argv.extend_from_slice(args);
        stdout_of(&sbx(&argv))
            .lines()
            .filter_map(|l| l.split('\t').next().map(str::to_string))
            .collect()
    };
    assert!(names(&["app", ""]).contains(&"import".to_string()));
    assert_eq!(names(&["plugins", "store", "publ"]), ["publish"]);
    assert!(names(&["run", "--det"]).contains(&"--detach".to_string()));
    // Past a `--` the words belong to the launched command: none of sbx's own names, and
    // the file marker rather than an empty answer, so the shell completes that word.
    assert_eq!(names(&["run", "--", ""]), ["__sbx_files__"]);
    assert_eq!(names(&["run", "--", "ls", ""]), ["__sbx_files__"]);
}

#[test]
fn an_unsupported_shell_is_refused_by_name() {
    // Fail closed: emitting nothing, or a bash script for an unknown shell, would leave the
    // user with a silently broken completion instead of an answer.
    let out = sbx(&["completion", "fish"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stdout.is_empty(),
        "nothing may be emitted for a refusal"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("fish"), "the refusal must name the shell");
    assert!(stderr.contains("bash") && stderr.contains("zsh"));

    // No shell at all shows the page, and a second operand is rejected rather than ignored.
    assert_eq!(sbx(&["completion"]).status.code(), Some(2));
    assert_eq!(sbx(&["completion", "bash", "zsh"]).status.code(), Some(2));

    // A help flag is not a shell name: it is intercepted before the verb runs, so it shows
    // the page rather than being refused as an unsupported shell called `--help`.
    let help = sbx(&["completion", "--help"]);
    assert!(
        help.status.success(),
        "`sbx completion --help` should exit 0"
    );
    assert!(stdout_of(&help).contains("sbx completion —"));
}

#[test]
fn the_bash_script_parses_and_completes() {
    if !shell_available("bash") {
        skip_incapable!("skipping bash completion drive: bash is not installed");
        return;
    }
    let script = stdout_of(&sbx(&["completion", "bash"]));
    let dir = scratch("bash");
    let path = dir.join("sbx.bash");
    std::fs::write(&path, &script).expect("write script");

    // Valid shell first: a syntax error would make every assertion below meaningless.
    let syntax = run_shell("bash", &format!("bash -n {}", sh(&path)));
    assert!(
        syntax.status.success(),
        "the emitted bash script does not parse: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // Then drive the real completion function the way bash does: set the words and the
    // cursor index, call it, and read back what it offered.
    let drive = |words: &[&str], cword: usize| -> Vec<String> {
        let quoted: Vec<String> = words.iter().map(|w| sh_word(w)).collect();
        let out = run_shell(
            "bash",
            &format!(
                "source {}; COMP_WORDS=({}); COMP_CWORD={cword}; \
                 _sbx_complete; printf '%s\\n' \"${{COMPREPLY[@]}}\"",
                sh(&path),
                quoted.join(" ")
            ),
        );
        assert!(
            out.status.success(),
            "driving the function failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout_of(&out)
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };

    // A bare prefix completes commands; an empty cursor word lists them all.
    assert_eq!(drive(&["sbx", "comp"], 1), ["completion"]);
    assert!(drive(&["sbx", ""], 1).contains(&"run".to_string()));
    // A subcommand, then a flag.
    assert!(drive(&["sbx", "app", "imp"], 2).contains(&"import".to_string()));
    assert!(drive(&["sbx", "run", "--det"], 2).contains(&"--detach".to_string()));
    // Three levels deep.
    assert_eq!(drive(&["sbx", "plugins", "store", "rek"], 3), ["rekey"]);
}

#[test]
fn a_path_position_completes_files_in_a_real_bash() {
    if !shell_available("bash") {
        skip_incapable!("skipping the bash file-completion drive: bash is not installed");
        return;
    }
    let dir = scratch("bash-files");
    let script = dir.join("sbx.bash");
    std::fs::write(&script, stdout_of(&sbx(&["completion", "bash"]))).expect("write script");
    std::fs::write(dir.join("plain.toml"), b"").expect("a fixture file");
    // A name holding a space: the case word splitting quietly turns into two candidates.
    std::fs::write(dir.join("spaced name.toml"), b"").expect("a fixture file");

    let drive = |words: &[&str], cword: usize| -> Vec<String> {
        let quoted: Vec<String> = words.iter().map(|w| sh_word(w)).collect();
        let out = run_shell(
            "bash",
            &format!(
                "cd -- {dir}; source {script}; COMP_WORDS=({words}); COMP_CWORD={cword}; \
                 _sbx_complete; printf '%s\\n' \"${{COMPREPLY[@]}}\"",
                dir = sh(dir.path()),
                script = sh(&script),
                words = quoted.join(" ")
            ),
        );
        assert!(
            out.status.success(),
            "driving the function failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout_of(&out)
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };

    // `--bind <path[:ro|:rw]>` names a path sbx cannot enumerate, so the marker hands the
    // word to bash. One file, one candidate — the space must not split it in two.
    assert_eq!(
        drive(&["sbx", "run", "--bind", "spaced"], 3),
        ["spaced name.toml"]
    );
    // Past a `--` the line belongs to the launched command. Answering nothing there would
    // leave `sbx run -- ls <TAB>` completing nothing at all, so the word is the shell's.
    assert_eq!(drive(&["sbx", "run", "--", "ls", "pl"], 4), ["plain.toml"]);
}

#[test]
fn a_path_position_reaches_zshs_own_file_completion() {
    if !shell_available("zsh") {
        skip_incapable!("skipping the zsh file-completion drive: zsh is not installed");
        return;
    }
    let dir = scratch("zsh-files");
    let script = dir.join("_sbx");
    std::fs::write(&script, stdout_of(&sbx(&["completion", "zsh"]))).expect("write script");

    // `_files` is zsh's own file completion and needs a real completion context, which a
    // driven function does not have, so it stands in for itself here. What that still pins
    // is the half this script owns, and the half whose shape differs from bash's: the
    // marker branch is reached from *inside* the loop reading the oracle, and it hands the
    // word over rather than rendering the marker as a candidate. The bash sibling above
    // drives the real file completion end to end.
    let driver = format!(
        r#"
        compdef() {{ : }}
        _files() {{ print -r -- FILES }}
        _describe() {{ local n=${{@[-1]}}; local -a a; a=( ${{(P)n}} ); print -rl -- ${{a%%:*}} }}
        source {script}
        drive() {{ words=(sbx "$@"); CURRENT=${{#words}}; _sbx }}
        print -r -- "bind=$(drive run --bind spa)"
        print -r -- "dashdash=$(drive run -- ls pl)"
        print -r -- "verb=$(drive comp)"
        "#,
        script = sh(&script)
    );
    let out = run_shell("zsh", &driver);
    let stdout = stdout_of(&out);
    let says = |line: &str| stdout.lines().any(|l| l == line);
    // A path a flag names, and every word past a `--`, are zsh's to complete.
    assert!(
        says("bind=FILES"),
        "`--bind` did not reach _files:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        says("dashdash=FILES"),
        "the line past a `--` did not reach _files:\n{stdout}"
    );
    // A command position still completes verbs, and never reaches file completion.
    assert!(says("verb=completion"), "a verb position broke:\n{stdout}");
    // The marker is an instruction, never something the user can be offered.
    assert!(
        !stdout.contains("__sbx_files__"),
        "the marker leaked into the menu:\n{stdout}"
    );
}

/// An app only the project's config declares is one every verb but `app rm` takes. A cloned
/// repository writes that file, so a name in it that reads as an option is not offered.
#[test]
fn what_the_project_declares_is_offered_where_it_is_taken() {
    let dir = scratch("declared");
    let apps = dir.join("config/sbx/apps");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(apps.join("imported.toml"), "").unwrap();
    std::fs::write(
        dir.join(".sbx.toml"),
        "[app.ours]\ncmd = \"sh\"\n[app.\"--purge\"]\ncmd = \"sh\"\n[app.\"a/b\"]\n\
         [task.build]\ncmd = \"sh\"\n[task.\"--detach\"]\ncmd = \"sh\"\n\
         [network]\nmode = \"deny\"\nallow = [\"--all\", \"a.test\"]\n",
    )
    .unwrap();
    for (typed, wants) in [
        (&["app", "run", ""][..], &["imported", "ours"][..]),
        (&["app", "show", ""], &["imported", "ours"]),
        (&["net", "rules", "--app", ""], &["imported", "ours"]),
        (&["app", "rm", ""], &["imported"]),
        (&["task", "run", ""], &["build"]),
        (&["net", "unallow", ""], &["a.test"]),
        // Past a `--` nothing is read as an option, so the rule is one the verb takes.
        (&["net", "unallow", "--", ""], &["--all", "a.test"]),
    ] {
        let out = sbx_command(&["__complete", "--"])
            .args(typed)
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .output()
            .expect("spawn sbx");
        let said = stdout_of(&out);
        let names: Vec<_> = said
            .lines()
            .filter_map(|line| line.split('\t').next())
            .collect();
        assert_eq!(names, wants, "{typed:?}");
    }
}

/// A value written against its flag is completed where the verb reads that form, and a verb whose
/// parser gains or loses it is one the oracle has to follow. So wherever the oracle has an answer
/// behind `--flag ` and none behind `--flag=`, the verb itself is asked, and refuses the word.
#[test]
fn a_flag_completed_with_no_value_against_it_is_one_the_verb_refuses_there() {
    let dir = scratch("inline");
    std::fs::write(dir.join(".sbx.toml"), "[app.ours]\ncmd = \"sh\"\n").unwrap();
    let run = |words: &[&str]| {
        let mut command = sbx_command(words);
        command
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_STATE_HOME", dir.join("state"));
        // A flag read where it is refused today would run its verb, and one of them serves until it
        // is stopped.
        common::procs::output_within(&mut command, Duration::from_secs(60))
            .unwrap_or_else(|| panic!("`sbx {}` did not end", words.join(" ")))
    };
    let offered = |path: &[&str], cursor: &[&str]| -> Vec<String> {
        let out = run(&[&["__complete", "--"], path, cursor].concat());
        let names = stdout_of(&out);
        let names = names.lines().filter_map(|line| line.split('\t').next());
        names.map(str::to_string).collect()
    };
    let (mut asked, mut completed) = (0, Vec::new());
    for path in walk() {
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        if path[0] == "help" {
            continue;
        }
        for flag in offered(&path, &["--"]) {
            let line = format!("{} {flag}=", path.join(" "));
            if !offered(&path, &[&format!("{flag}=")]).is_empty() {
                completed.push(line);
            } else if flag != "--help" && !offered(&path, &[&flag, ""]).is_empty() {
                let out = run(&[&path[..], &[&format!("{flag}=x")]].concat());
                let said = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(2), "`sbx {line}x` was read: {said}");
                // Refused as a word, not for the value it carries.
                let refused =
                    said.contains(&format!("{flag}=x")) || said.contains("takes no value");
                assert!(refused, "`sbx {line}x`: {said}");
                asked += 1;
            }
        }
    }
    assert!(asked > 100, "only {asked} flags were asked about");
    for line in ["run --net=", "app run --config=", "upgrade --app="] {
        assert!(completed.iter().any(|done| done == line), "{completed:?}");
    }
}

/// The line a Tab leaves in `shell`, an interactive one under a terminal, for each of `typed`. The
/// shell sources the script it is given, in a project of its own.
fn lines_after_a_tab(shell: &str, before: &str, typed: &[&str]) -> Vec<String> {
    let dir = scratch(shell);
    let project = dir.join("project");
    std::fs::create_dir_all(project.join("sub")).unwrap();
    for file in ["over.toml", "spaced $name.toml", "sub/inner.toml"] {
        std::fs::write(project.join(file), "").unwrap();
    }
    std::fs::write(
        project.join(".sbx.toml"),
        "[app.ours]\ncmd = \"sh\"\n[fs]\ndeny = [\"~/.keys\", \"certs/*.pem\"]\n\
         [network]\nmode = \"deny\"\nallow = [\"*.one.test\", \"*.two.test\", \"api.test:443\", \
         \"{GET,HEAD}brace.test\"]\n",
    )
    .unwrap();
    let mut pty = Pty::open(None);
    let mut command = Command::new(shell);
    let path = std::env::var("PATH").unwrap_or_default();
    common::pin_inherited_environment(&mut command)
        .args(match shell {
            "bash" => &["--norc", "--noprofile", "-i"][..],
            _ => &["-f", "-i"],
        })
        .current_dir(&project)
        .env("PATH", format!("{}:{path}", bin_dir().display()))
        .env("HOME", dir.path())
        .env("INPUTRC", "/dev/null")
        .env("TERM", "dumb")
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .stdin(pty.stdio())
        .stdout(pty.stdio())
        .stderr(pty.stdio());
    controlled_through(&mut command, 0);
    let _shell = Reaped(command.spawn().expect("spawn the shell"));
    drop(command);
    pty.release_slave();

    // Ctrl-G prints the line as the shell holds it.
    let setup = match shell {
        "bash" => {
            "source <(sbx completion bash)\n\
             bind -x '\"\\C-g\": printf \"\\nHELD<%s>\\n\" \"$READLINE_LINE\"'\n"
        }
        _ => {
            "unsetopt beep; autoload -U compinit; compinit -u -d ./dump\n\
             source <(sbx completion zsh)\n\
             held() { print; print -r -- \"HELD<$BUFFER>\"; zle redisplay }\n\
             zle -N held; bindkey '^G' held; bindkey '^U' kill-whole-line\n"
        }
    };
    let by = Instant::now() + Duration::from_secs(120);
    let mut out = Vec::new();
    pty.send(format!("{before}\n{setup}echo REA\"\"DY\n").as_bytes());
    let ready = |out: &[u8]| String::from_utf8_lossy(out).contains("READY");
    let up = pty.read_until(&mut out, by, ready);
    assert!(up, "{shell}: {}", String::from_utf8_lossy(&out));
    let held = |out: &[u8]| {
        let text = String::from_utf8_lossy(out).into_owned();
        let line = text.split("\nHELD<").nth(1)?.split_once(">\r")?.0;
        Some(line.to_string())
    };
    typed
        .iter()
        .map(|line| {
            out.clear();
            pty.send(format!("{line}\t\x07").as_bytes());
            pty.read_until(&mut out, by, |out| held(out).is_some());
            pty.send(b"\x15");
            held(&out)
                .unwrap_or_else(|| panic!("{shell}, `{line}`: {}", String::from_utf8_lossy(&out)))
        })
        .collect()
}

/// What a Tab leaves on the line is what the verb then reads, so it is asserted in the shells
/// themselves: how a line is cut into words, how much of the word under the cursor a candidate
/// replaces, what is quoted and whether a space follows are theirs, and none of them shows in what a
/// driven function hands back.
#[test]
fn a_tab_leaves_the_line_the_verb_reads() {
    // The line typed, then the line held.
    let cases = [
        ("sbx run --config ", "sbx run --config @"),
        ("sbx run --config ove", "sbx run --config ove"),
        ("sbx run --config @ove", "sbx run --config @over.toml "),
        ("sbx run --config=@ove", "sbx run --config=@over.toml "),
        ("sbx run --config @su", "sbx run --config @sub/"),
        (
            "sbx run --config=@sub/",
            "sbx run --config=@sub/inner.toml ",
        ),
        (
            "sbx run --config @sp",
            "sbx run --config @spaced\\ \\$name.toml ",
        ),
        ("sbx run --bind=su", "sbx run --bind=sub/"),
        ("sbx run --bind sp", "sbx run --bind spaced\\ \\$name.toml "),
        ("sbx run --net=sh", "sbx run --net=shared "),
        ("sbx run --limit memory_h", "sbx run --limit memory_high="),
        ("sbx run --limit=memory_h", "sbx run --limit=memory_high="),
        ("sbx net unallow *.on", "sbx net unallow \\*.one.test "),
        ("sbx net unallow \\*.on", "sbx net unallow \\*.one.test "),
        ("sbx net unallow '*.on", "sbx net unallow '*.on"),
        ("sbx app run \"ou", "sbx app run \"ou"),
        (
            "sbx net unallow api.test:4",
            "sbx net unallow api.test:443 ",
        ),
        ("sbx fs undeny ~/.k", "sbx fs undeny \\~/.keys "),
        ("sbx fs undeny cer", "sbx fs undeny certs/\\*.pem "),
        (
            "sbx net unallow \\{GE",
            "sbx net unallow \\{GET,HEAD\\}brace.test ",
        ),
        ("sbx trust ${PWD}/su", "sbx trust ${PWD}/sub/"),
        ("sbx app run ou", "sbx app run ours "),
        ("sbx net logs --verdict=al", "sbx net logs --verdict=al"),
    ];
    // A brace is the shells' own as well: the line typed, then the one held by bash and by zsh. An
    // unprotected one is an expansion being written to zsh, which leaves the line as it is, and a
    // quoted one is a word bash matches with its quotes.
    let braces = [
        (
            "sbx net unallow {",
            "sbx net unallow \\{GET,HEAD\\}brace.test ",
            "sbx net unallow {",
        ),
        (
            "sbx net unallow {GET,",
            "sbx net unallow \\{GET,HEAD\\}brace.test ",
            "sbx net unallow {GET,",
        ),
        (
            "sbx net unallow '{'GE",
            "sbx net unallow '{'GE",
            "sbx net unallow '{GET,HEAD}brace.test' ",
        ),
    ];
    let typed: Vec<&str> = (cases.iter().map(|(typed, _)| *typed))
        .chain(braces.iter().map(|(typed, ..)| *typed))
        .collect();
    // bash cuts the line on `$COMP_WORDBREAKS`, which some take `:`, `=` and `@` out of.
    let uncut = "COMP_WORDBREAKS=$' \\t\\n'";
    // zsh asks each completer in turn, and goes on to the next where one had nothing.
    let guessing = "zstyle ':completion:*' completer _complete _approximate";
    for (shell, before) in [
        ("bash", ""),
        ("bash", uncut),
        ("zsh", ""),
        ("zsh", guessing),
    ] {
        if !shell_available(shell) {
            skip_incapable!("skipping {shell}'s own completion: {shell} is not installed");
            continue;
        }
        let held = lines_after_a_tab(shell, before, &typed);
        for ((typed, wants), held) in cases.iter().zip(&held) {
            assert_eq!(held, wants, "{shell} {before}, `{typed}`");
        }
        for ((typed, in_bash, in_zsh), held) in braces.iter().zip(&held[cases.len()..]) {
            let wants = if shell == "zsh" { in_zsh } else { in_bash };
            assert_eq!(held, wants, "{shell} {before}, `{typed}`");
        }
    }
}

#[test]
fn the_zsh_script_parses_and_registers_itself() {
    if !shell_available("zsh") {
        skip_incapable!("skipping zsh completion check: zsh is not installed");
        return;
    }
    let script = stdout_of(&sbx(&["completion", "zsh"]));
    let dir = scratch("zsh");
    let path = dir.join("_sbx");
    std::fs::write(&path, &script).expect("write script");

    let syntax = run_shell("zsh", &format!("zsh -n {}", sh(&path)));
    assert!(
        syntax.status.success(),
        "the emitted zsh script does not parse: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // Sourced into a shell whose completion system is up, the script must define `_sbx` and
    // bind it to the `sbx` command — the half a `zsh -n` cannot see. `compinit -u -d` keeps
    // the run off the user's own dump and skips the insecure-directory prompt.
    let out = run_shell(
        "zsh",
        &format!(
            "autoload -U compinit && compinit -u -d {dump}; source {script}; \
             print -r -- \"defined=${{+functions[_sbx]}} bound=${{_comps[sbx]}}\"",
            dump = sh(&dir.join("zcompdump")),
            script = sh(&path)
        ),
    );
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("defined=1"),
        "the script must define _sbx: {stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("bound=_sbx"),
        "the script must bind _sbx to the sbx command: {stdout}"
    );
}

// ---- exhaustive sweeps over the whole command tree ---------------------------------
//
// The tests above pin the shapes that matter one at a time. These three walk the tree the
// binary actually offers and assert the property for every path in it, in the real shells.

#[test]
fn the_completion_tree_and_the_help_tree_are_the_same_tree() {
    // Completion is only trustworthy if what it offers is what the CLI accepts. Every name
    // the walk reaches must resolve to a real page, so a candidate can never name a command
    // that does not exist.
    let paths = walk();
    assert!(
        paths.len() > 150,
        "the walk found only {} paths — did it stop early?",
        paths.len()
    );
    let mut checked = 0;
    for path in &paths {
        // `help` is a real verb with no page of its own; under it the tree is mirrored, so
        // the page to look for is the one for the rest of the path.
        let effective: Vec<&str> = path
            .iter()
            .map(String::as_str)
            .skip_while(|w| *w == "help")
            .collect();
        if effective.is_empty() {
            continue; // the bare `help` verb itself
        }
        let mut argv = vec!["help"];
        argv.extend(effective.iter().copied());
        let out = sbx(&argv);
        assert!(
            out.status.success(),
            "completion offers `sbx {}` but there is no page for it",
            path.join(" ")
        );
        assert!(
            stdout_of(&out).contains(&format!("sbx {} —", effective.join(" "))),
            "`sbx {}` rendered the wrong page",
            argv.join(" ")
        );
        checked += 1;
    }
    assert!(checked > 150, "only {checked} paths cross-checked");
}

#[test]
fn every_command_path_completes_in_a_real_bash() {
    if !shell_available("bash") {
        skip_incapable!("skipping the bash sweep: bash is not installed");
        return;
    }
    let dir = scratch("bash-sweep");
    let script = dir.join("sbx.bash");
    std::fs::write(&script, stdout_of(&sbx(&["completion", "bash"]))).expect("write script");
    let paths = walk();
    let case_file = dir.join("cases.tsv");
    std::fs::write(&case_file, cases(&paths)).expect("write cases");

    // One bash process for the whole sweep: sourcing the script once and driving the
    // function per case, exactly as bash does on a keypress.
    let driver = format!(
        r#"
        source {script}
        bad=0; n=0
        while IFS=$'\x1f' read -r expected cursor parent; do
            read -ra ws <<< "$parent"
            COMP_WORDS=(sbx "${{ws[@]}}" "$cursor")
            COMP_CWORD=$(( ${{#COMP_WORDS[@]}} - 1 ))
            COMPREPLY=()
            _sbx_complete
            hit=0
            for c in "${{COMPREPLY[@]}}"; do
                [ "$c" = "$expected" ] && hit=1 && break
            done
            if [ $hit -eq 0 ]; then
                echo "MISS: '$expected' after 'sbx $parent' with cursor '$cursor'"
                bad=1
            fi
            n=$((n+1))
        done < {cases}
        echo "CHECKED=$n"
        [ $bad -eq 0 ] && echo SWEEP_OK
        "#,
        script = sh(&script),
        cases = sh(&case_file)
    );
    let out = run_shell("bash", &driver);
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("SWEEP_OK"),
        "bash sweep failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let checked: usize = stdout
        .lines()
        .find_map(|l| l.strip_prefix("CHECKED="))
        .and_then(|n| n.parse().ok())
        .expect("the driver reports how many cases it ran");
    assert_eq!(checked, paths.len() * 2, "the driver skipped cases");
    assert!(checked > 300, "only {checked} bash cases run");
}

#[test]
fn every_command_path_completes_in_a_real_zsh() {
    if !shell_available("zsh") {
        skip_incapable!("skipping the zsh sweep: zsh is not installed");
        return;
    }
    let dir = scratch("zsh-sweep");
    let script = dir.join("_sbx");
    std::fs::write(&script, stdout_of(&sbx(&["completion", "zsh"]))).expect("write script");
    let paths = walk();
    let case_file = dir.join("cases.tsv");
    std::fs::write(&case_file, cases(&paths)).expect("write cases");

    // Driving `_sbx` outside a real completion context means standing in for the three
    // completion-system entry points it uses. `_describe` receives the *name* of the
    // candidate array as its last argument, and each entry is `name:description`.
    let driver = format!(
        r#"
        compdef() {{ : }}
        _files() {{ : }}
        _describe() {{ local n=${{@[-1]}}; local -a a; a=( ${{(P)n}} ); print -rl -- ${{a%%:*}} }}
        source {script}
        bad=0; n=0
        while IFS=$'\x1f' read -r expected cursor parent; do
            ws=(${{=parent}})
            words=(sbx $ws "$cursor")
            CURRENT=${{#words}}
            got=(${{(f)"$(_sbx)"}})
            if (( ${{got[(I)$expected]}} == 0 )); then
                print -r -- "MISS: '$expected' after 'sbx $parent' with cursor '$cursor'"
                bad=1
            fi
            n=$((n+1))
        done < {cases}
        print -r -- "CHECKED=$n"
        (( bad == 0 )) && print -r -- SWEEP_OK
        "#,
        script = sh(&script),
        cases = sh(&case_file)
    );
    let out = run_shell("zsh", &driver);
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("SWEEP_OK"),
        "zsh sweep failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let checked: usize = stdout
        .lines()
        .find_map(|l| l.strip_prefix("CHECKED="))
        .and_then(|n| n.parse().ok())
        .expect("the driver reports how many cases it ran");
    assert_eq!(checked, paths.len() * 2, "the driver skipped cases");
    assert!(checked > 300, "only {checked} zsh cases run");
}

/// The oracle never reads a file outside the profiles directory, whatever `--app` spells.
///
/// A removal verb offers the rules it would take out, read from the file it would edit: with `-g`
/// and an app, that app's profile. The profile is `apps/<name>.toml`, so the name is a path
/// component, and the completion path has nothing to refuse one with: every verb that *writes*
/// through the same derivation validates the name and says so, while the oracle prints candidates
/// and nothing else. Joined as it is typed, `--app ../../evil` would read the file beside the
/// profiles directory and offer its rules as if they were the app's.
///
/// Both halves are asserted, because a guard that also broke the ordinary case would pass a test
/// that only checked the traversal.
#[test]
fn the_oracle_offers_no_rule_from_outside_the_profiles_directory() {
    let dir = scratch("traversal");
    let apps = dir.join("sbx/apps");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(
        apps.join("demo.toml"),
        b"[network]\nmode = \"deny\"\nallow = [\"declared.example\"]\n",
    )
    .unwrap();
    // A sibling of the profiles directory, which `../../evil` addresses from inside it.
    std::fs::write(
        dir.join("evil.toml"),
        b"[network]\nmode = \"deny\"\nallow = [\"outside.example\"]\n",
    )
    .unwrap();

    // Both of sbx's homes and the working directory are the fixture's, so nothing the host holds
    // (a real profile, a project config beside the test run) can answer in the fixture's place.
    // And the oracle must have answered, in silence: a failed one offers nothing, which would pass
    // the traversal assertion below for the wrong reason.
    let ask = |app: &str| -> String {
        let out = sbx_command(&["__complete", "--", "net", "unallow", "-g", "--app", app, ""])
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path())
            .env("XDG_DATA_HOME", dir.join("data"))
            .output()
            .expect("spawn sbx");
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "the oracle failed for `--app {app}`: {out:?}"
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    assert!(
        ask("demo").contains("declared.example"),
        "the ordinary case must still offer the app's own rules"
    );
    let escaped = ask("../../evil");
    assert!(
        !escaped.contains("outside.example"),
        "a name spelling its way out of the profiles directory was read: {escaped}"
    );
}

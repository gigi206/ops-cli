//! Integration tests for `sbx --help` / `sbx help <command> [subcommand...]` /
//! `sbx <command> [subcommand] --help`.
//!
//! These exercise the usage surface only — no sandbox, no nix, no network — so they run
//! everywhere and fast. The load-bearing one is `every_command_and_verb_has_a_page`: it walks the
//! command tree the binary declares and asserts each path renders through both help routes.
//!
//! **What that does and does not defend.** The walk comes from the binary's own page table, so it
//! covers every page the moment one lands — no list here to forget. It cannot see the opposite
//! drift: a verb wired into a dispatcher that the table never heard of is absent from the walk, so
//! it is absent from this sweep too. That direction is a property of the dispatch and is answered
//! there, not by a list kept beside it, which would go stale while claiming to enumerate all of it.

mod common;
use common::{page_paths, sbx};

#[test]
fn top_level_help_lists_every_command() {
    let paths = page_paths();
    let top: Vec<&str> = paths
        .iter()
        .filter(|p| p.len() == 1)
        .map(|p| p[0].as_str())
        .collect();
    // The precondition, before the property: a walk that found nothing would satisfy every
    // assertion below by having nothing to check. The floor is well under the real count, so it
    // catches a broken walk without needing an edit each time a command lands.
    assert!(
        top.len() >= 20,
        "the walk found only {} top-level commands, so it is not walking",
        top.len()
    );
    for invocation in [&["--help"][..], &["-h"][..], &["help"][..]] {
        let out = sbx(invocation);
        assert!(out.status.success(), "`sbx {invocation:?}` should exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let listed = listed_under(&stdout, "Commands:");
        for cmd in &top {
            assert!(
                listed.contains(cmd),
                "`sbx {invocation:?}` did not list '{cmd}': {listed:?}"
            );
        }
    }
}

/// The names a help page lists under `heading` (`Commands:`, `Subcommands:`): the first word of
/// each line of that section, which ends at the first blank line.
///
/// A name is read as the word it is. Searched as a substring of the page, a command dropped from
/// the list would still be found inside another word or a summary: `run` in "a running sandbox",
/// `store` in "plugin stores", `trust` in `untrust`.
#[track_caller]
fn listed_under<'a>(page: &'a str, heading: &str) -> Vec<&'a str> {
    let Some((_, section)) = page.split_once(&format!("{heading}\n")) else {
        panic!("no `{heading}` section in:\n{page}");
    };
    section
        .lines()
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .collect()
}

#[test]
fn every_command_and_verb_has_a_page() {
    // Both routes to a page, over the whole declared tree: `sbx help <path>` and `sbx <path>
    // --help`. A page reachable through one and not the other is the drift this catches — a verb
    // whose help flag is swallowed by its own argument parsing reads as a working command until
    // someone asks it for help.
    let paths = page_paths();
    assert!(
        paths.len() >= 90,
        "the walk found only {} command paths, so it is not walking",
        paths.len()
    );
    for path in &paths {
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        let path = path.as_slice();
        let header = format!("sbx {} —", path.join(" "));

        let mut via_help = vec!["help"];
        via_help.extend_from_slice(path);
        let out = sbx(&via_help);
        assert!(
            out.status.success(),
            "`sbx help {path:?}` should exit 0 (is it in the table?)"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&header),
            "`sbx help {path:?}` did not render the page"
        );
        assert!(
            stdout.contains("Usage:"),
            "`sbx help {path:?}` had no Usage line"
        );
        assert!(
            !out.stdout.contains(&0x1b),
            "`sbx help {path:?}` emitted an ANSI escape on a captured stream"
        );

        let mut via_flag = path.to_vec();
        via_flag.push("--help");
        let out = sbx(&via_flag);
        assert!(out.status.success(), "`sbx {path:?} --help` should exit 0");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(&header),
            "`sbx {path:?} --help` did not render the page"
        );
        assert!(
            !out.stdout.contains(&0x1b),
            "`sbx {path:?} --help` emitted an ANSI escape on a captured stream"
        );
    }
}

/// Alternate spellings the dispatchers accept: the words a user types, the canonical path they
/// stand for, and the page header that must come back. Written out here rather than derived from
/// the binary's own alias table, so a wrong entry there fails this test instead of agreeing with
/// it.
const ALIASES: &[(&[&str], &[&str], &str)] = &[
    (&["log"], &["logs"], "sbx logs —"),
    (&["project"], &["projects"], "sbx projects —"),
    (&["secrets"], &["secret"], "sbx secret —"),
    (&["sessions"], &["session"], "sbx session —"),
    (&["tasks"], &["task"], "sbx task —"),
    (&["app", "ls"], &["app", "list"], "sbx app list —"),
    (&["fs", "log"], &["fs", "logs"], "sbx fs logs —"),
    (&["net", "log"], &["net", "logs"], "sbx net logs —"),
    (
        &["plugins", "ls"],
        &["plugins", "list"],
        "sbx plugins list —",
    ),
    (
        &["plugins", "store", "ls"],
        &["plugins", "store", "list"],
        "sbx plugins store list —",
    ),
    (&["proc", "list"], &["proc", "ls"], "sbx proc ls —"),
    (&["proc", "log"], &["proc", "logs"], "sbx proc logs —"),
    (&["secret", "ls"], &["secret", "list"], "sbx secret list —"),
    (&["session", "list"], &["session", "ls"], "sbx session ls —"),
    (
        &["session", "log"],
        &["session", "logs"],
        "sbx session logs —",
    ),
    (
        &["ssh-agent", "log"],
        &["ssh-agent", "logs"],
        "sbx ssh-agent logs —",
    ),
    (&["task", "ls"], &["task", "list"], "sbx task list —"),
    (&["task", "log"], &["task", "logs"], "sbx task logs —"),
    // An alias below an alias: the namespace is folded before its subcommand is read.
    (
        &["sessions", "list"],
        &["session", "ls"],
        "sbx session ls —",
    ),
    (
        &["projects", "ls"],
        &["projects", "list"],
        "sbx projects list —",
    ),
    (
        &["projects", "remove"],
        &["projects", "rm"],
        "sbx projects rm —",
    ),
];

#[test]
fn an_alias_shows_the_page_of_the_verb_it_stands_for() {
    // The help resolver has to know the aliases as well as the canonical names. With the canonical
    // names alone, `sbx plugins ls -h` would stop the descent at the alias and fall back to the
    // parent, the `plugins` namespace page. Every accepted spelling must reach the page of the verb
    // it runs.
    for (alias, _, header) in ALIASES {
        for flag in ["--help", "-h"] {
            let mut words = alias.to_vec();
            words.push(flag);
            let out = sbx(&words);
            assert!(out.status.success(), "`sbx {words:?}` should exit 0");
            assert!(
                String::from_utf8_lossy(&out.stdout).contains(header),
                "`sbx {words:?}` did not render `{header}`"
            );
        }
    }
}

#[test]
fn an_alias_is_indistinguishable_from_the_name_it_stands_for() {
    // The stronger property, and the one that covers `sbx help <path>` as well as the help flag:
    // typing an alias produces byte-for-byte what typing the canonical name produces — including
    // when that is a usage error (a verb with no page of its own answers the same way under both
    // spellings).
    // The two ways a page is asked for: a trailing help flag, and the `help` verb.
    fn invocation(path: &[&'static str], via_help_verb: bool) -> Vec<&'static str> {
        let mut words: Vec<&'static str> = if via_help_verb {
            vec!["help"]
        } else {
            Vec::new()
        };
        words.extend_from_slice(path);
        if !via_help_verb {
            words.push("--help");
        }
        words
    }

    for (alias, canonical, _) in ALIASES {
        for via_help_verb in [false, true] {
            let (typed, meant) = (
                invocation(alias, via_help_verb),
                invocation(canonical, via_help_verb),
            );
            let (a, b) = (sbx(&typed), sbx(&meant));
            assert_eq!(
                a.status.code(),
                b.status.code(),
                "`sbx {typed:?}` and `sbx {meant:?}` disagree on the exit code"
            );
            assert_eq!(
                String::from_utf8_lossy(&a.stdout),
                String::from_utf8_lossy(&b.stdout),
                "`sbx {typed:?}` and `sbx {meant:?}` print different pages"
            );
            assert_eq!(
                String::from_utf8_lossy(&a.stderr),
                String::from_utf8_lossy(&b.stderr),
                "`sbx {typed:?}` and `sbx {meant:?}` print different diagnostics"
            );
        }
    }
}

#[test]
fn a_subcommand_help_details_its_options() {
    // `sbx app import --help` must reach the import page (not the parent app page) and list its
    // own options, so a subcommand's flags are discoverable without reading the parent page.
    let out = sbx(&["app", "import", "--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("sbx app import —"),
        "should be the import page"
    );
    assert!(stdout.contains("Options:"));
    assert!(stdout.contains("--as"), "should document --as");
    assert!(stdout.contains("--force"), "should document --force");
}

#[test]
fn a_deep_subcommand_path_resolves() {
    // Three levels: both `sbx plugins store add --help` and `sbx help plugins store add`.
    for out in [
        sbx(&["plugins", "store", "add", "--help"]),
        sbx(&["help", "plugins", "store", "add"]),
    ] {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("sbx plugins store add —"),
            "wrong page: {stdout}"
        );
        assert!(stdout.contains("--key"), "should document --key");
        assert!(stdout.contains("--trust"), "should document --trust");
    }
}

#[test]
fn subcommands_are_listed_alphabetically() {
    let out = sbx(&["app", "--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The verbs of the Subcommands section, read as words: the ones named here are there, and the
    // whole column is in order. They are not compared by where `find` lands, because a verb missing
    // from the column is `None` there, and `None` orders before every `Some`.
    let verbs = listed_under(&stdout, "Subcommands:");
    for verb in ["export", "import", "list", "rm"] {
        assert!(
            verbs.contains(&verb),
            "the app page does not list `{verb}`: {verbs:?}"
        );
    }
    let mut sorted = verbs.clone();
    sorted.sort_unstable();
    assert_eq!(
        verbs, sorted,
        "the app page lists its subcommands out of order"
    );
}

/// Each `storage` verb has a page of its own, and `--help` reaches it from anywhere on the verb's
/// line, behind a flag and its value as much as right after the verb.
#[test]
fn each_storage_verb_has_a_page_of_its_own() {
    let mut wrong = Vec::new();
    for (verb, flag) in [
        ("init", &["--size", "2G"][..]),
        ("migrate", &["--force"][..]),
        ("use", &["--image", "/nonexistent/sbx.img"][..]),
        ("status", &["--json"][..]),
        ("up", &["--image", "/nonexistent/sbx.img"][..]),
        ("down", &["--image", "/nonexistent/sbx.img"][..]),
        ("unuse", &[][..]),
    ] {
        let head = format!("sbx storage {verb} \u{2014} ");
        let behind: Vec<&str> = [&["storage", verb][..], flag, &["--help"]].concat();
        for words in [
            &["help", "storage", verb][..],
            &["storage", verb, "--help"],
            &behind,
        ] {
            let out = sbx(words);
            let said = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || !said.lines().next().is_some_and(|l| l.starts_with(&head)) {
                wrong.push(format!(
                    "{words:?} does not show the `{verb}` page:\n{said}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `proc pending allow` and `deny` each have a page of its own: `help` reaches it, so does `--help`
/// behind the verb and behind its id, and the refusal of a second id quotes the verb's synopsis.
#[test]
fn each_proc_pending_verb_has_a_page_of_its_own() {
    let mut wrong = Vec::new();
    for verb in ["allow", "deny"] {
        let head = format!("sbx proc pending {verb} \u{2014} ");
        for words in [
            &["help", "proc", "pending", verb][..],
            &["proc", "pending", verb, "--help"],
            &["proc", "pending", verb, "999999.1", "--help"],
        ] {
            let out = sbx(words);
            let said = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || !said.lines().next().is_some_and(|l| l.starts_with(&head)) {
                wrong.push(format!(
                    "{words:?} does not show the `{verb}` page:\n{said}"
                ));
            }
        }
        let out = sbx(&["proc", "pending", verb, "999999.1", "extra"]);
        let said = String::from_utf8_lossy(&out.stderr);
        let usage = format!("usage: sbx proc pending {verb} <id> [-a <app>] [--session ");
        if out.status.code() != Some(2) || !said.contains(&usage) {
            wrong.push(format!(
                "a second id behind `{verb}` does not quote its synopsis:\n{said}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_help_flag_after_a_subcommand_path_does_not_run_the_command() {
    // `sbx session stop --all --help` is help for stop, not an attempt to stop a session
    // called --help.
    let out = sbx(&["session", "stop", "--all", "--help"]);
    assert!(out.status.success(), "should be the stop page, exit 0");
    assert!(String::from_utf8_lossy(&out.stdout).contains("sbx session stop —"));
}

#[test]
fn a_double_dash_passes_help_flags_through_to_the_app_command() {
    // The converse of the test above: `sbx app run <name> -- --help` must NOT show sbx's app-run
    // page — the `--help` after `--` belongs to the launched command (a program's own `--help`, or a
    // resume flag like `-- -c`), not to sbx. The launch path is short-circuited without a sandbox
    // by removing the three variables a data directory is resolved from, so it fails fast *after*
    // routing, and that failure is the witness that the verb ran: an exit before it, a usage error
    // or nothing at all, would show no help page either. (The routing itself is unit-tested in
    // help.rs by `maybe_help_stops_at_a_double_dash`.)
    let out = common::isolated_sbx("help-")
        .args(["app", "run", "demo", "--", "--help"])
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        !text.contains("sbx app run —"),
        "`sbx app run <name> -- --help` was intercepted as sbx's help page instead of passing \
         `--help` through to the command: {text}"
    );
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot resolve the data directory"),
        "the launch should stop at the data directory it cannot resolve: {text}"
    );
}

#[test]
fn piped_help_has_no_ansi_escapes() {
    // Color is auto-gated: a captured (non-terminal) stream is plain text — which is also why the
    // substring assertions above hold. The page is asserted to be there first, so an empty stream
    // does not pass for a plain one. Every other page is held to the same in the walk above.
    for (args, page) in [
        (&["--help"][..], "Commands:"),
        (&["app", "import", "--help"][..], "sbx app import —"),
    ] {
        let out = sbx(args);
        assert!(out.status.success(), "`sbx {args:?}` should exit 0");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(page),
            "`sbx {args:?}` did not print its page on stdout"
        );
        assert!(
            !out.stdout.contains(&0x1b),
            "piped `sbx {args:?}` must not emit ANSI escapes"
        );
    }
}

#[test]
fn no_command_is_a_usage_error_that_lists_commands() {
    let out = sbx(&[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "no command is a usage error (exit 2)"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Commands:"),
        "no-command usage should list the commands"
    );
    assert!(
        stderr.contains("doctor"),
        "no-command usage should name a command"
    );
}

/// A subcommand typed without its command (`import` lives under `sbx app`, and elsewhere) is no
/// slip away from a command: it is named and pointed at `sbx --help`, and no parent is guessed for
/// it.
#[test]
fn a_subcommand_typed_alone_is_pointed_at_the_list_and_at_no_parent() {
    let out = sbx(&["import", "--help"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an unknown command is a usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown command 'import'"),
        "should name the unknown command"
    );
    assert!(
        !stderr.contains("did you mean"),
        "no single parent is suggested: {stderr}"
    );
    assert!(
        stderr.contains("sbx --help"),
        "the generic pointer should remain"
    );
}

#[test]
fn help_for_an_unknown_name_is_a_usage_error() {
    let out = sbx(&["help", "bogus"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "help for an unknown name is a usage error"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("no help for"));
}

#[test]
fn run_help_is_the_run_page_and_does_not_launch() {
    // `sbx run --help` returns the page before any sandbox work (so this is fast and host-agnostic).
    let out = sbx(&["run", "--help"]);
    assert!(out.status.success(), "`sbx run --help` should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sbx run —"));
    assert!(
        stdout.contains("--detach"),
        "the run page should document --detach"
    );
}

#[test]
fn mise_help_is_sbx_page_and_points_at_mises_own_help() {
    // A leading help flag is sbx's; the page tells the user how to reach the in-cage mise's help.
    let out = sbx(&["mise", "--help"]);
    assert!(out.status.success(), "`sbx mise --help` should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sbx mise —"));
    assert!(
        stdout.contains("sbx mise help"),
        "should point at mise's own help"
    );
}

/// The three spellings of the version print one identical line and exit 0.
///
/// The expected string is built from `CARGO_PKG_VERSION` rather than pinned, so a release bump does
/// not turn this red for the wrong reason; the shape assertion beside it is the literal that keeps
/// the check from following the code wherever it goes, since a binary printing an empty version
/// would satisfy an equality built the same way it was. A build stamped with a release adds its tag
/// and commit, read here from the same variables the stamp is compiled from.
#[test]
fn every_spelling_of_version_prints_the_build_version() {
    let version = env!("CARGO_PKG_VERSION");
    let expected = match (
        option_env!("SBX_RELEASE_TAG"),
        option_env!("SBX_RELEASE_COMMIT"),
    ) {
        (Some(tag), Some(commit)) => format!("sbx {version} ({tag}, {})\n", &commit[..7]),
        _ => format!("sbx {version}\n"),
    };
    for spelling in [&["version"][..], &["--version"][..], &["-V"][..]] {
        let out = sbx(spelling);
        assert!(out.status.success(), "`sbx {spelling:?}` should exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, expected, "`sbx {spelling:?}` printed {stdout:?}");
        assert!(out.stderr.is_empty(), "the version goes to stdout alone");
    }
    let mut fields = expected.split_whitespace();
    let (name, rest) = (fields.next(), fields.next().unwrap_or_default());
    assert_eq!(name, Some("sbx"));
    assert!(
        rest.split('.').count() >= 2 && rest.chars().all(|c| c.is_ascii_digit() || c == '.'),
        "the version should be a dotted number, got {rest:?}"
    );
}

/// A help flag on any spelling renders the page instead of printing the version, and an argument
/// the verb does not take is refused against its own synopsis.
///
/// Both are properties of routing `--version` to a page-carrying verb rather than answering it at
/// the root: the page exists to be reached, and the shared refusal has a synopsis to quote.
#[test]
fn version_answers_a_help_flag_with_its_page_and_refuses_an_extra() {
    for spelling in [&["version"][..], &["--version"][..], &["-V"][..]] {
        let mut args = spelling.to_vec();
        args.push("--help");
        let out = sbx(&args);
        assert!(out.status.success(), "`sbx {args:?}` should exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("sbx version —"),
            "`sbx {args:?}` should render the page, got {stdout:?}"
        );
    }
    let out = sbx(&["version", "bogus"]);
    assert_eq!(out.status.code(), Some(2), "an extra argument is refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("version takes no argument 'bogus'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("usage: sbx version"),
        "the refusal should quote the verb's own synopsis, got {stderr}"
    );
}

/// A word one slip away from a command is refused as any other, with that command written under the
/// refusal as it is typed. Each place that refuses a word says it, and none runs what it proposes.
#[test]
fn a_mistyped_command_is_refused_with_the_one_it_is_close_to() {
    let fx = common::project::Project::new("help");
    let mut wrong = Vec::new();
    for (args, refusal, meant) in [
        (&["pth"][..], "sbx: unknown command 'pth'", "sbx path"),
        (
            &["proc", "rulse"],
            "sbx: proc: unknown subcommand `rulse`",
            "sbx proc rules",
        ),
        (
            &["net", "alow", "example.test"],
            "sbx: net: unknown subcommand \"alow\"",
            "sbx net allow",
        ),
        (
            &["config", "pathh"],
            "sbx: config: unknown subcommand \"pathh\"",
            "sbx config path",
        ),
        (
            &["plugins", "lits"],
            "sbx: plugins: unknown subcommand \"lits\"",
            "sbx plugins list",
        ),
        (
            &["plugins", "store", "lits"],
            "sbx: plugins store: unknown subcommand \"lits\"",
            "sbx plugins store list",
        ),
        (
            &["test", "nett"],
            "sbx: test: unknown kind \"nett\"",
            "sbx test net",
        ),
        (
            &["app", "shwo"],
            "sbx: app needs a subcommand — to launch an app, use `sbx app run <name>`.",
            "sbx app show",
        ),
        (
            &["net", "pending", "alow", "1.2"],
            "sbx: net pending: unexpected argument \"alow\"",
            "sbx net pending allow",
        ),
        (
            &["proc", "pending", "dney", "1.2"],
            "sbx: proc pending takes no argument 'dney'",
            "sbx proc pending deny",
        ),
        (
            &["help", "net", "pending", "wacth"],
            "sbx: no help for `sbx net pending wacth` — run `sbx --help` for the list of commands.",
            "sbx help net pending watch",
        ),
        // The word that left the tree, not the one typed after it.
        (
            &["help", "nte", "allow"],
            "sbx: no help for `sbx nte allow` — run `sbx --help` for the list of commands.",
            "sbx help net",
        ),
    ] {
        let out = fx.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        let said = format!("{refusal}\n       did you mean `{meant}`?\n");
        if out.status.code() != Some(2) || !out.stdout.is_empty() || !err.starts_with(&said) {
            wrong.push(format!("{args:?} answered {:?}:\n{err}", out.status.code()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A word a dispatcher does not take is named in its refusal even when it is not UTF-8: the command
/// itself, or the first word after it. Read through `to_str`, such a word would fall into the arm
/// of the bare command, which prints the page and names nothing. `net` and `projects` pin theirs in
/// their own suites, and `app` answers every such word with its launch pointer by design.
#[test]
fn a_word_a_dispatcher_does_not_take_is_named_even_when_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let fx = common::project::Project::new("help");
    let not_utf8 = std::path::Path::new(std::ffi::OsStr::from_bytes(b"x\xff"));
    let mut wrong = Vec::new();
    for (args, named) in [
        (&[][..], "sbx: unknown command \"x\\xFF\""),
        (
            &["session"][..],
            "sbx: session: unknown subcommand \"x\\xFF\"",
        ),
        (&["task"][..], "sbx: task: unknown subcommand \"x\\xFF\""),
        (
            &["storage"][..],
            "sbx: storage: unknown subcommand \"x\\xFF\"",
        ),
        (&["fs"][..], "sbx: fs: unknown subcommand \"x\\xFF\""),
        (&["proc"][..], "sbx: proc: unknown subcommand \"x\\xFF\""),
        (
            &["secret"][..],
            "sbx: secret: unknown subcommand \"x\\xFF\"",
        ),
        (
            &["ssh-agent"][..],
            "sbx: ssh-agent: unknown subcommand \"x\\xFF\"",
        ),
        (&["test"][..], "sbx: test: unknown kind \"x\\xFF\""),
        (
            &["plugins"][..],
            "sbx: plugins: unknown subcommand \"x\\xFF\"",
        ),
        (
            &["plugins", "store"][..],
            "sbx: plugins store: unknown subcommand \"x\\xFF\"",
        ),
        (
            &["config"][..],
            "sbx: config: unknown subcommand \"x\\xFF\"",
        ),
    ] {
        let out = fx.run_with_path(args, not_utf8, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(2) || !err.contains(named) {
            wrong.push(format!(
                "{args:?} answered {:?} without naming the word:\n{err}",
                out.status.code()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An argument a verb does not take is named in its refusal even when it is not UTF-8. Read through
/// `to_str`, it would be refused as an empty one, which is an argument nobody typed.
#[test]
fn an_argument_a_verb_does_not_take_is_named_even_when_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let fx = common::project::Project::new("help");
    let not_utf8 = std::path::Path::new(std::ffi::OsStr::from_bytes(b"x\xff"));
    let mut wrong = Vec::new();
    for args in [
        &["secret", "list"][..],
        &["task", "run"],
        &["task", "result"],
        &["task", "list"],
    ] {
        let out = fx.run_with_path(args, not_utf8, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        let named = format!("sbx: {}: unexpected argument \"x\\xFF\"", args.join(" "));
        if out.status.code() != Some(2) || !err.contains(&named) {
            wrong.push(format!(
                "{args:?} answered {:?} without naming the argument:\n{err}",
                out.status.code()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

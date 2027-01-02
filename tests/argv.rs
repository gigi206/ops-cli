//! No verb may accept an argument it does not use.
//!
//! An unknown flag that is *rejected* costs one retry; one that is silently *dropped* answers a
//! different question than the one asked, with a zero exit and output that looks right —
//! `sbx plugins store ls --installed` printing the whole listing reads as a filtered result. This
//! suite sweeps every read-only verb with a token it cannot mean, and requires it refused (see
//! [`refused`]): the usage exit, in the words a parser refuses an argument with.
//!
//! No probe has an effect: nothing here launches a cage, fetches, installs, or writes outside its
//! throwaway data directory. A verb that writes or launches is probed only with a flag it must
//! refuse before acting (see [`VERBS_THAT_TAKE_NO_TRUST`]), or with a value it refuses before
//! acting too: a name the empty home does not hold, or a value of a form the verb cannot read.
//! Verbs that legitimately take a positional (say `test net <target>`) are swept with a *second*
//! one, since the first is a valid argument.

#[macro_use]
mod common;
use common::fixture::TmpDir;

use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// The longest one probe may take. Every verb swept here answers at once, so one still running
/// past this has taken its arguments as a request to wait or to watch, and is named rather than
/// left to hold the suite until its job times out.
const PROBE_LIMIT: Duration = Duration::from_secs(60);

/// Run `sbx <args>` against a throwaway home and return its exit code with both streams.
fn run<S: AsRef<std::ffi::OsStr> + std::fmt::Debug>(args: &[S], home: &Path) -> (i32, String) {
    run_env(args, home, &[])
}

/// [`run`] with `env` added to the environment `sbx` starts with.
fn run_env<S: AsRef<std::ffi::OsStr> + std::fmt::Debug>(
    args: &[S],
    home: &Path,
    env: &[(&str, &str)],
) -> (i32, String) {
    let out = common::procs::output_within(
        common::pin_inherited_environment(&mut Command::new(env!("CARGO_BIN_EXE_sbx")))
            .args(args)
            .current_dir(home)
            .env("HOME", home)
            .env("XDG_DATA_HOME", home)
            .env("XDG_STATE_HOME", home)
            .env("XDG_CONFIG_HOME", home)
            .envs(env.iter().copied()),
        PROBE_LIMIT,
    )
    .unwrap_or_else(|| panic!("`sbx {args:?}` was still running after {PROBE_LIMIT:?}"));
    let mut streams = String::from_utf8_lossy(&out.stdout).into_owned();
    streams.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), streams)
}

/// The words sbx's argument parsers refuse a token with, across the verbs swept here, the usage
/// line included.
const REFUSALS: &[&str] = &[
    "takes no option",
    "takes no argument",
    "takes a single",
    "at most one",
    "unknown argument",
    "unexpected argument",
    "unexpected extra argument",
    "unknown flag",
    "unknown option",
    "is an option",
    "usage",
];

/// Whether a run refused its arguments: the usage exit, 2, saying so in one of [`REFUSALS`].
///
/// Neither half is the answer alone. Any non-zero exit is not a refusal: a crash, a run killed by
/// a signal, a verb that found no session to ask and one that refused its data directory before
/// reading its arguments all exit non-zero without having read the token. Nor is the usage exit
/// with the token in the message: a name the verb looked up and did not find exits 2 naming it. A
/// parser that words a refusal another way fails the sweep, and its wording is then added here
/// rather than the sweep loosened.
fn refused(code: i32, out: &str) -> bool {
    code == 2 && REFUSALS.iter().any(|said| out.contains(said))
}

/// Whether `out` names `token` on a line that refuses it, which the usage line is not: searched in
/// the whole output, the token would be met by any line that echoes it, and a refusal that printed
/// the usage alone leaves the caller re-reading their own command line for what was wrong.
fn names_on_its_refusal(out: &str, token: &str) -> bool {
    out.lines().any(|line| {
        line.contains(token)
            && REFUSALS
                .iter()
                .any(|said| *said != "usage" && line.contains(said))
    })
}

/// Every read-only verb, with the arguments it legitimately takes (so the probe appends a token
/// that can only be surplus). Kept explicit, since only a person knows which arguments a verb
/// takes. A page no sweep here lists is named, with the reason, in the `NOT_SWEPT` table of
/// `src/help/tests.rs`, whose guard fails on a page that is in neither: `search` is left out
/// there, since it asks a package index over the network.
const READ_ONLY_VERBS: &[&[&str]] = &[
    &["doctor"],
    &["version"],
    &["path"],
    &["session", "ls"],
    &["app", "list"],
    &["projects", "list"],
    &["config", "show"],
    &["config", "path"],
    &["config", "check"],
    // The key is the one positional, and a required one.
    &["config", "get", "env.X"],
    // The shell is the one positional of `completion`, and a required one.
    &["completion", "bash"],
    &["store"],
    // A tree's id and an app's name are the one positional of `projects show`, `app show` and
    // `app export`, whose export without `--out` is printed, and the path and the program under
    // test that of `test fs` and `test proc`.
    &["projects", "show", "nope"],
    &["app", "show", "nope"],
    &["app", "export", "nope"],
    &["test", "fs", "src"],
    &["test", "proc", "/bin/true"],
    // The target is the one positional of `test net`, and a plugin's name that of `plugins info`;
    // `plugins store info` takes a store's and a plugin's.
    &["test", "net", "https://example.invalid/"],
    &["plugins", "info", "vault"],
    &["plugins", "store", "info", "nope", "kp"],
    &["net", "rules"],
    &["net", "pending"],
    &["net", "stats"],
    // The live views refuse a token before they look for a session, so none needs one running.
    &["net", "pending", "watch"],
    &["net", "logs"],
    &["net", "live"],
    // A session id is the one positional of `proc ls`, `proc live`, `proc logs`, `logs`, `fs logs`,
    // `ssh-agent logs` and `session logs`, and a store's name that of `plugins store list`: each is
    // probed after one, since a bare token after the verb names a session or a store, and one that
    // names nothing is a failure of its own. `proc live` without a terminal refuses to start, and a
    // probe that did not end would be named by `PROBE_LIMIT` rather than hold the suite.
    &["proc", "ls", "999999"],
    &["proc", "live", "999999"],
    &["proc", "logs", "999999"],
    &["proc", "pending"],
    &["proc", "rules"],
    &["logs", "999999"],
    &["fs", "logs", "999999"],
    &["ssh-agent", "logs", "999999"],
    &["session", "logs", "999999"],
    &["secret", "list"],
    // The reference is the one positional of `secret check`.
    &["secret", "check", "env://SBX_ARGV_UNSET"],
    // The operation is their one positional (an invocation too, for `show` and `logs`), so the
    // probe follows one: a bare token after the verb names what to narrow to, which no session
    // declaring it answers with a failure of its own.
    &["task", "list", "build"],
    &["task", "status", "build"],
    &["task", "show", "build"],
    &["task", "logs", "build"],
    &["task", "secrets", "build"],
    // The invocation is the one positional of `task result`, and a required one.
    &["task", "result", "999999"],
    &["storage", "status"],
    &["plugins", "list"],
    // An installed plugin's name is the one positional of `plugins verify`.
    &["plugins", "verify", "nope"],
    &["plugins", "store", "list", "nope"],
];

/// Read-only verbs whose positionals are names, any number of them. No bare token can be surplus
/// there, so they are swept for a flag alone.
const READ_ONLY_VERBS_TAKING_ANY_NUMBER_OF_NAMES: &[&[&str]] = &[
    &["bundle"],
    &["net", "groups"],
    // Without `--out`, an export prints what it writes.
    &["bundle", "export"],
    &["net", "groups", "export"],
];

#[test]
fn no_read_only_verb_accepts_a_surplus_flag() {
    let home = TmpDir::new("argv");
    let mut accepted = Vec::new();
    for verb in READ_ONLY_VERBS
        .iter()
        .chain(READ_ONLY_VERBS_TAKING_ANY_NUMBER_OF_NAMES)
    {
        let mut args = verb.to_vec();
        args.push("--zzz-not-a-flag");
        let (code, out) = run(&args, home.path());
        if !(refused(code, &out) && names_on_its_refusal(&out, "--zzz-not-a-flag")) {
            accepted.push(format!(
                "sbx {} --zzz-not-a-flag (exit {code})\n{out}",
                verb.join(" ")
            ));
        }
    }
    assert!(
        accepted.is_empty(),
        "these verbs ignored an unknown flag, or refused it without naming it:\n{}",
        accepted.join("\n")
    );
}

/// Verbs whose single positional is optional: a bare token is a legitimate argument, so only a
/// flag-shaped one can be surplus. They are swept for flags here and for a second positional in
/// [`a_verb_that_takes_a_positional_still_refuses_a_second_one`].
const VERBS_TAKING_AN_OPTIONAL_PATH: &[&[&str]] = &[&["untrust"]];

#[test]
fn a_verb_taking_a_path_still_refuses_an_unknown_flag() {
    let home = TmpDir::new("argv");
    for verb in VERBS_TAKING_AN_OPTIONAL_PATH {
        let mut args = verb.to_vec();
        args.push("--zzz-not-a-flag");
        let (code, out) = run(&args, home.path());
        // Read as a path, an unknown flag would report "nothing to revoke" and exit 0 — a success
        // for something that never happened.
        assert!(
            refused(code, &out),
            "`sbx {} --zzz-not-a-flag` treated a flag as a path (exit {code}):\n{out}",
            verb.join(" ")
        );
    }
}

/// A flag-shaped token that is not UTF-8 is refused, and named by its debug form since it has no
/// text. Read as a path, `trust --show` would report on a file nobody named, `trust --yes` would
/// try to record one, and both would answer as if the token were a request.
#[test]
fn a_flag_that_is_not_utf8_is_refused_by_name() {
    use std::os::unix::ffi::OsStrExt as _;

    let home = TmpDir::new("argv");
    let flag = std::ffi::OsStr::from_bytes(b"-\xff");
    for verb in [&["trust", "--show"][..], &["trust", "--yes"], &["untrust"]] {
        let mut args: Vec<&std::ffi::OsStr> = verb.iter().map(std::ffi::OsStr::new).collect();
        args.push(flag);
        let (code, out) = run(&args, home.path());
        assert!(
            refused(code, &out),
            "`sbx {args:?}` was not refused (exit {code}):\n{out}"
        );
        assert!(
            out.contains(r#""-\xFF""#),
            "`sbx {args:?}` does not name the token by its debug form:\n{out}"
        );
    }
}

/// Verbs that read the scope flags and have no use for `--trust`, one per reader of them.
///
/// `--trust` belongs to `sbx config set|add|rm|unset|edit`, which bless a file only when asked; a
/// rule write re-trusts the project config it wrote on its own, and the others write no file. None
/// of these answers or writes anything once it has refused, so a verb that dropped the flag would
/// write into the throwaway home at most.
const VERBS_THAT_TAKE_NO_TRUST: &[&[&str]] = &[
    // The single-rule front of the three rule families, on its add and its remove path.
    &["fs", "deny", "prod.key"],
    &["fs", "undeny", "prod.key"],
    &["net", "allow", "a.example"],
    &["proc", "deny", "curl"],
    // The live overlay listing.
    &["proc", "rules"],
    // An answer to every parked request, and one to a single request by its id.
    &["net", "pending", "allow", "--all"],
    &["net", "pending", "allow", "999999.1"],
];

#[test]
fn a_verb_outside_config_refuses_trust() {
    let home = TmpDir::new("argv");
    let mut accepted = Vec::new();
    for verb in VERBS_THAT_TAKE_NO_TRUST {
        let mut args = verb.to_vec();
        args.push("--trust");
        let (code, out) = run(&args, home.path());
        if !(refused(code, &out) && out.contains("`--trust`")) {
            accepted.push(format!("sbx {} (exit {code})\n{out}", args.join(" ")));
        }
    }
    assert!(
        accepted.is_empty(),
        "these verbs took `--trust` and dropped it:\n{}",
        accepted.join("\n")
    );
}

#[test]
fn no_read_only_verb_accepts_a_surplus_argument() {
    let home = TmpDir::new("argv");
    let mut accepted = Vec::new();
    for verb in READ_ONLY_VERBS {
        let mut args = verb.to_vec();
        args.push("zzz-not-an-argument");
        let (code, out) = run(&args, home.path());
        if !(refused(code, &out) && names_on_its_refusal(&out, "zzz-not-an-argument")) {
            accepted.push(format!(
                "sbx {} zzz-not-an-argument (exit {code})\n{out}",
                verb.join(" ")
            ));
        }
    }
    assert!(
        accepted.is_empty(),
        "these verbs ignored a surplus argument, or refused it without naming it:\n{}",
        accepted.join("\n")
    );
}

/// Verbs that take one positional, each given it and then a second token: the first is a
/// legitimate argument, so only the second can be surplus.
const SECOND_POSITIONALS: &[&[&str]] = &[
    &["untrust", ".sbx.toml", "zzz-surplus"],
    &["trust", ".sbx.toml", "zzz-surplus"],
];

#[test]
fn a_verb_that_takes_a_positional_still_refuses_a_second_one() {
    let home = TmpDir::new("argv");
    std::fs::write(home.path().join(".sbx.toml"), "env = { A = \"1\" }\n").unwrap();
    for args in SECOND_POSITIONALS {
        let (code, out) = run(args, home.path());
        let surplus = args.last().expect("a row ends on its surplus token");
        assert!(
            refused(code, &out) && names_on_its_refusal(&out, surplus),
            "`sbx {}` accepted a surplus argument, or refused it without naming it \
             (exit {code}):\n{out}",
            args.join(" ")
        );
    }
}

#[test]
fn a_refusal_names_the_offending_token_and_prints_the_usage() {
    let home = TmpDir::new("argv");
    // A refusal that only said "usage" would leave the user re-reading their own command line.
    let (code, out) = run(&["plugins", "store", "list", "--intalled"], home.path());
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--intalled"), "{out}");
    assert!(out.contains("sbx: usage: sbx plugins store list"), "{out}");

    let (code, out) = run(&["session", "ls", "zzz"], home.path());
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("'zzz'"), "{out}");
    assert!(out.contains("sbx: usage: sbx session ls"), "{out}");
}

/// The verbs that act, which the sweeps above leave out: each refuses before it does anything, so
/// they are run here on tokens that no accepted form holds.
#[test]
fn a_verb_that_acts_names_the_argument_it_refuses() {
    let home = TmpDir::new("argv");
    let cases: &[(&[&str], &str)] = &[
        (&["gc", "--prrune"], "sbx gc"),
        (&["gc", "zzz"], "sbx gc"),
        (&["upgrade", "nix", "mise"], "sbx upgrade"),
        (&["config", "set", "env.X", "1", "zzz"], "sbx config set"),
        (&["config", "add", "env.X", "1", "zzz"], "sbx config add"),
        (&["config", "rm", "env.X", "1", "zzz"], "sbx config rm"),
        (&["config", "unset", "env.X", "zzz"], "sbx config unset"),
        (&["session", "attach", "1", "zzz"], "sbx session attach"),
        (&["web", "zzz"], "sbx web"),
        (&["web", "--no-open", "--opne"], "sbx web"),
    ];
    let mut silent = Vec::new();
    for (args, usage) in cases {
        let (code, out) = run(args, home.path());
        let token = args.last().expect("a row ends on the token refused");
        if !(refused(code, &out)
            && names_on_its_refusal(&out, token)
            && out.contains(&format!("sbx: usage: {usage}")))
        {
            silent.push(format!("sbx {} (exit {code})\n{out}", args.join(" ")));
        }
    }
    assert!(
        silent.is_empty(),
        "these verbs refused an argument without naming it:\n{}",
        silent.join("\n")
    );
}

/// An option standing where an option's **value** belongs is refused, at the usage exit.
///
/// The value slot is the one place a stray flag is not surplus but *consumed*: `--app --json` would
/// bind the app name to `--json`, and what the caller met afterwards would depend on which verb
/// they had typed — "no app named `--json`", "none for app `--json`" at exit 0, or a report on a
/// name nobody gave. In every one of them the flag that is swallowed also does not take effect, so
/// the command would answer a different question than the one asked and say nothing about it.
///
/// Swept rather than asserted one by one, because the parsers are written apart and this is the
/// property they have to share.
#[test]
fn an_option_is_never_taken_as_another_options_value() {
    let home = TmpDir::new("argv");
    let cases: &[&[&str]] = &[
        &["config", "show", "--app", "--json"],
        &["secret", "list", "--app", "--sources"],
        &["secret", "check", "--app", "--json"],
        &["net", "rules", "--app", "--json"],
        &["net", "rules", "--source", "--json"],
        &["net", "rules", "--filter", "--json"],
        &["net", "pending", "--app", "--json"],
        &["net", "pending", "watch", "--app", "--json"],
        &["proc", "pending", "--app", "--json"],
        &["task", "list", "--session", "--json"],
        // The scope parser behind the writing verbs, where a swallowed flag costs the most:
        // `net allow --app --global` would write the rule under an app named `--global` in the
        // project's file, and `-c --global` would write a file named `--global`.
        &["config", "set", "--app", "--global", "env.X", "1"],
        &["config", "set", "-c", "--global", "env.X", "1"],
        &["net", "allow", "--app", "--global", "api.example.com"],
        &["net", "stats", "--app", "--reset"],
        &["net", "live", "--app", "--json"],
        &["net", "logs", "--app", "--json"],
        &["net", "logs", "--host", "--json"],
        &["logs", "--feed", "--json"],
        &["test", "net", "--app", "--json", "example.com"],
        &["test", "net", "-X", "--app", "example.com"],
        &["test", "proc", "--app", "--json", "/bin/true"],
        &["test", "proc", "--caller", "--app", "curl"],
        &["test", "fs", "--app", "--json", "src"],
        &["upgrade", "--app", "--json"],
        &["upgrade", "--project", "--dry-run"],
        &["storage", "status", "--image", "--json"],
        &["task", "run", "build", "--session", "--json"],
        &["task", "result", "x", "--session", "--json"],
        &["app", "import", "p.toml", "--as", "--force"],
        &["bundle", "import", "p.toml", "--as", "--force"],
        &["net", "groups", "import", "p.toml", "--as", "--force"],
        // An export's destination, which a swallowed flag would turn into a file of that name.
        &["app", "export", "demo", "--out", "--json"],
        &["bundle", "export", "--out", "--json"],
        &["bundle", "export", "--out-dir", "--json"],
        &["net", "groups", "export", "--out", "--json"],
        &["net", "groups", "export", "--out-dir", "--json"],
        &[
            "plugins", "store", "add", "--url", "u", "--trust", "--name", "--json",
        ],
        &["plugins", "store", "verify", "mine", "--key", "--json"],
        &["plugins", "store", "rekey", "mine", "--key", "--yes"],
    ];
    for args in cases {
        let (code, out) = run(args, home.path());
        assert_eq!(
            code,
            2,
            "`sbx {}` took an option as a value:\n{out}",
            args.join(" ")
        );
        assert!(
            out.contains("is an option"),
            "`sbx {}` refused without saying what it found:\n{out}",
            args.join(" ")
        );
    }
}

/// A name that names nothing (an app, a plugin, a bundle, a group, a session) is a usage error, and
/// a usage error exits 2, as `exit-codes.md` says. Every verb gives that one code: if some of them
/// exited 1, a script could not tell a typo from a run that failed by asking the
/// code. `session logs` reads its id as a PID, so `session logs nope` is refused for its form, at
/// the same exit.
#[test]
fn a_name_that_names_nothing_is_a_usage_error() {
    let home = TmpDir::new("argv");
    for args in [
        &["config", "show", "--app", "nope"][..],
        &["app", "show", "nope"],
        &["app", "prune", "nope"],
        &["app", "upgrade", "nope"],
        &["app", "rm", "nope"],
        &["upgrade", "--app", "nope"],
        &["test", "net", "--app", "nope", "example.com"],
        &["plugins", "info", "nope"],
        &["plugins", "rm", "nope"],
        &["bundle", "nope"],
        &["bundle", "rm", "nope"],
        &["net", "groups", "nope"],
        &["net", "groups", "export", "nope"],
        &["net", "groups", "rm", "nope"],
        &["session", "stop", "999999"],
        &["session", "logs", "nope"],
        &["session", "logs", "999999"],
        &["session", "attach", "999999"],
        &["app", "export", "nope"],
        &["bundle", "export", "nope"],
        &["plugins", "verify", "nope"],
        &["plugins", "upgrade", "nope"],
        &["plugins", "store", "info", "nope"],
        &["plugins", "store", "rm", "nope"],
        &["plugins", "store", "update", "nope"],
        &["projects", "rm", "nope"],
        &["projects", "show", "0000000000000000"],
    ] {
        let (code, out) = run(args, home.path());
        assert_eq!(code, 2, "`sbx {}`:\n{out}", args.join(" "));
        // The exit is shared with every usage error, a token refused as surplus among them, and
        // that refusal names the token too. What says the name was looked up is that the refusal
        // names it and refuses no argument.
        let name = args
            .iter()
            .copied()
            .find(|a| ["nope", "999999", "0000000000000000"].contains(a))
            .expect("each case carries the name that names nothing");
        assert!(
            out.contains(name),
            "`sbx {}` did not say which name names nothing:\n{out}",
            args.join(" ")
        );
        for said in [
            "unexpected argument",
            "takes no argument",
            "takes no option",
            "unknown argument",
            "is an option",
        ] {
            assert!(
                !out.contains(said),
                "`sbx {}` refused the name as an argument rather than looking it up:\n{out}",
                args.join(" ")
            );
        }
    }
}

/// `help` refuses an option it does not know, like every other verb. If it stopped reading at the
/// first token shaped like a flag, `sbx help --foo` would print the command list at exit 0 and
/// `sbx help app --foo` the `app` page, an answer that looks right to a command that is mistyped.
/// The one flag it takes is the one that says what it already does.
#[test]
fn help_refuses_an_option_it_does_not_know() {
    let home = TmpDir::new("argv");
    for args in [
        &["help", "--zzz-not-a-flag"][..],
        &["help", "app", "--zzz-not-a-flag"],
        &["--help", "--zzz-not-a-flag"],
        &["-h", "app", "--zzz-not-a-flag"],
    ] {
        let (code, out) = run(args, home.path());
        assert_eq!(
            code,
            2,
            "`sbx {}` took an unknown option:\n{out}",
            args.join(" ")
        );
        assert!(out.contains("--zzz-not-a-flag"), "{out}");
    }
    for args in [
        &["help"][..],
        &["--help"],
        &["help", "app"],
        &["help", "app", "--help"],
        &["help", "--", "app"],
    ] {
        let (code, out) = run(args, home.path());
        assert_eq!(
            code,
            0,
            "`sbx {}` is a help request:\n{out}",
            args.join(" ")
        );
    }
}

/// What follows a `--` given to `help` is a command path, read as written, a word that starts with a
/// dash included: `-h` there asks for no help and `--zzz-not-a-flag` is no option, each is a command
/// `help` has no page for, and so is a second `--`. Each line is checked on its own, and every one
/// read another way is named.
#[test]
fn help_reads_every_word_after_a_double_dash_as_a_command_path() {
    let home = TmpDir::new("argv");
    let mut wrong = Vec::new();
    for (args, path) in [
        (&["help", "--", "-h"][..], "-h"),
        (&["help", "--", "--zzz-not-a-flag"], "--zzz-not-a-flag"),
        (&["help", "--", "--", "app"], "-- app"),
    ] {
        let (code, out) = run(args, home.path());
        if code != 2 || !out.contains(&format!("no help for `sbx {path}`")) {
            wrong.push(format!("`sbx {}` exited {code}:\n{out}", args.join(" ")));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A verb whose page documents no option refuses one in its name slot the same way it refuses one
/// after it: `sbx plugins install --json` and `sbx plugins install foo --json` are the same
/// mistake. A name nothing is installed under is refused at the same exit and is quoted as well, so
/// what is looked for is the option on the line that refuses it.
#[test]
fn a_name_only_verb_refuses_an_option_in_the_name_slot() {
    let home = TmpDir::new("argv");
    let cases: &[&[&str]] = &[
        &["plugins", "install", "--json"],
        &["plugins", "store", "rm", "--json"],
    ];
    for args in cases {
        let (code, out) = run(args, home.path());
        assert!(
            refused(code, &out) && names_on_its_refusal(&out, "--json"),
            "`sbx {}` took an option as its name (exit {code}):\n{out}",
            args.join(" ")
        );
    }
}

/// The line a value carrying a line break forges when a refusal prints it as it came: it starts
/// where sbx's own lines start.
const FORGED: &str = "sbx: note: forged";

/// The rows of `cases` that were not refused at the usage exit in the words given, or whose refusal
/// left the value out or let a line start with [`FORGED`], each named with its exit and its output.
fn refusals_that_forge(cases: &[(&[&str], &str)], home: &Path) -> Vec<String> {
    let mut wrong = Vec::new();
    for (args, refusal) in cases {
        let (code, out) = run(args, home);
        let written_out = out.contains(FORGED) && !out.lines().any(|l| l.starts_with(FORGED));
        if code != 2 || !out.contains(refusal) || !written_out {
            wrong.push(format!("`sbx {args:?}` (exit {code}):\n{out}"));
        }
    }
    wrong
}

/// `sbx run` takes no `--app`: it is refused rather than run as a program of that name, in either
/// spelling, and sent to the verb that launches an app. No other unknown flag is.
#[test]
fn a_run_given_an_app_is_sent_to_the_verb_that_launches_one() {
    let home = TmpDir::new("argv");
    for (args, sent) in [
        (&["run", "--app", "demo"][..], true),
        (&["run", "--app=demo"], true),
        (&["run", "--apps", "demo"], false),
    ] {
        let (code, out) = run(args, home.path());
        assert_eq!(code, 2, "{args:?}: {out}");
        assert!(out.contains("run: unknown flag `--app"), "{args:?}: {out}");
        assert!(out.contains("goes after `--`"), "{args:?}: {out}");
        assert_eq!(
            out.contains("`sbx app run <name>`"),
            sent,
            "{args:?}: {out}"
        );
    }
}

/// A refusal quotes the token it refuses, and the token is whatever was typed: one carrying a line
/// break, printed as it comes, would end the refusal partway and open a line of its own, in sbx's
/// voice, that sbx never wrote. A refused token is written out, so the refusal stays one line.
///
/// Each row hands its parser the token in the shape that parser refuses: flag-shaped for an unknown
/// flag, bare where the mistake is a word: a second name, an argument the verb does not take, a
/// subcommand, a shell, an upgrade target or a help page that does not exist.
#[test]
fn a_token_a_parser_refuses_is_written_out() {
    let home = TmpDir::new("argv");
    let (flag, dash, word) = (
        format!("--x\n{FORGED}"),
        format!("-x\n{FORGED}"),
        format!("x\n{FORGED}"),
    );
    let (flag, dash, word) = (flag.as_str(), dash.as_str(), word.as_str());
    let cases: &[(&[&str], &str)] = &[
        (&["run", flag], "run: unknown flag"),
        (&["run", "--observe", dash, "true"], "run: unknown flag"),
        (&["app", "run", flag], "sbx: unknown flag"),
        (&["app", "export", flag], "sbx: unknown flag"),
        (&["app", "rm", flag], "app rm: unknown option"),
        (&["app", "prune", "--drop", dash], "got the flag"),
        (&["app", "prune", flag], "app prune: unknown flag"),
        (&["app", "prune", "demo", word], "name one app, not two"),
        (&["app", "prune", word, "demo"], "name one app, not two"),
        (&["version", flag], "version takes no option"),
        (&["version", word], "version takes no argument"),
        (&["session", word], "session: unknown subcommand"),
        (&["app", "show", flag], "app show: unknown flag"),
        (&["app", "show", "demo", word], "unexpected extra argument"),
        (&["app", "import", flag], "app import: unknown flag"),
        (&["trust", flag], "sbx: unknown flag"),
        (&["test", "net", flag], "test net: unknown flag"),
        (
            &["test", "net", "x.invalid", word],
            "test net: unexpected argument",
        ),
        (&["test", "proc", flag], "test proc: unknown option"),
        (&["test", "fs", flag], "test fs: unknown option"),
        (&["search", flag], "search: unknown flag"),
        (&["bundle", "rm", flag], "bundle rm: unknown option"),
        (&["bundle", flag], "bundle: unknown flag"),
        (&["bundle", "export", flag], "bundle export: unknown flag"),
        (&["net", "groups", flag], "net groups: unknown flag"),
        (
            &["net", "groups", "rm", flag],
            "net groups rm: unknown option",
        ),
        (
            &["net", "groups", "export", flag],
            "net groups export: unknown flag",
        ),
        (&["projects", "ls", flag], "projects list: unknown argument"),
        (&["projects", "rm", flag], "projects rm: unknown flag"),
        (&["store", flag], "store: unknown argument"),
        (&["session", "stop", flag], "unknown option"),
        (&["help", flag], "help: unknown option"),
        (&["path", flag], "path: unknown argument"),
        (&["web", flag], "web: unexpected argument"),
        (
            &["config", "edit", word],
            "config edit: unexpected argument",
        ),
        (&["proc", "rules", word], "proc rules: unexpected argument"),
        (
            &["proc", "pending", "allow", "999999.1", word],
            "takes a single id",
        ),
        (&["untrust", flag], "untrust takes no option"),
        (&["plugins", "store", "add", flag], "unexpected argument"),
        (
            &["plugins", "store", "publish", flag],
            "unexpected argument",
        ),
        (&["plugins", "store", "update", flag], "unexpected argument"),
        (
            &["plugins", "store", "install", flag],
            "unexpected argument",
        ),
        (&["plugins", "store", "verify", flag], "unexpected argument"),
        (&["plugins", "store", "rekey", flag], "unexpected argument"),
        (&["plugins", "store", "list", flag], "unexpected argument"),
        (&["plugins", "rm", flag], "plugins rm: unknown option"),
        (&["plugins", "info", flag], "plugins info takes no option"),
        (
            &["plugins", "info", flag, "vault"],
            "plugins info takes no option '--x",
        ),
        (
            &["session", "attach", flag, "1234"],
            "session attach takes no option '--x",
        ),
        (&["completion", word], "unsupported shell"),
        (&["upgrade", word], "unknown upgrade target"),
        (&["help", word], "no help for"),
    ];
    let wrong = refusals_that_forge(cases, home.path());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A refusal quotes the value it looked up and found nothing under, and the value is whatever was
/// typed: one carrying a line break, printed as it comes, would end the refusal partway and open a
/// line of its own, in sbx's voice, that sbx never wrote. A value that names nothing is written
/// out, so the refusal stays one line.
///
/// The throwaway home holds nothing, so each row's word names nothing: a bundle, a group, an app,
/// an installed plugin, a plugin store, a runtime tree, a project tree or a live session.
#[test]
fn a_value_that_names_nothing_is_written_out() {
    let home = TmpDir::new("argv");
    let word = format!("x\n{FORGED}");
    let word = word.as_str();
    let cases: &[(&[&str], &str)] = &[
        (&["bundle", word], "bundle: no such bundle"),
        (&["net", "groups", word], "net groups: no such group"),
        (
            &["net", "groups", "export", word],
            "net groups export: no such group",
        ),
        (&["app", "upgrade", word], "app upgrade: no app named"),
        (&["app", "run", word], "sbx: no app named `"),
        (&["plugins", "info", word], "nothing installed answers"),
        (&["plugins", "upgrade", word], "no installed plugin named"),
        (&["plugins", "verify", word], "no installed plugin named"),
        (
            &["plugins", "store", "list", word],
            "no configured plugin store named",
        ),
        (
            &["projects", "show", word],
            "projects show: no runtime tree",
        ),
        (&["projects", "rm", word], "projects rm: no project tree"),
        (&["proc", "ls", word], "proc: no live session"),
        (&["logs", word], "logs: no live session"),
        (
            &["session", "attach", word],
            "session attach: no live session",
        ),
        (&["session", "stop", word], "session stop: no live session"),
    ];
    let wrong = refusals_that_forge(cases, home.path());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A refusal quotes the value it could not read, and the value is whatever was typed: one carrying
/// a line break, printed as it comes, would end the refusal partway and open a line of its own, in
/// sbx's voice, that sbx never wrote. A value refused for its form is written out, so the refusal
/// stays one line.
///
/// Each row hands its parser the value in the shape that reaches the refusal: whole where the whole
/// value is read, beside a `.` where the parser splits the value there first, and before a `/`
/// where what is refused is a path.
#[test]
fn a_value_refused_for_its_form_is_written_out() {
    let home = TmpDir::new("argv");
    let word = format!("x\n{FORGED}");
    let (session_pid, notif_id, path, tcp) = (
        format!("{word}.1"),
        format!("1.{word}"),
        format!("{word}/"),
        format!("tcp://{word}:22"),
    );
    let (word, session_pid, notif_id, path, tcp) = (
        word.as_str(),
        session_pid.as_str(),
        notif_id.as_str(),
        path.as_str(),
        tcp.as_str(),
    );
    let cases: &[(&[&str], &str)] = &[
        (&["bundle", "rm", word], "is not a valid bundle name"),
        (&["net", "groups", "rm", word], "is not a valid group name"),
        (
            &["session", "stop", "--delay", word, "1"],
            "--delay must be a whole number",
        ),
        (
            &["session", "logs", "-n", word, "1"],
            "session logs: invalid count",
        ),
        (&["session", "logs", word], "invalid session id"),
        (&["net", "logs", "--verdict", word], "invalid verdict"),
        (&["net", "logs", "-n", word], "net logs: invalid count"),
        (&["fs", "logs", "-n", word], "fs logs: invalid count"),
        (&["logs", "-n", word], "sbx: logs: invalid count"),
        (&["net", "pending", "allow", word], "invalid pending id"),
        (&["plugins", "store", "update", word], "cannot update store"),
        (&["test", "net", word], "URL `"),
        (&["test", "net", tcp], "tcp:// target"),
        (
            &["proc", "pending", "allow", session_pid],
            "is not a session pid",
        ),
        (
            &["proc", "pending", "allow", notif_id],
            "is not a notification id",
        ),
        (
            &["projects", "show", path],
            "projects show: invalid project id",
        ),
        (&["projects", "rm", path], "projects rm: invalid project id"),
    ];
    let wrong = refusals_that_forge(cases, home.path());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A value read before a launch is refused when it cannot be read, and the refusal quotes it: one
/// carrying a line break, printed as it came, ended the refusal partway and opened a line of its
/// own. The value is written out, so the refusal stays one line.
///
/// The values are a one-shot override, from the `SBX_*` variables `sbx test net` folds in or from a
/// flag of `sbx app run`, and the granularity of `--net-learn`. `app run` names an app the empty
/// home does not hold, and every row is refused before anything launches. The forward grammar reads
/// every `:`, so the line a value opens carries none.
#[test]
fn a_value_read_before_a_launch_is_written_out() {
    let home = TmpDir::new("argv");
    let mark = "sbx forged";
    let word = format!("x\n{mark}");
    let in_env: &[(&str, String, &str)] = &[
        ("SBX_FORWARD", format!("9\n{mark}"), "is not a valid port"),
        ("SBX_FORWARD", format!("1\n{mark}:2"), "the host side"),
        ("SBX_FORWARD", format!("1:2:\n{mark}"), "more than one `:`"),
        ("SBX_FS", word.clone(), "expected `deny=<path>`"),
        ("SBX_GPU", word.clone(), "expected `true` or `false`"),
        ("SBX_NOTIFY", word.clone(), "unknown notify mode"),
        (
            "SBX_NET",
            format!("allow=re:a{{1,2\n{mark}"),
            "cannot go through",
        ),
    ];
    let (limit, learn) = (format!("{word}=1"), format!("--net-learn={word}"));
    let on_argv: &[(&[&str], &str)] = &[
        (&["--limit", &limit], "unknown limit"),
        (&["--env", &word], "expected KEY=VALUE"),
        (&["--nixpkgs", &word], "malformed nixpkgs source"),
        (&[&learn], "unknown --net-learn granularity"),
    ];
    let mut wrong = Vec::new();
    let mut check = |args: &[&str], env: &[(&str, &str)], refusal: &str| {
        let (code, out) = run_env(args, home.path(), env);
        let written_out = out.contains(mark) && !out.lines().any(|l| l.starts_with(mark));
        if code != 2 || !out.contains(refusal) || !written_out {
            wrong.push(format!("`sbx {args:?}` with {env:?} (exit {code}):\n{out}"));
        }
    };
    for (var, value, refusal) in in_env {
        check(
            &["test", "net", "example.com"],
            &[(var, value.as_str())],
            refusal,
        );
    }
    for (flags, refusal) in on_argv {
        let args: Vec<&str> = ["app", "run", "nope"]
            .into_iter()
            .chain(flags.iter().copied())
            .collect();
        check(&args, &[], refusal);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

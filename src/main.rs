//! sbx — sandbox launcher (bubblewrap + daemonless nix).
//!
//! The `doctor` preflight verifies the load-bearing runtime requirements before
//! anything else can run: capability-bearing unprivileged user namespaces (the
//! security boundary everything else rests on), the bubblewrap engine, and the
//! nix binary that drives the user-owned store. A missing load-bearing
//! requirement is a hard failure with remediation — never a silent fallback to
//! a weaker engine, because that would mean no security boundary at all.

// A production `unsafe` block must state the invariant it rests on, so a reader can check the
// call against its contract without reconstructing it. Scoped to `not(test)`: the in-crate test
// modules reach for raw syscalls to build their own fixtures, and this gate is about the code
// that ships.
#![cfg_attr(not(test), warn(clippy::undocumented_unsafe_blocks))]
// A doc reference that resolves to nothing fails the build, and `forbid` keeps it that way: rustdoc
// names `#[allow(rustdoc::broken_intra_doc_links)]` in its own error text, so the escape it offers is
// refused here rather than left to prose. Carry a reference with the symbol it names instead.
#![forbid(rustdoc::broken_intra_doc_links)]
// A site that ends the process on an unexpected value has to say why that value cannot arrive, and
// the ones that ship were neither forbidden nor blessed: these lints are `allow` by default and sit
// outside the pinned set, so `mise run lint` walked past every `unwrap`, `expect`, `panic!` and
// `unreachable!` in the binary. Counted rather than assumed, they are 51, none of them reached from
// a hostile input and each of them resting on something a reader has to reconstruct. Warned here,
// which `-D warnings` turns into the gate, so a NEW one is a red build; the existing ones carry an
// `expect`/`allow` naming the reason the value is impossible, per module where the reason is one and
// per site where it is not.
//
// Scoped to `not(test)` for the same reason the `unsafe` gate above is: a test asserts by panicking,
// and a fixture that cannot be built is a test that must stop rather than one that must handle it.
#![cfg_attr(
    not(test),
    warn(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]
// Rust ignores `SIGPIPE`, so a `print!` or `println!` whose write fails panics: `sbx version` into
// a pipe whose reader has gone would end in `failed printing to stdout` and exit 101, on a pipeline
// the shell reports as having worked. Standard output goes through [`out!`] and [`outln!`], which
// hold the discipline `cli::print_document` states. Warned here, which `-D warnings` turns into the
// gate, so a bare one is a red build wherever it is written, in a renderer that prints line by line
// as in one that prints a whole document. Scoped to `not(test)`: a test prints to its own captured
// output.
#![cfg_attr(not(test), warn(clippy::print_stdout))]
// The same gate for standard error. An `eprint!` whose write fails panics like a `print!`: with
// stderr on `/dev/full` or a closed pipe, `sbx app show nope` would exit 101 instead of the
// refusal's 2, and a verb that only warned on its way to a success would exit 101 too. Diagnostics
// go through [`err!`] and [`errln!`], which drop a write that failed and leave the exit code to the
// verb.
#![cfg_attr(not(test), warn(clippy::print_stderr))]

// Declared before every other module, and only for that reason: `macro_rules!` are textually
// scoped, so `#[macro_use]` lifts the skip macros into scope for the modules that follow. A module
// declared above this one would not see them.
#[cfg(test)]
#[macro_use]
mod testskip;

// Declared before every other module for the same reason: `out!` and `outln!` reach only the
// modules that follow.
#[macro_use]
mod stdout;

// Declared before every other module for the same reason: `err!` and `errln!` reach only the
// modules that follow.
#[macro_use]
mod stderr;

mod allowlist;
#[cfg(test)]
mod cage_coverage;
mod cli;
mod config;
mod diag;
#[cfg(test)]
mod docs_coverage;
mod escapes;
mod help;
mod notify;
mod observe;
mod open_policy;
mod pathfind;
mod paths;
#[cfg(test)]
mod pin_coverage;
mod plugins;
mod proc_policy;
mod release;
mod sandbox;
#[cfg(test)]
mod sbom_coverage;
mod session;
mod storage;
mod store;
mod style;
#[cfg(test)]
mod testdisk;
#[cfg(test)]
mod testutil;
mod trust;
mod version;
mod web;

use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sandbox::given::Held;

/// The process entry: [`run`] the command, then let what happened to its output have the last word
/// on the exit code ([`cli::output_verdict`]).
fn main() -> ExitCode {
    cli::output_verdict(run())
}

/// Route argv to the command it names and return that command's exit code.
fn run() -> ExitCode {
    restore_child_reaping();
    // `args_os`, not `args`: a command run via `sbx run` may carry non-UTF-8
    // arguments, and panicking on them would be wrong.
    let mut args = std::env::args_os().skip(1);
    let cmd = args.next();
    if !cmd
        .as_deref()
        .is_some_and(|c| c.as_encoded_bytes().starts_with(b"__"))
    {
        close_inherited_descriptors();
        // SAFETY: nothing has started a thread yet.
        unsafe { pathfind::narrow_path() };
    }
    let rest: Vec<OsString> = args.collect();
    let name = match cmd.as_deref().map(|word| word.to_str().ok_or(word)) {
        // No command at all is a usage error; an explicit help request is not. Both render
        // the same command list — to stderr/exit 2 for the error, to stdout/exit 0 for help.
        None => {
            err!("{}", help::top_level_usage());
            return ExitCode::from(2);
        }
        // No command has a name that is not text. Said of the word, which is no missing command.
        Some(Err(word)) => return cli::refuse_command(word),
        Some(Ok("help" | "--help" | "-h")) => return help::dispatch(&rest),
        // The spellings other tools answer to, resolved to the verb that carries the page rather
        // than handled here: `version` then reaches the help interception below and the dispatch
        // like any other command, so `sbx --version --help` renders a page and `sbx -V foo`
        // refuses its extra argument by the one rule every verb refuses one by.
        Some(Ok("--version" | "-V")) => "version",
        Some(Ok(name)) => name,
    };

    // A known command carrying a help flag shows the page for the deepest command path it
    // names (so `sbx plugins store add --help` lands on that page). `run` (which forwards
    // `--help` after a `--`) and `mise` (a passthrough) handle a leading help flag
    // themselves; an *unknown* command is left to the dispatch below, which names it.
    if help::is_command(name)
        && !matches!(help::canonical(&[], name), "run" | "mise")
        && let Some(code) = help::maybe_help(name, &rest)
    {
        return code;
    }

    cli::dispatch(name, rest)
}

/// Take back the default disposition of `SIGCHLD`, whatever the invoker left it at.
///
/// An ignored `SIGCHLD` is inherited across `execve`, and under it the kernel reaps each child the
/// moment it exits, so a wait for that child answers `ECHILD`: every exit status sbx reads (the
/// editor's, nix's, a cage's) would be lost, and a capped wait would give up on a cage that ended
/// on its own. The disposition would also cross each `exec` sbx makes and reach the cage, where the
/// agent's own waits would fail the same way. sbx installs no handler for the signal and reaps its
/// children itself, so the default is the disposition it is written for.
fn restore_child_reaping() {
    // SAFETY: `signal` with `SIG_DFL` replaces a disposition and installs no handler.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
}

/// Close every descriptor this process was started with past the standard three, before it opens
/// one of its own.
///
/// A descriptor the invoker leaves open without `FD_CLOEXEC` (a shell's `exec 9<file`, a build
/// tool's jobserver pipe, whatever the parent of `sbx` held) would otherwise cross every `exec`
/// this process makes, bubblewrap's included, and reach the cage: the agent would hold a host file
/// or socket no configuration named. They are closed rather than marked close-on-exec because the
/// detached daemon forks without an `exec`, and would otherwise keep a pipe of its invoker open for
/// the session's whole life.
///
/// The internal verbs keep theirs. sbx starts each of them itself and hands it the descriptors its
/// arguments name: `__netns-holder` passes them on to the cage's bubblewrap, `__proxy` serves the
/// link it is given. Each is started from a process that has already done this, save the capture
/// tap, which the holder's configurer starts once it has closed the cage's descriptors, and which
/// is handed its own alone ([`sandbox::memfd::inherit_only`]).
fn close_inherited_descriptors() {
    // SAFETY: nothing this process owns is open past the standard three yet.
    if unsafe { sandbox::memfd::close_range(3, u32::MAX, 0) } {
        return;
    }
    // A kernel older than 5.9, or a filter that refuses the call: one at a time, the ones the
    // kernel lists, or every number below the limit when it cannot list them.
    // The listing is collected before anything is closed, so its own descriptor is not among the
    // numbers closed under it.
    let open: Option<Vec<libc::c_int>> = std::fs::read_dir("/proc/self/fd").ok().map(|dir| {
        dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter(|&fd| fd > 2)
            .collect()
    });
    let close = |fd: libc::c_int| {
        // SAFETY: none of these numbers is one this process opened: the listing's own descriptor
        // is closed by now, and a number that is not open answers `EBADF`.
        unsafe { libc::close(fd) };
    };
    match open {
        Some(open) => open.into_iter().for_each(close),
        // Every number below the limit, closed as it is counted rather than gathered first: up to
        // a million of them, which as a list is four megabytes held for nothing.
        None => {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
            let top = match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
                0 => limit.rlim_cur.min(1 << 20),
                _ => 1 << 20,
            };
            (3..top as libc::c_int).for_each(close);
        }
    }
}

/// The canonical project root the command is standing in, resolved the way a launch resolves its own
/// ([`sandbox::project_identity`]) so a reader and a writer never disagree about which tree this is.
///
/// Refused rather than swallowed. Every caller uses this to **narrow** to one project, so an
/// identity that could not be resolved must not become "no filter": that widens a listing to every
/// project on the machine, which is the opposite of what was asked. The same reasoning `sbx proc
/// rules` states at its own filter.
fn current_project() -> Result<PathBuf, ExitCode> {
    let cwd = config_cwd()?;
    sandbox::project_identity(&cwd)
        .map(|(_, canonical)| canonical)
        .map_err(|e| {
            diag::error(&format!("sbx: cannot resolve the project directory: {e}"));
            ExitCode::FAILURE
        })
}

/// The live sessions that belong to `project`, in the order the registry gave them.
///
/// This is the no-id scope of every view that resolves **one** session: `sbx proc ls`, `sbx proc
/// live` and the seven `logs` views all mean "this project's sole live session" when none is named,
/// so a neighbouring project's cannot stand in for a session this reader never started. One
/// definition rather than a filter per resolver: the comparison is `s.project == project`, exactly
/// what the launch recorded, and two copies of "which sessions are mine" is the shape that drifts.
///
/// A pid given explicitly is deliberately not filtered by it. `sbx session ls` lists every live
/// session on the machine with its project beside it, so an id typed from that listing is answered
/// wherever it belongs.
///
/// Nor is an **aggregate** view: `sbx net logs`, `sbx task logs` and their kind show many sessions
/// at once, each tagged by its pid, and an inventory that hid the neighbours would answer a question
/// nobody asked. The line is between picking one session and listing them, not between one command
/// family and another. A verb that *writes* a live rule is scoped too, through
/// [`session_scope_pids`], where `--all` widens it back.
fn sessions_of_project<'a>(
    sessions: &'a [session::Session],
    project: &Path,
) -> Vec<&'a session::Session> {
    sessions
        .iter()
        .filter(|s| s.project.as_path() == project)
        .collect()
}

/// Resolve the session a `proc` subcommand acts on: an explicit id — a PID or the cage name the
/// listing leads with — or this project's sole live session when no id is given. On ambiguity or
/// absence it prints guidance (tagged with `verb`) and returns the exit code the caller should
/// propagate.
///
/// An id is resolved through [`session::answering`], which weighs every live session rather than
/// taking the first hit: a PID is unique among live processes, but a cage name is derived from the
/// app or the project's basename, so two sessions of the same project — or of two projects that
/// share a basename — answer to the same name. Picking one of them silently would act on a session
/// the caller did not choose, so a name several sessions answer to is refused with the candidates
/// listed, the way the no-id path already refuses when a project holds more than one.
///
/// The scope of the no-id path is [`sessions_of_project`], the same one `sbx proc logs` resolves
/// through: a family whose verbs disagreed about which session "no id" means would make the answer
/// depend on which of them was asked.
fn resolve_session_target<'a>(
    sessions: &'a [session::Session],
    id: Option<&str>,
    verb: &str,
    project: &Path,
) -> Result<&'a session::Session, ExitCode> {
    match id {
        Some(id) => session::answering(sessions, id).map_err(|many| {
            if many.is_empty() {
                diag::error(&format!(
                    "sbx: {verb}: no live session '{}' — run `sbx session ls` to list them.",
                    diag::visible(id)
                ));
            } else {
                session::report_ambiguous_id(verb, id, &many);
            }
            ExitCode::from(2)
        }),
        None => match sessions_of_project(sessions, project).as_slice() {
            [one] => Ok(one),
            [] => {
                errln!("sbx: {verb}: no live session in this project.");
                errln!(
                    "       `sbx session ls` lists every project's; name one of them by its PID."
                );
                Err(ExitCode::from(2))
            }
            many => {
                errln!(
                    "sbx: {verb}: {} live sessions — name one by its PID:",
                    many.len()
                );
                for s in many {
                    errln!("{}", s.choice_line());
                }
                Err(ExitCode::from(2))
            }
        },
    }
}

/// The trailing flags every `config` management verb accepts: the target scope (`-l`/`--local`
/// default, `-g`/`--global`, `-c`/`--config <file>`), `--trust`, and the cross-cutting
/// `-a`/`--app <name>` that rewrites a key under that app's table. A verb consumes the fields it
/// supports and rejects the rest (`path`/`edit` have no key, so they reject `--app`).
struct ScopeArgs {
    positionals: Vec<String>,
    scope: config::manage::Scope,
    /// Whether a scope flag (`-l`/`-g`/`-c`) was given explicitly, as opposed to the `Local`
    /// default — `sbx config path` shows the resolution overview when none was.
    scope_explicit: bool,
    trust: bool,
    app: Option<String>,
}

/// Parse a management verb's trailing flags out of `args`. `--` ends flag parsing, so a value that
/// begins with `-` can still be passed.
fn split_scope(args: &[OsString]) -> Result<ScopeArgs, String> {
    use config::manage::Scope;
    let mut positionals = Vec::new();
    let mut scope = Scope::Local;
    let mut scope_explicit = false;
    let mut trust = false;
    let mut app = None;
    let mut only_positional = false;
    let mut it = args.iter();
    // Every flag and positional is read through `to_str`, whose `None` **is** the refusal. The
    // alternative — `to_string_lossy` — replaces the offending bytes with `U+FFFD` and hands the
    // result on as though it had been typed that way, so an egress rule arrives mutated, is
    // validated as a rule the caller never wrote, and is reported back under that spelling. A path
    // is the exception and stays an `OsStr`: a filename is not required to be UTF-8 on Linux, and
    // `-c` is the one argument that names one.
    let not_utf8 = |what: &str, arg: &OsString| format!("{what} {arg:?} is not valid UTF-8");
    while let Some(arg) = it.next() {
        let Some(text) = arg.to_str() else {
            return Err(not_utf8("the argument", arg));
        };
        if only_positional {
            positionals.push(text.to_string());
            continue;
        }
        match text {
            "--" => only_positional = true,
            "--local" | "-l" => {
                scope = Scope::Local;
                scope_explicit = true;
            }
            "--global" | "-g" => {
                scope = Scope::Global;
                scope_explicit = true;
            }
            "-c" | "--config" => {
                let file = cli::option_os(it.next(), text, "a file path")?;
                scope = Scope::File(PathBuf::from(file));
                scope_explicit = true;
            }
            "--app" | "-a" => {
                app = Some(cli::option_text(it.next(), text, "an app name")?.to_string());
            }
            "--trust" => trust = true,
            flag if flag.starts_with('-') && flag != "-" => {
                return Err(format!("unknown flag `{}`", diag::visible(flag)));
            }
            _ => positionals.push(text.to_string()),
        }
    }
    Ok(ScopeArgs {
        positionals,
        scope,
        scope_explicit,
        trust,
        app,
    })
}

/// [`split_scope`] for a verb that takes no `--trust`: every caller outside `sbx config`.
///
/// `--trust` is read for `sbx config set|add|rm|unset|edit`, which bless the file they write only
/// when asked. A rule write re-trusts a project config it wrote whether asked or not, and the other
/// callers write no file, so for them the flag asks for nothing: read and dropped, it would look as
/// though it had been honored. It is refused in the words [`split_scope`] refuses any flag the verb
/// does not know.
fn split_scope_without_trust(args: &[OsString]) -> Result<ScopeArgs, String> {
    let parsed = split_scope(args)?;
    if parsed.trust {
        return Err("unknown flag `--trust`".to_string());
    }
    Ok(parsed)
}

/// `--session` (give the rule to the running session(s), or take it back from them, instead of a
/// config file) and its `--all` scope widener, lifted out before [`split_scope`], which rejects any flag it
/// does not know. The config-scope flags (`--local`/`--global`/`-c`) and `-a` ride that call.
///
/// A bare `--` ends the options here as it does in [`split_scope`], which this runs before. Read
/// with `any()` over the whole argv, the two flags would be taken from *after* the terminator too,
/// so `sbx net allow -- --all` would lose its rule to a flag and answer with a usage line, on the
/// one spelling that exists to say "what follows is a positional, whatever it looks like". The `--`
/// itself is left in `rest` for `split_scope` to read, so the terminator keeps working for the
/// flags that ride that call.
fn split_session_flags(args: &[OsString]) -> (bool, bool, Vec<OsString>) {
    let upto = args
        .iter()
        .position(|a| a.to_str() == Some("--"))
        .unwrap_or(args.len());
    let is_flag = |a: &OsString| matches!(a.to_str(), Some("--session") | Some("--all"));
    let session = args[..upto].iter().any(|a| a.to_str() == Some("--session"));
    let all = args[..upto].iter().any(|a| a.to_str() == Some("--all"));
    let rest = args
        .iter()
        .enumerate()
        .filter(|(i, a)| *i >= upto || !is_flag(a))
        .map(|(_, a)| a.clone())
        .collect();
    (session, all, rest)
}

/// The time a rule given to a running session is held for (`--for <duration>`), lifted out with its
/// value before [`split_session_flags`] and [`split_scope`], which know no flag of that name. Given
/// twice, the last one counts, as it does for `--app`. A bare `--` ends the options here too.
fn split_for_flag(args: &[OsString]) -> Result<(Option<Held>, Vec<OsString>), String> {
    const WHAT: &str = "a time (90s, 10m, 1h)";
    let mut held = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--for") => {
                let text = cli::option_text(it.next(), "--for", WHAT)?;
                let time = config::parse_duration(text)?
                    .ok_or_else(|| format!("`--for` needs {WHAT}, and `{text}` is none"))?;
                held = Some(Held::For(time));
            }
            Some("--") => {
                rest.push(arg.clone());
                rest.extend(it.by_ref().cloned());
            }
            _ => rest.push(arg.clone()),
        }
    }
    Ok((held, rest))
}

/// Split `--json` off a listing verb's arguments, returning whether it was asked for and the rest.
///
/// The `--json` twin of [`split_session_flags`], and it exists for that function's own reason
/// rather than to save six lines: a bare `--` ends the options here too, so a verb that takes a
/// positional cannot lose it to a flag spelled after the terminator. Reading the flag with a bare
/// `any()` over the whole argv is precisely the shape that bug took the first time.
///
/// For the verbs whose arguments are already walked in a loop (`sbx proc ls`, `sbx bundle`,
/// `sbx net rules`) the loop keeps reading its own `--json` arm: this is for the ones that have no
/// loop, where the alternative is an `any()` and a `filter()` written out per verb.
fn split_json_flag(args: &[OsString]) -> (bool, Vec<OsString>) {
    split_flag(args, "--json")
}

/// Split one boolean `flag` off a verb's arguments, with the terminator rule
/// [`split_json_flag`] states: an argument after a bare `--` is never taken for it.
fn split_flag(args: &[OsString], flag: &str) -> (bool, Vec<OsString>) {
    let upto = args
        .iter()
        .position(|a| a.to_str() == Some("--"))
        .unwrap_or(args.len());
    let found = args[..upto].iter().any(|a| a.to_str() == Some(flag));
    let rest = args
        .iter()
        .enumerate()
        .filter(|(i, a)| *i >= upto || a.to_str() != Some(flag))
        .map(|(_, a)| a.clone())
        .collect();
    (found, rest)
}

/// The single-rule front that `sbx net allow|deny|mute` and `sbx proc allow|deny` share, on both
/// their add and their remove paths: the scope flags split off, exactly one positional, and an app
/// name that must be valid. `namespace` names the command family, for the usage line and for the
/// refusal that names it back.
///
/// The rule comes back **trimmed**, for both families. `proc` trimmed it and `net` did not, so the
/// egress verbs decided on `rule.trim()` and then wrote the raw bytes: a rule pasted with a space
/// around it was admitted, written with the space, and read by the loader as the same rule — but
/// the writer de-duplicates on an exact string, so adding it again wrote a second entry, `net
/// rules` listed it twice, and `net unallow` on the tidy spelling removed only one of them. No
/// grammar here gives a leading or trailing space a meaning, so there is nothing for the two
/// families to disagree about.
fn split_one_rule(
    namespace: &str,
    verb: &str,
    args: &[OsString],
) -> Result<(ScopeArgs, String), ExitCode> {
    let parsed = match split_scope_without_trust(args) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: {e}"));
            return Err(ExitCode::from(2));
        }
    };
    let rule = match parsed.positionals.as_slice() {
        // A rule that is nothing but space names nothing: refused here, on the add and the remove
        // path alike, rather than reported by the grammar on one and as a removal that found
        // nothing on the other.
        [r] if r.trim().is_empty() => {
            diag::error(&format!("sbx: {namespace} {verb}: the rule is empty"));
            return Err(ExitCode::from(2));
        }
        [r] => r.trim().to_string(),
        [] => {
            diag::error(&format!(
                "sbx: usage: {}",
                help::synopsis_of(&[namespace, verb])
            ));
            return Err(ExitCode::from(2));
        }
        _ => {
            diag::error(&format!(
                "sbx: {namespace} {verb}: expected exactly one rule"
            ));
            return Err(ExitCode::from(2));
        }
    };
    if let Some(name) = &parsed.app
        && !config::is_valid_app_name(name)
    {
        diag::error(&format!("sbx: invalid app name '{}'", diag::visible(name)));
        return Err(ExitCode::from(2));
    }
    Ok((parsed, rule))
}

/// The `--interval` value the watching verbs share: whole seconds, at least one, and at most
/// [`config::DURATION_MAX_SECS`]. Shared for the four refusals it carries rather than for its
/// length — a message the user reads, written out once per call site, is a message that drifts
/// between them.
///
/// The ceiling is the one every other duration in the CLI is already held to, and it is here for
/// the reason `sbx session stop --delay` states at its own door: a number the type accepts but
/// nothing can wait out is not a value, it is a hang. `sbx proc live` handed `u64::MAX` redrew
/// once and then slept for longer than the machine will run.
fn interval_seconds(value: Option<&OsString>) -> Result<u64, String> {
    let v = value.ok_or_else(|| "`--interval` needs a value in seconds".to_string())?;
    let secs: u64 = v
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid interval {v:?} — expected a whole number of seconds"))?;
    if secs == 0 {
        return Err("interval must be at least 1 second".to_string());
    }
    if secs > config::DURATION_MAX_SECS {
        return Err(format!(
            "interval may name at most {} seconds, not `{secs}`",
            config::DURATION_MAX_SECS
        ));
    }
    Ok(secs)
}

/// Resolve the working directory, mapping a failure to an error exit. Shared by the verbs.
fn config_cwd() -> Result<PathBuf, ExitCode> {
    std::env::current_dir().map_err(|e| {
        diag::error(&format!("sbx: cannot read the current directory: {e}"));
        ExitCode::FAILURE
    })
}

/// The project id of the current working directory — the name the runtime tree of the project you
/// are standing in carries — so a listing can mark that tree. The cwd is hashed the way a launch
/// hashes its own ([`sandbox::project_id`]), so the two always agree about which tree is this
/// project's. Best-effort, for a listing: `None` when the cwd cannot be read or canonicalized
/// (deleted mid-run, or no cwd), in which case nothing is marked.
fn current_project_id() -> Option<String> {
    current_project_identity().ok()
}

/// [`current_project_id`], with why the working directory could not be resolved when it cannot. A
/// removal asks this one: a current project it cannot identify is one it cannot rule out, so it
/// refuses rather than guarding nothing.
fn current_project_identity() -> Result<String, String> {
    let cwd = std::env::current_dir()
        .map_err(|e| format!("the working directory cannot be read: {e}"))?;
    let canonical = cwd
        .canonicalize()
        .map_err(|e| format!("`{}` cannot be resolved: {e}", diag::visible_path(&cwd)))?;
    Ok(sandbox::project_id(&canonical))
}

/// Resolve sbx's on-disk layout, mapping an unresolvable data directory to an error exit. Shared by
/// every path that reads or writes under the data directory — the CLI verbs, the configuration step
/// of a launch, and the session verbs that join or stop a cage: one condition deserves one sentence,
/// and the remedy — the variables that decide where the directory is — has to be in it.
fn layout_or_fail() -> Result<store::Layout, ExitCode> {
    store::Layout::from_env().ok_or_else(|| {
        // A refused directory was named on stderr as it was refused, with its way out
        // (`Layout::from_env` speaks every refusal it makes), so this line points back at it. Only
        // a machine that names no base at all is told the variables are unset: said of a refusal,
        // that contradicted the line printed just above it.
        diag::error(if store::data_dir_refused() {
            "sbx: cannot go on without the data directory refused above."
        } else {
            "sbx: cannot resolve the data directory (no $SBX_DATA_DIR, $XDG_DATA_HOME or $HOME)."
        });
        ExitCode::FAILURE
    })
}

/// The live sessions the registry holds, mapping an unreadable registry to an error exit — the read
/// every session-scoped verb (`sbx logs`, `sbx proc`, `sbx session`, `sbx fs`) opens with. Takes the
/// data directory rather than a [`store::Layout`] so the callers that resolved it through
/// [`egress_data_dir`] reach the same failure text, and so the layout stays alive at the call site,
/// which needs it after the read.
fn live_sessions(data_dir: &Path) -> Result<Vec<session::Session>, ExitCode> {
    session::Registry::at(data_dir).list().map_err(|e| {
        diag::error(&format!("sbx: cannot read the session registry: {e}"));
        ExitCode::FAILURE
    })
}

/// Print `view` as a pretty JSON document on stdout, or report that it could not be serialized —
/// the tail every `--json` verb ends with. `verb` tags the refusal (`sbx: app show: cannot
/// serialize: …`), so one condition keeps one wording across the whole CLI. The success exit code
/// stays with the caller: a verb that renders a *refusal* as a document still exits non-zero on it.
///
/// Written through [`cli::print_document`] for the reason that function states: Rust ignores
/// `SIGPIPE`, so a bare `println!` into a downstream that has gone away panics rather than ending,
/// and `sbx config show --json | head -1` would reach `failed printing to stdout` and exit 101 on a
/// pipeline the shell reports as having worked. This is the one printer every `--json` verb ends
/// with, so the discipline belongs here rather than at each of them.
fn print_json<T: serde::Serialize>(verb: &str, view: &T) -> Result<(), ExitCode> {
    match serde_json::to_string_pretty(view) {
        Ok(doc) => {
            cli::print_document(&format!("{doc}\n"));
            Ok(())
        }
        Err(e) => {
            diag::error(&format!("sbx: {verb}: cannot serialize: {e}"));
            Err(ExitCode::FAILURE)
        }
    }
}

/// `sbx path [--json]`: show every on-disk location sbx uses, grouped by XDG base
/// (data, config, state), marking which exist and enumerating the per-project /
/// per-app / per-profile entries actually on disk. Read-only, no trust gate, no
/// network — the layout map that answers "where on disk does sbx put things?".
///
/// The counterpart of `sbx config path` (the config files in resolution order)
/// for the rest of the filesystem.
fn path_cmd(args: &[OsString]) -> ExitCode {
    let mut json = false;
    for a in args {
        match a.to_str() {
            Some("--json") => json = true,
            Some(other) => {
                diag::error(&format!(
                    "sbx: path: unknown argument `{}`",
                    diag::visible(other)
                ));
                diag::hint("       run `sbx help path` for usage.");
                return ExitCode::from(2);
            }
            None => {
                errln!("sbx: path: argument is not valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    let layout = store::Layout::from_env();
    // `from_env` answers `None` for several different reasons, and only one of them is the "this
    // machine has no XDG base" that the view renders as `(no base)`: the rest are refusals — a
    // relative or overlong `$SBX_DATA_DIR`, a relative `$HOME` the lookup reached, a volume pointer
    // that cannot be read, a volume that could not be mounted, and a resolved data directory the
    // socket-length check rejects. Each has already printed its own diagnostic and each means sbx
    // cannot operate, so reporting the layout as merely absent and exiting 0 tells a
    // script the opposite of what happened. Which case this is belongs to the store, which owns the
    // guards, not to the render.
    let refused = layout.is_none() && store::data_dir_refused();
    let view = paths::view(layout.as_ref());
    if json {
        if let Err(code) = print_json("path", &view) {
            return code;
        }
        if refused {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    } else {
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        crate::cli::print_document(&paths::render(&view, &pal));
        if refused {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

/// Consume one leading override flag (`--config`/`--env`) and its value from `head` into `sink` —
/// the `--flag=value` inline form, or the next argument. A missing or non-text value is a usage
/// error (exit 2). Shared by the launch verbs so `--config`/`--env` parse identically everywhere.
fn take_flag_value(
    head: &mut Vec<OsString>,
    sink: &mut Vec<String>,
    verb: &str,
    flag: &str,
) -> Result<(), ExitCode> {
    let token = head.remove(0);
    // `--flag=value`: the value is inline (split on the first `=`, so `--env=K=V` keeps `K=V`).
    //
    // The `=` is found in the bytes, not in a UTF-8 view of the whole token: a token whose *value*
    // half is not text would otherwise fail `to_str()` as a whole and fall through to the
    // next-argument path, which then consumes an unrelated argument as this flag's value. Reaching
    // the refusal below instead is what makes the message name the real mistake.
    if let Some(inline) = flag_inline(&token) {
        let Some(text) = inline.to_str() else {
            return Err(refuse_nontext_value(verb, flag, inline));
        };
        sink.push(text.to_string());
        return Ok(());
    }
    // `--flag value`: the value is the next argument.
    //
    // Absent and present-but-not-text are answered apart. Folding them — which one `and_then`
    // does — tells a user who supplied a value that they supplied none, and these flags take
    // *paths*: on Linux a path is bytes, which is why the entry point reads `args_os` in the first
    // place. A `--bind` on a directory whose name is not UTF-8 is a legitimate invocation, and the
    // refusal has to name the real reason for it to be actionable.
    match head.first() {
        None => {
            diag::error(&format!("sbx: {verb}: `{flag}` needs a value"));
            Err(ExitCode::from(2))
        }
        Some(raw) => match raw.to_str() {
            Some(v) => {
                let v = v.to_string();
                head.remove(0);
                sink.push(v);
                Ok(())
            }
            None => {
                diag::error(&format!(
                    "sbx: {verb}: `{flag}` value is not valid text: {raw:?} — sbx reads override \
                     values as UTF-8"
                ));
                Err(ExitCode::from(2))
            }
        },
    }
}

/// The inline value of `raw` — what follows the first `=` — or `None` when the token carries none.
///
/// Returned as bytes rather than text: whether a value must be UTF-8 is the caller's question, and
/// answering it here would fold "no value" into "a value I could not read", which are different
/// invocations. A bare `--gpu` means `true`; `--gpu=<bytes>` asked for something unreadable and is
/// a usage error.
fn flag_inline(raw: &OsStr) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = raw.as_bytes();
    let eq = bytes.iter().position(|b| *b == b'=')?;
    Some(OsStr::from_bytes(&bytes[eq + 1..]))
}

/// The one refusal for a flag value that is not text, so the launch verbs, the boolean flags and
/// the app parser all name it the same way. Overrides decide how the workload is confined, so a
/// value the parser cannot read is a usage error rather than a silent fallback to the baseline.
fn refuse_nontext_value(verb: &str, flag: &str, value: &OsStr) -> ExitCode {
    diag::error(&format!(
        "sbx: {verb}: `{flag}` value is not valid text: {value:?} — sbx reads override values as UTF-8"
    ));
    ExitCode::from(2)
}

/// The bare flag name of `raw`, stripping a `=value` suffix — so `--config` and `--config=x` both
/// dispatch on `--config`. `None` when that name is not text, which for these parsers means the
/// token is not a flag at all and belongs to the caller.
///
/// The name is cut out of the raw **bytes**, apart from the value. A flag's own name is ASCII, but
/// the value behind the `=` need not be — `--bind` takes a path, and on Linux a path is bytes — so
/// asking `to_str()` of the whole token answers `None` for the value's sake. Every caller reads
/// `None` as "not a flag": the launch parsers then hand the token on as the command, and the
/// override is dropped without a word, running the workload under the baseline posture. That is
/// the one outcome [`build_override`] promises never to produce, and reading the name apart from
/// the value is what keeps the promise reachable through the inline spelling.
fn flag_name(raw: &OsStr) -> Option<&str> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = raw.as_bytes();
    let end = bytes.iter().position(|b| *b == b'=').unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).ok()
}

/// Consume one leading boolean override flag (`--gpu`/`--dbus`) from `head` into `sink`. Unlike
/// [`take_flag_value`], a boolean flag is *optional-value*: a bare `--gpu` means `true`, and only the
/// inline `--gpu=true`/`--gpu=false` form carries a value — the next argument is **never** consumed,
/// so `--gpu <app>` leaves the app name in place. The raw `true`/`false` string is pushed as-is; the
/// override collector validates it (a value other than true/false is a usage error there), keeping the
/// grammar identical for the CLI flag and its `SBX_GPU`/`SBX_DBUS` environment twin.
///
/// An inline value that is not text is a usage error, in the same words [`take_flag_value`] uses.
/// The distinction that makes it one is between *absent* and *present but unreadable*: a bare
/// `--gpu` carries no value and means `true`, while `--gpu=<bytes>` carries one, and folding the
/// second into the first would launch with the GPU exposed on an invocation that asked for
/// something the parser could not read.
fn take_flag_bool(
    head: &mut Vec<OsString>,
    sink: &mut Vec<String>,
    verb: &str,
    flag: &str,
) -> Result<(), ExitCode> {
    let token = head.remove(0);
    // `--gpu=value`: the value is inline; a bare `--gpu` carries none and normalizes to `true`.
    let Some(inline) = flag_inline(&token) else {
        sink.push("true".to_string());
        return Ok(());
    };
    let Some(text) = inline.to_str() else {
        return Err(refuse_nontext_value(verb, flag, inline));
    };
    sink.push(text.to_string());
    Ok(())
}

/// If the leading token of `head` is a one-shot override flag, consume it and its value into `cli`
/// and return `Some(result)` (`Ok` on success, `Err(code)` on a missing value); return `None` when
/// the token is not an override flag, so the caller handles it (a command, the app name, an unknown
/// flag). Shared by `run`/`shell`/`app`, so the whole `--config`/`--env`/`--net`/`--gui`/`--nixpkgs`/
/// `--bind`/`--limit`/`--package` set parses identically everywhere. A scalar flag (`--net`/`--gui`/
/// `--nixpkgs`) may repeat — the merge takes the last; the collection flags take them all.
fn take_override_flag(
    head: &mut Vec<OsString>,
    cli: &mut config::CliOverrides,
    verb: &str,
) -> Option<Result<(), ExitCode>> {
    // Resolve the flag name to an owned string first, ending the borrow of `head` before the value
    // is taken (which mutates `head`).
    //
    // The name comes from `flag_name`, which reads it out of the bytes: a token whose *value* is
    // not text must still be recognised as the flag it is, or the refusals below are unreachable
    // through the inline spelling and the override is dropped in silence.
    let name = flag_name(head.first()?)?.to_string();
    // The boolean flags are optional-value (`--gpu`, `--gpu=true`, `--gpu=false`) and must never
    // consume the following argument — else `sbx app --gpu <name>` would swallow the app name — so
    // they take a dedicated path rather than the value-required `take_flag_value`.
    let sink = cli.values_of(&name)?;
    Some(match name.as_str() {
        "--gpu" | "--audio" | "--dbus" => take_flag_bool(head, sink, verb, &name),
        _ => take_flag_value(head, sink, verb, &name),
    })
}

/// Build the one-shot override from the collected CLI flag values and the ambient `SBX_*`
/// environment, surfacing its notices. Fail-closed: a malformed override (bad TOML, an unreadable
/// `@file`, a `--env`/`--limit`/`--package` without `=`, a bad `--net`/`--bind` value) is a usage
/// error (exit 2), never a silent drop that would launch a different posture than asked.
fn build_override(cli: &config::CliOverrides) -> Result<config::Override, ExitCode> {
    match config::overrides::collect(cli) {
        Ok(ov) => {
            // A notice can name what an override blob spelled, as every config warning can.
            for notice in ov.notices() {
                diag::warn_config(notice);
            }
            Ok(ov)
        }
        Err(e) => {
            diag::error(&format!("sbx: {e}"));
            Err(ExitCode::from(2))
        }
    }
}

/// Fold the named app's overlay onto the resolved baseline so a read-only diagnostic sees the
/// *effective* policy `sbx app <name>` would launch with — the shared core of `sbx test net --app`
/// and `sbx net rules --app`. The baseline warnings are the caller's to surface; this captures the
/// warning count *before* the merge and emits only the app's own new ones (no double-print). On an
/// unknown app it returns a pointed message (the caller prepends its own `sbx: <verb>:` prefix);
/// the merge itself reuses `config::load` → `merge_app`, so the trust gate and the "a global app
/// keeps its posture under an untrusted project" property hold through that path, not new code.
fn fold_app_overlay(resolved: &mut config::Resolved, name: &str) -> Result<(), String> {
    let Some(app_cfg) = resolved.apps.remove(name) else {
        let names: Vec<&str> = resolved.apps.keys().map(String::as_str).collect();
        return Err(if names.is_empty() {
            format!("no app named {name:?} (no apps are declared for this directory)")
        } else {
            format!("no app named {name:?} (declared: {})", names.join(", "))
        });
    };
    let before = resolved.warnings.len();
    resolved.merge_app(app_cfg);
    for w in &resolved.warnings[before..] {
        diag::warn_config(w);
    }
    Ok(())
}

/// The displayed keyword for a filtered-egress policy's default action: `allow` (a denylist —
/// everything public reaches except the deny rules) or `deny` (an allowlist — only the listed and
/// built-in hosts reach). Used wherever `sbx config` renders a filtered network posture.
fn net_mode_word(default_action: config::view::NetDefaultView) -> &'static str {
    match default_action {
        config::view::NetDefaultView::Deny => "deny",
        config::view::NetDefaultView::Allow => "allow",
        config::view::NetDefaultView::Ask => "ask",
    }
}

/// The data directory the control sockets live under, or a pointed error.
fn egress_data_dir() -> Result<PathBuf, String> {
    store::Layout::from_env()
        .map(|l| l.data_dir().to_path_buf())
        .ok_or_else(|| {
            "cannot locate the data directory (set $SBX_DATA_DIR, $XDG_DATA_HOME or $HOME)"
                .to_string()
        })
}

/// The same directory, mapped to an error exit rather than a message — the form every verb that
/// reaches for a control socket uses, so the one condition keeps the one wording.
fn egress_dir_or_fail() -> Result<PathBuf, ExitCode> {
    egress_data_dir().map_err(|e| {
        diag::error(&format!("sbx: {e}"));
        ExitCode::FAILURE
    })
}

/// The live sessions the registry holds, read without pruning, for a command that only asks — or
/// the sentence [`live_sessions`] uses for a registry that cannot be read. A missing registry is no
/// sessions, not an error ([`session::Registry::live`]).
fn asked_sessions(data_dir: &Path) -> Result<Vec<session::Session>, String> {
    session::Registry::at(data_dir)
        .live()
        .map_err(|e| format!("cannot read the session registry: {e}"))
}

/// The live sessions for a command that only labels what it shows by them. A registry that cannot
/// be read is said as a warning, once per data directory however many times one command asks, and
/// then answers as no sessions, which leaves the listing unlabelled rather than wrong. A reader that
/// *selects* by what a record says — a `-a <app>` or project filter, a write's target, the scope of
/// a live rule load — asks [`asked_sessions`] and refuses instead: an empty selection would read as
/// a complete answer that there was nothing to show, answer or load.
fn sessions_or_warn(data_dir: &Path) -> Vec<session::Session> {
    asked_sessions(data_dir).unwrap_or_else(|why| {
        say_unread_registry(data_dir, &why);
        Vec::new()
    })
}

/// Warn that the registry under `data_dir` could not be read, the first time this process meets
/// it. Keyed by the directory rather than said once outright, so a command that reads the registry
/// through two or three helpers says it once, and a second data directory still gets its own line.
fn say_unread_registry(data_dir: &Path, why: &str) {
    static SAID: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let first = SAID
        .lock()
        .map(|mut said| said.insert(data_dir.to_path_buf()))
        .unwrap_or(true);
    if first {
        diag::warn(&format!(
            "{why} — no session's project or app is known, so a session is listed without them"
        ));
    }
}

/// The pids of the live sessions in `sessions` that run as app `name` (an `sbx app <name>` session).
fn pids_of_app(sessions: &[session::Session], name: &str) -> std::collections::HashSet<u32> {
    sessions
        .iter()
        .filter(|s| s.app() == Some(name))
        .map(|s| s.pid)
        .collect()
}

/// The human context of the ask-mode control sockets, cross-referenced from the session registry:
/// `(pid, project root, display label)` per live session. Best-effort — a session not in the
/// registry (a race, or one that failed to register) simply lists without context. The registry is
/// keyed by the same pid the control socket filename carries, so the two line up.
fn pending_session_context(data_dir: &Path) -> Vec<(u32, PathBuf, String)> {
    sessions_or_warn(data_dir)
        .into_iter()
        .map(|s| {
            let label = s.label();
            (s.pid, s.project, label)
        })
        .collect()
}

/// The live-session pids that belong to app `name` (an `sbx app <name>` session), from the registry
/// — the basis for scoping `sbx net pending` to one app. A session not in the registry (a race, or a
/// plain shell) has no known app, so under a filter it is excluded: scoping to an app shows only
/// sessions the registry confirms are that app. `Err` is the line to print when the registry could
/// not be read, so the caller refuses rather than reporting that the app has nothing.
fn session_pids_for_app(
    data_dir: &Path,
    name: &str,
) -> Result<std::collections::HashSet<u32>, String> {
    asked_sessions(data_dir)
        .map(|live| pids_of_app(&live, name))
        .map_err(|why| {
            format!(
                "sbx: {why} — which sessions run app `{}` is not known",
                diag::visible(name)
            )
        })
}

/// The app a session pid runs as (`sbx app <name>`), from the registry — `Ok(None)` if the session
/// is a plain project shell, or is not in the registry. The basis for validating that a
/// `<pid>.<seq>` id the user scoped with `--app` really belongs to that app; `Err` when the registry
/// could not be read, so the caller decides whether the check may be waived.
fn session_app_of(data_dir: &Path, pid: u32) -> Result<Option<String>, String> {
    Ok(asked_sessions(data_dir)?
        .into_iter()
        .find(|s| s.pid == pid)
        .and_then(|s| s.app().map(str::to_string)))
}

/// The live-session pids running in `project` (a canonical project root), from the registry — the
/// basis for scoping `sbx net pending` to the current project. The match is `s.project == project`,
/// the exact comparison the launch path records and `sbx gc` already uses (both sides go through
/// [`sandbox::project_identity`]), so a session and its project never disagree. A session not in the
/// registry has no known project, so under a filter it is excluded. `Err` is the line to print when
/// the registry could not be read, as for [`session_pids_for_app`].
fn session_pids_for_project(
    data_dir: &Path,
    project: &Path,
) -> Result<std::collections::HashSet<u32>, String> {
    let live = asked_sessions(data_dir)
        .map_err(|why| format!("sbx: {why} — which sessions run in this project is not known"))?;
    Ok(sessions_of_project(&live, project)
        .into_iter()
        .map(|s| s.pid)
        .collect())
}

/// The pids one `--session` scope filter selects, or `None` when that filter is not active — the
/// pair [`session_scope_pids`] resolves and [`in_scope`] tests a session against.
type ScopeFilter = Option<std::collections::HashSet<u32>>;

/// The two composing pid filters a `--session` rule verb is scoped by: the project the command was
/// run in (unless `--all` widens it machine-wide) and the app named by `-a`. `None` is "no
/// filter of this kind"; a session must pass every active one to receive the rule or give it back,
/// which [`in_scope`] decides.
///
/// Shared by the `sbx net` and `sbx proc` verbs that take `--session` because the scope is the security-relevant half of those commands: how far `--all` widens a live rule is not
/// a rule two independent copies may come to answer differently.
fn session_scope_pids(
    data_dir: &Path,
    all: bool,
    app: Option<&str>,
    cwd: &Path,
) -> Result<(ScopeFilter, ScopeFilter), ExitCode> {
    let project = if all {
        None
    } else {
        let canonical = sandbox::project_identity(cwd)
            .map(|(_, canonical)| canonical)
            .map_err(|e| {
                diag::error(&format!(
                    "sbx: cannot resolve the current project directory: {e}"
                ));
                ExitCode::FAILURE
            })?;
        Some(canonical)
    };
    // Read once for both filters, and only when one is active: `--all` without `-a` reaches every
    // session and needs no record. A registry that cannot be read leaves the scope unknown, and a
    // load into an unknown scope is refused here rather than counted as one that reached nothing.
    if project.is_none() && app.is_none() {
        return Ok((None, None));
    }
    let live = asked_sessions(data_dir).map_err(|why| {
        diag::error(&format!(
            "sbx: {why} — which sessions are in scope is not known"
        ));
        ExitCode::FAILURE
    })?;
    let project_pids = project.map(|canonical| {
        sessions_of_project(&live, &canonical)
            .into_iter()
            .map(|s| s.pid)
            .collect()
    });
    let app_pids = app.map(|name| pids_of_app(&live, name));
    Ok((project_pids, app_pids))
}

/// Whether the live session `pid` is in scope for a `--session` rule verb: it must pass every filter
/// [`session_scope_pids`] left active, an absent one selecting everything.
fn in_scope(pid: u32, project_pids: &ScopeFilter, app_pids: &ScopeFilter) -> bool {
    let passes = |filter: &ScopeFilter| filter.as_ref().is_none_or(|p| p.contains(&pid));
    passes(project_pids) && passes(app_pids)
}

/// The exit code a `--session` rule load ends with, from how many sessions in scope `held` the rule,
/// `refused` it, or left it unknown whether it decides their requests (`unconfirmed`): kept without
/// their proxy confirming it, or not answering whether they took it.
///
/// A load succeeds only when every session it reached holds the rule, and it reached at least one.
/// A session that refused it, one running an sbx too old to load a live rule, goes on without it,
/// and a load that reached none applied nothing: both exit 1, so `sbx net deny X --session && …`
/// does not go on as if X were denied there. An unconfirmed session exits 2, the code the answer by
/// id and the drain give the same state, and running the load again settles it. Shared by
/// `sbx net allow|deny|mute --session` and `sbx proc allow|deny --session` for the reason
/// [`session_scope_pids`] is: two copies of when a live rule counts as loaded would come to
/// disagree. Taking a rule back ends with the same codes (`cli/take_back.rs`), where a
/// session that `held` what was asked is one that holds the rule no more.
fn session_load_code(held: usize, refused: usize, unconfirmed: usize) -> ExitCode {
    if unconfirmed > 0 {
        ExitCode::from(2)
    } else if refused > 0 || held == 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// An event's wall-clock time of day as local `hh:mm:ss` — a stable, correlatable stamp for a log
/// (the JSON keeps the absolute `at_epoch_ms`). Local time comes from the process timezone via the C
/// library (`localtime_r`, the reentrant/thread-safe form); a conversion failure (an implausible
/// stamp) renders `--:--:--` rather than panicking.
fn format_log_time(at_epoch_ms: u128) -> String {
    // `libc::time_t` is the exact argument type `localtime_r` expects. On musl it carries a
    // deprecation notice — a heads-up that musl 1.2 widened `time_t` to 64-bit and a future `libc`
    // will drop this alias — but it stays the correct FFI type, and on sbx's x86_64 target it is
    // already 64-bit, so the widening is a no-op here. Silence the notice on the one line that names
    // it rather than reach for a hardcoded integer type that would be wrong on a 32-bit target.
    //
    // Converted with a check rather than `as`: a stamp past what `time_t` holds would otherwise wrap
    // to an arbitrary second, and render as a plausible time that is not the event's.
    #[allow(deprecated)]
    let Ok(secs) = libc::time_t::try_from(at_epoch_ms / 1000) else {
        return "--:--:--".to_string();
    };
    // SAFETY: `localtime_r` writes the broken-down local time into our stack `tm` and reads only the
    // `time_t` we pass; it is the thread-safe variant, so no shared state is mutated.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `secs` is a live `time_t` the call only reads, and `tm` is the live local it fills;
    // `localtime_r` retains neither past the call, and `tm` is read only on the branch where the
    // call returned non-null.
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return "--:--:--".to_string();
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// Why a `--local` save was refused, in the words of the case that refused it.
///
/// The two cases read nothing alike and must not be given one sentence. An existing config that is
/// untrusted (or changed since it was) is a file to review and re-trust. A project with **no**
/// config and a mise file beside it is a bootstrap sbx declines to complete: writing the config
/// would bless the mise file with it, and that file is not sbx's to approve on the user's behalf
/// (see [`local_save_permitted`]). Telling that user their missing file "is not trusted" would name
/// the wrong file and offer a command they cannot run.
///
/// Both give way to the two cases `sbx trust` refuses as well, where naming it would name a command
/// that cannot run: a config whose path can hold no trust ([`trust::records_trust_for`]), whose
/// refusal names what edits the file without re-trusting it instead, and one that cannot be read,
/// or beside a file that cannot be ([`trust::Judged::untrustable`]), whose refusal names the file
/// to repair.
fn local_save_refusal(path: &Path, judged: &trust::Judged) -> String {
    use config::manage::THEN_RETRY;
    if !trust::records_trust_for(path) {
        return format!(
            "{} can hold no trust, its path not being valid UTF-8, and a `--local` write \
             re-trusts the file it changes — use `sbx config add` or `sbx config rm`, without \
             `--trust`, or edit it by hand",
            diag::visible_path(path)
        );
    }
    if let Some(why) = &judged.untrustable {
        return format!("cannot trust {why}{THEN_RETRY}");
    }
    if !judged.read.exists() {
        let names = trust::mise_files_listed(path, judged.read.bytes());
        return format!(
            "this project has no {config} yet, and trusting the one a `--local` save would write \
             also trusts {names} — content sbx did not write and you have not \
             reviewed. Create the config (`touch {word}` is enough), review {names}, run \
             `sbx trust {word}`{THEN_RETRY}",
            config = config::PROJECT_CONFIG,
            word = config::manage::path_word(path),
        );
    }
    format!(
        "{} is not trusted — review it and run `sbx trust {}`{THEN_RETRY}",
        diag::visible_path(path),
        config::manage::path_word(path)
    )
}

/// The write-side trust gate for a save that blesses what it writes: an existing-but-untrusted (or
/// changed) config must not be silently blessed, the user reviews and re-trusts it first. An absent
/// config (bootstrap) or an already-trusted one is fine, so sbx's edit is the sole delta from the
/// trusted bytes. Pure on its three inputs, so the refuse/allow matrix is unit-testable without a
/// filesystem.
///
/// **The invariant it states, for every verb that writes and blesses in one step: sbx blesses the
/// delta it authored, never content the user has not approved.** `sbx net allow --local` and
/// `sbx proc allow --local` re-trust unconditionally after writing, so they must be admitted here
/// first; `sbx config set|add|rm|unset --trust` blesses only when asked, so it is admitted only when
/// the flag is passed (see `cli::config::edit::admit_config_write`). The one deliberate exception is
/// `sbx config edit --trust`, which shows the user what the file grants once the editor closes and
/// blesses those bytes only once that is confirmed: what you have approved may be blessed.
///
/// `has_mise` is what keeps the bootstrap arm inside that invariant. A project's trust marker
/// covers the `.sbx.toml` **and every mise file beside it** ([`trust::content_hash`]), because the
/// launcher reads those too — and a mise file is inert only until a `.sbx.toml` anchors it
/// (`config::load::mise_status`). So a save into a project that has a mise file and no config yet
/// would write one line of its own and bless a second file entirely, turning content sbx did not
/// author and the user never approved into trusted, honored configuration in one command. The
/// project tree is bound read-write into the cage, which is where such a file can come from, and
/// bootstrapping stays admitted where there is nothing else to bless.
pub(crate) fn local_save_permitted(exists: bool, state: trust::TrustState, has_mise: bool) -> bool {
    match (exists, has_mise) {
        (true, _) => state == trust::TrustState::Trusted,
        (false, false) => true,
        (false, true) => false,
    }
}

/// Refuse a `--local` write to the project config at `path` when sbx records no trust for that path
/// (one that is not valid UTF-8, see [`trust::records_trust_for`]): the write would land, the
/// re-trust that must follow it would fail, and what it added would never take effect. Checked
/// before the trust gate, which sends nobody to `sbx trust` on such a path either
/// ([`local_save_refusal`]). Operational, code `1`, as an unresolvable trust store is, and it
/// names the scope that works.
fn refuse_an_untrustable_local_config(path: &Path) -> Result<(), (u8, String)> {
    if trust::records_trust_for(path) {
        return Ok(());
    }
    Err((
        1,
        format!(
            "{}: {}, so what a `--local` write adds there would never take effect — use \
             --global instead",
            diag::visible_path(path),
            trust::NO_TRUST_FOR_PATH
        ),
    ))
}

/// Refuse a rule write to a config file that is a link ([`config::manage::ManageError::Link`]),
/// code `2` as a write refused for its file is: the write would replace the link, and the file a
/// launch reads through it would stay as it was.
fn refuse_a_linked_config(path: &Path) -> Result<(), (u8, String)> {
    match config::manage::link_at(path) {
        Some(target) => Err((
            2,
            config::manage::ManageError::Link(path.to_path_buf(), target).to_string(),
        )),
        None => Ok(()),
    }
}

/// [`refuse_a_linked_config`] for the file a rule write to `scope` (and `app`) from `base` lands in
/// ([`egress_write_target`]), whatever the scope, for a writer that does something irreversible
/// first: a learning run, or a bulk drain, would otherwise end on a write refused after it. A scope
/// that names no file, an app no profile can be named after included, is refused the same way, with
/// the reason the write would give.
pub(crate) fn precheck_rule_file(
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<(), (u8, String)> {
    let (path, _, _) = egress_write_target(scope, app, base)?;
    refuse_a_linked_config(&path)
}

/// Pre-flight the trust gate for a `--local` save at `cwd`, *before* any irreversible action (a
/// bulk drain unblocks agents and cannot be undone, and what a learning run taught is gone with the
/// run). Mirrors [`persist_egress_rule`]'s gate exactly — same `scope_path`, same trust-store, same
/// refusal of a path no trust can be recorded for, same "existing config must be trusted" rule — so
/// a save that would later refuse refuses here instead, with nothing answered and no app launched.
/// Absent or already-trusted is fine (sbx's append is then the sole delta).
fn precheck_local_save(cwd: &Path) -> Result<(), (u8, String)> {
    use config::manage::{self, Scope};
    let store = trust::default_store_dir().ok_or((
        1,
        "cannot determine the trust store (set XDG_STATE_HOME or HOME) — needed to trust the project \
         config a `--local` save writes; use --global instead"
            .to_string(),
    ))?;
    let path = manage::scope_path(&Scope::Local, cwd).map_err(|e| (1, e.to_string()))?;
    refuse_an_untrustable_local_config(&path)?;
    // Read once and handed to both. The gate decides on whether the file is there and the refusal
    // names why, so two reads straddling a file being created or removed would print a reason for a
    // state other than the one that was judged — "there is no config yet" against a path that now
    // has one, or the reverse.
    let judged = trust::admission(&store, &path);
    if !local_save_permitted(
        judged.read.exists(),
        judged.state,
        !trust::mise_files_for(&path, judged.read.bytes()).is_empty(),
    ) {
        return Err((
            2,
            format!(
                "{} (a `--local` save will not silently bless what you have not approved)",
                local_save_refusal(&path, &judged)
            ),
        ));
    }
    Ok(())
}

/// Whether `dir` is the directory sbx was started in, the one a command a message recommends is
/// typed in and a `--local` scope resolves against.
fn is_current_dir(dir: &Path) -> bool {
    std::env::current_dir().is_ok_and(|cwd| {
        cwd == dir || matches!((cwd.canonicalize(), dir.canonicalize()), (Ok(a), Ok(b)) if a == b)
    })
}

/// Resolve where an egress-rule write lands and how to name it, shared by the single-rule
/// [`persist_egress_rule`] and the bulk `net_pending_drain_and_save` so the two can never disagree
/// about the file or the target its summary reports. Returns the file to edit, the in-file app key
/// (`None` writes a top-level `[network]` — a profile's shape, or a baseline config; `Some(name)`
/// writes `[app.<name>.network]` — a project overlay), and the human target description (which
/// already carries the app, so no caller adds a separate " under app" suffix).
///
/// The one divergence from a plain scope→path map is an **app-scoped global** write: a global app
/// lives as a profile file (`apps/<name>.toml`), never an inline `[app.<name>]` in the global config
/// (which is forbidden), so it targets the profile with a top-level key.
///
/// The description is only ever printed, so the app and the paths in it are written out
/// ([`diag::visible`], [`diag::visible_path`]) where it is built rather than at each report.
fn egress_write_target<'a>(
    scope: &config::manage::Scope,
    app: Option<&'a str>,
    base: &Path,
) -> Result<(PathBuf, Option<&'a str>, String), (u8, String)> {
    use config::manage::{self, Scope};
    let (path, app_key) = match (scope, app) {
        (Scope::Global, Some(name)) => (
            manage::scope_app_path(scope, base, name).map_err(|e| (1, e.to_string()))?,
            None,
        ),
        (Scope::Local, Some(name)) => (
            manage::scope_path(scope, base).map_err(|e| (1, e.to_string()))?,
            Some(name),
        ),
        _ => (
            manage::scope_path(scope, base).map_err(|e| (1, e.to_string()))?,
            app,
        ),
    };
    // Written out: the config home and a `-c` file are the environment's and the caller's to spell.
    let target = match (scope, app.map(diag::visible)) {
        (Scope::Global, None) => "the global config".to_string(),
        (Scope::Global, Some(a)) => {
            format!("the app profile `{a}` ({})", diag::visible_path(&path))
        }
        (Scope::Local, app) if !is_current_dir(base) => {
            let file = diag::visible_path(&path);
            match app {
                None => format!("the project config ({file})"),
                Some(a) => format!("the project config ({file}, app `{a}`)"),
            }
        }
        (Scope::Local, None) => "the project config".to_string(),
        (Scope::Local, Some(a)) => format!("the project config (app `{a}`)"),
        (Scope::File(p), None) => diag::visible_path(p),
        (Scope::File(p), Some(a)) => format!("{} (app `{a}`)", diag::visible_path(p)),
    };
    Ok((path, app_key, target))
}

/// An admitted control-plane rule write: where it lands, how to name it, and whether it owes a
/// re-trust. Produced by [`open_rule_write`], which has already refused everything a write can be
/// refused for *before* the file is touched.
struct RuleWrite<'a> {
    /// The config file to edit.
    path: PathBuf,
    /// The in-file app key — `None` writes the top-level table, `Some(name)` an `[app.<name>]`
    /// overlay. See [`egress_write_target`].
    app_key: Option<&'a str>,
    /// How to name the destination to the user; already carries the app, if any.
    target: String,
    /// The flags a command a refusal of the write recommends needs to reach the same file.
    reach: config::manage::Reach,
    /// The trust store and the covered files (mise, sops) the gate read, and by its presence the
    /// gate itself: `Some` for a `--local` project write (which must be re-trusted after the edit),
    /// `None` for a global config or an app profile, both trusted by location.
    ///
    /// The covered files travel with the store because the re-trust must attest to the ones the
    /// gate judged: [`trust::trust_written`] refuses a marker over any other, so an in-cage payload
    /// rewriting one between the gate and the re-trust cannot have it blessed.
    ///
    /// The re-trust stays with each caller rather than riding along here: the two add paths always
    /// owe one, the removal path owes one only when it actually changed the file (re-trusting a
    /// path that no removal created would fail and turn a no-op into an error), and all three word
    /// a failure differently.
    ///
    /// The admission rides along too, so the write is held to the file the gate read until the
    /// re-trust is done ([`config::manage::admit_write`]).
    store: Option<(PathBuf, trust::TrustInputs, config::manage::Admission)>,
}

/// Refuse to re-trust a rule write whose read was not held to what its gate read
/// ([`config::manage::admit_write`]). A write the cage raced is refused before it lands, so this
/// answers only a write no admission held, which is blessed by nobody.
fn ensure_admitted(path: &Path) -> Result<(), (u8, String)> {
    if config::manage::admission_verified(path) {
        return Ok(());
    }
    Err((
        1,
        format!(
            "wrote {} but did not re-trust it: the write was not held to what sbx checked before \
             it — review it, then run `sbx trust {}`",
            diag::visible_path(path),
            config::manage::path_word(path)
        ),
    ))
}

/// Admit a rule write to the scoped config file, refusing everything that must be refused before
/// anything is written — the shared preamble behind `sbx net allow|deny|mute`, `sbx net unmute` and
/// `sbx proc allow|deny`. `command` and `verb` name the invocation in a refusal (`sbx net allow`),
/// and `no_store` is the sentence for an unresolvable trust store, which the three paths phrase
/// differently and visibly. `needs_trust` says whether what the write adds takes effect only once
/// the project config is trusted: an egress or proc rule does; an `[fs]` mask, honoured from an
/// untrusted project too, and a removal, which adds nothing, do not.
///
/// Six refusals, in the order a write meets them:
/// - a `Scope::File` — the vocabulary is local/global/app, and a `-c` write would be silently
///   dropped at launch (neither trusted by location nor on the gated project path), code `2`;
/// - an invalid or reserved app name — it keys a table `resolve_apps` drops at load, so the rule
///   would be silently inert, and on a `--global` app scope it also reaches the filesystem, since a
///   profile path joins the name verbatim; code `2`. The three CLI surfaces reject a bad `--app` as
///   they parse it, so this is the net under the one that does not: `sbx net pending --save`, which
///   passes its parsed app straight through;
/// - a config file that is a link, which the write would replace; code `2`
///   ([`refuse_a_linked_config`]);
/// - no resolvable trust store for a gated write — the rule would be written but could not be
///   trusted, so it would not take effect; operational, code `1`;
/// - a project config whose path sbx records no trust for, one that is not valid UTF-8, when
///   `needs_trust` — the same outcome for the same reason, code `1`
///   ([`refuse_an_untrustable_local_config`]);
/// - an existing-but-untrusted project config — an appended rule must not silently bless it, so the
///   user reviews and trusts it first, code `2`. Absent or already-trusted is fine: sbx's edit is
///   then the sole delta from the trusted bytes.
///
/// `base` is the directory a `--local` scope resolves against: the cwd for `sbx net allow|deny`, or
/// the *answered session's* project for `sbx net pending --save`, so the rule lands in the project
/// the agent runs in rather than wherever the user happens to stand. Global ignores it.
fn open_rule_write<'a>(
    command: &str,
    verb: &str,
    no_store: &str,
    needs_trust: bool,
    scope: &config::manage::Scope,
    app: Option<&'a str>,
    base: &Path,
) -> Result<RuleWrite<'a>, (u8, String)> {
    use config::manage::Scope;
    if matches!(scope, Scope::File(_)) {
        return Err((
            2,
            format!(
                "`sbx {command} {verb}` does not take `-c <file>` — use --local, --global, or --app"
            ),
        ));
    }
    if let Some(name) = app
        && !config::is_valid_app_name(name)
    {
        return Err((
            2,
            format!("`{}` is not a valid app name", diag::visible(name)),
        ));
    }
    // The file, the in-file table shape, and the human target are resolved together — and shared
    // with the drain path — so the write and the message it prints can never disagree about where
    // the rule landed.
    let (path, app_key, target) = egress_write_target(scope, app, base)?;
    refuse_a_linked_config(&path)?;

    // A write to the project `.sbx.toml` is trust-gated; the global config and the app profiles
    // under `apps/` are trusted by location.
    let store = if matches!(scope, Scope::Local) {
        let store = trust::default_store_dir().ok_or((1, no_store.to_string()))?;
        if needs_trust {
            refuse_an_untrustable_local_config(&path)?;
        }
        // One read for the gate, the refusal and the write's admission: whether the file exists is
        // answered by the read the verdict was computed over, and the write is held to it. The mise
        // files the verdict was computed over are kept for the re-trust: the two must attest to the
        // same bytes, or the window between them is one an in-cage write can use. The write is held
        // to them before it lands, so one that changed since leaves the config as it was. The mise
        // files beside the config stay a read of their own: for an absent config the attested inputs
        // are empty, so one that appears in between refuses the write.
        let judged = trust::admission(&store, &path);
        if !local_save_permitted(
            judged.read.exists(),
            judged.state,
            !trust::mise_files_for(&path, judged.read.bytes()).is_empty(),
        ) {
            return Err((2, local_save_refusal(&path, &judged)));
        }
        let admission =
            config::manage::admit_write(&path, judged.read).blessing(&path, &judged.inputs);
        Some((store, judged.inputs, admission))
    } else {
        None
    };

    // The commands a refusal recommends are typed where the user stands, so a project elsewhere is
    // reached by its file, as a `-c` is.
    let reached = match scope {
        Scope::Local if !is_current_dir(base) => &Scope::File(path.clone()),
        _ => scope,
    };
    Ok(RuleWrite {
        reach: config::manage::Reach::of(reached, app, &path),
        path,
        app_key,
        target,
        store,
    })
}

/// Why `--session` refuses the config-scope flags: it acts on the live overlay of a running session
/// and writes no file, so a `--local`/`--global`/`-c` the user expected to matter would be silently
/// ignored. Shared by the `sbx net` and `sbx proc` verbs that give a session a rule or take one back,
/// whose `--session` semantics are identical by design — as is this refusal, so it is written once.
const SESSION_IGNORES_FILE_SCOPE: &str = "sbx: --session acts on live rules and writes no file, so --local/--global/-c do not apply — \
     use -a <app> or --all to scope the session(s)";

/// Why `--all` without `--session` is refused: it reaches every *running* session, and a config write
/// targets exactly one file. The egress and proc paths refuse it identically.
const ALL_NEEDS_SESSION: &str = "sbx: --all only applies with --session (it reaches every running session); a config \
     write targets one file — drop --all";

/// Why `--for` without `--session` is refused: a time is how long a running session holds a rule,
/// and a rule in a config file stays until it is taken out.
const FOR_NEEDS_SESSION: &str = "sbx: --for only applies with --session (it is how long a running session holds the rule); a \
     rule in a config file stays until it is removed";

/// How a report says a rule is held for a time, to follow what it says was loaded or answered, or
/// nothing for one held until the session ends.
fn held_for(held: Held) -> String {
    held.secs()
        .map(|secs| format!(" for {}", format_age(secs)))
        .unwrap_or_default()
}

/// How an answer says its session goes on deciding as it did, to follow what it names.
fn remembered(held: Held) -> String {
    match held {
        Held::Session => " for this session".to_string(),
        Held::For(_) => held_for(held),
    }
}

/// What a report says of the sessions that hold a rule until they end, when it was given for a time.
fn already_held(verb: &str, sessions: &[u32]) -> String {
    let sessions: Vec<_> = sessions.iter().map(u32::to_string).collect();
    format!(
        "session(s) {} already hold this {verb} rule until they end, so --for changed nothing there",
        sessions.join(", ")
    )
}

/// Report a rule write's outcome: the success line on stdout through the prose renderer (so its
/// spans land only on a terminal), or the refusal on stderr with the exit code the writer chose.
/// Every `sbx net`/`sbx proc` add and remove path ends here, which is what keeps one persist result
/// from reaching the process differently than another.
fn report_rule_write(result: Result<String, impl Into<RuleWriteFailure>>) -> ExitCode {
    match result {
        Ok(message) => {
            outln!(
                "{}",
                style::prose(
                    &message,
                    &style::Palette::for_stream(std::io::stdout().is_terminal())
                )
            );
            ExitCode::SUCCESS
        }
        Err(failed) => {
            let failed = failed.into();
            diag::error(&format!("sbx: {}", failed.message));
            ExitCode::from(failed.code)
        }
    }
}

/// What an unresolvable trust store means on an *add* path, where the rule would be written but
/// could not be trusted, so it would not take effect. The removal path states the fact alone; the
/// difference is user-visible and deliberate.
const NO_TRUST_STORE_ON_ADD: &str = "cannot determine the trust store (set XDG_STATE_HOME or HOME); the rule would be written but \
     could not be trusted, so it would not take effect — use --global, or set the trust store";

/// The layers a rule written to `scope` lands among: a global one is read by every project, so what
/// one of them says is left out.
fn layers_of(scope: &config::manage::Scope) -> config::Source {
    use config::manage::Scope;
    match scope {
        Scope::Global => config::Source::Global,
        Scope::Local | Scope::File(_) => config::Source::All,
    }
}

/// What the layer a rule is about to be written into inherits from below.
///
/// Only an app can inherit one: its profile (or the baseline under it) may declare a filtering
/// posture that the file being written says nothing about. Answering `Nothing` where a posture is
/// in fact inherited is the defect this exists to close — the writer then invents a `mode`, the
/// overlay stops amending and starts replacing, and the rules the user meant to add to are gone.
///
/// The layers read are the ones below the file `scope` names ([`layers_of`]). An app's profile has
/// the global config alone below it, so a `--global` write is answered without the project at
/// `base`: what that project gives the app stands over the profile, in that project only, and the
/// rule would otherwise be written for every project on the posture of one.
///
/// Resolving the config costs a load per rule write. That is the price of the writer knowing what
/// the launch will know; the alternative is guessing from one file, which is what it did before.
fn inherited_posture(
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> config::manage::Inherited {
    use config::manage::Inherited;
    let Some(name) = app else {
        return Inherited::Nothing;
    };
    let resolved = config::load_scoped(base, layers_of(scope));
    let Some(entry) = resolved.apps.get(name) else {
        return Inherited::Nothing;
    };
    // The app's own posture when a layer set one, else the baseline it runs under. A filtering
    // posture is the one that reads rules at all: `none`/`shared` carry none. `none` is told apart
    // for an app: a table of the project that names no `mode` resolves to the `none` below it,
    // where it filters over `shared`.
    match (&entry.network, &resolved.network) {
        (None, config::NetworkPolicy::Allowlist(baseline))
            if baseline.default_action() == allowlist::DefaultAction::Allow =>
        {
            Inherited::Denylist
        }
        (Some(config::NetworkPolicy::Allowlist(_)), _)
        | (None, config::NetworkPolicy::Allowlist(_)) => Inherited::FilteringPosture,
        (Some(config::NetworkPolicy::Isolated), _) => Inherited::NoNetwork,
        _ => Inherited::Nothing,
    }
}

/// Admit one egress rule text into `slot`'s list, or say why it is refused — the single definition
/// every path that writes a rule into a config goes through.
///
/// A rule reaching a config file has three shapes. A `@<name>` group reference is an alias for an
/// egress group, expanded at load time and not itself classifiable, so it is validated
/// as a group name; an undefined reference is not a write-time error (the group may be defined
/// later) and warns loudly on the next load. Anything else is classified exactly as the config
/// resolver classifies it — a `*` catch-all, a scheme, an uncompilable regex is refused. And a rule
/// that fits neither is refused rather than written and silently dropped at the next load.
///
/// **This belongs to the writer, not to any one of its callers.** `sbx net allow|deny|mute` checked
/// it at its own call site, and `sbx net pending allow|deny --save` — whose rule is composed from a
/// destination the cage named, not from anything a user typed — did not: it wrote `allow = ["*"]`
/// into a project config, re-trusted the file, and reported success for a rule the loader then threw
/// away. The refusal a user gets for typing the same string is the refusal every path gets.
///
/// The refusal is composed here, once, so its two halves cannot disagree about how the rule is
/// rendered. `{rule:?}` escapes a control byte as `\u{1b}`; the classifier's own message quotes the
/// entry too, and it is filtered ([`sandbox::sanitize`]) because that text may be a destination the
/// cage named rather than anything a user typed. The caller prints what comes back through
/// [`diag::error`] and adds nothing to it.
fn admit_egress_rule(rule: &str, slot: allowlist::Slot) -> Result<(), String> {
    config::manage::admit_egress_rule(rule, slot)
}

/// Why [`persist_egress_rule`] or [`persist_proc_rule`] did not do all it was asked, with the exit
/// code that says so.
#[derive(Debug)]
struct RuleWriteFailure {
    code: u8,
    message: String,
    /// The rule is in the file all the same: what failed is the trust the file is read under, and
    /// the message names the command that gives it.
    written: bool,
}

impl From<(u8, String)> for RuleWriteFailure {
    /// A refusal met before the write.
    fn from((code, message): (u8, String)) -> Self {
        RuleWriteFailure {
            code,
            message,
            written: false,
        }
    }
}

impl RuleWriteFailure {
    /// A failure met once the rule was written.
    fn after_write((code, message): (u8, String)) -> Self {
        RuleWriteFailure {
            code,
            message,
            written: true,
        }
    }

    /// What an answer already given says of the rule it was to save: the answer stands, whatever
    /// became of the write. `left` adds to a refusal the command that writes the rule.
    fn after_answer(&self, left: impl FnOnce(&str) -> String) -> String {
        match self.written {
            true => format!("answered, and {}", self.message),
            false => format!(
                "answered, but could not save the rule: {}",
                left(&self.message)
            ),
        }
    }
}

/// `why`, the refusal of a write that left `rules` unwritten, as a verb tells it that cannot be run
/// again: the request it answered is gone from its session, or the run that learned them is over,
/// so the rules are all that is left to write ([`left_to_write`]). A rule the grammar refuses has
/// no command that writes it and is left out.
fn rules_left(
    why: &str,
    list: config::manage::EgressList,
    rules: &[String],
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: Option<&Path>,
) -> String {
    left_to_write(why, scope, app, base, |flags, _| {
        rules
            .iter()
            .filter(|rule| admit_egress_rule(rule, list.slot()).is_ok())
            .map(|rule| {
                let rule = config::view::shell_word(&diag::visible(rule));
                format!("sbx net {} {rule}{flags}", list.key())
            })
            .collect()
    })
}

/// [`rules_left`] for the exec `rules` a learning run could not write
/// ([`persist_learned_proc_rules`]). The posture comes first, since `sbx proc allow` takes a rule
/// only under the one its list is live under, and a `--local` one is trusted in the same command,
/// which the rules after it need. The `deny` rules of the layer below that this posture replaces
/// come next, as the write would have taken them over ([`config::manage::learned_proc_left`]).
fn learned_execs_left(
    why: &str,
    rules: &[String],
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: Option<&Path>,
) -> String {
    if rules.is_empty() {
        return why.to_string();
    }
    left_to_write(why, scope, app, base, |flags, local| {
        use config::manage::{Scope, learned_proc_left};
        let (scope, trusted) = match local {
            true => (Scope::Local, " --trust"),
            false => (Scope::Global, ""),
        };
        let file = base.and_then(|base| Some((base, egress_write_target(&scope, app, base).ok()?)));
        let denied = file.map_or_else(Vec::new, |(base, (path, app_key, _))| {
            learned_proc_left(&path, app_key, &proc_below(&scope, app, base))
        });
        let command = |verb: &str, rule: &String| {
            let rule = config::view::shell_word(&diag::visible(rule));
            format!("sbx proc {verb} {rule}{flags}")
        };
        std::iter::once(format!("sbx config set proc.mode ask{flags}{trusted}"))
            .chain(denied.iter().map(|rule| command("deny", rule)))
            .chain(rules.iter().map(|rule| command("allow", rule)))
            .collect()
    })
}

/// `why`, the refusal of a write, with the commands that do what it left undone: they take the place
/// of the retry the refusal ends on ([`config::manage::THEN_RETRY`]), or follow a refusal that ends
/// on none. `commands` is given the flags that reach the file, and whether that file is a project's.
///
/// `base` is the directory the write resolved against ([`open_rule_write`]), `None` when the
/// project is not known. A rule verb names no project but the one it is run in, so a `--local` rule
/// of another is written from there. Where no trust can be recorded for the project, the refusal
/// names `--global` instead, and so does the command. Where the file is a link, no command is
/// named: a rule verb refuses it as the write did ([`refuse_a_linked_config`]).
fn left_to_write(
    why: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: Option<&Path>,
    commands: impl FnOnce(&str, bool) -> Vec<String>,
) -> String {
    use config::manage::{Reach, Scope, THEN_RETRY, path_word};
    let trustable = trust::default_store_dir().is_some()
        && base.is_none_or(|base| trust::records_trust_for(&base.join(config::PROJECT_CONFIG)));
    let scope = match scope {
        Scope::Local if !trustable => &Scope::Global,
        scope => scope,
    };
    let reach = Reach::of(scope, app, Path::new(""));
    let Some(flags) = reach.rule_flags() else {
        return why.to_string();
    };
    // A rule verb refuses a config that is a link, as the write did: the refusal names the editor
    // that opens the file the link leads to, and a command named here would be refused the same
    // way.
    let lands = base.and_then(|base| egress_write_target(scope, app, base).ok());
    if lands.is_some_and(|(path, _, _)| config::manage::link_at(&path).is_some()) {
        return why.to_string();
    }
    let (there, where_run) = match (scope, base) {
        (Scope::Local, None) => (String::new(), " (run in that project)"),
        (Scope::Local, Some(base)) if !is_current_dir(base) => {
            (format!("cd {} && ", path_word(base)), "")
        }
        _ => (String::new(), ""),
    };
    let commands: Vec<String> = commands(flags, matches!(scope, Scope::Local))
        .iter()
        .map(|command| format!("`{there}{command}`"))
        .collect();
    let left = match commands.len() {
        0 => return why.to_string(),
        1 => "the rule left to write",
        _ => "the rules left to write",
    };
    let commands = commands.join(", ");
    match why.strip_suffix(THEN_RETRY) {
        Some(why) => format!("{why}, then run {commands}{where_run}"),
        None => format!("{why} — {left}: {commands}{where_run}"),
    }
}

/// Persist an egress `rule` to the scoped config file, trust-gating a project write and re-trusting
/// it after — the shared writer behind `sbx net allow|deny <rule>` and the `--save` of
/// `sbx net pending allow|deny`. Returns the success line to print, or why there is none: a refusal
/// (a `-c` file scope, an untrusted project config, a posture conflict) is code `2`; an operational
/// failure (no trust store, an unwritable path, a re-trust failure) is code `1`. The admission
/// itself — and every refusal before the write — is [`open_rule_write`]'s.
fn persist_egress_rule(
    list: config::manage::EgressList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, RuleWriteFailure> {
    let (mut said, failed) = persist_egress_rules(list, &[rule.to_string()], scope, app, base);
    match failed {
        Some(failed) => Err(failed),
        None => Ok(said.pop().map(|saved| saved.line).unwrap_or_default()),
    }
}

/// One egress rule its file holds once [`persist_egress_rules`] has been through it.
struct SavedRule {
    /// The success line of its write.
    line: String,
    /// What the write did, a rule the file held already having changed nothing.
    outcome: config::manage::AddOutcome,
}

/// [`persist_egress_rule`] for each of `rules` in turn, up to the first that fails: what became of
/// each one the file now holds, and why it stopped. What each write introduced is noted here, as
/// `sbx config set` notes it, and so is what the table the rules land in means for the layers around
/// it, once for all of them ([`config::LayersBelow::replaced`]), and each `allow` a `deny` keeps
/// closed ([`config::LayersBelow::closed`]).
fn persist_egress_rules(
    list: config::manage::EgressList,
    rules: &[String],
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> (Vec<SavedRule>, Option<RuleWriteFailure>) {
    let (mut said, mut failed) = (Vec::new(), None);
    let (mut below, mut text) = (None, None);
    for rule in rules {
        match write_egress_rule(list, rule, scope, app, base, &mut below) {
            Ok((saved, written, notes)) => {
                said.push(saved);
                text = Some(written);
                for note in &notes {
                    diag::note(note);
                }
            }
            Err(why) => {
                failed = Some(why);
                break;
            }
        }
    }
    if let Some((below, text)) = below.zip(text) {
        let closed = match list {
            config::manage::EgressList::Allow => {
                let reach = config::manage::Reach::of(scope, app, Path::new(""));
                let global = matches!(scope, config::manage::Scope::Global);
                let flags = reach.rule_flags();
                let flags = flags.filter(|_| global || is_current_dir(base));
                below.closed(&text, &rules[..said.len()], app, flags)
            }
            _ => Vec::new(),
        };
        for note in below.replaced(&text).iter().chain(&closed) {
            diag::note(note);
        }
    }
    (said, failed)
}

/// The write of one rule for [`persist_egress_rules`]: what became of it, what the file then holds
/// and the notes the write earned ([`config::manage::Written::notes`]). `below` is given the file
/// as it stood before the first write, read once that write is admitted.
fn write_egress_rule(
    list: config::manage::EgressList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
    below: &mut Option<config::LayersBelow>,
) -> Result<(SavedRule, String, Vec<String>), RuleWriteFailure> {
    use config::manage::{self, AddOutcome};
    let verb = list.key();
    // Admitted before anything is opened, so a refused rule touches no file, no trust marker and no
    // session — the property `open_rule_write` states for the refusals it owns, extended to the one
    // refusal that is about the rule itself.
    admit_egress_rule(rule, list.slot()).map_err(|e| (2, e))?;

    let RuleWrite {
        path,
        app_key,
        target,
        store,
        reach,
    } = open_rule_write("net", verb, NO_TRUST_STORE_ON_ADD, true, scope, app, base)?;
    let gated = store.is_some();

    below.get_or_insert_with(|| config::LayersBelow::before(&path));
    let written = manage::add_egress_rule(
        &path,
        app_key,
        list,
        rule,
        inherited_posture(scope, app, base),
    )
    .map_err(|e| (2, reach.refusal(e)))?;

    // Re-trust the project config after the write, attesting to the bytes just written rather than
    // to whatever is on disk now. Ordering is fail-safe against a crash — one between the write and
    // the trust leaves a correct-but-untrusted file, which the next launch drops, so the rule does
    // not take effect — and `attest` makes it fail-safe against a concurrent writer too.
    //
    // That second half is not hypothetical: the project tree is bound read-write into the cage, so
    // an in-cage payload racing this command could otherwise have had its own `.sbx.toml` read back
    // and blessed here, and its security fields would apply from the next launch. Hashing what sbx
    // composed means a file changed underneath simply no longer matches its marker — the same
    // fail-safe outcome as the crash, and the one `local_save_permitted`'s gate reads as if it got.
    // Only when something was written: see `AddOutcome::wrote_anything`.
    if let Some((store, mise, _)) = &store
        && written.outcome.wrote_anything()
    {
        ensure_admitted(&path).map_err(RuleWriteFailure::after_write)?;
        crate::cli::trust::attest(store, &path, written.text.as_bytes(), mise).map_err(|e| {
            RuleWriteFailure::after_write((
                1,
                format!(
                    "wrote the rule but could not re-trust {e} — run `sbx trust {}` so it \
                     takes effect",
                    config::manage::path_word(&path)
                ),
            ))
        })?;
    }

    // Shown escaped: a `re:` pattern may carry a character that reorders a line, which the grammar
    // admits and a terminal would act on. The rule is written and compared as given.
    let shown = diag::visible(rule);
    let line = match &written.outcome {
        AddOutcome::AlreadyPresent => {
            format!("{verb} {shown} is already present in {target} — no change")
        }
        AddOutcome::Added { created_mode } => {
            let mut msg = match created_mode {
                Some(mode) => {
                    format!("set network mode `{mode}` and added {verb} {shown} to {target}")
                }
                None => format!("added {verb} {shown} to {target}"),
            };
            if gated {
                msg.push_str(&format!("\nre-trusted {}", config::PROJECT_CONFIG));
            }
            msg
        }
    };
    let saved = SavedRule {
        line,
        outcome: written.outcome,
    };
    Ok((saved, written.text, written.notes))
}

/// The `[proc]` policy in force below the file `scope` names, which a `[proc]` written there
/// replaces: for an app its own, where a layer sets one, else the baseline it runs under; for a
/// project's baseline the global config's. Nothing is below the global baseline. An app is read
/// from the layers [`inherited_posture`] reads.
fn proc_below(
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> proc_policy::ProcPolicy {
    use config::manage::Scope;
    let below = match (scope, app) {
        (Scope::Global, None) => return proc_policy::ProcPolicy::off(),
        (Scope::Global, Some(_)) | (_, None) => config::Source::Global,
        (_, Some(_)) => config::Source::All,
    };
    let mut resolved = config::load_scoped(base, below);
    app.and_then(|name| resolved.apps.remove(name))
        .and_then(|app| app.proc)
        .unwrap_or(resolved.proc)
}

/// The file [`persist_proc_rule`] would write `rule` to, as its success line names it, or the
/// refusal it would meet, with nothing written: for a rule saved with an answer, which cannot be
/// taken back once its save is refused. The write judges the file again, as it then stands.
fn admitted_proc_rule(
    list: config::manage::ProcList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, (u8, String)> {
    let verb = list.key();
    let writing = open_rule_write("proc", verb, NO_TRUST_STORE_ON_ADD, true, scope, app, base)?;
    let below = proc_below(scope, app, base);
    config::manage::check_proc_rule(&writing.path, writing.app_key, list, rule, &below)
        .map_err(|e| (2, writing.reach.refusal(e)))?;
    Ok(writing.target)
}

/// [`rules_left`] for the one exec `rule` an answer could not save.
fn exec_rule_left(
    why: &str,
    list: config::manage::ProcList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> String {
    left_to_write(why, scope, app, Some(base), |flags, _| {
        let rule = config::view::shell_word(&diag::visible(rule));
        vec![format!("sbx proc {} {rule}{flags}", list.key())]
    })
}

/// Persist a process/exec `rule` to the scoped config file's `[proc]` list, trust-gating a project
/// write and re-trusting it after — the proc sibling of [`persist_egress_rule`]. Returns the success
/// line to print, or why there is none: a refusal (a `-c` file scope, an untrusted project config,
/// a non-enforcing/inert posture) is code `2`; an operational failure (no trust store, an
/// unwritable path, a re-trust failure) is code `1`. The admission is shared with the egress path
/// ([`open_rule_write`]); only the list it appends to and the mode it may set differ.
fn persist_proc_rule(
    list: config::manage::ProcList,
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, RuleWriteFailure> {
    use config::manage::{self, AddOutcome};
    let verb = list.key();
    let RuleWrite {
        path,
        app_key,
        target,
        store,
        reach,
    } = open_rule_write("proc", verb, NO_TRUST_STORE_ON_ADD, true, scope, app, base)?;
    let gated = store.is_some();

    let written = manage::add_proc_rule(&path, app_key, list, rule, &proc_below(scope, app, base))
        .map_err(|e| (2, reach.refusal(e)))?;

    // Re-trust after the write; the ordering is fail-safe (a crash between leaves a correct-but-
    // untrusted file the next launch drops — the rule does not take effect, never a security hole).
    // Only when something was written: see `AddOutcome::wrote_anything`.
    if let Some((store, mise, _)) = &store
        && written.outcome.wrote_anything()
    {
        ensure_admitted(&path).map_err(RuleWriteFailure::after_write)?;
        crate::cli::trust::attest(store, &path, written.text.as_bytes(), mise).map_err(|e| {
            RuleWriteFailure::after_write((
                1,
                format!(
                    "wrote the rule but could not re-trust {e} — run `sbx trust {}` so it \
                     takes effect",
                    config::manage::path_word(&path)
                ),
            ))
        })?;
    }

    for note in &written.notes {
        diag::note(note);
    }
    let shown = diag::visible(rule);
    Ok(match written.outcome {
        AddOutcome::AlreadyPresent => {
            format!("{verb} {shown} is already present in {target} — no change")
        }
        AddOutcome::Added { created_mode } => {
            let mut msg = match created_mode {
                Some(mode) => {
                    format!("set proc mode `{mode}` and added {verb} {shown} to {target}")
                }
                None => format!("added {verb} {shown} to {target}"),
            };
            if gated {
                msg.push_str(&format!("\nre-trusted {}", config::PROJECT_CONFIG));
            }
            msg
        }
    })
}

/// Persist one path `entry` to the scoped config file's `[fs]` mask list, trust-gating a project
/// write and re-trusting it after — the filesystem sibling of [`persist_proc_rule`]. Returns the
/// success line to print, or `(exit-code, message)` on the same terms as its siblings.
///
/// It shares [`open_rule_write`] unchanged, and the reason is worth stating because the table it
/// writes is the exception elsewhere: `[fs]` masks are honored from an untrusted source, so a mask
/// written into a file nobody trusts would take effect anyway. What the gate protects is not the
/// mask, it is the **re-trust** — a project marker covers the whole file, so blessing it for one
/// appended line would also bless the `binds` and `network` beside it, which is
/// [`local_save_permitted`]'s invariant and has nothing to do with which table was edited.
///
/// There is no `created_mode` arm, unlike the egress and proc paths: `[fs]` carries no posture, so
/// creating the table cannot change what any other field means.
fn persist_fs_mask(
    list: config::manage::FsList,
    entry: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, (u8, String)> {
    use config::manage::{self, AddOutcome, FsList};
    let verb = match list {
        FsList::Deny => "deny",
        FsList::Readonly => "readonly",
    };
    let RuleWrite {
        path,
        app_key,
        target,
        store,
        reach,
    } = open_rule_write("fs", verb, NO_TRUST_STORE_ON_ADD, false, scope, app, base)?;
    let gated = store.is_some();

    let written =
        manage::add_fs_mask(&path, app_key, list, entry).map_err(|e| (2, reach.refusal(e)))?;

    // Re-trust after the write, on the fail-safe ordering [`persist_proc_rule`] states.
    if let Some((store, mise, _)) = &store
        && written.outcome.wrote_anything()
    {
        ensure_admitted(&path)?;
        crate::cli::trust::attest(store, &path, written.text.as_bytes(), mise).map_err(|e| {
            // A mask applies from an untrusted project, so on a path that can hold no trust it
            // is in force all the same, and `sbx trust` would refuse the path too.
            let message = if trust::records_trust_for(&path) {
                format!(
                    "wrote the mask but could not re-trust {e} — run `sbx trust {}` so the rest of \
                     the file takes effect",
                    config::manage::path_word(&path)
                )
            } else {
                format!(
                    "wrote the mask, which applies without trust, but {} can hold no trust, its \
                     path not being valid UTF-8, so the file's other security fields never take \
                     effect",
                    diag::visible_path(&path)
                )
            };
            (1, message)
        })?;
    }

    let shown = diag::visible(entry);
    Ok(match written.outcome {
        AddOutcome::AlreadyPresent => {
            format!("{verb} {shown} is already present in {target} — no change")
        }
        AddOutcome::Added { .. } => {
            let mut msg = format!("added {verb} {shown} to {target}");
            if gated {
                msg.push_str(&format!("\nre-trusted {}", config::PROJECT_CONFIG));
            }
            msg
        }
    })
}

/// Write the whole set of rules a `--proc-learn` run synthesized, in one act — the learning sibling
/// of [`persist_proc_rule`]. Same scope vocabulary, trust gate and exit codes as the single-rule
/// path; what differs is that one call carries the list, so a gated project write is re-trusted once
/// instead of once per rule.
///
/// The returned line says the posture as well as the rules, because the write sets `[proc] mode` to
/// the one an `allow` list is live under. See [`config::manage::add_learned_proc_rules`].
fn persist_learned_proc_rules(
    rules: &[String],
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
) -> Result<String, RuleWriteFailure> {
    use config::manage;
    let RuleWrite {
        path,
        app_key,
        target,
        store,
        reach,
    } = open_rule_write(
        "proc",
        "learn",
        NO_TRUST_STORE_ON_ADD,
        true,
        scope,
        app,
        base,
    )?;
    let gated = store.is_some();

    let below = proc_below(scope, app, base);
    let written = manage::add_learned_proc_rules(&path, app_key, rules, &below)
        .map_err(|e| (2, reach.refusal(e)))?;

    // One verdict for "the file changed", shared by the re-trust, the summary line and the
    // re-trust notice: setting the posture rewrites the document even when every rule was already
    // listed.
    let wrote_anything = written.outcome.wrote_anything();

    if let Some((store, mise, _)) = &store
        && wrote_anything
    {
        ensure_admitted(&path).map_err(RuleWriteFailure::after_write)?;
        crate::cli::trust::attest(store, &path, written.text.as_bytes(), mise).map_err(|e| {
            RuleWriteFailure::after_write((
                1,
                format!(
                    "wrote the rules but could not re-trust {e} — run `sbx trust {}` so they \
                     take effect",
                    config::manage::path_word(&path)
                ),
            ))
        })?;
    }

    let manage::LearnedProcWrite {
        added,
        already_present,
        previous_mode,
        carried,
    } = written.outcome;
    let mut msg = match (added.len(), already_present) {
        (0, 0) => format!("no exec rules to add to {target}"),
        (0, n) if !wrote_anything => {
            format!("all {n} learned exec rule(s) were already in {target} — no change")
        }
        (0, n) => format!("all {n} learned exec rule(s) were already in {target}"),
        (n, 0) => format!("added {n} exec rule(s) to {target}"),
        (n, already) => {
            format!("added {n} exec rule(s) to {target} ({already} already present)")
        }
    };
    // The posture, whenever this write is what put the cage on it. Said before the re-trust line
    // because it is the part that changes what the next launch does with a program nobody named.
    if previous_mode.as_deref() != Some("ask") {
        let from = previous_posture(previous_mode.as_deref(), below.mode);
        msg.push_str(&format!(
            "\nset proc mode `ask` (was {from}) — an exec no rule names now waits for \
             `sbx proc allow`/`deny` instead of running"
        ));
    }
    if !carried.is_empty() {
        msg.push_str(&format!("\nkept {}", carried_deny(&carried)));
    }
    if gated && wrote_anything {
        msg.push_str(&format!("\nre-trusted {}", config::PROJECT_CONFIG));
    }
    Ok(msg)
}

/// How the summary of a `--proc-learn` write names the `[proc]` mode it replaced: as text by
/// [`diag::visible`], since the mode is read from the target file as written and nothing on this
/// path checks what it says. A file that writes none ran under `below`, the mode of the layer
/// below.
fn previous_posture(previous: Option<&str>, below: proc_policy::ProcMode) -> String {
    match previous {
        Some(m) => format!("`{}`", diag::visible(m)),
        None if below == proc_policy::ProcMode::Off => "no declared posture".to_string(),
        None => format!("`{}`, from the layer below", below.as_str()),
    }
}

/// The `deny` rules a `--proc-learn` write takes over from the posture it replaces, as its summary
/// and its preview name them.
fn carried_deny(rules: &[String]) -> String {
    let rules: Vec<String> = rules
        .iter()
        .map(|rule| format!("`{}`", diag::visible(rule)))
        .collect();
    format!(
        "the `deny` rules of the layer below, whose posture this one replaces: {}",
        rules.join(", ")
    )
}

/// What a `--proc-learn` write does beside adding the rules, for a preview that writes nothing: the
/// posture it sets, and the `deny` rules it takes over from the one it replaces.
fn learned_proc_also(
    path: &Path,
    app_key: Option<&str>,
    below: &proc_policy::ProcPolicy,
) -> String {
    let sets =
        "the write also sets `[proc] mode = \"ask\"`, the posture an allow list is live under";
    let carried = config::manage::learned_proc_carries(path, app_key, below);
    if carried.is_empty() {
        return sets.to_string();
    }
    format!("{sets}, and keeps {}", carried_deny(&carried))
}

/// Remove a rule from the scoped config file, trust-gating a project write and re-trusting it after
/// — the shared writer behind `sbx net unallow|undeny|unmute` and `sbx proc unallow|undeny`. A rule
/// that is not present is a reported no-op: no write, no re-trust, and the entries that say the
/// same another way are named, since a listing shows the full form of one. `family` names the
/// command namespace for the admission, `words` is the removal verb and the rule noun exactly as
/// each family's `removal_words` yields them, and `remove` performs the edit — the one step the two
/// families do differently.
///
/// Same scope vocabulary, trust gate and exit codes as the add path ([`persist_egress_rule`]): a
/// `-c <file>` scope or an untrusted project config is code `2`; a trust-store, write or re-trust
/// failure is code `1`. The missing-store sentence is deliberately shorter than the add path's and
/// stays so: it is user-visible, and a removal has no "written but untrusted, so it takes no effect"
/// consequence to explain — a rule that is removed is gone from the file either way.
///
/// The re-trust hashes the text [`config::manage::RemoveOutcome::Removed`] hands back rather than
/// reading the file again, so the verdict is keyed to the bytes sbx wrote. The no-op arm carries no
/// text and takes no re-trust, which is one statement made once: nothing was written.
///
/// A `deny` taken out may be one that restated a rule of the layer below, which the table it was in
/// replaces: that the rule below does not stand in for it is noted
/// ([`config::LayersBelow::replaced`]).
fn persist_removal<E: std::fmt::Display>(
    family: &str,
    words: (&str, &str),
    rule: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    base: &Path,
    remove: impl FnOnce(&Path, Option<&str>) -> Result<config::manage::RemoveOutcome, E>,
) -> Result<String, (u8, String)> {
    use config::manage::RemoveOutcome;
    let (verb, noun) = words;
    let RuleWrite {
        path,
        app_key,
        target,
        store,
        reach,
    } = open_rule_write(
        family,
        verb,
        "cannot determine the trust store (set XDG_STATE_HOME or HOME)",
        false,
        scope,
        app,
        base,
    )?;
    let gated = store.is_some();

    let below = config::LayersBelow::before(&path);
    let outcome = remove(&path, app_key).map_err(|e| (2, reach.commands_in(&e.to_string())))?;

    let shown = diag::visible(rule);
    match outcome {
        RemoveOutcome::NotPresent { alike } => {
            let mut said = format!("{noun} {shown} was not in {target} — no change");
            if !alike.is_empty() {
                let what = if family == "fs" {
                    "path"
                } else {
                    "destination"
                };
                let held = crate::plugins::quoted_list(&alike);
                said.push_str(&format!(
                    "\nits {noun} list holds {held} for the same {what}: an entry is taken out as it \
                     is written"
                ));
            }
            Ok(said)
        }
        RemoveOutcome::Removed { text, .. } => {
            // Re-trust only after an actual change (the file bytes changed). Fail-safe ordering: a
            // crash between the write and the trust leaves a correct-but-untrusted file the next
            // launch drops — never a security hole.
            //
            // Attested from the text `remove` composed, never from a second read of the path — the
            // add path states the reasoning in full at its own `attest` call.
            if let Some((store, mise, _)) = &store {
                ensure_admitted(&path)?;
                crate::cli::trust::attest(store, &path, text.as_bytes(), mise).map_err(|e| {
                    (
                        1,
                        format!(
                            "removed the rule but could not re-trust {e} — run `sbx trust {}`",
                            config::manage::path_word(&path)
                        ),
                    )
                })?;
            }
            for note in below.replaced(&text) {
                diag::note(&note);
            }
            let mut msg = format!("removed {noun} {shown} from {target}");
            if gated {
                msg.push_str(&format!("\nre-trusted {}", config::PROJECT_CONFIG));
            }
            Ok(msg)
        }
    }
}

/// A short revision for display — the first seven hex characters, like git.
fn short_rev(rev: &str) -> &str {
    // Cut at a character boundary rather than at byte seven. A revision is hex today, so the two
    // are the same cut; the function takes any `&str`, and a byte slice landing inside a multi-byte
    // character is a panic where this is only ever asked for a shorter string.
    match rev.char_indices().nth(7) {
        Some((at, _)) => &rev[..at],
        None => rev,
    }
}

/// Seconds since boot, from `/proc/uptime` (its first field). Used only to show a
/// session's age, so a parse failure degrades to "unknown", never an error.
fn uptime_seconds() -> Option<f64> {
    std::fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// A compact age like `2h05m` or `4m07s`.
fn format_age(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h{m:02}m")
    } else {
        format!("{m}m{s:02}s")
    }
}

/// How long `sbx doctor` waits on `nix --version` before reporting no version: a wrapper that hangs
/// would otherwise hold the whole report.
const NIX_VERSION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Best-effort nix version (the first line of `nix --version`). The version is
/// store-independent, so it runs nix directly.
fn nix_version(nix: &Path) -> Option<String> {
    nix_version_within(nix, NIX_VERSION_DEADLINE).ok().flatten()
}

/// [`nix_version`] against a deadline of the caller's, through the one bounded wait host-side steps
/// share ([`sandbox::resolver::output_within`]): past it the process is killed and the answer is a
/// `TimedOut` error. `Ok(None)` is a nix that ran and failed.
fn nix_version_within(
    nix: &Path,
    deadline: std::time::Duration,
) -> std::io::Result<Option<String>> {
    let out = sandbox::resolver::output_within(
        std::process::Command::new(nix).arg("--version"),
        deadline,
        "`nix --version`",
    )?;
    Ok(out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string()
    }))
}

/// Outcome of probing unprivileged user-namespace support.
#[derive(Debug, PartialEq, Eq)]
enum Userns {
    /// A capability-bearing user namespace can be created — bwrap will work.
    Ok,
    /// `unshare(CLONE_NEWUSER)` itself fails — userns disabled outright.
    Unsupported,
    /// The namespace is created but stripped of capabilities (the restricted
    /// Ubuntu 24.04+ default): `unshare(CLONE_NEWUSER)` succeeds, yet the child
    /// cannot create the further namespaces a cage needs. It looks available but
    /// is not — so it must be reported distinctly from outright absence. Under
    /// Ubuntu's AppArmor restriction this holds for sbx's own process only: a
    /// `bwrap` carrying its own profile keeps its capabilities, which is why a
    /// launch then asks `bwrap` itself ([`crate::sandbox::smoke()`]) before refusing.
    CapStripped,
}

/// Map the probe child's exit status to an outcome. Kept separate from the
/// unsafe fork machinery so this policy is unit-testable: the child exits `1`
/// when the user namespace cannot be created, `2` when it is created but lacks
/// the capabilities to nest a mount namespace, and `0` when both succeed.
fn classify_probe_exit(code: i32) -> Userns {
    match code {
        0 => Userns::Ok,
        2 => Userns::CapStripped,
        _ => Userns::Unsupported,
    }
}

/// Ground-truth probe in a forked child: create a user namespace, then create a
/// mount namespace inside it. The second step needs `CAP_SYS_ADMIN` in the new
/// userns, so it succeeds only when the namespace is capability-bearing — which
/// is exactly what bubblewrap requires. Doing it in a child keeps the parent's
/// namespaces untouched; only a real attempt is decisive (sysctls can lie).
fn probe_userns() -> Userns {
    // SAFETY: the child path touches only async-signal-safe calls (`unshare`,
    // `_exit`) before exiting; the parent only reaps it and classifies.
    unsafe {
        match libc::fork() {
            0 => {
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    libc::_exit(1);
                }
                if libc::unshare(libc::CLONE_NEWNS) != 0 {
                    libc::_exit(2);
                }
                libc::_exit(0);
            }
            -1 => Userns::Unsupported,
            pid => {
                let mut status: libc::c_int = 0;
                // A signal caught while the child is being reaped interrupts the wait without
                // ending it. Asked again rather than read as an unsupported namespace, which
                // would also leave the child unreaped.
                let reaped = loop {
                    let reaped = libc::waitpid(pid, &mut status, 0);
                    if reaped == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                    {
                        continue;
                    }
                    break reaped;
                };
                if reaped == -1 || !libc::WIFEXITED(status) {
                    return Userns::Unsupported;
                }
                classify_probe_exit(libc::WEXITSTATUS(status))
            }
        }
    }
}

fn read_sysctl(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flag `split_scope` does not know, and an app name a registry that cannot be read leaves
    /// unanswered, are named as typed: a line break in either is written out rather than starting a
    /// line that reads as sbx's.
    #[test]
    fn a_typed_token_a_refusal_names_is_written_out() {
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        std::fs::write(tmp.path().join("sessions"), b"").unwrap();
        let said = [
            (
                "unknown flag",
                split_scope(&[OsString::from(format!("--x\n{forged}"))])
                    .err()
                    .unwrap_or_default(),
            ),
            // A path no write was admitted at, which is what the refusal is for.
            (
                "did not re-trust it",
                ensure_admitted(&tmp.path().join(format!("a\n{forged}")))
                    .err()
                    .map(|(_, why)| why)
                    .unwrap_or_default(),
            ),
            (
                "is not known",
                session_pids_for_app(tmp.path(), &format!("a\n{forged}"))
                    .err()
                    .unwrap_or_default(),
            ),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }
    use crate::testutil::TmpDir;

    /// The completion and the parser must answer one question the same way: does this flag
    /// consume the word after it?
    ///
    /// They answer it from different places. The parser decides in [`take_override_flag`], which
    /// gives the optional-value flags a dedicated path so a bare `--gpu` never swallows the
    /// argument behind it; the completion decides in `cli::completion::flag_takes_value`, by
    /// reading the grammar out of the option row on the help page. Nothing but agreement links the
    /// two, and a lapse would cost in silence: the completion would offer `true`/`false` as the
    /// next word, which the parser then reads as the command, and would swallow a real operand
    /// typed there, shifting every slot after it.
    ///
    /// The parser's half is obtained by **running it**, not by repeating its list here. A test
    /// that wrote out which flags take a value would agree with itself, and the disagreement it
    /// exists to catch is between two implementations. The population comes from the pages, so a
    /// flag documented later is covered without this test being touched; a flag the parser does
    /// not claim is skipped, because for those the parser's answer is not this function's.
    #[test]
    fn the_completion_and_the_parser_agree_on_which_override_flag_eats_the_next_word() {
        const SENTINEL: &str = "an-operand-no-flag-may-eat";
        let mut checked = 0usize;
        // Every page the table has, not a list written here: a list would go on naming a page
        // merged into another, which contributes nothing. A page is in the population when the
        // parser claims one of its flags, which the skip below decides, so a launch page added
        // later is covered without this test being touched.
        for path in help::all_paths() {
            let path: Vec<&str> = path.to_vec();
            let path = path.as_slice();
            for (row, _) in help::options_of(path) {
                for token in row.split([' ', ',', '\t']) {
                    // The flag name alone: an option row writes its grammar with the value
                    // attached (`--gpu[=true|false]`, `--app <name>`), and both readers below are
                    // asked about the name.
                    let Some(flag) = token.strip_prefix("--") else {
                        continue;
                    };
                    let flag = format!("--{}", flag.split(['[', '=']).next().unwrap_or(""));
                    if flag.len() <= 2 {
                        continue;
                    }

                    // The parser's own answer, measured: hand it the flag followed by a word
                    // nothing may consume, and see whether the word survives.
                    let mut head = vec![OsString::from(&flag), OsString::from(SENTINEL)];
                    let mut cli = config::CliOverrides::default();
                    let Some(verb) = path.first() else {
                        continue;
                    };
                    if take_override_flag(&mut head, &mut cli, verb).is_none() {
                        continue; // not an override flag; its grammar is decided elsewhere
                    }
                    let parser_eats_it = !head.iter().any(|w| w == SENTINEL);

                    assert_eq!(
                        cli::completion::flag_takes_value(&flag, path),
                        parser_eats_it,
                        "{flag} on `sbx {}`: the completion and the parser disagree about whether \
                         the next word belongs to it",
                        path.join(" ")
                    );
                    checked += 1;
                }
            }
        }
        // A population read from the pages can silently shrink — a row format that changes, a
        // page that moves — and an assertion nothing reaches is not a guard. The launch pages
        // carry some thirty flag/page pairs between them; the floor sits below one page's worth,
        // so losing a whole page's rows is what trips it rather than a single flag being renamed.
        assert!(
            checked >= 24,
            "only {checked} override flags were reached; the option rows are no longer being read"
        );
    }

    #[test]
    fn read_sysctl_trims_value_and_handles_absence() {
        let dir = TmpDir::new();
        let f = dir.join("val");
        std::fs::write(&f, b"1\n").unwrap();
        // `read_sysctl` takes the `/proc/sys` paths sbx spells as text, so the fixture's must be too.
        let text = |p: &std::path::Path| {
            p.to_str()
                .expect("read_sysctl reads a /proc/sys path, which sbx names as text")
                .to_string()
        };
        assert_eq!(read_sysctl(&text(&f)).as_deref(), Some("1"));
        assert_eq!(read_sysctl(&text(&dir.join("nope"))), None);
    }

    /// A path on Linux is bytes, which is why the entry point reads `args_os`. So a `--bind` on a
    /// directory whose name is not UTF-8 is a legitimate invocation, and both spellings of it have
    /// to be refused by their real reason.
    ///
    /// The inline arm is the one this pins. Read with `to_str()` as a whole token, `--bind=<bytes>`
    /// would fail and fall through to the next-argument path, consuming an unrelated argument as
    /// the value — an observable wrong outcome, and what the middle block asserts. The
    /// separate-argument arm is refused too, with a message that goes to stderr and is not
    /// reachable from here. It is kept because the two spellings must not drift apart.
    #[test]
    fn a_flag_value_that_is_not_text_is_refused_as_such_in_both_spellings() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'/', 0x80, b'x']);

        // `--bind <value>`: the value is present, so it must not be reported as absent.
        let mut head = vec![OsString::from("--bind"), bad.clone()];
        let mut sink = Vec::new();
        assert!(take_flag_value(&mut head, &mut sink, "run", "--bind").is_err());
        assert!(sink.is_empty(), "nothing is accepted from a refused value");
        assert_eq!(head.len(), 1, "the refused value is left for the report");

        // `--bind=<value>`: the whole token is not text, so the inline branch must still claim it
        // rather than let the next argument stand in for the value.
        let mut inline = OsString::from("--bind=");
        inline.push(&bad);
        let mut head = vec![inline, OsString::from("--unrelated")];
        let mut sink = Vec::new();
        assert!(take_flag_value(&mut head, &mut sink, "run", "--bind").is_err());
        assert!(sink.is_empty());
        assert_eq!(
            head,
            vec![OsString::from("--unrelated")],
            "the following argument must not be consumed as the value"
        );

        // The ordinary text value still goes through, so the guard is not refusing everything.
        let mut head = vec![OsString::from("--bind"), OsString::from("/tmp/x")];
        let mut sink = Vec::new();
        assert!(take_flag_value(&mut head, &mut sink, "run", "--bind").is_ok());
        assert_eq!(sink, vec!["/tmp/x".to_string()]);
    }

    /// The entry point decides whether a token is an override flag at all, and it decides on the
    /// token's bytes. On a UTF-8 view of the *whole* token, a flag whose value is bytes --
    /// `--bind=<path>` on a directory that is not text, `--net=<bytes>` out of a mistyped shell --
    /// would answer `None`, which tells the caller "this is not an override flag": the override
    /// would be dropped without a word and the launch would continue under the base posture. That
    /// is the one outcome [`build_override`] promises never to produce.
    ///
    /// [`take_flag_value`] cuts the inline value out of the bytes for this same reason. Cutting the
    /// name out of the bytes here is what makes the refusal it holds reachable through the inline
    /// spelling, and this pins both halves of that: the token is claimed (`Some`, not `None`), and
    /// claimed as a refusal.
    #[test]
    fn an_override_flag_whose_value_is_not_text_is_refused_rather_than_dropped() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'/', 0x80, b'x']);

        // A value-taking flag: `--bind=<bytes>` must reach the refusal rather than fall through.
        let mut inline = OsString::from("--bind=");
        inline.push(&bad);
        let mut head = vec![inline, OsString::from("--unrelated")];
        let mut cli = config::CliOverrides::default();
        assert!(
            matches!(take_override_flag(&mut head, &mut cli, "run"), Some(Err(_))),
            "`--bind=<bytes>` must be claimed and refused, not handed back as an unknown token"
        );
        assert!(
            cli.binds.is_empty(),
            "nothing is accepted from a refused value"
        );

        // An optional-value flag: `--gpu=<bytes>` must not normalize to `true`. Reaching
        // `take_flag_bool` at all is what the fix above changes, so the boolean path has to answer
        // like the value path -- otherwise the fix moves the silent drop into a silent `true`.
        let mut inline = OsString::from("--gpu=");
        inline.push(&bad);
        let mut head = vec![inline];
        let mut cli = config::CliOverrides::default();
        assert!(
            matches!(take_override_flag(&mut head, &mut cli, "run"), Some(Err(_))),
            "`--gpu=<bytes>` must be refused, never read as a bare `--gpu` meaning true"
        );
        assert!(
            cli.gpu.is_empty(),
            "a refused boolean leaves no value behind"
        );

        // The witness for the `None` arm: a flag whose *name* is not text is genuinely not an
        // override flag, and the caller must still get it back to report as an unknown one.
        let mut head = vec![OsString::from_vec(vec![b'-', b'-', 0x80])];
        let mut cli = config::CliOverrides::default();
        assert!(take_override_flag(&mut head, &mut cli, "run").is_none());

        // And both ordinary forms still parse, so the gate is not claiming everything.
        let mut head = vec![OsString::from("--bind=/tmp/x")];
        let mut cli = config::CliOverrides::default();
        assert!(matches!(
            take_override_flag(&mut head, &mut cli, "run"),
            Some(Ok(()))
        ));
        assert_eq!(cli.binds, vec!["/tmp/x".to_string()]);
        let mut head = vec![OsString::from("--gpu")];
        let mut cli = config::CliOverrides::default();
        assert!(matches!(
            take_override_flag(&mut head, &mut cli, "run"),
            Some(Ok(()))
        ));
        assert_eq!(cli.gpu, vec!["true".to_string()]);
    }

    #[test]
    fn classify_probe_exit_maps_status_to_outcome() {
        assert_eq!(classify_probe_exit(0), Userns::Ok);
        assert_eq!(classify_probe_exit(2), Userns::CapStripped);
        assert_eq!(classify_probe_exit(1), Userns::Unsupported);
        assert_eq!(classify_probe_exit(42), Userns::Unsupported);
    }

    #[test]
    fn local_save_gate_blocks_only_an_existing_untrusted_config() {
        use trust::TrustState::{Changed, Trusted, Untrusted};
        // absent config, nothing else beside it → allowed (a `--local` save bootstraps it, then
        // trusts it: sbx's own line is the whole file).
        assert!(local_save_permitted(false, Untrusted, false));
        // already-trusted config → allowed (sbx's append is the sole delta). The mise file beside
        // it is already covered by the marker the user approved, so it changes nothing here.
        assert!(local_save_permitted(true, Trusted, false));
        assert!(local_save_permitted(true, Trusted, true));
        // existing untrusted/changed config → refused (never silently bless it)
        assert!(!local_save_permitted(true, Untrusted, false));
        assert!(!local_save_permitted(true, Changed, false));
        assert!(!local_save_permitted(true, Untrusted, true));
    }

    /// The bootstrap arm is the one that blesses a file sbx did not write: a project's marker covers
    /// every mise file beside the config, and a mise file is inert only until a `.sbx.toml` anchors
    /// it. So creating the config and trusting it in one step would turn an unreviewed
    /// `mise.toml` — which the cage can write, the project tree being bound read-write — into
    /// trusted, honored configuration. Refused, and named as the file it is about.
    #[test]
    fn bootstrapping_a_config_does_not_bless_a_mise_file_beside_it() {
        use trust::TrustState::Untrusted;
        assert!(
            !local_save_permitted(false, Untrusted, true),
            "a save that would bless a mise file the user never approved must be refused"
        );
        // The refusal names the bootstrap, not a trust state of a file that is not there.
        let (dir, store) = (
            crate::testutil::TmpDir::new(),
            crate::testutil::TmpDir::new(),
        );
        let config = dir.join(config::PROJECT_CONFIG);
        std::fs::write(dir.join("mise.toml"), b"[tools]\n").unwrap();
        let refusal = || local_save_refusal(&config, &trust::admission(store.path(), &config));
        let said = refusal();
        assert!(
            said.contains("mise.toml") && said.contains("have not reviewed"),
            "the refusal must name the file it is really about: {said}"
        );
        assert!(
            !said.contains("is not trusted"),
            "a config that does not exist has no trust state to report: {said}"
        );
        // The existing-file arm is unchanged.
        std::fs::write(&config, b"").unwrap();
        assert!(refusal().contains("is not trusted"));
    }

    #[test]
    fn short_rev_takes_the_first_seven_hex() {
        assert_eq!(
            short_rev("9ae611a455b90cf061d8f332b977e387bda8e1ca"),
            "9ae611a"
        );
        assert_eq!(short_rev("abc"), "abc"); // shorter than seven is returned whole
        // Not a revision, but the signature admits it: cutting by byte would panic here rather
        // than answer, and this is the shape that would reach it (a branch or tag name).
        assert_eq!(short_rev("naïve-branché-x"), "naïve-b");
        assert_eq!(short_rev("héllo"), "héllo");
    }

    #[test]
    fn format_log_time_renders_local_hh_mm_ss() {
        // Shape is always HH:MM:SS with each field two digits and in range — regardless of the host
        // timezone (so the test is deterministic on any machine).
        let t = format_log_time(1_700_000_000_123);
        let parts: Vec<&str> = t.split(':').collect();
        assert_eq!(parts.len(), 3, "HH:MM:SS: {t}");
        assert!(
            parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit())),
            "two-digit fields: {t}"
        );
        let (h, m, s): (u32, u32, u32) = (
            parts[0].parse().unwrap(),
            parts[1].parse().unwrap(),
            parts[2].parse().unwrap(),
        );
        assert!(h < 24 && m < 60 && s < 60, "each field in range: {t}");
        // Seconds are timezone-independent (every real UTC offset is a whole number of minutes), so
        // this is exact without pinning `TZ`: 1_700_000_000 mod 60 == 20, and epoch 0 is ...:00.
        assert_eq!(s, 20, "the seconds field is exact across zones: {t}");
        assert!(format_log_time(0).ends_with(":00"), "epoch 0 is HH:MM:00");
    }

    #[test]
    fn egress_write_target_names_the_file_and_the_target_by_scope() {
        // The single source of truth for both the single-rule and the drain summaries. A `--local`
        // app targets the project `.sbx.toml` with an `[app.<name>]` overlay key; an explicit `-c`
        // file targets that path. Both are env-independent (the `--global` app arm resolves the
        // profile path from the config home, so it is covered by the `net pending … --save -g --app`
        // integration test instead). The target string must carry the app itself — a caller adds no
        // separate " under app" suffix. A project other than the one of the current directory is
        // named by its file, since "the project config" would be read as this one's.
        use config::manage::Scope;
        let _lock = crate::testutil::env_lock();
        let cwd = &std::env::current_dir().unwrap();

        let (path, key, target) = egress_write_target(&Scope::Local, Some("demo"), cwd).unwrap();
        assert_eq!(path, cwd.join(config::PROJECT_CONFIG));
        assert_eq!(key, Some("demo")); // a project overlay writes `[app.demo.network]`
        assert_eq!(target, "the project config (app `demo`)");

        let (_, key, target) = egress_write_target(&Scope::Local, None, cwd).unwrap();
        assert_eq!(key, None);
        assert_eq!(target, "the project config");

        let other = std::path::Path::new("/some/project");
        for (app, named) in [
            (None, "the project config (/some/project/.sbx.toml)"),
            (
                Some("demo"),
                "the project config (/some/project/.sbx.toml, app `demo`)",
            ),
        ] {
            let (path, _, target) = egress_write_target(&Scope::Local, app, other).unwrap();
            assert_eq!(path, other.join(config::PROJECT_CONFIG));
            assert_eq!(target, named);
        }

        let explicit = std::path::PathBuf::from("/etc/sbx.toml");
        let (path, key, target) =
            egress_write_target(&Scope::File(explicit.clone()), None, cwd).unwrap();
        assert_eq!(path, explicit);
        assert_eq!(key, None);
        assert_eq!(target, "/etc/sbx.toml");
    }

    /// The target names the app and the file it was given, written out: a line break in either
    /// would start a line of the success message that reads as sbx's own.
    #[test]
    fn egress_write_target_writes_the_app_and_the_file_out() {
        use config::manage::Scope;
        let _lock = crate::testutil::env_lock();
        let cwd = std::env::current_dir().unwrap();
        let odd = "o\nsbx: note: forged\u{1b}[31m";
        let file = std::path::PathBuf::from(format!("/x/{odd}.toml"));
        let other = std::path::PathBuf::from(format!("/x/{odd}"));
        for (scope, app, base) in [
            (Scope::Local, Some(odd), &cwd),
            (Scope::Local, None, &other),
            (Scope::File(file.clone()), None, &cwd),
            (Scope::File(file.clone()), Some(odd), &cwd),
        ] {
            let (_, _, target) = egress_write_target(&scope, app, base).unwrap();
            assert!(
                target.contains("o\\x0asbx: note: forged\\x1b[31m")
                    && !target.contains('\n')
                    && !target.contains('\u{1b}'),
                "{target:?}"
            );
        }
    }

    /// A `--session` load succeeds only when it reached a session and every one it reached holds
    /// the rule; an unconfirmed session keeps the code the answer by id gives it.
    #[test]
    fn a_session_load_succeeds_only_when_every_session_it_reached_holds_the_rule() {
        assert_eq!(session_load_code(2, 0, 0), ExitCode::SUCCESS);
        // Reached none, every one refused, or one of several refused: the rule is not in force.
        assert_eq!(session_load_code(0, 0, 0), ExitCode::FAILURE);
        assert_eq!(session_load_code(0, 1, 0), ExitCode::FAILURE);
        assert_eq!(session_load_code(1, 1, 0), ExitCode::FAILURE);
        assert_eq!(session_load_code(1, 0, 1), ExitCode::from(2));
        assert_eq!(session_load_code(0, 1, 1), ExitCode::from(2));
    }

    #[test]
    fn session_pids_for_app_selects_only_that_apps_live_sessions() {
        use crate::testutil::TmpDir;
        use session::{Kind, Registry, Session, SessionRuntime};

        // Register THIS process (alive, so it survives the registry's liveness pruning) as an
        // `sbx app demo-app` session in a throwaway data dir.
        let data = TmpDir::new();
        let me = Session::current(
            std::path::PathBuf::from("/home/u/proj"),
            Kind::Run,
            SessionRuntime::GlobalApp("demo-app".to_string()),
        )
        .expect("read this process's session identity");
        Registry::at(data.path())
            .register(&me)
            .expect("register the session");

        // The filter returns this app's live pid...
        let pids = session_pids_for_app(data.path(), "demo-app").unwrap();
        assert!(
            pids.contains(&std::process::id()),
            "the app's live session must be selected: {pids:?}"
        );
        // ...and nothing for a different app, so an `--all -a other` drain excludes this session.
        assert!(
            session_pids_for_app(data.path(), "other")
                .unwrap()
                .is_empty(),
            "a different app must select no session"
        );
    }

    #[test]
    fn session_pids_for_project_selects_only_this_projects_live_sessions() {
        use crate::testutil::TmpDir;
        use session::{Kind, Registry, Session, SessionRuntime};

        let data = TmpDir::new();
        let proj = TmpDir::new(); // real existing dirs to stand in as project roots
        let other = TmpDir::new();

        // Register THIS process (alive) with the project the launch path WOULD record — exactly
        // `project_identity(cwd).1` — so the test drives the real key on BOTH sides. A mismatch
        // between how the record is written and how the filter resolves the cwd would silently select
        // nothing (the make-or-break fact for `--all --save --local`).
        let (_, canonical) =
            sandbox::project_identity(proj.path()).expect("resolve the project root");
        let me = Session::current(canonical, Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        Registry::at(data.path())
            .register(&me)
            .expect("register the session");

        // Filtering by the same cwd (resolved the same way) selects this session...
        let here = sandbox::project_identity(proj.path()).unwrap().1;
        assert!(
            session_pids_for_project(data.path(), &here)
                .unwrap()
                .contains(&std::process::id()),
            "this project's live session must be selected"
        );
        // ...and a different project selects nothing (so a local bulk save there drains zero).
        let elsewhere = sandbox::project_identity(other.path()).unwrap().1;
        assert!(
            session_pids_for_project(data.path(), &elsewhere)
                .unwrap()
                .is_empty(),
            "a different project must select no session"
        );
    }

    /// A stamp past what `time_t` holds renders as unknown, not as the plausible time it would wrap
    /// to: this one's low bits name a second in 2023.
    #[test]
    fn a_stamp_no_time_t_holds_renders_as_unknown() {
        assert_eq!(
            format_log_time(((1u128 << 64) * 1000) + 1_700_000_000_000),
            "--:--:--"
        );
    }

    /// An `--interval` value that is not a number is quoted escaped, as every other refused value
    /// is, so a control sequence in it is shown rather than run by the terminal.
    #[test]
    fn a_refused_interval_is_quoted_escaped() {
        let why = interval_seconds(Some(&OsString::from("\u{1b}[31mred"))).unwrap_err();
        assert!(!why.contains('\u{1b}') && why.contains("\\u{1b}"), "{why}");
    }

    /// A rule that is nothing but space is refused as empty on the remove path as on the add path:
    /// it names nothing, and a removal reporting that it found nothing to remove would read as a
    /// rule that was simply absent.
    #[test]
    fn a_rule_of_only_space_is_refused_on_every_path() {
        for (namespace, verb) in [
            ("net", "allow"),
            ("net", "unallow"),
            ("proc", "allow"),
            ("proc", "unallow"),
        ] {
            assert!(
                matches!(
                    split_one_rule(namespace, verb, &[OsString::from("   ")]),
                    Err(code) if code == ExitCode::from(2)
                ),
                "{namespace} {verb}"
            );
        }
        assert!(split_one_rule("net", "unallow", &[OsString::from(" a.test ")]).is_ok());
    }

    /// `sbx doctor` asks nix its version through the one bounded wait host-side steps share: a
    /// `nix` that hangs is killed at the deadline and reported as no version, rather than holding
    /// the whole report. A `nix` that answers is read.
    #[test]
    fn a_nix_that_does_not_answer_its_version_is_given_up_on() {
        use crate::testutil::{TmpDir, result_past_etxtbsy, write_script};
        let dir = TmpDir::new();
        let hangs = dir.join("hangs");
        write_script(&hangs, "exec sleep 10");
        let started = std::time::Instant::now();
        let err = result_past_etxtbsy("the hanging nix", || {
            nix_version_within(&hangs, std::time::Duration::from_millis(300))
        })
        .expect_err("a nix that never answers has no version");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "given up on at the deadline, not waited out: {:?}",
            started.elapsed()
        );

        let answers = dir.join("answers");
        write_script(&answers, "echo 'nix (Nix) 2.31.0'");
        assert_eq!(
            result_past_etxtbsy("the answering nix", || {
                nix_version_within(&answers, std::time::Duration::from_secs(30))
            })
            .unwrap(),
            Some("nix (Nix) 2.31.0".to_string())
        );
    }

    /// The line reporting a rule's write names the rule escaped, on the add and the remove path,
    /// for an egress and a proc rule alike: a `re:` pattern or an exec rule may carry a character
    /// that reorders a line, which both grammars admit and a terminal would act on. The rule is
    /// written and compared as given.
    #[test]
    fn a_written_rule_is_named_escaped_in_the_report() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use config::manage::{EgressList, ProcList, Scope};
        let _env = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.join("config"));
        let rule = "re:^https://a\\.test/\u{202e}x";
        assert!(
            admit_egress_rule(rule, EgressList::Allow.slot()).is_ok(),
            "the grammar admits the character, which is what makes the escape matter"
        );
        let added = persist_egress_rule(EgressList::Allow, rule, &Scope::Global, None, home.path())
            .expect("the rule is written");
        let removed = persist_removal(
            "net",
            ("unallow", "allow"),
            rule,
            &Scope::Global,
            None,
            home.path(),
            |path, app_key| {
                config::manage::remove_egress_rule(path, app_key, EgressList::Allow, rule)
            },
        )
        .expect("the rule is removed");
        let program = "cu\u{202e}rl";
        assert!(
            proc_policy::validate_rule(program).is_ok(),
            "the exec-rule grammar admits the character too"
        );
        let proc_added =
            persist_proc_rule(ProcList::Deny, program, &Scope::Global, None, home.path())
                .expect("the proc rule is written");
        for line in [&added, &removed, &proc_added] {
            assert!(
                !line.contains('\u{202e}') && line.contains("\\u{202e}"),
                "{line}"
            );
        }
    }

    /// A registry that cannot be read leaves the scope of a `--session` load unknown, and the load
    /// is refused rather than counted as one that reached no session. `--all` without `-a` needs no
    /// record and goes ahead. The by-id app check reports the failure instead of waiving it, so its
    /// caller can refuse a save the answer would otherwise write into a guessed config.
    ///
    /// A `sessions` entry that is a plain file is the unreadable registry: reading it as a
    /// directory fails with an error that is not `NotFound`, which is the one failure the registry
    /// reads as "no sessions yet".
    #[test]
    fn a_registry_that_cannot_be_read_refuses_a_scoped_load_instead_of_reaching_none() {
        use crate::testutil::TmpDir;
        let data = TmpDir::new();
        std::fs::write(data.join("sessions"), b"not a directory").unwrap();
        let proj = TmpDir::new();

        assert!(
            session_scope_pids(data.path(), false, None, proj.path()) == Err(ExitCode::FAILURE),
            "the project's sessions are not known, so the load is refused"
        );
        assert!(
            session_scope_pids(data.path(), true, Some("demo-app"), proj.path())
                == Err(ExitCode::FAILURE),
            "nor are the app's"
        );
        assert!(
            matches!(
                session_scope_pids(data.path(), true, None, proj.path()),
                Ok((None, None))
            ),
            "`--all` without `-a` reaches every session and reads no record"
        );
        let why = session_app_of(data.path(), std::process::id())
            .expect_err("the app check cannot be made");
        assert!(why.contains("cannot read the session registry"), "{why}");
        // A filter cannot be applied either: it reports the registry instead of selecting none.
        let why = session_pids_for_project(data.path(), proj.path())
            .expect_err("this project's sessions are not known");
        assert!(why.contains("cannot read the session registry"), "{why}");
        let why = session_pids_for_app(data.path(), "demo-app")
            .expect_err("the app's sessions are not known");
        assert!(why.contains("`demo-app`"), "{why}");
    }

    /// `sbx proc ls`, `sbx proc live` and `sbx proc logs` are one family, so "no id" has to mean the
    /// same session in all three: this project's. A neighbour's standing in would show the wrong
    /// agent's process tree, which is the same surprise the record readers were scoped for.
    #[test]
    fn with_no_id_the_proc_views_resolve_this_projects_session() {
        use session::{Kind, Session, SessionRuntime};

        let here = PathBuf::from("/tmp/demo-app");
        let elsewhere = PathBuf::from("/tmp/other-app");
        let session = |project: &Path| Session {
            project: project.to_path_buf(),
            pid: 4242,
            start_ticks: 7,
            kind: Kind::Run,
            runtime: SessionRuntime::Project,
            detached: false,
        };

        let mine = [session(&here)];
        assert_eq!(
            resolve_session_target(&mine, None, "proc", &here)
                .ok()
                .map(|s| s.pid),
            Some(4242)
        );

        let theirs = [session(&elsewhere)];
        assert!(
            resolve_session_target(&theirs, None, "proc", &here).is_err(),
            "another project's session must not answer a bare `sbx proc ls`"
        );

        // A pid is answered wherever it belongs: `sbx session ls` lists every live session on the
        // machine with its project beside it, so that is one the user was shown and chose.
        assert_eq!(
            resolve_session_target(&theirs, Some("4242"), "proc", &here)
                .ok()
                .map(|s| s.pid),
            Some(4242)
        );
    }

    /// A cage name carries no per-session component — it is the sanitized app or project basename —
    /// so two live sessions can answer to one name. Addressing by it must refuse rather than act on
    /// whichever the registry happened to list first.
    #[test]
    fn an_id_several_live_sessions_answer_to_is_refused() {
        use session::{Kind, Session, SessionRuntime};

        let here = PathBuf::from("/tmp/one/demo-app");
        let session = |project: &Path, pid: u32| Session {
            project: project.to_path_buf(),
            pid,
            start_ticks: 7,
            kind: Kind::Run,
            runtime: SessionRuntime::Project,
            detached: false,
        };

        let twins = [
            session(&here, 4242),
            session(Path::new("/tmp/two/demo-app"), 4243),
        ];
        let name = sandbox::cage_name(twins[0].app(), &twins[0].project);
        assert!(
            twins.iter().all(|s| s.answers_to(&name)),
            "both sessions must answer to the shared name for this to test anything"
        );
        assert!(
            resolve_session_target(&twins, Some(&name), "proc", &here).is_err(),
            "a name two live sessions answer to must be refused, not resolved to one of them"
        );

        // The pid stays a 0-or-1 match, so it still resolves among the same two.
        assert_eq!(
            resolve_session_target(&twins, Some("4243"), "proc", &here)
                .ok()
                .map(|s| s.pid),
            Some(4243)
        );
    }

    /// An argument that is not UTF-8 is refused, never repaired into one that is.
    ///
    /// `to_string_lossy` would replace the offending bytes with `U+FFFD` and hand the result on as
    /// though it had been typed that way: an egress rule arrives mutated, is validated as a rule
    /// nobody wrote, and is reported back under that spelling — so the caller reads a refusal for a
    /// rule they cannot find in what they typed. A path is the exception and stays an `OsStr`,
    /// because a filename on Linux is not required to be UTF-8 and `-c` is the argument that names
    /// one.
    #[test]
    fn split_scope_refuses_an_argument_that_is_not_utf8() {
        use config::manage::Scope;
        use std::os::unix::ffi::OsStringExt;

        // A lone continuation byte: valid as a path, never valid as text.
        let raw = || OsString::from_vec(vec![b'r', b'u', b'l', b'e', 0x80]);

        // `ScopeArgs` carries no `Debug`, so the refusal is taken by hand rather than through
        // `expect_err`, which would need one.
        let refusal = |args: Vec<OsString>, must: &str| -> String {
            match split_scope(&args) {
                Err(e) => e,
                Ok(_) => panic!("{must}"),
            }
        };

        let err = refusal(vec![raw()], "a positional must be refused, not repaired");
        assert!(err.contains("not valid UTF-8"), "{err}");

        // Past `--`, where the parser stops reading flags, the same rule holds.
        let err = refusal(
            vec![OsString::from("--"), raw()],
            "a trailing positional must be refused too",
        );
        assert!(err.contains("not valid UTF-8"), "{err}");

        let err = refusal(
            vec![OsString::from("-a"), raw()],
            "an app name must be refused, not repaired",
        );
        assert!(
            err.contains("not valid UTF-8") && err.contains("app name"),
            "the refusal must name which argument it is about: {err}"
        );

        // The one argument that may legitimately hold non-UTF-8 bytes still does.
        let parsed = split_scope(&[OsString::from("-c"), raw()])
            .expect("a file path is not required to be UTF-8");
        let Scope::File(p) = parsed.scope else {
            panic!("`-c` must still select a file scope");
        };
        assert_eq!(p.into_os_string(), raw());
    }

    /// A bare `--` says "what follows is a positional, whatever it looks like", and this split runs
    /// before the one that honours it. Reading `any()` over the whole argv, it would take the rule
    /// of `sbx net allow -- --all` as a flag and answer with a usage line, on the one spelling that
    /// exists to prevent exactly that.
    #[test]
    fn the_session_flags_end_at_the_terminator_like_every_other_option() {
        let v = |a: &[&str]| -> Vec<OsString> { a.iter().map(OsString::from).collect() };

        let (session, all, rest) = split_session_flags(&v(&["--", "--all"]));
        assert!(!session && !all, "after `--` these are the rule, not flags");
        assert_eq!(rest, v(&["--", "--all"]));

        let (session, all, rest) = split_session_flags(&v(&["--", "--session"]));
        assert!(!session && !all);
        assert_eq!(rest, v(&["--", "--session"]));

        // Witness: before the terminator they are still the flags, and still lifted out.
        let (session, all, rest) = split_session_flags(&v(&["--session", "--all", "api.test"]));
        assert!(session && all);
        assert_eq!(rest, v(&["api.test"]));

        // And a terminator with flags on both sides splits at it, not around it.
        let (session, all, rest) = split_session_flags(&v(&["--session", "--", "--all"]));
        assert!(session && !all);
        assert_eq!(rest, v(&["--", "--all"]));
    }

    /// `--for` is lifted out with its value wherever it stands before a bare `--`, the last one
    /// counting, and a time that is none is refused rather than read as "for good".
    #[test]
    fn the_time_a_rule_is_held_for_is_lifted_out_with_its_value() {
        let v = |a: &[&str]| -> Vec<OsString> { a.iter().map(OsString::from).collect() };
        let hours = |n: u64| Some(Held::for_secs(n * 3600).unwrap());

        assert_eq!(split_for_flag(&v(&["a.test"])), Ok((None, v(&["a.test"]))));
        let args = v(&["a.test", "--for", "1h", "--session"]);
        assert_eq!(
            split_for_flag(&args),
            Ok((hours(1), v(&["a.test", "--session"])))
        );
        let args = v(&["--for", "1h", "--for", "2h", "--", "--for", "3h"]);
        assert_eq!(
            split_for_flag(&args),
            Ok((hours(2), v(&["--", "--for", "3h"])))
        );
        for bad in [
            &["--for"][..],
            &["--for", "0"],
            &["--for", "soon"],
            &["--for", "--session"],
        ] {
            assert!(split_for_flag(&v(bad)).is_err(), "{bad:?}");
        }
    }

    /// A boolean flag is read up to a bare `--` and no further, so a positional spelled like it after
    /// the terminator reaches the verb intact.
    #[test]
    fn split_flag_stops_at_the_terminator() {
        let osv = |parts: &[&str]| -> Vec<OsString> { parts.iter().map(OsString::from).collect() };

        let (found, rest) = split_flag(&osv(&["a", "--shared", "b"]), "--shared");
        assert!(found);
        assert_eq!(rest, osv(&["a", "b"]));

        let (found, rest) = split_flag(&osv(&["a", "--", "--shared"]), "--shared");
        assert!(!found, "after `--` it is an argument, not the flag");
        assert_eq!(rest, osv(&["a", "--", "--shared"]));

        let (found, rest) = split_flag(&osv(&["--json"]), "--shared");
        assert!(!found);
        assert_eq!(rest, osv(&["--json"]), "another flag is left in place");
    }

    #[test]
    fn split_scope_accepts_the_short_scope_flags() {
        use config::manage::Scope;
        let osv = |parts: &[&str]| -> Vec<OsString> { parts.iter().map(OsString::from).collect() };

        // `-l`/`-g` alias `--local`/`--global`; `-a` aliases `--app`.
        let parsed = split_scope(&osv(&["network", "-g"])).unwrap();
        assert!(matches!(parsed.scope, Scope::Global));
        assert_eq!(parsed.positionals, vec!["network".to_string()]);

        let parsed = split_scope(&osv(&["-l", "network"])).unwrap();
        assert!(matches!(parsed.scope, Scope::Local));

        let parsed = split_scope(&osv(&["-a", "demo", "cmd"])).unwrap();
        assert_eq!(parsed.app.as_deref(), Some("demo"));
        assert_eq!(parsed.positionals, vec!["cmd".to_string()]);

        // `-c <file>` is unchanged and still needs its argument.
        let parsed = split_scope(&osv(&["-c", "/tmp/x.toml", "k"])).unwrap();
        assert!(matches!(parsed.scope, Scope::File(_)));
        assert!(split_scope(&osv(&["-a"])).is_err());
    }

    /// The mode a `--proc-learn` write replaced is read from the target file as written, with no
    /// check of what it says on this path, so the summary names it as text that drives nothing.
    #[test]
    fn the_replaced_proc_mode_is_named_as_text_that_drives_nothing() {
        use proc_policy::ProcMode;
        let named = previous_posture(Some("enforce\u{1b}[2K\nforged\u{202e}X"), ProcMode::Off);
        assert!(
            !named
                .chars()
                .any(|c| c.is_control() || crate::diag::reorders(c)),
            "{named:?}"
        );
        assert!(
            named.contains("enforce") && named.contains("forged"),
            "{named:?}"
        );
        let named = |previous, below| previous_posture(previous, below);
        assert_eq!(named(Some("enforce"), ProcMode::Observe), "`enforce`");
        assert_eq!(named(None, ProcMode::Off), "no declared posture");
        let below = named(None, ProcMode::Enforce);
        assert_eq!(below, "`enforce`, from the layer below");
    }

    /// A program the layer below refuses is refused still once a learning run wrote its list over
    /// that layer, in the project as in an app profile, and the summary and the preview name it.
    #[test]
    fn a_learned_posture_keeps_refusing_what_the_layer_below_refused() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use config::manage::Scope;
        let _env = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.join("config"));
        let _state = EnvVar::set("XDG_STATE_HOME", home.join("state"));
        let global = home.join("config/sbx");
        std::fs::create_dir_all(global.join("apps")).unwrap();
        let written = "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n";
        std::fs::write(global.join("sbx.toml"), written).unwrap();
        std::fs::write(global.join("apps/demo.toml"), "cmd = \"demo\"\n").unwrap();
        for (scope, app) in [
            (Scope::Global, Some("demo")),
            (Scope::Local, None),
            (Scope::Local, Some("other")),
        ] {
            let project = TmpDir::new();
            let base = project.path();
            let below = proc_below(&scope, app, base);
            let (path, key, _) = egress_write_target(&scope, app, base).unwrap();
            let also = learned_proc_also(&path, key, &below);
            let rules = ["git".to_string()];
            let said = persist_learned_proc_rules(&rules, &scope, app, base)
                .unwrap_or_else(|failed| panic!("{app:?}: {}", failed.message));
            for (named, from) in [(&also, "keeps"), (&said, "\nkept")] {
                let kept = format!("{from} the `deny` rules of the layer below");
                assert!(named.contains(&kept) && named.contains("`curl`"), "{named}");
            }
            assert!(
                said.contains("(was `enforce`, from the layer below)"),
                "{said}"
            );
            let mut resolved = config::load(base);
            let policy = match app {
                None => resolved.proc,
                Some(name) => resolved.apps.remove(name).and_then(|app| app.proc).unwrap(),
            };
            let runs = |program: &str| policy.decide(&[], program);
            assert_eq!(runs("/usr/bin/curl"), proc_policy::Verdict::Deny, "{app:?}");
            assert_eq!(runs("/usr/bin/git"), proc_policy::Verdict::Allow, "{app:?}");
        }
    }

    /// A project config whose path is not valid UTF-8 is refused for a `--local` write, naming the
    /// scope that works rather than `sbx trust`, which refuses that path too; one that is text
    /// passes.
    #[test]
    fn a_local_config_no_trust_can_be_recorded_for_is_refused_naming_global() {
        use std::os::unix::ffi::OsStrExt as _;
        let project = crate::testutil::TmpDir::new();
        let text = project.path().join(".sbx.toml");
        assert_eq!(refuse_an_untrustable_local_config(&text), Ok(()));
        let not_text = project
            .path()
            .join(std::ffi::OsStr::from_bytes(b"p\xff"))
            .join(".sbx.toml");
        let Err((code, message)) = refuse_an_untrustable_local_config(&not_text) else {
            panic!("a path that is not text is refused");
        };
        assert_eq!(code, 1);
        assert!(
            message.contains("not valid UTF-8")
                && message.contains("--global")
                && !message.contains("sbx trust"),
            "{message}"
        );
    }

    /// A rule verb re-trusts the project config it writes, so a mise file the cage changed after the
    /// verb judged it stops the write, before it lands: written, the rule would sit in a file no
    /// longer approved.
    #[test]
    fn a_rule_is_not_written_beside_a_mise_file_that_changed_meanwhile() {
        use config::manage::{self, EgressList, Inherited, ManageError, Scope};
        let _env = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", home.join("state"));
        let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.join("config"));
        let project = crate::testutil::TmpDir::new();
        let cfg = project.path().join(config::PROJECT_CONFIG);
        let mise = project.path().join("mise.toml");
        let base = "[network]\nmode = \"deny\"\n";
        std::fs::write(&cfg, base).expect("the project config");
        std::fs::write(&mise, "[tools]\n").expect("its mise file");
        let store = trust::default_store_dir().expect("a trust store");
        trust::trust(&store, &cfg).expect("the project is approved");

        let admitted = || {
            open_rule_write(
                "net",
                "allow",
                "",
                true,
                &Scope::Local,
                None,
                project.path(),
            )
        };
        let write =
            || manage::add_egress_rule(&cfg, None, EgressList::Allow, "a.test", Inherited::Nothing);
        let held = admitted().unwrap_or_else(|(_, why)| panic!("{why}"));
        std::fs::write(&mise, "[tools]\nnode = \"20\"\n").expect("the write from the cage");
        let Err(refused @ ManageError::CannotBless(..)) = write() else {
            panic!("the write is refused for the file that changed");
        };
        // The verb takes no `--trust`, so none is spoken of.
        let said = held.reach.refusal(refused);
        assert!(said.contains("`mise.toml` changed") && said.contains("then retry"));
        assert!(!said.contains("--trust"), "{said}");
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), base);
        drop(held);

        std::fs::write(&mise, "[tools]\n").expect("the file as it was approved");
        let _held = admitted().unwrap_or_else(|(_, why)| panic!("{why}"));
        assert!(write().is_ok());
    }

    /// An app name a rule write refuses is written out in the refusal: `net pending <id> --save -a`
    /// hands it on unchecked for a session that runs no app, and a line break in it would start a
    /// line that reads as sbx's.
    #[test]
    fn an_app_name_a_rule_write_refuses_is_written_out() {
        use config::manage::Scope;
        let forged = "sbx: note: forged";
        let name = format!("x\n{forged}");
        let base = crate::testutil::TmpDir::new();
        let Err((code, message)) = open_rule_write(
            "net",
            "allow",
            "no store",
            true,
            &Scope::Global,
            Some(&name),
            base.path(),
        ) else {
            panic!("an invalid app name is refused");
        };
        assert_eq!(code, 2);
        assert!(
            message.contains("is not a valid app name")
                && !message.lines().any(|line| line.starts_with(forged)),
            "{message}"
        );
    }
}

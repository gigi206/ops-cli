//! The command-line surface: argument parsing, dispatch, and per-command handlers, one module
//! per command family. `main` parses argv and routes here; each family owns its argument
//! parsing, orchestration, and output rendering.

pub(crate) mod app;
pub(crate) mod bundle;
pub(crate) mod completion;
pub(crate) mod config;
pub(crate) mod confirm;
pub(crate) mod doctor;
pub(crate) mod fs;
pub(crate) mod gc;
pub(crate) mod logs;
pub(crate) mod net;
pub(crate) mod plugins;
pub(crate) mod proc;
pub(crate) mod projects;
mod replaced;
pub(crate) mod search;
pub(crate) mod secret;
pub(crate) mod session;
pub(crate) mod sshagent;
pub(crate) mod storage;
pub(crate) mod store;
mod take_back;
pub(crate) mod task;
pub(crate) mod test;
pub(crate) mod trust;
pub(crate) mod upgrade;
pub(crate) mod upgrade_self;
pub(crate) mod web;

use crate::diag;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Write a whole rendered document to stdout, surviving a reader that has gone away.
///
/// Rust ignores `SIGPIPE`, so a bare `print!` whose write fails **panics**: `sbx config show |
/// head -1` ended in `failed printing to stdout` and exit 101, on a pipeline the shell reports as
/// having worked. The verbs that stream (`logs`, `net logs --follow`, `proc live`) have carried
/// this discipline from the start and say so in [`logs`]'s own module documentation; the verbs
/// that render one document and return had not, and `config show` is the largest thing sbx prints.
///
/// A reader that has gone away is the end of the write rather than something to act on, which is
/// the opposite of what a follow loop must do and right for the same reason: a document is written
/// once, so there is nothing left to stop. Whatever the command still has to say goes to stderr,
/// which the reader closing stdout did not ask to lose. Any other failure is not a reader leaving,
/// and [`note_output_failure`] says what becomes of it.
pub(crate) fn print_document(text: &str) {
    print_bytes(text.as_bytes());
}

/// [`print_document`] for a document that is not text: the exported profile `sbx app export`
/// writes to stdout, carried as the bytes `export_profile` produced.
///
/// A separate entry point rather than a lossy conversion at the call site. What is exported is
/// read back by `sbx app import`, so a byte that is not valid UTF-8 must reach the reader as
/// itself or not at all — replacing it with `U+FFFD` would hand on a profile that no longer
/// round-trips, and it would do so silently.
pub(crate) fn print_bytes(bytes: &[u8]) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(bytes).and_then(|()| out.flush()) {
        note_output_failure(&e);
    }
}

/// Draw one frame of a view that redraws in place: `header`, its first line, then `body`. The error
/// is the caller's to act on: a frame that cannot be written ends the view.
///
/// What the screen held is erased once the header is drawn, before the body is. Erased after the
/// body instead, a line longer than the one drawn over it would keep its end, and one row would
/// read as the tail of another. Erasing the rest of each line as it is drawn can take the last
/// character of a line exactly as wide as the terminal, whose cursor still waits on that cell. And
/// erasing from the first cell has tmux move the whole screen into its history at every frame.
///
/// The frame is written once, between the marks of a synchronized update (DEC private mode 2026):
/// a terminal that knows them never shows the body half drawn, and the others ignore them.
pub(crate) fn draw_frame(
    out: &mut dyn std::io::Write,
    header: &str,
    body: &str,
) -> std::io::Result<()> {
    out.write_all(format!("\x1b[?2026h\x1b[H{header}\x1b[J\n{body}\x1b[?2026l").as_bytes())?;
    out.flush()
}

/// Set once a write to standard output has failed for a reason other than its reader leaving.
static OUTPUT_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Account for a write to standard output that failed.
///
/// A reader that has gone (`EPIPE`, the end of `… | head`) is said nowhere. Anything else, a full
/// disk under `> file` or a descriptor that is not writable, means what reached the destination is
/// not what the verb produced: an export cut short, a listing missing its tail. It is reported once,
/// on stderr, and [`output_verdict`] turns the verb's success into a failure. The panic a bare
/// `println!` raised there had at least ended the process non-zero, and a script testing the exit
/// code must still learn that its file is incomplete.
///
/// A view that redraws or streams on its own (`sbx net live`, `sbx net pending watch`, `sbx net
/// logs --follow`, `sbx proc live`, `sbx session logs`, `sbx logs` and the lens views `sbx
/// fs|proc|ssh-agent logs`) writes its frames itself, and hands the first write that fails here
/// before it ends, so its exit code is decided on the same terms as a document's.
pub(crate) fn note_output_failure(e: &std::io::Error) {
    use std::sync::atomic::Ordering;
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        return;
    }
    if !OUTPUT_FAILED.swap(true, Ordering::Relaxed) {
        diag::error(&format!("sbx: cannot write to standard output: {e}"));
    }
}

/// The exit code a verb ends with once its output has been accounted for: a success whose output
/// could not be written exits 1 (see [`note_output_failure`]). Any other code is the verb's own
/// answer and stands.
pub(crate) fn output_verdict(code: ExitCode) -> ExitCode {
    use std::sync::atomic::Ordering;
    match code == ExitCode::SUCCESS && OUTPUT_FAILED.load(Ordering::Relaxed) {
        true => ExitCode::FAILURE,
        false => code,
    }
}

/// The epoch-millisecond stamp a `--json` row carries, saturated into the width JSON numbers are
/// read at.
///
/// The feeds hold their stamps as `u128` — that is the width `SystemTime` arithmetic produces —
/// while every consumer of a `--json` row reads a JSON number, and `serde_json` has no number for
/// a value past `u64`. A record whose stamp is beyond that width is not a time anything happened
/// at: the stamps are also read back from a session's own record files under the data directory,
/// which the operator may edit, so the shape has to have an answer.
///
/// Saturating rather than wrapping is the whole point. A cast folds `u64::MAX + 1` onto `0` and
/// renders 1970, which reads as a real instant and is the one wrong answer that cannot be
/// recognised as wrong; the ceiling cannot be mistaken for anything a clock produced.
pub(crate) fn json_epoch_ms(at: u128) -> u64 {
    u64::try_from(at).unwrap_or(u64::MAX)
}

/// The error a command that has running sessions `load` a rule, or `let go of` one, gives a session
/// in scope it could not get an answer from, each with why: reached and not answered in full, or not
/// asked at all. Whether that session holds the rule is not known, so the command exits 2, the code
/// one left unconfirmed gives. Shared by `sbx net` and `sbx proc`, whose commands end in that same
/// state.
pub(crate) fn unread_rule(pid: u32, doing: &str, e: &std::io::Error) -> String {
    format!(
        "sbx: session {pid} could not be asked to {doing} the rule ({e}), so whether it holds it is \
         not known — run the command again once it answers."
    )
}

/// The sessions a command about the rules of running sessions was scoped to, for the report that it
/// reached none.
fn session_scope_named(app: Option<&str>, all: bool) -> String {
    match (app, all) {
        (Some(app), _) => format!("app `{app}`"),
        (None, true) => "any session".to_string(),
        (None, false) => "this project".to_string(),
    }
}

/// Say that a listing across sessions reached `pid` and did not get its whole answer, so what that
/// session holds is missing from it; `missing` says what, as the rest of the sentence ("what it has
/// parked is not listed"). The listing still shows every answer that came whole, and exits 1 rather
/// than reading as complete: a session left out silently read exactly like one holding nothing.
pub(crate) fn warn_unanswered(verb: &str, pid: u32, e: &std::io::Error, missing: &str) {
    crate::diag::warn(&format!(
        "{verb}: session {pid} did not answer in full ({e}), so {missing}"
    ));
}

/// Say that a listing across sessions could not read what `pid` holds, whether the session was
/// reached and did not answer in full ([`warn_unanswered`]) or could not be asked at all. The rest is
/// that function's.
pub(crate) fn warn_unread(verb: &str, pid: u32, e: &std::io::Error, missing: &str) {
    if crate::sandbox::lens::unanswered(e) {
        warn_unanswered(verb, pid, e, missing);
    } else {
        crate::diag::warn(&format!(
            "{verb}: session {pid} could not be read ({e}), so {missing}"
        ));
    }
}

/// What a `--follow` has already said about the reads that did not answer in full, so it names one
/// each time it stops answering and stays quiet while it goes on not answering.
///
/// A follow polls the same session every round. Warning on every unanswered poll would bury the
/// stream under one line per round; warning on none read exactly like a session with nothing new,
/// which is what every follow did. The key is whatever the follow polls: a session's pid, or a feed's
/// name when one session is read through several feeds.
pub(crate) struct Unanswering<K>(std::collections::HashSet<K>);

impl<K: Eq + std::hash::Hash> Unanswering<K> {
    /// A follow that has named nothing yet.
    pub(crate) fn new() -> Self {
        Unanswering(std::collections::HashSet::new())
    }

    /// Record a read of `key` that did not answer in full, and say whether it starts a run of them,
    /// which is when the caller names it.
    pub(crate) fn stalled(&mut self, key: K) -> bool {
        self.0.insert(key)
    }

    /// Record a read of `key` that answered whole, so the next read that does not answer is named
    /// again.
    pub(crate) fn answered(&mut self, key: &K) {
        self.0.remove(key);
    }

    /// Forget every key `keep` refuses: what a follow no longer polls, such as a session that has
    /// gone.
    pub(crate) fn retain(&mut self, keep: impl FnMut(&K) -> bool) {
        self.0.retain(keep);
    }
}

/// Answer the first token of `sbx <path>` when it names none of the command's subcommands: the
/// command's page when there is no token, which is the bare command, and otherwise a refusal that
/// names the token, with a pointer to that page. A token that is not UTF-8 is named by its debug form, which escapes
/// what it holds: read through `to_str`, it would be answered as the bare command, with no word of
/// what was wrong.
pub(crate) fn unknown_subcommand(path: &[&str], args: &[OsString]) -> ExitCode {
    let verb = path.join(" ");
    match args.first() {
        None => err!("{}", crate::help::page_usage(path).unwrap_or_default()),
        Some(tok) => {
            let named = tok.to_str().map_or_else(
                || format!("{tok:?}"),
                |word| format!("`{}`", diag::visible(word)),
            );
            diag::error(&format!("sbx: {verb}: unknown subcommand {named}"));
            diag::hint(&format!("       run `sbx help {verb}` for usage."));
        }
    }
    ExitCode::from(2)
}

/// Refuse an argument a verb does not take, rather than ignoring it. Silently dropping one is worse
/// than not supporting it: `sbx plugins store ls --installed` would print the whole listing, which
/// reads as a filtered result and quietly answers a different question than the one asked — and a
/// mistyped flag would look like it worked. Names the offending token and prints the verb's own
/// usage. Shared by every family, so the behavior is one rule rather than a per-verb habit.
pub(crate) fn reject_extra(path: &[&str], extra: &[OsString]) -> Result<(), ExitCode> {
    let Some(tok) = extra.first() else {
        return Ok(());
    };
    diag::error(&format!(
        "sbx: {} takes no {}",
        path.join(" "),
        match tok.to_str() {
            Some(t) if t.starts_with('-') => format!("option '{}'", diag::visible(t)),
            Some(t) => format!("argument '{}'", diag::visible(t)),
            None => "such argument".to_string(),
        }
    ));
    errln!("sbx: usage: {}", crate::help::synopsis_of(path));
    Err(ExitCode::from(2))
}

/// Refuse an **option** standing where a verb's single positional belongs, in the wording
/// [`reject_extra`] already uses for one standing after it.
///
/// `sbx plugins install --json` took `--json` as the directory to install from and answered
/// `cannot install plugin: --json is not a plugin`, at exit 1, while `sbx plugins install foo
/// --json` — the same mistake one token later — was a usage error at exit 2. A verb whose page
/// documents no option at all should answer both the same way, and a caller that scripts on exit
/// codes reads 1 as "the command ran and the thing was wrong" rather than "I mistyped".
///
/// A token that is not valid UTF-8 is left alone: it cannot be an option spelling, and the verbs
/// that care refuse it with a message about the name it failed to be.
pub(crate) fn reject_option_as_name(
    path: &[&str],
    first: Option<&OsString>,
) -> Result<(), ExitCode> {
    let Some(tok) = first else {
        return Ok(());
    };
    match tok.to_str() {
        Some(t) if t.starts_with('-') => reject_extra(path, std::slice::from_ref(tok)),
        _ => Ok(()),
    }
}

/// The refusal of a token a verb does not take: `unexpected argument "<token>"`, then the verb's
/// usage line. The token is named by its debug form, so one that is not UTF-8 is named for what it
/// holds rather than read as nothing, and a usage line alone, which left the caller re-reading
/// their own command line for what was wrong, is never the whole answer.
///
/// The caller writes the `sbx: <verb>: ` head before it: a parser that hands its refusal back is
/// reported under a head its caller words.
pub(crate) fn unexpected_argument(token: &OsStr, path: &[&str]) -> String {
    format!(
        "unexpected argument {token:?}\nsbx: usage: {}",
        crate::help::synopsis_of(path)
    )
}

/// The value an option takes, or the message refusing what stood in its place.
///
/// One rule for the whole surface, because the surface disagreed with itself: `sbx config show
/// --app --json` bound the app name to `--json` and then failed downstream as "no app named
/// `--json`" at exit **1**, `sbx net pending --app --json` reported "none for app `--json`" and
/// exited **0**, `sbx logs -n --json` refused the same shape outright, since a count cannot be a
/// flag, and `sbx test net --app --json` took the flag for a name and failed only downstream, as
/// "no app named `--json`" at exit **2**. An option consumed as a value is never what the caller
/// meant: the flag it swallowed does not take effect either, so the command quietly answers a
/// different question than the one asked.
///
/// The value's own validity stays with the caller — this says only that what followed the flag is
/// not another flag, and that it is text. Non-UTF-8 is refused here rather than carried through
/// `to_string_lossy`, which turns a name nothing can match into a name that merely looks wrong.
///
/// `what` completes "needs …", so it reads as the sentence the caller sees: `needs an app name`.
pub(crate) fn option_value<'a>(
    next: Option<&'a OsString>,
    verb: &str,
    flag: &str,
    what: &str,
) -> Result<&'a str, String> {
    option_text(next, flag, what).map_err(|why| format!("sbx: {verb}: {why}"))
}

/// [`option_value`]'s rule, its refusal without the `sbx: <verb>:` head, for a parser that reports
/// under a head of its own or serves several verbs.
pub(crate) fn option_text<'a>(
    next: Option<&'a OsString>,
    flag: &str,
    what: &str,
) -> Result<&'a str, String> {
    option_os(next, flag, what)?
        .to_str()
        .ok_or_else(|| format!("`{flag}` needs {what}, and its value is not valid UTF-8"))
}

/// [`option_text`] for a value that names a file: held to the same rule about what follows the
/// flag, and handed back as it was typed, since a filename on Linux need not be UTF-8.
pub(crate) fn option_os<'a>(
    next: Option<&'a OsString>,
    flag: &str,
    what: &str,
) -> Result<&'a OsStr, String> {
    let Some(value) = next else {
        return Err(format!("`{flag}` needs {what}"));
    };
    if value.as_encoded_bytes().starts_with(b"-") {
        return Err(format!(
            "`{flag}` needs {what}, and `{}` is an option",
            crate::diag::visible(&value.to_string_lossy())
        ));
    }
    Ok(value)
}

/// What parsing a `<verb> <name> [switch]` command line yielded: show the verb's page, run with the
/// name and the switch's state, or report a usage error. `Error` carries the message already
/// formatted, and a hint only where the verb offers one, so the caller reports without deciding
/// anything.
#[derive(Debug, PartialEq)]
pub(crate) enum OneName<'a> {
    Help,
    Run {
        name: &'a str,
        switch: bool,
    },
    Error {
        message: String,
        hint: Option<String>,
    },
}

/// Parse the grammar shared by the verbs that inspect or act on a single named thing
/// (`sbx app show`, `sbx app upgrade`, `sbx projects show`): one required name, one optional boolean
/// switch under any of its spellings, and the usual help flags. Pure — it reads no config and
/// prints nothing — so the grammar is unit-tested, which a loop returning an `ExitCode` around
/// `println!` is not.
///
/// A second positional is an error rather than being swallowed: `sbx app show one two` silently
/// inspecting `one` would answer a different question than the one asked, and a mistyped name would
/// look like it worked. The same reasoning as [`reject_extra`], applied to a verb that does take one
/// argument. An argument that is not valid UTF-8 cannot be a name sbx knows, so it is refused by the
/// same rule instead of being lossily converted.
///
/// Only an unknown flag carries a hint: it is the one mistake whose fix is to read the verb's
/// options, whereas an extra argument, a bad encoding and a missing name each say what to do in the
/// message itself.
pub(crate) fn parse_one_name<'a>(
    args: &'a [OsString],
    path: &[&str],
    switches: &[&str],
    missing: &str,
) -> OneName<'a> {
    let verb = path.join(" ");
    let mut name: Option<&str> = None;
    let mut switch = false;
    for a in args {
        match a.to_str() {
            Some(s) if switches.contains(&s) => switch = true,
            Some("--help") | Some("-h") => return OneName::Help,
            Some(flag) if flag.starts_with('-') => {
                return OneName::Error {
                    message: format!("sbx: {verb}: unknown flag `{}`", diag::visible(flag)),
                    hint: Some(format!("       run `sbx help {verb}` for usage.")),
                };
            }
            Some(other) if name.is_none() => name = Some(other),
            Some(extra) => {
                return OneName::Error {
                    message: format!(
                        "sbx: {verb}: unexpected extra argument `{}`",
                        diag::visible(extra)
                    ),
                    hint: None,
                };
            }
            None => {
                return OneName::Error {
                    message: format!("sbx: {verb}: argument is not valid UTF-8"),
                    hint: None,
                };
            }
        }
    }
    match name {
        Some(name) => OneName::Run { name, switch },
        // The synopsis rather than a hint: the name is positional, so seeing where it goes is the
        // answer.
        None => OneName::Error {
            message: format!(
                "sbx: {verb}: {missing} — usage: {}",
                crate::help::synopsis_of(path)
            ),
            hint: None,
        },
    }
}

/// [`parse_one_name`] plus the reporting each call site would otherwise repeat: the verb's page for
/// a help flag, the usage error with its hint otherwise, and the name and switch when the line
/// parses. `Err` carries the code the handler must return, which for a help flag is a success.
///
/// Kept apart from the parsing so the grammar is tested on its values rather than through captured
/// output.
pub(crate) fn one_name<'a>(
    args: &'a [OsString],
    path: &[&str],
    switches: &[&str],
    missing: &str,
) -> Result<(&'a str, bool), ExitCode> {
    match parse_one_name(args, path, switches, missing) {
        OneName::Run { name, switch } => Ok((name, switch)),
        OneName::Help => Err(crate::help::show(path)),
        OneName::Error { message, hint } => {
            diag::error(&message);
            if let Some(hint) = hint {
                diag::hint(&hint);
            }
            Err(ExitCode::from(2))
        }
    }
}

/// The arguments an import verb takes: the file to read, the name to file it under, and whether an
/// existing entry may be replaced.
pub(crate) struct ImportArgs {
    /// The file being imported.
    pub(crate) file: PathBuf,
    /// The name from `--as`, when the file's own stem is not the one wanted.
    pub(crate) as_name: Option<String>,
    /// Whether `--force` was given.
    pub(crate) force: bool,
    /// Whether `--with-deps` was given, on the one verb that takes it.
    pub(crate) with_deps: bool,
}

/// Parse `<file> [--as <name>] [-f|--force]` — the shape `sbx app import`, `sbx bundle import` and
/// `sbx net groups import` share, reported with `path`'s synopsis; `takes_with_deps` adds the
/// `--with-deps` switch `sbx app import` carries on top. `--as` exists because an entry is named by
/// its file: a fragment downloaded under another name is filed under the name it is given here.
///
/// `--as=<name>` is the same flag written inline, held to the same refusals as the separate form,
/// the spelling the launch parsers accept for every flag that takes a value. A `--` ends the flags,
/// so a file whose name begins with `-` can still be read, and its entry named with `--as`.
pub(crate) fn import_args(
    args: &[OsString],
    path: &[&str],
    takes_with_deps: bool,
) -> Result<ImportArgs, ExitCode> {
    let verb = path.join(" ");
    let mut file: Option<PathBuf> = None;
    let mut as_name: Option<String> = None;
    let mut force = false;
    let mut with_deps = false;
    let mut only_files = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let inline_as = arg
            .to_str()
            .and_then(|a| a.strip_prefix("--as="))
            .map(OsString::from);
        let text = if only_files { None } else { arg.to_str() };
        match text {
            Some("--") => only_files = true,
            Some("-f") | Some("--force") => force = true,
            Some("--with-deps") if takes_with_deps => with_deps = true,
            Some(a) if a == "--as" || inline_as.is_some() => {
                let value = inline_as.as_ref().or_else(|| it.next());
                match option_value(value, &verb, "--as", "a name") {
                    Ok(n) if !n.is_empty() => as_name = Some(n.to_string()),
                    Ok(_) => {
                        diag::error(&format!("sbx: {verb}: `--as` needs a name"));
                        return Err(ExitCode::from(2));
                    }
                    Err(why) => {
                        diag::error(&why);
                        return Err(ExitCode::from(2));
                    }
                }
            }
            Some(flag) if flag.starts_with('-') => {
                diag::error(&format!(
                    "sbx: {verb}: unknown flag `{}`",
                    diag::visible(flag)
                ));
                diag::error(&format!("sbx: usage: {}", crate::help::synopsis_of(path)));
                return Err(ExitCode::from(2));
            }
            _ if file.is_none() => file = Some(PathBuf::from(arg)),
            _ => {
                diag::error(&format!("sbx: {verb} takes a single file"));
                return Err(ExitCode::from(2));
            }
        }
    }
    match file {
        Some(file) => Ok(ImportArgs {
            file,
            as_name,
            force,
            with_deps,
        }),
        None => {
            diag::error(&format!("sbx: usage: {}", crate::help::synopsis_of(path)));
            Err(ExitCode::from(2))
        }
    }
}

/// The name an imported file is filed under: `--as`, else the source file's stem, or for the copy a
/// forced import kept the name it was kept from, so that importing the copy puts it back. It keys an
/// on-disk file, so a stem that is not usable UTF-8 is refused rather than guessed at.
pub(crate) fn imported_name(args: &ImportArgs, path: &[&str]) -> Result<String, ExitCode> {
    if let Some(name) = &args.as_name {
        return Ok(name.clone());
    }
    let kept_from = args
        .file
        .file_name()
        .and_then(|name| name.to_str()?.strip_suffix(KEPT_SUFFIX))
        .filter(|name| !name.is_empty());
    match kept_from.or_else(|| args.file.file_stem().and_then(|s| s.to_str())) {
        Some(s) => Ok(s.to_string()),
        None => {
            diag::error(&format!(
                "sbx: {}: cannot derive a name from {} — pass --as <name>",
                path.join(" "),
                diag::visible_path(&args.file)
            ));
            Err(ExitCode::from(2))
        }
    }
}

/// Point at `--as` after a refused name that came from the file: it is the one the user did not
/// choose, and `--as` chooses one.
pub(crate) fn hint_at_as_name(args: &ImportArgs) {
    if args.as_name.is_none() {
        diag::hint("       give it a usable name with `--as <name>`.");
    }
}

/// Keep the bytes a `--force` overwrite is about to drop, at `dest`, beside the file being
/// replaced.
///
/// **Owner-only, whatever the umask says**, and that is the whole reason this exists rather than a
/// `std::fs::write` at each of the three call sites. What is kept here is a verbatim copy of a
/// config sbx writes `0600` — an app profile, a bundle fragment, an egress group — carrying the
/// same `[secret]` locators and per-machine rules. Two of the three copies were being made with
/// `std::fs::write`, which creates at the umask's mode and leaves the copy `0644` under the common
/// one: the original stayed owner-only and its replacement snapshot was readable by anyone with the
/// directory.
///
/// Written to a temp and renamed, so a crash mid-write cannot leave a truncated snapshot in place
/// of the bytes it was meant to preserve — the snapshot is taken *because* the original is about to
/// go. That staging is [`crate::sandbox::atomicfile::write_atomic_mode`]'s and not a second copy of
/// it: this function once carried its own, which named the temp `.replaced-<pid>.tmp` and so gave
/// every destination in a directory the same scratch file. The mode goes on before the rename for
/// the reason that function states, and a snapshot left from an earlier overwrite keeps none of its
/// permissions, because `rename` replaces the entry rather than the inode's bits.
pub(crate) fn keep_replaced_file(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::sandbox::atomicfile::write_atomic_mode(dest, bytes, Some(0o600))
}

/// Keep `previous`, what the file `name` of `dir` held, beside it ([`keep_replaced_file`]): the copy
/// an import leaves of the file it replaces. The answer is where it is.
pub(crate) fn keep_replaced(
    dir: &Path,
    name: &str,
    previous: &[u8],
) -> (PathBuf, std::io::Result<()>) {
    let kept = dir.join(format!("{name}{KEPT_SUFFIX}"));
    let done = keep_replaced_file(&kept, previous);
    (kept, done)
}

/// What follows the name of an imported config file in the name of the copy that a forced import
/// keeps of it, beside it. Only a `*.toml` file is read as configuration, so the copy never is.
const KEPT_SUFFIX: &str = ".toml.replaced";

/// Remove the copy a forced import kept of the file `name` in `dir`, if there is one. Called from
/// every path that removes such a file: the copy belongs to it, not to the directory, and one left
/// behind would outlive it and read as one that is still there. Best-effort: a missing copy is the
/// common case, and a removal that fails must not fail the removal of the file.
pub(crate) fn drop_replaced_copy(dir: &Path, name: &str) {
    let _ = std::fs::remove_file(dir.join(format!("{name}{KEPT_SUFFIX}")));
}

/// One imported config file that a forced import replaced: the bytes that were there, and where
/// they were kept.
pub(crate) struct ReplacedFile {
    /// What the file held before the write, for the warning to say what the new one changes.
    pub(crate) previous: Vec<u8>,
    /// The copy beside it, `<name>.toml.replaced`.
    pub(crate) kept: PathBuf,
}

/// What [`install_named_file`] wrote: where it landed, and what it replaced.
pub(crate) struct Installed {
    /// The file written, `<dir>/<name>.toml`.
    pub(crate) dest: PathBuf,
    /// The previous file, when one was replaced and its bytes differed.
    pub(crate) replaced: Option<ReplacedFile>,
}

impl Installed {
    /// Warn of what `bytes`, the ones installed as the `noun` `name`, change of the file they
    /// replaced ([`replaced::warning`]), when they replaced one that held others. An overwrite is
    /// the one import that can lose something, a rule or a package added by hand on this machine.
    pub(crate) fn warn_of_what_it_replaced(&self, noun: &str, name: &str, bytes: &[u8]) {
        if let Some(previous) = &self.replaced {
            diag::warn(&replaced::warning(noun, name, previous, bytes));
        }
    }

    /// Warn of what `bytes`, the ones installed, hold that a launch will not read as written
    /// ([`crate::config::manage::import_notes`]), each command the warning recommends reaching the
    /// installed file. Said by every import, of every file it installs, once all of them are there:
    /// the file is another author's, and nothing else reads it before a launch does. The refusal
    /// among `stops` that such a warning states is taken out of them. Returns the notes warned of.
    pub(crate) fn warn_of_faults(&self, bytes: &[u8], stops: &mut Vec<String>) -> Vec<String> {
        use crate::config::manage::{Reach, Scope, import_notes};
        let reach = Reach::of(&Scope::File(self.dest.clone()), None, &self.dest);
        let notes = import_notes(&self.dest, bytes, stops);
        for note in &notes {
            diag::warn(&reach.commands_in(note));
        }
        notes
    }
}

/// What becomes of an app whose egress entries name a group nothing defines, as each import that
/// sees the reference says it: what leaving an entry out costs is the list's, and the loader stops
/// a launch on the two whose loss opens something.
pub(crate) const WITHOUT_ITS_GROUP: &str = "leaves out the entries naming what is missing: it \
     reaches less than it names, or does not launch where one is a `deny` or a reservation";

/// What a launch from the working directory read before an import, for the import to name what it
/// changes of it ([`crate::config::Introduced`]): each refusal it adds, as a bundle whose `deny`
/// entries have no table to land in under an app that uses it, or a group left short of an entry a
/// `deny` relies on, and each credential or task the load leaves out, as a secret no layer gives a
/// `header`. Only a load of the configuration the file joins sees one, and nothing else says it
/// before the launch.
pub(crate) struct LaunchesBefore {
    /// The directory and what it resolved to, or nothing when it cannot be told.
    read: Option<(PathBuf, crate::config::Resolved)>,
}

impl LaunchesBefore {
    /// Read before the import writes. The `app` whose profile is imported is read as having no
    /// refusal and nothing left out, since its import says what that app launches with, and so all
    /// of both, whether or not the profile it replaces had the same.
    pub(crate) fn read(app: Option<&str>) -> Self {
        let read = std::env::current_dir().ok().map(|cwd| {
            let mut resolved = crate::config::load(&cwd);
            if let Some(app) = app {
                resolved.apps.remove(app);
            }
            (cwd, resolved)
        });
        LaunchesBefore { read }
    }

    /// What the files now written change of it.
    pub(crate) fn introduced(&self) -> crate::config::Introduced {
        let read = self.read.as_ref();
        read.map_or_else(Default::default, |(cwd, before)| {
            crate::config::Introduced::between(before, &crate::config::load(cwd))
        })
    }

    /// Warn of each of them the notes of the files, `said`, do not give already.
    pub(crate) fn warn_of_introduced(&self, said: &[String]) {
        let introduced = self.introduced();
        let left_out = introduced.left_out_beyond(said);
        for warning in introduced.stops.iter().chain(&left_out) {
            diag::warn_config(warning);
        }
    }
}

/// Why an import of the `noun` `name` may not land at `dest`, when `dest` is a link: an import
/// replaces no link, `--force` or not, since the file the link leads to, the one the loader read,
/// would stay as it was. The refusal names the link to remove. `None` when `dest` is no link.
pub(crate) fn link_in_the_way(dest: &Path, noun: &str, name: &str) -> Option<String> {
    let target = crate::config::manage::link_at(dest)?;
    Some(format!(
        "the {noun} '{name}' at {} is a link to {}: an import does not replace a link, which \
         would leave the file it leads to as it was — remove the link to import here (`rm {}`), \
         or change that file where it is kept",
        diag::visible_path(dest),
        diag::visible_path(&target),
        crate::config::manage::path_word(dest)
    ))
}

/// Install `bytes` as `<dir>/<name>.toml` — the write behind `sbx app import`, `sbx bundle import`
/// and `sbx net groups import`. The three differ only in the directory they write to and in what a
/// message calls the file, so the write itself has one definition; `noun` is that word.
///
/// A link at `<dir>/<name>.toml` is refused, `force` or not ([`link_in_the_way`]). An existing file
/// is refused unless `force`. With `force`, the previous bytes are kept beside it as
/// `<name>.toml.replaced` BEFORE it is replaced, so a per-machine setting the incoming file no
/// longer carries survives the overwrite; identical bytes keep nothing, since a re-import that
/// changes nothing has nothing to keep. Every failure refuses before writing — including a previous
/// file that cannot be READ, because dropping what sbx could not look at is the one outcome the
/// copy exists to prevent.
///
/// The incoming bytes are on the disk before the previous ones are kept. They may come from that
/// very copy, which the user is putting back: a disk that does not take them leaves it as it was.
///
/// The file name `<name>.toml` must be one plain component of `dir`, whatever each caller's own
/// name check allows: a separator or an absolute form would make the `join` write outside it.
pub(crate) fn install_named_file(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    force: bool,
    noun: &str,
) -> Result<Installed, ExitCode> {
    let file = format!("{name}.toml");
    if !crate::sandbox::gc::is_safe_tree_id(&file) {
        diag::error(&format!(
            "sbx: the {noun} name `{}` is not a plain file name — nothing was written",
            diag::visible(name)
        ));
        return Err(ExitCode::from(2));
    }
    let dest = dir.join(file);
    // Before the check below, which reads through a link and calls one that leads nowhere no file.
    if let Some(refused) = link_in_the_way(&dest, noun, name) {
        diag::error(&format!("sbx: {refused}"));
        return Err(ExitCode::FAILURE);
    }
    if dest.exists() && !force {
        diag::error(&format!(
            "sbx: the {noun} '{name}' already exists at {} (use --force to overwrite)",
            diag::visible_path(&dest)
        ));
        return Err(ExitCode::FAILURE);
    }
    let previous = match std::fs::read(&dest) {
        Ok(previous) if previous != bytes => Some(previous),
        // Same bytes: a re-import that changes nothing has nothing to keep.
        Ok(_) => None,
        // No previous file: this is an import, not an overwrite.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            diag::error(&format!(
                "sbx: cannot read the {noun} being replaced at {}: {e} — nothing was overwritten",
                diag::visible_path(&dest)
            ));
            return Err(ExitCode::FAILURE);
        }
    };
    let mut replaced = None;
    let mut unkept = None;
    let keep = |_: &Path| {
        let Some(previous) = previous else {
            return Ok(());
        };
        let (kept, done) = keep_replaced(dir, name, &previous);
        if done.is_err() {
            unkept = Some(kept);
        } else {
            replaced = Some(ReplacedFile { previous, kept });
        }
        done
    };
    let mode = Some(0o600);
    let written = crate::sandbox::atomicfile::write_atomic_checked(&dest, bytes, mode, keep);
    if let Err(e) = written {
        diag::error(&match unkept {
            Some(kept) => format!(
                "sbx: cannot keep the {noun} being replaced at {}: {e} — nothing was overwritten",
                diag::visible_path(&kept)
            ),
            None => format!("sbx: cannot write {}: {e}", diag::visible_path(&dest)),
        });
        return Err(ExitCode::FAILURE);
    }
    Ok(Installed { dest, replaced })
}

/// Refuse `name` as an app `resolved` does not declare, at the exit every verb gives a name that
/// names nothing: the apps that are declared are listed, or none is said to be, which is what
/// separates a misspelled name from the wrong directory.
///
/// What the load warned of comes first. It drops a profile or a config file it cannot read, and an
/// app declared there reads as undeclared, so the refusal alone would deny a file the user can see.
pub(crate) fn refuse_unknown_app(
    verb: &str,
    name: &str,
    resolved: &crate::config::Resolved,
) -> ExitCode {
    for w in &resolved.warnings {
        diag::warn_config(w);
    }
    diag::error(&format!("sbx: {verb}: no app named {name:?}"));
    let declared: Vec<&str> = resolved.apps.keys().map(String::as_str).collect();
    if declared.is_empty() {
        diag::error("sbx: no apps are declared for this directory");
    } else {
        diag::error(&format!("sbx: declared apps: {}", declared.join(", ")));
    }
    ExitCode::from(2)
}

/// Fold a name repeated in one multi-name removal (`sbx app rm`, `sbx bundle rm`, `sbx plugins rm`,
/// `sbx projects rm`) down to a single removal, keeping the order the user typed. Without this the
/// second pass over a name finds nothing left to remove and reports a phantom failure over work
/// that in fact succeeded.
pub(crate) fn dedupe_names(names: &mut Vec<&str>) {
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| seen.insert(*name));
}

/// The portable file a `use` or `@<name>` reference most likely came from, when the imported file
/// was taken from a catalogue laid out as siblings — `…/app/<x>.toml` beside `…/bundle/<x>.toml`
/// and `…/net-groups/<x>.toml`, the layout this repository ships its examples in.
///
/// The path is returned **only** when the file parses as that kind of fragment *and* declares the
/// missing name. The filename alone proves nothing: sbx owns no such layout (both exports write to
/// stdout or `--out`), and an app profile is a sibling with the *same stem* as its bundle, so a
/// name-only guess would happily point at the profile that was just imported. Naming a file that
/// would not work is the defect this message exists to remove, reintroduced one line later.
///
/// A source with no grandparent — a bare filename, `./x.toml` — yields `None` and the caller keeps
/// the generic wording. The candidate is built by walking up and is never canonicalized, so what is
/// printed is a path the user can retype as-is.
///
/// The name is the imported file's to choose, so `<name>.toml` is read only when it is one plain
/// component of that sibling directory: a separator or an absolute form would point the read
/// anywhere on disk.
pub(crate) fn fragment_beside<T>(
    src: &std::path::Path,
    dir: &str,
    name: &str,
    read: impl Fn(&std::path::Path) -> Result<std::collections::BTreeMap<String, T>, String>,
) -> Option<PathBuf> {
    let file = format!("{name}.toml");
    if !crate::sandbox::gc::is_safe_tree_id(&file) {
        return None;
    }
    let candidate = src.parent()?.parent()?.join(dir).join(file);
    read(&candidate)
        .ok()?
        .contains_key(name)
        .then_some(candidate)
}

/// A reference an imported file names that nothing on this machine declares, paired with the
/// sibling file that would declare it when [`fragment_beside`] found one.
///
/// One type for both kinds of reference (a bundle named in `use`, a group named in an egress list)
/// because both have two consumers: the warnings render it, and `sbx app import --with-deps` acts
/// on it. Kept apart, the filter that decides what "missing" means would exist twice inside one
/// command, and a change to the message side would not be felt by the side that writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MissingRef {
    pub(crate) name: String,
    pub(crate) file: Option<PathBuf>,
}

/// The entries of `referenced` that `declared` does not carry, each once and paired with the
/// sibling file that declares it. Caller order is preserved: a profile's `use` is authored order,
/// and may name a bundle twice.
pub(crate) fn missing_refs<D, T>(
    referenced: &[String],
    declared: &std::collections::BTreeMap<String, D>,
    src: &std::path::Path,
    dir: &str,
    read: impl Fn(&std::path::Path) -> Result<std::collections::BTreeMap<String, T>, String>,
) -> Vec<MissingRef> {
    let mut seen = std::collections::BTreeSet::new();
    referenced
        .iter()
        .filter(|name| !declared.contains_key(*name) && seen.insert(*name))
        .map(|name| MissingRef {
            name: name.clone(),
            file: fragment_beside(src, dir, name, &read),
        })
        .collect()
}

/// The names of `missing`, each behind `prefix` (`@` for a group), joined for a warning.
///
/// A name is the imported file's to spell, line feed included, and a warning keeps line breaks, so
/// each is written the way [`crate::diag::visible`] writes it: one in a name cannot start a line
/// that reads as sbx's own.
pub(crate) fn missing_names(missing: &[MissingRef], prefix: &str) -> String {
    missing
        .iter()
        .map(|m| format!("{prefix}{}", crate::diag::visible(&m.name)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The remedy clause for a set of undeclared references: one backticked `sbx <verb> <file>` per
/// name when **every** file resolved, and the generic `<file>` placeholder otherwise.
///
/// All-or-nothing on purpose. A partial list reads as the whole remedy — the user runs the two
/// commands they were given and is left with a third reference still undeclared, having been told
/// nothing about it. One unresolved name therefore returns the whole clause to the generic form,
/// which states the shape of what is missing without implying it is exhaustive.
pub(crate) fn import_remedy(verb: &str, missing: &[MissingRef]) -> String {
    if missing.iter().any(|m| m.file.is_none()) {
        return format!("`sbx {verb} <file>`");
    }
    missing
        .iter()
        .filter_map(|m| m.file.as_ref())
        .map(|p| format!("`sbx {verb} {}`", crate::config::manage::path_word(p)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Refuse a `=value` suffix on a flag that takes none, naming it and printing `path`'s usage.
///
/// `None` when the token is not one of `valueless` or carries no suffix, so the caller dispatches
/// it as usual.
///
/// Both launch parsers dispatch on [`crate::flag_name`], which strips a `=value` suffix so that
/// `--config` and `--config=x` reach one arm. That is right for the value-taking flags and wrong
/// for the pure booleans: stripped of its suffix, `--detach=false` is indistinguishable from a bare
/// `--detach`, and the flag a caller spelled `false` switched the posture on. The CLI teaches the
/// inline spelling elsewhere — `--gpu[=true|false]`, `--audio` and `--dbus` are optional-value
/// booleans — so a script that writes every flag as `--name=value` arrives here, and a posture flag
/// that means the opposite of what it says is exactly the silent mis-launch the launch parsers
/// exist to prevent.
///
/// The help flags are deliberately not passed in: a page shown for `--help=x` misleads nobody,
/// while these decide how the workload runs.
pub(crate) fn refuse_flag_value(
    raw: &OsStr,
    valueless: &[&str],
    path: &[&str],
) -> Option<ExitCode> {
    use std::os::unix::ffi::OsStrExt;
    let flag = crate::flag_name(raw)?;
    if !raw.as_bytes().contains(&b'=') || !valueless.contains(&flag) {
        return None;
    }
    diag::error(&format!("sbx: `{flag}` takes no value"));
    errln!("sbx: usage: {}", crate::help::synopsis_of(path));
    Some(ExitCode::from(2))
}

/// The pure booleans `sbx run` reads before the command, which therefore take no `=value`.
const RUN_VALUELESS_FLAGS: &[&str] = &["--detach", "--observe"];

/// What parsing the head of a `sbx run` line yielded: the command to launch, and the sbx flags
/// that preceded it.
struct RunLaunch {
    cmd: Vec<OsString>,
    detach: bool,
    observe: bool,
    cli: crate::config::CliOverrides,
}

/// Parse the leading sbx flags of `sbx run`, leaving the command itself in [`RunLaunch::cmd`].
///
/// The head carries `--detach` to run in the background, `--observe` for the exec feed, a one-shot
/// override (the whole-schema `--config <toml|@file>` and the typed `--env`/`--net`/`--gui`/
/// `--nixpkgs`/`--bind`/`--limit`/`--package`, each repeatable), `--help`/`-h` for this command's
/// page, and an optional `--` separating sbx's arguments from the command's. The `--` is consumed
/// before scanning the command, so `sbx run -- --detach` (or `-- --help`) runs the literal
/// argument.
///
/// A flag sbx does not know is refused rather than taken for the command: the cage would start,
/// tools installed and services up, to run a program of that name, and a misspelled `--detach`
/// would run its workload in the foreground of nothing. The refusal says what `--` is for, the way
/// to run a command whose name does begin with a dash.
///
/// Kept apart from the dispatch arm so the head rules are unit-tested without launching a cage, the
/// way [`app`]'s launch parser is — the two read the same flag grammar and must not drift. `Err`
/// carries the code the caller returns, which for a help flag is a success.
fn parse_run_launch(mut cmd: Vec<OsString>) -> Result<RunLaunch, ExitCode> {
    let mut detach = false;
    let mut observe = false;
    let mut cli = crate::config::CliOverrides::default();
    // The loop turns on the flag *name*, owned, so the token's own bytes stay available to the
    // refusal below and to the value parsers, which take paths. Reading the whole token as text
    // here ended the loop on the first argument that was not — handing a dropped `--net=<bytes>`
    // on as the command instead of refusing it.
    while let Some(first) = cmd.first() {
        let Some(name) = crate::flag_name(first).map(str::to_string) else {
            if names_a_flag(first) {
                return Err(unknown_run_flag(first));
            }
            break;
        };
        if let Some(code) = refuse_flag_value(&cmd[0], RUN_VALUELESS_FLAGS, &["run"]) {
            return Err(code);
        }
        match name.as_str() {
            "--detach" => {
                detach = true;
                cmd.remove(0);
            }
            "--observe" => {
                observe = true;
                cmd.remove(0);
            }
            "--help" | "-h" => return Err(crate::help::show(&["run"])),
            "--" => {
                cmd.remove(0);
                break;
            }
            // A one-shot override flag, or the start of the command.
            _ => match crate::take_override_flag(&mut cmd, &mut cli, "run") {
                Some(Ok(())) => {}
                Some(Err(c)) => return Err(c),
                None if names_a_flag(&cmd[0]) => return Err(unknown_run_flag(&cmd[0])),
                None => break,
            },
        }
    }
    Ok(RunLaunch {
        cmd,
        detach,
        observe,
        cli,
    })
}

/// Whether `token` is written as a flag: a dash with something after it.
fn names_a_flag(token: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    matches!(token.as_bytes(), [b'-', _, ..])
}

/// Refuse the flag `token` leading the arguments of `sbx run`, which knows none by that name.
///
/// `--app` is one the config verbs take, so it is sent to the verb that launches an app.
fn unknown_run_flag(token: &OsStr) -> ExitCode {
    let flag = diag::visible_path(Path::new(token));
    diag::error(&format!("sbx: run: unknown flag `{flag}`"));
    if crate::flag_name(token) == Some("--app") {
        diag::error("       `sbx app run <name>` launches an app.");
    }
    diag::error("       a command whose name begins with a dash goes after `--`.");
    diag::error("       run `sbx help run` for usage.");
    ExitCode::from(2)
}

/// Route a resolved command name to its handler. `main` has already peeled off the help paths
/// (`sbx --help`, `sbx <cmd> --help`) and the no-command usage error, so every name that reaches
/// here is a concrete command plus its remaining arguments; each family owns its parsing from this
/// point. The shared leading-flag helpers (`flag_name`/`take_override_flag`/`build_override`) and
/// the standalone `path` verb live at the crate root, reached via `crate::`.
pub(crate) fn dispatch(name: &str, rest: Vec<OsString>) -> ExitCode {
    // On the first interactive launch of an eligible host, an empty data directory adopts a storage
    // volume, once, and a full one is pointed at `sbx storage migrate`. Silent and immediate in
    // every other case — a non-launch verb, a non-terminal (so an agent, a pipe or CI never meets
    // it), an override already set, a host already using a volume, one already settled, or an
    // ineligible host.
    storage::maybe_settle_on_launch(name, &rest);
    match name {
        // Internal: the network-namespace holder. Runs host-side (never in the cage): forks a
        // configurer, then execs the real `bwrap …` command, which waits while the configurer
        // joins the network namespace bwrap created and adds a black-hole `dummy0` interface so an
        // in-cage browser reports itself online, and the capture tap when one is wired. Never
        // invoked by a user directly. `rest` is `[bwrap, bwrap-args…]`; it never returns.
        "__netns-holder" => crate::sandbox::run_holder(&rest),
        // Internal: the transparent-capture tap. Started by the holder's configurer in the cage's
        // network namespace (host mount/pid namespaces kept), it answers the cage's DNS with synthetic
        // addresses and hands every redirected connection to the same host proxy, named. Never
        // invoked by a user directly, so it carries no page of its own. `rest` is
        // `[<egress socket path>]`; it never returns.
        "__net-tap" => crate::sandbox::run_tap(&rest),
        // Internal: the egress proxy. Started by a launch inside a cage of its own (no network, no
        // host filesystem but the read-only userland), it serves the cage's egress socket and asks
        // the launch for every upstream connection over the link it is handed. Never invoked by a
        // user directly, so it carries no page of its own. `rest` is `[<link descriptor>]`.
        "__proxy" => crate::sandbox::run_proxy(&rest),
        // Internal: the mask keeper. Started by a launch beside its cage, it joins the cage's mount
        // namespace and lays an `[fs]` mask again when the host replaced the file it was on. Never
        // invoked by a user directly, so it carries no page of its own. It takes no argument: what
        // it looks after comes on its standard input. It never returns.
        "__mask-keeper" => crate::sandbox::run_keeper(),
        // Internal: one layer of a `distro` image, applied in a cage of its own (no network, and
        // nothing of the host but the read-only userland and the tree being assembled). Started by
        // a provision, once per layer, with the layer on its standard input. Never invoked by a
        // user directly, so it carries no page of its own. `rest` is
        // `[<media type>, <bytes spent>, <entries spent>]`.
        "__unpack" => crate::sandbox::run_unpack(&rest),
        // Internal: the namespace and transparent-capture probe, run by `doctor` and by a launch
        // before it chooses the netns holder. Starts a throwaway bwrap, joins its network
        // namespace the way the holder does and, given an `nft`, tries to install the redirect
        // rules in it, so the answer is a measurement rather than an inference about the kernel. A
        // subcommand because neither caller can `setns` itself. Never invoked by a user directly,
        // so it carries no page of its own. `rest` is `[<bwrap path>]` or
        // `[<bwrap path>, <nft path>]`; it never returns.
        "__net-probe" => crate::sandbox::run_probe(&rest),
        // Internal: the oracle the emitted completion scripts call on every completion
        // request. Answers with the candidates for the words typed so far and nothing
        // else — never invoked by a user directly, so it carries no page of its own.
        "__complete" => completion::complete_cmd(&rest),
        "completion" => completion::completion_cmd(&rest),
        // The version of this build, and the release it was published as when it was. `--version`
        // and `-V` reach here too: `main` resolves both to this verb, so the three spellings are
        // one implementation and one page.
        "version" => match reject_extra(&["version"], &rest) {
            Err(code) => code,
            Ok(()) => {
                outln!("{}", crate::release::version_line());
                ExitCode::SUCCESS
            }
        },
        "doctor" => {
            let (json, rest) = crate::split_json_flag(&rest);
            match reject_extra(&["doctor"], &rest) {
                Err(code) => code,
                Ok(()) => doctor::doctor(json),
            }
        }
        "session" | "sessions" => session::session_cmd(&rest),
        "trust" => trust::trust_cmd(rest),
        "untrust" => trust::untrust_cmd(rest),
        "config" => config::config_cmd(&rest),
        "web" => web::web_cmd(&rest),
        "upgrade" => upgrade::upgrade_cmd(&rest),
        "gc" => gc::run(&rest),
        "projects" | "project" => projects::projects_cmd(&rest),
        "storage" => storage::storage_cmd(&rest),
        "store" => store::store_cmd(&rest),
        "path" => crate::path_cmd(&rest),
        "run" => match parse_run_launch(rest) {
            Err(code) => code,
            Ok(launch) => match crate::build_override(&launch.cli) {
                Err(code) => code,
                Ok(ov) => crate::sandbox::run(launch.cmd, launch.detach, launch.observe, ov),
            },
        },
        "mise" => {
            // A passthrough, so a help flag is only sbx's when it leads: `sbx mise --help`
            // shows sbx's page, while `sbx mise help` (and any later `--help`) reaches the
            // in-cage mise's own help.
            if matches!(rest.first().and_then(|a| a.to_str()), Some("--help" | "-h")) {
                return crate::help::show(&["mise"]);
            }
            crate::sandbox::run_mise(rest)
        }
        "app" => app::app_cmd(&rest),
        "search" => search::run(&rest),
        "test" => test::test_cmd(&rest),
        "bundle" => bundle::bundle_cmd(&rest),
        "net" => net::net_cmd(&rest),
        "ssh-agent" => sshagent::ssh_agent_cmd(&rest),
        "proc" => proc::proc_cmd(&rest),
        "fs" => fs::fs_cmd(&rest),
        "logs" | "log" => logs::run_merged(&rest),
        "task" | "tasks" => task::task_cmd(&rest),
        "secret" | "secrets" => secret::secret_cmd(&rest),
        "plugins" => plugins::plugins_cmd(&rest),
        other => refuse_command(OsStr::new(other)),
    }
}

/// Refuse the command `name`, which sbx does not have, with a pointer to the ones it has.
pub(crate) fn refuse_command(name: &OsStr) -> ExitCode {
    diag::error(&unknown_command(name));
    diag::hint("Run `sbx --help` for the list of commands.");
    ExitCode::from(2)
}

/// The refusal for a command name sbx does not have, with the name as typed made visible: it is
/// echoed back from argv, and a newline in it would print as a line sbx never wrote. One that is
/// not UTF-8 is named by its debug form, as [`unknown_subcommand`] names a word.
fn unknown_command(name: &OsStr) -> String {
    match name.to_str() {
        Some(word) => format!("sbx: unknown command '{}'", diag::visible(word)),
        None => format!("sbx: unknown command {name:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        OneName, dedupe_names, draw_frame, keep_replaced_file, one_name, parse_one_name,
        parse_run_launch,
    };
    use std::ffi::OsString;
    use std::path::PathBuf;

    /// The rows a terminal `columns` wide shows once it has read `drawn`: the sequences a frame is
    /// made of, and nothing else.
    fn screen(drawn: &str, columns: usize) -> Vec<String> {
        let mut cells = vec![vec![' '; columns]; 12];
        let (mut row, mut column) = (0, 0);
        let mut rest = drawn;
        while let Some(c) = rest.chars().next() {
            if let Some(after) = rest
                .strip_prefix("\x1b[?2026h")
                .or_else(|| rest.strip_prefix("\x1b[?2026l"))
            {
                rest = after;
            } else if let Some(after) = rest.strip_prefix("\x1b[H") {
                (row, column) = (0, 0);
                rest = after;
            } else if let Some(after) = rest.strip_prefix("\x1b[J") {
                cells[row][column..].fill(' ');
                cells[row + 1..].iter_mut().for_each(|r| r.fill(' '));
                rest = after;
            } else {
                assert_ne!(c, '\x1b', "not a sequence of a frame: {rest:?}");
                rest = &rest[c.len_utf8()..];
                if c == '\n' || column == columns {
                    (row, column) = (row + 1, 0);
                }
                if c != '\n' {
                    cells[row][column] = c;
                    column += 1;
                }
            }
        }
        cells
            .iter()
            .map(|r| r.iter().collect::<String>().trim_end().to_string())
            .collect()
    }

    /// A frame shows its own rows and nothing of the one before, whose lines were longer, folded
    /// over more rows, and more numerous.
    #[test]
    fn a_frame_leaves_nothing_of_the_one_it_replaces() {
        let frame = |body: &str| {
            let mut out = Vec::new();
            draw_frame(&mut out, "header", body).expect("a frame drawn in memory");
            String::from_utf8(out).expect("a frame is text")
        };
        let before = frame(&format!(
            "{}\nGET https://b.test/archive\nmore\n",
            "o".repeat(50)
        ));
        let after = frame(&format!("{}\nGET https://a.test/x\n", "w".repeat(35)));
        assert_eq!(
            screen(&format!("{before}{after}"), 30),
            screen(&after, 30),
            "the second frame alone is on the screen"
        );
        assert_eq!(screen(&after, 30)[3], "GET https://a.test/x");
        // From the first cell, an erasure is what tmux files the whole screen away for.
        assert!(!after.contains("\x1b[H\x1b[J"), "{after:?}");
    }

    /// A refused token is named by its debug form on the refusal's line, one that is not UTF-8 and
    /// one holding a line separator included, and the verb's usage line follows.
    #[test]
    fn an_unexpected_argument_is_named_before_the_usage() {
        use std::os::unix::ffi::OsStrExt as _;

        for (token, named) in [
            (std::ffi::OsStr::new("--zzz"), r#""--zzz""#),
            (std::ffi::OsStr::from_bytes(b"-\xff"), r#""-\xFF""#),
            (std::ffi::OsStr::new("a\u{2028}b"), r#""a\u{2028}b""#),
        ] {
            let said = super::unexpected_argument(token, &["net", "rules"]);
            let lines: Vec<&str> = said.lines().collect();
            assert_eq!(lines.len(), 2, "{said}");
            assert_eq!(lines[0], format!("unexpected argument {named}"), "{said}");
            assert!(lines[1].starts_with("sbx: usage: sbx net rules "), "{said}");
        }
    }

    /// A value an option refuses as another option is named as typed, a line break in it written
    /// out rather than starting a line that reads as sbx's.
    #[test]
    fn a_value_refused_as_an_option_is_named_written_out() {
        let forged = "sbx: note: forged";
        let value = OsString::from(format!("-x\n{forged}"));
        let said = super::option_os(Some(&value), "--app", "an app name").unwrap_err();
        assert!(
            said.contains("is an option") && !said.lines().any(|line| line.starts_with(forged)),
            "{said}"
        );
    }

    /// Two snapshots taken at once are two files, and each holds its own bytes.
    ///
    /// The staging this delegates to names its temp after the destination. The copy it replaced
    /// named it `.replaced-<pid>.tmp`, which every destination in a directory shared, so two
    /// snapshots in flight wrote into one inode and one of them renamed it away from under the
    /// other. The overwrite that these snapshots precede is the reason the case matters: the
    /// original is about to go, and a snapshot that lost the race is the copy that no longer
    /// exists.
    #[test]
    fn two_snapshots_in_one_directory_keep_their_own_bytes() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("kept");
        std::fs::create_dir_all(&dir).unwrap();
        let one = dir.join("profile-one.toml.replaced");
        let two = dir.join("profile-two.toml.replaced");
        let a = vec![b'a'; 512 * 1024];
        let b = vec![b'b'; 512 * 1024];

        for round in 0..16 {
            std::thread::scope(|s| {
                let first = s.spawn(|| keep_replaced_file(&one, &a));
                let second = s.spawn(|| keep_replaced_file(&two, &b));
                for (which, r) in [("one", first.join()), ("two", second.join())] {
                    let r = r.expect("snapshot thread");
                    assert!(r.is_ok(), "round {round}, snapshot {which}: {r:?}");
                }
            });
            assert_eq!(std::fs::read(&one).unwrap(), a, "round {round}");
            assert_eq!(std::fs::read(&two).unwrap(), b, "round {round}");
        }

        // Owner-only, which is the reason this function exists rather than a `std::fs::write`.
        use std::os::unix::fs::PermissionsExt as _;
        for kept in [&one, &two] {
            assert_eq!(
                std::fs::metadata(kept).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                kept.display()
            );
        }
    }

    /// `--detach` and `--observe` decide how the workload runs, so a `=value` suffix has to be
    /// refused rather than stripped. `flag_name` exists so that `--config` and `--config=x` reach
    /// one arm; a pure boolean run through it loses its value, and `sbx run --detach=false npm test`
    /// launched detached — the terminal returning at once, the output going to a log file, and the
    /// command's exit status never reaching the caller: the opposite of what was asked for.
    #[test]
    fn a_valueless_run_flag_refuses_a_value_rather_than_switching_itself_on() {
        let v = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };

        // The bare spellings still set the posture and leave the command untouched.
        let l = parse_run_launch(v(&["--detach", "--observe", "npm", "test"])).unwrap();
        assert_eq!((l.detach, l.observe), (true, true));
        assert_eq!(l.cmd, v(&["npm", "test"]));

        // The `=value` spellings are usage errors, whatever the value says — including the one
        // that agrees with the bare flag, since accepting `=true` would teach the spelling that
        // silently inverts as `=false`.
        for bad in [
            v(&["--detach=false", "npm", "test"]),
            v(&["--detach=true", "npm", "test"]),
            v(&["--observe=false", "npm", "test"]),
        ] {
            assert!(parse_run_launch(bad.clone()).is_err(), "{bad:?}");
        }

        // A value-taking flag keeps the inline form — that is what `flag_name` is for — and a
        // token after `--` stays the command's.
        let l = parse_run_launch(v(&["--env=A=1", "--", "--detach=false"])).unwrap();
        assert_eq!(l.cli.env, vec!["A=1".to_string()]);
        assert!(!l.detach);
        assert_eq!(l.cmd, v(&["--detach=false"]));
    }

    /// A leading token written as a flag that `run` does not know is refused, whatever precedes it
    /// and in either spelling, instead of being run as the command. A lone dash and what follows
    /// the command, or a `--`, stay the command's.
    #[test]
    fn an_unknown_run_flag_is_refused_rather_than_run() {
        use std::os::unix::ffi::OsStringExt as _;
        let v = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };
        for bad in [
            v(&["--app", "claude"]),
            v(&["--detatch", "npm", "test"]),
            v(&["-d", "npm"]),
            v(&["--bogus=1", "npm"]),
            v(&["--observe", "--net=none", "--bogus", "npm"]),
            vec![OsString::from_vec(b"-\x80".to_vec()), OsString::from("npm")],
        ] {
            assert!(parse_run_launch(bad.clone()).is_err(), "{bad:?}");
        }
        for (args, cmd) in [
            (v(&["--", "--app", "claude"]), v(&["--app", "claude"])),
            (v(&["npm", "--app"]), v(&["npm", "--app"])),
            (v(&["--observe", "npm", "-x"]), v(&["npm", "-x"])),
            (v(&["-"]), v(&["-"])),
        ] {
            assert_eq!(parse_run_launch(args.clone()).unwrap().cmd, cmd, "{args:?}");
        }
    }

    /// The launch parser reads each leading token to decide what it is, and it read the whole
    /// token as text. A flag whose *value* is bytes — `--bind` takes a path, and on Linux a path is
    /// bytes — then ended the loop instead of being refused: the flag was handed on as the command
    /// and the override vanished. Measured before the fix, `sbx run --net=<bytes> true` ran as far
    /// as starting the egress proxy without a word about `--net`, which is a different confinement
    /// than the one asked for.
    ///
    /// The unit test on `take_override_flag` cannot see this: the gate it pins was never reached
    /// from here. This one asks the question through the parser the binary actually calls, which
    /// is the only place the two halves — recognizing the flag, and refusing its value — meet.
    #[test]
    fn a_run_override_whose_value_is_not_text_ends_the_launch_rather_than_the_loop() {
        use std::os::unix::ffi::OsStringExt;
        let with_bytes = |flag: &str| -> Vec<OsString> {
            let mut token = OsString::from(flag);
            token.push(OsString::from_vec(vec![0x80]));
            vec![token, OsString::from("true")]
        };
        // One per parsing path: a value-taking flag, a path-taking one, and an optional-value
        // boolean — the boolean is the one the fix newly reaches, and it must not read a value it
        // cannot parse as the bare flag's `true`.
        for flag in ["--net=", "--bind=", "--gpu="] {
            assert!(
                parse_run_launch(with_bytes(flag)).is_err(),
                "`{flag}<bytes>` must be a usage error, not an override dropped in silence"
            );
        }

        // The witness: the same flags with text values still parse, and the command survives them.
        let l = parse_run_launch(vec![
            OsString::from("--net=none"),
            OsString::from("--gpu=false"),
            OsString::from("true"),
        ])
        .unwrap();
        assert_eq!(l.cli.net, vec!["none".to_string()]);
        assert_eq!(l.cli.gpu, vec!["false".to_string()]);
        assert_eq!(l.cmd, vec![OsString::from("true")]);
    }

    #[test]
    fn dedupe_names_keeps_the_first_of_each_in_order() {
        let mut names = vec!["demo-tool", "demo-app", "demo-tool", "demo-app", "demo-svc"];
        dedupe_names(&mut names);
        assert_eq!(names, vec!["demo-tool", "demo-app", "demo-svc"]);
    }

    /// A `read` stand-in for [`super::fragment_beside`]: a file that always parses, declaring
    /// exactly `names`.
    ///
    /// It must **succeed regardless of the path**, or the two things the gate distinguishes — the
    /// file is not that kind of fragment, versus it is but declares something else — collapse into
    /// one, and the `contains_key` half of the gate becomes untestable here. (An earlier version of
    /// this fake keyed off the path's stem and did exactly that: deleting the `contains_key` check
    /// left this test green.)
    fn declaring(
        names: &'static [&'static str],
    ) -> impl Fn(&std::path::Path) -> Result<std::collections::BTreeMap<String, ()>, String> {
        move |_: &std::path::Path| Ok(names.iter().map(|n| ((*n).to_string(), ())).collect())
    }

    #[test]
    fn a_sibling_is_named_only_when_the_file_backs_the_reference() {
        let src = std::path::Path::new("examples/app/demo-app.toml");
        // The catalogue layout: the reference resolves to the sibling directory, printed as a path
        // the reader can retype — not a `..` walk, and not canonicalized against this machine.
        assert_eq!(
            super::fragment_beside(src, "bundle", "demo-app", declaring(&["demo-app"])),
            Some(PathBuf::from("examples/bundle/demo-app.toml")),
        );
        // The counter-case that decides the gate: a file IS there at the guessed path, but it does
        // not declare the name. Naming it would send the reader to a command that changes nothing.
        assert_eq!(
            super::fragment_beside(src, "bundle", "demo-app", declaring(&["other-thing"])),
            None,
        );
        // Not that kind of fragment at all — an app profile sitting where a bundle was guessed.
        assert_eq!(
            super::fragment_beside(src, "bundle", "demo-app", |_: &std::path::Path| Err::<
                std::collections::BTreeMap<String, ()>,
                _,
            >(
                "no [bundle] table".to_string()
            )),
            None,
        );
        // A relative source keeps its own root, so the suggestion stays retypable from where the
        // user stands: `app/x.toml` implies `bundle/x.toml` beside it, not an absolute path.
        assert_eq!(
            super::fragment_beside(
                std::path::Path::new("app/demo-app.toml"),
                "bundle",
                "demo-app",
                declaring(&["demo-app"])
            ),
            Some(PathBuf::from("bundle/demo-app.toml")),
        );
        // A bare filename has no directory structure to imply a catalogue at all — there is nothing
        // to walk up to. Fail closed to the generic wording rather than guess a sibling of the cwd.
        assert_eq!(
            super::fragment_beside(
                std::path::Path::new("demo-app.toml"),
                "bundle",
                "demo-app",
                declaring(&["demo-app"])
            ),
            None,
        );
    }

    /// A reference is the imported file's own text, so a name that walks out of the sibling
    /// directory is no sibling: nothing is read, and the generic wording stands.
    #[test]
    fn a_reference_that_is_not_a_plain_name_reads_nothing() {
        let src = std::path::Path::new("examples/app/demo-app.toml");
        for name in ["../../etc/passwd", "/etc/passwd", "a/b"] {
            let read =
                |p: &std::path::Path| -> Result<std::collections::BTreeMap<String, ()>, String> {
                    panic!("{name:?} read {}", p.display())
                };
            assert_eq!(
                super::fragment_beside(src, "bundle", name, read),
                None,
                "{name:?}"
            );
        }
        // The dot names stay file names once suffixed, so they are still looked up.
        assert_eq!(
            super::fragment_beside(src, "bundle", "..", declaring(&[".."])),
            Some(PathBuf::from("examples/bundle/...toml")),
        );
    }

    /// The write behind the three import verbs stays inside its directory whatever name it is
    /// handed, and a refused name writes nothing anywhere.
    #[test]
    fn an_installed_file_never_lands_outside_its_directory() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("bundles");
        std::fs::create_dir(&dir).unwrap();
        for name in ["../escape", "/abs/escape", "a/b"] {
            assert!(
                super::install_named_file(&dir, name, b"x", true, "bundle").is_err(),
                "{name:?}"
            );
        }
        assert!(!base.path().join("escape.toml").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        // `..` is a name the bundle and group checks accept, and `...toml` is a file in `dir`.
        let installed = super::install_named_file(&dir, "..", b"x", false, "bundle")
            .unwrap_or_else(|_| panic!("`..` files as `...toml`"));
        assert_eq!(installed.dest, dir.join("...toml"));
    }

    /// The test the one below runs in a process of its own.
    const FULL_DISK: &str = concat!(module_path!(), "::put_a_copy_back_on_a_disk_that_is_full");

    /// The copy an overwrite kept is put back by importing it, and that import keeps the file in
    /// place where the copy is. One that cannot be written leaves the copy as it was. In a process
    /// of its own, whose limit on the size of a file stands in for a disk that is full.
    #[test]
    fn a_copy_that_cannot_be_put_back_is_still_there() {
        let ran = crate::testutil::run_alone(FULL_DISK);
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    /// The process [`a_copy_that_cannot_be_put_back_is_still_there`] runs.
    #[test]
    #[ignore = "run in a process of its own by a_copy_that_cannot_be_put_back_is_still_there"]
    fn put_a_copy_back_on_a_disk_that_is_full() {
        crate::testutil::when_run_alone(|dir| {
            let dir = std::path::Path::new(dir);
            let (dest, kept) = (dir.join("demo.toml"), dir.join("demo.toml.replaced"));
            let wanted = vec![b'#'; 4096];
            std::fs::write(&dest, "gpu = true\n")?;
            std::fs::write(&kept, &wanted)?;
            let mut started = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut started) },
                0
            );
            // SAFETY: a write past the limit is an error once its signal is ignored.
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
            let limit = |rlim_cur| {
                let limit = libc::rlimit {
                    rlim_cur,
                    ..started
                };
                // SAFETY: `setrlimit` reads the one `rlimit` it is handed.
                unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }
            };
            assert_eq!(limit(1024), 0, "{}", std::io::Error::last_os_error());
            assert!(super::install_named_file(dir, "demo", &wanted, true, "bundle").is_err());
            assert_eq!(std::fs::read(&kept)?, wanted);
            assert_eq!(std::fs::read(&dest)?, b"gpu = true\n");
            assert_eq!(
                std::fs::read_dir(dir)?.count(),
                2,
                "no temporary file is left"
            );

            assert_eq!(limit(started.rlim_cur), 0);
            let done = super::install_named_file(dir, "demo", &wanted, true, "bundle");
            let done = done.unwrap_or_else(|_| panic!("the copy is put back"));
            assert_eq!(done.replaced.map(|r| r.kept), Some(kept.clone()));
            assert_eq!(std::fs::read(&dest)?, wanted);
            assert_eq!(std::fs::read(&kept)?, b"gpu = true\n");
            Ok(())
        });
    }

    /// `--as=<name>` is `--as <name>` written inline and held to the same refusals, and a `--`
    /// ends the flags so a file named like one is still the file.
    #[test]
    fn an_import_reads_as_inline_and_stops_its_flags_at_a_double_dash() {
        let path = &["bundle", "import"];
        let parsed = super::import_args(&os(&["--as=other", "frag.toml"]), path, false)
            .unwrap_or_else(|_| panic!("`--as=other` parses"));
        assert_eq!(parsed.as_name.as_deref(), Some("other"));
        assert_eq!(parsed.file, PathBuf::from("frag.toml"));

        let parsed = super::import_args(&os(&["-f", "--", "--force.toml"]), path, false)
            .unwrap_or_else(|_| panic!("a file after `--` parses"));
        assert!(parsed.force);
        assert_eq!(parsed.file, PathBuf::from("--force.toml"));

        for bad in [
            vec!["--as=", "frag.toml"],
            vec!["--as", "", "frag.toml"],
            vec!["--as=-x", "frag.toml"],
            vec!["--", "a.toml", "b.toml"],
            vec!["--with-deps", "frag.toml"],
        ] {
            assert!(
                super::import_args(&os(&bad), path, false).is_err(),
                "{bad:?}"
            );
        }
    }

    /// `--with-deps` is `sbx app import`'s alone, and that verb reads `-f` like its siblings.
    #[test]
    fn the_app_import_reads_with_deps_and_the_short_force() {
        let parsed = super::import_args(
            &os(&["--with-deps", "-f", "demo.toml"]),
            &["app", "import"],
            true,
        )
        .unwrap_or_else(|_| panic!("the app import line parses"));
        assert!(parsed.with_deps && parsed.force);
        assert_eq!(parsed.file, PathBuf::from("demo.toml"));
    }

    /// The name of an unknown command is echoed from argv, so its control bytes come back
    /// visible rather than as a second line.
    #[test]
    fn an_unknown_command_is_quoted_without_its_control_bytes() {
        assert_eq!(
            super::unknown_command("fo\no\u{1b}[31m".as_ref()),
            "sbx: unknown command 'fo\\x0ao\\x1b[31m'"
        );
    }

    fn missing(name: &str, file: Option<&str>) -> super::MissingRef {
        super::MissingRef {
            name: name.to_string(),
            file: file.map(PathBuf::from),
        }
    }

    #[test]
    fn a_partial_set_of_files_falls_back_rather_than_naming_some() {
        let a = missing("a", Some("examples/bundle/a.toml"));
        let b = missing("b", Some("examples/bundle/b.toml"));
        assert_eq!(
            super::import_remedy("bundle import", std::slice::from_ref(&a)),
            "`sbx bundle import examples/bundle/a.toml`",
        );
        assert_eq!(
            super::import_remedy(
                "bundle import",
                &[missing("a", Some("examples/bundle/a.toml")), b]
            ),
            "`sbx bundle import examples/bundle/a.toml`, `sbx bundle import examples/bundle/b.toml`",
        );
        // The path is one word of the shell the command is pasted in.
        assert_eq!(
            super::import_remedy("bundle import", &[missing("a", Some("/my files/a.toml"))]),
            "`sbx bundle import '/my files/a.toml'`",
        );
        // One unresolved name returns the WHOLE clause to the placeholder. Naming the subset would
        // read as the complete remedy and leave the unnamed reference undeclared and unmentioned.
        assert_eq!(
            super::import_remedy("bundle import", &[a, missing("c", None)]),
            "`sbx bundle import <file>`",
        );
    }

    #[test]
    fn a_reference_already_declared_is_not_reported_missing() {
        let declared: std::collections::BTreeMap<String, ()> =
            [("demo-tool".to_string(), ())].into_iter().collect();
        let found = super::missing_refs(
            &["demo-tool".to_string(), "demo-svc".to_string()],
            &declared,
            std::path::Path::new("examples/app/demo-app.toml"),
            "bundle",
            declaring(&["demo-svc"]),
        );
        let names: Vec<&str> = found.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["demo-svc"]);
        assert_eq!(
            found[0].file,
            Some(PathBuf::from("examples/bundle/demo-svc.toml")),
        );
    }

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// `sbx app show`'s grammar, which every assertion below spells out literally rather than
    /// rebuilding it from `path` the way the function does.
    fn show(args: &[OsString]) -> OneName<'_> {
        parse_one_name(args, &["app", "show"], &["--json"], "name an app")
    }

    #[test]
    fn a_name_parses_with_the_switch_on_either_side_of_it() {
        assert_eq!(
            show(&os(&["demo-app"])),
            OneName::Run {
                name: "demo-app",
                switch: false
            }
        );
        for line in [["demo-app", "--json"], ["--json", "demo-app"]] {
            assert_eq!(
                show(&os(&line)),
                OneName::Run {
                    name: "demo-app",
                    switch: true
                },
                "{line:?}"
            );
        }
        // The switch repeated is not a second positional.
        assert_eq!(
            show(&os(&["--json", "demo-app", "--json"])),
            OneName::Run {
                name: "demo-app",
                switch: true
            }
        );
    }

    #[test]
    fn each_spelling_of_a_switch_turns_it_on() {
        for spelling in ["-y", "--yes"] {
            assert_eq!(
                parse_one_name(
                    &os(&["demo-app", spelling]),
                    &["app", "demo"],
                    &["-y", "--yes"],
                    "name an app",
                ),
                OneName::Run {
                    name: "demo-app",
                    switch: true
                },
                "{spelling}"
            );
        }
    }

    #[test]
    fn a_help_flag_wins_over_everything_else_on_the_line() {
        for line in [
            vec!["--help"],
            vec!["-h"],
            vec!["demo-app", "--help"],
            vec!["--json", "-h"],
        ] {
            assert_eq!(show(&os(&line)), OneName::Help, "{line:?}");
        }
        // Only over the arguments it reaches: the line is scanned left to right and returns at the
        // first refusal, so a help flag behind an already-refused argument does not rescue it.
        assert!(matches!(
            show(&os(&["a", "b", "--help"])),
            OneName::Error { .. }
        ));
    }

    #[test]
    fn an_unknown_flag_is_named_and_points_at_the_verbs_page() {
        let OneName::Error { message, hint } = show(&os(&["--bogus"])) else {
            panic!("an unknown flag must not parse");
        };
        assert_eq!(message, "sbx: app show: unknown flag `--bogus`");
        assert_eq!(
            hint.as_deref(),
            Some("       run `sbx help app show` for usage.")
        );
        // A flag typed after the name is still a flag, not the extra argument.
        let OneName::Error { message, .. } = show(&os(&["demo-app", "--bogus"])) else {
            panic!("an unknown flag after the name must not parse");
        };
        assert_eq!(message, "sbx: app show: unknown flag `--bogus`");
    }

    #[test]
    fn a_second_name_is_refused_rather_than_swallowed() {
        let OneName::Error { message, hint } = show(&os(&["demo-app", "other-app"])) else {
            panic!("two names must not parse");
        };
        assert_eq!(
            message,
            "sbx: app show: unexpected extra argument `other-app`"
        );
        assert_eq!(hint, None);
    }

    #[test]
    fn a_name_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let args = vec![OsString::from_vec(vec![0x64, 0xff, 0x6d])];
        let OneName::Error { message, hint } = show(&args) else {
            panic!("a non-UTF-8 name must not parse");
        };
        assert_eq!(message, "sbx: app show: argument is not valid UTF-8");
        assert_eq!(hint, None);
    }

    #[test]
    fn a_missing_name_answers_with_the_verbs_synopsis() {
        for line in [vec![], vec!["--json"]] {
            let OneName::Error { message, hint } = show(&os(&line)) else {
                panic!("a line with no name must not parse: {line:?}");
            };
            assert_eq!(
                message,
                "sbx: app show: name an app — usage: sbx app show <name> [--json]"
            );
            assert_eq!(hint, None);
        }
    }

    /// The pair a caller destructures, which is the one thing a command-line comparison cannot
    /// check: a caller reads the switch as the second element and branches on it, so a switch read
    /// as anything but that would take the branch the command line did not ask for. Exercised on an
    /// apply-style switch, the shape with the most to lose from being misread.
    #[test]
    fn the_reported_pair_is_the_name_then_the_switch() {
        for (line, want) in [
            (vec!["demo-app"], ("demo-app", false)),
            (vec!["demo-app", "-y"], ("demo-app", true)),
            (vec!["demo-app", "--yes"], ("demo-app", true)),
        ] {
            let args = os(&line);
            assert_eq!(
                one_name(&args, &["app", "demo"], &["-y", "--yes"], "name an app").ok(),
                Some(want),
                "{line:?}"
            );
        }
    }

    /// The deliberate difference from [`parse_one_name`]: a path is bytes, so one that is not valid
    /// UTF-8 still names the file the user meant instead of being refused. It is the *name* it
    /// would be filed under that cannot be derived from it, which [`imported_name`] says with the
    /// flag that resolves it.
    #[test]
    fn a_file_whose_name_is_not_utf8_is_still_the_file() {
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(vec![0x66, 0xff, 0x2e, 0x74, 0x6f, 0x6d, 0x6c]);
        let parsed = super::import_args(std::slice::from_ref(&raw), &["bundle", "import"], false)
            .unwrap_or_else(|_| panic!("a non-UTF-8 path is still a file"));
        assert_eq!(parsed.file, PathBuf::from(&raw));
        assert!(!parsed.force);
        assert!(parsed.as_name.is_none());
        assert!(
            super::imported_name(&parsed, &["bundle", "import"]).is_err(),
            "no name can be derived from those bytes"
        );
    }

    /// `--as` and `--force` in either order, and the name `--as` gives wins over the file's stem.
    #[test]
    fn an_import_takes_a_name_and_a_force_in_any_order() {
        for spelling in [
            vec!["--force", "--as", "other", "frag.toml"],
            vec!["frag.toml", "--as", "other", "-f"],
        ] {
            let parsed = super::import_args(&os(&spelling), &["bundle", "import"], false)
                .unwrap_or_else(|_| panic!("{spelling:?} parses"));
            assert_eq!(parsed.file, PathBuf::from("frag.toml"));
            assert!(parsed.force, "{spelling:?}");
            assert_eq!(
                super::imported_name(&parsed, &["bundle", "import"]).ok(),
                Some("other".to_string()),
                "{spelling:?}"
            );
        }
    }

    /// With no `--as`, the file's own stem is the name — the rule that keeps one name in one place.
    #[test]
    fn an_import_without_as_is_named_by_its_file() {
        let parsed = super::import_args(&os(&["/tmp/demo.toml"]), &["bundle", "import"], false)
            .unwrap_or_else(|_| panic!("a bare path parses"));
        assert_eq!(
            super::imported_name(&parsed, &["bundle", "import"]).ok(),
            Some("demo".to_string())
        );
    }

    /// The messages interpolate the verb and its own wording, so a second `path` is asserted whole:
    /// a helper that hardcoded `app show` would pass every test above and still mislabel this one.
    #[test]
    fn the_messages_name_the_verb_that_was_run() {
        let path = ["projects", "show"];
        let missing = "name a tree id";
        let OneName::Error { message, hint } =
            parse_one_name(&os(&["--bogus"]), &path, &["--json"], missing)
        else {
            panic!("an unknown flag must not parse");
        };
        assert_eq!(message, "sbx: projects show: unknown flag `--bogus`");
        assert_eq!(
            hint.as_deref(),
            Some("       run `sbx help projects show` for usage.")
        );

        let OneName::Error { message, .. } = parse_one_name(&os(&[]), &path, &["--json"], missing)
        else {
            panic!("a line with no id must not parse");
        };
        assert_eq!(
            message,
            "sbx: projects show: name a tree id — usage: sbx projects show <id> [--json]"
        );
    }

    // ---- the dispatch is answerable to the help table ---------------------------------------

    /// One dispatcher: the command path it routes under, and the tokens its arms accept.
    struct Head {
        file: String,
        path: Vec<String>,
        verbs: Vec<String>,
    }

    /// The words of a `&["a", "b"]` slice literal starting at `from`, or `None` if it is not one.
    fn slice_words(line: &str, from: usize) -> Option<Vec<String>> {
        let rest = line[from..].strip_prefix("&[")?;
        let end = rest.find(']')?;
        let inner = &rest[..end];
        // A quoted list alternates outside/inside: take the odd positions, and reject anything
        // with an unquoted token between them (a path built from a variable is not a literal).
        let mut words = Vec::new();
        let mut parts = 0;
        for (idx, part) in inner.split('"').enumerate() {
            parts = idx + 1;
            if idx % 2 == 1 {
                words.push(part.to_string());
            } else if !part.trim_matches([' ', ',']).is_empty() {
                return None;
            }
        }
        (!words.is_empty() && parts % 2 == 1).then_some(words)
    }

    /// The command path a dispatcher runs under, read from what it already writes down: the
    /// `sbx …` synopsis opening its doc comment, and the page paths its body names. Every
    /// candidate is checked against the help table and the shortest wins, since a body may also
    /// name a child's page (`config` names `config show`, `plugins store` names its `add`).
    fn declared_path(doc: &str, body: &str) -> Option<Vec<String>> {
        let mut candidates: Vec<Vec<String>> = Vec::new();
        // From the doc synopsis: take words after "`sbx " while the path stays a known one.
        if let Some(at) = doc.find("`sbx ") {
            let mut path: Vec<String> = Vec::new();
            for word in doc[at + 5..].split_whitespace() {
                let word = word.trim_end_matches('`');
                if !word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                {
                    break;
                }
                let mut deeper = path.clone();
                deeper.push(word.to_string());
                let refs: Vec<&str> = deeper.iter().map(String::as_str).collect();
                if !crate::help::is_command_path(&refs) {
                    break;
                }
                path = deeper;
            }
            if !path.is_empty() {
                candidates.push(path);
            }
        }
        // From the body: every `&["…"]` slice literal that names a page.
        for (i, _) in body.match_indices("&[") {
            if let Some(words) = slice_words(body, i) {
                let refs: Vec<&str> = words.iter().map(String::as_str).collect();
                if crate::help::is_command_path(&refs) && !words.is_empty() {
                    candidates.push(words);
                }
            }
        }
        candidates.sort_by_key(Vec::len);
        candidates.into_iter().next()
    }

    /// Every dispatcher under `src/cli`, found by the idiom they all share — `match` on the first
    /// argument read as a string — rather than by a list kept here. Finding them is the whole
    /// point: a list would go stale exactly like the one this replaces.
    ///
    /// The corpus comes from [`crate::testutil::cli_sources`], which descends into the verb
    /// directories: a family split across `<verb>.rs` and `<verb>/` keeps its dispatcher in the
    /// module root by convention, and this scan is what would have to notice if one ever did not.
    fn dispatch_heads() -> Vec<Head> {
        const IDIOM: &str = ".first().and_then(|a| a.to_str())";
        let mut heads = Vec::new();
        for file in crate::testutil::cli_sources() {
            let text = std::fs::read_to_string(&file).expect("a cli source must be readable");
            let lines: Vec<&str> = text.lines().collect();
            for (n, line) in lines.iter().enumerate() {
                let t = line.trim();
                if !(t.starts_with("match ") && t.contains(IDIOM) && t.ends_with('{')) {
                    continue;
                }
                // The enclosing function, and the doc comment above it.
                let is_fn = |line: &str| {
                    let t = line.trim_start();
                    let t = t.strip_prefix("pub").map_or(t, |r| {
                        r.split_once(' ').map_or(r, |(vis, rest)| {
                            if vis.is_empty() || vis.starts_with('(') {
                                rest
                            } else {
                                t
                            }
                        })
                    });
                    t.starts_with("fn ")
                };
                let mut start = n;
                while start > 0 && !is_fn(lines[start]) {
                    start -= 1;
                }
                let mut doc_from = start;
                while doc_from > 0 && lines[doc_from - 1].trim_start().starts_with("///") {
                    doc_from -= 1;
                }
                let doc = lines[doc_from..start].join("\n");
                // The arms of *this* match, and not of one nested inside it: depth is counted
                // from the match's own brace, and only depth 1 is its own arm list. A nested
                // match holds a different vocabulary (`config` reads flags in its fallback), and
                // reading those as routed subcommands is how a hand-rolled scan lies.
                let mut verbs: Vec<String> = Vec::new();
                let mut depth = 0i32;
                let mut body = String::new();
                for line in &lines[n..] {
                    let before = depth;
                    if before == 1
                        && let Some(arrow) = line.find("=>")
                        && line.trim_start().starts_with("Some(")
                    {
                        let pattern = &line[..arrow];
                        let mut quoted = pattern.split('"');
                        quoted.next();
                        while let Some(word) = quoted.next() {
                            verbs.push(word.to_string());
                            if quoted.next().is_none() {
                                break;
                            }
                        }
                    }
                    body.push_str(line);
                    body.push('\n');
                    depth += line.matches('{').count() as i32;
                    depth -= line.matches('}').count() as i32;
                    if depth <= 0 {
                        break;
                    }
                }
                let Some(path) = declared_path(&doc, &body) else {
                    panic!(
                        "{}:{}: this dispatcher names no command path, so nothing can check what \
                         it routes — open its doc comment with the `sbx <path> …` synopsis it \
                         dispatches under",
                        file.display(),
                        n + 1
                    )
                };
                heads.push(Head {
                    file: format!("{}:{}", file.display(), n + 1),
                    path,
                    verbs,
                });
            }
        }
        heads.push(root_head());
        heads
    }

    /// The root dispatcher, read the same way and answered by the same property.
    ///
    /// [`super::dispatch`] takes its verb as an already-extracted `&str` from `main`, so it does
    /// not spell the idiom the scan above looks for and was never in the population. Nor did the
    /// completeness check reach it: a page of length one has `[]` for a parent, and the filter that
    /// builds the parent list dropped it. Between the two, a verb wired into the root `match` with
    /// no page ran, appeared in neither `--help` nor completion, and its refusal printed a usage
    /// line naming something else, with every guard green. The same defect one level down is red.
    fn root_head() -> Head {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli/mod.rs");
        let text = std::fs::read_to_string(&file).expect("the root dispatcher must be readable");
        let at = text
            .find("pub(crate) fn dispatch(name: &str")
            .expect("the root dispatcher is where its own doc says it is");
        let body = &text[at..];
        let start = body
            .find("\n    match name {")
            .expect("its match on the verb")
            + 1;
        let lines: Vec<&str> = body[start..].lines().collect();
        let mut verbs = Vec::new();
        let mut depth = 0i32;
        for line in &lines {
            // Depth 1 is this match's own arm list, for the reason the scan above counts it:
            // a nested match holds another vocabulary.
            if depth == 1
                && let Some(arrow) = line.find("=>")
                && line.trim_start().starts_with('"')
            {
                let mut quoted = line[..arrow].split('"');
                quoted.next();
                while let Some(word) = quoted.next() {
                    // A leading `__` is this CLI's mark for a verb sbx invokes on itself: the
                    // netns holder it re-execs and the completion oracle a shell script calls.
                    // Neither is a command a user types, so neither has a page, and the help
                    // sweep does not offer them either.
                    if !word.starts_with("__") {
                        verbs.push(word.to_string());
                    }
                    if quoted.next().is_none() {
                        break;
                    }
                }
            }
            depth += line.matches('{').count() as i32;
            depth -= line.matches('}').count() as i32;
            if depth <= 0 {
                break;
            }
        }
        Head {
            file: format!("{}: the root dispatcher", file.display()),
            path: Vec::new(),
            verbs,
        }
    }

    /// Whether `verb` has a page of its own under `path`, by any spelling the dispatcher accepts.
    ///
    /// A row of the parent's options does not count. A verb written there answers `sbx help` with
    /// "no help for", shows its parent's page behind `--help`, and is completed with its parent's
    /// flags, since all three are read off the page table.
    fn page_names_verb(path: &[String], verb: &str) -> bool {
        let refs: Vec<&str> = path.iter().map(String::as_str).collect();
        let verb = crate::help::canonical(&refs, verb);
        crate::help::subcommands_of(&refs)
            .iter()
            .any(|(name, _)| *name == verb)
    }

    /// Every subcommand a dispatcher routes has a page of its own, which its parent's page lists.
    ///
    /// This is the direction `tests/help.rs` cannot see. That sweep walks the help table, so a verb
    /// wired into a `match` and absent from the table is absent from the sweep too: it runs, it is
    /// missing from `--help`, and shell completion never offers it. Measured by mutation before it
    /// was written — an arm added to `app_cmd` with no page left 32 tests green.
    ///
    /// The dispatchers are **found**, not listed, and each one's path is read from what it already
    /// writes down. A list here would be the same mirror kept by hand that this repository has
    /// already been bitten by, one file away.
    ///
    /// What it does not check: that the prose is right, or that a verb the table declares is
    /// actually routed. The first is not machine-checkable; the second is what `tests/help.rs`
    /// covers, from the other side.
    #[test]
    fn every_routed_subcommand_is_named_by_its_parents_page() {
        let heads = dispatch_heads();
        // The precondition before the property: a scan that matched nothing would satisfy every
        // assertion below by having nothing to assert. The floor sits well under the real count.
        assert!(
            heads.len() >= 15,
            "the scan found only {} dispatchers, so it is not scanning",
            heads.len()
        );
        // And the sharper half of the precondition: the scan's completeness is answerable to the
        // table rather than to a floor. Every command the table gives children to is dispatched by
        // something, so a family the scan walked past — a dispatcher written to a new idiom — is a
        // family with subcommand pages and no head, and says so here instead of being skipped.
        // A page of length one has the root for a parent, and the root dispatches it: dropping
        // those was how the root stayed outside its own population.
        let mut parents: Vec<Vec<String>> = crate::help::all_paths()
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| p[..p.len() - 1].iter().map(|w| (*w).to_string()).collect())
            .collect();
        parents.sort();
        parents.dedup();
        for parent in &parents {
            assert!(
                heads.iter().any(|h| &h.path == parent),
                "`sbx {}` has subcommand pages but the scan found no dispatcher for it — it is \
                 written to an idiom this test does not recognize, so nothing checks what it routes",
                parent.join(" ")
            );
        }
        for head in &heads {
            assert!(
                !head.verbs.is_empty(),
                "{}: a dispatcher with no arms means the arm scan broke",
                head.file
            );
            for verb in &head.verbs {
                let spelled: Vec<&str> = head
                    .path
                    .iter()
                    .map(String::as_str)
                    .chain([verb.as_str()])
                    .collect();
                assert!(
                    page_names_verb(&head.path, verb),
                    "{}: `sbx {}` is routed, but has no page of its own — add one",
                    head.file,
                    spelled.join(" "),
                );
            }
        }
    }
}

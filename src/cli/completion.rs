//! `sbx completion <shell>` — the shell completion surface, and the hidden `__complete`
//! verb the scripts it emits call back into.
//!
//! The emitted script carries no copy of the command tree: it collects the words typed so
//! far and asks the binary which candidates fit. Every command name and flag is derived
//! from the help table, so completion cannot drift from the documented surface, and
//! supporting one more shell is one more adapter rather than a second transcription of
//! ninety command paths.
//!
//! The `__complete` protocol: `sbx __complete -- <word>...`, where the words are everything
//! typed after `sbx`, up to and including the (possibly empty) word under the cursor. It
//! writes one `name<TAB>description` line per candidate to stdout, and nothing at all to
//! stderr — a script runs it on every completion request, so a stray diagnostic would land
//! in the middle of the user's prompt.
//!
//! Where the table says a word is a *value* — the `<id>` of `session logs`, the `<name>`
//! of `app run`, the `<posture>` of `--net` — the oracle completes the value itself. A
//! value sbx can enumerate from this machine's registries is read fresh on every request
//! (session pids, stores, plugins and catalogue plugins, app profiles, project trees, the
//! `[task.<name>]` sections and keys of the config files in front of it), a value whose
//! cells the CLI itself knows completes as those cells (bash | zsh, a net posture, an
//! upgrade target). Only a value sbx cannot enumerate — a filesystem path, a command to
//! run — is left to the shell's own file completion, requested with the reserved [`FILES`]
//! line the scripts recognise. Everything after a `--` belongs to the launched command
//! and is left to the shell, so `sbx run -- ls <TAB>` never shows sbx's verbs.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::plugins::stores;
use crate::sandbox::proc_control;
use crate::{config, diag, help, plugins, session};

/// The shells a script can be emitted for, and the script for each.
const SHELLS: &[(&str, &str)] = &[("bash", BASH), ("zsh", ZSH)];

/// How many characters of a description reach the completion menu. A help page wraps a long line;
/// a completion menu gives each candidate one line, where the same line crowds out the
/// list.
const DESC_WIDTH: usize = 64;

/// The one line that is an instruction rather than a value: the word under the cursor is a
/// path sbx cannot enumerate. The scripts see it and answer with the shell's own file
/// completion for that word. Where the value opens with a character that is no part of the path, the
/// `@` of `@over.toml`, the line carries it in place of a description, and the path is what follows.
const FILES: &str = "__sbx_files__";

/// `sbx completion <shell>` — emit the completion script for `bash` or `zsh` on stdout.
///
/// The script is generated from the same help table every other surface derives from, so a verb or
/// flag added there is completable without a second declaration. Naming no shell, or naming one sbx
/// does not emit, prints the page and exits 2 rather than emitting something a shell would source
/// and misbehave on.
pub(crate) fn completion_cmd(args: &[OsString]) -> ExitCode {
    let Some(shell) = args.first() else {
        err!("{}", help::page_usage(&["completion"]).unwrap_or_default());
        return ExitCode::from(2);
    };
    if let Err(code) = super::reject_extra(&["completion"], &args[1..]) {
        return code;
    }
    let found = shell
        .to_str()
        .and_then(|name| SHELLS.iter().find(|(n, _)| *n == name));
    let Some((_, script)) = found else {
        diag::error(&format!(
            "sbx: completion: unsupported shell '{}'",
            diag::visible(&shell.to_string_lossy())
        ));
        diag::hint(&format!(
            "       supported shells: {}.",
            SHELLS
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        return ExitCode::from(2);
    };
    crate::cli::print_document(script);
    ExitCode::SUCCESS
}

/// The hidden completion oracle. Never invoked by a user directly.
pub(crate) fn complete_cmd(args: &[OsString]) -> ExitCode {
    // The separator is always sent. Requiring it keeps the protocol explicit instead of
    // guessing at the shape of an invocation that does not match the emitted scripts.
    let rest = match args.split_first() {
        Some((sep, rest)) if sep.to_str() == Some("--") => rest,
        _ => {
            diag::error("sbx: usage: sbx __complete -- <word>...");
            return ExitCode::from(2);
        }
    };
    // A word that is not valid UTF-8 cannot name a command or a flag; carrying it through
    // lossily lets it take part in prefix matching and match nothing, which is the truth.
    let words: Vec<String> = rest
        .iter()
        .map(|w| w.to_string_lossy().into_owned())
        .collect();

    let mut out = String::new();
    for (name, desc) in candidates(&words) {
        // The one gate every candidate passes, whatever produced it — see [`insertable`].
        if !insertable(&name) {
            continue;
        }
        out.push_str(&name);
        out.push('\t');
        out.push_str(&describe(&desc));
        out.push('\n');
    }
    crate::cli::print_document(&out);
    ExitCode::SUCCESS
}

/// Whether a candidate is a word the shell can insert onto the command line **as typed**.
///
/// bash applies no quoting of its own to a `COMPREPLY` entry unless `compopt -o filenames` is set,
/// which the script does only for the [`FILES`] branch; it escapes the rest itself, and zsh's
/// `compadd` quotes what `_describe` hands it. `no_page_offers_a_malformed_candidate`
/// states the requirement this gate holds ("A value candidate is a single word the shell can insert
/// as typed") and checks it across every help page — but a page is not the only source. The
/// `rule_values` read takes egress and proc rules straight out of the config file a removal would
/// edit, and `config_entry_values` any entry of a list of it. That is the **project** file unless
/// the line says otherwise, and it may have been authored by whoever wrote the repository the user
/// cloned.
///
/// A rule is not a bare word by construction: `re:<regex>` admits `(`, `)`, `|`, and `$`. So a
/// project could put `re:$(…)` on the user's command line, where nothing evaluates it until they
/// press Enter — and then the shell expands it. That is a short step from a Tab to a shell
/// substitution the user never typed.
///
/// Enforced here rather than at each producer, because this is the single point every candidate
/// crosses on its way to a shell, and because the invariant was already written down; what was
/// missing was somewhere to hold it. A candidate that fails is dropped here rather than left to the
/// scripts' quoting, so a character that runs something never reaches a shell at all, and a rule
/// that cannot be offered as a word is one the user can still type in full. The glob, brace and
/// tilde characters of the rule grammar run nothing and are words people write, so they pass, and
/// quoting them is the scripts' part.
///
/// Nor is a control character offered, a C1 one included, or one that [`diag::reorders`] a line:
/// the menu shows a candidate and the command line then holds it, and a terminal acts on such a
/// character wherever it is written instead of showing it.
fn insertable(name: &str) -> bool {
    name == FILES
        || (!name.is_empty()
            && !name.contains(char::is_whitespace)
            && !name
                .chars()
                .any(|c| c.is_control() || diag::reorders(c) || r#""'`$\|&;<>()!#"#.contains(c)))
}

/// The candidates for the word under the cursor, sorted, already filtered by the prefix
/// typed so far.
///
/// A name is either a command of the table or a value of the grammar, never both — the
/// position decides. Flags answer a `-`-prefixed word (and `--flag=` asks the flag's own
/// value); a value answers any other word on a value slot; the subcommand names answer
/// everything else.
fn candidates(words: &[String]) -> Vec<(String, String)> {
    let cur = words.last().map(String::as_str).unwrap_or("");
    let before: &[String] = words.split_last().map_or(&[], |(_, b)| b);

    // The deepest known command path the words name. A leading `help` is transparent, so
    // `sbx help plugins store` offers the same subcommands as `sbx plugins store`. A word
    // that is an accepted alias descends through the name it stands for, so `sbx plugins
    // ls` offers what `sbx plugins list` offers; only canonical names are ever *offered*,
    // since a menu holding both spellings of one verb would read as two verbs.
    let mut path: Vec<&str> = Vec::new();
    let mut via_help = false;
    let mut tail_at = 0usize;
    for (idx, word) in before.iter().enumerate() {
        if word.starts_with('-') {
            continue;
        }
        if path.is_empty() && !via_help && word == "help" {
            via_help = true;
            continue;
        }
        let mut deeper = path.clone();
        deeper.push(help::canonical(&path, word));
        if help::is_command_path(&deeper) {
            path = deeper;
            tail_at = idx + 1;
        } else {
            // A positional value (an app name, a session id, a path, a command):
            // whatever follows belongs to that value's grammar, not to a deeper
            // subcommand.
            break;
        }
    }

    // Past a bare `--` sbx's own names and flags are over. What follows is decided by the
    // page's grammar rather than by the separator, because the separator does not mean the
    // same thing on every page: on `run`, `app run` and `session attach` it hands the rest
    // to a launched program, on the verbs that take an operand a flag could be mistaken for
    // (`sbx session stop -- 1234`, `sbx net allow -- --all`) it only ends the options, and
    // the words after it are still sbx's own. The operand grammar answers first: a page with
    // a value left offers it. A word that is none of the page's own values is the launched
    // program's, which the marker rather than an empty list hands to the shell, so
    // `sbx run -- ls <TAB>` completes files. On a page that launches nothing it is a rule sbx
    // cannot enumerate or a word the parser refuses, and the shell's files are neither.
    if before[tail_at..].iter().any(|w| w == "--") {
        return match cursor_value_kind(&path, &before[tail_at..]) {
            Some(kind) => value_candidates(&kind, cur),
            None if hands_the_rest_to_a_program(&path) => {
                vec![(FILES.to_string(), String::new())]
            }
            None => Vec::new(),
        };
    }

    if cur.starts_with('-') {
        // `--net=deny` means the word under the cursor is the value of `--net`, asked in
        // line. Any other `-`-prefixed word is the flag itself.
        if let Some((flag, want)) = cur.split_once('=') {
            return flag_value_kind(flag, &path)
                .filter(|_| reads_inline_value(flag, &path))
                .map(|kind| value_candidates(&kind, want))
                .unwrap_or_default();
        }
        let mut flags = flag_menu(&path);
        flags.retain(|(name, _)| name.starts_with(cur));
        flags.sort_by(|a, b| a.0.cmp(&b.0));
        flags
    } else if on_flag_value(&path, &before[tail_at..]) {
        // A flag's value: its cells where sbx can name them, else nothing — never the page's own
        // flags or subcommands, which the parser would read as that value.
        cursor_value_kind(&path, &before[tail_at..])
            .map(|kind| operand_candidates(&kind, cur))
            .unwrap_or_default()
    } else if let Some(kind) = cursor_value_kind(&path, &before[tail_at..]) {
        // The page's own verbs share the menu with the value: `sbx bundle <TAB>`
        // offers export|import alongside the bundle names. The prefix filters both halves.
        let mut merged = operand_candidates(&kind, cur);
        for (name, summary) in help::subcommands_of(&path) {
            if name.starts_with(cur) && !merged.iter().any(|(n, _)| n == name) {
                merged.push((name.to_string(), summary.to_string()));
            }
        }
        merged
    } else {
        let mut names: Vec<(String, String)> = help::subcommands_of(&path)
            .into_iter()
            .map(|(name, summary)| (name.to_string(), summary.to_string()))
            .collect();
        if path.is_empty() && !via_help {
            // `help` is a real verb with no page of its own, so the table cannot supply
            // it. Offered once: `sbx help help` has no page either, so proposing it again
            // under itself would complete a command that does not exist.
            names.push(("help".to_string(), "show usage for a command".to_string()));
        }
        // On a command path (`sbx run <TAB>`, `sbx net logs -f <TAB>`), the menu is the
        // command's own options; past a typed *operand* it belongs to the launched
        // command, so nothing of sbx's is offered there. A flag, and the value it
        // consumes, leave the line on the command's own grammar — a page whose grammar is
        // nothing but flags would otherwise go quiet the moment one of them was typed.
        if !operand_typed(&path, &before[tail_at..]) {
            names.extend(flag_menu(&path));
        }
        names.retain(|(name, _)| name.starts_with(cur));
        names.sort_by(|a, b| a.0.cmp(&b.0));
        names
    }
}

/// [`value_candidates`] for a word of its own ahead of any `--`: one that reads as an option there is
/// left out. A project's config names its tasks and its rules, and `[task."--detach"]` in a cloned
/// one would otherwise complete to the flag.
fn operand_candidates(kind: &ValueKind, cur: &str) -> Vec<(String, String)> {
    let mut found = value_candidates(kind, cur);
    found.retain(|(name, _)| !name.starts_with('-'));
    found
}

/// The option names a command path accepts, deduplicated and blessed with the `--help`
/// every command answers.
fn flag_menu(path: &[&str]) -> Vec<(String, String)> {
    let mut flags: Vec<(String, String)> = Vec::new();
    for (row, desc) in help::options_of(path) {
        for name in flag_names(row) {
            if !flags.iter().any(|(f, _)| f == name) {
                flags.push((name.to_string(), (*desc).to_string()));
            }
        }
    }
    if !flags.iter().any(|(f, _)| f == "--help") {
        flags.push((
            "--help".to_string(),
            "show usage for this command".to_string(),
        ));
    }
    flags
}

// -----------------------------------------------------------------------------------
// Values.
// -----------------------------------------------------------------------------------

/// The kind of value a position takes. Its candidates come either from the machine's own
/// registries — the same reads the commands above use — or from cells sbx itself knows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ValueKind {
    /// A live sandbox session, by its pid.
    Sessions,
    /// An installed store's own plugins, the configured store names.
    Stores,
    /// An installed plugin by the name of its directory, which `plugins rm|upgrade|verify` take.
    InstalledPlugins,
    /// What `plugins info` takes: a resolver's scheme, a broker's or a signer's name.
    PluginKeys,
    /// The plugins of a store named earlier on the same line.
    Catalogue(String),
    /// An application: an imported profile, an installed app home, or one the project's config
    /// declares in an `[app.<name>]` of its own.
    Apps,
    /// What `app rm` takes: a profile, or a home with `--purge`. An app the project alone declares
    /// is edited in its config, so it is not offered there.
    RemovableApps,
    Projects,
    /// A live `[task.<name>]` declaration.
    Tasks,
    /// A file of `bundles/`, what a `use` entry resolves against.
    Bundles,
    /// A file of `net-groups/`, what an `@<name>` egress reference resolves against.
    Groups,
    /// A key of the config file a `config` verb reads on the line, one that verb takes.
    ConfigKeys {
        verb: config::manage::KeyVerb,
        /// The words typed before the key, whose scope flags name the file.
        line: Vec<String>,
    },
    /// An entry of the list at a key of the config file `config rm` edits on the line.
    ConfigEntries {
        key: String,
        /// The words typed before the entry, whose scope flags name the file.
        line: Vec<String>,
    },
    /// A parked `execve`'s id (`<session-pid>.<notif-id>`), from each live session's `[proc]`
    /// control socket: what `sbx proc pending allow|deny` answers.
    PendingExecs,
    /// A parked network request's id (`<pid>.<seq>@<ticks>`), from each session's egress control
    /// socket: what `sbx net pending allow|deny` answers.
    PendingRequests,
    /// A rule already written to a config file, for the verb that takes one back out.
    Rules {
        which: RuleList,
        /// The words typed before the rule, whose scope flags name the file.
        line: Vec<String>,
    },
    /// A rule the running sessions in scope were given, for the verb that has them let go of one
    /// (`--session`).
    SessionRules {
        which: RuleList,
        /// The app the line narrows the sessions to.
        app: Option<String>,
        /// Those of every project, and not of the one the line is typed in alone (`--all`).
        all: bool,
    },
    /// A fixed set of words the grammar spells out.
    Literal(Vec<String>),
    /// A path the shell completes for itself (see [`FILES`]).
    Files,
    /// A value written out, or the path of a file holding it behind an `@`: the path is completed,
    /// and the value is the caller's to type.
    FileRef,
}

/// Which list of a config file a removal verb takes its rule out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleList {
    Egress(config::manage::EgressList),
    Proc(config::manage::ProcList),
    Fs(config::manage::FsList),
}

/// The list a removal verb takes a rule out of, if this page is one.
///
/// Only the removal verbs. An `allow`/`deny`/`mute` takes a rule that is *not* there yet, so
/// completing it from the rules already written would offer exactly the words that cannot be
/// meant — and a removal is the mirror case, where the only valid argument is one of them.
fn removal_list(path: &[&str]) -> Option<RuleList> {
    use config::manage::{EgressList, FsList, ProcList};
    Some(match path {
        ["net", "unallow"] => RuleList::Egress(EgressList::Allow),
        ["net", "undeny"] => RuleList::Egress(EgressList::Deny),
        ["net", "unmute"] => RuleList::Egress(EgressList::Mute),
        ["proc", "unallow"] => RuleList::Proc(ProcList::Allow),
        ["proc", "undeny"] => RuleList::Proc(ProcList::Deny),
        ["fs", "undeny"] => RuleList::Fs(FsList::Deny),
        ["fs", "unreadonly"] => RuleList::Fs(FsList::Readonly),
        _ => return None,
    })
}

/// The rules a removal could take out: those of the one file it would edit, which the line's scope
/// flags name as [`crate::split_scope`] reads them, and the write path resolves
/// ([`crate::egress_write_target`]). A rule another file holds is not offered, since the removal
/// would answer that it is not there and change nothing. Neither is any on a line the verb refuses:
/// one whose flags it cannot read, a `-c <file>`, a name no app can have.
fn rule_values(which: RuleList, line: &[String], cwd: &Path) -> Vec<(String, String)> {
    let words: Vec<OsString> = line.iter().map(OsString::from).collect();
    let Ok(flags) = crate::split_scope_without_trust(&words) else {
        return Vec::new();
    };
    let app = flags.app.as_deref();
    if matches!(flags.scope, config::manage::Scope::File(_))
        || app.is_some_and(|name| !config::is_valid_app_name(name))
    {
        return Vec::new();
    }
    let Ok((path, key, _)) = crate::egress_write_target(&flags.scope, app, cwd) else {
        return Vec::new();
    };
    let found = match which {
        RuleList::Egress(list) => config::manage::egress_rules_in(&path, key, list),
        RuleList::Proc(list) => config::manage::proc_rules_in(&path, key, list),
        RuleList::Fs(list) => config::manage::fs_masks_in(&path, key, list),
    };
    found
        .into_iter()
        .map(|rule| (rule, String::new()))
        .collect()
}

/// The rules the running sessions in scope were given, each asked on a glance budget: the ones
/// `--session` can have them let go of.
fn session_rules(
    data_dir: &Path,
    which: RuleList,
    app: Option<&str>,
    all: bool,
) -> Vec<(String, String)> {
    use crate::sandbox::{control, project_identity};
    let Ok(sessions) = session::Registry::at(data_dir).live() else {
        return Vec::new();
    };
    let here = std::env::current_dir()
        .and_then(|cwd| project_identity(&cwd))
        .map(|(_, project)| project)
        .ok();
    let in_scope = |s: &session::Session| {
        (all || here.as_deref() == Some(s.project.as_path()))
            && app.is_none_or(|app| s.app() == Some(app))
    };
    let asks = sessions
        .into_iter()
        .filter(in_scope)
        .map(|s| {
            let data_dir = data_dir.to_path_buf();
            Box::new(move || match which {
                RuleList::Egress(list) => {
                    let kind = control::ManualKind::from(list);
                    control::query_manual_within(&data_dir, s.pid, proc_control::GLANCE_TIMEOUT)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|row| row.kind == kind)
                        .map(|row| (row.rule, String::new()))
                        .collect()
                }
                RuleList::Proc(list) => {
                    let verdict = list.key();
                    let socket = proc_control::proc_control_socket(&data_dir, s.pid);
                    proc_control::read_overlay_rules_within(&socket, proc_control::GLANCE_TIMEOUT)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|row| row.verdict == verdict)
                        .map(|row| (row.rule, String::new()))
                        .collect()
                }
                // A session is given no mask.
                RuleList::Fs(_) => Vec::new(),
            }) as Ask<(String, String)>
        })
        .collect();
    asked_at_once(asks, proc_control::GLANCE_TIMEOUT)
}

/// The candidates of a value position, filtered by the prefix typed so far.
fn value_candidates(kind: &ValueKind, prefix: &str) -> Vec<(String, String)> {
    use ValueKind::*;
    let mut out: Vec<(String, String)> = match kind {
        Literal(words) => words.iter().map(|w| (w.clone(), String::new())).collect(),
        // Read from the config files rather than a registry, so no data directory is needed.
        Rules { which, line } => std::env::current_dir()
            .map(|cwd| rule_values(*which, line, &cwd))
            .unwrap_or_default(),
        ConfigKeys { verb, line } => std::env::current_dir()
            .map(|cwd| config_key_values(*verb, line, &cwd, prefix))
            .unwrap_or_default(),
        ConfigEntries { key, line } => std::env::current_dir()
            .map(|cwd| config_entry_values(key, line, &cwd))
            .unwrap_or_default(),
        Bundles => named_files(
            config::bundles_dir(),
            config::is_valid_bundle_name,
            "bundle",
        ),
        Groups => named_files(
            config::net_groups_dir(),
            config::is_valid_group_name,
            "group",
        ),
        // The oracle cannot decide a path; the shell owns file completion for it. The
        // prefix filtering is then the script's job, so the marker is unconditional.
        Files => return vec![(FILES.to_string(), String::new())],
        // Before the `@`, the menu holds that character alone, since a word that does not begin with
        // it is the value itself. A `~` behind it is a name like another to sbx, and the shell
        // leaves it as it is there, so a path under the home written that way names no file.
        FileRef => {
            return match prefix.strip_prefix('@') {
                Some(path) if path.starts_with('~') => Vec::new(),
                Some(_) => vec![(FILES.to_string(), "@".to_string())],
                None if prefix.is_empty() => {
                    vec![("@".to_string(), "a file to read the value from".to_string())]
                }
                None => Vec::new(),
            };
        }
        _ => registry_values(kind),
    };
    out.retain(|(name, _)| name.starts_with(prefix));
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// The registries behind a value position. A registry that cannot be read — no data
/// directory, a missing file, a closed control plane — is simply empty, and an entry a listing
/// cannot read is left out of it, so that list comes back short. Neither is reported: the oracle
/// never prints anything but candidates.
fn registry_values(kind: &ValueKind) -> Vec<(String, String)> {
    use ValueKind::*;
    // Resolved **without mounting**: this runs on a keystroke, and the ordinary resolution follows
    // a volume pointer by mounting the volume — so completing an argument attached a loop device
    // and mounted a filesystem. See [`crate::store::Layout::from_env_without_mounting`].
    let Some(layout) = crate::store::Layout::from_env_without_mounting() else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    match kind {
        Sessions => {
            // The same live sessions the verbs offer, liveness and all; the pid is the value. Asked
            // through `live`, for the reason the layout above is resolved without mounting: this
            // runs on a keystroke, and `list` is the reclaiming walk — it unlinks every record it
            // finds dead. Pressing Tab would take the work `sbx gc` reports, behind the prompt.
            if let Ok(sessions) = session::Registry::at(layout.data_dir()).live() {
                for s in sessions {
                    out.push((s.pid.to_string(), String::new()));
                }
            }
        }
        Stores => {
            for name in stores::list(&layout).unwrap_or_default() {
                out.push((name, String::new()));
            }
        }
        InstalledPlugins => {
            // The directories themselves rather than the manifests they hold: a tree placed by
            // hand may declare a name its directory does not carry, and a plugin a contested
            // scheme or name disabled, or whose manifest is malformed, is still there to remove.
            // A link or a file is no plugin, and neither a directory `plugins rm` refuses to
            // remove, one carrying no `plugin.toml`, nor a name it refuses is offered.
            if let Ok(entries) = std::fs::read_dir(layout.plugins_dir()) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if entry.file_type().is_ok_and(|t| t.is_dir())
                        && path.join("plugin.toml").is_file()
                        && let Some(name) = plugins::removal_token(&path)
                    {
                        out.push((name.to_string(), String::new()));
                    }
                }
            }
            out.sort();
        }
        PluginKeys => {
            let mut warnings = Vec::new();
            let registry =
                plugins::PluginRegistry::load_quiet(&layout.plugins_dir(), &mut warnings);
            // Every kind, each by the key `plugins info` finds it under: a resolver by the
            // scheme it claims, and a broker and a signer, which claim none, by their name. A
            // scheme that is also a name is found by its `<scheme>://` form alone.
            let is_a_name = |word: &str| {
                registry.broker(word).is_some()
                    || registry.signer(word).is_some()
                    || registry.name_conflict(word).is_some()
            };
            let of_a_scheme = |scheme: &str| match is_a_name(scheme) {
                true => format!("{scheme}://"),
                false => scheme.to_string(),
            };
            for key in registry
                .resolvers()
                .map(|p| of_a_scheme(&p.scheme))
                .chain(registry.brokers().map(|p| p.name.clone()))
                .chain(registry.signers().map(|p| p.name.clone()))
            {
                out.push((key, String::new()));
            }
            out.sort();
            out.dedup();
        }
        Catalogue(store) => {
            if let Ok(cat) = stores::cached_catalogue(&layout, store) {
                for (name, entry) in cat.plugins {
                    out.push((name, format!("v{}", entry.version)));
                }
            }
        }
        Apps | RemovableApps => {
            // The imported profiles, the installed app homes and the apps the project declares,
            // unioned: what `sbx app run` accepts.
            let mut names: Vec<String> = Vec::new();
            if matches!(kind, Apps)
                && let Some(project) = project_config_file()
            {
                names.extend(config::manage::tables_in(&project, "app"));
                names.retain(|name| config::is_valid_app_name(name));
            }
            if let Some(dir) = config::profiles_dir()
                && let Ok(entries) = std::fs::read_dir(dir)
            {
                for e in entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                {
                    if let Some(base) = e.strip_suffix(".toml")
                        && config::is_valid_file_name(base)
                    {
                        names.push(base.to_string());
                    }
                }
            }
            if let Ok(entries) = std::fs::read_dir(layout.data_dir().join("apps")) {
                for e in entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                {
                    if !e.starts_with('.') {
                        names.push(e);
                    }
                }
            }
            names.sort();
            names.dedup();
            for name in names {
                out.push((name, "app".to_string()));
            }
        }
        Projects => {
            if let Ok(entries) = std::fs::read_dir(layout.data_dir().join("projects")) {
                for e in entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                {
                    if !e.starts_with('.') {
                        out.push((e, "project".to_string()));
                    }
                }
            }
        }
        Tasks => {
            // The tasks of the config files in front of the oracle.
            for name in declared_tasks() {
                out.push((name, "task".to_string()));
            }
        }
        PendingExecs => {
            // A parked request's id is `<session-pid>.<n>`, held by each live session's
            // own control plane; ask it as `sbx proc pending` does, but every session at once on
            // one glance budget (see [`asked_at_once`]). Asked through `live` for the same reason
            // as `Sessions` above: a keystroke reads, never reclaims.
            if let Ok(sessions) = session::Registry::at(layout.data_dir()).live() {
                let asks = sessions
                    .into_iter()
                    .map(|s| {
                        let pid = s.pid;
                        let socket = proc_control::proc_control_socket(layout.data_dir(), pid);
                        Box::new(move || {
                            proc_control::read_pending_within(&socket, proc_control::GLANCE_TIMEOUT)
                                .map(|parked| {
                                    parked
                                        .into_iter()
                                        .map(|p| (format!("{pid}.{}", p.id), p.path))
                                        .collect()
                                })
                                .unwrap_or_default()
                        }) as Ask<(String, String)>
                    })
                    .collect();
                out.extend(asked_at_once(asks, proc_control::GLANCE_TIMEOUT));
            }
        }
        PendingRequests => {
            // The egress plane's queue, found as `sbx net pending` finds it: every control socket
            // in the data directory, a session with no registry record included, asked at once on
            // the same glance budget as the execs above.
            use crate::sandbox::control;
            let asks = control::session_pids(layout.data_dir())
                .into_iter()
                .map(|pid| {
                    let socket = control::control_socket(layout.data_dir(), pid);
                    Box::new(move || {
                        control::session_pending(pid, &socket, proc_control::GLANCE_TIMEOUT)
                            .map(|s| {
                                s.rows
                                    .into_iter()
                                    .map(|row| {
                                        (
                                            control::format_id(s.pid, row.seq, s.incarnation),
                                            row.target(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default()
                    }) as Ask<(String, String)>
                })
                .collect();
            out.extend(asked_at_once(asks, proc_control::GLANCE_TIMEOUT));
        }
        SessionRules { which, app, all } => {
            out.extend(session_rules(
                layout.data_dir(),
                *which,
                app.as_deref(),
                *all,
            ));
        }
        // These name no registry — `value_candidates` answers them without coming here.
        // Answering nothing rather than panicking is what keeps the promise above: a panic
        // would write to stderr, in the middle of the user's prompt.
        Files
        | FileRef
        | Literal(_)
        | Rules { .. }
        | ConfigKeys { .. }
        | ConfigEntries { .. }
        | Bundles
        | Groups => {}
    }
    out
}

/// One question to one session, asked on a thread of its own by [`asked_at_once`].
type Ask<T> = Box<dyn FnOnce() -> Vec<T> + Send>;

/// Ask every one of `asks` at once, each on a thread of its own, and keep what answers within
/// `budget` — one budget for them all, ended early once every question has answered. Asked one
/// after the other, each with that budget, a Tab waited for the sum of every session's, and a
/// session asked after slow ones answered too late to count. A thread that cannot be started
/// asks nothing, and one still waiting when the budget runs out is left behind: each question
/// carries its own timeout, and the oracle exits as soon as it has printed.
fn asked_at_once<T: Send + 'static>(asks: Vec<Ask<T>>, budget: std::time::Duration) -> Vec<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    for ask in asks {
        let tx = tx.clone();
        let _ = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(ask());
        });
    }
    // Only the questions' own senders are left, so the channel closes when the last one answers.
    drop(tx);
    let deadline = std::time::Instant::now() + budget;
    let mut out = Vec::new();
    while let Ok(answer) =
        rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
    {
        out.extend(answer);
    }
    out
}

/// The tasks the project's and the global config files declare, each by its `[task.<name>]`: the
/// entries of `[task]`, whose `defaults` is the section's own settings rather than an entry.
///
/// Read through the safety gate a launch reads them through, and parsed
/// ([`config::manage::tables_in`]). A header then reads as the task it declares however it is
/// spelled — a trailing comment, spaces around a dot, a quoted key — and neither a line inside a
/// multi-line string nor a table nested in a task passes for one. A file that gate refuses offers
/// nothing, and it opens without blocking, so a FIFO standing in for a config is refused rather than
/// left to stall the prompt. No trust and no resolution: each file is read on its own.
fn declared_tasks() -> Vec<String> {
    let files = config_files();
    let names = files
        .iter()
        .flat_map(|path| config::manage::tables_in(path, "task"));
    names.filter(|name| name != "defaults").collect()
}

/// The keys a `config` verb takes on this line that begin with `start`
/// ([`config::manage::keys_for`]): those of the one file it would read, which the line's scope
/// flags name as [`crate::split_scope`] reads them, under the app's own table when `--app` names
/// one inline ([`super::config::key_file`]). A line whose flags cannot be read offers nothing, and
/// so does a file that cannot be read: no other file is read in its place.
///
/// A key the verb would read as a flag is not offered: `"--trust" = 1` in a cloned `.sbx.toml`
/// would otherwise complete `config set <TAB>` to the flag that trusts the file. A key is offered
/// without a description, since what the file holds there may be a secret.
fn config_key_values(
    verb: config::manage::KeyVerb,
    line: &[String],
    cwd: &std::path::Path,
    start: &str,
) -> Vec<(String, String)> {
    let Some((path, under)) = config_file_of(line, cwd) else {
        return Vec::new();
    };
    config::manage::keys_for(&path, under.as_deref(), verb, start)
        .into_iter()
        .filter(|key| {
            crate::split_scope(&[OsString::from(key)])
                .is_ok_and(|alone| alone.positionals == [key.as_str()])
        })
        .map(|key| (key, String::new()))
        .collect()
}

/// The entries `config rm` can take out of the list at `key` ([`config::manage::entries_at`]), in
/// the file the line names as [`config_key_values`] reads it. One that reads as a flag is offered
/// past a bare `--` alone, as every operand is ([`operand_candidates`]).
fn config_entry_values(key: &str, line: &[String], cwd: &std::path::Path) -> Vec<(String, String)> {
    let Some((path, under)) = config_file_of(line, cwd) else {
        return Vec::new();
    };
    config::manage::entries_at(&path, under.as_deref(), key)
        .into_iter()
        .map(|entry| (entry, String::new()))
        .collect()
}

/// The file a `config` verb reads on `line`, and the table its keys are under there, when it takes
/// the line.
fn config_file_of(line: &[String], cwd: &std::path::Path) -> Option<(PathBuf, Option<String>)> {
    let words: Vec<OsString> = line.iter().map(OsString::from).collect();
    let flags = crate::split_scope(&words).ok()?;
    super::config::key_file(&flags.scope, flags.app.as_deref(), cwd)
}

/// The names one **global** vocabulary declares, each with `what` as its description: the
/// bundles under `…/sbx/bundles/` a `use` names, or the egress groups under
/// `…/sbx/net-groups/` an `@<name>` reference resolves against. One file per name, its stem
/// being the name, which is why the directory listing is the whole answer — no file is read,
/// since this runs on a keystroke and must never block on a config. A directory that cannot be
/// listed offers nothing and an entry that cannot be read is left out, as [`registry_values`] says
/// of every registry.
///
/// Global-only, because both vocabularies are: a group or a bundle declared in a project file
/// is dropped on load with a warning, so offering one would complete a name that grants
/// nothing. An inline `[bundle.<name>]` or `[network.groups]` entry of `sbx.toml` is dropped
/// on load the same way, so neither is read here either.
///
/// `name_ok` is the loader's own rule for the vocabulary ([`config::is_valid_bundle_name`],
/// [`config::is_valid_group_name`]): a stem the loader would refuse names nothing, so it is
/// not offered.
fn named_files(
    dir: Option<PathBuf>,
    name_ok: fn(&str) -> bool,
    what: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let Some(dir) = dir else {
        return out;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
    {
        if let Some(name) = entry.strip_suffix(".toml")
            && name_ok(name)
        {
            out.push((name.to_string(), what.to_string()));
        }
    }
    out
}

/// The two config files the tasks are read from: the project file under the current directory
/// and the global one next to the imported profiles.
fn config_files() -> Vec<PathBuf> {
    [project_config_file(), global_config_file()]
        .into_iter()
        .flatten()
        .collect()
}

/// The project config file under the current directory.
fn project_config_file() -> Option<PathBuf> {
    std::env::current_dir()
        .ok()
        .map(|cwd| cwd.join(config::PROJECT_CONFIG))
}

/// The global config file, which sits next to the imported profiles: `<config>/sbx/sbx.toml`.
fn global_config_file() -> Option<PathBuf> {
    config::profiles_dir()
        .and_then(|d| d.parent().map(|p| p.to_path_buf()))
        .map(|dir| dir.join("sbx.toml"))
}

// -----------------------------------------------------------------------------------
// The operand grammar of a page's value positions.
// -----------------------------------------------------------------------------------

/// One position of a page's operand grammar, read off its option rows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Operand {
    /// A word the grammar itself names — `bash` on the completion page, a target of
    /// `upgrade`.
    Literal(String),
    /// A metavariable (`<id>`, `<name>…`, `[name]`) whose value vocabulary the page
    /// decides. A repeated one (`<id>...`, `<name>…`) is also every position after its own.
    Value { name: String, repeats: bool },
}

/// The operand forms of a page: each one way its rows let the words after the command path
/// run. A row led by a word is a form of its own for each `|` alternative it writes, since
/// what follows depends on that word: `completion` takes nothing after `bash`. The rows of
/// nothing but values are the successive positions of a single form, as `config set`
/// documents `<key>` and `<value>` on two rows. A flag row, the `--` row, and a row of prose
/// add nothing.
///
/// A bare literal row is a form whether or not another row also names a value: a page that
/// documents `list` on one row and `rm <id>...` on the next takes both words at that position,
/// and dropping the wordless one would leave a verb the CLI accepts that nothing can offer.
fn operand_forms(path: &[&str]) -> Vec<Vec<Operand>> {
    let mut forms: Vec<Vec<Operand>> = Vec::new();
    let mut values: Vec<Operand> = Vec::new();
    for (row, _) in help::options_of(path) {
        let toks: Vec<&str> = row.split_whitespace().collect();
        // Flag rows and the separator row belong to the flag grammar.
        if toks.contains(&"--") || toks.iter().any(|t| t.starts_with('-') && *t != "--") {
            continue;
        }
        for alternative in toks.split(|tok| *tok == "|") {
            let form: Vec<Operand> = alternative
                .iter()
                .filter_map(|tok| operand_of(tok))
                .collect();
            match form.first() {
                Some(Operand::Literal(_)) => forms.push(form),
                Some(Operand::Value { .. }) => values.extend(form),
                None => {}
            }
        }
    }
    if !values.is_empty() {
        forms.push(values);
    }
    forms
}

/// The operand one token of an operand row writes: a metavariable, a literal word, or
/// nothing for the prose and the annotations a row carries around them (`(none)`).
fn operand_of(tok: &str) -> Option<Operand> {
    if let Some(name) = metavar_of(tok).or_else(|| optional_of(tok)) {
        let repeats = tok.ends_with("...") || tok.ends_with('…');
        return Some(Operand::Value { name, repeats });
    }
    is_literal(tok).then(|| Operand::Literal(tok.to_string()))
}

/// What a form takes at position `k`: its own operand there, or its last one when that
/// one repeats.
fn operand_at(form: &[Operand], k: usize) -> Option<&Operand> {
    form.get(k).or_else(|| match form.last() {
        Some(last @ Operand::Value { repeats: true, .. }) => Some(last),
        _ => None,
    })
}

/// Whether a page hands the words after its `--` to a program it launches — the command of
/// `run` and `session attach`, the arguments of `app run` — rather than to operands of its
/// own, as `session stop` does. Read off the synopsis, where the word the separator
/// introduces is either one of the page's operands or what the launched program receives.
fn hands_the_rest_to_a_program(path: &[&str]) -> bool {
    let own: Vec<String> = operand_forms(path)
        .into_iter()
        .flatten()
        .map(|operand| match operand {
            Operand::Literal(word) => word,
            Operand::Value { name, .. } => name,
        })
        .collect();
    let toks: Vec<&str> = help::synopsis_of(path).split_whitespace().collect();
    toks.windows(2).any(|pair| {
        let [separator, next] = [pair[0], pair[1]].map(|tok| tok.trim_matches(['[', ']']));
        let word = metavar_of(next).unwrap_or_else(|| next.to_string());
        separator == "--" && !own.contains(&word)
    })
}

/// The name of a `<…>` metavariable. A repeat marker (`<name>…`) is no part of it, as the
/// grammar a metavariable carries is not part of its name: an alternation names its first
/// cell (`<toml|@file>` is `toml`) and a bracketed suffix is dropped, so `<path[:ro|:rw]>`
/// and `<port[,port…]>` are `path` and `port` rather than `path[:ro` and `port[,port…]`.
fn metavar_of(tok: &str) -> Option<String> {
    if !tok.starts_with('<') {
        return None;
    }
    let end = tok.find('>')?;
    let name = &tok[1..end];
    let name = name.split(['|', '[']).next().unwrap_or(name).trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// The body of a `[value]` optional operand.
fn optional_of(tok: &str) -> Option<String> {
    if !tok.starts_with('[') || !tok.ends_with(']') {
        return None;
    }
    let inner = &tok[1..tok.len() - 1];
    metavar_of(inner).or_else(|| {
        if inner.is_empty() {
            None
        } else {
            Some(inner.to_string())
        }
    })
}

/// Whether a word of an operand row is a candidate literal rather than prose. A row that
/// says `a runtime to provision` must not read as the literals `runtime`/`provision`.
fn is_literal(tok: &str) -> bool {
    const NOISE: &[&str] = &[
        "a", "an", "the", "to", "of", "or", "and", "in", "on", "for", "with", "from", "at", "by",
        "be", "is", "are", "it", "as", "per", "via", "which", "one", "its", "their", "when", "see",
        "e.g.", "e.g", "i.e.", "(the",
    ];
    !NOISE.contains(&tok)
        && !tok.starts_with('(')
        && tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

/// Which value vocabulary a metavariable's name is, in the context of its page. The
/// pages where the name means a different registry are settled here too.
fn kind_of_metavar(name: &str, path: &[&str]) -> Option<ValueKind> {
    // A removal verb's `<rule>`, or the `<path>` of a mask, which is matched against what the file
    // holds and not against the tree: the app is filled in by the caller, which sees the line.
    if (name == "rule" || name == "path")
        && let Some(which) = removal_list(path)
    {
        return Some(ValueKind::Rules {
            which,
            line: Vec::new(),
        });
    }
    // Page-context overrides: the same metavariable means a different registry page
    // by page.
    if path.first() == Some(&"plugins") && name == "name" {
        // `<name>` means two registries under this verb, and neither is the app it means
        // everywhere else: a configured store on the `store` pages, an installed plugin's
        // directory on `plugins rm|upgrade|verify`. Keyed on the page rather than on the verb,
        // because the set of pages on each side grows.
        return Some(match path.get(1) {
            Some(&"store") => ValueKind::Stores,
            _ => ValueKind::InstalledPlugins,
        });
    }
    if path.first() == Some(&"projects") && (name == "id" || name == "project") {
        // `projects show|rm <id>`: a project tree, not a session.
        return Some(ValueKind::Projects);
    }
    if path.first() == Some(&"bundle") && name == "name" {
        // `bundle [<name>…]`, `bundle export [<name>…]`: a `[bundle.<name>]` block of the
        // global config, not the app that `<name>` means everywhere else.
        return Some(ValueKind::Bundles);
    }
    if path.starts_with(&["net", "groups"]) && name == "name" {
        // `net groups [<name>…]`, `net groups export [<name>…]`, `net groups rm <name>...`: an
        // egress group.
        return Some(ValueKind::Groups);
    }
    if path == ["app", "rm"] && name == "name" {
        return Some(ValueKind::RemovableApps);
    }
    if name == "key" {
        // `config get|set|add|rm|unset <key>`: a key each verb takes by a shape of its own, read
        // in the file the line names, which the caller fills in.
        return config_key_verb(path).map(|verb| ValueKind::ConfigKeys {
            verb,
            line: Vec::new(),
        });
    }
    if name == "entry" && path == ["config", "rm"] {
        // The list is the one at the key typed before it, which the caller fills in with the line.
        return Some(ValueKind::ConfigEntries {
            key: String::new(),
            line: Vec::new(),
        });
    }
    let base = match name {
        "id" | "pid" | "session" => ValueKind::Sessions,
        "name" | "app" | "profile" | "sketch" => ValueKind::Apps,
        "store" => ValueKind::Stores,
        "plugin" => ValueKind::InstalledPlugins,
        "scheme" => ValueKind::PluginKeys,
        "invocation" | "operation" | "task" => ValueKind::Tasks,
        // A URL is deliberately absent: it is no more a path than a rule is, and handing
        // the word to the shell would answer a `<url>` slot with the working directory.
        "path" | "file" | "dir" | "image" | "out" | "src" => ValueKind::Files,
        _ => return None,
    };
    // On the pending pages the `<id>` answers a parked request, not a session.
    if matches!(base, ValueKind::Sessions)
        && let Some(pending) = pending_kind(path)
    {
        return Some(pending);
    }
    Some(base)
}

/// The verb of a `config` page that takes a `<key>`, by what it does with the key.
fn config_key_verb(path: &[&str]) -> Option<config::manage::KeyVerb> {
    use config::manage::KeyVerb;
    Some(match path {
        ["config", "get"] => KeyVerb::Get,
        ["config", "set"] => KeyVerb::Set,
        ["config", "add"] => KeyVerb::Add,
        ["config", "rm"] => KeyVerb::Remove,
        ["config", "unset"] => KeyVerb::Unset,
        _ => return None,
    })
}

/// The pages whose `<pid>`/`<id>` is a parked id rather than a session, and the queue the id is in.
/// The two planes park apart and number apart, so an id read from one names nothing in the other.
fn pending_kind(path: &[&str]) -> Option<ValueKind> {
    match path {
        ["proc", "pending", "allow" | "deny"] => Some(ValueKind::PendingExecs),
        ["net", "pending", "allow" | "deny"] => Some(ValueKind::PendingRequests),
        _ => None,
    }
}

// -----------------------------------------------------------------------------------
// Where the value slot sits: the cursor's value kind.
// -----------------------------------------------------------------------------------

/// What the word after a flag is, when that flag takes its value as the next word rather
/// than fused to its name. Either way that word belongs to the flag and not to the operand
/// grammar: counted as an operand it would shift every slot after it, and the page would
/// read as already past its own `<id>` the moment a flag was typed first.
enum PendingWord {
    /// Some flag's value, which the operand count must skip.
    Value,
    /// The `--app` name, which also scopes what a value position reads.
    AppName,
}

/// What the words already typed after a command path did to its operand grammar.
struct Walk {
    /// The page's forms the operands typed so far fit, by index into [`operand_forms`].
    live: Vec<usize>,
    /// The position the word under the cursor would fill.
    pos: usize,
    /// The value the flag just before the cursor takes, when the cursor word is that value.
    pending_flag: Option<ValueKind>,
    /// Whether the cursor word is the value of the flag just before it, whether or not sbx can
    /// name that value's vocabulary ([`Walk::pending_flag`]).
    on_flag_value: bool,
    /// The first operand typed, for a page whose second value depends on its first
    /// (`plugins store install <store> <plugin>`).
    first_positional: Option<String>,
    /// The `--app` the line names, which scopes what a value position reads.
    app: Option<String>,
    /// Whether any operand of the page's own grammar has been typed. A flag, and the value
    /// it consumes, are not operands — a line of nothing but flags has none.
    operand_typed: bool,
}

/// Walk the words typed between a command path and the cursor, against the page's operand
/// forms. One walk answers both questions asked of a line: which position the cursor sits
/// on and what the forms still fitting take there, and whether the line has left the
/// command's own grammar.
fn walk_operands(forms: &[Vec<Operand>], path: &[&str], before: &[String]) -> Walk {
    let mut walk = Walk {
        live: (0..forms.len()).collect(),
        pos: 0,
        pending_flag: None,
        on_flag_value: false,
        first_positional: None,
        app: None,
        operand_typed: false,
    };
    let mut pending_word: Option<PendingWord> = None;
    let mut options_ended = false;
    for word in before {
        let word = word.as_str();
        // Whatever the last flag's value was, this word consumed it.
        walk.pending_flag = None;
        if let Some(pending) = pending_word.take() {
            if matches!(pending, PendingWord::AppName) {
                walk.app = Some(word.to_string());
            }
            continue;
        }
        // A bare `--` ends the flags without standing on an operand slot. Counted as a
        // positional it shifted every later word one place along the grammar, so the page's
        // own operand was offered one position too far in — or not at all. Every word after it
        // is an operand, as the parsers read it, however it is spelled: `sbx net unallow --
        // --app` removes the rule `--app`, and a second `--` is a word like any other.
        if word == "--" && !options_ended {
            options_ended = true;
            continue;
        }
        if word.starts_with('-') && !options_ended {
            let (name, inline) = match word.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (word, None),
            };
            let names_app = matches!(name, "--app" | "-a");
            match inline {
                Some(value) if names_app => walk.app = Some(value.to_string()),
                Some(_) => {}
                None if flag_takes_value(name, path) => {
                    walk.pending_flag = flag_value_kind(name, path);
                    pending_word = Some(if names_app {
                        PendingWord::AppName
                    } else {
                        PendingWord::Value
                    });
                }
                None => {}
            }
            continue;
        }
        walk.operand_typed = true;
        // The word keeps the forms it fits: one whose position here is that very word
        // (`allow`, `list`), or one that takes a value there.
        walk.live
            .retain(|&i| match operand_at(&forms[i], walk.pos) {
                Some(Operand::Literal(w)) => w == word,
                Some(Operand::Value { .. }) => true,
                None => false,
            });
        if walk.first_positional.is_none() {
            walk.first_positional = Some(word.to_string());
        }
        walk.pos += 1;
    }
    walk.on_flag_value = pending_word.is_some();
    walk
}

/// Whether the words typed after a command path have left the command's own grammar — a
/// word of its operand grammar, or of the command it launches. Until then the line is still
/// the command's, whatever flags it carries.
fn operand_typed(path: &[&str], before: &[String]) -> bool {
    walk_operands(&operand_forms(path), path, before).operand_typed
}

/// Whether the word under the cursor is the value of the flag typed just before it.
fn on_flag_value(path: &[&str], before: &[String]) -> bool {
    walk_operands(&operand_forms(path), path, before).on_flag_value
}

/// The value kind of the word under the cursor: the flag value the typed flags want, or what
/// the forms the typed operands still fit take at the position they have reached. `None`
/// means the position takes no completable value — the cursor sits on a flag or a command
/// name, or past everything the page's grammar takes.
fn cursor_value_kind(path: &[&str], before: &[String]) -> Option<ValueKind> {
    let forms = operand_forms(path);
    let Walk {
        live,
        pos,
        pending_flag,
        on_flag_value,
        first_positional,
        app,
        ..
    } = walk_operands(&forms, path, before);
    // The word after a flag that takes a value is that value, and nothing behind the flag: a
    // value sbx cannot name is not the operand or the flag the line would otherwise read on to.
    if on_flag_value {
        return pending_flag;
    }
    let mut words: Vec<String> = Vec::new();
    let mut value: Option<&str> = None;
    for &i in &live {
        match operand_at(&forms[i], pos) {
            Some(Operand::Literal(word)) if !words.contains(word) => words.push(word.clone()),
            Some(Operand::Value { name, .. }) => {
                value.get_or_insert(name);
            }
            _ => {}
        }
    }
    // The words the forms lead with are the vocabulary of their position: `bash`/`zsh`, the
    // targets of `upgrade`. Reading past them would answer with the value *behind* them, where
    // only one of those words is accepted.
    if !words.is_empty() {
        return Some(ValueKind::Literal(words));
    }
    // Where two forms reach a position with a value each, they name one vocabulary, which
    // `the_forms_that_meet_at_a_position_agree_on_what_it_takes` holds across the table.
    let name = value?;
    let kind = kind_of_metavar(name, path);
    // A removal reads the rules of the file it would edit, which the line's scope flags name, or
    // the ones the running sessions hold with `--session`.
    if let Some(ValueKind::Rules { which, .. }) = kind {
        let flags = before.split(|word| word == "--").next().unwrap_or_default();
        let given = |flag: &str| flags.iter().any(|word| word == flag);
        return Some(match (which, given("--session")) {
            (RuleList::Egress(_) | RuleList::Proc(_), true) => ValueKind::SessionRules {
                which,
                app,
                all: given("--all"),
            },
            _ => ValueKind::Rules {
                which,
                line: before.to_vec(),
            },
        });
    }
    // A `config` verb reads its keys in the file its scope flags name.
    if let Some(ValueKind::ConfigKeys { verb, .. }) = kind {
        return Some(ValueKind::ConfigKeys {
            verb,
            line: before.to_vec(),
        });
    }
    // `config rm <key> <entry>`: an entry of the list at the key just named.
    if matches!(kind, Some(ValueKind::ConfigEntries { .. })) {
        return first_positional.map(|key| ValueKind::ConfigEntries {
            key,
            line: before.to_vec(),
        });
    }
    // `plugins store install <store> <plugin>`, and `info`: the second operand is a plugin of the
    // store just named, asked of that store's signed catalogue.
    if matches!(kind, Some(ValueKind::InstalledPlugins))
        && path.len() >= 2
        && path[0] == "plugins"
        && path[1] == "store"
        && let Some(store) = first_positional
    {
        return Some(ValueKind::Catalogue(store));
    }
    kind
}

// -----------------------------------------------------------------------------------
// The value of a flag.
// -----------------------------------------------------------------------------------

/// Whether this page's parser reads the value of `flag` written against it, as `--flag=value`. The
/// launch flags and those of `upgrade` are each read by one parser, which is asked; elsewhere a flag
/// reads one where its row spells it so (`--net-learn[=level]`), and the word would be refused whole
/// anywhere else.
fn reads_inline_value(flag: &str, path: &[&str]) -> bool {
    let fused = |(row, _): &(&str, &str)| flag_tail(row, flag).is_some_and(tail_is_fused);
    let parsed = match path {
        ["run"] | ["app", "run"] => {
            let mut word = vec![OsString::from(format!("{flag}="))];
            crate::take_override_flag(&mut word, &mut config::CliOverrides::default(), "").is_some()
        }
        ["upgrade"] => super::upgrade::reads_inline_value(flag),
        _ => false,
    };
    parsed || help::options_of(path).iter().any(fused)
}

/// The value kind a documented flag takes — its `<value>` metavariable or its inline
/// `[=cell|cell]` list — or `None` when the flag takes no value. Postures the table
/// spells symbolically get their real cell list here, mirroring the parser.
fn flag_value_kind(flag: &str, path: &[&str]) -> Option<ValueKind> {
    if let Some(cells) = flag_literals(path, flag) {
        return Some(ValueKind::Literal(cells));
    }
    for (row, _) in help::options_of(path) {
        let some_tail = flag_tail(row, flag);
        let tail = match some_tail {
            Some(t) => t,
            None => continue,
        };
        // A fused `[=true|false]` list is a literal.
        if tail_is_fused(tail) {
            let inner = tail.trim_start_matches('[');
            let inner = inner.strip_suffix(']').unwrap_or(inner);
            let inner = inner.strip_prefix('=').unwrap_or(inner);
            if inner.contains('|') {
                let cells: Vec<String> = inner
                    .split('|')
                    .filter(|c| !c.is_empty())
                    .map(str::to_string)
                    .collect();
                return Some(ValueKind::Literal(cells));
            }
            continue;
        }
        if let Some(name) = metavar_of(tail) {
            if name == "toml" || name == "hex" {
                // `--config <toml|@file>`: the file half is a path the shell completes.
                return Some(ValueKind::FileRef);
            }
            if let Some(cells) = alternation_cells(tail) {
                return Some(ValueKind::Literal(cells));
            }
            if let Some(kind) = flag_metavar_kind(&name) {
                return Some(kind);
            }
        }
    }
    None
}

/// The cells of a metavariable that spells its own alternation — `<none|offscreen|wayland>`,
/// `<off|once|always>` — so a posture the table already enumerates needs no second list here.
///
/// Only when every cell is a bare word. `<toml|@file>` and `<url|tcp://host:port>` name two
/// *shapes* rather than a closed set, and `<path[:ro|:rw]>` puts its alternation inside the
/// grammar of a single value; neither is a menu.
fn alternation_cells(tail: &str) -> Option<Vec<String>> {
    let body = tail.strip_prefix('<')?.strip_suffix('>')?;
    if !body.contains('|') {
        return None;
    }
    let cells: Vec<String> = body.split('|').map(str::to_string).collect();
    cells
        .iter()
        .all(|c| {
            !c.is_empty()
                && c.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        })
        .then_some(cells)
}

/// Whether a documented flag consumes the word that follows it. The question
/// [`flag_value_kind`] answers is narrower — *which* value — and a flag whose value sbx
/// cannot complete still consumes the word after it.
///
/// A **fused** value does not, and asking the row is how that is known: `--gpu[=true|false]` is
/// optional-value, and `take_override_flag` gives it a dedicated path precisely so it never eats
/// the following argument — otherwise `sbx app --gpu <name>` would swallow the app name. Counting
/// it here made the completion disagree with the parser twice over: it offered `true`/`false` as
/// the next word, which the parser would then read as the command, and it swallowed a real operand
/// typed there, shifting every slot after it.
pub(crate) fn flag_takes_value(flag: &str, path: &[&str]) -> bool {
    help::options_of(path)
        .iter()
        .any(|(row, _)| flag_tail(row, flag).is_some_and(|tail| !tail_is_fused(tail)))
}

/// Whether a [`flag_tail`] is fused to the flag name (`--gpu[=true|false]`) rather than following
/// it as its own word (`--app <name>`). One definition, because the two readers must agree: the
/// value kind is a literal cell list only in the fused case, and the following word is consumed
/// only in the other.
fn tail_is_fused(tail: &str) -> bool {
    tail.starts_with('[')
}

/// The value cell of a flag metavar — the shared vocabulary `--app <name>`,
/// `--session <id>`, `--proxy <url>`. `None` for an enumerable or an uppercase-bound
/// (`KEY=VALUE`, `<N>`) value.
fn flag_metavar_kind(name: &str) -> Option<ValueKind> {
    if name.chars().any(|c| c.is_uppercase()) || name.contains('=') {
        return None;
    }
    match name {
        "path" | "locator" | "location" | "image" | "file" | "key-file" | "dir" | "dir:"
        | "src" => Some(ValueKind::Files),
        "session" | "id" | "pid" => Some(ValueKind::Sessions),
        // `name` is the app vocabulary because some twenty pages write `-a, --app <name>`. A page
        // whose value is a name that does not exist yet, or is not an app's at all, writes a
        // metavariable of its own — `<new-name>`, `<fs-label>` — since this table is keyed by the
        // word alone: offering installed apps for `app import --as` named exactly the values the
        // parser refuses.
        "app" | "profile" | "name" | "sketch" => Some(ValueKind::Apps),
        "store" => Some(ValueKind::Stores),
        "plugin" => Some(ValueKind::InstalledPlugins),
        "operation" | "task" => Some(ValueKind::Tasks),
        _ => None,
    }
}

/// The literal cells of the few flags whose posture the docs write symbolically. The
/// same cells the parser reads, minus the reference row overrun in the table itself.
///
/// Keyed by page, so a flag two pages share is named on both: `run` and `app run` take the
/// whole override set through one parser (`take_override_flag`), and a posture completed on
/// one launch page and not on the other would be the same flag behaving as two.
fn flag_literals(path: &[&str], flag: &str) -> Option<Vec<String>> {
    let cells: &[&str] = match (path, flag) {
        (["run"] | ["app", "run"], "--net") => {
            &["none", "shared", "ask", "allow", "deny", "allow=", "deny="]
        }
        (["net", "logs"], "--verdict") => &crate::sandbox::control::LogVerdict::TOKENS,
        // The parser takes four literals here, and the option row spells the value `<src>`, which
        // the metavariable vocabulary reads as a path: completion offered filenames for a flag
        // that accepts none of them. A cell list is what a symbolic posture is completed from, and
        // this is one.
        (["net", "rules"], "--source") => &["config", "builtin", "session"],
        // `logs --feed` takes a comma-joined subset of a closed set. The names come from the feed
        // table itself rather than a second copy of it, so a feed added there is offered here.
        // What is completed is one name: a shell splits on whitespace, so the value after a comma
        // is inside a single word and is the caller's to type.
        (["logs"], "--feed") => super::logs::FEED_NAMES,
        // `--limit <key>=<value>` takes one word holding both halves, so what is completed is the
        // key with its `=`, as `--net` offers `allow=`, and the value is the caller's to type. The
        // keys are the parser's own table.
        (["run"] | ["app", "run"], "--limit") => {
            return Some(
                config::overrides::LIMITS
                    .iter()
                    .map(|(key, _)| format!("{key}="))
                    .collect(),
            );
        }
        _ => return None,
    };
    Some(cells.iter().map(|c| (*c).to_string()).collect())
}

/// Whether a token that follows a flag name on an option row is that flag's value grammar
/// rather than the next thing the row says. The table writes a value either as a
/// metavariable (`--app <name>`, `--net-learn[=level]`) or, where the shape of the value is
/// itself the documentation, in the uppercase form `--env KEY=VALUE`. A lowercase word is
/// prose and belongs to no flag.
///
/// The uppercase form is not decorative: a flag whose value is not recognized here does not
/// consume the word after it, so that word is counted as an operand and shifts the page past
/// its own slots — the failure [`PendingWord`] describes.
fn is_value_token(tok: &str) -> bool {
    tok.starts_with('<')
        || tok.starts_with('[')
        || (tok.contains('=')
            && tok
                .chars()
                .all(|c| c.is_ascii_uppercase() || c == '=' || c == '_'))
}

/// The value grammar tail of a flag in one option row: fused to the name
/// (`--gpu[=true|false]`) or a following value token (`--app <name>`, `--env KEY=VALUE`). An
/// option row may pair a short and a long spelling; the one that matches decides.
fn flag_tail<'a>(row: &'a str, flag: &str) -> Option<&'a str> {
    let toks: Vec<&str> = row.split_whitespace().collect();
    for (i, tok) in toks.iter().enumerate() {
        // A row separates its spellings with the punctuation a reader expects, so the
        // token carrying `-a` is written `-a,`. Matching the bare name is what lets the
        // short spelling reach the same value as the long one.
        let Some(rest) = tok.trim_end_matches([',', '/']).strip_prefix(flag) else {
            continue;
        };
        if !rest.is_empty() && !rest.starts_with('[') {
            continue;
        }
        if rest.is_empty() {
            // The value follows the name, past any further spelling of it: the `<name>`
            // of `-a, --app <name>` is two tokens on from `-a`.
            for next in &toks[i + 1..] {
                if next.starts_with('-') {
                    continue;
                }
                return is_value_token(next).then_some(*next);
            }
            return None;
        }
        // The value is fused to the name: `--gpu[=true|false]`.
        return Some(rest);
    }
    None
}

// -----------------------------------------------------------------------------------
// Flags.
// -----------------------------------------------------------------------------------

/// The completable flag names in one documented option row. A row is written for a reader,
/// not for a parser: it may pair a short and a long spelling (`-a, --app`), offer two
/// opposed flags (`-g, --global / -l, --local`), carry an optional value
/// (`--gpu[=true|false]`), or name no flag at all (a bare `<file>` operand, the `--`
/// separator). Each alternative is split out and stripped of its value grammar; a row that
/// names no flag yields nothing.
fn flag_names(row: &str) -> Vec<&str> {
    row.split([',', '/'])
        .map(|part| {
            let part = part.trim();
            let end = part.find(&[' ', '[', '=', '<'][..]).unwrap_or(part.len());
            &part[..end]
        })
        .filter(|token| token.starts_with('-') && *token != "--")
        .collect()
}

/// One candidate's description, fit for a single tab-delimited line: the inline-code
/// backticks of the help prose dropped, whitespace collapsed, and the result cut to one
/// line on a word boundary.
fn describe(desc: &str) -> String {
    let flat = desc
        .replace('`', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // The width counts characters, as the menu shows them, and the cut falls after the last one.
    let Some((end, _)) = flat.char_indices().nth(DESC_WIDTH) else {
        return flat;
    };
    let head = match flat[..end].rsplit_once(' ') {
        Some((h, _)) => h,
        None => &flat[..end],
    };
    format!("{}…", head.trim_end_matches([',', ';', ':']))
}

/// The bash script. `-o default` is deliberately gone: asking bash for the filesystem
/// beside sbx's own answers would drown one in the other. Files appear only where the
/// [`FILES`] marker asks for them.
///
/// Beyond forwarding words, this script undoes bash's own word splitting: readline cuts the
/// line on `$COMP_WORDBREAKS`, whose default holds `:`, `=` and `@`, and the three live
/// *inside* words of sbx's grammar (`api.example.com:443`, `--net=allow`, `1234.5@678`). See
/// `the_bash_script_rejoins_a_word_split_on_a_word_break_character`. And it quotes what it
/// inserts, since bash puts a reply on the line as written and expands it when the line runs:
/// see `the_bash_script_inserts_a_candidate_quoted_against_expansion`.
const BASH: &str = r#"# bash completion for sbx. Generated by `sbx completion bash`.
#
# The command tree lives in the binary, not here: this function forwards the words typed
# so far and renders what comes back, so it cannot go stale as sbx grows verbs.
_sbx_complete() {
    local cand note cur head lead breaks part prev rest gap open i quoted
    local -a typed
    COMPREPLY=()
    # bash splits the line on $COMP_WORDBREAKS, which by default holds `:`, `=` and `@`. All
    # three sit inside words of sbx's own grammar (an egress rule is `host:port`, a flag's value
    # may be written `--net=allow`, a parked request is `1234.5@678`), so such a word arrives in
    # pieces, a run of these characters being one: the oracle would be asked about the fragment
    # after the last break, and the stray `:` would count as an operand. The pieces are
    # rejoined, unless the line holds a space before one: a word may begin with a break, as the
    # value of `--config @over.toml` does.
    breaks=""
    for part in : = @; do
        [[ $COMP_WORDBREAKS == *"$part"* ]] && breaks+=$part
    done
    typed=()
    prev=""
    rest=${COMP_LINE-}
    rest=${rest#*"${COMP_WORDS[0]-}"}
    # The word under the cursor is included explicitly: it is empty when the cursor sits after
    # a space, and that empty trailing word is what asks sbx for the unfiltered list.
    for ((i = 1; i <= COMP_CWORD; i++)); do
        part=${COMP_WORDS[i]-}
        gap=${rest%%[![:space:]]*}
        rest=${rest#"$gap"}
        rest=${rest#"$part"}
        if [[ ${#typed[@]} -gt 0 && -n $breaks && -z $gap ]] &&
            [[ ( -n $part && -z ${part//[$breaks]/} ) || ( -n $prev && -z ${prev//[$breaks]/} ) ]]; then
            typed[${#typed[@]} - 1]+=$part
        else
            typed+=("$part")
        fi
        prev=$part
    done
    # A word an earlier Tab inserted quoted (`\*.example.com`, see below) is asked about as the
    # word it stands for. A candidate never holds a backslash, so each one on the line is quoting.
    typed=("${typed[@]//\\/}")
    cur=""
    ((${#typed[@]})) && cur=${typed[${#typed[@]} - 1]}
    # Readline replaces only the text after the last break character, so a candidate carrying
    # the whole word would repeat the half bash keeps on the line. An `@` is replaced with what
    # follows it: bash counts it among the characters that open a word.
    head=""
    for ((i = ${#cur} - 1; i >= 0; i--)); do
        part=${cur:i:1}
        if [[ -n $breaks && $breaks == *"$part"* ]]; then
            head=${cur:0:i}
            [[ $part == @ ]] || head+=$part
            break
        fi
    done
    # sbx answers `--flag=value` with the value alone, so the flag half is handed back with it.
    # What readline keeps of the two is taken off below, all of the flag where it breaks on `=`.
    lead=""
    [[ $cur == -*=* ]] && lead="${cur%%=*}="
    open=""
    while IFS=$'\t' read -r cand note; do
        if [[ $cand == "__sbx_files__" ]]; then
            # sbx refuses to guess at a path: this word is the shell's to complete, past the flag
            # it is the value of and the `@` that says it is one.
            lead+=$note
            # `mapfile` reads one name per line, so a name holding a space stays a single
            # candidate (word splitting would offer each half as its own).
            mapfile -t COMPREPLY < <(compgen -f -- "${cur#"$lead"}")
            if [[ ${#head} -ge ${#lead} ]]; then
                # A reply that is the path itself, or its end: `-o filenames` is what has bash
                # quote it and mark a directory as one.
                compopt -o filenames 2>/dev/null
                for ((i = 0; i < ${#COMPREPLY[@]}; i++)); do
                    part=$lead${COMPREPLY[i]}
                    COMPREPLY[i]=${part#"$head"}
                done
            else
                # Behind an `@` or a flag it is no path bash can look up, so both are done here.
                for ((i = 0; i < ${#COMPREPLY[@]}; i++)); do
                    part=${COMPREPLY[i]}
                    [[ -d ${part/#\~/$HOME} ]] && part+=/ && open=1
                    part=$lead$part
                    _sbx_quote "${part#"$head"}"
                    COMPREPLY[i]=$quoted
                done
            fi
            break
        fi
        # bash inserts a reply as written, and a rule is full of what the shell expands when the
        # line runs: the `*` of `*.example.com` would turn into the files it matches, the braces
        # of `{GET,HEAD}host` into two words. So it is quoted, after the half already on the line
        # is taken off the reply, since that half is matched as typed.
        if [ -n "$cand" ]; then
            part=$lead$cand
            _sbx_quote "${part#"$head"}"
            COMPREPLY+=("$quoted")
            [[ $cand == *[=@] ]] && open=1
        fi
    done < <(sbx __complete -- "${typed[@]}" 2>/dev/null)
    # What follows `memory_max=`, `@` or a directory belongs to the same word, so no space is put
    # after it. With more than one reply bash adds none.
    if [[ -n $open && ${#COMPREPLY[@]} -eq 1 ]]; then
        compopt -o nospace 2>/dev/null
    fi
}
# Set `quoted`, which the caller holds, to $1 with a backslash before each character the shell acts
# on. `printf %q` would write a non-ASCII word in its `$'...'` form outside a UTF-8 locale, which a
# shared prefix leaves open on the line.
_sbx_quote() {
    local i acts=$' \t[]*?{}~\'"`$\\&;|<>()!#'
    quoted=""
    for ((i = 0; i < ${#1}; i++)); do
        [[ $acts == *"${1:i:1}"* ]] && quoted+="\\"
        quoted+=${1:i:1}
    done
}
complete -F _sbx_complete sbx
"#;

/// The zsh script. `_describe` renders the descriptions sbx returns; `_files` is called
/// only where sbx itself asks for a path. A colon inside a candidate is escaped before
/// `_describe` sees it, since that is the character it splits value from description on —
/// `the_zsh_script_escapes_a_colon_inside_a_candidate` holds that property.
const ZSH: &str = r#"#compdef sbx
# zsh completion for sbx. Generated by `sbx completion zsh`.
#
# The command tree lives in the binary, not here: this function forwards the words typed
# so far and renders what comes back, which cannot go stale as sbx grows verbs.
_sbx() {
    local cand desc bare
    local -a typed cands open
    # Everything after the program name, up to the word under the cursor. `(@)` inside
    # the quotes keeps that word when it is empty, which is what asks for the unfiltered
    # list, and `(Q)` takes off the quoting of a word an earlier Tab inserted
    # (`\*.example.com`), so sbx is asked about the word it stands for.
    typed=("${(@Q)words[2,CURRENT]}")
    # sbx answers `--flag=value` with the value alone, so the flag half is set aside: what is
    # matched and replaced is the rest of the word.
    if [[ $typed[-1] == -*=* ]]; then
        compset -P 1 '*='
    fi
    while IFS=$'\t' read -r cand desc; do
        if [[ $cand == "__sbx_files__" ]]; then
            # sbx refuses to guess: the path under the cursor is the shell's to complete, past
            # the `@` that says it is one.
            if [[ -n $desc ]]; then
                compset -P "$desc"
            fi
            _files
            return 0
        fi
        if [[ -z $cand ]]; then
            continue
        fi
        # `_describe` reads each element as `value:description` and splits on the FIRST
        # unescaped colon, so a candidate carrying one of its own (an egress rule
        # `api.example.com:443`, a proc rule `re:token`) was cut in two: the menu offered
        # `api.example.com` as the word to insert and `443` as its description, and Tab
        # completed a rule nobody typed. The value half is escaped here; the description
        # is everything after the separator and needs none.
        desc="${cand//:/\\:}${desc:+:$desc}"
        # What follows `memory_max=` or `@` belongs to the same word, so no space is put after it.
        if [[ $cand == *[=@] ]]; then
            open+=("$desc")
        else
            cands+=("$desc")
        fi
    done < <(sbx __complete -- "${typed[@]}" 2>/dev/null)
    # zsh keeps an unprotected `{` and what follows it apart, as an expansion being written, and
    # puts a candidate after them: a rule such as `{GET,HEAD}api.test` would be added to the part
    # of it already there. What is escaped or quoted is no expansion, and a path is `_files`'s.
    bare=${words[CURRENT]//\\?/}
    if [[ ${bare%%[\'\"]*} == *\{* ]]; then
        return 1
    fi
    if (( ${#cands} )); then
        _describe -t sbx-candidates 'sbx' cands
    fi
    if (( ${#open} )); then
        _describe -t sbx-open-candidates 'sbx' open -S ''
    fi
}

# Sourced directly (`source <(sbx completion zsh)`), the function has to be registered;
# autoloaded from $fpath, running the file *is* the first completion call.
if [[ $funcstack[1] == _sbx ]]; then
    _sbx "$@"
else
    compdef _sbx sbx
fi
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{EnvVar, TmpDir, env_lock};

    /// The word list a shell sends: the words typed, then the cursor word.
    fn words(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    fn names(xs: &[&str]) -> Vec<String> {
        candidates(&words(xs)).into_iter().map(|(n, _)| n).collect()
    }

    /// The word list for `sbx <path...> <cursor>`, the shape a shell sends while the
    /// user is partway through the word after a command path.
    fn at(path: &[&str], cursor: &str) -> Vec<String> {
        path.iter()
            .map(|s| s.to_string())
            .chain(std::iter::once(cursor.to_string()))
            .collect()
    }

    fn names_at(path: &[&str], cursor: &str) -> Vec<String> {
        candidates(&at(path, cursor))
            .into_iter()
            .map(|(n, _)| n)
            .collect()
    }

    /// [`names_at`] with words typed between the command path and the cursor.
    fn names_at_with(path: &[&str], typed: &[&str], cursor: &str) -> Vec<String> {
        let words: Vec<String> = path
            .iter()
            .chain(typed)
            .map(|s| s.to_string())
            .chain(std::iter::once(cursor.to_string()))
            .collect();
        candidates(&words).into_iter().map(|(n, _)| n).collect()
    }

    /// The file a `config` verb is pointed at completes to a path after either spelling of the
    /// flag, and both are offered.
    #[test]
    fn the_config_verbs_complete_the_file_they_are_given() {
        for verb in ["get", "set", "add", "rm", "unset", "path", "edit"] {
            let path = ["config", verb];
            for flag in ["-c", "--config"] {
                assert_eq!(
                    names_at(&["config", verb, flag], ""),
                    [FILES],
                    "{verb} {flag}"
                );
                let offered = names_at(&path, flag);
                assert!(
                    offered.iter().any(|name| name == flag),
                    "{verb}: {offered:?}"
                );
            }
        }
    }

    #[test]
    fn flag_names_reads_every_row_shape_the_table_uses() {
        // A short/long pair, the shape most option rows use.
        assert_eq!(flag_names("-a, --app <name>"), ["-a", "--app"]);
        // Two opposed flags in one row, each with both spellings.
        assert_eq!(
            flag_names("-g, --global / -l, --local"),
            ["-g", "--global", "-l", "--local"]
        );
        // An optional value, an inline value, and a value with its own bracket grammar.
        assert_eq!(flag_names("--gpu[=true|false]"), ["--gpu"]);
        assert_eq!(flag_names("--limit <key>=<value>"), ["--limit"]);
        assert_eq!(flag_names("--bind <path[:ro|:rw]>"), ["--bind"]);
        assert_eq!(flag_names("-e, --env KEY=VALUE"), ["-e", "--env"]);
        assert_eq!(
            flag_names("--optimise, --optimize"),
            ["--optimise", "--optimize"]
        );
        // Rows that name no flag: an operand, a literal value, the separator, prose.
        assert!(flag_names("<file>").is_empty());
        assert!(flag_names("[name]").is_empty());
        assert!(flag_names("tarball").is_empty());
        assert!(flag_names("(no flag)").is_empty());
        assert!(flag_names("--").is_empty());
        assert!(flag_names("-- command [args...]").is_empty());
    }

    #[test]
    fn a_value_the_table_writes_in_uppercase_is_still_a_value() {
        // A flag whose value is not recognized as one does not consume the word after it, and
        // that word is then counted as an operand — the page reads as already past its own
        // slots. The table writes a value either as a metavariable or, where the shape of the
        // value is the documentation, as `KEY=VALUE`; both are the flag's.
        assert_eq!(flag_tail("-e, --env KEY=VALUE", "--env"), Some("KEY=VALUE"));
        assert_eq!(flag_tail("-p, --param KEY=VALUE", "-p"), Some("KEY=VALUE"));
        assert_eq!(flag_tail("-a, --app <name>", "--app"), Some("<name>"));
        assert_eq!(
            flag_tail("--gpu[=true|false]", "--gpu"),
            Some("[=true|false]")
        );
        // A lowercase word after a flag is prose, not a value: `--all` takes nothing.
        assert_eq!(flag_tail("--dead", "--dead"), None);
        assert_eq!(flag_tail("-- command [args...]", "--"), None);
    }

    #[test]
    fn the_run_page_yields_only_real_flags() {
        // The worst case in the table: optional-value booleans, inline values, and a
        // bare `--` row all live on this page. Nothing may reach a menu carrying grammar.
        let flags = names(&["run", "-"]);
        assert!(flags.contains(&"--detach".to_string()));
        assert!(flags.contains(&"--net".to_string()));
        assert!(flags.contains(&"--gpu".to_string()));
        assert!(flags.contains(&"--config".to_string()));
        assert!(flags.contains(&"--limit".to_string()));
        for flag in &flags {
            assert!(
                flag.starts_with('-') && *flag != "--",
                "not a completable flag: {flag:?}"
            );
            assert!(
                !flag.contains([' ', '[', '<', '=', ',']),
                "grammar leaked into a candidate: {flag:?}"
            );
        }
    }

    #[test]
    fn a_bare_word_completes_commands_at_every_depth() {
        // The empty cursor word a shell sends after `sbx `.
        let top = names(&[""]);
        assert!(top.contains(&"run".to_string()));
        assert!(top.contains(&"completion".to_string()));
        assert!(top.contains(&"help".to_string()));
        // A prefix filters, and the answer stays sorted.
        assert_eq!(names(&["comp"]), ["completion"]);
        // Depth two and three resolve through the table.
        assert!(names(&["app", ""]).contains(&"import".to_string()));
        assert_eq!(names(&["plugins", "store", "publ"]), ["publish"]);
        // A leaf command with an operand starts its value, not a deeper subcommand.
        assert_eq!(names(&["completion", ""]), ["bash", "zsh"]);
        // A leaf command with no subcommands completes its own options instead.
        assert!(names(&["doctor", ""]).iter().all(|n| n.starts_with('-')));
    }

    #[test]
    fn help_is_transparent_and_offered() {
        assert!(names(&["help", ""]).contains(&"plugins".to_string()));
        assert_eq!(names(&["help", "plugins", "store", "rek"]), ["rekey"]);
        // A prefix immediately after `help` filters that list rather than falling
        // through: the skip fires on the first non-flag word.
        assert_eq!(names(&["help", "comp"]), ["completion"]);
    }

    #[test]
    fn an_alias_completes_what_the_name_it_stands_for_completes() {
        assert_eq!(names(&["session", "logs", "--al"]), ["--all"]);
        assert_eq!(names(&["session", "log", "--al"]), ["--all"]);
        assert_eq!(names(&["sessions", "log", "--al"]), ["--all"]);
        assert!(names(&["task", "ls", "-"]).contains(&"--session".to_string()));
        assert_eq!(
            names(&["plugins", "ls", "-"]),
            names(&["plugins", "list", "-"])
        );
        // Only canonical names are offered.
        let plugins = names(&["plugins", ""]);
        assert!(plugins.contains(&"list".to_string()));
        assert!(!plugins.contains(&"ls".to_string()));
    }

    #[test]
    fn a_positional_value_does_not_deepen_the_path() {
        // `demo-app` would be an app name, not a subcommand; the path stops there rather
        // than matching some deeper page, and flags still come from `app run`.
        assert!(names(&["app", "run", "demo-app", ""]).is_empty());
        assert!(names(&["app", "run", "demo-app", "-"]).contains(&"--help".to_string()));
        // A cursor *on* the value position asks for the value instead: whatever this
        // machine's registries hold, the answer is the value vocabulary, never a verb.
        let out = names(&["app", "run", "demo"]);
        let verbs: Vec<&str> = help::subcommands_of(&["app", "run"])
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(
            out.iter().all(|n| !verbs.contains(&n.as_str())),
            "a value position offered a command: {out:?}"
        );
    }

    #[test]
    fn a_typed_flag_does_not_close_the_commands_own_flag_menu() {
        // What ends the menu is a typed *operand*: past one, the line belongs to the launched
        // command. A flag is not one, and neither is the word a flag consumes — so a page whose
        // whole grammar is flags (`net logs`, `gc`, `net rules`) has to keep answering. It went
        // quiet after the first flag instead, and silently: typing `-` still worked, and the
        // emitted bash drops `-o default`, so the prompt simply stopped.
        let after_flag = names_at_with(&["net", "logs"], &["-f"], "");
        assert!(
            after_flag.contains(&"--verdict".to_string()),
            "the menu closed after a valueless flag: {after_flag:?}"
        );
        let after_value = names_at_with(&["net", "rules"], &["-a", "demo-app"], "");
        assert!(
            after_value.contains(&"--json".to_string()),
            "the menu closed after a flag's own value: {after_value:?}"
        );
        assert!(names_at_with(&["gc"], &["--prune"], "").contains(&"--all".to_string()));
        // A typed operand still closes it: past `sbx run ls` the words are the command's.
        assert!(names_at_with(&["run"], &["ls"], "").is_empty());
        assert!(names_at_with(&["completion"], &["bash"], "").is_empty());
    }

    #[test]
    fn past_a_double_dash_the_line_belongs_to_the_shell() {
        // Everything after `--` runs literally, so none of sbx's own names may appear —
        // and the answer is the marker rather than an empty list, which would leave
        // `sbx run -- ls <TAB>` completing nothing at all instead of the launched
        // command's own files.
        assert_eq!(names(&["run", "--", ""]), [FILES]);
        assert_eq!(names(&["run", "--", "ls", ""]), [FILES]);
        // A `-`-prefixed word past the separator is the launched command's flag, not
        // sbx's: the shell owns that word too.
        assert_eq!(names(&["run", "--", "ls", "-"]), [FILES]);
        // Before the separator, the flags of `run` are still the answer.
        assert!(names(&["run", "--det"]).contains(&"--detach".to_string()));
    }

    #[test]
    fn past_a_double_dash_a_terminator_page_still_answers_with_its_operand() {
        // `--` does not mean the same thing on every page. On the verbs that take an
        // operand a flag could be mistaken for, it ends the options and nothing more:
        // `sbx session stop -- 1234` stops the session 1234, so the word after the
        // separator is a PID and the menu is the live sessions — the shell's files there
        // would offer a path where only an id is accepted.
        assert_eq!(
            cursor_value_kind(&["session", "stop"], &words(&["--"])),
            Some(ValueKind::Sessions)
        );
        // The separator holds no operand slot of its own, so the id it protects is still
        // the first position and not the second.
        assert_eq!(
            cursor_value_kind(&["session", "stop"], &words(&[])),
            cursor_value_kind(&["session", "stop"], &words(&["--"]))
        );
        // A page that hands the rest to a launched command has no operand of its own left
        // to offer, which is what sends `run` to the shell above.
        assert_eq!(cursor_value_kind(&["run"], &words(&["--"])), None);
        // Once the page's own operand is filled, the separator changes nothing either:
        // `sbx session attach <id> -- <TAB>` is the launched command's word.
        assert_eq!(
            cursor_value_kind(&["session", "attach"], &words(&["1234", "--"])),
            None
        );
        // And the menu itself: whatever the machine's live sessions are — none, on most runs —
        // the answer is that page's own, never the shell's files. Asserted on the whole menu
        // rather than on the ids, so the test says the same thing on a host that has a session
        // running and on one that has none.
        assert_ne!(names(&["session", "stop", "--", ""]), [FILES]);
    }

    #[test]
    fn past_a_double_dash_only_a_launched_program_gets_the_shells_files() {
        // On a page that launches nothing, the words after `--` are still the page's own: a rule
        // sbx cannot enumerate offers nothing, and a word past the page's last operand is one its
        // parser refuses. The shell's files answered both, paths where `net allow` takes a rule.
        assert_eq!(names(&["net", "allow", "--", ""]), Vec::<String>::new());
        assert_eq!(
            names(&["net", "allow", "--", "api.example.com", ""]),
            Vec::<String>::new()
        );
        // A page that launches a program hands it the line once its own operands are filled.
        assert_eq!(names(&["run", "--", ""]), [FILES]);
        assert_eq!(names(&["session", "attach", "1234", "--", ""]), [FILES]);
        assert_eq!(names(&["app", "run", "x", "--", ""]), [FILES]);
    }

    #[test]
    fn the_pages_that_launch_a_program_are_read_off_their_synopses() {
        // The three pages whose `--` hands the line to a launched program, as their synopses
        // write it. `session stop` writes a `--` too, before its own ids, and is not one of them.
        // A page added with a `-- <command>` of its own lands here.
        let mut launching: Vec<String> = help::all_paths()
            .into_iter()
            .filter(|path| hands_the_rest_to_a_program(path))
            .map(|path| path.join(" "))
            .collect();
        launching.sort();
        assert_eq!(launching, ["app run", "run", "session attach"]);
    }

    #[test]
    fn past_a_double_dash_a_word_that_looks_like_a_flag_is_an_operand() {
        // `--` ends the options, so the parser reads every word after it as an operand however it
        // is spelled: `sbx net unallow -- --app` removes the rule `--app`. Read as the flag it
        // looks like, `--app` took the word under the cursor for its value and offered the apps,
        // behind a rule that takes nothing more.
        assert_eq!(
            cursor_value_kind(&["net", "unallow"], &words(&["--", "--app"])),
            None
        );
        // A second `--` is an operand too, not a second end of the options.
        assert_eq!(
            cursor_value_kind(&["net", "unallow"], &words(&["--", "--"])),
            None
        );
        // The first one still stands on no position: the rule it protects is the page's first.
        assert!(matches!(
            cursor_value_kind(&["net", "unallow"], &words(&["--"])),
            Some(ValueKind::Rules { .. })
        ));
    }

    #[test]
    fn help_is_completable_on_every_command() {
        // `--help` is documented on almost no page and works everywhere, so it is added.
        assert!(names(&["doctor", "--"]).contains(&"--help".to_string()));
        assert!(names(&["plugins", "store", "add", "--h"]).contains(&"--help".to_string()));
    }

    #[test]
    fn descriptions_survive_as_one_clean_line() {
        let d = describe("run `sbx help run`\n   for the\tdetails");
        assert_eq!(d, "run sbx help run for the details");
        let long = describe(
            "one-shot config override: inline TOML (or @file) shaped like an sbx.toml, \
             setting any field; repeatable, later wins",
        );
        assert!(long.chars().count() <= DESC_WIDTH + 1, "{long:?}");
        assert!(long.ends_with('…'));
        assert!(!long.contains("  "));

        // Every description the table can produce stays on one line, whatever its shape.
        for (_, desc) in candidates(&words(&["run", "-"])) {
            let out = describe(&desc);
            assert!(!out.contains(['\n', '\t']), "{out:?}");
        }
    }

    #[test]
    fn a_multibyte_description_is_cut_on_a_character_boundary() {
        // The width is in characters, the unit a menu shows: a description of exactly that many
        // is whole however many bytes each takes, and a longer one is cut at that many.
        assert_eq!(describe(&"é".repeat(DESC_WIDTH)), "é".repeat(DESC_WIDTH));
        assert_eq!(
            describe(&"é".repeat(DESC_WIDTH + 6)),
            format!("{}…", "é".repeat(DESC_WIDTH))
        );
    }

    // ---- value completion -------------------------------------------------------

    #[test]
    fn literal_operands_complete_from_the_page_itself() {
        // `completion` takes a shell; `upgrade` a closed set of targets.
        assert!(names_at(&["completion"], "b").contains(&"bash".to_string()));
        assert!(names_at(&["completion"], "").contains(&"zsh".to_string()));
        // Every target the parser accepts, offered by the completion. The two come from
        // independent sources — the parser reads `TARGETS`, the completion reads the help page's
        // operand list — so walking one and asserting the other is a parity check, not a test
        // computing its own expectation. A hand-kept literal here is what would silently miss a
        // target added to both the parser and the page but forgotten in this list.
        let targets = names_at(&["upgrade"], "");
        for want in super::super::upgrade::TARGETS {
            assert!(
                targets.contains(&want.to_string()),
                "upgrade does not offer {want:?}: {targets:?}"
            );
        }
    }

    #[test]
    fn a_word_written_as_an_option_row_is_offered_at_the_position_it_fills() {
        // `completion` documents the shells it takes as option rows (`bash`, `zsh`) rather than
        // as values. Those words are the only ones its position accepts, so they are what the
        // position offers.
        assert_eq!(names_at(&["completion"], ""), ["bash", "zsh"]);
        // A word that takes nothing behind it leaves nothing to offer there.
        assert_eq!(cursor_value_kind(&["completion"], &words(&["bash"])), None);
    }

    #[test]
    fn what_follows_a_verb_is_what_that_verb_takes() {
        // `proc pending allow` and `deny` take one parked id each, from the exec queue rather
        // than the session registry their `<id>` would mean elsewhere, and nothing after it.
        for verb in ["allow", "deny"] {
            assert_eq!(
                cursor_value_kind(&["proc", "pending", verb], &words(&[])),
                Some(ValueKind::PendingExecs),
                "behind `proc pending {verb}`"
            );
        }
        assert_eq!(
            cursor_value_kind(&["proc", "pending", "allow"], &words(&["1.2"])),
            None
        );
        assert_eq!(
            cursor_value_kind(&["proc", "pending", "deny"], &words(&["1.*"])),
            None
        );
        // The listing takes no operand, so a word behind it is offered nothing.
        assert_eq!(
            cursor_value_kind(&["proc", "pending"], &words(&["allw"])),
            None
        );
        // A repeated value fills every position after its own: `session stop <id>...` and
        // `projects rm <id>...` take any number of ids, and the second is completed like the first.
        assert_eq!(
            cursor_value_kind(&["session", "stop"], &words(&["1234"])),
            Some(ValueKind::Sessions)
        );
        assert_eq!(
            cursor_value_kind(&["projects", "rm"], &words(&["a", "b"])),
            Some(ValueKind::Projects)
        );
        // The table writes the repeat both ways, `...` and `…`.
        assert_eq!(
            cursor_value_kind(&["bundle"], &words(&["a"])),
            Some(ValueKind::Bundles)
        );
        // A value written once is filled once.
        assert_eq!(
            cursor_value_kind(&["session", "attach"], &words(&["1234"])),
            None
        );
    }

    #[test]
    fn the_forms_that_meet_at_a_position_agree_on_what_it_takes() {
        // `cursor_value_kind` answers a position from every form the line still fits and reads
        // the first value it finds there. That holds only while two forms that reach a position
        // together never ask for two vocabularies there, nor one a word and the other a value.
        // A page whose rows break it lands here.
        let mut clashes: Vec<String> = Vec::new();
        for path in help::all_paths() {
            let at =
                |k: usize, what: String| format!("sbx {}: {what} at position {k}", path.join(" "));
            let forms = operand_forms(path);
            for a in &forms {
                for b in &forms {
                    for k in 0..a.len().max(b.len()) {
                        match (operand_at(a, k), operand_at(b, k)) {
                            // Two different words part the forms: nothing further meets.
                            (Some(Operand::Literal(x)), Some(Operand::Literal(y))) if x != y => {
                                break;
                            }
                            (
                                Some(Operand::Value { name: x, .. }),
                                Some(Operand::Value { name: y, .. }),
                            ) if kind_of_metavar(x, path) != kind_of_metavar(y, path) => {
                                clashes.push(at(k, format!("<{x}> and <{y}>")));
                            }
                            (Some(Operand::Literal(word)), Some(Operand::Value { name, .. })) => {
                                clashes.push(at(k, format!("`{word}` and <{name}>")));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        clashes.sort();
        clashes.dedup();
        assert!(
            clashes.is_empty(),
            "these positions are asked for two things at once, and the completion offers only \
             one of them:\n{}",
            clashes.join("\n")
        );
    }

    #[test]
    fn flag_values_complete_the_cells_of_the_value() {
        // `--net <posture>`: the cells of the posture, with the list shorthands.
        let cells = names_at(&["run", "--net"], "");
        for want in ["none", "shared", "ask", "allow", "deny", "allow=", "deny="] {
            assert!(
                cells.contains(&want.to_string()),
                "run --net does not offer {want:?}: {cells:?}"
            );
        }
        // `--verdict <v>` on `net logs` offers every verdict the flag parses — the completion is
        // one of the surfaces that must *offer* the set rather than accept one of it, so it is
        // derived from the set and this checks the derivation reaches the shell.
        let verdict = names_at(&["net", "logs", "--verdict"], "");
        for token in crate::sandbox::control::LogVerdict::TOKENS {
            assert!(
                verdict.contains(&token.to_string()),
                "`--verdict` must offer `{token}`: {verdict:?}"
            );
        }
        // An inline `[=…]` list: `--gpu[=true|false]`. The value is fused, so it belongs to the
        // flag's own word and never to the next one: `take_override_flag` gives these three flags a
        // path that does not consume the following argument, so a cell offered there would produce
        // a line the parser reads as `sbx run <command>` with the cell standing in for the command.
        let gpu = names_at(&["run"], "--gpu=");
        assert_eq!(gpu, ["false", "true"], "the cells, on the flag's own word");
        let after_gpu = names_at(&["run", "--gpu"], "");
        assert!(
            !after_gpu.iter().any(|c| c == "true" || c == "false"),
            "the word after a bare `--gpu` is the command's own, not the flag's value: {after_gpu:?}"
        );

        // A flag that takes a file hands the word to the shell — including one whose
        // metavariable carries its own grammar, `--bind <path[:ro|:rw]>`.
        assert_eq!(names_at(&["run", "--bind"], ""), [FILES]);
        assert_eq!(
            names_at(&["plugins", "store", "publish", "--key"], ""),
            [FILES]
        );
        // A metavariable that spells its own alternation is its own cell list, so a
        // posture the table already enumerates needs no second copy in the code.
        assert_eq!(
            names_at(&["run", "--gui"], ""),
            ["none", "offscreen", "wayland"]
        );
        assert_eq!(
            names_at(&["run", "--notify"], ""),
            ["always", "off", "once"]
        );
    }

    /// `<toml|@file>` and `<hex|@file>` name a file only behind an `@`: a path offered without it
    /// would be read as the value itself, and refused. The marker carries the `@`, so the shell
    /// looks up what follows it.
    #[test]
    fn a_value_that_may_be_a_file_is_completed_behind_its_at_sign() {
        let row = |name: &str, desc: &str| (name.to_string(), desc.to_string());
        let sign = row("@", "a file to read the value from");
        let key = |verb| ["plugins", "store", verb, "--key"];
        for path in [
            &["run", "--config"][..],
            &["app", "run", "--config"],
            &key("add"),
            &key("verify"),
            &key("rekey"),
        ] {
            assert_eq!(
                candidates(&at(path, "")),
                std::slice::from_ref(&sign),
                "{path:?}"
            );
            assert_eq!(candidates(&at(path, "@ov")), [row(FILES, "@")], "{path:?}");
            // The value written out, and a home the shell leaves unexpanded behind the `@`.
            for typed in ["net", "@~/over.toml"] {
                assert_eq!(
                    names_at(path, typed),
                    Vec::<String>::new(),
                    "{path:?} {typed}"
                );
            }
        }
    }

    /// `--flag=value` is one word to the parser of a launch and to a flag whose row writes its value
    /// so. Any other flag written that way is refused whole, and completing its value would offer a
    /// line the verb does not take.
    #[test]
    fn a_value_written_against_its_flag_is_completed_where_it_is_read() {
        for (path, typed, wants) in [
            (&["run"][..], "--net=sh", &["shared"][..]),
            (&["app", "run"], "--limit=memory_h", &["memory_high="]),
            (&["run"], "--config=", &["@"]),
            (&["run"], "--bind=/e", &[FILES]),
            (&["app", "run"], "--net-learn=do", &["domain"]),
            (&["upgrade"], "--project=/e", &[FILES]),
            (&["upgrade"], "--dry-run=", &[]),
            (&["net", "logs"], "--verdict=al", &[]),
            (&["config", "show"], "--app=", &[]),
            (&["net", "rules"], "--source=", &[]),
        ] {
            assert_eq!(names_at(path, typed), wants, "{path:?} {typed}");
        }
    }

    /// The name `--as` gives is one to file the import under, so none that exists is offered.
    #[test]
    fn the_name_an_import_is_filed_under_is_not_completed() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let _data = EnvVar::set("SBX_DATA_DIR", tmp.join("data"));
        for dir in ["apps", "bundles", "net-groups"] {
            let dir = tmp.join("sbx").join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("held.toml"), "").unwrap();
        }
        for verb in [
            &["app", "import"][..],
            &["bundle", "import"],
            &["net", "groups", "import"],
        ] {
            let typed: Vec<&str> = verb.iter().copied().chain(["f", "--as"]).collect();
            assert_eq!(names_at(&typed, ""), Vec::<String>::new(), "{verb:?}");
        }
    }

    #[test]
    fn a_flag_value_does_not_take_an_operand_slot() {
        // `-n 20` is the value of `--lines`, not the `<id>` of `session logs`. Counting it
        // as one shifts every slot after it, and the page then reads as already past its
        // operand: the menu goes quiet exactly when a flag was typed first.
        let words = |xs: &[&str]| -> Vec<String> { xs.iter().map(|s| s.to_string()).collect() };
        let path = &["session", "logs"];
        assert_eq!(cursor_value_kind(path, &[]), Some(ValueKind::Sessions));
        assert_eq!(
            cursor_value_kind(path, &words(&["-n", "20"])),
            Some(ValueKind::Sessions),
            "a short flag's value took the operand slot"
        );
        assert_eq!(
            cursor_value_kind(path, &words(&["--lines", "20"])),
            Some(ValueKind::Sessions)
        );
        // A flag that takes no value leaves the slot alone either way.
        assert_eq!(
            cursor_value_kind(path, &words(&["--all"])),
            Some(ValueKind::Sessions)
        );
        // On the flag's own value word, that value is what is being completed.
        assert_eq!(
            cursor_value_kind(&["test", "net"], &words(&["-a"])),
            Some(ValueKind::Apps),
            "the short spelling of a valued flag must reach the same value as the long one"
        );
        // The same for `upgrade`, whose `--app` narrows an in-cage roll: a page that declares the
        // flag in the shared `-a, --app <name>` spelling gets the app-name value for free, so this
        // is what would catch a row written in some other shape.
        for spelling in [vec!["--app"], vec!["provision", "-a"]] {
            assert_eq!(
                cursor_value_kind(&["upgrade"], &words(&spelling)),
                Some(ValueKind::Apps),
                "upgrade --app must complete app names ({spelling:?})"
            );
        }
    }

    #[test]
    fn a_launch_override_reads_the_same_on_both_launch_pages() {
        // `run` and `app run` take the whole override set through one parser, and `app run`
        // accepts an override *before* the app name. A page that names those flags without their
        // value grammar makes every one of them valueless: the value word is then counted as the
        // `<name>` operand, and the profiles are never offered again on that line.
        let path = &["app", "run"];
        assert_eq!(cursor_value_kind(path, &[]), Some(ValueKind::Apps));
        for typed in [
            vec!["--detach"],
            vec!["--net", "none"],
            vec!["--env", "FOO=bar"],
            vec!["--bind", "/data"],
            vec!["--limit", "tasks_max=4096"],
            vec!["--config", "@over.toml"],
        ] {
            assert_eq!(
                cursor_value_kind(path, &words(&typed)),
                Some(ValueKind::Apps),
                "`sbx app run {} <TAB>` no longer completes the app name",
                typed.join(" ")
            );
        }
        // And the flag's own value word answers with the same cells on both pages — one parser
        // reads it, so a posture completed on one launch page and not the other is one flag
        // behaving as two.
        let cells = names_at(&["app", "run", "--net"], "");
        assert_eq!(cells, names_at(&["run", "--net"], ""));
        assert!(cells.contains(&"none".to_string()), "{cells:?}");
    }

    #[test]
    fn a_removal_verb_completes_the_rules_already_written() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx").join("apps")).unwrap();
        std::fs::write(
            tmp.join("sbx").join("sbx.toml"),
            "[network]\nmode = \"allow\"\nallow = [\"api.example.com\"]\ndeny = [\"evil.example.com\"]\n\
             [proc]\nmode = \"ask\"\nallow = [\"/usr/bin/git\"]\n\
             [fs]\ndeny = [\"keys/*.pem\"]\nreadonly = [\"vendor\"]\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("sbx").join("apps").join("demo-app.toml"),
            "cmd = [\"true\"]\n[network]\nmode = \"allow\"\nallow = [\"only.the.app\"]\n",
        )
        .unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());

        // The rule a removal could take out is the only argument it accepts, so that is
        // what the position offers — and each verb offers only its own list.
        let global = |path: &[&str]| names_at_with(path, &["-g"], "");
        assert_eq!(global(&["net", "unallow"]), ["api.example.com"]);
        assert_eq!(global(&["net", "undeny"]), ["evil.example.com"]);
        assert_eq!(global(&["proc", "unallow"]), ["/usr/bin/git"]);
        // A mask is matched against what the file holds and not against the tree, so the files the
        // shell would offer are not what these take.
        for (verb, mask) in [("undeny", "keys/*.pem"), ("unreadonly", "vendor")] {
            assert_eq!(global(&["fs", verb]), [mask]);
        }
        assert_eq!(names_at(&["fs", "deny"], ""), [FILES]);
        // With `-g`, `--app` moves the scope to that app's own profile, which is the file the
        // removal would edit.
        let scoped = names_at_with(&["net", "unallow"], &["-g", "--app", "demo-app"], "");
        assert_eq!(scoped, ["only.the.app"]);
        // The add verb takes a rule that is *not* there yet, so it offers none of them.
        let added = names_at_with(&["net", "allow"], &["-g"], "");
        assert!(!added.contains(&"api.example.com".to_string()), "{added:?}");
    }

    /// The rules offered are those of the one file the line names, the project's unless it says
    /// otherwise: a rule of another file is one the verb would answer is not there.
    #[test]
    fn the_rules_offered_are_those_of_the_file_the_line_names() {
        let _lock = env_lock();
        let home = TmpDir::new();
        let project = TmpDir::new();
        let table = |rule: &str| format!("[network]\nmode = \"deny\"\nallow = [\"{rule}\"]\n");
        std::fs::create_dir_all(home.join("sbx/apps")).unwrap();
        std::fs::write(home.join("sbx/sbx.toml"), table("global.test")).unwrap();
        std::fs::write(home.join("sbx/apps/demo.toml"), table("profile.test")).unwrap();
        let inline = |app: &str, rule: &str| {
            table(rule).replace("[network]", &format!("[app.{app}.network]"))
        };
        let own = [
            table("project.test"),
            inline("demo", "overlay.test"),
            inline("\"a/b\"", "misnamed.test"),
        ];
        std::fs::write(project.join(".sbx.toml"), own.concat()).unwrap();
        std::fs::write(project.join("other.toml"), table("other.test")).unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let other = project.join("other.toml").display().to_string();
        let egress = RuleList::Egress(config::manage::EgressList::Allow);
        for (line, offers) in [
            (&[][..], &["project.test"][..]),
            (&["-l"], &["project.test"]),
            (&["-g"], &["global.test"]),
            // The last one given is the scope, as the verb reads it.
            (&["-g", "--local"], &["project.test"]),
            (&["-a", "demo"], &["overlay.test"]),
            (&["-a", "demo", "--global"], &["profile.test"]),
            (&["--"], &["project.test"]),
            // What the verb refuses has nothing to take out.
            (&["-c", &other], &[]),
            (&["-g", "-a", "../sbx"], &[]),
            (&["-a", "a/b"], &[]),
            (&["--trust"], &[]),
        ] {
            let found = rule_values(egress, &words(line), project.path());
            let found: Vec<_> = found.iter().map(|(rule, _)| rule.as_str()).collect();
            assert_eq!(found, offers, "{line:?}");
        }
    }

    /// With `--session`, a removal offers the rules the running sessions hold, each verb those of its
    /// own list, and the ones of the config file no more: a session cannot let go of them.
    #[test]
    fn a_removal_from_a_session_completes_the_rules_it_was_given() {
        use crate::sandbox::control::{self, Verdict};
        use crate::sandbox::given::Held;
        use crate::web::Machine;
        let _lock = env_lock();
        let config = TmpDir::new();
        std::fs::create_dir_all(config.join("sbx")).unwrap();
        std::fs::write(
            config.join("sbx").join("sbx.toml"),
            "[network]\nmode = \"deny\"\nallow = [\"written.test\"]\n",
        )
        .unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", config.path());
        let machine = Machine::new();
        let data = machine.data.path();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", data);
        let me = std::process::id();
        for (verdict, rule) in [(Verdict::Allow, "given.test"), (Verdict::Deny, "no.test")] {
            control::inject_rule(data, me, verdict, rule, Held::Session).unwrap();
        }
        control::inject_mute(data, me, "quiet.test").unwrap();
        machine
            .overlay
            .remember(crate::proc_policy::Verdict::Deny, "curl", Held::Session);

        // The session is one of another project than the working directory.
        let all = ["--session", "--all"];
        for (path, offers) in [
            (["net", "unallow"], &["https://given.test"][..]),
            (["net", "undeny"], &["https://no.test"]),
            (["net", "unmute"], &["https://quiet.test"]),
            (["proc", "unallow"], &[]),
            (["proc", "undeny"], &["curl"]),
        ] {
            assert_eq!(names_at_with(&path, &all, ""), offers, "{path:?}");
            assert_eq!(
                names_at_with(&path, &["--session"], ""),
                [""; 0],
                "{path:?}"
            );
        }
        let of =
            |app: &str| names_at_with(&["net", "unallow"], &["--session", "--all", "-a", app], "");
        assert_eq!(of("demo"), ["https://given.test"]);
        assert_eq!(of("other"), [""; 0]);
        // `--` ends the flags, and what follows it is the rule.
        assert_eq!(
            cursor_value_kind(&["net", "unallow"], &words(&["--session", "--"])),
            Some(ValueKind::SessionRules {
                which: RuleList::Egress(config::manage::EgressList::Allow),
                app: None,
                all: false,
            })
        );
        let written = names_at_with(&["net", "unallow"], &["-g"], "");
        assert_eq!(written, ["written.test"]);
    }

    /// `net pending allow|deny <TAB>` offers the network requests parked for an answer, read from
    /// each session's egress control socket as `sbx net pending` lists them, and in the id form
    /// those verbs take back (`<pid>.<seq>@<ticks>`). The `[proc]` plane's parked execs are another
    /// queue, answered by `sbx proc pending`, and an id of theirs names nothing here.
    #[test]
    fn the_net_pending_pages_offer_the_parked_network_requests() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", data.path());
        // No registry record: as for `sbx net pending`, the control socket is the whole session.
        let pid = 424_242u32;
        let socket = crate::sandbox::control::control_socket(data.path(), pid);
        std::fs::create_dir_all(socket.parent().unwrap()).expect("create the control directory");
        let listener = UnixListener::bind(&socket).expect("bind the stand-in control socket");
        let session = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("accept a control connection");
                let mut cmd = String::new();
                BufReader::new(&stream)
                    .read_line(&mut cmd)
                    .expect("read the command");
                if cmd.trim_end() != "LIST" {
                    return;
                }
                let _ = (&stream).write_all(
                    b"pending seq=3 inc=77 port=443 waiting=2 host=api.test method=GET path=/v1/x\nok\n",
                );
            }
        });

        let offered: Vec<_> = ["allow", "deny"]
            .map(|verb| names_at(&["net", "pending", verb], ""))
            .into();
        let _ = (&UnixStream::connect(&socket).expect("poke the stand-in")).write_all(b"QUIT\n");
        session.join().expect("the stand-in session thread");
        for names in offered {
            assert!(
                names.contains(&"424242.3@77".to_string()),
                "the parked network request is not offered: {names:?}"
            );
        }
    }

    #[test]
    fn a_pending_page_waits_one_budget_however_many_sessions_say_nothing() {
        // Every session is asked for its parked requests on a keystroke, with a short budget to
        // answer. Asked one after the other, twenty that accept the connection and never answer
        // held the prompt for twenty budgets, and the session asked after them answered too late
        // to count. Asked at once, the Tab waits one budget and keeps the session that answers.
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", data.path());
        let control = crate::sandbox::control::control_dir(data.path());
        std::fs::create_dir_all(&control).expect("create the control directory");
        // Bound and never accepted: a connect succeeds, and the answer never comes.
        let _silent: Vec<UnixListener> = (101..121)
            .map(|pid| {
                UnixListener::bind(crate::sandbox::control::control_socket(data.path(), pid))
                    .expect("bind a silent control socket")
            })
            .collect();
        // The pids are asked in order, so this one comes last.
        let socket = crate::sandbox::control::control_socket(data.path(), 999);
        let listener = UnixListener::bind(&socket).expect("bind the answering control socket");
        let session = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("accept a control connection");
                let mut cmd = String::new();
                BufReader::new(&stream)
                    .read_line(&mut cmd)
                    .expect("read the command");
                if cmd.trim_end() != "LIST" {
                    return;
                }
                let _ = (&stream)
                    .write_all(b"pending seq=4 inc=8 port=443 waiting=1 host=a.test path=/\nok\n");
            }
        });

        let offered = crate::testutil::returns_within(
            std::time::Duration::from_millis(1500),
            "a Tab over twenty sessions that say nothing",
            || registry_values(&ValueKind::PendingRequests),
        );
        let _ = (&UnixStream::connect(&socket).expect("poke the stand-in")).write_all(b"QUIT\n");
        session.join().expect("the answering session thread");
        let names: Vec<&str> = offered.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            ["999.4@8"],
            "only the session that answered is offered"
        );
    }

    #[test]
    fn a_proc_pending_page_waits_one_budget_however_many_sessions_say_nothing() {
        // The `[proc]` side of the test above, reached through the session registry: twenty live
        // sessions whose exec control sockets accept the connection and never answer.
        struct Reaped(Vec<std::process::Child>);
        impl Drop for Reaped {
            fn drop(&mut self) {
                for child in &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", data.path());
        let registry = crate::session::Registry::at(data.path());
        let mut stand_ins = Reaped(Vec::new());
        let mut silent = Vec::new();
        for _ in 0..20 {
            let child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn a stand-in session");
            let pid = child.id();
            stand_ins.0.push(child);
            registry
                .register(&crate::session::Session {
                    project: PathBuf::from("/tmp"),
                    pid,
                    start_ticks: crate::session::read_start_ticks(pid)
                        .expect("the stand-in's start time"),
                    kind: crate::session::Kind::Shell,
                    runtime: crate::session::SessionRuntime::Project,
                    detached: false,
                })
                .expect("register the stand-in session");
            let socket = proc_control::proc_control_socket(data.path(), pid);
            std::fs::create_dir_all(socket.parent().expect("a parent"))
                .expect("create the exec control directory");
            silent.push(
                std::os::unix::net::UnixListener::bind(&socket)
                    .expect("bind a silent exec control socket"),
            );
        }
        let offered = crate::testutil::returns_within(
            std::time::Duration::from_millis(1500),
            "a Tab over twenty live sessions that say nothing",
            || registry_values(&ValueKind::PendingExecs),
        );
        assert!(offered.is_empty(), "{offered:?}");
    }

    #[test]
    fn asking_at_once_waits_one_budget_and_no_longer_than_the_answers_take() {
        // Fifty questions that never answer, then one that answers at once. Asked in turn, the
        // first held the Tab for good; asked in turn with a budget each, for fifty budgets; with
        // one budget spent in turn, the last was never asked. Asked at once, the Tab waits one
        // budget and keeps the answer.
        let mut held = Vec::new();
        let mut asks: Vec<Ask<&'static str>> = Vec::new();
        for _ in 0..50 {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            held.push(tx);
            asks.push(Box::new(move || {
                let _ = rx.recv();
                vec!["silent"]
            }));
        }
        asks.push(Box::new(|| vec!["answered"]));
        let got = crate::testutil::returns_within(
            std::time::Duration::from_secs(5),
            "fifty questions that never answer",
            move || asked_at_once(asks, std::time::Duration::from_millis(100)),
        );
        drop(held);
        assert_eq!(got, ["answered"]);
        // The budget runs from the asking, not from the last answer: answers that keep arriving
        // inside it of each other do not stretch it.
        let asks: Vec<Ask<u64>> = (1..=40u64)
            .map(|n| {
                Box::new(move || {
                    std::thread::sleep(std::time::Duration::from_millis(50 * n));
                    vec![n]
                }) as Ask<u64>
            })
            .collect();
        let kept = crate::testutil::returns_within(
            std::time::Duration::from_secs(1),
            "forty answers fifty milliseconds apart",
            move || asked_at_once(asks, std::time::Duration::from_millis(100)),
        );
        // How many fit depends on how fast the threads start on a loaded machine; a budget that
        // stretched with each answer would keep every one of them.
        assert!(kept.len() < 40, "the budget stretched: {kept:?}");
        // And once every question has answered, nothing waits for the rest of the budget.
        let asks: Vec<Ask<u32>> = (0..5u32)
            .map(|n| Box::new(move || vec![n]) as Ask<u32>)
            .collect();
        let mut got = crate::testutil::returns_within(
            std::time::Duration::from_secs(2),
            "five questions that answer at once",
            move || asked_at_once(asks, std::time::Duration::from_secs(10)),
        );
        got.sort_unstable();
        assert_eq!(got, [0, 1, 2, 3, 4]);
    }

    #[test]
    fn a_session_slot_reads_the_live_registry() {
        // `SBX_DATA_DIR` is what the rest of the binary reads to find the real data
        // directory, so pinning it to a fixture takes the lock the whole binary shares.
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let registry = crate::session::Registry::at(tmp.path());
        let session = crate::session::Session::current(
            PathBuf::from("/tmp"),
            crate::session::Kind::Shell,
            crate::session::SessionRuntime::Project,
        )
        .expect("the test process itself is a live session");
        registry.register(&session).expect("a registered session");
        let pid = session.pid.to_string();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", tmp.path());

        // `session logs <TAB>` completes the registered pid.
        assert!(names_at(&["session", "logs"], "").contains(&pid));
        assert!(names_at(&["session", "stop"], "").contains(&pid));
        // A prefix filters: `session stop <first digits>` narrows the same pid.
        assert!(names_at(&["session", "stop"], &pid[..pid.len().saturating_sub(1)]).contains(&pid));
    }

    #[test]
    fn a_store_with_a_catalogue_completes_its_archive() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let data = tmp.join("data");
        let checkout = data.join("stores").join("hub").join("checkout");
        std::fs::create_dir_all(&checkout).expect("the store checkout dir");
        std::fs::write(
            checkout.join("catalogue.toml"),
            "[plugin.foo]\nscheme = \"x\"\nversion = \"1.2\"\n\
             description = \"test plugin\"\npath = \"plugin/foo\"\n\
             sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
        )
        .expect("a catalogue fixture");
        let _data_dir = EnvVar::set("SBX_DATA_DIR", &data);

        // The configured stores are the configured value set: `<data>/stores/hub`.
        let names: Vec<String> = registry_values(&ValueKind::Stores)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(names.contains(&"hub".to_string()), "stores: {names:?}");

        // ... and the store's catalogue plugins answer after its name, with versions.
        for verb in ["install", "info"] {
            assert_eq!(
                cursor_value_kind(&["plugins", "store", verb], &words(&["hub"])),
                Some(ValueKind::Catalogue("hub".to_string())),
                "{verb}"
            );
        }
        let cat: Vec<String> = registry_values(&ValueKind::Catalogue("hub".to_string()))
            .into_iter()
            .map(|(n, d)| format!("{n}={d}"))
            .collect();
        assert!(cat.contains(&"foo=v1.2".to_string()), "catalogue: {cat:?}");
    }

    #[test]
    fn a_config_file_offers_its_keys_and_tasks() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx")).unwrap();
        std::fs::write(
            tmp.join("sbx").join("sbx.toml"),
            "[defaults]\nfoo = 1\n[task.deploy]\nrun = \"true\"\n",
        )
        .unwrap();
        // The global file and the profile dir live under `$XDG_CONFIG_HOME/sbx`; the data
        // directory is pinned too, since a task slot resolves the layout before reading it.
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let _data_dir = EnvVar::set("SBX_DATA_DIR", tmp.join("data"));

        let keys = names_at_with(&["config", "unset"], &["-g"], "");
        assert!(keys.contains(&"defaults".to_string()), "{keys:?}");
        assert!(keys.contains(&"task.deploy".to_string()), "{keys:?}");

        let tasks: Vec<String> = registry_values(&ValueKind::Tasks)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(tasks.contains(&"deploy".to_string()), "tasks: {tasks:?}");
    }

    #[test]
    fn a_config_file_is_read_as_the_toml_it_is() {
        // Read off its lines, a file lost the task whose header carries a comment, or spaces
        // around its dot; offered `defaults`, the `[task]` section's own settings, as a task, and
        // a table nested in a task as another; took a header line inside a multi-line string for
        // a table; and named an `[[array]]` with its brackets.
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx")).unwrap();
        std::fs::write(
            tmp.join("sbx").join("sbx.toml"),
            "[task]\nnote = \"not an entry\"\n\
             [task.deploy] # ship it\nrun = \"true\"\n\
             [ task . spaced ]\nrun = \"true\"\n\
             [task.\"quoted\"]\nrun = \"true\"\n\
             [task.defaults]\ntimeout = 5\n\
             [task.build.env]\nX = \"1\"\n\
             [app.web]\nimage = \"x\"\n\
             [notes]\nmeta.k = 1\ntext = \"\"\"\n[task.fake]\n\"\"\"\n\
             [[things]]\nx = 1\n",
        )
        .unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());

        let tasks = declared_tasks();
        for want in ["deploy", "spaced", "quoted", "build"] {
            assert!(
                tasks.iter().any(|t| t == want),
                "the task {want:?} is missing: {tasks:?}"
            );
        }
        for not in ["defaults", "build.env", "note", "fake"] {
            assert!(
                !tasks.iter().any(|t| t == not),
                "{not:?} is no task: {tasks:?}"
            );
        }
        // Every key the file holds is one `unset` takes, however it was declared: by a header
        // spelled any way, by a deeper header that implies it, by a dotted key, as an `[[array]]`.
        let keys = names_at_with(&["config", "unset"], &["-g"], "");
        for want in [
            "task",
            "task.note",
            "task.deploy",
            "task.spaced",
            "task.quoted",
            "task.defaults",
            "task.build",
            "task.build.env.X",
            "app",
            "app.web",
            "notes.meta",
            "notes.text",
            "things",
        ] {
            assert!(
                keys.iter().any(|k| k == want),
                "the key {want:?} is missing: {keys:?}"
            );
        }
        // `get` takes a single value and none of the tables, however each was declared.
        let values = names_at_with(&["config", "get"], &["-g"], "");
        for want in [
            "task.note",
            "task.deploy.run",
            "task.spaced.run",
            "task.quoted.run",
            "task.build.env.X",
            "app.web.image",
            "notes.meta.k",
            "notes.text",
        ] {
            assert!(
                values.iter().any(|k| k == want),
                "the value {want:?} is missing: {values:?}"
            );
        }
        for not in [
            "task",
            "task.deploy",
            "app",
            "app.web",
            "notes.meta",
            "things",
        ] {
            assert!(
                !values.iter().any(|k| k == not),
                "{not:?} is no value: {values:?}"
            );
        }
        assert!(
            !keys.iter().any(|k| k.contains('[') || k.contains("fake")),
            "{keys:?}"
        );
    }

    #[test]
    fn a_config_that_is_a_fifo_does_not_stall_the_completion() {
        // A Tab reads the config files in front of it, and a cloned repository decides what its
        // `.sbx.toml` is. A FIFO there held the prompt for good: nothing writes to it, and a
        // blocking open waits for a writer.
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx")).unwrap();
        crate::testutil::make_fifo(&tmp.join("sbx").join("sbx.toml"));
        crate::testutil::make_fifo(&tmp.join(config::PROJECT_CONFIG));
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        crate::testutil::returns_within(
            std::time::Duration::from_secs(5),
            "reading a config file that is a FIFO",
            declared_tasks,
        );
        for scope in [&[][..], &["-g"][..]] {
            let line: Vec<String> = scope.iter().map(|w| w.to_string()).collect();
            let cwd = tmp.path().to_path_buf();
            let keys = crate::testutil::returns_within(
                std::time::Duration::from_secs(5),
                "reading the keys of a config file that is a FIFO",
                move || config_key_values(config::manage::KeyVerb::Unset, &line, &cwd, ""),
            );
            assert!(keys.is_empty(), "{scope:?}: {keys:?}");
        }
    }

    /// The apps, bundles and groups offered are those a file of their directory declares, which a
    /// project's config beside them does not.
    #[test]
    fn a_project_config_beside_the_profiles_is_offered_as_no_name() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let _data = EnvVar::set("SBX_DATA_DIR", tmp.join("data"));
        for dir in ["apps", "bundles", "net-groups"] {
            let dir = tmp.join("sbx").join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("kept.toml"), "").unwrap();
            std::fs::write(dir.join(config::PROJECT_CONFIG), "").unwrap();
        }
        for kind in [ValueKind::Apps, ValueKind::Bundles, ValueKind::Groups] {
            let names: Vec<String> = value_candidates(&kind, "")
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            assert_eq!(names, ["kept"]);
        }
    }

    #[test]
    fn a_config_key_is_offered_to_the_verbs_that_take_it() {
        // `config get <TAB>` offered the tables of the file and its tasks, which `get` refuses as
        // not a single value or does not know, and none of the keys it takes; and each verb was
        // offered the same words, whatever shape of key it takes.
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx")).unwrap();
        std::fs::write(
            tmp.join("sbx").join("sbx.toml"),
            "nixpkgs = \"abc\"\nlist = [\"a\"]\n\
             [network]\nmode = \"deny\"\nallow = [\"example.com\"]\n\
             [env]\nFOO = \"bar\"\n[task.build]\ncmd = \"true\"\n",
        )
        .unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let offered = |verb: &str| names_at_with(&["config", verb], &["-g"], "");
        // A task is a table like any other here, which no verb but `unset` takes whole.
        let values = ["env.FOO", "network.mode", "nixpkgs", "task.build.cmd"];
        assert_eq!(offered("get"), values);
        let mut settable = vec!["list", "network.allow"];
        settable.extend(values);
        settable.sort();
        assert_eq!(offered("set"), settable);
        // `network.allow` is a rule list, which `add` hands to `sbx net allow` and `rm` takes from.
        assert_eq!(offered("add"), ["list"]);
        assert_eq!(offered("rm"), ["list", "network.allow"]);
        let mut held = vec!["env", "network", "task", "task.build"];
        held.extend(settable);
        held.sort();
        assert_eq!(offered("unset"), held);
        assert_eq!(
            names_at_with(&["config", "get"], &["-g"], "net"),
            ["network.mode"]
        );
        // What the file holds at a key is never shown beside it: `[env]` and `[secret]` hold
        // secrets, and a menu is read over a shoulder.
        let described: Vec<(String, String)> = candidates(&words(&["config", "get", "-g", ""]))
            .into_iter()
            .filter(|(_, about)| !about.is_empty())
            .collect();
        assert!(described.is_empty(), "{described:?}");
    }

    #[test]
    fn the_keys_offered_are_those_of_the_file_the_line_names() {
        // A key verb reads one file, the project's unless a flag names another, and an `--app` key
        // in that app's own table. Read off both config files whatever the line said, a key of
        // the global file was offered to a verb that would read the project's, and `--app` was not
        // read at all.
        use config::manage::KeyVerb::{Add, Get, Remove};
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let project = tmp.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let profile = config::profile_path("demo").unwrap();
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        std::fs::write(tmp.join("sbx").join("sbx.toml"), "nixpkgs = \"global\"\n").unwrap();
        std::fs::write(&profile, "image = \"profile\"\n").unwrap();
        std::fs::write(
            project.join(config::PROJECT_CONFIG),
            "[env]\nP = \"1\"\n[app.demo]\ncmd = \"x\"\n\
             [app.demo.network]\nallow = [\"a.example\"]\n",
        )
        .unwrap();
        let other = tmp.join("other.toml");
        std::fs::write(&other, "other = 1\n").unwrap();
        let keys = |verb, line: &[&str]| {
            let line: Vec<String> = line.iter().map(|w| w.to_string()).collect();
            let mut keys: Vec<String> = config_key_values(verb, &line, &project, "")
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            keys.sort();
            keys
        };
        let other = other.to_str().unwrap();
        assert_eq!(keys(Get, &[]), ["app.demo.cmd", "env.P"]);
        assert_eq!(keys(Get, &["-g"]), ["nixpkgs"]);
        assert_eq!(keys(Get, &["-g", "-l"]), ["app.demo.cmd", "env.P"]);
        assert_eq!(keys(Get, &["-c", other]), ["other"]);
        assert_eq!(keys(Get, &["--", "-g"]), ["app.demo.cmd", "env.P"]);
        assert_eq!(keys(Get, &["-a", "demo"]), ["cmd"]);
        assert_eq!(keys(Get, &["-a", "demo", "-g"]), ["image"]);
        // A rule list is judged by its whole key: `add` hands `app.demo.network.allow` to
        // `sbx net allow`, and `rm` takes an entry out of it.
        assert_eq!(keys(Add, &["-a", "demo"]), Vec::<String>::new());
        assert_eq!(keys(Remove, &["-a", "demo"]), ["network.allow"]);
        // A line the verb refuses, or a file it cannot read, offers nothing: no other file is read
        // in its place.
        for refused in [
            &["-a", "bad/name"][..],
            &["--nope"][..],
            &["--app=demo"][..],
            &["-c", "missing.toml"][..],
        ] {
            assert_eq!(keys(Get, refused), Vec::<String>::new(), "{refused:?}");
        }
    }

    #[test]
    fn the_word_typed_so_far_reaches_a_key_a_long_table_would_crowd_out() {
        // Read in full before the word typed so far was applied, a long table name over many keys
        // spent the budget of spelled keys before the one the word asks for was reached.
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx")).unwrap();
        let mut body = format!("[bb]\nk = 1\n[{}]\n", "a".repeat(64 * 1024));
        for i in 0..64 {
            body.push_str(&format!("k{i} = 1\n"));
        }
        std::fs::write(tmp.join("sbx").join("sbx.toml"), body).unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        assert_eq!(names_at_with(&["config", "get"], &["-g"], "b"), ["bb.k"]);
    }

    /// `config rm <key>` completes an entry of the list at that key, in the file the line names,
    /// under the app's own table when `--app` names one inline. One the verb would read as a flag
    /// waits for a bare `--`, a value that is no text is left out, and the entry `config add` is
    /// given is the caller's to type.
    #[test]
    fn an_entry_to_remove_is_completed_from_the_list_at_the_key() {
        let _lock = env_lock();
        let home = TmpDir::new();
        let project = TmpDir::new();
        std::fs::create_dir_all(home.join("sbx")).unwrap();
        std::fs::write(
            home.join("sbx").join("sbx.toml"),
            "forward = [8080, \"9090:90\"]\n\
             [fs]\ndeny = [\".env\", \"secrets/\", \".env\", \"--trust\"]\n\
             [env]\nFOO = \"bar\"\n",
        )
        .unwrap();
        std::fs::write(
            project.join(config::PROJECT_CONFIG),
            "[fs]\ndeny = [\"own/\"]\n[app.demo.fs]\ndeny = [\"demo/\"]\n",
        )
        .unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let rm = |typed: &[&str], cursor: &str| names_at_with(&["config", "rm"], typed, cursor);
        assert_eq!(rm(&["-g", "fs.deny"], ""), [".env", "secrets/"]);
        assert_eq!(rm(&["fs.deny", "-g"], "s"), ["secrets/"]);
        assert_eq!(
            rm(&["-g", "fs.deny", "--"], ""),
            ["--trust", ".env", "secrets/"]
        );
        assert_eq!(rm(&["-g", "forward"], ""), ["9090:90"]);
        for (key, why) in [
            ("env.FOO", "a value that is no list"),
            ("fs", "a table"),
            ("fs.readonly", "a key that is not there"),
            ("fs..deny", "a key no verb reads"),
        ] {
            assert_eq!(rm(&["-g", key], ""), Vec::<String>::new(), "{why}");
        }
        // Past the entry, the verb takes nothing more.
        assert_eq!(rm(&["-g", "fs.deny", ".env"], ""), Vec::<String>::new());
        assert_eq!(
            names_at_with(&["config", "add"], &["-g", "fs.deny"], ""),
            Vec::<String>::new()
        );

        let of = |line: &[&str]| {
            let line: Vec<String> = line.iter().map(|word| word.to_string()).collect();
            let found = config_entry_values("fs.deny", &line, project.path());
            found
                .into_iter()
                .map(|(entry, _)| entry)
                .collect::<Vec<_>>()
        };
        assert_eq!(of(&["fs.deny"]), ["own/"]);
        assert_eq!(of(&["-a", "demo", "fs.deny"]), ["demo/"]);
        assert_eq!(of(&["-a", "bad/name", "fs.deny"]), Vec::<String>::new());
        assert_eq!(of(&["--nope", "fs.deny"]), Vec::<String>::new());
    }

    #[test]
    fn a_key_the_verb_would_read_as_a_flag_is_not_offered() {
        // A cloned `.sbx.toml` decides its own keys: `"--trust" = 1` completed `config set <TAB>`
        // to the flag that trusts the file the command then writes, and `"-g" = 1` to a scope flag.
        use config::manage::KeyVerb::{Set, Unset};
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::write(
            tmp.join(config::PROJECT_CONFIG),
            "\"--trust\" = \"x\"\n\"-g\" = 1\n\"--\" = 2\n\"-\" = 3\n[env]\n\"-c\" = \"y\"\n\
             [app.demo]\n\"--trust\" = 4\n\"-a\" = 5\n",
        )
        .unwrap();
        let keys = |verb, line: &[&str]| {
            let line: Vec<String> = line.iter().map(|w| w.to_string()).collect();
            let mut keys: Vec<String> = config_key_values(verb, &line, tmp.path(), "")
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            keys.sort();
            keys
        };
        // `-` alone is an operand to the verb, and a dash inside a key is no flag.
        assert_eq!(
            keys(Set, &[]),
            ["-", "app.demo.--trust", "app.demo.-a", "env.-c"]
        );
        assert_eq!(keys(Set, &["-a", "demo"]), Vec::<String>::new());
        // Each key offered is read back as the one operand it is, the line's flags unchanged.
        let offered = keys(Unset, &[]);
        assert!(
            offered.contains(&"app.demo.--trust".to_string()),
            "{offered:?}"
        );
        for key in offered {
            let alone = crate::split_scope(&[OsString::from(&key)]).unwrap();
            assert_eq!(alone.positionals, [key.as_str()]);
            assert!(
                !alone.trust && !alone.scope_explicit && alone.app.is_none(),
                "{key}"
            );
        }
    }

    #[test]
    fn a_name_that_is_not_an_app_completes_the_vocabulary_of_its_own_page() {
        // `<name>` means an application on most pages, and these are the pages where it does not:
        // an operation to invoke, a `[bundle.<name>]` block, an egress group. Answering them with
        // the app profiles offers exactly the words those verbs refuse — and for `task run` the
        // two pages of one vocabulary disagreed, since `task list` already said `<operation>`.
        assert_eq!(
            cursor_value_kind(&["task", "run"], &[]),
            Some(ValueKind::Tasks)
        );
        assert_eq!(
            cursor_value_kind(&["task", "list"], &[]),
            Some(ValueKind::Tasks)
        );
        assert_eq!(
            cursor_value_kind(&["bundle"], &[]),
            Some(ValueKind::Bundles)
        );
        assert_eq!(
            cursor_value_kind(&["bundle", "export"], &[]),
            Some(ValueKind::Bundles)
        );
        assert_eq!(
            cursor_value_kind(&["net", "groups"], &[]),
            Some(ValueKind::Groups)
        );
        assert_eq!(
            cursor_value_kind(&["net", "groups", "export"], &[]),
            Some(ValueKind::Groups)
        );
        assert_eq!(
            cursor_value_kind(&["net", "groups", "rm"], &[]),
            Some(ValueKind::Groups)
        );
    }

    #[test]
    fn the_global_config_names_its_bundles_and_egress_groups() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("sbx").join("bundles")).unwrap();
        std::fs::create_dir_all(tmp.join("sbx").join("net-groups")).unwrap();
        std::fs::write(
            tmp.join("sbx").join("sbx.toml"),
            "[network]\nmode = \"deny\"\n\n[network.groups]\ninline-group = [\"github.com\"]\n\
             \n[bundle.inline-bundle]\npackages = [\"nix:jq\"]\n",
        )
        .unwrap();
        for (name, entries) in [
            ("ci-hosts", "github.com"),
            ("anthropic", "api.anthropic.com"),
        ] {
            std::fs::write(
                tmp.join("sbx")
                    .join("net-groups")
                    .join(format!("{name}.toml")),
                format!("entries = [\"{entries}\"]\n"),
            )
            .unwrap();
        }
        std::fs::write(
            tmp.join("sbx").join("bundles").join("claude.toml"),
            "packages = [\"nix:jq\"]\n",
        )
        .unwrap();
        let _config_home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());

        // Both vocabularies live as one file per name, under the directory the loader reads:
        // `bundles/<name>.toml` and `net-groups/<name>.toml`, the names `sbx bundle import` and
        // `sbx net groups import` write.
        let names = |kind: &ValueKind| -> Vec<String> {
            value_candidates(kind, "")
                .into_iter()
                .map(|(n, _)| n)
                .collect()
        };
        assert_eq!(names(&ValueKind::Groups), ["anthropic", "ci-hosts"]);
        assert_eq!(names(&ValueKind::Bundles), ["claude"]);
        // An inline section of `sbx.toml` is dropped on load with a warning, so completing it
        // would offer a name the verb behind it then refuses.
        assert!(!names(&ValueKind::Bundles).contains(&"inline-bundle".to_string()));
        assert!(!names(&ValueKind::Groups).contains(&"inline-group".to_string()));
        // The entries of a group are rules, not names: only what a `@<name>` can reference is
        // offered, and a rule is never a candidate here.
        assert!(!names(&ValueKind::Groups).contains(&"github.com".to_string()));
    }

    // ---- exhaustive sweeps over the whole table ----------------------------------

    // These tests pin the properties above over *every* command path there is, so a page
    // added tomorrow is covered the moment it lands.

    #[test]
    fn every_command_path_in_the_table_completes() {
        let mut checked = 0;
        for path in help::all_paths() {
            let (name, parent) = path.split_last().expect("a page path is never empty");
            let name = *name;

            // The parent must be a page (or the root). A subcommand whose parent has no
            // page is unreachable by completion *and* by `sbx help`, since both derive a
            // listing from the same path prefix.
            assert!(
                help::is_command_path(parent),
                "{path:?}: its parent {parent:?} has no page, so this name can never be offered"
            );

            // The three states a word passes through as it is typed: nothing, one
            // character, the whole name, each offering it.
            for cursor in ["", &name[..1], name] {
                let offered = names_at(parent, cursor);
                assert!(
                    offered.contains(&name.to_string()),
                    "{path:?}: not offered for the cursor word {cursor:?} (got {offered:?})"
                );
            }

            // And through the same transparent `help` prefix.
            let via_help: Vec<&str> = std::iter::once("help")
                .chain(parent.iter().copied())
                .collect();
            assert!(
                names_at(&via_help, "").contains(&name.to_string()),
                "{path:?}: not offered under `sbx help {}`",
                parent.join(" ")
            );
            checked += 1;
        }
        // A sweep that silently swept nothing would pass; assert it saw the surface.
        assert!(checked > 80, "only {checked} command paths swept");
    }

    #[test]
    fn every_documented_flag_completes_on_the_page_that_documents_it() {
        let mut checked = 0;
        for path in help::all_paths() {
            let offered = names_at(path, "-");
            for (row, _) in help::options_of(path) {
                for flag in flag_names(row) {
                    assert!(
                        offered.contains(&flag.to_string()),
                        "sbx {}: documents {flag:?} but does not complete it (offers {offered:?})",
                        path.join(" ")
                    );
                    assert!(
                        names_at(path, &flag[..2].to_string()[..]).contains(&flag.to_string()),
                        "sbx {}: {flag:?} is not offered for the prefix {:?}",
                        path.join(" "),
                        &flag[..2]
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 100, "only {checked} documented flags swept");
    }

    /// The invariant `no_page_offers_a_malformed_candidate` states is checked there against every
    /// help *page*. A page is not the only source: `rule_values` reads egress and proc rules out of
    /// the config files a removal would edit, and one of those is the project file — which may have
    /// been authored by whoever wrote the repository the user cloned. A rule is not a bare word by
    /// construction (`re:<regex>` admits `(`, `)`, `|`, `$`), and the emitted bash inserts a
    /// candidate into `COMPREPLY` with no quoting of its own.
    ///
    /// So the invariant needed somewhere to hold, not only somewhere to be asserted.
    #[test]
    fn a_candidate_the_shell_would_expand_is_never_offered() {
        for bad in [
            "re:$(id)",
            "re:`id`",
            "re:a|b",
            "re:(a)",
            "host.test;reboot",
            "a b",
            "quote\"d",
            "amp&",
            "redirect>x",
            "bang!",
            "hash#",
            "",
        ] {
            assert!(
                !insertable(bad),
                "{bad:?} would be inserted onto the user's command line as typed"
            );
        }
        // The shapes a rule legitimately takes still pass, or the gate would silence the feature
        // for exactly the rules people write. Glob and brace characters run nothing, and the
        // scripts insert them quoted, so they stay.
        for good in [
            "github.com",
            "*.example.com",
            "tcp://db.internal:5432",
            "tcp://[::1]:22",
            "http://example.com:8080/path",
            "{GET,HEAD}example.com",
            "example.com/v1/*",
            "1234",
            "1234.7",
            "--json",
            FILES,
        ] {
            assert!(insertable(good), "{good:?} must still be offered");
        }
    }

    /// A candidate is shown in the menu and then held on the command line, and a terminal acts on
    /// a control character or a character that reorders a line wherever it is written: a C1
    /// control as much as a C0 one, and a bidi override that would make the line read otherwise
    /// than it runs. The names a candidate is read from include a rule in the project file and a
    /// directory entry, neither of which sbx chose.
    #[test]
    fn a_candidate_the_terminal_would_act_on_is_never_offered() {
        let offered: Vec<&str> = [
            "re:a\u{1b}[31mb",
            "re:a\u{7f}b",
            "re:a\u{9b}31mb",
            "re:a\u{85}b",
            "re:a\u{202e}b",
            "re:a\u{2066}b",
            "re:a\u{200f}b",
            "re:a\u{2028}b",
        ]
        .into_iter()
        .filter(|bad| insertable(bad))
        .collect();
        assert!(
            offered.is_empty(),
            "a terminal would act on these as candidates: {offered:?}"
        );
    }

    #[test]
    fn no_page_offers_a_malformed_candidate() {
        // The walk reaches the pending pages, whose ids are asked of every live session's control
        // socket. Pinned to an empty data directory under the lock the binary shares, so it asks
        // neither the host's sessions nor the stand-ins another test registered.
        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", data.path());
        for path in help::all_paths() {
            // A flag candidate is a bare flag: never a metavariable, an alternation, or
            // the `--` separator.
            for flag in names_at(path, "-") {
                assert!(
                    flag.starts_with('-') && flag != "--",
                    "sbx {}: {flag:?} is not a flag",
                    path.join(" ")
                );
                assert!(
                    !flag.contains([' ', '[', ']', '<', '>', '=', ',', '/', '|', '(', ')']),
                    "sbx {}: grammar leaked into the candidate {flag:?}",
                    path.join(" ")
                );
            }
            // A candidate of a value position is a bare word (the marker the shell
            // turns into a path is the only exception); a `-`-word is an option of
            // the path itself, offered at the bare cursor.
            for name in names_at(path, "") {
                if name == FILES {
                    continue;
                }
                if name.starts_with('-') {
                    assert!(
                        name != "--" && !name.contains('='),
                        "sbx {}: {name:?} is not an option",
                        path.join(" ")
                    );
                    continue;
                }
                // A removal offers the rules the working directory's config holds, which are
                // that file's and not the grammar's. `insertable` is what stands between them
                // and a shell.
                if removal_list(path).is_some() {
                    continue;
                }
                // A value candidate is a single word the shell can insert as typed: a
                // registry name, a pid, a `<pid>.<seq>` id, a cell of the grammar. Never
                // a metavariable, an alternation, or a fragment of prose.
                assert!(
                    !name.is_empty()
                        && !name.contains(char::is_whitespace)
                        && !name.contains(['<', '>', '[', ']', '|', '(', ')', ',', '`', '=']),
                    "sbx {}: {name:?} is not a bare candidate",
                    path.join(" ")
                );
            }
        }
    }

    /// The metavariables sbx deliberately does not complete, because the set each names is
    /// not one this machine holds. Everything else the grammar names must map to a value
    /// vocabulary; see [`every_value_position_is_completed_or_declared_unenumerable`].
    ///
    /// Declared by name, not by position: the same name means the same kind of value
    /// wherever it appears. A name that means something enumerable on one page and not on
    /// another is settled in `kind_of_metavar`, which sees the page, and never reaches here.
    const NOT_ENUMERABLE: &[&str] = &[
        // A number: a count, a duration, a size, a port.
        "N", "n", "secs", "duration", "port",
        // Free text the user is composing, not choosing: a value being set, a search
        // substring, a host pattern.
        "value", "substr", "h", "query",
        // A rule being *written*. Its removal twin completes from what is already there
        // (`kind_of_metavar` answers `<rule>` on `net unallow` and friends); an add takes
        // precisely the rule that is not in the list yet.
        "rule",
        // A list entry `config add` is given: one that is not in the list yet. `config rm` takes
        // one that is, and completes it.
        "entry", // A locator, not a local name: a URL to fetch, a flake ref to resolve.
        "url", "git-url", "ref",
        // An HTTP method. The proxy's rule grammar takes any verb rather than a closed
        // set, so there is no list to offer.
        "verb",
        // A seccomp relaxation token (`ptrace`, `clone:newuser`), whose vocabulary belongs
        // to the filter builder rather than to the CLI grammar.
        "token",
        // A one-shot `[fs]` mask: `deny=<path>` or `readonly=<path>`. The side is a closed pair but
        // the path is not, and completing the two words alone would offer a value the parser
        // refuses (a side with no path).
        "mask",
        // An exec target being asked about: a basename or an in-cage path. What the cage may run is
        // the question `sbx test proc` exists to answer, so the set cannot be offered as the answer.
        "program",
        // A name that does not exist yet: the one an import is being given. Offering the installed
        // apps, as the plain `<name>` spelling does, would name exactly the values the parser
        // refuses.
        "new-name",
        // A filesystem label, which names a mount point rather than anything sbx keeps a list of.
        "fs-label",
        // The package a one-shot `--package <package>=<backend:locator>` adds: a name the launch
        // gives it, not one of anything sbx holds.
        "package",
    ];

    #[test]
    fn every_value_position_is_completed_or_declared_unenumerable() {
        // The sweeps above pin the *commands* and the *options* of every page. This is the
        // third surface: a metavariable that is neither mapped to a value vocabulary nor
        // declared unenumerable is a silent hole — the position offers nothing, and nothing
        // in the tree says whether that was meant. A page added tomorrow lands here.
        let mut holes: Vec<String> = Vec::new();
        for path in help::all_paths() {
            let named = |what: &str| format!("sbx {}: {what}", path.join(" "));
            for operand in operand_forms(path).into_iter().flatten() {
                let Operand::Value { name, .. } = operand else {
                    continue;
                };
                if kind_of_metavar(&name, path).is_some() || NOT_ENUMERABLE.contains(&&*name) {
                    continue;
                }
                holes.push(named(&format!("the operand <{name}>")));
            }
            for (row, _) in help::options_of(path) {
                for flag in flag_names(row) {
                    let Some(tail) = flag_tail(row, flag) else {
                        continue;
                    };
                    if flag_value_kind(flag, path).is_some() {
                        continue;
                    }
                    // A value with no metavariable to declare (a fused cell list) is
                    // answered above; what is left is a named one that is not.
                    let Some(name) = metavar_of(tail) else {
                        continue;
                    };
                    if NOT_ENUMERABLE.contains(&&*name) {
                        continue;
                    }
                    holes.push(named(&format!("{flag} <{name}>")));
                }
            }
        }
        holes.sort();
        holes.dedup();
        assert!(
            holes.is_empty(),
            "these value positions complete nothing and say nothing about it — map the \
             metavariable in `kind_of_metavar`/`flag_metavar_kind`, or add it to \
             `NOT_ENUMERABLE` with the reason:\n{}",
            holes.join("\n")
        );
    }

    #[test]
    fn the_word_after_a_flag_that_takes_a_value_is_that_value_and_nothing_else() {
        // A flag that takes the next word for its value owns that word, whether or not sbx can
        // say what the value may be. Where it could not, the position offered what stands behind
        // the flag: the page's own flags (`run --env <TAB>`), or the operand the value is not
        // (`session stop --delay <TAB>` offered session ids for a number of seconds).
        assert_eq!(names(&["run", "--env", ""]), Vec::<String>::new());
        assert_eq!(names(&["run", "--package", ""]), Vec::<String>::new());
        assert_eq!(names(&["net", "logs", "--host", ""]), Vec::<String>::new());
        assert_eq!(
            cursor_value_kind(&["session", "stop"], &words(&["--delay"])),
            None
        );
        // Once the value is typed, the line is the page's again.
        assert_eq!(
            cursor_value_kind(&["session", "stop"], &words(&["--delay", "5"])),
            Some(ValueKind::Sessions)
        );
        assert!(names(&["run", "--env", "X=1", ""]).contains(&"--detach".to_string()));
        // A value sbx can name is still offered, and only that.
        assert_eq!(
            names(&["run", "--gui", ""]),
            ["none", "offscreen", "wayland"]
        );
    }

    #[test]
    fn a_key_value_flag_is_not_completed_from_its_key_alone() {
        // A flag whose value is `<key>=<value>` takes one word holding both halves, so the
        // vocabulary of the key alone answers it wrongly: `--limit` offered the config's tables
        // and `--package` the installed apps, neither of them a word the flag takes. Such a value
        // is a closed set of `key=` cells, or nothing to offer.
        let mut wrong: Vec<String> = Vec::new();
        for path in help::all_paths() {
            for (row, _) in help::options_of(path) {
                for flag in flag_names(row) {
                    let Some(tail) = flag_tail(row, flag) else {
                        continue;
                    };
                    if !tail.contains(">=<") {
                        continue;
                    }
                    match flag_value_kind(flag, path) {
                        None => {}
                        Some(ValueKind::Literal(cells))
                            if cells.iter().all(|c| c.ends_with('=')) => {}
                        Some(kind) => {
                            wrong.push(format!("sbx {} {flag} {tail}: {kind:?}", path.join(" ")));
                        }
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // What the two launch pages now offer for `--limit`: its keys, each with its `=`.
        for page in [&["run", "--limit"][..], &["app", "run", "--limit"]] {
            assert_eq!(
                names_at(page, ""),
                ["memory_high=", "memory_max=", "tasks_max="],
                "sbx {}",
                page.join(" ")
            );
        }
    }

    #[test]
    fn every_candidate_renders_as_one_clean_line() {
        // The walk reaches the pending pages, whose ids are asked of every live session's control
        // socket. Pinned to an empty data directory under the lock the binary shares, so it asks
        // neither the host's sessions nor the stand-ins another test registered.
        let _lock = env_lock();
        let data = TmpDir::new();
        let _data_dir = EnvVar::set("SBX_DATA_DIR", data.path());
        // The protocol is line-and-tab delimited, so a description with either would
        // split a candidate in two or graft onto the wrong name.
        for path in help::all_paths() {
            for cursor in ["", "-"] {
                for (name, desc) in candidates(&at(path, cursor)) {
                    if name == FILES {
                        continue;
                    }
                    let rendered = describe(&desc);
                    assert!(
                        !rendered.contains(['\t', '\n']),
                        "sbx {}: {name:?} has a multi-line description: {rendered:?}",
                        path.join(" ")
                    );
                    assert!(
                        !rendered.contains('`'),
                        "sbx {}: {name:?} kept its inline-code backticks: {rendered:?}",
                        path.join(" ")
                    );
                    assert!(
                        rendered.chars().count() <= DESC_WIDTH + 1,
                        "sbx {}: {name:?} has an over-long description: {rendered:?}",
                        path.join(" ")
                    );
                }
            }
        }
    }

    #[test]
    fn help_is_offered_once_and_never_under_itself() {
        // `sbx help help` has no page, so offering it again would name a command that
        // does not exist. The transparency fires exactly once.
        assert!(names(&[""]).contains(&"help".to_string()));
        assert!(!names(&["help", ""]).contains(&"help".to_string()));
        assert!(!names(&["help", "he"]).contains(&"help".to_string()));
    }

    /// A candidate may carry a colon of its own — [`insertable`] admits one deliberately, and both
    /// `rule_values` sources produce them: an egress rule is `host:port`, a proc rule can be
    /// `re:…`. `_describe` reads each element as `value:description` and splits on the first
    /// unescaped colon, so such a candidate was cut in half: the menu inserted the truncated word
    /// and rendered the rest as its description, which for `api.example.com:443` completed a
    /// *different rule* than the one offered.
    ///
    /// Pinned on the emitted text rather than driven through a real zsh, which the drives in
    /// `tests/completion.rs` do only where zsh is installed: what a generated script must contain
    /// is a property of this constant.
    #[test]
    fn the_zsh_script_escapes_a_colon_inside_a_candidate() {
        assert!(
            !ZSH.contains(r#"cands+=("${cand}:"#),
            "the value half must not reach `_describe` raw — a candidate's own colon would split it"
        );
        assert!(
            !ZSH.contains(r#"cands+=("$cand")"#),
            "the description-less push splits on the same colon and needs the same escape"
        );
        // The description is the remainder after the separator, so it is left alone — and it is
        // colon-free anyway only by accident, never by rule.
        assert!(ZSH.contains(r#"desc="${cand//:/\\:}${desc:+:$desc}""#));
        // And a candidate really can carry one, or this would be guarding nothing.
        assert!(insertable("api.example.com:443"));
        assert!(insertable("re:token"));
    }

    /// bash cuts the line into `COMP_WORDS` on `$COMP_WORDBREAKS` before a completion function
    /// runs, and its default set holds `:`, `=` and `@`, which live *inside* words of sbx's own
    /// grammar: an egress rule is `host:port`, a flag's value may be written `--net=allow`, and a
    /// parked request is `1234.5@678`.
    ///
    /// The word under the cursor therefore reached the oracle as nothing but its last fragment,
    /// while the stray break character was counted as an operand and pushed the page past its own
    /// slots. zsh splits on neither, so the two shells answered differently for one keystroke.
    ///
    /// Driven through a real bash with a stub `sbx`, since what has to hold is the *request* the
    /// script makes and the candidate it hands back — neither of which is visible in its text. The
    /// stub also keeps the drive off the binary and off this machine's registries.
    #[test]
    fn the_bash_script_rejoins_a_word_split_on_a_word_break_character() {
        let tmp = TmpDir::new();
        let script = tmp.join("sbx.bash");
        let asked = tmp.join("asked");
        std::fs::write(&script, BASH).expect("the emitted script");
        let driver = r#"
sbx() { printf '%s\n' "$@" > @asked@; printf "$answer\tan egress rule\n"; }
source @script@
run() {
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    COMPREPLY=()
    _sbx_complete
    printf 'ASKED:%s\n' "$(tr '\n' '|' < @asked@)"
    printf 'REPLY:%s\n' "${COMPREPLY[*]}"
}
answer=api.example.com:443
# The default breaks: bash hands `api.example.com:44` over as three words.
COMP_WORDBREAKS=$' \t\n"\'@><=;|&(:'
COMP_LINE='sbx net unallow api.example.com:44'
COMP_WORDS=(sbx net unallow api.example.com : 44)
run
# A run of break characters is one word of the split.
COMP_LINE='sbx net unallow tcp://[::1]:4'
COMP_WORDS=(sbx net unallow tcp : //[ :: 1] : 4)
answer='tcp://[::1]:443'
run
# A parked request, of which bash replaces the `@` with what follows it.
COMP_LINE='sbx net pending allow 12.3@4'
COMP_WORDS=(sbx net pending allow 12.3 @ 4)
answer=12.3@456
run
# A word that begins with a break is a word of its own where a space stands before it.
COMP_LINE='X=@1 sbx run --config  @ov'
COMP_WORDS=(sbx run --config @ ov)
answer=@over
run
COMP_LINE='sbx run --config=@ov'
COMP_WORDS=(sbx run --config =@ ov)
answer=@over
run
# A shell that does not break on the colon sends the word whole, and keeps it whole.
COMP_WORDBREAKS=$' \t\n'
COMP_LINE='sbx net unallow api.example.com:44'
COMP_WORDS=(sbx net unallow api.example.com:44)
answer=api.example.com:443
run
COMP_LINE='sbx run --net=al'
COMP_WORDS=(sbx run --net=al)
answer=allow
run
"#
        .replace("@script@", &crate::testutil::sh_word(&script))
        .replace("@asked@", &crate::testutil::sh_word(&asked));

        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(&driver)
            .output()
            .expect("drive the emitted bash script");
        assert!(
            out.status.success(),
            "the driver failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        // The oracle is asked about the word being typed, not about the fragment after the
        // break — and the candidate carries only the half bash will replace, or the rule the
        // menu offers would be inserted behind the one already on the line.
        assert_eq!(
            lines,
            [
                "ASKED:__complete|--|net|unallow|api.example.com:44|",
                "REPLY:443",
                "ASKED:__complete|--|net|unallow|tcp://[::1]:4|",
                "REPLY:443",
                "ASKED:__complete|--|net|pending|allow|12.3@4|",
                "REPLY:@456",
                "ASKED:__complete|--|run|--config|@ov|",
                "REPLY:@over",
                "ASKED:__complete|--|run|--config=@ov|",
                "REPLY:@over",
                "ASKED:__complete|--|net|unallow|api.example.com:44|",
                "REPLY:api.example.com:443",
                "ASKED:__complete|--|run|--net=al|",
                "REPLY:--net=allow",
            ],
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// bash inserts a `COMPREPLY` entry onto the line as written, and the rule grammar is full of
    /// characters the shell expands when the line runs: the `*` of `*.example.com`, the braces of
    /// `{GET,HEAD}host`. Inserted bare, a wildcard rule reached `sbx net unallow` as whatever files
    /// it matched in the working directory, and a verb-scoped one as two words. What has to hold
    /// is the word bash reads back out of the inserted text, so that is what is asserted, in a
    /// directory holding a file the glob matches.
    #[test]
    fn the_bash_script_inserts_a_candidate_quoted_against_expansion() {
        let tmp = TmpDir::new();
        let script = tmp.join("sbx.bash");
        let asked = tmp.join("asked");
        std::fs::write(&script, BASH).expect("the emitted script");
        std::fs::write(tmp.join("www.example.com"), "").expect("a file the glob matches");
        // Outside a UTF-8 locale too, where a non-ASCII byte is not a printable character.
        let driver = r#"
export LC_ALL=C
cd @dir@ || exit 1
sbx() { printf '%s\n' "$@" > @asked@; printf '*.example.com\t\n{GET,HEAD}api.test\t\n*.x:443\t\ncafé*\t\ntcp://[::1]:22\t\na?b\t\n~x\t\n'; }
source @script@
COMP_WORDBREAKS=$' \t\n"\'@><=;|&(:'
# Each reply as bash reads it back off the line: how many words, and the first.
read_back() { for reply in "${COMPREPLY[@]}"; do eval "set -- $reply"; printf 'WORD:%s:%s\n' "$#" "$1"; done; }
COMP_WORDS=(sbx net unallow "")
COMP_CWORD=3
COMPREPLY=()
_sbx_complete
read_back
# A word an earlier Tab left quoted on the line is asked about as the word it stands for, and
# the half of it bash keeps is matched as such.
COMP_WORDS=(sbx net unallow '\*.x' : 4)
COMP_CWORD=5
COMPREPLY=()
_sbx_complete
printf 'ASKED:%s\n' "$(tr '\n' '|' < @asked@)"
printf 'REPLY:%s\n' "${COMPREPLY[@]}"
"#
        .replace("@dir@", &crate::testutil::sh_word(tmp.path()))
        .replace("@script@", &crate::testutil::sh_word(&script))
        .replace("@asked@", &crate::testutil::sh_word(&asked));

        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(&driver)
            .output()
            .expect("drive the emitted bash script");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "the driver failed: {stderr}");
        let lines: Vec<&str> = stdout.lines().collect();
        for want in [
            "WORD:1:*.example.com",
            "WORD:1:{GET,HEAD}api.test",
            "WORD:1:*.x:443",
            "WORD:1:café*",
            "ASKED:__complete|--|net|unallow|*.x:4|",
            "REPLY:443",
            "REPLY:café\\*",
            "REPLY:\\{GET,HEAD\\}api.test",
            "REPLY:tcp://\\[::1\\]:22",
            "REPLY:a\\?b",
            "REPLY:\\~x",
        ] {
            assert!(
                lines.contains(&want),
                "missing {want:?} in:\n{stdout}\n{stderr}"
            );
        }
    }

    #[test]
    fn every_emitted_script_names_the_completion_entry_point() {
        // A script that forgets to call `__complete` would complete nothing, silently. The
        // whole invocation is pinned, separator included: the oracle refuses a call that
        // does not carry it, so a script that dropped it would fail on every request.
        for (shell, script) in SHELLS {
            assert!(
                script.contains("sbx __complete --"),
                "{shell}: the script must call the completion oracle"
            );
            // And it has to recognise the one answer that is an instruction rather than a
            // candidate, or a path would complete as the literal marker.
            assert!(
                script.contains(FILES),
                "{shell}: the script must recognise the {FILES} marker"
            );
        }
    }
}

//! `sbx net groups` — the reusable egress groups.
//!
//! Listing the groups in force and resolving what each expands to, exporting them as a portable
//! fragment, importing one back with the replaced copy kept beside it, entry validation, and the
//! group presenter.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::{allowlist, config, diag, help, style};

/// `sbx net groups [<name>…] [--json]`: list the reusable egress groups declared in the global
/// config (`[network.groups]`), or resolve named ones to their entries. Groups are global-only (the
/// resolver honors them only from the global config), so there is no scope flag — this always reads
/// the global config. Read-only, network-free. With no name it lists each group and its entry count;
/// with names it prints each named group's authored entries, flagging a malformed or nested one.
pub(super) fn net_groups_list(args: &[OsString]) -> ExitCode {
    let mut json = false;
    let mut names: Vec<String> = Vec::new();
    for arg in args {
        match arg.to_str() {
            Some("--json") => json = true,
            Some(s) if s.starts_with('-') => {
                diag::error(&format!(
                    "sbx: net groups: unknown flag `{}`",
                    diag::visible(s)
                ));
                diag::error(&format!(
                    "sbx: usage: {}",
                    help::synopsis_of(&["net", "groups"])
                ));
                return ExitCode::from(2);
            }
            Some(s) => names.push(s.to_string()),
            None => {
                diag::error("sbx: net groups: a group name must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    let (groups, warnings) = config::net_groups();
    for w in &warnings {
        diag::warn_config(w);
    }

    // A named group that does not exist is an explicit error (never a blank success). Report every
    // missing name at once, and point at what *is* defined.
    if !names.is_empty() {
        let missing: Vec<&str> = names
            .iter()
            .filter(|n| !groups.contains_key(*n))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            diag::error(&format!(
                "sbx: net groups: no such group: {}",
                missing
                    .iter()
                    .map(|n| diag::visible(n))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            if groups.is_empty() {
                diag::error(
                    "sbx: no egress groups are defined — write one as net-groups/<name>.toml \
                     beside the global config, or bring one in with `sbx net groups import <file>`",
                );
            } else {
                let avail: Vec<&str> = groups.keys().map(String::as_str).collect();
                diag::error(&format!("sbx: defined groups: {}", avail.join(", ")));
            }
            return ExitCode::from(2);
        }
    }

    if json {
        // name → [ { entry, invalid } ], all groups (sorted) or the named subset (given order).
        let selected: Vec<(&String, &Vec<String>)> = if names.is_empty() {
            groups.iter().collect()
        } else {
            names
                .iter()
                .filter_map(|n| groups.get_key_value(n))
                .collect()
        };
        let obj: Vec<_> = selected
            .iter()
            .map(|(name, entries)| {
                let rows: Vec<_> = entries
                    .iter()
                    .map(|e| serde_json::json!({ "entry": e, "invalid": net_group_entry_issue(e) }))
                    .collect();
                serde_json::json!({ "name": name, "entries": rows })
            })
            .collect();
        crate::cli::print_document(&format!("{}\n", serde_json::json!({ "groups": obj })));
        return ExitCode::SUCCESS;
    }

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    crate::cli::print_document(&render_net_groups(&groups, &names, &pal));
    ExitCode::SUCCESS
}

/// `sbx net groups export [<name>…] [-o|--out <file>] [--out-dir <dir>]`: write reusable egress
/// groups out in the portable form `sbx net groups import` reads.
///
/// One group goes to stdout (composable and clobber-safe: `sbx net groups export ci > ci.toml`) or
/// to `--out <file>`. Several go to `--out-dir <dir>`, one `<name>.toml` per group: a group file
/// carries one group, so there is no combined form to write them all into. Read-only on the config;
/// no launch, no nix.
pub(super) fn net_groups_export(args: &[OsString]) -> ExitCode {
    let mut out: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut names: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--out") | Some("-o") => {
                match crate::cli::option_os(it.next(), "--out", "a file path") {
                    Ok(v) => out = Some(PathBuf::from(v)),
                    Err(why) => {
                        diag::error(&format!("sbx: net groups export: {why}"));
                        return ExitCode::from(2);
                    }
                }
            }
            Some("--out-dir") => {
                match crate::cli::option_os(it.next(), "--out-dir", "a directory path") {
                    Ok(v) => out_dir = Some(PathBuf::from(v)),
                    Err(why) => {
                        diag::error(&format!("sbx: net groups export: {why}"));
                        return ExitCode::from(2);
                    }
                }
            }
            Some(s) if s.starts_with('-') => {
                diag::error(&format!(
                    "sbx: net groups export: unknown flag `{}`",
                    diag::visible(s)
                ));
                diag::error(&format!(
                    "sbx: usage: {}",
                    help::synopsis_of(&["net", "groups", "export"])
                ));
                return ExitCode::from(2);
            }
            Some(s) => names.push(s.to_string()),
            None => {
                diag::error("sbx: net groups export: a group name must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    if out.is_some() && out_dir.is_some() {
        diag::error(
            "sbx: net groups export: `--out` and `--out-dir` name two destinations; pick one",
        );
        return ExitCode::from(2);
    }

    let (groups, warnings) = config::net_groups();
    for w in &warnings {
        diag::warn_config(w);
    }

    // Select all groups (sorted) or the named subset. An unknown name is an explicit error.
    let selected: std::collections::BTreeMap<String, Vec<String>> = if names.is_empty() {
        groups
    } else {
        let missing: Vec<&str> = names
            .iter()
            .filter(|n| !groups.contains_key(*n))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            diag::error(&format!(
                "sbx: net groups export: no such group: {}",
                missing
                    .iter()
                    .map(|n| diag::visible(n))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            return ExitCode::from(2);
        }
        names
            .iter()
            .filter_map(|n| groups.get_key_value(n).map(|(k, v)| (k.clone(), v.clone())))
            .collect()
    };
    if selected.is_empty() {
        diag::error(
            "sbx: net groups export: no egress groups to export (none are defined under \
             net-groups/<name>.toml)",
        );
        return ExitCode::from(2);
    }
    // A single stream carries one group, so more than one needs a directory to land in.
    if selected.len() > 1 && out_dir.is_none() {
        diag::error(&format!(
            "sbx: net groups export: {} groups selected and a file holds one — pass `--out-dir \
             <dir>`, or name a single group",
            selected.len()
        ));
        return ExitCode::from(2);
    }

    let mut rendered: Vec<(String, String)> = Vec::new();
    for (name, entries) in &selected {
        match config::serialize_group(entries) {
            Ok(text) => rendered.push((name.clone(), text)),
            Err(e) => {
                diag::error(&format!("sbx: net groups export: {name}: {e}"));
                return ExitCode::FAILURE;
            }
        }
    }
    match (out_dir, out) {
        (Some(dir), _) => {
            for (name, text) in &rendered {
                let path = dir.join(format!("{name}.toml"));
                if let Err(e) = config::manage::write_text(&path, text, None) {
                    diag::error(&format!("sbx: net groups export: {e}"));
                    return ExitCode::FAILURE;
                }
            }
            outln!(
                "exported {} egress group(s) to {}",
                rendered.len(),
                diag::visible_path(&dir)
            );
            ExitCode::SUCCESS
        }
        (None, Some(path)) => write_group_file(&path, &rendered[0].0, &rendered[0].1),
        (None, None) => {
            crate::cli::print_document(&rendered[0].1);
            ExitCode::SUCCESS
        }
    }
}

/// Write one exported group file to the `--out` destination, and report what landed there.
///
/// The write goes through [`config::manage::write_text`] — the writer `sbx bundle export --out`
/// already uses for the same job — rather than straight through. A group file exists to be handed
/// back to `sbx net groups import`, so a write cut short (a full filesystem) would leave a
/// truncated entry list at exactly the path someone later imports as though it were complete; the
/// shared writer renames a finished temp file into place, and creates the destination's parent
/// directory so a path into a not-yet-existing backup directory is written rather than refused.
///
/// With no mode of sbx's own, for the reason `sbx bundle export` gives: `--out <file>` and a shell
/// redirect are one command spelled two ways, so the destination takes the umask. The owner-only
/// rule is for what sbx writes unasked into its own directories.
fn write_group_file(path: &Path, name: &str, text: &str) -> ExitCode {
    match config::manage::write_text(path, text, None) {
        Ok(()) => {
            outln!(
                "exported egress group `{name}` to {}",
                diag::visible_path(path)
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            // The error already names the path it failed on, so the action alone is prefixed here.
            diag::error(&format!("sbx: net groups export: {e}"));
            ExitCode::FAILURE
        }
    }
}

/// `sbx net groups import <file> [--as <name>] [-f|--force]`: file a portable egress group under
/// `net-groups/<name>.toml`, where the loader reads it. Groups are global-only, so the target is
/// always that directory; the deliberate command is the consent (an agent in the cage cannot run
/// it), and the directory is trusted by location, so there is no prompt. An existing group of the
/// same name is refused unless `--force`. An imported group is inert until an app's or a bundle's
/// `allow`/`deny`/`mute` references it with `@<name>`.
///
/// The bytes are copied verbatim, like a bundle and an app profile: the name comes from the file,
/// and the author's comments survive the round-trip.
pub(super) fn net_groups_import(args: &[OsString]) -> ExitCode {
    const PATH: &[&str] = &["net", "groups", "import"];
    let parsed = match crate::cli::import_args(args, PATH, false) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let name = match crate::cli::imported_name(&parsed, PATH) {
        Ok(n) => n,
        Err(code) => return code,
    };
    // A name keys an on-disk file and a `@<name>` reference; an invalid one is dropped at load, the
    // silent shortfall this path exists to remove. Fail closed, naming the offender.
    if !config::is_valid_group_name(&name) {
        // The name failed the charset, so it may hold anything, a line feed included: it is
        // written the way `diag::visible` writes it, on the refusal's line.
        diag::error(&format!(
            "sbx: net groups import: invalid group name `{}` ({}); nothing imported",
            diag::visible(&name),
            config::FILE_NAME_RULE
        ));
        crate::cli::hint_at_as_name(&parsed);
        return ExitCode::from(2);
    }
    let bytes = match config::safety::read_safe_bytes(&parsed.file) {
        Ok(b) => b,
        Err(e) => {
            diag::error(&format!("sbx: net groups import: cannot read {e}"));
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = config::validate_group_file(&bytes) {
        diag::error(&format!(
            "sbx: net groups import: {} is not a valid group file: {e}",
            diag::visible_path(&parsed.file)
        ));
        return ExitCode::from(2);
    }
    let Some(dir) = config::net_groups_dir() else {
        diag::error("sbx: cannot locate the config directory (set $HOME or $XDG_CONFIG_HOME)");
        return ExitCode::FAILURE;
    };
    let launches = crate::cli::LaunchesBefore::read(None);
    let installed =
        match crate::cli::install_named_file(&dir, &name, &bytes, parsed.force, "egress group") {
            Ok(i) => i,
            Err(code) => return code,
        };
    outln!(
        "imported egress group `{name}` into {}",
        diag::visible_path(&installed.dest)
    );
    // An egress group is policy, so a silent drop widens or narrows what an app may reach. Both
    // sides of the replacement are named, for the reason `sbx bundle import` gives.
    if let Some(replaced) = &installed.replaced {
        let before = String::from_utf8_lossy(&replaced.previous).to_string();
        let after = String::from_utf8_lossy(&bytes).to_string();
        diag::warn(&crate::cli::render_replaced_fragment(
            "egress group",
            &name,
            &crate::cli::settings_dropped_by(&before, &after),
            &crate::cli::settings_dropped_by(&after, &before),
            &replaced.kept,
        ));
    }
    let said = installed.warn_of_faults(&bytes, &mut Vec::new());
    launches.warn_of_introduced(&said);
    ExitCode::SUCCESS
}

/// Why a group entry is not a usable rule, or `None` if it is fine. Mirrors what `build_net_groups`
/// does at resolve time: a leading `@` is a nested reference (a group is flat, so it is ignored);
/// anything else is classified, and a classification error is the reason. Used to flag an entry in
/// the `sbx net groups <name>` listing so a typo in a group is visible where the group is inspected.
fn net_group_entry_issue(entry: &str) -> Option<String> {
    if entry.trim().starts_with('@') {
        return Some("nested group reference — ignored (a group is a flat list of entries)".into());
    }
    allowlist::classify(entry).err()
}

/// Render `sbx net groups` — a pure presenter (its layout is asserted in a test). With no names it
/// lists each group and its entry count; with names it prints each named group's entries (as a
/// `@name` block), appending a note to any entry that would be ignored or is malformed.
fn render_net_groups(
    groups: &std::collections::BTreeMap<String, Vec<String>>,
    names: &[String],
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let plural = |count: usize| if count == 1 { "entry" } else { "entries" };
    let mut o = String::new();

    if names.is_empty() {
        let _ = writeln!(o, "{h}egress groups{r} {dim}({}){r}", groups.len());
        if groups.is_empty() {
            let _ = writeln!(
                o,
                "  {dim}none defined — write one as net-groups/<name>.toml beside the global \
                 config, or bring one in with `sbx net groups import`{r}"
            );
            return o;
        }
        let name_w = groups.keys().map(String::len).max().unwrap_or(0);
        for (name, entries) in groups {
            let _ = writeln!(
                o,
                "  {n}{name:<name_w$}{r}  {dim}({} {}){r}",
                entries.len(),
                plural(entries.len())
            );
        }
        let _ = writeln!(
            o,
            "  {}",
            style::dim_prose("resolve one with `sbx net groups <name>`", pal)
        );
        return o;
    }

    for name in names {
        let Some(entries) = groups.get(name) else {
            continue; // an unknown name was already reported by the caller
        };
        let _ = writeln!(
            o,
            "{h}@{name}{r} {dim}({} {}){r}",
            entries.len(),
            plural(entries.len())
        );
        if entries.is_empty() {
            let _ = writeln!(o, "  {dim}(empty){r}");
        }
        for e in entries {
            // The entry is config text and reaches a terminal here. A name cannot carry a control
            // byte (the loader withholds a group whose name is not `[A-Za-z0-9._-]`), an entry can,
            // so what is printed is cleaned: the entry by `sanitize`, as `warn_config` cleans the
            // resolver's warning about it, and the reason by `diag::visible_lines`, which keeps a
            // regex parser's caret drawing on its lines. The verdict is read off the entry as
            // authored, as the resolver and `--json` read it: the cleaned text has its control
            // characters turned to spaces and is cut short, so it can classify the other way.
            let shown = crate::sandbox::sanitize(e);
            match net_group_entry_issue(e) {
                None => {
                    let _ = writeln!(o, "  {shown}");
                }
                Some(issue) => {
                    let issue = diag::visible_lines(&issue);
                    let _ = writeln!(o, "  {shown}  {dim}({issue}){r}");
                }
            }
        }
    }
    o
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The overwrite warning: a few dropped entries named in full, the rest counted, and always
    /// the path the previous fragment went to — a group lives in a shared file, so that path is the
    /// only way back.
    #[test]
    fn the_group_overwrite_warning_names_a_few_losses_and_counts_the_rest() {
        let kept = std::path::Path::new("/config/sbx/ci.group.replaced");
        let one = crate::cli::render_replaced_fragment(
            "egress group",
            "ci",
            &["\"{GET} https://x\",".to_string()],
            &[],
            kept,
        );
        assert!(one.contains("`ci`") && one.contains("1 line"), "{one}");
        assert!(one.contains("ci.group.replaced"), "{one}");
        let many: Vec<String> = (0..5).map(|i| format!("\"e{i}\",")).collect();
        let lots = crate::cli::render_replaced_fragment("egress group", "ci", &many, &[], kept);
        assert!(
            lots.contains("5 lines") && lots.contains("(and 2 more)"),
            "{lots}"
        );
        // A group that differs only in layout still names where the previous fragment went.
        let none = crate::cli::render_replaced_fragment("egress group", "ci", &[], &[], kept);
        assert!(
            none.contains("only in layout") && none.contains(".replaced"),
            "{none}"
        );
        // Entries the incoming group adds are named too: a wider group is what an import of the
        // same name most often is.
        let gained = crate::cli::render_replaced_fragment(
            "egress group",
            "ci",
            &[],
            &["\"{GET} https://added.example\",".to_string()],
            kept,
        );
        assert!(
            !gained.contains("only in layout") && gained.contains("added.example"),
            "{gained}"
        );
    }

    #[test]
    fn net_group_entry_issue_flags_malformed_and_nested_entries() {
        // A well-formed entry of any kind is fine.
        assert!(net_group_entry_issue("github.com:443").is_none());
        assert!(net_group_entry_issue("{*} api.example.com:443").is_none());
        assert!(net_group_entry_issue("re:^https://x/").is_none());
        // A nested reference is ignored (a group is flat) — reported so a typo is visible.
        let nested = net_group_entry_issue("@other").expect("a nested ref is flagged");
        assert!(nested.contains("nested group reference"), "{nested}");
        // A malformed entry carries the classifier's reason.
        assert!(net_group_entry_issue("https://*").is_some());
    }

    /// The import sends to this listing for an entry the write gate refuses, so the two must refuse
    /// the same ones: an entry only one of them named would be a warning with nothing to see, or a
    /// fault the import kept to itself.
    #[test]
    fn an_import_warns_of_a_group_exactly_where_the_listing_flags_an_entry() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let group = home.path().join("sbx/net-groups/g.toml");
        for entry in [
            "a.test",
            "{GET} a.test/x",
            "{GTE!} a.test",
            "*.a.test:443",
            "*",
            "https://*",
            "re:^https://x/",
            "re:[",
            "tcp://a.test:22",
            "tcp://a.test",
            "10.0.0.1",
            "@other",
            " @other",
            "",
            "bad!!!",
        ] {
            let file = format!("entries = [{}]\n", toml::Value::from(entry));
            let notes =
                crate::config::manage::import_notes(&group, file.as_bytes(), &mut Vec::new());
            assert_eq!(
                notes.is_empty(),
                net_group_entry_issue(entry).is_none(),
                "{entry:?}: {notes:?}"
            );
        }
    }

    #[test]
    fn render_net_groups_lists_and_resolves() {
        use std::collections::BTreeMap;
        let p = style::Palette::plain();
        let groups: BTreeMap<String, Vec<String>> = [
            ("mcp".to_string(), vec!["{*} a.example.com:443".to_string()]),
            (
                "telemetry".to_string(),
                vec!["*.datadoghq.com:*".to_string(), "*.sentry.io:*".to_string()],
            ),
        ]
        .into_iter()
        .collect();

        // List mode (no names): a count header and one line per group with its entry count.
        let list = render_net_groups(&groups, &[], &p);
        assert!(list.contains("egress groups (2)"), "{list}");
        assert!(list.contains("mcp") && list.contains("(1 entry)"), "{list}");
        assert!(
            list.contains("telemetry") && list.contains("(2 entries)"),
            "{list}"
        );

        // Resolve mode (a name): a `@name` block listing the authored entries verbatim.
        let resolved = render_net_groups(&groups, &["mcp".to_string()], &p);
        assert!(resolved.contains("@mcp (1 entry)"), "{resolved}");
        assert!(resolved.contains("{*} a.example.com:443"), "{resolved}");
        // Only the named group is shown, not the whole set.
        assert!(!resolved.contains("telemetry"), "{resolved}");

        // Empty set: an explicit "none defined" line, not a blank output.
        assert!(render_net_groups(&BTreeMap::new(), &[], &p).contains("none defined"));
    }

    /// The flag beside an entry is the verdict the resolver and `--json` reach on the entry as
    /// authored, not on the cleaned text the listing prints: that text has its control characters
    /// turned to spaces and is cut short, and either can change how it classifies. What is printed
    /// stays clean, the reason included, which quotes the authored entry back.
    #[test]
    fn an_entry_is_flagged_as_the_resolver_reads_it_and_printed_clean() {
        use std::collections::BTreeMap;
        // A tab the resolver refuses, which the cleaned text spells as a space it accepts.
        let tab = "{GET}\thttps://tab.example".to_string();
        // A valid regex longer than the cleaned text keeps: cut, its group is left open.
        let long = format!("re:^https://long\\.example/({})$", "a".repeat(600));
        // A malformed regex carrying a right-to-left override, which is no control character, so
        // the classifier gets past that check and quotes the pattern in its reason.
        let rlo = "re:^https://x\u{202e}.example/[".to_string();
        for (entry, flagged) in [(&tab, true), (&long, false), (&rlo, true)] {
            assert_eq!(net_group_entry_issue(entry).is_some(), flagged, "{entry}");
        }
        let groups: BTreeMap<String, Vec<String>> = [(
            "ci".to_string(),
            vec![tab.clone(), long.clone(), rlo.clone()],
        )]
        .into_iter()
        .collect();

        let out = render_net_groups(&groups, &["ci".to_string()], &style::Palette::plain());

        let tab_line = out
            .lines()
            .find(|l| l.starts_with("  {GET} https://tab.example"))
            .unwrap_or_else(|| panic!("the tab entry is listed:\n{out}"));
        assert!(tab_line.contains("control characters"), "{out}");
        let long_line = format!("  {}", crate::sandbox::sanitize(&long));
        assert!(out.lines().any(|l| l == long_line), "{out}");
        assert!(out.contains("unclosed character class"), "{out}");
        let stray: Vec<char> = out
            .chars()
            .filter(|&c| {
                (c.is_control() && c != '\n') || diag::reorders(c) || diag::separates_lines(c)
            })
            .collect();
        assert!(stray.is_empty(), "{stray:?} reached the listing:\n{out}");
    }

    /// The listing keeps a refusal's own line breaks, so a value a refusal quotes must not carry
    /// one. An entry cannot hold a control character, but the path a path-rule refusal names is
    /// read back decoded, and `%0a` there was a line break of its own in the listing.
    #[test]
    fn a_refusal_the_listing_quotes_starts_no_line_of_its_own() {
        let entry = "api.test/a%0asbx:%20note:%20forged%1b[31m?q=1";
        let groups =
            std::collections::BTreeMap::from([("ci".to_string(), vec![entry.to_string()])]);
        let out = render_net_groups(&groups, &["ci".to_string()], &style::Palette::plain());
        assert!(
            out.contains("would open `/a\\x0asbx: note: forged\\x1b[31m` with any query"),
            "{out:?}"
        );
        assert!(
            !out.lines().any(|l| l.starts_with("sbx: note: forged")),
            "{out:?}"
        );
        assert!(!out.contains('\u{1b}'), "{out:?}");
    }

    /// An exported fragment is an artifact whose whole purpose is to be handed back to `sbx net
    /// groups import`, so it is written on the terms the config itself is written on: a complete
    /// temp file renamed into place, under a destination directory the writer creates. A
    /// straight-through write refuses a path whose parent does not exist yet, and a write cut short
    /// leaves a truncated group list at exactly the path someone later imports as though it were
    /// whole.
    #[test]
    fn an_exported_group_fragment_lands_whole_in_a_destination_directory_that_did_not_exist() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.join("2026-08");
        let path = dir.join("groups.toml");
        let fragment = "entries = [\"api.test\"]\n";

        let code = write_group_file(&path, "ci", fragment);

        let written = std::fs::read_to_string(&path);
        // What the destination directory holds afterwards: the export and nothing else — the
        // temp file the writer stages through is renamed onto the destination, not left beside it.
        let mut left: Vec<String> = match std::fs::read_dir(&dir) {
            Ok(entries) => entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect(),
            Err(_) => Vec::new(),
        };
        left.sort();

        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "a fragment that landed is reported as exported"
        );
        assert_eq!(
            written.ok().as_deref(),
            Some(fragment),
            "the fragment must land under a parent directory that did not exist yet"
        );
        assert_eq!(left, ["groups.toml"], "no staging file may be left behind");
    }
}

//! `sbx projects [list|show|rm]`: manage the per-project runtime trees under `<data>/projects/`.
//! The reaping primitives it drives are shared with `sbx gc` (which keeps the nix-store side);
//! this is the discoverable front-end over the project-tree lifecycle. Each subcommand parses its
//! own arguments and delegates the work to `sandbox::projects_*`.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use crate::{diag, help, sandbox, style};

/// `sbx projects` — manage the per-project runtime trees under `<data>/projects/`: `list`, `show`
/// and `rm`. There is no default subcommand: the bare verb prints the page, so its subcommand list
/// guides rather than one of them being picked silently. The reaping primitives it drives are
/// shared with `sbx gc` (which keeps the nix-store side); this is the discoverable front-end over
/// the project-tree lifecycle.
pub(crate) fn projects_cmd(args: &[OsString]) -> ExitCode {
    if let Some(code) = help::maybe_help("projects", args) {
        return code;
    }
    match args.first().and_then(|a| a.to_str()) {
        Some("list") | Some("ls") => projects_list_cmd(&args[1..]),
        Some("show") => projects_show_cmd(&args[1..]),
        Some("rm") | Some("remove") => projects_rm_cmd(&args[1..]),
        // Only flags (e.g. `--json`) with no subcommand: print the page so its subcommand list
        // guides, like bare `sbx app`/`sbx session`.
        Some(flag) if flag.starts_with('-') => {
            err!("{}", help::page_usage(&["projects"]).unwrap_or_default());
            ExitCode::from(2)
        }
        // The bare verb prints the page too, and a word that names no subcommand, UTF-8 or not, is
        // refused by name.
        _ => crate::cli::unknown_subcommand(&["projects"], args),
    }
}

fn projects_list_cmd(args: &[OsString]) -> ExitCode {
    let mut json = false;
    for a in args {
        match a.to_str() {
            Some("--json") => json = true,
            Some("--help") | Some("-h") => return help::show(&["projects", "list"]),
            Some(other) => {
                diag::error(&format!(
                    "sbx: projects list: unknown argument `{}`",
                    diag::visible(other)
                ));
                diag::hint("       run `sbx help projects list` for usage.");
                return ExitCode::from(2);
            }
            None => {
                diag::error("sbx: projects list: argument is not valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    sandbox::projects_list(json, &pal)
}

/// `sbx projects show <id>`: the realized-on-disk detail for one runtime tree.
fn projects_show_cmd(args: &[OsString]) -> ExitCode {
    let (id, json) =
        match crate::cli::one_name(args, &["projects", "show"], &["--json"], "name a tree id") {
            Ok(parsed) => parsed,
            Err(code) => return code,
        };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    sandbox::projects_show(id, json, &pal)
}

/// What `sbx projects rm` was asked to remove, and how.
#[derive(Debug, PartialEq, Eq)]
struct Removal {
    /// The trees named, each once.
    ids: Vec<String>,
    dead: bool,
    markerless: bool,
    /// Whether to remove, rather than say what would go.
    apply: bool,
    gc: bool,
    force: bool,
}

/// The arguments that remove the trees `ids` names and no others, for a process that runs sbx to do
/// it, or why there is no such removal.
///
/// The command reads its flags from between the ids, so an id that begins as a flag does is refused
/// here: it would be read as one, and as another removal than the one asked for.
pub(crate) fn rm_args(ids: &[String]) -> Result<Vec<OsString>, String> {
    if ids.is_empty() {
        return Err("no project tree is named".into());
    }
    let named = |id: &String| sandbox::gc::is_safe_tree_id(id) && !id.starts_with('-');
    if let Some(id) = ids.iter().find(|id| !named(id)) {
        return Err(format!("`{}` names no project tree", diag::visible(id)));
    }
    let verb = ["projects", "rm"].map(OsString::from);
    Ok(verb
        .into_iter()
        .chain(ids.iter().map(OsString::from))
        .collect())
}

fn projects_rm_cmd(args: &[OsString]) -> ExitCode {
    let removal = match parse_rm_args(args) {
        Ok(removal) => removal,
        Err(code) => return code,
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    sandbox::projects_rm(
        &removal.ids,
        removal.dead,
        removal.markerless,
        removal.apply,
        removal.gc,
        removal.force,
        &pal,
    )
}

/// Read a removal off the arguments of `sbx projects rm`. One that cannot be read is said, and
/// answered with the exit code of the command.
fn parse_rm_args(args: &[OsString]) -> Result<Removal, ExitCode> {
    let mut ids: Vec<&str> = Vec::new();
    let (mut dead, mut markerless) = (false, false);
    let (mut dry_run, mut yes) = (false, false);
    let (mut do_gc, mut force) = (false, false);
    for a in args {
        match a.to_str() {
            Some("--dead") => dead = true,
            Some("--markerless") => markerless = true,
            Some("-n") | Some("--dry-run") => dry_run = true,
            Some("-y") | Some("--yes") => yes = true,
            Some("--gc") => do_gc = true,
            Some("-f") | Some("--force") => force = true,
            Some("--help") | Some("-h") => return Err(help::show(&["projects", "rm"])),
            Some(flag) if flag.starts_with('-') => {
                diag::error(&format!(
                    "sbx: projects rm: unknown flag `{}`",
                    diag::visible(flag)
                ));
                diag::hint("       run `sbx help projects rm` for usage.");
                return Err(ExitCode::from(2));
            }
            Some(id) => ids.push(id),
            None => {
                diag::error("sbx: projects rm: argument is not valid UTF-8");
                return Err(ExitCode::from(2));
            }
        }
    }
    // A tree named twice is one removal: the second pass would find nothing left, and report the
    // removal that succeeded as an id with no tree.
    crate::cli::dedupe_names(&mut ids);
    if ids.is_empty() && !dead && !markerless {
        diag::error(
            "sbx: projects rm: name a project id, or use --dead / --markerless. \
             Run `sbx projects list` to list them.",
        );
        return Err(ExitCode::from(2));
    }
    let targeted = !ids.is_empty();
    let bulk = dead || markerless;
    let Some(apply) = sandbox::projects_rm_apply(targeted, bulk, dry_run, yes) else {
        diag::error("sbx: projects rm: `--dry-run` and `--yes` are contradictory — pick one.");
        return Err(ExitCode::from(2));
    };
    Ok(Removal {
        ids: ids.into_iter().map(str::to_string).collect(),
        dead,
        markerless,
        apply,
        gc: do_gc,
        force,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the console runs removes the trees the person was shown, at once, and nothing a flag
    /// would add to them.
    #[test]
    fn the_arguments_of_a_removal_read_back_as_the_trees_named() {
        let ids = ["2bc5e4d12dc35468", "a tree"].map(String::from);
        let args = rm_args(&ids).unwrap();
        assert_eq!(args[..2], ["projects", "rm"]);
        let removal = Removal {
            ids: ids.to_vec(),
            dead: false,
            markerless: false,
            apply: true,
            gc: false,
            force: false,
        };
        assert_eq!(parse_rm_args(&args[2..]), Ok(removal));
    }

    #[test]
    fn an_id_the_command_would_read_as_a_flag_or_a_path_is_refused() {
        for id in [
            "--markerless",
            "--dead",
            "--force",
            "-y",
            "--gc",
            "-",
            "",
            "..",
            "/etc",
            "a/b",
        ] {
            let named = ["2bc5e4d12dc35468", id].map(String::from);
            let refused = rm_args(&named).unwrap_err();
            assert_eq!(refused, format!("`{id}` names no project tree"));
        }
        assert!(rm_args(&[]).is_err());
    }
}

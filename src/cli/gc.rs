//! `sbx gc [--all] [--prune] [--optimise]`: reclaim the nix-store side of a project's footprint
//! (the project-tree lifecycle lives under `sbx projects`), and `sbx gc --logs`: remove what its
//! ended sessions printed.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use crate::{diag, sandbox, style};

/// What a sweep takes, as its flags say it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sweep {
    /// `--all`: the shared store too, across every project, and what past launches left.
    pub(crate) all: bool,
    /// `--prune`: reclaim, rather than say what would be.
    pub(crate) prune: bool,
    /// `--optimise`: replace identical files by links to one copy.
    pub(crate) optimise: bool,
    /// `--logs`: the logs of ended detached sessions, and nothing else.
    pub(crate) logs: bool,
}

/// Read a sweep off the arguments of `sbx gc`, or say which of them it does not take.
fn parse(args: &[OsString]) -> Result<Sweep, String> {
    let mut sweep = Sweep::default();
    for a in args {
        match a.to_str() {
            Some("--prune") => sweep.prune = true,
            Some("--all") => sweep.all = true,
            Some("--optimise") | Some("--optimize") => sweep.optimise = true,
            Some("--logs") => sweep.logs = true,
            _ => return Err(crate::cli::unexpected_argument(a, &["gc"])),
        }
    }
    if sweep.logs && sweep.optimise {
        return Err(
            "`--logs` removes session logs and touches no store, so it takes no `--optimise`"
                .to_string(),
        );
    }
    Ok(sweep)
}

/// The arguments that run `sweep`, for a process that runs sbx to do it.
pub(crate) fn gc_args(sweep: Sweep) -> Vec<OsString> {
    let flags = [
        (sweep.all, "--all"),
        (sweep.prune, "--prune"),
        (sweep.optimise, "--optimise"),
        (sweep.logs, "--logs"),
    ];
    let asked = flags
        .into_iter()
        .filter_map(|(on, flag)| on.then_some(flag));
    std::iter::once("gc")
        .chain(asked)
        .map(OsString::from)
        .collect()
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let sweep = match parse(args) {
        Ok(sweep) => sweep,
        Err(why) => {
            diag::error(&format!("sbx: gc: {why}"));
            return ExitCode::from(2);
        }
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    if sweep.logs {
        return session_logs(sweep, &pal);
    }
    sandbox::gc(sweep.prune, sweep.all, sweep.optimise, &pal)
}

/// The logs of detached sessions, as a pass over them sorts them.
#[derive(Debug, Default, PartialEq, Eq)]
struct SessionLogs {
    /// Those the pass takes, by the pid that names each, with the bytes it holds: the session
    /// ended.
    ended: Vec<(u32, u64)>,
    /// How many more it would take, had their session ended.
    running: usize,
    /// How many it does not cover: of another project, or of none that can be told.
    elsewhere: usize,
}

/// Sort the logs under `data_dir` for a pass over those of `project`, or over all of them.
///
/// A session has ended when no process has its pid. Its record is not asked: a session whose record
/// could not be written runs all the same. A pid the kernel gave to something else keeps the log it
/// named until that ends too.
fn sorted_logs(data_dir: &Path, project: Option<&str>) -> std::io::Result<SessionLogs> {
    let mut sorted = SessionLogs::default();
    for pid in sandbox::logged_pids(data_dir)? {
        let log = sandbox::detach_log_path(data_dir, pid);
        if project.is_some_and(|project| !is_only_of(&log, pid, project)) {
            sorted.elsewhere += 1;
        } else if crate::session::pid_is_live(pid) {
            sorted.running += 1;
        } else {
            let bytes = std::fs::symlink_metadata(&log).map_or(0, |log| log.len());
            sorted.ended.push((pid, bytes));
        }
    }
    Ok(sorted)
}

/// Whether the log of `pid` at `path` opens on a header of sbx's own, and every session in it is
/// one of `project`.
///
/// What a cage printed can read as a header. Such a line has its log left out here, which a pass
/// over every project takes, and never brings in the log of another project: the first line is
/// there before anything the session prints.
fn is_only_of(path: &Path, pid: u32, project: &str) -> bool {
    let mut so_far = false;
    let read = crate::cli::session::each_header(path, pid, 0..u64::MAX, |header, at| {
        let opens = so_far || at.start == 0;
        so_far = opens
            && header
                .launched
                .is_some_and(|launched| launched.project == project);
        so_far
    });
    read.is_ok() && so_far
}

/// `sbx gc --logs [--all] [--prune]`: remove the logs of the detached sessions that ended, of this
/// project or of every one, or say what that would remove.
///
/// Whether each session ended is asked again just before its log goes. A session that starts under
/// the same pid between that and the removal prints to a log no reader finds.
fn session_logs(sweep: Sweep, pal: &style::Palette) -> ExitCode {
    let layout = match crate::layout_or_fail() {
        Ok(layout) => layout,
        Err(code) => return code,
    };
    let project = match sweep.all {
        true => None,
        false => match this_project() {
            Ok(project) => Some(project),
            Err(why) => {
                diag::error(&format!("sbx: gc: {why}"));
                return ExitCode::FAILURE;
            }
        },
    };
    let data_dir = layout.data_dir();
    let mut sorted = match sorted_logs(data_dir, project.as_deref()) {
        Ok(sorted) => sorted,
        Err(e) => {
            diag::error(&format!("sbx: gc: cannot list the session logs: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let mut failed = false;
    if sweep.prune {
        sorted.ended.retain(|(pid, _)| {
            if crate::session::pid_is_live(*pid) {
                sorted.running += 1;
                return false;
            }
            let log = sandbox::detach_log_path(data_dir, *pid);
            remove_log(&log).unwrap_or_else(|e| {
                let log = diag::visible_path(&log);
                diag::error(&format!("sbx: gc: cannot remove `{log}`: {e}"));
                failed = true;
                false
            })
        });
    }
    out!("{}", render_logs(&sorted, sweep, pal));
    match failed {
        true => ExitCode::FAILURE,
        false => ExitCode::SUCCESS,
    }
}

/// Remove `log`, and say whether it was there: one another collection took, or a launch trimmed, is
/// not there to fail on.
fn remove_log(log: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(log) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The project of the working directory, as the header of its sessions' logs names it
/// ([`sandbox::egress_stats::project_key`]), or why it has no such name.
fn this_project() -> Result<String, String> {
    let (_, canonical) = std::env::current_dir()
        .and_then(|cwd| sandbox::project_identity(&cwd))
        .map_err(|e| format!("cannot resolve the project directory: {e}"))?;
    sandbox::egress_stats::project_key(&canonical)
        .map(str::to_string)
        .ok_or_else(|| {
            "this project's path is not UTF-8 text, so no log names it; `--all` covers every project"
                .to_string()
        })
}

/// What [`session_logs`] says of the logs it `sorted`, once those that ended are removed or while
/// they are only counted.
fn render_logs(sorted: &SessionLogs, sweep: Sweep, pal: &style::Palette) -> String {
    let (h, n, r) = (pal.head, pal.name, pal.reset);
    let all = if sweep.all { " --all" } else { "" };
    let size = sandbox::human_bytes(sorted.ended.iter().map(|(_, bytes)| bytes).sum());
    let said = match (sorted.ended.len(), sweep.prune) {
        (0, _) => "no ended session has one here.".to_string(),
        (count, true) => format!("removed {n}{count}{r} of ended session(s), {n}{size}{r} freed."),
        (count, false) => style::prose(
            &format!(
                "{n}{count}{r} of ended session(s) would be removed, {n}{size}{r} freed. Run \
                 `sbx gc --logs{all} --prune` to remove them."
            ),
            pal,
        ),
    };
    let mut out = format!("{h}sbx gc:{r} session logs — {said}\n");
    if sorted.running > 0 {
        let kept = sorted.running;
        out.push_str(&format!("  {n}{kept}{r} kept: the session still runs.\n"));
    }
    if sorted.elsewhere > 0 {
        let kept = sorted.elsewhere;
        let line = format!(
            "  {n}{kept}{r} left alone: of another project, or of none that can be told. `--all` \
             covers them."
        );
        out.push_str(&style::prose(&line, pal));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the console runs is read by the command as what the person chose, whichever it is.
    #[test]
    fn the_arguments_of_a_sweep_read_back_as_the_sweep_asked_for() {
        for bits in 0..16 {
            let sweep = Sweep {
                all: bits & 1 != 0,
                prune: bits & 2 != 0,
                optimise: bits & 4 != 0,
                logs: bits & 8 != 0,
            };
            let args = gc_args(sweep);
            assert_eq!(args[0], "gc");
            // The logs are in no store there is to deduplicate.
            let want = (!(sweep.logs && sweep.optimise)).then_some(sweep);
            assert_eq!(parse(&args[1..]).ok(), want, "{args:?}");
        }
        assert!(parse(&["--al".into()]).is_err());
    }

    /// Above every pid the kernel gives, so the process of no session.
    const NO_PID: u32 = 4_194_305;

    /// A log under `data` named by `pid`, holding `text`.
    fn a_log(data: &Path, pid: u32, text: &str) {
        let log = sandbox::detach_log_path(data, pid);
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(log, text).unwrap();
    }

    /// A pass over one project takes the logs in which every session is one of it. One that holds a
    /// session of another, one whose header names none, one with no header on its first line and
    /// one that cannot be read are left to the pass over all of them, and a session that runs keeps
    /// its log in both.
    #[test]
    fn a_pass_takes_the_logs_of_the_ended_sessions_it_covers() {
        let dir = crate::testutil::TmpDir::new();
        let data = dir.path();
        assert_eq!(sorted_logs(data, None).unwrap(), SessionLogs::default());
        let head = |pid: u32, project: &str| {
            format!("=== sbx session {pid} started=1 ticks=2 app=a project={project} ===\n")
        };
        let (ours, theirs) = (
            |pid| head(pid, "/work/shop"),
            |pid| head(pid, "/work/other"),
        );
        let unnamed = |pid| format!("=== sbx session {pid} started=1 ===\n");
        let logs: [(u32, String); 8] = [
            (0, ours(NO_PID)),
            (1, format!("{}said\n{}", ours(NO_PID + 1), ours(NO_PID + 1))),
            // A line of another pid's is one the session printed, and splits nothing.
            (2, format!("{}{}", ours(NO_PID + 2), theirs(7))),
            (3, theirs(NO_PID + 3)),
            (4, format!("{}{}", theirs(NO_PID + 4), ours(NO_PID + 4))),
            (5, format!("{}{}", ours(NO_PID + 5), theirs(NO_PID + 5))),
            (6, unnamed(NO_PID + 6)),
            (7, format!("said\n{}", ours(NO_PID + 7))),
        ];
        for (at, text) in &logs {
            a_log(data, NO_PID + at, text);
        }
        let own = std::process::id();
        a_log(data, own, &ours(own));
        // Neither is named as a log is.
        for name in ["notes.txt", "0042.log"] {
            std::fs::write(data.join("logs").join(name), "kept").unwrap();
        }
        let of = |taken: &[u32]| -> Vec<(u32, u64)> {
            let size = |at: u32| logs[at as usize].1.len() as u64;
            taken.iter().map(|at| (NO_PID + at, size(*at))).collect()
        };
        let sorted = sorted_logs(data, Some("/work/shop")).unwrap();
        let want = SessionLogs {
            ended: of(&[0, 1, 2]),
            running: 1,
            elsewhere: 5,
        };
        assert_eq!(sorted, want);
        let want = SessionLogs {
            ended: of(&[0, 1, 2, 3, 4, 5, 6, 7]),
            running: 1,
            elsewhere: 0,
        };
        assert_eq!(sorted_logs(data, None).unwrap(), want);

        std::fs::remove_dir_all(data.join("logs")).unwrap();
        std::fs::write(data.join("logs"), "a file").unwrap();
        assert!(sorted_logs(data, None).is_err(), "said, and not none");
    }

    /// A log something else took first is not counted as removed, and is no failure.
    #[test]
    fn a_log_that_is_gone_already_is_neither_removed_nor_a_failure() {
        let dir = crate::testutil::TmpDir::new();
        let log = dir.path().join("1.log");
        assert!(!remove_log(&log).unwrap());
        std::fs::write(&log, "said").unwrap();
        assert!(remove_log(&log).unwrap());
        assert!(!log.exists());
        assert!(remove_log(dir.path()).is_err(), "a directory is no log");
    }

    /// The report counts what goes, and says of what stays why it does.
    #[test]
    fn the_report_says_what_goes_and_why_the_rest_stays() {
        let pal = style::Palette::plain();
        let sweep = |all, prune| Sweep {
            all,
            prune,
            logs: true,
            ..Sweep::default()
        };
        let sorted = SessionLogs {
            ended: vec![(1, 1024), (2, 1024)],
            running: 3,
            elsewhere: 4,
        };
        assert_eq!(
            render_logs(&sorted, sweep(false, false), &pal),
            "sbx gc: session logs — 2 of ended session(s) would be removed, 2.0 KiB freed. Run \
             `sbx gc --logs --prune` to remove them.\n  \
             3 kept: the session still runs.\n  \
             4 left alone: of another project, or of none that can be told. `--all` covers them.\n"
        );
        let ended = SessionLogs {
            ended: vec![(1, 10)],
            ..SessionLogs::default()
        };
        assert_eq!(
            render_logs(&ended, sweep(true, false), &pal),
            "sbx gc: session logs — 1 of ended session(s) would be removed, 10 B freed. Run \
             `sbx gc --logs --all --prune` to remove them.\n"
        );
        assert_eq!(
            render_logs(&ended, sweep(true, true), &pal),
            "sbx gc: session logs — removed 1 of ended session(s), 10 B freed.\n"
        );
        assert_eq!(
            render_logs(&SessionLogs::default(), sweep(false, true), &pal),
            "sbx gc: session logs — no ended session has one here.\n"
        );
    }
}

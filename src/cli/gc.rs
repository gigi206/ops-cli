//! `sbx gc [--all] [--prune] [--optimise]`: reclaim the nix-store side of a project's footprint
//! (the project-tree lifecycle lives under `sbx projects`).

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use crate::{sandbox, style};

/// What a sweep takes, as its flags say it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sweep {
    /// `--all`: the shared store too, across every project, and what past launches left.
    pub(crate) all: bool,
    /// `--prune`: reclaim, rather than say what would be.
    pub(crate) prune: bool,
    /// `--optimise`: replace identical files by links to one copy.
    pub(crate) optimise: bool,
}

/// Read a sweep off the arguments of `sbx gc`, or say which of them it does not take.
fn parse(args: &[OsString]) -> Result<Sweep, String> {
    let mut sweep = Sweep::default();
    for a in args {
        match a.to_str() {
            Some("--prune") => sweep.prune = true,
            Some("--all") => sweep.all = true,
            Some("--optimise") | Some("--optimize") => sweep.optimise = true,
            _ => return Err(crate::cli::unexpected_argument(a, &["gc"])),
        }
    }
    Ok(sweep)
}

/// The arguments that run `sweep`, for a process that runs sbx to do it.
pub(crate) fn gc_args(sweep: Sweep) -> Vec<OsString> {
    let flags = [
        (sweep.all, "--all"),
        (sweep.prune, "--prune"),
        (sweep.optimise, "--optimise"),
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
            crate::diag::error(&format!("sbx: gc: {why}"));
            return ExitCode::from(2);
        }
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    sandbox::gc(sweep.prune, sweep.all, sweep.optimise, &pal)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the console runs is read by the command as what the person chose, whichever it is.
    #[test]
    fn the_arguments_of_a_sweep_read_back_as_the_sweep_asked_for() {
        for bits in 0..8 {
            let sweep = Sweep {
                all: bits & 1 != 0,
                prune: bits & 2 != 0,
                optimise: bits & 4 != 0,
            };
            let args = gc_args(sweep);
            assert_eq!(args[0], "gc");
            assert_eq!(parse(&args[1..]), Ok(sweep), "{args:?}");
        }
        assert!(parse(&["--al".into()]).is_err());
    }
}

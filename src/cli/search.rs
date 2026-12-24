//! `sbx search <query>`: nixhub-backed tool discovery — host-side, read-only, no trust gate.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use crate::{diag, help, layout_or_fail, print_json, sandbox, store, style};

/// Parse `sbx search`'s arguments: exactly one query word, and whether `--json` asks for the
/// document.
///
/// Any other `-`-prefixed token can only be a mistake, and it is refused rather than skipped: in
/// silence, `sbx search --limit 5 ripgrep` would search for `5` and exit 0. It is the rule every
/// sibling reader applies.
///
/// Further *words* are still ignored, which is a different decision and a deliberate one: nixhub
/// matches a single token, so a multi-word search has nothing to carry — quote a phrase to pass it
/// as one argument. An argument that is not valid UTF-8 cannot be a query nixhub answers to, so it
/// is refused by name rather than dropped. A word that is empty or only blanks names nothing either:
/// it is read as no query, the usage error, rather than sent to nixhub as one.
///
/// `Err` carries the lines to print, in order, so the grammar is unit-tested without capturing
/// output.
fn parse_search_args(args: &[OsString]) -> Result<(&str, bool), Vec<String>> {
    let usage = || format!("sbx: usage: {}", help::synopsis("search"));
    let mut query: Option<&str> = None;
    let mut json = false;
    for arg in args {
        match arg.to_str() {
            Some("--json") => json = true,
            Some(flag) if flag.starts_with('-') => {
                return Err(vec![
                    format!("sbx: search: unknown flag `{}`", diag::visible(flag)),
                    usage(),
                ]);
            }
            Some(word) if query.is_none() && !word.trim().is_empty() => query = Some(word),
            Some(_) => {}
            None => {
                return Err(vec![
                    format!("sbx: search: argument {arg:?} is not valid UTF-8"),
                    usage(),
                ]);
            }
        }
    }
    query
        .map(|query| (query, json))
        .ok_or_else(|| vec![usage()])
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let (query, json) = match parse_search_args(args) {
        Ok(asked) => asked,
        Err(lines) => {
            for line in lines {
                diag::error(&line);
            }
            return ExitCode::from(2);
        }
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let nix = match store::try_resolve_nix(Some(&layout)) {
        Ok(nix) => nix,
        // Not always "not found": an override sbx refused leaves the engine installed at the path
        // the variable names, and saying it is missing points at the wrong remedy.
        Err(miss) => {
            diag::error(&format!(
                "sbx: {} — `sbx search` needs it to query nixhub. See `sbx doctor`.",
                miss.clause("nix")
            ));
            return ExitCode::FAILURE;
        }
    };
    match sandbox::search(&nix, &layout, query, &sandbox::current_system()) {
        Ok(found) if json => match print_json("search", &found.document()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        },
        Ok(found) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            out!("{}", found.report(&pal));
            ExitCode::SUCCESS
        }
        Err(e) => {
            diag::error(&format!("sbx search: {e}"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_search_args;
    use std::ffi::OsString;

    /// An argument that is not UTF-8 is refused by name, with the usage line the other refusals of
    /// this verb give.
    #[test]
    fn an_argument_that_is_not_utf8_is_named_with_the_usage() {
        use std::os::unix::ffi::OsStringExt as _;

        let err = parse_search_args(&[OsString::from_vec(b"\xff".to_vec())])
            .expect_err("no query nixhub answers to");
        assert_eq!(err.len(), 2, "{err:?}");
        assert!(err[0].contains(r#""\xFF""#), "{err:?}");
        assert!(err[1].contains("sbx search"), "{err:?}");
    }

    /// A flag this verb does not take is refused, not dropped: a dropped one answers a different
    /// question than the one asked, with a zero exit and output that looks right.
    #[test]
    fn a_flag_this_verb_does_not_take_is_refused_rather_than_dropped() {
        let v = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };

        let plain = Ok(("ripgrep", false));
        assert_eq!(parse_search_args(&v(&["ripgrep"])), plain);
        // Further words are still ignored — nixhub matches one token, and that is documented.
        assert_eq!(parse_search_args(&v(&["ripgrep", "fast"])), plain);
        for asked in [v(&["--json", "ripgrep"]), v(&["ripgrep", "--json"])] {
            assert_eq!(parse_search_args(&asked), Ok(("ripgrep", true)));
        }

        for bad in [v(&["--yaml", "ripgrep"]), v(&["ripgrep", "--yaml"])] {
            let err = parse_search_args(&bad).expect_err("an unknown flag is a usage error");
            assert!(err[0].contains("--yaml"), "{err:?}");
            assert!(
                err.iter().any(|l| l.contains("sbx search")),
                "the refusal shows the verb's own grammar: {err:?}"
            );
        }
        // `--limit 5 ripgrep` used to search for `5`: the flag is what is wrong, and it is named.
        let err = parse_search_args(&v(&["--limit", "5", "ripgrep"])).expect_err("refused");
        assert!(err[0].contains("--limit"), "{err:?}");

        // No query at all is still the usage error it was.
        assert!(parse_search_args(&v(&[])).is_err());
        assert!(parse_search_args(&v(&["--json"])).is_err());
    }

    /// An empty word, or one of blanks only, names no package, and is read as no query rather than
    /// sent to nixhub: each is the usage error on its own, and a query after it is still taken.
    #[test]
    fn an_empty_query_is_the_usage_error() {
        let v = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };
        let taken: Vec<&str> = ["", " ", "\t"]
            .into_iter()
            .filter(|blank| parse_search_args(&v(&[blank])).is_ok())
            .collect();
        assert!(taken.is_empty(), "taken as a query: {taken:?}");
        assert_eq!(
            parse_search_args(&v(&["", "ripgrep"])),
            Ok(("ripgrep", false))
        );
    }
}

//! Taking back a rule a running session was given: what `sbx net unallow|undeny|unmute --session` and
//! `sbx proc unallow|undeny --session` do and say, so the two families answer alike.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
use std::io::IsTerminal as _;
use std::path::Path;
use std::process::ExitCode;

use crate::sandbox::given::LetGo;
use crate::{
    ALL_NEEDS_SESSION, SESSION_IGNORES_FILE_SCOPE, ScopeArgs, diag, in_scope,
    pending_session_context, sandbox, session_load_code, session_scope_pids, split_one_rule,
    split_session_flags, style,
};

/// A removal verb's arguments: the rule, the scope flags, and whose rules it takes it out of.
pub(crate) struct Removal {
    pub(crate) scope: ScopeArgs,
    pub(crate) rule: String,
    pub(crate) from: From,
}

/// Where a removal verb takes its rule out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum From {
    /// The config file the scope flags name.
    File,
    /// The running sessions of this project, or every one with `all` (`--session [--all]`).
    Sessions { all: bool },
}

/// Read the arguments of `sbx <family> <verb>`, which removes one rule, or give the exit code of the
/// refusal it said.
pub(crate) fn removal(family: &str, verb: &str, args: &[OsString]) -> Result<Removal, ExitCode> {
    let (session, all, rest) = split_session_flags(args);
    let (scope, rule) = split_one_rule(family, verb, &rest)?;
    let refused = match (session, all) {
        (true, _) if scope.scope_explicit => Some(SESSION_IGNORES_FILE_SCOPE),
        (false, true) => Some(ALL_NEEDS_SESSION),
        _ => None,
    };
    if let Some(why) = refused {
        diag::error(why);
        return Err(ExitCode::from(2));
    }
    let from = match session {
        true => From::Sessions { all },
        false => From::File,
    };
    Ok(Removal { scope, rule, from })
}

/// What is taken back, and which sessions are asked to let go of it.
pub(crate) struct TakeBack<'a> {
    /// What the rule is, as its verb is named: `allow`, `deny` or `mute`.
    pub(crate) noun: &'a str,
    pub(crate) rule: &'a str,
    /// Every reachable session, and not the ones of `cwd`'s project alone.
    pub(crate) all: bool,
    pub(crate) app: Option<&'a str>,
    pub(crate) cwd: &'a Path,
    /// What a session has when it can hold such a rule, for the report that none does.
    pub(crate) holding: &'a str,
}

/// Have each of the `sessions` in scope let go of a rule, with `ask`, and report what became of it.
/// It writes no file. The exit code is [`session_load_code`]'s, a session that was not holding the
/// rule counting as one it is taken back from: it does not decide there, which is what was asked, as
/// removing a rule a config file does not hold is no failure.
pub(crate) fn take_back(
    asked: &TakeBack<'_>,
    data_dir: &Path,
    sessions: impl IntoIterator<Item = u32>,
    ask: impl Fn(u32) -> io::Result<LetGo>,
) -> ExitCode {
    let (project_pids, app_pids) =
        match session_scope_pids(data_dir, asked.all, asked.app, asked.cwd) {
            Ok(filters) => filters,
            Err(code) => return code,
        };
    let mut report = Report::default();
    for pid in sessions {
        if !in_scope(pid, &project_pids, &app_pids) {
            continue;
        }
        match ask(pid) {
            Ok(LetGo::Done) => report.done.push(pid),
            Ok(LetGo::NotHeld) => report.not_held.push(pid),
            Ok(LetGo::Unconfirmed) => report.unconfirmed.push(pid),
            Ok(LetGo::Refused) => report.refused.push(pid),
            // The session ended meanwhile, and its rules with it; or it has no such rules at all.
            Err(e) if sandbox::control::session_gone(&e) => {}
            Err(e) => report.unread.push((pid, e)),
        }
    }
    let pal = style::Palette::for_stream(io::stdout().is_terminal());
    out!(
        "{}",
        report.said(asked, &pending_session_context(data_dir), &pal)
    );
    for error in report.errors(asked) {
        diag::error(&error);
    }
    if report.done.is_empty() && !report.not_held.is_empty() {
        diag::hint("     a rule of the configuration is taken out without --session");
    }
    report.code()
}

/// How the sessions in scope answered, each pid in one list.
#[derive(Default)]
struct Report {
    /// Let go of the rule: it decides nothing more there.
    done: Vec<u32>,
    /// Were not holding it.
    not_held: Vec<u32>,
    /// Hold it still: what filters their network did not confirm the change.
    unconfirmed: Vec<u32>,
    /// Did not take the request: an older server.
    refused: Vec<u32>,
    /// Could not be asked, each with why: whether they hold the rule is not known.
    unread: Vec<(u32, io::Error)>,
}

impl Report {
    /// What stdout says: the sessions that let go of the rule, or that none in scope was holding it.
    /// Empty when neither is known.
    fn said(
        &self,
        asked: &TakeBack<'_>,
        context: &[(u32, std::path::PathBuf, String)],
        pal: &style::Palette,
    ) -> String {
        let mut o = String::new();
        let noun = asked.noun;
        // Escaped as the line that reports a load escapes it: a rule may carry a character that
        // reorders a line.
        let rule = diag::visible(asked.rule);
        if !self.done.is_empty() {
            let line = format!(
                "took {noun} rule `{rule}` back from {} live session(s):",
                self.done.len()
            );
            let _ = writeln!(o, "{}", style::prose(&line, pal));
            for pid in &self.done {
                super::net::write_session_header(&mut o, *pid, context, pal);
            }
        } else if !self.not_held.is_empty() {
            let line = format!(
                "{noun} rule `{rule}` was not held by session(s) {} — no change",
                listed(&self.not_held)
            );
            let _ = writeln!(o, "{}", style::prose(&line, pal));
        }
        o
    }

    /// What stderr says: the sessions the rule may still decide in, each with why, or that none in
    /// scope could hold it.
    fn errors(&self, asked: &TakeBack<'_>) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.refused.is_empty() {
            errors.push(format!(
                "sbx: session(s) {} refused to let go of the rule (an older sbx, whose sessions \
                 take none back): it ends with them.",
                listed(&self.refused)
            ));
        }
        if !self.unconfirmed.is_empty() {
            errors.push(format!(
                "sbx: session(s) {} still hold the rule: their proxy did not confirm it let go of \
                 it — run the command again.",
                listed(&self.unconfirmed)
            ));
        }
        for (pid, e) in &self.unread {
            errors.push(super::unread_rule(*pid, "let go of", e));
        }
        if errors.is_empty() && self.done.is_empty() && self.not_held.is_empty() {
            errors.push(format!(
                "sbx: no reachable session with {} for {} — nothing to take the rule back from.",
                asked.holding,
                super::session_scope_named(asked.app, asked.all)
            ));
        }
        errors
    }

    fn code(&self) -> ExitCode {
        session_load_code(
            self.done.len() + self.not_held.len(),
            self.refused.len(),
            self.unconfirmed.len() + self.unread.len(),
        )
    }
}

/// The pids of a report, as one list.
fn listed(pids: &[u32]) -> String {
    let pids: Vec<_> = pids.iter().map(u32::to_string).collect();
    pids.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    fn asked<'a>(cwd: &'a Path) -> TakeBack<'a> {
        TakeBack {
            noun: "allow",
            rule: "a.test",
            all: true,
            app: None,
            cwd,
            holding: "egress filtering",
        }
    }

    /// The code says whether the rule still decides somewhere it was asked about. A session that was
    /// not holding it is one where it does not, and one that ended is none at all.
    #[test]
    fn the_code_tells_whether_the_rule_may_still_decide() {
        let dir = TmpDir::new();
        let gone = || Err(io::Error::from(io::ErrorKind::NotFound));
        let silent = || Err(io::Error::from(io::ErrorKind::TimedOut));
        type Said = Vec<fn() -> io::Result<LetGo>>;
        let cases: Vec<(Said, u8)> = vec![
            (vec![|| Ok(LetGo::Done)], 0),
            (vec![|| Ok(LetGo::NotHeld)], 0),
            (vec![|| Ok(LetGo::Done), || Ok(LetGo::NotHeld), gone], 0),
            (vec![|| Ok(LetGo::Done), || Ok(LetGo::Refused)], 1),
            (vec![|| Ok(LetGo::Done), || Ok(LetGo::Unconfirmed)], 2),
            (vec![|| Ok(LetGo::Refused), silent], 2),
            (vec![gone], 1),
            (vec![], 1),
        ];
        for (at, (said, code)) in cases.into_iter().enumerate() {
            let pids = 0..said.len() as u32;
            let got = take_back(&asked(dir.path()), dir.path(), pids, |pid| {
                said[pid as usize]()
            });
            assert_eq!(
                format!("{got:?}"),
                format!("{:?}", ExitCode::from(code)),
                "case {at}"
            );
        }
    }

    /// What is said names each session the rule was taken back from on stdout, and on stderr each
    /// one it may still decide in, with why.
    #[test]
    fn the_report_names_where_the_rule_went_and_where_it_may_not_have() {
        let dir = TmpDir::new();
        let mut asked = asked(dir.path());
        asked.rule = "re:^https://a\u{202e}b";
        let pal = style::Palette::plain();
        let context = [(7, "/srv/web".into(), "claude".to_string())];
        let mut report = Report {
            done: vec![7],
            not_held: vec![8],
            unconfirmed: vec![9],
            refused: vec![10],
            unread: vec![(11, io::Error::from(io::ErrorKind::TimedOut))],
        };
        assert_eq!(
            report.said(&asked, &context, &pal),
            "took allow rule `re:^https://a\\u{202e}b` back from 1 live session(s):\n  \
             session 7 [claude] /srv/web\n"
        );
        let errors = report.errors(&asked);
        for (error, says) in errors.iter().zip([
            "session(s) 10 refused",
            "session(s) 9 still hold the rule",
            "session 11 could not be asked to let go of the rule",
        ]) {
            assert!(error.contains(says), "{error}");
        }
        assert_eq!(errors.len(), 3);

        report = Report {
            not_held: vec![8, 9],
            ..Report::default()
        };
        assert_eq!(
            report.said(&asked, &context, &pal),
            "allow rule `re:^https://a\\u{202e}b` was not held by session(s) 8, 9 — no change\n"
        );
        assert_eq!(report.errors(&asked), [""; 0]);

        report = Report::default();
        assert_eq!(report.said(&asked, &context, &pal), "");
        for (app, all, scope) in [
            (None, true, "for any session"),
            (None, false, "for this project"),
            (Some("claude"), true, "for app `claude`"),
        ] {
            (asked.app, asked.all) = (app, all);
            let errors = report.errors(&asked);
            assert!(errors.len() == 1 && errors[0].contains(scope), "{errors:?}");
        }
    }
}

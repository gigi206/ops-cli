//! What one entry of a `[proc]` list does.
//!
//! The mode decides whether a list is read at all: a program no rule names runs under every mode
//! but `ask`, so an `allow` does something there alone, and neither list does anything where
//! programs are not checked.

use serde::Deserialize;
use serde_json::Value as Json;

use super::{fault, row};
use crate::proc_policy::{ProcMode, ProcRule, basename, glob_match, validate_rule};

/// The list an entry stands in.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum List {
    Allow,
    Deny,
}

/// The entries of one list to describe.
#[derive(Deserialize)]
pub(in crate::web) struct Listed {
    list: List,
    /// The mode the page shows above the lists, set there or inherited. The page gives none where
    /// it cannot tell which one a launch will take.
    mode: Option<String>,
    rules: Vec<String>,
}

/// The mode a list is read under.
#[derive(Clone, Copy)]
enum Under {
    Mode(ProcMode),
    /// One sbx has no such mode for, which stops a launch.
    NoSuchMode,
    /// None the page can tell.
    NotSaid,
}

/// Describe each entry of a list, in the order given.
pub(super) fn describe(args: &Listed) -> Vec<Json> {
    let under = match args.mode.as_deref().map(ProcMode::parse) {
        Some(Some(mode)) => Under::Mode(mode),
        Some(None) => Under::NoSuchMode,
        None => Under::NotSaid,
    };
    let rules = args.rules.iter();
    rules.map(|text| entry(args.list, under, text)).collect()
}

/// One entry: the programs it names, and what becomes of them.
fn entry(list: List, under: Under, text: &str) -> Json {
    if let Err(why) = validate_rule(text) {
        return fault(text, "not saved", &format!("sbx does not save it: {why}."));
    }
    let rule = ProcRule::new(text.trim());
    if rule.pattern().is_empty() {
        return fault(text, "matches nothing", "No program has this name.");
    }
    let acts = match (under, list) {
        (Under::Mode(mode), List::Allow) => mode.heeds_allow(),
        (Under::Mode(mode), List::Deny) => mode.enforcing(),
        (Under::NoSuchMode, _) => false,
        (Under::NotSaid, _) => true,
    };
    let (gist, programs) = named(&rule);
    let mut facts = vec![
        ("Programs", programs),
        ("Effect", effect(list, under).into()),
    ];
    if acts && let Some(limit) = limit(list, &rule) {
        facts.push(("Worth a look", limit));
    }
    match acts {
        true => row(text, gist, list == List::Allow && every(&rule), &facts),
        false => row(text, "no effect now", false, &facts),
    }
}

/// Whether a rule names every program there is: whatever its name is, or whatever its full path is.
/// A pattern with nothing but wildcards takes every text that is as long as the shortest it takes.
pub(super) fn every(rule: &ProcRule) -> bool {
    let shortest = if rule.on_path() { "/x" } else { "x" };
    rule.pattern().chars().all(|c| matches!(c, '*' | '?' | '/'))
        && [shortest, &format!("{shortest}yz")]
            .iter()
            .all(|program| glob_match(rule.pattern(), program))
}

/// The programs a rule names, for its line and in full.
pub(super) fn named(rule: &ProcRule) -> (&'static str, String) {
    let pattern = rule.pattern();
    if every(rule) {
        let programs = match rule.on_path() {
            true => "every program started by its full path",
            false => "every program",
        };
        return ("every program", programs.into());
    }
    let mut stands = String::new();
    if pattern.contains('*') {
        stands.push_str(match rule.on_path() {
            true => ". * stands for any text, folders included",
            false => ". * stands for any text",
        });
    }
    if pattern.contains('?') {
        stands.push_str(". ? stands for one character");
    }
    match (rule.on_path(), stands.is_empty()) {
        (false, true) => ("in any folder", format!("{pattern}, in any folder")),
        (false, false) => (
            "names that match, in any folder",
            format!("every program whose name matches, in any folder{stands}"),
        ),
        (true, true) => (
            "by this path alone",
            format!("the one started by the path {pattern}"),
        ),
        (true, false) => (
            "paths that match",
            format!("every program started by a path that matches{stands}"),
        ),
    }
}

/// What a list does with the programs it names, under a mode.
fn effect(list: List, under: Under) -> &'static str {
    match (list, under) {
        (_, Under::NoSuchMode) => "none: sbx has no such mode, and no sandbox starts under it",
        (List::Allow, Under::NotSaid) => {
            "under the mode ask, runs without a question, unless a rule refuses it. Under the \
             others, none"
        }
        (List::Deny, Under::NotSaid) => {
            "under the modes enforce and ask, does not run, and neither does a script that names it \
             on its first line. Under the others, none"
        }
        (_, Under::Mode(ProcMode::Off)) => "none: programs are not checked",
        (_, Under::Mode(ProcMode::Observe)) => "none: programs are recorded, and all of them run",
        (List::Allow, Under::Mode(ProcMode::Enforce)) => {
            "none: every program runs unless a rule refuses it"
        }
        (List::Allow, Under::Mode(ProcMode::Ask | ProcMode::Confine)) => {
            "runs without a question, unless a rule refuses it. For a script, the program its \
             first line names has to be allowed too"
        }
        (List::Deny, Under::Mode(ProcMode::Enforce | ProcMode::Ask | ProcMode::Confine)) => {
            "does not run, and neither does a script that names it on its first line"
        }
    }
}

/// What a rule that acts leaves open: it decides a spelling, and a program can have several.
fn limit(list: List, rule: &ProcRule) -> Option<String> {
    let name = basename(rule.pattern());
    let one_name = !name.is_empty() && !name.contains(['*', '?']);
    Some(match (list, rule.on_path()) {
        (_, false) if every(rule) => return None,
        (List::Deny, true) if one_name => format!(
            "the same program started by another path or through a link is not refused. Its name \
             alone, {name}, covers every path"
        ),
        (List::Deny, true) => {
            "the same program started by another path or through a link is not refused".into()
        }
        (List::Deny, false) => "a copy of the program under another name is not refused".into(),
        (List::Allow, true) => {
            "the path is read before the program starts, and the sandbox may change where it leads \
             in between"
                .into()
        }
        (List::Allow, false) => "a file the sandbox writes under such a name runs too".into(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::super::api::tests::Desk;
    use super::super::tests::fact;
    use super::*;
    use crate::proc_policy::{ProcPolicy, Verdict};

    /// What becomes of `path` when `rule` stands alone in `list`.
    fn verdict(list: &str, mode: &str, rule: &str, path: &str) -> Verdict {
        let (allow, deny) = match list {
            "allow" => (vec![rule.to_string()], vec![]),
            _ => (vec![], vec![rule.to_string()]),
        };
        ProcPolicy::new(ProcMode::parse(mode).unwrap(), &allow, &deny).decide(&[], path)
    }

    /// One rule, what is said of the programs it names, and the paths it covers and leaves.
    struct Case {
        rule: &'static str,
        gist: &'static str,
        programs: &'static str,
        covers: &'static [&'static str],
        leaves: &'static [&'static str],
    }

    const CASES: &[Case] = &[
        Case {
            rule: "curl",
            gist: "in any folder",
            programs: "curl, in any folder",
            covers: &["/usr/bin/curl", "/tmp/curl", "curl"],
            leaves: &["/usr/bin/curlish", "/tmp/x"],
        },
        Case {
            rule: "python3*",
            gist: "names that match, in any folder",
            programs: "every program whose name matches, in any folder. * stands for any text",
            covers: &["/usr/bin/python3", "/opt/python3.14"],
            leaves: &["/usr/bin/python", "/python3/run"],
        },
        Case {
            rule: "ld?",
            gist: "names that match, in any folder",
            programs: "every program whose name matches, in any folder. ? stands for one character",
            covers: &["/usr/bin/ldd"],
            leaves: &["/usr/bin/ld", "/usr/bin/lddd"],
        },
        Case {
            rule: "[",
            gist: "in any folder",
            programs: "[, in any folder",
            covers: &["/usr/bin/["],
            leaves: &["/usr/bin/test"],
        },
        Case {
            rule: "*",
            gist: "every program",
            programs: "every program",
            covers: &["/usr/bin/curl", "./x"],
            leaves: &[],
        },
        Case {
            rule: "/usr/bin/curl",
            gist: "by this path alone",
            programs: "the one started by the path /usr/bin/curl",
            covers: &["/usr/bin/curl", "//usr/bin/../bin/curl"],
            leaves: &["/bin/curl", "curl"],
        },
        Case {
            rule: "./build.sh",
            gist: "by this path alone",
            programs: "the one started by the path build.sh",
            covers: &["./build.sh", "build.sh"],
            leaves: &["/work/build.sh"],
        },
        Case {
            rule: "/nix/store/*/bin/git",
            gist: "paths that match",
            programs: "every program started by a path that matches. * stands for any text, \
                       folders included",
            covers: &["/nix/store/a/bin/git", "/nix/store/a/b/bin/git"],
            leaves: &["/usr/bin/git"],
        },
    ];

    #[test]
    fn a_program_rule_is_told_by_the_programs_it_decides() {
        let desk = Desk::new();
        for case in CASES {
            for (list, verdict_of_rule) in [("allow", Verdict::Allow), ("deny", Verdict::Deny)] {
                let at = format!("{list} {}", case.rule);
                let told = &desk.told("programs", list, json!({ "mode": "ask" }), &[case.rule])[0];
                assert_eq!(told["gist"], case.gist, "{at}");
                assert_eq!(fact(told, "Programs"), Some(case.programs), "{at}");
                assert_eq!(told["wide"], list == "allow" && case.rule == "*", "{at}");
                for path in case.covers {
                    let found = verdict(list, "ask", case.rule, path);
                    assert_eq!(found, verdict_of_rule, "{at} covers {path}");
                }
                for path in case.leaves {
                    let found = verdict(list, "ask", case.rule, path);
                    assert_eq!(found, Verdict::Ask, "{at} leaves {path}");
                }
            }
        }
    }

    /// A list that changes nothing under a mode is told to, and one that does is not. What the
    /// policy makes of a program with the rule and without it is the judge.
    #[test]
    fn a_program_rule_is_told_for_the_control_it_stands_under() {
        let desk = Desk::new();
        for mode in ["off", "observe", "enforce", "ask"] {
            for list in ["allow", "deny"] {
                let at = format!("{list} under {mode}");
                let told = &desk.told("programs", list, json!({ "mode": mode }), &["curl"])[0];
                let checked = ProcMode::parse(mode).unwrap().enforcing();
                let with = verdict(list, mode, "curl", "/usr/bin/curl");
                let acts = checked && with != verdict(list, mode, "other", "/usr/bin/curl");
                let effect = fact(told, "Effect").unwrap();
                assert_eq!(told["gist"] == "no effect now", !acts, "{at}: {told}");
                assert_eq!(effect.starts_with("none: "), !acts, "{at}: {told}");
                assert_eq!(fact(told, "Worth a look").is_some(), acts, "{at}: {told}");
                if acts {
                    let runs = effect.starts_with("runs without a question");
                    assert_eq!(runs, with == Verdict::Allow, "{at}: {told}");
                    assert_eq!(effect.starts_with("does not run"), with == Verdict::Deny);
                }
            }
        }
        let wrong = &desk.told("programs", "deny", json!({ "mode": "enforced" }), &["curl"])[0];
        assert_eq!(wrong["gist"], "no effect now");
        assert!(
            fact(wrong, "Effect")
                .unwrap()
                .contains("sbx has no such mode")
        );
        // Where the page cannot tell the mode, the modes the list acts under are named.
        for (list, modes) in [
            ("allow", "the mode ask,"),
            ("deny", "the modes enforce and ask,"),
        ] {
            let told = &desk.told("programs", list, json!({}), &["curl"])[0];
            assert_eq!(told["gist"], "in any folder", "{told}");
            assert!(fact(told, "Effect").unwrap().contains(modes), "{told}");
            assert!(fact(told, "Worth a look").is_some(), "{told}");
        }
    }

    #[test]
    fn an_allowed_entry_that_leaves_nothing_out_is_marked() {
        let desk = Desk::new();
        let programs = ["/x", "/usr/bin/git", "/tmp/a/b/c.sh"];
        for (entry, every) in [
            ("*", true),
            ("**", true),
            ("?*", true),
            ("*?", true),
            ("/*", true),
            ("*/*", true),
            ("/**?", true),
            ("??", false),
            ("/?", false),
            ("/usr/*", false),
            ("*g*", false),
        ] {
            let told = &desk.told("programs", "allow", json!({ "mode": "ask" }), &[entry])[0];
            assert_eq!(told["wide"], every, "{entry}: {told}");
            assert_eq!(told["gist"] == "every program", every, "{entry}: {told}");
            let all = programs
                .iter()
                .all(|path| verdict("allow", "ask", entry, path) == Verdict::Allow);
            assert_eq!(all, every, "{entry}");
        }
    }

    /// Each limit is one the policy has: the program under the other spelling is not decided.
    #[test]
    fn a_program_rule_is_told_with_what_it_leaves_open() {
        let desk = Desk::new();
        let limit = |list, rule| {
            let told = &desk.told("programs", list, json!({ "mode": "ask" }), &[rule])[0];
            fact(told, "Worth a look").map(str::to_string)
        };
        let path = limit("deny", "/usr/bin/curl").unwrap();
        assert!(
            path.ends_with("Its name alone, curl, covers every path"),
            "{path}"
        );
        assert_eq!(
            verdict("deny", "ask", "/usr/bin/curl", "/bin/curl"),
            Verdict::Ask
        );
        assert_eq!(verdict("deny", "ask", "curl", "/bin/curl"), Verdict::Deny);
        let folder = limit("deny", "/usr/bin/*").unwrap();
        assert!(!folder.contains("name alone"), "{folder}");
        assert_eq!(
            limit("deny", "curl").unwrap(),
            "a copy of the program under another name is not refused"
        );
        assert_eq!(verdict("deny", "ask", "curl", "/tmp/x"), Verdict::Ask);
        assert_eq!(
            limit("allow", "git").unwrap(),
            "a file the sandbox writes under such a name runs too"
        );
        assert_eq!(verdict("allow", "ask", "git", "/tmp/git"), Verdict::Allow);
        assert!(
            limit("allow", "/usr/bin/git")
                .unwrap()
                .contains("before the program starts")
        );
        assert_eq!(limit("allow", "*"), None);
        assert_eq!(limit("deny", "*"), None);
    }

    #[test]
    fn a_program_rule_sbx_does_not_save_is_told_why_and_paints_nothing() {
        let desk = Desk::new();
        let long = "x".repeat(300);
        let refused = ["", "  ", "a\nb", "a\u{1b}[2J", &long];
        for told in desk.told("programs", "deny", json!({ "mode": "enforce" }), &refused) {
            let why = told["fault"].as_str().unwrap();
            assert!(
                why.starts_with("sbx does not save it: a rule must "),
                "{told}"
            );
            assert!(!why.contains(['\n', '\u{1b}']), "{told}");
        }
        let told = &desk.told("programs", "deny", json!({ "mode": "enforce" }), &["."])[0];
        assert_eq!(told["gist"], "matches nothing");
        assert_eq!(verdict("deny", "enforce", ".", "."), Verdict::Allow);
        // A character that reorders a line is no fault here, and is shown rather than obeyed.
        let told = &desk.told(
            "programs",
            "deny",
            json!({ "mode": "enforce" }),
            &["a\u{202e}b"],
        )[0];
        assert!(
            told["fault"].is_null() && !told.to_string().contains('\u{202e}'),
            "{told}"
        );
    }
}

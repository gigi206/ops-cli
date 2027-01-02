//! `sbx config check` — what a launch from here would say of the configuration, as an exit code.
//!
//! Nothing is validated in this module. The files are resolved by the engine a launch uses
//! ([`config::load_approved`]) and what that resolution refused or warned about is reported, with
//! what the launch's own checks refuse of the result ([`crate::sandbox::foreseen_refusals`]), so
//! the answer cannot differ from the launch's. Two things are the verb's own: the project is judged
//! as it applies once approved, because a checkout nobody approved is the usual place to run it,
//! and the findings of every app are gathered, where a launch only meets those of the app it runs.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use crate::cli::doctor::{tag_fail, tag_ok, tag_warn};
use crate::config::{self, PROJECT_CONFIG, Resolved};
use crate::sandbox::foreseen_refusals;
use crate::trust::TrustState;
use crate::{config_cwd, diag, print_json, style};

use super::config_usage;

/// One thing a launch would say: of the app `app` when it is the launch of that app, of any launch
/// when there is none.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct Finding {
    app: Option<String>,
    message: String,
}

/// The project config that was checked.
#[derive(Debug, serde::Serialize)]
struct CheckedProject {
    path: String,
    /// The verdict the file has on this machine, which the check sets aside. `None` when none can be
    /// given: the file, or one its trust covers, could not be read, which is an error of its own.
    trust: Option<&'static str>,
    /// The files its `mise_files` lists that are not there: no finding, since a launch goes on and
    /// a checkout may hold them later.
    mise_files_absent: Vec<String>,
}

/// The answer of `sbx config check`, and the document `--json` prints.
#[derive(Debug, serde::Serialize)]
struct Report {
    /// Whether the command exits 0.
    ok: bool,
    /// `None` when the directory has no `.sbx.toml`.
    project: Option<CheckedProject>,
    /// What stops a launch, or the launch of the app named.
    errors: Vec<Finding>,
    /// What a launch says and goes on from.
    warnings: Vec<Finding>,
}

/// `sbx config check [--strict] [--json]`: say what a launch from here would refuse or warn about,
/// without launching. Exits 1 when a launch would stop, or on any warning with `--strict`.
pub(super) fn config_check(args: &[OsString]) -> ExitCode {
    let (mut json, mut strict) = (false, false);
    for arg in args {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--strict") => strict = true,
            _ => {
                diag::error(&format!(
                    "sbx: config check: unexpected argument {:?}",
                    arg.to_string_lossy()
                ));
                return config_usage("check");
            }
        }
    }
    let cwd = match config_cwd() {
        Ok(dir) => dir,
        Err(code) => return code,
    };

    let report = check(&cwd, strict);
    if json {
        if let Err(code) = print_json("config check", &report) {
            return code;
        }
    } else {
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        crate::cli::print_document(&render(&report, &pal));
        if let Some(note) = project_note(report.project.as_ref()) {
            diag::note(note);
        }
        let absent = report.project.iter().map(|p| &p.mise_files_absent);
        for note in absent.filter_map(|files| config::absent_mise_note(files)) {
            diag::note(&note);
        }
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Resolve the configuration of `cwd` and gather what it refuses and warns about.
fn check(cwd: &Path, strict: bool) -> Report {
    let (resolved, verdict) = config::load_approved(cwd);
    let path = cwd.join(PROJECT_CONFIG);
    let project = (verdict.is_some() || path.symlink_metadata().is_ok()).then(|| CheckedProject {
        path: path.display().to_string(),
        trust: verdict.map(|state| match state {
            TrustState::Trusted => "trusted",
            TrustState::Untrusted => "untrusted",
            TrustState::Changed => "changed",
        }),
        mise_files_absent: crate::trust::absent_mise_files(cwd, &resolved.mise_files),
    });
    let (errors, warnings) = {
        let unloaded = config::unloaded_profiles(&resolved);
        findings(resolved, unloaded)
    };
    Report {
        ok: errors.is_empty() && !(strict && !warnings.is_empty()),
        project,
        errors,
        warnings,
    }
}

/// Every finding of `sbx config check --strict` on the project `cwd`, as one list, an app's under
/// its name.
#[cfg(test)]
pub(crate) fn checked(cwd: &Path) -> Vec<String> {
    let report = check(cwd, true);
    let findings = report.errors.into_iter().chain(report.warnings);
    findings
        .map(|finding| match finding.app {
            Some(app) => format!("{app}: {}", finding.message),
            None => finding.message,
        })
        .collect()
}

/// What stops a launch of `resolved` and what one only warns about, the baseline's first and then
/// each app's. `unloaded` names the profiles the load left out, whose apps `resolved` does not have.
fn findings(resolved: Resolved, unloaded: Vec<String>) -> (Vec<Finding>, Vec<Finding>) {
    let of = |app: Option<&str>, said: Vec<String>| -> Vec<Finding> {
        said.into_iter()
            .map(|message| Finding {
                app: app.map(str::to_string),
                message,
            })
            .collect()
    };
    let (baseline, apps, said) = resolved.taken_apart();
    let mut errors = of(None, baseline.refusals.clone());
    errors.extend(of(None, unloaded));
    let foreseen = foreseen_refusals(&baseline);
    errors.extend(of(None, foreseen.clone()));
    let mut warnings = of(None, beyond(&said, &baseline.refusals));
    let said: HashSet<&String> = said.iter().collect();
    for (name, app) in &apps {
        // The app folded onto the baseline as its launch folds it: what is left is what this launch
        // says over `sbx run`, the credentials its network posture leaves out among it.
        let mut launched = baseline.clone();
        launched.merge_app(app.clone());
        launched.warnings.retain(|w| !said.contains(w));
        warnings.extend(of(Some(name), beyond(&launched.warnings, &app.refusals)));
        errors.extend(of(Some(name), app.refusals.clone()));
        let mut own = foreseen_refusals(&launched);
        own.retain(|why| !foreseen.contains(why));
        errors.extend(of(Some(name), own));
    }
    (errors, warnings)
}

/// The most pairs of a warning and a refusal [`beyond`] looks for in one another: a thousand of each.
/// A project nobody approved makes as many of both as its file holds entries.
const MAX_COMPARED: usize = 1 << 20;

/// The `warnings` that say something none of `refusals` does.
///
/// A resolution that refuses usually warns of the same thing, for the verbs that show warnings and
/// never refuse. One fault is one finding here: a warning is left out when a refusal quotes it, or
/// when it only adds to a refusal that the launch stops.
///
/// Where they are too many to look for each in every other ([`MAX_COMPARED`]), only a warning that is
/// a refusal word for word is left out.
fn beyond(warnings: &[String], refusals: &[String]) -> Vec<String> {
    let folded: Vec<String> = refusals.iter().map(|why| diag::one_line(why)).collect();
    let whole: HashSet<&String> = folded.iter().collect();
    let compared = warnings.len().saturating_mul(refusals.len()) <= MAX_COMPARED;
    warnings
        .iter()
        .filter(|warning| {
            let said = diag::one_line(warning);
            if whole.contains(&said) {
                return false;
            }
            if !compared {
                return true;
            }
            let said = said.strip_prefix("ignoring ").unwrap_or(&said);
            !folded
                .iter()
                .any(|why| why.contains(said) || said.contains(why.as_str()))
        })
        .cloned()
        .collect()
}

/// The report as text: a line per finding, what stops a launch first, then the count.
///
/// Each message is folded onto one line, since it may quote what a file nobody approved wrote, and
/// a line break there would start a line that reads as a finding of its own.
fn render(report: &Report, pal: &style::Palette) -> String {
    let mut out = String::new();
    for (tag, findings) in [
        (tag_fail(pal), &report.errors),
        (tag_warn(pal), &report.warnings),
    ] {
        for finding in findings {
            let app = match &finding.app {
                Some(name) => format!("app `{name}`: "),
                None => String::new(),
            };
            let said = diag::one_line(&format!("{app}{}", finding.message));
            out.push_str(&format!("  {tag} {}\n", style::prose(&said, pal)));
        }
    }
    let counted = |n: usize, noun: &str| match n {
        1 => format!("1 {noun}"),
        _ => format!("{n} {noun}s"),
    };
    let (errors, warnings) = (report.errors.len(), report.warnings.len());
    if errors + warnings == 0 {
        out.push_str(&format!("  {} no error, no warning\n", tag_ok(pal)));
    } else {
        out.push_str(&format!(
            "\n{}, {}\n",
            counted(errors, "error"),
            counted(warnings, "warning")
        ));
    }
    out
}

/// What the reader has to know of the project file to read the findings right, when it is not
/// simply the approved file of this directory.
fn project_note(project: Option<&CheckedProject>) -> Option<&'static str> {
    match project {
        None => Some(
            "no `.sbx.toml` in this directory: only the global configuration and the imported \
             profiles were checked",
        ),
        Some(project) => match project.trust {
            Some("untrusted") => Some(
                "`.sbx.toml` is not trusted on this machine: it was checked as it applies once \
                 `sbx trust` approves it, and until then a launch leaves its security fields out",
            ),
            Some("changed") => Some(
                "`.sbx.toml`, or a file its trust covers, changed since it was trusted: it was \
                 checked as it applies once `sbx trust` approves it, and until then a launch stops",
            ),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The project config `text` resolved as approved, over no other layer: the load reads the
    /// environment that locates them, held while it does.
    fn approved(text: &str) -> Resolved {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let (home, data, state) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _state = EnvVar::set("XDG_STATE_HOME", state.path());
        let project = TmpDir::new();
        config::load_as(project.path(), text.as_bytes(), TrustState::Trusted).unwrap()
    }

    /// What a launch refuses once it prepares the cage, and the configuration alone tells, is an
    /// error here too: of any launch when the baseline has it, of the app that brings it otherwise,
    /// and never of both.
    #[test]
    fn what_a_launch_refuses_of_the_files_is_an_error() {
        let errors = |text: &str| -> Vec<(Option<String>, String)> {
            let (errors, _) = findings(approved(text), Vec::new());
            let said = errors.into_iter();
            said.map(|finding| (finding.app, finding.message)).collect()
        };
        let app = "[app.a]\ncmd = [\"x\"]\n";
        for (top, in_app, says) in [
            (
                "[packages]\nnix-tools = \"nix:jq\"\n",
                "packages = { nix-tools = \"nix:jq\" }\n",
                "`nix-tools` would be rooted at `nix-tools`",
            ),
            (
                "forward = [\"9000:1\", \"9000:2\"]\n",
                "forward = [\"9000:1\", \"9000:2\"]\n",
                "claims host port 9000 twice",
            ),
            (
                "[env]\nWORD = \"a\\u0000b\"\n",
                "env = { WORD = \"a\\u0000b\" }\n",
                "the value of `WORD` contains a NUL byte",
            ),
        ] {
            for (text, of) in [
                (format!("{top}{app}"), None),
                (format!("{app}{in_app}"), Some("a".to_string())),
            ] {
                let said = errors(&text);
                assert!(
                    matches!(&said[..], [(app, why)] if *app == of && why.contains(says)),
                    "{text}: {said:?}"
                );
            }
        }
        // Nothing is relayed under a shared network, so no port is claimed there.
        let shared = "network = \"shared\"\nforward = [\"9000:1\", \"9000:2\"]\n";
        assert_eq!(errors(shared), []);
    }

    /// Thousands of apps are read one by one, without a copy of the whole table for each.
    #[test]
    fn the_apps_are_checked_without_a_copy_of_them_all_for_each() {
        let mut resolved = approved("[app.a]\ncmd = [\"x\"]\n");
        let app = resolved.apps["a"].clone();
        let named = (0..4000).map(|i| (format!("a{i}"), app.clone()));
        resolved.apps = named.collect();
        let started = std::time::Instant::now();
        let (errors, warnings) = findings(resolved, Vec::new());
        assert!(errors.is_empty() && warnings.is_empty());
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    /// What the launch of an app says that the baseline's says too, the credentials a posture leaves
    /// out here, is one finding of the baseline: an app is named for what is its own.
    #[test]
    fn an_app_is_not_named_for_what_the_baseline_says() {
        let text = "network = \"none\"\n[secret.\"h.test\"]\nfrom = \"env://K\"\ntype = \"raw\"\n\
                    header = \"X-Key\"\n[app.same]\ncmd = [\"x\"]\n\
                    [app.other]\ncmd = [\"x\"]\nmistake = 1\n";
        let (errors, warnings) = findings(approved(text), Vec::new());
        assert!(errors.is_empty());
        let of: Vec<(Option<&str>, bool)> = (warnings.iter())
            .map(|found| {
                (
                    found.app.as_deref(),
                    found.message.contains("HTTP-header secret"),
                )
            })
            .collect();
        assert_eq!(of, [(None, true), (Some("other"), false)]);
    }

    /// Thousands of faults are told from thousands of warnings without looking for each in every
    /// other, and one said twice in the same words is still one finding.
    #[test]
    fn a_report_of_thousands_of_faults_is_not_compared_word_by_word() {
        let said = |of: &str| -> Vec<String> {
            let one = |i| format!("`.sbx.toml`: {of} {i} {}", "and what it costs ".repeat(12));
            (0..5000).map(one).collect()
        };
        let (refusals, kept) = (said("refused"), said("unknown"));
        let warnings = [refusals.clone(), kept.clone()].concat();
        let started = std::time::Instant::now();
        assert!(beyond(&warnings, &refusals) == kept);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }

    /// One fault is one finding: a warning a refusal already says, whole or less its opening, is
    /// left out, and one that says anything else is kept.
    #[test]
    fn a_warning_a_refusal_already_says_is_left_out() {
        let refusals = [
            "the global config exists but cannot be read: /c/sbx.toml: bad\n  |\n1 | x".to_string(),
            "has a profile, /c/apps/a.toml, that is there and could not be loaded".to_string(),
        ];
        let kept = "`.sbx.toml`: ignoring unknown key `x`".to_string();
        let warnings = [
            "ignoring /c/sbx.toml: bad\n  |\n1 | x".to_string(),
            format!("{}, so a launch of this app stops", refusals[1]),
            refusals[1].clone(),
            kept.clone(),
        ];
        assert_eq!(beyond(&warnings, &refusals), [kept]);
        assert_eq!(beyond(&warnings, &[]), warnings);
    }
}

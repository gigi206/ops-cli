//! `sbx secret check`: whether each credential a launch from here resolves does, as an exit code.
//!
//! The sources are read by the code a launch reads them with ([`CredentialProbe`]), on the
//! configuration a launch from this shell has ([`resolved_for`]), and only what came of it is
//! reported: which source of a chain answered, or why none did. No value reaches this module, so
//! none can be printed by it.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use crate::cli::doctor::{tag_fail, tag_ok, tag_warn};
use crate::cli::test::resolved_for;
use crate::config::{HeaderSecret, Resolved, SecretSource};
use crate::sandbox::{Brokered, CredentialProbe, unread_broker_secrets};
use crate::{config_cwd, diag, help, print_json, style};
use std::collections::BTreeMap;

/// What an error calls a reference typed on the command line, which no declaration names.
const TYPED: &str = "this reference";

/// One credential a launch resolves, and what the report says of it.
struct Declared<'a> {
    name: &'a str,
    /// What it is resolved for, in the words `sbx secret list --json` has for it.
    kind: &'static str,
    /// What declares it: the project, an operation, a broker, the image. `None` for a reference
    /// typed on the command line.
    scope: Option<String>,
    /// The destination a wire credential is pinned to.
    to: Option<String>,
    /// Whether a launch goes on without it.
    optional: bool,
    /// The name the resolution's errors use, the one a launch gives it.
    label: &'a str,
    sources: &'a [SecretSource],
    brokered: Brokered,
    /// Why a launch does not read it, and goes on.
    unread: Option<&'a str>,
}

/// What came of resolving one credential, as `--json` prints it.
#[derive(Debug, serde::Serialize)]
struct Checked {
    name: String,
    kind: &'static str,
    scope: Option<String>,
    to: Option<String>,
    optional: bool,
    ok: bool,
    /// The source that answered, described as `sbx secret list --sources` describes it.
    source: Option<String>,
    /// Why none did.
    error: Option<String>,
    /// Why a launch does not read it, and goes on. None of its sources was read then.
    unread: Option<String>,
}

/// The answer of `sbx secret check`, and the document `--json` prints.
#[derive(Debug, serde::Serialize)]
struct Report {
    /// Whether the command exits 0.
    ok: bool,
    credentials: Vec<Checked>,
}

/// `sbx secret check [<ref>] [--app <name>] [--json]`: resolve every credential the configuration
/// declares, or the one reference given, and say which resolve. Exits 1 when one a launch needs
/// does not.
pub(super) fn secret_check(args: &[OsString]) -> ExitCode {
    let mut app: Option<String> = None;
    let mut json = false;
    let mut reference: Option<&str> = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("-a") | Some("--app") => {
                match crate::cli::option_value(rest.next(), "secret check", "--app", "an app name")
                {
                    Ok(name) => app = Some(name.to_string()),
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                }
            }
            Some(typed) if reference.is_none() && !typed.starts_with('-') => {
                reference = Some(typed);
            }
            _ => {
                diag::error(&format!("sbx: secret check: unexpected argument {arg:?}"));
                err!(
                    "{}",
                    help::page_usage(&["secret", "check"]).unwrap_or_default()
                );
                return ExitCode::from(2);
            }
        }
    }

    let cwd = match config_cwd() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    let resolved = match resolved_for("secret check", &cwd, app.as_ref()) {
        Ok(resolved) => resolved,
        Err(code) => return code,
    };
    let typed: SecretSource;
    let mut unread = BTreeMap::new();
    let credentials = match reference {
        None => {
            unread = match unread_broker_secrets(&resolved, &cwd) {
                Ok(unread) => unread,
                Err(code) => return code,
            };
            declared(&resolved, &unread)
        }
        Some(reference) => {
            let mut warnings = Vec::new();
            typed = match resolved.source_of(reference, &mut warnings) {
                Ok(source) => source,
                Err(why) => {
                    diag::error(&format!("sbx: secret check: {}", diag::visible(&why)));
                    return ExitCode::from(2);
                }
            };
            for warning in &warnings {
                diag::warn_config(warning);
            }
            vec![Declared {
                name: reference,
                kind: "reference",
                scope: None,
                to: None,
                optional: false,
                label: TYPED,
                sources: std::slice::from_ref(&typed),
                brokered: Brokered::Yes,
                unread: None,
            }]
        }
    };

    let probe = match CredentialProbe::new(
        &resolved,
        &cwd,
        &unread,
        credentials
            .iter()
            .filter(|c| c.unread.is_none())
            .map(|c| (c.sources, c.brokered)),
    ) {
        Ok(probe) => probe,
        Err(code) => return code,
    };
    let credentials: Vec<Checked> = credentials
        .into_iter()
        .map(|credential| checked(credential, &probe))
        .collect();
    let report = Report {
        ok: credentials
            .iter()
            .all(|c| c.ok || c.optional || c.unread.is_some()),
        credentials,
    };

    if json {
        if let Err(code) = print_json("secret check", &report) {
            return code;
        }
    } else {
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        crate::cli::print_document(&render(&report, &pal));
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Every credential `resolved` declares for a launch, the ones `sbx secret list` inventories, in
/// its order. `unread` says by the broker's name which of a broker's are not read, and why.
fn declared<'a>(resolved: &'a Resolved, unread: &'a BTreeMap<String, String>) -> Vec<Declared<'a>> {
    fn wire(secret: &HeaderSecret, scope: String) -> Declared<'_> {
        Declared {
            name: &secret.name,
            kind: "wire",
            scope: Some(scope),
            to: Some(secret.to.to_string()),
            optional: secret.optional,
            label: &secret.header,
            sources: &secret.sources,
            brokered: Brokered::Yes,
            unread: None,
        }
    }
    let mut out: Vec<Declared<'_>> = resolved
        .secrets
        .iter()
        .map(|secret| wire(secret, "project".to_string()))
        .collect();
    for task in &resolved.tasks {
        let scope = format!("task {}", task.name);
        out.extend(task.secrets.iter().map(|secret| Declared {
            name: &secret.var,
            kind: "task-env",
            scope: Some(scope.clone()),
            to: None,
            optional: false,
            label: &secret.var,
            sources: &secret.sources,
            brokered: Brokered::Yes,
            unread: None,
        }));
        out.extend(task.injections.iter().map(|s| wire(s, scope.clone())));
    }
    out.extend(super::host_side(resolved).into_iter().map(|credential| {
        Declared {
            name: credential.name,
            kind: credential.kind,
            scope: Some(credential.scope),
            to: None,
            optional: false,
            label: credential.label,
            sources: credential.sources,
            brokered: Brokered::No,
            unread: (credential.kind == "broker")
                .then(|| unread.get(credential.name).map(String::as_str))
                .flatten(),
        }
    }));
    out
}

/// Resolve `credential` and keep what came of it. One a launch does not read is not read here.
fn checked(credential: Declared<'_>, probe: &CredentialProbe) -> Checked {
    let Declared {
        sources,
        label,
        brokered,
        unread,
        ..
    } = credential;
    let (source, error) = match unread {
        Some(_) => (None, None),
        None => match probe.answering(sources, label, brokered) {
            Ok(place) => (Some(sources[place].describe()), None),
            Err(why) => (None, Some(why.to_string())),
        },
    };
    Checked {
        name: credential.name.to_string(),
        kind: credential.kind,
        scope: credential.scope,
        to: credential.to,
        optional: credential.optional,
        ok: source.is_some(),
        source,
        error,
        unread: unread.map(str::to_string),
    }
}

/// The report as text: a line per credential, then how many resolved when there is more than one.
///
/// Each line is written through [`diag::visible`], as `sbx secret list` writes the same values: a
/// name, a path and a locator are the configuration's to spell, a line break included.
fn render(report: &Report, pal: &style::Palette) -> String {
    let credentials = &report.credentials;
    if credentials.is_empty() {
        return "no credentials are declared for this project\n".to_string();
    }
    let mut out = String::new();
    for credential in credentials {
        let place = place(credential);
        let (tag, said) = match (&credential.source, &credential.error, &credential.unread) {
            (_, _, Some(why)) => (
                tag_warn(pal),
                format!("{place}: a launch does not read it. {why}"),
            ),
            (Some(source), ..) => (tag_ok(pal), format!("{place}  from {source}")),
            (None, error, None) => {
                let why = error.as_deref().unwrap_or_default();
                match credential.optional {
                    false => (tag_fail(pal), format!("{place}: {why}")),
                    true => (
                        tag_warn(pal),
                        format!(
                            "{place}: {why}; it is `optional`, so a run goes on with this \
                             destination denied"
                        ),
                    ),
                }
            }
        };
        out.push_str(&format!(
            "  {tag} {}{}{}{}\n",
            pal.name,
            diag::visible(&credential.name),
            pal.reset,
            style::prose(&diag::visible(&said), pal)
        ));
    }
    if credentials.len() > 1 {
        let resolved = credentials.iter().filter(|c| c.ok).count();
        out.push_str(&format!(
            "\n{resolved} of {} credentials resolved\n",
            credentials.len()
        ));
    }
    out
}

/// Where a credential goes, in the words `sbx secret list` has for it. Empty for a reference typed
/// on the command line, whose name is all there is to say.
fn place(credential: &Checked) -> String {
    let scope = credential.scope.as_deref().unwrap_or_default();
    let of_task = scope.strip_prefix("task ");
    match (credential.kind, &credential.to, of_task) {
        ("wire", Some(to), None) => format!("  wire -> {to}"),
        ("wire", Some(to), Some(task)) => format!("  wire of task `{task}` -> {to}"),
        ("task-env", _, Some(task)) => format!("  env of task `{task}`"),
        (kind, ..) => super::host_side_use(kind).unwrap_or_default().to_string(),
    }
}

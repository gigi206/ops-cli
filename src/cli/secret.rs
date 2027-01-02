//! `sbx secret <subcommand>`: the credentials this project's configuration declares.
//!
//! [`mod@check`] resolves them and says which do. The rest of this file is `list`, the inventory. It
//! answers "which credentials does this configuration carry, and what are they for" from the
//! resolved config: the wire-injected ones (`[secret."host"]`, brokered into a request by the egress
//! proxy), the ones a declared operation reads from its environment (`[task.<name>.secret]`), and
//! the ones sbx itself uses on the host ([`HostSide`]).
//!
//! The inventory never reads a value, and it never resolves a source: one that had to decrypt a sops
//! file to list a name would be a way to make sbx decrypt on demand. What it prints is the
//! declaration — name, destination or task, and description — plus *where the value would come from*
//! by locator (a variable name, a file path), which is the declaration too.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use crate::cli::test::resolved_for;
use crate::{config, diag, help, style};

mod check;

/// `sbx secret <subcommand>`: `list` what is declared, or `check` that it resolves.
pub(crate) fn secret_cmd(args: &[OsString]) -> ExitCode {
    if let Some(code) = help::maybe_help("secret", args) {
        return code;
    }
    match args.first().and_then(|a| a.to_str()) {
        Some("list") | Some("ls") => secret_list(&args[1..]),
        Some("check") => check::secret_check(&args[1..]),
        // The bare verb prints the page, and a word that names no subcommand, UTF-8 or not, is
        // refused by name.
        _ => crate::cli::unknown_subcommand(&["secret"], args),
    }
}

/// A credential neither a request nor an operation is given: sbx reads it for something it does on
/// the host.
struct HostSide<'a> {
    name: &'a str,
    kind: &'static str,
    /// What declares it.
    scope: String,
    /// The name the resolution's errors use, the one a launch gives it.
    label: &'a str,
    sources: &'a [config::SecretSource],
}

/// Those `resolved` declares: what each `[broker.<name>]` places, then what the registry of the
/// `[distro]` image asks for.
fn host_side(resolved: &config::Resolved) -> Vec<HostSide<'_>> {
    let brokers = resolved.brokers.iter().map(|broker| HostSide {
        name: &broker.name,
        kind: "broker",
        scope: format!("broker {}", broker.name),
        label: &broker.name,
        sources: &broker.secret,
    });
    let registry = resolved.distro_auth.as_ref().map(|source| HostSide {
        name: "auth",
        kind: "registry",
        scope: "distro".to_string(),
        label: crate::sandbox::distro::CREDENTIAL,
        sources: std::slice::from_ref(source),
    });
    brokers
        .chain(registry)
        .filter(|credential| !credential.sources.is_empty())
        .collect()
}

/// What a line says a [`HostSide`] credential of this `kind` is for, and nothing for another kind.
fn host_side_use(kind: &str) -> Option<&'static str> {
    match kind {
        "broker" => Some("  the credential this broker places"),
        "registry" => Some("  the credential of the `[distro]` registry"),
        _ => None,
    }
}

/// `sbx secret list [--app <name>] [--sources] [--json]`: the declared credentials, by name.
///
/// `--json` always carries the resolver chain, where the human listing shows it only under
/// `--sources`: the flag exists to keep a terminal line short, and a consumer has no such
/// constraint. It is still the chain's *description* — a variable name, a file path, a plugin
/// locator — never a resolved value, which is the same line `SecretSource::describe` holds.
fn secret_list(args: &[OsString]) -> ExitCode {
    let mut app: Option<String> = None;
    let mut sources = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--json") => {
                json = true;
                i += 1;
            }
            Some("--sources") => {
                sources = true;
                i += 1;
            }
            Some("-a") | Some("--app") => {
                match crate::cli::option_value(
                    args.get(i + 1),
                    "secret list",
                    "--app",
                    "an app name",
                ) {
                    Ok(v) => {
                        app = Some(v.to_string());
                        i += 2;
                    }
                    Err(message) => {
                        diag::error(&message);
                        return ExitCode::from(2);
                    }
                }
            }
            _ => {
                diag::error(&format!(
                    "sbx: secret list: unexpected argument {:?}",
                    args[i]
                ));
                err!(
                    "{}",
                    help::page_usage(&["secret", "list"]).unwrap_or_default()
                );
                return ExitCode::from(2);
            }
        }
    }

    let cwd = match crate::config_cwd() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    // The configuration a launch from this shell has, the app's overlay and the `SBX_*` variables
    // included: either may add a credential or take them all away.
    let resolved = match resolved_for("secret list", &cwd, app.as_ref()) {
        Ok(resolved) => resolved,
        Err(code) => return code,
    };

    if json {
        let chain = |ss: &[config::SecretSource]| -> Vec<String> {
            ss.iter().map(config::SecretSource::describe).collect()
        };
        let wire = |sec: &config::HeaderSecret, scope: &str| {
            serde_json::json!({
                "name": sec.name,
                "kind": "wire",
                "scope": scope,
                "to": sec.to.to_string(),
                "headers": sec.headers(),
                "optional": sec.optional,
                "sources": chain(&sec.sources),
                "description": sec.description,
            })
        };
        let mut out: Vec<serde_json::Value> = resolved
            .secrets
            .iter()
            .map(|sec| wire(sec, "project"))
            .collect();
        for task in &resolved.tasks {
            for sec in &task.secrets {
                out.push(serde_json::json!({
                    "name": sec.var,
                    "kind": "task-env",
                    "scope": format!("task {}", task.name),
                    "task": task.name,
                    "encode": sec.encode.as_str(),
                    "optional": false,
                    "sources": chain(&sec.sources),
                    "description": sec.description,
                }));
            }
            for inj in &task.injections {
                out.push(wire(inj, &format!("task {}", task.name)));
            }
        }
        out.extend(host_side(&resolved).iter().map(|credential| {
            serde_json::json!({
                "name": credential.name,
                "kind": credential.kind,
                "scope": credential.scope,
                "optional": false,
                "sources": chain(credential.sources),
                "description": null,
            })
        }));
        if let Err(code) =
            crate::print_json("secret list", &serde_json::json!({ "credentials": out }))
        {
            return code;
        }
        return ExitCode::SUCCESS;
    }

    let palette = style::Palette::for_stream(std::io::stdout().is_terminal());
    let mut any = false;
    for secret in &resolved.secrets {
        any = true;
        outln!("{}", wire_line(secret, "wire", sources, &palette));
    }
    for task in &resolved.tasks {
        for secret in &task.secrets {
            any = true;
            let mut rest = format!("  env of task `{}` ({})", task.name, secret.encode.as_str());
            if sources {
                rest.push_str(&read_from(&secret.sources));
            }
            if let Some(desc) = &secret.description {
                rest.push_str(&format!("  — {desc}"));
            }
            outln!("{}", inventory_line(&secret.var, &rest, &palette));
        }
        for injection in &task.injections {
            any = true;
            let scope = format!("wire of task `{}`", task.name);
            outln!("{}", wire_line(injection, &scope, sources, &palette));
        }
    }
    for credential in host_side(&resolved) {
        any = true;
        let mut rest = host_side_use(credential.kind)
            .unwrap_or_default()
            .to_string();
        if sources {
            rest.push_str(&read_from(credential.sources));
        }
        outln!("{}", inventory_line(credential.name, &rest, &palette));
    }
    if !any {
        outln!("no credentials are declared for this project");
    }
    ExitCode::SUCCESS
}

/// What `--sources` adds to a line: the chain the value would be read from, by locator.
fn read_from(sources: &[config::SecretSource]) -> String {
    format!("  from {}", config::SecretSource::describe_chain(sources))
}

/// One inventory line for a credential injected on the wire: its name, where `scope` says it is
/// declared, the destination it is pinned to, every header it sets, and whether a launch goes on
/// without it, which is the one failure of a credential that stops nothing. Under `--sources` the
/// resolver chain follows, then the description.
///
/// Shared by the two places a [`config::HeaderSecret`] is listed. A task's injection is the same
/// declaration as a launch's, resolved from the same host-side sources, so listing one with its
/// chain and the other without would understate where the host's plaintext is read from — which is
/// the question `--sources` exists to answer.
fn wire_line(
    secret: &config::HeaderSecret,
    scope: &str,
    sources: bool,
    palette: &style::Palette,
) -> String {
    let mut rest = format!(
        "  {scope} -> {} ({})",
        secret.to,
        secret.headers().join(", ")
    );
    if secret.optional {
        rest.push_str(&format!("  {}", config::view::OPTIONAL));
    }
    if sources {
        rest.push_str(&read_from(&secret.sources));
    }
    if let Some(desc) = &secret.description {
        rest.push_str(&format!("  — {desc}"));
    }
    inventory_line(&secret.name, &rest, palette)
}

/// One inventory line: the credential's name in the identifier hue, then what `rest` says of it.
///
/// Both halves are written through [`diag::visible`], as `sbx config show` writes the same values.
/// They are the configuration's to spell: a header name and a plugin's locator pass a gate that
/// refuses control characters only, and a `file://` or `sops://` path passes none, so a line break
/// or an escape sequence would reach the terminal as written, and a character that reorders a line
/// through every one of those gates. Escaped, a value still reads as what the file holds.
fn inventory_line(name: &str, rest: &str, palette: &style::Palette) -> String {
    format!(
        "{}{}{}{}",
        palette.name,
        diag::visible(name),
        palette.reset,
        diag::visible(rest)
    )
}

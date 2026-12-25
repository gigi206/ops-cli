//! `sbx bundle` — the reusable tool-bundle surface.
//!
//! A bundle (`[bundle.<name>]` in the global config) is everything one tool needs to be *installed*
//! and to *reach its own services*: its packages, the environment it reads, its egress rules, and
//! the credential it authenticates with. An app names one in `use = ["<name>"]` and the fold
//! applies it before resolution, so an orchestrator that drives another agent's CLI states that
//! agent's requirements once instead of copying — and copies are what drift.
//!
//! This module is the read and move surface only: `list`/`show` read the global config,
//! `export`/`import` move bundles between configs. It never resolves or launches anything.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::cli::import_remedy;
use crate::{config, diag, help, style};

/// `sbx bundle` — dispatch. `export`/`import`/`rm` are reserved subcommand verbs, so a bundle named
/// `export` is listable and usable in a `use` list but not resolvable by bare name here (use the
/// listing); anything else is the list/show reader.
pub(crate) fn bundle_cmd(args: &[OsString]) -> ExitCode {
    match args.first().and_then(|a| a.to_str()) {
        Some("export") => bundle_export(&args[1..]),
        Some("import") => bundle_import(&args[1..]),
        Some("rm") => bundle_rm(&args[1..]),
        _ => bundle_list(args),
    }
}

/// `sbx bundle rm <name>...`: delete one or more bundle files from the global config.
///
/// The removal half of the cycle `import` opens: a bundle is one file named by that file, so
/// removing it is removing that file, and there is nothing else to reclaim. Unlike `sbx app rm`
/// there is no `--purge`/`--gc` pair, and the reason is structural
/// rather than an omission: an app owns runtime state (a home, the tools its backends installed),
/// while a bundle is a declaration that contributes packages and rules to the apps that name it.
/// Whatever those apps provisioned belongs to them and is reclaimed by `sbx app rm --purge` or
/// `sbx gc`, never by this.
///
/// An app still naming the bundle in `use` is reported rather than refused, because the removal is
/// the user's stated intent: that app's launch refuses from then on, naming the dangling `use`, so
/// nothing runs short of what it named. Saying it here is saying it while they can still change
/// their mind.
fn bundle_rm(args: &[OsString]) -> ExitCode {
    let mut names: Vec<&str> = Vec::new();
    for arg in args {
        match arg.to_str() {
            Some(s) if s.starts_with('-') => {
                diag::error(&format!(
                    "sbx: bundle rm: unknown option `{}`",
                    diag::visible(s)
                ));
                diag::error(&format!(
                    "sbx: usage: {}",
                    help::synopsis_of(&["bundle", "rm"])
                ));
                return ExitCode::from(2);
            }
            Some(s) => names.push(s),
            None => {
                diag::error("sbx: bundle rm: a bundle name must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    if names.is_empty() {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["bundle", "rm"])
        ));
        return ExitCode::from(2);
    }
    for name in &names {
        if !config::is_valid_bundle_name(name) {
            diag::error(&format!(
                "sbx: '{}' is not a valid bundle name",
                diag::visible(name)
            ));
            return ExitCode::from(2);
        }
    }
    crate::cli::dedupe_names(&mut names);

    let Some(dir) = config::bundles_dir() else {
        diag::error("sbx: cannot locate the config directory (set $HOME or $XDG_CONFIG_HOME)");
        return ExitCode::FAILURE;
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let mut had_error = false;
    let mut absent = false;
    for name in &names {
        // Asked BEFORE the file goes away: the answer is read out of the profiles, and a reader
        // would still get it afterwards, but naming the apps in the same breath as the removal is
        // the point of saying it at all.
        let (users, unread) = config::apps_using_bundle(name);
        let path = dir.join(format!("{name}.toml"));
        match std::fs::remove_file(&path) {
            Ok(()) => {
                crate::cli::drop_replaced_copy(&dir, name);
                outln!(
                    "{}",
                    crate::cli::confirm::render_removed(Some("bundle"), name, &pal)
                );
                if !users.is_empty() {
                    diag::warn(&format!(
                        "app profile(s) still name `{name}` in `use`: {} — none of them launches \
                         until the bundle is imported again or dropped from its `use`. A \
                         project's own `[app.<name>] use` is not searched here.",
                        users.join(", ")
                    ));
                }
                // A profile that could not be read is in neither list: say so, or an empty
                // answer reads as "no app uses it".
                if !unread.is_empty() {
                    for w in &unread {
                        diag::warn_config(w);
                    }
                    diag::warn(&format!(
                        "not every app profile could be read, so one that still names `{name}` \
                         in `use` may be missing from this answer"
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                diag::error(&format!(
                    "sbx: no bundle '{name}' (a bundle lives as a file under \
                     bundles/<name>.toml; `sbx bundle` lists the declared ones)"
                ));
                absent = true;
            }
            Err(e) => {
                diag::error(&format!(
                    "sbx: cannot remove {}: {e}",
                    diag::visible_path(&path)
                ));
                had_error = true;
            }
        }
    }
    // A name with nothing to remove is a usage error (2); a removal that failed is a run that failed
    // (1), and it is the one that says so when a batch holds both.
    if had_error {
        ExitCode::FAILURE
    } else if absent {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// `sbx bundle [<name>…] [--json]`: list the tool bundles declared in the global config, or show
/// named ones in full. Bundles are global-only (the fold honors them only from the global config),
/// so there is no scope flag. Read-only, network-free.
fn bundle_list(args: &[OsString]) -> ExitCode {
    let mut json = false;
    let mut names: Vec<String> = Vec::new();
    for arg in args {
        match arg.to_str() {
            Some("--json") => json = true,
            Some(s) if s.starts_with('-') => {
                diag::error(&format!("sbx: bundle: unknown flag `{}`", diag::visible(s)));
                diag::error(&format!("sbx: usage: {}", help::synopsis_of(&["bundle"])));
                return ExitCode::from(2);
            }
            Some(s) => names.push(s.to_string()),
            None => {
                diag::error("sbx: bundle: a bundle name must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    let (bundles, warnings) = config::bundles();
    for w in &warnings {
        diag::warn_config(w);
    }

    // A named bundle that does not exist is an explicit error, never a blank success — the same
    // shape `sbx net groups` uses, and the same reason: silence would read as "it is empty".
    if let Some(code) = report_missing(&names, &bundles) {
        return code;
    }

    let selected: Vec<(&String, &config::RawBundle)> = if names.is_empty() {
        bundles.iter().collect()
    } else {
        names
            .iter()
            .filter_map(|n| bundles.get_key_value(n))
            .collect()
    };

    if json {
        let obj: Vec<_> = selected
            .iter()
            .map(|(name, b)| bundle_json(name, b))
            .collect();
        crate::cli::print_document(&format!("{}\n", serde_json::json!({ "bundles": obj })));
        return ExitCode::SUCCESS;
    }

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    crate::cli::print_document(&render_bundles(&selected, names.is_empty(), &pal));
    ExitCode::SUCCESS
}

/// One bundle as `--json`: every section it declares, in the shape an audit can act on.
///
/// A function of its own rather than a literal inside the command, so the guard in the tests can
/// ask this rendering the same question it asks the listing. The two answer for the same schema and
/// fell out of step once already — a section that reaches only one of them is invisible to half the
/// readers, and this one is read by the half that is a script.
fn bundle_json(name: &str, b: &config::RawBundle) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "packages": b.packages,
        "env": b.env.keys().collect::<Vec<_>>(),
        "allow": b.allow,
        "deny": b.deny,
        "mute": b.mute,
        // The groups whole, not counted: which hosts one covers IS the widening, and an
        // audit that reads this instead of the listing has no second place to find it.
        "shared_credential": b.shared_credential,
        // Each destination with the programs it is held for: which programs IS the reservation.
        "reserve": b.reserve.iter()
            .map(|(entry, r)| (entry, r.by.clone().unwrap_or_default()))
            .collect::<std::collections::BTreeMap<_, _>>(),
        "secrets": b.secret.as_ref().map(|s| s.hosts.len()).unwrap_or(0),
        // Whole: which source a credential is read from first IS what the table decides.
        "secret_defaults": secret_defaults_table(b),
        // Everything below is what a consuming app also folds in. Left out, a `--json`
        // audit of an imported fragment reported a bundle as harmless while it carried
        // a declared operation, a service or a URI handler.
        "provision": b.provision.is_some(),
        "tasks": b.task.as_ref()
            .map(|t| t.tasks.keys().collect::<Vec<_>>())
            .unwrap_or_default(),
        "services": b.service.keys().collect::<Vec<_>>(),
        "open": b.open.keys().collect::<Vec<_>>(),
        "flakes": b.flakes.keys().collect::<Vec<_>>(),
        // Keyed on the `resolve` command rather than on the table holding it: the same
        // table may carry `libs` alone, which rolls nothing, so listing every table
        // here would report an upgrade path a `--json` audit cannot act on. The
        // library attributes such a table does grant are reported beside it.
        "resolvers": {
            "tarball": resolver_names(&b.tarball),
            "deb": resolver_names(&b.deb),
            "appimage": resolver_names(&b.appimage),
            "binary": resolver_names(&b.binary),
        },
        "libs": {
            "tarball": lib_names(&b.tarball),
            "deb": lib_names(&b.deb),
            "appimage": lib_names(&b.appimage),
            "binary": lib_names(&b.binary),
        },
        // Beside `libs` for the same reason: it is the other half of what such a table
        // grants, and it decides which file in the artefact the launch actually runs.
        "main": {
            "tarball": main_names(&b.tarball),
            "deb": main_names(&b.deb),
            "appimage": main_names(&b.appimage),
            "binary": main_names(&b.binary),
        },
        "accepts_fresh_releases": b.accepts_fresh_releases,
        "undescribed": undescribed_sections(b),
    })
}

/// Report every unknown name at once, pointing at what *is* defined. `None` when all names resolve.
fn report_missing(
    names: &[String],
    bundles: &std::collections::BTreeMap<String, config::RawBundle>,
) -> Option<ExitCode> {
    if names.is_empty() {
        return None;
    }
    let missing: Vec<&str> = names
        .iter()
        .filter(|n| !bundles.contains_key(*n))
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        return None;
    }
    diag::error(&format!(
        "sbx: bundle: no such bundle: {}",
        missing
            .iter()
            .map(|n| diag::visible(n))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if bundles.is_empty() {
        diag::error(
            "sbx: no bundles are declared — write one as bundles/<name>.toml beside the global \
             config, or bring one in with `sbx bundle import <file>`",
        );
    } else {
        let avail: Vec<&str> = bundles.keys().map(String::as_str).collect();
        diag::error(&format!("sbx: declared bundles: {}", avail.join(", ")));
    }
    Some(ExitCode::from(2))
}

/// Append one line of a bundle's listing: `line` written as text by [`diag::visible`], then its
/// own break. What a bundle declares is the bytes of a file `sbx bundle import` copied verbatim,
/// held to no charset, and this listing is where the import warning sends a reader to inspect it;
/// a line break inside a value is written as `\x0a`, on the line it belongs to.
fn push_line(out: &mut String, line: &str) {
    out.push_str(&diag::visible(line));
    out.push('\n');
}

/// Render the listing: one summary line per bundle when listing them all, the full contents when
/// named. Pure over its inputs so the shape is unit-testable without a config on disk.
fn render_bundles(
    selected: &[(&String, &config::RawBundle)],
    summary: bool,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let mut out = String::new();
    if selected.is_empty() {
        let _ = writeln!(
            out,
            "  {dim}none declared — write one as bundles/<name>.toml beside the global config, \
             or bring one in with `sbx bundle import`{r}"
        );
        return out;
    }
    for (name, b) in selected {
        if summary {
            // Count what the bundle contributes, so the listing answers "how much does using this
            // pull in?" without printing the whole thing. The grant phrases come from the same
            // `grants_of` the import warning is built from, so a bundle cannot read as `empty`
            // here and grant something there.
            let mut parts = Vec::new();
            if !b.packages.is_empty() {
                parts.push(format!("{} package(s)", b.packages.len()));
            }
            if !b.env.is_empty() {
                parts.push(format!("{} env", b.env.len()));
            }
            parts.extend(grants_of(b));
            if parts.is_empty() {
                parts.push("empty".to_string());
            }
            // Written out: an unknown section is named by its key, the bytes of a file under
            // `bundles/`.
            let _ = writeln!(
                out,
                "{n}{name}{r}  {dim}{}{r}",
                diag::visible(&parts.join(", "))
            );
            continue;
        }
        let _ = writeln!(out, "{n}{name}{r}");
        for (k, v) in &b.packages {
            push_line(&mut out, &format!("  package  {k} = {v}"));
        }
        // Values are not printed: an env entry may carry a token placeholder, and the listing is
        // about what using the bundle *brings in*, not about its contents.
        for k in b.env.keys() {
            push_line(&mut out, &format!("  env      {k}"));
        }
        for e in &b.allow {
            push_line(&mut out, &format!("  allow    {e}"));
        }
        for e in &b.deny {
            push_line(&mut out, &format!("  deny     {e}"));
        }
        for e in &b.mute {
            push_line(&mut out, &format!("  mute     {e}"));
        }
        // Named with the egress rules it rides beside, though it is not one: a group grants no
        // reach, it widens where a credential the cage signed in for may travel. The hosts are
        // printed in full — which names a group covers IS the grant.
        for group in &b.shared_credential {
            push_line(
                &mut out,
                &format!(
                    "  shared   {} (one service for a credential the app signs in for)",
                    group.join(", ")
                ),
            );
        }
        for (entry, reserved) in &b.reserve {
            push_line(
                &mut out,
                &format!(
                    "  reserve  {entry} (only for {})",
                    reserved.by.as_deref().unwrap_or_default().join(", ")
                ),
            );
        }
        if let Some(secret) = &b.secret {
            for host in secret.hosts.keys() {
                push_line(&mut out, &format!("  secret   {host} (injected host-side)"));
            }
        }
        for default in secret_defaults(b) {
            let reach = if default.reaches_the_app {
                "where a `key` is read, the app's own credentials included"
            } else {
                "for the credentials here that set none"
            };
            push_line(
                &mut out,
                &format!("  default  {} ({reach})", default.setting),
            );
        }
        // Printed in full, unlike an env value: this one is a command that will run in the cage,
        // and a reader deciding whether to name this bundle is deciding about exactly these words.
        if let Some(provision) = &b.provision {
            push_line(
                &mut out,
                &format!(
                    "  install  {} (runs once, before the app's own command)",
                    provision.clone().into_argv().join(" ")
                ),
            );
        }
        // The rest of what a consuming app folds in. It was absent here as well as from the
        // summary, so the remedy the import warning names — "inspect with `sbx bundle <name>`" —
        // could not show the largest grant a fragment can carry.
        for name in &b.accepts_fresh_releases {
            push_line(
                &mut out,
                &format!("  fresh    {name} (accepted with no cooling-off period)"),
            );
        }
        for name in b.flakes.keys() {
            push_line(
                &mut out,
                &format!("  flake    {name} (inline flake source)"),
            );
        }
        for (table, entries) in [
            ("tarball", &b.tarball),
            ("deb", &b.deb),
            ("appimage", &b.appimage),
            ("binary", &b.binary),
        ] {
            for (name, entry) in entries {
                // The two halves of such a table are reported separately, because only one of them
                // is an upgrade path: a table carrying `libs` alone rolls nothing, and calling it a
                // resolver would promise a release lookup that does not exist.
                if !entry.resolve.is_empty() {
                    push_line(
                        &mut out,
                        &format!(
                            "  resolve  {name} ({table}: where an upgrade looks for a new release)"
                        ),
                    );
                }
                if !entry.libs.is_empty() {
                    push_line(
                        &mut out,
                        &format!(
                            "  libs     {name} ({table}: {} extra nixpkgs attribute(s) the build \
                         patches against)",
                            entry.libs.len()
                        ),
                    );
                }
                // Named on its own line, because it decides which file in the artefact the launch
                // runs: a reader deciding whether to fold this bundle in is owed that, not just the
                // fact that a table exists.
                if !entry.main.is_empty() {
                    push_line(
                        &mut out,
                        &format!(
                            "  main     {name} ({table}: `{}` is the program inside the artefact)",
                            entry.main
                        ),
                    );
                }
            }
        }
        for scheme in b.open.keys() {
            push_line(
                &mut out,
                &format!("  open     {scheme}: (URI handler, run in the cage)"),
            );
        }
        for name in b.service.keys() {
            push_line(
                &mut out,
                &format!("  service  {name} (started with the cage, beside the app)"),
            );
        }
        if let Some(task) = &b.task {
            for name in task.tasks.keys() {
                push_line(
                    &mut out,
                    &format!("  task     {name} (a declared operation the caged agent can invoke)"),
                );
            }
        }
        for key in undescribed_sections(b) {
            push_line(
                &mut out,
                &format!("  section  [{key}] — read it in the fragment before importing"),
            );
        }
    }
    out
}

/// The bundle sections the listing and the grant note account for by name, keyed as they are in the
/// TOML.
///
/// Compared against what a bundle actually serializes to, so the two readers below cannot fall
/// behind the schema: the way they fell behind was a field added to `RawBundle` and not added here,
/// after which the import announced less than it wrote and the listing showed less than it held.
/// This is the construction `describe_app_posture` already applies to an app profile, for the same
/// reason — consent is never given to something unstated.
const DESCRIBED_BUNDLE_SECTIONS: &[&str] = &[
    "packages",
    "accepts_fresh_releases",
    "env",
    "allow",
    "deny",
    "mute",
    "shared_credential",
    "reserve",
    "secret",
    "provision",
    "task",
    "flakes",
    "open",
    "service",
    "tarball",
    "deb",
    "appimage",
    "binary",
];

/// The packages in one `[<backend>.<name>]` map whose table carries a `resolve` command — the ones
/// `sbx upgrade` re-queries for a new release.
///
/// Split from [`lib_names`] because the two halves of such a table are independent: a table may
/// carry either, or both. Reporting the map's keys instead would name an upgrade path for a table
/// that declares only library attributes, and so has none.
fn resolver_names(tables: &BTreeMap<String, config::RawResolve>) -> Vec<&String> {
    tables
        .iter()
        .filter(|(_, table)| !table.resolve.is_empty())
        .map(|(name, _)| name)
        .collect()
}

/// The packages in one `[<backend>.<name>]` map whose table carries extra nixpkgs library
/// attributes — what widens the set the package's ELFs are autoPatchelf'd against.
fn lib_names(tables: &BTreeMap<String, config::RawResolve>) -> Vec<&String> {
    tables
        .iter()
        .filter(|(_, table)| !table.libs.is_empty())
        .map(|(name, _)| name)
        .collect()
}

/// The packages in one `[<backend>.<name>]` map whose table names the program inside the artefact —
/// the third independent half of such a table, beside its resolver and its library attributes.
fn main_names(tables: &BTreeMap<String, config::RawResolve>) -> Vec<&String> {
    tables
        .iter()
        .filter(|(_, table)| !table.main.is_empty())
        .map(|(name, _)| name)
        .collect()
}

/// One setting of a bundle's `[secret.defaults]`.
struct SecretDefault {
    /// The key and its value, as the file writes them.
    setting: String,
    /// Whether it holds past the bundle's own credentials. A `header` or a `type` does not; the
    /// `order` and the resolver bindings are the app's too, wherever it sets none.
    reaches_the_app: bool,
}

/// The bundle's `[secret.defaults]`, with the keys sbx knows: any other is ignored where the table is
/// read, so it is shown nowhere as set.
fn secret_defaults_table(b: &config::RawBundle) -> toml::Table {
    let Some(mut known) = b.secret.as_ref().and_then(|s| s.defaults.clone()) else {
        return toml::Table::new();
    };
    known.rest.clear();
    if let Some(sops) = &mut known.sops {
        sops.rest.clear();
    }
    if let Some(env) = &mut known.env {
        env.rest.clear();
    }
    if let Some(file) = &mut known.file {
        file.rest.clear();
    }
    for binding in known.resolver.values_mut() {
        binding.rest.clear();
    }
    toml::Table::try_from(known).unwrap_or_default()
}

/// What the bundle's `[secret.defaults]` sets, one entry per key.
fn secret_defaults(b: &config::RawBundle) -> Vec<SecretDefault> {
    secret_defaults_table(b)
        .iter()
        .map(|(key, value)| SecretDefault {
            setting: format!("{key} = {value}"),
            reaches_the_app: !matches!(key.as_str(), "header" | "type"),
        })
        .collect()
}

/// Every top-level key a bundle declares that neither [`render_bundles`] nor [`grants_of`] renders
/// a line of its own for — including a key sbx does not know, which `RawBundle` keeps rather than
/// discards.
fn undescribed_sections(b: &config::RawBundle) -> Vec<String> {
    let Ok(toml::Value::Table(table)) = toml::Value::try_from(b) else {
        return Vec::new();
    };
    table
        .keys()
        .filter(|k| !DESCRIBED_BUNDLE_SECTIONS.contains(&k.as_str()))
        .cloned()
        .collect()
}

/// What naming this bundle from an app would grant, phrase by phrase — empty when it carries only
/// the tools it installs and the environment they read, which grant nothing beyond themselves.
///
/// Each kind is named apart from the counts it is not comparable with. An install step, a declared
/// operation and a service are commands that will run; a URI handler is a scheme the cage will act
/// on; a resolver is where an upgrade will look. None of those is a host or a key, and the
/// difference is the whole point of the announcement — a `[task]` in particular is a fixed
/// host-side command an app's caged agent may invoke over the task control socket, with a
/// credential the caller never holds.
///
/// A section with no phrase of its own is named by its key, so the disclosure cannot fall behind
/// the schema: while this counted egress, credentials and the install step alone, a bundle carrying
/// nothing but a `[task]` returned no warning at all and was imported in silence.
pub(crate) fn grants_of(b: &config::RawBundle) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let rules = b.allow.len() + b.deny.len() + b.mute.len();
    if rules > 0 {
        parts.push(format!("{rules} egress rule(s)"));
    }
    if let Some(creds) = b.secret.as_ref().map(|s| s.hosts.len()).filter(|c| *c > 0) {
        parts.push(format!("{creds} credential(s)"));
    }
    // Not a credential, and not only about the bundle's: an app that sets no order or binding of its
    // own has its `key` credentials read from where these say.
    if secret_defaults(b).iter().any(|d| d.reaches_the_app) {
        parts.push("where a credential's `key` is read".to_string());
    }
    // Named apart from the egress rules it is not: a group grants no reach, it widens where a
    // credential the cage obtained for itself may travel. The fallback below would have named the
    // section, which says a key was written rather than what naming this bundle would allow.
    if !b.shared_credential.is_empty() {
        parts.push(format!(
            "{} shared-credential group(s)",
            b.shared_credential.len()
        ));
    }
    // Named apart too: a reservation opens its destination, but to the programs it names only.
    if !b.reserve.is_empty() {
        parts.push(format!(
            "{} destination(s) reserved for named programs",
            b.reserve.len()
        ));
    }
    if b.provision.is_some() {
        parts.push("an install step".to_string());
    }
    if let Some(tasks) = b.task.as_ref().map(|t| t.tasks.len()).filter(|n| *n > 0) {
        parts.push(format!("{tasks} declared operation(s)"));
    }
    if !b.service.is_empty() {
        parts.push(format!("{} service(s)", b.service.len()));
    }
    if !b.open.is_empty() {
        parts.push(format!("{} URI handler(s)", b.open.len()));
    }
    if !b.flakes.is_empty() {
        parts.push(format!("{} inline flake(s)", b.flakes.len()));
    }
    // A `[<backend>.<name>]` table declares two separable things, and only one of them is an
    // upgrade path: the `resolve` command is what `sbx upgrade` re-runs, while a `libs` list widens
    // the nixpkgs attributes the package's ELFs are patched against. A table carrying `libs` alone
    // rolls nothing, so counting the tables would name a resolver that does not exist — and would
    // leave unnamed the one thing such a table does grant, which is a wider build input set.
    let prebuilt = [&b.tarball, &b.deb, &b.appimage, &b.binary];
    let resolvers = prebuilt
        .iter()
        .flat_map(|tables| tables.values())
        .filter(|table| !table.resolve.is_empty())
        .count();
    if resolvers > 0 {
        parts.push(format!("{resolvers} upgrade resolver(s)"));
    }
    let libs: usize = prebuilt
        .iter()
        .flat_map(|tables| tables.values())
        .map(|table| table.libs.len())
        .sum();
    if libs > 0 {
        parts.push(format!("{libs} extra library attribute(s)"));
    }
    let mains = prebuilt
        .iter()
        .flat_map(|tables| tables.values())
        .filter(|table| !table.main.is_empty())
        .count();
    if mains > 0 {
        parts.push(format!("{mains} declared program name(s)"));
    }
    if !b.accepts_fresh_releases.is_empty() {
        parts.push(format!(
            "{} freshness exemption(s)",
            b.accepts_fresh_releases.len()
        ));
    }
    parts.extend(
        undescribed_sections(b)
            .into_iter()
            .map(|key| format!("a `{key}` section")),
    );
    parts
}

/// `sbx bundle export [<name>…] [-o|--out <file>] [--out-dir <dir>]`: write declared bundles out in
/// the portable form `sbx bundle import` reads.
///
/// One bundle goes to stdout (composable and clobber-safe — `sbx bundle export demo > demo.toml`)
/// or to `--out <file>`. Several go to `--out-dir <dir>`, one `<name>.toml` per bundle: a bundle
/// file *is* one bundle, so there is no concatenated form to write them all into. With no name at
/// all, every declared bundle is exported, which is the shape that copies a machine's set
/// elsewhere.
fn bundle_export(args: &[OsString]) -> ExitCode {
    let mut out_file: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut names: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--out") | Some("-o") => {
                match crate::cli::option_os(it.next(), "--out", "a file path") {
                    Ok(p) => out_file = Some(PathBuf::from(p)),
                    Err(why) => {
                        diag::error(&format!("sbx: bundle export: {why}"));
                        return ExitCode::from(2);
                    }
                }
            }
            Some("--out-dir") => {
                match crate::cli::option_os(it.next(), "--out-dir", "a directory path") {
                    Ok(p) => out_dir = Some(PathBuf::from(p)),
                    Err(why) => {
                        diag::error(&format!("sbx: bundle export: {why}"));
                        return ExitCode::from(2);
                    }
                }
            }
            Some(s) if s.starts_with('-') => {
                diag::error(&format!(
                    "sbx: bundle export: unknown flag `{}`",
                    diag::visible(s)
                ));
                diag::error(&format!(
                    "sbx: usage: {}",
                    help::synopsis_of(&["bundle", "export"])
                ));
                return ExitCode::from(2);
            }
            Some(s) => names.push(s.to_string()),
            None => {
                diag::error("sbx: bundle export: a bundle name must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    if out_file.is_some() && out_dir.is_some() {
        diag::error("sbx: bundle export: `--out` and `--out-dir` name two destinations; pick one");
        return ExitCode::from(2);
    }

    let (bundles, warnings) = config::bundles();
    for w in &warnings {
        diag::warn_config(w);
    }
    if let Some(code) = report_missing(&names, &bundles) {
        return code;
    }
    let selected: std::collections::BTreeMap<String, config::RawBundle> = if names.is_empty() {
        bundles
    } else {
        names
            .iter()
            .filter_map(|n| bundles.get_key_value(n))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    if selected.is_empty() {
        diag::error(
            "sbx: bundle export: no bundles to export (none are declared under bundles/<name>.toml)",
        );
        return ExitCode::from(1);
    }
    // A single stream carries one bundle, so more than one needs a directory to land in. Said
    // before anything is written, naming the flag that resolves it.
    if selected.len() > 1 && out_dir.is_none() {
        diag::error(&format!(
            "sbx: bundle export: {} bundles selected and a file holds one — pass `--out-dir <dir>`, \
             or name a single bundle",
            selected.len()
        ));
        return ExitCode::from(2);
    }

    let mut rendered: Vec<(String, String)> = Vec::new();
    for (name, bundle) in &selected {
        match config::serialize_bundle(bundle) {
            Ok(text) => rendered.push((name.clone(), text)),
            Err(e) => {
                diag::error(&format!("sbx: bundle export: {name}: {e}"));
                return ExitCode::FAILURE;
            }
        }
    }
    match (out_dir, out_file) {
        (Some(dir), _) => {
            for (name, text) in &rendered {
                let path = dir.join(format!("{name}.toml"));
                // The error names the path it failed on, written out, so it is printed alone.
                if let Err(e) = config::manage::write_text(&path, text, None) {
                    diag::error(&format!("sbx: bundle export: {e}"));
                    return ExitCode::FAILURE;
                }
            }
            outln!(
                "exported {} bundle(s) to {}",
                rendered.len(),
                diag::visible_path(&dir)
            );
        }
        (None, Some(path)) => {
            // No mode of sbx's own: `sbx bundle export demo > demo.toml` and `--out <file>` are
            // the same command spelled two ways, and a bundle file is an artifact to hand on.
            if let Err(e) = config::manage::write_text(&path, &rendered[0].1, None) {
                diag::error(&format!("sbx: bundle export: {e}"));
                return ExitCode::FAILURE;
            }
            outln!(
                "exported bundle `{}` to {}",
                rendered[0].0,
                diag::visible_path(&path)
            );
        }
        (None, None) => crate::cli::print_document(&rendered[0].1),
    }
    ExitCode::SUCCESS
}

/// `sbx bundle import <file> [--as <name>] [-f|--force]`: file a portable bundle under
/// `bundles/<name>.toml`, where the loader reads it. Bundles are global-only, so the target is
/// always that directory; the deliberate command is the consent (an agent in the cage cannot run
/// it), and the directory is trusted by location, so there is no prompt. An existing bundle of the
/// same name is refused unless `--force`. An imported bundle is **inert** until an app names it in
/// `use`.
///
/// The bytes are copied verbatim, like an app profile: the author's comments and layout survive the
/// round-trip through a catalogue, and the name comes from the file rather than from the contents.
fn bundle_import(args: &[OsString]) -> ExitCode {
    const PATH: &[&str] = &["bundle", "import"];
    let parsed = match crate::cli::import_args(args, PATH, false) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let name = match crate::cli::imported_name(&parsed, PATH) {
        Ok(n) => n,
        Err(code) => return code,
    };
    // A name keys an on-disk file and a `use` reference; an invalid one would be dropped at load,
    // leaving an app that names it silently short of its tool. Fail closed, naming the offender.
    if !config::is_valid_bundle_name(&name) {
        // The name failed the charset, so it may hold anything, a line feed included: it is
        // written the way `diag::visible` writes it, on the refusal's line.
        diag::error(&format!(
            "sbx: bundle import: invalid bundle name `{}` ({}); nothing imported",
            diag::visible(&name),
            config::FILE_NAME_RULE
        ));
        crate::cli::hint_at_as_name(&parsed);
        return ExitCode::from(2);
    }
    // Read through the same safety gate every config file passes, then validate it is a bundle
    // before writing — the wrong file (an app profile) is refused rather than filed as a toolless
    // bundle.
    let bytes = match config::safety::read_safe_bytes(&parsed.file) {
        Ok(b) => b,
        Err(e) => {
            diag::error(&format!("sbx: bundle import: cannot read {e}"));
            return ExitCode::FAILURE;
        }
    };
    let bundle = match config::validate_bundle(&bytes) {
        Ok(b) => b,
        Err(e) => {
            diag::error(&format!(
                "sbx: bundle import: {} is not a valid bundle: {e}",
                diag::visible_path(&parsed.file)
            ));
            return ExitCode::from(2);
        }
    };
    let Some(dir) = config::bundles_dir() else {
        diag::error("sbx: cannot locate the config directory (set $HOME or $XDG_CONFIG_HOME)");
        return ExitCode::FAILURE;
    };
    let launches = crate::cli::LaunchesBefore::read(None);
    let installed =
        match crate::cli::install_named_file(&dir, &name, &bytes, parsed.force, "bundle") {
            Ok(i) => i,
            Err(code) => return code,
        };
    outln!(
        "imported bundle `{name}` into {}",
        diag::visible_path(&installed.dest)
    );
    // An overwrite is the one import that can LOSE something — a rule or a package added by hand on
    // this machine. Both sides are named: a fragment that only ADDS widens what an app that uses it
    // reaches, which is exactly as worth saying as a drop.
    if let Some(replaced) = &installed.replaced {
        let before = String::from_utf8_lossy(&replaced.previous).to_string();
        let after = String::from_utf8_lossy(&bytes).to_string();
        diag::warn(&crate::cli::render_replaced_fragment(
            "bundle",
            &name,
            &crate::cli::settings_dropped_by(&before, &after),
            &crate::cli::settings_dropped_by(&after, &before),
            &replaced.kept,
        ));
    }
    let said = installed.warn_of_faults(&bytes, &mut Vec::new());
    let imported = std::collections::BTreeMap::from([(name, bundle)]);
    if let Some(note) = granting_note(&imported) {
        diag::warn(&note);
    }
    // A bundle's egress list may reference a group, and a group is global-only: undefined, its
    // entries are dropped at the fold and the consuming app reaches LESS than the bundle names.
    // This is where the majority of them surface — an app profile resolves nothing from disk, so
    // `sbx app import` cannot see into the bundle its `use` names, and without this the reference
    // is silent until a launch that quietly falls short.
    let (declared_groups, group_warnings) = config::net_groups();
    if let Some(note) = undefined_groups_note(&imported, &parsed.file, &declared_groups) {
        // What the load warned of comes first: a group file it refused is absent from the map, and
        // the note alone would call a file the user can see undefined.
        for w in &group_warnings {
            diag::warn_config(w);
        }
        diag::warn(&note);
    }
    launches.warn_of_introduced(&said);
    ExitCode::SUCCESS
}

/// What naming these bundles from an app would grant, or `None` when they carry nothing to warn
/// about. Import is the one moment someone consciously brings in another author's data, so the
/// grant is named here rather than surfacing as a credential or an egress rule at the next launch.
///
/// Shared with `sbx app import --with-deps`, which writes bundles the user never named on the
/// command line: the announcement has to follow the bytes, not the verb that happened to write
/// them, or the one import where the grant is least expected would be the one that stays silent.
pub(crate) fn granting_note(
    bundles: &std::collections::BTreeMap<String, config::RawBundle>,
) -> Option<String> {
    let granting: Vec<String> = bundles
        .iter()
        .filter_map(|(name, b)| {
            let grants = grants_of(b);
            (!grants.is_empty()).then(|| format!("{name} ({})", grants.join(", ")))
        })
        .collect();
    (!granting.is_empty()).then(|| {
        format!(
            "an app that names these gains everything they declare: {} — inspect with \
             `sbx bundle <name>`",
            granting.join(", ")
        )
    })
}

/// The groups a set of bundles reference, sorted and each named once.
pub(crate) fn bundle_groups(
    bundles: &std::collections::BTreeMap<String, config::RawBundle>,
) -> Vec<String> {
    config::group_refs(bundles.values().flat_map(|b| {
        b.allow
            .iter()
            .chain(b.deny.iter())
            .chain(b.mute.iter())
            .chain(b.reserve.keys())
    }))
}

/// The groups a set of bundles reference that `declared` does not define, each paired with the
/// sibling file that declares it. `src` is the file being imported, so a remedy built from this can
/// name where each group most likely came from.
///
/// Read from the *incoming* bundles rather than from the folded config: the fold drops an
/// unresolved reference and only records it against the consuming app, so a bundle imported before
/// any app names it would carry the gap with nothing to attribute it to. `declared` is passed in
/// rather than read here, so a caller that already holds the group table decides against one set of
/// bytes throughout instead of re-reading a file that may have changed under it.
pub(crate) fn undefined_groups(
    bundles: &std::collections::BTreeMap<String, config::RawBundle>,
    src: &Path,
    declared: &std::collections::BTreeMap<String, Vec<String>>,
) -> Vec<crate::cli::MissingRef> {
    let referenced = bundle_groups(bundles);
    if referenced.is_empty() {
        return Vec::new();
    }
    crate::cli::missing_refs(
        &referenced,
        declared,
        src,
        "net-groups",
        config::read_net_groups_fragment,
    )
}

/// The warning for [`undefined_groups`] against the groups `declared`, or `None` when every
/// reference resolves.
fn undefined_groups_note(
    bundles: &std::collections::BTreeMap<String, config::RawBundle>,
    src: &Path,
    declared: &std::collections::BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let missing = undefined_groups(bundles, src, declared);
    if missing.is_empty() {
        return None;
    }
    let remedy = import_remedy("net groups import", &missing);
    Some(format!(
        "{} no `[network.groups]` here defines: {} — import {} too ({remedy}), or an app using \
         this bundle {}",
        if missing.len() == 1 {
            "this bundle references an egress group"
        } else {
            "this bundle references egress groups"
        },
        crate::cli::missing_names(&missing, "@"),
        if missing.len() == 1 { "it" } else { "them" },
        crate::cli::WITHOUT_ITS_GROUP,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_of(packages: &[(&str, &str)], allow: &[&str]) -> config::RawBundle {
        config::RawBundle {
            packages: packages
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            ..config::RawBundle::default()
        }
    }

    /// The overwrite warning: a few dropped lines named in full, the rest counted, and always the
    /// path the previous fragment went to — a bundle lives in a shared file, so that path is the
    /// only way back.
    #[test]
    fn the_bundle_overwrite_warning_names_a_few_losses_and_counts_the_rest() {
        let kept = Path::new("/config/sbx/demo.bundle.replaced");
        let one = crate::cli::render_replaced_fragment(
            "bundle",
            "demo",
            &["allow = [\"x\"]".to_string()],
            &[],
            kept,
        );
        assert!(one.contains("`demo`") && one.contains("1 line"), "{one}");
        assert!(one.contains("demo.bundle.replaced"), "{one}");
        let many: Vec<String> = (0..5).map(|i| format!("k{i} = {i}")).collect();
        let lots = crate::cli::render_replaced_fragment("bundle", "demo", &many, &[], kept);
        assert!(
            lots.contains("5 lines") && lots.contains("(and 2 more)"),
            "{lots}"
        );
        assert!(
            lots.contains("`k0 = 0`") && !lots.contains("`k4 = 4`"),
            "{lots}"
        );
        // A bundle that differs only in layout still names where the previous fragment went.
        let none = crate::cli::render_replaced_fragment("bundle", "demo", &[], &[], kept);
        assert!(
            none.contains("only in layout") && none.contains(".replaced"),
            "{none}"
        );
        // A fragment that loses nothing but declares MORE is not a layout difference, and the
        // added line is the one worth naming: it is the side that widens what a bundle grants.
        let gained = crate::cli::render_replaced_fragment(
            "bundle",
            "demo",
            &[],
            &["shared_credential = [[\"a.example\", \"b.example\"]]".to_string()],
            kept,
        );
        assert!(
            !gained.contains("only in layout")
                && gained.contains("1 line")
                && gained.contains("shared_credential"),
            "{gained}"
        );
    }

    #[test]
    fn the_listing_summarizes_what_using_a_bundle_would_pull_in() {
        // The summary line has to answer "how much does this bring?" — a bundle that grants egress
        // must not read the same as one that only installs a tool.
        let pal = style::Palette::plain();
        let tool = bundle_of(&[("demo", "mise:demo")], &[]);
        let reaching = bundle_of(&[("demo", "mise:demo")], &["{*} https://api.example.com"]);
        let name_a = "tool-only".to_string();
        let name_b = "reaching".to_string();

        let out = render_bundles(&[(&name_a, &tool), (&name_b, &reaching)], true, &pal);
        assert!(out.contains("tool-only  1 package(s)"), "{out}");
        assert!(
            out.contains("reaching  1 package(s), 1 egress rule(s)"),
            "the egress a bundle grants is visible in the summary: {out}"
        );
        assert!(
            !out.contains("api.example.com"),
            "but the summary stays a summary: {out}"
        );

        // Named, the full contents print — including the rule the summary only counted.
        let shown = render_bundles(&[(&name_b, &reaching)], false, &pal);
        assert!(
            shown.contains("allow    {*} https://api.example.com"),
            "{shown}"
        );
        assert!(shown.contains("package  demo = mise:demo"), "{shown}");
    }

    /// A `[<backend>.<name>]` table is read for what it declares, not for existing: a `resolve`
    /// command is an upgrade path, a `libs` list is a wider build input set, and a table may carry
    /// either alone.
    ///
    /// Both halves are asserted in one test because the defect is the confusion between them: a
    /// reader told a libs-only table is "1 upgrade resolver" will look for a roll that never
    /// happens, and one told nothing about the attributes never learns the build reaches further
    /// than the shared set. The control is the resolver arm — it must keep reading exactly as it
    /// did, or this would be a rename rather than a distinction.
    #[test]
    fn a_prebuilt_table_is_reported_by_what_it_declares_not_by_existing() {
        let pal = style::Palette::plain();

        let mut libs_only = bundle_of(&[("demo", "deb:https://example.com/demo.deb")], &[]);
        libs_only.deb.insert(
            "demo".to_string(),
            config::RawResolve {
                resolve: Vec::new(),
                libs: vec!["libusb1".to_string(), "qt6.qtbase.out".to_string()],
                main: String::new(),
                ..Default::default()
            },
        );
        let name = "libs-only".to_string();

        let summary = render_bundles(&[(&name, &libs_only)], true, &pal);
        assert!(
            summary.contains("1 package(s), 2 extra library attribute(s)"),
            "a libs-only table is counted as what it is: {summary}"
        );
        assert!(
            !summary.contains("resolver"),
            "and never as an upgrade path it does not carry: {summary}"
        );

        let shown = render_bundles(&[(&name, &libs_only)], false, &pal);
        assert!(
            shown.contains("libs     demo (deb: 2 extra nixpkgs attribute(s)"),
            "the full listing names the table and how many attributes it adds: {shown}"
        );
        assert!(!shown.contains("resolve  demo"), "{shown}");

        // The control: a table that does carry a command still reads as a resolver, and a table
        // carrying both is reported twice rather than one masking the other.
        let mut both = bundle_of(&[("demo", "deb:resolve")], &[]);
        both.deb.insert(
            "demo".to_string(),
            config::RawResolve {
                resolve: vec!["sh".to_string(), "-c".to_string(), "echo url".to_string()],
                libs: vec!["webkitgtk_4_1".to_string()],
                main: String::new(),
                ..Default::default()
            },
        );
        let name = "both".to_string();
        let summary = render_bundles(&[(&name, &both)], true, &pal);
        assert!(
            summary.contains("1 upgrade resolver(s), 1 extra library attribute(s)"),
            "{summary}"
        );
        let shown = render_bundles(&[(&name, &both)], false, &pal);
        assert!(shown.contains("resolve  demo (deb:"), "{shown}");
        assert!(shown.contains("libs     demo (deb:"), "{shown}");
    }

    #[test]
    fn an_install_step_is_named_in_the_summary_and_printed_in_full_when_shown() {
        // A `provision` runs a command inside the cage before the app's own, so a reader deciding
        // whether to name this bundle is deciding about exactly those words: the summary must say
        // one exists, and the full listing must print it rather than counting it.
        let pal = style::Palette::plain();
        let mut b = bundle_of(&[("demo", "mise:demo")], &[]);
        b.provision = Some(config::RawCmd::Argv(vec![
            "bash".to_string(),
            "-c".to_string(),
            "npm rebuild demo-addon".to_string(),
        ]));
        let name = "with-install".to_string();

        let summary = render_bundles(&[(&name, &b)], true, &pal);
        assert!(
            summary.contains("1 package(s), an install step"),
            "the summary says a step exists: {summary}"
        );
        assert!(
            !summary.contains("npm rebuild"),
            "but does not print it: {summary}"
        );

        let shown = render_bundles(&[(&name, &b)], false, &pal);
        assert!(
            shown.contains("install  bash -c npm rebuild demo-addon"),
            "the full listing prints the command verbatim: {shown}"
        );
        assert!(
            shown.contains("before the app's own command"),
            "and says when it runs, since that is what distinguishes it from a `cmd`: {shown}"
        );
    }

    #[test]
    fn an_export_round_trips_back_through_the_fragment_reader() {
        // `export` writes what `import` reads: the pair is the whole portability story, so a shape
        // either side cannot express would strand a bundle.
        let mut b = bundle_of(
            &[("demo", "mise:aqua:example/demo")],
            &["{*,WS} https://api.example.com"],
        );
        b.env = [("DEMO_HOME".to_string(), "/tmp/demo".to_string())]
            .into_iter()
            .collect();
        b.mute = vec!["*.telemetry.example.com".to_string()];
        let set: std::collections::BTreeMap<String, config::RawBundle> =
            [("demo".to_string(), b.clone())].into_iter().collect();

        let fragment = config::serialize_bundle(&b).expect("export serializes");
        assert!(
            !fragment.contains("[bundle."),
            "a bundle file carries its fields at the top level, not under a wrapper: {fragment}"
        );
        let tmp = crate::testutil::TmpDir::new();
        // The file name is the bundle name, so the round-trip has to go through a file called
        // `demo.toml` — that is where the name comes from.
        let path = tmp.path().join("demo.toml");
        std::fs::write(&path, &fragment).unwrap();
        let parsed = config::read_bundle_fragment(&path).expect("the bundle file re-parses");
        assert_eq!(parsed, set, "export → import is lossless");
    }

    /// A bundle carrying only a `[task]` used to import in complete silence and then show as
    /// `empty` in the very listing the warning tells the reader to consult. A `[task.<name>]` is a
    /// fixed host-side command run in an ephemeral sibling cage with a credential the caller never
    /// holds, folded into every app that names the bundle in `use` — the largest grant a fragment
    /// can carry, announced by nothing. The disclosure counted egress rules, credentials and the
    /// install step and stopped there.
    #[test]
    fn a_bundle_that_grants_only_a_task_is_announced_and_listed() {
        let b: config::RawBundle = toml::from_str(concat!(
            "packages = { helper = \"mise:helper\" }\n",
            "[task.sync]\n",
            "cmd = [\"/bin/true\"]\n",
        ))
        .expect("the fragment parses");
        let set: std::collections::BTreeMap<String, config::RawBundle> =
            [("helper".to_string(), b.clone())].into_iter().collect();

        let note = granting_note(&set).expect("a declared operation is a grant");
        assert!(
            note.contains("helper") && note.contains("declared operation"),
            "the import must name the operation it writes: {note}"
        );

        // The remedy the note names has to be able to show it, in both renderings.
        let name = "helper".to_string();
        let pal = style::Palette::plain();
        let shown = render_bundles(&[(&name, &b)], false, &pal);
        assert!(
            shown.contains("task     sync"),
            "the full listing names the operation: {shown}"
        );
        let summary = render_bundles(&[(&name, &b)], true, &pal);
        assert!(
            summary.contains("1 declared operation(s)") && !summary.contains("empty"),
            "the summary counts it rather than reading as harmless: {summary}"
        );
    }

    /// The disclosure is built from what the bundle serializes to, not from a list of sections
    /// somebody remembered to extend — so a section this code has never heard of still reaches the
    /// reader instead of arriving unannounced. That is the property the previous shape lacked: it
    /// fell behind `RawBundle` silently, each time a field was added.
    #[test]
    fn a_section_no_reader_here_knows_is_still_named_rather_than_passed_over() {
        // A key `RawBundle` has no field for: kept by its `rest` map, and named here by its key.
        let odd: config::RawBundle =
            toml::from_str("[not_a_known_section]\nk = 1\n").expect("the fragment parses");
        assert_eq!(undescribed_sections(&odd), vec!["not_a_known_section"]);
        let set: std::collections::BTreeMap<String, config::RawBundle> =
            [("odd".to_string(), odd.clone())].into_iter().collect();
        let note = granting_note(&set).expect("an unrecognised section is not nothing");
        assert!(note.contains("`not_a_known_section`"), "{note}");

        let name = "odd".to_string();
        let shown = render_bundles(&[(&name, &odd)], false, &style::Palette::plain());
        assert!(shown.contains("[not_a_known_section]"), "{shown}");

        // The sections that DO have a line of their own are not reported twice.
        let known: config::RawBundle = toml::from_str(concat!(
            "packages = { helper = \"mise:helper\" }\n",
            "allow = [\"{*} https://api.example.com\"]\n",
            "service = { db = [\"/bin/true\"] }\n",
            "open = { helper = [\"/bin/true\"] }\n",
        ))
        .expect("the fragment parses");
        assert!(undescribed_sections(&known).is_empty());
        let grants = grants_of(&known);
        assert!(
            grants.iter().any(|g| g.contains("1 service(s)"))
                && grants.iter().any(|g| g.contains("1 URI handler(s)"))
                && grants.iter().any(|g| g.contains("1 egress rule(s)")),
            "{grants:?}"
        );
        assert!(
            !grants.iter().any(|g| g.contains("section")),
            "a described section must not also be reported as undescribed: {grants:?}"
        );
    }

    /// Every field a bundle serializes is accounted for by name, so nothing it declares reaches the
    /// reader only as an unnamed section.
    ///
    /// Two halves, because the two ways to fall behind are different. The destructure is exhaustive
    /// on purpose: a field added to `RawBundle` fails to compile here rather than joining the
    /// catch-all quietly, which is how `shared_credential` came to be announced twice — `grants_of`
    /// counted the group and the catch-all named the key again, as a section to read before an
    /// import that had already taken it. The fragment below then asks the question through the TOML
    /// the schema actually parses, so a renamed key is compared the way an import compares it.
    #[test]
    fn every_field_a_bundle_serializes_has_a_line_of_its_own() {
        let empty = config::RawBundle::default();
        let config::RawBundle {
            packages: _,
            accepts_fresh_releases: _,
            env: _,
            allow: _,
            deny: _,
            mute: _,
            shared_credential: _,
            reserve: _,
            secret: _,
            provision: _,
            task: _,
            flakes: _,
            open: _,
            service: _,
            tarball: _,
            deb: _,
            appimage: _,
            binary: _,
            // The catch-all's own map: being named by its key is what this one is for.
            rest: _,
        } = &empty;

        let full: config::RawBundle = toml::from_str(concat!(
            "packages = { helper = \"nix:helper\" }\n",
            "accepts_fresh_releases = [\"helper\"]\n",
            "env = { HELPER_QUIET = \"1\" }\n",
            "allow = [\"{*} https://api.example.com\"]\n",
            "deny = [\"https://blocked.example.com\"]\n",
            "mute = [\"https://noisy.example.com\"]\n",
            "shared_credential = [[\"api.example.com\", \"app.example.com\"]]\n",
            "reserve.\"codeload.example.com\" = { by = [\"git\"] }\n",
            "provision = [\"/bin/true\"]\n",
            "secret.\"api.example.com\" = { from = \"env:API_KEY\" }\n",
            "secret.defaults = { order = [\"sops\"], sops = { file = \"s.yaml\" }, type = \"raw\" }\n",
            "task.deploy = { cmd = [\"deploy\"] }\n",
            "flakes.helper = { flake = \"{ outputs = _: {}; }\" }\n",
            "open = { helper = [\"/bin/true\"] }\n",
            "service = { db = [\"/bin/true\"] }\n",
            "tarball.helper = { resolve = [\"/bin/true\"] }\n",
            "deb.helper = { resolve = [\"/bin/true\"] }\n",
            "appimage.helper = { resolve = [\"/bin/true\"] }\n",
            "binary.helper = { resolve = [\"/bin/true\"] }\n",
        ))
        .expect("the fragment parses");
        assert!(
            undescribed_sections(&full).is_empty(),
            "a field with no line of its own: {:?}",
            undescribed_sections(&full)
        );
        assert!(
            !grants_of(&full).iter().any(|g| g.contains("section")),
            "{:?}",
            grants_of(&full)
        );
        // And the listing the import warning sends the reader to shows it: describing a section is
        // a promise that this view accounts for it, so dropping it out of the catch-all without a
        // line here would replace a clumsy mention with none at all.
        let name = "full".to_string();
        let listed = render_bundles(&[(&name, &full)], false, &style::Palette::plain());
        assert!(
            listed.contains("api.example.com, app.example.com"),
            "the listing must name the hosts a group covers: {listed}"
        );
        assert!(!listed.contains("section  ["), "{listed}");
        // And the machine-readable half, which is where an audit reads instead of the listing.
        // Describing a section silences the catch-all in BOTH, so a section named nowhere else
        // would leave `--json` with no trace of it at all.
        let as_json = bundle_json("full", &full).to_string();
        assert!(
            as_json.contains("\"shared_credential\":[[\"api.example.com\",\"app.example.com\"]]"),
            "{as_json}"
        );
        assert!(
            as_json.contains("\"reserve\":{\"codeload.example.com\":[\"git\"]}"),
            "{as_json}"
        );
        assert!(
            listed.contains("reserve  codeload.example.com (only for git)"),
            "{listed}"
        );
        for line in [
            "default  order = [\"sops\"] (where a `key` is read, the app's own credentials included)",
            "default  sops = { file = \"s.yaml\" } (where a `key` is read",
            "default  type = \"raw\" (for the credentials here that set none)",
        ] {
            assert!(listed.contains(line), "`{line}` is not in: {listed}");
        }
        assert!(
            as_json.contains("\"order\":[\"sops\"]") && as_json.contains("\"file\":\"s.yaml\""),
            "{as_json}"
        );
        assert!(!as_json.contains("\"undescribed\":[\""), "{as_json}");
    }

    /// A bundle's `[secret.defaults]` decides where an app that sets none reads its own credentials,
    /// so a bundle that holds nothing else is announced, and is not `empty` in the listing. One that
    /// sets only what its own credentials default to gives the app nothing.
    #[test]
    fn a_bundle_that_only_says_where_a_key_is_read_is_announced() {
        let pal = style::Palette::plain();
        let name = "keys".to_string();
        for (table, announced) in [
            ("order = [\"env\", \"sops\"]", true),
            ("sops = { file = \"s.yaml\" }", true),
            ("env = { case = \"upper\" }", true),
            ("file = { dir = \"/run/keys\" }", true),
            ("resolver.vault = { locator = \"kv/{key}\" }", true),
            ("header = \"X-Key\"\ntype = \"raw\"", false),
            // A key sbx does not know sets nothing: the load names it, and no view shows it as set.
            ("ordre = [\"env\"]\ntype = \"raw\"", false),
            ("sops = { file = \"s.yaml\", ordre = 1 }", true),
            ("env = { case = \"upper\", ordre = 1 }", true),
            ("file = { dir = \"/run/keys\", ordre = 1 }", true),
            (
                "resolver.vault = { locator = \"kv/{key}\", ordre = 1 }",
                true,
            ),
        ] {
            let b: config::RawBundle =
                toml::from_str(&format!("[secret.defaults]\n{table}\n")).expect("it parses");
            let phrase = "where a credential's `key` is read";
            let summary = render_bundles(&[(&name, &b)], true, &pal);
            assert_eq!(summary.contains(phrase), announced, "{table}: {summary}");
            assert_eq!(summary.contains("empty"), !announced, "{table}: {summary}");
            let set = [(name.clone(), b.clone())].into_iter().collect();
            let note = granting_note(&set).unwrap_or_default();
            assert_eq!(note.contains(phrase), announced, "{table}: {note}");
            let listed = render_bundles(&[(&name, &b)], false, &pal);
            assert!(listed.contains("  default  "), "{table}: {listed}");
            let json = bundle_json(&name, &b);
            assert_ne!(json["secret_defaults"], serde_json::json!({}), "{table}");
            assert!(
                !format!("{listed}{json}").contains("ordre"),
                "{table}: {listed}{json}"
            );
        }
    }

    /// A bundle brought in by `sbx bundle import` is the bytes of a file someone else wrote, copied
    /// verbatim, and nothing it declares is held to a charset. `sbx bundle <name>` is where the
    /// import warning sends a reader to inspect it, so what it declares is written there as text,
    /// a line break inside a value included.
    #[test]
    fn a_bundles_contents_are_listed_as_text_that_drives_nothing() {
        let b: config::RawBundle = toml::from_str(concat!(
            "packages = { \"K01\\u202eX\" = \"nix:V02\\u001b[7m\" }\n",
            "allow = [\"A03\\u001b[7m\\nforged\\u202eX\\u2028Y\"]\n",
            "provision = [\"sh\", \"-c\", \"P04\\u001b[2K\\u202eX\"]\n",
        ))
        .expect("the fragment parses");
        let name = "odd".to_string();
        let pal = style::Palette::plain();
        let shown = render_bundles(&[(&name, &b)], false, &pal);
        assert!(
            !shown.chars().any(|c| (c.is_control() && c != '\n')
                || crate::diag::reorders(c)
                || crate::diag::separates_lines(c)),
            "{shown:?}"
        );
        assert!(
            shown.contains("\\u{2028}"),
            "a line separator is written out as an escape: {shown:?}"
        );
        for tag in ["K01", "V02", "P04"] {
            assert!(shown.contains(tag), "{tag} is still listed: {shown:?}");
        }
        assert!(
            shown
                .lines()
                .any(|l| l.contains("A03") && l.contains("forged")),
            "a value's line break stays inside its line: {shown:?}"
        );
    }
}

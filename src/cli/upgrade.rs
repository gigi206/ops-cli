//! `sbx upgrade [all|nix|mise|distro|provision|self] [-a <name>] [--project <path>] [-n]`: roll the
//! managed channels and `[packages]` backends forward by re-resolving and rewriting their locks, so
//! versions advance only on an explicit upgrade, never on an sbx binary update. `-a` narrows the
//! whole roll to one app, across every backend that app rides; `--project` retargets it at another
//! project, exactly as running the command from that directory would. The lock-rewriting parts need
//! nix to resolve but not the sandbox boundary; the in-cage `mise:` roll needs the cage and degrades
//! to a warning where it is unavailable.
//!
//! `-n, --dry-run` carries a [`sandbox::RollMode`] through the same channels: each resolves as it
//! would for the roll and reports in the conditional, and no lock is written and nothing installed.
//!
//! The five package backends are rolled by `all` and are not targets of their own: the unit a user
//! narrows by is the app, not the backend its profile happens to declare. See [`TARGETS`].
//!
//! `provision` is the odd one out: an agent its bundle INSTALLS has no lock to rewrite, so what
//! advances it is running that install again, in the app's own cage. `all` runs those steps too —
//! anything else would make "bring everything up to date" walk past a whole class of agent — but
//! with each step's own guard in charge, so a step installs when something moved and stands down
//! when nothing did. What installs REGARDLESS is naming what to install: the `provision` verb, or a
//! single app through `-a`. That is what an agent whose guard cannot detect a new release needs,
//! and what a wrong guard needs.
//!
//! `self` is the one target that rolls no channel: it replaces the sbx binary with what its release
//! serves now ([`super::upgrade_self`]). It is never part of `all`, because a roll of the project's
//! channels is not a request to replace the program running it, and it takes neither `--app` nor
//! `--project`, since the binary belongs to no app and no project.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use crate::{config, diag, help, layout_or_fail, sandbox, short_rev, store, style, trust};

/// The known upgrade targets. Kept as one list so the parser and the error message cannot drift.
/// Visible to the sibling modules so the completion tests can walk it and assert the page offers
/// every target the parser accepts.
///
/// The five package backends — `flake`, `deb`, `appimage`, `tarball`, `binary` — are deliberately
/// **not** here, and `all` still rolls every one of them. They existed as targets only because
/// there was no per-app unit to narrow by, so a user who wanted to advance one app had to know
/// which backend it rode. `--app <name>` is that unit now, and narrowing by app is the question a
/// user actually has; narrowing by backend was a way of spelling it that required reading the
/// app's profile first. What remains is what names work no app carries: the nixpkgs revision, the
/// mise engine with the project's `nix:` tools and task pool, and the distribution image — plus
/// `provision`, which is not a backend at all but the forcing of an install step. `self` closes the
/// list: the sbx binary, which `all` leaves alone.
pub(crate) const TARGETS: &[&str] = &["all", "nix", "mise", "distro", "provision", "self"];

/// Map a target word to its `'static` spelling, so a parsed target outlives the borrowed argv.
fn known_target(s: &str) -> Option<&'static str> {
    TARGETS.iter().copied().find(|&t| t == s)
}

/// The outcome of parsing `sbx upgrade`'s arguments: show help, run with a resolved target, an
/// optional `--project` path and an optional `--app` selector, or a usage error (already-formatted
/// message, exit 2).
#[derive(Debug, PartialEq)]
enum ParsedArgs {
    Help,
    Run {
        what: &'static str,
        project: Option<OsString>,
        app: Option<String>,
        mode: sandbox::RollMode,
    },
    Error(String),
}

/// Whether `flag` is one this verb reads with its value in the same word, as `--app=<name>`, asked of
/// the parser itself.
pub(crate) fn reads_inline_value(flag: &str) -> bool {
    let word = OsString::from(format!("{flag}=x"));
    !matches!(parse_upgrade_args(&[word]), ParsedArgs::Error(_))
}

/// Parse an optional target word and an optional `--project <path>`, in any order. Pure — no I/O —
/// so the grammar (default target, duplicate/second-token rejection, the `--project`/`--project=`
/// value forms) is unit-tested without invoking nix or the sandbox. A present-but-unrecognized
/// target (including one that is not valid UTF-8) is an error, not a silent fall-through to `all`.
fn parse_upgrade_args(args: &[OsString]) -> ParsedArgs {
    let mut what: Option<&'static str> = None;
    let mut project: Option<OsString> = None;
    let mut app: Option<String> = None;
    let mut mode = sandbox::RollMode::Apply;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.to_str() {
            Some("--help" | "-h") => return ParsedArgs::Help,
            Some("--dry-run" | "-n") => {
                mode = sandbox::RollMode::DryRun;
                i += 1;
            }
            // `--project <path>`: the value is the next argument, kept as a raw `OsString` so a
            // non-UTF-8 path survives.
            Some("--project") => {
                let val =
                    match crate::cli::option_os(args.get(i + 1), "--project", "a directory path") {
                        Ok(val) => val,
                        Err(why) => return ParsedArgs::Error(format!("sbx: upgrade: {why}")),
                    };
                if project.is_some() {
                    return ParsedArgs::Error(
                        "sbx: upgrade: --project given more than once.".into(),
                    );
                }
                project = Some(val.to_os_string());
                i += 2;
            }
            // `--project=<path>`: the value is inline (UTF-8 only; use the space form for a
            // non-UTF-8 path).
            Some(s) if s.starts_with("--project=") => {
                let val = &s["--project=".len()..];
                if val.is_empty() {
                    return ParsedArgs::Error(
                        "sbx: upgrade: --project needs a directory path.".into(),
                    );
                }
                if project.is_some() {
                    return ParsedArgs::Error(
                        "sbx: upgrade: --project given more than once.".into(),
                    );
                }
                project = Some(OsString::from(val));
                i += 1;
            }
            // `-a <name>` / `--app <name>`: narrow the whole roll to one app, across every channel
            // that app rides. UTF-8 only —
            // an app name is validated against a narrow character set before it can ever name a
            // profile, so a non-UTF-8 word here cannot be one.
            Some("--app" | "-a") => {
                let val = match crate::cli::option_value(
                    args.get(i + 1),
                    "upgrade",
                    "--app",
                    "an app name",
                ) {
                    Ok(val) => val,
                    Err(why) => return ParsedArgs::Error(why),
                };
                if app.is_some() {
                    return ParsedArgs::Error("sbx: upgrade: --app given more than once.".into());
                }
                app = Some(val.to_string());
                i += 2;
            }
            Some(s) if s.starts_with("--app=") => {
                let val = &s["--app=".len()..];
                if val.is_empty() {
                    return ParsedArgs::Error("sbx: upgrade: --app needs an app name.".into());
                }
                if app.is_some() {
                    return ParsedArgs::Error("sbx: upgrade: --app given more than once.".into());
                }
                app = Some(val.to_string());
                i += 1;
            }
            Some(s) if known_target(s).is_some() => {
                // A second target is rejected, not silently swallowed (so `sbx upgrade nix mise`
                // does not roll only `nix`).
                if what.is_some() {
                    return ParsedArgs::Error(format!(
                        "sbx: upgrade: {}",
                        crate::cli::unexpected_argument(arg, &["upgrade"])
                    ));
                }
                what = known_target(s);
                i += 1;
            }
            // An option this verb does not take. It cannot name an app either, since `--app`
            // refuses a value that is an option, so it is named for what it is, with the verb's
            // own usage, rather than answered with a selector that would be refused next.
            Some(s) if s.starts_with('-') && s != "-" => {
                return ParsedArgs::Error(format!(
                    "sbx: upgrade: unknown option `{}` — run `sbx help upgrade` for usage.",
                    crate::diag::visible(s)
                ));
            }
            _ => {
                // The word is not a target, and the likeliest reason is that it is an APP name:
                // "advance this one thing" is the common request, and a target list alone answers
                // it with eight words that are not what was typed. Naming the selector costs no
                // I/O, which is what lets this stay in a parser that reads no config — it cannot
                // know whether the word IS an app, so it says what to do with one either way.
                return ParsedArgs::Error(format!(
                    "sbx: unknown upgrade target '{}' (known: {}) — to advance one app, \
                     `sbx upgrade --app {0}`.",
                    crate::diag::visible(&arg.to_string_lossy()),
                    TARGETS.join(", ")
                ));
            }
        }
    }
    // `self` replaces the binary, which no app and no project owns, so a selector beside it would
    // narrow nothing; it is refused rather than ignored. Every other target takes `--app`. Which of
    // them select no work for a GIVEN app is a different question, answered against the resolved
    // config by `app_selector_refusal` — this parser reads no config and must not pretend to.
    if what == Some("self") && (app.is_some() || project.is_some()) {
        return ParsedArgs::Error(
            "sbx: upgrade: `self` replaces the sbx binary, which belongs to no app and no \
             project, so it takes neither --app nor --project."
                .into(),
        );
    }
    // `provision` re-runs install steps, and an install step records no version: its guard answers
    // only whether to install. A dry run of it would have nothing to report but that, so it is
    // refused with the reason rather than run as a list of question marks.
    if what == Some("provision") && mode == sandbox::RollMode::DryRun {
        return ParsedArgs::Error(
            "sbx: upgrade: `provision` re-runs install steps, which record no version to \
             compare, so it has nothing to report under --dry-run."
                .into(),
        );
    }
    let what = what.unwrap_or("all");
    ParsedArgs::Run {
        what,
        project,
        app,
        mode,
    }
}

/// The arguments that roll `target`, for `app` alone when one is named, for a process that runs sbx
/// to do it, or why the command would refuse them. They are read back by [`parse_upgrade_args`]
/// here, so what it refuses is refused before anything is run.
///
/// `self` is refused as well: it replaces the binary the asking process was started from, which
/// goes on with the old one.
pub(crate) fn roll_args(
    target: &str,
    app: Option<&str>,
    dry_run: bool,
) -> Result<Vec<OsString>, String> {
    let named = app.into_iter().flat_map(|name| ["--app", name]);
    let dry = dry_run.then_some("--dry-run");
    let args: Vec<OsString> = std::iter::once(target)
        .chain(named)
        .chain(dry)
        .map(OsString::from)
        .collect();
    match parse_upgrade_args(&args) {
        ParsedArgs::Run { what: "self", .. } => Err("sbx is upgraded from a terminal".into()),
        ParsedArgs::Run { what, .. } if what == target => {
            Ok(std::iter::once("upgrade".into()).chain(args).collect())
        }
        ParsedArgs::Error(why) => Err(why),
        ParsedArgs::Run { .. } | ParsedArgs::Help => Err(format!(
            "nothing is upgraded as `{}`",
            diag::visible(target)
        )),
    }
}

/// `sbx upgrade [all|nix|mise|distro|provision|self] [-a <name>] [--project <path>]`: parse, then
/// hand the roll to [`run_upgrade`], or the binary to [`super::upgrade_self`].
///
/// `nix` rolls the nixpkgs channel the target directory tracks (a trusted project pin, else the
/// global channel) — base and native `nix:` `[packages]`. `mise` rolls the mise engine (its own
/// dedicated lock), the project's `nix:` tools, and the project's and apps' `mise:` `[packages]`
/// (the last in-cage). `distro` re-resolves the declared image. `all` rolls every one of them,
/// every package backend, and the bundles' install steps under their own guards. `-a <name>`
/// narrows all of that to one app; `--project <path>` runs it against another project instead of
/// the current directory. `self` replaces the sbx binary and rolls nothing else.
pub(crate) fn upgrade_cmd(args: &[OsString]) -> ExitCode {
    // Parse an optional target word and an optional `--project <path>`, in any order, before
    // touching anything so a typo fails cleanly.
    let (what, project_arg, app_arg, mode) = match parse_upgrade_args(args) {
        ParsedArgs::Help => return help::show(&["upgrade"]),
        ParsedArgs::Run {
            what: "self", mode, ..
        } => return super::upgrade_self::upgrade_self_cmd(mode),
        ParsedArgs::Run {
            what,
            project,
            app,
            mode,
        } => (what, project, app, mode),
        ParsedArgs::Error(message) => {
            diag::error(&message);
            return ExitCode::from(2);
        }
    };
    run_upgrade(
        "upgrade",
        what,
        project_arg.as_deref(),
        app_arg.as_deref(),
        mode,
    )
}

/// The project `sbx upgrade` acts on: the directory `--project` names, or the working directory.
///
/// `--project <path>` is exactly `cd <path> && sbx upgrade`: the path is the one a working
/// directory there names ([`sandbox::dir_as_entered`]), so the per-project id and locks are
/// those of a launch from there, a name written in another case in a directory that folds case
/// included. A refusal is printed here, and the caller ends on the code handed back.
fn upgrade_project(project_arg: Option<&std::ffi::OsStr>) -> Result<std::path::PathBuf, ExitCode> {
    match project_arg {
        Some(path) => match sandbox::dir_as_entered(Path::new(path)) {
            Ok(canon) if canon.is_dir() => Ok(canon),
            Ok(canon) => {
                diag::error(&format!(
                    "sbx: upgrade: --project is not a directory: {}",
                    diag::visible_path(&canon)
                ));
                Err(ExitCode::from(2))
            }
            Err(e) => {
                diag::error(&format!(
                    "sbx: upgrade: --project {}: {e}",
                    diag::visible_path(Path::new(path))
                ));
                Err(ExitCode::from(2))
            }
        },
        None => crate::config_cwd(),
    }
}

/// One part of a roll, in the terms that decide whether a run does it: the target that asks for it
/// and the configuration that says what it resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    NixChannel,
    MiseEngine,
    NixTools,
    MisePackages,
    ProjectTools,
    Flake,
    Deb,
    AppImage,
    Binary,
    Distro,
    Tarball,
    InstallSteps,
}

impl Part {
    /// Every part, in the order a run does them.
    const ALL: [Part; 12] = [
        Part::NixChannel,
        Part::MiseEngine,
        Part::NixTools,
        Part::MisePackages,
        Part::ProjectTools,
        Part::Flake,
        Part::Deb,
        Part::AppImage,
        Part::Binary,
        Part::Distro,
        Part::Tarball,
        Part::InstallSteps,
    ];

    /// The part, as a sentence lists it.
    fn name(self) -> &'static str {
        match self {
            Part::NixChannel => "the nix channel",
            Part::MiseEngine => "the mise engine",
            Part::NixTools => "the project's `nix:` tools",
            Part::MisePackages => "the `mise:` packages",
            Part::ProjectTools => "the project's own mise tools",
            Part::Flake => "the `flake:` packages",
            Part::Deb => "the `deb:` packages",
            Part::AppImage => "the `appimage:` packages",
            Part::Binary => "the `binary:` packages",
            Part::Distro => "the distribution image",
            Part::Tarball => "the `tarball:` packages",
            Part::InstallSteps => "the bundles' install steps",
        }
    }

    /// Whether `sbx upgrade <what>` does this part, `narrowed` to one app or not.
    ///
    /// The engine, the project's `nix:` tools and the distribution image have no per-app unit: the
    /// first is host-global, the others are the project's, so a run narrowed to one app leaves
    /// them alone rather than do project-wide work under a flag that reads as "only this app".
    fn asked_for(self, what: &str, narrowed: bool) -> bool {
        match self {
            Part::NixChannel => matches!(what, "nix" | "all"),
            Part::MiseEngine | Part::NixTools => matches!(what, "mise" | "all") && !narrowed,
            Part::MisePackages | Part::ProjectTools => matches!(what, "mise" | "all"),
            Part::Flake | Part::Deb | Part::AppImage | Part::Binary | Part::Tarball => {
                what == "all"
            }
            Part::Distro => matches!(what, "distro" | "all") && !narrowed,
            Part::InstallSteps => matches!(what, "provision" | "all"),
        }
    }

    /// Whether what this part resolves is decided by a layer the load set aside
    /// ([`config::Resolved::set_aside`]), so that it would be rolled to what a launch of the
    /// configuration as written does not ask for.
    ///
    /// A project's `nixpkgs` pin and its image each stand in for the global one, so either answers
    /// without the global config, while a project set aside may hold one nobody can see: rolled
    /// then, the machine's global lock would move for a project that pins its own. The engine
    /// follows the global config alone. Every package backend takes its declarations from both
    /// layers and drops from the project's lock the pins neither declares, and the parts that run
    /// in a cage would build one a launch refuses.
    fn undecided(self, cfg: &config::Resolved) -> bool {
        let config::SetAside { global, project } = cfg.set_aside();
        match self {
            Part::NixChannel => project || (global && cfg.nixpkgs_project.is_none()),
            Part::MiseEngine => global,
            Part::NixTools => project,
            Part::Distro => project || (global && cfg.distro_origin != config::Provenance::Project),
            Part::MisePackages
            | Part::ProjectTools
            | Part::Flake
            | Part::Deb
            | Part::AppImage
            | Part::Binary
            | Part::Tarball
            | Part::InstallSteps => global || project,
        }
    }
}

/// What a run says of the parts it leaves alone because a layer that decides them was set aside,
/// `None` when it leaves none. The warnings of the load have named the file and the fault.
fn undecided_note(verb: &str, held: &[Part]) -> Option<String> {
    if held.is_empty() {
        return None;
    }
    let names: Vec<&str> = held.iter().map(|part| part.name()).collect();
    Some(format!(
        "sbx: {verb}: not rolled: {} — the configuration that decides this was not taken as it is \
         written. Fix or move aside a file that cannot be read, re-approve one that changed, then \
         run it again.",
        names.join(", ")
    ))
}

/// The roll itself, behind both spellings that reach it: `sbx upgrade [target] [--app <name>]` and
/// `sbx app upgrade <name>`, which is that command with the target defaulted and the app named.
///
/// One body rather than two, because the two commands answer the same question and a second
/// implementation of it is a second set of answers waiting to diverge — which is exactly what the
/// per-app verb had become: it rolled two channels and *named* the rest, while `--app` on the same
/// app rolled whichever channel was typed.
///
/// `verb` is what precedes the colon in a refusal, so each spelling names itself. `mode` decides
/// whether the locks are written and the installs run, or the run only reports what it resolved.
fn run_upgrade(
    verb: &'static str,
    what: &'static str,
    project_arg: Option<&std::ffi::OsStr>,
    app_arg: Option<&str>,
    mode: sandbox::RollMode,
) -> ExitCode {
    // `--project <path>` retargets the whole upgrade at another project, and every roll below
    // reads its config and rewrites its locks ([`upgrade_project`]). Default is the current
    // directory.
    let cwd = match upgrade_project(project_arg) {
        Ok(dir) => dir,
        Err(code) => return code,
    };

    // Load the config so a project pin — and any reason one was dropped — is honored
    // exactly as a launch would; surfacing the warnings explains a pin that did not
    // take (so an untrusted pin silently rolling the global channel is never a mystery).
    let cfg = config::load(&cwd);
    for warning in &cfg.warnings {
        diag::warn_config(warning);
    }
    // The groups that install in a home skip an app whose launch is refused, without a word: said
    // here, or a roll of every app would report success over a home it never touched. Its pins are
    // in the project's locks, resolved outside any cage of the app, and roll with them. Under
    // `--app` the selector check below refuses that app outright instead.
    if app_arg.is_none() {
        for (name, app) in &cfg.apps {
            for why in &app.refusals {
                diag::warn_config(&format!(
                    "app `{name}` is refused at launch, so the roll installs nothing in its home: \
                     {why}"
                ));
            }
        }
    }

    // `--app <name>` is checked against the resolved config before any roll starts: a name that
    // selects no work must say which of the three ways it selects none, since each has a different
    // answer, and it must say so instead of printing a clean "nothing to roll" that reads as
    // success.
    if let Some(name) = app_arg
        && let Some(message) = app_selector_refusal(&cfg, &cwd, name, what, verb)
    {
        diag::error(&message);
        return ExitCode::from(2);
    }
    let only = app_arg;

    // A layer the load set aside decides some of what was asked for: that part is named and left
    // alone, the rest is rolled, and the run fails.
    let asked = |part: Part| part.asked_for(what, only.is_some());
    let held: Vec<Part> = Part::ALL
        .into_iter()
        .filter(|part| asked(*part) && part.undecided(&cfg))
        .collect();
    let rolls = |part: Part| asked(part) && !held.contains(&part);
    if let Some(note) = undecided_note(verb, &held) {
        diag::error(&note);
        if !Part::ALL.into_iter().any(rolls) {
            return ExitCode::FAILURE;
        }
    }

    // The store and the engine are resolved only now, AFTER the name has been judged. A name that
    // selects no work is a question the config alone answers, and answering it first is what keeps
    // a typo from being reported as a broken installation on a host whose data directory or nix is
    // unusable. Nothing above this line touches either.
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
                "sbx: {} — cannot upgrade. See `sbx doctor`.",
                miss.clause("nix")
            ));
            return ExitCode::FAILURE;
        }
    };

    // `all` rolls every managed channel and reports the worst exit — a tool that fails to
    // re-resolve must not be masked by a clean roll elsewhere. `mise` rolls three distinct
    // things: the engine (host-global, in every cage, so it rolls regardless of any project's
    // trust), the project's `nix:` tools (trusted-only), and the project's and apps' `mise:`
    // `[packages]` (in-cage, trusted-only). Rolling them as separate, unconditional calls keeps
    // the engine's trust-independence structural rather than dependent on an earlier path not
    // early-returning.
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let mut ok = held.is_empty();
    // What this run replaced, and so repointed store paths for. Tracked across the three channels
    // that build through nix — `nix`, `mise` (its project `nix:` tools) and `flake` — and kept
    // apart by what each one reaches, because they do not reach the same homes. Read once at the
    // close (below).
    let mut moved = Moved::default();
    if rolls(Part::NixChannel) {
        let (roll, scope) = upgrade_nix_channel(&nix, &layout, &cwd, &cfg, what, only, mode, &pal);
        ok &= roll.ok;
        if roll.moved {
            moved.base = scope;
        }
    }
    // Under `--app`, the engine and the project's `nix:` tools are deliberately left alone
    // ([`Part::asked_for`]).
    if rolls(Part::MiseEngine) {
        // The engine is deliberately not tracked as moving anything: it runs host-side, out of
        // its own private home under sbx's data directory, so no app home ever holds a path
        // into it. The project's `nix:` tools are the opposite — they resolve to store paths
        // the cage binds, so rolling one repoints exactly what a home can hold.
        ok &= upgrade_mise_engine(&nix, &layout, &cfg, mode, &pal);
    }
    if rolls(Part::NixTools) {
        let roll = upgrade_mise_tools(&nix, &layout, &cwd, &cfg, mode, &pal);
        ok &= roll.ok;
        moved.project_tools |= roll.moved;
    }
    if rolls(Part::MisePackages) {
        // The project's and apps' `mise:` `[packages]` are equipped in-cage, not host-side, so
        // their roll runs `mise upgrade` inside a cage (per home) rather than rewriting a lock.
        // Pass the target directory and its already-loaded config: the groups are computed from the
        // config before any sandbox work (so a project with no `mise:` package keeps this cheap and
        // sandbox-free), and the cage is built against `cwd` so `--project` retargets it too.
        ok &= sandbox::upgrade_mise_packages(&cwd, &cfg, &pal, only, mode);
    }
    if rolls(Part::ProjectTools) {
        // The project's own mise tools, which a launch installs when they are missing and never
        // moves: rolled here, in the project's home and in each app's that does not read it.
        ok &= sandbox::upgrade_project_tools(&cwd, &cfg, &pal, only, mode);
    }
    if rolls(Part::Flake) {
        // The project's and apps' `flake:` `[packages]` re-resolve to a fixed revision and the
        // per-project flake lock is rewritten — a host-side lock rewrite (the new pin builds
        // in-cage at the next launch), like the `nix:` tools.
        let roll = upgrade_flake_packages(&nix, &layout, &cwd, &cfg, only, mode, &pal);
        ok &= roll.ok;
        moved.flake |= roll.moved;
    }
    if rolls(Part::Deb) {
        // The project's and apps' `deb:` `[packages]` re-resolve their `.deb` URL to a new content
        // hash and the per-project deb lock is rewritten — a host-side lock rewrite (the new hash
        // builds host-side at the next launch), like the `nix:` tools and `flake:` packages.
        ok &= upgrade_deb_packages(&nix, &layout, &cwd, &cfg, only, mode, &pal);
    }
    if rolls(Part::AppImage) {
        // The project's and apps' `appimage:` `[packages]` re-resolve their `.AppImage` URL to a new
        // content hash and the per-project appimage lock is rewritten — the exact `deb:` shape.
        ok &= upgrade_appimage_packages(&nix, &layout, &cwd, &cfg, only, mode, &pal);
    }
    if rolls(Part::Binary) {
        // The project's and apps' `binary:` `[packages]` re-resolve to a new content hash and the
        // per-project binary lock is rewritten — the same shape as the three archive backends.
        ok &= upgrade_binary_packages(&nix, &layout, &cwd, &cfg, only, mode, &pal);
    }
    if rolls(Part::Distro) {
        // The declared distribution image: its tag is re-resolved to whatever digest the registry
        // serves now and the lock is rewritten — a host-side lock rewrite like the channels above,
        // and the new root filesystem is unpacked at the next launch.
        //
        // Left alone under `--app`, and this is the one target for which that is structural rather
        // than a choice: `ResolvedApp` carries no `distro` field, so the image is the project's and
        // there is no per-app unit to select. `sbx upgrade distro --app <name>` is refused before
        // this point; what this guard covers is the defaulted `all`.
        ok &= upgrade_distro(&layout, &cwd, &cfg, mode, &pal);
    }
    if rolls(Part::Tarball) {
        // The project's and apps' `tarball:` `[packages]` re-resolve their `.tar.gz` URL to a new
        // content hash and the per-project tarball lock is rewritten — the exact `deb:` shape.
        ok &= upgrade_tarball_packages(&nix, &layout, &cwd, &cfg, only, mode, &pal);
    }
    // The bundles' install steps: an agent with no `[packages]` backend has no lock to rewrite, so
    // what advances it is running its install again. Part of `all`, because "bring everything up to
    // date" that walks past a whole class of agent is not what the word means — and because the
    // objection this channel was once excluded for does not survive reading: `all` already builds a
    // cage per app for the `mise` roll, so these add cages to a command that has them, not a new
    // kind of cost.
    //
    // What differs is WHO decides to install. Under `all` the steps run with their own guards in
    // charge (`force = false`): one that compares an upstream release to what is installed
    // re-installs exactly when something moved, and one that can only ask whether the agent exists
    // reports nothing to do. Raising `SBX_UPGRADE` is the only thing that advances an agent whose
    // guard cannot tell — a checkout of a branch has no version to compare — and the way to
    // re-install over a guard that is wrong; the rule below says which runs raise it.
    if rolls(Part::InstallSteps) && !mode.applies() {
        // An install step records no version, so a dry run has nothing to compare for it and runs
        // none: it names the apps whose install step a real roll would run, so the report does not
        // read as though they were checked and found current.
        for line in provision_dry_run_summary(&cfg, only, &pal) {
            outln!("{line}");
        }
    } else if rolls(Part::InstallSteps) {
        // ONE rule for forcing, written once. Naming a single app is a request to re-install it,
        // not to poll it: the user who typed the name has already decided, and that is the same
        // reading the `provision` verb carries. So `sbx upgrade provision`, `sbx upgrade --app
        // <name>` and `sbx app upgrade <name>` all force, and only an unscoped `all` leaves each
        // step's own guard in charge — where forcing would mean a cage and a download per app
        // across the project.
        let force = what == "provision" || only.is_some();
        // Named BEFORE the cage is built, not reported after it: under a selector this step is the
        // one part of the run that costs a download, and it runs without a flag to gate it.
        if let Some(name) = only
            && cfg.apps.get(name).is_some_and(|a| !a.provisions.is_empty())
        {
            outln!("{}", install_step_notice(name, &cfg, &cwd, &pal));
        }
        ok &= sandbox::upgrade_provision_steps(&cwd, &cfg, &pal, only, force);
    }
    // Both closing notes speak of what this run replaced or left behind, and a dry run replaced
    // nothing.
    if mode.applies() {
        match closing_note(what, moved) {
            ClosingNote::StoreMoved => store_moved_hint(&cfg, only, moved, &pal),
            ClosingNote::None => {}
        }
        // A roll is what eventually supersedes a build. Point the user at `sbx gc --prune` when the
        // project's store is already holding superseded builds — cheap, filesystem-only, and silent
        // when there is nothing to reclaim (see the function).
        sandbox::superseded_reclaimable_hint(&layout, &cwd, &cfg, only, &pal);
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The closing note a run owes the reader, if any.
#[derive(Debug, PartialEq, Eq)]
enum ClosingNote {
    /// A channel that resolves through nix replaced a locked revision, so store paths moved and
    /// the homes built against them may hold a reference to a path that is gone.
    StoreMoved,
    /// Nothing to say — the common close.
    None,
}

/// Decide which note closes a run, from the target and whether a locked revision was replaced.
///
/// Pure, so the choice is unit-tested without nix — and the three cases are **mutually exclusive
/// by construction**, which is what keeps one run from printing two notes about the same apps.
///
/// The scope is bounded by which channels can report a move at all: [`upgrade_nix_channel`],
/// [`upgrade_mise_tools`] and [`upgrade_flake_packages`] are the three that return a [`Roll`], and
/// they are exactly the three the `StoreMoved` arm below names — plus `all`, which runs them.
fn closing_note(what: &str, moved: Moved) -> ClosingNote {
    match what {
        // The channel that runs the install steps has nothing to point at: it just ran them.
        "provision" => ClosingNote::None,
        // Named, not defaulted. These two resolve to nix store paths, so rolling one repoints a
        // path and a home that holds it is left dangling: `nix` rolls the channel, and `mise` rolls
        // the project's `nix:` tools (its engine moves nothing a home holds, and its `mise:`
        // packages are per-home downloads — the tools are what qualifies it). The rest are excluded
        // on their mechanism: `deb`, `appimage`, `tarball` and `binary` place their own
        // content-hashed artifacts, so none of them moves a path a home points into, and claiming
        // otherwise would be an unmeasured warning.
        //
        // The arm names only what [`TARGETS`] can carry. `flake` builds through `nix build` and
        // would belong here on its mechanism, but it stopped being a target, so naming it matched
        // nothing a caller could type and read as a coverage this function did not have.
        //
        // `all` is here because it runs both, and because it is the case the note is now most
        // worth printing for: `all` has just run the install steps with their own guards in charge,
        // and a guard that compares an upstream version cannot see that a store path moved under
        // the home it built. That is precisely what `sbx upgrade provision` is for.
        "nix" | "mise" | "all" if moved.any() => ClosingNote::StoreMoved,
        _ => ClosingNote::None,
    }
}

/// Resolve `<name>` to an app that can actually be rolled, or the refusal that says why it cannot.
///
/// Three refusals, and none is about a channel: the name matches no app, it matches one that never
/// launches, or one whose launch is refused. Split out because **two commands ask this same
/// question** — `sbx upgrade <target> --app <name>` and `sbx app upgrade <name>` — and a sentence
/// written twice is a sentence that drifts. `verb` is what precedes the colon, so each command
/// names itself.
///
/// What deliberately stays with the caller is the per-target half. It is a refusal only for
/// `sbx upgrade <target> --app`, where the user named a channel and the app does not ride it; for
/// `sbx app upgrade` the same fact is not an error at all — it is a channel that does not apply,
/// and the verb dispatches on the ones that do.
fn launchable_app<'a>(
    cfg: &'a config::Resolved,
    name: &str,
    verb: &str,
) -> Result<&'a config::ResolvedApp, String> {
    let Some(app) = cfg.apps.get(name) else {
        return Err(format!(
            "sbx: {verb}: no app named `{}` — `sbx app ls` lists the ones this project has.",
            crate::diag::visible(name)
        ));
    };
    // An app with no command never launches, so it equips nothing and installs nothing: rolling it
    // would build a cage to run no work. Reported apart from "declares none", which is about what
    // the app asks for rather than whether it can run at all.
    if app.cmd.is_empty() {
        return Err(format!(
            "sbx: {verb}: app `{name}` declares no command, so it never launches — there is \
             nothing in its cage to roll."
        ));
    }
    // An app whose launch is refused is not rolled either: its cage would run the installers
    // without the restriction that could not be applied.
    if !app.refusals.is_empty() {
        return Err(format!(
            "sbx: {verb}: app `{name}` cannot launch until this is fixed, so its cage is not \
             rolled: {}",
            app.refusals.join("; ")
        ));
    }
    Ok(app)
}

/// Why `--app <name>` selects no work for this target, or `None` when it selects some.
///
/// Three refusals, three answers, because an app can select nothing in three different ways and
/// only one of them is a typo. The first two come from [`launchable_app`], which the per-app verb
/// shares; the per-target arms below are this command's alone. Read from the resolved config, but for
/// the copies of the tools of `project` an app keeps, which are looked for in its pool when it reads
/// the project's.
pub(crate) fn app_selector_refusal(
    cfg: &config::Resolved,
    project: &Path,
    name: &str,
    what: &str,
    verb: &str,
) -> Option<String> {
    let app = match launchable_app(cfg, name, verb) {
        Ok(app) => app,
        Err(refusal) => return Some(refusal),
    };
    match what {
        "provision" if app.provisions.is_empty() => Some(format!(
            "sbx: {verb}: app `{name}` declares no install step — it rides a `[packages]` \
             backend, so `sbx upgrade --app {name}` advances it."
        )),
        "mise"
            if !declares_mise_package(cfg, app)
                && !sandbox::app_rolls_project_tools(cfg, project, name) =>
        {
            Some(format!(
                "sbx: {verb}: app `{name}` declares no `mise:` package and keeps no copy of the \
                 project's mise tools of its own — `sbx upgrade --app {name}` rolls the backends it \
                 does declare."
            ))
        }
        // The one target with no per-app unit at all, and structurally so: `ResolvedApp` carries no
        // `distro` field, so the distribution image is the project's and no app can name one of its
        // own. This is a different answer from the two above — they say "not this app", this one
        // says "not any app" — so it names the command without the selector rather than a narrower
        // one that would refuse in turn.
        "distro" => Some(format!(
            "sbx: {verb}: the distribution image is the project's — no app declares one, so there \
             is nothing for `--app {name}` to select. `sbx upgrade distro` rolls it."
        )),
        // The defaulted target, which is what `sbx upgrade --app <name>` and `sbx app upgrade
        // <name>` both resolve to. An app that declares nothing and installs nothing would
        // otherwise print a header, roll nothing and exit 0 — a clean report of work that never
        // existed. Measured over what a narrowed roll can reach: the app's own layer (its
        // `[packages]` and the bundles folded under it), its install steps, and the `mise:` set its
        // cage equips, which is the one of the three that folds the baseline in.
        "all"
            if app.packages.is_empty()
                && app.provisions.is_empty()
                && !declares_mise_package(cfg, app)
                && !sandbox::app_rolls_project_tools(cfg, project, name) =>
        {
            Some(format!(
                "sbx: {verb}: app `{name}` declares no packages and no install step — there is \
                 nothing of its own to advance. `sbx upgrade` rolls the project it launches in."
            ))
        }
        _ => None,
    }
}

/// Whether this app's cage equips any `mise:` package — its own or one the project baseline folds
/// in, since an app's cage equips both layers.
///
/// Asks the question the roll asks, of the set the roll sees: the **merged** one, through
/// `merge_app` itself. The two layers were tested separately, which is not how they meet — a
/// package is folded by *name*, so an app re-declaring a baseline `mise:` tool as `nix:` replaces
/// it, and asking each layer on its own still found the baseline's. The selector then accepted the
/// app, the roll equipped no mise package, and the run printed the "nothing rolled" these refusals
/// exist to replace with a reason.
///
/// A package an untrusted layer declared is withheld from the equip, so `mise_packages` (the
/// roll's own filter) is what decides, not the backend alone. The withheld ones are surfaced by
/// the roll's own warning either way.
fn declares_mise_package(cfg: &config::Resolved, app: &config::ResolvedApp) -> bool {
    let mut merged = cfg.clone();
    merged.merge_app(app.clone());
    !sandbox::mise_packages(&merged.packages).is_empty()
}

/// What the install step is about to cost, said before it is paid.
///
/// Naming one app runs the step without a flag to gate it, and FORCES it past its own guard, which
/// is only defensible if the reader is told what is starting: a cage and a download, not a lock
/// rewrite. So the line goes out *before* [`sandbox::upgrade_provision_steps`] rather than
/// describing it afterwards, and it names the narrower command for the times the packages are all
/// that was wanted.
///
/// "regardless of its guard" is load-bearing rather than decorative. An unscoped `sbx upgrade`
/// leaves each guard in charge, so a reader who has only ever run that one has been trained to
/// expect a cheap channel read; under a selector the same step installs whatever the guard would
/// have said, and this line is the only place that difference is visible before the download
/// starts.
///
/// The narrower command is named **only when it would work**. `sbx upgrade mise --app <name>`
/// refuses an app that declares no `mise:` package and keeps no copy of the project's own mise
/// tools, and for five of the shipped profiles the
/// install step is the whole of what advances them — offering an escape hatch there would send the
/// reader to a refusal, which is the failure this notice exists to remove, reintroduced one line
/// above the work.
///
/// Read from the resolved config as [`app_selector_refusal`] is, so the wording is pinned by a test
/// rather than by a reading of the code.
fn install_step_notice(
    name: &str,
    cfg: &config::Resolved,
    project: &Path,
    pal: &style::Palette,
) -> String {
    let (dim, r) = (pal.dim, pal.reset);
    let rolls_mise = cfg.apps.get(name).is_some_and(|app| {
        declares_mise_package(cfg, app) || sandbox::app_rolls_project_tools(cfg, project, name)
    });
    let cheaper = if rolls_mise {
        format!(" — `sbx upgrade mise --app {name}` rolls only its mise tools.")
    } else {
        ".".to_string()
    };
    style::prose(
        &format!(
            "  {dim}the install step below re-runs in {name}'s own cage regardless of its guard, \
             which downloads again{cheaper}{r}"
        ),
        pal,
    )
}

/// `sbx app upgrade <name>`: advance one app — every channel it rides, not a chosen one.
///
/// The same roll as `sbx upgrade --app <name>`, reached through [`run_upgrade`] with the target
/// defaulted to `all`. It exists as its own spelling because "advance this app" is the question a
/// user actually has, and answering it should not require knowing which backend the app's profile
/// declares.
///
/// It used to roll two channels and merely *name* the rest, on the ground that the other backends
/// rewrite a project-wide lock. That limit is gone: the roll takes a selector now, so a narrowed
/// run resolves only what the named app declares and leaves the lock's other entries — and its
/// prune — alone.
pub(crate) fn app_upgrade_cmd(args: &[OsString]) -> ExitCode {
    let (name, dry_run) = match crate::cli::one_name(
        args,
        &["app", "upgrade"],
        &["-n", "--dry-run"],
        "name an app",
    ) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    let mode = if dry_run {
        sandbox::RollMode::DryRun
    } else {
        sandbox::RollMode::Apply
    };
    run_upgrade("app upgrade", "all", None, Some(name), mode)
}

/// Whether this app's cage holds a `flake:` package the flake roll advances — whose paths a replaced
/// pin repoints, and no others. The project baseline's packages are in it too, the app's own folded
/// over them by name, as in [`declares_mise_package`].
///
/// Asked through [`sandbox::flake_packages`], which is the selection that roll itself makes, so an
/// inline flake (which it does not resolve) and a withheld one can never be named here. A second
/// reading of the same rule would be a second answer waiting to diverge from it.
fn declares_a_flake_package(cfg: &config::Resolved, name: &str) -> bool {
    let Some(app) = cfg.apps.get(name) else {
        return false;
    };
    let mut merged = cfg.clone();
    merged.merge_app(app.clone());
    !sandbox::flake_packages(&merged.packages).is_empty()
}

/// The launchable apps whose bundles carry an install step, named once and in a stable order.
///
/// One selector, so nothing that reasons about this set can disagree with anything else about which
/// apps ride an install step. It served two notes until `all` began running the steps itself, which
/// left the question "what did `all` leave out?" with no answer to give.
fn apps_with_install_steps(cfg: &config::Resolved) -> Vec<&str> {
    let mut apps: Vec<&str> = cfg
        .apps
        .iter()
        .filter(|(_, app)| !app.cmd.is_empty() && !app.provisions.is_empty())
        .map(|(name, _)| name.as_str())
        .collect();
    apps.sort_unstable();
    apps
}

/// What a dry run reports for the bundles' install steps, in place of running them.
///
/// An install step records no version: its guard answers only whether to install, and asking it
/// means running it in the app's cage. Nor is every step an installation: one installs the agent,
/// another rebuilds part of a `mise:` package, another writes a setting, so the line names the step
/// without calling it one or offering to re-run it. There is nothing to resolve and compare, and the
/// apps that carry one are named as not checked, which keeps the report from reading as though they
/// had been checked and found current. The selection is the roll's: [`apps_with_install_steps`],
/// narrowed by the `--app` selector and without the apps whose launch is refused, which the roll
/// leaves out.
///
/// Pure over the resolved config, so the wording is pinned by a test without a cage.
fn provision_dry_run_summary(
    cfg: &config::Resolved,
    only: Option<&str>,
    pal: &style::Palette,
) -> Vec<String> {
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut lines = vec![format!(
        "{h}{}{r}",
        sandbox::RollMode::DryRun.heading("bundle install steps")
    )];
    let apps: Vec<&str> = apps_with_install_steps(cfg)
        .into_iter()
        .filter(|name| only.is_none_or(|want| want == *name))
        .filter(|name| cfg.apps.get(*name).is_some_and(|a| a.refusals.is_empty()))
        .collect();
    if apps.is_empty() {
        lines.push(format!("  {dim}no install steps to run.{r}"));
        return lines;
    }
    for name in apps {
        lines.push(format!(
            "  {n}{name}{r}: {dim}carries an install step, which records no version — not \
             checked.{r}"
        ));
    }
    lines
}

/// What a roll that moved nix store paths did to the app homes built against them.
///
/// `nix`, `flake` and `mise` reach this — the three channels that resolve through `nix build`, so
/// rolling any of them **repoints store paths**, and a home holding a reference into the old path (a
/// virtualenv whose `bin/python` symlinks into the store, a build linked against a store library) is
/// left dangling. `mise` qualifies through the project's `nix:` tools, not through its engine (which
/// runs out of its own private home, so no app home holds a path into it) and not through its
/// `mise:` packages (per-home downloads inside a cage). The other channels are deliberately excluded
/// — `deb`/`appimage`/`tarball`/`binary` place their own content-hashed artifacts, so none of them
/// moves the paths a home points into, and claiming otherwise would be noise.
///
/// The question is what the roll invalidated, and it is one no guard inside a step can answer: a
/// guard comparing an upstream release sees nothing wrong with a home whose `bin/python` symlinks
/// into a store path that moved. So this note stands even after `all` has run the steps.
///
/// `only` is the roll's `--app` selector, and it narrows this the same way it narrowed the roll: a
/// roll that moved one app's store paths must not name the apps it left alone. Without it the note
/// would be right about the event and wrong about the subject — the same defect as the reserve
/// below, by inclusion instead of omission.
///
/// `moved` narrows it on the **second** axis, which a selector cannot reach: *what* was replaced.
/// An unscoped run rolls the global base lock, which no app resolves, so a base move alone names
/// nobody; a `flake:` pin repoints only the apps declaring one; the project's `nix:` tools are
/// equipped in every cage. Selecting on the event alone is what made an unscoped run name every
/// app carrying a step, including those whose every path stayed exactly where it was.
///
/// **Reserve, structural**: an app that installs from its own `cmd` rather than from a bundle's
/// install step cannot be named here, because it declares no step to select on. The shipped
/// catalogue has **two**: `open-design`, which clones and installs on every launch, and `aionui`,
/// which stages a runtime out of the store into its home. Neither is left broken — the work runs
/// inside the `cmd`, so it repairs itself exactly as a step does; what they lose is the notice.
/// And they lose all of it, not a name in a list: both consume the `opencode` bundle, which carries
/// no step, so their `provisions` is empty and this function returns `None` for a project holding
/// only them. In a project that also declares one of the bundles that *do* carry a step, the note
/// prints, names those, and omits these two; in a project that declares neither, the roll closes in
/// silence. The second outcome is the sharper statement of the same gap and the one to weigh
/// against the cost of closing it. What bounds that cost is per app, not shared: `aionui`'s guard
/// runs the staged binary, so a store move trips it and the restage announces itself on stderr,
/// leaving only the advance notice missing; `open-design`'s install is keyed on the checked-out
/// commit, which a store move does not change, and that key is right for what it guards, because
/// the tree it installs holds no store path of its own. What its home does hold is Corepack's
/// shims, which are symlinks into the store, and its `cmd` rewrites those on every launch after
/// dropping any the reclaimed revision left resolving nowhere. So on a store move it re-installs
/// nothing, repairs the one thing that moved, and says nothing about either.
///
/// That self-repair is a property of the guard each one writes, not of the shape: `aionui`'s guard
/// tested that the staged tree was *there* rather than that it *ran*, and skipped the repair for as
/// long as the tree existed. Widening this note to cover them would mean detecting staging inside a
/// shell string, which the config cannot do; what closes the gap is a declarative signal, not a
/// better guess. Both signals that would work move something a caller cannot: a field an app sets
/// to declare that its home holds store content, or a bundle of its own to host the step — which in
/// this catalogue means the namesake shape (a bundle's profile is thin and names only it, pinned in
/// `src/config/tests.rs`) that a consumer profile is precisely not.
fn store_moved_note(cfg: &config::Resolved, only: Option<&str>, moved: Moved) -> Option<String> {
    let reaches_them_all = moved.base_reaches_the_apps() || moved.project_tools;
    let apps: Vec<&str> = apps_with_install_steps(cfg)
        .into_iter()
        .filter(|name| only.is_none_or(|want| want == *name))
        .filter(|name| reaches_them_all || (moved.flake && declares_a_flake_package(cfg, name)))
        .collect();
    if apps.is_empty() {
        return None;
    }
    Some(format!(
        "the store paths moved: the install steps of {} build against them, so an app home may now \
         hold a reference to a path that is gone. Each repairs itself at its next launch — or now, \
         with `sbx upgrade provision`.",
        apps.join(", ")
    ))
}

/// Print [`store_moved_note`], when this roll has an app it applies to.
fn store_moved_hint(
    cfg: &config::Resolved,
    only: Option<&str>,
    moved: Moved,
    pal: &style::Palette,
) {
    let Some(note) = store_moved_note(cfg, only, moved) else {
        return;
    };
    let (dim, r) = (pal.dim, pal.reset);
    outln!("{}", style::prose(&format!("  {dim}{note}{r}"), pal));
}

/// The outcome of a roll: whether it succeeded, and whether it *replaced* a revision that was
/// already locked.
///
/// The two are independent, and only the second one invalidates anything. A roll that succeeds and
/// re-resolves to the revision already pinned moves no store path, so every home built against it
/// stays valid; a first-time pin creates paths rather than moving them, so no existing home can
/// hold a reference to what it replaced. Only a replacement can leave a home pointing at a path
/// that is gone.
struct Roll {
    ok: bool,
    moved: bool,
}

impl Roll {
    /// A roll that could not run: nothing succeeded, so nothing moved.
    const FAILED: Self = Self {
        ok: false,
        moved: false,
    };

    /// A roll with nothing to do: it succeeded, and moved nothing.
    const CLEAN: Self = Self {
        ok: true,
        moved: false,
    };
}

/// What a run replaced, kept apart by which homes each replacement reaches.
///
/// The three channels that resolve through `nix build` all repoint store paths, but not the same
/// ones, and folding them into a single flag is what leaves the closing note right about the event
/// and wrong about the subject. A base revision replaced in the **global** lock repoints nothing an
/// app home holds: an app that has its own lock never resolves that one, and an app that has none
/// is seeded from it at its next launch, which creates paths rather than moving them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Moved {
    /// Which lock carried the base-channel revision this run replaced, `None` when none was — read
    /// off the target that was rolled, so it can never disagree with what was chosen.
    base: Option<store::Scope>,
    /// A project `nix:` tool was repointed. Every cage equips the project's tools, app or not.
    project_tools: bool,
    /// A `flake:` pin in the project's lock was replaced, which repoints the paths of the apps
    /// declaring one, and of no others.
    flake: bool,
}

impl Moved {
    /// Whether this run replaced anything at all.
    fn any(self) -> bool {
        self.base.is_some() || self.project_tools || self.flake
    }

    /// Whether the base-channel revision this run replaced is one the project's apps resolve.
    ///
    /// A trusted project's pin is inherited by every app launched there. An app's own lock is
    /// reachable only under `--app`, which has already narrowed the note to that app. The global
    /// lock is what a cage naming no app resolves, and no app does. The engine's lock is never a
    /// base target, and its own revision reaches no app home — it runs out of a private home. A
    /// one-shot override's lock is one no roll reaches.
    fn base_reaches_the_apps(self) -> bool {
        match self.base {
            Some(store::Scope::Project | store::Scope::App) => true,
            Some(store::Scope::Global | store::Scope::Engine | store::Scope::Override) | None => {
                false
            }
        }
    }
}

/// Roll the nixpkgs channel the current directory tracks — a trusted project pin, else
/// the global channel — forcing a fresh resolution and rewriting that lock. Returns
/// whether it succeeded and whether it replaced a locked revision; the base and `[packages]`
/// download on the next launch.
///
/// `what` is the target the run was given: under `nix`, this channel is all of it.
#[allow(clippy::too_many_arguments)]
fn upgrade_nix_channel(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    what: &str,
    only: Option<&str>,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> (Roll, Option<store::Scope>) {
    let target = match sandbox::effective_lock_target(cwd, layout, cfg, only) {
        Ok(t) => t,
        Err(e) => {
            diag::error(&format!("sbx: cannot resolve the channel target: {e}"));
            return (Roll::FAILED, None);
        }
    };
    // `--app` asked for one app, and a trusted project pin outranks an app's own lock (the app
    // builds this project's declared packages too, so it has to be on the pinned revision). The
    // target that came back is therefore the *project's*, and refreshing it would roll the whole
    // project under a flag that reads "only this app". Refuse instead, and say where the decision
    // came from — read off the target, so this can never disagree with what was chosen. A run that
    // asked for more than this channel has the rest of the app to roll, and it does: there the pin
    // is a fact about the project to be told, not a failure.
    if only.is_some() && target.origin() == store::Origin::ProjectPin {
        if what != "nix" {
            diag::note(&format!(
                "this project pins nixpkgs ({}), and an app inherits that pin, so its base \
                 revision is the project's and stays where it is. `sbx upgrade nix` rolls it for \
                 the whole project.",
                target.source()
            ));
            return (Roll::CLEAN, None);
        }
        diag::error(&format!(
            "sbx: upgrade: this project pins nixpkgs ({}), and an app inherits that pin — so \
             there is no app-only revision to roll here. Run `sbx upgrade nix` to roll the pin \
             for the whole project, or launch the app from a directory that does not pin.",
            target.source()
        ));
        return (Roll::FAILED, None);
    }
    // Read what was locked BEFORE the roll, and read it across sources. `Upgrade::previous` cannot
    // answer this: it is scoped to the current source, so it reports `None` both for a first-ever
    // pin (nothing to invalidate) and for a changed pin (which repoints the store exactly like a
    // roll forward). Those two must not collapse — the second is precisely the case that leaves a
    // home holding a path that is gone.
    let before = target.previously_locked();
    let resolved = if mode.applies() {
        target.refresh(nix, layout)
    } else {
        target.peek(nix, layout)
    };
    let upgrade = match resolved {
        Ok(u) => u,
        Err(e) => {
            diag::error(&format!("sbx: cannot upgrade the nixpkgs channel: {e}"));
            return (Roll::FAILED, None);
        }
    };
    let moved = before.is_some_and(|prev| prev != upgrade.revision);
    for line in channel_upgrade_summary(
        mode,
        "nix channel",
        "channel",
        "the new base and tools download",
        target.origin().label(),
        &upgrade,
        pal,
    ) {
        outln!("{line}");
    }
    // The summary above reads as "the whole installation moved", and for an app pinned elsewhere
    // nothing did: the global lock is that app's seed, not its channel, and this roll left its
    // lock untouched by design. Name the count and the verb that advances one, so a roll that
    // deliberately skips them never looks like a roll that covered them.
    if target.scope() == store::Scope::Global
        && let Some(note) = own_pin_note(layout, cfg, &upgrade.revision)
    {
        let (dim, r) = (pal.dim, pal.reset);
        outln!("{}", style::prose(&format!("  {dim}{note}{r}"), pal));
    }
    (Roll { ok: true, moved }, Some(target.scope()))
}

/// The note a global roll owes about the apps it deliberately left behind, `None` when there are
/// none to name.
///
/// Returned rather than printed, so the wording is pinned by a test without nix — the shape the
/// channel summary and the store note already follow.
///
/// Counted from the locks on disk, because holding a pin is a fact about this installation and not
/// something a profile declares: an app is pinned the first time it launches, seeded from the
/// global lock, and stays on that revision until a roll names it. And counted only where the pin
/// is on ANOTHER revision: an app seeded at the one this roll just confirmed is already where
/// naming it would put it, so counting it would leave a healthy installation reading a standing
/// warning after every run.
fn own_pin_note(layout: &store::Layout, cfg: &config::Resolved, rolled: &str) -> Option<String> {
    let behind = cfg
        .apps
        .keys()
        .filter(|name| {
            store::LockTarget::app(layout, name, cfg.nixpkgs_global.as_deref())
                .ok()
                .and_then(|target| target.previously_locked())
                .is_some_and(|pinned| pinned != rolled)
        })
        .count();
    (behind > 0).then(|| {
        format!(
            "{behind} app(s) are pinned on another revision and not rolled here — \
             `sbx upgrade nix -a <name>` advances one."
        )
    })
}

/// Roll the declared distribution image: re-resolve its locator against the registry and rewrite
/// the lock, so the cage root advances only here.
///
/// Silent when no layer declared one, which is every cage on the hermetic nix userland: a channel
/// nothing selected has nothing to report, and `sbx upgrade` with no argument runs this alongside
/// the rest.
fn upgrade_distro(
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> bool {
    // Only a private registry needs one, so bubblewrap is resolved only when a credential was
    // declared: a roll of a public image must not fail on a host that cannot sandbox, and the
    // resolver needs bwrap solely to run a resolver plugin under least privilege.
    let Some(locator) = cfg.distro.as_deref() else {
        return true;
    };
    let lock = match sandbox::distro_lock_path(cwd, layout, cfg) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: cannot identify the project directory: {e}"));
            return false;
        }
    };
    let credential = if cfg.distro_auth.is_some() {
        let Some(bwrap) = store::resolve_bwrap(Some(layout)) else {
            diag::error(
                "sbx: the `distro` credential is resolved under bubblewrap, which is not usable here.",
            );
            return false;
        };
        match sandbox::distro::credential(cfg, cwd, &bwrap.path) {
            Ok(c) => c,
            Err(e) => {
                diag::error(&format!("sbx: {e}"));
                return false;
            }
        }
    } else {
        None
    };
    let rolled = match sandbox::distro::store::refresh(
        layout,
        locator,
        &cfg.distro_run,
        &lock,
        credential.as_deref(),
        mode,
    ) {
        Ok(r) => r,
        Err(e) => {
            diag::error(&sandbox::distro::failure(
                &format!("upgrade the `{locator}` image"),
                &e,
            ));
            return false;
        }
    };
    for line in distro_upgrade_summary(mode, cfg.distro_origin, &rolled, pal) {
        outln!("{line}");
    }
    true
}

/// Roll the mise engine: force a fresh resolution of its dedicated lock (the global
/// channel source, in `mise-engine.lock`) and rewrite it, so the engine advances
/// independently of the base channel that `sbx upgrade nix` rolls. Host-global and
/// present in every cage, so it rolls regardless of any project's trust — unlike the
/// project's `nix:` tools. Returns whether it succeeded; the new engine is provisioned
/// on the next launch.
fn upgrade_mise_engine(
    nix: &Path,
    layout: &store::Layout,
    cfg: &config::Resolved,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> bool {
    let target = store::LockTarget::engine(
        layout,
        cfg.mise_engine.as_deref(),
        cfg.nixpkgs_global.as_deref(),
    );
    let resolved = if mode.applies() {
        target.refresh(nix, layout)
    } else {
        target.peek(nix, layout)
    };
    let upgrade = match resolved {
        Ok(u) => u,
        Err(e) => {
            diag::error(&format!("sbx: cannot upgrade the mise engine: {e}"));
            return false;
        }
    };
    for line in channel_upgrade_summary(
        mode,
        "mise engine",
        "engine",
        "the new engine is provisioned",
        target.origin().label(),
        &upgrade,
        pal,
    ) {
        outln!("{line}");
    }
    true
}

/// Roll the project's `nix:` mise tools: re-resolve the floating pins against nixhub and
/// prune stale entries, rewriting the per-project resolution lock. Returns whether it
/// succeeded — a tool that fails to re-resolve keeps its prior pin and makes this `false`,
/// but never aborts the others — and whether any tool actually rolled, since these resolve
/// to store paths exactly as the channel does. Trusted-only, mirroring how the tools are
/// provisioned: an untrusted project's tools are never locked, so there is nothing to roll.
fn upgrade_mise_tools(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> Roll {
    let Some(mise) = &cfg.mise else {
        for line in upgrade_tools_summary(mode, &[], pal) {
            outln!("{line}");
        }
        return Roll::CLEAN;
    };
    if mise.state != trust::TrustState::Trusted {
        diag::warn(&format!(
            "mise file `{}` withheld ({}): its `nix:` tools are not rolled",
            mise.name,
            config::untrusted_reason(mise.state)
        ));
        return Roll::CLEAN;
    }
    let outcomes = match sandbox::upgrade_tools(
        nix,
        layout,
        cwd,
        &mise.files,
        &sandbox::current_system(),
        mode,
    ) {
        Ok(o) => o,
        Err(e) => {
            diag::error(&format!("sbx: cannot roll the mise tools: {e}"));
            return Roll::FAILED;
        }
    };
    for line in upgrade_tools_summary(mode, &outcomes, pal) {
        outln!("{line}");
    }
    Roll {
        ok: !outcomes.iter().any(|o| {
            matches!(
                o,
                sandbox::ToolUpgrade::Failed { .. } | sandbox::ToolUpgrade::Unread { .. }
            )
        }),
        // Same rule as the other two: only a version that *replaced* a locked one repoints a
        // path. A first pin creates one, and an unchanged request keeps the one already there.
        moved: outcomes
            .iter()
            .any(|o| matches!(o, sandbox::ToolUpgrade::Rolled { .. })),
    }
}

/// The human-readable summary of a mise tools roll: one line per declared tool (rolled,
/// unchanged, newly pinned, or failed), the entries pruned, and any token sbx does not
/// handle. Pure, so every outcome is unit-tested without invoking nix.
fn upgrade_tools_summary(
    mode: sandbox::RollMode,
    outcomes: &[sandbox::ToolUpgrade],
    pal: &style::Palette,
) -> Vec<String> {
    use sandbox::ToolUpgrade::*;
    let (h, n, ok, warn, err, dim, r) = (
        pal.head, pal.name, pal.ok, pal.warn, pal.err, pal.dim, pal.reset,
    );
    let mut lines = vec![format!("{h}{}{r}", mode.heading("mise tools"))];
    if outcomes.is_empty() {
        lines.push(format!("  {dim}no nix: tools to roll.{r}"));
        return lines;
    }
    for outcome in outcomes {
        lines.push(match outcome {
            Unchanged { pkg, version, .. } => {
                format!("  {n}nix:{pkg}{r}: {n}{version}{r} — {dim}unchanged.{r}")
            }
            Rolled { pkg, from, to, .. } => format!(
                "  {n}nix:{pkg}{r}: {n}{from}{r} → {n}{to}{r} — {ok}{}{r}",
                mode.says("rolled forward.", "would roll forward.")
            ),
            Pinned { pkg, version, .. } => format!(
                "  {n}nix:{pkg}{r}: {n}{version}{r} — {ok}{}{r}",
                mode.says("newly pinned.", "would be pinned.")
            ),
            Failed {
                pkg, error, kept, ..
            } => {
                // nix's own report, and past its `error:` line the endpoint's response body: one
                // line, with nothing in it that drives the terminal.
                let error = diag::one_line(error);
                match kept {
                    Some(v) => format!(
                        "  {n}nix:{pkg}{r}: {err}re-resolve failed{r}, kept {n}{v}{r} — {error}"
                    ),
                    None => format!("  {n}nix:{pkg}{r}: {err}re-resolve failed{r} — {error}"),
                }
            }
            Pruned { pkg, request } => format!(
                "  {n}nix:{pkg}{r} ({request}): {dim}{} (no longer declared).{r}",
                mode.says("removed from the lock", "would be removed from the lock")
            ),
            // One of the fixed names sbx reads mise files under (`trust::MISE_CONFIG_NAMES`), or one
            // the project lists (`mise_files`), which may reorder a line.
            Unread { file } => format!(
                "  {n}{}{r}: {err}cannot be read as a mise file{r} — {}",
                diag::visible(file),
                mode.says(
                    "no pin was pruned, since what it declares is unknown.",
                    "no pin would be pruned, since what it declares is unknown."
                )
            ),
            Ignored {
                token,
                mise_managed,
            } => {
                // A `[tools]` key, which the mise file spells in full, a quoted TOML key being any
                // string: each control and reordering character becomes a space, the rule the
                // launch applies when it names the same tokens.
                let token = crate::sandbox::sanitize(token);
                if *mise_managed {
                    format!("  {n}{token}{r}: {dim}equipped in-cage by mise — not rolled here.{r}")
                } else {
                    format!("  {n}{token}{r}: {warn}malformed nix: token{r} — cannot resolve.")
                }
            }
        });
    }
    lines
}

/// Roll the project's and its apps' `flake:` `[packages]`: re-resolve each declared reference to
/// its current immutable revision and rewrite the per-project flake lock (pinning, rolling, and
/// pruning). Returns whether it succeeded — a reference that fails to re-resolve keeps its prior
/// pin and makes this `false`, but never aborts the others. Trusted-only, like the `nix:` tools:
/// an untrusted project's flake reference is never collected, so there is nothing to roll. Needs
/// nix (to resolve) but not the sandbox boundary — the new pin builds in-cage at the next launch.
fn upgrade_flake_packages(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    only: Option<&str>,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> Roll {
    let outcomes = match sandbox::upgrade_flake(nix, layout, cwd, cfg, only, mode) {
        Ok(o) => o,
        Err(e) => {
            diag::error(&format!("sbx: cannot roll the flake packages: {e}"));
            return Roll::FAILED;
        }
    };
    for line in flake_upgrade_summary(
        mode,
        &outcomes,
        sandbox::withheld_flake_packages(cfg, only),
        pal,
    ) {
        outln!("{line}");
    }
    Roll {
        ok: !outcomes
            .iter()
            .any(|o| matches!(o, sandbox::FlakeUpgrade::Failed { .. })),
        // Only `Rolled` replaces a revision. `Pinned` is a first pin (nothing existed to
        // supersede), `Unchanged` re-resolved to the same revision, and `Pruned` drops a reference
        // the config no longer declares — none of the three moves a path a home already holds.
        moved: outcomes
            .iter()
            .any(|o| matches!(o, sandbox::FlakeUpgrade::Rolled { .. })),
    }
}

/// The human-readable summary of a flake roll: one line per declared reference (newly pinned,
/// rolled, unchanged, or failed) plus the entries pruned, and a note for any reference withheld
/// for being untrusted (so an untrusted project does not read as "none declared" — parity with
/// the `nix:` tools path). Pure, so every outcome is unit-tested without invoking nix.
fn flake_upgrade_summary(
    mode: sandbox::RollMode,
    outcomes: &[sandbox::FlakeUpgrade],
    withheld: usize,
    pal: &style::Palette,
) -> Vec<String> {
    use sandbox::FlakeUpgrade::*;
    let (h, n, ok, warn, err, dim, r) = (
        pal.head, pal.name, pal.ok, pal.warn, pal.err, pal.dim, pal.reset,
    );
    let mut lines = vec![format!("{h}{}{r}", mode.heading("flake packages"))];
    let withheld_note = || {
        style::prose(
            &format!(
                "  {warn}{withheld} flake: package(s) withheld (untrusted){r} — not rolled; \
                 run `sbx trust`."
            ),
            pal,
        )
    };
    if outcomes.is_empty() {
        lines.push(if withheld > 0 {
            withheld_note()
        } else {
            format!("  {dim}no flake: packages to roll.{r}")
        });
        return lines;
    }
    for outcome in outcomes {
        lines.push(match outcome {
            Unchanged { reference, rev } => format!(
                "  {n}flake:{reference}{r}: {n}{}{r} — {dim}unchanged.{r}",
                short_rev(rev)
            ),
            Rolled {
                reference,
                from,
                to,
            } => format!(
                "  {n}flake:{reference}{r}: {n}{}{r} → {n}{}{r} — {ok}{}{r}",
                short_rev(from),
                short_rev(to),
                mode.says("rolled forward.", "would roll forward.")
            ),
            Pinned { reference, rev } => format!(
                "  {n}flake:{reference}{r}: {n}{}{r} — {ok}{}{r}",
                short_rev(rev),
                mode.says("newly pinned.", "would be pinned.")
            ),
            // Written out: a reference no longer declared is a key read from the lock, held only
            // to `is_locked_ref`, which lets a line separator, a C1 control and a bidi override
            // through.
            Pruned { reference } => format!(
                "  {n}flake:{}{r}: {dim}{} (no longer declared).{r}",
                diag::visible(reference),
                mode.says("removed from the lock", "would be removed from the lock")
            ),
            Failed {
                reference,
                error,
                kept,
            } => {
                // Whichever step failed, and whether or not it folded its own report: one line,
                // with nothing in it that drives the terminal.
                let error = diag::one_line(error);
                match kept {
                    Some(rev) => format!(
                        "  {n}flake:{reference}{r}: {err}re-resolve failed{r}, kept {n}{}{r} — \
                         {error}",
                        short_rev(rev)
                    ),
                    None => {
                        format!("  {n}flake:{reference}{r}: {err}re-resolve failed{r} — {error}")
                    }
                }
            }
        });
    }
    if withheld > 0 {
        lines.push(withheld_note());
    }
    lines
}

/// Roll the project's and apps' `deb:` `[packages]`: re-resolve each `.deb` URL to its current
/// content hash and rewrite the per-project deb lock (the new hash builds host-side at the next
/// launch), like the `nix:` tools and `flake:` packages. Returns whether every reference re-resolved.
fn upgrade_deb_packages(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    only: Option<&str>,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> bool {
    let outcomes = match sandbox::upgrade_deb(nix, layout, cwd, cfg, only, mode) {
        Ok(o) => o,
        Err(e) => {
            diag::error(&format!("sbx: cannot roll the deb packages: {e}"));
            return false;
        }
    };
    for line in prebuilt_upgrade_summary(
        mode,
        "deb",
        &outcomes,
        sandbox::withheld_deb_packages(cfg, only),
        pal,
    ) {
        outln!("{line}");
    }
    !outcomes
        .iter()
        .any(|o| matches!(o, sandbox::DebUpgrade::Failed { .. }))
}

/// A short, recognisable form of an SRI content hash for display (`sha256-<base64>` → the first
/// few base64 characters), the deb analogue of a short git revision.
fn short_hash(hash: &str) -> &str {
    let body = hash.strip_prefix("sha256-").unwrap_or(hash);
    &body[..body.len().min(8)]
}

/// The human-readable summary of a prebuilt roll, shared by the three backends that pin a URL to a
/// content hash — `deb:`, `appimage:` and `tarball:`, whose outcomes are one and the same type. One
/// line per declared URL (newly pinned, rolled, unchanged, or failed) plus the entries pruned, and a
/// note for any reference withheld for being untrusted (so an untrusted project does not read as
/// "none declared"). `kind` is the backend's own word and the only thing that separates the three
/// reports: it names the heading, the token each line carries, and both notes — the same way
/// `channel_upgrade_summary` below is told its heading rather than being written twice. Pure, so
/// every outcome is unit-tested without invoking nix.
fn prebuilt_upgrade_summary(
    mode: sandbox::RollMode,
    kind: &str,
    outcomes: &[sandbox::PrebuiltUpgrade],
    withheld: usize,
    pal: &style::Palette,
) -> Vec<String> {
    use sandbox::PrebuiltUpgrade::*;
    let (h, n, ok, warn, err, dim, r) = (
        pal.head, pal.name, pal.ok, pal.warn, pal.err, pal.dim, pal.reset,
    );
    let mut lines = vec![format!(
        "{h}{}{r}",
        mode.heading(&format!("{kind} packages"))
    )];
    let withheld_note = || {
        style::prose(
            &format!(
                "  {warn}{withheld} {kind}: package(s) withheld (untrusted){r} — not rolled; \
                 run `sbx trust`."
            ),
            pal,
        )
    };
    if outcomes.is_empty() {
        lines.push(if withheld > 0 {
            withheld_note()
        } else {
            format!("  {dim}no {kind}: packages to roll.{r}")
        });
        return lines;
    }
    // Two resolvers of one name are two entries of the lock, told apart by the digest of their
    // command: it is written only where the name alone would give two lines one subject.
    let shown = |key: &str| {
        let name = sandbox::shown_prebuilt_key(key);
        let shared = outcomes
            .iter()
            .filter(|o| sandbox::shown_prebuilt_key(o.key()) == name)
            .count()
            > 1;
        // Written out: an entry no longer declared is a key read from the lock, held to no
        // grammar but the line it sits on.
        diag::visible(if shared { key } else { name })
    };
    for outcome in outcomes {
        let key = shown(outcome.key());
        lines.push(match outcome {
            Unchanged { hash, .. } => format!(
                "  {n}{kind}:{key}{r}: {n}{}{r} — {dim}unchanged.{r}",
                short_hash(hash)
            ),
            Rolled { from, to, .. } => format!(
                "  {n}{kind}:{key}{r}: {n}{}{r} → {n}{}{r} — {ok}{}{r}",
                short_hash(from),
                short_hash(to),
                mode.says("rolled forward.", "would roll forward.")
            ),
            Pinned { hash, .. } => format!(
                "  {n}{kind}:{key}{r}: {n}{}{r} — {ok}{}{r}",
                short_hash(hash),
                mode.says("newly pinned.", "would be pinned.")
            ),
            Pruned { .. } => format!(
                "  {n}{kind}:{key}{r}: {dim}{} (no longer declared).{r}",
                mode.says("removed from the lock", "would be removed from the lock")
            ),
            // The three below come out of a dry run only, which downloads nothing and so knows a
            // URL but never the hash of what it serves. The URLs are a remote server's answer (a
            // release asset, an apt index entry), so they are sanitised before they reach the
            // terminal.
            Moved { from, to, .. } => format!(
                "  {n}{kind}:{key}{r}: {n}{}{r} → {n}{}{r} — {ok}would roll forward{r} {dim}(the \
                 new content is hashed when it is downloaded).{r}",
                sandbox::sanitize(from),
                sandbox::sanitize(to)
            ),
            Unverified { .. } => format!(
                "  {n}{kind}:{key}{r}: {dim}same URL — whether its content changed is only known \
                 by downloading it.{r}"
            ),
            NotChecked { why, .. } => {
                format!("  {n}{kind}:{key}{r}: {dim}not checked — {why}.{r}")
            }
            Unpinned { source, .. } => format!(
                "  {n}{kind}:{key}{r}: {dim}not pinned yet — would pin{r} {n}{}{r}{dim}.{r}",
                sandbox::sanitize(source)
            ),
            Failed { error, .. } => {
                // A resolve command's or nix's report, the latter carrying the endpoint's response
                // body: one line, with nothing in it that drives the terminal.
                let error = diag::one_line(error);
                format!("  {n}{kind}:{key}{r}: {err}re-resolve failed{r} — {error}")
            }
        });
    }
    if withheld > 0 {
        lines.push(withheld_note());
    }
    lines
}

/// Roll the project's and apps' `appimage:` `[packages]` — the `deb:` twin, re-resolving each
/// `.AppImage` URL to its current content hash and rewriting the per-project appimage lock. Returns
/// whether every reference re-resolved.
fn upgrade_appimage_packages(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    only: Option<&str>,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> bool {
    let outcomes = match sandbox::upgrade_appimage(nix, layout, cwd, cfg, only, mode) {
        Ok(o) => o,
        Err(e) => {
            diag::error(&format!("sbx: cannot roll the appimage packages: {e}"));
            return false;
        }
    };
    for line in prebuilt_upgrade_summary(
        mode,
        "appimage",
        &outcomes,
        sandbox::withheld_appimage_packages(cfg, only),
        pal,
    ) {
        outln!("{line}");
    }
    !outcomes
        .iter()
        .any(|o| matches!(o, sandbox::AppImageUpgrade::Failed { .. }))
}

/// Roll the project's and apps' `binary:` `[packages]` — the `tarball:` twin for a download that is
/// the program itself, re-resolving each URL to its current content hash and rewriting the
/// per-project binary lock. Returns whether every reference re-resolved.
fn upgrade_binary_packages(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    only: Option<&str>,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> bool {
    let outcomes = match sandbox::upgrade_binary(nix, layout, cwd, cfg, only, mode) {
        Ok(o) => o,
        Err(e) => {
            diag::error(&format!("sbx: cannot roll the binary packages: {e}"));
            return false;
        }
    };
    for line in prebuilt_upgrade_summary(
        mode,
        "binary",
        &outcomes,
        sandbox::withheld_binary_packages(cfg, only),
        pal,
    ) {
        outln!("{line}");
    }
    !outcomes
        .iter()
        .any(|o| matches!(o, sandbox::BinaryUpgrade::Failed { .. }))
}

/// Roll the project's and apps' `tarball:` `[packages]` — the `deb:` twin, re-resolving each archive
/// URL to its current content hash and rewriting the per-project tarball lock. Returns whether every
/// reference re-resolved.
fn upgrade_tarball_packages(
    nix: &Path,
    layout: &store::Layout,
    cwd: &Path,
    cfg: &config::Resolved,
    only: Option<&str>,
    mode: sandbox::RollMode,
    pal: &style::Palette,
) -> bool {
    let outcomes = match sandbox::upgrade_tarball(nix, layout, cwd, cfg, only, mode) {
        Ok(o) => o,
        Err(e) => {
            diag::error(&format!("sbx: cannot roll the tarball packages: {e}"));
            return false;
        }
    };
    for line in prebuilt_upgrade_summary(
        mode,
        "tarball",
        &outcomes,
        sandbox::withheld_tarball_packages(cfg, only),
        pal,
    ) {
        outln!("{line}");
    }
    !outcomes
        .iter()
        .any(|o| matches!(o, sandbox::TarballUpgrade::Failed { .. }))
}

/// The human-readable summary of a channel-style roll (the nix channel or the mise
/// engine): the `heading`, the source under its `item` word (channel/engine) and where it
/// came from, then what changed — a first resolution, an unchanged channel, a fixed
/// revision that cannot roll, or a roll-forward — naming what `downloads`/re-provisions on
/// the next launch. Pure, so every outcome is unit-tested without invoking nix.
fn channel_upgrade_summary(
    mode: sandbox::RollMode,
    heading: &str,
    item: &str,
    downloads: &str,
    origin: &str,
    up: &store::Upgrade,
    pal: &style::Palette,
) -> Vec<String> {
    let (h, n, ok, dim, r) = (pal.head, pal.name, pal.ok, pal.dim, pal.reset);
    let mut lines = vec![
        format!("{h}{}{r}", mode.heading(heading)),
        format!("  {item}: {n}{}{r}  ({dim}{origin}{r})", up.source),
    ];
    let outcome = match &up.previous {
        None => format!(
            "  {} {n}{}{r} {ok}(first pin){r} — {downloads} on the next launch.",
            mode.says("resolved to", "would resolve to"),
            short_rev(&up.revision)
        ),
        Some(prev) if prev == &up.revision && store::is_pinned_revision(&up.source) => format!(
            "  pinned to a fixed revision {n}{}{r} — {dim}nothing to roll.{r}",
            short_rev(&up.revision)
        ),
        Some(prev) if prev == &up.revision => format!(
            "  already at the latest revision {n}{}{r} — {dim}nothing to do.{r}",
            short_rev(&up.revision)
        ),
        Some(prev) => format!(
            "  {ok}{}{r} {n}{}{r} → {n}{}{r} — {downloads} on the next launch.",
            mode.says("rolled forward", "would roll forward"),
            short_rev(prev),
            short_rev(&up.revision)
        ),
    };
    lines.push(outcome);
    lines
}

/// The four outcomes a distribution roll can have, in the wording the channel rolls use.
///
/// Written out rather than routed through [`channel_upgrade_summary`], which reads a
/// [`store::Upgrade`] and decides "pinned, nothing to roll" by asking whether the *source* is a
/// 40-hex nixpkgs revision. A digest locator is pinned by a different grammar, so sharing that
/// function would mean teaching it a second one — and the branch that matters here (a digest
/// resolving to itself) would silently take the wrong arm.
fn distro_upgrade_summary(
    mode: sandbox::RollMode,
    origin: config::Provenance,
    rolled: &sandbox::distro::store::Rolled,
    pal: &style::Palette,
) -> Vec<String> {
    let (h, n, ok, dim, r) = (pal.head, pal.name, pal.ok, pal.dim, pal.reset);
    let origin = match origin {
        config::Provenance::Project => "project",
        config::Provenance::Global => "global",
        config::Provenance::Override => "override",
        config::Provenance::Default => "default",
    };
    let pinned = crate::sandbox::distro::reference::parse(&rolled.locator).is_some_and(|i| {
        matches!(
            i.reference,
            crate::sandbox::distro::reference::Reference::Digest(_)
        )
    });
    let short = |key: &str| {
        short_rev(
            key.trim_start_matches(crate::sandbox::distro::store::DERIVED_PREFIX)
                .trim_start_matches("sha256:"),
        )
        .to_string()
    };
    let now = short(&rolled.key);
    let derived = rolled.key != rolled.base;
    let noun = if derived { "userland" } else { "image" };
    // Written out where it is named: the key a roll moved from is the lock's second line, held to
    // no grammar.
    let outcome = match &rolled.previous {
        None => format!(
            "  {} {n}{now}{r} {ok}(first pin){r} — the {noun} is built on the next launch.",
            mode.says("resolved to", "would resolve to")
        ),
        Some(prev) if prev == &rolled.key && pinned && !derived => {
            format!("  pinned to a fixed digest {n}{now}{r} — {dim}nothing to roll.{r}")
        }
        Some(prev) if prev == &rolled.key => {
            format!("  already at {n}{now}{r} — {dim}nothing to do.{r}")
        }
        // A derived userland changed for one of two reasons, and saying which is the whole value of
        // the line: the base moved under the same commands, or the commands were edited.
        Some(prev) if derived => {
            let why = match &rolled.previous_base {
                Some(before) if before != &rolled.base => format!(
                    "the base moved {n}{}{r} → {n}{}{r}",
                    short(before),
                    short(&rolled.base)
                ),
                Some(_) => format!("{n}run{r} changed"),
                None => "the base it was built from is no longer recorded".to_string(),
            };
            format!(
                "  {ok}{}{r} {n}{}{r} → {n}{now}{r} ({why}) — built on the next launch.",
                mode.says("rebuilt", "would rebuild"),
                diag::visible(&short(prev))
            )
        }
        Some(prev) => format!(
            "  {ok}{}{r} {n}{}{r} → {n}{now}{r} — the {noun} is unpacked on the next launch.",
            mode.says("rolled forward", "would roll forward"),
            diag::visible(&short(prev))
        ),
    };
    vec![
        format!("{h}{}{r}", mode.heading("distribution image")),
        format!("  image: {n}{}{r}  ({dim}{origin}{r})", rolled.locator),
        outcome,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_defaults_to_all_with_no_args() {
        assert_eq!(
            parse_upgrade_args(&[]),
            ParsedArgs::Run {
                what: "all",
                project: None,
                app: None,
                mode: sandbox::RollMode::Apply,
            }
        );
    }

    /// Which parts each layer set aside holds back: the engine follows the global config alone, the
    /// project's `nix:` tools the project alone, the channel and the image either unless the project
    /// answers for itself, and the rest both.
    #[test]
    fn a_layer_set_aside_holds_back_the_parts_it_decides() {
        let rolled = |global: bool, project: bool, own: bool| {
            let mut cfg = crate::testutil::resolved_channels(None, None);
            let aside = [
                (global, "the global config exists but cannot be read: x"),
                (project, "the project config exists but cannot be read: x"),
            ];
            cfg.refusals = aside
                .into_iter()
                .filter(|(is, _)| *is)
                .map(|(_, why)| why.to_string())
                .collect();
            if own {
                cfg.nixpkgs_project = Some("nixos-25.05".into());
                cfg.distro_origin = config::Provenance::Project;
            }
            let free = Part::ALL.into_iter().filter(|part| !part.undecided(&cfg));
            free.collect::<Vec<_>>()
        };
        assert_eq!(
            rolled(false, false, false),
            Part::ALL,
            "nothing is set aside"
        );
        assert_eq!(rolled(true, false, false), [Part::NixTools]);
        assert_eq!(
            rolled(true, false, true),
            [Part::NixChannel, Part::NixTools, Part::Distro],
            "the project answers for its own channel and image"
        );
        assert_eq!(rolled(false, true, false), [Part::MiseEngine]);
        assert_eq!(rolled(false, true, true), [Part::MiseEngine]);
        assert!(rolled(true, true, false).is_empty());
    }

    /// What each target does, whole and narrowed to one app.
    #[test]
    fn each_target_asks_for_its_own_parts() {
        let asked = |what: &str, narrowed: bool| {
            let parts = Part::ALL.into_iter();
            parts
                .filter(|part| part.asked_for(what, narrowed))
                .collect::<Vec<_>>()
        };
        let project_wide = [Part::MiseEngine, Part::NixTools, Part::Distro];
        assert_eq!(asked("all", false), Part::ALL);
        for what in ["all", "nix", "mise", "distro", "provision"] {
            let mut kept = asked(what, false);
            kept.retain(|part| !project_wide.contains(part));
            assert_eq!(asked(what, true), kept, "{what}, narrowed");
        }
        assert_eq!(asked("nix", false), [Part::NixChannel]);
        assert_eq!(asked("distro", false), [Part::Distro]);
        assert_eq!(asked("provision", false), [Part::InstallSteps]);
        assert_eq!(
            asked("mise", false),
            [
                Part::MiseEngine,
                Part::NixTools,
                Part::MisePackages,
                Part::ProjectTools
            ]
        );
    }

    /// The digest a lock records, in the shape `refresh` hands back.
    fn rolled(
        locator: &str,
        digest: &str,
        previous: Option<&str>,
    ) -> sandbox::distro::store::Rolled {
        let full = |c: &str| format!("sha256:{}", c.repeat(64 / c.len()));
        sandbox::distro::store::Rolled {
            locator: locator.to_string(),
            key: full(digest),
            previous: previous.map(full),
            base: full(digest),
            previous_base: previous.map(full),
        }
    }

    #[test]
    fn a_distribution_roll_reports_its_four_outcomes_apart() {
        let pal = style::Palette::plain();
        let tag = "oci:docker.io/library/debian:10";
        let pin = "oci:docker.io/library/debian@sha256:".to_string() + &"a".repeat(64);

        let first = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Global,
            &rolled(tag, "a", None),
            &pal,
        );
        assert!(first[2].contains("(first pin)"), "{first:?}");
        assert!(first[1].contains("(global)"), "{first:?}");

        let moved = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Project,
            &rolled(tag, "b", Some("a")),
            &pal,
        );
        assert!(moved[2].contains("rolled forward"), "{moved:?}");
        assert!(
            moved[2].contains("aaaaaaa") && moved[2].contains("bbbbbbb"),
            "{moved:?}"
        );
        assert!(moved[1].contains("(project)"), "{moved:?}");

        let still = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Global,
            &rolled(tag, "a", Some("a")),
            &pal,
        );
        assert!(still[2].contains("already at"), "{still:?}");

        // A locator that names a digest resolves to itself, and says so in the word a pin earns
        // rather than in the word a tag that did not move earns.
        let pinned = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Global,
            &rolled(&pin, "a", Some("a")),
            &pal,
        );
        assert!(pinned[2].contains("pinned to a fixed digest"), "{pinned:?}");
    }

    /// What a roll reads back from a lock and names is written out: a flake reference no longer
    /// declared is a key held only to `is_locked_ref`, which lets a line separator, a C1 control
    /// and a bidi override through; a prebuilt locator no longer declared is a key held to no
    /// grammar but the line it sits on; the key a distribution roll moved from is the lock's second
    /// line, held to none. One row per line that names such a value, each with a phrase only that
    /// line prints.
    #[test]
    fn what_a_roll_reads_back_from_a_lock_is_written_out() {
        let pal = style::Palette::plain();
        let mode = sandbox::RollMode::Apply;
        let raw = ['\u{1b}', '\u{2028}', '\u{9b}', '\u{202e}'];
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        // Seven characters, the cut `short` makes.
        let moved_from = "\u{1b}[31m\u{2028}x";
        let distro = |key: String, base: String| sandbox::distro::store::Rolled {
            locator: "oci:docker.io/library/debian:12".to_string(),
            key,
            previous: Some(moved_from.to_string()),
            base,
            previous_base: None,
        };
        let rows = [
            (
                "a flake reference",
                flake_upgrade_summary(
                    mode,
                    &[sandbox::FlakeUpgrade::Pruned {
                        reference: "github:o/r\u{2028}sbx:forged\u{9b}31m\u{202e}".into(),
                    }],
                    0,
                    &pal,
                ),
                "github:o/r\\u{2028}sbx:forged\\x9b31m\\u{202e}: removed from the lock",
            ),
            (
                "a prebuilt locator",
                prebuilt_upgrade_summary(
                    mode,
                    "deb",
                    &[sandbox::PrebuiltUpgrade::Pruned {
                        url: "https://e.test/o\u{1b}[31m\u{2028}sbx: note: forged".into(),
                    }],
                    0,
                    &pal,
                ),
                "https://e.test/o\\x1b[31m\\u{2028}sbx: note: forged: removed from the lock",
            ),
            (
                "the image a roll moved from",
                distro_upgrade_summary(
                    mode,
                    config::Provenance::Project,
                    &distro(digest("b"), digest("b")),
                    &pal,
                ),
                "rolled forward \\x1b[31m\\u{2028}x →",
            ),
            (
                "the userland a roll rebuilt from",
                distro_upgrade_summary(
                    mode,
                    config::Provenance::Project,
                    &distro(
                        format!(
                            "{}{}",
                            sandbox::distro::store::DERIVED_PREFIX,
                            "c".repeat(64)
                        ),
                        digest("b"),
                    ),
                    &pal,
                ),
                "rebuilt \\x1b[31m\\u{2028}x →",
            ),
        ];
        let failed: Vec<_> = rows
            .iter()
            .filter(|(_, lines, shown)| {
                !lines.iter().any(|line| line.contains(shown))
                    || lines.iter().any(|line| line.contains(raw))
            })
            .map(|(what, lines, _)| (what, lines))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn a_derived_userland_says_whether_the_base_moved_or_the_commands_did() {
        // The only question a roll is asked, and the two answers are different work for the reader:
        // a base that moved is upstream's doing, an edited `run` is theirs.
        let pal = style::Palette::plain();
        let tag = "oci:docker.io/library/debian:10";
        let full = |c: &str| format!("sha256:{}", c.repeat(64 / c.len()));
        let derived = |c: &str| format!("derived:sha256:{}", c.repeat(64 / c.len()));

        let base_moved = sandbox::distro::store::Rolled {
            locator: tag.to_string(),
            key: derived("d"),
            previous: Some(derived("c")),
            base: full("b"),
            previous_base: Some(full("a")),
        };
        let out = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Global,
            &base_moved,
            &pal,
        );
        assert!(out[2].contains("rebuilt"), "{out:?}");
        assert!(out[2].contains("the base moved"), "{out:?}");
        assert!(
            out[2].contains("aaaaaaa") && out[2].contains("bbbbbbb"),
            "{out:?}"
        );

        let run_changed = sandbox::distro::store::Rolled {
            locator: tag.to_string(),
            key: derived("d"),
            previous: Some(derived("c")),
            base: full("a"),
            previous_base: Some(full("a")),
        };
        let out = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Project,
            &run_changed,
            &pal,
        );
        assert!(out[2].contains("rebuilt"), "{out:?}");
        assert!(out[2].contains("run"), "{out:?}");
        assert!(!out[2].contains("the base moved"), "{out:?}");

        // A derived userland that has not changed says so without claiming a pin: the locator is a
        // tag, and what pins the result is the commands as much as the digest.
        let same = sandbox::distro::store::Rolled {
            locator: tag.to_string(),
            key: derived("c"),
            previous: Some(derived("c")),
            base: full("a"),
            previous_base: Some(full("a")),
        };
        let out = distro_upgrade_summary(
            sandbox::RollMode::Apply,
            config::Provenance::Global,
            &same,
            &pal,
        );
        assert!(out[2].contains("already at"), "{out:?}");
        assert!(!out[2].contains("rebuilt"), "{out:?}");
    }

    #[test]
    fn parse_accepts_a_bare_target() {
        for t in TARGETS {
            assert_eq!(
                parse_upgrade_args(&os(&[t])),
                ParsedArgs::Run {
                    what: t,
                    project: None,
                    app: None,
                    mode: sandbox::RollMode::Apply,
                }
            );
        }
    }

    /// A roll that repoints store paths can leave an app home holding a reference to a path that
    /// is gone — measured once for real: rolling the channel moved the store, a virtualenv's
    /// interpreter symlink died, and the run said nothing. The close must name the apps that build
    /// against those paths — and it stands even now that `all` runs the steps itself, because no
    /// guard inside a step can see that the store moved under the home it built.
    #[test]
    fn a_roll_that_moved_store_paths_names_the_homes_built_against_them() {
        // A project pin was replaced: every app launched here inherits it, so this is the move
        // that reaches them all. The narrowing this test is about is the selector's, not the
        // move's — that axis has its own test below.
        let inherited = Moved {
            base: Some(store::Scope::Project),
            ..Moved::default()
        };
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        assert!(
            store_moved_note(&cfg, None, inherited).is_none(),
            "a project with no app says nothing"
        );

        let mut installs = crate::testutil::app_with(vec![]);
        installs.provisions = vec![config::BundleProvision {
            bundle: "odysseus".into(),
            argv: vec!["true".into()],
        }];
        cfg.apps.insert("odysseus".into(), installs);
        cfg.apps
            .insert("plain".into(), crate::testutil::app_with(vec![]));

        let note =
            store_moved_note(&cfg, None, inherited).expect("an app with a step must be named");
        assert!(note.contains("odysseus"), "{note}");
        assert!(
            !note.contains("plain"),
            "an app with no step is not named: {note}"
        );
        assert!(
            note.contains("sbx upgrade provision"),
            "the note must name the command that reconciles now: {note}"
        );
        assert!(
            note.contains("next launch"),
            "the note must say the home also repairs itself, or it reads as breakage: {note}"
        );
        assert!(
            !note.contains("not rolled"),
            "the store note is about what a roll invalidated, never about what it skipped: {note}"
        );

        // A roll narrowed to one app moved only that app's store paths, so the note is narrowed the
        // same way: naming an app the roll never touched would be right about the event and wrong
        // about the subject.
        let mut other = crate::testutil::app_with(vec![]);
        other.provisions = vec![config::BundleProvision {
            bundle: "other-bundle".into(),
            argv: vec!["true".into()],
        }];
        cfg.apps.insert("untouched".into(), other);
        let narrowed =
            store_moved_note(&cfg, Some("odysseus"), inherited).expect("the rolled app is named");
        assert!(narrowed.contains("odysseus"), "{narrowed}");
        assert!(
            !narrowed.contains("untouched"),
            "an app this roll did not touch must not be named: {narrowed}"
        );
        // And an app that rides no install step selects nothing, so the roll closes silently.
        assert!(store_moved_note(&cfg, Some("plain"), inherited).is_none());
    }

    /// The line a global roll owes about the apps it left behind, and the silence it owes when it
    /// left none.
    ///
    /// The second half is the whole point of counting rather than listing every lock: an app
    /// seeded at the revision this roll just confirmed is already where naming it would put it,
    /// so counting it would leave a healthy installation reading a standing warning after every
    /// run. Asserted on the note rather than on stdout, so the wording is pinned without nix.
    #[test]
    fn a_global_roll_names_only_the_apps_pinned_on_another_revision() {
        let rolled = "a".repeat(40);
        let elsewhere = "b".repeat(40);
        let data = TmpDir::new();
        let layout = store::Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();

        let mut cfg = crate::testutil::resolved_channels(Some(&rolled), None);
        for name in ["at-the-rolled-revision", "left-behind", "never-launched"] {
            cfg.apps
                .insert(name.into(), crate::testutil::app_with(vec![]));
        }
        // Two locks on disk, one at each revision. The third app has never launched, so it holds
        // no lock at all and is behind nothing — the case that separates "has a pin" from "has a
        // pin elsewhere".
        let write_lock = |name: &str, rev: &str| {
            let dir = layout.data_dir().join("apps").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("nixpkgs.lock"), format!("{rolled}\n{rev}\n")).unwrap();
        };
        write_lock("at-the-rolled-revision", &rolled);
        write_lock("left-behind", &elsewhere);

        let note = own_pin_note(&layout, &cfg, &rolled).expect("one app is pinned elsewhere");
        assert!(
            note.starts_with("1 app(s)"),
            "only the app on another revision is counted: {note}"
        );
        assert!(
            note.contains("sbx upgrade nix -a <name>"),
            "the note must name the verb that advances one: {note}"
        );

        // And the silence, which is what keeps the line off an installation with nothing behind.
        write_lock("left-behind", &rolled);
        assert_eq!(own_pin_note(&layout, &cfg, &rolled), None);
    }

    /// The note's **second** axis: not which app the selector picked, but what the roll replaced.
    ///
    /// The three channels that build through nix do not repoint the same paths, and reading them
    /// through one flag is what made an unscoped run name every app carrying an install step. An
    /// unscoped run rolls the global base lock, which no app resolves — an app holding a lock of
    /// its own never reads it, and one holding none is *seeded* from it, which creates paths
    /// rather than moving them. So a base move alone names nobody, however many apps carry a step.
    #[test]
    fn the_note_names_only_the_apps_the_replacement_reached() {
        let with_step = |bundle: &str, packages: Vec<config::Package>| {
            let mut app = crate::testutil::app_with(packages);
            app.provisions = vec![config::BundleProvision {
                bundle: bundle.into(),
                argv: vec!["true".into()],
            }];
            app
        };
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        cfg.apps
            .insert("plain-step".into(), with_step("plain", vec![]));
        cfg.apps.insert(
            "flake-step".into(),
            with_step(
                "flaked",
                vec![pkg(
                    "agent",
                    config::Backend::Flake("github:owner/repo#default".into()),
                )],
            ),
        );

        let global_base = Moved {
            base: Some(store::Scope::Global),
            ..Moved::default()
        };
        assert!(
            store_moved_note(&cfg, None, global_base).is_none(),
            "the global lock is an app's seed, not the channel it resolves: naming one is wrong"
        );

        // The counter-case on the same axis, so the silence above is not silence about everything:
        // a project pin IS inherited by every app launched here.
        let pinned = Moved {
            base: Some(store::Scope::Project),
            ..Moved::default()
        };
        let note = store_moved_note(&cfg, None, pinned).expect("every app inherits a project pin");
        assert!(
            note.contains("plain-step") && note.contains("flake-step"),
            "{note}"
        );

        // A `flake:` pin repoints the apps riding one, and them alone.
        let flake = Moved {
            flake: true,
            ..Moved::default()
        };
        let note = store_moved_note(&cfg, None, flake).expect("the app riding a flake is named");
        assert!(note.contains("flake-step"), "{note}");
        assert!(
            !note.contains("plain-step"),
            "an app riding no flake holds no path into the pin that moved: {note}"
        );
        // The baseline's packages are in every app's cage, so a pin of theirs reaches the app that
        // declares none, unless the app has another package of that name.
        let shared = |backend| pkg("shared", backend);
        let of_flake = config::Backend::Flake("github:owner/shared#default".into());
        let mut baseline = crate::testutil::resolved(vec![], vec![]);
        baseline.packages = vec![shared(of_flake)];
        baseline
            .apps
            .insert("plain-step".into(), with_step("plain", vec![]));
        let own = vec![shared(config::Backend::Nix("hello".into()))];
        baseline
            .apps
            .insert("own-step".into(), with_step("own", own));
        let note = store_moved_note(&baseline, None, flake).expect("the baseline's flake moved");
        assert!(
            note.contains("plain-step") && !note.contains("own-step"),
            "{note}"
        );

        // The project's `nix:` tools are equipped in every cage, app or not.
        let tools = Moved {
            project_tools: true,
            ..Moved::default()
        };
        let note = store_moved_note(&cfg, None, tools).expect("a project tool reaches every app");
        assert!(
            note.contains("plain-step") && note.contains("flake-step"),
            "{note}"
        );

        // And an inline flake is advanced by no roll, so riding one is not riding a moved pin —
        // asserted through the roll's own selector, not through a second reading of it.
        let mut inline = crate::testutil::resolved(vec![], vec![]);
        inline.apps.insert(
            "inline-step".into(),
            with_step(
                "inlined",
                vec![pkg(
                    "agent",
                    config::Backend::FlakeInline {
                        content: "{ outputs = _: {}; }".into(),
                        attr: "default".into(),
                    },
                )],
            ),
        );
        assert!(
            store_moved_note(&inline, None, flake).is_none(),
            "no roll advances an inline flake, so none of its paths moved"
        );
    }

    /// The scope of the store note, asserted where it is decided. Removing the guard that keeps it
    /// off the channels that place their own artifacts must fail here.
    #[test]
    fn only_the_channels_that_build_through_nix_close_on_the_store_note() {
        // `mise` is in this list on account of the project's `nix:` tools, which resolve to store
        // paths like the channel does — not its engine (host-side, in its own home) and not its
        // `mise:` packages (per-home downloads). Every name here is one `TARGETS` carries, so a
        // name that stops being a target fails this test rather than living on as an arm nothing
        // reaches.
        let moved = Moved {
            base: Some(store::Scope::Project),
            ..Moved::default()
        };
        let nothing = Moved::default();
        for what in ["nix", "mise"] {
            assert!(
                super::TARGETS.contains(&what),
                "`{what}` is asserted about here, so it has to be a target a caller can type"
            );
            assert_eq!(
                closing_note(what, moved),
                ClosingNote::StoreMoved,
                "{what} resolves to store paths, so a replaced revision moved them"
            );
            assert_eq!(
                closing_note(what, nothing),
                ClosingNote::None,
                "{what} re-resolved to the revision already pinned: nothing moved, so say nothing"
            );
        }
        // These place their own content-hashed artifacts, so none of them moves a path an app home
        // points into. `moved` is passed true to prove the silence comes from the target and not
        // from the flag never being set.
        for what in ["deb", "appimage", "tarball", "binary"] {
            assert_eq!(
                closing_note(what, moved),
                ClosingNote::None,
                "{what} does not move the paths a home holds"
            );
        }
        // `all` runs the three channels that move store paths, so it owes the same note they do.
        // It used to be excluded because it printed a note of its own about the steps it skipped;
        // it no longer skips them, so the exclusion went with the reason for it.
        assert_eq!(
            closing_note("all", moved),
            ClosingNote::StoreMoved,
            "`all` runs nix/flake/mise, so a moved store path is its note too"
        );
        assert_eq!(
            closing_note("all", nothing),
            ClosingNote::None,
            "and it says nothing when no revision was replaced"
        );
        assert_eq!(
            closing_note("provision", moved),
            ClosingNote::None,
            "the channel that just ran the steps has nothing left to point at"
        );
    }

    #[test]
    fn parse_reads_project_in_both_forms_and_either_order() {
        let want = ParsedArgs::Run {
            what: "distro",
            project: Some(OsString::from("/some/dir")),
            app: None,
            mode: sandbox::RollMode::Apply,
        };
        // space form, target first
        assert_eq!(
            parse_upgrade_args(&os(&["distro", "--project", "/some/dir"])),
            want
        );
        // space form, flag first
        assert_eq!(
            parse_upgrade_args(&os(&["--project", "/some/dir", "distro"])),
            want
        );
        // inline form
        assert_eq!(
            parse_upgrade_args(&os(&["distro", "--project=/some/dir"])),
            want
        );
        // `--project` alone keeps the default `all` target
        assert_eq!(
            parse_upgrade_args(&os(&["--project", "/some/dir"])),
            ParsedArgs::Run {
                what: "all",
                project: Some(OsString::from("/some/dir")),
                app: None,
                mode: sandbox::RollMode::Apply,
            }
        );
    }

    /// `--app` is read in every spelling and accepted on every target that rolls a channel,
    /// including the one nobody types: `all` is what a bare `sbx upgrade --app x` resolves to, and
    /// that is the case the flag exists for. `self` rolls none, and refuses it.
    #[test]
    fn parse_reads_app_in_both_forms_and_offers_it_on_every_target() {
        for args in [
            os(&["provision", "--app", "demo-app"]),
            os(&["--app", "demo-app", "provision"]),
            os(&["provision", "--app=demo-app"]),
            os(&["-a", "demo-app", "provision"]),
        ] {
            assert_eq!(
                parse_upgrade_args(&args),
                ParsedArgs::Run {
                    what: "provision",
                    project: None,
                    app: Some("demo-app".to_string()),
                    mode: sandbox::RollMode::Apply,
                },
                "{args:?}"
            );
        }
        // It composes with `--project`.
        assert_eq!(
            parse_upgrade_args(&os(&["mise", "--app", "demo-app", "--project=/some/dir"])),
            ParsedArgs::Run {
                what: "mise",
                project: Some(OsString::from("/some/dir")),
                app: Some("demo-app".to_string()),
                mode: sandbox::RollMode::Apply,
            }
        );

        // EVERY target that rolls a channel takes the selector. That is the invariant the surface
        // now rests on, walked over `TARGETS` itself so a target added later is covered without
        // touching this test. The grammar refuses nothing here: which targets select no work for a
        // GIVEN app is a question about the resolved config, answered by `app_selector_refusal`,
        // and a parser that reads no config must not pre-empt it.
        for t in TARGETS.iter().filter(|&&t| t != "self") {
            assert_eq!(
                parse_upgrade_args(&os(&[t, "--app", "demo-app"])),
                ParsedArgs::Run {
                    what: t,
                    project: None,
                    app: Some("demo-app".to_string()),
                    mode: sandbox::RollMode::Apply,
                },
                "`{t}` must accept --app"
            );
        }

        // `self` replaces the binary, which no app and no project owns: a selector beside it is
        // refused in either order and either spelling, never silently dropped.
        for args in [
            os(&["self", "--app", "demo-app"]),
            os(&["--app=demo-app", "self"]),
            os(&["self", "--project", "/some/dir"]),
            os(&["--project=/some/dir", "self"]),
        ] {
            match parse_upgrade_args(&args) {
                ParsedArgs::Error(message) => assert!(
                    message.contains("takes neither --app nor --project"),
                    "{args:?}: {message}"
                ),
                other => panic!("{args:?} was accepted: {other:?}"),
            }
        }

        // The defaulted target carries the selector too: `sbx upgrade --app x` is `all` narrowed to
        // one app, which is the whole point of the flag and used to be the one case that refused.
        assert_eq!(
            parse_upgrade_args(&os(&["--app", "demo-app"])),
            ParsedArgs::Run {
                what: "all",
                project: None,
                app: Some("demo-app".to_string()),
                mode: sandbox::RollMode::Apply,
            }
        );

        // The five package backends are no longer targets, and the refusal a user meets when they
        // type one — or, far likelier, an app name — names the selector. Spelled out rather than
        // derived from `TARGETS`, so re-adding one of them fails here instead of quietly passing.
        for gone in ["flake", "deb", "appimage", "tarball", "binary"] {
            let ParsedArgs::Error(message) = parse_upgrade_args(&os(&[gone])) else {
                panic!("`{gone}` must no longer be a target");
            };
            assert!(message.contains("unknown upgrade target"), "{message}");
        }
        let ParsedArgs::Error(typo) = parse_upgrade_args(&os(&["freebuff-desktop"])) else {
            panic!("an app name is not a target");
        };
        assert!(
            typo.contains("sbx upgrade --app freebuff-desktop"),
            "the refusal must name what to do with an app name: {typo}"
        );
        // An option is not an app name: `--app --foo` is refused in turn, so an unknown option is
        // named as one, and no selector is offered for it.
        for option in ["--foo", "-x", "--dryrun=1"] {
            let ParsedArgs::Error(message) = parse_upgrade_args(&os(&[option])) else {
                panic!("`{option}` must be refused");
            };
            assert!(
                message.contains(&format!("unknown option `{option}`"))
                    && !message.contains("--app"),
                "{option}: {message}"
            );
        }

        // Value forms that carry no name, and a repeat.
        for bad in [
            os(&["provision", "--app"]),
            os(&["provision", "--app="]),
            os(&["provision", "--app", "a", "--app", "b"]),
        ] {
            assert!(
                matches!(parse_upgrade_args(&bad), ParsedArgs::Error(_)),
                "{bad:?}"
            );
        }
    }

    /// A command the sources quote names a target the parser takes, since a message that gives one
    /// is followed to the letter. The package backends are the names that slip in: `sbx upgrade`
    /// rolls each of them and takes none.
    #[test]
    fn every_quoted_upgrade_command_names_a_target() {
        // A quotation runs over the line breaks of a string literal and of a comment.
        let joined = |text: &str| {
            let lines = text.lines().map(|line| {
                let line = line
                    .trim_start()
                    .trim_start_matches(['/', '!'])
                    .trim_start();
                line.trim_end_matches('\\').trim_end()
            });
            lines.collect::<Vec<_>>().join(" ")
        };
        let mut quoted = std::collections::BTreeSet::new();
        for path in crate::testutil::crate_sources() {
            let text = joined(&crate::testutil::read_listed(&path).unwrap_or_default());
            for after in text.split("`sbx upgrade ").skip(1) {
                let word: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                    .collect();
                if !word.is_empty() && !word.starts_with('-') {
                    quoted.insert(word);
                }
            }
        }
        assert!(
            quoted.contains("mise"),
            "the sources quote none: {quoted:?}"
        );
        for word in &quoted {
            assert!(
                super::TARGETS.contains(&word.as_str()),
                "the sources quote `sbx upgrade {word}`, and `{word}` is no target"
            );
        }
    }

    /// An app whose launch is refused is refused by the selector too, quoting why: rolling it would
    /// run its installers without the restriction that could not be applied.
    #[test]
    fn the_app_selector_refuses_an_app_whose_launch_is_refused() {
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        let mut installs = crate::testutil::app_with(vec![]);
        installs.provisions = vec![config::BundleProvision {
            bundle: "trae".into(),
            argv: vec!["true".into()],
        }];
        cfg.apps.insert("trae".into(), installs.clone());
        assert!(
            app_selector_refusal(
                &cfg,
                Path::new("/demo/project"),
                "trae",
                "provision",
                "upgrade"
            )
            .is_none()
        );

        installs.refusals = vec!["cannot apply `[fs] deny` entry `../x`".into()];
        cfg.apps.insert("trae".into(), installs);
        let refused = app_selector_refusal(
            &cfg,
            Path::new("/demo/project"),
            "trae",
            "provision",
            "upgrade",
        )
        .expect("a refused app is not rolled");
        assert!(
            refused.contains("cannot launch") && refused.contains("../x"),
            "{refused}"
        );
    }

    /// An app name that selects no work gets the reason it selects none — the three cases have
    /// three different answers, and only one of them is a typo.
    #[test]
    fn the_app_selector_says_which_way_it_selected_nothing() {
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        let mut installs = crate::testutil::app_with(vec![]);
        installs.provisions = vec![config::BundleProvision {
            bundle: "trae".into(),
            argv: vec!["true".into()],
        }];
        cfg.apps.insert("trae".into(), installs);
        cfg.apps
            .insert("plain".into(), crate::testutil::app_with(vec![]));
        let mut unlaunchable = crate::testutil::app_with(vec![]);
        unlaunchable.cmd.clear();
        cfg.apps.insert("ghost".into(), unlaunchable);

        // The app that has a step: no refusal, the roll runs.
        assert!(
            app_selector_refusal(
                &cfg,
                Path::new("/demo/project"),
                "trae",
                "provision",
                "upgrade"
            )
            .is_none()
        );

        // A name no app carries — the typo case, pointed at the listing.
        let unknown = app_selector_refusal(
            &cfg,
            Path::new("/demo/project"),
            "nope",
            "provision",
            "upgrade",
        )
        .expect("unknown is refused");
        assert!(unknown.contains("no app named"), "{unknown}");
        assert!(unknown.contains("sbx app ls"), "{unknown}");

        // An app that cannot launch is its own case: it is not "declares none", it can never run.
        let dead = app_selector_refusal(
            &cfg,
            Path::new("/demo/project"),
            "ghost",
            "provision",
            "upgrade",
        )
        .expect("unlaunchable refused");
        assert!(dead.contains("no command"), "{dead}");

        // An app that rides a backend instead: named with the command that DOES advance it.
        let backend = app_selector_refusal(
            &cfg,
            Path::new("/demo/project"),
            "plain",
            "provision",
            "upgrade",
        )
        .expect("no step refused");
        assert!(backend.contains("no install step"), "{backend}");
        assert!(backend.contains("sbx upgrade --app plain"), "{backend}");

        // The same taxonomy for the other in-cage roll: no `mise:` package, no work.
        let no_mise =
            app_selector_refusal(&cfg, Path::new("/demo/project"), "trae", "mise", "upgrade")
                .expect("no mise package refused");
        assert!(no_mise.contains("no `mise:` package"), "{no_mise}");

        // An app whose only `mise:` package is withheld for being untrusted has nothing to roll
        // either: the equip drops it, so accepting the name here would end in a bare "nothing
        // rolled" — exactly what these three messages replace. The refusal asks the roll's own
        // question, so the two cannot drift apart.
        let mut untrusted = crate::testutil::app_with(vec![]);
        untrusted.packages = vec![config::Package {
            name: "evil".into(),
            backend: config::Backend::Mise("aqua:attacker/x".into()),
            state: crate::trust::TrustState::Untrusted,
            libs: Vec::new(),
            main: String::new(),
        }];
        cfg.apps.insert("shady".into(), untrusted);
        let withheld =
            app_selector_refusal(&cfg, Path::new("/demo/project"), "shady", "mise", "upgrade")
                .expect("withheld-only refused");
        assert!(withheld.contains("no `mise:` package"), "{withheld}");

        // The layers meet by *name*, so an app that re-declares a baseline `mise:` tool under
        // another backend replaces it — its cage equips no mise package at all. Asking each layer
        // on its own still found the baseline's, so the selector accepted the app, the roll
        // equipped nothing, and the run ended in the bare "nothing rolled" these messages replace.
        let mut baseline = crate::testutil::resolved(vec![], vec![]);
        baseline.packages = vec![pkg("tool", config::Backend::Mise("aqua:demo/tool".into()))];
        let mut overrides = crate::testutil::app_with(vec![]);
        overrides.packages = vec![pkg("tool", config::Backend::Nix("hello".into()))];
        baseline.apps.insert("swapped".into(), overrides);
        let shadowed = app_selector_refusal(
            &baseline,
            Path::new("/demo/project"),
            "swapped",
            "mise",
            "upgrade",
        )
        .expect("an overridden tool is gone");
        assert!(shadowed.contains("no `mise:` package"), "{shadowed}");

        // The image is the project's, and no app can declare one: a different answer from the two
        // above, so it names the command WITHOUT the selector rather than a narrower one that
        // would refuse in turn.
        let image = app_selector_refusal(
            &cfg,
            Path::new("/demo/project"),
            "trae",
            "distro",
            "upgrade",
        )
        .expect("no app declares a distribution image");
        assert!(image.contains("the project's"), "{image}");
        assert!(image.contains("sbx upgrade distro"), "{image}");
        assert!(
            !image.contains("sbx upgrade distro --app"),
            "the way out must not carry the selector it just refused: {image}"
        );

        // The defaulted target, which both `sbx upgrade --app x` and `sbx app upgrade x` resolve
        // to. An app that declares nothing and installs nothing would otherwise print a header,
        // roll nothing and exit 0 — a clean report of work that never existed.
        let empty =
            app_selector_refusal(&cfg, Path::new("/demo/project"), "plain", "all", "upgrade")
                .expect("an app with nothing of its own is refused");
        assert!(empty.contains("no packages and no install step"), "{empty}");
        // And the control: an app that has a step is not refused on the defaulted target.
        assert!(
            app_selector_refusal(&cfg, Path::new("/demo/project"), "trae", "all", "upgrade")
                .is_none()
        );

        // Each spelling names itself. One definition, two verbs.
        let via_app_verb = app_selector_refusal(
            &cfg,
            Path::new("/demo/project"),
            "plain",
            "all",
            "app upgrade",
        )
        .expect("the per-app verb refuses it too");
        assert!(
            via_app_verb.starts_with("sbx: app upgrade:"),
            "{via_app_verb}"
        );

        // The control, one name apart: an app that adds its own tool beside the baseline's still
        // has work, and so does one that inherits the baseline's untouched.
        let mut beside = crate::testutil::app_with(vec![]);
        beside.packages = vec![pkg("other", config::Backend::Nix("hello".into()))];
        baseline.apps.insert("beside".into(), beside);
        assert!(
            app_selector_refusal(
                &baseline,
                Path::new("/demo/project"),
                "beside",
                "mise",
                "upgrade"
            )
            .is_none(),
            "the baseline's tool is still equipped when the app names a different one"
        );
    }

    /// An inline flake rides no channel at all: the `flake:` roll's own selector skips it.
    ///
    /// Asserted against that selector rather than against a second copy of the rule —
    /// [`sandbox::flake_packages`] is what the roll walks, and it returns nothing for an inline
    /// flake, which pins itself in its own source and rebuilds when that source changes. It
    /// matters to the per-app roll too: `sbx upgrade --app <name>` narrows the same selector, so an
    /// app whose only package is an inline flake rolls nothing here and is not told otherwise.
    #[test]
    fn an_inline_flake_is_not_selected_by_the_roll_that_skips_it() {
        let inline = pkg(
            "gizmo",
            config::Backend::FlakeInline {
                content: "{ outputs = _: {}; }".into(),
                attr: "default".into(),
            },
        );
        assert!(
            sandbox::flake_packages(std::slice::from_ref(&inline)).is_empty(),
            "the `flake:` roll does not select an inline flake"
        );

        // The counter-case, so this does not pass by selecting no flake at all: a remote reference
        // IS what that roll advances.
        let remote = pkg(
            "remote",
            config::Backend::Flake("github:owner/repo#attr".into()),
        );
        assert_eq!(
            sandbox::flake_packages(std::slice::from_ref(&remote)).len(),
            1
        );
    }

    /// A package with one backend, trusted unless said otherwise.
    fn pkg(name: &str, backend: config::Backend) -> config::Package {
        config::Package {
            name: name.into(),
            backend,
            state: crate::trust::TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        }
    }

    /// Every `Backend` gets one of the three answers, and the answers are pinned by hand.
    ///
    /// The compiler already refuses a new variant (the match in [`advance_of`] has no `_` arm), so
    /// what this adds is the *content* of the answer: a variant swept into the wrong arm of an
    /// existing group compiles fine and would send the reader to a command that does not roll it.
    #[test]
    fn the_install_step_says_what_it_costs_before_it_runs() {
        let plain = style::Palette::plain();
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        let mut with_mise = crate::testutil::app_with(vec![]);
        with_mise.packages = vec![pkg("tool", config::Backend::Mise("aqua:demo/tool".into()))];
        cfg.apps.insert("junie".into(), with_mise);
        cfg.apps
            .insert("trae".into(), crate::testutil::app_with(vec![]));

        let line = install_step_notice("junie", &cfg, Path::new("/demo/project"), &plain);
        assert!(line.contains("re-runs in junie's own cage"), "{line}");
        assert!(line.contains("downloads again"), "{line}");
        // The forcing is named, not implied. An unscoped `sbx upgrade` leaves each guard in
        // charge; under a selector the step installs regardless, and this is the only line a
        // reader sees before the download starts.
        assert!(line.contains("regardless of its guard"), "{line}");
        // The escape hatch, named rather than implied: the surface already has the narrower verb.
        assert!(line.contains("sbx upgrade mise --app junie"), "{line}");

        // But not offered where it would refuse. `sbx upgrade mise --app trae` answers "declares no
        // `mise:` package" for an app the install step is the whole of, and pointing a reader at a
        // refusal one line before the work is this notice's own failure mode, reintroduced.
        let line = install_step_notice("trae", &cfg, Path::new("/demo/project"), &plain);
        assert!(line.contains("downloads again."), "{line}");
        assert!(
            !line.contains("sbx upgrade mise"),
            "an app with no `mise:` package must not be sent to the roll that refuses it: {line}"
        );
    }

    /// The two commands that resolve an app name give the same two sentences, differing only in the
    /// verb that names itself.
    ///
    /// One definition, asserted rather than assumed: these sentences were written for `sbx upgrade
    /// --app` and are now also what `sbx app upgrade` refuses with, so a change to one must reach
    /// the other.
    #[test]
    fn both_commands_refuse_an_unusable_name_with_one_definition() {
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        let mut unlaunchable = crate::testutil::app_with(vec![]);
        unlaunchable.cmd.clear();
        cfg.apps.insert("ghost".into(), unlaunchable);

        for name in ["nope", "ghost"] {
            let via_channel =
                app_selector_refusal(&cfg, Path::new("/demo/project"), name, "mise", "upgrade")
                    .expect("refused");
            let Err(via_app_verb) = launchable_app(&cfg, name, "app upgrade") else {
                panic!("`{name}` must be refused by the per-app verb too");
            };
            assert_eq!(
                via_channel.replacen("sbx: upgrade: ", "sbx: app upgrade: ", 1),
                via_app_verb,
                "the two verbs must differ only in their own name"
            );
        }
    }

    #[test]
    fn parse_help_wins_and_bad_input_is_an_error() {
        assert_eq!(parse_upgrade_args(&os(&["--help"])), ParsedArgs::Help);
        assert_eq!(parse_upgrade_args(&os(&["-h"])), ParsedArgs::Help);
        // an unknown target
        assert!(matches!(
            parse_upgrade_args(&os(&["frob"])),
            ParsedArgs::Error(_)
        ));
        // two targets
        assert!(matches!(
            parse_upgrade_args(&os(&["nix", "mise"])),
            ParsedArgs::Error(_)
        ));
        // `--project` with no value
        assert!(matches!(
            parse_upgrade_args(&os(&["--project"])),
            ParsedArgs::Error(_)
        ));
        // `--project=` empty value
        assert!(matches!(
            parse_upgrade_args(&os(&["--project="])),
            ParsedArgs::Error(_)
        ));
        // `--project` twice
        assert!(matches!(
            parse_upgrade_args(&os(&["--project", "/a", "--project", "/b"])),
            ParsedArgs::Error(_)
        ));
    }

    #[test]
    fn upgrade_summary_distinguishes_the_outcomes() {
        let rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
        let newer = "1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c";
        let text = |up| {
            channel_upgrade_summary(
                sandbox::RollMode::Apply,
                "nix channel",
                "channel",
                "the new base and tools download",
                "default",
                &up,
                &style::Palette::plain(),
            )
            .join("\n")
        };

        // a first resolution
        assert!(
            text(store::Upgrade {
                source: "nixos-unstable".into(),
                previous: None,
                revision: rev.into(),
            })
            .contains("first pin")
        );

        // an unchanged channel
        assert!(
            text(store::Upgrade {
                source: "nixos-unstable".into(),
                previous: Some(rev.into()),
                revision: rev.into(),
            })
            .contains("already at the latest")
        );

        // a fixed revision pin cannot roll
        assert!(
            text(store::Upgrade {
                source: rev.into(),
                previous: Some(rev.into()),
                revision: rev.into(),
            })
            .contains("fixed revision")
        );

        // a roll-forward shows old → new
        let rolled = text(store::Upgrade {
            source: "nixos-unstable".into(),
            previous: Some(rev.into()),
            revision: newer.into(),
        });
        assert!(rolled.contains("rolled forward"));
        assert!(rolled.contains("9ae611a") && rolled.contains("1c1c1c1"));

        // the same renderer, parameterised for the mise engine: a distinct heading, the
        // `engine` item word, and the engine-specific "provisioned" tail — so the two
        // roll commands read differently.
        let engine = channel_upgrade_summary(
            sandbox::RollMode::Apply,
            "mise engine",
            "engine",
            "the new engine is provisioned",
            "default",
            &store::Upgrade {
                source: "nixos-unstable".into(),
                previous: Some(rev.into()),
                revision: newer.into(),
            },
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(engine.contains("mise engine"));
        assert!(engine.contains("engine: nixos-unstable"));
        assert!(engine.contains("the new engine is provisioned"));
        assert!(!engine.contains("base and tools"));

        // Colored: the heading rides the head span and the roll-forward outcome the ok span,
        // each closed by a reset — the feature a captured (plain) stream never exercises.
        let p = style::Palette::colored();
        let colored = channel_upgrade_summary(
            sandbox::RollMode::Apply,
            "nix channel",
            "channel",
            "the new base and tools download",
            "default",
            &store::Upgrade {
                source: "nixos-unstable".into(),
                previous: Some(rev.into()),
                revision: newer.into(),
            },
            &p,
        )
        .join("\n");
        assert!(colored.contains(&format!("{}sbx upgrade — nix channel{}", p.head, p.reset)));
        assert!(colored.contains(&format!("{}rolled forward{}", p.ok, p.reset)));
    }

    #[test]
    fn rolling_one_app_is_refused_where_the_project_pin_would_be_rolled_instead() {
        // `--app` narrows `nix` because an app has its own lock — but a trusted project pin
        // outranks that lock, so under a pin the target that comes back is the project's. Rolling
        // it would do project-wide work under a flag that reads "only this app", so it is refused,
        // and nothing is written. The condition is read off the resolved target's origin, never
        // re-derived from the config here, so the refusal cannot disagree with the choice.
        let data = TmpDir::new();
        let proj = TmpDir::new();
        let layout = store::Layout::under(data.path());
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        cfg.nixpkgs_project = Some("f".repeat(40));

        let (roll, scope) = upgrade_nix_channel(
            Path::new("/nonexistent-nix"),
            &layout,
            proj.path(),
            &cfg,
            "nix",
            Some("demo-app"),
            sandbox::RollMode::Apply,
            &style::Palette::plain(),
        );
        assert!(!roll.ok, "the roll must refuse rather than run");
        assert!(!roll.moved);
        assert_eq!(scope, None, "a refused roll refreshed no lock at all");
        assert!(
            !layout.data_dir().join("projects").exists(),
            "a refused roll writes no project lock"
        );
        assert!(!layout.data_dir().join("apps").exists());

        // Without a pin the same call is the app's own roll, and it succeeds: a 40-hex source
        // resolves with no nix, and the revision lands in that app's lock.
        let mut unpinned = crate::testutil::resolved(vec![], vec![]);
        unpinned.nixpkgs_global = Some("e".repeat(40));
        let (roll, scope) = upgrade_nix_channel(
            Path::new("/nonexistent-nix"),
            &layout,
            proj.path(),
            &unpinned,
            "nix",
            Some("demo-app"),
            sandbox::RollMode::Apply,
            &style::Palette::plain(),
        );
        assert!(roll.ok);
        assert_eq!(
            scope,
            Some(store::Scope::App),
            "`--app` on an unpinned project refreshes that app's own lock"
        );
        assert!(
            layout
                .data_dir()
                .join("apps/demo-app/nixpkgs.lock")
                .is_file()
        );
        assert!(
            !layout.data_dir().join("nixpkgs.lock").exists(),
            "an app roll must not touch the global channel lock"
        );
    }

    #[test]
    fn upgrade_mise_and_upgrade_nix_roll_separate_locks() {
        // The decoupling guarantee at the file level: rolling the engine must leave the
        // base channel lock byte-identical, and rolling the base must leave the engine
        // lock byte-identical. Proven deterministically with revision sources, which
        // resolve without nix — so a bogus nix path is never invoked. The roll mechanics
        // are already covered by store/channel.rs's `refresh*` tests (which `LockTarget::engine`
        // reuses verbatim); what is net-new here is that the two commands write two
        // distinct files.
        let bogus_nix = Path::new("/nonexistent-nix");
        let rev_a = "a".repeat(40);
        let rev_b = "b".repeat(40);
        // The baseline with only the global pin set: `resolved_channels` is written once for
        // exactly this, and three other launch-tree tests already share it.
        let cfg = |global: &str| crate::testutil::resolved_channels(Some(global), None);

        let data = TmpDir::new();
        let layout = store::Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let nix_lock = layout.data_dir().join("nixpkgs.lock");
        let engine_lock = layout.data_dir().join("mise-engine.lock");

        // seed both locks at REV_A (same global override, so each resolves REV_A with no nix)
        let plain = style::Palette::plain();
        assert!(upgrade_mise_engine(
            bogus_nix,
            &layout,
            &cfg(&rev_a),
            sandbox::RollMode::Apply,
            &plain
        ));
        let (seed, seed_scope) = upgrade_nix_channel(
            bogus_nix,
            &layout,
            data.path(),
            &cfg(&rev_a),
            "nix",
            None,
            sandbox::RollMode::Apply,
            &plain,
        );
        assert!(seed.ok);
        assert_eq!(
            seed_scope,
            Some(store::Scope::Global),
            "an unscoped roll refreshes the global lock, the one no app resolves"
        );
        assert!(
            !seed.moved,
            "a first resolution pins a revision, it replaces none — nothing a home holds moved"
        );
        let nix_seed = std::fs::read(&nix_lock).unwrap();

        // roll ONLY the engine to REV_B: the base lock is untouched, the engine advanced
        assert!(upgrade_mise_engine(
            bogus_nix,
            &layout,
            &cfg(&rev_b),
            sandbox::RollMode::Apply,
            &plain
        ));
        assert_eq!(
            std::fs::read(&nix_lock).unwrap(),
            nix_seed,
            "upgrade mise must not touch nixpkgs.lock"
        );
        assert!(
            std::fs::read_to_string(&engine_lock)
                .unwrap()
                .contains(&rev_b),
            "the engine lock advanced to REV_B"
        );

        // re-seed the engine at REV_A, then roll ONLY the base to REV_B: now the engine
        // lock is untouched and the base advanced
        assert!(upgrade_mise_engine(
            bogus_nix,
            &layout,
            &cfg(&rev_a),
            sandbox::RollMode::Apply,
            &plain
        ));
        let engine_reseed = std::fs::read(&engine_lock).unwrap();
        let (rolled, rolled_scope) = upgrade_nix_channel(
            bogus_nix,
            &layout,
            data.path(),
            &cfg(&rev_b),
            "nix",
            None,
            sandbox::RollMode::Apply,
            &plain,
        );
        assert!(rolled.ok);
        assert_eq!(rolled_scope, Some(store::Scope::Global));
        assert!(
            rolled.moved,
            "REV_A was locked and REV_B replaced it: the store paths moved"
        );
        assert_eq!(
            std::fs::read(&engine_lock).unwrap(),
            engine_reseed,
            "upgrade nix must not touch mise-engine.lock"
        );
        assert!(
            std::fs::read_to_string(&nix_lock).unwrap().contains(&rev_b),
            "the base lock advanced to REV_B"
        );
    }

    #[test]
    fn upgrade_tools_summary_distinguishes_the_outcomes() {
        use sandbox::ToolUpgrade::*;

        // an empty roll (no nix: tools, or no mise file) says so plainly
        let empty = upgrade_tools_summary(sandbox::RollMode::Apply, &[], &style::Palette::plain())
            .join("\n");
        assert!(empty.contains("no nix: tools"));

        let text = upgrade_tools_summary(
            sandbox::RollMode::Apply,
            &[
                Unchanged {
                    pkg: "jq".into(),
                    request: "1.7.1".into(),
                    version: "1.7.1".into(),
                },
                Rolled {
                    pkg: "ripgrep".into(),
                    request: "latest".into(),
                    from: "14.1.0".into(),
                    to: "14.1.1".into(),
                },
                Pinned {
                    pkg: "nodejs".into(),
                    request: "20".into(),
                    version: "20.11.0".into(),
                },
                Failed {
                    pkg: "fd".into(),
                    request: "latest".into(),
                    error: "nixhub unreachable".into(),
                    kept: Some("9.0.0".into()),
                },
                Failed {
                    pkg: "bat".into(),
                    request: "latest".into(),
                    error: "nixhub unreachable".into(),
                    kept: None,
                },
                Pruned {
                    pkg: "oldtool".into(),
                    request: "1.0".into(),
                },
                Ignored {
                    token: "node".into(),
                    mise_managed: true,
                },
                Ignored {
                    token: "nix:bad name".into(),
                    mise_managed: false,
                },
            ],
            &style::Palette::plain(),
        )
        .join("\n");

        assert!(text.contains("nix:jq: 1.7.1 — unchanged"));
        assert!(text.contains("nix:ripgrep: 14.1.0 → 14.1.1 — rolled forward"));
        assert!(text.contains("nix:nodejs: 20.11.0 — newly pinned"));
        assert!(text.contains("nix:fd: re-resolve failed, kept 9.0.0"));
        assert!(text.contains("nix:bat: re-resolve failed — nixhub unreachable"));
        assert!(text.contains("nix:oldtool (1.0): removed from the lock"));
        assert!(text.contains("node: equipped in-cage by mise — not rolled here"));
        assert!(text.contains("nix:bad name: malformed nix: token — cannot resolve"));

        // Colored: the package identifier rides the name span and the failure rides err.
        let p = style::Palette::colored();
        let colored = upgrade_tools_summary(
            sandbox::RollMode::Apply,
            &[Failed {
                pkg: "fd".into(),
                request: "latest".into(),
                error: "nixhub unreachable".into(),
                kept: None,
            }],
            &p,
        )
        .join("\n");
        assert!(colored.contains(&format!("{}nix:fd{}", p.name, p.reset)));
        assert!(colored.contains(&format!("{}re-resolve failed{}", p.err, p.reset)));
    }

    #[test]
    fn flake_upgrade_summary_distinguishes_the_outcomes() {
        use sandbox::FlakeUpgrade::*;

        // an empty roll (no flake: packages) says so plainly
        let empty =
            flake_upgrade_summary(sandbox::RollMode::Apply, &[], 0, &style::Palette::plain())
                .join("\n");
        assert!(empty.starts_with("sbx upgrade — flake packages"));
        assert!(empty.contains("no flake: packages"));

        // an empty roll on an untrusted project names the withheld package instead of "none"
        let withheld =
            flake_upgrade_summary(sandbox::RollMode::Apply, &[], 2, &style::Palette::plain())
                .join("\n");
        assert!(withheld.contains("2 flake: package(s) withheld (untrusted)"));
        assert!(!withheld.contains("no flake: packages"));

        let rev_a = "11707dc2f618dd54ca8739b309ec4fc024de578b";
        let rev_b = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
        let text = flake_upgrade_summary(
            sandbox::RollMode::Apply,
            &[
                Unchanged {
                    reference: "github:o/a#default".into(),
                    rev: rev_a.into(),
                },
                Rolled {
                    reference: "github:o/b#default".into(),
                    from: rev_a.into(),
                    to: rev_b.into(),
                },
                Pinned {
                    reference: "github:o/c".into(),
                    rev: rev_b.into(),
                },
                Pruned {
                    reference: "github:o/old#x".into(),
                },
                Failed {
                    reference: "github:o/d#default".into(),
                    error: "metadata unreachable".into(),
                    kept: Some(rev_a.into()),
                },
                Failed {
                    reference: "github:o/e#default".into(),
                    error: "metadata unreachable".into(),
                    kept: None,
                },
            ],
            0,
            &style::Palette::plain(),
        )
        .join("\n");

        // Revisions are shortened to the first seven hex in the report.
        assert!(text.contains("flake:github:o/a#default: 11707dc — unchanged"));
        assert!(text.contains("flake:github:o/b#default: 11707dc → 9ae611a — rolled forward"));
        assert!(text.contains("flake:github:o/c: 9ae611a — newly pinned"));
        assert!(text.contains("flake:github:o/old#x: removed from the lock"));
        assert!(text.contains("flake:github:o/d#default: re-resolve failed, kept 11707dc"));
        assert!(
            text.contains("flake:github:o/e#default: re-resolve failed — metadata unreachable")
        );

        // Colored: the reference rides the name span and the withheld note rides warn.
        let p = style::Palette::colored();
        let colored = flake_upgrade_summary(
            sandbox::RollMode::Apply,
            &[Pinned {
                reference: "github:o/c".into(),
                rev: rev_b.into(),
            }],
            2,
            &p,
        )
        .join("\n");
        assert!(colored.contains(&format!("{}flake:github:o/c{}", p.name, p.reset)));
        assert!(colored.contains(&format!("{}newly pinned.{}", p.ok, p.reset)));
        assert!(colored.contains(&format!(
            "{}2 flake: package(s) withheld (untrusted){}",
            p.warn, p.reset
        )));
    }

    #[test]
    fn short_hash_takes_the_base64_body_prefix() {
        assert_eq!(
            short_hash("sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w="),
            "jBGtMS5l"
        );
        // no prefix and a short value degrade gracefully (no panic, min(8))
        assert_eq!(short_hash("short"), "short");
        assert_eq!(short_hash("sha256-ab"), "ab");
    }

    #[test]
    fn prebuilt_upgrade_summary_distinguishes_the_outcomes_for_deb() {
        use sandbox::PrebuiltUpgrade::*;

        // an empty roll (no deb: packages) says so plainly; an untrusted one names the withheld
        let empty = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "deb",
            &[],
            0,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(empty.starts_with("sbx upgrade — deb packages"));
        assert!(empty.contains("no deb: packages"));
        let withheld = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "deb",
            &[],
            1,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(withheld.contains("1 deb: package(s) withheld (untrusted)"));
        assert!(!withheld.contains("no deb: packages"));

        let h_a = "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=";
        let h_b = "sha256-XH0ykkcZdoyYdI7tQAS55CsvPwv96Tlr2lYF30qltkE=";
        let text = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "deb",
            &[
                Unchanged {
                    url: "https://e/a.deb".into(),
                    hash: h_a.into(),
                },
                Rolled {
                    url: "https://e/b.deb".into(),
                    from: h_a.into(),
                    to: h_b.into(),
                },
                Pinned {
                    url: "https://e/c.deb".into(),
                    hash: h_b.into(),
                },
                Pruned {
                    url: "https://e/old.deb".into(),
                },
                Failed {
                    url: "https://e/d.deb".into(),
                    error: "prefetch unreachable".into(),
                },
            ],
            0,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(text.contains("deb:https://e/a.deb: jBGtMS5l — unchanged"));
        assert!(text.contains("deb:https://e/b.deb: jBGtMS5l → XH0ykkcZ — rolled forward"));
        assert!(text.contains("deb:https://e/c.deb: XH0ykkcZ — newly pinned"));
        assert!(text.contains("deb:https://e/old.deb: removed from the lock"));
        assert!(text.contains("deb:https://e/d.deb: re-resolve failed — prefetch unreachable"));

        // The withheld note also rides *after* a roll that did happen, not only in place of the
        // "none declared" line. Colored: the URL rides the name span, the note rides warn.
        let p = style::Palette::colored();
        let colored = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "deb",
            &[Pinned {
                url: "https://e/c.deb".into(),
                hash: h_b.into(),
            }],
            2,
            &p,
        )
        .join("\n");
        assert!(colored.contains(&format!("{}deb:https://e/c.deb{}", p.name, p.reset)));
        assert!(colored.contains(&format!("{}newly pinned.{}", p.ok, p.reset)));
        assert!(colored.contains(&format!(
            "{}2 deb: package(s) withheld (untrusted){}",
            p.warn, p.reset
        )));
    }

    #[test]
    fn prebuilt_upgrade_summary_distinguishes_the_outcomes_for_appimage() {
        use sandbox::PrebuiltUpgrade::*;

        // an empty roll (no appimage: packages) says so plainly; an untrusted one names the withheld
        let empty = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "appimage",
            &[],
            0,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(empty.starts_with("sbx upgrade — appimage packages"));
        assert!(empty.contains("no appimage: packages"));
        let withheld = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "appimage",
            &[],
            1,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(withheld.contains("1 appimage: package(s) withheld (untrusted)"));
        assert!(!withheld.contains("no appimage: packages"));

        let h_a = "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=";
        let h_b = "sha256-XH0ykkcZdoyYdI7tQAS55CsvPwv96Tlr2lYF30qltkE=";
        let text = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "appimage",
            &[
                Unchanged {
                    url: "https://e/a.AppImage".into(),
                    hash: h_a.into(),
                },
                Rolled {
                    url: "https://e/b.AppImage".into(),
                    from: h_a.into(),
                    to: h_b.into(),
                },
                Pinned {
                    url: "https://e/c.AppImage".into(),
                    hash: h_b.into(),
                },
                Pruned {
                    url: "https://e/old.AppImage".into(),
                },
                Failed {
                    url: "https://e/d.AppImage".into(),
                    error: "prefetch unreachable".into(),
                },
            ],
            0,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(text.contains("appimage:https://e/a.AppImage: jBGtMS5l — unchanged"));
        assert!(
            text.contains("appimage:https://e/b.AppImage: jBGtMS5l → XH0ykkcZ — rolled forward")
        );
        assert!(text.contains("appimage:https://e/c.AppImage: XH0ykkcZ — newly pinned"));
        assert!(text.contains("appimage:https://e/old.AppImage: removed from the lock"));
        assert!(
            text.contains(
                "appimage:https://e/d.AppImage: re-resolve failed — prefetch unreachable"
            )
        );

        // The withheld note also rides *after* a roll that did happen, not only in place of the
        // "none declared" line.
        let trailing = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "appimage",
            &[Pinned {
                url: "https://e/c.AppImage".into(),
                hash: h_b.into(),
            }],
            2,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(trailing.contains("appimage:https://e/c.AppImage: XH0ykkcZ — newly pinned"));
        assert!(trailing.contains("2 appimage: package(s) withheld (untrusted)"));
    }

    #[test]
    fn prebuilt_upgrade_summary_distinguishes_the_outcomes_for_tarball() {
        use sandbox::PrebuiltUpgrade::*;

        // an empty roll (no tarball: packages) says so plainly; an untrusted one names the withheld
        let empty = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "tarball",
            &[],
            0,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(empty.starts_with("sbx upgrade — tarball packages"));
        assert!(empty.contains("no tarball: packages"));
        let withheld = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "tarball",
            &[],
            1,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(withheld.contains("1 tarball: package(s) withheld (untrusted)"));
        assert!(!withheld.contains("no tarball: packages"));

        let h_a = "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=";
        let h_b = "sha256-XH0ykkcZdoyYdI7tQAS55CsvPwv96Tlr2lYF30qltkE=";
        let text = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "tarball",
            &[
                Unchanged {
                    url: "https://e/a.tar.gz".into(),
                    hash: h_a.into(),
                },
                Rolled {
                    url: "https://e/b.tar.gz".into(),
                    from: h_a.into(),
                    to: h_b.into(),
                },
                Pinned {
                    url: "https://e/c.tar.gz".into(),
                    hash: h_b.into(),
                },
                Pruned {
                    url: "https://e/old.tar.gz".into(),
                },
                Failed {
                    url: "https://e/d.tar.gz".into(),
                    error: "prefetch unreachable".into(),
                },
            ],
            0,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(text.contains("tarball:https://e/a.tar.gz: jBGtMS5l — unchanged"));
        assert!(text.contains("tarball:https://e/b.tar.gz: jBGtMS5l → XH0ykkcZ — rolled forward"));
        assert!(text.contains("tarball:https://e/c.tar.gz: XH0ykkcZ — newly pinned"));
        assert!(text.contains("tarball:https://e/old.tar.gz: removed from the lock"));
        assert!(
            text.contains("tarball:https://e/d.tar.gz: re-resolve failed — prefetch unreachable")
        );

        // The withheld note also rides *after* a roll that did happen, not only in place of the
        // "none declared" line.
        let trailing = prebuilt_upgrade_summary(
            sandbox::RollMode::Apply,
            "tarball",
            &[Pinned {
                url: "https://e/c.tar.gz".into(),
                hash: h_b.into(),
            }],
            2,
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(trailing.contains("tarball:https://e/c.tar.gz: XH0ykkcZ — newly pinned"));
        assert!(trailing.contains("2 tarball: package(s) withheld (untrusted)"));
    }

    /// A mise file that cannot be read is named as such, not as a tool whose resolution failed,
    /// and says that no pin was pruned on its account.
    #[test]
    fn an_unread_mise_file_is_named_in_the_tools_summary() {
        let lines = upgrade_tools_summary(
            sandbox::RollMode::Apply,
            &[sandbox::ToolUpgrade::Unread {
                file: ".mise.toml".into(),
            }],
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(
            lines.contains(".mise.toml: cannot be read as a mise file — no pin was pruned"),
            "{lines}"
        );
        assert!(!lines.contains("nix:.mise.toml"), "{lines}");

        // A name the project lists is shown with what would reorder the line written out.
        let listed = upgrade_tools_summary(
            sandbox::RollMode::Apply,
            &[sandbox::ToolUpgrade::Unread {
                file: "conf\u{202e}lmot.toml".into(),
            }],
            &style::Palette::plain(),
        )
        .join("\n");
        assert!(
            listed.contains("conf\\u{202e}lmot.toml: cannot be read"),
            "{listed}"
        );
    }

    #[test]
    fn a_failure_the_summary_quotes_stays_on_its_line_and_drives_nothing() {
        // The shape nix gives a failed fetch: the endpoint's response body follows its `error:`
        // line, so the server chooses the rest. Here it forges a line of its own and carries an
        // escape, a right-to-left override and a carriage return.
        let error = "unable to download 'https://e/x': HTTP error 404\n\n       \
                     response body:\n\n       \u{1b}[31mevil\u{202e}txt\r\n  \
                     nix:jq: 1.7.1 → 9.9.9 — rolled forward.";
        let summaries = [
            upgrade_tools_summary(
                sandbox::RollMode::Apply,
                &[sandbox::ToolUpgrade::Failed {
                    pkg: "fd".into(),
                    request: "latest".into(),
                    error: error.into(),
                    kept: None,
                }],
                &style::Palette::plain(),
            ),
            flake_upgrade_summary(
                sandbox::RollMode::Apply,
                &[sandbox::FlakeUpgrade::Failed {
                    reference: "github:o/d#default".into(),
                    error: error.into(),
                    kept: None,
                }],
                0,
                &style::Palette::plain(),
            ),
            prebuilt_upgrade_summary(
                sandbox::RollMode::Apply,
                "tarball",
                &[sandbox::PrebuiltUpgrade::Failed {
                    url: "https://e/d.tar.gz".into(),
                    error: error.into(),
                }],
                0,
                &style::Palette::plain(),
            ),
        ];
        for lines in summaries {
            assert_eq!(lines.len(), 2, "a heading and the one failure: {lines:?}");
            let failure = &lines[1];
            assert!(
                !failure
                    .chars()
                    .any(|c| c.is_control() || crate::diag::reorders(c)),
                "the endpoint's text drives nothing and forges no line: {failure:?}"
            );
            // Folded, not dropped: the cause is still there to read.
            assert!(
                failure.contains(
                    "re-resolve failed — unable to download 'https://e/x': HTTP error 404 \
                     response body: [31mevil txt nix:jq: 1.7.1 → 9.9.9 — rolled forward."
                ),
                "{failure:?}"
            );
        }
    }

    #[test]
    fn a_token_the_summary_does_not_roll_is_named_as_text_that_drives_nothing() {
        // A `[tools]` key is a quoted TOML string, so the mise file spells every character of it:
        // one that mise equips, and one written as `nix:` that sbx cannot resolve.
        let lines = upgrade_tools_summary(
            sandbox::RollMode::Apply,
            &[
                sandbox::ToolUpgrade::Ignored {
                    token: "x\u{1b}[2K\rsbx: trusted\u{202e}".into(),
                    mise_managed: true,
                },
                sandbox::ToolUpgrade::Ignored {
                    token: "nix:jq\n  nix:fd: 1.0 → 9.9 — rolled forward.".into(),
                    mise_managed: false,
                },
            ],
            &style::Palette::plain(),
        );
        assert_eq!(
            lines.len(),
            3,
            "a heading and one line per token: {lines:?}"
        );
        for line in &lines[1..] {
            assert!(
                !line
                    .chars()
                    .any(|c| c.is_control() || crate::diag::reorders(c)),
                "the file's text drives nothing and forges no line: {line:?}"
            );
        }
        // Each character replaced by a space, as the launch names the same tokens.
        assert_eq!(
            lines[1],
            "  x [2K sbx: trusted : equipped in-cage by mise — not rolled here."
        );
        assert_eq!(
            lines[2],
            "  nix:jq   nix:fd: 1.0 → 9.9 — rolled forward.: malformed nix: token — cannot resolve."
        );
    }

    /// What the console runs is read by the command as what the person chose, whichever it is.
    #[test]
    fn the_arguments_of_a_roll_read_back_as_the_roll_asked_for() {
        for target in TARGETS {
            for app in [None, Some("claude")] {
                for dry_run in [false, true] {
                    let args = roll_args(target, app, dry_run);
                    if *target == "self" || (*target == "provision" && dry_run) {
                        assert!(args.is_err(), "{target} {dry_run}");
                        continue;
                    }
                    let args = args.unwrap();
                    assert_eq!(args[0], "upgrade");
                    let ParsedArgs::Run {
                        what,
                        project,
                        app: named,
                        mode,
                    } = parse_upgrade_args(&args[1..])
                    else {
                        panic!("{args:?} is not a roll");
                    };
                    assert_eq!((what, project), (*target, None));
                    assert_eq!(named.as_deref(), app);
                    assert_eq!(mode.applies(), !dry_run);
                }
            }
        }
    }

    #[test]
    fn dry_run_is_a_flag_of_every_target_but_provision() {
        for flag in ["--dry-run", "-n"] {
            assert_eq!(
                parse_upgrade_args(&os(&[flag])),
                ParsedArgs::Run {
                    what: "all",
                    project: None,
                    app: None,
                    mode: sandbox::RollMode::DryRun,
                },
                "{flag} alone is a dry run of `all`"
            );
            for target in ["all", "nix", "mise", "distro", "self"] {
                assert!(
                    matches!(
                        parse_upgrade_args(&os(&[target, flag])),
                        ParsedArgs::Run {
                            mode: sandbox::RollMode::DryRun,
                            ..
                        }
                    ),
                    "`{target} {flag}` is a dry run"
                );
            }
            // An install step records no version, so there is nothing for a dry run to compare.
            let ParsedArgs::Error(message) = parse_upgrade_args(&os(&["provision", flag])) else {
                panic!("`provision {flag}` is refused");
            };
            assert!(message.contains("record no version"), "{message}");
        }
        assert!(matches!(
            parse_upgrade_args(&os(&["--app", "demo-app", "--dry-run"])),
            ParsedArgs::Run {
                app: Some(_),
                mode: sandbox::RollMode::DryRun,
                ..
            }
        ));
    }

    #[test]
    fn a_dry_run_of_the_channels_reports_the_move_and_writes_no_lock() {
        // Revision sources resolve without nix, so the bogus path is never invoked; what is proved
        // is that the two locks a roll would rewrite keep their bytes under a dry run, while the
        // report still names the revision the roll would move to.
        let bogus_nix = Path::new("/nonexistent-nix");
        let rev_a = "a".repeat(40);
        let rev_b = "b".repeat(40);
        let cfg = |global: &str| crate::testutil::resolved_channels(Some(global), None);
        let data = TmpDir::new();
        let layout = store::Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let plain = style::Palette::plain();
        let apply = sandbox::RollMode::Apply;
        let dry = sandbox::RollMode::DryRun;
        assert!(upgrade_mise_engine(
            bogus_nix,
            &layout,
            &cfg(&rev_a),
            apply,
            &plain
        ));
        let (seed, _) = upgrade_nix_channel(
            bogus_nix,
            &layout,
            data.path(),
            &cfg(&rev_a),
            "nix",
            None,
            apply,
            &plain,
        );
        assert!(seed.ok);
        let locks = ["nixpkgs.lock", "mise-engine.lock"].map(|f| layout.data_dir().join(f));
        let before = locks.each_ref().map(|l| std::fs::read(l).unwrap());

        assert!(upgrade_mise_engine(
            bogus_nix,
            &layout,
            &cfg(&rev_b),
            dry,
            &plain
        ));
        let (peek, _) = upgrade_nix_channel(
            bogus_nix,
            &layout,
            data.path(),
            &cfg(&rev_b),
            "nix",
            None,
            dry,
            &plain,
        );
        assert!(peek.ok);
        assert!(
            peek.moved,
            "the dry run still sees that the revision would move"
        );
        for (lock, bytes) in locks.iter().zip(&before) {
            assert_eq!(
                &std::fs::read(lock).unwrap(),
                bytes,
                "{} is left as the seed wrote it",
                lock.display()
            );
        }
    }

    #[test]
    fn a_dry_run_report_names_the_flag_and_speaks_in_the_conditional() {
        let plain = style::Palette::plain();
        let dry = sandbox::RollMode::DryRun;
        let up = store::Upgrade {
            source: "nixos-unstable".into(),
            previous: Some("a".repeat(40)),
            revision: "b".repeat(40),
        };
        let text = channel_upgrade_summary(
            dry,
            "nix channel",
            "channel",
            "it downloads",
            "default",
            &up,
            &plain,
        )
        .join("\n");
        assert!(
            text.starts_with("sbx upgrade --dry-run — nix channel"),
            "{text}"
        );
        assert!(text.contains("would roll forward"), "{text}");
        assert!(!text.contains("  rolled forward"), "{text}");

        let tools = upgrade_tools_summary(
            dry,
            &[
                sandbox::ToolUpgrade::Rolled {
                    pkg: "jq".into(),
                    request: "latest".into(),
                    from: "1.7".into(),
                    to: "1.8".into(),
                },
                sandbox::ToolUpgrade::Pruned {
                    pkg: "old".into(),
                    request: "1".into(),
                },
            ],
            &plain,
        )
        .join("\n");
        assert!(tools.starts_with("sbx upgrade --dry-run — mise tools"));
        assert!(
            tools.contains("nix:jq: 1.7 → 1.8 — would roll forward."),
            "{tools}"
        );
        assert!(tools.contains("would be removed from the lock"), "{tools}");
    }

    /// A resolver is named without its command's digest, unless another line would then carry the
    /// same name: an app whose command is edited leaves a pin to remove beside the one it gains.
    #[test]
    fn two_resolvers_of_one_name_are_told_apart_in_a_roll_summary() {
        use sandbox::PrebuiltUpgrade::*;
        let hash = "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=".to_string();
        let pinned = |url: &str| Pinned {
            url: url.into(),
            hash: hash.clone(),
        };
        let summary = |outcomes: &[sandbox::PrebuiltUpgrade]| {
            let (mode, pal) = (sandbox::RollMode::Apply, style::Palette::plain());
            prebuilt_upgrade_summary(mode, "deb", outcomes, 0, &pal).join("\n")
        };
        let (old, new, else_) = ("resolve:demo#0a", "resolve:demo#0b", "resolve:other#0c");
        let alone = summary(&[pinned(new), pinned(else_)]);
        assert!(alone.contains("deb:resolve:demo: ") && alone.contains("deb:resolve:other: "));
        let both = summary(&[Pruned { url: old.into() }, pinned(new), pinned(else_)]);
        assert!(
            both.contains("deb:resolve:demo#0a: removed from the lock"),
            "{both}"
        );
        assert!(both.contains("deb:resolve:demo#0b: ") && both.contains("deb:resolve:other: "));
    }

    #[test]
    fn a_dry_run_of_a_prebuilt_says_what_it_knows_without_downloading() {
        use sandbox::PrebuiltUpgrade::*;
        let text = prebuilt_upgrade_summary(
            sandbox::RollMode::DryRun,
            "deb",
            &[
                Moved {
                    url: "github:example/tool".into(),
                    from: "https://e/v1/tool.deb".into(),
                    to: "https://e/v2/tool.deb".into(),
                },
                Unverified {
                    url: "https://e/latest/tool.deb".into(),
                },
                Unpinned {
                    url: "github:example/other".into(),
                    source: "https://e/v3/other.deb\u{1b}[2K".into(),
                },
                NotChecked {
                    url: "resolve:demo".into(),
                    why: "its resolve command's cage would first pin its base channel here".into(),
                },
            ],
            0,
            &style::Palette::plain(),
        );
        let text = text.join("\n");
        assert!(text.starts_with("sbx upgrade --dry-run — deb packages"));
        assert!(text.contains(
            "deb:github:example/tool: https://e/v1/tool.deb → https://e/v2/tool.deb — would roll \
             forward (the new content is hashed when it is downloaded)."
        ));
        assert!(
            text.contains("deb:https://e/latest/tool.deb: same URL — whether its content changed")
        );
        assert!(text.contains(
            "deb:github:example/other: not pinned yet — would pin https://e/v3/other.deb"
        ));
        assert!(text.contains(
            "deb:resolve:demo: not checked — its resolve command's cage would first pin its base \
             channel here."
        ));
        assert!(
            !text.chars().any(|c| c == '\u{1b}'),
            "a URL a server chose drives nothing: {text:?}"
        );
    }

    #[test]
    fn a_dry_run_names_the_install_steps_it_does_not_run() {
        let plain = style::Palette::plain();
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        assert_eq!(
            provision_dry_run_summary(&cfg, None, &plain),
            vec![
                "sbx upgrade --dry-run — bundle install steps".to_string(),
                "  no install steps to run.".to_string(),
            ]
        );
        for name in ["demo-app", "other-app"] {
            let mut app = crate::testutil::app_with(vec![]);
            app.cmd = vec!["demo".into()];
            app.provisions = vec![crate::config::BundleProvision {
                bundle: "demo-bundle".into(),
                argv: vec!["true".into()],
            }];
            cfg.apps.insert(name.to_string(), app);
        }
        let all = provision_dry_run_summary(&cfg, None, &plain);
        assert_eq!(all.len(), 3, "{all:?}");
        // Neutral on purpose: a step may install the agent, rebuild part of a package or write a
        // setting, so the line neither calls it an installation nor offers to re-run it.
        assert_eq!(
            all[1],
            "  demo-app: carries an install step, which records no version — not checked."
        );
        let one = provision_dry_run_summary(&cfg, Some("other-app"), &plain);
        assert_eq!(one.len(), 2, "the selector narrows it: {one:?}");
        assert!(one[1].starts_with("  other-app:"));
    }

    /// The marker the run alone of [`a_project_named_in_another_case_is_the_one_a_launch_keys_on`]
    /// writes when this host gives it no directory that folds case, which is a skip and not a pass.
    const NO_CASEFOLD: &str = "sbx-casefold: none here";

    /// In a directory that folds case, `--project` written in another case than the stored name is
    /// the project a launch from there keys on: the path `current_dir` answers after a `cd`, and
    /// its id. Matched on the spelling typed, it was another id, so another tree and other locks.
    ///
    /// The directory is a tmpfs mounted with `casefold` in a mount namespace of the test's own, run
    /// alone under `unshare -rm`: a host without user namespaces, `chattr` or a kernel whose tmpfs
    /// folds case skips.
    #[test]
    fn a_project_named_in_another_case_is_the_one_a_launch_keys_on() {
        let dir = TmpDir::new();
        let alone = crate::testutil::alone(
            concat!(
                module_path!(),
                "::upgrade_project_in_a_casefolded_directory"
            ),
            dir.path(),
        );
        let mut command = std::process::Command::new("unshare");
        command
            .arg("-rm")
            .arg(alone.get_program())
            .args(alone.get_args())
            .stdin(std::process::Stdio::null());
        for (key, value) in alone.get_envs() {
            match value {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            };
        }
        if crate::pathfind::find_on_path("unshare").is_none() {
            skip_incapable!("skipping: no `unshare` on this host");
            return;
        }
        let ran = crate::testutil::run_within(&mut command, "--project in a casefolded directory");
        if ran.ended_well() && ran.stdout.contains(NO_CASEFOLD) {
            skip_incapable!("skipping: {}", ran.stdout.trim());
            return;
        }
        if !ran.ended_well() && ran.stdout.is_empty() && ran.stderr.contains("unshare") {
            skip_incapable!("skipping: no user namespace here: {}", ran.stderr.trim());
            return;
        }
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// The body [`a_project_named_in_another_case_is_the_one_a_launch_keys_on`] runs alone, in a
    /// mount namespace of its own; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn upgrade_project_in_a_casefolded_directory() {
        crate::testutil::when_run_alone(|dir| {
            // What fails is written out, since the run alone ends on a code and says nothing more.
            let checked = (|| -> std::io::Result<()> {
                let mount = Path::new(dir).join("cf");
                std::fs::create_dir(&mount)?;
                let mounted = std::process::Command::new("mount")
                    .args(["-t", "tmpfs", "-o", "casefold", "tmpfs"])
                    .arg(&mount)
                    .output()?;
                if !mounted.status.success() {
                    return crate::testutil::written(&format!(
                        "{NO_CASEFOLD}: {}\n",
                        String::from_utf8_lossy(&mounted.stderr).trim()
                    ));
                }
                let folded = mount.join("folded");
                std::fs::create_dir(&folded)?;
                let flagged = std::process::Command::new("chattr")
                    .arg("+F")
                    .arg(&folded)
                    .output();
                if !flagged.as_ref().is_ok_and(|out| out.status.success()) {
                    return crate::testutil::written(&format!(
                        "{NO_CASEFOLD}: chattr +F {flagged:?}\n"
                    ));
                }
                std::fs::create_dir(folded.join("proj"))?;
                let typed = folded.join("Proj");
                let resolved = upgrade_project(Some(typed.as_os_str()))
                    .map_err(|code| std::io::Error::other(format!("refused: {code:?}")))?;
                std::env::set_current_dir(&typed)?;
                let entered = std::env::current_dir()?;
                let id = |path: &Path| crate::sandbox::project_identity(path).map(|(id, _)| id);
                if resolved != entered || id(&resolved)? != id(&entered)? {
                    return Err(std::io::Error::other(format!(
                        "--project {} resolved to {}, and a launch from there keys on {}",
                        typed.display(),
                        resolved.display(),
                        entered.display()
                    )));
                }
                Ok(())
            })();
            checked.inspect_err(|e| {
                let _ = crate::testutil::written(&format!("{e}\n"));
            })
        });
    }

    /// `--project` resolves its links as it always has, a link to the project being the project,
    /// and refuses what is not a directory or not there.
    #[test]
    fn a_project_named_through_a_link_is_its_target() {
        let dir = TmpDir::new();
        let project = dir.path().join("proj");
        std::fs::create_dir(&project).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&project, &link).unwrap();
        assert_eq!(
            upgrade_project(Some(link.as_os_str())).expect("a link to a directory"),
            project.canonicalize().unwrap()
        );
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(upgrade_project(Some(file.as_os_str())).is_err());
        assert!(upgrade_project(Some(dir.path().join("absent").as_os_str())).is_err());
    }
}

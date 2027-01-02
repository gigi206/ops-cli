//! The key-editing verbs behind `sbx config`: `get`, `set`, `add`, `rm`, `unset`, `path`, `edit`.
//!
//! This is the half of the family that touches the filesystem, the trust store and `$EDITOR`.
//! Every write-side security decision is here — which scopes carry a trust gate at all, what
//! `--trust` may bless before a write happens, and what an edit does to a trusted file's marker —
//! with no rendering code around it.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::cli::confirm::{
    render_config_same_value, render_config_unchanged, render_config_write, render_list_edit,
    render_list_unchanged, render_trusted_whole_file,
};
use crate::cli::trust::TrustOutcome;
use crate::{ScopeArgs, config_cwd, split_scope};
use crate::{config, diag, style, trust};

use super::config_usage;

/// Rewrite a dotted `key` to address it under app `name`'s table — the `--app <name>` sugar, so
/// `set --app demo network shared` writes `app.demo.network`.
///
/// The name keys a single TOML table segment, so a name that carries a `.` (which `sbx net … -a`
/// and the loader both accept) is quoted: `--app my.app` addresses `app."my.app".<key>`, which the
/// quote-aware key splitter behind every read and write reads back as the one segment `my.app`. A
/// name that needs no quoting keeps the bare spelling, so the common key is unchanged. Quoting is
/// unconditionally safe here because a valid app name cannot itself contain a quote — the charset
/// [`config::is_valid_app_name`] admits is `[A-Za-z0-9._-]` — and a name that no app could ever
/// carry is rejected outright before any rewriting.
fn app_prefixed_key(name: &str, key: &str) -> Result<String, String> {
    app_table(name).map(|table| format!("{table}.{key}"))
}

/// The key of app `name`'s own table, `app.<name>`, which [`app_prefixed_key`] addresses a key
/// under: quoted and refused as it says.
fn app_table(name: &str) -> Result<String, String> {
    if !config::is_valid_app_name(name) {
        return Err(format!(
            "invalid app name `{}`: 1–64 of [A-Za-z0-9._-], not beginning with `-`",
            diag::visible(name)
        ));
    }
    if name.contains('.') {
        return Ok(format!("app.\"{name}\""));
    }
    Ok(format!("app.{name}"))
}

/// What `config get` prints for `value`: to a terminal, the text [`diag::visible`] makes of it; to
/// anything else, the value as the file holds it.
///
/// The target is by default the project's `.sbx.toml`, read whether or not it is trusted, and a TOML
/// string carries any character through its escapes: printed as it is, a value could drive the
/// terminal of the person reading it. A script reading `$(sbx config get <key>)` is handed the
/// value itself, which is what the verb is for.
fn get_output(value: &str, to_terminal: bool) -> std::borrow::Cow<'_, str> {
    match to_terminal {
        true => std::borrow::Cow::Owned(diag::visible(value)),
        false => std::borrow::Cow::Borrowed(value),
    }
}

/// `sbx config get <key>`: print the value declared at a dotted key in the target layer file
/// (`--local` by default). This reads the *raw declared* value in that one file; for the
/// *effective resolved* value across layers, use `sbx config show` / `sbx config show --json`. An
/// unset key OR a read/parse error both exit 1 (each prints a distinct stderr line saying which); a
/// usage problem exits 2.
pub(super) fn config_get(args: &[OsString]) -> ExitCode {
    let ScopeArgs {
        positionals,
        scope,
        trust,
        app,
        ..
    } = match split_scope(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            diag::error(&format!("sbx: config get: {e}"));
            return config_usage("get");
        }
    };
    if let Some(code) = reject_trust("get", trust) {
        return code;
    }
    if let [_, extra, ..] = positionals.as_slice() {
        diag::error(&format!(
            "sbx: config get: {}",
            crate::cli::unexpected_argument(extra.as_ref(), &["config", "get"])
        ));
        return ExitCode::from(2);
    }
    if positionals.len() != 1 {
        return config_usage("get");
    }
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (path, key, _by) =
        match resolve_key_target("get", &scope, app.as_deref(), &positionals[0], &cwd) {
            Ok(t) => t,
            Err(code) => return code,
        };
    let reach = config::manage::Reach::of(&scope, app.as_deref(), &path);
    match config::manage::get(&path, &key) {
        Ok(Some(v)) => {
            outln!("{}", get_output(&v, std::io::stdout().is_terminal()));
            ExitCode::SUCCESS
        }
        Ok(None) => {
            diag::error(&format!(
                "sbx: config: `{}` is not set in {}",
                diag::visible(&key),
                diag::visible_path(&path)
            ));
            ExitCode::from(1)
        }
        Err(e) => {
            diag::error(&format!("sbx: config: {}", reach.refusal(e)));
            ExitCode::FAILURE
        }
    }
}

/// Reject `--app` on a verb that takes no key (`path` prints a file path; `edit` opens the whole
/// file) — there is nothing for the app rewrite to apply to. Returns the usage exit code when an
/// `--app` was passed, else `None`.
fn reject_app(verb: &str, app: &Option<String>) -> Option<ExitCode> {
    if app.is_some() {
        diag::error(&format!(
            "sbx: config {verb}: `--app` does not apply to `{verb}` (it takes no key)"
        ));
        Some(config_usage(verb))
    } else {
        None
    }
}

/// Reject `--trust` on a verb that writes nothing (`get` reads a value; `path` prints a file path).
///
/// [`crate::split_scope`] parses the flag for every verb that takes a scope, so a read-only verb
/// receives it and has nothing to do with it. Accepting it silently is the worst of the three
/// options: it tells whoever typed `get` where they meant `set` — or who believes `path --trust`
/// arms something — that a security setting was recorded when none was, and it is the same
/// mistaken belief the trust-carrying verbs answer with a note. The neighbouring [`reject_app`]
/// already refuses an inapplicable flag rather than dropping it; this holds `--trust` to that.
///
/// Returns the usage exit code when `--trust` was passed, else `None`.
fn reject_trust(verb: &str, trust: bool) -> Option<ExitCode> {
    if trust {
        diag::error(&format!(
            "sbx: config {verb}: `--trust` does not apply to `{verb}` (it writes nothing)"
        ));
        Some(config_usage(verb))
    } else {
        None
    }
}

/// How a write to a config file meets the trust gate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gate {
    /// What trusting the file can mean, and so whether a write to it passes a trust gate at all:
    /// only a [`config::TrustBy::Marker`] does.
    by: config::TrustBy,
    /// The config the marker is read and recorded under, and the one a message about trust names:
    /// the file written, or the link the project's `.sbx.toml` is to it.
    config: PathBuf,
}

impl Gate {
    /// Whether a write passes a gate, whose marker it re-arms.
    fn stands(&self) -> bool {
        self.by == config::TrustBy::Marker
    }
}

/// The [`Gate`] of the file at `path`, which `scope` names from `cwd`.
///
/// A file trusted **by location** has no marker for the loader to consult: the global config, and
/// a `-c` file that is the global config or a file of `apps/`, `bundles/` or `net-groups/` beside
/// it, however it is spelled, or the file one of them links to. `-g` names the global config, or
/// with `--app <name>` that app's profile. The project `.sbx.toml`, and a `-c` file of that name,
/// are hashed and gated. No trust is recorded for any other `-c` file, since a launch reads a
/// marker only for a project's `.sbx.toml`, so none is written or asked for: save the one the
/// `.sbx.toml` of `cwd` links to ([`config::is_read_as_the_project_config`]), which a launch from
/// there reads under the marker of that link. A write to it is a write to the project's config.
///
/// One definition, shared by the key-writing verbs and by `edit`, because a second one is exactly how
/// `edit` came to write a marker nothing reads and report a gate that does not exist.
fn scope_trust(scope: &config::manage::Scope, path: &Path, cwd: &Path) -> Gate {
    let by = match scope {
        config::manage::Scope::Global => config::TrustBy::Location,
        config::manage::Scope::Local => config::TrustBy::Marker,
        config::manage::Scope::File(path) => config::trust_by(path),
    };
    if by == config::TrustBy::Unrecorded && config::is_read_as_the_project_config(cwd, path) {
        return Gate {
            by: config::TrustBy::Marker,
            config: cwd.join(config::PROJECT_CONFIG),
        };
    }
    Gate {
        by,
        config: path.to_path_buf(),
    }
}

/// What a `--trust` on a key-writing verb blesses: the text the verb composed for the config, and
/// the covered files (mise, sops) [`admit_config_write`] judged before the write. The two travel together
/// because the trust marker covers both, and both have to be bytes that were admitted rather than a
/// later read of the path — see [`crate::trust::trust_written`].
struct Attested<'a> {
    /// The config text the verb composed and wrote.
    text: &'a str,
    /// The files its trust covers, as the gate read them.
    mise: &'a trust::TrustInputs,
}

/// Read the trust verdict for a write, **before** the write happens, and refuse the one write that
/// would bless bytes the user has never approved.
///
/// Three answers in one pass, because all come from the same read and all must precede the edit:
///
/// - The returned trust state is what [`report_write_trust`] needs to say whether this edit
///   re-armed a gate, or left one as it stood. It has to be read first: the write changes the file,
///   and so its verdict. A file with no gate, or with no store to read a marker from, was never
///   approved.
/// - The returned covered files (mise, sops) are the ones this verdict covers, and [`report_write_trust`] hands
///   them to [`crate::trust::trust_written`] so the marker attests to what was judged here. A
///   second read at bless time would be a second answer, and the project tree is bound read-write
///   into the cage — so an in-cage write landing in between would be blessed unreviewed.
/// - `--trust` on a file that exists and is not trusted is **refused** (exit 2), because the flag
///   blesses the whole current file — every security field in it, including the ones the user has
///   not read. It is the same admission [`crate::local_save_permitted`] applies to `sbx net allow
///   --local`, and calling that function is the point: one definition of when sbx may bless.
///
/// The refusal lands before the edit deliberately. Writing and *then* declining to bless would leave
/// a modified, untrusted file — worse than either outcome, since the user must now review bytes sbx
/// changed under them.
///
/// A write `--trust` will bless is also held to what this read found ([`config::manage::admit_write`]),
/// through the returned guard: the edit reads the file again, and a file put in place between the
/// two reads is refused rather than written into and blessed. So is an edit whose trust would cover
/// a mise or sops file that is none of those returned ([`config::manage::Admission::blessing`]).
///
/// A config that is a link is refused first, whatever its gate
/// ([`config::manage::ManageError::Link`]): the write would replace the link, and the file a launch
/// reads through it would stay as it was. The refusal names the command that writes that file by
/// name: `words` are the key as the file holds it ([`resolve_key_target`]) and the values given, so
/// no `--app` is needed to reach it.
///
/// Scope decides the gate, not the verb ([`scope_trust`]): a `-c` file named `.sbx.toml` carries a
/// trust marker like the project's own config, so it is admitted the same way. A file trusted by
/// *location* is exempt — the global config, an app profile, a bundle, an egress group — and so is
/// any other `-c` file, which no trust is recorded for, because there is no marker to bless. The
/// verdict is the gate's own config's ([`Gate::config`]), whose bytes are those of `path`.
fn admit_config_write(
    verb: &str,
    path: &Path,
    words: &[&str],
    reach: &config::manage::Reach,
    gate: &Gate,
    trust_flag: bool,
    store_dir: Option<&Path>,
) -> Result<
    (
        trust::TrustState,
        trust::TrustInputs,
        Option<config::manage::Admission>,
    ),
    ExitCode,
> {
    const NEVER: trust::TrustState = trust::TrustState::Untrusted;
    if let Some(target) = config::manage::link_at(path) {
        // A word that begins with `-` is read as an option, unless a `--` has ended them.
        let ended = match words.iter().any(|word| word.starts_with('-')) {
            true => "-- ",
            false => "",
        };
        let words: Vec<String> = words
            .iter()
            .map(|word| config::view::shell_word(&diag::visible(word)))
            .collect();
        let way = format!(
            "`sbx config {verb} -c {} {ended}{}` writes it",
            config::manage::path_word(&target),
            words.join(" ")
        );
        diag::error(&format!(
            "sbx: config {verb}: {}",
            config::manage::link_refusal(path, &target, &way)
        ));
        return Err(ExitCode::FAILURE);
    }
    if !gate.stands() {
        return Ok((NEVER, trust::TrustInputs::new(), None));
    }
    let gated = gate.config.as_path();
    if trust_flag {
        refuse_an_untrustable_path(verb, gated)?;
    }
    // No store means no marker can be read and none can be written: `--trust` cannot bless anything,
    // which `report_write_trust` says in its own words. Nothing to admit.
    let Some(dir) = store_dir else {
        return Ok((NEVER, trust::TrustInputs::new(), None));
    };
    // Whether the config exists is answered by the read the verdict was computed over. The mise
    // files stay a read of their own: for an absent config the attested inputs are empty, so one
    // that appears or goes between the two reads can only leave a marker that no longer matches.
    let trust::Judged {
        state,
        inputs: mise,
        read,
        untrustable,
    } = trust::admission(dir, gated);
    let has_mise = !trust::mise_files_for(gated, read.bytes()).is_empty();
    if trust_flag && !crate::local_save_permitted(read.exists(), state, has_mise) {
        // The config's path as each refusal names it: a line break in it is written out.
        let shown = diag::visible_path(gated);
        let word = config::manage::path_word(gated);
        // Nothing to review and nothing to bless while a file the trust covers cannot be read: `sbx
        // trust` and `sbx config edit --trust` meet the same refusal.
        if let Some(why) = untrustable {
            diag::error(&format!(
                "sbx: config {verb}: cannot trust {why}, then retry"
            ));
            return Err(ExitCode::from(2));
        }
        // A project with no config yet and a mise file beside it is a third case, and it names a
        // different file: `--trust` there would bless the mise file along with the one line sbx is
        // about to write. Saying the missing config "is not trusted" would point at the wrong file
        // and offer a command that cannot run on a file that does not exist.
        if !read.exists() {
            let names = trust::mise_files_listed(gated, read.bytes());
            diag::error(&format!(
                "sbx: config {verb}: `--trust` here would also trust {names} with the config it \
                 creates — content sbx did not write and you have not reviewed"
            ));
            diag::hint(&format!(
                "       create the config (`touch {word}` is enough), review {names}, run \
                 `sbx trust {word}`, then retry"
            ));
            return Err(ExitCode::from(2));
        }
        // The two refused states read very differently to whoever hit them. "Never trusted" is a
        // file you have not vetted; "changed since" is one you *did* vet, whose current bytes are
        // not the ones you approved.
        let why = if state == trust::TrustState::Changed {
            "changed since you trusted it"
        } else {
            "is not trusted"
        };
        diag::error(&format!(
            "sbx: config {verb}: {shown} {why} — `--trust` blesses the whole file, \
             including what you have not read"
        ));
        diag::hint(&reach.commands_in(&format!(
            "       review it and run `sbx trust {word}`, then retry — or use \
             `sbx config edit --trust`, which shows what trusting it grants before it trusts it"
        )));
        return Err(ExitCode::from(2));
    }
    let admission =
        trust_flag.then(|| config::manage::admit_write(path, read).blessing(gated, &mise));
    Ok((state, mise, admission))
}

/// Refuse `--trust` on a gated config at `path` when sbx records no trust for that path, one that
/// is not valid UTF-8 ([`trust::records_trust_for`]): the write would land, the trust that must
/// follow it would fail, and the two ways the trust gate's refusal names, `sbx trust` and `sbx
/// config edit --trust`, refuse such a path too. Checked before anything is written, and before an
/// editor opens. Code `1`, as the rule verbs' refusal of the same path is
/// ([`crate::refuse_an_untrustable_local_config`]). It names the two ways that work: the same
/// command without `--trust`, which a removal or a free field needs, and `--global` for a security
/// field, which a project file there never applies; `--global` alone would remove nothing from the
/// project's file.
fn refuse_an_untrustable_path(verb: &str, path: &Path) -> Result<(), ExitCode> {
    if trust::records_trust_for(path) {
        return Ok(());
    }
    diag::error(&format!(
        "sbx: config {verb}: {}: {}, so `--trust` cannot bless it; nothing was written",
        diag::visible_path(path),
        trust::NO_TRUST_FOR_PATH
    ));
    diag::hint(
        "       without `--trust` it goes through and applies what an untrusted file does; a \
         security field applies only from --global",
    );
    Err(ExitCode::FAILURE)
}

/// The file a key-taking verb reads on a line naming `scope` and `app`, and the table its keys are
/// addressed under in it: what [`resolve_key_target`] resolves for any key, for the completion of a
/// `<key>`, which must not write to the terminal. `None` where the verb refuses the line before it
/// reads a key: an app name no app can carry, or no global config directory to find the file in.
pub(crate) fn key_file(
    scope: &config::manage::Scope,
    app: Option<&str>,
    cwd: &Path,
) -> Option<(PathBuf, Option<String>)> {
    use config::manage::{self, Scope};
    match (app, scope) {
        (None, _) => Some((manage::scope_path(scope, cwd).ok()?, None)),
        (Some(name), Scope::Global) => {
            if !config::is_valid_app_name(name) {
                return None;
            }
            Some((manage::scope_app_path(scope, cwd, name).ok()?, None))
        }
        (Some(name), _) => {
            let table = app_table(name).ok()?;
            Some((manage::scope_path(scope, cwd).ok()?, Some(table)))
        }
    }
}

/// Resolve the file a key-taking verb (`get`/`set`/`unset`) targets and the dotted key within it,
/// applying the `--app <name>` routing and reporting whether the target is trust-gated.
///
/// The routing mirrors `sbx net … -a <name>`: a **global** app lives in its own profile file
/// `apps/<name>.toml` with **top-level** keys, so the key is used as-is; an app declared **inline**
/// (a project `.sbx.toml` or a `-c` file) is addressed under its `app.<name>.` table, with the name
/// quoted when it carries a `.` ([`app_prefixed_key`]). Every name the loader accepts is therefore
/// addressable in both scopes — at `-g` it keys the profile *filename*, inline it keys one table
/// segment — so the two agree on which apps exist.
///
/// The returned [`Gate`] drives the trust note ([`scope_trust`]): only a project's
/// config is gated, and re-arms a trust marker. Any resolution error is already reported to
/// stderr, so the caller just returns the carried exit code.
fn resolve_key_target(
    verb: &str,
    scope: &config::manage::Scope,
    app: Option<&str>,
    raw_key: &str,
    cwd: &Path,
) -> Result<(PathBuf, String, Gate), ExitCode> {
    use config::manage::{self, Scope};
    let scope_file = |scope: &Scope| -> Result<(PathBuf, Gate), ExitCode> {
        let path = manage::scope_path(scope, cwd).map_err(|e| {
            diag::error(&format!("sbx: config: {e}"));
            ExitCode::FAILURE
        })?;
        let gate = scope_trust(scope, &path, cwd);
        Ok((path, gate))
    };
    match (app, scope) {
        (None, _) => {
            let (path, gate) = scope_file(scope)?;
            Ok((path, raw_key.to_string(), gate))
        }
        (Some(name), Scope::Global) => {
            // A global app is its own profile file with top-level keys. The name keys that
            // filename, so validate it (anti-traversal) the way `sbx net … -a <name> -g` does.
            if !config::is_valid_app_name(name) {
                diag::error(&format!(
                    "sbx: config {verb}: invalid app name `{}`",
                    diag::visible(name)
                ));
                return Err(config_usage(verb));
            }
            let path = manage::scope_app_path(scope, cwd, name).map_err(|e| {
                diag::error(&format!("sbx: config: {e}"));
                ExitCode::FAILURE
            })?;
            let gate = scope_trust(scope, &path, cwd);
            Ok((path, raw_key.to_string(), gate))
        }
        (Some(name), _) => {
            // An inline app (project `.sbx.toml` or a `-c` file) is addressed under `app.<name>.`.
            let key = app_prefixed_key(name, raw_key).map_err(|e| {
                diag::error(&format!("sbx: config {verb}: {e}"));
                config_usage(verb)
            })?;
            let (path, gate) = scope_file(scope)?;
            Ok((path, key, gate))
        }
    }
}

/// `sbx config set <key> <value>`: write a string value at a dotted key in the target layer file
/// (`--local` by default), preserving the rest of the file's comments and formatting. Because the
/// trust gate hashes the whole file, any edit re-arms it — so a write to a trusted file warns that
/// a launch stops until `sbx trust`, and `--trust` re-trusts in one step.
pub(super) fn config_set(args: &[OsString]) -> ExitCode {
    let ScopeArgs {
        positionals,
        scope,
        trust,
        app,
        ..
    } = match split_scope(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            diag::error(&format!("sbx: config set: {e}"));
            return config_usage("set");
        }
    };
    if let Some(extra) = positionals.get(2) {
        diag::error(&format!(
            "sbx: config set: {}",
            crate::cli::unexpected_argument(extra.as_ref(), &["config", "set"])
        ));
        return ExitCode::from(2);
    }
    if positionals.len() != 2 {
        return config_usage("set");
    }
    let val = &positionals[1];
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (path, key, gate) =
        match resolve_key_target("set", &scope, app.as_deref(), &positionals[0], &cwd) {
            Ok(t) => t,
            Err(code) => return code,
        };
    let reach = config::manage::Reach::of(&scope, app.as_deref(), &path);
    let store_dir = trust::default_store_dir();
    let (was, admitted_mise, _admission) = match admit_config_write(
        "set",
        &path,
        &[&key, val],
        &reach,
        &gate,
        trust,
        store_dir.as_deref(),
    ) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let launch = LaunchRefusals::before(&cwd, &path);

    match config::manage::set(&path, &key, val) {
        Ok(written) if written.outcome == config::manage::SetOutcome::Unchanged => {
            // Nothing was written, so the trust marker still matches and the gate is not re-armed —
            // the same reasoning (and the same silence about trust) as `add`/`rm` on a no-op.
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!("{}", render_config_same_value(&key, &path, &pal));
            ExitCode::SUCCESS
        }
        Ok(written) => {
            let verb = if written.outcome == config::manage::SetOutcome::Created {
                "set"
            } else {
                "updated"
            };
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!("{}", render_config_write(verb, &key, &path, &pal));
            for note in &written.notes {
                diag::note(&reach.commands_in(note));
            }
            launch.note_introduced(&written.text, Some(&key), &written.notes);
            report_write_trust(
                &path,
                &key,
                written.ignored,
                was,
                trust,
                store_dir.as_deref(),
                &gate,
                &Attested {
                    text: &written.text,
                    mise: &admitted_mise,
                },
            )
        }
        Err(e) => {
            diag::error(&format!("sbx: config: {}", reach.refusal(e)));
            ExitCode::FAILURE
        }
    }
}

/// What a launch from the working directory reads, taken before a write so the verb that writes can
/// name what its write changes of it ([`config::Introduced`]): each refusal it adds, and each
/// credential, task or broker the load then leaves out.
///
/// The project config a launch from there reads is compared as its two contents resolved as
/// approved ([`config::load_as`]), whatever its verdict: a write re-arms an approved file's gate,
/// which the verb reports on its own, and a file not approved, or no longer, holds back its
/// security fields, hiding what they stop once it is approved. Any other file is compared through
/// the load a launch makes, so an app with no table of its own is weighed under the posture of the
/// project the verb runs from. Every read goes through the safety gate the load reads through
/// ([`config::safety::read_safe_bytes`]), whose open does not wait on a FIFO: a file it refuses is
/// compared not at all.
pub(crate) struct LaunchRefusals {
    cwd: PathBuf,
    /// Whether the write lands in the project config a launch from `cwd` reads.
    project: bool,
    /// What a launch stopped on before the write, or nothing when it could not be read.
    before: Option<config::Resolved>,
    /// The file before the write, for what the write means for the layers below it.
    below: config::LayersBelow,
}

impl LaunchRefusals {
    /// Read what a launch from `cwd` stops on before a write to `path`.
    fn before(cwd: &Path, path: &Path) -> Self {
        Self::over(cwd, path, None)
    }

    /// [`Self::before`] over `read`, what a read of `path` through the safety gate found, when the
    /// verb read the file for itself before writing: it hands that read over, so that both weigh
    /// the same bytes. Without one, `path` is read here.
    pub(crate) fn over(cwd: &Path, path: &Path, read: Option<&std::io::Result<Vec<u8>>>) -> Self {
        let project = config::is_read_as_the_project_config(cwd, path);
        let own;
        let read = match read {
            Some(read) => read,
            None => {
                own = config::safety::read_safe_bytes(path);
                &own
            }
        };
        let before = if project {
            match read {
                Ok(bytes) => Self::approved(cwd, bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::approved(cwd, b""),
                Err(_) => None,
            }
        } else {
            Some(config::load(cwd))
        };
        LaunchRefusals {
            cwd: cwd.to_path_buf(),
            project,
            before,
            below: config::LayersBelow::over(path, read),
        }
    }

    /// The configuration a launch from `cwd` resolves once its project config, holding `bytes`,
    /// is approved.
    fn approved(cwd: &Path, bytes: &[u8]) -> Option<config::Resolved> {
        config::load_as(cwd, bytes, trust::TrustState::Trusted).ok()
    }

    /// Whether a launch from `cwd` reads of its project config, now holding `written`, what it read
    /// before the write, its warnings aside: the write took out something no launch read. `false`
    /// for any other file, and for contents that cannot be told.
    fn reads_the_same(&self, written: &str) -> bool {
        let (true, Some(before)) = (self.project, &self.before) else {
            return false;
        };
        let read = |resolved: &config::Resolved| {
            let mut resolved = resolved.clone();
            resolved.warnings.clear();
            format!("{resolved:?}")
        };
        Self::approved(&self.cwd, written.as_bytes())
            .is_some_and(|after| read(before) == read(&after))
    }

    /// Note what the file now holding `written` changes of a launch ([`Self::introduced`]): each
    /// refusal it stops on, and each credential, task or broker left out that the write's own notes,
    /// `said`, do not name. Then what the write means for the layers below the file
    /// ([`Self::below`]). `key` is the key the write set, for a verb that sets one.
    fn note_introduced(&self, written: &str, key: Option<&str>, said: &[String]) {
        let introduced = self.introduced(written);
        let left_out = introduced.left_out_beyond(said);
        for note in introduced.stops.iter().chain(&left_out) {
            diag::note(note);
        }
        self.note_below(written, key);
    }

    /// The notes [`Self::note_introduced`] prints, handed back for a caller that shows them
    /// elsewhere: the refusals a launch now stops on apart from the rest.
    pub(crate) fn notes_introduced(
        &self,
        written: &str,
        said: &[String],
    ) -> (Vec<String>, Vec<String>) {
        let introduced = self.introduced(written);
        let mut notes = introduced.left_out_beyond(said);
        notes.extend(self.below.replaced(written));
        notes.extend(self.below.unbound_brokers(written, None));
        (introduced.stops, notes)
    }

    /// Note what a `network` the write laid leaves behind of the layers below the file, and each
    /// broker of a project none of them binds.
    fn note_below(&self, written: &str, key: Option<&str>) {
        let replaced = self.below.replaced(written);
        for note in replaced
            .iter()
            .chain(&self.below.unbound_brokers(written, key))
        {
            diag::note(note);
        }
    }

    /// What a launch reads otherwise once the file holds `written`: what it stops on and what it
    /// leaves out that it did not before.
    fn introduced(&self, written: &str) -> config::Introduced {
        let Some(before) = &self.before else {
            return config::Introduced::default();
        };
        let after = if self.project {
            match Self::approved(&self.cwd, written.as_bytes()) {
                Some(after) => after,
                None => return config::Introduced::default(),
            }
        } else {
            config::load(&self.cwd)
        };
        config::Introduced::between(before, &after)
    }
}

/// Which end of a list `config add`/`config rm` works on. The two verbs differ only in the call and
/// the words they print, so they share one implementation — the scope parsing, the trust capture,
/// and the no-op reporting are the parts that must not drift between them.
#[derive(Clone, Copy)]
pub(super) enum ListEdit {
    Add,
    Remove,
}

/// `sbx config add <key> <entry>` / `sbx config rm <key> <entry>`: edit ONE entry of a list field,
/// leaving the rest of the list (and the file's comments) alone. This is the ergonomic half of
/// `set`, which replaces a whole list: adding a mask or a host is the common act, and doing it by
/// rewriting the entire array invites dropping an entry by mistake.
///
/// An entry already present (or already absent, for `rm`) leaves the file untouched and says so.
/// That is a security property, not a nicety: an unchanged file keeps its trust marker, so repeating
/// a command cannot disarm a trusted config's security fields behind the user's back.
pub(super) fn config_list_edit(args: &[OsString], op: ListEdit) -> ExitCode {
    let verb = match op {
        ListEdit::Add => "add",
        ListEdit::Remove => "rm",
    };
    let ScopeArgs {
        positionals,
        scope,
        trust,
        app,
        ..
    } = match split_scope(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            diag::error(&format!("sbx: config {verb}: {e}"));
            return config_usage(verb);
        }
    };
    if let Some(extra) = positionals.get(2) {
        diag::error(&format!(
            "sbx: config {verb}: {}",
            crate::cli::unexpected_argument(extra.as_ref(), &["config", verb])
        ));
        return ExitCode::from(2);
    }
    if positionals.len() != 2 {
        return config_usage(verb);
    }
    let entry = &positionals[1];
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (path, key, gate) =
        match resolve_key_target(verb, &scope, app.as_deref(), &positionals[0], &cwd) {
            Ok(t) => t,
            Err(code) => return code,
        };
    let reach = config::manage::Reach::of(&scope, app.as_deref(), &path);
    let store_dir = trust::default_store_dir();
    let (was, admitted_mise, _admission) = match admit_config_write(
        verb,
        &path,
        &[&key, entry],
        &reach,
        &gate,
        trust,
        store_dir.as_deref(),
    ) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let launch = LaunchRefusals::before(&cwd, &path);

    let outcome = match op {
        ListEdit::Add => config::manage::add(&path, &key, entry),
        ListEdit::Remove => config::manage::remove(&path, &key, entry),
    };
    match outcome {
        Ok(written) if written.outcome => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            let (done, preposition) = match op {
                ListEdit::Add => ("added", "to"),
                ListEdit::Remove => ("removed", "from"),
            };
            outln!(
                "{}",
                render_list_edit(done, preposition, entry, &key, &path, &pal)
            );
            for note in &written.notes {
                diag::note(&reach.commands_in(note));
            }
            let set = matches!(op, ListEdit::Add).then_some(key.as_str());
            launch.note_introduced(&written.text, set, &written.notes);
            report_write_trust(
                &path,
                &key,
                written.ignored || (set.is_none() && launch.reads_the_same(&written.text)),
                was,
                trust,
                store_dir.as_deref(),
                &gate,
                &Attested {
                    text: &written.text,
                    mise: &admitted_mise,
                },
            )
        }
        Ok(_) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            let why = match op {
                ListEdit::Add => "is already in",
                ListEdit::Remove => "is not in",
            };
            outln!("{}", render_list_unchanged(entry, why, &key, &path, &pal));
            ExitCode::SUCCESS
        }
        Err(e) => {
            diag::error(&format!("sbx: config: {}", reach.refusal(e)));
            ExitCode::FAILURE
        }
    }
}

/// `sbx config unset <key>`: remove a dotted key from the target layer file. Removing a key that
/// was not set is a no-op (exit 0) that changes nothing — so it never re-arms trust. A removal
/// that does change a trusted file re-arms it, with the same warning as `set`.
pub(super) fn config_unset(args: &[OsString]) -> ExitCode {
    let ScopeArgs {
        positionals,
        scope,
        trust,
        app,
        ..
    } = match split_scope(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            diag::error(&format!("sbx: config unset: {e}"));
            return config_usage("unset");
        }
    };
    if let Some(extra) = positionals.get(1) {
        diag::error(&format!(
            "sbx: config unset: {}",
            crate::cli::unexpected_argument(extra.as_ref(), &["config", "unset"])
        ));
        return ExitCode::from(2);
    }
    if positionals.len() != 1 {
        return config_usage("unset");
    }
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let (path, key, gate) =
        match resolve_key_target("unset", &scope, app.as_deref(), &positionals[0], &cwd) {
            Ok(t) => t,
            Err(code) => return code,
        };
    let reach = config::manage::Reach::of(&scope, app.as_deref(), &path);
    let store_dir = trust::default_store_dir();
    let (was, admitted_mise, _admission) = match admit_config_write(
        "unset",
        &path,
        &[&key],
        &reach,
        &gate,
        trust,
        store_dir.as_deref(),
    ) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let launch = LaunchRefusals::before(&cwd, &path);

    match config::manage::unset(&path, &key) {
        Ok(written) if written.outcome => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!("{}", render_config_write("unset", &key, &path, &pal));
            for note in &written.notes {
                diag::note(&reach.commands_in(note));
            }
            launch.note_introduced(&written.text, None, &written.notes);
            report_write_trust(
                &path,
                &key,
                written.ignored || launch.reads_the_same(&written.text),
                was,
                trust,
                store_dir.as_deref(),
                &gate,
                &Attested {
                    text: &written.text,
                    mise: &admitted_mise,
                },
            )
        }
        Ok(_) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!("{}", render_config_unchanged(&key, &path, &pal));
            ExitCode::SUCCESS
        }
        Err(e) => {
            diag::error(&format!("sbx: config: {}", reach.refusal(e)));
            ExitCode::FAILURE
        }
    }
}

/// `sbx config path`: with no scope flag, show the config files a launch resolves, in order, each
/// with whether it exists — so it is clear where sbx looks (and that a default project `.sbx.toml`
/// need not exist). With an explicit scope (`-l`/`-g`/`-c`), print the single bare path that scope
/// targets — the file `set`/`unset`/`edit` would touch, for scripting and for finding the global
/// config.
pub(super) fn config_path_cmd(args: &[OsString]) -> ExitCode {
    let ScopeArgs {
        positionals,
        scope,
        scope_explicit,
        trust,
        app,
    } = match split_scope(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            diag::error(&format!("sbx: config path: {e}"));
            return config_usage("path");
        }
    };
    if let Some(code) = reject_app("path", &app) {
        return code;
    }
    if let Some(code) = reject_trust("path", trust) {
        return code;
    }
    if let Some(extra) = positionals.first() {
        diag::error(&format!(
            "sbx: config path: {}",
            crate::cli::unexpected_argument(extra.as_ref(), &["config", "path"])
        ));
        return ExitCode::from(2);
    }
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };

    if !scope_explicit {
        // The useful default: the resolution overview. A successful listing even when nothing
        // exists yet — that is the common first-run state, not an error.
        let layers = config::manage::resolution_layers(&cwd);
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        crate::cli::print_document(&render_resolution_layers(&layers, &pal));
        return ExitCode::SUCCESS;
    }

    match config::manage::scope_path(&scope, &cwd) {
        Ok(p) => {
            outln!("{}", p.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            diag::error(&format!("sbx: config: {e}"));
            ExitCode::FAILURE
        }
    }
}

/// Render the config-file resolution overview: each layer in order (global base, project overlay)
/// with its path and whether the file is present. A file whose presence cannot be read (a
/// directory on the way without search permission) says so with the error, rather than reading as
/// absent: an absent layer is one a reader would go and create. A path is written as
/// [`diag::visible_path`] writes it: this view is read by a person, and a directory's name may carry
/// a line break or an escape sequence. A scoped `config path` prints the path as it is, for a script
/// to open. Returned as a string so a test can assert it
/// without a terminal. The label column is padded as plain text before color is applied, so the
/// path column stays aligned regardless of styling.
fn render_resolution_layers(layers: &[config::manage::Layer], pal: &style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, nm, ok, warn, dim, r) = (pal.head, pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{h}config files in resolution order{r} \
         {dim}(global is the base; the project overlays it){r}"
    );
    for layer in layers {
        let label = format!("{:<8}", layer.label);
        match &layer.path {
            Some(p) => {
                let (state, hue) = match p.try_exists() {
                    Ok(true) => ("present".to_string(), ok),
                    Ok(false) => ("absent".to_string(), dim),
                    Err(e) => (format!("cannot be read: {e}"), warn),
                };
                let shown = diag::visible_path(p);
                let _ = writeln!(o, "  {nm}{label}{r}{shown}  {hue}({state}){r}");
            }
            None => {
                let _ = writeln!(o, "  {nm}{label}{r}{dim}(no config directory){r}");
            }
        }
    }
    let _ = writeln!(
        o,
        "{}",
        style::dim_prose("for the resolved values, see `sbx config show`.", pal)
    );
    o
}

/// Whether `editor` is a bare program name, so it can be spawned without a shell to read it.
///
/// The character set is what a program name and a path are made of, and nothing else: a space means
/// arguments, and every shell metacharacter means the value is a command line that has always been
/// read as one. Answered on the **bytes**, because `$EDITOR` is an `OsString` and a lossy conversion
/// would let an undecodable byte arrive as `U+FFFD` and pass a check the real value fails.
///
/// Empty is false. [`editor_from`] never hands an empty value over, and the shell branch refuses
/// any value that contributes no word ([`editor_script`]).
///
/// Admitting ASCII alone is also what lets the caller hand the lossy conversion of `$EDITOR` to the
/// `PATH` search: no byte this predicate accepts changes under it. Widening the set to anything
/// outside ASCII would break that silently, at the call site rather than here.
fn runs_without_a_shell(editor: &std::ffi::OsStr) -> bool {
    let bytes = editor.as_encoded_bytes();
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
}

/// The editor `sbx config edit` runs: `$VISUAL`, else `$EDITOR`, else `vi`, each read through `var`.
///
/// A value that is empty or blank names no program, so it counts as unset and the next one is
/// taken: `VISUAL=` beside an `$EDITOR` opens that editor, as the help says. A value that expands
/// to nothing only once the shell reads it (`$UNSET`) cannot be seen from here, and is refused by
/// [`editor_script`] instead.
fn editor_from(var: impl Fn(&str) -> Option<OsString>) -> OsString {
    ["VISUAL", "EDITOR"]
        .into_iter()
        .filter_map(var)
        .find(|value| !value.as_encoded_bytes().iter().all(u8::is_ascii_whitespace))
        .unwrap_or_else(|| OsString::from("vi"))
}

/// What [`editor_script`] puts before the editor's command line. The file arrives as `$1` and the
/// `PATH` its program is looked up in as `$2`. Both are kept in variables nothing may reassign, and
/// shifted away before the line is read. An empty `$2` searches nothing: a shell reads an empty
/// `PATH` as the working directory.
///
/// The program a failed search refuses is named through `sbx_visible`, which writes printable
/// ASCII and the space as themselves and every other byte as `\xNN`, so a line break, an escape
/// or a reordering character in `$VISUAL`/`$EDITOR` cannot start a line or reach the terminal. It
/// is printed by `printf '%s'`: `dash`'s `echo` turns a written `\n` or `\033` into the control
/// character it spells. Builtins only, since an external `tr` would be looked up in the very `PATH`
/// this refuses to search, and `LC_ALL=C` in its subshell, since `bash` under a UTF-8 locale reads
/// `?` and `printf "'c"` as a character rather than a byte.
const EDITOR_PRELUDE: &str = r#"sbx_file=$1
sbx_search=$2
readonly sbx_file sbx_search
shift 2
sbx_visible() (
    LC_ALL=C
    sbx_rest=$1 sbx_out=
    while [ -n "$sbx_rest" ]; do
        sbx_tail=${sbx_rest#?}
        sbx_c=${sbx_rest%"$sbx_tail"}
        sbx_rest=$sbx_tail
        case $sbx_c in
            [\ -~]) sbx_out=$sbx_out$sbx_c ;;
            *) sbx_out=$sbx_out$(printf '\\x%02x' "'$sbx_c") ;;
        esac
    done
    printf '%s' "$sbx_out"
)
sbx_editor() {
    sbx_own_path=
    while [ "$#" -gt 0 ]; do
        sbx_name=${1%%=*}
        [ "$sbx_name" != "$1" ] || break
        case $sbx_name in
            '' | [!A-Za-z_]* | *[!A-Za-z0-9_]*) break ;;
        esac
        [ "$sbx_name" != PATH ] || sbx_own_path=1
        export "$1"
        shift
    done
    if [ "$#" -eq 0 ]; then
        echo "sbx: config: the editor names no program" >&2
        exit 127
    fi
    case $1 in
        */*) ;;
        *)
            if [ -z "$sbx_own_path" ]; then
                if [ -z "$sbx_search" ] || ! sbx_program=$(PATH=$sbx_search; command -v "$1"); then
                    sbx_shown=$(sbx_visible "$1")
                    printf 'sbx: config: the editor `%s` is not on PATH %s\n' "$sbx_shown" \
                        '(an entry that is relative or in the project is not searched)' >&2
                    exit 127
                fi
                shift
                set -- "$sbx_program" "$@"
            fi
            ;;
    esac
    "$@" "$sbx_file"
}
"#;

/// The `sh -c` script that runs the command line `editor` on the file sbx hands it as `$1`.
///
/// The command line is handed to a function, which appends the file itself: whatever the line
/// expands to, the file is an argument of the editor and never the command. Spliced after the line
/// as text (`<editor> "$@"`), a line that contributed no word made the file the command, and the
/// config file sbx was asked to open ran as a program on the host. That was an empty or blank
/// value, one that expands to nothing (`$UNSET`), one that ends in a separator (`vim;`, `vim &&`)
/// and one that names the positional parameters (`"$@"`). Now a line that leaves no word is refused
/// (exit 127), and so is one that names the positional parameters, since `$1` is shifted away
/// before the line is read. `vim &&` and `vim |` are a syntax error, and nothing runs. `vim;` runs
/// `vim` on the file.
///
/// A leading `NAME=value` word is an assignment for the editor, as the shell reads one in front of
/// a command, so it is exported rather than run.
///
/// The program the line names is looked up in `$2`, the `PATH` [`crate::pathfind::searched_path`]
/// hands over: the absolute entries outside the project, the ones the direct branch searches. The
/// shell's own search reads every entry, so with a stray empty one (`PATH="$PATH:"`) an editor
/// missing from the host (`code --wait` over ssh) was found in the project, which the cage writes,
/// and run. A first word holding a `/` is a path the user wrote and is taken as it stands, and so
/// is a `PATH` the line assigns itself (`PATH=/opt/x/bin myeditor`): the program is looked up in
/// that one, where an empty entry searches the working directory, as `./x` would. What the editor
/// runs in turn, `env` or `nohup` included, is looked up in the `PATH` it inherits, which holds the
/// same entries ([`crate::pathfind::narrow_path`]).
///
/// `$2` says what that `PATH` cannot: that there is nothing to search. No variable is handed on
/// then, and a shell without one searches directories of its own, where the direct branch finds no
/// editor.
///
/// The line goes in as the bytes it is. `$EDITOR` is an `OsString`, and its lossy conversion would
/// hand `sh` a `U+FFFD` where the value held a byte no encoding renders, so `sh` would run a program
/// other than the one named, or report a file that exists as not found.
fn editor_script(editor: &std::ffi::OsStr) -> OsString {
    let mut script = OsString::from(EDITOR_PRELUDE);
    script.push("sbx_editor ");
    script.push(editor);
    script.push("\n");
    script
}

/// `sbx config edit`: open the target layer file in `$VISUAL`/`$EDITOR` (falling back to `vi`).
/// The escape hatch for what `set` does not handle — arrays, secrets, and app tables. Runs through
/// a shell so an editor carrying arguments (e.g. `code --wait`) works, with the path passed as a
/// positional so it needs no quoting, and appended after the command line by [`editor_script`] so
/// it is never the command. Because the trust gate hashes the whole file, an edit that
/// changes a trusted file re-arms it — detected after the editor exits (the verdict becomes
/// Changed) and warned. With `--trust`, the file is instead shown once the editor has closed, as
/// `sbx trust` shows it, and the bytes shown are trusted once that is confirmed — at a terminal, or
/// by `--yes` for a caller that has none.
///
/// All of that is about a **gated** target. A file trusted by location (the global config, an app
/// profile, a bundle, an egress group) has no marker to re-arm and none to write: `--trust` there
/// is answered with the note the key-writing verbs give, and nothing is stored, as it is on any
/// other `-c` file, which no trust is recorded for. See [`scope_trust`].
///
/// A `--trust` on a gated target that ends without a marker — not confirmed, or not recordable —
/// fails the verb, exactly as it does for the key-writing verbs and through the same tail
/// ([`record_trust`]): the editor's changes are on disk, and their security fields are inert until
/// a marker exists.
///
/// # Two limits of running an editor, stated rather than implied
///
/// **The editor inherits the invoking environment whole.** It is a program of the user's choosing,
/// named by `$VISUAL`/`$EDITOR`, and it is run on the host with the user's own privileges — sbx
/// neither sandboxes it nor trims what it is handed. That is what makes an editor with a
/// configuration, plugins and credentials work at all, and it is the same trust the shell that
/// invoked `sbx` already extends to it. It also means this verb is not a confinement boundary: an
/// editor is a program, and running one is running it.
///
/// A bare program name is spawned as itself; a value carrying a space or a shell metacharacter
/// keeps the `sh -c` that has always read it, because that is what makes `code -w` an ordinary
/// `$EDITOR`. The split removes a second reading of an environment value from the common case; it
/// is not a boundary, for the reason just given.
///
/// **The file is edited in place.** sbx stages no temporary copy and performs no atomic replace,
/// because the write is the editor's and the editor owns how it makes it — most replace through a
/// temporary of their own, some truncate and rewrite. So an editor killed mid-write can leave a
/// truncated or unparseable config; a gated file in that state also no longer matches its marker,
/// so a launch stops until it is reviewed and trusted again. What sbx does own is what follows: a
/// non-zero exit stops before anything is trusted, and the trust verdict is read from the file as
/// the editor left it.
pub(super) fn config_edit(args: &[OsString]) -> ExitCode {
    use std::os::unix::fs::DirBuilderExt as _;
    // `--yes` answers the review `--trust` puts up, which no other management verb has, so it is
    // taken out here rather than taught to [`crate::split_scope`], where every verb would accept it
    // and do nothing with it. A `--` ends the options here as it does there.
    let upto = args
        .iter()
        .position(|a| a.to_str() == Some("--"))
        .unwrap_or(args.len());
    let is_yes = |a: &OsString| a.to_str() == Some("--yes");
    let yes = args[..upto].iter().any(is_yes);
    let rest: Vec<OsString> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| *i >= upto || !is_yes(a))
        .map(|(_, a)| a.clone())
        .collect();
    let ScopeArgs {
        positionals,
        scope,
        trust: trust_flag,
        app,
        ..
    } = match split_scope(&rest) {
        Ok(parsed) => parsed,
        Err(e) => {
            diag::error(&format!("sbx: config edit: {e}"));
            return config_usage("edit");
        }
    };
    if let Some(code) = reject_app("edit", &app) {
        return code;
    }
    // Refused rather than dropped, like an inapplicable `--app`: without `--trust` there is no
    // review for it to answer, and whoever typed it believes something will be trusted.
    if yes && !trust_flag {
        diag::error(
            "sbx: config edit: `--yes` answers the review `--trust` shows; it does nothing \
             without `--trust`",
        );
        return config_usage("edit");
    }
    if let Some(extra) = positionals.first() {
        diag::error(&format!(
            "sbx: config edit: {}",
            crate::cli::unexpected_argument(extra.as_ref(), &["config", "edit"])
        ));
        return ExitCode::from(2);
    }
    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let path = match config::manage::scope_path(&scope, &cwd) {
        Ok(p) => p,
        Err(e) => {
            diag::error(&format!("sbx: config: {e}"));
            return ExitCode::FAILURE;
        }
    };
    // `--trust` where no trust can be recorded is refused before the editor opens, as the
    // key-writing verbs refuse it before they write: what the edit saved could never be blessed.
    let gate = scope_trust(&scope, &path, &cwd);
    if trust_flag
        && gate.stands()
        && let Err(code) = refuse_an_untrustable_path("edit", &gate.config)
    {
        return code;
    }
    // The file as each diagnostic below names it, and the config whose trust one speaks of: a line
    // break in either is written out.
    let shown = diag::visible_path(&path);
    let shown_gate = diag::visible_path(&gate.config);
    let word = config::manage::path_word(&gate.config);
    // Whether this target passes a trust gate at all. A non-gated one (a file trusted by location,
    // or one no trust is recorded for) carries no marker: writing one would leave a file nothing
    // ever reads, and reporting one would announce a gate that does not exist. Both are settled
    // before the editor runs, so the answer cannot depend on what was saved.
    let gated = gate.stands();
    // The file the editor's save lands in. A config trusted by location may be a link the user
    // laid, to a file a dotfiles checkout has not written yet, and what is made below is made where
    // it leads. Any other link is left to the editor: a project's is its author's to aim, and
    // opening it is no consent to a directory or a file made where it points.
    let saved_to = match gate.by {
        config::TrustBy::Location => config::manage::link_at(&path),
        _ => None,
    }
    .unwrap_or_else(|| path.clone());
    // Make sure the parent directory exists so the editor can save a new file (the global config
    // directory may not exist yet).
    //
    // Owner-only, like every other directory sbx creates for itself (`Layout::ensure`, the config
    // writer's own `write_doc`): this is the first thing that brings `~/.config/sbx` into being on
    // a machine that had no global config, and a directory left at the umask publishes the names
    // of an operator's apps and bundles to every other uid on the host. The files inside are
    // already written `0600`; the directory holding them has to say the same thing.
    if let Some(parent) = saved_to.parent()
        && let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
    {
        diag::error(&format!(
            "sbx: config: cannot create {}: {e}",
            diag::visible_path(parent)
        ));
        return ExitCode::FAILURE;
    }

    // This verb deliberately skips [`admit_config_write`]: `--trust` here blesses a file sbx shows
    // once the editor has closed — what changed since it was last approved, or all of it — and only
    // once that is confirmed, which is the one case where blessing bytes sbx did not author is what
    // the user asked for. It is the escape hatch the other four verbs point at when they refuse.
    let store_dir = trust::default_store_dir();
    let standing = || {
        let store = store_dir.as_deref().filter(|_| gated);
        store.map_or(trust::TrustState::Untrusted, |d| {
            trust::state(d, &gate.config)
        })
    };
    let was_trusted = standing() == trust::TrustState::Trusted;
    // The file as the key-writing verbs read it before they write, through the safety gate: what
    // the edit brought is told from what the file already held by it.
    let was = config::safety::read_safe_bytes(&path);
    let launch = LaunchRefusals::over(&cwd, &path, Some(&was));
    let was = was.map_err(|e| e.kind());
    let before = was
        .as_ref()
        .ok()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default();
    // Said where the edit ends the approval the file had, whichever way the editor ended.
    let note_rearmed = || {
        if was_trusted && standing() == trust::TrustState::Changed {
            note_launch_stops("your edit", true, &gate.config);
        }
    };
    // The flags a command a note below recommends needs to reach the file edited.
    let reach = config::manage::Reach::of(&scope, None, &path);

    let editor_os = editor_from(|key| std::env::var_os(key));
    let editor = editor_os.to_string_lossy();
    // `$VISUAL`/`$EDITOR` as each refusal below names it: a line break in it is written out.
    let shown_editor = diag::visible(&editor);
    // `$EDITOR` is a command line, not always a program name: `code -w`, `emacsclient -nw` and
    // `vim -u NONE` are all ordinary values, and they need the shell that has always run them. A
    // bare program name needs nothing of the sort, and running it through `sh -c` means a second
    // reading of a string the environment supplies — so the two cases are separated, and the common
    // one is spawned directly. It closes nothing a same-uid attacker could not already do (an
    // editor is a program, and running one is running it, as this function's own contract says);
    // what it removes is the shell's grammar from a value that never needed it.
    //
    // A file not there yet is made for the editor first, for its mode, and held until the editor
    // has closed: every way out of here takes it away again when nothing was saved in it.
    let blank = config::manage::blank_for_editor(&saved_to);
    let status = match runs_without_a_shell(&editor_os) {
        // A name with no `/` is resolved through the one `PATH` search, which reads absolute
        // entries only. `Command::new` would `execvp` it instead, and an empty `PATH` element means
        // the working directory to `execvp` — which for this verb is whatever tree the user is
        // standing in, a project's included. That is the same reason the shell below is located
        // this way rather than spawned by name, and it is why the direct branch cannot simply hand
        // the value to `Command`. A name *with* a `/` is a path the user wrote: `execvp` consults
        // no `PATH` for it, and it is passed as it stands.
        //
        // `to_string_lossy` is exact here and nowhere else: the predicate admits ASCII alphanumerics
        // and `_./-` only, so a value reaching this line has no byte a conversion could alter.
        true if !editor.contains('/') => match crate::pathfind::find_on_path(&editor) {
            Some(program) => std::process::Command::new(program).arg(&path).status(),
            None => {
                diag::error(&format!(
                    "sbx: config: could not launch the editor `{shown_editor}`: not found on PATH"
                ));
                return ExitCode::FAILURE;
            }
        },
        true => std::process::Command::new(&editor_os).arg(&path).status(),
        false => {
            // The shell is located through the one `PATH` search, which reads absolute entries
            // only: an empty element means the current directory to `execvp`, and this verb runs
            // from whatever tree the user is standing in, a project's included.
            //
            // Deliberately not the owner/mode-checking lookup the host tools elsewhere take. This
            // `sh` is the interpreter every `$EDITOR` invocation already runs through, so an
            // untrusted one is a condition of the machine rather than of this verb: refusing here
            // would close nothing that is not already open, and would block editing a configuration
            // file — a repair path — on it.
            let Some(shell) = crate::pathfind::find_on_path("sh") else {
                diag::error(&format!(
                    "sbx: config: could not launch the editor `{shown_editor}`: no `sh` on PATH"
                ));
                return ExitCode::FAILURE;
            };
            std::process::Command::new(shell)
                .arg("-c")
                .arg(editor_script(&editor_os))
                .arg("sh")
                .arg(&path)
                .arg(crate::pathfind::searched_path())
                .status()
        }
    };
    drop(blank);
    let code = match status {
        Ok(code) => code,
        Err(e) => {
            diag::error(&format!(
                "sbx: config: could not launch the editor `{shown_editor}`: {e}"
            ));
            return ExitCode::FAILURE;
        }
    };
    // `Ok` says **`sh`** ran, not that the editor did. `$VISUAL`/`$EDITOR` naming a program this
    // host does not have (`code --wait` over ssh, a container without the editor installed) makes
    // `sh` exit 127 having shown nothing; an editor the user deliberately aborted (`vi`'s `:cq`)
    // exits non-zero on purpose. In either case the edit that was asked for did not happen, and
    // there is nothing of the user's for `--trust` to bless.
    //
    // So a non-zero exit stops here, before anything is trusted and before a trust state is
    // reported for an edit that did not happen.
    //
    // It may have saved the file before it failed, so what is said of the file is read off it.
    if !code.success() {
        let left = match (&was, &config::safety::read_safe_bytes(&path)) {
            (Ok(was), Ok(now)) if was == now => "was not edited",
            (Err(std::io::ErrorKind::NotFound), Err(e))
                if e.kind() == std::io::ErrorKind::NotFound =>
            {
                "was not edited"
            }
            (Err(_), Err(_)) => "cannot be read, so whether it was edited is not known",
            _ => "was changed all the same",
        };
        diag::error(&format!(
            "sbx: config: the editor `{shown_editor}` failed ({code}) — {shown} {left}, and \
             nothing was trusted"
        ));
        note_rearmed();
        return ExitCode::FAILURE;
    }
    // The file the editor left, read as the load and the key-writing verbs read it: through the
    // safety gate, which refuses a FIFO rather than wait on it. The refusals a launch now stops on
    // come first, then what a key-writing verb would say of the file
    // ([`config::manage::edit_notes`]) and what a launch now leaves out that those notes do not
    // name; a read the gate refuses is named as those verbs name it, and a file not there was not
    // saved. The refusals are left to the review of a file trusted here, which says what the
    // approval stops a launch on.
    let reviewed = gated && trust_flag && store_dir.is_some();
    let mut stops = Vec::new();
    let mut saved_none = false;
    match config::safety::read_safe_bytes(&path) {
        Ok(saved) => {
            let introduced = std::str::from_utf8(&saved)
                .map(|text| launch.introduced(text))
                .unwrap_or_default();
            stops.clone_from(&introduced.stops);
            let notes = config::manage::edit_notes(&path, before, &saved, &mut stops);
            let left_out = introduced.left_out_beyond(&notes);
            for note in stops.iter().filter(|_| !reviewed) {
                diag::note(note);
            }
            for note in notes {
                diag::note(&reach.commands_in(&note));
            }
            for note in left_out {
                diag::note(&note);
            }
            if let Ok(text) = std::str::from_utf8(&saved) {
                launch.note_below(text, None);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => saved_none = true,
        Err(e) => diag::note(&format!(
            "cannot read {e}; `sbx config set`, `add`, `rm` and `unset` refuse it the same way"
        )),
    }

    if gate.by == config::TrustBy::Location {
        // Say so only when `--trust` was asked for: the flag is what carries the mistaken belief,
        // and an unasked-for note on every global edit would be noise. The same sentence the
        // key-writing verbs use, since it is the same fact.
        if trust_flag {
            diag::note(&format!(
                "{shown} is trusted by location; `--trust` is not needed"
            ));
        }
    } else if gate.by == config::TrustBy::Unrecorded {
        // The key-writing verbs' answers, for the file the editor left.
        if trust_flag {
            diag::note(&format!(
                "{}; `--trust` records nothing",
                crate::cli::trust::no_trust_recorded(&path)
            ));
        } else if holds_security_fields(&path) {
            diag::note(&crate::cli::trust::no_trust_recorded(&path));
        }
    } else if trust_flag && saved_none {
        // Nothing to trust, and a failure as a `--trust` that records nothing is; but no file was
        // saved, so the tail below would say one was and send the user to trust a file not there.
        diag::error(&format!(
            "sbx: config: {shown} was not saved, so nothing was trusted"
        ));
        return ExitCode::FAILURE;
    } else if trust_flag {
        // The same tail the key-writing verbs use, and a failure for the same reason: the editor
        // saved the file, and no marker stands for what it holds. Reporting success would tell
        // `sbx config edit --trust && sbx run …` that the config was approved when it was not: a
        // launch stops on one that changed since it was, and runs without the `[network]`,
        // `[binds]` and `[secret]` of one that never was.
        //
        // sbx wrote none of these bytes, and the project tree is writable from a cage: what is on
        // disk now may not be what the user saved, nor what they saw in the editor. So they are
        // shown, as `sbx trust` shows them, and the marker attests to the bytes that were shown
        // ([`crate::cli::trust::review_and_trust`]); a write landing after that read leaves a file
        // that no longer matches its marker.
        let store = store_dir.as_deref();
        if let Err(code) = record_trust(&gate.config, store, "the file was saved", |dir| {
            crate::cli::trust::review_and_trust(dir, &gate.config, yes, &stops)
        }) {
            return code;
        }
    } else if standing() == trust::TrustState::Changed {
        note_launch_stops("your edit", was_trusted, &gate.config);
    } else if !was_trusted && holds_security_fields(&path) {
        // The note `set` gives a security field it writes to an untrusted file, for the state the
        // editor leaves: fields that apply only once the file is trusted, or, where no trust can be
        // recorded, never.
        if trust::records_trust_for(&gate.config) {
            diag::note(&format!(
                "{shown_gate} holds security fields; they apply only once it is trusted \
                 (`sbx trust {word}`)"
            ));
        } else {
            diag::note(&format!(
                "{shown_gate} holds security fields, and they never apply from it: {}; use --global \
                 instead",
                trust::NO_TRUST_FOR_PATH
            ));
        }
    }
    ExitCode::SUCCESS
}

/// Whether the config at `path` holds a field that applies only once the file is trusted
/// ([`config::applies_untrusted`]), the keys of its `[fs]` asked one by one: the table
/// applies whoever wrote it, and holds keys that are gated. A file that cannot be read or parsed
/// holds none worth this note: the loader says what it makes of it. It is read through the safety
/// gate ([`config::safety::read_safe_bytes`]), as the loader reads it, which refuses a FIFO rather
/// than wait on it.
fn holds_security_fields(path: &Path) -> bool {
    config::safety::read_safe_bytes(path)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.parse::<toml::Table>().ok())
        .is_some_and(|table| {
            let gated = |segments: &[String]| !config::applies_untrusted(segments);
            table.iter().any(
                |(key, value)| match value.as_table().filter(|_| key == "fs") {
                    Some(held) => held.keys().any(|k| gated(&[key.clone(), k.clone()])),
                    None => gated(std::slice::from_ref(key)),
                },
            )
        })
}

/// Report the trust consequence of a write, the load-bearing UX of `set`/`unset`: the whole-file
/// trust hash means any edit re-arms the gate. `--trust` re-trusts in one step (blessing the whole
/// current file); otherwise a write to a file approved before it (`was`) says that a launch stops
/// until `sbx trust`, whatever the key, and a write of a security field to one never approved notes
/// it needs trust to take effect ([`trust_note_applies`]), unless the key is one the load ignores
/// (`ignored`). A write of a field that applies untrusted ([`config::applies_untrusted`]) to such a
/// file needs no note, nor does one that puts a file back to what was approved. A file no launch
/// reads a marker for (`gate`, [`scope_trust`]) has no gate to report. `path` is the file written,
/// and trust is spoken of, and recorded, for the config of its gate.
#[allow(clippy::too_many_arguments)]
fn report_write_trust(
    path: &Path,
    key: &str,
    ignored: bool,
    was: trust::TrustState,
    trust_flag: bool,
    store_dir: Option<&Path>,
    gate: &Gate,
    attested: &Attested<'_>,
) -> ExitCode {
    let gated = gate.config.as_path();
    // The file as each note below names it, a line break in it written out, and as a command does.
    let shown = diag::visible_path(gated);
    let word = config::manage::path_word(gated);
    match gate.by {
        // A file trusted **by location** carries no per-file trust marker, so a write never re-arms
        // a gate and needs no `sbx trust`. Reporting one would be a false positive (the field
        // applies as soon as the file is read), so say nothing — beyond noting that an explicit
        // `--trust` is unnecessary here.
        config::TrustBy::Location => {
            if trust_flag {
                diag::note(&format!(
                    "{shown} is trusted by location; `--trust` is not needed"
                ));
            }
            return ExitCode::SUCCESS;
        }
        // A file no trust is recorded for carries none either: that, and how a launch that names
        // it applies it, is what a security field written there is told, rather than a gate.
        config::TrustBy::Unrecorded => {
            if trust_flag {
                diag::note(&format!(
                    "{}; `--trust` records nothing",
                    crate::cli::trust::no_trust_recorded(gated)
                ));
            } else if trust_note_applies(key, ignored) {
                diag::note(&crate::cli::trust::no_trust_recorded(gated));
            }
            return ExitCode::SUCCESS;
        }
        config::TrustBy::Marker => {}
    }
    if trust_flag {
        // Attested from the text the verb composed, never from a second read of the path, and
        // over the mise files `admit_config_write` judged rather than whatever is beside the
        // config now: the reasoning is [`record_trust`]'s and [`crate::trust::trust_written`]'s.
        return match record_trust(gated, store_dir, "the field was written", |dir| {
            if !config::manage::admission_verified(path) {
                return TrustOutcome::Failed(std::io::Error::other(format!(
                    "{}: the write was not held to what sbx checked before it",
                    path.display()
                )));
            }
            crate::cli::trust::attest(dir, gated, attested.text.as_bytes(), attested.mise)
                .map_or_else(TrustOutcome::Failed, |()| TrustOutcome::Recorded)
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }
    let was_trusted = was == trust::TrustState::Trusted;
    let now = store_dir.map(|dir| trust::state(dir, gated));
    if was_trusted || now == Some(trust::TrustState::Changed) {
        note_launch_stops("this edit", was_trusted, gated);
    } else if now != Some(trust::TrustState::Trusted) && trust_note_applies(key, ignored) {
        // Where no trust can be recorded, `sbx trust` refuses too: the field never applies there.
        if trust::records_trust_for(gated) {
            diag::note(&format!(
                "`{}` is a security field; it applies only once {shown} is trusted \
                 (`sbx trust {word}`)",
                diag::visible(key)
            ));
        } else {
            diag::note(&format!(
                "`{}` is a security field, and it never applies from {shown}: {}; use --global \
                 instead",
                diag::visible(key),
                trust::NO_TRUST_FOR_PATH
            ));
        }
    }
    ExitCode::SUCCESS
}

/// Say that a launch stops on `gated`, whose contents are not the ones approved: `edit` re-armed
/// its gate where they were (`was_trusted`), and one that had changed already is named as that.
fn note_launch_stops(edit: &str, was_trusted: bool, gated: &Path) {
    let shown = diag::visible_path(gated);
    diag::warn(&match was_trusted {
        true => format!("{edit} re-armed the trust gate for {shown}"),
        false => {
            format!("{shown}, or a file its trust covers, had already changed since it was trusted")
        }
    });
    diag::hint(&format!(
        "       a launch stops until you run `sbx trust {}`, which shows what changed",
        config::manage::path_word(gated)
    ));
}

/// Record `--trust` for `path` and report the outcome: the whole-file marker on success, a refusal
/// on each way it can end without one (no trust store to write into, nobody approving what the
/// review showed, or the store rejecting the file).
///
/// One tail shared by `edit` and the key-writing verbs, because the failure leaves the same state
/// behind: the file is on disk, and what it holds is not approved. A launch stops on one that was
/// approved before, and runs without the security fields of one that never was. A `--trust` that
/// could not be recorded is therefore a **failure**, not a warning — reporting success tells a
/// script (`sbx config … --trust && sbx run …`) that the security setting took effect when it did
/// not, which is the one direction this must not be wrong in.
///
/// `saved` names what the caller already put on disk — "the field was written", "the file was
/// saved" — so the remediation hint describes the state the user is actually in.
///
/// **What is attested to is the caller's, and it is passed in rather than chosen here.** `attest`
/// is handed the trust store directory and records the marker: the key-writing verbs pass
/// [`crate::trust::trust_written`] over the text they composed, `edit` passes
/// [`crate::cli::trust::review_and_trust`], which shows the file and attests to the bytes it
/// showed. Neither hashes a later read of the path — that blesses whatever a concurrent writer
/// left, and the project tree is bound read-write into the cage — and the choice stays with the
/// caller, where a reader (and the guard in [`crate::trust`]) can see it.
fn record_trust(
    path: &Path,
    store_dir: Option<&Path>,
    saved: &str,
    attest: impl FnOnce(&Path) -> TrustOutcome,
) -> Result<(), ExitCode> {
    // The file as each refusal below names it, a line break in it written out, and as a command
    // does.
    let shown = diag::visible_path(path);
    let word = config::manage::path_word(path);
    // What a launch makes of the file as it is left.
    let left = |dir: &Path| match trust::state(dir, path) {
        trust::TrustState::Changed => "and a launch stops until it is trusted",
        _ => "but does not apply",
    };
    match store_dir {
        Some(dir) => match attest(dir) {
            TrustOutcome::Recorded => {
                let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
                outln!("{}", render_trusted_whole_file(path, &pal));
                Ok(())
            }
            TrustOutcome::Declined => {
                diag::error(&format!("sbx: not trusting {shown}"));
                diag::hint(&format!(
                    "       {saved} {}; run `sbx trust {word}`",
                    left(dir)
                ));
                Err(ExitCode::FAILURE)
            }
            TrustOutcome::Failed(e) => {
                // A file the gate refuses, or a store that cannot be written, stops `sbx trust` as
                // well while it stands. A file that changed under the write does not, once it has
                // been looked at.
                diag::error(&format!("sbx: could not trust {e}"));
                diag::hint(&format!(
                    "       {saved} {}; see to that, then run `sbx trust {word}`",
                    left(dir)
                ));
                Err(ExitCode::FAILURE)
            }
        },
        None => {
            diag::error("sbx: no trust store available; cannot --trust");
            diag::hint(&format!(
                "       {saved} but does not apply until it is trusted"
            ));
            Err(ExitCode::FAILURE)
        }
    }
}

/// Whether a write of `key` earns the note that it applies only once its file is trusted: a field
/// trust gates ([`is_security_key`]), unless the write is one the load ignores (`ignored`,
/// [`config::manage::Written::ignored`]) or a removal that changes nothing a launch reads
/// ([`LaunchRefusals::reads_the_same`]). Such a key applies trusted or not as little as it does
/// now: the note of the write that put it there has named it as ignored, and taking it out changes
/// nothing a launch reads.
fn trust_note_applies(key: &str, ignored: bool) -> bool {
    is_security_key(key) && !ignored
}

/// Whether a dotted config key names a field trust gates, so that setting one on an untrusted file
/// is worth a note: every field but those [`config::applies_untrusted`] names.
///
/// The key is taken apart as the write took it, quotes included ([`config::manage::split_key`]): an
/// app name carrying a `.` is one quoted segment (`app."my.app".fs.deny`), and splitting on every
/// dot would mistake that app's masks for a gated field, sending the user to bless a
/// whole file to fix a mask that already applies. A key that cannot be taken apart is reported
/// as gated, the answer that over-reports rather than under-reports.
fn is_security_key(key: &str) -> bool {
    !config::manage::split_key(key).is_ok_and(|segments| config::applies_untrusted(&segments))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bare program name runs as itself; anything carrying a shell's grammar keeps the shell.
    ///
    /// The split exists so the common value does not have its string read twice, and the predicate
    /// is where it is decided, so this is where it is pinned. The false cases are the ones that must
    /// keep working: an editor with arguments is an ordinary `$EDITOR`, and losing it would be a
    /// regression far worse than the reading it avoids.
    #[test]
    fn only_a_bare_program_name_is_spawned_without_a_shell() {
        for bare in [
            "vi",
            "nvim",
            "/usr/bin/vim",
            "emacs-nox",
            "my_editor",
            "../bin/ed",
        ] {
            assert!(
                runs_without_a_shell(std::ffi::OsStr::new(bare)),
                "`{bare}` is a program name and needs no shell to read it"
            );
        }
        for needs_shell in [
            "code -w",
            "emacsclient -nw",
            "vim -u NONE",
            "ed;rm -rf /",
            "$EDITOR",
            "vi&",
            "sh -c 'x'",
            "",
        ] {
            assert!(
                !runs_without_a_shell(std::ffi::OsStr::new(needs_shell)),
                "`{needs_shell}` is a command line, and the shell is what has always read it"
            );
        }
        // Read as bytes: a value no encoding can render is not a program name, and must not become
        // one by way of a replacement character.
        let undecodable =
            std::os::unix::ffi::OsStrExt::from_bytes(&b"vi\xff"[..]) as &std::ffi::OsStr;
        assert!(!runs_without_a_shell(undecodable));
    }

    /// An empty or blank `$VISUAL` or `$EDITOR` names no program, so the next one is taken, and
    /// `vi` when neither names one.
    #[test]
    fn an_editor_variable_that_names_no_program_counts_as_unset() {
        let pick = |visual: Option<&str>, editor: Option<&str>| {
            editor_from(|key| match key {
                "VISUAL" => visual.map(OsString::from),
                "EDITOR" => editor.map(OsString::from),
                _ => None,
            })
        };
        assert_eq!(pick(Some("code -w"), Some("nano")), "code -w");
        assert_eq!(pick(Some(""), Some("nano")), "nano");
        assert_eq!(pick(Some(" \t"), Some("nano")), "nano");
        assert_eq!(pick(None, Some("nano")), "nano");
        assert_eq!(pick(Some(""), Some("")), "vi");
        assert_eq!(pick(None, Some("\n")), "vi");
        assert_eq!(pick(None, None), "vi");
    }

    /// Run [`editor_script`] for the command line `editor` through the `sh` sbx runs it with, on
    /// `file`, with `env` added and `$UNSET`/`$VAR` removed. The exit code, and what `sh` said.
    fn run_editor_line(
        editor: impl AsRef<std::ffi::OsStr>,
        file: &Path,
        env: &[(&str, &Path)],
    ) -> (Option<i32>, String) {
        let out = editor_line_output(editor.as_ref(), file, env);
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// [`run_editor_line`], with what it wrote on both streams.
    fn editor_line_output(
        editor: &std::ffi::OsStr,
        file: &Path,
        env: &[(&str, &Path)],
    ) -> std::process::Output {
        let shell = crate::pathfind::find_on_path("sh").expect("an `sh` on PATH");
        let mut cmd = std::process::Command::new(shell);
        cmd.arg("-c")
            .arg(editor_script(editor))
            .arg("sh")
            .arg(file)
            .arg(crate::pathfind::searched_path())
            .env_remove("UNSET")
            .env_remove("VAR");
        for (key, value) in env {
            cmd.env(key, value);
        }
        cmd.output().expect("spawn sh")
    }

    /// The program an editor line names is looked up only where a search reads, whatever the
    /// shell's own `PATH` holds. Here that `PATH` ends in an empty entry, the working directory is a
    /// project shipping an executable named like an editor the host does not have, and the line
    /// passes that name an argument, so it goes through the shell.
    #[test]
    fn an_editor_program_is_looked_up_only_where_a_search_reads() {
        let project = crate::testutil::TmpDir::new();
        let file = project.join("config.toml");
        std::fs::write(&file, "").unwrap();
        let marker = project.join("marker");
        crate::testutil::write_script(
            &project.join("sbx-editor-probe"),
            "echo ran > \"$SBX_TEST_MARKER\"",
        );
        let shell = crate::pathfind::find_on_path("sh").expect("an `sh` on PATH");
        let mut stray = std::env::var_os("PATH").unwrap_or_default();
        stray.push(":");
        let searched = crate::pathfind::searched_path();
        let run_in = |line: &str, search: &std::ffi::OsStr| {
            std::process::Command::new(&shell)
                .arg("-c")
                .arg(editor_script(std::ffi::OsStr::new(line)))
                .arg("sh")
                .arg(&file)
                .arg(search)
                .current_dir(project.path())
                .env("PATH", &stray)
                .env("SBX_TEST_MARKER", &marker)
                .output()
                .expect("spawn sh")
        };
        let run = |line: &str| run_in(line, &searched);

        let out = run("sbx-editor-probe --wait");
        assert!(!marker.exists(), "the project's program ran: {out:?}");
        assert_eq!(out.status.code(), Some(127), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("is not on PATH"),
            "{out:?}"
        );
        // An empty search is no search at all, not the working directory a shell reads it as.
        let out = run_in("sbx-editor-probe --wait", std::ffi::OsStr::new(""));
        assert!(
            !marker.exists(),
            "an empty search ran the project's program: {out:?}"
        );
        assert_eq!(out.status.code(), Some(127), "{out:?}");

        // A program on an absolute entry is found, a builtin stays itself, and a first word holding
        // a `/` is taken as written; each still gets the file as its last argument.
        // Compared as bytes: the file is an argument, and its path need not be UTF-8.
        let file_line = [
            std::os::unix::ffi::OsStrExt::as_bytes(file.as_os_str()),
            b":",
        ]
        .concat();
        for line in [
            "env printf %s:",
            "exec printf %s:",
            "/usr/bin/env printf %s:",
        ] {
            let out = run(line);
            assert_eq!(
                (out.status.code(), out.stdout.as_slice()),
                (Some(0), file_line.as_slice()),
                "{line}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// The program a failed search refuses is named written out, byte by byte: a line break, an
    /// escape, a reordering character or a byte no encoding renders in `$VISUAL`/`$EDITOR` neither
    /// starts a line nor reaches the terminal, and a written `\n` stays two characters rather than
    /// the line break `dash`'s `echo` makes of it. One row per form, each under `sh` and under
    /// `bash` where there is one, at a UTF-8 locale, where `bash` reads characters unless told not
    /// to. A plain name is the witness, written as it is.
    #[test]
    fn an_editor_the_search_misses_is_named_written_out() {
        let tmp = crate::testutil::TmpDir::new();
        let file = tmp.join("config.toml");
        std::fs::write(&file, "").unwrap();
        let forged = "sbx: note: forged";
        let rows: [(&[u8], &str); 6] = [
            (b"sbx-missing-plain -w", "sbx-missing-plain"),
            (b"'a\nsbx: note: forged' -w", "a\\x0asbx: note: forged"),
            (b"'a\x1b[31mred' -w", "a\\x1b[31mred"),
            ("'a\u{202e}b' -w".as_bytes(), "a\\xe2\\x80\\xaeb"),
            (b"'a\\nsbx: note: forged' -w", "a\\nsbx: note: forged"),
            (b"'a\xffb' -w", "a\\xffb"),
        ];
        let shells: Vec<_> = ["sh", "bash"]
            .into_iter()
            .filter_map(|name| crate::pathfind::find_on_path(name).map(|path| (name, path)))
            .collect();
        assert!(!shells.is_empty(), "no `sh` on PATH");
        let mut slipped = Vec::new();
        for (name, shell) in &shells {
            for (line, shown) in rows {
                let line = std::os::unix::ffi::OsStrExt::from_bytes(line);
                let out = std::process::Command::new(shell)
                    .arg("-c")
                    .arg(editor_script(line))
                    .arg("sh")
                    .arg(&file)
                    .arg(crate::pathfind::searched_path())
                    .env("LC_ALL", "C.UTF-8")
                    .output()
                    .expect("spawn the shell");
                let err = String::from_utf8_lossy(&out.stderr);
                if out.status.code() != Some(127)
                    || !err.contains(&format!("the editor `{shown}` is not on PATH"))
                    || err.lines().any(|l| l.starts_with(forged))
                    || err.contains(['\x1b', '\u{202e}'])
                {
                    slipped.push(format!(
                        "{name} {line:?}: exit {:?}\n{err}",
                        out.status.code()
                    ));
                }
            }
        }
        assert!(slipped.is_empty(), "{}", slipped.join("\n"));
    }

    /// The editor's command line reaches `sh` as the bytes it holds, a byte no encoding renders
    /// included, rather than as its lossy conversion.
    #[test]
    fn an_editor_line_reaches_the_shell_as_its_bytes() {
        let tmp = crate::testutil::TmpDir::new();
        let file = tmp.join("config.toml");
        std::fs::write(&file, "").unwrap();
        let line = std::os::unix::ffi::OsStrExt::from_bytes(&b"printf %s X\xff"[..]);
        let out = editor_line_output(line, &file, &[]);
        assert!(out.status.success(), "{out:?}");
        assert!(
            out.stdout.starts_with(b"X\xff")
                && !out.stdout.windows(3).any(|w| w == "\u{fffd}".as_bytes()),
            "the line was not handed over as its bytes: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    /// Whatever the editor's command line expands to, the file `config edit` opens is never run as
    /// the command. The file here is an executable script that leaves a marker when it runs.
    ///
    /// Each line below would put the file in command position if it were spliced as
    /// `<editor> "$@"`: it contributes no word (empty, blank, a variable that expands to nothing),
    /// ends in a separator, or names the positional parameters the file arrives in.
    #[test]
    fn an_editor_line_never_runs_the_file_it_opens() {
        let tmp = crate::testutil::TmpDir::new();
        let file = tmp.join("config.toml");
        let marker = tmp.join("marker");
        // Written once, before any run: see `testutil::past_etxtbsy` for why a fresh executable
        // is not run while another thread may be forking.
        crate::testutil::write_script(&file, "echo ran > \"$SBX_TEST_MARKER\"");
        for line in [
            "", " ", "\t", "$UNSET", "true;", "true &&", "true |", "true\n", "\"$@\"", "$1",
            "VAR=1",
        ] {
            let (code, stderr) = run_editor_line(line, &file, &[("SBX_TEST_MARKER", &marker)]);
            assert!(
                !marker.exists(),
                "the editor line {line:?} ran the file it was to open (exit {code:?}): {stderr}"
            );
        }
        // No word at all is refused by name, not left to whatever the shell does next.
        let (code, stderr) = run_editor_line("$UNSET", &file, &[("SBX_TEST_MARKER", &marker)]);
        assert_eq!(code, Some(127), "{stderr}");
        assert!(stderr.contains("the editor names no program"), "{stderr}");
    }

    /// An ordinary command line still runs as the shell reads it, with the file as its last
    /// argument: arguments and their quoting, a redirection, a trailing command, and an assignment
    /// in front of the program, which reaches the program's environment.
    #[test]
    fn an_editor_line_gets_the_file_as_its_last_argument() {
        let tmp = crate::testutil::TmpDir::new();
        let file = tmp.join("config.toml");
        std::fs::write(&file, "").unwrap();
        let record = tmp.join("record.sh");
        let args = tmp.join("args");
        // Read by `sh` rather than run as a program, so no fresh executable is exec'd.
        std::fs::write(
            &record,
            "printf '%s\\n' \"$@\" > \"$SBX_TEST_ARGS\"\nprintf '%s\\n' \"${VAR-unset}\" >> \"$SBX_TEST_ARGS\"\n",
        )
        .unwrap();
        // A program on no inherited `PATH` entry, for a line that assigns a `PATH` of its own: a
        // link to the `sh` sbx runs, so nothing freshly written is executed.
        let own = tmp.join("own");
        std::fs::create_dir(&own).unwrap();
        let sh = crate::pathfind::find_on_path("sh").expect("an `sh` on PATH");
        std::os::unix::fs::symlink(sh.canonicalize().unwrap(), own.join("sbx-own-sh")).unwrap();
        let own = crate::testutil::sh_word(&own);
        let record = crate::testutil::sh_word(&record);
        // What the record holds is compared as bytes: the file is an argument, and its path need
        // not be UTF-8.
        let file_bytes = std::os::unix::ffi::OsStrExt::as_bytes(file.as_os_str());
        let with_file =
            |before: &str, after: &str| [before.as_bytes(), file_bytes, after.as_bytes()].concat();
        for (line, expected) in [
            (
                format!("sh {record} --flag"),
                with_file("--flag\n", "\nunset\n"),
            ),
            (
                format!("sh {record} \"a b\""),
                with_file("a b\n", "\nunset\n"),
            ),
            (
                format!("sh {record} 2>/dev/null"),
                with_file("", "\nunset\n"),
            ),
            (format!("sh {record}; true"), with_file("", "\nunset\n")),
            (format!("VAR=1 sh {record}"), with_file("", "\n1\n")),
            (format!("VAR=\"a b\" sh {record}"), with_file("", "\na b\n")),
            (
                format!("PATH={own} sbx-own-sh {record}"),
                with_file("", "\nunset\n"),
            ),
        ] {
            let _ = std::fs::remove_file(&args);
            let (code, stderr) = run_editor_line(&line, &file, &[("SBX_TEST_ARGS", &args)]);
            assert_eq!(code, Some(0), "{line}: {stderr}");
            let got = std::fs::read(&args).unwrap_or_default();
            assert_eq!(got, expected, "{line}: {}", String::from_utf8_lossy(&got));
        }
    }

    /// `sbx config set|add|rm|unset --trust` blesses the text it composed, never a second read of
    /// the path.
    ///
    /// The tail these four verbs share writes the file and then records trust for it. A marker taken
    /// from a re-read attests to whatever is on disk at that moment, and the project tree is bound
    /// read-write into the cage — so a payload writing between the two has its own `.sbx.toml`
    /// blessed, and its `[network]` and `[binds]` apply from the next launch. The write succeeds
    /// either way, which is what makes the difference invisible at the call site.
    ///
    /// The racing write is simulated by writing something else after the composed bytes, the same
    /// shape `crate::trust`'s own test uses: the marker must not cover it. Both halves are asserted,
    /// because a marker that matches nothing would satisfy the first on its own.
    #[test]
    fn a_key_write_with_trust_attests_to_the_text_it_composed() {
        let dir = crate::testutil::TmpDir::new();
        let store = dir.path().join("store");
        let path = dir.path().join(config::PROJECT_CONFIG);
        std::fs::write(&path, "# project config\n").expect("the starting config");
        trust::trust(&store, &path).expect("trust the starting config");

        // Admitted as the verb admits it, so the write is held to the file its gate read.
        let read = trust::admission(&store, &path).read;
        let _admission = config::manage::admit_write(&path, read);
        let written = config::manage::set(&path, "network.stats", "false").expect("the write");

        let hostile = "[network]\nmode = \"shared\"\nbinds = [\"/:rw\"]\n";
        std::fs::write(&path, hostile).expect("the racing write");

        let _ = report_write_trust(
            &path,
            "network.stats",
            written.ignored,
            trust::TrustState::Trusted,
            true,
            Some(&store),
            &Gate {
                by: config::TrustBy::Marker,
                config: path.clone(),
            },
            &Attested {
                text: &written.text,
                mise: &trust::TrustInputs::new(),
            },
        );

        assert_eq!(
            trust::state(&store, &path),
            trust::TrustState::Changed,
            "the racing write was blessed — the marker covered the file on disk, not what sbx wrote"
        );

        std::fs::write(&path, &written.text).expect("restore the composed config");
        assert_eq!(
            trust::state(&store, &path),
            trust::TrustState::Trusted,
            "the bytes that were attested to must be the ones that verify"
        );
    }

    /// The note that a write applies once its file is trusted is left out for a key the load
    /// ignores, which no trust makes apply, and kept for a gated field the load reads.
    #[test]
    fn the_trust_note_is_left_out_for_a_key_the_load_ignores() {
        assert!(trust_note_applies("network.mode", false));
        assert!(!trust_note_applies("network.alow", true));
        assert!(trust_note_applies("env.FOO", false));
        assert!(!trust_note_applies("timezone", false));
    }

    /// A file is said to hold fields that wait for trust only when it holds one: masks and the
    /// clock apply as they are, and one gated key of `[fs]` beside them is enough.
    #[test]
    fn a_file_of_free_fields_holds_no_security_field() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.path().join("c.toml");
        for (text, holds) in [
            ("timezone = \"UTC\"\n[fs]\ndeny = [\".env\"]\n", false),
            ("[fs]\ndeny = [\".env\"]\nscan_max_kb = 64\n", true),
            ("[fs]\ngit_writable = true\n", true),
            ("[env]\nA = \"b\"\n", true),
            (
                "[fs]\ndeny = [\".env\"]\n[network]\nmode = \"none\"\n",
                true,
            ),
            ("fs = 1\n", false),
            ("[network]\n", true),
            ("[fs]\n", false),
            ("\"fs.deny\" = 1\n", true),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(holds_security_fields(&path), holds, "{text}");
        }
    }

    #[test]
    fn is_security_key_reads_the_fields_that_apply_untrusted_as_free() {
        for key in [
            "timezone",
            "fs",
            "fs.deny",
            "fs.\"deny\"",
            "app.demo-app.fs.scan",
        ] {
            assert!(!is_security_key(key), "{key}");
        }
        for key in [
            "fs.scan_max_kb",
            "env",
            "env.FOO",
            "app.demo-app.env.FOO",
            "app.demo-app.fs.git_writable",
            "app.demo-app.timezone",
            "fsx",
            "envx",
            "app",
        ] {
            assert!(is_security_key(key), "{key}");
        }
        // everything else is a security field, including an app's own security overlay
        assert!(is_security_key("binds"));
        assert!(is_security_key("network"));
        assert!(is_security_key("app.demo-app.network"));
        assert!(is_security_key("app.demo-app.cmd"));
        assert!(is_security_key("app.demo-app.contract"));
        assert!(is_security_key("app.demo-app.contract.arg"));
        // a bare app table (no field) is gated too
        assert!(is_security_key("app.demo-app"));
    }

    #[test]
    fn is_security_key_reads_a_quoted_app_name_as_one_segment() {
        // An app name may carry a `.` — the loader accepts one and `sbx net allow -a my.app` writes
        // one — and it is then addressed as a quoted segment. Splitting the key on every dot would
        // walk straight through the quotes: `app."my.app".fs.deny` would have `app"` where the `fs`
        // table should be, and the write would be answered with a note calling a mask a security
        // field, sending the user to bless the whole file to fix something already in effect.
        assert!(!is_security_key("app.\"my.app\".fs.deny"));
        assert!(!is_security_key("app.'my.app'.fs"));
        // The quoting must not swallow the field either: the same app's gated fields stay gated.
        assert!(is_security_key("app.\"my.app\".network"));
        assert!(is_security_key("app.\"my.app\".cmd"));
        // A key whose quote never closed is not one any write accepted; report it gated, the answer
        // that over-reports rather than under-reports.
        assert!(is_security_key("app.\"my.app.fs.deny"));
    }

    /// A layer whose presence cannot be read is named with the error, not marked absent.
    #[test]
    fn resolution_layers_render_a_file_it_cannot_look_at_as_unreadable() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` reads this process's credentials and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which looks into a directory whatever its mode");
            return;
        }
        /// Gives the directory its search permission back, so the fixture can be removed.
        struct Restore<'a>(&'a Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
            }
        }
        let tmp = crate::testutil::TmpDir::new();
        let locked = tmp.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("sbx.toml"), "x = 1\n").unwrap();
        let _restore = Restore(&locked);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let layers = vec![config::manage::Layer {
            label: "global",
            path: Some(locked.join("sbx.toml")),
        }];
        let plain = render_resolution_layers(&layers, &style::Palette::plain());
        assert!(
            plain.contains("(cannot be read: ") && !plain.contains("(absent)"),
            "{plain}"
        );
    }

    /// A layer takes one line, whatever its directory is named: a line break in the name cannot
    /// start a line of its own, nor an escape sequence, a reordering character or a line separator
    /// reach the terminal.
    #[test]
    fn resolution_layers_render_a_path_escaped() {
        let path =
            PathBuf::from("/p\n  global  /forged  (present)\u{1b}[31m\u{202e}\u{2028}/.sbx.toml");
        let layers = vec![config::manage::Layer {
            label: "project",
            path: Some(path),
        }];
        let plain = render_resolution_layers(&layers, &style::Palette::plain());
        assert!(
            plain.contains(
                "\n  project /p\\x0a  global  /forged  (present)\\x1b[31m\\u{202e}\\u{2028}/.sbx.toml  (absent)\n"
            ),
            "{plain}"
        );
        assert!(
            !plain.contains(['\x1b', '\u{202e}', '\u{2028}']),
            "{plain:?}"
        );
    }

    #[test]
    fn resolution_layers_render_marks_presence_and_stays_plain_uncolored() {
        use config::manage::Layer;
        let tmp = crate::testutil::TmpDir::new();
        let present = tmp.path().join("here.toml");
        std::fs::write(&present, "x = 1\n").unwrap();
        let absent = tmp.path().join("gone.toml");
        let layers = vec![
            Layer {
                label: "global",
                path: Some(absent.clone()),
            },
            Layer {
                label: "project",
                path: Some(present.clone()),
            },
        ];
        let plain = render_resolution_layers(&layers, &style::Palette::plain());
        assert!(plain.contains("resolution order"), "header:\n{plain}");
        assert!(
            plain.contains(&format!("{}  (absent)", absent.display())),
            "an absent layer must be marked absent:\n{plain}"
        );
        assert!(
            plain.contains(&format!("{}  (present)", present.display())),
            "a present layer must be marked present:\n{plain}"
        );
        // The colored path wraps the marker in its hue and resets it — pad-then-color keeps the
        // path column aligned, which only ever shows here.
        let c = style::Palette::colored();
        let colored = render_resolution_layers(&layers, &c);
        assert!(
            colored.contains(&format!("{}(present){}", c.ok, c.reset)),
            "a present marker must be wrapped in the ok span and reset:\n{colored}"
        );
    }

    #[test]
    fn resolution_layers_render_handles_a_missing_config_directory() {
        // The global layer can have no path (no $XDG_CONFIG_HOME/$HOME) — it must not error the
        // listing, just say so.
        use config::manage::Layer;
        let layers = vec![Layer {
            label: "global",
            path: None,
        }];
        let plain = render_resolution_layers(&layers, &style::Palette::plain());
        assert!(
            plain.contains("global") && plain.contains("(no config directory)"),
            "a pathless global layer must read as no config directory:\n{plain}"
        );
    }

    #[test]
    fn resolve_key_target_routes_by_scope_and_app() {
        // The routing behind `config get/set/unset`. Env-independent arms are asserted here; the
        // `--app <name> --global` profile arm resolves the config home, so it is covered by the
        // `config show --app` / profile integration tests instead (same convention as
        // `egress_write_target` above).
        use config::manage::Scope;
        let cwd = std::path::Path::new("/some/cwd");
        let proj = cwd.join(config::PROJECT_CONFIG);
        let gated = |config: &Path| Gate {
            by: config::TrustBy::Marker,
            config: config.to_path_buf(),
        };

        // No app: the raw key, the scope's file, and gated for a project write.
        let (path, key, gate) =
            resolve_key_target("set", &Scope::Local, None, "network", cwd).unwrap();
        assert_eq!(
            (path, key.as_str(), gate),
            (proj.clone(), "network", gated(&proj))
        );

        // An inline app (project scope) addresses `app.<name>.<key>` and stays gated.
        let (path, key, gate) =
            resolve_key_target("set", &Scope::Local, Some("demo"), "network", cwd).unwrap();
        assert_eq!(
            (path, key.as_str(), gate),
            (proj.clone(), "app.demo.network", gated(&proj))
        );

        // A `-c` file with an app: the file itself and the prefixed key. It is no project's
        // config and no file of the config directory, so no trust is recorded for it.
        let explicit = std::path::PathBuf::from("/etc/sbx.toml");
        let (path, key, gate) = resolve_key_target(
            "set",
            &Scope::File(explicit.clone()),
            Some("demo"),
            "cmd",
            cwd,
        )
        .unwrap();
        assert_eq!(
            (path, key.as_str(), gate),
            (
                explicit.clone(),
                "app.demo.cmd",
                Gate {
                    by: config::TrustBy::Unrecorded,
                    config: explicit
                }
            )
        );

        // An app name with a `.` is addressed inline as one quoted segment, so every name the
        // loader accepts is reachable from the key verbs and not only from `sbx net … -a`.
        let (_, key, _) =
            resolve_key_target("set", &Scope::Local, Some("a.b"), "network", cwd).unwrap();
        assert_eq!(key, "app.\"a.b\".network");

        // An invalid charset can never key a profile filename (validated before the config home is
        // even resolved, so this arm stays env-independent). A name that merely coincides with a
        // subcommand verb (`import`, `show`, …) is valid — launching goes through `sbx app run` —
        // so that arm resolves the config home and is covered by the profile integration tests.
        assert!(
            resolve_key_target("set", &Scope::Global, Some("bad/name"), "network", cwd).is_err(),
            "an invalid app name cannot name a global-app profile"
        );
    }

    #[test]
    fn the_key_file_is_where_the_key_verbs_resolve_every_key() {
        // The completion of a `<key>` reads the file and table `key_file` names, and the verb the
        // key that `resolve_key_target` resolves: the two must agree on every arm, refusals
        // included.
        use config::manage::Scope;
        let _lock = crate::testutil::env_lock();
        let tmp = crate::testutil::TmpDir::new();
        let _config_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let cwd = tmp.join("project");
        let scopes = [
            ("-l", Scope::Local),
            ("-g", Scope::Global),
            ("-c", Scope::File(tmp.join("other.toml"))),
        ];
        let mut routed = 0;
        for (flag, scope) in &scopes {
            for app in [None, Some("demo"), Some("a.b"), Some("bad/name")] {
                let resolved = resolve_key_target("get", scope, app, "env.FOO", &cwd).ok();
                let named = key_file(scope, app, &cwd).map(|(path, under)| {
                    let key = under.map_or("env.FOO".to_string(), |t| format!("{t}.env.FOO"));
                    (path, key)
                });
                assert_eq!(
                    named,
                    resolved.map(|(path, key, _)| (path, key)),
                    "{flag} {app:?}"
                );
                routed += usize::from(named.is_some());
            }
        }
        assert_eq!(routed, 9, "only the name no app can carry is refused");
        assert_eq!(
            key_file(&Scope::Local, Some("demo"), &cwd),
            Some((
                cwd.join(config::PROJECT_CONFIG),
                Some("app.demo".to_string())
            ))
        );
    }

    /// Whether two exit codes are the same code. [`ExitCode`] carries no `PartialEq` and no
    /// accessor, but its `Debug` names the status byte it holds, so two codes are equal exactly
    /// when their debug forms are. Every test that uses this asserts first that two *different*
    /// codes compare unequal, so a `Debug` that stopped naming the byte fails the assertion rather
    /// than letting the test pass on a comparison that can no longer distinguish anything.
    fn same_exit_code(a: ExitCode, b: ExitCode) -> bool {
        format!("{a:?}") == format!("{b:?}")
    }

    #[test]
    fn a_read_only_verb_refuses_trust_instead_of_dropping_it() {
        // `--trust` rides the shared scope parser, so `get` and `path` are handed a flag they have
        // no behaviour for, and they refuse it. It is the one flag whose entire meaning is a
        // security decision, and the neighbouring typo `--truts` is refused as well: silently
        // accepting it would tell whoever typed `get` where they meant `set` that a gate had been
        // armed.
        assert!(
            !same_exit_code(ExitCode::SUCCESS, ExitCode::from(2)),
            "two different exit codes must compare unequal, or the assertions below prove nothing"
        );

        let tmp = crate::testutil::TmpDir::new();
        let cfg = tmp.join("layer.toml");
        std::fs::write(&cfg, "network = \"deny\"\n").unwrap();
        // The read passes the same safety gate a launch applies, which refuses a world-writable
        // file — so pin the mode rather than inherit whatever umask the run happens to carry.
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // `-c` takes a path, so the file goes in as its bytes, whatever the fixture root is called.
        let with_file = |rest: &[&str]| {
            let mut argv = vec![OsString::from("-c"), cfg.clone().into_os_string()];
            argv.extend(rest.iter().map(OsString::from));
            argv
        };

        // Without the flag both verbs do their work, so what is refused below is the flag itself.
        assert!(same_exit_code(
            config_get(&with_file(&["network"])),
            ExitCode::SUCCESS
        ));
        assert!(same_exit_code(
            config_path_cmd(&with_file(&[])),
            ExitCode::SUCCESS
        ));

        // With it, both exit 2 with the verb's usage — the treatment an inapplicable `--app`
        // already gets.
        assert!(same_exit_code(
            config_get(&with_file(&["--trust", "network"])),
            ExitCode::from(2)
        ));
        assert!(same_exit_code(
            config_path_cmd(&with_file(&["--trust"])),
            ExitCode::from(2)
        ));
    }

    #[test]
    fn config_edit_trust_fails_when_the_trust_could_not_be_recorded() {
        // A trust that `edit --trust` cannot record is a failure, not an advisory. Were it a
        // warning and a success, `sbx config edit --trust && sbx run agent` would proceed to launch
        // against a project config whose `[network]`, `[binds]`, `[fs]` and `[secret]` the gate
        // then drops — the cage running with open egress on the strength of an exit code that says
        // the security setting applies. The key-writing verbs exit 1 here too. The file is a
        // project's config named with `-c`, the one kind a marker is read for.
        let _lock = crate::testutil::env_lock();
        let tmp = crate::testutil::TmpDir::new();
        let cfg = tmp.join(config::PROJECT_CONFIG);
        std::fs::write(&cfg, "[network]\nmode = \"deny\"\n").unwrap();

        // An editor that saves nothing and exits 0, so the run reaches the `--trust` tail; `--yes`,
        // so a review left unanswered for want of a terminal is not what fails it. The same edit
        // succeeds first, where there is a store to write a marker in. Then no absolute
        // `HOME`/`XDG_STATE_HOME` is left, and `trust::default_store_dir` has nowhere to write one.
        let _visual = crate::testutil::EnvVar::set("VISUAL", "true");
        let _editor = crate::testutil::EnvVar::set("EDITOR", "true");
        let _home = crate::testutil::EnvVar::unset("HOME");
        let args = [
            OsString::from("-c"),
            OsString::from(cfg.as_os_str()),
            OsString::from("--trust"),
            OsString::from("--yes"),
        ];
        {
            let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", tmp.join("state"));
            assert!(
                same_exit_code(config_edit(&args), ExitCode::SUCCESS),
                "with a store to record it in, the same edit is trusted"
            );
        }
        let _state = crate::testutil::EnvVar::unset("XDG_STATE_HOME");
        assert!(
            same_exit_code(config_edit(&args), ExitCode::FAILURE),
            "a `--trust` that recorded nothing must not report success"
        );
    }

    #[test]
    fn app_prefixed_key_quotes_a_dotted_name_and_leaves_a_plain_one_bare() {
        // The `--app` sugar puts the key under the app's table; a dotted leaf key composes.
        assert_eq!(
            app_prefixed_key("demo", "network").unwrap(),
            "app.demo.network"
        );
        assert_eq!(
            app_prefixed_key("demo", "env.FOO").unwrap(),
            "app.demo.env.FOO"
        );
        // A name carrying a `.` is one quoted segment, which is how the key splitter behind every
        // read and write reads it back. `sbx net allow -a my.app` and the loader both accept such a
        // name, so refusing it here left an app that could be created and shown but not edited.
        assert_eq!(
            app_prefixed_key("my.app", "cmd").unwrap(),
            "app.\"my.app\".cmd"
        );
        // Quoting stays confined to the names that need it: the common spelling is unchanged.
        assert!(!app_prefixed_key("demo", "cmd").unwrap().contains('"'));
        // A name no app could ever carry is rejected outright, before any rewriting — so nothing
        // that would need escaping can reach the quoted form.
        assert!(app_prefixed_key("bad name", "cmd").is_err());
        assert!(app_prefixed_key("bad\"name", "cmd").is_err());
    }

    /// `config get` hands a program the value as the file holds it, and a person the text
    /// `diag::visible` makes of it: the target is by default the project's `.sbx.toml`, read whether
    /// or not it is trusted, and a TOML string carries any character through its escapes.
    #[test]
    fn a_value_is_shown_to_a_person_as_text_and_handed_to_a_program_as_written() {
        let value = "G01\u{1b}[7m\nforged\u{202e}X\u{2028}Y";
        assert_eq!(get_output(value, false), value);
        let shown = get_output(value, true);
        assert_eq!(shown, "G01\\x1b[7m\\x0aforged\\u{202e}X\\u{2028}Y");
        assert_eq!(get_output("plain value", true), "plain value");
    }

    /// The suite that takes each gated field out of a project not approved holds one of every field
    /// a config may carry, every key of its `[network]` included: the comparison it proves knows
    /// nothing of a field that is left out of it, and says so nowhere else.
    #[test]
    fn every_gated_field_is_one_the_removal_suite_takes_out() {
        // The names of the fields of a struct, all of them: one that is missing does not compile.
        macro_rules! fields {
            ($of:path: $($field:ident)*) => {{
                fn all(whole: $of) {
                    let $of { $($field: _),* } = whole;
                }
                let _ = all;
                [$(stringify!($field)),*]
            }};
        }
        use config::schema::{NetworkTable, RawConfig};
        let fields = fields!(RawConfig: env binds packages accepts_fresh_releases apps flakes open
            service tarball deb appimage binary nixpkgs distro mise mise_files network proc notify
            gui timezone allow_insecure_http gpu audio dbus forward secret task app plugin broker
            limits seccomp devices ssh_agent fs redact observe bundle net_group_files rest);
        let keys = fields!(NetworkTable: mode allow deny mute http2 dns_cache_ttl pool idle_timeout
            max_connections body_max_mb ca_roots capture websocket_secret capture_max_kb ask_timeout
            ask_notice stats default_methods shared_credential reserve groups rest);
        // Free, read from the global config alone, or no key of a file.
        let left_out = ["timezone", "mise", "bundle", "net_group_files", "rest"];
        let suite = include_str!("../../../tests/trust.rs");
        let (_, body) = (suite.split_once("fn every_gated_field_taken_out_waits_for_trust() {"))
            .expect("the suite is named as it is here");
        let (body, _) = body.split_once("\n}\n").expect("the suite ends");
        // A key opens a literal of its own, where the text a file holds escapes its quotes.
        let body = body.replace("\\\"", "");
        let held = |key: &str| {
            ["\"", "."]
                .iter()
                .any(|end| body.contains(&format!("\"{key}{end}")))
        };
        for field in fields {
            assert_ne!(held(field), left_out.contains(&field), "{field}");
        }
        // An app's alone, a file's of its own, or no key of a file.
        let left_out = ["default_methods", "groups", "rest"];
        for key in keys {
            let held = held(&format!("network.{key}"));
            assert_ne!(held, left_out.contains(&key), "network.{key}");
        }
    }
}

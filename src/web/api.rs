//! What the console's page asks for and writes.
//!
//! A config file is edited here as it is by `sbx config edit`: whole, by a person who sees it. The
//! page sends back the values it was given, changed; they are laid onto the file as it is written
//! ([`super::reconcile`]), and the text that gives is shown, with what it breaks and what it
//! grants, before it is written ([`preview`]). [`apply`] writes that text and no other, over the
//! contents it was made from and no others.
//!
//! Trust keeps the rule every verb keeps. A write re-trusts a project's config only where
//! `--trust` would ([`crate::local_save_permitted`]): over contents that were approved. Any other
//! contents are approved through a review ([`review`]), and [`approve`] names the contents that
//! review showed, so that a file rewritten from inside a cage in between is not approved with them.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::checks::Checks;
use super::http::Response;
use super::reports::Reports;
use super::runs::{Kind, Runs};
use super::terminal::Terminals;
use super::volume::{self, Kept};
use super::{carry, clean, counts, finished, plugins, refused, roll, start, storage};
use super::{journal, live, output, reconcile, rules, shields, tasks, traffic, trial, written};
use crate::cli::config::LaunchRefusals;
use crate::cli::trust::{Review, UNENDED, line_diff};
use crate::config::manage::{self, ManageError};
use crate::sandbox::egress_stats;
use crate::sandbox::inspect::app_home_dirs;
use crate::trust::{self, ConfigRead, TrustState};
use crate::{config, diag, sandbox};

/// What a call answers with: a document for the page, or the refusal it shows.
pub(super) type Answer = Result<Json, Response>;

/// The config file a call is about.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(super) enum Target {
    /// The `.sbx.toml` of the project the page is on.
    Project,
    /// The global `sbx.toml`.
    Global,
    /// A file of `apps/`.
    App { name: String },
    /// A file of `bundles/`.
    Bundle { name: String },
    /// A file of `net-groups/`.
    Group { name: String },
}

/// A [`Target`] found on disk.
pub(super) struct Place {
    /// The entry the target names.
    pub(super) entry: PathBuf,
    /// The file it is written in: the entry, or the file an entry trusted by location links to,
    /// which is what `-c` names to a verb that refuses the link.
    pub(super) file: PathBuf,
    /// Whether a launch applies it under a trust marker.
    gated: bool,
}

impl Target {
    fn place(&self, project: &Path) -> Result<Place, Response> {
        let named = |dir: Option<PathBuf>, name: &str| {
            if !config::is_valid_file_name(name) {
                return Err(Response::refusal(
                    422,
                    &format!(
                        "`{}` cannot name a file: {}",
                        diag::visible(name),
                        config::FILE_NAME_RULE
                    ),
                ));
            }
            Ok(dir.map(|dir| dir.join(format!("{name}.toml"))))
        };
        let entry = match self {
            Target::Project => Some(project.join(config::PROJECT_CONFIG)),
            Target::Global => manage::scope_path(&manage::Scope::Global, project).ok(),
            Target::App { name } => named(config::profiles_dir(), name)?,
            Target::Bundle { name } => named(config::bundles_dir(), name)?,
            Target::Group { name } => named(config::net_groups_dir(), name)?,
        }
        .ok_or_else(|| Response::refusal(500, &ManageError::NoGlobalDir.to_string()))?;
        let gated = matches!(self, Target::Project);
        let file = match manage::link_at(&entry) {
            Some(target) if !gated => target,
            _ => entry.clone(),
        };
        Ok(Place { entry, file, gated })
    }
}

/// The hash a set of contents goes by between two calls. A file that is not there has one of its
/// own, which no contents hash to.
fn base_of(read: &ConfigRead) -> Option<String> {
    match read {
        ConfigRead::Absent => Some("absent".into()),
        ConfigRead::Bytes(bytes) => Some(trust::hash_bytes(bytes)),
        ConfigRead::Unreadable => None,
    }
}

/// Why an edit that a launch could not read is not trusted: nobody was told what it grants.
const UNTOLD: &str = "what it grants cannot be told, since a setting in it does not read";

/// A target as one read found it, and what its trust says.
pub(super) struct Found {
    pub(super) place: Place,
    pub(super) read: ConfigRead,
    /// The text read, empty where there is no file.
    pub(super) text: String,
    pub(super) base: String,
    /// The verdict and the files it covers, for a project's config.
    trust: Option<(TrustState, trust::TrustInputs)>,
    /// Why a write to a project's config cannot be trusted along with it, when it cannot.
    pub(super) untrusted_write: Option<String>,
}

impl Found {
    /// Whether this is a project's config that waits for an approval before a launch applies it.
    pub(super) fn waits(&self) -> bool {
        let approved = |(state, _): &(TrustState, _)| *state == TrustState::Trusted;
        self.read.exists() && !self.trust.as_ref().is_none_or(approved)
    }

    /// Why `text`, written here, cannot be trusted as it is written, or `None` when it can. A trust
    /// covers the mise and sops files a config names besides the config: an edit that names one more
    /// would approve a file this page did not show. One that lets go of a file approves less.
    fn untrusted_with(&self, text: &str) -> Option<String> {
        if self.untrusted_write.is_some() {
            return self.untrusted_write.clone();
        }
        let (_, approved) = self.trust.as_ref()?;
        let file = &self.place.file;
        match trust::trust_inputs_for(file, text.as_bytes()) {
            Ok(covered) => trust::unjudged(file, text.as_bytes(), &covered, approved),
            Err(e) => Some(format!("cannot trust {e}")),
        }
    }
}

/// Read the target of a call, once.
pub(super) fn find(target: &Target, project: &Path) -> Result<Found, Response> {
    let place = target.place(project)?;
    if place.gated
        && let Some(link) = manage::link_at(&place.entry)
    {
        return Err(Response::refusal(
            422,
            &ManageError::Link(place.entry, link).to_string(),
        ));
    }
    let store = trust::default_store_dir().filter(|_| place.gated);
    let (read, trust, untrusted_write) = match &store {
        Some(store) => {
            let judged = trust::admission(store, &place.file);
            let has_mise = !trust::mise_files_for(&place.file, judged.read.bytes()).is_empty();
            let why = if !trust::records_trust_for(&place.file) {
                Some(trust::NO_TRUST_FOR_PATH.to_string())
            } else if let Some(why) = judged.untrustable {
                Some(format!("cannot trust {why}"))
            } else if crate::local_save_permitted(judged.read.exists(), judged.state, has_mise) {
                None
            } else if judged.read.exists() {
                Some("the file holds contents you have not approved".into())
            } else {
                let names = trust::mise_files_listed(&place.file, judged.read.bytes());
                Some(format!(
                    "its trust would cover {names}, which you have not approved"
                ))
            };
            (judged.read, Some((judged.state, judged.inputs)), why)
        }
        None => {
            let read = match config::safety::read_safe_bytes(&place.file) {
                Ok(bytes) => ConfigRead::Bytes(bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfigRead::Absent,
                Err(_) => ConfigRead::Unreadable,
            };
            let why = place
                .gated
                .then(|| "no directory was found to keep trust in".to_string());
            (read, None, why)
        }
    };
    let Some(base) = base_of(&read) else {
        let why = config::safety::read_safe_bytes(&place.file).err();
        return Err(Response::refusal(
            422,
            &why.map_or_else(
                || "the file could not be read; load it again".into(),
                |e| e.to_string(),
            ),
        ));
    };
    let text = String::from_utf8(read.bytes().to_vec()).map_err(|_| {
        Response::refusal(
            422,
            &ManageError::Parse(place.file.clone(), "not UTF-8 text".into()).to_string(),
        )
    })?;
    Ok(Found {
        place,
        read,
        text,
        base,
        trust,
        untrusted_write,
    })
}

/// The refusal of a call made from contents the file no longer holds.
pub(super) fn changed_since() -> Response {
    Response::refusal(
        409,
        "the file changed since this page read it: load it again and redo the change",
    )
}

/// The word the page knows a trust verdict by.
fn state_word(state: TrustState) -> &'static str {
    match state {
        TrustState::Trusted => "trusted",
        TrustState::Untrusted => "untrusted",
        TrustState::Changed => "changed",
    }
}

/// `path` as the page shows it.
pub(super) fn shown(path: &Path) -> String {
    diag::visible_path(path)
}

/// `lines` as a person is to read them ([`diag::visible`]).
pub(super) fn visible(lines: &[String]) -> Vec<String> {
    lines.iter().map(|line| diag::visible(line)).collect()
}

/// The lines `new` changes of `old`, for the page to draw. They are shown for approval, so a
/// character that would make one read as something else is written out, as the terminal does, and a
/// last line with no break carries what the terminal says under it.
fn diff_json(old: &[u8], new: &[u8]) -> Json {
    line_diff(old, new)
        .iter()
        .map(|line| {
            json!({
                "at": line.opens.map(|(was, now)| [was, now]),
                "added": line.added,
                "text": line.shown(),
                "unended": line.unended().then_some(UNENDED),
            })
        })
        .collect()
}

/// What an approval grants, for the page to list.
fn grants_json(grants: &[config::Grant]) -> Json {
    grants
        .iter()
        .map(|grant| {
            json!({
                "apps": visible(&grant.apps),
                "field": grant.field,
                "what": diag::visible(&grant.what),
                "risk": match grant.risk {
                    config::Risk::High => "high",
                    config::Risk::Notable => "notable",
                    config::Risk::Info => "info",
                },
                "why": diag::visible(&grant.why),
            })
        })
        .collect()
}

/// The key what sbx keeps of the sessions of a project is filed under, for the project a call names.
pub(super) fn project_key(given: &str) -> Result<String, Response> {
    let unnamed = |why: &str| Response::refusal(422, why);
    let (_, canonical) = crate::sandbox::project_identity(&project_dir(given)?)
        .map_err(|e| unnamed(&format!("the project directory cannot be resolved: {e}")))?;
    egress_stats::project_key(&canonical)
        .filter(|key| egress_stats::identity_is_recordable(key, None))
        .map(str::to_string)
        .ok_or_else(|| {
            unnamed(
                "the path of this project is not one sbx can file a session under, so nothing is \
                 kept of its sessions",
            )
        })
}

/// A project directory a call names: an absolute path to a directory that is there.
pub(super) fn project_dir(given: &str) -> Result<PathBuf, Response> {
    let path = Path::new(given);
    if !path.is_absolute() {
        return Err(Response::refusal(
            422,
            "a project is named by its full path",
        ));
    }
    match path.canonicalize() {
        Ok(dir) if dir.to_str().is_none() => Err(Response::refusal(
            422,
            &format!(
                "the path {} is not text, so the page cannot name it",
                shown(&dir)
            ),
        )),
        Ok(dir) if dir.is_dir() => Ok(dir),
        Ok(dir) => Err(Response::refusal(
            422,
            &format!("{} is not a directory", shown(&dir)),
        )),
        Err(e) => Err(Response::refusal(422, &format!("{}: {e}", shown(path)))),
    }
}

/// The arguments of a call, read off its body.
fn read<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|e| Response::refusal(400, &format!("the call does not read: {e}")))
}

/// A call on a project.
#[derive(Deserialize)]
pub(super) struct OnProject {
    pub(super) project: String,
}

/// A call on a config file.
#[derive(Deserialize)]
pub(super) struct OnTarget {
    pub(super) project: String,
    pub(super) target: Target,
}

/// An edit to preview, or to try.
#[derive(Deserialize)]
pub(super) struct Edit {
    pub(super) project: String,
    pub(super) target: Target,
    /// The contents the edit was made from, as [`base_of`] names them.
    base: String,
    /// The whole document as text, when it was edited as such.
    text: Option<String>,
    /// The whole document as values, for the forms: laid onto the text given, or onto the file.
    value: Option<serde_json::Map<String, Json>>,
}

/// A text to write, over the contents it was made from.
#[derive(Deserialize)]
pub(super) struct Write {
    pub(super) project: String,
    pub(super) target: Target,
    pub(super) base: String,
    pub(super) text: String,
    /// Whether the person asked for what they saw to be trusted as it is written.
    #[serde(default)]
    pub(super) trust: bool,
}

/// A file to remove, while it holds the contents read.
#[derive(Deserialize)]
struct Removal {
    project: String,
    target: Target,
    base: String,
}

/// The approval of the contents one review showed.
#[derive(Deserialize)]
struct Approve {
    project: String,
    digest: String,
}

/// What to resolve: the project, or one app from it.
#[derive(Deserialize)]
struct Effective {
    project: String,
    app: Option<String>,
    /// The override flags of the launch it is told for.
    #[serde(default)]
    once: start::Once,
}

/// What the calls are answered from, for as long as the console runs.
pub(super) struct State {
    /// The data directory, for the projects sbx has launched and the sessions that run.
    data_dir: Option<PathBuf>,
    /// Whether that is still where the data is.
    kept: Kept,
    /// The `sbx` that is asked and run.
    exe: PathBuf,
    runs: Runs,
    reports: Reports,
    checks: Checks,
    terminals: Terminals,
}

impl State {
    /// A console that has started nothing yet, and starts sessions with this build.
    pub(super) fn new(data_dir: Option<PathBuf>) -> Self {
        Self::starting_with(data_dir, sandbox::SELF_EXE.into())
    }

    /// [`Self::new`], with the `sbx` at `exe`.
    pub(super) fn starting_with(data_dir: Option<PathBuf>, exe: PathBuf) -> Self {
        State {
            data_dir,
            kept: Kept::named(),
            runs: Runs::with(exe.clone()),
            reports: Reports::with(exe.clone()),
            checks: Checks::with(&exe),
            terminals: Terminals::with(exe.clone()),
            exe,
        }
    }

    /// The same, with its data where `kept` says.
    pub(super) fn keeping(self, kept: Kept) -> Self {
        State { kept, ..self }
    }

    /// Where the data is, as this console found it.
    pub(super) fn kept(&self) -> &Kept {
        &self.kept
    }

    /// The same, which found its data in `data_dir`.
    #[cfg(test)]
    pub(super) fn reading(self, data_dir: Option<PathBuf>) -> Self {
        State { data_dir, ..self }
    }
}

/// The calls that are answered wherever the data is: those about the settings, which are kept apart
/// from it, those that follow or end what was started here, and those that tell where the data is or
/// bring it back. `overview` and `effective` add the projects and the plugins found where the data
/// was. The progress of a launch is not among them: it ends in a session, which is listed with the
/// data.
const ANYWHERE: &[&str] = &[
    "overview",
    "document",
    "preview",
    "apply",
    "remove",
    "import",
    "export",
    "review",
    "approve",
    "revoke",
    "effective",
    "rules",
    "refused",
    "live",
    "stop",
    "screen",
    "type",
    "fit",
    "close",
    "rolling",
    "storage",
    "measured",
    "unmeasure",
    "asked",
    "unask",
    "cleaning",
    "acting",
    "volume",
    "moving",
    "interrupt",
    "leave",
];

/// Answer the call `name`, or `None` when there is none by that name.
pub(super) fn call(name: &str, body: &[u8], state: &State) -> Option<Response> {
    let data_dir = state.data_dir.as_deref();
    let (runs, reports, checks) = (&state.runs, &state.reports, &state.checks);
    let terminals = &state.terminals;
    let moved = || state.kept.moved(data_dir);
    if !ANYWHERE.contains(&name)
        && let Some(moved) = moved()
    {
        return Some(moved.refusal());
    }
    let answer = match name {
        "overview" => read(body).and_then(|args| overview(&args, data_dir)),
        "document" => read(body).and_then(|args| document(&args)),
        "preview" => read(body).and_then(|args| preview(&args)),
        "apply" => read(body).and_then(|args| apply(&args)),
        "remove" => read(body).and_then(|args| remove(&args)),
        "import" => read(body).and_then(|args| carry::bring(&args)),
        "export" => read(body).and_then(|args| carry::export(&args)),
        "leaves" => read(body).and_then(|args| leaves(data_dir, &args)),
        "review" => read(body).and_then(|args| review(&args)),
        "approve" => read(body).and_then(|args| approve(&args)),
        "revoke" => read(body).and_then(|args| revoke(&args)),
        "effective" => read(body).and_then(|args| effective(&args)),
        "rules" => read(body).and_then(|args| rules::describe(&args)),
        "exposed" => read(body).and_then(|args| shields::found(data_dir, &args)),
        "shielded" => read(body).and_then(|args| shields::tried(data_dir, &args)),
        "live" => {
            let moved = moved();
            // A volume that could not be mounted leaves this console with no directory, and is told.
            let at = match moved {
                None => held_dir(data_dir).map(Some),
                Some(_) => Ok(data_dir),
            };
            at.and_then(live::now).map(|mut now| {
                now["starting"] = start::last(runs);
                now["rolling"] = runs.in_a_word(Kind::Roll);
                now["cleaning"] = runs.in_a_word(Kind::Clean);
                now["acting"] = runs.in_a_word(Kind::Plugins);
                now["moving"] = runs.in_a_word(Kind::Volume);
                now["moved"] = json!(moved.map(|moved| moved.told()));
                now["terminals"] = terminals.listed();
                now
            })
        }
        "refused" => read(body).and_then(|args| refused::about(&args)),
        "block" => read(body).and_then(|args| refused::block(&args)),
        "sort" => read(body).and_then(|args| refused::sorted(&args)),
        "lay" => read(body).and_then(|args| refused::laid(&args)),
        "inside" => on_data(body, data_dir, live::inside),
        "journal" => on_data(body, data_dir, journal::since),
        "written" => on_data(body, data_dir, written::written),
        "traffic" => on_data(body, data_dir, traffic::traffic),
        "trial" => on_data(body, data_dir, trial::trial),
        "finished" => on_data(body, data_dir, finished::finished),
        "output" => on_data(body, data_dir, output::past),
        "stop" => on_data(body, data_dir, live::stop),
        "give" => on_data(body, data_dir, live::give),
        "forget" => on_data(body, data_dir, live::forget),
        "tasks" => on_data(body, data_dir, tasks::offered),
        "task" => on_data(body, data_dir, tasks::one),
        "invocations" => on_data(body, data_dir, tasks::invocations),
        "invoke" => on_data(body, data_dir, tasks::invoke),
        "result" => on_data(body, data_dir, tasks::result),
        "halt" => on_data(body, data_dir, tasks::halt),
        "answer" => on_data(body, data_dir, live::answer),
        "counts" => on_data(body, data_dir, counts::counts),
        "clear" => on_data(body, data_dir, counts::clear),
        "unruled" => on_data(body, data_dir, counts::unruled),
        "fresh" => on_data(body, data_dir, counts::fresh),
        "start" => read(body).and_then(|args| start::start(runs, terminals, &state.kept, &args)),
        "starting" => on_data(body, data_dir, |at, seen| start::progress(at, runs, seen)),
        "attach" => on_data(body, data_dir, |at, args| {
            start::attach(at, terminals, args)
        }),
        "screen" => read(body).and_then(|args| terminals.told(&args)),
        "type" => read(body).and_then(|args| terminals.typed(&args)),
        "fit" => read(body).and_then(|args| terminals.fit(&args)),
        "close" => read(body).and_then(|args| terminals.close(&args)),
        "upgrades" => read(body).and_then(|args| roll::choices(&args)),
        "roll" => read(body).and_then(|args| roll::roll(runs, &args)),
        "rolling" => read(body).and_then(|args| runs.follow(Kind::Roll, &args)),
        "storage" => match moved() {
            Some(moved) => Ok(json!({ "moved": moved.told() })),
            None => held_dir(data_dir).and_then(|at| storage::place(at, &state.kept)),
        },
        "volume" => {
            read(body).and_then(|args| volume::act(data_dir, &state.kept, runs, terminals, &args))
        }
        "moving" => read(body).and_then(|args| runs.follow(Kind::Volume, &args)),
        "measure" => read(body).and_then(|args| storage::measure(reports, &args)),
        "measured" => Ok(reports.told()),
        "unmeasure" => Ok(reports.stop()),
        "ask" => read(body).and_then(|args| checks.ask(&args)),
        "asked" => read(body).and_then(|args| checks.told(&args)),
        "unask" => read(body).and_then(|args| checks.stop(&args)),
        "clean" => on_data(body, data_dir, |at, args| clean::clean(at, runs, args)),
        "cleaning" => read(body).and_then(|args| runs.follow(Kind::Clean, &args)),
        "plugins" => on_data(body, data_dir, |at, args| {
            plugins::known(at, &state.exe, args)
        }),
        "plugin" => read(body).and_then(|args| plugins::detail(&state.exe, &args)),
        "ahead" => read(body).and_then(|args| plugins::ahead(&args)),
        "act" => read(body).and_then(|args| plugins::act(runs, &args)),
        "acting" => read(body).and_then(|args| runs.follow(Kind::Plugins, &args)),
        "interrupt" => read(body).and_then(|args| runs.stop(&args)),
        "leave" => read(body).and_then(|args| runs.leave(&args)),
        _ => return None,
    };
    Some(answer.map_or_else(|refused| refused, |value| Response::json(200, &value)))
}

/// The data directory, for the calls about what is in it: the sessions of this machine, and what
/// takes room there.
fn held_dir(data_dir: Option<&Path>) -> Result<&Path, Response> {
    data_dir.ok_or_else(|| Response::refusal(500, "no data directory was found"))
}

/// Answer a call about what the data directory holds with `made`, given its arguments.
fn on_data<T: for<'a> Deserialize<'a>>(
    body: &[u8],
    data_dir: Option<&Path>,
    made: impl FnOnce(&Path, &T) -> Answer,
) -> Answer {
    made(held_dir(data_dir)?, &read(body)?)
}

/// Where the page starts: the project it is on, the ones sbx has launched, and what the global
/// config directory holds.
fn overview(args: &OnProject, data_dir: Option<&Path>) -> Answer {
    let project = project_dir(&args.project)?;
    let (names, warnings) = config::config_file_names();
    let entry = project.join(config::PROJECT_CONFIG);
    Ok(json!({
        "version": crate::release::version_line(),
        "project": project,
        "trust": trust::default_store_dir()
            .filter(|_| entry.exists())
            .map(|store| state_word(trust::state(&store, &entry))),
        "projects": launched_projects(data_dir, &project),
        "apps": names.apps,
        // An app that no file of the apps directory holds has its settings there alone.
        "here": config::manage::tables_in(&entry, "app"),
        "bundles": names.bundles,
        "groups": names.groups,
        "warnings": visible(&warnings),
    }))
}

/// How long the directories of the projects are looked for. One of them can be on a share whose
/// server does not answer, where a look never ends.
const LOOKS_WITHIN: Duration = Duration::from_secs(1);

/// The most looks at once, those that do not end included: past them, none is begun.
const LOOKS_AT_ONCE: usize = 4;

/// The looks that have not ended.
static LOOKS: AtomicUsize = AtomicUsize::new(0);

/// The projects sbx has launched whose directory is still there, and `current`, in path order. A
/// tree that names none, or one that is not text, is left out: the page could not ask for it.
fn launched_projects(data_dir: Option<&Path>, current: &Path) -> Vec<String> {
    let trees = data_dir
        .and_then(|dir| std::fs::read_dir(dir.join("projects")).ok())
        .into_iter()
        .flatten()
        .flatten();
    let named = trees.filter_map(|tree| crate::sandbox::read_marker(&tree.path()).ok().flatten());
    let there = not_gone(&LOOKS, named.collect(), Path::is_dir);
    let mut projects: std::collections::BTreeSet<String> = (there.into_iter())
        .filter_map(|dir| dir.into_os_string().into_string().ok())
        .collect();
    projects.extend(current.to_str().map(str::to_string));
    projects.into_iter().collect()
}

/// `dirs` without the ones `is_there` says are not. The ones it did not tell of are kept.
fn not_gone(
    looks: &'static AtomicUsize,
    dirs: Vec<PathBuf>,
    is_there: impl Fn(&Path) -> bool + Send + 'static,
) -> Vec<PathBuf> {
    let there = look_at(looks, dirs.clone().into_iter(), is_there);
    let told = dirs.into_iter().zip(there);
    told.filter(|(_, there)| *there != Some(false))
        .map(|(dir, _)| dir)
        .collect()
}

/// The real path of each of `dirs`, in their order: `None` for one that was not told in time, and
/// `Some(None)` for one that has none.
pub(super) fn real_paths(dirs: Vec<PathBuf>) -> Vec<Option<Option<PathBuf>>> {
    look_at(&LOOKS, dirs.into_iter(), |dir| dir.canonicalize().ok())
}

/// What `look` tells of each of `dirs`, in their order, or `None` for one it did not tell of within
/// [`LOOKS_WITHIN`]. A look that does not end is left behind with its thread, and counted in
/// `looks`: when [`LOOKS_AT_ONCE`] have not ended, none is begun.
fn look_at<T: Send + 'static>(
    looks: &'static AtomicUsize,
    dirs: impl ExactSizeIterator<Item = PathBuf> + Send + 'static,
    look: impl Fn(&Path) -> T + Send + 'static,
) -> Vec<Option<T>> {
    let asked = dirs.len();
    let none = || std::iter::repeat_with(|| None).take(asked).collect();
    if looks.fetch_add(1, Ordering::SeqCst) >= LOOKS_AT_ONCE {
        looks.fetch_sub(1, Ordering::SeqCst);
        return none();
    }
    let (tells, told) = std::sync::mpsc::channel();
    let looking = move || {
        for dir in dirs {
            if tells.send(look(&dir)).is_err() {
                break;
            }
        }
        // Before the channel closes, which is what the answer waits for.
        looks.fetch_sub(1, Ordering::SeqCst);
        drop(tells);
    };
    if std::thread::Builder::new().spawn(looking).is_err() {
        looks.fetch_sub(1, Ordering::SeqCst);
        return none();
    }
    let by = Instant::now() + LOOKS_WITHIN;
    let in_time = || {
        let left = by.saturating_duration_since(Instant::now());
        told.recv_timeout(left).ok()
    };
    // Read past the last one asked for, until the channel closes: only then is the place given
    // back.
    let mut seen: Vec<Option<T>> = std::iter::from_fn(in_time).map(Some).collect();
    // They come in the order of `dirs`, so those that are missing are the last ones.
    seen.resize_with(asked, || None);
    seen
}

/// One config file: its text, and its values for the forms.
fn document(args: &OnTarget) -> Answer {
    let found = find(&args.target, &project_dir(&args.project)?)?;
    let parsed = found.text.parse::<toml_edit::DocumentMut>();
    Ok(json!({
        "path": shown(&found.place.entry),
        "link": (found.place.file != found.place.entry).then(|| shown(&found.place.file)),
        "exists": found.read.exists(),
        "base": found.base,
        "text": found.text,
        "value": parsed.as_ref().ok().map(reconcile::to_json),
        "unreadable": parsed.err().map(|e| diag::visible_lines(&e.to_string())),
        "gated": found.place.gated,
        "trust": found
            .trust
            .filter(|_| found.read.exists())
            .map(|(state, _)| state_word(state)),
    }))
}

/// What writing an edit would do, and the text it would write.
fn preview(args: &Edit) -> Answer {
    let (project, found, text) = drafted(args)?;
    Ok(outcome(&project, &found, &text))
}

/// The project of an edit, the file it changes as it was found, and the text it would write there.
pub(super) fn drafted(args: &Edit) -> Result<(PathBuf, Found, String), Response> {
    let project = project_dir(&args.project)?;
    let found = find(&args.target, &project)?;
    if found.base != args.base {
        return Err(changed_since());
    }
    let laid_on = args.text.as_ref().unwrap_or(&found.text);
    let text = match &args.value {
        Some(value) => {
            reconcile::reconcile(laid_on, value).map_err(|why| Response::refusal(422, &why))?
        }
        None => laid_on.clone(),
    };
    Ok((project, found, text))
}

/// What a launch reads today of the config `found` of `project`, and what it reads once `text` is
/// written there and approved. A file that does not read gives nothing today. `None` for a config no
/// verdict is recorded for, which is not a project's.
pub(super) fn before_and_after(
    project: &Path,
    found: &Found,
    text: &str,
) -> Option<[Result<config::Resolved, String>; 2]> {
    let (state, _) = found.trust.as_ref()?;
    let before = config::load_as(project, found.text.as_bytes(), *state)
        .or_else(|_| config::load_as(project, b"", *state));
    let after = config::load_as(project, text.as_bytes(), TrustState::Trusted);
    Some([before, after])
}

/// Why what a config grants, read as `approved`, cannot be told for an approval, if it cannot.
fn untold(approved: &Result<config::Resolved, String>) -> Option<&'static str> {
    match approved {
        Err(_) => Some(UNTOLD),
        Ok(resolved) if resolved.leaves_app_rules_out() => Some(crate::cli::trust::UNLISTED),
        Ok(_) => None,
    }
}

/// What writing `text` over what was `found` would do, for the page to show before it is written.
pub(super) fn outcome(project: &Path, found: &Found, text: &str) -> Json {
    let verdict = manage::judge_document(&found.place.file, &found.text, text);
    outcome_of(project, found, text, verdict)
}

/// [`outcome`], for a text already judged.
pub(super) fn outcome_of(
    project: &Path,
    found: &Found,
    text: &str,
    verdict: manage::DocumentVerdict,
) -> Json {
    let mut grants = Json::Null;
    let mut stops = Vec::new();
    let mut why_untrusted = found.untrusted_with(text);
    if let Some([before, after]) = before_and_after(project, found, text) {
        if let Some(why) = untold(&after) {
            why_untrusted.get_or_insert_with(|| why.into());
        }
        if let (Ok(before), Ok(after)) = (before, after) {
            stops = config::refusals_introduced(&before, &after);
            grants = grants_json(&config::grants(before, after));
        }
    }
    let parsed = text.parse::<toml_edit::DocumentMut>().ok();
    json!({
        "text": text,
        "value": parsed.as_ref().map(reconcile::to_json),
        "diff": diff_json(found.text.as_bytes(), text.as_bytes()),
        "changed": text != found.text,
        "refused": verdict.brought,
        "faults": verdict.held,
        "notes": visible(&verdict.notes),
        "stops": visible(&stops),
        "grants": grants,
        "gated": found.place.gated,
        "may_trust": found.place.gated && why_untrusted.is_none(),
        "why_untrusted": why_untrusted,
    })
}

/// Write an edit, and trust it where the person asked for it and the contents it was made from
/// were approved.
pub(super) fn apply(args: &Write) -> Answer {
    let project = project_dir(&args.project)?;
    let found = find(&args.target, &project)?;
    if found.base != args.base {
        return Err(changed_since());
    }
    let unknown = || {
        found.trust.as_ref()?;
        let text = args.text.as_bytes();
        let read = config::load_as(&project, text, TrustState::Trusted);
        untold(&read).map(str::to_string)
    };
    if args.trust
        && let Some(why) = found.untrusted_with(&args.text).or_else(unknown)
    {
        return Err(Response::refusal(
            409,
            &format!("nothing was written: {why}, so the edit cannot be trusted with it"),
        ));
    }
    let file = found.place.file;
    let was = match &found.read {
        ConfigRead::Absent => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        read => Ok(read.bytes().to_vec()),
    };
    let launch = LaunchRefusals::over(&project, &file, Some(&was));
    let written = manage::replace_document(&file, found.read, &args.text).map_err(|e| match e {
        ManageError::ChangedSinceChecked(_) => changed_since(),
        e => Response::refusal(422, &e.to_string()),
    })?;
    let mut notes = written.notes.clone();
    let mut trusted = false;
    if let (true, Some((_, inputs)), Some(store)) =
        (args.trust, &found.trust, trust::default_store_dir())
    {
        match crate::cli::trust::attest(&store, &file, written.text.as_bytes(), inputs) {
            Ok(()) => trusted = true,
            Err(e) => notes.push(format!(
                "the edit was written, and could not be trusted: {e}"
            )),
        }
    }
    let (stops, more) = launch.notes_introduced(&written.text, &notes);
    notes.extend(more);
    Ok(json!({ "trusted": trusted, "stops": visible(&stops), "notes": visible(&notes) }))
}

/// Remove an app, a bundle or an egress group, by its file.
fn remove(args: &Removal) -> Answer {
    let project = project_dir(&args.project)?;
    if matches!(args.target, Target::Project | Target::Global) {
        return Err(Response::refusal(
            422,
            "only an app, a bundle or a network group can be removed",
        ));
    }
    let found = find(&args.target, &project)?;
    if found.base != args.base {
        return Err(changed_since());
    }
    let (stays, unread) = left_naming(&args.target, &project);
    manage::remove_document(&found.place.entry, found.read).map_err(|e| match e {
        ManageError::ChangedSinceChecked(_) => changed_since(),
        e => Response::refusal(422, &e.to_string()),
    })?;
    if let (Some(dir), Target::App { name } | Target::Bundle { name } | Target::Group { name }) =
        (found.place.entry.parent(), &args.target)
    {
        crate::cli::drop_replaced_copy(dir, name);
    }
    let notes: Vec<String> = stays.into_iter().chain(unread).collect();
    Ok(json!({ "notes": visible(&notes) }))
}

/// What a removal of the target would leave without what it names, for a person to read before.
fn leaves(data_dir: Option<&Path>, args: &OnTarget) -> Answer {
    let (stays, mut unread) = left_naming(&args.target, &project_dir(&args.project)?);
    let home = match (&args.target, data_dir) {
        (Target::App { name }, Some(dir)) if config::is_valid_app_name(name) => {
            app_home_dirs(dir, name).map(|homes| !homes.is_empty())
        }
        _ => Ok(false),
    };
    let home = home.unwrap_or_else(|e| {
        unread.push(e.to_string());
        false
    });
    let notes: Vec<String> = stays.into_iter().chain(unread).collect();
    Ok(json!({ "notes": visible(&notes), "home": home }))
}

/// What still names the bundle or the network group `target`, and what comes of it once its file is
/// gone; and what could not be read to tell. The settings of another project are not read.
fn left_naming(target: &Target, project: &Path) -> (Option<String>, Vec<String>) {
    let ((users, unread), stays): (_, fn(&str) -> String) = match target {
        Target::Bundle { name } => (config::apps_using_bundle(name), |users| {
            format!(
                "these apps still use it, and none of them starts until it is back or dropped from \
                 their `use`: {users}"
            )
        }),
        Target::Group { name } => (config::naming_net_group(name, project), |users| {
            format!(
                "it is still named in the rules of {users}. Until it is back or no longer named, \
                 no sandbox starts where it is refused, and its destinations are closed where it \
                 is allowed"
            )
        }),
        _ => return Default::default(),
    };
    let told = (!users.is_empty()).then(|| stays(&users.join(", ")));
    (told, unread)
}

/// The project config a review is about, and the trust store its answer is kept in.
fn reviewed(project: &str) -> Result<(PathBuf, PathBuf), Response> {
    let entry = project_dir(project)?.join(config::PROJECT_CONFIG);
    let store = trust::default_store_dir()
        .ok_or_else(|| Response::refusal(500, "no directory was found to keep trust in"))?;
    if !trust::records_trust_for(&entry) {
        return Err(Response::refusal(422, trust::NO_TRUST_FOR_PATH));
    }
    Ok((entry, store))
}

/// What trusting the project's config covers and grants, as it stands.
fn review(args: &OnProject) -> Answer {
    let (entry, store) = reviewed(&args.project)?;
    let review = Review::of(&store, &entry).map_err(|e| Response::refusal(422, &e.to_string()))?;
    let about = review.shown(&store, &entry);
    // A file the approval covered and the project no longer has is a change like another.
    let files: Vec<Json> = about
        .files
        .iter()
        .map(|file| {
            let now = file.now.as_deref().unwrap_or_default();
            json!({
                "name": diag::visible(&file.name),
                "text": diag::visible_lines(&diag::spelled_out(now)),
                "known": file.was.is_some(),
                "same": file.was == file.now,
                "diff": diff_json(file.was.as_deref().unwrap_or_default(), now),
            })
        })
        .collect();
    let (grants, stops, fault) = match &about.approval {
        Some(Ok(approval)) => (
            grants_json(&approval.grants),
            visible(&approval.stops),
            None,
        ),
        Some(Err(why)) => (Json::Null, Vec::new(), Some(diag::visible_lines(why))),
        None => (Json::Null, Vec::new(), None),
    };
    Ok(json!({
        "path": shown(&entry),
        "state": state_word(review.state),
        "digest": review.digest,
        "approved_before": about.known,
        "files": files,
        "grants": grants,
        "stops": stops,
        "fault": fault,
    }))
}

/// Trust the project's config, holding what the review `digest` names showed.
fn approve(args: &Approve) -> Answer {
    let (entry, store) = reviewed(&args.project)?;
    let review = Review::of(&store, &entry).map_err(|e| Response::refusal(422, &e.to_string()))?;
    if review.digest != args.digest {
        return Err(Response::refusal(
            409,
            "the files changed since this page showed them: nothing was trusted, review them again",
        ));
    }
    review.record(&store, &entry).map_err(|e| {
        let refused = e.kind() == std::io::ErrorKind::InvalidData;
        Response::refusal(if refused { 422 } else { 500 }, &e.to_string())
    })?;
    Ok(json!({ "state": "trusted" }))
}

/// Take back the trust of the project's config.
fn revoke(args: &OnProject) -> Answer {
    let (entry, store) = reviewed(&args.project)?;
    let had = trust::untrust(&store, &entry).map_err(|e| Response::refusal(500, &e.to_string()))?;
    Ok(json!({ "had": had }))
}

/// The configuration a launch resolves, for the project or for one app from it. Told for a launch
/// with override flags, it also says what they grant, or why the launch would stop on them: what is
/// told besides is then the configuration without them.
fn effective(args: &Effective) -> Answer {
    let project = project_dir(&args.project)?;
    let app = args.app.as_deref();
    let unknown = || {
        let name = diag::visible(app.unwrap_or_default());
        Response::refusal(404, &format!("no app is named `{name}`"))
    };
    let mut cli = start::overrides(&args.once)?;
    let mut once = Json::Null;
    if !args.once.is_empty() {
        let told = config::one_shot(&project, app, &cli).ok_or_else(unknown)?;
        let lines = |said: &[String]| {
            said.iter()
                .map(|line| diag::visible(line))
                .collect::<Vec<_>>()
        };
        once = json!({
            "refused": lines(&told.refused),
            "notes": lines(&told.notes),
            "grants": grants_json(&told.grants),
        });
        if !told.refused.is_empty() {
            cli = config::CliOverrides::default();
        }
    }
    let view = match app {
        None => serde_json::to_value(config::view::build_overridden(&project, &cli)),
        Some(name) => serde_json::to_value(
            config::view::build_app_overridden(&project, name, &cli).ok_or_else(unknown)?,
        ),
    };
    let mut view = view.map_err(|e| Response::refusal(500, &e.to_string()))?;
    view["once"] = once;
    Ok(view)
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::testutil::{EnvLock, EnvVar, TmpDir, env_lock};

    /// A project and the directories of a user, every one of them the test's own.
    pub(in crate::web) struct Desk {
        tmp: TmpDir,
        _env: [EnvVar; 3],
        _lock: EnvLock,
    }

    impl Desk {
        pub(in crate::web) fn new() -> Self {
            let lock = env_lock();
            let tmp = TmpDir::new();
            for dir in ["config/sbx", "state", "data", "shop"] {
                std::fs::create_dir_all(tmp.path().join(dir)).unwrap();
            }
            let env = [
                EnvVar::set("XDG_CONFIG_HOME", tmp.join("config")),
                EnvVar::set("XDG_STATE_HOME", tmp.join("state")),
                EnvVar::set("XDG_DATA_HOME", tmp.join("data")),
            ];
            Desk {
                tmp,
                _env: env,
                _lock: lock,
            }
        }

        pub(in crate::web) fn project(&self) -> PathBuf {
            self.tmp.path().join("shop").canonicalize().unwrap()
        }

        /// The directory of the global config.
        pub(in crate::web) fn config_dir(&self) -> PathBuf {
            self.tmp.path().join("config/sbx")
        }

        pub(in crate::web) fn data_dir(&self) -> PathBuf {
            self.tmp.path().join("data/sbx")
        }

        pub(in crate::web) fn config(&self) -> PathBuf {
            self.project().join(config::PROJECT_CONFIG)
        }

        /// The status and the answer of a call on the project.
        pub(in crate::web) fn call(&self, name: &str, mut args: Json) -> (u16, Json) {
            args["project"] = json!(self.project());
            let answer = call(
                name,
                args.to_string().as_bytes(),
                &State::new(Some(self.data_dir())),
            )
            .expect("the call exists");
            let body = serde_json::from_slice(answer.body()).expect("an answer is JSON");
            (answer.status(), body)
        }

        /// The answer of a call that is let through.
        pub(in crate::web) fn get(&self, name: &str, args: Json) -> Json {
            let (status, answer) = self.call(name, args);
            assert_eq!(status, 200, "{name}: {answer}");
            answer
        }

        /// Put `text` in `file` of the global config directory.
        pub(in crate::web) fn write_global(&self, file: &str, text: &str) {
            let file = self.config_dir().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }

        pub(in crate::web) fn trust_word(&self) -> Json {
            self.get("overview", json!({}))["trust"].clone()
        }
    }

    fn project_file() -> Json {
        json!({ "kind": "project" })
    }

    /// A look at a share whose server is gone does not end, and says nothing of what is there. The
    /// pages ask again and again, and each would leave one more behind.
    #[test]
    fn a_directory_that_is_not_told_of_is_kept() {
        static LOOKS: AtomicUsize = AtomicUsize::new(0);
        let begun = std::sync::Arc::new(AtomicUsize::new(0));
        let named = |names: &[&str]| -> Vec<PathBuf> { names.iter().map(PathBuf::from).collect() };
        let looks = || {
            let begun = begun.clone();
            not_gone(
                &LOOKS,
                named(&["/a", "/gone", "/hangs", "/after"]),
                move |dir| {
                    if dir.ends_with("hangs") {
                        begun.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_secs(60));
                    }
                    !dir.ends_with("gone")
                },
            )
        };
        for _ in 0..LOOKS_AT_ONCE {
            let from = Instant::now();
            assert_eq!(looks(), named(&["/a", "/hangs", "/after"]));
            assert!(from.elapsed() < LOOKS_WITHIN * 10);
        }
        // No other is begun, and nothing is said to be gone.
        assert_eq!(looks(), named(&["/a", "/gone", "/hangs", "/after"]));
        assert_eq!(begun.load(Ordering::SeqCst), LOOKS_AT_ONCE);
    }

    /// One that ends has left its place by the time its answer is given, however late it ends after
    /// the last directory it tells of.
    #[test]
    fn looks_that_end_are_not_counted() {
        static LOOKS: AtomicUsize = AtomicUsize::new(0);
        /// Directories that are slow to say there is no other.
        struct Late(std::vec::IntoIter<PathBuf>);
        impl Iterator for Late {
            type Item = PathBuf;
            fn next(&mut self) -> Option<PathBuf> {
                let next = self.0.next();
                if next.is_none() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                next
            }
            fn size_hint(&self) -> (usize, Option<usize>) {
                self.0.size_hint()
            }
        }
        impl ExactSizeIterator for Late {}
        for _ in 0..LOOKS_AT_ONCE * 3 {
            let dirs = Late(vec!["/a".into(), "/gone".into()].into_iter());
            let told = look_at(&LOOKS, dirs, |dir| !dir.ends_with("gone"));
            assert_eq!(told, [Some(true), Some(false)]);
            assert_eq!(LOOKS.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn an_edit_made_in_the_forms_is_shown_then_written_as_shown() {
        let desk = Desk::new();
        let doc = desk.get("document", json!({ "target": project_file() }));
        assert_eq!(doc["exists"], false);
        assert_eq!(doc["value"], json!({}));

        let edit = json!({
            "target": project_file(), "base": doc["base"],
            "value": { "network": { "mode": "deny", "allow": ["example.com"] } },
        });
        let seen = desk.get("preview", edit);
        assert_eq!(seen["refused"], json!([]));
        assert_eq!(seen["may_trust"], true, "{seen}");
        assert!(!desk.config().exists(), "a preview writes nothing");
        let grants = seen["grants"].as_array().unwrap();
        assert!(
            grants
                .iter()
                .any(|g| g["what"].as_str().unwrap().contains("example.com")),
            "{grants:?}"
        );

        let write = json!({
            "target": project_file(), "base": doc["base"], "text": seen["text"], "trust": true,
        });
        let done = desk.get("apply", write);
        assert_eq!(done["trusted"], true);
        let written = std::fs::read_to_string(desk.config()).unwrap();
        assert_eq!(json!(written), seen["text"]);
        assert_eq!(desk.trust_word(), "trusted");
        let view = desk.get("effective", json!({}));
        assert!(
            view["network"].to_string().contains("example.com"),
            "{}",
            view["network"]
        );
    }

    /// What a launch with override flags is told to get is what it would, or why it would stop.
    #[test]
    fn the_configuration_of_one_launch_is_told_with_what_its_flags_give() {
        let desk = Desk::new();
        desk.write_global(
            "apps/demo.toml",
            "cmd = [\"demo\"]\n[network]\nmode = \"deny\"\n",
        );
        let told =
            |app: Json, once: Json| desk.get("effective", json!({ "app": app, "once": once }));
        let plain = told(json!("demo"), json!([]));
        assert_eq!(plain["once"], Json::Null);
        for app in [Json::Null, json!("demo")] {
            let seen = told(app.clone(), json!([["--net", "shared"], ["--env", "A=b"]]));
            assert_eq!(seen["once"]["refused"], json!([]), "{app}");
            let grants = seen["once"]["grants"].as_array().unwrap();
            assert!(grants.iter().any(|g| g["field"] == "network"), "{grants:?}");
            let network = seen["network"].to_string();
            assert!(network.contains("Shared"), "{app}: {network}");

            let seen = told(
                app.clone(),
                json!([["--gui", "sideways"], ["--net", "shared"]]),
            );
            let refused = seen["once"]["refused"].as_array().unwrap();
            assert!(!refused.is_empty(), "{app}");
            assert_eq!(seen["once"]["grants"], json!([]));
            let network = seen["network"].to_string();
            assert!(!network.contains("Shared"), "{app}: {network}");
        }
        for (once, status) in [
            (json!([["--detach", "true"]]), 422),
            (json!([["--env", "A=\u{0}"]]), 422),
        ] {
            assert_eq!(desk.call("effective", json!({ "once": once })).0, status);
        }
        let nobody = json!({ "app": "nobody", "once": [["--net", "ask"]] });
        assert_eq!(desk.call("effective", nobody).0, 404);
    }

    #[test]
    fn an_edit_of_contents_nobody_approved_is_not_trusted_with_them() {
        let desk = Desk::new();
        std::fs::write(desk.config(), "gpu = true\n").unwrap();
        let doc = desk.get("document", json!({ "target": project_file() }));
        assert_eq!(doc["trust"], "untrusted");
        let edit =
            |value: Json| json!({ "target": project_file(), "base": doc["base"], "value": value });
        let seen = desk.get("preview", edit(json!({ "gpu": true, "audio": true })));
        assert_eq!(seen["may_trust"], false);

        let write = |trust: bool| {
            json!({
                "target": project_file(), "base": doc["base"], "text": seen["text"], "trust": trust,
            })
        };
        let (status, why) = desk.call("apply", write(true));
        assert_eq!(status, 409, "{why}");
        assert_eq!(
            std::fs::read_to_string(desk.config()).unwrap(),
            "gpu = true\n"
        );
        assert_eq!(desk.get("apply", write(false))["trusted"], false);
        assert_eq!(desk.trust_word(), "untrusted");
    }

    /// Every value a form writes by a press, in the table `name` of the catalogue and the tables
    /// that stand in it, as the file of a `scope` holds it.
    fn pressed_values(types: &Json, scope: &str, name: &str) -> Vec<Json> {
        let fields = types[name]["fields"].as_array().unwrap();
        let mut held = Vec::new();
        for field in fields {
            let kept_for = match field["in"].as_str() {
                Some("base") => &["global", "project"][..],
                Some("app") => &["app"],
                None => &["global", "project", "app", "bundle"],
                Some(other) => panic!("the page knows no `in` that is `{other}`"),
            };
            let only = field["only"].as_str();
            assert!(
                only.is_none_or(|one| ["global", "project"].contains(&one)),
                "the page knows no `only` that is `{only:?}`"
            );
            if !kept_for.contains(&scope) || only.is_some_and(|one| one != scope) {
                continue;
            }
            let values = match field["kind"].as_str().unwrap() {
                "switch" => vec![json!(true), json!(false)],
                "choice" => {
                    let options = field["options"].as_array().unwrap().iter();
                    options.map(|option| option["value"].clone()).collect()
                }
                "table" => pressed_values(types, scope, field["type"].as_str().unwrap()),
                _ => Vec::new(),
            };
            let key = field["key"].as_str().unwrap();
            held.extend(values.into_iter().map(|value| json!({ key: value })));
        }
        held
    }

    #[test]
    fn no_form_offers_a_setting_its_scope_ignores() {
        let desk = Desk::new();
        let catalogue: Json = serde_json::from_str(include_str!("assets/catalogue.json")).unwrap();
        let mut ignored = Vec::new();
        let whole = |value: Json| value;
        let in_an_app = |value: Json| json!({ "app": { "inline": value } });
        for (target, scope, home, laid) in [
            (
                json!({ "kind": "global" }),
                "global",
                "RawConfig",
                whole as fn(Json) -> Json,
            ),
            (project_file(), "project", "RawConfig", whole),
            (
                json!({ "kind": "app", "name": "tool" }),
                "app",
                "RawApp",
                whole,
            ),
            (project_file(), "app", "RawApp", in_an_app),
            (
                json!({ "kind": "bundle", "name": "kit" }),
                "bundle",
                "RawBundle",
                whole,
            ),
        ] {
            let base = desk.get("document", json!({ "target": target }))["base"].clone();
            let values = pressed_values(&catalogue["types"], scope, home);
            assert!(scope == "bundle" || values.len() > 20, "{scope}");
            for value in values.into_iter().map(laid) {
                let edit = json!({ "target": target, "base": base, "value": value });
                let seen = desk.get("preview", edit);
                let told = [&seen["refused"], &seen["notes"]].map(Json::to_string);
                if told[0] != "[]" || told[1].contains("ignoring") {
                    ignored.push(format!("{value} in {target}: {told:?}"));
                }
            }
        }
        assert!(ignored.is_empty(), "{ignored:#?}");
    }

    /// The values a refusal names: `… unknown mode `x` (expected "a" or "b")`, and the forms of it
    /// that quote them another way or not at all.
    fn named_in(refusal: &str) -> BTreeSet<&str> {
        let (_, after) = refusal.split_once(NONSENSE).unwrap();
        let list = ["expected ", "use ", "("]
            .iter()
            .find_map(|before| after.split_once(before))
            .unwrap_or_else(|| panic!("it names no value: {refusal}"))
            .1;
        list.split(['(', ')'])
            .next()
            .unwrap()
            .split(|c: char| !(c.is_ascii_alphanumeric() || "_-".contains(c)))
            .filter(|word| !["", "one", "of", "or"].contains(word))
            .collect()
    }

    /// No setting takes it.
    const NONSENSE: &str = "zzz";

    /// A choice offers what sbx takes there, no more and no less: each of its values is accepted, and
    /// the refusal of any other names the same ones.
    #[test]
    fn every_choice_offers_what_sbx_takes_and_nothing_else() {
        let secret = |more: Json| {
            let mut held = json!({ "from": "env://TOKEN", "header": "X-Token", "type": "raw" });
            held.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            json!({ "secret": { "api.example.com": held } })
        };
        let task = |more: Json| {
            let mut held = json!({ "cmd": ["make"] });
            held.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            json!({ "task": { "build": held } })
        };
        // A default is judged by the credential that takes it.
        let by_default = |defaults: Json, secret: Json| json!({ "secret": { "defaults": defaults, "api.example.com": secret } });
        let laid = |table: &str, key: &str, value: Json| match (table, key) {
            ("RawConfig" | "RawApp", _) => json!({ key: value }),
            ("NetworkTable", _) => json!({ "network": { key: value } }),
            ("ProcTable", _) => json!({ "proc": { key: value } }),
            ("NotifyTable", "events") => json!({ "notify": { "events": [value] } }),
            ("NotifyTable", _) => json!({ "notify": { key: value } }),
            ("RawBindTable", _) => json!({ "binds": [{ "path": "/srv", key: value }] }),
            ("RawOpenTable", _) => json!({ "open": { "https": { "cmd": ["see"], key: value } } }),
            ("RawHostSecret", "by_other") => secret(json!({ "by": ["/usr/bin/git"], key: value })),
            ("RawHostSecret", _) => secret(json!({ key: value })),
            ("RawSecretDefaults", "type") => by_default(
                json!({ key: value }),
                json!({ "from": "env://TOKEN", "header": "X-Token" }),
            ),
            ("RawEnvDefaults", _) => by_default(
                json!({ "order": ["env"], "env": { key: value } }),
                json!({ "key": "token", "header": "X-Token", "type": "raw" }),
            ),
            ("RawTask", _) => task(json!({ key: value })),
            ("RawTaskSecretTable", _) => {
                task(json!({ "secret": { "TOKEN": { "from": "env://TOKEN", key: value } } }))
            }
            _ => panic!("say where `{key}` of `{table}` stands, for its values to be tried there"),
        };

        let desk = Desk::new();
        let catalogue: Json = serde_json::from_str(include_str!("assets/catalogue.json")).unwrap();
        let mut wrong = Vec::new();
        let mut tried = 0;
        for (table, held) in catalogue["types"].as_object().unwrap() {
            for field in held["fields"].as_array().unwrap() {
                let Some(options) = field["options"].as_array() else {
                    continue;
                };
                tried += 1;
                let key = field["key"].as_str().unwrap();
                let (target, file) = if table == "RawApp" {
                    (json!({ "kind": "app", "name": "tool" }), "apps/tool.toml")
                } else {
                    (json!({ "kind": "global" }), "sbx.toml")
                };
                // What a launch says of it: some values are judged with the setting that takes them.
                let told = |value: Json| {
                    let base = desk.get("document", json!({ "target": target }))["base"].clone();
                    let value = laid(table, key, value);
                    let edit = json!({ "target": target, "base": base, "value": value });
                    let text = desk.get("preview", edit)["text"].clone();
                    desk.write_global(file, text.as_str().unwrap());
                    let launch = config::load(&desk.project());
                    std::fs::remove_file(desk.config_dir().join(file)).unwrap();
                    let of_apps = launch.apps.into_values().flat_map(|app| app.warnings);
                    launch
                        .warnings
                        .into_iter()
                        .chain(of_apps)
                        .collect::<Vec<_>>()
                };
                let offered: BTreeSet<&str> = options
                    .iter()
                    .map(|option| option["value"].as_str().unwrap())
                    .collect();
                for value in &offered {
                    let told = told(json!(value));
                    if told.iter().any(|line| line.contains(&format!("`{value}`"))) {
                        wrong.push(format!("`{key}` of `{table}` offers `{value}`: {told:?}"));
                    }
                }
                let told = told(json!(NONSENSE));
                let refusal = told.iter().find(|line| line.contains(NONSENSE));
                let takes = refusal
                    .map(|line| named_in(line))
                    .unwrap_or_else(|| panic!("`{key}` of `{table}` takes anything: {told:?}"));
                if takes != offered {
                    wrong.push(format!(
                        "`{key}` of `{table}` offers {offered:?}, and sbx takes {takes:?}"
                    ));
                }
            }
        }
        assert!(tried > 15, "{tried} choices");
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_file_that_changed_since_it_was_read_is_neither_written_nor_removed() {
        let desk = Desk::new();
        let app = json!({ "kind": "app", "name": "tool" });
        let missing = desk.get("document", json!({ "target": app }));
        let write = json!({
            "target": app, "base": missing["base"], "text": "cmd = \"tool\"\n", "trust": false,
        });
        desk.get("apply", write.clone());
        let file = desk.tmp.path().join("config/sbx/apps/tool.toml");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "cmd = \"tool\"\n");
        assert_eq!(desk.get("overview", json!({}))["apps"], json!(["tool"]));

        for (name, args) in [
            ("apply", write),
            (
                "preview",
                json!({ "target": app, "base": missing["base"], "value": {} }),
            ),
            ("remove", json!({ "target": app, "base": missing["base"] })),
        ] {
            assert_eq!(desk.call(name, args).0, 409, "{name}");
        }
        assert!(file.exists());

        let now = desk.get("document", json!({ "target": app }));
        desk.get("remove", json!({ "target": app, "base": now["base"] }));
        assert!(!file.exists());
        for kept in [project_file(), json!({ "kind": "global" })] {
            let doc = desk.get("document", json!({ "target": kept }));
            let args = json!({ "target": kept, "base": doc["base"] });
            assert_eq!(desk.call("remove", args).0, 422, "{kept}");
        }
    }

    #[test]
    fn an_app_the_project_alone_declares_is_listed_whatever_the_file_holds_besides() {
        let desk = Desk::new();
        let here = || desk.get("overview", json!({}))["here"].clone();
        assert_eq!(here(), json!([]));
        for (text, names) in [
            (
                "[app.inline]\ncmd = \"sh\"\n[app.\"other one\"]\n",
                json!(["inline", "other one"]),
            ),
            ("app = { inline = { cmd = \"sh\" } }\n", json!(["inline"])),
            ("app = 3\n", json!([])),
            ("[app.inline\n", json!([])),
        ] {
            std::fs::write(desk.config(), text).unwrap();
            assert_eq!(here(), names, "{text}");
        }
    }

    #[test]
    fn a_review_approves_what_it_showed_and_nothing_else() {
        let desk = Desk::new();
        std::fs::write(desk.config(), "network = \"none\"\n").unwrap();
        let shown = desk.get("review", json!({}));
        assert_eq!(shown["state"], "untrusted");
        assert_eq!(shown["approved_before"], false);

        std::fs::write(desk.config(), "network = \"shared\"\n").unwrap();
        let stale = json!({ "digest": shown["digest"] });
        assert_eq!(desk.call("approve", stale).0, 409);
        assert_eq!(desk.trust_word(), "untrusted");

        let shown = desk.get("review", json!({}));
        let grants = shown["grants"].as_array().unwrap();
        assert!(grants.iter().any(|g| g["risk"] == "high"), "{grants:?}");
        desk.get("approve", json!({ "digest": shown["digest"] }));
        assert_eq!(desk.trust_word(), "trusted");

        std::fs::write(desk.config(), "network = \"shared\"\ngpu = true\n").unwrap();
        let again = desk.get("review", json!({}));
        assert_eq!(
            (&again["state"], &again["approved_before"]),
            (&json!("changed"), &json!(true))
        );
        let added: Vec<&Json> = again["files"][0]["diff"]
            .as_array()
            .unwrap()
            .iter()
            .collect();
        assert_eq!(
            added.len(),
            1,
            "the review shows the change alone: {added:?}"
        );
        assert_eq!(added[0]["text"], "gpu = true");

        assert_eq!(desk.get("revoke", json!({}))["had"], true);
        assert_eq!(desk.trust_word(), "untrusted");
    }

    /// The page is shown what stops a project whose apps hold more network rules than sbx reads, and
    /// cannot approve it: the list of what it grants is not whole.
    #[test]
    fn a_review_that_cannot_list_all_it_grants_is_not_approved() {
        let desk = Desk::new();
        let text = crate::testutil::config_of_long_app_policies(200);
        std::fs::write(desk.config(), &text).unwrap();
        let shown = desk.get("review", json!({}));
        let stops = shown["stops"].to_string();
        assert!(stops.contains("it cannot be approved"), "{stops}");
        let (status, said) = desk.call("approve", json!({ "digest": shown["digest"] }));
        assert_eq!(status, 422, "{said}");
        assert!(
            said.to_string().contains("cannot be listed whole"),
            "{said}"
        );
        assert_eq!(desk.trust_word(), "untrusted");

        // Nor is an edit that brings an approved project there: it is not written with its trust.
        let within = crate::testutil::config_of_long_app_policies(20);
        desk.approved(&within);
        let target = json!({ "kind": "project" });
        let base = desk.get("document", json!({ "target": target }))["base"].clone();
        let edit = json!({ "target": target, "base": base, "text": text });
        let shown = desk.get("preview", edit.clone());
        assert_eq!(shown["may_trust"], false, "{}", shown["why_untrusted"]);
        let mut write = edit;
        write["trust"] = json!(true);
        let (status, said) = desk.call("apply", write);
        assert_eq!(status, 409, "{said}");
        assert!(said.to_string().contains("nothing was written"), "{said}");
        assert_eq!(std::fs::read_to_string(desk.config()).unwrap(), within);
        assert_eq!(desk.trust_word(), "trusted");
    }

    /// A file is the one approved when its bytes are: a change its lines do not show by their text,
    /// and an empty file that came or went, are not called the same.
    #[test]
    fn a_review_calls_a_file_the_same_only_when_its_bytes_are() {
        let desk = Desk::new();
        std::fs::write(desk.config(), "gpu = true\n").unwrap();
        let mise = desk.project().join("mise.toml");
        let approve = || {
            let shown = desk.get("review", json!({}));
            desk.get("approve", json!({ "digest": shown["digest"] }));
        };
        let of_mise = || {
            let files = desk.get("review", json!({}))["files"].clone();
            let mut files = files.as_array().unwrap().clone();
            files.retain(|file| file["name"] == "mise.toml");
            files.pop().expect("the mise file is listed")
        };
        approve();
        std::fs::write(&mise, "").unwrap();
        let empty = of_mise();
        assert_eq!(
            (&empty["same"], &empty["known"]),
            (&json!(false), &json!(false))
        );
        approve();
        assert_eq!(of_mise()["same"], true);
        std::fs::remove_file(&mise).unwrap();
        let gone = of_mise();
        assert_eq!(
            (&gone["same"], &gone["known"]),
            (&json!(false), &json!(true))
        );

        std::fs::write(&mise, "[tools]\n").unwrap();
        approve();
        std::fs::write(&mise, b"[tools]\r\n# \xff").unwrap();
        let changed = of_mise();
        assert_eq!(changed["same"], false);
        let drawn = changed["diff"].as_array().unwrap();
        let texts: Vec<_> = drawn.iter().map(|l| (&l["text"], &l["unended"])).collect();
        assert_eq!(
            texts,
            [
                (&json!("[tools]\\x0d"), &Json::Null),
                (&json!("# \\xff"), &json!(UNENDED)),
                (&json!("[tools]"), &Json::Null),
            ]
        );
    }

    #[test]
    fn a_project_config_that_is_a_link_is_not_edited_through_it() {
        let desk = Desk::new();
        let elsewhere = desk.tmp.path().join("elsewhere.toml");
        std::fs::write(&elsewhere, "gpu = true\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, desk.config()).unwrap();
        assert_eq!(
            desk.call("document", json!({ "target": project_file() })).0,
            422
        );
    }

    #[test]
    fn a_name_that_leaves_the_config_directory_is_refused() {
        let desk = Desk::new();
        for name in ["../sbx", "a/b", "", ".."] {
            let target = json!({ "kind": "bundle", "name": name });
            assert_eq!(
                desk.call("document", json!({ "target": target })).0,
                422,
                "{name:?}"
            );
        }
        let relative = call("overview", br#"{"project":"shop"}"#, &State::new(None)).unwrap();
        assert_eq!(relative.status(), 422);
    }

    #[test]
    fn a_document_that_does_not_read_is_given_as_text_to_repair() {
        let desk = Desk::new();
        let file = desk.tmp.path().join("config/sbx/sbx.toml");
        std::fs::write(&file, "gpu = [\n").unwrap();
        let target = json!({ "kind": "global" });
        let doc = desk.get("document", json!({ "target": target }));
        assert_eq!(doc["value"], Json::Null);
        assert!(doc["unreadable"].is_string());
        let edit = json!({ "target": target, "base": doc["base"], "text": "gpu = true\n" });
        let seen = desk.get("preview", edit);
        assert_eq!(seen["value"], json!({ "gpu": true }));
        let write = json!({ "target": target, "base": doc["base"], "text": seen["text"] });
        desk.get("apply", write);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "gpu = true\n");
    }

    /// The person trusts what was listed to them, so nothing is listed as given when it is not
    /// known, and all of it is when nothing was given before.
    #[test]
    fn an_edit_is_trusted_with_what_was_told_of_it_alone() {
        let desk = Desk::new();
        std::fs::write(desk.config(), "network = [\n").unwrap();
        let shown = desk.get("review", json!({}));
        desk.get("approve", json!({ "digest": shown["digest"] }));
        let doc = desk.get("document", json!({ "target": project_file() }));
        let edit =
            |text: &str| json!({ "target": project_file(), "base": doc["base"], "text": text });
        let seen = desk.get("preview", edit("network = \"shared\"\ngpu = true\n"));
        let grants = seen["grants"].to_string();
        assert!(
            grants.contains("network") && grants.contains("gpu"),
            "{seen}"
        );
        assert_eq!(seen["may_trust"], true, "{seen}");

        // It is TOML, and one of its settings does not read.
        let mut half = edit("network = \"shared\"\ngpu = 3\n");
        let seen = desk.get("preview", half.clone());
        assert_eq!(seen["grants"], Json::Null, "{seen}");
        assert_eq!(seen["may_trust"], false, "{seen}");
        assert!(seen["why_untrusted"].to_string().contains("cannot be told"));
        half["trust"] = json!(true);
        assert_eq!(desk.call("apply", half).0, 409);
        assert_eq!(
            std::fs::read_to_string(desk.config()).unwrap(),
            "network = [\n"
        );
    }

    /// Every reader refuses such a file, this page included, which could then not undo it.
    #[test]
    fn an_edit_larger_than_sbx_reads_is_not_written() {
        let desk = Desk::new();
        let doc = desk.get("document", json!({ "target": project_file() }));
        let text = format!("# {}\ngpu = true\n", "x".repeat(1024 * 1024));
        let edit = json!({ "target": project_file(), "base": doc["base"], "text": text });
        let seen = desk.get("preview", edit.clone());
        assert!(
            seen["refused"].to_string().contains("larger"),
            "{}",
            seen["refused"]
        );
        assert_eq!(desk.call("apply", edit).0, 422);
        assert!(!desk.config().exists());
    }

    #[test]
    fn a_folder_whose_path_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStringExt as _;
        let desk = Desk::new();
        let named = std::ffi::OsString::from_vec(b"shop-\xff".to_vec());
        std::fs::create_dir(desk.tmp.path().join(&named)).unwrap();
        let link = desk.tmp.path().join("link");
        std::os::unix::fs::symlink(&named, &link).unwrap();
        let args = json!({ "project": link }).to_string();
        for name in ["overview", "effective", "review"] {
            let answer = call(name, args.as_bytes(), &State::new(None)).unwrap();
            assert_eq!(answer.status(), 422, "{name}");
            assert!(answer.why().unwrap().contains("not text"), "{name}");
        }
    }

    #[test]
    fn what_names_a_group_is_told_before_it_goes_and_after() {
        let desk = Desk::new();
        desk.write_global("net-groups/hosts.toml", "hosts = [\"a.test\"]\n");
        desk.write_global("net-groups/other.toml", "hosts = [\"b.test\"]\n");
        desk.write_global(
            "sbx.toml",
            "[network]\nmode = \"allow\"\ndeny = [\"@hosts\"]\n\n\
             [app.inline.network]\nmode = \"deny\"\nmute = [\"@hosts\"]\n",
        );
        desk.write_global(
            "apps/tool.toml",
            "cmd = \"tool\"\n[network]\nmode = \"deny\"\nallow = [\"@hosts\"]\n",
        );
        desk.write_global("bundles/kit.toml", "allow = [\"@hosts\"]\n");
        std::fs::write(
            desk.config(),
            "[apps.network]\nallow = [\"@hosts\"]\n\n\
             [app.shop.network]\nmode = \"deny\"\nallow = [\"@hosts\"]\n",
        )
        .unwrap();
        let group = |name: &str| json!({ "kind": "group", "name": name });
        let told = |notes: &Json| {
            let notes = notes["notes"].to_string();
            for user in [
                "the settings of every project",
                "the app inline",
                "this project",
                "the app shop in this project",
                "the app tool",
                "the bundle kit",
            ] {
                assert!(notes.contains(user), "{user}: {notes}");
            }
        };
        told(&desk.get("leaves", json!({ "target": group("hosts") })));
        let unnamed = desk.get("leaves", json!({ "target": group("other") }));
        assert_eq!(unnamed, json!({ "notes": [], "home": false }));
        let base =
            |name: &str| desk.get("document", json!({ "target": group(name) }))["base"].clone();
        let removal = |name: &str| json!({ "target": group(name), "base": base(name) });
        told(&desk.get("remove", removal("hosts")));
        assert_eq!(desk.get("remove", removal("other"))["notes"], json!([]));
    }

    /// What an app leaves once its file is gone is its homes, by project or not.
    #[test]
    fn an_app_that_leaves_a_home_says_so() {
        let desk = Desk::new();
        let leaves = |name: &str| {
            let app = json!({ "kind": "app", "name": name });
            desk.get("leaves", json!({ "target": app }))["home"].clone()
        };
        for home in [
            "apps/agent/home",
            "projects/0123456789abcdef/apps/shop/home",
        ] {
            std::fs::create_dir_all(desk.data_dir().join(home)).unwrap();
        }
        let told = ["agent", "shop", "none", "../apps/agent"].map(leaves);
        assert_eq!(told, [true, true, false, false]);
    }

    #[test]
    fn an_edit_whose_approval_cannot_be_kept_is_written_and_says_so() {
        let desk = Desk::new();
        let store = trust::default_store_dir().unwrap();
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&store, "not a directory").unwrap();
        let doc = desk.get("document", json!({ "target": project_file() }));
        let write = json!({
            "target": project_file(), "base": doc["base"], "text": "gpu = true\n", "trust": true,
        });
        let done = desk.get("apply", write);
        assert_eq!(done["trusted"], false, "{done}");
        assert!(
            done["notes"].to_string().contains("not be trusted"),
            "{done}"
        );
        assert_eq!(
            std::fs::read_to_string(desk.config()).unwrap(),
            "gpu = true\n"
        );
    }

    /// A first config is not trusted along with the mise files already there, and the page names
    /// them, as a person has to read them before they approve it.
    #[test]
    fn a_first_config_beside_mise_files_says_which_its_trust_would_cover() {
        let desk = Desk::new();
        for name in ["mise.toml", ".tool-versions"] {
            std::fs::write(desk.project().join(name), "").unwrap();
        }
        let doc = desk.get("document", json!({ "target": project_file() }));
        let edit =
            json!({ "target": project_file(), "base": doc["base"], "value": { "gpu": true } });
        let seen = desk.get("preview", edit);
        assert_eq!(seen["may_trust"], false, "{seen}");
        let why = seen["why_untrusted"].as_str().unwrap();
        for name in ["mise.toml", ".tool-versions"] {
            assert!(why.contains(name), "{name}: {why}");
        }
        assert!(!why.contains(desk.project().to_str().unwrap()), "{why}");
    }

    #[test]
    fn an_edit_that_takes_in_a_file_nobody_was_shown_is_not_trusted_with_it() {
        let desk = Desk::new();
        let planted = desk.project().join("extra.toml");
        std::fs::write(&planted, "[tools]\n\"nix:hello\" = \"latest\"\n").unwrap();
        // A first config, then an approved one that starts to name the file.
        for before in [None, Some("gpu = true\n")] {
            if let Some(text) = before {
                std::fs::write(desk.config(), text).unwrap();
                let shown = desk.get("review", json!({}));
                desk.get("approve", json!({ "digest": shown["digest"] }));
                assert_eq!(desk.trust_word(), "trusted");
            }
            let doc = desk.get("document", json!({ "target": project_file() }));
            let mut edit = json!({
                "target": project_file(), "base": doc["base"],
                "value": { "gpu": true, "mise_files": ["extra.toml"] },
            });
            let seen = desk.get("preview", edit.clone());
            assert_eq!(seen["may_trust"], false, "{before:?}: {seen}");
            edit["text"] = seen["text"].clone();
            edit["trust"] = json!(true);
            assert_eq!(desk.call("apply", edit).0, 409, "{before:?}");
            assert_eq!(
                std::fs::read_to_string(desk.config()).ok().as_deref(),
                before
            );
        }
        // An edit that lets go of a file that was approved is trusted as it is saved.
        let both = "gpu = true\nmise_files = [\"extra.toml\"]\n";
        desk.approved(both);
        let doc = desk.get("document", json!({ "target": project_file() }));
        let mut edit = json!({
            "target": project_file(), "base": doc["base"], "text": "gpu = true\n",
        });
        let seen = desk.get("preview", edit.clone());
        assert_eq!(seen["may_trust"], true, "{seen}");
        edit["trust"] = json!(true);
        desk.get("apply", edit);
        assert_eq!(desk.trust_word(), "trusted");
        // One of a name mise reads by itself, planted beside an approved config, ends its trust.
        std::fs::rename(&planted, desk.project().join("mise.toml")).unwrap();
        let doc = desk.get("document", json!({ "target": project_file() }));
        assert_eq!(doc["trust"], "changed");
        let edit =
            json!({ "target": project_file(), "base": doc["base"], "value": { "gpu": false } });
        assert_eq!(desk.get("preview", edit)["may_trust"], false);
    }

    #[test]
    fn what_is_shown_for_approval_writes_out_what_would_misread() {
        let desk = Desk::new();
        let text = "# \u{202e}elbmesnu\u{2028}[network]\r\nnetwork = \"shared\"\n";
        std::fs::write(desk.config(), text).unwrap();
        let shown = desk.get("review", json!({}));
        let doc = desk.get("document", json!({ "target": project_file() }));
        assert_eq!(doc["text"], text, "what is edited is the file as it is");
        let edit = json!({ "target": project_file(), "base": doc["base"], "text": "gpu = true\n" });
        let seen = desk.get("preview", edit);
        for (what, given) in [
            ("text", &shown["files"][0]["text"]),
            ("diff", &shown["files"][0]["diff"]),
            ("edit", &seen["diff"]),
        ] {
            let given = given.to_string();
            assert!(!given.contains(['\u{202e}', '\u{2028}']), "{what}: {given}");
            assert!(given.contains("u{202e}elbmesnu"), "{what}: {given}");
        }
    }

    #[test]
    fn an_app_that_is_a_link_is_edited_through_it_and_removed_without_its_target() {
        let desk = Desk::new();
        let apps = desk.tmp.path().join("config/sbx/apps");
        std::fs::create_dir_all(&apps).unwrap();
        let kept = desk.tmp.path().join("dotfiles.toml");
        std::fs::write(&kept, "cmd = \"old\"\n").unwrap();
        let link = apps.join("tool.toml");
        std::os::unix::fs::symlink(&kept, &link).unwrap();

        let app = json!({ "kind": "app", "name": "tool" });
        let doc = desk.get("document", json!({ "target": app }));
        assert!(
            doc["link"].is_string(),
            "the page says where it leads: {doc}"
        );
        let edit = json!({ "target": app, "base": doc["base"], "text": "cmd = \"new\"\n" });
        desk.get("apply", edit);
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "cmd = \"new\"\n");
        assert!(link.is_symlink(), "the link stays one");

        let doc = desk.get("document", json!({ "target": app }));
        desk.get("remove", json!({ "target": app, "base": doc["base"] }));
        assert!(!link.is_symlink() && kept.exists());
    }
}

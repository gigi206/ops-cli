//! What a write to a config file means for the layers around that file, for the verb that writes it
//! to say: what a `network` leaves behind of those below, the `deny` rules a posture laid over the
//! file leaves behind of it, the `allow` a `deny` keeps closed, and a project's broker none of them
//! binds.
//!
//! A `[network]` table is rebuilt from its own keys, so one created to hold a single setting drops
//! the rules and the settings the layer below carried, and with no `mode` it takes up only a
//! `deny` or an `ask`. A project's `[broker.<name>]` sets the policy of a broker the global config
//! binds to a socket, and is left out whole where it binds none. The load names all of it but the
//! posture at the next launch; this module names it where the table is written.
//!
//! A `[proc]` is rebuilt the same way, so one that names a `mode` or a rule of its own lets run what
//! a `deny` of the layer below blocked. The load names each, and so does the write.
//!
//! Either table, once a removal leaves it with no key, is rebuilt from none and still replaces the
//! one below. The write names it, with the command that takes the table out: doing so unasked could
//! open what the table closed.
//!
//! Every answer is read off resolutions made by the load: the file as written against the file
//! without that `network` or `proc`, or the notes of the file as written. Which table replaces,
//! which amends and which broker is bound is therefore the loader's own decision, never one restated
//! here.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item, TableLike};

use super::apps::app_source;
use super::load::{ConfigShape, config_shape, is_project_config_file, read_global};
use super::manage::{Reach, Scope};
use super::schema::{NetworkField, parse_project_layer};
use super::validate::{
    amends_the_layer_below, inert_over_no_network_note, keys_addressed_to_the_proxy,
    proc_deny_rules_replaced, replaced_proc_deny_note,
};
use super::validate::{
    deny_covering, deny_rules_dropped, deny_rules_replaced, replaced_deny_note,
    replaced_reserve_note, replaced_settings_note, reservations_replaced,
};
use super::view::shell_word;
use super::{
    NetworkPolicy, PROJECT_CONFIG, Provenance, Resolved, Source, load, load_as, load_scoped,
    unbound_broker_ignored,
};
use crate::allowlist::DefaultAction;
use crate::proc_policy::{ProcMode, ProcPolicy};
use crate::trust::TrustState;

/// How many apps a note of a write names before it counts the others.
const APPS_NAMED: usize = 3;

/// A config file as it stood before a write, to tell what the write means for the layers around it.
pub(crate) struct LayersBelow {
    path: PathBuf,
    shape: ConfigShape,
    /// What the file held, empty when it was not there, or `None` when it could not be read.
    before: Option<String>,
    /// For the global config and an app's profile, which the load reads from disk alone: the two
    /// as they resolved before the write.
    global: Option<Resolved>,
}

impl LayersBelow {
    /// Read the file at `path` before a write to it, through the safety gate the load reads
    /// through.
    pub(crate) fn before(path: &Path) -> Self {
        Self::over(path, &super::safety::read_safe_bytes(path))
    }

    /// [`Self::before`] for a profile an import installs whole at `path`: as if the app had none
    /// yet, whatever one it replaces, since the import answers for all that the app launches with.
    pub(crate) fn installing(path: &Path) -> Self {
        let mut below = Self::over(path, &Err(io::ErrorKind::NotFound.into()));
        let name = below.app_name();
        if let Some(global) = &mut below.global {
            global.apps.remove(&name);
        }
        below
    }

    /// [`Self::before`] over `read`, what the verb read of `path` for itself before writing.
    pub(crate) fn over(path: &Path, read: &io::Result<Vec<u8>>) -> Self {
        let before = match read {
            Ok(bytes) => std::str::from_utf8(bytes).ok().map(str::to_string),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(String::new()),
            Err(_) => None,
        };
        let shape = config_shape(path);
        let global = matches!(shape, ConfigShape::Global | ConfigShape::Profile)
            .then(|| load_scoped(directory_of(path), Source::Global));
        LayersBelow {
            path: path.to_path_buf(),
            shape,
            before,
            global,
        }
    }

    /// A note for each thing a `network` or a `proc` of the file, now holding `written`, leaves
    /// behind that it did not before the write, labelled with the file's path as the other notes of
    /// a write are,
    /// and with the app's table when it is one. It may be of a table the write left as it was: a
    /// `deny` added to a project's baseline is left behind by an app of the same file with a
    /// posture of its own. Then one for the `deny` rules the write added that a posture laid over
    /// the file leaves behind ([`Self::not_reaching`]). None for a write that changed neither in
    /// the file, nor for a file whose rules no posture is laid over or under: a bundle, an egress
    /// group.
    pub(crate) fn replaced(&self, written: &str) -> Vec<String> {
        let (Some(before), Ok(now)) = (&self.before, written.parse::<DocumentMut>()) else {
            return Vec::new();
        };
        let was = before.parse::<DocumentMut>().unwrap_or_default();
        let rewritten = |key| written_at(&was, key) != written_at(&now, key);
        let networks = rewritten("network");
        if !networks && !rewritten("proc") {
            return Vec::new();
        }
        let directory = directory_of(&self.path);
        let file = crate::diag::visible_path(&self.path);
        let (had, left) = if let (ConfigShape::Profile, Some(before)) = (self.shape, &self.global) {
            let name = self.app_name();
            let left = |doc, resolved: &Resolved| {
                let laid = policy_of(resolved, Some(&name));
                LeftBehind::by(network_of(doc, None), &resolved.network, laid).and_execs(
                    field_of(doc, None, "proc"),
                    &resolved.proc,
                    execs_of(resolved, Some(&name)),
                )
            };
            let after = load_scoped(directory, Source::Global);
            (
                BTreeMap::from([(None, left(&was, before))]),
                BTreeMap::from([(None, left(&now, &after))]),
            )
        } else if is_project_config_file(&self.path) {
            (
                left_by_project(directory, &was),
                left_by_project(directory, &now),
            )
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };
        let not_reaching = match networks {
            true => self.not_reaching(&was, &now),
            false => Vec::new(),
        };
        let nothing = LeftBehind::default();
        left.into_iter()
            .flat_map(|(app, left)| {
                let left = left.beyond(had.get(&app).unwrap_or(&nothing));
                let undo = |key: &str| self.taking_out(app.as_deref(), key);
                match &app {
                    Some(name) => left.notes(&app_source(&file, name), "this app", undo),
                    None if self.shape == ConfigShape::Profile => {
                        left.notes(&file, "this app", undo)
                    }
                    None => left.notes(&file, "this project", undo),
                }
            })
            .chain(not_reaching)
            .map(|note| crate::diag::visible(&note))
            .collect()
    }

    /// A note for each of `rules`, `allow`s a rule verb wrote to the file, now holding `written`,
    /// that a `deny` of the policy they are read in covers whole: the `deny` wins, so the rule opens
    /// nothing. `app` is the app of a project's overlay they were written for, and `flags` what the
    /// verb takes to reach the file again from here ([`super::manage::Reach::rule_flags`]), `None`
    /// where it cannot: the command that takes the `deny` out is named only for one the file holds.
    ///
    /// What covers a rule is read as [`crate::allowlist::Rule::covers`] reads it, which answers no
    /// for a `re:` pattern, a path or a set of verbs: a write with no note may still be of a rule a
    /// `deny` narrows or closes.
    pub(crate) fn closed(
        &self,
        written: &str,
        rules: &[String],
        app: Option<&str>,
        flags: Option<&str>,
    ) -> Vec<String> {
        let Ok(now) = written.parse::<DocumentMut>() else {
            return Vec::new();
        };
        let directory = directory_of(&self.path);
        let name = self.app_name();
        let (resolved, reads, writes) = match self.shape {
            ConfigShape::Global => (Some(load_scoped(directory, Source::Global)), None, None),
            ConfigShape::Profile => {
                let global = load_scoped(directory, Source::Global);
                (Some(global), Some(name.as_str()), None)
            }
            _ if is_project_config_file(&self.path) => (approved(directory, &now), app, app),
            _ => (None, None, None),
        };
        let Some(resolved) = resolved else {
            return Vec::new();
        };
        let NetworkPolicy::Allowlist(policy) = policy_of(&resolved, reads) else {
            return Vec::new();
        };
        let held: Vec<&str> = network_of(&now, writes)
            .and_then(Item::as_table_like)
            .and_then(|table| table.get("deny")?.as_array())
            .into_iter()
            .flatten()
            .filter_map(|rule| rule.as_str())
            .collect();
        let file = crate::diag::visible_path(&self.path);
        let of_app = reads.map_or_else(String::new, |app| format!(" -a {app}"));
        rules
            .iter()
            .filter_map(|rule| {
                let deny = deny_covering(policy, &crate::allowlist::classify(rule).ok()?)?;
                let said = format!(
                    "{file}: `{rule}` opens nothing there: a `deny` wins over an `allow`, and \
                     `{deny}` covers it"
                );
                let wrote = held
                    .iter()
                    .find(|held| crate::allowlist::classify(held).is_ok_and(|held| held == *deny));
                Some(match (wrote, flags) {
                    (Some(wrote), Some(flags)) => {
                        let wrote = shell_word(&crate::diag::visible(wrote));
                        format!("{said}. To take it out: `sbx net undeny {wrote}{flags}`")
                    }
                    (Some(_), None) => format!("{said}. That one is in the same file"),
                    (None, _) => format!(
                        "{said}. That one is not written in this file: `sbx config show{of_app}` says which \
                         layer it comes from"
                    ),
                })
            })
            .map(|note| crate::diag::visible(&note))
            .collect()
    }

    /// The command that takes `key` out of the file, or out of the table it holds for `app`, from
    /// any directory.
    fn taking_out(&self, app: Option<&str>, key: &str) -> String {
        let scope = match self.shape {
            ConfigShape::Profile => Scope::Global,
            _ => Scope::File(self.path.clone()),
        };
        let reach = Reach::of(&scope, Some(&self.app_name()), &self.path);
        let table = app.map_or_else(String::new, |name| format!("app.{name}."));
        reach.commands_in(&format!("`sbx config unset {table}{key}`"))
    }

    /// The app a profile is, by the name of its file.
    fn app_name(&self) -> String {
        let stem = self.path.file_stem().unwrap_or_default();
        stem.to_string_lossy().into_owned()
    }

    /// A note of the `deny` rules the write added to the file's posture that do not reach what a
    /// launch from the current directory lays a posture of its own over it with: the project and
    /// each profile over the global config, each profile over a project, the project's overlay over
    /// a profile. The load says it at every launch of each; the write says it once, for all of
    /// them, with the commands that add the rule there.
    ///
    /// One note for each set of rules that misses the same ones, which is one for a rule verb, and
    /// another for those under `shared`, where a rule verb is refused. An app the file itself
    /// declares is left to the note of its own table. A project not approved is weighed as a launch
    /// reads it, without its posture. An `allow` left behind is not noted, as the load notes none:
    /// what it would have opened is refused, which is seen.
    fn not_reaching(&self, was: &DocumentMut, now: &DocumentMut) -> Vec<String> {
        let directory = directory_of(&self.path);
        let here = || std::env::current_dir().ok().map(|cwd| load(&cwd));
        let with_posture = |laid: &Resolved| -> Vec<Option<String>> {
            let apps = laid.apps.iter().filter(|(_, app)| app.network.is_some());
            apps.map(|(name, _)| Some(name.clone())).collect()
        };
        let (added, laid, over) = match (self.shape, &self.global) {
            (ConfigShape::Global, Some(before)) => {
                let after = load_scoped(directory, Source::Global).network;
                let added = Added::by(&before.network, &after);
                let Some(laid) = added.any().then(here).flatten() else {
                    return Vec::new();
                };
                let over = std::iter::once(None).chain(with_posture(&laid)).collect();
                (added, laid, over)
            }
            (ConfigShape::Profile, Some(before)) => {
                let name = self.app_name();
                let after = load_scoped(directory, Source::Global);
                let added = Added::by(
                    policy_of(before, Some(&name)),
                    policy_of(&after, Some(&name)),
                );
                let Some(laid) = added.any().then(here).flatten() else {
                    return Vec::new();
                };
                (added, laid, vec![Some(name)])
            }
            _ if is_project_config_file(&self.path) => {
                let (Some(before), Some(laid)) =
                    (approved(directory, was), approved(directory, now))
                else {
                    return Vec::new();
                };
                let added = Added::by(&before.network, &laid.network);
                let mut over = with_posture(&laid);
                over.retain(|app| network_of(now, app.as_deref()).is_none());
                (added, laid, over)
            }
            _ => return Vec::new(),
        };
        let mut missed: BTreeMap<(Vec<String>, bool), Vec<Option<String>>> = BTreeMap::new();
        for who in over {
            let posture = policy_of(&laid, who.as_deref());
            let rules = added.missed_by(posture);
            if !rules.is_empty() {
                let filters = !matches!(posture, NetworkPolicy::Shared);
                missed.entry((rules, filters)).or_default().push(who);
            }
        }
        let file = crate::diag::visible_path(&self.path);
        missed
            .iter()
            .map(|((rules, filters), who)| {
                let laid = filters.then_some(&laid);
                self.not_reaching_note(&file, rules, who, laid)
            })
            .collect()
    }

    /// [`Self::not_reaching`] for `rules` that miss `who`, the project under `None`, as `laid`
    /// resolves them, or with no `laid` where `shared` reads no rule.
    fn not_reaching_note(
        &self,
        file: &str,
        rules: &[String],
        who: &[Option<String>],
        laid: Option<&Resolved>,
    ) -> String {
        let apps: Vec<&str> = who.iter().flatten().map(String::as_str).collect();
        let project = who.contains(&None).then(|| "this project".to_string());
        let named = match apps.as_slice() {
            [] => None,
            _ if self.shape == ConfigShape::Profile => Some("this app in this project".to_string()),
            [app] => Some(format!("the app `{app}`")),
            apps => {
                let named: Vec<String> = apps
                    .iter()
                    .take(APPS_NAMED)
                    .map(|app| format!("`{app}`"))
                    .collect();
                let more = match apps.len().saturating_sub(APPS_NAMED) {
                    0 => String::new(),
                    more => format!(" (and {more} more)"),
                };
                Some(format!("the apps {}{more}", named.join(", ")))
            }
        };
        let whom: Vec<String> = project.iter().cloned().chain(named).collect();
        let shown: Vec<String> = rules.iter().map(|rule| format!("`{rule}`")).collect();
        let missed = format!(
            "{file}: a `network` posture laid over this one replaces it rather than adding to it, \
             so `deny` rules added here do not apply to {}: {}",
            whom.join(" and "),
            shown.join(", ")
        );
        let Some(laid) = laid else {
            return format!(
                "{missed}. `shared` reads no rule: to close them there, set `network` to `deny`, \
                 `ask` or `allow` first"
            );
        };

        // The layer whose posture each app runs under takes the rule: a project's overlay, or the
        // app's profile.
        let (overlays, profiles): (Vec<&str>, Vec<&str>) = apps.iter().partition(|app| {
            let app = laid.apps.get(**app);
            app.is_some_and(|app| app.network_origin == Provenance::Project)
        });
        let rule = match rules {
            [rule] => shell_word(&crate::diag::visible(rule)),
            _ => "<rule>".to_string(),
        };
        let for_apps = |apps: &[&str], scope: &str| match apps {
            [] => None,
            [app] => Some(format!("`sbx net deny {rule} -a {app}{scope}`")),
            _ => Some(format!("`sbx net deny {rule} -a <app>{scope}`")),
        };
        let commands: Vec<String> = project
            .map(|_| format!("`sbx net deny {rule}`"))
            .into_iter()
            .chain(for_apps(&overlays, ""))
            .chain(for_apps(&profiles, " -g"))
            .collect();
        format!("{missed}. To add them there: {}", commands.join(", "))
    }

    /// The load's note for each `[broker.<name>]` of a project config, now holding `written`, that
    /// no `socket` of the global config binds: the load leaves the table out, approved or not. One
    /// the file already held so is not named again, unless the write set `key` in it. None while
    /// the global config does not read: a launch stops on that, and whether it binds the broker is
    /// not known.
    pub(crate) fn unbound_brokers(&self, written: &str, key: Option<&str>) -> Vec<String> {
        let (Some(before), true) = (&self.before, is_project_config_file(&self.path)) else {
            return Vec::new();
        };
        let unbound = |text: &str| {
            let brokers = text
                .parse::<DocumentMut>()
                .ok()
                .map_or_else(Vec::new, |doc| {
                    let tables = doc.get("broker").and_then(Item::as_table_like);
                    let names = tables.into_iter().flat_map(|tables| tables.iter());
                    names.map(|(name, _)| name.to_string()).collect()
                });
            if brokers.is_empty() {
                return brokers;
            }
            let directory = directory_of(&self.path);
            let said = load_as(directory, text.as_bytes(), TrustState::Trusted)
                .map_or_else(|_| Vec::new(), |resolved| resolved.warnings);
            brokers
                .into_iter()
                .filter(|name| said.contains(&unbound_broker_ignored(PROJECT_CONFIG, name)))
                .collect()
        };
        let left = unbound(written);
        if left.is_empty() || read_global(&mut Vec::new()).1.is_some() {
            return Vec::new();
        }
        let had = unbound(before);
        let set = key.and_then(|key| super::manage::split_key(key).ok());
        let set_in = |name: &String| {
            set.as_ref()
                .is_some_and(|set| set.len() > 1 && set[0] == "broker" && set[1] == *name)
        };
        let file = crate::diag::visible_path(&self.path);
        left.iter()
            .filter(|name| !had.contains(name) || set_in(name))
            .map(|name| crate::diag::visible(&unbound_broker_ignored(&file, name)))
            .collect()
    }
}

/// The `deny` rules a write added to a posture.
struct Added(Vec<crate::allowlist::Rule>);

impl Added {
    /// The rules `after` closes a host with that `before` did not hold.
    fn by(before: &NetworkPolicy, after: &NetworkPolicy) -> Self {
        fn denies(policy: &NetworkPolicy) -> &[crate::allowlist::Rule] {
            match policy {
                NetworkPolicy::Allowlist(policy) => policy.deny_rules(),
                NetworkPolicy::Isolated | NetworkPolicy::Shared => &[],
            }
        }
        let added = super::grants::rules_absent_from(denies(after), denies(before));
        Added(added.cloned().collect())
    }

    fn any(&self) -> bool {
        !self.0.is_empty()
    }

    /// Those of them `laid`, a posture laid over the one they were added to, leaves behind, as they
    /// render ([`deny_rules_replaced`]).
    fn missed_by(&self, laid: &NetworkPolicy) -> Vec<String> {
        deny_rules_dropped(&self.0, laid)
    }
}

/// What the `network` and the `proc` of one table leave behind of the layer below them.
#[derive(Default)]
struct LeftBehind {
    /// Each table with no key that is laid over another policy, by its own key, and the mode in
    /// force under it.
    empty: Vec<(&'static str, &'static str)>,
    /// The posture below and the one in force, when a table with no `mode` did not take it up.
    mode: Option<(&'static str, &'static str)>,
    /// The settings it resets, by key.
    settings: Vec<&'static str>,
    /// Whether it is written as a table rather than as a posture string.
    table: bool,
    /// The `deny` rules below that no longer apply, as they render.
    deny: Vec<String>,
    /// The destinations below no longer reserved for the programs they were, as they render.
    reserve: Vec<String>,
    /// The keys nothing reads, by name, in a table a project lays on an app that has no network:
    /// with no `mode` of its own it leaves the app without any.
    unread: Vec<&'static str>,
    /// The exec `deny` rules below that no longer apply, as they were written, and the mode they
    /// were enforced under where the one in force enforces none.
    execs: (Vec<String>, Option<ProcMode>),
}

impl LeftBehind {
    /// What `field` leaves behind, `below` being the policy without it and `laid` the one with it.
    /// Nothing when the file writes no `network` there.
    fn by(field: Option<&Item>, below: &NetworkPolicy, laid: &NetworkPolicy) -> Self {
        let Some(field) = field else {
            return Self::default();
        };
        let table = field.as_table_like();
        let (was, is) = (posture(below), posture(laid));
        let modeless = table.is_some_and(|table| !table.contains_key("mode"));
        let empty = holds_nothing(field) && below != laid;
        let settings = match (below, laid) {
            (NetworkPolicy::Allowlist(below), NetworkPolicy::Allowlist(laid)) => {
                laid.settings_dropped_from(below)
            }
            _ => Vec::new(),
        };
        LeftBehind {
            empty: Vec::from_iter(empty.then_some(("network", is))),
            mode: (modeless && was != is).then_some((was, is)),
            settings,
            table: table.is_some(),
            deny: deny_rules_replaced(below, laid),
            reserve: reservations_replaced(below, laid),
            unread: Vec::new(),
            execs: Default::default(),
        }
    }

    /// With what `field`, the `proc` beside it, leaves behind, `below` being the policy without it
    /// and `laid` the one with it: nothing where the file writes none, the two being the same.
    fn and_execs(mut self, field: Option<&Item>, below: &ProcPolicy, laid: &ProcPolicy) -> Self {
        self.execs = proc_deny_rules_replaced(below, laid);
        if field.is_some_and(holds_nothing) && below != laid {
            self.empty.push(("proc", laid.mode.as_str()));
        }
        self
    }

    /// What of it `before` did not already leave behind.
    fn beyond(mut self, before: &Self) -> Self {
        self.empty.retain(|empty| !before.empty.contains(empty));
        self.mode = self.mode.filter(|_| self.mode != before.mode);
        self.settings.retain(|key| !before.settings.contains(key));
        let new = |mut rules: Vec<String>, before: &[String]| {
            let before: HashSet<&String> = before.iter().collect();
            rules.retain(|rule| !before.contains(rule));
            rules
        };
        self.deny = new(self.deny, &before.deny);
        self.reserve = new(self.reserve, &before.reserve);
        self.unread.retain(|key| !before.unread.contains(key));
        self.execs.0 = new(self.execs.0, &before.execs.0);
        self
    }

    /// A note for each kind, the settings' and the rules' in the words the load prints them with.
    /// `source` labels the table, `whom` says what runs under it, and `undo` gives the command that
    /// takes a key of it out.
    fn notes(&self, source: &str, whom: &str, undo: impl Fn(&str) -> String) -> Vec<String> {
        let empty = self.empty.iter().map(|(key, is)| {
            format!(
                "{source}: this `[{key}]` table holds nothing and still replaces the one below, so \
                 {whom} runs under `{is}` with nothing of what is written there. To go back to \
                 that one: {}",
                undo(key)
            )
        });
        // What a table with nothing in it is to be given first is not a `mode`.
        let emptied = self.empty.iter().any(|(key, _)| *key == "network");
        let mode = self.mode.filter(|_| !emptied).map(|(was, is)| {
            format!(
                "{source}: this `[network]` table names no `mode`, so {whom} runs under `{is}` and \
                 not under the `{was}` of the layer below — write `mode = \"{was}\"` in it to keep \
                 that posture"
            )
        });
        let settings = (!self.settings.is_empty())
            .then(|| replaced_settings_note(source, &self.settings, self.table));
        let deny = (!self.deny.is_empty())
            .then(|| replaced_deny_note(source, "rules the layer below carried", whom, &self.deny));
        let whose = "entries the layer below carried";
        let reserve = (!self.reserve.is_empty())
            .then(|| replaced_reserve_note(source, whose, whom, &self.reserve));
        let rules = deny.into_iter().chain(reserve);
        let unread =
            (!self.unread.is_empty()).then(|| inert_over_no_network_note(source, &self.unread));
        let (execs, under) = &self.execs;
        let execs = (!execs.is_empty()).then(|| replaced_proc_deny_note(source, execs, *under));
        let table = empty.chain(mode).chain(settings).chain(unread);
        table.chain(rules).chain(execs).collect()
    }
}

/// What each `network` and `proc` of the project config `doc` leaves behind, its baseline's under
/// `None` and an app's under its name. The file is resolved as approved: its trust decides when a
/// table applies, not what it replaces.
fn left_by_project(directory: &Path, doc: &DocumentMut) -> BTreeMap<Option<String>, LeftBehind> {
    let approved = |doc: &DocumentMut| approved(directory, doc);
    let (mut unposed, mut apps_unposed) = (doc.clone(), doc.clone());
    let strip = |table: &mut dyn TableLike| {
        ["network", "proc"].map(|key| table.remove(key).is_some()) != [false; 2]
    };
    let baseline = strip(unposed.as_table_mut());
    let apps: Vec<String> = apps_of(doc)
        .into_iter()
        .filter(|name| {
            let app = apps_unposed
                .get_mut("app")
                .and_then(|apps| apps.get_mut(name));
            app.and_then(Item::as_table_like_mut).is_some_and(strip)
        })
        .collect();
    if !baseline && apps.is_empty() {
        return BTreeMap::new();
    }
    let raw = parse_project_layer(doc.to_string().as_bytes(), &mut Vec::new());
    let (Some(laid), Ok(raw)) = (approved(doc), raw) else {
        return BTreeMap::new();
    };
    let behind = |below: &Resolved, app: Option<&str>| {
        let field = network_of(doc, app);
        let policy = policy_of(&laid, app);
        let mut left = LeftBehind::by(field, policy_of(below, app), policy);
        // The verbs an unscoped rule of an app admits are no setting of its policy, which holds
        // them already applied: read off the app, where the project says nothing of them.
        let verbs = |resolved: &Resolved| {
            let app = app.and_then(|name| resolved.apps.get(name));
            app.map(|app| app.default_methods.clone())
        };
        let written = field
            .and_then(Item::as_table_like)
            .is_some_and(|table| table.contains_key("default_methods"));
        let reads_rules = matches!(policy, NetworkPolicy::Allowlist(_));
        if reads_rules && !written && verbs(below).is_some_and(|had| Some(had) != verbs(&laid)) {
            left.settings.push("default_methods");
        }
        let table = app.and_then(|name| raw.app.get(name)?.network.as_ref());
        if let (NetworkPolicy::Isolated, Some(field)) = (policy, table)
            && let NetworkField::Table(table) = field
            && amends_the_layer_below(field)
        {
            left.unread = keys_addressed_to_the_proxy(table);
        }
        let execs = field_of(doc, app, "proc");
        left.and_execs(execs, execs_of(below, app), execs_of(&laid, app))
    };
    let mut left = BTreeMap::new();
    if let Some(below) = baseline.then(|| approved(&unposed)).flatten() {
        left.insert(None, behind(&below, None));
    }
    if let Some(below) = (!apps.is_empty())
        .then(|| approved(&apps_unposed))
        .flatten()
    {
        for name in apps {
            let behind = behind(&below, Some(&name));
            left.insert(Some(name), behind);
        }
    }
    left
}

/// The configuration of the project at `directory` once its config, holding `doc`, is approved.
fn approved(directory: &Path, doc: &DocumentMut) -> Option<Resolved> {
    load_as(directory, doc.to_string().as_bytes(), TrustState::Trusted).ok()
}

/// Every `key` the file `doc` writes, `network` or `proc`, as text: its own, then each app's.
fn written_at(doc: &DocumentMut, key: &str) -> Vec<(Option<String>, String)> {
    let apps = apps_of(doc).into_iter().map(Some);
    std::iter::once(None)
        .chain(apps)
        .filter_map(|app| {
            let text = field_of(doc, app.as_deref(), key)?.to_string();
            Some((app, text))
        })
        .collect()
}

/// The `network` the file `doc` writes at its top, or in the table of `app`.
fn network_of<'d>(doc: &'d DocumentMut, app: Option<&str>) -> Option<&'d Item> {
    field_of(doc, app, "network")
}

/// The `key` the file `doc` writes at its top, or in the table of `app`.
fn field_of<'d>(doc: &'d DocumentMut, app: Option<&str>, key: &str) -> Option<&'d Item> {
    match app {
        None => doc.get(key),
        Some(name) => doc.get("app")?.get(name)?.get(key),
    }
}

/// Whether `field` is a table with no key.
fn holds_nothing(field: &Item) -> bool {
    field.as_table_like().is_some_and(TableLike::is_empty)
}

/// The names of the apps `doc` writes a table for.
fn apps_of(doc: &DocumentMut) -> Vec<String> {
    let apps = doc.get("app").and_then(Item::as_table_like);
    apps.into_iter()
        .flat_map(|apps| apps.iter())
        .map(|(name, _)| name.to_string())
        .collect()
}

/// The network policy a launch of `app` runs under, the baseline's when it lays none of its own or
/// when no app is named.
fn policy_of<'r>(resolved: &'r Resolved, app: Option<&str>) -> &'r NetworkPolicy {
    app.and_then(|name| resolved.apps.get(name)?.network.as_ref())
        .unwrap_or(&resolved.network)
}

/// The exec policy a launch of `app` runs under, as [`policy_of`] gives the network's.
fn execs_of<'r>(resolved: &'r Resolved, app: Option<&str>) -> &'r ProcPolicy {
    app.and_then(|name| resolved.apps.get(name)?.proc.as_ref())
        .unwrap_or(&resolved.proc)
}

/// A policy's posture, as `mode` spells it.
fn posture(policy: &NetworkPolicy) -> &'static str {
    match policy {
        NetworkPolicy::Isolated => "none",
        NetworkPolicy::Shared => "shared",
        NetworkPolicy::Allowlist(policy) => match policy.default_action() {
            DefaultAction::Deny => "deny",
            DefaultAction::Allow => "allow",
            DefaultAction::Ask => "ask",
        },
    }
}

/// The directory of `path`, the current one for a bare file name.
fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `deny` list is as long as the user made it: the rules a write adds to one, those of them a
    /// posture laid over it misses, and what a table leaves behind that it did not before the write
    /// are each looked up, whatever order they come in.
    #[test]
    fn what_a_write_changes_of_long_lists_is_told_in_a_time_that_follows_them() {
        const LONG: usize = 20_000;
        let denying = |numbers: &mut dyn Iterator<Item = usize>| {
            let rule = |n| crate::allowlist::classify(&format!("h{n}.test")).expect("a rule");
            let deny = numbers.map(rule).collect();
            let policy = crate::allowlist::EgressPolicy::new(Vec::new(), deny);
            NetworkPolicy::Allowlist(Box::new(policy))
        };
        let names = |numbers: &mut dyn Iterator<Item = usize>| -> Vec<String> {
            numbers.map(|n| format!("h{n}.test")).collect()
        };
        let before = denying(&mut (2..LONG).rev());
        let after = denying(&mut (0..LONG));
        let laid = denying(&mut (1..LONG).rev());
        let left = |mut numbers: std::ops::Range<usize>| LeftBehind {
            deny: names(&mut numbers.clone()),
            reserve: names(&mut numbers.clone()),
            execs: (names(&mut numbers), None),
            ..LeftBehind::default()
        };
        let had = LeftBehind {
            deny: names(&mut (1..LONG).rev()),
            reserve: names(&mut (1..LONG).rev()),
            execs: (names(&mut (1..LONG).rev()), None),
            ..LeftBehind::default()
        };
        let ((added, missed, more), spent) = crate::testutil::time_of_this_thread(|| {
            let added = Added::by(&before, &after);
            let missed = added.missed_by(&laid);
            (added, missed, left(0..LONG).beyond(&had))
        });
        assert_eq!(added.0.len(), 2);
        assert_eq!(missed, ["https://h0.test"]);
        assert_eq!(more.deny, ["h0.test"]);
        assert_eq!(more.reserve, ["h0.test"]);
        assert_eq!(more.execs.0, ["h0.test"]);
        assert!(spent < std::time::Duration::from_secs(3), "{spent:?}");
    }
}

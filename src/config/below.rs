//! What a write to a config file means for the layers below that file, for the verb that writes it
//! to say: what a `network` leaves behind of them, and a project's broker none of them binds.
//!
//! A `[network]` table is rebuilt from its own keys, so one created to hold a single setting drops
//! the rules and the settings the layer below carried, and with no `mode` it takes up only a
//! `deny` or an `ask`. A project's `[broker.<name>]` sets the policy of a broker the global config
//! binds to a socket, and is left out whole where it binds none. The load names all of it but the
//! posture at the next launch; this module names it where the table is written.
//!
//! Every answer is read off resolutions made by the load: the file as written against the file
//! without that `network`, or the notes of the file as written. Which table replaces, which amends
//! and which broker is bound is therefore the loader's own decision, never one restated here.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item};

use super::apps::app_source;
use super::load::{ConfigShape, config_shape, is_project_config_file, read_global};
use super::validate::{deny_rules_replaced, replaced_deny_note, replaced_settings_note};
use super::{
    NetworkPolicy, PROJECT_CONFIG, Resolved, Source, load_as, load_scoped, unbound_broker_ignored,
};
use crate::allowlist::DefaultAction;
use crate::trust::TrustState;

/// A config file as it stood before a write, to tell what the write means for the layers below it.
pub(crate) struct LayersBelow {
    path: PathBuf,
    /// What the file held, empty when it was not there, or `None` when it could not be read.
    before: Option<String>,
    /// For an app's profile, which the load reads from disk alone: the global config and its
    /// profiles as they resolved before the write.
    profiles: Option<Resolved>,
}

impl LayersBelow {
    /// Read the file at `path` before a write to it, through the safety gate the load reads
    /// through.
    pub(crate) fn before(path: &Path) -> Self {
        Self::over(path, &super::safety::read_safe_bytes(path))
    }

    /// [`Self::before`] over `read`, what the verb read of `path` for itself before writing.
    pub(crate) fn over(path: &Path, read: &io::Result<Vec<u8>>) -> Self {
        let before = match read {
            Ok(bytes) => std::str::from_utf8(bytes).ok().map(str::to_string),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(String::new()),
            Err(_) => None,
        };
        let profiles = (config_shape(path) == ConfigShape::Profile)
            .then(|| load_scoped(directory_of(path), Source::Global));
        LayersBelow {
            path: path.to_path_buf(),
            before,
            profiles,
        }
    }

    /// A note for each thing a `network` of the file, now holding `written`, leaves behind that it
    /// did not before the write, labelled with the file's path as the other notes of a write are,
    /// and with the app's table when it is one. It may be of a table the write left as it was: a
    /// `deny` added to a project's baseline is left behind by an app of the same file with a
    /// posture of its own. None for a write that changed no `network` of the file, nor for a file
    /// that lays no posture over another: the global config, a bundle, an egress group.
    pub(crate) fn replaced(&self, written: &str) -> Vec<String> {
        let (Some(before), Ok(now)) = (&self.before, written.parse::<DocumentMut>()) else {
            return Vec::new();
        };
        let was = before.parse::<DocumentMut>().unwrap_or_default();
        if networks_of(&was) == networks_of(&now) {
            return Vec::new();
        }
        let directory = directory_of(&self.path);
        let file = crate::diag::visible_path(&self.path);
        let (had, left) = if let Some(before) = &self.profiles {
            let name = self.path.file_stem().unwrap_or_default().to_string_lossy();
            let left = |doc, resolved: &Resolved| {
                let laid = policy_of(resolved, Some(&name));
                LeftBehind::by(network_of(doc, None), &resolved.network, laid)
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
            return Vec::new();
        };
        let nothing = LeftBehind::default();
        left.into_iter()
            .flat_map(|(app, left)| {
                let left = left.beyond(had.get(&app).unwrap_or(&nothing));
                match &app {
                    Some(name) => left.notes(&app_source(&file, name), "this app"),
                    None if self.profiles.is_some() => left.notes(&file, "this app"),
                    None => left.notes(&file, "this project"),
                }
            })
            .map(|note| crate::diag::visible(&note))
            .collect()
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

/// What one `network` leaves behind of the layer below it.
#[derive(Default)]
struct LeftBehind {
    /// The posture below and the one in force, when a table with no `mode` did not take it up.
    mode: Option<(&'static str, &'static str)>,
    /// The settings a table resets, by key.
    settings: Vec<&'static str>,
    /// The `deny` rules below that no longer apply, as they render.
    deny: Vec<String>,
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
        let settings = match (below, laid) {
            (NetworkPolicy::Allowlist(below), NetworkPolicy::Allowlist(laid))
                if table.is_some() =>
            {
                laid.settings_dropped_from(below)
            }
            _ => Vec::new(),
        };
        LeftBehind {
            mode: (modeless && was != is).then_some((was, is)),
            settings,
            deny: deny_rules_replaced(below, laid),
        }
    }

    /// What of it `before` did not already leave behind.
    fn beyond(mut self, before: &Self) -> Self {
        self.mode = self.mode.filter(|_| self.mode != before.mode);
        self.settings.retain(|key| !before.settings.contains(key));
        self.deny.retain(|rule| !before.deny.contains(rule));
        self
    }

    /// A note for each kind, the settings' and the rules' in the words the load prints them with.
    /// `source` labels the table and `whom` says what runs under it.
    fn notes(&self, source: &str, whom: &str) -> Vec<String> {
        let mode = self.mode.map(|(was, is)| {
            format!(
                "{source}: this `[network]` table names no `mode`, so {whom} runs under `{is}` and \
                 not under the `{was}` of the layer below — write `mode = \"{was}\"` in it to keep \
                 that posture"
            )
        });
        let settings =
            (!self.settings.is_empty()).then(|| replaced_settings_note(source, &self.settings));
        let deny = (!self.deny.is_empty())
            .then(|| replaced_deny_note(source, "rules the layer below carried", whom, &self.deny));
        mode.into_iter().chain(settings).chain(deny).collect()
    }
}

/// What each `network` of the project config `doc` leaves behind, its baseline's under `None` and
/// an app's under its name. The file is resolved as approved: its trust decides when a table
/// applies, not what it replaces.
fn left_by_project(directory: &Path, doc: &DocumentMut) -> BTreeMap<Option<String>, LeftBehind> {
    let approved = |doc: &DocumentMut| {
        load_as(directory, doc.to_string().as_bytes(), TrustState::Trusted).ok()
    };
    let (mut unposed, mut apps_unposed) = (doc.clone(), doc.clone());
    let baseline = unposed.remove("network").is_some();
    let apps: Vec<String> = apps_of(doc)
        .into_iter()
        .filter(|name| {
            let app = apps_unposed
                .get_mut("app")
                .and_then(|apps| apps.get_mut(name));
            app.and_then(Item::as_table_like_mut)
                .and_then(|app| app.remove("network"))
                .is_some()
        })
        .collect();
    if !baseline && apps.is_empty() {
        return BTreeMap::new();
    }
    let Some(laid) = approved(doc) else {
        return BTreeMap::new();
    };
    let behind = |below: &Resolved, app: Option<&str>| {
        LeftBehind::by(
            network_of(doc, app),
            policy_of(below, app),
            policy_of(&laid, app),
        )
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

/// Every `network` the file `doc` writes, as text: its own, then each app's.
fn networks_of(doc: &DocumentMut) -> Vec<(Option<String>, String)> {
    let apps = apps_of(doc).into_iter().map(Some);
    std::iter::once(None)
        .chain(apps)
        .filter_map(|app| {
            let text = network_of(doc, app.as_deref())?.to_string();
            Some((app, text))
        })
        .collect()
}

/// The `network` the file `doc` writes at its top, or in the table of `app`.
fn network_of<'d>(doc: &'d DocumentMut, app: Option<&str>) -> Option<&'d Item> {
    match app {
        None => doc.get("network"),
        Some(name) => doc.get("app")?.get(name)?.get("network"),
    }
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

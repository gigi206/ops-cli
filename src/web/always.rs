//! The rule that has the launches to come answer as a person just did, or let through what a session
//! was refused.
//!
//! An answer held for its session ends with it. [`plan`] lays the rule that outlives it onto the
//! config of the project the session runs in, as `sbx net allow` and `sbx proc allow` lay theirs,
//! and shows what that gives. It writes nothing: the page writes the text it showed, over the
//! contents it was made from, through [`super::api`]'s `apply`.
//!
//! A rule is offered only where a launch resolved over that text answers what was asked as the
//! person did, and keeps the whole of the policy it has without it. A table written in a project
//! replaces the one the global config gives it, so the rule of a project that takes its policy from
//! there would have it stop asking, or lose its other rules, for one answer.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::path::Path;

use serde_json::{Value as Json, json};
use toml_edit::DocumentMut;

use super::api::{self, Target, shown};
use crate::allowlist::{Decision, EgressPolicy, Slot};
use crate::config::manage::{self, EgressList, Inherited, ProcList, Scope};
use crate::config::{self, LayersBelow, NetworkPolicy, Provenance, Resolved, launched};
use crate::diag;
use crate::proc_policy::{ProcMode, ProcPolicy, ProcRule, Verdict};
use crate::sandbox::control::Proto;
use crate::sandbox::netlearn::{decision, settles};
use crate::sandbox::{
    AddrRefusal, builtin_allow_rules, ip_refusal, rule_destination, rule_for, union_with_builtin,
};
use crate::session::Session;
use crate::trust::{ConfigRead, TrustState};

/// Why no rule is offered for an address the proxy never connects to ([`Asked::never_reached`]).
pub(super) const NEVER_REACHED: &str = "no rule opens a link-local address, which is where a cloud \
     machine reads its credentials, nor a multicast or unspecified one";

/// The launches a rule is for.
pub(super) struct Launches<'a> {
    pub(super) project: &'a Path,
    /// The app they run, or `None` for those of the project itself.
    pub(super) app: Option<&'a str>,
    /// Whether the session the rule comes from asked a person, and so ran under rules that ask.
    pub(super) asked: bool,
}

impl<'a> Launches<'a> {
    /// The launches that run what `session` does, which waits for a person.
    pub(super) fn asking_like(session: &'a Session) -> Self {
        Launches {
            project: &session.project,
            app: session.app(),
            asked: true,
        }
    }
}

/// What a session asked for, as it had it parked or as it recorded that it was refused.
pub(super) enum Asked {
    /// Requests to one destination, on one of the planes a request is read on.
    Requests {
        proto: Proto,
        host: String,
        port: u16,
        /// The method, empty where the session does not say it, and the path of each.
        each: Vec<(String, String)>,
    },
    /// The start of a program, and the rule that names it.
    Program { path: String, rule: String },
}

/// Why no rule is offered, and the page where the person can act on it.
struct Unsaved {
    why: String,
    at: Json,
    /// The `deny` rule of the configuration that wins over any rule there could be.
    by: Option<String>,
}

impl Unsaved {
    fn because(why: impl Into<String>) -> Self {
        Unsaved {
            why: why.into(),
            at: Json::Null,
            by: None,
        }
    }

    fn json(self) -> Json {
        json!({
            "why": diag::visible_lines(&self.why),
            "at": self.at,
            "by": self.by.as_deref().map(diag::visible),
        })
    }
}

/// The answer to a page that asked for a rule where `why` leaves none to offer.
pub(super) fn none(why: &str) -> Json {
    Unsaved::because(why).json()
}

/// [`none`], with the page of the settings, at `section`, where the person can act on it.
pub(super) fn none_but_at(why: &str, section: &str) -> Json {
    let at = json!({ "scope": { "kind": "project" }, "section": section });
    Unsaved {
        at,
        ..Unsaved::because(why)
    }
    .json()
}

/// The rule that has `launches` answer `asked` with `allow`, and what writing it would do; that they
/// already do; or why none is offered.
pub(super) fn plan(launches: &Launches, allow: bool, asked: &Asked) -> Json {
    planned(launches, allow, asked).unwrap_or_else(Unsaved::json)
}

/// [`plan`], with why there is none as an error.
fn planned(launches: &Launches, allow: bool, asked: &Asked) -> Result<Json, Unsaved> {
    let ground = Ground::of(launches)?;
    Ok(match ground.laid(&ground.now, allow, asked)? {
        Laid::Already(by) => already(by),
        Laid::With { rule, after, notes } => {
            let mut plan = ground.outcome(&after.text, notes);
            plan["rule"] = json!(rule);
            plan
        }
    })
}

/// The answer where the launches do it already, with the `allow` rule that has them, if one does.
fn already(by: Option<String>) -> Json {
    let mut already = json!({ "already": true });
    if let Some(rule) = by {
        already["rule"] = rule.into();
    }
    already
}

/// For each of `asked`, the rule that has `launches` allow it, that they already do, or why none is
/// offered; or why no rule can be written there at all.
pub(super) fn rules_for<'a>(
    launches: &Launches,
    asked: impl Iterator<Item = &'a Asked>,
) -> Result<Vec<Json>, Json> {
    let ground = Ground::of(launches).map_err(Unsaved::json)?;
    let found = |asked| match ground.laid(&ground.now, true, asked) {
        Ok(Laid::Already(by)) => already(by),
        Ok(Laid::With { rule, .. }) => json!({ "rule": rule }),
        Err(why) => why.json(),
    };
    Ok(asked.map(found).collect())
}

/// The rules that have `launches` allow all that was `asked`, and what writing them at once would do;
/// that they already do; or why none are offered.
pub(super) fn plan_all(launches: &Launches, asked: &[Asked]) -> Json {
    planned_all(launches, asked).unwrap_or_else(Unsaved::json)
}

/// [`plan_all`], with why there are none as an error. Each rule is laid onto the text the ones before
/// it gave, and what they give together is held to what one of them is held to alone.
fn planned_all(launches: &Launches, asked: &[Asked]) -> Result<Json, Unsaved> {
    let ground = Ground::of(launches)?;
    let mut last = None;
    let mut rules = Vec::new();
    let mut said: Vec<String> = Vec::new();
    for one in asked {
        let at = last.as_deref().unwrap_or(&ground.now);
        if let Laid::With { rule, after, notes } = ground.laid(at, true, one)? {
            rules.push(rule);
            for note in notes {
                if !said.contains(&note) {
                    said.push(note);
                }
            }
            last = Some(after);
        }
    }
    let Some(after) = last else {
        return Ok(already(None));
    };
    let stands = |one: &Asked| {
        one.decided(&after.policy, true) && one.keeps(&ground.now.policy, &after.policy)
    };
    if !asked.iter().all(stands) {
        return Err(Unsaved::because(
            "these rules do not all hold once they are written together",
        ));
    }
    let mut plan = ground.outcome(&after.text, said);
    plan["rules"] = json!(rules);
    Ok(plan)
}

/// The config of a project a rule can be written in, as it was found, and what its launches run
/// under.
struct Ground<'a> {
    launches: &'a Launches<'a>,
    named: &'a str,
    found: api::Found,
    now: Under,
    below: Below<'a>,
}

/// What stands under the tables of a project, the one of the launches' app and its own, in that
/// order. Each costs a load of the whole configuration, and none depends on the rule that is tried:
/// they are read once, when the first rule asks.
struct Below<'a> {
    project: &'a Path,
    network: [OnceCell<Inherited>; 2],
    programs: [OnceCell<ProcPolicy>; 2],
}

impl<'a> Below<'a> {
    fn of(project: &'a Path) -> Self {
        Below {
            project,
            network: Default::default(),
            programs: Default::default(),
        }
    }

    /// Under the table of `app`, the one of the launches, or the project's own for `None`.
    fn network(&self, app: Option<&str>) -> Inherited {
        let read = || crate::inherited_posture(&Scope::Local, app, self.project);
        *self.network[usize::from(app.is_none())].get_or_init(read)
    }

    /// [`Self::network`], for the rules of the programs.
    fn programs(&self, app: Option<&str>) -> &ProcPolicy {
        let read = || crate::proc_below(&Scope::Local, app, self.project);
        self.programs[usize::from(app.is_none())].get_or_init(read)
    }
}

/// What the launches run under with `text` in the config of their project.
struct Under {
    text: String,
    layers: Resolved,
    policy: Resolved,
}

/// What has the launches answer as asked.
enum Laid {
    /// They do, by this `allow` rule where one lets all of it through.
    Already(Option<String>),
    /// They do `after` this rule is written.
    With {
        rule: String,
        after: Box<Under>,
        notes: Vec<String>,
    },
}

impl<'a> Ground<'a> {
    fn of(launches: &'a Launches<'a>) -> Result<Self, Unsaved> {
        let Launches { project, app, .. } = *launches;
        let Some(named) = project.to_str() else {
            return Err(Unsaved::because(
                "the path of its project is not text, and no trust can be recorded for it",
            ));
        };
        let found = api::find(&Target::Project, project)
            .map_err(|refused| Unsaved::because(refused.why().unwrap_or_default()))?;
        if let Some(why) = &found.untrusted_write {
            return Err(Unsaved {
                why: format!("{}: {why}", shown(&found.place.file)),
                at: json!({ "trust": true }),
                by: None,
            });
        }
        let now = under(launches, &found.place.file, found.text.clone())?;
        if let Some(name) = app.filter(|name| !now.layers.apps.contains_key(*name)) {
            return Err(Unsaved::because(format!(
                "no app is named `{}` any more",
                diag::visible(name)
            )));
        }
        if let Some(stop) = now.policy.refusals.first() {
            return Err(Unsaved::because(format!("a launch there stops: {stop}")));
        }
        Ok(Ground {
            launches,
            named,
            found,
            now,
            below: Below::of(project),
        })
    }

    /// The first rule that, written over `at`, has the launches answer `asked` with `allow`.
    fn laid(&self, at: &Under, allow: bool, asked: &Asked) -> Result<Laid, Unsaved> {
        let app = self.launches.app;
        let file = self.found.place.file.as_path();
        if allow && asked.never_reached() {
            return Err(Unsaved::because(NEVER_REACHED));
        }
        if asked.decided(&at.policy, allow) {
            return Ok(Laid::Already(asked.allowed_by(&at.policy)));
        }
        // No `allow` wins over a `deny` rule, wherever it is written: none is tried.
        if allow && asked.denied_by(&at.policy).is_some() {
            return Err(asked.unsaved(&at.layers, &at.policy, app, allow, None));
        }
        // The app's own table first, which reaches the fewest launches.
        let tables = app.map(Some).into_iter().chain([None]);
        let mut refused = None;
        for (table, rule) in
            tables.flat_map(|table| asked.rules(allow).map(move |rule| (table, rule)))
        {
            let text = match asked.laid(file, &at.text, table, allow, &rule, &self.below) {
                Ok(text) => text,
                Err(why) => {
                    refused.get_or_insert(why);
                    continue;
                }
            };
            let after = under(self.launches, file, text)?;
            if asked.decided(&after.policy, allow) && asked.keeps(&at.policy, &after.policy) {
                let whole = app.is_some() && table.is_none();
                let notes = asked.notes(self.launches, &at.policy, &rule, whole);
                let after = Box::new(after);
                return Ok(Laid::With { rule, after, notes });
            }
        }
        Err(asked.unsaved(&at.layers, &at.policy, app, allow, refused))
    }

    /// What writing `text` would do, with `notes` about the rules it holds.
    fn outcome(&self, text: &str, notes: Vec<String>) -> Json {
        let file = self.found.place.file.as_path();
        let was = match &self.found.read {
            ConfigRead::Absent => Err(std::io::ErrorKind::NotFound.into()),
            read => Ok(read.bytes().to_vec()),
        };
        let mut plan = api::outcome(self.launches.project, &self.found, text);
        let below = LayersBelow::over(file, &was).replaced(text);
        if let Some(held) = plan["notes"].as_array_mut() {
            let notes = below.into_iter().chain(notes);
            held.extend(notes.map(|note| json!(diag::visible(&note))));
        }
        plan["project"] = json!(self.named);
        plan["path"] = json!(shown(file));
        plan["base"] = json!(self.found.base);
        plan
    }
}

/// What `launches` run under with `text` in `file`, the config of their project.
fn under(launches: &Launches, file: &Path, text: String) -> Result<Under, Unsaved> {
    let layers = config::load_as(launches.project, text.as_bytes(), TrustState::Trusted)
        .map_err(|why| Unsaved::because(format!("{}: {why}", shown(file))))?;
    let policy = at_launch(layers.clone(), launches.app);
    Ok(Under {
        text,
        layers,
        policy,
    })
}

/// What a launch of `app` runs under, with the addresses sbx opens by itself, which only a `deny`
/// closes.
pub(super) fn at_launch(layers: Resolved, app: Option<&str>) -> Resolved {
    let mut policy = launched(layers, app);
    if let NetworkPolicy::Allowlist(egress) = &mut policy.network {
        **egress = union_with_builtin((**egress).clone());
    }
    policy
}

impl Asked {
    /// The section of the page's settings that holds the rules for this.
    fn section(&self) -> &'static str {
        match self {
            Asked::Requests { .. } => "network",
            Asked::Program { .. } => "programs",
        }
    }

    /// The rules that may answer this, the narrowest first. A destination is named with its port,
    /// but for the one a bare host stands for. An allow rule with no method takes an app's
    /// `default_methods`, so one that names every method follows it, and one that names `WS` where
    /// a WebSocket was asked for: neither of the others opens one. No rule allows what is never
    /// reached ([`Self::never_reached`]).
    pub(super) fn rules(&self, allow: bool) -> impl Iterator<Item = String> + use<> {
        let (rule, wider) = match self {
            Asked::Requests {
                proto,
                host,
                port,
                each,
            } => {
                let to = rule_for(*proto, host, *port)
                    .unwrap_or_else(|| rule_destination(*proto, host, *port));
                let methods = match each.iter().all(|(method, _)| method == "WS") {
                    true => "WS",
                    false => "*",
                };
                let wider = allow.then(|| format!("{{{methods}}} {to}"));
                (to, wider)
            }
            Asked::Program { rule, .. } => (rule.clone(), None),
        };
        let some = !(allow && self.never_reached());
        std::iter::once(rule).chain(wider).filter(move |_| some)
    }

    /// Whether this is for an address the proxy refuses to connect to whatever rule names it. What
    /// a name stands for is not known here.
    pub(super) fn never_reached(&self) -> bool {
        let Asked::Requests { host, .. } = self else {
            return false;
        };
        host.parse().is_ok_and(|ip| {
            matches!(
                ip_refusal(ip, host, None),
                Some(AddrRefusal::NeverReachable)
            )
        })
    }

    /// `text`, what `file` holds, with `rule` laid onto the table of `app` or the project's own,
    /// over what stands `below` it.
    fn laid(
        &self,
        file: &Path,
        text: &str,
        app: Option<&str>,
        allow: bool,
        rule: &str,
        below: &Below,
    ) -> Result<String, String> {
        let mut doc: DocumentMut = text.parse().map_err(|e| format!("{}: {e}", shown(file)))?;
        match self {
            Asked::Requests { .. } => {
                let (list, slot) = match allow {
                    true => (EgressList::Allow, Slot::Allow),
                    false => (EgressList::Deny, Slot::Deny),
                };
                manage::admit_egress_rule(rule, slot)?;
                manage::lay_egress_rule(file, &mut doc, app, list, rule, below.network(app))
            }
            Asked::Program { .. } => {
                let list = match allow {
                    true => ProcList::Allow,
                    false => ProcList::Deny,
                };
                manage::lay_proc_rule(file, &mut doc, app, list, rule, below.programs(app))
            }
        }
        .map_err(|e| e.to_string())?;
        Ok(crate::config::comments::rendered(&doc))
    }

    /// Whether a launch under `policy` answers all of this by itself, and as the person did.
    fn decided(&self, policy: &Resolved, allow: bool) -> bool {
        match self {
            Asked::Requests {
                proto,
                host,
                port,
                each,
            } => each.iter().all(|(method, path)| {
                settles(&policy.network, allow, *proto, (host, *port), path, method)
            }),
            // Under a mode that enforces nothing, a `deny` rule stops nothing either.
            Asked::Program { .. } if !policy.proc.enforcing() => allow,
            Asked::Program { path, .. } => match policy.proc.decide(&[], path) {
                Verdict::Allow => allow,
                Verdict::Deny => !allow,
                Verdict::Ask => false,
            },
        }
    }

    /// Whether the policy of this kind in `now` is still whole in `after`.
    fn keeps(&self, now: &Resolved, after: &Resolved) -> bool {
        match self {
            Asked::Requests { .. } => match (&now.network, &after.network) {
                (NetworkPolicy::Allowlist(now), NetworkPolicy::Allowlist(after)) => {
                    keeps_egress(now, after)
                }
                _ => false,
            },
            Asked::Program { .. } => keeps_programs(&now.proc, &after.proc),
        }
    }

    /// What a person must know of `rule` besides its text. `whole` says that the rule of an app is
    /// written for its whole project.
    fn notes(&self, launches: &Launches, now: &Resolved, rule: &str, whole: bool) -> Vec<String> {
        let (asks, what, flag) = match self {
            Asked::Requests { .. } => {
                use crate::allowlist::DefaultAction::Ask;
                let asks = matches!(&now.network, NetworkPolicy::Allowlist(egress) if egress.default_action() == Ask);
                (asks, "network", "--net")
            }
            Asked::Program { .. } => (now.proc.mode == ProcMode::Ask, "program", "--proc"),
        };
        let mut notes = Vec::new();
        if whole {
            notes.push(format!(
                "The {what} policy of this app is the project's, so the rule is written for every \
                 launch of the project that has none of its own."
            ));
        }
        if launches.asked && !asks {
            notes.push(format!(
                "The configuration does not ask here: this session was started with a {what} policy \
                 of its own, or the configuration changed since. A launch started with `{flag}` \
                 does not read this rule."
            ));
        }
        let own = |by: String| {
            builtin_allow_rules()
                .iter()
                .any(|own| own.to_string() == by)
        };
        if self.allowed_by(now).is_some_and(own) {
            notes.push(
                "sbx opens this address by itself, for the tools it installs. What it gets there \
                 can no longer be installed."
                    .into(),
            );
        }
        if rule.starts_with("{*} ") {
            notes.push(
                "`{*}` stands for every method. Without it, the rule of an app covers its \
                 `default_methods` alone, which are GET and HEAD unless it sets others."
                    .into(),
            );
        }
        if rule.starts_with("{WS} ") {
            notes.push(
                "`{WS}` stands for a WebSocket alone. An ordinary request to this address needs a \
                 rule of its own."
                    .into(),
            );
        }
        if rule.starts_with("/nix/store/") {
            notes.push(
                "The path of this file changes when its package is updated, and the rule no longer \
                 names it then."
                    .into(),
            );
        }
        notes
    }

    /// Why no rule written in the project does it: a rule that wins over it, a policy held by a file
    /// under the project's, or what the writer `refused`.
    fn unsaved(
        &self,
        layers: &Resolved,
        now: &Resolved,
        app: Option<&str>,
        allow: bool,
        refused: Option<String>,
    ) -> Unsaved {
        let own = app.and_then(|name| Some((name, layers.apps.get(name)?)));
        let (own, origin, what) = match self {
            Asked::Requests { .. } => (
                own.filter(|(_, app)| app.network.is_some())
                    .map(|(name, app)| (name, app.network_origin)),
                layers.network_origin,
                "network",
            ),
            Asked::Program { .. } => (
                own.filter(|(_, app)| app.proc.is_some())
                    .map(|(name, app)| (name, app.proc_origin)),
                layers.proc_origin,
                "program",
            ),
        };
        // Where the policy is set, and what to call that when it is under the project's file.
        let (under, scope) = match own {
            Some((name, Provenance::Global)) => (
                Some("the settings of the app"),
                json!({ "kind": "app", "name": name }),
            ),
            Some((name, _)) => (None, json!({ "kind": "here", "name": name })),
            None if origin == Provenance::Global => {
                (Some("the global settings"), json!({ "kind": "global" }))
            }
            None => (None, json!({ "kind": "project" })),
        };
        let at = json!({ "scope": scope, "section": self.section() });
        if allow && let Some(rule) = self.denied_by(now) {
            return Unsaved {
                why: format!(
                    "the configuration denies it with `{}`, and a `deny` wins over an `allow`",
                    diag::visible(&rule)
                ),
                at,
                by: Some(rule),
            };
        }
        match under {
            Some(held) => Unsaved {
                why: format!(
                    "its {what} policy is set in {held}, and a rule written in the project would \
                     replace that policy rather than add to it. Add the rule there"
                ),
                at,
                by: None,
            },
            None => Unsaved::because(refused.unwrap_or_else(|| {
                format!("no {what} rule written in the project has its launches answer this way")
            })),
        }
    }

    /// The `allow` rule of `now` that lets all of these requests through.
    fn allowed_by(&self, now: &Resolved) -> Option<String> {
        let (
            Asked::Requests {
                proto,
                host,
                port,
                each,
            },
            NetworkPolicy::Allowlist(egress),
        ) = (self, &now.network)
        else {
            return None;
        };
        let mut rules = each.iter().map(|(method, path)| {
            match decision(egress, *proto, (host, *port), path, method) {
                Decision::AllowedBy(rule) => Some(rule.to_string()),
                _ => None,
            }
        });
        let first = rules.next()??;
        rules
            .all(|rule| rule.as_ref() == Some(&first))
            .then_some(first)
    }

    /// The `deny` rule that decides some of this in `now`.
    fn denied_by(&self, now: &Resolved) -> Option<String> {
        match self {
            Asked::Requests {
                proto,
                host,
                port,
                each,
            } => {
                let NetworkPolicy::Allowlist(egress) = &now.network else {
                    return None;
                };
                each.iter().find_map(|(method, path)| {
                    match decision(egress, *proto, (host, *port), path, method) {
                        Decision::DeniedBy(rule) => Some(rule.to_string()),
                        _ => None,
                    }
                })
            }
            Asked::Program { path, .. } => {
                let alone = |rule| ProcPolicy {
                    mode: ProcMode::Enforce,
                    deny: vec![rule],
                    ..ProcPolicy::default()
                };
                let mut deny = now.proc.deny.iter();
                deny.find(|rule| alone((*rule).clone()).decide(&[], path) == Verdict::Deny)
                    .map(|rule| rule.as_str().to_string())
            }
        }
    }
}

/// Whether `after` holds the posture of `now`, each of its rules and each of its settings.
fn keeps_egress(now: &EgressPolicy, after: &EgressPolicy) -> bool {
    let held = |was: &[crate::allowlist::Rule], is: &[crate::allowlist::Rule]| {
        let is: HashSet<String> = is.iter().map(ToString::to_string).collect();
        was.iter().all(|rule| is.contains(&rule.to_string()))
    };
    now.default_action() == after.default_action()
        && held(now.allow_rules(), after.allow_rules())
        && held(now.deny_rules(), after.deny_rules())
        && held(now.mute_rules(), after.mute_rules())
        && after.settings_dropped_from(now).is_empty()
}

/// Whether `after` holds the mode of `now` and each of its rules. A policy that blocks nothing is
/// kept by one that blocks what its `deny` names alone.
fn keeps_programs(now: &ProcPolicy, after: &ProcPolicy) -> bool {
    let mode = now.mode == after.mode
        || matches!(
            (now.mode, after.mode),
            (ProcMode::Off | ProcMode::Observe, ProcMode::Enforce)
        );
    let held = |was: &[ProcRule], is: &[ProcRule]| {
        let is: HashSet<&ProcRule> = is.iter().collect();
        was.iter().all(|rule| is.contains(rule))
    };
    mode && held(&now.allow, &after.allow) && held(&now.deny, &after.deny)
}

#[cfg(test)]
mod tests {
    use super::super::api::tests::Desk;
    use super::*;
    use crate::session::{Kind, SessionRuntime};

    impl Desk {
        /// The plan of a rule for what a session of `app`, or of the project itself, asked.
        fn plan(&self, app: Option<&str>, allow: bool, asked: &Asked) -> Json {
            let runtime = match app {
                Some(name) => SessionRuntime::GlobalApp(name.into()),
                None => SessionRuntime::Project,
            };
            let session = Session::current(self.project(), Kind::Run, runtime).unwrap();
            plan(&Launches::asking_like(&session), allow, asked)
        }

        /// Write what `plan` showed, as the page does.
        fn save(&self, plan: &Json) -> (u16, Json) {
            let write = json!({
                "target": { "kind": "project" }, "base": plan["base"], "text": plan["text"],
                "trust": true,
            });
            self.call("apply", write)
        }

        /// Put `text` in the project's config, and approve it.
        pub(in crate::web) fn approved(&self, text: &str) {
            std::fs::write(self.config(), text).unwrap();
            let shown = self.get("review", json!({}));
            self.get("approve", json!({ "digest": shown["digest"] }));
        }
    }

    /// Under the table of an app is all that the files give it, the project's own table included,
    /// and under that one the global config alone.
    #[test]
    fn each_table_of_a_project_has_its_own_below_it() {
        let desk = Desk::new();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.write_global("sbx.toml", "[proc]\nmode = \"ask\"\n");
        desk.approved("network = \"deny\"\n[proc]\nmode = \"enforce\"\n");
        let project = desk.project();
        for order in [[Some("demo"), None], [None, Some("demo")]] {
            let below = Below::of(&project);
            for app in order {
                let (network, mode) = match app {
                    Some(_) => (Inherited::FilteringPosture, ProcMode::Enforce),
                    None => (Inherited::Nothing, ProcMode::Ask),
                };
                assert_eq!(below.network(app), network, "{app:?}");
                assert_eq!(below.programs(app).mode, mode, "{app:?}");
            }
        }
    }

    fn request(port: u16, methods: &[&str]) -> Asked {
        Asked::Requests {
            proto: Proto::Https,
            host: "api.test".into(),
            port,
            each: methods
                .iter()
                .map(|method| (method.to_string(), "/v1".to_string()))
                .collect(),
        }
    }

    fn program(path: &str, rule: &str) -> Asked {
        Asked::Program {
            path: path.into(),
            rule: rule.into(),
        }
    }

    const GIT: &str = "/usr/bin/git";

    #[test]
    fn a_rule_is_shown_before_it_is_written_and_answers_from_then_on() {
        let desk = Desk::new();
        let held = "[network]\nmode = \"ask\"\nallow = [\"example.com\"] # kept\n";
        desk.approved(held);
        for (allow, rule) in [(true, "api.test"), (false, "api.test:8443")] {
            let port = if allow { 443 } else { 8443 };
            let asked = request(port, &["GET", "POST"]);
            let before = std::fs::read_to_string(desk.config()).unwrap();
            let plan = desk.plan(None, allow, &asked);
            assert_eq!(plan["rule"], rule, "{plan}");
            assert_eq!(plan["may_trust"], true, "{plan}");
            assert_eq!(plan["notes"], json!([]), "{plan}");
            assert_eq!(
                std::fs::read_to_string(desk.config()).unwrap(),
                before,
                "a plan writes nothing"
            );
            assert_eq!(
                desk.save(&plan),
                (200, json!({ "trusted": true, "stops": [], "notes": [] }))
            );
            assert_eq!(desk.trust_word(), "trusted");
            // What lets it through is told, for a session that was started without it.
            let already = match allow {
                true => json!({ "already": true, "rule": "https://api.test" }),
                false => json!({ "already": true }),
            };
            assert_eq!(desk.plan(None, allow, &asked), already);
        }
        let text = std::fs::read_to_string(desk.config()).unwrap();
        assert!(text.contains("# kept"), "{text}");
    }

    /// The table a rule makes of a posture goes below the comments that ended the file, as the verb
    /// that writes the same rule puts it.
    #[test]
    fn the_table_a_rule_makes_goes_below_the_comments_that_ended_the_file() {
        let desk = Desk::new();
        desk.approved("network = \"ask\"\n# gpu = true\n");
        let plan = desk.plan(None, true, &request(443, &["GET"]));
        let table = "[network]\nmode = \"ask\"\nallow = [\"api.test\"]\n";
        assert_eq!(plan["text"], format!("# gpu = true\n\n{table}"), "{plan}");
    }

    /// The addresses sbx opens by itself are open to a launch whatever its config lists, until a `deny`
    /// closes one, which costs what is installed from there.
    #[test]
    fn an_address_sbx_opens_by_itself_is_let_through_until_it_is_denied() {
        let desk = Desk::new();
        desk.approved("network = \"deny\"\n");
        let to = |host: &str| Asked::Requests {
            proto: Proto::Https,
            host: host.into(),
            port: 443,
            each: vec![("GET".into(), "/".into())],
        };
        let open = desk.plan(None, true, &to("github.com"));
        assert_eq!(open["already"], true, "{open}");
        let shut = desk.plan(None, true, &to("api.test"));
        assert_eq!(shut["rule"], "api.test", "{shut}");

        let plan = desk.plan(None, false, &to("github.com"));
        assert_eq!(plan["rule"], "github.com", "{plan}");
        assert!(
            plan["notes"].to_string().contains("no longer be installed"),
            "{plan}"
        );
        assert_eq!(desk.save(&plan).0, 200);
        let closed = desk.plan(None, false, &to("github.com"));
        assert_eq!(closed, json!({ "already": true }));
    }

    #[test]
    fn a_rule_shown_over_contents_that_changed_is_not_written() {
        let desk = Desk::new();
        desk.approved("network = \"ask\"\n");
        let plan = desk.plan(None, true, &request(443, &["GET"]));
        let since = "network = \"ask\"\ngpu = true\n";
        std::fs::write(desk.config(), since).unwrap();
        assert_eq!(desk.save(&plan).0, 409);
        assert_eq!(std::fs::read_to_string(desk.config()).unwrap(), since);
    }

    /// A session is given one rule, and it is to let all of them through.
    #[test]
    fn requests_that_no_single_rule_lets_through_name_none() {
        let desk = Desk::new();
        let rules = "allow = [\"{GET} api.test\", \"{POST} api.test\"]\n";
        desk.approved(&format!("[network]\nmode = \"ask\"\n{rules}"));
        let plan = |methods: &[&str]| desk.plan(None, true, &request(443, methods));
        assert_eq!(plan(&["GET", "POST"]), json!({ "already": true }));
        let one = json!({ "already": true, "rule": "{POST} https://api.test" });
        assert_eq!(plan(&["POST"]), one);
    }

    /// An app reads its unscoped rules as its `default_methods`, so the host alone would have the
    /// next launch ask again about the request that was just allowed.
    #[test]
    fn the_rule_of_an_app_answers_the_method_that_was_asked_and_joins_its_own_rules() {
        let desk = Desk::new();
        desk.write_global(
            "apps/demo.toml",
            "cmd = \"demo\"\n[network]\nmode = \"ask\"\nallow = [\"example.com\"]\n",
        );
        for (methods, rule) in [
            (&["GET"][..], "api.test"),
            (&["GET", "POST"], "{*} api.test"),
        ] {
            let asked = request(443, methods);
            let plan = desk.plan(Some("demo"), true, &asked);
            assert_eq!(plan["rule"], rule, "{plan}");
            let text = plan["text"].as_str().unwrap();
            assert!(text.contains("[app.demo.network]"), "{text}");
            let widened = plan["notes"].to_string().contains("every method");
            assert_eq!(widened, rule.contains('*'), "{plan}");
            assert!(
                !text.contains("mode"),
                "it amends the app's own policy: {text}"
            );
        }
        let asked = request(443, &["POST"]);
        assert_eq!(desk.save(&desk.plan(Some("demo"), true, &asked)).0, 200);
        assert_eq!(
            desk.plan(Some("demo"), true, &asked),
            json!({ "already": true, "rule": "{*} https://api.test" })
        );
    }

    /// What is asked about on port 80 is a request inside TLS, which an `http://` rule never names.
    #[test]
    fn a_rule_names_the_port_that_was_asked() {
        let desk = Desk::new();
        desk.approved("network = \"ask\"\n");
        for (named, port, rule) in [
            ("api.test", 80, "api.test:80"),
            ("api.test", 8443, "api.test:8443"),
            ("2001:db8::1", 8443, "[2001:db8::1]:8443"),
            ("2001:db8::1", 443, "[2001:db8::1]"),
            // No rule names a host with a `_`, so a pattern does.
            ("h_t.test", 443, r"re:^https://h_t\.test/"),
        ] {
            let mut asked = request(port, &["GET"]);
            if let Asked::Requests { host, .. } = &mut asked {
                *host = named.into();
            }
            let plan = desk.plan(None, true, &asked);
            assert_eq!(plan["rule"], rule, "{plan}");
            assert_eq!(asked.rules(false).last().as_deref(), Some(rule));
        }
    }

    /// A table written in the project would take the place of the global one, posture included.
    #[test]
    fn a_policy_set_under_the_project_is_not_replaced_by_one_rule() {
        let desk = Desk::new();
        desk.write_global(
            "sbx.toml",
            "[network]\nmode = \"ask\"\nallow = [\"example.com\"]\n[proc]\nmode = \"ask\"\n",
        );
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n[proc]\nmode = \"ask\"\n");
        let global = json!({ "kind": "global" });
        let app = json!({ "kind": "app", "name": "demo" });
        for allow in [true, false] {
            for (who, asked, scope, section) in [
                (None, request(443, &["GET"]), &global, "network"),
                (None, program(GIT, "git"), &global, "programs"),
                (Some("demo"), program(GIT, "git"), &app, "programs"),
            ] {
                let plan = desk.plan(who, allow, &asked);
                assert_eq!(
                    plan["at"],
                    json!({ "scope": scope, "section": section }),
                    "{who:?} {allow}: {plan}"
                );
                assert!(plan["why"].is_string() && plan["text"].is_null(), "{plan}");
            }
        }
    }

    #[test]
    fn a_project_whose_contents_nobody_approved_gets_no_rule() {
        let desk = Desk::new();
        let ask = "network = \"ask\"\n";
        std::fs::write(desk.config(), ask).unwrap();
        let asked = request(443, &["GET"]);
        for word in ["untrusted", "changed"] {
            assert_eq!(desk.trust_word(), word);
            let plan = desk.plan(None, true, &asked);
            assert_eq!(plan["at"], json!({ "trust": true }), "{word}: {plan}");
            desk.approved(ask);
            std::fs::write(desk.config(), "network = \"ask\"\ngpu = true\n").unwrap();
        }
    }

    #[test]
    fn an_allow_that_a_deny_beats_is_not_offered() {
        let desk = Desk::new();
        desk.approved(
            "[network]\nmode = \"ask\"\ndeny = [\"*.test\"]\n[proc]\nmode = \"ask\"\ndeny = [\"gi?\"]\n",
        );
        for (asked, rule) in [
            (request(443, &["GET"]), "*.test"),
            (program(GIT, "git"), "gi?"),
        ] {
            let plan = desk.plan(None, true, &asked);
            let why = plan["why"].as_str().unwrap();
            assert!(why.contains(rule), "{why}");
            assert_eq!(desk.plan(None, false, &asked), json!({ "already": true }));
        }
    }

    /// The rules in force are the user's own, as many as they wrote: a rule offered from a request
    /// is laid beside each of them.
    #[test]
    fn a_long_policy_is_kept_or_not_in_a_time_that_follows_it() {
        const LONG: usize = 30_000;
        let rule = |n: usize| crate::allowlist::classify(&format!("h{n}.test")).expect("a rule");
        let egress =
            |rules: &[crate::allowlist::Rule]| EgressPolicy::new(Vec::new(), rules.to_vec());
        let programs = |rules: &[ProcRule]| ProcPolicy {
            mode: ProcMode::Enforce,
            deny: rules.to_vec(),
            ..ProcPolicy::default()
        };
        let hosts: Vec<_> = (0..LONG).map(rule).collect();
        let turned: Vec<_> = hosts.iter().rev().cloned().collect();
        let names: Vec<_> = (0..LONG).map(|n| ProcRule::new(&format!("p{n}"))).collect();
        let back: Vec<_> = names.iter().rev().cloned().collect();
        let (kept, spent) = crate::testutil::time_of_this_thread(|| {
            [
                keeps_egress(&egress(&hosts), &egress(&turned)),
                keeps_egress(&egress(&hosts), &egress(&turned[1..])),
                keeps_programs(&programs(&names), &programs(&back)),
                keeps_programs(&programs(&names), &programs(&back[1..])),
            ]
        });
        assert_eq!(kept, [true, false, true, false]);
        assert!(spent < std::time::Duration::from_secs(3), "{spent:?}");
    }

    #[test]
    fn a_program_is_decided_by_its_file_or_by_its_name() {
        let desk = Desk::new();
        desk.approved("[proc]\nmode = \"ask\"\n");
        for (allow, rule) in [(true, "git"), (false, "/usr/bin/curl")] {
            let path = if allow { GIT } else { rule };
            let asked = program(path, rule);
            let plan = desk.plan(None, allow, &asked);
            assert_eq!(plan["rule"], rule, "{plan}");
            assert_eq!(desk.save(&plan).0, 200);
            assert_eq!(desk.plan(None, allow, &asked), json!({ "already": true }));
        }
        let stored = "/nix/store/abc-jq/bin/jq";
        let plan = desk.plan(None, true, &program(stored, stored));
        assert!(plan["notes"].to_string().contains("updated"), "{plan}");
    }

    /// An app with no program policy of its own runs under the project's, and one of its own would
    /// take its place.
    #[test]
    fn an_app_under_the_policy_of_its_project_gets_the_rule_there() {
        let desk = Desk::new();
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[proc]\nmode = \"ask\"\n");
        let plan = desk.plan(Some("demo"), true, &program(GIT, "git"));
        let text = plan["text"].as_str().unwrap();
        assert!(!text.contains("app.demo"), "{text}");
        assert!(plan["notes"].to_string().contains("every launch"), "{plan}");
    }

    /// `--net ask` over a project that says nothing: its other launches refuse what no rule allows.
    #[test]
    fn a_rule_for_a_session_that_asked_on_its_own_says_what_reads_it() {
        let desk = Desk::new();
        let plan = desk.plan(None, true, &request(443, &["GET"]));
        assert_eq!(plan["rule"], "api.test", "{plan}");
        assert!(plan["notes"].to_string().contains("--net"), "{plan}");
        let denied = desk.plan(None, false, &request(443, &["GET"]));
        assert_eq!(denied, json!({ "already": true }));
    }
}

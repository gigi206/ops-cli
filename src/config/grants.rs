//! What approving a project config grants, read off the resolved configuration rather than the
//! text: the same project resolved twice — before and after the approval — and compared on every
//! field the trust gate holds back.
//!
//! The text diff `sbx trust` prints says which lines changed. It does not say what they open: a
//! `*.amazonaws.com` reads like any other line, and a `[secret]` aimed at a new host reads like a
//! comment. This module answers in the policy's own terms, through the resolution engine a launch
//! uses, so the answer cannot describe a policy the launch would not apply. Nor do the lines say
//! that a launch stops on them: [`refusals_introduced`] compares the same two resolutions on that.
//!
//! Every [`Grant`] carries a [`Risk`]. The risks are heuristics over the shape of what is granted,
//! never a verdict: nothing here refuses anything, and the decision stays with whoever approves.

use std::cell::{LazyCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;

use super::manage::notes_beyond;
use super::{GuiPolicy, NetworkPolicy, Resolved};
use crate::allowlist::{
    DefaultAction, EgressPolicy, KindIdentity, Layer, Methods, Ports, Reservation, Rule,
    RuleIdentity, RuleKind, domains_over,
};
use crate::proc_policy::{ProcMode, ProcPolicy};
use crate::sandbox::{AddrRefusal, ip_refusal};

/// How much attention one grant deserves, most first. Ordered so a sorted list leads with the
/// grants a reviewer must not miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Risk {
    /// Hands the cage something that is hard to take back: a credential's new destination, a
    /// writable host path, an unfiltered network, a syscall back.
    High,
    /// Opens a named hole whose cost is written beside it.
    Notable,
    /// A grant worth seeing, with no shape that calls for more.
    Info,
}

/// One thing the approval grants that the configuration before it did not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Grant {
    /// The app overlays the grant belongs to, by name, or none for the baseline every launch gets.
    pub(crate) apps: Vec<String>,
    /// The configuration field, as the config spells it: `network`, `secret`, `binds`, …
    pub(crate) field: &'static str,
    /// What is granted, as the policy displays it: a rule, a path, a port, a key.
    pub(crate) what: String,
    pub(crate) risk: Risk,
    /// Why it carries that risk, in a few words, each trait it shows comma-separated. Empty when the
    /// grant is plain.
    pub(crate) why: String,
}

/// Ports a database, cache or search engine listens on by default. A heuristic: a rule naming one
/// probably reaches a service that was not meant to face the cage.
const SERVICE_PORTS: [u16; 6] = [3306, 5432, 6379, 9200, 11211, 27017];

/// The first port of the ephemeral range, past which a port rarely carries a public service.
const EPHEMERAL_FROM: u16 = 49152;

/// How many of the apps that stop on one refusal it names before it counts the others.
const STOPPED_NAMED: usize = 5;

/// The launch refusals `after` carries that `before` did not, the configuration's own and each
/// app's, in the words a launch prints them: an app's with its name before it. Counted rather than
/// compared as sets, so a refusal standing twice after a write and once before it is one more. One
/// that stops several apps, a rule they share or a bundle they use, is said once, with the first of
/// them and how many others; two of one app in the same words, of two entries wrong alike, are two.
///
/// A write the gate admits can still stop a launch through another file: a profile that starts
/// using a bundle whose `deny` entries have no table to land in, or a bundle that gains one an app
/// without a table relies on. Only a load of the configuration the write is read with sees it, so
/// the verb that wrote names it rather than leave it to the launch it stops. An approval stops one
/// the same way, when what it lets apply is what is refused.
pub(crate) fn refusals_introduced(before: &Resolved, after: &Resolved) -> Vec<String> {
    let mut out = notes_beyond(after.refusals.clone(), before.refusals.clone());
    let mut stopped: Vec<(String, Vec<String>)> = Vec::new();
    let mut known: HashMap<(String, usize), usize> = HashMap::new();
    for (name, app) in &after.apps {
        let had = before
            .apps
            .get(name)
            .map(|app| app.refusals.clone())
            .unwrap_or_default();
        let mut alike: HashMap<String, usize> = HashMap::new();
        for why in notes_beyond(app.refusals.clone(), had) {
            let nth = alike.entry(why.clone()).or_default();
            *nth += 1;
            let at = *known.entry((why, *nth)).or_insert_with_key(|(why, _)| {
                stopped.push((why.clone(), Vec::new()));
                stopped.len() - 1
            });
            stopped[at].1.push(format!("`{name}`"));
        }
    }
    out.extend(stopped.into_iter().map(|(why, names)| {
        let apps = if names.len() == 1 { "app" } else { "apps" };
        let named = crate::diag::first_named(&names, STOPPED_NAMED);
        format!("{apps} {named}: {why}")
    }));
    out
}

/// What a file just written changes of a launch besides what it grants, for the verb that wrote it
/// to name: the configuration `before` the write and `after` it, compared.
#[derive(Default)]
pub(crate) struct Introduced {
    /// What a launch now stops on ([`refusals_introduced`]).
    pub(crate) stops: Vec<String>,
    /// The load's warning for each credential, task or broker it now leaves out, or leaves out for
    /// another reason ([`LeftOut`]).
    left_out: Vec<String>,
}

impl Introduced {
    /// What `after` holds of it that `before` did not.
    ///
    /// What leaves one out may be in another file than the one written, or in none: the header a
    /// `[secret.defaults]` gives, the scheme an installed plugin claims. The write gate reads one
    /// file and refuses nothing for it, so only a load of the whole configuration tells.
    pub(crate) fn between(before: &Resolved, after: &Resolved) -> Self {
        let of = |warnings: &[String]| -> Vec<String> {
            let left_out = warnings.iter().filter(|w| LeftOut::read(w).is_some());
            left_out.cloned().collect()
        };
        let beyond = |now: &[String], had: &[String]| notes_beyond(of(now), of(had));
        let mut left_out = beyond(&after.warnings, &before.warnings);
        for (name, app) in &after.apps {
            let had = before.apps.get(name).map(|app| app.warnings.as_slice());
            let of_app = beyond(&app.warnings, had.unwrap_or_default());
            left_out.extend(of_app.iter().map(|why| format!("app `{name}`: {why}")));
        }
        Introduced {
            stops: refusals_introduced(before, after),
            left_out,
        }
    }

    /// The warnings of what is now left out, less those the verb's own notes of the file, `said`,
    /// already give.
    pub(crate) fn left_out_beyond(&self, said: &[String]) -> Vec<String> {
        let unsaid = self.left_out.iter().filter(|warning| {
            let out = LeftOut::read(warning);
            !out.is_some_and(|out| said.iter().any(|note| out.is_in(note)))
        });
        unsaid.map(|w| crate::diag::visible(w)).collect()
    }
}

/// One thing the load leaves out that a launch may need the credential of, read off the warning it
/// gives: a secret ([`super::secrets::secret_left_out`]), a task
/// ([`super::tasks::task_left_out`]), or a broker it does not start
/// ([`super::broker_secret_unread`], [`super::broker_without_socket`]).
#[derive(Debug, PartialEq)]
struct LeftOut<'a> {
    /// Its name: the secret's host, the task's or the broker's.
    name: &'a str,
    /// Why, in the words of the load.
    why: &'a str,
}

impl<'a> LeftOut<'a> {
    /// What `warning` names, or `None` for one that is about something else.
    fn read(warning: &'a str) -> Option<Self> {
        for opening in ["ignoring secret for `", "ignoring task `"] {
            if let Some((_, rest)) = warning.split_once(opening) {
                let (name, why) = rest.split_once("` — ")?;
                return Some(LeftOut { name, why });
            }
        }
        let (_, rest) = warning.split_once("`[broker.")?;
        let (name, rest) = rest.split_once(']')?;
        rest.ends_with("the broker is not started")
            .then(|| LeftOut {
                name,
                why: rest.strip_prefix(" secret`: ").unwrap_or(rest),
            })
    }

    /// Whether `note`, one a verb prints of the file it wrote, says the same: in the words of the
    /// load, or as the fault the write gate refuses the file for, which writes the name as a segment
    /// of a key (`task.t.cmd`, `secret."a.test"`).
    fn is_in(&self, note: &str) -> bool {
        match LeftOut::read(note) {
            Some(out) => out == *self,
            None => {
                let segment = |(at, name): (usize, &str)| {
                    note[..at].ends_with(['.', '"'])
                        && note[at + name.len()..].starts_with(['.', '"', '`'])
                };
                note.contains(self.why) && note.match_indices(self.name).any(segment)
            }
        }
    }
}

/// What `after` grants that `before` did not, for the baseline and for every app overlay `after`
/// declares, ordered by risk.
///
/// An app's grants are computed on the app as it launches — the baseline with the overlay folded on
/// — and those the baseline already lists are left out, so a grant is named once, where it lands,
/// with every app it lands in: a project may declare any number of them over the same rules. One
/// that weighs more under the app, a rule to a host its own credential goes to, is not the one
/// the baseline lists, though it is written the same.
pub(crate) fn grants(before: Resolved, after: Resolved) -> Vec<Grant> {
    let mut out = Vec::new();
    delta(&before, &after, None, &mut out);
    let baseline: HashSet<Grant> = out.iter().cloned().collect();
    let mut of_apps: HashMap<Grant, Vec<String>> = HashMap::new();
    let ((was_alone, was_apps, _), (now_alone, now_apps, _)) =
        (before.taken_apart(), after.taken_apart());
    let listed = ListedRules::of(&was_alone, &now_alone);
    let weighed = RefCell::default();
    let mut held = held_back(&was_alone, &now_alone, &[]);
    let mut verbs = HashSet::new();
    for (name, app) in &now_apps {
        let old = was_apps.get(name);
        let mut was = was_alone.clone();
        match (old, &mut was.network) {
            (Some(old), _) => was.merge_app(old.clone()),
            // One that was not there is set against the project's own policy, as an app reads it: a
            // rule it inherits from there is only held to its verbs, which opens nothing. What
            // `[apps.network]` adds for the apps is beyond that policy, and named with each.
            (None, NetworkPolicy::Allowlist(policy)) => {
                policy.apply_default_methods(&super::builtin_app_default_methods());
            }
            (None, _) => {}
        }
        let mut now = now_alone.clone();
        now.merge_app(app.clone());
        let mut own = Vec::new();
        let folded = Folded {
            onto: (&was_alone, &now_alone),
            listed: &listed,
            weighed: &weighed,
        };
        delta(&was, &now, Some(&folded), &mut own);
        app_grants(old, app, &mut own);
        // The credential the app gains is named by its line, so the baseline's has nothing to add.
        if !held.is_empty() {
            let (had, gets) = (by_header(&was.secrets), by_header(&now.secrets));
            held.retain(|(secret, _)| {
                found(&had, secret) == Some(secret) || found(&gets, secret) != Some(secret)
            });
        }
        let of_app = held_back(&was, &now, &now_alone.declared_secrets);
        own.extend(of_app.into_iter().map(|(_, line)| line));
        if let NetworkPolicy::Allowlist(policy) = &now.network {
            verbs.insert(policy.unscoped_methods().clone());
        }
        for granted in own.into_iter().filter(|g| !baseline.contains(g)) {
            let apps = of_apps.entry(granted).or_default();
            if apps.last() != Some(name) {
                apps.push(name.clone());
            }
        }
    }
    out.extend(held.into_iter().map(|(_, line)| line));
    out.extend(shared_rules(&was_alone, &now_alone, &of_apps, &verbs));
    out.extend((of_apps.into_iter()).map(|(granted, apps)| Grant { apps, ..granted }));
    sort_grants(&mut out);
    out
}

/// The credentials `after` declares that its network keeps from the cage, `none` and `shared`
/// having no proxy to inject one, each with its line, less those `before` declared alike and those
/// of `listed`, which are named elsewhere.
///
/// The approval is what grants one: `--net deny`, or an app whose own network filters, injects it
/// with no question asked again.
fn held_back<'a>(
    before: &'a Resolved,
    after: &'a Resolved,
    listed: &[super::HeaderSecret],
) -> Vec<(&'a super::HeaderSecret, Grant)> {
    let mode = match after.network {
        NetworkPolicy::Allowlist(_) => return Vec::new(),
        NetworkPolicy::Isolated => "none",
        NetworkPolicy::Shared => "shared",
    };
    let listed = by_header(listed);
    let opened = credentials_opened(&before.declared_secrets, &after.declared_secrets);
    let opened = opened.filter(|opened| found(&listed, opened.secret) != Some(opened.secret));
    let line = |opened: OpenedCredential<'a>| {
        let why = match opened.why {
            NEW_CREDENTIAL => "a credential",
            why => why,
        };
        let why = format!("{why}, not injected while the network is `{mode}`");
        let line = grant("secret", opened.what, opened.risk, &why);
        (opened.secret, line)
    };
    opened.map(line).collect()
}

/// What the rules of `[apps.network]` grant that none of `of_apps`, the lines of the project's
/// apps, says: no app takes them, or each held it already. They stand for every app launched from
/// the project, one that is imported later among them, with no question asked again.
///
/// `verbs` are those an app of the project reads a rule for that names none, which its line shows.
fn shared_rules(
    before: &Resolved,
    after: &Resolved,
    of_apps: &HashMap<Grant, Vec<String>>,
    verbs: &HashSet<Methods>,
) -> Vec<Grant> {
    let (was, now) = (&before.apps_network.rules, &after.apps_network.rules);
    let named = of_apps.keys().filter(|line| line.field == "network");
    let named: HashSet<&str> = named.map(|line| line.what.as_str()).collect();
    let mut out = Vec::new();
    let mut tell = |what: String, risk: Risk, why: &str| {
        out.push(grant("apps.network", what, risk, why));
    };
    let added = |why: &str| {
        let to = "added to the rules of any app launched from here";
        let why = [why, to].into_iter().filter(|why| !why.is_empty());
        why.collect::<Vec<_>>().join(", ")
    };
    for opened in opened_rules(Some(was), now, &after.declared_secrets) {
        let rule = opened.rule;
        let under = |methods: &Methods| {
            let methods = methods.clone();
            let rule = Rule {
                methods,
                ..rule.clone()
            };
            named.contains(allow_line(&rule).as_str())
        };
        let unscoped = rule.methods == Methods::Unspecified;
        if under(&rule.methods) || (unscoped && verbs.iter().any(under)) {
            continue;
        }
        let (what, risk, why) = opened.line();
        tell(what, risk, &added(&why));
    }
    for setting in now.settings_opened_from(was) {
        if !named.contains(setting.what.as_str()) {
            let risk = setting_risk(&setting);
            tell(setting.what, risk, &added(setting.why));
        }
    }
    for rule in rules_absent_from(was.deny_rules(), now.deny_rules()) {
        let (what, risk, why) = lifted_line(rule);
        if !named.contains(what.as_str()) {
            tell(what, risk, &format!("{why} for any app launched from here"));
        }
    }
    out
}

/// The grants of `app` over `old`, the app of that name before it, that folding it onto the
/// baseline does not carry: the command, what is appended to it, and where its home is keyed.
///
/// The destructuring is exhaustive for the reason [`delta`]'s is. A field named `_` is one
/// [`Resolved::merge_app`] folds, so [`delta`] compares it, or grants nothing: a provenance, a note,
/// a refusal, or what the fold reads and does not keep.
fn app_grants(old: Option<&super::ResolvedApp>, app: &super::ResolvedApp, out: &mut Vec<Grant>) {
    let super::ResolvedApp {
        cmd,
        contract,
        home_scope,
        provisions: _,
        env: _,
        binds: _,
        bind_sources: _,
        packages: _,
        accepts_fresh_releases: _,
        open: _,
        service: _,
        network: _,
        proc: _,
        notify: _,
        gui: _,
        gpu: _,
        allow_insecure_http: _,
        audio: _,
        dbus: _,
        limits: _,
        seccomp: _,
        devices: _,
        ssh_agent: _,
        ssh_agent_confirm: _,
        fs: _,
        forward: _,
        secrets: _,
        tasks: _,
        default_methods: _,
        cmd_origin: _,
        network_origin: _,
        proc_origin: _,
        notify_origin: _,
        gui_origin: _,
        gpu_origin: _,
        allow_insecure_http_origin: _,
        audio_origin: _,
        dbus_origin: _,
        limits_origin: _,
        forward_origin: _,
        seccomp_origin: _,
        devices_origin: _,
        fs_origin: _,
        ssh_agent_origin: _,
        home_scope_origin: _,
        warnings: _,
        left_out: _,
        refusals: _,
    } = app;
    let mut push = |field, what, risk, why| out.push(grant(field, what, risk, why));
    if old.is_none_or(|old| old.cmd != *cmd) && !cmd.is_empty() {
        let why = "the command the app runs";
        push("cmd", cmd.join(" "), Risk::Info, why);
    }
    if let Some(contract) = contract
        && old.is_none_or(|old| old.contract.as_ref() != Some(contract))
    {
        let why = "added to the command the app runs";
        push("contract", contract.appended(), Risk::Info, why);
    }
    // An app the approval declares has no home of its own to open.
    let shared = super::AppHomeScope::Global;
    if *home_scope == shared && old.is_some_and(|old| old.home_scope != shared) {
        push(
            "home_scope",
            "global".into(),
            Risk::Notable,
            "the home every project's launch of the app writes to",
        );
    }
}

/// A [`Grant`] built from its parts, of the baseline until [`grants`] names the apps it is of.
fn grant(field: &'static str, what: String, risk: Risk, why: &str) -> Grant {
    Grant {
        apps: Vec::new(),
        field,
        what,
        risk,
        why: why.to_string(),
    }
}

/// The entries of `list` that `beside` holds no equal of, in their order.
///
/// They are looked up rather than searched for: a project fills these lists as it likes, and each
/// is compared once for every app it declares.
fn absent_from<'a, T: Eq + Hash>(
    list: &'a [T],
    beside: &'a [T],
) -> impl Iterator<Item = &'a T> + use<'a, T> {
    let held: HashSet<&T> = beside.iter().collect();
    list.iter().filter(move |entry| !held.contains(entry))
}

/// [`absent_from`] for rules, looked up by what they are compared by.
pub(super) fn rules_absent_from<'a>(
    rules: &'a [Rule],
    beside: &'a [Rule],
) -> impl Iterator<Item = &'a Rule> + use<'a> {
    // Two policies that hold one list between them, as an app's and the baseline's it is laid over.
    let (rules, beside) = match std::ptr::eq(rules, beside) {
        true => Default::default(),
        false => (rules, beside),
    };
    let held: HashSet<_> = beside.iter().map(Rule::identity).collect();
    rules
        .iter()
        .filter(move |rule| !held.contains(&rule.identity()))
}

/// `list` by the key each entry is told by, the first of those that share one.
fn first_by<'a, T, K: Eq + Hash>(
    list: impl IntoIterator<Item = &'a T>,
    key: impl Fn(&'a T) -> K,
) -> HashMap<K, &'a T> {
    let mut by = HashMap::new();
    for entry in list {
        by.entry(key(entry)).or_insert(entry);
    }
    by
}

/// The two baselines the app of two compared configurations is folded onto.
///
/// What the baselines grant is listed already ([`grants`]), so where the app keeps the lists of both
/// as they are, a comparison that reads every pair of their entries is not made again for it.
struct Folded<'a> {
    onto: (&'a Resolved, &'a Resolved),
    /// The `allow` rules the baseline's own grants name.
    listed: &'a ListedRules<'a>,
    /// The last lines [`Self::opens`] came to, one app after another being laid over the same lists.
    weighed: &'a RefCell<Option<Weighed>>,
}

/// The lines of the `allow` rules one policy opens over another with these credentials. Both are
/// held, so that neither list goes while it is told by where it is.
struct Weighed {
    before: EgressPolicy,
    after: EgressPolicy,
    secrets: Vec<super::HeaderSecret>,
    lines: Rc<[RuleLine]>,
}

/// What opens a rule, how much it weighs and why.
type RuleLine = (String, Risk, String);

impl Folded<'_> {
    /// The lines of the `allow` rules `after` opens over `before` that none of the baseline's says,
    /// read once for the apps in a row that hold the same two lists, beside the same reservations
    /// and credentials.
    fn opens(
        &self,
        before: &EgressPolicy,
        after: &EgressPolicy,
        secrets: &[super::HeaderSecret],
    ) -> Rc<[RuleLine]> {
        let same = |one: &EgressPolicy, other: &EgressPolicy| {
            std::ptr::eq(one.allow_rules(), other.allow_rules())
        };
        let mut weighed = self.weighed.borrow_mut();
        let known = weighed.as_ref().filter(|known| {
            same(&known.before, before)
                && same(&known.after, after)
                && known.after.reserved() == after.reserved()
                && known.secrets == secrets
        });
        if let Some(known) = known {
            return known.lines.clone();
        }
        let opened = opened_rules(Some(before), after, secrets);
        let opened = opened.filter(|opened| !self.listed.say(opened));
        let lines: Rc<[RuleLine]> = opened.map(OpenedRule::line).collect();
        *weighed = Some(Weighed {
            before: before.clone(),
            after: after.clone(),
            secrets: secrets.to_vec(),
            lines: lines.clone(),
        });
        lines
    }
}

/// The hosts credentials are injected for, to tell which rules reach one.
pub(crate) struct CredentialHosts<'a> {
    named: HashSet<&'a str>,
    /// Each of them and every domain above it, which a `*.domain` rule reaches it from.
    under: HashSet<&'a str>,
}

impl<'a> CredentialHosts<'a> {
    pub(crate) fn of(secrets: &'a [super::HeaderSecret]) -> Self {
        let hosts = secrets
            .iter()
            .filter_map(|secret| secret.to.concrete_host());
        let named: HashSet<&str> = hosts.collect();
        let under = named.iter().flat_map(|host| domains_over(host));
        CredentialHosts {
            under: under.collect(),
            named,
        }
    }

    /// Whether `rule` reaches one of them by name: names it, or is a `*.domain` it falls under.
    fn reached_by(&self, rule: &Rule) -> bool {
        match &rule.kind {
            RuleKind::Host(host, _) | RuleKind::Url { host, .. } => {
                self.named.contains(host.as_str())
            }
            RuleKind::Subdomain(domain, _) => self.under.contains(domain.as_str()),
            RuleKind::Ip(..) | RuleKind::Regex { .. } => false,
        }
    }
}

/// An `allow` rule one policy holds and the one before it did not, as the review weighs it.
struct OpenedRule<'a> {
    rule: &'a Rule,
    risk: Risk,
    why: String,
}

impl OpenedRule<'_> {
    fn line(self) -> RuleLine {
        (allow_line(self.rule), self.risk, self.why)
    }
}

/// How the review writes an `allow` rule that opens.
fn allow_line(rule: &Rule) -> String {
    format!("allow {rule}")
}

/// How it writes a `deny` rule that is gone, with its weight and why.
fn lifted_line(rule: &Rule) -> (String, Risk, &'static str) {
    (format!("deny {rule}"), Risk::Notable, "a refusal is lifted")
}

/// How much a setting of the network that opens weighs.
fn setting_risk(setting: &crate::allowlist::OpenedSetting) -> Risk {
    match setting.widens {
        true => Risk::Notable,
        false => Risk::Info,
    }
}

/// The `allow` rules of `after` that `before` did not hold, less the built-in self-equip set, which
/// is every policy's.
fn opened_rules<'a>(
    before: Option<&'a EgressPolicy>,
    after: &'a EgressPolicy,
    secrets: &'a [super::HeaderSecret],
) -> impl Iterator<Item = OpenedRule<'a>> + use<'a> {
    let had = before.map(EgressPolicy::allow_rules).unwrap_or_default();
    let reserved = first_by(after.reserved(), |r| r.rule().kind.identity());
    let credentials = CredentialHosts::of(secrets);
    rules_absent_from(after.allow_rules(), had)
        .filter(|rule| !rule.builtin)
        .map(move |rule| {
            let reserved = reserved.get(&rule.kind.identity()).copied();
            let (risk, why) = rule_traits(rule, reserved, &credentials);
            let why = why.join(", ");
            OpenedRule { rule, risk, why }
        })
}

/// The `allow` rules the grants of the baseline name, for an app that inherits one to be told from
/// an app that opens one.
///
/// An app is launched with every baseline rule that names no verb narrowed to its own
/// `default_methods`, so the rule it holds is another rule, and one the baseline's line already
/// grants more than.
struct ListedRules<'a>(HashMap<(KindIdentity<'a>, Layer), Vec<OpenedRule<'a>>>);

impl<'a> ListedRules<'a> {
    fn of(before: &'a Resolved, after: &'a Resolved) -> Self {
        let mut listed: HashMap<_, Vec<_>> = HashMap::new();
        if let Some((was, now)) = compared_policies(&before.network, &after.network) {
            for opened in opened_rules(was, now, &after.secrets) {
                let destination = Self::destination(opened.rule);
                listed.entry(destination).or_default().push(opened);
            }
        }
        ListedRules(listed)
    }

    /// What `rule` opens, whatever the verbs: a destination, on one plane.
    fn destination(rule: &Rule) -> (KindIdentity<'_>, Layer) {
        (rule.kind.identity(), rule.layer)
    }

    /// Whether a line of the baseline says what the one of `opened` would: the same destination on
    /// the same plane, for every verb it admits, with the same mark and the same reasons. A rule
    /// the baseline holds and does not name is not one of them, and neither is one that weighs
    /// more under the app, whose credentials or reservations are its own.
    fn say(&self, opened: &OpenedRule) -> bool {
        let destination = Self::destination(opened.rule);
        self.0.get(&destination).is_some_and(|listed| {
            listed.iter().any(|line| {
                line.rule.methods.take_in(&opened.rule.methods)
                    && (line.risk, &line.why) == (opened.risk, &opened.why)
            })
        })
    }
}

/// The grants of one resolution over another, field by field.
///
/// The destructuring is exhaustive on purpose: a field added to [`Resolved`] fails to compile here
/// until it is classified, so a new security field cannot reach a launch without the review naming
/// it. A field named `_` was weighed and grants nothing: it is free, a display affordance, the
/// global layer's alone, or I/O the pure resolution leaves empty.
fn delta(before: &Resolved, after: &Resolved, folded: Option<&Folded>, out: &mut Vec<Grant>) {
    let Resolved {
        env,
        env_layer: _,
        binds,
        bind_layer: _,
        bind_sources: _,
        packages,
        accepts_fresh_releases,
        apps_share_install_pools,
        apps_share_install_pools_origin: _,
        apps_read_project_pool,
        apps_read_project_pool_origin: _,
        // Each entry is already in the policy of every app it reaches, so [`grants`] names it with
        // those apps, and one that reaches none by itself ([`shared_rules`]).
        apps_network: _,
        apps_network_origin: _,
        plugin,
        open,
        service,
        provisions,
        nixpkgs_global: _,
        mise_engine: _,
        nixpkgs_project,
        // Set by the invoker for one launch, never by a file whose approval is asked for.
        nixpkgs_override: _,
        mise: _,
        mise_ignored: _,
        mise_files,
        network,
        network_origin: _,
        net_groups: _,
        egress_stats,
        egress_stats_origin: _,
        proc,
        proc_origin: _,
        notify,
        notify_origin: _,
        gui,
        gui_origin: _,
        distro,
        distro_run,
        distro_auth,
        distro_origin: _,
        timezone: _,
        timezone_origin: _,
        gpu,
        gpu_origin: _,
        allow_insecure_http,
        allow_insecure_http_origin: _,
        audio,
        audio_origin: _,
        dbus,
        dbus_origin: _,
        forward,
        forward_origin: _,
        limits,
        limits_origin: _,
        seccomp,
        seccomp_origin: _,
        devices,
        devices_origin: _,
        fs,
        fs_origin: _,
        ssh_agent,
        ssh_agent_origin: _,
        brokers,
        ssh_agent_confirm,
        ssh_agent_confirm_origin: _,
        redact_min_len,
        redact_min_len_origin: _,
        observe_record,
        observe_record_origin: _,
        secrets,
        // Those the network keeps from the cage are named beside this ([`held_back`]).
        declared_secrets: _,
        tasks,
        apps: _,
        warnings: _,
        refusals: _,
    } = after;
    let mut push = |field: &'static str, what: String, risk: Risk, why: &str| {
        out.push(grant(field, what, risk, why))
    };

    // The value is left to the diff, since a proxy's may carry a password.
    for (name, _) in absent_from(env, &before.env) {
        let (risk, why) = env_risk(super::is_reserved_env_key(name));
        push("env", name.clone(), risk, why);
    }

    let bound = first_by(&before.binds, |bind| bind.path.as_path());
    for bind in binds {
        let was = bound.get(bind.path.as_path());
        let path = bind.path.display();
        match (was, bind.writable) {
            (None, true) => push(
                "binds",
                format!("{path} (rw)"),
                Risk::High,
                "writable from the cage",
            ),
            (None, false) => push(
                "binds",
                format!("{path} (ro)"),
                Risk::Notable,
                "readable from the cage",
            ),
            (Some(b), true) if !b.writable => push(
                "binds",
                format!("{path} (rw)"),
                Risk::High,
                "now writable from the cage",
            ),
            _ => {}
        }
    }

    // A package from an untrusted layer is carried with its verdict and never provisioned, so only
    // a trusted one is something the approval grants.
    let provisioned = |p: &&super::Package| p.state == crate::trust::TrustState::Trusted;
    let had: BTreeMap<&str, &super::Package> = before
        .packages
        .iter()
        .filter(provisioned)
        .map(|p| (p.name.as_str(), p))
        .collect();
    for package in packages.iter().filter(provisioned) {
        if let Some((risk, why)) = package_grant(had.get(package.name.as_str()).copied(), package) {
            push("packages", package.declared(), risk, &why);
        }
    }
    for name in absent_from(mise_files, &before.mise_files) {
        push(
            "mise_files",
            name.clone(),
            Risk::Notable,
            "the tools and variables it declares, and what it has mise run, become the project's",
        );
    }
    let ranked = files_in_both(mise_files, &before.mise_files);
    if ranked != files_in_both(&before.mise_files, mise_files) {
        push(
            "mise_files",
            ranked.join(", "),
            Risk::Info,
            "read in another order, where the later one wins",
        );
    }
    for name in absent_from(accepts_fresh_releases, &before.accepts_fresh_releases) {
        push(
            "accepts_fresh_releases",
            name.clone(),
            Risk::Notable,
            "installs a release with no cooling-off delay",
        );
    }
    if *apps_share_install_pools && !before.apps_share_install_pools {
        push(
            "[apps] share_install_pools",
            "true".into(),
            Risk::Notable,
            "one app can place a program another runs",
        );
    }
    if *apps_read_project_pool && !before.apps_read_project_pool {
        push(
            "[apps] read_project_pool",
            "true".into(),
            Risk::Notable,
            "the project's `sbx run` shell can place a program its apps run",
        );
    }
    for (name, settings) in plugin {
        if before.plugin.get(name) != Some(settings) {
            push(
                "plugin",
                name.clone(),
                Risk::Info,
                "resolver plugin settings",
            );
        }
    }
    for (scheme, handler) in open {
        if before.open.get(scheme) != Some(handler) {
            push(
                "open",
                scheme.clone(),
                Risk::Notable,
                "decides what runs when a link is opened",
            );
        }
    }
    for (name, spec) in service {
        if before.service.get(name) != Some(spec) {
            push(
                "service",
                name.clone(),
                Risk::Notable,
                "runs at every launch",
            );
        }
    }
    for step in absent_from(provisions, &before.provisions) {
        push(
            "provision",
            format!("{} ({})", step.argv.join(" "), step.bundle),
            Risk::Info,
            "an install step of that bundle, run in the cage before the app",
        );
    }
    if nixpkgs_project.is_some() && *nixpkgs_project != before.nixpkgs_project {
        let source = nixpkgs_project.clone().unwrap_or_default();
        push(
            "nixpkgs",
            source,
            Risk::Info,
            "the source the project's tools are built from",
        );
    }

    network_grants(&before.network, network, folded, secrets, &mut push);

    if !*egress_stats && before.egress_stats {
        push(
            "network",
            "stats = false".into(),
            Risk::Notable,
            "egress counters off",
        );
    }
    if !folded.is_some_and(|Folded { onto, .. }| onto.0.proc == before.proc && onto.1.proc == *proc)
    {
        proc_grants(&before.proc, proc, &mut push);
    }
    if *notify != before.notify {
        push(
            "notify",
            "changed".into(),
            Risk::Info,
            "which refusals and questions are announced",
        );
    }
    if gui_rank(*gui) > gui_rank(before.gui) {
        let what = match gui {
            GuiPolicy::Wayland => "wayland",
            GuiPolicy::Offscreen => "offscreen",
            GuiPolicy::None => "none",
        };
        push("gui", what.into(), Risk::Notable, "display access");
    }
    if (distro, distro_run, distro_auth)
        != (&before.distro, &before.distro_run, &before.distro_auth)
        && let Some(locator) = distro
    {
        push(
            "distro",
            locator.clone(),
            Risk::Info,
            "the userland every program comes from",
        );
    }
    for (on, was, field, why) in [
        (
            *gpu,
            before.gpu,
            "gpu",
            "render node and the /sys device tree",
        ),
        (
            *audio,
            before.audio,
            "audio",
            "microphone and every playback stream",
        ),
        (*dbus, before.dbus, "dbus", "an in-cage desktop portal"),
        (
            *allow_insecure_http,
            before.allow_insecure_http,
            "allow_insecure_http",
            "packages may arrive over plaintext http",
        ),
    ] {
        if on && !was {
            push(field, "true".into(), Risk::Notable, why);
        }
    }
    for port in absent_from(forward, &before.forward) {
        push(
            "forward",
            port.to_string(),
            Risk::Notable,
            "host loopback port, reachable by every local user",
        );
    }
    for (name, now, was) in [
        (
            "memory_high",
            &limits.memory_high,
            &before.limits.memory_high,
        ),
        ("memory_max", &limits.memory_max, &before.limits.memory_max),
        ("tasks_max", &limits.tasks_max, &before.limits.tasks_max),
    ] {
        if now == was {
            continue;
        }
        match now {
            Some(value) => push(
                "limits",
                format!("{name} = {value}"),
                Risk::Notable,
                "resource limit changed",
            ),
            None => push(
                "limits",
                format!("{name} no longer set"),
                Risk::Notable,
                "back to the built-in limit",
            ),
        }
    }
    let lifted = before.seccomp.tokens();
    for token in seccomp.tokens() {
        if !lifted.contains(&token) {
            push("seccomp", token, Risk::High, "syscall re-permitted");
        }
    }
    for device in absent_from(devices, &before.devices) {
        push(
            "devices",
            device.display().to_string(),
            Risk::Notable,
            "host device",
        );
    }
    let denied: HashSet<&String> = fs.deny.iter().collect();
    for (was, now, list) in [
        (&before.fs.deny, &fs.deny, "deny"),
        (&before.fs.readonly, &fs.readonly, "readonly"),
        (&before.fs.scan, &fs.scan, "scan"),
    ] {
        for entry in absent_from(was, now) {
            // A read-only path that is now denied is closed further.
            if list == "readonly" && denied.contains(entry) {
                continue;
            }
            push(
                "fs",
                format!("{list} {entry}"),
                Risk::Notable,
                "a closed path reopens",
            );
        }
    }
    // Read only where something was scanned already: a first `scan` closes files whatever its reach.
    if !before.fs.scan.is_empty() && fs.scan_window() < before.fs.scan_window() {
        push(
            "fs",
            format!("scan reads {} KiB of a file", fs.scan_window() / 1024),
            Risk::Notable,
            "a secret further in is no longer looked for",
        );
    }
    if fs.git_writable == Some(true) && before.fs.git_writable != Some(true) {
        push(
            "fs",
            "git_writable = true".into(),
            Risk::Notable,
            "git hooks writable",
        );
    }
    for key in absent_from(ssh_agent, &before.ssh_agent) {
        push(
            "ssh_agent",
            key.clone(),
            Risk::High,
            "a key the cage can sign with",
        );
    }
    if !*ssh_agent_confirm && before.ssh_agent_confirm {
        push(
            "ssh_agent",
            "confirm = false".into(),
            Risk::Notable,
            "signatures no longer confirmed",
        );
    }
    for broker in brokers {
        if !before.brokers.contains(broker) {
            push(
                "broker",
                broker.name.clone(),
                Risk::Notable,
                "a plugin holds a host connection",
            );
        }
    }
    if redact_min_len > &before.redact_min_len {
        push(
            "redact",
            format!("min_len = {redact_min_len}"),
            Risk::Notable,
            "shorter credentials leave the redaction",
        );
    }
    if *observe_record != before.observe_record {
        push(
            "observe",
            format!("record = {observe_record}"),
            Risk::Info,
            "session record",
        );
    }
    for opened in credentials_opened(&before.secrets, secrets) {
        push("secret", opened.what, opened.risk, opened.why);
    }
    let declared = first_by(&before.tasks, |task| task.name.as_str());
    for task in tasks {
        if declared.get(task.name.as_str()) != Some(&task) {
            push(
                "task",
                task.name.clone(),
                Risk::Notable,
                &what_it_does(task),
            );
        }
    }
}

/// What the review says of a declared operation: the program it starts, the credentials that go
/// with it, those its command reads and those its own proxy writes, and the interpreters it may
/// run.
fn what_it_does(task: &super::TaskSpec) -> String {
    let named = |names: Vec<String>| crate::diag::first_named(&names, OPTIONS_NAMED);
    let mut said = "a declared operation".to_string();
    match (task.project_program(), task.cmd.first()) {
        (Some(program), _) => said += &format!(", runs a file of the project (`{program}`)"),
        (None, Some(program)) => said += &format!(", runs `{program}`"),
        (None, None) => {}
    }
    if !task.secrets.is_empty() {
        let read = task.secrets.iter().map(|held| format!("`{}`", held.var));
        said += &format!(", reads a credential in {}", named(read.collect()));
    }
    if !task.injections.is_empty() {
        let mut to: Vec<String> = task.injections.iter().map(|s| s.to.to_string()).collect();
        to.sort();
        to.dedup();
        said += &format!(", sends a credential to {}", named(to));
    }
    let open: Vec<String> = super::tasks::interpreters_of(task)
        .iter()
        .map(|name| format!("`{name}`"))
        .collect();
    if !open.is_empty() {
        said += &format!(", may run an interpreter ({})", open.join(", "));
    }
    said
}

/// Why a credential no layer declared before is named.
const NEW_CREDENTIAL: &str = "a credential is injected here";

/// A credential one list holds that the one before it did not, or not alike, as the review says it.
struct OpenedCredential<'a> {
    secret: &'a super::HeaderSecret,
    what: String,
    risk: Risk,
    why: &'static str,
}

/// What each credential writes: a header, folded as the wire compares them, sent to a target.
type Written<'a> = (RuleIdentity<'a>, Vec<u8>);

/// Each header `secret` writes, with where it goes.
fn written(secret: &super::HeaderSecret) -> impl Iterator<Item = Written<'_>> {
    let folded = |header| Vec::from_iter(crate::sandbox::folded_header_name(header));
    let headers = super::HeaderSecret::headers(secret).into_iter();
    headers.map(move |header| (secret.to.identity(), folded(header)))
}

/// `secrets` by each header one writes, for [`found`].
fn by_header(secrets: &[super::HeaderSecret]) -> HashMap<Written<'_>, &super::HeaderSecret> {
    let each = secrets.iter();
    each.flat_map(|secret| written(secret).map(move |header| (header, secret)))
        .collect()
}

/// The credential of `among` that stands where `secret` would.
///
/// One target may carry several credentials, each in headers of its own, so what one changes is
/// one it shares a header with. No two of a configuration share one
/// ([`super::secrets::upsert_secret`]), so a credential that did not change is found by any of its
/// headers, and so is one whose programs alone did.
fn found<'a>(
    among: &HashMap<Written<'a>, &'a super::HeaderSecret>,
    secret: &super::HeaderSecret,
) -> Option<&'a super::HeaderSecret> {
    written(secret).find_map(|header| among.get(&header).copied())
}

/// The credentials of `after` that `before` did not hold, or held otherwise, one held for fewer
/// programs aside: that opens nothing.
fn credentials_opened<'a>(
    before: &'a [super::HeaderSecret],
    after: &'a [super::HeaderSecret],
) -> impl Iterator<Item = OpenedCredential<'a>> {
    let had = by_header(before);
    after.iter().filter_map(move |secret| {
        let named = format!("{} ({})", secret.to, secret.header);
        let (what, risk, why) = match found(&had, secret) {
            Some(was) if was == secret => return None,
            None => (named, Risk::High, NEW_CREDENTIAL),
            Some(was) => match by_change(was, secret) {
                Some(ByChange::Narrowed) => return None,
                Some(ByChange::Widened(what, risk, why)) => (format!("{named} {what}"), risk, why),
                None => (named, Risk::High, "credential source or shape changed"),
            },
        };
        Some(OpenedCredential {
            secret,
            what,
            risk,
            why,
        })
    })
}

/// The mise files of `list` that are in `beside` too, in the order mise reads them: as `list` has
/// them, those of a `conf.d` directory before the others, which mise ranks above them.
fn files_in_both<'a>(list: &'a [String], beside: &[String]) -> Vec<&'a str> {
    let both = list.iter().filter(|name| beside.contains(name));
    let mut both: Vec<&str> = both.map(String::as_str).collect();
    both.sort_by_key(|name| !crate::trust::in_conf_d(name));
    both
}

/// How many of the nixpkgs attributes a package is built against its line names before it counts the
/// rest: its table may list as many as the config holds.
const LIBS_NAMED: usize = 5;

/// Why `package` is something new to approve over `had`, the one approved under its name, and how
/// much it is flagged, or `None` where the two are the same. The destructuring is exhaustive for
/// the reason [`delta`] gives.
fn package_grant(had: Option<&super::Package>, package: &super::Package) -> Option<(Risk, String)> {
    let super::Package {
        name: _,
        backend,
        state: _,
        libs,
        main,
    } = package;
    let Some(had) = had.filter(|had| had.backend == *backend) else {
        let (risk, why) = match backend {
            _ if backend.resolve_command().is_some() => (
                Risk::Notable,
                "fetched from the address a command of its own prints",
            ),
            super::Backend::Flake(_) => (Risk::Notable, "built as the flake it names says"),
            super::Backend::FlakeInline { .. } => {
                (Risk::Notable, "built as the flake it is written as says")
            }
            _ => (Risk::Info, "built or fetched for the cage"),
        };
        return Some((risk, why.to_string()));
    };
    let mut changed = Vec::new();
    if had.main != *main {
        changed.push(match main.as_str() {
            "" => "no longer says which file in the artefact is the program".to_string(),
            main => format!("`{main}` is now the program inside the artefact"),
        });
    }
    if had.libs != *libs {
        changed.push(match crate::diag::first_named(libs, LIBS_NAMED) {
            none if none.is_empty() => {
                "the build no longer patches against extra nixpkgs attributes".to_string()
            }
            named => format!("the build now patches against {named}"),
        });
    }
    (!changed.is_empty()).then(|| (Risk::Info, changed.join(", ")))
}

/// A thing a project's mise files declare, as a review names it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum MisePart {
    /// A tool of `[tools]`, by its token.
    Tool(String),
    /// A variable of `[env]`.
    Env(String),
    /// A directive of `[env]`, by its dotted name: `env._.source`.
    Directive(String),
    /// Any other key of the file.
    Section(String),
}

/// The keys of a mise file that have nothing loaded or run until someone in the cage asks mise to
/// run a task. Any other is marked, one this list does not know included.
const MISE_ON_REQUEST: [&str; 5] = [
    "min_version",
    "redactions",
    "task_config",
    "task_templates",
    "tasks",
];

/// How many of the things a project's mise files declare are named under one explanation before the
/// rest is counted: the files may hold as many as their size allows.
const MISE_NAMED: usize = 50;

/// Why a declaration that holds a command is marked ([`runs_a_command`]).
const BY_A_COMMAND: &str = "worked out by a command the project's mise file has run";

/// How many options of a tool its line names before it counts the rest, and how many versions.
const OPTIONS_NAMED: usize = 5;

/// Why a variable that chooses the files mise reads is marked: sbx holds the cage's own mise to the
/// files the trust covers ([`crate::sandbox::MISE_FILE_ENV_KEYS`]), and what that mise starts gets
/// the `[env]` of those files, another mise included.
const BY_ANOTHER_FILE: &str = "has a mise started by mise read files no approval covers";

/// What the mise files among `inputs` declare, each part with every declaration of it, as written,
/// in the order mise ranks the files ([`crate::trust::by_precedence`]). A file that does not parse
/// declares nothing here.
fn mise_parts(inputs: &crate::trust::TrustInputs) -> BTreeMap<MisePart, Vec<toml::Value>> {
    let mut parts: BTreeMap<MisePart, Vec<toml::Value>> = BTreeMap::new();
    let mut declare = |part, value| parts.entry(part).or_default().push(value);
    for (name, bytes) in crate::trust::by_precedence(inputs) {
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        if name == crate::trust::TOOL_VERSIONS_NAME {
            for line in text.lines() {
                let mut words = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                if let Some(tool) = words.next() {
                    let versions = words.map(|word| toml::Value::String(word.to_string()));
                    declare(
                        MisePart::Tool(tool.to_string()),
                        toml::Value::Array(versions.collect()),
                    );
                }
            }
            continue;
        }
        for (key, value) in text.parse::<toml::Table>().unwrap_or_default() {
            match (key.as_str(), value) {
                ("tools", toml::Value::Table(tools)) => {
                    for (tool, spec) in tools {
                        declare(MisePart::Tool(tool), spec);
                    }
                }
                ("env", toml::Value::Table(env)) => declare_env(env, &mut declare),
                ("env", toml::Value::Array(tables)) if tables.iter().all(toml::Value::is_table) => {
                    for table in tables {
                        if let toml::Value::Table(env) = table {
                            declare_env(env, &mut declare);
                        }
                    }
                }
                (_, value) => declare(MisePart::Section(key), value),
            }
        }
    }
    parts
}

/// The variables and the directives of one `[env]` table. mise reads its directives under `_`, and
/// under `mise` as well.
fn declare_env(env: toml::Table, declare: &mut impl FnMut(MisePart, toml::Value)) {
    for (name, value) in env {
        match (name.as_str(), value) {
            ("_" | "mise", toml::Value::Table(directives)) => {
                for (directive, value) in directives {
                    declare(
                        MisePart::Directive(format!("env.{name}.{directive}")),
                        value,
                    );
                }
            }
            (_, value) => declare(MisePart::Env(name), value),
        }
    }
}

/// The options of a tool's `spec`: the keys of its table beside the version, those of each version
/// where it asks for several.
fn tool_options(spec: &toml::Value) -> BTreeSet<&str> {
    match spec {
        toml::Value::Table(spec) => {
            let options = spec.keys().map(String::as_str);
            options.filter(|key| *key != "version").collect()
        }
        toml::Value::Array(specs) => specs.iter().flat_map(tool_options).collect(),
        _ => BTreeSet::new(),
    }
}

/// The versions a tool's `spec` asks for, in its order.
fn tool_versions(spec: &toml::Value) -> Vec<&str> {
    match spec {
        toml::Value::String(version) => vec![version],
        toml::Value::Table(spec) => spec
            .get("version")
            .and_then(toml::Value::as_str)
            .into_iter()
            .collect(),
        toml::Value::Array(specs) => specs.iter().flat_map(tool_versions).collect(),
        _ => Vec::new(),
    }
}

/// Whether a declaration holds a template that runs a command: mise evaluates one wherever it reads
/// the file, for a variable another declaration covers as well.
fn runs_a_command(value: &toml::Value) -> bool {
    match value {
        toml::Value::String(text) => {
            ["{{", "{%"].iter().any(|open| text.contains(open)) && text.contains("exec")
        }
        toml::Value::Array(values) => values.iter().any(runs_a_command),
        toml::Value::Table(values) => values.values().any(runs_a_command),
        _ => false,
    }
}

/// What the project's mise files declare in `after` that `before` did not, or declared otherwise: a
/// tool, a variable or a directive of `[env]`, any other section. `None` is the first approval, over
/// a project whose mise files no launch honors yet.
///
/// Nothing here runs mise, whose templates run commands, over contents nobody approved. So what is
/// compared is every declaration of a name as the files write it, and not the value mise makes of
/// them: a declaration a file of a higher rank covers is named too when it changes, and one that
/// stops being covered is. A name declared nowhere any more is nothing to approve.
///
/// The tools are read through the parser provisioning uses
/// ([`parse_nix_tools`](crate::sandbox::nixhub::parse_nix_tools)), so the version a line gives is the
/// one sbx installs, the first of those declared. Any other that is new is named after it, since it
/// can be all that changed. The sops files the inputs also carry are skipped. A file that does not
/// parse is a grant of its own, since what it declares is unknown rather than nothing.
pub(crate) fn mise_grants(
    before: Option<&crate::trust::TrustInputs>,
    after: &crate::trust::TrustInputs,
) -> Vec<Grant> {
    let mise = |inputs: &crate::trust::TrustInputs| -> crate::trust::TrustInputs {
        let files = inputs.iter();
        files
            .filter(|(name, _)| !name.starts_with(crate::trust::SOPS_TAG_PREFIX))
            .cloned()
            .collect()
    };
    let had = before
        .map(|before| mise_parts(&mise(before)))
        .unwrap_or_default();
    let after = mise(after);
    let now = mise_parts(&after);
    let changed = |part: &MisePart| now.get(part).filter(|specs| had.get(part) != Some(specs));

    let declared = crate::sandbox::nixhub::parse_nix_tools(&after);
    let nix = (declared.nix.iter()).map(|t| (format!("nix:{}", t.pkg), &t.version));
    let others = (declared.non_nix.iter()).map(|t| (t.token.clone(), &t.version));
    let mut told = Vec::new();
    for (token, version) in nix.chain(others) {
        let mut tool = format!("{token}@{version}");
        let part = MisePart::Tool(token);
        let Some(specs) = changed(&part) else {
            continue;
        };
        let known = had.get(&part).into_iter().flatten();
        let mut told_of: BTreeSet<&str> = known.flat_map(tool_versions).collect();
        told_of.insert(version);
        let others: Vec<&str> = (specs.iter().flat_map(tool_versions))
            .filter(|other| !other.is_empty() && told_of.insert(other))
            .collect();
        if !others.is_empty() {
            let others = crate::diag::first_named(&others, OPTIONS_NAMED);
            tool.push_str(&format!(", also {others}"));
        }
        let options: Vec<&str> = specs
            .first()
            .map(tool_options)
            .into_iter()
            .flatten()
            .collect();
        told.push(if !options.is_empty() {
            let options = crate::diag::first_named(&options, OPTIONS_NAMED);
            (
                format!("{tool} ({options})"),
                Risk::Notable,
                "installed for the cage, with options that say what its install fetches and runs",
            )
        } else if specs.iter().any(runs_a_command) {
            (tool, Risk::Notable, BY_A_COMMAND)
        } else {
            (tool, Risk::Info, "installed for the cage")
        });
    }
    for token in declared.malformed {
        if changed(&MisePart::Tool(token.clone())).is_some() {
            told.push((token, Risk::Notable, "a tool sbx cannot resolve"));
        }
    }
    for part in now.keys().filter(|part| changed(part).is_some()) {
        told.push(match part {
            MisePart::Tool(_) => continue,
            MisePart::Env(name) if crate::sandbox::MISE_FILE_ENV_KEYS.contains(&name.as_str()) => {
                (format!("env.{name}"), Risk::Notable, BY_ANOTHER_FILE)
            }
            MisePart::Env(name) => {
                let (risk, why) = match env_risk(super::is_reserved_env_key(name)) {
                    (Risk::Info, _) if now[part].iter().any(runs_a_command) => {
                        (Risk::Notable, BY_A_COMMAND)
                    }
                    weighed => weighed,
                };
                (format!("env.{name}"), risk, why)
            }
            MisePart::Directive(name) => (
                name.clone(),
                Risk::Notable,
                "has mise read a file, run a script or search a directory for the environment",
            ),
            MisePart::Section(name) if MISE_ON_REQUEST.contains(&name.as_str()) => (
                name.clone(),
                Risk::Info,
                "read by the cage's mise, which runs nothing of it unasked",
            ),
            MisePart::Section(name) => (
                name.clone(),
                Risk::Notable,
                "can change what the cage's mise loads, runs or sets",
            ),
        });
    }
    let unknown = "what this file declares is unknown";
    let unparsed = declared.unparsed.into_iter();
    told.extend(unparsed.map(|file| (file, Risk::Notable, unknown)));

    let mut of_why: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for (what, risk, why) in &told {
        let count = of_why.entry(why).or_default();
        *count += 1;
        if *count <= MISE_NAMED {
            out.push(grant("mise", what.clone(), *risk, why));
        }
    }
    for (why, count) in of_why {
        if let Some(more @ 1..) = count.checked_sub(MISE_NAMED) {
            let risk =
                (told.iter().find(|told| told.2 == why)).map_or(Risk::Notable, |told| told.1);
            out.push(grant("mise", format!("… and {more} more"), risk, why));
        }
    }
    out
}

/// The sops files `after` covers that `before` did not, or held with other contents. The host's
/// `sops` decrypts one, and its metadata says which keys it asks for and where, so an approval is
/// given on both. `None` is the first approval.
pub(crate) fn sops_grants(
    before: Option<&crate::trust::TrustInputs>,
    after: &crate::trust::TrustInputs,
) -> Vec<Grant> {
    let held = |tag: &str| {
        let mut files = before.into_iter().flatten();
        files.find(|(name, _)| name == tag).map(|(_, bytes)| bytes)
    };
    let files = after.iter();
    let sops = files.filter_map(|(tag, bytes)| {
        let path = tag.strip_prefix(crate::trust::SOPS_TAG_PREFIX)?;
        let why = match held(tag) {
            Some(was) if was == bytes => return None,
            Some(_) => {
                "its values, or the keys its metadata has the host's sops ask for, are not the \
                 approved ones"
            }
            None => "the host's sops decrypts it, with the keys its metadata names",
        };
        Some(grant("sops", path.to_string(), Risk::Notable, why))
    });
    sops.collect()
}

/// Whether two contents of the files a trust covers beside the config declare the same: the same
/// parts of the mise files ([`mise_parts`]), none of which is unread, and the same sops files.
pub(crate) fn covers_the_same(
    before: &crate::trust::TrustInputs,
    after: &crate::trust::TrustInputs,
) -> bool {
    let split = |inputs: &crate::trust::TrustInputs| {
        let files = inputs.iter().cloned();
        files.partition::<crate::trust::TrustInputs, _>(|(name, _)| {
            name.starts_with(crate::trust::SOPS_TAG_PREFIX)
        })
    };
    let ((sops, mise), (sops_now, mise_now)) = (split(before), split(after));
    let unread = |mise| {
        !crate::sandbox::nixhub::parse_nix_tools(mise)
            .unparsed
            .is_empty()
    };
    sops == sops_now
        && (mise == mise_now
            || !unread(&mise) && !unread(&mise_now) && mise_parts(&mise) == mise_parts(&mise_now))
}

/// How a variable the cage is given is weighed, and why: `steers` for one that chooses what a
/// program loads or runs.
fn env_risk(steers: bool) -> (Risk, &'static str) {
    if steers {
        (
            Risk::Notable,
            "can change what the cage's programs load, run or reach",
        )
    } else {
        (Risk::Info, "set in the cage's environment")
    }
}

/// Order grants most serious first, then baseline before apps, then by field and what, and drop
/// a grant listed twice. The one order every list of grants is shown in.
///
/// Lists of apps are told apart by their first name and their length before anything else, since
/// each grant of a review may hold the name of every app of the project.
pub(crate) fn sort_grants(grants: &mut Vec<Grant>) {
    fn key(g: &Grant) -> (Risk, Option<&String>, usize, &str, &str, &str) {
        let (first, count) = (g.apps.first(), g.apps.len());
        (g.risk, first, count, g.field, &g.what, &g.why)
    }
    grants.sort_by(|a, b| key(a).cmp(&key(b)));
    grants.dedup();
}

/// The grants of one network posture over another. Only a widening is a grant: moving to
/// `isolated`, or off `shared`, takes reach away.
fn network_grants(
    before: &NetworkPolicy,
    after: &NetworkPolicy,
    folded: Option<&Folded>,
    secrets: &[super::HeaderSecret],
    push: &mut impl FnMut(&'static str, String, Risk, &str),
) {
    match (before, after) {
        (NetworkPolicy::Shared, _) | (_, NetworkPolicy::Isolated) => {}
        (_, NetworkPolicy::Shared) => push(
            "network",
            "shared".into(),
            Risk::High,
            "the host network, unfiltered",
        ),
        (NetworkPolicy::Isolated, NetworkPolicy::Allowlist(now)) => {
            // `allow` opens more than the built-in set, and `policy_grants` says it.
            let opened = match now.default_action() {
                DefaultAction::Allow => None,
                DefaultAction::Deny => Some(("deny", "")),
                DefaultAction::Ask => Some(("ask", " and what you admit")),
            };
            if let Some((mode, more)) = opened {
                push(
                    "network",
                    format!("mode = {mode}"),
                    Risk::Notable,
                    &format!(
                        "a network where there was none, reaching the built-in self-equip set{more}"
                    ),
                );
            }
        }
        (NetworkPolicy::Allowlist(_), NetworkPolicy::Allowlist(_)) => {}
    }
    if let Some((was, now)) = compared_policies(before, after) {
        policy_grants(was, now, folded, secrets, push);
    }
}

/// The two egress policies the grants of one posture over another are read off, the first `None`
/// where there was no egress at all; or `None` where a posture that filters nothing says it all.
fn compared_policies<'a>(
    before: &'a NetworkPolicy,
    after: &'a NetworkPolicy,
) -> Option<(Option<&'a EgressPolicy>, &'a EgressPolicy)> {
    match (before, after) {
        (NetworkPolicy::Isolated, NetworkPolicy::Allowlist(now)) => Some((None, now)),
        (NetworkPolicy::Allowlist(was), NetworkPolicy::Allowlist(now)) => Some((Some(was), now)),
        _ => None,
    }
}

/// The grants of one egress policy over another (`None`: over no egress at all). The built-in
/// self-equip set is every policy's, so its rules are not listed: it is something an approval
/// grants only over no egress at all, which [`network_grants`] says in one line.
fn policy_grants(
    before: Option<&EgressPolicy>,
    after: &EgressPolicy,
    folded: Option<&Folded>,
    secrets: &[super::HeaderSecret],
    push: &mut impl FnMut(&'static str, String, Risk, &str),
) {
    let was_open = before.is_some_and(|b| b.default_action() == DefaultAction::Allow);
    if after.default_action() == DefaultAction::Allow && !was_open {
        push(
            "network",
            "mode = allow".into(),
            Risk::High,
            "everything not denied is reachable",
        );
    }
    let opened = match (folded, before) {
        (Some(folded), Some(before)) => folded.opens(before, after, secrets),
        _ => {
            let said = |opened: &OpenedRule| folded.is_some_and(|folded| folded.listed.say(opened));
            let opened = opened_rules(before, after, secrets).filter(|opened| !said(opened));
            opened.map(OpenedRule::line).collect()
        }
    };
    for (what, risk, why) in opened.iter() {
        push("network", what.clone(), *risk, why);
    }
    let none = EgressPolicy::default();
    for setting in after.settings_opened_from(before.unwrap_or(&none)) {
        let risk = setting_risk(&setting);
        push("network", setting.what, risk, setting.why);
    }
    if let Some(before) = before {
        let baselines = folded
            .and_then(|Folded { onto, .. }| compared_policies(&onto.0.network, &onto.1.network));
        // The same two lists as the baseline's lift the refusals its own lines name.
        let named = baselines.is_some_and(|(was, now)| {
            was.is_some_and(|was| std::ptr::eq(was.deny_rules(), before.deny_rules()))
                && std::ptr::eq(now.deny_rules(), after.deny_rules())
        });
        let lifted = (!named).then(|| rules_absent_from(before.deny_rules(), after.deny_rules()));
        for rule in lifted.into_iter().flatten() {
            let (what, risk, why) = lifted_line(rule);
            push("network", what, risk, why);
        }
        if before.reserved().is_empty() {
            return;
        }
        if let Some((Some(was), now)) = baselines
            && reserve_alike(was, before)
            && reserve_alike(now, after)
        {
            return;
        }
        let reserved = first_by(after.reserved(), |r| r.rule().kind.identity());
        // What still reaches a destination once its reservation is lifted: a posture that does not
        // refuse by default (`allow` admits it, `ask` lets a person admit any program), or an
        // `allow` rule, the built-in self-equip set's included, reaching some of it for any verb,
        // path or plane.
        let builtin = LazyCell::new(crate::sandbox::builtin_allow_rules);
        let still_reached = |was: &Reservation| {
            after.default_action() != DefaultAction::Deny
                || after
                    .allow_rules()
                    .iter()
                    .chain(builtin.iter())
                    .any(|r| was.opened_by(r))
        };
        for was in before.reserved() {
            let rule = was.rule();
            match reserved.get(&rule.kind.identity()) {
                // Lifted while the destination is still reached: that part opens to everyone.
                // Lifted with its destination closed, it grants nothing.
                None if still_reached(was) => push(
                    "network",
                    format!("reserve {rule}"),
                    Risk::High,
                    "a destination reserved for named programs opens to every program",
                ),
                None => {}
                Some(now) => {
                    let added: Vec<&str> = now
                        .by()
                        .iter()
                        .filter(|p| !was.by().contains(p))
                        .map(String::as_str)
                        .collect();
                    if !added.is_empty() {
                        push(
                            "network",
                            format!("reserve {rule} by {}", added.join(", ")),
                            Risk::Notable,
                            "more programs may reach a reserved destination",
                        );
                    }
                }
            }
        }
    }
}

/// Whether two policies answer alike for every reservation lifted or kept: they hold the same ones,
/// refuse the same by default, and allow the same destinations. The verbs are not read, since an
/// app's `default_methods` rewrites those of the rules it inherits.
fn reserve_alike(one: &EgressPolicy, other: &EgressPolicy) -> bool {
    one.default_action() == other.default_action()
        && one.reserved() == other.reserved()
        && one.allow_rules().len() == other.allow_rules().len()
        && (one.allow_rules().iter().zip(other.allow_rules())).all(|(a, b)| a.kind == b.kind)
}

/// How a credential changed when only the programs it is held for did.
enum ByChange {
    /// Held for fewer programs, or refusing the others where it let them through: nothing opens.
    Narrowed,
    /// Held for more programs, or letting the others through: what changed, and how far.
    Widened(String, Risk, &'static str),
}

/// The change from `was` to `now` when nothing but `by` and `by_other` differ, or `None` when
/// anything else did.
fn by_change(was: &super::HeaderSecret, now: &super::HeaderSecret) -> Option<ByChange> {
    let only_by = super::HeaderSecret {
        by: was.by.clone(),
        by_other: was.by_other,
        ..now.clone()
    } == *was;
    if !only_by {
        return None;
    }
    let added: Vec<&str> = now
        .by
        .iter()
        .filter(|p| !was.by.contains(p))
        .map(String::as_str)
        .collect();
    Some(if !was.by.is_empty() && now.by.is_empty() {
        ByChange::Widened(
            "by removed".to_string(),
            Risk::High,
            "the credential goes to every program",
        )
    } else if !was.by.is_empty() && !added.is_empty() {
        ByChange::Widened(
            format!("by {}", added.join(", ")),
            Risk::High,
            "the credential goes to more programs",
        )
    } else if was.by_other == crate::config::ByOther::Deny
        && now.by_other == crate::config::ByOther::Bare
        && !now.by.is_empty()
    {
        ByChange::Widened(
            "by_other = bare".to_string(),
            Risk::Notable,
            "other programs reach the host without the credential instead of being refused",
        )
    } else {
        ByChange::Narrowed
    })
}

/// The reservation of `policy` whose destination is `rule`'s, compared by host and port alone: an
/// app's `default_methods` rewrites the method set of the `allow` rule a reservation added, never
/// the destination, and a reservation covers its destination on every plane.
pub(crate) fn reservation_of<'a>(policy: &'a EgressPolicy, rule: &Rule) -> Option<&'a Reservation> {
    policy
        .reserved()
        .iter()
        .find(|r| r.rule().kind == rule.kind)
}

/// The risk of one `allow` rule and what a reader of it is told: every trait that earns the risk,
/// then the programs `reserved`, the reservation of its destination ([`reservation_of`]), keeps it
/// to, rather than leave them to be found under `[network.reserve]`.
pub(crate) fn rule_traits(
    rule: &Rule,
    reserved: Option<&Reservation>,
    credentials: &CredentialHosts,
) -> (Risk, Vec<String>) {
    let (risk, traits) = rule_risk(rule, credentials);
    let only = reserved.map(|r| format!("only for {}", r.by().join(", ")));
    let why = traits.into_iter().map(str::to_string).chain(only);
    (risk, why.collect())
}

/// The risk of one newly allowed egress rule and every trait that earns it, most serious first: a
/// rule can be a raw splice to a private address on a database port, and a reviewer reading only
/// the first would not know the other two.
fn rule_risk(rule: &Rule, credentials: &CredentialHosts) -> (Risk, Vec<&'static str>) {
    let mut traits: Vec<(Risk, &'static str)> = Vec::new();
    let every_host = rule.opens_every_host();
    if every_host {
        traits.push((Risk::High, "matches every host"));
    }
    if credentials.reached_by(rule) {
        traits.push((Risk::High, "widens what an injected credential can do"));
    }
    match rule.layer {
        Layer::L4 => traits.push((Risk::Notable, "raw TCP, not inspected")),
        Layer::L7Clear => traits.push((Risk::Notable, "cleartext HTTP")),
        Layer::L7 => {}
    }
    let ports = match &rule.kind {
        RuleKind::Regex { .. } => {
            if !every_host {
                traits.push((Risk::Notable, "a regex over the whole URL"));
            }
            None
        }
        RuleKind::Subdomain(_, ports) => {
            traits.push((Risk::Notable, "every subdomain"));
            Some(ports)
        }
        RuleKind::Ip(ip, ports) => {
            if matches!(
                ip_refusal(*ip, "", None),
                Some(AddrRefusal::PrivateWithoutExactHost)
            ) {
                traits.push((Risk::Notable, "a private address"));
            }
            Some(ports)
        }
        RuleKind::Host(_, ports) | RuleKind::Url { ports, .. } => Some(ports),
    };
    if ports.is_some_and(reaches_service_port) {
        traits.push((Risk::Notable, "a port an internal service listens on"));
    }
    let risk = traits
        .iter()
        .map(|(risk, _)| *risk)
        .min()
        .unwrap_or(Risk::Info);
    (risk, traits.into_iter().map(|(_, why)| why).collect())
}

/// Whether a port set admits any port past [`EPHEMERAL_FROM`] or any of [`SERVICE_PORTS`].
fn reaches_service_port(ports: &Ports) -> bool {
    match ports {
        Ports::Any => true,
        Ports::Ranges(ranges) => ranges.iter().any(|&(lo, hi)| {
            hi >= EPHEMERAL_FROM || SERVICE_PORTS.iter().any(|p| (lo..=hi).contains(p))
        }),
    }
}

/// The grants of one process posture over another: a mode that enforces less, a program no longer
/// refused, or one that now runs without being asked about.
fn proc_grants(
    before: &ProcPolicy,
    after: &ProcPolicy,
    push: &mut impl FnMut(&'static str, String, Risk, &str),
) {
    if proc_rank(after.mode) < proc_rank(before.mode) {
        push(
            "proc",
            format!("mode = {}", after.mode.as_str()),
            Risk::Notable,
            "process enforcement loosened",
        );
    }
    // One kept as it is needs no look at the others, which are read for a wider one.
    for rule in absent_from(&before.deny, &after.deny) {
        if !after.still_denies(rule) {
            push(
                "proc",
                format!("deny {}", rule.as_str()),
                Risk::Notable,
                "may now run",
            );
        }
    }
    if matches!(after.mode, ProcMode::Ask | ProcMode::Confine) {
        for rule in absent_from(&after.allow, &before.allow) {
            push(
                "proc",
                format!("allow {}", rule.as_str()),
                Risk::Info,
                "runs without asking",
            );
        }
    }
}

/// How much a process mode enforces, least first.
fn proc_rank(mode: ProcMode) -> u8 {
    match mode {
        ProcMode::Off => 0,
        ProcMode::Observe => 1,
        ProcMode::Enforce => 2,
        ProcMode::Ask => 3,
        ProcMode::Confine => 4,
    }
}

/// How much of the host display a GUI posture exposes, least first.
fn gui_rank(gui: GuiPolicy) -> u8 {
    match gui {
        GuiPolicy::None => 0,
        GuiPolicy::Offscreen => 1,
        GuiPolicy::Wayland => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the load leaves out is read off the warning its own constructors word, the name and the
    /// reason apart, and nothing else is taken for one. A warning a verb's note of the file gives
    /// already is not given again, whichever app it is said of, and one about another name or for
    /// another reason is; one that quotes a name holding a line break is written on one line.
    #[test]
    fn what_the_load_leaves_out_is_read_off_its_own_warnings() {
        use crate::config::{broker_secret_unread, broker_without_socket};
        use crate::config::{secrets::secret_left_out, tasks::task_left_out};
        let unread = "names no `socket`";
        for (warning, name, why) in [
            (
                secret_left_out("sbx.toml", "a.test", "w — x"),
                "a.test",
                "w — x",
            ),
            (task_left_out("bundle `b`", "t", "w"), "t", "w"),
            (
                broker_secret_unread("b", "w"),
                "b",
                "w — the broker is not started",
            ),
        ] {
            assert_eq!(LeftOut::read(&warning), Some(LeftOut { name, why }));
        }
        let socketless = broker_without_socket("b");
        let out = LeftOut::read(&socketless).expect("a broker left out");
        assert!(out.name == "b" && out.why.contains(unread), "{out:?}");
        for other in [
            "sbx.toml: ignoring unknown key `gpuu`",
            "`[broker.b]` is ignored in a project",
        ] {
            assert_eq!(LeftOut::read(other), None, "{other}");
        }
        let beyond = |left_out: &[String], said: &[&str]| {
            let introduced = Introduced {
                stops: Vec::new(),
                left_out: left_out.to_vec(),
            };
            let said: Vec<String> = said.iter().map(|s| (*s).to_string()).collect();
            introduced.left_out_beyond(&said)
        };
        let two = ["t", "tt"].map(|name| task_left_out("sbx.toml", name, "w"));
        assert_eq!(beyond(&two, &[]), two);
        assert_eq!(
            beyond(&two, &["/c/sbx.toml: ignoring task `tt` — w"]),
            two[..1]
        );
        assert_eq!(beyond(&two, &["/c/sbx.toml: ignoring task `t` — v"]), two);
        let refused = "/c/sbx.toml is refused as it stands (`task.t.cmd`: w — the loader drops it)";
        assert_eq!(beyond(&two, &[refused]), two[1..]);
        for other in [
            "`task.tt.cmd`: w",
            "`a.task`: w",
            "`task.t.cmd`: v",
            "a t: w",
        ] {
            let refused = format!("/c/sbx.toml is refused as it stands ({other})");
            assert_eq!(beyond(&two[..1], &[&refused]), two[..1], "{other}");
        }
        let dotted = [broker_secret_unread("a.b", "w")];
        let refused = "/c/sbx.toml is refused as it stands \
                       (`broker.\"a.b\".secret`: w — the broker is not started)";
        assert_eq!(beyond(&dotted, &[refused]), [""; 0]);
        assert_eq!(beyond(&dotted, &[&refused.replace("a.b", "b")]), dotted);
        let wild = [secret_left_out("sbx.toml", "*.test", "w")];
        let refused = "/c/sbx.toml is refused as it stands (`secret.\"*.test\"`: w)";
        assert_eq!(beyond(&wild, &[refused]), Vec::<String>::new());
        let of_apps = ["a", "b"].map(|app| format!("app `{app}`: {}", two[0]));
        let said = "/c/b.toml: ignoring task `t` — w";
        assert_eq!(beyond(&of_apps, &[said]), Vec::<String>::new());
        let broken = [task_left_out("sbx.toml", "a\nb", "w")];
        assert!(!beyond(&broken, &[])[0].contains('\n'));
    }
    use crate::config::schema::{self, RawConfig};
    use crate::plugins::PluginRegistry;
    use crate::trust::TrustState;

    /// One project layer over an empty global config, under `state`.
    fn resolved(toml: &str, state: TrustState) -> Resolved {
        let raw = schema::parse_layer(toml.as_bytes(), &mut Vec::new()).expect("a valid layer");
        super::super::resolve(
            RawConfig::default(),
            Some((raw, state)),
            &PluginRegistry::default(),
        )
    }

    /// Thousands of apps are read one by one, without a copy of the whole table for each.
    #[test]
    fn the_apps_are_compared_without_a_copy_of_them_all_for_each() {
        let text: String = (0..4000)
            .map(|i| format!("[app.a{i}]\ncmd = [\"x\"]\n"))
            .collect();
        let raw = toml::from_str::<RawConfig>(&text).expect("a valid layer");
        let resolved = super::super::resolve(
            Default::default(),
            Some((raw, TrustState::Trusted)),
            &PluginRegistry::default(),
        );
        let started = std::time::Instant::now();
        let named = grants(resolved.clone(), resolved);
        assert!(named.is_empty(), "{} named", named.len());
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    /// Every list a review compares, each with an entry that stays, one that changes, one that goes
    /// and one that comes, says what came and what changed, and of the lists that close something
    /// what went. An entry that stays is named by none.
    #[test]
    fn each_list_is_compared_entry_by_entry() {
        let secret = |header: &str, from: &str| {
            format!(
                "[[secret.\"s.test\"]]\nfrom = \"env://{from}\"\nheader = \"{header}\"\n\
                 type = \"raw\"\n"
            )
        };
        let before = format!(
            "devices.allow = [\"/dev/stay\", \"/dev/go\"]\nforward = [1001, 1002, \"1003:2003\"]\n\
             ssh_agent.allow = [\"stay\", \"go\"]\n\
             binds = [\"/stay\", \"/open\", {{ path = \"/shut\", mode = \"rw\" }}, \"/go\"]\n\
             [env]\nSTAY = \"1\"\nMOVE = \"1\"\nGO = \"1\"\n\
             [fs]\ndeny = [\"d-stay\", \"d-go\"]\nreadonly = [\"r-stay\", \"r-go\", \"r-shut\"]\n\
             [proc]\nmode = \"ask\"\nallow = [\"p-stay\", \"p-go\"]\n\
             deny = [\"n-stay\", \"n-go\", \"wide1\"]\n\
             [network]\nmode = \"deny\"\nallow = [\"stay.test\", \"go.test\", \"v.test\"]\n\
             deny = [\"x-stay.test\", \"x-go.test\"]\nmute = [\"m-stay.test\", \"m-go.test\"]\n\
             shared_credential = [[\"a.test\", \"b.test\", \"c.test\"], [\"g.test\", \"h.test\"]]\n\
             [network.reserve.\"k-stay.test\"]\nby = [\"curl\"]\n[network.reserve.\"k-more.test\"]\nby = [\"curl\"]\n\
             {}{}{}[task.stay]\ncmd = [\"x\"]\n[task.move]\ncmd = [\"x\"]\n[task.go]\ncmd = [\"x\"]\n",
            secret("X-Stay", "S"),
            secret("X-Move", "M"),
            secret("X-Go", "G"),
        );
        let after = format!(
            "devices.allow = [\"/dev/come\", \"/dev/stay\"]\nforward = [1004, \"1005:2003\", 1001]\n\
             ssh_agent.allow = [\"come\", \"stay\"]\n\
             binds = [\"/come\", \"/shut\", {{ path = \"/open\", mode = \"rw\" }}, \"/stay\"]\n\
             [env]\nCOME = \"1\"\nMOVE = \"2\"\nSTAY = \"1\"\n\
             [fs]\ndeny = [\"d-come\", \"d-stay\", \"r-shut\"]\nreadonly = [\"r-come\", \"r-stay\"]\n\
             [proc]\nmode = \"ask\"\nallow = [\"p-come\", \"p-stay\"]\n\
             deny = [\"n-come\", \"n-stay\", \"wide?\"]\n\
             [network]\nmode = \"deny\"\nallow = [\"come.test\", \"{{GET}} v.test\", \"stay.test\"]\n\
             deny = [\"x-come.test\", \"x-stay.test\"]\nmute = [\"m-come.test\", \"m-stay.test\"]\n\
             shared_credential = [[\"g.test\", \"h.test\"], [\"b.test\", \"a.test\"], [\"i.test\", \"j.test\"]]\n\
             [network.reserve.\"k-more.test\"]\nby = [\"curl\", \"wget\"]\n[network.reserve.\"k-stay.test\"]\nby = [\"curl\"]\n\
             {}{}{}[task.come]\ncmd = [\"x\"]\n[task.move]\ncmd = [\"y\"]\n[task.stay]\ncmd = [\"x\"]\n",
            secret("X-Come", "C"),
            secret("x_move", "N"),
            secret("X-Stay", "S"),
        );
        let named = over(&before, &after);
        let named: Vec<String> = (named.iter())
            .map(|g| format!("{:?} {} {} — {}", g.risk, g.field, g.what, g.why))
            .collect();
        let (injected, changed) = (
            "a credential is injected here",
            "credential source or shape changed",
        );
        let loopback = "host loopback port, reachable by every local user";
        let (closed, muted) = (
            "a closed path reopens",
            "its refusals are left out of `sbx net logs`",
        );
        let expected = [
            "High binds /open (rw) — now writable from the cage".to_string(),
            format!("High secret https://s.test (X-Come) — {injected}"),
            format!("High secret https://s.test (x_move) — {changed}"),
            "High ssh_agent come — a key the cage can sign with".into(),
            "Notable binds /come (ro) — readable from the cage".into(),
            "Notable devices /dev/come — host device".into(),
            format!("Notable forward 1004 — {loopback}"),
            format!("Notable forward 1005:2003 — {loopback}"),
            format!("Notable fs deny d-go — {closed}"),
            format!("Notable fs readonly r-go — {closed}"),
            "Notable network deny https://x-go.test — a refusal is lifted".into(),
            "Notable network reserve https://k-more.test by wget — more programs may reach a \
             reserved destination"
                .into(),
            "Notable network shared_credential i.test, j.test — a credential the cage signs in for \
             on one of them travels to the others"
                .into(),
            "Notable proc deny n-go — may now run".into(),
            "Notable task come — a declared operation, runs `x`".into(),
            "Notable task move — a declared operation, runs `y`".into(),
            "Info env COME — set in the cage's environment".into(),
            "Info env MOVE — set in the cage's environment".into(),
            "Info network allow https://come.test — ".into(),
            "Info network allow {GET} https://v.test — ".into(),
            format!("Info network mute https://m-come.test — {muted}"),
            "Info proc allow p-come — runs without asking".into(),
        ];
        assert_eq!(named, expected);
    }

    /// What an app's own lists open is named under it, whichever of the two sides has lists of its
    /// own: a refusal its table no longer carries, and a reservation lifted from a destination that
    /// its rules or its posture still reach.
    #[test]
    fn an_app_with_lists_of_its_own_is_weighed_on_them() {
        let enforce = |deny: &str| format!("proc.mode = \"enforce\"\nproc.deny = [{deny}]\n");
        let network = |mode: &str, allow: &str| {
            format!("network.mode = \"{mode}\"\nnetwork.allow = [{allow}]\n")
        };
        let of = |baseline: &str, own: &str| {
            format!("{baseline}[app.own]\ncmd = [\"x\"]\n{own}[app.plain]\ncmd = [\"x\"]\n")
        };
        let reserved = |at: &str| format!("[{at}network.reserve.\"r.test\"]\nby = [\"curl\"]\n");
        let (nc, both) = (enforce("\"nc\""), enforce("\"nc\", \"dd\""));
        let (a, every) = (network("deny", "\"a.test\""), network("deny", "\"*.test\""));
        let beside = network("deny", "\"*.test\", \"r.test\"");
        let (held, held_by_app) = (reserved(""), reserved("app.own."));
        let refusing = |deny: &str| format!("network.mode = \"deny\"\nnetwork.deny = [{deny}]\n");
        let (d, e) = (refusing("\"d.test\""), refusing("\"e.test\""));
        let lifted = [(Some("own"), "reserve https://r.test")];
        type Named<'a> = &'a [(Option<&'a str>, &'a str)];
        let cases: [(String, String, Named); 9] = [
            (
                of(&d, ""),
                of(&refusing(""), ""),
                &[(None, "deny https://d.test")],
            ),
            (
                of(&d, &e),
                of(&d, ""),
                &[(Some("own"), "deny https://e.test")],
            ),
            (
                of(&d, ""),
                of(&d, &e),
                &[(Some("own"), "deny https://d.test")],
            ),
            (of(&nc, ""), of(&enforce(""), ""), &[(None, "deny nc")]),
            (of(&nc, &both), of(&nc, &nc), &[(Some("own"), "deny dd")]),
            (
                of(&nc, ""),
                of(&nc, &enforce("\"dd\"")),
                &[(Some("own"), "deny nc")],
            ),
            (
                of(&format!("{a}{held}"), &format!("{every}{held_by_app}")),
                of(&a, &every),
                &lifted,
            ),
            (
                of(&beside, &format!("{every}{held_by_app}")),
                of(&beside, &beside),
                &lifted,
            ),
            (
                of(&format!("{a}{held}"), &format!("{a}{held_by_app}")),
                of(&a, &a.replace("deny", "ask")),
                &lifted,
            ),
        ];
        for (at, (before, after, expected)) in cases.into_iter().enumerate() {
            let got = over(&before, &after);
            let named: Vec<(Option<&str>, &str)> =
                (got.iter()).map(|g| (app_of(g), g.what.as_str())).collect();
            assert_eq!(named, expected, "case {at}");
        }
    }

    /// An app that was not there opens what it does beyond the project's own rules: those are only
    /// narrowed to its verbs, and no line names them. One that asks for other verbs, or adds a rule,
    /// opens that, and so does one that takes a rule `[apps.network]` gives to the apps alone. A
    /// credential of its own is a grant of its own, and the rule it goes by is no more open for it.
    #[test]
    fn a_new_app_opens_nothing_of_what_it_inherits() {
        let baseline = "[network]\nmode = \"deny\"\nallow = [\"k.test\", \"{*} w.test\"]\n";
        let of = |own: &str| {
            let after = format!("{baseline}[app.a]\ncmd = [\"x\"]\n{own}");
            let named = over(baseline, &after).into_iter();
            let named = named.filter(|grant| grant.field != "cmd");
            named
                .map(|grant| (grant.field, grant.what))
                .collect::<Vec<_>>()
        };
        let one = |field, what: &str| vec![(field, what.to_string())];
        assert_eq!(of(""), []);
        assert_eq!(
            of("[app.a.network]\nallow = [\"n.test\"]\n"),
            one("network", "allow {GET,HEAD} https://n.test")
        );
        assert_eq!(
            of("[app.a.network]\ndefault_methods = [\"POST\"]\n"),
            one("network", "allow {POST} https://k.test")
        );
        let secret = "[app.a.secret.\"k.test\"]\nfrom = \"env://K\"\ntype = \"raw\"\n\
                      header = \"X-Key\"\n";
        let named = of(secret);
        assert_eq!(named.len(), 1, "{named:?}");
        assert_eq!(named[0].0, "secret");
        let shared =
            format!("{baseline}[apps.network]\nallow = [\"s.test\"]\n[app.b]\ncmd = [\"x\"]\n");
        let mut named = over(&shared, &format!("{shared}[app.a]\ncmd = [\"x\"]\n"));
        named.retain(|grant| grant.field != "cmd");
        let named: Vec<_> = named.iter().map(|g| (&g.what[..], &g.apps[..])).collect();
        assert_eq!(
            named,
            [("allow {GET,HEAD} https://s.test", &["a".to_string()][..])]
        );
    }

    /// What an app opens is what it would alone, whatever the app read before it: those that hold the
    /// same `allow` list are told apart by their credentials, their reservations, the verbs their
    /// rules admit and the list they had.
    #[test]
    fn an_app_is_weighed_as_it_would_be_alone() {
        let network = |allow: &str| format!("[network]\nmode = \"deny\"\nallow = [{allow}]\n");
        let of = |name: &str, own: &str| {
            let table = |own: &str| own.replace("[.", &format!("[app.{name}."));
            format!("[app.{name}]\ncmd = [\"x\"]\n{}", table(own))
        };
        let had = "[.network]\nmode = \"deny\"\nallow = [\"h.test\"]\n";
        let secret =
            "[.secret.\"n.test\"]\nfrom = \"env://K\"\ntype = \"raw\"\nheader = \"X-Key\"\n";
        let reserve = "[.network.reserve.\"n.test\"]\nby = [\"curl\"]\n";
        let post = "[.network]\ndefault_methods = [\"POST\"]\n";
        let own = "[.network]\nmode = \"deny\"\nallow = [\"n.test\", \"z.test\"]\n";
        let apps = [
            ("a", "", ""),
            ("b", "", secret),
            ("c", "", ""),
            ("d", "", reserve),
            ("e", "", ""),
            ("f", had, ""),
            ("g", "", ""),
            ("h", "", post),
            ("i", "", own),
            ("j", had, ""),
        ];
        let (before, after) = (network("\"k.test\""), network("\"k.test\", \"n.test\""));
        type App<'a> = (&'a str, &'a str, &'a str);
        let review = |apps: &[App]| {
            let was: String = apps.iter().map(|app| of(app.0, app.1)).collect();
            let now: String = apps.iter().map(|app| of(app.0, app.2)).collect();
            over(&format!("{before}{was}"), &format!("{after}{now}"))
        };
        let named = |review: &[Grant], app: &str| -> Vec<(String, Risk, String)> {
            let of =
                |grant: &&Grant| grant.field == "network" && grant.apps.iter().any(|a| a == app);
            (review.iter().filter(of))
                .map(|grant| (grant.what.clone(), grant.risk, grant.why.clone()))
                .collect()
        };
        let together = review(&apps);
        for app in &apps {
            let alone = named(&review(&[*app]), app.0);
            assert_eq!(named(&together, app.0), alone, "{}", app.0);
            assert_eq!(alone.is_empty(), app.1 == app.2, "{}", app.0);
        }
    }

    /// What a long list opens or no longer refuses is read once for the apps that hold it as the
    /// baseline does, and not once for each.
    #[test]
    fn a_long_list_held_by_every_app_is_read_once() {
        const LONG: usize = 3_000;
        let apps: String = (0..300)
            .map(|i| format!("[app.a{i}]\ncmd = [\"x\"]\nnetwork.mute = [\"m{i}.test\"]\n"))
            .collect();
        let list =
            |name: &str| -> Vec<String> { (0..LONG).map(|i| format!("{name}{i}.test")).collect() };
        let network = |allow: &str, deny: &str| {
            let (allow, deny) = (list(allow), list(deny));
            format!("[network]\nmode = \"deny\"\nallow = {allow:?}\ndeny = {deny:?}\n")
        };
        let took = |apps: &str| {
            let of = |text: String| resolved(&text, TrustState::Trusted);
            let before = of(network("a", "d"));
            let after = of(format!("{}{apps}", network("b", "e")));
            let (named, took) = crate::testutil::time_of_this_thread(|| grants(before, after));
            let rules = (named.iter()).filter(|grant| {
                ["allow ", "deny "]
                    .iter()
                    .any(|of| grant.what.starts_with(of))
            });
            assert_eq!(rules.count(), 2 * LONG);
            took
        };
        let (alone, shared) = (took(""), took(&apps));
        assert!(
            shared < alone * 20,
            "{alone:?} alone, {shared:?} with 300 apps"
        );
    }

    /// What every pair of entries is read for is read once for the apps that keep the baseline's
    /// lists, and not once for each.
    #[test]
    fn a_policy_kept_by_every_app_is_weighed_once() {
        let apps: String = (0..500)
            .map(|i| format!("[app.a{i}]\ncmd = [\"x\"]\n"))
            .collect();
        let list = |shape: &str| -> Vec<String> {
            let entries = (0..700).map(|i| shape.replace('#', &i.to_string()));
            entries.collect()
        };
        let reserved = list("[network.reserve.\"r#.test\"]\nby = [\"curl\"]\n").concat();
        let before = resolved(
            &format!(
                "proc.mode = \"enforce\"\nproc.deny = {:?}\n{reserved}",
                list("p#")
            ),
            TrustState::Trusted,
        );
        let of = |apps: &str| {
            let (deny, allow) = (list("q#*"), list("h#.test"));
            let text = format!(
                "proc.mode = \"enforce\"\nproc.deny = {deny:?}\nnetwork.allow = {allow:?}\n{apps}"
            );
            resolved(&text, TrustState::Trusted)
        };
        let took = |after: Resolved| {
            crate::testutil::time_of_this_thread(|| grants(before.clone(), after)).1
        };
        let (alone, shared) = (took(of("")), took(of(&apps)));
        assert!(
            shared < alone * 60,
            "{alone:?} alone, {shared:?} with 500 apps"
        );
    }

    /// Each list is laid on a configuration and compared once for every app, in a time its entries
    /// bound and not their square.
    #[test]
    fn a_long_list_is_compared_without_a_search_per_entry() {
        type Fill = fn(&mut Resolved, std::ops::Range<usize>);
        fn network(resolved: &mut Resolved, fill: impl FnOnce(EgressPolicy) -> EgressPolicy) {
            resolved.network = NetworkPolicy::Allowlist(Box::new(fill(EgressPolicy::default())));
        }
        fn rules(of: std::ops::Range<usize>) -> Vec<Rule> {
            let one = crate::allowlist::classify("h.test").expect("a rule");
            let host = |i| Rule {
                kind: RuleKind::Host(format!("h{i}.test"), Ports::default()),
                ..one.clone()
            };
            of.map(host).collect()
        }
        let shapes: [(&str, Fill, Option<&str>); 17] = [
            (
                "env",
                |r, of| r.env = of.map(|i| (format!("V{i}"), "1".into())).collect(),
                None,
            ),
            (
                "binds",
                |r, of| {
                    let bind = |i| crate::config::Bind {
                        path: format!("/srv/some/where/d{i}").into(),
                        writable: false,
                    };
                    r.binds = of.map(bind).collect();
                },
                None,
            ),
            (
                "devices",
                |r, of| r.devices = of.map(|i| format!("/dev/d{i}").into()).collect(),
                None,
            ),
            (
                "forward",
                |r, of| {
                    let port = |i| crate::config::ForwardPort::same(1 + i as u16);
                    r.forward = of.map(port).collect();
                },
                None,
            ),
            (
                "ssh_agent",
                |r, of| r.ssh_agent = of.map(|i| format!("key {i}")).collect(),
                None,
            ),
            (
                "provisions",
                |r, of| {
                    let step = |i| crate::config::BundleProvision {
                        bundle: "b".into(),
                        argv: vec!["x".into(), format!("{i}")],
                    };
                    r.provisions = of.map(step).collect();
                },
                None,
            ),
            (
                "proc.deny",
                |r, of| {
                    let rules: Vec<String> = of.map(|i| format!("p{i}")).collect();
                    r.proc = ProcPolicy::new(ProcMode::Enforce, &[], &rules);
                },
                Some("deny p0"),
            ),
            (
                "proc.allow",
                |r, of| {
                    let rules: Vec<String> = of.map(|i| format!("p{i}")).collect();
                    r.proc = ProcPolicy::new(ProcMode::Ask, &rules, &[]);
                },
                None,
            ),
            (
                "network.allow",
                |r, of| network(r, |policy| policy.with_rules(rules(of), Vec::new())),
                None,
            ),
            (
                "network.deny",
                |r, of| network(r, |policy| policy.with_rules(Vec::new(), rules(of))),
                Some("deny https://h0.test"),
            ),
            (
                "network.mute",
                |r, of| network(r, |policy| policy.with_mute(rules(of))),
                None,
            ),
            (
                "network.shared_credential",
                |r, of| {
                    let group = |i| vec![format!("a{i}.test"), format!("b{i}.test")];
                    network(r, |policy| {
                        policy.with_shared_credential(of.map(group).collect())
                    });
                },
                None,
            ),
            (
                "network.shared_credential, written otherwise",
                |r, of| {
                    let turned = of.start > 0;
                    let group = |i| {
                        let mut group = vec![format!("a{i}.test"), format!("b{i}.test")];
                        group.rotate_left(usize::from(turned));
                        group
                    };
                    network(r, |policy| {
                        policy.with_shared_credential(of.map(group).collect())
                    });
                },
                None,
            ),
            (
                "network.shared_credential, one group",
                |r, of| {
                    let group = of.map(|i| format!("a{i}.test")).collect();
                    network(r, |policy| policy.with_shared_credential(vec![group]));
                },
                None,
            ),
            (
                "network.reserve",
                |r, of| {
                    let rules = rules(of);
                    let held = |rule: &Rule| Reservation::new(rule.clone(), vec!["curl".into()]);
                    let reserved = rules.iter().map(|rule| held(rule).expect("a host"));
                    let reserved = reserved.collect();
                    network(r, |policy| {
                        policy.with_rules(rules, Vec::new()).with_reserved(reserved)
                    });
                },
                None,
            ),
            (
                "secret",
                |r, of| {
                    let held = r.secrets[0].clone();
                    let secret = |i| crate::config::HeaderSecret {
                        header: format!("X-{i}"),
                        ..held.clone()
                    };
                    r.secrets = of.map(secret).collect();
                },
                None,
            ),
            (
                "task",
                |r, of| {
                    let held = r.tasks[0].clone();
                    let task = |i| crate::config::TaskSpec {
                        name: format!("t{i}"),
                        ..held.clone()
                    };
                    r.tasks = of.map(task).collect();
                },
                None,
            ),
        ];
        let one = resolved(
            "[secret.\"s.test\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\ntype = \"raw\"\n\
             [task.t]\ncmd = [\"x\"]\n",
            TrustState::Trusted,
        );
        for (list, fill, named) in shapes {
            let of = |entries| {
                let mut resolved = one.clone();
                fill(&mut resolved, entries);
                resolved
            };
            let ((before, after), mut spent) =
                crate::testutil::time_of_this_thread(|| (of(0..30_000), of(1..30_000)));
            let compared = |before: &Resolved, after: &Resolved| {
                let mut out = Vec::new();
                delta(before, after, None, &mut out);
                out
            };
            for _ in 0..12 {
                let (out, took) =
                    crate::testutil::time_of_this_thread(|| compared(&before, &after));
                let whats: Vec<&str> = out.iter().map(|g| g.what.as_str()).collect();
                assert_eq!(whats, Vec::from_iter(named), "{list}");
                spent += took;
                assert!(
                    spent < std::time::Duration::from_secs(8),
                    "{list}: {spent:?}"
                );
            }
            let back = compared(&after, &before).len();
            assert_eq!(back + usize::from(named.is_some()), 1, "{list}");
        }
    }

    /// A write names each launch refusal the configuration carries after it and did not before: an
    /// app's with its name, as a launch prints it, and the configuration's own. A refusal that
    /// stood before is not the write's, however many times it stands, one the write lifted is not
    /// named, and a bundle whose entries only narrow stops nothing.
    #[test]
    fn a_write_names_the_launch_refusals_it_introduces() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let (home, data, state, proj) =
            (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
        let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _state = EnvVar::set("XDG_STATE_HOME", state.path());
        let bundles = home.path().join("sbx/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        std::fs::write(bundles.join("b.toml"), "deny = [\"evil.example\"]\n").unwrap();
        std::fs::write(bundles.join("c.toml"), "allow = [\"ok.example\"]\n").unwrap();
        let load = |uses: &str| {
            let text = format!("[app.my]\ncmd = [\"true\"]\nnetwork = \"allow\"\n{uses}");
            crate::config::load_as(proj.path(), text.as_bytes(), TrustState::Trusted)
                .expect("the project parses")
        };
        let (without, with) = (load(""), load("use = [\"b\"]\n"));
        let said = refusals_introduced(&without, &with);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("app `my`: uses a bundle whose `deny` entries (`evil.example`)"),
            "{said:?}"
        );
        assert!(refusals_introduced(&with, &without).is_empty());
        assert!(refusals_introduced(&with, &with).is_empty());
        assert!(refusals_introduced(&without, &load("use = [\"c\"]\n")).is_empty());
        let mut once = with.clone();
        once.refusals.push("the configuration's own".into());
        let mut twice = once.clone();
        twice.refusals.push("the configuration's own".into());
        assert_eq!(
            refusals_introduced(&once, &twice),
            ["the configuration's own"]
        );
    }

    /// One refusal that stops several apps is said once, where the first of them says it, with the
    /// apps it stops: five by name and the others counted. An app that stopped on it already is not
    /// among them, and one that stops twice in the same words is named by a line for each.
    #[test]
    fn a_refusal_that_stops_many_apps_is_said_once() {
        let stopping = |apps: &[(&str, &[&str])]| {
            let text: String = (apps.iter())
                .map(|(name, _)| format!("[app.{name}]\ncmd = [\"true\"]\n"))
                .collect();
            let mut resolved = resolved(&text, TrustState::Trusted);
            for (name, refusals) in apps {
                let app = resolved.apps.get_mut(*name).expect("the app is declared");
                app.refusals = refusals.iter().map(|why| why.to_string()).collect();
            }
            resolved
        };
        let none = stopping(&[]);
        let one = stopping(&[("a", &["shared"])]);
        assert_eq!(refusals_introduced(&none, &one), ["app `a`: shared"]);
        let some = stopping(&[
            ("a", &["shared"]),
            ("b", &["its own", "shared", "shared"]),
            ("c", &[]),
            ("d", &["shared"]),
        ]);
        assert_eq!(
            refusals_introduced(&none, &some),
            [
                "apps `a`, `b` and `d`: shared",
                "app `b`: its own",
                "app `b`: shared"
            ]
        );
        assert_eq!(
            refusals_introduced(&one, &some),
            [
                "app `b`: its own",
                "apps `b` and `d`: shared",
                "app `b`: shared"
            ]
        );
        let names: Vec<String> = (0..9).map(|n| format!("a{n}")).collect();
        let many: Vec<(&str, &[&str])> = (names.iter())
            .map(|name| (name.as_str(), &["shared"][..]))
            .collect();
        assert_eq!(
            refusals_introduced(&none, &stopping(&many)),
            ["apps `a0`, `a1`, `a2`, `a3`, `a4` and 4 more: shared"]
        );
    }

    /// What approving `after` grants over an approved `before`.
    fn over(before: &str, after: &str) -> Vec<Grant> {
        grants(
            resolved(before, TrustState::Trusted),
            resolved(after, TrustState::Trusted),
        )
    }

    /// A task the review of a project shows says which interpreters it may run, each once, whatever
    /// the list that names it.
    #[test]
    fn a_task_that_may_run_an_interpreter_is_shown_as_such() {
        let task = |spawn: &str| format!("[task.t]\ncmd = [\"make\"]\n{spawn}");
        let why = |before: &str, after: &str| -> Vec<String> {
            let granted = over(before, after).into_iter();
            granted
                .filter(|g| g.field == "task")
                .map(|g| g.why)
                .collect()
        };
        let plain = task("spawn = [\"ls\"]\n");
        assert_eq!(why("", &plain), ["a declared operation, runs `make`"]);
        let open = task(
            "spawn = [\"ls\", \"/bin/bash\", \"perl\"]\n[task.t.exec.ls]\nspawn = [\"bash\"]\n",
        );
        for before in ["", plain.as_str()] {
            assert_eq!(
                why(before, &open),
                ["a declared operation, runs `make`, may run an interpreter (`bash`, `perl`)"]
            );
        }
        assert!(why(&open, &open).is_empty());
    }

    /// A task the review of a project shows says when its program is a file of the project, and not
    /// for a bare name, nor for a path outside the project.
    #[test]
    fn a_task_whose_program_is_a_file_of_the_project_is_shown_as_such() {
        let why = |program: &str| -> Vec<String> {
            let after = format!("[task.t]\ncmd = [\"{program}\", \"release\"]\n");
            let granted = over("", &after).into_iter();
            granted.map(|g| g.why).collect()
        };
        for program in [
            "./release.sh",
            "scripts/release.sh",
            "a/../release.sh",
            "..tools/release.sh",
        ] {
            assert_eq!(
                why(program),
                [format!(
                    "a declared operation, runs a file of the project (`{program}`)"
                )]
            );
        }
        for program in [
            "make",
            "/usr/bin/make",
            "../release.sh",
            "a/../../release.sh",
        ] {
            let said = format!("a declared operation, runs `{program}`");
            assert_eq!(why(program), [said], "{program}");
        }
    }

    /// A task that is given credentials is shown with them: the variables its command reads them
    /// in, and the destinations its own proxy writes them for, each once however it is spelled.
    #[test]
    fn a_task_that_holds_credentials_is_shown_with_them() {
        let why = |held: &str| -> Vec<String> {
            let after = format!("[task.t]\ncmd = [\"gh\"]\n{held}");
            let granted = over("", &after).into_iter();
            granted.map(|g| g.why).collect()
        };
        let read = "[task.t.secret.GH_TOKEN]\nfrom = \"env://GH\"\n\
                    [task.t.secret.OTHER]\nfrom = \"env://OTHER\"\n";
        assert_eq!(
            why(read),
            ["a declared operation, runs `gh`, reads a credential in `GH_TOKEN` and `OTHER`"]
        );
        let sent = "network = [\"api.github.com\"]\n[task.t.inject.\"api.github.com\"]\n\
                    from = \"env://GH\"\nheader = \"Authorization\"\ntype = \"bearer\"\n";
        assert_eq!(
            why(sent),
            ["a declared operation, runs `gh`, sends a credential to https://api.github.com"]
        );
        let twice = "network = [\"api.github.com\", \"ghcr.io\"]\n\
                     [[task.t.inject.\"api.github.com\"]]\n\
                     from = \"env://GH\"\nheader = \"Authorization\"\ntype = \"bearer\"\n\
                     [[task.t.inject.\"api.github.com\"]]\n\
                     from = \"env://KEY\"\nheader = \"X-Key\"\ntype = \"raw\"\n\
                     [task.t.inject.\"https://api.github.com\"]\n\
                     from = \"env://KEY\"\nheader = \"X-Other\"\ntype = \"raw\"\n\
                     [task.t.inject.\"ghcr.io\"]\n\
                     from = \"env://GH\"\nheader = \"Authorization\"\ntype = \"bearer\"\n";
        assert_eq!(
            why(twice),
            [
                "a declared operation, runs `gh`, sends a credential to https://api.github.com and \
                 https://ghcr.io"
            ]
        );
    }

    /// The app a grant is of, where the fixture gives it to one at most.
    fn app_of(grant: &Grant) -> Option<&str> {
        match &grant.apps[..] {
            [] => None,
            [app] => Some(app),
            apps => panic!("{apps:?} for {}", grant.what),
        }
    }

    /// The grants as `(field, what, risk)`, the shape the assertions read.
    fn seen(grants: &[Grant]) -> Vec<(&'static str, &str, Risk)> {
        grants
            .iter()
            .map(|g| (g.field, g.what.as_str(), g.risk))
            .collect()
    }

    #[test]
    fn a_change_to_a_free_field_or_a_comment_grants_nothing() {
        let before = "[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";
        let after = "# reworded\ntimezone = \"UTC\"\n[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";
        assert_eq!(over(before, after), vec![]);
    }

    /// An untrusted project sets no variable, so each one it declares is a grant of the approval:
    /// named, for every launch and for the app that sets it, when it is new and when its value
    /// changes, and marked when its name chooses what the cage's programs load, run or reach. Its
    /// value is not shown: a proxy's may carry a password. One set to what it held is no grant.
    #[test]
    fn a_variable_is_named_and_its_value_is_not() {
        let text = "[env]\nLD_PRELOAD = \"/hidden.so\"\nFOO = \"hidden1\"\n\
                    [app.my]\ncmd = \"sh\"\n[app.my.env]\nBASH_ENV = \"/hidden\"\n\
                    BAR = \"hidden2\"\n";
        let first = grants(
            resolved(text, TrustState::Untrusted),
            resolved(text, TrustState::Trusted),
        );
        let named = |grants: &[Grant]| -> Vec<(Option<String>, String, Risk)> {
            let env = grants.iter().filter(|g| g.field == "env");
            env.map(|g| {
                assert!(!format!("{g:?}").contains("hidden"), "{g:?}");
                (app_of(g).map(str::to_string), g.what.clone(), g.risk)
            })
            .collect()
        };
        let my = || Some("my".to_string());
        let plain = (None, "FOO".to_string(), Risk::Info);
        let preload = (None, "LD_PRELOAD".to_string(), Risk::Notable);
        let own = (my(), "BAR".to_string(), Risk::Info);
        let hook = (my(), "BASH_ENV".to_string(), Risk::Notable);
        let all = [preload.clone(), hook.clone(), plain.clone(), own];
        assert_eq!(named(&first), all);
        assert_eq!(named(&over("", text)), all);
        assert_eq!(named(&over(text, text)), []);
        assert_eq!(
            named(&over(text, &text.replace("/hidden.so", "/other.so"))),
            [preload]
        );
        assert_eq!(
            named(&over(text, &text.replace("\"/hidden\"", "\"/other\""))),
            [hook]
        );
        assert_eq!(
            named(&over(text, &text.replace("hidden1", "hidden3"))),
            [plain]
        );
        assert_eq!(named(&over(text, "")), []);
    }

    #[test]
    fn a_bind_is_high_when_writable_and_notable_when_read_only() {
        let got = over(
            "binds = [\"/srv/a\"]\n",
            "binds = [{ path = \"/srv/a\", mode = \"rw\" }, \"/srv/b\"]\n",
        );
        assert_eq!(
            seen(&got),
            vec![
                ("binds", "/srv/a (rw)", Risk::High),
                ("binds", "/srv/b (ro)", Risk::Notable),
            ]
        );
    }

    #[test]
    fn each_new_egress_rule_carries_the_risk_of_its_shape() {
        let got = over(
            "[network]\nmode = \"deny\"\n",
            "[network]\nmode = \"deny\"\nallow = [\"example.com\", \"*.amazonaws.com\", \
             \"tcp://db.internal:5432\", \"10.0.0.5\", \"example.org:6379\", \"re:.*\"]\n",
        );
        let risk = |what: &str| {
            got.iter()
                .find(|g| g.what.contains(what))
                .map(|g| (g.risk, g.why.as_str()))
                .unwrap_or_else(|| panic!("no grant for {what}: {got:?}"))
        };
        assert_eq!(risk("re:.*"), (Risk::High, "matches every host"));
        assert_eq!(risk("amazonaws"), (Risk::Notable, "every subdomain"));
        assert_eq!(
            risk("db.internal"),
            (
                Risk::Notable,
                "raw TCP, not inspected, a port an internal service listens on"
            )
        );
        assert_eq!(risk("10.0.0.5"), (Risk::Notable, "a private address"));
        assert_eq!(
            risk("example.org"),
            (Risk::Notable, "a port an internal service listens on")
        );
        assert_eq!(risk("example.com"), (Risk::Info, ""));
    }

    #[test]
    fn a_credential_and_any_new_reach_to_its_host_are_high() {
        let secret = "[secret.\"api.github.com\"]\nfrom = \"env://GH\"\nheader = \"Authorization\"\n\
                      type = \"bearer\"\n";
        let before =
            format!("[network]\nmode = \"deny\"\nallow = [\"{{GET}} api.github.com\"]\n\n{secret}");
        let after = format!(
            "[network]\nmode = \"deny\"\nallow = [\"{{GET}} api.github.com\", \"{{POST}} api.github.com\"]\n\n{secret}"
        );
        let got = over(&before, &after);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].risk, Risk::High);
        assert_eq!(got[0].why, "widens what an injected credential can do");

        let none = "[network]\nmode = \"deny\"\nallow = [\"{GET} api.github.com\"]\n";
        let got = over(none, &before);
        assert_eq!(
            seen(&got),
            vec![(
                "secret",
                "https://api.github.com (Authorization)",
                Risk::High
            )]
        );
    }

    /// A credential declared where the network filters nothing goes nowhere yet, and the approval
    /// grants it all the same: `--net deny`, or an app whose own network filters, injects it with
    /// no question asked again. It is said once, by the app that gets it now when there is one.
    #[test]
    fn a_credential_the_posture_holds_back_is_named() {
        let secret = |at: &str, from: &str| {
            format!(
                "[{at}.\"k.test\"]\nfrom = \"env://{from}\"\nheader = \"X-Key\"\ntype = \"raw\"\n"
            )
        };
        let app = |network: &str| format!("[app.a]\ncmd = [\"x\"]\nnetwork = \"{network}\"\n");
        let lines = |before: &str, after: &str| -> Vec<String> {
            let got = over(before, after).into_iter();
            let got = got.filter(|g| g.field == "secret").inspect(|g| {
                assert_eq!((&*g.what, g.risk), ("https://k.test (X-Key)", Risk::High));
            });
            got.map(|g| format!("{}: {}", g.apps.join(" "), g.why))
                .collect()
        };
        let (injected, changed) = (
            "a credential is injected here",
            "credential source or shape changed",
        );
        for mode in ["none", "shared"] {
            let net = format!("network = \"{mode}\"\n");
            let held = net.clone() + &secret("secret", "K");
            let back = format!("not injected while the network is `{mode}`");
            assert_eq!(lines(&net, &held), [format!(": a credential, {back}")]);
            let other = net.clone() + &secret("secret", "OTHER");
            assert_eq!(lines(&held, &other), [format!(": {changed}, {back}")]);
            assert_eq!(
                lines(&held, &(held.clone() + "[env]\nA = \"1\"\n")),
                [""; 0]
            );

            let filtered = "network = \"deny\"\n".to_string() + &secret("secret", "K");
            assert_eq!(lines(&held, &filtered), [format!(": {injected}")]);
            assert_eq!(
                lines("network = \"deny\"\n", &filtered),
                [format!(": {injected}")]
            );
            assert_eq!(lines(&filtered, &held), [""; 0]);

            // An app that filters gets it, one that does not has nothing to add to the line.
            let of = |more: &str| net.clone() + &secret("secret", "K") + more;
            assert_eq!(lines(&net, &of(&app("deny"))), [format!("a: {injected}")]);
            assert_eq!(
                lines(&net, &of(&app("none"))),
                [format!(": a credential, {back}")]
            );

            // One the app held already is not named for it, and another under its name neither.
            let own = |from: &str| app("deny") + &secret("app.a.secret", from);
            let had = |from: &str| net.clone() + &own(from);
            for from in ["K", "OTHER"] {
                assert_eq!(
                    lines(&had(from), &of(&own(from))),
                    [format!(": a credential, {back}")]
                );
            }

            // Its own, under a posture of its own, is the app's.
            let closed = "network = \"deny\"\n".to_string() + &app(mode);
            let mine = closed.clone() + &secret("app.a.secret", "K");
            assert_eq!(lines(&closed, &mine), [format!("a: a credential, {back}")]);
        }
    }

    /// A rule of `[apps.network]` stands for every app launched from the project, those that come
    /// later without a question included. One that no line of an app names, because no app takes
    /// the rules or because each had it, is named for them.
    #[test]
    fn a_shared_rule_no_app_gains_is_named() {
        let shared = |lists: &str| format!("[apps.network]\n{lists}");
        let lines = |before: &str, after: &str| -> Vec<(String, &str, String, Risk)> {
            let got = over(before, after).into_iter().filter(|g| g.field != "cmd");
            got.map(|g| (g.apps.join(" "), g.field, g.what, g.risk))
                .collect()
        };
        let one =
            |app: &str, field, what: &str, risk| (app.to_string(), field, what.to_string(), risk);
        let app = |network: &str| format!("[app.a]\ncmd = [\"x\"]\n[app.a.network]\n{network}");

        let lists = "allow = [\"s.test\"]\ndeny = [\"d.test\"]\nmute = [\"m.test\"]\n";
        let both = [
            one("", "apps.network", "allow https://s.test", Risk::Info),
            one("", "apps.network", "mute https://m.test", Risk::Info),
        ];
        assert_eq!(lines("", &shared(lists)), both);
        let why: Vec<_> = over("", &shared(lists))
            .into_iter()
            .map(|g| g.why)
            .collect();
        assert_eq!(why[0], "added to the rules of any app launched from here");
        assert!(
            why[1].ends_with(", added to the rules of any app launched from here"),
            "{why:?}"
        );
        assert_eq!(lines(&shared(lists), &shared(lists)), []);

        let wide = shared("allow = [\"*.s.test\"]\n");
        let got = over("", &wide);
        assert_eq!(got[0].risk, Risk::Notable);
        assert!(
            got[0].why.starts_with("every subdomain, added to"),
            "{got:?}"
        );

        // An app under `none` takes none of them, and one that filters names what it gains, with
        // the verbs it reads a rule for.
        let closed = app("mode = \"none\"\n");
        assert_eq!(lines(&closed, &(closed.clone() + &shared(lists))), both);
        for (methods, verbs) in [("", "GET,HEAD"), ("default_methods = [\"POST\"]\n", "POST")] {
            let open = app(&format!("mode = \"deny\"\n{methods}"));
            let gained = [
                one(
                    "a",
                    "network",
                    &format!("allow {{{verbs}}} https://s.test"),
                    Risk::Info,
                ),
                one("a", "network", "mute https://m.test", Risk::Info),
            ];
            assert_eq!(lines(&open, &(open.clone() + &shared(lists))), gained);
        }
        let had = app("mode = \"deny\"\nallow = [\"s.test\"]\n");
        let allow = shared("allow = [\"s.test\"]\n");
        assert_eq!(lines(&had, &(had.clone() + &allow)), both[..1]);

        let denies = shared("deny = [\"d.test\"]\n");
        let lifted = |app: &str, field| [one(app, field, "deny https://d.test", Risk::Notable)];
        assert_eq!(lines(&denies, ""), lifted("", "apps.network"));
        let why = over(&denies, "").remove(0).why;
        assert_eq!(why, "a refusal is lifted for any app launched from here");
        let open = app("mode = \"allow\"\n");
        assert_eq!(
            lines(&(open.clone() + &denies), &open),
            lifted("a", "network")
        );
    }

    #[test]
    fn opening_the_network_is_high_and_closing_it_grants_nothing() {
        let filtered = "[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";
        assert_eq!(
            seen(&over(filtered, "network = \"shared\"\n")),
            vec![("network", "shared", Risk::High)]
        );
        assert_eq!(
            seen(&over(
                filtered,
                "[network]\nmode = \"allow\"\nallow = [\"example.com\"]\n"
            )),
            vec![("network", "mode = allow", Risk::High)]
        );
        assert_eq!(over("network = \"shared\"\n", filtered), vec![]);
        assert_eq!(over(filtered, "network = \"none\"\n"), vec![]);
    }

    /// A filtered network where there was none is a grant, whatever mode filters it and whether
    /// the table names one: it reaches the built-in set, and under `ask` what a person admits. The
    /// opening is said once, by the line that says the most of it, and an app's is the app's.
    #[test]
    fn a_filtered_network_where_there_was_none_is_a_grant() {
        let none = "network = \"none\"\n";
        let deny = ("network", "mode = deny", Risk::Notable);
        let ask = ("network", "mode = ask", Risk::Notable);
        let allow = ("network", "mode = allow", Risk::High);
        let rule = ("network", "allow https://a.test", Risk::Info);
        for (after, granted) in [
            ("network = \"deny\"\n", &[deny][..]),
            ("[network]\nask_notice = \"5m\"\n", &[deny]),
            ("[network]\nallow = [\"a.test\"]\n", &[deny, rule]),
            ("network = \"ask\"\n", &[ask]),
            ("network = \"allow\"\n", &[allow]),
            (none, &[]),
        ] {
            assert_eq!(seen(&over(none, after)), granted, "{after}");
        }
        let why = |mode: &str| over(none, &format!("network = \"{mode}\"\n")).remove(0).why;
        assert!(why("ask").contains("what you admit") && !why("deny").contains("admit"));

        let app = "\n[app.demo]\ncmd = [\"bash\"]\n";
        let before = format!("{none}{app}");
        for (after, of) in [
            (format!("{before}network = \"deny\"\n"), Some("demo")),
            (format!("network = \"deny\"\n{app}"), None),
            (
                format!("network = \"deny\"\n{app}network = \"deny\"\n"),
                None,
            ),
        ] {
            let got = over(&before, &after);
            let got: Vec<_> = got.iter().map(|g| (app_of(g), &*g.what)).collect();
            assert_eq!(got, [(of, "mode = deny")], "{after}");
        }
    }

    #[test]
    fn a_lifted_deny_is_a_grant() {
        let got = over(
            "[network]\nmode = \"allow\"\ndeny = [\"telemetry.example.com\"]\n",
            "[network]\nmode = \"allow\"\n",
        );
        assert_eq!(
            seen(&got),
            vec![(
                "network",
                "deny https://telemetry.example.com",
                Risk::Notable
            )]
        );
    }

    /// Each field that opens something has a line in the review, with its weight, and none when the
    /// change is made the other way round and closes it.
    #[test]
    fn each_field_that_opens_is_named_and_none_that_closes() {
        use Risk::{High, Info, Notable};
        let enforce = |rest: &str| format!("[proc]\nmode = \"enforce\"\n{rest}");
        let ask = |rest: &str| format!("[proc]\nmode = \"ask\"\n{rest}");
        let proc = |mode: &str| format!("proc = \"{mode}\"\n");
        let gui = |posture: &str| format!("gui = \"{posture}\"\n");
        let none = String::new;
        let mut wrong = Vec::new();
        for (closed, open, field, what, risk) in [
            (
                "[packages]\ntool = \"nix:tool\"\n".into(),
                "accepts_fresh_releases = [\"tool\"]\n[packages]\ntool = \"nix:tool\"\n".into(),
                "accepts_fresh_releases",
                "tool",
                Notable,
            ),
            (
                none(),
                "[packages]\ntool = \"nix:tool\"\n".into(),
                "packages",
                "tool -> nix:tool",
                Info,
            ),
            (
                none(),
                "[apps]\nshare_install_pools = true\n".into(),
                "[apps] share_install_pools",
                "true",
                Notable,
            ),
            (
                none(),
                "[open]\nhttps = { cmd = [\"demo\"] }\n".into(),
                "open",
                "https",
                Notable,
            ),
            (
                none(),
                "[service.api]\ncmd = [\"demo\"]\n".into(),
                "service",
                "api",
                Notable,
            ),
            (
                none(),
                "nixpkgs = \"nixos-24.05\"\n".into(),
                "nixpkgs",
                "nixos-24.05",
                Info,
            ),
            (
                none(),
                "distro = \"oci:docker.io/library/debian:13\"\n".into(),
                "distro",
                "oci:docker.io/library/debian:13",
                Info,
            ),
            (proc("observe"), proc("off"), "proc", "mode = off", Notable),
            (
                proc("enforce"),
                proc("observe"),
                "proc",
                "mode = observe",
                Notable,
            ),
            (
                proc("ask"),
                proc("enforce"),
                "proc",
                "mode = enforce",
                Notable,
            ),
            (
                enforce("deny = [\"curl\"]\n"),
                enforce(""),
                "proc",
                "deny curl",
                Notable,
            ),
            (
                ask(""),
                ask("allow = [\"curl\"]\n"),
                "proc",
                "allow curl",
                Info,
            ),
            (gui("none"), gui("offscreen"), "gui", "offscreen", Notable),
            (gui("offscreen"), gui("wayland"), "gui", "wayland", Notable),
            (none(), "gpu = true\n".into(), "gpu", "true", Notable),
            (none(), "audio = true\n".into(), "audio", "true", Notable),
            (none(), "dbus = true\n".into(), "dbus", "true", Notable),
            (
                none(),
                "allow_insecure_http = true\n".into(),
                "allow_insecure_http",
                "true",
                Notable,
            ),
            (
                none(),
                "forward = [8080]\n".into(),
                "forward",
                "8080",
                Notable,
            ),
            (
                none(),
                "[seccomp]\nallow = [\"ptrace\"]\n".into(),
                "seccomp",
                "ptrace",
                High,
            ),
            (
                none(),
                "[devices]\nallow = [\"/dev/kvm\"]\n".into(),
                "devices",
                "/dev/kvm",
                Notable,
            ),
            (
                none(),
                "[ssh_agent]\nallow = [\"deploy\"]\n".into(),
                "ssh_agent",
                "deploy",
                High,
            ),
            (
                "[fs]\nreadonly = [\"a\"]\n".into(),
                none(),
                "fs",
                "readonly a",
                Notable,
            ),
            (
                "[fs]\nscan = [\"AKIA[0-9A-Z]{16}\"]\n".into(),
                none(),
                "fs",
                "scan AKIA[0-9A-Z]{16}",
                Notable,
            ),
            (
                none(),
                "[fs]\ngit_writable = true\n".into(),
                "fs",
                "git_writable = true",
                Notable,
            ),
            (
                none(),
                "[network]\nstats = false\n".into(),
                "network",
                "stats = false",
                Notable,
            ),
            (
                "[redact]\nmin_len = 8\n".into(),
                "[redact]\nmin_len = 16\n".into(),
                "redact",
                "min_len = 16",
                Notable,
            ),
        ] {
            let said = over(&closed, &open);
            if seen(&said) != [(field, what, risk)] {
                wrong.push(format!("{closed:?} to {open:?}: {:?}", seen(&said)));
            }
            let back = over(&open, &closed);
            if !back.is_empty() {
                wrong.push(format!("{open:?} to {closed:?}: {:?}", seen(&back)));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A setting no direction of which only closes is named whichever way it changes.
    #[test]
    fn a_change_that_is_neither_wider_nor_narrower_is_named_both_ways() {
        let once = "notify = \"once\"\n";
        let off = "notify = \"off\"\n";
        for (one, other) in [(once, off), (off, once)] {
            assert_eq!(
                seen(&over(one, other)),
                vec![("notify", "changed", Risk::Info)]
            );
        }
        let observe = |on: bool| format!("[observe]\nrecord = {on}\n");
        let limit = |max: u32| format!("[limits]\ntasks_max = {max}\n");
        for (one, other) in [(true, false), (false, true)] {
            let said = over(&observe(one), &observe(other));
            let what = format!("record = {other}");
            assert_eq!(seen(&said), vec![("observe", &what[..], Risk::Info)]);
        }
        for (one, other) in [(64, 128), (128, 64)] {
            let said = over(&limit(one), &limit(other));
            let what = format!("tasks_max = {other}");
            assert_eq!(seen(&said), vec![("limits", &what[..], Risk::Notable)]);
        }
    }

    /// What only the global file declares is compared too, for the console, which shows the review
    /// of a write to it.
    #[test]
    fn a_plugins_settings_and_a_broker_are_named() {
        let global = |toml: &str| {
            let raw = schema::parse_layer(toml.as_bytes(), &mut Vec::new()).expect("a valid layer");
            super::super::resolve(raw, None, &PluginRegistry::default())
        };
        let broker = "[broker.agent]\nsocket = \"/run/agent.sock\"\n";
        let plugin = "[plugin.vault]\nenv = { K = \"v\" }\n";
        for (toml, field, what, risk) in [
            (broker, "broker", "agent", Risk::Notable),
            (plugin, "plugin", "vault", Risk::Info),
        ] {
            assert_eq!(
                seen(&grants(global(""), global(toml))),
                vec![(field, what, risk)]
            );
            assert_eq!(grants(global(toml), global("")), vec![]);
        }
    }

    /// A limit the project no longer sets is a change of the cage's limits like any other, and is
    /// named with what applies in its place.
    #[test]
    fn a_limit_no_longer_set_is_a_grant() {
        let set = "[limits]\nmemory_max = \"2G\"\ntasks_max = 64\n";
        assert_eq!(
            seen(&over(set, "[limits]\ntasks_max = 64\n")),
            vec![("limits", "memory_max no longer set", Risk::Notable)]
        );
        assert_eq!(over(set, set), vec![]);
    }

    /// Of the `[fs]` closures, only a path less closed than it was is a grant: a read-only path that
    /// is now denied is not one, a denied path that is now only read-only is. And a scan that reads
    /// less of each file is one, the built-in reach counting as the one a file without the key has.
    #[test]
    fn only_a_looser_fs_closure_is_a_grant() {
        let readonly = "[fs]\nreadonly = [\".env\"]\n";
        let deny = "[fs]\ndeny = [\".env\"]\n";
        assert_eq!(over(readonly, deny), vec![]);
        assert_eq!(
            seen(&over(deny, readonly)),
            vec![("fs", "deny .env", Risk::Notable)]
        );
        let scan = |max: &str| format!("[fs]\nscan = [\"AKIA[0-9A-Z]{{16}}\"]\n{max}");
        assert_eq!(
            seen(&over(&scan(""), &scan("scan_max_kb = 1\n"))),
            vec![("fs", "scan reads 1 KiB of a file", Risk::Notable)]
        );
        for (before, after) in [
            (scan("scan_max_kb = 1\n"), scan("")),
            (scan(""), scan("scan_max_kb = 4096\n")),
            (String::new(), scan("scan_max_kb = 1\n")),
        ] {
            assert_eq!(over(&before, &after), vec![], "{before:?} to {after:?}");
        }
    }

    /// One target may carry several credentials, each in a header of its own. Each is compared with
    /// the one it replaces: two that did not change grant nothing, and one added beside another is a
    /// new credential rather than a change to the first.
    #[test]
    fn a_second_credential_for_a_target_is_compared_with_its_own() {
        let secret = |header: &str, var: &str| {
            format!(
                "[[secret.\"api.example.com\"]]\nfrom = \"env://{var}\"\nheader = \"{header}\"\n\
                 type = \"raw\"\n"
            )
        };
        let one = secret("Authorization", "A");
        let two = format!("{one}{}", secret("X-Api-Key", "K"));
        assert_eq!(over(&two, &two), vec![]);
        let said = |after: &str, before: &str| -> Vec<(String, String)> {
            over(before, after)
                .into_iter()
                .map(|g| (g.what, g.why))
                .collect()
        };
        let named = "https://api.example.com (X-Api-Key)".to_string();
        assert_eq!(
            said(&two, &one),
            [(named.clone(), "a credential is injected here".to_string())]
        );
        let moved = format!("{one}{}", secret("x-api-key", "OTHER"));
        assert_eq!(
            said(&moved, &two),
            [(
                "https://api.example.com (x-api-key)".to_string(),
                "credential source or shape changed".to_string()
            )]
        );
    }

    /// A credential written in several headers is compared with the one that wrote any of them.
    #[test]
    fn a_signed_credential_is_compared_by_every_header_it_writes() {
        let of = |secrets: &[&crate::config::HeaderSecret]| Resolved {
            secrets: secrets.iter().copied().cloned().collect(),
            ..resolved("", TrustState::Trusted)
        };
        let raw = |header: &str| {
            let text = format!(
                "[secret.\"s.test\"]\nfrom = \"env://K\"\nheader = \"{header}\"\ntype = \"raw\"\n"
            );
            resolved(&text, TrustState::Trusted).secrets.remove(0)
        };
        let (plain, other) = (raw("X-Date"), raw("X-Other"));
        let mut signed = raw("X-Sign");
        let mut signer = crate::config::tests::signer_reading("s", &[]);
        signer.signer.sets_headers = vec!["X-Sign".to_string(), "x_date".to_string()];
        signed.signer = Some(Box::new(signer));
        let changed = "credential source or shape changed";
        for (before, after, why) in [
            (&plain, &signed, changed),
            (&signed, &plain, changed),
            (&other, &signed, "a credential is injected here"),
        ] {
            let mut out = Vec::new();
            delta(&of(&[before]), &of(&[after]), None, &mut out);
            assert_eq!(out.len(), 1, "{out:?}");
            assert_eq!((out[0].risk, out[0].why.as_str()), (Risk::High, why));
        }
        let mut out = Vec::new();
        delta(&of(&[&other, &signed]), &of(&[&signed]), None, &mut out);
        assert_eq!(out, []);
    }

    /// An entry is found under what it is told by, the first of those that share it.
    #[test]
    fn the_first_entry_of_a_key_is_the_one_found() {
        let by = first_by(&[("a", 1), ("a", 2), ("b", 3)], |entry| entry.0);
        assert_eq!((by["a"], by["b"], by.len()), (&("a", 1), &("b", 3), 2));
    }

    /// A change to the programs a credential is held for is named as such: removing `by` or adding
    /// a program is High, letting the others through is Notable, and narrowing grants nothing.
    #[test]
    fn a_credential_held_for_more_programs_is_named_and_a_narrowed_one_is_not() {
        let secret = |by: &str| {
            format!(
                "[network]\nmode = \"deny\"\nallow = [\"api.github.com\"]\n\n\
                 [secret.\"api.github.com\"]\nfrom = \"env://GH\"\nheader = \"Authorization\"\n\
                 type = \"bearer\"\n{by}"
            )
        };
        let gh = secret("by = [\"gh\"]\nby_other = \"deny\"\n");
        let seen_one = |after: &str| {
            let got = over(&gh, after);
            assert_eq!(got.len(), 1, "{got:?}");
            (got[0].what.clone(), got[0].risk)
        };
        assert_eq!(
            seen_one(&secret("")),
            (
                "https://api.github.com (Authorization) by removed".to_string(),
                Risk::High
            )
        );
        assert_eq!(
            seen_one(&secret("by = [\"gh\", \"curl\"]\nby_other = \"deny\"\n")),
            (
                "https://api.github.com (Authorization) by curl".to_string(),
                Risk::High
            )
        );
        assert_eq!(
            seen_one(&secret("by = [\"gh\"]\n")),
            (
                "https://api.github.com (Authorization) by_other = bare".to_string(),
                Risk::Notable
            )
        );
        assert_eq!(over(&secret("by = [\"gh\"]\n"), &gh), vec![]);
        assert_eq!(
            over(
                &secret("by = [\"gh\", \"git\"]\nby_other = \"deny\"\n"),
                &gh
            ),
            vec![]
        );
    }

    #[test]
    fn a_lifted_or_widened_reservation_is_a_grant() {
        let reserved = "[network]\nmode = \"deny\"\nallow = [\"*.github.com\"]\n\n\
                        [network.reserve.\"codeload.github.com\"]\nby = [\"git\"]\n";
        let got = over(
            "[network]\nmode = \"deny\"\nallow = [\"*.github.com\"]\n",
            reserved,
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].what, "allow https://codeload.github.com");
        assert_eq!(got[0].why, "only for git");

        let got = over(
            reserved,
            "[network]\nmode = \"deny\"\nallow = [\"*.github.com\"]\n",
        );
        assert_eq!(
            seen(&got),
            vec![("network", "reserve https://codeload.github.com", Risk::High)]
        );

        let got = over(
            reserved,
            &reserved.replace("[\"git\"]", "[\"git\", \"curl\"]"),
        );
        assert_eq!(
            seen(&got),
            vec![(
                "network",
                "reserve https://codeload.github.com by curl",
                Risk::Notable
            )]
        );
    }

    /// A lifted reservation is a grant whatever shape the `allow` that still reaches it has: a verb
    /// set, `WS`, a path, a raw splice, the clear or a pattern each opens the destination to every
    /// program, and with no `allow` at all an `allow` or `ask` posture, or the built-in self-equip
    /// set, still reaches it. An `allow` for another host, or a host nothing reaches, leaves nothing
    /// to report. Every shape misread is reported together.
    #[test]
    fn a_lifted_reservation_is_a_grant_whatever_shape_the_allow_has() {
        let lifted = |allow: &str| {
            let base = format!("[network]\nmode = \"deny\"\nallow = [\"{allow}\"]\n");
            let reserved =
                format!("{base}\n[network.reserve.\"api.example.test\"]\nby = [\"git\"]\n");
            seen(&over(&reserved, &base))
                .into_iter()
                .map(|(field, what, risk)| (field, what.to_string(), risk))
                .collect::<Vec<_>>()
        };
        let high = vec![(
            "network",
            "reserve https://api.example.test".to_string(),
            Risk::High,
        )];
        assert_eq!(
            lifted("*.example.test"),
            high,
            "calibration: a wildcard over the host"
        );
        let mut wrong: Vec<String> = [
            "{GET} https://api.example.test",
            "{*,WS} https://api.example.test",
            "https://api.example.test/v1",
            "tcp://api.example.test:443",
            "http://api.example.test:443",
            "re:^https://api\\\\.example\\\\.test/",
        ]
        .into_iter()
        .filter(|allow| lifted(allow) != high)
        .map(|allow| format!("`{allow}` reports nothing"))
        .collect();
        if !lifted("https://other.test").is_empty() {
            wrong.push("an allow for another host reports a grant".to_string());
        }
        // No `allow` rule at all: the posture, or the built-in set, still reaches the host.
        let bare = |mode: &str, host: &str| {
            let base = format!("[network]\nmode = \"{mode}\"\n");
            let reserved = format!("{base}\n[network.reserve.\"{host}\"]\nby = [\"git\"]\n");
            seen(&over(&reserved, &base)).len()
        };
        for (mode, host) in [
            ("allow", "api.example.test"),
            ("ask", "api.example.test"),
            ("deny", "codeload.github.com"),
        ] {
            if bare(mode, host) != 1 {
                wrong.push(format!("`{host}` lifted under `{mode}` reports nothing"));
            }
        }
        if bare("deny", "api.example.test") != 0 {
            wrong.push("a host nothing reaches reports a grant".to_string());
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A setting of `[network]` that opens, keeps or silences more is a grant, over a network that
    /// had it otherwise, over none at all and in the app that sets it. The same change the other
    /// way is not, nor is a value written at the built-in one.
    #[test]
    fn a_network_setting_that_opens_more_is_a_grant() {
        let table = |lines: &str| format!("[network]\nmode = \"ask\"\n{lines}");
        let group = "shared_credential = [[\"*.a.test\", \"b.test\"]]\n";
        for (narrow, wide, what, risk) in [
            (
                "",
                group,
                "shared_credential *.a.test, b.test",
                Risk::Notable,
            ),
            (
                "websocket_secret = \"block\"\n",
                "",
                "websocket_secret = \"warn\"",
                Risk::Notable,
            ),
            (
                "",
                "max_connections = 1024\n",
                "max_connections = 1024",
                Risk::Notable,
            ),
            ("body_max_mb = 1\n", "", "body_max_mb = 64", Risk::Notable),
            (
                "",
                "capture = \"headers\"\n",
                "capture = \"headers\"",
                Risk::Info,
            ),
            (
                "capture = \"bodies\"\n",
                "capture = \"bodies\"\ncapture_max_kb = 64\n",
                "capture_max_kb = 64",
                Risk::Info,
            ),
            (
                "",
                "mute = [\"c.test\"]\n",
                "mute https://c.test",
                Risk::Info,
            ),
            ("ca_roots = false\n", "", "ca_roots = true", Risk::Info),
            ("", "ask_notice = false\n", "ask_notice = false", Risk::Info),
        ] {
            let (narrow, wide) = (table(narrow), table(wide));
            assert_eq!(seen(&over(&narrow, &wide)), [("network", what, risk)]);
            assert_eq!(over(&wide, &narrow), [], "{what}");
            let app = |network: &str| {
                let network = network.replace("[network]", "[app.demo.network]");
                format!("network = \"none\"\n[app.demo]\ncmd = [\"bash\"]\n{network}")
            };
            let of_app = over(&app(&narrow), &app(&wide));
            assert_eq!(seen(&of_app), [("network", what, risk)]);
            assert_eq!(app_of(&of_app[0]), Some("demo"));
        }
        // Over no network at all, the settings compared are those a network has unset.
        let none = "network = \"none\"\n";
        let mode = ("network", "mode = ask", Risk::Notable);
        assert_eq!(seen(&over(none, &table(""))), [mode]);
        let of_group = (
            "network",
            "shared_credential *.a.test, b.test",
            Risk::Notable,
        );
        assert_eq!(seen(&over(none, &table(group))), [mode, of_group]);
        for written in [
            "websocket_secret = \"warn\"\n",
            "max_connections = 512\n",
            "body_max_mb = 64\n",
            "capture = \"off\"\n",
            "ca_roots = true\n",
            "ask_notice = true\n",
            "pool = false\nhttp2 = [\"a.test\"]\nidle_timeout = \"5m\"\n",
        ] {
            assert_eq!(over(&table(""), &table(written)), [], "{written}");
        }
        let within = table("shared_credential = [[\"x.a.test\", \"b.test\"]]\n");
        assert_eq!(over(&table(group), &within), []);
    }

    /// What an app launches with that folding it onto the baseline does not carry is a grant too: a
    /// home shared by every project where each had its own, what is appended to the command, and an
    /// install step a bundle brings. A new app has no home of its own to open.
    #[test]
    fn the_home_the_contract_and_the_install_steps_of_an_app_are_grants() {
        let app = |lines: &str| format!("[app.demo]\ncmd = [\"bash\"]\n{lines}");
        let apart = app("home_scope = \"project\"\n");
        let home = [("home_scope", "global", Risk::Notable)];
        assert_eq!(seen(&over(&apart, &app(""))), home);
        assert_eq!(over(&app(""), &apart), []);
        assert_eq!(seen(&over("", &app(""))), [("cmd", "bash", Risk::Info)]);

        let told = app("contract = { arg = \"--note\" }\n");
        let of_contract = over(&app(""), &told);
        let [contract] = &of_contract[..] else {
            panic!("{of_contract:?}");
        };
        assert_eq!((contract.field, contract.risk), ("contract", Risk::Info));
        assert!(contract.what.starts_with("--note "), "{contract:?}");
        assert_eq!(over(&told, &told), []);
        assert_eq!(over(&told, &app("")), []);

        let without = resolved(&app(""), TrustState::Trusted);
        let mut with = without.clone();
        let step = crate::config::BundleProvision {
            bundle: "tools".into(),
            argv: vec!["npm".into(), "ci".into()],
        };
        with.apps.get_mut("demo").unwrap().provisions.push(step);
        let of_step = grants(without.clone(), with.clone());
        assert_eq!(
            seen(&of_step),
            [("provision", "npm ci (tools)", Risk::Info)]
        );
        assert_eq!(app_of(&of_step[0]), Some("demo"));
        assert_eq!(grants(with.clone(), with.clone()), []);
        assert_eq!(grants(with, without), []);
    }

    #[test]
    fn the_built_in_self_equip_set_is_never_listed() {
        assert_eq!(
            over("network = \"isolated\"\n", "network = \"deny\"\n"),
            vec![]
        );
    }

    #[test]
    fn a_first_approval_lists_what_the_untrusted_resolution_held_back() {
        let toml = "forward = [1455]\n\n[ssh_agent]\nallow = [\"deploy\"]\n\n[seccomp]\nallow = [\"ptrace\"]\n";
        let got = grants(
            resolved(toml, TrustState::Untrusted),
            resolved(toml, TrustState::Trusted),
        );
        assert_eq!(
            seen(&got),
            vec![
                ("seccomp", "ptrace", Risk::High),
                ("ssh_agent", "deploy", Risk::High),
                ("[apps] read_project_pool", "true", Risk::Notable),
                ("forward", "1455", Risk::Notable),
            ]
        );
    }

    /// Turning off the prompt before a signature is a grant of its own, and turning it on is none.
    #[test]
    fn a_prompt_turned_off_before_a_signature_is_named() {
        let asking = "[ssh_agent]\nallow = [\"deploy\"]\nconfirm = true\n";
        let silent = "[ssh_agent]\nallow = [\"deploy\"]\nconfirm = false\n";
        let got = over(asking, silent);
        assert_eq!(
            seen(&got),
            [("ssh_agent", "confirm = false", Risk::Notable)]
        );
        assert_eq!(got[0].why, "signatures no longer confirmed");
        assert_eq!(over(silent, asking), []);
    }

    /// Approval switches on a project's apps reading its `sbx run` pool by default, so a first
    /// approval names it; a project that turns it off grants nothing there.
    #[test]
    fn a_first_approval_names_the_project_pool_unless_the_project_turns_it_off() {
        let named = |toml: &str| {
            seen(&grants(
                resolved(toml, TrustState::Untrusted),
                resolved(toml, TrustState::Trusted),
            ))
            .iter()
            .any(|(field, _, _)| *field == "[apps] read_project_pool")
        };
        assert!(named("forward = [1455]\n"), "on by default once approved");
        assert!(
            !named("[apps]\nread_project_pool = false\n"),
            "turned off by the project"
        );
    }

    #[test]
    fn an_app_grant_is_named_under_the_app_and_a_baseline_one_once() {
        let before = "[app.demo]\ncmd = [\"bash\"]\n";
        let after = "binds = [\"/srv/a\"]\n\n[app.demo]\ncmd = [\"bash\"]\n\n[app.demo.network]\nmode = \"shared\"\n";
        let got = over(before, after);
        assert_eq!(
            got.iter()
                .map(|g| (app_of(g), g.field, g.what.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (Some("demo"), "network", "shared"),
                (None, "binds", "/srv/a (ro)"),
            ]
        );
    }

    /// One grant that several apps receive is one grant, of them all, and each app is in it once,
    /// though two of its own lists give it. What weighs otherwise in one of them is a grant of
    /// that app alone.
    #[test]
    fn a_grant_several_apps_receive_is_named_once_with_them_all() {
        let of = |shared: &str, own: &str, deny: &str| {
            let app = |name: &str, more: &str| {
                format!(
                    "[app.{name}]\ncmd = [\"x\"]\nnetwork.mode = \"deny\"\n\
                     network.allow = [{own}]\nnetwork.deny = [{deny}]\n{more}"
                )
            };
            let secret = "[app.c.secret.\"h.test\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\n\
                          type = \"raw\"\n";
            format!("[apps.network]\ndeny = [{shared}]\n")
                + &app("b", "")
                + &app("a", "")
                + &app("c", secret)
        };
        let before = of("\"no.test\"", "", "\"no.test\"");
        let after = of("", "\"{GET} h.test\"", "");
        let got = over(&before, &after);
        let named: Vec<(Vec<&str>, &str, Risk)> = (got.iter())
            .map(|g| {
                let apps = g.apps.iter().map(String::as_str).collect();
                (apps, g.what.as_str(), g.risk)
            })
            .collect();
        assert_eq!(
            named,
            [
                (vec!["c"], "allow {GET} https://h.test", Risk::High),
                (vec!["a", "b", "c"], "deny https://no.test", Risk::Notable),
                (vec!["a", "b"], "allow {GET} https://h.test", Risk::Info),
            ]
        );
    }

    /// A rule the baseline gains is weighed again under an app whose own credential goes to its
    /// host, written alike or not: the baseline's line says nothing of that credential.
    #[test]
    fn a_rule_that_weighs_more_under_an_app_is_named_there_too() {
        let of = |rule: &str, app: &str| {
            format!(
                "[network]\nmode = \"deny\"\nallow = [{rule}]\n[app.x]\ncmd = [\"x\"]\n{app}\
                 [app.x.secret.\"h.test\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\n\
                 type = \"raw\"\n[app.y]\ncmd = [\"x\"]\n{app}"
            )
        };
        for (rule, app) in [
            ("{GET,HEAD} h.test", ""),
            ("h.test", "network.default_methods = [\"*\"]\n"),
        ] {
            let got = over(&of("", app), &of(&format!("\"{rule}\""), app));
            let named: Vec<(Option<&str>, Risk, &str)> = (got.iter())
                .map(|g| (app_of(g), g.risk, g.why.as_str()))
                .collect();
            let widened = "widens what an injected credential can do";
            let expected = [(Some("x"), Risk::High, widened), (None, Risk::Info, "")];
            assert_eq!(named, expected, "{rule}");
        }
    }

    /// The rules the baseline's lines name are not named again under an app that inherits them,
    /// though its `default_methods` makes other rules of them. One is named under the app where it
    /// is more than its line of the baseline: for a verb that line does not grant, on another
    /// plane, to a destination a credential of the app goes to or a reservation of the app opens
    /// to some, and where the baseline has no line for it, holding it already.
    #[test]
    fn an_app_repeats_no_rule_a_line_of_the_baseline_says() {
        let app = |body: &str| format!("[app.x]\ncmd = [\"x\"]\n{body}");
        let network = |allow: &str| format!("[network]\nmode = \"deny\"\nallow = [{allow}]\n");
        let own = |allow: &str| format!("network.mode = \"deny\"\nnetwork.allow = [{allow}]\n");
        let secret = "[app.x.secret.\"h.test\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\n\
                      type = \"raw\"\n";
        let (none, held) = (network("\"a.test\""), network("\"a.test\", \"h.test\""));
        let widened = "widens what an injected credential can do";
        let verbs = "network.default_methods = [\"*\"]\n";
        type Named<'a> = &'a [(bool, &'a str, &'a str)];
        let cases: [(String, String, Named); 9] = [
            (
                none.clone() + &app(""),
                network("\"a.test\", \"h.test\", \"*.w.test\", \"h.test/p\"") + &app(""),
                &[
                    (false, "*.w.test", "every subdomain"),
                    (false, "h.test", ""),
                    (false, "h.test/p", ""),
                ],
            ),
            (
                none.clone() + &app(secret),
                held.clone() + &app(secret),
                &[(true, "{GET,HEAD} h.test", widened), (false, "h.test", "")],
            ),
            (
                held.clone() + &app(""),
                held.clone() + &app(verbs),
                &[(true, "a.test", ""), (true, "h.test", "")],
            ),
            (
                none.clone() + &app(&own("")),
                network("\"a.test\", \"{GET} h.test\"") + &app(&own("\"{GET,POST} h.test\"")),
                &[(false, "{GET} h.test", ""), (true, "{GET,POST} h.test", "")],
            ),
            (
                none.clone() + &app(&own("")),
                held.clone() + &app(&own("\"{GET,WS} h.test\"")),
                &[(false, "h.test", ""), (true, "{GET,WS} h.test", "")],
            ),
            (
                none.clone() + &app(&own("")),
                held.clone() + &app(&own("\"tcp://h.test:443\"")),
                &[
                    (true, "tcp://h.test:443", "raw TCP, not inspected"),
                    (false, "h.test", ""),
                ],
            ),
            (
                none.clone() + &app(&own("")),
                held.clone()
                    + &app(&own(""))
                    + "[app.x.network.reserve.\"h.test\"]\nby = [\"curl\"]\n",
                &[
                    (false, "h.test", ""),
                    (true, "{GET,HEAD} h.test", "only for curl"),
                ],
            ),
            (
                none.clone() + &app(&own("")),
                network("\"a.test\"")
                    + "[network.reserve.\"h.test\"]\nby = [\"curl\"]\n"
                    + &app(&own("\"{GET} h.test\"")),
                &[
                    (false, "h.test", "only for curl"),
                    (true, "{GET} h.test", ""),
                ],
            ),
            (
                app(""),
                held.clone() + &app(""),
                &[(false, "a.test", ""), (false, "h.test", "")],
            ),
        ];
        for (at, (before, after, expected)) in cases.into_iter().enumerate() {
            let got = over(&before, &after);
            let mut named: Vec<(bool, String, &str)> = (got.iter())
                .filter_map(|g| {
                    let rule = g.what.strip_prefix("allow ")?.replace("https://", "");
                    Some((!g.apps.is_empty(), rule, g.why.as_str()))
                })
                .collect();
            let mut expected: Vec<(bool, String, &str)> = (expected.iter())
                .map(|(app, rule, why)| (*app, rule.to_string(), *why))
                .collect();
            named.sort();
            expected.sort();
            assert_eq!(named, expected, "case {at}");
        }
    }

    /// Which rules reach a host a credential goes to: the ones that name it, and every `*.domain`
    /// it falls under, on a whole label.
    #[test]
    fn a_rule_reaches_a_credential_by_its_host_or_a_domain_above_it() {
        let text = |host: &str| {
            format!("[secret.\"{host}\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\ntype = \"raw\"\n")
        };
        let secrets =
            resolved(&(text("a.b.test") + &text("c.test/p")), TrustState::Trusted).secrets;
        let hosts = CredentialHosts::of(&secrets);
        let reached = |rule: &str| hosts.reached_by(&crate::allowlist::classify(rule).unwrap());
        for rule in [
            "a.b.test",
            "a.b.test/x",
            "tcp://a.b.test:22",
            "*.a.b.test",
            "*.b.test",
            "*.test",
            "c.test",
            "*.c.test",
        ] {
            assert!(reached(rule), "{rule}");
        }
        for rule in [
            "b.test",
            "x.a.b.test",
            "*.x.a.b.test",
            "*.est",
            "*.x.test",
            "192.0.2.1",
        ] {
            assert!(!reached(rule), "{rule}");
        }
    }

    #[test]
    fn a_rule_lists_every_trait_it_shows() {
        let got = over(
            "[network]\nmode = \"deny\"\n",
            "[network]\nmode = \"deny\"\nallow = [\"tcp://10.0.0.5:5432\"]\n",
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].risk, Risk::Notable);
        assert_eq!(
            got[0].why,
            "raw TCP, not inspected, a private address, a port an internal service listens on"
        );
    }

    /// What a package is built from is granted with it, and is not the whole of it: which file it
    /// runs and what it is patched against are its table's, so a change to either is named, in the
    /// project's packages and in an app's.
    #[test]
    fn a_change_to_what_a_package_runs_or_is_built_against_is_named() {
        let text = |under: &str, table: &str| {
            format!(
                "[{under}packages]\nx = \"tarball:https://a.test/x.tar.gz\"\n\
                 [{under}tarball.x]\n{table}\n"
            )
        };
        let base = "main = \"bin/x\"\nlibs = [\"gtk3\"]";
        let many = "main = \"bin/x\"\nlibs = [\"a\", \"b\", \"c\", \"d\", \"e\", \"f\", \"g\"]";
        let cases = [
            ("", "built or fetched for the cage"),
            (
                "main = \"bin/y\"\nlibs = [\"gtk3\"]",
                "`bin/x` is now the program inside the artefact",
            ),
            (
                "libs = [\"gtk3\"]",
                "`bin/x` is now the program inside the artefact",
            ),
            ("main = \"bin/x\"", "the build now patches against gtk3"),
            (many, "the build now patches against gtk3"),
            (
                "main = \"bin/y\"",
                "`bin/x` is now the program inside the artefact, \
                 the build now patches against gtk3",
            ),
        ];
        for under in ["", "app.a."] {
            let app = if under.is_empty() {
                ""
            } else {
                "[app.a]\ncmd = [\"x\"]\n"
            };
            let why = |before: &str, after: &str| {
                let got: Vec<Grant> = over(&format!("{app}{before}"), &format!("{app}{after}"));
                let named: Vec<_> = (got.iter())
                    .map(|g| (g.field, g.what.as_str(), g.risk, g.apps.len()))
                    .collect();
                let from = match after.contains("y.tar.gz") {
                    true => "x -> tarball:https://a.test/y.tar.gz",
                    false => "x -> tarball:https://a.test/x.tar.gz",
                };
                let one = ("packages", from, Risk::Info, usize::from(!app.is_empty()));
                assert!(named.iter().all(|named| *named == one), "{named:?}");
                assert!(named.len() < 2, "{named:?}");
                got.into_iter().next().map(|g| g.why)
            };
            let after = text(under, base);
            for (before, said) in cases {
                let before = match before {
                    "" => String::new(),
                    table => text(under, table),
                };
                assert_eq!(why(&before, &after).as_deref(), Some(said), "{before}");
            }
            assert_eq!(why(&after, &after), None);
            let moved = after.replace("x.tar.gz", "y.tar.gz");
            assert_eq!(why(&after, &moved), why("", &after));
            for (table, said) in [
                (
                    "libs = [\"gtk3\"]",
                    "no longer says which file in the artefact is the program",
                ),
                (
                    "main = \"bin/x\"",
                    "the build no longer patches against extra nixpkgs attributes",
                ),
                (
                    many,
                    "the build now patches against a, b, c, d, e and 2 more",
                ),
            ] {
                assert_eq!(why(&after, &text(under, table)).as_deref(), Some(said));
            }
        }
    }

    /// A package is named with where it comes from, which its name does not tell, and marked where
    /// something besides its address decides what is built: a command of its own, or a flake, named
    /// or written in the config. One whose origin changes under the same name is approved anew, and
    /// so is one whose command changes, which says nothing of it in its name.
    #[test]
    fn a_package_is_named_with_where_it_comes_from() {
        let built = "built or fetched for the cage";
        let found = "fetched from the address a command of its own prints";
        let resolved = |kind: &str| {
            let declared =
                format!("[packages]\nx = \"{kind}:resolve\"\n[{kind}.x]\nresolve = [\"a\"]\n");
            (declared, format!("x -> {kind}:resolve"))
        };
        let plain = |from: &str| {
            (
                format!("[packages]\nx = \"{from}\"\n"),
                format!("x -> {from}"),
            )
        };
        let inline = "[flakes.x]\nflake = \"{ outputs = _: {}; }\"\nattr = \"y\"\n";
        let cases = [
            (plain("nix:demo"), Risk::Info, built),
            (plain("mise:npm:demo"), Risk::Info, built),
            (plain("deb:https://a.test/x.deb"), Risk::Info, built),
            (
                (inline.to_string(), "x -> flake:y".to_string()),
                Risk::Notable,
                "built as the flake it is written as says",
            ),
            (
                plain("flake:github:someone/demo#x"),
                Risk::Notable,
                "built as the flake it names says",
            ),
            (resolved("deb"), Risk::Notable, found),
            (resolved("appimage"), Risk::Notable, found),
            (resolved("tarball"), Risk::Notable, found),
            (resolved("binary"), Risk::Notable, found),
        ];
        for ((declared, what), risk, why) in cases {
            for before in ["", "[packages]\nx = \"nix:other\"\n"] {
                let got = over(before, &declared);
                let named: Vec<_> = (got.iter())
                    .map(|g| (g.field, g.what.as_str(), g.risk, g.why.as_str()))
                    .collect();
                assert_eq!(
                    named,
                    [("packages", what.as_str(), risk, why)],
                    "{declared}"
                );
            }
        }
        for kind in ["deb", "appimage", "tarball", "binary"] {
            let (declared, what) = resolved(kind);
            let other = declared.replace("[\"a\"]", "[\"b\"]");
            assert!(over(&declared, &declared).is_empty(), "{kind}");
            let got = over(&declared, &other);
            let named: Vec<_> = (got.iter()).map(|g| (g.what.as_str(), g.risk)).collect();
            assert_eq!(named, [(what.as_str(), Risk::Notable)], "{kind}");
        }
    }

    /// The mise files a project adds are approved with it: one more is named, and so are those it
    /// had once mise reads them in another order, which is what decides between two that declare the
    /// same thing. One it no longer lists is nothing to approve.
    #[test]
    fn a_mise_file_added_or_ranked_otherwise_is_named() {
        type Named = (&'static str, &'static str, Risk);
        let file = |name| ("mise_files", name, Risk::Notable);
        let order = |names| ("mise_files", names, Risk::Info);
        let cases: [(&[&str], &[&str], &[Named]); 9] = [
            (
                &[],
                &["a.toml", "b.toml"],
                &[file("a.toml"), file("b.toml")],
            ),
            (&["a.toml"], &["b.toml", "a.toml"], &[file("b.toml")]),
            (&["a.toml", "b.toml"], &["b.toml"], &[]),
            (&["a.toml", "b.toml"], &["a.toml", "b.toml"], &[]),
            (
                &["a.toml", "b.toml"],
                &["b.toml", "a.toml"],
                &[order("b.toml, a.toml")],
            ),
            (
                &["a.toml", "b.toml", "x.toml"],
                &["b.toml", "c.toml", "a.toml"],
                &[file("c.toml"), order("b.toml, a.toml")],
            ),
            // A file of a `conf.d` directory is below the others wherever it is listed.
            (
                &["a.toml", "mise/conf.d/b.toml"],
                &["mise/conf.d/b.toml", "a.toml"],
                &[],
            ),
            (
                &["conf.d/a.toml", "z.toml", "conf.d/b.toml"],
                &["conf.d/b.toml", "conf.d/a.toml", "z.toml"],
                &[order("conf.d/b.toml, conf.d/a.toml, z.toml")],
            ),
            // What cannot name a file adds none.
            (&[], &["../a.toml", "mise.toml"], &[]),
        ];
        let text = |names: &[&str]| format!("mise_files = {names:?}\n");
        for (before, after, said) in cases {
            let got = over(&text(before), &text(after));
            assert_eq!(seen(&got), said, "{before:?} then {after:?}");
        }
        let one = text(&["a.toml"]);
        let untrusted = resolved(&one, TrustState::Untrusted);
        let first = grants(untrusted, resolved(&one, TrustState::Trusted));
        assert!(seen(&first).contains(&file("a.toml")), "{first:?}");
    }

    fn inputs(files: &[(&str, &str)]) -> crate::trust::TrustInputs {
        files
            .iter()
            .map(|(name, text)| (name.to_string(), text.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn a_mise_tool_added_or_moved_to_another_version_is_a_grant() {
        let was = inputs(&[("mise.toml", "[tools]\nnode = \"20\"\npython = \"3.12\"\n")]);
        let now = inputs(&[
            (
                "mise.toml",
                "[tools]\nnode = \"22\"\npython = \"3.12\"\n\"nix:jq\" = \"1.7\"\n",
            ),
            ("sops:secrets.enc.yaml", "[tools]\nignored = \"1\"\n"),
            (".tool-versions", "ruby 3.3\n"),
        ]);
        assert_eq!(
            seen(&mise_grants(Some(&was), &now)),
            vec![
                ("mise", "nix:jq@1.7", Risk::Info),
                ("mise", "node@22", Risk::Info),
                ("mise", "ruby@3.3", Risk::Info),
            ]
        );
        assert_eq!(mise_grants(Some(&was), &was), vec![]);
    }

    /// Every section of the mise files is approved with them, so each declaration that is new or
    /// written otherwise is named: a variable by its name alone, marked when it steers what programs
    /// load or when a command works it out; a directive, a hook or a setting, marked; a tool whose
    /// options changed under the same version. What is declared nowhere any more is not.
    #[test]
    fn what_a_mise_file_declares_beside_its_tools_is_named() {
        use Risk::{Info, Notable};
        type Files = &'static [(&'static str, &'static str)];
        type Named = &'static [(&'static str, Risk)];
        let (low, high) = ("mise.toml", "mise.local.toml");
        let cases: [(&str, Files, Files, Named); 31] = [
            (
                "a variable",
                &[],
                &[("mise.toml", "[env]\nA = \"1\"")],
                &[("env.A", Info)],
            ),
            (
                "names that steer",
                &[],
                &[(
                    "mise.toml",
                    "[env]\nLD_PRELOAD = \"x\"\nPATH = \"x\"\nMISE_ENV = \"x\"",
                )],
                &[
                    ("env.LD_PRELOAD", Notable),
                    ("env.MISE_ENV", Notable),
                    ("env.PATH", Notable),
                ],
            ),
            (
                "another value",
                &[("mise.toml", "[env]\nA = \"1\"\nB = \"1\"")],
                &[("mise.toml", "[env]\nA = \"2\"\nB = \"1\"")],
                &[("env.A", Info)],
            ),
            (
                "a variable gone",
                &[("mise.toml", "[env]\nA = \"1\"\nB = \"1\"")],
                &[("mise.toml", "[env]\nB = \"1\"")],
                &[],
            ),
            (
                "a list of tables",
                &[("mise.toml", "[env]\nA = \"1\"")],
                &[(
                    "mise.toml",
                    "[[env]]\nA = \"1\"\n[[env]]\nB = 3\n_.path = \"b\"",
                )],
                &[("env.B", Info), ("env._.path", Notable)],
            ),
            (
                "the file above lets go of a name",
                &[
                    ("mise.toml", "[env]\nA = \"1\""),
                    ("mise.local.toml", "[env]\nA = \"2\""),
                ],
                &[("mise.toml", "[env]\nA = \"1\""), ("mise.local.toml", "")],
                &[("env.A", Info)],
            ),
            (
                "a declaration the file above covers",
                &[
                    ("mise.toml", "[env]\nA = \"1\""),
                    ("mise.local.toml", "[env]\nA = \"2\""),
                ],
                &[
                    ("mise.toml", "[env]\nA = \"{{ exec(command='x') }}\""),
                    ("mise.local.toml", "[env]\nA = \"2\""),
                ],
                &[("env.A", Notable)],
            ),
            (
                "a name moves to another file",
                &[("mise.toml", "[env]\nA = \"1\"")],
                &[("mise.local.toml", "[env]\nA = \"1\"")],
                &[],
            ),
            (
                "a command",
                &[],
                &[(
                    "mise.toml",
                    "[env]\nA = \"{{ exec(command='x') }}\"\nB = \"executor\"\nC = \"{{ cwd }}\"\n\
                     D = { value = \"{% set v = exec(command='x') %}\" }",
                )],
                &[
                    ("env.A", Notable),
                    ("env.B", Info),
                    ("env.C", Info),
                    ("env.D", Notable),
                ],
            ),
            (
                "directives",
                &[],
                &[(
                    "mise.toml",
                    "[env]\n_.file = \"f\"\n_.source = \"s\"\nmise.path = [\"b\"]",
                )],
                &[
                    ("env._.file", Notable),
                    ("env._.source", Notable),
                    ("env.mise.path", Notable),
                ],
            ),
            (
                "a directive written otherwise",
                &[("mise.toml", "[env]\n_.source = \"s\"\n_.file = \"f\"")],
                &[("mise.toml", "[env]\n_.source = \"t\"\n_.file = \"f\"")],
                &[("env._.source", Notable)],
            ),
            (
                "an [env] of another shape",
                &[],
                &[("mise.toml", "env = [\"x\"]")],
                &[("env", Notable)],
            ),
            (
                "sections",
                &[],
                &[(
                    "mise.toml",
                    "env_file = \"f\"\nmin_version = \"1\"\nunheard_of = 1\n[hooks]\nenter = \"x\"\n\
                     [tasks.t]\nrun = \"x\"\n[settings]\nexperimental = true",
                )],
                &[
                    ("env_file", Notable),
                    ("hooks", Notable),
                    ("min_version", Info),
                    ("settings", Notable),
                    ("tasks", Info),
                    ("unheard_of", Notable),
                ],
            ),
            (
                "a hook beside one that was there",
                &[("mise.toml", "[hooks]\nenter = \"x\"")],
                &[("mise.toml", "[hooks]\nenter = \"x\"\nleave = \"y\"")],
                &[("hooks", Notable)],
            ),
            (
                "a hook gone",
                &[("mise.toml", "[hooks]\nenter = \"x\"")],
                &[("mise.toml", "")],
                &[],
            ),
            (
                "options under the same version",
                &[("mise.toml", "[tools]\nnode = \"20\"")],
                &[(
                    "mise.toml",
                    "[tools]\nnode = { version = \"20\", postinstall = \"x\" }",
                )],
                &[("node@20 (postinstall)", Notable)],
            ),
            (
                "options of one version of several",
                &[],
                &[(
                    "mise.toml",
                    "[tools]\nnode = [\"20\", { version = \"22\", postinstall = \"x\" }]",
                )],
                &[("node@20, also 22 (postinstall)", Notable)],
            ),
            (
                "more options than a line names",
                &[],
                &[(
                    "mise.toml",
                    "[tools]\nnode = { version = \"20\", a = 1, b = 1, c = 1, d = 1, e = 1, f = 1 }",
                )],
                &[("node@20 (a, b, c, d, e and 1 more)", Notable)],
            ),
            (
                "a second version",
                &[("mise.toml", "[tools]\nnode = [\"20\"]")],
                &[("mise.toml", "[tools]\nnode = [\"20\", \"22\"]")],
                &[("node@20, also 22", Info)],
            ),
            (
                "a first version beside one that was there",
                &[("mise.toml", "[tools]\nnode = [\"20\", \"22\"]")],
                &[("mise.toml", "[tools]\nnode = [\"21\", \"22\"]")],
                &[("node@21", Info)],
            ),
            (
                "the same versions in another order",
                &[("mise.toml", "[tools]\nnode = [\"20\", \"22\"]")],
                &[("mise.toml", "[tools]\nnode = [\"22\", \"20\"]")],
                &[("node@22", Info)],
            ),
            (
                "more versions than a line names, one of them twice",
                &[],
                &[(
                    "mise.toml",
                    "[tools]\nnode = [\"1\", { version = \"2\" }, \"3\", \"3\", \"4\", \"5\", \"6\", \"7\", \"1\"]",
                )],
                &[("node@1, also 2, 3, 4, 5, 6 and 1 more", Info)],
            ),
            (
                "a version the file above covers",
                &[
                    ("mise.toml", "[tools]\nnode = \"18\""),
                    ("mise.local.toml", "[tools]\nnode = \"20\""),
                ],
                &[
                    ("mise.toml", "[tools]\nnode = \"19\""),
                    ("mise.local.toml", "[tools]\nnode = \"20\""),
                ],
                &[("node@20, also 19", Info)],
            ),
            (
                "a version above one the file covers still",
                &[
                    ("mise.toml", "[tools]\nnode = \"18\""),
                    ("mise.local.toml", "[tools]\nnode = \"20\""),
                ],
                &[
                    ("mise.toml", "[tools]\nnode = \"18\""),
                    ("mise.local.toml", "[tools]\nnode = \"21\""),
                ],
                &[("node@21", Info)],
            ),
            (
                "a version left empty",
                &[],
                &[("mise.toml", "[tools]\nnode = \"\"")],
                &[("node@latest", Info)],
            ),
            (
                "a version a command gives",
                &[],
                &[("mise.toml", "[tools]\nnode = \"{{ exec(command='x') }}\"")],
                &[("node@{{ exec(command='x') }}", Notable)],
            ),
            (
                "a tool sbx cannot resolve",
                &[],
                &[("mise.toml", "[tools]\n\"nix:a b\" = \"1\"")],
                &[("nix:a b", Notable)],
            ),
            (
                "another version among those of a plain list",
                &[(".tool-versions", "ruby 3.3 3.2 # one")],
                &[(".tool-versions", "ruby 3.3 3.1 # two")],
                &[("ruby@3.3, also 3.1", Info)],
            ),
            (
                "a comment of a plain list",
                &[(".tool-versions", "ruby 3.3 # one")],
                &[(".tool-versions", "# two\n\nruby  3.3")],
                &[],
            ),
            (
                "a sops file",
                &[],
                &[("sops:s.yaml", "[env]\nA = \"1\"")],
                &[],
            ),
            (
                "a file that no longer parses",
                &[("mise.toml", "[env]\nA = \"1\"")],
                &[("mise.toml", "[env\nA = \"1\"")],
                &[("mise.toml", Notable)],
            ),
        ];
        for (what, before, after, said) in cases {
            let ranked = |files: Files| {
                let mut files = files.to_vec();
                files.sort_by_key(|(name, _)| (*name != high, *name != low));
                inputs(&files)
            };
            let got = mise_grants(Some(&ranked(before)), &ranked(after));
            let mut got: Vec<(&str, Risk)> = seen(&got)
                .into_iter()
                .map(|(field, what, risk)| {
                    assert_eq!(field, "mise");
                    (what, risk)
                })
                .collect();
            got.sort();
            let mut said = said.to_vec();
            said.sort();
            assert_eq!(got, said, "{what}");
        }
    }

    /// A variable that chooses the files mise reads says so, whichever it is and whatever works its
    /// value out: the mise it reaches reads what the review does not show.
    #[test]
    fn a_variable_that_has_mise_read_other_files_says_so() {
        for name in crate::sandbox::MISE_FILE_ENV_KEYS {
            for value in ["prod", "{{ exec(command='x') }}"] {
                let text = format!("[env]\n{name} = \"{value}\"\n");
                let got = mise_grants(None, &inputs(&[("mise.toml", &text)]));
                let what = format!("env.{name}");
                assert_eq!(seen(&got), [("mise", what.as_str(), Risk::Notable)]);
                assert_eq!(got[0].why, BY_ANOTHER_FILE);
            }
        }
    }

    /// A sops file is approved with the config that names it, its values and its metadata alike: one
    /// that is new or holds other contents is named, one that is as it was or is gone is not.
    #[test]
    fn a_sops_file_new_or_changed_is_named() {
        let was = inputs(&[
            ("mise.toml", ""),
            ("sops:kept.yaml", "a"),
            ("sops:changed.yaml", "a"),
            ("sops:gone.yaml", "a"),
        ]);
        let now = inputs(&[
            ("mise.toml", "[env]\nA = \"1\"\n"),
            ("sops:kept.yaml", "a"),
            ("sops:changed.yaml", "b"),
            ("sops:new.yaml", "a"),
        ]);
        let got = sops_grants(Some(&was), &now);
        let named = [
            ("sops", "changed.yaml", Risk::Notable),
            ("sops", "new.yaml", Risk::Notable),
        ];
        assert_eq!(seen(&got), named);
        assert_ne!(got[0].why, got[1].why);
        assert_eq!(sops_grants(None, &now).len(), 3);
    }

    /// Two contents of the covered files declare the same when only their writing differs, which a
    /// file that does not parse cannot be said to do.
    #[test]
    fn the_covered_files_declare_the_same_whatever_their_writing() {
        type Files<'a> = &'a [(&'a str, &'a str)];
        let one = "[env]\nA = \"1\"\n[hooks]\nenter = \"x\"\n";
        let cases: [(Files, Files, bool); 9] = [
            (&[], &[], true),
            (&[("mise.toml", one)], &[("mise.toml", one)], true),
            (
                &[("mise.toml", one)],
                &[("mise.toml", "# why\nenv.A = '1'\nhooks = { enter = 'x' }")],
                true,
            ),
            (
                &[("mise.toml", one)],
                &[("mise.toml", "[env]\nA = \"1\"\n")],
                false,
            ),
            (&[("mise.toml", one)], &[], false),
            (&[("mise.toml", "")], &[("mise.toml", "[")], false),
            (&[("mise.toml", "[")], &[("mise.toml", "")], false),
            (&[("mise.toml", "[")], &[("mise.toml", "[")], true),
            (&[("sops:s", "a")], &[("sops:s", "b")], false),
        ];
        for (before, after, same) in cases {
            let got = covers_the_same(&inputs(before), &inputs(after));
            assert_eq!(got, same, "{before:?} then {after:?}");
        }
    }

    /// A mise file may declare thousands of names: those of one explanation are named up to a number
    /// and counted past it, so none of another explanation is pushed out of sight.
    #[test]
    fn the_names_a_mise_file_declares_are_named_up_to_a_number() {
        let lines = |count: usize| -> Vec<(String, Risk)> {
            let names: String = (0..count).map(|n| format!("N{n:03} = \"1\"\n")).collect();
            let text = format!("[env]\n{names}LD_PRELOAD = \"x\"\n");
            let got = mise_grants(None, &inputs(&[("mise.toml", &text)]));
            got.into_iter().map(|g| (g.what, g.risk)).collect()
        };
        let steers = ("env.LD_PRELOAD".to_string(), Risk::Notable);
        let all = lines(MISE_NAMED);
        assert_eq!(all.len(), MISE_NAMED + 1);
        assert!(all.contains(&steers), "{all:?}");
        let cut = lines(MISE_NAMED + 7);
        assert_eq!(cut.len(), MISE_NAMED + 2);
        assert!(cut.contains(&steers), "{cut:?}");
        let more = ("… and 7 more".to_string(), Risk::Info);
        assert!(cut.contains(&more), "{cut:?}");
    }

    #[test]
    fn a_first_approval_grants_every_mise_tool_and_an_unreadable_file_is_flagged() {
        let now = inputs(&[
            ("mise.toml", "[tools]\nnode = \"22\"\n"),
            (".mise.toml", "not toml ["),
        ]);
        assert_eq!(
            seen(&mise_grants(None, &now)),
            vec![
                ("mise", "node@22", Risk::Info),
                ("mise", ".mise.toml", Risk::Notable),
            ]
        );
    }
}

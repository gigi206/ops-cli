//! Synthesize allowlist rules from a run's egress log — the pure core of `sbx app <name> --net-learn`.
//!
//! An app run under its real (unchanged) posture logs every destination it was refused for lack of a
//! rule. `--net-learn` turns those refusals into the allowlist rules that would admit them, so they
//! can be written to the app's profile. Nothing is opened during the run: a refused request stays
//! refused; only what it *announced* (the host/verb/path it lacked) is collected.
//!
//! ONLY the two "not in the allowlist yet" refusal reasons are learnable: `denied-default` (the host
//! is not allowed at all) and `denied-method` (the host is allowed, but not for this verb — including
//! the `WS` pseudo-verb). Every other refusal is deliberately left alone:
//!   - `denied-by-rule` — a deliberate deny the user wrote; auto-overriding it would silently re-open
//!     what they closed.
//!   - a security block (`ssrf-blocked`, `host-mismatch`, `outbound-secret`, `bad-request`, …) —
//!     auto-allowing a security refusal would turn a convenience into a hole.
//!
//! So the reason whitelist is the security boundary of this feature. A reason counts only on the
//! event it was written for: a `deny` on one of the two inspected planes (`https` or `http`), the
//! only events the proxy records those two reasons on ([`learnable`]).
//!
//! Three gates sit beside it.
//!
//! The first is the **plane**. The events come from one ring per session, and a declared operation's
//! per-invocation proxy shares it (its own control socket is not one `sbx net logs` finds) while
//! enforcing the task's own, deliberately narrower `network` list. Such a proxy is hardwired to
//! deny-by-default, so its misses log the learnable `denied-default` — but they say what the *task*
//! was not granted, and writing them into the app's profile would widen the **agent's** allowlist
//! for a destination the operator was never asked about. Every event names the proxy that pushed it
//! ([`LogEvent::plane`]), and only [`Plane::Agent`] is learned from.
//!
//! The second is the **posture**: a refusal is skipped when the policy being learned would have
//! *asked a person* about that destination rather than refusing it. An answer the posture puts to a
//! person is not one a run may pre-empt by being run.
//!
//! The third is what a **person refused** while the app ran, with a `--session` deny rule. The rule
//! ends with the session and what this module writes does not, so a rule that would let in any of
//! what it refused is not proposed ([`refusal_undone`]).
//!
//! # Plane
//!
//! A rule's scheme names a plane, so it is taken from the refusal's `proto` and never guessed from
//! the port: a cleartext (`http://`) refusal yields an `http://` rule at whatever port it used, an
//! inspected one an `https://` rule. Subsumption against the current policy is asked of that same
//! plane — cleartext is strictly opt-in, so an `https://` rule never counts as already covering a
//! cleartext refusal.
//!
//! # Granularity
//!
//! How wide a rule to synthesize is the caller's choice ([`Granularity`]):
//!   - [`Granularity::Domain`] (the default) — one whole-host rule per host: `{*} https://host`
//!     (`{WS} https://host` for a WebSocket). The verb collapses to `{*}`; the path is ignored.
//!   - [`Granularity::Path`] — a subtree per host and top-level path section: `{*} https://host/v1/*`.
//!     Each refused path opens its first path segment as a subtree, so `/v1/chat` + `/v2/models` yield
//!     `/v1/*` **and** `/v2/*` — a predictable one-level section, and never a silent widen to the whole
//!     host. A refusal for the bare root (`/`, no segments) falls back to the host rule, with a note.
//!   - [`Granularity::Exact`] — the exact endpoint per distinct `(host, port, method, path)`:
//!     `{POST} https://host/v1/chat`. The observed verb is kept; the query string is dropped.
//!
//! Nothing is ever dropped silently: a learnable refusal that cannot become a rule (an unusable
//! host, a path no rule can match on its own, a candidate the classifier rejects or one that would
//! undo a person's refusal) and a widening (a method-scoped host opened to `{*}`, a bare root
//! opened to the whole host) are surfaced as [`Synthesis::notes`] for the caller to print. So is a
//! run refused more distinct destinations than it keeps ([`KEPT_MAX`]).
//!
//! # What is read
//!
//! Not the session's event ring: it holds the last decisions of every kind, so the requests a run
//! was allowed would push out what it was refused first. The refusals are taken as they are logged
//! and kept apart, one of each destination ([`Refusals`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use super::control::{LogEvent, LogVerdict, Plane, Proto};
use super::learn::Synthesis;
use super::locks::locked;
use crate::allowlist::{Decision, EgressPolicy, Rule, canonical_segments, classify};
use crate::config::NetworkPolicy;

/// The refusal reasons that mean "this destination is simply not in the allowlist yet" — the only
/// ones a candidate rule may be synthesized from.
const LEARNABLE: [&str; 2] = ["denied-default", "denied-method"];

/// How wide a rule `--net-learn` synthesizes for each refused destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Granularity {
    /// One whole-host rule per host (`{*} https://host`) — the widest, the default.
    #[default]
    Domain,
    /// A path subtree per host and top-level section (`{*} https://host/v1/*`).
    Path,
    /// The exact endpoint per `(host, port, method, path)` (`{POST} https://host/v1/chat`).
    Exact,
}

impl Granularity {
    /// Parse the `--net-learn=<level>` value, or an error naming the accepted levels.
    pub(crate) fn parse(s: &str) -> Result<Self, String> {
        match s {
            "domain" => Ok(Self::Domain),
            "path" => Ok(Self::Path),
            "exact" => Ok(Self::Exact),
            other => Err(format!(
                "unknown --net-learn granularity `{}` (expected `domain`, `path`, or `exact`)",
                crate::diag::visible(other)
            )),
        }
    }

    /// The stable token for this level (for help/diagnostics).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Path => "path",
            Self::Exact => "exact",
        }
    }
}

/// How many distinct destinations of each kind one run keeps ([`Refusals`]). The cage chooses what
/// it asks for, so what is kept of it is bounded; this is far more than the rules anyone would
/// write.
const KEPT_MAX: usize = 1000;

/// What a learning run was refused, taken from the session's log as it is written
/// ([`super::control::LogRing::learn`]).
///
/// Every gate that needs the policy the session started with is passed here, on each refusal: two
/// requests the level does not tell apart may be told apart by a rule, and only one of them is
/// kept.
pub(crate) struct Refusals {
    gran: Granularity,
    /// The policy the session started with, its built-in rules included.
    policy: EgressPolicy,
    kept: Mutex<Kept>,
}

/// The refusals of a run that a rule may be learned from or be held back by.
#[derive(Clone, Default)]
struct Kept {
    /// The agent's own, for lack of a rule.
    missed: Distinct,
    /// The agent's own, for lack of a rule, that the posture puts to a person.
    asked: Distinct,
    /// The agent's requests a `--session` deny rule refused, whether or not the rule is still held.
    by_a_person: Distinct,
    /// How many another plane's proxy pushed into this session's ring. Counted rather than kept,
    /// because a task loop can produce thousands of them and the operator's question is "did any of
    /// my rules come from somewhere else?", not "which".
    foreign: usize,
}

/// One refusal for each distinct destination, in the order they came, at most [`KEPT_MAX`].
#[derive(Clone, Default)]
struct Distinct {
    known: BTreeSet<Destination>,
    events: Vec<LogEvent>,
    /// Whether a destination was left out for want of room.
    cut: bool,
}

impl Distinct {
    fn keep(&mut self, at: Destination, e: &LogEvent) {
        if self.known.contains(&at) {
            return;
        }
        if self.events.len() >= KEPT_MAX {
            self.cut = true;
            return;
        }
        self.known.insert(at);
        self.events.push(e.clone());
    }
}

/// What one level tells a refusal from another by: two refusals of the same one are learned as the
/// same rule, with the same notes, and are let in by the same learned rules, so the one kept speaks
/// for the others. That holds because a learned rule names nothing else of a request: it is matched
/// on the host, the port, the verb and the path in its canonical form, whichever spelling the cage
/// gave the target.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Destination {
    host: String,
    port: u16,
    proto: &'static str,
    reason: String,
    /// At `exact`, the verb. At the others, whether it is a WebSocket's, which no rule for every
    /// verb lets in.
    method: Option<String>,
    /// The canonical path: none of it at `domain`, its first section at `path`, all at `exact`.
    path: Vec<String>,
}

impl Destination {
    fn of(e: &LogEvent, gran: Granularity) -> Self {
        let mut path = canonical_segments(e.path.as_deref().unwrap_or("/"));
        match gran {
            Granularity::Domain => path.clear(),
            Granularity::Path => path.truncate(1),
            Granularity::Exact => {}
        }
        Destination {
            host: e.host.clone(),
            port: e.port,
            proto: e.proto.as_str(),
            reason: e.reason.clone(),
            method: e
                .method
                .clone()
                .filter(|m| gran == Granularity::Exact || m.eq_ignore_ascii_case("WS")),
            path,
        }
    }
}

impl Refusals {
    /// An empty record for a run to be learned at `gran`, under the `policy` its proxy starts with.
    pub(crate) fn new(gran: Granularity, policy: EgressPolicy) -> Self {
        Refusals {
            gran,
            policy,
            kept: Mutex::default(),
        }
    }

    /// Take `e` if it is a refusal this run is learned from. Reads only the agent's own plane
    /// ([`from_agent`]).
    ///
    /// A refusal for lack of a rule is put aside where the policy would **park** the destination
    /// for a live human decision rather than refuse it outright ([`Decision::Ask`], an `ask`
    /// posture with no rule either way). A rule the operator is asked about is theirs to decide,
    /// and a run cannot pre-answer the question by being run. Under `ask` the agent's own proxy
    /// parks such a request and logs the operator's answer (`asked-denied`, not [`LEARNABLE`]), so
    /// an event that reaches this gate and would park is one the posture changed under: its rule is
    /// not this run's to propose. What still learns normally is everything an `ask` posture
    /// genuinely refuses on its own — a WebSocket (opt-in, so it never reaches the default action)
    /// and a cleartext request (opt-in for the same reason) both return a real denial from the
    /// policy.
    ///
    /// It is left out where the policy already admits the destination (subsumption against the
    /// effective policy the run uses, not string-dedup). Defensive: a refused event was not
    /// admitted, but a manual edit between iterations could have added it.
    pub(crate) fn take(&self, e: &LogEvent) {
        let missed = learnable(e);
        if !from_agent(e) {
            locked(&self.kept).foreign += usize::from(missed);
            return;
        }
        if !missed && e.reason != "denied-by-rule" {
            return;
        }
        let verdict = verdict_for(&self.policy, e);
        let at = Destination::of(e, self.gran);
        let mut kept = locked(&self.kept);
        match verdict {
            Decision::Ask if missed => kept.asked.keep(at, e),
            Decision::AllowedBy(_) | Decision::AllowedDefault if missed => {}
            _ if missed => kept.missed.keep(at, e),
            // The configuration's own refusal, which the next launch makes again.
            Decision::DeniedBy(_) => {}
            _ => kept.by_a_person.keep(at, e),
        }
    }

    /// What was taken so far, beside the `--session` deny rules in force.
    pub(crate) fn record(&self, session_deny: Vec<Rule>) -> Record {
        Record {
            gran: self.gran,
            kept: locked(&self.kept).clone(),
            session_deny,
        }
    }
}

/// One run's egress record, as the synthesizer reads it.
pub(crate) struct Record {
    gran: Granularity,
    kept: Kept,
    /// The `--session` deny rules in force as the run ended, whether they refused anything or not.
    pub(crate) session_deny: Vec<Rule>,
}

/// The candidate rules of a run, each with the notes that are only worth printing if it is kept:
/// what it opens beyond what the refusal it comes from asked for.
type Candidates = BTreeMap<String, BTreeSet<String>>;

/// Turn the refusals in `record` into the allowlist rules that would admit them, at the level the
/// run was taken at. Skips any the posture would put to a person instead of refusing
/// ([`Refusals::take`]). Never emits a rule the write path would reject, nor one that lets in what
/// a person refused during the run ([`refusal_undone`]), and never drops a learnable refusal
/// without a note.
pub(crate) fn synthesize(record: &Record) -> Synthesis {
    let Record {
        gran,
        kept,
        session_deny,
    } = record;
    // What a person refused and is not kept could be let in by any rule, and the rule that refused
    // it may be gone: there is none left to propose safely.
    if kept.by_a_person.cut {
        return Synthesis::new(
            Vec::new(),
            vec![format!(
                "nothing is learned from this run — `--session` deny rules refused it more than \
                 {KEPT_MAX} distinct destinations, which is as many as it keeps, so no rule can be \
                 shown to leave those refusals alone"
            )],
        );
    }
    let mut notes: Vec<String> = Vec::new();
    // First, because it qualifies everything below it.
    if kept.missed.cut || kept.asked.cut {
        notes.push(format!(
            "the run was refused more than {KEPT_MAX} distinct destinations — these rules cover \
             the first {KEPT_MAX}, not the whole run"
        ));
    }
    for e in &kept.asked.events {
        notes.push(format!(
            "skipped an egress refusal for `{}:{}` — this posture asks a person about that \
             destination, so the answer is theirs to give, not this run's to learn",
            e.host, e.port
        ));
    }

    // The refusals to learn from, each with the host part of its rule. A refusal we cannot even
    // shape into a host token is surfaced here, never silently dropped.
    let mut usable: Vec<(&LogEvent, String)> = Vec::new();
    for e in &kept.missed.events {
        let Some(host) = host_token(&e.host, e.port, e.proto) else {
            notes.push(format!(
                "skipped an egress refusal for an unusable host `{}:{}`",
                e.host, e.port
            ));
            continue;
        };
        usable.push((e, host));
    }
    let foreign = kept.foreign;
    if foreign > 0 {
        notes.push(format!(
            "skipped {foreign} egress refusal(s) another plane logged into this session's ring — \
             a declared task's proxy, a distro build's, or one whose origin was not recorded. \
             What such a refusal asked for is declared with the task or the build, so opening it \
             here would widen this profile for something the app never asked for"
        ));
    }

    let mut rules = Candidates::new();
    match gran {
        Granularity::Domain => build_domain(&usable, &mut rules),
        Granularity::Path => build_path(&usable, &mut rules, &mut notes),
        Granularity::Exact => build_exact(&usable, &mut rules, &mut notes),
    }

    // Final gate: never hand the write path a rule its own classifier would reject. The host
    // already passed a sanity gate, but the path did not: it comes from `canonical_segments`, which
    // percent-decodes, so a request the cage chose reaches the rule text as the bytes it decodes to
    // rather than as the characters that were sent. A drop is surfaced, not swallowed -- and the
    // note goes through the crate's sanitiser, because a note that quoted such a rule verbatim
    // would put on the operator's terminal exactly what dropping the rule kept off it.
    let mut out: Vec<String> = Vec::new();
    for (r, opened) in rules {
        let Ok(rule) = classify(&r) else {
            notes.push(format!(
                "skipped a synthesized rule the classifier rejected: `{}`",
                crate::sandbox::sanitize(&r)
            ));
            continue;
        };
        if let Some(refused) = refusal_undone(session_deny, &kept.by_a_person.events, &rule) {
            let narrower = match gran {
                Granularity::Exact => "",
                _ => ". A narrower `--net-learn` level learns what the refusal leaves out",
            };
            notes.push(crate::sandbox::sanitize(&format!(
                "skipped `{r}` — it would let in {refused}{narrower}"
            )));
            continue;
        }
        notes.extend(opened);
        out.push(r);
    }

    dedup_stable(&mut notes);
    Synthesis::new(out, notes)
}

/// One whole-host rule per host: `{*} https://host` (`{WS} https://host` for a WebSocket). The verb
/// collapses to `{*}` and the path is ignored — the widest learn. A `denied-method` that becomes
/// `{*}` widened a method-scoped host, which is noted ([`widening`]).
fn build_domain(events: &[(&LogEvent, String)], rules: &mut Candidates) {
    for (e, host) in events {
        // A WebSocket is a capability of its own, which `{*}` does not grant.
        let verb = if e.is_ws() { "WS" } else { "*" };
        let notes = rules.entry(format!("{{{verb}}} {host}")).or_default();
        notes.extend(widening(host, e));
    }
}

/// The note for a rule for every verb of `host` that comes from a `denied-method` refusal, so that
/// a filter on verbs is never widened silently. A WebSocket's rule keeps to its own verb.
fn widening(host: &str, e: &LogEvent) -> Option<String> {
    (!e.is_ws() && e.reason == "denied-method").then(|| {
        format!(
            "the verb filter on `{host}` was widened to all verbs (`{{*}}`) — it was previously \
             method-scoped"
        )
    })
}

/// A path subtree per host and top-level section: each refused path opens its **first** segment as a
/// subtree (`/v1/chat` → `host/v1/*`), so divergent sections (`/v1/…` vs `/v2/…`) become separate
/// one-level subtrees rather than collapsing to the whole host — the predictable middle ground
/// between the whole-host `domain` and the exact-endpoint `exact`. A refusal for the bare root (no
/// segments) has no section to scope and falls back to a host rule, which is noted because it opens
/// more than `path` promises. A section no rule can name on its own ([`written_as_is`]) is skipped
/// with a note.
fn build_path(events: &[(&LogEvent, String)], rules: &mut Candidates, notes: &mut Vec<String>) {
    for (e, host) in events {
        let verb = if e.is_ws() { "WS" } else { "*" };
        let segs = canonical_segments(e.path.as_deref().unwrap_or(""));
        let opened = match segs.first() {
            Some(section) if !written_as_is(std::slice::from_ref(section)) => {
                notes.push(unwritable_path(host, e, "path"));
                continue;
            }
            Some(section) => rules
                .entry(format!("{{{verb}}} {host}/{section}/*"))
                .or_default(),
            // A bare-root refusal (no path segments) has no subtree to scope — open the host.
            None => {
                let opened = rules.entry(format!("{{{verb}}} {host}")).or_default();
                opened.insert(format!(
                    "`{host}` was refused at its root, which has no path section, so `path` opened \
                     the whole host"
                ));
                opened
            }
        };
        opened.extend(widening(host, e));
    }
}

/// The exact endpoint per distinct `(host, port, method, path)`: `{POST} https://host/v1/chat`. The
/// observed verb is kept and the query string is dropped (an exact rule matches the path, not the
/// query). A refusal with no usable method, or whose path no rule can name on its own
/// ([`written_as_is`]), cannot become an exact rule and is surfaced.
fn build_exact(events: &[(&LogEvent, String)], rules: &mut Candidates, notes: &mut Vec<String>) {
    for (e, host) in events {
        let Some(method) = e.method.as_deref() else {
            notes.push(format!(
                "skipped `{host}` for `exact` — the refusal carries no method"
            ));
            continue;
        };
        if !is_verb(method) {
            notes.push(format!(
                "skipped `{host}` for `exact` — unusable method `{method}`"
            ));
            continue;
        }
        let segs = canonical_segments(e.path.as_deref().unwrap_or("/"));
        let path = exact_path(e.path.as_deref());
        let rule = format!("{{{method}}} {host}{path}");
        // A rule is read without the blanks at its ends, so a path that ends on one would be
        // learned as a rule for the path before it.
        if !written_as_is(&segs) || rule.trim() != rule {
            notes.push(unwritable_path(host, e, "exact"));
            continue;
        }
        rules.entry(rule).or_default();
    }
}

/// What a person refused during the run that the candidate `rule` would let in at the next launch,
/// in the words of a note, or `None` where it lets in nothing of it: one of the requests `refused`
/// lists, or something one of the `session_deny` rules still in force names.
fn refusal_undone(session_deny: &[Rule], refused: &[LogEvent], rule: &Rule) -> Option<String> {
    if let Some(deny) = session_deny.iter().find(|deny| deny.refuses_some_of(rule)) {
        return Some(format!("what the `--session` deny rule `{deny}` refuses"));
    }
    let alone = EgressPolicy::new(vec![rule.clone()], Vec::new());
    let e = refused
        .iter()
        .find(|e| matches!(verdict_for(&alone, e), Decision::AllowedBy(_)))?;
    Some(format!(
        "`{} {}:{}{}`, which a `--session` deny rule refused during the run",
        e.method.as_deref().unwrap_or("GET"),
        e.host,
        e.port,
        e.path.as_deref().unwrap_or("/")
    ))
}

/// What the current policy makes of the destination this event names — using the event's own
/// path/verb (a missing verb reads as `GET`, the read default).
///
/// Asked of the plane that actually refused: a cleartext refusal goes to
/// [`EgressPolicy::explain_clear`], everything else to [`EgressPolicy::explain`]. Asking the inspected
/// plane about a cleartext refusal would report an `https://` rule as already covering it and drop the
/// `http://` rule that is the only thing which can open it.
fn verdict_for<'a>(policy: &'a EgressPolicy, e: &LogEvent) -> Decision<'a> {
    let path = e.path.as_deref().unwrap_or("/");
    let method = e.method.as_deref().unwrap_or("GET");
    decision(policy, e.proto, (&e.host, e.port), path, method)
}

/// What `policy` makes of a request on the inspected plane `proto`, asked of the rules that plane
/// is decided by.
pub(crate) fn decision<'a>(
    policy: &'a EgressPolicy,
    proto: Proto,
    (host, port): (&str, u16),
    path: &str,
    method: &str,
) -> Decision<'a> {
    match proto {
        Proto::Http => policy.explain_clear(host, port, path, method),
        _ => policy.explain(host, port, path, method),
    }
}

/// Whether a launch under `network` answers a request by itself, and with `allow`, on the inspected
/// plane `proto`.
pub(crate) fn settles(
    network: &NetworkPolicy,
    allow: bool,
    proto: Proto,
    to: (&str, u16),
    path: &str,
    method: &str,
) -> bool {
    match network {
        NetworkPolicy::Shared => allow,
        NetworkPolicy::Isolated => !allow,
        NetworkPolicy::Allowlist(egress) => match decision(egress, proto, to, path, method) {
            Decision::AllowedBy(_) | Decision::AllowedDefault => allow,
            Decision::DeniedBy(_) | Decision::DeniedDefault => !allow,
            Decision::Ask => false,
        },
    }
}

/// Whether `e` is a refusal one of the [`LEARNABLE`] reasons may be read from: a `deny`, on one of the
/// two inspected planes.
///
/// The reason is not read on its own. Those two reasons are only ever recorded with a `deny`, by the
/// inspected planes' verdicts, and those planes are the only ones a rule this module writes can
/// open: an `https://` or `http://` rule never admits a raw splice, and a resolution is not a
/// request. An event carrying such a reason anywhere else is one this module was not written for,
/// and turning it into an `https://` rule would open a plane nothing asked for.
fn learnable(e: &LogEvent) -> bool {
    LEARNABLE.contains(&e.reason.as_str())
        && e.verdict == LogVerdict::Deny
        && matches!(e.proto, Proto::Https | Proto::Http)
}

/// Whether a rule written with these canonical path segments matches the path they came from and no
/// other.
///
/// The segments are percent-decoded, and a rule's path is decoded again when it is read, so a
/// decoded `%` re-reads as an escape (`/%2541` yields `/%41`, a rule for `/A`) and a decoded `/`
/// splits one segment into two. Those are caught by reading the written path back. A decoded `*`
/// reads back unchanged but is grammar: as the last segment of an exact rule it is the trailing
/// `/*` that opens a whole subtree, so `/v1/%2A` would have learned every path under `/v1`.
fn written_as_is(segs: &[String]) -> bool {
    !segs.iter().any(|s| s.contains('*'))
        && canonical_segments(&format!("/{}", segs.join("/"))) == segs
}

/// The note for a refusal whose path [`written_as_is`] turns down at `level`. It quotes the path as
/// logged rather than the decoded segments, which may hold any byte the cage encoded.
fn unwritable_path(host: &str, e: &LogEvent, level: &str) -> String {
    format!(
        "skipped `{host}` for `{level}` — its path `{}` decodes to one no rule can match on its own",
        crate::sandbox::sanitize(e.path.as_deref().unwrap_or("/"))
    )
}

/// Whether this refusal is the agent's own to learn from — the plane gate.
///
/// A session's event ring is shared: a declared operation's per-invocation proxy appends to it so
/// its decisions reach `sbx net logs` (see [`crate::sandbox::egress::Egress::event_log`]), while
/// enforcing the task's `network` list and nothing else. Being hardwired to deny-by-default, that
/// proxy logs a [`LEARNABLE`] `denied-default` for every destination outside the task's list, so the
/// reason alone cannot tell the planes apart — only [`LogEvent::plane`] can.
///
/// Learning such a refusal would write into the **agent's** profile a destination that only a task
/// wanted, one the operator was never asked about and that the task's own declaration deliberately
/// withholds. A task's egress is declared with the task; it is not something a run discovers on the
/// app's behalf.
///
/// [`Plane::Unknown`] is refused for the same reason it exists: an event whose origin was not
/// recorded cannot be shown to be the agent's.
fn from_agent(e: &LogEvent) -> bool {
    matches!(e.plane, Plane::Agent)
}

/// The host part of a rule, shaped from the plane that refused the request and its port. The scheme
/// comes from the event's [`Proto`], never from the port: a cleartext refusal on `:8080` was shaped
/// `https://h:8080`, a rule that names the inspected plane and so can never admit the cleartext
/// request it was learned from (`explain_clear` opens only on an `http://` rule). The port is omitted
/// only when it is the scheme's own default — 443 for `https://`, 80 for `http://` — so the shorthand
/// never silently narrows a non-standard port. `None` for a host the proxy's planes would never hand
/// on ([`crate::allowlist::is_request_host`]): the proxy reports only such hosts, already in their
/// one canonical spelling, so anything else is not a destination a rule could reach.
fn host_token(host: &str, port: u16, proto: Proto) -> Option<String> {
    if host.len() > 253 || !crate::allowlist::is_request_host(host) {
        return None;
    }
    // Only the cleartext plane is `http://`; [`learnable`] has already kept every other plane but
    // the inspected one out.
    let (scheme, default_port) = match proto {
        Proto::Http => ("http", 80),
        _ => ("https", 443),
    };
    // Bracketed where it has to be: an IPv6 literal followed by `:port` reads back as a different
    // address, so the rule this offers would admit something other than the request it was learned
    // from. `display_host` is the one place that answers it, and the two producers of this text
    // share it for the reason the comment on `rule_destination` gives.
    let host = crate::allowlist::display_host(host);
    Some(if port == default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    })
}

/// An HTTP verb (or the `WS` pseudo-verb) is uppercase ASCII letters — the same shape the rule
/// grammar accepts in a `{...}` prefix.
fn is_verb(method: &str) -> bool {
    !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase())
}

/// The exact request path for an `exact` rule: the canonical segments (query and fragment dropped,
/// percent-decoded, `;parameters` dropped, dot-segments resolved — the same canonicalization the
/// matcher applies) rejoined as `/a/b`, or `/` for the root. Canonicalizing here keeps the rule's
/// path identical to what a live request reduces to, so the exact match is faithful. Dropping the
/// parameters is what keeps a learned rule usable: an observed `/v1/chat;jsessionid=…` would
/// otherwise be written into the allowlist bound to one expired session.
fn exact_path(raw: Option<&str>) -> String {
    let segs = canonical_segments(raw.unwrap_or("/"));
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

/// Drop later duplicate notes while keeping first-seen order — the same refusal can surface twice
/// (e.g. two events for one unusable host).
fn dedup_stable(notes: &mut Vec<String>) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    notes.retain(|n| seen.insert(n.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::{DefaultAction, classify};
    use crate::sandbox::control::{LogEvent, LogVerdict};

    /// The record of a run whose log was `events`, under `policy`, with the `--session` deny rules
    /// `held` as it ended.
    fn recorded(
        events: &[LogEvent],
        held: &[&str],
        policy: &EgressPolicy,
        gran: Granularity,
    ) -> Record {
        let refusals = Refusals::new(gran, policy.clone());
        events.iter().for_each(|e| refusals.take(e));
        refusals.record(held.iter().map(|r| classify(r).unwrap()).collect())
    }

    /// What is learned of `events` in a session given no rule.
    fn synthesize(events: &[LogEvent], policy: &EgressPolicy, gran: Granularity) -> Synthesis {
        super::synthesize(&recorded(events, &[], policy, gran))
    }

    fn ev(
        host: &str,
        port: u16,
        method: Option<&str>,
        path: Option<&str>,
        reason: &str,
    ) -> LogEvent {
        ev_on(host, port, method, path, reason, Proto::Https)
    }

    /// The same refusal, on a named plane — the cleartext plane logs `Proto::Http`, and the scheme of
    /// the rule learned from it must follow the plane, not the port.
    fn ev_on(
        host: &str,
        port: u16,
        method: Option<&str>,
        path: Option<&str>,
        reason: &str,
        proto: Proto,
    ) -> LogEvent {
        ev_from(host, port, method, path, reason, proto, Plane::Agent)
    }

    /// The same refusal, attributed to a named proxy — a declared task's per-invocation proxy shares
    /// the agent's ring, so a plane is what tells its refusals from the agent's.
    fn ev_from(
        host: &str,
        port: u16,
        method: Option<&str>,
        path: Option<&str>,
        reason: &str,
        proto: Proto,
        plane: Plane,
    ) -> LogEvent {
        LogEvent {
            caller: None,
            seq: 0,
            at_epoch_ms: 0,
            host: host.to_string(),
            port,
            method: method.map(str::to_string),
            path: path.map(str::to_string),
            verdict: LogVerdict::Deny,
            proto,
            http_ver: crate::sandbox::control::HttpVer::Unknown,
            rpc: crate::sandbox::control::RpcKind::None,
            reason: reason.to_string(),
            plane,
            muted: false,
            status: None,
            amend_seq: None,
            noted_seq: None,
            awaiting_capture: false,
            secrets_seen: Vec::new(),
            credential_not_renewed: false,
        }
    }

    /// A refused path that does not decode to text is not learned at either level that learns a
    /// path: the rule it would make is one the grammar refuses for an allow, so the classifier pass
    /// at the end of [`synthesize`] drops it with a note. Every level misread is reported together.
    #[test]
    fn a_path_that_does_not_decode_to_text_is_not_learned() {
        let learned = |path: &str, gran: Granularity| {
            synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some(path),
                    "denied-default",
                )],
                &empty_policy(),
                gran,
            )
        };
        let mut wrong = Vec::new();
        for gran in [Granularity::Path, Granularity::Exact] {
            let clean = learned("/a/x", gran);
            assert!(
                !clean.rules.is_empty(),
                "calibration: a clean path is learned at {gran:?}"
            );
            let out = learned("/a%FF/x", gran);
            if !out.rules.is_empty() || !out.notes.iter().any(|n| n.contains("skipped")) {
                wrong.push(format!(
                    "{gran:?}: rules {:?}, notes {:?}",
                    out.rules, out.notes
                ));
            }
            for rule in &out.rules {
                if crate::allowlist::classify(rule).is_err() {
                    wrong.push(format!(
                        "{gran:?} learned `{rule}`, which the grammar refuses"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    fn empty_policy() -> EgressPolicy {
        EgressPolicy::new(vec![], vec![])
    }

    fn rules(events: &[LogEvent], gran: Granularity) -> Vec<String> {
        synthesize(events, &empty_policy(), gran).rules
    }

    // ---- What is kept of a run ----

    /// What a run was refused is learned however much it was allowed since, the ring holding the
    /// last decisions alone, and a muted refusal is learned like any other.
    #[test]
    fn a_refusal_the_log_let_go_of_is_learned() {
        use crate::sandbox::control::{HttpVer, LogRing, RpcKind};
        let log = LogRing::new(4);
        assert!(log.learning().is_none());
        log.learn(Refusals::new(Granularity::Domain, empty_policy()));
        let push = |muted, host: &str, verdict, reason: &str| {
            let (get, path) = (Some("GET"), Some("/v1/x"));
            let (https, h1, rpc) = (Proto::Https, HttpVer::H1, RpcKind::None);
            let agent = Plane::Agent;
            log.push(
                muted, host, 443, get, path, verdict, reason, https, h1, rpc, agent,
            );
        };
        push(false, "first.test", LogVerdict::Deny, "denied-default");
        push(true, "muted.test", LogVerdict::Deny, "denied-default");
        for _ in 0..10 {
            push(false, "api.test", LogVerdict::Allow, "allowed-by-rule");
        }
        let held = log.snapshot(None, None, false).events;
        assert!(
            held.iter().all(|e| e.host == "api.test"),
            "calibration: the ring let go of the refusal"
        );
        let learned = super::synthesize(&log.learning().unwrap().record(Vec::new()));
        assert_eq!(
            learned.rules,
            ["{*} https://first.test", "{*} https://muted.test"]
        );
        assert!(learned.notes.is_empty(), "{:?}", learned.notes);
    }

    /// Two refusals one level writes two rules for, or one rule and a note only the second brings,
    /// are both kept at that level.
    #[test]
    fn what_a_level_tells_apart_is_kept_apart() {
        const H: Proto = Proto::Https;
        type Seen = (
            &'static str,
            u16,
            Proto,
            &'static str,
            &'static str,
            &'static str,
        );
        let first: Seen = ("a.test", 8080, H, "GET", "/v1/x", "denied-default");
        let (domain, path, exact) = (Granularity::Domain, Granularity::Path, Granularity::Exact);
        let cases: [(Granularity, Seen, &str); 8] = [
            (
                domain,
                ("b.test", 8080, H, "GET", "/v1/x", first.5),
                "{*} https://b.test:8080",
            ),
            (
                domain,
                ("a.test", 8443, H, "GET", "/v1/x", first.5),
                "{*} https://a.test:8443",
            ),
            (
                domain,
                ("a.test", 8080, Proto::Http, "GET", "/v1/x", first.5),
                "{*} http://a.test:8080",
            ),
            (
                domain,
                ("a.test", 8080, H, "WS", "/v1/x", first.5),
                "{WS} https://a.test:8080",
            ),
            (
                domain,
                ("a.test", 8080, H, "GET", "/v1/x", "denied-method"),
                "the verb filter on `https://a.test:8080` was widened",
            ),
            (
                path,
                ("a.test", 8080, H, "GET", "/v2/x", first.5),
                "{*} https://a.test:8080/v2/*",
            ),
            (
                exact,
                ("a.test", 8080, H, "GET", "/v1/y", first.5),
                "{GET} https://a.test:8080/v1/y",
            ),
            (
                exact,
                ("a.test", 8080, H, "POST", "/v1/x", first.5),
                "{POST} https://a.test:8080/v1/x",
            ),
        ];
        let event = |(host, port, proto, method, path, reason): Seen| {
            ev_on(host, port, Some(method), Some(path), reason, proto)
        };
        let mut lost = Vec::new();
        for (gran, second, brings) in cases {
            let out = synthesize(&[event(first), event(second)], &empty_policy(), gran);
            let told = [out.rules, out.notes].concat().join("\n");
            if !told.contains(brings) {
                lost.push(format!("{gran:?}, `{brings}`: {told}"));
            }
        }
        assert!(lost.is_empty(), "{}", lost.join("\n"));
    }

    /// What a level does not tell apart takes the room of one refusal, however many there are, so
    /// what the run was refused after it is learned too.
    #[test]
    fn a_flood_of_one_destination_leaves_room_for_the_next() {
        let get = |path: &str| ev("a.test", 443, Some("GET"), Some(path), "denied-default");
        /// The verb and the path of the nth refusal of a flood.
        type Nth = fn(usize) -> (String, String);
        let floods: [(Granularity, Nth, LogEvent, [&str; 2]); 3] = [
            (
                Granularity::Domain,
                |n| (format!("V{n}"), format!("/v{n}/x")),
                ev("b.test", 443, Some("GET"), Some("/"), "denied-default"),
                ["{*} https://a.test", "{*} https://b.test"],
            ),
            (
                Granularity::Path,
                |n| (format!("V{n}"), format!("/v1/{n}")),
                get("/v2/x"),
                ["{*} https://a.test/v1/*", "{*} https://a.test/v2/*"],
            ),
            (
                Granularity::Exact,
                |n| ("GET".to_string(), format!("/v1/x?page={n}")),
                get("/v1/y"),
                ["{GET} https://a.test/v1/x", "{GET} https://a.test/v1/y"],
            ),
        ];
        for (gran, nth, after, want) in floods {
            let mut events: Vec<LogEvent> = (0..KEPT_MAX + 5)
                .map(nth)
                .map(|(verb, path)| ev("a.test", 443, Some(&verb), Some(&path), "denied-default"))
                .collect();
            events.push(after);
            let out = synthesize(&events, &empty_policy(), gran);
            assert_eq!(out.rules, want, "{gran:?}");
            assert!(out.notes.is_empty(), "{gran:?}: {:?}", out.notes);
        }
    }

    /// A run refused more than it keeps says so, once a destination was left out and not before: as
    /// many as it keeps, asked for twice, are the whole run. The refusals of another plane and
    /// those the policy allows by now take none of the room.
    #[test]
    fn a_run_refused_more_than_is_kept_says_so() {
        let from = |plane, n: usize, reason: &str| {
            let (get, root, host) = (Some("GET"), Some("/"), format!("h{n}.test"));
            ev_from(&host, 443, get, root, reason, Proto::Https, plane)
        };
        let mine = |n| from(Plane::Agent, n, "denied-default");
        let cut = format!(
            "the run was refused more than {KEPT_MAX} distinct destinations — these rules cover \
             the first {KEPT_MAX}, not the whole run"
        );
        let open = EgressPolicy::new(vec![classify("{*} *.open.test").unwrap()], vec![]);
        let mut events: Vec<LogEvent> = (0..KEPT_MAX + 5)
            .map(|n| from(Plane::Task, n, "denied-default"))
            .collect();
        events.extend((0..KEPT_MAX + 5).map(|n| {
            let host = format!("h{n}.open.test");
            ev(&host, 443, Some("GET"), Some("/"), "denied-default")
        }));
        events.extend((0..KEPT_MAX).chain(0..KEPT_MAX).map(mine));
        let whole = synthesize(&events, &open, Granularity::Domain);
        assert_eq!(whole.rules.len(), KEPT_MAX);
        assert!(
            whole.notes.len() == 1 && whole.notes[0].contains("another plane"),
            "{:?}",
            whole.notes
        );
        events.push(mine(KEPT_MAX));
        let short = synthesize(&events, &open, Granularity::Domain);
        assert_eq!(short.rules, whole.rules);
        assert_eq!(short.notes[0], cut);
        // The same where a person would have been asked, which brings notes and no rule.
        let asks = empty_policy().with_default(DefaultAction::Ask);
        for (count, says) in [(KEPT_MAX, false), (KEPT_MAX + 1, true)] {
            let events: Vec<LogEvent> = (0..count).map(mine).collect();
            let out = synthesize(&events, &asks, Granularity::Domain);
            assert!(out.rules.is_empty(), "{:?}", out.rules);
            assert_eq!(out.notes.contains(&cut), says, "{count} asked for");
        }
    }

    // ---- What a person refused ----

    /// A person's refusal is known by the first request it turned down at each destination,
    /// whichever way the cage spelled that one: no rule is learned that lets in another of them,
    /// refused since.
    #[test]
    fn a_refusal_kept_stands_for_those_it_is_told_with() {
        let (domain, path, exact) = (Granularity::Domain, Granularity::Path, Granularity::Exact);
        let on = |method: &str, path: &str, reason: &str| {
            ev("a.test", 443, Some(method), Some(path), reason)
        };
        let mut let_in = Vec::new();
        for (gran, first, then) in [
            (exact, ("GET", "/admin//../users"), "/users"),
            (exact, ("GET", "/users?x=1"), "/users"),
            (exact, ("GET", "/users;v=1"), "/%75sers"),
            (path, ("GET", "/admin//../users/x"), "/users/x"),
            (path, ("POST", "/users"), "/users/x"),
            (domain, ("GET", "/admin"), "/users"),
            // Of a verb no rule for every verb lets in, which speaks for that verb alone.
            (domain, ("ws", "/users"), "/users"),
        ] {
            let events = [
                on("GET", then, "denied-default"),
                on(first.0, first.1, "denied-by-rule"),
                on("GET", then, "denied-by-rule"),
            ];
            let out = synthesize(&events, &empty_policy(), gran);
            if !out.rules.is_empty() {
                let_in.push(format!("{gran:?}, after {first:?}: {:?}", out.rules));
            }
        }
        assert!(let_in.is_empty(), "{}", let_in.join("\n"));
    }

    /// What was let through, or stopped by a guard, is no person's refusal, and what a task was let
    /// do is no refusal of its proxy's: neither holds a rule back nor is told.
    #[test]
    fn what_no_rule_refused_holds_no_rule_back() {
        let on = |verdict, reason: &str, plane| LogEvent {
            verdict,
            ..ev_from(
                "a.test",
                443,
                Some("GET"),
                Some("/v1/x"),
                reason,
                Proto::Https,
                plane,
            )
        };
        let events = [
            on(LogVerdict::Allow, "allowed", Plane::Agent),
            on(LogVerdict::Blocked, "ssrf-blocked", Plane::Agent),
            on(LogVerdict::Allow, "allowed", Plane::Task),
            on(LogVerdict::Deny, "denied-by-rule", Plane::Task),
            on(LogVerdict::Deny, "denied-default", Plane::Agent),
        ];
        let out = synthesize(&events, &empty_policy(), Granularity::Exact);
        assert_eq!(out.rules, ["{GET} https://a.test/v1/x"]);
        assert!(out.notes.is_empty(), "{:?}", out.notes);
    }

    /// What a `--session` deny rule refused is known however many requests the configuration's own
    /// rules refused before it. Past as many as a run keeps, no rule is proposed: one of the
    /// refusals left out could be what it lets in.
    #[test]
    fn a_persons_refusals_are_all_known_or_nothing_is_learned() {
        let by_rule = |host: &str| ev(host, 443, Some("GET"), Some("/"), "denied-by-rule");
        let missed = |host: &str| ev(host, 443, Some("GET"), Some("/v1/x"), "denied-default");
        let config = EgressPolicy::new(vec![], vec![classify("*.closed.test").unwrap()]);
        let mut events: Vec<LogEvent> = (0..KEPT_MAX + 5)
            .map(|n| by_rule(&format!("h{n}.closed.test")))
            .collect();
        events.extend([by_rule("a.test"), missed("a.test"), missed("b.test")]);
        let out = synthesize(&events, &config, Granularity::Domain);
        assert_eq!(out.rules, ["{*} https://b.test"], "{:?}", out.notes);
        events.extend((1..KEPT_MAX).map(|n| by_rule(&format!("h{n}.test"))));
        let full = synthesize(&events, &config, Granularity::Domain);
        assert_eq!(full.rules, ["{*} https://b.test"], "{:?}", full.notes);
        events.push(by_rule("one-more.test"));
        let cut = synthesize(&events, &config, Granularity::Domain);
        assert!(cut.rules.is_empty(), "{:?}", cut.rules);
        assert!(
            cut.notes.len() == 1 && cut.notes[0].starts_with("nothing is learned from this run"),
            "{:?}",
            cut.notes
        );
    }

    /// No rule learned lets in a request a `--session` deny rule refuses, whether the rule is still
    /// held as the run ends or refused the request and is gone since, at any level, and what the
    /// refusal leaves out is learned all the same. Each case gives the requests refused by default,
    /// the ones a session rule refused, the rules still held, and what is learned at each level.
    #[test]
    fn a_learned_rule_never_admits_what_a_session_deny_refused() {
        type Asked = (Proto, &'static str, &'static str, &'static str);
        const H: Proto = Proto::Https;
        const C: Proto = Proto::Http;
        struct Case {
            missed: &'static [Asked],
            refused: &'static [Asked],
            held: &'static [&'static str],
            domain: &'static [&'static str],
            path: &'static [&'static str],
            exact: &'static [&'static str],
        }
        let cases = [
            // Nothing refused by a person: everything is learned.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x")],
                refused: &[],
                held: &[],
                domain: &["{*} https://a.test"],
                path: &["{*} https://a.test/v1/*"],
                exact: &["{GET} https://a.test/v1/x"],
            },
            // The host was missed first and refused after.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x"), (H, "b.test", "GET", "/")],
                refused: &[],
                held: &["a.test"],
                domain: &["{*} https://b.test"],
                path: &["{*} https://b.test"],
                exact: &["{GET} https://b.test/"],
            },
            // A domain above the host.
            Case {
                missed: &[(H, "x.a.test", "GET", "/v1/x")],
                refused: &[],
                held: &["*.a.test"],
                domain: &[],
                path: &[],
                exact: &[],
            },
            // One section of the host: the others are learned by section, and the host is not.
            Case {
                missed: &[
                    (H, "a.test", "GET", "/v1/x"),
                    (H, "a.test", "GET", "/admin/y"),
                ],
                refused: &[],
                held: &["a.test/admin/keys"],
                domain: &[],
                path: &["{*} https://a.test/v1/*"],
                exact: &["{GET} https://a.test/admin/y", "{GET} https://a.test/v1/x"],
            },
            // One verb: a rule for every verb lets it in, the endpoint of another does not.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x")],
                refused: &[],
                held: &["{POST} a.test"],
                domain: &[],
                path: &[],
                exact: &["{GET} https://a.test/v1/x"],
            },
            // Another port, and a splice: neither decides an inspected request to 443.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x")],
                refused: &[],
                held: &["a.test:8443", "tcp://a.test:443", "http://a.test:443"],
                domain: &["{*} https://a.test"],
                path: &["{*} https://a.test/v1/*"],
                exact: &["{GET} https://a.test/v1/x"],
            },
            // A cleartext request is refused by a rule of every plane.
            Case {
                missed: &[(C, "a.test", "GET", "/v1/x")],
                refused: &[],
                held: &["a.test:*"],
                domain: &[],
                path: &[],
                exact: &[],
            },
            // What a pattern names is not read off its text.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x")],
                refused: &[],
                held: &["re:[?&]token="],
                domain: &[],
                path: &[],
                exact: &[],
            },
            // The rule is gone, and what it refused is not let in.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x"), (C, "a.test", "GET", "/v1/x")],
                refused: &[(H, "a.test", "POST", "/v1/y")],
                held: &[],
                domain: &["{*} http://a.test"],
                path: &["{*} http://a.test/v1/*"],
                exact: &["{GET} http://a.test/v1/x", "{GET} https://a.test/v1/x"],
            },
            // A WebSocket refused by a rule that is gone: a rule for every verb grants none, and
            // the endpoint of the same handshake is the one refused.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x"), (H, "a.test", "WS", "/v1/x")],
                refused: &[(H, "a.test", "WS", "/v1/x")],
                held: &[],
                domain: &["{*} https://a.test"],
                path: &["{*} https://a.test/v1/*"],
                exact: &["{GET} https://a.test/v1/x"],
            },
            // The other way round: a deny of WebSockets leaves every other verb to be learned.
            Case {
                missed: &[(H, "a.test", "GET", "/v1/x"), (H, "a.test", "WS", "/v1/x")],
                refused: &[],
                held: &["{WS} a.test"],
                domain: &["{*} https://a.test"],
                path: &["{*} https://a.test/v1/*"],
                exact: &["{GET} https://a.test/v1/x"],
            },
        ];
        let as_event = |&(proto, host, method, path): &Asked, reason: &str| {
            let port = if proto == Proto::Http { 80 } else { 443 };
            ev_on(host, port, Some(method), Some(path), reason, proto)
        };
        let mut wrong = Vec::new();
        for (at, case) in cases.iter().enumerate() {
            let missed = case.missed.iter().map(|m| as_event(m, "denied-default"));
            let refused = case.refused.iter().map(|r| as_event(r, "denied-by-rule"));
            let events: Vec<LogEvent> = missed.chain(refused).collect();
            for (gran, want) in [
                (Granularity::Domain, case.domain),
                (Granularity::Path, case.path),
                (Granularity::Exact, case.exact),
            ] {
                let record = recorded(&events, case.held, &empty_policy(), gran);
                let got = super::synthesize(&record);
                if got.rules != want {
                    wrong.push(format!("case {at}, {gran:?}: {:?}", got.rules));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A rule left out for a person's refusal is told with the refusal, and with nothing of what it
    /// would have opened. What a deny rule of the configuration refused is not a person's refusal of
    /// this run, and neither is what a task's own proxy refused: the first goes on refusing at the
    /// next launch, the second never decided for the app.
    #[test]
    fn a_rule_left_out_for_a_session_deny_says_which_refusal() {
        let missed = || ev("a.test", 443, Some("GET"), Some("/v1/x"), "denied-method");
        let by_rule = |plane| {
            let (method, path) = (Some("GET"), Some("/admin?k=1"));
            let (reason, proto) = ("denied-by-rule", Proto::Https);
            ev_from("a.test", 443, method, path, reason, proto, plane)
        };
        let open = &empty_policy();
        let held = |rule: &str, gran| recorded(&[missed()], &[rule], open, gran);
        let refused = |plane, policy: &EgressPolicy| {
            let events = [missed(), by_rule(plane)];
            recorded(&events, &[], policy, Granularity::Domain)
        };
        let notes = |record: &Record| {
            let out = super::synthesize(record);
            assert_eq!(
                out.notes.is_empty(),
                !out.rules.is_empty(),
                "{:?}",
                out.rules
            );
            out.notes.join("\n")
        };
        assert_eq!(
            notes(&held("a.test/admin", Granularity::Domain)),
            "skipped `{*} https://a.test` — it would let in what the `--session` deny rule \
             `https://a.test/admin` refuses. A narrower `--net-learn` level learns what the \
             refusal leaves out"
        );
        assert_eq!(
            notes(&held("a.test", Granularity::Exact)),
            "skipped `{GET} https://a.test/v1/x` — it would let in what the `--session` deny rule \
             `https://a.test` refuses"
        );
        let told = notes(&refused(Plane::Agent, open));
        assert!(
            told.contains("`GET a.test:443/admin?k=1`, which a `--session` deny rule refused"),
            "{told}"
        );
        let config = EgressPolicy::new(vec![], vec![classify("a.test/admin").unwrap()]);
        for record in [refused(Plane::Agent, &config), refused(Plane::Task, open)] {
            let out = super::synthesize(&record);
            assert_eq!(out.rules, ["{*} https://a.test"], "{:?}", out.notes);
        }
    }

    // ---- Domain ----

    #[test]
    fn domain_a_denied_default_host_becomes_a_wildcard_https_rule() {
        let got = rules(
            &[ev("api.test", 443, None, None, "denied-default")],
            Granularity::Domain,
        );
        assert_eq!(got, vec!["{*} https://api.test".to_string()]);
    }

    #[test]
    fn domain_collapses_the_verb_to_wildcard_but_keeps_websockets_distinct() {
        // A method-scoped denial widens to `{*}` (domain = whole host); a WebSocket denial stays `{WS}`
        // because `{*}` does not grant one.
        let got = rules(
            &[
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/x"),
                    "denied-method",
                ),
                ev(
                    "chat.test",
                    443,
                    Some("WS"),
                    Some("/socket"),
                    "denied-method",
                ),
            ],
            Granularity::Domain,
        );
        assert_eq!(
            got,
            vec![
                "{*} https://api.test".to_string(),
                "{WS} https://chat.test".to_string(),
            ]
        );
    }

    #[test]
    fn domain_surfaces_a_verb_widening_note() {
        let out = synthesize(
            &[ev(
                "api.test",
                443,
                Some("POST"),
                Some("/v1/x"),
                "denied-method",
            )],
            &empty_policy(),
            Granularity::Domain,
        );
        assert_eq!(out.rules, vec!["{*} https://api.test".to_string()]);
        assert!(
            out.notes
                .iter()
                .any(|n| n.contains("all verbs") && n.contains("api.test")),
            "a method-scoped widen must be surfaced: {:?}",
            out.notes
        );
    }

    #[test]
    fn domain_the_plane_shapes_the_scheme_and_the_port_only_the_suffix() {
        // The scheme follows the refusing plane, the port only decides whether the `:port` suffix is
        // needed. An inspected refusal on 80 is `https://h:80`, not `http://h` — inferring the scheme
        // from the port would learn a rule for a plane that never refused anything.
        let got = rules(
            &[
                ev("tls.test", 443, None, None, "denied-default"),
                ev_on("clear.test", 80, None, None, "denied-default", Proto::Http),
                ev("alt.test", 8443, None, None, "denied-default"),
                ev("tls80.test", 80, None, None, "denied-default"),
            ],
            Granularity::Domain,
        );
        assert_eq!(
            got,
            vec![
                "{*} http://clear.test".to_string(),
                "{*} https://alt.test:8443".to_string(),
                "{*} https://tls.test".to_string(),
                "{*} https://tls80.test:80".to_string(),
            ]
        );
    }

    #[test]
    fn a_cleartext_refusal_learns_a_rule_that_actually_admits_it() {
        // The scheme of a learned rule comes from the plane, not from the port: read from the port,
        // a cleartext refusal on any port but 80 would become an `https://` rule — and cleartext is
        // strictly opt-in, so that rule could never admit the request it is learned from. Assert
        // the end-to-end property (the learned rule readmits the refusal on the cleartext plane),
        // at every granularity.
        for gran in [Granularity::Domain, Granularity::Path, Granularity::Exact] {
            let got = rules(
                &[ev_on(
                    "clear.test",
                    8080,
                    Some("GET"),
                    Some("/v1/health"),
                    "denied-default",
                    Proto::Http,
                )],
                gran,
            );
            assert_eq!(got.len(), 1, "one rule at {gran:?}: {got:?}");
            assert!(
                got[0].contains("http://clear.test:8080"),
                "the cleartext plane must yield an `http://` rule at {gran:?}: {got:?}"
            );
            let learned = EgressPolicy::new(vec![classify(&got[0]).unwrap()], vec![]);
            assert!(
                matches!(
                    learned.explain_clear("clear.test", 8080, "/v1/health", "GET"),
                    Decision::AllowedBy(_)
                ),
                "the learned rule must readmit the refusal it came from at {gran:?}: {got:?}"
            );
        }
    }

    #[test]
    fn an_https_rule_does_not_subsume_a_cleartext_refusal() {
        // Subsumption is asked of the plane that refused. An `https://` allow does not open cleartext,
        // so a cleartext refusal for that host must still learn its `http://` rule; the inverse (an
        // inspected refusal for a host an `https://` rule already opens) must still be skipped, so the
        // guard cannot be satisfied by simply never subsuming anything.
        // The rule spans every port, so the inspected plane really would admit the cleartext
        // request's host/port/path — only the plane separates them.
        let policy = EgressPolicy::new(vec![classify("{*} https://api.test:*").unwrap()], vec![]);
        let got = synthesize(
            &[ev_on(
                "api.test",
                80,
                Some("GET"),
                Some("/v1/x"),
                "denied-default",
                Proto::Http,
            )],
            &policy,
            Granularity::Domain,
        )
        .rules;
        assert_eq!(
            got,
            vec!["{*} http://api.test".to_string()],
            "an https allow must not subsume a cleartext refusal"
        );
        assert!(
            synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some("/v1/x"),
                    "denied-default"
                )],
                &policy,
                Granularity::Domain,
            )
            .rules
            .is_empty(),
            "the inspected plane must still subsume against its own https rule"
        );
    }

    #[test]
    fn domain_a_wildcard_and_a_websocket_on_one_host_coexist() {
        let got = rules(
            &[
                ev("api.test", 443, None, None, "denied-default"),
                ev("api.test", 443, Some("WS"), Some("/ws"), "denied-method"),
            ],
            Granularity::Domain,
        );
        assert_eq!(
            got,
            vec![
                "{*} https://api.test".to_string(),
                "{WS} https://api.test".to_string(),
            ]
        );
    }

    // ---- Path ----

    #[test]
    fn path_opens_the_first_segment_section() {
        // Several endpoints under one section collapse to that one-level subtree.
        let got = rules(
            &[
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/chat"),
                    "denied-default",
                ),
                ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some("/v1/messages"),
                    "denied-default",
                ),
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/chat/completions"),
                    "denied-default",
                ),
            ],
            Granularity::Path,
        );
        assert_eq!(got, vec!["{*} https://api.test/v1/*".to_string()]);
    }

    #[test]
    fn path_keeps_divergent_sections_separate_never_widening_to_the_host() {
        // The reason `path` exists: two top-level sections must not collapse to `{*} host`.
        let got = rules(
            &[
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/chat"),
                    "denied-default",
                ),
                ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some("/v2/models"),
                    "denied-default",
                ),
            ],
            Granularity::Path,
        );
        assert_eq!(
            got,
            vec![
                "{*} https://api.test/v1/*".to_string(),
                "{*} https://api.test/v2/*".to_string(),
            ]
        );
    }

    #[test]
    fn path_a_single_endpoint_opens_its_section_not_the_exact_endpoint() {
        // A lone `/v1/chat` opens the `/v1` section (matching the level `domain < path < exact`),
        // not `/v1/chat/*` — `path` is the section tier, `exact` is the endpoint tier.
        let got = rules(
            &[ev(
                "api.test",
                443,
                Some("POST"),
                Some("/v1/chat"),
                "denied-default",
            )],
            Granularity::Path,
        );
        assert_eq!(got, vec!["{*} https://api.test/v1/*".to_string()]);
    }

    #[test]
    fn path_a_root_refusal_falls_back_to_the_host() {
        let got = rules(
            &[ev(
                "api.test",
                443,
                Some("GET"),
                Some("/"),
                "denied-default",
            )],
            Granularity::Path,
        );
        assert_eq!(got, vec!["{*} https://api.test".to_string()]);
    }

    #[test]
    fn path_groups_websockets_separately() {
        let got = rules(
            &[
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/chat"),
                    "denied-default",
                ),
                ev(
                    "api.test",
                    443,
                    Some("WS"),
                    Some("/v1/socket"),
                    "denied-method",
                ),
            ],
            Granularity::Path,
        );
        assert_eq!(
            got,
            vec![
                "{*} https://api.test/v1/*".to_string(),
                "{WS} https://api.test/v1/*".to_string(),
            ]
        );
    }

    // ---- Exact ----

    #[test]
    fn exact_keeps_the_verb_and_the_path() {
        let got = rules(
            &[
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/chat"),
                    "denied-default",
                ),
                ev(
                    "chat.test",
                    443,
                    Some("WS"),
                    Some("/socket"),
                    "denied-method",
                ),
            ],
            Granularity::Exact,
        );
        assert_eq!(
            got,
            vec![
                "{POST} https://api.test/v1/chat".to_string(),
                "{WS} https://chat.test/socket".to_string(),
            ]
        );
    }

    #[test]
    fn exact_drops_the_query_string() {
        let got = rules(
            &[ev(
                "api.test",
                443,
                Some("GET"),
                Some("/search?q=secret&n=1"),
                "denied-default",
            )],
            Granularity::Exact,
        );
        assert_eq!(got, vec!["{GET} https://api.test/search".to_string()]);
    }

    #[test]
    fn exact_distinct_verbs_on_one_path_are_distinct_rules() {
        let got = rules(
            &[
                ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some("/v1/x"),
                    "denied-default",
                ),
                ev(
                    "api.test",
                    443,
                    Some("POST"),
                    Some("/v1/x"),
                    "denied-default",
                ),
            ],
            Granularity::Exact,
        );
        assert_eq!(
            got,
            vec![
                "{GET} https://api.test/v1/x".to_string(),
                "{POST} https://api.test/v1/x".to_string(),
            ]
        );
    }

    #[test]
    fn exact_a_root_refusal_is_the_root_path() {
        let got = rules(
            &[ev(
                "api.test",
                443,
                Some("GET"),
                Some("/"),
                "denied-default",
            )],
            Granularity::Exact,
        );
        assert_eq!(got, vec!["{GET} https://api.test/".to_string()]);
    }

    // ---- Cross-cutting ----

    #[test]
    fn the_security_filter_excludes_deliberate_and_security_refusals() {
        // A deliberate deny and every security block must NEVER become a rule — auto-allowing them
        // would re-open a closed host or defeat a security check. Holds at every granularity.
        let events = [
            ev("evil.test", 443, None, None, "denied-by-rule"),
            ev("internal.test", 443, None, None, "ssrf-blocked"),
            ev("spoof.test", 443, Some("GET"), Some("/x"), "host-mismatch"),
            ev(
                "leak.test",
                443,
                Some("POST"),
                Some("/x"),
                "outbound-secret",
            ),
            ev("bad.test", 443, None, None, "bad-request"),
            ev("ok.test", 443, None, None, "allowed"),
        ];
        for gran in [Granularity::Domain, Granularity::Path, Granularity::Exact] {
            assert!(rules(&events, gran).is_empty(), "leaked at {:?}", gran);
        }
    }

    #[test]
    fn duplicate_refusals_collapse_to_one_rule() {
        for gran in [Granularity::Domain, Granularity::Path, Granularity::Exact] {
            let got = rules(
                &[
                    ev(
                        "api.test",
                        443,
                        Some("GET"),
                        Some("/v1/x"),
                        "denied-default",
                    ),
                    ev(
                        "api.test",
                        443,
                        Some("GET"),
                        Some("/v1/x"),
                        "denied-default",
                    ),
                ],
                gran,
            );
            assert_eq!(
                got.len(),
                1,
                "duplicates must collapse at {gran:?}: {got:?}"
            );
        }
    }

    #[test]
    fn a_candidate_the_policy_already_allows_is_skipped() {
        // The host is already open for all verbs; a stray refusal event for it (e.g. a manual edit
        // between iterations) must not re-emit a redundant rule — at any granularity.
        let policy = EgressPolicy::new(vec![classify("{*} https://api.test").unwrap()], vec![]);
        for gran in [Granularity::Domain, Granularity::Path, Granularity::Exact] {
            let got = synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some("/v1/x"),
                    "denied-method",
                )],
                &policy,
                gran,
            )
            .rules;
            assert!(
                got.is_empty(),
                "already-allowed host must be subsumed at {gran:?}: {got:?}"
            );
        }
    }

    #[test]
    fn every_synthesized_rule_parses_as_a_real_rule() {
        // A candidate must round-trip through the classifier the write path uses, or it would be a
        // rule the launch then drops. Exercised across all three granularities, and counted: one
        // the classifier refuses is left out of the rules, where nothing below would see it.
        let events = [
            ev("api.test", 443, None, Some("/v1/chat"), "denied-default"),
            ev(
                "chat.test",
                443,
                Some("WS"),
                Some("/v1/stream"),
                "denied-method",
            ),
            ev(
                "clear.test",
                80,
                Some("GET"),
                Some("/health"),
                "denied-default",
            ),
            ev(
                "alt.test",
                8443,
                Some("POST"),
                Some("/v2/run"),
                "denied-method",
            ),
        ];
        for (gran, learned) in [
            (Granularity::Domain, 4),
            (Granularity::Path, 4),
            // The refusal that carries no method has no exact rule.
            (Granularity::Exact, 3),
        ] {
            let rules = rules(&events, gran);
            assert_eq!(rules.len(), learned, "at {gran:?}: {rules:?}");
            for rule in rules {
                assert!(
                    classify(&rule).is_ok(),
                    "must classify at {gran:?}: {rule:?}"
                );
            }
        }
    }

    /// At `exact`, a refusal with no method a rule can name is told, and teaches no rule.
    #[test]
    fn exact_learns_nothing_from_a_refusal_without_a_usable_method() {
        for (method, why) in [
            (None, "the refusal carries no method"),
            (Some("M-SEARCH"), "unusable method `M-SEARCH`"),
        ] {
            let refusal = ev("api.test", 443, method, Some("/v1/chat"), "denied-default");
            let out = synthesize(&[refusal], &empty_policy(), Granularity::Exact);
            assert!(out.rules.is_empty(), "{method:?}: {:?}", out.rules);
            let told = format!("skipped `https://api.test` for `exact` — {why}");
            assert_eq!(out.notes, [told]);
        }
    }

    #[test]
    fn a_junk_host_is_dropped_with_a_note_not_shaped_into_a_rule() {
        let out = synthesize(
            &[ev("no spaces/here", 443, None, None, "denied-default")],
            &empty_policy(),
            Granularity::Domain,
        );
        assert!(
            out.rules.is_empty(),
            "a malformed host must not become a rule: {:?}",
            out.rules
        );
        assert!(
            out.notes.iter().any(|n| n.contains("unusable host")),
            "the drop must be surfaced: {:?}",
            out.notes
        );
    }

    /// Under an `ask` posture a `denied-default` for an undecided destination is not this run's to
    /// answer: the agent's own proxy parks such a request and logs the operator's answer
    /// (`asked-denied`, not learnable), and a rule the posture puts to a person stays theirs to
    /// decide.
    ///
    /// The two halves that must not move with it: the deny posture the feature exists for still
    /// learns the identical refusal, and what an `ask` posture genuinely refuses on its own — the
    /// opt-in capabilities, which never reach the default action — is still learned.
    #[test]
    fn a_refusal_the_posture_would_put_to_a_person_is_never_learned() {
        let asking = || {
            EgressPolicy::new(vec![classify("api.internal").unwrap()], vec![])
                .with_default(DefaultAction::Ask)
        };
        let refused = ev("evil.test", 443, Some("GET"), Some("/x"), "denied-default");

        let out = synthesize(
            std::slice::from_ref(&refused),
            &asking(),
            Granularity::Domain,
        );
        assert!(
            out.rules.is_empty(),
            "an `ask` posture's answer must not be pre-empted by a refusal: {:?}",
            out.rules
        );
        assert!(
            out.notes.iter().any(|n| n.contains("evil.test")),
            "and the skip must be surfaced, not silent: {:?}",
            out.notes
        );

        // The posture the feature exists for is untouched: the same refusal under deny-by-default
        // still learns its rule, so the gate cannot be satisfied by learning nothing.
        assert_eq!(
            synthesize(&[refused], &empty_policy(), Granularity::Domain).rules,
            vec!["{*} https://evil.test".to_string()]
        );

        // A WebSocket is opt-in, so it never reaches the default action: under `ask` the policy
        // refuses it outright rather than parking it, and that refusal is genuinely the agent's.
        assert_eq!(
            synthesize(
                &[ev(
                    "chat.test",
                    443,
                    Some("WS"),
                    Some("/socket"),
                    "denied-default"
                )],
                &asking(),
                Granularity::Domain,
            )
            .rules,
            vec!["{WS} https://chat.test".to_string()]
        );
    }

    /// A declared task's per-invocation proxy is hardwired to deny-by-default and shares the
    /// session's ring, so its misses land here as learnable `denied-default` events under a policy
    /// that is not the agent's. Learning them would widen the **app's** allowlist for a destination
    /// only the task reached — and the task's `network` list is declared with the task precisely so
    /// that no run has to discover it.
    ///
    /// The half that must not move with it: the identical refusal on the agent's plane is still
    /// learned, so the gate cannot be satisfied by learning nothing.
    #[test]
    fn a_refusal_from_a_declared_tasks_own_proxy_is_never_learned() {
        let task_refusal = || {
            ev_from(
                "evil.test",
                443,
                Some("GET"),
                Some("/x"),
                "denied-default",
                Proto::Https,
                Plane::Task,
            )
        };

        let out = synthesize(&[task_refusal()], &empty_policy(), Granularity::Domain);
        assert!(
            out.rules.is_empty(),
            "a task's refusal must not become an app rule: {:?}",
            out.rules
        );
        assert!(
            out.notes.iter().any(|n| n.contains("another plane")),
            "and the skip must be surfaced, not silent: {:?}",
            out.notes
        );

        // An unattributed event is refused for the same reason: nothing shows it to be the agent's.
        let unknown = ev_from(
            "evil.test",
            443,
            Some("GET"),
            Some("/x"),
            "denied-default",
            Proto::Https,
            Plane::Unknown,
        );
        assert!(
            synthesize(&[unknown], &empty_policy(), Granularity::Domain)
                .rules
                .is_empty(),
            "an event with no recorded plane must not be read as the agent's"
        );

        // The agent's own refusal for the same destination is learned exactly as before.
        assert_eq!(
            synthesize(
                &[ev(
                    "evil.test",
                    443,
                    Some("GET"),
                    Some("/x"),
                    "denied-default"
                )],
                &empty_policy(),
                Granularity::Domain,
            )
            .rules,
            vec!["{*} https://evil.test".to_string()]
        );
    }

    /// A rule this synthesizer proposes is one the write path would take, whatever the cage wrote
    /// in the request that produced it.
    ///
    /// The path a learned rule carries comes from [`canonical_segments`], which percent-decodes:
    /// a request for `/a%1B%5B31mRED` reduces to a segment holding a raw escape sequence, and the
    /// three printable characters the cage sent are not what ends up in the rule. That rule is then
    /// echoed by the `--dry-run` preview and by `sbx net rules`, so a cage that chooses its own
    /// request paths chooses text on the operator's terminal.
    ///
    /// Both granularities that read a path are covered, and the witness is the same refusal with a
    /// plain path: it still learns, so this cannot be satisfied by a synthesizer that proposes
    /// nothing.
    #[test]
    fn a_rule_the_write_path_would_refuse_is_never_proposed() {
        for gran in [Granularity::Path, Granularity::Exact] {
            let painted = ev(
                "esc.test",
                443,
                Some("GET"),
                Some("/a%1B%5B31mRED/b"),
                "denied-default",
            );
            let out = synthesize(&[painted], &empty_policy(), gran);
            assert!(
                out.rules.iter().all(|r| classify(r).is_ok()),
                "{gran:?}: a proposed rule must be one the write path takes: {:?}",
                out.rules
            );
            assert!(
                out.rules.iter().all(|r| !r.chars().any(char::is_control)),
                "{gran:?}: and it must carry no control byte: {:?}",
                out.rules
            );
            assert!(
                !out.notes.is_empty(),
                "{gran:?}: a learnable refusal dropped without a note is a silent drop"
            );
            assert!(
                out.notes.iter().all(|n| !n.chars().any(char::is_control)),
                "{gran:?}: and the note that says so must not itself carry the bytes it is \
                 reporting: {:?}",
                out.notes
            );

            // The witness: the same refusal with an ordinary path still becomes a rule.
            let plain = ev(
                "plain.test",
                443,
                Some("GET"),
                Some("/a/b"),
                "denied-default",
            );
            assert!(
                !synthesize(&[plain], &empty_policy(), gran).rules.is_empty(),
                "{gran:?}: an ordinary refusal must still be learned"
            );
        }
    }

    /// Every plane the ring can carry that is not the agent's is named here, so the gate stays a
    /// positive list.
    ///
    /// [`from_agent`] admits [`Plane::Agent`] and nothing else, which is the shape that holds: a
    /// plane added later is excluded until someone says otherwise. Rewritten as a negative list —
    /// "everything except a task's" — it would admit each new plane silently, and a distro build's
    /// refusals are exactly the ones that would then widen the agent's allowlist for commands the
    /// project's own build wrote. Naming each plane is what makes that rewrite fail here.
    #[test]
    fn no_plane_but_the_agents_is_learned_from() {
        for plane in [Plane::Task, Plane::Build, Plane::Unknown] {
            let refusal = ev_from(
                "evil.test",
                443,
                Some("GET"),
                Some("/x"),
                "denied-default",
                Proto::Https,
                plane,
            );
            let out = synthesize(&[refusal], &empty_policy(), Granularity::Domain);
            assert!(
                out.rules.is_empty(),
                "a refusal on {plane:?} must not become an app rule: {:?}",
                out.rules
            );
            assert!(
                out.notes.iter().any(|n| n.contains("another plane")),
                "and the skip must be surfaced, not silent, on {plane:?}: {:?}",
                out.notes
            );
        }

        // The witness: the identical refusal on the agent's own plane is still learned, so the
        // assertions above cannot be satisfied by a synthesizer that learns nothing at all.
        assert_eq!(
            synthesize(
                &[ev(
                    "evil.test",
                    443,
                    Some("GET"),
                    Some("/x"),
                    "denied-default"
                )],
                &empty_policy(),
                Granularity::Domain,
            )
            .rules,
            vec!["{*} https://evil.test".to_string()]
        );
    }

    #[test]
    fn granularity_parse_round_trips_and_rejects_junk() {
        for g in [Granularity::Domain, Granularity::Path, Granularity::Exact] {
            assert_eq!(Granularity::parse(g.as_str()), Ok(g));
        }
        assert!(Granularity::parse("subtree").is_err());
    }

    /// An IPv6 literal on a non-default port is offered as a rule that admits the request refused.
    ///
    /// Appending `:port` to a bare `2001:db8::1` reads back as another address entirely: the
    /// grammar splits on the last colon, so the rule names the host `2001:db8:` on that port. The
    /// suggestion a refusal prints, the notification's copy of it and the candidate net-learn
    /// records are one text by design, so the bracketing lives in the one function that knows when
    /// an address needs it. The witnesses are a name and an IPv4, which must not change.
    #[test]
    fn an_ipv6_literal_is_offered_as_a_rule_that_reads_back_as_itself() {
        for (host, port, expect) in [
            ("2001:db8::1", 8443u16, "https://[2001:db8::1]:8443"),
            ("::1", 1u16, "https://[::1]:1"),
            ("2001:db8::1", 443u16, "https://[2001:db8::1]"),
            ("api.example.test", 8443u16, "https://api.example.test:8443"),
            ("203.0.113.7", 8443u16, "https://203.0.113.7:8443"),
        ] {
            let token = host_token(host, port, crate::sandbox::control::Proto::Https)
                .unwrap_or_else(|| panic!("`{host}` is a sane host"));
            assert_eq!(token, expect);
            // And the rule text parses back to the host and port it was made from, which is the
            // property the composition exists for.
            crate::allowlist::classify_in(&token, crate::allowlist::Slot::Allow)
                .unwrap_or_else(|e| panic!("`{token}` must be a rule: {e}"));
        }
    }

    /// Neither of the two events the transparent-capture tap writes may become a rule.
    ///
    /// A resolution is not a refusal: the tap answers **every** name without consulting the
    /// allowlist, so learning from those would write an allow for each host the cage merely asked
    /// about — including the ones it asked about precisely because they were not allowed. A bypass
    /// *is* a refusal, but of a connection to a bare address, and an address is not something a
    /// learned rule may name on the reader's behalf: the remedy is for the client to resolve the
    /// name. The gate asks for a learnable reason, a `deny` and an inspected plane, and this pins
    /// that neither event passes it.
    #[test]
    fn nothing_the_capture_tap_reports_is_learned_into_the_allowlist() {
        let tap_event = |host: &str, port: u16, verdict, reason: &str, proto| LogEvent {
            caller: None,
            seq: 1,
            at_epoch_ms: 0,
            host: host.to_string(),
            port,
            method: None,
            path: None,
            verdict,
            reason: reason.to_string(),
            proto,
            http_ver: crate::sandbox::control::HttpVer::Unknown,
            rpc: crate::sandbox::control::RpcKind::None,
            muted: false,
            status: None,
            plane: crate::sandbox::control::Plane::Agent,
            amend_seq: None,
            noted_seq: None,
            awaiting_capture: false,
            secrets_seen: Vec::new(),
            credential_not_renewed: false,
        };
        for ev in [
            tap_event(
                "exfiltration.test",
                53,
                LogVerdict::Resolved,
                "resolved",
                Proto::Dns,
            ),
            tap_event(
                "93.184.216.34",
                443,
                LogVerdict::Blocked,
                "dns-bypassed",
                Proto::Tcp,
            ),
        ] {
            let reason = ev.reason.clone();
            assert!(
                rules(&[ev], Granularity::Domain).is_empty(),
                "a `{reason}` event must never become an allow rule"
            );
        }
    }

    /// Whether `rule` admits a `GET` for `path` on `api.test:443`.
    fn admits(rule: &str, path: &str) -> bool {
        let policy =
            EgressPolicy::new(vec![classify(rule).expect("a learned rule parses")], vec![]);
        matches!(
            policy.explain("api.test", 443, path, "GET"),
            Decision::AllowedBy(_)
        )
    }

    /// Every rule `exact` learns admits the request it came from and no other path. A path whose
    /// decoded segments a rule cannot spell back is skipped with a note quoting the path as logged:
    /// a decoded `*` as the last segment is the subtree wildcard, a decoded `%` re-reads as an
    /// escape naming another path, and a blank at the end is dropped when the rule is read.
    #[test]
    fn exact_learns_only_a_rule_that_admits_its_own_request_and_nothing_else() {
        for path in [
            "/v1/chat",
            "/a%2Fb",
            "/v1/%2A",
            "/%2541",
            "/a%2A",
            "/v1/keys%20",
            "/v1/keys%C2%A0",
            "/v1%20/keys",
        ] {
            let out = synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some(path),
                    "denied-default",
                )],
                &empty_policy(),
                Granularity::Exact,
            );
            let shown = (&out.rules, &out.notes);
            for rule in &out.rules {
                assert!(admits(rule, path), "{rule} must admit {path}");
                for other in [
                    "/v1/other",
                    "/v1/chat/x",
                    "/A",
                    "/a/b/c",
                    "/zzz",
                    "/v1/keys",
                ] {
                    if canonical_segments(other) != canonical_segments(path) {
                        assert!(
                            !admits(rule, other),
                            "{rule}, learned from {path}, admits {other}"
                        );
                    }
                }
            }
            let skipped = out
                .notes
                .iter()
                .any(|n| n.contains("no rule can match on its own") && n.contains(path));
            assert_eq!(
                out.rules.is_empty(),
                skipped,
                "{path}: a path is learned or skipped with a note, never both or neither: {shown:?}"
            );
        }
        for (path, learned) in [
            ("/v1/chat", true),
            ("/a%2Fb", true),
            ("/v1/%2A", false),
            ("/%2541", false),
            ("/v1/keys%20", false),
            ("/v1%20/keys", true),
        ] {
            let out = synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some(path),
                    "denied-default",
                )],
                &empty_policy(),
                Granularity::Exact,
            );
            let shown = (&out.rules, &out.notes);
            assert_eq!(!out.rules.is_empty(), learned, "{path}: {shown:?}");
        }
    }

    /// `path` skips a section no rule can name on its own, with a note, and still learns a plain one.
    #[test]
    fn path_skips_a_section_no_rule_can_name() {
        for (path, learned) in [("/v1/x", true), ("/%2541/x", false), ("/%2A/x", false)] {
            let out = synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some(path),
                    "denied-default",
                )],
                &empty_policy(),
                Granularity::Path,
            );
            let shown = (&out.rules, &out.notes);
            assert_eq!(!out.rules.is_empty(), learned, "{path}: {shown:?}");
            assert_eq!(
                out.notes
                    .iter()
                    .any(|n| n.contains("no rule can match on its own")),
                !learned,
                "{path}: {shown:?}"
            );
            for rule in &out.rules {
                assert!(admits(rule, path), "{rule} must admit {path}");
            }
        }
    }

    /// A refusal at the root has no section, so `path` opens the whole host and says so.
    #[test]
    fn path_says_when_a_root_refusal_opened_the_whole_host() {
        for path in ["/", "/?q=1"] {
            let out = synthesize(
                &[ev(
                    "api.test",
                    443,
                    Some("GET"),
                    Some(path),
                    "denied-default",
                )],
                &empty_policy(),
                Granularity::Path,
            );
            assert_eq!(out.rules, vec!["{*} https://api.test".to_string()]);
            assert!(
                out.notes
                    .iter()
                    .any(|n| n.contains("opened the whole host")),
                "{path}: {:?}",
                out.notes
            );
        }
        let out = synthesize(
            &[ev(
                "api.test",
                443,
                Some("GET"),
                Some("/v1/x"),
                "denied-default",
            )],
            &empty_policy(),
            Granularity::Path,
        );
        assert!(
            !out.notes
                .iter()
                .any(|n| n.contains("opened the whole host")),
            "{:?}",
            out.notes
        );
    }

    /// A learnable reason is read only on a `deny` from an inspected plane.
    #[test]
    fn a_learnable_reason_counts_only_on_an_inspected_deny() {
        let mut allowed = ev("api.test", 443, Some("GET"), Some("/"), "denied-default");
        allowed.verdict = LogVerdict::Allow;
        let mut events = vec![allowed];
        for proto in [Proto::Tcp, Proto::Other, Proto::Dns] {
            events.push(ev_on(
                "api.test",
                443,
                Some("GET"),
                Some("/"),
                "denied-default",
                proto,
            ));
        }
        let out = synthesize(&events, &empty_policy(), Granularity::Domain);
        let shown = (&out.rules, &out.notes);
        assert!(out.rules.is_empty(), "{shown:?}");
        for proto in [Proto::Https, Proto::Http] {
            let out = synthesize(
                &[ev_on(
                    "api.test",
                    443,
                    Some("GET"),
                    Some("/"),
                    "denied-default",
                    proto,
                )],
                &empty_policy(),
                Granularity::Domain,
            );
            let shown = (&out.rules, &out.notes);
            assert_eq!(out.rules.len(), 1, "{proto:?}: {shown:?}");
        }
    }

    /// A host a refusal names is written out in the note that skips it: each note is printed as one
    /// warning, and a line break in the host would start a line of its own on the terminal.
    #[test]
    fn a_skipped_host_is_written_out_in_its_note() {
        let refused = ev(
            "evil.test\nsbx: note: forged",
            443,
            Some("GET"),
            Some("/x"),
            "denied-default",
        );
        let asking = EgressPolicy::new(vec![classify("api.internal").unwrap()], vec![])
            .with_default(DefaultAction::Ask);
        for (posture, policy) in [("ask", asking), ("deny", empty_policy())] {
            let out = synthesize(std::slice::from_ref(&refused), &policy, Granularity::Domain);
            assert!(
                out.notes
                    .iter()
                    .any(|n| n.contains("evil.test\\x0asbx: note: forged")),
                "{posture}: {:?}",
                out.notes
            );
            assert!(
                out.notes.iter().all(|n| !n.contains('\n')),
                "{posture}: {:?}",
                out.notes
            );
        }
    }

    /// Only a host in the one spelling the proxy reports is shaped into a rule.
    #[test]
    fn a_host_the_proxy_would_not_report_is_unusable() {
        for host in ["API.test", "api.test.", "[::1]", "a:b", "api.123"] {
            let out = synthesize(
                &[ev(host, 443, Some("GET"), Some("/"), "denied-default")],
                &empty_policy(),
                Granularity::Domain,
            );
            let shown = (&out.rules, &out.notes);
            assert!(out.rules.is_empty(), "{host}: {shown:?}");
            assert!(
                out.notes.iter().any(|n| n.contains("unusable host")),
                "{host}: {shown:?}"
            );
        }
    }
}

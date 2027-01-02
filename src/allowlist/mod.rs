//! The network egress policy: classify the entries a config declares into typed match
//! rules, and decide whether a request is permitted.
//!
//! A policy is an **allow** list plus an optional **deny** list, and **deny always wins**:
//! a request is permitted only when it matches some allow rule and matches no deny rule.
//! Deny lets a broad allow be carved out — `allow *.nixos.org` together with
//! `deny evil.nixos.org`, or `allow github.com` with `deny github.com/secret`.
//!
//! Each entry (in either list) is one of five kinds, told apart by syntax: a literal IP,
//! an exact domain, a `*.domain` wildcard (the domain and any subdomain) — each host kind
//! optionally `:port`-qualified (a comma list of ports and/or `lo-hi` ranges, or `:*`,
//! defaulting to {443}) — a `host[:port]/path` URL (exact, or a `/*`-suffixed subtree),
//! or a `re:<pattern>` regex. A rule may carry a scheme that selects its enforcement **layer**: a
//! bare host or `https://` is an **inspected-over-TLS** rule (the proxy man-in-the-middles the TLS
//! and enforces the full path / method / regex / redaction / anti-fronting policy); `http://host` is
//! an **inspected-cleartext** rule (the same HTTP policy on a plaintext connection — no TLS to
//! terminate, so the bytes travel in the clear); `tcp://host:port` is a **raw L4** rule (the proxy
//! splices the byte stream uninspected — host:port plus the SSRF guard are the only controls, for a
//! non-HTTP protocol such as SSH). The scheme selects the **layer and the default port**: bare or
//! `https://` is inspected-over-TLS on 443, `http://` is inspected-cleartext on 80, `tcp://` is L4
//! and must name an explicit `:port` (a raw splice names the port it opens); a `:port` overrides the
//! default, so `https://h` and bare `h` are the same rule (443). Both the cleartext and the raw
//! paths are **strictly opt-in** — only an explicit `http://`/`tcp://` allow rule enables them, and
//! neither consults the default action (a denylist/ask posture never silently opens a plaintext or a
//! raw connection). A `tcp://` rule is host:port only: it carries no `/path` and no `{method}` prefix
//! (a raw stream has no HTTP to inspect); an `http://` rule carries the full HTTP vocabulary (path,
//! method) like the TLS default. `udp://` is not yet supported, and any other scheme is rejected (a
//! scheme stays meaningful on a *request*, e.g. `sbx test net https://…`, `sbx test net http://…`, or
//! `sbx test net tcp://host:22`).
//! Any L7 entry may carry a leading **method prefix** `{VERB,VERB,...}` (uppercase verbs, e.g.
//! `{GET,HEAD} github.com`) that scopes the rule to those HTTP methods only — a rule with no
//! prefix applies to every verb. The leading `{` is an unambiguous sentinel (no rule kind starts
//! with one), so it never collides with the `{n,m}` quantifiers a `re:` body may contain. A method
//! constraint narrows an allow to particular verbs — `{GET,HEAD} host` permits reads but forbids
//! writes — but it bounds what the agent can drive the upstream's API to do per the upstream's own
//! verb semantics; it is **not** raw-exfiltration protection (a GET URL still carries data out).
//! Classification
//! happens once when the config is resolved, so a malformed entry (including an
//! uncompilable regex) is rejected up front rather than silently mis-read at request time.
//! The matcher is shared by the config layer (which classifies and displays the rules) and
//! the filtering proxy (which matches live requests).
//!
//! The structured host kinds (IP, host, subdomain) are spoof-safe by construction: an
//! exact `Host` matches only that host — never a subdomain of it nor a lookalike like
//! `<host>.evil.com`; an `Ip` kind matches the request's literal host (not a name that
//! resolves to it). Each carries a **port set**: a bare entry (`github.com`) defaults to
//! the HTTPS port {443}; a `:`-suffixed comma list of ports and/or `lo-hi` ranges pins
//! exactly those (`github.com:8443`, `internal:8000-8100`, `1.2.3.4:80,443,8443`); and
//! `:*` (`github.com:*`) matches any port. An IPv6 literal is bracketed when it carries a
//! port (`[::1]:8443`, `[2001:db8::1]:*`) and bare otherwise (`::1`). A `host[:port]/path` URL
//! kind (`github.com/secret`, `github.com:443/secret`, `[::1]:8080/admin`) carries the same
//! port set as the host kinds (a bare host defaulting to {443}) and matches the path
//! **exactly** by default (`…/secret` matches `/secret`, not
//! `/secret/sub`), or the path and its whole subtree when written with a trailing `/*`
//! (`…/secret/*` covers `/secret/sub` too — segment-aware, so not `/secretarial`). Its host is
//! concrete (an exact host or IP); a `*.domain` wildcard with a path is not expressible — use
//! `re:` for that. The
//! request path is canonicalized first (percent-decoded, `.`/`..` resolved, query dropped),
//! so a deny on a given resource cannot be dodged by `/secret?x`, `/secret/`, `%2f`, or
//! `/foo/../secret` (all the same resource) — the in-cage agent controls the request, so
//! raw-string path matching would be a hole. A different sub-resource is a deliberate
//! choice (`/secret/*` to include it); for a query-specific or arbitrary pattern, use `re:`.
//!
//! A `re:<pattern>` kind matches the request's **whole reconstructed URL** —
//! `https://<host>[:<port>]<path>` (the port omitted when it is 443, `<path>` percent-decoded
//! and including any query string) — with the [`regex`] engine (linear-time, no catastrophic
//! backtracking). The regex is matched unanchored, so the pattern author owns anchoring and
//! escaping (an unanchored `api\.github\.com` would also match `evil.com/?x=api.github.com`);
//! for pinning a host, prefer the exact `Host`/`Subdomain` kinds, which cannot be fumbled.
//! A `re:` rule is tested against **two** forms of that URL, and matching either is a match: the
//! request as sent (percent-decoded, query attached, `.`/`..` left exactly as the caller wrote
//! them) and the canonical rebuild ([`Request::canonical_url`] — `.`/`..` resolved, empty
//! segments dropped, query removed). A `re:` deny is therefore **not** dodged by `/foo/../secret`,
//! which the canonical form resolves to `/secret`. This paragraph claimed the opposite until it
//! was corrected against the matcher, which has tested both forms since `canonical_url` was added:
//! anyone who reached for a structured rule *because* a `re:` deny was said to be dot-segment
//! dodgeable was working around a hole that was already closed. The cost is on the other side and
//! is the half worth knowing: a `re:` **allow** matches in both forms too, so it admits a little
//! more than its author may picture. When a path has to be matched exactly, a structured `Url`
//! rule is canonical by construction; a `re:` names a family. A `re:` deny is tried on a third form,
//! the canonical path with the query left on ([`Request::canonical_url_with_query`]).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};

mod grammar;
mod transfer;
// The rule/target parser is re-exported so callers keep reaching it as `allowlist::…`.
pub(crate) use grammar::*;

/// One classified match rule, used in either the allow or the deny list: a syntactic [`RuleKind`],
/// the set of HTTP [`Methods`] it applies to, and the enforcement [`Layer`] its scheme selects. A
/// rule with no `{...}` method prefix carries [`Methods::Unspecified`] (later resolved to the
/// context default by `apply_default_methods`); a method-qualified rule (`{GET,HEAD} host`) applies
/// only to those verbs, and an explicit `{*}` is [`Methods::Any`]. A bare or `https://` rule is
/// [`Layer::L7`] (inspected, the default); a `tcp://` rule is [`Layer::L4`] (raw-spliced, host:port).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Rule {
    pub(crate) kind: RuleKind,
    pub(crate) methods: Methods,
    pub(crate) layer: Layer,
    /// The egress group this rule was expanded from (`@<name>`), or `None` for a
    /// directly-written or built-in rule. Display-only provenance for `sbx net rules` — it names
    /// where a rule came from, and is deliberately **excluded from equality** (a rule's identity is
    /// its match, not its origin), so adding it changes no matching, dedup, or policy-comparison
    /// behavior. It travels with the rule: `apply_default_methods` mutates methods in place and
    /// `merge_app` moves the whole policy, so the origin survives to the point it is rendered.
    pub(crate) group: Option<String>,
    /// Whether this rule is one of the always-on self-equip entries
    /// ([`builtin_allow_rules`](crate::sandbox::builtin_allow_rules)) rather than one somebody
    /// wrote. Set where that set is built and nowhere else, so every other path leaves it `false`.
    ///
    /// Excluded from equality for the same reason [`Rule::group`] is — a rule's identity is its
    /// match — but, unlike `group`, it is not display-only: the SSRF guard's private-address
    /// exception is for a target the operator deliberately named, and the built-in lane names
    /// nothing, so the proxy's SSRF guard (`opens_private_address`) reads this to tell the two
    /// apart. Asking the rule's *shape* instead cannot: an app profile whose `default_methods` is
    /// `{GET,HEAD}` rewrites a written `allow github.com` into the built-in entry byte for byte.
    ///
    /// It travels with the rule the way `group` does: `apply_default_methods` mutates methods in
    /// place and `merge_app` moves the whole policy.
    pub(crate) builtin: bool,
}

/// About what `held` takes on the heap, in bytes: its text, and what an allocation is rounded up by.
fn weight_of_text(held: &str) -> usize {
    32 + held.len()
}

impl Rule {
    /// About what a copy of this rule takes in memory, in bytes. A compiled pattern is shared by its
    /// copies.
    pub(crate) fn weight(&self) -> usize {
        let Rule {
            kind,
            methods,
            layer: _,
            group,
            builtin: _,
        } = self;
        let (names, ports): (&[&str], _) = match kind {
            RuleKind::Ip(_, ports) => (&[], Some(ports)),
            RuleKind::Host(host, ports) | RuleKind::Subdomain(host, ports) => {
                (&[host.as_str()], Some(ports))
            }
            RuleKind::Url {
                host, ports, path, ..
            } => (&[host.as_str(), path.as_str()], Some(ports)),
            RuleKind::Regex { pattern, .. } => (&[pattern.as_str()], None),
        };
        let ports = match ports {
            Some(Ports::Ranges(ranges)) => 32 + size_of_val(ranges.as_slice()),
            Some(Ports::Any) | None => 0,
        };
        let texts = names.iter().copied().chain(group.as_deref());
        size_of::<Self>() + texts.map(weight_of_text).sum::<usize>() + ports + methods.weight()
    }
}

impl Methods {
    /// About what the verbs named take on the heap ([`Rule::weight`]).
    fn weight(&self) -> usize {
        match self {
            Methods::Only(verbs) => weight_of_names(verbs),
            Methods::Unspecified | Methods::Any => 0,
        }
    }
}

/// About what a list of `rules` takes on the heap ([`Rule::weight`]).
pub(crate) fn weight_of_rules(rules: &[Rule]) -> usize {
    rules.iter().map(Rule::weight).sum()
}

/// About what a list of `names` takes on the heap ([`Rule::weight`]).
fn weight_of_names(names: &[String]) -> usize {
    let texts = names.iter().map(|name| weight_of_text(name));
    size_of_val(names) + texts.sum::<usize>()
}

/// Equality ignores [`Rule::group`] and [`Rule::builtin`] — a rule's identity is what it matches
/// (kind, methods, layer), not where it came from — so provenance never affects matching, dedup, or
/// the derived equality of an [`EgressPolicy`] built from these rules.
impl PartialEq for Rule {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for Rule {}

/// What tells a [`Rule`] from another: what it matches, for which verbs and on which plane.
pub(crate) type RuleIdentity<'a> = (KindIdentity<'a>, &'a Methods, Layer);

/// The enforcement path a rule's scheme selects. [`Layer::L7`] (the default — a bare or `https://`
/// rule) is **inspected over TLS**: the proxy terminates the TLS (a MITM), parses the HTTP request,
/// and enforces the full path / method / regex / redaction / anti-fronting policy. [`Layer::L7Clear`]
/// (an `http://` rule) is **inspected in the clear**: the same HTTP policy, but on a plaintext
/// connection — there is no TLS to terminate, so the proxy forwards the absolute-form request the
/// client sends and no leaf is minted. [`Layer::L4`] (a `tcp://` rule) is a **raw splice**: the proxy
/// copies the TCP byte stream verbatim without terminating TLS or inspecting it, for a non-HTTP
/// protocol such as SSH. An L4 rule's only controls are its host:port match and the SSRF guard; it
/// has no path, no method, and no Host/SNI anti-fronting.
///
/// Both the splice and the cleartext path are **strictly opt-in** — only an explicit `tcp://` /
/// `http://` allow rule enables them, so a host with no such rule is always the inspected-over-TLS
/// path, and the default action is never consulted for either (a denylist or ask posture does not
/// silently open a raw or a plaintext connection). `http://` differs from `tcp://` in that it keeps
/// the full HTTP policy (path, method, the outbound-secret tripwire) — its one loss is transport
/// confidentiality (the bytes are cleartext on the wire) and, like a splice, **credential
/// injection**: a header secret is never injected into a cleartext request (the secret-target
/// validator rejects an `http://`/`tcp://` `to`, so a secret host must be inspected-over-TLS), since
/// sending a bearer in the clear would downgrade it. The credential machinery is bypassed wholesale
/// on a **spliced** host (no request head to inspect at all — injection, response redaction, and the
/// outbound tripwire are all inert); cleartext keeps the outbound tripwire (it has a head to scan)
/// but not injection. Both opt-in paths are trusted-only and self-authored, the blast radius stays
/// that one host, and each is loud, so both are within the threat model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum Layer {
    /// Inspected over TLS (a bare or `https://` rule) — the MITM path. The default.
    #[default]
    L7,
    /// Inspected in the clear (an `http://` rule) — the same HTTP policy on a plaintext connection,
    /// no TLS termination and no credential injection.
    L7Clear,
    /// Raw L4 (a `tcp://` rule) — the splice path: host:port + the SSRF guard, no inspection.
    L4,
}

impl Layer {
    /// The default port a rule of this layer's scheme takes when it names none: 443 for the
    /// inspected-over-TLS default (bare/`https://`), 80 for cleartext (`http://`). L4 (`tcp://`)
    /// requires an explicit port, so its default is never consulted — 443 is an inert placeholder.
    fn default_port(self) -> u16 {
        match self {
            Layer::L7 | Layer::L4 => 443,
            Layer::L7Clear => 80,
        }
    }

    /// Whether this layer inspects the HTTP head (both TLS and cleartext L7), as opposed to the raw
    /// L4 splice. The inspected layers share the path / method / redaction / anti-fronting policy and
    /// the read-by-default (`default_methods`) rewrite; only the transport differs.
    fn inspected(self) -> bool {
        matches!(self, Layer::L7 | Layer::L7Clear)
    }
}

/// The syntactic kind of a match rule, inferred from an entry's syntax at config resolution; an
/// entry that matches none is a hard error, never a silent drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "transfer::RuleKindWire", into = "transfer::RuleKindWire")]
pub(crate) enum RuleKind {
    /// A literal IP with a port set: matches a request whose host is exactly this address
    /// and whose port the set admits (any path).
    Ip(IpAddr, Ports),
    /// An exact hostname with a port set: matches that host only — not its subdomains — on
    /// a port the set admits (any path).
    Host(String, Ports),
    /// A `*.domain` wildcard with a port set: matches the apex `domain` and any subdomain,
    /// on a port the set admits (any path).
    Subdomain(String, Ports),
    /// A `host[:ports]/path` URL rule: matches this host on a port the set admits, and the
    /// path — **exactly** by default, or the path and its subtree when declared with a trailing
    /// `/*` (`subtree`). The host is concrete (an exact host or IP); a `*.domain` wildcard with
    /// a path is not expressible — use `re:` for that.
    Url {
        host: String,
        ports: Ports,
        /// The declared path, including a trailing `/*` when `subtree`.
        path: String,
        /// Set when the declared path ended in `/*`: match the path and its subtree, not just
        /// the exact path.
        subtree: bool,
    },
    /// A `re:<pattern>` regex over the request's whole reconstructed URL. The pattern is
    /// kept for display and equality; the compiled engine does the matching.
    Regex { pattern: String, re: Regex },
}

/// The HTTP methods a rule applies to.
///
/// - [`Methods::Unspecified`] — the rule carried no `{...}` prefix. It matches **every** verb on its
///   own (the no-regression default), but it is the only state a per-app `default_methods` rewrites:
///   at policy resolution an `Unspecified` allow rule becomes `Only(default_methods)` when that app
///   declares one, so an unscoped host inherits the app's read-by-default posture.
/// - [`Methods::Any`] — the rule carried an explicit `{*}` prefix: **all verbs, on purpose**. Unlike
///   `Unspecified` it is never rewritten by `default_methods`, so `{*}` is how a rule opts a host
///   back out to every verb under a read-by-default app.
/// - [`Methods::Only`] — an explicit, non-empty set of uppercase verbs (sorted and de-duplicated so
///   equal specs compare and display identically).
///
/// A method constraint narrows a rule to particular verbs — `{GET,HEAD} host` permits reads but
/// forbids writes to that host. It bounds what the agent can drive the upstream's API to do per the
/// upstream's own verb semantics; it is **not** raw-exfiltration protection (a GET URL still carries
/// data out).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub(crate) enum Methods {
    /// No method prefix — all verbs, but subject to a per-app `default_methods` rewrite.
    #[default]
    Unspecified,
    /// An explicit `{*}` prefix — all verbs, never rewritten by `default_methods`.
    Any,
    /// An explicit, non-empty set of uppercase verbs, sorted and de-duplicated.
    Only(Vec<String>),
}

impl Methods {
    /// Whether this set applies to `method` (already uppercased by the caller). `Unspecified` and
    /// `Any` both admit every HTTP verb (the difference between them is only whether `default_methods`
    /// may rewrite them, resolved before matching); `Only` admits exactly the listed ones.
    ///
    /// `WS` (the WebSocket-upgrade pseudo-verb the proxy checks for an `Upgrade: websocket` handshake)
    /// is special: it is a distinct, unredactable bidirectional capability, not just another HTTP
    /// method, so an unrestricted allowance does NOT grant it — only a rule that names `WS` explicitly
    /// (`{WS}` or `{…,WS}`) admits it. Neither a bare/`Unspecified` rule nor `{*}` opens a WebSocket.
    ///
    /// A `*` **inside** an `Only` set (`{*,WS}`) means "every HTTP verb" alongside the named extras, so
    /// `{*,WS}` reads as "all HTTP methods **and** WebSocket" in one rule — the ergonomic form of an
    /// all-verbs host that also needs the WS capability. `*` never matches the `WS` pseudo-verb (that
    /// still needs an explicit `WS`), so `{*}`-widening a host and `WS`-opting it stay separate choices.
    /// This is the **allow** side's question, and the `WS` carve-out belongs only to it. See
    /// [`Self::admits_deny`] for why asking it of a deny rule inverts what it is for.
    pub(crate) fn admits(&self, method: &str) -> bool {
        if method == "WS" {
            return matches!(self, Methods::Only(ms) if ms.iter().any(|m| m == "WS"));
        }
        self.admits_deny(method)
    }

    /// Whether this method set admits `method` when the rule is a **deny**.
    ///
    /// A deny is broad by construction: [`EgressPolicy::apply_default_methods`] leaves deny rules alone precisely
    /// because "a deny stays broad — narrowing it would weaken it". The `WS` opt-in above exists to
    /// stop an *allowance* handing out a capability nobody asked for, so reading it here does the
    /// exact opposite of its purpose — it narrows every deny an operator can write, against the one
    /// capability the code elsewhere calls a distinct, unredactable, bidirectional channel.
    ///
    /// It was one function serving both lists, so a bare `deny host`, a `deny host:*`, an explicit
    /// `{*} deny` and every `{VERB}` deny not literally naming `WS` all failed to match a WebSocket
    /// — and the cage picks whether its request is judged as `GET` or as `WS`, by sending the
    /// upgrade headers `tunnel.rs` reads. So the verb that dodged the deny list was the caller's to
    /// choose. Here `*` means every verb, `WS` included: on a deny there is no second choice to keep
    /// separate.
    fn admits_deny(&self, method: &str) -> bool {
        match self {
            Methods::Unspecified | Methods::Any => true,
            Methods::Only(ms) => ms.iter().any(|m| m == method || m == "*"),
        }
    }

    /// Whether an **allow** with this method set admits every verb one with `other` does, as
    /// [`Self::admits`] reads the two.
    pub(crate) fn take_in(&self, other: &Methods) -> bool {
        let every = |set: &Methods| match set {
            Methods::Unspecified | Methods::Any => true,
            Methods::Only(ms) => ms.iter().any(|m| m == "*"),
        };
        let named: &[String] = match other {
            Methods::Only(ms) => ms,
            Methods::Unspecified | Methods::Any => &[],
        };
        (every(self) || !every(other)) && named.iter().all(|m| self.admits(m))
    }

    /// Whether a **deny** with this method set refuses some verb an allow with `allowed` admits.
    fn refuses_some_of(&self, allowed: &Methods) -> bool {
        match self {
            Methods::Unspecified | Methods::Any => true,
            Methods::Only(ms) => ms.iter().any(|m| m == "*" || allowed.admits(m)),
        }
    }

    /// The display prefix: empty for `Unspecified` (the rule renders bare), `{*} ` for `Any`, else
    /// `{V,V,...} ` with the verbs comma-joined and a trailing space before the rule body.
    fn prefix(&self) -> String {
        match self {
            Methods::Unspecified => String::new(),
            Methods::Any => "{*} ".to_string(),
            Methods::Only(ms) => format!("{{{}}} ", ms.join(",")),
        }
    }
}

/// The set of ports a host-level rule (`Ip`/`Host`/`Subdomain`) admits. A bare entry defaults to
/// the HTTPS port {443} — `https` is the implicit scheme, so `github.com` and `https://github.com`
/// are the same rule; a `:`-suffixed spec pins an explicit set — a comma list of single ports
/// and/or inclusive `lo-hi` ranges; `:*` admits any port. The least privilege of the bare default
/// keeps `allow github.com` from being CONNECT-tunnelled to an arbitrary port like 22 (open the
/// HTTP port explicitly with `:80`/`:*`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum Ports {
    /// `:*` — any port.
    Any,
    /// A set of inclusive `(lo, hi)` ranges (a single port is `(p, p)`), sorted and
    /// de-duplicated so equal specs compare and display identically. The default is `[(443, 443)]`.
    Ranges(Vec<(u16, u16)>),
}

impl Default for Ports {
    /// The implicit port set of a host with no `:port` — the HTTPS port. This is the *L7 web*
    /// default a bare/`https://` host gets, not a universal one: a `tcp://` rule must name its port
    /// explicitly, and an `http://` rule carries its own (80). The classify path threads the
    /// scheme's default through [`Ports::single`]; this `Default` is the 443 case, used where a rule
    /// is built directly (tests, fixtures) with no scheme in view.
    fn default() -> Self {
        Ports::Ranges(vec![(443, 443)])
    }
}

impl Ports {
    /// A single-port set `[(p, p)]` — the classify default for a host with no `:port`, `p` being the
    /// scheme's default port (443 inspected-over-TLS, 80 cleartext). Keeps the default port a
    /// property of the scheme rather than hard-coding 443 in every split.
    fn single(p: u16) -> Self {
        Ports::Ranges(vec![(p, p)])
    }

    /// Whether `port` falls in the set.
    pub(crate) fn admits(&self, port: u16) -> bool {
        match self {
            Ports::Any => true,
            Ports::Ranges(rs) => rs.iter().any(|(lo, hi)| port >= *lo && port <= *hi),
        }
    }

    /// Whether every port of `other` is in this set. A range of `other` has to fall within one
    /// range of this set, so a range this set covers only across two of its own reads as not
    /// covered: the answer can be no where it is yes, never the reverse.
    fn covers(&self, other: &Ports) -> bool {
        match (self, other) {
            (Ports::Any, _) => true,
            (Ports::Ranges(_), Ports::Any) => false,
            (Ports::Ranges(mine), Ports::Ranges(theirs)) => theirs
                .iter()
                .all(|(lo, hi)| mine.iter().any(|(mlo, mhi)| mlo <= lo && hi <= mhi)),
        }
    }

    /// Whether this set shares at least one port with `other` — `Any` overlaps everything, two
    /// range sets overlap when any range of one meets any range of the other. Used to flag an
    /// L4/L7 rule overlap on the same host.
    fn intersects(&self, other: &Ports) -> bool {
        match (self, other) {
            (Ports::Any, _) | (_, Ports::Any) => true,
            (Ports::Ranges(a), Ports::Ranges(b)) => a
                .iter()
                .any(|(alo, ahi)| b.iter().any(|(blo, bhi)| alo <= bhi && blo <= ahi)),
        }
    }

    /// Render the `:port` suffix, omitting the single-port default `Some(p)` (443 for the
    /// inspected-over-TLS default `https`, 80 for cleartext `http`) so a scheme-default host renders
    /// compact — empty for that default, `:*` for any, else `:` plus a comma list where each item is
    /// `p` or `lo-hi`. `None` never omits (an L4 `tcp://` rule, which must always name its port so
    /// `tcp://host:443` round-trips rather than rendering as `tcp://host`).
    fn render_suffix(&self, omit_default: Option<u16>) -> String {
        match self {
            Ports::Any => ":*".to_string(),
            Ports::Ranges(rs) if omit_default.is_some_and(|d| rs.as_slice() == [(d, d)]) => {
                String::new()
            }
            Ports::Ranges(rs) => {
                let parts: Vec<String> = rs
                    .iter()
                    .map(|(lo, hi)| {
                        if lo == hi {
                            lo.to_string()
                        } else {
                            format!("{lo}-{hi}")
                        }
                    })
                    .collect();
                format!(":{}", parts.join(","))
            }
        }
    }
}

/// A request to match, pre-canonicalized once so every rule sees the same normalized
/// view — the key to closing adversary path-evasion. The in-cage agent controls the raw
/// request, so the target is percent-decoded, its `.`/`..` resolved, and its query split
/// off **before** matching; otherwise a literal `deny /secret` is trivially dodged by
/// `/secret?x`, `/secret/`, `%2f`, or `/foo/../secret`. The proxy that enforces the policy
/// must build this *identically* to the `sbx test net` tester, or the tester would mispredict.
pub(crate) struct Request {
    /// The request host, lowercased and (for an IP literal) canonicalized.
    host: String,
    /// The request port.
    port: u16,
    /// The canonical path segments: percent-decoded, `.`/`..` resolved, empties dropped,
    /// query removed. `/a//b/../c?x=1` → `["a", "c"]`.
    segs: Vec<String>,
    /// The request as sent, decoded: `https://host[:port]<decoded-target>` (the port shown only
    /// when it is not 443, an IPv6 host bracketed). Egress is HTTPS, so the scheme is always
    /// `https`. Decoded so a regex deny is not dodged by encoding — but `.`/`..` are **not**
    /// resolved here and the query is still attached, because this is the string the request
    /// actually carried. A fragment is kept too when the target has one, which no request does any
    /// more: every proxy plane that relays a request line refuses one carrying a raw `#`, HTTP/2
    /// drops it, and `sbx test net` tests a URL without it.
    url: String,
    /// The same URL rebuilt from [`Self::segs`]: `.`/`..` resolved, empty segments dropped, query
    /// removed. A `re:` rule is matched against **both** this and [`Self::url`], and matching
    /// either is a match.
    ///
    /// Both, because each form catches what the other cannot, and dropping one would silently
    /// break rules already written. A deny like `re:…/admin$` sees only the raw form and misses
    /// `/foo/../admin`, which the origin server resolves to `/admin` and serves — while a deny
    /// like `re:.*\?debug=1` names something the canonical form does not contain at all, so
    /// canonicalizing instead of adding would stop it matching anything, without a word.
    ///
    /// The cost is on the other side and is worth naming: an **allow** written as a regex also
    /// matches in both forms, so it admits a little more than its author may have pictured. A rule
    /// that must be exact about a path is a path rule, which is canonical by construction; a regex
    /// names a family.
    ///
    /// Which form a rule is matched against is deliberately **not** configurable. A `[network]`
    /// setting for it would mean a rule no longer says what it matches: two policies with identical
    /// rule lists would enforce differently, and a reader would have to hold a distant table in
    /// mind to know what any `re:` does. What would reopen it is an allow-regex someone genuinely
    /// needs narrowed to one form — and the place for that is the **rule's own syntax**, a second
    /// prefix beside `re:`, so the rule keeps saying what it matches.
    canonical_url: String,
    /// [`Self::canonical_url`] followed by the decoded query, when the target has one.
    ///
    /// Asked of a deny alone ([`Rule::matches_deny`]). A pattern that names a path and a query finds
    /// both together only in the form as sent, which `/./exec?x=1` spells otherwise than
    /// `/exec?x=1` while a server serves the same resource for the two. An allow so written stays
    /// held to the spelling its author chose.
    canonical_url_with_query: Option<String>,
}

impl Request {
    /// Build a request from the host, port, and raw target (`path` with any query).
    pub(crate) fn new(host: &str, port: u16, target: &str) -> Self {
        let host = canonical_host(host);
        let segs = canonical_segments(target);
        // A target that does not start with `/` is read under the root, as the segments read it.
        // Glued to the authority as written, `.evil.com/` sent to `x.test` read as
        // `https://x.test.evil.com/`, a URL for another host that a `re:` rule written for that
        // host admits. The tunneled HTTP/1.1 plane refuses such a target, and the `http` crate
        // builds no request URI whose path is neither `/…` nor `*`; this keeps the matcher true
        // whichever caller hands it one.
        let rooted;
        let target = if target.starts_with('/') {
            target
        } else {
            rooted = format!("/{target}");
            &rooted
        };
        let decoded = percent_decode(target);
        let authority = if port == 443 {
            display_host(&host)
        } else {
            format!("{}:{port}", display_host(&host))
        };
        let url = format!("https://{authority}{decoded}");
        // Rebuilt from the canonical segments rather than trimmed from the decoded target: the
        // segments *are* the resolution, so anything derived from them agrees with the path rules
        // by construction instead of by a second parser that could disagree.
        let canonical_url = format!("https://{authority}/{}", segs.join("/"));
        let canonical_url_with_query = target
            .split_once('?')
            .map(|(_, query)| format!("{canonical_url}?{}", percent_decode(query)));
        Request {
            host,
            port,
            segs,
            url,
            canonical_url,
            canonical_url_with_query,
        }
    }
}

/// The hosts a rule names, as far as its kind shows them: one host, or a domain and everything
/// below it. A `re:` rule shows none.
enum HostReach<'a> {
    Exact(std::borrow::Cow<'a, str>),
    Below(&'a str),
}

impl HostReach<'_> {
    /// Whether every host `other` names is one this names.
    fn takes_in(&self, other: &HostReach<'_>) -> bool {
        match (self, other) {
            (HostReach::Exact(mine), HostReach::Exact(theirs)) => mine == theirs,
            (HostReach::Exact(_), HostReach::Below(_)) => false,
            (HostReach::Below(domain), HostReach::Exact(host)) => apex_or_subdomain(domain, host),
            (HostReach::Below(domain), HostReach::Below(below)) => apex_or_subdomain(domain, below),
        }
    }
}

impl RuleKind {
    /// The hosts and ports this kind names, or `None` for a `re:` pattern, whose reach its text
    /// does not show.
    fn host_reach(&self) -> Option<(HostReach<'_>, &Ports)> {
        use std::borrow::Cow;
        match self {
            RuleKind::Ip(ip, ports) => Some((HostReach::Exact(Cow::Owned(ip.to_string())), ports)),
            RuleKind::Host(host, ports) | RuleKind::Url { host, ports, .. } => {
                Some((HostReach::Exact(Cow::Borrowed(host)), ports))
            }
            RuleKind::Subdomain(domain, ports) => Some((HostReach::Below(domain), ports)),
            RuleKind::Regex { .. } => None,
        }
    }

    /// Whether some request matches both this kind and `other`: their hosts overlap when either
    /// reach takes in the other, their ports when the two sets share one, and their paths when
    /// either names the other's or a subtree holding it, a kind with no path naming all of them. A
    /// `re:` pattern's reach is not readable off its text, so it is taken to overlap every kind,
    /// which over-asks rather than under-asks.
    fn overlaps(&self, other: &RuleKind) -> bool {
        let (Some((mine, my_ports)), Some((theirs, their_ports))) =
            (self.host_reach(), other.host_reach())
        else {
            return true;
        };
        let named = |kind: &RuleKind| match kind {
            RuleKind::Url { path, subtree, .. } => {
                (canonical_segments(named_path(path, *subtree)), *subtree)
            }
            _ => (Vec::new(), true),
        };
        let ((path, below), (their_path, their_below)) = (named(self), named(other));
        (mine.takes_in(&theirs) || theirs.takes_in(&mine))
            && my_ports.intersects(their_ports)
            && (path == their_path
                || below && their_path.starts_with(&path)
                || their_below && path.starts_with(&their_path))
    }
}

impl Rule {
    /// What this rule is compared by, and looked up by among many.
    pub(crate) fn identity(&self) -> RuleIdentity<'_> {
        (self.kind.identity(), &self.methods, self.layer)
    }

    /// Whether this rule matches every request `other` matches, as far as the two rules show it:
    /// `other` itself, or a rule for every verb, on the same layer and with no path, whose hosts
    /// and ports take in all of `other`'s. Anything this cannot read off the rules, a `re:`
    /// pattern, a path or a set of verbs, answers no, so what a caller sets aside as covered is
    /// covered.
    pub(crate) fn covers(&self, other: &Rule) -> bool {
        if self == other {
            return true;
        }
        if self.layer != other.layer
            || !matches!(self.methods, Methods::Unspecified | Methods::Any)
            || matches!(self.kind, RuleKind::Url { .. })
        {
            return false;
        }
        let (Some((mine, my_ports)), Some((theirs, their_ports))) =
            (self.kind.host_reach(), other.kind.host_reach())
        else {
            return false;
        };
        mine.takes_in(&theirs) && my_ports.covers(their_ports)
    }

    /// Whether this rule, given as a deny, refuses some request the allow rule `allow` admits: both
    /// match it, on a plane this deny decides. An inspected request is refused by the inspected
    /// denies alone, a cleartext one and a splice by those of every layer
    /// ([`EgressPolicy::explain`] says why). Where a `re:` pattern hides the answer, it is yes.
    pub(crate) fn refuses_some_of(&self, allow: &Rule) -> bool {
        (self.layer == Layer::L7 || allow.layer != Layer::L7)
            && self.methods.refuses_some_of(&allow.methods)
            && self.kind.overlaps(&allow.kind)
    }

    /// The one concrete destination this rule names, when it names one.
    ///
    /// `None` for a wildcard or a regex, which name a family rather than a host. A credential's
    /// `to` is validated to be concrete, so this is what tells a plugin which destination it is
    /// forming a credential for — the host the *config* named, never one the plugin chose.
    pub(crate) fn concrete_host(&self) -> Option<&str> {
        match &self.kind {
            RuleKind::Host(host, _) | RuleKind::Url { host, .. } => Some(host.as_str()),
            RuleKind::Ip(..) | RuleKind::Subdomain(..) | RuleKind::Regex { .. } => None,
        }
    }

    /// How narrow a destination this rule names, to order two that match one request, the greater
    /// being the narrower: the deeper path first, one that names that path alone above one that
    /// takes in what is below it, then the fewer ports. Asked of the concrete destinations a
    /// credential is given, which name one host.
    pub(crate) fn narrowness(&self) -> impl Ord + use<> {
        let (depth, exact) = match &self.kind {
            RuleKind::Url { path, subtree, .. } => (
                canonical_segments(path.strip_suffix("/*").unwrap_or(path)).len(),
                !subtree,
            ),
            _ => (0, false),
        };
        let open = match self.kind.host_reach() {
            Some((_, Ports::Ranges(ranges))) => ranges
                .iter()
                .map(|(low, high)| u32::from(high.saturating_sub(*low)) + 1)
                .sum(),
            _ => u32::MAX,
        };
        (depth, exact, std::cmp::Reverse(open))
    }

    /// Whether this rule matches the (already-canonicalized) request for `method` (uppercased by
    /// the caller): its method set must admit the verb **and** its [`RuleKind`] must match the
    /// host/port/path. The method is a separate dimension, kept out of the canonical URL the
    /// `RuleKind` matches. Host-level callers that are method-agnostic by construction (credential
    /// injection, live `ask`-session rules) go straight through [`RuleKind::matches`] instead.
    fn matches(&self, req: &Request, method: &str) -> bool {
        self.methods.admits(method) && self.kind.matches(req)
    }

    /// [`Self::matches`] as a **deny** rule asks it: the method set read broadly
    /// ([`Methods::admits_deny`]) rather than through the allow side's `WS` opt-in, and a `re:`
    /// pattern tried on one form more, the resolved path with its query
    /// ([`Request::canonical_url_with_query`]).
    fn matches_deny(&self, req: &Request, method: &str) -> bool {
        let resolved_with_query = || match (&self.kind, &req.canonical_url_with_query) {
            (RuleKind::Regex { re, .. }, Some(url)) => re.is_match(url),
            _ => false,
        };
        self.methods.admits_deny(method) && (self.kind.matches(req) || resolved_with_query())
    }

    /// Whether this rule silences a denied request's log line for `method` — the `mute` match. Like
    /// [`Self::matches`] but **port- and transport-agnostic** (via [`RuleKind::matches_any_port`]):
    /// `mute` is a `dontaudit` log filter, so naming a host suppresses its refusals on every port
    /// and scheme (a bare-host mute covers the host's cleartext `:80` noise as well as `:443`), and
    /// the rule's own layer is irrelevant. Method and path scope are still honored, so a
    /// `{POST} host/log` mute stays precise.
    ///
    /// The method set is read as a **deny's** ([`Methods::admits_deny`]), not as an allowance's.
    /// A mute grants nothing and refuses nothing: it filters a log line after the verdict, and the
    /// refusal is still counted in `sbx net stats`. The `WS` opt-in exists to stop an *allow*
    /// handing out a capability nobody asked for, so consulting it here does what
    /// [`Methods::admits_deny`] describes for a deny rule — it narrows the operator's own rule
    /// against the one verb they most want silenced, since a refused WebSocket is retried in a loop
    /// and is the noisiest thing anyone writes a mute for.
    fn matches_mute(&self, req: &Request, method: &str) -> bool {
        self.methods.admits_deny(method) && self.kind.matches_any_port(req)
    }

    /// Whether this rule's host match admits **every** host: the reach a bare `*` would have if the
    /// grammar had one (it does not — [`Slot`] and the catch-all refusal see to that). Only a `re:`
    /// regex can express it; every other kind names a concrete host, an IP, or a bounded `*.domain`
    /// suffix. Used for **labelling**, never for a verdict: a catch-all rule is legitimate, it is
    /// just the one rule whose reach its own text does not show, so the surfaces that display a
    /// policy say so out loud.
    ///
    /// Answered by asking the matcher against sentinel requests sharing no host, port, or path, and
    /// deliberately **not** by inspecting the pattern: whether a regex matches everything is not
    /// decidable by reading it, and `re:.*`, a bare `re:` (the empty pattern matches anything), and
    /// `re:^https://` are the same reach written three ways.
    ///
    /// The probe goes through [`RuleKind::matches`] rather than the compiled regex directly, so it
    /// asks exactly the question a verdict asks. A `re:` rule matches the request **as sent** or its
    /// canonical rebuild, and matching either is a match; interrogating only the sent form would ask
    /// a strictly narrower question than the matcher answers. The gap that opens is not a corner:
    /// one sentinel carries a query string, and the query is the one thing
    /// [`Request::canonical_url`] drops, so a pattern that cannot hold in the presence of a `?`
    /// would miss that sentinel while matching every real request through the canonical form — a
    /// genuine catch-all escaping the label this function exists to attach. Asked through the
    /// matcher, a sentinel miss is a definite no; all three matching is as close to yes as the
    /// matcher itself can get, since the matcher only ever sees requests of this shape. The method
    /// set is not consulted — a `{GET} re:.*` still opens every host, for that verb.
    pub(crate) fn opens_every_host(&self) -> bool {
        // Only a regex can name an unbounded host: every other kind carries a concrete host, an IP,
        // or a bounded `*.domain` suffix, so the sentinels are never worth asking of one.
        if !matches!(self.kind, RuleKind::Regex { .. }) {
            return false;
        }
        [
            Request::new("a.invalid", 443, "/"),
            Request::new("2001:db8::1", 9, "/x?y=1"),
            Request::new("host.example", 8443, "/deep/path"),
        ]
        .iter()
        .all(|req| self.kind.matches(req))
    }
}

impl RuleKind {
    /// Whether this kind matches the (already-canonicalized) request. A `Url` kind needs the
    /// host and port to be equal and the path to satisfy [`path_matches`] — exact by default,
    /// or the path and its subtree when the rule was declared with a trailing `/*`. The
    /// canonicalization means `/secret?x`, `/secret/`, `%2f`, and `/foo/../secret` all reduce
    /// to the same path, so a deny cannot be dodged. A `Regex` kind matches the canonical URL.
    fn matches(&self, req: &Request) -> bool {
        match self {
            RuleKind::Ip(ip, ports) => {
                ports.admits(req.port)
                    && req
                        .host
                        .parse::<IpAddr>()
                        .map(|h| &h == ip)
                        .unwrap_or(false)
            }
            RuleKind::Host(h, ports) => ports.admits(req.port) && &req.host == h,
            RuleKind::Subdomain(d, ports) => {
                ports.admits(req.port) && apex_or_subdomain(d, &req.host)
            }
            RuleKind::Url {
                host: h,
                ports,
                path: pa,
                subtree,
            } => &req.host == h && ports.admits(req.port) && path_matches(&req.segs, pa, *subtree),
            RuleKind::Regex { re, .. } => re.is_match(&req.url) || re.is_match(&req.canonical_url),
        }
    }

    /// Like [`Self::matches`] but **ignoring the port** — used only for `mute` (via
    /// [`Rule::matches_mute`]), a pure log-noise filter keyed by host/path: a named host's refusals
    /// are silenced on every port, so a bare-host mute (implicitly the 443 web port) also covers that
    /// host's cleartext `:80` noise. The verdict path never uses this — there the port is
    /// load-bearing (opening `:80` cleartext is a real posture, distinct from `:443`).
    fn matches_any_port(&self, req: &Request) -> bool {
        match self {
            RuleKind::Ip(ip, _) => req
                .host
                .parse::<IpAddr>()
                .map(|h| &h == ip)
                .unwrap_or(false),
            RuleKind::Host(h, _) => &req.host == h,
            RuleKind::Subdomain(d, _) => apex_or_subdomain(d, &req.host),
            RuleKind::Url {
                host: h,
                path: pa,
                subtree,
                ..
            } => &req.host == h && path_matches(&req.segs, pa, *subtree),
            RuleKind::Regex { re, .. } => re.is_match(&req.url) || re.is_match(&req.canonical_url),
        }
    }
}

/// Whether a request's canonical path segments satisfy a URL rule's path. **Exact** equality
/// by default — `…/secret` matches only `/secret` (and its same-resource canonical variants),
/// not `/secret/sub`. A **subtree** rule, declared with a trailing `/*`, matches the path and
/// everything under it via a segment-prefix (`…/secret/*` covers `/secret` and `/secret/sub`,
/// but not `/secretarial` — the prefix is segment-aware). The rule path is canonicalized the
/// same way as the request, and the trailing `/*` is stripped before comparison.
fn path_matches(req_segs: &[String], rule_path: &str, subtree: bool) -> bool {
    let rule_segs = canonical_segments(named_path(rule_path, subtree));
    if subtree {
        req_segs.starts_with(&rule_segs)
    } else {
        req_segs == rule_segs.as_slice()
    }
}

/// The path a URL rule is written with, without the `/*` that marks a subtree.
fn named_path(rule_path: &str, subtree: bool) -> &str {
    match subtree {
        true => rule_path.strip_suffix("/*").unwrap_or(rule_path),
        false => rule_path,
    }
}

/// The path a URL rule opens or closes, as [`path_matches`] reads the one it is written with: `/`
/// where it names none.
pub(crate) fn path_read(rule_path: &str, subtree: bool) -> String {
    opened_path(named_path(rule_path, subtree))
}

/// Canonicalize a raw request target into path segments for matching: drop the query and the
/// fragment, percent-decode, drop each segment's `;parameters`, then resolve `.`/`..` and drop
/// empty segments. The result is what segment-prefix matching compares, so an encoded or
/// dot-laden path cannot slip past a rule. (Single-level decoding — a double-encoded `%252f`
/// stays literal, matching a server that decodes once.)
///
/// `;parameters` are dropped because they name no resource of their own: a servlet container
/// serves `/secret;jsessionid=…` as `/secret`, so a `deny host/secret` that compared the raw
/// spelling refused nothing. The fragment is dropped for the same reason: a target carrying one is
/// read as the resource before it, so a deny of that resource is not dodged by appending one. The
/// form a request is sent in ([`Request`]'s `url`) keeps it. No request brings one any more: the
/// proxy's planes refuse a request line carrying a raw `#`, HTTP/2 drops it, and `sbx test net`
/// tests a URL without it.
///
/// **A `..` takes back the segment these rules leave before it**, and a server that applies them in
/// another order takes back another. A request on which the two disagree is refused before it is
/// decided ([`reads_two_ways`]).
///
/// **The parameters are cut after decoding, and that is a deliberate over-normalization.** A
/// literal `%3B` in a path decodes to a character this function then treats as a delimiter, so
/// `/secret%3Bx` canonicalizes to `secret` although a server reading it literally would serve a
/// different resource. The alternative — cutting before the decode — leaves the escape open: the
/// same `/secret%3Bx` reaches a servlet container as `/secret`, and the deny misses. The two
/// errors are not symmetric here. A missed deny is an escape; a widened allow admits one extra
/// canonical form of a path the operator already named, which the origin answers or does not, so
/// this fails closed.
///
/// **The fragment is cut before decoding**, where a raw `#` stands, as the query is at a raw
/// `?`. The `#` an encoded `%23` decodes to is a character of its segment, as the server reads
/// it. Cut there instead, it took the rest of the path with it: `/x%23/../secret` read as `/x`,
/// outside a deny of `/secret`, while the server served `/secret`, and an allow of `/a` admitted
/// `/a%23/../b`. The parameters have no such reach, being cut within their own segment before
/// `..` is resolved.
///
/// Cutting the parameters at both depths is deliberately **not** done: one delimiter normalized
/// twice, at two depths, produces a third behaviour that neither rule nor request was written
/// against.
pub(crate) fn canonical_segments(target: &str) -> Vec<String> {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let decoded = percent_decode(path);
    let mut out: Vec<String> = Vec::new();
    for seg in decoded.split('/') {
        match without_parameters(seg) {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s.to_string()),
        }
    }
    out
}

/// A path segment without its `;parameters`.
fn without_parameters(segment: &str) -> &str {
    segment.split(';').next().unwrap_or("")
}

/// Whether servers differ on the resource a target names, by the segment a `..` in it takes back.
///
/// [`canonical_segments`] decodes, splits, then drops the empty segments and the parameters before
/// it resolves a `..`. A server may split before it decodes, let a `..` take back an empty segment,
/// as RFC 3986 and the URL standard have it, or read `..;x` as a name. `/admin//../users` is then
/// `/admin/users` where the policy reads `/users`, and `/admin%2f..%2fpublic` and
/// `/admin/..;/public` stay under `/admin` where it reads `/public`.
///
/// Every reading is taken and what it leaves is written as [`canonical_segments`] writes it, so one
/// that differs only in how a segment is spelled, as `/a//b/` or `@scope%2fname`, is no difference.
/// A server that resolves no `..` at all is not among them: it names a resource by the text of the
/// path, and a request it receives with a `..` names none that a rule does.
pub(crate) fn reads_two_ways(target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let decoded = percent_decode(path);
    if !decoded.contains("..") {
        return false;
    }
    let canonical = canonical_segments(target);
    let split_first: Vec<String> = path.split('/').map(percent_decode).collect();
    let split_first: Vec<&str> = split_first.iter().map(String::as_str).collect();
    let decoded_first: Vec<&str> = decoded.split('/').collect();
    let left = |segments: &[&str], empty_counts: bool, parameters_count: bool| {
        let mut left: Vec<&str> = Vec::new();
        for &seg in segments {
            let name = if parameters_count {
                seg
            } else {
                without_parameters(seg)
            };
            match name {
                "." => {}
                "" if !empty_counts => {}
                ".." => {
                    left.pop();
                }
                _ => left.push(seg),
            }
        }
        left.iter()
            .flat_map(|seg| seg.split('/'))
            .map(without_parameters)
            .filter(|seg| !matches!(*seg, "" | "."))
            .eq(canonical.iter().map(String::as_str))
    };
    [&split_first, &decoded_first].into_iter().any(|segments| {
        [(false, false), (false, true), (true, false), (true, true)]
            .into_iter()
            .any(|(empty, parameters)| !left(segments, empty, parameters))
    })
}

/// Percent-decode a string once: `%XX` (two hex digits) becomes that byte; a stray `%`
/// or a non-hex pair is left as-is. Invalid UTF-8 from decoding is replaced lossily — the
/// result is only ever compared, never executed.
fn percent_decode(s: &str) -> String {
    String::from_utf8_lossy(&percent_decode_bytes(s)).into_owned()
}

/// Whether `s` decodes ([`percent_decode`]) to text with nothing replaced: valid UTF-8 that holds
/// no U+FFFD. Read lossily, every byte that is not UTF-8 becomes U+FFFD, so two paths that differ
/// only in such bytes, or in a literal U+FFFD, compare equal.
pub(super) fn decodes_to_text(s: &str) -> bool {
    std::str::from_utf8(&percent_decode_bytes(s)).is_ok_and(|text| !text.contains('\u{fffd}'))
}

/// The bytes [`percent_decode`] reads `s` as, before any of them is replaced.
fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The value of one hex digit, or `None` if the byte is not `[0-9A-Fa-f]`.
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Whether `host` is `domain` itself or a subdomain of it: the question a `*.domain` rule asks.
///
/// The separating dot is required, so `domain.evil.com` never matches `*.domain` and
/// `xexample.com` never matches `example.com`. Written without building `".{domain}"`: the verdict
/// sweeps its rule lists several times per request, and a `format!` there allocates once per rule
/// per sweep, only to compare against bytes both sides already hold.
///
/// One definition for the four places that ask it (the verdict, the port-agnostic `mute` match,
/// the HTTP/2 host list, and a `shared_credential` group's `*.domain` entry), so the separator rule
/// cannot be right in one and wrong in another.
fn apex_or_subdomain(domain: &str, host: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// `host` and every domain above it: each one a `*.domain` rule or entry reaches it from, as
/// [`apex_or_subdomain`] answers for one of them.
pub(crate) fn domains_over(host: &str) -> impl Iterator<Item = &str> {
    let above = host.match_indices('.').map(|(dot, _)| &host[dot + 1..]);
    std::iter::once(host).chain(above)
}

/// The rules of a list, looked up by what each covers ([`Rule::covers`]). A list may block tens of
/// thousands of hosts, and every rule of another as long is asked about, for each app that lays its
/// own over it.
pub(crate) struct Covering<'a> {
    same: HashSet<RuleIdentity<'a>>,
    /// Those that may cover another than themselves, by the host each names and whether it names
    /// what is below it too.
    wide: HashMap<(bool, std::borrow::Cow<'a, str>), Vec<&'a Rule>>,
}

impl<'a> Covering<'a> {
    pub(crate) fn of(rules: &'a [Rule]) -> Self {
        let mut wide: HashMap<_, Vec<&Rule>> = HashMap::new();
        for rule in rules {
            let named = match rule.kind.host_reach() {
                Some((HostReach::Exact(host), _)) => (false, host),
                Some((HostReach::Below(domain), _)) => (true, domain.into()),
                None => continue,
            };
            wide.entry(named).or_default().push(rule);
        }
        Covering {
            same: rules.iter().map(Rule::identity).collect(),
            wide,
        }
    }

    /// Whether one of the rules covers `rule` whole.
    pub(crate) fn covers(&self, rule: &Rule) -> bool {
        if self.same.contains(&rule.identity()) {
            return true;
        }
        let Some((reach, _)) = rule.kind.host_reach() else {
            return false;
        };
        let (exact, host) = match &reach {
            HostReach::Exact(host) => (Some(host.as_ref()), host.as_ref()),
            HostReach::Below(domain) => (None, *domain),
        };
        let named = exact.map(|host| (false, host)).into_iter();
        let named = named.chain(domains_over(host).map(|domain| (true, domain)));
        named
            .filter_map(|(below, host)| self.wide.get(&(below, host.into())))
            .flatten()
            .any(|held| held.covers(rule))
    }
}

/// The `shared_credential` groups of a policy, looked up by the hosts they hold.
///
/// A project writes any number of groups, of any number of hosts, and each is asked about once for
/// every app it declares.
struct CredentialGroups<'a>(HashMap<(bool, &'a str), Vec<usize>>);

impl<'a> CredentialGroups<'a> {
    fn of(groups: &'a [Box<[String]>]) -> Self {
        let mut holding: HashMap<_, Vec<usize>> = HashMap::new();
        for (at, group) in groups.iter().enumerate() {
            for entry in group {
                let key = match entry.strip_prefix("*.") {
                    Some(domain) => (true, domain),
                    None => (false, entry.as_str()),
                };
                holding.entry(key).or_default().push(at);
            }
        }
        CredentialGroups(holding)
    }

    /// Those that hold `host`, by the reading [`shared_credential_covers`] gives of each entry.
    fn holding(&self, host: &str) -> Vec<usize> {
        let over = domains_over(host).map(|domain| (true, domain));
        let entries = std::iter::once((false, host)).chain(over);
        let groups = entries.filter_map(|entry| self.0.get(&entry)).flatten();
        groups.copied().collect()
    }

    /// Whether one of them holds every entry of `group`.
    fn hold(&self, group: &[String]) -> bool {
        let mut hosts = group.iter().map(|host| self.holding(host));
        let mut held = hosts.next().unwrap_or_default();
        for holding in hosts {
            held.retain(|at| holding.contains(at));
        }
        !held.is_empty()
    }
}

/// Whether a `shared_credential` entry covers `host`: an exact hostname, or a `*.domain` wildcard
/// answered by [`apex_or_subdomain`] — the same separator rule an `allow` list's `*.domain` obeys,
/// so a group cannot be dodged by a spelling the verdict would have refused.
///
/// Both sides arrive canonicalized: the entry by `config::parse_shared_credential`, the host by the
/// credential store. An exemption that fails to match is invisible — the request is refused and the
/// reason names a leak — so the two must be compared in one spelling.
pub(crate) fn shared_credential_covers(entry: &str, host: &str) -> bool {
    match entry.strip_prefix("*.") {
        Some(domain) => apex_or_subdomain(domain, host),
        None => entry == host,
    }
}

/// Canonicalize a host for matching: lowercase it, drop a trailing DNS root dot, and if it is an
/// IP literal, normalize it to its canonical textual form so every spelling of one address compares
/// equal (`::1` and `0:0:0:0:0:0:0:1` both become `::1`). A hostname passes through lowercased and
/// dot-stripped. Applied on both sides — the rule (`parse_url_target`) and the request
/// (`Request::new`) — so a `Url`/`Host`/`Subdomain` host cannot be dodged by an alternate IPv6
/// spelling or a fully-qualified trailing dot (`evil.com.`, which DNS resolves identically but rules
/// can never carry, since `is_valid_hostname` rejects it). The filtering proxy reuses it to compare
/// the CONNECT host, the TLS SNI, and the decrypted `Host` header against one normal form (anti
/// domain-fronting).
pub(crate) fn canonical_host(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    // Strip every trailing dot: `evil.com.` is the absolute-FQDN form and `evil.com..` resolves to
    // the same host, while rules are always dot-free — so normalize the request side to one dot-free
    // form. (The proxy connects to this canonicalized host, so the connect target is clean too; an
    // IP literal never carries a trailing dot, so this is a no-op for those.)
    let lower = lower.trim_end_matches('.');
    match lower.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => lower.to_string(),
    }
}

/// Whether `host` is a request host as the proxy's planes hand one on: already in the form
/// [`canonical_host`] gives it, and either an IP literal that embeds no IPv4 in an IPv6 spelling
/// ([`embedded_v4`]) or a name made of letters, digits, `-`, `_` and `.` whose last label is not a
/// number.
///
/// A verdict and the resolution that follows it read the same string, and this keeps them reading
/// the same host in it. A `re:` rule is tested against a URL rebuilt around the host
/// ([`Request::new`]), where a `/`, `?`, `#`, `@` or `:` ends the host and hands the rest to the
/// path; the resolver takes the whole string as one name, in the zone its last labels name. A name
/// that ends in a number ([`ends_in_a_number`]) is read by the resolver as an IPv4 address, while
/// a rule reads it as a name, which an address rule never matches. An IPv6 address that embeds an
/// IPv4 is compared as IPv6 by an address rule, while a stack or a network that carries it reaches
/// the IPv4. The underscore is kept because a TLS server name may carry one, and a CONNECT host
/// must equal it.
pub(crate) fn is_request_host(host: &str) -> bool {
    if canonical_host(host) != host {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v6) => embedded_v4(v6).is_none(),
        };
    }
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !ends_in_a_number(host)
}

/// The IPv4 address an IPv6 address embeds through a translation/transition form, or `None`.
///
/// Covers IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`), NAT64 well-known
/// (`64:ff9b::/96`, the v4 in the low 32 bits), 6to4 (`2002:AABB:CCDD::/16`), and Teredo
/// (`2001:0::/32`, the client v4 in the last two segments, bit-inverted). A stack or a network
/// that carries one of these reaches the v4 it embeds. The SSRF guard classifies them by that v4,
/// which keeps the metadata/internal guard sound where one does, and a request naming one is
/// refused ([`is_request_host`]), so an address rule cannot be dodged by writing its v4 as a v6.
///
/// **`::` and `::1` are deliberately not unwrapped**, though they match the IPv4-compatible shape.
/// They denote the unspecified and loopback addresses in their own right, and the guard's IPv6
/// classifier already answers for both (`Blocked` and `Private`). Unwrapped, `::1` would read as
/// `0.0.0.1`, which is no loopback address, and a request to `[::1]`, which a rule may name, would be
/// refused as an address written in another's form. This is why the check below is written out
/// rather than delegated to `Ipv6Addr::to_ipv4`, which unwraps those two along with everything else.
pub(crate) fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let v4_of =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    // IPv4-compatible `::a.b.c.d` (RFC 4291 §2.5.5.1): 96 zero bits, then the v4. Deprecated as a
    // transition mechanism, and reachable wherever a stack or a network still carries it:
    // `::127.0.0.1` is not `::1`, not `fe80::/10` and not `fc00::/7`, so the v6 classifier called
    // it public while every other spelling of that address is refused.
    if s[..6] == [0, 0, 0, 0, 0, 0] && !(s[6] == 0 && matches!(s[7], 0 | 1)) {
        return Some(v4_of(s[6], s[7]));
    }
    // NAT64 well-known prefix 64:ff9b::/96: the v4 is the low 32 bits.
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some(v4_of(s[6], s[7]));
    }
    // 6to4 2002::/16: the v4 is segments 1 and 2.
    if s[0] == 0x2002 {
        return Some(v4_of(s[1], s[2]));
    }
    // Teredo 2001:0::/32: the client v4 is the last two segments, bit-inverted.
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return Some(v4_of(!s[6], !s[7]));
    }
    None
}

/// Whether the last label of `name` is a number: decimal digits, or `0x` and hexadecimal digits.
///
/// That is the shape the C resolver's address parser takes before any lookup (`0x7f.1`,
/// `2130706433`, `127.1`, `0177.0.0.1`), and the one URL parsers read as an IPv4 address. No
/// name a registry delegates ends that way, since no top-level domain is a number.
fn ends_in_a_number(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name);
    !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

/// Format a host for display in a URL context, bracketing an IPv6 literal so a following
/// `:port` is unambiguous (`2001:db8::1` → `[2001:db8::1]`); a hostname or IPv4 is unchanged.
///
/// Reachable outside this module because every producer that composes a `host:port` rule text owes
/// the same answer: the refusal's suggested rule, the notification's, and the candidate net-learn
/// records. A composition without it reads back as another address — `::1` with a port becomes the
/// host `::` on port `1` — so the rule offered admits something other than the request refused.
pub(crate) fn display_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_ipv6() => format!("[{host}]"),
        _ => host.to_string(),
    }
}

/// What tells a [`RuleKind`] from another: its variant and its data, a regex by its pattern, since
/// the compiled engine has no equality of its own, and a URL by its path as declared, which says
/// whether it takes in what is below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum KindIdentity<'a> {
    Ip(&'a IpAddr, &'a Ports),
    Host(&'a str, &'a Ports),
    Subdomain(&'a str, &'a Ports),
    Url(&'a str, &'a Ports, &'a str),
    Regex(&'a str),
}

impl RuleKind {
    /// What this kind is compared by, and looked up by among many.
    pub(crate) fn identity(&self) -> KindIdentity<'_> {
        match self {
            RuleKind::Ip(ip, ports) => KindIdentity::Ip(ip, ports),
            RuleKind::Host(host, ports) => KindIdentity::Host(host, ports),
            RuleKind::Subdomain(domain, ports) => KindIdentity::Subdomain(domain, ports),
            RuleKind::Url {
                host, ports, path, ..
            } => KindIdentity::Url(host, ports, path),
            RuleKind::Regex { pattern, .. } => KindIdentity::Regex(pattern),
        }
    }
}

impl PartialEq for RuleKind {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for RuleKind {}

/// A rule renders as its optional method prefix (`{GET,HEAD} ` — empty for [`Methods::Any`], and
/// always empty for L4), then a scheme that always names the layer, then its kind. The scheme is
/// `tcp://` for [`Layer::L4`], `http://` for [`Layer::L7Clear`], and `https://` for an inspected-
/// over-TLS host-level kind (`Ip`/`Host`/`Subdomain`/`Url`) — so the layer is visible wherever rules
/// are listed (`sbx net rules`, `sbx config`). A `re:` regex carries its own scheme inside the
/// pattern (the matched URL is `https://…`), so it shows none. Every form round-trips through
/// [`classify`]: a bare-typed host re-renders as `https://host` (the explicit equal form), and
/// `{GET} https://h`, `http://h`, `tcp://h:port` reparse to themselves.
impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.layer {
            Layer::L4 => "tcp://",
            Layer::L7Clear => "http://",
            // A regex's pattern is already a full URL with its own scheme — prefixing it would be
            // meaningless and non-round-trippable; a structured L7 kind shows the implicit `https://`.
            Layer::L7 if matches!(self.kind, RuleKind::Regex { .. }) => "",
            Layer::L7 => "https://",
        };
        // The port suffix omits each scheme's default so a bare host renders compact: 443 for
        // `https://`, 80 for `http://`. L4 must always name its port (a `tcp://host` with no port
        // fails to re-classify), so it renders the port explicit (omit nothing).
        let omit_default = match self.layer {
            Layer::L4 => None,
            other => Some(other.default_port()),
        };
        let kind = self.kind.render(omit_default);
        write!(f, "{}{scheme}{kind}", self.methods.prefix())
    }
}

impl RuleKind {
    /// Render the kind, omitting the single-port default `omit_default` from the `:port` suffix (443
    /// for `https`, 80 for `http`) so a scheme-default host renders compact; `None` forces the port
    /// explicit (L4, so `tcp://host:443` round-trips).
    ///
    /// A kind has no `Display` of its own: which port is the default depends on the layer, which
    /// only the [`Rule`] carries, so a kind is rendered through its rule.
    fn render(&self, omit_default: Option<u16>) -> String {
        let suffix = |ports: &Ports| ports.render_suffix(omit_default);
        match self {
            RuleKind::Ip(ip, ports) => {
                let s = suffix(ports);
                // bracket an IPv6 literal when it carries a port, so `:port` is unambiguous
                if !s.is_empty() && ip.is_ipv6() {
                    format!("[{ip}]{s}")
                } else {
                    format!("{ip}{s}")
                }
            }
            RuleKind::Host(h, ports) => format!("{h}{}", suffix(ports)),
            RuleKind::Subdomain(d, ports) => format!("*.{d}{}", suffix(ports)),
            RuleKind::Url {
                host, ports, path, ..
            } => format!("{}{}{path}", display_host(host), suffix(ports)),
            RuleKind::Regex { pattern, .. } => format!("re:{pattern}"),
        }
    }
}

/// What a request that matches no rule gets — the policy's default action, orthogonal to
/// the allow/deny lists. `Deny` is the classic allowlist (nothing reaches but the listed
/// hosts); `Allow` is a denylist (everything public reaches *except* the listed hosts), with
/// the filtering proxy still active so deny carve-outs, the SSRF guard, credential injection,
/// and redaction all keep working. `Ask` parks an undecided request for a live human decision
/// (allow rules auto-pass, deny rules auto-fail, everything else waits).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DefaultAction {
    /// No rule matched ⇒ deny (the classic allowlist; the default).
    #[default]
    Deny,
    /// No rule matched ⇒ allow (a denylist; the proxy stays active for the matched-deny,
    /// SSRF, injection, and redaction paths).
    Allow,
    /// No rule matched ⇒ park the request for a live decision (allow rules still auto-pass,
    /// deny rules still auto-fail). The proxy blocks the connection until a host-side
    /// `sbx net pending allow|deny` answers it or the configured timeout elapses (deny).
    Ask,
}

/// What the proxy does when a configured secret is seen crossing a WebSocket tunnel outbound.
///
/// The four request planes refuse a request carrying a secret. A WebSocket cannot refuse a request,
/// because past the `101` there are no requests: there is one tunnel two peers agreed the framing
/// of, relayed byte for byte. So the only refusal available is tearing the tunnel down, which is
/// why this is a choice rather than the posture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum WebsocketSecret {
    /// Record the sighting on the tunnel's own event and keep relaying (the default). What the user
    /// gets is the fact, while the tunnel is still open.
    #[default]
    Warn,
    /// Record it and close the tunnel, refusing the frames that carried it.
    ///
    /// What this buys is bounded by how the bytes arrive, and the bound is worth knowing: the scan
    /// runs on each chunk read from the cage, before that chunk is written on, so a secret whole
    /// inside one chunk never crosses. A secret split across chunks has had its first part relayed
    /// by the time the second completes the match, and the close then stops the rest. A
    /// `permessage-deflate` message is inflated as its frames arrive, so the same holds of the text
    /// it carries; a compressed stream the decoder can no longer follow stops the scan of that
    /// direction, which closes the tunnel.
    Block,
}

impl WebsocketSecret {
    /// Parse the config spelling, or `None` for anything else. The caller refuses the value rather
    /// than keeping the one the policy already carries, because that one *is* the open posture
    /// here: see the strict fallback in `config::validate`, which warns with the value and with the
    /// posture it runs instead. (`CaptureLevel::parse`'s caller refuses the same way, applying its
    /// own `off`.)
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// A `[network] http2` entry: an exact host or a `*.domain` subdomain wildcard, plus an optional
/// port. The egress proxy speaks HTTP/2 (ALPN `h2`, for gRPC) to a CONNECT target matching one of
/// these; a `None` port matches any port, a `Some(port)` only that port. It selects the transport
/// only — the host must still be permitted by an `allow` rule, and every stream is verdict-checked
/// like the HTTP/1.1 path.
///
/// A `*.domain` entry matches the apex `domain` and any subdomain of it, the same spoof-safe rule as
/// an `allow`/`deny` `*.domain` (`api.domain` matches, `domain` matches, `domain.evil.com` does not).
/// The transport selection happens at CONNECT/ALPN time, which sees only `host:port` — so host and
/// `*.domain` are the only meaningful granularities (no path/URL exists yet to match, which is why
/// the `re:` and `host/path` rule kinds have no http2 analogue). Caution: the designated transport is
/// ALPN-h2-**only**, so a wildcard that also covers a host the client speaks HTTP/1.1 to will fail
/// that host's TLS handshake (no common ALPN) — prefer exact hosts unless every subdomain is gRPC/h2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Http2Host {
    /// The exact host, or — when `subdomain` is set — the wildcard's apex domain (the part after `*.`).
    host: String,
    /// A `*.domain` wildcard: match the apex `host` and any subdomain of it, not `host` alone.
    subdomain: bool,
    port: Option<u16>,
}

impl Http2Host {
    /// Parse a config entry `host`, `*.domain`, `host:port`, or `*.domain:port`. Returns `None` for a
    /// malformed entry (empty host, a bare `*.`, or a `:suffix` that is not a valid port) — the caller
    /// drops it with a warning, fail-closed (that host simply keeps HTTP/1.1). A hostname is expected:
    /// an h2 target needs an SNI, and the proxy refuses IP-literal CONNECT targets, so the `:port`
    /// split (rightmost colon, numeric suffix) does not attempt to parse a bracketed IPv6 literal.
    /// A colon surviving that split means the entry was never a `host[:port]`, and it is refused
    /// here rather than kept as a host no CONNECT target can equal. So is a host
    /// [`is_request_host`] would not hand on, a control character or a character that reorders a
    /// line among them: `sbx config show` prints the entry back.
    pub(crate) fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim();
        if entry.is_empty() {
            return None;
        }
        let (hostpart, port) = match entry.rsplit_once(':') {
            Some((h, p))
                if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>
            {
                // Port 0 is no port a CONNECT can name, so an entry for it could never match:
                // malformed, as the rule grammar has it.
                (h, Some(p.parse::<u16>().ok().filter(|&p| p != 0)?))
            }
            _ => (entry, None),
        };
        // A colon left in the host is not a host. The split above takes the rightmost one and only
        // when a numeric suffix follows it, which is right for `host:443` and wrong for everything
        // that carries a colon for another reason: `host:` keeps its trailing colon, and an IPv6
        // literal keeps all but its last group (`2001:db8::1` parsing as `2001:db8:` on port 1,
        // then displaying itself back as the address it is not). Neither can ever match a CONNECT
        // target, so the contract this module states — malformed, dropped with a warning — is what
        // they get, rather than an entry that reads as an address and matches nothing forever.
        if hostpart.contains(':') {
            return None;
        }
        let (domain, subdomain) = match hostpart.strip_prefix("*.") {
            Some("") => return None, // a bare `*.` with no domain is malformed
            Some(d) => (d, true),
            None => (hostpart, false),
        };
        let host = canonical_host(domain);
        if !is_request_host(&host) {
            return None;
        }
        Some(Self {
            host,
            subdomain,
            port,
        })
    }

    /// The canonical entry text (for `sbx config show`): `host`, `*.domain`, or the `:port` form.
    pub(crate) fn display(&self) -> String {
        let host = if self.subdomain {
            format!("*.{}", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => format!("{host}:{p}"),
            None => host,
        }
    }

    /// Whether a CONNECT to `host:port` (host already canonicalized) matches this entry. An exact
    /// entry matches only `host`; a `*.domain` entry matches the apex and any subdomain (suffix-safe:
    /// a leading `.` is required, so `domain.evil.com` never matches `*.domain`).
    fn matches(&self, host: &str, port: u16) -> bool {
        let host_ok = if self.subdomain {
            apex_or_subdomain(&self.host, host)
        } else {
            host == self.host
        };
        host_ok && self.port.map(|p| p == port).unwrap_or(true)
    }
}

/// How long the proxy's resolver holds a resolved address when no layer set `[network]
/// dns_cache_ttl`.
///
/// Named rather than written twice because two places must agree on it and they are far apart: the
/// resolver that enforces it, and `sbx config show --details`, which reports the posture a launch
/// actually gets. A number restated in prose in one of them and changed in the other is a silent
/// lie about what the cage does.
pub(crate) const DEFAULT_DNS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a connection may sit idle before the proxy lets it go, when no layer set `[network]
/// idle_timeout`.
///
/// One number for both of a request's legs, because it answers one question twice: how long the
/// cage's tunnel waits for the next request, and how stale a parked upstream connection may be and
/// still be handed to one. Short on purpose — the workload reuse actually helps comes back in
/// milliseconds, and waiting longer only widens the window in which the far side closes first while
/// holding a host thread meanwhile. Named here for the same reason as
/// [`DEFAULT_DNS_CACHE_TTL`]: the proxy enforces it, `sbx config show --details` reports it.
pub(crate) const DEFAULT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The most client connections the proxy serves at once, when no layer set `[network]
/// max_connections`.
///
/// A connection beyond it is refused rather than spawned, bounding the host threads and descriptors
/// an in-cage caller can tie up — including a slowloris drip-feed that holds each thread through the
/// per-read timeout window, and a tunnel abandoned mid-idle. Far above any realistic concurrent-fetch
/// workload from a single cage.
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 512;

/// The most of one request body the proxy holds in memory, when no layer set `[network]
/// body_max_mb`.
///
/// Reached by a `Transfer-Encoding: chunked` request, which has to be buffered whole to be
/// re-framed with a length the upstream can trust, and by one a signer asked for a digest over.
/// Agent prompt bodies are KB–MB, so this is generous; a larger streamed upload fails closed rather
/// than being forwarded with framing sbx could not vouch for. Named here for the same reason as
/// [`DEFAULT_DNS_CACHE_TTL`]: the proxy enforces it, `sbx config show --details` reports it.
pub(crate) const DEFAULT_BODY_MAX: u64 = 64 * 1024 * 1024;

/// A setting of one policy that opens, keeps or silences more than another's did
/// ([`EgressPolicy::settings_opened_from`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenedSetting {
    /// The setting as its `[network]` key and the value it now has.
    pub(crate) what: String,
    /// Whether it lets a credential travel further or the cage hold more of the host, rather than
    /// change what is kept, shown or trusted.
    pub(crate) widens: bool,
    /// What it means for whoever approves it.
    pub(crate) why: &'static str,
}

/// A destination reserved for named programs (`[network.reserve]`): a request to it is refused
/// unless the program holding the connection is one `by` names. The rule is also among the
/// policy's `allow` rules, so the reservation opens the destination to those programs; it never
/// opens it to anyone else, even where a wider `allow` rule covers it.
///
/// The rule names hosts and ports only — an IP, a host or a `*.domain`, on any layer — because a
/// reservation is decided on every plane, a raw `tcp://` splice included, where there is no path
/// to read. A method set is kept: it narrows what the named programs may send, through the `allow`
/// rule, and the reservation covers the destination whatever the verb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Reservation {
    rule: Rule,
    /// The programs the destination is reserved for, each a bare name, an absolute in-cage path or
    /// `sha256:<hex>`, as a `[secret] by` entry reads.
    by: Box<[String]>,
}

impl Reservation {
    /// The destination `rule` names, reserved for the programs `by` names, or why `rule` cannot be
    /// one: a path or a `re:` pattern names what a request asks for rather than where it goes.
    pub(crate) fn new(rule: Rule, by: Vec<String>) -> Result<Self, String> {
        match rule.kind {
            RuleKind::Ip(..) | RuleKind::Host(..) | RuleKind::Subdomain(..) => Ok(Reservation {
                rule,
                by: by.into_boxed_slice(),
            }),
            RuleKind::Url { .. } | RuleKind::Regex { .. } => Err(format!(
                "`{rule}` names a path or a pattern, and a reservation names a destination: an IP, \
                 a host or a `*.domain`, with its ports, since a raw `tcp://` splice to it carries \
                 no path to read"
            )),
        }
    }

    /// The reserved destination.
    pub(crate) fn rule(&self) -> &Rule {
        &self.rule
    }

    /// The programs it is reserved for.
    pub(crate) fn by(&self) -> &[String] {
        &self.by
    }

    /// Whether this reservation covers a request to `host`:`port`, whatever the plane carrying it.
    pub(crate) fn covers(&self, host: &str, port: u16) -> bool {
        rule_matches(&self.rule, host, port, "/")
    }

    /// Whether `allow` admits a request to some destination this reservation covers, whatever the
    /// verbs, the path or the plane it is written for: with the reservation lifted, that part of
    /// the destination is open to every program. A `re:` rule is taken to open it
    /// ([`RuleKind::overlaps`]).
    pub(crate) fn opened_by(&self, allow: &Rule) -> bool {
        self.rule.kind.overlaps(&allow.kind)
    }
}

/// The `allow` rules of a policy.
///
/// The list never changes once made: one with more rules, or with narrower ones, is another list.
/// What it was narrowed to is therefore always of the rules it holds.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
struct Allowed {
    rules: Vec<Rule>,
    /// What the rules came to for the last app that reads the ones naming no verb by a default of
    /// its own ([`EgressPolicy::apply_default_methods`]), in a list that many are laid over
    /// ([`EgressPolicy::held_by_apps`]) and in no other: it takes as much again.
    #[serde(skip)]
    narrowed: Option<Mutex<Narrowed>>,
}

/// The rules of a list held to a default, once some app has asked for it.
type Narrowed = Option<(Methods, Arc<Allowed>)>;

impl From<Vec<Rule>> for Allowed {
    fn from(rules: Vec<Rule>) -> Self {
        Allowed {
            rules,
            narrowed: None,
        }
    }
}

impl PartialEq for Allowed {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules
    }
}

impl Eq for Allowed {}

impl Allowed {
    /// The rules of a list let go, copied where others hold it.
    fn into_rules(self: Arc<Self>) -> Vec<Rule> {
        match Arc::try_unwrap(self) {
            Ok(own) => own.rules,
            Err(shared) => shared.rules.clone(),
        }
    }

    /// This list with `more` at its end.
    fn with(self: Arc<Self>, more: Vec<Rule>) -> Arc<Self> {
        if more.is_empty() {
            return self;
        }
        let mut rules = self.into_rules();
        rules.extend(more);
        Arc::new(rules.into())
    }

    /// This list with each inspected rule that names no verb held to those of `default`: itself
    /// where it has none, and one list for the apps in a row that share a default where many hold
    /// it.
    fn narrowed_to(self: &Arc<Self>, default: &Methods) -> Arc<Self> {
        let open = |rule: &Rule| rule.layer.inspected() && rule.methods == Methods::Unspecified;
        if !self.rules.iter().any(open) {
            return self.clone();
        }
        let mut kept = (self.narrowed.as_ref()).and_then(|kept| kept.lock().ok());
        if let Some(Some((of, list))) = kept.as_deref()
            && of == default
        {
            return list.clone();
        }
        let mut rules = self.rules.clone();
        for rule in rules.iter_mut().filter(|rule| open(rule)) {
            rule.methods = default.clone();
        }
        let list = Arc::new(Allowed::from(rules));
        if let Some(kept) = &mut kept {
            **kept = Some((default.clone(), list.clone()));
        }
        list
    }
}

/// A classified egress policy: an allow list, a deny list, and a default action for a request
/// that matches neither. Deny always wins. Under [`DefaultAction::Deny`] an empty allow list
/// permits nothing; under [`DefaultAction::Allow`] the allow list's only remaining effect is the
/// SSRF private-host exception (every public host is already permitted). Under
/// [`DefaultAction::Ask`] `ask_timeout` bounds how long a parked request waits for a decision
/// (`None` = wait indefinitely until answered); it is inert under the other defaults. The `ask`
/// park notice is printed to stderr by default; a policy may suppress it (the request still parks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EgressPolicy {
    /// The rules, and those of the two lists below, are shared by the copies of a policy until one
    /// of them changes its own: every app of a project is resolved, reviewed and checked over a copy
    /// of the baseline's, whose lists are as long as the user made them.
    allow: Arc<Allowed>,
    deny: Arc<Vec<Rule>>,
    /// Log-suppression rules (SELinux `dontaudit`): a **denied** request matching one of these is
    /// still refused and still counted in `sbx net stats`, but its refusal is kept out of the
    /// default `sbx net logs` view (`sbx net logs --all` shows it). Consulted only at logging time via
    /// [`Self::muted`], never in [`Self::explain`] — so a mute entry can never change a verdict.
    mute: Arc<Vec<Rule>>,
    default_action: DefaultAction,
    ask_timeout: Option<std::time::Duration>,
    /// Stored inverted so the derived `Default` (and [`Self::new`]) both mean "notice shown".
    ///
    /// Read via [`Self::ask_notice`].
    suppress_ask_notice: bool,
    /// DNS cache TTL for the proxy's host-side resolver. `None` means [`DEFAULT_DNS_CACHE_TTL`] is
    /// applied at the resolver build site; `Some(0)` disables the cache. Read via
    /// [`Self::dns_cache_ttl`].
    dns_cache_ttl: Option<std::time::Duration>,
    /// The `[network] http2` hosts: CONNECT targets the proxy man-in-the-middles as **HTTP/2**
    /// (ALPN `h2`, for gRPC) instead of the default HTTP/1.1. Consulted only at connection time via
    /// [`Self::speaks_http2`] to pick the TLS ALPN — never a verdict (a host must still be allowed by
    /// an `allow` rule). Read via [`Self::http2_hosts`].
    http2: Vec<Http2Host>,
    /// The `[network] capture` level: how much of each inspected exchange the proxy files for
    /// `sbx net logs --with-headers/--with-body`. `Off` by default and never a verdict. Read via
    /// [`Self::capture_level`].
    capture: crate::sandbox::control::CaptureLevel,
    /// The `[network] capture_max_kb` per-body cap, in KiB. `None` means the default; the ring
    /// clamps it to its own ceiling. Read via [`Self::capture_body_kb`].
    capture_body_kb: Option<u64>,
    /// The `[network] websocket_secret` posture: what happens when a configured secret is seen
    /// leaving through a WebSocket tunnel. Read via [`Self::websocket_secret`].
    websocket_secret: WebsocketSecret,
    /// Whether the proxy may carry a permitted request over an upstream connection a previous
    /// request left behind (`[network] pool`). On by default, and never a verdict — it changes how
    /// a request that is already allowed is carried, not whether it is. Read via [`Self::pool`].
    pool: bool,
    /// Whether the cage's CA bundle carries the public roots after the per-session MITM CA
    /// (`[network] ca_roots`). On by default, and never a verdict — it decides what the cage's trust
    /// anchor *contains*, not which requests are permitted. Read via [`Self::ca_roots`], and only
    /// ever as a preference: a policy that splices needs the roots whatever this says, because a
    /// spliced stream is authenticated by the client against the real server.
    ca_roots: bool,
    /// How long a connection may sit idle before the proxy lets it go (`[network] idle_timeout`),
    /// on both of a request's legs. `None` means the proxy's own default is applied at its build
    /// site. Never a verdict — it decides how long a connection that is already permitted is kept,
    /// not whether it was. Read via [`Self::idle_timeout`].
    idle_timeout: Option<std::time::Duration>,
    /// The most client connections the proxy serves at once (`[network] max_connections`). `None`
    /// means the proxy's own default. A resource bound rather than a verdict, but the one direction
    /// that matters is up: raising it raises how many host threads and descriptors an in-cage caller
    /// can tie up. Read via [`Self::max_connections`].
    max_connections: Option<usize>,
    /// The most of one request body the proxy holds in memory, in bytes (`[network] body_max_mb`).
    /// `None` means the proxy's own default. A resource bound rather than a verdict, and the
    /// direction that matters is up: the sum across connections is a multiple of it. Read via
    /// [`Self::body_max`].
    body_max: Option<u64>,
    /// The host sets that are one service for a credential the cage obtained by its own sign-in
    /// (`[network] shared_credential`). A credential learned on any host of a set is not refused on
    /// its way to the others; a host in no set keeps the per-host exemption, which is the behaviour
    /// without the field. Empty by default, and never a verdict — it grants no reach, so a host
    /// named here is unreachable unless an `allow` rule says otherwise. Read via
    /// [`Self::shared_credential`].
    ///
    /// Behind a `Box` because it is almost always absent, and this type is the payload of
    /// `NetworkPolicy::Allowlist`: an inline `Vec` grows every one of that enum's values by its
    /// three words, for a field a launch declaring no group never reads.
    shared_credential: Option<Box<[Box<[String]>]>>,
    /// The destinations reserved for named programs (`[network.reserve]`). Each one's rule is also
    /// an `allow` rule; this list is what the proxy asks, after an allow, whether the program holding
    /// the connection may have it. Read via [`Self::reserved`] and [`Self::reserved_for`].
    ///
    /// Behind a `Box` for the reason [`Self::shared_credential`] is.
    #[serde(default)]
    reserved: Option<Box<[Reservation]>>,
    /// The methods an allow rule that names none was narrowed to
    /// ([`Self::apply_default_methods`]), or [`Methods::Unspecified`] where nothing narrowed one.
    /// Never a verdict, since the rules already carry it: it is what a rule still to be written
    /// would be read under. Read via [`Self::unscoped_methods`].
    #[serde(default)]
    unscoped: Methods,
}

impl Default for EgressPolicy {
    /// Delegates to [`Self::new`] rather than deriving, and that is the whole point: a derived
    /// `Default` fills every field with *its own type's* default, which silently diverges from the
    /// constructor the moment one of them is not the neutral value. `pool` was exactly that —
    /// `new` sets it `true`, a derive set it `false` — and it stayed invisible while the built-in
    /// network posture was `shared`, since this policy was then never the one a launch used. The
    /// day the default posture became an allowlist, every unconfigured cage silently lost
    /// connection reuse. One constructor, no second list of fields to keep in step.
    fn default() -> Self {
        Self::new(Vec::new(), Vec::new())
    }
}

impl EgressPolicy {
    /// A deny-by-default policy (the classic allowlist). Use [`Self::with_default`] to make it
    /// a denylist.
    pub(crate) fn new(allow: Vec<Rule>, deny: Vec<Rule>) -> Self {
        Self {
            allow: Arc::new(allow.into()),
            deny: Arc::new(deny),
            mute: Arc::default(),
            default_action: DefaultAction::Deny,
            ask_timeout: None,
            suppress_ask_notice: false,
            dns_cache_ttl: None,
            http2: Vec::new(),
            capture: crate::sandbox::control::CaptureLevel::Off,
            capture_body_kb: None,
            websocket_secret: WebsocketSecret::default(),
            pool: true,
            ca_roots: true,
            idle_timeout: None,
            max_connections: None,
            body_max: None,
            shared_credential: None,
            reserved: None,
            unscoped: Methods::Unspecified,
        }
    }

    /// Replace the allow and deny rule lists, leaving every other setting exactly as it is
    /// (builder style).
    ///
    /// This exists so the two places that *amend* a policy — the built-in self-equip union, and a
    /// live `--session` overlay — can do it without rebuilding one. A rebuild has to name every
    /// setting it carries across, and the list is only correct until the next setting is added:
    /// each one is a field that silently reverts to its default at the rebuild, discovered later by
    /// whatever stopped working. Amending carries them by construction.
    pub(crate) fn with_rules(mut self, allow: Vec<Rule>, deny: Vec<Rule>) -> Self {
        self.allow = Arc::new(allow.into());
        self.deny = Arc::new(deny);
        self
    }

    /// Add deny rules to a policy already built, keeping every rule and setting it carries.
    ///
    /// The one caller is a launch that resolved its declared credentials and found one it could
    /// not read: the destination that credential was scoped to becomes unreachable for the run,
    /// so a request never leaves for it without the header the configuration said it must carry.
    /// A deny is the right instrument for that because it outranks the allow side — the host may
    /// well be allowed by the app's own bundle, and this has to win over it.
    ///
    /// The rules are the credentials' own `to` targets, and that is what makes the cover exact
    /// rather than approximate. An injection is selected by [`rule_matches`] on that very rule; a
    /// deny is read by [`Rule::matches_deny`], which asks the same kind matcher through a method
    /// set a secret target cannot narrow (`validate_secret_target` admits only
    /// [`Methods::Unspecified`], which [`Methods::admits_deny`] answers for every verb). So the
    /// deny reaches every request the header would have been put on, and reaches it on the port
    /// and path the declaration named — the ones a wider reach would cover are the ones the
    /// credential never travelled to either.
    pub(crate) fn deny_also(&mut self, rules: impl IntoIterator<Item = Rule>) {
        Arc::make_mut(&mut self.deny).extend(rules);
    }

    /// The settings `parent` carries that `self` does not, by their `[network]` key — what a config
    /// layer gives up by declaring a table of its own.
    ///
    /// A layer's table *rebuilds* the policy from its own keys (only an omitted `mode` is inherited),
    /// so every setting starts from the neutral value again: a global `capture` or `ca_roots` stops
    /// applying the moment a project adds one `allow` rule. That is the reversion
    /// [`Self::with_rules`] exists to avoid for the two amenders, on the one path that cannot amend —
    /// a layer genuinely declares its own rules. It stays a replacement; this is what lets the caller
    /// say so instead of letting it pass in silence.
    ///
    /// Compared **by effect** against a neutral policy, not by which keys were written: a layer that
    /// re-declares the same value gives up nothing, and one that declares a different value replaced
    /// it in the open. The neutral instance comes from [`Self::new`] for the reason [`Default`]
    /// delegates to it — `pool` and `ca_roots` are `true` unset, so a second hand-written notion of
    /// "unset" would drift the day a field is added.
    ///
    /// The destructure is exhaustive on purpose: a new setting has to fail to compile here rather
    /// than quietly join the set a layer drops without a word.
    pub(crate) fn settings_dropped_from(&self, parent: &Self) -> Vec<&'static str> {
        let neutral = Self::new(Vec::new(), Vec::new());
        let Self {
            // The rules are not settings: replacing them is what declaring a table is *for*, and the
            // resolved view shows the result. `capture_body_kb` rides `capture` — it is refused
            // where it is read without one — so naming `capture` names both. The posture is not a
            // setting either, but it is read below: it bounds where two of them mean anything.
            //
            // Two are named all the same: a `deny` rule or a reservation dropped by a posture laid
            // over the global config, a trusted project's or an app profile's, opens a host, so the
            // layer that lays it names it on its own (`config::validate::replaced_notes`). And
            // `unscoped` is how an app reads the rules, laid on the resolved policy and by no table.
            allow: _,
            deny: _,
            capture_body_kb: _,
            reserved: _,
            unscoped: _,
            default_action,
            mute,
            http2,
            dns_cache_ttl,
            pool,
            idle_timeout,
            max_connections,
            body_max,
            ca_roots,
            capture,
            websocket_secret,
            ask_timeout,
            suppress_ask_notice,
            shared_credential,
        } = self;
        let mut dropped = Vec::new();
        let mut lost = |key: &'static str, parent_carries: bool, mine_is_neutral: bool| {
            if parent_carries && mine_is_neutral {
                dropped.push(key);
            }
        };
        // In the order the fields are declared in the config table, so the message reads the way the
        // file does. `mute` compares by the only thing that can be neutral for a rule list: being
        // empty.
        lost("mute", !parent.mute.is_empty(), mute.is_empty());
        lost(
            "shared_credential",
            parent.shared_credential.is_some(),
            shared_credential.is_none(),
        );
        lost(
            "http2",
            parent.http2 != neutral.http2,
            *http2 == neutral.http2,
        );
        lost(
            "dns_cache_ttl",
            parent.dns_cache_ttl != neutral.dns_cache_ttl,
            *dns_cache_ttl == neutral.dns_cache_ttl,
        );
        lost("pool", parent.pool != neutral.pool, *pool == neutral.pool);
        lost(
            "idle_timeout",
            parent.idle_timeout != neutral.idle_timeout,
            *idle_timeout == neutral.idle_timeout,
        );
        lost(
            "max_connections",
            parent.max_connections != neutral.max_connections,
            *max_connections == neutral.max_connections,
        );
        lost(
            "body_max_mb",
            parent.body_max != neutral.body_max,
            *body_max == neutral.body_max,
        );
        lost(
            "ca_roots",
            parent.ca_roots != neutral.ca_roots,
            *ca_roots == neutral.ca_roots,
        );
        lost(
            "capture",
            parent.capture != neutral.capture,
            *capture == neutral.capture,
        );
        lost(
            "websocket_secret",
            parent.websocket_secret != neutral.websocket_secret,
            *websocket_secret == neutral.websocket_secret,
        );
        // The two `ask` settings only where the parked wait exists at all. A layer that also changes
        // the posture (`ask` below, `deny` here) does not *drop* them, it leaves the mode they
        // belonged to, and the resolved view says so in one word. Reporting them here would put a
        // second, contradictory line beside the one this policy already emits for an `ask_timeout`
        // declared outside `ask` mode: "re-declare it to keep it" against "it is ignored".
        if *default_action == DefaultAction::Ask {
            lost(
                "ask_timeout",
                parent.ask_timeout != neutral.ask_timeout,
                *ask_timeout == neutral.ask_timeout,
            );
            lost(
                "ask_notice",
                parent.suppress_ask_notice != neutral.suppress_ask_notice,
                *suppress_ask_notice == neutral.suppress_ask_notice,
            );
        }
        dropped
    }

    /// The settings of `self` that open, keep or silence more than those of `before` did, for the
    /// review of an approval: what a reader is asked to grant beside the posture, its rules and its
    /// reservations, which the review names itself.
    ///
    /// Compared by the value in effect: a ceiling written at the built-in one raises nothing. One
    /// moved the other way is no grant. A setting that changes how a permitted request is carried,
    /// and neither where it goes nor what is seen of it, is none either way.
    ///
    /// The destructure is exhaustive for the reason that of [`Self::settings_dropped_from`] is: a
    /// new setting fails to compile here until it is classed.
    pub(crate) fn settings_opened_from(&self, before: &Self) -> Vec<OpenedSetting> {
        use crate::sandbox::control::CaptureLevel;
        let Self {
            allow: _,
            deny: _,
            default_action: _,
            reserved: _,
            unscoped: _,
            http2: _,
            dns_cache_ttl: _,
            pool: _,
            idle_timeout: _,
            ask_timeout: _,
            mute,
            max_connections,
            body_max,
            ca_roots,
            capture,
            capture_body_kb: _,
            websocket_secret,
            suppress_ask_notice,
            shared_credential: _,
        } = self;
        let mut opened = Vec::new();
        let mut say = |what: String, widens: bool, why: &'static str| {
            opened.push(OpenedSetting { what, widens, why });
        };
        // A group is a set of hosts a credential travels between, so one a group of `before` holds
        // whole opens nothing, however the two are written.
        let had = CredentialGroups::of(before.shared_credential());
        for group in self.shared_credential().iter().filter(|g| !had.hold(g)) {
            say(
                format!("shared_credential {}", group.join(", ")),
                true,
                "a credential the cage signs in for on one of them travels to the others",
            );
        }
        if *websocket_secret == WebsocketSecret::Warn
            && before.websocket_secret == WebsocketSecret::Block
        {
            say(
                "websocket_secret = \"warn\"".into(),
                true,
                "a credential seen leaving through a WebSocket no longer closes it",
            );
        }
        let connections = |max: Option<usize>| max.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        if connections(*max_connections) > connections(before.max_connections) {
            say(
                format!("max_connections = {}", connections(*max_connections)),
                true,
                "the cage can hold more of your machine's threads",
            );
        }
        let body = |max: Option<u64>| max.unwrap_or(DEFAULT_BODY_MAX);
        if body(*body_max) > body(before.body_max) {
            say(
                format!("body_max_mb = {}", body(*body_max) / (1024 * 1024)),
                true,
                "the cage can hold more of your machine's memory",
            );
        }
        let rank = |level: CaptureLevel| match level {
            CaptureLevel::Off => 0,
            CaptureLevel::Headers => 1,
            CaptureLevel::Bodies => 2,
        };
        let kept = "more of each exchange is kept for `sbx net logs`";
        if rank(*capture) > rank(before.capture) {
            say(format!("capture = \"{}\"", capture.as_str()), false, kept);
        } else if capture.captures_bodies() && self.capture_body_kb() > before.capture_body_kb() {
            let what = format!("capture_max_kb = {}", self.capture_body_kb());
            say(what, false, kept);
        }
        let muted: HashSet<RuleIdentity> = before.mute.iter().map(Rule::identity).collect();
        for rule in (mute.iter()).filter(|rule| !muted.contains(&rule.identity())) {
            let why = "its refusals are left out of `sbx net logs`";
            say(format!("mute {rule}"), false, why);
        }
        if *ca_roots && !before.ca_roots {
            say(
                "ca_roots = true".into(),
                false,
                "the cage trusts the public certificate authorities",
            );
        }
        if *suppress_ask_notice
            && !before.suppress_ask_notice
            && self.default_action == DefaultAction::Ask
        {
            say(
                "ask_notice = false".into(),
                false,
                "a request that waits for your answer is not announced",
            );
        }
        opened
    }

    /// Whether the policy lists nothing to allow, to deny or to mute: what a posture written with no
    /// table comes to.
    pub(crate) fn carries_no_rules(&self) -> bool {
        self.allow.rules.is_empty() && self.deny.is_empty() && self.mute.is_empty()
    }

    /// Attach the log-suppression (`mute`) rules, returning the policy (builder style). A denied
    /// request matching one is refused as usual and counted in stats, but kept out of the default
    /// `sbx net logs` view. Purely a logging filter — never consulted by [`Self::explain`].
    pub(crate) fn with_mute(mut self, mute: Vec<Rule>) -> Self {
        self.mute = Arc::new(mute);
        self
    }

    /// Set the action a request matching no rule gets, returning the policy (builder style).
    pub(crate) fn with_default(mut self, action: DefaultAction) -> Self {
        self.default_action = action;
        self
    }

    /// Set how long an `ask`-default request parks before timing out to a deny, returning the
    /// policy (builder style). `None` (the default) waits indefinitely. Inert unless the
    /// default action is [`DefaultAction::Ask`].
    pub(crate) fn with_ask_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.ask_timeout = timeout;
        self
    }

    /// Set whether the `ask`-mode park notice is printed to stderr (builder style). `true` (the
    /// default) shows it; `false` silences the inline alert — the request still parks, answerable
    /// via `sbx net pending`. Inert unless the default action is [`DefaultAction::Ask`].
    pub(crate) fn with_ask_notice(mut self, show: bool) -> Self {
        self.suppress_ask_notice = !show;
        self
    }

    pub(crate) fn default_action(&self) -> DefaultAction {
        self.default_action
    }

    /// Whether the `ask` park notice is printed to stderr — `true` by default. The supervisor
    /// serving the proxy's parked requests prints it, and the proxy reads it to leave the refusal of
    /// an answered ask unannounced; it matters only under [`DefaultAction::Ask`].
    pub(crate) fn ask_notice(&self) -> bool {
        !self.suppress_ask_notice
    }

    /// How long a parked `ask` request waits before timing out to a deny — `None` means wait
    /// indefinitely. The proxy reads this only under [`DefaultAction::Ask`].
    pub(crate) fn ask_timeout(&self) -> Option<std::time::Duration> {
        self.ask_timeout
    }

    /// The DNS cache TTL for the proxy's resolver — `None` means "apply
    /// [`DEFAULT_DNS_CACHE_TTL`] at build time", `Some(0)` disables the cache. Set from `[network]
    /// dns_cache_ttl`.
    pub(crate) fn with_dns_cache_ttl(mut self, ttl: Option<std::time::Duration>) -> Self {
        self.dns_cache_ttl = ttl;
        self
    }

    /// The **configured** DNS cache TTL, raw: `None` says no layer set one, not that there is no
    /// cache. Kept distinct from the effective value because a reader that reports the posture has
    /// to tell "unset" from "set to the same number" — the resolver applies
    /// [`DEFAULT_DNS_CACHE_TTL`] for `None`.
    pub(crate) fn dns_cache_ttl(&self) -> Option<std::time::Duration> {
        self.dns_cache_ttl
    }

    /// Allow (or forbid) reuse of validated upstream connections across requests, from
    /// `[network] pool`. Never a verdict — see the field.
    pub(crate) fn with_pool(mut self, pool: bool) -> Self {
        self.pool = pool;
        self
    }

    /// Whether the proxy may reuse a validated upstream connection across requests.
    pub(crate) fn pool(&self) -> bool {
        self.pool
    }

    /// How long an idle connection is kept, from `[network] idle_timeout`. Never a verdict — see
    /// the field.
    pub(crate) fn with_idle_timeout(mut self, idle: Option<std::time::Duration>) -> Self {
        self.idle_timeout = idle;
        self
    }

    /// The **configured** idle bound, raw: `None` says no layer set one, not that connections are
    /// never held. Kept distinct from the effective value for the same reason
    /// [`Self::dns_cache_ttl`] is — a reader reporting the posture has to tell "unset" from "set to
    /// the same number".
    pub(crate) fn idle_timeout(&self) -> Option<std::time::Duration> {
        self.idle_timeout
    }

    /// How many client connections the proxy serves at once, from `[network] max_connections`.
    pub(crate) fn with_max_connections(mut self, max: Option<usize>) -> Self {
        self.max_connections = max;
        self
    }

    /// The **configured** connection cap, raw: `None` says no layer set one.
    pub(crate) fn max_connections(&self) -> Option<usize> {
        self.max_connections
    }

    /// The host sets that share one learned credential (builder style). See the field.
    pub(crate) fn with_shared_credential(mut self, groups: Vec<Vec<String>>) -> Self {
        self.shared_credential = (!groups.is_empty()).then(|| {
            groups
                .into_iter()
                .map(|group| group.into_boxed_slice())
                .collect()
        });
        self
    }

    /// The host sets that share one learned credential, as the credential store reads them.
    pub(crate) fn shared_credential(&self) -> &[Box<[String]>] {
        self.shared_credential.as_deref().unwrap_or(&[])
    }

    /// Add destinations reserved for named programs to those this policy carries (builder style).
    /// Each one's rule is expected among the `allow` rules already: reserving is what makes it
    /// conditional, not what opens it.
    ///
    /// One destination holds one reservation. An added one replaces a reservation of the same host
    /// and ports already carried, whatever scheme either names, since a reservation covers its
    /// destination on every plane: a layer that amends the one below reserves a destination anew
    /// rather than leaving a program to be named by both.
    pub(crate) fn with_reserved(mut self, reserved: Vec<Reservation>) -> Self {
        if reserved.is_empty() {
            return self;
        }
        let mut all = self.reserved.take().map(Vec::from).unwrap_or_default();
        let destinations = reserved.iter().map(|r| r.rule.kind.identity());
        let last: HashMap<KindIdentity, usize> = destinations.zip(0..).collect();
        all.retain(|standing| !last.contains_key(&standing.rule.kind.identity()));
        let stands = |(at, r): (usize, &Reservation)| last[&r.rule.kind.identity()] == at;
        let stands: Vec<bool> = reserved.iter().enumerate().map(stands).collect();
        let incoming = reserved.into_iter().zip(stands);
        all.extend(incoming.filter_map(|(incoming, stands)| stands.then_some(incoming)));
        self.reserved = Some(all.into_boxed_slice());
        self
    }

    /// Every destination reserved for named programs.
    pub(crate) fn reserved(&self) -> &[Reservation] {
        self.reserved.as_deref().unwrap_or(&[])
    }

    /// The reservations covering a request to `host`:`port`. A program may have the destination
    /// only when each of them names it.
    pub(crate) fn reserved_for<'a>(
        &'a self,
        host: &str,
        port: u16,
    ) -> impl Iterator<Item = &'a Reservation> {
        self.reserved().iter().filter(move |r| r.covers(host, port))
    }

    /// The most of one request body the proxy holds, in bytes, from `[network] body_max_mb`.
    pub(crate) fn with_body_max(mut self, bytes: Option<u64>) -> Self {
        self.body_max = bytes;
        self
    }

    /// The **configured** per-request body ceiling in bytes, raw: `None` says no layer set one.
    pub(crate) fn body_max(&self) -> Option<u64> {
        self.body_max
    }

    /// Pair the cage's MITM CA with the public roots, or hand it the MITM CA alone, from
    /// `[network] ca_roots`. Never a verdict — see the field.
    pub(crate) fn with_ca_roots(mut self, ca_roots: bool) -> Self {
        self.ca_roots = ca_roots;
        self
    }

    /// Whether the cage's CA bundle should carry the public roots as a matter of preference. The
    /// launch must still add them when [`Self::splices_any`] holds, whatever this returns: a spliced
    /// stream reaches the real server, and the client needs the ordinary roots to authenticate it.
    pub(crate) fn ca_roots(&self) -> bool {
        self.ca_roots
    }

    /// Set the traffic-capture level and its per-body cap (builder style), from `[network] capture`
    /// and `[network] capture_max_kb`. Never a verdict — a captured request is one the policy
    /// already permitted.
    pub(crate) fn with_capture(
        mut self,
        level: crate::sandbox::control::CaptureLevel,
        body_kb: Option<u64>,
    ) -> Self {
        self.capture = level;
        self.capture_body_kb = body_kb;
        self
    }

    /// How much of each inspected exchange this launch captures — [`CaptureLevel::Off`](crate::sandbox::control::CaptureLevel::Off) by default.
    pub(crate) fn capture_level(&self) -> crate::sandbox::control::CaptureLevel {
        self.capture
    }

    /// Set what a secret seen leaving through a WebSocket does (builder style), from
    /// `[network] websocket_secret`.
    pub(crate) fn with_websocket_secret(mut self, action: WebsocketSecret) -> Self {
        self.websocket_secret = action;
        self
    }

    /// What a secret seen leaving through a WebSocket does — [`WebsocketSecret::Warn`] by default.
    pub(crate) fn websocket_secret(&self) -> WebsocketSecret {
        self.websocket_secret
    }

    /// The **configured** per-body capture cap in KiB, raw: `None` says no layer set one.
    pub(crate) fn capture_max_kb(&self) -> Option<u64> {
        self.capture_body_kb
    }

    /// The per-body capture cap in KiB, defaulted here so every caller sizes its buffers alike.
    pub(crate) fn capture_body_kb(&self) -> u64 {
        self.capture_body_kb
            .unwrap_or(crate::sandbox::control::CAPTURE_BODY_KB_DEFAULT)
    }

    /// Attach the `[network] http2` host set, returning the policy (builder style). Each entry names
    /// a CONNECT target the proxy speaks HTTP/2 to (ALPN `h2`, for gRPC) — never a verdict.
    pub(crate) fn with_http2(mut self, http2: Vec<Http2Host>) -> Self {
        self.http2 = http2;
        self
    }

    /// The configured HTTP/2 hosts (for `sbx config show`).
    pub(crate) fn http2_hosts(&self) -> &[Http2Host] {
        &self.http2
    }

    /// Whether the proxy should man-in-the-middle a CONNECT to `host:port` as HTTP/2 (ALPN `h2`)
    /// rather than the default HTTP/1.1. `host` must already be canonicalized (as the proxy's
    /// `connect_host` is). This only selects the transport; the request is still verdict-checked per
    /// stream exactly like the HTTP/1.1 path.
    pub(crate) fn speaks_http2(&self, host: &str, port: u16) -> bool {
        self.http2.iter().any(|h| h.matches(host, port))
    }

    /// This policy with a higher layer's rule lists appended to its own.
    ///
    /// For a table that *amends* the layer below rather than replacing it: a mode-less
    /// `[app.<name>.network]` overlay, which declares rules to add and not a posture of its own.
    /// Only the list-shaped settings append here; a scalar the higher table declares is applied by
    /// the caller through the ordinary `with_*` setters afterwards, and one it omits keeps this
    /// policy's value — which is the reason the caller starts from this policy at all.
    ///
    /// Order is the layers' own: the lower layer's rules first, then the amending layer's, so a
    /// later rule wins a tie exactly as it does inside one table.
    pub(crate) fn amended_with(
        mut self,
        allow: Vec<Rule>,
        deny: Vec<Rule>,
        mute: Vec<Rule>,
    ) -> Self {
        self.allow = self.allow.with(allow);
        for (list, more) in [(&mut self.deny, deny), (&mut self.mute, mute)] {
            if !more.is_empty() {
                Arc::make_mut(list).extend(more);
            }
        }
        self
    }

    /// About what a copy of this policy takes in memory, in bytes ([`Rule::weight`]): its lists,
    /// whose length is up to who wrote them, and the settings beside them.
    pub(crate) fn weight(&self) -> usize {
        self.weight_with([self.allow_rules(), self.deny_rules(), self.mute_rules()])
    }

    /// [`Self::weight`] less the lists of rules this policy holds between it and `other`: what it
    /// takes in memory beside that one.
    pub(crate) fn weight_beside(&self, other: &Self) -> usize {
        let own = |list: fn(&Self) -> &[Rule]| match list(self) {
            shared if std::ptr::eq(shared, list(other)) => &[],
            own => own,
        };
        self.weight_with([
            own(Self::allow_rules),
            own(Self::deny_rules),
            own(Self::mute_rules),
        ])
    }

    /// What `lists` of rules take, and all this policy holds beside its own.
    fn weight_with(&self, lists: [&[Rule]; 3]) -> usize {
        let EgressPolicy {
            allow: _,
            deny: _,
            mute: _,
            default_action: _,
            ask_timeout: _,
            suppress_ask_notice: _,
            dns_cache_ttl: _,
            http2,
            capture: _,
            capture_body_kb: _,
            websocket_secret: _,
            pool: _,
            ca_roots: _,
            idle_timeout: _,
            max_connections: _,
            body_max: _,
            shared_credential,
            reserved,
            unscoped,
        } = self;
        let host = |host: &Http2Host| size_of::<Http2Host>() + weight_of_text(&host.host);
        let groups = shared_credential.iter().flatten();
        let groups = groups.map(|hosts| size_of_val(hosts) + weight_of_names(hosts));
        let held = |held: &Reservation| {
            size_of::<Reservation>() + held.rule.weight() + weight_of_names(&held.by)
        };
        size_of::<Self>()
            + lists.map(weight_of_rules).iter().sum::<usize>()
            + http2.iter().map(host).sum::<usize>()
            + groups.sum::<usize>()
            + reserved.iter().flatten().map(held).sum::<usize>()
            + unscoped.weight()
    }

    /// Every rule of the policy, whichever list holds it.
    fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.allow_rules()
            .iter()
            .chain(self.deny_rules())
            .chain(self.mute_rules())
    }

    pub(crate) fn allow_rules(&self) -> &[Rule] {
        &self.allow.rules
    }

    pub(crate) fn deny_rules(&self) -> &[Rule] {
        &self.deny
    }

    pub(crate) fn mute_rules(&self) -> &[Rule] {
        &self.mute
    }

    /// Whether a **denied** request to `host:port` for `path`/`method` matches a mute rule — a
    /// REPORTING filter (SELinux `dontaudit`): it never affects the verdict (only
    /// [`Self::explain`] does). The proxy consults it at logging time, after the verdict, and still
    /// counts a muted refusal in `sbx net stats`.
    ///
    /// It decides **two** surfaces, not one: whether the refusal enters the default `sbx net logs`
    /// view, and whether it is announced as a desktop notification. Both are gated on the same
    /// answer, at the same chokepoint, so a host quieted in the log is quieted on the desktop too.
    ///
    /// And it is asked only of a `deny`. A security-guard `blocked` — an outbound secret, an SSRF
    /// target, a host mismatch — never reaches this question, so no mute can quiet one on either
    /// surface. That is deliberate: a rule in the config must not be able to hide the guards. The
    /// lever for such a notification is the `[notify]` policy, which is where a reader whose
    /// problem is a repeating toast has to be sent.
    ///
    /// Matching is deliberately **port- and transport-agnostic** ([`Rule::matches_mute`]): a mute
    /// names a *host* to silence, so a bare-host mute suppresses that host's refusals on every port
    /// and scheme — its cleartext `http://…:80` noise (a component updater, an NTP-over-HTTP probe)
    /// as well as its `:443` traffic, and whether the rule was written bare, `https://`, `http://`,
    /// or `tcp://`, and whether the refusal was an HTTP verb or a `WS` upgrade — the method set is
    /// read the way a deny's is, because a mute is not an allowance (see [`Rule::matches_mute`]).
    /// Method and path scope are still honored, so a `{POST} host/log` mute stays precise. A
    /// method-less request (an early-CONNECT block) is matched with an empty method, so a mute rule
    /// whose methods do not include `*` does not match it — failing toward *showing* the log, the
    /// safe direction when the verb is unknown.
    pub(crate) fn muted(
        &self,
        host: &str,
        port: u16,
        path: Option<&str>,
        method: Option<&str>,
    ) -> bool {
        if self.mute.is_empty() {
            return false;
        }
        let req = Request::new(host, port, path.unwrap_or("/"));
        let method = method.unwrap_or("").to_ascii_uppercase();
        self.mute.iter().any(|r| r.matches_mute(&req, &method))
    }

    /// Whether a rule here is about `host`: one that allows it, denies it or mutes it, on whichever
    /// port, path, method or transport. A `re:` pattern is tried on the root of the host alone.
    /// For labelling, never for a verdict: it tells a host somebody took a decision on from one the
    /// default action answered for.
    pub(crate) fn speaks_of(&self, host: &str) -> bool {
        let req = Request::new(host, 443, "/");
        let about = |rule: &Rule| match &rule.kind {
            RuleKind::Url { host, .. } => *host == req.host,
            kind => kind.matches_any_port(&req),
        };
        self.rules().any(about)
    }

    /// Whether a rule here names `host` and no other: one that allows it, denies it or mutes it, on
    /// whichever port, path, method or transport. What [`Self::speaks_of`] answers for, without the
    /// rules that reach `host` along with others.
    pub(crate) fn names(&self, host: &str) -> bool {
        let req = Request::new(host, 443, "/");
        let names = |rule: &Rule| match rule.kind.host_reach() {
            Some((HostReach::Exact(named), _)) => named == req.host,
            _ => false,
        };
        self.rules().any(names)
    }

    /// Whether a request to `host`:`port` for `path` is permitted: it must match some
    /// allow rule and no deny rule — **deny always wins**. A thin bool view over
    /// [`Self::explain`], for the verb `GET` (these tests exercise method-agnostic rules).
    ///
    /// The filtering proxy and the `sbx test net` tester both decide through [`Self::explain`]
    /// (they need the deciding rule and the request's actual method), so this convenience view is
    /// compiled for the tests alone.
    #[cfg(test)]
    pub(crate) fn permits(&self, host: &str, port: u16, path: &str) -> bool {
        matches!(
            self.explain(host, port, path, "GET"),
            Decision::AllowedBy(_) | Decision::AllowedDefault
        )
    }

    /// Explain the verdict for a request to `host`:`port` for `path` with HTTP `method`, naming
    /// the deciding rule. Deny wins: a matching deny rule decides even when an allow rule also
    /// matches; otherwise a matching allow rule; otherwise the policy's default action (deny- or
    /// allow-by-default). A rule matches only when its method set admits `method` (a method-less
    /// rule admits every verb), so a `{GET,HEAD} host` allow does not match a POST. The request is
    /// canonicalized once (host lowercased, path percent-decoded / `.`/`..` resolved / query
    /// dropped) so every rule sees the same evasion-proof view; `method` is uppercased here so the
    /// caller need not.
    ///
    /// Only [`Layer::L7`] (inspected) rules participate, **denies included**: a scheme names a
    /// plane, and naming one plane is not naming another. A `tcp://` rule governs the raw-splice
    /// decision at CONNECT time ([`Self::l4_decision`]) and an `http://` rule the cleartext verdict
    /// ([`Self::explain_clear`]); neither decides an inspected request.
    ///
    /// This plane is the only one that scopes its denies, and the asymmetry is deliberate rather
    /// than an oversight in the other two. The splice and the cleartext plane are **opt-in**: each
    /// opens only on a rule that names it, so a deny reaching in from another layer can shut one
    /// but never open one. The inspected plane is the default, where scoping a deny to its own
    /// layer is what keeps a `tcp://` deny from silently governing every HTTPS request to that
    /// host. What reaches every plane is a host-level deny, which carries no scheme and therefore
    /// scopes to none — the spelling the guide points an operator at.
    pub(crate) fn explain(&self, host: &str, port: u16, path: &str, method: &str) -> Decision<'_> {
        let req = Request::new(host, port, path);
        let method = method.to_ascii_uppercase();
        if let Some(rule) = self
            .deny
            .iter()
            .find(|r| r.layer == Layer::L7 && r.matches_deny(&req, &method))
        {
            return Decision::DeniedBy(rule);
        }
        if let Some(rule) = self
            .allow
            .rules
            .iter()
            .find(|r| r.layer == Layer::L7 && r.matches(&req, &method))
        {
            return Decision::AllowedBy(rule);
        }
        // A WebSocket never reaches the default action. The opt-in is a statement about the
        // capability, not about one posture: a `{WS}` rule is the only thing that opens one, which is
        // what [`Methods::admits`] says and what the tunnel's own comment tells the reader. Left to
        // fall through, a denylist (`mode = "allow"`) granted a WebSocket to every host with no rule
        // naming it — and, with the deny side then unable to match one either, no rule an operator
        // could write would stop it. `ask` was worse than permissive: it *parked* a WebSocket to an
        // explicitly denied host for a person to answer, where [`DefaultAction::Ask`] promises deny
        // rules still auto-fail.
        //
        // This is the shape the other two planes already have — the cleartext verdict and the raw
        // splice are opt-in, and neither consults the default either.
        if method == "WS" {
            return Decision::DeniedDefault;
        }
        match self.default_action {
            DefaultAction::Deny => Decision::DeniedDefault,
            DefaultAction::Allow => Decision::AllowedDefault,
            DefaultAction::Ask => Decision::Ask,
        }
    }

    /// The rule that makes a denial one of the method *alone*: an allow rule that matches the
    /// host/port/path (its [`RuleKind`]) and whose method set excludes `method` — so a different
    /// verb to the same destination would be allowed. Lets the proxy report a `denied-method`
    /// reason distinct from "this host is not allowed at all", and `sbx test net` name the rule.
    /// Meaningful only on the deny-by-default path, deny rules being decided by [`Self::explain`]
    /// already, and read with the same kind matcher, so it cannot drift from the verdict. Any case
    /// of `method` is taken: it is uppercased here, to match [`Self::explain`].
    pub(crate) fn method_denied(
        &self,
        host: &str,
        port: u16,
        path: &str,
        method: &str,
    ) -> Option<&Rule> {
        let req = Request::new(host, port, path);
        let method = method.to_ascii_uppercase();
        self.allow
            .rules
            .iter()
            .filter(|r| r.layer == Layer::L7)
            .find(|r| r.kind.matches(&req) && !r.methods.admits(&method))
    }

    /// Explain the verdict for a **cleartext** (`http://`) request — the plaintext sibling of
    /// [`Self::explain`], used by the proxy's absolute-form handler and `sbx test net http://…`.
    /// Cleartext is **strictly opt-in**, exactly like the [`Self::l4_decision`] splice: only an
    /// explicit `http://` ([`Layer::L7Clear`]) allow rule permits it, and the policy's **default
    /// action is never consulted** — so a `mode = "allow"` denylist does not silently open cleartext,
    /// and under `mode = "ask"` an unmatched cleartext request **denies rather than parks** (an
    /// interactive `sbx net pending` prompt cannot convey "this connection is unencrypted"; opening
    /// cleartext is a deliberate config act, not a live one). A regex or a bare/`https://` allow rule
    /// never opens cleartext (they are the inspected-over-TLS layer).
    ///
    /// **Deny wins, layer-agnostically** — mirroring [`Self::l4_decision`]: a deny rule of **any**
    /// layer whose [`RuleKind`] matches the request denies it, so an inspected deny (`deny evil.com`)
    /// and an `http://` deny both suppress cleartext. Its consequence is the same as the splice's: a
    /// deny scoped to a path or a non-matching port does not block the host outright — a bare
    /// `deny evil.com` (port 443) does not stop `http://evil.com` (port 80); use `deny evil.com:*`
    /// (or `deny http://evil.com`). A deny that names verbs is still honoured on the verbs it names,
    /// but its verb set is read the way a deny's set must be read ([`Rule::matches_deny`], not the
    /// allow side's `WS` opt-in) — as on the inspected plane, so the caller cannot pick the verb
    /// that dodges the deny list. The request is canonicalized once (the same evasion-proof view as
    /// [`Self::explain`]); `method` is uppercased here so the caller need not.
    pub(crate) fn explain_clear(
        &self,
        host: &str,
        port: u16,
        path: &str,
        method: &str,
    ) -> Decision<'_> {
        let req = Request::new(host, port, path);
        let method = method.to_ascii_uppercase();
        // Deny wins, across every layer (matched by kind), like the splice suppression. Read as a
        // deny — the allow side's `WS` opt-in exists to stop an allowance handing out a capability,
        // and asking it here would narrow every deny an operator can write against exactly that
        // capability.
        if let Some(rule) = self.deny.iter().find(|r| r.matches_deny(&req, &method)) {
            return Decision::DeniedBy(rule);
        }
        // Allow only via an explicit `http://` rule; the default action is never consulted.
        match self
            .allow
            .rules
            .iter()
            .find(|r| r.layer == Layer::L7Clear && r.matches(&req, &method))
        {
            Some(rule) => Decision::AllowedBy(rule),
            None => Decision::DeniedDefault,
        }
    }

    /// The cleartext sibling of [`Self::method_denied`]: the rule that makes the denial of an
    /// `http://` request one of its method alone (an `http://` allow rule that matches
    /// host/port/path but not the verb), so the proxy can report `denied-method` rather than
    /// "cleartext is not allowed here". Filters to [`Layer::L7Clear`] allow rules — the only ones
    /// that could open this request — so it cannot drift from [`Self::explain_clear`]'s allow arm.
    pub(crate) fn method_denied_clear(
        &self,
        host: &str,
        port: u16,
        path: &str,
        method: &str,
    ) -> Option<&Rule> {
        let req = Request::new(host, port, path);
        let method = method.to_ascii_uppercase();
        self.allow
            .rules
            .iter()
            .filter(|r| r.layer == Layer::L7Clear)
            .find(|r| r.kind.matches(&req) && !r.methods.admits(&method))
    }

    /// Decide, from the CONNECT authority alone (host:port, pre-decrypt), whether a connection is a
    /// raw L4 splice or must take the inspected L7 path. A splice is **strictly opt-in**: it happens
    /// only when an explicit `tcp://` ([`Layer::L4`]) allow rule matches host:port — the default
    /// action is never consulted, so a denylist posture does not silently stop inspecting everything.
    /// A regex can never *open* a splice; only an explicit `tcp://` allow does.
    ///
    /// **Deny wins**, even over a `tcp://` allow: any deny rule matching the connection suppresses the
    /// splice and sends it to the inspected L7 path instead (where [`Self::explain`] denies it, or — if
    /// an L7 rule also allows it — inspects it; or, if the stream is not TLS, the MITM handshake fails
    /// closed). Each deny is tested against a **path-less** request (`https://host[:port]/`) built from
    /// the CONNECT authority — all that is known pre-decrypt — so a `Url`/`Regex` deny participates
    /// through its own [`RuleKind::matches`]. Two consequences follow:
    /// - A host-level deny suppresses on its **port set only**: `deny evil.com` (the bare default
    ///   port) does not block a `tcp://evil.com:22` splice; `deny evil.com:*` — or a port-agnostic
    ///   `re:^https://evil\.com`, which matches every port via the synthetic URL — does.
    /// - A deny **specific to a path** (`re:…/secret`, `evil.com/secret`) does not match the path-less
    ///   request, so it does not suppress the splice: a raw splice has no HTTP path to enforce a path
    ///   rule against. To block a host outright, use a host-level deny, not a path deny.
    ///
    /// L4 allow rules carry no path or method, so only host:port is matched. The filtering proxy and
    /// `sbx test net tcp://…` both decide through this one function, so enforcement cannot drift from
    /// the tester.
    pub(crate) fn l4_decision(&self, host: &str, port: u16) -> L4Decision<'_> {
        let req = Request::new(host, port, "/");
        let Some(allow) = self
            .allow
            .rules
            .iter()
            .find(|r| r.layer == Layer::L4 && r.kind.matches(&req))
        else {
            return L4Decision::NoMatch;
        };
        match self.deny.iter().find(|r| r.kind.matches(&req)) {
            Some(deny) => L4Decision::Suppressed(deny),
            None => L4Decision::Splice(allow),
        }
    }

    /// Whether **any** allowed destination is reached by a raw splice — the coarse, host-agnostic
    /// form of [`Self::l4_decision`], asked once at launch rather than per connection.
    ///
    /// It decides what the cage's trust anchor has to hold. Under an inspected rule a client in the
    /// cage never completes a handshake with the real server: the proxy terminates the TLS and
    /// presents its own leaf, so the session CA is the only anchor exercised and the public roots are
    /// inert weight. A `tcp://` rule splices the byte stream through untouched, and there the client
    /// authenticates the real server itself — which it cannot do without those roots.
    ///
    /// Only **allow** rules are asked, for two reasons. A denied destination is never reached,
    /// whichever layer names it. And a deny that merely *suppresses* a splice
    /// ([`L4Decision::Suppressed`]) sends that one connection to the inspected path without
    /// retracting the rule, so ignoring the deny list over-reports at worst — the anchor carries
    /// roots nothing ends up needing, which costs bytes. Under-reporting would fail a handshake.
    pub(crate) fn splices_any(&self) -> bool {
        self.allow.rules.iter().any(|r| r.layer == Layer::L4)
    }

    /// Apply an app's read-by-default posture: rewrite every **allow** rule whose methods are
    /// [`Methods::Unspecified`] (no explicit prefix) to `default`. Only a concrete [`Methods::Only`]
    /// set narrows — an app whose default is [`Methods::Any`] (declared `default_methods = ["*"]`) or
    /// an empty set leaves its unscoped rules all-verbs (a no-op). Explicit `{*}` ([`Methods::Any`])
    /// and `{VERB}` rules keep their verbs (so `{*}` re-opens a host), **deny rules are untouched** (a
    /// deny stays broad — narrowing it would weaken it), and a raw `tcp://` (L4) rule keeps no methods
    /// (a prefix on it is rejected at classify). Both **inspected** layers are rewritten — an
    /// `http://` (L7Clear) allow rule is HTTP-inspected too, so it must inherit the app's read-by-
    /// default posture; leaving it all-verbs would let a cleartext rule silently escape the
    /// `{GET,HEAD}` default a `default_methods` sets. Applied once, at app-policy resolution, so the
    /// proxy, `sbx test net`, and `sbx net rules` all consume the same resolved policy and cannot
    /// diverge.
    pub(crate) fn apply_default_methods(&mut self, default: &Methods) {
        let Methods::Only(set) = default else { return };
        if set.is_empty() {
            return;
        }
        self.unscoped = default.clone();
        self.allow = self.allow.narrowed_to(default);
    }

    /// This policy as one that many apps are laid over: what its `allow` rules are narrowed to for
    /// one of them is kept for the next.
    pub(crate) fn held_by_apps(mut self) -> Self {
        if self.allow.narrowed.is_none() {
            self.allow = Arc::new(Allowed {
                rules: self.allow.into_rules(),
                narrowed: Some(Mutex::default()),
            });
        }
        self
    }

    /// Whether this policy and `other` hold one `allow` list between them.
    pub(crate) fn shares_allow_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.allow, &other.allow)
    }

    /// The methods an allow rule that names none stands for under this policy: the launched app's
    /// `default_methods`, or [`Methods::Unspecified`] where no app narrows its rules.
    pub(crate) fn unscoped_methods(&self) -> &Methods {
        &self.unscoped
    }

    /// The exact hosts that carry **both** a raw `tcp://` (L4) allow rule and an inspected rule
    /// (allow or deny, over TLS or cleartext) on an **overlapping** port — so the inspected rule is
    /// silently ineffective on that host's spliced traffic (a splice is uninspected). For surfacing a
    /// config warning, never for enforcement (the layer partition is the control). Conservative by
    /// construction: it flags only an **exact-host** overlap (`Ip`/`Host`/`Url` kinds, whose host is
    /// one concrete name) with intersecting port sets; a `*.domain` or `re:` host — whose overlap is
    /// not decidable here — is not flagged, so the check yields a missed warning rather than a false
    /// one. A `deny` that names no path closes the splice on the ports it names
    /// ([`Self::l4_decision`]): it does apply, and is not flagged. Each host is reported once.
    pub(crate) fn l4_l7_conflicts(&self) -> Vec<String> {
        let root = canonical_segments("/");
        let closes = |r: &&Rule| match &r.kind {
            RuleKind::Url { path, subtree, .. } => path_matches(&root, path, *subtree),
            _ => true,
        };
        let l7: Vec<(String, &Ports)> = self
            .allow
            .rules
            .iter()
            .chain(self.deny.iter().filter(|r| !closes(r)))
            .filter(|r| r.layer.inspected())
            .filter_map(|r| exact_host_ports(&r.kind))
            .collect();
        let mut hosts: Vec<String> = Vec::new();
        for l4 in self.allow.rules.iter().filter(|r| r.layer == Layer::L4) {
            let Some((h4, p4)) = exact_host_ports(&l4.kind) else {
                continue;
            };
            if !hosts.contains(&h4) && l7.iter().any(|(h7, p7)| *h7 == h4 && p4.intersects(p7)) {
                hosts.push(h4);
            }
        }
        hosts
    }
}

/// The exact host name and port set of a host-level rule kind, for the L4/L7 overlap check — `None`
/// for a `*.domain` (its host is not one concrete name) or a `re:` regex (no structured host), which
/// the conservative check skips rather than guess an overlap.
fn exact_host_ports(kind: &RuleKind) -> Option<(String, &Ports)> {
    match kind {
        RuleKind::Ip(ip, ports) => Some((ip.to_string(), ports)),
        RuleKind::Host(h, ports) => Some((h.clone(), ports)),
        RuleKind::Url { host, ports, .. } => Some((host.clone(), ports)),
        RuleKind::Subdomain(..) | RuleKind::Regex { .. } => None,
    }
}

/// The CONNECT-time verdict for a connection's enforcement layer, from [`EgressPolicy::l4_decision`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum L4Decision<'a> {
    /// A `tcp://` allow rule opts this host:port into a raw splice and no host-level deny suppresses
    /// it: the proxy splices the TCP stream uninspected. Carries the deciding allow rule, so the
    /// SSRF guard can apply its exact-host exception (a deliberate internal target).
    Splice(&'a Rule),
    /// A `tcp://` allow matched, but a deny rule suppressed the splice (**deny wins**): the
    /// connection takes the inspected L7 path (the MITM) instead, where the HTTP verdict — or, for a
    /// non-TLS stream, a failed handshake — decides it. Carries the deciding deny rule. The proxy
    /// treats this exactly like [`Self::NoMatch`] (it splices only on [`Self::Splice`]); the
    /// distinction exists so `sbx test net` can explain *why* a covered host did not splice.
    Suppressed(&'a Rule),
    /// No `tcp://` allow opts this host:port into a splice: the connection takes the inspected L7
    /// path (the MITM), where the HTTP verdict decides it.
    NoMatch,
}

/// The verdict [`EgressPolicy::explain`] reaches for one request, with the rule that
/// decided it — for the `sbx test net` URL tester. Deny wins, so `DeniedBy` can name a deny
/// rule even when an allow rule also matched.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision<'a> {
    /// A deny rule matched (it wins, even over a matching allow rule).
    DeniedBy(&'a Rule),
    /// An allow rule matched and no deny rule did.
    AllowedBy(&'a Rule),
    /// No rule matched, and the policy denies by default (the classic allowlist).
    DeniedDefault,
    /// No rule matched, and the policy allows by default (a denylist). There is no deciding
    /// rule, so the SSRF guard treats this like an unnamed host (private addresses refused).
    AllowedDefault,
    /// No rule matched, and the policy asks by default: the request parks for a live decision.
    ///
    /// The proxy blocks until answered or the ask timeout elapses; the `sbx test net` tester
    /// reports it as "would ask" since there is no static verdict.
    Ask,
}

/// Whether `rule`'s host/port/path matches a request to `host`:`port` for `target`, canonicalized
/// exactly the way [`EgressPolicy::explain`] canonicalizes it (host lowercased, path
/// percent-decoded / `.`/`..`-resolved / query dropped). **Method-agnostic by design** — it tests
/// the [`RuleKind`] only, never the method set. The filtering proxy uses it to decide whether a
/// per-host credential injection applies to a request it has already allowed, and the live `ask`
/// overlay to match a remembered host rule; both deal in host-scoped, method-less rules, and a
/// credential is injected for the destination regardless of verb. So the injection sees the
/// identical normalized view as the verdict, and a host or path dodge cannot separate the two.
pub(crate) fn rule_matches(rule: &Rule, host: &str, port: u16, target: &str) -> bool {
    rule.kind.matches(&Request::new(host, port, target))
}

/// Whether `rule` can match a request to `host`:`port` on some path: its host and ports, with any
/// path it is scoped to set aside. A `re:` rule's reach is not readable off its text, so it is
/// taken to name every destination, which over-asks rather than under-asks.
pub(crate) fn names_destination(rule: &Rule, host: &str, port: u16) -> bool {
    match &rule.kind {
        RuleKind::Url {
            host: named, ports, ..
        } => *named == canonical_host(host) && ports.admits(port),
        RuleKind::Regex { .. } => true,
        _ => rule_matches(rule, host, port, "/"),
    }
}

/// An exact-host rule scoped to a single port — what a live `ask` decision remembers: exactly the
/// `host:port` the answered request named, so re-running *that* request is decided without re-asking
/// and nothing wider is opened. The host is canonicalized the same way the matcher canonicalizes a
/// request host, so the remembered rule and a later request compare equal. An address makes the
/// rule [`classify`] reads in the same text, so the rule is let go of under any spelling of it and
/// is listed under one that reads back as itself. (Deliberately *not*
/// `classify(host)`, which defaults to the https port {443} and would fail to match a request that
/// asked on a non-standard port — the very reason it reached `ask`.)
pub(crate) fn host_port_rule(host: &str, port: u16) -> Rule {
    // Method-agnostic by design ([`Methods::Unspecified`]): a live `ask` answer approves the *host*,
    // not a particular verb, so re-running any method to it is not re-asked. `Unspecified` (rather
    // than `Any`) keeps the remembered rule rendering bare — the user never typed a `{*}` — and is
    // safe because a live `ask` overlay is never run through `apply_default_methods` (that rewrites
    // a config-resolved *app* policy, not the runtime ask rules). Inspected ([`Layer::L7`]): an `ask`
    // park only ever happens on the MITM path, so the remembered rule is an L7 host rule.
    let (host, ports) = (canonical_host(host), Ports::Ranges(vec![(port, port)]));
    Rule {
        kind: match host.parse() {
            Ok(address) => RuleKind::Ip(address, ports),
            Err(_) => RuleKind::Host(host, ports),
        },
        methods: Methods::Unspecified,
        layer: Layer::L7,
        group: None,
        builtin: false,
    }
}

// Reached from the proxy's tests for `host_spellings`, the hosts the supervisor's judge is asked
// about as well.
#[cfg(test)]
pub(crate) mod tests;

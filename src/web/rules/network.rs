//! What one entry of a network list does.
//!
//! The three lists of a `[network]` do not read an entry alike. An `allow` opens the one kind of
//! connection its scheme names, and an app narrows it to its `default_methods` where it names no
//! method. A `deny` closes every kind of connection it can, and no `default_methods` narrows it. A
//! `mute` hides the refusals of a host on every port. So an entry is described for the list it
//! stands in, and for who reads it.
//!
//! What an entry is read under, an app's `default_methods` and the credentials a launch injects, is
//! what the saved config gives.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::super::api::project_dir;
use super::super::http::Response;
use super::{fault, row, sentence};
use crate::allowlist::{
    EgressPolicy, Layer, Methods, Ports, Rule, RuleKind, Slot, classify_in, path_read,
};
use crate::config::{self, CredentialHosts, NetworkPolicy, Source, launched};
use crate::diag;

/// The list an entry stands in.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum List {
    Allow,
    Deny,
    Mute,
}

impl List {
    /// The slot the grammar reads an entry of this list in.
    fn slot(self) -> Slot {
        match self {
            List::Allow => Slot::Allow,
            List::Deny => Slot::Deny,
            List::Mute => Slot::Mute,
        }
    }
}

/// The entries of one list to describe.
#[derive(Deserialize)]
pub(in crate::web) struct Listed {
    project: String,
    list: List,
    /// The app whose list it is.
    app: Option<String>,
    /// Whether every app that takes the list reads it, as a bundle's or `[apps.network]`'s.
    #[serde(default)]
    shared: bool,
    rules: Vec<String>,
}

/// Who reads the entries of a list, which decides the methods of an `allow` that names none.
enum Reader {
    /// One app, by its `default_methods`.
    App(Methods),
    /// Each app that takes the list, by its own.
    EachApp,
    /// The sandbox of a project, for which such an entry covers them all.
    Project,
    /// One task, for which it covers them all too, and which no app runs under.
    Task,
}

/// What an entry is described against.
struct Reading<'a> {
    list: List,
    reader: Reader,
    policy: Option<&'a EgressPolicy>,
    credentials: CredentialHosts<'a>,
}

/// What is told of a rule: a few words for its line, whether they call for a look, and each thing
/// it decides, by name.
pub(super) struct Told {
    pub(super) gist: String,
    pub(super) wide: bool,
    pub(super) facts: Vec<(&'static str, String)>,
}

/// A rule as the proxy of a task reads it: one that allows, with no app, no reservation and none
/// of the session's credentials to narrow or widen it.
pub(super) fn of_a_task(rule: &Rule) -> Told {
    let reading = Reading {
        list: List::Allow,
        reader: Reader::Task,
        policy: None,
        credentials: CredentialHosts::of(&[]),
    };
    reading.told(rule)
}

/// Describe each entry of a list, in the order given.
pub(super) fn describe(args: &Listed) -> Result<Vec<Json>, Response> {
    let layers = config::load_scoped(&project_dir(&args.project)?, Source::All);
    let app = args.app.as_deref();
    let reader = match app.map(|name| layers.apps.get(name)) {
        Some(Some(app)) => Reader::App(app.default_methods.clone()),
        Some(None) => Reader::App(config::builtin_app_default_methods()),
        None if args.shared => Reader::EachApp,
        None => Reader::Project,
    };
    let layers = launched(layers, app);
    let reading = Reading {
        list: args.list,
        reader,
        policy: match &layers.network {
            NetworkPolicy::Allowlist(policy) => Some(policy),
            _ => None,
        },
        credentials: CredentialHosts::of(&layers.secrets),
    };
    let named = args
        .rules
        .iter()
        .any(|text| config::group_ref(text).is_some());
    let groups = match named {
        true => config::net_groups().0,
        false => BTreeMap::new(),
    };
    let told = args.rules.iter().map(|text| reading.entry(text, &groups));
    Ok(told.collect())
}

impl Reading<'_> {
    /// One entry: a rule, or the group it stands for.
    fn entry(&self, text: &str, groups: &BTreeMap<String, Vec<String>>) -> Json {
        let Some(name) = config::group_ref(text) else {
            return match classify_in(text, self.list.slot()) {
                Ok(rule) => self.rule(text, &rule),
                Err(why) => fault(text, "not a rule", &why),
            };
        };
        let Some(entries) = groups.get(name) else {
            return fault(text, "unknown group", "No network group has this name.");
        };
        let rules: Vec<Json> = entries
            .iter()
            .map(|entry| match config::group_rule(entry) {
                Ok(rule) => self.rule(entry, &rule),
                Err(why) => fault(entry, "not a rule", &why),
            })
            .collect();
        json!({
            "rule": diag::visible(text),
            "gist": counted(rules.len()),
            "wide": rules.iter().any(|rule| rule["wide"] == true),
            "group": name,
            "rules": rules,
        })
    }

    /// One rule, as the page reads it.
    fn rule(&self, text: &str, rule: &Rule) -> Json {
        let Told { gist, wide, facts } = self.told(rule);
        row(text, &gist, wide, &facts)
    }

    /// One rule: a few words for its line, and each thing it decides.
    fn told(&self, rule: &Rule) -> Told {
        let every_host = rule.opens_every_host();
        let mut facts = vec![("Destination", destination(rule, every_host))];
        facts.push(("Port", self.port(rule)));
        if !(self.list == List::Allow && rule.layer == Layer::L4) {
            facts.push(("Methods", self.methods(rule)));
        }
        facts.push(("Connection", self.connection(rule)));
        if self.list == List::Allow {
            let reserved = (self.policy).and_then(|policy| config::reservation_of(policy, rule));
            let (_, traits) = config::rule_traits(rule, reserved, &self.credentials);
            if !traits.is_empty() {
                facts.push(("Worth a look", traits.join(", ")));
            }
        }
        Told {
            gist: self.gist(rule, every_host),
            wide: every_host && self.list == List::Allow,
            facts,
        }
    }

    /// What the closed line says beside the rule: what its text does not show at a glance.
    fn gist(&self, rule: &Rule, every_host: bool) -> String {
        let scoped = |methods| match methods {
            &Methods::Only(_) => Some(self.verbs(methods)),
            _ => None,
        };
        let mut words: Vec<String> = Vec::new();
        if every_host {
            words.push("every host".into());
        }
        match (self.list, rule.layer) {
            (List::Allow, Layer::L4) => words.push("raw TCP".into()),
            (List::Allow, layer) => {
                let methods = match (&rule.methods, &self.reader) {
                    (Methods::Unspecified, Reader::App(methods)) => scoped(methods),
                    (Methods::Unspecified, Reader::EachApp) => Some("each app's methods".into()),
                    (methods, _) => scoped(methods),
                };
                words.push(methods.unwrap_or_else(|| "every method".into()));
                if layer == Layer::L7Clear {
                    words.push("not encrypted".into());
                }
            }
            (List::Deny, _) => {
                words.extend(at_ports(&rule.kind));
                words.extend(scoped(&rule.methods));
            }
            (List::Mute, _) => words.extend(scoped(&rule.methods)),
        }
        words.join(", ")
    }

    /// The ports a rule covers. A `deny` leaves the others as they were, and the one a request in
    /// the clear takes is easily thought covered.
    fn port(&self, rule: &Rule) -> String {
        let named = port(&rule.kind);
        let clear = ports_of(&rule.kind).is_none_or(|ports| ports.admits(80));
        match self.list {
            // A pattern is matched against the URL, which names the port.
            List::Mute if ports_of(&rule.kind).is_some() => "any, whichever the rule names".into(),
            List::Deny if rule.layer == Layer::L7 && !clear => {
                format!("{named}. HTTP in the clear takes port 80, which is not refused here")
            }
            _ => named,
        }
    }

    /// The methods a rule covers, read as its list reads them.
    fn methods(&self, rule: &Rule) -> String {
        let verbs = self.verbs(&rule.methods);
        match (self.list, &rule.methods, &self.reader) {
            (List::Allow, Methods::Unspecified, Reader::App(methods)) => match methods {
                Methods::Only(_) => format!("{}, the app's default_methods", self.verbs(methods)),
                _ => verbs,
            },
            (List::Allow, Methods::Unspecified, Reader::EachApp) => format!(
                "the default_methods of each app, {} unless it sets others",
                self.verbs(&config::builtin_app_default_methods())
            ),
            (List::Allow, Methods::Unspecified, Reader::Project) => {
                format!("{verbs}. An app that runs under this policy keeps to its default_methods")
            }
            (List::Mute, methods, _) if is_scoped(methods) => {
                format!("{verbs}. A refusal whose method is not known stays in the log")
            }
            _ => verbs,
        }
    }

    /// A set of methods in words. An `allow` opens a WebSocket only where it names one, while the
    /// two other lists take it for a method like the others.
    fn verbs(&self, methods: &Methods) -> String {
        let named: &[String] = match methods {
            Methods::Only(named) => named,
            Methods::Unspecified | Methods::Any => &[],
        };
        let every = named.is_empty() || named.iter().any(|verb| verb == "*");
        let socket = named.iter().any(|verb| verb == "WS");
        if every {
            return match (self.list, socket) {
                (List::Allow, false) => "every method, but no WebSocket".into(),
                _ => "every method, and WebSocket".into(),
            };
        }
        sentence(&verbs_named(named))
    }

    /// The kinds of connection a rule decides. A raw connection shows neither a method nor a path:
    /// a `deny` stops it by its address alone, and a `mute` that names either leaves it in the log.
    fn connection(&self, rule: &Rule) -> String {
        let pathless = match &rule.kind {
            RuleKind::Url { path, subtree, .. } => path_read(path, *subtree) == "/",
            _ => true,
        };
        let regex = matches!(rule.kind, RuleKind::Regex { .. });
        let scoped = is_scoped(&rule.methods);
        const BY_PATTERN: &str =
            "HTTPS and HTTP, and raw TCP where the pattern matches the address alone";
        match (self.list, rule.layer) {
            (List::Allow, Layer::L7) if names_address(&rule.kind) => {
                "HTTPS, if the client asks the proxy for the URL. Most open a tunnel, which is \
                 refused to an address: a tcp:// rule opens it, and the proxy then reads nothing"
            }
            (List::Allow, Layer::L7) => "HTTPS, which the proxy reads",
            (List::Allow, Layer::L7Clear) => "HTTP, which is not encrypted and the proxy reads",
            (List::Allow, Layer::L4) => "raw TCP, which the proxy passes on without reading it",
            (List::Deny, Layer::L7) if regex => BY_PATTERN,
            (List::Mute, _) if regex && !scoped => BY_PATTERN,
            (List::Deny, Layer::L7) if pathless => "HTTPS and HTTP, and no raw TCP is passed on",
            (List::Deny, Layer::L7) => "HTTPS and HTTP. Raw TCP has no path, and is not refused",
            (List::Deny, _) if pathless => {
                "HTTP, and no raw TCP is passed on. HTTPS follows the other rules"
            }
            (List::Deny, _) => "HTTP. HTTPS and raw TCP follow the other rules",
            (List::Mute, _) if pathless && !scoped => "HTTPS, HTTP and raw TCP",
            (List::Mute, _) => "HTTPS and HTTP. A refusal of raw TCP stays in the log",
        }
        .into()
    }
}

/// Whether a `mute` leaves some methods, and what shows none, in the log.
fn is_scoped(methods: &Methods) -> bool {
    matches!(methods, Methods::Only(named) if !named.iter().any(|verb| verb == "*"))
}

/// Methods as the page writes them.
pub(super) fn verbs_named(verbs: &[String]) -> Vec<&str> {
    let verbs = verbs.iter().map(|verb| match verb.as_str() {
        "WS" => "WebSocket",
        verb => verb,
    });
    verbs.collect()
}

/// Where a rule leads. A path is told as it is read, which is not always as it is written.
pub(super) fn destination(rule: &Rule, every_host: bool) -> String {
    match &rule.kind {
        RuleKind::Host(host, _) => format!("{host}, without its subdomains"),
        RuleKind::Subdomain(domain, _) => format!("{domain} and every name under it"),
        RuleKind::Ip(ip, _) => format!("the address {ip}"),
        RuleKind::Url {
            host,
            path,
            subtree,
            ..
        } => match (subtree, path_read(path, *subtree).as_str()) {
            (true, "/") => format!("{host}, at every path"),
            (true, base) => format!("{host}, at {base} and every path under it"),
            (false, path) => format!("{host}, at {path} alone, with any query"),
        },
        RuleKind::Regex { .. } if every_host => "every host: the pattern matches any URL".into(),
        RuleKind::Regex { .. } => "every URL the pattern matches".into(),
    }
}

/// Whether a rule names its destination by address rather than by name.
fn names_address(kind: &RuleKind) -> bool {
    match kind {
        RuleKind::Ip(..) => true,
        RuleKind::Url { host, .. } => host.parse::<IpAddr>().is_ok(),
        RuleKind::Host(..) | RuleKind::Subdomain(..) | RuleKind::Regex { .. } => false,
    }
}

/// The ports a rule names, or `None` for a pattern, which reads them in the URL.
pub(super) fn ports_of(kind: &RuleKind) -> Option<&Ports> {
    match kind {
        RuleKind::Ip(_, ports)
        | RuleKind::Host(_, ports)
        | RuleKind::Subdomain(_, ports)
        | RuleKind::Url { ports, .. } => Some(ports),
        RuleKind::Regex { .. } => None,
    }
}

/// The ports a rule names, in full.
pub(super) fn port(kind: &RuleKind) -> String {
    match ports_of(kind) {
        Some(ports) => numbers(ports),
        None => "any the pattern admits: the URL names it unless it is 443".into(),
    }
}

/// The ports a rule names, for its line. A pattern shows its own.
pub(super) fn at_ports(kind: &RuleKind) -> Option<String> {
    ports_of(kind).map(|ports| match ports {
        Ports::Any => "every port".into(),
        Ports::Ranges(ranges) => {
            let several = ranges.len() > 1 || ranges.iter().any(|(low, high)| low != high);
            format!("port{} {}", if several { "s" } else { "" }, numbers(ports))
        }
    })
}

/// A set of ports in words.
pub(super) fn numbers(ports: &Ports) -> String {
    match ports {
        Ports::Any => "any".into(),
        Ports::Ranges(ranges) => {
            let ranges = ranges.iter().map(|(low, high)| match low == high {
                true => low.to_string(),
                false => format!("{low} to {high}"),
            });
            sentence(&ranges.collect::<Vec<_>>())
        }
    }
}

/// How many destinations a group holds.
fn counted(n: usize) -> String {
    match n {
        1 => "1 destination".into(),
        n => format!("{n} destinations"),
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::api::tests::Desk;
    use super::super::tests::fact;
    use super::*;
    use crate::allowlist::{Decision, L4Decision, classify};

    /// Whether `rule`, alone in `list`, decides a request: `tcp://host:port`, or a method and a
    /// URL.
    fn decides(list: &str, rule: &str, asked: &str) -> bool {
        let slot = match list {
            "allow" => Slot::Allow,
            "deny" => Slot::Deny,
            _ => Slot::Mute,
        };
        let rule = classify_in(rule, slot).unwrap();
        let (method, url) = asked.split_once(' ').unwrap_or(("", asked));
        let (scheme, rest) = url.split_once("://").unwrap();
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, "/".to_string()),
        };
        let (host, port) = authority.rsplit_once(':').unwrap();
        let port = port.parse().unwrap();
        let alone = |allow, deny| EgressPolicy::new(allow, deny);
        match (slot, scheme) {
            (Slot::Mute, _) => {
                let policy = alone(vec![], vec![]).with_mute(vec![rule]);
                let read = scheme != "tcp";
                policy.muted(host, port, read.then_some(&path), read.then_some(method))
            }
            (Slot::Allow, "tcp") => {
                matches!(
                    alone(vec![rule], vec![]).l4_decision(host, port),
                    L4Decision::Splice(_)
                )
            }
            (_, "tcp") => {
                let open = classify(&format!("tcp://{host}:{port}")).unwrap();
                let policy = alone(vec![open], vec![rule]);
                matches!(policy.l4_decision(host, port), L4Decision::Suppressed(_))
            }
            (slot, scheme) => {
                let policy = match slot {
                    Slot::Allow => alone(vec![rule], vec![]),
                    _ => alone(vec![], vec![rule]),
                };
                let decision = match scheme {
                    "http" => policy.explain_clear(host, port, &path, method),
                    _ => policy.explain(host, port, &path, method),
                };
                matches!(decision, Decision::AllowedBy(_) | Decision::DeniedBy(_))
            }
        }
    }

    /// One entry, what is said of it, and requests that hold the words to what the policy decides:
    /// the ones the rule covers, and the ones it leaves.
    struct Case {
        list: &'static str,
        rule: &'static str,
        gist: &'static str,
        says: &'static [(&'static str, &'static str)],
        covers: &'static [&'static str],
        leaves: &'static [&'static str],
    }

    const CASES: &[Case] = &[
        Case {
            list: "allow",
            rule: "a.test",
            gist: "every method",
            says: &[
                ("Destination", "a.test, without its subdomains"),
                ("Port", "443"),
                ("Connection", "HTTPS, which the proxy reads"),
            ],
            covers: &["GET https://a.test:443", "POST https://a.test:443/x"],
            leaves: &[
                "GET https://b.a.test:443",
                "GET https://a.test:8443",
                "WS https://a.test:443",
                "GET http://a.test:80",
                "tcp://a.test:443",
            ],
        },
        Case {
            list: "allow",
            rule: "{GET,WS} *.a.test:80,8000-8100",
            gist: "GET and WebSocket",
            says: &[
                ("Destination", "a.test and every name under it"),
                ("Port", "80 and 8000 to 8100"),
                ("Methods", "GET and WebSocket"),
            ],
            covers: &["GET https://a.test:80", "WS https://b.a.test:8050"],
            leaves: &["POST https://a.test:80", "GET https://a.test:443"],
        },
        Case {
            list: "allow",
            rule: "{*,WS} a.test:*",
            gist: "every method, and WebSocket",
            says: &[("Port", "any"), ("Methods", "every method, and WebSocket")],
            covers: &["DELETE https://a.test:9", "WS https://a.test:443"],
            leaves: &["GET http://a.test:80"],
        },
        Case {
            list: "allow",
            rule: "http://a.test/x/*",
            gist: "every method, not encrypted",
            says: &[
                ("Destination", "a.test, at /x and every path under it"),
                ("Port", "80"),
                (
                    "Connection",
                    "HTTP, which is not encrypted and the proxy reads",
                ),
                ("Worth a look", "cleartext HTTP"),
            ],
            covers: &["GET http://a.test:80/x", "GET http://a.test:80/x/y"],
            leaves: &["GET http://a.test:80/xy", "GET https://a.test:80/x"],
        },
        Case {
            list: "allow",
            rule: "tcp://10.0.0.5:5432",
            gist: "raw TCP",
            says: &[
                ("Destination", "the address 10.0.0.5"),
                ("Port", "5432"),
                (
                    "Connection",
                    "raw TCP, which the proxy passes on without reading it",
                ),
                (
                    "Worth a look",
                    "raw TCP, not inspected, a private address, a port an internal service \
                     listens on",
                ),
            ],
            covers: &["tcp://10.0.0.5:5432"],
            leaves: &["GET https://10.0.0.5:5432", "GET http://10.0.0.5:5432"],
        },
        Case {
            list: "allow",
            rule: "1.2.3.4",
            gist: "every method",
            says: &[(
                "Connection",
                "HTTPS, if the client asks the proxy for the URL. Most open a tunnel, which is \
                 refused to an address: a tcp:// rule opens it, and the proxy then reads nothing",
            )],
            covers: &["GET https://1.2.3.4:443"],
            leaves: &["tcp://1.2.3.4:443", "GET http://1.2.3.4:80"],
        },
        Case {
            list: "allow",
            rule: "[2001:db8::1]/x",
            gist: "every method",
            says: &[(
                "Connection",
                "HTTPS, if the client asks the proxy for the URL. Most open a tunnel, which is \
                 refused to an address: a tcp:// rule opens it, and the proxy then reads nothing",
            )],
            covers: &[],
            leaves: &["GET https://a.test:443/x"],
        },
        Case {
            list: "allow",
            rule: "{GET} re:.*",
            gist: "every host, GET",
            says: &[
                ("Destination", "every host: the pattern matches any URL"),
                (
                    "Port",
                    "any the pattern admits: the URL names it unless it is 443",
                ),
                ("Worth a look", "matches every host"),
            ],
            covers: &["GET https://a.test:443", "GET https://b.test:9/x"],
            leaves: &["POST https://a.test:443", "GET http://a.test:80"],
        },
        Case {
            list: "deny",
            rule: "a.test",
            gist: "port 443",
            says: &[
                (
                    "Port",
                    "443. HTTP in the clear takes port 80, which is not refused here",
                ),
                ("Methods", "every method, and WebSocket"),
                ("Connection", "HTTPS and HTTP, and no raw TCP is passed on"),
            ],
            covers: &[
                "GET https://a.test:443",
                "WS https://a.test:443",
                "GET http://a.test:443",
                "tcp://a.test:443",
            ],
            leaves: &["GET http://a.test:80", "tcp://a.test:22"],
        },
        Case {
            list: "deny",
            rule: "a.test:80,443",
            gist: "ports 80 and 443",
            says: &[("Port", "80 and 443")],
            covers: &["GET http://a.test:80", "GET https://a.test:443"],
            leaves: &["GET https://a.test:8443"],
        },
        Case {
            list: "deny",
            rule: "a.test:1-65535",
            gist: "ports 1 to 65535",
            says: &[("Port", "1 to 65535")],
            covers: &["GET http://a.test:80"],
            leaves: &["GET https://b.test:443"],
        },
        Case {
            list: "deny",
            rule: "{POST} a.test:*/x",
            gist: "every port, POST",
            says: &[
                ("Destination", "a.test, at /x alone, with any query"),
                ("Port", "any"),
                ("Methods", "POST"),
                (
                    "Connection",
                    "HTTPS and HTTP. Raw TCP has no path, and is not refused",
                ),
            ],
            covers: &["POST https://a.test:443/x?y=1", "POST http://a.test:80/x"],
            leaves: &[
                "GET https://a.test:443/x",
                "POST https://a.test:443/x/y",
                "tcp://a.test:443",
            ],
        },
        Case {
            list: "deny",
            rule: "{POST} a.test",
            gist: "port 443, POST",
            says: &[("Connection", "HTTPS and HTTP, and no raw TCP is passed on")],
            covers: &["POST https://a.test:443", "tcp://a.test:443"],
            leaves: &["GET https://a.test:443"],
        },
        Case {
            list: "deny",
            rule: "a.test:*/*",
            gist: "every port",
            says: &[
                ("Destination", "a.test, at every path"),
                ("Connection", "HTTPS and HTTP, and no raw TCP is passed on"),
            ],
            covers: &["GET https://a.test:443/x", "tcp://a.test:22"],
            leaves: &["GET https://b.test:443/x"],
        },
        // A path that leads back to the top names none.
        Case {
            list: "deny",
            rule: "a.test/x/..",
            gist: "port 443",
            says: &[
                ("Destination", "a.test, at / alone, with any query"),
                ("Connection", "HTTPS and HTTP, and no raw TCP is passed on"),
            ],
            covers: &["GET https://a.test:443/", "tcp://a.test:443"],
            leaves: &["GET https://a.test:443/x"],
        },
        Case {
            list: "allow",
            rule: "a.test/x/../*",
            gist: "every method",
            says: &[("Destination", "a.test, at every path")],
            covers: &["GET https://a.test:443/y"],
            leaves: &["GET https://b.test:443/y"],
        },
        Case {
            list: "allow",
            rule: "a.test/%73ecret",
            gist: "every method",
            says: &[("Destination", "a.test, at /secret alone, with any query")],
            covers: &["GET https://a.test:443/secret?y=1"],
            leaves: &["GET https://a.test:443/secret/y"],
        },
        Case {
            list: "deny",
            rule: "http://a.test",
            gist: "port 80",
            says: &[
                ("Port", "80"),
                (
                    "Connection",
                    "HTTP, and no raw TCP is passed on. HTTPS follows the other rules",
                ),
            ],
            covers: &["GET http://a.test:80", "tcp://a.test:80"],
            leaves: &["GET https://a.test:80"],
        },
        Case {
            list: "deny",
            rule: "http://a.test/x",
            gist: "port 80",
            says: &[(
                "Connection",
                "HTTP. HTTPS and raw TCP follow the other rules",
            )],
            covers: &["GET http://a.test:80/x"],
            leaves: &["GET https://a.test:80/x", "tcp://a.test:80"],
        },
        Case {
            list: "deny",
            rule: "tcp://a.test:22",
            gist: "port 22",
            says: &[(
                "Connection",
                "HTTP, and no raw TCP is passed on. HTTPS follows the other rules",
            )],
            covers: &["GET http://a.test:22", "tcp://a.test:22"],
            leaves: &["GET https://a.test:22"],
        },
        Case {
            list: "deny",
            rule: "re:^https://a\\.test/",
            gist: "",
            says: &[
                ("Destination", "every URL the pattern matches"),
                (
                    "Connection",
                    "HTTPS and HTTP, and raw TCP where the pattern matches the address alone",
                ),
            ],
            covers: &["GET http://a.test:443/x", "tcp://a.test:443"],
            leaves: &["tcp://a.test:22"],
        },
        Case {
            list: "mute",
            rule: "a.test",
            gist: "",
            says: &[
                ("Port", "any, whichever the rule names"),
                ("Methods", "every method, and WebSocket"),
                ("Connection", "HTTPS, HTTP and raw TCP"),
            ],
            covers: &[
                "WS https://a.test:8443",
                "GET http://a.test:80",
                "tcp://a.test:22",
            ],
            leaves: &["GET https://b.a.test:443"],
        },
        // `*` among others is every method, and the one of what shows none.
        Case {
            list: "mute",
            rule: "{*,WS} a.test",
            gist: "every method, and WebSocket",
            says: &[
                ("Methods", "every method, and WebSocket"),
                ("Connection", "HTTPS, HTTP and raw TCP"),
            ],
            covers: &["WS https://a.test:443", "tcp://a.test:22"],
            leaves: &["GET https://b.a.test:443"],
        },
        Case {
            list: "mute",
            rule: "{POST} a.test",
            gist: "POST",
            says: &[
                (
                    "Methods",
                    "POST. A refusal whose method is not known stays in the log",
                ),
                (
                    "Connection",
                    "HTTPS and HTTP. A refusal of raw TCP stays in the log",
                ),
            ],
            covers: &["POST https://a.test:443", "POST http://a.test:80/x"],
            leaves: &["GET https://a.test:443", "tcp://a.test:443"],
        },
        Case {
            list: "mute",
            rule: "a.test/log",
            gist: "",
            says: &[(
                "Connection",
                "HTTPS and HTTP. A refusal of raw TCP stays in the log",
            )],
            covers: &["GET https://a.test:443/log"],
            leaves: &["GET https://a.test:443", "tcp://a.test:443"],
        },
        Case {
            list: "mute",
            rule: "re:^https://a\\.test/",
            gist: "",
            says: &[
                (
                    "Port",
                    "any the pattern admits: the URL names it unless it is 443",
                ),
                (
                    "Connection",
                    "HTTPS and HTTP, and raw TCP where the pattern matches the address alone",
                ),
            ],
            covers: &["GET http://a.test:443/x", "tcp://a.test:443"],
            leaves: &["GET https://a.test:8443/x", "tcp://a.test:22"],
        },
        // A refusal of raw TCP shows no path, and is taken for one at the top.
        Case {
            list: "mute",
            rule: "a.test/*",
            gist: "",
            says: &[
                ("Destination", "a.test, at every path"),
                ("Connection", "HTTPS, HTTP and raw TCP"),
            ],
            covers: &["GET https://a.test:443/x", "tcp://a.test:443"],
            leaves: &["tcp://b.test:443"],
        },
        Case {
            list: "mute",
            rule: "a.test/x/..",
            gist: "",
            says: &[
                ("Destination", "a.test, at / alone, with any query"),
                ("Connection", "HTTPS, HTTP and raw TCP"),
            ],
            covers: &["GET https://a.test:443/?y=1", "tcp://a.test:443"],
            leaves: &["GET https://a.test:443/x"],
        },
        Case {
            list: "mute",
            rule: "{POST} a.test/log",
            gist: "POST",
            says: &[],
            covers: &["POST http://a.test:80/log"],
            leaves: &["GET https://a.test:443/log", "tcp://a.test:443"],
        },
    ];

    #[test]
    fn a_rule_is_told_as_its_list_decides_with_it() {
        let desk = Desk::new();
        for case in CASES {
            let at = format!("{} {}", case.list, case.rule);
            let told = &desk.told("network", case.list, json!({}), &[case.rule])[0];
            assert_eq!(told["gist"], case.gist, "{at}");
            for (name, says) in case.says {
                assert_eq!(fact(told, name), Some(*says), "{at}: {told}");
            }
            for asked in case.covers {
                assert!(decides(case.list, case.rule, asked), "{at} covers {asked}");
            }
            for asked in case.leaves {
                assert!(!decides(case.list, case.rule, asked), "{at} leaves {asked}");
            }
        }
    }

    /// An `allow` that names no method covers what its reader makes of it. A `deny` is never
    /// narrowed.
    #[test]
    fn a_rule_with_no_method_is_told_for_who_reads_it() {
        let desk = Desk::new();
        desk.write_global("apps/plain.toml", "cmd = \"plain\"\n");
        for (app, methods) in [("writer", "[\"GET\", \"POST\"]"), ("all", "[\"*\"]")] {
            let text =
                format!("cmd = \"x\"\n[network]\nmode = \"deny\"\ndefault_methods = {methods}\n");
            desk.write_global(&format!("apps/{app}.toml"), &text);
        }
        for (who, methods, gist) in [
            (
                json!({}),
                "every method, but no WebSocket. An app that runs under this policy keeps to its \
                 default_methods",
                "every method",
            ),
            (
                json!({ "shared": true }),
                "the default_methods of each app, GET and HEAD unless it sets others",
                "each app's methods",
            ),
            (
                json!({ "app": "plain" }),
                "GET and HEAD, the app's default_methods",
                "GET and HEAD",
            ),
            (
                json!({ "app": "not-saved-yet" }),
                "GET and HEAD, the app's default_methods",
                "GET and HEAD",
            ),
            (
                json!({ "app": "writer" }),
                "GET and POST, the app's default_methods",
                "GET and POST",
            ),
            (
                json!({ "app": "all" }),
                "every method, but no WebSocket",
                "every method",
            ),
        ] {
            let told = &desk.told("network", "allow", who.clone(), &["a.test"])[0];
            assert_eq!(fact(told, "Methods"), Some(methods), "{who}");
            assert_eq!(told["gist"], gist, "{who}");
            for (rule, methods) in [
                ("{*} a.test", "every method, but no WebSocket"),
                ("{PUT} a.test", "PUT"),
            ] {
                let told = &desk.told("network", "allow", who.clone(), &[rule])[0];
                assert_eq!(fact(told, "Methods"), Some(methods), "{who} {rule}");
            }
            let told = &desk.told("network", "deny", who.clone(), &["a.test"])[0];
            assert_eq!(fact(told, "Methods"), Some("every method, and WebSocket"));
        }
    }

    #[test]
    fn a_group_is_told_by_the_rules_it_stands_for() {
        let desk = Desk::new();
        desk.write_global(
            "net-groups/hosts.toml",
            "entries = [\"a.test\", \"re:.*\", \"@other\"]\n",
        );
        let told = &desk.told("network", "allow", json!({}), &["@hosts", "@missing"]);
        assert_eq!(told[0]["group"], "hosts");
        assert_eq!(told[0]["gist"], "3 destinations");
        assert_eq!(told[0]["wide"], true);
        assert_eq!(told[0]["rules"][0]["rule"], "a.test");
        assert_eq!(told[0]["rules"][1]["wide"], true);
        let nested = told[0]["rules"][2]["fault"].as_str().unwrap();
        assert!(nested.contains("nested reference"), "{nested}");
        assert_eq!(told[1]["gist"], "unknown group");
        assert_eq!(told[1]["fault"], "No network group has this name.");
        let refused = &desk.told("network", "deny", json!({}), &["@hosts"])[0];
        assert_eq!(refused["wide"], false, "a refusal of every host opens none");
        assert_eq!(refused["rules"][0]["gist"], "port 443");
    }

    #[test]
    fn an_entry_that_is_no_rule_is_told_why_and_paints_nothing() {
        let desk = Desk::new();
        for list in ["allow", "deny", "mute"] {
            let told = desk.told(
                "network",
                list,
                json!({}),
                &["*", "a b", "re:(", "a\u{202e}.test"],
            );
            for told in told {
                let why = told["fault"].as_str().unwrap();
                assert!(!why.is_empty() && !why.contains('\n'), "{told}");
                assert!(!told.to_string().contains('\u{202e}'), "{told}");
            }
        }
    }

    /// The saved config decides what else is worth a look: a credential sent to the destination,
    /// and the programs it is kept to.
    #[test]
    fn a_rule_is_told_with_the_credential_and_the_programs_of_its_destination() {
        let desk = Desk::new();
        desk.write_global(
            "sbx.toml",
            "[network]\nmode = \"deny\"\n[network.reserve]\n\"b.test\" = { by = [\"git\"] }\n\
             [secret.\"a.test\"]\nfrom = \"env://TOKEN\"\nheader = \"Authorization\"\ntype = \"bearer\"\n",
        );
        let told = desk.told(
            "network",
            "allow",
            json!({}),
            &["a.test", "b.test", "c.test"],
        );
        assert_eq!(
            fact(&told[0], "Worth a look"),
            Some("widens what an injected credential can do")
        );
        assert_eq!(fact(&told[1], "Worth a look"), Some("only for git"));
        assert_eq!(fact(&told[2], "Worth a look"), None);
    }
}

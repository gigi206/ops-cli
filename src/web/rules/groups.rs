//! What one entry of a network group stands for.
//!
//! The list that names a group decides what becomes of its entries, and no two kinds of list read
//! one alike. What is told here is what an entry names, and where a list sets that aside; the line
//! of the group in the list tells the rest, with the connections each entry opens or closes there.

use serde::Deserialize;
use serde_json::Value as Json;

use super::network::{at_ports, destination, port, ports_of, verbs_named};
use super::{fault, row, sentence};
use crate::allowlist::{Layer, Methods, Ports, RuleKind};
use crate::config;

/// The entries of one group to describe.
#[derive(Deserialize)]
pub(in crate::web) struct Listed {
    rules: Vec<String>,
}

/// Describe each entry of a group, in the order given.
pub(super) fn describe(args: &Listed) -> Vec<Json> {
    args.rules.iter().map(|text| entry(text)).collect()
}

/// One entry: where it leads, and by which ports and methods.
fn entry(text: &str) -> Json {
    let rule = match config::group_rule(text) {
        Ok(rule) => rule,
        Err(why) => return fault(text, "not a rule", &why),
    };
    let every_host = rule.opens_every_host();
    let mut facts = vec![
        ("Destination", destination(&rule, every_host)),
        ("Port", ports(&rule.kind)),
    ];
    let mut words: Vec<String> = Vec::new();
    if every_host {
        words.push("every host".into());
    }
    words.extend(at_ports(&rule.kind));
    if rule.layer != Layer::L4 {
        facts.push(("Methods", methods(&rule.methods)));
        if let Methods::Only(named) = &rule.methods {
            words.push(sentence(&verbs_named(named)));
        }
    }
    row(text, &words.join(", "), false, &facts)
}

/// The ports an entry names, which a list of what is kept out of the log does not hold to, unless a
/// pattern does.
fn ports(kind: &RuleKind) -> String {
    let named = port(kind);
    match ports_of(kind) {
        Some(Ports::Any) | None => named,
        _ => format!("{named}. A list of what is kept out of the log covers every port"),
    }
}

/// The methods an entry names. A list that names the group gives its own to one that names none,
/// and an allowed list alone opens no WebSocket by a `{*}`.
fn methods(methods: &Methods) -> String {
    match methods {
        Methods::Unspecified => "none named, so the list that names the group decides".into(),
        Methods::Any => "every method, and WebSocket except in an allowed list".into(),
        Methods::Only(named) => sentence(&verbs_named(named)),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::super::api::tests::Desk;
    use super::super::tests::fact;
    use super::*;
    use crate::allowlist::{Decision, EgressPolicy};

    /// Whether `entry` decides a request over HTTPS, in an allowed list and in a refused one.
    fn decides(entry: &str, method: &str, host: &str, port: u16) -> (bool, bool) {
        let rule = config::group_rule(entry).unwrap();
        let allowed = EgressPolicy::new(vec![rule.clone()], vec![]);
        let refused = EgressPolicy::new(vec![], vec![rule]);
        (
            matches!(
                allowed.explain(host, port, "/", method),
                Decision::AllowedBy(_)
            ),
            matches!(
                refused.explain(host, port, "/", method),
                Decision::DeniedBy(_)
            ),
        )
    }

    #[test]
    fn a_group_entry_is_told_by_what_every_list_reads_in_it() {
        let desk = Desk::new();
        for (entry, gist, destination, port, methods) in [
            (
                "a.test",
                "port 443",
                "a.test, without its subdomains",
                "443",
                Some("none named, so the list that names the group decides"),
            ),
            (
                "{GET} *.a.test:80,443",
                "ports 80 and 443, GET",
                "a.test and every name under it",
                "80 and 443",
                Some("GET"),
            ),
            (
                "{*} a.test:*",
                "every port",
                "a.test, without its subdomains",
                "any",
                Some("every method, and WebSocket except in an allowed list"),
            ),
            (
                "tcp://a.test:5432",
                "port 5432",
                "a.test, without its subdomains",
                "5432",
                None,
            ),
            (
                "re:.*",
                "every host",
                "every host: the pattern matches any URL",
                "any the pattern admits: the URL names it unless it is 443",
                Some("none named, so the list that names the group decides"),
            ),
        ] {
            let told = &desk.told("groups", "entries", json!({}), &[entry])[0];
            assert_eq!(told["gist"], gist, "{entry}");
            assert_eq!(
                told["wide"], false,
                "{entry}: a list opens it, not the group"
            );
            assert_eq!(fact(told, "Destination"), Some(destination), "{entry}");
            let says = fact(told, "Port").unwrap();
            let kept =
                says.strip_suffix(". A list of what is kept out of the log covers every port");
            assert_eq!(kept.unwrap_or(says), port, "{entry}");
            // Held to a list of what is kept out of the log, which reads no port but any, or the
            // ones of a pattern.
            let as_named = port == "any" || entry.starts_with("re:");
            assert_eq!(kept.is_none(), as_named, "{entry}");
            let mute = vec![config::group_rule(entry).unwrap()];
            let policy = EgressPolicy::new(vec![], vec![]).with_mute(mute);
            assert!(policy.muted("a.test", 9, Some("/"), Some("GET")), "{entry}");
            assert_eq!(fact(told, "Methods"), methods, "{entry}");
        }
        let both = (true, true);
        assert_eq!(
            decides("{GET} *.a.test:80,443", "GET", "b.a.test", 80),
            both
        );
        assert_eq!(
            decides("{GET} *.a.test:80,443", "POST", "a.test", 443),
            (false, false)
        );
        assert_eq!(decides("{*} a.test:*", "PUT", "a.test", 9), both);
        assert_eq!(decides("{*} a.test:*", "WS", "a.test", 9), (false, true));
    }

    #[test]
    fn an_entry_a_group_cannot_hold_is_told_why_and_paints_nothing() {
        let desk = Desk::new();
        let entries = ["@other", "*", "a b", "a\u{202e}.test"];
        for told in desk.told("groups", "entries", json!({}), &entries) {
            assert_eq!(told["gist"], "not a rule", "{told}");
            assert!(!told["fault"].as_str().unwrap().is_empty(), "{told}");
            assert!(!told.to_string().contains('\u{202e}'), "{told}");
        }
    }
}

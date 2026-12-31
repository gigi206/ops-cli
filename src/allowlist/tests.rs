use super::*;

fn rule(s: &str) -> Rule {
    classify(s).unwrap_or_else(|e| panic!("classify({s:?}) failed: {e}"))
}

/// A deny rule refuses a WebSocket like it refuses anything else.
///
/// The `WS` opt-in exists so an *allowance* cannot hand out a capability nobody asked for. It
/// was asked of deny rules too, where it does the opposite: it narrowed every deny an operator
/// can write against the one capability the tunnel calls distinct, unredactable and
/// bidirectional. And the cage chooses which question is asked — `tunnel.rs` reads the verb as
/// `WS` precisely because the request carried the upgrade headers the cage put there — so the
/// verb that dodged the deny list was the caller's to pick.
#[test]
fn a_deny_refuses_a_websocket_however_the_deny_is_spelled() {
    for spelling in [
        "evil.com",
        "evil.com:*",
        "{*} evil.com",
        "{GET,WS} evil.com",
    ] {
        let p = EgressPolicy::new(vec![rule("{*,WS} evil.com")], vec![rule(spelling)]);
        assert!(
            matches!(
                p.explain("evil.com", 443, "/ws", "WS"),
                Decision::DeniedBy(_)
            ),
            "`deny {spelling}` did not refuse a WebSocket"
        );
    }
    // A deny the operator scoped to particular verbs stays scoped — `{GET}` denies GET, and a
    // WebSocket is not a GET. Breadth is for the deny that names no verbs; this is the other
    // half of the same rule, and getting it wrong in this direction would make every
    // method-scoped deny secretly total.
    let scoped = EgressPolicy::new(vec![rule("{*,WS} evil.com")], vec![rule("{GET} evil.com")]);
    assert!(
        matches!(
            scoped.explain("evil.com", 443, "/ws", "WS"),
            Decision::AllowedBy(_)
        ),
        "a `{{GET}}`-scoped deny must not reach a WebSocket"
    );
    assert!(
        matches!(
            scoped.explain("evil.com", 443, "/ws", "GET"),
            Decision::DeniedBy(_)
        ),
        "...while still denying the verb it names"
    );
    // The path-scoped case, which is the one an operator reaches for: the host is granted WS,
    // one path is carved out, and the carve-out has to hold for a WS as it does for a GET.
    let p = EgressPolicy::new(
        vec![rule("{*,WS} api.example.com")],
        vec![rule("api.example.com/admin/*")],
    );
    assert!(
        matches!(
            p.explain("api.example.com", 443, "/admin/x", "GET"),
            Decision::DeniedBy(_)
        ),
        "the control: a GET to the denied path is refused"
    );
    assert!(
        matches!(
            p.explain("api.example.com", 443, "/admin/x", "WS"),
            Decision::DeniedBy(_)
        ),
        "a WebSocket reached a path the operator denied"
    );
    // And the grant still works where nothing denies it, so this did not just refuse everything.
    assert!(
        matches!(
            p.explain("api.example.com", 443, "/feed", "WS"),
            Decision::AllowedBy(_)
        ),
        "the `{{WS}}` grant must still open a WebSocket off the denied path"
    );
}

/// The `{WS}` grant is the only thing that opens a WebSocket, in **every** posture.
///
/// The opt-in is a statement about the capability, not about deny-by-default. Reaching the
/// default action, a denylist granted a WebSocket to every host with no rule naming one, and
/// `ask` parked a WebSocket to an explicitly denied host for a person to answer — where
/// `DefaultAction::Ask` promises deny rules still auto-fail.
#[test]
fn no_posture_opens_a_websocket_without_a_rule_naming_it() {
    for action in [
        DefaultAction::Allow,
        DefaultAction::Ask,
        DefaultAction::Deny,
    ] {
        let bare = EgressPolicy::new(vec![], vec![]).with_default(action);
        assert!(
            matches!(
                bare.explain("anywhere.example", 443, "/ws", "WS"),
                Decision::DeniedDefault
            ),
            "{action:?} opened a WebSocket with no rule naming one"
        );
        let denied = EgressPolicy::new(vec![], vec![rule("evil.com:*")]).with_default(action);
        assert!(
            !matches!(
                denied.explain("evil.com", 443, "/ws", "WS"),
                Decision::AllowedDefault | Decision::Ask
            ),
            "{action:?} let a WebSocket to an explicitly denied host through"
        );
    }
    // An ordinary verb still follows its posture — this narrowed `WS`, nothing else.
    let open = EgressPolicy::new(vec![], vec![]).with_default(DefaultAction::Allow);
    assert!(matches!(
        open.explain("anywhere.example", 443, "/", "GET"),
        Decision::AllowedDefault
    ));
}

/// A policy carrying every setting a layer can set, for the comparison below to have something
/// to give up. Each value differs from the neutral one, which is the only property that matters
/// here: `pool` and `ca_roots` are `true` unset, so they are set `false`.
fn every_setting() -> EgressPolicy {
    use std::time::Duration;
    EgressPolicy::new(Vec::new(), Vec::new())
        .with_mute(vec![rule("telemetry.example.com")])
        .with_http2(vec![
            Http2Host::parse("grpc.example.com").expect("a plain host parses"),
        ])
        .with_dns_cache_ttl(Some(Duration::from_secs(300)))
        .with_pool(false)
        .with_idle_timeout(Some(Duration::from_secs(45)))
        .with_max_connections(Some(128))
        .with_body_max(Some(64 * 1024 * 1024))
        .with_ca_roots(false)
        .with_capture(crate::sandbox::control::CaptureLevel::Bodies, Some(32))
        .with_websocket_secret(WebsocketSecret::Block)
        .with_shared_credential(vec![vec!["a.example.com".into(), "b.example.com".into()]])
        .with_ask_timeout(Some(Duration::from_secs(90)))
        .with_ask_notice(false)
}

/// What a layer gives up by declaring a `[network]` table: everything the layer below carried,
/// because the table rebuilds the policy instead of amending it.
///
/// The expectation is a **literal list in the config file's own order**, never re-derived from
/// the policy the test just built — a table that computes its own answer agrees with any
/// implementation, including one that forgot a field. The neutral child is the case that
/// matters, because `sbx net allow --local` writes exactly that: a table of one rule.
#[test]
fn a_table_gives_up_every_setting_the_layer_below_carried() {
    let parent = every_setting().with_default(DefaultAction::Ask);
    let one_rule =
        |action| EgressPolicy::new(vec![rule("example.com")], Vec::new()).with_default(action);
    assert_eq!(
        one_rule(DefaultAction::Ask).settings_dropped_from(&parent),
        vec![
            "mute",
            "shared_credential",
            "http2",
            "dns_cache_ttl",
            "pool",
            "idle_timeout",
            "max_connections",
            "body_max_mb",
            "ca_roots",
            "capture",
            "websocket_secret",
            "ask_timeout",
            "ask_notice",
        ],
        "a table of one rule keeps none of the settings under it"
    );

    // The same table under a mode of its own gives up the same settings *except* the two that
    // belong to the parked wait: leaving `ask` is not dropping them, and the layer is already
    // told so wherever it declared one. Naming them here would contradict that line.
    assert_eq!(
        one_rule(DefaultAction::Deny).settings_dropped_from(&parent),
        vec![
            "mute",
            "shared_credential",
            "http2",
            "dns_cache_ttl",
            "pool",
            "idle_timeout",
            "max_connections",
            "body_max_mb",
            "ca_roots",
            "capture",
            "websocket_secret",
        ],
        "the `ask` settings are the mode's, not this table's to keep"
    );
}

/// The two ways a layer gives up nothing, which is what keeps the warning off the common case:
/// re-declaring the same value, and replacing one in the open. Both are compared by **effect**,
/// so neither depends on which keys the layer happened to write.
#[test]
fn re_declaring_or_replacing_a_setting_gives_nothing_up() {
    let parent = every_setting();
    assert!(
        parent.settings_dropped_from(&parent).is_empty(),
        "a layer that carries the same settings gives none of them up"
    );

    let replaced = every_setting()
        .with_capture(crate::sandbox::control::CaptureLevel::Headers, None)
        .with_max_connections(Some(8));
    assert!(
        replaced.settings_dropped_from(&parent).is_empty(),
        "a setting declared with a different value was replaced in the open, not dropped"
    );

    // And a neutral parent has nothing to give up, whatever this layer declares — the global
    // layer's own case, where `parent` is the built-in default.
    assert!(
        every_setting()
            .settings_dropped_from(&EgressPolicy::new(Vec::new(), Vec::new()))
            .is_empty(),
        "nothing was carried below, so nothing is given up"
    );
}

/// The separator rule of `*.domain`, on the shape that decides it rather than on a policy.
///
/// Every expectation is a **literal**, never re-derived from a `".{domain}"` the code could
/// build the same wrong way: a table that computes its own answer agrees with any
/// implementation, including a broken one. The entries are the ones where a suffix test can go
/// wrong: the apex itself, a real subdomain, a name that merely *ends* with the domain, a
/// domain that appears in the middle, an empty side, and a leading dot.
#[test]
fn a_wildcard_domain_matches_its_apex_and_below_but_never_a_bare_suffix() {
    for (domain, host, expected) in [
        ("example.com", "example.com", true),
        ("example.com", "a.example.com", true),
        ("example.com", "a.b.example.com", true),
        ("example.com", "xexample.com", false),
        ("example.com", "example.com.evil.net", false),
        ("example.com", "a.example.com.evil.net", false),
        ("example.com", ".example.com", true),
        ("example.com", "", false),
        ("example.com", "com", false),
        ("", "example.com", false),
        ("", "", true),
        (".example.com", "a.example.com", false),
        (".example.com", "a..example.com", true),
    ] {
        assert_eq!(
            apex_or_subdomain(domain, host),
            expected,
            "`*.{domain}` against `{host}`"
        );
    }
}

#[test]
fn the_default_policy_is_the_constructor_and_keeps_connection_reuse() {
    // The regression this replaced a `derive(Default)` for: a derived default fills each field
    // with its *type's* default, so `pool` came out `false` while `new` sets it `true`. It was
    // invisible while the built-in posture was `shared` (this policy was never the one a launch
    // used); the day the default posture became an allowlist, every unconfigured cage lost
    // connection reuse and paid a fresh upstream handshake per request, silently.
    assert_eq!(
        EgressPolicy::default(),
        EgressPolicy::new(Vec::new(), Vec::new())
    );
    assert!(
        EgressPolicy::default().pool(),
        "an unconfigured cage keeps connection reuse"
    );
    // And the posture a config-less launch resolves to carries it too, which is the path that
    // actually broke.
    match crate::config::NetworkPolicy::default() {
        crate::config::NetworkPolicy::Allowlist(p) => assert!(p.pool()),
        other => panic!("the built-in posture is a filtering one: {other:?}"),
    }
}

/// An allow-only policy (no deny rules), for the single-list matching tests.
fn allow(entries: &[&str]) -> EgressPolicy {
    EgressPolicy::new(entries.iter().map(|s| rule(s)).collect(), vec![])
}

#[test]
fn rule_equality_ignores_group_provenance() {
    // A rule's identity is its match (kind/methods/layer), not which `[network.groups]` group it was
    // expanded from — so a `group` tag never affects equality (and thus never affects dedup or an
    // `EgressPolicy` comparison). This is the load-bearing property that lets provenance travel
    // on the rule without disturbing matching.
    let a = rule("github.com");
    let mut tagged = rule("github.com");
    tagged.group = Some("gh".into());
    assert_eq!(a, tagged, "group provenance must not affect rule equality");
    assert_eq!(
        EgressPolicy::new(vec![a], vec![]),
        EgressPolicy::new(vec![tagged], vec![]),
        "a policy comparison must be unaffected by a rule's group tag"
    );
}

#[test]
fn classifies_each_granularity() {
    assert_eq!(
        rule("1.2.3.4").kind,
        RuleKind::Ip("1.2.3.4".parse().unwrap(), Ports::default())
    );
    assert_eq!(
        rule("::1").kind,
        RuleKind::Ip("::1".parse().unwrap(), Ports::default())
    );
    assert_eq!(
        rule("github.com").kind,
        RuleKind::Host("github.com".into(), Ports::default())
    );
    assert_eq!(
        rule("*.nixos.org").kind,
        RuleKind::Subdomain("nixos.org".into(), Ports::default())
    );
    // a `/` makes it a path rule; a bare host defaults to the HTTPS port {443}
    assert_eq!(
        rule("example.com/exact/path").kind,
        RuleKind::Url {
            host: "example.com".into(),
            ports: Ports::default(),
            path: "/exact/path".into(),
            subtree: false,
        }
    );
    // a trailing /* marks a subtree rule
    assert_eq!(
        rule("example.com/area/*").kind,
        RuleKind::Url {
            host: "example.com".into(),
            ports: Ports::default(),
            path: "/area/*".into(),
            subtree: true,
        }
    );
}

#[test]
fn a_path_rule_carries_the_same_port_syntax_as_a_host() {
    // a bare `host/` is the root path on the default HTTPS port {443}
    assert_eq!(
        rule("example.com/").kind,
        RuleKind::Url {
            host: "example.com".into(),
            ports: Ports::default(),
            path: "/".into(),
            subtree: false,
        }
    );
    // an explicit single port pins exactly that port for the path
    assert_eq!(
        rule("example.com:8443/x").kind,
        RuleKind::Url {
            host: "example.com".into(),
            ports: Ports::Ranges(vec![(8443, 8443)]),
            path: "/x".into(),
            subtree: false,
        }
    );
    // `:*` opens the path on any port; a list/range works too
    assert_eq!(
        rule("example.com:*/admin").kind,
        RuleKind::Url {
            host: "example.com".into(),
            ports: Ports::Any,
            path: "/admin".into(),
            subtree: false,
        }
    );
    // an IPv6 host with a port and a path
    assert_eq!(
        rule("[::1]:8080/admin").kind,
        RuleKind::Url {
            host: "::1".into(),
            ports: Ports::Ranges(vec![(8080, 8080)]),
            path: "/admin".into(),
            subtree: false,
        }
    );
}

#[test]
fn a_scheme_selects_the_enforcement_layer() {
    // `https://` (and a bare host) is inspected L7; `tcp://` is raw L4. The scheme selects only
    // the layer, never a port — so `https://h` and bare `h` are the same rule.
    assert_eq!(rule("https://example.com"), rule("example.com"));
    assert_eq!(rule("example.com").layer, Layer::L7);
    assert_eq!(rule("https://example.com:8443/x").layer, Layer::L7);
    assert_eq!(
        rule("tcp://ssh.example.com:22").kind,
        RuleKind::Host("ssh.example.com".into(), Ports::Ranges(vec![(22, 22)]))
    );
    assert_eq!(rule("tcp://ssh.example.com:22").layer, Layer::L4);
    // `tcp://` works on the IP and subdomain host kinds too.
    assert_eq!(
        rule("tcp://1.2.3.4:5432").kind,
        RuleKind::Ip(
            "1.2.3.4".parse().unwrap(),
            Ports::Ranges(vec![(5432, 5432)])
        )
    );
    assert_eq!(rule("tcp://1.2.3.4:5432").layer, Layer::L4);
    assert_eq!(rule("tcp://*.corp:22").layer, Layer::L4);
    assert!(matches!(
        rule("tcp://*.corp:22").kind,
        RuleKind::Subdomain(..)
    ));
}

/// A path rule may not carry a delimiter the matcher cuts away on both sides.
///
/// An encoded separator is refused for the same reason a query, a fragment and `;parameters` are.
///
/// `canonical_segments` decodes before it splits, on the rule's path as on the request's, so
/// `host/a%2fb` matched `/a/b` and printed back as `a%2fb`: one segment to read, two to match. The
/// four other spellings of "this rule matches wider than it reads" were already errors their author
/// is shown; this one was accepted. Decoding itself stays legal — it is the contract, and `%73` is
/// just a letter.
#[test]
fn a_path_rule_may_not_carry_an_encoded_separator() {
    for entry in ["api.test/a%2fb", "api.test/a%2Fb"] {
        let e = classify(entry).unwrap_err();
        assert!(
            e.contains("encoded `/`") && e.contains("`/a/b`"),
            "the refusal names the encoding and the path really opened: {e}"
        );
    }
    // An encoded character that is not a separator changes no shape and stays admitted, as does a
    // double-encoded slash, which decodes to a literal `%2f` inside one segment.
    assert!(classify("api.test/%73ecret").is_ok());
    assert!(classify("api.test/a%252fb").is_ok());
}

/// An encoded `;` is cut like the delimiter it decodes to, on the rule's path as on the request's,
/// so a rule carrying one matches the path around it: `host/a%3Bb/c` opened `/a/c`. Refused like the
/// encoded separator, naming the path really opened. An encoded `#` is not cut, but names a `#`
/// inside a segment, which a path rule takes in no spelling: refused too, pointing at `re:`. A
/// double-encoded delimiter decodes to a literal `%23` or `%3B` inside one segment and stays
/// admitted.
#[test]
fn a_path_rule_may_not_carry_an_encoded_fragment_or_parameter_delimiter() {
    for entry in ["api.test/a%3Bb/c", "api.test/a%3bb/c"] {
        let e = classify(entry).unwrap_err();
        assert!(
            e.contains("encoded `;`") && e.contains("`/a/c`"),
            "the refusal names the encoding and the path really opened: {e}"
        );
    }
    let e = classify("api.test/a%23b").unwrap_err();
    assert!(
        e.contains("encoded `#`") && e.contains("re:"),
        "the refusal names the encoding and the way to name such a path: {e}"
    );
    assert!(classify("api.test/a%2523b").is_ok());
    assert!(classify("api.test/a%253Bb").is_ok());
}

/// A segment that decodes to `.` or `..` is resolved like the dots it spells, so a rule carrying
/// one written encoded matches another path than the one it reads as: `host/a/%2e%2e/b` opened
/// `/b` and printed back as a segment of its own. Refused, naming the path really opened. Dots
/// written plainly say what they do and stay admitted, as does an encoded dot inside a longer
/// segment, which resolves nothing.
#[test]
fn a_path_rule_may_not_carry_an_encoded_dot_segment() {
    for (entry, opened) in [
        ("api.test/a/%2e%2e/b", "`/b`"),
        ("api.test/a/%2E%2E/b", "`/b`"),
        ("api.test/a/.%2e/b", "`/b`"),
        ("api.test/a/%2e/b", "`/a/b`"),
    ] {
        let e = classify(entry).unwrap_err();
        assert!(
            e.contains("encoded `.` or `..`") && e.contains(opened),
            "the refusal names the encoding and the path really opened: {e}"
        );
    }
    for admitted in [
        "api.test/a/../b",
        "api.test/a/./b",
        "api.test/a%2eb",
        "api.test/%2e%2ex",
    ] {
        assert!(classify(admitted).is_ok(), "{admitted}");
    }
}

/// A rule's port is written in ASCII digits, as a request's must be: `u16::from_str` takes a sign,
/// so `host:+80` and `host:80-+90` were accepted and printed back without it, while a request
/// carrying `:+80` is refused.
#[test]
fn a_rule_port_written_with_a_sign_is_refused() {
    for entry in [
        "files.test:+80",
        "files.test:80-+90",
        "files.test:+80-90",
        "tcp://db.test:+22",
    ] {
        let e = classify(entry).unwrap_err();
        assert!(e.contains("invalid port"), "{entry}: {e}");
    }
    assert!(classify("files.test:80-90").is_ok());
    assert!(classify("files.test:080").is_ok());
}

/// `canonical_segments` strips a `#fragment` and a segment's `;parameters` from a request's path,
/// and from the rule's path with it, so a rule written with either matches the bare path while
/// displaying a form that names something narrower — the operator reads a rule for one resource
/// and has opened the whole of it. A query is refused for that reason already; these two are the
/// same widening and are refused the same way, with the same pointer at `re:`.
#[test]
fn a_path_rule_may_not_carry_a_fragment_or_segment_parameters() {
    let fragment = classify("api.test/exec#debug").unwrap_err();
    assert!(
        fragment.contains("fragment") && fragment.contains("re:"),
        "the refusal names what was written and what to use instead: {fragment}"
    );
    let params = classify("api.test/exec;v=2").unwrap_err();
    assert!(
        params.contains("parameters") && params.contains("re:"),
        "the refusal names what was written and what to use instead: {params}"
    );
    // And each of the three names the path the rule would really have opened, which is not the
    // text before the delimiter: parameters are cut per segment, so the segments after them stay,
    // and a fragment or a query is cut before `.`/`..` are resolved. A refusal naming the raw text
    // sends its author to a path the rule does not match.
    let inner = classify("api.test/a/b;x/c").unwrap_err();
    assert!(
        inner.contains("`/a/b/c`") && !inner.contains("`/a/b`"),
        "the parameters refusal names the path the rule would have opened: {inner}"
    );
    let dots = classify("api.test/a/../b#f").unwrap_err();
    assert!(
        dots.contains("`/b`") && !dots.contains("`/a/../b`"),
        "and so does the fragment refusal: {dots}"
    );
    let query = classify("api.test/a/../b?q=1").unwrap_err();
    assert!(
        query.contains("`/b`") && !query.contains("`/a/../b`"),
        "and the query refusal: {query}"
    );
    // The plain rule those two were trying to narrow stays accepted, and still matches the
    // resource with any query, fragment or parameters attached.
    let a = allow(&["api.test/exec"]);
    assert!(a.permits("api.test", 443, "/exec"));
    assert!(a.permits("api.test", 443, "/exec?a=1"));
}

/// The path a path-rule refusal names is written out. The entry itself cannot carry a control
/// character past `reject_control_bytes`, but the path it opens is read back from the
/// canonicalization, which decodes it: `%0a` there is a line break, and `%1b` an escape. A
/// listing quotes the refusal with its line breaks kept (`sbx net groups`), so a decoded one
/// would start a line of its own. One row per refusal that names the opened path.
#[test]
fn the_path_a_path_rule_refusal_opens_is_written_out() {
    let forged = "api.test/a%0asbx:%20note:%20forged%1b[31m";
    let shown = "`/a\\x0asbx: note: forged\\x1b[31m";
    let rows = [
        ("writes a query string", format!("{forged}?q=1")),
        ("writes a fragment", format!("{forged}#f")),
        ("writes `;parameters`", format!("{forged};x")),
        ("writes an encoded `/`", format!("{forged}%2fb")),
        ("writes an encoded `;`", format!("{forged}%3bx")),
        (
            "writes an encoded `.` or `..` segment",
            format!("{forged}/%2e"),
        ),
    ];
    let failed: Vec<_> = rows
        .iter()
        .map(|(phrase, entry)| (phrase, classify(entry)))
        .filter(|(phrase, refusal)| {
            refusal.as_ref().err().is_none_or(|msg| {
                !msg.contains(*phrase)
                    || !msg.contains(shown)
                    || msg.contains('\n')
                    || msg.contains('\u{1b}')
            })
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn rejects_an_unsupported_or_misplaced_scheme() {
    // An arbitrary scheme is rejected with a pointer at the supported schemes rather than
    // mis-reading it as a host. `http://` and `https://`/`tcp://` are handled; `ssh`/`udp` are
    // not, so they land here.
    for bad in ["ssh://host:22", "udp://host:53"] {
        let err = classify(bad).unwrap_err();
        assert!(
            err.contains("not supported in a rule") && err.contains("tcp://"),
            "{bad:?} should be rejected with a layer pointer, got: {err}"
        );
    }
}

#[test]
fn an_http_scheme_selects_the_cleartext_layer() {
    // `http://` is inspected-cleartext (L7Clear), defaulting to port 80 — distinct from the
    // bare/`https://` inspected-over-TLS default (443). It keeps the full HTTP vocabulary
    // (method prefix, path), unlike a raw `tcp://` rule.
    let r = rule("http://example.com");
    assert_eq!(r.layer, Layer::L7Clear);
    assert_eq!(
        r.kind,
        RuleKind::Host("example.com".into(), Ports::Ranges(vec![(80, 80)]))
    );
    // A bare `http://host` (port 80) is NOT the same rule as the bare/`https://` host (port 443).
    assert_ne!(rule("http://example.com"), rule("example.com"));
    // An explicit `:port` overrides the scheme default; a path and a method prefix are allowed.
    assert_eq!(
        rule("http://example.com:8080").kind,
        RuleKind::Host("example.com".into(), Ports::Ranges(vec![(8080, 8080)]))
    );
    assert_eq!(
        rule("{POST} http://api.example.com/v1").layer,
        Layer::L7Clear
    );
    assert!(matches!(
        rule("http://api.example.com/v1").kind,
        RuleKind::Url { .. }
    ));
    // The port-80 default renders compact (`:80` omitted), and every form round-trips through
    // classify back to itself.
    assert_eq!(rule("http://example.com").to_string(), "http://example.com");
    for entry in [
        "http://example.com",
        "http://example.com:8080",
        "http://[::1]:8080/admin",
        "{POST} http://api.example.com/v1",
    ] {
        assert_eq!(
            rule(entry).to_string(),
            entry,
            "http:// rule should round-trip through classify → Display"
        );
    }
}

#[test]
fn explain_clear_opens_only_on_an_explicit_http_rule() {
    // Cleartext is strictly opt-in: only an `http://` allow rule permits it. A bare/`https://`
    // allow (the inspected-over-TLS layer) does NOT open the same host in the clear.
    let tls_only = allow(&["example.com"]);
    assert!(matches!(
        tls_only.explain_clear("example.com", 80, "/", "GET"),
        Decision::DeniedDefault
    ));
    // An explicit `http://` allow permits the cleartext request.
    let clear = allow(&["http://example.com"]);
    assert!(matches!(
        clear.explain_clear("example.com", 80, "/", "GET"),
        Decision::AllowedBy(_)
    ));
    // The same `http://` allow does not open a different host, nor a different port than 80.
    assert!(matches!(
        clear.explain_clear("other.com", 80, "/", "GET"),
        Decision::DeniedDefault
    ));
    assert!(matches!(
        clear.explain_clear("example.com", 8080, "/", "GET"),
        Decision::DeniedDefault
    ));
}

#[test]
fn a_websocket_pseudo_verb_needs_an_explicit_ws_grant() {
    // WS is a distinct capability: neither an unrestricted `{*}` nor a bare rule grants it — only
    // a rule that names `WS`. A method-restricted HTTP rule never opens a WebSocket either.
    let any = allow(&["{*} example.com"]);
    assert!(matches!(
        any.explain("example.com", 443, "/", "GET"),
        Decision::AllowedBy(_)
    ));
    assert!(
        matches!(
            any.explain("example.com", 443, "/", "WS"),
            Decision::DeniedDefault
        ),
        "`{{*}}` must not grant WS"
    );

    let bare = allow(&["example.com"]);
    assert!(
        matches!(
            bare.explain("example.com", 443, "/", "WS"),
            Decision::DeniedDefault
        ),
        "a bare rule must not grant WS"
    );

    let get = allow(&["{GET} example.com"]);
    assert!(
        matches!(
            get.explain("example.com", 443, "/", "WS"),
            Decision::DeniedDefault
        ),
        "`{{GET}}` must not grant WS"
    );

    // An explicit `{WS}` grants the upgrade — but not an HTTP GET (a different capability).
    let ws = allow(&["{WS} example.com"]);
    assert!(matches!(
        ws.explain("example.com", 443, "/", "WS"),
        Decision::AllowedBy(_)
    ));
    assert!(
        matches!(
            ws.explain("example.com", 443, "/", "GET"),
            Decision::DeniedDefault
        ),
        "`{{WS}}` alone does not grant an HTTP GET"
    );

    // `{GET,WS}` grants both explicitly.
    let both = allow(&["{GET,WS} example.com"]);
    assert!(matches!(
        both.explain("example.com", 443, "/", "GET"),
        Decision::AllowedBy(_)
    ));
    assert!(matches!(
        both.explain("example.com", 443, "/", "WS"),
        Decision::AllowedBy(_)
    ));
}

#[test]
fn a_star_ws_prefix_grants_every_http_verb_and_the_websocket() {
    // `{*,WS}` is the ergonomic "all HTTP methods AND WebSocket" — a `*` inside the set means
    // every verb, and the explicit `WS` adds the upgrade. It round-trips through classify/render.
    let r = classify("{*,WS} example.com").unwrap();
    assert_eq!(
        r.to_string(),
        "{*,WS} https://example.com",
        "the `*,WS` set round-trips through classify/render"
    );

    let p = allow(&["{*,WS} example.com"]);
    for verb in ["GET", "POST", "PUT", "DELETE", "PATCH", "PROPFIND"] {
        assert!(
            matches!(
                p.explain("example.com", 443, "/", verb),
                Decision::AllowedBy(_)
            ),
            "`{{*,WS}}` admits every HTTP verb, including {verb}"
        );
    }
    assert!(
        matches!(
            p.explain("example.com", 443, "/", "WS"),
            Decision::AllowedBy(_)
        ),
        "`{{*,WS}}` admits the WebSocket upgrade"
    );

    // The distinction stays sharp: a `*` alone (`{*}`) is all-HTTP but NOT WS; only the explicit
    // `WS` token opens the upgrade — so `{*,WS}` and two rules `{*}` + `{WS}` are equivalent.
    assert!(matches!(
        allow(&["{*} example.com"]).explain("example.com", 443, "/", "WS"),
        Decision::DeniedDefault
    ));

    // A bogus token beside `*` is still rejected (fail-closed).
    assert!(
        classify("{*,ws} example.com").is_err(),
        "lowercase verb rejected"
    );
}

#[test]
fn explain_clear_never_consults_the_default_action() {
    // The opt-in property mirrors the L4 splice: even a denylist (`Allow`-by-default) or an
    // `ask` posture does NOT auto-open a cleartext request — only an explicit `http://` allow
    // does. So a host nothing named in the clear is DeniedDefault under every default action.
    for action in [
        DefaultAction::Allow,
        DefaultAction::Ask,
        DefaultAction::Deny,
    ] {
        let p = EgressPolicy::new(vec![], vec![]).with_default(action);
        assert!(
            matches!(
                p.explain_clear("anything.example", 80, "/", "GET"),
                Decision::DeniedDefault
            ),
            "cleartext must not be opened by the {action:?} default action"
        );
    }
}

#[test]
fn explain_clear_deny_wins_layer_agnostically() {
    // Deny wins across every layer (matched by kind), like the splice suppression: an inspected
    // (bare) deny on the cleartext port, and an `http://` deny, both block a matching `http://`
    // allow.
    let p = EgressPolicy::new(
        vec![rule("http://evil.com")],
        vec![rule("evil.com:80")], // a bare (inspected) deny naming the cleartext port
    );
    assert!(matches!(
        p.explain_clear("evil.com", 80, "/", "GET"),
        Decision::DeniedBy(_)
    ));
    // But a deny scoped to the wrong port (the bare 443 default) does NOT block port 80 — the
    // same consequence the splice documents: use a port-agnostic or `:80` deny to block a host.
    let q = EgressPolicy::new(vec![rule("http://evil.com")], vec![rule("evil.com")]);
    assert!(matches!(
        q.explain_clear("evil.com", 80, "/", "GET"),
        Decision::AllowedBy(_)
    ));
}

/// A **cleartext** deny refuses a WebSocket like it refuses anything else.
///
/// The plaintext plane read its deny list through the allow side's `WS` opt-in, which inverts
/// what that opt-in is for: it exists so an *allowance* cannot hand out a capability nobody
/// asked for, and asking it of a deny narrows every deny an operator can write — a bare
/// `deny host`, a `deny host:*`, an `http://` deny and an explicit `{*}` deny all failed to
/// reach a WebSocket, which a `{WS} http://host` allow then admitted. The inspected plane
/// already answers the deny question broadly; this pins the cleartext sibling to the same
/// reading, so `sbx test net -X WS http://…` cannot report ALLOWED for a destination the
/// operator denied.
#[test]
fn a_cleartext_deny_refuses_a_websocket_however_the_deny_is_spelled() {
    for spelling in [
        "ws.internal:*",
        "ws.internal:8080",
        "http://ws.internal:8080",
        "{*} ws.internal:*",
    ] {
        let p = EgressPolicy::new(
            vec![rule("{WS} http://ws.internal:8080")],
            vec![rule(spelling)],
        );
        assert!(
            matches!(
                p.explain_clear("ws.internal", 8080, "/x", "WS"),
                Decision::DeniedBy(_)
            ),
            "`deny {spelling}` did not refuse a cleartext WebSocket"
        );
    }
    // A deny the operator scoped to particular verbs stays scoped — breadth belongs to the deny
    // that names no verbs, and reading it the other way would make every method-scoped deny
    // secretly total. The same half-and-half as the inspected plane.
    let scoped = EgressPolicy::new(
        vec![rule("{WS} http://ws.internal:8080")],
        vec![rule("{GET} ws.internal:*")],
    );
    assert!(
        matches!(
            scoped.explain_clear("ws.internal", 8080, "/x", "WS"),
            Decision::AllowedBy(_)
        ),
        "a `{{GET}}`-scoped deny must not reach a WebSocket"
    );
    assert!(
        matches!(
            scoped.explain_clear("ws.internal", 8080, "/x", "GET"),
            Decision::DeniedBy(_)
        ),
        "...while still denying the verb it names"
    );
}

#[test]
fn explain_clear_honors_method_scope() {
    // An `http://` allow keeps the method vocabulary: `{GET}` permits GET but not POST, and
    // `method_denied_clear` distinguishes "wrong verb" from "host not allowed at all".
    let p = allow(&["{GET} http://api.example.com"]);
    assert!(matches!(
        p.explain_clear("api.example.com", 80, "/", "GET"),
        Decision::AllowedBy(_)
    ));
    assert!(matches!(
        p.explain_clear("api.example.com", 80, "/", "POST"),
        Decision::DeniedDefault
    ));
    assert!(p.method_denied_clear("api.example.com", 80, "/", "POST"));
    assert!(!p.method_denied_clear("unlisted.example.com", 80, "/", "POST"));
}

#[test]
fn apply_default_methods_rewrites_cleartext_allows() {
    // An `http://` allow rule is HTTP-inspected, so an app's read-by-default posture must narrow
    // it exactly like an `https://`/bare rule — else a cleartext rule silently escapes to
    // all-verbs, which is why the narrowing must cover `L7Clear` and not `L7` alone.
    let mut p = allow(&["http://api.example.com"]);
    p.apply_default_methods(&Methods::Only(vec!["GET".into(), "HEAD".into()]));
    // POST is now denied purely by method (the rule was narrowed to GET/HEAD), GET is allowed.
    assert!(matches!(
        p.explain_clear("api.example.com", 80, "/", "GET"),
        Decision::AllowedBy(_)
    ));
    assert!(p.method_denied_clear("api.example.com", 80, "/", "POST"));
}

#[test]
fn a_tcp_rule_forbids_a_method_prefix_and_a_path() {
    // L4 splices a raw stream: it has no HTTP method to filter and no path to match, so either
    // on a `tcp://` rule is rejected fail-closed.
    let m = classify("{GET} tcp://host:22").unwrap_err();
    assert!(m.contains("method prefix"), "got: {m}");
    let p = classify("tcp://host:22/admin").unwrap_err();
    assert!(p.contains("host:port only"), "got: {p}");
}

/// A `tcp://` host reaches a **shell script**: the cage preamble writes a `socat` clause per
/// destination, interpolating the host as written. `sandbox::egress::wrap_command` says out loud
/// that it rests on this grammar for that, and names the one place it re-checks instead
/// (`ssh_config_host_ok`, where a `Host` line is a pattern rather than a name). This is the
/// property it rests on, kept here rather than only in a sentence there.
///
/// The charset is ASCII letters, digits, `-` and `.`, so no byte a shell reads as syntax can be
/// in a host that reaches a listener. An address literal is the other admissible spelling, and
/// it parses as one or it is not admitted.
#[test]
fn a_tcp_host_cannot_carry_a_byte_a_shell_would_read() {
    for hostile in [
        "tcp://a;rm -rf ~:22",
        "tcp://$(id):22",
        "tcp://`id`:22",
        "tcp://a|b:22",
        "tcp://a&b:22",
        "tcp://a b:22",
        "tcp://a\nb:22",
        "tcp://a'b:22",
        "tcp://a\"b:22",
        "tcp://a<b:22",
        "tcp://a*b:22",
        "tcp://a$b:22",
    ] {
        assert!(
            classify(hostile).is_err(),
            "`{hostile}` must not become a host a socat clause is written around"
        );
    }
    // ...while the spellings a real destination uses are admitted.
    for fine in [
        "tcp://db.internal:5432",
        "tcp://10.0.0.5:5432",
        "tcp://a-b.c:22",
    ] {
        assert!(
            classify(fine).is_ok(),
            "`{fine}` is an ordinary destination"
        );
    }
}

#[test]
fn a_tcp_rule_requires_an_explicit_port() {
    // a raw splice must name the port it opens — a port-less `tcp://` rule is rejected (unlike a
    // bare L7 host, which defaults to 443). `:*` (every port) and an explicit port are fine.
    for ok in [
        "tcp://host:22",
        "tcp://host:*",
        "tcp://[::1]:443",
        "tcp://*.corp:5432",
    ] {
        assert!(classify(ok).is_ok(), "{ok} should classify");
    }
    for bad in ["tcp://host", "tcp://*.corp", "tcp://[::1]", "tcp://1.2.3.4"] {
        let e = classify(bad).unwrap_err();
        assert!(
            e.contains("explicit `:port`"),
            "{bad} should require a port, got: {e}"
        );
    }
}

#[test]
fn a_bare_host_defaults_to_the_https_port() {
    // the implicit scheme is https → a bare host's default port set is exactly {443}.
    assert_eq!(
        rule("github.com").kind,
        RuleKind::Host("github.com".into(), Ports::Ranges(vec![(443, 443)]))
    );
    assert_eq!(Ports::default(), Ports::Ranges(vec![(443, 443)]));
    // bare and https:// classify identically (same layer, same default port).
    assert_eq!(
        classify("github.com").unwrap(),
        classify("https://github.com").unwrap()
    );
}

#[test]
fn a_tcp_rule_round_trips_through_display() {
    for s in [
        "tcp://ssh.example.com:22",
        "tcp://*.corp:5432",
        "tcp://[::1]:22",
        // Port 443 must stay explicit on an L4 rule — the `:443`-omitting shortcut an L7 host
        // rule uses would render this as `tcp://host`, which re-classifies as an error.
        "tcp://host.example.com:443",
    ] {
        assert_eq!(rule(s).to_string(), s, "{s} should round-trip");
    }
    // an L7 host rule always shows the implicit `https://`, so a bare-typed host re-renders as
    // its explicit equal form (`https://github.com`), and an `https://` rule round-trips exactly.
    assert_eq!(rule("github.com").to_string(), "https://github.com");
    assert_eq!(rule("https://github.com").to_string(), "https://github.com");
    // both re-classify to the same rule — the canonical form is stable.
    assert_eq!(
        classify("github.com").unwrap(),
        classify("https://github.com").unwrap()
    );
}

#[test]
fn classifies_port_specs() {
    assert_eq!(
        rule("github.com:443").kind,
        RuleKind::Host("github.com".into(), Ports::Ranges(vec![(443, 443)]))
    );
    assert_eq!(
        rule("github.com:80,443,8443").kind,
        RuleKind::Host(
            "github.com".into(),
            Ports::Ranges(vec![(80, 80), (443, 443), (8443, 8443)])
        )
    );
    // a comma list is sorted and de-duplicated
    assert_eq!(
        rule("github.com:443,80,443").kind,
        RuleKind::Host(
            "github.com".into(),
            Ports::Ranges(vec![(80, 80), (443, 443)])
        )
    );
    // an inclusive range
    assert_eq!(
        rule("internal.test:8000-8100").kind,
        RuleKind::Host("internal.test".into(), Ports::Ranges(vec![(8000, 8100)]))
    );
    // ranges and singles mix
    assert_eq!(
        rule("internal.test:22,8000-8100").kind,
        RuleKind::Host(
            "internal.test".into(),
            Ports::Ranges(vec![(22, 22), (8000, 8100)])
        )
    );
    // :* is any port
    assert_eq!(
        rule("github.com:*").kind,
        RuleKind::Host("github.com".into(), Ports::Any)
    );
    // works on IP and subdomain kinds too
    assert_eq!(
        rule("1.2.3.4:8080,9090").kind,
        RuleKind::Ip(
            "1.2.3.4".parse().unwrap(),
            Ports::Ranges(vec![(8080, 8080), (9090, 9090)])
        )
    );
    assert_eq!(
        rule("*.nixos.org:443").kind,
        RuleKind::Subdomain("nixos.org".into(), Ports::Ranges(vec![(443, 443)]))
    );
}

#[test]
fn classifies_bracketed_ipv6_with_ports() {
    // bare IPv6 needs no brackets, at the default ports
    assert_eq!(
        rule("::1").kind,
        RuleKind::Ip("::1".parse().unwrap(), Ports::default())
    );
    // bracketed, no port -> default ports
    assert_eq!(
        rule("[::1]").kind,
        RuleKind::Ip("::1".parse().unwrap(), Ports::default())
    );
    // bracketed with a port spec
    assert_eq!(
        rule("[::1]:443").kind,
        RuleKind::Ip("::1".parse().unwrap(), Ports::Ranges(vec![(443, 443)]))
    );
    assert_eq!(
        rule("[2001:db8::1]:8080").kind,
        RuleKind::Ip(
            "2001:db8::1".parse().unwrap(),
            Ports::Ranges(vec![(8080, 8080)])
        )
    );
    // :* on IPv6
    assert_eq!(
        rule("[fe80::1]:*").kind,
        RuleKind::Ip("fe80::1".parse().unwrap(), Ports::Any)
    );
}

#[test]
fn rejects_malformed_ipv6_brackets() {
    for bad in [
        "[::1",          // unterminated
        "[notanip]:443", // not an IP inside the brackets
        "[::1]443",      // missing the `:` before the port
        "[::1]:",        // empty port spec
        "[::1]x",        // trailing junk
    ] {
        assert!(classify(bad).is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn rejects_malformed_port_specs() {
    for bad in [
        "github.com:",
        "github.com:abc",
        "github.com:0",
        "github.com:99999",
        "github.com:80,",
        "github.com:,80",
        "github.com:20-1",
        "github.com:1-",
        "github.com:-20",
    ] {
        assert!(classify(bad).is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn a_bare_host_opens_only_https() {
    // A bare host is `https://` implicitly, so it admits only 443 — least privilege. Open the
    // HTTP port (or any other) explicitly with `:80`/`:*`; never silently from a bare host.
    let a = allow(&["github.com"]);
    assert!(a.permits("github.com", 443, "/"));
    assert!(
        !a.permits("github.com", 80, "/"),
        "no plaintext HTTP from a bare host"
    );
    assert!(
        !a.permits("github.com", 22, "/"),
        "no SSH tunnel through an allowed host"
    );
    assert!(!a.permits("github.com", 8080, "/"));
    // the explicit forms open exactly what they name.
    assert!(allow(&["github.com:80"]).permits("github.com", 80, "/"));
    assert!(allow(&["github.com:*"]).permits("github.com", 22, "/"));
}

#[test]
fn a_port_list_and_range_match_only_listed_ports() {
    let a = allow(&["internal.test:8080,9000-9002"]);
    assert!(a.permits("internal.test", 8080, "/"));
    assert!(a.permits("internal.test", 9000, "/"));
    assert!(a.permits("internal.test", 9002, "/"));
    assert!(!a.permits("internal.test", 9003, "/"), "above the range");
    assert!(!a.permits("internal.test", 443, "/"), "443 not listed");
}

#[test]
fn a_star_port_matches_any_port() {
    let a = allow(&["internal.test:*"]);
    for p in [22u16, 80, 443, 8080, 65535] {
        assert!(a.permits("internal.test", p, "/"), "port {p}");
    }
    assert!(!a.permits("other.test", 80, "/"));
}

#[test]
fn a_port_can_be_denied_out_of_an_open_host() {
    // open every port, then carve one out — deny wins
    let p = EgressPolicy::new(
        vec![rule("internal.test:*")],
        vec![rule("internal.test:22")],
    );
    assert!(p.permits("internal.test", 443, "/"));
    assert!(
        !p.permits("internal.test", 22, "/"),
        "the denied port wins over the open allow"
    );
}

#[test]
fn a_bracketed_ipv6_rule_matches_the_address_on_its_ports() {
    let a = allow(&["[2001:db8::1]:8080"]);
    assert!(a.permits("2001:db8::1", 8080, "/"));
    assert!(!a.permits("2001:db8::1", 443, "/"), "443 not in the set");
    assert!(!a.permits("2001:db8::2", 8080, "/"), "a different address");
    // bare IPv6 opens the HTTPS port only
    let b = allow(&["::1"]);
    assert!(b.permits("::1", 443, "/"));
    assert!(!b.permits("::1", 8080, "/"));
}

#[test]
fn classification_is_case_insensitive_on_the_host() {
    assert_eq!(
        rule("GitHub.COM").kind,
        RuleKind::Host("github.com".into(), Ports::default())
    );
    assert_eq!(
        rule("*.NixOS.org").kind,
        RuleKind::Subdomain("nixos.org".into(), Ports::default())
    );
}

#[test]
fn rejects_malformed_entries() {
    for bad in [
        "",
        "  ",
        "*.",
        "*. bad",
        "has space",
        "a..b",
        "-leading.com",
        "bad host/x",             // a space in the host of a path rule
        "example.com:notaport/x", // a non-numeric port before the path
        "/x",                     // no host before the path
        "*.evil.com/x",           // a wildcard host with a path is not expressible
    ] {
        assert!(classify(bad).is_err(), "{bad:?} should be rejected");
    }
}

/// The spellings of the bare `*` host: plain, with a port spec, as a path rule, and under each
/// scheme a rule may name.
const CATCH_ALL_SPELLINGS: [&str; 8] = [
    "*",
    "*:*",
    "*:80",
    "*/path",
    "*:*/admin",
    "https://*",
    "http://*",
    "tcp://*:*",
];

#[test]
fn rejects_the_catch_all_wildcard_with_a_pointer_to_shared() {
    // The default slot is `allow`, where opening everything is what the author meant: the
    // message points at the posture switch `mode = "shared"` rather than the generic error.
    for bad in CATCH_ALL_SPELLINGS {
        let err = classify(bad).unwrap_err();
        assert!(
            err.contains("mode = \"shared\""),
            "{bad:?} should be rejected with a pointer to `mode = \"shared\"`, got: {err}"
        );
    }
}

#[test]
fn the_catch_all_refusal_points_where_each_list_was_going() {
    // The refusal is one syntax check serving four slots, so the way out it offers must be the
    // one *that* author was reaching for. The load-bearing case is `deny`: a `deny = ["*"]`
    // author wants everything **closed**, and a shared message telling them to set
    // `mode = "shared"` points the exact opposite way. Nor may a mute — which changes no
    // verdict — or a test *target* be answered with a posture switch at all.
    for bad in CATCH_ALL_SPELLINGS {
        let deny = classify_in(bad, Slot::Deny).unwrap_err();
        assert!(
            deny.contains("mode = \"none\"") && !deny.contains("shared"),
            "a deny `{bad}` must be pointed at closing the network, never at opening it: {deny}"
        );

        let mute = classify_in(bad, Slot::Mute).unwrap_err();
        assert!(
            mute.contains("re:.*") && !mute.contains("mode ="),
            "a mute `{bad}` is a log filter, so it gets no posture switch: {mute}"
        );

        let target = classify_in(bad, Slot::Target).unwrap_err();
        assert!(
            target.contains("not a host") && !target.contains("mode ="),
            "a test target `{bad}` is a request, not a declaration: {target}"
        );
    }
}

#[test]
fn the_catch_all_refusal_does_not_overclaim() {
    // The message the `allow` slot once carried said a catch-all is something "an allowlist
    // cannot express" — which `re:.*` disproves: it is accepted, and it does match every host.
    // The refusal is a legibility guardrail, not a boundary, so the text must not claim a reach
    // it has not got, and must name the escape hatch it leaves open.
    let err = classify("*").unwrap_err();
    assert!(
        !err.contains("cannot express"),
        "the message must not claim an allowlist cannot express a catch-all: {err}"
    );
    assert!(
        err.contains("re:.*"),
        "the message must name the regex escape hatch it leaves open: {err}"
    );
    let catch_all = classify("re:.*").expect("a catch-all regex stays accepted");
    assert!(
        rule_matches(&catch_all, "anything.example.test", 443, "/"),
        "`re:.*` matches every host — the very thing the `*` refusal cannot prevent"
    );
}

#[test]
fn a_catch_all_regex_is_recognised_however_it_is_spelled() {
    // The refusal of `*` buys legibility, which a catch-all regex would quietly spend: these
    // three spellings have the same reach and none of them says so. `re:` is the sharp one —
    // an empty pattern matches every string, so a bare `re:` *is* `re:.*`.
    for spelling in ["re:.*", "re:", "re:^https://", "re:.", "{GET} re:.*"] {
        assert!(
            classify(spelling).unwrap().opens_every_host(),
            "{spelling:?} opens every host and must be recognised as such"
        );
    }
    // A pattern that pins any part of the host is not a catch-all, and neither is any kind that
    // names its host — including the bounded subdomain wildcard, the widest non-regex rule.
    for bounded in [
        "re:^https://github\\.com/",
        "re:\\.example\\.test",
        "*.nixos.org",
        "github.com:*",
        "10.0.0.5",
        "example.com/api/*",
        "tcp://db.internal:5432",
    ] {
        assert!(
            !classify(bounded).unwrap().opens_every_host(),
            "{bounded:?} is bounded and must not be labelled a catch-all"
        );
    }
}

#[test]
fn a_catch_all_regex_that_only_matches_through_the_canonical_url_is_still_labelled() {
    // The sentinels must be asked the question the matcher answers, not a narrower one. A `re:`
    // rule matches the request as sent *or* its canonical rebuild, and the rebuild is the one
    // form with no query string — so a pattern that cannot hold in the presence of a `?` misses
    // the query-bearing sentinel while matching every real request through the canonical form.
    // Probing only the sent form let such a rule through unlabelled: no `catch_all` flag in
    // `sbx net rules`, no "matches every host" note in `sbx test net`, for a rule that opens the
    // whole network. The label is the whole reason the grammar can refuse a bare `*` and point
    // its author at `re:.*` instead.
    let sneaky = classify("re:^https://[^?]*$").expect("a query-free catch-all compiles");
    assert!(
        sneaky.opens_every_host(),
        "a regex matching every request through its canonical form is a catch-all"
    );
    // Not a false positive: it really does reach every host, on any port and any path —
    // including one whose sent form carries the very query the pattern forbids.
    for (host, port, target) in [
        ("anything.example.test", 443, "/"),
        ("other.example.test", 8443, "/deep/path?q=1"),
    ] {
        assert!(
            rule_matches(&sneaky, host, port, target),
            "`re:^https://[^?]*$` matches {host}:{port}{target}"
        );
    }
    // And the probe is still a probe: matching the canonical form does not make a host-pinned
    // pattern unbounded (the rebuild resolves the path, never the host).
    assert!(
        !classify("re:^https://github\\.com[^?]*$")
            .unwrap()
            .opens_every_host(),
        "a host-pinned pattern must not be labelled a catch-all"
    );
}

#[test]
fn a_catch_all_test_target_is_refused_as_a_request() {
    // The request parsers share the same guard, and there the entry is not a rule at all: no
    // list to point at, no posture to switch, just "name one concrete destination".
    for target in ["https://*", "https://*:8443/x"] {
        let err = parse_url_target(target).unwrap_err();
        assert!(
            err.contains("not a host") && !err.contains("mode ="),
            "{target:?} is a request, so it gets no posture advice: {err}"
        );
    }
    let err = parse_tcp_target("tcp://*:22").unwrap_err();
    assert!(
        err.contains("not a host") && !err.contains("mode ="),
        "a tcp:// target gets the same request-shaped refusal: {err}"
    );
}

#[test]
fn the_bounded_subdomain_wildcard_is_not_a_catch_all() {
    // `*.domain` is a bounded subdomain wildcard, distinct from the rejected bare `*`.
    assert_eq!(
        rule("*.nixos.org").kind,
        RuleKind::Subdomain("nixos.org".into(), Ports::default())
    );
}

#[test]
fn ip_rule_matches_only_that_ip_on_the_default_port() {
    let a = allow(&["1.2.3.4"]);
    assert!(a.permits("1.2.3.4", 443, "/anything"));
    assert!(
        !a.permits("1.2.3.4", 80, "/other"),
        "a bare IP opens only 443 (https implicit)"
    );
    assert!(
        !a.permits("1.2.3.4", 8080, "/"),
        "a bare host opens only the https port"
    );
    assert!(!a.permits("1.2.3.5", 443, "/"));
    assert!(!a.permits("example.com", 443, "/"));
}

#[test]
fn host_rule_is_exact_not_subdomain() {
    let a = allow(&["github.com"]);
    assert!(a.permits("github.com", 443, "/any"));
    assert!(
        a.permits("GITHUB.COM", 443, "/any"),
        "host match is case-insensitive"
    );
    assert!(
        !a.permits("api.github.com", 443, "/"),
        "exact host must not match a subdomain"
    );
}

#[test]
fn subdomain_rule_matches_apex_and_subdomains_only() {
    let a = allow(&["*.nixos.org"]);
    assert!(a.permits("nixos.org", 443, "/"), "apex is included");
    assert!(a.permits("cache.nixos.org", 443, "/nar/x"));
    assert!(a.permits("a.b.nixos.org", 443, "/"));
    assert!(
        !a.permits("nixos.org.evil.com", 443, "/"),
        "suffix spoof must not match"
    );
    assert!(!a.permits("notnixos.org", 443, "/"));
}

#[test]
fn url_rule_is_exact_by_default() {
    let a = allow(&["example.com/ok"]);
    assert!(a.permits("example.com", 443, "/ok"));
    assert!(
        a.permits("example.com", 443, "/ok?x=1"),
        "a query is the same resource"
    );
    assert!(
        a.permits("example.com", 443, "/ok/"),
        "a trailing slash is the same resource"
    );
    assert!(
        !a.permits("example.com", 443, "/ok/sub"),
        "a sub-path is a different resource (use /ok/* for the subtree)"
    );
    assert!(!a.permits("example.com", 443, "/okay"));
    assert!(
        !a.permits("example.com", 8443, "/ok"),
        "a different port is denied"
    );
    assert!(!a.permits("other.com", 443, "/ok"));
}

#[test]
fn a_url_subtree_rule_covers_the_path_and_below() {
    let a = allow(&["example.com/area/*"]);
    assert!(a.permits("example.com", 443, "/area"), "the prefix itself");
    assert!(a.permits("example.com", 443, "/area/sub"));
    assert!(a.permits("example.com", 443, "/area/a/b?x=1"));
    assert!(
        !a.permits("example.com", 443, "/areax"),
        "segment-aware: not a different first segment"
    );
    assert!(!a.permits("example.com", 443, "/other"));
}

#[test]
fn a_url_deny_cannot_be_dodged_for_the_same_resource() {
    // the in-cage agent controls the request; canonicalization makes every same-resource
    // variant of `/secret` reduce to it, so an exact deny cannot be evaded. A *different*
    // sub-resource is a deliberate choice (deny `/secret/*` to include the subtree).
    let p = EgressPolicy::new(vec![rule("github.com")], vec![rule("github.com/secret")]);
    assert!(
        p.permits("github.com", 443, "/public"),
        "unrelated path allowed"
    );
    for same in [
        "/secret",
        "/secret?x=1",    // query append
        "/secret/",       // trailing slash
        "/foo/../secret", // dot-segment
        "/./secret",      // current-dir
        "/%73ecret",      // percent-encoded 's'
    ] {
        assert!(
            !p.permits("github.com", 443, same),
            "exact deny must catch the same-resource variant `{same}`"
        );
    }
    // a genuinely different sub-resource is allowed by the host rule — by design
    assert!(p.permits("github.com", 443, "/secret/sub"));

    // the subtree form blocks the whole tree, including the encoded-slash dodge
    let q = EgressPolicy::new(vec![rule("github.com")], vec![rule("github.com/secret/*")]);
    for blocked in ["/secret", "/secret/sub", "/secret/a/b", "/secret%2fsub"] {
        assert!(
            !q.permits("github.com", 443, blocked),
            "subtree deny must block `{blocked}`"
        );
    }
    assert!(
        q.permits("github.com", 443, "/public"),
        "outside the subtree still allowed"
    );
}

/// A target is read two ways when what a `..` takes back depends on the order a server decodes,
/// splits and drops in, and only then: segments spelled otherwise with no `..` to act on them, or
/// a `..` after a plain one, name one resource for every server.
#[test]
fn a_target_reads_two_ways_when_a_dot_dot_takes_back_another_segment() {
    for target in [
        "/admin//../users",
        "/admin%2f..%2fpublic/x",
        "/admin/..;/public/x",
        "/admin/..;v=1/public/x?q=/../",
        "/admin%2F/../users",
        "/admin/;x/../users",
        "/admin/.;x/../users",
        "/a%2fb/../c",
        "/admin/%2e%2e;/public",
    ] {
        assert!(reads_two_ways(target), "{target}");
    }
    for target in [
        "/",
        "*",
        "",
        "/a//b/",
        "/a;v=1/b",
        "/@scope%2fname",
        "/x/../y",
        "/x/%2e%2e/y",
        "/x/./../y/",
        "/../x",
        "//../x",
        "/a//b/../c",
        "/a;v=1/../b",
        "/a...b/..c",
        "/a?next=/x//../y",
    ] {
        assert!(!reads_two_ways(target), "{target}");
    }
}

#[test]
fn canonical_segments_normalizes_the_path() {
    assert_eq!(canonical_segments("/a/b/c"), ["a", "b", "c"]);
    assert_eq!(canonical_segments("/a//b/"), ["a", "b"]);
    assert_eq!(canonical_segments("/a/./b/../c"), ["a", "c"]);
    assert_eq!(canonical_segments("/secret?x=1"), ["secret"]);
    assert_eq!(canonical_segments("/%73ecret"), ["secret"]);
    assert_eq!(
        canonical_segments("/a%2fb"),
        ["a", "b"],
        "encoded slash splits"
    );
    assert_eq!(canonical_segments("/"), [] as [&str; 0]);
    // a double-encoded slash stays literal (single-level decode)
    assert_eq!(canonical_segments("/a%252fb"), ["a%2fb"]);

    // A `;parameter` names no resource of its own: a servlet container serves `/secret;jsessionid`
    // as `/secret`, so comparing the raw spelling let a deny miss the resource it named.
    assert_eq!(canonical_segments("/secret;jsessionid=abc"), ["secret"]);
    assert_eq!(canonical_segments("/a;x/b;y"), ["a", "b"]);
    assert_eq!(
        canonical_segments("/;x/secret"),
        ["secret"],
        "a segment that is nothing but parameters is empty, and empties are dropped"
    );
    // No origin server is given a fragment, so a target carrying one names the resource before it.
    assert_eq!(canonical_segments("/secret#frag"), ["secret"]);
    assert_eq!(canonical_segments("/secret?x=1#frag"), ["secret"]);

    // The parameters are cut after decoding, which over-normalizes a *literal* `%3B`. Pinned here
    // rather than left to prose: it is the cost of closing the escape above, and a change of mind
    // has to change this assertion deliberately. See `canonical_segments`' own note for why the
    // two errors are not symmetric.
    assert_eq!(
        canonical_segments("/secret%3Bx"),
        ["secret"],
        "an encoded `;` is treated as a delimiter — the fail-closed side of the trade"
    );
    // The fragment is cut before decoding, at a raw `#`: an encoded one is a character of its
    // segment, because a cut there took the rest of the path with it (see `canonical_segments`).
    assert_eq!(canonical_segments("/secret%23x"), ["secret#x"]);
    assert_eq!(canonical_segments("/x%23/../secret"), ["secret"]);
}

#[test]
fn a_deny_refuses_the_path_spellings_a_server_folds_back_onto_it() {
    // The finding this closes: `deny host/secret` compared the raw target, so any spelling the
    // origin folds back onto `/secret` walked past it. The rule and the request are canonicalized
    // by the same function, so closing it for one closes it for both.
    let p = EgressPolicy::new(vec![rule("api.test")], vec![rule("api.test/secret")]);
    for spelling in [
        "/secret",
        "/secret;jsessionid=abc",
        "/secret#frag",
        "/secret%3Bx",
        "/./secret",
        "/pub/../secret",
    ] {
        assert!(
            !p.permits("api.test", 443, spelling),
            "`deny api.test/secret` must refuse `{spelling}`"
        );
    }
    // And it still refuses only what it names: a sibling path is untouched.
    assert!(p.permits("api.test", 443, "/secretarial"));
    assert!(p.permits("api.test", 443, "/public"));
}

#[test]
fn percent_decode_decodes_pairs_and_leaves_stray_percents() {
    assert_eq!(percent_decode("/%41%42"), "/AB");
    assert_eq!(percent_decode("100%"), "100%");
    assert_eq!(percent_decode("a%zzb"), "a%zzb", "non-hex pair left as-is");
}

#[test]
fn classifies_a_regex_entry() {
    assert_eq!(
        rule("re:^https://github\\.com/myorg/").kind,
        RuleKind::Regex {
            pattern: "^https://github\\.com/myorg/".into(),
            re: Regex::new("^https://github\\.com/myorg/").unwrap(),
        }
    );
}

#[test]
fn a_bad_regex_is_rejected() {
    let err = classify("re:(unclosed").unwrap_err();
    assert!(err.contains("invalid regex"), "{err}");
}

#[test]
fn regex_matches_the_reconstructed_url_including_query_and_port() {
    // the regex sees `https://host[:port]path` (path includes any query)
    let a = allow(&["re:^https://api\\.github\\.com/repos/.*\\?.*per_page="]);
    assert!(a.permits("api.github.com", 443, "/repos/x?per_page=100"));
    assert!(
        !a.permits("api.github.com", 443, "/repos/x"),
        "the query the pattern requires is absent"
    );
    // a non-default port shows in the reconstructed URL
    let b = allow(&["re:^https://host\\.test:8443/"]);
    assert!(b.permits("host.test", 8443, "/x"));
    assert!(
        !b.permits("host.test", 443, "/x"),
        "port 443 omits the :port"
    );
}

/// A `re:` rule is matched against the request as sent **and** against its canonical form, and
/// each form catches what the other cannot.
///
/// A deny anchored on a path saw only the raw string, so `/foo/../admin` walked past it while
/// the origin server resolved it to `/admin` and served it — the evasion the canonical segments
/// exist to close, still open on this one rule kind. Canonicalizing *instead* would have broken
/// the other half: a regex naming a query string finds nothing in a form the query was removed
/// from, and a deny that stops matching opens what it was written to close.
#[test]
fn a_regex_rule_sees_both_the_request_as_sent_and_its_canonical_form() {
    // Only the canonical form can satisfy this one.
    let d = deny_with_allow_all(&["re:^https://api\\.example\\.com/admin$"]);
    assert!(
        !d.permits("api.example.com", 443, "/admin"),
        "the plain path"
    );
    assert!(
        !d.permits("api.example.com", 443, "/foo/../admin"),
        "dot segments the origin server would resolve"
    );
    assert!(
        !d.permits("api.example.com", 443, "/admin?x=1"),
        "a query the anchored pattern cannot see past"
    );
    assert!(
        d.permits("api.example.com", 443, "/admins"),
        "the negative control: a neighbouring path is not caught"
    );

    // Only the raw form can satisfy this one, and it still works.
    let q = deny_with_allow_all(&["re:.*\\?debug=1$"]);
    assert!(!q.permits("api.example.com", 443, "/x?debug=1"));
    assert!(q.permits("api.example.com", 443, "/x"));
}

/// A `re:` deny that names a path and a query refuses every spelling of that path, the query left on.
/// An allow so written admits the spelling it names and no other.
#[test]
fn a_regex_deny_naming_a_path_and_a_query_is_not_dodged_by_the_spelling_of_the_path() {
    const PATTERN: &str = "re:^https://api\\.example\\.com/exec\\?(.*&)?cmd=rm";
    let spellings = [
        "/./exec?cmd=rm",
        "//exec?cmd=rm",
        "/x/../exec?cmd=rm",
        "/exec/?a=1&cmd=rm",
        "/exec;a?cmd=%72m",
    ];
    let deny = deny_with_allow_all(&[PATTERN]);
    let allow = allow(&[PATTERN]);
    for spelling in spellings {
        assert!(
            !deny.permits("api.example.com", 443, spelling),
            "{spelling}"
        );
        assert!(
            !allow.permits("api.example.com", 443, spelling),
            "{spelling}"
        );
    }
    assert!(!deny.permits("api.example.com", 443, "/exec?cmd=rm"));
    assert!(allow.permits("api.example.com", 443, "/exec?cmd=rm"));
    for other in ["/./exec?cmd=ls", "/./exec", "/./execute?cmd=rm"] {
        assert!(deny.permits("api.example.com", 443, other), "{other}");
    }
}

/// A `.` in a pattern matches the line break an encoded `%0a` decodes to, in the policy as declared
/// and in the one the proxy receives.
#[test]
fn a_dot_in_a_pattern_reaches_past_an_encoded_line_break() {
    let declared = deny_with_allow_all(&["re:^https://api\\.example\\.com/admin.*delete"]);
    let received = EgressPolicy::decode(&declared.encode().unwrap()).unwrap();
    for policy in [&declared, &received] {
        for target in [
            "/admin?op=delete",
            "/admin?x=%0a&op=delete",
            "/admin/%0D%0A/delete",
        ] {
            assert!(!policy.permits("api.example.com", 443, target), "{target}");
        }
        assert!(policy.permits("api.example.com", 443, "/admin?x=%0a"));
    }
}

/// An allow-everything policy with one regex deny, which is how a deny is exercised alone.
fn deny_with_allow_all(deny: &[&str]) -> EgressPolicy {
    EgressPolicy::new(
        vec![rule("api.example.com")],
        deny.iter().map(|d| rule(d)).collect(),
    )
}

#[test]
fn a_structured_host_never_matches_a_lookalike_or_subdomain() {
    // the user's requirement: an exact `Host` (no `re:`) matches only that host —
    // never `<host>.evil.com` nor a `<prefix>host`, which a fumbled regex would.
    let a = allow(&["api.github.com"]);
    assert!(a.permits("api.github.com", 443, "/"));
    assert!(!a.permits("api.github.com.evil.com", 443, "/"));
    assert!(!a.permits("myapi.github.com", 443, "/"));
    assert!(!a.permits("evil.com", 443, "/?u=api.github.com"));
}

#[test]
fn a_regex_deny_carves_out_of_an_allow() {
    // deny still wins when the deny rule is a regex
    let p = EgressPolicy::new(
        vec![rule("github.com")],
        vec![rule("re:^https://github\\.com/.*/secrets")],
    );
    assert!(p.permits("github.com", 443, "/myorg/repo"));
    assert!(
        !p.permits("github.com", 443, "/myorg/secrets"),
        "the regex deny wins over the host allow"
    );
}

#[test]
fn explain_names_the_deciding_rule() {
    let p = EgressPolicy::new(vec![rule("*.nixos.org")], vec![rule("evil.nixos.org")]);
    // allowed by the subdomain rule
    match p.explain("cache.nixos.org", 443, "/x", "GET") {
        Decision::AllowedBy(r) => assert_eq!(r.to_string(), "https://*.nixos.org"),
        d => panic!("expected AllowedBy, got {d:?}"),
    }
    // denied by the deny rule, which wins over the matching subdomain allow
    match p.explain("evil.nixos.org", 443, "/x", "GET") {
        Decision::DeniedBy(r) => assert_eq!(r.to_string(), "https://evil.nixos.org"),
        d => panic!("expected DeniedBy, got {d:?}"),
    }
    // denied by default when no allow matches
    assert_eq!(
        p.explain("other.com", 443, "/", "GET"),
        Decision::DeniedDefault
    );
}

#[test]
fn rule_matches_canonicalizes_like_explain() {
    // the same canonicalization explain uses: an exact host/path rule matches a
    // same-resource variant of the path, and not a different host or sub-resource.
    let r = rule("github.com/secret");
    assert!(rule_matches(&r, "github.com", 443, "/secret"));
    assert!(
        rule_matches(&r, "GITHUB.COM", 443, "/secret?x=1"),
        "host case and a query are the same request"
    );
    assert!(
        rule_matches(&r, "github.com", 443, "/foo/../secret"),
        "a dot-segment resolves to the same path"
    );
    assert!(!rule_matches(&r, "github.com", 443, "/other"));
    assert!(!rule_matches(&r, "evil.com", 443, "/secret"));
    // a bare host rule matches any path on its web ports, not an off port
    let h = rule("api.github.com");
    assert!(rule_matches(&h, "api.github.com", 443, "/anything"));
    assert!(!rule_matches(&h, "api.github.com", 22, "/"));
}

#[test]
fn parse_url_target_extracts_host_port_and_path() {
    assert_eq!(
        parse_url_target("https://github.com/a/b?x=1").unwrap(),
        ("github.com".to_string(), 443, "/a/b?x=1".to_string())
    );
    assert_eq!(
        parse_url_target("https://h.test:8443").unwrap(),
        ("h.test".to_string(), 8443, "/".to_string())
    );
    // A query or a fragment may precede any `/`. The authority ends there rather than running to
    // the first slash, which would glue the query onto the host and refuse a valid request.
    assert_eq!(
        parse_url_target("https://h.test?x=1").unwrap(),
        ("h.test".to_string(), 443, "/?x=1".to_string())
    );
    assert_eq!(
        parse_url_target("https://h.test:8443?x=1").unwrap(),
        ("h.test".to_string(), 8443, "/?x=1".to_string())
    );
    assert_eq!(
        parse_url_target("https://h.test#frag").unwrap(),
        ("h.test".to_string(), 443, "/#frag".to_string())
    );
    // a bracketed IPv6 host, with and without an explicit port
    assert_eq!(
        parse_url_target("https://[::1]:8080/x").unwrap(),
        ("::1".to_string(), 8080, "/x".to_string())
    );
    assert_eq!(
        parse_url_target("https://[2001:db8::1]/a/b").unwrap(),
        ("2001:db8::1".to_string(), 443, "/a/b".to_string())
    );
    // an IP-literal host is canonicalized (one spelling, so a string-matched URL host
    // cannot be dodged by an alternate form)
    assert_eq!(
        parse_url_target("https://[0:0:0:0:0:0:0:1]/x").unwrap(),
        ("::1".to_string(), 443, "/x".to_string())
    );
    assert!(
        parse_url_target("https://[::1/x").is_err(),
        "unterminated bracket rejected"
    );
    assert!(
        parse_url_target("https://[notanip]/x").is_err(),
        "non-IP inside brackets rejected"
    );
    assert!(
        parse_url_target("ftp://x/").is_err(),
        "non-http(s) rejected"
    );
    assert!(parse_url_target("not a url").is_err());
}

/// A control byte has no place in an egress rule, and the classifier is where that is settled.
///
/// A rule's text is not only matched: it is written into a config file, echoed by `sbx net rules`
/// and by the `--net-learn` recap, and printed in a diagnostic. A newline in it paints a line of
/// its own on every one of those surfaces, and an escape sequence repaints the ones around it. The
/// exec policy already refuses exactly this in a `[proc]` rule, for exactly this reason; the egress
/// grammar had no equivalent, and a path a cage chose is one of the ways text arrives here.
///
/// Checked on the whole entry before any part of it is peeled, so the answer does not depend on
/// which of the four kinds the text would have turned into.
#[test]
fn a_rule_carrying_a_control_byte_is_refused_by_the_classifier() {
    for entry in [
        "ctl.test/a\nb",
        "esc.test/a\u{1b}[31mRED",
        "{GET} ctl.test/\u{7}",
        "re:^https://ctl\\.test/\u{1b}",
        "tcp://ctl.test\u{1b}:22",
        "ctl.test\u{0}",
    ] {
        let err =
            classify_in(entry, Slot::Allow).expect_err("a control byte must not reach a rule");
        assert!(
            err.contains("control"),
            "the refusal must say why, for `{entry:?}`: {err}"
        );
    }
    // The witness: the same shapes without the control byte are accepted, so the guard is not
    // refusing the whole grammar.
    for entry in [
        "ctl.test/ab",
        "esc.test/a[31mRED",
        "{GET} ctl.test/x",
        "re:^https://ctl\\.test/",
        "tcp://ctl.test:22",
        "ctl.test",
    ] {
        assert!(
            classify_in(entry, Slot::Allow).is_ok(),
            "`{entry}` must still classify"
        );
    }
}

/// The absolute-FQDN spelling is decided by the proxy, so the verb that exists to answer "what
/// would the proxy decide?" has to accept it.
///
/// A trailing dot is what DNS calls the root, and `canonical_host` strips every one of them on both
/// sides of a match -- which is what keeps `evil.com.` from walking past a `deny evil.com`. Rules
/// themselves can never carry one (`is_valid_hostname` refuses it), and that asymmetry is the
/// point: the *rule* side stays strict while the *request* side normalizes. A target is a request,
/// not a declaration, so refusing it there left the one form a reader most needs to check
/// uncheckable by the tester.
#[test]
fn a_target_carries_the_absolute_fqdn_form_the_proxy_normalizes() {
    assert_eq!(
        parse_url_target("https://api.github.com./x").unwrap(),
        ("api.github.com".to_string(), 443, "/x".to_string()),
        "a trailing root dot is stripped, exactly as the proxy strips it"
    );
    assert_eq!(
        parse_url_target("https://API.GITHUB.COM.:8443").unwrap(),
        ("api.github.com".to_string(), 8443, "/".to_string()),
        "and it composes with the lowercasing the same canonicalization does"
    );
    assert_eq!(
        parse_tcp_target("tcp://ssh.example.com.:22").unwrap(),
        ("ssh.example.com".to_string(), 22),
        "the L4 target parser answers about the same wire and normalizes the same way"
    );
    // The witness: what the canonicalization does not create is a way to name nothing. A host that
    // is only dots reduces to the empty string, which is not a host in any list.
    assert!(
        parse_url_target("https://./x").is_err(),
        "a host with nothing left after the dots is still refused"
    );
    assert!(
        parse_url_target("https://api..github.com/x").is_err(),
        "and an interior empty label is still refused"
    );
}

#[test]
fn a_url_rule_matches_an_ipv6_host() {
    let a = allow(&["[::1]:8080/secret"]);
    assert!(a.permits("::1", 8080, "/secret"));
    assert!(!a.permits("::1", 443, "/secret"), "wrong port");
    assert!(!a.permits("::1", 8080, "/other"), "wrong path");
    assert!(!a.permits("::2", 8080, "/secret"), "a different address");
}

#[test]
fn ipv6_host_forms_normalize_so_a_url_deny_is_not_dodged() {
    // the rule and the request use DIFFERENT textual forms of the same IPv6 address.
    // a `Url` host is matched as a plain string, so without canonicalization a literal-path
    // deny would fail open for an alternate spelling — the host analog of the path dodge.
    let p = EgressPolicy::new(vec![rule("[::1]:*")], vec![rule("[::1]/secret")]);
    // the long form must still be caught by the deny written in the short form
    assert!(
        !p.permits("0:0:0:0:0:0:0:1", 443, "/secret"),
        "a deny must catch a different spelling of the same address"
    );
    // the allow still applies on another resource/port
    assert!(p.permits("0:0:0:0:0:0:0:1", 8080, "/elsewhere"));
    // a leading-zeros spelling normalizes too
    assert!(!p.permits("::0001", 443, "/secret"));
}

#[test]
fn deny_always_wins_over_allow() {
    // a broad allow carved out by a host deny
    let p = EgressPolicy::new(vec![rule("*.nixos.org")], vec![rule("evil.nixos.org")]);
    assert!(p.permits("cache.nixos.org", 443, "/"), "allowed subdomain");
    assert!(
        !p.permits("evil.nixos.org", 443, "/"),
        "deny wins over the allowing subdomain rule"
    );

    // a host allow carved out by an exact-URL deny: only that path is blocked
    let p = EgressPolicy::new(vec![rule("github.com")], vec![rule("github.com/secret")]);
    assert!(p.permits("github.com", 443, "/public"));
    assert!(
        !p.permits("github.com", 443, "/secret"),
        "the denied exact URL is blocked while the rest of the host is allowed"
    );
}

#[test]
fn a_deny_with_no_matching_allow_is_still_denied() {
    // deny never *grants* anything: a host only in the deny list is not reachable
    let p = EgressPolicy::new(vec![], vec![rule("evil.com")]);
    assert!(!p.permits("evil.com", 443, "/"));
    assert!(
        !p.permits("other.com", 443, "/"),
        "empty allow permits nothing"
    );
}

#[test]
fn an_empty_policy_permits_nothing() {
    let p = EgressPolicy::default();
    assert!(!p.permits("example.com", 443, "/"));
    assert!(p.allow_rules().is_empty() && p.deny_rules().is_empty());
}

#[test]
fn ask_notice_shows_by_default_and_inverts_cleanly() {
    // The notice is shown by default, from `new()` and from `default()` alike: the field is stored
    // inverted, so its `false` means "shown".
    assert!(EgressPolicy::new(vec![], vec![]).ask_notice());
    assert!(EgressPolicy::default().ask_notice());
    // `with_ask_notice(false)` silences it; `true` restores it.
    assert!(!EgressPolicy::default().with_ask_notice(false).ask_notice());
    assert!(
        EgressPolicy::default()
            .with_ask_notice(false)
            .with_ask_notice(true)
            .ask_notice()
    );
}

#[test]
fn default_deny_is_the_constructor_default() {
    // `new` and `Default` both deny by default: an unmatched host gets `DeniedDefault`.
    let p = EgressPolicy::new(vec![rule("github.com")], vec![]);
    assert_eq!(p.default_action(), DefaultAction::Deny);
    assert_eq!(
        p.explain("other.com", 443, "/", "GET"),
        Decision::DeniedDefault
    );
    assert_eq!(
        EgressPolicy::default().default_action(),
        DefaultAction::Deny
    );
}

#[test]
fn mute_is_a_log_filter_that_never_touches_the_verdict() {
    // A deny-by-default policy that mutes one host. `mute` is a `dontaudit` log filter — it must
    // change no verdict, only whether the refusal is reported by `muted`.
    let policy = EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("play.googleapis.com")]);

    // The muted host is still DENIED (mute changed the verdict of nothing) ...
    assert_eq!(
        policy.explain("play.googleapis.com", 443, "/log", "POST"),
        Decision::DeniedDefault
    );
    // ... and it reports muted, so the proxy keeps its refusal out of the default log.
    assert!(policy.muted("play.googleapis.com", 443, Some("/log"), Some("POST")));

    // A different denied host is NOT muted — its refusal still logs.
    assert!(!policy.muted("api.example.com", 443, Some("/x"), Some("GET")));
    // A policy with no mute rules mutes nothing.
    assert!(!EgressPolicy::new(vec![], vec![]).muted(
        "play.googleapis.com",
        443,
        Some("/log"),
        None
    ));
    // The mute set is surfaced for `sbx net rules` / `sbx config show`.
    assert_eq!(policy.mute_rules().len(), 1);
}

#[test]
fn mute_honors_method_and_path_scope_like_a_verdict_rule() {
    // A method- and path-scoped mute entry: only a matching verb+path is muted, so a mute reads
    // identically to an allow/deny rule and never over-suppresses.
    let policy =
        EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("{POST} play.googleapis.com/log")]);
    assert!(policy.muted("play.googleapis.com", 443, Some("/log"), Some("POST")));
    // A different verb to the same path is not muted (its refusal still logs).
    assert!(!policy.muted("play.googleapis.com", 443, Some("/log"), Some("GET")));
    // A different path is not muted.
    assert!(!policy.muted("play.googleapis.com", 443, Some("/other"), Some("POST")));
    // A method-less request (an early-CONNECT block) does not match a method-scoped mute — the
    // safe direction (show the log) when the verb is unknown.
    assert!(!policy.muted("play.googleapis.com", 443, None, None));
}

/// A `mute` is a `dontaudit` log filter, not an allowance: it grants nothing, refuses nothing, and
/// the refusal it hides is still counted in `sbx net stats`. So its method set is read the way a
/// deny's is. Reading it as an allowance's meant the `WS` opt-in narrowed the operator's own rule
/// against the one verb they most want quiet: a refused WebSocket is retried in a loop, which is
/// precisely the noise a mute is written for.
///
/// Scope is what must survive the change, and it is the second half of the test: a mute that names
/// its verbs still means them, and an unknown verb still shows the log.
#[test]
fn a_bare_host_mute_silences_a_websocket_and_a_scoped_one_still_means_its_verbs() {
    let bare = EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("chat.example.com")]);
    assert!(
        bare.muted("chat.example.com", 443, Some("/ws"), Some("WS")),
        "a bare-host mute names a host to silence, and a refused WebSocket is that host's noise"
    );
    // The `{*}` form too: it means every HTTP verb, and a mute is not where the WS carve-out lives.
    let any = EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("{*} chat.example.com")]);
    assert!(any.muted("chat.example.com", 443, Some("/ws"), Some("WS")));

    // Scope survives: a mute that lists its verbs still excludes the ones it did not list.
    let scoped =
        EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("{POST} chat.example.com/log")]);
    assert!(!scoped.muted("chat.example.com", 443, Some("/log"), Some("WS")));
    assert!(scoped.muted("chat.example.com", 443, Some("/log"), Some("POST")));
    // And one that names WS explicitly still works, as it did before.
    let ws = EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("{WS} chat.example.com")]);
    assert!(ws.muted("chat.example.com", 443, Some("/ws"), Some("WS")));
    assert!(!ws.muted("chat.example.com", 443, Some("/x"), Some("GET")));
    // An unknown verb keeps failing toward showing the log.
    assert!(!scoped.muted("chat.example.com", 443, Some("/log"), None));
}

#[test]
fn mute_covers_cleartext_port_80_and_is_transport_agnostic() {
    // A bare-host mute is a pure log-noise filter: it silences the host's refusals on EVERY port
    // and scheme, so a component-updater's cleartext `http://host:80` noise is muted by the same
    // `host` entry that mutes its `:443` traffic — the port is not load-bearing for `mute`.
    let policy = EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("update.googleapis.com")]);
    // :443 (TLS) — muted, as before.
    let p = Some("/service/update2/json");
    assert!(policy.muted("update.googleapis.com", 443, p, Some("POST")));
    // :80 (cleartext HTTP) — now ALSO muted (the gap this fix closes).
    assert!(policy.muted("update.googleapis.com", 80, p, Some("POST")));
    // An arbitrary other port too — `mute` names a host, not a port.
    assert!(policy.muted("update.googleapis.com", 8080, Some("/x"), Some("GET")));
    // A different host is still not muted.
    assert!(!policy.muted("api.example.com", 80, Some("/x"), Some("GET")));
    // A WebSocket upgrade is a transport too, and this test's name has always claimed to cover
    // one. It did not: the `WS` verb was read through the allow side's opt-in, so the bare-host
    // mute below silenced every port and scheme and then let the loudest refusal of all through.
    assert!(policy.muted("update.googleapis.com", 443, Some("/ws"), Some("WS")));

    // Transport-agnostic on the RULE side too: an `http://` mute (an `L7Clear` rule, previously
    // ignored by `muted`) now silences the host on both schemes.
    let clear =
        EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("http://clients2.google.com")]);
    assert!(clear.muted(
        "clients2.google.com",
        80,
        Some("/time/1/current"),
        Some("GET")
    ));
    assert!(clear.muted("clients2.google.com", 443, Some("/x"), Some("GET")));

    // Path/method scope stays precise even though the port is ignored.
    let scoped = EgressPolicy::new(vec![], vec![]).with_mute(vec![rule("{POST} host.example/log")]);
    assert!(scoped.muted("host.example", 80, Some("/log"), Some("POST")));
    assert!(!scoped.muted("host.example", 80, Some("/log"), Some("GET")));
    assert!(!scoped.muted("host.example", 80, Some("/other"), Some("POST")));

    // And `mute` still changes NO verdict — a muted cleartext host is still denied.
    assert_eq!(
        policy.explain_clear("update.googleapis.com", 80, "/service/update2/json", "POST"),
        Decision::DeniedDefault
    );
}

#[test]
fn default_allow_permits_the_unmatched_but_deny_still_wins() {
    // A denylist: allow-by-default with a deny carve-out. The default action flips the verdict
    // for an unmatched host, but deny still wins and a matching allow is still named.
    let p = EgressPolicy::new(vec![], vec![rule("evil.com")]).with_default(DefaultAction::Allow);
    assert_eq!(p.default_action(), DefaultAction::Allow);

    // an unlisted host is now permitted (the whole point of allow-by-default)
    assert!(p.permits("anything.example", 443, "/"));
    assert_eq!(
        p.explain("anything.example", 443, "/", "GET"),
        Decision::AllowedDefault
    );

    // a deny rule still wins, even under allow-by-default
    assert!(!p.permits("evil.com", 443, "/"));
    assert!(matches!(
        p.explain("evil.com", 443, "/", "GET"),
        Decision::DeniedBy(_)
    ));

    // an explicit allow rule is still reported as `AllowedBy` (it names the deciding rule),
    // which the SSRF private-host exception relies on — `AllowedDefault` has no such rule
    let q = EgressPolicy::new(vec![rule("10.0.0.1")], vec![]).with_default(DefaultAction::Allow);
    assert!(matches!(
        q.explain("10.0.0.1", 443, "/", "GET"),
        Decision::AllowedBy(_)
    ));
}

#[test]
fn a_trailing_dot_fqdn_cannot_dodge_a_deny() {
    // `evil.com.` is the absolute-FQDN spelling — DNS resolves it identically, but rules are
    // always dot-free. canonical_host strips the trailing dot so the request still hits the
    // deny; under allow-by-default it must NOT slip through to AllowedDefault.
    let p = EgressPolicy::new(vec![], vec![rule("evil.com")]).with_default(DefaultAction::Allow);
    // one trailing dot, and a doubled dot (which DNS resolves to the same host) — both denied
    for host in ["evil.com.", "evil.com..", "evil.com..."] {
        assert!(!p.permits(host, 443, "/"), "{host} must be denied");
        assert!(matches!(
            p.explain(host, 443, "/", "GET"),
            Decision::DeniedBy(_)
        ));
    }
    // a subdomain deny is likewise not dodged by trailing dots
    let q = EgressPolicy::new(vec![], vec![rule("*.evil.com")]).with_default(DefaultAction::Allow);
    assert!(!q.permits("api.evil.com.", 443, "/"));
    assert!(!q.permits("api.evil.com..", 443, "/"));
}

#[test]
fn display_round_trips_each_kind() {
    // every L7 host kind renders the implicit `https://`; the default port 443 is absorbed
    // (renders bare), an explicit non-default port set is kept.
    assert_eq!(rule("1.2.3.4").to_string(), "https://1.2.3.4");
    assert_eq!(rule("github.com").to_string(), "https://github.com");
    assert_eq!(rule("*.nixos.org").to_string(), "https://*.nixos.org");
    // a path rule carries the scheme too
    assert_eq!(rule("example.com/x").to_string(), "https://example.com/x");
    assert_eq!(
        rule("example.com:8443/x").to_string(),
        "https://example.com:8443/x"
    );
    assert_eq!(
        rule("example.com:*/admin").to_string(),
        "https://example.com:*/admin"
    );
    // an explicit :443 equals the default, so it renders bare (== `https://github.com`)
    assert_eq!(rule("github.com:443").to_string(), "https://github.com");
    assert_eq!(
        rule("github.com:80,443,8443").to_string(),
        "https://github.com:80,443,8443"
    );
    assert_eq!(
        rule("internal.test:8000-8100").to_string(),
        "https://internal.test:8000-8100"
    );
    assert_eq!(rule("github.com:*").to_string(), "https://github.com:*");
    // {80,443} is no longer the default, so it now renders explicitly (sorted)
    assert_eq!(
        rule("github.com:443,80").to_string(),
        "https://github.com:80,443"
    );
    // IPv6: bare needs no brackets; a non-default port spec re-brackets it; :443 is absorbed
    assert_eq!(rule("::1").to_string(), "https://::1");
    assert_eq!(rule("[::1]:443").to_string(), "https://::1");
    assert_eq!(
        rule("[2001:db8::1]:*").to_string(),
        "https://[2001:db8::1]:*"
    );
    // a path rule with an IPv6 host stays bracketed
    assert_eq!(
        rule("[::1]:8080/secret").to_string(),
        "https://[::1]:8080/secret"
    );
    assert_eq!(
        rule("[2001:db8::1]/a/b").to_string(),
        "https://[2001:db8::1]/a/b"
    );
    // every rendered form re-classifies to the same rule (canonical, stable)
    for s in [
        "1.2.3.4",
        "github.com",
        "*.nixos.org",
        "example.com:8443/x",
        "github.com:80,443,8443",
        "[2001:db8::1]:*",
    ] {
        assert_eq!(
            classify(s).unwrap(),
            classify(&rule(s).to_string()).unwrap()
        );
    }
}

#[test]
fn a_method_prefix_attaches_to_each_kind_and_a_bare_rule_is_unspecified() {
    // a method-less rule is `Unspecified` (all verbs now, but a per-app default may narrow it);
    // an explicit `{*}` is `Any` (all verbs, never narrowed).
    assert_eq!(rule("github.com").methods, Methods::Unspecified);
    assert_eq!(rule("{*} github.com").methods, Methods::Any);
    // the prefix attaches to every structured kind and to a regex, verbs sorted + de-duped
    assert_eq!(
        rule("{GET,HEAD} github.com").methods,
        Methods::Only(vec!["GET".into(), "HEAD".into()])
    );
    assert_eq!(
        rule("{POST,GET,GET} *.nixos.org").methods,
        Methods::Only(vec!["GET".into(), "POST".into()]),
        "verbs are sorted and de-duplicated"
    );
    assert_eq!(
        rule("{GET} 1.2.3.4").methods,
        Methods::Only(vec!["GET".into()])
    );
    assert_eq!(
        rule("{PUT} example.com:443/path").methods,
        Methods::Only(vec!["PUT".into()])
    );
    // the prefix sits before `re:`, so the regex body's own `{n,m}` quantifiers are untouched
    let r = rule("{POST} re:^https://x\\.test/a{2,3}$");
    assert_eq!(r.methods, Methods::Only(vec!["POST".into()]));
    assert!(matches!(r.kind, RuleKind::Regex { .. }));
    // the kind is parsed correctly behind the prefix
    assert_eq!(
        rule("{GET} github.com:443").kind,
        RuleKind::Host("github.com".into(), Ports::Ranges(vec![(443, 443)]))
    );
}

#[test]
fn a_method_prefix_round_trips_through_display() {
    // a qualified rule renders `{V,V} <scheme><rule>` and round-trips; the verbs are normalized,
    // the implicit https:// shown, and the default :443 absorbed.
    assert_eq!(
        rule("{GET,HEAD} github.com:443").to_string(),
        "{GET,HEAD} https://github.com"
    );
    // a regex shows its method prefix but no scheme (the pattern carries its own)
    assert_eq!(
        rule("{POST} re:^https://x/$").to_string(),
        "{POST} re:^https://x/$"
    );
    assert_eq!(
        rule("{HEAD,GET} example.com/p").to_string(),
        "{GET,HEAD} https://example.com/p",
        "display shows the sorted set and the scheme"
    );
    // a method-less L7 rule renders the implicit scheme (its canonical equal form)
    assert_eq!(rule("github.com").to_string(), "https://github.com");
    // an explicit `{*}` (all verbs) round-trips with its prefix
    assert_eq!(rule("{*} github.com").to_string(), "{*} https://github.com");
}

#[test]
fn apply_default_methods_rewrites_only_unspecified_l7_allow_rules() {
    // An app's read-by-default posture: an unscoped (Unspecified) L7 allow inherits the default;
    // an explicit `{*}` or `{VERB}` keeps its verbs; a deny is untouched (stays broad); a raw
    // `tcp://` rule has no methods and must not gain an (invalid) prefix. Distinct hosts so each
    // verdict is unambiguous.
    let mut p = EgressPolicy::new(
        vec![
            rule("read.test"),           // Unspecified L7 → rewritten to the default
            rule("{*} open.test"),       // explicit all-verbs → kept
            rule("{POST} post.test"),    // explicit set → kept
            rule("tcp://raw.test:5432"), // L4 raw → untouched (no methods)
        ],
        vec![rule("evil.test")], // deny stays broad (all verbs)
    );
    p.apply_default_methods(&Methods::Only(vec!["GET".into(), "HEAD".into()]));
    let allow = p.allow_rules();
    assert_eq!(
        allow[0].methods,
        Methods::Only(vec!["GET".into(), "HEAD".into()]),
        "an Unspecified L7 allow inherits the default"
    );
    assert_eq!(allow[1].methods, Methods::Any, "an explicit {{*}} is kept");
    assert_eq!(
        allow[2].methods,
        Methods::Only(vec!["POST".into()]),
        "an explicit verb set is kept"
    );
    assert_eq!(
        allow[3].methods,
        Methods::Unspecified,
        "a raw tcp:// rule keeps no methods (it would be an invalid prefix)"
    );
    assert_eq!(
        p.deny_rules()[0].methods,
        Methods::Unspecified,
        "a deny rule is never narrowed by default_methods"
    );

    // The effect is real at match time: the unscoped host is now read-only.
    assert!(p.permits("read.test", 443, "/"), "GET still passes");
    assert!(
        matches!(
            p.explain("read.test", 443, "/", "POST"),
            Decision::DeniedDefault
        ),
        "POST to the unscoped host is denied after the default narrows it"
    );
    // the {*} host still takes every verb.
    assert!(matches!(
        p.explain("open.test", 443, "/", "POST"),
        Decision::AllowedBy(_)
    ));

    // an `Any` default (an app's `default_methods = ["*"]`) is a no-op — it leaves rules
    // all-verbs (Unspecified), so the app opts out of read-by-default.
    let mut q = EgressPolicy::new(vec![rule("read.test")], vec![]);
    q.apply_default_methods(&Methods::Any);
    assert_eq!(q.allow_rules()[0].methods, Methods::Unspecified);

    // parse_default_methods: `["*"]` → Any; a verb list → Only; empty / mixed-`*` rejected.
    assert_eq!(parse_default_methods(&["*".into()]).unwrap(), Methods::Any);
    assert_eq!(
        parse_default_methods(&["POST".into(), "GET".into()]),
        Ok(Methods::Only(vec!["GET".into(), "POST".into()])),
        "verbs are sorted and de-duplicated"
    );
    assert!(parse_default_methods(&[]).is_err());
    assert!(parse_default_methods(&["GET".into(), "*".into()]).is_err());
    assert!(parse_default_methods(&["GET,*".into()]).is_err());
    assert!(parse_default_methods(&["*,*".into()]).is_err());
    assert!(parse_default_methods(&["lower".into()]).is_err());
}

#[test]
fn rejects_a_malformed_method_prefix() {
    for bad in [
        "{} github.com",         // empty set
        "{GET,} github.com",     // trailing empty item
        "{,GET} github.com",     // leading empty item
        "{get} github.com",      // lowercase
        "{GET POST} github.com", // space instead of comma (not all uppercase)
        "{GET github.com",       // unterminated
        "{GE1} github.com",      // a digit is not a method letter
    ] {
        assert!(classify(bad).is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn a_method_restricted_rule_matches_only_those_verbs() {
    // a GET/HEAD-only allow: reads pass, a write falls to deny-by-default
    let p = allow(&["{GET,HEAD} api.test:443"]);
    assert!(
        p.permits("api.test", 443, "/x"),
        "GET (the permits default) passes"
    );
    assert!(
        matches!(
            p.explain("api.test", 443, "/x", "head"),
            Decision::AllowedBy(_)
        ),
        "method match is case-insensitive (HEAD)"
    );
    assert_eq!(
        p.explain("api.test", 443, "/x", "POST"),
        Decision::DeniedDefault,
        "a write is not permitted by a GET/HEAD-only allow"
    );
    // a method-less rule admits every verb
    let q = allow(&["other.test:443"]);
    assert!(matches!(
        q.explain("other.test", 443, "/x", "DELETE"),
        Decision::AllowedBy(_)
    ));
}

#[test]
fn a_method_can_be_denied_out_of_an_open_host() {
    // open the host for all verbs, then deny just POST — deny wins for that verb only
    let p = EgressPolicy::new(
        vec![rule("api.test:443")],
        vec![rule("{POST} api.test:443")],
    );
    assert!(matches!(
        p.explain("api.test", 443, "/x", "GET"),
        Decision::AllowedBy(_)
    ));
    assert!(matches!(
        p.explain("api.test", 443, "/x", "POST"),
        Decision::DeniedBy(_)
    ));
}

#[test]
fn method_denied_distinguishes_a_verb_block_from_an_unknown_host() {
    let p = allow(&["{GET} api.test:443"]);
    // the host is allowed, but POST is not its verb → "denied because of method"
    assert!(p.method_denied("api.test", 443, "/x", "POST"));
    assert!(
        p.method_denied("api.test", 443, "/x", "post"),
        "case-insensitive"
    );
    // GET is permitted, so it is not a method-block
    assert!(!p.method_denied("api.test", 443, "/x", "GET"));
    // a host no allow rule names at all is not a method-block (it is just unknown)
    assert!(!p.method_denied("other.test", 443, "/x", "POST"));
    // a method-less allow never reports a method-block
    let q = allow(&["api.test:443"]);
    assert!(!q.method_denied("api.test", 443, "/x", "POST"));
}

#[test]
fn a_tcp_allow_splices_only_its_host_and_port() {
    let p = allow(&["tcp://ssh.example.com:22"]);
    assert!(matches!(
        p.l4_decision("ssh.example.com", 22),
        L4Decision::Splice(_)
    ));
    // a different port on the same host is not the splice's concern → falls to the L7 path
    assert_eq!(p.l4_decision("ssh.example.com", 2222), L4Decision::NoMatch);
    // a different host is not spliced
    assert_eq!(p.l4_decision("other.example.com", 22), L4Decision::NoMatch);
    // and the host carries no L7 rule, so the inspected path denies it
    assert_eq!(
        p.explain("ssh.example.com", 22, "/", "GET"),
        Decision::DeniedDefault
    );
}

#[test]
fn only_an_allowed_tcp_rule_reports_that_a_splice_can_happen() {
    // What the cage's trust anchor has to carry hangs on this one answer, so each way of *not*
    // being a splice is asserted rather than assumed.
    assert!(!allow(&[]).splices_any(), "an empty policy splices nothing");
    assert!(
        !allow(&["api.example.com", "http://plain.example.com/x"]).splices_any(),
        "both inspected layers terminate at the proxy's own leaf"
    );
    assert!(
        allow(&["api.example.com", "tcp://db.example.com:5432"]).splices_any(),
        "one tcp:// rule among inspected ones is enough"
    );
    // A deny never opens a splice, so a tcp:// deny alone does not report one.
    assert!(
        !EgressPolicy::new(vec![], vec![rule("tcp://db.example.com:5432")]).splices_any(),
        "a deny names a destination that is never reached"
    );
    // And a deny that suppresses the only splice still reports one: the answer over-reports on
    // purpose (roots nothing needs cost bytes; missing roots would fail a handshake).
    let suppressed = EgressPolicy::new(
        vec![rule("tcp://db.example.com:5432")],
        vec![rule("db.example.com:*")],
    );
    assert!(matches!(
        suppressed.l4_decision("db.example.com", 5432),
        L4Decision::Suppressed(_)
    ));
    assert!(suppressed.splices_any());
}

#[test]
fn the_l4_and_l7_layers_are_partitioned() {
    // an L7 allow never enables a raw splice...
    let l7 = allow(&["api.example.com:443"]);
    assert_eq!(l7.l4_decision("api.example.com", 443), L4Decision::NoMatch);
    // ...and a tcp:// (L4) allow never satisfies the inspected L7 verdict.
    let l4 = allow(&["tcp://api.example.com:443"]);
    assert_eq!(
        l4.explain("api.example.com", 443, "/", "GET"),
        Decision::DeniedDefault
    );
    assert!(matches!(
        l4.l4_decision("api.example.com", 443),
        L4Decision::Splice(_)
    ));
}

/// The partition holds for **deny** as well as for allow, and the two other planes do not
/// share it. Pinned because nothing else states it and the three planes disagree on purpose.
///
/// The inspected plane consults only its own layer's denies: a `tcp://` or `http://` deny names
/// a plane, and naming one plane is not naming another. The cleartext and splice planes match a
/// deny by host and port whatever layer wrote it, which is what makes a **host-level** deny the
/// one spelling that reaches everywhere — the spelling the guide tells an operator to use.
///
/// So the asymmetry is real and it is one-way, and a reader who does not know which way round
/// it goes cannot work it out from the rules: that is what this test is for.
#[test]
fn a_scheme_qualified_deny_names_a_plane_and_only_binds_that_plane() {
    let inspected_allow = || vec![rule("api.example.com:443")];

    // A `tcp://` deny does not reach the inspected verdict...
    let by_tcp = EgressPolicy::new(inspected_allow(), vec![rule("tcp://api.example.com:443")]);
    assert!(
        matches!(
            by_tcp.explain("api.example.com", 443, "/", "GET"),
            Decision::AllowedBy(_)
        ),
        "a tcp:// deny governs the splice decision, not the inspected one"
    );
    // ...nor does an `http://` one, on the port it would have to name to match at all.
    let by_http = EgressPolicy::new(inspected_allow(), vec![rule("http://api.example.com:443")]);
    assert!(matches!(
        by_http.explain("api.example.com", 443, "/", "GET"),
        Decision::AllowedBy(_)
    ));

    // The spelling that does reach it is the host-level one, which is what the guide shows.
    let bare = EgressPolicy::new(inspected_allow(), vec![rule("api.example.com:443")]);
    assert!(matches!(
        bare.explain("api.example.com", 443, "/", "GET"),
        Decision::DeniedBy(_)
    ));

    // And the other two planes take that same `tcp://` deny, whatever layer wrote it: the
    // inspected plane is the one that scopes, not the schemes that are scoped.
    let clear = EgressPolicy::new(
        vec![rule("http://api.example.com:443")],
        vec![rule("tcp://api.example.com:443")],
    );
    assert!(matches!(
        clear.explain_clear("api.example.com", 443, "/", "GET"),
        Decision::DeniedBy(_)
    ));
    let spliced = EgressPolicy::new(
        vec![rule("tcp://api.example.com:443")],
        vec![rule("http://api.example.com:443")],
    );
    assert!(matches!(
        spliced.l4_decision("api.example.com", 443),
        L4Decision::Suppressed(_)
    ));
}

#[test]
fn a_host_level_deny_suppresses_a_splice_deny_wins() {
    // an L7 bare deny on the host suppresses a tcp:// allow → Suppressed (the connection goes to
    // the inspected path, where it is denied) — `deny host` cannot be bypassed by a `tcp://` allow.
    let p = EgressPolicy::new(
        vec![rule("tcp://api.example.com:443")],
        vec![rule("api.example.com")],
    );
    assert!(matches!(
        p.l4_decision("api.example.com", 443),
        L4Decision::Suppressed(_)
    ));

    // a tcp:// subdomain allow carved by a tcp:// host deny: the carved host is suppressed, a
    // sibling still splices.
    let q = EgressPolicy::new(
        vec![rule("tcp://*.corp:5432")],
        vec![rule("tcp://secret.corp:5432")],
    );
    assert!(matches!(
        q.l4_decision("secret.corp", 5432),
        L4Decision::Suppressed(_)
    ));
    assert!(matches!(
        q.l4_decision("db.corp", 5432),
        L4Decision::Splice(_)
    ));

    // a *path-specific* deny does NOT suppress a splice: it cannot match the path-less CONNECT
    // request (a raw stream has no path) — the documented L4 tradeoff. A *host-level* regex deny,
    // which carries no path, does suppress (the dedicated test below).
    let r = EgressPolicy::new(
        vec![rule("tcp://api.example.com:443")],
        vec![rule("api.example.com/secret")],
    );
    assert!(matches!(
        r.l4_decision("api.example.com", 443),
        L4Decision::Splice(_)
    ));
}

#[test]
fn a_host_level_regex_or_url_deny_suppresses_a_splice() {
    // The deny-wins guarantee reaches the splice path: a deny that matches the path-less CONNECT
    // request (`https://host[:port]/`) suppresses a `tcp://` allow, so `deny host` cannot be
    // bypassed by raw-splicing the same host. (Ports below are 443, which lies in both the old
    // {80,443} bare default and the later {443} one, so these stay stable across that change.)

    // a host-level regex deny (no path) matches the synthetic URL → suppresses the splice, and
    // the decision names the deciding deny (so `sbx test net` can explain why it did not splice).
    let p = EgressPolicy::new(
        vec![rule("tcp://evil.com:443")],
        vec![rule(r"re:^https://evil\.com")],
    );
    assert!(matches!(
        p.l4_decision("evil.com", 443),
        L4Decision::Suppressed(_)
    ));

    // a Url deny on the root subtree (`/*`) matches the path-less request → suppresses.
    let q = EgressPolicy::new(vec![rule("tcp://evil.com:443")], vec![rule("evil.com/*")]);
    assert!(matches!(
        q.l4_decision("evil.com", 443),
        L4Decision::Suppressed(_)
    ));

    // a *path-specific* regex deny does NOT match the path-less request → the splice proceeds
    // (the raw stream has no path; block the host with a host-level deny instead).
    let r = EgressPolicy::new(
        vec![rule("tcp://evil.com:443")],
        vec![rule(r"re:^https://evil\.com/secret")],
    );
    assert!(matches!(
        r.l4_decision("evil.com", 443),
        L4Decision::Splice(_)
    ));

    // a regex deny on a *different* host does not suppress.
    let s = EgressPolicy::new(
        vec![rule("tcp://evil.com:443")],
        vec![rule(r"re:^https://other\.com")],
    );
    assert!(matches!(
        s.l4_decision("evil.com", 443),
        L4Decision::Splice(_)
    ));
}

#[test]
fn a_splice_suppression_is_port_scoped_for_structured_denies_but_not_regex() {
    // The asymmetry to know: a host-level regex deny matches *every* port (the synthetic URL is
    // `https://host:port/`, and `^https://h` matches any of them), so it blocks a splice on any
    // port. A *structured* host deny is bound to its port set, so it blocks only those ports.
    // Port 22 is outside a bare host's default, 443, so the structured deny leaves it to splice.
    let by_regex = EgressPolicy::new(
        vec![rule("tcp://evil.com:22")],
        vec![rule(r"re:^https://evil\.com")],
    );
    assert!(matches!(
        by_regex.l4_decision("evil.com", 22),
        L4Decision::Suppressed(_)
    ));

    // an explicit `:*` deny is port-agnostic and also suppresses every port.
    let by_star = EgressPolicy::new(vec![rule("tcp://evil.com:22")], vec![rule("evil.com:*")]);
    assert!(matches!(
        by_star.l4_decision("evil.com", 22),
        L4Decision::Suppressed(_)
    ));

    // a bare structured host deny (default port only) does NOT reach a :22 splice — to block all
    // ports use `deny evil.com:*` or a port-agnostic regex.
    let by_bare = EgressPolicy::new(vec![rule("tcp://evil.com:22")], vec![rule("evil.com")]);
    assert!(matches!(
        by_bare.l4_decision("evil.com", 22),
        L4Decision::Splice(_)
    ));
}

#[test]
fn a_splice_is_strictly_opt_in_even_under_allow_by_default() {
    // a denylist (allow-by-default) posture must NOT silently splice everything — only an
    // explicit tcp:// allow does, so an un-ruled host still takes the inspected L7 path.
    let p = EgressPolicy::new(vec![], vec![]).with_default(DefaultAction::Allow);
    assert_eq!(
        p.l4_decision("anything.example.com", 22),
        L4Decision::NoMatch
    );
}

#[test]
fn parse_tcp_target_requires_an_explicit_port() {
    assert_eq!(
        parse_tcp_target("tcp://ssh.example.com:22").unwrap(),
        ("ssh.example.com".to_string(), 22)
    );
    assert_eq!(
        parse_tcp_target("tcp://[2001:db8::1]:5432").unwrap(),
        ("2001:db8::1".to_string(), 5432)
    );
    // a bare IPv4 with a port
    assert_eq!(
        parse_tcp_target("tcp://10.0.0.1:6379").unwrap(),
        ("10.0.0.1".to_string(), 6379)
    );
    // the port is required, a path is rejected, the scheme must be tcp://, and 0 is invalid
    assert!(parse_tcp_target("tcp://ssh.example.com").is_err());
    assert!(parse_tcp_target("tcp://ssh.example.com:22/x").is_err());
    assert!(parse_tcp_target("https://ssh.example.com:22").is_err());
    assert!(parse_tcp_target("tcp://ssh.example.com:0").is_err());
    assert!(parse_tcp_target("tcp://ssh.example.com:notaport").is_err());
}

#[test]
fn l4_l7_conflicts_flags_an_overlapping_host_conservatively() {
    // exact host + overlapping ports between a tcp:// allow and an L7 rule → flagged
    let p = EgressPolicy::new(
        vec![
            rule("tcp://api.example.com:443"),
            rule("api.example.com:443"),
        ],
        vec![],
    );
    assert_eq!(p.l4_l7_conflicts(), vec!["api.example.com".to_string()]);

    // an L7 *path* deny on the same host:port is the real footgun (the deny can't apply to the
    // spliced traffic) — flagged too
    let q = EgressPolicy::new(
        vec![rule("tcp://api.example.com:443")],
        vec![rule("api.example.com/secret")],
    );
    assert_eq!(q.l4_l7_conflicts(), vec!["api.example.com".to_string()]);

    // disjoint ports are NOT a conflict (tcp on :22, the bare L7 host on 443)
    let r = EgressPolicy::new(
        vec![rule("tcp://ssh.example.com:22"), rule("ssh.example.com")],
        vec![],
    );
    assert!(r.l4_l7_conflicts().is_empty());

    // a `*.domain` or `re:` host is not flagged (overlap undecidable → no false positive), and a
    // host reached only by L4 has no conflict
    let s = EgressPolicy::new(
        vec![rule("tcp://*.corp:5432"), rule("db.corp:5432")],
        vec![rule("re:.*example.*")],
    );
    assert!(s.l4_l7_conflicts().is_empty());

    // each conflicting host is reported once, even with several matching L7 rules
    let t = EgressPolicy::new(
        vec![rule("tcp://h.example:443"), rule("h.example:443")],
        vec![rule("h.example/a"), rule("h.example/b")],
    );
    assert_eq!(t.l4_l7_conflicts(), vec!["h.example".to_string()]);
}

/// An inspected rule is told to be without effect on a splice exactly where it is. A `deny` that
/// names no path closes the splice, whatever methods it names, since a splice has none: it is
/// flagged only where the connection goes through all the same.
#[test]
fn a_deny_that_closes_a_splice_is_not_told_to_be_without_effect() {
    for (deny, flagged) in [
        ("h.test", false),
        ("h.test:*", false),
        ("h.test:400-500", false),
        ("{POST} h.test", false),
        ("h.test/*", false),
        ("h.test/secret", true),
        ("h.test/secret/*", true),
        ("{POST} h.test/secret", true),
    ] {
        let p = EgressPolicy::new(vec![rule("tcp://h.test:443")], vec![rule(deny)]);
        assert_eq!(!p.l4_l7_conflicts().is_empty(), flagged, "deny {deny}");
        let spliced = matches!(p.l4_decision("h.test", 443), L4Decision::Splice(_));
        assert_eq!(spliced, flagged, "deny {deny}");
    }
    // It is only of the ports it names that a `deny` says anything.
    let elsewhere = EgressPolicy::new(vec![rule("tcp://h.test:22")], vec![rule("h.test")]);
    assert!(elsewhere.l4_l7_conflicts().is_empty());
    assert!(matches!(
        elsewhere.l4_decision("h.test", 22),
        L4Decision::Splice(_)
    ));
    // An `allow` beside the splice is still without effect on it.
    let both = EgressPolicy::new(
        vec![rule("tcp://h.test:443"), rule("h.test")],
        vec![rule("h.test:80")],
    );
    assert_eq!(both.l4_l7_conflicts(), ["h.test"]);
}

#[test]
fn a_secret_to_rule_is_l7_by_construction() {
    // a `tcp://` rule is host-level only and `host_port_rule` (the ask-remembered rule) is L7 —
    // both feed paths that must never be raw-spliced credential targets. (The secret `to`
    // validator rejecting a tcp:// `to` is covered in the config tests; here just pin the layer.)
    assert_eq!(host_port_rule("h", 443).layer, Layer::L7);
}

/// What a live answer remembers is the rule its own text reads as, for a name and for an address of
/// either family however the request spelled it. Were it not, the rule could be let go of only by
/// the text it is listed under, and a listed IPv6 address would read as another one.
#[test]
fn a_remembered_destination_is_the_rule_its_text_reads_as() {
    for (host, port, text) in [
        ("H.test", 8443, "https://h.test:8443"),
        ("1.2.3.4", 443, "https://1.2.3.4"),
        ("1.2.3.4", 8443, "https://1.2.3.4:8443"),
        ("2001:db8::1", 443, "https://2001:db8::1"),
        ("2001:DB8:0::1", 8443, "https://[2001:db8::1]:8443"),
    ] {
        let remembered = host_port_rule(host, port);
        assert_eq!(remembered.to_string(), text);
        assert_eq!(remembered, rule(text), "{host}:{port}");
        assert!(rule_matches(&remembered, host, port, "/v1"), "{text}");
        assert!(!rule_matches(&remembered, host, port - 1, "/v1"), "{text}");
    }
}

/// Port 0 is not a port, and the three surfaces that read one say so alike.
///
/// A rule's port went through `parse_port` and was refused; a `tcp://` target was refused with its
/// own message; a request target parsed straight to `u16` and accepted it. Nothing opened — nothing
/// listens on 0 and the connection would fail — but one value with three answers is how a grammar
/// starts meaning different things in different places.
#[test]
fn port_zero_is_refused_wherever_a_port_is_read() {
    assert!(classify("api.test:0").is_err(), "a rule's port");
    assert!(
        classify("tcp://db.test:0").is_err(),
        "a `tcp://` target's port"
    );
    assert!(
        parse_url_target("https://api.test:0/x").is_err(),
        "a request target's port"
    );
    // And the ports that are ports still parse, in all three.
    assert!(classify("api.test:443").is_ok());
    assert!(classify("tcp://db.test:5432").is_ok());
    assert!(parse_url_target("https://api.test:8443/x").is_ok());
}

/// A target names a host with an underscore as a CONNECT does: a rule cannot write one, but a TLS
/// server name may carry one, so `h_t.test` was taken to the policy through a tunnel and refused
/// as malformed in a URL. What no name can carry is still refused.
#[test]
fn a_target_names_a_host_with_an_underscore_as_a_connect_does() {
    assert_eq!(parse_url_target("https://h_t.test/").unwrap().0, "h_t.test");
    assert_eq!(
        parse_tcp_target("tcp://_srv.h.test:22").unwrap(),
        ("_srv.h.test".to_string(), 22)
    );
    let long_label = format!("{}.test", "a".repeat(64));
    let long_name = format!("{}test", "a.".repeat(125));
    for host in ["a..b", "-h.test", "h-.test", &long_label, &long_name] {
        assert!(
            parse_url_target(&format!("https://{host}/")).is_err(),
            "URL `{host}`"
        );
        assert!(
            parse_tcp_target(&format!("tcp://{host}:22")).is_err(),
            "tcp:// `{host}`"
        );
    }
    assert!(
        classify("h_t.test").is_err(),
        "a rule still cannot write one"
    );
}

/// A request's authority is read to one grammar wherever it is read: brackets hold an IPv6
/// address and nothing else, a port is digits, and an IPv6 address that carries a port is
/// bracketed. A URL and a `tcp://` target each had their own reading, and each took spellings the
/// `Host` header refused: `2001:db8::1:443` was cut at its last `:`, although a rule written the
/// same way names the address `2001:db8::1:443`.
#[test]
fn a_target_authority_is_read_to_the_one_request_grammar() {
    use AuthorityFault::*;
    for (authority, fault) in [
        ("[::1", Unterminated),
        ("[1.2.3.4]:443", NotIpv6),
        ("[h.test]:443", NotIpv6),
        ("[::1]x", AfterBracket),
        ("::1:443", BareColon),
        ("2001:db8::1:443", BareColon),
        ("h.test:443:443", BareColon),
        ("h.test:", Port),
        ("h.test:+443", Port),
        ("h.test: 443", Port),
        ("h.test:443\u{a0}", Port),
        ("h.test:65536", Port),
        ("h.test:0", Port),
    ] {
        assert_eq!(
            split_request_authority(authority),
            Err(fault),
            "`{authority}`"
        );
        assert!(
            parse_url_target(&format!("https://{authority}/")).is_err(),
            "URL `{authority}`"
        );
        assert!(
            parse_tcp_target(&format!("tcp://{authority}")).is_err(),
            "tcp:// `{authority}`"
        );
    }
    assert_eq!(
        split_request_authority("[::1]:0443"),
        Ok(("::1", Some(443)))
    );
    assert_eq!(split_request_authority("h.test"), Ok(("h.test", None)));
    // The rule the refused spelling reads as: an address with no port.
    assert_eq!(
        rule("2001:db8::1:443").kind,
        RuleKind::Ip("2001:db8::1:443".parse().unwrap(), Ports::default())
    );
    assert_eq!(
        parse_url_target("https://[::1]:0443/").unwrap(),
        ("::1".to_string(), 443, "/".to_string())
    );
    assert_eq!(
        parse_tcp_target("tcp://[::1]:22").unwrap(),
        ("::1".to_string(), 22)
    );
}

/// An entry whose host still carries a colon is malformed, and is dropped as one.
///
/// The `:port` split takes the rightmost colon and only before a numeric suffix. That is right for a
/// hostname and wrong for anything else carrying one: `2001:db8::1` came out as the host `2001:db8:`
/// on port 1 and then displayed itself back as `2001:db8::1`, so the table showed an address while
/// the matcher held a name no CONNECT target can equal; `host:` kept its colon the same way. The
/// module's contract for a malformed entry is a warning and a drop, which is what both get now —
/// the host simply stays HTTP/1.1, which is where it already was.
#[test]
fn an_http2_entry_whose_host_keeps_a_colon_is_malformed() {
    for entry in ["2001:db8::1", "host:", "grpc.example.com:http"] {
        assert!(
            Http2Host::parse(entry).is_none(),
            "`{entry}` is not a `host[:port]` and must be dropped, not silently kept"
        );
    }
    // What the split is for still works, and so does the wildcard it coexists with.
    assert!(Http2Host::parse("grpc.example.com").is_some());
    assert!(Http2Host::parse("grpc.example.com:9001").is_some());
    assert!(Http2Host::parse("*.example.com:443").is_some());
}

/// A host no request can carry is malformed too, by the same contract: the proxy hands on only a
/// host [`is_request_host`] accepts, so an entry outside it matches nothing, and `sbx config show`
/// would print it back as written, escape sequence or right-to-left override included.
#[test]
fn an_http2_entry_whose_host_no_request_can_carry_is_malformed() {
    for entry in [
        "h\u{202e}moc.elpmaxe",
        "a\u{1b}[2Jb.example.com",
        "grpc\nsbx: note: example.com",
        "b\u{fc}cher.example",
        "a b.example.com",
        "*.exa\u{2066}mple.com:443",
    ] {
        assert!(
            Http2Host::parse(entry).is_none(),
            "`{}` names no request host and must be dropped",
            entry.escape_debug()
        );
    }
    // A TLS server name may carry an underscore, and an address is a host too.
    assert!(Http2Host::parse("h_t.example.com").is_some());
    assert!(Http2Host::parse("10.0.0.7:50051").is_some());
    assert!(Http2Host::parse("GRPC.Example.COM.").is_some());
}

#[test]
fn http2_host_parses_bare_host_and_host_port() {
    // A bare host matches any port; a `host:port` pins that port. The host is canonicalized (the
    // trailing FQDN dot is stripped, matching the proxy's `connect_host`).
    let bare = Http2Host::parse("grpc.example.com").unwrap();
    assert_eq!(bare.display(), "grpc.example.com");
    let scoped = Http2Host::parse("grpc.example.com:9001").unwrap();
    assert_eq!(scoped.display(), "grpc.example.com:9001");
    assert_eq!(
        Http2Host::parse("grpc.example.com.:443").unwrap().display(),
        "grpc.example.com:443"
    );
    // A `*.domain` wildcard round-trips through display, with and without a port.
    assert_eq!(
        Http2Host::parse("*.example.com").unwrap().display(),
        "*.example.com"
    );
    assert_eq!(
        Http2Host::parse("*.example.com:443").unwrap().display(),
        "*.example.com:443"
    );
    // Malformed → None (dropped with a warning by the config layer, fail-closed): an empty
    // entry, a bare `*.` with no domain, or a port that is not a valid u16.
    assert!(Http2Host::parse("").is_none());
    assert!(Http2Host::parse("   ").is_none());
    assert!(Http2Host::parse("*.").is_none());
    assert!(Http2Host::parse("host:99999").is_none());
}

#[test]
fn http2_host_matches_by_optional_port() {
    // A `None` port matches any port; a `Some(port)` matches only that port.
    let any = Http2Host::parse("h.example.com").unwrap();
    assert!(any.matches("h.example.com", 443));
    assert!(any.matches("h.example.com", 9001));
    assert!(!any.matches("other.example.com", 443));

    let pinned = Http2Host::parse("h.example.com:9001").unwrap();
    assert!(pinned.matches("h.example.com", 9001));
    assert!(!pinned.matches("h.example.com", 443));

    // A `*.domain` wildcard matches the apex and any subdomain, spoof-safe (a leading `.` is
    // required), and still honours the optional port. This is the same suffix-safe rule the
    // `allow`/`deny` `*.domain` kind uses.
    let wild = Http2Host::parse("*.example.net").unwrap();
    assert!(wild.matches("example.net", 443)); // apex
    assert!(wild.matches("api5.example.net", 443)); // subdomain
    assert!(wild.matches("agent.api5.example.net", 443)); // nested subdomain
    assert!(!wild.matches("example.net.evil.com", 443)); // lookalike suffix → no match
    assert!(!wild.matches("notexample.net", 443)); // must break on a dot, not a substring
    let wild_pinned = Http2Host::parse("*.example.net:443").unwrap();
    assert!(wild_pinned.matches("api5.example.net", 443));
    assert!(!wild_pinned.matches("api5.example.net", 8443)); // wrong port
}

#[test]
fn speaks_http2_only_for_designated_hosts() {
    // `speaks_http2` is orthogonal to the verdict — it just selects the transport for a CONNECT
    // target. It survives the built-in union and carries the port granularity.
    let policy = EgressPolicy::new(vec![rule("grpc.example.com:9001")], vec![])
        .with_http2(vec![Http2Host::parse("grpc.example.com:9001").unwrap()]);
    assert!(policy.speaks_http2("grpc.example.com", 9001));
    assert!(!policy.speaks_http2("grpc.example.com", 443));
    assert!(!policy.speaks_http2("rest.example.com", 443));
    // A policy with no http2 entry never selects h2.
    assert!(!EgressPolicy::new(vec![], vec![]).speaks_http2("grpc.example.com", 9001));
}

/// A `*` inside a path rule is refused at parse time, rather than becoming a literal segment.
///
/// `deny = ["api.test/*/secrets"]` reads as "the secrets page of every organisation" and matched
/// only the path that really contains a star, so the rule refused nothing and said nothing. A
/// `deny` that silently means less than it says is the worst direction for this grammar to fail
/// in, and it refuses every other unmeaning rule loudly: a wildcard host, a bad port, an
/// unsupported scheme, a query string.
#[test]
fn a_wildcard_inside_a_path_rule_is_refused_rather_than_read_as_a_literal() {
    let err = classify("api.test/*/secrets").unwrap_err();
    assert!(
        err.contains('*') && err.contains("re:"),
        "the refusal names the problem and the escape hatch: {err}"
    );
    // The two forms that do work are untouched, so the refusal cannot be satisfied by rejecting
    // stars outright.
    assert!(
        classify("api.test/orgs/*").is_ok(),
        "a trailing `/*` is the subtree form and stays valid"
    );
    assert!(
        classify("re:^https://api\\.test/[^/]+/secrets$").is_ok(),
        "and the pattern is expressible where patterns work"
    );
    // A rule with no star at all is still a rule.
    assert!(classify("api.test/orgs/secrets").is_ok());
}

/// A query string written into a path rule is refused at parse time.
///
/// The request side drops a query before matching and the rule side kept it, so
/// `allow = ["files.test/exec?cmd=ls"]` — written to open one call — matched `/exec` with any
/// query at all, while `sbx test net` printed the rule back with the query still attached. A rule
/// that cannot mean what it says is an error its author should see; `re:` is where a query belongs.
#[test]
fn a_query_string_in_a_path_rule_is_refused_rather_than_silently_widening_it() {
    let err = classify("files.test/exec?cmd=ls").unwrap_err();
    assert!(
        err.contains("query string") && err.contains("re:"),
        "the refusal names the problem and the escape hatch: {err}"
    );
    // The same rule without a query is still a rule, so the refusal cannot be satisfied by
    // rejecting path rules.
    assert!(classify("files.test/exec").is_ok());
    // And a query is expressible where it actually works.
    assert!(classify("re:^https://files\\.test/exec\\?cmd=ls$").is_ok());
}

/// A `re:` pattern anchored on a text no tested URL begins with is refused, because it can never
/// match.
///
/// `Request::new` rebuilds the URL a `re:` rule is tested against as `https://<authority><path>`
/// for every request, the cleartext plane included. So `re:^http://internal\.corp` — the natural
/// spelling for narrowing a cleartext host one has just opened — matched nothing and said nothing,
/// and so did its spellings with a flag, a group or another case, and a pattern anchored on the
/// host. A deny that cannot deny is the worst shape a rule can take: it reads as protection.
///
/// Each refused pattern is shown to match none of the sample URLs, and each admitted one to match a
/// real one, so the test pins the boundary rather than asserting it: a head the reading cannot
/// follow for certain is never refused.
#[test]
fn a_regex_rule_anchored_on_a_text_no_url_begins_with_is_refused() {
    let urls = [
        "https://internal.corp/",
        "https://files.test/x",
        "https://x/",
    ];
    for pattern in [
        "^http://internal\\.corp",
        "^tcp://internal\\.corp",
        "^ws://internal\\.corp",
        "(?i)^http://files\\.test/",
        "^HTTP://files\\.test/",
        "^(http://)files\\.test/",
        "^(?:http://)files\\.test/",
        "^(?i)HTTP://x",
        "\\Ahttp://x",
        "^internal\\.corp",
        "^HTTPS://x",
        "^http\\:\\/\\/x",
    ] {
        let re = regex::Regex::new(pattern).unwrap();
        assert!(
            urls.iter().all(|u| !re.is_match(u)),
            "the premise: {pattern} matches none of the sample URLs"
        );
        let err = classify(&format!("re:{pattern}")).unwrap_err();
        assert!(
            err.contains("can never match") && err.contains("^https://"),
            "{pattern}: {err}"
        );
    }
    for (pattern, url) in [
        ("^https://internal\\.corp", "https://internal.corp/"),
        ("internal\\.corp", "https://internal.corp/"),
        (
            "redirect=http://internal",
            "https://x/?redirect=http://internal",
        ),
        ("^https?://files\\.test/", "https://files.test/x"),
        ("(?i)^HTTPS://X/", "https://x/"),
        ("^httpx?s://x/", "https://x/"),
        ("^https\\:\\/\\/x/", "https://x/"),
        ("^((http://))?https://x/", "https://x/"),
        ("^(http://(y))?https://x/", "https://x/"),
        ("^http://a|^https://x/", "https://x/"),
        ("(?x)^ https://x/", "https://x/"),
        ("(?i)^httpſ://x/", "https://x/"),
        ("^\\w+://x/", "https://x/"),
    ] {
        assert!(
            regex::Regex::new(pattern).unwrap().is_match(url),
            "the premise: {pattern} matches {url}"
        );
        assert!(classify(&format!("re:{pattern}")).is_ok(), "{pattern}");
    }
}

/// Every producer that composes a `host:port` owes the same answer, so the answer is pinned here.
///
/// `::1` written beside a port reads as the host `::` on port `1` — a different address. That
/// matters because the compositions are not decorative: a refusal's suggested rule, a notification,
/// a candidate net-learn record and a broker's admission warning all hand the reader a rule to copy,
/// and one composed without brackets admits something other than what was refused. The function
/// exists to be the single spelling of that; without a test, a "simplification" to `format!` reads
/// as equivalent.
#[test]
fn a_host_is_bracketed_for_display_exactly_when_a_port_would_be_ambiguous() {
    // An IPv6 literal is bracketed — the case the rule text depends on.
    assert_eq!(crate::allowlist::display_host("::1"), "[::1]");
    assert_eq!(
        crate::allowlist::display_host("2001:db8::1"),
        "[2001:db8::1]"
    );
    // Anything a colon cannot split is left exactly as it was.
    assert_eq!(crate::allowlist::display_host("10.0.0.1"), "10.0.0.1");
    assert_eq!(crate::allowlist::display_host("db.internal"), "db.internal");
    // Already bracketed stays as it is, so composing twice is not composing differently.
    assert_eq!(crate::allowlist::display_host("[::1]"), "[::1]");

    // And the composed form round-trips through the rule grammar, which is the property the
    // producers actually rely on: what is offered can be pasted back in.
    let composed = format!("tcp://{}:5432", crate::allowlist::display_host("::1"));
    assert_eq!(composed, "tcp://[::1]:5432");
    assert_eq!(
        crate::allowlist::parse_tcp_target(&composed).unwrap(),
        ("::1".to_string(), 5432)
    );
}

/// Every field of a policy crosses to the proxy, each carrying a value its constructor would not
/// give it: the literal below names every field and fills none from a default, so a field added
/// to [`EgressPolicy`] fails to compile here until someone says what it crosses as.
#[test]
fn every_field_of_a_policy_survives_the_transfer() {
    use std::time::Duration;
    let mut grouped = rule("{GET,POST} api.example.com:443,8443/v1/*");
    grouped.group = Some("example".to_string());
    let mut builtin = rule("*.nixos.org");
    builtin.builtin = true;
    let reserved =
        Reservation::new(rule("github.com:22"), vec!["/usr/bin/git".to_string()]).unwrap();
    let policy = EgressPolicy {
        reserved: Some([reserved].into()),
        unscoped: Methods::Only(vec!["GET".into(), "HEAD".into()]),
        allow: Arc::new(
            vec![
                grouped,
                builtin,
                rule("re:^https://github\\.com/myorg/"),
                rule("10.0.0.7:22"),
                rule("tcp://db.internal:5432"),
                rule("http://cleartext.example.com"),
            ]
            .into(),
        ),
        deny: Arc::new(vec![rule("{*} example.com/secret")]),
        mute: Arc::new(vec![rule("telemetry.example.com")]),
        default_action: DefaultAction::Ask,
        ask_timeout: Some(Duration::from_millis(1500)),
        suppress_ask_notice: true,
        dns_cache_ttl: Some(Duration::from_secs(7)),
        http2: vec![Http2Host::parse("*.grpc.example.com:8443").unwrap()],
        capture: crate::sandbox::control::CaptureLevel::Bodies,
        capture_body_kb: Some(12),
        websocket_secret: WebsocketSecret::Block,
        pool: false,
        ca_roots: false,
        idle_timeout: Some(Duration::from_secs(33)),
        max_connections: Some(17),
        body_max: Some(4096),
        shared_credential: Some(
            vec![vec!["a.example.com".to_string(), "b.example.com".to_string()].into_boxed_slice()]
                .into_boxed_slice(),
        ),
    };
    let bytes = policy.encode().unwrap();
    let back = EgressPolicy::decode(&bytes).unwrap();
    assert_eq!(back, policy);
    assert_eq!(back.encode().unwrap(), bytes, "a second encoding differs");
    // `==` on a rule ignores both, so they are asked of each rule.
    let flags = |p: &EgressPolicy| -> Vec<(Option<String>, bool)> {
        p.allow_rules()
            .iter()
            .map(|r| (r.group.clone(), r.builtin))
            .collect()
    };
    assert_eq!(flags(&back), flags(&policy));
    // And the compiled pattern is a working one, not only a matching string.
    let re = back
        .allow_rules()
        .iter()
        .find_map(|r| match &r.kind {
            RuleKind::Regex { re, .. } => Some(re),
            _ => None,
        })
        .expect("the `re:` rule crossed");
    assert!(re.is_match("https://github.com/myorg/repo"));
}

/// A `re:` pattern that does not compile on arrival refuses the whole policy: a proxy started on
/// the rest would enforce a policy nobody wrote.
#[test]
fn a_pattern_that_does_not_compile_on_arrival_refuses_the_policy() {
    let policy = EgressPolicy::new(vec![rule("re:^https://ok\\.example/")], Vec::new());
    let text = String::from_utf8(policy.encode().unwrap()).unwrap();
    let broken = text.replace("^https://ok\\\\.example/", "(unclosed");
    assert_ne!(broken, text, "the pattern was found in the encoding");
    let err = EgressPolicy::decode(broken.as_bytes()).expect_err("an invalid pattern is refused");
    assert!(err.to_string().contains("invalid regex"), "{err}");
    assert!(
        EgressPolicy::decode(b"{\"allow\": 3}").is_err(),
        "a malformed document is refused"
    );
}

/// A request host is taken in its canonical spelling, as an address or as a name made of the bytes
/// a name carries, and every host the absolute-form parser hands on is one.
///
/// The refused spellings are each a byte that ends a host in the URL a `re:` rule reads while the
/// resolver keeps it inside the name, or a spelling [`canonical_host`] would still change. The
/// underscore is accepted because a TLS server name may carry one and a CONNECT host must equal it.
#[test]
fn a_request_host_is_canonical_and_made_of_the_bytes_a_name_carries() {
    for host in [
        "api.test",
        "a-b.api.test",
        "foo_bar.api.test",
        "127.0.0.1",
        "::1",
        "2001:db8::1",
    ] {
        assert!(is_request_host(host), "{host:?} is a request host");
    }
    for delimiter in [
        "/", "?", "#", "@", ":", "%", " ", "\\", "[", "]", "\n", "\u{7f}", "é",
    ] {
        let host = format!("allowed.test{delimiter}.attacker.test");
        assert!(!is_request_host(&host), "{host:?} is not a request host");
    }
    for host in ["", "API.test", "api.test.", "0:0:0:0:0:0:0:1"] {
        assert!(
            !is_request_host(host),
            "{host:?} is not in its canonical spelling"
        );
    }
    for url in [
        "https://API.Test./x",
        "http://h.test:8080?q",
        "https://[0:0:0:0:0:0:0:1]/",
        "https://127.0.0.1/",
    ] {
        let (host, _, _) = parse_url_target(url).unwrap();
        assert!(is_request_host(&host), "{url}: {host:?}");
    }
}

/// A name whose last label is a number is refused, as the address the resolver would read it as,
/// by the predicate and by the parsers of a request target alike.
///
/// A rule reads such a name as a name, which an address rule never matches, while the resolver
/// returns the address it spells without asking DNS: `deny 1.1.1.1` did not refuse `0x01010101`. A
/// number anywhere but in the last label keeps the name a name.
#[test]
fn a_name_that_ends_in_a_number_is_refused_as_the_address_a_resolver_reads() {
    for host in [
        "0x01010101",
        "16843009",
        "1.1.257",
        "0x1.1.1.1",
        "01.01.01.01",
        "0177.0.0.1",
        "127.1",
        "a.123",
        "a.0x",
        "a.0xff",
    ] {
        assert!(!is_request_host(host), "{host:?} ends in a number");
        assert!(
            parse_url_target(&format!("https://{host}/")).is_err(),
            "{host:?}"
        );
        assert!(
            parse_tcp_target(&format!("tcp://{host}:22")).is_err(),
            "{host:?}"
        );
    }
    for host in [
        "1.test",
        "0x1.test",
        "123.example",
        "a1",
        "x0",
        "0xg",
        "a.0x1g",
    ] {
        assert!(is_request_host(host), "{host:?} is a name");
        assert!(
            parse_url_target(&format!("https://{host}/")).is_ok(),
            "{host:?}"
        );
    }
}

/// An IPv6 address that embeds an IPv4 is refused as a request host, by the predicate and by the
/// parsers of a request target alike, while an IPv6 address of its own is taken.
///
/// An address rule compares it as IPv6, so `deny 1.1.1.1` did not refuse `::ffff:1.1.1.1`, which
/// the host's stack dials as 1.1.1.1. The other forms reach their IPv4 wherever a network carries
/// them. `::` and `::1` are addresses in their own right and stay requests.
#[test]
fn an_ipv6_spelling_of_an_ipv4_is_refused_as_a_request_host() {
    for host in [
        "::ffff:1.1.1.1",
        "::101:101",
        "64:ff9b::101:101",
        "2002:101:101::",
        "2001:0:1:2:3:4:fefe:fefe",
    ] {
        assert!(!is_request_host(host), "{host:?} embeds an IPv4");
        assert!(
            parse_url_target(&format!("https://[{host}]/")).is_err(),
            "{host:?}"
        );
        assert!(
            parse_tcp_target(&format!("tcp://[{host}]:22")).is_err(),
            "{host:?}"
        );
    }
    assert!(parse_url_target("https://[::1.1.1.1]/").is_err());
    for host in ["::1", "::", "2001:db8::1", "fe80::1", "1.1.1.1"] {
        assert!(is_request_host(host), "{host:?} is a request host");
    }
}

/// Hosts as a cage, or a proxy that no longer follows its planes, may spell them: names of labels
/// that are words, decimal, `0x` or octal numbers, joined by dots and now and then by a byte that
/// ends a host in a URL, and addresses in every family and shorthand a resolver reads.
pub(crate) fn host_spellings() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    let label = prop_oneof![
        "[a-z]{1,6}",
        "[a-z0-9_-]{1,6}",
        "[0-9]{1,5}",
        "0x[0-9a-f]{0,8}",
        "0[0-7]{1,4}",
        "[A-Z]{1,3}",
        Just(String::new()),
    ];
    let separator = prop_oneof![
        12 => Just(".".to_string()),
        1 => "[/?#@:%\\\\ \\[\\]\u{e9}\u{1b}]",
    ];
    let name = (
        label.clone(),
        prop::collection::vec((separator, label), 0..4),
    )
        .prop_map(|(first, rest)| {
            rest.into_iter()
                .fold(first, |mut host, (separator, label)| {
                    host.push_str(&separator);
                    host.push_str(&label);
                    host
                })
        });
    let halves = |a: Ipv4Addr| {
        let [w, x, y, z] = a.octets();
        (u16::from_be_bytes([w, x]), u16::from_be_bytes([y, z]))
    };
    prop_oneof![
        6 => name,
        1 => any::<Ipv4Addr>().prop_map(|a| a.to_string()),
        1 => any::<Ipv6Addr>().prop_map(|a| a.to_string()),
        1 => any::<Ipv4Addr>().prop_map(|a| a.to_ipv6_mapped().to_string()),
        1 => any::<Ipv4Addr>().prop_map(move |a| {
            let (hi, lo) = halves(a);
            format!("64:ff9b::{hi:x}:{lo:x}")
        }),
        1 => any::<Ipv4Addr>().prop_map(move |a| {
            let (hi, lo) = halves(a);
            format!("2002:{hi:x}:{lo:x}::1")
        }),
        1 => any::<u32>().prop_map(|n| n.to_string()),
        1 => any::<u32>().prop_map(|n| format!("0x{n:x}")),
        1 => (any::<u8>(), any::<u8>(), any::<u16>()).prop_map(|(a, b, c)| format!("{a}.{b}.{c}")),
    ]
}

// The C library's own address parsers, which its resolver consults before any lookup.
unsafe extern "C" {
    fn inet_aton(text: *const libc::c_char, address: *mut libc::in_addr) -> libc::c_int;
    fn inet_pton(
        family: libc::c_int,
        text: *const libc::c_char,
        out: *mut libc::c_void,
    ) -> libc::c_int;
}

/// The address the C library's own parsers read in `text`, the ones its resolver consults before
/// any lookup, or `None` when they read no address and a lookup would take it as a name.
fn libc_address(text: &str) -> Option<IpAddr> {
    let text = std::ffi::CString::new(text).ok()?;
    let mut v4 = libc::in_addr { s_addr: 0 };
    // SAFETY: `text` is a NUL-terminated string that outlives the call, and `v4` is a valid
    // `in_addr` for `inet_aton` to write.
    if unsafe { inet_aton(text.as_ptr(), &mut v4) } != 0 {
        return Some(IpAddr::from(u32::from_be(v4.s_addr).to_be_bytes()));
    }
    let mut v6 = [0u8; 16];
    // SAFETY: as above, and `v6` holds the 16 bytes `inet_pton` writes for `AF_INET6`.
    let read = unsafe { inet_pton(libc::AF_INET6, text.as_ptr(), v6.as_mut_ptr().cast()) };
    (read == 1).then(|| IpAddr::from(v6))
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2048))]

    /// A request host is one host to the policy and to the resolver, read against the C library's
    /// own address parsers rather than against this module. An address is the address the
    /// resolver reads, in its own family; a name is one the resolver takes as a name, and the URL
    /// a `re:` rule is tested against carries it whole, up to where a URL reader ends a host.
    #[test]
    fn a_request_host_is_one_host_to_the_policy_and_to_the_resolver(host in host_spellings()) {
        if is_request_host(&host) {
            proptest::prop_assert_eq!(canonical_host(&host), host.clone());
            match host.parse::<IpAddr>() {
                Ok(ip) => {
                    proptest::prop_assert_eq!(libc_address(&host), Some(ip));
                    if let IpAddr::V6(v6) = ip {
                        proptest::prop_assert!(embedded_v4(v6).is_none(), "{:?}", host);
                    }
                }
                Err(_) => {
                    proptest::prop_assert_eq!(libc_address(&host), None, "{:?}", host);
                    let url = Request::new(&host, 443, "/").url;
                    let rest = url.strip_prefix("https://").unwrap_or(&url);
                    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
                    let read = authority.rsplit('@').next().unwrap_or("");
                    proptest::prop_assert_eq!(read.split(':').next(), Some(host.as_str()));
                }
            }
        }
    }

    /// Every address in its own family, and every name whose last label starts with a letter, is a
    /// request host: the gate refuses spellings, never a destination one can write plainly.
    #[test]
    fn every_plain_address_and_name_is_a_request_host(
        ip in proptest::prelude::any::<IpAddr>(),
        name in "[a-z0-9]{1,8}(\\.[a-z0-9_-]{1,8}){0,3}\\.[a-z][a-z0-9]{0,5}",
    ) {
        proptest::prop_assert!(is_request_host(&name), "{:?}", name);
        let embeds = matches!(ip, IpAddr::V6(v6) if embedded_v4(v6).is_some());
        proptest::prop_assert_eq!(is_request_host(&ip.to_string()), !embeds, "{}", ip);
    }
}

/// A rule whose host no request can name is refused where it is written, with the spelling a rule
/// does compare, whatever kind of rule carries the host and on either layer.
///
/// `deny 0x01010101` and `deny ::ffff:1.1.1.1` read as protections for `1.1.1.1` and refused
/// nothing: a request to `1.1.1.1` names another host, and one naming theirs is refused as
/// malformed before any rule is read.
#[test]
fn a_rule_naming_a_host_no_request_names_is_refused_with_the_spelling_to_write() {
    for entry in [
        "0x01010101",
        "1.1.257",
        "16843009",
        "a.123",
        "*.123",
        "tcp://0x7f000001:22",
        "0x7f000001/path",
        "{GET} http://127.1:8080",
    ] {
        let refused = classify(entry).expect_err(entry);
        assert!(refused.contains("ends in a number"), "{entry}: {refused}");
    }
    for (entry, v4) in [
        ("::ffff:1.1.1.1", "1.1.1.1"),
        ("[64:ff9b::101:101]:443", "1.1.1.1"),
        ("tcp://[::ffff:10.0.0.1]:22", "10.0.0.1"),
        ("[::ffff:1.1.1.1]/x", "1.1.1.1"),
        ("2002:101:101::1", "1.1.1.1"),
    ] {
        let refused = classify(entry).expect_err(entry);
        assert!(
            refused.contains(&format!("write `{v4}`")),
            "{entry}: {refused}"
        );
    }
    for entry in [
        "1.1.1.1",
        "::1",
        "2001:db8::1",
        "1.test",
        "*.0x1g.test",
        "api.test/v1",
        "re:^https://0x7f000001/",
    ] {
        assert!(classify(entry).is_ok(), "{entry}");
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2048))]

    /// Every rule the classifier accepts names a host some request can name: the rule side and the
    /// request side agree on what a host is, so no accepted rule is one that can match nothing. A
    /// `*.domain` rule matches its apex too, so `*.1.2.3.4` still names the address `1.2.3.4`.
    #[test]
    fn every_accepted_rule_names_a_host_a_request_can_name(
        host in host_spellings(),
        shape in 0usize..5,
    ) {
        let entry = match shape {
            0 => host.clone(),
            1 => format!("*.{host}"),
            2 => format!("[{host}]:443"),
            3 => format!("{host}/v1"),
            _ => format!("tcp://{host}:22"),
        };
        if let Ok(rule) = classify(&entry) {
            let named = match &rule.kind {
                RuleKind::Ip(ip, _) => vec![ip.to_string()],
                RuleKind::Host(h, _) | RuleKind::Url { host: h, .. } => vec![h.clone()],
                RuleKind::Subdomain(d, _) => vec![d.clone(), format!("a.{d}")],
                RuleKind::Regex { .. } => return Ok(()),
            };
            proptest::prop_assert!(
                named.iter().any(|h| is_request_host(h)),
                "{:?} names {:?}",
                entry,
                named
            );
        }
    }
}

/// What one rule covers of another answers on the side that keeps a note when the rules do not
/// show it: a wider host covers a narrower one on its own ports and layer, for every verb; a `re:`
/// pattern, a path, a set of verbs or another layer covers nothing but itself.
#[test]
fn a_rule_covers_another_only_where_the_two_show_it() {
    for (wide, narrow) in [
        ("*.bad.com", "api.bad.com"),
        ("*.bad.com", "bad.com"),
        ("*.bad.com", "*.x.bad.com"),
        ("bad.com", "bad.com/path"),
        ("bad.com:*", "bad.com:8443"),
        ("{*} *.bad.com", "{POST} api.bad.com"),
        ("re:^https://x", "re:^https://x"),
    ] {
        assert!(rule(wide).covers(&rule(narrow)), "{wide} covers {narrow}");
    }
    for (wide, narrow) in [
        ("*.bad.com", "evilbad.com"),
        ("api.bad.com", "*.bad.com"),
        ("*.bad.com", "api.bad.com:8443"),
        ("{GET} *.bad.com", "api.bad.com"),
        ("http://*.bad.com", "api.bad.com"),
        ("bad.com/path", "bad.com"),
        ("re:bad\\.com", "bad.com"),
    ] {
        assert!(
            !rule(wide).covers(&rule(narrow)),
            "{wide} does not cover {narrow}"
        );
    }
}

/// A list of rules looked up by what each covers answers as one asked rule by rule: for every rule
/// of a pool that holds each kind, with a path, ports, verbs and a layer of its own, against every
/// other of them.
#[test]
fn a_list_covers_what_one_of_its_rules_does() {
    let pool = [
        "bad.com",
        "bad.com:*",
        "bad.com:8443",
        "bad.com/path",
        "bad.com/path/*",
        "api.bad.com",
        "api.bad.com:443,8443",
        "x.api.bad.com",
        "evilbad.com",
        "*.bad.com",
        "*.bad.com:*",
        "*.api.bad.com",
        "*.com",
        "{GET} bad.com",
        "{*} bad.com",
        "{*} *.bad.com",
        "{POST} api.bad.com",
        "http://bad.com",
        "http://*.bad.com",
        "tcp://bad.com:443",
        "tcp://*.bad.com:443",
        "1.2.3.4",
        "*.1.2.3.4",
        "tcp://1.2.3.4:22",
        "1.2.3.4/v1",
        "[2001:db8::1]:443",
        "[2001:db8::1]:*",
        "re:^https://bad",
        "re:bad\\.com",
    ]
    .map(rule);
    let mut covered = 0;
    for held in &pool {
        let list = Covering::of(std::slice::from_ref(held));
        for asked in &pool {
            let covers = held.covers(asked);
            assert_eq!(list.covers(asked), covers, "{held} over {asked}");
            covered += usize::from(covers && held != asked);
        }
    }
    assert!(covered > 40, "{covered}");
    for asked in &pool {
        assert!(Covering::of(&pool).covers(asked), "{asked}");
        assert!(!Covering::of(&[]).covers(asked), "{asked}");
    }
}

/// Whether a deny refuses some of what an allow admits is told by the requests that both match,
/// asked of the verdicts themselves over every pair of these rules. A `re:` pattern, on either
/// side, is taken to refuse some of it whatever the requests say, save on a plane the deny does not
/// decide, or for a verb a pattern does not admit.
#[test]
fn a_deny_refuses_some_of_an_allow_where_one_request_meets_both() {
    let rules = [
        "bad.com",
        "bad.com:*",
        "*.bad.com",
        "api.bad.com:80",
        "bad.com/v1",
        "bad.com/v1/*",
        "bad.com/v1/chat",
        "bad.com/*",
        "bad.com/v10",
        "{GET} bad.com",
        "{GET,POST} bad.com/v1/*",
        "{*} bad.com",
        "{WS} bad.com",
        "{*,WS} bad.com",
        "http://bad.com",
        "http://bad.com/v1/chat",
        "{POST} http://*.bad.com:*",
        "1.2.3.4",
        "tcp://bad.com:443",
        "re:^https://other\\.test/",
    ];
    let hosts = ["bad.com", "api.bad.com", "x.api.bad.com", "1.2.3.4"];
    let paths = ["/", "/v1", "/v1/chat", "/v1/chat/x", "/v10", "/v2"];
    let mut requests = Vec::new();
    for host in hosts {
        for port in [80, 443, 8443] {
            for path in paths {
                for method in ["GET", "POST", "PUT", "WS"] {
                    requests.push((host, port, path, method));
                }
            }
        }
    }
    let mut wrong = Vec::new();
    for deny in rules {
        let refusing = EgressPolicy::new(vec![], vec![rule(deny)]);
        for allow in rules.into_iter().filter(|allow| !allow.starts_with("tcp:")) {
            let admitting = EgressPolicy::new(vec![rule(allow)], vec![]);
            let met = requests.iter().any(|&(host, port, path, method)| {
                let (admitted, refused) = if allow.contains("http://") {
                    (
                        admitting.explain_clear(host, port, path, method),
                        refusing.explain_clear(host, port, path, method),
                    )
                } else {
                    (
                        admitting.explain(host, port, path, method),
                        refusing.explain(host, port, path, method),
                    )
                };
                matches!(admitted, Decision::AllowedBy(_))
                    && matches!(refused, Decision::DeniedBy(_))
            });
            let pattern = deny.starts_with("re:") || allow.starts_with("re:");
            let decides = (allow.contains("http://") || rule(deny).layer == Layer::L7)
                && deny != "{WS} bad.com";
            let told = rule(deny).refuses_some_of(&rule(allow));
            if told != (met || pattern && decides) {
                wrong.push(format!("deny `{deny}`, allow `{allow}`: {told}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A reservation names a destination: it covers its host and ports on every plane, and a path or a
/// pattern, which a raw splice has none of to read, cannot be one.
#[test]
fn a_reservation_covers_hosts_and_ports_and_refuses_paths_and_patterns() {
    let by = || vec!["git".to_string()];
    let host = Reservation::new(classify("codeload.github.com").unwrap(), by()).unwrap();
    assert!(host.covers("codeload.github.com", 443));
    assert!(!host.covers("codeload.github.com", 22));
    assert!(!host.covers("api.github.com", 443));
    let wild = Reservation::new(classify("tcp://*.github.com:22").unwrap(), by()).unwrap();
    assert!(wild.covers("github.com", 22) && wild.covers("ssh.github.com", 22));
    for entry in ["github.com/repos/*", "re:^https://github\\.com/"] {
        let err = Reservation::new(classify(entry).unwrap(), by()).unwrap_err();
        assert!(err.contains("names a path or a pattern"), "{entry}: {err}");
    }
    let policy = EgressPolicy::new(vec![], vec![])
        .with_reserved(vec![host])
        .with_reserved(vec![wild]);
    assert_eq!(
        policy.reserved().len(),
        2,
        "a second call adds to the first"
    );
    assert_eq!(policy.reserved_for("github.com", 22).count(), 1);
}

/// The groups looked up hold the hosts their entries cover one by one, a name by itself and by each
/// `*.domain` it falls under, on a whole label; and a group is held by one other, never by two that
/// share it out.
#[test]
fn a_group_is_held_by_the_one_whose_entries_cover_it_all() {
    let entries = [
        "a.test",
        "x.a.test",
        "*.a.test",
        "*.x.a.test",
        "*.test",
        "ba.test",
        "*.ba.test",
    ];
    let group =
        |chosen: &[&str]| -> Box<[String]> { chosen.iter().map(|e| e.to_string()).collect() };
    let mut groups = Vec::new();
    for one in entries {
        groups.push(group(&[one]));
        groups.extend(entries.map(|other| group(&[one, other])));
    }
    let covered = |had: &[String], group: &[String]| {
        (group.iter()).all(|host| {
            had.iter()
                .any(|entry| shared_credential_covers(entry, host))
        })
    };
    for had in groups
        .iter()
        .flat_map(|one| groups.iter().map(move |other| [one, other]))
    {
        let had = had.map(Clone::clone);
        let looked_up = CredentialGroups::of(&had);
        for group in &groups {
            let held = had.iter().any(|had| covered(had, group));
            assert_eq!(looked_up.hold(group), held, "{group:?} by {had:?}");
        }
    }
}

/// One verb set takes in another where it admits every verb the other does, the WebSocket opt-in and
/// a `*` among named verbs included.
#[test]
fn a_verb_set_takes_in_the_ones_it_admits_every_verb_of() {
    let named = ["*", "GET", "POST", "WS"];
    let some = (1..1_u32 << named.len()).map(|chosen| {
        let verbs = named.iter().enumerate();
        let kept = verbs.filter(|(at, _)| chosen & (1 << at) != 0);
        Methods::Only(kept.map(|(_, verb)| verb.to_string()).collect())
    });
    let sets: Vec<Methods> = [Methods::Unspecified, Methods::Any]
        .into_iter()
        .chain(some)
        .collect();
    for wide in &sets {
        for narrow in &sets {
            // `PUT` stands for every verb no set names.
            let held = ["GET", "POST", "WS", "PUT"]
                .iter()
                .all(|verb| !narrow.admits(verb) || wide.admits(verb));
            assert_eq!(wide.take_in(narrow), held, "{wide:?} over {narrow:?}");
        }
    }
}

/// Two rules are one where they match the same requests on the same plane, however each came to be:
/// the kind, the host, the ports, the path, the pattern, the verbs or the scheme sets them apart,
/// and the group or the built-in set one was read from does not.
#[test]
fn two_rules_are_told_apart_by_what_they_match_alone() {
    let distinct = [
        "a.test",
        "b.test",
        "*.a.test",
        "a.test:8443",
        "*.a.test:8443",
        "a.test/p",
        "a.test/p/*",
        "a.test/q",
        "b.test/p",
        "a.test:8443/p",
        "192.0.2.1",
        "192.0.2.2",
        "192.0.2.1:8443",
        "re:^https://a\\.test/",
        "re:^https://b\\.test/",
        "{GET} a.test",
        "{*} a.test",
        "http://a.test:443",
        "tcp://a.test:443",
    ]
    .map(rule);
    for (i, one) in distinct.iter().enumerate() {
        for (j, other) in distinct.iter().enumerate() {
            assert_eq!(one == other, i == j, "{one} and {other}");
            assert_eq!(one.identity() == other.identity(), i == j);
        }
        let elsewhere = Rule {
            group: Some("g".to_string()),
            builtin: true,
            ..one.clone()
        };
        assert_eq!(elsewhere, *one);
        assert_eq!(
            HashSet::from([one.identity(), elsewhere.identity()]).len(),
            1
        );
    }
}

/// One destination holds one reservation: a later one of the same host and ports replaces the
/// first, whatever scheme either names.
#[test]
fn a_later_reservation_of_a_destination_replaces_the_first() {
    let reserve = |entry: &str, by: &str| {
        Reservation::new(classify(entry).unwrap(), vec![by.to_string()]).unwrap()
    };
    let policy = EgressPolicy::new(vec![], vec![])
        .with_reserved(vec![reserve("codeload.github.com", "gh")])
        .with_reserved(vec![reserve("tcp://codeload.github.com:443", "git")]);
    let covering: Vec<&[String]> = policy
        .reserved_for("codeload.github.com", 443)
        .map(Reservation::by)
        .collect();
    assert_eq!(covering, vec![&["git".to_string()][..]]);

    // Within one addition too, each where the one that stands was written.
    let policy = policy.with_reserved(vec![
        reserve("a.test", "first"),
        reserve("b.test", "only"),
        reserve("tcp://a.test:443", "last"),
        reserve("codeload.github.com:22", "ssh"),
    ]);
    let standing: Vec<(String, &[String])> = (policy.reserved().iter())
        .map(|r| (r.rule().to_string(), r.by()))
        .collect();
    let by = |program: &str| [program.to_string()];
    assert_eq!(
        standing,
        [
            ("tcp://codeload.github.com:443".into(), &by("git")[..]),
            ("https://b.test".into(), &by("only")),
            ("tcp://a.test:443".into(), &by("last")),
            ("https://codeload.github.com:22".into(), &by("ssh")),
        ]
    );
}

/// Whether a rule can match some request to a destination, its path set aside.
#[test]
fn a_rule_names_a_destination_whatever_path_it_is_scoped_to() {
    let names = |entry: &str, host: &str, port: u16| {
        names_destination(&classify(entry).unwrap(), host, port)
    };
    assert!(names("api.github.com/repos/*", "api.github.com", 443));
    assert!(names("api.github.com/repos/*", "API.github.com.", 443));
    assert!(!names("api.github.com/repos/*", "api.github.com", 8443));
    assert!(!names("api.github.com/repos/*", "github.com", 443));
    assert!(names("*.github.com", "api.github.com", 443));
    assert!(!names("api.github.com", "uploads.github.com", 443));
    assert!(
        names("re:^https://x\\.test/", "elsewhere.test", 443),
        "a pattern over-asks"
    );
}

/// A target that does not start with `/` is read under the root, so the URL a `re:` rule reads
/// names the request's own host: `.evil.com/` sent to `x.test` is not `https://x.test.evil.com/`,
/// and an empty target is the root rather than a URL with no path. Every shape misread is reported
/// together.
#[test]
fn a_target_without_a_leading_slash_is_read_under_the_root() {
    let other = allow(&["re:^https://x\\.test\\.evil\\.com/"]);
    assert!(
        matches!(
            other.explain("x.test.evil.com", 443, "/", "GET"),
            Decision::AllowedBy(_)
        ),
        "calibration: the pattern admits its own host"
    );
    let bare = allow(&["re:^https://x\\.test$"]);
    let mut wrong = Vec::new();
    if !matches!(
        other.explain("x.test", 443, ".evil.com/", "GET"),
        Decision::DeniedDefault
    ) {
        wrong.push("`.evil.com/` sent to `x.test` reads as another host");
    }
    if !matches!(
        bare.explain("x.test", 443, "", "GET"),
        Decision::DeniedDefault
    ) {
        wrong.push("an empty target reads as a URL with no path");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("; "));
}

/// An allow path that does not decode to text is refused: read lossily, it would admit every other
/// byte that is not UTF-8 in its place. A deny keeps such a path, since its wider match closes, and
/// a target `sbx test net` tests is a request, not a rule. Every shape misread is reported
/// together.
#[test]
fn an_allow_path_that_does_not_decode_to_text_is_refused() {
    let mut wrong = Vec::new();
    for (entry, slot, kept) in [
        ("x.test/caf%C3%A9", Slot::Allow, true),
        ("x.test/a%FF", Slot::Allow, false),
        ("x.test/a%c3", Slot::Allow, false),
        ("x.test/a\u{fffd}", Slot::Allow, false),
        ("x.test/a%FF", Slot::Deny, true),
        ("https://x.test/a%FF", Slot::Target, true),
    ] {
        if classify_in(entry, slot).is_ok() != kept {
            wrong.push(format!(
                "`{entry}` in {slot:?} is {}",
                if kept { "refused" } else { "kept" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("; "));
}

/// A regex deny reads the fragment a target carries: `re:\.exe$` refuses `/file#.exe` as it
/// refuses `/file.exe`. No request brings one to the policy any more (the planes refuse a raw `#`,
/// HTTP/2 drops it, `sbx test net` leaves it out), so this holds the policy to its own reading.
#[test]
fn a_regex_deny_reads_the_fragment_the_request_carries() {
    let p = EgressPolicy::new(
        vec![classify("x.test").unwrap()],
        vec![classify("re:\\.exe$").unwrap()],
    );
    let verdict = |target: &str| p.explain("x.test", 443, target, "GET");
    assert!(
        matches!(verdict("/file.txt"), Decision::AllowedBy(_)),
        "calibration: the host is allowed"
    );
    assert!(
        matches!(verdict("/file.exe"), Decision::DeniedBy(_)),
        "calibration: the pattern refuses the path"
    );
    assert!(
        matches!(verdict("/file#.exe"), Decision::DeniedBy(_)),
        "a fragment the request carries is read by the deny"
    );
}

/// An encoded `%23` is a character of the path, as a server reads it, and not the start of a
/// fragment: cut there after decoding, it took the rest of the path with it, so `/x%23/../secret`
/// read as `/x` while the server served `/secret`. Neither a path deny, a path allow nor a regex
/// allow is dodged by one, and a raw `#` still ends the path. Each case is checked on its own, and
/// every one decided the other way is named.
#[test]
fn an_encoded_hash_is_a_character_of_the_path_and_not_a_fragment() {
    let deny = EgressPolicy::new(
        vec![classify("x.test").unwrap()],
        vec![classify("x.test/secret").unwrap()],
    );
    let allow = EgressPolicy::new(vec![classify("x.test/a").unwrap()], vec![]);
    let regex = EgressPolicy::new(vec![classify("re:^https://x\\.test/a$").unwrap()], vec![]);
    let mut wrong = Vec::new();
    for (what, policy, target, admitted) in [
        ("deny", &deny, "/secret", false),
        ("deny", &deny, "/secret#frag", false),
        ("deny", &deny, "/x", true),
        ("deny", &deny, "/x%23/../secret", false),
        ("deny", &deny, "/x%23/%2e%2e/secret", false),
        ("allow", &allow, "/a", true),
        ("allow", &allow, "/a%23t", false),
        ("allow", &allow, "/a%23/../b", false),
        ("regex allow", &regex, "/a", true),
        ("regex allow", &regex, "/a%23/../b", false),
    ] {
        let decision = policy.explain("x.test", 443, target, "GET");
        let got = matches!(decision, Decision::AllowedBy(_) | Decision::AllowedDefault);
        if got != admitted {
            wrong.push(format!("{what} `{target}`: admitted={got}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A host is named by a rule for it alone, whatever the rule decides and on whichever part of it, and
/// a rule that takes it in with others speaks of it without naming it.
#[test]
fn a_rule_names_the_one_host_it_is_for() {
    let rule = |entry: &str| vec![classify(entry).unwrap()];
    let decided = |entry: &str| {
        [
            EgressPolicy::new(rule(entry), vec![]),
            EgressPolicy::new(vec![], rule(entry)),
            EgressPolicy::new(vec![], vec![]).with_mute(rule(entry)),
        ]
    };
    for entry in [
        "a.test",
        "a.test:8443",
        "https://a.test/only",
        "{POST} a.test",
    ] {
        for policy in decided(entry) {
            assert!(policy.names("a.test"), "{entry}");
            assert!(policy.names("A.test"), "{entry}");
            assert!(!policy.names("b.a.test"), "{entry}");
        }
    }
    for entry in ["*.a.test", "re:^https://b\\.a\\.test/$"] {
        for policy in decided(entry) {
            assert!(policy.speaks_of("b.a.test"), "{entry}");
            assert!(!policy.names("b.a.test"), "{entry}");
        }
    }
}

/// The rules many apps hold in common are narrowed for each as they would be on their own, and left
/// as they are for the others: whatever default the one before asked for, and once rules were added.
/// Those that share a default hold one list, and so do those with nothing to narrow. What the rules
/// of one app alone are narrowed to is not kept.
#[test]
fn rules_held_in_common_are_narrowed_as_each_policy_asks() {
    let only = |verb: &str| Methods::Only(vec![verb.to_string()]);
    let own = EgressPolicy::new(vec![rule("a.test"), rule("{PUT} b.test")], vec![]);
    let held = own.clone().held_by_apps();
    let of = |policy: &EgressPolicy| -> Vec<Methods> {
        (policy.allow_rules().iter())
            .map(|r| r.methods.clone())
            .collect()
    };
    let narrowed = |policy: &EgressPolicy, verb: &str| {
        let mut narrowed = policy.clone();
        narrowed.apply_default_methods(&only(verb));
        narrowed
    };
    assert!(!narrowed(&own, "GET").shares_allow_with(&narrowed(&own, "GET")));
    assert_eq!(narrowed(&own, "GET"), narrowed(&held, "GET"));
    let read = narrowed(&held, "GET");
    assert!(read.shares_allow_with(&narrowed(&held, "GET")));
    for verb in ["POST", "GET"] {
        assert_eq!(of(&narrowed(&held, verb)), [only(verb), only("PUT")]);
    }
    assert_eq!(of(&held), [Methods::Unspecified, only("PUT")]);
    let more = held
        .clone()
        .amended_with(vec![rule("c.test")], vec![], vec![]);
    assert_eq!(
        of(&narrowed(&more, "GET")),
        [only("GET"), only("PUT"), only("GET")]
    );
    let again = held.clone().held_by_apps();
    assert!(again.shares_allow_with(&held));
    let named = EgressPolicy::new(vec![rule("{PUT} b.test")], vec![]).held_by_apps();
    assert!(narrowed(&named, "GET").shares_allow_with(&named));
    assert_eq!(std::sync::Arc::strong_count(&named.allow), 1);
}

/// A narrowed list kept by a thread that panicked holding it is not handed to the next app.
#[test]
fn a_narrowed_list_a_panic_touched_is_made_again() {
    let only = Methods::Only(vec!["GET".to_string()]);
    let held = EgressPolicy::new(vec![rule("a.test")], vec![]).held_by_apps();
    let kept = held.allow.narrowed.as_ref().expect("a list held by apps");
    let panicked = std::thread::scope(|threads| {
        let narrowing = threads.spawn(|| {
            let mut kept = kept.lock().expect("nothing panicked yet");
            *kept = Some((only.clone(), std::sync::Arc::default()));
            panic!("the thread gives up half-way");
        });
        narrowing.join()
    });
    assert!(panicked.is_err() && kept.is_poisoned());
    let mut policy = held.clone();
    policy.apply_default_methods(&only);
    assert_eq!(policy.allow_rules().len(), 1);
    assert_eq!(policy.allow_rules()[0].methods, only);
}

/// The weight of a policy counts each list a copy of it takes with it, and in a rule everything
/// whose length is up to its author: a host, a path, a pattern, the ports, the verbs and the group
/// it comes from. Each is as long here, and nothing else changes from one shape to the next.
#[test]
fn a_policy_weighs_each_list_a_copy_of_it_takes() {
    const LONG: usize = 200;
    let host = |n: usize| format!("{}{n:03}.test", "h".repeat(40));
    let bare = EgressPolicy::default();
    let one = vec![rule("https://a.test")];
    let with = |allow, deny, mute| bare.clone().amended_with(allow, deny, mute).weight();
    let plain = with(one.clone(), vec![], vec![]);
    assert!(bare.weight() < plain, "{plain}");
    assert_eq!(with(vec![], one.clone(), vec![]), plain);
    assert_eq!(with(vec![], vec![], one.clone()), plain);

    let path = "p".repeat(LONG);
    let verbs: Vec<String> = (0..LONG)
        .map(|n| format!("V{}", "A".repeat(n % 7)))
        .collect();
    let ports: Vec<String> = (0..LONG).map(|n| (2 * n + 1).to_string()).collect();
    let mut of_group = rule("https://a.test");
    of_group.group = Some("g".repeat(LONG));
    let mut of_verbs = rule("https://a.test");
    of_verbs.methods = Methods::Only(verbs);
    let mut narrowed = bare.clone();
    narrowed.apply_default_methods(&of_verbs.methods);
    assert!(narrowed.weight() >= bare.weight() + LONG);
    // A pattern names no host and no port, so it is set against a short one.
    let pattern = with(vec![rule("re:p")], vec![], vec![]);
    for (name, short, heavy) in [
        ("path", plain, rule(&format!("https://a.test/{path}"))),
        ("pattern", pattern, rule(&format!("re:{path}"))),
        (
            "ports",
            plain,
            rule(&format!("https://a.test:{}", ports.join(","))),
        ),
        ("group", plain, of_group),
        ("verbs", plain, of_verbs),
    ] {
        let weighs = with(vec![heavy], vec![], vec![]);
        assert!(
            weighs >= short + LONG - 1,
            "{name}: {weighs} against {short}"
        );
    }
    for longer in [host(0), format!("*.{}", host(0))] {
        let weighs = with(vec![rule(&longer)], vec![], vec![]);
        assert!(weighs >= plain + 40, "{longer}: {weighs} against {plain}");
    }

    let hosts: Vec<String> = (0..LONG).map(host).collect();
    let text: usize = hosts.iter().map(String::len).sum();
    let http2 = hosts
        .iter()
        .map(|host| Http2Host::parse(host).expect("a host"));
    let http2 = http2.collect();
    let reserved = Reservation::new(rule("https://a.test"), hosts.clone()).unwrap();
    for (name, policy) in [
        ("http2", bare.clone().with_http2(http2)),
        ("shared", bare.clone().with_shared_credential(vec![hosts])),
        ("reserved", bare.clone().with_reserved(vec![reserved])),
    ] {
        assert!(policy.weight() >= bare.weight() + text, "{name}");
    }
}

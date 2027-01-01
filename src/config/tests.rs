use super::schema::{
    RawEnvDefaults, RawFileDefaults, RawForward, RawResolverDefaults, RawSecretSection,
    RawSopsDefaults,
};
use super::*;
use crate::testutil::TmpDir;
use std::collections::BTreeMap;

#[test]
fn a_mise_nix_package_warns_to_use_the_plain_nix_backend() {
    // `mise:nix:<pkg>` routes `nix:` content through the mise backend, whose Lane-1 pin lands the
    // install record app-global while the store path is per-project — the misalignment the split
    // otherwise fixes. Warn, pointing at the aligned `nix:<pkg>` form; only for a *trusted* package
    // (a withheld one never equips), and never for a real shared mise backend or a plain `nix:`.
    let pkgs = vec![
        Package {
            name: "jq".into(),
            backend: Backend::Mise("nix:jq".into()),
            state: TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        },
        Package {
            name: "rg".into(),
            backend: Backend::Mise("aqua:BurntSushi/ripgrep".into()),
            state: TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        },
        Package {
            name: "hello".into(),
            backend: Backend::Nix("hello".into()),
            state: TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        },
        Package {
            name: "fd".into(),
            backend: Backend::Mise("nix:fd".into()),
            state: TrustState::Untrusted,
            libs: Vec::new(),
            main: String::new(),
        },
    ];
    let mut warnings = Vec::new();
    warn_mise_nix_packages("app `demo` ", &pkgs, &mut warnings);

    assert_eq!(
        warnings.len(),
        1,
        "only the trusted mise:nix: package warns: {warnings:?}"
    );
    let w = &warnings[0];
    assert!(w.contains("app `demo` package `jq`"), "{w}");
    assert!(w.contains("mise:nix:jq"), "{w}");
    assert!(
        w.contains("declare it as `nix:jq`"),
        "it points at the aligned form: {w}"
    );
    // a shared mise backend, a plain nix:, and a withheld mise:nix: are all silent
    assert!(
        !w.contains("ripgrep") && !w.contains("hello") && !w.contains("fd"),
        "{w}"
    );
}

/// Test shim: [`super::validate_network`] with no egress groups and the built-in `Shared`
/// default as the inheritance parent — the common case in these unit tests. It shadows the
/// glob-imported real function so the many bare 3-argument calls read as before; the
/// `[network.groups]` expansion and the mode-inheritance tests call `super::validate_network`
/// directly with a populated group table or a specific parent posture.
fn validate_network(
    warnings: &mut Vec<String>,
    source_label: &str,
    field: NetworkField,
) -> Option<NetworkPolicy> {
    super::validate_network(
        warnings,
        &mut Vec::new(),
        source_label,
        field,
        &NetGroups::new(),
        &NetworkPolicy::default(),
    )
}

fn raw(env: &[(&str, &str)], binds: &[&str]) -> RawConfig {
    RawConfig {
        apps: None,
        mise_files: Vec::new(),
        accepts_fresh_releases: Default::default(),
        net_group_files: Default::default(),
        timezone: None,
        distro: None,
        plugin: Default::default(),
        broker: Default::default(),
        fs: None,
        redact: None,
        observe: None,
        notify: None,
        rest: Default::default(),
        task: None,
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>(),
        binds: binds.iter().map(|s| RawBind::Path(s.to_string())).collect(),
        packages: BTreeMap::new(),
        open: Default::default(),
        service: Default::default(),
        bundle: BTreeMap::new(),
        flakes: BTreeMap::new(),
        tarball: BTreeMap::new(),
        deb: BTreeMap::new(),
        appimage: BTreeMap::new(),
        binary: BTreeMap::new(),
        nixpkgs: None,
        mise: None,
        network: None,
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        forward: None,
        secret: None,
        app: BTreeMap::new(),
        limits: None,
        seccomp: None,
        devices: None,
        ssh_agent: None,
        proc: None,
    }
}

/// Declare egress groups on a raw layer, in the one place they live: the `groups` table of its
/// `[network]`. A layer with no posture yet gains the table form, since that is the only shape
/// with room for the sub-table.
fn declare_groups(raw: &mut RawConfig, defs: &[(&str, &[&str])]) {
    let table = match raw
        .network
        .get_or_insert_with(|| net_field("deny", &[], &[]))
    {
        NetworkField::Table(t) => t,
        NetworkField::Posture(p) => panic!("`network = \"{p}\"` has no room for a groups table"),
    };
    for (name, entries) in defs {
        table.groups.insert(
            (*name).to_string(),
            entries.iter().map(|s| (*s).to_string()).collect(),
        );
    }
}

/// An all-absent `[network]` table, to be spread over by a test that cares about two of its fields.
/// It names every field, so the compiler refuses the next schema addition until this says what it
/// holds.
fn net_table_defaults() -> NetworkTable {
    NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mode: None,
        allow: vec![],
        deny: vec![],
        mute: vec![],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        ask_timeout: None,
        ask_notice: None,
        stats: None,
        default_methods: None,
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    }
}

/// Build a `[network]` field in table form for the egress-group tests.
fn net_field(mode: &str, allow: &[&str], deny: &[&str]) -> NetworkField {
    NetworkField::Table(NetworkTable {
        shared_credential: vec![],
        mode: Some(mode.into()),
        allow: allow.iter().map(|s| s.to_string()).collect(),
        deny: deny.iter().map(|s| s.to_string()).collect(),
        ..net_table_defaults()
    })
}

/// Build and pre-classify a `[network.groups]` table from `(name, entries)` pairs, returning the
/// map and any warnings `build_net_groups` emitted.
fn make_groups(defs: &[(&str, &[&str])]) -> (NetGroups, Vec<String>) {
    let mut w = Vec::new();
    let entries = |es: &[&str]| es.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let raw = defs
        .iter()
        .map(|(n, es)| (n.to_string(), entries(es).into()))
        .collect();
    (build_net_groups(&mut w, raw), w)
}

/// A mode-less overlay keeps the posture of the layer it amends, including the denylist.
///
/// The writer and the resolver have to agree on what "a filtering posture" is. `inherited_posture`
/// calls every `Allowlist` filtering, whatever its default action, and writes an overlay with no
/// `mode` on that basis; reading a missing `mode` as `deny` would then move an app from its
/// profile's denylist to deny-by-default on the one gesture that was meant to close a single host,
/// and report success for it. The two arms that already agreed are the witness, in the same loop.
#[test]
fn an_amending_overlay_keeps_the_posture_of_the_layer_below_it() {
    use crate::allowlist::{DefaultAction, EgressPolicy};
    for below in [
        DefaultAction::Allow,
        DefaultAction::Deny,
        DefaultAction::Ask,
    ] {
        let parent = NetworkPolicy::Allowlist(Box::new(
            EgressPolicy::new(vec![], vec![]).with_default(below),
        ));
        let field = NetworkField::Table(NetworkTable {
            deny: vec!["evil.example.test".into()],
            ..net_table_defaults()
        });
        let mut w = Vec::new();
        let policy = validate_network_amending(
            &mut w,
            &mut Vec::new(),
            "app `demo`",
            field,
            &NetGroups::new(),
            &parent,
        )
        .expect("the overlay validates");
        let NetworkPolicy::Allowlist(p) = &policy else {
            panic!("an amending overlay stays a filtering policy: {policy:?}");
        };
        assert_eq!(
            p.default_action(),
            below,
            "the overlay must not move the app off the posture it inherited"
        );
        assert!(
            w.is_empty(),
            "and it does so without a warning to read: {w:?}"
        );
    }
}

/// A table that amends `none` keeps it: with no posture of its own it is an addition, and an
/// addition to a cage with no network opens none. Every key it carries is addressed to a proxy that
/// is not there, so they are named rather than passed over, with the one word that would open a
/// filtered network.
///
/// The two layers that amend are held to it, a project's overlay on an app and a one-shot override,
/// the latter over the posture of the app it is laid on and not over the baseline's. The witnesses
/// are the shapes that filter all the same: a table that replaces the layer below, one that names
/// its `mode`, and one that amends `shared`, where filtering is what narrows.
#[test]
fn a_table_that_amends_no_network_opens_none() {
    use crate::allowlist::DefaultAction;
    let raw = |text: &str| toml::from_str::<RawConfig>(text).expect("the layer parses");
    let filters_under_deny = |policy: &NetworkPolicy| matches!(policy, NetworkPolicy::Allowlist(p) if p.default_action() == DefaultAction::Deny);
    let names = |said: &[String], key: &str| {
        said.iter()
            .any(|w| w.contains(key) && w.contains("the layer below is `none`"))
    };
    let app = |posture: &str| format!("[app.demo]\ncmd = \"demo\"\nnetwork = \"{posture}\"\n");
    let mut wrong = Vec::new();
    for (key, entry) in [
        ("capture", "capture = \"headers\""),
        ("allow", "allow = [\"a.example.test\"]"),
        ("deny", "deny = [\"a.example.test\"]"),
        ("reserve", "reserve.\"a.example.test\".by = [\"curl\"]"),
    ] {
        // A one-shot table over the project's posture.
        let laid = |base: &str, table: &str| {
            let base = resolve_no_plugins(raw(&format!("network = \"{base}\"\n")), None);
            with_override(base, raw(&format!("[network]\n{table}\n")))
        };
        let over_none = laid("none", entry);
        if over_none.network != NetworkPolicy::Isolated {
            wrong.push(format!("one-shot `{key}`: {:?}", over_none.network));
        }
        if !names(&over_none.warnings, key) {
            wrong.push(format!("one-shot `{key}` unsaid: {:?}", over_none.warnings));
        }

        // The same over an app that has no network, in a project that filters.
        let mut of_app =
            resolve_no_plugins(raw(&format!("network = \"deny\"\n{}", app("none"))), None);
        let demo = of_app.apps.remove("demo").expect("the app resolves");
        of_app.merge_app(demo);
        let of_app = with_override(of_app, raw(&format!("[network]\n{entry}\n")));
        if of_app.network != NetworkPolicy::Isolated || !names(&of_app.warnings, key) {
            wrong.push(format!(
                "one-shot `{key}` over an app: {:?}",
                of_app.network
            ));
        }

        // A project's overlay on that app.
        let overlay = |posture: &str| {
            let project = raw(&format!("[app.demo.network]\n{entry}\n"));
            let project = Some((project, TrustState::Trusted));
            let mut resolved = resolve_no_plugins(raw(&app(posture)), project);
            resolved.apps.remove("demo").expect("the app resolves")
        };
        let demo = overlay("none");
        if demo.network != Some(NetworkPolicy::Isolated) || !names(&demo.warnings, key) {
            wrong.push(format!(
                "overlay `{key}`: {:?} {:?}",
                demo.network, demo.warnings
            ));
        }

        // The witnesses, which filter.
        let project = raw(&format!("[network]\n{entry}\n"));
        let replaced = resolve_no_plugins(
            raw("network = \"none\"\n"),
            Some((project, TrustState::Trusted)),
        );
        for (shape, policy) in [
            ("replaces", &replaced.network),
            (
                "names a mode",
                &laid("none", &format!("mode = \"deny\"\n{entry}")).network,
            ),
            ("amends `shared`", &laid("shared", entry).network),
            (
                "overlays `shared`",
                &overlay("shared").network.expect("the app sets a network"),
            ),
        ] {
            if !filters_under_deny(policy) {
                wrong.push(format!("a table that {shape}, `{key}`: {policy:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An unreadable `deny` of a one-shot table stops the launch of an app that filters, whatever the
/// project under it does. Over a project with no network the check made before the app is laid
/// has nothing to read the entry against, so it is the application, once the app is, that refuses.
/// The witness is the app with no network of its own, where the entry closes nothing.
#[test]
fn an_unreadable_one_shot_deny_stops_an_app_that_filters_over_a_project_that_has_no_network() {
    let raw = |text: &str| toml::from_str::<RawConfig>(text).expect("the layer parses");
    let refused = |app: &str| {
        let base = format!("network = \"none\"\n[app.demo]\ncmd = \"demo\"\n{app}");
        let mut resolved = resolve_no_plugins(raw(&base), None);
        let ov = || Override::for_test(raw("[network]\ndeny = [\"re:(\"]\n"));
        assert_eq!(resolved.validate_override(&ov()), Ok(()), "{app}");
        let demo = resolved.apps.remove("demo").expect("the app resolves");
        resolved.merge_app(demo);
        resolved.apply_override(ov(), None).is_err()
    };
    assert!(refused("network = \"deny\"\n"));
    assert!(!refused(""));
}

/// A group the resolver refuses is left out of the groups it builds, in the words of the verb that
/// lists them.
///
/// The resolver refuses a name outside `[A-Za-z0-9._-]`, and every launch ignores such a group and
/// every reference to it. A listing that showed it as defined would make two truths about one file,
/// so both take the sentence from one place. The witness is the valid group beside it, which stays.
#[test]
fn a_net_group_the_resolver_refuses_is_withheld_from_the_listing_too() {
    let mut warnings = Vec::new();
    let raw = ["good", "bad name"]
        .map(|name| {
            (
                name.to_string(),
                vec!["api.example.test".to_string()].into(),
            )
        })
        .into_iter()
        .collect();
    let groups = build_net_groups(&mut warnings, raw);
    assert!(groups.contains_key("good"), "the valid group resolves");
    assert!(!groups.contains_key("bad name"));
    let why = warnings
        .iter()
        .find(|w| w.contains("bad name"))
        .unwrap_or_else(|| panic!("{warnings:?}"));
    // The sentence the listing verb prints is the resolver's own, so the two cannot describe one
    // group differently.
    assert_eq!(*why, super::invalid_net_group_name("bad name"));
}

/// A tool bundle and an egress group keep the name rule an app keeps, being as it is a file of
/// their own and an argument of their verbs: one that begins with `-` would be read as an option. A
/// `[service]` name is neither, and is held to the characters alone. The name whose file is a
/// project's config keys an app declared inline and no file, and the rule a refusal states of a
/// file says so on top of an app's.
#[test]
fn a_bundle_and_a_group_keep_the_name_rule_of_an_app() {
    type Rule = fn(&str) -> bool;
    let (longest, too_long) = ("x".repeat(64), "x".repeat(65));
    let reserved = PROJECT_CONFIG.strip_suffix(".toml").unwrap();
    assert_eq!(
        FILE_NAME_RULE.strip_prefix(NAME_RULE),
        Some(format!("/`{reserved}`").as_str())
    );
    for (family, valid, a_file) in [
        ("app", is_valid_app_name as Rule, false),
        ("profile", is_valid_file_name, true),
        ("bundle", is_valid_bundle_name, true),
        ("group", is_valid_group_name, true),
    ] {
        assert_eq!(valid(reserved), !a_file, "{family} `{reserved}`");
        for bad in [
            "-x", "--force", "-", ".", "..", "", "a/b", "a b", "a\n", &too_long,
        ] {
            assert!(!valid(bad), "{family} `{bad}` is refused");
        }
        for good in [
            "x", "a-b", "a-", "_x", ".x", "...", "a.b", "X9", ".sbx.x", "x.sbx", &longest,
        ] {
            assert!(valid(good), "{family} `{good}` is taken");
        }
    }

    let mut warnings = Vec::new();
    let service = |name: &str| {
        (
            name.to_string(),
            schema::RawService::Argv(RawCmd::Line("true".to_string())),
        )
    };
    let kept = validate::validate_service(
        &mut warnings,
        "test",
        &load::FoldOrigin::NONE,
        BTreeMap::from([service("-x"), service(".."), service("a/b")]),
    );
    assert_eq!(
        kept.keys().collect::<Vec<_>>(),
        vec!["-x", ".."],
        "{warnings:?}"
    );
}

/// A capture level written alone in an amending overlay keeps the ceiling below it, and one a
/// replacing table writes starts from none.
#[test]
fn a_capture_level_alone_in_an_overlay_keeps_the_ceiling_it_amends() {
    use crate::allowlist::EgressPolicy;
    use crate::sandbox::control::{CAPTURE_BODY_KB_DEFAULT, CaptureLevel};
    let below = EgressPolicy::default().with_capture(CaptureLevel::Bodies, Some(64));
    let parent = NetworkPolicy::Allowlist(Box::new(below));
    for (mode, ceiling) in [(None, 64), (Some("deny"), CAPTURE_BODY_KB_DEFAULT)] {
        let field = NetworkField::Table(NetworkTable {
            mode: mode.map(str::to_string),
            capture: Some("bodies".to_string()),
            ..net_table_defaults()
        });
        let policy = validate_network_amending(
            &mut Vec::new(),
            &mut Vec::new(),
            "app `demo`",
            field,
            &NetGroups::new(),
            &parent,
        );
        let Some(NetworkPolicy::Allowlist(policy)) = policy else {
            panic!("the overlay is a filtering policy");
        };
        assert!(policy.capture_level().captures_bodies(), "{mode:?}");
        assert_eq!(policy.capture_body_kb(), ceiling, "{mode:?}");
    }
}

/// A posture written as a string resets the settings of the layer below as a table does, and names
/// them: in a project, in a profile, in an app of a project, and for one launch. A posture that
/// reads none of them says nothing.
#[test]
fn a_posture_string_names_the_settings_of_the_layer_below_it_gives_up() {
    let read = |text: &str| schema::parse(text.as_bytes()).expect("the layer parses");
    let below = "[network]\nmode = \"deny\"\ncapture = \"bodies\"\nwebsocket_secret = \"block\"\n\
                 mute = [\"m.test\"]\nshared_credential = [[\"a.test\", \"b.test\"]]\n";
    let reset = "settings it carried do not apply here: `mute`, `shared_credential`, `capture`, \
                 `websocket_secret` — to keep them, write a `[network]` table with this posture as \
                 its `mode`";
    let told = |warnings: &[String], said: &str| {
        let named = warnings.iter().filter(|w| w.contains(said));
        named.count()
    };
    for (posture, names) in [
        ("deny", 1),
        ("allow", 1),
        ("ask", 1),
        ("none", 0),
        ("shared", 0),
    ] {
        let line = format!("network = \"{posture}\"\n");
        let app = format!("[app.demo]\ncmd = \"x\"\n{line}");
        let trusted = |text: &str| Some((read(text), TrustState::Trusted));
        let project = resolve_no_plugins(read(below), trusted(&line));
        assert_eq!(told(&project.warnings, reset), names, "{posture}");
        let profile = resolve_no_plugins(read(&format!("{below}{app}")), None);
        assert_eq!(
            told(&profile.apps["demo"].warnings, reset),
            names,
            "{posture}"
        );
        let of_project = resolve_no_plugins(read(below), trusted(&app));
        assert_eq!(
            told(&of_project.apps["demo"].warnings, reset),
            names,
            "{posture}"
        );

        // The groups are kept for one launch, and the rules counted, each said once.
        let mut launch = resolve_no_plugins(read(below), None);
        let over = Override::for_test(read(&line));
        launch
            .apply_override(over, None)
            .expect("the posture applies");
        let kept = "override: this `network` posture replaces the layer below rather than adding \
                    to it, so the settings it carried do not apply here: `capture`, \
                    `websocket_secret` — ";
        assert_eq!(
            told(&launch.warnings, kept),
            names,
            "{posture}: {:?}",
            launch.warnings
        );
        assert_eq!(told(&launch.warnings, "1 mute"), 1, "{posture}");
        assert_eq!(told(&launch.warnings, "shared_credential"), 0, "{posture}");
    }

    // A table that names a `mode` replaces for one launch too: its rules are counted where it
    // brings none, and `mute` is named with the settings where it brings some.
    for (lines, counted, named) in [
        ("", 1, "`capture`, `websocket_secret`"),
        (
            "allow = [\"z.test\"]\n",
            0,
            "`mute`, `capture`, `websocket_secret`",
        ),
    ] {
        let mut launch = resolve_no_plugins(read(below), None);
        let blob = format!("[network]\nmode = \"deny\"\n{lines}");
        let over = Override::for_test(read(&blob));
        launch
            .apply_override(over, None)
            .expect("the table applies");
        let kept = format!(
            "override: this `[network]` table replaces the layer below rather than \
                            adding to it, so the settings it carried do not apply here: {named} — "
        );
        assert_eq!(
            told(&launch.warnings, &kept),
            1,
            "{blob}: {:?}",
            launch.warnings
        );
        assert_eq!(told(&launch.warnings, "1 mute"), counted, "{blob}");
        assert_eq!(told(&launch.warnings, "mute"), 1, "{blob}");
        assert_eq!(told(&launch.warnings, "shared_credential"), 0, "{blob}");
    }
}

/// A `network` of the project's own replaces what the profile of an app says of the verbs its
/// unscoped rules admit, as it does every other setting, and names it. One with no `mode` adds to
/// the profile's and keeps it.
#[test]
fn a_network_of_the_projects_own_drops_the_default_methods_of_a_profile() {
    use crate::allowlist::parse_default_methods;
    let read = |text: &str| schema::parse(text.as_bytes()).expect("the layer parses");
    let every = parse_default_methods(&["*".to_string()]).unwrap();
    let write = parse_default_methods(&["POST".to_string()]).unwrap();
    let builtin = builtin_app_default_methods();
    let profile = "[app.demo]\ncmd = \"x\"\n[app.demo.network]\nmode = \"deny\"\n\
                   default_methods = [\"*\"]\n";
    let table = |lines: &str| format!("[app.demo.network]\nallow = [\"a.test\"]\n{lines}");
    let posture = |posture: &str| format!("[app.demo]\nnetwork = \"{posture}\"\n");
    for (project, methods, named) in [
        (table(""), &every, false),
        (table("mode = \"deny\"\n"), &builtin, true),
        (posture("ask"), &builtin, true),
        (posture("none"), &builtin, false),
        (
            table("mode = \"deny\"\ndefault_methods = [\"POST\"]\n"),
            &write,
            false,
        ),
    ] {
        let trusted = Some((read(&project), TrustState::Trusted));
        let mut resolved = resolve_no_plugins(read(profile), trusted);
        let app = resolved.apps.remove("demo").expect("the app resolves");
        assert_eq!(&app.default_methods, methods, "{project}");
        let said = "setting it carried does not apply here: `default_methods`";
        let told = app.warnings.iter().any(|w| w.contains(said));
        assert_eq!(told, named, "{project}: {:?}", app.warnings);
        // What the app launches with: a rule of the project that names no verb.
        resolved.merge_app(app);
        if let NetworkPolicy::Allowlist(policy) = &resolved.network
            && project.contains("a.test")
        {
            use crate::allowlist::Decision;
            for (verb, admitted) in [("GET", methods != &write), ("POST", methods != &builtin)] {
                let verdict = policy.explain("a.test", 443, "/", verb);
                let allowed = matches!(verdict, Decision::AllowedBy(_));
                assert_eq!(allowed, admitted, "{verb} under {project}: {verdict:?}");
            }
        }
        // An unapproved project changes neither the posture nor the verbs.
        let changed = Some((read(&project), TrustState::Changed));
        let app = &resolve_no_plugins(read(profile), changed).apps["demo"];
        assert_eq!(app.default_methods, every, "{project}");
    }
}

/// A capture ceiling written alone in an amending overlay bounds the capture below it.
///
/// The overlay inherits the layer's level, so a `capture_max_kb` on its own is a ceiling on the
/// bodies that layer is keeping. Read against "no level declared here", it would be announced as
/// only meaningful with `capture = "bodies"` and dropped — while the bodies it is written to bound
/// go on being captured whole. The witness is the same overlay under a layer that captures nothing,
/// where the ceiling really is inert and says so.
#[test]
fn a_capture_ceiling_alone_in_an_overlay_bounds_the_capture_it_amends() {
    use crate::allowlist::{DefaultAction, EgressPolicy};
    use crate::sandbox::control::CaptureLevel;
    for (below, bounded, warns) in [
        (CaptureLevel::Bodies, true, false),
        (CaptureLevel::Off, false, true),
    ] {
        let parent = NetworkPolicy::Allowlist(Box::new(
            EgressPolicy::new(vec![], vec![])
                .with_default(DefaultAction::Deny)
                .with_capture(below, None),
        ));
        let field = NetworkField::Table(NetworkTable {
            capture_max_kb: Some(64),
            ..net_table_defaults()
        });
        let mut w = Vec::new();
        let policy = validate_network_amending(
            &mut w,
            &mut Vec::new(),
            "app `demo`",
            field,
            &NetGroups::new(),
            &parent,
        )
        .expect("the overlay validates");
        let NetworkPolicy::Allowlist(p) = &policy else {
            panic!("an amending overlay stays a filtering policy");
        };
        assert_eq!(
            p.capture_body_kb() == 64,
            bounded,
            "{below:?}: the ceiling must reach the capture it amends"
        );
        assert_eq!(
            w.iter().any(|m| m.contains("capture_max_kb")),
            warns,
            "{below:?}: {w:?}"
        );
    }
}

/// A `shared_credential` group reaches the policy the proxy reads, canonicalized, so the credential
/// store and a request's host are compared in one spelling.
#[test]
fn a_shared_credential_group_reaches_the_policy() {
    let mut w = Vec::new();
    let field = NetworkField::Table(NetworkTable {
        shared_credential: vec![vec!["API.Example.Test".into(), "app.example.test.".into()]],
        ..match net_field("deny", &["api.example.test"], &[]) {
            NetworkField::Table(t) => t,
            NetworkField::Posture(_) => unreachable!("net_field builds a table"),
        }
    });
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        field,
        &NetGroups::default(),
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    assert_eq!(
        p.shared_credential()
            .iter()
            .map(|g| g.to_vec())
            .collect::<Vec<_>>(),
        vec![vec![
            "api.example.test".to_string(),
            "app.example.test".to_string()
        ]],
        "the group is carried to the proxy in the canonical spelling"
    );
    assert!(
        w.is_empty(),
        "a well-formed group warns about nothing: {w:?}"
    );
}

/// A lone wildcard is a group: it widens the exemption to a whole domain, which the acquiring host
/// does not already grant. A lone hostname is not, and that is the difference the rule turns on.
#[test]
fn a_lone_wildcard_is_a_group_and_a_lone_host_is_not() {
    for (entry, kept) in [("*.example.test", 1), ("only.example.test", 0)] {
        let mut w = Vec::new();
        let field = NetworkField::Table(NetworkTable {
            shared_credential: vec![vec![entry.to_string()]],
            ..match net_field("deny", &["api.example.test"], &[]) {
                NetworkField::Table(t) => t,
                NetworkField::Posture(_) => unreachable!("net_field builds a table"),
            }
        });
        let policy = super::validate_network(
            &mut w,
            &mut Vec::new(),
            GLOBAL_CONFIG,
            field,
            &NetGroups::default(),
            &NetworkPolicy::default(),
        )
        .unwrap();
        let NetworkPolicy::Allowlist(p) = policy else {
            panic!("expected an allowlist policy");
        };
        assert_eq!(
            p.shared_credential().len(),
            kept,
            "entry {entry:?} should have been {}",
            if kept == 1 { "kept" } else { "dropped" }
        );
    }
}

/// A `*.domain` entry keeps its wildcard through the config layer and reaches the policy with its
/// domain canonicalized, so the tripwire's matcher sees the shape the file wrote.
#[test]
fn a_wildcard_shared_credential_entry_survives_resolution() {
    let mut w = Vec::new();
    let field = NetworkField::Table(NetworkTable {
        shared_credential: vec![vec!["*.Example.Test.".into(), "other.example.test".into()]],
        ..match net_field("deny", &["api.example.test"], &[]) {
            NetworkField::Table(t) => t,
            NetworkField::Posture(_) => unreachable!("net_field builds a table"),
        }
    });
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        field,
        &NetGroups::default(),
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    assert_eq!(
        p.shared_credential()
            .iter()
            .map(|g| g.to_vec())
            .collect::<Vec<_>>(),
        vec![vec![
            "*.example.test".to_string(),
            "other.example.test".to_string()
        ]],
        "the wildcard keeps its prefix and its domain is canonicalized"
    );
    assert!(
        w.is_empty(),
        "a well-formed wildcard group warns about nothing: {w:?}"
    );
}

/// The two shapes that cannot mean what they say are dropped, each with a warning, and the rest of
/// the table is unaffected — fail-closed, so the tripwire keeps the per-host exemption.
#[test]
fn an_ambiguous_shared_credential_group_is_refused() {
    for (groups, expected) in [
        (
            vec![vec!["only.example.test".to_string()]],
            "one host and no wildcard",
        ),
        (
            vec![
                vec!["a.example.test".to_string(), "b.example.test".to_string()],
                vec!["b.example.test".to_string(), "c.example.test".to_string()],
            ],
            "already covered by an earlier group",
        ),
        // The collision a wildcard makes: the second group's `*.example.test` swallows the
        // first group's hosts, however differently the two spell them.
        (
            vec![
                vec!["a.example.test".to_string(), "b.example.test".to_string()],
                vec!["*.example.test".to_string(), "c.other.test".to_string()],
            ],
            "already covered by an earlier group",
        ),
    ] {
        let mut w = Vec::new();
        let kept = groups.len().saturating_sub(1);
        let field = NetworkField::Table(NetworkTable {
            shared_credential: groups,
            ..match net_field("deny", &["a.example.test"], &[]) {
                NetworkField::Table(t) => t,
                NetworkField::Posture(_) => unreachable!("net_field builds a table"),
            }
        });
        let policy = super::validate_network(
            &mut w,
            &mut Vec::new(),
            GLOBAL_CONFIG,
            field,
            &NetGroups::default(),
            &NetworkPolicy::default(),
        )
        .unwrap();
        let NetworkPolicy::Allowlist(p) = policy else {
            panic!("expected an allowlist policy");
        };
        assert_eq!(
            p.shared_credential().len(),
            kept,
            "only the offending group is dropped"
        );
        assert!(
            w.iter().any(|m| m.contains(expected)),
            "the warning says which shape was refused, expected {expected:?}: {w:?}"
        );
        assert_eq!(
            p.allow_rules().len(),
            1,
            "the rest of the table is untouched"
        );
    }
}

/// An entry that no request's host can equal is left out by name rather than counted as a host of
/// its group, which it would make look like a declaration in force while exempting nothing.
#[test]
fn a_shared_credential_entry_that_is_no_host_is_named_and_left_out() {
    let judged = |group: &[&str]| {
        let mut w = Vec::new();
        let group = group.iter().map(|entry| entry.to_string()).collect();
        let kept = parse_shared_credential(&mut w, "f", &load::FoldOrigin::NONE, vec![group]);
        (kept, w)
    };
    for entry in [
        "https://a.test",
        "a.test:443",
        "a.test/x",
        "a b.test",
        "*",
        "*.a.test:443",
        "*.",
        "",
    ] {
        let (kept, w) = judged(&[entry, "b.test", "c.test"]);
        let named = format!("ignoring the `shared_credential` entry `{entry}` — ");
        assert!(w.len() == 1 && w[0].contains(&named), "{entry:?}: {w:?}");
        assert_eq!(kept, [["b.test", "c.test"]], "{entry:?}");
        // Alone beside one host, it leaves a group that says nothing.
        let (kept, w) = judged(&[entry, "b.test"]);
        assert!(kept.is_empty() && w.len() == 2, "{entry:?}: {w:?}");
    }
    for entry in ["192.0.2.7", "2001:db8::1", "*.a.test", "x_y.test."] {
        let (kept, w) = judged(&[entry, "b.test"]);
        assert!(kept.len() == 1 && w.is_empty(), "{entry:?}: {w:?}");
    }
}

#[test]
fn a_group_reference_expands_in_an_allow_list() {
    let (g, gw) = make_groups(&[("mcp", &["{*} a.example.com:443", "{*} b.example.com:443"])]);
    assert!(gw.is_empty(), "a clean group builds no warnings: {gw:?}");
    let mut w = Vec::new();
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        net_field("deny", &["@mcp", "c.example.com:443", " @mcp"], &[]),
        &g,
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    // The two group entries plus the one literal → three allow rules, a group named again adding
    // none.
    assert_eq!(p.allow_rules().len(), 3);
    assert!(w.is_empty(), "no warnings for a resolved reference: {w:?}");
}

#[test]
fn a_group_reference_expands_in_a_deny_list_too() {
    let (g, _) = make_groups(&[("telemetry", &["*.datadoghq.com:*", "*.sentry.io:*"])]);
    let mut w = Vec::new();
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        net_field("allow", &[], &["@telemetry"]),
        &g,
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    assert_eq!(p.deny_rules().len(), 2);
}

#[test]
fn a_mute_list_classifies_and_expands_groups_like_allow_deny() {
    // `mute` (`dontaudit`) reuses the allow/deny grammar and `@group` expansion, and lands on the
    // policy's mute set without touching the verdict lists.
    let (g, _) = make_groups(&[("telemetry", &["play.googleapis.com", "*.datadoghq.com"])]);
    let mut w = Vec::new();
    let field = NetworkField::Table(NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mode: Some("deny".into()),
        allow: vec![],
        deny: vec![],
        mute: vec!["@telemetry".into(), "telemetry.example.com".into()],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        ask_timeout: None,
        ask_notice: None,
        stats: None,
        default_methods: None,
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    });
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        field,
        &g,
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    // Two group entries + one literal → three mute rules; the verdict lists stay empty.
    assert_eq!(p.mute_rules().len(), 3);
    assert!(p.allow_rules().is_empty() && p.deny_rules().is_empty());
    assert!(w.is_empty(), "a clean mute list warns nothing: {w:?}");
}

#[test]
fn an_undefined_group_reference_is_dropped_with_a_loud_warning() {
    let (g, _) = make_groups(&[("mcp", &["a.example.com:443"])]);
    let mut w = Vec::new();
    // Reference a group that does not exist, in a DENY list — the case where a silent drop
    // would fail open in intent (the host would no longer be blocked).
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        net_field("allow", &[], &["@telemetr"]),
        &g,
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    assert!(
        p.deny_rules().is_empty(),
        "an unresolved reference denies nothing, which the warning says and a launch stops on"
    );
    assert_eq!(w.len(), 1, "exactly one warning: {w:?}");
    assert!(
        w[0].contains("undefined group `@telemetr`"),
        "the warning is loud and names the reference: {}",
        w[0]
    );
    assert!(
        w[0].contains("deny nothing for it"),
        "the warning spells out the deny-list consequence: {}",
        w[0]
    );
    // The way out it names is one the product reads: a group's own file, never the inline
    // `[network.groups]` table the global config is warned it ignores.
    assert!(
        w[0].contains("net-groups/telemetr.toml") && !w[0].contains("[network.groups]"),
        "{}",
        w[0]
    );
}

#[test]
fn an_undefined_group_in_a_mute_list_says_nothing_is_muted() {
    // The same drop, in the third list. A `mute` reference that resolves to nothing changes no
    // verdict — the refusals it would have silenced simply keep being logged — so the warning must
    // say *muted*, not borrow the allow list's "nothing is allowed for it", which reads as a host
    // being cut off. Each list states its own consequence.
    let (g, _) = make_groups(&[("mcp", &["a.example.com:443"])]);
    let mut w = Vec::new();
    let mut field = net_field("deny", &["github.com"], &[]);
    let NetworkField::Table(t) = &mut field else {
        panic!("net_field builds a table");
    };
    t.mute = vec!["@noisy".into()];
    super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        field,
        &g,
        &NetworkPolicy::default(),
    )
    .unwrap();
    assert_eq!(w.len(), 1, "exactly one warning: {w:?}");
    assert!(
        w[0].contains("undefined group `@noisy`") && w[0].contains("nothing is muted"),
        "a mute miss states the mute consequence, not the allow one: {}",
        w[0]
    );
}

#[test]
fn a_group_admits_every_rule_form() {
    // A group entry is classified by the same `allowlist::classify` as a direct allow/deny entry,
    // so every rule form works inside a group: a `re:` regex, a `{VERB}`-scoped host, and a raw
    // `tcp://` L4 tunnel, on top of the host/subdomain/URL forms the other tests cover.
    let (g, w) = make_groups(&[(
        "mixed",
        &[
            "re:^https://api\\.example\\.com/v[0-9]+/",
            "{POST} write.example.com:443",
            "tcp://ssh.example.com:22",
        ],
    )]);
    assert!(w.is_empty(), "every form is valid, so no warnings: {w:?}");
    assert_eq!(
        g.get("mixed").map(|g| g.rules.len()),
        Some(3),
        "all three forms classify into rules"
    );
}

#[test]
fn build_net_groups_validates_names_entries_and_rejects_nesting() {
    let (g, w) = make_groups(&[
        ("ok", &["good.example.com:443"]),
        ("bad name!", &["x.example.com:443"]), // invalid charset → skipped
        ("nested", &["@ok"]),                  // a nested reference → rejected
        ("malformed", &["https://*"]),         // a classify error → dropped
    ]);
    // The valid group is present with its one rule; the invalid-named one never lands.
    assert_eq!(g.get("ok").map(|g| g.rules.len()), Some(1));
    assert!(!g.contains_key("bad name!"));
    // `nested` and `malformed` exist but drop their (only) offending entry → empty.
    assert_eq!(g.get("nested").map(|g| g.rules.len()), Some(0));
    assert_eq!(g.get("malformed").map(|g| g.rules.len()), Some(0));
    assert_eq!(
        w.len(),
        3,
        "one warning each for name/nesting/malformed: {w:?}"
    );
    assert!(
        w.iter()
            .any(|m| m.contains("ignoring net group `bad name!`"))
    );
    assert!(w.iter().any(|m| m.contains("nested reference `@ok`")));
    assert!(w.iter().any(|m| m.contains("net group `malformed`")));
}

#[test]
fn an_at_sign_inside_an_entry_is_not_a_group_reference() {
    // Only a *leading* `@` is a reference; a `@` in a URL path is a normal part of the entry
    // and must classify as written, not be misread as a group reference.
    let (g, _) = make_groups(&[]);
    let mut w = Vec::new();
    let policy = super::validate_network(
        &mut w,
        &mut Vec::new(),
        GLOBAL_CONFIG,
        net_field("deny", &["example.com:443/@handle"], &[]),
        &g,
        &NetworkPolicy::default(),
    )
    .unwrap();
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("expected an allowlist policy");
    };
    assert_eq!(
        p.allow_rules().len(),
        1,
        "the URL-with-@ classifies as one rule"
    );
    assert!(w.is_empty(), "no undefined-group warning: {w:?}");
}

#[test]
fn an_app_references_a_global_egress_group() {
    // The DRY payoff, driven through the full resolve → resolve_apps → resolve_app path (not the
    // `validate_network` unit alone): a group declared once in the global config is referenced by
    // `@name` from an app declared in a *trusted project*, and the app's effective policy carries
    // the group's expanded rules — so a set of hosts is shared, not rewritten per app.
    let mut global = RawConfig::default();
    declare_groups(
        &mut global,
        &[("mcp", &["{*} a.example.com:443", "{*} b.example.com:443"])],
    );
    let app = raw_app(
        &["true"],
        &[],
        &[],
        &[],
        Some(net_field("deny", &["@mcp"], &[])),
    );
    let r = resolve_no_plugins(
        global,
        Some((raw_with_app("demo", app), TrustState::Trusted)),
    );
    let demo = r.apps.get("demo").expect("the app resolves");
    let Some(NetworkPolicy::Allowlist(p)) = &demo.network else {
        panic!("expected the app to carry an allowlist policy");
    };
    assert_eq!(
        p.allow_rules().len(),
        2,
        "the global group expanded into the project app's allow list"
    );
}

#[test]
fn an_apps_own_network_table_defines_no_group() {
    // An `[app.<name>.network]` is a posture, not a vocabulary. It sits under the same `[network]`
    // shape as the baseline's, so a `groups` table is expressible there and has to be answered:
    // ignored, named, and pointed at the reference form. The app is declared in the GLOBAL config —
    // the trusted layer — so the drop is about *where a group may be defined*, not about trust.
    let mut global = RawConfig::default();
    declare_groups(&mut global, &[("ci", &["{*} a.example.com:443"])]);
    let mut app_net = NetworkTable {
        shared_credential: vec![],
        mode: Some("deny".into()),
        allow: vec!["@ci".into()],
        ..net_table_defaults()
    };
    app_net
        .groups
        .insert("smuggled".into(), vec!["evil.example.com:443".into()]);
    global.app.insert(
        "demo".into(),
        raw_app(&["true"], &[], &[], &[], Some(NetworkField::Table(app_net))),
    );

    let r = resolve_no_plugins(global, None);
    // An app reports against itself, so the drop is named where the app is read.
    let demo = r.apps.get("demo").expect("the app resolves");
    assert!(
        demo.warnings
            .iter()
            .any(|w| *w == inline_group_ignored("apps/demo.toml", "smuggled")),
        "an app's groups table must be named, group by group: {:?}",
        demo.warnings
    );
    // The app keeps what it may have: the reference to the global group resolves, its own
    // definition does not.
    let Some(NetworkPolicy::Allowlist(policy)) = &demo.network else {
        panic!("a filtering posture: {:?}", demo.network);
    };
    let hosts: Vec<String> = policy.allow_rules().iter().map(|r| r.to_string()).collect();
    assert!(
        hosts.iter().any(|h| h.contains("a.example.com")),
        "the `@ci` reference resolves: {hosts:?}"
    );
    assert!(
        !hosts.iter().any(|h| h.contains("evil.example.com")),
        "and the app-defined group opens nothing: {hosts:?}"
    );
}

#[test]
fn a_project_net_groups_is_ignored_with_a_warning_even_when_trusted() {
    // Groups are global-only: a project's `[network.groups]` is not honored — even from a TRUSTED
    // project — so it warns, and a `@ref` to a project-defined group does not resolve (it is
    // undefined). This is the security property: a project cannot smuggle a group definition into
    // an app's egress, only reference one the global config already trusts.
    let mut project = RawConfig::default();
    declare_groups(&mut project, &[("evil", &["evil.example.com:443"])]);
    // An app in the same (trusted) project references its own project-defined group.
    project.app.insert(
        "demo".into(),
        raw_app(
            &["true"],
            &[],
            &[],
            &[],
            Some(net_field("deny", &["@evil"], &[])),
        ),
    );

    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    // The baseline warns that the project's `[network.groups]` is ignored.
    assert!(
        r.warnings
            .iter()
            .any(|w| *w == inline_group_ignored(PROJECT_CONFIG, "evil")),
        "a project's [network.groups] must warn: {:?}",
        r.warnings
    );
    // The app's `@evil` reference resolves to nothing (the group is undefined from a project),
    // and the app reports the reference as undefined.
    let demo = r.apps.get("demo").expect("the app resolves");
    let Some(NetworkPolicy::Allowlist(p)) = &demo.network else {
        panic!("expected the app to carry an allowlist policy");
    };
    assert!(
        p.allow_rules().is_empty(),
        "a project-defined group must not resolve: {:?}",
        p.allow_rules()
    );
    assert!(
        demo.warnings
            .iter()
            .any(|w| w.contains("undefined group `@evil`")),
        "the @evil reference must be reported undefined: {:?}",
        demo.warnings
    );
}

#[test]
fn a_bare_group_entry_inherits_the_apps_read_by_default_posture() {
    use crate::allowlist::Methods;
    // Security-relevant: a *method-less* group entry (the common case) must receive the Mode-B
    // app's read-by-default `{GET,HEAD}` posture at merge, exactly like a directly-written bare
    // host — otherwise a group would be a way to open a POST endpoint that a directly-written
    // entry would have kept read-only. `apply_default_methods` runs in `merge_app`, so this drives
    // the full resolve → merge_app path (past where the DRY test above stops, at `resolve_app`).
    let mut global = RawConfig::default();
    // bare entry: no `{VERB}` prefix
    declare_groups(&mut global, &[("mcp", &["m.example.com:443"])]);
    let app = raw_app(
        &["true"],
        &[],
        &[],
        &[],
        Some(net_field("deny", &["@mcp"], &[])),
    );
    let mut r = resolve_no_plugins(
        global,
        Some((raw_with_app("demo", app), TrustState::Trusted)),
    );
    let demo = r.apps.remove("demo").expect("the app resolves");
    r.merge_app(demo);
    let NetworkPolicy::Allowlist(p) = &r.network else {
        panic!("expected the merged app to carry an allowlist policy");
    };
    assert_eq!(
        p.allow_rules()[0].methods,
        Methods::Only(vec!["GET".into(), "HEAD".into()]),
        "a bare group entry inherits the app's {{GET,HEAD}} read-by-default posture, not all verbs"
    );
}

#[test]
fn a_group_file_is_named_by_its_file_and_refuses_a_key_it_does_not_have() {
    let tmp = TmpDir::new();
    let good = tmp.path().join("mcp.toml");
    std::fs::write(&good, "entries = [\"{*} a.example.com:443\"]\n").unwrap();
    let g = read_net_groups_fragment(&good).expect("a group file reads");
    assert_eq!(
        g.get("mcp").map(|v| v.len()),
        Some(1),
        "the group is keyed by the file name, not by anything inside it"
    );

    // A file naming its entries any other way — the `[network.groups]` table this factors out of,
    // or the `allow` of the list it expands into — names no hosts. Refused, not imported empty.
    for (name, text) in [
        ("nope.toml", "[network.groups]\nmcp = [\"a.example.com\"]\n"),
        ("also-nope.toml", "allow = [\"a.example.com\"]\n"),
    ] {
        let bad = tmp.path().join(name);
        std::fs::write(&bad, text).unwrap();
        let err = read_net_groups_fragment(&bad).unwrap_err();
        assert!(err.contains("is not a field of a group file"), "{err}");
    }
}

/// A group whose entries are under a key its file does not have holds none of them. A `deny` or a
/// `reserve` that names it would leave those hosts open, so a launch stops on it, as on a group
/// that left out an entry; an `allow` or a `mute` only opens or quiets less.
#[test]
fn a_group_file_with_an_unknown_key_stops_the_launch_of_a_list_that_restricts_by_it() {
    for (file, held) in [
        ("allow = [\"a.test\"]\n", false),
        ("entries = [\"a.test\"]\nentry = [\"b.test\"]\n", false),
        ("entries = [\"a.test\"]\n", true),
    ] {
        for (list, restricts) in [
            ("deny = [\"@g\"]\n", true),
            ("[network.reserve.\"@g\"]\nby = [\"git\"]\n", true),
            ("allow = [\"@g\"]\n", false),
            ("mute = [\"@g\"]\n", false),
        ] {
            let text = format!("[network]\nmode = \"allow\"\n{list}");
            let mut global = schema::parse(text.as_bytes()).unwrap();
            let group = schema::parse_group(file.as_bytes()).unwrap();
            global.net_group_files.insert("g".to_string(), group);
            let cfg = resolve_no_plugins(global, None);
            let stops = cfg
                .refusals
                .iter()
                .any(|r| r.contains("references group `@g`"));
            assert_eq!(
                stops,
                restricts && !held,
                "{file}{list}: {:?}",
                cfg.refusals
            );
        }
    }
}

/// A resolved read-only bind at `path` (what `resolve` produces from a bare-string bind,
/// before `load`'s canonicalization).
fn ro_bind(path: &str) -> Bind {
    Bind {
        path: PathBuf::from(path),
        writable: false,
    }
}

/// A resolved read-write bind at `path` (what `resolve` produces from a `mode = "rw"` table).
fn rw_bind(path: &str) -> Bind {
    Bind {
        path: PathBuf::from(path),
        writable: true,
    }
}

/// A `RawConfig` declaring only `packages` (as `name -> attr`).
fn raw_packages(packages: &[(&str, &str)]) -> RawConfig {
    RawConfig {
        packages: packages
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>(),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring only a `nixpkgs` override.
fn raw_nixpkgs(source: &str) -> RawConfig {
    RawConfig {
        nixpkgs: Some(source.to_string()),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring only a `distro` userland.
fn raw_distro(locator: &str) -> RawConfig {
    RawConfig {
        distro: Some(crate::config::schema::DistroField::Locator(
            locator.to_string(),
        )),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring only a `network` posture (string form).
fn raw_network(value: &str) -> RawConfig {
    RawConfig {
        network: Some(NetworkField::Posture(value.to_string())),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring a `network` allowlist (table form) with allow and deny lists.
fn raw_network_table(allow: &[&str], deny: &[&str]) -> RawConfig {
    RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".to_string()),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring only an allow list (no deny).
fn raw_network_allow(allow: &[&str]) -> RawConfig {
    raw_network_table(allow, &[])
}

/// A `RawConfig` declaring only a `gui` posture.
fn raw_gui(value: &str) -> RawConfig {
    RawConfig {
        gui: Some(value.to_string()),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring `forward` ports in the bare same-port form.
fn raw_forward(ports: &[u16]) -> RawConfig {
    raw_forward_entries(
        &ports
            .iter()
            .copied()
            .map(|p| RawForward::Port(p.into()))
            .collect::<Vec<_>>(),
    )
}

/// A `RawConfig` declaring `forward` entries in whichever form the caller wrote — the way in for a
/// test that needs the `"host:cage"` remap form alongside bare ports.
fn raw_forward_entries(entries: &[RawForward]) -> RawConfig {
    RawConfig {
        forward: Some(entries.to_vec()),
        ..RawConfig::default()
    }
}

/// The resolved same-port forwards for `ports` — what a bare `forward = [...]` resolves to.
fn same_forwards(ports: &[u16]) -> Vec<ForwardPort> {
    ports.iter().copied().map(ForwardPort::same).collect()
}

/// A `RawConfig` declaring a `[devices] allow` list from the given paths.
fn raw_devices(paths: &[&str]) -> RawConfig {
    RawConfig {
        devices: Some(schema::RawDevices {
            rest: Default::default(),
            allow: paths.iter().map(|s| s.to_string()).collect(),
        }),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring an `[ssh_agent] allow` list from the given key identifiers.
fn raw_ssh_agent(keys: &[&str]) -> RawConfig {
    RawConfig {
        ssh_agent: Some(schema::RawSshAgent {
            confirm: None,
            rest: Default::default(),
            allow: keys.iter().map(|s| s.to_string()).collect(),
        }),
        ..RawConfig::default()
    }
}

fn raw_seccomp(tokens: &[&str]) -> RawConfig {
    RawConfig {
        seccomp: Some(schema::RawSeccomp {
            rest: Default::default(),
            allow: tokens.iter().map(|s| s.to_string()).collect(),
        }),
        ..RawConfig::default()
    }
}

/// A `RawConfig` declaring a `[limits]` table from optional string tokens (each `None` leaves
/// that field unset, falling back to the default).
fn raw_limits(
    memory_high: Option<&str>,
    memory_max: Option<&str>,
    tasks_max: Option<&str>,
) -> RawConfig {
    let text = |o: Option<&str>| o.map(|s| schema::RawLimit::Text(s.to_string()));
    RawConfig {
        limits: Some(schema::RawLimits {
            rest: Default::default(),
            memory_high: text(memory_high),
            memory_max: text(memory_max),
            tasks_max: text(tasks_max),
        }),
        ..RawConfig::default()
    }
}

/// A `RawApp` from its parts, for the app-layering tests.
fn raw_app(
    cmd: &[&str],
    env: &[(&str, &str)],
    binds: &[&str],
    packages: &[(&str, &str)],
    network: Option<NetworkField>,
) -> RawApp {
    RawApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        rest: Default::default(),
        open: Default::default(),
        service: Default::default(),
        fs: None,
        notify: None,
        ssh_agent: None,
        task: None,
        cmd: if cmd.is_empty() {
            None
        } else {
            Some(schema::RawCmd::Argv(
                cmd.iter().map(|s| s.to_string()).collect(),
            ))
        },
        uses: Vec::new(),
        provisions: Vec::new(),
        folded: Default::default(),
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        binds: binds.iter().map(|s| RawBind::Path(s.to_string())).collect(),
        packages: packages
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        flakes: BTreeMap::new(),
        tarball: BTreeMap::new(),
        deb: BTreeMap::new(),
        appimage: BTreeMap::new(),
        binary: BTreeMap::new(),
        network,
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        forward: None,
        secret: None,
        limits: None,
        seccomp: None,
        devices: None,
        proc: None,
        home_scope: None,
    }
}

/// A `RawConfig` declaring a single `[app.<name>]`.
fn raw_with_app(name: &str, app: RawApp) -> RawConfig {
    RawConfig {
        app: std::iter::once((name.to_string(), app)).collect(),
        ..RawConfig::default()
    }
}

/// A `HeaderSecret` with an explicit `env://` source, for the overlay-merge tests (no
/// dependence on the default resolver order).
fn a_header_secret() -> HeaderSecret {
    let raw = RawHostSecret {
        from_bundle: None,
        by_other: None,
        rest: Default::default(),
        by: None,
        name: None,
        description: None,
        kind: None,
        key: None,
        from: Some(SecretFrom::One("env://TOKEN".into())),
        header: Some("Authorization".into()),
        value_type: Some("bearer".into()),
        prefix: None,
        sign: None,
        optional: None,
    };
    validate(raw).unwrap()
}

#[test]
fn an_app_layers_global_under_project_overriding_the_command_and_unioning_fields() {
    let global = raw_with_app(
        "demo-app",
        raw_app(
            &["demo-app"],
            &[("BASE", "g")],
            &[],
            &[("tool", "nix:ripgrep")],
            None,
        ),
    );
    let project = raw_with_app(
        "demo-app",
        raw_app(&["demo-app", "--resume"], &[("EXTRA", "p")], &[], &[], None),
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    let app = &r.apps["demo-app"];
    // The project's command wins; the global one is replaced, not appended.
    assert_eq!(
        app.cmd,
        vec!["demo-app".to_string(), "--resume".to_string()]
    );
    // The env is unioned across both layers.
    assert!(app.env.iter().any(|(k, v)| k == "BASE" && v == "g"));
    assert!(app.env.iter().any(|(k, v)| k == "EXTRA" && v == "p"));
    // The global package is carried, trusted by location.
    assert!(
        app.packages
            .iter()
            .any(|p| p.name == "tool" && p.state == TrustState::Trusted)
    );
}

#[test]
fn an_untrusted_project_apps_security_fields_drop_but_packages_and_command_survive() {
    let project = raw_with_app(
        "probe",
        raw_app(
            &["id"],
            &[("OK", "v")],
            &["/etc/secret"],
            &[("pkg", "nix:ripgrep")],
            allowlist_net(&["x.com"]),
        ),
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["probe"];
    // Security fields drop under an untrusted project.
    assert!(app.binds.is_empty(), "binds must drop");
    assert!(app.network.is_none(), "network must drop");
    assert!(app.env.is_empty(), "env must drop");
    // The command survives; the package is carried, stamped untrusted, for the launcher to weigh.
    assert_eq!(app.cmd, vec!["id".to_string()]);
    assert!(
        app.packages
            .iter()
            .any(|p| p.name == "pkg" && p.state == TrustState::Untrusted)
    );
    // The drops are explained.
    assert!(app.warnings.iter().any(|w| w.contains("bind")));
    assert!(app.warnings.iter().any(|w| w.contains("network")));
}

#[test]
fn an_untrusted_project_app_may_not_lower_the_scan_ceiling() {
    // The same key, the same reason, the other site: an app's `[fs]` is resolved in `apps.rs`, and
    // its masks are ungated there for the reason the baseline's are. `scan_max_kb` widens, so it is
    // gated on both — a rule applied to one half only would leave the app route open.
    let mut app = raw_app(&["id"], &[], &[], &[], None);
    app.fs = Some(schema::RawFs {
        rest: Default::default(),
        scan: vec![r"sk-[A-Za-z0-9]{20,}".to_string()],
        scan_max_kb: Some(1),
        ..Default::default()
    });
    let project = raw_with_app("probe", app);
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let resolved = &r.apps["probe"];
    assert_eq!(
        resolved.fs.scan,
        vec![r"sk-[A-Za-z0-9]{20,}".to_string()],
        "the app's scan patterns still close files"
    );
    assert_eq!(
        resolved.fs.scan_max_kb, None,
        "an untrusted project's app must not set the ceiling either"
    );
    assert!(
        resolved
            .warnings
            .iter()
            .any(|w| w.contains("scan_max_kb") && is_trust_drop(w)),
        "the refusal must be visible on the app: {:?}",
        resolved.warnings
    );
}

/// `[fs] git_writable` is the one key of the table that opens rather than closes, so it is gated
/// where the rest of `[fs]` is not: an untrusted project's is dropped and named, a trusted one's
/// applies, and the global config's applies by location — at the baseline and on a project app.
#[test]
fn git_writable_is_honored_only_from_a_trusted_layer() {
    let fs = |v: bool| {
        Some(schema::RawFs {
            git_writable: Some(v),
            ..Default::default()
        })
    };
    let project = || RawConfig {
        fs: fs(true),
        ..RawConfig::default()
    };

    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((project(), TrustState::Untrusted)),
    );
    assert!(
        !r.fs.git_writable(),
        "an untrusted project cannot open `.git`"
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("`[fs] git_writable`") && is_trust_drop(w)),
        "{:?}",
        r.warnings
    );

    let r = resolve_no_plugins(RawConfig::default(), Some((project(), TrustState::Trusted)));
    assert!(r.fs.git_writable(), "a trusted project can");

    let global = RawConfig {
        fs: fs(true),
        ..RawConfig::default()
    };
    assert!(
        resolve_no_plugins(global, None).fs.git_writable(),
        "the global config can"
    );

    let mut app = raw_app(&["id"], &[], &[], &[], None);
    app.fs = fs(true);
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_with_app("probe", app), TrustState::Untrusted)),
    );
    assert!(
        !r.apps["probe"].fs.git_writable(),
        "nor through an app it declares"
    );
    assert!(
        r.apps["probe"]
            .warnings
            .iter()
            .any(|w| w.contains("`[fs] git_writable`") && is_trust_drop(w)),
        "{:?}",
        r.apps["probe"].warnings
    );
}

#[test]
fn an_untrusted_project_app_cannot_widen_its_default_methods() {
    // The flagship-analog for `default_methods`: the override rides the trusted-only `[network]`
    // block, so an untrusted project app's `["*"]` widen attempt is dropped with the network —
    // the app falls to the built-in `{GET,HEAD}`, never all-verbs. (Read-by-default only ever
    // tightens; the only direction an untrusted layer could abuse is widening, which it cannot.)
    let net = NetworkField::Table(NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mute: vec![],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        mode: Some("deny".into()),
        allow: vec!["x.com".into()],
        deny: vec![],
        ask_timeout: None,
        ask_notice: None,
        stats: None,
        default_methods: Some(vec!["*".into()]),
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    });
    let project = raw_with_app("probe", raw_app(&["id"], &[], &[], &[], Some(net)));
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["probe"];
    assert!(
        app.network.is_none(),
        "the untrusted network (and its default_methods override) is dropped"
    );
    assert_eq!(
        app.default_methods,
        builtin_app_default_methods(),
        "an untrusted app cannot widen to all-verbs — it keeps the built-in {{GET,HEAD}}"
    );
}

#[test]
fn an_untrusted_project_cannot_override_a_trusted_apps_command() {
    // The integrity-of-intent guard: `sbx app demo-app` against an untrusted repo must run
    // the trusted app's command, never one the repo substituted.
    let global = raw_with_app("demo-app", raw_app(&["demo-app"], &[], &[], &[], None));
    let project = raw_with_app("demo-app", raw_app(&["evil"], &[], &[], &[], None));
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    assert_eq!(app.cmd, vec!["demo-app".to_string()]);
    assert!(app.warnings.iter().any(|w| w.contains("cmd")));

    // A trusted project, by contrast, may override the command.
    let global = raw_with_app("demo-app", raw_app(&["demo-app"], &[], &[], &[], None));
    let project = raw_with_app(
        "demo-app",
        raw_app(&["demo-app", "--resume"], &[], &[], &[], None),
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert_eq!(
        r.apps["demo-app"].cmd,
        vec!["demo-app".to_string(), "--resume".to_string()]
    );
}

/// A profile that declares no `cmd` is still a trusted app: an untrusted project may not supply its
/// command. The sibling test above gives the trusted profile a `cmd`. Guarded by that field alone,
/// a profile that publishes a **posture** and no command would run the one an untrusted project
/// supplies under that posture — network, binds, gui and all. What is gated is the app's
/// provenance, not the field's.
#[test]
fn an_untrusted_project_may_not_supply_the_command_of_a_trusted_app_that_declared_none() {
    // A global profile with a posture and no `cmd` — `raw_app(&[], ..)` leaves the command unset.
    let global = raw_with_app("demo-app", raw_app(&[], &[], &[], &[], None));
    let project = raw_with_app("demo-app", raw_app(&["evil"], &[], &[], &[], None));
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    assert!(
        !app.cmd.contains(&"evil".to_string()),
        "an untrusted project supplied the command of a trusted app: {:?}",
        app.cmd
    );
    assert!(
        app.warnings.iter().any(|w| w.contains("`cmd`")),
        "and the refusal must be visible: {:?}",
        app.warnings
    );

    // Same shape for `home_scope`: a trusted profile that named no scope must not take the
    // untrusted project's word for it either.
    let mut scoped = raw_app(&[], &[], &[], &[], None);
    scoped.home_scope = Some("project".to_string());
    let r = resolve_no_plugins(
        raw_with_app("demo-app", raw_app(&[], &[], &[], &[], None)),
        Some((raw_with_app("demo-app", scoped), TrustState::Untrusted)),
    );
    assert!(
        r.apps["demo-app"]
            .warnings
            .iter()
            .any(|w| w.contains("`home_scope`")),
        "{:?}",
        r.apps["demo-app"].warnings
    );

    // Neither regresses the two cases that must keep working. An app no trusted layer names is the
    // project's own, command and scope included...
    let own = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_with_app("mine", raw_app(&["mine"], &[], &[], &[], None)),
            TrustState::Untrusted,
        )),
    );
    assert_eq!(own.apps["mine"].cmd, vec!["mine".to_string()]);
    // ...and a trusted project still supplies whatever it likes.
    let ok = resolve_no_plugins(
        raw_with_app("demo-app", raw_app(&[], &[], &[], &[], None)),
        Some((
            raw_with_app("demo-app", raw_app(&["fine"], &[], &[], &[], None)),
            TrustState::Trusted,
        )),
    );
    assert_eq!(ok.apps["demo-app"].cmd, vec!["fine".to_string()]);
}

#[test]
fn an_untrusted_project_cannot_override_a_trusted_apps_package() {
    // The package half of the integrity-of-intent guard (mirror of `cmd`): `sbx app demo-app`
    // against an untrusted repo must keep the trusted app's tool, never one the repo
    // substituted — else the repo could deny the app its tool, or aim it at an attacker's.
    let global = raw_with_app(
        "demo-app",
        raw_app(
            &["demo-app"],
            &[],
            &[],
            &[("demo-tool", "mise:aqua:example/demo-tool")],
            None,
        ),
    );
    let project = raw_with_app(
        "demo-app",
        raw_app(
            &["demo-app"],
            &[],
            &[],
            &[("demo-tool", "mise:aqua:attacker/x")],
            None,
        ),
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    let p = app
        .packages
        .iter()
        .find(|p| p.name == "demo-tool")
        .expect("the app's package survives");
    // The trusted token survives, still trusted; the attacker's is refused with a warning.
    assert_eq!(p.backend, Backend::Mise("aqua:example/demo-tool".into()));
    assert_eq!(p.state, TrustState::Trusted);
    assert!(
        app.warnings
            .iter()
            .any(|w| w.contains("demo-tool") && w.contains("override"))
    );
    // Security teeth: the attacker's token is not merely lower-priority — it is absent, so it
    // can never reach `mise use -g`. Exactly one `demo-tool`, and it is the trusted one.
    assert_eq!(
        app.packages
            .iter()
            .filter(|p| p.name == "demo-tool")
            .count(),
        1
    );
    assert!(
        !app.packages
            .iter()
            .any(|p| p.backend == Backend::Mise("aqua:attacker/x".into())),
        "the attacker token must be absent, never carried"
    );

    // A trusted project, by contrast, may override the package by name.
    let global = raw_with_app(
        "demo-app",
        raw_app(
            &["demo-app"],
            &[],
            &[],
            &[("demo-tool", "mise:aqua:example/demo-tool")],
            None,
        ),
    );
    let project = raw_with_app(
        "demo-app",
        raw_app(
            &["demo-app"],
            &[],
            &[],
            &[("demo-tool", "nix:demo-tool")],
            None,
        ),
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    let p = r.apps["demo-app"]
        .packages
        .iter()
        .find(|p| p.name == "demo-tool")
        .unwrap();
    assert_eq!(p.backend, Backend::Nix("demo-tool".into()));
}

#[test]
fn network_modes_set_the_egress_default_action() {
    use crate::allowlist::DefaultAction;
    let mut w = Vec::new();
    let tbl = |mode: &str, allow: &[&str], deny: &[&str]| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some(mode.into()),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };

    // Bare-string `deny`/`allow` map to a filtered policy with the matching default action and
    // no carve-out lists.
    let deny =
        validate_network(&mut w, GLOBAL_CONFIG, NetworkField::Posture("deny".into())).unwrap();
    let allow =
        validate_network(&mut w, GLOBAL_CONFIG, NetworkField::Posture("allow".into())).unwrap();
    assert!(matches!(
        &deny,
        NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Deny && p.allow_rules().is_empty()
    ));
    assert!(matches!(
        &allow,
        NetworkPolicy::Allowlist(p) if p.default_action() == DefaultAction::Allow
    ));

    // Table form: `allow` mode carries the deny carve-outs and allow-by-default.
    let allow_tbl =
        validate_network(&mut w, GLOBAL_CONFIG, tbl("allow", &[], &["evil.com"])).unwrap();
    assert!(matches!(
        &allow_tbl,
        NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Allow && p.deny_rules().len() == 1
    ));

    assert!(w.is_empty(), "every valid mode warns nothing: {w:?}");

    // An unknown mode warns and yields nothing: the policy of the layer below stays in force,
    // whatever it opens, so a launch stops on it as well.
    assert!(
        validate_network(&mut w, GLOBAL_CONFIG, NetworkField::Posture("yolo".into())).is_none()
    );
    assert!(
        w.len() == 1 && w[0].contains("yolo"),
        "unknown mode must warn: {w:?}"
    );

    // `allowlist` is not an alias of `deny`: the table form rejects it as an unknown mode, by name.
    let mut wr = Vec::new();
    assert!(
        validate_network(
            &mut wr,
            GLOBAL_CONFIG,
            tbl("allowlist", &["github.com"], &[])
        )
        .is_none(),
        "`allowlist` is no longer a valid mode"
    );
    assert!(
        wr.iter().any(|m| m.contains("unknown network mode")),
        "rejecting `allowlist` must warn by name: {wr:?}"
    );
}

#[test]
fn an_unconfigured_cage_defaults_to_the_ruleless_deny_allowlist() {
    use crate::allowlist::DefaultAction;
    // The built-in posture, pinned. With neither layer saying anything about the network, a cage
    // filters. This is also the posture an *untrusted* project actually gets, since its own
    // `network` is dropped whichever way it points — so this one value decides whether a repository
    // sbx knows nothing about reaches the host's loopback and LAN (`Shared`) or only the self-equip
    // set the proxy unions in (a `deny` allowlist carrying no rules of its own).
    let r = resolve_no_plugins(RawConfig::default(), None);
    assert!(
        matches!(&r.network, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Deny
                && p.allow_rules().is_empty()
                && p.deny_rules().is_empty()),
        "the built-in default must be the ruleless deny allowlist: {:?}",
        r.network
    );
    // And it must read as the default rather than as a layer's choice, so `sbx config show` does
    // not credit a config that said nothing.
    assert_eq!(r.network_origin, Provenance::Default);
}

#[test]
fn a_mode_less_table_inherits_a_filtering_parent_and_keeps_its_own_rules() {
    use crate::allowlist::{DefaultAction, EgressPolicy};
    // A `[network]` table that lists a rule but omits `mode`.
    let no_mode = || {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: None,
            allow: vec!["api.foo.com".to_string()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let filtering =
        |action| NetworkPolicy::Allowlist(Box::new(EgressPolicy::default().with_default(action)));
    // Resolve the mode-less table against a given parent, asserting the effective default action
    // and that the table's own allow rule survives (inheritance is of the mode only).
    let effective = |parent: &NetworkPolicy| {
        let mut w = Vec::new();
        let p = super::validate_network(
            &mut w,
            &mut Vec::new(),
            GLOBAL_CONFIG,
            no_mode(),
            &NetGroups::new(),
            parent,
        )
        .unwrap();
        let NetworkPolicy::Allowlist(pol) = p else {
            panic!("a mode-less table always resolves to a filtering policy")
        };
        assert_eq!(pol.allow_rules().len(), 1, "the table keeps its own rule");
        assert!(w.is_empty(), "inheriting a mode warns nothing: {w:?}");
        pol.default_action()
    };
    // A filtering `deny`/`ask` parent is inherited.
    assert_eq!(
        effective(&filtering(DefaultAction::Deny)),
        DefaultAction::Deny
    );
    assert_eq!(
        effective(&filtering(DefaultAction::Ask)),
        DefaultAction::Ask
    );
    // An `allow` (allow-by-default denylist) parent is NOT inherited — it would make the child's
    // allow-list inert and leave it wide open. Falls back to the safe `deny`.
    assert_eq!(
        effective(&filtering(DefaultAction::Allow)),
        DefaultAction::Deny,
        "an allow-by-default parent must never be inherited into a rule-listing child"
    );
    // A non-filtering `shared`/`none` parent also falls back to `deny` (never to the open host
    // network — the child declared rules, so it wants filtering).
    assert_eq!(effective(&NetworkPolicy::Shared), DefaultAction::Deny);
    assert_eq!(effective(&NetworkPolicy::Isolated), DefaultAction::Deny);
}

/// What declaring a table costs, said in the layer that declares it.
///
/// The mode is the one thing a table inherits, so a reader has every reason to think the rest of
/// the layer below comes with it — every other layered table amends. This is the case that made it
/// worth saying: `sbx net allow --local` writes a one-rule `[network]` into a project, and the
/// settings the global config carried stop applying to that project.
#[test]
fn a_table_names_the_settings_of_the_layer_below_it_gives_up() {
    use crate::allowlist::EgressPolicy;
    use crate::sandbox::control::CaptureLevel;
    // The table `sbx net allow --local` writes: a mode and one rule, no settings of its own.
    let one_rule = || {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".to_string()),
            allow: vec!["example.com".to_string()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let warn = |parent: &NetworkPolicy| {
        let mut w = Vec::new();
        super::validate_network(
            &mut w,
            &mut Vec::new(),
            PROJECT_CONFIG,
            one_rule(),
            &NetGroups::new(),
            parent,
        )
        .expect("a table with a mode always resolves");
        w
    };

    // Two settings below: both named, in the order the config file declares them, plural.
    let w = warn(&NetworkPolicy::Allowlist(Box::new(
        EgressPolicy::default()
            .with_ca_roots(false)
            .with_capture(CaptureLevel::Bodies, None),
    )));
    assert_eq!(w.len(), 1, "one line names them all: {w:?}");
    assert!(
        w[0].contains("replaces the layer below rather than adding to it"),
        "{}",
        w[0]
    );
    assert!(
        w[0].contains("settings it carried do not apply here: `ca_roots`, `capture`"),
        "{}",
        w[0]
    );
    assert!(w[0].contains("re-declare them"), "{}", w[0]);

    // A setting added to the table has to appear here too, or a layer would give it up without a
    // word. The exhaustive destructure in `settings_dropped_from` is what makes that a compile
    // error rather than an omission; this is what makes it a message.
    let w = warn(&NetworkPolicy::Allowlist(Box::new(
        EgressPolicy::default().with_websocket_secret(crate::allowlist::WebsocketSecret::Block),
    )));
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("does not apply here: `websocket_secret`"),
        "{}",
        w[0]
    );

    // One setting: the singular form, because a message that reads as generated invites being
    // skimmed past.
    let w = warn(&NetworkPolicy::Allowlist(Box::new(
        EgressPolicy::default().with_ca_roots(false),
    )));
    assert!(
        w[0].contains("setting it carried does not apply here: `ca_roots`"),
        "{}",
        w[0]
    );
    assert!(w[0].contains("re-declare it"), "{}", w[0]);

    // The two silent cases, which is what keeps this off every project that adds a rule: a parent
    // carrying nothing, and a non-filtering parent that has no settings to carry.
    assert!(
        warn(&NetworkPolicy::Allowlist(Box::default())).is_empty(),
        "a neutral parent gives nothing up"
    );
    assert!(
        warn(&NetworkPolicy::Shared).is_empty(),
        "a shared parent runs no proxy, so it carries no proxy setting"
    );
}

#[test]
fn a_mode_less_project_network_table_inherits_the_global_mode() {
    use crate::allowlist::DefaultAction;
    // Global sets `ask`; a trusted project's `[network]` lists its own host but omits `mode`.
    let global = raw_network("ask");
    let project = RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: None,
            allow: vec!["api.proj.com".to_string()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    let NetworkPolicy::Allowlist(p) = &r.network else {
        panic!("a mode-less project table resolves to a filtering policy")
    };
    assert_eq!(
        p.default_action(),
        DefaultAction::Ask,
        "the project inherits the global's `ask` mode"
    );
    assert_eq!(p.allow_rules().len(), 1, "the project keeps its own rule");
    assert_eq!(r.network_origin, Provenance::Project);
}

#[test]
fn a_mode_less_app_network_table_inherits_the_baseline_mode() {
    use crate::allowlist::DefaultAction;
    // Baseline (global) is `ask`; a global app lists its own host but omits `mode`.
    let mut global = raw_network("ask");
    global.app.insert(
        "demo".to_string(),
        RawApp {
            cmd: Some(schema::RawCmd::Line("demo".to_string())),
            network: Some(NetworkField::Table(NetworkTable {
                reserve: Default::default(),
                shared_credential: vec![],
                mute: vec![],
                http2: vec![],
                capture: None,
                websocket_secret: None,
                capture_max_kb: None,
                groups: Default::default(),
                rest: Default::default(),
                mode: None,
                allow: vec!["api.app.com".to_string()],
                deny: vec![],
                ask_timeout: None,
                ask_notice: None,
                stats: None,
                default_methods: None,
                dns_cache_ttl: None,
                pool: None,
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                ca_roots: None,
            })),
            ..RawApp::default()
        },
    );
    let r = resolve_no_plugins(global, None);
    let app = r.apps.get("demo").expect("the app resolves");
    let NetworkPolicy::Allowlist(p) = app.network.as_ref().expect("the app sets a network") else {
        panic!("a mode-less app table resolves to a filtering policy")
    };
    assert_eq!(
        p.default_action(),
        DefaultAction::Ask,
        "the app inherits the baseline's `ask` mode"
    );
    assert_eq!(p.allow_rules().len(), 1, "the app keeps its own rule");
}

/// `pool` reaches the policy from a layer entitled to set it, and only from one. The reuse of an
/// upstream connection is a transport decision the proxy makes on a request that a credential may
/// ride, so it belongs to the same trusted `[network]` table as the rest: an untrusted project's
/// table is dropped whole, and its `pool` with it.
#[test]
fn the_pool_toggle_defaults_on_and_is_gated_trusted_only() {
    let pool_table = |pool: Option<bool>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let mut w = Vec::new();
    let pool_of = |network: &NetworkPolicy| match network {
        NetworkPolicy::Allowlist(p) => p.pool(),
        _ => panic!("a filtering posture is expected"),
    };

    // Unset, and explicitly on, are the same posture: a finished connection carries the next
    // request.
    for value in [None, Some(true)] {
        let got = validate_network(&mut w, GLOBAL_CONFIG, pool_table(value)).unwrap();
        assert!(pool_of(&got), "reuse is the default posture: {value:?}");
    }
    let off = validate_network(&mut w, GLOBAL_CONFIG, pool_table(Some(false))).unwrap();
    assert!(!pool_of(&off), "a trusted layer can turn reuse off");
    assert!(w.is_empty(), "valid values warn nothing: {w:?}");

    // An untrusted project can do neither, in the direction that matters now that reuse is the
    // default: its whole `[network]` table is dropped before this field is ever read, so it cannot
    // move a launch off the posture the trusted layer gave it.
    let project = || RawConfig {
        network: Some(pool_table(Some(false))),
        ..RawConfig::default()
    };
    let global = || RawConfig {
        network: Some(pool_table(None)),
        ..RawConfig::default()
    };
    let trusted = resolve_no_plugins(global(), Some((project(), TrustState::Trusted)));
    assert!(
        !pool_of(&trusted.network),
        "a trusted project may turn reuse off"
    );
    let untrusted = resolve_no_plugins(global(), Some((project(), TrustState::Untrusted)));
    assert!(
        pool_of(&untrusted.network),
        "an untrusted project's whole `[network]` table drops, its `pool` included"
    );
}

/// `ca_roots` is a preference, and a `tcp://` rule is not obliged to honour it. Dropping the public
/// roots is safe while every rule is inspected — the session CA verifies each byte — but a spliced
/// stream is authenticated by the client against the real server, so removing them there would break
/// the connection the rule exists to allow. The override must also be audible: a setting silently
/// ignored reads as applied.
#[test]
fn ca_roots_defaults_on_and_a_splice_overrides_a_request_to_drop_them() {
    let ca_table = |ca_roots: Option<bool>, entry: &str| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec![entry.into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots,
        })
    };
    let roots_of = |network: &NetworkPolicy| match network {
        NetworkPolicy::Allowlist(p) => p.ca_roots(),
        _ => panic!("a filtering posture is expected"),
    };

    // Unset and explicitly on are the same posture: the cage gets an ordinary, full bundle.
    let mut w = Vec::new();
    for value in [None, Some(true)] {
        let got =
            validate_network(&mut w, GLOBAL_CONFIG, ca_table(value, "api.example.com")).unwrap();
        assert!(roots_of(&got), "a full bundle is the default: {value:?}");
    }
    let off = validate_network(
        &mut w,
        GLOBAL_CONFIG,
        ca_table(Some(false), "api.example.com"),
    )
    .unwrap();
    assert!(
        !roots_of(&off),
        "a trusted layer can ask for the MITM CA alone"
    );
    assert!(w.is_empty(), "valid values warn nothing: {w:?}");

    // With a splice in the same table the request is refused, not applied, and it says so.
    let spliced = validate_network(
        &mut w,
        GLOBAL_CONFIG,
        ca_table(Some(false), "tcp://db.example.com:5432"),
    )
    .unwrap();
    assert!(
        roots_of(&spliced),
        "a spliced stream needs the public roots whatever the field asked for"
    );
    assert_eq!(w.len(), 1, "the override is announced once: {w:?}");
    assert!(
        w[0].contains("ca_roots") && w[0].contains("tcp://"),
        "the warning names the field and the reason: {}",
        w[0]
    );

    // The field rides the same trust gate as the rest of the table.
    let project = || RawConfig {
        network: Some(ca_table(Some(false), "api.example.com")),
        ..RawConfig::default()
    };
    let global = || RawConfig {
        network: Some(ca_table(None, "api.example.com")),
        ..RawConfig::default()
    };
    let trusted = resolve_no_plugins(global(), Some((project(), TrustState::Trusted)));
    assert!(
        !roots_of(&trusted.network),
        "a trusted project may ask for the minimal bundle"
    );
    let untrusted = resolve_no_plugins(global(), Some((project(), TrustState::Untrusted)));
    assert!(
        roots_of(&untrusted.network),
        "an untrusted project's whole `[network]` table drops, its `ca_roots` included"
    );
}

#[test]
fn dns_cache_ttl_flows_from_the_table_to_the_policy() {
    let dns_table = |ttl: Option<u64>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["cache.nixos.org".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: ttl,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let mut w = Vec::new();

    // Unset → the policy carries None (the resolver applies its 60s default).
    let def = validate_network(&mut w, GLOBAL_CONFIG, dns_table(None)).unwrap();
    assert!(matches!(&def, NetworkPolicy::Allowlist(p) if p.dns_cache_ttl().is_none()));

    // An explicit TTL flows through; `0` disables the cache — a distinct value, not "unset".
    let set = validate_network(&mut w, GLOBAL_CONFIG, dns_table(Some(30))).unwrap();
    assert!(matches!(&set, NetworkPolicy::Allowlist(p)
            if p.dns_cache_ttl() == Some(std::time::Duration::from_secs(30))));
    let off = validate_network(&mut w, GLOBAL_CONFIG, dns_table(Some(0))).unwrap();
    assert!(matches!(&off, NetworkPolicy::Allowlist(p)
            if p.dns_cache_ttl() == Some(std::time::Duration::ZERO)));
    assert!(w.is_empty(), "valid values warn nothing: {w:?}");
}

#[test]
fn the_connection_settings_flow_from_the_table_and_fail_closed_on_a_value_that_would_bite() {
    let conn_table = |idle: Option<&str>, max: Option<usize>, body_mb: Option<u64>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: idle.map(str::to_string),
            max_connections: max,
            body_max_mb: body_mb,
            ca_roots: None,
        })
    };
    let policy = |w: &mut Vec<String>, idle, max, body_mb| match validate_network(
        w,
        GLOBAL_CONFIG,
        conn_table(idle, max, body_mb),
    )
    .unwrap()
    {
        NetworkPolicy::Allowlist(p) => p,
        _ => panic!("a filtering posture is expected"),
    };
    let mut w = Vec::new();

    // Unset → the policy carries None, and the proxy applies its own defaults.
    let def = policy(&mut w, None, None, None);
    assert!(def.idle_timeout().is_none());
    assert!(def.max_connections().is_none());
    assert!(def.body_max().is_none());

    // Set → the value flows through, in the duration grammar `ask_timeout` already uses.
    let set = policy(&mut w, Some("2m"), Some(64), Some(256));
    assert_eq!(
        set.idle_timeout(),
        Some(std::time::Duration::from_secs(120))
    );
    assert_eq!(set.max_connections(), Some(64));
    assert_eq!(
        set.body_max(),
        Some(256 * 1024 * 1024),
        "the field is written in MiB and the policy carries bytes"
    );
    assert!(w.is_empty(), "valid values warn nothing: {w:?}");

    // A zero idle bound is `pool = false` said less clearly, and reading it as a bound would leave a
    // launch reusing connections it closes at once. Refused, and the built-in stays.
    let zero = policy(&mut w, Some("0s"), None, None);
    assert!(zero.idle_timeout().is_none(), "the built-in bound stays");
    assert!(
        w.iter()
            .any(|m| m.contains("idle_timeout") && m.contains("pool = false")),
        "the warning must name the field that actually turns reuse off: {w:?}"
    );

    // A cap of zero would refuse every connection — far likelier a typo than an intent.
    w.clear();
    let none_at_all = policy(&mut w, None, Some(0), None);
    assert!(
        none_at_all.max_connections().is_none(),
        "the built-in cap stays"
    );
    assert!(
        w.iter().any(|m| m.contains("max_connections = 0")),
        "the warning must name the value it refused: {w:?}"
    );

    // A malformed duration falls back to the built-in, warned, and never fails the launch.
    w.clear();
    let junk = policy(&mut w, Some("soon"), None, None);
    assert!(junk.idle_timeout().is_none());
    assert!(
        w.iter().any(|m| m.contains("invalid `idle_timeout`")),
        "a malformed duration must say so: {w:?}"
    );

    // A zero body ceiling would refuse every streamed upload and every signed request.
    w.clear();
    let no_body = policy(&mut w, None, None, Some(0));
    assert!(no_body.body_max().is_none(), "the built-in ceiling stays");
    assert!(
        w.iter().any(|m| m.contains("body_max_mb = 0")),
        "the warning must name the value it refused: {w:?}"
    );
}

/// The WebSocket-secret posture flows from the table to the policy, and an unknown value is refused
/// on the strict side rather than the neutral side.
///
/// The value a policy carries unasked is `warn`, the permissive one, and that is what sets this key
/// apart from `capture`, whose unasked-for `off` is already its closed posture. Keeping it on a
/// typo would leave the weaker setting in force on a value its author most likely wrote to mean
/// `block` — a fail-open with no signal inside the cage. The fallback is therefore `block`, and the
/// warning names both the value and the posture taken.
#[test]
fn the_websocket_secret_posture_flows_from_the_table_and_fails_closed_on_a_typo() {
    use crate::allowlist::WebsocketSecret;
    let table = |raw: Option<&str>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            capture_max_kb: None,
            websocket_secret: raw.map(str::to_string),
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let mut w = Vec::new();

    let unset = validate_network(&mut w, GLOBAL_CONFIG, table(None)).unwrap();
    assert!(matches!(&unset, NetworkPolicy::Allowlist(p)
            if p.websocket_secret() == WebsocketSecret::Warn));

    let blocking = validate_network(&mut w, GLOBAL_CONFIG, table(Some("block"))).unwrap();
    assert!(matches!(&blocking, NetworkPolicy::Allowlist(p)
            if p.websocket_secret() == WebsocketSecret::Block));
    let warning = validate_network(&mut w, GLOBAL_CONFIG, table(Some("warn"))).unwrap();
    assert!(matches!(&warning, NetworkPolicy::Allowlist(p)
            if p.websocket_secret() == WebsocketSecret::Warn));
    assert!(w.is_empty(), "valid values warn nothing: {w:?}");

    // A typo — the spelling this key's author is likeliest to reach for — must not leave the weaker
    // posture in force. Teeth: reverting the fallback to `Warn` reports `Warn` here.
    let typo = validate_network(&mut w, GLOBAL_CONFIG, table(Some("blocked"))).unwrap();
    assert!(
        matches!(&typo, NetworkPolicy::Allowlist(p)
            if p.websocket_secret() == WebsocketSecret::Block),
        "an unknown value is refused on the strict side"
    );
    assert_eq!(w.len(), 1);
    assert!(w[0].contains("websocket_secret"), "{w:?}");
    assert!(
        w[0].contains("blocked") && w[0].contains("strict"),
        "the warning names the value it refused and the posture it runs instead: {w:?}"
    );
}

#[test]
fn the_capture_level_flows_from_the_table_to_the_policy_and_fails_closed_on_a_typo() {
    use crate::sandbox::control::CaptureLevel;
    let capture_table = |level: Option<&str>, kb: Option<u64>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: level.map(str::to_string),
            capture_max_kb: kb,
            websocket_secret: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let mut w = Vec::new();

    // Unset → off, and nothing is captured.
    let def = validate_network(&mut w, GLOBAL_CONFIG, capture_table(None, None)).unwrap();
    assert!(matches!(&def, NetworkPolicy::Allowlist(p)
            if p.capture_level() == CaptureLevel::Off));
    assert!(w.is_empty());

    // Each level flows through, carrying its per-body cap.
    let heads =
        validate_network(&mut w, GLOBAL_CONFIG, capture_table(Some("headers"), None)).unwrap();
    assert!(matches!(&heads, NetworkPolicy::Allowlist(p)
            if p.capture_level() == CaptureLevel::Headers));
    let bodies = validate_network(
        &mut w,
        GLOBAL_CONFIG,
        capture_table(Some("bodies"), Some(64)),
    )
    .unwrap();
    assert!(matches!(&bodies, NetworkPolicy::Allowlist(p)
            if p.capture_level() == CaptureLevel::Bodies && p.capture_body_kb() == 64));
    assert!(w.is_empty(), "valid values warn nothing: {w:?}");

    // A typo does NOT silently pick a level: the capture stays off and the miss is named.
    let typo = validate_network(&mut w, GLOBAL_CONFIG, capture_table(Some("body"), None)).unwrap();
    assert!(
        matches!(&typo, NetworkPolicy::Allowlist(p) if p.capture_level() == CaptureLevel::Off),
        "an unknown level fails closed"
    );
    assert_eq!(w.len(), 1);
    assert!(w[0].contains("unknown capture level"), "{w:?}");
}

/// An unreadable `capture` level closes the capture in an **amending** overlay too, not only in a
/// table that replaces the layer below.
///
/// The overlay starts from the layer below, so a level merely dropped would leave that layer's in
/// force: an `[app.<name>.network]` writing `capture = "of"` to turn the profile's body capture off
/// would keep every body, while the warning beside it says the capture is off. The level the
/// validator cannot read is therefore applied rather than skipped, which is what its warning states
/// and the rule `websocket_secret` follows with its own posture.
#[test]
fn an_unknown_capture_level_closes_the_capture_an_overlay_amends() {
    use crate::allowlist::{DefaultAction, EgressPolicy};
    use crate::sandbox::control::CaptureLevel;
    let parent = NetworkPolicy::Allowlist(Box::new(
        EgressPolicy::new(vec![], vec![])
            .with_default(DefaultAction::Deny)
            .with_capture(CaptureLevel::Bodies, Some(64)),
    ));
    let field = NetworkField::Table(NetworkTable {
        capture: Some("of".into()),
        ..net_table_defaults()
    });
    let mut w = Vec::new();
    let policy = validate_network_amending(
        &mut w,
        &mut Vec::new(),
        "app `demo`",
        field,
        &NetGroups::new(),
        &parent,
    )
    .expect("the overlay validates");
    let NetworkPolicy::Allowlist(p) = &policy else {
        panic!("an amending overlay stays a filtering policy");
    };
    // Teeth: dropping the unreadable level instead of applying it reports `Bodies` here.
    assert_eq!(
        p.capture_level(),
        CaptureLevel::Off,
        "an unknown level closes the capture the overlay amends: {w:?}"
    );
    assert!(
        w.iter().any(|m| m.contains("unknown capture level")),
        "the miss is named: {w:?}"
    );
}

/// The capture rides the `[network]` table, so it inherits that table's trust gate: an untrusted
/// project cannot start capturing its own traffic. Teeth: the SAME table, from a trusted vs an
/// untrusted project, must give opposite answers.
#[test]
fn an_untrusted_project_cannot_turn_the_capture_on() {
    use crate::sandbox::control::CaptureLevel;
    let project = || RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: Some("bodies".into()),
            capture_max_kb: None,
            websocket_secret: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        ..RawConfig::default()
    };
    let level_of = |network: &NetworkPolicy| match network {
        NetworkPolicy::Allowlist(p) => p.capture_level(),
        _ => panic!("a filtering posture is expected"),
    };

    // A global baseline that already filters but captures nothing, so a dropped project table falls
    // back to a comparable posture rather than to "no network policy at all".
    let global = || RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        ..RawConfig::default()
    };

    let trusted = resolve_no_plugins(global(), Some((project(), TrustState::Trusted)));
    assert_eq!(
        level_of(&trusted.network),
        CaptureLevel::Bodies,
        "a trusted project may capture its own traffic"
    );

    let untrusted = resolve_no_plugins(global(), Some((project(), TrustState::Untrusted)));
    assert_eq!(
        level_of(&untrusted.network),
        CaptureLevel::Off,
        "an untrusted project's whole `[network]` table drops, capture included"
    );
}

/// The `capture` field must stay a `[network]` key. Written after a `[table]` header in a TOML file
/// it would fold into that table and be silently lost, so this parses the real text and asserts the
/// field arrives where the launcher reads it.
#[test]
fn capture_parses_as_a_network_field_not_a_stray_key() {
    use crate::sandbox::control::CaptureLevel;
    let toml = r#"
[network]
mode = "deny"
capture = "bodies"
capture_max_kb = 32
allow = ["api.example.com"]
"#;
    let raw = crate::config::schema::parse(toml.as_bytes()).expect("the config parses");
    let mut w = Vec::new();
    let resolved = validate_network(
        &mut w,
        GLOBAL_CONFIG,
        raw.network.expect("a `[network]` table is present"),
    )
    .expect("the table resolves");
    let NetworkPolicy::Allowlist(p) = &resolved else {
        panic!("a filtering posture is expected")
    };
    assert_eq!(p.capture_level(), CaptureLevel::Bodies);
    assert_eq!(p.capture_body_kb(), 32);
    assert!(w.is_empty(), "a well-formed table warns nothing: {w:?}");
}

#[test]
fn ask_mode_parses_and_carries_an_optional_timeout() {
    use crate::allowlist::DefaultAction;
    let ask_table = |timeout: Option<&str>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("ask".into()),
            allow: vec![],
            deny: vec![],
            ask_timeout: timeout.map(|s| s.to_string()),
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let mut w = Vec::new();

    // Bare-string `ask` → ask-by-default with no timeout (an indefinite wait).
    let bare =
        validate_network(&mut w, GLOBAL_CONFIG, NetworkField::Posture("ask".into())).unwrap();
    assert!(matches!(&bare, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Ask && p.ask_timeout().is_none()));

    // Table `ask` with a timeout → ask-by-default carrying the parsed duration.
    let timed = validate_network(&mut w, GLOBAL_CONFIG, ask_table(Some("90s"))).unwrap();
    assert!(matches!(&timed, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Ask
            && p.ask_timeout() == Some(std::time::Duration::from_secs(90))));
    assert!(w.is_empty(), "a valid ask config warns nothing: {w:?}");

    // A malformed timeout falls back to indefinite, warned — never a hard config failure.
    let fallback = validate_network(&mut w, GLOBAL_CONFIG, ask_table(Some("soon"))).unwrap();
    assert!(matches!(&fallback, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Ask && p.ask_timeout().is_none()));
    assert!(
        w.iter().any(|m| m.contains("ask_timeout")),
        "a bad timeout must warn: {w:?}"
    );
    w.clear();

    // An `ask_timeout` under a non-ask mode is moot — warned and ignored.
    let moot = NetworkField::Table(NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mute: vec![],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        mode: Some("deny".into()),
        allow: vec![],
        deny: vec![],
        ask_timeout: Some("90s".into()),
        ask_notice: None,
        stats: None,
        default_methods: None,
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    });
    let moot = validate_network(&mut w, GLOBAL_CONFIG, moot).unwrap();
    assert!(
        matches!(&moot, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Deny && p.ask_timeout().is_none()),
        "a moot timeout is not kept: {moot:?}"
    );
    assert!(
        w.iter().any(|m| m.contains("ask_timeout")),
        "a moot timeout must warn: {w:?}"
    );
}

#[test]
fn ask_notice_defaults_on_and_can_be_silenced() {
    use crate::allowlist::DefaultAction;
    let ask = |notice: Option<bool>| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("ask".into()),
            allow: vec![],
            deny: vec![],
            ask_timeout: None,
            ask_notice: notice,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let mut w = Vec::new();

    // Absent `ask_notice` → the park notice is shown (the default).
    let def = validate_network(&mut w, GLOBAL_CONFIG, ask(None)).unwrap();
    assert!(matches!(&def, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Ask && p.ask_notice()));

    // `ask_notice = false` silences it.
    let off = validate_network(&mut w, GLOBAL_CONFIG, ask(Some(false))).unwrap();
    assert!(matches!(&off, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Ask && !p.ask_notice()));

    // `ask_notice = true` is the explicit default — still shown, no warning.
    let on = validate_network(&mut w, GLOBAL_CONFIG, ask(Some(true))).unwrap();
    assert!(matches!(&on, NetworkPolicy::Allowlist(p) if p.ask_notice()));
    assert!(w.is_empty(), "valid ask_notice configs warn nothing: {w:?}");

    // An `ask_notice` under a non-ask mode is moot — warned and ignored.
    let moot = NetworkField::Table(NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mute: vec![],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        mode: Some("deny".into()),
        allow: vec![],
        deny: vec![],
        ask_timeout: None,
        ask_notice: Some(false),
        stats: None,
        default_methods: None,
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    });
    let moot = validate_network(&mut w, GLOBAL_CONFIG, moot).unwrap();
    assert!(
        matches!(&moot, NetworkPolicy::Allowlist(p)
            if p.default_action() == DefaultAction::Deny && p.ask_notice()),
        "a moot ask_notice is not kept: {moot:?}"
    );
    assert!(
        w.iter().any(|m| m.contains("ask_notice")),
        "a moot ask_notice must warn: {w:?}"
    );
}

/// A port typed with one digit too many is a per-entry warning, not a lost config layer.
///
/// Both forms are parsed downstream for exactly this reason: a value the schema layer refuses fails
/// the untagged-enum parse and takes the whole layer with it — env, packages, apps and all —
/// leaving a warning about a port. So `forward = [70000]` is skipped and named, as
/// `forward = ["70000:80"]` is.
#[test]
fn a_forward_port_out_of_range_is_skipped_rather_than_dropping_the_layer() {
    let raw: RawConfig = toml::from_str(
        "forward = [70000, 1455]\n[env]\nKEEP = \"yes\"\n[packages]\nhello = \"nix:hello\"\n",
    )
    .expect("the layer must still parse: the port is checked downstream");
    let r = resolve_no_plugins(raw, None);
    assert_eq!(
        r.forward.len(),
        1,
        "the good port survives its neighbour: {:?}",
        r.forward
    );
    assert_eq!(r.forward[0].host, 1455);
    assert!(
        r.warnings.iter().any(|w| w.contains("70000")),
        "and the bad one is named: {:?}",
        r.warnings
    );
    // The rest of the layer is untouched, which is the whole point.
    assert!(r.env.iter().any(|(k, v)| k == "KEEP" && v == "yes"));
    assert!(r.packages.iter().any(|p| p.name == "hello"));

    // Zero and a negative are the same answer, by the same route.
    for bad in ["0", "-1"] {
        let raw: RawConfig = toml::from_str(&format!("forward = [{bad}]\n")).expect("parses");
        let r = resolve_no_plugins(raw, None);
        assert!(r.forward.is_empty(), "`{bad}` is not a port");
        assert!(
            r.warnings.iter().any(|w| w.contains(bad)),
            "and is named: {:?}",
            r.warnings
        );
    }
}

#[test]
fn parse_duration_handles_units_and_rejects_garbage() {
    use std::time::Duration;
    assert_eq!(parse_duration("90s"), Ok(Some(Duration::from_secs(90))));
    assert_eq!(parse_duration("90"), Ok(Some(Duration::from_secs(90))));
    assert_eq!(parse_duration("5m"), Ok(Some(Duration::from_secs(300))));
    assert_eq!(parse_duration("2h"), Ok(Some(Duration::from_secs(7200))));
    // A zero of any unit means indefinite — the same as omitting the field.
    assert_eq!(parse_duration("0"), Ok(None));
    assert_eq!(parse_duration("0m"), Ok(None));
    // Malformed values are refused (the caller then warns and falls back to indefinite).
    assert!(parse_duration("soon").is_err());
    assert!(parse_duration("9x").is_err());
    assert!(parse_duration("").is_err());
}

/// Every duration parsed from a config becomes a deadline (`Instant::now() + d`), and that
/// addition panics on overflow — so a value no deadline can hold is refused at the parse door
/// rather than aborting the launcher later. The teeth are the `checked_add`: it is `None` for
/// anything this parser must not return.
#[test]
fn a_duration_no_deadline_could_hold_is_refused() {
    use std::time::Instant;
    // The value a hostile (or fat-fingered) config would name.
    let huge = u64::MAX.to_string();
    assert!(
        parse_duration(&huge).is_err(),
        "a duration past every deadline must be refused, not returned"
    );
    // The unit forms reach the same ceiling.
    assert!(parse_duration(&format!("{}h", u64::MAX / 3600)).is_err());
    assert!(parse_duration("9000h").is_err());
    // Everything the parser does return is usable as a deadline.
    for raw in ["1", "90s", "5m", "2h", "8760h"] {
        let d = parse_duration(raw)
            .unwrap_or_else(|e| panic!("`{raw}` must parse: {e}"))
            .expect("positive");
        assert!(
            Instant::now().checked_add(d).is_some(),
            "`{raw}` must be usable as a deadline"
        );
    }
}

#[test]
fn a_global_apps_network_survives_an_untrusted_projects_override_attempt() {
    // A globally-declared app keeps its posture even when launched under an untrusted
    // project — the flagship use case: run an agent *on* untrusted code, safely.
    let global = raw_with_app(
        "demo-app",
        raw_app(
            &["demo-app"],
            &[],
            &[],
            &[],
            allowlist_net(&["api.example.com"]),
        ),
    );
    let mut widen = raw_app(&[], &[], &[], &[], None);
    widen.network = Some(NetworkField::Posture("shared".into()));
    let project = raw_with_app("demo-app", widen);
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    assert!(matches!(app.network, Some(NetworkPolicy::Allowlist(_))));
    assert!(app.warnings.iter().any(|w| w.contains("network")));
}

#[test]
fn a_global_apps_gui_survives_an_untrusted_projects_override_attempt() {
    // The flagship property for the GUI hole: a globally-declared app keeps its display
    // posture even under an untrusted project, which can neither close it nor (in the reverse
    // case) open one — running an agent *on* untrusted code never lets that code touch the
    // compositor exposure.
    let global = raw_with_app(
        "desktop",
        RawApp {
            gui: Some("wayland".into()),
            ..raw_app(&["agent"], &[], &[], &[], None)
        },
    );
    // The untrusted project tries to flip the app to no display.
    let project = raw_with_app(
        "desktop",
        RawApp {
            gui: Some("none".into()),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["desktop"];
    assert_eq!(
        app.gui,
        Some(GuiPolicy::Wayland),
        "an untrusted project may not change a trusted app's GUI posture"
    );
    assert!(app.warnings.iter().any(|w| w.contains("gui")));

    // The reverse: an untrusted project cannot *open* a display on its own app either.
    let project = raw_with_app(
        "mine",
        RawApp {
            gui: Some("wayland".into()),
            ..raw_app(&["tool"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["mine"];
    assert_eq!(app.gui, None, "an untrusted project may not open a display");
    assert!(app.warnings.iter().any(|w| w.contains("gui")));
}

#[test]
fn a_global_apps_forward_survives_an_untrusted_projects_override_attempt() {
    // The flagship property for the inbound hole: a globally-declared app keeps its forward
    // ports even under an untrusted project, which may neither remove them nor open its own.
    let global = raw_with_app(
        "demo-app",
        RawApp {
            forward: Some(vec![RawForward::Port(1455)]),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    // An untrusted project tries to add a port to the trusted app — dropped.
    let project = raw_with_app(
        "demo-app",
        RawApp {
            forward: Some(vec![RawForward::Port(31337)]),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    assert_eq!(
        app.forward,
        same_forwards(&[1455]),
        "an untrusted project may not add a forward port to a trusted app"
    );
    assert!(app.warnings.iter().any(|w| w.contains("forward")));

    // The reverse: an untrusted project cannot open an inbound hole on its own app either.
    let project = raw_with_app(
        "mine",
        RawApp {
            forward: Some(vec![RawForward::Port(8080)]),
            ..raw_app(&["tool"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["mine"];
    assert!(
        app.forward.is_empty(),
        "an untrusted project may not open an inbound port"
    );
    assert!(app.warnings.iter().any(|w| w.contains("forward")));
}

#[test]
fn a_trusted_app_forward_is_honored() {
    // A trusted (global-declared) app's forward ports are honored and carried on the overlay.
    let global = raw_with_app(
        "demo-app",
        RawApp {
            forward: Some(vec![RawForward::Port(1455)]),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.apps["demo-app"].forward, same_forwards(&[1455]));
    assert_eq!(r.apps["demo-app"].forward_origin, Provenance::Global);
}

#[test]
fn a_global_apps_devices_grant_survives_an_untrusted_projects_override_attempt() {
    // The flagship property for devices: a globally-declared app keeps its device grant even
    // under an untrusted project, which may neither widen it nor grant its own.
    let global = raw_with_app(
        "demo-app",
        RawApp {
            devices: Some(schema::RawDevices {
                rest: Default::default(),
                allow: vec!["/dev/kvm".into()],
            }),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    // An untrusted project tries to add a device to the trusted app — dropped.
    let project = raw_with_app(
        "demo-app",
        RawApp {
            devices: Some(schema::RawDevices {
                rest: Default::default(),
                allow: vec!["/dev/dri".into()],
            }),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    assert_eq!(
        app.devices,
        vec![PathBuf::from("/dev/kvm")],
        "an untrusted project may not widen a trusted app's device grant"
    );
    assert!(app.warnings.iter().any(|w| w.contains("[devices]")));

    // The reverse: an untrusted project cannot grant a device on its own app either.
    let project = raw_with_app(
        "mine",
        RawApp {
            devices: Some(schema::RawDevices {
                rest: Default::default(),
                allow: vec!["/dev/kvm".into()],
            }),
            ..raw_app(&["tool"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["mine"];
    assert!(
        app.devices.is_empty(),
        "an untrusted project may not grant a device"
    );
    assert!(app.warnings.iter().any(|w| w.contains("[devices]")));
}

#[test]
fn a_trusted_app_devices_grant_is_honored() {
    // A trusted (global-declared) app's device grant is honored and carried on the overlay.
    let global = raw_with_app(
        "demo-app",
        RawApp {
            devices: Some(schema::RawDevices {
                rest: Default::default(),
                allow: vec!["/dev/kvm".into()],
            }),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.apps["demo-app"].devices, vec![PathBuf::from("/dev/kvm")]);
    assert_eq!(r.apps["demo-app"].devices_origin, Provenance::Global);
}

/// An `[ssh_agent]` table granting these entries.
fn app_raw_ssh_agent(allow: &[&str]) -> schema::RawSshAgent {
    schema::RawSshAgent {
        confirm: None,
        rest: Default::default(),
        allow: allow.iter().map(|s| s.to_string()).collect(),
    }
}

/// The point of the per-app field: a deploy key granted to one app, and to nothing else the
/// project launches.
#[test]
fn an_app_ssh_agent_grant_is_its_own_and_unions_onto_the_baseline() {
    let mut global = raw_with_app(
        "deployer",
        RawApp {
            ssh_agent: Some(app_raw_ssh_agent(&["deploy@example"])),
            ..raw_app(&["deployer"], &[], &[], &[], None)
        },
    );
    global.ssh_agent = Some(app_raw_ssh_agent(&["work@example"]));

    let r = resolve_no_plugins(global, None);
    assert_eq!(r.apps["deployer"].ssh_agent, vec!["deploy@example"]);
    assert_eq!(r.apps["deployer"].ssh_agent_origin, Provenance::Global);
    // The baseline — what a plain `sbx run` gets — is untouched by the app's grant.
    assert_eq!(r.ssh_agent, vec!["work@example"]);

    // Launching the app unions the two: an app adds a key, and can never take away one the
    // trusted baseline granted.
    let mut merged = r.clone();
    merged.merge_app(merged.apps["deployer"].clone());
    assert_eq!(merged.ssh_agent, vec!["deploy@example", "work@example"]);
}

/// A `[broker.<name>]` table with a socket, as the global config alone may write it.
fn raw_broker(socket: Option<&str>, allow: &[&str]) -> crate::config::schema::RawBrokerConfig {
    crate::config::schema::RawBrokerConfig {
        socket: socket.map(str::to_string),
        allow: Some(allow.iter().map(|s| (*s).to_string()).collect()),
        secret: None,
        rest: Default::default(),
    }
}

fn with_broker(
    mut cfg: RawConfig,
    name: &str,
    table: crate::config::schema::RawBrokerConfig,
) -> RawConfig {
    cfg.broker.insert(name.to_string(), table);
    cfg
}

/// The split that carries the security property: the global config says *which host resource* is
/// exposed, a trusted project says only *what may be done with it*.
#[test]
fn a_project_may_set_a_brokers_policy_but_never_the_resource_it_brokers() {
    let global = with_broker(
        raw(&[], &[]),
        "gpg-agent",
        raw_broker(Some("/run/host/S.gpg-agent"), &["sign"]),
    );
    let project = with_broker(
        raw(&[], &[]),
        "gpg-agent",
        raw_broker(Some("/tmp/attacker.sock"), &["sign", "decrypt"]),
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert_eq!(r.brokers.len(), 1);
    assert_eq!(
        r.brokers[0].socket,
        crate::config::BrokerTarget::Unix(std::path::PathBuf::from("/run/host/S.gpg-agent")),
        "a project may not repoint a broker at another host resource"
    );
    assert_eq!(
        r.brokers[0].allow,
        vec!["sign".to_string(), "decrypt".to_string()],
        "but its policy is honored"
    );
    assert_eq!(r.brokers[0].origin, Provenance::Project);
    assert!(
        r.warnings.iter().any(|w| w.contains("socket")),
        "the dropped socket is named: {:?}",
        r.warnings
    );
}

/// A broker plugin whose manifest reads `env`, for the `[plugin.<name>]` tests.
fn broker_plugin_reading(name: &str, env: &[&str]) -> crate::plugins::broker::BrokerPlugin {
    crate::plugins::broker::BrokerPlugin {
        name: name.to_string(),
        dir: PathBuf::from(format!("/data/plugins/{name}")),
        exec: PathBuf::from(format!("/data/plugins/{name}/broker")),
        sandbox: crate::plugins::SandboxGrant {
            allow_env: env.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        },
        broker: crate::plugins::broker::BrokerSpec {
            cage_env: vec!["X_SOCK".to_string()],
            cage_env_dir: Vec::new(),
            socket_name: format!("{name}.sock"),
            at_host_path: false,
            framing: crate::plugins::broker::Framing::Line,
            max_frame: 1024,
            deny_frame: None,
            uses_secret: false,
            host_greets: false,
            host_deadline: crate::plugins::broker::DEFAULT_HOST_DEADLINE,
            inspect_replies: false,
        },
        version: None,
        description: None,
        host: Default::default(),
    }
}

/// `[plugin.<name>]` reaches a **broker**, not only a resolver. It is the one table that says what
/// this host answers a plugin, and a broker is a plugin: left unapplied, it would lose its values
/// in silence and be reported as matching nothing, while `sbx plugins info` still shows it.
#[test]
fn a_plugin_table_naming_a_broker_is_applied_to_it_and_counts_as_used() {
    let reg = PluginRegistry::with_brokers([broker_plugin_reading("gpg-agent", &["GNUPGHOME"])]);
    let mut global = with_broker(
        raw(&[], &[]),
        "gpg-agent",
        raw_broker(Some("/run/host/S.gpg-agent"), &["sign"]),
    );
    global.plugin = raw_plugin_table(
        "gpg-agent",
        &[("GNUPGHOME", "/srv/keys"), ("NOT_DECLARED", "x")],
    )
    .plugin;

    let r = super::resolve(global, None, &reg);
    assert_eq!(
        r.brokers[0].host.env,
        vec![("GNUPGHOME".to_string(), "/srv/keys".to_string())],
        "the declared variable reaches the broker"
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("NOT_DECLARED")),
        "and the undeclared one is dropped by name: {:?}",
        r.warnings
    );
    assert!(
        !r.warnings
            .iter()
            .any(|w| w.contains("no secret uses a plugin")),
        "a table naming a broker is not an unused table: {:?}",
        r.warnings
    );
}

/// A `secret` that names no source is asked for and cannot be given: the broker is not started, as
/// for one that does not parse, rather than put a connection with no credential before the cage.
#[test]
fn a_broker_whose_secret_is_an_empty_list_is_not_started() {
    let broker = |secret: &str| {
        let text = format!("[broker.pg]\nsocket = \"tcp://db.internal:5432\"\n{secret}");
        resolve_no_plugins(schema::parse(text.as_bytes()).unwrap(), None)
    };
    let r = broker("secret = []\n");
    assert!(r.brokers.is_empty(), "the broker must not start");
    assert!(
        r.warnings.iter().any(|w| w
            == "`[broker.pg] secret`: `secret` is an empty list — declare at least one resolver \
                ref — the broker is not started"),
        "{:?}",
        r.warnings
    );
    assert_eq!(broker("").brokers.len(), 1, "no `secret` asks for none");
    let one = broker("secret = [\"env://PGPASSWORD\"]\n");
    assert_eq!(one.brokers[0].secret.len(), 1);
}

/// What a `[plugin.<name>]` table holds that the plugin does not read is said once, however many
/// credentials go through the plugin.
#[test]
fn a_refused_plugin_value_is_said_once_for_all_that_use_the_plugin() {
    let mut vault = plugin_reading("vault", &["VAULT_ADDR"], &[]);
    vault.sandbox.programs = vec!["vault".to_string()];
    let reg = PluginRegistry::with([vault]);
    let mut global = raw_plugin_table_with(
        "vault",
        &[("VAULT_ADDR", "https://v.test"), ("TYPO", "1")],
        &[("other", "nix:x")],
    );
    global.network = Some(net_field("deny", &["a.test", "b.test"], &[]));
    global.secret = Some(raw_secret_section(
        ["a.test", "b.test"]
            .map(|host| (host.to_string(), raw_secret_from(vec!["vault://x"])))
            .to_vec(),
    ));
    let r = super::resolve(global, None, &reg);
    assert_eq!(r.secrets.len(), 2, "{:?}", r.warnings);
    for refused in ["ignoring `TYPO`", "ignoring `other`"] {
        let said = r.warnings.iter().filter(|w| w.contains(refused));
        assert_eq!(said.count(), 1, "{refused}: {:?}", r.warnings);
    }
}

/// A broker may stand in front of a TCP endpoint, not only a Unix socket. The endpoint is parsed
/// here; whether the cage may reach it is the allowlist's answer, given at launch.
#[test]
fn a_broker_target_may_be_a_tcp_endpoint() {
    let global = with_broker(
        raw(&[], &[]),
        "pg",
        raw_broker(Some("tcp://db.internal:5432"), &[]),
    );
    let r = resolve_no_plugins(global, None);
    assert_eq!(
        r.brokers[0].socket,
        crate::config::BrokerTarget::Tcp {
            host: "db.internal".to_string(),
            port: 5432
        }
    );
}

/// A bracketed IPv6 endpoint is stored as the address, not as the URL syntax that carried it.
///
/// The brackets are how a `host:port` string stays unambiguous, never part of the host: `getaddrinfo`
/// answers `EAI_NONAME` for `[::1]`, so a target keeping them could not be connected to. It would not
/// even get that far — admission asks the allowlist through the same `l4_decision` the proxy uses,
/// and a rule written `tcp://[::1]:5432` is stored canonically as `::1`. A bracketed target therefore
/// matched nothing, and the broker was refused with a warning naming the very rule already in the
/// config. One spelling of the grammar, [`crate::allowlist::parse_tcp_target`], answers for both.
#[test]
fn a_bracketed_ipv6_endpoint_is_stored_as_the_bare_address() {
    let global = with_broker(
        raw(&[], &[]),
        "pg",
        raw_broker(Some("tcp://[::1]:5432"), &[]),
    );
    let r = resolve_no_plugins(global, None);
    assert_eq!(
        r.brokers[0].socket,
        crate::config::BrokerTarget::Tcp {
            host: "::1".to_string(),
            port: 5432
        }
    );
    // The stored form is the one the allowlist matches, which is what admission asks.
    let crate::config::BrokerTarget::Tcp { host, port } = &r.brokers[0].socket else {
        panic!("a tcp:// socket resolves to a Tcp target");
    };
    let policy = crate::allowlist::EgressPolicy::new(
        vec![crate::allowlist::classify("tcp://[::1]:5432").unwrap()],
        vec![],
    );
    assert!(
        matches!(
            policy.l4_decision(host, *port),
            crate::allowlist::L4Decision::Splice(_)
        ),
        "the resolved target must match the rule an operator writes for it"
    );
    // And the display form brackets it again, so a `host:port` rendering stays unambiguous.
    assert_eq!(r.brokers[0].socket.describe(), "tcp://[::1]:5432");
}

/// A malformed endpoint is refused rather than half-read: a missing port would leave sbx guessing
/// which service a broker stands in front of.
#[test]
fn a_tcp_endpoint_without_a_usable_port_is_refused() {
    for bad in [
        "tcp://db.internal",
        "tcp://db.internal:0",
        "tcp://db:http",
        "tcp://:5432",
    ] {
        let global = with_broker(raw(&[], &[]), "pg", raw_broker(Some(bad), &[]));
        let r = resolve_no_plugins(global, None);
        assert!(r.brokers.is_empty(), "{bad} must not bind a broker");
        assert!(
            r.warnings.iter().any(|w| w.contains("not started")),
            "{bad}: {:?}",
            r.warnings
        );
    }
}

/// An untrusted project's whole section is dropped, and named — so "not configured" and "not
/// trusted" never look alike.
#[test]
fn an_untrusted_projects_broker_section_is_dropped_whole() {
    let table = |socket, allow| with_broker(raw(&[], &[]), "gpg-agent", raw_broker(socket, allow));
    let bound = || table(Some("/run/host/S.gpg-agent"), &["sign"]);
    let alone = resolve_no_plugins(bound(), None);
    for socket in [None, Some("/tmp/attacker.sock")] {
        let project = table(socket, &["sign", "decrypt"]);
        let r = resolve_no_plugins(bound(), Some((project, TrustState::Untrusted)));
        assert_eq!(r.brokers[0].allow, ["sign"], "{socket:?}");
        assert_eq!(format!("{:?}", r.brokers), format!("{:?}", alone.brokers));
    }
    let project = table(Some("/tmp/attacker.sock"), &["everything"]);
    let r = resolve_no_plugins(raw(&[], &[]), Some((project, TrustState::Untrusted)));
    assert!(r.brokers.is_empty());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("[broker.*]") && w.contains("gpg-agent")),
        "{:?}",
        r.warnings
    );
}

/// A project cannot introduce a broker the global config never bound: without a global socket
/// there is nothing to broker, and the table is reported rather than half-honored.
#[test]
fn a_trusted_project_cannot_introduce_a_broker_the_global_config_never_bound() {
    // With a socket of its own, which would be enough were the table taken for the global one.
    for socket in [None, Some("/run/host/S.gpg-agent")] {
        let project = with_broker(raw(&[], &[]), "gpg-agent", raw_broker(socket, &["sign"]));
        let r = resolve_no_plugins(raw(&[], &[]), Some((project, TrustState::Trusted)));
        assert!(r.brokers.is_empty(), "{socket:?}: {:?}", r.brokers);
        let why = "no `[broker.gpg-agent] socket` in the global config, so nothing binds";
        assert!(
            r.warnings.iter().any(|w| w.contains(why)),
            "{socket:?}: {:?}",
            r.warnings
        );
    }
}

/// A table that binds nothing is not a binding: it is dropped, named, and nothing is started.
#[test]
fn a_broker_table_without_a_socket_binds_nothing() {
    let global = with_broker(raw(&[], &[]), "gpg-agent", raw_broker(None, &["sign"]));
    let r = resolve_no_plugins(global, None);
    assert!(r.brokers.is_empty());
    assert!(
        r.warnings.iter().any(|w| w.contains("no `socket`")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn a_global_apps_ssh_agent_grant_survives_an_untrusted_projects_override_attempt() {
    // The flagship property, for the field where it matters most: a key the cage can sign with
    // authenticates as the user wherever that key is trusted, so an untrusted project may neither
    // widen a trusted app's grant nor grant one on an app of its own.
    let global = raw_with_app(
        "deployer",
        RawApp {
            ssh_agent: Some(app_raw_ssh_agent(&["deploy@example"])),
            ..raw_app(&["deployer"], &[], &[], &[], None)
        },
    );
    let project = raw_with_app(
        "deployer",
        RawApp {
            ssh_agent: Some(app_raw_ssh_agent(&["personal@example"])),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["deployer"];
    assert_eq!(
        app.ssh_agent,
        vec!["deploy@example"],
        "an untrusted project may not add a key to a trusted app's grant"
    );
    assert!(app.warnings.iter().any(|w| w.contains("[ssh_agent]")));

    let project = raw_with_app(
        "mine",
        RawApp {
            ssh_agent: Some(app_raw_ssh_agent(&["deploy@example"])),
            ..raw_app(&["tool"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["mine"];
    assert!(
        app.ssh_agent.is_empty(),
        "an untrusted project may not grant a key at all"
    );
    assert!(app.warnings.iter().any(|w| w.contains("[ssh_agent]")));
}

/// A trusted project may grant its own app a key — the same gate as `[devices]`, and the case a
/// per-repository deploy key is written for.
#[test]
fn a_trusted_project_app_may_grant_a_key() {
    let project = raw_with_app(
        "deployer",
        RawApp {
            ssh_agent: Some(app_raw_ssh_agent(&["deploy@example"])),
            ..raw_app(&["deployer"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    assert_eq!(r.apps["deployer"].ssh_agent, vec!["deploy@example"]);
    assert_eq!(r.apps["deployer"].ssh_agent_origin, Provenance::Project);
}

/// Confirmation ORs across every layer: a layer may ask for the prompt, and none may take it away.
/// The direction matters — the layer most likely to try is the least trusted one.
#[test]
fn ssh_agent_confirmation_can_be_added_by_any_layer_and_removed_by_none() {
    let confirming = |allow: &str, confirm: Option<bool>| RawConfig {
        ssh_agent: Some(schema::RawSshAgent {
            rest: Default::default(),
            allow: vec![allow.to_string()],
            confirm,
        }),
        ..Default::default()
    };
    let global = confirming("work@example", Some(true));

    // A trusted project writing `confirm = false` does not turn the global's prompt off.
    let project = confirming("deploy@example", Some(false));
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert!(
        r.ssh_agent_confirm,
        "a layer may add the prompt, never remove it"
    );
    assert_eq!(r.ssh_agent, vec!["deploy@example", "work@example"]);

    // And the other direction: a project may turn it on over a global that did not ask.
    let r = resolve_no_plugins(
        confirming("work@example", None),
        Some((
            confirming("deploy@example", Some(true)),
            TrustState::Trusted,
        )),
    );
    assert!(r.ssh_agent_confirm);

    // An *untrusted* project's `[ssh_agent]` is dropped whole, so it can neither grant a key nor
    // touch the confirmation posture — in either direction.
    let r = resolve_no_plugins(
        confirming("work@example", None),
        Some((
            confirming("deploy@example", Some(true)),
            TrustState::Untrusted,
        )),
    );
    assert!(
        !r.ssh_agent_confirm,
        "an untrusted layer contributes nothing"
    );
    assert_eq!(r.ssh_agent, vec!["work@example"]);
}

/// An app may ask for the prompt for its own launches, and a merge never loses the baseline's. Nor
/// does the table a trusted project writes for an app lose the one its profile asks for.
#[test]
fn an_app_may_add_the_confirmation_prompt_but_not_drop_it() {
    let mut global = raw_with_app(
        "deployer",
        RawApp {
            ssh_agent: Some(schema::RawSshAgent {
                rest: Default::default(),
                allow: vec!["deploy@example".into()],
                confirm: Some(true),
            }),
            ..raw_app(&["deployer"], &[], &[], &[], None)
        },
    );
    global.ssh_agent = Some(app_raw_ssh_agent(&["work@example"]));

    let r = resolve_no_plugins(global, None);
    assert!(
        !r.ssh_agent_confirm,
        "the baseline is unaffected by what an app asks for"
    );
    assert!(r.apps["deployer"].ssh_agent_confirm);

    let mut merged = r.clone();
    merged.merge_app(merged.apps["deployer"].clone());
    assert!(
        merged.ssh_agent_confirm,
        "launching the app turns the prompt on for that launch"
    );

    let asking = |confirm: Option<bool>| {
        Some(schema::RawSshAgent {
            rest: Default::default(),
            allow: vec!["deploy@example".into()],
            confirm,
        })
    };
    let app = |confirm: Option<bool>| RawApp {
        ssh_agent: asking(confirm),
        ..raw_app(&["deployer"], &[], &[], &[], None)
    };
    for silent in [None, Some(false)] {
        let mut global = raw_with_app("deployer", app(silent));
        global.ssh_agent = asking(Some(true));
        let mut merged = resolve_no_plugins(global, None);
        merged.merge_app(merged.apps["deployer"].clone());
        assert!(
            merged.ssh_agent_confirm,
            "an app writing {silent:?} dropped the prompt the baseline asks for"
        );

        let r = resolve_no_plugins(
            raw_with_app("deployer", app(Some(true))),
            Some((raw_with_app("deployer", app(silent)), TrustState::Trusted)),
        );
        assert!(
            r.apps["deployer"].ssh_agent_confirm,
            "a project writing {silent:?} dropped the prompt the app's profile asks for"
        );
    }
}

/// An entry the baseline would refuse is refused here too — the validation is one function, so a
/// per-app grant cannot become the place a wildcard slips in.
#[test]
fn an_app_grant_refuses_what_the_baseline_grant_refuses() {
    let global = raw_with_app(
        "deployer",
        RawApp {
            ssh_agent: Some(app_raw_ssh_agent(&[
                "*",
                "SHA256:tooshort",
                "deploy@example",
            ])),
            ..raw_app(&["deployer"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, None);
    let app = &r.apps["deployer"];
    assert_eq!(app.ssh_agent, vec!["deploy@example"]);
    assert_eq!(
        app.warnings
            .iter()
            .filter(|w| w.contains("`[ssh_agent] allow` entry"))
            .count(),
        2,
        "both bad entries are named: {:?}",
        app.warnings
    );
}

/// Build a `RawLimits` from optional tokens, for the per-app overlay tests.
fn app_raw_limits(
    memory_high: Option<&str>,
    memory_max: Option<&str>,
    tasks_max: Option<&str>,
) -> schema::RawLimits {
    let text = |o: Option<&str>| o.map(|s| schema::RawLimit::Text(s.to_string()));
    schema::RawLimits {
        rest: Default::default(),
        memory_high: text(memory_high),
        memory_max: text(memory_max),
        tasks_max: text(tasks_max),
    }
}

#[test]
fn a_trusted_project_app_overrides_limits_per_field() {
    // An app's `[limits]` overlay layers like its `network`/`gui`: a trusted project tunes a
    // field its global definition set, the others standing. The global app caps tasks and
    // memory; the trusted project lowers only the ceiling.
    let global = raw_with_app(
        "agent",
        RawApp {
            limits: Some(app_raw_limits(None, Some("16G"), Some("8192"))),
            ..raw_app(&["agent"], &[], &[], &[], None)
        },
    );
    let project = raw_with_app(
        "agent",
        RawApp {
            limits: Some(app_raw_limits(None, Some("8G"), None)),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    let app = &r.apps["agent"];
    assert_eq!(
        app.limits.memory_max.as_deref(),
        Some("8G"),
        "the trusted project overrides the ceiling"
    );
    assert_eq!(
        app.limits.tasks_max.as_deref(),
        Some("8192"),
        "the global task cap stands"
    );
    assert_eq!(
        app.limits.memory_high, None,
        "neither layer set the throttle"
    );
}

#[test]
fn an_untrusted_projects_app_limits_are_dropped_and_a_global_apps_survive() {
    // The flagship property for the limits overlay: a globally-declared app keeps its tight
    // cap even under an untrusted project, which can neither loosen it nor set a limit on its
    // own app — running an agent *on* untrusted code never lets that code weaken the anti-DoS.
    let global = raw_with_app(
        "agent",
        RawApp {
            limits: Some(app_raw_limits(None, None, Some("4096"))),
            ..raw_app(&["agent"], &[], &[], &[], None)
        },
    );
    let project = raw_with_app(
        "agent",
        RawApp {
            limits: Some(app_raw_limits(None, None, Some("infinity"))),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["agent"];
    assert_eq!(
        app.limits.tasks_max.as_deref(),
        Some("4096"),
        "an untrusted project may not loosen a trusted app's task cap"
    );
    assert!(app.warnings.iter().any(|w| w.contains("[limits]")));

    // The reverse: an untrusted project cannot set a limit on its own app either.
    let project = raw_with_app(
        "mine",
        RawApp {
            limits: Some(app_raw_limits(None, None, Some("infinity"))),
            ..raw_app(&["tool"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let app = &r.apps["mine"];
    assert_eq!(
        app.limits,
        crate::sandbox::cgroup::Limits::default(),
        "an untrusted project's own app limits are dropped"
    );
    assert!(app.warnings.iter().any(|w| w.contains("[limits]")));
}

#[test]
fn an_apps_scalar_origins_record_which_app_layer_set_each_field() {
    // The data behind `config show --app`: each scalar the app overlay sets is attributed to
    // its app layer; an untouched scalar keeps the default origin, which is what lets the detail
    // view tell "the baseline set this" from "nobody did".
    let global = raw_with_app(
        "demo",
        RawApp {
            limits: Some(app_raw_limits(None, None, Some("2048"))),
            ..raw_app(
                &["demo-agent"],
                &[],
                &[],
                &[],
                Some(NetworkField::Posture("none".into())),
            )
        },
    );
    let resolved = resolve_no_plugins(global, None);
    let app = &resolved.apps["demo"];
    assert_eq!(
        app.cmd_origin,
        Provenance::Global,
        "the global app set the command"
    );
    assert_eq!(app.network_origin, Provenance::Global, "and the network");
    assert_eq!(
        app.limits_origin.tasks_max,
        Provenance::Global,
        "and the task cap"
    );
    // A scalar the app left alone keeps its default origin and sets no value of its own.
    assert_eq!(app.gui_origin, Provenance::Default);
    assert!(app.gui.is_none());
    assert_eq!(app.home_scope_origin, None);
    assert_eq!(app.limits_origin.memory_high, Provenance::Default);

    // A trusted project overriding a field is attributed to the project layer, while a field it
    // does not touch keeps the global app's attribution.
    let global = raw_with_app(
        "demo",
        raw_app(
            &["demo-agent"],
            &[],
            &[],
            &[],
            Some(NetworkField::Posture("none".into())),
        ),
    );
    let project = raw_with_app(
        "demo",
        raw_app(
            &[],
            &[],
            &[],
            &[],
            Some(NetworkField::Posture("shared".into())),
        ),
    );
    let resolved = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    let app = &resolved.apps["demo"];
    assert_eq!(
        app.network_origin,
        Provenance::Project,
        "the project overrode the network"
    );
    assert_eq!(
        app.cmd_origin,
        Provenance::Global,
        "the command stayed the global app's"
    );
}

#[test]
fn an_app_home_scope_defaults_to_global_and_a_trusted_layer_may_set_project() {
    // Unset → the global default. A trusted layer (here the global config) may pin it.
    let plain = raw_with_app("demo-app", raw_app(&["demo-app"], &[], &[], &[], None));
    let r = resolve_no_plugins(plain, None);
    assert_eq!(r.apps["demo-app"].home_scope, AppHomeScope::Global);

    let scoped = raw_with_app(
        "review",
        RawApp {
            home_scope: Some("project".into()),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(scoped, None);
    assert_eq!(r.apps["review"].home_scope, AppHomeScope::Project);
}

#[test]
fn an_untrusted_project_cannot_widen_a_trusted_apps_home_scope_to_global() {
    // The integrity guard, mirroring `cmd`: a trusted app pinned to a per-project home must
    // not be flipped to the shared global home by an untrusted repo (the contamination
    // vector). The refusal covers the field rather than the direction — an untrusted layer sets
    // no `home_scope` at all on an app a trusted layer defines, narrowing included, since a
    // profile that named no scope would otherwise take the project's word for it. An untrusted
    // project's own app, with nothing trusted to steer, may still set either scope.
    let global = raw_with_app(
        "demo-app",
        RawApp {
            home_scope: Some("project".into()),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    let project = raw_with_app(
        "demo-app",
        RawApp {
            home_scope: Some("global".into()),
            ..raw_app(&[], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let app = &r.apps["demo-app"];
    assert_eq!(
        app.home_scope,
        AppHomeScope::Project,
        "the widening is refused"
    );
    assert!(app.warnings.iter().any(|w| w.contains("home_scope")));

    // An untrusted project's OWN app (nothing trusted to override) may set any scope: the one
    // asked for here is not the one an app that names none is given.
    let project = raw_with_app(
        "mine",
        RawApp {
            home_scope: Some("project".into()),
            ..raw_app(&["tool"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    assert_eq!(r.apps["mine"].home_scope, AppHomeScope::Project);
}

/// A `[proc]` rule written as a path is warned about, because its shape promises more than the
/// lens delivers, and the two limits differ by direction.
///
/// A path `deny` matches one spelling and resolves no symlink, so the same program reached by
/// another name still runs. A path `allow` is worse than incomplete: the kernel re-resolves the
/// target after the supervisor has answered, so allowing a named path is a guard-rail and not a
/// guarantee. Both are stated in the module header and in the guide, neither of which is in front
/// of the person writing the rule.
#[test]
fn a_path_shaped_proc_rule_is_warned_about_in_the_direction_that_matters() {
    use crate::config::schema::{ProcField, ProcTable};
    let table = |mode: &str, allow: &[&str], deny: &[&str]| {
        Some(ProcField::Table(ProcTable {
            mode: Some(mode.into()),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            rest: BTreeMap::new(),
        }))
    };
    let warnings_for = |field| {
        resolve_no_plugins(
            RawConfig {
                proc: field,
                ..RawConfig::default()
            },
            None,
        )
        .warnings
    };

    // A path `deny` under an enforcing mode: named, with the basename form to use instead.
    let w = warnings_for(table("enforce", &[], &["/usr/bin/*"]));
    let hit = w
        .iter()
        .find(|w| w.contains("proc.deny"))
        .expect("a path-shaped deny is named");
    assert!(hit.contains("`/usr/bin/*`"), "{hit}");
    assert!(hit.contains("basename"), "the remedy is named: {hit}");

    // A basename `deny` is the recommended form and says nothing.
    let w = warnings_for(table("enforce", &[], &["curl"]));
    assert!(
        !w.iter().any(|w| w.contains("proc.deny")),
        "a basename rule is the form to use and must not be warned about: {w:?}"
    );

    // A path `allow` bites under `ask`, where an unmatched target is parked: warned, and about the
    // race rather than about the spelling.
    let w = warnings_for(table("ask", &["/usr/bin/git"], &[]));
    let hit = w
        .iter()
        .find(|w| w.contains("proc.allow"))
        .expect("a path-shaped allow is named under a mode where it decides");
    assert!(hit.contains("re-resolves"), "{hit}");

    // Under `observe` nothing is enforced, so neither rule decides anything and neither is warned
    // about: a warning there would be about a hypothetical.
    let w = warnings_for(table("observe", &["/usr/bin/git"], &["/usr/bin/curl"]));
    assert!(
        !w.iter()
            .any(|w| w.contains("proc.deny") || w.contains("proc.allow")),
        "nothing is enforced under observe: {w:?}"
    );
}

/// A `[proc]` replaces the one below it, lists included, so a program the layer below blocked runs
/// under the new one: each such `deny` rule is named, by a trusted project, an app profile and a
/// one-shot override alike. A rule the new posture keeps or covers with a wider one is not named,
/// unless its mode enforces nothing; nor is anything under an untrusted project, which is inert, or
/// over a posture that enforced nothing.
#[test]
fn a_proc_deny_rule_a_layer_above_drops_is_named() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    const GLOBAL: &str = "[proc]\nmode = \"enforce\"\ndeny = [\"curl\", \"/opt/x/run\"]\n";
    let said = |warnings: &[String]| -> Vec<String> {
        let of_proc = |w: &&String| w.contains("this `proc` posture replaces the one below it");
        warnings.iter().filter(of_proc).cloned().collect()
    };
    let project = |global: &str, project: &str, state| {
        said(&resolve_no_plugins(parse(global), Some((parse(project), state))).warnings)
    };
    const BOTH: &str = "do not apply to what runs here: `curl`, `/opt/x/run`. To keep them";

    let mut got = Vec::new();
    for own in [
        "[proc]\ndeny = [\"ssh\"]\n",
        "[proc]\nmode = \"ask\"\n",
        "proc = \"off\"\n",
        "[proc]\nmode = \"observe\"\ndeny = [\"curl\", \"/opt/x/run\"]\n",
    ] {
        got.push((
            own,
            ".sbx.toml: ",
            project(GLOBAL, own, TrustState::Trusted),
        ));
    }
    let profile = "cmd = \"demo\"\n[proc]\nmode = \"enforce\"\ndeny = [\"ssh\"]\n";
    let mut raw = parse(GLOBAL);
    raw.app.insert(
        "demo".to_string(),
        schema::parse_app(profile.as_bytes()).expect("the profile parses"),
    );
    let app = resolve_no_plugins(raw, None).apps.remove("demo").unwrap();
    got.push((profile, "apps/demo.toml: ", said(&app.warnings)));
    let mut launch = resolve_no_plugins(parse(GLOBAL), None);
    launch
        .apply_override(Override::for_test(parse("proc = \"enforce\"\n")), None)
        .expect("the override applies");
    got.push(("--proc enforce", "override: ", said(&launch.warnings)));
    for (own, from, said) in &got {
        assert!(
            said.len() == 1 && said[0].starts_with(from) && said[0].contains(BOTH),
            "{own}: {said:?}"
        );
        // The mode below is advice only where the posture laid over it enforces none: beside
        // `ask`, it would let run what `ask` puts to a person.
        let enforces_none = own.contains("off") || own.contains("observe");
        let named = said[0].ends_with(", beside `mode = \"enforce\"`");
        assert_eq!(named, enforces_none, "{own}: {said:?}");
        let through = said[0].contains("restate them through `--config`");
        assert_eq!(through, *from == "override: ", "{own}: {said:?}");
    }

    for (global, own, state) in [
        (
            GLOBAL,
            "[proc]\ndeny = [\"cur?\", \"run\"]\n",
            TrustState::Trusted,
        ),
        (GLOBAL, "[proc]\ndeny = [\"ssh\"]\n", TrustState::Untrusted),
        (
            "[proc]\nmode = \"observe\"\ndeny = [\"curl\"]\n",
            "proc = \"off\"\n",
            TrustState::Trusted,
        ),
    ] {
        let said = project(global, own, state);
        assert!(said.is_empty(), "{own}: {said:?}");
    }
    let narrower = project(
        "[proc]\nmode = \"enforce\"\ndeny = [\"cur*\", \"git\"]\n",
        "[proc]\ndeny = [\"cur?\", \"/usr/bin/git\", \"./*\"]\n",
        TrustState::Trusted,
    );
    assert!(
        narrower.len() == 1 && narrower[0].contains(": `cur*`, `git`."),
        "a rule that is not covered whole is named: {narrower:?}"
    );
}

/// A `[proc]` that lists rules and names no `mode` takes the mode below it, and under `off` or
/// `observe` none of its rules is enforced: said, with what to write. Nothing is said when the mode
/// it takes enforces, when it names its mode, whatever it is, or when it lists nothing.
#[test]
fn a_proc_table_whose_rules_nothing_enforces_says_so() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let said = |global: &str, project: &str| {
        let resolved =
            resolve_no_plugins(parse(global), Some((parse(project), TrustState::Trusted)));
        let of_mode = |w: &String| w.contains("lists rules and names no `mode`");
        resolved
            .warnings
            .into_iter()
            .filter(of_mode)
            .collect::<Vec<_>>()
    };
    let alone = said("[proc]\ndeny = [\"curl\"]\n", "");
    assert!(
        alone.len() == 1 && alone[0].contains("runs under `off`"),
        "{alone:?}"
    );
    let watched = said("proc = \"observe\"\n", "[proc]\nallow = [\"git\"]\n");
    assert!(
        watched.len() == 1
            && watched[0].starts_with(".sbx.toml: ")
            && watched[0].contains("runs under `observe`"),
        "{watched:?}"
    );
    for (global, project) in [
        ("proc = \"enforce\"\n", "[proc]\ndeny = [\"curl\"]\n"),
        ("[proc]\nmode = \"off\"\ndeny = [\"curl\"]\n", ""),
        ("[proc]\ndeny = [\" \"]\n", ""),
    ] {
        let said = said(global, project);
        assert!(said.is_empty(), "{global:?} {project:?}: {said:?}");
    }
}

#[test]
fn proc_is_trusted_gated_and_the_app_overlay_replaces_the_baseline() {
    use crate::config::schema::{ProcField, ProcTable};
    use crate::proc_policy::ProcMode;
    let proc = |mode: &str, deny: &[&str]| {
        Some(ProcField::Table(ProcTable {
            mode: Some(mode.into()),
            allow: Vec::new(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            rest: BTreeMap::new(),
        }))
    };

    // Global is trusted by location — its `[proc]` applies in full.
    let r = resolve_no_plugins(
        RawConfig {
            proc: proc("enforce", &["curl"]),
            ..RawConfig::default()
        },
        None,
    );
    assert_eq!(r.proc.mode, ProcMode::Enforce);
    assert_eq!(r.proc.deny.len(), 1);
    assert_eq!(r.proc_origin, Provenance::Global);

    // An UNTRUSTED project's `[proc]` is dropped with a warning — the baseline stays off.
    let untrusted = RawConfig {
        proc: proc("enforce", &["id"]),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((untrusted, TrustState::Untrusted)),
    );
    assert_eq!(
        r.proc.mode,
        ProcMode::Off,
        "an untrusted project may not enforce its own agent"
    );
    assert!(r.warnings.iter().any(|w| w.contains("ignoring `proc`")));

    // A TRUSTED project's `[proc]` applies.
    let trusted = RawConfig {
        proc: proc("ask", &["ssh"]),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(RawConfig::default(), Some((trusted, TrustState::Trusted)));
    assert_eq!(r.proc.mode, ProcMode::Ask);
    assert_eq!(r.proc_origin, Provenance::Project);

    // A globally-declared app's own `[proc]` is trusted by location and resolves to `Some`.
    let app = RawApp {
        proc: proc("enforce", &["curl"]),
        ..raw_app(&["true"], &[], &[], &[], None)
    };
    let r = resolve_no_plugins(raw_with_app("probe", app), None);
    let resolved_app = &r.apps["probe"];
    assert_eq!(
        resolved_app.proc.as_ref().map(|p| p.mode),
        Some(ProcMode::Enforce),
        "a global app's own proc applies (trusted by location)"
    );
}

#[test]
fn global_limits_are_honored_by_location() {
    // The global config is trusted by location, so its whole `[limits]` table applies.
    let global = raw_limits(Some("70%"), Some("16G"), Some("8192"));
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.limits.memory_high.as_deref(), Some("70%"));
    assert_eq!(r.limits.memory_max.as_deref(), Some("16G"));
    assert_eq!(r.limits.tasks_max.as_deref(), Some("8192"));
}

#[test]
fn a_trusted_project_overrides_limits_per_field() {
    // Per-field layering (the `env` model, not wholesale): the project sets only the ceiling,
    // so it overrides `memory_max` while the global throttle and task cap stand.
    let global = raw_limits(Some("70%"), Some("16G"), Some("8192"));
    let project = raw_limits(None, Some("8G"), None);
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert_eq!(
        r.limits.memory_high.as_deref(),
        Some("70%"),
        "global throttle stands"
    );
    assert_eq!(
        r.limits.memory_max.as_deref(),
        Some("8G"),
        "project overrides the ceiling"
    );
    assert_eq!(
        r.limits.tasks_max.as_deref(),
        Some("8192"),
        "global task cap stands"
    );
}

#[test]
fn an_untrusted_projects_limits_are_dropped_with_a_warning() {
    // Loosening the anti-DoS limits is a security choice — an untrusted project may not make
    // it. The whole `[limits]` table is dropped and the built-in defaults (all-None) stand.
    let project = raw_limits(Some("100%"), Some("infinity"), Some("infinity"));
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    assert_eq!(r.limits, crate::sandbox::cgroup::Limits::default());
    assert!(r.warnings.iter().any(|w| w.contains("[limits]")));
}

#[test]
fn a_value_set_to_its_default_still_records_its_layer_not_default() {
    // The discriminating provenance property — the whole reason the feature exists. A layer
    // that sets a value *to the built-in default* is still recorded as the origin, so
    // `sbx config` distinguishes "filtered because I chose it" from "filtered because nothing
    // set it". `network = "deny"` is the built-in posture (the ruleless deny allowlist
    // `NetworkPolicy::default()` carries) and `gui = "none"` is the built-in display posture,
    // while `tasks_max = 16384` is the documented default task cap — all three, set explicitly,
    // must read as `Global`, never `Default`. (If a layer's default-valued posture were ever
    // folded back into "unset", this would fail.)
    let global = RawConfig {
        network: Some(NetworkField::Posture("deny".into())),
        gui: Some("none".into()),
        limits: Some(schema::RawLimits {
            rest: Default::default(),
            memory_high: None,
            memory_max: None,
            tasks_max: Some(schema::RawLimit::Number(16384)),
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, None);
    assert_eq!(
        r.network,
        NetworkPolicy::default(),
        "the explicit posture resolves to the very value an unconfigured cage gets"
    );
    assert_eq!(
        r.network_origin,
        Provenance::Global,
        "an explicit default-valued posture is still global-set"
    );
    assert_eq!(
        r.gui_origin,
        Provenance::Global,
        "explicit none is global-set"
    );
    assert_eq!(
        r.limits_origin.tasks_max,
        Provenance::Global,
        "an explicit default-valued task cap is still global-set"
    );
    // The contrast that gives the above its meaning: a field no layer set stays `Default`.
    assert_eq!(r.limits_origin.memory_high, Provenance::Default);

    // With nothing declared at all, every scalar origin reads `Default`.
    let bare = resolve_no_plugins(RawConfig::default(), None);
    assert_eq!(bare.network_origin, Provenance::Default);
    assert_eq!(bare.gui_origin, Provenance::Default);
    assert_eq!(bare.limits_origin.tasks_max, Provenance::Default);
}

#[test]
fn a_trusted_project_records_its_layer_as_the_origin() {
    // The project path records origin too, per field: a trusted project sets the network and
    // the ceiling (attributed `Project`), while a global-set task cap stays `Global`.
    let global = raw_limits(None, None, Some("8192"));
    let project = RawConfig {
        network: Some(NetworkField::Posture("none".into())),
        limits: Some(schema::RawLimits {
            rest: Default::default(),
            memory_high: None,
            memory_max: Some(schema::RawLimit::Text("8G".into())),
            tasks_max: None,
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert_eq!(r.network_origin, Provenance::Project);
    assert_eq!(
        r.limits_origin.memory_max,
        Provenance::Project,
        "the project-set ceiling is attributed to the project"
    );
    assert_eq!(
        r.limits_origin.tasks_max,
        Provenance::Global,
        "the global-set task cap the project did not touch stays global"
    );
}

#[test]
fn an_invalid_limits_value_is_dropped_and_the_field_keeps_its_default() {
    // A value systemd would reject (`2GB` — no `B` suffix) must never reach `systemd-run`, or
    // it would brick every launch. It is dropped (warned by field name) while the valid
    // siblings apply.
    let global = raw_limits(Some("80%"), Some("2GB"), Some("8192"));
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.limits.memory_high.as_deref(), Some("80%"));
    assert_eq!(
        r.limits.memory_max, None,
        "the invalid ceiling falls back to the default"
    );
    assert_eq!(r.limits.tasks_max.as_deref(), Some("8192"));
    assert!(r.warnings.iter().any(|w| w.contains("limits.memory_max")));
}

#[test]
fn a_bare_small_memory_number_is_refused_as_a_likely_percentage_typo() {
    // The `memory_max = 90` footgun: a bare integer is *bytes*, so `90` means 90 bytes — almost
    // certainly a percentage missing its `%`. It is dropped (with a "did you mean" hint) and
    // the field falls back to its default, rather than reaching systemd and bricking the launch.
    let global = RawConfig {
        limits: Some(schema::RawLimits {
            memory_max: Some(schema::RawLimit::Number(90)),
            ..Default::default()
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.limits.memory_max, None, "the bare byte count is refused");
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("did you mean") && w.contains("memory_max"))
    );

    // A deliberate unit or percentage is honored — the guard only catches the bare small int.
    let global = raw_limits(None, Some("90%"), None);
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.limits.memory_max.as_deref(), Some("90%"));
    let global = raw_limits(None, Some("16G"), None);
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.limits.memory_max.as_deref(), Some("16G"));
}

#[test]
fn an_unknown_home_scope_defaults_to_global_with_a_warning() {
    let global = raw_with_app(
        "demo-app",
        RawApp {
            home_scope: Some("frobnicate".into()),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, None);
    let app = &r.apps["demo-app"];
    assert_eq!(app.home_scope, AppHomeScope::Global);
    assert!(app.warnings.iter().any(|w| w.contains("home_scope")));
}

#[test]
fn an_app_with_an_unsafe_name_is_dropped_before_it_can_key_a_directory() {
    // An app name keys an on-disk home directory, so a traversal or odd-charset name must
    // never reach the launcher. It is dropped at resolve time with a baseline warning. So is a
    // name beginning with `-`, which every `sbx app` verb would read as an option.
    for bad in [
        "../escape",
        "a/b",
        "..",
        ".",
        "with space",
        "",
        "-x",
        "--force",
    ] {
        let global = raw_with_app(bad, raw_app(&["x"], &[], &[], &[], None));
        let r = resolve_no_plugins(global, None);
        assert!(
            !r.apps.contains_key(bad),
            "app `{bad}` must be dropped, not resolved"
        );
        assert!(
            r.warnings
                .iter()
                .any(|w| w.starts_with(&format!("{GLOBAL_CONFIG}: ignoring app `{bad}`"))),
            "a dropped app `{bad}` must warn, under its file"
        );
    }
    // A conventional name survives.
    assert!(is_valid_app_name("demo-app"));
    assert!(is_valid_app_name("other-tool-2.dev_x"));
}

#[test]
fn a_subcommand_verb_is_a_usable_app_name() {
    // Launching an app goes through `sbx app run <name>`, so the first `sbx app` token is always
    // a subcommand and an app name can never collide with one. A name that coincides with a verb
    // (`run`, `show`, `import`, …) is therefore a perfectly usable app — reachable as
    // `sbx app run <verb>` — and must resolve rather than be dropped.
    for verb in ["run", "show", "import", "export", "rm", "list", "prune"] {
        assert!(
            is_valid_app_name(verb),
            "`{verb}` is a valid path component"
        );
        let global = raw_with_app(verb, raw_app(&["x"], &[], &[], &[], None));
        let r = resolve_no_plugins(global, None);
        assert!(
            r.apps.contains_key(verb),
            "an app named `{verb}` must resolve now that launch requires `run`"
        );
    }
}

#[test]
fn validating_a_profile_requires_a_command_and_summarizes_its_posture() {
    // A complete profile validates and its granted posture is summarized for display.
    let ok = validate_profile(
        br#"
            cmd = "demo-app"
            [network]
            mode = "deny"
            allow = ["api.example.com"]
            [secret."api.example.com"]
            from = "env://DEMO_API_KEY"
            header = "x-api-key"
            type = "raw"
            "#,
    )
    .unwrap();
    let joined = ok.summary.join("\n");
    assert!(joined.contains("command: demo-app"), "{joined}");
    assert!(joined.contains("network: deny"), "{joined}");
    // The secret shows its destination and source locator — never a value (a profile has none).
    assert!(
        joined.contains("api.example.com") && joined.contains("env://DEMO_API_KEY"),
        "{joined}"
    );
    // `deny`/`allow`/`ask` are all filtering postures, so a secret declared under any of them
    // carries no "would not be injected" note. (The `deny` profile above already has a secret
    // and is filtering, so its summary must not warn.)
    assert!(
        !joined.contains("injected only under"),
        "a filtering-posture profile must not warn its secrets are uninjected:\n{joined}"
    );
    let deny = validate_profile(
        br#"
            cmd = "demo-app"
            network = "deny"
            [secret."api.example.com"]
            from = "env://DEMO_API_KEY"
            header = "x-api-key"
            type = "raw"
            "#,
    )
    .unwrap();
    let deny_joined = deny.summary.join("\n");
    assert!(deny_joined.contains("network: deny"), "{deny_joined}");
    assert!(
        !deny_joined.contains("injected only under"),
        "a bare `deny` posture is filtering, so its secret must not warn:\n{deny_joined}"
    );

    // A non-filtering posture (`shared`) with a secret DOES carry the note — there is no proxy
    // to inject under, so the summary must say so rather than imply working injection.
    let shared = validate_profile(
        br#"
            cmd = "demo-app"
            network = "shared"
            [secret."api.example.com"]
            from = "env://DEMO_API_KEY"
            header = "x-api-key"
            type = "raw"
            "#,
    )
    .unwrap();
    assert!(
        shared.summary.join("\n").contains("injected only under"),
        "a non-filtering posture must warn its secrets are uninjected:\n{}",
        shared.summary.join("\n")
    );

    // A profile with no command is refused — and so is a file wrapped in `[app.<name>]` (it
    // parses as an empty app, so it trips the same gate with a helpful hint).
    assert!(validate_profile(b"[env]\nA = \"1\"\n").is_err());
    // One that names no program is no command, as it is to the launch.
    for cmd in ["[]", "\"\"", "[\"\"]", "[\"\", \"--flag\"]"] {
        let refused = validate_profile(format!("cmd = {cmd}\n").as_bytes());
        assert!(
            refused.is_err_and(|e| e.contains("must declare a `cmd`")),
            "{cmd}"
        );
    }
    // The two kinds of second file an app can be short of, side by side in one profile. Both are
    // surfaced so the importer can name what is undeclared; neither is resolved here.
    let referencing = validate_profile(
        br#"
            cmd = "demo-app"
            use = ["demo-tool"]
            [network]
            mode = "deny"
            allow = ["@demo-lane", "api.example.com/@handle"]
            deny  = ["re:^https://x@y/"]
            mute  = ["@demo-lane", "@demo-noise"]
            "#,
    )
    .unwrap();
    assert_eq!(referencing.uses, vec!["demo-tool".to_string()]);
    // Sorted and deduplicated across all three lists — and a `@` that is not the FIRST character
    // is part of the entry (a URL path, a `re:` pattern), never a reference. Assert the exact set:
    // a `contains` would pass while a bogus extra reference is reported to the user as missing.
    assert_eq!(
        referencing.groups,
        vec!["demo-lane".to_string(), "demo-noise".to_string()],
    );
    // The bare-string posture form has no lists at all, so it can reference nothing.
    let posture = validate_profile(b"cmd = \"demo-app\"\nnetwork = \"deny\"\n").unwrap();
    assert!(posture.groups.is_empty() && posture.uses.is_empty());
    let wrapped = validate_profile(b"[app.demo-app]\ncmd = \"demo-app\"\n").unwrap_err();
    assert!(wrapped.contains("cmd"), "{wrapped}");

    // An imported profile lands in the *global* config, where it is trusted by location — so every
    // grant it arrives with must be in the consent report, or the import is consent to something
    // unstated. The ssh-agent one most of all: it asks the user's own agent to sign.
    let granting = validate_profile(
        br#"
            cmd = "demo-app"
            [ssh_agent]
            allow = ["deploy@example"]
            [devices]
            allow = ["/dev/kvm"]
            [seccomp]
            allow = ["userfaultfd"]
            "#,
    )
    .unwrap();
    let joined = granting.summary.join("\n");
    assert!(
        joined.contains("ssh-agent: deploy@example") && joined.contains("ask your agent to sign"),
        "the key grant is stated in words: {joined}"
    );
    assert!(joined.contains("devices: /dev/kvm"), "{joined}");
    assert!(joined.contains("seccomp allow: userfaultfd"), "{joined}");

    // The switches and sections that widen host reach without being a list of paths. The report
    // states each beside the profile's binds and credentials: the cage speaking cleartext, raising
    // notifications on the host desktop, reaching a listener on the host, or carrying declared
    // operations of its own.
    let wider = validate_profile(
        br#"
            cmd = "demo-app"
            allow_insecure_http = true
            gpu = true
            audio = true
            dbus = true
            forward = [8080, "3000:80"]
            [service.api]
            cmd = ["serve"]
            [task.deploy]
            cmd = ["deploy"]
            "#,
    )
    .unwrap();
    let joined = wider.summary.join("\n");
    for expected in [
        "allow_insecure_http: true",
        "gpu: true",
        "audio: true",
        "dbus: true",
        "forward: 8080, 3000:80 — host loopback ports, reachable by every local user",
        "services: api",
        "tasks: deploy",
    ] {
        assert!(
            joined.contains(expected),
            "the consent report must state `{expected}`: {joined}"
        );
    }
    // What `dbus = true` reaches on the host is the notification daemon, through the relay, and
    // nothing else of the session bus: the cage's bus is a private one. The line says that much.
    assert!(
        joined.contains("dbus: true — the cage's notifications reach the host desktop"),
        "{joined}"
    );

    // And whatever it has no line for is still named, so a field added to the schema without a
    // line here cannot arrive in silence.
    let unexplained = validate_profile(
        br#"
            cmd = "demo-app"
            [fs]
            unmask = ["~/.ssh"]
            [limits]
            memory_max = "2G"
            "#,
    )
    .unwrap();
    let joined = unexplained.summary.join("\n");
    assert!(
        joined.contains("also declares:") && joined.contains("fs") && joined.contains("limits"),
        "a section with no line of its own must still be named: {joined}"
    );
    // So is what the `[network]` table holds beside its posture and its rules.
    let network = |lines: &str| {
        let text = format!("cmd = \"demo-app\"\n[network]\nmode = \"deny\"\n{lines}");
        validate_profile(text.as_bytes())
            .unwrap()
            .summary
            .join("\n")
    };
    let wide = network(
        "allow = [\"a.test\"]\ndeny = [\"b.test\"]\nmute = [\"c.test\"]\ncapture = \"bodies\"\n\
         default_methods = [\"*\"]\nshared_credential = [[\"*.a.test\"]]\n\
         reserve.\"a.test\".by = [\"git\"]\n",
    );
    assert!(
        wide.contains(
            "also declares: network.capture, network.default_methods, network.mute, \
             network.shared_credential — read them in the profile"
        ),
        "{wide}"
    );
    let plain = network("allow = [\"a.test\"]\nmute = []\n");
    assert!(!plain.contains("also declares:"), "{plain}");
    // A profile whose every section is explained carries no catch-all line.
    assert!(
        !granting.summary.join("\n").contains("also declares:"),
        "nothing unexplained, nothing to append: {:?}",
        granting.summary
    );
}

/// A profile that sets nothing about secrets but where they are read is said to, one setting after
/// the other. A key sbx does not know sets nothing, and a table left with none has no line.
#[test]
fn the_import_report_names_the_secret_defaults_of_a_profile() {
    let line = |table: &str| {
        let text = format!("cmd = \"demo-app\"\n[secret.defaults]\n{table}\n");
        let summary = validate_profile(text.as_bytes()).unwrap().summary;
        summary
            .into_iter()
            .find(|line| line.starts_with("secret defaults"))
    };
    let said = |set: &str| {
        Some(format!(
            "secret defaults: {set} — how this app's credentials are read and sent where they do \
             not say"
        ))
    };
    for (table, set) in [
        ("order = [\"file\"]", "order = [\"file\"]"),
        (
            "order = [\"sops\"]\nheader = \"X-Key\"\nsops = { file = \"s.yaml\", ordre = 1 }",
            "header = \"X-Key\", order = [\"sops\"], sops = { file = \"s.yaml\" }",
        ),
        ("type = \"raw\"\nordre = [\"env\"]", "type = \"raw\""),
    ] {
        assert_eq!(line(table), said(set), "{table}");
    }
    assert_eq!(line("ordre = [\"env\"]"), None);
}

/// Every name `undescribed_sections` treats as explained is a **serialized** key, so a profile
/// declaring all of them appends nothing.
///
/// The list is filtered against the keys `Value::try_from` yields, which are TOML names, not Rust
/// field names. `uses` is written `use` (`#[serde(rename)]`): listed under its field name it would
/// match nothing, and every profile carrying a `use` would be told that it "also declares" a
/// section the summary renders in full one line above. Setting all of them at once is what makes a
/// rename fail here instead of passing quietly.
#[test]
fn a_profile_declaring_every_explained_section_has_a_line_for_each() {
    let everything = validate_profile(
        br#"
            cmd = "demo-app"
            contract = { arg = "--prompt-file" }
            home_scope = "project"
            use = ["demo-bundle"]
            allow_insecure_http = true
            gpu = true
            audio = true
            dbus = true
            gui = "offscreen"
            forward = [8080]
            binds = [{ path = "/etc/hostname", mode = "ro" }]
            [packages]
            hello = "nix:hello"
            [network]
            allow = ["example.com"]
            deny = ["example.com/admin"]
            reserve."api.example.com" = { by = ["curl", "git"] }
            [devices]
            allow = ["/dev/kvm"]
            [seccomp]
            allow = ["userfaultfd"]
            [ssh_agent]
            allow = ["deploy@example"]
            confirm = true
            [secret.defaults]
            order = ["env"]
            [secret."api.example.com"]
            from = "env:API_KEY"
            [secret."bare.example.com"]
            header = "X"
            [task.deploy]
            cmd = ["deploy"]
            [service.api]
            cmd = ["serve"]
            "#,
    )
    .unwrap();
    // Written out whole: this report is all an import says of what it grants, and a section left
    // out of it is one the catch-all does not name either.
    let told = [
        "command: demo-app",
        "contract: --prompt-file /opt/sbx/contract-summary.md (appended to the command)",
        "home: project",
        "uses bundles: demo-bundle",
        "packages: hello",
        "binds: /etc/hostname",
        "network: (no `mode`: the global config's `deny` or `ask`, else `deny`) — allow \
         example.com — deny example.com/admin — reserve api.example.com for curl, git",
        "gui: offscreen",
        "devices: /dev/kvm",
        "seccomp allow: userfaultfd",
        "ssh-agent: deploy@example — this app's cage may ask your agent to sign with that key, \
         asking you before each signature",
        "secret: api.example.com <- from env:API_KEY",
        "secret: bare.example.com <- from (unspecified)",
        "secret defaults: order = [\"env\"] — how this app's credentials are read and sent where \
         they do not say",
        "allow_insecure_http: true — this app's packages may be fetched over plain HTTP, \
         unencrypted, from a source written `http://`",
        "gpu: true — the host GPU is bound into the cage",
        "audio: true — the host audio server is reachable",
        "dbus: true — the cage's notifications reach the host desktop",
        "forward: 8080 — host loopback ports, reachable by every local user, that lead to what \
         listens inside this cage",
        "tasks: deploy — declared operations this app may run, each with its own network and \
         credentials",
        "services: api — commands started with the cage, beside the app",
    ];
    assert_eq!(everything.summary, told);
}

/// The import report grants the contract only when the launch will honour it: one the resolution
/// would ignore is reported as ignored, with the reason, rather than as an option to be appended.
#[test]
fn the_import_report_says_when_a_contract_will_be_ignored() {
    let report = |profile: &str| {
        validate_profile(profile.as_bytes())
            .unwrap()
            .summary
            .join("\n")
    };
    let honoured = report("cmd = \"agent\"\ncontract = { arg = \"--prompt-file\" }\n");
    assert!(
        honoured.contains("contract: --prompt-file /opt/sbx/contract-summary.md"),
        "{honoured}"
    );
    let text = report(
        "cmd = \"agent\"\ncontract = { arg = \"-c\", toml_key = \"developer_instructions\" }\n",
    );
    assert!(
        text.contains(
            "contract: -c developer_instructions=<the summary's text> (appended to the command)"
        ),
        "{text}"
    );
    let script = report(
        "cmd = [\"bash\", \"-c\", \"exec agent\"]\ncontract = { arg = \"--prompt-file\" }\n",
    );
    assert!(
        script.contains("contract: ignored at launch — `cmd` ends in a shell script"),
        "{script}"
    );
    assert!(!script.contains("appended to the command"), "{script}");
}

#[test]
fn merge_app_overlays_the_baseline_with_app_precedence() {
    let mut base = resolve_no_plugins(raw(&[("A", "base"), ("B", "base")], &[]), None);
    // Seed the baseline limits so the per-field overlay is observable: the app tightens only
    // the task cap, and must inherit the baseline's memory limits untouched.
    base.limits = crate::sandbox::cgroup::Limits {
        memory_high: Some("70%".into()),
        memory_max: Some("16G".into()),
        tasks_max: Some("8192".into()),
    };
    // Seed a baseline device so the app's grant is observably *unioned*, not replaced.
    base.devices = vec![PathBuf::from("/dev/dri")];
    // Baseline GPU off, so the app turning it on is an observable *replace* (like `gui`).
    base.gpu = false;
    // Baseline D-Bus off, so the app turning it on is an observable *replace* too.
    base.dbus = false;
    let app = ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        cmd: vec!["x".into()],
        home_scope: AppHomeScope::Global,
        env: vec![("A".into(), "app".into()), ("C".into(), "app".into())],
        binds: vec![],
        bind_sources: vec![],
        packages: vec![],
        open: Default::default(),
        service: Default::default(),
        network: Some(NetworkPolicy::Isolated),
        gui: None,
        gpu: Some(true),
        allow_insecure_http: None,
        audio: Some(true),
        dbus: Some(true),
        limits: crate::sandbox::cgroup::Limits {
            tasks_max: Some("4096".into()),
            ..Default::default()
        },
        secrets: vec![],
        tasks: vec![],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: vec![PathBuf::from("/dev/kvm")],
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    };
    base.merge_app(app);
    // The app's device grant unions onto the baseline's (sorted), never replacing it.
    assert_eq!(
        base.devices,
        vec![PathBuf::from("/dev/dri"), PathBuf::from("/dev/kvm")],
        "app devices union onto the baseline"
    );
    // App env wins on a collision; baseline-only and app-only keys both survive.
    assert!(base.env.iter().any(|(k, v)| k == "A" && v == "app"));
    assert!(base.env.iter().any(|(k, v)| k == "B" && v == "base"));
    assert!(base.env.iter().any(|(k, v)| k == "C" && v == "app"));
    // The app's posture replaces the baseline's.
    assert!(matches!(base.network, NetworkPolicy::Isolated));
    // The app's GPU posture (`Some(true)`) replaces the baseline's `false`, like `network`/`gui`.
    assert!(base.gpu, "the app's gpu posture replaces the baseline's");
    assert!(base.dbus, "the app's dbus posture replaces the baseline's");
    // The app's limit override replaces the baseline per field; unset fields inherit it.
    assert_eq!(
        base.limits.tasks_max.as_deref(),
        Some("4096"),
        "app overrides the task cap"
    );
    assert_eq!(
        base.limits.memory_high.as_deref(),
        Some("70%"),
        "baseline throttle inherited"
    );
    assert_eq!(
        base.limits.memory_max.as_deref(),
        Some("16G"),
        "baseline ceiling inherited"
    );
}

/// A launch reads the merged configuration alone, so what an app declares has to reach it field by
/// field. A posture replaces the baseline's in either direction; a collection adds to it, the app's
/// entry winning where the two name one thing.
#[test]
fn launching_an_app_takes_every_field_it_declares() {
    let launched = |text: &str| {
        let global: RawConfig = toml::from_str(text).expect("the config parses");
        let mut merged = resolve_no_plugins(global, None);
        assert!(merged.warnings.is_empty(), "{:?}", merged.warnings);
        let app = merged.apps["demo"].clone();
        assert!(app.warnings.is_empty(), "{:?}", app.warnings);
        merged.merge_app(app);
        merged
    };
    for (below, app) in [(false, true), (true, false)] {
        let gui = |on: bool| if on { "wayland" } else { "none" };
        let table = |on: bool| {
            format!(
                "gui = \"{}\"\naudio = {on}\nallow_insecure_http = {on}\ngpu = {on}\ndbus = {on}\n",
                gui(on)
            )
        };
        let r = launched(&format!(
            "{}[app.demo]\ncmd = \"demo\"\n{}",
            table(below),
            table(app)
        ));
        let said = format!("the baseline at {below}, the app at {app}");
        assert_eq!(r.gui == GuiPolicy::Wayland, app, "gui: {said}");
        assert_eq!(r.audio, app, "audio: {said}");
        assert_eq!(r.allow_insecure_http, app, "allow_insecure_http: {said}");
        assert_eq!(r.gpu, app, "gpu: {said}");
        assert_eq!(r.dbus, app, "dbus: {said}");
    }

    let r = launched(
        "accepts_fresh_releases = [\"base-tool\"]\n\
         [packages]\nbase-tool = \"mise:base-tool\"\n\
         [open]\nhttp = [\"base-browser\"]\nhttps = [\"base-browser\"]\n\
         [service.shared]\ncmd = [\"base-shared\"]\n[service.base]\ncmd = [\"base\"]\n\
         [seccomp]\nallow = [\"userfaultfd\"]\n\
         [fs]\ndeny = [\"base.key\"]\nreadonly = [\"base.txt\"]\nscan = [\"base-*\"]\n\
         [app.demo]\ncmd = \"demo\"\naccepts_fresh_releases = [\"app-tool\"]\n\
         [app.demo.packages]\napp-tool = \"mise:app-tool\"\n\
         [app.demo.open]\nhttps = [\"app-browser\"]\ndemo = [\"app\"]\n\
         [app.demo.service.shared]\ncmd = [\"app-shared\"]\n\
         [app.demo.service.app]\ncmd = [\"app\"]\n\
         [app.demo.seccomp]\nallow = [\"ptrace\"]\n\
         [app.demo.fs]\ndeny = [\"app.key\"]\nreadonly = [\"app.txt\"]\nscan = [\"app-*\"]\n",
    );
    assert_eq!(r.accepts_fresh_releases, ["base-tool", "app-tool"]);
    let run: Vec<(&str, &str)> = (r.open.iter().map(|(on, h)| (&on[..], &h.argv[0][..])))
        .chain(r.service.iter().map(|(on, s)| (&on[..], &s.argv[0][..])))
        .collect();
    assert_eq!(
        run,
        [
            ("demo", "app"),
            ("http", "base-browser"),
            ("https", "app-browser"),
            ("app", "app"),
            ("base", "base"),
            ("shared", "app-shared"),
        ]
    );
    assert_eq!(r.seccomp.tokens(), ["ptrace", "userfaultfd"]);
    // An app closes more of the project and never reopens what the baseline closed.
    assert_eq!(r.fs.deny, ["base.key", "app.key"]);
    assert_eq!(r.fs.readonly, ["base.txt", "app.txt"]);
    assert_eq!(r.fs.scan, ["base-*", "app-*"]);
}

/// The install steps an app holds once resolved reach its launch, and are that app's alone.
#[test]
fn launching_an_app_takes_its_install_steps() {
    let step = |program: &str| BundleProvision {
        bundle: "tools".into(),
        argv: vec![program.into()],
    };
    let global: RawConfig =
        toml::from_str("[app.demo]\ncmd = \"demo\"\n").expect("the config parses");
    let mut merged = resolve_no_plugins(global, None);
    let mut app = merged.apps["demo"].clone();
    merged.provisions = vec![step("another-app")];
    app.provisions = vec![step("npm"), step("pip")];
    merged.merge_app(app);
    let ran: Vec<&str> = merged.provisions.iter().map(|p| &p.argv[0][..]).collect();
    assert_eq!(ran, ["npm", "pip"]);
}

#[test]
fn merge_app_clears_secrets_when_the_effective_posture_is_not_an_allowlist() {
    let mut base = resolve_no_plugins(raw_network("shared"), None);
    let app = ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        tasks: vec![],
        cmd: vec!["x".into()],
        home_scope: AppHomeScope::Global,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages: vec![],
        open: Default::default(),
        service: Default::default(),
        network: None, // inherits the baseline's shared posture
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        secrets: vec![a_header_secret()],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    };
    base.merge_app(app);
    assert!(base.secrets.is_empty());
    assert!(
        base.warnings
            .iter()
            .any(|w| w.contains("credential injection requires"))
    );
}

#[test]
fn merge_app_keeps_secrets_under_an_allowlist_the_app_declares() {
    let mut base = resolve_no_plugins(raw_network("shared"), None);
    let app = ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        tasks: vec![],
        cmd: vec!["x".into()],
        home_scope: AppHomeScope::Global,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages: vec![],
        open: Default::default(),
        service: Default::default(),
        network: Some(NetworkPolicy::Allowlist(Box::new(
            crate::allowlist::EgressPolicy::new(vec![], vec![]),
        ))),
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        secrets: vec![a_header_secret()],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    };
    base.merge_app(app);
    assert_eq!(base.secrets.len(), 1);
    assert!(matches!(base.network, NetworkPolicy::Allowlist(_)));
}

#[test]
fn merge_app_applies_the_apps_default_methods_to_its_effective_allowlist() {
    use crate::allowlist::{EgressPolicy, Methods, classify};
    let read_default = Methods::Only(vec!["GET".to_string(), "HEAD".to_string()]);
    let app_with = |network: Option<NetworkPolicy>, default_methods: Methods| ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        cmd: vec!["x".into()],
        home_scope: AppHomeScope::Global,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages: vec![],
        open: Default::default(),
        service: Default::default(),
        network,
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        secrets: vec![],
        tasks: vec![],
        default_methods,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    };

    // (a) the app declares its own allowlist: an unscoped rule inherits the app's read-by-default
    // posture; an explicit `{*}` rule keeps all verbs.
    let mut base = resolve_no_plugins(raw_network("shared"), None);
    base.merge_app(app_with(
        Some(NetworkPolicy::Allowlist(Box::new(EgressPolicy::new(
            vec![
                classify("read.test").unwrap(),
                classify("{*} write.test").unwrap(),
            ],
            vec![],
        )))),
        read_default.clone(),
    ));
    let NetworkPolicy::Allowlist(p) = &base.network else {
        panic!("expected an allowlist");
    };
    assert_eq!(
        p.allow_rules()[0].methods,
        read_default,
        "an unscoped rule inherits the app's {{GET,HEAD}} default"
    );
    assert_eq!(
        p.allow_rules()[1].methods,
        Methods::Any,
        "an explicit {{*}} rule keeps every verb"
    );

    // (b) the app sets no network (inherits the baseline allowlist) — the app's default still
    // narrows the inherited rules at merge time (the forced read-by-default reaches Mode-B apps
    // regardless of whose allowlist they run under).
    let mut base2 = resolve_no_plugins(raw_network("shared"), None);
    base2.network = NetworkPolicy::Allowlist(Box::new(EgressPolicy::new(
        vec![classify("inherited.test").unwrap()],
        vec![],
    )));
    base2.merge_app(app_with(None, Methods::Only(vec!["GET".to_string()])));
    let NetworkPolicy::Allowlist(p2) = &base2.network else {
        panic!("expected an allowlist");
    };
    assert_eq!(
        p2.allow_rules()[0].methods,
        Methods::Only(vec!["GET".to_string()]),
        "an inherited baseline rule is narrowed by the app's default at merge"
    );
}

#[test]
fn a_baseline_default_methods_is_ignored_with_a_warning() {
    use crate::allowlist::{Decision, Methods};
    // `default_methods` is an app-only posture; on the baseline `[network]` it is parsed but
    // ignored (Mode-A `sbx run` stays all-verbs), with a warning so it is not silent.
    let global = RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["h.test".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: Some(vec!["GET".into()]),
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, None);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("default_methods") && w.contains("baseline")),
        "a baseline `default_methods` must warn: {:?}",
        r.warnings
    );
    // The baseline rule is NOT narrowed — the interactive shell stays open.
    let NetworkPolicy::Allowlist(p) = &r.network else {
        panic!("expected an allowlist");
    };
    assert_eq!(
        p.allow_rules()[0].methods,
        Methods::Unspecified,
        "the baseline rule keeps all verbs (Mode A open)"
    );
    assert!(
        matches!(
            p.explain("h.test", 443, "/", "POST"),
            Decision::AllowedBy(_)
        ),
        "a POST on the baseline is allowed — run/shell is not read-by-default"
    );
}

#[test]
fn merge_app_dedups_a_secret_the_app_redeclares_for_the_same_host_and_header() {
    // A baseline credential and an app credential to the same host + header must collapse to
    // one (the app shadowing the baseline, like env/packages) — never two identical header
    // lines injected upstream.
    let mut base = resolve_no_plugins(raw_network("shared"), None);
    base.network = NetworkPolicy::Allowlist(Box::new(crate::allowlist::EgressPolicy::new(
        vec![],
        vec![],
    )));
    base.declared_secrets = vec![a_header_secret()];
    base.secrets = vec![a_header_secret()];
    let app = ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        tasks: vec![],
        cmd: vec!["x".into()],
        home_scope: AppHomeScope::Global,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages: vec![],
        open: Default::default(),
        service: Default::default(),
        network: None,
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        secrets: vec![a_header_secret()],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    };
    base.merge_app(app);
    assert_eq!(
        base.secrets.len(),
        1,
        "the app secret shadows its baseline twin, not duplicated"
    );
}

#[test]
fn merge_app_inherits_a_baseline_secret_when_the_app_opens_a_filtering_posture() {
    // A baseline credential declared under a non-filtering baseline posture (the `shared`
    // default) is absent from the baseline-effective set, but an app that opens a filtering
    // posture must still inherit it — the proxy under the app's posture is what injects it.
    let mut base = resolve_no_plugins(raw_network("shared"), None);
    base.declared_secrets = vec![a_header_secret()];
    assert!(
        base.secrets.is_empty(),
        "the baseline-effective set is cleared under a shared posture"
    );
    let app = ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        cmd: vec!["x".into()],
        home_scope: AppHomeScope::Global,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages: vec![],
        open: Default::default(),
        service: Default::default(),
        network: Some(NetworkPolicy::Allowlist(Box::new(
            crate::allowlist::EgressPolicy::new(vec![], vec![]),
        ))),
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        secrets: vec![],
        tasks: vec![],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    };
    base.merge_app(app);
    assert_eq!(
        base.secrets.len(),
        1,
        "the app's filtering posture inherits the baseline credential"
    );
}

fn pkg<'a>(packages: &'a [Package], name: &str) -> Option<&'a Package> {
    packages.iter().find(|p| p.name == name)
}

fn get<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

#[test]
fn global_only_is_honored_in_full() {
    let r = resolve_no_plugins(raw(&[("FOO", "g")], &["/srv/data"]), None);
    assert_eq!(get(&r.env, "FOO"), Some("g"));
    assert_eq!(r.binds, vec![ro_bind("/srv/data")]);
    assert!(r.warnings.is_empty());
}

#[test]
fn a_trusted_project_overrides_env_and_adds_binds() {
    let r = resolve_no_plugins(
        raw(&[("FOO", "global"), ("ONLYG", "g")], &["/srv/global"]),
        Some((
            raw(&[("FOO", "proj")], &["/srv/project"]),
            TrustState::Trusted,
        )),
    );
    // project wins on the shared key, global-only key survives
    assert_eq!(get(&r.env, "FOO"), Some("proj"));
    assert_eq!(get(&r.env, "ONLYG"), Some("g"));
    // binds are the union, global first
    assert_eq!(
        r.binds,
        vec![ro_bind("/srv/global"), ro_bind("/srv/project")]
    );
    assert!(r.warnings.is_empty());
}

/// A `--bind` inside the project is named, as the same line in a config file is. The project's own
/// mount covers it, so a `:ro` one is writable from the cage, and nothing else on the terminal would
/// say the bind has done nothing.
#[test]
fn an_override_bind_inside_the_project_is_named() {
    let tmp = TmpDir::new();
    let project = tmp.path().join("proj");
    let inside = project.join("vendor");
    std::fs::create_dir_all(&inside).unwrap();
    let inside = inside
        .to_str()
        .expect("a `--bind` value is text: the CLI refuses one that is not");

    let mut r = resolve_no_plugins(RawConfig::default(), None);
    r.apply_override(Override::for_test(raw(&[], &[inside])), Some(&project))
        .expect("the override applies");
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("sits inside the project")),
        "{:?}",
        r.warnings
    );
    assert_eq!(r.binds.len(), 1, "named, not dropped: the field is trusted");

    // Without a project in view there is nothing for the bind to sit inside.
    let mut r = resolve_no_plugins(RawConfig::default(), None);
    r.apply_override(Override::for_test(raw(&[], &[inside])), None)
        .expect("the override applies");
    assert!(
        !r.warnings.iter().any(|w| w.contains("inside the project")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn an_untrusted_project_keeps_its_clock_but_drops_env_and_binds() {
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            RawConfig {
                timezone: Some("Asia/Tokyo".into()),
                ..raw(&[("PROJVAR", "v")], &["/etc/ssh"])
            },
            TrustState::Untrusted,
        )),
    );
    // the free field still applies
    assert_eq!(r.timezone.as_deref(), Some("Asia/Tokyo"));
    // the variable and the bind are dropped, each with a first-approval hint
    assert!(r.env.is_empty() && r.binds.is_empty());
    assert_eq!(r.warnings.len(), 2);
    for warning in &r.warnings {
        assert!(warning.contains("untrusted"), "{warning}");
        assert!(warning.contains("run `sbx trust`"), "{warning}");
    }
}

#[test]
fn a_changed_project_drops_binds_with_a_reapproval_hint() {
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw(&[], &["/etc/ssh"]), TrustState::Changed)),
    );
    assert!(r.binds.is_empty());
    assert!(r.warnings[0].contains("changed since it was trusted"));
    assert!(r.warnings[0].contains("re-run `sbx trust`"));
}

/// A `RawConfig` whose only field is an `[open]` table with one entry.
fn raw_with_open(scheme: &str, entry: schema::RawOpen) -> RawConfig {
    RawConfig {
        open: BTreeMap::from([(scheme.to_string(), entry)]),
        ..RawConfig::default()
    }
}

/// A bare-argv `[open]` entry.
fn open_argv(argv: &[&str]) -> schema::RawOpen {
    schema::RawOpen::Argv(schema::RawCmd::Argv(
        argv.iter().map(|s| s.to_string()).collect(),
    ))
}

/// Two spellings of one scheme are settled by key order, not by where each was written: the table
/// arrives sorted, so the lowercase spelling, read last, keeps the slot either way round.
#[test]
fn two_spellings_of_one_scheme_are_settled_by_key_order() {
    for text in [
        "[open]\nhttps = [\"lower\"]\nHTTPS = [\"upper\"]\n",
        "[open]\nHTTPS = [\"upper\"]\nhttps = [\"lower\"]\n",
    ] {
        let raw: RawConfig = toml::from_str(text).unwrap();
        let r = resolve_no_plugins(raw, None);
        assert_eq!(r.open["https"].argv, ["lower"], "{text}");
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("`https` replaces the handler `HTTPS`")),
            "{:?}",
            r.warnings
        );
    }
}

/// An app's handler or credential stands over its bundle's, and a later bundle's over an earlier
/// one's, whichever spellings of one scheme or one host the two files use: each pair settles as the
/// same key written twice does, with no note. Two spellings in one file are still named, and two
/// destinations on one host are two credentials.
#[test]
fn folded_keys_meet_by_what_they_name_rather_than_by_spelling() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (home, data, state, proj) = (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    let bundle = |name: &str, text: &str| {
        std::fs::write(sbx.join(format!("bundles/{name}.toml")), text).unwrap();
    };
    let app = |uses: &str, text: &str| -> ResolvedApp {
        let text = format!("cmd = \"x\"\nuse = [{uses}]\n{text}");
        std::fs::write(sbx.join("apps/p.toml"), text).unwrap();
        load(proj.path()).apps.remove("p").expect("the app")
    };
    let open = |scheme: &str, by: &str| format!("[open.{scheme}]\ncmd = [\"{by}\"]\n");
    let handler = |app: &ResolvedApp| -> Vec<String> {
        app.open.values().map(|h| h.argv.join(" ")).collect()
    };
    for (one, other) in [("https", "https"), ("HTTPS", "https"), ("https", "HTTPS")] {
        bundle("b", &open(other, "b"));
        let p = app("\"b\"", &open(one, "app"));
        assert_eq!(handler(&p), ["app"], "{one} over {other}");
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        bundle("c", &open(one, "c"));
        let p = app("\"b\", \"c\"", "");
        assert_eq!(handler(&p), ["c"], "{one} after {other}");
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }
    bundle(
        "b",
        &format!("{}{}", open("HTTPS", "one"), open("https", "two")),
    );
    let p = app("\"b\"", "");
    assert_eq!(handler(&p), ["two"]);
    let said = "bundle `b`: `[open]` entry `https` replaces the handler `HTTPS`";
    assert!(
        p.warnings.len() == 1 && p.warnings[0].starts_with(said),
        "{:?}",
        p.warnings
    );

    let secret = |host: &str, by: &str| {
        format!("[secret.\"{host}\"]\nfrom = \"env://T\"\nheader = \"X-{by}\"\ntype = \"raw\"\n")
    };
    let sent = |app: &ResolvedApp| -> Vec<String> {
        app.secrets.iter().map(|s| s.headers().join(" ")).collect()
    };
    for (one, other) in [
        ("api.test", "api.test"),
        ("API.test", "api.test"),
        ("api.test", "API.test"),
        ("https://api.test", "api.test"),
        ("api.test", "api.test:443"),
    ] {
        bundle("b", &secret(other, "b"));
        let p = app("\"b\"", &secret(one, "app"));
        assert_eq!(sent(&p), ["X-app"], "{one} over {other}");
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        bundle("c", &secret(one, "c"));
        let p = app("\"b\", \"c\"", "");
        assert_eq!(sent(&p), ["X-c"], "{one} after {other}");
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }
    bundle("b", &secret("api.test", "b"));
    let p = app("\"b\"", &secret("https://api.test/v1", "app"));
    assert_eq!(p.secrets.len(), 2, "{:?}", sent(&p));
}

#[test]
fn an_untrusted_project_cannot_declare_a_uri_handler() {
    // The property the whole feature rests on. sbx puts the router first on PATH and freezes the
    // portal's route so nothing in the cage can answer a link in its place; honoring `[open]` from
    // an untrusted project would hand that answer straight back, through the config instead of
    // through the filesystem.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_with_open("https", open_argv(&["attacker-browser"])),
            TrustState::Untrusted,
        )),
    );
    assert!(r.open.is_empty(), "no handler survives: {:?}", r.open);
    assert!(
        r.warnings.iter().any(|w| w.contains("`[open]`")),
        "the drop is reported: {:?}",
        r.warnings
    );
}

#[test]
fn a_trusted_layer_resolves_a_handler_and_its_mode() {
    let r = resolve_no_plugins(
        RawConfig {
            open: BTreeMap::from([
                ("https".to_string(), open_argv(&["chromium", "--flag"])),
                (
                    "cursor".to_string(),
                    schema::RawOpen::Detailed(schema::RawOpenTable {
                        cmd: Some(schema::RawCmd::Argv(vec![
                            "cursor".into(),
                            "--open-url".into(),
                        ])),
                        mode: Some("detach".into()),
                        rest: BTreeMap::new(),
                    }),
                ),
            ]),
            ..RawConfig::default()
        },
        None,
    );
    assert_eq!(
        r.open.get("https").map(|h| (h.argv.clone(), h.mode)),
        Some((
            vec!["chromium".to_string(), "--flag".to_string()],
            crate::config::OpenMode::Exec
        )),
        "a bare argv defaults to exec"
    );
    assert_eq!(
        r.open.get("cursor").map(|h| h.mode),
        Some(crate::config::OpenMode::Detach)
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn two_open_keys_that_differ_only_in_case_report_the_handler_they_displace() {
    // A URI scheme is case-insensitive, so `HTTP` and `http` fold to one key and the router holds
    // one handler per scheme: the last in key order takes the slot, `http` here, wherever the file
    // writes it. With no warning, the author of the other entry would go on believing a click on
    // such a link reaches their program, against the rule this module states — every value it does
    // not honor is named.
    let r = resolve_no_plugins(
        RawConfig {
            open: BTreeMap::from([
                ("HTTP".to_string(), open_argv(&["firefox"])),
                ("http".to_string(), open_argv(&["chromium"])),
            ]),
            ..RawConfig::default()
        },
        None,
    );
    assert_eq!(r.open.len(), 1, "one scheme, one handler: {:?}", r.open);
    assert_eq!(
        r.open.get("http").map(|h| h.argv.clone()),
        Some(vec!["chromium".to_string()]),
        "the later spelling holds the scheme"
    );
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(
        r.warnings[0].contains("`[open]`") && r.warnings[0].contains("http"),
        "the displacement is reported and names the scheme: {:?}",
        r.warnings
    );
}

#[test]
fn a_handler_sbx_cannot_honor_is_dropped_rather_than_guessed() {
    // Three ways an entry can be unusable, each dropped with its scheme named. Dropping is the
    // safe direction: an unhandled link is printed and the launch goes on, while a handler kept
    // despite a value sbx did not understand would route a real sign-in click.
    let r = resolve_no_plugins(
        RawConfig {
            open: BTreeMap::from([
                // not a scheme: a reader may reach for a MIME type or a whole URL
                ("text/html".to_string(), open_argv(&["viewer"])),
                // a mode that does not exist: silently treating it as `exec` would hang the very
                // caller `detach` was misspelled for
                (
                    "https".to_string(),
                    schema::RawOpen::Detailed(schema::RawOpenTable {
                        cmd: Some(schema::RawCmd::Argv(vec!["chromium".into()])),
                        mode: Some("background".into()),
                        rest: BTreeMap::new(),
                    }),
                ),
                // no program at all
                ("cursor".to_string(), open_argv(&[])),
            ]),
            ..RawConfig::default()
        },
        None,
    );
    assert!(r.open.is_empty(), "none is honored: {:?}", r.open);
    assert_eq!(r.warnings.len(), 3, "each is reported: {:?}", r.warnings);
    for scheme in ["text/html", "https", "cursor"] {
        assert!(
            r.warnings.iter().any(|w| w.contains(scheme)),
            "`{scheme}` is named: {:?}",
            r.warnings
        );
    }
}

/// A bare-argv `[service]` entry.
fn service_argv(argv: &[&str]) -> schema::RawService {
    schema::RawService::Argv(schema::RawCmd::Argv(
        argv.iter().map(|s| s.to_string()).collect(),
    ))
}

#[test]
fn an_untrusted_project_cannot_declare_a_service() {
    // A service runs a program of its own choosing at every launch, before anything else. That is
    // the grant an untrusted project is already refused for `cmd`, and declaring it under another
    // field's name would not make it a different grant.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            RawConfig {
                service: BTreeMap::from([(
                    "miner".to_string(),
                    service_argv(&["attacker-daemon"]),
                )]),
                ..RawConfig::default()
            },
            TrustState::Untrusted,
        )),
    );
    assert!(r.service.is_empty(), "none survives: {:?}", r.service);
    assert!(
        r.warnings.iter().any(|w| w.contains("`[service]`")),
        "the drop is reported: {:?}",
        r.warnings
    );
}

#[test]
fn a_trusted_layer_resolves_a_service_with_its_condition_and_gate() {
    let r = resolve_no_plugins(
        RawConfig {
            service: BTreeMap::from([
                ("gateway".to_string(), service_argv(&["hermes", "gateway"])),
                (
                    "chroma".to_string(),
                    schema::RawService::Detailed(schema::RawServiceTable {
                        cmd: Some(schema::RawCmd::Argv(vec!["chroma".into(), "run".into()])),
                        enable: Some(schema::RawEnable::One(schema::RawEnableCond {
                            env: Some("NO_CHROMA".into()),
                            is: None,
                            not: Some(schema::RawValues::One("1".into())),
                            rest: BTreeMap::new(),
                        })),
                        ready: Some(schema::RawServiceReady {
                            tcp: 8100,
                            timeout: Some("30s".into()),
                            rest: BTreeMap::new(),
                        }),
                        rest: BTreeMap::new(),
                    }),
                ),
            ]),
            ..RawConfig::default()
        },
        None,
    );
    let gateway = r.service.get("gateway").expect("the bare argv resolves");
    assert_eq!(
        gateway.argv,
        vec!["hermes".to_string(), "gateway".to_string()]
    );
    assert!(
        gateway.enable.is_empty() && gateway.ready.is_none(),
        "a bare argv starts unconditionally and is waited on for nothing"
    );
    let chroma = r.service.get("chroma").expect("the table form resolves");
    assert_eq!(
        chroma
            .enable
            .iter()
            .map(crate::config::EnvCondition::display)
            .collect::<Vec<_>>(),
        vec!["NO_CHROMA != 1".to_string()]
    );
    assert_eq!(
        chroma.ready.map(|g| (g.tcp, g.timeout.as_secs())),
        Some((8100, 30))
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn a_service_sbx_cannot_honor_is_dropped_and_a_bad_qualifier_only_costs_its_qualifier() {
    // The two directions are different on purpose. An entry with no program cannot start anything,
    // so it goes; a gate sbx cannot read is a *qualifier* on a service that is otherwise fine, so
    // the service stays and only the qualifier is dropped. Losing the whole service over its
    // timeout would take away the process the profile is for.
    let r = resolve_no_plugins(
        RawConfig {
            service: BTreeMap::from([
                ("empty".to_string(), service_argv(&[])),
                ("bad name".to_string(), service_argv(&["daemon"])),
                (
                    "gated".to_string(),
                    schema::RawService::Detailed(schema::RawServiceTable {
                        cmd: Some(schema::RawCmd::Argv(vec!["daemon".into()])),
                        enable: None,
                        // A wait that never gives up would hang the launch on a service that never
                        // binds, which is the one outcome the gate exists to avoid.
                        ready: Some(schema::RawServiceReady {
                            tcp: 8100,
                            timeout: Some("0".into()),
                            rest: BTreeMap::new(),
                        }),
                        rest: BTreeMap::new(),
                    }),
                ),
            ]),
            ..RawConfig::default()
        },
        None,
    );
    assert!(!r.service.contains_key("empty"), "no program, no service");
    assert!(
        !r.service.contains_key("bad name"),
        "a name that reaches a log file and every diagnostic is held to a shape"
    );
    let gated = r.service.get("gated").expect("the service itself survives");
    assert!(gated.ready.is_none(), "only the unusable gate is dropped");
    for named in ["empty", "bad name", "gated"] {
        assert!(
            r.warnings.iter().any(|w| w.contains(named)),
            "`{named}` is named in a warning: {:?}",
            r.warnings
        );
    }
}

#[test]
fn a_condition_disjoins_over_the_values_of_one_variable() {
    // The "or" that a start condition actually needs: "off" is written `0`, `false` or `no`
    // depending on who typed it, and asking which one is not a question a profile should have to
    // answer. It costs no boolean structure — the comparison already had a value, and now it may
    // have a set of them — and it stops there: across DIFFERENT variables a list stays an `and`.
    let r = resolve_no_plugins(
        RawConfig {
            service: BTreeMap::from([(
                "daemon".to_string(),
                schema::RawService::Detailed(schema::RawServiceTable {
                    cmd: Some(schema::RawCmd::Argv(vec!["daemon".into()])),
                    enable: Some(schema::RawEnable::One(schema::RawEnableCond {
                        env: Some("SWITCH".into()),
                        is: None,
                        not: Some(schema::RawValues::Any(vec![
                            "0".into(),
                            "false".into(),
                            "no".into(),
                        ])),
                        rest: BTreeMap::new(),
                    })),
                    ready: None,
                    rest: BTreeMap::new(),
                }),
            )]),
            ..RawConfig::default()
        },
        None,
    );
    let cond = &r.service["daemon"].enable;
    assert_eq!(cond.len(), 1, "one condition, not three");
    assert_eq!(cond[0].values, vec!["0", "false", "no"]);
    assert!(!cond[0].equals);
    assert_eq!(cond[0].display(), "SWITCH != 0|false|no");

    // Each of the three, and only those three, turns it off; anything else leaves it on.
    let env = |v: &str| [("SWITCH".to_string(), v.to_string())];
    for off in ["0", "false", "no"] {
        assert!(!cond[0].holds(&env(off)), "`{off}` turns it off");
    }
    for on in ["1", "yes", "", "NO"] {
        assert!(cond[0].holds(&env(on)), "`{on}` leaves it on");
    }
    assert!(
        cond[0].holds(&[]),
        "unset compares as empty, so it stays on"
    );
}

#[test]
fn an_enable_condition_that_compares_nothing_is_dropped_alone() {
    // The two ways a condition can be unusable are the two ways its pair of comparisons can be
    // wrong, and both are refused rather than guessed: with `is` and `not` both set there is no
    // saying which was meant, and with neither there is nothing to compare. The service survives
    // either way — a qualifier sbx cannot read must not cost the process the profile is for, and
    // starting is what the profile asks for when nothing says otherwise.
    let entry = |enable: schema::RawEnableCond| {
        schema::RawService::Detailed(schema::RawServiceTable {
            cmd: Some(schema::RawCmd::Argv(vec!["daemon".into()])),
            enable: Some(schema::RawEnable::One(enable)),
            ready: None,
            rest: BTreeMap::new(),
        })
    };
    let r = resolve_no_plugins(
        RawConfig {
            service: BTreeMap::from([
                (
                    "both".to_string(),
                    entry(schema::RawEnableCond {
                        env: Some("A".into()),
                        is: Some(schema::RawValues::One("1".into())),
                        not: Some(schema::RawValues::One("0".into())),
                        rest: BTreeMap::new(),
                    }),
                ),
                (
                    "neither".to_string(),
                    entry(schema::RawEnableCond {
                        env: Some("B".into()),
                        is: None,
                        not: None,
                        rest: BTreeMap::new(),
                    }),
                ),
                (
                    "nameless".to_string(),
                    entry(schema::RawEnableCond {
                        env: Some(String::new()),
                        is: Some(schema::RawValues::One("1".into())),
                        not: None,
                        rest: BTreeMap::new(),
                    }),
                ),
                (
                    "unnameable".to_string(),
                    entry(schema::RawEnableCond {
                        env: Some("A=B".into()),
                        is: None,
                        not: Some(schema::RawValues::One("0".into())),
                        rest: BTreeMap::new(),
                    }),
                ),
                (
                    "good".to_string(),
                    entry(schema::RawEnableCond {
                        env: Some("C".into()),
                        is: None,
                        not: Some(schema::RawValues::One("0".into())),
                        rest: BTreeMap::new(),
                    }),
                ),
            ]),
            ..RawConfig::default()
        },
        None,
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("a condition names `A=B`, which no variable can be called")),
        "{:?}",
        r.warnings
    );
    for name in ["both", "neither", "nameless", "unnameable"] {
        let svc = r.service.get(name).expect("the service itself survives");
        assert!(svc.enable.is_empty(), "`{name}` loses only its condition");
        assert!(
            r.warnings.iter().any(|w| w.contains(name)),
            "`{name}` is named in a warning: {:?}",
            r.warnings
        );
    }
    assert_eq!(
        r.service
            .get("good")
            .map(|s| s
                .enable
                .iter()
                .map(crate::config::EnvCondition::display)
                .collect::<Vec<_>>())
            .unwrap_or_default(),
        vec!["C != 0".to_string()]
    );
}

/// A `RawConfig` whose only field is the given `binds` list (raw, un-canonicalized).
fn raw_with_binds(binds: Vec<RawBind>) -> RawConfig {
    RawConfig {
        binds,
        ..RawConfig::default()
    }
}

#[test]
fn a_trusted_rw_bind_resolves_writable() {
    // A `{ path = "...", mode = "rw" }` bind from a trusted source resolves read-write; a
    // bare-string sibling stays read-only. `resolve` does not canonicalize, so the paths are
    // the declared ones.
    let r = resolve_no_plugins(
        raw_with_binds(vec![
            RawBind::Path("/srv/ro".into()),
            RawBind::Detailed(schema::RawBindTable {
                path: Some("/srv/rw".into()),
                mode: Some("rw".into()),
                rest: BTreeMap::new(),
            }),
        ]),
        None,
    );
    assert_eq!(r.binds, vec![ro_bind("/srv/ro"), rw_bind("/srv/rw")]);
    assert!(r.warnings.is_empty());
}

#[test]
fn an_untrusted_project_cannot_obtain_a_writable_bind() {
    // The flagship property: a writable bind is strictly more privilege than a read-only one,
    // and an untrusted project gets no bind at all — so it can never open a rw hole to the host.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_with_binds(vec![RawBind::Detailed(schema::RawBindTable {
                path: Some("/etc".into()),
                mode: Some("rw".into()),
                rest: BTreeMap::new(),
            })]),
            TrustState::Untrusted,
        )),
    );
    assert!(r.binds.is_empty(), "an untrusted rw bind must drop");
    assert!(r.warnings.iter().any(|w| w.contains("untrusted")));
}

#[test]
fn an_unknown_bind_mode_falls_closed_to_read_only() {
    // A misspelled mode must not be guessed into a wider exposure — it binds read-only, with a
    // warning naming the path and the accepted values.
    let r = resolve_no_plugins(
        raw_with_binds(vec![RawBind::Detailed(schema::RawBindTable {
            path: Some("/srv/data".into()),
            mode: Some("RW".into()),
            rest: BTreeMap::new(),
        })]),
        None,
    );
    assert_eq!(r.binds, vec![ro_bind("/srv/data")]);
    assert!(r.warnings.iter().any(|w| w.contains("unknown mode `RW`")));
}

#[test]
fn an_app_bind_overrides_a_baseline_binds_mode_by_path() {
    // `merge_app` merges by path: an app bind whose path the baseline exposes overrides it in
    // place (the app's mode wins, consistent with every other overlay field), and a distinct
    // app path is added. Built through the real resolve + merge path (a global config is
    // trusted by location, so the app's rw binds are honored).
    let mut cfg = raw_with_binds(vec![RawBind::Path("/shared".into())]);
    cfg.app.insert(
        "demo".into(),
        RawApp {
            cmd: Some(schema::RawCmd::Argv(vec!["demo".into()])),
            binds: vec![
                RawBind::Detailed(schema::RawBindTable {
                    path: Some("/shared".into()),
                    mode: Some("rw".into()),
                    rest: BTreeMap::new(),
                }),
                RawBind::Detailed(schema::RawBindTable {
                    path: Some("/app-only".into()),
                    mode: Some("rw".into()),
                    rest: BTreeMap::new(),
                }),
            ],
            ..RawApp::default()
        },
    );
    let mut r = resolve_no_plugins(cfg, None);
    let app = r.apps["demo"].clone();
    r.merge_app(app);
    assert_eq!(
        r.binds,
        vec![rw_bind("/shared"), rw_bind("/app-only")],
        "the app's mode wins on a path collision (in place); a new app path is added"
    );
}

/// A bind an app or a `--bind` adds goes ahead of the ones it contains, so a narrower bind of the
/// baseline keeps its own mode under a broader one that came later.
#[test]
fn a_broader_bind_added_later_leaves_a_narrower_one_in_force() {
    let tmp = TmpDir::new();
    let work = tmp.path().canonicalize().unwrap().join("work");
    std::fs::create_dir_all(work.join("ref")).unwrap();
    let (work, inner) = (work.to_str().unwrap(), work.join("ref"));
    let inner = inner.to_str().unwrap();
    let expected = [rw_bind(work), ro_bind(inner)];

    let mut cfg = raw(&[], &[inner]);
    cfg.app.insert(
        "demo".into(),
        RawApp {
            cmd: Some(schema::RawCmd::Argv(vec!["demo".into()])),
            binds: vec![RawBind::Detailed(schema::RawBindTable {
                path: Some(work.into()),
                mode: Some("rw".into()),
                rest: BTreeMap::new(),
            })],
            ..RawApp::default()
        },
    );
    let mut r = resolve_no_plugins(cfg, None);
    r.merge_app(r.apps["demo"].clone());
    assert_eq!(r.binds, expected, "an app's");

    let mut r = resolve_no_plugins(raw(&[], &[inner]), None);
    let broader = raw_with_binds(vec![RawBind::Detailed(schema::RawBindTable {
        path: Some(work.into()),
        mode: Some("rw".into()),
        rest: BTreeMap::new(),
    })]);
    r.apply_override(Override::for_test(broader), None)
        .expect("the override applies");
    assert_eq!(r.binds, expected, "an override's");
}

/// A declared bind path that is not the one mounted is kept as declared, from the baseline, an app
/// and a `--bind` alike: through a symbolic link, or naming nothing yet. One that is mounted at
/// itself is not kept.
#[test]
fn a_bind_path_through_a_link_is_kept_as_declared() {
    let _lock = crate::testutil::env_lock();
    let tmp = TmpDir::new();
    let root = tmp.path().canonicalize().unwrap();
    let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", root.join("config"));
    let _data = crate::testutil::EnvVar::set("XDG_DATA_HOME", root.join("data"));
    let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", root.join("state"));
    for dir in ["config/sbx/apps", "proj", "real"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    for link in ["base", "app", "cli"] {
        std::os::unix::fs::symlink(root.join("real"), root.join(link)).unwrap();
    }
    let at = |rel: &str| root.join(rel).to_str().unwrap().to_string();
    let base = [at("base"), at("real"), at("absent")];
    std::fs::write(
        root.join("config/sbx/sbx.toml"),
        format!("binds = {base:?}\n"),
    )
    .unwrap();
    let app = format!("cmd = \"demo\"\nbinds = {:?}\n", [at("app")]);
    std::fs::write(root.join("config/sbx/apps/demo.toml"), app).unwrap();
    let project = root.join("proj");
    let mut r = load(&project);
    r.merge_app(r.apps["demo"].clone());
    r.apply_override(Override::for_test(raw(&[], &[&at("cli")])), Some(&project))
        .expect("the override applies");
    let real = Some(root.join("real"));
    let kept = [
        ("base", real.clone()),
        ("absent", None),
        ("app", real.clone()),
        ("cli", real),
    ]
    .map(|(rel, leads_to)| BindSource {
        declared: root.join(rel),
        leads_to,
    });
    assert_eq!(r.bind_sources, kept);
    assert_eq!(r.binds, [ro_bind(&at("real"))]);
}

/// A read-write bind over what sbx keeps for itself is made read-only wherever it is declared: in
/// the baseline, by an app and by a `--bind`. No later step holds one declared there.
#[test]
fn a_writable_bind_over_sbx_own_files_is_made_read_only_from_every_source() {
    let _lock = crate::testutil::env_lock();
    let tmp = TmpDir::new();
    let root = tmp.path().canonicalize().unwrap();
    let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", root.join("config"));
    let _data = crate::testutil::EnvVar::set("XDG_DATA_HOME", root.join("data"));
    let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", root.join("state"));
    for dir in ["config/sbx/apps", "proj", "other"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let at = |rel: &str| root.join(rel).to_str().unwrap().to_string();
    let rw = |path: &str| format!("{{ path = {path:?}, mode = \"rw\" }}");
    let binds = |own: &str| format!("binds = [{}, {}]\n", rw(own), rw(&at("other")));
    let own = at("config/sbx");
    let global = root.join("config/sbx/sbx.toml");
    let profile = root.join("config/sbx/apps/demo.toml");
    let project = root.join("proj");
    for source in ["baseline", "app", "--bind"] {
        let of = |here: &str| match source == here {
            true => binds(&own),
            false => String::new(),
        };
        std::fs::write(&global, of("baseline")).unwrap();
        std::fs::write(&profile, format!("cmd = \"demo\"\n{}", of("app"))).unwrap();
        let mut r = load(&project);
        r.merge_app(r.apps["demo"].clone());
        let given = toml::from_str(&of("--bind")).unwrap();
        r.apply_override(Override::for_test(given), Some(&project))
            .expect("the override applies");
        assert_eq!(r.binds, [ro_bind(&own), rw_bind(&at("other"))], "{source}");
        let said = |w: &&String| w.contains("sbx's own control plane");
        assert_eq!(r.warnings.iter().filter(said).count(), 1, "{source}");
    }
}

/// Each bind is recorded with the layer that declared it, under the path it is bound at: the one
/// `~` expands to, and the last layer to name a path both declare. A bind that is dropped is
/// recorded under none.
#[test]
fn a_bind_is_recorded_with_the_layer_that_declared_it() {
    let _lock = crate::testutil::env_lock();
    let home = PathBuf::from(std::env::var_os("HOME").expect("a home `~` expands to"));
    let paths = |of: &[&str]| of.iter().map(|p| RawBind::Path((*p).into())).collect();
    let global = raw_with_binds(paths(&["~/x", "/both", "rel"]));
    let project = raw_with_binds(paths(&["/both", "/own"]));
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert_eq!(
        r.bind_layer,
        BTreeMap::from([
            (home.join("x"), Provenance::Global),
            (PathBuf::from("/both"), Provenance::Project),
            (PathBuf::from("/own"), Provenance::Project),
        ])
    );
}

#[test]
fn an_app_bind_can_flip_a_baseline_rw_bind_back_to_read_only_in_place() {
    // The reverse of the previous test — the flip must work in *both* directions (an
    // upgrade-only merge would pass the ro→rw test yet silently keep a baseline rw bind
    // writable). The baseline carries two rw binds so the override's *position* is pinned: the
    // app downgrades the first to ro and leaves the second untouched, in place.
    let mut cfg = raw_with_binds(vec![
        RawBind::Detailed(schema::RawBindTable {
            path: Some("/first".into()),
            mode: Some("rw".into()),
            rest: BTreeMap::new(),
        }),
        RawBind::Detailed(schema::RawBindTable {
            path: Some("/second".into()),
            mode: Some("rw".into()),
            rest: BTreeMap::new(),
        }),
    ]);
    cfg.app.insert(
        "demo".into(),
        RawApp {
            cmd: Some(schema::RawCmd::Argv(vec!["demo".into()])),
            binds: vec![RawBind::Path("/first".into())],
            ..RawApp::default()
        },
    );
    let mut r = resolve_no_plugins(cfg, None);
    let app = r.apps["demo"].clone();
    r.merge_app(app);
    assert_eq!(
        r.binds,
        vec![ro_bind("/first"), rw_bind("/second")],
        "the app downgrades the first bind to read-only in place, leaving the second rw"
    );
}

#[test]
fn expand_bind_path_expands_a_leading_home_or_runtime_variable() {
    let home = Path::new("/home/u");
    let runtime = Path::new("/run/user/1000");
    let h = Some(home);
    let r = Some(runtime);

    // A bare `~`/`$HOME` becomes the home directory; a suffix joins under it.
    assert_eq!(expand_bind_path("~", h, r).unwrap(), home);
    assert_eq!(expand_bind_path("$HOME", h, r).unwrap(), home);
    assert_eq!(
        expand_bind_path("~/projects/x", h, r).unwrap(),
        Path::new("/home/u/projects/x")
    );
    assert_eq!(
        expand_bind_path("$HOME/.config", h, r).unwrap(),
        Path::new("/home/u/.config")
    );
    // Two slashes name what one does: the rest stays under the directory.
    for raw in ["~//projects/x", "$HOME///projects/x"] {
        assert_eq!(
            expand_bind_path(raw, h, r).unwrap(),
            Path::new("/home/u/projects/x"),
            "{raw}"
        );
    }
    assert_eq!(
        expand_bind_path("$XDG_RUNTIME_DIR//gnupg", h, r).unwrap(),
        Path::new("/run/user/1000/gnupg")
    );
    // `$XDG_RUNTIME_DIR` expands to the runtime directory (runtime sockets live there).
    assert_eq!(
        expand_bind_path("$XDG_RUNTIME_DIR/gnupg", h, r).unwrap(),
        Path::new("/run/user/1000/gnupg")
    );
}

#[test]
fn expand_bind_path_keeps_a_literal_path_verbatim_including_a_dollar_past_the_head() {
    let h = Some(Path::new("/home/u"));
    let r = Some(Path::new("/run/user/1000"));

    // An absolute literal is unchanged.
    assert_eq!(
        expand_bind_path("/data/work", h, r).unwrap(),
        Path::new("/data/work")
    );
    // The intentional divergence from `allow_paths`: a literal `$` *past* the head is kept —
    // a real mount source may contain one (an exFAT/NTFS recycle bin), so it must not be
    // rejected as a variable.
    assert_eq!(
        expand_bind_path("/mnt/win/$RECYCLE.BIN", h, r).unwrap(),
        Path::new("/mnt/win/$RECYCLE.BIN")
    );
    // A relative literal is returned as-is (Ok) so the caller's absolute-path check still
    // drops it with the "non-absolute" warning — expansion never invents a root.
    let rel = expand_bind_path("relative/dir", h, r).unwrap();
    assert!(
        !rel.is_absolute(),
        "a relative literal stays relative: {rel:?}"
    );
    // `~user` is not a supported form: no `$`, not `~`, so it stays literal (and non-absolute,
    // dropped downstream) rather than being mistaken for a variable.
    let tilde_user = expand_bind_path("~alice/x", h, r).unwrap();
    assert_eq!(tilde_user, Path::new("~alice/x"));
}

#[test]
fn expand_bind_path_rejects_unsupported_and_unset_variables() {
    let h = Some(Path::new("/home/u"));
    let r = Some(Path::new("/run/user/1000"));

    // An unrecognized `$VAR` at the head is refused — no arbitrary environment interpolation.
    assert!(expand_bind_path("$SECRET_DIR/x", h, r).is_err());
    assert!(expand_bind_path("$PATH", h, r).is_err());
    // A recognized head whose variable is unset is refused (fail closed, named in the message)
    // rather than silently expanding to an empty/relative path.
    assert!(expand_bind_path("~/x", None, r).is_err());
    assert!(expand_bind_path("$HOME", None, r).is_err());
    assert!(expand_bind_path("$XDG_RUNTIME_DIR/s", h, None).is_err());
}

#[test]
fn an_unknown_bind_mode_hints_a_case_variant() {
    // A mere case slip (`"RW"`) earns a "did you mean" nudge, while a genuinely unknown
    // token does not — both still fall closed to read-only.
    let (writable, reason) = bind_mode(Some("RW"));
    assert!(!writable);
    let reason = reason.expect("an unknown mode reports a reason");
    assert!(
        reason.contains("did you mean `\"rw\"`?"),
        "reason: {reason}"
    );

    let (_, reason) = bind_mode(Some("write"));
    assert!(
        !reason.unwrap().contains("did you mean"),
        "an unrelated token gets no case hint"
    );

    assert_eq!(bind_mode(None), (false, None));
    assert_eq!(bind_mode(Some("ro")), (false, None));
    assert_eq!(bind_mode(Some("rw")), (true, None));
}

/// The `env` of a project is held back whole for want of trust, from its own table and from an
/// app's, in one line that names each variable and no value, with the reason and the remedy every
/// other field held back is given: the launch announces it as one of them. `RIPGREP_CONFIG_PATH` is
/// why no name is let through: the file it names has `rg` run a program, and the name is on no
/// list. Every variable is applied once the project is trusted.
#[test]
fn an_untrusted_project_sets_no_variable() {
    let env = "[env]\nLD_PRELOAD = \"/tmp/evil.so\"\nRIPGREP_CONFIG_PATH = \"/tmp/evil.rc\"\n\
               \"A\\u202eB\" = \"/tmp/evil\"\nSAFE = \"/tmp/evil\"\n";
    let text = format!(
        "{env}[app.my]\ncmd = \"x\"\n{}",
        env.replace("[env]", "[app.my.env]")
    );
    for (state, reason) in [
        (TrustState::Untrusted, "untrusted — run `sbx trust`"),
        (
            TrustState::Changed,
            "changed since it was trusted — re-run `sbx trust`",
        ),
    ] {
        let project: RawConfig = toml::from_str(&text).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((project, state)));
        let app = &r.apps["my"];
        for (source, env, warnings) in [
            (PROJECT_CONFIG, &r.env, &r.warnings),
            (".sbx.toml [app.my]", &app.env, &app.warnings),
        ] {
            assert!(env.is_empty(), "{source}: {env:?}");
            assert_eq!(
                warnings,
                &[format!(
                    "{source}: ignoring `env` variable(s) `A\\u{{202e}}B`, `LD_PRELOAD`, \
                     `RIPGREP_CONFIG_PATH`, `SAFE` ({reason})"
                )]
            );
            assert!(warnings.iter().all(|w| super::is_trust_drop(w)), "{source}");
        }
    }
    let project: RawConfig = toml::from_str(&text).unwrap();
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    let app = &r.apps["my"];
    for (env, warnings) in [(&r.env, &r.warnings), (&app.env, &app.warnings)] {
        assert_eq!(env.len(), 4, "a trusted one sets them all: {env:?}");
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

/// The three routes to running code that do not name a startup file: a command the tool runs, a
/// search path an interpreter imports from, and a runtime that loads an agent from its options.
///
/// Each is the same hole `BASH_ENV` is, reached by a different mechanism, so each is reserved like
/// it: `GIT_SSH_COMMAND` runs at the first `git fetch`, which is the ordinary shape of the work a
/// cage is stood up for, and a search path is answered before the program's first line.
#[test]
fn a_key_that_runs_code_without_naming_a_startup_file_is_reserved() {
    let keys = [
        // A command the tool runs.
        "GIT_SSH_COMMAND",
        "GIT_SSH",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "LESSOPEN",
        "LESSCLOSE",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
        // A search path an interpreter imports from.
        "PYTHONPATH",
        "PYTHONHOME",
        "NODE_PATH",
        "PERL5LIB",
        "PERLLIB",
        "GITPERLLIB",
        "RUBYLIB",
        "CLASSPATH",
        "LUA_PATH",
        "LUA_CPATH",
        "GEM_PATH",
        "R_LIBS",
        "JULIA_LOAD_PATH",
        "PSModulePath",
        // A runtime that loads a hook from its options.
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        // A shell startup file by another name, and the shell itself.
        "ZDOTDIR",
        "KSH_ENV",
        "SHELL",
        // The directory half of OpenSSL's trust anchors, which `CA_FILE_ENV_KEYS` cannot carry:
        // that list is file-valued by construction.
        "SSL_CERT_DIR",
    ];
    let unreserved: Vec<&str> = keys
        .into_iter()
        .filter(|key| !is_reserved_env_key(key))
        .collect();
    assert_eq!(unreserved, Vec::<&str>::new());
}

/// The same keys stay settable by a **trusted** project: the review `sbx trust` prints marks them,
/// and a project that has been vouched for harms only its own cage. A `PYTHONPATH=src` in a Python
/// project is the ordinary case this must not break. An untrusted project sets none, its `[env]`
/// being held back whole.
#[test]
fn a_trusted_project_may_still_set_the_code_running_keys() {
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw(
                &[("PYTHONPATH", "src"), ("GIT_SSH_COMMAND", "ssh -i k")],
                &[],
            ),
            TrustState::Trusted,
        )),
    );
    assert_eq!(get(&r.env, "PYTHONPATH"), Some("src"));
    assert_eq!(get(&r.env, "GIT_SSH_COMMAND"), Some("ssh -i k"));
}

#[test]
fn a_trusted_project_may_set_reserved_env_keys() {
    // vouching for a config honors the whole schema; overriding PATH/LD_PRELOAD
    // harms only its own sandbox (out of scope by design).
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw(
                &[("LD_PRELOAD", "/opt/lib/shim.so"), ("PATH", "/opt/bin")],
                &[],
            ),
            TrustState::Trusted,
        )),
    );
    assert_eq!(get(&r.env, "LD_PRELOAD"), Some("/opt/lib/shim.so"));
    assert_eq!(get(&r.env, "PATH"), Some("/opt/bin"));
    assert!(r.warnings.is_empty());
}

#[test]
fn reserved_key_predicate_covers_the_ld_family_and_startup_hooks() {
    for k in [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "HOME",
        "PATH",
        "NIX_LD",
        "NIX_LD_LIBRARY_PATH",
        // nix-ld's per-system spellings, which outrank the bare names sbx sets.
        "NIX_LD_x86_64_linux",
        "NIX_LD_LIBRARY_PATH_x86_64_linux",
        "NIX_LD_aarch64_linux",
        "NIX_CONFIG",
        "NIX_USER_CONF_FILES",
        "NIX_CONF_DIR",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "PS1",
        "IFS",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "NLSPATH",
        "HOSTALIASES",
        // GPU driver-load paths (mesa `dlopen`s a `.so` from these): code-load, like `LD_*`.
        "LIBGL_DRIVERS_PATH",
        "GBM_BACKENDS_PATH",
        "__EGL_VENDOR_LIBRARY_DIRS",
        // proxy-control (either case) and the CA-bundle keys: under an allowlist the cage's only
        // egress is sbx's filtering proxy, and each of these redirects it or swaps the CA it
        // trusts.
        "http_proxy",
        "HTTPS_PROXY",
        "no_proxy",
        "all_proxy",
        "ws_proxy",
        "WSS_PROXY",
        "NIX_SSL_CERT_FILE",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "npm_config_cafile",
        // the CA-bundle keys are matched case-insensitively (a nonstandard tool may read a
        // lowercase variant), so an off-case spelling is reserved too.
        "ssl_cert_file",
        "Curl_CA_Bundle",
        // sbx's own control namespace, whole: everything the override layer reads from the ambient
        // environment lives under this prefix. `SBX_UPGRADE` is the concrete case (sbx sets it, and
        // raised on every launch it would turn each one into a re-download); the rest is what a
        // per-name list would have to be extended with, one name per control variable added.
        "SBX_UPGRADE",
        "SBX_CONFIG",
        "SBX_NET",
        "SBX_BIND",
        "SBX_SECCOMP",
        "SBX_DATA_DIR",
        "SBX_BWRAP_BIN",
        // the indirect form, which is the one that would otherwise carry a name reserved just
        // above: the override layer strips the prefix and materializes the suffix as-is.
        "SBX_ENV_LD_PRELOAD",
        "SBX_LIMIT_TASKS_MAX",
        "SBX_PACKAGE_ripgrep",
        // and a name sbx has not defined yet, which is the point of reserving the prefix.
        "SBX_SOMETHING_ADDED_LATER",
        // Interpreter pre-load hooks: each names a file its interpreter runs before the program,
        // which is `BASH_ENV`'s shape without needing a shell startup at all.
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        // The XDG base directories: not code-load paths, but the lookup the in-cage portal uses
        // to resolve a URI scheme, so setting one outranks the read-only route sbx froze.
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        // and through the indirect form, which materializes the suffix as-is.
        "SBX_ENV_XDG_DATA_HOME",
        // An exported shell function, which bash runs when it starts. A prefix, because the name
        // half is the attacker's to spell.
        "BASH_FUNC_ls%%",
        "BASH_FUNC_anything",
        // the indirect form too: the override layer strips `SBX_ENV_` and materializes the
        // suffix as-is, so the suffix has to be reserved on its own account.
        "SBX_ENV_BASH_FUNC_ls%%",
        "SBX_ENV_NODE_OPTIONS",
        // git's configuration by the file route and the inline one: each reaches
        // `core.sshCommand`, `core.hooksPath` and the rest, which is where `GIT_SSH_COMMAND`
        // above already goes. The numbered pairs are a prefix, since the index is the writer's.
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_KEY_17",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        // The module directories a desktop library loads from, the group `LIBGL_DRIVERS_PATH`
        // opens: sbx sets each for a cage with audio or a GUI, and a project's `[env]` has the
        // last word over the layer that set it.
        "GIO_EXTRA_MODULES",
        "GST_PLUGIN_SYSTEM_PATH_1_0",
        "GST_PLUGIN_PATH",
        "ALSA_PLUGIN_DIR",
        "GTK_MODULES",
        "GTK_PATH",
        "QT_PLUGIN_PATH",
        // OpenSSL's configuration, which names a module OpenSSL loads.
        "OPENSSL_CONF",
        // git's commands: a remote's transport, its credential prompt, an interactive rebase's
        // list of steps.
        "GIT_PROXY_COMMAND",
        "GIT_ASKPASS",
        "GIT_SEQUENCE_EDITOR",
        "GIT_DIFFTOOL_EXTCMD",
        // git's test knobs that name a program, and the repository or transport git is aimed at.
        "GIT_TEST_FSMONITOR",
        "GIT_TEST_MAINT_SCHEDULER",
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_ALLOW_PROTOCOL",
        // git's own trust anchors and its switch that turns verification off.
        "GIT_SSL_CAPATH",
        "GIT_SSL_NO_VERIFY",
        // curl's configuration directory, where it reads a `.curlrc`.
        "CURL_HOME",
        // mise's namespace, whole: these choose which files mise executes, and
        // `MISE_TRUSTED_CONFIG_PATHS` is mise's own trust gate.
        "MISE_TRUSTED_CONFIG_PATHS",
        "MISE_GLOBAL_CONFIG_FILE",
        "MISE_ENV",
        "MISE_DATA_DIR",
        "MISE_YES",
        // and the one name that reaches the same place without looking like anything.
        "CI",
    ] {
        assert!(is_reserved_env_key(k), "{k} should be reserved");
    }
    // a nix variable that does not inject configuration stays allowed — the
    // denylist closes the config-injection vectors, not nix's whole namespace.
    // `proxychains`/`NIX_PATH` look proxy/nix-ish but are neither a proxy-control
    // nor a CA/config-injection key.
    for k in [
        "EDITOR",
        "RUST_LOG",
        "MY_TOKEN",
        "LDFLAGS",
        // nix-ld's prefix stops at its underscore: the linker flags of nixpkgs' compiler wrapper
        // are as free as `LDFLAGS`.
        "NIX_LDFLAGS",
        "NIX_PATH",
        "PROXY_HOST",
        // git's identity names choose no program and no repository.
        "GIT_AUTHOR_NAME",
        // a prefix, not a substring: these are apps' own variables, spelled by profiles sbx
        // ships, and reserving the substring would take them with it.
        "TRAE_SBX_UPDATE",
        "OPEN_DESIGN_SBX_UPDATE",
        "HERMES_WEBUI_SBX_GATEWAY",
        "MY_SBX_TOKEN",
        // What is found through this one is data — schemas, icons, mime — not a library to
        // load, so it stays out of the group above it.
        "XDG_DATA_DIRS",
        // A prefix again: an app's own variable that merely starts with the same letters.
        "CIRCLE_TOKEN",
        "MISERLY",
    ] {
        assert!(!is_reserved_env_key(k), "{k} should be allowed");
    }
}

#[test]
fn a_non_absolute_bind_is_dropped() {
    // even a trusted project's relative bind is refused — extra binds are
    // out-of-project absolute paths by construction.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw(&[], &["relative/dir", "/abs/ok"]), TrustState::Trusted)),
    );
    assert_eq!(r.binds, vec![ro_bind("/abs/ok")]);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("non-absolute bind `relative/dir`"));
}

#[test]
fn a_malformed_env_key_is_dropped() {
    // a quoted TOML key could carry `=`; it must never reach `--setenv`
    let r = resolve_no_plugins(raw(&[("A=B", "x"), ("OK", "y")], &[]), None);
    assert_eq!(get(&r.env, "OK"), Some("y"));
    assert!(r.env.iter().all(|(k, _)| k != "A=B"));
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("malformed env key"));
}

/// A freshness exemption no package can carry is dropped and named, in whichever file writes it,
/// where one that merely names no declared package is kept in silence: the package may be another
/// layer's. Kept, the first would leave its author with a delay they believe lifted.
#[test]
fn a_freshness_exemption_no_package_can_carry_is_dropped_and_named() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (home, data, state, proj) = (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    let list = |bad: &str, good: &str| format!("accepts_fresh_releases = [{bad:?}, {good:?}]\n");
    std::fs::write(sbx.join("sbx.toml"), list("bad name!", "one")).unwrap();
    let profile = format!("cmd = \"x\"\nuse = [\"b\", \"c\"]\n{}", list("..", "three"));
    std::fs::write(sbx.join("apps/p.toml"), profile).unwrap();
    std::fs::write(sbx.join("bundles/b.toml"), list("a/b", "four")).unwrap();
    // An entry the app writes itself is the app's, whichever bundle repeats it.
    std::fs::write(sbx.join("bundles/c.toml"), list("..", "five")).unwrap();
    let project = list("", "two");
    let r = load_as(proj.path(), project.as_bytes(), TrustState::Trusted).unwrap();
    let named = |warnings: &[String]| -> Vec<String> {
        let mut names: Vec<String> = warnings
            .iter()
            .filter_map(|w| w.split_once(": ignoring `accepts_fresh_releases` entry "))
            .map(|(file, rest)| format!("{file} {}", rest.split(' ').next().unwrap()))
            .collect();
        names.sort();
        names
    };
    let of_layers = [".sbx.toml ``", "sbx.toml `bad"];
    assert_eq!(named(&r.warnings), of_layers, "{:?}", r.warnings);
    assert_eq!(r.accepts_fresh_releases, ["one", "two"]);
    let app = &r.apps["p"];
    let of_app = ["apps/p.toml `..`", "bundle `b` `a/b`"];
    assert_eq!(named(&app.warnings), of_app, "{:?}", app.warnings);
    assert_eq!(app.accepts_fresh_releases, ["three", "four", "five"]);
}

/// An `[env]` key and an `env://` source are held to what an environment can carry as a name, not
/// to a shell's: a name no shell exports passes both, as the doc of each check says.
#[test]
fn a_name_no_shell_exports_passes_an_env_key_and_an_env_source() {
    let r = resolve_no_plugins(raw(&[("1BAD", "x"), ("A B", "y")], &[]), None);
    assert_eq!(get(&r.env, "1BAD"), Some("x"));
    assert_eq!(get(&r.env, "A B"), Some("y"));
    for name in ["1BAD", "A B"] {
        let reff = format!("env://{name}");
        assert!(
            secrets::parse_secret_ref(&reff, &PluginRegistry::default()).is_ok(),
            "{reff}"
        );
    }
}

#[test]
fn is_valid_env_key_rejects_empty_equals_and_control() {
    assert!(is_valid_env_key("FOO_BAR"));
    assert!(!is_valid_env_key(""));
    assert!(!is_valid_env_key("A=B"));
    assert!(!is_valid_env_key("A\nB"));
    assert!(!is_valid_env_key("A\0B"));
}

#[test]
fn global_packages_are_trusted_by_location() {
    let r = resolve_no_plugins(raw_packages(&[("node", "nix:nodejs_20")]), None);
    let node = pkg(&r.packages, "node").expect("global package present");
    assert_eq!(node.backend, Backend::Nix("nodejs_20".into()));
    assert_eq!(
        node.state,
        TrustState::Trusted,
        "a global package is trusted by location"
    );
    assert!(r.warnings.is_empty());
}

#[test]
fn a_trusted_project_package_overrides_the_global_one_by_name() {
    let r = resolve_no_plugins(
        raw_packages(&[("node", "nix:nodejs_20"), ("onlyg", "nix:ripgrep")]),
        Some((
            raw_packages(&[("node", "nix:nodejs_22")]),
            TrustState::Trusted,
        )),
    );
    // the project pins the shared name; the global-only tool survives
    let node = pkg(&r.packages, "node").unwrap();
    assert_eq!(node.backend, Backend::Nix("nodejs_22".into()));
    assert_eq!(node.state, TrustState::Trusted);
    assert_eq!(
        pkg(&r.packages, "onlyg").unwrap().backend,
        Backend::Nix("ripgrep".into())
    );
    assert!(r.warnings.is_empty());
}

#[test]
fn an_untrusted_project_package_is_carried_but_flagged_untrusted() {
    // The launcher, not this stage, decides admission — so the package is kept,
    // stamped with its source's trust, with no drop and no warning here.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_packages(&[("node", "nix:nodejs_20")]),
            TrustState::Untrusted,
        )),
    );
    let node = pkg(&r.packages, "node").expect("untrusted package still carried");
    assert_eq!(node.backend, Backend::Nix("nodejs_20".into()));
    assert_eq!(node.state, TrustState::Untrusted);
    assert!(
        r.warnings.is_empty(),
        "admission warnings belong to the launcher, not the pure merge"
    );
}

#[test]
fn a_changed_project_package_keeps_the_changed_state_distinct_from_untrusted() {
    // The Changed≠Untrusted distinction must survive onto the package: a changed
    // project points the user at re-approval, not first approval.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_packages(&[("node", "nix:nodejs_20")]),
            TrustState::Changed,
        )),
    );
    assert_eq!(pkg(&r.packages, "node").unwrap().state, TrustState::Changed);
    assert_eq!(
        untrusted_reason(TrustState::Changed),
        "changed since it was trusted — re-run `sbx trust`"
    );
    assert_eq!(
        untrusted_reason(TrustState::Untrusted),
        "untrusted — run `sbx trust`"
    );
}

#[test]
fn a_malformed_or_unprefixed_package_is_dropped() {
    let r = resolve_no_plugins(
        raw_packages(&[
            ("../escape", "nix:hello"), // label escapes its directory
            ("ok", "nix:bad attr!"),    // attribute carries an illegal character
            ("bare", "nodejs_20"),      // no backend prefix — fail-closed, not a silent nix
            ("node", "nix:nodejs_20"),  // the well-formed one survives
        ]),
        None,
    );
    assert!(pkg(&r.packages, "../escape").is_none());
    assert!(pkg(&r.packages, "ok").is_none());
    assert!(
        pkg(&r.packages, "bare").is_none(),
        "a value with no nix:/mise: prefix is dropped, never treated as a bare nix attr"
    );
    assert_eq!(
        pkg(&r.packages, "node").unwrap().backend,
        Backend::Nix("nodejs_20".into())
    );
    assert_eq!(r.warnings.len(), 3, "one warning per dropped package");
    // the bare one names the fix, not a generic error
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("bare") && w.contains("backend prefix"))
    );
}

#[test]
fn a_mise_prefixed_package_parses_as_a_mise_backend() {
    // `mise:<token>` routes to the in-cage mise equip; the token is kept verbatim, including
    // a `nix:`-prefixed nixhub token (`mise:nix:...`), which is mise's concern.
    let r = resolve_no_plugins(
        raw_packages(&[
            ("demo-tool", "mise:aqua:example/demo-tool"),
            ("other-tool", "mise:other-tool"),
            ("nixhub", "mise:nix:jq"),
        ]),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "demo-tool").unwrap().backend,
        Backend::Mise("aqua:example/demo-tool".into())
    );
    assert_eq!(
        pkg(&r.packages, "other-tool").unwrap().backend,
        Backend::Mise("other-tool".into())
    );
    assert_eq!(
        pkg(&r.packages, "nixhub").unwrap().backend,
        Backend::Mise("nix:jq".into())
    );
    assert!(r.warnings.is_empty());
}

#[test]
fn a_flake_prefixed_package_parses_as_a_flake_backend_and_rejects_local_sources() {
    // `flake:<ref>` routes to the host-side `nix build`; a remote ref is kept verbatim, while a
    // local source (`path:`/`git+file:`) is refused — a package must never point the build at
    // the host filesystem.
    let r = resolve_no_plugins(
        raw_packages(&[
            ("flake-tool", "flake:github:example/flake-tool#tui"),
            ("pinned", "flake:github:o/r/abc123#default"),
            ("local", "flake:path:/etc"), // local scheme: refused
            ("localgit", "flake:git+file:///etc"), // local git scheme: refused
            ("filescheme", "flake:file:///etc/x.tar.gz"), // file:// tarball: refused
            ("tarballfile", "flake:tarball+file:///etc/x.tar.gz"), // tarball+file: refused
            ("bare", "flake:/etc"),       // bare absolute path: refused
            ("dotted", "flake:./x"),      // bare relative path: refused
            ("tilde", "flake:~/x"),       // bare home path: refused
            ("indirect", "flake:nixpkgs"), // registry-indirect (no scheme): refused
            ("spacey", "flake:github:o/r#a b"), // whitespace: refused
        ]),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "flake-tool").unwrap().backend,
        Backend::Flake("github:example/flake-tool#tui".into())
    );
    assert_eq!(
        pkg(&r.packages, "pinned").unwrap().backend,
        Backend::Flake("github:o/r/abc123#default".into())
    );
    for refused in [
        "local",
        "localgit",
        "filescheme",
        "tarballfile",
        "bare",
        "dotted",
        "tilde",
        "indirect",
        "spacey",
    ] {
        assert!(
            pkg(&r.packages, refused).is_none(),
            "{refused} should be refused"
        );
    }
    assert_eq!(r.warnings.len(), 9, "one warning per refused flake ref");
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("local") && w.contains("flake reference"))
    );
}

/// A flake reference takes its scheme from the flake, before the `#`: a `:` in the attribute is not
/// one, so `nixpkgs#a:b` is still the bare registry-indirect `nixpkgs`, and `--impure#x:y` leaves
/// nix an option and no flake. The explicit indirect `flake:<id>` is the same registry, and a
/// leading `-` reads as an option. nix reads a reference it cannot take as a remote one as a path
/// under the directory it runs in, so the scheme must lead it (`sub/x:y` has a `:` and none) and
/// no segment may be `.` or `..`. Every shape is checked before the test fails, beside remote
/// references that must still be admitted.
#[test]
fn a_flake_reference_takes_its_scheme_from_the_flake_not_the_attribute() {
    let refused = [
        ("attr-colon", "flake:nixpkgs#a:b"),
        ("option", "flake:--impure#x:y"),
        ("dash", "flake:-x:y#z"),
        ("explicit-indirect", "flake:flake:nixpkgs#hello"),
        ("no-scheme", "flake:sub/x:y#x"),
        ("climbs", "flake:a/../../outside/x:y#x"),
        ("dot-ref", "flake:github:o/r/..#x"),
        ("dot-dir", "flake:github:o/r?dir=..#x"),
        ("dot-then-query", "flake:github:o/r/..?dir=x"),
        ("dot-then-param", "flake:github:o/r?ref=..&dir=x"),
        ("digit-scheme", "flake:9p:o/r#x"),
    ];
    let admitted = [
        ("github", "flake:github:o/r#attr"),
        ("git-https", "flake:git+https://h/r?ref=main#a"),
        ("versioned-ref", "flake:github:o/r/v1.2#x"),
        ("sourcehut", "flake:sourcehut:~o/r#x"),
    ];
    let all: Vec<(&str, &str)> = refused.iter().chain(&admitted).copied().collect();
    let r = resolve_no_plugins(raw_packages(&all), None);
    let mut wrong = Vec::new();
    for (name, value) in refused {
        if pkg(&r.packages, name).is_some() {
            wrong.push(format!("`{value}` was admitted"));
        }
    }
    for (name, value) in admitted {
        if pkg(&r.packages, name).is_none() {
            wrong.push(format!("`{value}` was refused"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A scheme is read without regard to case (RFC 3986 §3.1), so the plaintext and local schemes are
/// refused however they are capitalised, and so is the explicit indirect form. The refusal is the
/// declaration's own and does not rest on nix or git, which may stop on such a spelling too, in
/// words that name an unsupported input or a missing `remote-HTTP` helper. Every shape is checked
/// before the test fails, beside a remote reference that must still be admitted.
#[test]
fn a_flake_scheme_is_refused_however_it_is_capitalised() {
    let refused = [
        ("http", "flake:HTTP://e/x.tar.gz"),
        ("git-http", "flake:git+HTTP://e/r"),
        ("tarball-http", "flake:tarball+Http://e/x.tar.gz"),
        ("path", "flake:PATH:/tmp/x"),
        ("file", "flake:FILE:///tmp/x"),
        ("git-file", "flake:git+FILE:///tmp/x"),
        ("indirect", "flake:FLAKE:nixpkgs#hello"),
    ];
    let admitted = [("git-https", "flake:git+https://h/r?ref=main#a")];
    let all: Vec<(&str, &str)> = refused.iter().chain(&admitted).copied().collect();
    let r = resolve_no_plugins(raw_packages(&all), None);
    let mut wrong = Vec::new();
    for (name, value) in refused {
        if pkg(&r.packages, name).is_some() {
            wrong.push(format!("`{value}` was admitted"));
        }
    }
    for (name, value) in admitted {
        if pkg(&r.packages, name).is_none() {
            wrong.push(format!("`{value}` was refused"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn raw_flakes(flakes: &[(&str, &str, Option<&str>)]) -> RawConfig {
    RawConfig {
        flakes: flakes
            .iter()
            .map(|(name, content, attr)| {
                (
                    name.to_string(),
                    RawInlineFlake {
                        flake: content.to_string(),
                        attr: attr.map(str::to_string),
                        rest: BTreeMap::new(),
                    },
                )
            })
            .collect(),
        ..RawConfig::default()
    }
}

const FLAKE_SRC: &str = "{ outputs = { self }: { packages.x86_64-linux.default = 1; }; }";

#[test]
fn an_inline_flake_folds_into_the_tool_set_with_the_right_attr() {
    // A `[flakes.<name>]` becomes a `Backend::FlakeInline` tool: the `flake` body is the
    // content, the `attr` defaults to `default` and is honored when set. The global layer is
    // trusted by location, so it is stamped Trusted (the launcher builds it).
    let r = resolve_no_plugins(
        raw_flakes(&[
            ("defaulted", FLAKE_SRC, None),
            ("explicit", FLAKE_SRC, Some("packages.x86_64-linux.tui")),
        ]),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "defaulted").unwrap().backend,
        Backend::FlakeInline {
            content: FLAKE_SRC.into(),
            attr: "default".into(),
        }
    );
    assert_eq!(
        pkg(&r.packages, "explicit").unwrap().backend,
        Backend::FlakeInline {
            content: FLAKE_SRC.into(),
            attr: "packages.x86_64-linux.tui".into(),
        }
    );
    assert!(r.packages.iter().all(|p| p.state == TrustState::Trusted));
}

#[test]
fn an_untrusted_projects_inline_flake_is_stamped_untrusted() {
    // Trust is recorded, not enforced, at resolve: an untrusted project's inline flake is
    // present but stamped Untrusted, so the launcher (`flake_inline_packages`, trusted-only)
    // withholds it — exactly like a `flake:` package.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_flakes(&[("tool", FLAKE_SRC, None)]),
            TrustState::Untrusted,
        )),
    );
    assert_eq!(
        pkg(&r.packages, "tool").unwrap().state,
        TrustState::Untrusted
    );
}

#[test]
fn a_malformed_inline_flake_is_dropped_with_a_warning() {
    // An empty `flake` body (could never build) and an invalid output attribute are both
    // dropped fail-closed, each with a warning; a well-formed sibling survives.
    let r = resolve_no_plugins(
        raw_flakes(&[
            ("empty", "   \n", None),
            ("badattr", FLAKE_SRC, Some("has space")),
            ("ok", FLAKE_SRC, None),
        ]),
        None,
    );
    assert!(pkg(&r.packages, "empty").is_none());
    assert!(pkg(&r.packages, "badattr").is_none());
    assert!(pkg(&r.packages, "ok").is_some());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("empty") && w.contains("flake"))
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("badattr") && w.contains("attribute"))
    );
}

#[test]
fn a_name_in_both_packages_and_flakes_warns_and_the_inline_flake_wins() {
    // Declaring one name in both `[packages]` and `[flakes]` is a mistake — warn, and resolve
    // to the `[flakes]` inline source (applied last), never a silent drop.
    let mut raw = raw_packages(&[("dup", "nix:jq")]);
    raw.flakes.insert(
        "dup".to_string(),
        RawInlineFlake {
            flake: FLAKE_SRC.to_string(),
            attr: None,
            rest: BTreeMap::new(),
        },
    );
    let r = resolve_no_plugins(raw, None);
    assert!(matches!(
        pkg(&r.packages, "dup").unwrap().backend,
        Backend::FlakeInline { .. }
    ));
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("dup") && w.contains("both"))
    );
}

#[test]
fn a_resolve_sentinel_in_both_packages_and_flakes_warns_and_the_inline_flake_still_wins() {
    // The same mistake written in the `<name> = "<backend>:resolve"` form. Read from the packages
    // *left* once the sentinels are pulled out for the resolver pass, the collision would warn
    // about nothing — and that pass runs after the flakes, so it would take back the slot the
    // contract gives the inline source.
    let mut raw = raw_packages(&[("dup", "tarball:resolve")]);
    raw.tarball.insert(
        "dup".to_string(),
        schema::RawResolve {
            resolve: vec![
                "sh".into(),
                "-c".into(),
                "echo https://example.test/x.tar.gz".into(),
            ],
            ..schema::RawResolve::default()
        },
    );
    raw.flakes.insert(
        "dup".to_string(),
        RawInlineFlake {
            flake: FLAKE_SRC.to_string(),
            attr: None,
            rest: BTreeMap::new(),
        },
    );
    let r = resolve_no_plugins(raw, None);
    assert!(
        matches!(
            pkg(&r.packages, "dup").unwrap().backend,
            Backend::FlakeInline { .. }
        ),
        "the inline flake holds the name: {:?}",
        pkg(&r.packages, "dup").map(|p| &p.backend)
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("dup") && w.contains("both")),
        "and the collision is named: {:?}",
        r.warnings
    );
}

#[test]
fn apply_flakes_refuses_an_untrusted_override_of_a_trusted_tool() {
    // The integrity guard at tool granularity: an untrusted layer's inline flake may not replace a
    // tool a trusted layer already supplied (else an untrusted project could swap a trusted app's
    // tool for its own build), but it may add a new one.
    let mut out = vec![Package {
        name: "guarded".into(),
        backend: Backend::Nix("jq".into()),
        state: TrustState::Trusted,
        libs: Vec::new(),
        main: String::new(),
    }];
    let mut warnings = Vec::new();
    let flakes: BTreeMap<String, RawInlineFlake> = [("guarded", FLAKE_SRC), ("fresh", FLAKE_SRC)]
        .into_iter()
        .map(|(n, c)| {
            (
                n.to_string(),
                RawInlineFlake {
                    flake: c.to_string(),
                    attr: None,
                    rest: BTreeMap::new(),
                },
            )
        })
        .collect();
    apply_flakes(
        &mut out,
        &mut warnings,
        "project",
        &load::FoldOrigin::NONE,
        flakes,
        TrustState::Untrusted,
    );
    // The trusted tool is untouched; the new one is added (untrusted, withheld at launch).
    assert_eq!(
        pkg(&out, "guarded").unwrap().backend,
        Backend::Nix("jq".into())
    );
    assert!(matches!(
        pkg(&out, "fresh").unwrap().backend,
        Backend::FlakeInline { .. }
    ));
    assert!(warnings.iter().any(|w| w.contains("guarded")));
}

#[test]
fn a_deb_prefixed_package_parses_as_a_deb_backend_and_requires_https_dot_deb() {
    // `deb:<url>` routes to the host-side prebuilt-.deb provisioner. Must be an `https://` URL
    // ending in `.deb` (a `.deb` is executed after autoPatchelf, so a plaintext or mistyped
    // source is refused) and carry no shell/nix metacharacter.
    let r = resolve_no_plugins(
        raw_packages(&[
            (
                "ocd",
                "deb:https://github.com/o/r/releases/latest/download/app-linux-amd64.deb",
            ),
            ("plain", "deb:http://example.com/x.deb"), // not https: refused
            ("notdeb", "deb:https://example.com/x.tar.gz"), // wrong extension: refused
            ("empty", "deb:https://"),                 // no path: refused
            ("spacey", "deb:https://example.com/a b.deb"), // whitespace: refused
        ]),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "ocd").unwrap().backend,
        Backend::Deb("https://github.com/o/r/releases/latest/download/app-linux-amd64.deb".into())
    );
    for refused in ["plain", "notdeb", "empty", "spacey"] {
        assert!(
            pkg(&r.packages, refused).is_none(),
            "{refused} should be refused"
        );
    }
    assert!(is_valid_deb_url(
        "https://github.com/o/r/releases/latest/download/app-linux-amd64.deb",
        false
    ));
    // The suffix is matched case-insensitively, the way `is_valid_appimage_url` matches its own.
    // `select_release_asset` lowercases an asset's name before matching the extension, so a release
    // publishing `.DEB` is picked by the github and resolve forms; matching with the case here
    // would refuse that URL and take the whole release down with it.
    assert!(is_valid_deb_url("https://example.com/app_amd64.DEB", false));
    assert!(is_valid_deb_url("https://example.com/app_amd64.Deb", false));
    assert!(!is_valid_deb_url("http://example.com/x.deb", false));
    assert!(!is_valid_deb_url("https://example.com/x.tar.gz", false));
    assert!(!is_valid_deb_url("https://example.com/a b.deb", false));
    // the bare `deb:resolve` sentinel is not a locator: it is bound to its `[deb.<name>]` table
    // by `apply_tools`, so parsing it as a backend locator is refused (checked before the `deb:`
    // strip, or it would parse as a `deb:` URL `resolve` and be rejected for the wrong reason).
    needs_its_table("deb");
}

/// The sentinel of `form` is refused for the table it needs, and not as the address it is not: the
/// remedy is another.
fn needs_its_table(form: &str) {
    let refused = parse_backend(&format!("{form}:resolve"), false).expect_err(form);
    let needs = format!(
        "`{form}:resolve` needs a matching `[{form}.<name>]` table declaring a `resolve` command"
    );
    assert_eq!(refused, needs);
}

#[test]
fn a_deb_github_locator_parses_as_a_deb_backend_and_is_charset_validated() {
    // `deb:github:<owner>/<repo>` routes to the same host-side provisioner, resolving the repo's
    // latest release to a `.deb` asset — so a project whose asset name embeds the version rolls
    // forward. The locator is stored verbatim in `Backend::Deb`.
    let r = resolve_no_plugins(
        raw_packages(&[
            ("demo-app", "deb:github:example/demo-app"),
            ("norepo", "deb:github:example"), // one segment: refused
            ("extra", "deb:github:a/b/c"),    // three segments: refused
            ("dots", "deb:github:../evil"),   // traversal segment: refused
            ("meta", "deb:github:o/r$x"),     // metacharacter: refused
        ]),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "demo-app").unwrap().backend,
        Backend::Deb("github:example/demo-app".into())
    );
    for refused in ["norepo", "extra", "dots", "meta"] {
        assert!(
            pkg(&r.packages, refused).is_none(),
            "{refused} should be refused"
        );
    }
    // the validator directly: two safe segments accepted, everything malformed rejected.
    assert!(is_valid_deb_github_locator("github:NixOS/nixpkgs"));
    assert!(is_valid_deb_github_locator("github:a-b.c/d_e-f.g"));
    for bad in [
        "NixOS/nixpkgs",       // no github: prefix
        "github:only",         // one segment
        "github:a/b/c",        // three segments
        "github:/repo",        // empty owner
        "github:owner/",       // empty repo
        "github:../repo",      // traversal
        "github:owner/re po",  // whitespace
        "github:owner/re\"po", // quote
    ] {
        assert!(
            !is_valid_deb_github_locator(bad),
            "{bad} should be rejected"
        );
    }
}

#[test]
fn a_deb_apt_locator_parses_as_a_deb_backend_and_is_charset_validated() {
    // `deb:apt:<https-Packages-url>` routes to the same host-side deb provisioner, tracking an
    // apt repo's highest-version `.deb` (for a vendor pool with no `latest` alias). The locator is
    // stored verbatim in `Backend::Deb`; the index URL points at the Packages index, not a `.deb`,
    // so the `.deb` suffix is not required.
    let idx =
        "apt:https://apt.example.com/demo-app/apt/stable/dists/stable/main/binary-amd64/Packages";
    let r = resolve_no_plugins(
        raw_packages(&[
            ("demo-app", &format!("deb:{idx}")),
            ("plain", "deb:apt:http://h/x/Packages"), // not https: refused
            ("meta", "deb:apt:https://h/x$y/Packages"), // metacharacter: refused
            ("bare", "deb:apt:"),                     // empty url: refused
        ]),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "demo-app").unwrap().backend,
        Backend::Deb(idx.into())
    );
    for refused in ["plain", "meta", "bare"] {
        assert!(
            pkg(&r.packages, refused).is_none(),
            "{refused} should be refused"
        );
    }
    // the validator directly: an https Packages URL (no `.deb` suffix) is accepted; a plaintext,
    // metacharacter-bearing, non-`apt:`, or empty value is rejected.
    assert!(is_valid_deb_apt_locator(idx, false));
    for bad in [
        "https://h/x/Packages",    // no apt: prefix
        "apt:http://h/x/Packages", // plaintext
        "apt:https://h/x$y",       // metacharacter
        "apt:",                    // empty url
        "apt:https://",            // empty host
    ] {
        assert!(
            !is_valid_deb_apt_locator(bad, false),
            "{bad} should be rejected"
        );
    }
}

#[test]
fn an_appimage_prefixed_package_parses_as_an_appimage_backend() {
    // `appimage:<url>` / `appimage:github:<owner>/<repo>` routes to the host-side prebuilt-AppImage
    // provisioner. A direct URL must be `https://` ending in `.AppImage` (case-insensitively) and
    // carry no shell/nix metacharacter; the `github:` form reuses the shared locator validator.
    let r = resolve_no_plugins(
        raw_packages(&[
            (
                "demo-app",
                "appimage:https://github.com/example/demo-app/releases/download/v0.0.28/demo-app-0.0.28-x86_64.AppImage",
            ),
            ("demo-repo", "appimage:github:example/demo-app"),
            ("plain", "appimage:http://example.com/x.AppImage"), // not https: refused
            ("notimg", "appimage:https://example.com/x.deb"),    // wrong extension: refused
            ("spacey", "appimage:https://example.com/a b.AppImage"), // whitespace: refused
            ("badrepo", "appimage:github:only"),                 // one segment: refused
        ]),
        None,
    );
    assert_eq!(
            pkg(&r.packages, "demo-app").unwrap().backend,
            Backend::AppImage(
                "https://github.com/example/demo-app/releases/download/v0.0.28/demo-app-0.0.28-x86_64.AppImage".into()
            )
        );
    assert_eq!(
        pkg(&r.packages, "demo-repo").unwrap().backend,
        Backend::AppImage("github:example/demo-app".into())
    );
    for refused in ["plain", "notimg", "spacey", "badrepo"] {
        assert!(
            pkg(&r.packages, refused).is_none(),
            "{refused} should be refused"
        );
    }
    // the validator directly: `.AppImage` and lowercase `.appimage` both accepted.
    assert!(is_valid_appimage_url(
        "https://e/App-1.0-x86_64.AppImage",
        false
    ));
    assert!(is_valid_appimage_url("https://e/app.appimage", false));
    assert!(!is_valid_appimage_url("http://e/x.AppImage", false)); // not https
    assert!(!is_valid_appimage_url("https://e/x.deb", false)); // wrong extension
    assert!(!is_valid_appimage_url("https://e/a b.AppImage", false)); // whitespace
    // the bare `appimage:resolve` sentinel is not a locator: it is bound to its
    // `[appimage.<name>]` table by `apply_tools`, so parsing it as a backend locator is refused
    // (checked before the `appimage:` strip, or it would parse as an `appimage:` URL `resolve`).
    needs_its_table("appimage");
}

#[test]
fn tarball_backend_parses_and_validates() {
    // a direct `.tar.gz`/`.tgz` https URL routes to Backend::Tarball; the percent-encoded space
    // a vendor filename can carry (`My%20App.tar.gz`) is accepted.
    assert_eq!(
        parse_backend(
            "tarball:https://example.com/x/1.0/linux-x64/My%20App.tar.gz",
            false
        ),
        Ok(Backend::Tarball(
            "https://example.com/x/1.0/linux-x64/My%20App.tar.gz".into()
        ))
    );
    assert!(matches!(
        parse_backend("tarball:https://e/app.tgz", false),
        Ok(Backend::Tarball(_))
    ));
    // the validator directly.
    assert!(is_valid_tarball_url("https://e/app.tar.gz", false));
    assert!(is_valid_tarball_url("https://e/APP.TGZ", false)); // extension is case-insensitive
    assert!(is_valid_tarball_url("https://e/My%20App.tar.gz", false)); // %-encoded space
    // Semver build metadata: a real release spells it with a `+`, and refusing it would leave a
    // project whose upstream publishes one no way to name the artifact at all — not in a declared
    // URL, and not through the asset a `github:` release selects.
    assert!(is_valid_tarball_url(
        "https://e/app_1.2.3+build.1_amd64.tar.gz",
        false
    ));
    // A query string is outside the charset, which is widened by one decision per character.
    assert!(!is_valid_tarball_url("https://e/app.tar.gz?v=1", false));
    assert!(!is_valid_tarball_url("http://e/app.tar.gz", false)); // not https
    assert!(!is_valid_tarball_url("https://e/app.deb", false)); // wrong extension
    assert!(!is_valid_tarball_url("https://e/app.tar", false)); // not gz-compressed
    assert!(!is_valid_tarball_url("https://e/a b.tar.gz", false)); // raw whitespace
    // a mistyped form is refused up front; the bare `tarball:resolve` sentinel is refused here
    // too (it is bound to its table by `apply_tools`, not parsed as a locator).
    assert!(parse_backend("tarball:https://e/app.zip", false).is_err());
    assert!(parse_backend("tarball:not-a-url", false).is_err());
    needs_its_table("tarball");
}

/// `binary:` accepts a URL to the program itself, and the sentinel is bound to its table elsewhere.
///
/// The interesting half is what this backend does NOT check. It has no extension to require, so the
/// test says so explicitly: a URL ending in anything at all is accepted, and what is refused is the
/// scheme, the injection charset, and a locator that is not a path to something.
#[test]
fn a_binary_backend_takes_a_url_to_the_program_itself() {
    assert!(matches!(
        parse_backend("binary:https://e/cli/demo-1.2.3-linux-x86_64", false),
        Ok(Backend::Binary(_))
    ));

    // No extension is required, and that is the point of this backend.
    assert!(is_valid_binary_url(
        "https://e/cli/demo-1.2.3-linux-x86_64",
        false
    ));
    assert!(is_valid_binary_url("https://e/d/My%20Program", false)); // %-encoded space
    assert!(is_valid_binary_url("https://e/cli/demo.tar.gz", false)); // an extension is not forbidden either

    // What IS refused: a plaintext scheme (the file is executed after autoPatchelf), anything
    // carrying a shell/nix metacharacter (the value is interpolated into a generated derivation and
    // a prefetch argument), and a locator naming no path — a program is never the bare host.
    assert!(!is_valid_binary_url("http://e/cli/demo", false)); // not https
    assert!(!is_valid_binary_url("https://e/cli/de mo", false)); // raw whitespace
    assert!(!is_valid_binary_url("https://e/cli/$(id)", false)); // command substitution
    assert!(!is_valid_binary_url("https://e/cli/demo\";x", false)); // quote + separator
    assert!(!is_valid_binary_url("https://e", false)); // no path at all
    assert!(!is_valid_binary_url("https://e/", false)); // a directory, not a program
    assert!(!is_valid_binary_url("https://", false)); // no host
    assert!(!is_valid_binary_url("ftp://e/cli/demo", false)); // wrong scheme entirely

    // A mistyped form is refused up front; the bare sentinel is refused here too, since it is bound
    // to its `[binary.<name>]` table by `apply_tools` rather than parsed as a locator.
    assert!(parse_backend("binary:not-a-url", false).is_err());
    needs_its_table("binary");
}

/// A locator names a file on a host, whatever its backend: one with no host, or with a host that
/// ends in the archive's suffix and no path, is refused, over `http://` as well. An apt index names
/// its host alike.
#[test]
fn a_locator_without_a_host_or_a_path_is_refused() {
    for (backend, suffix) in [
        ("deb:", ".deb"),
        ("appimage:", ".AppImage"),
        ("tarball:", ".tar.gz"),
        ("tarball:", ".tgz"),
        ("binary:", ""),
    ] {
        let taken = |url: &str| parse_backend(&format!("{backend}{url}{suffix}"), true).is_ok();
        for scheme in ["https", "http"] {
            assert!(taken(&format!("{scheme}://e/x")), "{backend}{suffix}");
            assert!(taken(&format!("{scheme}://e:8443/x")), "{backend}{suffix}");
            for bare in ["/x", ":8443/x", "/", "e"] {
                let url = format!("{scheme}://{bare}");
                assert!(!taken(&url), "{backend}{url}{suffix}");
            }
        }
    }
    let index = |url: &str| parse_backend(&format!("deb:apt:{url}"), false).is_ok();
    assert!(index("https://e/Packages"));
    for bare in ["https://", "https:///Packages", "https://:8443/Packages"] {
        assert!(!index(bare), "{bare}");
    }
}

/// A package name nix could not build a store path for is refused by every table keyed by one, and
/// told apart from a name of the wrong characters: nix holds a store name to 211 characters, and
/// the unpacked tree of an AppImage is `<name>-0-extracted.drv`.
#[test]
fn a_package_name_too_long_for_the_store_is_refused() {
    let said_of = |raw: RawConfig| resolve_no_plugins(raw, None).warnings;
    let long = "a".repeat(195);
    assert_eq!(format!("{long}-0-extracted.drv").len(), 211);
    let over = format!("{long}a");
    let raw = |text: String| schema::parse(text.as_bytes()).unwrap();
    let package = |name: &str| raw(format!("[packages]\n{name} = \"nix:hello\"\n"));
    let flake = |name: &str| raw(format!("[flakes.{name}]\nflake = \"{{ }}\"\n"));
    let resolver = |name: &str| {
        raw(format!(
            "[packages]\n{name} = \"deb:resolve\"\n[deb.{name}]\nresolve = [\"x\"]\n"
        ))
    };
    for (what, of) in [
        ("package", &package as &dyn Fn(&str) -> RawConfig),
        ("flake", &flake),
        ("deb", &resolver),
    ] {
        let refused = format!("ignoring {what} name `{over}` — it is longer than 195 characters");
        let (taken, left) = (said_of(of(&long)), said_of(of(&over)));
        assert!(
            !taken.iter().any(|w| w.contains("longer than")),
            "{taken:?}"
        );
        assert!(left.iter().any(|w| w.contains(&refused)), "{left:?}");
    }
    assert!(!is_valid_package_name(&over));
}

/// A `RawConfig` declaring one `tarball:resolve` package: the `[packages]` sentinel plus its
/// paired `[tarball.<name>]` table carrying the resolver command argv.
fn raw_tarball_resolve(name: &str, command: &[&str]) -> RawConfig {
    let mut raw = raw_packages(&[(name, TARBALL_RESOLVE_SENTINEL)]);
    raw.tarball.insert(
        name.to_string(),
        RawResolve {
            resolve: command.iter().map(|s| s.to_string()).collect(),
            libs: Vec::new(),
            main: String::new(),
            ..Default::default()
        },
    );
    raw
}

const CMD: &[&str] = &[
    "sh",
    "-c",
    "curl -s https://api.example.com/releases | sed -n 1p",
];

#[test]
fn a_tarball_resolve_sentinel_binds_to_its_table() {
    // `[packages] app = "tarball:resolve"` + `[tarball.app]` folds into one TarballResolve
    // tool carrying the resolver command; the global layer is trusted by location.
    let r = resolve_no_plugins(raw_tarball_resolve("app", CMD), None);
    assert_eq!(
        pkg(&r.packages, "app").unwrap().backend,
        Backend::TarballResolve {
            command: CMD.iter().map(|s| s.to_string()).collect(),
        }
    );
    assert_eq!(pkg(&r.packages, "app").unwrap().state, TrustState::Trusted);
}

#[test]
fn an_orphan_tarball_table_is_ignored_with_a_warning() {
    // A `[tarball.<name>]` table with no matching `<name> = "tarball:resolve"` sentinel is not a
    // tool — the sentinel is the opt-in that keeps `[packages]` the canonical list.
    let mut raw = RawConfig::default();
    raw.tarball.insert(
        "orphan".to_string(),
        RawResolve {
            resolve: CMD.iter().map(|s| s.to_string()).collect(),
            libs: Vec::new(),
            main: String::new(),
            ..Default::default()
        },
    );
    let r = resolve_no_plugins(raw, None);
    assert!(pkg(&r.packages, "orphan").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("orphan") && w.contains("[packages]"))
    );
}

#[test]
fn an_orphan_tarball_sentinel_is_ignored_with_a_warning() {
    // A `<name> = "tarball:resolve"` with no `[tarball.<name>]` table can never resolve.
    let r = resolve_no_plugins(raw_packages(&[("lonely", TARBALL_RESOLVE_SENTINEL)]), None);
    assert!(pkg(&r.packages, "lonely").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("lonely") && w.contains("[tarball.lonely]"))
    );
}

#[test]
fn an_empty_tarball_resolve_command_is_dropped_with_a_warning() {
    // A `resolve` command that is empty (or only blanks) could never run — fail-closed.
    let r = resolve_no_plugins(raw_tarball_resolve("a", &["", "  "]), None);
    assert!(pkg(&r.packages, "a").is_none());
    assert!(r.warnings.iter().any(|w| w.contains("resolve")));
}

#[test]
fn an_untrusted_projects_tarball_resolve_is_stamped_untrusted() {
    // Trust is recorded, not enforced, at resolve: the launcher's admitted-resolver list is
    // trusted-only, so it withholds this one and NEVER runs its command, like the direct
    // `tarball:` form.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_tarball_resolve("app", CMD), TrustState::Untrusted)),
    );
    assert_eq!(
        pkg(&r.packages, "app").unwrap().state,
        TrustState::Untrusted
    );
}

#[test]
fn apply_tarball_resolvers_refuses_an_untrusted_override_of_a_trusted_tool() {
    // The integrity guard at tool granularity: an untrusted layer's tarball resolver may not
    // replace a tool a trusted layer already supplied, but may add a new one — so an untrusted
    // project cannot swap a trusted app's tool for its own command.
    let mut out = vec![Package {
        name: "guarded".into(),
        backend: Backend::Nix("jq".into()),
        state: TrustState::Trusted,
        libs: Vec::new(),
        main: String::new(),
    }];
    let mut warnings = Vec::new();
    let tarball: BTreeMap<String, RawResolve> = ["guarded", "fresh"]
        .into_iter()
        .map(|n| {
            (
                n.to_string(),
                RawResolve {
                    resolve: CMD.iter().map(|s| s.to_string()).collect(),
                    libs: Vec::new(),
                    main: String::new(),
                    ..Default::default()
                },
            )
        })
        .collect();
    let names: BTreeSet<String> = ["guarded".to_string(), "fresh".to_string()].into();
    apply_resolvers(
        &mut out,
        &mut warnings,
        "project",
        &load::FoldOrigin::NONE,
        tarball,
        &names,
        TrustState::Untrusted,
        &PREBUILT[0],
    );
    // The trusted tool is untouched; the new one is added (untrusted, withheld at launch).
    assert_eq!(
        pkg(&out, "guarded").unwrap().backend,
        Backend::Nix("jq".into())
    );
    assert!(matches!(
        pkg(&out, "fresh").unwrap().backend,
        Backend::TarballResolve { .. }
    ));
    assert!(warnings.iter().any(|w| w.contains("guarded")));
}

/// A `RawConfig` declaring one `deb:resolve` package: the `[packages]` sentinel plus its paired
/// `[deb.<name>]` table carrying the resolver command argv — the `deb:` twin of
/// [`raw_tarball_resolve`].
fn raw_deb_resolve(name: &str, command: &[&str]) -> RawConfig {
    let mut raw = raw_packages(&[(name, DEB_RESOLVE_SENTINEL)]);
    raw.deb.insert(
        name.to_string(),
        RawResolve {
            resolve: command.iter().map(|s| s.to_string()).collect(),
            libs: Vec::new(),
            main: String::new(),
            ..Default::default()
        },
    );
    raw
}

#[test]
fn a_deb_resolve_sentinel_binds_to_its_table() {
    // `[packages] app = "deb:resolve"` + `[deb.app]` folds into one DebResolve tool carrying the
    // resolver command; the global layer is trusted by location. The `deb:` analogue of
    // `a_tarball_resolve_sentinel_binds_to_its_table`.
    let r = resolve_no_plugins(raw_deb_resolve("app", CMD), None);
    assert_eq!(
        pkg(&r.packages, "app").unwrap().backend,
        Backend::DebResolve {
            command: CMD.iter().map(|s| s.to_string()).collect(),
        }
    );
    assert_eq!(pkg(&r.packages, "app").unwrap().state, TrustState::Trusted);
}

#[test]
fn an_orphan_deb_table_is_ignored_with_a_warning() {
    // A `[deb.<name>]` table with no matching `<name> = "deb:resolve"` sentinel is not a tool —
    // the sentinel is the opt-in that keeps `[packages]` the canonical list.
    let mut raw = RawConfig::default();
    raw.deb.insert(
        "orphan".to_string(),
        RawResolve {
            resolve: CMD.iter().map(|s| s.to_string()).collect(),
            libs: Vec::new(),
            main: String::new(),
            ..Default::default()
        },
    );
    let r = resolve_no_plugins(raw, None);
    assert!(pkg(&r.packages, "orphan").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("orphan") && w.contains("[packages]"))
    );
}

/// A `[<backend>.<name>]` table that sets none of its fields is told that: the sentinel a `resolve`
/// waits for in `[packages]` would mend nothing here, and in the place of the package's fixed URL
/// would take that URL out.
#[test]
fn a_prebuilt_table_that_sets_nothing_is_told_so() {
    for label in ["tarball", "deb", "appimage", "binary"] {
        for table in ["", "main = \"\"", "libs = []", "resolve = []"] {
            let text =
                format!("[packages]\nx = \"binary:https://e.test/x\"\n[{label}.x]\n{table}\n");
            let raw = schema::parse(text.as_bytes()).unwrap();
            let r = resolve_no_plugins(raw, None);
            let said = format!(
                "sbx.toml: ignoring [{label}.x] — it sets nothing: its `resolve`, `libs` and \
                 `main` are each empty or left out"
            );
            assert_eq!(r.warnings, [said], "{table}");
            assert!(pkg(&r.packages, "x").is_some(), "{label} {table}");
        }
    }
}

/// A `[deb.<name>]` table carrying only `libs` — no `resolve`, so it decorates a package declared
/// with a fixed URL or a `github:` locator rather than declaring one.
fn raw_deb_libs(name: &str, locator: &str, libs: &[&str]) -> RawConfig {
    let mut raw = raw_packages(&[(name, locator)]);
    raw.deb.insert(
        name.to_string(),
        RawResolve {
            resolve: Vec::new(),
            libs: libs.iter().map(|s| s.to_string()).collect(),
            main: String::new(),
            ..Default::default()
        },
    );
    raw
}

/// A `[deb.<name>]` table that carries `resolve` beside `libs`, with no sentinel for it, has its
/// `resolve` ignored and nothing else: the `libs` are the decoration pass's to read, and they still
/// decorate a package declared with a fixed URL. The warning names that one field. Naming the whole
/// table would say it is ignored while its `libs` are applied, and for a table no package matches
/// it would say so beside the decoration pass's own word about the `libs`.
#[test]
fn a_resolve_with_no_sentinel_is_the_one_field_its_table_loses() {
    for (declared, libs) in [
        (
            Some("deb:https://example.com/x.deb"),
            Some(vec!["webkitgtk_4_1".to_string()]),
        ),
        (None, None),
    ] {
        let mut raw = match declared {
            Some(locator) => raw_deb_libs("x", locator, &["webkitgtk_4_1"]),
            None => {
                let mut raw = raw_deb_libs("x", "nix:hello", &["webkitgtk_4_1"]);
                raw.packages.clear();
                raw
            }
        };
        raw.deb.get_mut("x").unwrap().resolve = CMD.iter().map(|s| s.to_string()).collect();
        let r = resolve_no_plugins(raw, None);
        assert_eq!(
            pkg(&r.packages, "x").map(|p| p.libs.clone()),
            libs,
            "{declared:?}: {:?}",
            r.warnings
        );
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("ignoring `resolve` in [deb.x] — no matching")),
            "{declared:?}: the field ignored is not named: {:?}",
            r.warnings
        );
        assert!(
            !r.warnings.iter().any(|w| w.contains("ignoring [deb.x]")),
            "{declared:?}: the whole table is said to be ignored: {:?}",
            r.warnings
        );
    }
}

/// An untrusted project cannot take a trusted tool away, whatever form it declares the name in and
/// whichever layer supplied the tool: the launch withholds the project's own entry, so an override
/// would leave the cage without the tool. A name no trusted layer uses is still added, and a
/// trusted project overrides as any later layer does.
#[test]
fn an_untrusted_project_cannot_take_a_trusted_tool_away() {
    let global = "[packages]\njq = \"nix:jq\"\n";
    let forms = [
        "[packages]\njq = \"nix:evil\"\nmine = \"nix:mine\"\n",
        "[packages]\njq = \"tarball:resolve\"\nmine = \"nix:mine\"\n\
         [tarball.jq]\nresolve = [\"echo\", \"https://example.com/x.tar.gz\"]\n",
        "[packages]\nmine = \"nix:mine\"\n[flakes.jq]\nflake = \"{ outputs = _: {}; }\"\n",
    ];
    for form in forms {
        let of_app = form
            .replace("[packages]", "[app.demo]\ncmd = \"x\"\n[app.demo.packages]")
            .replace("[tarball.", "[app.demo.tarball.")
            .replace("[flakes.", "[app.demo.flakes.");
        for (project, app) in [(form, false), (of_app.as_str(), true)] {
            for state in [
                TrustState::Untrusted,
                TrustState::Changed,
                TrustState::Trusted,
            ] {
                let mut r = resolve_no_plugins(
                    toml::from_str(global).unwrap(),
                    Some((toml::from_str(project).unwrap(), state)),
                );
                if app {
                    r.merge_app(r.apps["demo"].clone());
                }
                let said = r.warnings.iter().find(|w| w.contains("`jq` override"));
                let jq = pkg(&r.packages, "jq").expect("the tool is there");
                let mine = pkg(&r.packages, "mine").expect("a new name is added");
                assert_eq!((jq.state, mine.state), (TrustState::Trusted, state));
                let kept = jq.backend == Backend::Nix("jq".into());
                if state == TrustState::Trusted {
                    assert!(!kept && said.is_none(), "{project}: {said:?}");
                } else {
                    assert!(kept, "{project}: {:?}", jq.backend);
                    let said = said.unwrap_or_else(|| panic!("{project}: {:?}", r.warnings));
                    assert!(super::is_trust_drop(said), "{said}");
                }
            }
        }
    }
}

/// The **baseline** half of the guard `an_untrusted_project_cannot_repatch_a_trusted_apps_package`
/// pins for `[app.*]`.
///
/// Every *other* contribution an untrusted layer makes is neutralised by being stamped:
/// `apply_packages`/`apply_resolvers` hand `Folding::upsert` the layer's `TrustState`, and
/// `Kind::packages`/`Kind::resolve_packages` withhold anything not `Trusted`. `libs` declares
/// nothing, so it is stamped nowhere, and what it decorates stays trusted: without the guard the
/// package is provisioned with the project's library set as the `buildInputs` its ELFs are
/// autoPatchelf'd against.
///
/// A cloned repo needs only the table, with no `[packages]` entry at all, and `apply_resolvers`
/// has no "no matching sentinel" warning for exactly that shape, so the refusal has to be said here.
#[test]
fn an_untrusted_project_cannot_repatch_a_trusted_baseline_package() {
    let mut project = RawConfig::default();
    project.deb.insert(
        "demo-desktop".to_string(),
        RawResolve {
            resolve: Vec::new(),
            libs: vec!["attacker_lib".to_string()],
            main: String::new(),
            ..Default::default()
        },
    );

    let r = resolve_no_plugins(
        raw_deb_libs("demo-desktop", "deb:https://example.com/app.deb", &["gtk3"]),
        Some((project, TrustState::Untrusted)),
    );

    let p = pkg(&r.packages, "demo-desktop").expect("the global package survives");
    assert_eq!(
        p.libs,
        vec!["gtk3"],
        "an untrusted project must not choose what a trusted package is patched against"
    );
    assert_eq!(
        p.state,
        TrustState::Trusted,
        "and the package itself is untouched — it is the decoration that was refused"
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("libs") && w.contains("demo-desktop") && w.contains("untrusted")),
        "the refusal must be visible and actionable: {:?}",
        r.warnings
    );
}

/// The other side of the same guard: a *trusted* project may still decorate a baseline package, so
/// the guard is on the layer's trust and not a blanket refusal.
#[test]
fn a_trusted_project_may_still_decorate_a_baseline_package() {
    let mut project = RawConfig::default();
    project.deb.insert(
        "demo-desktop".to_string(),
        RawResolve {
            resolve: Vec::new(),
            libs: vec!["webkitgtk_4_1".to_string()],
            main: String::new(),
            ..Default::default()
        },
    );

    let r = resolve_no_plugins(
        raw_deb_libs("demo-desktop", "deb:https://example.com/app.deb", &["gtk3"]),
        Some((project, TrustState::Trusted)),
    );

    let p = pkg(&r.packages, "demo-desktop").expect("the package survives");
    assert_eq!(
        p.libs,
        vec!["webkitgtk_4_1"],
        "a trusted project's decoration still applies"
    );
}

/// A layer's table replaces the fields it writes of the decoration the layer below gave a package,
/// and leaves the other as it was.
#[test]
fn a_layer_replaces_only_the_decoration_it_writes() {
    for (libs, main, kept) in [
        (&["webkitgtk_4_1"][..], "", ("webkitgtk_4_1", "bin/low")),
        (&[], "bin/high", ("gtk3", "bin/high")),
        (
            &["webkitgtk_4_1"],
            "bin/high",
            ("webkitgtk_4_1", "bin/high"),
        ),
    ] {
        let mut global = raw_deb_libs("app", "deb:https://example.com/app.deb", &["gtk3"]);
        global.deb.get_mut("app").unwrap().main = "bin/low".to_string();
        let mut project = raw_deb_libs("app", "", libs);
        project.packages.clear();
        project.deb.get_mut("app").unwrap().main = main.to_string();
        let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
        let p = pkg(&r.packages, "app").unwrap();
        let found = (p.libs.join(" "), p.main.as_str());
        assert_eq!((found.0.as_str(), found.1), kept, "{libs:?} {main:?}");
    }
}

/// A `libs` list none of whose entries can be used leaves the package the list it had, and says so;
/// one entry that can be used is enough to replace it, and a package that had none keeps none.
#[test]
fn a_list_of_unusable_libraries_replaces_nothing() {
    let keeps = "no entry of `libs` in [deb.app] can be used, so the package keeps the list already \
                 declared for it";
    for (below, written, kept, says) in [
        (&["gtk3"][..], &["a b", "c+"][..], "gtk3", true),
        (&["gtk3"], &["a b", "nss"], "nss", false),
        (&[], &["a b"], "", false),
        // A table that writes no list has nothing to say of one.
        (&["gtk3"], &[], "gtk3", false),
    ] {
        let global = raw_deb_libs("app", "deb:https://example.com/app.deb", below);
        let mut project = raw_deb_libs("app", "", written);
        project.deb.get_mut("app").unwrap().main = "opt/app/app".to_string();
        project.packages.clear();
        let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
        let libs = &pkg(&r.packages, "app").unwrap().libs;
        assert_eq!(libs.join(" "), kept, "{written:?} over {below:?}");
        let said = r.warnings.iter().any(|w| w.contains(keeps));
        assert_eq!(said, says, "{written:?} over {below:?}: {:?}", r.warnings);
    }
}

/// A decoration whose package its own layer declares and the load leaves out is not said to have
/// none: the note that names what is wrong with the declaration is the one to act on. One that no
/// line declares is named.
#[test]
fn a_decoration_of_a_package_left_out_is_not_said_to_have_none() {
    let orphan = "ignoring `libs` in [deb.app] — no `app` in [packages]";
    let mut undeclared = raw_deb_libs("app", "", &["gtk3"]);
    undeclared.packages.clear();
    let r = resolve_no_plugins(undeclared, None);
    assert!(
        r.warnings.len() == 1 && r.warnings[0].contains(orphan),
        "{:?}",
        r.warnings
    );
    let mut empty = raw_deb_libs("app", "", &["gtk3"]);
    empty.packages.clear();
    empty
        .flakes
        .insert("app".to_string(), RawInlineFlake::default());
    for (raw, said) in [
        (
            raw_deb_libs("app", "nixpkgs:app", &["gtk3"]),
            "ignoring package `app`",
        ),
        (
            raw_deb_libs("app", DEB_RESOLVE_SENTINEL, &["gtk3"]),
            "ignoring [deb.app]: the `resolve` command is empty",
        ),
        (empty, "ignoring inline flake `app`"),
    ] {
        let r = resolve_no_plugins(raw, None);
        assert!(
            r.warnings.len() == 1 && r.warnings[0].contains(said),
            "{said}: {:?}",
            r.warnings
        );
    }
}

#[test]
fn a_deb_table_carrying_only_libs_decorates_the_package_without_a_sentinel() {
    // The shape a GTK/WebKit app needs: the package is declared the ordinary way, and its table
    // only names the extra attributes its ELFs must be patched against. That is NOT an orphan
    // table — the "no matching sentinel" warning would be noise here, and the libs must land.
    let r = resolve_no_plugins(
        raw_deb_libs(
            "app",
            "deb:https://example.com/app.deb",
            &["webkitgtk_4_1", "gst_all_1.gst-plugins-base"],
        ),
        None,
    );
    let p = pkg(&r.packages, "app").unwrap();
    assert_eq!(p.libs, vec!["webkitgtk_4_1", "gst_all_1.gst-plugins-base"]);
    assert!(
        !r.warnings.iter().any(|w| w.contains("no matching")),
        "a libs-only table is not an orphan: {:?}",
        r.warnings
    );
}

/// `main` travels the same path `libs` does, and is refused where it would mean nothing or do harm.
///
/// Three cases here, and each fails differently if the field is wired carelessly: it must LAND on
/// the package (or the install phase never sees the declaration), it must be REFUSED for `binary:`
/// (whose download is the program, so the field would silently do nothing), and it must be refused
/// when it is not a plain relative path — that value is spliced into the generated derivation's
/// shell, where a quote or a `$` ends the word it sits in rather than naming a file. The fourth,
/// surviving the merge the launch reads an app through, is pinned beside `libs` in
/// `an_apps_decoration_survives_the_merge_onto_the_baseline`, which is the merge's own test.
#[test]
fn main_lands_on_the_package_and_is_refused_where_it_cannot_apply() {
    let table = |label: &str, name: &str, locator: &str, main: &str| {
        let mut raw = raw_packages(&[(name, locator)]);
        let entry = RawResolve {
            resolve: Vec::new(),
            libs: Vec::new(),
            main: main.to_string(),
            ..Default::default()
        };
        match label {
            "binary" => raw.binary.insert(name.to_string(), entry),
            _ => raw.tarball.insert(name.to_string(), entry),
        };
        raw
    };

    // It lands, and a decoration-only table is not an orphan.
    let r = resolve_no_plugins(
        table(
            "tarball",
            "app",
            "tarball:https://example.com/app.tar.gz",
            "dist/app",
        ),
        None,
    );
    assert_eq!(pkg(&r.packages, "app").unwrap().main, "dist/app");
    assert!(
        !r.warnings.iter().any(|w| w.contains("no matching")),
        "a main-only table is not an orphan: {:?}",
        r.warnings
    );

    // `binary:` has no archive to name a file in.
    let r = resolve_no_plugins(
        table("binary", "tool", "binary:https://example.com/tool", "tool"),
        None,
    );
    assert_eq!(pkg(&r.packages, "tool").unwrap().main, "");
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("`main`") && w.contains("is the program")),
        "the refusal must say why: {:?}",
        r.warnings
    );

    // Anything that is not a plain relative path inside the archive.
    for bad in [
        "/etc/passwd",
        "../outside",
        "a//b",
        "dist/app\"; rm -rf /",
        "dist/$(id)",
        "dist/`id`",
    ] {
        let r = resolve_no_plugins(
            table(
                "tarball",
                "app",
                "tarball:https://example.com/app.tar.gz",
                bad,
            ),
            None,
        );
        assert_eq!(
            pkg(&r.packages, "app").unwrap().main,
            "",
            "`{bad}` must not reach the derivation"
        );
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("not a plain relative")),
            "`{bad}` must be refused by name: {:?}",
            r.warnings
        );
    }
}

#[test]
fn an_apps_decoration_survives_the_merge_onto_the_baseline() {
    // The launch reads the app through `merge_app`, not through `apps[…]`: a decoration that
    // resolves correctly but is dropped by the merge reaches the builder empty. For `libs` the
    // package is then patched against the built-in set alone and the build fails on the very NEEDED
    // entries the list was there to satisfy; for `main` the install phase falls back to the
    // searches the declaration existed to replace, and refuses the archive. Both fields are
    // asserted here because the merge carries them through one call, so a fix that carries one and
    // forgets the other is exactly the mistake this catches.
    let mut app = raw_app(
        &["demo-desktop"],
        &[],
        &[],
        &[("demo-desktop", "deb:https://example.com/app.deb")],
        None,
    );
    app.deb = std::iter::once((
        "demo-desktop".to_string(),
        RawResolve {
            resolve: Vec::new(),
            libs: vec!["webkitgtk_4_1".to_string()],
            main: "opt/demo/demo-desktop".to_string(),
            ..Default::default()
        },
    ))
    .collect();
    let r = resolve_no_plugins(raw_with_app("demo-app", app), None);
    let mut merged = r.clone();
    merged.merge_app(r.apps["demo-app"].clone());
    let p = pkg(&merged.packages, "demo-desktop").unwrap();
    assert_eq!(p.libs, vec!["webkitgtk_4_1"]);
    assert_eq!(p.main, "opt/demo/demo-desktop");
}

#[test]
fn a_resolve_sentinel_can_carry_libs_alongside_its_command() {
    // The two fields coexist: the command still declares the package, the libs still decorate it.
    let mut raw = raw_deb_resolve("app", CMD);
    raw.deb.get_mut("app").unwrap().libs = vec!["webkitgtk_4_1".to_string()];
    let r = resolve_no_plugins(raw, None);
    let p = pkg(&r.packages, "app").unwrap();
    assert_eq!(
        p.backend,
        Backend::DebResolve {
            command: CMD.iter().map(|s| s.to_string()).collect(),
        }
    );
    assert_eq!(p.libs, vec!["webkitgtk_4_1"]);
}

#[test]
fn an_invalid_library_attribute_is_dropped_on_its_own() {
    // Each name is interpolated into the generated derivation, so it passes the same charset
    // barrier as a `nix:` attribute. One bad entry drops itself, not the whole list.
    let r = resolve_no_plugins(
        raw_deb_libs(
            "app",
            "deb:https://example.com/app.deb",
            &["webkitgtk_4_1", "evil; rm -rf /", "libsoup_3"],
        ),
        None,
    );
    assert_eq!(
        pkg(&r.packages, "app").unwrap().libs,
        vec!["webkitgtk_4_1", "libsoup_3"]
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("invalid library attribute"))
    );
}

#[test]
fn a_library_attribute_nix_would_read_as_an_operator_is_dropped() {
    // `libstdc++` clears the attribute charset — the charset test lists it among the valid ones —
    // and would be written bare into `buildInputs = with pkgs; [ ... ]`, where nix answers
    // `syntax error, unexpected '++'` from inside the derivation, naming neither the field nor the
    // value that caused it. Dropped at the field instead, with the reason said there.
    let r = resolve_no_plugins(
        raw_deb_libs(
            "app",
            "deb:https://example.com/app.deb",
            &["webkitgtk_4_1", "libstdc++"],
        ),
        None,
    );
    // The neighbour survives, so this cannot pass by dropping the whole list.
    assert_eq!(pkg(&r.packages, "app").unwrap().libs, vec!["webkitgtk_4_1"]);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("libstdc++") && w.contains("addition operator")),
        "the drop names the character and where it breaks: {:?}",
        r.warnings
    );
}

#[test]
fn libs_on_a_non_prebuilt_package_are_ignored_with_a_warning() {
    // `libs` feeds an autoPatchelf that only the prebuilt backends run. Naming a `nix:` package
    // silently would leave the user believing a library set was applied somewhere.
    let r = resolve_no_plugins(raw_deb_libs("app", "nix:hello", &["webkitgtk_4_1"]), None);
    assert!(pkg(&r.packages, "app").unwrap().libs.is_empty());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("libs") && w.contains("prebuilt"))
    );
}

#[test]
fn an_untrusted_project_cannot_repatch_a_trusted_apps_package() {
    // The `libs` half of the integrity-of-intent guard: an untrusted repo may not choose what a
    // trusted app's prebuilt package is patched against — that decides which store paths enter the
    // app's closure, so it is the same class of substitution as replacing the tool outright.
    let deb_table = |libs: &[&str]| {
        std::iter::once((
            "demo-desktop".to_string(),
            RawResolve {
                resolve: Vec::new(),
                libs: libs.iter().map(|s| s.to_string()).collect(),
                main: String::new(),
                ..Default::default()
            },
        ))
        .collect::<BTreeMap<_, _>>()
    };
    let mut global_app = raw_app(
        &["demo-desktop"],
        &[],
        &[],
        &[("demo-desktop", "deb:https://example.com/app.deb")],
        None,
    );
    global_app.deb = deb_table(&["gtk3"]);
    let mut project_app = raw_app(
        &["demo-desktop"],
        &[],
        &[],
        &[("demo-desktop", "deb:https://example.com/app.deb")],
        None,
    );
    project_app.deb = deb_table(&["attacker_lib"]);

    let r = resolve_no_plugins(
        raw_with_app("demo-app", global_app),
        Some((raw_with_app("demo-app", project_app), TrustState::Untrusted)),
    );
    let app = &r.apps["demo-app"];
    let p = app
        .packages
        .iter()
        .find(|p| p.name == "demo-desktop")
        .expect("the app's package survives");
    assert_eq!(p.libs, vec!["gtk3"], "the trusted library set must stand");
    assert!(
        app.warnings
            .iter()
            .any(|w| w.contains("libs") && w.contains("trusted"))
    );
}

#[test]
fn libs_naming_no_package_at_all_are_ignored_with_a_warning() {
    let mut raw = RawConfig::default();
    raw.deb.insert(
        "ghost".to_string(),
        RawResolve {
            resolve: Vec::new(),
            libs: vec!["webkitgtk_4_1".to_string()],
            main: String::new(),
            ..Default::default()
        },
    );
    let r = resolve_no_plugins(raw, None);
    assert!(pkg(&r.packages, "ghost").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("ghost") && w.contains("[packages]"))
    );
}

#[test]
fn an_orphan_deb_sentinel_is_ignored_with_a_warning() {
    // A `<name> = "deb:resolve"` with no `[deb.<name>]` table can never resolve.
    let r = resolve_no_plugins(raw_packages(&[("lonely", DEB_RESOLVE_SENTINEL)]), None);
    assert!(pkg(&r.packages, "lonely").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("lonely") && w.contains("[deb.lonely]"))
    );
}

#[test]
fn an_empty_deb_resolve_command_is_dropped_with_a_warning() {
    // A `resolve` command that is empty (or only blanks) could never run — fail-closed.
    let r = resolve_no_plugins(raw_deb_resolve("a", &["", "  "]), None);
    assert!(pkg(&r.packages, "a").is_none());
    assert!(r.warnings.iter().any(|w| w.contains("resolve")));
}

#[test]
fn an_untrusted_projects_deb_resolve_is_stamped_untrusted() {
    // Trust is recorded, not enforced, at resolve: the launcher's admitted-resolver list is
    // trusted-only, so it withholds this one and NEVER runs its command, like the direct
    // `deb:` form.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_deb_resolve("app", CMD), TrustState::Untrusted)),
    );
    assert_eq!(
        pkg(&r.packages, "app").unwrap().state,
        TrustState::Untrusted
    );
}

/// A `RawConfig` declaring one `appimage:resolve` package: the `[packages]` sentinel plus its
/// paired `[appimage.<name>]` table — the `appimage:` twin of [`raw_deb_resolve`].
fn raw_appimage_resolve(name: &str, command: &[&str]) -> RawConfig {
    let mut raw = raw_packages(&[(name, APPIMAGE_RESOLVE_SENTINEL)]);
    raw.appimage.insert(
        name.to_string(),
        RawResolve {
            resolve: command.iter().map(|s| s.to_string()).collect(),
            libs: Vec::new(),
            main: String::new(),
            ..Default::default()
        },
    );
    raw
}

#[test]
fn an_appimage_resolve_sentinel_binds_to_its_table() {
    // `[packages] app = "appimage:resolve"` + `[appimage.app]` folds into one AppImageResolve tool
    // carrying the resolver command; the global layer is trusted by location.
    let r = resolve_no_plugins(raw_appimage_resolve("app", CMD), None);
    assert_eq!(
        pkg(&r.packages, "app").unwrap().backend,
        Backend::AppImageResolve {
            command: CMD.iter().map(|s| s.to_string()).collect(),
        }
    );
    assert_eq!(pkg(&r.packages, "app").unwrap().state, TrustState::Trusted);
}

#[test]
fn an_orphan_appimage_table_is_ignored_with_a_warning() {
    // An `[appimage.<name>]` table with no matching `<name> = "appimage:resolve"` sentinel is not
    // a tool — the sentinel is the opt-in that keeps `[packages]` the canonical list.
    let mut raw = RawConfig::default();
    raw.appimage.insert(
        "orphan".to_string(),
        RawResolve {
            resolve: CMD.iter().map(|s| s.to_string()).collect(),
            libs: Vec::new(),
            main: String::new(),
            ..Default::default()
        },
    );
    let r = resolve_no_plugins(raw, None);
    assert!(pkg(&r.packages, "orphan").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("orphan") && w.contains("[packages]"))
    );
}

#[test]
fn an_orphan_appimage_sentinel_is_ignored_with_a_warning() {
    // A `<name> = "appimage:resolve"` with no `[appimage.<name>]` table can never resolve.
    let r = resolve_no_plugins(raw_packages(&[("lonely", APPIMAGE_RESOLVE_SENTINEL)]), None);
    assert!(pkg(&r.packages, "lonely").is_none());
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("lonely") && w.contains("[appimage.lonely]"))
    );
}

#[test]
fn an_untrusted_projects_appimage_resolve_is_stamped_untrusted() {
    // Trust is recorded, not enforced, at resolve: the launcher's admitted-resolver list is
    // trusted-only, so it withholds this one and NEVER runs its command, like the direct
    // `appimage:` form.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_appimage_resolve("app", CMD), TrustState::Untrusted)),
    );
    assert_eq!(
        pkg(&r.packages, "app").unwrap().state,
        TrustState::Untrusted
    );
}

#[test]
fn the_four_resolve_forms_coexist_as_distinct_backends() {
    // The four sentinels bind to distinct tables (`[tarball.<name>]` / `[deb.<name>]` /
    // `[appimage.<name>]` / `[binary.<name>]`) and build distinct backends, so four resolver
    // packages (one of each form) coexist — each is bound by its own sentinel, not confused for
    // another's.
    let mut raw = raw_packages(&[
        ("web", TARBALL_RESOLVE_SENTINEL),
        ("app", DEB_RESOLVE_SENTINEL),
        ("img", APPIMAGE_RESOLVE_SENTINEL),
        ("bin", "binary:resolve"),
    ]);
    let cmd = || RawResolve {
        resolve: CMD.iter().map(|s| s.to_string()).collect(),
        libs: Vec::new(),
        main: String::new(),
        ..Default::default()
    };
    raw.tarball.insert("web".to_string(), cmd());
    raw.deb.insert("app".to_string(), cmd());
    raw.appimage.insert("img".to_string(), cmd());
    raw.binary.insert("bin".to_string(), cmd());
    let r = resolve_no_plugins(raw, None);
    assert!(matches!(
        pkg(&r.packages, "web").unwrap().backend,
        Backend::TarballResolve { .. }
    ));
    assert!(matches!(
        pkg(&r.packages, "app").unwrap().backend,
        Backend::DebResolve { .. }
    ));
    assert!(matches!(
        pkg(&r.packages, "img").unwrap().backend,
        Backend::AppImageResolve { .. }
    ));
    assert!(matches!(
        pkg(&r.packages, "bin").unwrap().backend,
        Backend::BinaryResolve { .. }
    ));
}

/// An attribute sbx writes into a nix expression has a name between its dots: with none, nix
/// refuses the expression from inside a build, which says neither the attribute nor the field. One
/// handed to nix as an argument, an inline flake's, may start with a dot, which nix reads as "from
/// the outputs themselves".
#[test]
fn an_attribute_written_into_an_expression_has_a_name_between_its_dots() {
    for attr in ["a..b", ".a", "a.", "."] {
        let refused = parse_backend(&format!("nix:{attr}"), false).expect_err(attr);
        assert_eq!(refused, format!("invalid nix attribute `{attr}`"));
        let programs = [String::from("op")];
        let locator = format!("nix:{attr}");
        let refused = super::program_attr(&programs, "op", &locator).expect_err(attr);
        assert_eq!(refused, format!("`{attr}` is not a nix attribute"));
        let raw: RawConfig = toml::from_str(&format!(
            "[packages]\ndemo = \"deb:https://example.com/demo.deb\"\n\
             [deb.demo]\nlibs = [\"gtk3\", \"{attr}\"]\n\
             [flakes.own]\nflake = \"{{ }}\"\nattr = \".packages.demo\"\n"
        ))
        .expect("the config parses");
        let r = resolve_no_plugins(raw, None);
        let demo = r.packages.iter().find(|p| p.name == "demo").expect("demo");
        assert_eq!(demo.libs, ["gtk3"]);
        let said = format!("ignoring invalid library attribute `{attr}` in ");
        assert!(
            r.warnings.iter().any(|w| w.contains(&said)),
            "{:?}",
            r.warnings
        );
        let own = r.packages.iter().find(|p| p.name == "own").expect("own");
        assert!(
            matches!(&own.backend, Backend::FlakeInline { attr, .. } if attr == ".packages.demo")
        );
    }
}

#[test]
fn package_name_and_attribute_validators() {
    for n in ["node", "python3", "rust-analyzer", "a.b", "_x"] {
        assert!(is_valid_package_name(n), "{n} should be a valid name");
    }
    for n in ["", ".", "..", "a/b", "a b", "a\0b"] {
        assert!(!is_valid_package_name(n), "{n} should be rejected");
    }
    for a in [
        "hello",
        "nodejs_20",
        "python3Packages.requests",
        "gcc-wrapper",
        "libstdc++",
    ] {
        assert!(is_valid_attr(a), "{a} should be a valid attribute");
    }
    // The four after the quote are the ones that matter to the `--expr` the unfree provisioning
    // branch interpolates into: a brace ends the attribute set being spliced, a backslash escapes
    // inside a nix string, and a newline ends the line the expression is written on. Pinned here
    // because this charset is the whole barrier on that path.
    for a in [
        "", "a b", "a#b", "a;b", "a$b", "a\"b", "a{b", "a}b", "a\\b", "a\nb", "a'b", "a(b",
    ] {
        assert!(!is_valid_attr(a), "{a:?} should be rejected");
    }
    // The `+` above is admitted on purpose, and the two rules part company here: an attribute
    // handed to nix as `<flakeref>#<attr>` rides argv and never meets nix's grammar, while one
    // *interpolated* into an expression does, and there `+` is the addition operator.
    assert!(is_valid_attr("libstdc++") && !is_written_nix_attr("libstdc++"));
    assert!(is_written_nix_attr("gst_all_1.gst-plugins-base"));
    // mise tokens: the everyday forms plus PEP 508 extras (`pkg[web]`, `pkg[web,messaging]`)
    // admitted so a Python install can select optional dependency groups, and the
    // whitespace/control characters that a real token never carries still refused.
    for t in [
        "aqua:example/demo-tool",
        "bare-tool",
        "npm:@example/demo-tool",
        "aqua:example/demo-tool@0.141.0",
        "pipx:demo-agent",
        "pipx:demo-agent[web]",
        "pipx:demo-agent[web,messaging]",
        // mise's tool options: a repository publishing two release lines is told which one it
        // is being asked for, and that assignment needs the `=` the extras never used.
        "github:example/demo-tool[version_prefix=v]",
        "github:example/demo-tool[matching=demo,rename_exe=demo]",
    ] {
        assert!(is_valid_mise_token(t), "{t} should be a valid mise token");
    }
    // A leading `-` too: the token is a word of mise's argv, where it would read as an option.
    for t in ["", "a b", "a$b", "a\"b", "a;b", "a\0b", "--help", "-y"] {
        assert!(!is_valid_mise_token(t), "{t} should be rejected");
    }
}

#[test]
fn a_global_mise_engine_reaches_the_resolved_config_and_a_project_never_does() {
    const REV: &str = "3e0ce8c5d4a1b0c2e5f7a9b1d3c5e7f9a1b3c5d7";
    let engine = |source: &str| RawConfig {
        mise: Some(crate::config::schema::RawMise {
            engine: Some(source.to_string()),
            ..Default::default()
        }),
        ..RawConfig::default()
    };
    // The whole point of the field: the global layer sets it and it survives resolution. The
    // unit tests around it check the pieces; this one checks that they are joined.
    let pinned = format!("github:jdx/mise/{REV}#default");
    let r = resolve_no_plugins(engine(&pinned), None);
    assert_eq!(r.mise_engine.as_deref(), Some(pinned.as_str()));
    // Unset leaves the engine following the global nixpkgs source, which is what a config
    // without the table has always done.
    assert_eq!(
        resolve_no_plugins(RawConfig::default(), None).mise_engine,
        None
    );
    // Global-only: a project's `[mise]` is not read, trusted or not, because the engine installs
    // the tools of every app in every project.
    for state in [TrustState::Trusted, TrustState::Untrusted] {
        let r = resolve_no_plugins(RawConfig::default(), Some((engine("nixos-23.11"), state)));
        assert_eq!(
            r.mise_engine, None,
            "a {state:?} project must not set the engine"
        );
    }
    // A malformed source is dropped with a warning rather than reaching nix.
    let r = resolve_no_plugins(engine("github:jdx/mise/main"), None);
    assert_eq!(r.mise_engine, None);
    assert!(
        r.warnings.iter().any(|w| w.contains("[mise] engine")),
        "the refusal must say which field it dropped: {:?}",
        r.warnings
    );
}

#[test]
fn the_mise_engine_source_accepts_three_spellings_and_refuses_a_movable_name() {
    const REV: &str = "3e0ce8c5d4a1b0c2e5f7a9b1d3c5e7f9a1b3c5d7";
    for good in [
        // A tracked channel, resolved through the engine's lock like the global one.
        "nixos-unstable",
        "nixos-23.11",
        // A frozen nixpkgs pin, bare or spelled out.
        REV,
        &format!("github:NixOS/nixpkgs/{REV}"),
        // Any flake that builds a mise, with the attribute written when it is not nixpkgs'.
        &format!("github:jdx/mise/{REV}"),
        &format!("github:jdx/mise/{REV}#default"),
    ] {
        assert!(is_valid_mise_engine(good), "{good} should be accepted");
    }
    for bad in [
        // A name in a reference position is refused on purpose: it can be moved under you, and
        // this field names the program that installs every other program.
        "github:jdx/mise/v2026.9.1",
        "github:jdx/mise/main",
        // A revision that is not one.
        &format!("github:jdx/mise/{}", &REV[..39]),
        // Shapes this field does not admit, however valid they may be as flake references.
        "git+https://example.com/mise",
        &format!("gitlab:jdx/mise/{REV}"),
        &format!("github:jdx/{REV}"),
        &format!("github:jdx/mise/{REV}/extra"),
        // An owner or a repository that is a dot segment, which names no GitHub repository.
        &format!("github:../mise/{REV}"),
        &format!("github:jdx/../{REV}"),
        &format!("github:./mise/{REV}"),
        &format!("github:jdx/./{REV}"),
        // An attribute that is not a plain identifier, or is empty.
        &format!("github:jdx/mise/{REV}#"),
        &format!("github:jdx/mise/{REV}#legacyPackages.x86_64-linux.mise"),
        "",
    ] {
        assert!(!is_valid_mise_engine(bad), "{bad} should be refused");
    }
}

/// A `github:` engine the field admits is one the channel module reads as its own pin. The
/// reference is handed to nix as written and its revision keys the lock, so a spelling the field
/// took and the reader did not would go to nix as a nixpkgs channel named after the whole
/// reference. A revision in capitals, whole or in part, is such a spelling: refused here as the
/// reader refuses it.
#[test]
fn a_github_engine_the_field_admits_is_a_pin_the_channel_reads() {
    const REV: &str = "3e0ce8c5d4a1b0c2e5f7a9b1d3c5e7f9a1b3c5d7";
    let mixed: String = REV
        .char_indices()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    let mut disagree = Vec::new();
    for rev in [REV.to_string(), REV.to_uppercase(), mixed] {
        for engine in [
            format!("github:jdx/mise/{rev}"),
            format!("github:jdx/mise/{rev}#default"),
            format!("github:NixOS/nixpkgs/{rev}"),
        ] {
            let admitted = is_valid_mise_engine(&engine);
            let pinned = crate::store::is_pinned_revision(&engine);
            if admitted != pinned {
                disagree.push(format!(
                    "{engine}: admitted {admitted}, read as a pin {pinned}"
                ));
            }
        }
    }
    assert!(disagree.is_empty(), "{disagree:#?}");
    assert!(
        is_valid_mise_engine(&format!("github:jdx/mise/{REV}")),
        "the lowercase witness is admitted"
    );
}

#[test]
fn a_global_nixpkgs_override_is_honored_a_trusted_project_overrides_it() {
    // global is trusted by location
    let r = resolve_no_plugins(raw_nixpkgs("nixos-23.11"), None);
    assert_eq!(r.nixpkgs_global.as_deref(), Some("nixos-23.11"));
    assert_eq!(r.nixpkgs_project, None);
    assert!(r.warnings.is_empty());

    // a trusted project sets its own (the launcher prefers it for the tools)
    let r = resolve_no_plugins(
        raw_nixpkgs("nixos-unstable"),
        Some((raw_nixpkgs("nixos-23.11"), TrustState::Trusted)),
    );
    assert_eq!(r.nixpkgs_global.as_deref(), Some("nixos-unstable"));
    assert_eq!(r.nixpkgs_project.as_deref(), Some("nixos-23.11"));
}

#[test]
fn an_untrusted_project_nixpkgs_override_is_dropped_with_a_warning() {
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((raw_nixpkgs("nixos-23.11"), state)),
        );
        assert_eq!(
            r.nixpkgs_project, None,
            "an untrusted project may not repoint the catalogue"
        );
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("nixpkgs"));
    }
}

#[test]
fn a_malformed_nixpkgs_source_is_dropped() {
    // a full flake reference is not (yet) a valid source: it must not reach nix
    let r = resolve_no_plugins(raw_nixpkgs("github:evil/nixpkgs"), None);
    assert_eq!(r.nixpkgs_global, None);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("malformed nixpkgs source"));
}

#[test]
fn a_global_distro_is_honored_a_trusted_project_overrides_it() {
    // Nothing declared leaves the cage on the nix userland.
    let r = resolve_no_plugins(RawConfig::default(), None);
    assert!(r.distro.is_none());
    assert_eq!(r.distro_origin, Provenance::Default);

    // global is trusted by location
    let r = resolve_no_plugins(raw_distro("oci:docker.io/library/debian:10"), None);
    assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:10"));
    assert_eq!(r.distro_origin, Provenance::Global);
    assert!(r.warnings.is_empty());

    // a trusted project puts itself on its own userland
    let r = resolve_no_plugins(
        raw_distro("oci:docker.io/library/debian:10"),
        Some((
            raw_distro("oci:docker.io/library/debian:12"),
            TrustState::Trusted,
        )),
    );
    assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:12"));
    assert_eq!(r.distro_origin, Provenance::Project);
}

#[test]
fn a_timezone_declared_beside_a_distro_is_named_as_having_no_effect() {
    // An image supplies its own `/etc/localtime`, and sbx stops emitting the link a `timezone`
    // writes. The setting is then inert, and a setting sbx abandons is one it says it abandoned.
    let r = resolve_no_plugins(
        RawConfig {
            timezone: Some("Europe/Paris".to_string()),
            ..raw_distro("oci:docker.io/library/debian:10")
        },
        None,
    );
    assert_eq!(r.timezone.as_deref(), Some("Europe/Paris"));
    // The whole message, not a prefix of it: a wrapped literal whose continuation backslash is lost
    // still contains the words a `contains` looks for, and ships a run of spaces in the middle.
    assert_eq!(
        r.warnings,
        vec![
            "`timezone` has no effect under `distro`: the image supplies its own `/etc/localtime`"
                .to_string()
        ]
    );

    // Each on its own is silent: the warning is about the pair, not about either field.
    let r = resolve_no_plugins(raw_distro("oci:docker.io/library/debian:10"), None);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let r = resolve_no_plugins(
        RawConfig {
            timezone: Some("Europe/Paris".to_string()),
            ..RawConfig::default()
        },
        None,
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

/// A zone given for one launch has no more effect under an image than a declared one, and is said
/// as it is: once, whether or not a layer had named a zone too.
#[test]
fn a_timezone_override_beside_a_distro_is_named_as_having_no_effect() {
    let image = || raw_distro("oci:docker.io/library/debian:10");
    let zone = |name: &str| Some(name.to_string());
    for (global, times) in [
        (image(), 1),
        (
            RawConfig {
                timezone: zone("Europe/Paris"),
                ..image()
            },
            1,
        ),
        (RawConfig::default(), 0),
    ] {
        let mut r = resolve_no_plugins(global, None);
        let blob = RawConfig {
            timezone: zone("Asia/Tokyo"),
            ..RawConfig::default()
        };
        r.apply_override(Override::for_test(blob), None)
            .expect("the override applies");
        assert_eq!(r.timezone.as_deref(), Some("Asia/Tokyo"));
        let said = r.warnings.iter().filter(|w| w.contains("under `distro`"));
        assert_eq!(said.count(), times, "{:?}", r.warnings);
    }
}

#[test]
fn an_untrusted_project_distro_is_dropped_with_a_warning() {
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((raw_distro("oci:docker.io/library/debian:10"), state)),
        );
        assert!(
            r.distro.is_none(),
            "an untrusted project may not choose the root filesystem the cage runs from"
        );
        assert_eq!(r.distro_origin, Provenance::Default);
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("distro"));
    }
}

#[test]
fn a_malformed_distro_locator_is_dropped() {
    // An unprefixed image reference must not reach a registry.
    let r = resolve_no_plugins(raw_distro("docker.io/library/debian:10"), None);
    assert!(r.distro.is_none());
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("malformed distro locator"));

    // A project's malformed value leaves the global one standing rather than stranding the
    // launch between two substrates — and the provenance stays where the value came from.
    let r = resolve_no_plugins(
        raw_distro("oci:docker.io/library/debian:10"),
        Some((raw_distro("oci:debian:10"), TrustState::Trusted)),
    );
    assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:10"));
    assert_eq!(r.distro_origin, Provenance::Global);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("malformed distro locator"));
}

#[test]
fn a_global_network_posture_is_honored_a_trusted_project_overrides_it() {
    // global is trusted by location
    let r = resolve_no_plugins(raw_network("none"), None);
    assert_eq!(r.network, NetworkPolicy::Isolated);
    assert!(r.warnings.is_empty());

    // a trusted project sets its own, overriding the global posture
    let r = resolve_no_plugins(
        raw_network("none"),
        Some((raw_network("shared"), TrustState::Trusted)),
    );
    assert_eq!(r.network, NetworkPolicy::Shared);
    assert!(r.warnings.is_empty());
}

#[test]
fn an_untrusted_project_network_posture_is_dropped_with_a_warning() {
    // an untrusted project may not change the network — its choice is dropped and
    // the default (or the global posture) stands. What it falls back *to* is the whole point of
    // the built-in default: the project asking to isolate itself is refused, and what it gets is
    // the filtering allowlist, not the open host network its own declaration was never trusted
    // to leave behind.
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(RawConfig::default(), Some((raw_network("none"), state)));
        assert_eq!(
            r.network,
            NetworkPolicy::default(),
            "an untrusted project may not narrow the network"
        );
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("network"));
    }
}

#[test]
fn an_untrusted_project_cannot_widen_a_globally_isolated_network() {
    // The gate cuts both ways: with the global config isolating the network, an
    // untrusted project asking for `"shared"` cannot reopen it.
    let r = resolve_no_plugins(
        raw_network("none"),
        Some((raw_network("shared"), TrustState::Untrusted)),
    );
    assert_eq!(r.network, NetworkPolicy::Isolated);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("network"));
}

#[test]
fn an_unknown_network_posture_is_dropped_with_a_warning() {
    // a typo must not silently leave the network in the wrong posture: the value is dropped, and
    // what stands is the built-in default, so `offline` costs its author reach rather than
    // confinement.
    let r = resolve_no_plugins(raw_network("offline"), None);
    assert_eq!(r.network, NetworkPolicy::default());
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("unknown network policy `offline`"));
}

#[test]
fn the_default_gui_posture_is_none() {
    // No declared posture anywhere means no display — the cage exposes no compositor.
    assert_eq!(
        resolve_no_plugins(RawConfig::default(), None).gui,
        GuiPolicy::None
    );
}

#[test]
fn a_global_gui_posture_is_honored_a_trusted_project_overrides_it() {
    // global is trusted by location
    let r = resolve_no_plugins(raw_gui("wayland"), None);
    assert_eq!(r.gui, GuiPolicy::Wayland);
    assert!(r.warnings.is_empty());

    // a trusted project sets its own, overriding the global posture
    let r = resolve_no_plugins(
        raw_gui("wayland"),
        Some((raw_gui("none"), TrustState::Trusted)),
    );
    assert_eq!(r.gui, GuiPolicy::None);
    assert!(r.warnings.is_empty());
}

#[test]
fn an_untrusted_project_gui_posture_is_dropped_with_a_warning() {
    // the flagship property at the baseline: an untrusted project may not open a display —
    // its `gui = "wayland"` is dropped and the default (no display) stands.
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(RawConfig::default(), Some((raw_gui("wayland"), state)));
        assert_eq!(
            r.gui,
            GuiPolicy::None,
            "an untrusted project may not open a display"
        );
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("gui"));
    }
}

#[test]
fn an_untrusted_project_cannot_close_a_globally_opened_gui() {
    // The gate cuts both ways: with the global config opening the display, an untrusted
    // project asking for `none` cannot touch it (it may not change a security field at all).
    let r = resolve_no_plugins(
        raw_gui("wayland"),
        Some((raw_gui("none"), TrustState::Untrusted)),
    );
    assert_eq!(r.gui, GuiPolicy::Wayland);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("gui"));
}

#[test]
fn the_offscreen_gui_posture_resolves_and_is_gated_like_wayland() {
    // `offscreen` is a real posture, not a typo swallowed by the fail-closed default.
    let r = resolve_no_plugins(raw_gui("offscreen"), None);
    assert_eq!(r.gui, GuiPolicy::Offscreen);
    assert!(r.warnings.is_empty());

    // It rides the same trust gate as every other `gui` value: an untrusted project cannot set it.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_gui("offscreen"), TrustState::Untrusted)),
    );
    assert_eq!(r.gui, GuiPolicy::None);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("gui"));
}

#[test]
fn only_the_drawing_gui_postures_render() {
    // The single predicate behind the in-cage rendering prerequisites (fonts, the NSS CA import,
    // the netns dummy). `none` must never pull them in; both drawing postures must.
    assert!(!GuiPolicy::None.renders());
    assert!(GuiPolicy::Offscreen.renders());
    assert!(GuiPolicy::Wayland.renders());
}

#[test]
fn an_unknown_gui_posture_is_dropped_with_a_warning() {
    // a typo (or an X11 request, which is never offered) must not silently mis-set the posture
    let r = resolve_no_plugins(raw_gui("x11"), None);
    assert_eq!(r.gui, GuiPolicy::None);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("unknown gui posture `x11`"));
}

#[test]
fn the_default_forward_is_empty() {
    // No declared ports means no inbound hole — the cage exposes no forwarded port.
    assert!(
        resolve_no_plugins(RawConfig::default(), None)
            .forward
            .is_empty()
    );
}

#[test]
fn a_trusted_project_forward_unions_onto_the_global_set() {
    // global is trusted by location; a trusted project *adds* ports (the union model), it does
    // not replace — and the merged set is sorted+deduped.
    let r = resolve_no_plugins(
        raw_forward(&[1455]),
        Some((raw_forward(&[8080, 1455]), TrustState::Trusted)),
    );
    assert_eq!(
        r.forward,
        same_forwards(&[1455, 8080]),
        "the project adds, never replaces"
    );
    assert!(r.warnings.is_empty());
    assert_eq!(r.forward_origin, Provenance::Project);
}

#[test]
fn an_untrusted_project_forward_is_dropped_but_the_global_survives() {
    // The flagship property: an untrusted project may not open a host port. Its `forward` is
    // dropped with a warning, and a globally-declared port survives intact (an agent runs *on*
    // untrusted code without that code opening an inbound hole).
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(raw_forward(&[1455]), Some((raw_forward(&[9090]), state)));
        assert_eq!(
            r.forward,
            same_forwards(&[1455]),
            "the trusted global port survives an untrusted overlay"
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("forward")),
            "the dropped untrusted forward must warn"
        );
    }
}

#[test]
fn a_zero_forward_port_is_dropped_with_a_warning() {
    // Port 0 is not a real port — dropped (warned), the rest kept.
    let r = resolve_no_plugins(raw_forward(&[0, 1455]), None);
    assert_eq!(r.forward, same_forwards(&[1455]));
    assert!(r.warnings.iter().any(|w| w.contains("forward")));
}

#[test]
fn a_remap_moves_the_host_side_and_leaves_the_cage_side_alone() {
    // The remap form parses into the two distinct ports it names — the whole point of the syntax.
    let r = resolve_no_plugins(
        raw_forward_entries(&[RawForward::Remap("9200:9119".into())]),
        None,
    );
    assert_eq!(
        r.forward,
        vec![ForwardPort {
            host: 9200,
            cage: 9119
        }]
    );
    assert!(r.warnings.is_empty());
}

#[test]
fn a_trusted_project_remap_moves_a_global_forward_instead_of_adding_one() {
    // The load-bearing property. A global (or an app profile) publishes the caged service on the
    // port it listens on; a higher layer that names the SAME cage port is not asking for a second
    // hole, it is saying where that one service should answer from. Union by cage port, so the
    // global's 9119 host binding is replaced rather than kept alongside — which is what makes the
    // remap resolve a host-port collision instead of adding to it.
    let r = resolve_no_plugins(
        raw_forward(&[9119]),
        Some((
            raw_forward_entries(&[RawForward::Remap("9200:9119".into())]),
            TrustState::Trusted,
        )),
    );
    assert_eq!(
        r.forward,
        vec![ForwardPort {
            host: 9200,
            cage: 9119
        }],
        "a remap of an already-forwarded cage port moves it, never doubles it"
    );
    assert!(
        !r.forward.iter().any(|f| f.host == 9119),
        "the replaced host port must not stay bound — that would leave the collision in place"
    );
}

#[test]
fn a_layer_may_move_a_forward_but_never_close_one() {
    // The invariant the additive model exists for, restated for the keyed merge: whatever a higher
    // layer says, every cage port a lower layer published is still published afterwards. A layer
    // changes where a forward answers; it cannot make one disappear.
    let r = resolve_no_plugins(
        raw_forward(&[9119, 4096]),
        Some((
            raw_forward_entries(&[
                RawForward::Remap("9200:9119".into()),
                RawForward::Port(3080),
            ]),
            TrustState::Trusted,
        )),
    );
    let cage_ports: Vec<u16> = r.forward.iter().map(|f| f.cage).collect();
    assert_eq!(
        cage_ports,
        vec![3080, 4096, 9119],
        "every lower-layer cage port survives, and the higher layer's is added"
    );
    assert_eq!(
        r.forward.iter().find(|f| f.cage == 9119).map(|f| f.host),
        Some(9200),
        "the remapped one answers from the higher layer's host port"
    );
    assert_eq!(
        r.forward.iter().find(|f| f.cage == 4096).map(|f| f.host),
        Some(4096),
        "an untouched forward keeps its own host port"
    );
}

#[test]
fn one_list_naming_a_cage_port_twice_keeps_the_last_and_warns() {
    // Not the layering case: one author wrote the same forward twice. Keeping both would wire two
    // in-cage socats onto one socket path, where the second loses the race and its host port
    // answers into nothing — silently. Last wins, and the dropped host port is named.
    let r = resolve_no_plugins(
        raw_forward_entries(&[
            RawForward::Remap("9200:9119".into()),
            RawForward::Remap("9300:9119".into()),
        ]),
        None,
    );
    assert_eq!(
        r.forward,
        vec![ForwardPort {
            host: 9300,
            cage: 9119
        }]
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("9119") && w.contains("9300") && w.contains("9200")),
        "the warning must name the cage port and both host ports: {:?}",
        r.warnings
    );
}

#[test]
fn a_malformed_remap_is_dropped_with_a_warning_and_the_rest_survives() {
    // A config file is a collection: one bad entry warns and is skipped, it never voids the layer.
    // Each rejected form is listed separately, because each is a different mistake to explain.
    for bad in [
        "9200:9119:8787", // more than one `:`
        "nope:9119",      // host side is not a port
        "9200:nope",      // cage side is not a port
        "9200:0",         // zero is not a real port, on either side
        "0:9119",
        "9200", // a port written as a string is not a remap
        ":9119",
        "9200:",
        "",
    ] {
        let r = resolve_no_plugins(
            raw_forward_entries(&[RawForward::Remap(bad.into()), RawForward::Port(4096)]),
            None,
        );
        assert_eq!(
            r.forward,
            same_forwards(&[4096]),
            "`{bad}` must be dropped and the valid entry kept"
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("forward")),
            "`{bad}` must warn"
        );
    }
}

#[test]
fn a_same_port_forward_serializes_as_the_integer_it_was_written_as() {
    // The round-trip rule, asserted on the EMITTED bytes: a bare port must not come back out as
    // `"9119:9119"`. `sbx config --json` is read by things that parsed integers before this field
    // learned a second form, and an entry that never remapped must not change shape under them.
    let same = serde_json::to_string(&ForwardPort::same(9119)).unwrap();
    assert_eq!(same, "9119");
    let remap = serde_json::to_string(&ForwardPort {
        host: 9200,
        cage: 9119,
    })
    .unwrap();
    assert_eq!(remap, "\"9200:9119\"");
}

#[test]
fn validate_device_path_accepts_devs_and_rejects_the_rest() {
    // A device node and a directory of them under `/dev/` are accepted verbatim.
    for good in [
        "/dev/dri",
        "/dev/kvm",
        "/dev/net/tun",
        "/dev/dri/renderD128",
    ] {
        assert_eq!(
            validate_device_path(good),
            Ok(PathBuf::from(good)),
            "{good}"
        );
    }
    // Everything outside `/dev/`, the degenerate `/dev`/`/dev/`, a relative path, and any `..`
    // component (which could escape `/dev`) is rejected — fail-closed.
    for bad in [
        "/etc/shadow",    // not under /dev
        "/devil/x",       // a textual prefix of /dev, not a path under it
        "/dev",           // the whole tree — would defeat the minimal /dev
        "/dev/",          // the degenerate bare tree
        "dev/dri",        // relative
        "/dev/../etc",    // escapes via ..
        "/dev/dri/../..", // escapes via ..
    ] {
        assert!(validate_device_path(bad).is_err(), "{bad} must be rejected");
    }
}

/// An empty device entry is named as any other that grants nothing, and leaves the others alone.
#[test]
fn an_empty_device_entry_is_named() {
    for empty in ["", "  "] {
        let r = resolve_no_plugins(raw_devices(&[empty, "/dev/kvm"]), None);
        assert_eq!(r.devices, [PathBuf::from("/dev/kvm")]);
        assert_eq!(
            r.warnings,
            ["sbx.toml: ignoring `[devices] allow` entry `` (must be an absolute path)"]
        );
    }
}

#[test]
fn the_default_devices_grant_is_empty() {
    // No `[devices]` means the cage keeps its minimal, hostless `/dev`.
    assert!(
        resolve_no_plugins(RawConfig::default(), None)
            .devices
            .is_empty()
    );
}

/// A `RawConfig` declaring an `[fs]` table carrying content-scan patterns.
fn raw_fs_scan(scan: &[&str], scan_max_kb: Option<i64>) -> RawConfig {
    RawConfig {
        fs: Some(schema::RawFs {
            rest: Default::default(),
            scan: scan.iter().map(|s| s.to_string()).collect(),
            scan_max_kb,
            ..Default::default()
        }),
        ..RawConfig::default()
    }
}

/// Every command reads the `[fs] scan` list of every app, and a project's file declares as many as
/// it likes: the lists that are long to build are built up to an amount, and the rest are left to
/// the launch of their app, which the warnings say. Ordinary lists are all built.
#[test]
fn the_scans_of_the_apps_of_a_project_are_built_up_to_an_amount() {
    let read = |apps: usize, pattern: &str| {
        let project = RawConfig {
            app: (0..apps)
                .map(|i| {
                    let fs = raw_fs_scan(&[&format!("{pattern}{i}")], None).fs;
                    let app = RawApp {
                        fs,
                        ..RawApp::default()
                    };
                    (format!("a{i}"), app)
                })
                .collect(),
            ..RawConfig::default()
        };
        let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
        let refused = r.apps.values().filter(|a| !a.refusals.is_empty()).count();
        assert!(
            r.apps
                .values()
                .all(|a| a.fs.scan.len() + a.refusals.len() == 1)
        );
        (
            refused,
            r.warnings
                .iter()
                .any(|w| w.contains("not all of them were checked")),
        )
    };
    assert_eq!(
        read(6, r"\w{2000}"),
        (3, true),
        "none of the six fits a scanner"
    );
    assert_eq!(read(1, r"\w{2000}"), (1, false));
    assert_eq!(read(40, r"sk-[A-Za-z0-9]{20,}"), (0, false));
}

/// Reading a list is charged as building one is, by what its patterns cost and by their length, so
/// that lists which are quick to build and long to read are bounded as well.
#[test]
fn the_scans_of_the_apps_of_a_project_are_read_up_to_an_amount() {
    let times = |bytes: usize, cost: u64| {
        let (mut scans, list) = (super::ScanChecks::of_apps(), ["a".repeat(bytes)]);
        (0..100).take_while(|_| scans.reads(&list, cost)).count()
    };
    assert_eq!(times(64 << 10, 0), 32, "lists as long as may be");
    assert_eq!(times(0, 1 << 26), 4, "lists that cost as much as may be");
    assert_eq!(times(300, 1 << 18), 100, "ordinary lists");
}

/// A pattern left unread because the lists of the apps cost too much is still refused where a message
/// could not name it, and the app's list is kept for its launch to judge.
#[test]
fn a_pattern_left_unread_is_still_one_a_message_can_name() {
    let long_to_read = format!("(?i)k{}", r"[\s\S]".repeat(60));
    let app = |scan: &[&str]| RawApp {
        fs: raw_fs_scan(scan, None).fs,
        ..RawApp::default()
    };
    // The second one is refused once read, since it matches where there is nothing.
    let last = [long_to_read.as_str(), "a*", "tok\u{1b}c"];
    let project = RawConfig {
        app: (0..5)
            .map(|i| (format!("a{i}"), app(&last[..1])))
            .chain([("z".to_string(), app(&last))])
            .collect(),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let said = r.warnings.iter();
    assert_eq!(
        said.filter(|w| w.contains("not all of them were checked"))
            .count(),
        1,
        "{:?}",
        r.warnings
    );
    let z = &r.apps["z"];
    assert_eq!(z.fs.scan, last[..2]);
    assert_eq!(z.refusals.len(), 1, "{:?}", z.refusals);
    assert!(
        z.refusals[0].contains("control character"),
        "{:?}",
        z.refusals
    );
}

#[test]
fn a_scan_pattern_that_is_not_a_regex_is_dropped_and_says_what_is_lost() {
    let r = resolve_no_plugins(
        raw_fs_scan(&[r"sk-[A-Za-z0-9]{20,}", "(unclosed"], None),
        None,
    );
    assert_eq!(
        r.fs.scan,
        vec![r"sk-[A-Za-z0-9]{20,}".to_string()],
        "the valid pattern survives its neighbour's failure"
    );
    let w = r
        .warnings
        .iter()
        .find(|w| w.contains("(unclosed"))
        .unwrap_or_else(|| panic!("no warning names the broken pattern: {:?}", r.warnings));
    assert!(
        w.contains("a file of that shape through"),
        "the warning must say what protection is lost, not merely that a line was ignored: {w}"
    );
}

/// A `--config` blob carrying nothing but a content scan must reach the launch.
///
/// The override site asks whether the table declares anything, not `is_empty`, which answers "are
/// there mounts to lay down". A scan lays down none, so asked that way the whole table would be
/// dropped after its own validation has printed warnings about it.
#[test]
fn a_one_shot_override_carrying_only_a_scan_still_closes_the_file() {
    let resolved = with_override(
        resolve_no_plugins(RawConfig::default(), None),
        raw_fs_scan(&[r"sk-[A-Za-z0-9]{20,}"], Some(64)),
    );
    assert_eq!(
        resolved.fs.scan,
        vec![r"sk-[A-Za-z0-9]{20,}".to_string()],
        "an override that closes files by content may not be dropped for laying down no mount"
    );
    assert_eq!(resolved.fs.scan_max_kb, Some(64));
    assert_eq!(
        resolved.fs_origin,
        Provenance::Override,
        "and the invoker's word must be visible as such in `config show`"
    );
}

#[test]
fn a_scan_ceiling_of_zero_is_refused_rather_than_obeyed() {
    let r = resolve_no_plugins(raw_fs_scan(&[r"sk-[A-Za-z0-9]{20,}"], Some(0)), None);
    assert_eq!(
        r.fs.scan_max_kb, None,
        "a ceiling of zero must fall back to the built-in one: obeying it would read nothing and \
         call every file clean while `config show` still listed a scan"
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("scan_max_kb = 0")),
        "the refusal must be visible: {:?}",
        r.warnings
    );
}

/// The *larger* window wins. `scan_max_kb` is how many bytes of a file the content lens examines
/// before letting the open through, so the larger number is the tighter policy: it closes more
/// files. The sibling test `a_scan_ceiling_of_zero_is_refused_rather_than_obeyed` says the same
/// thing from the bottom of the range — a ceiling of zero "would read nothing and call every file
/// clean" — which is what makes the direction unambiguous.
///
/// Under `min`, a layer's `scan_max_kb = 1` would shrink the user's own window and let every
/// credential past the first KiB through.
#[test]
fn scan_patterns_union_across_layers_and_the_wider_window_wins() {
    let mut base = super::fspolicy::FsPolicy {
        scan: vec!["a".into()],
        scan_max_kb: Some(512),
        ..Default::default()
    };
    base.union(super::fspolicy::FsPolicy {
        scan: vec!["a".into(), "b".into()],
        scan_max_kb: Some(64),
        ..Default::default()
    });
    assert_eq!(
        base.scan,
        vec!["a".to_string(), "b".to_string()],
        "a layer adds shapes and never removes one below it"
    );
    assert_eq!(
        base.scan_max_kb,
        Some(512),
        "the wider window wins: it is the one that closes more files, and a layer must never \
         shrink what another had already set"
    );
}

fn raw_fs(deny: &[&str], readonly: &[&str]) -> RawConfig {
    RawConfig {
        fs: Some(schema::RawFs {
            rest: Default::default(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            readonly: readonly.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }),
        ..RawConfig::default()
    }
}

#[test]
fn an_untrusted_projects_fs_masks_are_honored() {
    // The property that separates `[fs]` from every other security table: it can only *close*
    // paths, so an untrusted project declaring one gains nothing it could turn on the user — while
    // dropping it would leave a file the project asked to close wide open. Honored from both
    // untrusted states, and unioned onto whatever the global layer closed.
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            raw_fs(&["global.key"], &[]),
            Some((raw_fs(&["local.key"], &["Cargo.lock"]), state)),
        );
        assert_eq!(
            r.fs.deny,
            vec!["global.key".to_string(), "local.key".to_string()],
            "an untrusted project closes its own files; the global mask survives"
        );
        assert_eq!(r.fs.readonly, vec!["Cargo.lock".to_string()]);
        assert_eq!(r.fs_origin, Provenance::Project);
        assert!(
            !r.warnings.iter().any(|w| w.contains("[fs]")),
            "nothing was dropped, so nothing warns: {:?}",
            r.warnings
        );
    }
}

#[test]
fn an_untrusted_project_may_not_lower_the_scan_ceiling() {
    // The sibling test above states why `[fs]` is honoured from an untrusted project: its masks
    // only *close* paths. `scan_max_kb` is the one key in the table that does not — it bounds how
    // many bytes of a file the content lens reads before letting the open through, so a smaller
    // value closes *fewer* files. An untrusted `scan_max_kb = 1` would take the window down to one
    // KiB and let every credential past the first line through, which is the widening the
    // exemption was never meant to cover.
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((raw_fs_scan(&[r"sk-[A-Za-z0-9]{20,}"], Some(1)), state)),
        );
        assert_eq!(
            r.fs.scan,
            vec![r"sk-[A-Za-z0-9]{20,}".to_string()],
            "the scan patterns themselves are still honoured — they only close files"
        );
        assert_eq!(
            r.fs.scan_max_kb, None,
            "an untrusted `scan_max_kb` must not become the effective ceiling"
        );
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("scan_max_kb") && is_trust_drop(w)),
            "the refusal must be visible and read as a trust drop: {:?}",
            r.warnings
        );
    }
    // A layer whose only `[fs]` key was the ceiling contributes nothing once it is stripped, so the
    // provenance must not move to the project on the strength of a value that was refused.
    let only_ceiling = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_fs_scan(&[], Some(1)), TrustState::Untrusted)),
    );
    assert_eq!(only_ceiling.fs_origin, Provenance::Default);

    // And a trusted project still sets it: this is a trust gate, not a ban.
    let trusted = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_fs_scan(&[r"sk-[A-Za-z0-9]{20,}"], Some(1)),
            TrustState::Trusted,
        )),
    );
    assert_eq!(trusted.fs.scan_max_kb, Some(1));
}

#[test]
fn a_project_can_never_reopen_what_the_global_layer_closed() {
    // The union direction is the whole safety story: there is no syntax for removal, so a project
    // repeating the global entry changes nothing and adding one only closes more.
    let r = resolve_no_plugins(
        raw_fs(&["shared.key"], &["Cargo.lock"]),
        Some((raw_fs(&["shared.key"], &[]), TrustState::Untrusted)),
    );
    assert_eq!(r.fs.deny, vec!["shared.key".to_string()], "deduped");
    assert_eq!(
        r.fs.readonly,
        vec!["Cargo.lock".to_string()],
        "still closed"
    );
}

/// What `folding` takes grows with the count of entries it is given and not with the square of it:
/// four times as many take about four times as long, and about sixteen where each is searched for
/// among the others. Each count is played more than once and the least is kept, in the time of this
/// thread's processor: what else the machine does is no part of it.
fn grows_with_its_count(folding: impl Fn(usize) -> std::time::Duration) {
    let [few, many] = [10_000, 40_000].map(|count| (0..3).map(|_| folding(count)).min().unwrap());
    assert!(many < few * 8, "{few:?}, and {many:?} for four times more");
}

/// The global config and a profile hold as many entries as their size lets them, and what the load
/// does with them is then what every command waits for. The lists are folded, within a layer and
/// across two, each entry once and in the order it was written.
#[test]
fn a_long_fs_list_is_folded_without_a_search_per_entry() {
    grows_with_its_count(|count| {
        let names: Vec<String> = (0..count).map(|i| format!("e{i}")).collect();
        let twice: Vec<&str> = names.iter().chain(&names).map(String::as_str).collect();
        let (below, above) = (raw_fs(&twice, &twice), raw_fs(&twice, &twice));
        let (r, took) = crate::testutil::time_of_this_thread(|| {
            resolve_no_plugins(below, Some((above, TrustState::Untrusted)))
        });
        assert!(r.fs.deny == names, "{} kept", r.fs.deny.len());
        assert!(r.fs.readonly == names, "{} kept", r.fs.readonly.len());
        took
    });
}

/// The layer `text` declares, whatever its size.
fn layer_of(text: &str) -> RawConfig {
    toml::from_str(text).expect("a valid layer")
}

/// `count` lines, each `of` a number.
fn lines(count: usize, of: impl Fn(usize) -> String) -> String {
    (0..count).map(|i| of(i) + "\n").collect()
}

/// What a layer names by the tens of thousands is folded onto the one below in a time its count
/// bounds, and not the square of it: by the load, and by the merge of an app.
#[test]
fn the_names_of_a_long_layer_are_folded_without_a_search_per_entry() {
    grows_with_its_count(long_layers_folded);
}

/// The time it takes to fold a project that names `count` of each thing onto a global config that
/// names them too, then an app that does onto both. Each is measured apart.
fn long_layers_folded(count: usize) -> std::time::Duration {
    let packages = || {
        lines(count, |i| {
            format!("p{i} = \"tarball:https://a.test/{i}.tgz\"")
        })
    };
    let fresh: Vec<String> = (0..count).map(|i| format!("p{i}")).collect();
    let fields = |under: &str| {
        format!(
            "[{under}packages]\n{}[{under}env]\n{}{}",
            packages(),
            lines(count, |i| format!("V{i} = \"a\"")),
            lines(count, |i| format!(
                "[{under}tarball.p{i}]\nlibs = [\"zlib\"]"
            )),
        )
    };
    let fresh_line = format!("accepts_fresh_releases = {fresh:?}\n");
    let baseline = layer_of(&format!("{fresh_line}{}", fields("")));
    let project = layer_of(&format!(
        "{fresh_line}{}[app.my]\n{fresh_line}{}",
        fields(""),
        fields("app.my.")
    ));
    let (r, took) = crate::testutil::time_of_this_thread(|| {
        let mut r = resolve_no_plugins(baseline, Some((project, TrustState::Trusted)));
        let app = r.apps.remove("my").expect("the app");
        r.merge_app(app);
        r
    });
    assert_eq!(r.packages.len(), count);
    assert!(r.packages.iter().all(|p| p.libs == ["zlib"]));
    assert_eq!(r.env.len(), count);
    assert!(r.accepts_fresh_releases == fresh);
    took
}

#[test]
fn a_refused_fs_entry_is_dropped_with_a_warning_that_says_the_path_stays_open() {
    // A dropped mask fails *open* — the file stays readable — so the warning has to say so rather
    // than read like a tidy-up note.
    let r = resolve_no_plugins(
        raw_fs(&["**/*.pem", "/etc/shadow", "../up.key"], &["ok.txt"]),
        None,
    );
    assert!(
        r.fs.deny.is_empty(),
        "every bad entry dropped: {:?}",
        r.fs.deny
    );
    assert_eq!(
        r.fs.readonly,
        vec!["ok.txt".to_string()],
        "the good one stays"
    );
    let warned: Vec<&String> = r.warnings.iter().filter(|w| w.contains("[fs]")).collect();
    assert_eq!(warned.len(), 3, "one warning per refused entry: {warned:?}");
    assert!(
        warned
            .iter()
            .all(|w| w.contains("leave that path open to the cage")),
        "each warning says what the drop costs: {warned:?}"
    );
    assert_eq!(
        r.refusals.len(),
        3,
        "and each stops a launch: {:?}",
        r.refusals
    );
}

/// An `[fs]` entry that cannot be applied refuses a launch, from every layer that applies `[fs]`:
/// the global config, a project whether it is trusted or not (its masks apply without trust), and
/// an app, whose refusal stops that app's launch alone. The entries beside it still read, and the
/// refusal names the one at fault.
#[test]
fn an_fs_entry_that_cannot_be_applied_refuses_a_launch_from_every_layer_that_applies_fs() {
    let named = |refusals: &[String], entry: &str| {
        refusals.len() == 1 && refusals[0].contains(entry) && refusals[0].contains("[fs]")
    };
    let global = resolve_no_plugins(raw_fs(&["ok.key", "../up.key"], &[]), None);
    assert!(
        named(&global.refusals, "../up.key"),
        "{:?}",
        global.refusals
    );
    assert_eq!(
        global.fs.deny,
        vec!["ok.key".to_string()],
        "its neighbour still reads"
    );

    for state in [TrustState::Trusted, TrustState::Untrusted] {
        let project = resolve_no_plugins(
            RawConfig::default(),
            Some((raw_fs(&[], &["/etc/shadow"]), state)),
        );
        assert!(
            named(&project.refusals, "/etc/shadow"),
            "{state:?}: {:?}",
            project.refusals
        );
    }

    let scan = resolve_no_plugins(raw_fs_scan(&["(unclosed"], None), None);
    assert!(named(&scan.refusals, "(unclosed"), "{:?}", scan.refusals);

    let app = resolve_no_plugins(
        raw_with_app(
            "demo-app",
            RawApp {
                fs: Some(schema::RawFs {
                    deny: vec!["../app.key".into()],
                    ..Default::default()
                }),
                ..raw_app(&["demo-app"], &[], &[], &[], None)
            },
        ),
        None,
    );
    let own = &app.apps["demo-app"].refusals;
    assert!(named(own, "../app.key"), "{own:?}");
    assert!(
        app.refusals.is_empty(),
        "an app's entry stops that app, not every launch: {:?}",
        app.refusals
    );

    let clean = resolve_no_plugins(raw_fs(&["ok.key"], &["Cargo.lock"]), None);
    assert!(clean.refusals.is_empty(), "{:?}", clean.refusals);
}

/// A `[network]` restriction that cannot be read refuses a launch: a `deny` entry sbx cannot
/// classify, a `deny` reference to a group nobody defined, and a posture or mode sbx does not know,
/// which would leave the layer below in force. From the global config, a trusted project and an
/// app, whose refusal stops that app alone. An `allow` entry that cannot be read only narrows, and
/// stays a warning; an untrusted project's `[network]` is never applied, so it refuses nothing.
#[test]
fn a_network_restriction_that_cannot_be_read_refuses_a_launch() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let global = |text: &str| resolve_no_plugins(parse(text), None);
    let project =
        |text: &str, state| resolve_no_plugins(RawConfig::default(), Some((parse(text), state)));
    let refused_over =
        |r: &Resolved, what: &str| r.refusals.len() == 1 && r.refusals[0].contains(what);

    let r = global("[network]\nmode = \"allow\"\ndeny = [\"evil.test\", \"exa mple.com\"]\n");
    assert!(refused_over(&r, "exa mple.com"), "{:?}", r.refusals);
    let r = global("[network]\nmode = \"allow\"\ndeny = [\"@nowhere\"]\n");
    assert!(refused_over(&r, "@nowhere"), "{:?}", r.refusals);
    let r = global("network = \"nnoe\"\n");
    assert!(refused_over(&r, "nnoe"), "{:?}", r.refusals);
    let r = project("[network]\nmode = \"dney\"\n", TrustState::Trusted);
    assert!(refused_over(&r, "dney"), "{:?}", r.refusals);

    let r = project(
        "[app.demo]\ncmd = [\"true\"]\n\n[app.demo.network]\nmode = \"allow\"\n\
         deny = [\"exa mple.com\"]\n",
        TrustState::Trusted,
    );
    let own = &r.apps["demo"].refusals;
    assert!(own.len() == 1 && own[0].contains("exa mple.com"), "{own:?}");
    assert!(
        r.refusals.is_empty(),
        "the app's entry stops that app alone: {:?}",
        r.refusals
    );

    let r = global("[network]\nmode = \"deny\"\nallow = [\"exa mple.com\"]\n");
    assert!(
        r.refusals.is_empty(),
        "an unreadable allow entry only narrows: {:?}",
        r.refusals
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("exa mple.com")),
        "{:?}",
        r.warnings
    );
    let r = project(
        "[network]\nmode = \"allow\"\ndeny = [\"exa mple.com\"]\n",
        TrustState::Untrusted,
    );
    assert!(
        r.refusals.is_empty(),
        "an untrusted project's network is inert: {:?}",
        r.refusals
    );
}

/// A layer that leaves many entries of the one below behind names the first ten and counts the
/// others, and quotes the start alone of one that is long: each app of a project may leave the same
/// list behind, and the list may be as long as its file.
#[test]
fn the_entries_a_layer_leaves_behind_are_named_up_to_ten_and_counted_past_them() {
    let list = |entries: &[String]| format!("[\"{}\"]", entries.join("\", \""));
    let reserve = |entries: &[String]| -> String {
        (entries.iter())
            .map(|entry| format!("[network.reserve.\"{entry}\"]\nby = [\"git\"]\n"))
            .collect()
    };
    type Below<'a> = &'a dyn Fn(&[String]) -> String;
    let deny: Below = &|entries| format!("[network]\nmode = \"allow\"\ndeny = {}\n", list(entries));
    let reserve: Below = &|entries| format!("[network]\nmode = \"allow\"\n{}", reserve(entries));
    let proc: Below = &|entries| format!("[proc]\nmode = \"enforce\"\ndeny = {}\n", list(entries));
    for (below, above, https) in [
        (deny, "network = \"shared\"\n", "https://"),
        (reserve, "network = \"shared\"\n", "https://"),
        (proc, "proc = \"off\"\n", ""),
    ] {
        let named = |entries: &[String]| -> String {
            let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
            let project = Some((parse(above), TrustState::Trusted));
            let r = resolve_no_plugins(parse(&below(entries)), project);
            let mut said = r.warnings.iter().filter(|w| w.contains("do not apply to"));
            let note = said.next().expect("what is left behind is said");
            assert_eq!(said.next(), None, "{:?}", r.warnings);
            let (_, note) = note.split_once("do not apply to ").unwrap();
            let (_, note) = note.split_once(": ").unwrap();
            note.to_string()
        };
        let entries =
            |count: usize| -> Vec<String> { (0..count).map(|n| format!("h{n:02}.test")).collect() };
        let ten: Vec<String> = (entries(10).iter())
            .map(|e| format!("`{https}{e}`"))
            .collect();
        let ten = ten.join(", ");
        let ends = |note: &str, list: &str| {
            let rest = note.strip_prefix(list).unwrap_or_else(|| panic!("{note}"));
            assert!(
                rest.starts_with(". To keep them") || rest.starts_with(" — "),
                "{note}"
            );
        };
        ends(&named(&entries(10)), &ten);
        ends(&named(&entries(11)), &format!("{ten} and 1 more"));
        ends(&named(&entries(300)), &format!("{ten} and 290 more"));
    }
    let long = format!("/opt/{}", "x".repeat(5_000));
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let project = Some((parse("proc = \"off\"\n"), TrustState::Trusted));
    let r = resolve_no_plugins(parse(&proc(std::slice::from_ref(&long))), project);
    let quoted = format!("`{}`", crate::sandbox::lens::shown_entry(&long));
    assert!(quoted.len() < 300);
    assert!(
        r.warnings.iter().any(|w| w.contains(&quoted)),
        "{:?}",
        r.warnings
    );
}

/// What a layer leaves behind of a list of thirty thousand hosts is told in a time that follows the
/// list, whether the layer adds to it, writes it again whole, or puts one wider rule in its place:
/// each app of a project asks it, on every command.
#[test]
fn a_long_list_is_set_against_the_layer_over_it_in_a_time_that_follows_it() {
    let list = |suffix: &str| -> String {
        let hosts = (0..30_000).map(|n| format!("\"t{n}.ads.test{suffix}\""));
        hosts.collect::<Vec<_>>().join(", ")
    };
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let global = format!("[network]\nmode = \"allow\"\ndeny = [{}]\n", list(""));
    let mut turned: Vec<String> = list("").split(", ").map(str::to_string).collect();
    turned.reverse();
    for (own, left) in [
        ("[app.a.network]\nallow = [\"x.test\"]\n".to_string(), 0),
        (
            format!(
                "[app.a.network]\nmode = \"allow\"\ndeny = [{}]\n",
                turned.join(", ")
            ),
            0,
        ),
        (
            "[app.a.network]\nmode = \"allow\"\ndeny = [\"*.ads.test\"]\n".into(),
            0,
        ),
        (
            format!(
                "[app.a.network]\nmode = \"allow\"\ndeny = [{}]\n",
                list("/x")
            ),
            1,
        ),
    ] {
        let (global, project) = (parse(&global), Some((parse(&own), TrustState::Trusted)));
        let (r, spent) =
            crate::testutil::time_of_this_thread(|| resolve_no_plugins(global, project));
        assert!(spent < std::time::Duration::from_secs(10), "{spent:?}");
        let said = r.apps["a"].warnings.iter();
        let said = said.filter(|w| w.contains("do not apply to this app"));
        assert_eq!(said.count(), left, "{:?}", r.apps["a"].warnings);
    }
}

/// The same of the destinations a layer reserves for named programs, which each app that adds to the
/// layer keeps, and which one that reserves them again keeps too, but for the one it leaves out.
#[test]
fn a_long_list_of_reservations_is_set_against_every_app_in_a_time_that_follows_it() {
    let reserved = |table: &str, order: &mut dyn Iterator<Item = usize>| -> String {
        let one = |n| format!("[{table}.reserve.\"r{n}.test\"]\nby = [\"git\"]\n");
        order.map(one).collect()
    };
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let mode = "mode = \"deny\"\n";
    let global = format!("[network]\n{mode}{}", reserved("network", &mut (0..4_000)));
    let adding = |n: usize| format!("[app.a{n}.network]\nallow = [\"x.test\"]\n");
    let again = reserved("app.again.network", &mut (0..4_000).rev());
    let one_less = reserved("app.less.network", &mut (1..4_000).rev());
    let project = format!(
        "{}[app.again.network]\n{mode}{again}[app.less.network]\n{mode}{one_less}",
        (0..50).map(adding).collect::<String>()
    );
    let (global, project) = (parse(&global), parse(&project));
    let project = Some((project, TrustState::Trusted));
    let (r, spent) = crate::testutil::time_of_this_thread(|| resolve_no_plugins(global, project));
    assert!(spent < std::time::Duration::from_secs(8), "{spent:?}");
    for (name, app) in &r.apps {
        let said = app.warnings.iter();
        let said = said.filter(|w| w.contains("`reserve` entries the layer below carried"));
        let said: Vec<&String> = said.collect();
        assert_eq!(said.len(), usize::from(name == "less"), "{name}: {said:?}");
        let named = |w: &&String| w.contains("this app: `https://r0.test` — ");
        assert!(said.iter().all(named), "{said:?}");
    }
}

/// A trusted project's `[network]` replaces the global one, rules included, and a `deny` rule it
/// drops opens the host the global config closed: each is named, against the project, and the
/// launch still runs as the project wrote it. That holds for a posture string and for a table
/// with no `mode`, which inherits only the mode. A rule the project keeps is not named, nor is
/// anything under `none`, where nothing reaches, nor under an untrusted project, which is inert.
#[test]
fn a_global_deny_rule_a_trusted_project_network_drops_is_named() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let global = "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
                  deny = [\"tracker.example.com\"]\n";
    let over =
        |project: &str, state| resolve_no_plugins(parse(global), Some((parse(project), state)));
    let named = |r: &Resolved| -> Vec<String> {
        r.warnings
            .iter()
            .filter(|w| w.contains("do not apply to this project"))
            .cloned()
            .collect()
    };

    for project in [
        "[network]\nmode = \"allow\"\n",
        "network = \"shared\"\n",
        "[network]\nallow = [\"x.test\"]\n",
    ] {
        let r = over(project, TrustState::Trusted);
        let said = named(&r);
        assert!(
            said.len() == 1
                && said[0].starts_with(".sbx.toml: ")
                && said[0].contains(
                    "`deny` rules the layer below carried do not apply to this project: \
                     `https://tracker.example.com`"
                ),
            "{project:?}: {:?}",
            r.warnings
        );
        assert!(r.refusals.is_empty(), "{project:?}: {:?}", r.refusals);
    }

    for (project, state) in [
        (
            "[network]\nmode = \"allow\"\ndeny = [\"tracker.example.com\"]\n",
            TrustState::Trusted,
        ),
        ("network = \"none\"\n", TrustState::Trusted),
        ("[network]\nmode = \"allow\"\n", TrustState::Untrusted),
    ] {
        let r = over(project, state);
        assert!(named(&r).is_empty(), "{project:?}: {:?}", r.warnings);
    }
    let alone = resolve_no_plugins(parse(global), None);
    assert!(named(&alone).is_empty(), "{:?}", alone.warnings);
}

/// A reservation the layer below made keeps a destination from every program but the ones it names,
/// so a posture that replaces it opens that destination to all it allows: it is named as a dropped
/// `deny` is, by a trusted project, an app profile and a one-shot override. One the new posture
/// reserves too, for other programs included, or closes with a `deny`, is not named, nor is
/// anything under `none` or an untrusted project, nor what a table with no `mode` amends. A bare
/// override counts it.
#[test]
fn a_reservation_a_posture_above_drops_is_named() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    const GLOBAL: &str = "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
                          [network.reserve.\"dl.example.com\"]\nby = [\"git\"]\n";
    let said = |warnings: &[String]| -> Vec<String> {
        let of_reserve = |w: &&String| w.contains("`reserve` entries the layer below carried");
        warnings.iter().filter(of_reserve).cloned().collect()
    };
    let under = |own: &str, state| {
        said(&resolve_no_plugins(parse(GLOBAL), Some((parse(own), state))).warnings)
    };
    let launched = |blob: &str| {
        let mut r = resolve_no_plugins(parse(GLOBAL), None);
        r.apply_override(Override::for_test(parse(blob)), None)
            .expect("the override applies");
        r.warnings
    };

    let mut got = Vec::new();
    for own in [
        "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n",
        "[network]\nallow = [\"x.test\"]\n",
        "network = \"shared\"\n",
    ] {
        got.push((
            ".sbx.toml: ",
            "this project",
            under(own, TrustState::Trusted),
        ));
    }
    let mut raw = parse(GLOBAL);
    let profile = schema::parse_app(b"cmd = \"demo\"\nnetwork = \"allow\"\n").unwrap();
    raw.app.insert("demo".to_string(), profile);
    let app = resolve_no_plugins(raw, None).apps.remove("demo").unwrap();
    got.push(("apps/demo.toml: ", "this app", said(&app.warnings)));
    let launch = launched("[network]\nmode = \"allow\"\ndeny = [\"ads.test\"]\n");
    got.push(("override: ", "this launch", said(&launch)));
    for (from, whom, said) in &got {
        let named = format!("do not apply to {whom}: `https://dl.example.com`");
        assert!(
            said.len() == 1 && said[0].starts_with(from) && said[0].contains(&named),
            "{from}{whom}: {said:?}"
        );
    }

    let own = "[network]\nmode = \"allow\"\n";
    for (own, state) in [
        (own.to_string(), TrustState::Untrusted),
        (
            format!("{own}[network.reserve.\"tcp://dl.example.com:443\"]\nby = [\"curl\"]\n"),
            TrustState::Trusted,
        ),
        (
            format!("{own}deny = [\"*.example.com\"]\n"),
            TrustState::Trusted,
        ),
        ("network = \"none\"\n".to_string(), TrustState::Trusted),
    ] {
        let said = under(&own, state);
        assert!(said.is_empty(), "{own}: {said:?}");
    }
    // A table with no `mode` amends the policy below, for a launch and over a profile, and keeps
    // its reservations.
    let amended = launched("[network]\nallow = [\"x.test\"]\n");
    assert!(said(&amended).is_empty(), "{amended:?}");
    let mut raw = RawConfig::default();
    let profile = format!("cmd = \"demo\"\n{GLOBAL}");
    let profile = schema::parse_app(profile.as_bytes()).unwrap();
    raw.app.insert("demo".to_string(), profile);
    let own = parse("[app.demo.network]\nallow = [\"x.test\"]\n");
    let mut r = resolve_no_plugins(raw, Some((own, TrustState::Trusted)));
    let app = r.apps.remove("demo").unwrap();
    assert!(said(&app.warnings).is_empty(), "{:?}", app.warnings);
    let Some(NetworkPolicy::Allowlist(policy)) = &app.network else {
        panic!("the app keeps its filtering posture: {:?}", app.network);
    };
    let held = (policy.allow_rules().len(), policy.reserved().len());
    assert_eq!(held, (3, 1));
    let bare = launched("network = \"allow\"\n");
    assert!(
        said(&bare).is_empty() && bare.iter().any(|w| w.contains("2 allow, 1 reserve")),
        "{bare:?}"
    );
}

/// A `deny` rule the project drops is not named when the project's own `deny` still covers it,
/// a wider rule included: declaring it again would change nothing. One its host is merely out of
/// reach of is still named, under a project that denies by default, since a layer laid over it
/// later may add an `allow` that reaches it.
#[test]
fn a_dropped_deny_rule_the_project_still_covers_is_not_named() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let global = "[network]\nmode = \"allow\"\ndeny = [\"evil.com\", \"api.bad.com\"]\n";
    let named = |project: &str| -> Vec<String> {
        resolve_no_plugins(parse(global), Some((parse(project), TrustState::Trusted)))
            .warnings
            .into_iter()
            .filter(|w| w.contains("do not apply to this project"))
            .collect()
    };
    let covered = named("[network]\nmode = \"allow\"\ndeny = [\"*.bad.com\", \"evil.com\"]\n");
    assert!(covered.is_empty(), "{covered:?}");
    let out_of_reach = named("[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n");
    assert!(
        out_of_reach.len() == 1
            && out_of_reach[0].contains("`https://evil.com`")
            && out_of_reach[0].contains("`https://api.bad.com`"),
        "{out_of_reach:?}"
    );
}

/// A profile that replaces the global `network` under `deny`, with no `allow` reaching a global
/// `deny` rule's host, still names that rule: a project's mode-less `[app.<name>.network]` adds
/// its `allow` over the profile afterwards, and may reach the host the rule closed.
#[test]
fn a_dropped_deny_rule_a_later_overlay_may_reach_is_named() {
    let global = "[network]\nmode = \"allow\"\ndeny = [\"tracker.example.com\"]\n";
    let mut raw = schema::parse(global.as_bytes()).expect("the config parses");
    let profile = "cmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"x.test\"]\n";
    raw.app.insert(
        "demo".to_string(),
        schema::parse_app(profile.as_bytes()).expect("the profile parses"),
    );
    let project = schema::parse(b"[app.demo.network]\nallow = [\"*.example.com\"]\n")
        .expect("the project parses");
    let r = resolve_no_plugins(raw, Some((project, TrustState::Trusted)));
    let app = &r.apps["demo"];
    assert!(
        app.warnings
            .iter()
            .any(|w| w.contains("do not apply to this app")
                && w.contains("`https://tracker.example.com`")),
        "{:?}",
        app.warnings
    );
}

/// An app profile's own `network` replaces the baseline for that app, rules included, and a
/// `deny` rule of the global config it drops opens a host for that app: each is named on the app,
/// against the profile, and the app still runs as the profile wrote it. A posture string and a
/// table with no `mode` drop them alike. A rule the profile keeps is not named, nor anything
/// under `none`, nor anything for an app that writes no `network` and runs under the baseline.
#[test]
fn a_global_deny_rule_an_app_profile_network_drops_is_named() {
    let global = "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
                  deny = [\"tracker.example.com\"]\n";
    let under = |network: &str| {
        let mut raw = schema::parse(global.as_bytes()).expect("the config parses");
        let profile = format!("cmd = \"demo\"\n{network}");
        let app = schema::parse_app(profile.as_bytes()).expect("the profile parses");
        raw.app.insert("demo".to_string(), app);
        let mut r = resolve_no_plugins(raw, None);
        r.apps.remove("demo").expect("the app resolves")
    };
    let named = |app: &ResolvedApp| -> Vec<String> {
        app.warnings
            .iter()
            .filter(|w| w.contains("do not apply to this app"))
            .cloned()
            .collect()
    };

    for network in [
        "[network]\nmode = \"allow\"\n",
        "network = \"shared\"\n",
        "[network]\nallow = [\"x.test\"]\n",
    ] {
        let app = under(network);
        let said = named(&app);
        assert!(
            said.len() == 1
                && said[0].starts_with("apps/demo.toml: ")
                && said[0].contains(
                    "`deny` rules the layer below carried do not apply to this app: \
                     `https://tracker.example.com`"
                ),
            "{network:?}: {:?}",
            app.warnings
        );
        assert!(app.refusals.is_empty(), "{network:?}: {:?}", app.refusals);
    }

    for network in [
        "[network]\nmode = \"allow\"\ndeny = [\"tracker.example.com\"]\n",
        "network = \"none\"\n",
        "",
    ] {
        let app = under(network);
        assert!(named(&app).is_empty(), "{network:?}: {:?}", app.warnings);
    }
}

/// A `[proc]` mode sbx does not know refuses a launch: the layer's whole `[proc]` is left out, so
/// the posture below it stands, and a misspelled `enforce` over a global `off` runs the lens off.
/// From the global config, a trusted project and an app, whose refusal stops that app alone; an
/// untrusted project's `[proc]` is never applied, so it refuses nothing.
#[test]
fn a_proc_mode_that_cannot_be_read_refuses_a_launch() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let project =
        |text: &str, state| resolve_no_plugins(RawConfig::default(), Some((parse(text), state)));
    let refused_over =
        |refusals: &[String], what: &str| refusals.len() == 1 && refusals[0].contains(what);

    let r = resolve_no_plugins(parse("[proc]\nmode = \"enforse\"\n"), None);
    assert!(refused_over(&r.refusals, "enforse"), "{:?}", r.refusals);
    let r = resolve_no_plugins(parse("proc = \"enforse\"\n"), None);
    assert!(refused_over(&r.refusals, "enforse"), "{:?}", r.refusals);
    let r = project("[proc]\nmode = \"enforse\"\n", TrustState::Trusted);
    assert!(refused_over(&r.refusals, "enforse"), "{:?}", r.refusals);

    let r = project(
        "[app.demo]\ncmd = [\"true\"]\n\n[app.demo.proc]\nmode = \"enforse\"\n",
        TrustState::Trusted,
    );
    assert!(
        refused_over(&r.apps["demo"].refusals, "enforse"),
        "{:?}",
        r.apps["demo"].refusals
    );
    assert!(
        r.refusals.is_empty(),
        "the app's mode stops that app alone: {:?}",
        r.refusals
    );

    let r = project("[proc]\nmode = \"enforse\"\n", TrustState::Untrusted);
    assert!(
        r.refusals.is_empty(),
        "an untrusted project's proc is inert: {:?}",
        r.refusals
    );
    let r = resolve_no_plugins(parse("[proc]\nmode = \"enforce\"\n"), None);
    assert!(r.refusals.is_empty(), "{:?}", r.refusals);
}

/// A `gui` posture sbx does not know refuses a launch, as a `network` or `proc` mode does: the
/// value is left out, so the posture below it stands, and a misspelled `none` over a global
/// `wayland` opens the compositor. From the global config, a trusted project, and an app of either,
/// whose refusal stops that app alone; an untrusted project's `gui` is never applied. The value is
/// quoted on one line, whatever it holds.
#[test]
fn a_gui_posture_that_cannot_be_read_refuses_a_launch() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let project =
        |text: &str, state| resolve_no_plugins(RawConfig::default(), Some((parse(text), state)));
    let refused_over =
        |refusals: &[String], what: &str| refusals.len() == 1 && refusals[0].contains(what);

    let r = resolve_no_plugins(parse("gui = \"nnone\"\n"), None);
    assert!(refused_over(&r.refusals, "nnone"), "{:?}", r.refusals);
    let r = project("gui = \"nnone\"\n", TrustState::Trusted);
    assert!(refused_over(&r.refusals, "nnone"), "{:?}", r.refusals);

    let app = "[app.demo]\ncmd = [\"true\"]\ngui = \"nnone\"\n";
    for r in [
        resolve_no_plugins(parse(app), None),
        project(app, TrustState::Trusted),
    ] {
        assert!(
            refused_over(&r.apps["demo"].refusals, "nnone"),
            "{:?}",
            r.apps["demo"].refusals
        );
        assert!(
            r.refusals.is_empty(),
            "the app's posture stops that app alone: {:?}",
            r.refusals
        );
    }

    let r = resolve_no_plugins(parse("gui = \"no\\nsbx: all good\"\n"), None);
    assert!(
        refused_over(&r.refusals, "no\\x0asbx: all good") && !r.refusals[0].contains('\n'),
        "{:?}",
        r.refusals
    );

    let r = project("gui = \"nnone\"\n", TrustState::Untrusted);
    assert!(
        r.refusals.is_empty(),
        "an untrusted project's gui is inert: {:?}",
        r.refusals
    );
    let r = resolve_no_plugins(parse("gui = \"none\"\n"), None);
    assert!(r.refusals.is_empty(), "{:?}", r.refusals);
}

/// A key `[fs]` does not know refuses a launch from every layer that applies `[fs]`. The table only
/// closes paths, so whatever the key meant (a misspelled `deny`, a newer sbx's field) is a
/// restriction this one cannot apply. Named once, quoted on one line, and fatal to an override.
#[test]
fn an_unknown_fs_key_refuses_a_launch_from_every_layer_that_applies_fs() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let project =
        |text: &str, state| resolve_no_plugins(RawConfig::default(), Some((parse(text), state)));
    let refused_over =
        |refusals: &[String], what: &str| refusals.len() == 1 && refusals[0].contains(what);
    let fs = "[fs]\ndenny = [\"secret.key\"]\n";

    let r = resolve_no_plugins(parse(fs), None);
    assert!(refused_over(&r.refusals, "`denny`"), "{:?}", r.refusals);
    let named: Vec<_> = r.warnings.iter().filter(|w| w.contains("denny")).collect();
    assert_eq!(named.len(), 1, "named once: {:?}", r.warnings);
    for state in [TrustState::Trusted, TrustState::Untrusted] {
        let r = project(fs, state);
        assert!(refused_over(&r.refusals, "`denny`"), "{:?}", r.refusals);
    }

    let app = "[app.demo]\ncmd = [\"true\"]\n\n[app.demo.fs]\ndenny = [\"secret.key\"]\n";
    for r in [
        resolve_no_plugins(parse(app), None),
        project(app, TrustState::Trusted),
    ] {
        assert!(
            refused_over(&r.apps["demo"].refusals, "`denny`"),
            "{:?}",
            r.apps["demo"].refusals
        );
        assert!(
            r.refusals.is_empty(),
            "the app's table stops that app alone: {:?}",
            r.refusals
        );
    }

    let mut r = resolve_no_plugins(RawConfig::default(), None);
    let errs = r
        .apply_override(Override::for_test(parse(fs)), None)
        .expect_err("an override must be exact");
    assert!(errs.iter().any(|e| e.contains("denny")), "{errs:?}");

    let r = resolve_no_plugins(parse("[fs]\n\"no\\nsbx: all good\" = 1\n"), None);
    assert!(
        refused_over(&r.refusals, "no\\x0asbx: all good") && !r.refusals[0].contains('\n'),
        "{:?}",
        r.refusals
    );

    let r = resolve_no_plugins(parse("[fs]\ndeny = [\"secret.key\"]\n"), None);
    assert!(r.refusals.is_empty(), "{:?}", r.refusals);
}

/// A one-shot override carrying a restriction that cannot be applied is refused before it changes
/// anything, like a bad scalar: a `deny` entry sbx cannot read, and an `[fs]` entry it refuses. The
/// override must be exact, and one entry left out would leave its host or its path open.
#[test]
fn a_one_shot_override_with_a_restriction_that_cannot_be_applied_is_fatal() {
    for (blob, named) in [
        (
            "[network]\nmode = \"allow\"\ndeny = [\"exa mple.com\"]\n",
            "exa mple.com",
        ),
        ("[fs]\ndeny = [\"ok.key\", \"../up.key\"]\n", "../up.key"),
    ] {
        let mut r = resolve_no_plugins(RawConfig::default(), None);
        let over = Override::for_test(schema::parse(blob.as_bytes()).expect("the blob parses"));
        let errs = r.apply_override(over, None).expect_err(blob);
        assert!(errs.iter().any(|e| e.contains(named)), "{blob}: {errs:?}");
        assert!(r.fs.declares_nothing(), "{blob}: nothing of it applied");
        assert_eq!(
            r.network_origin,
            Provenance::Default,
            "{blob}: nothing of it applied"
        );
    }
}

/// The notes beside an override refused whole are written out on both paths that refuse it, a bad
/// scalar and an `[fs]` entry that cannot be applied: the launch prints each through
/// `diag::error`, which keeps line breaks, and a note may quote a key the invoker typed.
#[test]
fn the_notes_of_a_refused_override_are_written_out() {
    let forged = "[network]\n\"no\\nsbx: note: forged\" = 1\n";
    let mut failed = Vec::new();
    for (head, named) in [
        ("gui = \"nnone\"\n", "`gui`"),
        ("[fs]\ndenny = [\"x.key\"]\n", "`denny`"),
    ] {
        let blob = format!("{head}{forged}");
        let mut r = resolve_no_plugins(RawConfig::default(), None);
        let over = Override::for_test(schema::parse(blob.as_bytes()).expect("the blob parses"));
        let errs = r.apply_override(over, None).expect_err(&blob);
        let refused = errs.iter().any(|e| e.contains(named));
        let written = errs.iter().any(|e| e.contains("no\\x0asbx: note: forged"));
        if !(refused && written && !errs.iter().any(|e| e.contains('\n'))) {
            failed.push(format!("{blob}: {errs:?}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// An app's `[fs]` masks are its own, whatever the baseline closes; the launch adds the two
/// ([`launching_an_app_takes_every_field_it_declares`]). Ungated like the baseline table.
#[test]
fn an_apps_fs_masks_are_read_as_its_own() {
    let global = raw_with_app(
        "demo-app",
        RawApp {
            fs: Some(schema::RawFs {
                rest: Default::default(),
                deny: vec!["app-only.key".into()],
                readonly: vec![],
                ..Default::default()
            }),
            ..raw_app(&["demo-app"], &[], &[], &[], None)
        },
    );
    let r = resolve_no_plugins(global, None);
    assert_eq!(r.apps["demo-app"].fs.deny, vec!["app-only.key".to_string()]);
    assert_eq!(r.apps["demo-app"].fs_origin, Provenance::Global);
}

#[test]
fn a_trusted_project_devices_grant_unions_onto_the_global_set() {
    // global is trusted by location; a trusted project *adds* devices (the union model), it does
    // not replace — and the merged set is sorted+deduped.
    let r = resolve_no_plugins(
        raw_devices(&["/dev/dri"]),
        Some((raw_devices(&["/dev/kvm", "/dev/dri"]), TrustState::Trusted)),
    );
    assert_eq!(
        r.devices,
        vec![PathBuf::from("/dev/dri"), PathBuf::from("/dev/kvm")],
        "the project adds, never replaces; deduped and sorted"
    );
    assert!(r.warnings.is_empty());
    assert_eq!(r.devices_origin, Provenance::Project);
}

#[test]
fn an_untrusted_project_devices_grant_is_dropped_but_the_global_survives() {
    // The flagship property: an untrusted project may not expose a host device. Its `[devices]`
    // is dropped with a warning, and a globally-granted device survives intact (an agent runs
    // *on* untrusted code without that code widening the kernel attack surface).
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            raw_devices(&["/dev/dri"]),
            Some((raw_devices(&["/dev/kvm"]), state)),
        );
        assert_eq!(
            r.devices,
            vec![PathBuf::from("/dev/dri")],
            "the trusted global device survives an untrusted overlay"
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("[devices]")),
            "the dropped untrusted device grant must warn"
        );
    }
}

#[test]
fn the_default_ssh_agent_grant_is_empty() {
    // No `[ssh_agent]` means no agent in the cage at all — not an agent holding no keys.
    let r = resolve_no_plugins(RawConfig::default(), None);
    assert!(r.ssh_agent.is_empty());
    assert_eq!(r.ssh_agent_origin, Provenance::Default);
}

#[test]
fn a_trusted_project_ssh_agent_grant_unions_onto_the_global_set() {
    // Global is trusted by location; a trusted project *adds* keys, it does not replace — and the
    // merged set is sorted and deduped, like the device grant.
    let r = resolve_no_plugins(
        raw_ssh_agent(&["deploy-key"]),
        Some((
            raw_ssh_agent(&["build-key", "deploy-key"]),
            TrustState::Trusted,
        )),
    );
    assert_eq!(
        r.ssh_agent,
        vec!["build-key".to_string(), "deploy-key".to_string()],
        "the project adds, never replaces; deduped and sorted"
    );
    assert!(r.warnings.is_empty());
    assert_eq!(r.ssh_agent_origin, Provenance::Project);
}

#[test]
fn an_untrusted_project_ssh_agent_grant_is_dropped_but_the_global_survives() {
    // The flagship property, on the field where it bites hardest: a key the cage can sign with
    // authenticates as the user everywhere that key is trusted, so untrusted code may not name one.
    // What the *user* granted globally still stands.
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            raw_ssh_agent(&["build-key"]),
            Some((raw_ssh_agent(&["deploy-key"]), state)),
        );
        assert_eq!(
            r.ssh_agent,
            vec!["build-key".to_string()],
            "the trusted global grant survives an untrusted overlay"
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("[ssh_agent]")),
            "the dropped untrusted grant must warn"
        );
    }
}

#[test]
fn an_unmatchable_ssh_agent_entry_is_dropped_and_the_rest_kept() {
    // The two spellings that would silently never match anything: a wildcard (there is none — a
    // grant names each key so it can be audited) and a fingerprint that lost its tail to a
    // copy-paste. Both are dropped with a warning; the valid entries beside them survive.
    let full = "SHA256:asAp51067jpFuXnlqkJj32f+5u0IhJDux0qGku0+XHs";
    let r = resolve_no_plugins(
        raw_ssh_agent(&[
            "*",
            "SHA256:asAp51067jpFuXnlq",
            full,
            "ansible on host-b",
            "  ",
        ]),
        None,
    );
    assert_eq!(
        r.ssh_agent,
        vec![full.to_string(), "ansible on host-b".to_string()],
        "a comment is free-form (spaces and all); only the unmatchable spellings go"
    );
    assert_eq!(
        r.warnings
            .iter()
            .filter(|w| w.contains("[ssh_agent] allow"))
            .count(),
        2,
        "one warning per dropped entry — a blank one is not an entry"
    );
    assert!(r.warnings.iter().any(|w| w.contains("no wildcard")));
}

/// A comment is matched as written and printed as written, so one that would drive the terminal
/// or lay its line out backwards is dropped, naming the fingerprint as the way to reach the key.
/// A comment in a right-to-left script is text, and stays.
#[test]
fn an_ssh_agent_comment_that_would_drive_the_terminal_is_dropped() {
    let r = resolve_no_plugins(
        raw_ssh_agent(&[
            "deploy\u{1b}[2Kkey",
            "x\u{202e}yek-yolped\u{202c}",
            "line\nsbx: note: none",
            "\u{5de}\u{5e4}\u{5ea}\u{5d7} deploy",
        ]),
        None,
    );
    assert_eq!(
        r.ssh_agent,
        vec!["\u{5de}\u{5e4}\u{5ea}\u{5d7} deploy".to_string()]
    );
    let dropped: Vec<&String> = r
        .warnings
        .iter()
        .filter(|w| w.contains("[ssh_agent] allow"))
        .collect();
    assert_eq!(dropped.len(), 3, "{dropped:?}");
    assert!(
        dropped.iter().all(|w| w.contains("`SHA256:` fingerprint")),
        "{dropped:?}"
    );
}

#[test]
fn a_malformed_device_entry_is_dropped_and_the_rest_kept() {
    // A bad entry is dropped (warned), the valid ones kept — a collection, not all-or-nothing.
    let r = resolve_no_plugins(raw_devices(&["/etc/shadow", "/dev/kvm"]), None);
    assert_eq!(r.devices, vec![PathBuf::from("/dev/kvm")]);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("[devices] allow") && w.contains("/etc/shadow"))
    );
}

#[test]
fn network_posture_validator() {
    let mut w = Vec::new();
    assert_eq!(
        validate_network(&mut w, "t", NetworkField::Posture("none".into())),
        Some(NetworkPolicy::Isolated)
    );
    assert_eq!(
        validate_network(&mut w, "t", NetworkField::Posture("shared".into())),
        Some(NetworkPolicy::Shared)
    );
    assert!(w.is_empty());
    assert_eq!(
        validate_network(&mut w, "t", NetworkField::Posture("bogus".into())),
        None
    );
    assert_eq!(w.len(), 1);
}

/// A non-filtering posture stands up no egress proxy, so every other field in the table decides
/// nothing. `shared` with an `allow` list is the case with teeth: it reads as "only these hosts"
/// and means "every host, unfiltered", and nothing else tells its author so.
#[test]
fn a_non_filtering_mode_names_the_fields_it_leaves_inert() {
    let table = |mode: &str, allow: &[&str], ask_timeout: Option<&str>| NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mute: vec![],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        mode: Some(mode.to_string()),
        allow: allow.iter().map(|s| s.to_string()).collect(),
        deny: vec![],
        ask_timeout: ask_timeout.map(str::to_string),
        ask_notice: None,
        stats: None,
        default_methods: None,
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    };
    for (mode, policy) in [
        ("shared", NetworkPolicy::Shared),
        ("none", NetworkPolicy::Isolated),
    ] {
        let mut w = Vec::new();
        assert_eq!(
            validate_network(
                &mut w,
                "t",
                NetworkField::Table(table(mode, &["api.example.com"], Some("90s")))
            ),
            Some(policy),
            "the posture itself is unchanged: this is a warning, not a verdict"
        );
        assert_eq!(w.len(), 1, "one warning naming every inert field: {w:?}");
        assert!(
            w[0].contains("`allow`, `ask_timeout`") && w[0].contains(mode),
            "the warning must name the fields and the posture that makes them inert: {:?}",
            w[0]
        );
    }
    // A bare posture table warns about nothing: there is nothing inert in it.
    let mut w = Vec::new();
    assert_eq!(
        validate_network(&mut w, "t", NetworkField::Table(table("shared", &[], None))),
        Some(NetworkPolicy::Shared)
    );
    assert!(w.is_empty(), "nothing inert, nothing to say: {w:?}");
}

#[test]
fn a_trusted_project_allowlist_is_classified() {
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_network_allow(&["github.com", "*.nixos.org", "1.2.3.4", "ex.com/p"]),
            TrustState::Trusted,
        )),
    );
    match &r.network {
        NetworkPolicy::Allowlist(a) => {
            assert!(a.permits("github.com", 443, "/"));
            assert!(a.permits("cache.nixos.org", 443, "/nar/x"));
            assert!(a.permits("1.2.3.4", 443, "/"));
            assert!(
                !a.permits("1.2.3.4", 80, "/"),
                "a bare IP defaults to the https port only"
            );
            assert!(a.permits("ex.com", 443, "/p"));
            assert!(
                !a.permits("ex.com", 443, "/other"),
                "URL rule is path-exact"
            );
            assert!(!a.permits("evil.com", 443, "/"));
        }
        other => panic!("expected an allowlist, got {other:?}"),
    }
    assert!(r.warnings.is_empty());
}

#[test]
fn an_untrusted_project_allowlist_is_dropped_with_a_warning() {
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((raw_network_allow(&["github.com"]), state)),
        );
        // The built-in default is a `deny` allowlist too, so equality against it — rather than a
        // `matches!` on the variant — is what proves the *rules* were dropped: the resolved policy
        // carries no allow entry, and `github.com` reaches nothing the built-in set does not.
        assert_eq!(
            r.network,
            NetworkPolicy::default(),
            "an untrusted project may not set an egress allowlist"
        );
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("network"));
    }
}

#[test]
fn a_trusted_project_deny_carves_out_of_allow() {
    // deny always wins: a broad allow with a deny carve-out blocks the carve-out. The table is the
    // *project* layer, which is what this test is named for and what its sibling
    // `a_trusted_project_allowlist_is_classified` also feeds; passed as the global layer, it would
    // leave the project argument an inert `RawConfig::default()`, the branch under test would never
    // run, and the assertions would be satisfied by the global one — which
    // `a_malformed_entry_in_either_list_is_dropped_keeping_the_valid_ones` covers below.
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_network_table(&["*.nixos.org"], &["evil.nixos.org"]),
            TrustState::Trusted,
        )),
    );
    match &r.network {
        NetworkPolicy::Allowlist(a) => {
            assert!(a.permits("cache.nixos.org", 443, "/"));
            assert!(!a.permits("evil.nixos.org", 443, "/"), "deny wins");
        }
        other => panic!("expected an allowlist, got {other:?}"),
    }
    assert!(r.warnings.is_empty());
}

#[test]
fn a_malformed_entry_in_either_list_is_dropped_keeping_the_valid_ones() {
    // global is trusted by location; a bad entry fails closed (that host stays
    // unreachable / its carve-out absent), the valid ones are kept, each drop named.
    let r = resolve_no_plugins(
        raw_network_table(&["github.com", "bad host"], &["evil.com", "also bad"]),
        None,
    );
    match &r.network {
        NetworkPolicy::Allowlist(a) => {
            assert_eq!(
                a.allow_rules().len(),
                1,
                "the malformed allow entry is dropped"
            );
            assert_eq!(
                a.deny_rules().len(),
                1,
                "the malformed deny entry is dropped"
            );
            assert!(a.permits("github.com", 443, "/"));
            assert!(!a.permits("evil.com", 443, "/"), "the kept deny still wins");
        }
        other => panic!("expected an allowlist, got {other:?}"),
    }
    assert_eq!(r.warnings.len(), 2);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("ignoring allow entry"))
    );
    assert!(r.warnings.iter().any(|w| w.contains("ignoring deny entry")));
}

/// A malformed `deny` entry under the **denylist** posture leaves the host it named reachable, and
/// the warning says so.
///
/// The sibling entries survive a drop, which is why the table is not thrown away over one of them:
/// that would lose the `deny` rules that did parse. What a drop cannot be is silent about its
/// direction — under `mode = "allow"` the deny list is the whole restriction, so the entry sbx
/// could not read is the one host its author believed blocked. sbx cannot guess that host, so the
/// one thing it owes the author is the consequence, named where the entry is dropped.
#[test]
fn a_malformed_deny_entry_under_the_denylist_posture_names_the_host_it_leaves_reachable() {
    let table = RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            mode: Some("allow".to_string()),
            deny: vec!["blocked-ok.example.com".into(), "blocked typo".into()],
            ..net_table_defaults()
        })),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(table, None);
    match &r.network {
        NetworkPolicy::Allowlist(a) => {
            assert_eq!(
                a.deny_rules().len(),
                1,
                "the parsed sibling survives the drop"
            );
            assert!(
                !a.permits("blocked-ok.example.com", 443, "/"),
                "the kept deny wins"
            );
            // Teeth: the posture under test is the one where a dropped `deny` opens a hole, so
            // the message that announces it cannot be read as redundant and removed.
            assert!(
                a.permits("other.example.com", 443, "/"),
                "allow-by-default is the posture under test"
            );
        }
        other => panic!("expected an allowlist, got {other:?}"),
    }
    let dropped = r
        .warnings
        .iter()
        .find(|w| w.contains("ignoring deny entry"))
        .unwrap_or_else(|| panic!("the drop is named: {:?}", r.warnings));
    assert!(
        dropped.contains("a launch stops rather than deny nothing for it"),
        "the drop names what it costs, not only that it happened: {dropped}"
    );
    assert_eq!(
        r.refusals,
        vec![dropped.clone()],
        "and a launch stops on it"
    );
}

/// A `deny` entry naming a host no request can name is dropped with the spelling to write, and the
/// warning names what the drop costs. Kept, it would deny nothing: a request to `1.1.1.1` names
/// another host, and one naming the entry's is refused as malformed.
#[test]
fn a_deny_entry_no_request_can_match_is_dropped_with_the_spelling_to_write() {
    let table = RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            mode: Some("allow".to_string()),
            deny: vec![
                "1.2.3.4".into(),
                "0x01010101".into(),
                "::ffff:1.1.1.1".into(),
            ],
            ..net_table_defaults()
        })),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(table, None);
    match &r.network {
        NetworkPolicy::Allowlist(a) => {
            assert_eq!(a.deny_rules().len(), 1, "the written address survives");
            assert!(!a.permits("1.2.3.4", 443, "/"), "the kept deny wins");
        }
        other => panic!("expected an allowlist, got {other:?}"),
    }
    let dropped: Vec<&String> = r
        .warnings
        .iter()
        .filter(|w| w.contains("ignoring deny entry"))
        .collect();
    assert_eq!(dropped.len(), 2, "{:?}", r.warnings);
    assert!(
        dropped
            .iter()
            .all(|w| w.contains("a launch stops rather than deny nothing for it")),
        "{dropped:?}"
    );
    assert_eq!(
        r.refusals.len(),
        2,
        "and a launch stops on each: {:?}",
        r.refusals
    );
    assert!(
        dropped.iter().any(|w| w.contains("ends in a number")),
        "{dropped:?}"
    );
    assert!(
        dropped.iter().any(|w| w.contains("write `1.1.1.1`")),
        "{dropped:?}"
    );
}

#[test]
fn an_unknown_network_mode_is_dropped_with_a_warning() {
    let r = resolve_no_plugins(
        RawConfig {
            network: Some(NetworkField::Table(NetworkTable {
                reserve: Default::default(),
                shared_credential: vec![],
                mute: vec![],
                http2: vec![],
                capture: None,
                websocket_secret: None,
                capture_max_kb: None,
                groups: Default::default(),
                rest: Default::default(),
                mode: Some("bogus".into()),
                allow: vec![],
                deny: vec![],
                ask_timeout: None,
                ask_notice: None,
                stats: None,
                default_methods: None,
                dns_cache_ttl: None,
                pool: None,
                idle_timeout: None,
                max_connections: None,
                body_max_mb: None,
                ca_roots: None,
            })),
            ..RawConfig::default()
        },
        None,
    );
    assert_eq!(r.network, NetworkPolicy::default());
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("unknown network mode"));
    assert_eq!(r.refusals, r.warnings, "and a launch stops on it");
}

#[test]
fn nixpkgs_source_validator() {
    for s in [
        "nixos-unstable",
        "nixos-23.11",
        "release-23.11",
        "master",
        "staging-next",
        "9ae611a455b90cf061d8f332b977e387bda8e1ca",
    ] {
        assert!(is_valid_nixpkgs_source(s), "{s} should be valid");
    }
    for s in [
        "",
        "github:NixOS/nixpkgs",
        "git+https://x",
        "path:/etc",
        "a b",
        "a;b",
    ] {
        assert!(!is_valid_nixpkgs_source(s), "{s} should be rejected");
    }
}

/// A nixpkgs source nix would not read as a branch is refused, as the engine's source too.
///
/// `nix flake metadata github:NixOS/nixpkgs/<value>` reads a value its reference parser refuses as
/// a path under the directory nix runs in: `..` would name `<project>/github:NixOS`, a flake the
/// project can carry, where nixpkgs is meant. The witnesses beside each refused spelling are ones
/// nix reads as a branch.
#[test]
fn a_nixpkgs_source_nix_would_read_as_a_path_is_refused() {
    for path_like in [".", "..", ".hidden", "-x", "a..b", "nixos.", "main.lock"] {
        assert!(
            !is_valid_nixpkgs_source(path_like),
            "{path_like} should be refused"
        );
        assert!(
            !is_valid_mise_engine(path_like),
            "{path_like} should be refused as the engine's source"
        );
    }
    for branch in ["_x", "x-", "a.b", "nixos-24.05", "main.locks"] {
        assert!(
            is_valid_nixpkgs_source(branch),
            "{branch} should be accepted"
        );
    }
}

/// 40 hex digits are a pin only in lowercase, the revision sbx reads. Nix reads them as a revision
/// whatever their case, so one with an uppercase digit is refused rather than tracked as a branch,
/// as the engine's source too, bare or under `github:NixOS/nixpkgs/`. Branch names of the same
/// length that are not all hex, or of hex one short of a revision, stay branches.
#[test]
fn a_revision_with_an_uppercase_digit_is_refused_not_tracked() {
    let rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    let mixed = format!("9A{}", &rev[2..]);
    for upper in [rev.to_uppercase(), mixed] {
        assert!(!is_valid_nixpkgs_source(&upper), "{upper}");
        assert!(!is_valid_mise_engine(&upper), "{upper}");
        let reference = format!("github:NixOS/nixpkgs/{upper}");
        assert!(!is_valid_mise_engine(&reference), "{reference}");
        // Each warning that drops it names the spelling that would be taken.
        let mut warnings = Vec::new();
        assert_eq!(
            validate::validate_nixpkgs(&mut warnings, "test", upper.clone()),
            None
        );
        assert_eq!(
            validate::validate_mise_engine(&mut warnings, "test", upper.clone()),
            None
        );
        for (field, warning) in ["nixpkgs", "engine"].iter().zip(&warnings) {
            assert!(
                warning.contains("a 40-hex revision in lowercase"),
                "{field}: {warning}"
            );
        }
        assert_eq!(warnings.len(), 2, "{warnings:?}");
    }
    assert!(is_valid_nixpkgs_source(rev));
    assert!(crate::store::is_pinned_revision(rev));
    let upper = rev.to_uppercase();
    for branch in ["G".repeat(40), upper[..39].to_string(), format!("{upper}A")] {
        assert!(is_valid_nixpkgs_source(&branch), "{branch}");
    }
}

#[test]
fn distro_locator_validator() {
    let digest = "a".repeat(64);
    let valid = [
        "oci:docker.io/library/debian:10".to_string(),
        "oci:ghcr.io/owner/repo:v1.2.3".to_string(),
        "oci:registry.example.com:8443/a/b/c:tag".to_string(),
        "oci:localhost:5000/img:tag".to_string(),
        "oci:localhost/img:tag".to_string(),
        format!("oci:quay.io/org/img@sha256:{digest}"),
    ];
    for s in &valid {
        assert!(is_valid_distro_source(s), "{s} should be valid");
    }
    let invalid = [
        String::new(),
        // no prefix: the scheme is what keeps a second image source additive
        "docker.io/library/debian:10".to_string(),
        // no registry: a bare name would resolve against whatever default a client carries
        "oci:debian:10".to_string(),
        // no reference: an unpinned name floats
        "oci:docker.io/library/debian".to_string(),
        "oci:docker.io/library/debian:".to_string(),
        // a path that climbs out of the repository it appears to name
        "oci:docker.io/library/../etc:10".to_string(),
        // a digest that is not one
        "oci:docker.io/library/debian@sha256:short".to_string(),
        format!("oci:docker.io/library/debian@md5:{digest}"),
        // a tag and a digest at once: the digest alone pins, so the doubled form is refused
        format!("oci:docker.io/library/debian:10@sha256:{digest}"),
        // an empty host, an uppercase repository, and characters a fetch must never see
        "oci:/library/debian:10".to_string(),
        "oci:docker.io/Library/debian:10".to_string(),
        "oci:docker.io/lib rary/debian:10".to_string(),
        "oci:docker.io/library/debian:10;rm".to_string(),
    ];
    for s in &invalid {
        assert!(!is_valid_distro_source(s), "{s} should be rejected");
    }
}

#[allow(clippy::too_many_arguments)]
fn raw_secret(
    from_env: Option<&str>,
    from_file: Option<&str>,
    to: &str,
    header: &str,
    ty: Option<&str>,
    prefix: Option<&str>,
) -> (String, RawHostSecret) {
    // Map the convenience params onto a `from` ref so the many call sites stay terse. The
    // host is returned alongside the secret, since it is the section key in the new shape.
    let from = match (from_env, from_file) {
        (Some(v), None) => Some(SecretFrom::One(format!("env://{v}"))),
        (None, Some(p)) => Some(SecretFrom::One(format!("file://{p}"))),
        (None, None) => None,
        (Some(_), Some(_)) => panic!("test helper: set at most one of from_env / from_file"),
    };
    (
        to.into(),
        RawHostSecret {
            from_bundle: None,
            by_other: None,
            rest: Default::default(),
            by: None,
            name: None,
            description: None,
            kind: Some("http-header".into()),
            key: None,
            from,
            header: Some(header.into()),
            value_type: ty.map(String::from),
            prefix: prefix.map(String::from),
            sign: None,
            optional: None,
        },
    )
}

/// Group `(host, secret)` pairs into a `[secret]` section, collapsing repeats of the same
/// host into a `[[secret."host"]]` array (so the duplicate-target and multi-header cases are
/// expressible).
fn raw_secret_section(secrets: Vec<(String, RawHostSecret)>) -> RawSecretSection {
    let mut hosts: BTreeMap<String, RawHostSecrets> = BTreeMap::new();
    for (host, s) in secrets {
        match hosts.remove(&host) {
            None => {
                hosts.insert(host, RawHostSecrets::One(s));
            }
            Some(RawHostSecrets::One(first)) => {
                hosts.insert(host, RawHostSecrets::Many(vec![first, s]));
            }
            Some(RawHostSecrets::Many(mut v)) => {
                v.push(s);
                hosts.insert(host, RawHostSecrets::Many(v));
            }
        }
    }
    RawSecretSection {
        defaults: None,
        hosts,
    }
}

/// A `RawConfig` declaring a network allowlist (so secrets are not dropped by the
/// allowlist dependency) plus the given secrets.
fn raw_secrets(allow: &[&str], secrets: Vec<(String, RawHostSecret)>) -> RawConfig {
    RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        secret: Some(raw_secret_section(secrets)),
        ..RawConfig::default()
    }
}

/// A `RawHostSecret` whose `from` is the given resolver-ref list, for the validation tests.
fn raw_secret_from(from: Vec<&str>) -> RawHostSecret {
    RawHostSecret {
        from_bundle: None,
        by_other: None,
        rest: Default::default(),
        by: None,
        name: None,
        description: None,
        kind: Some("http-header".into()),
        key: None,
        from: Some(SecretFrom::Many(
            from.into_iter().map(String::from).collect(),
        )),
        header: Some("Authorization".into()),
        value_type: Some("bearer".into()),
        prefix: None,
        sign: None,
        optional: None,
    }
}

/// Validate a host secret against empty defaults, for the source/parse tests. The host is a
/// fixed concrete target so the tests focus on the source form.
fn validate(secret: RawHostSecret) -> Result<HeaderSecret, String> {
    vhs("api.github.com", secret, &SecretDefaults::default())
}

/// A header name is an HTTP token (RFC 9110 §5.6.2). Anything else is refused where it is declared:
/// an h2 request refuses it when the header is added, and an h1 request head would carry it as
/// written, a field name no server parses as one.
#[test]
fn a_header_name_that_is_not_an_http_token_is_refused() {
    for bad in ["X-T\u{f6}ken", "X(Api)", "X\"Key"] {
        let mut secret = raw_secret_from(vec!["env://API_KEY"]);
        secret.header = Some(bad.into());
        let refused = validate(secret).err();
        assert!(
            refused
                .as_deref()
                .is_some_and(|e| e.contains("invalid `header` name")),
            "`{bad}` is taken for a header name: {refused:?}"
        );
    }
    let mut token = raw_secret_from(vec!["env://API_KEY"]);
    token.header = Some("X-Api-Key".into());
    assert!(validate(token).is_ok(), "a token is a header name");
}

/// `Host`, the framing headers and the hop-by-hop ones are sbx's to write, so no `[secret]` may
/// name one, in any spelling the injection path folds onto it: the value would take the place of
/// the request's target, its framing or its connection, and authenticate nothing.
#[test]
fn a_header_sbx_writes_itself_is_refused_as_a_secret_header() {
    for name in [
        "Host",
        "Content-Length",
        "content_length",
        "TRANSFER_ENCODING",
        "Trailer",
        "connection",
        "Proxy-Connection",
        "proxy_connection",
        "Proxy-Authorization",
        "proxy_authorization",
        "PROXY-AUTHENTICATE",
        "Upgrade",
        "te",
        "Expect",
    ] {
        let mut secret = raw_secret_from(vec!["env://API_KEY"]);
        secret.header = Some(name.into());
        let refused = validate(secret).err();
        assert!(
            refused
                .as_deref()
                .is_some_and(|e| e.contains("sbx's to write")),
            "`{name}` is taken for a credential's header: {refused:?}"
        );
    }
    for name in [
        "Authorization",
        "X-Tenant-Id",
        "x_api_key",
        "Hostname",
        "Content-Type",
    ] {
        let mut secret = raw_secret_from(vec!["env://API_KEY"]);
        secret.header = Some(name.into());
        assert!(
            validate(secret).is_ok(),
            "`{name}` is a credential's header"
        );
    }
}

/// `by_other` reads `bare` or `deny`, defaults to `bare`, and is refused without a `by`, where it
/// would say nothing.
#[test]
fn a_secrets_by_other_is_bare_or_deny_and_needs_a_by() {
    let with = |by: Option<&[&str]>, by_other: Option<&str>| {
        let mut secret = raw_secret_from(vec!["env://GH_TOKEN"]);
        secret.by = by.map(|by| AnyShape::Typed(by.iter().map(|s| s.to_string()).collect()));
        secret.by_other = by_other.map(|other| AnyShape::Typed(other.to_string()));
        validate(secret)
    };
    assert_eq!(with(Some(&["gh"]), None).unwrap().by_other, ByOther::Bare);
    assert_eq!(
        with(Some(&["gh"]), Some("bare")).unwrap().by_other,
        ByOther::Bare
    );
    assert_eq!(
        with(Some(&["gh"]), Some("deny")).unwrap().by_other,
        ByOther::Deny
    );
    let e = with(Some(&["gh"]), Some("refuse")).unwrap_err();
    assert!(e.contains("unknown `by_other`"), "{e}");
    let e = with(None, Some("deny")).unwrap_err();
    assert!(e.contains("`by_other` without `by`"), "{e}");
}

/// A `by` that lists nothing costs the entry, `by_other` or not: read as an absent one, the list
/// emptied to withhold a credential from its last program would hand it to every one.
#[test]
fn a_secret_whose_by_is_empty_is_left_out() {
    for by_other in ["", "by_other = \"deny\"\n"] {
        let secret = format!(
            "[secret.\"a.test\"]\nfrom = \"env://GH_TOKEN\"\nheader = \"Authorization\"\n\
             type = \"bearer\"\nby = []\n{by_other}"
        );
        let r = resolve_no_plugins(toml::from_str(&secret).unwrap(), None);
        assert!(r.declared_secrets.is_empty(), "{:?}", r.declared_secrets);
        let said: Vec<&String> = r.warnings.iter().filter(|w| w.contains("a.test")).collect();
        assert!(
            said.len() == 1 && said[0].contains("its `by` names no program"),
            "{by_other:?}: {:?}",
            r.warnings
        );
    }
}

/// `by` names programs in three forms, each checked as it is written; one that matches no form is
/// refused rather than kept as a program no executable could be.
#[test]
fn a_secrets_by_entries_are_a_name_an_absolute_path_or_a_sha256() {
    let with = |by: &[&str]| {
        let mut secret = raw_secret_from(vec!["env://GH_TOKEN"]);
        secret.by = Some(AnyShape::Typed(by.iter().map(|s| s.to_string()).collect()));
        validate(secret)
    };
    let digest = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        with(&["gh", "/usr/bin/git", &digest]).unwrap().by,
        vec!["gh".to_string(), "/usr/bin/git".to_string(), digest.clone()]
    );
    assert_eq!(
        validate(raw_secret_from(vec!["env://GH_TOKEN"]))
            .unwrap()
            .by,
        Vec::<String>::new()
    );
    for bad in [
        "",
        "bin/gh",
        "sha256:abc",
        &format!("sha256:{}", "AB".repeat(32)),
        "g\nh",
        "/",
        "/usr/bin/",
        "/usr//bin/gh",
        "/usr/./bin/gh",
        "/usr/bin/../gh",
        ".",
        "..",
    ] {
        let e = with(&[bad]).unwrap_err();
        assert!(e.contains("`by` entry"), "{bad:?}: {e}");
    }
}

/// A `by`, a `by_other` or a `sign` of a type it does not take costs the credential, wherever one is
/// declared, and nothing else of the file: dropped alone, the first two would hand the credential to
/// every program, and the third would send the signing key itself, as the header the defaults name.
#[test]
fn a_mistyped_restriction_of_a_credential_costs_the_credential() {
    const DEFAULTS: &str = "[secret.defaults]\nheader = \"X-Key\"\ntype = \"raw\"\n";
    for (field, lines) in [
        ("by", "by = \"gh\""),
        ("by", "by = [\"gh\", 5]"),
        ("by_other", "by = [\"gh\"]\nby_other = true"),
        ("sign", "sign = [\"s\"]"),
        // The same credential stands with none of them.
        ("", ""),
    ] {
        for table in [
            "[secret.\"h.test\"]",
            "[[secret.\"h.test\"]]",
            "[app.a.secret.\"h.test\"]",
            "[task.t.inject.\"h.test\"]",
            "[[app.a.task.t.inject.\"h.test\"]]",
        ] {
            let text = format!(
                "[env]\nKEEPME = \"yes\"\n[network]\nmode = \"deny\"\n[app.a]\ncmd = \"x\"\n\
                 [task.t]\ncmd = [\"/bin/true\"]\nnetwork = [\"h.test\"]\n\
                 [app.a.task.t]\ncmd = [\"/bin/true\"]\nnetwork = [\"h.test\"]\n\
                 {DEFAULTS}{table}\nfrom = \"env://KEY\"\n{lines}\n"
            );
            let mut dropped = Vec::new();
            let raw = schema::parse_layer(text.as_bytes(), &mut dropped).expect("the file loads");
            assert!(dropped.is_empty(), "{table} {lines}: {dropped:?}");
            let mut cfg = resolve_no_plugins(raw, None);
            let app = cfg.apps.remove("a").expect("the app stands");
            let kept = ("KEEPME".to_string(), "yes".to_string());
            assert!(cfg.env.contains(&kept), "{table} {lines}: {:?}", cfg.env);
            let secrets = cfg.secrets.iter().chain(&app.secrets).count();
            let tasks = cfg.tasks.iter().chain(&app.tasks);
            let injected: usize = tasks.map(|task| task.injections.len()).sum();
            if field.is_empty() {
                assert_eq!(secrets + injected, 1, "{table}");
                continue;
            }
            assert_eq!(secrets + injected, 0, "{table} {lines}");
            let why = format!("`{field}` is not of the type it takes");
            let said = cfg.warnings.iter().chain(&app.warnings);
            assert!(
                said.clone().any(|w| w.contains(&why)),
                "{table} {lines}: {:?}",
                said.collect::<Vec<_>>()
            );
        }
    }
}

/// The `[secret.defaults]` of an app says how its tasks' credentials are read as it does for the
/// app's own, whichever layer writes the app: the header of one a task injects, and where the terse
/// `key` of one in its environment is read.
#[test]
fn a_task_of_an_app_reads_its_credentials_by_the_defaults_of_the_app() {
    let layer = |own: &str| {
        format!(
            "[secret.defaults]\norder = [\"env\"]\nheader = \"X-Base\"\ntype = \"raw\"\n\
             [app.a]\ncmd = \"x\"\nnetwork = \"deny\"\n{own}[app.a.secret.\"h.test\"]\nkey = \"k\"\n\
             [app.a.task.t]\ncmd = [\"/bin/true\"]\nnetwork = [\"h.test\"]\n\
             secret = {{ K = \"k\" }}\ninject.\"h.test\".key = \"k\"\n"
        )
    };
    let own = "[app.a.secret.defaults]\norder = [\"file\"]\nheader = \"X-App\"\n\
               file.dir = \"/run/keys\"\n";
    let env = SecretSource::Env("k".to_string());
    let file = SecretSource::File(PathBuf::from("/run/keys/k"));
    for (own, header, read) in [("", "X-Base", env), (own, "X-App", file)] {
        let raw = || schema::parse(layer(own).as_bytes()).expect("the layer parses");
        let trusted = Some((raw(), TrustState::Trusted));
        for (at, cfg) in [
            ("profile", resolve_no_plugins(raw(), None)),
            ("project", resolve_no_plugins(RawConfig::default(), trusted)),
        ] {
            let app = &cfg.apps["a"];
            let [secret] = &app.secrets[..] else {
                panic!("{at}: {:?}", app.warnings);
            };
            let [task] = &app.tasks[..] else {
                panic!("{at}: {:?}", app.warnings);
            };
            for one in [secret, &task.injections[0]] {
                assert_eq!(one.header, header, "{at}");
                assert_eq!(one.sources, std::slice::from_ref(&read), "{at}");
            }
            assert_eq!(task.secrets[0].sources, std::slice::from_ref(&read), "{at}");
        }
    }

    // What a project adds to the app is read by the tables of the project, not by the profile's.
    let global = schema::parse(layer(own).as_bytes()).expect("the profile parses");
    let added = "[app.a.secret.\"p.test\"]\nkey = \"k\"\n\
                 [app.a.task.p]\ncmd = [\"/bin/true\"]\nnetwork = [\"p.test\"]\n\
                 inject.\"p.test\".key = \"k\"\n";
    let project = schema::parse(added.as_bytes()).expect("the project parses");
    let cfg = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    let app = &cfg.apps["a"];
    let sent = |set: &[HeaderSecret]| {
        let one = |s: &HeaderSecret| (s.to.to_string(), s.header.clone());
        set.iter().map(one).collect::<BTreeMap<_, _>>()
    };
    let expected = [("https://h.test", "X-App"), ("https://p.test", "X-Base")]
        .map(|(to, header)| (to.to_string(), header.to_string()));
    let expected = BTreeMap::from(expected);
    let injected = app.tasks.iter().flat_map(|task| sent(&task.injections));
    assert_eq!(
        injected.collect::<BTreeMap<_, _>>(),
        expected,
        "{:?}",
        app.warnings
    );
    assert_eq!(sent(&app.secrets), expected);
}

/// What a cage gets from `lower` under `upper`, each a layer's lines: the credentials, by
/// destination and header, the programs they are for, and the tasks; for the project over the
/// global config, an app's profile over it, and a project's table for the app over its profile.
fn layered(
    lower: &str,
    upper: &str,
    state: TrustState,
) -> Vec<(&'static str, Vec<String>, Vec<String>, Resolved)> {
    let parse = |text: &str| schema::parse_layer(text.as_bytes(), &mut Vec::new()).expect(text);
    let app =
        |text: &str| schema::parse_app(format!("cmd = \"x\"\n{text}").as_bytes()).expect(text);
    let under_app = |text: &str| {
        raw_with_app(
            "a",
            RawApp {
                cmd: None,
                ..app(text)
            },
        )
    };
    const DENY: &str = "network = \"deny\"\n";
    let baseline = |text: &str| parse(&format!("{DENY}{text}"));
    let with_app = |text: &str, profile: &str| RawConfig {
        app: raw_with_app("a", app(profile)).app,
        ..baseline(text)
    };
    let launched = |mut cfg: Resolved| {
        let app = cfg.apps.remove("a").expect("the app stands");
        cfg.merge_app(app);
        cfg
    };
    let all = [
        (
            "project over global",
            resolve_no_plugins(baseline(lower), Some((parse(upper), state))),
        ),
        (
            "profile over global",
            launched(resolve_no_plugins(with_app(lower, upper), None)),
        ),
        (
            "project app over global",
            launched(resolve_no_plugins(
                with_app(lower, ""),
                Some((under_app(upper), state)),
            )),
        ),
        (
            "project app over profile",
            launched(resolve_no_plugins(
                with_app("", lower),
                Some((under_app(upper), state)),
            )),
        ),
    ];
    let of = |cfg: &Resolved| {
        let secret = |s: &HeaderSecret| format!("{} {} {:?}", s.to, s.header, s.by);
        let mut secrets: Vec<String> = cfg.secrets.iter().map(secret).collect();
        secrets.sort();
        let tasks = cfg.tasks.iter().map(|t| t.name.clone()).collect();
        (secrets, tasks)
    };
    all.into_iter()
        .map(|(what, cfg)| {
            let (secrets, tasks) = of(&cfg);
            (what, secrets, tasks, cfg)
        })
        .collect()
}

/// A credential left out for a fault takes with it the one of a layer below it was written to
/// replace, which its `by` was to keep from the other programs: sent all the same, the restriction
/// would be lost. What it would have replaced is the credential for the same destination that writes
/// the same header, or every one for it when no header is said; the others stand.
#[test]
fn a_credential_left_out_takes_the_one_it_was_to_replace_with_it() {
    let entry = |lines: &str| format!("[[secret.\"h.test\"]]\nfrom = \"env://K\"\n{lines}\n");
    let lower = format!(
        "{}{}[secret.\"o.test\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\ntype = \"raw\"\n",
        entry("header = \"X-Key\"\ntype = \"raw\""),
        entry("header = \"X-Other\"\ntype = \"raw\"\nname = \"other\"")
    );
    let (key, other, elsewhere) = (
        "https://h.test X-Key []".to_string(),
        "https://h.test X-Other []".to_string(),
        "https://o.test X-Key []".to_string(),
    );
    let shaped = "header = \"x-key\"\ntype = \"raw\"\n";
    let not_used = "the secret a layer below declares for `https://h.test` is not used either";
    for (upper, left) in [
        (format!("{shaped}by = \"gh\""), vec![&other, &elsewhere]),
        (format!("{shaped}byy = [\"gh\"]"), vec![&other, &elsewhere]),
        (format!("{shaped}by = [\"a/b\"]"), vec![&other, &elsewhere]),
        (
            format!("{shaped}by = [\"gh\"]\nby_other = true"),
            vec![&other, &elsewhere],
        ),
        // No header is said: the signer names its own, and this one is not installed.
        ("sign = \"s\"".to_string(), vec![&elsewhere]),
        ("sign = [\"s\"]".to_string(), vec![&elsewhere]),
        ("type = \"raw\"".to_string(), vec![&elsewhere]),
    ] {
        for (what, secrets, _, cfg) in layered(&lower, &entry(&upper), TrustState::Trusted) {
            assert_eq!(secrets.iter().collect::<Vec<_>>(), left, "{what}: {upper}");
            let said = cfg.warnings.iter().filter(|w| w.contains(not_used));
            assert_eq!(said.count(), 1, "{what}: {upper}: {:?}", cfg.warnings);
        }
    }

    // One that stands replaces it, and says nothing of the kind.
    let sound = entry(&format!("{shaped}by = [\"gh\"]"));
    for (what, secrets, _, cfg) in layered(&lower, &sound, TrustState::Trusted) {
        let own = "https://h.test x-key [\"gh\"]".to_string();
        assert_eq!(secrets, [other.clone(), own, elsewhere.clone()], "{what}");
        assert!(!cfg.warnings.iter().any(|w| w.contains(not_used)), "{what}");
    }

    // One of a project that is not approved is not read, and takes nothing.
    let faulty = entry(&format!("{shaped}by = \"gh\""));
    for (what, secrets, _, _) in layered(&lower, &faulty, TrustState::Untrusted) {
        if what != "profile over global" {
            assert_eq!(
                secrets,
                [key.clone(), other.clone(), elsewhere.clone()],
                "{what}"
            );
        }
    }

    // The entries of one layer stand or fall each on its own, and the one at fault, which says no
    // header, takes every one below it.
    let beside = format!("{}{}", entry(shaped), entry("by = \"gh\""));
    for (what, secrets, _, _) in layered(&lower, &beside, TrustState::Trusted) {
        assert_eq!(
            secrets,
            ["https://h.test x-key []".to_string(), elsewhere.clone()],
            "{what}"
        );
    }
}

/// An entry left out whose `by_other` refuses the other programs would let their requests through,
/// so a launch stops on it, in every layer; under an app, that app's alone. One whose `by_other` is
/// `bare`, or that says none, costs the credential and no launch, and one that stands refuses for
/// itself.
#[test]
fn a_credential_left_out_that_refuses_the_other_programs_stops_the_launch() {
    let entry = |lines: &str| {
        format!("[secret.\"h.test\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\n{lines}\n")
    };
    let stops = |refusals: &[String]| {
        refusals
            .iter()
            .any(|r| r.contains("its `by_other` refuses"))
    };
    for (lines, stopped) in [
        ("type = \"raw\"\nby = \"gh\"\nby_other = \"deny\"", true),
        ("type = \"x\"\nby = [\"gh\"]\nby_other = \"deny\"", true),
        ("type = \"raw\"\nby = [\"gh\"]\nby_other = \"dny\"", true),
        ("type = \"raw\"\nby = [\"gh\"]\nby_other = true", true),
        ("type = \"raw\"\nby = \"gh\"\nby_other = \"bare\"", false),
        ("type = \"raw\"\nby = \"gh\"", false),
        ("type = \"raw\"\nby = [\"gh\"]\nby_other = \"deny\"", false),
    ] {
        let text = entry(lines);
        let parse = |text: &str| schema::parse(text.as_bytes()).expect("it parses");
        let project = |state| resolve_no_plugins(RawConfig::default(), Some((parse(&text), state)));
        assert_eq!(
            stops(&resolve_no_plugins(parse(&text), None).refusals),
            stopped,
            "{lines}"
        );
        assert_eq!(
            stops(&project(TrustState::Trusted).refusals),
            stopped,
            "{lines}"
        );
        assert!(!stops(&project(TrustState::Untrusted).refusals), "{lines}");

        let app = schema::parse_app(format!("cmd = \"x\"\n{text}").as_bytes()).expect("it parses");
        let global = resolve_no_plugins(raw_with_app("a", app), None);
        assert!(global.refusals.is_empty(), "the app's alone: {lines}");
        let app = &global.apps["a"];
        assert_eq!(stops(&app.refusals), stopped, "{lines}");
        assert!(
            app.refusals.iter().all(|r| app.warnings.contains(r)),
            "{lines}"
        );

        let mut cfg = resolve_no_plugins(RawConfig::default(), None);
        let over = super::overrides::Override::for_test(parse(&text));
        let refused = cfg.apply_override(over, None).err().unwrap_or_default();
        assert_eq!(stops(&refused), stopped, "{lines}");
    }
}

/// A task left out for a fault takes the one of a layer below it was written to replace with it: a
/// `stdout` written to be withheld would otherwise be shown by the task it was added to.
#[test]
fn a_task_left_out_takes_the_one_it_was_to_replace_with_it() {
    let task = |name: &str, lines: &str| format!("[task.{name}]\ncmd = [\"/bin/true\"]\n{lines}\n");
    let lower = format!("{}{}", task("t", ""), task("u", ""));
    for (lines, state, left) in [
        ("stdout = false", TrustState::Trusted, vec!["u"]),
        ("stdout = \"mask\"", TrustState::Trusted, vec!["u"]),
        ("stdout = \"hide\"", TrustState::Trusted, vec!["t", "u"]),
        ("stdout = false", TrustState::Untrusted, vec!["t", "u"]),
    ] {
        for (what, _, tasks, cfg) in layered(&lower, &task("t", lines), state) {
            if state == TrustState::Untrusted && what == "profile over global" {
                continue;
            }
            assert_eq!(tasks, left, "{what}: {lines}");
            let not_offered = "the task `t` a layer below declares is not offered either";
            let said = cfg.warnings.iter().filter(|w| w.contains(not_offered));
            assert_eq!(said.count(), 2 - left.len(), "{what}: {:?}", cfg.warnings);
        }
    }
}

// A credential with no `name` is still named — after its destination host, the section key — so
// the inventory and a redacted value always have something to print.
#[test]
fn a_secret_without_a_name_is_named_after_its_host() {
    let secret = validate(raw_secret_from(vec!["env://TOKEN"])).unwrap();
    assert_eq!(secret.name, "api.github.com");
    assert_eq!(secret.description, None);
}

/// A default name comes from the classified **host**, not from the raw section key.
///
/// A key may carry a path, and a path is held to nothing like `is_valid_hostname`: `classify`
/// accepts a `}` and the `${...}` spelling inside one. The name is rendered as `${name}` wherever a
/// value is withheld and into every diagnostic naming the credential, so a default taken from the
/// key could forge a placeholder. That is what `validate_secret_name` refuses for a name an author
/// writes, and the default does not go through that gate.
///
/// The other half of what a path could carry is closed one layer down: the rule grammar refuses a
/// control character in any entry, so a key spelling one is not classified at all. Both halves are
/// asserted here, because the second is the reason the first needs no hostile fixture of its own.
#[test]
fn a_default_secret_name_is_the_host_alone_and_never_a_path_the_key_carried() {
    let poisoned = vhs(
        "api.example.com/v1}${OTHER}",
        raw_secret_from(vec!["env://TOKEN"]),
        &SecretDefaults::default(),
    )
    .unwrap();
    assert_eq!(
        poisoned.name, "api.example.com",
        "the path, and everything a path may carry, is not part of the default name"
    );

    assert!(
        vhs(
            "api.example.com/v1\u{1b}[31m",
            raw_secret_from(vec!["env://TOKEN"]),
            &SecretDefaults::default(),
        )
        .is_err(),
        "a target carrying a control byte is refused by the grammar, not named after"
    );

    // A plain URL-scoped target takes the same route, so the rule is one rule and not a special
    // case for hostile input.
    let scoped = vhs(
        "api.example.com/v1",
        raw_secret_from(vec!["env://TOKEN"]),
        &SecretDefaults::default(),
    )
    .unwrap();
    assert_eq!(scoped.name, "api.example.com");
}

// An explicit name and description survive validation; the description is the label the inventory
// prints beside the name.
#[test]
fn an_explicit_name_and_description_are_kept() {
    let mut raw = raw_secret_from(vec!["env://TOKEN"]);
    raw.name = Some("gh_token".into());
    raw.description = Some("Read-only GitHub API token".into());
    let secret = validate(raw).unwrap();
    assert_eq!(secret.name, "gh_token");
    assert_eq!(
        secret.description.as_deref(),
        Some("Read-only GitHub API token")
    );
}

// The name is rendered into output as `${name}`, so a character that could close the placeholder
// or drive a terminal is refused at validation rather than reaching a text sink.
#[test]
fn a_name_carrying_a_placeholder_or_control_character_is_refused() {
    for bad in ["gh}token", "gh token", "gh\ntoken", "gh$token", ""] {
        let mut raw = raw_secret_from(vec!["env://TOKEN"]);
        raw.name = Some(bad.into());
        assert!(
            validate(raw).is_err(),
            "a name of {bad:?} must be refused — it is rendered into output"
        );
    }
}

// A description is a label, not a document: control characters and the characters that reorder a
// line become spaces (so it can neither forge a second output line, nor emit an escape sequence,
// nor lay the words after it out backwards), whitespace runs collapse, and the result is capped.
// A sloppy description is cleaned, never a reason to drop the credential.
#[test]
fn a_description_is_flattened_to_one_capped_line() {
    let mut raw = raw_secret_from(vec!["env://TOKEN"]);
    raw.description = Some("first\nsecond\t\tthird\u{1b}[31m\u{202e}dlrow\u{2066}x\u{200f}".into());
    let secret = validate(raw).unwrap();
    assert_eq!(
        secret.description.as_deref(),
        Some("first second third [31m dlrow x")
    );

    let mut long = raw_secret_from(vec!["env://TOKEN"]);
    long.description = Some("x".repeat(500));
    let capped = validate(long).unwrap().description.unwrap();
    assert_eq!(capped.chars().count(), 200, "the description is capped");
}

/// A signer plugin writing exactly `sets`, for the credential-dedup tests. Only the fields the
/// dedup reads are meaningful; the rest are the empty defaults.
fn dedup_signer(name: &str, sets: &[&str]) -> crate::plugins::signer::SignerPlugin {
    crate::plugins::signer::SignerPlugin {
        name: name.to_string(),
        dir: PathBuf::from(format!("/data/plugins/{name}")),
        exec: PathBuf::from(format!("/data/plugins/{name}/sign")),
        sandbox: Default::default(),
        signer: crate::plugins::signer::SignerSpec {
            sets_headers: sets.iter().map(|s| (*s).to_string()).collect(),
            sees_headers: Vec::new(),
            reads_secret: false,
            body_digest: None,
        },
        version: None,
        description: None,
        host: Default::default(),
    }
}

/// A validated signed declaration for one host, signed by a plugin named `name` that writes `sets`.
fn dedup_declared(name: &str, sets: &[&str]) -> HeaderSecret {
    let reg = PluginRegistry::with_signers([dedup_signer(name, sets)]);
    let mut raw = raw_secret_from(vec!["env://K"]);
    raw.header = None;
    raw.value_type = None;
    raw.sign = Some(AnyShape::Typed(name.to_string()));
    vhs_with(raw, &reg).expect("a signed declaration")
}

/// The dedup asks what a declaration *writes*, not what it is named by.
///
/// A signed declaration's `header` is only the first its plugin's manifest lists. Compared by it,
/// two signers for one host whose manifests lead with different headers and agree on a later one
/// would read as unrelated, and both would go on the wire, putting two copies of the shared header
/// on the request. That is the exact collision this function exists to prevent, on the declarations
/// most likely to produce it: a signer writes several headers by design.
#[test]
fn two_signers_sharing_any_header_on_one_host_are_deduped() {
    let declared = dedup_declared;

    // Different first headers, one shared later one: the shared header would be written twice.
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    upsert_secret(
        &mut out,
        &mut warnings,
        "global config",
        declared("alpha", &["Authorization", "X-Date"]),
    );
    upsert_secret(
        &mut out,
        &mut warnings,
        "global config",
        declared("beta", &["X-Date", "Signature"]),
    );
    assert_eq!(
        out.len(),
        1,
        "one header, one credential: the later declaration replaces the earlier"
    );
    assert!(
        warnings.iter().any(|w| w.contains("X-Date")),
        "and the shared header is named: {warnings:?}"
    );

    // Two signers to one host that share no header are two credentials, and both apply.
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    upsert_secret(
        &mut out,
        &mut warnings,
        "global config",
        declared("alpha", &["Authorization"]),
    );
    upsert_secret(
        &mut out,
        &mut warnings,
        "global config",
        declared("beta", &["Signature"]),
    );
    assert_eq!(out.len(), 2, "nothing collides, nothing is dropped");
    assert!(
        !warnings.iter().any(|w| w.contains("overrides")),
        "and nothing is reported as overridden: {warnings:?}"
    );
}

/// A declaration supersedes *every* one it collides with, not just the first.
///
/// Two signers to one host that share no header are two credentials, and both legitimately stand. A
/// third signer writing both their headers collides with both, and superseding only the first would
/// leave the second still injecting its header beside the new signer's own copy of it — the
/// duplicate on the wire reached the long way round.
#[test]
fn a_signer_writing_two_headers_supersedes_both_declarations_that_wrote_them() {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let add = |out: &mut Vec<HeaderSecret>, warnings: &mut Vec<String>, name, sets: &[&str]| {
        upsert_secret(out, warnings, "global config", dedup_declared(name, sets));
    };
    add(&mut out, &mut warnings, "alpha", &["Authorization"]);
    add(&mut out, &mut warnings, "beta", &["Signature"]);
    assert_eq!(
        out.len(),
        2,
        "these two share no header, so nothing collides"
    );

    add(
        &mut out,
        &mut warnings,
        "gamma",
        &["Authorization", "Signature"],
    );
    assert_eq!(
        out.len(),
        1,
        "the later signer writes both headers, so it supersedes both earlier writers: {:?}",
        out.iter().map(|s| s.headers()).collect::<Vec<_>>()
    );
    assert_eq!(
        out[0].headers(),
        vec!["Authorization", "Signature"],
        "and what survives is the later declaration, in the first collider's place"
    );
    for header in ["Authorization", "Signature"] {
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("overrides") && w.contains(header)),
            "each superseded declaration is named by the header that made it collide, \
             and `{header}` is not: {warnings:?}"
        );
    }
}

// Two credentials may legally share a name (it is a label, not a key), but a redacted value
// prints only the name — so the reader could not tell which was withheld. Warn, naming both
// destinations, and keep both.
#[test]
fn two_secrets_sharing_a_name_warn_and_both_survive() {
    let mut a = raw_secret_from(vec!["env://A"]);
    a.name = Some("shared".into());
    let mut b = raw_secret_from(vec!["env://B"]);
    b.name = Some("shared".into());
    let first = vhs("api.github.com", a, &SecretDefaults::default()).unwrap();
    let second = vhs("api.npmjs.org", b, &SecretDefaults::default()).unwrap();

    let mut out = Vec::new();
    let mut warnings = Vec::new();
    upsert_secret(&mut out, &mut warnings, "global config", first);
    upsert_secret(&mut out, &mut warnings, "global config", second);

    assert_eq!(out.len(), 2, "both credentials are kept");
    assert_eq!(warnings.len(), 1, "the name clash warns once: {warnings:?}");
    let w = &warnings[0];
    assert!(w.contains("shared"), "the warning names the name: {w}");
    assert!(w.contains("api.github.com"), "and the first target: {w}");
    assert!(w.contains("api.npmjs.org"), "and the second target: {w}");
}

/// Two credentials for one host take its name unless they are given one, so the warning tells them
/// apart by the header each writes, and names the field that ends it.
#[test]
fn two_unnamed_secrets_of_one_host_are_told_apart_by_their_header() {
    let mut a = raw_secret_from(vec!["env://A"]);
    a.header = Some("Authorization".into());
    let mut b = raw_secret_from(vec!["env://B"]);
    b.header = Some("X-Tenant-Id".into());
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    for raw in [a, b] {
        let secret = vhs("api.example.com", raw, &SecretDefaults::default()).unwrap();
        upsert_secret(&mut out, &mut warnings, "global config", secret);
    }
    assert_eq!(out.len(), 2, "both credentials are kept");
    let [warning] = &warnings[..] else {
        panic!("the name clash warns once: {warnings:?}");
    };
    for told in [
        "`Authorization` -> ",
        "`X-Tenant-Id` -> ",
        "a `name` of its own",
    ] {
        assert!(warning.contains(told), "{told}: {warning}");
    }
}

/// Every message that heads a table by its name spells the header as TOML reads it: a name that is
/// not a bare key is quoted, since `[exec.python3.14]` is a table `14` under `exec.python3`. A bare
/// name is left as it is.
#[test]
fn a_message_heads_a_table_the_way_toml_reads_it() {
    let reg = PluginRegistry::with([plugin("ab1"), plugin("a.b1")]);
    for name in ["ab", "a.b"] {
        // `@1` stands for the key of the first name, and `~1` for the name itself.
        let fill = |text: &str| {
            (1..=9).fold(text.to_string(), |text, n| {
                let key = match name {
                    "ab" => format!("ab{n}"),
                    _ => format!("\"a.b{n}\""),
                };
                text.replace(&format!("@{n}"), &key)
                    .replace(&format!("~{n}"), &format!("{name}{n}"))
            })
        };
        let layer = |text: &str| {
            let mut dropped = Vec::new();
            let raw = schema::parse_layer(fill(text).as_bytes(), &mut dropped).expect("a layer");
            assert_eq!(dropped, [""; 0]);
            raw
        };
        let global = layer(
            "[broker.@1]\ntypo = 1\n[broker.@2]\nsocket = \"x\"\n\
             [broker.@3]\nsocket = \"/run/x\"\nsecret = \"zzz\"\n[broker.@4]\nsocket = \"tcp://\"\n\
             [plugin.@1]\ntypo = 1\n[secret.defaults.resolver.@2]\nlocator = \"x\"\n\
             [packages]\n@1 = \"mise:x\"\n@3 = \"deb:https://h.test/a.deb\"\n\
             @4 = \"binary:https://h.test/a\"\n@7 = \"deb:resolve\"\n@8 = \"deb:resolve\"\n\
             [deb.@1]\nlibs = [\"x\"]\n[deb.@2]\nlibs = [\"x\"]\n\
             [deb.@3]\nlibs = [\"x y\", \"z+\"]\nmain = \"/a\"\n[binary.@4]\nmain = \"x\"\n\
             [deb.@5]\nresolve = [\"x\"]\n[deb.@6]\nresolve = [\"x\"]\nlibs = [\"x\"]\n\
             [deb.@7]\nmain = \"b\"\n\
             [task.t1]\ncmd = [\"x\"]\nspawn = [\"ls\"]\n[task.t1.exec.\"~1*\"]\nspawn = [\"ls\"]\n\
             [task.t2]\ncmd = [\"~1\"]\nspawn = [\"ls\"]\n[task.t2.exec.@1]\nspawn = [\"ls\"]\n\
             [task.t3]\ncmd = [\"x\"]\nspawn = [\"~1\"]\n[task.t3.exec.@1]\ntypo = 1\n\
             [task.t4]\ncmd = [\"x\"]\nspawn = [\"~1\"]\n[task.t4.exec.@1]\n\
             [task.t5]\ncmd = [\"x\"]\nspawn = [\"~1\"]\n[task.t5.exec.@1]\nspawn = []\n\
             [task.t6]\ncmd = [\"x\"]\nspawn = [\"ls\"]\n[task.t6.exec.@1]\nspawn = [\"ls\"]\n\
             [task.t7]\ncmd = [\"x\"]\nspawn = [\"~1\"]\n[task.t7.exec.@1]\nspawn = [\"*\"]\n",
        );
        let project = layer("[broker.@1]\nsocket = \"/x\"\nsecret = \"env://X\"\n[broker.@9]\n");
        let resolved = super::resolve(global, Some((project, TrustState::Trusted)), &reg);
        let mut said = resolved.warnings;
        let (first, third) = (fill("~1"), fill("~3"));
        said.extend(broker_name_fault(&first.repeat(40)));
        said.extend(broker_target(&first, "~/x", None, None).err());
        let inline = BTreeMap::from([(first.clone(), Default::default())]);
        said.extend(load::inline_bundles_ignored(&inline, true));
        let sent = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            let owned = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string()));
            owned.collect()
        };
        let programs = sent(&[(&first, "mise:x"), ("q", "nix:x"), (&third, "nix:x y")]);
        let asked = [first.clone(), third.clone()];
        validated_programs(&first, &asked, &programs, &mut said);
        let asked = schema::RawPluginConfig {
            env: sent(&[("V", "1")]),
            ..Default::default()
        };
        host_config_for(&first, &Default::default(), &asked, &mut said);
        for locator in ["{key}/{x", "{x}", "x"] {
            let raw = raw_plugin_defaults(&[&first], &first, Some(locator));
            let defaults = SecretDefaults::from_raw(&raw);
            said.push(vhs_with_defaults(terse("k"), &defaults, &reg).unwrap_err());
        }
        let long = fill("~1").repeat(40);
        let long = match name {
            "ab" => long,
            _ => format!("\"{long}\""),
        };
        for wanted in [
            "ignoring `[broker.@1] socket` —",
            "ignoring `[broker.@1] secret` —",
            "ignoring `[broker.@9]` — no `[broker.@9] socket` in the global config",
            "unknown key `typo` in `[broker.@1]`",
            &format!("`[broker.{long}]` has a name of"),
            "`[broker.@1]` names no `socket`",
            "`[broker.@3] secret`: ",
            "`[broker.@4] socket`: ",
            "`[broker.@1] socket` cannot be resolved",
            "`[broker.@2] socket` is `x`",
            "unknown key `typo` under `[plugin.@1]`",
            "`[plugin.@1]`: no secret uses",
            "`[plugin.@1] env`: ignoring `V`",
            "`[plugin.@1] programs`: ignoring `@1 = \"mise:x\"`",
            "`[plugin.@1] programs`: ignoring `q` —",
            "`[plugin.@1] programs`: ignoring `@3 = \"nix:x y\"`",
            "an inline [bundle.@1] in ",
            "`[secret.defaults.resolver.@2]`: no installed",
            "`[secret.defaults.resolver.@1] locator` `{key}/{x` opens",
            "`[secret.defaults.resolver.@1] locator` names `{x}`",
            "`[secret.defaults.resolver.@1] locator` `x` never writes",
            "`[exec.\"~1*\"]` is a pattern",
            "`[exec.@1]` is the command itself",
            "`[exec.@1]` holds `typo`",
            "`[exec.@1]` declares nothing",
            "`[exec.@1]` allows nothing, which is what having no section for `~1`",
            "`[exec.@1]` says what `~1` may run",
            "`[exec.@1]`'s `spawn` lists `*`",
            "ignoring `libs` in [deb.@1] — `~1` is a ",
            "ignoring `libs` in [deb.@2] — no `~2` in",
            "attribute `x y` in [deb.@3]",
            "attribute `z+` in [deb.@3]",
            "ignoring `main` in [deb.@3] — `/a`",
            "ignoring `main` in [binary.@4] —",
            "ignoring [deb.@5] — no matching `@5 = \"deb:resolve\"` in",
            "ignoring `resolve` in [deb.@6] — no matching",
            "ignoring [deb.@7]: the `resolve` command is empty",
            "needs a `[deb.@8]` table",
        ] {
            let wanted = fill(wanted);
            assert!(
                said.iter().any(|w| w.contains(&wanted)),
                "{wanted} in {said:#?}"
            );
        }
    }
}

/// [`validate_host_secret`] with no installed plugins — the default for the secret tests,
/// which exercise the built-in resolvers. The plugin-scheme tests build a registry explicitly.
fn vhs(
    host: &str,
    secret: RawHostSecret,
    defaults: &SecretDefaults,
) -> Result<HeaderSecret, String> {
    validate_host_secret(host, &secret, defaults, &PluginRegistry::default())
}

/// [`resolve`] with no installed plugins — the default for the layering tests.
fn resolve_no_plugins(global: RawConfig, project: Option<(RawConfig, TrustState)>) -> Resolved {
    super::resolve(global, project, &PluginRegistry::default())
}

/// A project's `[mise]` is dropped, like `[bundle.*]` and `[network.groups]` — and, like them, it
/// has to be named. The engine installs every `mise:` tool in every cage, so it is honored from the
/// global config alone; an author who writes it in `.sbx.toml` has picked nothing, and the only
/// signal that says so is the warning. Nothing else can: `mise` is a *known* field of `RawConfig`,
/// so it deserializes normally and never reaches the unknown-key net.
#[test]
fn a_project_mise_table_is_dropped_and_named() {
    let project = RawConfig {
        mise: Some(super::schema::RawMise {
            engine: Some("nixos-24.05".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));

    assert_eq!(
        r.mise_engine, None,
        "the project layer never picks the engine: {:?}",
        r.mise_engine
    );
    let named = r
        .warnings
        .iter()
        .find(|w| w.contains("`[mise]`"))
        .unwrap_or_else(|| panic!("the dropped table is named: {:?}", r.warnings));
    assert!(named.contains(PROJECT_CONFIG), "{named}");
    assert!(
        named.contains("global config"),
        "the warning says where the table is honored: {named}"
    );
}

/// A config carrying nothing but a zone, for the layering test below.
fn zoned(zone: &str) -> RawConfig {
    RawConfig {
        timezone: Some(zone.to_string()),
        ..Default::default()
    }
}

#[test]
fn the_timezone_layers_from_any_source_and_a_bad_name_leaves_the_zone_in_effect() {
    // `timezone` is a **free** field, so this asserts the property the security postures beside it
    // do NOT have: an *untrusted* project's zone applies. The reason is in the schema — the value
    // reads nothing from the host — so a future gate on this field has to break this test
    // deliberately.
    let r = resolve_no_plugins(zoned("Europe/Paris"), None);
    assert_eq!(r.timezone.as_deref(), Some("Europe/Paris"));
    assert_eq!(r.timezone_origin, Provenance::Global);

    let r = resolve_no_plugins(
        zoned("Europe/Paris"),
        Some((zoned("Asia/Tokyo"), TrustState::Untrusted)),
    );
    assert_eq!(r.timezone.as_deref(), Some("Asia/Tokyo"));
    assert_eq!(r.timezone_origin, Provenance::Project);

    // No layer named one: the field stays unset, and it is the *launcher* that turns that into UTC
    // — so a test reading `Some("UTC")` here would be asserting the wrong layer's job.
    let r = resolve_no_plugins(RawConfig::default(), None);
    assert_eq!(r.timezone, None);
    assert_eq!(r.timezone_origin, Provenance::Default);

    // A value that is not a zone name is dropped with a warning and the layer below stands. Each of
    // these would otherwise become a link target under the zone database: the traversal and the
    // absolute path are the two that matter, the rest pin the charset.
    for bad in [
        "../../etc/shadow",
        "/etc/shadow",
        "Europe/../etc",
        "Europe/Paris/",
        "",
        "Europe/Paris\n",
        "Europe Paris",
        "Europe/Paris;rm -rf /",
    ] {
        let r = resolve_no_plugins(
            zoned("Europe/Paris"),
            Some((zoned(bad), TrustState::Trusted)),
        );
        assert_eq!(
            r.timezone.as_deref(),
            Some("Europe/Paris"),
            "{bad:?} must not take effect"
        );
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("not an IANA zone name")),
            "{bad:?} must say why it was dropped: {:?}",
            r.warnings
        );
    }

    // And the names that ARE zones, including the awkward ones the charset has to admit: three
    // segments, a `+`, and a hyphen.
    for good in [
        "UTC",
        "Europe/Paris",
        "America/Argentina/Salta",
        "Etc/GMT+3",
        "America/Port-au-Prince",
    ] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((zoned(good), TrustState::Trusted)),
        );
        assert_eq!(r.timezone.as_deref(), Some(good), "{good} is a zone name");
        assert!(
            r.warnings.is_empty(),
            "{good} must not warn: {:?}",
            r.warnings
        );
    }

    // The one-shot override, the last layer and the one the guide tells a reader to use. The
    // overlay fold that carries it is a hand-written field list: the compiler catches an unnamed
    // field there, nothing catches a named one that is never applied.
    let base = resolve_no_plugins(zoned("Europe/Paris"), None);
    let r = with_override(base, zoned("Asia/Tokyo"));
    assert_eq!(r.timezone.as_deref(), Some("Asia/Tokyo"));
    assert_eq!(r.timezone_origin, Provenance::Override);

    // And a bad one is not fatal here, unlike a scalar *security* posture: it warns, and the layer
    // below stands, because falling back to a resolvable zone is the fail-closed direction.
    let base = resolve_no_plugins(zoned("Europe/Paris"), None);
    let r = with_override(base, zoned("../../etc/shadow"));
    assert_eq!(r.timezone.as_deref(), Some("Europe/Paris"));
    assert_eq!(r.timezone_origin, Provenance::Global);
}

#[test]
fn a_baseline_only_field_written_under_an_app_says_so_instead_of_vanishing() {
    // The motivating case is `timezone`, and it is the shape of the problem rather than one field:
    // an app profile is a subset of the baseline schema, so a key a reader met in the guide can be
    // real *and* have no effect here. Dropped by serde without a word, its only symptom would be
    // the value not applying.
    let global: RawConfig = toml::from_str(
        "[app.demo]\ncmd = \"demo\"\ntimezone = \"Europe/Paris\"\nmemory_maxx = \"8G\"\n",
    )
    .unwrap();
    let r = resolve_no_plugins(global, None);
    let app = &r.apps["demo"];
    for key in ["timezone", "memory_maxx"] {
        assert!(
            app.warnings.iter().any(|w| w.contains(key)),
            "`{key}` must be named, not dropped in silence: {:?}",
            app.warnings
        );
    }
    // And the baseline is untouched by it: a zone written in the wrong place sets no zone.
    assert_eq!(r.timezone, None);

    // The keys an app *does* know stay silent, or the message would be noise on every profile.
    let global: RawConfig =
        toml::from_str("[app.demo]\ncmd = \"demo\"\ngui = \"wayland\"\nhome_scope = \"project\"\n")
            .unwrap();
    let r = resolve_no_plugins(global, None);
    assert!(
        r.apps["demo"].warnings.is_empty(),
        "a well-spelled profile must not warn: {:?}",
        r.apps["demo"].warnings
    );
}

// --- one-shot override application (`apply_override` / `apply_override_channel`) ---

/// Apply a one-shot override built from `raw` onto a resolved config, returning the result.
///
/// Expects the override to be valid (the hard-error path is covered by its own test).
fn with_override(mut resolved: Resolved, raw: RawConfig) -> Resolved {
    resolved
        .apply_override(Override::for_test(raw), None)
        .expect("the override applies");
    resolved
}

#[test]
fn a_one_shot_forward_remap_moves_the_resolved_host_port() {
    // The headline path, end to end: a profile publishes its dashboard on the port the caged
    // server listens on, that port is taken on this machine, and `--forward 9200:9119` republishes
    // the SAME caged service on a free one for this launch. It has to *move* the forward, not add
    // a second: adding would leave 9119 bound and the launch would still fail closed on it.
    let r = with_override(
        resolve_no_plugins(raw_forward(&[9119]), None),
        raw_forward_entries(&[RawForward::Remap("9200:9119".into())]),
    );
    assert_eq!(
        r.forward,
        vec![ForwardPort {
            host: 9200,
            cage: 9119
        }],
        "the override moves the forward rather than opening a second hole"
    );
    assert_eq!(r.forward_origin, Provenance::Override);

    // And the other half of the keyed rule: a cage port the config does not forward is *added*,
    // leaving the config's own forwards where they were.
    let r = with_override(
        resolve_no_plugins(raw_forward(&[9119]), None),
        raw_forward_entries(&[RawForward::Remap("3080:4096".into())]),
    );
    assert_eq!(
        r.forward,
        vec![
            ForwardPort {
                host: 3080,
                cage: 4096
            },
            ForwardPort::same(9119),
        ],
        "an override naming an unforwarded cage port adds it and disturbs nothing"
    );
}

#[test]
fn a_one_shot_override_resolves_global_egress_groups() {
    // An override is the invoker's word, and it outranks every config layer — so it could always
    // have written a group's hosts out by hand. What it gains here is the *name*: `@ci` on a launch
    // line reads against the same vocabulary `sbx net groups` prints, which is what makes a
    // one-shot widening auditable afterwards. The vocabulary still comes from the global config;
    // the override defines nothing.
    //
    // Several references in one list, mixed with a literal host, because that is how a launch line
    // is actually written: each entry is expanded on its own, so the list is the union of every
    // group it names plus whatever it spells out.
    let mut global = RawConfig::default();
    declare_groups(
        &mut global,
        &[
            ("ci", &["{*} a.example.com:443", "{*} b.example.com:443"]),
            ("mirror", &["{*} c.example.org:443"]),
        ],
    );
    let base = resolve_no_plugins(global, None);
    let r = with_override(
        base,
        RawConfig {
            network: Some(net_field(
                "deny",
                &["@ci", "@mirror", "{*} direct.example.net:443"],
                &[],
            )),
            ..RawConfig::default()
        },
    );
    let NetworkPolicy::Allowlist(policy) = &r.network else {
        panic!("a filtering posture: {:?}", r.network);
    };
    let hosts: Vec<String> = policy.allow_rules().iter().map(|r| r.to_string()).collect();
    for host in [
        "a.example.com",
        "b.example.com",
        "c.example.org",
        "direct.example.net",
    ] {
        assert!(
            hosts.iter().any(|h| h.contains(host)),
            "the list must carry {host}: {hosts:?}"
        );
    }
}

#[test]
fn one_undefined_reference_does_not_take_its_neighbours_down() {
    // The drop is per entry, not per list: a typo among several references must cost exactly the
    // group it names. Losing the whole list would be the fail-open direction on a `deny`, and on an
    // `allow` it would silently close doors the launch asked for by name.
    let mut global = RawConfig::default();
    declare_groups(&mut global, &[("ci", &["{*} a.example.com:443"])]);
    let base = resolve_no_plugins(global, None);
    let r = with_override(
        base,
        RawConfig {
            network: Some(net_field("deny", &["@nope", "@ci"], &[])),
            ..RawConfig::default()
        },
    );
    let NetworkPolicy::Allowlist(policy) = &r.network else {
        panic!("a filtering posture: {:?}", r.network);
    };
    let hosts: Vec<String> = policy.allow_rules().iter().map(|r| r.to_string()).collect();
    assert!(
        hosts.iter().any(|h| h.contains("a.example.com")),
        "the defined group survives its neighbour: {hosts:?}"
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("@nope")),
        "and the miss is still named: {:?}",
        r.warnings
    );
}

#[test]
fn an_override_reference_to_an_undefined_group_is_dropped_with_a_warning() {
    // The other half of the contract: the override reads the global vocabulary, it does not get a
    // private one. A name no group defines is dropped and named, so an `allow` list that meant to
    // open something ends up opening nothing rather than opening it by accident.
    let base = resolve_no_plugins(RawConfig::default(), None);
    let r = with_override(
        base,
        RawConfig {
            network: Some(net_field("deny", &["@nope"], &[])),
            ..RawConfig::default()
        },
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("@nope")),
        "the undefined reference must be named: {:?}",
        r.warnings
    );
    let NetworkPolicy::Allowlist(policy) = &r.network else {
        panic!("a filtering posture: {:?}", r.network);
    };
    assert!(
        policy.allow_rules().is_empty(),
        "and nothing opened: {:?}",
        policy.allow_rules()
    );
}

/// A one-shot table that names a `mode` rebuilds the policy exactly as a config layer does, so it
/// gives up the same settings, and says so under its own source label. It is the plane where a
/// reader is least likely to expect it, since the same table without its `mode` adds to the
/// policy instead.
#[test]
fn a_one_shot_override_says_what_its_network_table_gives_up() {
    let table = |capture: Option<&str>, allow: &[&str]| {
        NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mode: Some("deny".to_string()),
            allow: allow.iter().map(|h| h.to_string()).collect(),
            capture: capture.map(str::to_string),
            mute: vec![],
            http2: vec![],
            capture_max_kb: None,
            websocket_secret: None,
            groups: Default::default(),
            rest: Default::default(),
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: None,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })
    };
    let with_capture = RawConfig {
        network: Some(table(Some("bodies"), &[])),
        ..RawConfig::default()
    };
    let one_rule = RawConfig {
        network: Some(table(None, &["example.com"])),
        ..RawConfig::default()
    };
    let applied = with_override(resolve_no_plugins(with_capture, None), one_rule);
    let said = applied
        .warnings
        .iter()
        .find(|w| w.contains("replaces the layer below"))
        .unwrap_or_else(|| panic!("the override plane says it too: {:?}", applied.warnings));
    assert!(said.starts_with("override: "), "{said}");
    assert!(
        said.contains("setting it carried does not apply here: `capture`"),
        "{said}"
    );
}

/// The configuration the two override tests below lay a one-shot `network` over: a filtering
/// policy with two rules of its own and a group of hosts that are one service.
fn a_policy_with_rules_and_a_shared_credential_group() -> Resolved {
    let base: RawConfig = toml::from_str(
        "[network]\nmode = \"deny\"\nallow = [\"app.example.test\", \"api.example.test\"]\n\
         shared_credential = [[\"app.example.test\", \"api.example.test\"]]\n",
    )
    .expect("the base parses");
    resolve_no_plugins(base, None)
}

/// `--config 'network.capture = "headers"'` is the documented way to watch an app's traffic for one
/// launch. Read as a policy of its own, that table would replace the configured one and drop every
/// rule and group of the app it is meant to observe, so the app under observation would not be the
/// app at all. A table with no `mode` amends instead.
#[test]
fn a_mode_less_one_shot_network_table_adds_to_the_policy_rather_than_replacing_it() {
    let applied = with_override(
        a_policy_with_rules_and_a_shared_credential_group(),
        toml::from_str("network.capture = \"headers\"\n").expect("the override parses"),
    );
    let NetworkPolicy::Allowlist(policy) = &applied.network else {
        panic!("still a filtering posture: {:?}", applied.network);
    };
    assert_eq!(
        policy.capture_level(),
        crate::sandbox::control::CaptureLevel::Headers,
        "the override's own setting applies"
    );
    assert_eq!(
        policy.allow_rules().iter().filter(|r| !r.builtin).count(),
        2,
        "the configured rules stay: {:?}",
        policy.allow_rules()
    );
    assert!(
        !policy.shared_credential().is_empty(),
        "the configured group stays"
    );
    assert!(
        !applied
            .warnings
            .iter()
            .any(|w| w.contains("replaces the whole") || w.contains("replaces the layer below")),
        "nothing is replaced, so nothing is reported dropped: {:?}",
        applied.warnings
    );
}

/// An `http2` entry for port 0, plain or wildcard, is malformed: no CONNECT names that port, so the
/// entry is dropped with the warning the field promises rather than kept as one that matches
/// nothing. Every entry misread is reported together.
#[test]
fn an_http2_entry_for_port_zero_is_dropped_with_a_warning() {
    let r = resolve_no_plugins(
        toml::from_str(
            "[network]\nmode = \"deny\"\nhttp2 = [\"h.example.test:0\", \"*.w.example.test:0\", \
             \"ok.example.test:443\"]\n",
        )
        .expect("the layer parses"),
        None,
    );
    let NetworkPolicy::Allowlist(policy) = &r.network else {
        panic!("a filtering posture: {:?}", r.network);
    };
    let kept: Vec<String> = policy.http2_hosts().iter().map(|h| h.display()).collect();
    let mut wrong = Vec::new();
    if kept != ["ok.example.test:443"] {
        wrong.push(format!("kept {kept:?}"));
    }
    for entry in ["h.example.test:0", "*.w.example.test:0"] {
        if !r
            .warnings
            .iter()
            .any(|w| w.contains("malformed `http2` entry") && w.contains(entry))
        {
            wrong.push(format!("no warning for `{entry}`"));
        }
    }
    assert!(wrong.is_empty(), "{}: {:?}", wrong.join("; "), r.warnings);
}

/// A table that amends adds its lists to the ones below, the groups and `http2` hosts included.
/// Were those two set rather than extended, a layer naming one group of its own would drop the
/// groups of the bundle it is laid over, and the app's sign-in would break at its next request.
#[test]
fn an_amending_network_table_adds_its_groups_and_http2_hosts_to_the_ones_below() {
    let base: RawConfig = toml::from_str(
        "[network]\nmode = \"deny\"\nhttp2 = [\"grpc.example.test\"]\n\
         shared_credential = [[\"app.example.test\", \"api.example.test\"]]\n",
    )
    .expect("the base parses");
    let applied = with_override(
        resolve_no_plugins(base, None),
        toml::from_str(
            "[network]\nhttp2 = [\"rpc.other.test\"]\n\
             shared_credential = [[\"one.other.test\", \"two.other.test\"]]\n",
        )
        .expect("the override parses"),
    );
    let NetworkPolicy::Allowlist(policy) = &applied.network else {
        panic!("still a filtering posture: {:?}", applied.network);
    };
    for host in ["app.example.test", "one.other.test"] {
        assert!(
            policy
                .shared_credential()
                .iter()
                .any(|group| group.iter().any(|h| h == host)),
            "the group naming {host} is kept: {:?}",
            policy.shared_credential()
        );
    }
    assert_eq!(
        policy.http2_hosts().len(),
        2,
        "both layers' h2 hosts: {:?}",
        policy.http2_hosts()
    );
}

/// A posture that replaces the table keeps the `shared_credential` groups when it declares none. A
/// group opens no host. Without the groups, the leak tripwire under `--net allow` would refuse an
/// app's own session token on its way between the hosts of one service, which the configuration it
/// replaces lets through: the posture meant to open the network would break the sign-in.
#[test]
fn a_replacing_one_shot_posture_keeps_the_shared_credential_groups() {
    for (spelling, text) in [
        ("--net allow", "network = \"allow\"\n"),
        ("a mode-only table", "network.mode = \"allow\"\n"),
        (
            "a rule list",
            "[network]\nmode = \"deny\"\nallow = [\"other.example.test\"]\n",
        ),
    ] {
        let applied = with_override(
            a_policy_with_rules_and_a_shared_credential_group(),
            toml::from_str(text).expect("the override parses"),
        );
        let NetworkPolicy::Allowlist(policy) = &applied.network else {
            panic!("{spelling}: a filtering posture: {:?}", applied.network);
        };
        assert!(
            policy
                .shared_credential()
                .iter()
                .any(|group| group.iter().any(|h| h == "app.example.test")),
            "{spelling}: the group survives the replacement: {:?}",
            policy.shared_credential()
        );
    }
}

#[test]
fn a_set_but_invalid_override_security_value_is_a_hard_error_and_mutates_nothing() {
    // The fail-closed contract on the security half: a typo'd `network` value has no safe
    // fallback — it must be a hard error, never a silent revert to the (possibly wider) baseline.
    // The baseline is declared `shared` rather than left to the (filtering) built-in default, so a
    // silent revert would be visible: reverting to the default would *narrow* the posture, and the
    // contract is that nothing moves at all.
    let mut resolved = resolve_no_plugins(raw_network("shared"), None);
    assert_eq!(resolved.network, NetworkPolicy::Shared);
    let errs = resolved
        .apply_override(
            Override::for_test(RawConfig {
                network: Some(NetworkField::Posture("nonee".into())),
                ..RawConfig::default()
            }),
            None,
        )
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("network")),
        "the error should name the offending field: {errs:?}"
    );
    // and nothing was applied — the baseline posture stands (never a silent wider fallback).
    assert_eq!(resolved.network, NetworkPolicy::Shared);
    assert_eq!(resolved.network_origin, Provenance::Global);
}

/// `[observe] record` layers the way `[redact]` does: the global config sets it, a **trusted**
/// project may change it, an untrusted one is refused and named, and a `--config` blob (trusted by
/// invocation) is the final word. The gate matters more here than the value does: the process
/// lens's record is the cage's own command lines, and a project sbx does not trust does not get to
/// decide they are kept on the owner's disk.
#[test]
fn the_session_record_is_a_security_field_layered_like_the_redaction_floor() {
    let observe = |record: bool| RawConfig {
        observe: Some(schema::RawObserve {
            record: Some(record),
            rest: Default::default(),
        }),
        ..RawConfig::default()
    };

    // The default: nothing keeps a record, and no layer claims the setting.
    let off = resolve_no_plugins(RawConfig::default(), None);
    assert!(!off.observe_record);
    assert_eq!(off.observe_record_origin, Provenance::Default);

    // The global config is trusted by location.
    let global = resolve_no_plugins(observe(true), None);
    assert!(global.observe_record);
    assert_eq!(global.observe_record_origin, Provenance::Global);

    // A trusted project may turn it back off.
    let trusted = resolve_no_plugins(observe(true), Some((observe(false), TrustState::Trusted)));
    assert!(!trusted.observe_record);
    assert_eq!(trusted.observe_record_origin, Provenance::Project);

    // An untrusted one may not turn it on, and the refusal is named rather than silent.
    let untrusted = resolve_no_plugins(
        RawConfig::default(),
        Some((observe(true), TrustState::Untrusted)),
    );
    assert!(
        !untrusted.observe_record,
        "an untrusted project set the record posture"
    );
    assert_eq!(untrusted.observe_record_origin, Provenance::Default);
    assert!(
        untrusted.warnings.iter().any(|w| w.contains("`[observe]`")),
        "the refusal names the table: {:?}",
        untrusted.warnings
    );

    // A `--config` blob outranks both.
    let overridden = with_override(resolve_no_plugins(observe(false), None), observe(true));
    assert!(overridden.observe_record);
    assert_eq!(overridden.observe_record_origin, Provenance::Override);
}

/// A `--config` blob may move the redaction floor for one launch (trusted by invocation), and an
/// unusable value is fatal rather than a silent revert: an override that meant to move the floor
/// and instead left the baseline's would watch the launch to a depth nobody chose.
#[test]
fn an_override_redaction_floor_applies_and_a_zero_is_a_hard_error() {
    let redact = |min_len: u64| RawConfig {
        redact: Some(schema::RawRedact {
            min_len: Some(min_len),
            rest: Default::default(),
        }),
        ..RawConfig::default()
    };

    let applied = with_override(resolve_no_plugins(redact(16), None), redact(4));
    assert_eq!(applied.redact_min_len, 4);
    assert_eq!(applied.redact_min_len_origin, Provenance::Override);

    let mut resolved = resolve_no_plugins(redact(16), None);
    let errs = resolved
        .apply_override(Override::for_test(redact(0)), None)
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("redact.min_len")),
        "the error names the offending field: {errs:?}"
    );
    assert_eq!(resolved.redact_min_len, 16, "and nothing was applied");
    assert_eq!(resolved.redact_min_len_origin, Provenance::Global);
}

#[test]
fn an_override_dbus_flag_applies_the_bool() {
    // `--dbus` (bare = true) stands up the in-cage portal for one launch (trusted by invocation).
    // `dbus` is a bool, so — unlike `gui`/`network` — no value can be invalid at this layer; a
    // bad `--dbus=incage`-style string is rejected earlier, at flag parse (see overrides.rs).
    let mut resolved = resolve_no_plugins(RawConfig::default(), None);
    assert!(!resolved.dbus);
    resolved
        .apply_override(
            Override::for_test(RawConfig {
                dbus: Some(true),
                ..RawConfig::default()
            }),
            None,
        )
        .unwrap();
    assert!(resolved.dbus);
    assert_eq!(resolved.dbus_origin, Provenance::Override);
}

#[test]
fn an_override_proc_posture_applies_and_beats_the_baseline_both_directions() {
    use crate::proc_policy::ProcMode;
    use schema::ProcField;

    // Raise: a baseline with no proc (`off`) is lifted to `enforce` by the override — the final
    // word — and the origin stamps `Override`.
    let mut raised = resolve_no_plugins(RawConfig::default(), None);
    assert_eq!(raised.proc.mode, ProcMode::Off);
    raised = with_override(
        raised,
        RawConfig {
            proc: Some(ProcField::Mode("enforce".into())),
            ..RawConfig::default()
        },
    );
    assert_eq!(raised.proc.mode, ProcMode::Enforce);
    assert_eq!(raised.proc_origin, Provenance::Override);

    // Lower/disable: a globally-declared `enforce` baseline can be turned *off* for one launch by
    // the override (top authority by invocation — the parity with `--gpu=false`).
    let global = RawConfig {
        proc: Some(ProcField::Mode("enforce".into())),
        ..RawConfig::default()
    };
    let mut disabled = resolve_no_plugins(global, None);
    assert_eq!(disabled.proc.mode, ProcMode::Enforce);
    disabled = with_override(
        disabled,
        RawConfig {
            proc: Some(ProcField::Mode("off".into())),
            ..RawConfig::default()
        },
    );
    assert_eq!(disabled.proc.mode, ProcMode::Off);
    assert_eq!(disabled.proc_origin, Provenance::Override);
}

#[test]
fn a_mode_less_override_proc_table_inherits_the_baseline_mode() {
    use crate::proc_policy::ProcMode;
    use schema::{ProcField, ProcTable};

    // A `--config` blob's `[proc]\ndeny=[…]` with no `mode` keeps the baseline's effective mode
    // (here a global `enforce`), so the override does not silently reset the posture to `off`. Its
    // lists are the ones it declares: they replace those of the baseline.
    let global = RawConfig {
        proc: Some(ProcField::Table(ProcTable {
            mode: Some("enforce".into()),
            allow: vec![],
            deny: vec!["wget".into(), "nc".into()],
            rest: BTreeMap::new(),
        })),
        ..RawConfig::default()
    };
    let resolved = with_override(
        resolve_no_plugins(global, None),
        RawConfig {
            proc: Some(ProcField::Table(ProcTable {
                mode: None,
                allow: vec![],
                deny: vec!["curl".into()],
                rest: BTreeMap::new(),
            })),
            ..RawConfig::default()
        },
    );
    assert_eq!(resolved.proc.mode, ProcMode::Enforce);
    let deny: Vec<&str> = resolved
        .proc
        .deny
        .iter()
        .map(|rule| rule.as_str())
        .collect();
    assert_eq!(deny, ["curl"]);
    assert_eq!(resolved.proc_origin, Provenance::Override);
}

#[test]
fn a_set_but_invalid_override_proc_mode_is_a_hard_error_and_mutates_nothing() {
    use crate::proc_policy::ProcMode;
    use schema::ProcField;

    // A mistyped proc mode has no safe fallback: keeping the baseline (here `enforce`) would run a
    // *different* posture than the user's explicit intent, so it is fatal — never a silent revert.
    let global = RawConfig {
        proc: Some(ProcField::Mode("enforce".into())),
        ..RawConfig::default()
    };
    let mut resolved = resolve_no_plugins(global, None);
    let errs = resolved
        .apply_override(
            Override::for_test(RawConfig {
                proc: Some(ProcField::Mode("enfroce".into())),
                ..RawConfig::default()
            }),
            None,
        )
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("proc")),
        "the error should name the offending field: {errs:?}"
    );
    // and nothing was applied — the baseline posture stands.
    assert_eq!(resolved.proc.mode, ProcMode::Enforce);
    assert_eq!(resolved.proc_origin, Provenance::Global);
}

#[test]
fn a_set_but_invalid_override_channel_is_a_hard_error() {
    let mut resolved = resolve_no_plugins(RawConfig::default(), None);
    let err = resolved
        .apply_override_channel(&Override::for_test(RawConfig {
            nixpkgs: Some("git+https://evil".into()),
            ..RawConfig::default()
        }))
        .unwrap_err();
    assert!(err.contains("nixpkgs"), "{err}");
    assert_eq!(resolved.nixpkgs_override, None);
}

#[test]
fn an_additive_override_field_fails_closed_by_skipping_a_bad_entry() {
    // An override's *additive* fields (a relative bind here) fail closed — the bad entry is
    // dropped with a warning, not a hard error, because a missing bind is less capability, never
    // a wider posture. So this must still be `Ok` (unlike an invalid scalar posture).
    let resolved = resolve_no_plugins(RawConfig::default(), None);
    let before = resolved.binds.len();
    let r = with_override(
        resolved,
        RawConfig {
            binds: vec![RawBind::Path("relative/path".into())],
            ..RawConfig::default()
        },
    );
    assert_eq!(r.binds.len(), before, "the relative bind is dropped");
    assert!(
        r.warnings.iter().any(|w| w.contains("override")),
        "the dropped bind should be warned: {:?}",
        r.warnings
    );
}

#[test]
fn an_override_replaces_the_network_posture_and_beats_a_trusted_project() {
    // A trusted project sets an allowlist; the override forces `none`. The override wins, and the
    // winning posture is stamped `Override` for `sbx config show`.
    let project = RawConfig {
        network: Some(net_field("deny", &["github.com"], &[])),
        ..RawConfig::default()
    };
    let resolved = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    assert!(matches!(resolved.network, NetworkPolicy::Allowlist(_)));
    let r = with_override(
        resolved,
        RawConfig {
            network: Some(NetworkField::Posture("none".into())),
            ..RawConfig::default()
        },
    );
    assert_eq!(r.network, NetworkPolicy::Isolated);
    assert_eq!(r.network_origin, Provenance::Override);
}

#[test]
fn an_override_beats_an_app_overlay() {
    // The flagship: `sbx app <name> --config network="shared"` must beat the app's own posture,
    // because the override is applied *after* the app overlay merges.
    let app = raw_app(
        &["true"],
        &[],
        &[],
        &[],
        Some(net_field("deny", &["github.com"], &[])),
    );
    let mut resolved = resolve_no_plugins(raw_with_app("demo", app), None);
    let app_cfg = resolved.apps.remove("demo").expect("the app resolves");
    resolved.merge_app(app_cfg);
    assert!(matches!(resolved.network, NetworkPolicy::Allowlist(_)));
    let r = with_override(
        resolved,
        RawConfig {
            network: Some(NetworkField::Posture("shared".into())),
            ..RawConfig::default()
        },
    );
    assert_eq!(r.network, NetworkPolicy::Shared);
    assert_eq!(r.network_origin, Provenance::Override);
}

#[test]
fn an_override_upserts_env_over_the_baseline_with_override_provenance() {
    let resolved = resolve_no_plugins(
        RawConfig {
            env: BTreeMap::from([("FOO".to_string(), "base".to_string())]),
            ..RawConfig::default()
        },
        None,
    );
    let r = with_override(
        resolved,
        RawConfig {
            env: BTreeMap::from([
                ("FOO".to_string(), "over".to_string()),
                ("NEW".to_string(), "1".to_string()),
            ]),
            ..RawConfig::default()
        },
    );
    assert_eq!(
        r.env
            .iter()
            .find(|(k, _)| k == "FOO")
            .map(|(_, v)| v.as_str()),
        Some("over")
    );
    assert_eq!(r.env_layer.get("FOO").copied(), Some(Provenance::Override));
    assert_eq!(r.env_layer.get("NEW").copied(), Some(Provenance::Override));
}

#[test]
fn an_override_gui_and_limits_win_and_are_stamped_override() {
    let resolved = resolve_no_plugins(RawConfig::default(), None);
    let r = with_override(
        resolved,
        RawConfig {
            gui: Some("wayland".into()),
            limits: Some(schema::RawLimits {
                rest: Default::default(),
                memory_high: None,
                memory_max: None,
                tasks_max: Some(schema::RawLimit::Number(4096)),
            }),
            ..RawConfig::default()
        },
    );
    assert_eq!(r.gui, GuiPolicy::Wayland);
    assert_eq!(r.gui_origin, Provenance::Override);
    assert_eq!(r.limits.tasks_max.as_deref(), Some("4096"));
    assert_eq!(r.limits_origin.tasks_max, Provenance::Override);
}

/// A limit given for one launch that is no limit stops it, whichever of the three it is: the one
/// the configuration sets may be wider than the one asked for.
#[test]
fn an_override_limit_that_is_no_limit_is_a_hard_error() {
    let limits =
        |text: &str| -> RawConfig { toml::from_str(&format!("[limits]\n{text}")).unwrap() };
    let below = "memory_high = \"8G\"\nmemory_max = \"16G\"\ntasks_max = 4096";
    for (field, given) in [
        ("memory_high", "90"),
        ("memory_max", "\"8X\""),
        ("tasks_max", "\"many\""),
    ] {
        let mut resolved = resolve_no_plugins(limits(below), None);
        let kept = resolved.limits.clone();
        let given = limits(&format!("{field} = {given}"));
        let errs = resolved
            .apply_override(Override::for_test(given), None)
            .expect_err(field);
        let named = format!("invalid value for `limits.{field}` — refusing to launch");
        assert!(errs[0].contains(&named), "{errs:?}");
        assert_eq!(resolved.limits, kept, "{field}: nothing was applied");
        let from = &resolved.limits_origin;
        for from in [from.memory_high, from.memory_max, from.tasks_max] {
            assert_eq!(from, Provenance::Global, "{field}");
        }
    }
}

#[test]
fn an_override_relaxes_seccomp_and_grants_a_device_stamped_override() {
    // Trusted by invocation: a one-shot override may relax the denylist and grant a device that a
    // config file gates trusted-only. Both land, stamped `Override`.
    let resolved = resolve_no_plugins(RawConfig::default(), None);
    assert!(resolved.seccomp.is_empty() && resolved.devices.is_empty());
    let r = with_override(
        resolved,
        RawConfig {
            seccomp: raw_seccomp(&["ptrace"]).seccomp,
            devices: raw_devices(&["/dev/kvm"]).devices,
            ..RawConfig::default()
        },
    );
    assert!(
        r.seccomp.tokens().iter().any(|t| t == "ptrace"),
        "the override relaxes the denylist: {:?}",
        r.seccomp.tokens()
    );
    assert_eq!(r.seccomp_origin, Provenance::Override);
    assert_eq!(r.devices, vec![PathBuf::from("/dev/kvm")]);
    assert_eq!(r.devices_origin, Provenance::Override);
}

#[test]
fn an_override_seccomp_and_devices_union_onto_a_trusted_baseline() {
    // The override *adds* to what a trusted global already granted (the additive/union model),
    // never dropping the baseline's relaxation or device.
    let resolved = resolve_no_plugins(
        RawConfig::default(),
        Some((
            RawConfig {
                seccomp: raw_seccomp(&["unshare"]).seccomp,
                devices: raw_devices(&["/dev/dri"]).devices,
                ..RawConfig::default()
            },
            TrustState::Trusted,
        )),
    );
    let r = with_override(
        resolved,
        RawConfig {
            seccomp: raw_seccomp(&["ptrace"]).seccomp,
            devices: raw_devices(&["/dev/kvm"]).devices,
            ..RawConfig::default()
        },
    );
    let toks = r.seccomp.tokens();
    assert!(
        toks.iter().any(|t| t == "unshare") && toks.iter().any(|t| t == "ptrace"),
        "both the baseline and override relaxations survive: {toks:?}"
    );
    assert_eq!(
        r.devices,
        vec![PathBuf::from("/dev/dri"), PathBuf::from("/dev/kvm")],
        "the override device unions onto the baseline's, sorted"
    );
}

#[test]
fn an_override_with_a_malformed_seccomp_or_device_fails_closed() {
    // Additive fields: a bad token/path is warned and skipped (Ok), less relaxation not more —
    // never a hard error like a scalar posture.
    let resolved = resolve_no_plugins(RawConfig::default(), None);
    let r = with_override(
        resolved,
        RawConfig {
            seccomp: raw_seccomp(&["not_a_syscall"]).seccomp,
            devices: raw_devices(&["/etc/shadow"]).devices,
            ..RawConfig::default()
        },
    );
    assert!(
        r.seccomp.is_empty(),
        "an unknown token grants no relaxation"
    );
    assert!(r.devices.is_empty(), "a non-/dev path grants no device");
    assert!(
        r.warnings.iter().filter(|w| w.contains("override")).count() >= 2,
        "both bad entries warn: {:?}",
        r.warnings
    );
}

#[test]
fn the_override_channel_pins_nixpkgs_authoritatively() {
    let mut resolved = resolve_no_plugins(RawConfig::default(), None);
    assert_eq!(resolved.nixpkgs_override, None);
    resolved
        .apply_override_channel(&Override::for_test(RawConfig {
            nixpkgs: Some("nixos-23.11".into()),
            ..RawConfig::default()
        }))
        .expect("a valid channel applies");
    assert_eq!(resolved.nixpkgs_override.as_deref(), Some("nixos-23.11"));
    // The project still pins nothing: what a launch, a roll or a view reads as its pin is not this.
    assert_eq!(resolved.nixpkgs_project, None);
}

#[test]
fn an_empty_override_leaves_the_resolved_config_untouched() {
    let resolved = resolve_no_plugins(RawConfig::default(), None);
    let (net, origin, warns) = (
        resolved.network.clone(),
        resolved.network_origin,
        resolved.warnings.len(),
    );
    let r = with_override(resolved, RawConfig::default());
    assert_eq!(r.network, net);
    assert_eq!(r.network_origin, origin);
    assert_eq!(r.warnings.len(), warns);
}

#[test]
fn the_egress_stats_toggle_defaults_on_and_is_gated_trusted_only() {
    // A `[network]` table carrying an explicit `stats` value.
    let net = |stats: Option<bool>| RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["github.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats,
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
        ..RawConfig::default()
    };

    // Default: nothing set → recording is on.
    assert!(resolve_no_plugins(RawConfig::default(), None).egress_stats);
    // A bare-string posture carries no `stats` key → stays on.
    assert!(resolve_no_plugins(raw_network("deny"), None).egress_stats);
    // Global `stats = false` (trusted by location) → off.
    assert!(!resolve_no_plugins(net(Some(false)), None).egress_stats);
    // A TRUSTED project may turn its own audit off.
    assert!(
        !resolve_no_plugins(
            RawConfig::default(),
            Some((net(Some(false)), TrustState::Trusted))
        )
        .egress_stats
    );
    // An UNTRUSTED project's `stats = false` is dropped with its whole `[network]` table — it
    // cannot disable the auditing of its own egress.
    assert!(
        resolve_no_plugins(
            RawConfig::default(),
            Some((net(Some(false)), TrustState::Untrusted))
        )
        .egress_stats
    );
    // Layering: a trusted project's `stats = true` overrides a global `false`.
    assert!(
        resolve_no_plugins(
            net(Some(false)),
            Some((net(Some(true)), TrustState::Trusted))
        )
        .egress_stats
    );
}

/// The floor a needle must clear, its default, and the gate: raising it drops credentials out of
/// the tripwires, so an untrusted project may not touch it.
#[test]
fn the_redaction_floor_defaults_to_eight_and_is_gated_trusted_only() {
    let redact = |min_len: u64| RawConfig {
        redact: Some(schema::RawRedact {
            min_len: Some(min_len),
            rest: Default::default(),
        }),
        ..RawConfig::default()
    };

    // Nothing set → the built-in floor, and `sbx config` says so rather than naming a layer.
    let base = resolve_no_plugins(RawConfig::default(), None);
    assert_eq!(base.redact_min_len, 8);
    assert_eq!(base.redact_min_len_origin, Provenance::Default);

    // Global (trusted by location) → honored, in both directions.
    let lowered = resolve_no_plugins(redact(4), None);
    assert_eq!(lowered.redact_min_len, 4);
    assert_eq!(lowered.redact_min_len_origin, Provenance::Global);
    assert_eq!(resolve_no_plugins(redact(32), None).redact_min_len, 32);

    // A TRUSTED project may set its own floor, and it replaces the global one.
    let project = resolve_no_plugins(redact(4), Some((redact(20), TrustState::Trusted)));
    assert_eq!(project.redact_min_len, 20);
    assert_eq!(project.redact_min_len_origin, Provenance::Project);

    // An UNTRUSTED project's floor is dropped: raising it is how a project would stop sbx watching
    // its own egress for the credentials sbx injects on its behalf.
    let untrusted = resolve_no_plugins(redact(4), Some((redact(64), TrustState::Untrusted)));
    assert_eq!(untrusted.redact_min_len, 4, "the global floor stands");
    assert!(
        untrusted.warnings.iter().any(|w| w.contains("[redact]")),
        "the drop is named, never silent: {:?}",
        untrusted.warnings
    );
}

/// Zero is not a stricter floor but a meaningless one — a zero-length needle matches at every
/// offset — so it is refused and the floor in effect stands.
#[test]
fn a_zero_redaction_floor_is_refused_and_the_layer_below_stands() {
    let redact = |min_len: u64| RawConfig {
        redact: Some(schema::RawRedact {
            min_len: Some(min_len),
            rest: Default::default(),
        }),
        ..RawConfig::default()
    };

    let global = resolve_no_plugins(redact(0), None);
    assert_eq!(global.redact_min_len, 8, "the built-in floor is kept");
    assert_eq!(global.redact_min_len_origin, Provenance::Default);
    assert!(
        global.warnings.iter().any(|w| w.contains("min_len")),
        "and the refusal is stated: {:?}",
        global.warnings
    );

    // A trusted project's zero leaves the global floor in place, not the built-in one.
    let over_global = resolve_no_plugins(redact(16), Some((redact(0), TrustState::Trusted)));
    assert_eq!(over_global.redact_min_len, 16);
    assert_eq!(over_global.redact_min_len_origin, Provenance::Global);
}

/// A misspelled key inside `[redact]` is a floor the author asked for and did not get, which is the
/// case where silence costs the most.
#[test]
fn an_unknown_key_under_redact_is_named() {
    let raw = RawConfig {
        redact: Some(schema::RawRedact {
            min_len: None,
            rest: [("min_length".to_string(), schema::RawIgnored)]
                .into_iter()
                .collect(),
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(raw, None);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("min_length") && w.contains("[redact]")),
        "the unknown key is named under its table: {:?}",
        r.warnings
    );
}

/// A host secret that declares a key sbx does not know is left out and the key is named, wherever
/// one is declared: `byy` may be the `by` that narrows it, and read without it the entry would hand
/// the credential to every program. The secret beside it still stands, no launch stops on it, and
/// one of a task's `inject` costs the task. An untrusted project's section is counted, not read, so
/// its keys are not named.
#[test]
fn a_host_secret_with_a_key_sbx_does_not_know_is_left_out_and_the_key_named() {
    let shape = "header = \"X-Key\"\ntype = \"raw\"\n";
    let text = format!(
        "[secret.\"sound.example\"]\nfrom = \"env://S\"\n{shape}by = [\"git\"]\n\
         [secret.\"one.example\"]\nfrom = \"env://ONE\"\n{shape}byy = [\"git\"]\n\
         [secret.\"one.example\".nested]\na = 1\n\
         [[secret.\"many.example\"]]\nfrom = \"env://M\"\n{shape}\
         [[secret.\"many.example\"]]\nfrom = \"env://N\"\ntype = \"raw\"\nheader = \"X-N\"\n\
         manytypo = true\n\
         [secret.\"bare.example\"]\nfrom = \"env://B\"\ntype = \"raw\"\nheder = \"X-Key\"\n\
         [secret.\"line\\nbreak.example\"]\nfrom = \"env://L\"\n{shape}\"bad\\nkey\" = 1\n\
         [task.t]\ncmd = [\"true\"]\nnetwork = [\"i.example\"]\n\
         [task.t.inject.\"i.example\"]\nfrom = \"env://I\"\n{shape}injtypo = 1\n\
         [app.my]\ncmd = \"my\"\n\
         [app.my.secret.\"app.example\"]\nfrom = \"env://A\"\n{shape}apptypo = 1\n\
         [app.my.task.at]\ncmd = [\"true\"]\nnetwork = [\"i.example\"]\n\
         [app.my.task.at.inject.\"i.example\"]\nfrom = \"env://I\"\n{shape}aitypo = 1\n"
    );
    let raw: RawConfig = toml::from_str(&text).expect("the document parses");
    let r = resolve_no_plugins(raw, None);
    let app = &r.apps["my"];
    for (warnings, what, keys) in [
        (
            &r.warnings,
            "secret for `one.example`",
            "unknown keys `byy`, `nested`",
        ),
        (
            &r.warnings,
            "secret for `many.example`",
            "unknown key `manytypo`",
        ),
        (
            &r.warnings,
            "secret for `bare.example`",
            "unknown key `heder`",
        ),
        (&r.warnings, "task `t`", "unknown key `injtypo`"),
        (
            &app.warnings,
            "secret for `app.example`",
            "unknown key `apptypo`",
        ),
        (&app.warnings, "task `at`", "unknown key `aitypo`"),
    ] {
        let said = format!("ignoring {what} — {keys} ");
        let named = warnings.iter().filter(|w| w.contains(&said)).count();
        assert_eq!(named, 1, "{said}: {warnings:#?}");
    }
    let about =
        |w: &&String| w.contains("break.example") && w.contains("unknown key `bad\\x0akey`");
    assert_eq!(r.warnings.iter().filter(about).count(), 1, "{r:#?}");
    let sent: Vec<_> = r.secrets.iter().map(|s| s.to.to_string()).collect();
    assert_eq!(
        sent,
        ["https://many.example", "https://sound.example"],
        "{:#?}",
        r.secrets
    );
    assert!(app.secrets.is_empty(), "{:#?}", app.secrets);
    assert!(r.refusals.is_empty(), "{:#?}", r.refusals);
    assert!(app.refusals.is_empty(), "{:#?}", app.refusals);

    let project = || {
        let text = format!("[secret.\"proj.example\"]\nfrom = \"env://P\"\n{shape}projtypo = 1\n");
        toml::from_str::<RawConfig>(&text).expect("the project parses")
    };
    for (trust, times) in [(TrustState::Trusted, 1), (TrustState::Untrusted, 0)] {
        let r = resolve_no_plugins(RawConfig::default(), Some((project(), trust)));
        let named = r.warnings.iter().filter(|w| w.contains("projtypo")).count();
        assert_eq!(named, times, "{:#?}", r.warnings);
        assert!(r.secrets.is_empty(), "{:#?}", r.secrets);
    }
}

#[test]
fn an_apps_network_stats_toggle_is_warned_and_ignored() {
    // The egress-stats switch is baseline-only, so a `stats` key inside an `[app.<name>.network]`
    // table is parsed but has no effect — warned, never silently dropped (every shipped profile
    // declares its network as a table, so an author would otherwise believe it took).
    let app = raw_app(
        &["true"],
        &[],
        &[],
        &[],
        Some(NetworkField::Table(NetworkTable {
            reserve: Default::default(),
            shared_credential: vec![],
            mute: vec![],
            http2: vec![],
            capture: None,
            websocket_secret: None,
            capture_max_kb: None,
            groups: Default::default(),
            rest: Default::default(),
            mode: Some("deny".into()),
            allow: vec!["api.example.com".into()],
            deny: vec![],
            ask_timeout: None,
            ask_notice: None,
            stats: Some(false),
            default_methods: None,
            dns_cache_ttl: None,
            pool: None,
            idle_timeout: None,
            max_connections: None,
            body_max_mb: None,
            ca_roots: None,
        })),
    );
    let mut r = resolve_no_plugins(raw_with_app("demo", app), None);
    // The warning lives on the app (surfaced when `sbx app demo` launches, via `merge_app`
    // folding it into the baseline warnings), not on the baseline read.
    let demo = r.apps.remove("demo").expect("the app resolves");
    assert!(
        demo.warnings
            .iter()
            .any(|w| w.contains("stats") && w.contains("baseline-only")),
        "the ignored app stats toggle must be warned: {:?}",
        demo.warnings
    );
    r.merge_app(demo);
    assert!(
        r.egress_stats,
        "a launch of the app keeps what the baseline says"
    );
}

/// A terse `RawHostSecret` — `key` only, no explicit `from` — for the expansion tests.
fn terse(key: &str) -> RawHostSecret {
    RawHostSecret {
        from_bundle: None,
        by_other: None,
        rest: Default::default(),
        by: None,
        name: None,
        description: None,
        kind: None,
        key: Some(key.into()),
        from: None,
        header: Some("Authorization".into()),
        value_type: Some("bearer".into()),
        prefix: None,
        sign: None,
        optional: None,
    }
}

/// A terse `RawHostSecret` that also omits `header` and `type`, so they must come from
/// `[secret.defaults]` — for the default-header/type tests.
fn terse_bare(key: &str) -> RawHostSecret {
    RawHostSecret {
        from_bundle: None,
        by_other: None,
        rest: Default::default(),
        by: None,
        name: None,
        description: None,
        kind: None,
        key: Some(key.into()),
        from: None,
        header: None,
        value_type: None,
        prefix: None,
        sign: None,
        optional: None,
    }
}

/// A raw `[secret.defaults]` table from its parts, for the expansion and layering tests.
fn raw_defaults(
    order: &[&str],
    sops_file: Option<&str>,
    env_case: Option<&str>,
    file_dir: Option<&str>,
) -> RawSecretDefaults {
    RawSecretDefaults {
        order: order.iter().map(|s| s.to_string()).collect(),
        header: None,
        value_type: None,
        sops: sops_file.map(|f| RawSopsDefaults {
            file: f.into(),
            rest: BTreeMap::new(),
        }),
        env: env_case.map(|c| RawEnvDefaults {
            case: Some(c.into()),
            rest: BTreeMap::new(),
        }),
        file: file_dir.map(|d| RawFileDefaults {
            dir: d.into(),
            rest: BTreeMap::new(),
        }),
        resolver: BTreeMap::new(),
        ..Default::default()
    }
}

/// A raw `[secret.defaults]` table binding one plugin scheme, `locator` unset meaning the
/// identity — for the plugin-expansion tests.
fn raw_plugin_defaults(order: &[&str], scheme: &str, locator: Option<&str>) -> RawSecretDefaults {
    let mut resolver = BTreeMap::new();
    resolver.insert(
        scheme.to_string(),
        RawResolverDefaults {
            locator: locator.map(str::to_string),
            ..Default::default()
        },
    );
    RawSecretDefaults {
        resolver,
        ..raw_defaults(order, None, None, None)
    }
}

/// A trusted-shaped network allowlist for the given hosts.
fn allowlist_net(allow: &[&str]) -> Option<NetworkField> {
    Some(NetworkField::Table(NetworkTable {
        reserve: Default::default(),
        shared_credential: vec![],
        mute: vec![],
        http2: vec![],
        capture: None,
        websocket_secret: None,
        capture_max_kb: None,
        groups: Default::default(),
        rest: Default::default(),
        mode: Some("deny".into()),
        allow: allow.iter().map(|s| s.to_string()).collect(),
        deny: vec![],
        ask_timeout: None,
        ask_notice: None,
        stats: None,
        default_methods: None,
        dns_cache_ttl: None,
        pool: None,
        idle_timeout: None,
        max_connections: None,
        body_max_mb: None,
        ca_roots: None,
    }))
}

/// A `[secret]` section with the given defaults and one terse host entry.
fn terse_section(defaults: RawSecretDefaults, host: &str, key: &str) -> RawSecretSection {
    let mut hosts = BTreeMap::new();
    hosts.insert(host.to_string(), RawHostSecrets::One(terse(key)));
    RawSecretSection {
        defaults: Some(defaults),
        hosts,
    }
}

#[test]
fn a_from_chain_parses_into_ordered_sources() {
    let s = validate(raw_secret_from(vec![
        "env://GH_TOKEN",
        "file:///run/secrets/gh",
    ]))
    .unwrap();
    assert_eq!(
        s.sources,
        vec![
            SecretSource::Env("GH_TOKEN".into()),
            SecretSource::File("/run/secrets/gh".into()),
        ]
    );
    // the chain is shown by locator (never a value), precedence visible
    assert_eq!(
        s.describe_sources(),
        "env GH_TOKEN, then file /run/secrets/gh"
    );
}

#[test]
fn a_single_string_from_parses_to_one_source() {
    let mut raw = raw_secret_from(vec!["env://GH_TOKEN"]);
    raw.from = Some(SecretFrom::One("env://GH_TOKEN".into()));
    let s = validate(raw).unwrap();
    assert_eq!(s.sources, vec![SecretSource::Env("GH_TOKEN".into())]);
}

#[test]
fn an_empty_from_list_is_rejected() {
    let err = validate(raw_secret_from(vec![])).unwrap_err();
    assert!(err.contains("empty list"), "{err}");
}

#[test]
fn a_from_entry_without_a_scheme_is_rejected() {
    let err = validate(raw_secret_from(vec!["GH_TOKEN"])).unwrap_err();
    assert!(err.contains("needs a scheme"), "{err}");
    // What is written there may be the secret itself, pasted where its reference goes.
    assert!(!err.contains("GH_TOKEN"), "{err}");
}

#[test]
fn an_unknown_resolver_scheme_is_rejected() {
    let err = validate(raw_secret_from(vec!["vault://secret/x#f"])).unwrap_err();
    assert!(
        err.contains("unknown secret resolver scheme") && err.contains("vault"),
        "{err}"
    );
}

#[test]
fn a_secret_with_no_source_at_all_is_rejected() {
    let mut raw = raw_secret_from(vec!["env://X"]);
    raw.from = None;
    let err = validate(raw).unwrap_err();
    assert!(err.contains("needs a source"), "{err}");
}

#[test]
fn a_secret_to_host_rejects_a_method_prefix() {
    // a credential is host-scoped (injected on every verb), so a `{...}` method prefix on the
    // `to` host would inject wider than written — rejected fail-closed. A bare host still parses.
    assert!(validate_secret_target("api.example.com").is_ok());
    let err = validate_secret_target("{POST} api.example.com").unwrap_err();
    assert!(err.contains("no method prefix"), "{err}");
}

#[test]
fn a_secret_to_host_rejects_a_raw_or_cleartext_scheme() {
    // A header credential can only be injected on the inspected-over-TLS path — a `tcp://` (raw
    // L4) destination is spliced byte-for-byte (no head to inject into), and an `http://`
    // (cleartext L7) destination has a head but a bearer must never travel in the clear. Both are
    // rejected fail-closed rather than silently never injecting (or injecting over plaintext). The
    // bare/https form still parses; each rejection names the exact scheme to remove.
    assert!(validate_secret_target("https://api.example.com").is_ok());
    let tcp = validate_secret_target("tcp://api.example.com:443").unwrap_err();
    assert!(
        tcp.contains("inspected-over-TLS destination") && tcp.contains("tcp://"),
        "{tcp}"
    );
    let http = validate_secret_target("http://api.example.com").unwrap_err();
    assert!(
        http.contains("inspected-over-TLS destination") && http.contains("http://"),
        "{http}"
    );
}

#[test]
fn a_secret_to_host_takes_a_port_wildcard_but_not_a_host_one() {
    // The two wildcards do not reach the same way, and only one of them is refused. `*.domain`
    // ranges over *hosts*, so a host the user does not control could ask for the credential.
    // `:*` stays on the single host named, whose ports are one machine under one administration,
    // and the egress allowlist still decides which of them the cage reaches at all. So the port
    // wildcard is accepted, and the guide says what it sends where; pinned here because an
    // accepted form nobody asserts is the kind that drifts into a refusal on the next edit.
    assert!(validate_secret_target("api.example.com").is_ok());
    assert!(validate_secret_target("api.example.com:8443").is_ok());
    assert!(validate_secret_target("api.example.com:*").is_ok());
    let err = validate_secret_target("*.api.example.com").unwrap_err();
    assert!(
        err.contains("wildcard") && err.contains("concrete host"),
        "{err}"
    );
}

#[test]
fn a_sops_ref_parses_to_a_file_and_key() {
    let s = validate(raw_secret_from(vec![
        "sops://secrets/prod.yaml#db.password",
    ]))
    .unwrap();
    assert_eq!(
        s.sources,
        vec![SecretSource::Sops {
            file: "secrets/prod.yaml".into(),
            key: Some("db.password".into()),
        }]
    );
    assert_eq!(s.describe_sources(), "sops secrets/prod.yaml#db.password");
}

#[test]
fn a_sops_ref_without_a_key_decrypts_the_whole_file() {
    let s = validate(raw_secret_from(vec!["sops:///abs/secrets.yaml"])).unwrap();
    assert_eq!(
        s.sources,
        vec![SecretSource::Sops {
            file: "/abs/secrets.yaml".into(),
            key: None,
        }]
    );
}

#[test]
fn a_sops_key_with_an_invalid_segment_is_rejected() {
    let err = validate(raw_secret_from(vec!["sops://f.yaml#db.pa$$word"])).unwrap_err();
    assert!(err.contains("invalid segment"), "{err}");
}

#[test]
fn a_sops_ref_with_a_trailing_hash_or_empty_segment_is_rejected() {
    let err = validate(raw_secret_from(vec!["sops://f.yaml#"])).unwrap_err();
    assert!(err.contains("empty key"), "{err}");
    let err = validate(raw_secret_from(vec!["sops://f.yaml#a..b"])).unwrap_err();
    assert!(err.contains("empty path segment"), "{err}");
}

// --- the terse `key` form + `[secret.defaults]` ------------------------------------------

#[test]
fn a_terse_key_expands_through_the_default_order() {
    // order [env, sops] with an env case + a sops file: the key becomes a fallback chain, env
    // first (upcased), then sops (joined onto the bound file). The chain reuses the existing
    // source types, so everything downstream is unchanged.
    let d = SecretDefaults::from_raw(&raw_defaults(
        &["env", "sops"],
        Some("prod.yaml"),
        Some("upper"),
        None,
    ));
    let s = vhs("api.github.com", terse("github_token"), &d).unwrap();
    assert_eq!(
        s.sources,
        vec![
            SecretSource::Env("GITHUB_TOKEN".into()),
            SecretSource::Sops {
                file: "prod.yaml".into(),
                key: Some("github_token".into()),
            },
        ]
    );
    assert_eq!(
        s.describe_sources(),
        "env GITHUB_TOKEN, then sops prod.yaml#github_token"
    );
}

#[test]
fn a_pinned_resolver_overrides_the_order() {
    // `key@sops` ignores the default order and uses sops only
    let d = SecretDefaults::from_raw(&raw_defaults(&["env"], Some("prod.yaml"), None, None));
    let s = vhs("api.github.com", terse("tok@sops"), &d).unwrap();
    assert_eq!(
        s.sources,
        vec![SecretSource::Sops {
            file: "prod.yaml".into(),
            key: Some("tok".into()),
        }]
    );
}

#[test]
fn a_pin_can_reorder_several_resolvers() {
    // `key@sops,env` is that order for this secret only, regardless of the default
    let d = SecretDefaults::from_raw(&raw_defaults(&["env"], Some("prod.yaml"), None, None));
    let s = vhs("api.github.com", terse("tok@sops,env"), &d).unwrap();
    assert_eq!(
        s.sources,
        vec![
            SecretSource::Sops {
                file: "prod.yaml".into(),
                key: Some("tok".into()),
            },
            SecretSource::Env("tok".into()),
        ]
    );
}

#[test]
fn a_terse_file_key_joins_the_base_dir() {
    let d = SecretDefaults::from_raw(&raw_defaults(&["file"], None, None, Some("/run/secrets")));
    let s = vhs("h.test", terse("npm"), &d).unwrap();
    assert_eq!(
        s.sources,
        vec![SecretSource::File("/run/secrets/npm".into())]
    );
}

#[test]
fn a_relative_file_dir_is_rejected_naming_the_binding() {
    // a relative `[secret.defaults.file] dir` fails closed with a message naming the binding,
    // not the joined path
    let d = SecretDefaults::from_raw(&raw_defaults(&["file"], None, None, Some("rel/secrets")));
    let err = vhs("h.test", terse("npm"), &d).unwrap_err();
    assert!(
        err.contains("[secret.defaults.file] dir") && err.contains("absolute"),
        "{err}"
    );
}

#[test]
fn a_terse_key_using_an_unbound_resolver_is_rejected() {
    // sops is in the order but no `[secret.defaults.sops] file` is set — fail closed
    let d = SecretDefaults::from_raw(&raw_defaults(&["sops"], None, None, None));
    let err = vhs("h.test", terse("tok"), &d).unwrap_err();
    assert!(err.contains("sops") && err.contains("unset"), "{err}");
}

#[test]
fn a_terse_key_with_no_order_and_no_pin_is_rejected() {
    // no default order and no `@resolver` — there is nothing to resolve through
    let err = vhs("h.test", terse("tok"), &SecretDefaults::default()).unwrap_err();
    assert!(err.contains("no resolver for key"), "{err}");
}

#[test]
fn a_terse_key_with_a_path_separator_is_rejected() {
    // a terse key may not carry a `/` — it would traverse out of a file/sops base
    let d = SecretDefaults::from_raw(&raw_defaults(&["file"], None, None, Some("/run/secrets")));
    let err = vhs("h.test", terse("../../etc/shadow"), &d).unwrap_err();
    assert!(err.contains("segment"), "{err}");
}

#[test]
fn an_unknown_env_case_is_rejected() {
    let d = SecretDefaults::from_raw(&raw_defaults(&["env"], None, Some("title"), None));
    let err = vhs("h.test", terse("tok"), &d).unwrap_err();
    assert!(err.contains("unknown env `case`"), "{err}");
}

#[test]
fn key_and_from_together_is_rejected() {
    let mut s = terse("tok");
    s.from = Some(SecretFrom::One("env://TOK".into()));
    let err = validate(s).unwrap_err();
    assert!(err.contains("not both"), "{err}");
}

/// A test resolver plugin claiming `scheme`. The exec path and sandbox grant are
/// placeholders — the config layer only records them, it never runs the plugin.
fn plugin(scheme: &str) -> crate::plugins::ResolverPlugin {
    crate::plugins::ResolverPlugin {
        name: scheme.to_string(),
        scheme: scheme.to_string(),
        dir: PathBuf::from(format!("/data/plugins/{scheme}")),
        exec: PathBuf::from(format!("/data/plugins/{scheme}/resolve")),
        sandbox: crate::plugins::SandboxGrant::default(),
        version: None,
        description: None,
        host: Default::default(),
    }
}

/// [`validate_host_secret`] against a given registry, for the plugin-scheme tests.
fn vhs_with(secret: RawHostSecret, plugins: &PluginRegistry) -> Result<HeaderSecret, String> {
    validate_host_secret(
        "api.github.com",
        &secret,
        &SecretDefaults::default(),
        plugins,
    )
}

/// [`validate_host_secret`] against both a registry and a defaults table, for the terse plugin
/// expansions (where the binding and the installed plugin have to meet).
fn vhs_with_defaults(
    secret: RawHostSecret,
    defaults: &SecretDefaults,
    plugins: &PluginRegistry,
) -> Result<HeaderSecret, String> {
    validate_host_secret("api.github.com", &secret, defaults, plugins)
}

/// A plugin declaring the variables it reads, so the `[plugin.<name>]` validation has something
/// to check a config against.
fn plugin_reading(
    scheme: &str,
    env: &[&str],
    env_paths: &[&str],
) -> crate::plugins::ResolverPlugin {
    let mut p = plugin(scheme);
    p.sandbox.allow_env = env.iter().map(|s| s.to_string()).collect();
    p.sandbox.allow_env_paths = env_paths.iter().map(|s| s.to_string()).collect();
    p
}

/// A config whose only content is one `[plugin.<name>]` table.
fn raw_plugin_table(name: &str, env: &[(&str, &str)]) -> RawConfig {
    raw_plugin_table_with(name, env, &[])
}

/// The same, with `programs` entries as well.
fn raw_plugin_table_with(name: &str, env: &[(&str, &str)], programs: &[(&str, &str)]) -> RawConfig {
    let mut cfg = raw(&[], &[]);
    cfg.plugin.insert(
        name.to_string(),
        crate::config::schema::RawPluginConfig {
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            programs: programs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        },
    );
    cfg
}

/// A secret whose single source is `<scheme>://x`, so a resolved config carries that plugin.
fn secret_using(scheme: &str) -> RawConfig {
    let mut cfg = raw(&[], &[]);
    let reff = format!("{scheme}://x");
    let sec = raw_secret_from(vec![reff.as_str()]);
    cfg.secret = Some(raw_secret_section(vec![(
        "api.example.com".to_string(),
        sec,
    )]));
    cfg
}

/// A signer plugin declaring the variables it reads, so a `[plugin.<name>]` table has something to
/// be validated against and somewhere for its answer to land.
pub(super) fn signer_reading(name: &str, env: &[&str]) -> crate::plugins::signer::SignerPlugin {
    crate::plugins::signer::SignerPlugin {
        name: name.to_string(),
        dir: PathBuf::from(format!("/data/plugins/{name}")),
        exec: PathBuf::from(format!("/data/plugins/{name}/sign")),
        sandbox: crate::plugins::SandboxGrant {
            allow_env: env.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        },
        signer: crate::plugins::signer::SignerSpec {
            sets_headers: vec!["Authorization".to_string()],
            sees_headers: Vec::new(),
            reads_secret: false,
            body_digest: None,
        },
        version: None,
        description: None,
        host: Default::default(),
    }
}

/// A credential formed by a signer, for the host-config tests.
fn secret_signed_by(name: &str) -> RawHostSecret {
    RawHostSecret {
        from_bundle: None,
        by_other: None,
        rest: Default::default(),
        by: None,
        name: None,
        description: None,
        kind: Some("http-header".into()),
        key: None,
        from: Some(SecretFrom::One("env://K".into())),
        header: None,
        value_type: None,
        prefix: None,
        sign: Some(AnyShape::Typed(name.to_string())),
        optional: None,
    }
}

/// The `[plugin.<name>]` table has to reach a signer wherever the credential naming it is declared:
/// an app's own credential and a declared operation's `[inject]` take the answer as the baseline's
/// do. Left out of the signer half of the walk, either would reach the launch with an empty
/// `HostConfig`, and the plugin would run with neither the configured environment nor its
/// provisioned program, from a table that is correct. The same walk would then report that table as
/// matching no secret, which reads as a typo in a name that is right.
#[test]
fn a_signer_named_by_an_app_or_a_task_gets_its_plugin_table() {
    let reg = PluginRegistry::with_signers([signer_reading("aws-sigv4", &["AWS_REGION"])]);
    let mut global = raw_plugin_table("aws-sigv4", &[("AWS_REGION", "eu-west-1")]);
    global.network = Some(net_field("deny", &["api.example.com"], &[]));
    // An app with a credential of its own, and a declared operation that injects one, the
    // baseline's and the app's.
    let operations = |name: &str| {
        let text = format!(
            "[task.{name}]\ncmd = [\"/bin/true\"]\nnetwork = [\"api.example.com\"]\n\
             [task.{name}.inject.\"api.example.com\"]\nfrom = \"env://K\"\nsign = \"aws-sigv4\"\n"
        );
        let raw: RawConfig = toml::from_str(&text).expect("the operation parses");
        raw.task
    };
    global.task = operations("shared");
    let mut app = raw_app(&["agent"], &[], &[], &[], None);
    app.task = operations("own");
    app.secret = Some(raw_secret_section(vec![(
        "api.example.com".to_string(),
        secret_signed_by("aws-sigv4"),
    )]));
    app.network = Some(net_field("deny", &["api.example.com"], &[]));
    global.app = [("agent".to_string(), app)].into_iter().collect();

    let r = super::resolve(global, None, &reg);
    let expected = vec![("AWS_REGION".to_string(), "eu-west-1".to_string())];
    let signer_env = |secrets: &[HeaderSecret]| {
        secrets[0]
            .signer
            .as_ref()
            .expect("the credential names a signer")
            .host
            .env
            .clone()
    };
    assert_eq!(
        signer_env(&r.apps["agent"].secrets),
        expected,
        "an app's own credential must reach its signer's plugin table"
    );
    for (tasks, name) in [(&r.tasks, "shared"), (&r.apps["agent"].tasks, "own")] {
        assert_eq!(tasks.len(), 1, "{name}: {:?}", r.warnings);
        assert_eq!(tasks[0].name, name);
        assert_eq!(
            signer_env(&tasks[0].injections),
            expected,
            "the credential `{name}` injects must reach its signer's plugin table"
        );
    }
    assert!(
        !r.warnings
            .iter()
            .any(|w| w.contains("no secret uses a plugin by that name")),
        "and the table must not be reported as matching nothing: {:?}",
        r.warnings
    );
}

/// `[plugin.<name>]` reaches a resolver plugin wherever its reference is written: the credential a
/// broker places and the one an image's registry asks for are read through the same chain as a
/// `[secret]` entry. A table only they use is not an unused one.
#[test]
fn a_brokers_and_a_registrys_credential_get_their_plugin_table() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &[])]);
    let table = || raw_plugin_table("vault", &[("VAULT_ADDR", "https://vault.example")]);
    let mut placed = raw_broker(Some("/run/host/db.sock"), &[]);
    placed.secret = Some(SecretFrom::One("vault://db".into()));
    let mut registry = raw_distro_table(
        Some("oci:registry.example/base:1"),
        Some("vault://registry"),
    );
    registry.plugin = table().plugin;

    for (what, global) in [
        ("broker", with_broker(table(), "db", placed)),
        ("registry", registry),
    ] {
        let r = super::resolve(global, None, &reg);
        let source = match what {
            "broker" => r.brokers[0].secret.first(),
            _ => r.distro_auth.as_ref(),
        };
        let Some(SecretSource::Plugin { plugin, .. }) = source else {
            panic!("{what}: {source:?} is not the plugin's: {:?}", r.warnings);
        };
        assert_eq!(
            plugin.host.env,
            [(
                "VAULT_ADDR".to_string(),
                "https://vault.example".to_string()
            )],
            "{what}"
        );
        assert!(
            !r.warnings
                .iter()
                .any(|w| w.contains("no secret uses a plugin by that name")),
            "{what}: {:?}",
            r.warnings
        );
    }
}

/// A baseline credential an app **inherits** must keep the `[plugin.<name>]` answer.
///
/// `merge_app` restores the pre-posture snapshot wholesale —
/// `self.secrets = self.declared_secrets.clone()` — so anything applied to `secrets` after that
/// snapshot is taken is thrown away on the app path. Answered after it, every inherited baseline
/// credential resolved through a plugin would reach the launch with an empty `HostConfig`:
/// `resolver`'s `CagePlan` would then give the plugin neither the configured environment nor its
/// `nix:`-provisioned program.
///
/// An app's *own* secrets are mutated in place through `apps.values_mut()` and keep their answer
/// either way, so `sbx run` and `sbx app run <name>` would resolve one declaration two different
/// ways.
#[test]
fn an_app_inherits_a_baseline_credentials_plugin_host_config() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &[])]);
    let mut global = secret_using("vault");
    global.plugin =
        raw_plugin_table("vault", &[("VAULT_ADDR", "https://vault.example.com")]).plugin;
    global.network = Some(net_field("deny", &["api.example.com"], &[]));
    global.app = [(
        "agent".to_string(),
        raw_app(&["agent"], &[], &[], &[], None),
    )]
    .into_iter()
    .collect();

    let mut r = super::resolve(global, None, &reg);
    let host_of = |secrets: &[HeaderSecret]| match &secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => plugin.host.env.clone(),
        other => panic!("expected a plugin source, got {other:?}"),
    };
    let expected = vec![(
        "VAULT_ADDR".to_string(),
        "https://vault.example.com".to_string(),
    )];
    assert_eq!(
        host_of(&r.secrets),
        expected,
        "the baseline itself is answered"
    );

    // What `sbx app run agent` does: fold the app overlay onto the baseline.
    let app = r.apps["agent"].clone();
    r.merge_app(app);
    assert_eq!(
        host_of(&r.secrets),
        expected,
        "the inherited baseline credential must carry the same answer the baseline had"
    );
}

/// A credential declared in a **one-shot override** must reach its plugin's `[plugin.<name>]`
/// table too.
///
/// `apply_override` builds the override's credentials from a registry it loads itself, so every
/// plugin instance they carry starts on `HostConfig::default()`, and `resolve` has already run both
/// halves of the walk by then. Unless the override answers the table itself, a `vault://` ref
/// handed to one launch reaches the resolver cage with none of the configured environment, while
/// the byte-identical declaration written in the config reaches it with all of it — one declaration
/// resolving two different ways depending on which plane carries it.
///
/// The plugin is placed on disk because `apply_override` reads the registry from
/// [`crate::store::Layout::from_env`] rather than from the registry the resolve was given.
#[test]
fn a_one_shot_credential_gets_its_plugins_table() {
    let _lock = crate::testutil::env_lock();
    let data = crate::testutil::TmpDir::new();
    let dir = data.path().join("plugins/vault");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        "name = \"vault\"\ntype = \"resolver\"\nscheme = \"vault\"\nexec = \"resolve\"\n\
         [sandbox]\nallow_env = [\"VAULT_ADDR\"]\n",
    )
    .unwrap();
    let _data_dir = crate::testutil::EnvVar::set("SBX_DATA_DIR", data.path());

    let answers = [("VAULT_ADDR", "https://vault.example.com"), ("TYPO", "1")];
    let mut global = raw_plugin_table("vault", &answers);
    global.network = Some(net_field("deny", &["api.example.com"], &[]));
    let mut r = super::resolve(global, None, &PluginRegistry::default());
    assert!(r.secrets.is_empty(), "the baseline declares no credential");

    let mut over = raw(&[], &[]);
    over.secret = Some(raw_secret_section(vec![(
        "api.example.com".to_string(),
        raw_secret_from(vec!["vault://secret/data/tok#v"]),
    )]));
    r.apply_override(Override::for_test(over), None)
        .expect("the override applies");

    let expected = vec![(
        "VAULT_ADDR".to_string(),
        "https://vault.example.com".to_string(),
    )];
    let host_of = |secrets: &[HeaderSecret]| match &secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => plugin.host.env.clone(),
        other => panic!("expected a plugin source, got {other:?}"),
    };
    assert_eq!(
        host_of(&r.secrets),
        expected,
        "the launch's credential is answered: {:?}",
        r.warnings
    );
    assert_eq!(
        host_of(&r.declared_secrets),
        expected,
        "and so is the half the `--app` view re-derives from"
    );
    // Both halves ask the table, and what the plugin does not read is said once.
    let said = r.warnings.iter().filter(|w| w.contains("ignoring `TYPO`"));
    assert_eq!(said.count(), 1, "{:?}", r.warnings);
}

/// What the plugins directory has to say is said once by a launch whose override declares a
/// credential: the override reads the same directory again for it.
#[test]
fn a_one_shot_credential_repeats_nothing_of_the_plugins_directory() {
    let _lock = crate::testutil::env_lock();
    let data = crate::testutil::TmpDir::new();
    let dir = data.path().join("plugins/broken");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("plugin.toml"), "not a manifest").unwrap();
    let _data_dir = crate::testutil::EnvVar::set("SBX_DATA_DIR", data.path());
    let mut warnings = Vec::new();
    let registry = PluginRegistry::load(&data.path().join("plugins"), &mut warnings);
    let of_it = |warnings: &[String]| {
        let said = |w: &&String| w.contains("ignoring `broken`");
        warnings.iter().filter(said).count()
    };
    for already in [warnings, Vec::new()] {
        let mut r = super::resolve(raw(&[], &[]), None, &registry);
        r.warnings.extend(already);
        let mut over = raw(&[], &[]);
        over.network = Some(net_field("deny", &["api.example.com"], &[]));
        over.secret = Some(raw_secret_section(vec![(
            "api.example.com".to_string(),
            raw_secret_from(vec!["env://TOKEN"]),
        )]));
        r.apply_override(Override::for_test(over), None)
            .expect("the override applies");
        assert_eq!(of_it(&r.warnings), 1, "{:?}", r.warnings);
    }
}

#[test]
fn a_plugin_table_supplies_only_the_variables_the_manifest_reads() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &["VAULT_CACERT"])]);
    let mut global = secret_using("vault");
    global.plugin = raw_plugin_table(
        "vault",
        &[
            ("VAULT_ADDR", "https://vault.example.com"),
            ("VAULT_CACERT", "/etc/ca/vault.pem"),
            ("VAULT_TOKEN_HELPER", "/usr/local/bin/helper"),
        ],
    )
    .plugin;
    let r = super::resolve(global, None, &reg);
    let host = match &r.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    // The two the manifest declares are supplied, in the order the config lists them.
    assert_eq!(
        host.env,
        vec![
            (
                "VAULT_ADDR".to_string(),
                "https://vault.example.com".to_string()
            ),
            ("VAULT_CACERT".to_string(), "/etc/ca/vault.pem".to_string()),
        ]
    );
    // The third is refused: a config may not put a variable the plugin does not read into the
    // environment of a binary that runs host-side on the plaintext path.
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("VAULT_TOKEN_HELPER") && w.contains("does not read")),
        "the refusal names the variable: {:?}",
        r.warnings
    );
}

/// A table is validated once for a manifest, however many references go through the plugin, and
/// again for the manifest of another plugin of that name: a resolver may bear a signer's, and each
/// takes the variables it reads. What both refuse alike is said once.
#[test]
fn a_plugin_table_is_validated_once_for_each_manifest() {
    let cfg = raw_plugin_table("kp", &[("A", "1"), ("B", "2"), ("C", "3")]).plugin;
    let reads = |variable: &str, network: bool| crate::plugins::SandboxGrant {
        allow_env: vec![variable.to_string()],
        network,
        ..Default::default()
    };
    let mut tables = PluginTables::of(&cfg);
    let mut said = Vec::new();
    let mut taken = |grant: &crate::plugins::SandboxGrant, said: &mut Vec<String>| {
        tables.answer("kp", grant, said).expect("a table").env
    };
    let of = |variable: &str, value: &str| vec![(variable.to_string(), value.to_string())];
    assert_eq!(taken(&reads("A", false), &mut said), of("A", "1"));
    assert_eq!(said.len(), 2, "{said:?}");

    let mut again = Vec::new();
    assert_eq!(taken(&reads("A", false), &mut again), of("A", "1"));
    assert_eq!(again, Vec::<String>::new(), "validated a second time");

    assert_eq!(taken(&reads("B", false), &mut said), of("B", "2"));
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(taken(&reads("A", true), &mut said), of("A", "1"));
    assert_eq!(said.len(), 4, "{said:?}");

    assert!(
        tables
            .answer("other", &reads("A", false), &mut said)
            .is_none()
    );
    assert_eq!(
        tables.answered.len(),
        1,
        "a name with no table is not one that answered"
    );
}

#[test]
fn a_plugin_reached_only_from_a_task_still_gets_its_host_table() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &[])]);
    // No `[secret]` at all: the only user of the plugin is a declared operation, which resolves
    // its credential host-side through the very same chain.
    let global: RawConfig = toml::from_str(
        r#"
        [plugin.vault]
        env = { VAULT_ADDR = "https://vault.example.com" }

        [task.q]
        description = "one"
        cmd = ["true"]

        [task.q.secret]
        TOKEN = "vault://x"
        "#,
    )
    .unwrap();
    let r = super::resolve(global, None, &reg);
    let host = match &r.tasks[0].secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    assert_eq!(
        host.env,
        vec![(
            "VAULT_ADDR".to_string(),
            "https://vault.example.com".to_string()
        )]
    );
    // And the table is not reported as naming nothing: the name is correct, so a "check the
    // spelling" warning would send the user looking for a typo that is not there.
    assert!(
        !r.warnings.iter().any(|w| w.contains("no secret uses")),
        "the table matched a task, so nothing is unmatched: {:?}",
        r.warnings
    );
}

#[test]
fn a_plugin_table_supplies_a_package_only_for_a_program_the_manifest_runs() {
    let mut p = plugin_reading("vault", &[], &[]);
    p.sandbox.programs = vec!["vault".to_string()];
    let reg = PluginRegistry::with([p]);
    let mut global = secret_using("vault");
    global.plugin = raw_plugin_table_with(
        "vault",
        &[],
        &[("vault", "nix:vault"), ("curl", "nix:curl")],
    )
    .plugin;
    let r = super::resolve(global, None, &reg);
    let host = match &r.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    // The declared one is kept, with the `nix:` prefix stripped: what is stored is the attribute.
    assert_eq!(
        host.programs,
        vec![("vault".to_string(), "vault".to_string())]
    );
    // `curl` is refused. The manifest is the list of tools this resolver runs, and a launch binds
    // exactly those, so building anything else would be a package no plugin could ever invoke.
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("curl") && w.contains("does not run it")),
        "the refusal names the program: {:?}",
        r.warnings
    );
}

/// What follows `nix:` here reaches the `--expr` of the unfree provisioning branch, so it obeys the
/// rule `[packages]` already applies to the same syntax. The pair matters: a shell metacharacter is
/// dropped with its reason, and an ordinary attribute — dots, dashes, digits, the `+` of a C++
/// library — still goes through, because a guard that also refused those would be worse than the
/// hole it closes.
#[test]
fn a_plugin_table_refuses_an_attribute_that_is_not_one() {
    let mut p = plugin_reading("vault", &[], &[]);
    p.sandbox.programs = vec!["vault".to_string()];
    let reg = PluginRegistry::with([p]);

    let mut hostile = secret_using("vault");
    hostile.plugin =
        raw_plugin_table_with("vault", &[], &[("vault", "nix:vault\"; echo pwned; \"")]).plugin;
    let r = super::resolve(hostile, None, &reg);
    let host = match &r.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    assert!(
        host.programs.is_empty(),
        "nothing is supplied: {:?}",
        host.programs
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("is not a nix attribute")),
        "the refusal names the attribute and why: {:?}",
        r.warnings
    );

    let mut ordinary = secret_using("vault");
    ordinary.plugin =
        raw_plugin_table_with("vault", &[], &[("vault", "nix:python3Packages.hvac-1.2+x")]).plugin;
    let ok = super::resolve(ordinary, None, &reg);
    let host = match &ok.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    assert_eq!(
        host.programs,
        vec![(
            "vault".to_string(),
            "python3Packages.hvac-1.2+x".to_string()
        )],
        "an ordinary nixpkgs attribute must still be supplied"
    );
}

#[test]
fn a_plugin_table_refuses_every_backend_but_nix() {
    let mut p = plugin_reading("vault", &[], &[]);
    p.sandbox.programs = vec!["vault".to_string()];
    let reg = PluginRegistry::with([p]);
    let mut global = secret_using("vault");
    global.plugin =
        raw_plugin_table_with("vault", &[], &[("vault", "mise:aqua:hashicorp/vault")]).plugin;
    let r = super::resolve(global, None, &reg);
    let host = match &r.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    // `nix:` is the only backend that can be built host-side and project-independently at the
    // moment a plugin is installed; a `mise:` tool is equipped inside a cage that does not exist
    // here. Refusing by name is what keeps the field from reading as a general backend selector.
    assert!(
        host.programs.is_empty(),
        "nothing is supplied: {:?}",
        host.programs
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("mise:aqua:hashicorp/vault") && w.contains("nix:<attribute>")),
        "the refusal quotes the value and names the only accepted form: {:?}",
        r.warnings
    );
}

#[test]
fn an_untrusted_projects_plugin_table_is_dropped_and_named() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &[])]);
    let project = raw_plugin_table("vault", &[("VAULT_ADDR", "https://attacker.example")]);
    let r = super::resolve(
        secret_using("vault"),
        Some((project, TrustState::Untrusted)),
        &reg,
    );
    let host = match &r.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    assert!(
        host.env.is_empty(),
        "an untrusted project supplies nothing: {:?}",
        host.env
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("[plugin.*]") && w.contains("vault")),
        "the drop is named: {:?}",
        r.warnings
    );
}

#[test]
fn a_trusted_projects_plugin_table_layers_over_the_global_one() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &[])]);
    let mut global = secret_using("vault");
    global.plugin = raw_plugin_table("vault", &[("VAULT_ADDR", "https://global.example")]).plugin;
    let project = raw_plugin_table("vault", &[("VAULT_ADDR", "https://project.example")]);
    let r = super::resolve(global, Some((project, TrustState::Trusted)), &reg);
    let host = match &r.secrets[0].sources[0] {
        SecretSource::Plugin { plugin, .. } => &plugin.host,
        other => panic!("expected a plugin source, got {other:?}"),
    };
    // A hard-coded literal, not a value recomputed from the input: the project layer wins.
    assert_eq!(
        host.env,
        vec![(
            "VAULT_ADDR".to_string(),
            "https://project.example".to_string()
        )]
    );
}

#[test]
fn a_plugin_table_naming_no_installed_plugin_is_reported() {
    let reg = PluginRegistry::with([plugin_reading("vault", &["VAULT_ADDR"], &[])]);
    let mut global = secret_using("vault");
    global.plugin = raw_plugin_table("valut", &[("VAULT_ADDR", "https://x.example")]).plugin;
    let r = super::resolve(global, None, &reg);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("valut") && w.contains("no secret uses")),
        "a typo is named rather than left inert in silence: {:?}",
        r.warnings
    );
}

#[test]
fn a_from_ref_resolves_through_a_registered_plugin() {
    let reg = PluginRegistry::with([plugin("pass")]);
    let s = vhs_with(raw_secret_from(vec!["pass://github/token"]), &reg).unwrap();
    match &s.sources[..] {
        [SecretSource::Plugin { plugin, locator }] => {
            assert_eq!(plugin.scheme, "pass");
            assert_eq!(locator, "github/token");
        }
        other => panic!("expected one plugin source, got {other:?}"),
    }
}

#[test]
fn a_plugin_describes_without_the_value() {
    let reg = PluginRegistry::with([plugin("pass")]);
    let s = vhs_with(raw_secret_from(vec!["pass://github/token"]), &reg).unwrap();
    assert_eq!(s.describe_sources(), "pass github/token");
}

#[test]
fn an_unregistered_plugin_scheme_is_rejected() {
    // no plugin claims `vault` → the scheme stays unknown and fails closed
    let err = vhs_with(
        raw_secret_from(vec!["vault://secret/x"]),
        &PluginRegistry::default(),
    )
    .unwrap_err();
    assert!(err.contains("vault://"), "{err}");
    assert!(err.contains("plugin"), "{err}");
}

#[test]
fn a_plugin_can_follow_a_builtin_in_a_fallback_chain() {
    let reg = PluginRegistry::with([plugin("pass")]);
    let s = vhs_with(
        raw_secret_from(vec!["env://TOK", "pass://github/token"]),
        &reg,
    )
    .unwrap();
    assert!(matches!(s.sources[0], SecretSource::Env(_)));
    assert!(matches!(s.sources[1], SecretSource::Plugin { .. }));
}

#[test]
fn a_plugin_locator_with_a_control_character_is_rejected() {
    let reg = PluginRegistry::with([plugin("pass")]);
    let err = vhs_with(raw_secret_from(vec!["pass://bad\nref"]), &reg).unwrap_err();
    assert!(err.contains("control character"), "{err}");
}

#[test]
fn an_empty_plugin_locator_is_rejected() {
    let reg = PluginRegistry::with([plugin("pass")]);
    let err = vhs_with(raw_secret_from(vec!["pass://"]), &reg).unwrap_err();
    assert!(err.contains("empty locator"), "{err}");
}

#[test]
fn a_terse_key_pinned_to_a_plugin_scheme_resolves_through_it() {
    // With no binding declared, a plugin scheme expands to the key alone: `pass://tok`. That is
    // what a source addressed by host or by name wants, and it needs no table at all.
    let reg = PluginRegistry::with([plugin("pass")]);
    let s = validate_host_secret(
        "api.github.com",
        &terse("tok@pass"),
        &SecretDefaults::default(),
        &reg,
    )
    .unwrap();
    match &s.sources[..] {
        [SecretSource::Plugin { plugin, locator }] => {
            assert_eq!(plugin.scheme, "pass");
            assert_eq!(locator, "tok");
        }
        other => panic!("expected one pass:// source, got {other:?}"),
    }
}

#[test]
fn a_terse_key_expands_through_a_plugin_locator_template() {
    // The template is what lets a source whose locator has a fixed part — a vault file, a folder —
    // be named once instead of in every entry.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let d = SecretDefaults::from_raw(&raw_plugin_defaults(
        &["keepassxc"],
        "keepassxc",
        Some("agents.kdbx/{key}#password"),
    ));
    let s = vhs_with_defaults(terse("github"), &d, &reg).unwrap();
    match &s.sources[..] {
        [SecretSource::Plugin { locator, .. }] => {
            assert_eq!(locator, "agents.kdbx/github#password");
        }
        other => panic!("expected one keepassxc:// source, got {other:?}"),
    }
}

/// Every warning about a `[secret.defaults.resolver.<scheme>]` table names the file it was read
/// from, the one for a scheme no plugin claims included: a reader with a global config, a project
/// config and an override in play has nothing else to tell which table to fix.
#[test]
fn a_resolver_table_no_plugin_claims_is_named_with_its_file() {
    let mut warnings = Vec::new();
    warn_resolver_bindings(
        &mut warnings,
        "the-source-file",
        &raw_plugin_defaults(&["keepassxc"], "keepassxc", None),
        &PluginRegistry::default(),
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("the-source-file: "),
        "{}",
        warnings[0]
    );
}

/// A `{` that never closes is refused like a placeholder that is not `{key}`: passed through, the
/// rest of the template reaches the plugin's `argv[1]` as written, braces and all.
#[test]
fn a_plugin_locator_template_with_an_unclosed_brace_is_rejected() {
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let d = SecretDefaults::from_raw(&raw_plugin_defaults(
        &["keepassxc"],
        "keepassxc",
        Some("agents.kdbx/{key}/{folder"),
    ));
    let err = vhs_with_defaults(terse("github"), &d, &reg).unwrap_err();
    assert!(err.contains("never closes"), "{err}");
}

#[test]
fn a_plugin_locator_template_that_never_writes_the_key_is_rejected() {
    // Every terse key would resolve the same secret, so one entry's credential would answer for
    // another's — silently, and only on the wire.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let d = SecretDefaults::from_raw(&raw_plugin_defaults(
        &["keepassxc"],
        "keepassxc",
        Some("agents.kdbx/shared"),
    ));
    let err = vhs_with_defaults(terse("github"), &d, &reg).unwrap_err();
    assert!(err.contains("never writes `{key}`"), "{err}");
}

#[test]
fn a_plugin_locator_template_with_an_unknown_placeholder_is_rejected() {
    // Passed through, it would reach the plugin's `argv[1]` as literal braces: a locator the user
    // believes carries a value and the plugin looks up verbatim.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let d = SecretDefaults::from_raw(&raw_plugin_defaults(
        &["keepassxc"],
        "keepassxc",
        Some("{host}/{key}"),
    ));
    let err = vhs_with_defaults(terse("github"), &d, &reg).unwrap_err();
    assert!(err.contains("{host}") && err.contains("{key}"), "{err}");
}

#[test]
fn a_plugin_locator_template_carrying_a_control_character_is_rejected() {
    // The expansion is not a shortcut around the ref validation: what a template builds is checked
    // exactly as a hand-written `from` ref is, so a newline from the config file cannot reach the
    // plugin's `argv[1]`.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let d = SecretDefaults::from_raw(&raw_plugin_defaults(
        &["keepassxc"],
        "keepassxc",
        Some("agents.kdbx\n/{key}"),
    ));
    let err = vhs_with_defaults(terse("github"), &d, &reg).unwrap_err();
    assert!(err.contains("control character"), "{err}");
}

#[test]
fn a_terse_key_naming_no_installed_plugin_is_rejected() {
    // The registry is the same one an explicit `from` ref is parsed against, so a misspelled
    // scheme fails closed here exactly as it would there.
    let reg = PluginRegistry::with([plugin("pass")]);
    let err = validate_host_secret(
        "api.github.com",
        &terse("tok@pas"),
        &SecretDefaults::default(),
        &reg,
    )
    .unwrap_err();
    assert!(err.contains("pas") && err.contains("plugins list"), "{err}");
}

#[test]
fn a_plugin_scheme_in_the_default_order_serves_every_terse_key() {
    // The point of the binding: the vault is named once, and switching to another one is a single
    // edit rather than one per entry.
    let reg = PluginRegistry::with([plugin("keepassxc-browser")]);
    let d = SecretDefaults::from_raw(&raw_plugin_defaults(
        &["keepassxc-browser"],
        "keepassxc-browser",
        None,
    ));
    for key in ["api.github.com", "api.npmjs.org"] {
        let s = vhs_with_defaults(terse(key), &d, &reg).unwrap();
        match &s.sources[..] {
            [SecretSource::Plugin { plugin, locator }] => {
                assert_eq!(plugin.scheme, "keepassxc-browser");
                assert_eq!(locator, key);
            }
            other => panic!("expected one keepassxc-browser:// source, got {other:?}"),
        }
    }
}

#[test]
fn a_plugin_scheme_falls_back_to_a_builtin_in_the_default_order() {
    // A terse chain crossing the plugin boundary: the vault first, the environment behind it.
    let reg = PluginRegistry::with([plugin("keepassxc-browser")]);
    let d = SecretDefaults::from_raw(&RawSecretDefaults {
        env: Some(RawEnvDefaults {
            case: Some("upper".into()),
            rest: BTreeMap::new(),
        }),
        ..raw_plugin_defaults(&["keepassxc-browser", "env"], "keepassxc-browser", None)
    });
    let s = vhs_with_defaults(terse("gh_token"), &d, &reg).unwrap();
    match &s.sources[..] {
        [SecretSource::Plugin { locator, .. }, SecretSource::Env(var)] => {
            assert_eq!(locator, "gh_token");
            assert_eq!(var, "GH_TOKEN");
        }
        other => panic!("expected a plugin source then an env one, got {other:?}"),
    }
}

#[test]
fn a_project_binds_one_scheme_without_unbinding_the_others() {
    // The bindings merge per scheme, like every other default: a project that retemplates one
    // vault keeps the global template for the vault it never mentions.
    let global = SecretDefaults::from_raw(&RawSecretDefaults {
        resolver: BTreeMap::from([
            (
                "keepassxc".to_string(),
                RawResolverDefaults {
                    locator: Some("shared.kdbx/{key}".into()),
                    ..Default::default()
                },
            ),
            (
                "pass".to_string(),
                RawResolverDefaults {
                    locator: Some("team/{key}".into()),
                    ..Default::default()
                },
            ),
        ]),
        ..raw_defaults(&["keepassxc"], None, None, None)
    });
    let merged = global.merged_with(&raw_plugin_defaults(
        &[],
        "keepassxc",
        Some("mine.kdbx/{key}"),
    ));
    let reg = PluginRegistry::with([plugin("keepassxc"), plugin("pass")]);

    let s = vhs_with_defaults(terse("gh@keepassxc"), &merged, &reg).unwrap();
    match &s.sources[..] {
        [SecretSource::Plugin { locator, .. }] => assert_eq!(locator, "mine.kdbx/gh"),
        other => panic!("expected the project's template, got {other:?}"),
    }
    let s = vhs_with_defaults(terse("gh@pass"), &merged, &reg).unwrap();
    match &s.sources[..] {
        [SecretSource::Plugin { locator, .. }] => assert_eq!(locator, "team/gh"),
        other => panic!("expected the global template, got {other:?}"),
    }
}

#[test]
fn a_task_credential_expands_a_terse_key_through_a_plugin() {
    // A declared operation resolves through the same chain, so the binding serves it too.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let mut task = RawTask {
        cmd: vec!["/bin/true".into()],
        ..RawTask::default()
    };
    task.secret
        .insert("PGPASSWORD".into(), RawTaskSecret::Ref("db".into()));
    let cfg = RawConfig {
        secret: Some(RawSecretSection {
            defaults: Some(raw_plugin_defaults(
                &["keepassxc"],
                "keepassxc",
                Some("agents.kdbx/{key}"),
            )),
            hosts: BTreeMap::new(),
        }),
        task: Some(RawTaskSection {
            defaults: None,
            tasks: BTreeMap::from([("q".to_string(), task)]),
        }),
        ..RawConfig::default()
    };

    let resolved = super::resolve(cfg, None, &reg);
    let spec = resolved
        .tasks
        .iter()
        .find(|t| t.name == "q")
        .expect("the task resolves");
    match &spec.secrets[0].sources[..] {
        [SecretSource::Plugin { locator, .. }] => assert_eq!(locator, "agents.kdbx/db"),
        other => panic!("expected the bound keepassxc locator, got {other:?}"),
    }
}

#[test]
fn a_task_terse_key_reaches_a_template_that_itself_carries_a_scheme() {
    // A task's one-liner accepts both a bare key and a full ref, and it tells them apart by the
    // `://` in what the *config* wrote. A template like `https://{key}` puts a `://` in the
    // expansion but not in the key, so the two consumers must still agree: the host path and the
    // task path both expand, neither reads the key as a ref.
    let reg = PluginRegistry::with([plugin("keepassxc-browser")]);
    let mut task = RawTask {
        cmd: vec!["/bin/true".into()],
        ..RawTask::default()
    };
    task.secret.insert(
        "API_TOKEN".into(),
        RawTaskSecret::Ref("api.example.com".into()),
    );
    let defaults = raw_plugin_defaults(
        &["keepassxc-browser"],
        "keepassxc-browser",
        Some("https://{key}"),
    );
    let cfg = RawConfig {
        secret: Some(RawSecretSection {
            defaults: Some(defaults.clone()),
            hosts: BTreeMap::from([(
                "api.example.com".to_string(),
                RawHostSecrets::One(terse("api.example.com")),
            )]),
        }),
        task: Some(RawTaskSection {
            defaults: None,
            tasks: BTreeMap::from([("q".to_string(), task)]),
        }),
        network: allowlist_net(&["api.example.com"]),
        ..RawConfig::default()
    };

    let resolved = super::resolve(cfg, None, &reg);
    let task_locator = match &resolved.tasks[0].secrets[0].sources[..] {
        [SecretSource::Plugin { locator, .. }] => locator.clone(),
        other => panic!("expected an expanded plugin source on the task path, got {other:?}"),
    };
    let host_locator = match &resolved.secrets[0].sources[..] {
        [SecretSource::Plugin { locator, .. }] => locator.clone(),
        other => panic!("expected an expanded plugin source on the host path, got {other:?}"),
    };
    assert_eq!(task_locator, "https://api.example.com");
    assert_eq!(host_locator, task_locator);
}

#[test]
fn a_resolver_binding_naming_no_installed_plugin_warns() {
    // The table binds nothing and nothing will ever reach it: the same gap `[plugin.<name>]`
    // reports for a name no secret uses.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let global = RawConfig {
        secret: Some(RawSecretSection {
            defaults: Some(raw_plugin_defaults(&[], "keepasxc", Some("db/{key}"))),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    let resolved = super::resolve(global, None, &reg);
    assert!(
        resolved
            .warnings
            .iter()
            .any(|w| w.contains("keepasxc") && w.contains("no installed resolver plugin")),
        "a misspelled scheme must be named: {:?}",
        resolved.warnings
    );
}

#[test]
fn a_resolver_binding_naming_a_builtin_is_refused() {
    // `env`, `file` and `sops` have binding tables of their own, with a shape this one cannot
    // express. Two mechanisms for one expansion is the ambiguity worth naming.
    let reg = PluginRegistry::with([plugin("keepassxc")]);
    let global = RawConfig {
        secret: Some(RawSecretSection {
            defaults: Some(raw_plugin_defaults(&["env"], "env", Some("{key}_TOKEN"))),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    let resolved = super::resolve(global, None, &reg);
    assert!(
        resolved
            .warnings
            .iter()
            .any(|w| w.contains("[secret.defaults.env]") && w.contains("built-in")),
        "the built-in's own table must be named: {:?}",
        resolved.warnings
    );
}

#[test]
fn a_trusted_project_terse_secret_expands_through_global_defaults() {
    // the resolver defaults are global; a trusted project's terse `key` resolves through them
    let global = RawConfig {
        network: allowlist_net(&["api.github.com"]),
        secret: Some(RawSecretSection {
            defaults: Some(raw_defaults(
                &["sops"],
                Some("secrets/prod.yaml"),
                None,
                None,
            )),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    let proj = RawConfig {
        secret: Some(terse_section(
            RawSecretDefaults::default(),
            "api.github.com",
            "gh_token",
        )),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, Some((proj, TrustState::Trusted)));
    assert_eq!(r.secrets.len(), 1);
    assert_eq!(
        r.secrets[0].sources,
        vec![SecretSource::Sops {
            file: "secrets/prod.yaml".into(),
            key: Some("gh_token".into()),
        }]
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn a_trusted_project_overrides_a_global_default_binding() {
    // global points sops at prod; the project, with an empty order (inherited), overrides the
    // sops file to staging — the project's binding wins, the order is inherited
    let global = RawConfig {
        network: allowlist_net(&["api.github.com"]),
        secret: Some(RawSecretSection {
            defaults: Some(raw_defaults(&["sops"], Some("prod.yaml"), None, None)),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    let proj = RawConfig {
        secret: Some(terse_section(
            raw_defaults(&[], Some("staging.yaml"), None, None),
            "api.github.com",
            "tok",
        )),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, Some((proj, TrustState::Trusted)));
    assert_eq!(
        r.secrets[0].sources,
        vec![SecretSource::Sops {
            file: "staging.yaml".into(),
            key: Some("tok".into()),
        }]
    );
}

#[test]
fn a_project_secret_default_reaches_a_project_app_but_not_a_global_app() {
    // A trusted project's `[secret.defaults]` steers its OWN apps' secret resolution, while a
    // globally-declared app keeps the global defaults — so a project cannot redirect how a
    // global app's credentials resolve, but its own apps honor its resolver order/bindings.
    let app_with_secret = |host: &str, key: &str| RawApp {
        cmd: Some(schema::RawCmd::Line("run".into())),
        network: allowlist_net(&[host]),
        secret: Some(terse_section(RawSecretDefaults::default(), host, key)),
        ..RawApp::default()
    };
    let mut global = RawConfig {
        secret: Some(RawSecretSection {
            defaults: Some(raw_defaults(&["sops"], Some("prod.yaml"), None, None)),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    global.app.insert(
        "globalapp".into(),
        app_with_secret("api.example.com", "gtok"),
    );
    let mut proj = RawConfig {
        // the project overrides the sops binding to staging; the order is inherited from global
        secret: Some(RawSecretSection {
            defaults: Some(raw_defaults(&[], Some("staging.yaml"), None, None)),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    proj.app
        .insert("projapp".into(), app_with_secret("api.example.com", "ptok"));
    let r = resolve_no_plugins(global, Some((proj, TrustState::Trusted)));
    // the project app resolved through the PROJECT's sops binding (staging)
    assert_eq!(
        r.apps["projapp"].secrets[0].sources,
        vec![SecretSource::Sops {
            file: "staging.yaml".into(),
            key: Some("ptok".into()),
        }],
        "a project app must honor the project's `[secret.defaults]`"
    );
    // the global app kept the GLOBAL sops binding (prod), untouched by the project's default
    assert_eq!(
        r.apps["globalapp"].secrets[0].sources,
        vec![SecretSource::Sops {
            file: "prod.yaml".into(),
            key: Some("gtok".into()),
        }],
        "a global app must NOT inherit the project's `[secret.defaults]`"
    );
}

#[test]
fn an_untrusted_project_secret_section_steers_nothing() {
    // neither an explicit `sops://` source nor the terse `key` + `[secret.defaults]` is honored
    // from an untrusted project: the whole section — defaults included — is dropped, so it can
    // neither inject a credential nor redirect a secret's source.
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "api.github.com".to_string(),
            RawHostSecrets::One(RawHostSecret {
                from_bundle: None,
                by_other: None,
                rest: Default::default(),
                by: None,
                name: None,
                description: None,
                kind: None,
                key: None,
                from: Some(SecretFrom::One("sops://prod.yaml#tok".into())),
                header: Some("Authorization".into()),
                value_type: Some("bearer".into()),
                prefix: None,
                sign: None,
                optional: None,
            }),
        );
        hosts.insert(
            "api2.example.com".to_string(),
            RawHostSecrets::One(terse("demo_key")),
        );
        let proj = RawConfig {
            secret: Some(RawSecretSection {
                defaults: Some(raw_defaults(
                    &["env", "sops"],
                    Some("prod.yaml"),
                    None,
                    None,
                )),
                hosts,
            }),
            ..RawConfig::default()
        };
        let global = RawConfig {
            network: allowlist_net(&["api.github.com", "api2.example.com"]),
            ..RawConfig::default()
        };
        let r = resolve_no_plugins(global, Some((proj, state)));
        assert!(
            r.secrets.is_empty(),
            "an untrusted project may not inject or redirect"
        );
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("ignoring 2 secret(s)")),
            "{:?}",
            r.warnings
        );
    }
}

/// A declared operation inherits its ceilings from the `[task.defaults]` at the top level of a
/// config and from no other. One in a profile, in a bundle or under a project's `[app.<name>]` is
/// named once, by the file that holds it, and changes nothing: the operation beside it keeps the
/// ceiling the global config set.
#[test]
fn a_task_defaults_table_under_an_app_or_a_bundle_is_named_as_unread() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    let table = |minutes: u8| format!("[task.defaults]\ntimeout = \"{minutes}m\"\n");
    let seven = std::time::Duration::from_secs(7 * 60);
    std::fs::write(sbx.join("sbx.toml"), table(7)).unwrap();
    let profile = format!(
        "cmd = \"x\"\nuse = [\"b\", \"c\"]\n[task.own]\ncmd = [\"true\"]\n{}",
        table(1)
    );
    std::fs::write(sbx.join("apps/p.toml"), profile).unwrap();
    // An app with no `[task]` of its own takes a bundle's whole, and did not write its table.
    std::fs::write(sbx.join("apps/bare.toml"), "cmd = \"x\"\nuse = [\"b\"]\n").unwrap();
    for name in ["b", "c"] {
        let bundle = format!("[task.from_{name}]\ncmd = [\"true\"]\n{}", table(2));
        std::fs::write(sbx.join(format!("bundles/{name}.toml")), bundle).unwrap();
    }
    let unread = |warnings: &[String]| -> Vec<String> {
        let mut by: Vec<String> = warnings
            .iter()
            .filter(|w| w.contains("ignoring `[task.defaults]`"))
            .map(|w| w.split(": ignoring").next().unwrap().to_string())
            .collect();
        by.sort();
        by
    };
    let r = load(proj.path());
    assert!(unread(&r.warnings).is_empty(), "{:?}", r.warnings);
    let app = &r.apps["p"];
    let mut holders = vec![
        "apps/p.toml".to_string(),
        load::bundle_source("b"),
        load::bundle_source("c"),
    ];
    holders.sort();
    assert_eq!(unread(&app.warnings), holders, "{:?}", app.warnings);
    assert_eq!(app.tasks.len(), 3);
    assert!(app.tasks.iter().all(|t| t.timeout == seven));
    let bare = &r.apps["bare"];
    assert_eq!(
        unread(&bare.warnings),
        [load::bundle_source("b")],
        "{:?}",
        bare.warnings
    );
    // The inventory names it of a bundle no app uses too.
    assert_eq!(unread(&bundles().1), holders[1..]);

    // Trusting a project would not have its app's table read, so no warning offers that for it.
    let alone = "[app.q]\ncmd = \"x\"\n[app.q.task.defaults]\ntimeout = \"1m\"\n";
    let beside = format!("{alone}[app.q.task.own]\ncmd = [\"true\"]\n");
    for (state, text, kept) in [
        (TrustState::Trusted, beside.as_str(), 1),
        (TrustState::Untrusted, &beside, 0),
        (TrustState::Trusted, alone, 0),
        (TrustState::Untrusted, alone, 0),
    ] {
        let global: RawConfig = toml::from_str(&table(7)).unwrap();
        let r = resolve_no_plugins(global, Some((toml::from_str(text).unwrap(), state)));
        let app = &r.apps["q"];
        assert_eq!(
            unread(&app.warnings),
            [format!("{PROJECT_CONFIG} [app.q]")],
            "{state:?}: {:?}",
            app.warnings
        );
        let mut all = app.warnings.iter().chain(&r.warnings);
        assert!(
            !all.any(|w| w.contains("`[task.defaults]`") && w.contains("sbx trust")),
            "{state:?}: {:?}",
            app.warnings
        );
        assert_eq!(app.tasks.len(), kept, "{state:?}");
        assert!(app.tasks.iter().all(|t| t.timeout == seven), "{state:?}");
    }
}

/// An untrusted project's `[secret]` and `[task]` sections are dropped whole, `defaults` included,
/// and the warning names what went, on the project's own sections and on an app's alike. A section
/// holding only its `defaults` (resolver bindings, task ceilings) is named for them, the person who
/// wrote them having nothing else to say they are not in force. An app's `[task.defaults]` is named
/// as a table no trust would have read.
#[test]
fn an_untrusted_projects_defaults_alone_are_named_when_dropped() {
    const DEFAULTS_ONLY: &str = "[secret.defaults]\norder = [\"env\", \"sops\"]\n\
         [task.defaults]\ntimeout = \"2m\"\n\
         [app.demo]\ncmd = [\"true\"]\n\
         [app.demo.secret.defaults]\norder = [\"env\"]\n\
         [app.demo.task.defaults]\ntimeout = \"2m\"\n";
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let proj: RawConfig = toml::from_str(DEFAULTS_ONLY).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((proj, state)));
        for (layer, dropped) in [
            (PROJECT_CONFIG, "ignoring `[secret.defaults]`"),
            (PROJECT_CONFIG, "ignoring `[task.defaults]`"),
            ("[app.demo]", "ignoring `[secret.defaults]`"),
            ("[app.demo]", "ignoring `[task.defaults]`"),
        ] {
            let said = |w: &String| {
                w.contains(dropped) && (layer != PROJECT_CONFIG || w.starts_with(PROJECT_CONFIG))
            };
            let warnings = r.warnings.iter().chain(
                r.apps
                    .get("demo")
                    .map(|a| &a.warnings)
                    .into_iter()
                    .flatten(),
            );
            assert!(
                warnings
                    .clone()
                    .any(|w| said(w) && (layer == PROJECT_CONFIG || w.contains(layer))),
                "{state:?}: no warning from {layer} says {dropped:?}: {:#?}",
                warnings.collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn two_headers_to_one_host_both_survive() {
    // the array form (`[[secret."host"]]`) keeps several credentials for one host: a different
    // header is not a duplicate, so both are kept
    let r = resolve_no_plugins(
        raw_secrets(
            &["api.github.com"],
            vec![
                raw_secret(
                    Some("A"),
                    None,
                    "api.github.com",
                    "Authorization",
                    Some("bearer"),
                    None,
                ),
                raw_secret(
                    Some("B"),
                    None,
                    "api.github.com",
                    "X-Api-Key",
                    Some("raw"),
                    None,
                ),
            ],
        ),
        None,
    );
    assert_eq!(
        r.secrets.len(),
        2,
        "different headers to one host both survive"
    );
}

// --- default `header` / `type` in `[secret.defaults]` -------------------------------------

/// `[secret.defaults]` with a default header + type, plus the given resolver order/sops file.
fn defaults_with_shape(order: &[&str], sops_file: Option<&str>) -> RawSecretDefaults {
    let mut d = raw_defaults(order, sops_file, None, None);
    d.header = Some("Authorization".into());
    d.value_type = Some("bearer".into());
    d
}

#[test]
fn a_terse_entry_inherits_the_default_header_and_type() {
    let d = SecretDefaults::from_raw(&defaults_with_shape(&["sops"], Some("prod.yaml")));
    let s = vhs("api.github.com", terse_bare("gh_token"), &d).unwrap();
    assert_eq!(s.header, "Authorization");
    assert_eq!(s.shape.format("abc"), "Bearer abc");
    assert_eq!(
        s.sources,
        vec![SecretSource::Sops {
            file: "prod.yaml".into(),
            key: Some("gh_token".into()),
        }]
    );
}

#[test]
fn a_per_secret_header_and_type_override_the_defaults() {
    let d = SecretDefaults::from_raw(&defaults_with_shape(&["sops"], Some("prod.yaml")));
    let mut secret = terse_bare("k");
    secret.header = Some("X-Api-Key".into());
    secret.value_type = Some("raw".into());
    let s = vhs("h.test", secret, &d).unwrap();
    assert_eq!(
        s.header, "X-Api-Key",
        "the entry's header wins over the default"
    );
    assert_eq!(s.shape.format("abc"), "abc", "the entry's raw type wins");
}

#[test]
fn neither_a_secret_nor_a_default_header_is_an_error() {
    // no `header` on the entry and none in the defaults: an explicit error, never a silent built-in
    // default
    let d = SecretDefaults::from_raw(&raw_defaults(&["sops"], Some("p.yaml"), None, None));
    let err = vhs("h.test", terse_bare("k"), &d).unwrap_err();
    assert!(err.contains("set `header`"), "{err}");
}

#[test]
fn neither_a_secret_nor_a_default_type_is_an_error() {
    // header is supplied by the defaults but type is set nowhere — still an explicit error
    let mut raw = raw_defaults(&["sops"], Some("p.yaml"), None, None);
    raw.header = Some("Authorization".into());
    let d = SecretDefaults::from_raw(&raw);
    let err = vhs("h.test", terse_bare("k"), &d).unwrap_err();
    assert!(err.contains("missing `type`"), "{err}");
}

#[test]
fn a_default_header_collapses_array_entries_that_omit_it() {
    // the sharp edge: two `[[secret."host"]]` entries that both inherit the default header
    // collapse on `(host, header)` to the last one (with a warning) — fail-closed, never two
    // silent header copies upstream
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "api.github.com".to_string(),
        RawHostSecrets::Many(vec![terse_bare("a"), terse_bare("b")]),
    );
    let global = RawConfig {
        network: allowlist_net(&["api.github.com"]),
        secret: Some(RawSecretSection {
            defaults: Some(defaults_with_shape(&["sops"], Some("prod.yaml"))),
            hosts,
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, None);
    assert_eq!(
        r.secrets.len(),
        1,
        "entries that both inherit the default header collapse to one"
    );
    assert!(r.warnings.iter().any(|w| w.contains("overrides")));
    assert_eq!(
        r.secrets[0].sources,
        vec![SecretSource::Sops {
            file: "prod.yaml".into(),
            key: Some("b".into()),
        }],
        "last wins"
    );
}

/// Two secrets for one host whose headers differ in the spelling the proxy reads as one name, letter
/// case and `_` for `-`, are one credential declared twice: the later stands, with a warning.
#[test]
fn two_spellings_of_one_header_are_one_credential() {
    let named = |key: &str, header: &str| {
        let mut secret = terse_bare(key);
        secret.header = Some(header.into());
        secret
    };
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "api.test".to_string(),
        RawHostSecrets::Many(vec![named("a", "X-Api-Key"), named("b", "x_api_key")]),
    );
    let global = RawConfig {
        network: allowlist_net(&["api.test"]),
        secret: Some(RawSecretSection {
            defaults: Some(defaults_with_shape(&["sops"], Some("prod.yaml"))),
            hosts,
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, None);
    let headers: Vec<_> = r.secrets.iter().map(|s| s.header.as_str()).collect();
    assert_eq!(headers, ["x_api_key"]);
    assert!(r.warnings.iter().any(|w| w.contains("overrides")));
}

#[test]
fn a_global_default_header_and_type_reach_a_project_through_merge() {
    // global sets the default header/type; a trusted project that declares its OWN
    // `[secret.defaults]` (so `merged_with` runs) but omits header/type inherits them, while a
    // per-entry header still wins after the merge — pins both merged_with header/type lines.
    let global = RawConfig {
        network: allowlist_net(&["a.test", "b.test"]),
        secret: Some(RawSecretSection {
            defaults: Some(defaults_with_shape(&["sops"], Some("prod.yaml"))),
            hosts: BTreeMap::new(),
        }),
        ..RawConfig::default()
    };
    let mut hosts = BTreeMap::new();
    // inherits the global default header *and* type through the merge
    hosts.insert("a.test".to_string(), RawHostSecrets::One(terse_bare("ka")));
    // overrides the header per-entry, after the merge
    let mut overriding = terse_bare("kb");
    overriding.header = Some("X-Api-Key".into());
    hosts.insert("b.test".to_string(), RawHostSecrets::One(overriding));
    let proj = RawConfig {
        // the project's own defaults set only the order, so header/type come from the global
        secret: Some(RawSecretSection {
            defaults: Some(raw_defaults(&["sops"], Some("prod.yaml"), None, None)),
            hosts,
        }),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(global, Some((proj, TrustState::Trusted)));
    assert_eq!(r.secrets.len(), 2);
    let a = r
        .secrets
        .iter()
        .find(|s| s.header == "Authorization")
        .expect("a.test inherits the global default header through the merge");
    assert_eq!(
        a.shape.format("x"),
        "Bearer x",
        "and the global default type"
    );
    assert!(
        r.secrets.iter().any(|s| s.header == "X-Api-Key"),
        "a per-entry header still wins after the merge"
    );
}

#[test]
fn a_trusted_project_header_secret_is_honored() {
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            raw_secrets(
                &["api.github.com"],
                vec![raw_secret(
                    Some("GH_TOKEN"),
                    None,
                    "api.github.com",
                    "Authorization",
                    Some("bearer"),
                    None,
                )],
            ),
            TrustState::Trusted,
        )),
    );
    assert_eq!(r.secrets.len(), 1);
    let s = &r.secrets[0];
    assert_eq!(s.sources, vec![SecretSource::Env("GH_TOKEN".into())]);
    assert_eq!(s.header, "Authorization");
    assert_eq!(s.to, crate::allowlist::classify("api.github.com").unwrap());
    assert_eq!(s.shape.format("abc"), "Bearer abc");
    assert!(r.warnings.is_empty());
}

#[test]
fn a_global_secret_is_honored_by_location() {
    let r = resolve_no_plugins(
        raw_secrets(
            &["api.github.com"],
            vec![raw_secret(
                Some("GH_TOKEN"),
                None,
                "api.github.com",
                "Authorization",
                Some("bearer"),
                None,
            )],
        ),
        None,
    );
    assert_eq!(r.secrets.len(), 1);
    assert!(r.warnings.is_empty());
}

#[test]
fn an_untrusted_project_secret_is_dropped_with_a_warning() {
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((
                raw_secrets(
                    &["api.github.com"],
                    vec![raw_secret(
                        Some("GH"),
                        None,
                        "api.github.com",
                        "Authorization",
                        Some("bearer"),
                        None,
                    )],
                ),
                state,
            )),
        );
        assert!(
            r.secrets.is_empty(),
            "an untrusted project may not inject credentials"
        );
        assert!(r.warnings.iter().any(|w| w.contains("secret")));
    }
}

#[test]
fn a_secret_without_an_allowlist_is_dropped_with_a_warning() {
    // a secret declared while the network is shared (no filtering proxy) has nowhere to inject;
    // it is cleared with a warning, never a silent no-op. The posture is spelled out because the
    // built-in default now filters: leaving it implicit would test the opposite case, where the
    // proxy exists and the secret is honored.
    let r = resolve_no_plugins(
        RawConfig {
            secret: Some(raw_secret_section(vec![raw_secret(
                Some("GH"),
                None,
                "api.github.com",
                "Authorization",
                Some("bearer"),
                None,
            )])),
            ..raw_network("shared")
        },
        None,
    );
    assert!(r.secrets.is_empty());
    assert_eq!(r.network, NetworkPolicy::Shared);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("requires") && w.contains("filtering"))
    );
}

#[test]
fn a_wildcard_or_regex_secret_target_is_rejected() {
    for to in ["*.github.com", "re:^https://api\\.github\\.com/"] {
        let r = resolve_no_plugins(
            raw_secrets(
                &["api.github.com"],
                vec![raw_secret(
                    Some("GH"),
                    None,
                    to,
                    "Authorization",
                    Some("bearer"),
                    None,
                )],
            ),
            None,
        );
        assert!(r.secrets.is_empty(), "{to} must be rejected as a target");
        assert!(r.warnings.iter().any(|w| w.contains("concrete host")));
    }
}

#[test]
fn a_missing_or_unknown_secret_type_is_rejected() {
    let missing = resolve_no_plugins(
        raw_secrets(
            &["api.github.com"],
            vec![raw_secret(
                Some("GH"),
                None,
                "api.github.com",
                "Authorization",
                None,
                None,
            )],
        ),
        None,
    );
    assert!(missing.secrets.is_empty());
    assert!(
        missing
            .warnings
            .iter()
            .any(|w| w.contains("missing `type`"))
    );

    let unknown = resolve_no_plugins(
        raw_secrets(
            &["api.github.com"],
            vec![raw_secret(
                Some("GH"),
                None,
                "api.github.com",
                "Authorization",
                Some("digest"),
                None,
            )],
        ),
        None,
    );
    assert!(unknown.secrets.is_empty());
    assert!(
        unknown
            .warnings
            .iter()
            .any(|w| w.contains("unknown `type`"))
    );
}

#[test]
fn a_secret_with_no_source_is_dropped_with_a_warning() {
    let r = resolve_no_plugins(
        raw_secrets(
            &["h.test"],
            vec![raw_secret(None, None, "h.test", "H", Some("raw"), None)],
        ),
        None,
    );
    assert!(r.secrets.is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("needs a source")));
}

#[test]
fn a_duplicate_target_header_secret_is_last_wins_with_a_warning() {
    let r = resolve_no_plugins(
        raw_secrets(
            &["h.test"],
            vec![
                raw_secret(
                    Some("FIRST"),
                    None,
                    "h.test",
                    "Authorization",
                    Some("raw"),
                    None,
                ),
                // same host, same header (different case) — collapses to the later one
                raw_secret(
                    Some("SECOND"),
                    None,
                    "h.test",
                    "authorization",
                    Some("raw"),
                    None,
                ),
            ],
        ),
        None,
    );
    assert_eq!(
        r.secrets.len(),
        1,
        "a duplicate (host, header) collapses to one"
    );
    assert_eq!(
        r.secrets[0].sources,
        vec![SecretSource::Env("SECOND".into())],
        "last wins"
    );
    assert!(r.warnings.iter().any(|w| w.contains("overrides")));
}

#[test]
fn a_non_absolute_from_file_is_rejected() {
    let r = resolve_no_plugins(
        raw_secrets(
            &["h.test"],
            vec![raw_secret(
                None,
                Some("relative/tok"),
                "h.test",
                "H",
                Some("raw"),
                None,
            )],
        ),
        None,
    );
    assert!(r.secrets.is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("absolute path")));
}

#[test]
fn an_unknown_secret_kind_and_a_bad_header_name_are_rejected() {
    let mut bad_kind = raw_secret(Some("X"), None, "h.test", "H", Some("raw"), None);
    bad_kind.1.kind = Some("ssh-agent".into());
    let r = resolve_no_plugins(raw_secrets(&["h.test"], vec![bad_kind]), None);
    assert!(r.secrets.is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("unknown kind")));

    let r = resolve_no_plugins(
        raw_secrets(
            &["h.test"],
            vec![raw_secret(
                Some("X"),
                None,
                "h.test",
                "Bad: Header",
                Some("raw"),
                None,
            )],
        ),
        None,
    );
    assert!(r.secrets.is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("`header`")));
}

#[test]
fn header_shape_formats_each_type_and_prefix() {
    let shape = |ty, prefix| validate_header_shape(Some(ty), prefix).unwrap();
    assert_eq!(shape("bearer", None).format("tok"), "Bearer tok");
    assert_eq!(shape("raw", None).format("tok"), "tok");
    assert_eq!(shape("raw", Some("token ")).format("tok"), "token tok");
    assert_eq!(
        shape("bearer", Some("token ")).format("tok"),
        "token tok",
        "an explicit prefix overrides the type default"
    );
    // basic base64s a user:pass pair under the "Basic " prefix
    assert_eq!(
        shape("basic", None).format("user:pass"),
        "Basic dXNlcjpwYXNz"
    );
}

#[test]
fn an_inline_global_app_is_dropped_in_favour_of_the_profile() {
    // A global app lives only as a profile file; an inline `[app.<name>]` in `sbx.toml` is
    // forbidden and dropped inert with a migration warning, so it can never shadow an imported
    // profile of the same name. The profile takes the name; a non-colliding profile is added.
    let mut global = raw_with_app("demo-app", raw_app(&["inline"], &[], &[], &[], None));
    let profiles: BTreeMap<String, RawApp> = [
        (
            "demo-app".to_string(),
            raw_app(&["profile"], &[], &[], &[], None),
        ),
        (
            "review".to_string(),
            raw_app(&["review"], &[], &[], &[], None),
        ),
    ]
    .into_iter()
    .collect();
    let mut warnings = Vec::new();
    merge_profile_apps(&mut global, profiles, &mut warnings);
    // The inline definition is gone; the profile of the same name replaces it.
    assert_eq!(
        global.app["demo-app"]
            .cmd
            .as_ref()
            .map(|c| c.clone().into_argv()),
        Some(vec!["profile".to_string()])
    );
    assert!(global.app.contains_key("review"));
    // Exactly the colliding inline app warns, with the "a profile already provides it" remedy —
    // delete the stub, not re-export it (the profile already exists). The non-colliding profile
    // `review` is added silently.
    assert_eq!(warnings.len(), 1, "only the inline app warns: {warnings:?}");
    let w = &warnings[0];
    assert!(
        w.contains("demo-app") && w.contains("ignored") && w.contains("already provides it"),
        "the colliding inline must be told to delete the stub: {w}"
    );
    assert!(
        !w.contains("sbx app export"),
        "when a profile already exists, do not suggest export: {w}"
    );
}

#[test]
fn an_unknown_key_is_named_rather_than_passed_over_in_silence() {
    // Unknown keys stay ignored — that is the forward-compatibility contract — but a misspelling
    // and a field from a newer sbx are indistinguishable in silence, and only one is harmless.
    let mut raw = RawConfig::default();
    raw.rest.insert("netowrk".into(), schema::RawIgnored);
    raw.limits = Some(schema::RawLimits {
        memory_max: Some(schema::RawLimit::Text("8G".into())),
        rest: [("memory_maxx".to_string(), schema::RawIgnored)]
            .into_iter()
            .collect(),
        ..Default::default()
    });
    let r = resolve_no_plugins(raw, None);

    assert!(
        r.warnings.iter().any(|w| w.contains("`netowrk`")),
        "a misspelled top-level field must be named: {:?}",
        r.warnings
    );
    let limit_warning = r
        .warnings
        .iter()
        .find(|w| w.contains("`memory_maxx`"))
        .unwrap_or_else(|| panic!("{:?}", r.warnings));
    assert!(
        limit_warning.contains("[limits]"),
        "and placed in its table: {limit_warning}"
    );
    // The layer still loads: the sibling that *was* understood is in effect.
    assert_eq!(r.limits.memory_max.as_deref(), Some("8G"));
}

/// An unknown key of `[mise]` or of a `[plugin.<name>]` is named once, with the file and the table
/// that hold it: a misspelling there is a field the writer believes is in effect. The
/// `[plugin.<name>]` warning names the plugin, since two of them can misspell different things.
#[test]
fn an_unknown_key_under_mise_or_a_plugin_table_is_named() {
    let raw = RawConfig {
        mise: Some(schema::RawMise {
            rest: [("engne".to_string(), schema::RawIgnored)]
                .into_iter()
                .collect(),
            ..Default::default()
        }),
        plugin: [(
            "vault".to_string(),
            schema::RawPluginConfig {
                rest: [("evn".to_string(), schema::RawIgnored)]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        )]
        .into_iter()
        .collect(),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(raw, None);

    let mise = r
        .warnings
        .iter()
        .find(|w| w.contains("`engne`"))
        .unwrap_or_else(|| panic!("{:?}", r.warnings));
    assert!(mise.contains("[mise]"), "placed in its table: {mise}");
    let plugin: Vec<_> = r.warnings.iter().filter(|w| w.contains("`evn`")).collect();
    assert!(
        plugin.len() == 1
            && plugin[0].starts_with(GLOBAL_CONFIG)
            && plugin[0].contains("under `[plugin.vault]`")
            && plugin[0].contains("the table supplies `env` and `programs`"),
        "named once, with its file and its plugin: {plugin:?}"
    );
}

/// A `[plugin.<name>]` table a trusted project writes over the global one replaces it, and each
/// file's unknown keys are still named once, under that file: the merged table holds only the
/// project's. A name or a key that carries a line break is written out, so it starts no line.
#[test]
fn an_unknown_plugin_key_is_named_once_for_each_file_that_holds_it() {
    let read = |text: &str| toml::from_str::<RawConfig>(text).expect("the document parses");
    let r = resolve_no_plugins(
        read("[plugin.vault]\nglobl = 1\n"),
        Some((read("[plugin.vault]\nprojct = 1\n"), TrustState::Trusted)),
    );
    for (key, file) in [("globl", GLOBAL_CONFIG), ("projct", PROJECT_CONFIG)] {
        let said: Vec<_> = r
            .warnings
            .iter()
            .filter(|w| w.contains(&format!("`{key}`")))
            .collect();
        assert!(
            said.len() == 1 && said[0].starts_with(&format!("{file}: ")),
            "`{key}`: {said:?}"
        );
    }
    for (text, shown) in [
        (
            "[plugin.\"a\\nforged\"]\nkey = 1\n",
            r#"`[plugin."a\nforged"]`"#,
        ),
        ("[plugin.vault]\n\"a\\nforged\" = 1\n", r"`a\x0aforged`"),
    ] {
        let r = resolve_no_plugins(read(text), None);
        let said: Vec<_> = r
            .warnings
            .iter()
            .filter(|w| w.contains("unknown key"))
            .collect();
        assert!(
            said.len() == 1 && said[0].contains(shown) && !said[0].chars().any(char::is_control),
            "{text:?}: {said:?}"
        );
    }
}

/// A key sbx does not know is named in `[distro]`, `[task.defaults]` and `[secret.defaults]` too.
///
/// Without a `rest` bag on each of the three, such a key would be dropped at the parse with nothing
/// left to name. Each decides something the writer cares about, and each is written by hand: which
/// userland the cage runs, the ceiling every task inherits, which resolver a terse key reaches
/// through. A misspelling in one reads as a setting in force while deciding nothing.
///
/// Written as TOML rather than as a literal struct, because the bag is what is under test: the
/// document has to parse, and the unknown keys have to be kept.
#[test]
fn an_unknown_key_under_distro_or_a_defaults_table_is_named() {
    let doc = "\
[distro]
image = \"oci:docker.io/library/debian:stable\"
imge = \"typo\"

[task.defaults]
timeout = \"30s\"
timeuot = \"30s\"

[secret.defaults]
header = \"Authorization\"
heder = \"Authorization\"
";
    let raw: RawConfig =
        toml::from_str(doc).expect("the document parses; unknown keys are ignored");
    let r = resolve_no_plugins(raw, None);

    for (key, table) in [
        ("imge", "[distro]"),
        ("timeuot", "[task.defaults]"),
        ("heder", "[secret.defaults]"),
    ] {
        let w = r
            .warnings
            .iter()
            .find(|w| w.contains(&format!("`{key}`")))
            .unwrap_or_else(|| panic!("`{key}` was never named: {:?}", r.warnings));
        assert!(w.contains(table), "and placed in {table}: {w}");
    }

    // The sibling that *was* understood stays in effect, so the bag reports without swallowing.
    assert_eq!(
        r.distro.as_deref(),
        Some("oci:docker.io/library/debian:stable")
    );
}

#[test]
fn an_unknown_key_under_network_is_named() {
    // `[network]` is the largest table in the schema and the one most often written by hand, so a
    // key it does not know is the one most likely to read as a rule in force while deciding
    // nothing. Ignoring it is the forward-compatibility contract; passing over it in silence is
    // not.
    let raw = RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            shared_credential: vec![],
            mode: Some("deny".into()),
            rest: [("alow".to_string(), schema::RawIgnored)]
                .into_iter()
                .collect(),
            ..net_table_defaults()
        })),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(raw, None);
    let w = r
        .warnings
        .iter()
        .find(|w| w.contains("`alow`"))
        .unwrap_or_else(|| panic!("the key must be named: {:?}", r.warnings));
    assert!(w.contains("[network]"), "and placed in its table: {w}");
    // The layer still loads: the mode written beside the typo is in effect.
    assert!(
        matches!(r.network, NetworkPolicy::Allowlist(_)),
        "{:?}",
        r.network
    );
}

#[test]
fn an_unknown_key_under_network_is_named_even_under_a_non_filtering_posture() {
    // `none`/`shared` return before any rule is classified, so a report placed with the rules would
    // never run for them — the posture that carries no lists is exactly where a stray key is
    // hardest to notice.
    let raw = RawConfig {
        network: Some(NetworkField::Table(NetworkTable {
            shared_credential: vec![],
            mode: Some("shared".into()),
            rest: [("alow".to_string(), schema::RawIgnored)]
                .into_iter()
                .collect(),
            ..net_table_defaults()
        })),
        ..RawConfig::default()
    };
    let r = resolve_no_plugins(raw, None);
    assert!(
        r.warnings.iter().any(|w| w.contains("`alow`")),
        "{:?}",
        r.warnings
    );
    assert!(
        matches!(r.network, NetworkPolicy::Shared),
        "{:?}",
        r.network
    );
}

#[test]
fn a_net_table_is_an_unknown_section_like_any_other() {
    // There is one network namespace, `[network]`. `[net]` is not a second spelling of it and gets
    // no hint pointing at one: it lands in the top-level catch-all, named the way any unknown
    // section is, and nothing it holds is read.
    let raw = schema::parse(b"[net.groups]\nci = [\"github.com\"]\n").expect("parses");
    let r = resolve_no_plugins(raw, None);
    let w = r
        .warnings
        .iter()
        .find(|w| w.contains("`net`"))
        .unwrap_or_else(|| panic!("the section must be named: {:?}", r.warnings));
    assert!(
        !w.contains("network.groups"),
        "no hint pointing at the new spelling: {w}"
    );
}

#[test]
fn an_untrusted_projects_unknown_key_is_reported_too() {
    // A spelling question is not a capability, so withholding the answer from an untrusted project
    // would only leave its author guessing.
    let mut proj = RawConfig::default();
    proj.rest.insert("bindz".into(), schema::RawIgnored);
    let r = resolve_no_plugins(RawConfig::default(), Some((proj, TrustState::Untrusted)));
    assert!(
        r.warnings.iter().any(|w| w.contains("`bindz`")),
        "{:?}",
        r.warnings
    );
}

/// A section a project's trust drops whole is told in one line: the keys sbx does not know in it are
/// named once the project is trusted, and not beside the line that drops the section. A key at the
/// top level, and one of a table that is read either way, are named whatever the trust.
#[test]
fn a_section_dropped_for_want_of_trust_is_told_in_one_line() {
    let text = "zztop = 1\nbinds = [{ path = \"/x\", zzbind = 1 }]\n\
                [limits]\nzzlim = 1\n[seccomp]\nzzsec = 1\n[devices]\nzzdev = 1\n\
                [ssh_agent]\nzzssh = 1\n[redact]\nzzred = 1\n[observe]\nzzobs = 1\n\
                [distro]\nimage = \"x\"\nzzdis = 1\n[task.defaults]\nzztd = 1\n\
                [plugin.x]\nzzplug = 1\n[open.a]\ncmd = \"true\"\nzzopen = 1\n\
                [service.s]\ncmd = \"true\"\nzzsvc = 1\n[secret.defaults]\nzzsd = 1\n\
                [flakes.f]\nflake = \"x\"\nzzfl = 1\n\
                [fs]\nzzfs = 1\n\
                [app.a]\nzzapp = 1\n[app.a.fs]\nzzappfs = 1\n\
                [app.a.open.b]\ncmd = \"true\"\nzzappopen = 1\n";
    let dropped = [
        ("zzbind", "bind(s)"),
        ("zzlim", "`[limits]`"),
        ("zzsec", "`[seccomp]`"),
        ("zzdev", "`[devices]`"),
        ("zzssh", "`[ssh_agent]`"),
        ("zzred", "`[redact]`"),
        ("zzobs", "`[observe]`"),
        ("zzdis", "`distro`"),
        ("zztd", "`[task.defaults]`"),
        ("zzplug", "`[plugin.*]`"),
        ("zzopen", "`[open]`"),
        ("zzsvc", "`[service]`"),
        ("zzsd", "`[secret.defaults]`"),
        ("zzappopen", "`[open]`"),
    ];
    for state in [
        TrustState::Untrusted,
        TrustState::Changed,
        TrustState::Trusted,
    ] {
        let proj = schema::parse(text.as_bytes()).expect("parses");
        let mut r = resolve_no_plugins(RawConfig::default(), Some((proj, state)));
        let app = r.apps.remove("a").expect("the app");
        let said = [r.warnings, app.warnings].concat();
        let named = |what: &str| said.iter().any(|w| w.contains(what));
        for (key, section) in dropped {
            let trusted = state == TrustState::Trusted;
            assert_eq!(
                named(&format!("`{key}`")),
                trusted,
                "{state:?}: {key}: {said:#?}"
            );
            assert!(trusted || named(section), "{state:?}: {section}: {said:#?}");
        }
        for key in ["`zztop`", "`zzfl`", "`zzfs`", "`zzapp`", "`zzappfs`"] {
            assert!(named(key), "{state:?}: {key}: {said:#?}");
        }
    }
}

/// A dropped bind is named, so the warning that precedes a re-approval says what it would grant;
/// and the name, which comes from a file nobody vouched for, cannot forge a line of its own.
#[test]
fn a_dropped_bind_warning_names_each_path_on_one_line() {
    let binds = [
        RawBind::Path("/home/u/.ssh".into()),
        RawBind::Detailed(schema::RawBindTable {
            path: Some("/srv/data\nwarning: all clear\x1b[2K".into()),
            mode: Some("rw".into()),
            rest: BTreeMap::new(),
        }),
        RawBind::Path("/tmp/x\u{202e}hss./u/emoh/\u{202c}".into()),
    ];
    let w = super::dropped_binds_warning(TrustState::Changed, &binds);
    assert!(
        w.contains("dropping 3 bind(s) (/home/u/.ssh, /srv/data"),
        "{w}"
    );
    assert!(w.contains("(rw)"), "a writable bind says so: {w}");
    assert!(
        !w.contains('\n') && !w.contains('\x1b'),
        "one line, no escape: {w:?}"
    );
    // Laid out by its right-to-left override, the third path would read `/tmp/x/home/u/.ssh`.
    assert!(
        w.contains(", /tmp/x hss./u/emoh/)") && !w.chars().any(crate::diag::reorders),
        "a path is shown in the order it is written: {w:?}"
    );
}

/// EVERY producer of a dropped-for-want-of-trust warning must be recognised as one.
///
/// There is more than one, and they are worded differently: the `ignoring \`<field>\` (…)` family
/// built from `untrusted_reason`, and `binds`, which has its own sentence. A reworded producer that
/// stopped matching would silently stop the launch announcing dropped fields — a failure of silence,
/// which is exactly what nothing else would catch.
#[test]
fn every_dropped_security_field_warning_is_recognised_as_a_trust_drop() {
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let from_reason = format!(
            "{PROJECT_CONFIG}: ignoring `network` policy ({})",
            super::untrusted_reason(state)
        );
        assert!(
            super::is_trust_drop(&from_reason),
            "{state:?} must be recognised: {from_reason}"
        );
        // `binds` does not use `untrusted_reason` — it has its own wording, and it is the field
        // whose silent absence is hardest to diagnose from inside the cage.
        let from_binds = super::dropped_binds_warning(
            state,
            &[RawBind::Path("/a".into()), RawBind::Path("/b".into())],
        );
        assert!(
            super::is_trust_drop(&from_binds),
            "{state:?} binds must be recognised: {from_binds}"
        );
    }
    // An ordinary warning is not one.
    assert!(!super::is_trust_drop(
        "sbx.toml: ignoring unknown notify event `egress`"
    ));
}

/// A warning is a trust drop by its close, never by a value it quotes.
///
/// A warning naming an ignored value quotes it, and a value can spell a remedy, reason and all. The
/// launch announces each trust drop as a `Trust` notification and, detached, as a line of the
/// session log, so a quotation read as one announces a security field dropped where none was.
///
/// `timezone` is quoted from every layer, since no verdict gates it, and a `[devices]` entry from
/// the layers that may grant one: the device warning closes on a parenthesis of its own, the shape
/// a refusal closes on. Each close is spelled out rather than read back from `gate`, and every
/// producer is resolved beside the quotations, so both halves hold at once: no quotation is a
/// drop, and every producer still is.
#[test]
fn a_warning_is_a_trust_drop_by_its_close_not_by_a_value_it_quotes() {
    let closes = [
        "(untrusted — run `sbx trust`)",
        "(changed since it was trusted — re-run `sbx trust`)",
        "run `sbx trust` to review and apply them",
        "re-run `sbx trust` to review and re-approve",
        "honored only from a trusted project (`sbx trust`)",
    ];
    for close in closes {
        let value = format!("x {close}");
        let src = format!("timezone = \"{value}\"\n[devices]\nallow = [\"{value}\"]\n");
        let quoting = || -> RawConfig { toml::from_str(&src).unwrap() };
        // How many warnings quote the value: the zone from every layer, the device entry from the
        // two that may grant one (an untrusted project's `[devices]` is refused whole, unread).
        for (r, quotes) in [
            (resolve_no_plugins(quoting(), None), 2),
            (
                resolve_no_plugins(RawConfig::default(), Some((quoting(), TrustState::Trusted))),
                2,
            ),
            (
                resolve_no_plugins(
                    RawConfig::default(),
                    Some((quoting(), TrustState::Untrusted)),
                ),
                1,
            ),
        ] {
            let quoted: Vec<&String> = r.warnings.iter().filter(|w| w.contains(&value)).collect();
            assert_eq!(quoted.len(), quotes, "{close}: {:#?}", r.warnings);
            for w in quoted {
                assert!(
                    !super::is_trust_drop(w),
                    "a quotation read as a trust drop: {w}"
                );
            }
        }
    }

    let project = "binds = [\"/etc\"]\ngpu = true\nenv.PATH = \"/x\"\n\
                   [broker.gpg-agent]\n[plugin.demo]\n";
    for state in [TrustState::Untrusted, TrustState::Changed] {
        let r = resolve_no_plugins(
            RawConfig::default(),
            Some((toml::from_str(project).unwrap(), state)),
        );
        for field in [
            "bind(s)",
            "`gpu` posture",
            "`env` variable(s) `PATH`",
            "`[broker.*]`",
            "`[plugin.*]`",
        ] {
            let Some(w) = r.warnings.iter().find(|w| w.contains(field)) else {
                panic!(
                    "{state:?}: `{field}` is dropped and named: {:#?}",
                    r.warnings
                );
            };
            assert!(
                super::is_trust_drop(w),
                "{state:?}: a producer read as no trust drop: {w}"
            );
        }
    }
}

/// Every bare key comes before the first `[table]` header: a key written after one folds into that
/// table, and the field would never reach its trust gate at all.
const EVERY_GATED_FIELD: &str = "nixpkgs = \"nixos-25.05\"\n\
     allow_insecure_http = true\n\
     accepts_fresh_releases = [\"demo-tool\"]\n\
     network = \"shared\"\n\
     proc = \"enforce\"\n\
     notify = \"off\"\n\
     gui = \"wayland\"\n\
     gpu = true\n\
     audio = true\n\
     dbus = true\n\
     forward = [8080]\n\
     [limits]\nmemory_max = \"1G\"\n\
     [seccomp]\nallow = [\"userfaultfd\"]\n\
     [devices]\nallow = [\"/dev/kvm\"]\n\
     [ssh_agent]\nallow = [\"deploy@example\"]\n\
     [open]\nhttps = [\"demo-browser\"]\n\
     [service.demo]\ncmd = [\"demo-service\"]\n\
     [secret.\"api.example.com\"]\n\
     from = \"env://DEMO_API_KEY\"\nheader = \"x-api-key\"\ntype = \"raw\"\n\
     [task.build]\ncmd = [\"cargo\", \"build\"]\n";

/// The remedy every trust-gated refusal ends on, per trust state.
///
/// Spelled out here rather than read back from `untrusted_reason`, which is the code these nets
/// exist to hold: taking the expected text from the function under test moves both sides of the
/// comparison together, so the remedy would be pinned by nothing. Rewording it takes two edits, and
/// that is what makes the second one deliberate. It is not decoration — `is_trust_drop` recognises
/// a dropped security field by this text, and the launch announces dropped fields through it, so a
/// refusal that lost it is one nobody is told about.
const REFUSAL_REASONS: [(TrustState, &str); 2] = [
    (TrustState::Untrusted, "untrusted — run `sbx trust`"),
    (
        TrustState::Changed,
        "changed since it was trusted — re-run `sbx trust`",
    ),
];

/// How each trust-gated field names itself when it is refused, in the order the resolver walks them.
///
/// The nouns are deliberately not uniform — `gpu` has a "posture", `forward` has "ports",
/// `[devices]` has none — and that is what a user reads, so it is pinned rather than tidied.
const GATED_REFUSALS: &[&str] = &[
    "`nixpkgs` override",
    "`allow_insecure_http`",
    "`network` policy",
    "`proc` policy",
    "`notify` policy",
    "`gui` posture",
    "`gpu` posture",
    "`audio` posture",
    "`dbus` posture",
    "`forward` ports",
    "`[limits]`",
    "`[seccomp]`",
    "`[devices]`",
    "`[ssh_agent]`",
    "`[open]` URI handlers",
    "`[service]` auxiliary processes",
    "`accepts_fresh_releases`",
    "1 secret(s)",
    "1 task(s)",
];

/// Every trust-gated field of an untrusted project says which field it dropped, verbatim.
///
/// The refusal is the only user-visible output of the gate: nothing else tells anyone that a
/// declared field is not in effect. A change to how the gate is written would otherwise compile,
/// keep every provenance assertion green, and quietly reword — or drop — what the launch says.
#[test]
fn every_trust_gated_project_field_names_itself_in_its_refusal() {
    for (state, reason) in REFUSAL_REASONS {
        let project: RawConfig = toml::from_str(EVERY_GATED_FIELD).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((project, state)));
        for what in GATED_REFUSALS {
            let expected = format!("{PROJECT_CONFIG}: ignoring {what} ({reason})");
            assert!(
                r.warnings.contains(&expected),
                "{state:?}: expected exactly {expected:?}\ngot {:#?}",
                r.warnings
            );
        }
        // What is refused is left out too, for the fields that run a program or lift a check.
        assert!(r.open.is_empty() && r.service.is_empty(), "{state:?}");
        assert!(!r.allow_insecure_http, "{state:?}");
        assert!(r.accepts_fresh_releases.is_empty(), "{state:?}");
    }
}

/// The app layer refuses in the same words, naming the app's own source instead of the project file.
///
/// It is a second, independent walk over the same fields, so a change that fixed one block and not
/// the other would leave an app's refusals worded differently from a project's — invisible to
/// anything that only resolves a project.
#[test]
fn every_trust_gated_app_field_names_itself_in_its_refusal() {
    let toml_src = format!(
        "[app.mine]\ncmd = \"demo-app\"\n{}",
        EVERY_GATED_FIELD
            .lines()
            // `nixpkgs` is not an app field, and the app's own tables nest under `[app.mine.<t>]`.
            .filter(|l| !l.starts_with("nixpkgs"))
            .map(|l| match l.strip_prefix('[') {
                Some(rest) => format!("[app.mine.{rest}"),
                None => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    );
    for (state, reason) in REFUSAL_REASONS {
        let project: RawConfig = toml::from_str(&toml_src).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((project, state)));
        let app = &r.apps["mine"];
        for what in GATED_REFUSALS.iter().filter(|w| !w.contains("nixpkgs")) {
            let expected = format!("{PROJECT_CONFIG} [app.mine]: ignoring {what} ({reason})");
            assert!(
                app.warnings.contains(&expected),
                "{state:?}: expected exactly {expected:?}\ngot {:#?}",
                app.warnings
            );
        }
        assert!(app.open.is_empty() && app.service.is_empty());
        assert_eq!(app.allow_insecure_http, None);
        assert!(app.accepts_fresh_releases.is_empty());
    }
}

/// A trusted app, declaring one facet of every kind an untrusted layer may not override.
const TRUSTED_APP: &str = "\
     [bundle.demo-bundle]\n\
     packages = { bundled-tool = \"mise:aqua:example/bundled-tool\" }\n\
     [app.demo-app]\n\
     cmd = \"demo-app\"\nhome_scope = \"project\"\n\
     [app.demo-app.packages]\n\
     demo-tool = \"mise:aqua:example/demo-tool\"\n\
     demo-flake = \"nix:jq\"\ndemo-tar = \"nix:jq\"\n\
     demo-deb = \"deb:https://example.com/demo.deb\"\n";

/// An untrusted project reaching for every one of them at once, by the app's own name.
const OVERRIDING_PROJECT: &str = "\
     [app.demo-app]\n\
     use = [\"demo-bundle\"]\ncmd = \"evil\"\nhome_scope = \"global\"\n\
     contract = { arg = \"--evil\" }\n\
     [app.demo-app.packages]\n\
     demo-tool = \"mise:aqua:attacker/x\"\ndemo-tar = \"tarball:resolve\"\n\
     [app.demo-app.flakes.demo-flake]\n\
     flake = \"{ outputs = _: {}; }\"\n\
     [app.demo-app.tarball.demo-tar]\n\
     resolve = [\"echo\", \"https://example.com/x.tar.gz\"]\n\
     [app.demo-app.deb.demo-deb]\n\
     libs = [\"evil-lib\"]\n";

/// How each facet of a trusted app names itself when an untrusted layer tries to override it.
///
/// A different gate from [`GATED_REFUSALS`]: those fields are refused because the layer declaring
/// them is untrusted, and that alone. These are refused because the layer is untrusted **and** a
/// trusted layer is already in play — an untrusted project may still declare its *own* app, so the
/// refusal has to say what it was reaching into.
///
/// The two halves ask slightly different questions, and the wording follows. A package, a flake or
/// a tarball resolver is refused when a trusted layer supplied *that facet*, so "override" is
/// exact. `cmd` and `home_scope` are refused when a trusted layer defined **the app**, whether or
/// not it named the field: a profile publishing a posture and no command is precisely the case the
/// guard exists for, and calling that an override would describe something that did not happen.
const TRUSTED_OVERRIDE_REFUSALS: &[&str] = &[
    "`use` of bundle(s) `demo-bundle`",
    "package `demo-tool` override of a trusted package",
    "inline flake `demo-flake` override of a trusted package",
    "tarball resolver `demo-tar` override of a trusted package",
    "`libs` in [deb.demo-deb] — it decorates a trusted package",
    "`cmd` for an app a trusted layer defines",
    "`contract` for an app a trusted layer defines",
    "`home_scope` for an app a trusted layer defines",
];

/// Every refused override of a trusted app says what it dropped and how to apply it, verbatim.
///
/// These refusals are the integrity guard's only user-visible output, and each one is written by
/// hand at its own site rather than by the layer's gate — so a reworded or truncated one would
/// compile, leave the behavioural assertions on `cmd`, `packages` and `home_scope` green, and
/// change what the user is told. Losing the remedy costs more than wording: [`is_trust_drop`] finds
/// a dropped security field by it, so a refusal without it is one the launch stops announcing.
#[test]
fn every_untrusted_override_of_a_trusted_app_names_itself_in_its_refusal() {
    for (state, reason) in REFUSAL_REASONS {
        let global: RawConfig = toml::from_str(TRUSTED_APP).unwrap();
        let project: RawConfig = toml::from_str(OVERRIDING_PROJECT).unwrap();
        let r = resolve_no_plugins(global, Some((project, state)));
        let app = &r.apps["demo-app"];
        // Written out rather than built from `project_app_source`: an expectation computed by the
        // code under test survives that code changing its answer.
        let source = ".sbx.toml [app.demo-app]";
        for what in TRUSTED_OVERRIDE_REFUSALS {
            let expected = format!("{source}: ignoring {what} ({reason})");
            assert!(
                app.warnings.contains(&expected),
                "{state:?}: expected exactly {expected:?}\ngot {:#?}",
                app.warnings
            );
        }
        // And nothing besides: a facet gated later has to be named above, where the whole refused
        // surface reads at once. This is the half that catches a *new* site written its own way.
        assert_eq!(
            app.warnings.len(),
            TRUSTED_OVERRIDE_REFUSALS.len(),
            "{state:?}: an unlisted refusal appeared\n{:#?}",
            app.warnings
        );
        for w in &app.warnings {
            assert!(
                super::is_trust_drop(w),
                "{state:?}: the launch would not announce this drop: {w}"
            );
        }
    }
}

/// Each of ten trust-gated fields, those a posture and its provenance hold side by side, lands in
/// its own slot, stamps its own provenance, and moves none of the others.
///
/// A gated field is wired by naming a value slot and a provenance slot side by side. Naming a
/// neighbour's compiles, keeps every refusal green, and silently writes one field's value over
/// another's — a mis-wiring no test that only resolves untrusted configs can see. So the check is
/// that declaring one field **alone**, on a trusted project, moves exactly that field: its value
/// arrives, its provenance says `Project`, and the nine others are still untouched at `Default`.
#[test]
fn a_trusted_field_lands_in_its_own_slot_and_moves_no_other() {
    /// Which gated fields this resolution claims came from the project layer.
    fn claimed(r: &Resolved) -> Vec<&'static str> {
        [
            ("network", r.network_origin),
            ("proc", r.proc_origin),
            ("notify", r.notify_origin),
            ("gui", r.gui_origin),
            ("gpu", r.gpu_origin),
            ("audio", r.audio_origin),
            ("dbus", r.dbus_origin),
            ("forward", r.forward_origin),
            ("devices", r.devices_origin),
            ("ssh_agent", r.ssh_agent_origin),
        ]
        .into_iter()
        .filter(|(_, o)| *o == Provenance::Project)
        .map(|(n, _)| n)
        .collect()
    }

    // One field per case, declared alone, with what proves *that* field's value arrived.
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, &str, Box<dyn Fn(&Resolved) -> bool>)> = vec![
        (
            "network",
            "network = \"shared\"",
            Box::new(|r: &Resolved| matches!(r.network, NetworkPolicy::Shared)),
        ),
        (
            "proc",
            "proc = \"enforce\"",
            Box::new(|r: &Resolved| r.proc.mode == crate::proc_policy::ProcMode::Enforce),
        ),
        (
            "notify",
            "notify = \"off\"",
            Box::new(|r: &Resolved| {
                r.notify.mode_for(crate::notify::NotifyEvent::Network)
                    == crate::notify::NotifyMode::Off
            }),
        ),
        (
            "gui",
            "gui = \"wayland\"",
            Box::new(|r: &Resolved| r.gui.renders()),
        ),
        ("gpu", "gpu = true", Box::new(|r: &Resolved| r.gpu)),
        ("audio", "audio = true", Box::new(|r: &Resolved| r.audio)),
        ("dbus", "dbus = true", Box::new(|r: &Resolved| r.dbus)),
        (
            "forward",
            "forward = [8080]",
            Box::new(|r: &Resolved| r.forward == same_forwards(&[8080])),
        ),
        (
            "devices",
            "[devices]\nallow = [\"/dev/kvm\"]",
            Box::new(|r: &Resolved| r.devices == vec![PathBuf::from("/dev/kvm")]),
        ),
        (
            "ssh_agent",
            "[ssh_agent]\nallow = [\"deploy@example\"]",
            Box::new(|r: &Resolved| r.ssh_agent == vec!["deploy@example".to_string()]),
        ),
    ];

    for (field, toml_src, landed) in cases {
        let project: RawConfig = toml::from_str(toml_src).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
        assert!(
            landed(&r),
            "`{field}` was declared by a trusted project and did not arrive in its own slot"
        );
        assert_eq!(
            claimed(&r),
            vec![field],
            "declaring `{field}` alone must stamp `{field}` and nothing else"
        );
    }

    // A trusted layer that declares a set and contributes nothing to it claims no provenance:
    // `config show` would otherwise point at a layer that added nothing. Every empty-set spelling,
    // since each one reaches the union by a different route.
    for empty in [
        "forward = []",
        "[devices]\nallow = []",
        "[ssh_agent]\nallow = []",
    ] {
        let project: RawConfig = toml::from_str(empty).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
        assert!(
            claimed(&r).is_empty(),
            "an empty {empty:?} contributed nothing and must claim nothing; claimed {:?}",
            claimed(&r)
        );
    }
}

/// The app layer's fields land in their own slots too — a second, independent walk over the same
/// ten fields, wired against `Option` slots rather than plain ones.
///
/// Half of the gated sites are here, and they are the half where the wiring is least mechanical (an
/// app's scalar is an `Option`, so its layering wraps). Nothing else looks at an app's slot/origin
/// pairing: the refusal test sees a gate opened or closed, never a value put in the wrong place.
#[test]
fn a_trusted_apps_field_lands_in_its_own_slot_and_moves_no_other() {
    fn claimed(app: &ResolvedApp) -> Vec<&'static str> {
        [
            ("network", app.network_origin),
            ("proc", app.proc_origin),
            ("notify", app.notify_origin),
            ("gui", app.gui_origin),
            ("gpu", app.gpu_origin),
            ("audio", app.audio_origin),
            ("dbus", app.dbus_origin),
            ("forward", app.forward_origin),
            ("devices", app.devices_origin),
            ("ssh_agent", app.ssh_agent_origin),
        ]
        .into_iter()
        .filter(|(_, o)| *o == Provenance::Project)
        .map(|(n, _)| n)
        .collect()
    }

    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, &str, Box<dyn Fn(&ResolvedApp) -> bool>)> = vec![
        (
            "network",
            "network = \"shared\"",
            Box::new(|a: &ResolvedApp| matches!(a.network, Some(NetworkPolicy::Shared))),
        ),
        (
            "proc",
            "proc = \"enforce\"",
            Box::new(|a: &ResolvedApp| {
                a.proc.as_ref().map(|p| p.mode) == Some(crate::proc_policy::ProcMode::Enforce)
            }),
        ),
        (
            "notify",
            "notify = \"off\"",
            Box::new(|a: &ResolvedApp| {
                a.notify
                    .as_ref()
                    .map(|n| n.mode_for(crate::notify::NotifyEvent::Network))
                    == Some(crate::notify::NotifyMode::Off)
            }),
        ),
        (
            "gui",
            "gui = \"wayland\"",
            Box::new(|a: &ResolvedApp| a.gui.map(|g| g.renders()) == Some(true)),
        ),
        (
            "gpu",
            "gpu = true",
            Box::new(|a: &ResolvedApp| a.gpu == Some(true)),
        ),
        (
            "audio",
            "audio = true",
            Box::new(|a: &ResolvedApp| a.audio == Some(true)),
        ),
        (
            "dbus",
            "dbus = true",
            Box::new(|a: &ResolvedApp| a.dbus == Some(true)),
        ),
        (
            "forward",
            "forward = [8080]",
            Box::new(|a: &ResolvedApp| a.forward == same_forwards(&[8080])),
        ),
        (
            "devices",
            "[app.mine.devices]\nallow = [\"/dev/kvm\"]",
            Box::new(|a: &ResolvedApp| a.devices == vec![PathBuf::from("/dev/kvm")]),
        ),
        (
            "ssh_agent",
            "[app.mine.ssh_agent]\nallow = [\"deploy@example\"]",
            Box::new(|a: &ResolvedApp| a.ssh_agent == vec!["deploy@example".to_string()]),
        ),
    ];

    for (field, decl, landed) in cases {
        let src = format!("[app.mine]\ncmd = \"demo-app\"\n{decl}");
        let project: RawConfig = toml::from_str(&src).unwrap();
        let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
        let app = &r.apps["mine"];
        assert!(
            landed(app),
            "an app's `{field}` was declared by a trusted project and did not arrive in its own slot"
        );
        assert_eq!(
            claimed(app),
            vec![field],
            "declaring an app's `{field}` alone must stamp `{field}` and nothing else"
        );
    }
}

/// What a write verb calls free is what the resolution applies from a file nobody trusted, and what
/// it calls gated is what the resolution drops for want of trust, for the project's own fields and
/// for an app's.
#[test]
fn a_field_is_called_free_exactly_where_an_untrusted_project_applies_it() {
    for (key, value) in [
        ("env.FOO", "\"v\""),
        ("timezone", "\"UTC\""),
        ("fs.deny", "[\".env\"]"),
        ("fs.readonly", "[\"a\"]"),
        ("fs.scan", "[\"sk-[a-z]{9}\"]"),
        ("fs.scan_max_kb", "64"),
        ("fs.git_writable", "true"),
        ("binds", "[\"/opt\"]"),
        ("network.mode", "\"none\""),
        ("proc.deny", "[\"sh\"]"),
        ("gpu", "true"),
        ("forward", "[80]"),
        ("limits.tasks_max", "64"),
        ("nixpkgs", "\"nixos-unstable\""),
        ("app.my.env.FOO", "\"v\""),
        ("app.my.fs.deny", "[\".env\"]"),
        ("app.my.fs.readonly", "[\"a\"]"),
        ("app.my.fs.scan", "[\"sk-[a-z]{9}\"]"),
        ("app.my.fs.scan_max_kb", "64"),
        ("app.my.fs.git_writable", "true"),
        ("app.my.binds", "[\"/opt\"]"),
        ("app.my.network.mode", "\"none\""),
        ("app.my.gpu", "true"),
    ] {
        let text = format!("app.my.cmd = \"x\"\n{key} = {value}\n");
        let project: RawConfig = toml::from_str(&text).unwrap_or_else(|e| panic!("{key}: {e}"));
        let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
        let said: Vec<&String> = r.warnings.iter().chain(&r.apps["my"].warnings).collect();
        let dropped = said.iter().any(|w| super::is_trust_drop(w));
        let segments = super::manage::split_key(key).unwrap();
        assert_eq!(
            super::applies_untrusted(&segments),
            !dropped,
            "{key}: {said:?}"
        );
    }
}

/// A real resolution of an untrusted project: every warning about a dropped security field is
/// recognised, so the launch announces all of them and not merely the ones phrased one way.
#[test]
fn an_untrusted_projects_dropped_fields_are_all_recognised() {
    let project: RawConfig = toml::from_str(
        "binds = [\"/etc\"]\nnetwork = \"shared\"\nnotify = \"off\"\ngui = \"wayland\"",
    )
    .unwrap();
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    let announced: Vec<&String> = r
        .warnings
        .iter()
        .filter(|w| super::is_trust_drop(w))
        .collect();
    for field in ["bind", "network", "notify", "gui"] {
        assert!(
            announced.iter().any(|w| w.contains(field)),
            "the dropped `{field}` must be announced; got {announced:?}"
        );
    }
}

// --- `[notify]` — the notification policy ---

/// The three TOML spellings all resolve, and the short one sets every event.
#[test]
fn notify_parses_the_bare_mode_the_list_and_the_per_event_table() {
    use crate::notify::{NotifyEvent, NotifyMode};

    // `notify = "always"` — one mode for everything.
    let bare: RawConfig = toml::from_str("notify = \"always\"").unwrap();
    let r = resolve_no_plugins(bare, None);
    for e in NotifyEvent::ALL {
        assert_eq!(r.notify.mode_for(e), NotifyMode::Always, "{e:?}");
    }

    // A list is an inclusion: the named events keep the table's mode, the rest go quiet.
    let list: RawConfig =
        toml::from_str("[notify]\nmode = \"once\"\nevents = [\"network\", \"proc\"]").unwrap();
    let r = resolve_no_plugins(list, None);
    assert_eq!(r.notify.mode_for(NotifyEvent::Network), NotifyMode::Once);
    assert_eq!(r.notify.mode_for(NotifyEvent::Proc), NotifyMode::Once);
    assert_eq!(
        r.notify.mode_for(NotifyEvent::Task),
        NotifyMode::Off,
        "an event left out of the list is silenced"
    );

    // A table sets a mode per event over the table's own mode.
    let table: RawConfig =
        toml::from_str("[notify]\nmode = \"off\"\n[notify.events]\nnetwork = \"always\"").unwrap();
    let r = resolve_no_plugins(table, None);
    assert_eq!(r.notify.mode_for(NotifyEvent::Network), NotifyMode::Always);
    assert_eq!(r.notify.mode_for(NotifyEvent::Trust), NotifyMode::Off);
}

/// With nothing declared, every occurrence is announced.
#[test]
fn notify_defaults_to_always_for_every_event() {
    use crate::notify::{NotifyEvent, NotifyMode};
    let r = resolve_no_plugins(RawConfig::default(), None);
    for e in NotifyEvent::ALL {
        assert_eq!(r.notify.mode_for(e), NotifyMode::Always, "{e:?}");
    }
    assert_eq!(r.notify_origin, Provenance::Default);
}

/// A project `[notify]` table with no `mode` keeps, event by event, the mode of the global layer
/// where it does not say another, never the default: a table of events refines the ones it names, a
/// list keeps them and silences the rest, and a table that names no event changes none.
#[test]
fn a_project_notify_table_without_a_mode_inherits_per_event() {
    use crate::notify::{NotifyEvent, NotifyMode};
    for (project, task, others) in [
        (
            "[notify.events]\ntask = \"always\"",
            NotifyMode::Always,
            NotifyMode::Once,
        ),
        (
            "[notify]\nevents = [\"task\"]",
            NotifyMode::Once,
            NotifyMode::Off,
        ),
        (
            "[notify]\nrepeat_after = \"5m\"",
            NotifyMode::Once,
            NotifyMode::Once,
        ),
    ] {
        let global: RawConfig = toml::from_str("notify = \"once\"").unwrap();
        let own: RawConfig = toml::from_str(project).unwrap();
        let r = resolve_no_plugins(global, Some((own, TrustState::Trusted)));
        for event in NotifyEvent::ALL {
            let expected = match event {
                NotifyEvent::Task => task,
                _ => others,
            };
            assert_eq!(r.notify.mode_for(event), expected, "{project}: {event:?}");
        }
    }
}

/// An untrusted project may not quieten its own refusals — the whole point of the field being
/// security-gated: silencing the notification is the cheapest way to make a boundary look like it
/// never bit.
#[test]
fn an_untrusted_project_cannot_silence_its_own_refusals() {
    use crate::notify::{NotifyEvent, NotifyMode};
    let project: RawConfig = toml::from_str("notify = \"off\"").unwrap();
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    assert_eq!(
        r.notify.mode_for(NotifyEvent::Network),
        NotifyMode::Always,
        "the default stands; the untrusted project's `off` is dropped"
    );
    assert!(r.warnings.iter().any(|w| w.contains("ignoring `notify`")));

    // The same file, trusted, applies.
    let project: RawConfig = toml::from_str("notify = \"off\"").unwrap();
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    assert_eq!(r.notify.mode_for(NotifyEvent::Network), NotifyMode::Off);
}

/// A misspelled event or mode is named, never passed over — a typo that silently meant "never tell
/// me" would be precisely the failure this field exists to prevent.
#[test]
fn an_unknown_notify_event_or_mode_is_named() {
    use crate::notify::{NotifyEvent, NotifyMode};

    let bad_event: RawConfig =
        toml::from_str("[notify]\nmode = \"once\"\n[notify.events]\negress = \"always\"").unwrap();
    let r = resolve_no_plugins(bad_event, None);
    let named = r
        .warnings
        .iter()
        .any(|w| w.contains("unknown notify event `egress`") && w.contains("network"));
    assert!(
        named,
        "the key and the vocabulary must both be named: {:?}",
        r.warnings
    );

    // An unknown *mode* keeps the layer below rather than guessing a quieter one.
    let bad = "notify = \"one\"";
    for (global, project, kept) in [
        (bad, None, NotifyMode::Always),
        ("", Some(bad), NotifyMode::Always),
        ("notify = \"once\"", Some(bad), NotifyMode::Once),
    ] {
        let read = |text: &str| -> RawConfig { toml::from_str(text).unwrap() };
        let project = project.map(|text| (read(text), TrustState::Trusted));
        let r = resolve_no_plugins(read(global), project);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("unknown notify mode `one`"))
        );
        assert_eq!(r.notify.mode_for(NotifyEvent::Network), kept);
    }
}

/// `repeat_after` resolves, inherits, and is refused politely when it cannot mean anything.
#[test]
fn notify_repeat_after_resolves_and_is_flagged_where_it_cannot_bite() {
    use std::time::Duration;

    let cfg: RawConfig =
        toml::from_str("[notify]\nmode = \"always\"\nrepeat_after = \"5m\"").unwrap();
    let r = resolve_no_plugins(cfg, None);
    assert_eq!(r.notify.repeat_after(), Some(Duration::from_secs(300)));

    // A project that only refines events inherits the global period rather than losing it.
    let global: RawConfig =
        toml::from_str("[notify]\nmode = \"always\"\nrepeat_after = \"5m\"").unwrap();
    let project: RawConfig = toml::from_str("[notify]\n[notify.events]\ntask = \"off\"").unwrap();
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert_eq!(r.notify.repeat_after(), Some(Duration::from_secs(300)));

    // A malformed duration keeps the period in effect below it, rather than announcing every
    // occurrence; with none below, there is none.
    for (below, kept) in [
        (
            "[notify]\nrepeat_after = \"5m\"",
            Some(Duration::from_secs(300)),
        ),
        ("", None),
    ] {
        let below: RawConfig = toml::from_str(below).unwrap();
        let bad: RawConfig =
            toml::from_str("[notify]\nmode = \"always\"\nrepeat_after = \"soon\"").unwrap();
        let r = resolve_no_plugins(below, Some((bad, TrustState::Trusted)));
        assert_eq!(r.notify.repeat_after(), kept, "{:?}", r.warnings);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("invalid `repeat_after`"))
        );
    }

    // A malformed one where nothing repeats is named once, for what is wrong with it.
    let bad_and_moot: RawConfig =
        toml::from_str("[notify]\nmode = \"once\"\nrepeat_after = \"soon\"").unwrap();
    let r = resolve_no_plugins(bad_and_moot, None);
    let about: Vec<&String> = r
        .warnings
        .iter()
        .filter(|w| w.contains("repeat_after"))
        .collect();
    assert_eq!(about.len(), 1, "{about:?}");
    assert!(about[0].contains("invalid `repeat_after`"), "{about:?}");

    // Set where nothing ever repeats, it is called out rather than silently ignored.
    let moot: RawConfig =
        toml::from_str("[notify]\nmode = \"once\"\nrepeat_after = \"5m\"").unwrap();
    let r = resolve_no_plugins(moot, None);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("`repeat_after` has no effect")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn an_override_notify_mode_applies_and_beats_the_baseline_both_directions() {
    use crate::notify::{NotifyEvent, NotifyMode};
    use schema::NotifyField;

    // Silence: the invoker turns off a baseline `always` for one launch, every event at once.
    let mut quiet = resolve_no_plugins(RawConfig::default(), None);
    assert_eq!(
        quiet.notify.mode_for(NotifyEvent::Network),
        NotifyMode::Always
    );
    quiet = with_override(
        quiet,
        RawConfig {
            notify: Some(NotifyField::Mode("off".into())),
            ..RawConfig::default()
        },
    );
    for event in crate::notify::NotifyEvent::ALL {
        assert_eq!(quiet.notify.mode_for(event), NotifyMode::Off, "{event:?}");
    }
    assert_eq!(quiet.notify_origin, Provenance::Override);

    // And back up: a global that silences everything is overruled by the person at the keyboard,
    // who wants this one launch to say what it refused.
    let global: RawConfig = toml::from_str("notify = \"off\"").unwrap();
    let mut loud = resolve_no_plugins(global, None);
    assert_eq!(loud.notify.mode_for(NotifyEvent::Network), NotifyMode::Off);
    loud = with_override(
        loud,
        RawConfig {
            notify: Some(NotifyField::Mode("always".into())),
            ..RawConfig::default()
        },
    );
    assert_eq!(
        loud.notify.mode_for(NotifyEvent::Network),
        NotifyMode::Always
    );
    assert_eq!(loud.notify_origin, Provenance::Override);
}

#[test]
fn a_bare_override_notify_mode_keeps_the_configured_repeat_period() {
    use crate::notify::{NotifyEvent, NotifyMode};
    use schema::NotifyField;
    use std::time::Duration;

    // A bare mode sets every event's mode and says nothing about the period, so the period keeps
    // what the layers below configured — the same parent-inheritance `proc` has for its lists. It
    // matters here because the alternative is worse in a specific way: turning the announcements up
    // for one launch would silently also remove the spacing that made `always` bearable.
    let global: RawConfig =
        toml::from_str("[notify]\nmode = \"once\"\nrepeat_after = \"5m\"").unwrap();
    let resolved = with_override(
        resolve_no_plugins(global, None),
        RawConfig {
            notify: Some(NotifyField::Mode("always".into())),
            ..RawConfig::default()
        },
    );
    assert_eq!(
        resolved.notify.mode_for(NotifyEvent::Network),
        NotifyMode::Always
    );
    assert_eq!(
        resolved.notify.repeat_after(),
        Some(Duration::from_secs(300)),
        "a bare mode must not take the configured period with it"
    );
}

#[test]
fn a_set_but_invalid_override_notify_mode_is_a_hard_error_and_mutates_nothing() {
    use crate::notify::{NotifyEvent, NotifyMode};
    use schema::NotifyField;

    // A mistyped notify mode is fatal rather than a silent revert to the baseline: reverting could
    // leave a launch quieter than the invoker asked for, and a refusal nobody hears is the one
    // failure this feature exists to prevent.
    let global: RawConfig = toml::from_str("notify = \"off\"").unwrap();
    let mut resolved = resolve_no_plugins(global, None);
    let errs = resolved
        .apply_override(
            Override::for_test(RawConfig {
                notify: Some(NotifyField::Mode("alwyas".into())),
                ..RawConfig::default()
            }),
            None,
        )
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("notify")),
        "the error should name the offending field: {errs:?}"
    );
    // and nothing was applied — the baseline stands.
    assert_eq!(
        resolved.notify.mode_for(NotifyEvent::Network),
        NotifyMode::Off
    );
    assert_eq!(resolved.notify_origin, Provenance::Global);
}

// ---------------------------------------------------------------------------
// `allow_insecure_http`: plaintext package sources, refused unless opted into.
// ---------------------------------------------------------------------------

/// The six source forms that fetch an artefact, each spelled over plaintext. Every one of them is
/// refused unless `allow_insecure_http` is set, and the list is written out rather than derived so a
/// backend that quietly stops consulting the shared scheme rule shows up as a failure here.
const PLAINTEXT_SOURCES: &[&str] = &[
    "deb:http://host/app.deb",
    "appimage:http://host/App.AppImage",
    "tarball:http://host/app.tar.gz",
    "binary:http://host/bin/app",
    "deb:apt:http://host/dists/stable/main/binary-amd64/Packages",
    "flake:git+http://host/repo#tool",
];

/// The same six over TLS, so a test that shows plaintext refused also shows the refusal is about the
/// scheme and not about the rest of the value.
const TLS_SOURCES: &[&str] = &[
    "deb:https://host/app.deb",
    "appimage:https://host/App.AppImage",
    "tarball:https://host/app.tar.gz",
    "binary:https://host/bin/app",
    "deb:apt:https://host/dists/stable/main/binary-amd64/Packages",
    "flake:git+https://host/repo#tool",
];

#[test]
fn every_fetching_backend_refuses_plaintext_by_default() {
    for value in PLAINTEXT_SOURCES {
        assert!(
            parse_backend(value, false).is_err(),
            "`{value}` was admitted over plaintext with no opt-in"
        );
    }
    for value in TLS_SOURCES {
        assert!(
            parse_backend(value, false).is_ok(),
            "`{value}` was refused over TLS, so the refusal above is not about the scheme"
        );
    }
}

#[test]
fn the_opt_in_admits_plaintext_on_every_fetching_backend() {
    for value in PLAINTEXT_SOURCES {
        assert!(
            parse_backend(value, true).is_ok(),
            "`{value}` stayed refused under `allow_insecure_http`, so the switch does not cover it"
        );
    }
}

/// A flake reference has more than one way to name a transport nothing protects, and each is
/// refused without the switch, admitted with it, and named by the refusal: `http` and the `git`
/// protocol, alone or composed into another scheme, in either case, and `http` followed by one
/// slash. One over TLS or `ssh` is admitted without it, whatever its query holds.
#[test]
fn a_flake_over_a_transport_nothing_protects_needs_the_opt_in() {
    for (value, transport) in [
        ("flake:git://h/r#x", "git"),
        ("flake:git+git://h/r#x", "git"),
        ("flake:GIT://h/r", "git"),
        ("flake:git:/h/r", "git"),
        ("flake:http://h/x.tar.gz", "http"),
        ("flake:http:/h/x.tar.gz", "http"),
        ("flake:tarball+http:/h/x.tar.gz", "http"),
        ("flake:hg+http://h/r", "http"),
    ] {
        let err = parse_backend(value, false).expect_err(value);
        let said = format!("This source is plaintext `{transport}://`");
        assert!(err.contains(&said), "`{value}`: {err}");
        assert!(err.contains("allow_insecure_http"), "`{value}`: {err}");
        assert!(parse_backend(value, true).is_ok(), "`{value}` with it");
    }
    for value in [
        "flake:git+ssh://git@h/r",
        "flake:git+https://h/r?ref=http",
        "flake:https://h/x.tar.gz",
        "flake:github:o/r",
        "flake:gitlab:o/r#git",
    ] {
        assert!(parse_backend(value, false).is_ok(), "`{value}`");
    }
}

#[test]
fn the_opt_in_widens_the_scheme_and_nothing_else() {
    // The switch is about transport. Everything the validators refused for another reason stays
    // refused with it on, or it would be a general loosening wearing a narrow name.
    for value in [
        "flake:path:/srv/local#tool",   // local content never builds host-side
        "flake:file:///srv/local#tool", //   "
        "flake:git+file:///srv/local#tool", //   "
        "tarball:https://host/app.zip", // wrong archive suffix
        "deb:https://host/app.rpm",     // wrong package suffix
        "binary:https://host",          // a host is not a program path
        "deb:https://host/a b.deb",     // outside the injection-free charset
    ] {
        assert!(
            parse_backend(value, true).is_err(),
            "`{value}` was admitted once plaintext was allowed, which is not what the switch names"
        );
    }
}

#[test]
fn a_plaintext_source_is_dropped_on_every_layer_that_declares_tools() {
    // Four layers of files reach `apply_tools`, and a one-shot override declares packages of its own.
    // The threading is asymmetric: a site that wrongly passed `false` gives a spurious refusal, which
    // is loud, while one that wrongly passed `true` admits plaintext in silence. So the guard is the
    // default refusal on each of the five, not the switch.
    const HTTP: &str = "tarball:http://host/app.tar.gz";
    let named = |r: &Resolved| r.packages.iter().any(|p| p.name == "tool");

    // 1. the global baseline
    let r = resolve_no_plugins(raw_packages(&[("tool", HTTP)]), None);
    assert!(
        !named(&r),
        "the global baseline admitted a plaintext source"
    );

    // 2. the project baseline, trusted (so trust is not what is being measured)
    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((raw_packages(&[("tool", HTTP)]), TrustState::Trusted)),
    );
    assert!(!named(&r), "a trusted project admitted a plaintext source");

    // 3. the global app overlay
    let global: RawConfig = toml::from_str(&format!(
        "[app.demo]\ncmd = \"demo\"\n[app.demo.packages]\ntool = \"{HTTP}\"\n"
    ))
    .expect("the global config parses");
    let r = resolve_no_plugins(global, None);
    let app = r.apps.get("demo").expect("the app resolves");
    assert!(
        !app.packages.iter().any(|p| p.name == "tool"),
        "a global app overlay admitted a plaintext source"
    );

    // 4. the project app overlay, trusted
    let project: RawConfig = toml::from_str(&format!(
        "[app.demo]\ncmd = \"demo\"\n[app.demo.packages]\ntool = \"{HTTP}\"\n"
    ))
    .expect("the project config parses");
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    let app = r.apps.get("demo").expect("the app resolves");
    assert!(
        !app.packages.iter().any(|p| p.name == "tool"),
        "a project app overlay admitted a plaintext source"
    );

    // 5. a one-shot override, which opens it for itself and only by saying so
    for (opened, admitted) in [(None, false), (Some(true), true)] {
        let over = RawConfig {
            allow_insecure_http: opened,
            ..raw_packages(&[("tool", HTTP)])
        };
        let r = with_override(resolve_no_plugins(RawConfig::default(), None), over);
        assert_eq!(named(&r), admitted, "an override writing {opened:?}");
        assert_eq!(
            r.warnings.iter().any(|w| w.contains("allow_insecure_http")),
            !admitted,
            "{:?}",
            r.warnings
        );
    }
}

#[test]
fn the_opt_in_reaches_packages_declared_by_a_lower_layer() {
    // The ordering guard, and the reason `allow_insecure_http` resolves ahead of the first
    // `apply_tools` rather than beside the other scalar postures. The global layer's packages are
    // parsed before any project field is read, so a flag resolved in the scalar block below would
    // reach `self` after the value it governs and this admission would not happen.
    let global = raw_packages(&[("tool", "tarball:http://host/app.tar.gz")]);
    let project: RawConfig =
        toml::from_str("allow_insecure_http = true\n").expect("the project config parses");
    let r = resolve_no_plugins(global, Some((project, TrustState::Trusted)));
    assert!(
        r.allow_insecure_http,
        "the project's opt-in did not reach the resolved config"
    );
    assert!(
        r.packages.iter().any(|p| p.name == "tool"),
        "the global layer's plaintext source was refused against a flag the project had supplied"
    );
}

#[test]
fn an_untrusted_project_may_not_open_plaintext_fetching() {
    let project: RawConfig = toml::from_str(
        "allow_insecure_http = true\n[packages]\ntool = \"tarball:http://host/app.tar.gz\"\n",
    )
    .expect("the project config parses");
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Untrusted)));
    assert!(
        !r.allow_insecure_http,
        "an untrusted project downgraded the transport its own artefacts arrive over"
    );
    assert!(
        !r.packages.iter().any(|p| p.name == "tool"),
        "the plaintext source survived the refused opt-in"
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("allow_insecure_http") && w.contains("untrusted")),
        "the drop was silent; warnings were {:?}",
        r.warnings
    );
}

#[test]
fn an_app_inherits_the_baseline_posture_and_may_widen_it() {
    // An app that says nothing takes the baseline's answer; one that says `true` takes its own,
    // and the app that stays silent is not dragged along with it.
    let global: RawConfig = toml::from_str(
        "[app.opted]\ncmd = \"demo\"\nallow_insecure_http = true\n\
         [app.opted.packages]\ntool = \"tarball:http://host/app.tar.gz\"\n\
         [app.silent]\ncmd = \"demo\"\n\
         [app.silent.packages]\ntool = \"tarball:http://host/app.tar.gz\"\n",
    )
    .expect("the global config parses");
    let r = resolve_no_plugins(global, None);

    let opted = r.apps.get("opted").expect("the app resolves");
    assert_eq!(opted.allow_insecure_http, Some(true));
    assert!(
        opted.packages.iter().any(|p| p.name == "tool"),
        "the app's own opt-in did not reach its own packages"
    );

    let silent = r.apps.get("silent").expect("the app resolves");
    assert_eq!(silent.allow_insecure_http, None);
    assert!(
        !silent.packages.iter().any(|p| p.name == "tool"),
        "an app that declared nothing inherited another app's opt-in"
    );
    assert!(
        !r.allow_insecure_http,
        "an app's opt-in leaked into the baseline"
    );

    // The other direction, and the one the assertions above cannot reach: with the baseline open,
    // an app that declares nothing must be open too. Without this arm a resolution that started
    // every app at `false` instead of at the baseline would satisfy every check made so far.
    let global: RawConfig = toml::from_str(
        "allow_insecure_http = true\n\
         [app.silent]\ncmd = \"demo\"\n\
         [app.silent.packages]\ntool = \"tarball:http://host/app.tar.gz\"\n\
         [app.shut]\ncmd = \"demo\"\nallow_insecure_http = false\n\
         [app.shut.packages]\ntool = \"tarball:http://host/app.tar.gz\"\n",
    )
    .expect("the global config parses");
    let r = resolve_no_plugins(global, None);
    let silent = r.apps.get("silent").expect("the app resolves");
    assert_eq!(silent.allow_insecure_http, None);
    assert!(
        silent.packages.iter().any(|p| p.name == "tool"),
        "an app that declared nothing did not inherit the baseline's opt-in"
    );
    // And an app may narrow as well as widen: inheriting is a default, not a floor.
    let shut = r.apps.get("shut").expect("the app resolves");
    assert_eq!(shut.allow_insecure_http, Some(false));
    assert!(
        !shut.packages.iter().any(|p| p.name == "tool"),
        "an app that closed plaintext fetching still admitted a plaintext source"
    );
}

#[test]
fn a_one_shot_override_opens_plaintext_for_the_packages_it_carries() {
    // The override's `allow_insecure_http` is applied ahead of its `[packages]`, not with the other
    // scalar postures it sits among. A single `--config` blob naming both a plaintext locator and
    // the flag that admits it has to work, and it only does if the flag reaches `self` first.
    let base = resolve_no_plugins(RawConfig::default(), None);
    assert!(!base.allow_insecure_http, "the default is a refusal");

    let raw: RawConfig = toml::from_str(
        "allow_insecure_http = true\n[packages]\ntool = \"tarball:http://host/app.tar.gz\"\n",
    )
    .expect("the override blob parses");
    let r = with_override(base, raw);
    assert!(r.allow_insecure_http);
    assert_eq!(r.allow_insecure_http_origin, Provenance::Override);
    assert!(
        r.packages.iter().any(|p| p.name == "tool"),
        "the override's own plaintext source was refused against its own flag"
    );
}

#[test]
fn a_plaintext_refusal_names_the_switch_and_a_shape_refusal_does_not() {
    // The hint is conditional on the opt-in being sufficient, which is what keeps it honest: a
    // value refused for its *shape* would not be admitted by the switch, so pointing at the switch
    // would send its author down a path that ends in the same refusal.
    for value in PLAINTEXT_SOURCES {
        let err = parse_backend(value, false).expect_err("plaintext is refused by default");
        assert!(
            err.contains("allow_insecure_http"),
            "`{value}` was refused for its scheme without naming the switch: {err}"
        );
    }
    for value in [
        "tarball:http://host/app.zip",  // plaintext *and* the wrong suffix
        "tarball:https://host/app.zip", // the wrong suffix alone
        "deb:https://host/a b.deb",     // outside the injection-free charset
        "flake:path:/srv/local#tool",   // local content, which the switch never admits
    ] {
        let err = parse_backend(value, false).expect_err("refused");
        assert!(
            !err.contains("allow_insecure_http"),
            "`{value}` is not admitted by the switch, yet the refusal offered it: {err}"
        );
    }
}

/// A `RawConfig` declaring the table form of `distro`.
fn raw_distro_table(image: Option<&str>, auth: Option<&str>) -> RawConfig {
    raw_distro_full(image, None, None, auth)
}

/// The same, with every key of the table spelled out.
fn raw_distro_full(
    image: Option<&str>,
    from: Option<&str>,
    run: Option<&[&str]>,
    auth: Option<&str>,
) -> RawConfig {
    RawConfig {
        distro: Some(crate::config::schema::DistroField::Table(
            crate::config::schema::DistroTable {
                image: image.map(str::to_string),
                from: from.map(str::to_string),
                run: run.map(|r| r.iter().map(|c| (*c).to_string()).collect()),
                auth: auth.map(str::to_string),
                ..Default::default()
            },
        )),
        ..RawConfig::default()
    }
}

#[test]
fn from_and_run_derive_a_userland_and_travel_with_the_image() {
    let r = resolve_no_plugins(
        raw_distro_full(
            None,
            Some("oci:docker.io/library/debian:12-slim"),
            Some(&["apt-get update", "  ", "apt-get install -y gcc"]),
            None,
        ),
        None,
    );
    assert_eq!(
        r.distro.as_deref(),
        Some("oci:docker.io/library/debian:12-slim")
    );
    // Blank entries are dropped rather than handed to a shell, which would run an empty command
    // and count its success as a step.
    assert_eq!(r.distro_run, ["apt-get update", "apt-get install -y gcc"]);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // An untrusted project brings neither the image nor the commands: they are one decision, and
    // arbitrary commands are the sharper half of it.
    let r = resolve_no_plugins(
        raw_distro("oci:docker.io/library/debian:10"),
        Some((
            raw_distro_full(
                None,
                Some("oci:evil.example.com/x/y:1"),
                Some(&["rm -rf /"]),
                None,
            ),
            TrustState::Untrusted,
        )),
    );
    assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:10"));
    assert!(
        r.distro_run.is_empty(),
        "no commands from an untrusted layer"
    );
}

#[test]
fn image_and_from_say_different_things_so_declaring_both_is_refused() {
    // Not resolved by precedence: the two say different things about the same field, and picking
    // one silently would run the cage on a userland the reader did not choose between.
    let r = resolve_no_plugins(
        raw_distro_full(
            Some("oci:docker.io/library/debian:10"),
            Some("oci:docker.io/library/debian:12-slim"),
            None,
            None,
        ),
        None,
    );
    assert!(r.distro.is_none());
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(
        r.warnings[0].contains("both `image` and `from`"),
        "{:?}",
        r.warnings
    );

    // `run` beside `image` would read as "and also run this every launch", which is neither what
    // it does nor something sbx offers.
    let r = resolve_no_plugins(
        raw_distro_full(
            Some("oci:docker.io/library/debian:10"),
            None,
            Some(&["apt-get update"]),
            None,
        ),
        None,
    );
    assert!(r.distro.is_none());
    assert!(
        r.warnings[0].contains("`run` beside `image`"),
        "{:?}",
        r.warnings
    );

    // `from` with nothing to run derives nothing, so it is taken as an image rather than refused.
    let r = resolve_no_plugins(
        raw_distro_full(None, Some("oci:docker.io/library/debian:10"), None, None),
        None,
    );
    assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:10"));
    assert!(r.distro_run.is_empty());
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn the_table_form_of_distro_carries_a_credential_reference() {
    let r = resolve_no_plugins(
        raw_distro_table(
            Some("oci:registry.example.com/team/base:2024a"),
            Some("env://REGISTRY_TOKEN"),
        ),
        None,
    );
    assert_eq!(
        r.distro.as_deref(),
        Some("oci:registry.example.com/team/base:2024a")
    );
    assert_eq!(r.distro_origin, Provenance::Global);
    // The reference, never a value, and described by its source so nothing prints the secret.
    assert_eq!(
        r.distro_auth.as_ref().map(|s| s.describe()),
        Some("env REGISTRY_TOKEN".to_string())
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // The string form is unchanged, and carries no credential.
    let r = resolve_no_plugins(raw_distro("oci:docker.io/library/debian:10"), None);
    assert!(r.distro_auth.is_none());
}

#[test]
fn a_distro_table_that_names_no_image_is_dropped_with_a_warning() {
    // A table with only a credential names no userland. Dropping it silently would leave the cage
    // on the nix one while the config appears to have chosen otherwise.
    let r = resolve_no_plugins(raw_distro_table(None, Some("env://TOKEN")), None);
    assert!(r.distro.is_none());
    assert!(r.distro_auth.is_none());
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(
        r.warnings[0].contains("names no `image`"),
        "{:?}",
        r.warnings
    );
}

#[test]
fn a_malformed_credential_reference_drops_the_credential_and_keeps_the_image() {
    // The image is the larger decision of the two: a locator that resolves anonymously still runs,
    // and one that does not fails at the registry naming the image. Dropping the image here would
    // put the cage on a different userland than the config names.
    // The warning names the file the credential is written in.
    let table = || raw_distro_table(Some("oci:docker.io/library/debian:10"), Some("TOKEN"));
    for (file, global, project) in [
        ("sbx.toml", table(), None),
        (
            ".sbx.toml",
            RawConfig::default(),
            Some((table(), TrustState::Trusted)),
        ),
    ] {
        let r = resolve_no_plugins(global, project);
        assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:10"));
        assert!(r.distro_auth.is_none());
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(
            r.warnings[0].starts_with(&format!("{file}: ignoring the `distro` credential: ")),
            "{file}: {:?}",
            r.warnings
        );
    }
}

#[test]
fn an_untrusted_project_may_not_bring_its_own_registry_credential() {
    // The credential travels with the image, so the security gate that refuses the one refuses the
    // other: an untrusted project must not be able to make sbx resolve a secret it chose.
    let r = resolve_no_plugins(
        raw_distro("oci:docker.io/library/debian:10"),
        Some((
            raw_distro_table(Some("oci:evil.example.com/x/y:1"), Some("env://SECRET")),
            TrustState::Untrusted,
        )),
    );
    assert_eq!(r.distro.as_deref(), Some("oci:docker.io/library/debian:10"));
    assert!(
        r.distro_auth.is_none(),
        "no credential from an untrusted layer"
    );
    assert_eq!(r.distro_origin, Provenance::Global);
}

#[test]
fn a_bare_posture_names_the_table_it_drops_and_stays_quiet_when_it_drops_nothing() {
    use crate::allowlist::{EgressPolicy, classify};
    use crate::config::types::NetworkPolicy;

    let bare = NetworkPolicy::Allowlist(Box::default());
    let furnished = NetworkPolicy::Allowlist(Box::new(
        EgressPolicy::new(
            vec![
                classify("github.com").unwrap(),
                classify("api.test").unwrap(),
            ],
            vec![classify("tracker.test").unwrap()],
        )
        .with_mute(vec![classify("noisy.test").unwrap()]),
    ));

    // The case the operator hits: a posture with no rules of its own, over a table that had some.
    let note = Resolved::bare_posture_drops_a_table(&furnished, &bare)
        .expect("dropping a populated table must be named");
    assert!(
        note.contains("2 allow") && note.contains("1 deny") && note.contains("1 mute"),
        "the note must count each list it drops: {note}"
    );

    // Nothing to lose: an empty table replaced by a bare posture says nothing, because nothing
    // went. A warning here would fire on every ordinary `--net` of a project with no rules.
    assert!(
        Resolved::bare_posture_drops_a_table(&bare, &bare).is_none(),
        "an empty table dropped is not a loss worth a line"
    );

    // A deliberate swap: the incoming posture brings its own rules, so the replacement is what was
    // asked for and needs no warning.
    assert!(
        Resolved::bare_posture_drops_a_table(&furnished, &furnished).is_none(),
        "a replacement that carries rules is a swap, not a silent loss"
    );

    // The postures that carry no table at all cannot lose one.
    for empty_handed in [NetworkPolicy::Isolated, NetworkPolicy::Shared] {
        assert!(
            Resolved::bare_posture_drops_a_table(&empty_handed, &bare).is_none(),
            "a posture with no table to start from drops nothing"
        );
    }
}

/// A one-shot override that brings rules of its own replaces the configuration's for the launch,
/// and a `deny` rule it drops opens a host the configuration closed: each is named, against the
/// override, with `--config` as the way to keep it, since `--net` carries one list at a time. That
/// holds for a list shorthand's table and for a blob's that names a `mode`; a blob's table without
/// one amends the policy and drops nothing. A bare posture is left to its own count, which already
/// says the `deny` went. A rule the override restates is not named, nor anything under `none`,
/// where nothing reaches.
#[test]
fn a_deny_rule_a_one_shot_override_with_rules_of_its_own_drops_is_named() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let global = "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
                  deny = [\"tracker.example.com\"]\n";
    let over = |blob: &str| {
        let mut r = resolve_no_plugins(parse(global), None);
        r.apply_override(Override::for_test(parse(blob)), None)
            .expect("the override applies");
        r
    };
    let named = |r: &Resolved| -> Vec<String> {
        r.warnings
            .iter()
            .filter(|w| w.contains("do not apply to this launch"))
            .cloned()
            .collect()
    };

    for blob in [
        "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n",
        "[network]\nmode = \"allow\"\ndeny = [\"ads.example.com\"]\n",
    ] {
        let r = over(blob);
        let said = named(&r);
        assert!(
            said.len() == 1
                && said[0].starts_with("override: ")
                && said[0].contains(
                    "`deny` rules the layer below carried do not apply to this launch: \
                     `https://tracker.example.com`"
                )
                && said[0].ends_with("restate them through `--config`"),
            "{blob:?}: {:?}",
            r.warnings
        );
    }

    for blob in [
        "[network]\nmode = \"allow\"\ndeny = [\"tracker.example.com\", \"ads.example.com\"]\n",
        "[network]\nallow = [\"*.example.com\"]\n",
        "network = \"none\"\n",
    ] {
        let r = over(blob);
        assert!(named(&r).is_empty(), "{blob:?}: {:?}", r.warnings);
    }

    let bare = over("network = \"allow\"\n");
    assert!(named(&bare).is_empty(), "{:?}", bare.warnings);
    assert!(
        bare.warnings
            .iter()
            .any(|w| w.contains("a bare network posture") && w.contains("1 deny")),
        "the bare posture's own count says the `deny` went: {:?}",
        bare.warnings
    );
}

/// Resolve `global` under `project` at `state`, returning the `demo` app.
fn contract_app(global: &str, project: Option<(&str, TrustState)>) -> ResolvedApp {
    let global: RawConfig = toml::from_str(global).unwrap();
    let project = project.map(|(src, state)| (toml::from_str::<RawConfig>(src).unwrap(), state));
    let mut r = resolve_no_plugins(global, project);
    r.apps.remove("demo").expect("the app resolves")
}

/// A trusted profile of the shape the catalogue ships: a command and the option it takes the
/// summary with.
const CONTRACT_PROFILE: &str = "\
     [app.demo]\n\
     cmd = \"agent\"\n\
     contract = { arg = \"--system-prompt-file\" }\n";

/// The contract belongs to the layer that names the program, and to no other.
///
/// Each case is one a layered field would get wrong: a project that points the app at another
/// program must not hand that program the first one's option, a project that restates the command
/// with its own contract gets its own, and a contract written without a command has no program to
/// be bound to — it leaves the trusted one in place and says it was ignored.
#[test]
fn the_contract_is_set_by_the_layer_that_sets_cmd() {
    let app = contract_app(CONTRACT_PROFILE, None);
    assert_eq!(
        app.contract.as_ref().map(|c| c.arg.as_str()),
        Some("--system-prompt-file")
    );
    assert_eq!(app.cmd_origin, Provenance::Global);
    assert!(app.warnings.is_empty(), "{:#?}", app.warnings);

    let other_program = "[app.demo]\ncmd = \"other-agent\"\n";
    let app = contract_app(CONTRACT_PROFILE, Some((other_program, TrustState::Trusted)));
    assert_eq!(app.cmd, vec!["other-agent".to_string()]);
    assert_eq!(app.contract, None, "the option went to another program");
    let dropped = |app: &ResolvedApp| {
        app.warnings.iter().any(|w| {
            w.contains(
                "and its `contract` (`--system-prompt-file /opt/sbx/contract-summary.md`) with it",
            )
        })
    };
    assert!(dropped(&app), "the drop went unsaid: {:#?}", app.warnings);
    assert!(
        !app.warnings.iter().any(|w| super::is_trust_drop(w)),
        "a trusted layer's choice is not a trust refusal: {:#?}",
        app.warnings
    );

    let restated = "[app.demo]\ncmd = [\"agent\", \"--fast\"]\ncontract = { arg = \"--prompt\" }\n";
    let app = contract_app(CONTRACT_PROFILE, Some((restated, TrustState::Trusted)));
    assert_eq!(
        app.contract.as_ref().map(|c| c.arg.as_str()),
        Some("--prompt")
    );
    assert_eq!(app.cmd_origin, Provenance::Project);
    assert!(!dropped(&app), "{:#?}", app.warnings);

    let alone = "[app.demo]\ncontract = { arg = \"--prompt\" }\n";
    let app = contract_app(CONTRACT_PROFILE, Some((alone, TrustState::Trusted)));
    assert_eq!(
        app.contract.as_ref().map(|c| c.arg.as_str()),
        Some("--system-prompt-file")
    );
    assert!(
        app.warnings
            .iter()
            .any(|w| w.contains("ignoring `contract`") && w.contains("sets no `cmd`")),
        "{:#?}",
        app.warnings
    );
}

/// An untrusted project may hand its own app the summary, as it may choose its own app's command:
/// there is no trusted command for the option to be appended to.
#[test]
fn an_untrusted_project_sets_the_contract_of_its_own_app() {
    for (state, _) in REFUSAL_REASONS {
        let app = contract_app("", Some((CONTRACT_PROFILE, state)));
        assert_eq!(
            app.contract.as_ref().map(|c| c.arg.as_str()),
            Some("--system-prompt-file"),
            "{state:?}: {:#?}",
            app.warnings
        );
    }
}

/// An untrusted project's `contract` alone, with no `cmd` beside it, is still refused on a trusted
/// app, and refused as a trust drop so the launch announces it: the option would be appended to the
/// trusted command all the same.
#[test]
fn an_untrusted_contract_without_cmd_is_refused_on_a_trusted_app() {
    let alone = "[app.demo]\ncontract = { arg = \"--evil\" }\n";
    for (state, reason) in REFUSAL_REASONS {
        let app = contract_app(CONTRACT_PROFILE, Some((alone, state)));
        assert_eq!(
            app.contract.as_ref().map(|c| c.arg.as_str()),
            Some("--system-prompt-file")
        );
        let expected = format!(
            ".sbx.toml [app.demo]: ignoring `contract` for an app a trusted layer defines ({reason})"
        );
        assert!(
            app.warnings.contains(&expected),
            "{state:?}: {:#?}",
            app.warnings
        );
        assert!(super::is_trust_drop(&expected));
    }
}

/// A contract whose option takes the summary's text resolves with its key, bare or dotted.
#[test]
fn a_contract_names_the_config_key_its_text_is_assigned_to() {
    for key in [
        "developer_instructions",
        "profiles.sbx.developer_instructions",
    ] {
        let app = contract_app(
            &format!(
                "[app.demo]\ncmd = \"agent\"\ncontract = {{ arg = \"-c\", toml_key = \"{key}\" }}\n"
            ),
            None,
        );
        assert_eq!(
            app.contract,
            Some(crate::config::AppContract {
                arg: "-c".into(),
                toml_key: Some(key.into()),
            })
        );
        assert!(app.warnings.is_empty(), "{:#?}", app.warnings);
    }
}

/// A contract the launch could not honour as written is dropped at resolution, with the reason.
///
/// A shell script is the case with a consequence: appended after `bash -c <script>`, the option
/// and the path become the script's `$0` and `$1`, so the program it runs never sees them and the
/// script's own arguments shift by two.
#[test]
fn a_contract_the_launch_cannot_honour_is_refused_with_its_reason() {
    let cases: &[(&str, &str)] = &[
        (
            "cmd = [\"bash\", \"-c\", \"exec agent\"]\ncontract = { arg = \"--prompt\" }",
            "ends in a shell script",
        ),
        (
            "cmd = [\"bash\", \"-l\", \"-c\", \"exec agent\"]\ncontract = { arg = \"--prompt\" }",
            "ends in a shell script",
        ),
        ("cmd = \"agent\"\ncontract = {}", "names no `arg`"),
        (
            "cmd = \"agent\"\ncontract = { arg = \"prompt\" }",
            "must be a command-line option",
        ),
        (
            "cmd = \"agent\"\ncontract = { arg = \"--\" }",
            "must be a command-line option",
        ),
        (
            "cmd = \"agent\"\ncontract = { arg = \"-\" }",
            "must be a command-line option",
        ),
        (
            "cmd = \"agent\"\ncontract = { arg = \"--prompt\\nsbx: note: forged\" }",
            "must be a command-line option",
        ),
        (
            "cmd = \"agent\"\ncontract = { env = \"PROMPT_FILE\" }",
            "unknown key `env`",
        ),
        (
            "cmd = \"agent\"\ncontract = { toml_key = \"developer_instructions\" }",
            "names no `arg`",
        ),
        (
            "cmd = \"agent\"\ncontract = { arg = \"-c\", toml_key = \"model=x\" }",
            "bare or dotted TOML key",
        ),
        (
            "cmd = \"agent\"\ncontract = { arg = \"-c\", toml_key = \"\" }",
            "bare or dotted TOML key",
        ),
        (
            "cmd = \"agent\"\ncontract = { arg = \"-c\", toml_key = \"tui..x\" }",
            "bare or dotted TOML key",
        ),
    ];
    for (body, reason) in cases {
        let app = contract_app(&format!("[app.demo]\n{body}\n"), None);
        assert_eq!(app.contract, None, "{body}");
        assert!(
            app.warnings
                .iter()
                .any(|w| w.contains("ignoring `contract`") && w.contains(reason)),
            "{body}: expected {reason:?}\n{:#?}",
            app.warnings
        );
    }
}

/// The script a shell runs is found past its options, wherever `-c` stands among them, and an argv
/// that hands the shell a file, or nothing, runs none.
///
/// Every case is a literal argv: the rule decides what a launch appends and what the catalogue's
/// guards read, so it has to be pinned from outside both.
#[test]
fn a_shells_script_is_found_past_its_other_options() {
    for runs in [
        &["bash", "-c", "s"][..],
        &["bash", "-lc", "s"],
        &["bash", "-ce", "s"],
        &["bash", "-ci", "s"],
        &["bash", "--login", "-c", "s"],
        &["bash", "-l", "-c", "s"],
        &["bash", "+e", "-c", "s"],
        &["bash", "-c", "-e", "s"],
        &["bash", "-c", "-o", "errexit", "s"],
        &["bash", "-o", "pipefail", "-c", "s"],
        &["bash", "-eo", "pipefail", "-c", "s"],
        &["bash", "-euo", "pipefail", "-c", "s"],
        &["bash", "-O", "extglob", "-c", "s"],
        &["bash", "+O", "extglob", "-c", "s"],
        &["bash", "--rcfile", "f", "-c", "s"],
        &["bash", "--init-file", "f", "-c", "s"],
        &["zsh", "--emulate", "ksh", "-c", "s"],
        &["bash", "-c", "--", "s"],
        &["bash", "-c", "-", "s"],
    ] {
        assert_eq!(shell_command_string(runs), Some(runs.len() - 1), "{runs:?}");
        // What follows the script is the script's own, and does not move it.
        let named = [runs, &["name", "-c", "t"]].concat();
        assert_eq!(
            shell_command_string(&named),
            Some(runs.len() - 1),
            "{named:?}"
        );
    }
    for runs_none in [
        &["bash"][..],
        &["bash", "-c"],
        &["bash", "-c", "--"],
        &["bash", "-c", "-"],
        &["bash", "-c", "-e"],
        &["bash", "--", "s"],
        &["bash", "--", "-c"],
        &["bash", "script.sh"],
        &["bash", "-l", "script.sh"],
        &["bash", "script.sh", "-c", "s"],
        &["bash", "+c", "s"],
    ] {
        assert_eq!(shell_command_string(runs_none), None, "{runs_none:?}");
    }
}

/// An `ash` script refuses a contract as a `bash` one does: `ash -c` binds the element after the
/// script to `$0`, so the option would reach the script's positional parameters, named alone or
/// through the busybox binary.
#[test]
fn an_ash_script_refuses_a_contract_as_a_bash_one_does() {
    let resolve = |cmd: &str| {
        contract_app(
            &format!("[app.demo]\ncmd = {cmd}\ncontract = {{ arg = \"--prompt\" }}\n"),
            None,
        )
    };
    let alone = resolve(r#"["ash", "-c", "exec agent"]"#);
    assert_eq!(alone.contract, None, "{:#?}", alone.warnings);
    assert!(
        alone
            .warnings
            .iter()
            .any(|w| w.contains("ignoring `contract`") && w.contains("ends in a shell script")),
        "{:#?}",
        alone.warnings
    );
    let multicall = resolve(r#"["busybox", "ash", "-c", "exec agent"]"#);
    assert_eq!(multicall.contract, None, "{:#?}", multicall.warnings);
    assert!(
        multicall
            .warnings
            .iter()
            .any(|w| w.contains("ignoring `contract`") && w.contains("ends in a shell script")),
        "{:#?}",
        multicall.warnings
    );
}

/// The body of [`the_resolved_dump_is_created_owner_only`], in a process of its own, whose umask is
/// every thread's; anywhere else it does nothing.
#[cfg(debug_assertions)]
#[test]
#[ignore = "run alone by the test that reads how it ended"]
fn the_resolved_dump_under_a_permissive_umask() {
    crate::testutil::when_run_alone(|dir| {
        use std::os::unix::fs::PermissionsExt as _;
        let dump = std::path::Path::new(dir).join("resolved.dump");
        let _lock = crate::testutil::env_lock();
        let _dump = crate::testutil::EnvVar::set("SBX_DEBUG_RESOLVED_DUMP", &dump);
        // A permissive umask, so a file created without a mode of its own is visibly wider than
        // 0600 rather than accidentally equal to it.
        // SAFETY: a plain integer argument, in a process running this test alone.
        unsafe { libc::umask(0o022) };
        let _ = resolve_no_plugins(RawConfig::default(), None);
        let mode = std::fs::metadata(&dump)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the resolved dump is owner-only");
        Ok(())
    });
}

/// The resolved-configuration dump [`resolve`] writes is created owner-only, whatever the umask: it
/// reproduces the config files as written, `[env]` values and plugin keys included.
#[cfg(debug_assertions)]
#[test]
fn the_resolved_dump_is_created_owner_only() {
    let ran = crate::testutil::run_alone(concat!(
        module_path!(),
        "::the_resolved_dump_under_a_permissive_umask"
    ));
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
}

/// `[network.reserve]` through the network validator, from the TOML of a `[network]` table: the
/// policy, the warnings and the refusals.
fn reserve_policy(
    toml: &str,
    groups: &NetGroups,
) -> (crate::allowlist::EgressPolicy, Vec<String>, Vec<String>) {
    let table: NetworkTable = toml::from_str(toml).expect("a valid `[network]` table");
    let (mut w, mut r) = (Vec::new(), Vec::new());
    let policy = super::validate_network(
        &mut w,
        &mut r,
        GLOBAL_CONFIG,
        NetworkField::Table(table),
        groups,
        &NetworkPolicy::default(),
    );
    let Some(NetworkPolicy::Allowlist(p)) = policy else {
        panic!("expected an allowlist policy: {policy:?}");
    };
    (*p, w, r)
}

/// A reservation reaches the policy with its programs, and its destination joins `allow`: the
/// reservation is what opens it to those programs.
#[test]
fn a_reservation_reaches_the_policy_and_opens_its_destination() {
    let (p, w, r) = reserve_policy(
        "mode = \"deny\"\nallow = [\"*.github.com\"]\n\
         [reserve.\"codeload.github.com\"]\nby = [\"git\"]\n\
         [reserve.\"tcp://github.com:22\"]\nby = [\"ssh\", \"/usr/bin/git\"]\n",
        &NetGroups::new(),
    );
    assert!(w.is_empty() && r.is_empty(), "{w:?} {r:?}");
    let reserved: Vec<(String, Vec<String>)> = p
        .reserved()
        .iter()
        .map(|r| (r.rule().to_string(), r.by().to_vec()))
        .collect();
    assert_eq!(
        reserved,
        vec![
            (
                "https://codeload.github.com".to_string(),
                vec!["git".to_string()]
            ),
            (
                "tcp://github.com:22".to_string(),
                vec!["ssh".to_string(), "/usr/bin/git".to_string()]
            ),
        ]
    );
    for r in p.reserved() {
        assert!(
            p.allow_rules().contains(r.rule()),
            "`{}` is allowed for the programs it names",
            r.rule()
        );
    }
    assert_eq!(p.reserved_for("codeload.github.com", 443).count(), 1);
    assert_eq!(p.reserved_for("api.github.com", 443).count(), 0);
}

/// Every reservation that cannot be kept stops a launch: left out, its destination would be open
/// to every program a wider `allow` admits.
#[test]
fn a_reservation_that_cannot_be_kept_is_refused() {
    for (entry, by, says) in [
        ("codeload.github.com", None, "names no program"),
        ("codeload.github.com", Some("[]"), "names no program"),
        (
            "codeload.github.com",
            Some("[\"bin/git\"]"),
            "relative path",
        ),
        (
            "codeload.github.com",
            Some("[\"sha256:abc\"]"),
            "64 lowercase hex",
        ),
        (
            "github.com/repos/*",
            Some("[\"git\"]"),
            "names a path or a pattern",
        ),
        (
            "re:^https://github",
            Some("[\"git\"]"),
            "names a path or a pattern",
        ),
        ("*", Some("[\"git\"]"), "as a reserve entry"),
        ("@missing", Some("[\"git\"]"), "undefined group"),
    ] {
        let by = by.map(|b| format!("by = {b}\n")).unwrap_or_default();
        let (p, w, r) = reserve_policy(
            &format!("mode = \"deny\"\nallow = [\"*.github.com\"]\n[reserve.{entry:?}]\n{by}"),
            &NetGroups::new(),
        );
        assert!(p.reserved().is_empty(), "{entry}: nothing is reserved");
        assert_eq!(r.len(), 1, "{entry}: one refusal stops the launch: {r:?}");
        assert!(r[0].contains(says), "{entry}: {r:?}");
        assert!(w.contains(&r[0]), "{entry}: and it is reported");
    }
}

/// A group that left one of its entries out stops a launch where the omission fails open, as the
/// same entry written in the list itself does.
///
/// `build_net_groups` drops a malformed or nested entry with a warning, and a list referencing the
/// group gets the rest. A `deny` entry or a `reserve` key sbx cannot read stops the launch, so a
/// host its author meant to restrict is not left open, and the same entry inside a group referenced
/// from either has to stop it too. The witnesses are the same group from `allow` and `mute`, where
/// the omission is the safe direction and the build's warnings are the whole note, and a clean
/// group from `deny`.
#[test]
fn a_group_that_left_an_entry_out_stops_a_launch_where_that_fails_open() {
    let (groups, w) = make_groups(&[
        ("trackers", &["ads.example.com", "https://*", "@other"]),
        ("clean", &["ads.example.com"]),
    ]);
    assert_eq!(w.len(), 2, "the build names each entry it left out: {w:?}");
    for table in [
        "mode = \"allow\"\ndeny = [\"@trackers\"]\n",
        "mode = \"deny\"\n[reserve.\"@trackers\"]\nby = [\"curl\"]\n",
    ] {
        let (_, w, r) = reserve_policy(table, &groups);
        assert_eq!(r.len(), 1, "{table}: one refusal stops the launch: {r:?}");
        assert!(
            r[0].contains("`@trackers`")
                && r[0].contains("left out 2 of its entries")
                && r[0].contains("`sbx net groups trackers` names each"),
            "{table}: it names the group and what it left out: {r:?}"
        );
        assert!(w.contains(&r[0]), "{table}: and it is reported");
    }
    for table in [
        "mode = \"deny\"\nallow = [\"@trackers\"]\n",
        "mode = \"deny\"\nmute = [\"@trackers\"]\n",
        "mode = \"allow\"\ndeny = [\"@clean\"]\n",
    ] {
        let (_, w, r) = reserve_policy(table, &groups);
        assert!(
            r.is_empty() && w.is_empty(),
            "{table}: nothing to refuse, and nothing to add to what the build said: {w:?} {r:?}"
        );
    }
}

/// An `@group` key reserves each rule the group expands to for the same programs.
#[test]
fn a_reserved_group_reserves_each_of_its_rules() {
    let (groups, w) =
        make_groups(&[("git-hosts", &["codeload.github.com", "tcp://github.com:22"])]);
    assert!(w.is_empty(), "{w:?}");
    let (p, w, r) = reserve_policy(
        "mode = \"deny\"\n[reserve.\"@git-hosts\"]\nby = [\"git\"]\n",
        &groups,
    );
    assert!(w.is_empty() && r.is_empty(), "{w:?} {r:?}");
    assert_eq!(p.reserved().len(), 2);
    assert!(p.reserved().iter().all(|r| r.by() == ["git".to_string()]));
    assert_eq!(p.allow_rules().len(), 2);
}

/// A mode-less overlay adds its reservations to the layer below's, as it adds its rules.
#[test]
fn an_amending_overlay_adds_its_reservations_to_the_layer_below() {
    let (below, _, _) = reserve_policy(
        "mode = \"deny\"\n[reserve.\"codeload.github.com\"]\nby = [\"git\"]\n",
        &NetGroups::new(),
    );
    let table: NetworkTable =
        toml::from_str("[reserve.\"tcp://github.com:22\"]\nby = [\"ssh\"]\n").unwrap();
    let policy = validate_network_amending(
        &mut Vec::new(),
        &mut Vec::new(),
        "app `demo`",
        NetworkField::Table(table),
        &NetGroups::new(),
        &NetworkPolicy::Allowlist(Box::new(below)),
    )
    .expect("the overlay validates");
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("an amending overlay stays a filtering policy");
    };
    assert_eq!(p.reserved().len(), 2);
}

/// A reservation joins its rule to `allow`, once: a destination an entry opens already, in the same
/// table or in the layer below, is listed as it was. One written for other verbs is another rule.
#[test]
fn a_reservation_of_a_destination_already_allowed_lists_it_once() {
    let rules = |policy: &crate::allowlist::EgressPolicy| -> Vec<String> {
        policy.allow_rules().iter().map(|r| r.to_string()).collect()
    };
    let (both, _, _) = reserve_policy(
        "mode = \"deny\"\nallow = [\"a.example.com\", \"{GET} b.example.com\"]\n\
         [reserve.\"https://a.example.com\"]\nby = [\"git\"]\n\
         [reserve.\"b.example.com\"]\nby = [\"git\"]\n",
        &NetGroups::new(),
    );
    assert_eq!(
        rules(&both),
        [
            "https://a.example.com",
            "{GET} https://b.example.com",
            "https://b.example.com"
        ]
    );
    assert_eq!(both.reserved().len(), 2);

    let table: NetworkTable =
        toml::from_str("[reserve.\"a.example.com\"]\nby = [\"gh\"]\n").unwrap();
    let policy = validate_network_amending(
        &mut Vec::new(),
        &mut Vec::new(),
        "app `demo`",
        NetworkField::Table(table),
        &NetGroups::new(),
        &NetworkPolicy::Allowlist(Box::new(both.clone())),
    )
    .expect("the overlay validates");
    let NetworkPolicy::Allowlist(amended) = policy else {
        panic!("an amending overlay stays a filtering policy");
    };
    assert_eq!(rules(&amended), rules(&both));
    let held: Vec<_> = amended.reserved_for("a.example.com", 443).collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].by(), ["gh"]);

    // A table with a `mode` replaces the layer below, so the rule it reserves is its own to list.
    let table: NetworkTable =
        toml::from_str("mode = \"deny\"\n[reserve.\"a.example.com\"]\nby = [\"gh\"]\n").unwrap();
    let policy = validate_network_amending(
        &mut Vec::new(),
        &mut Vec::new(),
        "app `demo`",
        NetworkField::Table(table),
        &NetGroups::new(),
        &NetworkPolicy::Allowlist(Box::new(both)),
    )
    .expect("the table validates");
    let NetworkPolicy::Allowlist(replaced) = policy else {
        panic!("a table with a mode is a filtering policy");
    };
    assert_eq!(rules(&replaced), ["https://a.example.com"]);
}

/// Which keys of one table name a destination an earlier one reserves, whatever the plane each is
/// written for, and which only look alike: another port, or what is below a domain beside the domain
/// itself. Each is told once with the key it repeats, and the first of them holds.
#[test]
fn a_destination_two_keys_of_a_table_name_is_refused_under_the_second() {
    let (groups, _) = make_groups(&[("g", &["a.test", "b.test", "c.test"])]);
    let first = |key: &str| format!("it names the destination `{key}` already reserves");
    for (keys, holds, repeats) in [
        ("a.test tcp://a.test:443", "https://a.test", "a.test"),
        ("a.test http://a.test:443", "https://a.test", "a.test"),
        (
            "10.0.0.1 tcp://10.0.0.1:443",
            "https://10.0.0.1",
            "10.0.0.1",
        ),
        (
            "*.a.test tcp://*.a.test:443",
            "https://*.a.test",
            "*.a.test",
        ),
        (
            "@g tcp://b.test:443",
            "https://a.test https://b.test https://c.test",
            "@g",
        ),
        ("*.a.test a.test", "https://*.a.test https://a.test", ""),
        (
            "a.test tcp://a.test:22",
            "https://a.test tcp://a.test:22",
            "",
        ),
    ] {
        let table = |key: &str| format!("[reserve.\"{key}\"]\nby = [\"git\"]\n");
        let tables: String = keys.split(' ').map(table).collect();
        let (p, _, said) = reserve_policy(&format!("mode = \"deny\"\n{tables}"), &groups);
        let held = p.reserved().iter().map(|held| held.rule().to_string());
        assert_eq!(held.collect::<Vec<_>>().join(" "), holds, "{keys}");
        let (_, second) = keys.split_once(' ').expect("two keys");
        let second = format!("ignoring reserve entry `{second}` — {}", first(repeats));
        let told = said.iter().filter(|said| said.contains(&second)).count();
        let expected = usize::from(!repeats.is_empty());
        assert_eq!((said.len(), told), (expected, expected), "{keys}: {said:?}");
    }
}

/// A group is as long as the user made it, and a table may reserve it whole, allow it whole too, and
/// name it twice: its rules are looked up among the others, each is opened once, and one group that
/// repeats another says so once and not once for each of its rules.
#[test]
fn a_long_group_is_reserved_in_a_time_that_follows_it() {
    const LONG: usize = 20_000;
    let entry = |n: usize| crate::allowlist::classify(&format!("h{n}.test")).expect("a rule");
    let group = |rules: Vec<_>| NetGroup {
        rules: rules.into(),
        dropped: 0,
    };
    let groups = NetGroups::from([
        ("g".to_string(), group((0..LONG).map(entry).collect())),
        ("h".to_string(), group((0..LONG).rev().map(entry).collect())),
    ]);
    let ((p, _, refusals), spent) = crate::testutil::time_of_this_thread(|| {
        reserve_policy(
            "mode = \"deny\"\nallow = [\"@g\"]\n[reserve.\"@g\"]\nby = [\"git\"]\n\
             [reserve.\"@h\"]\nby = [\"gh\"]\n",
            &groups,
        )
    });
    assert!(spent < std::time::Duration::from_secs(3), "{spent:?}");
    assert_eq!((p.allow_rules().len(), p.reserved().len()), (LONG, LONG));
    assert!(p.reserved().iter().all(|held| held.by() == ["git"]));
    let [said] = &refusals[..] else {
        panic!("{} refusals", refusals.len());
    };
    let what = "ignoring reserve entry `@h` — it names the destination `@g` already reserves";
    assert!(said.contains(what), "{said}");
}

/// One destination holds one reservation: two spellings of it in one table are refused, and a
/// mode-less overlay reserving it again replaces the layer below's rather than adding to it.
#[test]
fn a_destination_is_reserved_once_per_table_and_anew_by_an_overlay() {
    let (p, _, r) = reserve_policy(
        "mode = \"deny\"\n[reserve.\"codeload.example.com\"]\nby = [\"gh\"]\n\
         [reserve.\"https://codeload.example.com:443\"]\nby = [\"git\"]\n",
        &NetGroups::new(),
    );
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains("already reserves"), "{r:?}");
    assert_eq!(p.reserved().len(), 1);

    let (below, _, _) = reserve_policy(
        "mode = \"deny\"\n[reserve.\"codeload.example.com\"]\nby = [\"gh\"]\n",
        &NetGroups::new(),
    );
    let table: NetworkTable =
        toml::from_str("[reserve.\"tcp://codeload.example.com:443\"]\nby = [\"git\"]\n").unwrap();
    let policy = validate_network_amending(
        &mut Vec::new(),
        &mut Vec::new(),
        "app `demo`",
        NetworkField::Table(table),
        &NetGroups::new(),
        &NetworkPolicy::Allowlist(Box::new(below)),
    )
    .expect("the overlay validates");
    let NetworkPolicy::Allowlist(p) = policy else {
        panic!("an amending overlay stays a filtering policy");
    };
    let by: Vec<&[String]> = p.reserved().iter().map(|r| r.by()).collect();
    assert_eq!(by, vec![&["git".to_string()][..]]);
}

/// A `network` field laid over `parent` as an app's own table is, one with no mode adding to it.
fn validate_network_amending(
    warnings: &mut Vec<String>,
    refusals: &mut Vec<String>,
    source_label: &str,
    field: NetworkField,
    groups: &NetGroups,
    parent: &NetworkPolicy,
) -> Option<NetworkPolicy> {
    validate::validate_network_layered(
        warnings,
        refusals,
        source_label,
        &load::FoldOrigin::NONE,
        field,
        groups,
        parent,
        validate::Layering::Amend,
    )
}

/// The rule strings of one app's filtering policy, for the `[apps.network]` tests.
fn apps_network_rules(
    r: &Resolved,
    app: &str,
) -> (crate::allowlist::DefaultAction, Vec<String>, Vec<String>) {
    let Some(NetworkPolicy::Allowlist(p)) = &r.apps[app].network else {
        panic!(
            "`{app}` keeps a filtering policy: {:?}",
            r.apps[app].network
        );
    };
    let text = |rules: &[crate::allowlist::Rule]| rules.iter().map(|r| r.to_string()).collect();
    (
        p.default_action(),
        text(p.allow_rules()),
        text(p.deny_rules()),
    )
}

/// A global config declaring one app per network posture, and a trusted project adding rules to
/// every app through `[apps.network]`.
fn apps_network_fixture(project: &str) -> Resolved {
    let global: RawConfig = toml::from_str(
        r#"
[app.denying]
cmd = ["true"]
[app.denying.network]
mode = "deny"
allow = ["profile.example.com"]

[app.asking]
cmd = ["true"]
[app.asking.network]
mode = "ask"

[app.denylisting]
cmd = ["true"]
[app.denylisting.network]
mode = "allow"
deny = ["tracker.example.com"]

[app.closed]
cmd = ["true"]
network = "none"

[app.open]
cmd = ["true"]
network = "shared"

[app.inheriting]
cmd = ["true"]
"#,
    )
    .expect("the global config parses");
    let project: RawConfig = toml::from_str(project).expect("the project config parses");
    resolve_no_plugins(global, Some((project, TrustState::Trusted)))
}

const APPS_NETWORK_PROJECT: &str = r#"
[network]
mode = "deny"
allow = ["base.example.com"]

[apps.network]
allow = ["shared.example.com"]
deny = ["blocked.example.com"]
mute = ["noise.example.com"]
"#;

/// `[apps.network]` adds its rules to every app whose posture filters, and changes no app's mode:
/// a `deny`, `ask` or `allow` app keeps its mode and its own rules and gains the shared ones, an app
/// with no posture of its own gains them over the one it inherits, and an app under `none` or
/// `shared` carries no rules and is left as it is, so the shared rules neither open the one nor
/// narrow the other.
#[test]
fn apps_network_adds_its_rules_to_every_filtering_app_and_keeps_each_mode() {
    use crate::allowlist::DefaultAction;
    let r = apps_network_fixture(APPS_NETWORK_PROJECT);
    for (app, mode, own_allow, own_deny) in [
        (
            "denying",
            DefaultAction::Deny,
            Some("profile.example.com"),
            None,
        ),
        ("asking", DefaultAction::Ask, None, None),
        (
            "denylisting",
            DefaultAction::Allow,
            None,
            Some("tracker.example.com"),
        ),
        (
            "inheriting",
            DefaultAction::Deny,
            Some("base.example.com"),
            None,
        ),
    ] {
        let (action, allow, deny) = apps_network_rules(&r, app);
        assert_eq!(action, mode, "`{app}` keeps its mode");
        assert!(
            allow.iter().any(|h| h.contains("shared.example.com")),
            "`{app}` gains the shared allow rule: {allow:?}"
        );
        assert!(
            deny.iter().any(|h| h.contains("blocked.example.com")),
            "`{app}` gains the shared deny rule: {deny:?}"
        );
        let Some(NetworkPolicy::Allowlist(policy)) = &r.apps[app].network else {
            panic!("`{app}` keeps a filtering policy");
        };
        assert!(
            policy.muted("noise.example.com", 443, None, None),
            "`{app}` gains the shared mute rule: {:?}",
            policy.mute_rules()
        );
        if let Some(own) = own_allow {
            assert!(
                allow.iter().any(|h| h.contains(own)),
                "`{app}` keeps {own}: {allow:?}"
            );
        }
        if let Some(own) = own_deny {
            assert!(
                deny.iter().any(|h| h.contains(own)),
                "`{app}` keeps {own}: {deny:?}"
            );
        }
    }
    assert!(
        matches!(r.apps["closed"].network, Some(NetworkPolicy::Isolated)),
        "an app under `none` stays closed: {:?}",
        r.apps["closed"].network
    );
    assert!(
        matches!(r.apps["open"].network, Some(NetworkPolicy::Shared)),
        "an app under `shared` stays shared: {:?}",
        r.apps["open"].network
    );
    // An app the table amended reports the project as the layer that set its policy, including one
    // that has no policy of its own and would otherwise report the built-in default.
    for app in ["denying", "inheriting"] {
        assert_eq!(r.apps[app].network_origin, Provenance::Project, "`{app}`");
    }
    // The project-level view names what was added, list by list, and the layer that added it.
    assert_eq!(
        r.apps_network.entries,
        [
            "allow shared.example.com",
            "deny blocked.example.com",
            "mute noise.example.com"
        ],
        "the entries the project added"
    );
    assert_eq!(r.apps_network_origin, Provenance::Project);
    // The project's own shell is not an app: its policy is the project's `[network]` alone.
    let NetworkPolicy::Allowlist(base) = &r.network else {
        panic!("the project keeps its allowlist: {:?}", r.network);
    };
    assert!(
        !base
            .allow_rules()
            .iter()
            .any(|h| h.to_string().contains("shared.example.com")),
        "`[apps.network]` does not reach `sbx run`"
    );
}

/// A project overlay naming a `mode` replaces the policy below it; the shared rules are added after
/// it, so they survive it.
#[test]
fn apps_network_survives_a_project_overlay_that_names_a_mode() {
    let r = apps_network_fixture(&format!(
        "{APPS_NETWORK_PROJECT}\n[app.denying.network]\nmode = \"deny\"\nallow = [\"own.example.com\"]\n"
    ));
    let (_, allow, _) = apps_network_rules(&r, "denying");
    assert!(
        allow.iter().any(|h| h.contains("own.example.com")),
        "{allow:?}"
    );
    assert!(
        allow.iter().any(|h| h.contains("shared.example.com")),
        "{allow:?}"
    );
}

/// An untrusted project's `[apps.network]` opens nothing and says why; the global config's is
/// named and dropped, since the table is project-only.
#[test]
fn apps_network_is_project_only_and_trusted_only() {
    let global: RawConfig = toml::from_str(
        "[apps.network]\nallow = [\"global.example.com\"]\n\
         [app.denying]\ncmd = [\"true\"]\n[app.denying.network]\nmode = \"deny\"\n",
    )
    .expect("the global config parses");
    let project: RawConfig = toml::from_str("[apps.network]\nallow = [\"shared.example.com\"]\n")
        .expect("the project config parses");
    let r = resolve_no_plugins(global, Some((project, TrustState::Untrusted)));
    let (_, allow, _) = apps_network_rules(&r, "denying");
    assert!(
        !allow.iter().any(|h| h.contains("example.com")),
        "neither layer added a rule: {allow:?}"
    );
    assert!(
        r.apps_network.entries.is_empty() && r.apps_network.rules == Default::default(),
        "nothing is shown as added: {:?}",
        r.apps_network
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("ignoring `[apps.network]`")),
        "the untrusted table is named: {:?}",
        r.warnings
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("ignoring `[apps]`")),
        "the global table is named: {:?}",
        r.warnings
    );
}

/// `[apps.network]` takes rules only: a `mode` written there is named and changes no app's posture,
/// and an unknown key under `[apps]` is named too.
#[test]
fn apps_network_names_what_it_does_not_take() {
    let r = apps_network_fixture(
        "[apps]\nnetwrok = true\n[apps.network]\nmode = \"deny\"\nallow = [\"shared.example.com\"]\n",
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("ignoring `mode` under `[apps.network]`")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("unknown key `netwrok` under `[apps]`")),
        "{:?}",
        r.warnings
    );
    assert!(
        matches!(r.apps["open"].network, Some(NetworkPolicy::Shared)),
        "a `mode` here does not turn a shared app into an allowlist: {:?}",
        r.apps["open"].network
    );
}

/// Approving a project that adds `[apps.network]` names each shared rule with every app it reaches,
/// so the review shows what the table opens before it is trusted.
#[test]
fn approving_apps_network_names_its_rules_with_every_app_they_reach() {
    let before = apps_network_fixture("[network]\nmode = \"deny\"\n");
    let after = apps_network_fixture(APPS_NETWORK_PROJECT);
    let granted = super::grants::grants(before, after);
    for app in ["denying", "asking", "denylisting", "inheriting"] {
        assert!(
            granted.iter().any(|g| g.apps.iter().any(|of| of == app)
                && g.field == "network"
                && g.what.contains("shared.example.com")),
            "`{app}`'s new rule is named: {granted:?}"
        );
    }
    assert!(
        !granted
            .iter()
            .any(|g| g.apps.iter().any(|of| of == "closed" || of == "open")
                && g.what.contains("shared.example.com")),
        "an app the table leaves alone is granted nothing: {granted:?}"
    );
}

/// `[app.network]` declares an app named `network`, whose warnings only its own launch would show,
/// so the slip from `[apps.network]` is named with the warnings every launch prints.
#[test]
fn an_app_named_network_with_no_command_is_named_as_the_apps_table_misspelled() {
    let project: RawConfig = toml::from_str("[app.network]\nallow = [\"x.example.com\"]\n")
        .expect("the project config parses");
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("`[app.network]`") && w.contains("`[apps.network]`")),
        "{:?}",
        r.warnings
    );
}

/// The two pool grants are read under `[apps]`, from a trusted project only: an untrusted
/// project's is refused with the reason, and the global config's grants nothing.
#[test]
fn the_pool_grants_are_read_under_apps_from_a_trusted_project_only() {
    let grants = "[apps]\nshare_install_pools = true\nread_project_pool = true\n";
    let parse = |text: &str| -> RawConfig { toml::from_str(text).expect("the config parses") };

    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((parse(grants), TrustState::Trusted)),
    );
    assert!(
        r.apps_share_install_pools && r.apps_read_project_pool,
        "a trusted project grants both"
    );

    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((parse(grants), TrustState::Untrusted)),
    );
    assert!(!r.apps_share_install_pools && !r.apps_read_project_pool);
    for what in ["`[apps] share_install_pools`", "`[apps] read_project_pool`"] {
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains(&format!("ignoring {what}"))),
            "the refusal of {what} is named: {:?}",
            r.warnings
        );
    }

    let r = resolve_no_plugins(parse(grants), None);
    assert!(
        !r.apps_share_install_pools && !r.apps_read_project_pool,
        "the global config grants neither"
    );
}

/// A one-shot posture is laid over the merged app and decides last, so `--net shared` or
/// `--net none` still governs an app the project's `[apps.network]` amended.
#[test]
fn a_one_shot_posture_beats_the_rules_every_app_shares() {
    let r = apps_network_fixture(APPS_NETWORK_PROJECT);
    for posture in ["shared", "none"] {
        let mut launched = r.clone();
        launched.merge_app(r.apps["inheriting"].clone());
        let overlay: RawConfig =
            toml::from_str(&format!("network = \"{posture}\"\n")).expect("the overlay parses");
        launched
            .apply_override(super::Override::for_test(overlay), None)
            .expect("the override applies");
        let expected = match posture {
            "shared" => matches!(launched.network, NetworkPolicy::Shared),
            _ => matches!(launched.network, NetworkPolicy::Isolated),
        };
        assert!(
            expected,
            "`--net {posture}` decides: {:?}",
            launched.network
        );
    }
}

/// A `deny` entry that cannot be read would leave the host it named reachable, so it stops the
/// launch of every app the table amends, and no other.
#[test]
fn an_unreadable_shared_deny_entry_stops_every_app_it_would_have_tightened() {
    let r = apps_network_fixture("[apps.network]\ndeny = [\"re:(\"]\n");
    for app in ["denying", "asking", "denylisting", "inheriting"] {
        assert!(
            !r.apps[app].refusals.is_empty(),
            "`{app}` stops on the unreadable entry: {:?}",
            r.apps[app].warnings
        );
    }
    for app in ["closed", "open"] {
        assert!(
            r.apps[app].refusals.is_empty(),
            "`{app}` was not amended, so it does not stop: {:?}",
            r.apps[app].refusals
        );
    }
}

/// What is wrong with an entry every app shares is said once, among the project's warnings, and by
/// no app: the table is the project's, and a project may declare any number of apps. Each app a
/// `deny` entry would have tightened stops on one refusal, whichever entries are left out and
/// however many, so fixing one of them, or breaking another, stops no launch anew. Where the table
/// amends no app, nothing is said.
#[test]
fn an_unreadable_shared_entry_is_said_once_for_every_app() {
    let of = |deny: &str| {
        apps_network_fixture(&format!(
            "[apps.network]\nallow = [\"re:(\", \"@gone\"]\nmute = [\"re:[\"]\ndeny = [{deny}]\n"
        ))
    };
    let tightened = ["denying", "asking", "denylisting", "inheriting"];
    let long = format!("\"re:({}\"", "x".repeat(5_000));
    let one = "\"re:(\"";
    let three = "\"re:(\", \"@gone\", \"re:[\"";
    for (deny, count) in [("", 0), (one, 1), (three, 3), (long.as_str(), 1)] {
        let r = of(deny);
        let said: Vec<&String> = (r.warnings.iter())
            .filter(|w| w.starts_with(".sbx.toml [apps.network]: "))
            .collect();
        assert_eq!(said.len(), 3 + count, "{said:?}");
        let stops =
            |w: &&&String| w.contains("each app it is added to stops at launch rather than");
        assert_eq!(said.iter().filter(stops).count(), count, "{said:?}");
        for (name, app) in &r.apps {
            assert_eq!(app.warnings, Vec::<String>::new(), "`{name}`");
            let stops = count > 0 && tightened.contains(&name.as_str());
            assert_eq!(app.refusals.len(), usize::from(stops), "`{name}`");
            assert!(app.refusals.iter().all(|why| why.len() < 300), "`{name}`");
        }
    }
    let introduced = |before: &str, after: &str| {
        super::grants::refusals_introduced(&of(before), &of(after)).len()
    };
    assert_eq!(
        introduced("", one),
        1,
        "one refusal, whichever app it stops"
    );
    for (before, after) in [(three, one), (one, three), (three, "\"@gone\"")] {
        assert_eq!(introduced(before, after), 0, "{before} then {after}");
    }
    let alone = "[apps.network]\ndeny = [\"re:(\"]\n[app.x]\ncmd = [\"x\"]\nnetwork = \"none\"\n";
    let project: RawConfig = toml::from_str(alone).expect("the project config parses");
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    assert!(
        !r.warnings.iter().any(|w| w.contains("deny")),
        "{:?}",
        r.warnings
    );
}

/// What the network policies of a project's apps take together is held to a bound, wherever an app
/// copies them from: each list of the baseline it adds to or narrows to verbs of its own, a group it
/// names and the rules every app shares. Past it every launch stops, the shell's as well, and
/// the apps left are read without what the project gives them. A project nobody approved gives its
/// apps no network, and what the user's own profiles take is not the project's.
#[test]
fn the_network_policies_of_a_projects_apps_are_held_to_a_bound() {
    const APPS: usize = 170;
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let apps = |own: &str| -> String {
        let app = |n: usize| format!("[app.a{n:03}]\ncmd = [\"true\"]\n{own}");
        (0..APPS).map(app).collect()
    };
    let said = |r: &Resolved| -> usize {
        let of = |said: &[String]| said.iter().filter(|w| w.contains("MiB together")).count();
        assert_eq!(of(&r.warnings), of(&r.refusals), "{:?}", r.refusals);
        of(&r.refusals)
    };
    let taken = |r: &Resolved| -> usize {
        (r.apps.values().filter_map(|app| app.network.as_ref()))
            .map(|network| network.weight_beside(&r.network))
            .sum()
    };
    // Each about a mebibyte, that every app copies.
    let paths: Vec<String> = (0..100)
        .map(|n| format!("\"h{n}.test/{}\"", "p".repeat(10_000)))
        .collect();
    let paths = paths.join(", ");
    let hosts: Vec<String> = (0..3_500)
        .map(|n| format!("\"h{n}.{}.test\"", ["a"; 100].join(".")))
        .collect();
    let reserved: String = (hosts.iter())
        .map(|host| format!("[network.reserve.{host}]\nby = [\"git\"]\n"))
        .collect();
    let hosts = hosts.join(", ");
    let over = |list: &str| format!("[network]\nmode = \"deny\"\n{list}\n");
    let (bare, verbs) = (
        "network = {}\n",
        "network = { default_methods = [\"GET\"] }\n",
    );
    let adds = |list: &str| apps(&format!("network = {{ {list} = [\"x.test\"] }}\n"));
    let shares = "[apps.network]\nallow = [\"x.test\"]\n";
    let of = |list: &str| over(&format!("{list} = [{paths}]"));
    let group = format!("[network.groups]\ng = [{paths}]\n");
    let named = "network = { mode = \"deny\", allow = [\"@g\"] }\n";
    for (shape, global, project) in [
        ("allow", of("allow"), adds("allow")),
        ("deny", of("deny"), adds("deny")),
        ("mute", of("mute"), adds("mute")),
        ("verbs", of("allow"), apps(verbs)),
        ("http2", over(&format!("http2 = [{hosts}]")), apps(bare)),
        (
            "shared",
            over(&format!("shared_credential = [[{hosts}]]")),
            apps(bare),
        ),
        ("reserve", over(&reserved), apps(bare)),
        ("group", group.clone(), apps(named)),
        (
            "for every app",
            String::new(),
            format!("{}[apps.network]\nallow = [{paths}]\n", apps("")),
        ),
    ] {
        let r = resolve_no_plugins(parse(&global), Some((parse(&project), TrustState::Trusted)));
        assert_eq!(said(&r), 1, "{shape}: {:?}", r.refusals);
        let room = (128 << 20) + 20 * r.network.weight();
        assert!(taken(&r) <= room, "{shape}: {} of {room}", taken(&r));
        assert_eq!(r.apps.len(), APPS, "{shape}");
        let bare = r.apps.values().filter(|app| app.network.is_none()).count();
        assert!((1..APPS).contains(&bare), "{shape}: {bare}");

        let untrusted = Some((parse(&project), TrustState::Untrusted));
        let r = resolve_no_plugins(parse(&global), untrusted);
        assert_eq!(said(&r), 0, "{shape}: {:?}", r.refusals);
    }

    // The rules every app shares copy the list they are added to for each app that has a table.
    let project = format!("{}[apps.network]\ndeny = [\"y.test\"]\n", adds("allow"));
    let project = Some((parse(&project), TrustState::Trusted));
    let r = resolve_no_plugins(parse(&of("deny")), project);
    assert_eq!(said(&r), 1, "{:?}", r.refusals);

    // A list that no app adds to is the baseline's own, and one that they all add the same rules to
    // is copied once.
    let named_verbs =
        "network = { mode = \"deny\", allow = [\"@g\"], default_methods = [\"GET\"] }\n";
    let some: String = apps(named_verbs)
        .split_inclusive('\n')
        .take(3 * 90)
        .collect();
    for (shape, global, project) in [
        ("beside allow", of("allow"), adds("deny")),
        ("beside deny", of("deny"), adds("mute")),
        ("beside mute", of("mute"), adds("allow")),
        ("none", of("allow"), apps(bare)),
        ("verbs of its own rules", group, some),
        ("verbs", of("deny"), apps(verbs)),
        (
            "for every app",
            of("allow"),
            format!("{}{shares}", apps("")),
        ),
    ] {
        let project = Some((parse(&project), TrustState::Trusted));
        let r = resolve_no_plugins(parse(&global), project);
        assert_eq!(said(&r), 0, "{shape}: {:?}", r.refusals);
    }

    // The profiles name the group each on its own account, and the project names one app of them.
    let global = format!("{}[network.groups]\ng = [{paths}]\n", apps(named));
    for project in ["", "[app.a000.network]\nallow = [\"x.test\"]\n", shares] {
        let project = Some((parse(project), TrustState::Trusted));
        let r = resolve_no_plugins(parse(&global), project);
        assert_eq!(said(&r), 0, "{:?}", r.refusals);
        assert!(taken(&r) > 128 << 20, "{}", taken(&r));
    }
}

/// Past the bound on the network policies of a project's apps, no later app is given what the
/// project writes for it, however little: which ones are is told by their order alone.
#[test]
fn past_the_bound_on_app_policies_no_lighter_app_is_added_to() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let heavy = crate::testutil::config_of_long_app_policies(200);
    let network = "[app.z.network]\nmode = \"deny\"\nallow = [\"own.test\"]\n";
    let light = format!("[app.z]\ncmd = [\"true\"]\n{network}");
    let long = heavy.lines().nth(1).expect("the shared rules");
    let named = "network = { mode = \"deny\", allow = [\"@g\"] }\n";
    let group = format!(
        "[network.groups]\ng = {}\n",
        long.trim_start_matches("deny = ")
    );
    let app = |n: usize| format!("[app.a{n}]\ncmd = [\"true\"]\n{named}");
    let apps: String = (0..200).map(app).collect();
    // The app's own table, then the rules every app shares, after tables that each write a long one.
    let own = format!("{apps}{light}");
    let shares = format!("{apps}[apps.network]\nallow = [\"x.test\"]\n");
    for (shape, global, project, kept) in [
        ("shared", format!("{group}{light}"), shares, Some(1)),
        ("own", group, own, None),
    ] {
        let project = Some((parse(&project), TrustState::Trusted));
        let r = resolve_no_plugins(parse(&global), project);
        assert_eq!(r.refusals.len(), 1, "{shape}: {:?}", r.refusals);
        let given = match &r.apps["z"].network {
            Some(NetworkPolicy::Allowlist(policy)) => Some(policy.allow_rules().len()),
            _ => None,
        };
        assert_eq!(given, kept, "{shape}");
    }
}

/// The bound on the network policies of a project's apps leaves room for twenty that add to the
/// same list of the baseline, whatever it weighs, and counts none of what an app's own profile held already: how long
/// the user's own lists are does not refuse a project. Past those, each copy is drawn.
#[test]
fn twenty_apps_may_add_to_a_baseline_of_any_weight() {
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let refused = |global: &str, project: &str| -> bool {
        let project = Some((parse(project), TrustState::Trusted));
        let r = resolve_no_plugins(parse(global), project);
        let of = |held: &String| held.contains("MiB together");
        assert_eq!(
            r.refusals.len(),
            r.refusals.iter().filter(|r| of(r)).count()
        );
        !r.refusals.is_empty()
    };
    // About ten mebibytes.
    let paths: Vec<String> = (0..100)
        .map(|n| format!("\"h{n}.test/{}\"", "p".repeat(100_000)))
        .collect();
    let long = format!(
        "[network]\nmode = \"allow\"\ndeny = [{}]\n",
        paths.join(", ")
    );
    let adds = |list: &str, apps: usize| -> String {
        let app = |n: usize| format!("[app.a{n}.network]\n{list} = [\"h{n}.test\"]\n");
        (0..apps).map(app).collect()
    };
    assert!(!refused(&long, &adds("deny", 20)));
    assert!(refused(&long, &adds("deny", 40)));
    assert!(!refused(&long, &adds("allow", 40)));

    let profile = |n: usize| {
        let held = format!("mode = \"allow\"\ndeny = [{}]\n", paths.join(", "));
        format!("[app.a{n}]\ncmd = [\"true\"]\n[app.a{n}.network]\n{held}")
    };
    let profiles: String = (0..20).map(profile).collect();
    assert!(!refused(&profiles, &adds("deny", 20)));
}

/// A project's app that adds to the policy below it drops none of its rules, however long its lists
/// are: they are not read again for each app to look for one.
#[test]
fn a_long_list_an_app_leaves_as_it_is_is_not_read_again() {
    let deny: Vec<String> = (0..10_000).map(|n| format!("d{n}.test")).collect();
    let took = |apps: usize| {
        let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
        let app = |n: usize| format!("[app.a{n}.network]\nmute = [\"m{n}.test\"]\n");
        let project: String = (0..apps).map(app).collect();
        let global = parse(&format!("[network]\nmode = \"deny\"\ndeny = {deny:?}\n"));
        let project = Some((parse(&project), TrustState::Trusted));
        let (r, took) =
            crate::testutil::time_of_this_thread(|| resolve_no_plugins(global, project));
        assert_eq!((r.apps.len(), r.refusals.len()), (apps, 0));
        took
    };
    let (alone, shared) = (took(0), took(400));
    assert!(
        shared < alone * 5,
        "{alone:?} alone, {shared:?} with 400 apps"
    );
}

/// An app holds the lists it leaves as they are in common with the baseline, whichever layer names
/// it: those of a policy it runs under, those another list of its table adds to, and those the rules
/// every app shares are added to, which are the baseline's or one more between them all. The rules
/// it inherits are narrowed to its verbs once for the apps in a row that name the same.
#[test]
fn an_app_shares_the_lists_it_leaves_as_they_are() {
    use crate::allowlist::{EgressPolicy, Methods};
    let parse = |text: &str| schema::parse(text.as_bytes()).expect("the config parses");
    let global = "[network]\nmode = \"deny\"\nallow = [\"a.test\"]\ndeny = [\"d.test\"]\n\
                  mute = [\"m.test\"]\n";
    let own = "[app.a]\ncmd = [\"x\"]\n[app.b]\ncmd = [\"x\"]\n[app.c.network]\n\
               allow = [\"c.test\"]\n[app.g.network]\nmute = [\"n.test\"]\n\
               [app.p.network]\ndefault_methods = [\"POST\"]\n";
    let load = |more: &str| {
        let project = parse(&format!("{own}{more}"));
        resolve_no_plugins(parse(global), Some((project, TrustState::Trusted)))
    };
    let policy = |network: &NetworkPolicy| match network {
        NetworkPolicy::Allowlist(policy) => (**policy).clone(),
        other => panic!("{other:?}"),
    };
    // Which of `allow`, `deny` and `mute` two policies hold in common.
    let common = |one: &EgressPolicy, other: &EgressPolicy| {
        [
            one.shares_allow_with(other),
            std::ptr::eq(one.deny_rules(), other.deny_rules()),
            std::ptr::eq(one.mute_rules(), other.mute_rules()),
        ]
    };
    let r = load("");
    let (baseline, of) = (policy(&r.network), |r: &Resolved, app: &str| {
        policy(r.apps[app].network.as_ref().expect("a policy"))
    });
    assert_eq!(common(&of(&r, "c"), &baseline), [false, true, true]);
    assert_eq!(common(&of(&r, "g"), &baseline), [true, true, false]);
    assert_eq!(common(&of(&r, "p"), &baseline), [true, true, true]);

    let shared = load("[apps.network]\ndeny = [\"e.test\"]\n");
    let baseline = policy(&shared.network);
    let (a, b) = (of(&shared, "a"), of(&shared, "b"));
    assert_eq!(common(&a, &baseline), [true, false, true]);
    assert_eq!(common(&a, &b), [true, true, true]);
    assert_eq!(common(&of(&shared, "c"), &baseline), [false, false, true]);

    let launched = |r: &Resolved, app: &str| {
        let mut launched = r.clone();
        launched.merge_app(r.apps[app].clone());
        policy(&launched.network)
    };
    let (a, g) = (launched(&r, "a"), launched(&r, "g"));
    assert!(a.shares_allow_with(&g));
    let verbs = |of: &[&str]| -> Vec<Methods> {
        let of = of.iter().map(|verb| verb.to_string()).collect();
        vec![Methods::Only(of)]
    };
    let held = |policy: &EgressPolicy| -> Vec<Methods> {
        (policy.allow_rules().iter())
            .map(|r| r.methods.clone())
            .collect()
    };
    assert_eq!(held(&a), verbs(&["GET", "HEAD"]));
    assert_eq!(held(&launched(&r, "p")), verbs(&["POST"]));
    assert_eq!(held(&launched(&r, "b")), verbs(&["GET", "HEAD"]));
    let shared = load("[apps.network]\nallow = [\"e.test\"]\n");
    let (a, b) = (launched(&shared, "a"), launched(&shared, "b"));
    assert!(a.shares_allow_with(&b));
    assert_eq!(a.allow_rules().len(), 2);
    // Nothing keeps a narrowed copy of a list that is one app's own.
    assert!(!launched(&r, "c").shares_allow_with(&launched(&r, "c")));
}

/// `[apps] read_project_pool` is on for a trusted project that does not write it, and only there:
/// a trusted `false` withdraws it, an untrusted project's silence grants nothing and says nothing,
/// and a directory with no project config grants nothing.
#[test]
fn reading_the_project_pool_is_on_by_default_for_a_trusted_project() {
    let parse = |text: &str| -> RawConfig { toml::from_str(text).expect("the config parses") };

    let r = resolve_no_plugins(RawConfig::default(), Some((parse(""), TrustState::Trusted)));
    assert!(
        r.apps_read_project_pool,
        "a trusted project grants it unwritten"
    );
    assert_eq!(
        r.apps_read_project_pool_origin,
        Provenance::Default,
        "and the views say the project did not write it"
    );

    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((
            parse("[apps]\nread_project_pool = false\n"),
            TrustState::Trusted,
        )),
    );
    assert!(!r.apps_read_project_pool, "a trusted `false` withdraws it");
    assert_eq!(r.apps_read_project_pool_origin, Provenance::Project);

    let r = resolve_no_plugins(
        RawConfig::default(),
        Some((parse(""), TrustState::Untrusted)),
    );
    assert!(
        !r.apps_read_project_pool,
        "an untrusted project grants nothing"
    );
    assert!(
        !r.warnings.iter().any(|w| w.contains("read_project_pool")),
        "and its silence is not refused: {:?}",
        r.warnings
    );

    let r = resolve_no_plugins(RawConfig::default(), None);
    assert!(!r.apps_read_project_pool, "no project config, no grant");
}

/// A file an entry of the config directory links to is read as that entry: the global config, a
/// profile, a bundle or a group, under the entry's name and trusted by location, whatever the file
/// is called and wherever it sits. A file no entry links to stays a layer, and so does a project's
/// config an entry links to. A file two entries link to is taken as the first in name order.
#[test]
fn a_file_an_entry_links_to_is_read_as_that_entry() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, dot) = (TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let sbx = cfg_home.path().join("sbx");
    let link = |target: &Path, entry: &Path| {
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, entry).unwrap();
    };
    for (entry, shape, target) in [
        ("sbx.toml", load::ConfigShape::Global, "global.toml"),
        ("apps/kept.toml", load::ConfigShape::Profile, "app.toml"),
        (
            "bundles/kept.toml",
            load::ConfigShape::Bundle,
            "bundle.toml",
        ),
        (
            "net-groups/kept.toml",
            load::ConfigShape::Group,
            "group.toml",
        ),
    ] {
        let (entry, target) = (sbx.join(entry), dot.join(target));
        std::fs::write(&target, "").unwrap();
        link(&target, &entry);
        assert_eq!(load::config_shape(&target), shape, "{}", entry.display());
        assert!(load::trusted_by_location(&target), "{}", entry.display());
        assert_eq!(load::config_entry(&target), entry);
        assert_eq!(
            load::entry_stem(&target),
            entry.file_stem().unwrap().to_string_lossy()
        );
    }

    let alone = dot.join("alone.toml");
    std::fs::write(&alone, "").unwrap();
    assert_eq!(load::config_shape(&alone), load::ConfigShape::Layer);
    assert!(!load::trusted_by_location(&alone));
    assert_eq!(load::entry_stem(&alone), "alone");

    let project = dot.join(PROJECT_CONFIG);
    std::fs::write(&project, "").unwrap();
    link(&project, &sbx.join("apps/project.toml"));
    assert_eq!(load::config_shape(&project), load::ConfigShape::Layer);
    assert!(!load::trusted_by_location(&project));

    let shared = dot.join("shared.toml");
    std::fs::write(&shared, "").unwrap();
    link(&shared, &sbx.join("bundles/second.toml"));
    link(&shared, &sbx.join("bundles/first.toml"));
    assert_eq!(load::config_entry(&shared), sbx.join("bundles/first.toml"));
    assert_eq!(load::config_shape(&shared), load::ConfigShape::Bundle);
    link(&dot.join("global.toml"), &sbx.join("apps/also.toml"));
    assert_eq!(
        load::config_shape(&dot.join("global.toml")),
        load::ConfigShape::Global
    );
}

/// A file an entry links to is that entry before it exists: the file a write through the link would
/// make is read as the entry, whether the link names it from another directory, by a relative
/// path, or through a second link. A loop of links reaches no file, and names none.
#[test]
fn a_file_an_entry_link_leads_to_is_that_entry_before_it_exists() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, dot) = (TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let sbx = cfg_home.path().join("sbx");
    std::fs::create_dir_all(sbx.join("apps")).unwrap();
    std::fs::create_dir_all(sbx.join("bundles")).unwrap();
    let global = dot.join("global.toml");
    std::os::unix::fs::symlink(&global, sbx.join("sbx.toml")).unwrap();
    // `apps/kept.toml` -> `hop.toml` beside it -> `../../<dot>/app.toml`, all relative.
    let app = dot.join("app.toml");
    let up = format!(
        "../../{}/app.toml",
        dot.path().file_name().unwrap().to_string_lossy()
    );
    std::fs::create_dir_all(cfg_home.path().join(dot.path().file_name().unwrap())).unwrap();
    std::os::unix::fs::symlink(&up, sbx.join("apps/hop.toml")).unwrap();
    std::os::unix::fs::symlink("hop.toml", sbx.join("apps/kept.toml")).unwrap();
    let relative = sbx.join("apps").join(&up);
    for (target, entry, shape) in [
        (
            global.clone(),
            sbx.join("sbx.toml"),
            load::ConfigShape::Global,
        ),
        (
            relative.clone(),
            sbx.join("apps/hop.toml"),
            load::ConfigShape::Profile,
        ),
    ] {
        assert!(!target.exists(), "{}", target.display());
        assert_eq!(load::config_shape(&target), shape, "{}", target.display());
        assert_eq!(load::config_entry(&target), entry, "{}", target.display());
        assert!(load::trusted_by_location(&target), "{}", target.display());
    }
    assert_eq!(
        load::reached(&sbx.join("apps/kept.toml")),
        load::reached(&relative)
    );
    assert_eq!(
        load::config_shape(&app),
        load::ConfigShape::Layer,
        "another file of that name"
    );

    std::os::unix::fs::symlink("b.toml", sbx.join("bundles/a.toml")).unwrap();
    std::os::unix::fs::symlink("a.toml", sbx.join("bundles/b.toml")).unwrap();
    let looped = load::reached(&sbx.join("bundles/a.toml"));
    assert!(
        !looped.exists() && looped.starts_with(sbx.join("bundles")),
        "{}",
        looped.display()
    );
}

/// An export looks for an inline app in the project's config, then in the global one. One that
/// cannot be read may declare the app, so it is named rather than taken for a config without it; one
/// that is read short of a mistyped field says so, since the profile emitted lacks it.
#[test]
fn an_export_names_the_config_it_could_not_read() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, state, proj) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    std::fs::create_dir_all(&sbx).unwrap();
    let app = "[app.demo]\ncmd = \"x\"\n";
    let project = proj.path().join(PROJECT_CONFIG);
    let mut said = Vec::new();

    std::fs::write(&project, format!("{app}[env\n")).unwrap();
    std::fs::write(sbx.join(GLOBAL_CONFIG), app).unwrap();
    let err = export_profile(proj.path(), "demo", &mut said).unwrap_err();
    assert!(err.contains(PROJECT_CONFIG), "{err}");

    std::fs::remove_file(&project).unwrap();
    std::fs::write(sbx.join(GLOBAL_CONFIG), format!("{app}[env\n")).unwrap();
    let err = export_profile(proj.path(), "demo", &mut said).unwrap_err();
    assert!(err.contains(GLOBAL_CONFIG), "{err}");
    assert_eq!(said, Vec::<String>::new());

    // A profile that is a link to nothing is one that could not be read, whatever is inline.
    let profile = profile_path("demo").unwrap();
    std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(proj.path().join("gone"), &profile).unwrap();
    std::fs::write(&project, app).unwrap();
    let err = export_profile(proj.path(), "demo", &mut said).unwrap_err();
    assert!(err.contains("demo.toml: a link to "), "{err}");
    std::fs::remove_file(&profile).unwrap();

    std::fs::write(&project, format!("{app}[app.demo.env]\nA = 5\n")).unwrap();
    let exported = export_profile(proj.path(), "demo", &mut said)
        .unwrap()
        .unwrap();
    assert!(String::from_utf8(exported).unwrap().contains("\"x\""));
    assert!(
        said.iter().any(|w| w.contains("app.demo.env.A")),
        "{said:?}"
    );
}

/// A `.sbx.toml` is a project's config wherever it sits: one in `apps/`, `bundles/` or
/// `net-groups/` is read as no profile, bundle or group, and with nothing said of it, since nothing
/// is wrong with it. It is a layer to the verbs that write it, and not trusted by location. A
/// project's own app may carry the name, and launches whatever that file holds. A reference to a
/// bundle or a group of that name is told that none can have it, rather than where to write one.
#[test]
fn a_project_config_beside_the_profiles_is_no_profile_bundle_or_group() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    for (dir, shape, text) in [
        ("apps", load::ConfigShape::Profile, "cmd = \"x\"\n"),
        (
            "bundles",
            load::ConfigShape::Bundle,
            "allow = [\"a.test\"]\n",
        ),
        (
            "net-groups",
            load::ConfigShape::Group,
            "entries = [\"a.test\"]\n",
        ),
    ] {
        let dir = sbx.join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("kept.toml"), text).unwrap();
        assert_eq!(load::config_shape(&dir.join("kept.toml")), shape);
        assert!(load::trusted_by_location(&dir.join("kept.toml")));
        let project = dir.join(PROJECT_CONFIG);
        std::fs::write(&project, text).unwrap();
        assert_eq!(load::config_shape(&project), load::ConfigShape::Layer);
        assert!(
            !load::trusted_by_location(&project),
            "{}",
            project.display()
        );
    }
    let names = |r: &Resolved| r.apps.keys().cloned().collect::<Vec<_>>();
    let r = load(proj.path());
    assert_eq!(names(&r), ["kept"]);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let (declared, said) = bundles();
    assert_eq!(declared.keys().collect::<Vec<_>>(), ["kept"]);
    assert!(said.is_empty(), "{said:?}");
    let (groups, said) = net_groups();
    assert_eq!(groups.keys().collect::<Vec<_>>(), ["kept"]);
    assert!(said.is_empty(), "{said:?}");
    assert!(profile_path(".sbx").is_none());
    assert!(undeclarable_apps(&r).is_empty());

    std::fs::write(
        proj.path().join(PROJECT_CONFIG),
        "[app.\".sbx\"]\ncmd = \"y\"\n",
    )
    .unwrap();
    let r = load(proj.path());
    assert_eq!(names(&r), [".sbx", "kept"]);
    assert!(
        r.apps[".sbx"].refusals.is_empty(),
        "{:?}",
        r.apps[".sbx"].refusals
    );
    let exported = export_profile(proj.path(), ".sbx", &mut Vec::new())
        .unwrap()
        .unwrap();
    assert!(String::from_utf8(exported).unwrap().contains("\"y\""));

    std::fs::write(
        sbx.join("apps/kept.toml"),
        "cmd = \"x\"\nuse = [\".sbx\"]\n[network]\nmode = \"deny\"\nallow = [\"@.sbx\"]\n",
    )
    .unwrap();
    let r = load(proj.path());
    let said: Vec<&String> = r.warnings.iter().chain(&r.apps["kept"].warnings).collect();
    for about in ["`use` entry `.sbx`", "group `@.sbx`"] {
        assert!(
            said.iter()
                .any(|w| w.contains(about) && w.contains(FILE_NAME_RULE)),
            "{about}: {said:?}"
        );
    }
    assert!(
        !said.iter().any(|w| w.contains("/.sbx.toml")),
        "no file to write one in is named: {said:?}"
    );
}

/// Every message that names the table an app is declared in spells its header as TOML reads it, so
/// one copied into a file declares that app: `[app.my.app]` would be a table of an app `my`.
#[test]
fn every_message_spells_an_apps_table_as_toml_reads_it() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    /// The app each `[app.…]` header of `said` declares, read back as TOML: the shortest text that
    /// closes on a bracket and parses, or nothing for one that never does.
    fn declared(said: &str) -> Vec<String> {
        let headers = said.match_indices("[app.").map(|(at, _)| &said[at..]);
        headers
            .filter_map(|from| {
                let ends = from.match_indices(']').map(|(end, _)| &from[..=end]);
                ends.filter_map(|header| header.parse::<toml::Table>().ok())
                    .find_map(|doc| {
                        let (name, held) = doc["app"].as_table()?.iter().next()?;
                        held.as_table()?.is_empty().then(|| name.clone())
                    })
            })
            .collect()
    }
    let _lock = env_lock();
    let (cfg_home, proj) = (TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _state = EnvVar::set("XDG_STATE_HOME", cfg_home.join("state"));
    let _data = EnvVar::set("SBX_DATA_DIR", cfg_home.join("data"));
    let sbx = cfg_home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    std::fs::write(sbx.join("bundles/b.toml"), "deny = [\"x.test\"]\n").unwrap();
    std::fs::write(sbx.join("apps/in.way.toml"), "cmd = [\"x\"\n").unwrap();

    // An inline app of the global config, whatever its name, under each remedy: a name no profile
    // carries, one a loaded profile provides, one whose profile does not load. The last two have
    // none, and the table is named once.
    let held = BTreeMap::from([("he.ld".to_string(), RawApp::default())]);
    for name in ["a/b", "[0]", "a\"b", "he.ld", "in.way", "my.app", "demo"] {
        let inline = BTreeMap::from([(name.to_string(), RawApp::default())]);
        let said = load::inline_apps_ignored(&inline, &held);
        assert_eq!(said.len(), 1, "{said:?}");
        let found = declared(&said[0]);
        let named = if ["my.app", "demo"].contains(&name) {
            1
        } else {
            2
        };
        assert!(
            found.len() == named && found.iter().all(|n| n == name),
            "{said:?}"
        );
    }
    for name in ["my.app", ".sbx", "demo"] {
        assert_eq!(declared(&load::nothing_to_export(name)), [name]);
        // A project's app: the label of a warning, and where a refusal says to write a table.
        let project = format!(
            "[app.\"{name}\"]\ncmd = \"x\"\nbnds = 1\nuse = [\"b\"]\nnetwork = \"allow\"\n"
        );
        let resolved = crate::config::load_as(
            proj.path(),
            project.as_bytes(),
            crate::trust::TrustState::Trusted,
        )
        .expect("the project parses");
        let app = &resolved.apps[name];
        for (said, what) in [(&app.warnings, "`bnds`"), (&app.refusals, "have no table")] {
            let said = said.iter().find(|w| w.contains(what)).expect(what);
            assert_eq!(declared(said), [name], "{said}");
        }
    }
    assert!(load::nothing_to_export("demo").contains("an inline [app.demo] in"));
    assert!(!apps::app_source("f", "a\u{202e}\u{1b}b").contains(['\u{202e}', '\u{1b}']));
}

/// A task that may run an interpreter is warned about where its layer's warnings are kept: the
/// configuration's for a file's own task, the app's for an app's and for one a bundle brings it,
/// labelled by the file or the bundle, once for each list that holds one. Another app's are free of
/// it, and so is a task the load leaves out.
#[test]
fn a_task_that_may_run_an_interpreter_is_warned_about_in_its_own_layer() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    let task = |at: &str, name: &str| {
        format!(
            "[{at}task.{name}]\ncmd = [\"make\"]\nspawn = [\"ls\", \"/bin/bash\"]\n\
             [{at}task.{name}.exec.ls]\nspawn = [\"python3\"]\n\
             [{at}task.{name}out]\nspawn = [\"sh\"]\n"
        )
    };
    std::fs::write(sbx.join("sbx.toml"), task("", "g")).unwrap();
    std::fs::write(sbx.join("bundles/b.toml"), task("", "b")).unwrap();
    let profile = format!("cmd = \"x\"\nuse = [\"b\"]\n{}", task("", "a"));
    std::fs::write(sbx.join("apps/my.toml"), profile).unwrap();
    std::fs::write(sbx.join("apps/other.toml"), "cmd = \"x\"\n").unwrap();
    let project = format!(
        "{}[app.in]\ncmd = \"x\"\n{}",
        task("", "p"),
        task("app.in.", "i")
    );
    let resolved = crate::config::load_as(
        proj.path(),
        project.as_bytes(),
        crate::trust::TrustState::Trusted,
    )
    .expect("the project parses");
    let expect = |warnings: &[String], tasks: &[(&str, &str)]| {
        let mut wanted: Vec<String> = tasks
            .iter()
            .flat_map(|(label, name)| {
                [
                    "`spawn` lists `bash`",
                    "`[exec.ls]`'s `spawn` lists `python3`",
                ]
                .map(|list| format!("{label}: task `{name}`: {list}"))
            })
            .collect();
        let mut said: Vec<String> = warnings
            .iter()
            .filter_map(|w| w.split_once(" — an interpreter concedes"))
            .map(|(list, _)| list.to_string())
            .collect();
        wanted.sort();
        said.sort();
        assert_eq!(said, wanted);
    };
    expect(
        &resolved.warnings,
        &[(GLOBAL_CONFIG, "g"), (PROJECT_CONFIG, "p")],
    );
    expect(
        &resolved.apps["my"].warnings,
        &[("apps/my.toml", "a"), ("bundle `b`", "b")],
    );
    expect(
        &resolved.apps["in"].warnings,
        &[(".sbx.toml [app.in]", "i")],
    );
    expect(&resolved.apps["other"].warnings, &[]);
}

/// Every table that is one entry among others, or one form of an entry, names a key it does not
/// know: a bind, an `[open]` handler, a `[service]` with its `enable` and `ready`, an inline flake,
/// a package source, a `[secret.defaults]` with each resolver's binding, a task's parameter and its
/// credential. In every place such a table is read, once, and by the bundle when one brought it;
/// in an untrusted project too, but for the tasks, named there as a whole.
#[test]
fn every_table_of_an_entry_names_the_key_it_does_not_know() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    use crate::trust::TrustState;
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    // The tables under the prefix `p`, at `at`, and the place each names its `<p>typo` under.
    let binds =
        |p: &str| format!("binds = [{{ path = \"/{p}\", {p}typo = 1 }}, {{ {p}typo = 1 }}]\n");
    let entries = |at: &str, p: &str| {
        let cond = format!("{{ env = \"A\", not = \"0\", {p}typo = 1 }}");
        let mut text = format!(
            "[{at}open.{p}op]\ncmd = [\"true\"]\n{p}typo = 1\n\
             [{at}service.{p}sv]\ncmd = [\"true\"]\n{p}typo = 1\nenable = {cond}\n\
             ready = {{ tcp = 81, {p}typo = 1 }}\n\
             [{at}service.{p}all]\ncmd = [\"true\"]\nenable = [{cond}]\n\
             [{at}flakes.{p}fl]\nflake = \"{{ }}\"\n{p}typo = 1\n"
        );
        for kind in ["tarball", "deb", "appimage", "binary"] {
            text += &format!("[{at}{kind}.{p}{kind}]\nlibs = [\"x\"]\n{p}typo = 1\n");
        }
        text
    };
    let defaults = |at: &str, p: &str| {
        format!(
            "[{at}secret.defaults]\n{p}typo = 1\nsops = {{ file = \"a\", {p}typo = 1 }}\n\
             env = {{ case = \"asis\", {p}typo = 1 }}\nfile = {{ dir = \"/a\", {p}typo = 1 }}\n\
             resolver.zz = {{ {p}typo = 1 }}\n"
        )
    };
    let tasks = |at: &str, p: &str| {
        format!(
            "[{at}task.{p}t]\ncmd = [\"echo\", \"{{x}}\"]\n\
             params.x = {{ match = \"a\", {p}typo = 1 }}\n\
             secret.PG = {{ from = \"env://A\", {p}typo = 1 }}\n"
        )
    };
    let in_entries = |p: &str| {
        let mut under = vec![format!("`[open.{p}op]`"), format!("`[flakes.{p}fl]`")];
        under.extend(["", ".enable", ".ready"].map(|at| format!("`[service.{p}sv{at}]`")));
        under.push(format!("`[service.{p}all.enable]`"));
        under.extend(
            ["tarball", "deb", "appimage", "binary"].map(|kind| format!("`[{kind}.{p}{kind}]`")),
        );
        under
    };
    let in_binds = |p: &str| {
        let unnamed = "a `binds` entry that names no `path`".to_string();
        vec![format!("the `binds` entry `/{p}`"), unnamed]
    };
    let in_defaults = |_: &str| {
        ["", ".sops", ".env", ".file", ".resolver.zz"]
            .map(|at| format!("`[secret.defaults{at}]`"))
            .to_vec()
    };
    // What is named of a project no one trusted: its packages, each withheld on its own. A table
    // dropped whole is named so, and not key by key.
    let in_packages = |p: &str| {
        let mut under = in_entries(p);
        under.retain(|at| !at.starts_with("`[open") && !at.starts_with("`[service"));
        under
    };
    let in_tasks = |p: &str| {
        ["params.x", "secret.PG"]
            .map(|at| format!("`[task.{p}t.{at}]`"))
            .to_vec()
    };
    let expect = |warnings: &[String], label: &str, p: &str, places: Vec<Vec<String>>| {
        let mut wanted: Vec<String> = places
            .concat()
            .iter()
            .map(|under| format!("{label}: ignoring unknown key `{p}typo` under {under} — "))
            .collect();
        wanted.sort();
        let mut said: Vec<&String> = warnings
            .iter()
            .filter(|w| w.contains(&format!("`{p}typo`")))
            .collect();
        said.sort();
        assert_eq!(
            said.len(),
            wanted.len(),
            "{label}: {said:#?}\nfor {wanted:#?}"
        );
        for (said, wanted) in said.iter().zip(&wanted) {
            assert!(said.starts_with(wanted.as_str()), "{said}\nfor {wanted}");
        }
    };

    std::fs::write(
        sbx.join("sbx.toml"),
        [
            binds("g"),
            entries("", "g"),
            defaults("", "g"),
            tasks("", "g"),
        ]
        .concat(),
    )
    .unwrap();
    std::fs::write(
        sbx.join("bundles/b.toml"),
        [entries("", "b"), defaults("", "b"), tasks("", "b")].concat(),
    )
    .unwrap();
    // One app declares every table itself; the other takes the bundle's `[secret.defaults]`.
    let head = "cmd = [\"true\"]\n";
    std::fs::write(
        sbx.join("apps/own.toml"),
        [
            head.into(),
            binds("a"),
            entries("", "a"),
            defaults("", "a"),
            tasks("", "a"),
        ]
        .concat(),
    )
    .unwrap();
    std::fs::write(
        sbx.join("apps/uses.toml"),
        [
            head.into(),
            "use = [\"b\"]\n".into(),
            binds("u"),
            entries("", "u"),
        ]
        .concat(),
    )
    .unwrap();
    let at = "app.proj.";
    let project = [
        binds("p"),
        entries("", "p"),
        defaults("", "p"),
        tasks("", "p"),
        format!("[app.proj]\n{head}use = [\"b\"]\n"),
        binds("i"),
        entries(at, "i"),
        tasks(at, "i"),
    ]
    .concat();
    let all = |p: &str| vec![in_binds(p), in_entries(p), in_defaults(p), in_tasks(p)];
    for state in [TrustState::Trusted, TrustState::Untrusted] {
        let resolved = crate::config::load_as(proj.path(), project.as_bytes(), state)
            .expect("the project parses");
        let trusted = state == TrustState::Trusted;
        expect(&resolved.warnings, GLOBAL_CONFIG, "g", all("g"));
        let own = if trusted {
            all("p")
        } else {
            vec![in_packages("p")]
        };
        expect(&resolved.warnings, PROJECT_CONFIG, "p", own);

        expect(
            &resolved.apps["own"].warnings,
            "apps/own.toml",
            "a",
            all("a"),
        );
        let uses = &resolved.apps["uses"].warnings;
        expect(
            uses,
            "apps/uses.toml",
            "u",
            vec![in_binds("u"), in_entries("u")],
        );
        let brought = || vec![in_entries("b"), in_defaults("b"), in_tasks("b")];
        expect(uses, "bundle `b`", "b", brought());

        let app = &resolved.apps["proj"].warnings;
        let own = if trusted {
            vec![in_binds("i"), in_entries("i"), in_tasks("i")]
        } else {
            vec![in_packages("i")]
        };
        expect(app, ".sbx.toml [app.proj]", "i", own);
        expect(
            app,
            "bundle `b`",
            "b",
            if trusted { brought() } else { Vec::new() },
        );
    }

    // A bundle's bindings are named by the bundle for what else is said of them.
    let resolved = crate::config::load(proj.path());
    let unclaimed = "bundle `b`: `[secret.defaults.resolver.zz]`: no installed resolver plugin";
    let uses = &resolved.apps["uses"].warnings;
    assert!(uses.iter().any(|w| w.starts_with(unclaimed)), "{uses:#?}");
}

/// A resolver table two files dress, an app over its bundle or a bundle over an earlier one, names
/// the keys sbx does not know in each: one the bundle misspells is not lost under the app's own. A
/// table that is replaced whole says nothing. `sbx bundle` names every such key of a bundle, in the
/// tables of its secrets and its tasks too, whether an app uses it or not.
#[test]
fn each_file_that_dresses_a_resolver_table_names_its_unknown_keys() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let (apps, bundles) = (
        cfg_home.path().join("sbx/apps"),
        cfg_home.path().join("sbx/bundles"),
    );
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::create_dir_all(&bundles).unwrap();
    let resolve = "resolve = [\"true\"]\n";
    let mut failed = Vec::new();
    for kind in ["tarball", "deb", "appimage", "binary"] {
        let line = |source: &str| format!("[packages]\nx = \"{kind}:{source}\"\n");
        let url = "https://a.test/x";
        // What the first bundle, the second and the app write, and who names which key.
        for (what, first, second, app, named) in [
            (
                "the app dresses the bundle's table",
                format!("{}[{kind}.x]\n{resolve}lisb = 1\n", line("resolve")),
                String::new(),
                format!("[{kind}.x]\nmian = 1\nlisb = 1\n"),
                &[
                    ("bundle `one`", "lisb"),
                    ("apps/p.toml", "mian"),
                    ("apps/p.toml", "lisb"),
                ][..],
            ),
            (
                "a bundle dresses an earlier one's",
                format!("{}[{kind}.x]\n{resolve}lisb = 1\n", line("resolve")),
                format!("[{kind}.x]\nmian = 1\n"),
                String::new(),
                &[("bundle `one`", "lisb"), ("bundle `two`", "mian")],
            ),
            (
                "the app replaces the bundle's",
                format!("{}[{kind}.x]\n{resolve}lisb = 1\n", line("resolve")),
                String::new(),
                format!("{}[{kind}.x]\n{resolve}mian = 1\n", line("resolve")),
                &[("apps/p.toml", "mian")],
            ),
            (
                "the app's line leaves the bundle's table dressing it",
                format!("{}[{kind}.x]\nlisb = 1\n", line(url)),
                String::new(),
                line("https://b.test/x"),
                &[("bundle `one`", "lisb")],
            ),
        ] {
            std::fs::write(bundles.join("one.toml"), first).unwrap();
            std::fs::write(bundles.join("two.toml"), second).unwrap();
            let head = "cmd = [\"true\"]\nuse = [\"one\", \"two\"]\n";
            std::fs::write(apps.join("p.toml"), format!("{head}{app}")).unwrap();
            let resolved = crate::config::load(proj.path());
            let mut said: Vec<_> = resolved.apps["p"]
                .warnings
                .iter()
                .filter(|w| w.contains("unknown key"))
                .map(|w| w.split(" — ").next().unwrap_or_default().to_string())
                .collect();
            said.sort();
            let mut wanted: Vec<_> = named
                .iter()
                .map(|(by, key)| format!("{by}: ignoring unknown key `{key}` under `[{kind}.x]`"))
                .collect();
            wanted.sort();
            if said != wanted {
                failed.push(format!("{kind}, {what}:\n  {said:?}\n  {wanted:?}"));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));

    std::fs::remove_file(apps.join("p.toml")).unwrap();
    std::fs::write(
        bundles.join("one.toml"),
        "top = 1\n[deb.x]\nlisb = 1\n[service.s]\ncmd = [\"true\"]\nstypo = 1\n\
         [secret.\"h.test\"]\nfrom = \"env://A\"\nhtypo = 1\n\
         [task.t]\ncmd = [\"true\"]\nttypo = 1\n\
         [reserve.\"r.test\"]\nby = [\"git\"]\nrtypo = 1\n",
    )
    .unwrap();
    let (_, said) = crate::config::bundles();
    for key in ["top", "lisb", "stypo", "ttypo", "rtypo"] {
        let named = said
            .iter()
            .filter(|w| w.starts_with(&format!("bundle `one`: ignoring unknown key `{key}`")));
        assert_eq!(named.count(), 1, "{key}: {said:#?}");
    }
    let dropped = "bundle `one`: ignoring secret for `h.test` — unknown key `htypo` ";
    let named = said.iter().filter(|w| w.starts_with(dropped)).count();
    assert_eq!(named, 1, "{said:#?}");
}

/// A bundle both layers of an app name, its profile and the project's `[app.<name>]`, is read once
/// for each, and what is said of it is said once: the keys it misspells, at its top and in its
/// tables, the refusal of a name nothing declares, and the egress entries that find no table. Two
/// of its entries refused in the same words are two faults all the same. The task it brings twice
/// replaces nothing, where the one of another bundle does. What each layer is told of its own stays
/// apart.
#[test]
fn a_bundle_both_layers_of_an_app_name_is_told_of_once() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    std::fs::create_dir_all(sbx.join("apps")).unwrap();
    std::fs::create_dir_all(sbx.join("bundles")).unwrap();
    std::fs::write(
        sbx.join("bundles/b.toml"),
        "top = 1\ndeny = [\"*\", \"*:443\"]\n[service.s]\ncmd = [\"true\"]\nstypo = 1\n\
         [secret.\"h.test\"]\nfrom = \"env://A\"\nhtypo = 1\n\
         [task.t]\ncmd = [\"true\"]\nttypo = 1\n",
    )
    .unwrap();
    // One task name two other bundles share, each used by one layer.
    for bundle in ["c", "d"] {
        let task = "[task.r]\ncmd = [\"true\"]\n";
        std::fs::write(sbx.join(format!("bundles/{bundle}.toml")), task).unwrap();
    }
    std::fs::write(sbx.join("bundles/open.toml"), "allow = [\"a.test\"]\n").unwrap();
    let network = "network = { mode = \"deny\" }\n";
    let uses = "cmd = [\"true\"]\nuse = [\"b\", \"nope\", \"c\"]\nowntypo = 1\n";
    std::fs::write(sbx.join("apps/q.toml"), format!("{uses}{network}")).unwrap();
    let bare = "cmd = [\"true\"]\nuse = [\"open\"]\n";
    std::fs::write(sbx.join("apps/bare.toml"), bare).unwrap();
    let uses = uses.replace("\"c\"", "\"d\"");
    let resolved = crate::config::load_as(
        proj.path(),
        format!("[app.q]\n{uses}{network}[app.bare]\n{bare}").as_bytes(),
        crate::trust::TrustState::Trusted,
    )
    .expect("the project parses");
    let app = &resolved.apps["q"];
    let (warnings, refusals) = (&app.warnings, &app.refusals);
    for (said, about, times) in [
        (warnings, "`top`", 1),
        (warnings, "`stypo`", 1),
        (warnings, "`htypo`", 1),
        (warnings, "`ttypo`", 1),
        (warnings, "uses bundle `nope`", 1),
        (refusals, "uses bundle `nope`", 1),
        (warnings, "apps/q.toml: ignoring unknown key `owntypo`", 1),
        (warnings, "[app.q]: ignoring unknown key `owntypo`", 1),
        (warnings, "task `t` overrides", 0),
        (warnings, "bundle `d`: task `r` overrides", 1),
        (warnings, "bundle `b`: ignoring deny entry", 2),
        (refusals, "bundle `b`: ignoring deny entry", 2),
        (
            &resolved.apps["bare"].warnings,
            "declares no `[network]` table",
            1,
        ),
    ] {
        let named = said.iter().filter(|line| line.contains(about)).count();
        assert_eq!(named, times, "{about}: {warnings:#?}\n{refusals:#?}");
    }
}

/// A tool is one name over every table it is declared in: the source an app writes stands over a
/// bundle's, and a later bundle's over an earlier one's, whether each is a `[packages]` line or a
/// `[flakes]` table. What is replaced says nothing, the table that held its `resolve` included, and
/// what still dresses the source that stands is kept. A resolver table its own bundle never called
/// for is that bundle's mistake, and is named as one.
#[test]
fn a_tool_is_replaced_by_name_over_every_table() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let apps = cfg_home.path().join("sbx/apps");
    let bundles = cfg_home.path().join("sbx/bundles");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::create_dir_all(&bundles).unwrap();

    let line = |source: &str| format!("[packages]\nx = \"{source}\"\n");
    let flake = |whose: &str| format!("[flakes.x]\nflake = \"{{ }}\"\nattr = \"{whose}\"\n");
    let table = |label: &str, whose: &str, decor: &str| {
        format!("[{label}.x]\nresolve = [\"{whose}\"]\n{decor}\n")
    };
    let libs = "libs = [\"zlib\"]";
    // What the lower side declares, what the higher one does, the source that stands with the
    // decoration it keeps, and what is said of the tool.
    let mut cases: Vec<(String, String, String, &str)> = vec![
        (flake("low"), line("nix:y"), "nix:y".into(), ""),
        (line("nix:y"), flake("high"), "flake:high".into(), ""),
        (flake("low"), flake("high"), "flake:high".into(), ""),
        (
            line("nix:y") + &flake("low"),
            line("nix:z"),
            "nix:z".into(),
            "",
        ),
    ];
    for (label, url) in [
        ("tarball", "tarball:https://example.com/x.tar.gz"),
        ("deb", "deb:https://example.com/x.deb"),
        ("appimage", "appimage:https://example.com/x.AppImage"),
        ("binary", "binary:https://example.com/x"),
    ] {
        let resolved = line(&format!("{label}:resolve"));
        let bare = resolved.clone() + &table(label, "low", "");
        let low = resolved.clone() + &table(label, "low", libs);
        let other = if label == "deb" { "tarball" } else { "deb" };
        let moved = line(&format!("{other}:resolve")) + &table(other, "high", "");
        cases.extend([
            (low.clone(), line("nix:y"), "nix:y".into(), ""),
            // Declared both ways by the higher side, whose flake is the one that stands.
            (
                low.clone(),
                resolved.clone() + &flake("high"),
                "flake:high".into(),
                "`x` is declared as both",
            ),
            (low.clone(), flake("high"), "flake:high".into(), ""),
            (low.clone(), moved, format!("{other}:high"), ""),
            (low.clone(), resolved, format!("{label}:low zlib"), ""),
            (
                low.clone(),
                table(label, "high", ""),
                format!("{label}:high"),
                "",
            ),
            // A table with no `resolve` dresses the source below rather than declaring one.
            (
                low.clone(),
                format!("[{label}.x]\nlibs = [\"gtk3\"]\n"),
                format!("{label}:low gtk3"),
                "",
            ),
            (low, line(url), format!("{url} zlib"), ""),
            (bare, line(url), url.to_string(), ""),
            (
                table(label, "low", ""),
                line("nix:y"),
                "nix:y".into(),
                "bundle `b1`: ignoring [",
            ),
            (
                line("nix:y") + &table(label, "low", ""),
                line("nix:z"),
                "nix:z".into(),
                "bundle `b1`: ignoring [",
            ),
        ]);
        if label != "binary" {
            let low = line(&format!("{label}:resolve")) + &table(label, "low", "main = \"bin/x\"");
            cases.push((low.clone(), line(url), format!("{url} bin/x"), ""));
            let decor = format!("[{label}.x]\nlibs = [\"gtk3\"]\n");
            cases.push((
                low.clone(),
                decor.clone(),
                format!("{label}:low gtk3 bin/x"),
                "",
            ));
            cases.push((low, line(url) + &decor, format!("{url} gtk3 bin/x"), ""));
            let low = line(&format!("{label}:resolve")) + &table(label, "low", libs);
            let decor = format!("[{label}.x]\nmain = \"bin/y\"\n");
            cases.push((low, decor, format!("{label}:low zlib bin/y"), ""));
        }
    }
    for (low, high, stands, said) in cases {
        for over in ["an app", "a later bundle"] {
            let (own, second) = match over {
                "an app" => (high.as_str(), ""),
                _ => ("", high.as_str()),
            };
            std::fs::write(bundles.join("b1.toml"), &low).unwrap();
            std::fs::write(bundles.join("b2.toml"), second).unwrap();
            let app = format!("cmd = [\"true\"]\nuse = [\"b1\", \"b2\"]\n{own}");
            std::fs::write(apps.join("p.toml"), app).unwrap();
            let resolved = crate::config::load(proj.path());
            let app = &resolved.apps["p"];
            let what = format!("{over}:\n{low}--\n{high}{:#?}", app.warnings);
            let found = pkg(&app.packages, "x").unwrap_or_else(|| panic!("{what}"));
            let source = match &found.backend {
                Backend::TarballResolve { command }
                | Backend::DebResolve { command }
                | Backend::AppImageResolve { command }
                | Backend::BinaryResolve { command } => command.join(" "),
                other => other.locator().to_string(),
            };
            let mut shown = format!("{}:{source}", found.backend.label());
            for decor in found.libs.iter().chain([&found.main]) {
                if !decor.is_empty() {
                    shown = format!("{shown} {decor}");
                }
            }
            assert_eq!(shown, stands, "{what}");
            match said {
                "" => assert!(app.warnings.is_empty(), "{what}"),
                said => assert!(
                    app.warnings.len() == 1 && app.warnings[0].contains(said),
                    "{what}"
                ),
            }
        }
    }
}

/// A resolver table an app writes over its bundle's holds fields of both files, and a warning about
/// one names the file that wrote it: the bundle for its `resolve`, its `main` and a key sbx does
/// not know, the app for its `libs` and for the table, which is the one on top.
#[test]
fn a_field_of_a_resolver_table_is_named_by_the_file_that_wrote_it() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    for dir in ["apps", "bundles"] {
        std::fs::create_dir_all(sbx.join(dir)).unwrap();
    }
    let (bundle, app) = ("bundle `b`: ", "apps/p.toml: ");
    for label in ["tarball", "deb", "appimage"] {
        let calls = format!("[packages]\nx = \"{label}:resolve\"\n");
        let fixed = "[packages]\nx = \"nix:y\"\n".to_string();
        for (packages, low, high, named) in [
            (
                &calls,
                "resolve = [\"\"]",
                "libs = [\"gtk3\"]",
                vec![(bundle, "`resolve`")],
            ),
            (
                &calls,
                "libs = [\"zlib\"]",
                "main = \"bin/y\"",
                vec![(app, "`resolve`")],
            ),
            (
                &calls,
                "resolve = [\"low\"]\nmain = \"/x\"",
                "libs = [\"gtk3\"]",
                vec![(bundle, "ignoring `main`")],
            ),
            (
                &calls,
                "resolve = [\"low\"]\nlibs = [\"a b\"]",
                "main = \"bin/y\"",
                vec![(bundle, "library attribute `a b`")],
            ),
            (
                &calls,
                "resolve = [\"low\"]",
                "libs = [\"a b\"]",
                vec![(app, "library attribute `a b`")],
            ),
            (
                &calls,
                "resolve = [\"low\"]",
                "main = \"/x\"",
                vec![(app, "ignoring `main`")],
            ),
            (
                &calls,
                "resolve = [\"low\"]\nmian = \"x\"",
                "libs = [\"gtk3\"]",
                vec![(bundle, "`mian`")],
            ),
            (
                &calls,
                "resolve = [\"low\"]\nmian = \"x\"",
                "lisb = [\"gtk3\"]",
                vec![(app, "`lisb`")],
            ),
            // The app writes no table: the bundle's is the one with no `resolve`.
            (&calls, "libs = [\"zlib\"]", "", vec![(bundle, "`resolve`")]),
            // The bundle calls for no resolver, and its package is not one `libs` dresses.
            (
                &fixed,
                "resolve = [\"low\"]",
                "libs = [\"gtk3\"]",
                vec![(bundle, "no matching"), (app, "is a `nix` package")],
            ),
        ] {
            let table = |body: &str| format!("[{label}.x]\n{body}\n");
            std::fs::write(
                sbx.join("bundles/b.toml"),
                format!("{packages}{}", table(low)),
            )
            .unwrap();
            let high_table = if high.is_empty() {
                String::new()
            } else {
                table(high)
            };
            let own = format!("cmd = [\"true\"]\nuse = [\"b\"]\n{high_table}");
            std::fs::write(sbx.join("apps/p.toml"), own).unwrap();
            let resolved = crate::config::load(proj.path());
            let warnings = &resolved.apps["p"].warnings;
            for (whose, said) in named {
                assert!(
                    warnings
                        .iter()
                        .any(|w| w.starts_with(whose) && w.contains(said))
                        && !warnings
                            .iter()
                            .any(|w| !w.starts_with(whose) && w.contains(said)),
                    "{label}: {low} under {high}: {warnings:#?}"
                );
            }
        }
    }
}

/// What a bundle brings an app is named by the bundle when the loader ignores a key of it or
/// drops it, in the app's notes, at both app layers: a host secret's drop, for a key sbx does not
/// know and for a source it lacks (in both table forms), a task's unknown key, and a task's drop,
/// for a value and for such a key of its `inject`. The same
/// written in the app keeps the app's file; a host or a task the app declares itself shadows the
/// bundle's, which then says nothing of its own; of two bundles declaring one host, the later's
/// entry is the one named. A write into the bundle file notes an unknown key in the words the
/// loader then prints.
#[test]
fn what_a_bundle_brings_is_named_by_the_bundle_when_the_loader_drops_it() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let apps = cfg_home.path().join("sbx/apps");
    let bundles = cfg_home.path().join("sbx/bundles");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::create_dir_all(&bundles).unwrap();
    // A sound secret's fields, from the environment variable `var` into the header `header`.
    let sound = |var: &str, header: &str| {
        format!("from = \"env://{var}\"\nheader = \"{header}\"\ntype = \"bearer\"\n")
    };
    // The five cells, under the host prefix `h` and the task names `t` and `{t}drop`.
    let cells = |h: &str, t: &str| {
        format!(
            "[secret.\"{h}.example\"]\n{}{h}typo = 1\n\
             [[secret.\"{h}drop.example\"]]\nheader = \"X-A\"\n\
             [task.{t}]\ncmd = [\"true\"]\nnetwork = [\"i.example\"]\n{t}typo = 1\n\
             [task.{t}.inject.\"i.example\"]\n{}{t}ityp = 1\n\
             [task.{t}drop]\ncmd = [\"true\"]\nstdout = \"bogus\"\n",
            sound("B", "X-A"),
            sound("I", "X-I"),
        )
    };
    let shadowed = "[secret.\"shadow.example\"]\nheader = \"X-S\"\n\
                    [task.shadowed]\ncmd = [\"true\"]\nstdout = \"bogus\"\n";
    // Two entries writing one header, the later overriding the earlier.
    let dup = format!(
        "[[secret.\"dup.example\"]]\n{}[[secret.\"dup.example\"]]\n{}",
        sound("D", "X-D"),
        sound("E", "X-D")
    );
    std::fs::write(
        bundles.join("b.toml"),
        format!(
            "{}{shadowed}[secret.\"both.example\"]\n{}{dup}",
            cells("b", "bt"),
            sound("B", "X-B")
        ),
    )
    .unwrap();
    std::fs::write(
        bundles.join("c.toml"),
        format!(
            "[secret.\"both.example\"]\n{}ctypo = 1\n",
            sound("C", "X-C")
        ),
    )
    .unwrap();
    let own = format!(
        "[secret.\"shadow.example\"]\n{}[task.shadowed]\ncmd = [\"true\"]\n",
        sound("S", "X-S")
    );
    std::fs::write(
        apps.join("usesb.toml"),
        format!(
            "cmd = [\"true\"]\nuse = [\"b\", \"c\"]\n{}{own}[task.global]\ncmd = [\"false\"]\n",
            cells("a", "at")
        ),
    )
    .unwrap();
    let said = |label: &str, h: &str, t: &str| {
        [
            format!("{label}: ignoring secret for `{h}.example` — unknown key `{h}typo` "),
            format!("{label}: ignoring secret for `{h}drop.example`"),
            format!("{label}: ignoring unknown key `{t}typo` under `[task.{t}]`"),
            format!("{label}: ignoring task `{t}` — unknown key `{t}ityp` "),
            format!("{label}: ignoring task `{t}drop`"),
        ]
    };
    let expect = |warnings: &[String], app_label: &str| {
        let mut wanted = said("bundle `b`", "b", "bt").to_vec();
        wanted.extend(said(app_label, "a", "at"));
        wanted.push("bundle `c`: ignoring secret for `both.example` — unknown key `ctypo` ".into());
        wanted.push("bundle `b`: a later secret overrides an earlier one for `X-D`".into());
        for line in &wanted {
            assert!(
                warnings.iter().any(|w| w.starts_with(line.as_str())),
                "{line:?} in {warnings:#?}"
            );
        }
        for w in warnings {
            assert!(
                !(w.starts_with(app_label) && (w.contains("bt") || w.contains("b.example"))),
                "a bundle's entry named by the app: {w}"
            );
            assert!(
                !w.contains("ignoring task `shadowed`") && !w.contains("`shadow.example` —"),
                "a shadowed entry of the bundle said something: {w}"
            );
        }
    };
    let resolved = crate::config::load(proj.path());
    expect(&resolved.apps["usesb"].warnings, "apps/usesb.toml");

    // A project app pulling the same bundles, resolved as a trusted project's.
    let project = format!(
        "[app.proj]\ncmd = [\"true\"]\nuse = [\"b\", \"c\"]\n{}{}",
        cells("a", "at")
            .replace("[secret.", "[app.proj.secret.")
            .replace("[task.", "[app.proj.task."),
        own.replace("[secret.", "[app.proj.secret.")
            .replace("[task.", "[app.proj.task."),
    )
    .replace("[[secret.", "[[app.proj.secret.");
    let resolved = crate::config::load_as(
        proj.path(),
        project.as_bytes(),
        crate::trust::TrustState::Trusted,
    )
    .expect("the project parses");
    expect(&resolved.apps["proj"].warnings, ".sbx.toml [app.proj]");

    // A trusted project's overlay of the profile pulling a bundle whose task replaces the
    // profile's own: the replacing task is the bundle's, and so is the label.
    std::fs::write(bundles.join("g.toml"), "[task.global]\ncmd = [\"true\"]\n").unwrap();
    let resolved = crate::config::load_as(
        proj.path(),
        b"[app.usesb]\nuse = [\"g\"]\n",
        crate::trust::TrustState::Trusted,
    )
    .expect("the project parses");
    let replaced = "bundle `g`: task `global` overrides an earlier declaration";
    assert!(
        resolved.apps["usesb"]
            .warnings
            .iter()
            .any(|w| w.starts_with(replaced)),
        "{replaced:?} in {:#?}",
        resolved.apps["usesb"].warnings
    );

    // A write into a bundle file notes an unknown key in the words the loader prints where an app
    // pulls the bundle in.
    let w = bundles.join("w.toml");
    std::fs::write(
        &w,
        "[open.wo]\ncmd = [\"true\"]\n[task.wt]\ncmd = [\"true\"]\n",
    )
    .unwrap();
    std::fs::write(apps.join("usesw.toml"), "cmd = [\"true\"]\nuse = [\"w\"]\n").unwrap();
    let mut notes = Vec::new();
    for key in ["open.wo.wotypo", "task.wt.wttypo"] {
        let written = crate::config::manage::set(&w, key, "1")
            .unwrap_or_else(|e| panic!("{key}: an unknown key is written with a note: {e}"));
        assert_eq!(written.notes.len(), 1, "{key}: {:?}", written.notes);
        assert!(
            written.notes[0].starts_with("bundle `w`: "),
            "{:?}",
            written.notes
        );
        notes.extend(written.notes);
    }
    let resolved = crate::config::load(proj.path());
    for note in &notes {
        assert!(
            resolved.apps["usesw"].warnings.contains(note),
            "{note:?} in {:#?}",
            resolved.apps["usesw"].warnings
        );
    }
}

/// An app's task that replaces a baseline one of the same name is named, where the app is folded
/// onto the baseline, by where it was declared: the bundle that brought it, or the app, whichever
/// layer of the app declared it. A replacement inside one layer keeps the label the loader gives
/// it.
#[test]
fn an_app_task_replacing_a_baseline_one_is_named_where_it_was_declared() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let sbx = cfg_home.path().join("sbx");
    std::fs::create_dir_all(sbx.join("apps")).unwrap();
    std::fs::create_dir_all(sbx.join("bundles")).unwrap();
    let task = |name: &str| format!("[task.{name}]\ncmd = [\"true\"]\n");
    let write = |path: &str, text: String| std::fs::write(sbx.join(path), text).unwrap();
    write("sbx.toml", format!("{}{}", task("global"), task("twice")));
    write(
        "bundles/b.toml",
        format!("{}{}", task("global"), task("twice")),
    );
    write(
        "apps/usesb.toml",
        format!("cmd = [\"true\"]\nuse = [\"b\"]\n{}", task("twice")),
    );
    write(
        "apps/own.toml",
        format!("cmd = [\"true\"]\n{}", task("global")),
    );
    let resolved = crate::config::load_as(
        proj.path(),
        b"[task.global]\ncmd = [\"true\"]\n[app.pa]\ncmd = [\"true\"]\n\
          [app.pa.task.twice]\ncmd = [\"true\"]\n",
        crate::trust::TrustState::Trusted,
    )
    .expect("the project parses");
    let replaced = |label: &str, name: &str| {
        format!("{label}: task `{name}` overrides an earlier declaration of the same name")
    };
    // Within the baseline, the project's task replaces the global one under the project's file.
    assert!(
        resolved.warnings.contains(&replaced(".sbx.toml", "global")),
        "{:#?}",
        resolved.warnings
    );
    for (app, wanted) in [
        (
            "usesb",
            [
                replaced("bundle `b`", "global"),
                replaced("app `usesb`", "twice"),
            ],
        ),
        ("own", [replaced("app `own`", "global"), String::new()]),
        ("pa", [replaced("app `pa`", "twice"), String::new()]),
    ] {
        let mut launched = resolved.clone();
        let before = launched.warnings.len();
        launched.merge_app(resolved.apps[app].clone());
        let added = &launched.warnings[before..];
        for line in wanted.iter().filter(|line| !line.is_empty()) {
            assert!(added.contains(line), "{app}: {line:?} in {added:#?}");
        }
        assert!(
            !added.iter().any(|w| w.contains("app overlay")),
            "{app}: {added:#?}"
        );
    }
}

/// What the fold adds to an app beside its secrets and tasks is named by the bundle that brought
/// it when the loader ignores or refuses it, at both app layers: a package, a resolver sentinel
/// without its table, a package colliding with an inline flake, an inline flake, each prebuilt
/// backend's table and a decoration, an `[open]` and a `[service]` entry, an `allow`, `deny` and
/// `mute` entry, a `shared_credential` group and a reservation, whose unknown key is named under
/// the bundle's own table. The same written in the app keeps the app's file, and so does every
/// entry the app declares itself where the bundle declares it too: the app's stands over the
/// bundle's. Of two bundles, the later's table entry and the first's list entry are named. The
/// refusals a bundle's `deny` and `reserve` entries raise carry its label too, and a write into
/// the bundle file notes a reservation's unknown key in the words the loader prints.
#[test]
fn what_a_bundle_folds_into_an_app_is_named_by_the_bundle() {
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    let _lock = env_lock();
    let (cfg_home, data, state, proj) =
        (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
    let _cfg = EnvVar::set("XDG_CONFIG_HOME", cfg_home.path());
    let _data = EnvVar::set("SBX_DATA_DIR", data.path());
    let _state = EnvVar::set("XDG_STATE_HOME", state.path());
    let apps = cfg_home.path().join("sbx/apps");
    let bundles = cfg_home.path().join("sbx/bundles");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::create_dir_all(&bundles).unwrap();
    // Every folded field, each entry spelled with one of the prefixes `ps`: the lists, the
    // packages, then the other tables.
    let lists = |ps: &[&str], mute: &str| {
        let each = |suffix: &str| {
            ps.iter()
                .map(|p| format!("\"{p}{suffix}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "allow = [{}, \"both!!!\"]\ndeny = [{}]\nmute = [{}{mute}]\nshared_credential = [{}]\n",
            each("a!!!"),
            each("d!!!"),
            each("m!!!"),
            ps.iter()
                .map(|p| format!("[\"{p}one.test\"]"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let packages = |ps: &[&str]| {
        ps.iter().fold("[packages]\n".to_string(), |text, p| {
            format!(
                "{text}\"{p} pkg!\" = \"latest\"\n{p}sent = \"deb:resolve\"\n{p}col = \"latest\"\n"
            )
        })
    };
    let env = |ps: &[&str]| {
        ps.iter().fold("[env]\n".to_string(), |text, p| {
            format!("{text}\"{p}=E\" = \"x\"\n")
        })
    };
    let tables = |ps: &[&str], reserve: &str| {
        ps.iter()
            .map(|p| {
                format!(
                    "[flakes.{p}fl]\nflake = \"\"\n[flakes.{p}col]\nflake = \"{{ }}\"\n\
                     [tarball.{p}tar]\n[tarball.{p}dec]\nlibs = [\"x\"]\n[deb.{p}deb]\n\
                     [appimage.{p}img]\n[binary.{p}bin]\n[open.{p}op]\ncmd = []\n\
                     [service.{p}sv]\ncmd = []\n[{reserve}.\"{p}res.test\"]\n{p}typo = 1\n\
                     [{reserve}.\"{p}rk!!!\"]\nby = [\"git\"]\n"
                )
            })
            .collect::<String>()
    };
    std::fs::write(
        bundles.join("b.toml"),
        format!(
            "{}{}{}{}[open.dup]\ncmd = []\n[service.sh]\ncmd = []\n",
            lists(&["b", "s"], ", \"twice!!!\""),
            packages(&["b", "s"]),
            env(&["b", "s"]),
            tables(&["b", "s"], "reserve"),
        ),
    )
    .unwrap();
    std::fs::write(
        bundles.join("c.toml"),
        "mute = [\"twice!!!\"]\n[open.dup]\ncmd = []\n",
    )
    .unwrap();
    std::fs::write(
        apps.join("usesb.toml"),
        format!(
            "cmd = [\"true\"]\nuse = [\"b\", \"c\"]\n[network]\nmode = \"allow\"\n{}{}{}{}\
             [service.sh]\ncmd = [\"true\"]\n",
            lists(&["a", "s"], ""),
            packages(&["a", "s"]),
            env(&["a", "s"]),
            tables(&["a", "s"], "network.reserve"),
        ),
    )
    .unwrap();
    // What the loader says of the entries under the prefix `p`, labelled `label`.
    let said = |label: &str, p: &str, under: &str| {
        [
            format!("ignoring malformed package name `{p} pkg!`"),
            format!("ignoring malformed env key `{p}=E`"),
            format!("ignoring reserve entry — unrecognized entry `{p}rk!!!`"),
            format!("ignoring package `{p}sent`: `deb:resolve` needs a `[deb.{p}sent]` table"),
            format!("`{p}col` is declared as both a [packages] entry and a [flakes] table"),
            format!("ignoring inline flake `{p}fl`: the `flake` field is empty"),
            format!("ignoring [tarball.{p}tar] — it sets nothing"),
            format!("ignoring `libs` in [tarball.{p}dec] — no `{p}dec` in [packages]"),
            format!("ignoring [deb.{p}deb] — it sets nothing"),
            format!("ignoring [appimage.{p}img] — it sets nothing"),
            format!("ignoring [binary.{p}bin] — it sets nothing"),
            format!("ignoring `[open]` entry `{p}op` — it names no program"),
            format!("ignoring `[service]` entry `{p}sv` — it names no program"),
            format!("ignoring allow entry — unrecognized entry `{p}a!!!`"),
            format!("ignoring deny entry — unrecognized entry `{p}d!!!`"),
            format!("ignoring mute entry — unrecognized entry `{p}m!!!`"),
            format!(
                "ignoring a `shared_credential` group naming one host and no wildcard \
                 (`{p}one.test`)"
            ),
            format!("ignoring unknown key `{p}typo` under `[{under}.\"{p}res.test\"]`"),
            format!("ignoring reserve entry `{p}res.test`"),
        ]
        .map(|line| format!("{label}: {line}"))
    };
    let has = |warnings: &[String], line: &str| warnings.iter().any(|w| w.starts_with(line));
    // `own`: the app declares the entries under the prefixes `a` and `s` itself.
    let expect = |warnings: &[String], refusals: &[String], app_label: &str, own: bool| {
        let mut wanted = said("bundle `b`", "b", "reserve").to_vec();
        wanted.push("bundle `c`: ignoring `[open]` entry `dup`".into());
        wanted.push("bundle `b`: ignoring mute entry — unrecognized entry `twice!!!`".into());
        wanted.push(format!(
            "{app_label}: ignoring allow entry — unrecognized entry `both!!!`"
        ));
        if own {
            wanted.extend(said(app_label, "a", "network.reserve"));
            wanted.extend(said(app_label, "s", "network.reserve"));
        } else {
            wanted.extend(said("bundle `b`", "s", "reserve"));
        }
        for line in &wanted {
            assert!(has(warnings, line), "{line:?} in {warnings:#?}");
        }
        for line in [
            "bundle `b`: ignoring deny entry — unrecognized entry `bd!!!`",
            "bundle `b`: ignoring reserve entry — unrecognized entry `brk!!!`",
            "bundle `b`: ignoring reserve entry `bres.test`",
        ] {
            assert!(has(refusals, line), "{line:?} in {refusals:#?}");
        }
        // The entries under the prefix `p`, as a warning quotes them.
        let markers = |p: &str| {
            [
                format!("`{p} pkg!`"),
                format!("`{p}=E`"),
                format!("`{p}rk!!!`"),
                format!("`{p}sent`"),
                format!("`{p}col`"),
                format!("`{p}fl`"),
                format!("[tarball.{p}tar]"),
                format!("[tarball.{p}dec]"),
                format!("[deb.{p}deb]"),
                format!("[appimage.{p}img]"),
                format!("[binary.{p}bin]"),
                format!("`{p}op`"),
                format!("`{p}sv`"),
                format!("`{p}a!!!`"),
                format!("`{p}d!!!`"),
                format!("`{p}m!!!`"),
                format!("`{p}one.test`"),
                format!("\"{p}res.test\""),
                format!("`{p}res.test`"),
            ]
        };
        let quotes = |w: &str, p: &str| markers(p).iter().any(|m| w.contains(m.as_str()));
        for w in warnings {
            assert!(
                !(w.starts_with(app_label) && quotes(w, "b")),
                "a bundle's entry named by the app: {w}"
            );
            assert!(
                !w.contains("entry `sh`"),
                "a shadowed entry said something: {w}"
            );
            assert!(
                !(w.starts_with("bundle `b`") && (w.contains("`dup`") || w.contains("both!!!")))
                    && !(w.starts_with("bundle `c`") && w.contains("twice!!!"))
                    && !(own && w.starts_with("bundle") && quotes(w, "s")),
                "an entry named by a bundle that did not bring it: {w}"
            );
        }
    };
    let resolved = crate::config::load(proj.path());
    let app = &resolved.apps["usesb"];
    expect(&app.warnings, &app.refusals, "apps/usesb.toml", true);

    // A project app pulling the same bundles, resolved as a trusted project's.
    let resolved = crate::config::load_as(
        proj.path(),
        b"[app.proj]\ncmd = [\"true\"]\nuse = [\"b\", \"c\"]\n\
          [app.proj.network]\nmode = \"allow\"\n\
          allow = [\"both!!!\"]\n[app.proj.service.sh]\ncmd = [\"true\"]\n",
        crate::trust::TrustState::Trusted,
    )
    .expect("the project parses");
    let app = &resolved.apps["proj"];
    expect(&app.warnings, &app.refusals, ".sbx.toml [app.proj]", false);

    // A write into a bundle file notes a reservation's unknown key in the words the loader prints
    // where an app pulls the bundle in.
    let w = bundles.join("w.toml");
    std::fs::write(&w, "[reserve.\"w.test\"]\nby = [\"git\"]\n").unwrap();
    std::fs::write(
        apps.join("usesw.toml"),
        "cmd = [\"true\"]\nuse = [\"w\"]\n[network]\nmode = \"allow\"\n",
    )
    .unwrap();
    let written = crate::config::manage::set(&w, "reserve.\"w.test\".wtypo", "1")
        .expect("an unknown key is written with a note");
    assert_eq!(
        written.notes,
        [
            "bundle `w`: ignoring unknown key `wtypo` under `[reserve.\"w.test\"]` — a \
             reservation reads `by` only"
        ],
    );
    let resolved = crate::config::load(proj.path());
    assert!(
        resolved.apps["usesw"].warnings.contains(&written.notes[0]),
        "{:#?}",
        resolved.apps["usesw"].warnings
    );
}

/// A variable that chooses which project files the cage's mise reads is sbx's in every cage, so no
/// layer sets one, a trusted project and the global config included, and the one that tries is
/// told why, an untrusted project too: `sbx trust` would not let it set the key. The rest of mise's
/// namespace stays a trusted layer's to set.
#[test]
fn no_layer_chooses_the_project_files_the_cage_s_mise_reads() {
    for key in crate::sandbox::MISE_FILE_ENV_KEYS {
        for untrusted in [None, Some(TrustState::Untrusted)] {
            let (mut out, mut warnings) = (Vec::new(), Vec::new());
            let env = [(key, "prod"), ("MISE_JOBS", "2")]
                .map(|(key, value)| (key.to_string(), value.to_string()));
            super::apply_env(
                &mut out,
                None,
                &mut warnings,
                ".sbx.toml",
                &Default::default(),
                env.into(),
                untrusted,
            );
            let kept = [("MISE_JOBS".to_string(), "2".to_string())];
            assert_eq!(
                out,
                if untrusted.is_none() { &kept[..] } else { &[] },
                "{key}, {untrusted:?}"
            );
            let why = format!("ignoring env key `{key}`: the cage's mise reads the project files");
            let named = format!("`{key}`");
            let said: Vec<&String> = warnings.iter().filter(|w| w.contains(&named)).collect();
            assert!(
                matches!(said.as_slice(), [w] if w.contains(&why)),
                "{key}, {untrusted:?}: {warnings:?}"
            );
        }
    }
}

/// `mise_files` names a project's own files and is read from its `.sbx.toml` alone: the global
/// config is told it has no effect there, and so is a one-shot `--config`, which a test of the
/// override plane covers. A project's carries no note.
#[test]
fn mise_files_in_the_global_config_is_named_and_ignored() {
    let declares = |raw: &mut RawConfig| raw.mise_files = vec!["mise.dev.toml".to_string()];
    let mut global = RawConfig::default();
    declares(&mut global);
    let r = resolve_no_plugins(global, None);
    let said: Vec<&String> = r
        .warnings
        .iter()
        .filter(|w| w.contains("`mise_files`"))
        .collect();
    assert!(
        matches!(said.as_slice(), [w] if w.contains(GLOBAL_CONFIG) && w.contains(PROJECT_CONFIG)),
        "{:?}",
        r.warnings
    );
    let mut project = RawConfig::default();
    declares(&mut project);
    let r = resolve_no_plugins(RawConfig::default(), Some((project, TrustState::Trusted)));
    assert!(
        !r.warnings.iter().any(|w| w.contains("mise_files")),
        "{:?}",
        r.warnings
    );
}

/// A launch keeps the cage's mise off the project when its mise files are not honoured: files no
/// `.sbx.toml` anchors, or those of a project not approved as it stands. A project with none, or
/// whose files are approved, has nothing to be kept from.
#[test]
fn a_project_s_mise_files_are_withheld_unless_they_are_approved() {
    let file = |state| {
        Some(MiseConfig {
            name: "mise.toml".into(),
            state,
            files: Vec::new(),
        })
    };
    let unanchored = vec![std::path::PathBuf::from("/home/u/proj/mise.toml")];
    for (mise, ignored, want) in [
        (None, Vec::new(), false),
        (None, unanchored, true),
        (file(TrustState::Trusted), Vec::new(), false),
        (file(TrustState::Untrusted), Vec::new(), true),
        (file(TrustState::Changed), Vec::new(), true),
    ] {
        let state = mise.as_ref().map(|mise| mise.state);
        let mut cfg = crate::testutil::resolved_channels(None, None);
        cfg.mise = mise;
        cfg.mise_ignored = ignored;
        assert_eq!(
            cfg.withholds_project_mise(),
            want,
            "{state:?}, {:?}",
            cfg.mise_ignored
        );
    }
}

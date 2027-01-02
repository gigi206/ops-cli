use super::*;
use crate::testutil::TmpDir;

/// A variable of a mise file is held to the name one of a config's `[env]` is: a key no environment
/// carries as it is written is taken out and named, and the others keep their order.
#[test]
fn a_mise_variable_is_held_to_the_name_of_a_configs_own() {
    let env = ["A", "", "B=C", "1ODD", "D\nE", "F"].map(|key| (key.to_string(), "v".to_string()));
    let (kept, malformed) = without_malformed_keys(env.to_vec());
    let kept: Vec<_> = kept.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(kept, ["A", "1ODD", "F"]);
    assert_eq!(malformed, ["", "B=C", "D\nE"]);
}

/// What still runs of a session's tasks as it ends is over before what a task writes to is taken
/// away: here the record of what was signed, for an invocation that lasts as long as that record.
#[test]
fn the_tasks_of_a_session_end_before_the_records_they_write_to() {
    use crate::sandbox::{signer_control, task_control};
    let tmp = TmpDir::new();
    let (data, pid) = (tmp.path(), std::process::id());
    let (_ring, signer_feed) =
        signer_control::stand_up_feed(&crate::store::Layout::under(data), None);
    let record = signer_control::signer_control_socket(data, pid);
    let host = task_control::log_socket(data, pid);
    let [held, early, over] = ["held", "early", "over"].map(|name| data.join(name));
    assert!(signer_feed.is_some() && record.exists());
    // The launcher leaves a process holding the pipes of the invocation, which looks for the task
    // plane once the record is gone.
    let body = format!(
        "{{ : > '{}'\nwhile [ -e '{}' ]; do sleep 0.01; done\n\
         [ ! -e '{}' ] || : > '{}'\n: > '{}'; }} &\nwait\n",
        held.display(),
        record.display(),
        host.display(),
        early.display(),
        over.display()
    );
    let tasks = vec![crate::config::TaskSpec {
        cmd: vec!["/nonexistent/program".into()],
        params: Vec::new(),
        ..task_control::tests::probe_task()
    }];
    let Some(plane) = task_control::tests::plane_at(data, pid, tasks, Some(&body)) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let started = task_control::client::run_detached(
        &host,
        "probe",
        &Default::default(),
        &Default::default(),
    )
    .expect("a running plane answers");
    assert_eq!(started.error, None);
    let there = |path: &Path| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !path.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        path.exists()
    };
    assert!(there(&held), "the launcher ran");

    drop(LaunchGuard {
        egress: None,
        ssh_agent: None,
        brokers: Vec::new(),
        broker_feed: None,
        signer_feed,
        forward: None,
        notify: None,
        theme: None,
        portal: None,
        notify_sink: None,
        proc_enforce: None,
        task: Some(plane),
    });
    assert!(!record.exists() && there(&over));
    assert!(!early.exists(), "the record went before the tasks did");
}

/// The end of a launch waits for what it still has to announce, though a lens that is never torn
/// down holds its notifier: whether the guard goes with it, or it was taken out to be last. The
/// guard does so once nothing is left that could refuse anything.
#[test]
fn a_launch_ends_once_its_last_refusal_is_announced() {
    use crate::notify::{NotifyMode, NotifyPolicy};
    use crate::sandbox::notify_sink::{Notifier, NotifyWiring, Sink};
    use std::sync::{Arc, Mutex};
    struct Slow(Arc<Mutex<Vec<String>>>);
    impl Sink for Slow {
        fn deliver(&mut self, summary: &str, _: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
            std::thread::sleep(std::time::Duration::from_millis(50));
            self.0.lock().unwrap().push(summary.to_string());
            Ok(None)
        }
    }
    let shown = Arc::new(Mutex::new(Vec::new()));
    let announced = || {
        let notifier = Arc::new(Notifier::recording(
            NotifyPolicy::uniform(NotifyMode::Always),
            Box::new(Slow(Arc::clone(&shown))),
        ));
        announce_trust_drops(&notifier, &["withholding nix tool(s) `jq`".to_string()]);
        Arc::new(NotifyWiring {
            notifier,
            needles: Default::default(),
        })
    };
    let wiring = announced();
    let _held_by_a_lens = Arc::clone(&wiring.notifier);
    drop(LastNotices(Some(wiring)));
    assert_eq!(shown.lock().unwrap().len(), 1);
    let wiring = announced();
    let _held_by_a_lens = Arc::clone(&wiring.notifier);
    drop(LaunchGuard {
        egress: None,
        ssh_agent: None,
        brokers: Vec::new(),
        broker_feed: None,
        signer_feed: None,
        forward: None,
        notify: None,
        theme: None,
        portal: None,
        notify_sink: Some(wiring),
        proc_enforce: None,
        task: None,
    });
    assert_eq!(shown.lock().unwrap().len(), 2);

    // Each lens applies what it still holds as it goes, which needs one whole to be played.
    let source = include_str!("../build.rs");
    let drop_of = &source[source
        .find("impl Drop for LaunchGuard")
        .expect("it is there")..];
    let body = crate::testutil::function_body(drop_of, "fn drop(").expect("it is there");
    let last = body.rfind("self.").map(|at| &body[at..]);
    assert!(
        last.is_some_and(|last| last.starts_with("self.notify_sink.take()")),
        "a lens goes after the notifier it announces through: {body}"
    );
}

/// The zone a cage ends up in, held against a database that really is on disk.
///
/// The config layer already refused the shapes that are not zone names; what only this side can
/// decide is whether the database *carries* the zone, so the cases here are the ones that turn
/// on a file existing.
#[test]
fn a_zone_the_database_does_not_carry_falls_back_to_the_default() {
    // The database sits one level inside the fixture, so the traversal case below resolves to a
    // sibling the fixture owns rather than to a name outside the tree this test may write.
    let base = TmpDir::new();
    let db = base.path().join("zoneinfo");
    std::fs::create_dir_all(db.join("Europe")).unwrap();
    std::fs::write(db.join("Europe/Paris"), b"TZif").unwrap();
    std::fs::write(db.join("UTC"), b"TZif").unwrap();

    let over = |zoneinfo_src: &Path| Userland {
        zoneinfo_src: zoneinfo_src.to_path_buf(),
        ..stand_in_userland(PathBuf::new(), PathBuf::new())
    };
    let hermetic = over(&db);
    let on_an_image = Userland {
        distro: Some(base.path().join("rootfs")),
        ..over(&db)
    };

    // Nothing declared: the built-in zone, which is a zone and not an absence.
    assert_eq!(cage_timezone(None, &hermetic), "UTC");
    // Declared and present: taken.
    assert_eq!(
        cage_timezone(Some("Europe/Paris"), &hermetic),
        "Europe/Paris"
    );
    // Declared and absent: the default, not a refused launch — a misspelled zone costs a wrong
    // clock, never the session.
    assert_eq!(cage_timezone(Some("Europe/Pariss"), &hermetic), "UTC");
    // A directory inside the database is not a zone: `Europe` resolves to something that
    // exists, so only the is-a-file test tells the two apart.
    assert_eq!(cage_timezone(Some("Europe"), &hermetic), "UTC");
    // The shape rule is applied here too, at the join site: a traversal that would otherwise
    // resolve to a real file outside the database never becomes a link target.
    std::fs::write(base.path().join("escaped"), b"x").unwrap();
    assert_eq!(cage_timezone(Some("../escaped"), &hermetic), "UTC");
    // And a database that is not there at all still yields a launchable cage.
    assert_eq!(
        cage_timezone(
            Some("Europe/Paris"),
            &over(Path::new("/nonexistent-zoneinfo"))
        ),
        "UTC"
    );
    // The C library's other spelling of a name is that name; what names no zone is said, since the
    // variable keeps it while the link does not; an empty one means the default in both.
    for (declared, zone, said) in [
        (":Europe/Paris", "Europe/Paris", None),
        ("", "UTC", None),
        (
            "CET-1CEST,M3.5.0,M10.5.0/3",
            "UTC",
            Some("`TZ` is `CET-1CEST,M3.5.0,M10.5.0/3`, which is not a zone name"),
        ),
        (":/etc/localtime", "UTC", Some("`TZ` is `/etc/localtime`")),
        ("Europe/Pariss", "UTC", Some("carries no `Europe/Pariss`")),
    ] {
        // An image supplies its own `/etc/localtime`, which nothing said here would describe.
        let under_an_image = zone_and_warning(Some(declared), &on_an_image);
        assert_eq!(under_an_image, ("UTC".to_string(), None), "{declared}");
        let (got, warning) = zone_and_warning(Some(declared), &hermetic);
        assert_eq!(got, zone, "{declared}");
        match (said, &warning) {
            (None, None) => {}
            (Some(said), Some(warning)) if warning.contains(said) => {}
            _ => panic!("{declared}: {warning:?}"),
        }
    }
}

/// A `tcp://` broker is told to add a rule only where rules are read; under `shared` and `none` the
/// posture is what has to change, and the message names the one in force.
#[test]
fn a_refused_tcp_broker_is_given_a_remedy_its_posture_reads() {
    use crate::config::NetworkPolicy;
    for (network, posture) in [
        (NetworkPolicy::Shared, "shared"),
        (NetworkPolicy::Isolated, "none"),
    ] {
        let said = tcp_broker_refusal(&network, "[broker.pg]", "::1", 5432).expect("refused");
        assert!(
            said.contains(&format!("`network = \"{posture}\"` reads no rule"))
                && said.contains("filtering `mode`")
                && said.contains("tcp://[::1]:5432"),
            "{said}"
        );
    }
}

/// Under a filtering posture a `tcp://` broker is stood up only for the host and the port a
/// `tcp://` rule admits and no `deny` takes back, which is what the proxy answers for them. The
/// refusal gives the rule to write.
#[test]
fn a_tcp_broker_is_admitted_by_the_rule_that_opens_its_address() {
    use crate::allowlist::{EgressPolicy, classify};
    use crate::config::NetworkPolicy;
    for (allow, deny, host, port, admitted) in [
        ("tcp://db.test:5432", None, "db.test", 5432, true),
        ("tcp://db.test:5432", None, "db.test", 5433, false),
        ("tcp://db.test:5432", None, "other.test", 5432, false),
        (
            "tcp://db.test:5432",
            Some("db.test:*"),
            "db.test",
            5432,
            false,
        ),
        ("https://db.test:5432", None, "db.test", 5432, false),
        ("tcp://[::1]:5432", None, "::1", 5432, true),
        ("tcp://[::1]:5432", None, "::1", 5433, false),
    ] {
        let rules = |entry: &str| vec![classify(entry).expect("a rule")];
        let policy = EgressPolicy::new(rules(allow), deny.map(rules).unwrap_or_default());
        let network = NetworkPolicy::Allowlist(Box::new(policy));
        let said = tcp_broker_refusal(&network, "[broker.pg]", host, port);
        let case = format!("{allow}, deny {deny:?}, to {host}:{port}: {said:?}");
        assert_eq!(said.is_none(), admitted, "{case}");
        if let Some(said) = said {
            let target = format!("tcp://{}:{port}", crate::allowlist::display_host(host));
            let remedy = format!("add `{target}` to `[network] allow`");
            assert!(said.contains(&remedy), "{case}");
        }
    }
}

/// Which of the two ways to name a zone decides the link. The property under test is not a
/// precedence preference, it is that **one** value drives both halves: `TZ` is what the cage's
/// clock will read, so the link has to follow it or the two answer differently with no error.
#[test]
fn the_link_follows_whatever_tz_will_finally_read() {
    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };

    // Neither: nothing is declared, and the caller falls back to the built-in zone.
    assert_eq!(declared_zone(&env(&[("LANG", "C.UTF-8")]), None), None);
    // The field alone.
    assert_eq!(
        declared_zone(&env(&[]), Some("Europe/Paris")),
        Some("Europe/Paris")
    );
    // `TZ` alone — the case where the clock could move and leave the link behind.
    assert_eq!(
        declared_zone(&env(&[("TZ", "Asia/Tokyo")]), None),
        Some("Asia/Tokyo")
    );
    // Both, disagreeing: `TZ` wins, because `TZ` is what the cage will actually read.
    assert_eq!(
        declared_zone(&env(&[("TZ", "Asia/Tokyo")]), Some("Europe/Paris")),
        Some("Asia/Tokyo")
    );
    // Two layers both setting it: the later one wins, exactly as the assembler's upsert does.
    assert_eq!(
        declared_zone(&env(&[("TZ", "Asia/Tokyo"), ("TZ", "UTC")]), None),
        Some("UTC")
    );
}

/// The project root reaches the control-plane pin computation, which is the whole point: it is
/// bound read-write structurally rather than as a config bind, so a computation that read the
/// config binds alone would not see it — and `cd ~ && sbx run` would then hand the cage sbx's own
/// data dir, trust store and global config read-write with nothing pinning them.
#[test]
fn the_project_root_is_one_of_the_binds_the_control_plane_is_pinned_against() {
    let tmp = crate::testutil::TmpDir::new();
    let project = tmp.path().join("work");
    std::fs::create_dir_all(&project).expect("project dir");

    let declared = vec![crate::config::Bind {
        path: PathBuf::from("/srv/data"),
        writable: true,
    }];
    let sources = pin_sources(&declared, &project, true);

    assert!(
        sources.iter().any(|b| b.path == Path::new("/srv/data")),
        "the declared binds still reach the pins: {sources:?}"
    );
    let canon = std::fs::canonicalize(&project).expect("the project exists");
    let entry = sources
        .iter()
        .find(|b| b.path == canon)
        .expect("the project root is among the pin sources");
    assert!(
        entry.writable,
        "it has to be read-write to be pinned at all — `control_plane_pins` only walks writable binds"
    );
}

/// Where `needle` stands in `source`, failing the test naming `what` unless it stands there exactly
/// once. An order checked against the source holds only for the one call it means: a second copy
/// of the needle, a comment quoting the call or a second call site, would let the check pass on
/// the copy while the call itself had moved.
fn the_one_place(source: &str, needle: &str, what: &str) -> usize {
    let mut at = source.match_indices(needle).map(|(i, _)| i);
    match (at.next(), at.next()) {
        (Some(first), None) => first,
        (None, _) => panic!("{what}: `{needle}` is not in the source"),
        (Some(_), Some(_)) => panic!("{what}: `{needle}` stands more than once in the source"),
    }
}

/// The pins are computed from the config binds the launch keeps, decided before them. A read-only
/// bind decides pins (its roots, and the intermediates it spares), so the filter that drops a
/// read-only bind the launch cannot establish has to run before them: a bind dropped after them
/// would leave the directories it had spared writable and unpinned. Nothing on this path is
/// observable without a launch, so the order is pinned against the source.
#[test]
fn the_pins_are_computed_from_the_binds_the_launch_keeps() {
    let source = crate::testutil::production_half(include_str!("../build.rs"));
    let kept = the_one_place(
        &source,
        "let config_binds: Vec<crate::config::Bind> = prep",
        "the filter this test orders against",
    );
    let pinned = the_one_place(
        &source,
        "pin_sources(&config_binds, &prep.cwd, project_writable)",
        "the pin sources must be the binds the launch keeps",
    );
    assert!(
        kept < pinned,
        "the binds the launch keeps must be decided before the pins"
    );
}

/// It arrives in the mode it is mounted in, last, as it is mounted after the config's binds. A
/// project inside one of sbx's roots is mounted read-only, and passed as read-write it would have
/// the directories between it and a root nested inside it pinned read-write, inside sbx's own tree.
#[test]
fn the_project_is_a_pin_source_in_the_mode_it_is_mounted_in() {
    let tmp = crate::testutil::TmpDir::new();
    let declared = vec![crate::config::Bind {
        path: PathBuf::from("/srv/data"),
        writable: true,
    }];
    for writable in [true, false] {
        let sources = pin_sources(&declared, tmp.path(), writable);
        let last = sources.last().expect("the project is always pushed");
        assert_eq!(
            last.path,
            std::fs::canonicalize(tmp.path()).unwrap(),
            "the project comes last: {sources:?}"
        );
        assert_eq!(last.writable, writable, "{sources:?}");
    }
}

/// What the disk is said to do of the paths a launch mounts: each of `twice` is found under its name
/// in another case too, `unsure` could not be asked, and the rest are found once.
fn on_a_disk<'a>(twice: &'a [&'a str], unsure: &'a str) -> impl Fn(Vec<PathBuf>) -> Spellings + 'a {
    move |asked| {
        Spellings::told(asked.into_iter().map(|path| {
            let told = if twice.iter().any(|p| Path::new(p) == path) {
                Spelled::Also(path.to_string_lossy().to_uppercase().into())
            } else if path == Path::new(unsure) {
                Spelled::Unsure
            } else {
                Spelled::Once
            };
            (path, told)
        }))
    }
}

/// A pin that closes sbx's own directory under one name and leaves it open under another stops the
/// launch, as one that could not be asked about does: around it are the control sockets of every
/// session. A directory held above it is asked about as it is, and the ones held close nothing by
/// themselves.
#[test]
fn a_pin_the_disk_goes_round_is_told() {
    let pin = |path: &str, writable: bool| binds::ExtraBind {
        src: "/decoy".into(),
        dest: path.into(),
        writable,
    };
    let pins = [pin("/h/share", true), pin("/h/share/sbx", false)];
    for (twice, unsure, told) in [
        (&[][..], "", None),
        (&["/h/share/sbx"][..], "", Some("`/H/SHARE/SBX`")),
        (&["/h/share"], "", Some("`/H/SHARE/sbx`")),
        (&[], "/h/share/sbx", Some("cannot tell")),
        (&[], "/h/share", Some("cannot tell")),
    ] {
        let why = pin_gone_round(&pins, on_a_disk(twice, unsure));
        match (&why, told) {
            (None, None) => {}
            (Some(why), Some(told)) if why.contains(told) => {}
            other => panic!("{twice:?} {unsure:?}: {other:?}"),
        }
    }
    let above = pin_gone_round(&pins[..1], on_a_disk(&["/h/share"], ""));
    assert_eq!(above, None, "nothing of sbx's is there");
}

/// The pins of a launch are asked of the disk they are on, which is where sbx's data directory was
/// put here: refused where the server numbers a directory once per spelling, and laid where it
/// numbers it once.
#[test]
fn sbxs_directory_on_a_shared_disk_is_pinned_or_the_launch_refused() {
    let tmp = TmpDir::new();
    if let Err(why) = crate::testutil::alone_with_mounts(
        concat!(module_path!(), "::pinned_on_a_shared_disk"),
        tmp.path(),
        "sbx's directory on a shared disk",
    ) {
        skip_incapable!("skipping: {why}");
    }
}

/// The body [`sbxs_directory_on_a_shared_disk_is_pinned_or_the_launch_refused`] runs alone, with
/// mounts of its own to make; anywhere else it does nothing.
#[test]
#[ignore = "run alone, in a user and mount namespace of the test that runs it"]
fn pinned_on_a_shared_disk() {
    use crate::testdisk::{Numbers, none_here, shared};
    crate::testutil::when_run_alone(|dir| {
        let dir = Path::new(dir);
        let _env = crate::testutil::env_lock();
        for (numbers, holds) in [(Numbers::PerFile, true), (Numbers::PerSpelling, false)] {
            let root = match shared(dir, numbers)? {
                Ok(root) => root,
                Err(why) => return none_here(&why),
            };
            let _data = crate::testutil::EnvVar::set("XDG_DATA_HOME", &root);
            let whole = [crate::config::Bind {
                path: root.clone(),
                writable: true,
            }];
            let laid = control_plane_binds(dir, Some(&decoys_at(dir)), &whole);
            let as_it_should = match &laid {
                Ok((pins, _)) => holds && pins.iter().any(|pin| pin.dest == root.join("sbx")),
                Err(why) => !holds && why.to_string().contains("/SBX`"),
            };
            if !as_it_should {
                let said = laid.map(|(pins, _)| pins);
                let _ = crate::testutil::written(&format!("{numbers:?}: {said:?}\n"));
                return Err(io::Error::other("pinned otherwise"));
            }
        }
        Ok(())
    });
}

/// A read-only bind inside a read-write one stops the launch where the disk leads to it under
/// another name, its own or that of a directory held above it, and is told of where the disk could
/// not be asked. A directory held above any bind is told of, since it can then be renamed. What is
/// told of a declared path is told all the same, and a launch with no such bind asks the disk
/// nothing.
#[test]
fn a_read_only_bind_the_disk_goes_round_refuses_the_launch() {
    use crate::config::Repointable;
    let tmp = TmpDir::new();
    let bind = |path: &str, writable: bool| crate::config::Bind {
        path: path.into(),
        writable,
    };
    let binds = [
        bind("/h/ws", true),
        bind("/h/ws/a/keys", false),
        bind("/h/p", true),
    ];
    let told = |twice: &[&str], unsure: &str| {
        binds_gone_round(&[], &binds, |_| false, on_a_disk(twice, unsure))
    };
    assert_eq!(told(&[], ""), []);
    match &told(&["/h/ws/a/keys"], "")[..] {
        [Repointable::Refused(why)] if why.contains("`/H/WS/A/KEYS`") => {}
        said => panic!("{said:?}"),
    }
    match &told(&["/h/ws/a"], "")[..] {
        [Repointable::Warned(moved), Repointable::Refused(why)]
            if moved.contains("also finds as `/H/WS/A`") && why.contains("`/H/WS/A/keys`") => {}
        said => panic!("{said:?}"),
    }
    match &told(&[], "/h/ws/a/keys")[..] {
        [Repointable::Warned(why)] if why.contains("It is `/h/ws/a/keys`") => {}
        said => panic!("{said:?}"),
    }
    match &told(&[], "/h/ws/a")[..] {
        [Repointable::Warned(moved), Repointable::Warned(why)]
            if moved.contains("cannot tell") && why.contains("It is `/h/ws/a/keys`") => {}
        said => panic!("{said:?}"),
    }
    // Above a bind the cage writes, it is the directory alone.
    let written = [bind("/h/ws", true), bind("/h/ws/a/b/p", true)];
    let said = binds_gone_round(
        &[],
        &written,
        |_| false,
        on_a_disk(&["/h/ws/a", "/h/ws/a/b"], ""),
    );
    match &said[..] {
        [Repointable::Warned(moved)] if moved.contains("The directory is `/h/ws/a`,") => {}
        said => panic!("{said:?}"),
    }
    // A warning is cut at its end, so what to do comes before the paths, of any length.
    let long = format!("/h/ws/{}/keys", "n".repeat(1000));
    let binds = [bind("/h/ws", true), bind(&long, false)];
    let above = Path::new(&long).parent().unwrap().to_str().unwrap();
    for (twice, unsure) in [(&[above][..], ""), (&[], &long[..])] {
        let said = binds_gone_round(&[], &binds, |_| false, on_a_disk(twice, unsure));
        let Some(Repointable::Warned(why)) = said.first() else {
            panic!("{said:?}");
        };
        let cut = crate::sandbox::sanitize(why);
        assert!(cut.contains("put it on a disk of this Linux"), "{cut}");
    }
    let root = tmp.path().canonicalize().unwrap();
    let absent = crate::config::BindSource {
        declared: root.join("absent"),
        leads_to: None,
    };
    let whole = crate::config::Bind {
        path: root,
        writable: true,
    };
    let said = binds_gone_round(
        &[absent],
        &[whole],
        |_| false,
        |asked| panic!("asked about {asked:?}"),
    );
    assert!(matches!(&said[..], [Repointable::Warned(_)]), "{said:?}");
}

/// And it arrives canonicalized, because the roots it is tested for containment against are.
///
/// A symlinked component would otherwise mean the project never looks like it contains anything.
#[test]
fn the_project_root_is_canonicalized_before_it_is_pinned_against() {
    let tmp = crate::testutil::TmpDir::new();
    let real = tmp.path().join("real-home");
    std::fs::create_dir_all(&real).expect("real dir");
    let link = tmp.path().join("via-link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    let sources = pin_sources(&[], &link, true);
    let only = sources.last().expect("the project is always pushed");
    assert_eq!(
        only.path,
        std::fs::canonicalize(&real).expect("canonical real"),
        "the symlink was carried through instead of being resolved: {sources:?}"
    );
}

/// The two decoys of a launch under `dir`, named and not staged: what a pin is bound from is read
/// off the plan, and nothing here mounts it.
fn decoys_at(dir: &Path) -> crate::sandbox::fsmask::Decoys {
    crate::sandbox::fsmask::Decoys {
        file: dir.join("decoys/file"),
        dir: dir.join("decoys/dir"),
    }
}

#[test]
fn establish_control_plane_pins_creates_each_pin_and_preserves_its_mode() {
    // A pin's host path is created (so a not-yet-existent control-plane root is present to be
    // frozen) and turned into an extra bind at that path that carries the pin's mode: a read-write
    // intermediate bound from itself, a read-only leaf bound from the empty decoy, so the cage
    // finds the root in place and nothing under it.
    let tmp = TmpDir::new();
    let inter = tmp.path().join("chain/intermediate");
    let leaf = tmp.path().join("chain/intermediate/root");
    let decoys = decoys_at(tmp.path());
    let pins = vec![
        crate::config::Bind {
            path: inter.clone(),
            writable: true,
        },
        crate::config::Bind {
            path: leaf.clone(),
            writable: false,
        },
    ];
    let binds = establish_control_plane_pins(&pins, &[], Some(&decoys)).expect("pins establish");
    assert!(inter.is_dir() && leaf.is_dir(), "each pin path is created");
    // Owner-only, the directory above them included, whatever the umask leaves.
    for dir in [tmp.path().join("chain"), inter.clone(), leaf.clone()] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(format!("{mode:o}"), "700", "{}", dir.display());
    }
    assert_eq!(binds.len(), 2);
    assert_eq!(binds[0].src, inter);
    assert_eq!(binds[0].dest, inter);
    assert!(binds[0].writable, "the intermediate is read-write");
    assert_eq!(
        binds[1].src, decoys.dir,
        "the leaf shows the decoy, not sbx's own tree"
    );
    assert_eq!(binds[1].dest, leaf);
    assert!(!binds[1].writable, "the leaf is read-only");

    // With nothing to bind the leaf from, the launch fails closed rather than binding the root
    // itself, which would show the cage what lives under it.
    let err = establish_control_plane_pins(&pins, &[], None).expect_err("a leaf needs its decoy");
    assert!(
        err.to_string().contains(&leaf.display().to_string()),
        "the failure names the leaf: {err}"
    );
}

/// A read-only root the project or a configured bind lies in is bound from itself. Both are mounted
/// before the pins, which cover them, so the decoy would leave an empty directory where the bind
/// was asked for, and a project the cage could not enter.
#[test]
fn a_root_the_project_or_a_bind_lies_in_is_bound_from_itself() {
    let tmp = TmpDir::new();
    let inter = tmp.path().join("home/.local");
    let root = tmp.path().join("home/.local/sbx");
    let decoys = decoys_at(tmp.path());
    let pins = vec![
        crate::config::Bind {
            path: inter.clone(),
            writable: true,
        },
        crate::config::Bind {
            path: root.clone(),
            writable: false,
        },
    ];
    let home = crate::config::Bind {
        path: tmp.path().join("home"),
        writable: true,
    };
    // The containing bind alone reaches into nothing: the root shows the decoy.
    let binds = establish_control_plane_pins(&pins, std::slice::from_ref(&home), Some(&decoys))
        .expect("pins establish");
    assert_eq!(binds[1].src, decoys.dir, "{binds:?}");
    for inside in [root.clone(), root.join("projects/one")] {
        let sources = [
            home.clone(),
            crate::config::Bind {
                path: inside.clone(),
                writable: false,
            },
        ];
        let binds =
            establish_control_plane_pins(&pins, &sources, Some(&decoys)).expect("pins establish");
        assert_eq!(
            binds[1].src,
            root,
            "`{}` lies in the root, which must show it: {binds:?}",
            inside.display()
        );
        assert!(!binds[1].writable, "the root stays read-only");
        // And a launch whose every root is bound from itself stages no decoy.
        assert_eq!(pin_decoys(tmp.path(), None, &pins, &sources).unwrap(), None);
    }
}

/// A pin inside a root bound from the decoy is not laid: the decoy closes it, and bubblewrap could
/// not make its mountpoint inside the empty, read-only directory. Roots nest where the environment
/// puts one inside another, the trust store under the config home when `XDG_STATE_HOME` is set to
/// it. A root bound from itself shows the path, and the pin inside it is laid.
#[test]
fn a_pin_inside_a_root_bound_from_the_decoy_is_not_laid() {
    let tmp = TmpDir::new();
    let config = tmp.path().join("home/.config");
    let outer = config.join("sbx");
    let inner = outer.join("trusted");
    let decoys = decoys_at(tmp.path());
    let pins = vec![
        crate::config::Bind {
            path: config.clone(),
            writable: true,
        },
        crate::config::Bind {
            path: outer.clone(),
            writable: false,
        },
        crate::config::Bind {
            path: inner.clone(),
            writable: false,
        },
    ];
    let home = crate::config::Bind {
        path: tmp.path().join("home"),
        writable: true,
    };
    let binds = establish_control_plane_pins(&pins, std::slice::from_ref(&home), Some(&decoys))
        .expect("pins establish");
    let dests: Vec<&Path> = binds.iter().map(|b| b.dest.as_path()).collect();
    assert_eq!(dests, vec![config.as_path(), outer.as_path()], "{binds:?}");

    let sources = [
        home,
        crate::config::Bind {
            path: outer.join("profiles"),
            writable: false,
        },
    ];
    let binds =
        establish_control_plane_pins(&pins, &sources, Some(&decoys)).expect("pins establish");
    let laid: Vec<(&Path, &Path)> = binds
        .iter()
        .map(|b| (b.src.as_path(), b.dest.as_path()))
        .collect();
    assert_eq!(
        laid,
        vec![
            (config.as_path(), config.as_path()),
            (outer.as_path(), outer.as_path()),
            (decoys.dir.as_path(), inner.as_path()),
        ],
        "the outer root shows itself, so the inner one is laid, from the decoy"
    );
}

#[test]
fn a_launch_stages_a_decoy_only_for_a_root_bound_from_it() {
    let tmp = TmpDir::new();
    let pin = |writable: bool| crate::config::Bind {
        path: tmp.path().join("root"),
        writable,
    };
    // No read-only pin, no decoy: the launches whose project and binds contain none of sbx's
    // roots, and the chain's intermediates alone.
    assert_eq!(pin_decoys(tmp.path(), None, &[], &[]).unwrap(), None);
    assert_eq!(
        pin_decoys(tmp.path(), None, &[pin(true)], &[]).unwrap(),
        None
    );
    // The masks' decoy when they staged one, so a launch keeps a single empty directory.
    let masks = crate::sandbox::fsmask::stage_decoys(&tmp.path().join("masks")).unwrap();
    assert_eq!(
        pin_decoys(tmp.path(), Some(&masks), &[pin(false)], &[]).unwrap(),
        Some(masks.clone())
    );
    // Otherwise one staged for the pins, empty.
    let staged = pin_decoys(tmp.path(), None, &[pin(false)], &[])
        .unwrap()
        .expect("a read-only pin gets a decoy");
    assert!(
        staged.dir.starts_with(tmp.path()) && staged.file.starts_with(tmp.path()),
        "{staged:?}"
    );
    assert_eq!(std::fs::read_dir(&staged.dir).unwrap().count(), 0);
}

#[test]
fn establish_control_plane_pins_fails_closed_when_a_pin_cannot_be_created() {
    // If a pin's path cannot be established (here a file sits where a parent directory must be),
    // the helper errors rather than returning a partial set — so the launch aborts instead of
    // running with the containing read-write bind left unprotected. The failure names the path.
    let tmp = TmpDir::new();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"a file, not a directory").unwrap();
    let pins = vec![crate::config::Bind {
        // Under a regular file, so `create_dir_all` cannot succeed.
        path: blocker.join("root"),
        writable: false,
    }];
    let decoys = decoys_at(tmp.path());
    let err = establish_control_plane_pins(&pins, &[], Some(&decoys))
        .expect_err("a blocked pin must fail closed");
    assert!(
        err.to_string().contains("blocker"),
        "the failure names the unestablishable path: {err}"
    );
}

/// A storage volume's image is a root that is a file. It is bound from the closed file, since a
/// directory cannot be mounted on one, and is neither read, written nor made: a launch that found
/// none makes no directory where `sbx storage init` is to put it. What is neither a file nor a
/// directory fails the launch, which would otherwise leave it open.
#[test]
fn a_volume_image_is_pinned_from_the_closed_file() {
    let tmp = TmpDir::new();
    let decoys = decoys_at(tmp.path());
    let home = crate::config::Bind {
        path: tmp.path().to_path_buf(),
        writable: true,
    };
    let pin = |name: &str| crate::config::Bind {
        path: tmp.path().join(name),
        writable: false,
    };
    let image = pin("sbx-storage.btrfs");
    std::fs::write(&image.path, b"VOLUME").unwrap();
    let establish = |pin: &crate::config::Bind, sources: &[crate::config::Bind]| {
        establish_control_plane_pins(std::slice::from_ref(pin), sources, Some(&decoys))
    };
    let laid = |src: &Path| {
        vec![binds::ExtraBind {
            src: src.to_path_buf(),
            dest: image.path.clone(),
            writable: false,
        }]
    };
    assert_eq!(
        establish(&image, std::slice::from_ref(&home)).expect("the image is pinned"),
        laid(&decoys.file)
    );
    assert_eq!(std::fs::read(&image.path).unwrap(), b"VOLUME");
    // Bound by the config too, it is what was asked for, read-only.
    let asked = [home.clone(), image.clone()];
    assert_eq!(
        establish(&image, &asked).expect("the image is pinned"),
        laid(&image.path)
    );

    let socket = pin("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket.path).unwrap();
    let err = establish(&socket, std::slice::from_ref(&home)).expect_err("a socket is no root");
    assert!(
        err.to_string().contains(&socket.path.display().to_string()),
        "the failure names the path: {err}"
    );
}

/// A pin that would undo an `[fs]` mask is dropped, so the mask is not silently undone.
///
/// The pins are appended after the masks and the later bind at a destination wins, so a chain
/// running through a masked directory (`$HOME/.config` with the project root at `$HOME`) would
/// otherwise put the real, read-write directory back over a `deny`'s decoy — and turn a declared
/// `readonly` path read-write. The read-only leaf is the one pin that may stay, under `readonly`
/// only: bound from the empty decoy, it closes more than the mask.
#[test]
fn a_control_plane_pin_that_lands_on_an_fs_mask_is_dropped() {
    let home = PathBuf::from("/home/agent");
    let decoy = PathBuf::from("/data/fs/mask-1/dir");
    let pin = |path: PathBuf, writable: bool| binds::ExtraBind {
        src: if writable {
            path.clone()
        } else {
            decoy.clone()
        },
        dest: path,
        writable,
    };
    // The chain `cd ~ && sbx run` produces for the global config root: a read-write intermediate
    // and the read-only leaf under it.
    let pins = vec![
        pin(home.join(".config"), true),
        pin(home.join(".config/sbx"), false),
    ];
    let masked = |path: PathBuf| crate::sandbox::fsmask::Masked {
        path,
        is_dir: true,
        pattern: String::from(".config/"),
        builtin: false,
    };

    // `deny = [".config/"]`: the decoy is bound at the intermediate, so both it and everything
    // below it must stay the mask's, not the pin's.
    let mut masks = crate::sandbox::fsmask::Expanded {
        denied: vec![masked(home.join(".config"))],
        ..Default::default()
    };
    assert!(
        pins_clear_of_masks(pins.clone(), &masks, &[]).is_empty(),
        "a pin over a denied directory hands the cage back the real one, read-write"
    );

    // `readonly = [".config/"]`: same containment, and the intermediate would re-bind it
    // read-write. The leaf stays, since the mask would otherwise show the cage sbx's own config.
    masks = crate::sandbox::fsmask::Expanded {
        readonly: vec![masked(home.join(".config"))],
        ..Default::default()
    };
    assert_eq!(
        pins_clear_of_masks(pins.clone(), &masks, &[]),
        vec![pin(home.join(".config/sbx"), false)]
    );

    // A mask elsewhere in the project does not cost the control plane its pins.
    masks = crate::sandbox::fsmask::Expanded {
        denied: vec![masked(home.join("src"))],
        ..Default::default()
    };
    assert_eq!(
        pins_clear_of_masks(pins.clone(), &masks, &[]).len(),
        2,
        "only a mask the pin sits under may drop it"
    );
    // And neither does no mask at all, which is every launch without an `[fs]` section.
    assert_eq!(
        pins_clear_of_masks(pins, &crate::sandbox::fsmask::Expanded::default(), &[]).len(),
        2
    );
}

/// What the cage finds at `path` once `mounts` are laid in order: the last one at the path or at a
/// directory above it. That is bubblewrap's rule: it binds the host's view of a directory and so
/// covers every mount the cage had below it.
fn found_at<'m>(
    mounts: &'m [crate::sandbox::spec::Mount],
    path: &Path,
) -> Option<&'m crate::sandbox::spec::Mount> {
    mounts.iter().rev().find(|m| path.starts_with(m.dest()))
}

/// Lay into `mounts`, in the order a launch does, the binds that close the `[fs]` `masks`, the
/// control-plane `pins`, and the directories held in place: those above a mask, and the `parents`
/// above the project and the config binds.
fn lay_like_a_launch(
    mounts: &mut Vec<crate::sandbox::spec::Mount>,
    masks: &crate::sandbox::fsmask::Expanded,
    fs_binds: &[binds::ExtraBind],
    pins: Vec<binds::ExtraBind>,
    parents: &[crate::config::Bind],
) {
    let closing = fs_binds.iter().filter(|b| !holds_above_a_mask(masks, b));
    mounts.extend(closing.map(binds::ExtraBind::mount));
    let pins = pins_clear_of_masks(pins, masks, fs_binds);
    let unlaid = binds::lay_pins(mounts, &pins);
    assert!(unlaid.is_empty(), "every pin has a cover: {unlaid:?}");
    let _covered = binds::lay_pins(mounts, &parent_holds(parents, &pins, masks, fs_binds));
}

/// The plan a launch lays for `fs_binds` and `pins` under a project at `home`
/// ([`lay_like_a_launch`]), the read-write ones among `fs_binds` being directories held above a
/// mask.
fn laid_under_home(
    home: &Path,
    fs_binds: &[binds::ExtraBind],
    pins: Vec<binds::ExtraBind>,
) -> Vec<crate::sandbox::spec::Mount> {
    let mut mounts = vec![crate::sandbox::spec::Mount::Bind {
        src: home.to_path_buf(),
        dest: home.to_path_buf(),
    }];
    let held = fs_binds.iter().filter(|b| b.writable);
    let masks = crate::sandbox::fsmask::Expanded {
        pins: held.map(|b| b.dest.clone()).collect(),
        ..Default::default()
    };
    lay_like_a_launch(&mut mounts, &masks, fs_binds, pins, &[]);
    mounts
}

/// A control-plane pin laid above an `[fs]` bind must not cover it, and sbx's roots must stay
/// closed around a mask laid inside one, directories held there included.
///
/// The chains are the ones `cd ~ && sbx run` produces, and the `[fs]` binds are what a mask under
/// `.config` and a mask inside the data dir emit: the directories held above them, then the masks.
/// This is the arrangement itself. A mask inside a root is closed by the root's decoy and dropped
/// after it: its destination does not exist in the empty decoy.
#[test]
fn a_control_plane_pin_above_an_fs_bind_leaves_it_in_place() {
    let home = PathBuf::from("/home/agent");
    let bind = |path: &str, writable: bool| binds::ExtraBind {
        src: home.join(path),
        dest: home.join(path),
        writable,
    };
    let mask = |path: &str| binds::ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/file"),
        dest: home.join(path),
        writable: false,
    };
    let root = |path: &str| binds::ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/dir"),
        dest: home.join(path),
        writable: false,
    };
    let pins = vec![
        bind(".config", true),
        root(".config/sbx"),
        bind(".local", true),
        bind(".local/share", true),
        root(".local/share/sbx"),
    ];
    let fs_binds = vec![
        bind(".config", true),
        bind(".config/gh", true),
        bind(".local", true),
        bind(".local/share", true),
        bind(".local/share/sbx", true),
        bind(".local/share/sbx/sub", true),
        mask(".config/gh/hosts.yml"),
        mask(".local/share/sbx/sub/secret"),
    ];
    let laid = laid_under_home(&home, &fs_binds, pins);

    assert_eq!(
        found_at(&laid, &home.join(".config/gh/hosts.yml")),
        Some(&mask(".config/gh/hosts.yml").mount()),
        "a mask outside sbx's roots must stay masked: {laid:#?}"
    );
    assert_eq!(
        found_at(&laid, &home.join(".config/gh")),
        Some(&bind(".config/gh", true).mount()),
        "the directory held above a mask must stay held: {laid:#?}"
    );
    for (path, at) in [
        (".config/sbx", ".config/sbx"),
        (".local/share/sbx", ".local/share/sbx"),
        (".local/share/sbx/sub", ".local/share/sbx"),
        (".local/share/sbx/sub/secret", ".local/share/sbx"),
    ] {
        assert_eq!(
            found_at(&laid, &home.join(path)),
            Some(&root(at).mount()),
            "`{path}` must stay under the decoy of sbx's root: {laid:#?}"
        );
    }
    assert_eq!(
        found_at(&laid, &home.join(".local/state")),
        Some(&bind(".local", true).mount()),
        "a directory outside both keeps its read-write mount point: {laid:#?}"
    );
}

/// A mask inside a root bound from itself stays on top of it. That root shows the cage its
/// contents, the project or a bind lying in it, and laid over the mask it would show the masked
/// file too. A directory held read-write inside it does not: the root is sbx's own tree, shown
/// read-only.
#[test]
fn a_mask_inside_a_root_bound_from_itself_stays_on_top_of_it() {
    let home = PathBuf::from("/home/agent");
    let bind = |path: &str, writable: bool| binds::ExtraBind {
        src: home.join(path),
        dest: home.join(path),
        writable,
    };
    let mask = binds::ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/file"),
        dest: home.join(".local/share/sbx/sub/secret"),
        writable: false,
    };
    let pins = vec![
        bind(".local", true),
        bind(".local/share", true),
        bind(".local/share/sbx", false),
    ];
    let fs_binds = vec![
        bind(".local", true),
        bind(".local/share", true),
        bind(".local/share/sbx", true),
        bind(".local/share/sbx/sub", true),
        mask.clone(),
    ];
    let laid = laid_under_home(&home, &fs_binds, pins);
    assert_eq!(
        found_at(&laid, &home.join(".local/share/sbx/sub/secret")),
        Some(&mask.mount()),
        "the mask must stay over the file: {laid:#?}"
    );
    assert_eq!(
        found_at(&laid, &home.join(".local/share/sbx/sub")),
        Some(&bind(".local/share/sbx", false).mount()),
        "and the root stays read-only around it: {laid:#?}"
    );
}

/// The same arrangement, laid by bubblewrap: a mask under `.config` and one inside sbx's data dir
/// stay closed, the directory held above the first cannot be renamed, and sbx's roots stay
/// read-only and show nothing of what they hold. bwrap and a user namespace are enough; no
/// userland is built.
#[test]
fn a_control_plane_pin_above_an_fs_bind_leaves_it_in_place_inside_the_cage() {
    let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
        skip_incapable!("skipping control-plane arrangement smoke: need bwrap");
        return;
    };
    if !matches!(crate::probe_userns(), crate::Userns::Ok) {
        skip_incapable!("skipping control-plane arrangement smoke: need a user namespace");
        return;
    }
    let scratch = TmpDir::new();
    let home = scratch.path().join("home");
    for dir in [".config/gh", ".config/sbx", ".local/share/sbx/sub"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    std::fs::write(home.join(".config/gh/hosts.yml"), b"HOSTS").unwrap();
    std::fs::write(home.join(".local/share/sbx/sub/secret"), b"SECRET").unwrap();
    std::fs::write(home.join(".config/sbx/sbx.toml"), b"CONFIG").unwrap();
    let home = home.canonicalize().unwrap();

    let policy = crate::config::fspolicy::FsPolicy {
        deny: vec![
            ".config/gh/hosts.yml".to_string(),
            ".local/share/sbx/sub/secret".to_string(),
        ],
        ..Default::default()
    };
    let expanded = crate::sandbox::fsmask::expand(&home, &policy, &[], None);
    assert!(expanded.refused.is_none(), "{:?}", expanded.refused);
    let decoys = crate::sandbox::fsmask::stage_decoys(&scratch.path().join("mask")).unwrap();
    let fs_binds = crate::sandbox::fsmask::agent_binds(&expanded, &decoys, true);
    let pin = |path: &str, writable: bool| binds::ExtraBind {
        src: if writable {
            home.join(path)
        } else {
            decoys.dir.clone()
        },
        dest: home.join(path),
        writable,
    };
    let pins = vec![
        pin(".config", true),
        pin(".config/sbx", false),
        pin(".local", true),
        pin(".local/share", true),
        pin(".local/share/sbx", false),
    ];
    let mut mounts = vec![
        crate::sandbox::spec::Mount::RoBind {
            src: "/usr".into(),
            dest: "/usr".into(),
        },
        crate::sandbox::spec::Mount::Symlink {
            target: "usr/lib".into(),
            dest: "/lib".into(),
        },
        crate::sandbox::spec::Mount::Symlink {
            target: "usr/lib64".into(),
            dest: "/lib64".into(),
        },
        crate::sandbox::spec::Mount::RoBindTry {
            src: "/etc/ld.so.cache".into(),
            dest: "/etc/ld.so.cache".into(),
        },
        crate::sandbox::spec::Mount::Bind {
            src: home.clone(),
            dest: home.clone(),
        },
    ];
    lay_like_a_launch(&mut mounts, &expanded, &fs_binds, pins, &[]);

    let script = r#"cd "$1" || exit 9
for f in .config/gh/hosts.yml .local/share/sbx/sub/secret; do
  if cat "$f" >&2; then echo "$f open"; else echo "$f closed"; fi
done
if mv .config/gh .config/gh.moved 2>&1; then echo ".config/gh moved"; mv .config/gh.moved .config/gh; else echo ".config/gh held"; fi
for d in .config/sbx .local/share/sbx; do
  if touch "$d/written" 2>&1; then echo "$d writable"; rm -f "$d/written"; else echo "$d read-only"; fi
  if [ -z "$(ls -A "$d")" ]; then echo "$d empty"; else echo "$d shows its contents"; fi
done
touch .config/new && echo ".config writable"
echo end"#;
    let spec = crate::sandbox::spec::SandboxSpec::new(
        "/".into(),
        mounts,
        Vec::new(),
        crate::sandbox::spec::NetPolicy::Shared,
        vec![
            std::ffi::OsString::from("/usr/bin/sh"),
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from(script),
            std::ffi::OsString::from("sh"),
            home.clone().into_os_string(),
        ],
    )
    .expect("a spec");
    let out = crate::sandbox::argv::run_bwrap(&bwrap, &spec).expect("spawn bwrap");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.lines().any(|l| l == "end"),
        "the cage did not run to its end:\n{stdout}\n{stderr}"
    );
    for line in [
        ".config/gh/hosts.yml closed",
        ".local/share/sbx/sub/secret closed",
        ".config/gh held",
        ".config/sbx read-only",
        ".config/sbx empty",
        ".local/share/sbx read-only",
        ".local/share/sbx empty",
        ".config writable",
    ] {
        assert!(
            stdout.lines().any(|l| l == line),
            "expected `{line}`:\n{stdout}\n{stderr}"
        );
    }
}

/// What is mounted beneath a pin keeps its effect in a real cage: a read-only bind under
/// `~/.config`, declared after a read-write home, still refuses a write, a file bound there from
/// elsewhere (a broker's socket at its host path) is still the bound one, and a project in
/// `~/.config` keeps its `.git` and its own root from being renamed. Laid at the end of the plan,
/// the read-write `~/.config` pin would cover the first two, taking the write and showing the
/// host's file; the renames are refused either way, a covered mountpoint still being one, and are
/// asserted so that stays true.
#[test]
fn a_mount_beneath_a_pin_keeps_its_effect_inside_the_cage() {
    let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
        skip_incapable!("skipping the beneath-a-pin smoke: need bwrap");
        return;
    };
    if !matches!(crate::probe_userns(), crate::Userns::Ok) {
        skip_incapable!("skipping the beneath-a-pin smoke: need a user namespace");
        return;
    }
    let scratch = TmpDir::new();
    let home = scratch.path().join("home");
    let project = home.join(".config/dotfiles");
    for dir in [
        ".config/gh",
        ".config/sbx",
        ".config/dotfiles/.git/hooks",
        ".config/dotfiles/.git/objects",
        ".config/dotfiles/.git/refs",
    ] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    std::fs::write(project.join(".git/config"), b"[core]\n").unwrap();
    std::fs::write(project.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    // A file bound at a host path from elsewhere, as a broker's socket is: the cage must find the
    // bound one, not the host's.
    std::fs::write(home.join(".config/agent.sock"), b"HOST").unwrap();
    let brokered = scratch.path().join("brokered");
    std::fs::write(&brokered, b"BROKER").unwrap();
    let home = home.canonicalize().unwrap();
    let project = project.canonicalize().unwrap();

    let reach = vec![crate::config::Bind {
        path: home.clone(),
        writable: true,
    }];
    let expanded = crate::sandbox::fsmask::expand(&project, &Default::default(), &reach, None);
    assert!(expanded.refused.is_none(), "{:?}", expanded.refused);
    crate::sandbox::fsmask::create_absent_dirs(&expanded).unwrap();
    let decoys = crate::sandbox::fsmask::stage_decoys(&scratch.path().join("mask")).unwrap();
    let fs_binds = crate::sandbox::fsmask::agent_binds(&expanded, &decoys, true);
    let pins = vec![
        binds::ExtraBind {
            src: home.join(".config"),
            dest: home.join(".config"),
            writable: true,
        },
        binds::ExtraBind {
            src: decoys.dir.clone(),
            dest: home.join(".config/sbx"),
            writable: false,
        },
    ];
    use crate::sandbox::spec::Mount;
    let mut mounts = vec![
        Mount::RoBind {
            src: "/usr".into(),
            dest: "/usr".into(),
        },
        Mount::Symlink {
            target: "usr/lib".into(),
            dest: "/lib".into(),
        },
        Mount::Symlink {
            target: "usr/lib64".into(),
            dest: "/lib64".into(),
        },
        Mount::RoBindTry {
            src: "/etc/ld.so.cache".into(),
            dest: "/etc/ld.so.cache".into(),
        },
        // The config binds, in the order declared, then the project.
        Mount::Bind {
            src: home.clone(),
            dest: home.clone(),
        },
        Mount::RoBind {
            src: home.join(".config/gh"),
            dest: home.join(".config/gh"),
        },
        Mount::Bind {
            src: project.clone(),
            dest: project.clone(),
        },
        // The launcher's extra binds, the brokered file before the `[fs]` binds.
        Mount::RoBind {
            src: brokered,
            dest: home.join(".config/agent.sock"),
        },
    ];
    lay_like_a_launch(&mut mounts, &expanded, &fs_binds, pins, &[]);

    let script = r#"P="$1"; H="$2"; cd /
if mv "$P/.git" "$P/.git.moved" 2>&1; then echo ".git moved"; mv "$P/.git.moved" "$P/.git"; else echo ".git held"; fi
if mv "$P" "$P.moved" 2>&1; then echo "project moved"; mv "$P.moved" "$P"; else echo "project held"; fi
if touch "$H/.config/gh/written" 2>&1; then echo "gh writable"; rm -f "$H/.config/gh/written"; else echo "gh read-only"; fi
if [ -z "$(ls -A "$H/.config/sbx")" ]; then echo "sbx empty"; else echo "sbx shows its contents"; fi
echo "agent $(cat "$H/.config/agent.sock")"
echo end"#;
    let spec = crate::sandbox::spec::SandboxSpec::new(
        "/".into(),
        mounts,
        Vec::new(),
        crate::sandbox::spec::NetPolicy::Shared,
        vec![
            std::ffi::OsString::from("/usr/bin/sh"),
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from(script),
            std::ffi::OsString::from("sh"),
            project.clone().into_os_string(),
            home.clone().into_os_string(),
        ],
    )
    .expect("a spec");
    let out = crate::sandbox::argv::run_bwrap(&bwrap, &spec).expect("spawn bwrap");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.lines().any(|l| l == "end"),
        "the cage did not run to its end:\n{stdout}\n{stderr}"
    );
    for line in [
        ".git held",
        "project held",
        "gh read-only",
        "sbx empty",
        "agent BROKER",
    ] {
        assert!(
            stdout.lines().any(|l| l == line),
            "expected `{line}`:\n{stdout}\n{stderr}"
        );
    }
}

/// The contract names a config bind unless a mount of this launch replaces it: the ssh client
/// configuration is one only where a `tcp://` destination needs it, and a mask or a directory held
/// above one is laid over a bind, not instead of it.
#[test]
fn the_contract_leaves_out_a_bind_this_launch_mounts_over() {
    let read_only = |path: &str| crate::config::Bind {
        path: path.into(),
        writable: false,
    };
    let config = [
        "/etc/asound.conf",
        "/etc/ssh/ssh_config",
        "/nix",
        "/p/vendor",
        "/w/ref",
    ]
    .map(read_only);
    let extra = |dests: &[&str]| -> Vec<binds::ExtraBind> {
        dests
            .iter()
            .map(|dest| binds::ExtraBind {
                src: "/host/source".into(),
                dest: dest.into(),
                writable: false,
            })
            .collect()
    };
    let reaches = |host: &str| egress::ConnectOnly {
        host: host.into(),
        ports: vec![22],
    };
    let named = |extra_binds: &[binds::ExtraBind], connect_only: &[egress::ConnectOnly]| {
        let dests = launch_dests(extra_binds, connect_only);
        visible_binds(&config, Some(Path::new("/p")), &dests)
            .into_iter()
            .map(|b| b.path.display().to_string())
            .collect::<Vec<_>>()
    };
    let laid = extra(&["/tmp/sbx-egress.sock", "/w", "/w/ref/.env"]);
    assert_eq!(
        named(&laid, &[]),
        ["/etc/asound.conf", "/etc/ssh/ssh_config", "/w/ref"]
    );
    assert_eq!(
        named(&laid, &[reaches("git.example.test")]),
        ["/etc/asound.conf", "/w/ref"]
    );
    // A host the configuration cannot name has no file written for it.
    assert_eq!(named(&laid, &[reaches("2001:db8::1")]).len(), 3);
    assert_eq!(
        named(&extra(&["/etc/asound.conf"]), &[]),
        ["/etc/ssh/ssh_config", "/w/ref"]
    );
}

/// Whatever a launch lays, each config bind the cage is told of is what it finds at that path, in
/// its own mode: a directory held above a mask or above a bind is laid under the binds inside it.
#[test]
fn a_config_bind_is_what_the_cage_finds_at_its_path() {
    let bind = |path: &str, writable: bool| crate::config::Bind {
        path: path.into(),
        writable,
    };
    let config = [
        bind("/w", true),
        bind("/w/main/ref", false),
        bind("/w/main/.git/info", false),
        bind("/w/a/b/keys", false),
        bind("/w/a/b/keys/out", true),
    ];
    let project = bind("/p", true);
    let masks = crate::sandbox::fsmask::Expanded {
        pins: vec!["/w/main".into(), "/w/main/.git".into()],
        ..Default::default()
    };
    let over_itself = |b: &crate::config::Bind| binds::ExtraBind {
        src: b.path.clone(),
        dest: b.path.clone(),
        writable: b.writable,
    };
    let mask = binds::ExtraBind {
        src: "/w/main/.git/config".into(),
        dest: "/w/main/.git/config".into(),
        writable: false,
    };
    let fs_binds: Vec<binds::ExtraBind> = masks
        .pins
        .iter()
        .map(|dir| over_itself(&bind(dir.to_str().unwrap(), true)))
        .chain([mask.clone()])
        .collect();

    let sources: Vec<crate::config::Bind> = config.iter().chain([&project]).cloned().collect();
    let parents = crate::config::held_parents(&sources);
    let mut mounts: Vec<_> = sources.iter().map(|b| over_itself(b).mount()).collect();
    lay_like_a_launch(&mut mounts, &masks, &fs_binds, Vec::new(), &parents);

    for b in &sources {
        assert_eq!(
            found_at(&mounts, &b.path),
            Some(&over_itself(b).mount()),
            "{} in {mounts:#?}",
            b.path.display()
        );
    }
    assert_eq!(found_at(&mounts, &mask.dest), Some(&mask.mount()));
    for dir in ["/w/main", "/w/main/.git", "/w/a", "/w/a/b"] {
        let held = over_itself(&bind(dir, true)).mount();
        assert_eq!(found_at(&mounts, Path::new(dir)), Some(&held), "{dir}");
    }
}

/// The directories above the project are laid right after the bind that holds them, under the
/// project and its masks, each once: one the masks or the control plane hold already is not laid
/// again, and one the cage finds under a mount of its own is left out without a refusal.
#[test]
fn the_directories_above_the_project_are_laid_under_it() {
    use crate::sandbox::spec::Mount;
    let host = |path: &str, writable: bool| binds::ExtraBind {
        src: path.into(),
        dest: path.into(),
        writable,
    };
    let above: Vec<crate::config::Bind> = ["/w/a", "/w/a/b", "/w/a/b/c"]
        .iter()
        .map(|path| crate::config::Bind {
            path: path.into(),
            writable: true,
        })
        .collect();
    let none = crate::sandbox::fsmask::Expanded::default();
    let laid = |mounts: Vec<Mount>, holds: &[binds::ExtraBind]| {
        crate::sandbox::spec::SandboxSpec::new(
            "/w/a/b/c/proj".into(),
            mounts,
            Vec::new(),
            crate::sandbox::spec::NetPolicy::Shared,
            vec!["true".into()],
        )
        .expect("a spec")
        .with_parents_held(holds)
        .mounts()
        .to_vec()
    };
    let holds = parent_holds(
        &above,
        &[host("/w/a", true)],
        &none,
        &[host("/w/a/b", true)],
    );
    assert_eq!(
        holds,
        [host("/w/a/b/c", true)],
        "the others are held already"
    );

    let holds = parent_holds(&above, &[], &none, &[]);
    let project = host("/w/a/b/c/proj", true).mount();
    let mask = Mount::RoBind {
        src: "/data/mask/file".into(),
        dest: "/w/a/b/c/proj/.env".into(),
    };
    let mounts = vec![host("/w", true).mount(), project.clone(), mask.clone()];
    assert_eq!(
        laid(mounts, &holds),
        [
            host("/w", true).mount(),
            host("/w/a", true).mount(),
            host("/w/a/b", true).mount(),
            host("/w/a/b/c", true).mount(),
            project.clone(),
            mask,
        ]
    );
    let covered = vec![
        host("/w", true).mount(),
        Mount::Tmpfs { dest: "/w".into() },
        project,
    ];
    assert_eq!(laid(covered.clone(), &holds), covered);
}

/// Three variables of the host reach a cage, and the guide names them as the only ones.
#[test]
fn the_variables_of_the_host_a_cage_is_given_are_those_the_guide_names() {
    assert_eq!(PASSED_THROUGH, ["TERM", "LANG", "LC_ALL"]);
    let guide = include_str!("../../../../docs-site/docs/guide/configuration/secret.md");
    let words: Vec<&str> = guide.split_whitespace().collect();
    assert!(
        words
            .join(" ")
            .contains("(`TERM`, `LANG`, `LC_ALL`) and nothing else"),
        "the guide names them"
    );
}

/// A host locale the cage's glibc cannot load would take the place of the structural `C.UTF-8` and
/// leave the cage in the C locale.
#[test]
fn keep_passthrough_carries_a_locale_the_cage_can_load_and_no_other() {
    let kept = |vars: &[(&str, &str)]| -> Vec<String> {
        let vars = vars.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        keep_passthrough(vars, &["en_US".to_string(), "fr_FR".to_string()])
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect()
    };
    assert_eq!(
        kept(&[("TERM", "xterm"), ("LANG", "C"), ("LC_ALL", "fr_FR.UTF-8")]),
        ["TERM=xterm", "LC_ALL=fr_FR.UTF-8"]
    );
    assert_eq!(
        kept(&[("LC_ALL", "posix"), ("LANG", "C.UTF-8")]),
        ["LANG=C.UTF-8"]
    );
    assert!(kept(&[("LC_ALL", ""), ("LANG", "vi_VN.UTF-8")]).is_empty());
}

/// A userland whose programs are named and never run, but for the two a test supplies: the shell
/// the equip scripts run under and the `mise` they call.
fn stand_in_userland(shell_bin: PathBuf, mise_bin: PathBuf) -> Userland {
    Userland {
        base_roots: vec![],
        interp_src: PathBuf::from("/store/nix-ld"),
        interp_dest: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
        ca_bundle_src: PathBuf::from("/store/cacert/etc/ssl/certs/ca-bundle.crt"),
        base_loader: PathBuf::from("/nix/store/glibc/lib/ld"),
        foreign_lib_paths: vec![],
        bin_paths: vec![],
        distro: None,
        shell_bin,
        env_bin: PathBuf::from("/nix/store/coreutils/bin/env"),
        ldd_bin: PathBuf::from("/nix/store/glibc-bin/bin/ldd"),
        socat_bin: PathBuf::from("/nix/store/socat/bin/socat"),
        mise_bin,
        nix_bin: PathBuf::from("/nix/store/nix/bin/nix"),
        locale_archive: PathBuf::from("/nix/store/locales/lib/locale/locale-archive"),
        locale_names: vec!["en_US".to_string()],
        zoneinfo_src: PathBuf::from("/nix/store/tzdata/share/zoneinfo"),
    }
}

/// A preparation for the project at `dir`, with the data directory under it, whose engines do not
/// exist: a step that asks nix for a build fails where it would start it.
fn stand_in_prepared(
    dir: &Path,
    cfg: crate::config::Resolved,
    userland: Userland,
) -> super::super::Prepared {
    super::super::Prepared {
        bwrap: PathBuf::from("/usr/bin/bwrap"),
        nix: PathBuf::from("/nix/store/nix/bin/nix"),
        nix_store: PathBuf::from("/nix/store/nix/bin/nix-store"),
        layout: crate::store::Layout::under(dir),
        cwd: dir.to_path_buf(),
        cfg,
        nixpkgs: String::new(),
        engine_ref: String::new(),
        userland,
        learn_exec: false,
        contract_text: None,
        in_batch: true,
        equips: true,
        project_lane: true,
        unresolved_secret: crate::sandbox::egress::Unresolved::Abort,
    }
}

/// An optional layer is provisioned under the posture that asks for it alone, with the launch's own
/// engine, store and packages channel, and one that cannot be is explained and left out.
#[test]
fn an_optional_layer_is_provisioned_where_asked_for_or_left_out() {
    let dir = TmpDir::new();
    let cfg = crate::testutil::resolved_channels(None, None);
    let userland = stand_in_userland(PathBuf::from("/bin/sh"), PathBuf::from("/nonexistent/mise"));
    let mut prep = stand_in_prepared(dir.path(), cfg, userland);
    prep.nixpkgs = "the-channel".to_string();
    let layer = |wanted, answer: io::Result<u8>| {
        let (mut asked, mut explained) = (None, None);
        let layer = optional_layer(
            &prep,
            wanted,
            |nix, layout, nixpkgs| {
                let data = layout.data_dir().to_path_buf();
                asked = Some((nix.to_path_buf(), data, nixpkgs.to_string()));
                answer
            },
            |e| {
                explained = Some(e.to_string());
                "the layer is left out".to_string()
            },
        );
        (layer, asked, explained)
    };
    let with = Some((
        prep.nix.clone(),
        prep.layout.data_dir().to_path_buf(),
        "the-channel".to_string(),
    ));
    assert_eq!(layer(false, Ok(7)), (None, None, None));
    assert_eq!(layer(true, Ok(7)), (Some(7), with.clone(), None));
    let refused = || io::Error::other("no build");
    let why = Some(refused().to_string());
    assert_eq!(layer(true, Err(refused())), (None, with, why));
}

/// A launch roots its builds in its runtime's directory: an app's in the app's own, the project's
/// default shell in the project's. The `nix:` and the prebuilt provisioners are both handed the
/// runtime's app, and each makes the directory before it asks the engine for the build, which
/// fails here since the engine does not exist.
#[test]
fn a_launch_roots_its_builds_in_its_runtimes_directory() {
    use crate::config::Backend;
    use crate::sandbox::prebuilt::{Pin, lock_file, write_pins};
    let dir = TmpDir::new();
    let cfg = crate::testutil::resolved_channels(None, None);
    let userland = stand_in_userland(PathBuf::from("/bin/sh"), PathBuf::from("/nonexistent/mise"));
    let mut prep = stand_in_prepared(dir.path(), cfg, userland);
    prep.equips = false;
    prep.nixpkgs = "github:NixOS/nixpkgs/0000000000000000000000000000000000000000".to_string();
    let id = binds::project_runtime_id(dir.path()).unwrap();
    let url = "https://e/1.tar.gz";
    let pin = Pin {
        hash: "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=".to_string(),
        url: url.to_string(),
    };
    let lock = lock_file(&crate::sandbox::tarball::Tarball);
    write_pins(&prep.layout, &id, &lock, &[(url.to_string(), pin)].into()).unwrap();
    let roots = prep.layout.data_dir().join("gcroots/projects").join(&id);
    // The project's shell first: an app's directory stands in the project's, and would make it.
    let launches = [
        (
            Backend::Nix("hello".into()),
            binds::Runtime::ProjectDefault,
            &[][..],
        ),
        (
            Backend::Nix("hello".into()),
            binds::Runtime::GlobalApp("alpha"),
            &["alpha"],
        ),
        (
            Backend::Tarball(url.into()),
            binds::Runtime::ProjectApp("beta"),
            &["alpha", "beta"],
        ),
    ];
    for (backend, runtime, expected) in launches {
        prep.cfg.packages = vec![crate::testutil::package(
            "tool",
            backend,
            crate::trust::TrustState::Trusted,
        )];
        assert!(
            provision_tools(&prep, runtime).is_err(),
            "nothing can be built without an engine"
        );
        assert!(roots.is_dir(), "{runtime:?}");
        let mut apps: Vec<_> = std::fs::read_dir(roots.join("apps"))
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().file_name())
            .collect();
        apps.sort();
        assert_eq!(apps, expected, "after {runtime:?}");
    }
}

// The in-cage task client is a script, so the programs its shebang and its body name must be the
// ones the CAGE resolves. Naming the host's would produce a client that cannot run where it is
// bound — and the tests that exercise the client run it with the host's, so this is what pins
// the shipped pairing.
#[test]
fn the_task_client_is_written_against_the_cages_own_programs() {
    let userland = stand_in_userland(
        PathBuf::from("/nix/store/bash/bin/bash"),
        PathBuf::from("/nix/store/mise/bin/mise"),
    );
    let (bash, socat, head) = task_client_programs(&userland);
    assert_eq!(bash, PathBuf::from("/nix/store/bash/bin/bash"));
    assert_eq!(socat, PathBuf::from("/nix/store/socat/bin/socat"));
    assert_eq!(
        head,
        PathBuf::from("/nix/store/coreutils/bin/head"),
        "`head` comes from the same coreutils the cage already has"
    );
}

/// Every program a wrap's preamble execs is pinned read-only, from sbx's own store.
///
/// The exec-enforcement shim is the innermost wrap, so each preamble around it runs before any
/// filter exists. Those preambles name absolute paths in `/nix` — the project's own store,
/// bound read-write — so without these pins in-cage code replaces `bash`, `socat`, `mise`,
/// `nix` or the loader they all run under, and its replacement is the cage's first process,
/// unfiltered by the `[proc]` policy and the `[fs] scan` lens the launch reports as active.
///
/// What the pin has to get right is all three of: the whole store path (not the file, whose
/// directory would stay renameable), read-only, and sourced from the **shared** store — a pin
/// taken from the project's copy would freeze a trojan already planted there.
#[test]
fn the_programs_every_wrap_preamble_execs_are_pinned_read_only_from_the_shared_store() {
    let userland = Userland {
        base_roots: vec![],
        interp_src: PathBuf::from("/store/nix-ld"),
        interp_dest: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
        ca_bundle_src: PathBuf::from("/store/cacert/etc/ssl/certs/ca-bundle.crt"),
        base_loader: PathBuf::from("/nix/store/hash-glibc/lib/ld-linux-x86-64.so.2"),
        foreign_lib_paths: vec![],
        bin_paths: vec![],
        distro: None,
        shell_bin: PathBuf::from("/nix/store/hash-bash/bin/bash"),
        env_bin: PathBuf::from("/nix/store/hash-coreutils/bin/env"),
        ldd_bin: PathBuf::from("/nix/store/hash-glibc-bin/bin/ldd"),
        socat_bin: PathBuf::from("/nix/store/hash-socat/bin/socat"),
        mise_bin: PathBuf::from("/nix/store/hash-mise/bin/mise"),
        nix_bin: PathBuf::from("/nix/store/hash-nix/bin/nix"),
        locale_archive: PathBuf::from("/nix/store/hash-locales/lib/locale/locale-archive"),
        locale_names: vec!["en_US".to_string()],
        zoneinfo_src: PathBuf::from("/nix/store/hash-tzdata/share/zoneinfo"),
    };
    let layout = crate::store::Layout::under(Path::new("/data/sbx"));
    // The GUI holes contribute programs of their own; they exist only under `gui = "wayland"`, so
    // they arrive beside `Userland` rather than on it.
    let certutil = PathBuf::from("/nix/store/hash-nss-tools/bin/certutil");
    let dbus = PathBuf::from("/nix/store/hash-dbus/bin/dbus-daemon");
    let root = |name: &str| PathBuf::from(format!("/nix/store/hash-{name}"));
    // What the audio hole and a bridge put on the loader path: the libraries of the store, the base
    // C++ runtime among them, one directory outside the store, and one path of another variable.
    let var = |key: &str, value: &str| (key.to_string(), value.to_string());
    let gui_env = [
        var("PULSE_SERVER", "unix:/run/sbx-pulse"),
        var(
            "LD_LIBRARY_PATH",
            "/nix/store/hash-pulse/lib:/nix/store/hash-gcc-lib/lib",
        ),
        var("ALSA_PLUGIN_DIR", "/nix/store/hash-alsa-plugins/lib"),
        var("LD_LIBRARY_PATH", "/run/sbx-nvidia/lib"),
        var("LD_LIBRARY_PATH", "/nix/store/hash-glvnd/lib"),
        var("LD_LIBRARY_PATH", "/nix/store/hash-pulse/lib"),
    ];
    let sorted = |layers: &[WrapLayer]| {
        let got = plumbing(&userland, Some(&certutil), &[&dbus], &gui_env, layers);
        (got.closed, got.alone)
    };
    // What every preamble shares is pinned with what it loads, whatever the launch; the bus alone.
    let shared = ["bash", "socat", "glibc", "coreutils"].map(root).to_vec();
    let with = |names: &[&str], base: &[PathBuf]| -> Vec<PathBuf> {
        base.iter()
            .cloned()
            .chain(names.iter().map(|n| root(n)))
            .collect()
    };
    use WrapLayer::{FlakeEquip, MiseEquip, ProcEnforce};
    for (layers, closed, alone) in [
        (vec![], vec!["nss-tools"], vec!["mise", "nix", "dbus"]),
        // No filter to run ahead of.
        (
            vec![MiseEquip, FlakeEquip],
            vec!["nss-tools"],
            vec!["mise", "nix", "dbus"],
        ),
        (
            vec![ProcEnforce],
            vec!["pulse", "gcc-lib", "glvnd", "nss-tools"],
            vec!["mise", "nix", "dbus"],
        ),
        (
            vec![ProcEnforce, MiseEquip],
            vec!["mise", "pulse", "gcc-lib", "glvnd", "nss-tools"],
            vec!["nix", "dbus"],
        ),
        (
            vec![ProcEnforce, FlakeEquip],
            vec!["nix", "pulse", "gcc-lib", "glvnd", "nss-tools"],
            vec!["mise", "dbus"],
        ),
    ] {
        assert_eq!(
            sorted(&layers),
            (with(&closed, &shared), with(&alone, &[])),
            "{layers:?}"
        );
    }

    // Each is bound read-only, whole, from sbx's own store and not the project's copy, and once.
    let pins = plumbing_pins([root("bash"), root("readline"), root("bash")], &layout);
    let pins: Vec<_> = pins.iter().map(|p| (&p.src, &p.dest, p.writable)).collect();
    let physical = |name: &str| PathBuf::from(format!("/data/sbx/store/nix/store/hash-{name}"));
    assert_eq!(
        pins,
        [
            (&physical("bash"), &root("bash"), false),
            (&physical("readline"), &root("readline"), false),
        ]
    );

    // A path that does not resolve through the store is not a store path and must not be
    // mounted over — the pin set is derived, never assumed.
    assert_eq!(store_root_of(Path::new("/opt/sbx/proc-shim")), None);
    assert_eq!(store_root_of(Path::new("/nix/store")), None);
}

/// Every directory the audio and GPU holes put on the loader path is one [`plumbing`] pins, or one
/// sbx mounts read-only for the launch: what each hole really contributes, read from its own code.
#[test]
fn what_the_holes_put_on_the_loader_path_is_pinned_or_mounted_for_the_launch() {
    let path = |p: &str| PathBuf::from(p);
    let audio = crate::sandbox::audio::AudioLayer {
        roots: vec![],
        lib_dirs: vec![
            path("/nix/store/h-pulse/lib"),
            path("/nix/store/h-alsa/lib"),
        ],
        alsa: None,
        pyshim: None,
    };
    let bridge = crate::sandbox::gpu::NvidiaBridge {
        libs: vec![],
        vendor_json: None,
        platforms: vec![],
        icd: None,
        devices: vec![],
        version: None,
    };
    let mut env = crate::sandbox::audio::env(
        Some(&audio),
        &[path("/nix/store/h-glibc/lib"), path("/nix/store/h-gcc/lib")],
        Path::new("/nix/store/h-glibc/lib/ld-linux-x86-64.so.2"),
    );
    env.extend(
        crate::sandbox::gpu::nvidia_wiring(
            &bridge,
            &[],
            Some(Path::new("/nix/store/h-glvnd")),
            None,
            &mut Vec::new(),
        )
        .env,
    );
    let userland = stand_in_userland(
        path("/nix/store/h-bash/bin/bash"),
        path("/nix/store/h-mise/bin/mise"),
    );
    let pinned = plumbing(&userland, None, &[], &env, &[WrapLayer::ProcEnforce]).closed;
    merge_loader_path(&mut env);
    let (_, dirs) = env
        .iter()
        .find(|(key, _)| key == LOADER_PATH)
        .expect("both holes put a directory on it");
    let unpinned: Vec<&str> = dirs
        .split(':')
        .filter(|dir| !pinned.iter().any(|root| Path::new(dir).starts_with(root)))
        .collect();
    assert_eq!(unpinned, ["/run/sbx-nvidia/lib"], "of {dirs}, {pinned:?}");
    assert_eq!(dirs.split(':').count(), 5, "{dirs}");
}

/// A launch with a filter and a step of sbx's own ahead of it says so where the configuration, or
/// the project's mise file, sets a variable that steers what that step loads, naming each once. One
/// that lacks a filter, a step or such a variable says nothing, and sbx's own value is not one.
#[test]
fn a_configuration_that_steers_sbx_own_steps_is_told_what_the_filter_leaves_out() {
    let filtered = || {
        let mut cfg = crate::testutil::resolved_channels(None, None);
        cfg.proc = crate::proc_policy::ProcPolicy::new(
            crate::proc_policy::ProcMode::Enforce,
            &[],
            &["demo-tool".to_string()],
        );
        cfg
    };
    let env = |layer, vars: &[(&str, &str)]| {
        let vars = vars.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        (layer, vars.collect::<Vec<_>>())
    };
    let set = |vars: &[(&str, &str)]| vec![env(EnvLayer::Config, vars)];
    let said = |layers: &[_]| steered_preambles_warning(&filtered(), true, &steering_keys(layers));

    for key in [
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "LD_AUDIT",
        "GCONV_PATH",
        "OPENSSL_CONF",
    ] {
        let warned = said(&set(&[(key, "lib")])).unwrap_or_else(|| panic!("{key} is told"));
        assert!(warned.starts_with("`[proc]` does not cover"), "{warned}");
        assert!(warned.contains(&format!("sets `{key}`.")), "{warned}");
    }
    let both = [
        env(EnvLayer::Gui, &[("LD_AUDIT", "/nix/store/x/lib")]),
        env(EnvLayer::Mise, &[("LD_LIBRARY_PATH", "lib")]),
        env(
            EnvLayer::Config,
            &[("LD_LIBRARY_PATH", "other"), ("GCONV_PATH", "conv")],
        ),
    ];
    let warned = said(&both).expect("the mise file and the configuration set one each");
    assert!(
        warned.contains("sets `GCONV_PATH`, `LD_LIBRARY_PATH`."),
        "{warned}"
    );

    assert_eq!(said(&set(&[("LD_PRELOAD", ""), ("LDFLAGS", "-L.")])), None);
    let own = [("PATH", "bin"), ("NIX_LD", "ld"), ("BASH_ENV", "rc")];
    assert_eq!(said(&set(&own)), None, "read by none of the steps");
    assert_eq!(said(&both[..1]), None, "sbx's own value");
    let steering = steering_keys(&both);
    assert_eq!(
        steered_preambles_warning(&filtered(), false, &steering),
        None
    );
    let open = crate::testutil::resolved_channels(None, None);
    assert_eq!(steered_preambles_warning(&open, true, &steering), None);
}

/// A launch that has both a filter and the private bus says the filter does not reach what the bus
/// starts, naming the filter it has: the exec policy, the content scan, or both. One that lacks
/// either the filter or the bus says nothing.
#[test]
fn a_filter_beside_the_private_bus_says_what_it_does_not_cover() {
    let open = crate::testutil::resolved_channels(None, None);
    assert_eq!(unfiltered_bus_warning(&open, true), None);
    for (proc, scan, named) in [
        (true, false, "`[proc]`"),
        (false, true, "`[fs] scan`"),
        (true, true, "`[proc]` and `[fs] scan`"),
    ] {
        let mut cfg = crate::testutil::resolved_channels(None, None);
        if proc {
            cfg.proc = crate::proc_policy::ProcPolicy::new(
                crate::proc_policy::ProcMode::Enforce,
                &[],
                &["demo-tool".to_string()],
            );
        }
        if scan {
            cfg.fs.scan = vec!["sk-[a-z]+".to_string()];
        }
        assert_eq!(unfiltered_bus_warning(&cfg, false), None, "{named}");
        let said = unfiltered_bus_warning(&cfg, true).expect("both are on");
        assert!(
            said.starts_with(&format!("{named} does not cover")),
            "{said}"
        );
    }
}

#[test]
fn egress_ca_overrides_the_structural_cacert() {
    // The assembler upserts the overlay env on last-occurrence, so the winner for a key is
    // its last entry in this layering. Under a network allowlist the cage must trust the
    // egress proxy's per-session CA, not sbx's root bundle: egress is layered after cacert,
    // so it wins. A trusted config, layered last, still has the final say (self-harm only).
    let winner = |env: &[(String, String)]| {
        env.iter()
            .rev()
            .find(|(k, _)| k == "SSL_CERT_FILE")
            .map(|(_, v)| v.clone())
    };

    let cacert = || {
        vec![(
            "SSL_CERT_FILE".to_string(),
            "/etc/ssl/certs/ca-bundle.crt".to_string(),
        )]
    };
    let egress = || {
        vec![(
            "SSL_CERT_FILE".to_string(),
            "/opt/sbx/egress-ca.pem".to_string(),
        )]
    };

    let env = extra_cage_env(vec![
        (EnvLayer::Cacert, cacert()),
        (EnvLayer::Egress, egress()),
    ]);
    assert_eq!(
        winner(&env).as_deref(),
        Some("/opt/sbx/egress-ca.pem"),
        "egress CA must override the structural cacert"
    );

    let cfg = vec![("SSL_CERT_FILE".to_string(), "/cfg/ca.pem".to_string())];
    let env = extra_cage_env(vec![
        (EnvLayer::Cacert, cacert()),
        (EnvLayer::Egress, egress()),
        (EnvLayer::Config, cfg),
    ]);
    assert_eq!(
        winner(&env).as_deref(),
        Some("/cfg/ca.pem"),
        "a trusted config has the final say over the CA"
    );

    // with no egress (shared/isolated posture) the structural cacert stands
    let env = extra_cage_env(vec![(EnvLayer::Cacert, cacert())]);
    assert_eq!(
        winner(&env).as_deref(),
        Some("/etc/ssl/certs/ca-bundle.crt"),
        "without egress the hermetic cacert is the trust anchor"
    );
}

/// The composed startup is what the wraps nest around, not a peer of it.
///
/// `build` takes a `&Prepared`, so no unit test can reach it, and this ordering lives nowhere
/// else: [`wrap_cage_command`] cannot tell a bare command from a composed one, and every test of
/// [`compose_startup_cmd`] hands it a `cmd` directly. So the check is on the source, the way the
/// cage-suite and docs guards are, because the alternative is no check at all.
///
/// What it protects is not a style preference. An install step finishes making the command
/// runnable, so it needs everything the command needs. Composed *after* the wraps it would run
/// outside every layer: before the mise equip lanes, so a step asking `mise where` about a package
/// would find nothing and abort the launch before the equip that would have installed it; and
/// before the egress forwarder, so a step that downloads would get `https_proxy` pointed at a port
/// with nothing listening. Shipped bundles have a step that does exactly that.
#[test]
fn the_wraps_nest_around_the_composed_startup_and_not_the_bare_command() {
    // The whole file is production code, since the tests live in this sibling, so no cut is needed
    // to keep the tests' own calls to these helpers out of the search.
    let body = include_str!("../build.rs");
    let compose = the_one_place(
        body,
        "compose_startup_cmd(&prep.cfg.provisions",
        "`build` composes the startup from the resolved provisions",
    );
    let wrap = the_one_place(
        body,
        "wrap_cage_command(startup_cmd, wraps)",
        "`build` nests the wraps around the composed startup, by that name",
    );
    assert!(
        compose < wrap,
        "`build` applies its wraps at byte {wrap} and composes the startup at {compose}: the \
         composition has moved back outside the nesting, so every bundle's install step runs \
         before the mise equip lanes and before the egress forwarder is up"
    );
    // Nothing else is wrapped anywhere: a second call site, under whatever argument, would
    // reinstate the old order for whichever branch reached it first. Counted over every spelling
    // of the call but the definition, so neither the argument's name nor a copy can hide one.
    let calls = body
        .match_indices("wrap_cage_command(")
        .filter(|(at, _)| !body[..*at].ends_with("fn "))
        .count();
    assert_eq!(
        calls, 1,
        "`build` wraps a command at {calls} sites, so a launch can take the old order"
    );
}

/// The nesting is the enum's, not the order the blocks in `build` happen to run in.
///
/// Each marker wrap prepends its own name, so the composed argv reads outermost first — which is
/// also the order the preambles run in. Registering them shuffled and still getting that order
/// is what the layer tag buys: without it the order would rest on where in `build` each block
/// stands, hundreds of lines apart.
#[test]
fn the_wraps_nest_by_layer_however_the_blocks_registered_them() {
    let marker = |name: &'static str| -> CommandWrap<'static> {
        Box::new(move |cmd: Vec<OsString>| {
            let mut out = vec![OsString::from(name)];
            out.extend(cmd);
            out
        })
    };

    // Deliberately not in layer order, and with the two mise lanes registered in the order
    // `build` registers them: lane 2 (`install`) then lane 1 (`use -g`).
    let wraps = vec![
        (WrapLayer::Portal, marker("portal")),
        (WrapLayer::MiseEquip, marker("mise-install")),
        (WrapLayer::Egress, marker("egress")),
        (WrapLayer::ProcEnforce, marker("proc")),
        (WrapLayer::MiseEquip, marker("mise-use-g")),
        (WrapLayer::CaTrust, marker("catrust")),
        (WrapLayer::FlakeEquip, marker("flake")),
        (WrapLayer::Forward, marker("forward")),
    ];
    let out = wrap_cage_command(vec![OsString::from("the-command")], wraps);

    assert_eq!(
        out,
        [
            "portal",
            "catrust",
            "egress",
            "forward",
            "flake",
            "mise-use-g",
            "mise-install",
            "proc",
            "the-command",
        ]
        .map(OsString::from)
    );
}

/// A launch that contributes nothing runs its command bare — no preamble, no shell.
#[test]
fn a_launch_with_no_wraps_leaves_the_command_untouched() {
    let cmd = vec![OsString::from("jq"), OsString::from("--version")];
    assert_eq!(wrap_cage_command(cmd.clone(), vec![]), cmd);
}

/// The precedence is the enum's, not the caller's: the layers listed backwards come out in the
/// order of their precedence, every one in its place. That is the whole reason the sources carry a
/// tag instead of riding an argument list, where two of them swapped would compile in silence and
/// change which CA the cage trusts.
#[test]
fn the_layer_decides_precedence_not_the_order_the_caller_lists_them_in() {
    let in_order = [
        (EnvLayer::Passthrough, "the host's"),
        (EnvLayer::Cacert, "the hermetic bundle"),
        (EnvLayer::Gui, "a display hole"),
        (EnvLayer::MiseTrust, "the files mise trusts"),
        (EnvLayer::Mise, "the project's mise file"),
        (EnvLayer::Egress, "the proxy's"),
        (EnvLayer::SshAgent, "the agent's"),
        (EnvLayer::Broker, "a broker's"),
        (EnvLayer::Task, "the task plane's"),
        (EnvLayer::Config, "the configuration's"),
    ];
    let backwards = in_order.iter().rev().map(|(layer, value)| {
        let set = ("SSL_CERT_FILE".to_string(), (*value).to_string());
        (*layer, vec![set])
    });
    let env = extra_cage_env(backwards.collect());
    let values: Vec<&str> = env.iter().map(|(_, value)| value.as_str()).collect();
    assert_eq!(values, in_order.map(|(_, value)| value));
}

/// A caller contributing one layer in two pieces must keep the pieces in the order it gave
/// them: within a layer there is no precedence to derive, so only a stable sort is correct.
#[test]
fn two_pieces_of_one_layer_keep_the_order_they_were_given() {
    let env = extra_cage_env(vec![
        (EnvLayer::Gui, vec![("WAYLAND_DISPLAY".into(), "a".into())]),
        (
            EnvLayer::Cacert,
            vec![("SSL_CERT_FILE".into(), "ca".into())],
        ),
        (EnvLayer::Gui, vec![("WAYLAND_DISPLAY".into(), "b".into())]),
    ]);
    let seen: Vec<&str> = env
        .iter()
        .filter(|(k, _)| k == "WAYLAND_DISPLAY")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(seen, ["a", "b"]);
}

/// A project that sets its own `PYTHONPATH`, in its mise `[env]` or its `.sbx.toml` `[env]`, keeps
/// its entries, and the audio shim's directory stays in front of them instead of being replaced:
/// without it the shim's `sitecustomize` is gone, and with it PortAudio's lookup and a
/// `certifi`-pinned client's trust in the proxy. The project keeps the final say on what follows,
/// the shim alone is unchanged, a cage without the shim is untouched, and another key a project
/// sets still replaces sbx's. The value read is the one the assembler keeps, the last. Each case
/// is checked on its own, and every one decided another way is named.
#[test]
fn a_project_python_path_keeps_the_audio_shim_in_front() {
    const SHIM: &str = crate::sandbox::audio::PYSHIM_INCAGE;
    let set = |key: &str, value: &str| vec![(key.to_string(), value.to_string())];
    let py = |value: &str| set("PYTHONPATH", value);
    let cases = [
        (
            "mise [env]",
            vec![(EnvLayer::Gui, py(SHIM)), (EnvLayer::Mise, py("src"))],
            "PYTHONPATH",
            format!("{SHIM}:src"),
        ),
        (
            ".sbx.toml [env]",
            vec![(EnvLayer::Gui, py(SHIM)), (EnvLayer::Config, py("src"))],
            "PYTHONPATH",
            format!("{SHIM}:src"),
        ),
        (
            "both, the .sbx.toml one last",
            vec![
                (EnvLayer::Gui, py(SHIM)),
                (EnvLayer::Mise, py("a")),
                (EnvLayer::Config, py("b")),
            ],
            "PYTHONPATH",
            format!("{SHIM}:b"),
        ),
        (
            "an empty one",
            vec![(EnvLayer::Gui, py(SHIM)), (EnvLayer::Config, py(""))],
            "PYTHONPATH",
            SHIM.to_string(),
        ),
        (
            "the shim alone",
            vec![(EnvLayer::Gui, py(SHIM))],
            "PYTHONPATH",
            SHIM.to_string(),
        ),
        (
            "no shim",
            vec![(EnvLayer::Config, py("src"))],
            "PYTHONPATH",
            "src".to_string(),
        ),
        (
            "another key",
            vec![
                (EnvLayer::Gui, set("ALSA_CONFIG_DIR", "/sbx")),
                (EnvLayer::Config, set("ALSA_CONFIG_DIR", "/project")),
            ],
            "ALSA_CONFIG_DIR",
            "/project".to_string(),
        ),
    ];
    let mut wrong = Vec::new();
    for (what, layers, key, want) in cases {
        let env = extra_cage_env(layers);
        let got = env
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str());
        if got != Some(want.as_str()) {
            wrong.push(format!("{what}: {got:?}, wants {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The launch names a key the project's mise `[env]` sets while sbx puts its own entry on it, with
/// that entry, since a program mise starts is handed mise's value alone; with two of sbx's layers on
/// the key, the one that wins in the cage. A key only the `.sbx.toml` `[env]` sets is not named,
/// mise does not read it, nor one sbx puts nothing on, nor a key a project replaces. The note names
/// the key, sbx's entry, the side the cage keeps it on and where to set the key instead. Each case
/// is checked on its own, and every one decided another way is named.
#[test]
fn a_kept_key_the_mise_env_restates_is_named_with_the_entry_it_leaves_out() {
    const SHIM: &str = crate::sandbox::audio::PYSHIM_INCAGE;
    let set = |key: &str, value: &str| vec![(key.to_string(), value.to_string())];
    let py = |value: &str| set("PYTHONPATH", value);
    let cases = [
        (
            "mise [env]",
            vec![(EnvLayer::Gui, py(SHIM)), (EnvLayer::Mise, py("src"))],
            vec![("PYTHONPATH", SbxSide::Front, SHIM)],
        ),
        (
            "an empty one, listed first",
            vec![(EnvLayer::Mise, py("")), (EnvLayer::Gui, py(SHIM))],
            vec![("PYTHONPATH", SbxSide::Front, SHIM)],
        ),
        (
            "both project layers",
            vec![
                (EnvLayer::Gui, py(SHIM)),
                (EnvLayer::Mise, py("a")),
                (EnvLayer::Config, py("b")),
            ],
            vec![("PYTHONPATH", SbxSide::Front, SHIM)],
        ),
        (
            "the loader path",
            vec![
                (EnvLayer::Gui, set("LD_LIBRARY_PATH", "/sbx/lib")),
                (EnvLayer::Mise, set("LD_LIBRARY_PATH", "/proj/lib")),
            ],
            vec![("LD_LIBRARY_PATH", SbxSide::Back, "/sbx/lib")],
        ),
        (
            "two of sbx's layers",
            vec![
                (EnvLayer::Gui, py(SHIM)),
                (EnvLayer::Cacert, py("/cacert")),
                (EnvLayer::Mise, py("src")),
            ],
            vec![("PYTHONPATH", SbxSide::Front, SHIM)],
        ),
        (
            ".sbx.toml [env] only",
            vec![(EnvLayer::Gui, py(SHIM)), (EnvLayer::Config, py("src"))],
            vec![],
        ),
        ("no shim", vec![(EnvLayer::Mise, py("src"))], vec![]),
        ("the shim alone", vec![(EnvLayer::Gui, py(SHIM))], vec![]),
        (
            "another key",
            vec![
                (EnvLayer::Gui, set("ALSA_CONFIG_DIR", "/sbx")),
                (EnvLayer::Mise, set("ALSA_CONFIG_DIR", "/project")),
            ],
            vec![],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, layers, want) in cases {
        let got = kept_keys_mise_restates(&layers);
        if got != want {
            wrong.push(format!("{what}: {got:?}, wants {want:?}"));
        }
    }
    for (key, side, ours, place) in [
        ("PYTHONPATH", SbxSide::Front, SHIM, "in front of it"),
        (
            "LD_LIBRARY_PATH",
            SbxSide::Back,
            "/sbx/lib",
            "after its entries",
        ),
    ] {
        let note = mise_restates_note(key, side, ours);
        let (key, ours) = (format!("`{key}`"), format!("`{ours}`"));
        for word in [
            key.as_str(),
            ours.as_str(),
            place,
            "`mise exec`",
            "`.sbx.toml`'s `[env]`",
        ] {
            if !note.contains(word) {
                wrong.push(format!("the note leaves out {word}: {note:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A project that sets its own `LD_LIBRARY_PATH`, in its mise `[env]` or its `.sbx.toml` `[env]`,
/// keeps its directories first, and the ones sbx put there (the audio client libraries, a GPU
/// bridge) follow instead of being dropped: the project's libraries win a soname both carry, and
/// sound and the GPU still load. An empty element, which the loader reads as the working
/// directory, is not carried into the joined value, and a project value with nothing else leaves
/// sbx's alone; a value sbx put nothing beside is the project's as written. `PYTHONPATH` keeps
/// sbx's entry in front, and a GPU driver path a project sets still replaces sbx's. The value read
/// is the one the assembler keeps, the last. Each case is checked on its own, and every one decided
/// another way is named.
#[test]
fn a_project_loader_path_keeps_sbx_libraries_after_its_entries() {
    const SBX: &str = "/sbx/audio/lib:/sbx/gpu/lib";
    let set = |key: &str, value: &str| vec![(key.to_string(), value.to_string())];
    let ld = |value: &str| set("LD_LIBRARY_PATH", value);
    let cases = [
        (
            "mise [env]",
            vec![(EnvLayer::Gui, ld(SBX)), (EnvLayer::Mise, ld("/proj/lib"))],
            "LD_LIBRARY_PATH",
            format!("/proj/lib:{SBX}"),
        ),
        (
            ".sbx.toml [env]",
            vec![
                (EnvLayer::Gui, ld(SBX)),
                (EnvLayer::Config, ld("/proj/lib")),
            ],
            "LD_LIBRARY_PATH",
            format!("/proj/lib:{SBX}"),
        ),
        (
            "both, the .sbx.toml one last",
            vec![
                (EnvLayer::Gui, ld(SBX)),
                (EnvLayer::Mise, ld("/a")),
                (EnvLayer::Config, ld("/b")),
            ],
            "LD_LIBRARY_PATH",
            format!("/b:{SBX}"),
        ),
        (
            "empty elements",
            vec![
                (EnvLayer::Gui, ld(SBX)),
                (EnvLayer::Config, ld(":/proj/lib::")),
            ],
            "LD_LIBRARY_PATH",
            format!("/proj/lib:{SBX}"),
        ),
        (
            "an empty one",
            vec![(EnvLayer::Gui, ld(SBX)), (EnvLayer::Config, ld(""))],
            "LD_LIBRARY_PATH",
            SBX.to_string(),
        ),
        (
            "nothing but separators",
            vec![(EnvLayer::Gui, ld(SBX)), (EnvLayer::Mise, ld("::"))],
            "LD_LIBRARY_PATH",
            SBX.to_string(),
        ),
        (
            "nothing of sbx's",
            vec![(EnvLayer::Config, ld(":/proj/lib"))],
            "LD_LIBRARY_PATH",
            ":/proj/lib".to_string(),
        ),
        (
            "PYTHONPATH",
            vec![
                (EnvLayer::Gui, set("PYTHONPATH", "/sbx/shim")),
                (EnvLayer::Config, set("PYTHONPATH", "src")),
            ],
            "PYTHONPATH",
            "/sbx/shim:src".to_string(),
        ),
        (
            "a GPU driver path",
            vec![
                (EnvLayer::Gui, set("LIBGL_DRIVERS_PATH", "/sbx/dri")),
                (EnvLayer::Config, set("LIBGL_DRIVERS_PATH", "/proj/dri")),
            ],
            "LIBGL_DRIVERS_PATH",
            "/proj/dri".to_string(),
        ),
    ];
    let mut wrong = Vec::new();
    for (what, layers, key, want) in cases {
        let env = extra_cage_env(layers);
        let got = env
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str());
        if got != Some(want.as_str()) {
            wrong.push(format!("{what}: {got:?}, wants {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[test]
fn net_policy_maps_the_config_posture_to_the_cage_posture() {
    // the cheap, total map between the two posture vocabularies — the one place
    // a `network = "none"` config becomes an isolated cage.
    assert_eq!(
        net_policy(&crate::config::NetworkPolicy::Shared),
        NetPolicy::Shared
    );
    assert_eq!(
        net_policy(&crate::config::NetworkPolicy::Isolated),
        NetPolicy::Isolated
    );
    // an allowlist posture maps to an isolated (empty) namespace by design — the Model-B
    // foundation: the cage's only egress is the bound socket to the host filtering proxy,
    // never the shared host network.
    assert_eq!(
        net_policy(&crate::config::NetworkPolicy::Allowlist(Box::default())),
        NetPolicy::Isolated
    );
}

#[test]
fn resolve_wayland_hole_binds_the_socket_file_never_the_runtime_dir() {
    // The load-bearing invariant of the GUI hole: a relative display resolves under
    // XDG_RUNTIME_DIR to the socket *file*, never the runtime directory — which also holds the
    // dbus session bus, pulse, and the gpg/ssh agents a directory bind would leak.
    let (socket, env) = resolve_wayland_hole(Some("wayland-0"), Some("/run/user/1000")).unwrap();
    assert_eq!(socket, PathBuf::from("/run/user/1000/wayland-0"));
    assert_ne!(
        socket,
        PathBuf::from("/run/user/1000"),
        "the bind target must be the socket file, never the runtime directory"
    );
    assert_eq!(socket.file_name().unwrap(), "wayland-0");
    assert!(env.contains(&("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string())));
    assert!(env.contains(&("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string())));

    // An absolute display is the socket path verbatim (XDG_RUNTIME_DIR is not needed to
    // locate it, per the Wayland convention).
    let (socket, env) = resolve_wayland_hole(Some("/tmp/wl.sock"), Some("/run/user/1000")).unwrap();
    assert_eq!(socket, PathBuf::from("/tmp/wl.sock"));
    assert!(env.contains(&("WAYLAND_DISPLAY".to_string(), "/tmp/wl.sock".to_string())));

    // No display, an empty display, or a relative display with no runtime dir cannot be
    // located → error, so the caller warns and runs without a display (fail-closed — it
    // never binds a wrong or guessed path).
    assert!(resolve_wayland_hole(None, Some("/run/user/1000")).is_err());
    assert!(resolve_wayland_hole(Some(""), Some("/run/user/1000")).is_err());
    assert!(resolve_wayland_hole(Some("wayland-0"), None).is_err());
}

/// The GUI and audio holes bind a socket and nothing else, whatever the variable names.
///
/// `resolve_wayland_hole` takes `WAYLAND_DISPLAY` as the convention defines it, so `.` resolves to
/// `$XDG_RUNTIME_DIR` itself and an absolute value to any path at all. A bind that followed on the
/// path merely existing would put the whole runtime directory, the other agents' sockets with it,
/// where the guide promises the socket file alone.
#[test]
fn a_gui_or_audio_hole_binds_only_a_socket() {
    let dir = TmpDir::new();
    let socket = dir.join("wayland-0");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let linked = dir.join("linked");
    std::os::unix::fs::symlink(&socket, &linked).unwrap();
    let file = dir.join("file");
    std::fs::write(&file, b"not a server").unwrap();

    assert!(names_a_socket(&socket), "a listening socket is bound");
    assert!(
        names_a_socket(&linked),
        "a link to one too, as WSLg publishes them"
    );
    assert!(!names_a_socket(&file), "a regular file is not");
    assert!(!names_a_socket(&dir.join("missing")), "nor a missing path");
    let (runtime, _) = resolve_wayland_hole(Some("."), Some(dir.path().to_str().unwrap())).unwrap();
    assert!(
        !names_a_socket(&runtime),
        "nor the runtime directory a display of `.` resolves to"
    );
}

/// The merged loader path names no empty element, which the loader would read as the working
/// directory: the project, in a cage whose preambles load with this value before the `[proc]` shim.
///
/// Every producer names a directory today, so each shape here is one a producer could come to
/// emit: an empty value, a value with a doubled, leading or trailing `:`, and nothing but empties.
#[test]
fn the_merged_loader_path_names_no_empty_element() {
    let entry = |v: &str| ("LD_LIBRARY_PATH".to_string(), v.to_string());
    for (shape, given) in [
        ("an empty value", vec![entry(""), entry("/a")]),
        ("a doubled colon", vec![entry("/a::/b")]),
        ("a leading colon", vec![entry(":/a"), entry("/b")]),
        ("a trailing colon", vec![entry("/a:"), entry("/b")]),
    ] {
        let mut env = given;
        super::merge_loader_path(&mut env);
        let value = &env[0].1;
        assert!(
            !value.split(':').any(str::is_empty),
            "{shape}: no empty element survives the merge: {env:?}"
        );
        assert_eq!(env.len(), 1, "{shape}: one entry: {env:?}");
    }

    let mut empties = vec![
        entry(""),
        entry(":"),
        ("HOME".to_string(), "/h".to_string()),
    ];
    super::merge_loader_path(&mut empties);
    assert_eq!(
        empties,
        vec![("HOME".to_string(), "/h".to_string())],
        "a loader path left with no directory is removed rather than set to an empty element"
    );
}

/// Two grants contribute to the loader path, and a cage with both must keep the directories of
/// each. The union is what a path list means; the last-writer rule that governs every other shared
/// key would drop one grant's libraries with no message, which is how a caged app loses its audio
/// or its GPU while both are declared.
#[test]
fn the_loader_path_is_the_union_of_what_each_grant_contributed() {
    let mut env = vec![
        ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
        (
            "LD_LIBRARY_PATH".to_string(),
            "/usr/lib/wsl/lib".to_string(),
        ),
        ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
        (
            "LD_LIBRARY_PATH".to_string(),
            "/store/pulse/lib".to_string(),
        ),
    ];
    super::merge_loader_path(&mut env);
    let loader: Vec<&(String, String)> =
        env.iter().filter(|(k, _)| k == "LD_LIBRARY_PATH").collect();
    assert_eq!(loader.len(), 1, "one entry, not two: {env:?}");
    assert_eq!(
        loader[0].1, "/usr/lib/wsl/lib:/store/pulse/lib",
        "in the order the grants added them"
    );
    assert_eq!(env.len(), 3, "the other keys are untouched: {env:?}");
    assert_eq!(env[0].0, "WAYLAND_DISPLAY", "and keep their order");

    // The ordinary cases: one grant, and none at all.
    let mut one = vec![("LD_LIBRARY_PATH".to_string(), "/only".to_string())];
    super::merge_loader_path(&mut one);
    assert_eq!(
        one,
        vec![("LD_LIBRARY_PATH".to_string(), "/only".to_string())]
    );

    let mut none = vec![("HOME".to_string(), "/home/a".to_string())];
    let before = none.clone();
    super::merge_loader_path(&mut none);
    assert_eq!(none, before, "a cage with neither grant is untouched");
}

/// The spec dump is created owner-only, whatever the umask: past its redacted credentials it still
/// carries the cage's environment, mounts and command.
#[cfg(debug_assertions)]
#[test]
fn the_spec_dump_is_created_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TmpDir::new();
    let dump = dir.join("spec.dump");
    let spec = crate::sandbox::spec::SandboxSpec::new(
        "/".into(),
        Vec::new(),
        vec![("HOME".to_string(), "/home/a".to_string())],
        crate::sandbox::spec::NetPolicy::Shared,
        vec![std::ffi::OsString::from("/bin/true")],
    )
    .expect("a spec");
    let _lock = crate::testutil::env_lock();
    let _dump = crate::testutil::EnvVar::set("SBX_DEBUG_SPEC_DUMP", &dump);
    // A permissive umask, so a file created without a mode of its own is visibly wider than 0600
    // rather than accidentally equal to it.
    let previous = unsafe { libc::umask(0o022) };
    super::debug_dump_spec(&spec, None);
    unsafe { libc::umask(previous) };

    let mode = std::fs::metadata(&dump)
        .expect("the dump is written")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the spec dump is owner-only");
    let text = std::fs::read_to_string(&dump).expect("the dump reads back");
    assert!(
        text.contains("guard: none"),
        "the dump holds the spec: {text}"
    );
}

/// A failed install of the project's tools names `[apps] read_project_pool` for a global app the
/// project has not granted it, and for no other launch: the grant reaches no other runtime, and an
/// app that already reads the pool gains nothing from being told about it.
#[test]
fn only_an_ungranted_global_app_is_told_about_the_project_pool() {
    assert!(suggests_project_pool(
        binds::Runtime::GlobalApp("demo-app"),
        false
    ));
    assert!(!suggests_project_pool(
        binds::Runtime::GlobalApp("demo-app"),
        true
    ));
    assert!(!suggests_project_pool(
        binds::Runtime::ProjectApp("demo-app"),
        false
    ));
    assert!(!suggests_project_pool(
        binds::Runtime::ProjectDefault,
        false
    ));
}

/// The two mise lanes a launch registers equip with different verbs, and only the registration says
/// which gets which: the project's mise file tools are installed when `mise where` does not resolve
/// them, which never moves a version and writes nothing, while the app's own `mise:` packages are
/// pinned in the cage's global config. Swapped, a launch would rewrite the version a project left
/// floating, or leave an app's tool re-resolving `latest` on every exec. A project that is not
/// approved has no lane, and no configuration is named to mise as trusted: the app's own package,
/// which a trusted layer declared, is equipped all the same. Run with a stand-in mise that records
/// each call and resolves nothing.
#[test]
fn the_project_lane_installs_what_is_missing_and_the_app_lane_pins() {
    let Some(bash) = crate::testutil::host_bash("mise lanes run") else {
        return;
    };
    let dir = TmpDir::new();
    let mise = dir.path().join("mise");
    crate::testutil::write_executable(
        &mise,
        "#!/bin/sh\necho \"mise $*\" >> \"$SBX_TEST_RECORD\"\n[ \"$1\" != where ]\n",
    );

    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.mise = Some(crate::config::MiseConfig {
        name: "mise.toml".into(),
        state: crate::trust::TrustState::Trusted,
        files: vec![(
            "mise.toml".into(),
            b"[tools]\n\"core:demo-runtime\" = \"2\"\n".to_vec(),
        )],
    });
    cfg.packages.push(crate::testutil::package(
        "demo-tool",
        crate::config::Backend::Mise("aqua:example/demo-tool".into()),
        crate::trust::TrustState::Trusted,
    ));
    let mut prep = stand_in_prepared(dir.path(), cfg, stand_in_userland(bash, mise));

    let app_lane = "mise -C / use -g --pin -- aqua:example/demo-tool";
    let trusting = vec![(
        "MISE_TRUSTED_CONFIG_PATHS".to_string(),
        dir.path().to_string_lossy().into_owned(),
    )];
    for (state, want_env, want_calls) in [
        (
            crate::trust::TrustState::Trusted,
            trusting,
            vec![
                app_lane,
                "mise where -- core:demo-runtime@2",
                "mise install -- core:demo-runtime@2",
                "mise reshim",
            ],
        ),
        (
            crate::trust::TrustState::Untrusted,
            Vec::new(),
            vec![app_lane],
        ),
        (
            crate::trust::TrustState::Changed,
            Vec::new(),
            vec![app_lane],
        ),
    ] {
        prep.cfg.mise.as_mut().expect("the fixture's file").state = state;
        let mut wraps = Vec::new();
        let env = mise_equip_lanes(&prep, binds::Runtime::ProjectDefault, &mut wraps);
        let argv = wrap_cage_command(vec![OsString::from("true")], wraps);
        let record = dir.path().join(format!("record-{state:?}"));
        let out = crate::testutil::in_own_home(&argv, dir.path())
            .env("SBX_TEST_RECORD", &record)
            .output()
            .expect("run the equip scripts");
        assert!(
            out.status.success(),
            "{state:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let calls = std::fs::read_to_string(&record).expect("the stand-in recorded its calls");
        let calls: Vec<&str> = calls.lines().collect();
        assert_eq!((env, calls), (want_env, want_calls), "{state:?}");
    }
}

/// The cage's mise is told to trust an approved project's file whatever it declares and wherever
/// the network lets the launch fetch: its shell hook refuses a file with only an `[env]` otherwise. A
/// project that is not approved, and a cage that serves only its group's declarations, get none.
#[test]
fn an_approved_mise_file_is_trusted_without_a_tool_to_equip() {
    let dir = TmpDir::new();
    let mut cfg = crate::testutil::resolved_channels(None, None);
    cfg.network = crate::config::NetworkPolicy::Isolated;
    cfg.mise = Some(crate::config::MiseConfig {
        name: "mise.toml".into(),
        state: crate::trust::TrustState::Trusted,
        files: vec![("mise.toml".into(), b"[env]\nDEMO = \"1\"\n".to_vec())],
    });
    let mut prep = stand_in_prepared(
        dir.path(),
        cfg,
        stand_in_userland("/bin/bash".into(), "/bin/mise".into()),
    );
    let trusts = |prep: &Prepared| {
        !mise_equip_lanes(prep, binds::Runtime::ProjectDefault, &mut Vec::new()).is_empty()
    };
    assert!(trusts(&prep));
    prep.project_lane = false;
    assert!(!trusts(&prep), "a cage of the group's declarations alone");
    prep.project_lane = true;
    prep.cfg.mise.as_mut().expect("the fixture's file").state = crate::trust::TrustState::Untrusted;
    assert!(!trusts(&prep), "a project that is not approved");
}

/// The note a standing broker earns is written out: the socket is the global config's own text,
/// and `diag::note`, which prints it, keeps line breaks. A `tcp://` target, whose host the
/// allowlist grammar has already canonicalized, comes back as it is.
#[test]
fn the_socket_a_standing_broker_note_names_is_written_out() {
    let binding = |socket, allow: &[&str]| crate::config::BrokerBinding {
        name: "pg".to_string(),
        socket,
        allow: allow.iter().map(|a| a.to_string()).collect(),
        secret: Vec::new(),
        host: crate::plugins::HostConfig::default(),
        origin: crate::config::Provenance::Global,
    };
    let forged = std::path::PathBuf::from("/run/agent\nsbx: note: forged");
    let rows = [
        (
            binding(crate::config::BrokerTarget::Unix(forged), &["a"]),
            "broker: `pg` stands in front of /run/agent\\x0asbx: note: forged (1 allow entry)",
        ),
        (
            binding(
                crate::config::BrokerTarget::Tcp {
                    host: "::1".to_string(),
                    port: 5432,
                },
                &[],
            ),
            "broker: `pg` stands in front of tcp://[::1]:5432",
        ),
    ];
    let mut failed = Vec::new();
    for (binding, want) in rows {
        let note = standing_broker_note(&binding);
        if note != want {
            failed.push(format!("{:?}: {note:?}", binding.socket));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Install a broker plugin named `fence` that may be given a credential, and that nothing here runs.
fn install_fence(layout: &crate::store::Layout) {
    install_fence_reached(layout, "cage_env = [\"FENCE_SOCK\"]");
}

/// [`install_fence`], with the line of the manifest that says how its clients find the socket.
fn install_fence_reached(layout: &crate::store::Layout, reached: &str) {
    let plugin = layout.plugins_dir().join("fence");
    std::fs::create_dir_all(&plugin).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        format!(
            "name = \"fence\"\ntype = \"broker\"\nexec = \"broker\"\n[broker]\n\
             {reached}\nframing = \"line\"\nmax_frame = 64\nuses_secret = true\n"
        ),
    )
    .unwrap();
    std::fs::write(plugin.join("broker"), "").unwrap();
    std::fs::set_permissions(
        plugin.join("broker"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
}

/// A broker's credential joins the set the launch's lines are redacted against, under the broker's
/// name, as long as the length floor lets it be watched for.
#[test]
fn a_brokers_credential_joins_what_the_launchs_lines_are_redacted_against() {
    let dir = TmpDir::new();
    let layout = crate::store::Layout::under(&dir.path().join("data"));
    crate::store::ensure(&layout).unwrap();
    install_fence(&layout);
    // Beside the project, never in it: a credential the cage could write is refused.
    let held = dir.path().join("credential");
    std::fs::write(&held, "fence value==\n").unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    for (floor, joins) in [(8, true), (64, false)] {
        let mut cfg = crate::testutil::resolved(Vec::new(), Vec::new());
        cfg.redact_min_len = floor;
        cfg.brokers = vec![crate::config::BrokerBinding {
            name: "fence".to_string(),
            socket: crate::config::BrokerTarget::Unix(PathBuf::from("/dev/null")),
            allow: Vec::new(),
            secret: vec![crate::config::SecretSource::File(held.clone())],
            host: crate::plugins::HostConfig::default(),
            origin: crate::config::Provenance::Global,
        }];
        let needles = crate::sandbox::notify_sink::Needles::default();
        let host = BrokerHost {
            layout: &layout,
            cfg: &cfg,
            cwd: &project,
            bwrap: Path::new("/nonexistent/bwrap"),
            quiet: true,
            needles: Some(&needles),
            told: None,
        };
        assert!(broker_plugins(&host, None).is_ok(), "the broker stands");
        let line = "cmd=curl fence value== by=fence_value__";
        let (shown, _) = crate::sandbox::redact::redact_string(
            line,
            &needles.read().unwrap(),
            &crate::sandbox::redact::Placeholder::Plain,
        );
        let want = match joins {
            true => "cmd=curl ${fence} by=${fence}",
            false => line,
        };
        assert_eq!(shown, want, "under a floor of {floor}");
    }
}

/// A broker given a credential does not stand in front of a socket in the project, and the
/// credential is not read for it. One that is given none stands, unless a link leads there.
#[test]
fn a_brokers_credential_is_not_read_for_a_socket_in_the_project() {
    let dir = TmpDir::new();
    let layout = crate::store::Layout::under(&dir.path().join("data"));
    crate::store::ensure(&layout).unwrap();
    install_fence(&layout);
    let project = dir.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let inside = project.join("pg.sock");
    let _listening = std::os::unix::net::UnixListener::bind(&inside).unwrap();
    // Reading it fails, and a credential that does not resolve stops a launch.
    let absent = crate::config::SecretSource::File(dir.path().join("no-credential"));

    let standing = |socket: &Path, secret: &[crate::config::SecretSource]| {
        let mut cfg = crate::testutil::resolved(Vec::new(), Vec::new());
        cfg.brokers = vec![crate::config::BrokerBinding {
            name: "fence".to_string(),
            socket: crate::config::BrokerTarget::Unix(socket.to_path_buf()),
            allow: Vec::new(),
            secret: secret.to_vec(),
            host: crate::plugins::HostConfig::default(),
            origin: crate::config::Provenance::Global,
        }];
        let host = BrokerHost {
            layout: &layout,
            cfg: &cfg,
            cwd: &project,
            bwrap: Path::new("/nonexistent/bwrap"),
            quiet: true,
            needles: None,
            told: None,
        };
        broker_plugins(&host, None)
            .ok()
            .map(|up| up.reachable.len())
    };
    assert_eq!(standing(&inside, std::slice::from_ref(&absent)), Some(0));
    assert_eq!(standing(&inside, &[]), Some(1));
    let outside = Path::new("/dev/null");
    assert_eq!(standing(outside, &[absent]), None, "it is read there");
    // A link there leads wherever a session points it, so no broker stands behind one.
    let link = project.join("link.sock");
    std::os::unix::fs::symlink(&inside, &link).unwrap();
    assert_eq!(standing(&link, &[]), Some(0));
}

/// A broker that declares no `secret` is not among those whose `secret` a launch does not read, so
/// that the reason it does not stand for is still said where the others' are left to the caller.
#[test]
fn a_broker_without_a_secret_is_not_told_of_as_one_whose_secret_is_not_read() {
    let dir = TmpDir::new();
    let layout = crate::store::Layout::under(&dir.path().join("data"));
    let broker = |name: &str, secret| crate::config::BrokerBinding {
        name: name.to_string(),
        socket: crate::config::BrokerTarget::Unix(dir.path().join("absent.sock")),
        allow: Vec::new(),
        secret,
        host: crate::plugins::HostConfig::default(),
        origin: crate::config::Provenance::Global,
    };
    let secret = crate::config::SecretSource::File(dir.path().join("credential"));
    let mut cfg = crate::testutil::resolved(Vec::new(), Vec::new());
    cfg.brokers = vec![broker("bare", Vec::new()), broker("given", vec![secret])];
    let unread = unread_broker_secrets(&layout, &cfg, dir.path());
    assert_eq!(unread.keys().collect::<Vec<_>>(), ["given"]);
}

/// A launch stands up a broker for a `tcp://` address only where its network rules admit it, and
/// never for a plugin whose clients look for the socket at the host's own path: there is none.
#[test]
fn a_launch_stands_up_a_tcp_broker_its_rules_admit() {
    use crate::allowlist::{EgressPolicy, classify};
    for (reached, rule, stands) in [
        ("cage_env = [\"FENCE_SOCK\"]", "tcp://db.test:5432", 1),
        ("cage_env = [\"FENCE_SOCK\"]", "tcp://db.test:5433", 0),
        ("at_host_path = true", "tcp://db.test:5432", 0),
    ] {
        let dir = TmpDir::new();
        let layout = crate::store::Layout::under(&dir.path().join("data"));
        crate::store::ensure(&layout).unwrap();
        install_fence_reached(&layout, reached);
        let project = dir.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let mut cfg = crate::testutil::resolved(Vec::new(), Vec::new());
        let policy = EgressPolicy::new(vec![classify(rule).unwrap()], Vec::new());
        cfg.network = crate::config::NetworkPolicy::Allowlist(Box::new(policy));
        cfg.brokers = vec![crate::config::BrokerBinding {
            name: "fence".to_string(),
            socket: crate::config::BrokerTarget::Tcp {
                host: "db.test".to_string(),
                port: 5432,
            },
            allow: Vec::new(),
            secret: Vec::new(),
            host: crate::plugins::HostConfig::default(),
            origin: crate::config::Provenance::Global,
        }];
        let host = BrokerHost {
            layout: &layout,
            cfg: &cfg,
            cwd: &project,
            bwrap: Path::new("/nonexistent/bwrap"),
            quiet: true,
            needles: None,
            told: None,
        };
        let Ok(up) = broker_plugins(&host, None) else {
            panic!("the launch stops, {reached}, under {rule}");
        };
        assert_eq!(up.reachable.len(), stands, "{reached}, under {rule}");
    }
}

/// The socket of a broker at the address of the host's own is what the cage finds there, whatever
/// `[fs]` says of the socket, of its directory or of a neighbour, and that directory is held in
/// place, once. Where `[fs]` closes the path the cage finds nothing and the broker is not told of.
#[test]
fn a_brokers_socket_is_laid_over_the_hosts_whatever_fs_says() {
    let dir = TmpDir::new();
    let project = dir.path().join("project");
    std::fs::create_dir_all(project.join("run")).unwrap();
    std::fs::write(project.join("run/beside"), "").unwrap();
    let socket = project.join("run/pg.sock");
    let _listening = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let broker = |name: &str, dest: &Path| broker::Reachable {
        name: name.to_string(),
        src: PathBuf::from("/own").join(name),
        dest: dest.to_path_buf(),
        env: Vec::new(),
        host_deadline: Duration::from_secs(1),
    };
    let apart = Path::new("/tmp/sbx-broker-two/two.sock");
    let standing = [broker("one", &socket), broker("two", apart)];
    let decoys = decoys_at(dir.path());
    let sources = pin_sources(&[], &project, true);

    let mut failed = Vec::new();
    for (deny, readonly, stands) in [
        (None, None, true),
        (None, Some("run/"), true),
        (None, Some("run/pg.sock"), true),
        (None, Some("run/beside"), true),
        (Some("run/beside"), None, true),
        (Some("run/"), None, false),
        (Some("run/pg.sock"), None, false),
    ] {
        let named = |entry: Option<&str>| entry.map(str::to_string).into_iter().collect();
        let policy = crate::config::fspolicy::FsPolicy {
            deny: named(deny),
            readonly: named(readonly),
            ..Default::default()
        };
        let masks = crate::sandbox::fsmask::expand(&project, &policy, &[], None);
        assert!(masks.refused.is_none(), "{:?}", masks.refused);
        let mut fs = FsMasks {
            binds: crate::sandbox::fsmask::agent_binds(&masks, &decoys, true),
            masks,
            decoys: None,
        };
        let mut laid = fs.binds.clone();
        let in_cage = lay_brokers(&standing, &mut fs, &mut laid);
        let names: Vec<&str> = in_cage.iter().map(|b| b.name.as_str()).collect();
        // The last mount at or above the path is what the cage finds there.
        let found = laid.iter().rfind(|bind| socket.starts_with(&bind.dest));
        let found = found.map(|bind| bind.src.as_path());
        // The one that stands elsewhere than on a socket of the host's is no fence.
        let fenced = fences(&in_cage);
        assert_eq!(fenced, if stands { vec![socket.clone()] } else { vec![] });
        // The directory above the socket is held, but where a mask of its own holds it.
        let above = crate::config::held_parents(&with_fences(&sources, &fenced));
        let holds = parent_holds(&above, &[], &fs.masks, &fs.binds);
        let run = project.join("run");
        let held = holds.iter().filter(|b| b.dest == run && b.writable).count();
        let kept = kept_mounts(&fs.binds, &fenced, &above);
        let on_it: Vec<_> = kept.iter().filter(|m| m.path == socket).collect();
        let at = |path: &Path| kept.iter().position(|m| m.path == path);
        let of_run: Vec<_> = kept.iter().filter(|m| m.path == run).collect();
        use crate::sandbox::maskkeeper::Keeps;
        let right = if stands {
            names == ["one", "two"]
                && found == Some(Path::new("/own/one"))
                && on_it.len() == 1
                && on_it[0].keeps == Keeps::Fenced
                && held == usize::from(readonly != Some("run/"))
                && of_run.len() == 1
                && at(&run) < at(&socket)
        } else {
            names == ["two"]
                && found.is_some_and(|src| src.starts_with(dir.path().join("decoys")))
                && kept
                    .iter()
                    .all(|m| m.keeps == Keeps::Denied || m.keeps == Keeps::Held)
        };
        if !right {
            failed.push(format!(
                "{deny:?} {readonly:?}: {names:?} {laid:#?} {kept:#?}"
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The host's socket a broker stands on is told where it has another name, which the broker is not
/// on: a hard link, or on a disk that finds a path in another case too, its own name or that of a
/// directory held above it. One with a single name is not told.
#[test]
fn a_socket_with_a_name_its_broker_is_not_on_is_told() {
    let dir = TmpDir::new();
    let at = |name: &str| dir.path().join(name);
    std::fs::create_dir(at("run")).unwrap();
    let socket = at("run/pg.sock");
    let _listening = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let parents = [crate::config::Bind {
        path: at("run"),
        writable: true,
    }];
    let said = |spelled: Spelled, above: Spelled| {
        let answers = [(socket.clone(), spelled), (at("run"), above)];
        let ask = |_| Spellings::told(answers.clone());
        fences_gone_round(std::slice::from_ref(&socket), &parents, ask)
    };
    let once = || Spelled::Once;
    assert_eq!(said(once(), once()), Vec::<String>::new());
    for (spelled, above, holds) in [
        (Spelled::Also(at("run/PG.SOCK")), once(), "/run/PG.SOCK`"),
        (once(), Spelled::Also(at("RUN")), "/RUN/pg.sock`"),
        (Spelled::Unsure, once(), "cannot tell"),
    ] {
        let said = said(spelled, above);
        assert!(
            said.len() == 1 && said[0].contains(holds),
            "{holds}: {said:?}"
        );
    }
    std::fs::hard_link(&socket, at("other.sock")).unwrap();
    let said = said(once(), once());
    let linked = "pg.sock` has another name, a hard link";
    assert!(said.len() == 1 && said[0].contains(linked), "{said:?}");
    let asked = |_| panic!("no broker stands on a socket");
    assert!(fences_gone_round(&[], &parents, asked).is_empty());
}

/// The services the contract is told of are the ones that stand, each with the `allow` its own table
/// holds. A variable is named where the cage's environment still leads to that service's socket: not
/// for the earlier of two brokers that claim it, nor where the configuration's `[env]` sets it.
#[test]
fn a_service_is_told_with_the_variables_that_lead_to_it() {
    let broker = |name: &str, vars: &[&str]| {
        let dest = format!("/tmp/{name}.sock");
        broker::Reachable {
            name: name.to_string(),
            src: PathBuf::from("/host.sock"),
            dest: PathBuf::from(&dest),
            env: vars
                .iter()
                .map(|key| (key.to_string(), dest.clone()))
                .collect(),
            host_deadline: Duration::from_secs(1),
        }
    };
    let binding = |name: &str, allow: &[&str]| crate::config::BrokerBinding {
        name: name.to_string(),
        socket: crate::config::BrokerTarget::Unix(PathBuf::from("/host.sock")),
        allow: allow.iter().map(|a| a.to_string()).collect(),
        secret: Vec::new(),
        host: crate::plugins::HostConfig::default(),
        origin: crate::config::Provenance::Global,
    };
    let mut cfg = crate::testutil::resolved(Vec::new(), Vec::new());
    cfg.brokers = vec![
        binding("absent", &["x"]),
        binding("one", &["a", "b"]),
        binding("two", &[]),
    ];
    cfg.ssh_agent_confirm = true;
    let standing = [
        broker("one", &["ONE", "BOTH", "MOVED"]),
        broker("two", &["BOTH"]),
    ];
    let mut env: Vec<(String, String)> = standing.iter().flat_map(|b| b.env.clone()).collect();
    env.push(("MOVED".to_string(), "/elsewhere.sock".to_string()));
    let agent = (
        sshagent::AUTH_SOCK_ENV.to_string(),
        sshagent::CAGE_UDS.to_string(),
    );
    let told = |name, allow, vars: &[&'static str]| FencedService {
        grant: ServiceGrant::Broker { name, allow },
        socket: match name {
            "one" => Path::new("/tmp/one.sock"),
            _ => Path::new("/tmp/two.sock"),
        },
        vars: vars.to_vec(),
    };
    let allow = ["a".to_string(), "b".to_string()];
    let brokers = [told("one", &allow, &["ONE"]), told("two", &[], &["BOTH"])];
    assert_eq!(fenced_services(false, &standing, &cfg, &env), brokers);

    let ssh_agent = |vars: &[&'static str]| FencedService {
        grant: ServiceGrant::SshAgent { confirm: true },
        socket: Path::new(sshagent::CAGE_UDS),
        vars: vars.to_vec(),
    };
    assert_eq!(
        fenced_services(true, &[], &cfg, &env),
        [ssh_agent(&[])],
        "a variable the cage is not given leads nowhere"
    );
    env.insert(0, agent);
    let all = fenced_services(true, &standing, &cfg, &env);
    assert_eq!(all[0], ssh_agent(&[sshagent::AUTH_SOCK_ENV]));
    assert_eq!(all[1..], brokers);
}

/// The paths a launch's own diagnostics name are written out: each is an environment value
/// (`SSH_AUTH_SOCK`, `WAYLAND_DISPLAY` under `XDG_RUNTIME_DIR`, `SBX_BWRAP_BIN`) or one of sbx's
/// own directories, which the environment places, and every printer here keeps line breaks.
#[test]
fn the_paths_a_launch_names_in_its_diagnostics_are_written_out() {
    const FORGED: &str = "sbx: note: forged";
    let forged = |at: &Path| PathBuf::from(format!("{}\n{FORGED}", at.display()));
    let tmp = TmpDir::new();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"a file, not a directory").unwrap();
    let decoys = decoys_at(tmp.path());
    let pin_failure = |path: PathBuf, decoys: Option<&crate::sandbox::fsmask::Decoys>| {
        let pins = [crate::config::Bind {
            path,
            writable: false,
        }];
        match establish_control_plane_pins(&pins, &[], decoys) {
            Ok(_) => "established".to_string(),
            Err(e) => e.to_string(),
        }
    };
    let data = forged(Path::new("/home/u/.local/share/sbx"));
    let unlaid = [binds::ExtraBind {
        src: decoys.dir.clone(),
        dest: data.join("projects"),
        writable: false,
    }];
    let without = WithoutBindFd {
        binds_by_path: true,
        pins_home: true,
        pool_left_out: true,
    };
    let by_path = without.warnings(&forged(Path::new("/opt/bwrap")));
    let rows = [
        (
            "a pin that cannot be created",
            pin_failure(forged(&blocker.join("root")), Some(&decoys)),
            "root\\x0asbx: note: forged: ",
        ),
        (
            "a pin with no decoy to bind from",
            pin_failure(forged(&tmp.path().join("leaf")), None),
            "nothing empty to bind it from",
        ),
        (
            "the host ssh-agent",
            unreachable_agent_warning(
                &forged(Path::new("/run/user/1000/agent")),
                &std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
            ),
            "cannot reach the host ssh-agent",
        ),
        (
            "the compositor socket",
            missing_compositor_warning(&forged(Path::new("/run/user/1000/wayland-0"))),
            "the compositor socket",
        ),
        (
            "the project's store lock",
            store_lock_wait_note(&data.join("projects/p1/store.lock")),
            "waiting for the project's store lock",
        ),
        (
            "a pin with no mount to land on",
            unlaid_pins_error(&unlaid),
            "nothing mounted to pin",
        ),
        (
            "bubblewrap, under [bind]",
            by_path.first().cloned().unwrap_or_default(),
            "the `[bind]` sources are mounted by path",
        ),
        (
            "bubblewrap, under [open]",
            by_path.get(1).cloned().unwrap_or_default(),
            "pins over the cage's home",
        ),
        (
            "bubblewrap, under [apps] read_project_pool",
            by_path.get(2).cloned().unwrap_or_default(),
            "`[apps] read_project_pool` has no effect",
        ),
    ];
    let failed: Vec<_> = rows
        .into_iter()
        .filter(|(_, message, phrase)| {
            !message.contains(phrase) || message.lines().any(|line| line.starts_with(FORGED))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The body [`an_inline_flake_is_announced_as_built_only_when_it_is_not_yet`] runs alone, to read
/// what is printed; anywhere else it does nothing.
#[test]
#[ignore = "run alone, by the test that reads what it prints"]
fn inline_flakes_announced() {
    crate::testutil::when_run_alone(|dir| {
        let userland = stand_in_userland(PathBuf::from("/bin/sh"), PathBuf::from("/bin/mise"));
        let cfg = crate::testutil::resolved_channels(None, None);
        let mut prep = stand_in_prepared(Path::new(dir), cfg, userland);
        let pairs = [(
            "path:/x#default".to_string(),
            PathBuf::from("/x"),
            PathBuf::from("/y"),
            "tool".to_string(),
        )];
        for (in_batch, name) in [(false, "alone"), (true, "batched")] {
            prep.in_batch = in_batch;
            let mut wraps = Vec::new();
            inline_flake_build(&prep, &pairs, &[name.to_string()], &mut wraps);
            // The build is registered either way: only the line is left out.
            crate::testutil::written(&format!("{name}: {} build(s)\n", wraps.len()))?;
        }
        Ok(())
    });
}

/// The line of the inline flakes says that one already built is not built again, and a roll, which
/// opens a cage per group, leaves it out as it does the line of the mise tools.
#[test]
fn an_inline_flake_is_announced_as_built_only_when_it_is_not_yet() {
    let ran = crate::testutil::run_alone(concat!(module_path!(), "::inline_flakes_announced"));
    assert!(ran.ended_well(), "{ran:?}");
    for built in ["alone: 1 build(s)", "batched: 1 build(s)"] {
        assert!(ran.stdout.contains(built), "{ran:?}");
    }
    let lines: Vec<&str> = ran
        .stderr
        .lines()
        .filter(|line| line.contains("inline flakes"))
        .collect();
    assert!(
        matches!(lines[..], [line] if line.contains("if not built yet: alone")),
        "{ran:?}"
    );
}

/// What a launch does otherwise without `--bind-fd` is told of that launch alone: its binds when it
/// has some, and the project's pool when it could have been shared, which is with a global app,
/// once `sbx run` has filled it, unless `[apps] read_project_pool` says no.
#[test]
fn a_launch_tells_only_what_it_does_without_bind_fd() {
    let dir = TmpDir::new();
    let cfg = crate::testutil::resolved_channels(None, None);
    let userland = stand_in_userland(PathBuf::from("/bin/sh"), PathBuf::from("/bin/mise"));
    let mut prep = stand_in_prepared(dir.path(), cfg, userland);
    prep.cfg.apps_read_project_pool = true;
    let app = binds::Runtime::GlobalApp("claude");
    let told = |prep: &super::super::Prepared, runtime, binds: &[_], pins_home| {
        let without = WithoutBindFd::of(prep, runtime, binds, pins_home);
        (
            without.binds_by_path,
            without.pins_home,
            without.pool_left_out,
        )
    };
    let nothing = (false, false, false);
    assert_eq!(told(&prep, app, &[], false), nothing, "no pool yet");
    let bind = crate::config::Bind {
        path: PathBuf::from("/a"),
        writable: false,
    };
    assert_eq!(told(&prep, app, &[bind], false), (true, false, false));
    assert_eq!(told(&prep, app, &[], true), (false, true, false));

    let id = binds::project_runtime_id(&prep.cwd).unwrap();
    let home = prep
        .layout
        .data_dir()
        .join("projects")
        .join(id)
        .join("home");
    std::fs::create_dir_all(home.join(".local/share/mise/installs")).unwrap();
    assert_eq!(told(&prep, app, &[], false), (false, false, true));
    for own in [
        binds::Runtime::ProjectApp("claude"),
        binds::Runtime::ProjectDefault,
    ] {
        assert_eq!(told(&prep, own, &[], false), nothing);
    }
    prep.cfg.apps_read_project_pool = false;
    assert_eq!(told(&prep, app, &[], false), nothing);
}

/// Every withholding of a launch is announced as a trust drop, and only those: the resolution's own
/// drops first, then one line for the withheld packages, one for the `nix:` tools of a cage that
/// equips, and one for a mise file held back, each closing on its verdict's reason so the notifier
/// and the detached log both read it as one. Read off the resolution's warnings alone, an untrusted
/// project's withheld packages and tools would reach neither. A cage that does not equip withholds
/// no `nix:` tool, and a trusted project withholds nothing. Every case is checked before the test
/// fails.
#[test]
fn every_withholding_of_a_launch_is_announced_as_a_trust_drop() {
    use crate::trust::TrustState;
    let gpu = ".sbx.toml: ignoring `gpu` posture (untrusted — run `sbx trust`)";
    let cfg_for = |state: TrustState| {
        let mut cfg = crate::testutil::resolved_channels(None, None);
        cfg.warnings = vec![
            "sbx.toml: ignoring unknown notify event `egress`".to_string(),
            gpu.to_string(),
        ];
        for (name, verdict) in [
            ("hello", state),
            ("node", TrustState::Trusted),
            ("figlet", state),
        ] {
            cfg.packages.push(crate::testutil::package(
                name,
                crate::config::Backend::Nix(name.into()),
                verdict,
            ));
        }
        cfg.mise = Some(crate::config::MiseConfig {
            name: ".mise.toml".into(),
            state,
            files: vec![(
                ".mise.toml".into(),
                b"[tools]\n\"nix:jq\" = \"1.7\"\n\"nix:ripgrep\" = \"14\"\nnode = \"20\"\n"
                    .to_vec(),
            )],
        });
        cfg
    };
    let mut wrong = Vec::new();
    for (state, reason) in [
        (TrustState::Untrusted, "(untrusted — run `sbx trust`)"),
        (
            TrustState::Changed,
            "(changed since it was trusted — re-run `sbx trust`)",
        ),
    ] {
        let want = [
            gpu.to_string(),
            format!(".sbx.toml: withholding package(s) `hello`, `figlet` {reason}"),
            format!("withholding nix tool(s) `jq`, `ripgrep` {reason}"),
            withheld_mise(&cfg_for(state)).expect("the mise file is withheld"),
        ];
        let drops = trust_drops(&cfg_for(state), true);
        if drops != want {
            wrong.push(format!("{state:?}, equipped: {drops:#?}"));
        }
        if let Some(missed) = drops.iter().find(|w| !crate::config::is_trust_drop(w)) {
            wrong.push(format!("{state:?}: not read as a trust drop: {missed}"));
        }
        // The mise file is withheld from every cage, the `nix:` tools only where they are built.
        let drops = trust_drops(&cfg_for(state), false);
        if drops != [&want[..2], &want[3..]].concat() {
            wrong.push(format!("{state:?}, not equipped: {drops:#?}"));
        }
    }
    let trusted = trust_drops(&cfg_for(TrustState::Trusted), true);
    if trusted != [gpu.to_string()] {
        wrong.push(format!("trusted: {trusted:#?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Each trust drop of a launch reaches the notifier as an announcement of its own.
#[test]
fn each_trust_drop_of_a_launch_is_announced() {
    use crate::notify::{NotifyMode, NotifyPolicy};
    use crate::sandbox::notify_sink::{Notifier, Sink};
    use std::sync::{Arc, Mutex};
    struct Seen(Arc<Mutex<Vec<String>>>);
    impl Sink for Seen {
        fn deliver(
            &mut self,
            summary: &str,
            body: &str,
            _: Option<u32>,
        ) -> Result<Option<u32>, ()> {
            self.0.lock().unwrap().push(format!("{summary}\n{body}"));
            Ok(None)
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let notifier = Notifier::recording(
        NotifyPolicy::uniform(NotifyMode::Always),
        Box::new(Seen(Arc::clone(&seen))),
    );
    let drops = [
        ".sbx.toml: withholding package(s) `hello` (untrusted — run `sbx trust`)".to_string(),
        "withholding nix tool(s) `jq` (untrusted — run `sbx trust`)".to_string(),
    ];
    announce_trust_drops(&notifier, &drops);
    // The notifier's drop delivers what it holds.
    drop(notifier);
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.len() == 2 && seen[0].contains("`hello`") && seen[1].contains("`jq`"),
        "{seen:#?}"
    );
}

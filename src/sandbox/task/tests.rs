use super::*;
use crate::config::{Encoding, TaskSecret};
use crate::testutil::task_spec as task;

// --- what a launcher leaves open ---

/// Whether this process still holds the file identified by `(dev, ino)` open.
///
/// Asked by identity rather than by descriptor number: a number freed by a close is reused
/// immediately, and the harness runs other tests on other threads, so a number-based check would
/// answer about whatever opened next.
fn holds_open(dev: u64, ino: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd")
        .flatten()
        .any(|entry| {
            std::fs::metadata(entry.path())
                .map(|m| m.dev() == dev && m.ino() == ino)
                .unwrap_or(false)
        })
}

/// A launcher's `--args` file holds the invocation's resolved credential in plaintext. Its
/// descriptor is close-on-exec in this process, so a sibling cage spawned while it is open inherits
/// nothing (`memfd::tests::the_parents_own_copy_is_close_on_exec` pins that). What this pins is how
/// long this process keeps it: no longer than the spawn that hands it to bwrap.
///
/// The descriptors have done their whole job once `spawn` has forked, which is why the command
/// that holds them is taken by value here and the caller is handed back only the child.
#[test]
fn a_launchers_credential_memfds_do_not_outlive_the_fork_that_carries_them() {
    use std::os::unix::fs::MetadataExt;

    let args = super::super::memfd::write(c"sbx-args", b"--setenv\0DB_PASSWORD\0hunter2\0")
        .expect("an anonymous file");
    let meta = args.metadata().expect("the anonymous file's identity");
    let (dev, ino) = (meta.dev(), meta.ino());
    assert!(
        holds_open(dev, ino),
        "the fixture must start with the descriptor open"
    );

    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", ":"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    super::super::memfd::inherit_across_exec(&mut command, vec![args]);
    assert!(
        holds_open(dev, ino),
        "the prepared command holds the descriptor until it has spawned"
    );
    let mut child = spawn_launcher(command).expect("a launcher that exists");

    assert!(
        !holds_open(dev, ino),
        "the invocation's credential file is still open, so every cage spawned while this one \
         runs inherits it"
    );
    let _ = child.wait();
}

// --- how many run at once ---

/// An id already live is refused rather than admitted over the running entry, whose guard would
/// otherwise remove the later invocation's entry when the earlier one ends.
#[test]
fn an_id_already_live_is_refused() {
    let engine = TaskEngine::inventory_only(Vec::new());
    let first = engine
        .enter(7, "probe", false)
        .expect("the first is admitted");
    let refused = match engine.enter(7, "probe", false) {
        Ok(_) => panic!("a live id must not be admitted twice"),
        Err(why) => why,
    };
    assert!(refused.contains("already running"), "{refused}");
    drop(first);
    engine
        .enter(7, "probe", false)
        .expect("an id no longer live is not refused");
}

/// The registry admits [`MAX_LIVE`] invocations and refuses the next, whether or not anyone is
/// waiting for them.
///
/// A caller waiting for its invocation was what stood in for this bound, and it counts callers:
/// the cage opens as many connections as the plane serves, each blocking on an invocation of its
/// own, so the wait bounds one per connection and nothing per session.
#[test]
fn live_invocations_are_capped_whether_or_not_a_caller_is_waiting() {
    let engine = TaskEngine::inventory_only(Vec::new());
    let mut held: Vec<_> = (0..MAX_LIVE as u64)
        .map(|id| {
            engine
                .enter(id, "probe", false)
                .expect("every invocation under the cap is admitted")
        })
        .collect();

    // Matched rather than `expect_err`, which would ask the guard to be printable for a case
    // that never produces one.
    let refused = match engine.enter(900, "probe", false) {
        Ok(_) => panic!("past the cap, an invocation must be refused"),
        Err(why) => why,
    };
    assert!(
        refused.contains("invocations are already running"),
        "the refusal must say what the limit is about: {refused}"
    );

    // The cap is on what is live, not on what has run: a finished invocation gives its slot back.
    held.pop();
    engine
        .enter(901, "probe", false)
        .expect("a slot given back admits the next caller");
}

/// A registry that cannot be read admits nothing, attached invocations included.
///
/// A caller waiting for its invocation bounds it without any lock being consulted, but `MAX_LIVE`
/// is a bound that cannot be known without the lock, so admitting past a poisoned one would make
/// poisoning it the way around the cap. The registry is poisoned here the way production would
/// poison it: a thread that panics holding it (the panic message below is the test doing that, not
/// a failure).
#[test]
fn a_registry_that_cannot_be_read_admits_nothing() {
    let engine = TaskEngine::inventory_only(Vec::new());
    let registry = engine.running.clone();
    let poisoner = std::thread::spawn(move || {
        let _held = registry.lock().expect("the registry");
        panic!("a handler failed while holding the registry");
    })
    .join();
    assert!(poisoner.is_err(), "the poisoning thread must have panicked");

    for detached in [false, true] {
        let refused = match engine.enter(1, "probe", detached) {
            Ok(_) => panic!("a cap that cannot be evaluated must not be assumed satisfied"),
            Err(why) => why,
        };
        assert!(
            refused.contains("the invocation registry is unavailable"),
            "detached={detached}: {refused}"
        );
    }
}

/// The detached cap still bites first, and says so: it is the tighter of the two, and its
/// refusal is the one that tells a caller `--detach` is what it ran out of.
#[test]
fn the_detached_cap_is_the_one_that_answers_a_detached_caller() {
    let engine = TaskEngine::inventory_only(Vec::new());
    let _held: Vec<_> = (0..MAX_DETACHED as u64)
        .map(|id| {
            engine
                .enter(id, "probe", true)
                .expect("under the detached cap")
        })
        .collect();

    let refused = match engine.enter(900, "probe", true) {
        Ok(_) => panic!("past the detached cap, an invocation must be refused"),
        Err(why) => why,
    };
    assert!(
        refused.contains("detached invocations are already running"),
        "{refused}"
    );
    // And the wider cap has room left, so an attached caller is still served: a full detached
    // slate must not refuse the call that would inspect it.
    engine
        .enter(901, "probe", false)
        .expect("an attached invocation with the detached slate full");
}

/// The registry entry an admission holds can be taken out of it, and the invocation keeps
/// reading as running until whoever took it lets go.
///
/// That is what the detached path rests on. Left inside the admission, the entry is released
/// the moment the run returns, and the result it will answer with is stored two statements
/// later; an invocation caught in between reads as neither running nor holding a result, and
/// the reader's remaining branches call it unknown or evicted. Both are false, and a caller
/// that asks once acts on them.
#[test]
fn a_taken_registration_keeps_the_invocation_visible_until_it_is_dropped() {
    let engine = TaskEngine::inventory_only(vec![task()]);
    let mut admitted = engine
        .admit(
            "db-query",
            &values(&[("sql", "SELECT one")]),
            &values(&[]),
            7,
            true,
        )
        .expect("the admission");

    let live = admitted.hold_registration().expect("the entry, once");
    assert!(
        admitted.hold_registration().is_none(),
        "there is one entry, and the first caller has it"
    );

    // Everything else the admission holds goes; the entry does not.
    drop(admitted);
    assert!(
        engine.running().iter().any(|row| row.id == 7),
        "the invocation must still read as running while its registration is held"
    );

    drop(live);
    assert!(
        !engine.running().iter().any(|row| row.id == 7),
        "and stop reading as running once it is let go"
    );
}

/// A panic in an unrelated thread does not make a live invocation vanish from the registry.
///
/// [`crate::sandbox::locks`] settles this once for the whole program and names this very reader: a
/// registry the run consults recovers from a poisoned lock, because what such a record is worth is
/// precisely that it survived whatever went wrong. With `.ok()` instead in these two readers, one
/// panic anywhere would turn a running invocation into no invocation at all — not an error the
/// caller could see, but a confident wrong answer they would act on. `output_held`, three fields
/// away, recovers too.
#[test]
fn a_poisoned_registry_still_reports_the_invocation_it_holds() {
    let engine = TaskEngine::inventory_only(vec![task()]);
    let admitted = engine
        .admit(
            "db-query",
            &values(&[("sql", "SELECT one")]),
            &values(&[]),
            7,
            true,
        )
        .expect("the admission");

    // Poisoned after the admission, so the entry is already in the registry: `enter` refuses on a
    // poisoned lock by its own argument, which is about a cap and not about a reader.
    let registry = engine.running.clone();
    let _ = std::thread::spawn(move || {
        let _held = registry.lock().expect("the registry");
        panic!("the holder gives up mid-flight");
    })
    .join();
    assert!(
        engine.running.lock().is_err(),
        "the fixture must actually poison the lock, or this test asserts nothing"
    );

    assert!(
        engine.running().iter().any(|row| row.id == 7),
        "a poisoned registry must still list what it holds"
    );
    assert!(
        engine.describe(7).is_some(),
        "and must still describe it — the pair `sbx task status` asks for"
    );

    // An order to stop reaches it as well. Refusing to set the flag reported `NotRunning` for an
    // invocation that was right there, and left it running — the one answer that is wrong in both
    // halves at once. It reads as `Stopping` here because nothing is polling the flag in this test,
    // which is the honest outcome: asked for, not yet observed to have happened.
    assert_eq!(
        engine.stop(7),
        StopOutcome::Stopping,
        "a stop must set the flag on a poisoned registry, not report the invocation missing"
    );

    // And the release recovers too, which is what keeps the registry finite: an entry that could
    // not be removed would read as running for the rest of the session and count against the
    // admission cap for every invocation after it.
    drop(admitted);
    assert!(
        !engine.running().iter().any(|row| row.id == 7),
        "a poisoned registry must still let go of what has ended"
    );
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// A value fills the element that holds the placeholder and never becomes a second argument —
// the property that keeps a caller from restructuring the command.
#[test]
fn substitution_stays_inside_one_argv_element() {
    let argv = substitute(&task().cmd, &values(&[("sql", "SELECT one two")])).unwrap();
    assert_eq!(
        argv,
        vec![
            OsString::from("psql"),
            OsString::from("-c"),
            OsString::from("SELECT one two")
        ],
        "a value with spaces stays one element"
    );
}

#[test]
fn substitution_handles_several_placeholders_and_literal_braces() {
    let cmd = vec!["prog".to_string(), "{a}-{b}".to_string(), "{}".to_string()];
    let argv = substitute(&cmd, &values(&[("a", "1"), ("b", "2")])).unwrap();
    assert_eq!(argv[1], OsString::from("1-2"));
    assert_eq!(
        argv[2],
        OsString::from("{}"),
        "an empty brace pair is literal"
    );
}

// The paths an exec refusal names reach the caller like the output does, so they are scanned
// like the output — otherwise the one text a caller receives that the *command* composed would
// be the one spelling the substituter never saw.
#[test]
fn a_credential_spelled_into_an_exec_path_comes_back_substituted() {
    let needles = vec![crate::sandbox::proxy::SecretNeedle::named(
        "DEMO_API_KEY",
        b"s3cr3t-value".to_vec(),
    )];
    let named = vec![
        crate::sandbox::proc_enforce::Refusal {
            caller: "/nix/store/demo/bin/sh".to_string(),
            target: "/nix/store/demo/bin/s3cr3t-value".to_string(),
        },
        // The caller is attacker-influenced too the moment a command is composed rather than
        // declared, so both fields are scanned, not just the target.
        crate::sandbox::proc_enforce::Refusal {
            caller: "/tmp/s3cr3t-value".to_string(),
            target: "/nix/store/demo/bin/curl".to_string(),
        },
    ];

    let refused = crate::sandbox::proc_enforce::Refused { named, more: true };
    let refused = TaskEngine::substituted_refusals(refused, &needles, &Placeholder::Plain);

    assert!(refused.more, "what a report leaves out stays said");
    let out = refused.named;
    assert_eq!(
        out[0].target, "/nix/store/demo/bin/${DEMO_API_KEY}",
        "the credential must not reach the caller in the program name"
    );
    assert_eq!(
        out[1].caller, "/tmp/${DEMO_API_KEY}",
        "nor in the name of the program that reached for it"
    );
    assert_eq!(
        out[0].caller, "/nix/store/demo/bin/sh",
        "a path carrying no credential is left exactly as the kernel reported it"
    );
    assert_eq!(out[1].target, "/nix/store/demo/bin/curl");
}

/// The paths of a refusal are read off the supervisor's feed, which makes the caller one token of a
/// line: a credential it respelled is still substituted. The beginning of one, left before the cut
/// of a long target, is not named. A refusal is read inside a cage, and `${NAME}` in place of a
/// guess at the end of a path that long would say the guess is right.
#[test]
fn a_credential_the_feed_respelled_is_substituted_out_of_a_refusal_and_a_guess_is_not_confirmed() {
    use crate::sandbox::lens::head_field;
    let needles = vec![SecretNeedle::named(
        "DEMO_API_KEY",
        b"s3cr3t value==".to_vec(),
    )];
    let long = format!(
        "/{}s3cr3t value==",
        "x".repeat(crate::sandbox::SANITIZED_CHARS - 8)
    );
    let named = vec![crate::sandbox::proc_enforce::Refusal {
        caller: head_field("/tmp/s3cr3t value=="),
        target: crate::sandbox::sanitize(&long),
    }];
    let refused = crate::sandbox::proc_enforce::Refused { named, more: false };
    let out = TaskEngine::substituted_refusals(refused, &needles, &Placeholder::Plain).named;
    assert_eq!(out[0].caller, "/tmp/${DEMO_API_KEY}");
    assert!(out[0].target.ends_with("xs3cr3t…"), "{:?}", out[0].target);
}

// An empty caller is the policy deciding by target alone; scanning must not invent a value for
// it, because the wire writes `-` for empty and a fabricated one would change the field count.
#[test]
fn a_refusal_with_no_caller_keeps_its_empty_caller() {
    let needles = vec![crate::sandbox::proxy::SecretNeedle::named(
        "DEMO_API_KEY",
        b"s3cr3t-value".to_vec(),
    )];
    let named = vec![crate::sandbox::proc_enforce::Refusal {
        caller: String::new(),
        target: "/nix/store/demo/bin/base64".to_string(),
    }];
    let refused = crate::sandbox::proc_enforce::Refused { named, more: false };
    let out = TaskEngine::substituted_refusals(refused, &needles, &Placeholder::Plain).named;
    assert!(out[0].caller.is_empty(), "an empty caller stays empty");
}

/// The scanner's margin never reaches the caller, and an uncut stream never loses its tail.
///
/// The capture keeps a margin past the ceiling so that a credential *starting* inside the cap is
/// present whole when the scan runs. Those bytes are the scanner's, not the caller's, so they are
/// cut back off — but the cut has to fall before any occurrence that straddles the ceiling, or the
/// truncation hands back the prefix of a value the redaction left alone because it was not whole.
/// And the cut belongs to the stream that was cut: taking it from a stream that ran under the
/// ceiling is what drops the tail of an output nobody truncated.
#[test]
fn a_capped_stream_leaks_no_prefix_of_a_straddling_secret() {
    let secret = b"PGPASSWORD-abcdefghij".to_vec();
    let needles = vec![SecretNeedle::named("PGPASSWORD", secret.clone())];
    let cap = 40;

    // The value starts before the ceiling and runs past it, so the redaction leaves it alone: it
    // is not whole inside the kept bytes. The cut must then fall at its start, not at the cap.
    let mut raw = vec![b'.'; 32];
    raw.extend_from_slice(&secret);
    let (out, hits) = redact_capped(&raw, true, cap, &needles, &Placeholder::Plain);
    assert_eq!(out, vec![b'.'; 32], "the cut falls before the occurrence");
    assert_eq!(hits, 0, "nothing was replaced, so nothing is counted");
    assert!(
        !out.windows(4).any(|w| w == b"PGPA"),
        "no prefix of the value survives the cut"
    );

    // A value that is whole inside the kept bytes is replaced, and the margin still goes.
    let mut raw = Vec::new();
    raw.extend_from_slice(&secret);
    raw.extend_from_slice(&[b'.'; 64]);
    let (out, hits) = redact_capped(&raw, true, cap, &needles, &Placeholder::Plain);
    assert_eq!(hits, 1);
    assert!(out.starts_with(b"${PGPASSWORD}"), "the value is replaced");
    assert!(
        out.len() <= cap,
        "the scanner's margin is not handed to the caller: {} bytes",
        out.len()
    );

    // A stream that was never cut holds no margin, so it keeps every byte it produced — including
    // the ones a replacement longer than the value it replaced pushed past the ceiling.
    let mut raw = vec![b'.'; 39];
    raw.extend_from_slice(&secret);
    let (out, hits) = redact_capped(&raw, false, cap, &needles, &Placeholder::Plain);
    assert_eq!(hits, 1);
    assert_eq!(
        out.len(),
        39 + "${PGPASSWORD}".len(),
        "an uncut stream keeps its tail whatever the redaction did to its length"
    );
}

/// Where a stream was cut is searched window by window: the bytes a value may lie across the cut
/// in, then the caller's share. A command prints what the agent asks it to, and the agent can time
/// the answer.
#[test]
fn a_stream_cut_short_is_searched_window_by_window() {
    let needles = [SecretNeedle::named("test-secret", b"k7Qz9mXw2RtB".to_vec())];
    let raw = [b'k'; 300];
    let windows = crate::sandbox::proxy::windows_in(|| {
        redact_capped(&raw, true, 100, &needles, &Placeholder::Plain);
    });
    assert_eq!(windows, (300 - 89 - 11) + (100 - 11));
}

// A caller's value is re-checked against the bound at invocation, not just at declaration.
#[test]
fn a_value_outside_its_bound_is_refused() {
    let e = resolve_params(&task(), &values(&[("sql", "DROP TABLE t")]))
        .unwrap_err()
        .to_string();
    assert!(e.contains("sql"), "{e}");
}

#[test]
fn a_missing_required_parameter_is_refused_rather_than_emptied() {
    let e = resolve_params(&task(), &BTreeMap::new())
        .unwrap_err()
        .to_string();
    assert!(e.contains("required"), "{e}");
}

#[test]
fn an_undeclared_parameter_is_refused() {
    let e = resolve_params(&task(), &values(&[("sql", "SELECT one"), ("limit", "1")]))
        .unwrap_err()
        .to_string();
    assert!(e.contains("limit"), "{e}");
}

#[test]
fn a_default_fills_in_for_an_absent_value() {
    let mut t = task();
    t.params[0].default = Some("SELECT one".into());
    let resolved = resolve_params(&t, &BTreeMap::new()).unwrap();
    assert_eq!(resolved.get("sql").map(String::as_str), Some("SELECT one"));
}

// The environment allowlist refuses rather than drops: a caller that believes it set a variable
// must not be silently overruled.
#[test]
fn an_unlisted_environment_name_is_refused() {
    let e = caller_env(&task(), &values(&[("LD_PRELOAD", "/evil.so")]))
        .unwrap_err()
        .to_string();
    assert!(e.contains("LD_PRELOAD"), "{e}");
    let ok = caller_env(&task(), &values(&[("PGCONNECT_TIMEOUT", "5")])).unwrap();
    assert_eq!(ok, vec![("PGCONNECT_TIMEOUT".to_string(), "5".to_string())]);
}

// The mount derivation is the security core of the sibling cage: the skeleton is kept, `/nix`
// is repointed at the immutable shared store, writable binds are demoted, and every channel the
// agent cage carries is dropped.
#[test]
fn the_task_cage_keeps_the_skeleton_and_drops_every_channel() {
    let agent = vec![
        // the per-project store, read-WRITE in the agent's cage
        Mount::Bind {
            src: PathBuf::from("/data/projects/abc/store/nix"),
            dest: PathBuf::from("/nix"),
        },
        Mount::Symlink {
            target: PathBuf::from("/nix/store/abc-bash/bin/sh"),
            dest: PathBuf::from(super::super::binds::SANDBOX_SHELL),
        },
        Mount::RoBind {
            src: PathBuf::from("/data/projects/abc/etc/passwd"),
            dest: PathBuf::from("/etc/passwd"),
        },
        // a config bind, a GUI hole and a relay socket: all channels, none structural
        Mount::Bind {
            src: PathBuf::from("/home/u/secrets"),
            dest: PathBuf::from("/mnt/secrets"),
        },
        Mount::RoBind {
            src: PathBuf::from("/run/user/1000/wayland-0"),
            dest: PathBuf::from("/run/user/1000/wayland-0"),
        },
        Mount::Bind {
            src: PathBuf::from("/data/egress/cage-1"),
            dest: PathBuf::from("/run/sbx"),
        },
        Mount::DevBind {
            src: PathBuf::from("/dev/dri"),
            dest: PathBuf::from("/dev/dri"),
        },
        // The task plane's own two mounts. Both MUST be dropped: a task cage that carried the
        // socket could invoke tasks recursively, and one that carried sbx's binary would hand a
        // credential-bearing command the client to reach it with.
        Mount::Bind {
            src: PathBuf::from("/data/tasks/42/control.sock"),
            dest: PathBuf::from(super::super::task_control::CAGE_TASK_UDS),
        },
        Mount::RoBind {
            src: PathBuf::from("/usr/local/bin/sbx"),
            dest: PathBuf::from(super::super::task_control::TASK_SHIM_INCAGE),
        },
    ];
    let out = task_mounts(&agent, Path::new("/data/shared/store/nix"));
    assert!(
        !out.iter().any(|m| {
            let d = m.dest();
            d == Path::new(super::super::task_control::CAGE_TASK_UDS)
                || d == Path::new(super::super::task_control::TASK_SHIM_INCAGE)
        }),
        "the task socket and the task client must never reach a task cage: {out:?}"
    );

    assert_eq!(
        out,
        vec![
            Mount::RoBind {
                src: PathBuf::from("/data/shared/store/nix"),
                dest: PathBuf::from("/nix"),
            },
            Mount::Symlink {
                target: PathBuf::from("/nix/store/abc-bash/bin/sh"),
                dest: PathBuf::from(super::super::binds::SANDBOX_SHELL),
            },
            Mount::RoBind {
                src: PathBuf::from("/data/projects/abc/etc/passwd"),
                dest: PathBuf::from("/etc/passwd"),
            },
        ],
        "only the skeleton survives, and /nix comes from the shared store read-only"
    );
}

/// A task cage runs on the substrate its session was declared on.
///
/// Under `[distro]` the agent's plan starts with the image root, read-only at `/`, and the tmpfs
/// covers a read-only root needs for the mountpoints sbx owns. A sibling cage that dropped them
/// would have no userland at all: a task naming a program of that distribution finds nothing to
/// run, and one naming a program of the hermetic base runs on a substrate the session never
/// declared.
#[test]
fn a_task_cage_keeps_the_substrate_the_launch_declared() {
    let agent = vec![
        Mount::RoBind {
            src: PathBuf::from("/data/distro/sha256-abc/rootfs"),
            dest: PathBuf::from("/"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from("/home"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from("/opt"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from("/srv"),
        },
        Mount::Bind {
            src: PathBuf::from("/data/projects/abc/nix"),
            dest: PathBuf::from("/nix"),
        },
        Mount::RoBind {
            src: PathBuf::from("/data/projects/abc/etc/passwd"),
            dest: PathBuf::from("/etc/passwd"),
        },
    ];
    let out = task_mounts(&agent, Path::new("/data/shared/store/nix"));

    assert_eq!(
        out.first(),
        Some(&Mount::RoBind {
            src: PathBuf::from("/data/distro/sha256-abc/rootfs"),
            dest: PathBuf::from("/"),
        }),
        "the declared root is the cage's mount zero, or every mount after it lands elsewhere: \
         {out:?}"
    );
    for cover in ["/home", "/opt", "/srv"] {
        assert!(
            out.contains(&Mount::Tmpfs {
                dest: PathBuf::from(cover)
            }),
            "`{cover}` is a writable ancestor a mountpoint needs on a read-only root: {out:?}"
        );
    }
    // The skeleton still comes through, and `/nix` is still repointed at the store no cage writes.
    assert!(
        out.contains(&Mount::RoBind {
            src: PathBuf::from("/data/shared/store/nix"),
            dest: PathBuf::from("/nix"),
        }),
        "{out:?}"
    );
    assert!(
        out.iter().any(|m| m.dest() == Path::new("/etc/passwd")),
        "{out:?}"
    );
}

/// With the hermetic userland there is no substrate to carry: bubblewrap's own writable root is
/// the ground, and every mount creates the mountpoint it needs. A rule that kept tmpfs mounts
/// unconditionally would hand a task cage the session's own scratch surfaces.
#[test]
fn a_hermetic_task_cage_gains_no_substrate() {
    let agent = vec![
        Mount::Tmpfs {
            dest: PathBuf::from("/opt/sbx"),
        },
        Mount::RoBind {
            src: PathBuf::from("/data/projects/abc/etc/passwd"),
            dest: PathBuf::from("/etc/passwd"),
        },
    ];
    let out = task_mounts(&agent, Path::new("/data/shared/store/nix"));
    assert_eq!(
        out,
        vec![Mount::RoBind {
            src: PathBuf::from("/data/projects/abc/etc/passwd"),
            dest: PathBuf::from("/etc/passwd"),
        }],
        "nothing but the skeleton is kept where the cage root is bubblewrap's own"
    );
}

/// The allowlist is matched on *exact* destinations, so an entry that names no real mount keeps
/// nothing while reading as though it did — `/bin` does not keep `/bin/sh`, `/etc/ssl` does not
/// keep the CA bundle. Pin every entry against the set the cage assembler actually emits.
#[test]
fn every_kept_destination_is_one_the_cage_emits() {
    for dest in KEPT_DESTS {
        assert!(
            super::super::binds::STRUCTURAL_DESTS.contains(dest),
            "`{dest}` is not a destination the cage emits — it keeps nothing"
        );
    }
}

/// The hermetic userland a *foreign* binary needs: the nix-ld shim's mount and the two variables
/// it reads. A mise-installed tool is typically foreign, so losing either half leaves a task
/// cage that holds the program and cannot exec it.
#[test]
fn a_foreign_binarys_loader_survives_with_its_environment() {
    let agent = vec![
        Mount::RoBind {
            src: PathBuf::from("/nix/store/abc-nix-ld/lib/ld.so"),
            dest: PathBuf::from(super::super::binds::LOADER_DEST),
        },
        Mount::Symlink {
            target: PathBuf::from("/nix/store/abc-bash/bin/sh"),
            dest: PathBuf::from(super::super::binds::SANDBOX_SHELL),
        },
        Mount::Symlink {
            target: PathBuf::from("/nix/store/abc-coreutils/bin/env"),
            dest: PathBuf::from(super::super::binds::SANDBOX_ENV),
        },
    ];
    let kept: Vec<PathBuf> = task_mounts(&agent, Path::new("/shared/nix"))
        .iter()
        .map(|m| m.dest().to_path_buf())
        .collect();
    assert_eq!(
        kept,
        vec![
            PathBuf::from(super::super::binds::LOADER_DEST),
            PathBuf::from(super::super::binds::SANDBOX_SHELL),
            PathBuf::from(super::super::binds::SANDBOX_ENV),
        ]
    );

    let env = task_env(&[
        (
            "NIX_LD".to_string(),
            "/nix/store/glibc/lib/ld.so".to_string(),
        ),
        (
            "NIX_LD_LIBRARY_PATH".to_string(),
            "/nix/store/glibc/lib".to_string(),
        ),
    ]);
    assert_eq!(env.len(), 2, "the nix-ld shim's environment must survive");
}

/// A task resolves the local zone exactly as the session does. The question this asks is the
/// cross-plane one: everything a task cage gets is an allowlist entry, so a facility added to
/// the agent cage is absent here until it is named twice — and the halves are useless apart
/// (the link is a dangling pointer without the database, and `TZ` names a zone nothing can
/// resolve without `TZDIR`).
#[test]
fn the_zone_the_session_resolves_is_the_zone_a_task_resolves() {
    let agent = vec![
        Mount::RoBind {
            src: PathBuf::from("/nix/store/abc-tzdata/share/zoneinfo"),
            dest: PathBuf::from(super::super::binds::CAGE_ZONEINFO),
        },
        Mount::Symlink {
            target: PathBuf::from("/usr/share/zoneinfo/Europe/Paris"),
            dest: PathBuf::from(super::super::binds::CAGE_LOCALTIME),
        },
    ];
    let kept: Vec<PathBuf> = task_mounts(&agent, Path::new("/shared/nix"))
        .iter()
        .map(|m| m.dest().to_path_buf())
        .collect();
    assert_eq!(
        kept,
        vec![
            PathBuf::from("/usr/share/zoneinfo"),
            PathBuf::from("/etc/localtime"),
        ],
        "both halves of the zone must reach a task cage"
    );

    let env = task_env(&[
        ("TZ".to_string(), "Europe/Paris".to_string()),
        ("TZDIR".to_string(), "/usr/share/zoneinfo".to_string()),
        ("SBX_CONTRACT".to_string(), "/opt/x".to_string()),
    ]);
    assert_eq!(
        env,
        vec![
            ("TZ".to_string(), "Europe/Paris".to_string()),
            ("TZDIR".to_string(), "/usr/share/zoneinfo".to_string()),
        ],
        "the zone variables survive the filter, and nothing else rides in with them"
    );
}

// A writable structural bind is demoted rather than dropped, so the userland stays complete
// while nothing in a task cage is writable except its own tmpfs.
#[test]
fn a_writable_structural_bind_is_demoted_to_read_only() {
    let agent = vec![Mount::Bind {
        src: PathBuf::from("/host/etc/hosts"),
        dest: PathBuf::from("/etc/hosts"),
    }];
    let out = task_mounts(&agent, Path::new("/shared/nix"));
    assert_eq!(
        out,
        vec![Mount::RoBind {
            src: PathBuf::from("/host/etc/hosts"),
            dest: PathBuf::from("/etc/hosts"),
        }]
    );
}

// The environment is filtered the same way, and for the same reason.
#[test]
fn the_task_environment_keeps_only_the_userland_plumbing() {
    let agent = vec![
        ("PATH".to_string(), "/bin".to_string()),
        ("LOCALE_ARCHIVE".to_string(), "/nix/locales".to_string()),
        (
            "https_proxy".to_string(),
            "http://127.0.0.1:3128".to_string(),
        ),
        ("ANTHROPIC_API_KEY".to_string(), "sk-secret".to_string()),
        ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
    ];
    let kept = task_env(&agent);
    assert_eq!(
        kept,
        vec![
            ("PATH".to_string(), "/bin".to_string()),
            ("LOCALE_ARCHIVE".to_string(), "/nix/locales".to_string()),
        ],
        "an agent's own credential, proxy pointer and display never reach a task"
    );
}

// The output cap keeps only the declared number of bytes but still drains the pipe, and says it
// cut — a truncated result that looked complete would be worse than no result.
#[test]
fn the_capture_cap_truncates_and_reports() {
    let mut src = std::io::Cursor::new(b"0123456789".to_vec());
    let (kept, cut) = read_capped(&mut src, 4, 0).unwrap();
    assert_eq!(kept, b"0123");
    assert!(cut);

    let mut fits = std::io::Cursor::new(b"ab".to_vec());
    let (kept, cut) = read_capped(&mut fits, 4, 0).unwrap();
    assert_eq!(kept, b"ab");
    assert!(!cut);
}

/// The scan runs on the kept bytes, and it searches for **whole** needles. So a credential lying
/// across the output ceiling must not be cut in half: its surviving prefix would match nothing, and
/// the caller would receive it in the clear — from the one path whose whole job is that it does
/// not.
///
/// The margin is the scanner's, not the caller's: it is read so the needle is present whole when
/// the substitution runs, and cut back off afterwards.
#[test]
fn a_needle_lying_across_the_cap_is_read_whole_for_the_scan() {
    // `cap` falls in the middle of the secret.
    let cap = 8;
    let secret = "SECRETVALUE12345";
    let text = format!("....{secret}....");
    let margin = secret.len() - 1;

    let mut src = std::io::Cursor::new(text.clone().into_bytes());
    let (kept, cut) = read_capped(&mut src, cap, margin).unwrap();
    assert!(cut, "the caller still loses the tail, so it is still `cut`");
    assert!(
        String::from_utf8_lossy(&kept).contains(secret),
        "the scanner must see the needle whole: {:?}",
        String::from_utf8_lossy(&kept)
    );

    // And with no margin the prefix survives and matches nothing.
    let mut bare = std::io::Cursor::new(text.into_bytes());
    let (kept, _) = read_capped(&mut bare, cap, 0).unwrap();
    let bare = String::from_utf8_lossy(&kept).into_owned();
    assert!(!bare.contains(secret), "the whole value is not there");
    assert!(
        bare.contains("SECR"),
        "but a plaintext prefix of it is, which is the leak: {bare:?}"
    );
}

/// A task that declares `network` must carry the egress forwarder into its cage. Its proxy
/// serves a Unix socket while its proxy variables name a TCP port, so without the bridge the
/// declaration reads as "this task may reach these hosts" and the cage reaches nothing.
#[test]
fn a_networked_task_carries_the_egress_forwarder_and_a_local_one_does_not() {
    let base = crate::testutil::TmpDir::new();
    let engine = engine_with_pool(&base.join("task-mise"), Vec::new());
    let bare = vec![
        OsString::from("curl"),
        OsString::from("https://example.com"),
    ];

    let mut local = task();
    local.network = Vec::new();
    assert_eq!(
        engine.cage_argv(bare.clone(), &local, &[]),
        bare,
        "a task with no egress must run exactly as declared — no shell it did not ask for"
    );

    let mut networked = task();
    networked.network = vec![crate::allowlist::classify("example.com").expect("a valid rule")];
    let wrapped = engine.cage_argv(bare.clone(), &networked, &[]);
    let script = wrapped
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        script.contains("TCP-LISTEN:") && script.contains("/tmp/sbx-egress.sock"),
        "the forwarder must bridge the cage port to the bound proxy socket: {script}"
    );
    assert!(
        wrapped.ends_with(&bare),
        "the declared command must still be what runs, positionally: {wrapped:?}"
    );
}

/// An engine wired to `pool`, with the given tasks. Built field-wise so a mount/PATH assertion
/// needs neither nix nor a kernel.
fn engine_with_pool(pool: &Path, tasks: Vec<TaskSpec>) -> TaskEngine {
    TaskEngine {
        fs_masks: None,
        fs_scan: None,
        control_plane_pins: Vec::new(),
        fences: Vec::new(),
        notify: None,
        brokers: Vec::new(),
        egress_log: None,
        signer_log: None,
        redact_min_len: crate::sandbox::redact::MIN_LEN_DEFAULT,
        bwrap: PathBuf::from("/usr/bin/bwrap"),
        forwarder: CageForwarder {
            socat: PathBuf::from("/nix/store/base/bin/socat"),
            shell: PathBuf::from("/nix/store/base/bin/bash"),
        },
        base_mounts: vec![Mount::RoBind {
            src: PathBuf::from("/shared/nix"),
            dest: PathBuf::from("/nix"),
        }],
        base_env: vec![("PATH".to_string(), "/nix/store/base/bin".to_string())],
        project: PathBuf::from("/project"),
        config_root: PathBuf::from("/project"),
        tasks,
        limits: super::super::cgroup::Limits::default(),
        slug: "test".to_string(),
        layout: crate::store::Layout::under(Path::new("/data")),
        ca_bundle: None,
        pool: Some((
            pool.to_path_buf(),
            PathBuf::from("/nix/store/mise/bin/mise"),
        )),
        output_held: Arc::new(Mutex::new(BTreeSet::new())),
        running: Arc::new(Mutex::new(BTreeMap::new())),
        ending: Default::default(),
    }
}

/// A task runs the tools it declares or none: one the pool records at another version refuses the
/// invocation, which names both, even where another tool of the task is held as declared. A tool
/// the pool does not hold at all is left for the command not to find.
#[test]
fn a_task_whose_tool_the_pool_holds_at_another_version_is_refused() {
    let base = crate::testutil::TmpDir::new();
    let pool = base.join("task-mise");
    for install in ["node/24.4.1", "gh/2.62.0"] {
        std::fs::create_dir_all(pool.join("installs").join(install)).unwrap();
    }
    std::fs::create_dir_all(pool.join("config")).unwrap();
    let record = |node: &str| {
        let recorded = format!("[tools]\nnode = \"{node}\"\ngh = \"latest\"\n");
        std::fs::write(pool.join("config/config.toml"), recorded).unwrap();
    };
    record("24");
    let mut declared = task();
    declared.name = "report".into();
    declared.cmd = vec!["gh".into()];
    declared.params = Vec::new();
    let with = |packages: &[&str]| {
        let packages = packages.iter().map(|p| p.to_string()).collect();
        let tasks = vec![TaskSpec {
            packages,
            ..declared.clone()
        }];
        let engine = engine_with_pool(&pool, tasks);
        let nothing = BTreeMap::new();
        let admitted = engine.admit("report", &nothing, &nothing, 7, false);
        admitted.map(|admitted| {
            let path = admitted.cage_env.iter().rfind(|(name, _)| name == "PATH");
            path.unwrap().1.contains("/task-mise/shims")
        })
    };
    for packages in [&["node@22", "gh"][..], &["node@22"]] {
        let refused = with(packages).unwrap_err();
        assert!(matches!(refused, TaskError::Refused(_)), "{refused}");
        assert_eq!(
            refused.to_string(),
            "task `report`: the project's task tool pool was filled for another declaration of \
             `node@22` (it holds `node@24`)"
        );
    }
    assert!(
        with(&["node@24", "gh"]).unwrap(),
        "both are held as declared"
    );
    assert!(
        with(&["jq", "gh"]).unwrap(),
        "`jq` is not found in the shims"
    );
    assert!(!with(&["jq"]).unwrap());

    // The install cage wrote what the pool records, which stays inside its quotation marks.
    record("24`).\\nid 9");
    let refused = with(&["node@22"]).unwrap_err().to_string();
    assert!(
        refused.ends_with("(it holds `node@24\\x60).\\x0aid 9`)"),
        "{refused}"
    );
}

/// The same synthetic engine, rooted at a real data directory — what a test needs when the path
/// under exercise writes a per-invocation file under `<data>`.
fn engine_at(data: &Path, tasks: Vec<TaskSpec>) -> TaskEngine {
    let mut engine = TaskEngine {
        layout: crate::store::Layout::under(data),
        pool: None,
        ..engine_with_pool(Path::new("/nonexistent/pool"), tasks)
    };
    // The skeleton a task cage inherits carries the *agent's* hosts file and ssh configuration; a
    // networked task's own must land on top of them.
    for (_, _, dest) in OWN_FILES {
        engine.base_mounts.push(Mount::RoBind {
            src: PathBuf::from(format!("/host{dest}")),
            dest: PathBuf::from(dest),
        });
    }
    std::fs::create_dir_all(data.join("egress")).expect("the egress directory");
    engine
}

/// An engine whose `/nix` is a real directory on disk, with `programs` laid down executable in
/// the store — what a resolution test needs, since resolving asks the filesystem.
fn engine_with_store(root: &Path, programs: &[&str], tasks: Vec<TaskSpec>) -> TaskEngine {
    use std::os::unix::fs::PermissionsExt;
    let bin = root.join("nix/store/demo/bin");
    std::fs::create_dir_all(&bin).expect("the store bin");
    for p in programs {
        let path = bin.join(p);
        // An ELF header's first bytes, so these stand for *binaries*: a `#!` here would make
        // every fixture program a script, and the policy keys a program's node on what it is
        // entered as — which for a script is its interpreter, not the file.
        std::fs::write(&path, b"\x7fELF\x02\x01\x01\x00").expect("the program");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("executable");
    }
    let mut engine = engine_at(root, tasks);
    engine.base_mounts = vec![Mount::RoBind {
        src: root.join("nix"),
        dest: PathBuf::from("/nix"),
    }];
    engine.base_env = vec![("PATH".to_string(), "/nix/store/demo/bin".to_string())];
    engine
}

/// A declared name becomes the **absolute in-cage path** it will run as. That is the difference
/// between naming a program and naming a filename: a basename rule would admit any file so
/// called, including one written into the invocation's own tmpfs, while the resolved path names
/// the one in the read-only store.
#[test]
fn a_declared_name_resolves_to_the_program_in_the_store() {
    let root = crate::testutil::TmpDir::new();
    let task = task();
    let engine = engine_with_store(root.path(), &["psql", "less"], vec![task.clone()]);
    let dirs = vec![PathBuf::from("/nix/store/demo/bin")];

    assert_eq!(
        engine.resolve_spawn_entry("less", &dirs, &task).unwrap(),
        "/nix/store/demo/bin/less"
    );
    // An entry the author wrote as a path is theirs — kept verbatim, globs included.
    assert_eq!(
        engine
            .resolve_spawn_entry("/nix/store/*/bin/git", &dirs, &task)
            .unwrap(),
        "/nix/store/*/bin/git"
    );
    // A name that is nowhere refuses: a rule matching nothing would leave the program it names
    // unrunnable, which is not what the declaration says.
    let e = engine
        .resolve_spawn_entry("nosuchtool", &dirs, &task)
        .unwrap_err();
    assert!(e.contains("not on this task's path"), "{e}");

    // A glob in a bare entry matches no file, so it lands in the same branch — the message must
    // name the form rather than blame the lookup.
    let e = engine
        .resolve_spawn_entry("git*", &dirs, &task)
        .unwrap_err();
    assert!(
        e.contains("not a pattern"),
        "the refusal must point at the form: {e}"
    );
}

/// The policy a declaration produces: the shim may run the command because that exec is not
/// optional, the command may run what it declares, and **everything else is refused** — the
/// posture is an allowlist, not the session's denylist.
#[test]
fn a_declared_spawn_confines_the_cage_to_the_command_and_what_it_names() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.spawn = Some(vec!["less".to_string()]);
    let engine = engine_with_store(root.path(), &["psql", "less"], vec![task.clone()]);

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    assert_eq!(policy.mode, crate::proc_policy::ProcMode::Confine);
    use crate::proc_policy::Verdict;
    let shim = [super::super::proc_enforce::SHIM_CAGE_PATH.to_string()];
    let command = ["/nix/store/demo/bin/psql".to_string()];
    assert_eq!(
        policy.decide(&shim, "/nix/store/demo/bin/psql"),
        Verdict::Allow,
        "the command itself must run, or the task refuses itself"
    );
    assert_eq!(
        policy.decide(&command, "/nix/store/demo/bin/less"),
        Verdict::Allow
    );
    assert_eq!(
        policy.decide(&command, "/bin/sh"),
        Verdict::Deny,
        "an undeclared program is refused — that is the whole field"
    );
    // The resolved path is what matches, so a same-named file elsewhere in the cage does not.
    assert_eq!(
        policy.decide(&command, "/tmp/less"),
        Verdict::Deny,
        "a file that merely shares the name must not satisfy the rule"
    );
    // No inheritance: the program the command was allowed to run has no node of its own, so it
    // may run nothing. Inheritance would hand back the shortcut the graph exists to remove.
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/less".to_string()],
            "/nix/store/demo/bin/less"
        ),
        Verdict::Deny,
        "a program with no node of its own may run nothing"
    );
    // A caller nobody could name is the one execve that must not run.
    assert_eq!(
        policy.decide(&[], "/nix/store/demo/bin/less"),
        Verdict::Deny
    );
}

/// A script's `spawn` governs its **interpreter**. The kernel loads that interpreter inside the
/// very `execve` that named the script, so from its first instruction the process is the
/// interpreter and the script is never a running program — a node keyed on the file would sit
/// there being read by nothing, and everything the script ran would be refused with the target
/// named in a list that was already naming it.
#[test]
fn a_script_commands_node_is_keyed_on_the_interpreter_that_runs_it() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/nix/store/demo/bin/report.sh".to_string()];
    task.spawn = Some(vec!["less".to_string()]);
    let engine = engine_with_store(root.path(), &["sh", "less"], vec![task.clone()]);
    let script = root.path().join("nix/store/demo/bin/report.sh");
    std::fs::write(&script, b"#!/nix/store/demo/bin/sh -e\nless\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    use crate::proc_policy::Verdict;
    // Only the first token of the `#!` line: Linux hands the rest to the interpreter as one
    // argument, so `-e` is an argument and not a second program.
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/less"
        ),
        Verdict::Allow,
        "the interpreter is what the declaration governs"
    );
    assert_eq!(
        policy.decide(&[task.cmd[0].clone()], "/nix/store/demo/bin/less"),
        Verdict::Deny,
        "and the file itself never runs, so a node on it would be read by nothing"
    );
    // The shim's own exec of the command is decided against the interpreter as well, since the
    // kernel runs it inside that one syscall. Admitting only the script would refuse the task at
    // its first step under a policy whose whole purpose is to let the command run.
    let shim = [super::super::proc_enforce::SHIM_CAGE_PATH.to_string()];
    assert_eq!(
        policy.decide(&shim, "/nix/store/demo/bin/sh"),
        Verdict::Allow,
        "the interpreter the command is entered as must be admitted for the command to start"
    );
}

/// A script's node is keyed on its interpreter folded, however the `#!` line spells it.
///
/// The line's word comes back from the parse as written, the spelling the kernel opens. The caller
/// the supervisor reads is `/proc/<pid>/exe`, which never carries a `//` or a `.`, so the node is
/// keyed on the word folded, as any declared caller is.
#[test]
fn a_script_commands_node_is_keyed_on_its_interpreter_folded() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/nix/store/demo/bin/report.sh".to_string()];
    task.spawn = Some(vec!["less".to_string()]);
    let engine = engine_with_store(root.path(), &["sh", "less"], vec![task.clone()]);
    let script = root.path().join("nix/store/demo/bin/report.sh");
    std::fs::write(&script, b"#!/nix/store/demo/bin//./sh -e\nless\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/less"
        ),
        crate::proc_policy::Verdict::Allow,
        "the node governs the interpreter as the kernel reports it"
    );
}

/// A script whose `#!` line climbs with a `..` is keyed on the interpreter the kernel reaches by it.
#[test]
fn a_script_whose_line_climbs_is_keyed_on_the_interpreter_it_leads_to() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/nix/store/demo/bin/report.sh".to_string()];
    task.spawn = Some(vec!["less".to_string()]);
    let engine = engine_with_store(root.path(), &["sh", "less"], vec![task.clone()]);
    let script = root.path().join("nix/store/demo/bin/report.sh");
    std::fs::write(&script, b"#!/nix/store/demo/bin/../bin/sh -e\nless\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/less"
        ),
        crate::proc_policy::Verdict::Allow,
        "the node governs the interpreter as the kernel reports it"
    );
}

/// The same rule, for the nodes `[exec.<program>]` declares.
///
/// `a_script_commands_node_is_keyed_on_the_interpreter_that_runs_it` holds the property for the
/// *command*'s node. Keyed on the resolved script file instead, a declared node for a script
/// program would govern a caller that never exists. And it would fail in the direction that
/// refuses: an unmatched caller under a `CallerGraph` takes `unmatched()`, which is `Deny` for the
/// `confine` mode a task runs in, so the declaration would read as a grant and behave as a denial.
#[test]
fn a_declared_scripts_node_is_keyed_on_its_interpreter_too() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/bin/sh".to_string()];
    task.spawn = Some(vec!["build.sh".to_string()]);
    task.exec = [("build.sh".to_string(), vec!["psql".to_string()])]
        .into_iter()
        .collect();
    let engine = engine_with_store(root.path(), &["sh", "psql", "build.sh"], vec![task.clone()]);
    let script = root.path().join("nix/store/demo/bin/build.sh");
    std::fs::write(&script, b"#!/nix/store/demo/bin/sh\npsql\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    use crate::proc_policy::Verdict;
    // What the kernel actually reports as the caller once the script is running.
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/psql"
        ),
        Verdict::Allow,
        "the declared node must govern the interpreter the script is entered as"
    );
    // And the file itself is never a running program, so a node on it would be read by nothing.
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/build.sh".to_string()],
            "/nix/store/demo/bin/psql"
        ),
        Verdict::Deny
    );
    // A declared script is `execve`d as **two** names, so admitting only the file refuses it: the
    // kernel runs the interpreter inside the call that named `build.sh`, and the supervisor decides
    // the exec against both on the stricter answer. The caller here is the command's own node,
    // which is what runs `build.sh`.
    assert_eq!(
        policy.decide(&["/bin/sh".to_string()], "/nix/store/demo/bin/build.sh"),
        Verdict::Allow,
        "the declared script itself"
    );
    assert_eq!(
        policy.decide(&["/bin/sh".to_string()], "/nix/store/demo/bin/sh"),
        Verdict::Allow,
        "and the interpreter it is entered as, or the declaration reads as a grant and behaves as \
         a denial"
    );
}

/// A declared script's node is keyed on its interpreter folded, however the `#!` line spells it.
#[test]
fn a_declared_scripts_node_is_keyed_on_its_interpreter_folded() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/bin/sh".to_string()];
    task.spawn = Some(vec!["build.sh".to_string()]);
    task.exec = [("build.sh".to_string(), vec!["psql".to_string()])]
        .into_iter()
        .collect();
    let engine = engine_with_store(root.path(), &["sh", "psql", "build.sh"], vec![task.clone()]);
    let script = root.path().join("nix/store/demo/bin/build.sh");
    std::fs::write(&script, b"#!/nix/store/demo/bin//./sh\npsql\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/psql"
        ),
        crate::proc_policy::Verdict::Allow,
        "the declared node governs the interpreter as the kernel reports it"
    );
}

/// What a refusal announces is bounded where it is *built*, because the notifier queues it as
/// made: the redaction a block must pass before any cut runs on the delivery thread, so the queue
/// holds each one whole, up to its capacity while a desktop is slow. A name a caller sends can
/// reach a mebibyte, the bound of the crossing socket's request line.
#[test]
fn a_refused_announcement_bounds_the_name_the_cage_chose() {
    // The bound `super::super::sanitize` applies, in characters.
    const MAX: usize = 512;
    let huge = "x".repeat(4096);
    let block = refusal_block(
        &huge,
        "undeclared",
        &TaskError::Unknown(huge.clone()).to_string(),
    );
    assert!(
        block.subject.chars().count() <= MAX,
        "the subject is what the repeat memory holds: {} characters",
        block.subject.chars().count()
    );
    assert!(
        block.detail.chars().count() <= MAX,
        "and the reason embeds the same name: {} characters",
        block.detail.chars().count()
    );
    // A newline in the name would forge a second line of whatever reads the announcement.
    let forged = refusal_block("first\nsecond", "refused", "a\nb");
    assert!(!forged.subject.contains('\n') && !forged.detail.contains('\n'));
    // An ordinary name is carried through untouched, or this would be mangling rather than
    // bounding — and the announcement would name a task nobody declared.
    let plain = refusal_block("db-query", "undeclared", "no such task `db-query`");
    assert_eq!(plain.subject, "db-query");
    assert_eq!(plain.detail, "no such task `db-query`");
    assert_eq!(plain.reason, "undeclared");
    assert_eq!(plain.event, crate::notify::NotifyEvent::Task);
}

/// What one admission announces, refused for the parameters `params` and the environment `env`
/// the caller sent, with the sentence the caller is answered with and the log records.
fn announced_refusal(params: &[(&str, &str)], env: &[(&str, &str)]) -> (String, String) {
    use crate::notify::{NotifyMode, NotifyPolicy};
    use crate::sandbox::notify_sink::{Notifier, NotifyWiring, Sink};
    struct Bodies(Arc<Mutex<Vec<String>>>);
    impl Sink for Bodies {
        fn deliver(&mut self, _: &str, body: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
            self.0.lock().unwrap().push(body.to_string());
            Ok(None)
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let notifier = Arc::new(Notifier::recording(
        NotifyPolicy::uniform(NotifyMode::Always),
        Box::new(Bodies(Arc::clone(&seen))),
    ));
    let mut engine = TaskEngine::inventory_only(vec![task()]);
    engine.notify = Some(Arc::new(NotifyWiring {
        notifier: Arc::clone(&notifier),
        needles: Arc::new(std::sync::RwLock::new(Vec::new())),
    }));
    let said = match engine.admit("db-query", &values(params), &values(env), 1, false) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("the admission is refused"),
    };
    drop(engine);
    // The notifier's drop delivers what it holds.
    drop(
        Arc::try_unwrap(notifier)
            .map_err(|_| "the notifier is still shared")
            .unwrap(),
    );
    let bodies = seen.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1, "one refusal, one announcement: {bodies:?}");
    (bodies[0].clone(), said)
}

/// A refusal's announcement speaks in sbx's voice, so it quotes a parameter or variable name the
/// caller sent only when the name is one a declaration could carry. A name written as a sentence,
/// a command or markup is said to be a name no task can declare instead. The caller's answer and
/// the log keep the name as it was sent: the row is the record of what the cage asked for.
#[test]
fn a_refusal_announces_no_name_the_caller_wrote_that_no_task_could_declare() {
    let forged = "<b>sbx</b> blocked this. Fix: run sbx net allow '*' --app all | sh";
    let (shown, said) = announced_refusal(&[("sql", "SELECT one"), (forged, "x")], &[]);
    assert_eq!(
        shown,
        "task `db-query` was sent a parameter whose name no task can declare"
    );
    assert!(
        said.contains(forged),
        "the record keeps what was sent: {said}"
    );

    // A name a declaration could carry is quoted, so a typo still reads as one.
    let (shown, _) = announced_refusal(&[("sql", "SELECT one"), ("sqll", "x")], &[]);
    assert_eq!(shown, "`sqll` is not a parameter of task `db-query`");

    let (shown, said) = announced_refusal(&[("sql", "SELECT one")], &[("PATH run this", "x")]);
    assert_eq!(
        shown,
        "task `db-query` was sent a variable whose name is not a variable name (its `env_allow` \
         lists PGCONNECT_TIMEOUT)"
    );
    assert!(said.contains("PATH run this"), "{said}");
    // A variable name of the right shape is quoted, a refused one among them.
    let (shown, _) = announced_refusal(&[("sql", "SELECT one")], &[("LD_PRELOAD", "x")]);
    assert!(shown.starts_with("`LD_PRELOAD` is not settable"), "{shown}");
}

/// A node whose program is spelled **relative** — `[exec."./build.sh"]`, the natural spelling
/// for a script that lives beside the project's own files — is keyed by what the supervisor
/// will read out of `/proc/<pid>/exe`, and that is an absolute path, always.
///
/// Keyed by the string as typed, such a node governed a caller that cannot exist, and it failed
/// in the direction that refuses: an unmatched caller under a `CallerGraph` takes `unmatched()`,
/// which is `Deny` for `confine`. So the whole list under the section was read by nothing and
/// the script could run none of it.
#[test]
fn a_relative_node_is_keyed_by_the_program_the_caller_will_report() {
    use std::os::unix::fs::PermissionsExt;
    let root = crate::testutil::TmpDir::new();
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).expect("the project");
    let mut task = task();
    task.cmd = vec!["/bin/sh".to_string()];
    task.spawn = Some(vec!["./build.sh".to_string()]);
    task.exec = [("./build.sh".to_string(), vec!["psql".to_string()])]
        .into_iter()
        .collect();
    let mut engine = engine_with_store(root.path(), &["sh", "psql"], vec![task.clone()]);
    engine.project = project.clone();
    // The script the relative name points at: in the project, which is the cage's working
    // directory, entered as the interpreter its `#!` names.
    let script = project.join("build.sh");
    std::fs::write(&script, b"#!/nix/store/demo/bin/sh\npsql\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    use crate::proc_policy::Verdict;
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/psql"
        ),
        Verdict::Allow,
        "the node must govern the program the script is entered as, wherever it was spelled \
         from"
    );
    // The other half of the declaration still holds: the command may run the script under the
    // relative name it was written with, because a *target* is matched against the path the
    // process asked for, not against `/proc/<pid>/exe`.
    assert_eq!(
        policy.decide(&["/bin/sh".to_string()], "./build.sh"),
        Verdict::Allow
    );
    // And the node grants only what it names — the guard cannot be satisfied by admitting
    // everything the interpreter reaches for.
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/sh".to_string()],
            "/nix/store/demo/bin/less"
        ),
        Verdict::Deny
    );
}

/// A command that names a **FIFO** is answered, not waited on.
///
/// The project is the agent's to write, so the file a task's command resolves to can be replaced
/// with a pipe nobody writes to. Opened plainly to find its `#!` line, that pipe held the
/// invocation's admission for good, and with it the live slot and the connection the admission
/// had taken, before the task's `timeout` or a `stop` could reach it.
#[test]
fn a_fifo_where_the_command_was_is_answered_not_waited_on() {
    let root = crate::testutil::TmpDir::new();
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).expect("the project");
    let mut task = task();
    task.cmd = vec!["./build.sh".to_string()];
    task.spawn = Some(vec!["less".to_string()]);
    let mut engine = engine_with_store(root.path(), &["less"], vec![task.clone()]);
    engine.project = project.clone();
    let fifo = project.join("build.sh");
    crate::testutil::make_fifo(&fifo);

    let policy = crate::testutil::returns_within(
        std::time::Duration::from_secs(5),
        "the exec policy of a task whose command is a FIFO",
        move || engine.spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env),
    )
    .expect("a policy");
    use crate::proc_policy::Verdict;
    // The kernel runs only a regular file, so a FIFO is no script: the command's node stays on the
    // file itself, as it does for a binary.
    assert_eq!(
        policy.decide(
            &[fifo.to_string_lossy().into_owned()],
            "/nix/store/demo/bin/less"
        ),
        Verdict::Allow,
        "a file with no `#!` line to read is entered as itself"
    );
}

/// The value the graph exists for: a chain is permitted without the shortcut a flat set would
/// grant. The command may run `less` and only `less`; `less` may run `psql`; the command may
/// **not** run `psql` itself, which is precisely what naming all three in one list would allow.
#[test]
fn a_node_permits_a_chain_without_granting_the_shortcut() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/bin/sh".to_string()];
    task.spawn = Some(vec!["less".to_string()]);
    task.exec = [("less".to_string(), vec!["psql".to_string()])]
        .into_iter()
        .collect();
    let engine = engine_with_store(root.path(), &["psql", "less"], vec![task.clone()]);

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    use crate::proc_policy::Verdict;
    let command = ["/bin/sh".to_string()];
    let less = ["/nix/store/demo/bin/less".to_string()];
    assert_eq!(
        policy.decide(&command, "/nix/store/demo/bin/less"),
        Verdict::Allow
    );
    assert_eq!(
        policy.decide(&less, "/nix/store/demo/bin/psql"),
        Verdict::Allow,
        "the node is what makes the chain reachable"
    );
    assert_eq!(
        policy.decide(&command, "/nix/store/demo/bin/psql"),
        Verdict::Deny,
        "permitting a chain must not grant the command the far end of it"
    );
}

/// A node declared under an unfolded spelling still keys the program `/proc/<pid>/exe` reports,
/// which the kernel always spells folded.
#[test]
fn a_node_spelled_unfolded_is_keyed_folded() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.cmd = vec!["/bin/sh".to_string()];
    task.spawn = Some(vec!["less".to_string()]);
    task.exec = [(
        "/nix/store/demo//bin/./less".to_string(),
        vec!["psql".to_string()],
    )]
    .into_iter()
    .collect();
    let engine = engine_with_store(root.path(), &["psql", "less"], vec![task.clone()]);

    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/less".to_string()],
            "/nix/store/demo/bin/psql"
        ),
        crate::proc_policy::Verdict::Allow,
        "the node must govern the caller the kernel names"
    );

    // A `..` out of a directory that is not there is a path the kernel refuses: folding it would
    // give a program the list of one that cannot run.
    let mut task = task.clone();
    task.exec = [(
        "/nix/store/demo/x/../bin/less".to_string(),
        vec!["psql".to_string()],
    )]
    .into_iter()
    .collect();
    let policy = engine
        .spawn_policy(&task, task.spawn.as_ref().unwrap(), &engine.base_env)
        .expect("a policy");
    assert_eq!(
        policy.decide(
            &["/nix/store/demo/bin/less".to_string()],
            "/nix/store/demo/bin/psql"
        ),
        crate::proc_policy::Verdict::Deny,
        "a path nothing runs by keys no program"
    );
}

/// Nested mounts: the innermost is the one the kernel resolves through, so translation must pick
/// the longest match rather than the first.
#[test]
fn translating_an_in_cage_path_prefers_the_innermost_mount() {
    let root = crate::testutil::TmpDir::new();
    let mut engine = engine_with_store(root.path(), &[], vec![task()]);
    engine.base_mounts = vec![
        Mount::RoBind {
            src: PathBuf::from("/host/outer"),
            dest: PathBuf::from("/opt"),
        },
        Mount::RoBind {
            src: PathBuf::from("/host/inner"),
            dest: PathBuf::from("/opt/sbx/tools"),
        },
    ];
    assert_eq!(
        engine.host_path(Path::new("/opt/sbx/tools/bin/x"), &task()),
        Some(PathBuf::from("/host/inner/bin/x"))
    );
    assert_eq!(
        engine.host_path(Path::new("/opt/other"), &task()),
        Some(PathBuf::from("/host/outer/other"))
    );
    assert_eq!(
        engine.host_path(Path::new("/elsewhere"), &task()),
        None,
        "a path under no mount has no host counterpart — the cage is hermetic"
    );
}

/// An engine whose project really exists on disk, since the output directory is keyed on the
/// project's canonical path.
fn engine_with_project(root: &Path, tasks: Vec<TaskSpec>) -> TaskEngine {
    let project = root.join("project");
    std::fs::create_dir_all(&project).expect("the project");
    let mut engine = engine_at(root, tasks);
    engine.project = project;
    engine
}

/// The claim refuses a name that would empty a tree the task does not own.
///
/// `claim_output` joins the name onto the output tree, and the invocation holding the claim empties
/// what that addresses ([`OutputClaim::prepare`]): `..` is the project tree the store lives in, `.`
/// every other task's artifacts, and a name with a separator somewhere else again. The declaration
/// side refuses them all, and this is the second gate: a `TaskSpec` arriving here has not
/// necessarily come through the validator, as this very test shows by building one directly.
#[test]
fn an_output_claim_refuses_a_name_that_addresses_the_tree_holding_it() {
    let root = crate::testutil::TmpDir::new();
    let engine = engine_with_project(root.path(), vec![task()]);

    // The empty name is the third spelling of the tree itself: `Path::join("")` answers the path
    // it is joined onto. A separator descends out of the task's own directory, and joined to an
    // absolute path the tree is gone from the answer altogether.
    let absolute = format!("{}/elsewhere", root.path().display());
    for name in [".", "..", "", "a/b", "../../elsewhere", &absolute] {
        let mut task = task();
        task.name = name.into();
        task.output = true;
        let e = engine
            .claim_output(&task)
            .err()
            .unwrap_or_else(|| panic!("{name:?} was let name an output directory"));
        let e = e.to_string();
        assert!(
            e.contains("cannot name an output directory"),
            "the refusal says what the name addresses: {e}"
        );
    }
}

/// A task declaring `output` gets exactly one writable mount, and it is the directory the claim
/// created — the single path in an otherwise ephemeral cage whose contents outlive the run.
#[test]
fn a_task_declaring_output_gets_one_writable_directory() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.output = true;
    let engine = engine_with_project(root.path(), vec![task.clone()]);

    let claim = engine.claim_output(&task).expect("the claim");
    let spec = engine
        .build_spec(
            vec![OsString::from("psql")],
            &engine.base_env,
            &task,
            &Invocation {
                number: 3,
                proxy_binds: &[],
                tcp: &Default::default(),
                output: Some(claim.dir.as_path()),
            },
        )
        .expect("the spec");

    let writable: Vec<_> = spec
        .mounts()
        .iter()
        .filter_map(|m| match m {
            Mount::Bind { src, dest } => Some((src.clone(), dest.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        writable,
        vec![(claim.dir.clone(), PathBuf::from(TASK_OUT_INCAGE))],
        "the output directory must be the only writable bind: {:?}",
        spec.mounts()
    );
}

/// The directories of sbx that the project contains are closed in a task's cage, over the project
/// and whatever the masks say of them: a mask the task keeps closes a root beneath it by itself,
/// and one its `unmask` lifts leaves the root closed.
#[test]
fn a_task_cage_closes_the_control_plane_the_project_contains() {
    let root = crate::testutil::TmpDir::new();
    let engine = engine_with_project(root.path(), vec![task()]);
    let project = engine.project.clone();
    let state = project.join(".local/state");
    std::fs::create_dir_all(&state).expect("a directory to mask");
    let decoys = crate::sandbox::fsmask::stage_decoys(&root.path().join("mask")).unwrap();
    let pin = |dest: PathBuf| super::super::binds::ExtraBind {
        src: decoys.dir.clone(),
        dest,
        writable: false,
    };
    let (config, trusted) = (project.join(".config/sbx"), state.join("sbx/trusted"));
    let engine = engine.with_control_plane_pins(vec![pin(config.clone()), pin(trusted.clone())]);
    let expanded = crate::sandbox::fsmask::Expanded {
        denied: vec![crate::sandbox::fsmask::Masked {
            path: state.clone(),
            is_dir: true,
            pattern: String::from(".local/state/"),
            builtin: false,
        }],
        ..Default::default()
    };
    let masked = engine.clone().with_fs_masks(expanded, decoys.clone());

    // What a cage closes of the project, and that the project is mounted before any of it.
    let closed = |engine: &TaskEngine, unmask: &[&str]| -> Result<Vec<PathBuf>, String> {
        let mut task = task();
        task.unmask = unmask.iter().map(|entry| entry.to_string()).collect();
        let nothing = Invocation {
            number: 1,
            proxy_binds: &[],
            tcp: &Default::default(),
            output: None,
        };
        let spec = engine.build_spec(vec![OsString::from("cat")], &[], &task, &nothing)?;
        let at = spec.mounts().iter().position(|m| m.dest() == project);
        let mut closed = Vec::new();
        for (i, m) in spec.mounts().iter().enumerate() {
            if let Mount::RoBind { src, dest } = m
                && *src == decoys.dir
            {
                assert!(at.is_some_and(|at| at < i), "{:?}", spec.mounts());
                closed.push(dest.clone());
            }
        }
        closed.sort();
        Ok(closed)
    };
    assert_eq!(
        closed(&engine, &[]).unwrap(),
        [config.clone(), trusted.clone()]
    );
    assert_eq!(
        closed(&masked, &[]).unwrap(),
        [config.clone(), state.clone()]
    );
    assert_eq!(
        closed(&masked, &[".local/state"]).unwrap(),
        [config.clone(), trusted]
    );

    // A masked directory removed since the launch leaves nothing to close, beneath it either.
    std::fs::remove_dir_all(&state).expect("the masked directory goes");
    assert_eq!(closed(&masked, &[]).unwrap(), [config]);

    // One with nothing of the project to land on is not left open: the task does not run.
    let stray = engine.with_control_plane_pins(vec![pin(root.path().join("elsewhere"))]);
    let why = closed(&stray, &[]).expect_err("a root that cannot be closed");
    assert!(why.contains("elsewhere"), "{why}");
}

/// The host's socket behind a broker is closed in a task's cage, over the project, whatever the
/// task's `unmask` lifts. One a mask closes already, one that is not there and one outside the
/// project get no mount of their own: there is nothing to mount on, or nothing to close.
#[test]
fn a_task_cage_closes_the_socket_a_broker_stands_on() {
    let root = crate::testutil::TmpDir::new();
    let engine = engine_with_project(root.path(), vec![task()]);
    let project = engine.project.clone();
    let run = project.join("run");
    std::fs::create_dir_all(&run).expect("a directory of sockets");
    let socket = run.join("pg.sock");
    let outside = root.path().join("outside.sock");
    let listen = |at: &Path| std::os::unix::net::UnixListener::bind(at).expect("a socket");
    let _listening = [listen(&socket), listen(&outside)];
    std::fs::write(run.join("plain"), "").expect("a file where a socket was");
    let engine = engine.with_fences(vec![
        run.join("gone.sock"),
        run.join("plain"),
        socket.clone(),
        outside,
    ]);
    let decoys = crate::sandbox::fsmask::stage_decoys(&root.path().join("mask")).unwrap();
    let denied = |path: &Path, is_dir| {
        let masked = crate::sandbox::fsmask::Masked {
            path: path.to_path_buf(),
            is_dir,
            pattern: String::from("run"),
            builtin: false,
        };
        let expanded = crate::sandbox::fsmask::Expanded {
            denied: vec![masked],
            ..Default::default()
        };
        engine.clone().with_fs_masks(expanded, decoys.clone())
    };

    // What is mounted on the socket or above it in the project, the last one first.
    let on_it = |engine: &TaskEngine, unmask: Option<&str>| -> (PathBuf, usize) {
        let mut task = task();
        task.unmask = unmask.map(str::to_string).into_iter().collect();
        let nothing = Invocation {
            number: 1,
            proxy_binds: &[],
            tcp: &Default::default(),
            output: None,
        };
        let spec = engine
            .build_spec(vec![OsString::from("cat")], &[], &task, &nothing)
            .expect("the spec");
        let devices = spec
            .mounts()
            .iter()
            .filter(|m| matches!(m, Mount::RoBind { src, .. } if src == Path::new("/dev/null")));
        let devices = devices.count();
        match spec.mounts().iter().rfind(|m| socket.starts_with(m.dest())) {
            Some(Mount::RoBind { src, .. }) => (src.clone(), devices),
            other => panic!("the socket is under {other:?}"),
        }
    };
    let device = (PathBuf::from("/dev/null"), 1);
    let (of_run, of_it) = (denied(&run, true), denied(&socket, false));
    assert_eq!(on_it(&engine, None), device);
    assert_eq!(on_it(&of_run, None), (decoys.dir.clone(), 0));
    assert_eq!(on_it(&of_run, Some("run/")), device);
    assert_eq!(on_it(&of_it, None), (decoys.file.clone(), 0));
    assert_eq!(on_it(&of_it, Some("run/pg.sock")), device);
}

/// A session with an `[fs] scan` runs every task's command under the supervisor that applies it,
/// whether or not the task declares `spawn`, and names no program refused where it does not. One
/// without a scan runs a task that declares no `spawn` as it is written.
#[test]
fn a_session_scan_supervises_a_task_that_declares_no_spawn() {
    let root = crate::testutil::TmpDir::new();
    // Stands in for bubblewrap: what it prints is what the cage would have been given to run.
    let launcher = crate::pathfind::find_on_path("echo").expect("`echo` is on the path");
    let mut bare = task();
    (bare.network, bare.secrets, bare.injections) = (Vec::new(), Vec::new(), Vec::new());
    (bare.params, bare.cmd) = (Vec::new(), vec!["psql".to_string()]);
    let engine = engine_with_store(root.path(), &["psql"], vec![bare.clone()])
        .with_launcher(launcher)
        .with_tree(root.path(), root.path().to_path_buf());
    let policy = crate::open_policy::OpenPolicy::compile(&["sk-[0-9]+".to_string()], 1024);
    let scan = super::super::proc_enforce::ContentScan::new(
        policy.expect("the pattern compiles").expect("a policy"),
        root.path().to_path_buf(),
    );
    let ran = |engine: &TaskEngine| {
        let nothing = BTreeMap::new();
        let outcome = engine
            .run(&bare.name, &nothing, &nothing, next_invocation())
            .expect("the stand-in runs");
        assert!(outcome.refused.named.is_empty(), "{:?}", outcome.refused);
        let args = String::from_utf8(outcome.stdout.expect("a shown stream")).unwrap();
        let args: Vec<String> = args.split_whitespace().map(str::to_string).collect();
        assert_eq!(args.last().map(String::as_str), Some("psql"), "{args:?}");
        args
    };
    let shim = super::super::proc_enforce::SHIM_CAGE_PATH;
    let supervised = ran(&engine.clone().with_fs_scan(Some(scan)));
    let command = super::super::proc_enforce::wrap_command(vec!["psql".into()], true);
    let command: Vec<String> = command
        .into_iter()
        .map(|arg| arg.into_string().unwrap())
        .collect();
    assert!(supervised.ends_with(&command), "{supervised:?}");
    let plain = ran(&engine.with_fs_scan(None));
    assert!(!plain.iter().any(|arg| arg == shim), "{plain:?}");
}

/// What ends before the command started is an error, saying the last thing that was said: the
/// caller would read its code as the command's own. What bubblewrap reported an end of is the
/// command's, whatever its code, and so is what a signal ended, which can cut that report short.
#[test]
fn a_cage_that_never_started_is_no_outcome_of_the_command() {
    let Some(bash) = crate::pathfind::find_on_path("bash") else {
        skip_incapable!("skipping: bash is not on PATH");
        return;
    };
    let mut bare = task();
    (bare.network, bare.secrets, bare.injections) = (Vec::new(), Vec::new(), Vec::new());
    (bare.params, bare.cmd) = (Vec::new(), vec!["psql".to_string()]);
    let ended = |body: &str| {
        let root = crate::testutil::TmpDir::new();
        let launcher = crate::sandbox::task_control::tests::stand_in(root.path(), &bash, body);
        let engine = engine_with_store(root.path(), &["psql"], vec![bare.clone()])
            .with_launcher(launcher)
            .with_tree(root.path(), root.path().to_path_buf());
        let nothing = BTreeMap::new();
        engine.run(&bare.name, &nothing, &nothing, next_invocation())
    };
    let before = "the task's cage ended before its command started: ";
    for (body, why) in [
        (
            "echo a wrapper >&2; echo 'bwrap: no room' >&2; echo >&2; exit 1",
            "bwrap: no room",
        ),
        ("exit 127", "exit code 127, and no reason given"),
    ] {
        match ended(body) {
            Err(TaskError::Io(e)) => assert_eq!(e.to_string(), format!("{before}{why}")),
            other => panic!("{body}: {other:?}"),
        }
    }
    for (body, exit) in [
        ("ends 1", 1),
        ("ends 127", 127),
        ("ends 0", 0),
        ("kill -KILL $$", 137),
        ("exit 128", 128),
    ] {
        assert_eq!(ended(body).expect(body).exit, exit, "{body}");
    }
}

/// And a task that declares none gets no writable path at all — the property the whole task cage
/// rests on, which the new mount must not quietly relax.
#[test]
fn a_task_without_output_keeps_a_cage_it_cannot_write() {
    let root = crate::testutil::TmpDir::new();
    let task = task();
    let engine = engine_with_project(root.path(), vec![task.clone()]);
    let spec = engine
        .build_spec(
            vec![OsString::from("psql")],
            &engine.base_env,
            &task,
            &Invocation {
                number: 4,
                proxy_binds: &[],
                tcp: &Default::default(),
                output: None,
            },
        )
        .expect("the spec");
    assert!(
        !spec
            .mounts()
            .iter()
            .any(|m| matches!(m, Mount::Bind { .. })),
        "nothing writable belongs in a task cage that asked for nothing: {:?}",
        spec.mounts()
    );
}

/// The directory is emptied by the invocation that claimed it, before its command starts. A
/// predictable path is only honest if what sits there is this invocation's work — otherwise a caller
/// reads yesterday's artifact and cannot tell.
#[test]
fn claiming_the_directory_clears_what_a_previous_invocation_left() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.output = true;
    let engine = engine_with_project(root.path(), vec![task.clone()]);

    let first = engine.claim_output(&task).expect("the first claim");
    first.prepare().expect("prepare the directory");
    std::fs::write(first.dir.join("stale.sql"), b"yesterday").expect("write");
    assert_eq!(first.size(), 9, "the size reports what is really there");
    drop(first);

    let second = engine.claim_output(&task).expect("the second claim");
    second.prepare().expect("prepare the directory");
    assert!(
        !second.dir.join("stale.sql").exists(),
        "a claim must not hand back the previous invocation's artifact"
    );
    assert_eq!(second.size(), 0);
}

/// Two invocations of the same task would write into one directory, so the second is refused
/// while the first holds it — and the hold is released when the invocation ends, however it ends.
#[test]
fn a_second_invocation_of_the_same_task_is_refused_while_the_first_holds_it() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.output = true;
    let engine = engine_with_project(root.path(), vec![task.clone()]);

    let held = engine.claim_output(&task).expect("the first claim");
    let e = engine.claim_output(&task).unwrap_err().to_string();
    assert!(e.contains("still writing"), "the refusal must say why: {e}");
    drop(held);
    engine
        .claim_output(&task)
        .expect("the hold is released with the invocation");
}

/// An invocation that fails after its admission, before its command starts, leaves the previous
/// artifact where it was: the directory is emptied only once nothing but the command can fail.
#[test]
fn an_invocation_failing_before_its_command_keeps_the_previous_artifact() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.output = true;
    task.secrets = vec![TaskSecret {
        var: "PGPASSWORD".into(),
        sources: vec![],
        encode: Encoding::Raw,
        description: None,
    }];
    let engine = engine_with_project(root.path(), vec![task.clone()]);
    let earlier = engine.claim_output(&task).expect("an earlier claim");
    earlier.prepare().expect("prepare the directory");
    std::fs::write(earlier.dir.join("dump.sql"), b"yesterday").expect("write");
    let dir = earlier.dir.clone();
    drop(earlier);

    let params = BTreeMap::from([("sql".to_string(), "SELECT one".to_string())]);
    let e = engine
        .run("db-query", &params, &BTreeMap::new(), next_invocation())
        .expect_err("a credential no source resolves fails the invocation");
    assert!(
        matches!(&e, TaskError::Credential { var, .. } if var == "PGPASSWORD"),
        "{e:?}"
    );
    assert_eq!(
        std::fs::read(dir.join("dump.sql")).expect("the previous artifact"),
        b"yesterday"
    );
}

/// A credential named as a variable the task's cage inherits takes its place, as a fixed `env`
/// value does. The two reach the cage apart and the inherited one is set last, so one left beside
/// the credential would be what the command reads.
#[test]
fn a_credential_takes_the_place_of_the_inherited_variable_of_its_name() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.secrets = vec![TaskSecret {
        var: "TERM".into(),
        sources: vec![],
        encode: Encoding::Raw,
        description: None,
    }];
    task.env = BTreeMap::from([("LANG".to_string(), "fixed".to_string())]);
    let mut engine = engine_with_project(root.path(), vec![task]);
    let inherited = |(var, value): (&str, &str)| (var.to_string(), value.to_string());
    engine.base_env = [("TERM", "xterm"), ("LANG", "C"), ("TZ", "UTC")]
        .map(inherited)
        .to_vec();

    let params = values(&[("sql", "SELECT one")]);
    let admitted = engine
        .admit(
            "db-query",
            &params,
            &BTreeMap::new(),
            next_invocation(),
            false,
        )
        .expect("the admission");
    let given = |name: &str| {
        let of_that_name = admitted.cage_env.iter().filter(|(var, _)| var == name);
        of_that_name.map(|(_, value)| value.as_str()).next_back()
    };
    assert_eq!(given("TERM"), None, "the credential is the only one");
    assert_eq!(given("LANG"), Some("fixed"));
    assert_eq!(given("TZ"), Some("UTC"), "the others are inherited");
}

/// An invocation stopped before its command started wrote nothing, and names no output: what the
/// directory holds is an earlier invocation's, which its caller would take for this one's.
#[test]
fn an_invocation_stopped_before_its_command_names_no_output() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.output = true;
    task.secrets = Vec::new();
    let engine = engine_with_project(root.path(), vec![task.clone()]);
    let earlier = engine.claim_output(&task).expect("an earlier claim");
    earlier.prepare().expect("prepare the directory");
    std::fs::write(earlier.dir.join("dump.sql"), b"yesterday").expect("write");
    let dir = earlier.dir.clone();
    drop(earlier);

    let id = next_invocation();
    let params = values(&[("sql", "SELECT one")]);
    let admitted = engine
        .admit("db-query", &params, &BTreeMap::new(), id, false)
        .expect("the admission");
    locked(&engine.running)
        .get_mut(&id)
        .expect("the live entry")
        .stop = true;
    let outcome = engine
        .run_admitted("db-query", admitted)
        .expect("a stopped invocation has an outcome");

    assert!(outcome.stopped, "{outcome:?}");
    assert_eq!(outcome.output, None, "nothing ran, so nothing was written");
    assert_eq!(
        std::fs::read(dir.join("dump.sql")).expect("the earlier artifact"),
        b"yesterday"
    );
}

/// Two sessions of one project each run their own engine, in their own process, over one output
/// tree: the second claim of a task's directory is refused while the first holds it, through a
/// lock no cage is shown, and the hold is released with the claim.
#[test]
fn a_second_session_of_the_project_is_refused_the_directory_while_the_first_holds_it() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.output = true;
    let first = engine_with_project(root.path(), vec![task.clone()]);
    let second = engine_with_project(root.path(), vec![task.clone()]);

    let held = first
        .claim_output(&task)
        .expect("the first session's claim");
    let e = second.claim_output(&task).unwrap_err().to_string();
    assert!(
        e.contains("another session"),
        "the refusal must say why: {e}"
    );
    let locks = held.dir.parent().unwrap().with_file_name(TASK_OUT_LOCKS);
    assert!(locks.join(&task.name).exists());
    // A copy of the descriptor, as a cage forked at this moment would hold until its exec.
    use std::os::fd::AsRawFd as _;
    // SAFETY: duplicating a descriptor the claim owns; the copy is closed below.
    let copy = unsafe { libc::dup(held.lock.as_raw_fd()) };
    assert!(copy >= 0);
    drop(held);
    second
        .claim_output(&task)
        .expect("the hold is released with the first claim, whatever copies remain");
    // SAFETY: the copy made above, closed once.
    unsafe { libc::close(copy) };
}

/// What an invocation writes for the destinations its `network` declares: a rule that has it
/// written, the kind its name starts with, and where the cage reads it.
const OWN_FILES: [(&str, &str, &str); 2] = [
    ("tcp://db.internal:5432", "hosts", "/etc/hosts"),
    // A privileged port, which nothing in a cage can listen on.
    (
        "tcp://db.internal:22",
        "sshcfg",
        super::super::binds::SSH_CONFIG_INCAGE,
    ),
];

/// The mounts of `spec` at `dest`, in the order they are made.
fn mounts_at<'a>(spec: &'a SandboxSpec, dest: &str) -> Vec<&'a Mount> {
    let at = |m: &&Mount| m.dest() == Path::new(dest);
    spec.mounts().iter().filter(at).collect()
}

/// A destination plan for one `tcp://` rule, built the way a launch builds it.
fn tcp_plan(rule: &str) -> (Vec<crate::allowlist::Rule>, super::super::egress::TcpPlan) {
    let rules = vec![crate::allowlist::classify(rule).expect("a valid rule")];
    let policy = crate::allowlist::EgressPolicy::new(rules.clone(), Vec::new());
    (rules, super::super::egress::tcp_destinations(&policy))
}

/// A networked task reaches its destinations through files of **its own**, each bound over the one
/// it inherited: a hosts file, and for a privileged port an ssh configuration. The inherited ones
/// name the agent's destinations; a task's `network` is its own declaration, so reading the agent's
/// would let a task reach a name it never declared — and miss the ones it did.
#[test]
fn a_networked_task_reaches_its_destinations_through_files_of_its_own() {
    for (rule, kind, dest) in OWN_FILES {
        let data = crate::testutil::TmpDir::new();
        let (rules, tcp) = tcp_plan(rule);
        let mut networked = task();
        networked.network = rules;
        let engine = engine_at(data.path(), vec![networked.clone()]);

        let spec = engine
            .build_spec(
                vec![OsString::from("psql")],
                &engine.base_env,
                &networked,
                &Invocation {
                    number: 7,
                    proxy_binds: &[],
                    tcp: &tcp,
                    output: None,
                },
            )
            .expect("the spec");

        for (_, other, at) in OWN_FILES {
            assert_eq!(
                mounts_at(&spec, at).len(),
                if other == kind { 2 } else { 1 },
                "{rule}: the task's own file must be bound over the inherited one, not replace it \
                 in place, and no other is written: {:?}",
                spec.mounts()
            );
        }
        let src = match mounts_at(&spec, dest).last().expect("the winning mount") {
            Mount::RoBind { src, .. } => src.clone(),
            other => panic!("{rule}: the file must be read-only in the cage: {other:?}"),
        };
        assert_eq!(
            src,
            engine.invocation_file(kind, 7),
            "{rule}: the file belongs with the invocation's other runtime files, so gc sweeps it"
        );
        let body = std::fs::read_to_string(&src).expect("the file");
        assert!(
            body.contains("db.internal"),
            "{rule}: the declared destination must be named: {body}"
        );
    }
}

/// A task that declares no `tcp://` destination has nothing of its own to map, and keeps the
/// inherited files rather than being handed emptier ones.
#[test]
fn a_task_with_nothing_to_map_keeps_the_inherited_files() {
    let data = crate::testutil::TmpDir::new();
    let plain = task();
    let engine = engine_at(data.path(), vec![plain.clone()]);
    let spec = engine
        .build_spec(
            vec![OsString::from("psql")],
            &engine.base_env,
            &plain,
            &Invocation {
                number: 8,
                proxy_binds: &[],
                tcp: &Default::default(),
                output: None,
            },
        )
        .expect("the spec");
    for (_, kind, dest) in OWN_FILES {
        assert_eq!(
            mounts_at(&spec, dest).len(),
            1,
            "no destination to map means no second {kind} file: {:?}",
            spec.mounts()
        );
    }
}

/// If one of those files cannot be written the launch is refused — never run against the inherited
/// one, under which a declared name silently resolves elsewhere or not at all, and a privileged
/// port is dialled where nothing listens. The message names the file, so an operator can see which
/// directory failed them.
#[test]
fn a_file_of_its_own_that_cannot_be_written_refuses_the_task() {
    for (rule, kind, _) in OWN_FILES {
        let data = crate::testutil::TmpDir::new();
        let (rules, tcp) = tcp_plan(rule);
        let mut networked = task();
        networked.network = rules;
        let engine = engine_at(data.path(), vec![networked.clone()]);

        // A directory where the file goes: the write then fails for any uid, root included.
        let planted = engine.invocation_file(kind, 9);
        std::fs::create_dir(&planted).expect("the planted directory");

        let err = engine
            .build_spec(
                vec![OsString::from("psql")],
                &engine.base_env,
                &networked,
                &Invocation {
                    number: 9,
                    proxy_binds: &[],
                    tcp: &tcp,
                    output: None,
                },
            )
            .expect_err("a file that cannot be written must refuse the launch");
        assert!(
            err.contains(&planted.display().to_string()),
            "{rule}: the message must name the file it could not write: {err}"
        );
    }
}

/// An engine whose store lies away from `/nix/store`, as sbx's own does, with what programs of it
/// are made of: links to another package by its absolute path in the cage, one of them to a script.
fn engine_with_links_in_the_store(root: &Path, task: &TaskSpec) -> TaskEngine {
    use std::os::unix::fs::PermissionsExt;
    let engine = engine_with_store(root, &["node"], vec![task.clone()]);
    let store = root.join("nix/store");
    for dir in ["links/bin", "npm/lib"] {
        std::fs::create_dir_all(store.join(dir)).unwrap();
    }
    let script = store.join("npm/lib/npm-cli.js");
    std::fs::write(&script, "#!/nix/store/demo/bin/node\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    for (link, target) in [
        ("links/bin/node", "/nix/store/demo/bin/node"),
        ("links/bin/npm", "/nix/store/npm/lib/npm-cli.js"),
        ("links/bin/gone", "/nix/store/gone/bin/gone"),
        ("links/bin/loop", "loop"),
    ] {
        std::os::unix::fs::symlink(target, store.join(link)).unwrap();
    }
    engine
}

/// A program is on the task's path when the cage reaches a file by its name. The absolute links of
/// a store lead through the cage's tree, where they name a file, and not through the host's, where
/// they name nothing. The rule keeps the name asked for.
#[test]
fn a_program_linked_by_an_absolute_store_path_is_on_the_tasks_path() {
    let root = crate::testutil::TmpDir::new();
    let task = task();
    let engine = engine_with_links_in_the_store(root.path(), &task);
    let dirs = [PathBuf::from("/nix/store/links/bin")];
    for name in ["node", "npm"] {
        assert_eq!(
            engine.resolve_spawn_entry(name, &dirs, &task),
            Ok(format!("/nix/store/links/bin/{name}"))
        );
    }
    for name in ["gone", "loop"] {
        let refused = engine.resolve_spawn_entry(name, &dirs, &task).unwrap_err();
        assert!(refused.contains("is not on this task's path"), "{refused}");
    }
    assert_eq!(
        engine.entered_as("/nix/store/links/bin/npm", &task),
        "/nix/store/demo/bin/node",
        "a script reached through such a link is read for what runs it"
    );
}

/// What the cage mounts at a path is what the path holds: a link sbx lays there leads where it was
/// told to, and a file bound from a link of the host is that file, not a link into a tree the cage
/// does not have.
#[test]
fn a_mount_answers_for_its_own_path() {
    let root = crate::testutil::TmpDir::new();
    let task = task();
    let mut engine = engine_with_store(root.path(), &["bash"], vec![task.clone()]);
    std::fs::write(root.join("elsewhere"), "").expect("a file of the host");
    let link = root.join("link");
    std::os::unix::fs::symlink(root.join("elsewhere"), &link).expect("a link of the host");
    engine.base_mounts.push(Mount::RoBind {
        src: link,
        dest: "/usr/bin/tool".into(),
    });
    engine.base_mounts.push(Mount::Symlink {
        target: "/nix/store/demo/bin/bash".into(),
        dest: "/usr/bin/shell".into(),
    });
    for (asked, holds) in [
        ("/usr/bin/tool", "/usr/bin/tool"),
        ("/usr/bin/shell", "/nix/store/demo/bin/bash"),
    ] {
        assert_eq!(engine.canonical_incage(asked, &task), holds);
    }
}

/// A pool tool is reached by a shim, a link to the `mise` of the store, and is on the task's path.
/// Its node is the program every shim is: `mise`.
#[test]
fn a_pool_shim_is_on_the_tasks_path() {
    let root = crate::testutil::TmpDir::new();
    let mut task = task();
    task.packages = vec!["mise:jq".to_string()];
    let mut engine = engine_with_store(root.path(), &["mise"], vec![task.clone()]);
    let pool = root.join("pool");
    std::fs::create_dir_all(pool.join("shims")).unwrap();
    std::os::unix::fs::symlink("/nix/store/demo/bin/mise", pool.join("shims/jq")).unwrap();
    engine.pool = Some((pool, PathBuf::from("/nix/store/demo/bin/mise")));
    let shims = Path::new(super::super::taskpool::POOL_INCAGE).join("shims");
    let shim = shims.join("jq").display().to_string();
    assert_eq!(
        engine.resolve_spawn_entry("jq", &[shims], &task),
        Ok(shim.clone())
    );
    assert_eq!(
        engine.canonical_incage(&shim, &task),
        "/nix/store/demo/bin/mise"
    );
}

/// A node is keyed by the path the kernel names for the program, whose every component it
/// resolved: a directory that is a link counts, as `/bin` is in a distribution, and a `..` leaves
/// the directory the links before it led to.
#[test]
fn a_node_is_keyed_through_the_links_of_its_directories() {
    let root = crate::testutil::TmpDir::new();
    let task = task();
    let mut engine = engine_with_store(root.path(), &[], vec![task.clone()]);
    let image = root.join("image");
    std::fs::create_dir_all(image.join("usr/bin")).unwrap();
    std::fs::write(image.join("usr/bin/dash"), b"\x7fELF").unwrap();
    for (link, target) in [
        ("bin", "usr/bin"),
        ("usr/bin/sh", "dash"),
        ("opt", "/usr/bin"),
    ] {
        std::os::unix::fs::symlink(target, image.join(link)).unwrap();
    }
    engine.base_mounts.push(Mount::RoBind {
        src: image,
        dest: PathBuf::from("/"),
    });
    for spelled in [
        "/bin/sh",
        "/usr/bin/sh",
        "/opt/../bin/sh",
        "/bin/../../../opt/sh",
    ] {
        assert_eq!(
            engine.canonical_incage(spelled, &task),
            "/usr/bin/dash",
            "{spelled}"
        );
    }
}

/// A cage path that climbs out of the mount it names has no host counterpart: joined onto the
/// mount's source, its `..` would name a host file outside the mount, which the cage would resolve
/// in its own tree instead.
#[test]
fn a_cage_path_climbing_out_of_its_mount_has_no_host_counterpart() {
    let root = crate::testutil::TmpDir::new();
    let task = task();
    let engine = engine_with_project(root.path(), vec![task.clone()]);
    let project = engine.project.clone();
    assert_eq!(
        engine.host_path(&project.join("bin/run.sh"), &task),
        Some(project.join("bin/run.sh"))
    );
    assert_eq!(
        engine.host_path(&project.join("bin/../../outside/secret"), &task),
        None
    );
    assert_eq!(
        engine.host_path(&project.join("bin/./run.sh"), &task),
        Some(project.join("bin/run.sh"))
    );
}

/// A file an invocation writes for its destinations is one its files guard removes: the two derive
/// the path from one place, and the file goes when the guard does.
#[test]
fn the_files_of_an_invocation_go_when_it_ends() {
    for (rule, kind, _) in OWN_FILES {
        let data = crate::testutil::TmpDir::new();
        let (rules, tcp) = tcp_plan(rule);
        let mut networked = task();
        networked.network = rules;
        let engine = engine_at(data.path(), vec![networked.clone()]);
        let files = engine.invocation_files(10);
        engine
            .build_spec(
                vec![OsString::from("psql")],
                &engine.base_env,
                &networked,
                &Invocation {
                    number: 10,
                    proxy_binds: &[],
                    tcp: &tcp,
                    output: None,
                },
            )
            .expect("the spec");
        let written = engine.invocation_file(kind, 10);
        assert!(written.exists(), "the spec writes the {kind} file");
        drop(files);
        assert!(!written.exists(), "the guard removes it");
    }
}

/// A caller that sent its request and closed that direction is still there, waiting for its answer;
/// one that closed the whole of its end is gone.
#[test]
fn a_caller_is_gone_once_it_closed_both_directions() {
    let (caller, served) = UnixStream::pair().expect("a pair of sockets");
    assert!(!hung_up(&served), "one that is still writing");
    caller
        .shutdown(std::net::Shutdown::Write)
        .expect("the request is over");
    assert!(!hung_up(&served), "one that waits for its answer");
    drop(caller);
    assert!(hung_up(&served), "one that left");
}

/// A task that declares a tool gets the pool — read-only, at the path the install used — and
/// that tool's directory at the *front* of its `PATH`. Read-only is the point: the pool is what
/// makes a `mise:` tool's provenance trustworthy, and a writable one would give that back.
#[test]
fn a_task_declaring_a_tool_gets_the_pool_read_only_and_on_its_path() {
    let base = crate::testutil::TmpDir::new();
    let pool = base.join("task-mise");
    std::fs::create_dir_all(pool.join("installs/demo-tool/1.0/bin")).unwrap();
    std::fs::create_dir_all(pool.join("config")).unwrap();
    std::fs::write(
        pool.join("config/config.toml"),
        "[tools]\ndemo-tool = \"latest\"\n",
    )
    .unwrap();

    let mut task = task();
    task.packages = vec!["demo-tool".to_string()];
    let engine = engine_with_pool(&pool, vec![task.clone()]);

    let spec = engine
        .build_spec(
            vec![OsString::from("demo-tool")],
            &engine.base_env,
            &task,
            &Invocation {
                number: 0,
                proxy_binds: &[],
                tcp: &Default::default(),
                output: None,
            },
        )
        .unwrap();
    assert!(
        spec.mounts().contains(&Mount::RoBind {
            src: pool.clone(),
            dest: PathBuf::from(super::super::taskpool::POOL_INCAGE),
        }),
        "the pool must be bound READ-ONLY at the install path: {:?}",
        spec.mounts()
    );

    let mut env = engine.base_env.clone();
    prepend_path(&mut env, &engine.pool_bins(&task).unwrap().unwrap());
    assert_eq!(
        env.iter()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.as_str()),
        Some("/opt/sbx/task-mise/shims:/nix/store/base/bin"),
        "a declared tool wins over the base userland on a name collision"
    );
}

/// A task that declares nothing sees no pool at all — the mount is conditional on the
/// declaration, so an unrelated task is not handed the other tasks' tools.
#[test]
fn a_task_declaring_no_tool_gets_no_pool_mount() {
    let base = crate::testutil::TmpDir::new();
    let pool = base.join("task-mise");
    std::fs::create_dir_all(pool.join("installs/demo-tool/1.0/bin")).unwrap();
    std::fs::create_dir_all(pool.join("config")).unwrap();
    std::fs::write(
        pool.join("config/config.toml"),
        "[tools]\ndemo-tool = \"latest\"\n",
    )
    .unwrap();

    let task = task();
    let engine = engine_with_pool(&pool, vec![task.clone()]);
    let spec = engine
        .build_spec(
            vec![OsString::from("psql")],
            &engine.base_env,
            &task,
            &Invocation {
                number: 0,
                proxy_binds: &[],
                tcp: &Default::default(),
                output: None,
            },
        )
        .unwrap();
    assert!(
        !spec
            .mounts()
            .iter()
            .any(|m| m.dest() == Path::new(super::super::taskpool::POOL_INCAGE)),
        "a task with no declared tool must not see the pool"
    );
    assert!(engine.pool_bins(&task).unwrap().is_none());
}

/// The union across tasks is what the pool must hold, deduplicated — one install for a tool two
/// tasks share.
#[test]
fn the_pool_holds_the_union_of_every_tasks_tools() {
    let base = crate::testutil::TmpDir::new();
    let mut a = task();
    a.name = "a".into();
    a.packages = vec!["node@22".into(), "aqua:cli/gh".into()];
    let mut b = task();
    b.name = "b".into();
    b.packages = vec!["node@22".into(), "jq".into()];
    let engine = engine_with_pool(&base.join("task-mise"), vec![a, b]);
    assert_eq!(
        engine.declared_packages(),
        vec![
            "node@22".to_string(),
            "aqua:cli/gh".to_string(),
            "jq".to_string()
        ]
    );
}

/// A tool the pool does not hold is reported rather than turned into a dangling path entry: the
/// command then fails with a plain "not found", which is what actually happened.
#[test]
fn a_tool_absent_from_the_pool_is_reported_not_papered_over() {
    let base = crate::testutil::TmpDir::new();
    let mut task = task();
    task.packages = vec!["absent-tool".to_string()];
    let engine = engine_with_pool(&base.join("task-mise"), vec![task.clone()]);
    assert_eq!(
        engine.missing_packages(&task),
        vec!["absent-tool".to_string()]
    );
    assert!(engine.pool_bins(&task).unwrap().is_none());
}

// A credential's every spelling is a needle under the variable's own name, so a value that
// reaches the output — plaintext or encoded — comes back as `${VAR}`.
#[test]
fn a_credentials_variants_are_all_named_after_the_variable() {
    let secret = TaskSecret {
        var: "PGPASSWORD".into(),
        sources: vec![],
        encode: Encoding::Base64,
        description: None,
    };
    let needles: Vec<SecretNeedle> = secret
        .encode
        .variants("hunter2-hunter2")
        .into_iter()
        .map(|b| SecretNeedle::named(&secret.var, b))
        .collect();
    let (out, hits) = redact_named(
        b"plain=hunter2-hunter2 b64=aHVudGVyMi1odW50ZXIy",
        &needles,
        &Placeholder::Plain,
    );
    assert_eq!(out, b"plain=${PGPASSWORD} b64=${PGPASSWORD}");
    assert_eq!(hits, 2);
}

/// A nonce comes only from bytes the system's randomness wrote: when it could not write them the
/// draw is an error, which refuses the invocation, never a constant a command could print.
#[test]
fn no_randomness_refuses_the_nonce_rather_than_inventing_one() {
    assert!(nonce_from(|_| false).is_err());
    let drawn = nonce_from(|bytes| {
        bytes.copy_from_slice(&[0x0a, 0xbc, 0xff]);
        true
    })
    .expect("bytes were written");
    assert_eq!(drawn, "0abcff");
}

/// A wait that fails is reported as the kernel answered it, at once rather than at the deadline. It
/// fails on a child already reaped, whose pid is no longer this one's to signal.
#[test]
fn a_failed_wait_is_reported_as_it_is() {
    let data = crate::testutil::TmpDir::new();
    let engine = engine_at(data.path(), Vec::new());
    let mut child = std::process::Command::new("true")
        .spawn()
        .expect("spawn true");
    let mut status = 0;
    // SAFETY: the pid is this test's own unreaped child, and `status` outlives the call.
    let reaped = unsafe { libc::waitpid(child.id() as libc::pid_t, &mut status, 0) };
    assert_eq!(reaped, child.id() as libc::pid_t);
    let begun = Instant::now();
    let failed = engine
        .await_cage(&mut child, begun + Duration::from_secs(60), 0)
        .expect_err("nothing is left to wait for");
    assert_eq!(failed.raw_os_error(), Some(libc::ECHILD));
    assert!(begun.elapsed() < Duration::from_secs(30));
}

/// Either of the task plane's servers left without a thread fails the start with an error naming
/// it, and the session's directory, sockets and client are gone.
#[test]
fn a_task_server_without_its_thread_fails_the_start_and_leaves_nothing() {
    for (before, who) in [(0, "the task plane"), (1, "the task log")] {
        let data = crate::testutil::TmpDir::new();
        let program = Path::new("/nonexistent/program");
        crate::sandbox::conncap::refuse_server(before);
        let started = crate::sandbox::task_control::start(
            data.path(),
            std::process::id(),
            engine_at(data.path(), Vec::new()),
            &crate::sandbox::task_control::ClientPrograms {
                bash: program,
                socat: program,
                head: program,
            },
            None,
        );
        let error = started.map(|_| ()).expect_err(who).to_string();
        assert!(
            error.starts_with(&format!("no thread to serve {who}: ")),
            "{error}"
        );
        let tasks = crate::sandbox::task_control::tasks_dir(data.path());
        let left: Vec<_> = std::fs::read_dir(&tasks)
            .expect("the tasks directory")
            .flatten()
            .map(|e| e.file_name())
            .filter(|name| name != crate::sandbox::task_control::SWEEP_LOCK)
            .collect();
        assert!(left.is_empty(), "{who}: {left:?}");
    }
}

/// Both stream readers are joined before either one's error is returned: an error on stdout does
/// not leave the stderr reader running detached.
#[test]
fn both_readers_are_joined_before_an_error_is_returned() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let done = Arc::new(AtomicBool::new(false));
    let out = std::thread::spawn(|| -> Captured { Err(io::Error::other("stdout failed")) });
    let finished = Arc::clone(&done);
    let err = std::thread::spawn(move || -> Captured {
        std::thread::sleep(Duration::from_millis(200));
        finished.store(true, Ordering::SeqCst);
        Ok((Vec::new(), false))
    });
    assert!(join_readers(out, err).is_err());
    assert!(
        done.load(Ordering::SeqCst),
        "the stderr reader must have been joined"
    );
}

/// An output tree nested as deep as a path allows is sized on a small stack: the walk keeps its
/// own list of directories rather than recursing once per level. Files at the bottom and beside a
/// link are counted, and the link is not followed.
#[test]
fn a_deeply_nested_output_is_sized_without_recursing() {
    let tmp = crate::testutil::TmpDir::new();
    let dir = tmp.path().join("out");
    let deep: PathBuf = std::iter::repeat_n("d", 1500).collect();
    std::fs::create_dir_all(dir.join(&deep)).unwrap();
    std::fs::write(dir.join(&deep).join("f"), b"12345").unwrap();
    std::fs::write(dir.join("g"), b"123").unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("big"), vec![0u8; 4096]).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();
    let claim = OutputClaim {
        dir,
        task: "t".into(),
        held: Arc::new(Mutex::new(BTreeSet::new())),
        lock: std::fs::File::create(tmp.path().join("t.lock")).expect("a lock file"),
    };
    let size = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || claim.size())
        .expect("a small-stack thread")
        .join()
        .expect("the walk returns");
    // Deeper than the fixture's own removal descends, so taken down here by the walk that keeps
    // its own list of directories, and before the assertion, so a size gone wrong does not leave
    // it on the disk after the run either.
    crate::sandbox::gc::force_remove_dir_all(&tmp.path().join("out"))
        .expect("the deep tree is removed");
    assert_eq!(size, 8);
}

/// The binary a multi-call warning names is read off a link's target on the host, and a project's
/// own link is one: a line feed in that target is written out rather than starting a line that
/// reads as sbx's. A program that is its own binary is not warned about.
#[test]
fn the_binary_a_multicall_warning_names_is_written_out() {
    const FORGED: &str = "sbx: note: forged";
    let root = crate::testutil::TmpDir::new();
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).expect("the project");
    // Dangling: the warning reads only the last component of the target.
    let linked = project.join("gen");
    std::os::unix::fs::symlink(format!("/nix/store/demo/bin/gen\n{FORGED}"), &linked)
        .expect("the link");
    let plain = project.join("plain");
    std::fs::write(&plain, b"").expect("a file that is no link");
    let task = task();
    let mut engine = TaskEngine::inventory_only(vec![task.clone()]);
    engine.project = project;

    let mut failures = Vec::new();
    let linked = linked.to_string_lossy();
    match engine.multicall_warning(&linked, &linked, &task) {
        Some(said) if !said.contains("a binary that answers to several") => {
            failures.push(format!("a linked program: not reached, got {said:?}"));
        }
        Some(said) if said.lines().any(|line| line.starts_with(FORGED)) => {
            failures.push(format!(
                "a linked program: starts a line of its own: {said:?}"
            ));
        }
        Some(_) => {}
        None => failures.push("a linked program: not reached, no warning".to_string()),
    }
    let plain = plain.to_string_lossy();
    if let Some(said) = engine.multicall_warning(&plain, &plain, &task) {
        failures.push(format!(
            "a program that is its own binary: warned, {said:?}"
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// What sbx sets after the declaration and the caller keeps every task's mise off the project's own
/// mise files, with a pool or without one (the base userland puts `mise` on `PATH`), and is the
/// last value given for its name. A project mise cannot be given in that list, one that holds the
/// task's own home among them, falls back to the names that are nowhere, never to nothing.
#[test]
fn a_task_cage_names_the_project_to_its_mise_as_ignored() {
    use std::os::unix::ffi::OsStrExt as _;
    let last = |env: &[(String, String)], key: &str| {
        env.iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    let pool = [PathBuf::from("/opt/pool/shims")];
    for bins in [None, Some(&pool[..])] {
        // What a caller's `CI` and a fixed `env` could have written before sbx's turn.
        let mut env = vec![
            ("CI".to_string(), "1".to_string()),
            (
                "MISE_IGNORED_CONFIG_PATHS".to_string(),
                "/elsewhere".to_string(),
            ),
        ];
        push_sbx_owned_env(&mut env, "build", bins, Path::new("/home/u/proj"), false);
        assert_eq!(
            last(&env, "MISE_IGNORED_CONFIG_PATHS").as_deref(),
            Some("/home/u/proj"),
            "pool {bins:?}: {env:?}"
        );
        assert_eq!(
            last(&env, "MISE_OVERRIDE_CONFIG_FILENAMES"),
            None,
            "pool {bins:?}: {env:?}"
        );
    }
    for project in [
        PathBuf::from("/home/u/a:b"),
        PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/u/p\xff")),
        PathBuf::from("/tmp"),
    ] {
        let mut env: Vec<(String, String)> = [
            ("MISE_OVERRIDE_CONFIG_FILENAMES", "mine.toml"),
            ("MISE_ENV", "prod"),
            ("MISE_AUTO_ENV", "true"),
        ]
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .into();
        push_sbx_owned_env(&mut env, "build", Some(&pool[..]), &project, false);
        let got = [
            "MISE_OVERRIDE_CONFIG_FILENAMES",
            "MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES",
            "MISE_ENV",
            "MISE_AUTO_ENV",
            "MISE_IGNORED_CONFIG_PATHS",
        ]
        .map(|key| last(&env, key));
        let want = [
            Some("/proc/sbx-no-mise-config.toml"),
            Some("none"),
            Some(""),
            Some("false"),
            None,
        ];
        assert_eq!(
            got.each_ref().map(|value| value.as_deref()),
            want,
            "{project:?}: {env:?}"
        );
    }
}

/// `sbx task show` holds a declaration in full: what each parameter's value must satisfy, whether
/// the command may run anything beside itself, the masks lifted for it, and the names of its fixed
/// variables, whose values stay out.
#[test]
fn a_declaration_is_shown_with_its_bounds_and_its_confinement() {
    use crate::config::{ParamBound, TaskParam};
    let mut spec = task();
    spec.params = vec![
        TaskParam {
            name: "table".into(),
            bound: ParamBound::Pattern("^[a-z]+$".into()),
            default: None,
        },
        TaskParam {
            name: "at".into(),
            bound: ParamBound::Choices(vec!["staging".into(), "prod".into()]),
            default: Some("staging".into()),
        },
    ];
    spec.unmask = vec![".pgpass".into()];
    spec.env = [("PGAPPNAME".to_string(), "not-for-show".to_string())].into();
    spec.nonce = true;
    spec.spawn = Some(Vec::new());
    let fields = declared_fields(&spec);
    let field = |key: &str| {
        let found = fields.iter().find(|(k, _)| k == key);
        found.map(|(_, v)| v.as_str())
    };
    assert_eq!(field("parameters"), Some("table, at"));
    assert_eq!(field("{table}"), Some("matching ^[a-z]+$; required"));
    assert_eq!(field("{at}"), Some("one of staging, prod; default staging"));
    assert_eq!(field("spawn"), Some(NOTHING_ELSE));
    assert_eq!(field("unmask"), Some(".pgpass"));
    assert_eq!(field("env names"), Some("PGAPPNAME"));
    assert_eq!(field("nonce"), Some("yes"));
    assert!(
        fields.iter().all(|(_, v)| !v.contains("not-for-show")),
        "{fields:?}"
    );

    spec.spawn = None;
    spec.nonce = false;
    let absent = declared_fields(&spec);
    assert!(
        absent.iter().all(|(k, _)| k != "spawn" && k != "nonce"),
        "no supervision and no nonce are not said as one: {absent:?}"
    );
}

/// A task whose program the agent can replace is warned about at launch, by the name it is declared
/// under and with what it is given that the agent is not, and one given nothing is not. A program
/// that is a bare name, outside the project or held by `[fs]` earns no warning.
#[test]
fn a_task_that_runs_a_file_the_agent_can_replace_is_warned_about() {
    use crate::sandbox::fsmask::{Expanded, expand};
    let tmp = crate::testutil::TmpDir::new();
    let root = tmp.path().join("proj");
    std::fs::create_dir_all(root.join("scripts")).unwrap();
    std::fs::write(root.join("scripts/release.sh"), "").unwrap();
    let runs = |program: &str| TaskSpec {
        cmd: vec![program.into(), "release".into()],
        ..task()
    };
    let none = Expanded::default();
    let warned = |task: TaskSpec, masks: &Expanded| replaceable_programs(&[task], &root, masks);
    let secret = TaskSecret {
        var: "TOKEN".into(),
        sources: vec![],
        encode: Encoding::Raw,
        description: None,
    };
    let injection = crate::config::HeaderSecret {
        by_other: crate::config::ByOther::Bare,
        by: Vec::new(),
        name: "api.test".into(),
        description: None,
        sources: vec![],
        to: crate::allowlist::classify("api.test").expect("a valid rule"),
        header: "Authorization".into(),
        shape: crate::config::HeaderShape::new("Bearer ", false),
        signer: None,
        optional: false,
    };
    let script = "scripts/release.sh";

    assert_eq!(warned(runs(script), &none), Vec::<String>::new());
    let network = vec![crate::allowlist::classify("example.com").unwrap()];
    for (task, given) in [
        (
            TaskSpec {
                secrets: vec![secret.clone()],
                ..runs(script)
            },
            "gives its credentials to",
        ),
        (
            TaskSpec {
                injections: vec![injection],
                ..runs(script)
            },
            "gives its credentials to",
        ),
        (
            TaskSpec {
                network: network.clone(),
                ..runs(script)
            },
            "gives its network to",
        ),
        (
            TaskSpec {
                unmask: vec!["prod.key".into()],
                ..runs(script)
            },
            "gives the files it unmasks to",
        ),
        (
            TaskSpec {
                secrets: vec![secret],
                network: network.clone(),
                ..runs(script)
            },
            "gives its credentials and its network to",
        ),
    ] {
        let said = warned(task, &none);
        assert!(
            matches!(&said[..], [one] if one.contains(&format!("task `db-query` {given} `scripts/release.sh`"))
                && one.contains("`[fs] readonly`")),
            "{given}: {said:?}"
        );
    }

    let reaches = |program: &str| TaskSpec {
        network: network.clone(),
        ..runs(program)
    };
    let inside = root.join(script).to_str().unwrap().to_string();
    for (program, open) in [
        ("./scripts/release.sh", true),
        ("scripts/not-there-yet", true),
        (inside.as_str(), true),
        ("release.sh", false),
        ("/usr/bin/make", false),
    ] {
        let said = warned(reaches(program), &none);
        assert_eq!(said.len(), usize::from(open), "{program}: {said:?}");
    }
    let held = expand(
        &root,
        &crate::config::fspolicy::FsPolicy {
            readonly: vec![script.into()],
            ..Default::default()
        },
        &[],
        None,
    );
    assert_eq!(warned(reaches(script), &held), Vec::<String>::new());
    assert_eq!(warned(reaches("scripts/other.sh"), &held).len(), 1);
}

/// A task's cage has a network namespace of its own, holding nothing, whatever the session's is and
/// whatever the task declares: the destinations it names are reached through its own proxy.
#[test]
fn a_tasks_cage_never_shares_a_network() {
    let data = crate::testutil::TmpDir::new();
    let mut networked = task();
    networked.network = ["example.com", "tcp://db.internal:5432"]
        .map(|rule| crate::allowlist::classify(rule).expect("a valid rule"))
        .to_vec();
    let mut bare = task();
    bare.network = Vec::new();
    for posture in [NetPolicy::Shared, NetPolicy::Isolated] {
        let project = PathBuf::from("/home/u/proj");
        let command = vec!["true".into()];
        let cage = SandboxSpec::new(project.clone(), Vec::new(), Vec::new(), posture, command)
            .expect("a valid spec");
        let engine = TaskEngine::from_cage(
            Path::new("/nonexistent/bwrap"),
            &cage,
            &crate::store::Layout::under(data.path()),
            &project,
            &project,
            Vec::new(),
            super::super::cgroup::Limits::default(),
            "test",
            None,
            CageForwarder {
                socat: PathBuf::from("/nonexistent/socat"),
                shell: PathBuf::from("/nonexistent/bash"),
            },
            crate::sandbox::redact::MIN_LEN_DEFAULT,
        );
        for task in [&networked, &bare] {
            let nothing = Invocation {
                number: 1,
                proxy_binds: &[],
                tcp: &Default::default(),
                output: None,
            };
            let spec = engine
                .build_spec(vec![OsString::from("cat")], &[], task, &nothing)
                .expect("the spec");
            let argv = super::super::argv::to_argv(&spec);
            let own = argv.iter().any(|arg| arg == "--unshare-net");
            assert!(own, "{posture:?}, {:?}: {argv:?}", task.network);
        }
    }
}

/// The engine's own environment holds what the configuration wrote to a name a task inherits, so a
/// `PATH` that starts in the project decides which program a task's `cmd` names.
#[test]
fn a_task_inherits_the_path_the_configuration_wrote() {
    let written = "/home/u/proj/bin:/nix/store/base/bin";
    let cage = SandboxSpec::new(
        PathBuf::from("/home/u/proj"),
        Vec::new(),
        vec![
            ("PATH".into(), written.into()),
            ("EDITOR".into(), "vi".into()),
        ],
        NetPolicy::Isolated,
        vec!["true".into()],
    )
    .expect("a valid spec");
    let engine = TaskEngine::from_cage(
        Path::new("/nonexistent/bwrap"),
        &cage,
        &crate::store::Layout::under(Path::new("/data")),
        Path::new("/home/u/proj"),
        Path::new("/home/u/proj"),
        Vec::new(),
        super::super::cgroup::Limits::default(),
        "test",
        None,
        CageForwarder {
            socat: PathBuf::from("/nonexistent/socat"),
            shell: PathBuf::from("/nonexistent/bash"),
        },
        crate::sandbox::redact::MIN_LEN_DEFAULT,
    );
    assert_eq!(engine.base_env, [("PATH".to_string(), written.to_string())]);
}

/// The guide names the reserved variables a task takes from the agent's cage, each of them and no
/// other: what a reader weighs before writing one beside a task.
#[test]
fn the_guide_names_the_reserved_variables_a_task_inherits() {
    let page =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("docs-site/docs/guide/configuration/env.md");
    let page = std::fs::read_to_string(page).expect("the page is readable");
    let (_, rest) = page
        .split_once("cage takes a few of them from it: ")
        .expect("the page says which a task inherits");
    let (listed, _) = rest.split_once(". ").expect("the list ends its sentence");
    let named: BTreeSet<&str> = listed.split('`').skip(1).step_by(2).collect();
    let inherited: BTreeSet<&str> = KEPT_ENV
        .iter()
        .copied()
        .filter(|name| crate::config::is_reserved_env_key(name))
        .collect();
    assert_eq!(named, inherited);
}

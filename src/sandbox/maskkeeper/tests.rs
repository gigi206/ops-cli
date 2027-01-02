use super::*;
use crate::testutil::TmpDir;

fn mask(path: impl Into<PathBuf>, keeps: Keeps) -> KeptMask {
    KeptMask {
        path: path.into(),
        keeps,
    }
}

/// What the keeper is handed reads back as it was given, whatever a path holds: a line break and a
/// byte that is no text are both a file name's to have.
#[test]
fn the_order_reads_back_as_it_was_given() {
    let odd = PathBuf::from(OsString::from_vec(b"/p/a\nb \xff".to_vec()));
    let masks = vec![
        mask("/p/.git", Keeps::Held),
        mask("/p/.git/config", Keeps::ReadOnly),
        mask(odd, Keeps::Denied),
        mask("/p/run/pg.sock", Keeps::Fenced),
    ];
    let mut text = order(42, Path::new("/p"), &masks);
    // The supervisor keeps its end open, so what follows the order is never waited for.
    text.extend(b"more");
    assert_eq!(
        read_order(&mut text.as_slice()).unwrap(),
        Some(Order {
            launched: 42,
            project: "/p".into(),
            masks,
        })
    );
}

/// A supervisor that ends before it has a cage closes its end with no order given, whole or not,
/// and that is no failure of the keeper's. An order it cannot read is one.
#[test]
fn an_order_that_never_came_is_told_from_one_that_cannot_be_read() {
    for cut in [&b""[..], b"42", b"42\0/p\0", b"42\0/p\0r/p/a\0"] {
        assert_eq!(read_order(&mut &*cut).unwrap(), None, "{cut:?}");
    }
    for bad in [&b"x\0/p\0\0"[..], b"42\0/p\0?/p/a\0\0"] {
        assert!(read_order(&mut &*bad).is_err(), "{bad:?}");
    }
}

/// The supervisor counts each time a mask was put back, and forgets that one could not be once it
/// was.
#[test]
fn what_the_keeper_says_is_added_up() {
    let told = listen(
        &b"joined\nback 1\nback 1\nleft 2 it is a directory now\nleft 3 Permission denied\nback 3\n\
           left 4 Permission denied\nthere 4\nunwatched no watch left\nsomething else\nstopped it takes Linux 5.12 or later\n"[..],
    );
    assert_eq!(
        told,
        Told {
            stopped: Some("it takes Linux 5.12 or later".into()),
            joined: true,
            unwatched: Some("no watch left".into()),
            back: BTreeMap::from([(1, 2), (3, 1)]),
            left: BTreeMap::from([(2, "it is a directory now".into())]),
        }
    );
}

/// Every name in one read is found, its padding taken off, and an event without a name is kept as
/// an empty one, which wakes the keeper: it is how the kernel says that it dropped some.
#[test]
fn the_names_of_an_inotify_read_are_taken_apart() {
    let event = |name: &[u8]| {
        let mut out = vec![0u8; 12];
        out.extend((name.len() as u32).to_ne_bytes());
        out.extend(name);
        out
    };
    let read = [
        event(b"config\0\0\0\0\0\0\0\0\0\0"),
        event(b""),
        event(b"HEAD.lock\0\0\0\0\0\0\0"),
    ]
    .concat();
    let names: Vec<_> = event_names(&read);
    assert_eq!(names, ["config", "", "HEAD.lock"].map(OsStr::new));
    assert!(event_names(&read[..10]).is_empty(), "a cut event is none");
}

/// A line is new when its section did not hold it: the same setting under another section is, one
/// that moved is not, and what git rewrites around the settings is not either.
#[test]
fn the_lines_a_session_added_are_told_with_their_section() {
    let before = b"[core]\n\tbare = false\n[remote \"a\"]\n\turl = x\n";
    let now = b"[remote \"a\"]\n\turl = x\n\n[core]\n\tbare = false\n\tfsmonitor = ./run\n\
                \tfsmonitor = ./other\n[remote \"a\"]\n\tbare = false\n";
    assert_eq!(
        Added::between(before, now),
        added(3, &["[core] fsmonitor", "[remote \"a\"] bare"])
    );
    assert_eq!(Added::between(now, before), Added::default());
    assert_eq!(Added::default().told(), "");
}

/// A value is never repeated, whatever a line looks like: a session's messages reach a log, and a
/// protected file may hold a credential. A line that sets no key is counted.
#[test]
fn what_a_file_gained_is_told_without_its_values() {
    let gained = |line: &str| Added::between(b"[core]\n", format!("[core]\n{line}\n").as_bytes());
    for (line, key) in [
        ("url = https://user:s3cret@host/", "[core] url"),
        ("export-TOKEN.a_b=s3cret", "[core] export-TOKEN.a_b"),
        (
            "[a \"b ] \\\" ]\"]pager = s3cret",
            "[a \"b ] \\\" ]\"] pager",
        ),
        ("[[bin]] name = s3cret ]", "[[bin]] name"),
        (
            "[url \"https://u:s3cret@host/\"] insteadOf = x",
            "[url insteadOf",
        ),
    ] {
        let gained = gained(line);
        assert_eq!(gained, added(1, &[key]), "{line}");
        assert!(!gained.told().contains("s3cret"), "{line}");
    }
    for line in [
        "s3cret",
        "s3cret==",
        "s3cret =",
        "https://host/?t=s3cret",
        "s3cret \x1b[2J = x",
        "[s3cret]",
        "[s3cret",
    ] {
        let gained = gained(line);
        assert_eq!(gained, added(1, &[]), "{line}");
        assert_eq!(
            gained.told(),
            ". It has a line it did not have at launch",
            "{line}"
        );
    }
    let many: String = (0..9).map(|n| format!("k{n} = v\n")).collect();
    assert_eq!(
        Added::between(b"", many.as_bytes()).told(),
        ". It has 9 lines it did not have at launch, setting `k0`, `k1`, `k2`, `k3`, `k4`, `k5` \
         and 3 more"
    );
}

fn added(lines: usize, keys: &[&str]) -> Added {
    Added {
        lines,
        keys: keys.iter().map(|key| key.to_string()).collect(),
    }
}

/// The end of a session names each file whose mask came off, says what a program could have done
/// with it meanwhile, and what the file holds that it did not. One that holds what it held at
/// launch is passed over, whoever wrote it, and so are one that holds what the project's trust
/// approves and a directory held in place. An approval says nothing of who read a denied file.
#[test]
fn the_end_of_a_session_names_the_files_whose_mask_came_off() {
    let dir = TmpDir::new();
    let at = |name: &str, holds: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, holds).unwrap();
        path
    };
    let masks = [
        mask(dir.path(), Keeps::Held),
        mask(at("config", "[core]\n\tpager = ./run\n"), Keeps::ReadOnly),
        mask(at("same", "as before\n"), Keeps::ReadOnly),
        mask(at("key", "secret\n"), Keeps::Denied),
        mask(at("gone", "x"), Keeps::Denied),
        mask(at("untouched", "x"), Keeps::ReadOnly),
        mask(at("approved", "x"), Keeps::ReadOnly),
    ];
    let approved = [dir.path().join("approved"), dir.path().join("key")];
    let before = BTreeMap::from([(1, b"[core]\n".to_vec()), (2, b"as before\n".to_vec())]);
    let told = Told {
        back: BTreeMap::from([(0, 1), (1, 1), (2, 5), (3, 3), (4, 1), (6, 1)]),
        left: BTreeMap::from([(4, "a symbolic link leads to it now".into())]),
        ..Told::default()
    };
    let said = findings(&masks, &before, &BTreeMap::new(), &approved, &told);
    let [config, key, gone] = said.as_slice() else {
        panic!("three files have something to be said: {said:#?}");
    };
    for (finding, holds) in [
        (
            config,
            &[
                "/config`",
                "written",
                "a line it did not have at launch, setting `[core] pager`",
            ][..],
        ),
        (key, &["/key`", "3 times", "read it"][..]),
        (
            gone,
            &["/gone`", "could not put the mask back", "symbolic"][..],
        ),
    ] {
        for what in holds {
            assert!(finding.contains(what), "`{what}` is not in: {finding}");
        }
    }
    assert!(
        !key.contains("secret"),
        "a denied file's content is not shown"
    );
}

/// A broker's socket that came off is told as a socket is: of what the cage could have reached, not
/// of what it holds. A keeper that did not look after one says so, with the masks or without.
#[test]
fn the_end_of_a_session_names_the_sockets_whose_broker_came_off() {
    let masks = [
        mask("/p/one", Keeps::Fenced),
        mask("/p/two", Keeps::Fenced),
        mask("/p/three", Keeps::Fenced),
        mask("/p/four", Keeps::Fenced),
    ];
    let none = BTreeMap::new();
    let said =
        |masks: &[KeptMask], told: &Told| findings(masks, &none, &BTreeMap::new(), &[], told);
    let told = Told {
        back: BTreeMap::from([(0, 1), (1, 3), (2, 1)]),
        left: BTreeMap::from([(2, "Not a directory".into())]),
        ..Told::default()
    };
    let told = said(&masks, &told);
    let [one, two, three] = told.as_slice() else {
        panic!("three of the four came off: {told:#?}");
    };
    for (finding, holds) in [
        (
            one,
            [
                "`/p/one` was replaced on the host during",
                "until sbx puts it back",
            ],
        ),
        (
            two,
            [
                "`/p/two` was replaced on the host 3 times",
                "until sbx puts it back",
            ],
        ),
        (
            three,
            ["could not put that back (Not a directory)", "from then on"],
        ),
    ] {
        for what in holds.into_iter().chain(["reached your own socket"]) {
            assert!(finding.contains(what), "`{what}` is not in: {finding}");
        }
    }

    let both = [mask("/p/a", Keeps::Denied), mask("/p/one", Keeps::Fenced)];
    let lost = Told {
        stopped: Some("it takes Linux 5.12 or later".into()),
        unwatched: Some("no watch left".into()),
        ..Told::default()
    };
    for (masks, of) in [
        (&both[..1], "around the masks of `[fs]` during"),
        (&both[1..], "around the sockets of its brokers during"),
        (
            &both[..],
            "around the masks of `[fs]` and the sockets of its brokers during",
        ),
    ] {
        let said = said(masks, &lost);
        let of_the_same = of.trim_start_matches("around ");
        assert!(
            said.len() == 2 && said[0].contains(of_the_same) && said[1].contains(of),
            "{of}: {said:#?}"
        );
    }
}

/// Where a disk finds a file under its name in another case too, the cage writes a read-only one
/// with its mask in place, which no keeper sees: each that no longer holds what it held at launch is
/// named, with what it was given, and so is one there was no comparing, and one of which it could
/// not be told whether the disk does. One that holds the same, one a rule saved from the host wrote,
/// and a changed one elsewhere say nothing.
#[test]
fn a_file_written_around_its_mask_is_named_at_the_end() {
    let dir = TmpDir::new();
    let at = |name: &str| dir.path().join(name);
    let names = [
        "config",
        "same",
        "saved",
        "hooks",
        "elsewhere",
        "gone",
        "unsure",
    ];
    let masks: Vec<KeptMask> = names.map(|name| mask(at(name), Keeps::ReadOnly)).into();
    std::fs::create_dir(at("hooks")).unwrap();
    for name in ["config", "same", "saved", "elsewhere", "gone", "unsure"] {
        std::fs::write(at(name), "[core]\n\tbare = false\n").unwrap();
    }
    let before: BTreeMap<usize, Vec<u8>> = (0..masks.len())
        .filter_map(|n| Some((n, small_file(&masks[n].path)?)))
        .collect();
    for name in ["config", "saved", "elsewhere", "unsure"] {
        std::fs::write(at(name), "[core]\n\tbare = false\n\thooksPath = x\n").unwrap();
    }
    std::fs::remove_file(at("gone")).unwrap();
    let respelled = [0, 1, 2, 3, 5]
        .map(|n| (n, Spelled::Also("/OTHER".into())))
        .into_iter()
        .chain([(6, Spelled::Unsure)])
        .collect();
    // The keeper laid one of them again, as it does when the cage replaced it around its mask: the
    // host had no hand in it, and it is told once.
    let told = Told {
        joined: true,
        back: BTreeMap::from([(0, 1), (1, 2)]),
        ..Told::default()
    };
    let said = findings(&masks, &before, &respelled, &[at("saved")], &told);
    let [config, hooks, gone, unsure] = said.as_slice() else {
        panic!("four to tell of: {said:#?}");
    };
    for (finding, holds) in [
        (
            config,
            &["/config` changed", "`[core] hooksPath`", "another case"][..],
        ),
        (
            hooks,
            &["/hooks` may have changed", "could not compare"][..],
        ),
        (gone, &["/gone` changed", "this disk finds it"][..]),
        (
            unsure,
            &["/unsure` changed", "could not tell whether this disk"][..],
        ),
    ] {
        for what in holds {
            assert!(finding.contains(what), "`{what}` is not in: {finding}");
        }
        assert!(!finding.contains("replaced on the host"), "{finding}");
    }
}

/// What a file holds at the end of the session is asked of the disk again: the kernel keeps what it
/// knew of the file under the name its mask is on, while the cage wrote it under the other.
#[test]
fn a_file_written_around_its_mask_is_read_as_it_is_at_the_end() {
    let tmp = TmpDir::new();
    if let Err(why) = crate::testutil::alone_with_mounts(
        concat!(module_path!(), "::read_at_the_end_on_a_shared_disk"),
        tmp.path(),
        "a file on a shared disk",
    ) {
        skip_incapable!("skipping: {why}");
    }
}

/// The body [`a_file_written_around_its_mask_is_read_as_it_is_at_the_end`] runs alone, with mounts
/// of its own to make; anywhere else it does nothing.
#[test]
#[ignore = "run alone, in a user and mount namespace of the test that runs it"]
fn read_at_the_end_on_a_shared_disk() {
    use crate::testdisk::{Numbers, none_here, shared};
    crate::testutil::when_run_alone(|dir| {
        let root = match shared(Path::new(dir), Numbers::PerSpelling)? {
            Ok(root) => root,
            Err(why) => return none_here(&why),
        };
        let path = root.join("grows");
        // What the kernel knows of the file from here, for a second.
        let held = vec![b'x'; path.symlink_metadata()?.len() as usize];
        let keeper = MaskKeeper {
            masks: vec![mask(path, Keeps::ReadOnly)],
            project: root,
            before: BTreeMap::from([(0, held)]),
            respelled: BTreeMap::from([(0, Spelled::Unsure)]),
            running: Err("none".into()),
        };
        let said = keeper.findings();
        if !said
            .iter()
            .any(|f| f.contains("changed during the session"))
        {
            let _ = crate::testutil::written(&format!("{said:?}\n"));
            return Err(io::Error::other("not named"));
        }
        Ok(())
    });
}

/// Which read-only paths are written around their mask is asked of the disk, a directory held above
/// one included, and of no path the cage may not read: the launch refuses over those. One of which
/// it could not be told is among them.
#[test]
fn the_files_written_around_their_mask_are_those_the_disk_finds_twice() {
    let masks = [
        mask("/p/.git", Keeps::Held),
        mask("/p/.git/config", Keeps::ReadOnly),
        mask("/p/sub", Keeps::Held),
        mask("/p/sub/.git", Keeps::ReadOnly),
        mask("/p/kept", Keeps::ReadOnly),
        mask("/p/unsure", Keeps::ReadOnly),
        mask("/p/key", Keeps::Denied),
    ];
    let twice = |path: &str| (path.into(), Spelled::Also(path.to_uppercase().into()));
    let found = respelled(&masks, |asked| {
        assert_eq!(asked.len(), masks.len(), "each path is asked about");
        Spellings::told([
            ("/p/.git".into(), Spelled::Once),
            twice("/p/.git/config"),
            twice("/p/sub"),
            ("/p/sub/.git".into(), Spelled::Once),
            ("/p/kept".into(), Spelled::Once),
            ("/p/unsure".into(), Spelled::Unsure),
            twice("/p/key"),
        ])
    });
    let also = |path: &str| Spelled::Also(path.into());
    assert_eq!(
        found,
        BTreeMap::from([
            (1, also("/P/.GIT/CONFIG")),
            (3, also("/P/SUB/.git")),
            (5, Spelled::Unsure),
        ])
    );
}

/// A session whose masks nothing looked after says so, since a file replaced during it stayed
/// open. One whose cage ended before the keeper reached it says nothing.
#[test]
fn a_session_without_its_keeper_says_so() {
    let masks = [mask("/p/a", Keeps::Denied)];
    let none = BTreeMap::new();
    assert!(findings(&masks, &none, &BTreeMap::new(), &[], &Told::default()).is_empty());
    let told = Told {
        stopped: Some("it takes Linux 5.12 or later".into()),
        ..Told::default()
    };
    let said = findings(&masks, &none, &BTreeMap::new(), &[], &told);
    assert!(
        said.len() == 1 && said[0].contains("Linux 5.12") && said[0].contains("open to the cage"),
        "{said:?}"
    );
}

/// A keeper still looking for the cage when the session ends kept nothing, and the end says so. One
/// that joined it, one whose cage ran for less time than finding it may take, and one that was
/// never given a cage say nothing. One that ended before the cage kept nothing from then on, though
/// it had joined it, and the end says that.
#[test]
fn a_keeper_that_never_found_the_cage_says_so() {
    let ended = |followed: Option<Duration>, says: &'static str, early: bool| {
        // A process that is still there at the end, as a keeper that is looking is.
        let mut child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        if early {
            child.kill().unwrap();
            // Seen to have ended, and left for `end` to reap.
            let ended = crate::session::open_pidfd(child.id()).expect("a pidfd of the child");
            assert!(crate::session::wait_for_exit(
                ended,
                Duration::from_secs(10)
            ));
        }
        let running = Running {
            order: child.stdin.take(),
            child,
            followed: followed.map(|ago| Instant::now().checked_sub(ago).unwrap()),
            told: Some(std::thread::spawn(move || listen(says.as_bytes()))),
        };
        let keeper = MaskKeeper {
            masks: vec![mask("/p/a", Keeps::Denied)],
            project: "/p".into(),
            before: BTreeMap::new(),
            respelled: BTreeMap::new(),
            running: Ok(running),
        };
        keeper.findings()
    };
    let long = Some(LOOK_CLOSELY + Duration::from_secs(1));
    let said = ended(long, "joined\n", true);
    assert!(
        said.len() == 1
            && said[0].contains("the process that does it ended before the cage")
            && said[0].contains("open to the cage"),
        "{said:?}"
    );
    let said = ended(long, "", false);
    assert!(
        said.len() == 1 && said[0].contains(NOT_FOUND) && said[0].contains("open to the cage"),
        "{said:?}"
    );
    for (followed, says) in [(long, "joined\n"), (Some(Duration::ZERO), ""), (None, "")] {
        let said = ended(followed, says, false);
        assert!(said.is_empty(), "{followed:?} {says:?}: {said:?}");
    }
}

/// A directory above a mask that cannot be watched has the keeper look at an interval, and say why
/// once: no mount changes when a file that was removed is made again, so nothing else would wake
/// it. A directory that is not there is no such case, and one that can be watched again ends it.
#[test]
fn a_directory_that_cannot_be_watched_is_looked_at_all_the_same() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TmpDir::new();
    let root = dir.path().canonicalize().unwrap();
    let closed = root.join("closed");
    std::fs::create_dir(&closed).unwrap();
    let mode = |bits| {
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(bits)).unwrap();
    };
    // Entered and not read: its names are looked at, and the kernel refuses to watch it.
    mode(0o300);
    if std::fs::read_dir(&closed).is_ok() {
        mode(0o700);
        skip_incapable!("skipping an unwatched directory: this user reads any directory");
        return;
    }
    let kept = |of: &Path| {
        let mounts = File::open("/proc/self/ns/mnt").unwrap();
        let masks = vec![mask(of, Keeps::ReadOnly)];
        let mut kept = Kept::new(masks, mounts, root.clone()).unwrap();
        // Only what is below the fixture: a directory of the host's above it may be closed too.
        kept.above.retain(|above| above.starts_with(&root));
        kept
    };
    let mut absent = kept(&root.join("absent/a"));
    assert_eq!(absent.watch(), None, "nothing there to watch");

    let mut kept = kept(&closed.join("a"));
    let why = kept.watch();
    assert!(
        why.as_deref()
            .is_some_and(|why| why.contains("Permission denied")),
        "{why:?}"
    );
    assert_eq!(kept.watch(), None, "said once");

    let (input, supervisor) = io::pipe().unwrap();
    let changes = io::pipe().unwrap();
    let (done, woken) = std::sync::mpsc::channel();
    let since = Instant::now();
    let waiting = std::thread::spawn(move || {
        let _ = done.send(kept.wait(&input, &changes.0).unwrap());
        kept
    });
    // Another name in a directory that is watched brings the look no closer.
    std::fs::write(root.join("other"), "").unwrap();
    let woke = woken.recv_timeout(Duration::from_secs(10));
    drop(supervisor);
    let mut kept = waiting.join().unwrap();
    assert_eq!(woke, Ok(true), "the wait ends by itself");
    assert!(since.elapsed() >= LOOK_UNWATCHED, "at the interval");

    mode(0o700);
    assert_eq!(kept.watch(), None);
    assert_eq!(kept.unwatched, None, "watched again");

    let told = Told {
        joined: true,
        unwatched: why,
        ..Told::default()
    };
    let said = findings(&kept.masks, &BTreeMap::new(), &BTreeMap::new(), &[], &told);
    assert!(
        said.len() == 1 && said[0].contains("Permission denied") && said[0].contains("200 ms"),
        "{said:?}"
    );
}

/// The names a cage makes are read a buffer at a time: one that leads to a mask is told without the
/// ones queued behind it being read first, and those are still there for the next read.
#[test]
fn a_name_that_leads_to_a_mask_does_not_wait_for_the_ones_behind_it() {
    let dir = TmpDir::new();
    let root = dir.path().canonicalize().unwrap();
    let masked = root.join("masked");
    let mounts = File::open("/proc/self/ns/mnt").unwrap();
    let masks = vec![mask(&masked, Keeps::ReadOnly)];
    let mut kept = Kept::new(masks, mounts, root.clone()).unwrap();
    kept.above.retain(|above| *above == root);
    assert_eq!(kept.watch(), None, "calibration: the directory is watched");
    std::fs::write(&masked, "").unwrap();
    // More than one read takes, each event being at least its sixteen bytes and a name.
    for other in 0..1024 {
        std::fs::write(root.join(format!("other-{other}")), "").unwrap();
    }
    std::fs::remove_file(&masked).unwrap();
    std::fs::write(&masked, "").unwrap();
    let inotify = kept.inotify.as_ref().unwrap();
    assert!(kept.appeared(inotify), "the first name leads to the mask");
    let told = (0..1024).filter(|_| kept.appeared(inotify)).count();
    assert_eq!(told, 1, "the last one is left to a later read");
}

/// The masks a launch lays are told to the keeper for what they do, which the two ends of a bind
/// say: the tree's own path for one that restates it, the decoy's for one that covers it.
#[test]
fn a_launchs_binds_are_kept_for_what_they_do() {
    use crate::sandbox::binds::ExtraBind;
    let bind = |src: &str, dest: &str, writable| ExtraBind {
        src: src.into(),
        dest: dest.into(),
        writable,
    };
    assert_eq!(
        crate::sandbox::fsmask::kept(&[
            bind("/p/.git", "/p/.git", true),
            bind("/p/.git/config", "/p/.git/config", false),
            bind("/data/fs/mask-1/file", "/p/.env", false),
        ]),
        [
            mask("/p/.git", Keeps::Held),
            mask("/p/.git/config", Keeps::ReadOnly),
            mask("/p/.env", Keeps::Denied),
        ]
    );
}

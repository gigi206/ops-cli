use super::*;
use crate::sandbox::binds::LOADER_DEST;

/// The directory and the file name of [`LOADER_DEST`], as an image's tree holds them.
fn loader() -> (&'static str, &'static str) {
    LOADER_DEST
        .trim_start_matches('/')
        .split_once('/')
        .expect("the loader sits in a directory of the root")
}

fn layout_under(dir: &Path) -> Layout {
    Layout::under(dir)
}

#[test]
fn a_digest_names_a_directory_nothing_has_to_quote() {
    let layout = layout_under(Path::new("/data/sbx"));
    let dir = image_dir(
        &layout,
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(
        dir,
        Path::new(
            "/data/sbx/distro/sha256-0000000000000000000000000000000000000000000000000000000000000000"
        )
    );
    // One component, so the digest cannot be read as a path of its own.
    assert_eq!(dir.components().count(), 5);
}

#[test]
fn a_lock_answers_for_the_image_that_wrote_it_and_no_other() {
    let tmp = crate::testutil::TmpDir::new();
    let lock = tmp.join("distro.lock");
    let digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    crate::store::write_lock(&lock, "oci:docker.io/library/debian:10", digest).unwrap();

    assert_eq!(
        locked_key(&lock, "oci:docker.io/library/debian:10")
            .unwrap()
            .as_deref(),
        Some(digest)
    );
    // A lock left by another image is not this one's pin, however recent it is.
    assert_eq!(
        locked_key(&lock, "oci:docker.io/library/debian:11").unwrap(),
        None
    );
    // And no lock at all is not a pin either.
    assert_eq!(
        locked_key(&tmp.join("absent.lock"), "oci:x/y:z").unwrap(),
        None
    );
}

#[test]
fn a_lock_holding_something_that_is_not_a_digest_is_not_read_as_one() {
    // The value goes on to name a directory, so it is held to the grammar rather than trusted for
    // having been written by sbx: a lock is a file on disk like any other.
    let tmp = crate::testutil::TmpDir::new();
    let locator = "oci:docker.io/library/debian:10";
    for bad in [
        "../../etc",
        "sha256:short",
        "sha512:1111111111111111111111111111111111111111111111111111111111111111",
        "",
    ] {
        let lock = tmp.join("distro.lock");
        crate::store::write_lock(&lock, locator, bad).unwrap();
        assert_eq!(
            locked_key(&lock, locator).unwrap(),
            None,
            "`{bad}` must not be read as a digest"
        );
    }
}

#[test]
fn an_image_missing_what_a_userland_supplies_is_refused_by_name() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(rootfs.join("bin")).unwrap();
    std::os::unix::fs::symlink("busybox", rootfs.join("bin/sh")).unwrap();

    let err = check_supplied(&rootfs, "oci:docker.io/library/alpine:3.22")
        .expect_err("an image without bash or a loader cannot host a cage");
    let message = err.to_string();
    // Every missing path, not the first: a user fixing them one launch at a time learns the list
    // one entry at a time. Read off the list a distribution has to supply, so a path added to it
    // is held to the same rule.
    for path in crate::sandbox::binds::DISTRO_SUPPLIED {
        if *path == "/bin/sh" {
            continue;
        }
        assert!(
            message.contains(path),
            "`{path}` is not named in `{message}`"
        );
    }
    assert!(
        !message.contains("/bin/sh,"),
        "the one path it does carry is not named: {message}"
    );
}

/// Put at `rootfs` the paths a distribution has to supply, each a link to nothing.
fn supply_dangling(rootfs: &Path) {
    for dir in ["bin", "usr/bin", loader().0, "etc"] {
        std::fs::create_dir_all(rootfs.join(dir)).unwrap();
    }
    for (link, target) in [
        ("bin/sh", "dash"),
        ("bin/bash", "/nowhere/bash"),
        ("usr/bin/env", "/nowhere/env"),
        ("usr/bin/ldd", "/nowhere/ldd"),
        (LOADER_DEST.trim_start_matches('/'), "/nowhere/ld"),
        ("etc/localtime", "/usr/share/zoneinfo/Etc/UTC"),
    ] {
        std::os::unix::fs::symlink(target, rootfs.join(link)).unwrap();
    }
}

#[test]
fn a_dangling_symlink_counts_as_supplied() {
    // What an image puts at one of these paths is the image's business: Debian's `/etc/localtime`
    // is a link, and a link whose target only appears under a later mount is not a missing file.
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    supply_dangling(&rootfs);
    check_supplied(&rootfs, "oci:example.com/x/y:1").expect("every path is carried");
}

/// A tree that is already there is given the mountpoints it lacks by the launch that finds it, a
/// link in the place of one replaced, and is not unpacked again.
#[test]
fn a_tree_already_unpacked_is_given_the_mountpoints_it_lacks() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let digest = format!("sha256:{}", "a".repeat(64));
    let rootfs = image_dir(&layout, &digest).join("rootfs");
    supply_dangling(&rootfs);
    std::fs::create_dir_all(rootfs.join("run/lock")).unwrap();
    std::fs::create_dir_all(rootfs.join("var/lib/dbus")).unwrap();
    let machine_id = rootfs.join("var/lib/dbus/machine-id");
    std::os::unix::fs::symlink("/etc/machine-id", &machine_id).unwrap();

    // One that is not there is not begun: a launch unpacks it whole.
    let absent = image_dir(&layout, "sha256:absent");
    assert!(!already_unpacked(&layout, &absent.join("rootfs")).unwrap());
    assert!(!absent.exists());

    let locator = format!("oci:registry.example.test/base@{digest}");
    let lock = tmp.join("distro.lock");
    let found = provision(
        &layout,
        Path::new("bwrap"),
        &locator,
        &lock,
        "proj0001",
        &|| Ok(None),
        None,
    )
    .expect("the tree is there, and nothing is fetched");
    assert_eq!(found, rootfs);
    let holder = image_dir(&layout, &digest).join(ROOTS_DIR).join("proj0001");
    assert!(holder.is_file(), "the launch holds the tree it found");
    assert_eq!(
        crate::store::read_lock_lines(&lock).unwrap(),
        Some((locator, Some(digest))),
        "and pins it"
    );
    for (path, kind) in crate::sandbox::binds::DISTRO_MOUNTPOINTS {
        let meta = std::fs::symlink_metadata(rootfs.join(path.trim_start_matches('/')))
            .unwrap_or_else(|e| panic!("`{path}` is not in the tree: {e}"));
        let as_listed = match kind {
            crate::sandbox::binds::Mountpoint::Dir => meta.is_dir(),
            crate::sandbox::binds::Mountpoint::File => meta.is_file(),
        };
        assert!(as_listed, "`{path}` is not the mountpoint it is listed as");
    }
}

/// The registry's credential is resolved when the registry has to be asked, and at no other launch:
/// one on an image already unpacked stands without it, and one that has to fetch stops on it rather
/// than asking as nobody.
#[test]
fn the_registry_credential_is_resolved_only_to_ask_the_registry() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let asked = std::cell::Cell::new(0);
    let unset = || {
        asked.set(asked.get() + 1);
        Err(io::Error::other("the variable is not set"))
    };
    let launch = |locator: &str, lock: &str| {
        let lock = tmp.join(lock);
        provision(
            &layout,
            Path::new("bwrap"),
            locator,
            &lock,
            "proj0001",
            &unset,
            None,
        )
    };
    let there = format!("sha256:{}", "a".repeat(64));
    supply_dangling(&image_dir(&layout, &there).join("rootfs"));

    let pinned = format!("oci:registry.example.test/base@{there}");
    launch(&pinned, "pinned.lock").expect("a digest whose tree is unpacked");
    let tag = "oci:registry.example.test/base:1";
    crate::store::write_lock(&tmp.join("tag.lock"), tag, &there).unwrap();
    launch(tag, "tag.lock").expect("a tag the lock pins, whose tree is unpacked");
    assert_eq!(asked.get(), 0);

    let absent = format!("oci:registry.example.test/base@sha256:{}", "b".repeat(64));
    for locator in [tag, &absent] {
        let e = launch(locator, "none.lock").expect_err("the registry has to be asked");
        assert_eq!(e.to_string(), "the variable is not set", "{locator}");
    }
    assert_eq!(asked.get(), 2);
}

/// The manifest of an image is asked for once a provision, whichever way the image is named: what a
/// tag was resolved to is what is unpacked, and not asked for again by its digest. An image
/// unpacked already has nothing to ask for.
#[test]
fn a_provision_reads_the_manifest_of_an_image_once() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let asked = std::cell::RefCell::new(Vec::new());
    let digest = format!("sha256:{}", "a".repeat(64));
    let resolve = |access: &mut registry::Access<'_>, _: &mut _| {
        asked.borrow_mut().push(access.image.locator());
        Ok(registry::Image {
            digest: digest.clone(),
            layers: Vec::new(),
        })
    };
    let launch = |locator: &str| {
        let launched = provision_with(
            &layout,
            Path::new("bwrap"),
            locator,
            &tmp.join("distro.lock"),
            "proj0001",
            &|| Ok(None),
            None,
            &resolve,
        );
        // No layer, so a tree that carries nothing: refused once it is unpacked.
        let said = launched.expect_err("an empty image").to_string();
        assert!(said.contains("does not carry"), "{said}");
        std::mem::take(&mut *asked.borrow_mut())
    };
    let tag = "oci:registry.example.test/base:1";
    let pinned = format!("oci:registry.example.test/base@{digest}");
    std::fs::create_dir_all(layout.distro_dir()).unwrap();
    assert_eq!(launch(tag), [tag]);
    let tree = image_dir(&layout, &digest);
    assert!(tree.is_dir(), "the image was unpacked");
    assert!(launch(&pinned).is_empty(), "its tree is there");
    std::fs::remove_dir_all(&tree).unwrap();
    assert_eq!(launch(&pinned), [pinned.as_str()]);
}

/// A provision that fails once its staging directory is made leaves none: a layer that cannot be
/// fetched is asked for from inside it.
#[test]
fn a_provision_that_fails_leaves_no_staging_behind() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let digest = format!("sha256:{}", "a".repeat(64));
    let locator = format!("oci:127.0.0.1:1/x/y@{digest}");
    let lock = tmp.join("distro.lock");
    let resolve = |_: &mut registry::Access<'_>, _: &mut _| {
        Ok(registry::Image {
            digest: digest.clone(),
            layers: vec![registry::Layer {
                digest: format!("sha256:{}", "b".repeat(64)),
                media_type: String::new(),
                size: 1,
            }],
        })
    };
    let err = provision_with(
        &layout,
        Path::new("bwrap"),
        &locator,
        &lock,
        "proj0001",
        &|| Ok(None),
        None,
        &resolve,
    )
    .expect_err("nothing listens there");
    assert!(
        err.to_string().starts_with("connecting to 127.0.0.1:1"),
        "{err}"
    );
    // Every directory there, whatever its name: a staging is one, and no image landed.
    let left: Vec<_> = std::fs::read_dir(layout.distro_dir())
        .expect("the directory the staging was made in")
        .map(|e| e.expect("an entry of the image store").path())
        .filter(|path| path.is_dir())
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(!lock.exists(), "nothing is pinned");
}

#[test]
fn a_provisioned_image_lands_with_its_lock_and_its_mountpoints() {
    // The whole chain against a real registry: resolve a tag, fetch and apply every layer, add the
    // mountpoints a read-only root cannot be given later, and record the pin.
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(tmp.path());
    let lock = tmp.join("distro.lock");
    let locator = "oci:docker.io/library/debian:10-slim";
    // Under test a layer is unpacked by this process rather than in a cage (see `super::unpack`),
    // so no bubblewrap is started and this one is never looked up.
    let bwrap = Path::new("bwrap");

    // What a removal cut short left at the name the image's tree takes: markers and no root.
    let image = reference::parse(locator).expect("a usable locator");
    let mut fetch_left = registry::FETCH_TIME_PER_IMAGE;
    let mut access = registry::Access::to(&image, None);
    let digest = match registry::resolve(&mut access, &mut fetch_left) {
        Ok(manifest) => manifest.digest,
        Err(e) if super::super::registry::tests::transient(&e) => {
            skip_unreachable!("skipping the provision: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("the tag does not resolve, and not on the network: {e}"),
    };
    let stale = image_dir(&layout, &digest).join(ROOTS_DIR).join("proj0000");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, b"").unwrap();

    // Only the network's failures are skipped: a registry that answered, or a step of `provision`
    // that failed here, is what this test exists to catch.
    let rootfs = match provision(
        &layout,
        bwrap,
        locator,
        &lock,
        "proj0001",
        &|| Ok(None),
        None,
    ) {
        Ok(r) => r,
        Err(e) if super::super::registry::tests::transient(&e) => {
            skip_unreachable!("skipping the provision: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("provisioning failed, and not on the network: {e}"),
    };

    let release = std::fs::read_to_string(rootfs.join("etc/os-release")).expect("os-release");
    assert!(release.contains("ID=debian"), "{release}");

    // The mountpoints the image does not carry, which no launch could add afterwards.
    for (path, kind) in crate::sandbox::binds::DISTRO_MOUNTPOINTS {
        let on_disk = rootfs.join(path.trim_start_matches('/'));
        let meta = on_disk
            .symlink_metadata()
            .unwrap_or_else(|e| panic!("`{path}` is not a mountpoint in the tree: {e}"));
        if *kind == crate::sandbox::binds::Mountpoint::Dir && !meta.file_type().is_symlink() {
            assert!(meta.is_dir(), "`{path}` must be a directory");
        }
    }

    // The pin, and the tree named by it.
    let (source, digest) = crate::store::read_lock_lines(&lock)
        .unwrap()
        .expect("a lock was written");
    assert_eq!(source, locator);
    let digest = digest.expect("the lock records a digest");
    assert!(reference::valid_digest(&digest).is_some(), "{digest}");
    assert_eq!(rootfs, image_dir(&layout, &digest).join("rootfs"));

    // Nothing half-written is left beside it: a partial tree is removed or renamed, never kept.
    // Every entry is read: one that cannot be is a listing that cannot say nothing is left.
    let leftovers: Vec<_> = std::fs::read_dir(layout.distro_dir())
        .expect("the image store is listed")
        .map(|e| {
            e.expect("an entry of the image store")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| n.contains(".partial"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // A second call is a lock read and a `stat`: same tree, and nothing fetched again, or the
    // credential the registry is asked with would have been resolved.
    let again = provision(
        &layout,
        bwrap,
        locator,
        &lock,
        "proj0002",
        &|| Err(io::Error::other("the registry is asked again")),
        None,
    )
    .expect("the second call reuses the tree");
    assert_eq!(again, rootfs);

    // Each launch records its own holder, and a tree already unpacked records it too: the marker is
    // what a reclaim reads to tell a running cage from a lock's next choice.
    let roots = rootfs.parent().unwrap().join(ROOTS_DIR);
    for holder in ["proj0001", "proj0002"] {
        assert!(roots.join(holder).is_file(), "`{holder}` holds the tree");
    }
    assert!(
        !stale.exists(),
        "what was at the tree's name joined the tree"
    );
}

/// A launch reads the lock, provisions (up to an hour unpacking), then pins what it provisioned. An
/// `sbx upgrade` that rolled the image in between has written its newer digest, and a launch that
/// put the older one back would do it without a word, and keep every later launch on it. A lock
/// that no longer reads as it did is left to whoever wrote it.
#[test]
fn a_launch_leaves_a_lock_that_moved_while_it_provisioned() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let lock = tmp.join("distro.lock");
    let locator = "oci:docker.io/library/debian:12";
    let older = format!("sha256:{}", "a".repeat(64));
    let newer = format!("sha256:{}", "b".repeat(64));

    // Nothing pinned before, nothing since: the launch pins what it provisioned.
    assert!(pin_unless_moved(&layout, &lock, locator, &older, &None).unwrap());
    let read = crate::store::read_lock_lines(&lock).unwrap();
    assert_eq!(read, Some((locator.to_string(), Some(older.clone()))));

    // An upgrade rolls the image while the launch provisions what it read.
    crate::store::write_lock(&lock, locator, &newer).unwrap();
    assert!(!pin_unless_moved(&layout, &lock, locator, &older, &read).unwrap());
    assert_eq!(
        crate::store::read_lock_lines(&lock).unwrap(),
        Some((locator.to_string(), Some(newer.clone()))),
        "the newer pin stands"
    );

    // Unmoved since the read: the launch writes what it resolved, a re-pin included.
    let read = crate::store::read_lock_lines(&lock).unwrap();
    let newest = format!("sha256:{}", "c".repeat(64));
    assert!(pin_unless_moved(&layout, &lock, locator, &newest, &read).unwrap());
    assert_eq!(
        crate::store::read_lock_lines(&lock).unwrap(),
        Some((locator.to_string(), Some(newest)))
    );
}

/// The two answers `pin_unless_moved` gives that the race above does not reach. A lock that moved
/// to exactly what this launch provisioned is already its pin, and is neither a race to report nor
/// a write to make. A lock unchanged since the read but naming another image, as after the project
/// switched images, is this launch's to rewrite.
#[test]
fn a_lock_already_on_what_was_provisioned_is_kept_and_one_for_another_image_is_rewritten() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let lock = tmp.join("distro.lock");
    let locator = "oci:docker.io/library/debian:12";
    let older = format!("sha256:{}", "a".repeat(64));
    let newer = format!("sha256:{}", "b".repeat(64));

    crate::store::write_lock(&lock, locator, &older).unwrap();
    let read = crate::store::read_lock_lines(&lock).unwrap();
    // Another writer pins what this launch provisioned meanwhile.
    crate::store::write_lock(&lock, locator, &newer).unwrap();
    let written = std::fs::read(&lock).unwrap();
    assert!(
        pin_unless_moved(&layout, &lock, locator, &newer, &read).unwrap(),
        "the lock already holds this launch's pin"
    );
    assert_eq!(
        std::fs::read(&lock).unwrap(),
        written,
        "and is left as it is"
    );

    // The lock names another image and nothing moved since the read: the launch pins its own.
    crate::store::write_lock(&lock, "oci:docker.io/library/debian:11", &older).unwrap();
    let read = crate::store::read_lock_lines(&lock).unwrap();
    assert!(pin_unless_moved(&layout, &lock, locator, &newer, &read).unwrap());
    assert_eq!(
        crate::store::read_lock_lines(&lock).unwrap(),
        Some((locator.to_string(), Some(newer)))
    );
}

/// A dry run asks the same question a roll asks and reports the same answer, with the lock left
/// as it was. A locator that carries its digest resolves to itself, so this needs no registry.
#[test]
fn a_dry_run_reports_the_new_digest_and_leaves_the_lock() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let lock = tmp.join("distro.lock");
    let old = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let new = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let locator = format!("oci:docker.io/library/debian@{new}");
    crate::store::write_lock(&lock, "oci:docker.io/library/debian:10", old).unwrap();
    let seeded = std::fs::read(&lock).unwrap();

    let dry = refresh(
        &layout,
        &locator,
        &[],
        &lock,
        None,
        crate::sandbox::RollMode::DryRun,
    )
    .unwrap();
    assert_eq!(dry.key, new);
    assert_eq!(dry.previous.as_deref(), Some(old));
    assert_eq!(
        std::fs::read(&lock).unwrap(),
        seeded,
        "a dry run writes nothing"
    );

    let rolled = refresh(
        &layout,
        &locator,
        &[],
        &lock,
        None,
        crate::sandbox::RollMode::Apply,
    )
    .unwrap();
    assert_eq!(rolled, dry, "the roll locks what the dry run reported");
    assert_eq!(locked_key(&lock, &locator).unwrap().as_deref(), Some(new));
}

/// Two `run` lists name two userlands, whatever bytes their commands carry: a command is hashed
/// behind its length, so one holding a NUL does not run into the next. So do two bases under one
/// list, or an image that moved would keep the tree built on the one before it.
#[test]
fn two_run_lists_never_share_a_key() {
    let on = |base: &str, run: &[&str]| {
        derived_key(
            &format!("sha256:{}", base.repeat(64)),
            &run.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        )
    };
    let key = |run: &[&str]| on("1", run);
    assert_ne!(key(&["a"]), on("2", &["a"]), "another base");
    for (one, other) in [
        (&["a\0bc"][..], &["a", "bc"][..]),
        (&["a", "bc"][..], &["ab", "c"][..]),
        (&["a", "\0bc"][..], &["a\0", "bc"][..]),
        (&[""][..], &[][..]),
    ] {
        assert_ne!(key(one), key(other), "{one:?} and {other:?}");
    }
    assert!(
        valid_key(&key(&["a"])),
        "a derived key is one a lock is read back as"
    );
}

/// A key read from a lock names a tree under the store and nothing else: one that climbs out of it
/// through a tree that is really there is not read, and no `base` outside the store is reported.
#[test]
fn a_roll_reads_no_base_outside_the_store() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let hex = "3".repeat(64);
    let planted = format!("sha256:{}", "1".repeat(64));
    std::fs::create_dir_all(layout.distro_dir().join(format!("derived-sha256-{hex}"))).unwrap();
    std::fs::create_dir_all(tmp.join("outside")).unwrap();
    std::fs::write(tmp.join("outside").join(BASE_FILE), &planted).unwrap();
    let lock = tmp.join("distro.lock");
    let escaping = format!("derived:sha256:{hex}/../../../outside");
    crate::store::write_lock(&lock, "oci:x/y:1", &escaping).unwrap();
    assert!(!valid_key(&escaping));

    let new = format!("sha256:{}", "2".repeat(64));
    let rolled = refresh(
        &layout,
        &format!("oci:docker.io/library/debian@{new}"),
        &[],
        &lock,
        None,
        crate::sandbox::RollMode::DryRun,
    )
    .unwrap();
    assert_eq!(rolled.previous.as_deref(), Some(escaping.as_str()));
    assert_eq!(rolled.previous_base, None);
}

/// A derived tree's `base` that is gone means "re-resolve"; one that is there and cannot be read
/// stops a launch naming it, and a roll, which only reports it, leaves it out.
#[test]
fn an_unreadable_base_is_an_error_and_a_missing_one_is_not() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let key = format!("derived:sha256:{}", "4".repeat(64));
    let tree = image_dir(&layout, &key);
    std::fs::create_dir_all(&tree).unwrap();
    let lock = tmp.join("distro.lock");
    let locator = "oci:docker.io/library/debian:12";
    crate::store::write_lock(&lock, locator, &key).unwrap();

    assert_eq!(locked_base(&layout, &lock, locator).unwrap(), None);

    let base = format!("sha256:{}", "5".repeat(64));
    std::fs::write(tree.join(BASE_FILE), &base).unwrap();
    assert_eq!(locked_base(&layout, &lock, locator).unwrap(), Some(base));

    std::fs::remove_file(tree.join(BASE_FILE)).unwrap();
    std::fs::create_dir(tree.join(BASE_FILE)).unwrap();
    let err = locked_base(&layout, &lock, locator).expect_err("a directory is not a base");
    assert!(err.to_string().contains(BASE_FILE), "{err}");

    let new = format!("sha256:{}", "6".repeat(64));
    let rolled = refresh(
        &layout,
        &format!("oci:docker.io/library/debian@{new}"),
        &[],
        &lock,
        None,
        crate::sandbox::RollMode::DryRun,
    )
    .expect("a roll does not fail on what it only reports");
    assert_eq!(rolled.previous_base, None);
}

/// A roll of an image with a `run` list builds nothing, so it leaves the base it resolved beside
/// the key it locks: the launch that follows builds on that base, a second roll names it, and a dry
/// run leaves nothing. What is left speaks for its own key alone.
#[test]
fn a_roll_leaves_the_base_the_next_launch_builds_on() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let lock = tmp.join("distro.lock");
    let run = ["apt-get install -y git".to_string()];
    let image = |hex: &str| {
        let base = format!("sha256:{}", hex.repeat(64));
        (format!("oci:docker.io/library/debian@{base}"), base)
    };
    let roll = |locator: &str, mode| refresh(&layout, locator, &run, &lock, None, mode).unwrap();
    let based = |locator: &str| locked_base(&layout, &lock, locator).unwrap();
    use crate::sandbox::RollMode::{Apply, DryRun};

    let (first, base) = image("1");
    roll(&first, DryRun);
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    let key = roll(&first, Apply).key;
    assert_eq!(key, derived_key(&base, &run));
    assert_eq!(based(&first), Some(base.clone()));

    let (second, moved) = image("2");
    let rolled = roll(&second, Apply);
    assert_eq!(rolled.previous_base, Some(base));
    assert_eq!(based(&second), Some(moved));

    // The first key again, as a launch that ran meanwhile writes it: the base beside it is of
    // another.
    crate::store::write_lock(&lock, &first, &key).unwrap();
    assert_eq!(based(&first), None);
    // One that is no digest names no base.
    crate::store::write_lock(&lock.with_file_name(DISTRO_BASE_LOCK), &key, "sha256:x").unwrap();
    assert_eq!(based(&first), None);
}

/// A launch after a roll takes the base the roll left, and asks no registry what the tag names. So
/// it does when the `run` list was edited in between: the commands make another tree of the same
/// base.
#[test]
fn a_launch_takes_the_base_a_roll_left() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let tag = "oci:registry.example.test/base:1";
    let base = format!("sha256:{}", "1".repeat(64));
    let rolled = ["one".to_string()];
    for (n, run) in [rolled.clone(), ["two".to_string()]].iter().enumerate() {
        // Its two files, as a roll of the tag leaves them.
        let lock = tmp.join(&n.to_string()).join(DISTRO_LOCK);
        let key = derived_key(&base, &rolled);
        crate::store::write_lock(&lock.with_file_name(DISTRO_BASE_LOCK), &key, &base).unwrap();
        crate::store::write_lock(&lock, tag, &key).unwrap();
        let rootfs = image_dir(&layout, &derived_key(&base, run)).join("rootfs");
        supply_dangling(&rootfs);

        let ask = || Err(io::Error::other("the registry was asked"));
        let found = building(&layout, run, |build| {
            provision(&layout, build.bwrap, tag, &lock, "p1", &ask, Some(build))
        });
        assert_eq!(found.expect("no registry is asked"), rootfs);
    }
}

/// `with` given a build of `run` whose programs are nowhere, so nothing of it can be started.
fn building<T>(
    layout: &Layout,
    run: &[String],
    with: impl FnOnce(&crate::sandbox::distro::build::Context<'_>) -> T,
) -> T {
    let nowhere = Path::new("/nonexistent");
    with(&crate::sandbox::distro::build::Context {
        commands: run,
        bwrap: nowhere,
        ca_bundle: nowhere,
        network: &crate::config::NetworkPolicy::Shared,
        layout,
        project_root: nowhere,
        nix_store: nowhere,
        socat: nowhere,
        shell: nowhere,
        limits: &Default::default(),
        slug: "demo-app",
    })
}

/// What a build leaves beside its tree is the base the next launch reads there; a build that fails
/// leaves none.
#[test]
fn a_build_records_the_base_a_launch_reads_back() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let base = format!("sha256:{}", "7".repeat(64));
    let lock = tmp.join(DISTRO_LOCK);
    for (run, built) in [(&[][..], true), (&["true".to_string()][..], false)] {
        let key = derived_key(&base, run);
        let tree = image_dir(&layout, &key);
        std::fs::create_dir_all(tree.join("rootfs")).unwrap();
        let derived = building(&layout, run, |build| derive(&tree, &base, build));
        assert_eq!(derived.is_ok(), built, "{derived:?}");
        let recorded = recorded_base(&layout, &lock, &key).unwrap();
        assert_eq!(recorded, built.then(|| base.clone()));
    }
}

/// The lock a note names and the `base` a refusal names sit under the data directory, which the
/// environment places, so each is written out: a line break in the directory's name would start a
/// line that reads as sbx's own.
#[test]
fn the_lock_and_the_base_a_note_names_are_written_out() {
    let forged = "sbx: note: forged";
    let tmp = crate::testutil::TmpDir::new();
    let data = tmp.join(&format!("o\n{forged}"));
    let layout = layout_under(&data);
    let key = format!("derived:sha256:{}", "4".repeat(64));
    std::fs::create_dir_all(image_dir(&layout, &key).join(BASE_FILE)).unwrap();
    let lock = data.join(DISTRO_LOCK);
    let locator = "oci:docker.io/library/debian:12";
    crate::store::write_lock(&lock, locator, &key).unwrap();
    let refused = locked_base(&layout, &lock, locator)
        .expect_err("a directory is not a base")
        .to_string();
    // Where no tree answers, what a roll left beside the lock does.
    std::fs::remove_dir_all(image_dir(&layout, &key)).unwrap();
    std::fs::create_dir(lock.with_file_name(DISTRO_BASE_LOCK)).unwrap();
    let beside = locked_base(&layout, &lock, locator)
        .expect_err("a directory is not a lock")
        .to_string();

    let mut failed = Vec::new();
    for (shown, phrase) in [
        (
            moved_lock_note(&lock, locator),
            "changed while this launch provisioned",
        ),
        (
            unread_base_note(&lock, &io::Error::other("unreadable")),
            "recorded a tree whose base cannot be read",
        ),
        (refused, "cannot read `"),
        (beside, DISTRO_BASE_LOCK),
    ] {
        if !shown.contains(phrase) || shown.lines().any(|line| line.starts_with(forged)) {
            failed.push(shown);
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A lookup that fails for any reason but absence is not a path the image lacks: a loop is
/// reported as the failure it is, while a parent that is a file is an absent path.
#[test]
fn a_lookup_that_fails_is_not_a_missing_path() {
    let tmp = crate::testutil::TmpDir::new();
    let tree = |name: &str| {
        let rootfs = tmp.join(name).join("rootfs");
        for dir in ["bin", "usr/bin", "etc"] {
            std::fs::create_dir_all(rootfs.join(dir)).unwrap();
        }
        for file in [
            "bin/sh",
            "bin/bash",
            "usr/bin/env",
            "usr/bin/ldd",
            "etc/localtime",
        ] {
            std::fs::write(rootfs.join(file), "").unwrap();
        }
        rootfs
    };

    let (dir, _) = loader();
    let looping = tree("loop");
    std::os::unix::fs::symlink(dir, looping.join(dir)).unwrap();
    let err = check_supplied(&looping, "oci:x/y:1").expect_err("a loop is not an answer");
    let message = err.to_string();
    assert!(
        message.contains(LOADER_DEST) && !message.contains("does not carry"),
        "{message}"
    );

    let file = tree("file");
    std::fs::write(file.join(dir), "").unwrap();
    let err = check_supplied(&file, "oci:x/y:1").expect_err("no loader under a file");
    assert!(err.to_string().contains("does not carry"), "{err}");
}

/// What an image supplies is looked up as the cage will see it: a link in the image reads an
/// absolute target as the image's own path, never the host's. Looked up on the host, an image with
/// no loader would pass through the host's own under `/usr` (on a host that carries one, as most
/// do), and a valid image whose loader directory names `/opt/l64` would be refused on a host
/// without that one.
#[test]
fn an_images_links_are_followed_inside_the_image_not_on_the_host() {
    let tmp = crate::testutil::TmpDir::new();
    let image = |name: &str| {
        let rootfs = tmp.join(name).join("rootfs");
        for dir in ["bin", "usr/bin", "etc"] {
            std::fs::create_dir_all(rootfs.join(dir)).unwrap();
        }
        for file in [
            "bin/sh",
            "bin/bash",
            "usr/bin/env",
            "usr/bin/ldd",
            "etc/localtime",
        ] {
            std::fs::write(rootfs.join(file), "").unwrap();
        }
        rootfs
    };

    let (dir, name) = loader();
    let borrowed = image("borrowed");
    std::os::unix::fs::symlink(format!("/usr/{dir}"), borrowed.join(dir)).unwrap();
    let err =
        check_supplied(&borrowed, "oci:x/y:1").expect_err("the host's loader is not the image's");
    assert!(
        err.to_string()
            .contains(&format!("does not carry {LOADER_DEST}")),
        "{err}"
    );

    let elsewhere = image("elsewhere");
    std::fs::create_dir_all(elsewhere.join("opt/l64")).unwrap();
    std::fs::write(elsewhere.join("opt/l64").join(name), "").unwrap();
    std::os::unix::fs::symlink("/opt/l64", elsewhere.join(dir)).unwrap();
    check_supplied(&elsewhere, "oci:x/y:1").expect("the loader the image's own link names");

    let debian = image("debian");
    let multiarch = format!("lib/{}-linux-gnu", std::env::consts::ARCH);
    std::fs::create_dir_all(debian.join(dir)).unwrap();
    std::fs::create_dir_all(debian.join(&multiarch)).unwrap();
    std::fs::write(debian.join(&multiarch).join(name), "").unwrap();
    std::os::unix::fs::symlink(
        format!("/{multiarch}/{name}"),
        debian.join(LOADER_DEST.trim_start_matches('/')),
    )
    .unwrap();
    check_supplied(&debian, "oci:x/y:1").expect("a loader that is an absolute link in the image");
}

/// A roll writing the image lock while a launch compares and pins cannot land between the two: the
/// launch waits for the roll's writer guard, then reads what the roll wrote and leaves it, rather
/// than putting back the digest it provisioned. Each side opens the guard itself, as two processes
/// would: two opens of one file contend for a `flock` even within one process.
#[test]
fn a_roll_cannot_land_between_a_launchs_comparison_and_its_pin() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let lock = tmp.join("distro.lock");
    let locator = "oci:example.com/x/y:1";
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    crate::store::write_lock(&lock, locator, &digest('a')).unwrap();
    let read = crate::store::read_lock_lines(&lock).unwrap();

    let roll = crate::store::hold_lock_for_write(&layout, &lock, &|_| {}).unwrap();
    let launch = {
        let (layout, lock, key) = (layout.clone(), lock.clone(), digest('c'));
        std::thread::spawn(move || super::pin_unless_moved(&layout, &lock, locator, &key, &read))
    };
    // Long enough for a launch with no guard to have compared and pinned already.
    std::thread::sleep(std::time::Duration::from_millis(300));
    crate::store::write_lock(&lock, locator, &digest('b')).unwrap();
    drop(roll);

    let pinned = launch.join().unwrap().unwrap();
    assert!(!pinned, "the launch sees the roll and does not pin");
    assert_eq!(
        crate::store::read_lock_lines(&lock).unwrap(),
        Some((locator.to_string(), Some(digest('b')))),
        "the roll's digest stands"
    );
}

/// A roll takes the same writer guard for its write, so a launch comparing and pinning holds it
/// back: the roll writes only once the guard is let go. A locator carrying its digest resolves to
/// itself, so this needs no registry.
#[test]
fn a_roll_waits_for_the_writer_guard_before_it_writes() {
    let tmp = crate::testutil::TmpDir::new();
    let layout = layout_under(&tmp.join("data"));
    let lock = tmp.join("distro.lock");
    let old = format!("sha256:{}", "1".repeat(64));
    let new = format!("sha256:{}", "2".repeat(64));
    let locator = format!("oci:docker.io/library/debian@{new}");
    crate::store::write_lock(&lock, "oci:docker.io/library/debian:10", &old).unwrap();
    let seeded = std::fs::read(&lock).unwrap();

    let launch = crate::store::hold_lock_for_write(&layout, &lock, &|_| {}).unwrap();
    let roll = {
        let (lock, locator) = (lock.clone(), locator.clone());
        std::thread::spawn(move || {
            refresh(
                &layout,
                &locator,
                &[],
                &lock,
                None,
                crate::sandbox::RollMode::Apply,
            )
        })
    };
    // Long enough for a roll with no guard to have written already.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        std::fs::read(&lock).unwrap(),
        seeded,
        "the roll waits for the guard"
    );
    drop(launch);
    roll.join().unwrap().unwrap();
    assert_eq!(
        locked_key(&lock, &locator).unwrap().as_deref(),
        Some(new.as_str())
    );
}

/// A launch records its marker again under its store lock, and a tree gone by then is an error
/// naming it, the tree not made again.
#[test]
fn a_launch_holds_the_tree_it_provisioned_or_says_it_is_gone() {
    let tmp = crate::testutil::TmpDir::new();
    let tree = tmp.path().join("sha256-aa");
    let rootfs = tree.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::create_dir_all(tree.join(ROOTS_DIR)).unwrap();
    hold(&rootfs, "proj0001").unwrap();
    assert!(tree.join(ROOTS_DIR).join("proj0001").is_file());

    std::fs::remove_dir_all(&tree).unwrap();
    let gone = hold(&rootfs, "proj0001").unwrap_err();
    assert!(
        gone.to_string().contains(&rootfs.display().to_string()),
        "{gone}"
    );
    assert!(!tree.exists(), "the tree was made again");

    // A root still there whose markers went: gone all the same, and no directory made for them.
    std::fs::create_dir_all(&rootfs).unwrap();
    let gone = hold(&rootfs, "proj0001").unwrap_err();
    assert!(gone.to_string().contains("was removed"), "{gone}");
    assert!(!tree.join(ROOTS_DIR).exists());

    // Markers still there whose root went, as a removal under way leaves them: gone, no marker.
    std::fs::remove_dir_all(&tree).unwrap();
    std::fs::create_dir_all(tree.join(ROOTS_DIR)).unwrap();
    let gone = hold(&rootfs, "proj0001").unwrap_err();
    assert!(gone.to_string().contains("was removed"), "{gone}");
    assert!(!tree.join(ROOTS_DIR).join("proj0001").exists());
}

/// The first marker of a tree makes the directory it goes in, and that one alone: a tree a sweep
/// took since the launch found it is not made again around it.
#[test]
fn the_first_marker_makes_its_directory_and_never_the_tree() {
    let tmp = crate::testutil::TmpDir::new();
    let tree = tmp.path().join("sha256-aa");
    let rootfs = tree.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    for holder in ["proj0001", "proj0002"] {
        hold_first(&rootfs, holder).unwrap();
        assert!(tree.join(ROOTS_DIR).join(holder).is_file(), "{holder}");
    }

    std::fs::remove_dir_all(&tree).unwrap();
    let gone = hold_first(&rootfs, "proj0001").unwrap_err();
    assert!(gone.to_string().contains("was removed"), "{gone}");
    assert!(!tree.exists(), "the tree was made again");

    // What keeps the directory from being made is told as it is.
    std::fs::write(&tree, b"").unwrap();
    let refused = hold_first(&rootfs, "proj0001").unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::NotADirectory, "{refused}");
}

/// A directory of the name an assembled tree takes, holding what `with` writes in it, and the
/// assembled tree beside it.
fn assembled_beside(data: &Path, with: impl Fn(&Path)) -> (PathBuf, PathBuf) {
    let dir = data
        .join("distro")
        .join(format!("sha256-{}", "a".repeat(64)));
    std::fs::create_dir_all(&dir).unwrap();
    with(&dir);
    let partial = staging_beside(&dir);
    std::fs::create_dir_all(partial.join("rootfs/bin")).unwrap();
    std::fs::write(partial.join("rootfs/bin/sh"), b"assembled").unwrap();
    (dir, partial)
}

/// What a removal cut short left at a tree's name, its root gone, gives way to the tree a launch
/// assembled. It refused every launch its name before, each after it had fetched the image again. A
/// tree with its root is another launch's, and is kept.
#[test]
fn an_assembled_tree_takes_its_name_from_what_is_no_tree() {
    let marker = |dir: &Path| {
        std::fs::create_dir(dir.join(ROOTS_DIR)).unwrap();
        std::fs::write(dir.join(ROOTS_DIR).join("proj0001"), b"").unwrap();
    };
    let base = |dir: &Path| std::fs::write(dir.join(BASE_FILE), b"sha256:x").unwrap();
    type Fill<'a> = &'a dyn Fn(&Path);
    let rootless: [(&str, Fill<'_>); 4] = [
        ("empty", &|_| {}),
        ("markers", &marker),
        ("base", &base),
        ("a file as root", &|dir| {
            std::fs::write(dir.join("rootfs"), b"").unwrap();
        }),
    ];
    for (what, with) in rootless {
        let tmp = crate::testutil::TmpDir::new();
        let (dir, partial) = assembled_beside(tmp.path(), with);
        place(&partial, &dir).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            std::fs::read(dir.join("rootfs/bin/sh")).unwrap(),
            b"assembled",
            "{what}"
        );
        let mut left: Vec<_> = std::fs::read_dir(dir.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [MOUNTPOINTS_LOCK.into(), dir.file_name().unwrap().to_owned()],
            "{what}"
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{what}");
    }

    let tmp = crate::testutil::TmpDir::new();
    let (dir, partial) = assembled_beside(tmp.path(), |dir| {
        std::fs::create_dir(dir.join("rootfs")).unwrap();
        std::fs::write(dir.join("rootfs/first"), b"").unwrap();
        marker(dir);
    });
    place(&partial, &dir).unwrap();
    assert!(dir.join("rootfs/first").is_file(), "the first tree is kept");
    assert!(dir.join(ROOTS_DIR).join("proj0001").is_file());
    assert!(!partial.exists(), "the loser drops what it assembled");
}

/// A tree is placed under the lock the sweep takes one from its name under, and a launch adds
/// mountpoints to one under.
#[test]
fn an_assembled_tree_waits_for_the_lock_of_the_names() {
    let tmp = crate::testutil::TmpDir::new();
    let (dir, partial) = assembled_beside(tmp.path(), |_| {});
    let lock = dir.with_file_name(MOUNTPOINTS_LOCK);
    let held = crate::sandbox::projectstore::flock_at(&lock, true, None).unwrap();
    let (done, placed) = std::sync::mpsc::channel();
    let target = dir.clone();
    let placing = std::thread::spawn(move || {
        done.send(place(&partial, &target).is_ok()).unwrap();
    });
    assert!(
        placed
            .recv_timeout(std::time::Duration::from_millis(400))
            .is_err()
            && !dir.join("rootfs").exists(),
        "the tree is placed beside whoever holds the lock"
    );
    drop(held);
    assert_eq!(
        placed.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true)
    );
    assert!(dir.join("rootfs").is_dir());
    placing.join().unwrap();
}

/// A tree leaves its name whole, for the first staging name nothing is at: what a process that had
/// this pid left is neither replaced nor joined. When every name tried is taken, the tree stays
/// whole where it is.
#[test]
fn a_tree_set_aside_passes_over_the_names_that_are_taken() {
    use crate::sandbox::atomicfile::{TEMP_ATTEMPTS, unique};
    let planted = |count: u64| {
        let tmp = crate::testutil::TmpDir::new();
        let (dir, _) = assembled_beside(tmp.path(), |dir| {
            std::fs::create_dir(dir.join("rootfs")).unwrap();
        });
        let name = dir.file_name().unwrap().to_str().unwrap();
        let next = unique() + 1;
        let taken: Vec<PathBuf> = (next..next + count)
            .map(|n| dir.with_file_name(partial_staging_name(name, std::process::id(), n)))
            .collect();
        for at in &taken {
            std::fs::create_dir(at).unwrap();
            std::fs::write(at.join("theirs"), b"").unwrap();
        }
        (tmp, dir, taken)
    };
    let untouched = |taken: &[PathBuf]| {
        taken
            .iter()
            .all(|at| at.join("theirs").is_file() && std::fs::read_dir(at).unwrap().count() == 1)
    };

    let (_tmp, dir, taken) = planted(TEMP_ATTEMPTS - 1);
    let aside = set_aside(&dir).expect("one of the names tried is free");
    assert!(!dir.exists() && aside.join("rootfs").is_dir());
    assert!(!taken.contains(&aside) && untouched(&taken));

    // More of them than are tried, since a test beside this one takes numbers too.
    let (_tmp, dir, taken) = planted(TEMP_ATTEMPTS + 256);
    assert!(is_taken(&set_aside(&dir).unwrap_err()));
    assert!(dir.join("rootfs").is_dir() && untouched(&taken));
}

/// The launch records its marker again once it holds its project's store lock, not before: a
/// sweep keeps the marker of a project whose lock is held, and one written before may be gone.
#[test]
fn a_launch_holds_its_distribution_tree_once_its_store_is_locked() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sandbox/launch/build.rs"),
    )
    .expect("the launch's source");
    let production = crate::testutil::production_half(&text);
    let locked = production
        .find("hold_project_store(")
        .expect("the launch takes its store lock");
    let held = production
        .find("distro::store::hold(")
        .expect("the launch holds its distribution tree");
    assert!(locked < held, "the tree is held before the store lock is");
    let arm = &production[held..];
    let arm = &arm[..arm
        .find("\n    }\n")
        .expect("the arm that holds the tree ends")];
    assert!(
        arm.contains("return Err("),
        "a tree gone by then lets the launch go on: {arm}"
    );
}

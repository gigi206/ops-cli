use super::*;
use crate::sandbox::distro::registry::tests::transient;

/// `bwrap` when this host can actually stand a cage up; otherwise `None` to skip.
fn bwrap() -> Option<PathBuf> {
    let bwrap = crate::pathfind::find_on_path("bwrap")?;
    matches!(crate::probe_userns(), crate::Userns::Ok).then_some(bwrap)
}

/// A context whose every field is inert: no network, and a CA bundle that exists so the cage can
/// bind it. Enough for a command that touches only the tree.
fn inert<'a>(
    commands: &'a [String],
    bwrap: &'a Path,
    ca: &'a Path,
    layout: &'a crate::store::Layout,
    project: &'a Path,
    network: &'a crate::config::NetworkPolicy,
) -> Context<'a> {
    Context {
        commands,
        bwrap,
        ca_bundle: ca,
        network,
        layout,
        project_root: project,
        // Never reached: these serve the forwarder, which is only wired under an allowlist, and
        // every context built here declares a posture that needs none.
        nix_store: Path::new("/nonexistent/nix"),
        socat: Path::new("/nonexistent/socat"),
        shell: Path::new("/nonexistent/bash"),
        limits: &INERT_LIMITS,
        slug: "demo-app",
    }
}

/// A stand-in for `bwrap` in `dir` that runs `body`, run once already so the cage it stands in for
/// is never the first exec of a file just written.
///
/// A launch reaches the stand-in through the resource scope's `systemd-run` where this host has
/// one, so the `ETXTBSY` of an executable written this instant ([`crate::testutil::write_script`])
/// would surface as the wrapper's exit rather than as a spawn failure that can be waited out. An
/// exec that succeeds says no descriptor open for writing is left, and none can appear after it.
fn stand_in(dir: &Path, body: &str) -> PathBuf {
    let fake = dir.join("fake-bwrap");
    crate::testutil::write_script(&fake, &format!("[ \"$1\" = --primed ] && exit 0\n{body}"));
    crate::testutil::output_past_etxtbsy(std::process::Command::new(&fake).arg("--primed"));
    fake
}

/// The default ceilings, which is what a launch that declares no `[limits]` runs under.
static INERT_LIMITS: crate::sandbox::cgroup::Limits = crate::sandbox::cgroup::Limits {
    memory_high: None,
    memory_max: None,
    tasks_max: None,
};

#[test]
fn an_image_with_no_shell_is_refused_before_a_cage_is_stood_up() {
    // The commands are handed to the image's own `/bin/sh`, so its absence is the failure to
    // report — and reporting it before a proxy and a cage exist is what keeps the message about the
    // image rather than about a command that could never have started.
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    let commands = vec!["true".to_string()];
    let network = crate::config::NetworkPolicy::Isolated;
    let layout = crate::store::Layout::under(tmp.path());
    let err = run(
        &rootfs,
        &inert(
            &commands,
            Path::new("/nonexistent/bwrap"),
            Path::new("/nonexistent/ca"),
            &layout,
            tmp.path(),
            &network,
        ),
    )
    .expect_err("an image with no shell cannot run anything");
    assert!(err.to_string().contains("`/bin/sh`"), "{err}");
}

/// The shell is looked up as the cage will see it: a link in the image names the image's own path,
/// never the host's. Looked up on the host, an image whose `bin` names a directory only the host
/// carries passes with no shell of its own, and one whose `bin` names a directory only the image
/// carries is refused on every host without it. Both shapes, because each is the other's mistake.
#[test]
fn the_shell_is_looked_up_inside_the_image_not_on_the_host() {
    let tmp = crate::testutil::TmpDir::new();
    let fake = stand_in(tmp.path(), "exit 0");
    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let commands = vec!["true".to_string()];
    let context = || inert(&commands, &fake, &ca, &layout, tmp.path(), &network);

    // A shell the host has at the link's target, and the image does not.
    let on_the_host = tmp.join("on-the-host");
    std::fs::create_dir_all(&on_the_host).unwrap();
    std::fs::write(on_the_host.join("sh"), b"").unwrap();
    let borrowed = tmp.join("borrowed");
    std::fs::create_dir_all(&borrowed).unwrap();
    std::os::unix::fs::symlink(&on_the_host, borrowed.join("bin")).unwrap();
    let err = run(&borrowed, &context()).expect_err("the host's shell is not the image's");
    assert!(err.to_string().contains("carries no `/bin/sh`"), "{err}");

    // A shell the image has at the link's target, and the host does not.
    let in_the_image = tmp.join("in-the-image");
    let own = tmp.join("own");
    let target = own.join(in_the_image.strip_prefix("/").unwrap());
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("sh"), b"").unwrap();
    std::os::unix::fs::symlink(&in_the_image, own.join("bin")).unwrap();
    assert!(
        !in_the_image.exists(),
        "the fixture must name a path the host does not carry"
    );
    run(&own, &context()).expect("the shell the image's own link names");
}

#[test]
fn an_empty_command_list_stands_nothing_up() {
    // The consuming path passes no context at all, but a table that declared `run = []` must not
    // cost a cage either.
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    let network = crate::config::NetworkPolicy::Isolated;
    let layout = crate::store::Layout::under(tmp.path());
    run(
        &rootfs,
        &inert(
            &[],
            Path::new("/nonexistent/bwrap"),
            Path::new("/nonexistent/ca"),
            &layout,
            tmp.path(),
            &network,
        ),
    )
    .expect("nothing to run is not a failure");
}

#[test]
fn the_commands_run_in_order_on_the_tree_and_a_failure_names_the_one_that_failed() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the distribution build: need bwrap and a usable userns");
        return;
    };
    // A reference this test writes itself: one the parser refuses is the parser's defect, and fails
    // here rather than passing a build that never ran.
    let image = crate::sandbox::distro::reference::parse("oci:docker.io/library/alpine:3.22")
        .expect("a well-formed image reference");
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    let mut access = crate::sandbox::distro::registry::Access::to(&image, None);
    let mut fetch_left = crate::sandbox::distro::registry::FETCH_TIME_PER_IMAGE;
    let resolved = match crate::sandbox::distro::registry::resolve(&mut access, &mut fetch_left) {
        Ok(resolved) => resolved,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the distribution build: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("resolving the image failed, and not on the network: {e}"),
    };
    for layer in &resolved.layers {
        let fetched = crate::sandbox::distro::registry::fetch_layer(
            &mut access,
            layer,
            tmp.path(),
            &mut fetch_left,
        );
        let blob = match fetched {
            Ok(blob) => blob,
            Err(e) if transient(&e) => {
                skip_unreachable!("skipping the distribution build: a layer did not arrive: {e}");
                return;
            }
            Err(e) => panic!("fetching a layer failed, and not on the network: {e}"),
        };
        crate::sandbox::distro::layers::apply(
            std::fs::File::open(&blob).unwrap(),
            &layer.media_type,
            &rootfs,
            &mut crate::sandbox::distro::layers::Budget::new(),
        )
        .expect("the layer applies");
    }

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;

    // In order, and each one seeing what the last one wrote: the second reads the file the first
    // created, so a runner that reordered them or gave each its own tree would fail here.
    let ok = vec![
        "echo first > /built".to_string(),
        "cat /built > /second && echo done >> /second".to_string(),
    ];
    run(
        &rootfs,
        &inert(&ok, &bwrap, &ca, &layout, tmp.path(), &network),
    )
    .expect("both commands run");
    assert_eq!(
        std::fs::read_to_string(rootfs.join("second")).unwrap(),
        "first\ndone\n",
        "the second command saw what the first wrote"
    );

    // A failure names the command, and stops: the third never runs.
    let bad = vec![
        "echo one > /a".to_string(),
        "exit 3".to_string(),
        "echo three > /c".to_string(),
    ];
    let err = run(
        &rootfs,
        &inert(&bad, &bwrap, &ca, &layout, tmp.path(), &network),
    )
    .expect_err("a command that fails fails the build");
    let message = err.to_string();
    assert!(message.contains("exit 3"), "{message}");
    assert!(message.contains("exited 3"), "{message}");
    assert!(
        !rootfs.join("c").exists(),
        "the list stops at the first failure"
    );
}

/// Whether the busybox just copied into `rootfs`, the only program there, runs as that image's
/// shell, and what bubblewrap said when it does not. One linked against the host's libraries finds
/// no loader in the image, so no command would run there, whatever a build cage shows.
///
/// The copy is run once on the host first, for the reason [`stand_in`] is: bubblewrap makes the
/// exec asked about here, and the `ETXTBSY` of a file written this instant would come back in its
/// words, as a busybox that cannot run in the image.
fn busybox_runs_alone(bwrap: &Path, rootfs: &Path) -> Result<(), String> {
    let copy = rootfs.join("bin/busybox");
    crate::testutil::output_past_etxtbsy(std::process::Command::new(&copy).arg("true"));
    let out = std::process::Command::new(bwrap)
        .args(["--unshare-user", "--ro-bind"])
        .arg(rootfs)
        .args(["/", "--", "/bin/sh", "-c", "true"])
        .output()
        .expect("spawn bwrap");
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// The answer decides whether the isolation check below runs at all, so a copy that is only held
/// open for writing for a moment is not taken for a busybox that cannot run in the image.
#[test]
fn a_busybox_held_open_for_writing_is_waited_out_rather_than_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the busybox wait: need bwrap and a usable userns");
        return;
    };
    let Some(busybox) = crate::pathfind::find_on_path("busybox") else {
        skip_incapable!("skipping the busybox wait: need busybox for a minimal image");
        return;
    };
    let tmp = crate::testutil::TmpDir::new();
    let copy = tmp.join("bin/busybox");
    std::fs::create_dir_all(tmp.join("bin")).unwrap();
    std::fs::copy(&busybox, &copy).unwrap();
    std::os::unix::fs::symlink("busybox", tmp.join("bin/sh")).unwrap();
    // The copy takes the original's mode, which grants no write where a package manager keeps its
    // programs read-only.
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).unwrap();
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(&copy)
        .expect("hold the copy open for writing");
    assert_eq!(
        std::process::Command::new(&copy)
            .arg("true")
            .output()
            .err()
            .and_then(|e| e.raw_os_error()),
        Some(libc::ETXTBSY),
        "a held-open executable must be refused, or this proves nothing"
    );

    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(writer);
    });
    let held = busybox_runs_alone(&bwrap, tmp.path());
    // Asked again once the writer let go: a busybox this host links dynamically is refused both
    // times, for the loader the image lacks, and a static one runs both times.
    crate::testutil::output_past_etxtbsy(std::process::Command::new(&copy).arg("true"));
    assert_eq!(held, busybox_runs_alone(&bwrap, tmp.path()));
}

/// An image made of nothing but a busybox and the directories a build cage mounts on, or `None` once
/// the skip is said: `checking` names what is then not checked.
fn busybox_image(bwrap: &Path, rootfs: &Path, checking: &str) -> Option<()> {
    for dir in ["bin", "proc", "dev", "tmp", "etc"] {
        std::fs::create_dir_all(rootfs.join(dir)).unwrap();
    }
    let Some(busybox) = crate::pathfind::find_on_path("busybox") else {
        skip_incapable!("skipping {checking}: need busybox for a minimal image");
        return None;
    };
    std::fs::copy(&busybox, rootfs.join("bin/busybox")).unwrap();
    std::os::unix::fs::symlink("busybox", rootfs.join("bin/sh")).unwrap();
    if let Err(said) = busybox_runs_alone(bwrap, rootfs) {
        skip_incapable!("skipping {checking}: need a statically linked busybox ({said})");
        return None;
    }
    Some(())
}

/// bubblewrap stays the first process of a build's cage, and the kernel shows a process the
/// environment it was started with. An image's own package scripts run beside it.
///
/// Three names may stand there where a resource scope is in front: the two its launcher finds the
/// service manager by, and the one the manager gives a unit's processes.
#[test]
fn a_build_cage_shows_nothing_of_the_environment_sbx_was_started_with() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the build environment check: need bwrap and a usable userns");
        return;
    };
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    if busybox_image(&bwrap, &rootfs, "the build environment check").is_none() {
        return;
    }
    assert!(
        std::env::vars_os().next().is_some(),
        "this process has no variable to show"
    );

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let probe = [
        "/bin/busybox cat /proc/1/comm > /first; /bin/busybox cat /proc/1/environ > /shown"
            .to_string(),
    ];
    run(
        &rootfs,
        &inert(&probe, &bwrap, &ca, &layout, tmp.path(), &network),
    )
    .expect("the probe reads the first process");
    assert_eq!(
        std::fs::read_to_string(rootfs.join("first")).unwrap(),
        "bwrap\n"
    );
    let shown = std::fs::read(rootfs.join("shown")).unwrap();
    let names: Vec<_> = shown
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry.split(|&b| b == b'=').next().unwrap()))
        .filter(|name| {
            ![
                "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS",
                "INVOCATION_ID",
            ]
            .contains(&name.as_ref())
        })
        .collect();
    assert!(
        names.is_empty(),
        "a build cage reads this process's environment: {names:?}"
    );
}

/// A package's script can start a service and leave it running, with the output of the command in
/// its hands. The command is over all the same.
#[test]
fn a_command_that_leaves_a_program_running_is_over() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the check of what outlives a command: need bwrap");
        return;
    };
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    if busybox_image(&bwrap, &rootfs, "what outlives a command").is_none() {
        return;
    }
    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let root = tmp.path().to_path_buf();
    let ran = crate::testutil::returns_within(Duration::from_secs(60), "the build", move || {
        let layout = crate::store::Layout::under(&root);
        let network = crate::config::NetworkPolicy::Isolated;
        let commands = ["while :; do :; done & echo $! > /left".to_string()];
        run(
            &rootfs,
            &inert(&commands, &bwrap, &ca, &layout, &root, &network),
        )
        .map(|_| std::fs::read_to_string(rootfs.join("left")).unwrap())
    });
    assert!(ran.unwrap().trim().parse::<u32>().is_ok());
}

/// A distribution's `ca-certificates` package renames the bundle it assembled onto the standard
/// name, which nothing may be mounted on for that to succeed. Before it does, a command has roots
/// there to check a server against.
#[test]
fn a_command_finds_ca_roots_and_can_put_its_own_in_their_place() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the CA roots check: need bwrap and a usable userns");
        return;
    };
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    if busybox_image(&bwrap, &rootfs, "the CA roots check").is_none() {
        return;
    }
    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"sbx's roots\n").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let commands = [
        "/bin/busybox cp /etc/ssl/certs/ca-certificates.crt /before",
        "echo its own > /etc/ssl/certs/new",
        "/bin/busybox mv -f /etc/ssl/certs/new /etc/ssl/certs/ca-certificates.crt",
    ]
    .map(String::from);
    run(
        &rootfs,
        &inert(&commands, &bwrap, &ca, &layout, tmp.path(), &network),
    )
    .expect("the package's own bundle replaces sbx's");
    let read = |path: &str| std::fs::read_to_string(rootfs.join(path)).unwrap();
    assert_eq!(read("before"), "sbx's roots\n");
    assert_eq!(read("etc/ssl/certs/ca-certificates.crt"), "its own\n");
}

/// Roots an image has are its own, a link among them, and one whose directory is a link is not
/// written through: the link leads out of the tree, onto the host.
#[test]
fn ca_roots_go_only_where_an_image_has_none() {
    let tmp = crate::testutil::TmpDir::new();
    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"sbx's roots\n").unwrap();
    let image = |name: &str| {
        let certs = tmp.join(name).join("etc/ssl/certs");
        std::fs::create_dir_all(&certs).unwrap();
        (tmp.join(name), certs.join("ca-certificates.crt"))
    };

    let (bare, roots) = image("bare");
    give_ca_roots(&bare, &ca).unwrap();
    assert_eq!(std::fs::read(&roots).unwrap(), b"sbx's roots\n");

    let (its_own, roots) = image("its-own");
    std::fs::write(&roots, b"its own\n").unwrap();
    give_ca_roots(&its_own, &ca).unwrap();
    assert_eq!(std::fs::read(&roots).unwrap(), b"its own\n");

    let outside = tmp.join("outside");
    let (linked, roots) = image("linked");
    std::os::unix::fs::symlink(&outside, &roots).unwrap();
    give_ca_roots(&linked, &ca).unwrap();
    assert!(!outside.exists(), "the link was written through");

    std::fs::create_dir(&outside).unwrap();
    let above = tmp.join("above");
    std::fs::create_dir_all(above.join("etc/ssl")).unwrap();
    std::os::unix::fs::symlink(&outside, above.join("etc/ssl/certs")).unwrap();
    give_ca_roots(&above, &ca).unwrap();
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

/// A name of the image's tree, with nothing followed: `None` where nothing is.
fn kind_at(rootfs: &Path, rel: &str) -> Option<std::fs::FileType> {
    std::fs::symlink_metadata(rootfs.join(rel))
        .ok()
        .map(|meta| meta.file_type())
}

/// A base whose own links stand where a build cage mounts: the first command starts all the same, on
/// mountpoints of the tree, and nothing is made where the links lead.
#[test]
fn a_command_runs_on_an_image_that_has_links_where_its_cage_mounts() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the linked mountpoints check: need bwrap and a usable userns");
        return;
    };
    for linked in [
        "proc",
        "dev",
        "tmp",
        "etc/resolv.conf",
        "etc/ssl/certs/ca-bundle.crt",
    ] {
        for relative in [false, true] {
            let tmp = crate::testutil::TmpDir::new();
            let rootfs = tmp.join("rootfs");
            if busybox_image(&bwrap, &rootfs, "the linked mountpoints check").is_none() {
                return;
            }
            let outside = tmp.join("outside");
            std::fs::create_dir(&outside).unwrap();
            let link = rootfs.join(linked);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            let _ = std::fs::remove_dir(&link);
            let target = if relative {
                let up = "../".repeat(linked.split('/').count());
                PathBuf::from(format!("{up}outside/made"))
            } else {
                outside.join("made")
            };
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let ca = tmp.join("ca.crt");
            std::fs::write(&ca, b"").unwrap();
            let layout = crate::store::Layout::under(tmp.path());
            let network = crate::config::NetworkPolicy::Isolated;
            let commands = ["echo ran > /ran".to_string()];
            run(
                &rootfs,
                &inert(&commands, &bwrap, &ca, &layout, tmp.path(), &network),
            )
            .unwrap_or_else(|e| panic!("`{linked}` -> {}: {e}", target.display()));
            assert!(rootfs.join("ran").is_file(), "`{linked}`");
            assert!(
                kind_at(&rootfs, linked).is_none_or(|kind| !kind.is_symlink()),
                "`{linked}` is still a link"
            );
            assert_eq!(
                std::fs::read_dir(&outside).unwrap().count(),
                0,
                "`{linked}` -> {}: something was made where the link leads",
                target.display()
            );
        }
    }
}

/// A link above the certificate roots or the resolver configuration leaves that mount out, since a
/// command is what can put a directory there, and nothing is made through the link meanwhile. The
/// next command has the mount back.
#[test]
fn a_command_can_put_a_directory_where_a_link_kept_a_mount_out() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the link above a mount check: need bwrap and a usable userns");
        return;
    };
    for (link, target) in [
        ("etc/ssl/certs", "/kept"),
        ("etc/ssl/certs", "../../kept"),
        ("etc", "kept"),
    ] {
        let tmp = crate::testutil::TmpDir::new();
        let rootfs = tmp.join("rootfs");
        if busybox_image(&bwrap, &rootfs, "the link above a mount check").is_none() {
            return;
        }
        std::fs::create_dir_all(rootfs.join("kept")).unwrap();
        let at = rootfs.join(link);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        let _ = std::fs::remove_dir(&at);
        std::os::unix::fs::symlink(target, &at).unwrap();

        let ca = tmp.join("ca.crt");
        std::fs::write(&ca, b"sbx's roots\n").unwrap();
        let layout = crate::store::Layout::under(tmp.path());
        let network = crate::config::NetworkPolicy::Isolated;
        let commands = [
            format!("/bin/busybox rm /{link} && /bin/busybox mkdir -p /etc/ssl/certs"),
            "/bin/busybox cat /etc/ssl/certs/ca-bundle.crt > /seen".to_string(),
        ];
        run(
            &rootfs,
            &inert(&commands, &bwrap, &ca, &layout, tmp.path(), &network),
        )
        .unwrap_or_else(|e| panic!("`{link}` -> {target}: {e}"));
        assert_eq!(
            std::fs::read_dir(rootfs.join("kept")).unwrap().count(),
            0,
            "`{link}` -> {target}: a mountpoint was made through the link"
        );
        assert_eq!(
            std::fs::read_to_string(rootfs.join("seen")).unwrap(),
            "sbx's roots\n",
            "`{link}` -> {target}"
        );
    }
}

/// A command that runs without a mount is said to, by its own words and the mount's place, and by
/// nothing that stands. Asked in a process of its own, for what the launch says to be read.
#[test]
fn a_mount_left_out_is_said() {
    let tmp = crate::testutil::TmpDir::new();
    let ran = crate::testutil::alone(
        concat!(module_path!(), "::a_build_that_leaves_a_mount_out"),
        tmp.path(),
    )
    .output()
    .unwrap();
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{said}");
    let notes: Vec<&str> = said
        .lines()
        .filter_map(|line| crate::diag::note_in(line))
        .collect();
    assert_eq!(notes.len(), 1, "{said}");
    assert!(
        notes[0].starts_with(&format!("`true` runs without `{CAGE_CA_BUNDLE}`")),
        "{said}"
    );
}

#[test]
#[ignore = "run by a_mount_left_out_is_said"]
fn a_build_that_leaves_a_mount_out() {
    crate::testutil::when_run_alone(|dir| {
        let dir = Path::new(dir);
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(rootfs.join("bin"))?;
        std::fs::write(rootfs.join("bin/sh"), b"")?;
        std::fs::create_dir_all(rootfs.join("etc/ssl"))?;
        std::os::unix::fs::symlink("/kept", rootfs.join("etc/ssl/certs"))?;
        let fake = stand_in(dir, "true");
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, b"")?;
        let layout = crate::store::Layout::under(dir);
        let network = crate::config::NetworkPolicy::Isolated;
        let commands = ["true".to_string()];
        run(
            &rootfs,
            &inert(&commands, &fake, &ca, &layout, dir, &network),
        )
    });
}

/// A mount is left out for what the image has above it, and not for a directory that could not be
/// looked at: nothing says a link is there, and the build stops on the mount it was about to make.
#[test]
fn a_place_that_cannot_be_looked_at_is_an_error() {
    use std::os::unix::fs::PermissionsExt as _;
    // SAFETY: `geteuid` reads the process's own identity and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        skip_incapable!("running as root, which searches a directory its mode refuses");
        return;
    }
    let tmp = crate::testutil::TmpDir::new();
    let etc = tmp.join("etc");
    std::fs::create_dir_all(etc.join("ssl/certs")).unwrap();
    let mode = |mode| std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(mode));
    mode(0o600).unwrap();
    let mounts = vec![Mount::RoBindTry {
        src: PathBuf::from(CAGE_CA_BUNDLE),
        dest: PathBuf::from(CAGE_CA_BUNDLE),
    }];
    let answer = give_mountpoints(tmp.path(), mounts, "true");
    mode(0o700).unwrap();
    let said = answer
        .expect_err("the directory is closed to this process")
        .to_string();
    assert!(said.contains(&format!("`{CAGE_CA_BUNDLE}`")), "{said}");
}

/// What a command leaves is looked at before the next: a link it put where the next cage mounts is
/// taken out of the way as one of the image's own is.
#[test]
fn a_link_one_command_leaves_does_not_reach_the_cage_of_the_next() {
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the left link check: need bwrap and a usable userns");
        return;
    };
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    if busybox_image(&bwrap, &rootfs, "the left link check").is_none() {
        return;
    }
    let outside = tmp.join("outside");
    std::fs::create_dir(&outside).unwrap();
    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let commands = [
        format!(
            "/bin/busybox mv /etc /before && /bin/busybox mkdir /etc \
             && /bin/busybox ln -s {} /etc/resolv.conf",
            crate::testutil::sh_word(&outside.join("made"))
        ),
        "echo ran > /ran".to_string(),
    ];
    run(
        &rootfs,
        &inert(&commands, &bwrap, &ca, &layout, tmp.path(), &network),
    )
    .expect("the second command starts");
    assert!(rootfs.join("ran").is_file());
    assert!(kind_at(&rootfs, "etc/resolv.conf").is_none_or(|kind| !kind.is_symlink()));
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

/// A build is held to the launch's policy whole, except for what that policy would ask a person.
#[test]
fn a_build_refuses_what_the_launch_would_ask_about_and_changes_nothing_else() {
    let rule = |of: &str| vec![crate::allowlist::classify(of).unwrap()];
    let of = |default| {
        EgressPolicy::new(rule("open.test"), rule("shut.test"))
            .with_ask_timeout(Some(Duration::from_secs(9)))
            .with_default(default)
    };
    for default in [DefaultAction::Allow, DefaultAction::Deny] {
        assert_eq!(without_asking(&of(default)), of(default));
    }
    assert_eq!(
        without_asking(&of(DefaultAction::Ask)),
        of(DefaultAction::Deny)
    );
}

/// A request that no rule covers is answered at once, under `ask` as under `deny`, and the command
/// that failed for want of it names the host to allow: its own, once, and neither one an earlier
/// command did without nor one a rule shuts. A stand-in for `bwrap` waits while the requests are
/// made through the proxy it was given.
#[test]
fn a_command_refused_a_host_says_which_one_to_allow_and_waits_for_no_answer() {
    for default in [DefaultAction::Ask, DefaultAction::Deny] {
        let tmp = crate::testutil::TmpDir::new();
        let rootfs = tmp.join("rootfs");
        std::fs::create_dir_all(rootfs.join("bin")).unwrap();
        std::fs::write(rootfs.join("bin/sh"), b"").unwrap();
        let fake = stand_in(
            tmp.path(),
            &format!(
                "cd {} || exit 99\n\
                 case \" $* \" in *first-command*) at=first rc=0;; *) at=second rc=7;; esac\n\
                 printf '%s\\n' \"$@\" > $at.new && mv $at.new $at\n\
                 n=0; while [ ! -e $at.go ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n+1)); done\n\
                 exit $rc",
                crate::testutil::sh_word(tmp.path()),
            ),
        );
        let ca = tmp.join("ca.crt");
        std::fs::write(&ca, b"").unwrap();
        let layout = crate::store::Layout::under(tmp.path());
        let shut = vec![crate::allowlist::classify("shut.test").unwrap()];
        let policy = EgressPolicy::new(Vec::new(), shut).with_default(default);
        let network = crate::config::NetworkPolicy::Allowlist(Box::new(policy));
        let commands = ["first-command".to_string(), "second-command".to_string()];
        let (answers, ran) = std::thread::scope(|threads| {
            let built = threads.spawn(|| {
                run(
                    &rootfs,
                    &inert(&commands, &fake, &ca, &layout, tmp.path(), &network),
                )
            });
            let asked = [
                ("first", vec!["earlier.test"]),
                (
                    "second",
                    vec!["absent.test", "shut.test", "absent.test", "h_t.test"],
                ),
            ];
            let answers = asked.map(|(at, hosts)| {
                let proxy = proxy_given_in(&tmp.join(at));
                let answers = hosts
                    .into_iter()
                    .map(|host| (host, refusal_of(&proxy, host)));
                let answers: Vec<_> = answers.collect();
                // Let go whatever the answers were, so that the build ends.
                std::fs::write(tmp.join(&format!("{at}.go")), b"").unwrap();
                answers
            });
            (answers, built.join().unwrap())
        });
        for (host, answer) in answers.into_iter().flatten() {
            let why = match host {
                "shut.test" => "denied-by-rule",
                _ => "denied-default",
            };
            assert!(
                answer.starts_with("HTTP/1.1 403") && answer.contains(why),
                "{default:?}: {host}: {answer:?}"
            );
        }
        let said = ran.expect_err("the second command fails").to_string();
        for part in [
            "`second-command` exited 7",
            // The rule for each, a pattern for the one no rule can name.
            r" it `absent.test` and `re:^https://h_t\.test/`: ",
            "`allow`",
        ] {
            assert!(said.contains(part), "{default:?}: {part}: {said}");
        }
        let explained = said.contains("no request waits for an answer");
        assert_eq!(explained, default == DefaultAction::Ask, "{said}");
    }
}

/// The socket of the proxy a stand-in was given, once it runs: its arguments, one to a line, are
/// then at `args`, and the socket is among them.
fn proxy_given_in(args: &Path) -> PathBuf {
    use std::os::unix::fs::FileTypeExt as _;
    let by = Instant::now() + Duration::from_secs(60);
    let given = loop {
        match std::fs::read_to_string(args) {
            Ok(given) => break given,
            Err(e) => assert!(Instant::now() < by, "the command never ran: {e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let is_socket = |at: &&str| std::fs::metadata(at).is_ok_and(|m| m.file_type().is_socket());
    PathBuf::from(given.lines().find(is_socket).expect("a proxy's socket"))
}

/// What the proxy at `proxy` answers to a request for `host`: nothing, when it has not answered in
/// ten seconds.
fn refusal_of(proxy: &Path, host: &str) -> String {
    use std::io::{Read as _, Write as _};
    let mut to = std::os::unix::net::UnixStream::connect(proxy).unwrap();
    to.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!("GET https://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    to.write_all(head.as_bytes()).unwrap();
    let mut answer = Vec::new();
    let _ = to.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

/// Under an allowlist a build cage mounts more, the store and the certificate of the build's proxy,
/// and the same holds for those. A stand-in for `bwrap` says what the tree holds as it is handed it,
/// so no cage is needed: `/nix` and `/opt` are where a finished tree has a mountpoint, and a link
/// further down is refused, as the command would check its servers against other roots.
#[test]
fn the_mounts_of_a_builds_proxy_stand_on_no_link_either() {
    let network = crate::config::NetworkPolicy::Allowlist(Box::default());
    let built = |link: &str| {
        let tmp = crate::testutil::TmpDir::new();
        let rootfs = tmp.join("rootfs");
        std::fs::create_dir_all(rootfs.join("bin")).unwrap();
        std::fs::write(rootfs.join("bin/sh"), b"").unwrap();
        let outside = tmp.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let at = rootfs.join(link);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &at).unwrap();
        let seen = tmp.join("seen");
        let fake = stand_in(
            tmp.path(),
            &format!(
                "[ -L {} ] && echo link > {seen} || echo clear > {seen}\n\
                 case \" $* \" in *\" {} \"*) ;; *) echo unmounted >> {seen};; esac",
                crate::testutil::sh_word(&at),
                crate::sandbox::egress::CAGE_CA,
                seen = crate::testutil::sh_word(&seen),
            ),
        );
        let ca = tmp.join("ca.crt");
        std::fs::write(&ca, b"").unwrap();
        let layout = crate::store::Layout::under(tmp.path());
        let commands = ["true".to_string()];
        let ran = run(
            &rootfs,
            &inert(&commands, &fake, &ca, &layout, tmp.path(), &network),
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "`{link}`");
        (ran, std::fs::read_to_string(&seen).ok())
    };
    for link in ["nix", "opt"] {
        let (ran, seen) = built(link);
        ran.unwrap_or_else(|e| panic!("`{link}`: {e}"));
        assert_eq!(seen.as_deref(), Some("clear\n"), "`{link}`");
    }
    let (ran, seen) = built("opt/sbx");
    let said = ran.expect_err("a link above the certificate").to_string();
    assert!(
        said.contains(crate::sandbox::egress::CAGE_CA) && said.contains("comes from the image"),
        "{said}"
    );
    assert_eq!(seen, None, "no cage is started");
}

#[test]
fn a_build_cage_cannot_see_the_project() {
    // A build is not a launch. A command that could read the project could carry it into an image
    // every other project on that digest then reads.
    use std::os::unix::ffi::OsStrExt as _;
    let Some(bwrap) = bwrap() else {
        skip_incapable!("skipping the build isolation check: need bwrap and a usable userns");
        return;
    };
    let tmp = crate::testutil::TmpDir::new();
    let project = crate::testutil::TmpDir::new();
    std::fs::write(project.path().join("SECRET"), b"private\n").unwrap();
    let rootfs = tmp.join("rootfs");
    if busybox_image(&bwrap, &rootfs, "the build isolation check").is_none() {
        return;
    }

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let probe = vec![format!(
        "/bin/busybox ls {} > /seen 2>&1; true",
        crate::testutil::sh_word(project.path())
    )];
    run(
        &rootfs,
        &inert(&probe, &bwrap, &ca, &layout, project.path(), &network),
    )
    .expect("the probe itself succeeds");
    // Read as bytes: the probe's answer names the project, whose path need not be UTF-8.
    let seen = std::fs::read(rootfs.join("seen")).unwrap();
    let shown = String::from_utf8_lossy(&seen);
    assert!(
        memchr::memmem::find(&seen, b"SECRET").is_none(),
        "the project is visible to a build cage: {shown}"
    );
    // And the probe asked about the project itself: a path the shell split, or a probe that never
    // ran, sees no `SECRET` whatever the cage shows.
    assert!(
        memchr::memmem::find(&seen, project.path().as_os_str().as_bytes()).is_some(),
        "the probe did not ask about the project: {shown}"
    );
}

#[test]
fn a_build_cage_carries_the_mandatory_seccomp_filters() {
    // The filters are mandatory on every launch path, and this one runs a distribution's own
    // package scripts. What decides it is the argument list bubblewrap is handed, so the list is
    // read back from a stand-in that records it. Two commands, because the cages of one list are
    // stood up in sequence and each must be admissible on its own.
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(rootfs.join("bin")).unwrap();
    std::fs::write(rootfs.join("bin/sh"), b"").unwrap();
    let dump = tmp.join("argv.txt");
    let fake = stand_in(
        tmp.path(),
        &format!(
            "printf 'CAGE\\n' >> {0}\nprintf '%s\\n' \"$@\" >> {0}",
            crate::testutil::sh_word(&dump)
        ),
    );

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let commands = vec!["true".to_string(), "true".to_string()];
    run(
        &rootfs,
        &inert(&commands, &fake, &ca, &layout, tmp.path(), &network),
    )
    .expect("both recorded cages run");

    // Read as bytes: the recorded arguments carry fixture paths, which need not be UTF-8.
    let dumped = std::fs::read(&dump).unwrap();
    let lines: Vec<&[u8]> = dumped.split(|&b| b == b'\n').collect();
    let cages: Vec<&[&[u8]]> = lines.split(|&l| l == b"CAGE").skip(1).collect();
    let shown = String::from_utf8_lossy(&dumped);
    assert_eq!(cages.len(), 2, "both commands stand a cage up: {shown}");
    for argv in cages {
        assert!(
            argv.contains(&&b"--add-seccomp-fd"[..]),
            "a build cage is handed no seccomp filter: {shown}"
        );
    }
}

#[test]
fn a_build_cage_runs_inside_the_resource_limit_scope() {
    // A build is bounded like every other cage. Read from inside the cage rather than off the
    // command line, so what is asserted is the control group the process actually landed in.
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(rootfs.join("bin")).unwrap();
    std::fs::write(rootfs.join("bin/sh"), b"").unwrap();
    let seen = tmp.join("cgroup.txt");
    let fake = stand_in(
        tmp.path(),
        &format!(
            "cat /proc/self/cgroup > {}",
            crate::testutil::sh_word(&seen)
        ),
    );

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    // Whether this host can carry a scope at all is the launch path's own decision, taken here
    // against the same limits the build will run under: where it applies none there is nothing to
    // assert, and saying so is not the same as passing.
    let limits = crate::sandbox::cgroup::Limits::default();
    let (wrapper, _) = crate::sandbox::cgroup::wrap(&fake, Vec::new(), &limits, "probe");
    if wrapper == fake {
        skip_incapable!("skipping the build scope check: this host applies no resource limits");
        return;
    }

    let commands = vec!["true".to_string()];
    run(
        &rootfs,
        &inert(&commands, &fake, &ca, &layout, tmp.path(), &network),
    )
    .expect("the recorded cage runs");

    let cgroup = std::fs::read_to_string(&seen).unwrap();
    let unit = format!("-{}.scope", std::process::id());
    assert!(
        cgroup.contains("sbx-") && cgroup.contains(&unit),
        "a build cage runs outside sbx's own resource scope: {cgroup}"
    );
}

/// A build lets go of what its cage is handed — the seccomp filters, the environment, each an
/// anonymous file — as soon as the spawn has handed them over. A command runs for minutes, and
/// nothing in this process reads them again.
///
/// Asked from inside the stand-in, while it runs: it names the anonymous files it was handed by
/// identity, then waits a bounded while for this process to hold none of them. The wait is the
/// spawn returning before the drop, and through `systemd-run` before the stand-in even starts.
#[test]
fn a_build_lets_go_of_its_cages_descriptors_once_it_has_spawned() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(rootfs.join("bin")).unwrap();
    std::fs::write(rootfs.join("bin/sh"), b"").unwrap();
    let seen = tmp.join("seen");
    let probe = format!(
        "mine=$(for f in /proc/$$/fd/*; do case $(readlink \"$f\") in /memfd:*) stat -L -c %d:%i \"$f\";; esac; done)\n\
         [ -n \"$mine\" ] || {{ echo none > {seen}; exit 0; }}\n\
         i=0\n\
         while [ $i -lt 100 ]; do\n\
         if ! for f in /proc/{pid}/fd/*; do stat -L -c %d:%i \"$f\" 2>/dev/null; done | grep -Fxq \"$mine\"; then echo released > {seen}; exit 0; fi\n\
         i=$((i + 1)); sleep 0.05\n\
         done\n\
         echo held > {seen}",
        seen = crate::testutil::sh_word(&seen),
        pid = std::process::id(),
    );
    let fake = stand_in(tmp.path(), &probe);

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let commands = vec!["true".to_string()];
    run(
        &rootfs,
        &inert(&commands, &fake, &ca, &layout, tmp.path(), &network),
    )
    .expect("the probe cage runs");

    let answer = std::fs::read_to_string(&seen).unwrap();
    assert_ne!(
        answer.trim(),
        "none",
        "the stand-in was handed no anonymous file, so there is nothing to ask about"
    );
    assert_eq!(
        answer.trim(),
        "released",
        "this process still holds the cage's descriptors while the command runs"
    );
}

/// A cage ended by a signal says which. A signal inside the cage reaches bwrap's exit as `128 + N`,
/// which the exit code already reports; a status with no code is bwrap itself killed — from
/// outside, by the scope, by the kernel — and the number is what tells those apart. `SIGTERM`
/// rather than `SIGKILL`, which is also how the ceiling ends a command.
#[test]
fn a_cage_killed_by_a_signal_names_the_signal() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir_all(rootfs.join("bin")).unwrap();
    std::fs::write(rootfs.join("bin/sh"), b"").unwrap();
    let fake = stand_in(tmp.path(), "kill -TERM $$");

    let ca = tmp.join("ca.crt");
    std::fs::write(&ca, b"").unwrap();
    let layout = crate::store::Layout::under(tmp.path());
    let network = crate::config::NetworkPolicy::Isolated;
    let commands = vec!["true".to_string()];
    let err = run(
        &rootfs,
        &inert(&commands, &fake, &ca, &layout, tmp.path(), &network),
    )
    .expect_err("a cage killed by a signal fails the build");
    let message = err.to_string();
    assert!(
        message.contains("`true`") && message.contains("signal 15"),
        "{message}"
    );
}

/// The command a launch runs owns the launch's standard output, so what a build prints goes to
/// standard error. Asked in a process of its own, whose two streams are not one.
#[test]
fn what_a_build_command_prints_stays_off_the_standard_output() {
    let tmp = crate::testutil::TmpDir::new();
    let ran = crate::testutil::alone(
        concat!(module_path!(), "::a_build_command_that_prints"),
        tmp.path(),
    )
    .output()
    .unwrap();
    let (out, err) = (
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr),
    );
    assert!(ran.status.success(), "{out}\n{err}");
    assert!(err.contains("unpacking libfoo"), "{err}");
    assert!(!out.contains("unpacking libfoo"), "{out}");
    // Neither stream is the launch's own, which a command could then drive.
    assert!(err.contains("to one") && err.contains("to two"), "{err}");
    assert!(!err.contains('\x1b'), "{err:?}");
}

#[test]
#[ignore = "run by what_a_build_command_prints_stays_off_the_standard_output"]
fn a_build_command_that_prints() {
    crate::testutil::when_run_alone(|dir| {
        let dir = Path::new(dir);
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(rootfs.join("bin"))?;
        std::fs::write(rootfs.join("bin/sh"), b"")?;
        let fake = stand_in(
            dir,
            "echo unpacking libfoo; printf '\\033[2Jto one\\n'; printf '\\033[2Jto two\\n' >&2",
        );
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, b"")?;
        let layout = crate::store::Layout::under(dir);
        let network = crate::config::NetworkPolicy::Isolated;
        let commands = ["true".to_string()];
        run(
            &rootfs,
            &inert(&commands, &fake, &ca, &layout, dir, &network),
        )
    });
}

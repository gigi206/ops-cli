use super::synthetic::{Identity, group_contents, launch_etc_numbered, passwd_contents};
use super::*;
use crate::testutil::TmpDir;
use std::os::unix::fs::PermissionsExt;

#[test]
fn the_shell_rc_sets_a_cage_naming_prompt_before_sourcing_bashrc() {
    // The interactive prompt names the cage via `\h` (the `sbx-<slug>` hostname), and is
    // set *before* the home's own `.bashrc` is sourced, so a user's own `PS1` still wins.
    let rc = SHELL_RC_CONTENTS;
    let ps1 = rc.find("PS1=").expect("the rc sets a default PS1");
    let source = rc.find(".bashrc").expect("the rc sources the home .bashrc");
    assert!(
        ps1 < source,
        "PS1 is a default set before .bashrc can override it"
    );
    assert!(
        rc.contains("\\h"),
        "the prompt names the cage via its hostname"
    );
}

fn userland() -> Userland {
    Userland {
        base_roots: vec![
            PathBuf::from("/nix/store/glibc"),
            PathBuf::from("/nix/store/gcc"),
            PathBuf::from("/nix/store/bash"),
            PathBuf::from("/nix/store/coreutils"),
            PathBuf::from("/nix/store/nix-ld"),
        ],
        interp_src: PathBuf::from("/store/nix-ld/libexec/nix-ld"),
        interp_dest: PathBuf::from(LOADER_DEST),
        ca_bundle_src: PathBuf::from("/store/cacert/etc/ssl/certs/ca-bundle.crt"),
        base_loader: PathBuf::from("/nix/store/glibc/lib/ld-linux-x86-64.so.2"),
        foreign_lib_paths: vec![
            PathBuf::from("/nix/store/glibc/lib"),
            PathBuf::from("/nix/store/gcc/lib"),
        ],
        bin_paths: vec![
            PathBuf::from("/store/bash/bin"),
            PathBuf::from("/store/coreutils/bin"),
        ],
        distro: None,
        shell_bin: PathBuf::from("/store/bash/bin/bash"),
        env_bin: PathBuf::from("/store/coreutils/bin/env"),
        ldd_bin: PathBuf::from("/store/glibc-bin/bin/ldd"),
        socat_bin: PathBuf::from("/store/socat/bin/socat"),
        mise_bin: PathBuf::from("/store/mise/bin/mise"),
        nix_bin: PathBuf::from("/store/nix/bin/nix"),
        locale_archive: PathBuf::from("/nix/store/locales/lib/locale/locale-archive"),
        locale_names: vec!["en_US".to_string()],
        zoneinfo_src: PathBuf::from("/nix/store/tzdata/share/zoneinfo"),
    }
}

/// A read-only `/nix` from a stand-in shared store — what the assembler binds
/// when the cage consumes the shared store directly (the per-project writable
/// store is supplied by the launcher).
fn nix_mount() -> NixMount {
    NixMount {
        src: PathBuf::from("/data/sbx/store/nix"),
        writable: false,
        on_btrfs: false,
    }
}

/// The resolved paths the assembler tests start from, with every *conditional* source absent.
///
/// One place to add a field, and one place a test overrides the field it is about
/// (`SandboxPaths { ssh_config_src: Some(..), ..base_paths() }`).
fn base_paths() -> SandboxPaths<'static> {
    SandboxPaths {
        project: Path::new("/home/u/proj"),
        project_writable: true,
        distro_writable: &[],
        home_src: Path::new("/data/sbx/projects/abc/home"),
        mise_project_src: None,
        mise_shared_pools: &[],
        passwd_src: Path::new("/data/sbx/projects/abc/etc/passwd"),
        group_src: Path::new("/data/sbx/projects/abc/etc/group"),
        mise_plugin_src: Path::new("/store/mise-plugin"),
        shell_rc_src: Path::new("/store/bashrc"),
        xdg_open_src: Path::new("/data/sbx/projects/abc/etc/open/xdg-open"),
        open_router_src: Path::new("/data/sbx/projects/abc/etc/open"),
        contract_src: Path::new("/store/contract.md"),
        contract_summary_src: Path::new("/store/contract-summary.md"),
        hosts_src: Path::new("/data/sbx/projects/abc/etc/hosts"),
        ssh_config_src: None,
        machine_id_src: Path::new("/data/sbx/projects/abc/etc/machine-id"),
        resolv_conf_src: None,
        open_apps_src: None,
        open_mimeapps_src: None,
    }
}

fn assembled() -> SandboxSpec {
    assembled_with_ssh_config(None)
}

/// The spec `paths` assembles to under the default userland, store and posture — the shared
/// tail of every `assembled*` helper.
fn assembled_from(paths: &SandboxPaths) -> SandboxSpec {
    let env = [("TERM".to_string(), "xterm".to_string())];
    let overlay = Overlay {
        env: &env,
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    assemble(
        paths,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        &[],
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec")
}

/// The project mount carries the mode it was handed, and nothing else decides it.
///
/// The read-only case is what a project root sitting on sbx's own control plane gets: the decision
/// is `build_spec`'s, because only it can read where those roots are, but the mount is emitted here
/// and this is where the two spellings can be told apart. Without it, a project was mounted
/// read-write whatever it was — the launcher's pins protect a project that *contains* a root, and a
/// project that *is* one has no path between the two for a pin to freeze.
#[test]
fn the_project_mount_is_read_only_when_the_launcher_says_the_project_is_control_plane() {
    let project = Path::new("/home/u/proj");
    let mode_of = |writable: bool| {
        assembled_from(&SandboxPaths {
            project_writable: writable,
            ..base_paths()
        })
        .mounts()
        .iter()
        .find_map(|m| match m {
            Mount::Bind { src, dest } if src == project && dest == project => Some(true),
            Mount::RoBind { src, dest } if src == project && dest == project => Some(false),
            _ => None,
        })
        .expect("the project is mounted at its own path")
    };
    assert!(
        mode_of(true),
        "an ordinary project is the writable work surface"
    );
    assert!(
        !mode_of(false),
        "a project on the control plane is mounted read-only, like a bind declared over it"
    );
}

fn assembled_with_ssh_config(ssh_config_src: Option<&Path>) -> SandboxSpec {
    assembled_from(&SandboxPaths {
        ssh_config_src,
        ..base_paths()
    })
}

/// A spec in which every conditional mount is present: the ssh client config, a global app's
/// per-project mise pool, and both `[open]` destinations. The structural-dest guard walks this
/// rather than the bare `assembled()`, because a mount that only some configurations emit is
/// precisely the one that gets added without being listed.
fn assembled_with_every_conditional_mount() -> SandboxSpec {
    let shared = [(
        "neighbour".to_string(),
        PathBuf::from("/data/sbx/projects/abc/apps/neighbour/mise"),
    )];
    assembled_from(&SandboxPaths {
        mise_project_src: Some(Path::new("/data/sbx/projects/abc/mise")),
        mise_shared_pools: &shared,
        ssh_config_src: Some(Path::new("/data/sbx/projects/abc/etc/ssh_config")),
        open_apps_src: Some(Path::new("/data/sbx/projects/abc/etc/applications")),
        open_mimeapps_src: Some(Path::new("/data/sbx/projects/abc/etc/mimeapps.list")),
        ..base_paths()
    })
}

/// The spec the base paths assemble to when a distribution userland is declared, with the writable
/// ancestor the cage's home and the project's real path both need.
fn assembled_on_distro() -> SandboxSpec {
    let env = [("TERM".to_string(), "xterm".to_string())];
    let overlay = Overlay {
        env: &env,
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let mut userland = userland();
    userland.distro = Some(PathBuf::from("/store/distro/rootfs"));
    // What [`DISTRO_TMPFS`] always yields; the project here lives under the first of them, so this
    // launch needs nothing else.
    let writable = ["/home", "/opt", "/tmp"].map(PathBuf::from);
    assemble(
        &SandboxPaths {
            distro_writable: &writable,
            ..base_paths()
        },
        &userland,
        &nix_mount(),
        &overlay,
        &[],
        &[],
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec")
}

#[test]
fn a_declared_distribution_is_the_first_mount_and_is_read_only() {
    let spec = assembled_on_distro();
    // Order is the whole point: bubblewrap applies its argv in sequence and every later mount
    // lands inside the root current at that moment, so the userland has to precede all of them.
    assert_eq!(
        spec.mounts.first(),
        Some(&Mount::RoBind {
            src: PathBuf::from("/store/distro/rootfs"),
            dest: PathBuf::from("/"),
        }),
        "the distribution root filesystem is layer 0, read-only"
    );
    // The writable ancestors come next, before the `/opt` pin and therefore before every mount
    // whose destination the image does not carry.
    assert_eq!(
        spec.mounts.get(1),
        Some(&Mount::Tmpfs {
            dest: PathBuf::from("/home"),
        }),
        "a writable ancestor precedes the mounts that need it"
    );
    assert_eq!(
        spec.mounts.get(2),
        Some(&Mount::Tmpfs {
            dest: PathBuf::from(OPT_DIR),
        }),
        "and the `/opt` pin still leads the config binds"
    );
}

/// The shim stands where a program built for this architecture looks for its loader. The program
/// asked is this test binary: the interpreter its ELF header names is the one the kernel runs it
/// through, and the one a foreign binary of the same architecture hard-codes.
#[test]
fn the_shim_stands_where_this_architectures_programs_look_for_their_loader() {
    use std::os::unix::fs::FileExt;
    let exe = std::fs::File::open("/proc/self/exe").expect("this test binary");
    let read = |at: u64, len: usize| {
        let mut bytes = vec![0; len];
        exe.read_exact_at(&mut bytes, at).expect("an ELF header");
        bytes
    };
    let number = |bytes: &[u8]| bytes.iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b));
    // The 64-bit little-endian layout both architectures use: `e_phoff`, `e_phentsize` and
    // `e_phnum` in the file header, then `p_type`, `p_offset` and `p_filesz` in each program
    // header.
    let head = read(0, 64);
    let (table, entry, count) = (
        number(&head[32..40]),
        number(&head[54..56]),
        number(&head[56..58]),
    );
    const PT_INTERP: u64 = 3;
    let interpreter = (0..count)
        .map(|i| read(table + i * entry, 56))
        .find(|segment| number(&segment[..4]) == PT_INTERP)
        .map(|segment| {
            let path = read(number(&segment[8..16]), number(&segment[32..40]) as usize);
            String::from_utf8(path).expect("a loader's path is text")
        });
    match interpreter
        .as_deref()
        .map(|path| path.trim_end_matches('\0'))
    {
        Some(path) if !path.starts_with("/nix/") => assert_eq!(path, LOADER_DEST),
        other => {
            skip_incapable!("skipping: this test binary names no standard loader ({other:?})");
        }
    }
}

#[test]
fn a_declared_distribution_supplies_its_own_fhs_so_sbx_emits_none_of_it() {
    let plain = assembled();
    let distro = assembled_on_distro();
    for dest in DISTRO_SUPPLIED {
        let dest = Path::new(dest);
        assert!(
            plain.mounts.iter().any(|m| m.dest() == dest),
            "{} is a structural mount of the hermetic userland",
            dest.display()
        );
        assert!(
            !distro.mounts.iter().any(|m| m.dest() == dest),
            "{} belongs to the image: emitting sbx's own would make bubblewrap refuse the launch",
            dest.display()
        );
    }
    // What is *kept* matters as much: these destinations exist in a distribution image, so the
    // structural mount lands on them and the cage keeps its identity, its resolver and its store.
    for dest in ["/etc/passwd", "/etc/resolv.conf", "/nix", CAGE_ZONEINFO] {
        assert!(
            distro.mounts.iter().any(|m| m.dest() == Path::new(dest)),
            "{dest} is still emitted over a distribution userland"
        );
    }
}

#[test]
fn no_distribution_adds_neither_a_root_nor_a_writable_ancestor() {
    let spec = assembled();
    assert!(
        !spec
            .mounts
            .iter()
            .any(|m| m.dest() == Path::new("/") || m.dest() == Path::new("/home")),
        "an undeclared userland adds neither a root bind nor a writable ancestor"
    );
    assert_eq!(
        spec.mounts.first(),
        Some(&Mount::Tmpfs {
            dest: PathBuf::from(OPT_DIR),
        }),
        "the `/opt` pin is still the one mount preceding the config binds"
    );
}

#[test]
fn structural_dests_lists_every_fixed_mount_assemble_emits() {
    // The bind-nesting warning checks a config bind against STRUCTURAL_DESTS, a hand-kept copy
    // of the destinations `assemble` mounts. If a new structural mount is added without
    // extending the const, the warning silently goes blind to it — so pin the two together.
    //
    // Walked over a spec with *every* conditional source supplied: `assembled()` leaves them all
    // `None`, so a conditional mount such as the ssh-config one would be invisible to this test and
    // could stay unlisted. A conditional mount is exactly the kind that gets forgotten, so the
    // guard must see them all.
    let spec = assembled_with_every_conditional_mount();
    let project = Path::new("/home/u/proj");
    let home = Path::new(SANDBOX_HOME);
    for mount in &spec.mounts {
        let dest = mount.dest();
        // The project is mounted at its own runtime path, and the `[open]` destinations (and
        // the pins above them) are runtime-derived *under* the home — which is listed, so a
        // config bind that overlaps them is already caught by it.
        if dest == project || (dest.starts_with(home) && dest != home) {
            continue;
        }
        // The `/opt` pin is emitted before the config binds and therefore shadows none of them;
        // see the const's own note.
        if dest == Path::new(OPT_DIR) {
            continue;
        }
        // One read-only bind per neighbouring app under the shared-pool root, whose name is
        // runtime-derived. The root is listed, so a config bind overlapping any of them is caught
        // by it, exactly as for the home's runtime-derived destinations above.
        if dest.starts_with(MISE_SHARED_INCAGE) && dest != Path::new(MISE_SHARED_INCAGE) {
            continue;
        }
        assert!(
            STRUCTURAL_DESTS
                .iter()
                .chain(LAUNCHER_DESTS)
                .any(|s| Path::new(s) == dest),
            "structural mount destination {dest:?} is not in STRUCTURAL_DESTS, nor in \
             LAUNCHER_DESTS for one some launches make — list it, or the bind-nesting warning will \
             not catch a config bind that overlaps it"
        );
    }
}

#[test]
fn structural_symlinks_lists_every_link_assemble_emits() {
    // A bind containing a link sbx creates can never be established, so the rule that drops one
    // reads this list; a new structural symlink missing from it would let such a bind through to a
    // launch that fails in bwrap. Walked over the same fully-conditional spec as the list above.
    let spec = assembled_with_every_conditional_mount();
    for mount in &spec.mounts {
        let dest = mount.dest();
        let listed = STRUCTURAL_DESTS.iter().any(|s| Path::new(s) == dest);
        let is_link = matches!(mount, crate::sandbox::spec::Mount::Symlink { .. });
        if listed {
            assert_eq!(
                STRUCTURAL_SYMLINKS.iter().any(|s| Path::new(s) == dest),
                is_link,
                "{dest:?}: STRUCTURAL_SYMLINKS must list exactly the structural links"
            );
        }
    }
}

/// A link the host has where sbx mounts drops the bind that holds it, in either mode, and the note
/// says what stands there. The file it leads to, mounted on by its own path, does not.
#[test]
fn a_link_of_the_host_where_sbx_mounts_drops_the_bind_that_holds_it() {
    use super::nesting::launch_unestablishable_bind_warning;
    let tmp = TmpDir::new();
    let (file, link) = (tmp.path().join("file"), tmp.path().join("link"));
    std::fs::write(&file, b"").unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    for writable in [false, true] {
        let note = |at: &Path| launch_unestablishable_bind_warning(tmp.path(), writable, [at]);
        let said = note(&link).expect("a mount cannot stand on a link");
        assert!(said.contains("is a symbolic link on this host"), "{said}");
        assert_eq!(note(&file), None);
    }
}

/// A path sbx mounts on that cannot be looked at is not taken for one that is merely absent.
///
/// Absent, a writable bind gets its mountpoint created inside it, as far as the nearest directory
/// above lets this uid write. But under a file, or under a directory this uid may not search, the
/// path cannot be looked at, and nothing can be created there either: read as absent, the nearest
/// entry above it would be asked for a write instead, a file or a write-only directory would say
/// yes, and the bind would be kept for a launch that bwrap then refuses.
#[test]
fn a_mountpoint_that_cannot_be_looked_at_drops_the_bind_that_holds_it() {
    use super::nesting::launch_unestablishable_bind_warning;
    let tmp = TmpDir::new();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let under_a_file = file.join("x");
    assert!(
        launch_unestablishable_bind_warning(tmp.path(), true, [under_a_file.as_path()]).is_some(),
        "a mountpoint under a file is kept"
    );

    // SAFETY: `geteuid` reads this process's credentials and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        skip_incapable!("running as root, which searches a directory whatever its mode");
        return;
    }
    let locked = tmp.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o200)).unwrap();
    let under_a_locked_dir = locked.join("x");
    let kept =
        launch_unestablishable_bind_warning(tmp.path(), true, [under_a_locked_dir.as_path()])
            .is_none();
    // Searchable again whatever happened, so the fixture can be removed after a red run.
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        !kept,
        "a mountpoint under a directory this uid may not search is kept"
    );
}

/// A launcher destination blocks a bind only on a launch that mounts it: `/run` holds the audio
/// socket when audio is on and nothing of sbx's otherwise.
#[test]
fn a_launcher_destination_blocks_a_bind_only_on_the_launch_that_mounts_it() {
    use super::nesting::{Room, blocked_launcher_dest};
    let creatable = |_: &Path| Room::Creatable;
    let pulse = Path::new(super::super::audio::CAGE_SOCK);
    assert_eq!(
        blocked_launcher_dest(Path::new("/run"), false, [pulse], creatable),
        Some(pulse)
    );
    assert_eq!(
        blocked_launcher_dest(Path::new("/run"), false, [], creatable),
        None,
        "a launch that mounts nothing under the bind leaves it alone"
    );
    assert_eq!(
        blocked_launcher_dest(Path::new("/run"), true, [pulse], creatable),
        None,
        "a writable bind has the mountpoint created in it where the host allows"
    );
    assert_eq!(
        blocked_launcher_dest(Path::new("/run"), true, [pulse], |_| Room::Missing),
        Some(pulse),
        "and not where the host refuses this uid the write"
    );
    // A destination under a structural mount inside the bind is made in that mount.
    let under_tmp = Path::new("/tmp/sbx-egress.sock");
    assert_eq!(
        blocked_launcher_dest(Path::new("/"), false, [under_tmp], |_| Room::Missing),
        None
    );
}

/// What a bind holding one of sbx's own mounts can make room for, decided without a host.
#[test]
fn a_bind_that_cannot_hold_an_sbx_mount_is_named_by_the_path_that_blocks_it() {
    use super::nesting::{Room, blocking_dest};
    let present = |_: &Path| Room::Present;
    // A host whose `/etc/ssl` carries the Debian bundle but not the NixOS one, in a directory this
    // uid may not write.
    let debian = |p: &Path| {
        if p == Path::new(CAGE_CA_BUNDLE) {
            Room::Missing
        } else {
            Room::Present
        }
    };
    assert_eq!(
        blocking_dest(Path::new("/etc/ssl"), false, false, debian),
        Some(CAGE_CA_BUNDLE),
        "the missing file blocks, not the first one listed"
    );
    // A host carrying both: nothing needs creating, so the bind is established.
    assert_eq!(
        blocking_dest(Path::new("/etc/ssl"), false, false, present),
        None
    );
    // A link blocks whatever the host holds.
    assert_eq!(
        blocking_dest(Path::new("/etc"), false, false, present),
        Some(CAGE_LOCALTIME)
    );
    // So does one the host has where sbx mounts, in either mode.
    for writable in [false, true] {
        assert_eq!(
            blocking_dest(Path::new("/var/lib"), writable, false, |_| Room::Link),
            Some("/var/lib/dbus/machine-id"),
            "a mount cannot stand on a link of the host"
        );
    }
    // A declared distribution supplies its own `/etc/localtime`, so it no longer blocks.
    assert_eq!(blocking_dest(Path::new("/etc"), false, true, present), None);
    // Only an ancestor is concerned: the structural path itself, or a path beside it, is not.
    assert_eq!(
        blocking_dest(Path::new(CAGE_CA_BUNDLE), false, false, |_| Room::Missing),
        None
    );
    assert_eq!(
        blocking_dest(Path::new("/etc/company-ca"), false, false, |_| {
            Room::Missing
        }),
        None
    );
    // Writable, a missing path blocks only where the host refuses this uid the write.
    assert_eq!(
        blocking_dest(Path::new("/etc/ssl"), true, false, debian),
        Some(CAGE_CA_BUNDLE),
        "a root-owned directory refuses the mountpoint in any mode"
    );
    let creatable = |p: &Path| {
        if p == Path::new(CAGE_CA_BUNDLE) {
            Room::Creatable
        } else {
            Room::Present
        }
    };
    assert_eq!(
        blocking_dest(Path::new("/etc/ssl"), true, false, creatable),
        None,
        "a writable bind keeps a path the host lets it create"
    );
    assert_eq!(
        blocking_dest(Path::new("/etc/ssl"), false, false, creatable),
        Some(CAGE_CA_BUNDLE),
        "a read-only bind creates nothing, whatever the host would allow"
    );
    assert_eq!(
        blocking_dest(Path::new("/etc"), true, false, present),
        Some(CAGE_LOCALTIME),
        "a link blocks in any mode"
    );
    let w = unestablishable_bind_warning(Path::new("/etc"), false, false).expect("dropped");
    assert!(
        w.contains("is dropped") && w.contains(CAGE_LOCALTIME),
        "{w}"
    );
}

/// A destination whose name the file already maps gets no second line: the built-in one wins the
/// lookup, so a later line would only mislead a reader into thinking it took effect.
#[test]
fn a_hosts_line_is_never_written_for_a_name_the_file_already_maps() {
    use std::net::Ipv4Addr;
    let dest = |host: &str, addr, map_name| super::super::egress::TcpDestination {
        host: host.to_string(),
        ports: vec![5432],
        cage_addr: addr,
        map_name,
    };
    let h = hosts_contents(
        "sbx-agy",
        &[
            dest("db.internal", Ipv4Addr::new(127, 0, 0, 2), true),
            // Both of these are already on the built-in lines.
            dest("localhost", Ipv4Addr::LOCALHOST, true),
            dest("sbx-agy", Ipv4Addr::new(127, 0, 0, 3), true),
        ],
    );

    assert!(h.contains("127.0.0.2\tdb.internal\n"), "{h}");
    assert_eq!(
        h.lines()
            .filter(|l| l.split_whitespace().any(|f| f == "localhost"))
            .count(),
        2,
        "only the two built-in lines may name localhost: {h}"
    );
    assert!(
        !h.contains("127.0.0.3"),
        "the hostname must not be repointed: {h}"
    );
}

#[test]
fn assemble_binds_a_read_only_hosts_file() {
    // A hermetic cage has no `/etc/hosts`; without it a tool resolving the *name* `localhost`
    // (e.g. to bind an internal server on it) falls through to DNS, which the empty netns has
    // no resolver for, and fails hard. The bind must be read-only from the synthetic source,
    // so the agent cannot rewrite the name resolution it depends on.
    let spec = assembled();
    let hosts = spec
        .mounts
        .iter()
        .find(|m| m.dest() == Path::new("/etc/hosts"))
        .expect("a /etc/hosts mount is emitted");
    match hosts {
        Mount::RoBind { src, .. } => assert_eq!(
            src.as_path(),
            Path::new("/data/sbx/projects/abc/etc/hosts"),
            "bound from the synthetic source"
        ),
        other => panic!("/etc/hosts must be a read-only bind, got {other:?}"),
    }
}

/// The generated ssh config is mounted only when something needs it, and then read-only from
/// the synthetic source — the agent may override it from its own `~/.ssh/config` (this is the
/// lowest-precedence file ssh reads), but it cannot rewrite the one the cage was handed.
#[test]
fn the_ssh_config_is_mounted_read_only_and_only_when_needed() {
    let bare = assembled();
    assert!(
        !bare
            .mounts
            .iter()
            .any(|m| m.dest() == Path::new(SSH_CONFIG_INCAGE)),
        "no CONNECT-only destination, no file"
    );

    let src = Path::new("/data/sbx/projects/abc/etc/ssh_config");
    let spec = assembled_with_ssh_config(Some(src));
    let mount = spec
        .mounts
        .iter()
        .find(|m| m.dest() == Path::new(SSH_CONFIG_INCAGE))
        .expect("the ssh config is mounted");
    match mount {
        Mount::RoBind { src: got, .. } => assert_eq!(got.as_path(), src),
        other => panic!("the ssh config must be a read-only bind, got {other:?}"),
    }
}

#[test]
fn the_synthetic_hosts_maps_localhost_and_the_cage_hostname() {
    let h = hosts_contents("sbx-agy", &[]);
    assert!(
        h.contains("127.0.0.1\tlocalhost"),
        "localhost → IPv4 loopback: {h:?}"
    );
    assert!(
        h.contains("::1\tlocalhost"),
        "localhost → IPv6 loopback: {h:?}"
    );
    assert!(
        h.contains("sbx-agy"),
        "the cage's own hostname resolves too: {h:?}"
    );
    // Every entry maps to loopback — no host address is ever written into the cage.
    for line in h.lines() {
        assert!(
            line.starts_with("127.0.0.1") || line.starts_with("::1"),
            "every /etc/hosts entry maps to loopback: {line:?}"
        );
    }
}

#[test]
fn the_synthetic_machine_id_is_systemd_shaped_deterministic_and_per_home() {
    let a1 = machine_id_contents(Path::new("/data/sbx/apps/demo-app/home"));
    let a2 = machine_id_contents(Path::new("/data/sbx/apps/demo-app/home"));
    let b = machine_id_contents(Path::new("/data/sbx/apps/demo-tool/home"));
    // systemd format: exactly 32 lowercase hex digits + a trailing newline.
    let body = a1.strip_suffix('\n').expect("newline-terminated");
    assert_eq!(body.len(), 32, "32 hex digits: {a1:?}");
    assert!(
        body.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "lowercase hex only: {a1:?}"
    );
    // Never the degenerate all-cages id (sha256 of an empty string, truncated) a fingerprinting
    // app produces when the file is absent — the whole reason this exists. Computed rather than
    // written out: a literal of the wrong length could not equal a body asserted to be 32
    // characters above, and the comparison would not fail whatever the function did.
    let degenerate: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(b"")[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    assert_eq!(
        degenerate.len(),
        32,
        "the sentinel is the same width as a body"
    );
    assert_ne!(body, degenerate, "the all-cages id: {a1:?}");
    // Deterministic per home (stable across launches) and unique across homes.
    assert_eq!(a1, a2, "same home → same id across launches");
    assert_ne!(a1, b, "a different home → a different id");
}

#[test]
fn assemble_binds_a_read_only_machine_id_at_both_conventional_paths() {
    // A hermetic cage carries no `/etc/machine-id`, `/var/lib/dbus/machine-id`, or MAC, so a
    // desktop app fingerprinting the machine hashes an empty string — the same id in every cage.
    // Both conventional paths are bound read-only from the one synthetic source, so the agent
    // cannot forge its own machine identity.
    let spec = assembled();
    for dest in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        let m = spec
            .mounts
            .iter()
            .find(|m| m.dest() == Path::new(dest))
            .unwrap_or_else(|| panic!("a {dest} mount is emitted"));
        match m {
            Mount::RoBind { src, .. } => assert_eq!(
                src.as_path(),
                Path::new("/data/sbx/projects/abc/etc/machine-id"),
                "{dest} bound from the synthetic source"
            ),
            other => panic!("{dest} must be a read-only bind, got {other:?}"),
        }
    }
}

#[test]
fn a_nesting_note_writes_the_host_home_as_a_tilde_and_leaves_the_rest() {
    use super::nesting::elided;
    let home = Path::new("/home/u");

    // Under the home: the prefix goes, what identifies the bind stays. This is what keeps the note
    // inside `config show`'s compact contract (counts by default) and keeps a machine's user out of
    // a pasted transcript.
    assert_eq!(
        elided(Path::new("/home/u/work/src"), Some(home)),
        "~/work/src"
    );
    // The home itself is the whole path.
    assert_eq!(elided(home, Some(home)), "~");
    // A sibling that merely shares a textual prefix is not under the home and stays verbatim —
    // `strip_prefix` compares components, which is the difference that matters here.
    assert_eq!(
        elided(Path::new("/home/user2/x"), Some(home)),
        "/home/user2/x"
    );
    // Outside the home, and with no home at all, the path is shown as it is.
    assert_eq!(elided(Path::new("/etc"), Some(home)), "/etc");
    assert_eq!(elided(Path::new("/etc"), None), "/etc");
    // A `HOME` of `/` is a prefix of every absolute path, so eliding it would replace the whole
    // tree with `~` and say nothing. Left alone.
    assert_eq!(elided(Path::new("/etc"), Some(Path::new("/"))), "/etc");
}

/// A bind that contains several of sbx's own mounts is told about more than the first.
///
/// Each of them is a path inside the bind that the cage shows as sbx's rather than the bind's, and
/// a note naming one reads as if that were the only one. The names stop after a few, with a count
/// of the rest, since a bind of `/` contains every one of them.
#[test]
fn a_bind_containing_several_sbx_mounts_names_more_than_the_first() {
    let etc = structural_nesting_warning(Path::new("/etc"), false, None).expect("a nesting note");
    assert!(etc.contains("`/etc/group`"), "{etc}");
    let root = structural_nesting_warning(Path::new("/"), false, None).expect("a nesting note");
    assert!(root.contains(" more"), "{root}");
    // A mount inside another of sbx's is mounted over sbx's, not over the bind, so `/opt` names
    // `/opt/sbx` alone, and not what sbx mounts inside it.
    let opt = structural_nesting_warning(Path::new("/opt"), false, None).expect("a nesting note");
    assert!(
        opt.contains("`/opt/sbx`") && !opt.contains("`/opt/sbx/") && !opt.contains(" more"),
        "{opt}"
    );
}

/// A bind aimed at one of the launcher's own destinations is named, not silently replaced.
///
/// The launcher appends its binds after the config's, so a `[[binds]]` at one of them is shadowed
/// the same way a bind under `/nix` is. Most of what it binds sits under `/tmp` or `/opt/sbx`, both
/// structural; what it binds elsewhere, and the ssh client configuration, are mounted by some
/// launches only, and the warning says so. Two lists rather than one because `STRUCTURAL_DESTS` also
/// carries the distribution-mountpoint contract, and names what every launch mounts.
#[test]
fn a_bind_at_one_of_the_launchers_own_destinations_is_named() {
    for dest in [
        "/etc/asound.conf",
        "/etc/ssh/ssh_config",
        "/run/sbx-pulse",
        "/run/sbx-portal",
        "/run/sbx-nvidia",
        "/run/sbx-programs",
        "/run/sbx-state",
    ] {
        let w = structural_nesting_warning(Path::new(dest), false, None).unwrap_or_else(|| {
            panic!("`{dest}` is bound by the launch and would replace this bind without a word")
        });
        assert!(
            w.contains("over it on a launch that uses that mount"),
            "{w}"
        );
    }
    // So is a bind around them, and one around a mount every launch makes is told so plainly.
    let around = |dest: &str| {
        structural_nesting_warning(Path::new(dest), false, None).expect("a nesting note")
    };
    let ssh = around("/etc/ssh");
    assert!(ssh.contains("on a launch that uses that mount"), "{ssh}");
    let run = around("/run");
    assert!(run.contains("on a launch that uses those mounts"), "{run}");
    for always in ["/etc", "/etc/ssl"] {
        let w = around(always);
        assert!(!w.contains("on a launch"), "{w}");
    }
    // The ones already covered keep being covered, by the structural root that contains them.
    for covered in ["/tmp/sbx-egress.sock", "/opt/sbx/egress-ca.pem"] {
        assert!(structural_nesting_warning(Path::new(covered), false, None).is_some());
    }
    // And an unrelated path is still not a conflict.
    assert!(structural_nesting_warning(Path::new("/run/user/1000"), false, None).is_none());
}

/// The contract's question and the warning's answer agree: a bind the cage never sees is one the
/// warning names, and a bind the cage does see is listed.
///
/// The project case is the one that matters most: a read-only bind inside the project is covered
/// by the project's read-write mount, so a write there reaches the host, and a contract naming it
/// read-only would tell a process the opposite.
#[test]
fn a_bind_reaches_the_cage_only_where_no_later_mount_covers_it() {
    let project = Path::new("/home/u/work/api");
    for covered in [
        "/home/u/work/api",
        "/home/u/work/api/vendor",
        "/tmp/scratch",
        "/nix",
    ] {
        assert!(
            !bind_reaches_the_cage(Path::new(covered), Some(project)),
            "`{covered}` is covered by a later mount"
        );
    }
    // The exact structural collision is the one case the warning passes over: there the
    // structural mount is what the cage finds, which is not the bind.
    assert!(structural_nesting_warning(Path::new("/nix"), false, Some(project)).is_none());
    for shadowed in ["/home/u/work/api/vendor", "/tmp/scratch"] {
        assert!(
            structural_nesting_warning(Path::new(shadowed), false, Some(project)).is_some(),
            "the host is told about `{shadowed}` too"
        );
    }

    for seen in ["/etc/company-ca", "/home/u", "/home/u/work/api-docs"] {
        assert!(
            bind_reaches_the_cage(Path::new(seen), Some(project)),
            "`{seen}` is what the cage finds at that path"
        );
    }
}

/// A mount only some launches make replaces a bind on those alone, and a mask laid over part of a
/// bind, or a directory held above it, replaces none.
#[test]
fn a_mount_of_this_launch_replaces_the_bind_at_its_path() {
    let over = |dest: &str, mounted: &[&str]| {
        launch_mount_over(Path::new(dest), mounted.iter().map(Path::new))
    };
    for dest in ["/etc/ssh/ssh_config", "/etc/asound.conf", "/run/sbx-pulse"] {
        assert!(
            bind_reaches_the_cage(Path::new(dest), None),
            "`{dest}` is mounted by some launches only"
        );
        assert!(over(dest, &["/tmp/sbx-egress.sock", dest]));
        assert!(!over(dest, &["/tmp/sbx-egress.sock"]));
    }
    assert!(over("/run/sbx-nvidia/lib/x", &["/run/sbx-nvidia/lib"]));
    assert!(!over("/run/sbx-nvidia", &["/run/sbx-nvidia/lib"]));
    assert!(!over("/srv/work/ref", &["/srv/work", "/srv/work/ref"]));
}

/// The ssh client configuration is mounted only for a `tcp://` destination that needs it, so a bind
/// of `/etc/ssh` on a host without one is dropped on that launch and on no other.
#[test]
fn a_bind_around_the_ssh_configuration_is_dropped_only_where_it_is_mounted() {
    use super::nesting::{Room, blocked_launcher_dest, blocking_dest};
    let ssh = Path::new("/etc/ssh");
    assert_eq!(blocking_dest(ssh, false, false, |_| Room::Missing), None);
    let config = Path::new(SSH_CONFIG_INCAGE);
    assert_eq!(
        blocked_launcher_dest(ssh, false, [config], |_| Room::Missing),
        Some(config)
    );
}

#[test]
fn structural_nesting_warning_flags_only_a_nesting_overlap() {
    // A descendant of a structural mount is shadowed by it.
    let w = structural_nesting_warning(Path::new("/tmp/secrets"), false, None)
        .expect("descendant warns");
    assert!(w.contains("shadowed"), "descendant message: {w}");
    assert!(w.contains("/tmp"));
    // A non-`/dev` shadowed bind carries no device hint.
    assert!(!w.contains("[devices]"), "no device hint off /dev: {w}");

    // A `/dev/*` bind is shadowed AND steered to `[devices]` (the field that actually exposes a
    // device with device access — a plain bind would be visible but `nodev`).
    let w = structural_nesting_warning(Path::new("/dev/dri"), false, None).expect("/dev/* warns");
    assert!(w.contains("shadowed"), "/dev message: {w}");
    assert!(
        w.contains("[devices]"),
        "a /dev/* bind must be steered to [devices]: {w}"
    );

    // An ancestor of structural files over-exposes the directory around them.
    let w = structural_nesting_warning(Path::new("/etc"), false, None).expect("ancestor warns");
    assert!(w.contains("contains"), "ancestor message: {w}");
    // A read-only ancestor says nothing about writing.
    assert!(
        !w.contains("write through"),
        "ro ancestor must not mention writing: {w}"
    );

    // A read-write ancestor additionally flags the host write-through.
    let w = structural_nesting_warning(Path::new("/etc"), true, None).expect("rw ancestor warns");
    assert!(
        w.contains("write through"),
        "a rw ancestor bind must flag host write-through: {w}"
    );

    // An exact match is reconciled by `assemble` (the structural mount wins) — not a footgun.
    assert!(structural_nesting_warning(Path::new("/nix"), false, None).is_none());
    assert!(structural_nesting_warning(Path::new("/etc/passwd"), true, None).is_none());

    // A path that neither contains nor sits under any structural mount is fine. `/etcdata`
    // shares a textual prefix with `/etc/...` but not a path lineage, so it must not warn.
    assert!(structural_nesting_warning(Path::new("/srv/data"), true, None).is_none());
    assert!(structural_nesting_warning(Path::new("/etcdata"), false, None).is_none());
    assert!(structural_nesting_warning(Path::new("/home/u/proj"), false, None).is_none());
}

#[test]
fn assemble_emits_the_zones_in_order_with_correct_modes() {
    let spec = assembled();
    let argv = super::super::argv::to_argv(&spec);
    let text: Vec<String> = argv
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    // the store at /nix is a read-only bind of the shared store here.
    let nix = text.iter().position(|s| s == "/nix").unwrap();
    assert_eq!(text[nix - 1], "/data/sbx/store/nix");
    assert_eq!(text[nix - 2], "--ro-bind");
    // the standard interpreter is the nix-ld shim, read-only
    let interp = text.iter().position(|s| s == LOADER_DEST).unwrap();
    assert_eq!(text[interp - 1], "/store/nix-ld/libexec/nix-ld");
    assert_eq!(text[interp - 2], "--ro-bind");

    // the two read-write binds, in order: the home, then the project at its
    // own absolute path.
    let binds: Vec<usize> = text
        .iter()
        .enumerate()
        .filter(|(_, s)| *s == "--bind")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(binds.len(), 2, "exactly two read-write binds");
    assert_eq!(text[binds[0] + 2], "/home/sandbox");
    assert_eq!(text[binds[1] + 1], "/home/u/proj");
    assert_eq!(text[binds[1] + 2], "/home/u/proj");

    // synthetic identity is read-only
    let passwd = text.iter().position(|s| s == "/etc/passwd").unwrap();
    assert_eq!(text[passwd - 1], "/data/sbx/projects/abc/etc/passwd");
    assert_eq!(text[passwd - 2], "--ro-bind");

    // TLS is hermetic — the CA bundle is a firm bind of sbx's cacert (not the host's);
    // only DNS stays best-effort.
    let ssl = text
        .iter()
        .position(|s| s == "/etc/ssl/certs/ca-bundle.crt")
        .unwrap();
    assert_eq!(text[ssl - 1], "/store/cacert/etc/ssl/certs/ca-bundle.crt");
    assert_eq!(text[ssl - 2], "--ro-bind");
    let resolv = text.iter().position(|s| s == "/etc/resolv.conf").unwrap();
    assert_eq!(text[resolv - 1], "--ro-bind-try");
}

#[test]
fn assemble_binds_a_device_after_the_minimal_dev() {
    // A `[devices]` grant becomes a `--dev-bind-try` of the host device at its own path, emitted
    // *after* the minimal `--dev` so the real device layers over the hostless default rather than
    // being shadowed by it. Both granted devices must be present, each after the `--dev`.
    let paths = base_paths();
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let devices = [PathBuf::from("/dev/dri"), PathBuf::from("/dev/kvm")];
    let spec = assemble(
        &paths,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        &devices,
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec");
    let text: Vec<String> = super::super::argv::to_argv(&spec)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let dev = text
        .iter()
        .position(|s| s == "--dev")
        .expect("--dev present");
    for d in ["/dev/dri", "/dev/kvm"] {
        let src = text
            .iter()
            .position(|s| s == d)
            .unwrap_or_else(|| panic!("{d} not bound"));
        assert_eq!(text[src - 1], "--dev-bind-try", "{d} is a device bind");
        assert_eq!(
            text[src + 1],
            d,
            "{d} is bound at its own path (src == dest)"
        );
        assert!(src > dev, "{d} must be bound after the minimal --dev");
    }
}

#[test]
fn the_cage_trusts_sbx_own_ca_bundle_not_the_host() {
    // sbx's CA bundle is bound at both standard certificate paths (the NixOS and the
    // Debian/OpenSSL conventions), so the cage's TLS trust comes from sbx's store rather
    // than whatever the host happens to carry — and the host's own `/etc/ssl` is never a
    // bind source, so the cage cannot see it.
    let spec = assembled();
    let argv = super::super::argv::to_argv(&spec);
    let text: Vec<String> = argv
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    for dest in [
        "/etc/ssl/certs/ca-bundle.crt",
        "/etc/ssl/certs/ca-certificates.crt",
    ] {
        let i = text
            .iter()
            .position(|s| s == dest)
            .unwrap_or_else(|| panic!("{dest} not bound"));
        assert_eq!(
            text[i - 1],
            "/store/cacert/etc/ssl/certs/ca-bundle.crt",
            "{dest} must be sbx's cacert bundle, not the host's"
        );
        assert_eq!(text[i - 2], "--ro-bind", "{dest} must be a firm bind");
    }
    // the host's `/etc/ssl` is never a bind source (no `--ro-bind*` whose source is the
    // host tree), so the cage cannot see the host's certificates.
    assert!(
        !text.iter().any(|s| s == "/etc/ssl"),
        "the host's /etc/ssl must not be bound"
    );
}

#[test]
fn cacert_env_names_sbx_bundle_under_every_ca_key() {
    // One source of truth: the keys sbx sets equal the egress key set, each pointing at
    // sbx's in-cage bundle.
    let env = cacert_env();
    assert_eq!(env.len(), super::super::egress::CA_FILE_ENV_KEYS.len());
    for (k, v) in &env {
        assert!(
            super::super::egress::CA_FILE_ENV_KEYS.contains(&k.as_str()),
            "unexpected CA key {k}"
        );
        assert_eq!(v, CAGE_CA_BUNDLE, "{k} must name sbx's bundle");
    }
}

#[test]
fn assemble_builds_a_hermetic_environment() {
    let spec = assembled();
    let joined = env_strings(&spec);

    let path_i = joined.iter().position(|s| s == "PATH").unwrap();
    // the URL router leads, ahead of every writable directory; mise's shims dir sits between
    // the (here empty) declared tools and the base userland, so an agent-activated tool
    // surfaces ahead of base on a name clash; the synthetic `/usr/bin` (env + xdg-open) trails,
    // and `/opt/sbx/bin` trails both so the declared-operations client resolves by the name
    // the cage's own contract tells an agent to type.
    assert_eq!(
        joined[path_i + 1],
        "/opt/sbx/open:/home/sandbox/.local/share/mise/shims:/store/bash/bin:/store/coreutils/bin:/usr/bin:/opt/sbx/bin"
    );
    // foreign binaries reach the base glibc through the nix-ld shim, never the
    // global LD_LIBRARY_PATH (which would skew a differently-pinned nix tool)
    let nix_ld_i = joined.iter().position(|s| s == "NIX_LD").unwrap();
    assert_eq!(
        joined[nix_ld_i + 1],
        "/nix/store/glibc/lib/ld-linux-x86-64.so.2"
    );
    let nix_ld_lp_i = joined
        .iter()
        .position(|s| s == "NIX_LD_LIBRARY_PATH")
        .unwrap();
    assert_eq!(
        joined[nix_ld_lp_i + 1],
        "/nix/store/glibc/lib:/nix/store/gcc/lib"
    );
    assert!(
        !joined.iter().any(|s| s == "LD_LIBRARY_PATH"),
        "the base glibc must not be exposed on the global LD_LIBRARY_PATH"
    );
    let home_i = joined.iter().position(|s| s == "HOME").unwrap();
    assert_eq!(joined[home_i + 1], "/home/sandbox");
    // the passthrough variable survived
    assert!(joined.iter().any(|s| s == "TERM"));
    // the sandbox-awareness handles are present: a process can tell it is caged, and
    // find the in-cage contract describing its posture
    let sandbox_i = joined.iter().position(|s| s == "SBX_SANDBOX").unwrap();
    assert_eq!(joined[sandbox_i + 1], "1");
    let contract_i = joined.iter().position(|s| s == "SBX_CONTRACT").unwrap();
    assert_eq!(
        joined[contract_i + 1],
        super::super::contract::CONTRACT_INCAGE
    );
    let summary_i = joined
        .iter()
        .position(|s| s == "SBX_CONTRACT_SUMMARY")
        .unwrap();
    assert_eq!(
        joined[summary_i + 1],
        super::super::contract::CONTRACT_SUMMARY_INCAGE
    );
}

#[test]
fn the_contract_is_bound_read_only() {
    // The contract describes what the cage's network permits; it must be a read-only
    // bind from the synthetic source, so the agent cannot rewrite the contract it is
    // told to read.
    // Key off the bind *source* — unique in the argv — since the in-cage destination
    // path is also the value of the `SBX_CONTRACT` environment variable.
    let argv = argv_strings(&assembled());
    let src = argv
        .iter()
        .position(|s| s == "/store/contract.md")
        .expect("the contract is bound");
    assert_eq!(argv[src - 1], "--ro-bind", "the contract must be read-only");
    assert_eq!(
        argv[src + 1],
        super::super::contract::CONTRACT_INCAGE,
        "contract bound at the in-cage contract path"
    );
}

#[test]
fn the_contract_summary_is_bound_read_only() {
    // The summary is handed to the agent as an instruction, so the agent must not be able to
    // rewrite what it is told: a read-only bind from the synthetic source, like the contract.
    let argv = argv_strings(&assembled());
    let src = argv
        .iter()
        .position(|s| s == "/store/contract-summary.md")
        .expect("the summary is bound");
    assert_eq!(argv[src - 1], "--ro-bind", "the summary must be read-only");
    assert_eq!(
        argv[src + 1],
        super::super::contract::CONTRACT_SUMMARY_INCAGE,
        "summary bound at the in-cage summary path"
    );
}

/// A bind inside the project is not a bind: the project is mounted over it. The launch says
/// so, because the alternative is a config line that reads as doing something and does nothing.
///
/// Asserted against the assembled mount list as well as against the warning, so the two cannot
/// drift: what makes the bind pointless is the *order* the mounts come out in, and a warning
/// that survived a changed order would be a confident statement of something untrue.
#[test]
fn a_bind_the_project_covers_is_named_rather_than_silently_lost() {
    // The project this fixture assembles for.
    let project = Path::new("/home/u/proj");
    let bind = |p: &str| crate::config::Bind {
        path: PathBuf::from(p),
        writable: false,
    };
    let binds = [
        bind("/home/u/proj/vendor"),
        bind("/home/u/proj"),
        bind("/home/u/other"),
        // A sibling whose name merely starts with the same letters is not inside it: the test
        // is about path components, not about a prefix of the string.
        bind("/home/u/proj-2/src"),
    ];

    let named: Vec<&Path> = binds
        .iter()
        .filter(|b| structural_nesting_warning(&b.path, b.writable, Some(project)).is_some())
        .map(|b| b.path.as_path())
        .collect();
    assert_eq!(
        named,
        vec![Path::new("/home/u/proj/vendor"), project],
        "only the ones the project's own mount lands on"
    );
    // The two are told apart, because the remedy differs: one bind does nothing, the other
    // says read-only and gets read-write.
    let inside = structural_nesting_warning(Path::new("/home/u/proj/vendor"), false, Some(project))
        .expect("a bind inside the project is named");
    assert!(inside.contains("sits inside the project") && inside.contains("`[fs] deny`"));
    let itself = structural_nesting_warning(project, false, Some(project))
        .expect("a bind of the project itself is named");
    assert!(itself.contains("is the project itself"));
    // With no project to compare against, the constant list is all that is checked.
    assert!(structural_nesting_warning(Path::new("/home/u/proj/vendor"), false, None).is_none());

    // And what makes them pointless is really the order assembly emits: the project comes
    // after them. Read off the argv, so a reordering has to be a deliberate edit here too.
    let argv = argv_strings(&assemble_with(&[], &binds, &[]));
    let first = |p: &str| {
        argv.iter()
            .position(|s| s == p)
            .unwrap_or_else(|| panic!("no mount at {p} in {argv:?}"))
    };
    // The project's own mount is the *last* mention of that path: the config bind of the same
    // path is emitted earlier, which is the whole point.
    let project_mount = argv
        .iter()
        .rposition(|s| s == "/home/u/proj")
        .expect("the project is mounted");
    assert!(
        first("/home/u/proj/vendor") < project_mount,
        "the project must be emitted after the bind it covers, or this warning is wrong"
    );
    assert!(
        first("/home/u/proj") < project_mount,
        "and after a config bind naming the project itself"
    );
    assert!(
        first("/home/u/other") < project_mount,
        "a bind outside it is emitted in the same place, and simply is not covered"
    );
}

#[test]
fn assemble_emits_launcher_extra_binds_after_the_structural_mounts() {
    // The egress machinery binds (the socket, the CA) must land *after* the tmpfs each sits on,
    // which would cover it otherwise, and carry their declared mode. Every one of them lands after
    // the project too: a `[fs]` mask is one, and would be covered by the tree it closes a file of.
    let paths = base_paths();
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let extra = [
        ExtraBind {
            src: PathBuf::from("/data/sbx/egress/proxy.sock"),
            dest: PathBuf::from("/tmp/sbx-egress.sock"),
            writable: true,
        },
        ExtraBind {
            src: PathBuf::from("/data/sbx/egress/ca.pem"),
            dest: PathBuf::from("/opt/sbx/egress-ca.pem"),
            writable: false,
        },
    ];
    let spec = assemble(
        &paths,
        &userland(),
        &nix_mount(),
        &overlay,
        &extra,
        &[],
        NetPolicy::Isolated,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec");
    let text: Vec<String> = super::super::argv::to_argv(&spec)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    // the socket is a read-write bind at its cage destination
    let sock = text
        .iter()
        .position(|s| s == "/tmp/sbx-egress.sock")
        .unwrap();
    assert_eq!(text[sock - 1], "/data/sbx/egress/proxy.sock");
    assert_eq!(text[sock - 2], "--bind");
    // the CA is a read-only bind
    let ca = text
        .iter()
        .position(|s| s == "/opt/sbx/egress-ca.pem")
        .unwrap();
    assert_eq!(text[ca - 1], "/data/sbx/egress/ca.pem");
    assert_eq!(text[ca - 2], "--ro-bind");
    // each comes after its own tmpfs, named by its destination: the first of the plan is `/opt`'s,
    // which precedes every other mount
    let tmpfs = |dest: &str| {
        text.windows(2)
            .position(|pair| pair[0] == "--tmpfs" && pair[1] == dest)
            .unwrap_or_else(|| panic!("no tmpfs at {dest}: {text:?}"))
    };
    let project = text
        .windows(2)
        .position(|pair| pair == ["/home/u/proj", "/home/u/proj"])
        .expect("the project is mounted at its own path");
    assert!(
        sock.min(ca) > project,
        "a launcher's mount must follow the project: {text:?}"
    );
    assert!(
        sock > tmpfs("/tmp"),
        "the socket must follow the tmpfs it sits on: {text:?}"
    );
    assert!(
        ca > tmpfs("/opt/sbx"),
        "the CA must follow the tmpfs it sits on: {text:?}"
    );
}

/// Assemble with explicit config-supplied extra env, binds, and
/// prepended tool `bin` directories.
fn assemble_with(
    extra_env: &[(String, String)],
    extra_binds: &[crate::config::Bind],
    extra_bin_paths: &[PathBuf],
) -> SandboxSpec {
    assemble_with_zone(DEFAULT_ZONE, extra_env, extra_binds, extra_bin_paths)
}

/// [`assemble_with`], with the cage's zone named — the one input the launcher resolves per
/// launch rather than deriving from the userland.
fn assemble_with_zone(
    zone: &str,
    extra_env: &[(String, String)],
    extra_binds: &[crate::config::Bind],
    extra_bin_paths: &[PathBuf],
) -> SandboxSpec {
    let paths = base_paths();
    let overlay = Overlay {
        env: extra_env,
        binds: extra_binds,
        bin_paths: extra_bin_paths,
        timezone: zone,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    assemble(
        &paths,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        &[],
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec")
}

fn argv_strings(spec: &SandboxSpec) -> Vec<String> {
    super::super::argv::to_argv(spec)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// The cage's environment as bwrap will parse it off the descriptor: the same `--setenv KEY
/// VALUE` triples, just not in the world-readable argument list. Its own helper, because the two
/// lists are genuinely different places and a test asserting on one must not read the other.
fn env_strings(spec: &SandboxSpec) -> Vec<String> {
    super::super::argv::env_args(spec)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn the_cage_carries_the_zone_database_and_a_localtime_link_naming_its_zone() {
    // Both halves, and the *shape* of each: the database is a read-only bind at the FHS path,
    // and `/etc/localtime` is a SYMLINK whose target names the zone — a resolver reads the zone
    // name off that target, so a bind of the zone file here would answer the offset and lose
    // the name. Asserted against literal argv, not against the constants, so renaming a
    // destination has to be a deliberate edit here too.
    for zone in ["UTC", "Europe/Paris"] {
        let argv = argv_strings(&assemble_with_zone(zone, &[], &[], &[]));
        let db = argv
            .iter()
            .position(|s| s == "/nix/store/tzdata/share/zoneinfo")
            .unwrap_or_else(|| panic!("the zone database must be bound ({zone}):\n{argv:?}"));
        assert_eq!(argv[db - 1], "--ro-bind", "the database is read-only");
        assert_eq!(argv[db + 1], "/usr/share/zoneinfo");
        let link = argv
            .iter()
            .position(|s| s == "/etc/localtime")
            .unwrap_or_else(|| panic!("/etc/localtime must exist ({zone}):\n{argv:?}"));
        assert_eq!(argv[link - 2], "--symlink", "/etc/localtime is a symlink");
        assert_eq!(
            argv[link - 1],
            format!("/usr/share/zoneinfo/{zone}"),
            "the link target names the zone, through the in-cage database path"
        );
        // And the variable half, which has to agree with the link: `TZ` alone would move the
        // clock without moving the name, `TZDIR` alone would leave `TZ` unresolvable.
        let env = env_strings(&assemble_with_zone(zone, &[], &[], &[]));
        let at = |key: &str| {
            let i = env.iter().position(|s| s == key).expect(key);
            env[i + 1].clone()
        };
        assert_eq!(at("TZ"), zone);
        assert_eq!(at("TZDIR"), "/usr/share/zoneinfo");
    }
}

#[test]
fn a_config_env_value_overrides_the_structural_default() {
    // a trusted config can set PATH; its value wins, and the key is not emitted
    // twice (the structural default is replaced, not appended to).
    let spec = assemble_with(&[("PATH".to_string(), "/opt/bin".to_string())], &[], &[]);
    let argv = env_strings(&spec);
    let positions: Vec<usize> = argv
        .iter()
        .enumerate()
        .filter(|(_, s)| *s == "PATH")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(positions.len(), 1, "PATH must not be duplicated");
    assert_eq!(argv[positions[0] + 1], "/opt/bin");
}

#[test]
fn declared_tool_bins_are_prepended_to_the_structural_path() {
    // a project's tools win on a name collision, so their bin dirs come first,
    // ahead of the base userland's bash/coreutils.
    let spec = assemble_with(
        &[],
        &[],
        &[
            PathBuf::from("/nix/store/node/bin"),
            PathBuf::from("/nix/store/python/bin"),
        ],
    );
    let argv = env_strings(&spec);
    let path_i = argv.iter().position(|s| s == "PATH").unwrap();
    // the URL router first (the one name the cage may not shadow), then declared tools, then
    // mise's shims, then the base userland, then the synthetic `/usr/bin` (env + xdg-open).
    assert_eq!(
        argv[path_i + 1],
        "/opt/sbx/open:/nix/store/node/bin:/nix/store/python/bin:/home/sandbox/.local/share/mise/shims:/store/bash/bin:/store/coreutils/bin:/usr/bin:/opt/sbx/bin"
    );
}

#[test]
fn the_url_router_leads_path_ahead_of_every_writable_directory() {
    // The mise shims directory lives in the writable home. Were it to precede the synthetic
    // `/usr/bin`, a process in the cage could drop its own `xdg-open` there and every later caller
    // would resolve it, the read-only bind never reached. Asserted on the emitted PATH rather than
    // on the vector that builds it, and by *position*: the router must precede the shims directory,
    // whatever else is declared.
    let spec = assemble_with(&[], &[], &[PathBuf::from("/nix/store/node/bin")]);
    let argv = env_strings(&spec);
    let path_i = argv.iter().position(|s| s == "PATH").unwrap();
    let dirs: Vec<&str> = argv[path_i + 1].split(':').collect();
    assert_eq!(
        dirs.first().copied(),
        Some(OPEN_ROUTER_DIR),
        "the router directory leads PATH"
    );
    let shims = dirs
        .iter()
        .position(|d| d.contains("mise/shims"))
        .expect("the mise shims dir is on PATH");
    assert!(
        shims > 0,
        "no writable directory may precede the router on PATH"
    );
    assert!(
        !dirs[1..].contains(&OPEN_ROUTER_DIR),
        "the router directory appears exactly once"
    );
}

#[test]
fn the_router_binds_the_same_stub_read_only_under_both_names() {
    // The router path is what PATH resolves; the FHS path stays for a caller that names
    // `/usr/bin/xdg-open` absolutely. One staged source, bound under both — a second copy
    // would be a second thing to keep in step. The PATH-resolved name comes from the bind of
    // the staged *directory*, which is why it is that source the argv carries.
    let argv = argv_strings(&assembled());
    let fhs = argv
        .iter()
        .position(|s| s == XDG_OPEN_INCAGE)
        .expect("the FHS name is synthesised");
    assert_eq!(
        argv[fhs - 1],
        "/data/sbx/projects/abc/etc/open/xdg-open",
        "the FHS name binds the staged stub"
    );
    let router = argv
        .iter()
        .position(|s| s == OPEN_ROUTER_DIR)
        .expect("the router directory is bound");
    assert_eq!(
        argv[router - 1],
        "/data/sbx/projects/abc/etc/open",
        "the router directory binds the directory that stub lives in"
    );
    assert_eq!(
        argv[router - 2],
        "--ro-bind",
        "the router directory is a read-only bind"
    );
    assert!(
        Path::new(OPEN_ROUTER_INCAGE).starts_with(OPEN_ROUTER_DIR),
        "the name PATH resolves is the one inside that directory"
    );
}

#[test]
fn every_component_of_the_router_directory_is_a_mountpoint() {
    // With `/opt/sbx/open/xdg-open` alone a mount, `/opt` and `/opt/sbx` would be ordinary
    // directories on the cage's writable root. The kernel refuses to rename a mountpoint (EBUSY)
    // but not an ancestor of one — the mounts simply travel with the directory — so in-cage code
    // could `mv /opt /opt.bak`, recreate `/opt/sbx/open/xdg-open` as its own script, and own the
    // `xdg-open` that leads PATH for every later caller. Every component down to the router
    // directory must therefore be a mount of its own, and each must be established before the one
    // below it: a child mounted first is shadowed when its parent lands on top.
    let spec = assembled();
    let dests: Vec<&Path> = spec.mounts.iter().map(|m| m.dest()).collect();
    let at = |p: &str| {
        dests
            .iter()
            .position(|d| *d == Path::new(p))
            .unwrap_or_else(|| panic!("{p} is not a mountpoint: {dests:?}"))
    };
    let (opt, sbx, open) = (at(OPT_DIR), at(SBX_INCAGE_DIR), at(OPEN_ROUTER_DIR));
    assert!(
        opt < sbx && sbx < open,
        "the chain is laid shallow-to-deep: {dests:?}"
    );
    assert!(
        matches!(&spec.mounts[open], Mount::RoBind { .. }),
        "the router directory is read-only, so the cage cannot add a second name to the \
         directory that leads PATH"
    );
}

#[test]
fn the_opt_pin_does_not_shadow_a_config_bind_under_it() {
    // The `/opt` pin exists to make the path a mountpoint, not to own what is under it, so it
    // is the one structural mount emitted *before* the config binds. A `[[binds]]` under `/opt`
    // must still land inside the cage — the pin is not allowed to buy its guarantee by making
    // declared binds disappear.
    let bind = crate::config::Bind {
        path: PathBuf::from("/opt/vendor"),
        writable: false,
    };
    let spec = assemble_with(&[], std::slice::from_ref(&bind), &[]);
    let dests: Vec<&Path> = spec.mounts.iter().map(|m| m.dest()).collect();
    let opt = dests
        .iter()
        .position(|d| *d == Path::new(OPT_DIR))
        .expect("the pin is emitted");
    let vendor = dests
        .iter()
        .position(|d| *d == Path::new("/opt/vendor"))
        .expect("the config bind survives");
    assert!(
        opt < vendor,
        "the pin precedes the config bind, so the bind mounts inside it rather than being \
         shadowed by it: {dests:?}"
    );
}

#[test]
fn every_component_of_an_open_destination_is_a_mountpoint() {
    // Same finding as the router chain, in the home: the `[open]` files are bound read-only
    // *inside* a writable bind, and a read-only bind is unmovable only at its own path. With
    // `$HOME/.local` an ordinary directory, the cage renames it, recreates
    // `$HOME/.local/share/applications` with a desktop entry of its own, and the XDG lookup —
    // which asks for that path by name — reads the forgery. Every directory between the home
    // and each destination must be a mountpoint, laid shallow-to-deep, and still read-write:
    // pinning them read-only would freeze parts of the home the cage legitimately writes.
    let spec = assembled_with_every_conditional_mount();
    let dests: Vec<&Path> = spec.mounts.iter().map(|m| m.dest()).collect();
    for rel in [
        super::super::openuri::APPLICATIONS_REL,
        super::super::openuri::MIMEAPPS_REL,
    ] {
        let dest = PathBuf::from(format!("{SANDBOX_HOME}/{rel}"));
        let leaf = dests
            .iter()
            .position(|d| *d == dest)
            .unwrap_or_else(|| panic!("{} is not bound: {dests:?}", dest.display()));
        let mut previous = dests
            .iter()
            .position(|d| *d == Path::new(SANDBOX_HOME))
            .expect("the home is bound");
        for ancestor in dest.ancestors().collect::<Vec<_>>().iter().rev() {
            if !ancestor.starts_with(SANDBOX_HOME) || *ancestor == Path::new(SANDBOX_HOME) {
                continue;
            }
            let at = dests
                .iter()
                .position(|d| d == ancestor)
                .unwrap_or_else(|| panic!("{} is not a mountpoint: {dests:?}", ancestor.display()));
            assert!(
                at > previous,
                "{} must be mounted after its parent: {dests:?}",
                ancestor.display()
            );
            previous = at;
            if at != leaf {
                assert!(
                    matches!(&spec.mounts[at], Mount::Bind { .. }),
                    "{} is pinned read-write — the home stays writable",
                    ancestor.display()
                );
            }
        }
    }
}

#[test]
fn build_spec_refuses_an_open_destination_the_cage_pointed_out_of_the_home() {
    // The pins `home_mountpoint_pins` emits are read-write binds whose *sources* are the home's
    // own `.config` and `.local/share`. Those sit below the writable home bind, so they are
    // entries in-cage code can replace with a symlink and leave behind — and the pin then binds
    // whatever the link named into the next cage, read-write. `create_dir_all` could not see
    // that: it stats through the link, finds a directory, and reports the parent made. Walking
    // the components with symlinks refused, anchored on the home's mount point, is what turns a
    // planted link into a failed launch instead of a bind of the host root at
    // `/home/sandbox/.config`.
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();

    let home = home_src(data.path(), project.path(), Runtime::ProjectDefault)
        .expect("the home path is derivable");
    std::fs::create_dir_all(&home).unwrap();
    let outside = data.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let mut open = std::collections::BTreeMap::new();
    open.insert(
        "https".to_string(),
        crate::config::OpenHandler {
            argv: vec!["firefox".to_string()],
            mode: crate::config::OpenMode::Exec,
        },
    );
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let plan = || {
        build_spec(
            data.path(),
            project.path(),
            Runtime::ProjectDefault,
            &userland(),
            &nix_mount(),
            &overlay,
            &[],
            NetPolicy::Shared,
            &Default::default(),
            &Default::default(),
            crate::sandbox::seccomp::SeccompPolicy::default(),
            &[],
            &open,
            false,
            vec![OsString::from("/bin/sh")],
        )
    };
    // The two destinations are held to the same rule as the directories above them: bubblewrap
    // makes a mountpoint where a link leads, or refuses to mount on it, according to its version.
    // Each refusal comes before what the next case plants a link at is made.
    for rel in [
        super::super::openuri::APPLICATIONS_REL,
        ".config",
        super::super::openuri::MIMEAPPS_REL,
    ] {
        let planted = home.join(rel);
        std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &planted).unwrap();
        let err = plan().expect_err("a link the cage left must fail the launch");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        let named = format!("`{}` is a symlink", planted.display());
        assert!(err.to_string().contains(&named), "{err}");
        assert!(
            planted.is_symlink(),
            "the planted link must be reported, not replaced"
        );
        std::fs::remove_file(&planted).unwrap();
    }

    // What a program of the cage wrote there itself is mounted over, and a directory is not a place
    // for a file.
    let mimeapps = home.join(super::super::openuri::MIMEAPPS_REL);
    std::fs::write(&mimeapps, b"[Default Applications]\n").unwrap();
    plan().expect("a file is mounted over");
    std::fs::remove_file(&mimeapps).unwrap();
    std::fs::create_dir(&mimeapps).unwrap();
    let err = plan().expect_err("a file cannot be mounted on a directory");
    assert!(err.to_string().contains("is a directory"), "{err}");
}

/// A mountpoint pin laid over the home is mounted from the directory the plan made, never by its
/// path. A cage of the same home that is still running can replace `.local` with a link once
/// the plan has walked it, and bubblewrap, handed the path, would mount what the link names,
/// read-write, in the cage it is setting up: the launch is refused instead. Once held, a
/// replacement reaches nothing the descriptor names.
#[test]
fn a_pin_over_the_home_is_mounted_from_the_directory_the_plan_made() {
    use std::os::unix::fs::MetadataExt;
    let data = TmpDir::new();
    let project = TmpDir::new();
    let mut open = std::collections::BTreeMap::new();
    open.insert(
        "https".to_string(),
        crate::config::OpenHandler {
            argv: vec!["firefox".to_string()],
            mode: crate::config::OpenMode::Exec,
        },
    );
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let planned = build_spec(
        data.path(),
        project.path(),
        Runtime::ProjectDefault,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        NetPolicy::Shared,
        &Default::default(),
        &Default::default(),
        crate::sandbox::seccomp::SeccompPolicy::default(),
        &[],
        &open,
        false,
        vec![OsString::from("/bin/sh")],
    )
    .expect("build spec");
    let home = home_src(data.path(), project.path(), Runtime::ProjectDefault).unwrap();
    let hold = |by_descriptor: bool| {
        held_sources(data.path(), project.path(), &planned, &[], &[], || {
            by_descriptor
        })
    };
    let sorted = |mut dests: Vec<PathBuf>| {
        dests.sort();
        dests
    };
    let pins = sorted(
        [".config", ".local", ".local/share"]
            .iter()
            .map(|rel| PathBuf::from(format!("{SANDBOX_HOME}/{rel}")))
            .collect(),
    );

    // Every pin goes to bubblewrap as a descriptor, and the cage checks each one.
    let handed = planned
        .clone()
        .with_held_sources(hold(true).expect("the pins hold"));
    let by_descriptor = handed
        .mounts
        .iter()
        .zip(handed.handed_sources())
        .filter_map(|(m, held)| held.map(|_| m.dest().to_path_buf()))
        .collect();
    assert_eq!(sorted(by_descriptor), pins, "a pin mounted by its path");
    let checked = handed
        .seen_held_sources()
        .iter()
        .map(|held| held.dest().to_path_buf())
        .collect();
    assert_eq!(sorted(checked), pins, "a pin the cage does not check");

    // A bind of a home directory elsewhere in the cage is not a pin, and is left as the plan has it.
    let mut elsewhere = planned.clone();
    elsewhere.mounts.push(Mount::Bind {
        src: home.join(".local/share"),
        dest: PathBuf::from("/opt/elsewhere"),
    });
    let held_dests = held_sources(data.path(), project.path(), &elsewhere, &[], &[], || true)
        .expect("the pins hold")
        .iter()
        .map(|held| held.dest().to_path_buf())
        .collect();
    assert_eq!(sorted(held_dests), pins, "a bind that is not a pin is held");

    // Without `--bind-fd` they go by path, as the config binds do.
    assert!(hold(false).expect("nothing to hold").is_empty());

    // The cage replaces `.local` with a link after the plan walked it: the launch is refused.
    let outside = data.join("outside");
    std::fs::create_dir_all(outside.join("share")).unwrap();
    let (local, moved) = (home.join(".local"), home.join(".local.real"));
    std::fs::rename(&local, &moved).unwrap();
    std::os::unix::fs::symlink(&outside, &local).unwrap();
    let refused = hold(true).expect_err("a pin whose source is now a link is refused");
    assert!(refused.contains("is a symlink"), "{refused}");

    // Held first and replaced after: the descriptor names the directory the plan made.
    std::fs::remove_file(&local).unwrap();
    std::fs::rename(&moved, &local).unwrap();
    let made = std::fs::metadata(&local).unwrap();
    let held = hold(true).expect("the pins hold");
    std::fs::rename(&local, &moved).unwrap();
    std::os::unix::fs::symlink(&outside, &local).unwrap();
    let local_pin = held
        .iter()
        .find(|held| held.dest() == Path::new(&format!("{SANDBOX_HOME}/.local")))
        .expect("`.local` is held");
    assert_eq!(
        local_pin.identity().unwrap(),
        format!("{}:{}", made.dev(), made.ino()),
        "the held `.local` is not the directory the plan made"
    );
}

/// The relaxation a launch hands over is the one its cage is composed with: the spec carries it as
/// given, and one nobody declared stays the whole denylist.
#[test]
fn the_seccomp_relaxation_given_is_the_one_the_spec_carries() {
    use crate::sandbox::seccomp::{SeccompPolicy, resolve_allow};
    let data = TmpDir::new();
    let project = TmpDir::new();
    let mut relaxed = SeccompPolicy::default();
    for token in ["ptrace", "clone:newns"] {
        relaxed.allow(resolve_allow(token).unwrap().0);
    }
    for policy in [relaxed, SeccompPolicy::default()] {
        let spec = build_spec(
            data.path(),
            project.path(),
            Runtime::ProjectDefault,
            &userland(),
            &nix_mount(),
            &Overlay {
                env: &[],
                binds: &[],
                bin_paths: &[],
                timezone: DEFAULT_ZONE,
                fresh_release_tokens: &[],
                ignore_project_mise: false,
                mise_files: &[],
                share_install_pools: false,
                share_project_pool: false,
                git_config_read_only: false,
            },
            &[],
            NetPolicy::Shared,
            &Default::default(),
            &Default::default(),
            policy.clone(),
            &[],
            &Default::default(),
            false,
            vec![OsString::from("/bin/sh")],
        )
        .expect("build spec");
        assert_eq!(spec.seccomp, policy);
    }
}

/// The router the launch stages carries the cage's final `PATH`, so a handler named by its program
/// resolves on the cage's package directories whoever calls `xdg-open`. Claude Desktop opens its
/// sign-in link with a reduced `PATH`, and a router that kept the caller's never found `chromium`.
/// Read off the file the launch wrote, against the `PATH` the spec gives the cage.
#[test]
fn the_staged_router_carries_the_cages_final_path() {
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();
    let mut open = std::collections::BTreeMap::new();
    open.insert(
        "https".to_string(),
        crate::config::OpenHandler {
            argv: vec!["chromium".to_string()],
            mode: crate::config::OpenMode::Exec,
        },
    );
    let browser_bin = [PathBuf::from("/store/chromium/bin")];
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &browser_bin,
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let spec = build_spec(
        data.path(),
        project.path(),
        Runtime::ProjectDefault,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        NetPolicy::Shared,
        &Default::default(),
        &Default::default(),
        crate::sandbox::seccomp::SeccompPolicy::default(),
        &[],
        &open,
        false,
        vec![OsString::from("/bin/sh")],
    )
    .expect("build spec");
    let path = spec
        .env
        .iter()
        .find(|(key, _)| key == "PATH")
        .map(|(_, value)| value.clone())
        .expect("the cage sets PATH");
    assert!(path.contains("/store/chromium/bin"), "{path}");
    let staged = spec
        .mounts
        .iter()
        .find_map(|m| match m {
            Mount::RoBind { src, dest } if dest == Path::new(OPEN_ROUTER_DIR) => {
                Some(src.join("xdg-open"))
            }
            _ => None,
        })
        .expect("the router's directory is bound");
    let router = std::fs::read_to_string(&staged).expect("the launch wrote the router");
    assert!(
        router.contains(&format!("PATH='{path}'\nexport PATH\n")),
        "the router must set the cage's final PATH before any handler runs:\n{router}"
    );
}

/// The spec of a launch from `project`, as `runtime`, whose `[open]` declares `schemes`, with every
/// file a launch stages only on a condition among those it writes.
fn staged_launch(data: &Path, project: &Path, runtime: Runtime, schemes: &[&str]) -> SandboxSpec {
    let tcp = crate::sandbox::egress::TcpPlan {
        connect_only: vec![crate::sandbox::egress::ConnectOnly {
            host: "git.example.com".to_string(),
            ports: vec![22],
        }],
        ..Default::default()
    };
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let handler = || crate::config::OpenHandler {
        argv: vec!["chromium".to_string()],
        mode: crate::config::OpenMode::Exec,
    };
    build_spec(
        data,
        project,
        runtime,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        NetPolicy::Shared,
        &Default::default(),
        &tcp,
        crate::sandbox::seccomp::SeccompPolicy::default(),
        &[],
        &schemes
            .iter()
            .map(|scheme| (scheme.to_string(), handler()))
            .collect(),
        true,
        vec![OsString::from("/bin/sh")],
    )
    .expect("build spec")
}

/// A project in one of sbx's own directories is shown to the cage read-only, and the launch says
/// so: a write there would change what sbx runs or trusts on the host. The run is a process of its
/// own, whose error stream is read and whose environment places those directories.
#[test]
fn a_project_in_one_of_sbxs_own_directories_is_mounted_read_only() {
    let ran = crate::testutil::run_alone(concat!(
        module_path!(),
        "::projects_in_sbxs_directories_and_beside_them"
    ));
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    let told = ran.stderr.matches("mounting it read-only").count();
    assert_eq!(told, 4, "once for each that is: {}", ran.stderr);
}

/// What [`a_project_in_one_of_sbxs_own_directories_is_mounted_read_only`] runs alone.
#[test]
#[ignore = "run alone, by the test that reads what it warns"]
fn projects_in_sbxs_directories_and_beside_them() {
    crate::testutil::when_run_alone(|dir| {
        let dir = std::fs::canonicalize(dir)?;
        let _lock = crate::testutil::env_lock();
        let _placed = [
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "share"),
            ("XDG_STATE_HOME", "state"),
            ("SBX_DATA_DIR", "data"),
        ]
        .map(|(key, at)| crate::testutil::EnvVar::set(key, dir.join(at)));
        for (project, written) in [
            ("config/sbx", false),
            ("config/sbx/notes", false),
            ("state/sbx/trusted", false),
            ("data/engine", false),
            ("config/sbx-notes", true),
            ("notes", true),
        ] {
            let project = dir.join(project);
            std::fs::create_dir_all(&project)?;
            let runtime = Runtime::ProjectDefault;
            let spec = staged_launch(&dir.join("data"), &project, runtime, &["https"]);
            let mounted = spec.mounts.iter().find(|m| m.dest() == project);
            let as_asked = match mounted {
                Some(Mount::Bind { .. }) => written,
                Some(Mount::RoBind { .. }) => !written,
                _ => false,
            };
            assert!(as_asked, "{}: {mounted:?}", project.display());
        }
        Ok(())
    });
}

/// The directory `spec`'s launch staged its cage's files in, read off the bind of the URL router's.
fn staged_etc(spec: &SandboxSpec) -> PathBuf {
    spec.mounts
        .iter()
        .find_map(|m| match m {
            Mount::RoBind { src, dest } if dest == Path::new(OPEN_ROUTER_DIR) => {
                src.parent().map(Path::to_path_buf)
            }
            _ => None,
        })
        .expect("the router's directory is bound")
}

/// What a cage reads in its `/etc` and through its URL router is what its own launch wrote, for as
/// long as it runs: a later launch of the same project, or of the same app from another project,
/// changes none of it, whatever its own configuration declares. Two of the sources are bound as
/// directories, where a file replaced or removed would be replaced or removed in the cage too.
#[test]
fn a_launch_changes_nothing_another_cage_has_mounted() {
    use std::os::unix::fs::MetadataExt as _;
    // Every name below the directory, with its mode and what a replacement or a write changes: the
    // inode, and the time of its last change.
    let staged = |etc: &Path| {
        let mut found = std::collections::BTreeMap::new();
        let mut dirs = vec![etc.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    dirs.push(path.clone());
                }
                let name = path.strip_prefix(etc).unwrap().display().to_string();
                let id = (meta.ino(), meta.ctime(), meta.ctime_nsec());
                found.insert(name, (id, meta.mode() & 0o7777));
            }
        }
        found
    };
    let data = TmpDir::new();
    let (here, elsewhere) = (TmpDir::new(), TmpDir::new());
    for (runtime, second) in [
        (Runtime::ProjectDefault, &here),
        (Runtime::GlobalApp("demo"), &elsewhere),
        (Runtime::ProjectApp("demo"), &here),
    ] {
        for schemes in [&["mailto"][..], &[]] {
            let etc = staged_etc(&staged_launch(
                data.path(),
                here.path(),
                runtime,
                &["https"],
            ));
            let first = staged(&etc);
            for name in [
                "applications/mimeinfo.cache",
                "bashrc",
                "contract-summary.md",
                "contract.md",
                "group",
                "hosts",
                "machine-id",
                "mimeapps.list",
                "open/xdg-open",
                "passwd",
                "resolv.conf",
                "ssh_config",
            ] {
                assert!(first.contains_key(name), "{name} is staged: {first:?}");
            }
            let later = staged_etc(&staged_launch(data.path(), second.path(), runtime, schemes));
            assert_eq!(staged(&etc), first, "{runtime:?}, then {schemes:?}");

            assert_eq!(staged(&later)["open/xdg-open"].1, 0o755, "the router runs");
            assert_eq!(
                later.join("applications").exists(),
                !schemes.is_empty(),
                "the entries are there for a launch that declares a handler, and for no other"
            );
            for scheme in schemes {
                let text = std::fs::read_to_string(later.join("mimeapps.list")).unwrap();
                assert!(
                    text.contains(scheme) && !text.contains("https"),
                    "it claims the scheme this launch declares and no other:\n{text}"
                );
            }
        }
    }
}

#[test]
fn usr_bin_env_is_symlinked_to_coreutils_env() {
    // An interpreted tool's `#!/usr/bin/env <interp>` shebang must resolve: the cage
    // synthesises `/usr/bin/env` as a symlink to coreutils' `env`, one of the FHS paths
    // beside `/bin/sh` and `/bin/bash`. bwrap creates the `/usr/bin` parent for the symlink.
    let argv = argv_strings(&assembled());
    let env = argv
        .iter()
        .position(|s| s == "/usr/bin/env")
        .expect("/usr/bin/env is synthesised");
    assert_eq!(
        argv[env - 1],
        "/store/coreutils/bin/env",
        "/usr/bin/env links to coreutils' env"
    );
    assert_eq!(argv[env - 2], "--symlink", "/usr/bin/env is a symlink");
}

#[test]
fn usr_bin_ldd_is_symlinked_to_the_base_glibcs_ldd() {
    // A program asking which C library it runs on reads `/usr/bin/ldd` by its literal path
    // rather than searching `PATH`, so a cage without the name leaves the question unanswered
    // instead of failing where the caller could handle it. The `detect-libc` a packaged Electron
    // application bundles opens exactly this path, and without it such an application can die of
    // `SIGILL` seconds into its run.
    //
    // Asserted as a symlink to the base glibc's own `ldd`, and not merely as "some `/usr/bin/ldd`
    // exists": what makes the answer true is that it is the libc the cage actually runs.
    let argv = argv_strings(&assembled());
    let ldd = argv
        .iter()
        .position(|s| s == "/usr/bin/ldd")
        .expect("/usr/bin/ldd is synthesised");
    assert_eq!(
        argv[ldd - 1],
        "/store/glibc-bin/bin/ldd",
        "/usr/bin/ldd links to the base glibc's ldd"
    );
    assert_eq!(argv[ldd - 2], "--symlink", "/usr/bin/ldd is a symlink");
}

#[test]
fn usr_bin_xdg_open_is_a_read_only_bind_of_the_stub() {
    // A tool that auto-opens a browser/file (an OAuth device-auth flow) calls
    // `xdg-open`; the hermetic cage has none, so the cage synthesises a stub at
    // `/usr/bin/xdg-open`. It is a read-only bind (not a symlink) of the staged
    // executable script, so a tool probing `$PATH` finds it and a call exits 0
    // instead of aborting the flow with "xdg-open not found".
    let argv = argv_strings(&assembled());
    let xdg = argv
        .iter()
        .position(|s| s == "/usr/bin/xdg-open")
        .expect("/usr/bin/xdg-open is synthesised");
    assert_eq!(
        argv[xdg - 1],
        "/data/sbx/projects/abc/etc/open/xdg-open",
        "/usr/bin/xdg-open binds the staged stub"
    );
    assert_eq!(
        argv[xdg - 2],
        "--ro-bind",
        "/usr/bin/xdg-open is a read-only bind"
    );
}

#[test]
fn the_staged_router_is_a_posix_sh_script_that_exits_zero() {
    // The router must be a valid `#!/bin/sh` script (the cage synthesises that path) that
    // exits 0 — the whole point is a tool calling `xdg-open` does not see a failure — and
    // surface its argument so the user can act on it. Asserted on what the module *emits*,
    // since that is the byte sequence the launch stages and binds.
    let staged = super::super::openuri::router(&Default::default(), "/cage/bin");
    assert!(
        staged.starts_with("#!/bin/sh\n"),
        "the router is a /bin/sh script"
    );
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &staged, "xdg-open", "https://example.com/verify"])
        .output()
        .expect("run the router");
    assert!(
        out.status.success(),
        "it exits 0 so the caller treats the open as non-fatal: {out:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("https://example.com/verify"),
        "it surfaces the argument the tool passed: {out:?}"
    );
}

#[test]
fn bin_bash_is_symlinked_to_the_same_shell_as_bin_sh() {
    // A `#!/bin/bash` shebang must resolve in a cage with no host `/bin/bash`: the cage
    // synthesises `/bin/bash` as a symlink to the SAME nix shell `/bin/sh` points at (bash
    // selects POSIX-vs-full mode from argv[0], so one binary serves both names).
    let argv = argv_strings(&assembled());
    let bash = argv
        .iter()
        .position(|s| s == "/bin/bash")
        .expect("/bin/bash is synthesised");
    assert_eq!(
        argv[bash - 1],
        "/store/bash/bin/bash",
        "/bin/bash links to the shell binary"
    );
    assert_eq!(argv[bash - 2], "--symlink", "/bin/bash is a symlink");
    // it points at the exact same target as `/bin/sh`, not a second shell
    let sh = argv
        .iter()
        .position(|s| s == "/bin/sh")
        .expect("/bin/sh is synthesised");
    assert_eq!(
        argv[bash - 1],
        argv[sh - 1],
        "/bin/bash and /bin/sh must be the same shell binary"
    );
}

#[test]
fn the_shell_rc_is_bound_read_only_for_mise_activation() {
    // an interactive `sbx run` points bash's `--rcfile` at this path; it must be a read-only bind
    // so the agent cannot rewrite the init its own interactive shell sources.
    let argv = argv_strings(&assembled());
    let rc = argv
        .iter()
        .position(|s| s == super::SHELL_RC_INCAGE)
        .expect("the shell rc is bound");
    assert_eq!(
        argv[rc - 1],
        "/store/bashrc",
        "rc bound from the synthetic source"
    );
    assert_eq!(argv[rc - 2], "--ro-bind", "the shell rc must be read-only");
}

/// A read-only config bind for the tests.
fn ro(path: &str) -> crate::config::Bind {
    crate::config::Bind {
        path: PathBuf::from(path),
        writable: false,
    }
}

/// A read-write config bind for the tests.
fn rw(path: &str) -> crate::config::Bind {
    crate::config::Bind {
        path: PathBuf::from(path),
        writable: true,
    }
}

#[test]
fn a_config_bind_precedes_the_structural_mounts() {
    // the extra bind is emitted first, so a colliding structural mount shadows
    // it — a config bind can never displace the store or the synthetic identity.
    let spec = assemble_with(&[], &[ro("/opt/data")], &[]);
    let argv = argv_strings(&spec);
    let extra = argv.iter().position(|s| s == "/opt/data").unwrap();
    let nix = argv.iter().position(|s| s == "/nix").unwrap();
    assert!(
        extra < nix,
        "the config bind must precede the structural /nix"
    );
    assert_eq!(argv[extra - 1], "--ro-bind", "a config bind is read-only");
}

#[test]
fn a_writable_config_bind_is_a_read_write_mount() {
    // `mode = "rw"` maps to bwrap's `--bind` (read-write), while the default is `--ro-bind`.
    let spec = assemble_with(&[], &[rw("/opt/data"), ro("/opt/ref")], &[]);
    let argv = argv_strings(&spec);
    let rw_i = argv.iter().position(|s| s == "/opt/data").unwrap();
    assert_eq!(argv[rw_i - 1], "--bind", "a rw config bind is read-write");
    let ro_i = argv.iter().position(|s| s == "/opt/ref").unwrap();
    assert_eq!(argv[ro_i - 1], "--ro-bind", "a ro config bind is read-only");
}

#[test]
fn a_writable_config_bind_at_a_structural_dest_is_shadowed() {
    // The safety invariant: a config bind — even read-write — is emitted before the
    // structural mounts, so a rw bind aimed at `/nix` cannot make the store writable; the
    // structural `/nix` mount is emitted last and wins. The rw bind still appears (earlier),
    // but the structural mount shadows it at that dest.
    let spec = assemble_with(&[], &[rw("/nix")], &[]);
    let argv = argv_strings(&spec);
    // The final mount at `/nix` is the structural store bind (from `nix_mount()`), read-only
    // in this fixture — so the config rw bind did not turn the store writable.
    let last_nix = argv
        .iter()
        .enumerate()
        .rfind(|(_, s)| s.as_str() == "/nix")
        .map(|(i, _)| i)
        .unwrap();
    assert_eq!(
        argv[last_nix - 1],
        "/data/sbx/store/nix",
        "the structural store bind is the last mount at /nix"
    );
    assert_eq!(
        argv[last_nix - 2],
        "--ro-bind",
        "the store stays read-only despite a rw config bind at /nix"
    );
}

#[test]
fn an_empty_config_adds_nothing() {
    // the additive promise: no config changes nothing — the first bind is still
    // the store, and the only environment is the structural set. That set carries
    // the always-on mise self-equip variables (the cage always lets an agent drive
    // mise) and the names of the project files the cage's mise reads; they come from
    // the assembler, not the config, so an empty config still adds nothing of its own.
    let spec = assemble_with(&[], &[], &[]);
    let argv = argv_strings(&spec);
    let first_ro = argv.iter().position(|s| s == "--ro-bind").unwrap();
    assert_eq!(
        argv[first_ro + 1],
        "/data/sbx/store/nix",
        "no extra bind may precede the store"
    );
    assert_eq!(argv[first_ro + 2], "/nix", "the store binds at /nix");
    let env = env_strings(&spec);
    let setenvs: Vec<&str> = env
        .iter()
        .enumerate()
        .filter(|(_, s)| *s == "--setenv")
        .map(|(i, _)| env[i + 1].as_str())
        .collect();
    assert_eq!(
        setenvs,
        [
            "HOME",
            "PATH",
            "NIX_LD",
            "NIX_LD_LIBRARY_PATH",
            "SBX_SANDBOX",
            "SBX_CONTRACT",
            "SBX_CONTRACT_SUMMARY",
            "LOCALE_ARCHIVE",
            "LANG",
            "TZDIR",
            "TZ",
            "MISE_DATA_DIR",
            "MISE_EXPERIMENTAL",
            "MISE_YES",
            "NIX_CONFIG",
            "MISE_OVERRIDE_CONFIG_FILENAMES",
            "MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES",
            "MISE_ENV",
            "MISE_AUTO_ENV",
            "MISE_DEFAULT_CONFIG_FILENAME",
        ]
    );
}

/// What the launch decides about the project's mise files reaches the cage's environment, under the
/// path the project is mounted at, and is said last there: a configuration may write any of these
/// keys, and its list of ignored paths is kept beside the project while its other values give way.
/// A project with no such file, or whose files are honoured, is not ignored: the cage's mise is
/// given the names the trust gate covers, each under its own variable, and no other.
#[test]
fn the_cage_s_mise_reads_no_project_file_but_the_covered_ones_whatever_the_configuration_sets() {
    let nix = NixMount {
        src: PathBuf::from("/data/sbx/store/nix"),
        writable: false,
        on_btrfs: false,
    };
    let keys = [
        "MISE_IGNORED_CONFIG_PATHS",
        "MISE_OVERRIDE_CONFIG_FILENAMES",
        "MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES",
        "MISE_ENV",
        "MISE_AUTO_ENV",
        "MISE_DEFAULT_CONFIG_FILENAME",
    ];
    type Vars<'a> = &'a [(&'a str, &'a str)];
    let list = "MISE_IGNORED_CONFIG_PATHS";
    let theirs: Vars = &[
        ("MISE_OVERRIDE_CONFIG_FILENAMES", "mine.toml"),
        ("MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES", "mine"),
        ("MISE_ENV", "prod"),
        ("MISE_AUTO_ENV", "true"),
    ];
    let nowhere: Vars = &[
        (
            "MISE_OVERRIDE_CONFIG_FILENAMES",
            "/proc/sbx-no-mise-config.toml",
        ),
        ("MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES", "none"),
        ("MISE_ENV", ""),
        ("MISE_AUTO_ENV", "false"),
    ];
    // Lowest precedence first, as mise takes the list: its last name is the one that wins.
    let names = ".config/mise/config.toml:.config/mise.toml:.mise/config.toml:mise/config.toml:\
                 mise.toml:.mise.toml:mise.local.toml:.mise.local.toml";
    let covered: [(&str, &str); 5] = [
        ("MISE_OVERRIDE_CONFIG_FILENAMES", names),
        ("MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES", ".tool-versions"),
        ("MISE_ENV", ""),
        ("MISE_AUTO_ENV", "false"),
        ("MISE_DEFAULT_CONFIG_FILENAME", "mise.toml"),
    ];
    let theirs_and_list: Vec<(&str, &str)> = [
        &[(list, "/else")],
        theirs,
        &[("MISE_DEFAULT_CONFIG_FILENAME", "mine.toml")],
    ]
    .concat();
    let covered_and_list: Vec<(&str, &str)> = [&[(list, "/else")], &covered[..]].concat();
    let cases: &[(&str, bool, Vars, Vars)] = &[
        ("/srv/proj", false, &[], &covered),
        ("/srv/proj", false, &theirs_and_list, &covered_and_list),
        ("/srv/proj", true, &[], &[(list, "/srv/proj")]),
        ("/srv/proj", true, &[(list, "")], &[(list, "/srv/proj")]),
        (
            "/srv/proj",
            true,
            &[(list, "/else:/more")],
            &[(list, "/else:/more:/srv/proj")],
        ),
        // A project that holds the cage's own home, whose configuration has to stay readable.
        ("/home", true, &[], nowhere),
        ("/home", true, theirs, nowhere),
    ];
    for (project, ignore_project_mise, configured, want) in cases {
        let env: Vec<(String, String)> = configured
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        let mut paths = base_paths();
        paths.project = Path::new(project);
        let overlay = Overlay {
            env: &env,
            binds: &[],
            bin_paths: &[],
            timezone: DEFAULT_ZONE,
            fresh_release_tokens: &[],
            ignore_project_mise: *ignore_project_mise,
            mise_files: &[],
            share_install_pools: false,
            share_project_pool: false,
            git_config_read_only: false,
        };
        let cage = cage_env(&paths, &userland(), &nix, &overlay);
        let mut got: Vec<(&str, &str)> = cage
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .filter(|(key, _)| keys.contains(key))
            .collect();
        got.sort_by_key(|(key, _)| keys.iter().position(|k| k == key));
        assert_eq!(
            got, *want,
            "{project}, ignored {ignore_project_mise}, configured {configured:?}"
        );
    }

    // The files the project lists are named to its mise only when its files are honoured: a
    // project whose files are ignored, an approval pending, has none read whatever it lists.
    let listed = [
        "mise/conf.d/x.toml".to_string(),
        "mise.dev.toml".to_string(),
    ];
    for ignore_project_mise in [false, true] {
        let mut paths = base_paths();
        paths.project = Path::new("/srv/proj");
        let overlay = Overlay {
            env: &[],
            binds: &[],
            bin_paths: &[],
            timezone: DEFAULT_ZONE,
            fresh_release_tokens: &[],
            ignore_project_mise,
            mise_files: &listed,
            share_install_pools: false,
            share_project_pool: false,
            git_config_read_only: false,
        };
        let cage = cage_env(&paths, &userland(), &nix, &overlay);
        let read = cage
            .iter()
            .find(|(key, _)| key == "MISE_OVERRIDE_CONFIG_FILENAMES")
            .map(|(_, value)| value.as_str());
        let want = format!("mise/conf.d/x.toml:{names}:mise.dev.toml");
        let want = (!ignore_project_mise).then_some(want.as_str());
        assert_eq!(read, want, "ignored {ignore_project_mise}");
    }
}

#[test]
fn a_writable_nix_mount_is_a_read_write_bind_of_the_per_project_store() {
    // The open-cage posture: backed by a per-project store, `/nix` is a read-write
    // bind of it (the agent may write its own toolchain into the project's own
    // store), not the read-only bind of the shared store.
    let paths = base_paths();
    let nix = NixMount {
        src: PathBuf::from("/data/sbx/projects/abc/store/nix"),
        writable: true,
        on_btrfs: false,
    };
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let spec = assemble(
        &paths,
        &userland(),
        &nix,
        &overlay,
        &[],
        &[],
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec");
    let argv = argv_strings(&spec);

    // a read-write bind: `--bind <per-project store> /nix`, never `--ro-bind`
    let nix_pos = argv.iter().position(|s| s == "/nix").unwrap();
    assert_eq!(argv[nix_pos - 1], "/data/sbx/projects/abc/store/nix");
    assert_eq!(argv[nix_pos - 2], "--bind");
}

/// The read-only identity files have no read-write alias inside the cage, under every runtime scope:
/// nothing it mounts writable holds the directory they are staged in.
#[test]
fn synthetic_etc_lives_outside_every_writable_mount() {
    let (data, project) = (TmpDir::new(), TmpDir::new());
    for runtime in [
        Runtime::ProjectDefault,
        Runtime::GlobalApp("demo-app"),
        Runtime::ProjectApp("demo-app"),
    ] {
        let spec = staged_launch(data.path(), project.path(), runtime, &["https"]);
        let etc = staged_etc(&spec);
        let writable: Vec<&PathBuf> = spec
            .mounts
            .iter()
            .filter_map(|m| match m {
                Mount::Bind { src, .. } => Some(src),
                _ => None,
            })
            .collect();
        assert!(
            writable.iter().any(|src| src.ends_with("home")),
            "the home is one of them: {writable:?}"
        );
        for src in writable {
            assert!(
                !etc.starts_with(src),
                "synthetic /etc ({}) must not sit under a writable mount ({})",
                etc.display(),
                src.display(),
            );
        }
    }
}

#[test]
fn each_runtime_scope_keys_a_distinct_persistent_home() {
    // Isolation with teeth: the project default, a global app, a per-project app, and a
    // second app all resolve to different homes — so no two share writable state. The
    // global app's home is project-independent; the per-project app's nests under the
    // project.
    let data = Path::new("/data/sbx");
    let p1 = Path::new("/home/u/proj");
    let p2 = Path::new("/home/u/other");
    let home = |project: &Path, rt| project_runtime(data, project, rt).home_src;

    let default = home(p1, Runtime::ProjectDefault);
    let global_a = home(p1, Runtime::GlobalApp("demo-app"));
    let global_b = home(p1, Runtime::GlobalApp("other-app"));
    let proj_a = home(p1, Runtime::ProjectApp("demo-app"));

    // all four are distinct
    for (x, y) in [
        (&default, &global_a),
        (&default, &proj_a),
        (&global_a, &global_b),
        (&global_a, &proj_a),
    ] {
        assert_ne!(x, y, "runtime homes must not collide");
    }
    // a global app keeps the same home across projects; a per-project one does not
    assert_eq!(global_a, home(p2, Runtime::GlobalApp("demo-app")));
    assert_ne!(proj_a, home(p2, Runtime::ProjectApp("demo-app")));
    // the project default and a per-project app both nest under the same project dir
    let project_dir = data.join("projects").join(project_id(p1));
    assert!(default.starts_with(&project_dir));
    assert!(proj_a.starts_with(&project_dir));
    // a global app does not nest under any project dir
    assert!(!global_a.starts_with(data.join("projects")));
}

#[test]
fn synthetic_passwd_carries_the_identity_and_no_host_account() {
    let id = Identity {
        uid: 1000,
        gid: 1000,
        user: "sandbox".to_string(),
    };
    let passwd = passwd_contents(&id, SANDBOX_HOME, SANDBOX_SHELL);
    // The identity and `nobody`, and nothing else: whoever runs the tests, no host account can be
    // among the lines.
    assert_eq!(
        passwd.lines().collect::<Vec<_>>(),
        [
            "sandbox:x:1000:1000:sandbox:/home/sandbox:/bin/sh",
            "nobody:x:65534:65534:nobody:/:/sbin/nologin",
        ],
        "{passwd}"
    );
    let group = group_contents(&id);
    assert_eq!(
        group.lines().collect::<Vec<_>>(),
        ["sandbox:x:1000:", "nogroup:x:65534:"],
        "{group}"
    );
}

/// A launch's directory is its own and starts empty: whatever a process that had this pid left at
/// the name is gone, and a name already taken in it is refused rather than written over.
#[test]
fn a_launch_stages_its_files_in_an_empty_directory_only_its_owner_reads() {
    let data = TmpDir::new();
    let etc = launch_etc_numbered(data.path(), 7).unwrap();
    assert_eq!(
        etc,
        data.join("etc").join(format!("{}.7", std::process::id())),
        "the sweep reads the pid off the name"
    );
    for dir in [data.join("etc"), etc.clone()] {
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
    }
    std::fs::create_dir(etc.join("applications")).unwrap();
    std::fs::write(etc.join("applications/left"), b"").unwrap();
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(launch_etc_numbered(data.path(), 7).unwrap(), etc);
    assert_eq!(std::fs::read_dir(&etc).unwrap().count(), 0);
    assert_eq!(
        std::fs::metadata(&etc).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let id = Identity {
        uid: 4321,
        gid: 4321,
        user: "sandbox".to_string(),
    };
    let (passwd, group) = materialize_etc(&etc, &id).unwrap();
    assert!(std::fs::read_to_string(&passwd).unwrap().contains("4321"));
    assert!(std::fs::read_to_string(&group).unwrap().contains("nogroup"));
    let taken = materialize_etc(&etc, &id).expect_err("a name taken in the directory");
    assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists);
}

#[test]
fn canonicalize_project_follows_symlinks_and_requires_a_directory() {
    let base = TmpDir::new();
    let real = base.join("real");
    std::fs::create_dir(&real).unwrap();
    let link = base.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    // a symlink to the dir resolves to the real path (TOCTOU pin)
    assert_eq!(
        canonicalize_project(&link).unwrap(),
        real.canonicalize().unwrap()
    );

    // a file is rejected, by the directory check rather than by anything else that could fail
    let file = base.join("file");
    std::fs::write(&file, b"x").unwrap();
    let refused = canonicalize_project(&file).expect_err("a file is not a project");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::InvalidInput,
        "{refused}"
    );
    assert!(refused.to_string().contains("not a directory"), "{refused}");
}

#[test]
fn a_named_package_lifts_the_freshness_delay_and_an_unnamed_cage_carries_no_setting() {
    let get = |env: &[(String, String)], k: &str| {
        env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
    };
    // Absent, not empty: an empty list would be handed to mise as a set excluding nothing,
    // which reads in `mise settings` as a value sbx chose. Saying nothing leaves mise's own
    // default in place, which is what almost every cage wants.
    assert_eq!(
        get(
            &mise_env(false, false, &[], &[]),
            "MISE_MINIMUM_RELEASE_AGE_EXCLUDES"
        ),
        None
    );
    // The separator is a comma, and the expectation is written out rather than joined by the
    // same code the subject uses. mise is specific here: a space-, colon- or semicolon-joined
    // list is read as ONE entry that matches no tool, so a cage exempting two packages would
    // exempt neither and the failure would be silent — the package simply resolves to no
    // version, exactly as it did before the exemption was declared.
    let two = [
        "npm:@ampcode/cli".to_string(),
        "npm:@deepseek-ai/dsh".to_string(),
    ];
    assert_eq!(
        get(
            &mise_env(false, false, &two, &[]),
            "MISE_MINIMUM_RELEASE_AGE_EXCLUDES"
        ),
        Some("npm:@ampcode/cli,npm:@deepseek-ai/dsh".to_string())
    );
    // The setting rides the ambient environment, so it reaches the equip and the roll alike
    // rather than only whichever script it was written beside.
    assert!(
        mise_env(true, false, &two, &[])
            .iter()
            .any(|(k, _)| k == "MISE_MINIMUM_RELEASE_AGE_EXCLUDES"),
        "the per-project primary cage must carry it too"
    );
}

#[test]
fn mise_env_moves_the_primary_and_adds_a_shared_fallback_for_a_global_app() {
    // A global app splits mise storage: the primary data dir moves to the per-project pool
    // (installs align with the per-project /nix store) while the app-global home's installs
    // become a read-only fallback so the agent's own tools are not rebuilt per project. Every
    // other runtime keeps the single app-global-home pool (the historical wiring).
    let get = |env: &[(String, String)], k: &str| {
        env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
    };

    let single = mise_env(false, false, &[], &[]);
    assert_eq!(
        get(&single, "MISE_DATA_DIR"),
        Some(format!("{SANDBOX_HOME}/{MISE_DATA_REL}"))
    );
    assert!(
        get(&single, "MISE_SHARED_INSTALL_DIRS").is_none(),
        "a single-pool cage has no shared-install fallback"
    );

    let split = mise_env(true, false, &[], &[]);
    assert_eq!(
        get(&split, "MISE_DATA_DIR"),
        Some(MISE_PROJECT_INCAGE.to_string()),
        "the split moves mise's primary to the per-project pool"
    );
    assert_eq!(
        get(&split, "MISE_SHARED_INSTALL_DIRS"),
        Some(format!("{SANDBOX_HOME}/{MISE_DATA_REL}/installs")),
        "the app-global installs are the read-only fallback (preserving agent-tool reuse)"
    );
    // The split never sets config/state/cache — mise derives those from $HOME (XDG), so a
    // global app's activation records and caches stay app-global. sbx must leave them unset.
    for k in ["MISE_CONFIG_DIR", "MISE_STATE_DIR", "MISE_CACHE_DIR"] {
        assert!(
            get(&split, k).is_none(),
            "{k} must stay mise's $HOME-derived default"
        );
    }
}

#[test]
fn a_btrfs_backed_store_makes_in_cage_nix_ignore_the_compression_attribute() {
    // On a compressed btrfs volume every file created under the per-project store
    // inherits the `btrfs.compression` attribute, and nix's canonicalisation —
    // which strips extended attributes — would abort a build on a read-only file.
    // The flag adds the ignore line; elsewhere the attribute cannot exist and the
    // line stays out.
    let nix_config = |on_btrfs: bool| {
        mise_env(false, on_btrfs, &[], &[])
            .into_iter()
            .find(|(k, _)| k == "NIX_CONFIG")
            .map(|(_, v)| v)
            .unwrap()
    };
    assert!(nix_config(true).contains("extra-ignored-acls = btrfs.compression"));
    assert!(!nix_config(false).contains("extra-ignored-acls"));
    // the three posture settings are carried either way
    for cfg in [nix_config(true), nix_config(false)] {
        assert!(cfg.contains("extra-experimental-features = nix-command flakes"));
        assert!(cfg.contains("sandbox = false"));
        assert!(cfg.contains("filter-syscalls = false"));
    }
}

#[test]
fn project_runtime_keys_the_per_project_mise_pool_per_project_and_app() {
    // The per-project mise pool exists only for a global app (whose home is app-global and thus
    // misaligned with the per-project /nix store); sbx run and a per-project app keep the single
    // pool. When present it is app-keyed under the project — projects/<id>/apps/<name>/mise — so
    // a tool the agent self-equips in app A stays private to app A.
    let data = Path::new("/data/sbx");
    let p1 = Path::new("/home/u/proj");
    let p2 = Path::new("/home/u/other");

    // sbx run and a per-project app: no split.
    assert!(
        project_runtime(data, p1, Runtime::ProjectDefault)
            .mise_project_src
            .is_none()
    );
    assert!(
        project_runtime(data, p1, Runtime::ProjectApp("demo-app"))
            .mise_project_src
            .is_none()
    );

    // A global app: the pool sits under projects/<id>/apps/<name>/mise (app-keyed, per-project).
    let pool = project_runtime(data, p1, Runtime::GlobalApp("demo-app"))
        .mise_project_src
        .expect("a global app has a per-project mise pool");
    let expected = data
        .join("projects")
        .join(project_id(p1))
        .join("apps")
        .join("demo-app")
        .join("mise");
    assert_eq!(pool, expected);

    // Per-project: the same global app in another project gets a distinct pool.
    let pool_p2 = project_runtime(data, p2, Runtime::GlobalApp("demo-app"))
        .mise_project_src
        .unwrap();
    assert_ne!(pool, pool_p2, "the pool is keyed per project");

    // Per-app: a different global app in the same project gets a distinct pool.
    let pool_other = project_runtime(data, p1, Runtime::GlobalApp("other-app"))
        .mise_project_src
        .unwrap();
    assert_ne!(pool, pool_other, "the pool is keyed per app (isolated)");

    // The pool nests under the project dir, so `sbx gc`/`projects rm` reclaim it with the tree.
    assert!(pool.starts_with(data.join("projects").join(project_id(p1))));
}

#[test]
fn assemble_binds_the_per_project_mise_pool_and_puts_both_shims_on_path() {
    // For a global app, assemble binds the per-project pool writable at MISE_PROJECT_INCAGE,
    // sets mise's primary there with the app-global installs as the shared fallback, and puts
    // BOTH shims dirs on PATH (the shim files must exist; the pool a tool resolves from is the
    // ambient env's, not PATH order).
    let pool = Path::new("/data/sbx/projects/abc/apps/demo-app/mise");
    let paths = SandboxPaths {
        mise_shared_pools: &[],
        project: Path::new("/home/u/proj"),
        project_writable: true,
        distro_writable: &[],
        home_src: Path::new("/data/sbx/apps/demo-app/home"),
        mise_project_src: Some(pool),
        passwd_src: Path::new("/data/sbx/apps/demo-app/etc/passwd"),
        group_src: Path::new("/data/sbx/apps/demo-app/etc/group"),
        mise_plugin_src: Path::new("/store/mise-plugin"),
        shell_rc_src: Path::new("/store/bashrc"),
        contract_src: Path::new("/store/contract.md"),
        contract_summary_src: Path::new("/store/contract-summary.md"),
        xdg_open_src: Path::new("/data/sbx/apps/demo-app/etc/open/xdg-open"),
        open_router_src: Path::new("/data/sbx/apps/demo-app/etc/open"),
        hosts_src: Path::new("/data/sbx/apps/demo-app/etc/hosts"),
        ssh_config_src: None,
        machine_id_src: Path::new("/data/sbx/apps/demo-app/etc/machine-id"),
        resolv_conf_src: None,
        open_apps_src: None,
        open_mimeapps_src: None,
    };
    let env = [("TERM".to_string(), "xterm".to_string())];
    let overlay = Overlay {
        env: &env,
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let spec = assemble(
        &paths,
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        &[],
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("valid spec");

    // The pool is bound writable at the fixed cage path.
    assert!(
        spec.mounts.iter().any(|m| matches!(
            m,
            Mount::Bind { src, dest }
                if src == pool && dest == Path::new(MISE_PROJECT_INCAGE)
        )),
        "the per-project mise pool is bound writable at {MISE_PROJECT_INCAGE}"
    );

    let get = |k: &str| {
        spec.env
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(get("MISE_DATA_DIR"), Some(MISE_PROJECT_INCAGE.to_string()));
    assert_eq!(
        get("MISE_SHARED_INSTALL_DIRS"),
        Some(format!("{SANDBOX_HOME}/{MISE_DATA_REL}/installs"))
    );

    // Both shims dirs on PATH, per-project primary before the app-global fallback.
    let path = get("PATH").expect("PATH set");
    let per_project = format!("{MISE_PROJECT_INCAGE}/shims");
    let app_global = format!("{SANDBOX_HOME}/{MISE_SHIMS_REL}");
    let pp_i = path.split(':').position(|p| p == per_project);
    let ag_i = path.split(':').position(|p| p == app_global);
    assert!(pp_i.is_some(), "per-project shims on PATH");
    assert!(ag_i.is_some(), "app-global shims on PATH");
    assert!(
        pp_i < ag_i,
        "the per-project primary's shims come before the app-global fallback's"
    );
}

#[test]
fn a_single_pool_cage_neither_binds_a_per_project_mise_pool_nor_sets_a_shared_fallback() {
    // The negative: with no split (sbx run / per-project app), assemble binds no per-project
    // pool, sets no shared fallback, and leaves exactly the one app-global shims dir on PATH.
    let spec = assembled(); // its SandboxPaths carries mise_project_src: None
    assert!(
        !spec
            .mounts
            .iter()
            .any(|m| m.dest() == Path::new(MISE_PROJECT_INCAGE)),
        "no per-project mise pool is bound for a single-pool cage"
    );
    assert!(
        !spec
            .env
            .iter()
            .any(|(k, _)| k == "MISE_SHARED_INSTALL_DIRS"),
        "no shared-install fallback for a single-pool cage"
    );
    let path = spec
        .env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert!(
        !path
            .split(':')
            .any(|p| p == format!("{MISE_PROJECT_INCAGE}/shims")),
        "a single-pool cage has no per-project shims dir on PATH"
    );
}

#[test]
fn build_spec_registers_the_nix_plugin_under_both_pools_for_a_global_app() {
    // MISE_PLUGINS_DIR follows the primary MISE_DATA_DIR. A global app has two primaries — the
    // per-project pool (ambient, for a project `.mise.toml`/`nix:` self-equip) and the app-global
    // home (Lane-1 `mise use -g`) — so the nix: backend plugin must be registered under BOTH, or
    // whichever mise lacks it finds no nix: backend and self-equip breaks.
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();

    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let spec = build_spec(
        data.path(),
        project.path(),
        Runtime::GlobalApp("demo-app"),
        &userland(),
        &nix_mount(),
        &overlay,
        &[],
        NetPolicy::Shared,
        &Default::default(),
        &Default::default(),
        crate::sandbox::seccomp::SeccompPolicy::default(),
        &[],
        &Default::default(),
        false,
        vec![OsString::from("/bin/sh")],
    )
    .expect("build spec");

    // The spec binds the pool, so the registration dir is reachable in-cage.
    assert!(
        spec.mounts
            .iter()
            .any(|m| m.dest() == Path::new(MISE_PROJECT_INCAGE))
    );

    let id = project_id(&project.path().canonicalize().unwrap());
    let per_project_link = data
        .path()
        .join("projects")
        .join(&id)
        .join("apps")
        .join("demo-app")
        .join("mise")
        .join("plugins")
        .join(crate::sandbox::miseplugin::PLUGIN_NAME);
    assert_eq!(
        std::fs::read_link(&per_project_link).unwrap(),
        Path::new(crate::sandbox::miseplugin::INCAGE_DIR),
        "the nix: plugin is registered under the per-project primary"
    );
    // and ALSO under the app-global home's mise plugins (Lane-1 `mise use -g` runs there).
    let home_link = data
        .path()
        .join("apps")
        .join("demo-app")
        .join("home")
        .join(MISE_DATA_REL)
        .join("plugins")
        .join(crate::sandbox::miseplugin::PLUGIN_NAME);
    assert_eq!(
        std::fs::read_link(&home_link).unwrap(),
        Path::new(crate::sandbox::miseplugin::INCAGE_DIR),
        "the nix: plugin is also registered under the app-global home for a global app"
    );
}

/// The host directory an in-cage path resolves to, through the spec's own mounts — the mount
/// whose destination is the longest prefix of `incage`, rebased onto its source. Answering the
/// question "which directory on disk receives this write" from the mount table rather than from a
/// second copy of the layout rule.
fn host_dir_of(spec: &SandboxSpec, incage: &str) -> PathBuf {
    let incage = Path::new(incage);
    let (dest, src) = spec
        .mounts
        .iter()
        .filter_map(|m| match m {
            Mount::Bind { src, dest } | Mount::RoBind { src, dest } => Some((dest, src)),
            _ => None,
        })
        .filter(|(dest, _)| incage.starts_with(dest))
        .max_by_key(|(dest, _)| dest.components().count())
        .unwrap_or_else(|| panic!("no mount covers {}", incage.display()));
    src.join(incage.strip_prefix(dest).expect("checked prefix"))
}

#[test]
fn every_runtime_names_the_host_directory_a_declared_tool_installs_into() {
    // Where a mise tool physically lands is settled in three places, and no test crosses them: the
    // runtime's host trees, the cage's ambient `MISE_DATA_DIR`, and the pin the app-package equip
    // runs under. Compose them, then resolve the in-cage target back through the spec's own mounts,
    // so what is asserted is the directory on disk that receives the install rather than the value
    // of an environment variable.
    //
    // Two origins are pinned, across all three runtimes. What the APP declares (`[packages] mise:`,
    // equipped with `mise use -g`) lands in that runtime's own home — app-global for a global app,
    // under the project for the other two. What the PROJECT declares (its own mise file, equipped
    // with `mise install`) lands in the ambient primary. A tool an agent equips itself in-cage is a
    // third origin, declared by neither, and its destination is deliberately not asserted here.
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();
    let id = project_id(&project.path().canonicalize().unwrap());
    let projects = data.path().join("projects").join(&id);

    let cases: [(Runtime, PathBuf, PathBuf); 3] = [
        (
            Runtime::ProjectDefault,
            projects.join("home").join(MISE_DATA_REL),
            projects.join("home").join(MISE_DATA_REL),
        ),
        (
            Runtime::GlobalApp("demo-app"),
            data.path()
                .join("apps")
                .join("demo-app")
                .join("home")
                .join(MISE_DATA_REL),
            projects.join("apps").join("demo-app").join("mise"),
        ),
        (
            Runtime::ProjectApp("demo-app"),
            projects
                .join("apps")
                .join("demo-app")
                .join("home")
                .join(MISE_DATA_REL),
            projects
                .join("apps")
                .join("demo-app")
                .join("home")
                .join(MISE_DATA_REL),
        ),
    ];

    for (runtime, app_declared, project_declared) in cases {
        let overlay = Overlay {
            env: &[],
            binds: &[],
            bin_paths: &[],
            timezone: DEFAULT_ZONE,
            fresh_release_tokens: &[],
            ignore_project_mise: false,
            mise_files: &[],
            share_install_pools: false,
            share_project_pool: false,
            git_config_read_only: false,
        };
        let spec = build_spec(
            data.path(),
            project.path(),
            runtime,
            &userland(),
            &nix_mount(),
            &overlay,
            &[],
            NetPolicy::Shared,
            &Default::default(),
            &Default::default(),
            crate::sandbox::seccomp::SeccompPolicy::default(),
            &[],
            &Default::default(),
            false,
            vec![OsString::from("/bin/sh")],
        )
        .expect("build spec");

        // The cage's ambient primary: what a `mise install` of the project's own mise file runs
        // under, read from the spec rather than restated.
        let ambient = spec
            .env
            .iter()
            .find(|(k, _)| k == "MISE_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("the cage sets MISE_DATA_DIR");
        // The app-package equip's pin, or the ambient primary when it needs none.
        let app_lane = app_equip_data_dir(runtime).unwrap_or_else(|| ambient.clone());

        assert_eq!(
            host_dir_of(&spec, &app_lane),
            app_declared,
            "{runtime:?}: an app-declared mise tool does not land in the app's own home"
        );
        assert_eq!(
            host_dir_of(&spec, &ambient),
            project_declared,
            "{runtime:?}: a project-declared mise tool does not land in the ambient primary"
        );
    }
}

#[test]
fn the_grant_puts_the_other_apps_pools_behind_the_apps_own_and_read_only() {
    // `[apps] share_install_pools` is a read of a pool another app owns, so three properties decide
    // whether it is the grant it claims to be, and none of them is visible in the flag itself.
    // Each neighbour is bound READ-ONLY (the list is a search path mise never writes, and the mode
    // says so rather than trusting it); the app's own installs come FIRST in the list, so a version
    // it holds itself is the one it resolves and a neighbour supplies only what it lacks; and no
    // neighbour's shims reach PATH, which would let another app's shim answer for a command.
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();
    let id = project_id(&project.path().canonicalize().unwrap());
    let apps = data.path().join("projects").join(&id).join("apps");
    for name in ["neighbour", "other"] {
        std::fs::create_dir_all(apps.join(name).join("mise/installs/nix-jq/1.8.1")).unwrap();
    }

    let spec_for = |share: bool| {
        let overlay = Overlay {
            env: &[],
            binds: &[],
            bin_paths: &[],
            timezone: DEFAULT_ZONE,
            fresh_release_tokens: &[],
            ignore_project_mise: false,
            mise_files: &[],
            share_install_pools: share,
            share_project_pool: false,
            git_config_read_only: false,
        };
        build_spec(
            data.path(),
            project.path(),
            Runtime::GlobalApp("asker"),
            &userland(),
            &nix_mount(),
            &overlay,
            &[],
            NetPolicy::Shared,
            &Default::default(),
            &Default::default(),
            crate::sandbox::seccomp::SeccompPolicy::default(),
            &[],
            &Default::default(),
            false,
            vec![OsString::from("/bin/sh")],
        )
        .expect("build spec")
    };
    let get = |spec: &SandboxSpec, k: &str| {
        spec.env
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };

    let granted = spec_for(true);
    for name in ["neighbour", "other"] {
        let dest = Path::new(MISE_SHARED_INCAGE).join(name);
        assert!(
            granted.mounts.iter().any(|m| matches!(
                m,
                Mount::RoBindTry { src, dest: d }
                    if *d == dest && *src == apps.join(name).join("mise")
            )),
            "{name}'s pool is not bound read-only (and -try) at {}",
            dest.display()
        );
    }
    assert_eq!(
        get(&granted, "MISE_SHARED_INSTALL_DIRS"),
        Some(format!(
            "{SANDBOX_HOME}/{MISE_DATA_REL}/installs:\
             {MISE_SHARED_INCAGE}/neighbour/installs:{MISE_SHARED_INCAGE}/other/installs"
        )),
        "the app's own installs must come before every neighbour's, colon-joined"
    );
    let path = get(&granted, "PATH").expect("PATH set");
    assert!(
        !path.split(':').any(|p| p.starts_with(MISE_SHARED_INCAGE)),
        "no neighbour's shims may reach PATH: {path}"
    );

    // Without the grant the neighbours are on disk all the same, and the cage sees none of them.
    let ungranted = spec_for(false);
    assert!(
        !ungranted
            .mounts
            .iter()
            .any(|m| m.dest().starts_with(MISE_SHARED_INCAGE)),
        "an ungranted cage binds no neighbour pool"
    );
    assert_eq!(
        get(&ungranted, "MISE_SHARED_INSTALL_DIRS"),
        Some(format!("{SANDBOX_HOME}/{MISE_DATA_REL}/installs")),
        "an ungranted cage keeps the app-global fallback and nothing else"
    );
}

/// The pool `sbx run` fills lies inside a home its cage writes, so `[apps] read_project_pool` reaches
/// it only when the launch can hold it: bound read-only behind every app pool, mounted from a
/// descriptor opened with every link refused, and left out when the launch cannot do that or the
/// pool is not what a launch left. It is its own grant: the apps' pools are shared only under theirs.
#[test]
fn the_grant_reaches_the_pool_sbx_run_fills_only_from_a_held_descriptor() {
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();
    let id = project_id(&project.path().canonicalize().unwrap());
    let base = data.path().join("projects").join(&id);
    std::fs::create_dir_all(base.join("apps/neighbour/mise/installs/nix-jq/1.8.1")).unwrap();
    let pool = base.join("home").join(MISE_DATA_REL);
    std::fs::create_dir_all(pool.join("installs/node/26.13.0")).unwrap();
    let dest = Path::new(MISE_SHARED_INCAGE).join(PROJECT_POOL);

    let spec_with = |apps: bool, project_pool: bool| {
        let overlay = Overlay {
            env: &[],
            binds: &[],
            bin_paths: &[],
            timezone: DEFAULT_ZONE,
            fresh_release_tokens: &[],
            ignore_project_mise: false,
            mise_files: &[],
            share_install_pools: apps,
            share_project_pool: project_pool,
            git_config_read_only: false,
        };
        build_spec(
            data.path(),
            project.path(),
            Runtime::GlobalApp("asker"),
            &userland(),
            &nix_mount(),
            &overlay,
            &[],
            NetPolicy::Shared,
            &Default::default(),
            &Default::default(),
            crate::sandbox::seccomp::SeccompPolicy::default(),
            &[],
            &Default::default(),
            false,
            vec![OsString::from("/bin/sh")],
        )
        .expect("build spec")
    };
    let dirs = |spec: &SandboxSpec| {
        spec.env
            .iter()
            .find(|(key, _)| key == "MISE_SHARED_INSTALL_DIRS")
            .map(|(_, v)| v.clone())
    };

    let spec_for = |project_pool: bool| spec_with(true, project_pool);
    let granted = spec_for(true);
    assert!(
        granted.mounts.iter().any(|m| matches!(
            m,
            Mount::RoBindTry { src, dest: d } if *d == dest && *src == pool
        )),
        "the project's pool is not bound read-only at {}",
        dest.display()
    );
    assert_eq!(
        dirs(&granted),
        Some(format!(
            "{SANDBOX_HOME}/{MISE_DATA_REL}/installs:{MISE_SHARED_INCAGE}/neighbour/installs:\
             {MISE_SHARED_INCAGE}/{PROJECT_POOL}/installs"
        )),
        "the project's pool comes after the app's own installs and every neighbour's"
    );
    // Mounted from the object the launch held, never by the path a cage could repoint.
    let held = hold_project_pool(data.path(), project.path(), &granted)
        .expect("the pool holds")
        .expect("the plan mounts it");
    assert_eq!(held.dest(), dest);
    let handed = granted.with_held_sources(vec![held]);
    assert_eq!(
        handed
            .seen_held_sources()
            .iter()
            .map(|h| h.dest())
            .collect::<Vec<_>>(),
        vec![dest.as_path()],
        "the cage sees the held pool at its shared destination"
    );

    // On its own, the grant shares the project's pool and none of the apps'.
    assert_eq!(
        dirs(&spec_with(false, true)),
        Some(format!(
            "{SANDBOX_HOME}/{MISE_DATA_REL}/installs:{MISE_SHARED_INCAGE}/{PROJECT_POOL}/installs"
        )),
    );

    // Without the grant, or a bubblewrap that takes a descriptor, the pool is not shared at all.
    let by_path = spec_for(false);
    assert!(!by_path.mounts.iter().any(|m| m.dest() == dest));
    assert!(
        hold_project_pool(data.path(), project.path(), &by_path)
            .expect("nothing to hold")
            .is_none()
    );

    // A pool whose `installs` is a link is not what a launch left, and is not shared.
    std::fs::rename(pool.join("installs"), base.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(base.join("elsewhere"), pool.join("installs")).unwrap();
    assert!(!spec_for(true).mounts.iter().any(|m| m.dest() == dest));
}

#[test]
fn distro_mountpoints_cover_every_structural_destination() {
    // The list of mountpoints a provisioned tree carries is written by hand, and a structural mount
    // added later would otherwise land on a destination no image has and no launch can create. Each
    // destination has to be accounted for: the image supplies it, the tree carries a mountpoint for
    // it, or a tmpfs covers the directory it is under.
    //
    // The ssh client configuration is one of them on a launch that needs it, and `distro_writable`,
    // which reads the binds, does not see it: the tree carries a mountpoint for it like the others.
    for dest in crate::sandbox::binds::STRUCTURAL_DESTS
        .iter()
        .chain(&[SSH_CONFIG_INCAGE])
    {
        let supplied = crate::sandbox::binds::DISTRO_SUPPLIED.contains(dest);
        let carried = crate::sandbox::binds::DISTRO_MOUNTPOINTS
            .iter()
            .any(|(p, _)| p == dest);
        let covered = crate::sandbox::binds::DISTRO_TMPFS
            .iter()
            .any(|t| Path::new(dest).starts_with(t) && *dest != *t);
        assert!(
            supplied || carried || covered,
            "`{dest}` is a structural mount destination that a distribution root filesystem has no \
             mountpoint for: add it to DISTRO_MOUNTPOINTS, or to DISTRO_SUPPLIED if the image has \
             to provide it"
        );
    }
}

/// A tree shaped like a distribution image: `/etc` and `/usr/bin` populated, `/home` and `/srv`
/// empty, and no `/nix` at all.
fn image_like(dir: &Path) -> PathBuf {
    let rootfs = dir.join("rootfs");
    for d in ["etc", "usr/bin", "usr/local/bin", "home", "srv", "opt"] {
        std::fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    std::fs::write(rootfs.join("etc/passwd"), b"root:x:0:0::/root:/bin/sh\n").unwrap();
    std::fs::write(rootfs.join("usr/bin/awk"), b"").unwrap();
    std::fs::write(rootfs.join("usr/local/bin/tool"), b"").unwrap();
    rootfs
}

#[test]
fn the_writable_set_covers_the_project_without_naming_it() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    let writable =
        crate::sandbox::binds::distro_writable(&rootfs, Path::new("/home/u/proj"), &[]).unwrap();

    // The ones sbx always takes, and nothing more: the project is under one of them, so no other
    // directory is covered and no project-specific name is written into a tree others share.
    assert_eq!(writable, ["/home", "/opt", "/tmp"].map(PathBuf::from));
    assert!(
        !rootfs.join("home/u").exists(),
        "the shared tree learned nothing about this project"
    );
}

#[test]
fn a_project_outside_the_image_gets_one_directory_and_one_only() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());

    // An empty directory the image does carry is covered as it is.
    let writable =
        crate::sandbox::binds::distro_writable(&rootfs, Path::new("/srv/work/proj"), &[]).unwrap();
    assert!(writable.contains(&PathBuf::from("/srv")), "{writable:?}");
    assert!(!rootfs.join("srv/work").exists());

    // A top-level directory it does not carry is created, and nothing below it is.
    let writable =
        crate::sandbox::binds::distro_writable(&rootfs, Path::new("/data/team/proj"), &[]).unwrap();
    assert!(writable.contains(&PathBuf::from("/data")), "{writable:?}");
    assert!(rootfs.join("data").is_dir());
    assert!(
        !rootfs.join("data/team").exists(),
        "one directory, not the path"
    );
}

#[test]
fn a_mount_that_would_hide_the_distributions_own_directory_is_refused() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    let bind = ExtraBind {
        src: PathBuf::from("/host/conf"),
        dest: PathBuf::from("/etc/myapp.conf"),
        writable: false,
    };
    let err = crate::sandbox::binds::distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
        .expect_err("covering /etc would empty the distribution's own");
    let message = err.to_string();
    assert!(message.contains("/etc/myapp.conf"), "{message}");
    assert!(message.contains("`/etc`"), "{message}");

    // A destination the image *does* carry needs no cover at all, so it is not refused.
    let bind = ExtraBind {
        src: PathBuf::from("/host/passwd"),
        dest: PathBuf::from("/etc/passwd"),
        writable: false,
    };
    let writable =
        crate::sandbox::binds::distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
            .unwrap();
    assert_eq!(writable, ["/home", "/opt", "/tmp"].map(PathBuf::from));
}

/// An image whose own `/tmp` is not empty still takes a socket of sbx's and a declared bind there:
/// the cage's `/tmp` is a tmpfs whatever the image holds, so nothing of the image is hidden by it
/// that another cage would show.
#[test]
fn an_image_with_something_in_tmp_takes_a_mount_under_tmp() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    std::fs::create_dir_all(rootfs.join("tmp/left")).unwrap();
    let binds = ["/tmp/sbx-egress.sock", "/tmp/declared/deep"].map(|dest| ExtraBind {
        src: PathBuf::from("/host/source"),
        dest: PathBuf::from(dest),
        writable: false,
    });
    assert_eq!(
        distro_writable(&rootfs, Path::new("/home/u/proj"), &binds).unwrap(),
        ["/home", "/opt", "/tmp"].map(PathBuf::from)
    );
    assert!(!rootfs.join("tmp/declared").exists());
}

/// A destination that is not an absolute path from the cage's root, or that climbs with `..`, is
/// refused before anything is decided or created for it: every rule that places a mount reads a
/// destination's ancestors and its first component, and for `srv/data` those would have named
/// `/data`, a directory created in the shared tree for a path nobody wrote.
#[test]
fn a_destination_that_is_not_an_absolute_cage_path_is_refused() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    for dest in ["srv/data", "/srv/../etc/data"] {
        let bind = ExtraBind {
            src: PathBuf::from("/host/data"),
            dest: PathBuf::from(dest),
            writable: false,
        };
        let err =
            crate::sandbox::binds::distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
                .expect_err("a destination the rules cannot read is refused");
        assert!(
            err.to_string()
                .contains("is not a path a mount can be given"),
            "{dest}: {err}"
        );
    }
    assert!(
        !rootfs.join("data").exists(),
        "nothing was created in the tree for them"
    );
}

/// The host's runtime directory under an image whose `/run` is populated: the one directory the
/// image lacks, `/run/user`, is created and covered, so a brokered socket, the Wayland socket or the
/// ssh agent can land below it. The uid is never written into the shared tree, and nothing of the
/// image's `/run` is hidden.
#[test]
fn a_mount_below_a_missing_directory_in_a_populated_one_gets_that_directory() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    std::fs::create_dir_all(rootfs.join("run/lock")).unwrap();
    let bind = ExtraBind {
        src: PathBuf::from("/host/S.gpg-agent"),
        dest: PathBuf::from("/run/user/1000/gnupg/S.gpg-agent"),
        writable: false,
    };
    let writable =
        crate::sandbox::binds::distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
            .unwrap();
    assert!(
        writable.contains(&PathBuf::from("/run/user")),
        "{writable:?}"
    );
    assert!(
        !writable.contains(&PathBuf::from("/run")),
        "the image's `/run` is not hidden"
    );
    assert!(rootfs.join("run/user").is_dir());
    assert!(
        !rootfs.join("run/user/1000").exists(),
        "the uid lands in the tmpfs, never in the shared tree"
    );
    assert!(
        rootfs.join("run/lock").is_dir(),
        "the image keeps its own entries"
    );

    // A link the image placed where the missing directory would go is not followed.
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    std::fs::create_dir_all(rootfs.join("run/lock")).unwrap();
    std::os::unix::fs::symlink("/elsewhere", rootfs.join("run/user")).unwrap();
    let bind = ExtraBind {
        src: PathBuf::from("/host/sock"),
        dest: PathBuf::from("/run/user/1000/sock"),
        writable: false,
    };
    assert!(
        crate::sandbox::binds::distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
            .is_err(),
        "a link in the image is refused rather than followed"
    );
}

#[test]
fn the_mountpoints_a_tree_is_given_are_empty_and_of_the_right_kind() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    // A symlink is what a mount cannot stand on, whatever it leads to: a file outside the tree, a
    // directory of the image, or nothing.
    let outside = tmp.join("outside");
    std::fs::write(&outside, b"host").unwrap();
    std::fs::create_dir_all(rootfs.join("usr/share/zones")).unwrap();
    std::fs::write(rootfs.join("usr/share/zones/UTC"), b"zone").unwrap();
    for (link, target) in [
        ("etc/resolv.conf", outside.to_str().unwrap()),
        ("etc/hosts", "/run/absent/hosts"),
        ("usr/share/zoneinfo", "zones"),
    ] {
        std::os::unix::fs::symlink(target, rootfs.join(link)).unwrap();
    }

    crate::sandbox::binds::create_distro_mountpoints(&rootfs).unwrap();

    let meta = |rel: &str| std::fs::symlink_metadata(rootfs.join(rel)).unwrap();
    for (path, kind) in crate::sandbox::binds::DISTRO_MOUNTPOINTS {
        let meta = meta(path.trim_start_matches('/'));
        let of_its_kind = match kind {
            Mountpoint::Dir => meta.is_dir(),
            Mountpoint::File => meta.is_file(),
        };
        assert!(of_its_kind, "`{path}`: {:?}", meta.file_type());
    }
    for rel in ["etc/resolv.conf", "etc/hosts"] {
        assert_eq!(meta(rel).len(), 0, "`{rel}`");
    }
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"host",
        "the target is left alone"
    );
    assert!(rootfs.join("usr/share/zones/UTC").is_file());
    assert_eq!(
        std::fs::read(rootfs.join("etc/passwd")).unwrap(),
        b"root:x:0:0::/root:/bin/sh\n",
        "a file the image carries is left exactly as the image left it"
    );
    // Idempotent: over a tree that has them all, each mountpoint stays the one it is, which a
    // running cage may stand on.
    let inodes = || {
        use std::os::unix::fs::MetadataExt as _;
        crate::sandbox::binds::DISTRO_MOUNTPOINTS
            .iter()
            .map(|(path, _)| meta(path.trim_start_matches('/')).ino())
            .collect::<Vec<_>>()
    };
    let before = inodes();
    crate::sandbox::binds::create_distro_mountpoints(&rootfs).unwrap();
    assert_eq!(inodes(), before);
}

/// What the launcher mounts directly in `/etc` or `/run`, which an image populates, lands on a
/// mountpoint of the tree, and nothing the image carries there is covered for it.
#[test]
fn the_launchers_mounts_in_a_populated_directory_land_in_an_image() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    std::fs::create_dir_all(rootfs.join("run/lock")).unwrap();
    crate::sandbox::binds::create_distro_mountpoints(&rootfs).unwrap();
    let binds = [
        super::super::audio::ASOUND_CONF_INCAGE,
        super::super::audio::CAGE_SOCK,
        super::super::portal::CAGE_DIR,
        "/run/sbx-nvidia/lib",
    ]
    .map(|dest| ExtraBind {
        src: PathBuf::from("/host/source"),
        dest: PathBuf::from(dest),
        writable: false,
    });
    assert_eq!(
        distro_writable(&rootfs, Path::new("/home/u/proj"), &binds).unwrap(),
        ["/home", "/opt", "/tmp", "/run/sbx-nvidia"].map(PathBuf::from)
    );
}

/// The mountpoints sbx has in `/run` do not make it a directory the image populated: a bind of any
/// name goes there on an image that has none, or an empty one, and is refused only where the image
/// put something.
#[test]
fn an_empty_run_takes_a_bind_beside_the_launchers_mountpoints() {
    let cases = [
        (None, true),
        (Some("run"), true),
        (Some("run/lock"), false),
        // The image's own, at a name sbx mounts on.
        (Some("run/sbx-portal/kept"), false),
    ];
    for (made, covered) in cases {
        let tmp = crate::testutil::TmpDir::new();
        let rootfs = image_like(tmp.path());
        if let Some(dir) = made {
            std::fs::create_dir_all(rootfs.join(dir)).unwrap();
        }
        crate::sandbox::binds::create_distro_mountpoints(&rootfs).unwrap();
        let binds = ["/run/docker.sock", super::super::audio::CAGE_SOCK].map(|dest| ExtraBind {
            src: PathBuf::from("/host/source"),
            dest: PathBuf::from(dest),
            writable: false,
        });
        let writable = distro_writable(&rootfs, Path::new("/home/u/proj"), &binds);
        if covered {
            assert!(
                writable.unwrap().contains(&PathBuf::from("/run")),
                "{made:?}"
            );
        } else {
            let said = writable
                .expect_err("the image's `/run` is its own")
                .to_string();
            assert!(said.contains("will not cover `/run`"), "{said}");
        }
    }
}

/// A destination the image carries as a link is refused by its name, whether the link leads to
/// something or not: bubblewrap would refuse it, or follow it, according to its version.
#[test]
fn a_mount_on_a_link_of_the_image_is_refused_by_name() {
    let tmp = crate::testutil::TmpDir::new();
    let rootfs = image_like(tmp.path());
    std::os::unix::fs::symlink("passwd", rootfs.join("etc/people")).unwrap();
    std::os::unix::fs::symlink("/absent", rootfs.join("etc/gone")).unwrap();
    for dest in ["/etc/people", "/etc/gone"] {
        let bind = ExtraBind {
            src: PathBuf::from("/host/people"),
            dest: PathBuf::from(dest),
            writable: false,
        };
        let said = distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
            .expect_err("a mount cannot stand on a link")
            .to_string();
        assert!(said.contains(&format!("`{dest}` as a link")), "{said}");
    }
}

#[test]
fn a_mountpoint_is_never_created_through_a_link_the_image_put_above_it() {
    // The escape `layers.rs` refuses for the image's own members, on the paths sbx adds to the
    // tree: a first layer ships `etc` as a link, and everything written under it lands wherever
    // the link points. Two spellings, because a relative target needs to know nothing about the
    // host — from the unpack directory, `..` is already outside the tree.
    for target in ["absolute", "relative"] {
        let tmp = crate::testutil::TmpDir::new();
        let rootfs = tmp.path().join("tree/rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        std::fs::remove_dir_all(rootfs.join("etc")).ok();
        let link = if target == "absolute" {
            outside.clone()
        } else {
            PathBuf::from("../../outside")
        };
        std::os::unix::fs::symlink(&link, rootfs.join("etc")).unwrap();

        let err = crate::sandbox::binds::create_distro_mountpoints(&rootfs)
            .expect_err("a link above a mountpoint must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        // Said for what it is: no cage writes this tree, and `sbx gc` brings the link back with it.
        let said = err.to_string();
        let expected = format!(
            "`{}` is a symlink, and it comes from the image",
            rootfs.join("etc").display()
        );
        assert!(said.contains(&expected), "{said}");
        for unfit in ["writable by the cage", "sbx gc"] {
            assert!(!said.contains(unfit), "{said}");
        }
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            0,
            "{target}: nothing was written through the link"
        );
        assert_eq!(
            std::fs::read_link(rootfs.join("etc")).unwrap(),
            link,
            "{target}: the link is reported, not replaced"
        );
    }
}

#[test]
fn a_distribution_cage_carries_no_nix_ld_substitution() {
    // The shim is not mounted over an image's own loader, so the two variables that steer it name a
    // substitution that cannot happen. A hermetic cage still gets both.
    let spec = assembled_on_distro();
    for key in ["NIX_LD", "NIX_LD_LIBRARY_PATH"] {
        assert!(
            !spec.env.iter().any(|(k, _)| k == key),
            "`{key}` is set in a cage whose loader is the image's"
        );
    }
    let hermetic = assembled();
    for key in ["NIX_LD", "NIX_LD_LIBRARY_PATH"] {
        assert!(
            hermetic.env.iter().any(|(k, _)| k == key),
            "`{key}` must still serve a hermetic cage's foreign binaries"
        );
    }
}

/// The zone of a distribution cage is the image's, for the programs that read `TZ` as for those
/// that read `/etc/localtime`, whatever `timezone` says. A `TZ` the configuration sets is kept, with
/// the database it is looked up in.
#[test]
fn a_distribution_cage_takes_its_zone_from_the_image() {
    let zone_env = |distro: bool, env: &[(String, String)]| {
        let overlay = Overlay {
            env,
            binds: &[],
            bin_paths: &[],
            timezone: "Europe/Paris",
            fresh_release_tokens: &[],
            ignore_project_mise: false,
            mise_files: &[],
            share_install_pools: false,
            share_project_pool: false,
            git_config_read_only: false,
        };
        let mut userland = userland();
        userland.distro = distro.then(|| PathBuf::from("/store/distro/rootfs"));
        let mut found = cage_env(&base_paths(), &userland, &nix_mount(), &overlay);
        found.retain(|(key, _)| key == "TZ" || key == "TZDIR");
        found.sort();
        found
    };
    let pair = |key: &str, value: &str| (key.to_string(), value.to_string());
    let database = pair("TZDIR", CAGE_ZONEINFO);
    assert_eq!(zone_env(true, &[]), std::slice::from_ref(&database));
    let declared = pair("TZ", "Asia/Tokyo");
    assert_eq!(
        zone_env(true, std::slice::from_ref(&declared)),
        [declared, database.clone()]
    );
    assert_eq!(zone_env(false, &[]), [pair("TZ", "Europe/Paris"), database]);
}

#[test]
fn a_distribution_leads_the_base_userland_on_path_but_not_the_declared_tools() {
    let spec = assembled_on_distro();
    let path = spec
        .env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone())
        .expect("a cage has a PATH");
    let dirs: Vec<&str> = path.split(':').collect();
    let at = |needle: &str| {
        dirs.iter()
            .position(|d| *d == needle)
            .unwrap_or_else(|| panic!("`{needle}` is not on PATH: {path}"))
    };

    // Every FHS directory the distribution owns, and each before the base userland's store paths:
    // the distribution owns the userland, so its `grep` and its compiler are the ones a build gets.
    let first_store = dirs
        .iter()
        .position(|d| d.starts_with("/store/"))
        .expect("the base userland is still on PATH");
    for dir in crate::sandbox::binds::DISTRO_BIN_DIRS {
        assert!(
            at(dir) < first_store,
            "`{dir}` must precede the base: {path}"
        );
    }
    // …and behind the mise shims, so a project's own pin is never displaced by the image.
    assert!(
        at("/usr/bin") > at("/home/sandbox/.local/share/mise/shims"),
        "{path}"
    );
    // No duplicate: the trailing synthetic entry is the hermetic cage's, not this one's.
    assert_eq!(
        dirs.iter().filter(|d| **d == "/usr/bin").count(),
        1,
        "{path}"
    );
}

/// With the transparent-capture tap standing, the cage resolves through it, so `/etc/resolv.conf`
/// must be sbx's own file rather than a bind of the host's — and there must be exactly **one** such
/// mount either way. Two would make the cage's resolver depend on which one landed last.
#[test]
fn the_capture_tap_replaces_the_cages_resolver_with_exactly_one_mount() {
    let data = TmpDir::new();
    let project = TmpDir::new();
    std::fs::write(project.path().join("README"), b"hi").unwrap();
    let overlay = Overlay {
        env: &[],
        binds: &[],
        bin_paths: &[],
        timezone: DEFAULT_ZONE,
        fresh_release_tokens: &[],
        ignore_project_mise: false,
        mise_files: &[],
        share_install_pools: false,
        share_project_pool: false,
        git_config_read_only: false,
    };
    let spec_of = |capture: bool| {
        build_spec(
            data.path(),
            project.path(),
            Runtime::ProjectDefault,
            &userland(),
            &nix_mount(),
            &overlay,
            &[],
            NetPolicy::Isolated,
            &Default::default(),
            &Default::default(),
            crate::sandbox::seccomp::SeccompPolicy::default(),
            &[],
            &Default::default(),
            capture,
            vec![OsString::from("/bin/sh")],
        )
        .expect("build spec")
    };

    let with_tap = spec_of(true);
    let resolvers: Vec<_> = with_tap
        .mounts
        .iter()
        .filter(|m| m.dest() == Path::new("/etc/resolv.conf"))
        .collect();
    assert_eq!(
        resolvers.len(),
        1,
        "exactly one resolver mount: {resolvers:?}"
    );
    let src = match resolvers[0] {
        Mount::RoBind { src, .. } => src.clone(),
        other => panic!("the tap's resolver must be a plain read-only bind, got {other:?}"),
    };
    assert_ne!(
        src.as_path(),
        Path::new("/etc/resolv.conf"),
        "with a tap the cage must not read the host's resolver"
    );
    let body = std::fs::read_to_string(&src).expect("the synthetic resolver");
    assert!(
        body.contains(&crate::sandbox::nettap::CAGE_RESOLVER.to_string()),
        "{body}"
    );

    let without = spec_of(false);
    let resolvers: Vec<_> = without
        .mounts
        .iter()
        .filter(|m| m.dest() == Path::new("/etc/resolv.conf"))
        .collect();
    assert_eq!(resolvers.len(), 1, "still exactly one: {resolvers:?}");
    match resolvers[0] {
        Mount::RoBindTry { src, .. } => assert_eq!(
            src,
            Path::new("/etc/resolv.conf"),
            "without a tap the host's resolver is what the cage reads"
        ),
        other => panic!("expected the host's resolver, tried: {other:?}"),
    }
    assert!(
        !staged_etc(&without).join("resolv.conf").exists() && src.exists(),
        "no synthetic resolver is staged without a tap, and the first cage keeps its own"
    );
}

/// With `.git/config` closed to the cage, git is told to push a branch to its namesake, through the
/// channel that writes nothing; and the pairs a trusted `[env]` passes the same way survive it.
#[test]
fn a_protected_git_config_gets_push_auto_setup_remote_after_the_users_own_pairs() {
    let get = |env: &[(String, String)], k: &str| {
        env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
    };
    let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };

    let mut env = Vec::new();
    git_config_env(&mut env, "push.autoSetupRemote", "true");
    assert_eq!(get(&env, "GIT_CONFIG_COUNT").as_deref(), Some("1"));
    assert_eq!(
        get(&env, "GIT_CONFIG_KEY_0").as_deref(),
        Some("push.autoSetupRemote")
    );
    assert_eq!(get(&env, "GIT_CONFIG_VALUE_0").as_deref(), Some("true"));

    // Appended after the user's, never over them.
    let mut env = owned(&[
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "user.name"),
        ("GIT_CONFIG_VALUE_0", "someone"),
    ]);
    git_config_env(&mut env, "push.autoSetupRemote", "true");
    assert_eq!(get(&env, "GIT_CONFIG_COUNT").as_deref(), Some("2"));
    assert_eq!(get(&env, "GIT_CONFIG_KEY_0").as_deref(), Some("user.name"));
    assert_eq!(
        get(&env, "GIT_CONFIG_KEY_1").as_deref(),
        Some("push.autoSetupRemote")
    );

    // A setting the user wrote wins, whatever its case; a count sbx cannot read is left alone.
    for pairs in [
        vec![
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "PUSH.autosetupremote"),
            ("GIT_CONFIG_VALUE_0", "false"),
        ],
        vec![("GIT_CONFIG_COUNT", "two")],
    ] {
        let before = owned(&pairs);
        let mut env = before.clone();
        git_config_env(&mut env, "push.autoSetupRemote", "true");
        assert_eq!(env, before);
    }
}

/// A bind of `path` over itself, read-write or not.
fn host(path: &str, writable: bool) -> ExtraBind {
    ExtraBind {
        src: PathBuf::from(path),
        dest: PathBuf::from(path),
        writable,
    }
}

/// Every pin is laid, and no mount laid after it sits at or above its path, so nothing covers it.
/// A pin not laid at all fails here rather than passing as one nothing covers.
fn assert_nothing_covers_a_pin(mounts: &[Mount], pins: &[ExtraBind]) {
    for pin in pins {
        let at = mounts
            .iter()
            .position(|m| *m == pin.mount())
            .unwrap_or_else(|| panic!("{} is not laid: {mounts:#?}", pin.dest.display()));
        for m in &mounts[at + 1..] {
            assert!(
                !pin.dest.starts_with(m.dest()),
                "{} is covered by {m:?}: {mounts:#?}",
                pin.dest.display()
            );
        }
    }
}

/// Each pin lands right after the mount that covers its path, so a mount laid beneath it
/// afterwards stays on top: a read-only bind under `~/.config`, declared after a read-write home,
/// and a mask in the project. Appended at the end, the read-write `~/.config` pin covered both.
#[test]
fn a_pin_lands_after_its_cover_and_under_what_was_mounted_beneath_it() {
    let gh = host("/h/.config/gh", false);
    let mask = ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/file"),
        dest: PathBuf::from("/h/.config/repo/.env"),
        writable: false,
    };
    let mut mounts = vec![
        Mount::Tmpfs {
            dest: PathBuf::from("/"),
        },
        host("/h", true).mount(),
        gh.mount(),
        host("/h/.config/repo", true).mount(),
        mask.mount(),
    ];
    let pins = vec![
        host("/h/.config", true),
        ExtraBind {
            src: PathBuf::from("/data/fs/mask-1/dir"),
            dest: PathBuf::from("/h/.config/sbx"),
            writable: false,
        },
    ];
    assert_eq!(lay_pins(&mut mounts, &pins), Vec::new());
    assert_eq!(
        mounts
            .iter()
            .filter(|m| pins.iter().any(|p| **m == p.mount()))
            .count(),
        2,
        "both pins are laid: {mounts:#?}"
    );
    assert_eq!(
        mounts[2],
        pins[0].mount(),
        "right after the home: {mounts:#?}"
    );
    assert_eq!(
        mounts[3],
        pins[1].mount(),
        "and the root after it: {mounts:#?}"
    );
    let found = |path: &str| {
        mounts
            .iter()
            .rev()
            .find(|m| Path::new(path).starts_with(m.dest()))
            .cloned()
    };
    assert_eq!(found("/h/.config/gh/hosts.yml"), Some(gh.mount()));
    assert_eq!(found("/h/.config/repo/.env"), Some(mask.mount()));
    assert_nothing_covers_a_pin(&mounts, &pins);
}

/// A storage volume's image is pinned beside the data directory, from the closed file. The two sit
/// in one directory and neither path is above the other, so each keeps its own mount, and a bind of
/// something else beside them stays on top.
#[test]
fn an_image_is_pinned_beside_the_directory_it_stands_behind() {
    let decoy = |kind: &str, dest: &str| ExtraBind {
        src: Path::new("/data/fs/mask-1").join(kind),
        dest: PathBuf::from(dest),
        writable: false,
    };
    let other = host("/h/share/other", false);
    let mut mounts = vec![host("/h", true).mount(), other.mount()];
    let pins = [
        host("/h/share", true),
        decoy("dir", "/h/share/sbx"),
        decoy("file", "/h/share/sbx-storage.btrfs"),
    ];
    assert_eq!(lay_pins(&mut mounts, &pins), Vec::new());
    assert_eq!(mounts.len(), 5, "{mounts:#?}");
    assert_eq!(mounts[4], other.mount(), "{mounts:#?}");
    assert_nothing_covers_a_pin(&mounts, &pins);
}

/// A pin lands only on a host bind of its own path, and a read-write pin only on a read-write one:
/// over a tmpfs, over a decoy, or read-write over a read-only bind it would show the cage host
/// content or a mode nothing there grants.
#[test]
fn a_pin_lands_only_on_a_host_bind_that_grants_its_mode() {
    let pin = host("/h/.config", true);
    let root = ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/dir"),
        dest: PathBuf::from("/h/.config/sbx"),
        writable: false,
    };
    for cover in [
        Mount::Tmpfs {
            dest: PathBuf::from("/"),
        },
        Mount::RoBind {
            src: PathBuf::from("/data/fs/mask-1/dir"),
            dest: PathBuf::from("/h"),
        },
        Mount::Bind {
            src: PathBuf::from("/elsewhere"),
            dest: PathBuf::from("/h"),
        },
        host("/h", false).mount(),
    ] {
        let mut mounts = vec![cover.clone()];
        assert_eq!(
            lay_pins(&mut mounts, std::slice::from_ref(&pin)),
            vec![pin.clone()],
            "a pin left out is reported, for the launch to refuse"
        );
        assert_eq!(
            mounts,
            vec![cover.clone()],
            "the pin must not land on {cover:?}"
        );
    }
    // A read-only pin lands on a read-only host bind of its path.
    let mut mounts = vec![host("/h", false).mount()];
    assert_eq!(
        lay_pins(&mut mounts, std::slice::from_ref(&root)),
        Vec::new()
    );
    assert_eq!(mounts, vec![host("/h", false).mount(), root.mount()]);
    // With nothing at or above its path, it is reported too.
    let mut mounts = vec![Mount::Proc {
        dest: PathBuf::from("/proc"),
    }];
    assert_eq!(
        lay_pins(&mut mounts, std::slice::from_ref(&root)),
        vec![root.clone()]
    );
}

/// The directories held above the project are mounted from descriptors, as the bind they lie in is,
/// and the cage checks each: another cage that writes the bind could put a link in the place of one
/// between the plan and the mount. One it replaced before that refuses the launch, naming it.
#[test]
fn the_directories_held_above_the_project_are_mounted_from_their_descriptors() {
    let (data, tmp) = (TmpDir::new(), TmpDir::new());
    let shared = tmp.path().canonicalize().unwrap().join("ws");
    let project = shared.join("team/app/proj");
    std::fs::create_dir_all(&project).unwrap();
    let rw = |path: &Path| crate::config::Bind {
        path: path.to_path_buf(),
        writable: true,
    };
    let above = crate::config::held_parents(&[rw(&shared), rw(&project)]);
    let dirs = [shared.join("team"), shared.join("team/app")];
    assert_eq!(above, dirs.each_ref().map(|dir| rw(dir)));
    let over_itself = |path: &Path| ExtraBind {
        src: path.to_path_buf(),
        dest: path.to_path_buf(),
        writable: true,
    };
    let spec = crate::sandbox::spec::SandboxSpec::new(
        project.clone(),
        vec![over_itself(&shared).mount(), over_itself(&project).mount()],
        Vec::new(),
        NetPolicy::Shared,
        vec![OsString::from("/bin/sh")],
    )
    .expect("a spec")
    .with_parents_held(&dirs.each_ref().map(|dir| over_itself(dir)));
    let hold = || {
        let binds = [rw(&shared)];
        held_sources(data.path(), &project, &spec, &binds, &above, || true)
    };
    let seen: Vec<PathBuf> = spec
        .clone()
        .with_held_sources(hold().expect("the directories are held"))
        .seen_held_sources()
        .iter()
        .map(|held| held.dest().to_path_buf())
        .collect();
    let [team, app] = dirs.clone();
    assert_eq!(seen, [shared.clone(), team, app]);

    let moved = shared.join("moved");
    std::fs::rename(&dirs[0], &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dirs[0]).unwrap();
    let refused = hold().expect_err("a directory that is now a link is refused");
    assert!(
        refused.contains("a directory above the project or a bind"),
        "{refused}"
    );
    assert!(refused.contains("is a symlink"), "{refused}");
}

/// Nothing laid after a root bound from the decoy stays beneath it, since the decoy closes the
/// path and holds no mountpoint; beneath a root bound from itself, nothing read-write stays, since
/// that is sbx's own tree shown read-only.
#[test]
fn nothing_beneath_a_read_only_root_reopens_it() {
    let held = host("/h/.local/sbx/sub", true);
    let mask = ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/file"),
        dest: PathBuf::from("/h/.local/sbx/sub/secret"),
        writable: false,
    };
    let base = vec![
        host("/h", true).mount(),
        host("/h/.local/sbx", true).mount(),
        held.mount(),
        mask.mount(),
    ];

    let decoy = ExtraBind {
        src: PathBuf::from("/data/fs/mask-1/dir"),
        dest: PathBuf::from("/h/.local/sbx"),
        writable: false,
    };
    let mut mounts = base.clone();
    assert_eq!(
        lay_pins(&mut mounts, std::slice::from_ref(&decoy)),
        Vec::new()
    );
    assert_eq!(
        mounts,
        vec![
            host("/h", true).mount(),
            host("/h/.local/sbx", true).mount(),
            decoy.mount(),
        ],
        "nothing stays beneath the decoy"
    );

    let itself = host("/h/.local/sbx", false);
    let mut mounts = base;
    assert_eq!(
        lay_pins(&mut mounts, std::slice::from_ref(&itself)),
        Vec::new()
    );
    assert_eq!(
        mounts,
        vec![
            host("/h", true).mount(),
            host("/h/.local/sbx", true).mount(),
            itself.mount(),
            mask.mount(),
        ],
        "the read-only mask stays, the read-write directory does not"
    );
}

/// Each config bind's source is held as the object at its canonical path, and a bind whose path
/// gained a link since it was canonicalised refuses the launch, naming that bind, rather than being
/// left out: a read-only bind dropped from inside a read-write one leaves its subtree writable.
#[test]
fn a_bind_source_that_gained_a_link_refuses_the_launch_and_names_the_bind() {
    let tmp = TmpDir::new();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let (tree, sibling) = (base.join("tree"), base.join("sibling"));
    std::fs::create_dir_all(tree.join("inner")).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(tree.join("inner/notes"), b"declared").unwrap();
    let binds = vec![
        crate::config::Bind {
            path: tree.clone(),
            writable: true,
        },
        crate::config::Bind {
            path: tree.join("inner/notes"),
            writable: false,
        },
    ];

    let held = hold_bind_sources(&binds).expect("real paths are held");
    let paths: Vec<&Path> = held.iter().map(|h| h.path.as_path()).collect();
    assert_eq!(paths, [tree.as_path(), tree.join("inner/notes").as_path()]);

    std::fs::rename(tree.join("inner"), base.join("moved")).unwrap();
    std::os::unix::fs::symlink(&sibling, tree.join("inner")).unwrap();
    let why = hold_bind_sources(&binds).expect_err("a parent replaced with a link is refused");
    assert!(
        why.contains(&tree.join("inner/notes").display().to_string()),
        "the refusal names the bind: {why}"
    );
    assert!(
        why.contains(&format!("`{}` is a symlink", tree.join("inner").display())),
        "the refusal names the component replaced: {why}"
    );
    assert!(
        !why.contains("sbx gc"),
        "a bind source is the user's path, not a tree sbx reclaims: {why}"
    );
}

/// The line every cage wrapper ends on runs a command whose first word starts with a dash as a
/// program of that name, as `sbx run --` promises: bash's `exec` would otherwise read `-c` as an
/// emptied environment, `-l` and `-a` as a changed `argv[0]`, and refuse any other such word.
#[test]
fn the_wrapper_tail_runs_a_dash_led_command_as_a_program() {
    let bash = crate::pathfind::find_on_path("bash").expect("bash on PATH");
    for cmd in [
        &["--nope"][..],
        &["-c", "true"],
        &["-l", "true"],
        &["-a", "label", "true"],
    ] {
        let out = std::process::Command::new(&bash)
            .args(["-c", super::EXEC_COMMAND, "sbx-test"])
            .args(cmd)
            // bash words its refusal in the locale's language, and the test reads the words.
            .env("LC_ALL", "C")
            .output()
            .expect("run bash");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(127),
            "{cmd:?} ran as something else: {stderr}"
        );
        assert!(
            stderr.contains(&format!("{}: not found", cmd[0])),
            "{cmd:?} is looked up as a program: {stderr}"
        );
    }
}

/// The check the cage runs first hands the command on, whole, while each held source the cage sees
/// shows the object held at its path, and exits 125 naming the bind, before the command prints
/// anything, once one shows another object or nothing. It follows the object, not the name: the
/// directory moved back to its path passes again. A source covered by a later mount is not checked,
/// whatever its path shows. Its shell skips the file `BASH_ENV` names, which would otherwise run
/// ahead of the check. Run on the host, where each path is what the cage reaches through its mount.
#[test]
fn the_cage_runs_its_command_only_while_each_held_source_is_the_object_held() {
    let bash = crate::pathfind::find_on_path("bash").expect("bash on PATH");
    let stat = crate::pathfind::find_on_path("stat").expect("stat on PATH");
    let env_bin = stat.with_file_name("env");
    let spec_of = |mounts: Vec<Mount>, held: Vec<super::super::spec::HeldSource>| {
        SandboxSpec::new(
            PathBuf::from("/work"),
            mounts,
            Vec::new(),
            NetPolicy::Shared,
            vec![OsString::from("/bin/true")],
        )
        .expect("valid spec")
        .with_held_sources(held)
    };
    let ro = |p: &PathBuf| Mount::RoBind {
        src: p.clone(),
        dest: p.clone(),
    };
    let tmp = TmpDir::new();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let [dir, file, covered, rc] = ["a b'c", "notes", "covered", "rc"].map(|n| base.join(n));
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&covered).unwrap();
    std::fs::write(&file, b"declared").unwrap();
    std::fs::write(&rc, b"echo startup-file-ran\n").unwrap();
    let binds = [&dir, &file, &covered].map(|p| crate::config::Bind {
        path: p.clone(),
        writable: false,
    });
    let held = hold_bind_sources(&binds).expect("real paths are held");
    // Replaced after it was held, and hidden by the tmpfs laid at its path.
    std::fs::rename(&covered, base.join("covered.old")).unwrap();
    std::fs::create_dir(&covered).unwrap();
    let mounts = vec![
        ro(&dir),
        ro(&file),
        ro(&covered),
        Mount::Tmpfs {
            dest: covered.clone(),
        },
    ];
    let check = held_source_check(&bash, &env_bin, &spec_of(mounts, held))
        .expect("the identities are read");
    assert_eq!(
        held_source_check(&bash, &env_bin, &spec_of(vec![ro(&dir)], Vec::new())),
        Ok(Vec::new()),
        "a cage that holds nothing runs its command as it is"
    );
    let run = |check: &[OsString], cmd: &[&str]| {
        let out = std::process::Command::new(&check[0])
            .args(&check[1..])
            .args(cmd)
            .env("BASH_ENV", &rc)
            .output()
            .expect("run the check");
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let print = ["printf", "%s|", "ran", "with two words"];
    let changed = crate::testutil::names_a_preamble_changes(&check, &base, &[]);
    assert!(changed.is_empty(), "the check changes {changed:?}");

    let (code, stdout, stderr) = run(&check, &print);
    assert_eq!(
        (code, stdout.as_str()),
        (Some(0), "ran|with two words|"),
        "{stderr}"
    );
    // A command whose first word starts with a dash is a program like any other.
    let (code, _, stderr) = run(&check, &["--nope"]);
    assert_eq!(code, Some(127), "{stderr}");

    // The directory replaced by another at the same path, as a parent swapped while bwrap set the
    // cage up leaves it.
    std::fs::rename(&dir, base.join("moved")).unwrap();
    std::fs::create_dir(&dir).unwrap();
    let (code, stdout, stderr) = run(&check, &print);
    assert_eq!((code, stdout.as_str()), (Some(125), ""), "{stderr}");
    assert!(
        stderr.contains(&format!("the bind at {} is not the source", dir.display())),
        "the refusal names the bind: {stderr}"
    );

    std::fs::remove_dir(&dir).unwrap();
    std::fs::rename(base.join("moved"), &dir).unwrap();
    assert_eq!(
        run(&check, &print).0,
        Some(0),
        "the object held, back at its path"
    );
    std::fs::remove_file(&file).unwrap();
    let (code, stdout, stderr) = run(&check, &print);
    assert_eq!((code, stdout.as_str()), (Some(125), ""), "{stderr}");
    assert!(
        stderr.contains(&format!("the bind at {} is not the source", file.display())),
        "a path that shows nothing is refused too: {stderr}"
    );

    // The device counts, not the inode alone: the roots of `/proc` and `/sys` share inode 1, so
    // the procfs root presented as `/sys` is another object.
    let sys = PathBuf::from("/sys");
    let procfs = std::fs::File::open("/proc").unwrap();
    let posing = super::super::spec::HeldSource::new(sys.clone(), procfs.into());
    let check = held_source_check(&bash, &env_bin, &spec_of(vec![ro(&sys)], vec![posing]))
        .expect("the identity is read");
    let (code, _, stderr) = run(&check, &["true"]);
    assert_eq!(
        code,
        Some(125),
        "another filesystem's object with the same inode passes: {stderr}"
    );
}

/// The bind the cage's check refuses is named as every refusal names a path, written out: a line
/// break, an escape or a reordering character in a configured path neither starts a line that reads
/// as sbx's own nor reaches the terminal, and a letter outside ASCII is kept as it is. One row per
/// form, each a source held, then replaced at its path or removed from it, under a UTF-8 locale:
/// there, GNU `stat` quotes a path it cannot read with a reordering character left as it is.
#[test]
fn the_bind_the_cage_check_refuses_is_named_written_out() {
    let bash = crate::pathfind::find_on_path("bash").expect("bash on PATH");
    let stat = crate::pathfind::find_on_path("stat").expect("stat on PATH");
    let env_bin = stat.with_file_name("env");
    let tmp = TmpDir::new();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let forged = "sbx: note: forged";
    let mut slipped = Vec::new();
    for (row, name) in [
        format!("a\n{forged}"),
        "b\u{1b}[31mred".to_string(),
        "c\u{202e}d".to_string(),
        "café".to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        for how in ["replaced", "removed"] {
            let parent = base.join(how);
            std::fs::create_dir_all(&parent).unwrap();
            let dir = parent.join(&name);
            std::fs::create_dir(&dir).unwrap();
            let bind = crate::config::Bind {
                path: dir.clone(),
                writable: false,
            };
            let held = hold_bind_sources(&[bind]).expect("a real path is held");
            let spec = SandboxSpec::new(
                PathBuf::from("/work"),
                vec![Mount::RoBind {
                    src: dir.clone(),
                    dest: dir.clone(),
                }],
                Vec::new(),
                NetPolicy::Shared,
                vec![OsString::from("/bin/true")],
            )
            .expect("valid spec")
            .with_held_sources(held);
            let check = held_source_check(&bash, &env_bin, &spec).expect("the identity is read");
            std::fs::rename(&dir, base.join(format!("moved-{how}-{row}"))).unwrap();
            if how == "replaced" {
                std::fs::create_dir(&dir).unwrap();
            }
            let out = std::process::Command::new(&check[0])
                .args(&check[1..])
                .arg("true")
                .env("LC_ALL", "C.UTF-8")
                .output()
                .expect("run the check");
            let err = String::from_utf8_lossy(&out.stderr);
            let named = format!(
                "the bind at {} is not the source",
                crate::diag::visible_path(&dir)
            );
            if out.status.code() != Some(125)
                || !err.contains(&named)
                || err.lines().any(|l| l.starts_with(forged))
                || err.contains(['\x1b', '\u{202e}'])
            {
                slipped.push(format!(
                    "{name:?} {how}: exit {:?}\n{err}",
                    out.status.code()
                ));
            }
        }
    }
    assert!(slipped.is_empty(), "{}", slipped.join("\n"));
}

/// A link an image carries is read as the image reads it, never followed onto the host: an absolute
/// target names a path inside the image, which the image may lack. Followed on the host, a
/// destination under `/link` read as carried when the host held it, and an empty host directory
/// read as the image's own place to cover with a tmpfs.
#[test]
fn an_image_link_is_read_inside_the_image_not_followed_onto_the_host() {
    let tmp = TmpDir::new();
    let outside = tmp.join("outside");
    std::fs::create_dir_all(outside.join("carried")).unwrap();
    std::fs::write(outside.join("carried/file"), b"host").unwrap();
    std::fs::create_dir_all(outside.join("empty")).unwrap();
    let rootfs = tmp.join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    std::os::unix::fs::symlink(&outside, rootfs.join("link")).unwrap();

    assert!(
        kind_in_image(&rootfs, Path::new("/link/carried/file")).is_none(),
        "the image lacks what its link names; the host's file says nothing about it"
    );
    let refused = |dest: &str| {
        writable_anchor(&rootfs, Path::new(dest))
            .expect_err("an empty host directory is not one the image carries to cover")
            .to_string()
    };
    // What is in the way is named for what it is, since no directory is there to look into.
    let said = refused("/link/empty/x");
    assert!(
        said.contains("`/link` is a link in the image") && !said.contains("directory"),
        "{said}"
    );
    std::fs::write(rootfs.join("file"), b"").unwrap();
    let said = refused("/file/x");
    assert!(said.contains("`/file` is not a directory"), "{said}");
    // What the image does carry is still read as carried, the link itself included.
    std::fs::create_dir_all(rootfs.join("srv/data")).unwrap();
    let kind = |dest: &str| kind_in_image(&rootfs, Path::new(dest));
    assert_eq!(kind("/srv/data"), Some(libc::S_IFDIR));
    assert_eq!(kind("/link"), Some(libc::S_IFLNK));

    // An empty directory the image carries is covered itself.
    std::fs::create_dir_all(rootfs.join("srv/empty")).unwrap();
    assert_eq!(
        writable_anchor(&rootfs, Path::new("/srv/empty/x")).unwrap(),
        PathBuf::from("/srv/empty")
    );
    // A populated one gets the one directory it lacks, created in the image and covered, and never
    // the rest of the path.
    std::fs::create_dir_all(rootfs.join("run/lock")).unwrap();
    assert_eq!(
        writable_anchor(&rootfs, Path::new("/run/user/1000")).unwrap(),
        PathBuf::from("/run/user")
    );
    assert!(rootfs.join("run/user").is_dir());
    assert_eq!(
        std::fs::read_dir(rootfs.join("run/user")).unwrap().count(),
        0
    );
}

/// A project's id is the one its runtime trees are keyed by, from every build of sbx: each value here
/// is the id of that path, and an id that moved would leave the project's home and store behind under
/// the old one. The shapes reach every branch of the derivation: no component at all; a component
/// shorter than, as long as and longer than a word; the separators and `.` components
/// [`Path::components`] normalises away, so those paths take their normal form's id; a leading `.`
/// and a `..`, which it keeps; bytes that are not UTF-8; and inputs leaving each remainder of the
/// last word.
#[test]
fn a_project_id_is_the_one_its_trees_are_keyed_by() {
    use std::os::unix::ffi::OsStrExt;
    let ids: [(&[u8], &str); 21] = [
        (b"", "bd60acb658c79e45"),
        (b"/", "bd60acb658c79e45"),
        (b"/./", "bd60acb658c79e45"),
        (b"/a", "5efaa56e1b6d9df7"),
        (b"/abc", "fcf027d6dad579dd"),
        (b"/abcd", "1f2f7f9cbe7e67b6"),
        (b"/abcdef", "e2d8f41960b63de1"),
        (b"/abcdefg", "0c656aa45f549da6"),
        (b"/abcdefgh", "96cad2b25f415214"),
        (b"/home/user/work/app", "196dfc327e55d48e"),
        (b"/home/user/work/app/", "196dfc327e55d48e"),
        (b"//home//user/work//app", "196dfc327e55d48e"),
        (b"/home/./user/work/app/.", "196dfc327e55d48e"),
        (b"./home", "42edd1f794638dd0"),
        (b"home/user", "286a00f6fcc9175b"),
        (b"/home/../user", "4b9966bc916c0470"),
        (b"/..", "194f230b041e7602"),
        (b"/srv/caf\xe9/\xff\xfe", "00412b0861471e02"),
        (
            b"/a/bb/ccc/dddd/eeeee/ffffff/ggggggg/hhhhhhhh/iiiiiiiii",
            "e531f199a736d641",
        ),
        (b"/x/.hidden/..dots/.../y", "e4151b36e6dc7972"),
        (
            b"/nix/store/0123456789abcdfghijklmnpqrsvwxyz-some-package-with-a-long-name-1.2.3/share",
            "3e7d702b9c314d05",
        ),
    ];
    for (path, id) in ids {
        assert_eq!(
            project_id(Path::new(std::ffi::OsStr::from_bytes(path))),
            id,
            "the id of `{}` moved",
            String::from_utf8_lossy(path)
        );
    }
}

/// What a refusal of a mount, or the warning on a project mounted read-only, names is written out:
/// a line break in a path does not start a line that reads as sbx's own. One row per path a
/// message interpolates, each reached through the function that builds it; the refusal that names a
/// destination and the directory above it has a row for each, as has the warning that names the
/// project and the control-plane root.
#[test]
fn the_paths_a_refusal_of_a_mount_names_are_written_out() {
    use std::os::unix::ffi::OsStringExt as _;
    const FORGED: &str = "sbx: note: forged";
    let tmp = TmpDir::new();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let forged = base.join(format!("o\n{FORGED}"));
    // An image whose `/etc` holds a file, and which carries a populated directory named with a
    // line break.
    let rootfs = image_like(&base);
    std::fs::create_dir_all(rootfs.join(format!("o\n{FORGED}/inner"))).unwrap();
    let refused = |dest: PathBuf| {
        let bind = ExtraBind {
            src: PathBuf::from("/host/data"),
            dest,
            writable: false,
        };
        distro_writable(&rootfs, Path::new("/home/u/proj"), &[bind])
            .map(drop)
            .map_err(|e| e.to_string())
    };
    // A path below `prefix` whose first name is not UTF-8 and holds a line break.
    let not_utf8 = |prefix: &str| {
        let mut bytes = prefix.as_bytes().to_vec();
        bytes.extend_from_slice(b"\xff\n");
        bytes.extend_from_slice(FORGED.as_bytes());
        bytes.extend_from_slice(b"/x");
        PathBuf::from(OsString::from_vec(bytes))
    };
    // A home with no `.local`, under a data directory named with a line break, and the plans
    // that mount the project's pool and a pin over that home.
    let home = forged.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let project = TmpDir::new();
    let mut pool = assembled();
    pool.mounts.push(Mount::RoBindTry {
        src: base.join("pool"),
        dest: project_pool_dest(),
    });
    let mut pins = assembled();
    pins.mounts = vec![
        Mount::Bind {
            src: home.clone(),
            dest: PathBuf::from(SANDBOX_HOME),
        },
        Mount::Bind {
            src: home.join(".local"),
            dest: Path::new(SANDBOX_HOME).join(".local"),
        },
    ];
    let bind = crate::config::Bind {
        path: forged.join("gone"),
        writable: false,
    };

    let rows: [(&str, Result<(), String>, &str); 11] = [
        (
            "a destination that is not an absolute path",
            refused(PathBuf::from(format!("o\n{FORGED}"))),
            "is not a path a mount can be given inside the cage",
        ),
        (
            "a directory to create below a populated one",
            refused(not_utf8("/etc/")),
            "is not a path sbx can create in the image",
        ),
        (
            "a destination below a directory of the distribution",
            refused(PathBuf::from(format!("/etc/o\n{FORGED}"))),
            "and sbx will not cover `/etc`",
        ),
        (
            "a directory of the distribution",
            refused(PathBuf::from(format!("/o\n{FORGED}/x"))),
            "and sbx will not cover",
        ),
        (
            "a top-level directory to create",
            refused(not_utf8("/")),
            "is not a path sbx can create in the image",
        ),
        (
            "the project's mise pool",
            hold_project_pool(&forged, project.path(), &pool).map(drop),
            "cannot hold the project's mise pool",
        ),
        (
            "a pin over the home",
            hold_home_pins(&pins).map(drop),
            "which the launch mounts over the cage's home",
        ),
        (
            "a config bind's source",
            hold_bind_sources(&[bind]).map(drop),
            "cannot hold the bind source",
        ),
        (
            "a held source whose identity cannot be read",
            Err(super::held::unreadable_held_source(
                &forged,
                &std::io::Error::from_raw_os_error(libc::EBADF),
            )),
            "cannot read the bind source",
        ),
        (
            "a project at a control-plane root",
            Err(control_plane_project_warning(&forged, Path::new("/data"))),
            "is sbx's own control plane `/data`",
        ),
        (
            "a control-plane root a project is at",
            Err(control_plane_project_warning(Path::new("/data"), &forged)),
            "the project root `/data` is sbx's own control plane",
        ),
    ];
    let failures: Vec<String> = rows
        .into_iter()
        .filter_map(|(what, result, phrase)| match result {
            Ok(()) => Some(format!("{what}: no refusal")),
            Err(message)
                if message.contains(phrase)
                    && !message.lines().any(|line| line.starts_with(FORGED)) =>
            {
                None
            }
            Err(message) => Some(format!("{what}: {message:?}")),
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

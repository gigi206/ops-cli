//! `sbx storage` end to end.
//!
//! `sbx storage init` on a host without `btrfs-progs`, where sbx formats the volume with a copy it
//! provisions for itself. Where that copy is built decides whether the data directory can still
//! adopt the volume: a `store` left in it reads as data `sbx storage use` would strand, and `use`
//! refuses. Skipped, not failed, where the host runs no cage or the binary cache is out of reach.
//!
//! The first interactive launch on a host a volume is worth it on, which adopts one without asking,
//! and keeps the plain directory when the volume cannot be set up. `udisksctl` and `mkfs.btrfs` are
//! stand-ins there, so no loop device is attached and nothing is mounted. Skipped where the host is
//! not one a volume is adopted on, which is asked of the host and not of the launch.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::Reaped;
use common::pty::Pty;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A `PATH` of one directory under `root`, linking the programs a volume creation provisions with,
/// as the inherited `PATH` finds them, and no `mkfs.btrfs`, so sbx has to build its own. Leaving out
/// whole directories of the host's would take whatever else they hold with them: a runner may keep
/// `bwrap` beside its `mkfs.btrfs`.
fn path_without_mkfs_btrfs(root: &Path) -> PathBuf {
    let dir = root.join("bin");
    std::fs::create_dir_all(&dir).unwrap();
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    for name in ["nix", "nix-store", "bwrap"] {
        if let Some(found) = common::program_in(name, &inherited) {
            std::os::unix::fs::symlink(found, dir.join(name)).unwrap();
        }
    }
    dir
}

#[test]
fn a_volume_formatted_with_provisioned_btrfs_progs_leaves_the_data_directory_adoptable() {
    let root = TmpDir::prefixed("st", "noprogs");
    let data_home = root.join("data");
    let image = root.join("img/x.btrfs");
    // A directory of the user's own beside the image, under the name a store built beside the
    // image would take.
    let theirs = root.join("img/x.tools/keep");
    std::fs::create_dir_all(&theirs).unwrap();
    std::fs::write(theirs.join("file"), b"theirs").unwrap();

    // Built once: the probe runs its launch a second time after a download failure.
    let path = path_without_mkfs_btrfs(root.path());
    let init = common::probe(|| {
        common::isolated_sbx("st-")
            .args(["storage", "init", "--size", "2G", "--image"])
            .arg(&image)
            .env("PATH", &path)
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage init")
    });
    let out = match init {
        common::Probe::Ran(out) => out,
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping storage init without btrfs-progs: it failed on a download, twice ({why})"
            );
            return;
        }
        // The provisioned copy runs in a cage, so a host that runs one with the same programs runs
        // it too, and what stopped the format is then `init`'s own. Asked only here: a cage costs a
        // userland.
        common::Probe::Incapable(why) => {
            // Beside the programs and not around them: sbx runs none that its cage could write.
            let project = root.join("proj");
            std::fs::create_dir_all(&project).unwrap();
            probe_or_skip!(
                "storage init without btrfs-progs",
                common::isolated_sbx("st-")
                    .args(["run", "--", "true"])
                    .current_dir(&project)
                    .env("PATH", &path)
                    .env("XDG_DATA_HOME", root.join("capable"))
                    .output()
                    .expect("spawn sbx run")
            );
            panic!("this host runs a cage, and the volume was not formatted: {why}");
        }
    };
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        said.contains("formatting with sbx's own btrfs-progs"),
        "the volume was not formatted with the copy sbx provisions: {said}"
    );
    assert!(image.is_file(), "no image was created: {said}");

    let data = data_home.join("sbx");
    assert!(
        data.join("store").symlink_metadata().is_err(),
        "the provisioned btrfs-progs was built into the data directory's store, which `sbx \
         storage use` then refuses to strand"
    );
    assert!(
        data.join("storage-tools").symlink_metadata().is_err(),
        "the store btrfs-progs was built into outlived the format"
    );
    assert_eq!(
        std::fs::read(theirs.join("file")).ok().as_deref(),
        Some(&b"theirs"[..]),
        "a directory beside the image that sbx did not create was removed"
    );
}

/// Install a stand-in for the host program `name` in `dir`: a script that appends its arguments to
/// `log`, one call per line, and exits `status` after printing `stderr` there.
///
/// Written by a child shell, so the descriptor that writes it is never open in this process: a test
/// running beside this one that forked while it was would hold it across its own `exec`, and the
/// stand-in would then fail to run as a busy text file.
fn stand_in(dir: &Path, name: &str, log: &Path, status: i32, stderr: &str) {
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {log}\nprintf '%s\\n' {stderr} >&2\nexit {status}\n",
        log = common::sh(log),
        stderr = common::sh_word(stderr),
    );
    install_script(&dir.join(name), &script);
}

/// Write `script` to `path` as an executable, from a child shell for the reason [`stand_in`] gives.
fn install_script(path: &Path, script: &str) {
    let written = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
        ])
        .arg(script)
        .arg(path)
        .status()
        .expect("spawn /bin/sh");
    assert!(written.success(), "writing the stand-in {}", path.display());
}

/// The host programs a first-launch adoption runs, as stand-ins in `root/bin`, every call recorded
/// in `root/calls.log`: a format that succeeds without writing anything, and an attach udisks
/// refuses, as it does outside a local active session, so the volume is created and never mounted.
/// Returns the directory to put on `PATH` and the log.
fn adoption_stand_ins(root: &Path) -> (PathBuf, PathBuf) {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let calls = root.join("calls.log");
    stand_in(&bin, "mkfs.btrfs", &calls, 0, "");
    stand_in(
        &bin,
        "udisksctl",
        &calls,
        1,
        "Error setting up loop device: Not authorized to perform operation",
    );
    (bin, calls)
}

/// Whether the first launch in `data_home`, which wrote `said`, set about adopting a volume.
///
/// The record this reads is written by the step under test, so its absence says nothing of the host
/// by itself: where the host is one a volume is adopted on ([`adopts_a_volume`]), it is the failure.
#[track_caller]
fn set_about_adopting(data_home: &Path, said: &str) -> bool {
    if data_home.join("sbx/.storage-offered").exists() {
        return true;
    }
    assert!(
        !adopts_a_volume(data_home),
        "this host has all a volume is adopted for, and the first launch did not set about it: \
         {said}"
    );
    false
}

/// Whether the host has all a first launch adopts a volume for, `udisksctl` and `mkfs.btrfs` apart,
/// which are stand-ins here: a loop device, a kernel that mounts btrfs, and an ext or XFS filesystem
/// to hold `data_home`.
///
/// Narrower than what sbx asks, never wider: sbx measures a filesystem it does not know, and may
/// adopt a volume on one that is answered `false` here.
fn adopts_a_volume(data_home: &Path) -> bool {
    let lists_btrfs = std::fs::read_to_string("/proc/filesystems").is_ok_and(|listed| {
        listed
            .lines()
            .any(|line| line.split_whitespace().last() == Some("btrfs"))
    });
    let has_module = || {
        std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|release| {
            Path::new("/lib/modules")
                .join(release.trim())
                .join("kernel/fs/btrfs")
                .exists()
        })
    };
    let held = data_home.ancestors().find(|dir| dir.exists());
    Path::new("/dev/loop-control").exists()
        && (lists_btrfs || has_module())
        && held.is_some_and(|dir| matches!(filesystem_magic(dir), Some(0xEF53 | 0x5846_5342)))
}

/// The magic number of the filesystem that holds `path`, or none when it cannot be asked.
fn filesystem_magic(path: &Path) -> Option<u32> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statfs` is integers throughout, for which all-zero is a value; it is read only once
    // the call below has filled it.
    let mut found: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a path that ends on its NUL, and a struct of the size the call writes.
    let asked = unsafe { libc::statfs(path.as_ptr(), &mut found) };
    // Held to 32 bits, since the field is signed on some targets.
    (asked == 0).then_some((found.f_type as u64 & 0xffff_ffff) as u32)
}

/// Launch `sbx run` on a terminal, with `bin` as the whole `PATH` and `data_home` as the data home,
/// and read the terminal until it exits, never past a minute. The launch stops on its configuration
/// before it builds anything, so all it does is the first-launch step.
///
/// A question on the terminal is a failure here: nothing answers it, so waiting would only wait out
/// the minute. Returns whether it exited, and what it wrote.
fn first_launch(project: &Path, bin: &Path, data_home: &Path) -> (bool, String) {
    let mut pty = Pty::open(None);
    let mut child = Reaped(
        common::isolated_sbx("st-")
            .args(["run", "--config", "x = = not toml", "--", "true"])
            .current_dir(project)
            .env("PATH", bin)
            .env("XDG_DATA_HOME", data_home)
            .env_remove("SBX_DATA_DIR")
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_TTY")
            .stdin(pty.stdio())
            .stdout(pty.stdio())
            .stderr(pty.stdio())
            .spawn()
            .expect("spawn sbx run on a terminal"),
    );
    pty.release_slave();

    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let exited = loop {
        pty.read_into(&mut out, 300);
        assert!(
            !String::from_utf8_lossy(&out).contains("[y/N]"),
            "the first launch asked instead of adopting: {}",
            String::from_utf8_lossy(&out)
        );
        if child.0.try_wait().expect("poll sbx run").is_some() {
            for _ in 0..10 {
                if !pty.read_into(&mut out, 100) {
                    break;
                }
            }
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
    };
    (exited, String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn a_first_interactive_launch_adopts_a_volume_without_asking_and_keeps_the_plain_directory_when_it_cannot()
 {
    let root = TmpDir::prefixed("st", "first");
    let data_home = root.join("data");
    let project = root.join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let (bin, calls) = adoption_stand_ins(root.path());

    let (exited, said) = first_launch(&project, &bin, &data_home);
    assert!(exited, "the launch did not end within a minute: {said}");

    let data = data_home.join("sbx");
    if !set_about_adopting(&data_home, &said) {
        skip_incapable!(
            "skipping first-launch adoption: this host is not one a volume is adopted on ({said})"
        );
        return;
    }
    let calls = std::fs::read_to_string(&calls).unwrap_or_default();
    assert!(
        calls.lines().any(|c| c.starts_with("loop-setup")),
        "the volume was never attached; the stand-ins saw {calls:?}: {said}"
    );
    assert!(
        !data.join("storage.toml").exists(),
        "a volume that never mounted was adopted: {said}"
    );
    assert!(
        said.contains("continuing on the plain data directory"),
        "the launch did not say it kept the plain directory: {said}"
    );
    assert!(
        data_home
            .join("sbx-storage.btrfs")
            .symlink_metadata()
            .is_err(),
        "the volume that could not be set up stayed behind, where `sbx storage init` meets it: \
         {said}"
    );
}

/// The paths `sbx storage unuse`, `status` and `init` print on stdout are written out: the data
/// directory is where `$XDG_DATA_HOME` puts it, and the image is the one `--image` named, which
/// the pointer's rule holds to no control character but lets carry a line separator. One row per
/// verb, each told apart by a phrase only it prints. Nothing is mounted: `init` meets a stand-in
/// `mkfs.btrfs` that refuses, after the line that names the image.
///
/// The fixture root is short on purpose: the data directory, `sbx` under that home, must stay
/// within the length sbx admits for the sockets it binds there, on a runner whose home is longer
/// than this one's.
#[test]
fn the_paths_a_storage_report_names_are_written_out() {
    let forged = "sbx: note: forged";
    let root = TmpDir::new("st");
    // A data home whose name carries a line break, holding a pointer for `unuse` to clear.
    let data_home = root.join(format!("o\n{forged}"));
    let dir = data_home.join("sbx");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("storage.toml"),
        "image = \"/nonexistent-by-construction/v.btrfs\"\n",
    )
    .unwrap();
    let unuse = common::isolated_sbx("st-")
        .args(["storage", "unuse"])
        .env("XDG_DATA_HOME", &data_home)
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage unuse");
    // An image that does not exist, whose name carries a line separator.
    let image = root.join("v\u{2028}sbx: note: forged.btrfs");
    let status = common::isolated_sbx("st-")
        .args(["storage", "status", "--image"])
        .arg(&image)
        .env("XDG_DATA_HOME", root.join("plain"))
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage status");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    stand_in(
        &bin,
        "mkfs.btrfs",
        &root.join("calls.log"),
        1,
        "stand-in refuses",
    );
    let inherited = std::env::var_os("PATH").filter(|p| !p.is_empty());
    let path = std::env::join_paths(
        std::iter::once(bin.clone()).chain(inherited.iter().flat_map(std::env::split_paths)),
    )
    .expect("a PATH entry holds a `:`");
    let init = common::isolated_sbx("st-")
        .args(["storage", "init", "--image"])
        .arg(root.join("i\u{2028}sbx: note: forged.btrfs"))
        .env("PATH", path)
        .env("XDG_DATA_HOME", root.join("plain"))
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage init");
    let mut wrong = Vec::new();
    for (verb, out, phrase, code) in [
        ("unuse", &unuse, "again.", 0),
        ("status", &status, "sbx storage", 0),
        ("init", &init, "logical, sparse", 1),
    ] {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.code() != Some(code)
            || !stdout.contains(phrase)
            || stdout.lines().any(|l| l.starts_with(forged))
            || stdout.contains('\u{2028}')
        {
            wrong.push(format!(
                "{verb}: {}\nstdout: {stdout:?}\nstderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A storage verb run by hand settles where the data lives, so the first interactive launch after
/// it adopts nothing: after `sbx storage unuse`, a volume adopted there would undo what was just
/// asked for. Gated on a launch in a second, untouched data home adopting one, so a host where no
/// launch would cannot pass this by doing nothing.
#[test]
fn a_storage_verb_run_by_hand_settles_the_first_launch() {
    let root = TmpDir::prefixed("st", "byhand");
    let project = root.join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let (bin, calls) = adoption_stand_ins(root.path());

    let untouched = root.join("untouched");
    let (exited, said) = first_launch(&project, &bin, &untouched);
    assert!(exited, "the launch did not end within a minute: {said}");
    if !set_about_adopting(&untouched, &said) {
        skip_incapable!(
            "skipping first-launch adoption: this host is not one a volume is adopted on ({said})"
        );
        return;
    }

    let data_home = root.join("data");
    let unuse = common::isolated_sbx("st-")
        .args(["storage", "unuse"])
        .env("XDG_DATA_HOME", &data_home)
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage unuse");
    assert!(
        unuse.status.success(),
        "{}",
        String::from_utf8_lossy(&unuse.stderr)
    );
    std::fs::remove_file(&calls).unwrap();

    let (exited, said) = first_launch(&project, &bin, &data_home);
    assert!(exited, "the launch did not end within a minute: {said}");
    assert_eq!(
        std::fs::read_to_string(&calls).unwrap_or_default(),
        "",
        "the first launch after `sbx storage unuse` set up a volume: {said}"
    );
    assert!(
        data_home
            .join("sbx-storage.btrfs")
            .symlink_metadata()
            .is_err(),
        "the first launch after `sbx storage unuse` created a volume: {said}"
    );
}

/// A volume created by hand with `sbx storage init` is not adopted by the next interactive launch:
/// nothing changes until `sbx storage use`. Without the record `init` leaves, the launch would find
/// the image and attach it. Gated on a launch in an untouched data home adopting one, as above.
#[test]
fn a_volume_created_by_hand_waits_for_use_rather_than_the_first_launch() {
    let root = TmpDir::prefixed("st", "byinit");
    let project = root.join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let (bin, calls) = adoption_stand_ins(root.path());

    let untouched = root.join("untouched");
    let (exited, said) = first_launch(&project, &bin, &untouched);
    assert!(exited, "the launch did not end within a minute: {said}");
    if !set_about_adopting(&untouched, &said) {
        skip_incapable!(
            "skipping first-launch adoption: this host is not one a volume is adopted on ({said})"
        );
        return;
    }

    let data_home = root.join("data");
    let init = common::isolated_sbx("st-")
        .args(["storage", "init", "--size", "2G"])
        .env("PATH", &bin)
        .env("XDG_DATA_HOME", &data_home)
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let image = data_home.join("sbx-storage.btrfs");
    assert!(image.is_file(), "`sbx storage init` created no image");
    std::fs::remove_file(&calls).unwrap();

    let (exited, said) = first_launch(&project, &bin, &data_home);
    assert!(exited, "the launch did not end within a minute: {said}");
    let calls = std::fs::read_to_string(&calls).unwrap_or_default();
    assert!(
        !calls.lines().any(|c| c.starts_with("loop-setup")),
        "the first launch attached the volume `sbx storage init` created: {said}"
    );
    assert!(
        image.is_file(),
        "the first launch removed the volume `sbx storage init` created: {said}"
    );
}

/// A `sbx storage init` killed while it formats leaves no image: half-formatted, it would be taken
/// for a volume by every later command. What stays is the directory it formatted in, which the next
/// `init` names, and once that is removed a volume is created as if nothing had happened. The
/// `mkfs.btrfs` here is a stand-in that kills the sbx that ran it.
#[test]
fn an_interrupted_format_leaves_no_image() {
    let root = TmpDir::prefixed("st", "cut");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let data_home = root.join("data");
    let image = root.join("vol.btrfs");
    let work = root.join("vol.btrfs.seed");
    let named = image.display().to_string();
    let init = ["init", "--size", "2G", "--image", &named];

    install_script(&bin.join("mkfs.btrfs"), "#!/bin/sh\nkill -9 \"$PPID\"\n");
    let (code, out, err) = storage(&data_home, &bin, &init);
    assert_eq!(code, None, "the format was not cut short: {out}{err}");
    assert!(
        image.symlink_metadata().is_err(),
        "an interrupted format left an image"
    );

    install_script(&bin.join("mkfs.btrfs"), "#!/bin/sh\nexit 0\n");
    let (code, out, err) = storage(&data_home, &bin, &init);
    assert!(
        code == Some(1) && err.contains(&work.display().to_string()),
        "exit {code:?}, naming what the interrupted format left: {out}{err}"
    );

    std::fs::remove_dir_all(&work).unwrap();
    let (code, out, err) = storage(&data_home, &bin, &init);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        image.is_file() && work.symlink_metadata().is_err(),
        "the volume was not created, or what formatted it stayed: {out}{err}"
    );
}

/// A `udisksctl` stand-in whose `loop-setup` attaches `/dev/loop99` and whose `mount` runs
/// `mount`, every call recorded in `log`; any other subcommand succeeds.
fn udisks_stand_in(dir: &Path, log: &Path, mount: &str) {
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {log}\ncase \"$1\" in\n\
         loop-setup) printf 'Mapped file %s as /dev/loop99.\\n' \"$3\" ;;\n\
         mount) {mount} ;;\nesac\n",
        log = common::sh(log),
    );
    install_script(&dir.join("udisksctl"), &script);
}

/// `sbx storage init` refuses an argument it can do nothing with as one that does not parse, exit `2`,
/// and an image that is already there as an operation that cannot be done, exit `1`, both before it
/// looks for the tools that format a volume, which it may have to fetch.
#[test]
fn init_refuses_before_it_looks_for_its_tools() {
    let root = TmpDir::prefixed("st", "initargs");
    let there = root.join("there.btrfs");
    std::fs::write(&there, b"someone's").unwrap();
    let there = there.to_str().expect("a UTF-8 path");
    let free = root.join("free.btrfs");
    let free = free.to_str().expect("a UTF-8 path");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let calls = root.join("calls.log");
    stand_in(&bin, "mkfs.btrfs", &calls, 1, "stand-in refuses");
    let mut wrong = Vec::new();
    for (args, code, said) in [
        (["--image", free, "--label", "a b"], 2, "invalid label"),
        (["--image", free, "--size", "lots"], 2, "size"),
        (["--image", "rel.btrfs", "--size", "2G"], 2, "absolute path"),
        (["--image", there, "--size", "2G"], 1, "already exists"),
    ] {
        let out = common::isolated_sbx("st-")
            .args(["storage", "init"])
            .args(args)
            .env("PATH", &bin)
            .env("XDG_DATA_HOME", root.join("data"))
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage init");
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(code) || !stderr.contains(said) || !out.stdout.is_empty() {
            wrong.push(format!(
                "{args:?}: {}\nstdout: {}\nstderr: {stderr}",
                out.status,
                String::from_utf8_lossy(&out.stdout)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(!calls.exists(), "a refused `init` ran its tool");
    assert_eq!(std::fs::read(there).unwrap(), b"someone's");
}

/// `sbx storage status` gives the room left on the disk that holds the image, on the page and in
/// the JSON, and none for an image that is not there.
#[test]
fn status_gives_the_room_left_on_the_disk_of_the_image() {
    let root = TmpDir::prefixed("st", "room");
    let image = root.join("vol.btrfs");
    let status = |args: &[&str]| {
        let out = common::isolated_sbx("st-")
            .args(["storage", "status", "--image"])
            .arg(&image)
            .args(args)
            .env("XDG_DATA_HOME", root.join("data"))
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage status");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).expect("UTF-8")
    };
    let room = || {
        let json: serde_json::Value = serde_json::from_str(&status(&["--json"])).expect("JSON");
        (json["host_free_bytes"].as_u64(), status(&[]))
    };
    let (absent, page) = room();
    assert_eq!(absent, None, "{page}");
    assert!(!page.contains("host disk"), "{page}");

    std::fs::write(&image, b"").unwrap();
    let (free, page) = room();
    assert!(free.is_some(), "{page}");
    assert!(page.contains("\n  host disk   "), "{page}");
}

/// `sbx storage status` names what an earlier migration set aside beside the data directory,
/// whether the volume it reports on is there or not, and deletes nothing.
#[test]
fn status_names_what_a_migration_set_aside() {
    let root = TmpDir::prefixed("st", "aside");
    let data_home = std::fs::canonicalize(root.path()).unwrap().join("data");
    std::fs::create_dir_all(data_home.join("sbx")).unwrap();
    let image = root.join("vol.btrfs");
    let status = |args: &[&str]| {
        let out = common::isolated_sbx("st-")
            .args(["storage", "status", "--image"])
            .arg(&image)
            .args(args)
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage status");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).expect("UTF-8")
    };
    let listed = || {
        let json: serde_json::Value = serde_json::from_str(&status(&["--json"])).expect("JSON");
        json["set_aside"].clone()
    };
    assert_eq!(listed(), serde_json::json!([]));
    assert!(!status(&[]).contains("set aside"));

    let old = data_home.join("sbx.old-1767225600");
    std::fs::create_dir(&old).unwrap();
    for there in [false, true] {
        if there {
            std::fs::write(&image, b"").unwrap();
        }
        let page = status(&[]);
        assert!(
            page.contains(&format!("set aside is at {}", old.display()))
                && !page.contains("rm -rf"),
            "{page}"
        );
        assert_eq!(listed(), serde_json::json!([old]));
    }
    assert!(old.is_dir());
}

/// `sbx storage status` says that `$SBX_DATA_DIR` decides what sbx reads, on the page and in the
/// JSON.
#[test]
fn status_says_when_the_environment_names_the_data_directory() {
    let root = TmpDir::prefixed("st", "override");
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();
    let named = root.join("named");
    let status = |json: &[&str]| {
        let out = common::isolated_sbx("st-")
            .args(["storage", "status", "--image"])
            .arg(&image)
            .args(json)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("SBX_DATA_DIR", &named)
            .output()
            .expect("spawn sbx storage status");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).expect("UTF-8")
    };
    let page = status(&[]);
    let flat = page.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("`$SBX_DATA_DIR` names") && !page.contains("storage use"),
        "{page}"
    );
    let json: serde_json::Value = serde_json::from_str(&status(&["--json"])).expect("JSON");
    assert_eq!(json["overridden_by"].as_str(), named.to_str(), "{json}");
    assert_eq!(json["in_use"], false, "{json}");
}

/// The verbs that say where sbx keeps its data from then on say too that `$SBX_DATA_DIR` has it
/// read elsewhere, and `migrate`, which would copy a directory sbx does not read, refuses.
#[test]
fn the_storage_verbs_say_when_the_environment_names_the_data_directory() {
    let root = TmpDir::prefixed("st", "verbs");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    udisks_stand_in(&bin, &root.join("calls.log"), "exit 1");
    let data_home = root.join("data");
    let plain = data_home.join("sbx");
    std::fs::create_dir_all(plain.join("store")).unwrap();
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();
    let pointer = plain.join("storage.toml");
    let named = root.join("named");
    std::fs::create_dir(&named).unwrap();
    let said = |args: &[&str], dir: Option<&Path>| {
        let mut cmd = common::isolated_sbx("st-");
        cmd.arg("storage")
            .args(args)
            .env("PATH", &bin)
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("SBX_DATA_DIR");
        if let Some(dir) = dir {
            cmd.env("SBX_DATA_DIR", dir);
        }
        let out = cmd.output().expect("spawn sbx storage");
        let text = [out.stdout, out.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        (out.status.code(), text)
    };
    let line = format!("`$SBX_DATA_DIR` names {}, which", named.display());
    let follow = || {
        std::fs::write(&pointer, format!("image = \"{}\"\n", image.display())).unwrap();
    };
    let mut wrong = Vec::new();
    for (what, args, followed, code) in [
        ("unuse", ["unuse"], true, 0),
        ("unuse with none followed", ["unuse"], false, 0),
        ("down", ["down"], true, 0),
        ("migrate", ["migrate"], false, 1),
    ] {
        for (dir, tells) in [(Some(named.as_path()), true), (None, false)] {
            let _ = std::fs::remove_file(&pointer);
            if followed {
                follow();
            }
            let (ended, text) = said(&args, dir);
            if ended != Some(code) || text.contains(&line) != tells {
                wrong.push(format!("{what}, variable set: {tells}: {ended:?}\n{text}"));
            }
        }
    }
    // Named by the variable, the directory `migrate` copies would be read empty once set aside.
    let _ = std::fs::remove_file(&pointer);
    let (ended, text) = said(&["migrate"], Some(&plain));
    let line = format!("`$SBX_DATA_DIR` names {}, which", plain.display());
    if ended != Some(1) || !text.contains(&line) {
        wrong.push(format!("migrate of the directory named: {ended:?}\n{text}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(plain.join("store").is_dir());
}

/// Taken down and then no longer followed, a volume is mounted by neither verb, nor by the next one
/// that reads the data directory: its image can be copied.
#[test]
fn a_volume_taken_down_and_no_longer_followed_stays_detached() {
    let root = TmpDir::prefixed("st", "still");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let calls = root.join("calls.log");
    udisks_stand_in(&bin, &calls, "exit 1");
    let data_home = root.join("data");
    std::fs::create_dir_all(data_home.join("sbx")).unwrap();
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();
    let pointer = data_home.join("sbx/storage.toml");
    std::fs::write(&pointer, format!("image = \"{}\"\n", image.display())).unwrap();
    for verb in ["down", "unuse", "status"] {
        let (code, out, err) = storage(&data_home, &bin, &[verb]);
        assert_eq!(code, Some(0), "`{verb}`: {out}{err}");
    }
    assert!(!pointer.exists());
    let said = std::fs::read_to_string(&calls).unwrap_or_default();
    assert!(
        !said.contains("loop-setup"),
        "a volume was attached: {said}"
    );
}

/// `migrate` copies the plain directory, which holds next to nothing once a volume is followed. It
/// says so, naming both, rather than send whoever changes volume to copy that directory.
#[test]
fn migrate_says_that_it_copies_no_volume() {
    let root = TmpDir::prefixed("st", "novol");
    let data_home = root.join("data");
    let plain = data_home.join("sbx");
    std::fs::create_dir_all(&plain).unwrap();
    let followed = root.join("followed.btrfs").display().to_string();
    let pointer = format!("image = \"{followed}\"\n");
    std::fs::write(plain.join("storage.toml"), &pointer).unwrap();
    let other = root.join("other.btrfs").display().to_string();
    let (code, out, err) = storage(&data_home, &data_home, &["migrate", "--image", &other]);
    assert_eq!(code, Some(1), "{out}{err}");
    let plain = plain.display().to_string();
    assert!(
        err.contains(&format!(
            "sbx already uses {followed}, and `migrate` copies"
        )) && err.contains(&format!(
            "the plain directory {plain}, not what a volume holds"
        )),
        "{err}"
    );
}

/// `sbx storage up` that attached a loop device and then could not mount it, or mounted it where
/// this process cannot see it, leaves no loop device behind: udisks attaches without autoclear
/// (`/sys/block/loopN/loop/autoclear` reads 0, and the device stays attached), so a device nothing
/// releases stays until `down`. A mount this call made is undone first; one it did not make,
/// because `mount` failed, is not touched.
#[test]
fn an_up_that_cannot_mount_releases_the_loop_device_it_attached() {
    let root = TmpDir::prefixed("st", "upfail");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();

    let mut wrong = Vec::new();
    for (shape, mount, unmounts) in [
        (
            "a mount that fails",
            "echo 'Error mounting /dev/loop99: wrong fs type' >&2; exit 1",
            false,
        ),
        (
            "a mount report that cannot be read",
            "echo 'something else'",
            true,
        ),
        (
            "a mount this process cannot see",
            "echo 'Mounted /dev/loop99 at /run/media/u/vol.'",
            true,
        ),
    ] {
        let calls = root.join(format!("calls-{}.log", shape.replace(' ', "-")));
        udisks_stand_in(&bin, &calls, mount);
        let out = common::isolated_sbx("st-")
            .args(["storage", "up", "--image"])
            .arg(&image)
            .env("PATH", &bin)
            .env("XDG_DATA_HOME", root.join("data"))
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage up");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        if said.contains("this host cannot mount") {
            skip_incapable!("skipping: this host cannot mount a volume ({said})");
            return;
        }
        let calls = std::fs::read_to_string(&calls).unwrap_or_default();
        if out.status.success() {
            wrong.push(format!("{shape}: `up` succeeded: {said}"));
        }
        if !calls.lines().any(|c| c == "loop-delete -b /dev/loop99") {
            wrong.push(format!(
                "{shape}: the loop device was left attached: {calls:?}"
            ));
        }
        if calls.lines().any(|c| c == "unmount -b /dev/loop99") != unmounts {
            wrong.push(format!(
                "{shape}: unmounted {}, as a mount this call {} made: {calls:?}",
                if unmounts { "nothing" } else { "a device" },
                if unmounts { "had" } else { "had not" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `sbx storage up` narrows an image other accounts can read to owner-only, before anything else,
/// so even an `up` whose mount then fails leaves it narrowed: the image is the whole data directory
/// once adopted.
#[test]
fn up_narrows_an_image_other_accounts_can_read() {
    use std::os::unix::fs::PermissionsExt;
    let root = TmpDir::prefixed("st", "upmode");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o664)).unwrap();
    let calls = root.join("calls.log");
    udisks_stand_in(&bin, &calls, "exit 1");

    let out = common::isolated_sbx("st-")
        .args(["storage", "up", "--image"])
        .arg(&image)
        .env("PATH", &bin)
        .env("XDG_DATA_HOME", root.join("data"))
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage up");
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    if said.contains("this host cannot mount") {
        skip_incapable!("skipping: this host cannot mount a volume ({said})");
        return;
    }
    let mode = std::fs::metadata(&image).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the image was left {mode:o}: {said}");
    assert!(
        said.contains("owner-only"),
        "the narrowing went unsaid: {said}"
    );
}

/// `sbx storage` under the data home `data_home`, with `bin` as the whole `PATH`: its exit code, and
/// what it printed on each stream.
fn storage(data_home: &Path, bin: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = common::isolated_sbx("st-")
        .arg("storage")
        .args(args)
        .env("PATH", bin)
        .env("XDG_DATA_HOME", data_home)
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx storage");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Without `--image`, `status`, `up` and `down` act on the volume sbx follows, which `--image` may
/// have put anywhere, and on the default image only where none is followed. `init` creates, so it
/// keeps the default. A followed image that is gone is said to be missing, never sent to `init`,
/// which would make an empty volume in its place; and where the pointer cannot be read, which volume
/// is followed is unknown, so `up` and `down` act on none.
///
/// The image at the default place is there throughout, so a verb that takes it is caught acting on
/// it rather than failing for want of it.
#[test]
fn a_storage_verb_without_an_image_takes_the_volume_sbx_follows() {
    let root = TmpDir::prefixed("st", "follows");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let calls = root.join("calls.log");
    udisks_stand_in(&bin, &calls, "exit 1");
    stand_in(&bin, "mkfs.btrfs", &calls, 0, "");
    let data_home = root.join("data");
    std::fs::create_dir_all(data_home.join("sbx")).unwrap();
    let default = data_home.join("sbx-storage.btrfs");
    let followed = root.join("elsewhere.btrfs");
    for image in [&default, &followed] {
        std::fs::write(image, b"").unwrap();
    }
    let pointer = data_home.join("sbx/storage.toml");
    let (default, shown) = (
        default.display().to_string(),
        followed.display().to_string(),
    );
    let run = |args: &[&str]| storage(&data_home, &bin, args);
    let status_image = || {
        let (code, out, err) = run(&["status", "--json"]);
        assert_eq!(code, Some(0), "{err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("status --json");
        (
            v["image"].as_str().unwrap_or_default().to_string(),
            v["adopted"].as_bool(),
        )
    };
    let attached = |named: &[&str]| {
        let _ = std::fs::remove_file(&calls);
        let (_, _, err) = run(&[&["up"], named].concat());
        let said = std::fs::read_to_string(&calls).unwrap_or_default();
        let image = said
            .lines()
            .find_map(|c| c.strip_prefix("loop-setup -f "))
            .map(str::to_string);
        (image, err)
    };

    assert_eq!(
        status_image(),
        (default.clone(), Some(false)),
        "none followed"
    );
    let (image, err) = attached(&[]);
    if err.contains("this host cannot mount") {
        skip_incapable!("skipping: this host cannot mount a volume ({err})");
        return;
    }
    assert_eq!(
        image.as_deref(),
        Some(default.as_str()),
        "none followed: {err}"
    );

    std::fs::write(&pointer, format!("image = \"{shown}\"\n")).unwrap();
    assert_eq!(status_image(), (shown.clone(), Some(true)), "`status`");
    let (image, err) = attached(&[]);
    assert_eq!(image.as_deref(), Some(shown.as_str()), "`up`: {err}");
    let (image, err) = attached(&["--image", &default]);
    assert_eq!(
        image.as_deref(),
        Some(default.as_str()),
        "`up --image`: {err}"
    );
    let (code, out, err) = run(&["down"]);
    assert_eq!(code, Some(0), "`down`: {err}");
    assert!(
        out.starts_with(&format!(
            "{shown} is not mounted: there is nothing to release\n"
        )),
        "`down` names the volume it read: {out}"
    );
    let (code, _, err) = run(&["init"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains(&default), "`init` keeps the default: {err}");
    let (_, out, _) = run(&["status", "--image", &default]);
    assert!(
        out.contains(&default),
        "a named image is the one read: {out}"
    );

    std::fs::remove_file(&followed).unwrap();
    let (code, out, err) = run(&["status"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(&shown)
            && out.contains("`sbx storage unuse`")
            && !out.contains("storage init"),
        "a followed image that is gone: {out}"
    );
    let (code, _, err) = run(&["up"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains(&shown)
            && err.contains("`sbx storage unuse`")
            && !err.contains("storage init"),
        "`up` of a followed image that is gone: {err}"
    );

    std::fs::write(&pointer, "image = 'x'\n").unwrap();
    for verb in ["up", "down"] {
        let _ = std::fs::remove_file(&calls);
        let (code, out, err) = run(&[verb]);
        assert_eq!(code, Some(1), "`{verb}`: {out}");
        assert!(
            err.contains("cannot read the volume pointer") && err.contains("--image"),
            "`{verb}`: {err}"
        );
        assert!(!calls.exists(), "`{verb}` acted on a volume: {out}{err}");
    }
    let (code, _, err) = run(&["status"]);
    assert_eq!(code, Some(0), "`status` still answers: {err}");
    let warned = err.matches("cannot read the volume pointer").count();
    assert_eq!(warned, 1, "`status` says it once: {err}");
}

/// A storage verb that recommends the next one names the image it acted on, where the next one
/// would otherwise take another: copied as shown after `init --image`, a bare `sbx storage use`
/// adopts the default image. Quoted for the shell it is pasted into.
#[test]
fn a_storage_verb_recommends_the_next_one_on_the_same_image() {
    let root = TmpDir::prefixed("st", "next");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let calls = root.join("calls.log");
    udisks_stand_in(&bin, &calls, "exit 1");
    stand_in(&bin, "mkfs.btrfs", &calls, 0, "");
    let data_home = root.join("data");
    let elsewhere = root.join("my volumes/v.btrfs");
    let elsewhere = elsewhere.to_str().unwrap();
    let default = data_home.join("sbx-storage.btrfs");
    let default = default.to_str().unwrap();
    let on = |verb: &str| format!("`sbx storage {verb} --image '{elsewhere}'`");
    let run = |args: &[&str]| storage(&data_home, &bin, args);

    let (_, out, _) = run(&["status", "--image", elsewhere]);
    assert!(out.contains(&on("init")), "`status`, absent: {out}");
    let (_, _, err) = run(&["up", "--image", elsewhere]);
    assert!(
        err.contains(&on("init")) || err.contains("this host cannot mount"),
        "`up`, absent: {err}"
    );
    let (code, out, err) = run(&["init", "--size", "2G", "--image", elsewhere]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(&on("use")), "`init`: {out}");
    let (_, out, _) = run(&["status", "--image", elsewhere]);
    assert!(out.contains(&on("use")), "`status`, detached: {out}");
    std::fs::write(
        data_home.join("sbx/storage.toml"),
        format!("image = \"{elsewhere}\"\n"),
    )
    .unwrap();
    let (_, out, _) = run(&["unuse"]);
    assert!(out.contains(&on("use")), "`unuse`: {out}");

    // At the default place there is nothing to name, whether or not it was given.
    let (_, out, err) = run(&["init", "--size", "2G"]);
    assert!(out.contains("`sbx storage use`"), "`init`: {out}{err}");
    let (_, out, _) = run(&["status", "--image", default]);
    assert!(out.contains("`sbx storage use`"), "`status`: {out}");
}

/// The data directory a `sbx storage` refusal names is `$XDG_DATA_HOME`'s to spell, and a line
/// break in it is written out rather than starting a line that reads as sbx's: in the warning about
/// a pointer that cannot be read, and in `migrate`'s refusal of a directory that does not exist.
#[test]
fn the_data_directory_a_storage_refusal_names_is_written_out() {
    let root = TmpDir::prefixed("st", "lf");
    let forged = "sbx: note: forged";
    let pointed = root.join(format!("pointed\n{forged}"));
    std::fs::create_dir_all(pointed.join("sbx")).unwrap();
    std::fs::write(pointed.join("sbx/storage.toml"), "image = 'x'\n").unwrap();
    let image = root.join("x.btrfs");
    let mut failed = Vec::new();
    for (verb, data_home, phrase) in [
        ("status", pointed, "whether sbx follows this volume"),
        (
            "migrate",
            root.join(format!("absent\n{forged}")),
            "there is nothing to migrate",
        ),
    ] {
        let out = common::isolated_sbx("st-")
            .args(["storage", verb, "--image"])
            .arg(&image)
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if !err.contains(phrase) || err.lines().any(|line| line.starts_with(forged)) {
            failed.push((verb, err));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A volume pointer that cannot be read refuses the command without claiming a volume: whether
/// sbx's data is in one is what could not be read, so the refusal says so, names the pointer to
/// repair, written out, and sends no one to mount anything. One row per shape the pointer is
/// unreadable in: the data directory a file, and a pointer whose value sbx cannot take back, under
/// a data directory with a line break in its path.
#[test]
fn an_unreadable_volume_pointer_is_refused_without_claiming_a_volume() {
    let root = TmpDir::prefixed("st", "unptr");
    let forged = "sbx: note: forged";
    let as_file = root.join("as-file");
    std::fs::create_dir_all(&as_file).unwrap();
    std::fs::write(as_file.join("sbx"), b"not a directory\n").unwrap();
    let malformed = root.join(format!("lf\n{forged}"));
    std::fs::create_dir_all(malformed.join("sbx")).unwrap();
    std::fs::write(malformed.join("sbx/storage.toml"), "image = 'x'\n").unwrap();
    let mut failed = Vec::new();
    for data_home in [as_file, malformed] {
        let out = common::isolated_sbx("st-")
            .arg("store")
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx store");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let pointer = data_home
            .join("sbx/storage.toml")
            .display()
            .to_string()
            .replace('\n', "\\x0a");
        if out.status.code() != Some(1)
            || !err.contains("cannot read the volume pointer")
            || !err.contains(&format!("repair {pointer}"))
            || err.contains("is in a volume that could not be mounted")
            || err.contains("mount it")
            || err.lines().any(|line| line.starts_with(forged))
        {
            failed.push((out.status.code(), err));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A volume pointer whose image is not there is refused as that, on a disk that is not mounted as
/// in a directory that is there: no lock is made beside it or missed, udisks is asked nothing, and
/// the way out is not a session that would mount it.
#[test]
fn a_followed_image_that_is_not_there_is_refused_as_absent() {
    let root = TmpDir::prefixed("st", "absent");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let calls = root.join("calls.log");
    udisks_stand_in(&bin, &calls, "exit 1");
    let data_home = root.join("data");
    std::fs::create_dir_all(data_home.join("sbx")).unwrap();
    let held = root.join("held");
    std::fs::create_dir(&held).unwrap();
    let mut failed = Vec::new();
    for (dir, disk) in [(&held, false), (&root.join("disk"), true)] {
        let image = dir.join("vol.btrfs").display().to_string();
        std::fs::write(
            data_home.join("sbx/storage.toml"),
            format!("image = {image:?}\n"),
        )
        .unwrap();
        let out = common::isolated_sbx("st-")
            .arg("store")
            .env("PATH", &bin)
            .env("XDG_DATA_HOME", &data_home)
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx store");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.code() != Some(1)
            || !err.contains(&format!("whose image is not there: {image} does not exist"))
            || !err.contains("`sbx storage unuse`")
            || err.contains("is its disk mounted?") != disk
            || err.contains("cannot lock")
            || err.contains("sbx doctor")
        {
            failed.push((out.status.code(), err));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
    let made = std::fs::read_dir(&held).unwrap().count();
    assert!(made == 0 && !root.join("disk").exists(), "{made} made");
    assert!(!calls.exists(), "udisks was asked");
}

/// A volume pointer that names an image which cannot be mounted is refused as that: the refusal
/// says the data is in a volume, and sends the user to the session that can mount it. The
/// `udisksctl` here is a stand-in that refuses, so nothing is attached or mounted.
#[test]
fn a_volume_that_cannot_be_mounted_is_refused_as_one() {
    let root = TmpDir::prefixed("st", "nomnt");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    install_script(
        &bin.join("udisksctl"),
        "#!/bin/sh\necho 'udisks: refused' >&2\nexit 1\n",
    );
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();
    let data_home = root.join("data");
    std::fs::create_dir_all(data_home.join("sbx")).unwrap();
    std::fs::write(
        data_home.join("sbx/storage.toml"),
        format!("image = {:?}\n", image.display().to_string()),
    )
    .unwrap();
    let out = common::isolated_sbx("st-")
        .arg("store")
        .env("PATH", &bin)
        .env("XDG_DATA_HOME", &data_home)
        .env_remove("SBX_DATA_DIR")
        .output()
        .expect("spawn sbx store");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.code() == Some(1)
            && err.contains("is in a volume that could not be mounted")
            && err.contains("`sbx doctor`")
            && !err.contains("cannot read the volume pointer"),
        "exit {:?}:\n{err}",
        out.status.code()
    );
}

/// What udisks printed is relayed on one line when sbx cannot read the loop device or the mount
/// point from it: the output is the daemon's, and a line break in it would start a line of its own
/// that reads as sbx's.
#[test]
fn an_unreadable_udisks_report_is_relayed_on_one_line() {
    let root = TmpDir::prefixed("st", "udout");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let image = root.join("vol.btrfs");
    std::fs::write(&image, b"").unwrap();
    let forged = "sbx: note: forged";
    let garbled = format!("printf 'garbled\\n{forged}\\n'");
    let mut failed = Vec::new();
    for (phrase, script) in [
        (
            "cannot read the loop device from",
            format!("#!/bin/sh\n{garbled}\n"),
        ),
        (
            "cannot read the mount point from",
            format!(
                "#!/bin/sh\ncase \"$1\" in\n\
                 loop-setup) printf 'Mapped file %s as /dev/loop99.\\n' \"$3\" ;;\n\
                 mount) {garbled} ;;\nesac\n"
            ),
        ),
    ] {
        install_script(&bin.join("udisksctl"), &script);
        let out = common::isolated_sbx("st-")
            .args(["storage", "up", "--image"])
            .arg(&image)
            .env("PATH", &bin)
            .env("XDG_DATA_HOME", root.join("data"))
            .env_remove("SBX_DATA_DIR")
            .output()
            .expect("spawn sbx storage up");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        if said.contains("this host cannot mount") {
            skip_incapable!("skipping: this host cannot mount a volume ({said})");
            return;
        }
        if !said.contains(phrase) || said.lines().any(|line| line.starts_with(forged)) {
            failed.push(said);
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

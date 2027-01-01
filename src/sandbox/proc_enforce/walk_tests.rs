//! Where a cage's path leads, asked of the supervisor's own entry points: the content lens's
//! decision on an open, and the read of a program's first bytes.
//!
//! Each case compares the object reached, by device and inode, or the errno answered, with what the
//! caller's own kernel finds under the same path.

use super::open_lens::*;
use super::tests::{
    MOUNT_A_LINK, OPENS_OF_EACH_KIND, Reaped, cage_with_its_own_pids, gone_within_a_second,
    need_host_programs, opens_of_each_kind, reaching_lens, run_with_open_lens,
};
use super::walk::{Last, walk, walk_from};
use super::*;
use crate::testutil::{TmpDir, sh_word};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// A file, by what no name says of it.
type Inode = (u64, u64);

/// What the lens finds behind `path`, which `pid` opens against `dirfd`: the descriptor it would
/// serve the open from, or the errno it answers.
fn found(
    lens: &OpenLens,
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
) -> Result<std::fs::File, libc::c_int> {
    let outcome = open_is_refused(lens, pid, dirfd, path);
    assert!(
        !outcome.refused,
        "`{path}` holds nothing the scan looks for"
    );
    match (outcome.probe, outcome.errno) {
        (Some(probe), None) => Ok(probe),
        (None, Some(errno)) => Err(errno),
        _ => panic!("`{path}` is answered neither with an object nor with an errno"),
    }
}

/// [`found`], as the inode reached.
fn reached(
    lens: &OpenLens,
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
) -> Result<Inode, libc::c_int> {
    found(lens, pid, dirfd, path).map(|probe| inode(&probe.metadata().expect("a held object")))
}

/// [`found`], read to its end.
fn text(lens: &OpenLens, pid: u32, dirfd: libc::c_int, path: &str) -> Result<String, libc::c_int> {
    found(lens, pid, dirfd, path).map(|probe| {
        std::fs::read_to_string(format!("/proc/self/fd/{}", probe.as_raw_fd()))
            .expect("the object reached is read")
    })
}

/// The first bytes of the program `pid` runs as `path` against `dirfd`, as an exec is judged by.
fn head(pid: u32, dirfd: libc::c_int, path: &str) -> Result<String, libc::c_int> {
    exec_head(pid, dirfd, path, false, None)
        .map(|head| String::from_utf8_lossy(&head.bytes).into_owned())
}

fn inode(meta: &std::fs::Metadata) -> Inode {
    (meta.dev(), meta.ino())
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 fixture path")
}

/// A process of this host standing in for the caller, `sleep` by its name, in `cwd`.
fn a_caller(cwd: &Path, stdin: Stdio, stdout: Stdio, stderr: Stdio) -> Option<(Reaped, u32)> {
    let sleep = crate::pathfind::find_on_path("sleep")?;
    let child = Reaped(
        std::process::Command::new(sleep)
            .arg("30")
            .current_dir(cwd)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .expect("a process to name"),
    );
    let pid = child.0.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .as_deref()
        != Some("sleep\n")
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the child never became `sleep`"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Some((child, pid))
}

/// `self` and `thread-self` name the caller wherever the walk stands at a `/proc` when it meets
/// them, however it came there: spelled out, through a `..`, from a working directory, behind a
/// link. Walked as written, each is the entry of whoever walks it.
///
/// The caller's command is `sleep` and this process's is not, which is what tells the two apart.
#[test]
fn a_self_names_the_caller_however_the_walk_comes_to_it() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let quiet = || (Stdio::null(), Stdio::null(), Stdio::null());
    let (stdin, stdout, stderr) = quiet();
    let Some((_child, pid)) = a_caller(Path::new("/proc"), stdin, stdout, stderr) else {
        skip_incapable!("skipping: no `sleep` on this host to stand in for the caller");
        return;
    };
    // A directory called `self` that is no entry of a `/proc`, with a link back to `/proc` in it.
    std::fs::create_dir(canonical.join("self")).expect("a directory named `self`");
    std::fs::write(canonical.join("self/comm"), "not proc\n").expect("a file under it");
    let up = "../".repeat(canonical.join("self").components().count() - 1);
    symlink(format!("{up}proc"), canonical.join("self/p")).expect("a link to /proc");
    symlink("/proc/self/comm", canonical.join("absolute")).expect("an absolute link");
    symlink("p/thread-self/comm", canonical.join("self/relative")).expect("a relative link");
    symlink("/proc", canonical.join("proc")).expect("a link to the directory");
    let lens = reaching_lens(dir.path());
    let at = libc::AT_FDCWD;
    let under = |name: &str| format!("{}/{name}", utf8(&canonical));
    for path in [
        "/proc/self/comm",
        "/proc/thread-self/comm",
        "/proc//self/comm",
        "/proc/./self/comm",
        "//proc/self/comm",
        "self/comm",
        "thread-self/comm",
        "sys/../self/comm",
        "/proc/sys/../self/comm",
        "/proc/self/root/proc/self/comm",
        "/proc/self/cwd/self/comm",
        &under("absolute"),
        &under("self/relative"),
        &under("proc/self/comm"),
        &under("self/p/self/comm"),
    ] {
        assert_eq!(
            text(&lens, pid, at, path).as_deref(),
            Ok("sleep\n"),
            "`{path}` comes to the caller's own entry"
        );
    }
    assert_eq!(
        text(&lens, pid, at, &under("self/comm")).as_deref(),
        Ok("not proc\n"),
        "a `self` that is no entry of a `/proc` is an ordinary name"
    );
    for path in [
        "/proc/selfish/comm",
        "/proc/thread-selfish",
        "/proc/self/no",
    ] {
        assert_eq!(reached(&lens, pid, at, path), Err(libc::ENOENT), "`{path}`");
    }
    // The root of another filesystem shares the inode number of the `/proc` root, and is no `/proc`.
    assert_eq!(
        std::fs::metadata("/sys").map(|m| m.ino()).ok(),
        Some(1),
        "the premise: `/sys` is the root of its filesystem, numbered like `/proc`'s"
    );
    let (stdin, stdout, stderr) = quiet();
    let (_other, in_sys) =
        a_caller(Path::new("/sys"), stdin, stdout, stderr).expect("a second caller");
    assert_eq!(
        reached(&lens, in_sys, at, "self/comm"),
        Err(libc::ENOENT),
        "`self` under `/sys` is an ordinary name"
    );
    assert_eq!(
        reached(&lens, u32::MAX, at, "/proc/self/environ"),
        Err(libc::ENOENT),
        "a caller that is not there names nothing, and never this process"
    );
}

/// The caller is a thread, and `thread-self` is its own entry where `self` is its group's.
#[test]
fn a_thread_self_names_the_calling_thread_and_self_its_group() {
    let (named, name) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let caller = std::thread::Builder::new()
        .name("the-caller".to_string())
        .spawn(move || {
            // SAFETY: `gettid` takes no argument and cannot fail.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            named
                .send(tid as u32)
                .expect("the test is waiting for the number");
            // Held until the test is done with it, so its `/proc` entry is there to be read.
            let _ = released.recv();
        })
        .expect("a thread to name");
    let pid = name.recv().expect("the caller names itself");
    let dir = TmpDir::new();
    let lens = reaching_lens(dir.path());
    let at = libc::AT_FDCWD;
    let group = std::fs::read_to_string(format!("/proc/{}/comm", std::process::id()));
    assert_eq!(
        text(&lens, pid, at, "/proc/thread-self/comm").as_deref(),
        Ok("the-caller\n")
    );
    assert_eq!(
        text(&lens, pid, at, "/proc/self/comm").ok(),
        group.ok(),
        "`self` is the thread group, named by its first thread"
    );
    drop(release);
    caller.join().expect("the caller ends once released");
}

/// The links of `/dev` lead to the caller's own descriptors, and an object it holds is reached
/// through the kernel's own links whatever it sits on: a pipe and a namespace are on no mount a
/// table lists. What the names say past such a link is walked like any other path.
#[test]
fn a_descriptor_of_the_callers_is_reached_and_never_one_of_this_processs() {
    let dir = TmpDir::new();
    let file = |name: &str| std::fs::File::create(dir.join(name)).expect("a file to hand over");
    let Some((_child, pid)) = a_caller(
        Path::new("/proc"),
        Stdio::piped(),
        file("out").into(),
        file("err").into(),
    ) else {
        skip_incapable!("skipping: no `sleep` on this host to stand in for the caller");
        return;
    };
    let lens = reaching_lens(dir.path());
    let at = libc::AT_FDCWD;
    let holds = |entry: &str| {
        inode(&std::fs::metadata(format!("/proc/{pid}/{entry}")).expect("what the caller holds"))
    };
    let task = |rest: &str| format!("/proc/self/task/{pid}/{rest}");
    for (path, entry) in [
        ("/dev/stdin", "fd/0"),
        ("/dev/stdout", "fd/1"),
        ("/dev/stderr", "fd/2"),
        ("/dev/fd/0", "fd/0"),
        ("/dev/fd/1", "fd/1"),
        ("/proc/self/fd/0", "fd/0"),
        ("/proc/self/fd//0", "fd/0"),
        ("/proc/thread-self/fd/0", "fd/0"),
        ("self/fd/0", "fd/0"),
        ("/proc/self/root/dev/fd/0", "fd/0"),
        ("/proc/self/root/dev/fd/1", "fd/1"),
        ("/proc/self/ns/net", "ns/net"),
        (&task("fd/0"), "fd/0"),
        (&task("ns/net"), "ns/net"),
    ] {
        assert_eq!(
            reached(&lens, pid, at, path),
            Ok(holds(entry)),
            "`{path}` is what the caller holds as `{entry}`"
        );
    }
    for (path, errno) in [
        ("/proc/self/fd/0/x", libc::ENOTDIR),
        ("/proc/self/fd/1/x", libc::ENOTDIR),
        ("/proc/self/fd/a", libc::ENOENT),
        ("/proc/self/task/x/fd/0", libc::ENOENT),
        ("/dev/fd/a", libc::ENOENT),
    ] {
        assert_eq!(reached(&lens, pid, at, path), Err(errno), "`{path}`");
    }
    // Twenty links on the way to one are within what the kernel follows.
    let mut previous = PathBuf::from("/dev/stdout");
    for hop in 0..20 {
        let link = dir.join(&format!("hop{hop}"));
        symlink(&previous, &link).expect("plant a hop");
        previous = link;
    }
    assert_eq!(
        reached(&lens, pid, at, utf8(&previous)),
        Ok(holds("fd/1")),
        "a chain of links ends where the caller's own walk ends"
    );
}

/// A descriptor is the object it holds, never the name its link shows.
///
/// `/proc/<pid>/fd/<n>` reads as `<name> (deleted)` once the file's name is gone, and that is a
/// name anyone may create and point anywhere.
#[test]
fn a_descriptor_is_not_walked_by_the_name_its_link_shows() {
    let me = std::process::id();
    let at = libc::AT_FDCWD;
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let lens = reaching_lens(dir.path());
    let gone = canonical.join("x");
    std::fs::write(&gone, "the file held\n").expect("write the file");
    let held = std::fs::File::open(&gone).expect("open the file");
    std::fs::remove_file(&gone).expect("remove its name");
    let shown = format!("{} (deleted)", gone.display());
    assert_eq!(
        std::fs::read_link(format!("/proc/self/fd/{}", held.as_raw_fd())).ok(),
        Some(PathBuf::from(&shown)),
        "the premise: the link shows a name that is gone"
    );
    std::fs::write(canonical.join("planted"), "planted\n").expect("write the other file");
    symlink(canonical.join("planted"), &shown).expect("plant the shown name");
    assert_eq!(
        text(
            &lens,
            me,
            at,
            &format!("/proc/self/fd/{}", held.as_raw_fd())
        )
        .as_deref(),
        Ok("the file held\n")
    );
    assert_eq!(
        text(&lens, me, at, &shown).as_deref(),
        Ok("planted\n"),
        "the control: the name itself is a link like any other"
    );
    // A directory's link reads the same way with more path after it.
    let gone = canonical.join("d");
    std::fs::create_dir(&gone).expect("make the directory");
    std::fs::create_dir_all(canonical.join("o/sub")).expect("make the planted tree");
    let held = std::fs::File::open(&gone).expect("open the directory");
    std::fs::remove_dir(&gone).expect("remove its name");
    symlink(
        canonical.join("o/sub"),
        format!("{} (deleted)", gone.display()),
    )
    .expect("plant the shown name");
    std::fs::write(canonical.join("o/y"), "planted\n").expect("write the planted file");
    std::fs::write(canonical.join("y"), "beside the directory\n").expect("write the file");
    assert_eq!(
        text(
            &lens,
            me,
            at,
            &format!("/proc/self/fd/{}/../y", held.as_raw_fd())
        )
        .as_deref(),
        Ok("beside the directory\n"),
        "`..` climbs from the directory held"
    );
    // A path opened against a descriptor starts at what that descriptor holds.
    let base = std::fs::File::open(&canonical).expect("open the directory");
    assert_eq!(
        text(&lens, me, base.as_raw_fd(), "y").as_deref(),
        Ok("beside the directory\n")
    );
    assert_eq!(
        text(&lens, me, base.as_raw_fd(), "o/sub/../y").as_deref(),
        Ok("planted\n")
    );
}

/// An open that fails says what the **cage** holds, whatever the host holds under the same name.
///
/// A link with an absolute target takes a walk made from out here to this process's root, and the
/// errno that walk meets there tells a file, a closed directory and an absent name of the host
/// apart. The cage's own walk of each path ends the same way: its directory there is empty.
#[test]
fn an_open_that_fails_tells_nothing_of_what_the_host_holds() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let host = canonical.join("host");
    std::fs::create_dir_all(host.join("closed")).expect("the host's directory");
    std::fs::write(host.join("file"), "the host's\n").expect("the host's file");
    symlink("loop", host.join("loop")).expect("the host's loop");
    std::fs::set_permissions(host.join("closed"), std::fs::Permissions::from_mode(0o000))
        .expect("a directory this process may not enter");
    symlink(&host, canonical.join("l")).expect("the link out");
    let setup = format!("mount -t tmpfs tmpfs {} || exit 1", sh_word(&host));
    let cage = cage_with_its_own_pids(&canonical, &setup);
    let (cage, pid) = match cage {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let lens = reaching_lens(&canonical);
    let link = canonical.join("l");
    let link = utf8(&link);
    let answers: Vec<_> = ["absent", "absent/x", "file", "file/x", "closed/x", "loop"]
        .iter()
        .flat_map(|name| {
            [
                format!("{link}/{name}"),
                format!("/proc/self/root{link}/{name}"),
                format!("/proc/self/cwd/..{link}/{name}"),
            ]
        })
        .map(|path| {
            let open = reached(&lens, pid, libc::AT_FDCWD, &path);
            let exec = head(pid, libc::AT_FDCWD, &path);
            (path, open, exec)
        })
        .collect();
    drop(cage);
    std::fs::set_permissions(host.join("closed"), std::fs::Permissions::from_mode(0o755))
        .expect("the directory is given back");
    assert!(gone_within_a_second(pid), "the cage outlived its teardown");
    let wrong: Vec<_> = answers
        .iter()
        .filter(|(_, open, exec)| *open != Err(libc::ENOENT) || *exec != Err(libc::ENOENT))
        .collect();
    assert!(
        wrong.is_empty(),
        "the cage finds nothing at any of these: {wrong:#?}"
    );
}

/// A link of the host's on the way leads the **cage** nowhere: what is judged is the file the cage's
/// own walk ends on, where the cage holds something under both names.
#[test]
fn a_link_the_host_holds_does_not_choose_the_file_that_is_judged() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let c = canonical.join("c");
    std::fs::create_dir_all(c.join("elsewhere")).expect("the host's directory");
    std::fs::write(c.join("elsewhere/f"), "the host's\n").expect("the host's file");
    symlink("elsewhere", c.join("via")).expect("the host's link");
    let word = sh_word(&c);
    let setup = format!(
        "mount -t tmpfs tmpfs {word} || exit 1\n\
         mkdir {word}/via {word}/elsewhere\n\
         echo right > {word}/via/f\n\
         echo wrong > {word}/elsewhere/f\n\
         ln -s {word}/via/f {word}/l"
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let lens = reaching_lens(&canonical);
    let link = c.join("l");
    let paths = [
        utf8(&link).to_string(),
        format!("/proc/self/root{}", utf8(&link)),
    ];
    let answers = paths.map(|path| {
        (
            text(&lens, pid, libc::AT_FDCWD, &path),
            head(pid, libc::AT_FDCWD, &path),
        )
    });
    drop(cage);
    let right = || Ok("right\n".to_string());
    assert_eq!(answers, [(right(), right()), (right(), right())]);
}

/// ` (deleted)` at the end of a name is part of the name. The kernel writes it after the name of an
/// object that has none left, and a cage may write it itself: the file is there, it is served, and
/// a program's first bytes are read.
#[test]
fn a_name_that_ends_like_a_deleted_one_is_walked_like_any_other() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let c = canonical.join("c");
    std::fs::create_dir(&c).expect("the directory the mount goes over");
    let word = sh_word(&c);
    let setup = format!(
        "mount -t tmpfs tmpfs {word} || exit 1\n\
         mkdir {word}/behind {word}/'d (deleted)'\n\
         echo right > {word}/behind/f\n\
         ln -s {word}/behind/f {word}/'l (deleted)'\n\
         cd {word}/'d (deleted)' || exit 1\n\
         ln -s {word}/behind/f l"
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let lens = reaching_lens(&canonical);
    let answers = [
        "l".to_string(),
        "./l".to_string(),
        format!("{}/l (deleted)", utf8(&c)),
        format!("/proc/self/root{}/l (deleted)", utf8(&c)),
    ]
    .map(|path| {
        (
            head(pid, libc::AT_FDCWD, &path),
            text(&lens, pid, libc::AT_FDCWD, &path),
            path,
        )
    });
    drop(cage);
    for (head, text, path) in answers {
        assert_eq!(head.as_deref(), Ok("right\n"), "the program at `{path}`");
        assert_eq!(text.as_deref(), Ok("right\n"), "the file at `{path}`");
    }
}

/// A path within what the kernel walks is walked, however long: the caller's kernel finds nothing
/// at its first component, and so does the walk made here.
#[test]
fn a_path_as_long_as_the_kernel_takes_is_answered_as_the_kernel_answers_it() {
    let dir = TmpDir::new();
    let lens = reaching_lens(dir.path());
    let me = std::process::id();
    let long = format!("{}y", "absent/".repeat((libc::PATH_MAX as usize - 2) / 7));
    let kernel = std::fs::File::open(&long).expect_err("nothing is there");
    assert_eq!(kernel.raw_os_error(), Some(libc::ENOENT));
    assert_eq!(reached(&lens, me, libc::AT_FDCWD, &long), Err(libc::ENOENT));
    let name = "n".repeat(300);
    let kernel = std::fs::File::open(&name).expect_err("the kernel refuses the name");
    assert_eq!(kernel.raw_os_error(), Some(libc::ENAMETOOLONG));
    assert_eq!(
        reached(&lens, me, libc::AT_FDCWD, &name),
        Err(libc::ENAMETOOLONG)
    );
}

/// What a path costs grows with its length and no faster, whatever its components are called: the
/// walk is made on the one thread every other call of the cage waits behind.
#[test]
fn a_path_costs_no_more_than_its_length_whatever_it_names() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let deep = format!("{}{}", utf8(&canonical), "/self".repeat(700));
    std::fs::create_dir_all(&deep).expect("directories named `self`");
    std::fs::write(format!("{deep}/f"), "reached\n").expect("a file under them");
    let lens = reaching_lens(&canonical);
    let me = std::process::id();
    let ((there, absent), took) = crate::testutil::time_of_this_thread(|| {
        (
            text(&lens, me, libc::AT_FDCWD, &format!("{deep}/f")),
            reached(&lens, me, libc::AT_FDCWD, &format!("{deep}/absent")),
        )
    });
    assert_eq!(there.as_deref(), Ok("reached\n"));
    assert_eq!(absent, Err(libc::ENOENT));
    assert!(
        took < std::time::Duration::from_millis(300),
        "two paths took {took:?} of this thread"
    );
}

/// A mount the cage has taken down is none of its mounts, whatever takes its number next.
///
/// The kernel gives a freed mount number to the next mount made, on the host's side as in a cage:
/// the file a walk leaves the cage for is then on a mount numbered like one the cage had.
#[test]
fn a_mount_number_given_again_is_not_taken_for_the_cages() {
    let dir = TmpDir::new();
    if let Err(why) = crate::testutil::alone_with_mounts(
        concat!(module_path!(), "::a_number_freed_by_the_cage_is_given_out"),
        dir.path(),
        "the numbers of the mounts",
    ) {
        skip_incapable!("skipping the mount numbers: {why}");
    }
}

/// Run by [`a_mount_number_given_again_is_not_taken_for_the_cages`]; anywhere else it does nothing.
#[test]
#[ignore = "run alone, as root of namespaces of its own"]
fn a_number_freed_by_the_cage_is_given_out() {
    crate::testutil::when_run_alone(|dir| {
        let dir = std::fs::canonicalize(dir)?;
        let (freed, host) = (dir.join("freed"), dir.join("host"));
        for path in [&freed, &host] {
            std::fs::create_dir(path)?;
        }
        symlink(&host, dir.join("l"))?;
        let (go, done) = (dir.join("go"), dir.join("done"));
        // Many numbers rather than one: every mount made on this machine takes the lowest that is
        // free, the mounts of the tests beside this one among them.
        let setup = format!(
            "for n in $(seq 40); do mount -t tmpfs tmpfs {freed} || exit 1; done\n\
             (while ! [ -e {go} ]; do sleep 0.02; done\n\
             for n in $(seq 40); do umount {freed} || exit 1; done; echo > {done}) &",
            freed = sh_word(&freed),
            go = sh_word(&go),
            done = sh_word(&done),
        );
        let (_cage, pid) =
            cage_with_its_own_pids(&dir, &setup).expect("a cage in these namespaces");
        let numbers_of = |pid: &str, at: &Path| -> Vec<u64> {
            std::fs::read_to_string(format!("/proc/{pid}/mountinfo"))
                .expect("the table of its mounts")
                .lines()
                .filter(|line| line.split(' ').nth(4) == at.to_str())
                .filter_map(|line| line.split(' ').next()?.parse().ok())
                .collect()
        };
        let numbers = numbers_of(&pid.to_string(), &freed);
        assert_eq!(numbers.len(), 40, "the cage's own mounts");
        let lens = reaching_lens(&dir);
        let link = dir.join("l/f");
        let ask = || reached(&lens, pid, libc::AT_FDCWD, utf8(&link));
        assert_eq!(ask(), Err(libc::ENOENT), "nothing is there yet");
        // An open that succeeds, for whatever the lens keeps of the cage's mounts.
        assert!(reached(&lens, pid, libc::AT_FDCWD, utf8(&dir)).is_ok());

        std::fs::write(&go, "")?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the cage never unmounted"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Each mount made here stays, so the next one takes another number.
        let given = (0..100).any(|_| {
            let made = std::process::Command::new("mount")
                .args(["-t", "tmpfs", "tmpfs"])
                .arg(&host)
                .status();
            assert!(made.is_ok_and(|made| made.success()), "a mount is made");
            let top = numbers_of("self", &host).pop();
            top.is_some_and(|top| numbers.contains(&top))
        });
        assert!(given, "the premise: one of {numbers:?} is given again");
        std::fs::write(host.join("f"), "the host's\n")?;
        assert_eq!(
            ask(),
            Err(libc::ENOENT),
            "the cage holds nothing there, on a mount of the host's numbered like one it had"
        );
        Ok(())
    });
}

/// A file is made where the caller's own walk of its directory ends, behind a link with an absolute
/// target among others: the directory such a link names is the cage's, and may be on no path of the
/// host's.
#[test]
fn a_file_is_made_behind_a_link_to_a_directory_only_the_cage_has() {
    need_host_programs!("/bin/cat", "/bin/sh");
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let c = canonical.join("c");
    std::fs::create_dir(&c).expect("the directory the mount goes over");
    let word = sh_word(&c);
    let script = format!(
        "mount -t tmpfs tmpfs {word} || {{ echo no mount; exit 0; }}\n\
         mkdir {word}/real\n\
         ln -s {word}/real {word}/l\n\
         echo made > {word}/l/new\n\
         cd {word}/l && echo beside > ../l/other\n\
         /bin/cat {word}/real/new {word}/real/other"
    );
    if crate::pathfind::find_on_path("unshare").is_none()
        || !matches!(crate::probe_userns(), crate::Userns::Ok)
    {
        skip_incapable!("skipping: need `unshare` and a usable userns");
        return;
    }
    let (_, out) = run_with_open_lens(
        &[
            "unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "/bin/sh",
            "-c",
            &script,
        ],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &canonical,
    );
    assert!(!out.contains("no mount"), "the premise: {out}");
    assert_eq!(out, "made\nbeside\n", "both files are made and read back");
    assert!(
        !c.join("real").exists(),
        "and nothing on this side of the mount"
    );
}

/// Numbers in a fixed order, the same on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }

    /// Up to `most` components of `names`, with the separators a path may carry around them.
    fn path(&mut self, names: &[&str], most: usize) -> String {
        let mut path = String::from(["", "/", "//"][self.roll(3)]);
        let count = 1 + self.roll(most);
        for nth in 0..count {
            if nth > 0 {
                path.push_str(["/", "/", "/", "//"][self.roll(4)]);
            }
            path.push_str(names[self.roll(names.len())]);
        }
        if self.roll(6) == 0 {
            path.push('/');
        }
        path
    }
}

/// What two walks of one path came to, both held while they are compared: a file is known by its
/// device and inode for as long as something holds it.
fn same(
    one: &Result<std::fs::File, libc::c_int>,
    two: &Result<std::fs::File, libc::c_int>,
) -> bool {
    match (one, two) {
        (Ok(one), Ok(two)) => {
            inode(&one.metadata().expect("held")) == inode(&two.metadata().expect("held"))
        }
        (Err(one), Err(two)) => one == two,
        _ => false,
    }
}

/// What the kernel answers of a path, and not that something moved on the host while it walked it
/// (`EAGAIN`): that says nothing of the path, and one that follows dozens of links is answered so
/// nearly every time while another test renames without end. Asked a number of times rather than
/// for a time, which this process may spend waiting for a processor.
fn settled<T>(mut asked: impl FnMut() -> Result<T, libc::c_int>) -> Result<T, libc::c_int> {
    for _ in 0..100_000 {
        match asked() {
            Err(libc::EAGAIN) => std::thread::sleep(std::time::Duration::from_micros(50)),
            answer => return answer,
        }
    }
    panic!("the host never stood still for one walk");
}

/// The walk ends where the kernel's does, on the same file or with the same errno, for paths drawn
/// over a tree of directories, files and links that lead anywhere in it: to absent names, to
/// themselves, above their root, through a directory that is closed.
///
/// The kernel is asked for the same root: `RESOLVE_IN_ROOT` starts an absolute path and an absolute
/// link there, and stops `..` there.
#[test]
fn a_walk_ends_where_the_kernels_ends() {
    let dir = TmpDir::new();
    let top = std::fs::canonicalize(dir.path())
        .expect("canonical fixture root")
        .join("root");
    let overlong = "n".repeat(256);
    let names = [
        "a", "b", "f", "l", "m", "o", "shut", "absent", ".", "..", "..", &overlong,
    ];
    let mut dice = Dice(0x5eed_cafe_f00d_1234);
    let mut compared = [0usize; 2];
    for _ in 0..12 {
        let _ = std::fs::remove_dir_all(&top);
        for at in ["", "a", "b", "a/a", "a/b", "b/a", "a/a/b"] {
            let at = top.join(at);
            std::fs::create_dir_all(&at).expect("a directory");
            std::fs::write(at.join("f"), "f").expect("a file");
            for link in ["l", "m", "o"] {
                symlink(dice.path(&names, 4), at.join(link)).expect("a link");
            }
        }
        let shut = top.join("shut");
        std::fs::create_dir_all(shut.join("a")).expect("a directory to close");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o600)).expect("closed");
        let root = open_probe(&top).expect("the root");
        for _ in 0..600 {
            let path = dice.path(&names, 6);
            for (last, no_follow) in [(Last::Followed, 0), (Last::AsIs, libc::O_NOFOLLOW)] {
                for from in ["", "a/a"] {
                    let start = open_probe(&top.join(from)).expect("a start");
                    let mine = walk_from(
                        (std::process::id(), 0),
                        &root,
                        &start,
                        path.as_bytes(),
                        last,
                    );
                    let asked = match path.starts_with('/') {
                        true => format!(".{path}"),
                        false => format!("./{from}/{path}"),
                    };
                    let asked = std::ffi::CString::new(asked).expect("no NUL");
                    let kernels = settled(|| {
                        openat2(
                            root.as_fd(),
                            &asked,
                            libc::O_PATH | no_follow,
                            libc::RESOLVE_IN_ROOT,
                        )
                    });
                    assert!(
                        same(&mine, &kernels),
                        "`{path}` from `{from}`, {no_follow:#o}: {mine:?}, and the kernel {kernels:?}"
                    );
                    compared[usize::from(mine.is_ok())] += 1;
                }
            }
        }
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).expect("opened");
    }
    assert!(
        compared.iter().all(|&count| count > 1000),
        "neither the files reached nor the errnos are few: {compared:?}"
    );
}

/// The same, over the names of a `/proc`, whose links the kernel jumps through: asked by this
/// thread for itself, so that the kernel's own walk is the answer to compare with.
#[test]
fn a_walk_through_a_proc_ends_where_the_kernels_ends() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    std::fs::write(canonical.join("f"), "f").expect("a file");
    std::fs::create_dir(canonical.join("d")).expect("a directory");
    let file = std::fs::File::open(canonical.join("f")).expect("a file held");
    let held = std::fs::File::open(canonical.join("d")).expect("a directory held");
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let (file, held, pipe) = (
        file.as_raw_fd().to_string(),
        held.as_raw_fd().to_string(),
        reader.as_raw_fd().to_string(),
    );
    symlink("/proc/self", canonical.join("d/me")).expect("a link");
    symlink("/dev/fd", canonical.join("d/fds")).expect("a link");
    // SAFETY: `gettid` takes no argument and cannot fail.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    let me = std::process::id().to_string();
    let task = tid.to_string();
    let names = [
        "proc",
        "self",
        "thread-self",
        "fd",
        "root",
        "cwd",
        "exe",
        "ns",
        "net",
        "task",
        "mounts",
        "dev",
        "stdin",
        "comm",
        "f",
        "d",
        "me",
        "fds",
        ".",
        "..",
        "absent",
        &file,
        &held,
        &pipe,
        &me,
        &task,
    ];
    let heads = [
        "/proc/self/",
        "/proc/thread-self/",
        "/proc/",
        "/dev/fd/",
        "/proc/self/fd/",
        "/proc/self/root/proc/",
        "/proc/self/task/",
        "/proc/self/cwd/",
        "",
    ];
    let mut dice = Dice(0xfeed_5eed_0bad_cafe);
    let (mut reached, mut refused) = (0, 0);
    let start = open_probe(&canonical).expect("a start");
    let root = open_probe(Path::new("/")).expect("the root");
    for _ in 0..20_000 {
        let head = heads[dice.roll(heads.len())];
        let path = format!("{head}{}", dice.path(&names, 4).trim_start_matches('/'));
        let mine = walk_from((tid, 0), &root, &start, path.as_bytes(), Last::Followed);
        let asked = std::ffi::CString::new(path.as_str()).expect("no NUL");
        let kernels = openat2(start.as_fd(), &asked, libc::O_PATH, 0);
        assert!(
            same(&mine, &kernels),
            "`{path}`: {mine:?}, and the kernel {kernels:?}"
        );
        match mine {
            Ok(_) => reached += 1,
            Err(_) => refused += 1,
        }
    }
    assert!(
        reached > 1000 && refused > 1000,
        "neither the files reached nor the errnos are few: {reached}, {refused}"
    );
}

/// Forty links are followed and no more, the kernel's own count.
///
/// The kernel is asked until it follows them. It walks a path without locks first, and starts again
/// with them where a mount made meanwhile, by any process, disturbed that; the links of the first
/// try stay counted, so a chain of more than twenty may be refused though it is not too long.
#[test]
fn a_walk_follows_as_many_links_as_the_kernel() {
    let dir = TmpDir::new();
    std::fs::write(dir.join("0"), "").expect("the end of the chain");
    for hop in 1..=41 {
        symlink((hop - 1).to_string(), dir.join(&hop.to_string())).expect("a hop");
    }
    let start = open_probe(dir.path()).expect("the start");
    for (hop, errno) in [(40, None), (41, Some(libc::ELOOP))] {
        let name = hop.to_string();
        let mine = walk_from((0, 0), &start, &start, name.as_bytes(), Last::Followed);
        let kernels = (0..100).map(|_| std::fs::metadata(dir.join(&name)).err());
        let refusals: Vec<_> = kernels
            .map_while(|refused| refused?.raw_os_error())
            .collect();
        let followed = refusals.len() < 100;
        assert_eq!(followed, errno.is_none(), "{hop} links");
        assert!(refusals.iter().all(|&e| e == libc::ELOOP), "{refusals:?}");
        assert_eq!(mine.err(), errno, "{hop} links");
    }
}

/// A link another user left in a directory everyone writes to is not followed where the path ends
/// on it, as the kernel follows none there (`fs.protected_symlinks`): what follows the links here
/// is this walk, and the defence goes with whoever follows.
#[test]
fn a_link_left_by_another_in_a_shared_directory_is_not_followed() {
    let shared = Path::new("/tmp");
    let meta = std::fs::metadata(shared).expect("a directory everyone writes to");
    assert_eq!(
        meta.mode() & 0o1002,
        0o1002,
        "the premise: sticky and open to all"
    );
    let dir = TmpDir::new();
    std::fs::write(dir.join("f"), "").expect("a file");
    let link = shared.join(format!("sbx-test-link-{}", std::process::id()));
    symlink(dir.path(), &link).expect("a link");
    let owner = std::fs::symlink_metadata(&link).expect("the link").uid();
    let root = open_probe(Path::new("/")).expect("the root");
    let ask = |me: u32, tail: &str| {
        let path = format!("{}{tail}", utf8(&link));
        walk_from((0, me), &root, &root, path.as_bytes(), Last::Followed).err()
    };
    let other = owner + 1;
    let answers = [
        ask(owner, ""),
        ask(other, "/f"),
        ask(other, ""),
        ask(other, "/"),
    ];
    std::fs::remove_file(&link).expect("the link goes");
    // The directory's own owner is trusted, which is this user where the test runs as root.
    let refused = (owner != meta.uid()).then_some(libc::EACCES);
    assert_eq!(answers, [None, None, refused, refused]);
}

/// A mount that follows no link has none followed, wherever the walk meets it.
#[test]
fn a_mount_that_follows_no_link_has_none_followed() {
    let dir = TmpDir::new();
    if let Err(why) = crate::testutil::alone_with_mounts(
        concat!(module_path!(), "::a_link_on_such_a_mount"),
        dir.path(),
        "a mount that follows no link",
    ) {
        skip_incapable!("skipping the mount that follows no link: {why}");
    }
}

/// Run by [`a_mount_that_follows_no_link_has_none_followed`]; anywhere else it does nothing.
#[test]
#[ignore = "run alone, as root of namespaces of its own"]
fn a_link_on_such_a_mount() {
    crate::testutil::when_run_alone(|dir| {
        let dir = std::fs::canonicalize(dir)?;
        let at = std::ffi::CString::new(utf8(&dir))?;
        // SAFETY: live NUL-terminated strings, and no data.
        let made = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                at.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSYMFOLLOW,
                std::ptr::null(),
            )
        };
        assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
        std::fs::create_dir(dir.join("d"))?;
        symlink("d", dir.join("l"))?;
        for path in ["l", "l/", "l/x", "d/../l"] {
            let path = dir.join(path);
            let mine = walk(
                std::process::id(),
                libc::AT_FDCWD,
                path.as_os_str().as_encoded_bytes(),
                Last::Followed,
            );
            let kernels = open_probe(&path);
            assert_eq!(kernels.err(), Some(libc::ELOOP), "the kernel, {path:?}");
            assert_eq!(mine.err(), Some(libc::ELOOP), "{path:?}");
        }
        Ok(())
    });
}

/// A relative path against a descriptor the caller does not hold is answered as the kernel answers
/// it, which looks at the descriptor before the path.
#[test]
fn a_path_against_a_descriptor_that_is_not_held_is_a_bad_descriptor() {
    let dir = TmpDir::new();
    let lens = reaching_lens(dir.path());
    let never = 1 << 20;
    // SAFETY: a live NUL-terminated name; the descriptor is asked about, not used.
    let kernel = unsafe { libc::openat(never, c"x".as_ptr(), libc::O_PATH) };
    let errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((kernel, errno), (-1, Some(libc::EBADF)));
    let me = std::process::id();
    assert_eq!(reached(&lens, me, never, "x"), Err(libc::EBADF));
    assert_eq!(
        reached(&lens, me, never, "/").err(),
        None,
        "an absolute one is not looked at"
    );
}

/// A directory the cage put over the caller's `fd` is not the caller's `fd`, where this process may
/// not look into it either: what the caller holds under the number asked is not what its kernel
/// finds there.
#[test]
fn a_cover_this_process_may_not_look_into_is_not_the_callers_entry() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let planted = canonical.join("planted");
    std::fs::write(&planted, "planted\n").expect("the file planted");
    let setup = format!(
        "mount -t tmpfs tmpfs /proc/1/fd || exit 1\n\
         ln -s {} /proc/1/fd/0 && chmod 000 /proc/1/fd || exit 1",
        sh_word(&planted)
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the covered descriptors: {why}");
            return;
        }
    };
    let lens = reaching_lens(&canonical);
    let answer = reached(&lens, pid, libc::AT_FDCWD, "/proc/self/fd/0");
    drop(cage);
    // Root enters a directory whatever its mode, and finds what the caller's kernel finds.
    // SAFETY: `geteuid` takes nothing and cannot fail.
    let expected = match unsafe { libc::geteuid() } {
        0 => Ok(inode(
            &std::fs::metadata(&planted).expect("the file planted"),
        )),
        _ => Err(libc::EACCES),
    };
    assert_eq!(answer, expected);
}

/// The links of a `/proc` that are text are read and walked for the caller, and not followed from
/// here: `mounts` goes through `self`, which the cage may have covered with a link of its own.
///
/// The link leads, through a name both sides have, to the caller by the number this host gives it.
/// The caller's `/proc` lists no such number, and this process's does.
#[test]
fn a_text_link_of_a_proc_is_walked_for_the_caller() {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        skip_incapable!("skipping the mount over self: no python3 to issue `open_tree` with");
        return;
    };
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let wrong = canonical.join("wrong");
    std::fs::create_dir(&wrong).expect("a directory");
    std::fs::write(wrong.join("mounts"), "wrong\n").expect("a file by the link's name");
    let (over, hop) = (canonical.join("over"), canonical.join("hop"));
    symlink(&hop, &over).expect("the link to mount");
    let setup = format!(
        "{python} -I -c {} {} /proc/self || exit 1",
        sh_word(Path::new(MOUNT_A_LINK)),
        sh_word(&over)
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the mount over self: {why}");
            return;
        }
    };
    symlink(format!("/proc/{pid}/root{}", utf8(&wrong)), &hop).expect("the way round");
    let lens = reaching_lens(&canonical);
    let from_here = std::fs::read_to_string(format!("/proc/{pid}/root/proc/mounts"));
    let answer = text(&lens, pid, libc::AT_FDCWD, "/proc/mounts");
    drop(cage);
    assert_eq!(
        from_here.ok().as_deref(),
        Some("wrong\n"),
        "the premise: followed from here, the link leads to a file of the cage's"
    );
    assert_eq!(answer, Err(libc::ENOENT));
}

/// What another process of the cage holds on no mount of the cage is not handed over, and neither is
/// what the caller holds under the same number in its place: the kernel asks whether the caller may
/// look into that process, which this one, that started the cage, may do where the caller may not.
///
/// A file the caller holds as well is no exception where the other holds it by a mount the cage has
/// taken down: what may be done with a file is its mount's to say too.
#[test]
fn an_object_another_process_holds_off_the_cages_mounts_is_not_the_callers() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let word = sh_word(&canonical);
    let setup = format!(
        "echo held > {word}/f && mkdir {word}/m && mount --bind {word} {word}/m || exit 1\n\
         sleep 30 | sleep 30 7< {word}/f 8< {word}/m/f &\n\
         echo $! > {word}/other\n\
         n=0; until [ -e /proc/$!/fd/8 ]; do\n\
         n=$((n+1)); [ $n -lt 500 ] || exit 1; sleep 0.01; done\n\
         umount -l {word}/m || exit 1\n\
         exec 8< {word}/f"
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the second process: {why}");
            return;
        }
    };
    let other = std::fs::read_to_string(canonical.join("other")).expect("its number in the cage");
    let other = other.trim();
    let lens = reaching_lens(&canonical);
    let ask = |rest: &str| reached(&lens, pid, libc::AT_FDCWD, &format!("/proc/{other}/{rest}"));
    let answers = [ask("fd/0"), ask("fd/7"), ask("fd/8"), ask("fd/99")];
    let held = |n: &str, fd: u32| {
        let seen = std::fs::metadata(format!("/proc/{pid}/root/proc/{n}/fd/{fd}"));
        inode(&seen.expect("an object held"))
    };
    let pipes = ["1", other].map(|n| held(n, 0));
    let files = ["1", other].map(|n| held(n, 8));
    drop(cage);
    assert_ne!(
        pipes[0], pipes[1],
        "the premise: each holds a pipe of its own"
    );
    let file = inode(&std::fs::metadata(canonical.join("f")).expect("the file held"));
    assert_eq!(files, [file, file], "the premise: both hold the file");
    assert_eq!(
        answers,
        [
            Err(libc::EACCES),
            Ok(file),
            Err(libc::EACCES),
            Err(libc::ENOENT)
        ],
        "a pipe, a file of the cage's mounts, one of a mount it has no more, and nothing"
    );
}

/// The root of the cage mounted again below itself is a directory to climb out of: one inode with
/// the root, and not the place `..` stops at.
#[test]
fn a_walk_climbs_out_of_the_root_mounted_again() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    std::fs::write(canonical.join("beside"), "beside\n").expect("the file beside the mount");
    let again = canonical.join("again");
    std::fs::create_dir(&again).expect("where the root is mounted again");
    let setup = format!(
        "mount --rbind / {again} || exit 1\ncat {again}/../beside > {told}",
        again = sh_word(&again),
        told = sh_word(&canonical.join("told")),
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the root mounted again: {why}");
            return;
        }
    };
    let place = |path: &str| {
        inode(&std::fs::metadata(format!("/proc/{pid}/root{path}")).expect("a directory"))
    };
    let (root, below) = (place("/"), place(utf8(&again)));
    let lens = reaching_lens(&canonical);
    let climbed = text(
        &lens,
        pid,
        libc::AT_FDCWD,
        &format!("{}/../beside", utf8(&again)),
    );
    drop(cage);
    assert_eq!(root, below, "the premise: one inode");
    let told = std::fs::read_to_string(canonical.join("told")).expect("what the cage read");
    assert_eq!(told, "beside\n", "the cage's own kernel");
    assert_eq!(climbed.as_deref(), Ok("beside\n"));
}

/// A `/proc` that does not list the caller has no `self` for it: its kernel finds nothing there.
#[test]
fn a_proc_that_does_not_list_the_caller_has_no_self_for_it() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let (below, up) = (canonical.join("below"), canonical.join("below-up"));
    std::fs::create_dir(&below).expect("where the other /proc goes");
    let setup = format!(
        "unshare --pid --fork sh -c {} &\n\
         n=0; until [ -e {up} ]; do n=$((n+1)); [ $n -lt 500 ] || exit 1; sleep 0.01; done\n\
         cat {below}/self/comm > {told} 2>&1",
        sh_word(Path::new(&format!(
            "mount -t proc proc {} && echo up > {} && exec sleep 30",
            sh_word(&below),
            sh_word(&up)
        ))),
        up = sh_word(&up),
        below = sh_word(&below),
        told = sh_word(&canonical.join("told")),
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the `/proc` of a namespace below: {why}");
            return;
        }
    };
    let lens = reaching_lens(&canonical);
    let ask = |rest: &str| {
        text(
            &lens,
            pid,
            libc::AT_FDCWD,
            &format!("{}/{rest}", utf8(&below)),
        )
    };
    let answers = [ask("1/comm"), ask("self/comm"), ask("thread-self/comm")];
    drop(cage);
    let told = std::fs::read_to_string(canonical.join("told")).expect("what the cage read");
    assert!(
        told.contains("No such file"),
        "the cage's own kernel: {told}"
    );
    assert_eq!(
        answers,
        [
            Ok("sleep\n".to_string()),
            Err(libc::ENOENT),
            Err(libc::ENOENT)
        ]
    );
}

/// One of the kernel's own links mounted over `self` is not the caller's entry, and is not told from
/// here.
#[test]
fn a_link_of_the_kernels_mounted_over_self_is_not_the_callers_entry() {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        skip_incapable!("skipping the mount over self: no python3 to issue `open_tree` with");
        return;
    };
    let dir = TmpDir::new();
    let setup = format!(
        "{python} -I -c {} /proc/1/cwd /proc/self || exit 1",
        sh_word(Path::new(MOUNT_A_LINK)),
    );
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the mount over self: {why}");
            return;
        }
    };
    let lens = reaching_lens(dir.path());
    let answers =
        ["/proc/self/comm", "/proc/1/comm"].map(|path| text(&lens, pid, libc::AT_FDCWD, path));
    drop(cage);
    assert_eq!(answers, [Err(libc::EACCES), Ok("sleep\n".to_string())]);
}

/// A directory mounted twice is one inode on two mounts, and what the cage put over a name of one
/// is not on the other. What another process holds is reached on the mount it holds it by, though
/// the caller holds the same directory under the same number by the other.
#[test]
fn a_directory_held_by_another_mount_is_walked_on_the_mount_it_is_held_by() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let (source, covered, bare) = (
        canonical.join("source"),
        canonical.join("covered"),
        canonical.join("bare"),
    );
    std::fs::create_dir_all(source.join("sub")).expect("the directory mounted twice");
    std::fs::write(source.join("sub/x"), "beneath\n").expect("the file the cover hides");
    for at in [&covered, &bare] {
        std::fs::create_dir(at).expect("where a mount goes");
    }
    let setup = format!(
        "mount --bind {source} {covered} && mount --bind {source} {bare} || exit 1\n\
         mount -t tmpfs tmpfs {covered}/sub && echo cover > {covered}/sub/x || exit 1\n\
         sleep 30 7< {bare} &\n\
         echo $! > {other}\n\
         n=0; until [ -e /proc/$!/fd/7 ]; do\n\
         n=$((n+1)); [ $n -lt 500 ] || exit 1; sleep 0.01; done\n\
         exec 7< {covered}\n\
         cat /proc/$!/fd/7/sub/x /proc/self/fd/7/sub/x > {told}",
        source = sh_word(&source),
        covered = sh_word(&covered),
        bare = sh_word(&bare),
        other = sh_word(&canonical.join("other")),
        told = sh_word(&canonical.join("told")),
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the directory mounted twice: {why}");
            return;
        }
    };
    let read = |name: &str| std::fs::read_to_string(canonical.join(name)).expect("what was told");
    let lens = reaching_lens(&canonical);
    let ask = |who: &str| {
        text(
            &lens,
            pid,
            libc::AT_FDCWD,
            &format!("/proc/{who}/fd/7/sub/x"),
        )
    };
    let answers = [ask(read("other").trim()), ask("self")];
    drop(cage);
    assert_eq!(read("told"), "beneath\ncover\n", "the cage's own kernel");
    assert_eq!(
        answers,
        [Ok("beneath\n".to_string()), Ok("cover\n".to_string())]
    );
}

/// Answer `errno` to every `call` of this process whose argument `at` is `value`, and to every one
/// of them where `matching` is `None`, for as long as it runs.
fn refusing(call: libc::c_long, matching: Option<(u8, u32)>, errno: libc::c_int) {
    use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};
    let rules = matching.map(|(at, value)| {
        let same = SeccompCmpOp::Eq;
        let is = SeccompCondition::new(at, SeccompCmpArgLen::Dword, same, u64::from(value))
            .expect("a condition");
        SeccompRule::new(vec![is]).expect("a rule")
    });
    let program: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
        [(call, rules.into_iter().collect())].into_iter().collect(),
        seccompiler::SeccompAction::Allow,
        seccompiler::SeccompAction::Errno(errno as u32),
        std::env::consts::ARCH
            .try_into()
            .expect("this architecture"),
    )
    .expect("a filter")
    .try_into()
    .expect("a program");
    seccompiler::apply_filter(&program).expect("the filter is installed");
}

/// A kernel that cannot hand a descriptor over and answer in one operation runs each open itself,
/// one of a pipe among them, and the session says so once.
#[test]
fn an_open_that_cannot_be_handed_over_is_left_to_the_kernel() {
    let entry = concat!(
        module_path!(),
        "::a_lens_under_a_filter_that_hands_nothing_over"
    );
    if !["/usr/bin/python3", "/bin/python3"]
        .iter()
        .any(|p| Path::new(p).exists())
    {
        skip_incapable!("NO-HANDOVER: skipping, no python3 on this host");
        return;
    }
    let ran = crate::testutil::run_alone(entry);
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    let told = ran
        .stderr
        .matches("does not offer the seccomp operation")
        .count();
    assert_eq!(told, 1, "said, and once: {}", ran.stderr);
}

/// Run by [`an_open_that_cannot_be_handed_over_is_left_to_the_kernel`]; anywhere else it does
/// nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended, under a filter of its own"]
fn a_lens_under_a_filter_that_hands_nothing_over() {
    crate::testutil::when_run_alone(|dir| {
        let dir = std::fs::canonicalize(dir)?;
        let _pipe = opens_of_each_kind(&dir);
        // What a kernel without the flag that answers answers itself.
        let operation = libc::SECCOMP_IOCTL_NOTIF_ADDFD as u32;
        refusing(libc::SYS_ioctl, Some((1, operation)), libc::EINVAL);
        let python = ["/usr/bin/python3", "/bin/python3"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .expect("looked for before this was run");
        let (code, out) = run_with_open_lens(
            &[python, "-I", "-c", OPENS_OF_EACH_KIND, utf8(&dir), "free"],
            &[r"sk-[A-Za-z0-9]{12,}"],
            &dir,
        );
        let expected = ["plain here", "new made", "pipe held", "pipe made"];
        assert_eq!(out.lines().collect::<Vec<_>>(), expected);
        assert_eq!(code, Some(0));
        Ok(())
    });
}

/// Where the kernel does not say what mount a file is on, a path is walked to the same end, and one
/// that climbs above the root or goes through what a process holds is refused.
#[test]
fn a_walk_that_is_told_no_mount_refuses_what_a_process_holds() {
    let entry = concat!(
        module_path!(),
        "::a_walk_under_a_filter_that_tells_no_mount"
    );
    let ran = crate::testutil::run_alone(entry);
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
}

/// Run by [`a_walk_that_is_told_no_mount_refuses_what_a_process_holds`]; anywhere else it does
/// nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended, under a filter of its own"]
fn a_walk_under_a_filter_that_tells_no_mount() {
    crate::testutil::when_run_alone(|dir| {
        let dir = std::fs::canonicalize(dir)?;
        std::fs::write(dir.join("f"), "here\n")?;
        symlink(dir.join("f"), dir.join("l"))?;
        std::env::set_current_dir(&dir)?;
        let held = std::fs::File::open("f")?;
        // The one question that asks for the mount: the fourth argument is the fields wanted.
        refusing(libc::SYS_statx, Some((3, STATX_MNT_ID)), libc::ENOSYS);
        assert_eq!(mount_id(held.as_raw_fd()), None, "the premise");
        let me = std::process::id();
        let link = dir.join("l");
        let above = format!("/..{}", link.display());
        let by_number = format!("/proc/self/fd/{}", held.as_raw_fd());
        let by_root = format!("/proc/self/root{}", link.display());
        for (path, expected) in [
            (utf8(&link), None),
            ("f", None),
            ("/proc/self/comm", None),
            ("/proc/mounts", None),
            (above.as_str(), Some(libc::EACCES)),
            (by_number.as_str(), Some(libc::EACCES)),
            (by_root.as_str(), Some(libc::EACCES)),
            ("/proc/self/cwd/f", Some(libc::EACCES)),
            ("/dev/stdin", Some(libc::EACCES)),
        ] {
            let reached = walk(me, libc::AT_FDCWD, path.as_bytes(), Last::Followed);
            assert_eq!(reached.err(), expected, "`{path}`");
            assert_eq!(head(me, libc::AT_FDCWD, path).err(), expected, "`{path}`");
        }
        // One named by its number alone is walked by no path.
        let read = exec_head(me, held.as_raw_fd(), "", true, None).map(|head| head.bytes);
        assert_eq!(read, Ok(b"here\n".to_vec()));
        Ok(())
    });
}

/// Without `openat2` a path is walked by its steps, to the same end, and one that goes through a
/// link of a `/proc` is refused: what the cage may have mounted over that link is not told from it.
#[test]
fn a_walk_without_openat2_ends_the_same_but_through_the_links_of_a_proc() {
    let entry = concat!(
        module_path!(),
        "::a_walk_under_a_filter_that_has_no_openat2"
    );
    let ran = crate::testutil::run_alone(entry);
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    let told = ran.stderr.matches("does not offer `openat2`").count();
    assert_eq!(told, 1, "said, and once: {}", ran.stderr);
}

/// Run by [`a_walk_without_openat2_ends_the_same_but_through_the_links_of_a_proc`]; anywhere else it
/// does nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended, under a filter of its own"]
fn a_walk_under_a_filter_that_has_no_openat2() {
    crate::testutil::when_run_alone(|dir| {
        let dir = std::fs::canonicalize(dir)?;
        std::fs::create_dir(dir.join("d"))?;
        std::fs::write(dir.join("d/f"), "here\n")?;
        for (target, link) in [
            ("d/f", "relative"),
            ("/d/f", "absolute"),
            ("loop", "loop"),
            ("absent", "dangling"),
        ] {
            symlink(target, dir.join(link))?;
        }
        refusing(libc::SYS_openat2, None, libc::ENOSYS);
        let root = open_probe(&dir).expect("the root of the walk");
        assert_eq!(
            openat2(root.as_fd(), c".", libc::O_PATH, 0).err(),
            Some(libc::ENOSYS),
            "the premise"
        );
        let me = std::process::id();
        // SAFETY: `geteuid` takes nothing and cannot fail.
        let user = unsafe { libc::geteuid() };
        let file = Ok(inode(&std::fs::metadata(dir.join("d/f"))?));
        for (path, expected) in [
            ("/d/f", file),
            ("d/./f", file),
            ("/d/../../d/f", file),
            ("/relative", file),
            ("/absolute", file),
            ("/loop", Err(libc::ELOOP)),
            ("/dangling", Err(libc::ENOENT)),
            ("/d/f/x", Err(libc::ENOTDIR)),
            ("/d/f/", Err(libc::ENOTDIR)),
        ] {
            let reached = walk_from((me, user), &root, &root, path.as_bytes(), Last::Followed);
            assert_eq!(
                reached.map(|file| inode(&file.metadata().expect("a held object"))),
                expected,
                "`{path}`"
            );
        }
        let own = format!("/proc/{me}/comm");
        let through = format!("/proc/{me}/cwd/x");
        for (path, expected) in [
            (own.as_str(), None),
            ("/dev/null", None),
            ("/proc/self/comm", Some(libc::EACCES)),
            ("/proc/thread-self/comm", Some(libc::EACCES)),
            ("/proc/mounts", Some(libc::EACCES)),
            ("/dev/stdin", Some(libc::EACCES)),
            ("/dev/fd/0", Some(libc::EACCES)),
            (&through, Some(libc::EACCES)),
        ] {
            let reached = walk(me, libc::AT_FDCWD, path.as_bytes(), Last::Followed);
            assert_eq!(reached.err(), expected, "`{path}`");
            // An exec is judged by the same walk: what it does not reach is refused, and not
            // taken for a program that is not there.
            let read = head(me, libc::AT_FDCWD, path).err();
            assert_eq!(read, expected, "the program at `{path}`");
            let carried = (libc::AT_FDCWD, path.as_bytes().to_vec());
            assert_eq!(refusal_errno(me, Some(&carried)), libc::EPERM, "`{path}`");
        }
        Ok(())
    });
}

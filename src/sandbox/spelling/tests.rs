use super::*;
use crate::testdisk::{self, Numbers};
use crate::testutil::TmpDir;

/// A disk whose answers are written down: what its directory lists, and how it takes a name.
struct Written {
    lists: &'static [&'static str],
    /// The entry a name leads to, by the name the kernel gives that entry.
    entry: fn(&Written, &str) -> Option<String>,
    /// How many times a directory was read.
    reads: std::cell::Cell<usize>,
}

impl Disk for Written {
    type Held = PathBuf;

    fn hold(&self, path: &Path) -> io::Result<PathBuf> {
        let name = path.file_name().unwrap().to_str().unwrap();
        match (self.entry)(self, name) {
            Some(entry) => Ok(path.with_file_name(entry)),
            None if name == "closed" => Err(io::Error::from_raw_os_error(libc::EACCES)),
            None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
        }
    }

    fn named(&self, held: &PathBuf) -> io::Result<PathBuf> {
        Ok(held.clone())
    }

    fn lists(&self, path: &Path) -> io::Result<bool> {
        self.reads.set(self.reads.get() + 1);
        if self.lists.contains(&"unlisted") {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
        Ok(self.lists.iter().any(|name| path.ends_with(name)))
    }
}

/// A disk that lists `lists` and tells two cases of a name apart.
fn exact(disk: &Written, name: &str) -> Option<String> {
    disk.lists.contains(&name).then(|| name.to_string())
}

/// One that takes any case of a name for the one it lists, in one entry.
fn folding(disk: &Written, name: &str) -> Option<String> {
    let found = disk.lists.iter().find(|l| l.eq_ignore_ascii_case(name));
    found.map(ToString::to_string)
}

/// One that does, in an entry per spelling.
fn respelling(disk: &Written, name: &str) -> Option<String> {
    folding(disk, name).map(|_| name.to_string())
}

fn told(lists: &'static [&'static str], entry: fn(&Written, &str) -> Option<String>) -> Asked {
    Asked(Written {
        lists,
        entry,
        reads: std::cell::Cell::new(0),
    })
}

struct Asked(Written);

impl Asked {
    fn of(&self, path: &str) -> Spelled {
        Spellings::asked_of(&self.0, vec![path.into()]).around(Path::new(path), [])
    }
}

/// Each way a disk answers to a name in the other case, and what a mount on the name covers there.
///
/// Two files whose names differ by their case are two, listed both, and a disk that lists neither
/// spelling asked is one the configuration spelled in a case of its own. What could not be asked is
/// never taken for a mount that covers all there is.
#[test]
fn what_a_mount_covers_is_told_from_the_entries_a_disk_answers_with() {
    let also = |path: &str| Spelled::Also(path.into());
    for (disk, path, covered) in [
        (told(&["d", "key"], exact), "/d/key", Spelled::Once),
        (told(&["d", "key", "KEY"], exact), "/d/key", Spelled::Once),
        (told(&["d", "key"], folding), "/d/key", Spelled::Once),
        (told(&["d", "key"], respelling), "/d/key", also("/d/KEY")),
        (told(&["d", "key"], respelling), "/d/KEY", also("/d/key")),
        (told(&["d", "key"], respelling), "/d/Key", also("/d/kEY")),
        (
            told(&["d", "closed"], |_, _| None),
            "/d/closed",
            Spelled::Unsure,
        ),
        (
            told(&["d", "key", "unlisted"], respelling),
            "/d/key",
            Spelled::Unsure,
        ),
    ] {
        assert_eq!(disk.of(path), covered, "{path} of {:?}", disk.0.lists);
    }
}

/// A name without a letter, and one that is not there yet, are answered from the directory they are
/// in: covered where the disk tells two cases apart. Where it does not, the first is unsure, since
/// nothing was asked of a file, and the second is what the directory is, being made one. A path of
/// such names alone is answered from the root.
#[test]
fn what_cannot_be_asked_is_answered_from_the_directory_above() {
    for (disk, of) in [
        (told(&["d", "1234"], exact), [Spelled::Once, Spelled::Once]),
        (
            told(&["d", "1234"], folding),
            [Spelled::Unsure, Spelled::Once],
        ),
        (
            told(&["d", "1234"], respelling),
            [Spelled::Unsure, Spelled::Unsure],
        ),
        (
            told(&["1234"], |_, name| (name == "1234").then(|| name.into())),
            [Spelled::Unsure, Spelled::Unsure],
        ),
    ] {
        assert_eq!([disk.of("/d/1234"), disk.of("/d/absent")], of);
    }
    assert_eq!(told(&["1234"], exact).of("/12/34"), Spelled::Once);
}

/// On an ordinary disk, whatever stands at a name and at the same name in the other case answers for
/// itself: a link is held and not followed, a file that cannot be read and a FIFO nobody writes to
/// are held as any other. The second is a name the cage may have put there, for a launch to wait on.
#[test]
fn an_entry_is_held_without_being_opened() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TmpDir::new();
    let at = |name: &str| dir.path().join(name);
    std::fs::write(at("config"), "").unwrap();
    std::os::unix::fs::symlink("nowhere", at("link")).unwrap();
    std::os::unix::fs::symlink("nowhere", at("LINK")).unwrap();
    std::fs::write(at("closed"), "").unwrap();
    std::fs::set_permissions(at("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let covered = |name: &str| Spellings::of(vec![at(name)]).around(&at(name), []);
    for name in ["link", "closed", "config"] {
        assert_eq!(covered(name), Spelled::Once, "{name}");
    }
    let fifo = std::ffi::CString::new(at("CONFIG").as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a live NUL-terminated path for the duration of the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(covered("config"), Spelled::Once, "beside a FIFO");
}

/// The case of the ASCII letters is what is turned over where a name has some: a disk that folds no
/// others would not know the name otherwise. A name with none turns the letters it has.
#[test]
fn the_other_case_of_a_name_turns_its_ascii_letters() {
    for (name, other) in [
        ("/a/Key.txt", Some("/a/kEY.TXT")),
        ("/a/été", Some("/a/éTé")),
        ("/a/éé", Some("/a/ÉÉ")),
        ("/a/ÉÉ", Some("/a/éé")),
        ("/a/12-34", None),
        ("/", None),
    ] {
        assert_eq!(
            other_case(Path::new(name)),
            other.map(PathBuf::from),
            "{name}"
        );
    }
}

/// A directory held above a path is a way around the path's own mount when it is itself found
/// twice, and one that could not be asked leaves the answer unsure. One beside the path is not
/// above it, and the path itself is no directory above it.
#[test]
fn a_directory_found_twice_leads_around_the_mounts_below_it() {
    let given = |of_dir: Spelled, of_file: Spelled| {
        Spellings::told([("/p/d".into(), of_dir), ("/p/d/f".into(), of_file)])
    };
    let also = |path: &str| Spelled::Also(path.into());
    let around = |given: &Spellings, held: &[&str]| {
        given.around(Path::new("/p/d/f"), held.iter().map(Path::new))
    };
    let twice = given(also("/p/D"), Spelled::Once);
    assert_eq!(around(&twice, &["/p/d"]), also("/p/D/f"));
    assert_eq!(around(&twice, &["/p/e", "/p/d/f"]), Spelled::Once);
    let both = given(also("/p/D"), also("/p/d/F"));
    assert_eq!(around(&both, &["/p/d"]), also("/p/d/F"));
    let unsure = given(Spelled::Unsure, Spelled::Once);
    assert_eq!(around(&unsure, &["/p/d"]), Spelled::Unsure);
    assert_eq!(
        around(&given(Spelled::Once, Spelled::Once), &["/p/d"]),
        Spelled::Once
    );
    assert_eq!(
        Spellings::told([]).around(Path::new("/p"), []),
        Spelled::Unsure,
        "a path nobody asked about"
    );
}

/// A directory the cage filled with a file of the other case beside each masked one is read once,
/// and not once per mask, those whose names have no letter being answered from the directory above.
#[test]
fn a_directory_is_read_once_for_all_the_paths_asked_of_it() {
    let dir = TmpDir::new();
    let root = dir.path().join("d");
    for root in [&root, &dir.path().join("D")] {
        std::fs::create_dir(root).unwrap();
    }
    let paths: Vec<PathBuf> = (0..20).map(|n| root.join(format!("{n}f"))).collect();
    for path in &paths {
        std::fs::write(path, "").unwrap();
        std::fs::write(other_case(path).unwrap(), "").unwrap();
    }
    /// The disk of this host, counting the directories it lists anew.
    struct Counted(Kernel, std::cell::Cell<usize>);
    impl Disk for Counted {
        type Held = OwnedFd;
        fn hold(&self, path: &Path) -> io::Result<OwnedFd> {
            self.0.hold(path)
        }
        fn named(&self, held: &OwnedFd) -> io::Result<PathBuf> {
            self.0.named(held)
        }
        fn lists(&self, path: &Path) -> io::Result<bool> {
            let of = |listed: &Option<(PathBuf, HashSet<OsString>)>| {
                listed.as_ref().map(|(dir, _)| dir.clone())
            };
            if of(&self.0.listed.borrow()).as_deref() != path.parent() {
                self.1.set(self.1.get() + 1);
            }
            self.0.lists(path)
        }
    }
    let disk = Counted(Kernel::default(), std::cell::Cell::new(0));
    // Asked in turn with paths of the directory above it, as masks at two depths are.
    let mut asked = Vec::new();
    for (n, path) in paths.iter().enumerate() {
        let without_a_letter = root.join(n.to_string());
        std::fs::write(&without_a_letter, "").unwrap();
        asked.push(without_a_letter);
        let above = dir.path().join(path.file_name().unwrap());
        std::fs::write(&above, "").unwrap();
        std::fs::write(other_case(&above).unwrap(), "").unwrap();
        asked.extend([path.clone(), above]);
    }
    let told = Spellings::asked_of(&disk, asked.clone());
    for path in &asked {
        assert_eq!(told.around(path, []), Spelled::Once, "{path:?}");
    }
    assert_eq!(disk.1.get(), 2, "the two directories, each read once");
}

/// The answer against the kernel itself: with a mount laid on a path, what the path in its other
/// case leads to is the mount where the answer is [`Spelled::Once`], and what the mount covers where
/// it is [`Spelled::Also`]. On a disk shared by a system that ignores case, for a file and for a
/// directory, numbered by the file and by the name it was asked by, and on one that folds case in
/// this kernel.
#[test]
fn what_a_mount_covers_is_what_this_kernel_covers() {
    for entry in ["on_a_shared_disk", "on_a_folding_disk"] {
        let dir = TmpDir::new();
        let ran = crate::testutil::alone_with_mounts(
            &format!("{}::{entry}", module_path!()),
            dir.path(),
            entry,
        );
        if let Err(why) = ran {
            skip_incapable!("skipping {entry}: {why}");
        }
    }
}

/// Whether a mount on `path` is met under the other case of its name.
fn met(dir: &Path, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let is_dir = path.metadata()?.is_dir();
    let over = dir.join(if is_dir { "over.d" } else { "over" });
    match is_dir {
        true => std::fs::create_dir_all(&over)?,
        false => std::fs::write(&over, "")?,
    }
    let run = |command: &mut std::process::Command| match command.status()?.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!("{command:?}"))),
    };
    let mut mount = std::process::Command::new("mount");
    run(mount.arg("--bind").arg(&over).arg(path))?;
    let id = |path: &Path| path.metadata().map(|m| (m.dev(), m.ino()));
    let other = other_case(path).ok_or_else(|| io::Error::other("no other case"))?;
    // The other name first and last: a directory's entry takes the name it was last asked by, with
    // the mount on it.
    let laid = id(&over)?;
    let met = [id(&other)?, id(path)?, id(&other)?].map(|found| found == laid);
    run(std::process::Command::new("umount").arg(path))?;
    match met {
        [first, true, last] if first == last => Ok(first),
        met => Err(io::Error::other(format!("{path:?}: {met:?}"))),
    }
}

/// Check each of `paths` against the kernel, and that it is covered as said.
fn check(dir: &Path, disk: &Path, paths: &[(&str, bool)]) -> io::Result<()> {
    for (name, once) in paths {
        let path = disk.join(name);
        let told = Spellings::of(vec![path.clone()]).around(&path, []);
        let said = match told {
            Spelled::Once => true,
            Spelled::Also(ref other) if Some(other) == other_case(&path).as_ref() => false,
            told => return Err(io::Error::other(format!("{path:?}: {told:?}"))),
        };
        let met = met(dir, &path)?;
        if (said, met) != (*once, *once) {
            return Err(io::Error::other(format!(
                "{path:?}: said {told:?}, and the mount is met under the other name: {met}"
            )));
        }
    }
    Ok(())
}

/// The body [`what_a_mount_covers_is_what_this_kernel_covers`] runs alone, with mounts of its own to
/// make; anywhere else it does nothing.
#[test]
#[ignore = "run alone, in a user and mount namespace of the test that runs it"]
fn on_a_shared_disk() {
    crate::testutil::when_run_alone(|dir| {
        let dir = Path::new(dir);
        let checked = (|| {
            for (numbers, directory) in [(Numbers::PerFile, true), (Numbers::PerSpelling, false)] {
                let disk = match testdisk::shared(dir, numbers)? {
                    Ok(disk) => disk,
                    Err(why) => return testdisk::none_here(&why),
                };
                let paths = [
                    ("key.txt", false),
                    ("closed", directory),
                    ("closed/inside.txt", false),
                ];
                check(dir, &disk, &paths)?;
            }
            Ok(())
        })();
        checked.inspect_err(|e: &io::Error| {
            let _ = crate::testutil::written(&format!("{e}\n"));
        })
    });
}

/// As [`on_a_shared_disk`], where the kernel folds the case itself.
#[test]
#[ignore = "run alone, in a user and mount namespace of the test that runs it"]
fn on_a_folding_disk() {
    crate::testutil::when_run_alone(|dir| {
        let dir = Path::new(dir);
        let checked = (|| {
            let disk = match testdisk::casefolded(dir)? {
                Ok(disk) => disk,
                Err(why) => return testdisk::none_here(&why),
            };
            std::fs::write(disk.join("key.txt"), "")?;
            std::fs::create_dir(disk.join("closed"))?;
            check(dir, &disk, &[("key.txt", true), ("closed", true)])
        })();
        checked.inspect_err(|e: &io::Error| {
            let _ = crate::testutil::written(&format!("{e}\n"));
        })
    });
}

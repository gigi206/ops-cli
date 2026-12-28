//! Making a directory inside a tree the **cage** can write, with symlinks refused.
//!
//! Several host-side steps place files under a directory that is bind-mounted read-write into the
//! sandbox: the per-project nix store's skeleton, the mise plugin registration, the parents of the
//! files sbx pins into the cage's home. The cage runs same-uid and those directories are `0700`
//! owned by that uid, so everything *below* the bind's mount point is an entry untrusted in-cage
//! code may replace with a symlink and leave behind for the next launch to walk into.
//!
//! `create_dir_all` cannot see that: it stats through a link, finds a directory, and reports the
//! parents as made. What follows then lands wherever the cage pointed — a seed copying the base
//! closure, a `remove_dir_all` clearing a slot, a keyfile write. Each of those was found as its own
//! defect before this module existed.
//!
//! The rule lives here, in one walk, for the trees a cage holds through a bind. [`ensure_under`]
//! and [`hold_under`] create what is missing and hand back the leaf's path or its descriptor;
//! [`open_beneath`] creates nothing and hands back a descriptor for a listing or a removal
//! ([`super::gc`](mod@super::gc)), and [`hold_beneath`] holds one by `O_PATH`, for a mode to be set
//! through it (the project store's state directories). [`hold_entry_beneath`] holds a config bind's
//! source, a file or a directory, for bubblewrap to mount from the descriptor
//! ([`super::binds::hold_bind_sources`]), and a host socket's, to connect to it through the
//! descriptor ([`super::written`]). The live-theme keyfile write ([`super::theme_relay`]), the
//! project store's seed and the mise plugin registration take the descriptor and write through
//! [`entry`]; the seed opens each directory it makes through [`open_entry_dir`]. The image unpack
//! asks another question of a tree no cage holds (`distro::layers`): which component of a layer
//! member is a link, so that member can be refused by name.
//!
//! What is **not** here is the mount point itself. A bind's target is the one component the cage
//! cannot exchange (from inside, it *is* the mount), so it is the anchor every walk starts from and
//! the caller's job to name correctly.
//!
//! Every path a refusal here names is written the way [`crate::diag::visible_path`] writes it. The
//! names below an anchor are the cage's to choose, and an anchor can sit under sbx's data directory
//! or at a path a config names, so a line break in any of them must not start a line that reads as
//! sbx's own.

use std::ffi::OsStr;
use std::fs::DirBuilder;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

/// Make `root`'s descendant `rel` (slash-separated), one component at a time, refusing any that
/// already exists and is **not a real directory**. Returns the path of the leaf.
///
/// `..` is **not** a symlink, and `O_NOFOLLOW` does not stop it: a walk that accepted it would climb
/// out of `root`. So a `rel` carrying `..`, or starting at `/`, is refused outright. A `.` is
/// skipped instead: it names the directory the walk already stands in, so it reaches nowhere new.
///
/// `root` is the trusted anchor — a bind's mount point, or a directory the cage never sees — and is
/// created with `create_dir_all` like any ordinary path. Every component below it is opened
/// `O_NOFOLLOW | O_DIRECTORY` **from the descriptor of the one above it**, and a non-directory is a
/// hard error rather than something repaired in place: a tree that is not what sbx left is a finding
/// the user should see, and silently re-creating it would destroy the evidence along with whatever
/// the cage had staged.
///
/// The walk descends by descriptor rather than by re-resolving the path at each step, and that is
/// what makes the check and the use the same act: a component validated here is the one the next
/// component is opened from, so exchanging it afterwards reaches nothing this walk went on to use.
/// Re-resolving from the path — which is what this did — left a window between a component's check
/// and the resolution that walked through it, and the cage owns every directory below the anchor.
///
/// What remains open is the **path this returns**. A caller holds a name, not a descriptor, and
/// the cage may exchange a component before the caller uses it. [`hold_under`] closes that
/// window for what goes through its descriptor, and the project store's seed and the mise
/// plugin registration ([`super::miseplugin::register`]) write that way, as does the creation
/// of a distribution image's mountpoints when the tree is unpacked. The directories a launch
/// mounts over a cage's home are made here too, and mounted from the descriptors the launch then
/// takes of them ([`super::binds::hold_home_pins`]) rather than from this path. The callers that
/// keep the path give it to `nix`, which opens by name, or create a mountpoint in an image tree no
/// cage can write: one is bound read-only into every cage that runs on it. For them the window
/// this removes is the one inside the walk, and the case that needs no race at all, a symlink left
/// behind for the next launch to find, is removed with it.
pub(crate) fn ensure_under(root: &Path, rel: &str, mode: u32) -> io::Result<PathBuf> {
    walk(root, Path::new(rel), Some(mode), libc::O_PATH).map(|(at, _)| at)
}

/// [`ensure_under`], handing back the descriptor of the leaf it reached rather than its path.
///
/// For a caller that goes on to write below the leaf. The descriptor keeps naming the directory
/// this walk checked, whatever the cage does to the names above it afterwards, and [`entry`] turns
/// it and one name into a path that resolves through it. What is written that way lands in the
/// checked directory, where a path re-resolved at each write would land wherever the cage pointed
/// in between.
pub(crate) fn hold_under(root: &Path, rel: &str, mode: u32) -> io::Result<OwnedFd> {
    walk(root, Path::new(rel), Some(mode), libc::O_PATH).map(|(_, dir)| dir)
}

/// Make the directories above `rel` as [`ensure_under`] does, and refuse a link or a directory at
/// `rel` itself, where the caller mounts a file: bubblewrap 0.12.0 refuses to mount on a link, and
/// an earlier one follows it and makes the mountpoint where it leads, which for a link a cage left
/// is any path of the host. Nothing is made at `rel`: one that is absent is bubblewrap's to make.
///
/// What is looked at is what an earlier session left. A cage of the same home still running can put
/// a link there afterwards.
pub(crate) fn ensure_file_place(root: &Path, rel: &str, mode: u32) -> io::Result<()> {
    let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    let (at, dir) = walk(root, Path::new(parent), Some(mode), libc::O_PATH)?;
    let found = match super::attach::lstat_at(&dir, OsStr::new(name)) {
        Ok(stat) => match stat.st_mode & libc::S_IFMT {
            libc::S_IFLNK => "a symlink",
            libc::S_IFDIR => "a directory",
            _ => return Ok(()),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    Err(wrong_kind(&at.join(name), found))
}

/// A descriptor for the directory `rel` names under `root`, resolved one component at a time,
/// following nothing and creating nothing: the walk of [`ensure_under`], for a caller that lists
/// what is there or removes it.
///
/// The callers anchor on a cage's home, which is the cage's mount point, or on a project's `apps`
/// directory ([`super::inspect::project_mise_pools`]), which sbx owns and no cage mounts. Each
/// component is opened `O_RDONLY`, where [`hold_under`] opens `O_PATH`, so a directory this process
/// may not read is refused at the walk. A descriptor obtained this way keeps naming the directory
/// it was opened on however the names above it change afterwards, which a path cannot offer.
///
/// `..` and a leading `/` are refused and `.` is skipped, as in [`ensure_under`], so `./.npm`, a
/// name a user writes, reaches `.npm`. An empty `rel` names `root`.
///
/// A link that stays *inside* the root is refused too, where a canonicalizing check would follow
/// it. That is a narrowing, and the fail-closed side of one: the callers are sweeps whose only
/// action is to delete, and a pool left out of the shared list is one the app installs for itself.
pub(crate) fn open_beneath(root: &Path, rel: &Path) -> io::Result<OwnedFd> {
    walk(root, rel, None, libc::O_RDONLY).map(|(_, dir)| dir)
}

/// [`open_beneath`], holding the leaf by `O_PATH` rather than open for reading: nothing is created,
/// the same names are refused, and a directory its owner may not read is reached all the same, for
/// its mode to be set through `/proc/self/fd/<n>`.
pub(crate) fn hold_beneath(root: &Path, rel: &Path) -> io::Result<OwnedFd> {
    walk(root, rel, None, libc::O_PATH).map(|(_, dir)| dir)
}

/// Whether `rel` names a directory under `root`, the directories above it walked as
/// [`hold_beneath`] walks them. A link is none, wherever it leads.
pub(crate) fn is_dir_beneath(root: &Path, rel: &Path) -> io::Result<bool> {
    let name = rel.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let dir = hold_beneath(root, rel.parent().unwrap_or(Path::new("")))?;
    let found = super::attach::lstat_at(&dir, name)?;
    Ok(found.st_mode & libc::S_IFMT == libc::S_IFDIR)
}

/// [`hold_beneath`] for a leaf that may be a file as well as a directory: the directories above it
/// are walked the same way, and the leaf is held by `O_PATH` with `O_NOFOLLOW`, a link refused.
///
/// `O_PATH | O_NOFOLLOW` does not fail on a link the way `O_DIRECTORY` does: it hands back the
/// link itself. So the leaf's kind is read through the descriptor it was opened with, which is the
/// object the caller goes on to use, and a link is refused there.
///
/// A component refused on the way is named alone. The remedy the other walks give with it is for
/// sbx's own trees, which a cage writes and `sbx gc` reclaims; the paths held here are anywhere.
pub(crate) fn hold_entry_beneath(root: &Path, rel: &Path) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd;
    let found_alone = |e: io::Error| match wrong_kind_found(&e) {
        Some(found) => io::Error::new(e.kind(), found),
        None => e,
    };
    let (Some(name), parent) = (rel.file_name(), rel.parent().unwrap_or(Path::new(""))) else {
        return hold_beneath(root, rel).map_err(found_alone);
    };
    let (at, dir) = walk(root, parent, None, libc::O_PATH).map_err(found_alone)?;
    let leaf = at.join(name);
    let name = cstr(name.as_encoded_bytes())?;
    // SAFETY: `name` is a live NUL-terminated component for the duration of the call (`cstr`
    // refuses an interior NUL), and `dir` is an open directory descriptor this function owns.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh owned descriptor; `OwnedFd` takes sole ownership and closes it.
    let held = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `held` is an open descriptor, and `st` is written only on success, which the return
    // value reports.
    if unsafe { libc::fstat(held.as_raw_fd(), st.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` returned success, so `st` is initialised.
    if unsafe { st.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFLNK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("`{}` is a symlink", crate::diag::visible_path(&leaf)),
        ));
    }
    Ok(held)
}

/// What a walk of this module found and refused for what it is, and where, or `None` when `e` is
/// another failure. For a caller whose tree is not one a cage writes, which the remedy the refusal
/// gives does not fit.
pub(crate) fn wrong_kind_found(e: &io::Error) -> Option<String> {
    let refused: &WrongKind = e.get_ref()?.downcast_ref()?;
    Some(refused.found())
}

/// The path naming `name` inside the directory `dir` holds: `/proc/self/fd/<n>/<name>`.
///
/// The kernel resolves `/proc/self/fd/<n>` to the directory the descriptor was opened on, not to a
/// name that might lead there, so a path built here reaches that directory however the cage has
/// renamed or replaced the names above it. `name` is the only component looked up, and it has to
/// be exactly one: a separator, `.` or `..` would walk away from the directory, so each is refused.
///
/// Whether that last component is followed is the syscall's. `mkdir`, `symlink`, `rename`,
/// `unlink`, `lstat`, `readlink` and an exclusive create (`create_new`) never follow it; any other
/// open of it must carry `O_NOFOLLOW`.
pub(crate) fn entry(dir: &OwnedFd, name: &OsStr) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;

    one_name(name)?;
    let mut at = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    at.push(name);
    Ok(at)
}

/// Refuse `name` unless it is exactly one component: a separator, `.` or `..` would walk away from
/// the directory it is looked up in.
fn one_name(name: &OsStr) -> io::Result<()> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(one)), None) if one == name => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "`{}` is not a single name inside a directory",
                crate::diag::visible_path(Path::new(name))
            ),
        )),
    }
}

/// The directory `name` of the directory `dir` holds, opened through `dir` and refused unless it is
/// one, the way the walk refuses a component: a link is never followed, and what stands at `name`
/// instead is reported by kind and by the path the user finds it at ([`shown`]). Nothing at `name`
/// is reported by that path too, still as `NotFound`. Opened read-only rather than `O_PATH`, so the
/// caller can set the directory's mode through it.
pub(crate) fn open_entry_dir(dir: &OwnedFd, name: &OsStr) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd;

    one_name(name)?;
    let cname = cstr(name.as_encoded_bytes())?;
    open_dir(dir.as_raw_fd(), &cname, libc::O_RDONLY).map_err(|e| {
        let at = shown(dir, name);
        if e.kind() == io::ErrorKind::NotFound {
            return io::Error::new(
                io::ErrorKind::NotFound,
                format!("`{}` does not exist", crate::diag::visible_path(&at)),
            );
        }
        describe(&at, dir.as_raw_fd(), &cname, e)
    })
}

/// The path a user finds the entry `name` of the directory `dir` holds at: the directory's own path,
/// read from its descriptor's link, then `name`. For a message, never for an open: the cage may
/// rename the names above the directory at any moment, and the path then leads elsewhere, which is
/// what [`entry`] exists to avoid. When the link cannot be read, `name` alone stands in.
pub(crate) fn shown(dir: &OwnedFd, name: &OsStr) -> PathBuf {
    use std::os::fd::AsRawFd;

    std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .unwrap_or_default()
        .join(name)
}

/// The walk behind [`ensure_under`], [`hold_under`], [`open_beneath`] and [`hold_beneath`]: the
/// leaf's path, and the
/// descriptor the walk reached it with, each component opened with `access` (`O_PATH` or
/// `O_RDONLY`). `make` is the mode a missing component is created with, the anchor included; with
/// `None` nothing is created, and a missing component is the error it is.
fn walk(
    root: &Path,
    rel: &Path,
    make: Option<u32>,
    access: libc::c_int,
) -> io::Result<(PathBuf, OwnedFd)> {
    use std::os::fd::AsRawFd;

    if let Some(mode) = make {
        DirBuilder::new().recursive(true).mode(mode).create(root)?;
    }
    let mut at = root.to_path_buf();
    let mut dir = open_dir(
        libc::AT_FDCWD,
        &cstr(root.as_os_str().as_encoded_bytes())?,
        access,
    )?;

    for component in rel.components() {
        let component = match component {
            Component::Normal(name) => name,
            Component::CurDir => continue,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "`{}` does not stay below `{}`",
                        crate::diag::visible_path(rel),
                        crate::diag::visible_path(root)
                    ),
                ));
            }
        };
        at.push(component);
        let name = cstr(component.as_encoded_bytes())?;
        let opened = match (open_dir(dir.as_raw_fd(), &name, access), make) {
            (Ok(fd), _) => Some(fd),
            // Absent a moment ago. Creating it can still lose a race — two launches of the same
            // project register their mise plugin at once, which is the "second terminal" case
            // `miseplugin` is tested for — so `AlreadyExists` is re-read rather than propagated,
            // exactly as `create_dir_all` tolerates it. What the winner left still has to be a real
            // directory, and the re-open below is the check: it is not skipped for having lost.
            (Err(e), Some(mode)) if e.kind() == io::ErrorKind::NotFound => {
                // SAFETY: `name` is a live NUL-terminated component for the duration of the call
                // (`cstr` refuses an interior NUL), and `dir` is an open directory descriptor this
                // function owns.
                let made = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode) };
                if made < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                None
            }
            (Err(e), _) => return Err(describe(&at, dir.as_raw_fd(), &name, e)),
        };
        dir = match opened {
            Some(fd) => fd,
            None => {
                let parent = dir.as_raw_fd();
                open_dir(parent, &name, access).map_err(|e| describe(&at, parent, &name, e))?
            }
        };
    }
    Ok((at, dir))
}

/// Open `name` under `at` as a directory that is itself no symlink: with `access` (`O_PATH` when
/// nothing is read through it), `O_NOFOLLOW` so a component the cage replaced with a link is refused
/// rather than walked, and `O_DIRECTORY` so anything else that is not a directory is refused too.
fn open_dir(at: libc::c_int, name: &std::ffi::CString, access: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `name` is a live NUL-terminated path for the duration of the call, and `at` is either
    // `AT_FDCWD` or a directory descriptor owned by the caller and still open.
    let fd = unsafe {
        libc::openat(
            at,
            name.as_ptr(),
            access | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh owned descriptor; `OwnedFd` takes sole ownership and closes it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A component's path as a NUL-terminated string, refusing the interior NUL a path cannot carry.
fn cstr(bytes: &[u8]) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path component holds a NUL byte",
        )
    })
}

/// Turn the open's errno into the refusal a reader can act on.
///
/// `O_NOFOLLOW | O_DIRECTORY` answers a symlink and a plain file with the same `ENOTDIR`, and the
/// difference is the whole of what the user needs to know — so the kind is read back with an
/// `lstat`, which is a second look at a name this walk is refusing either way. Any other errno is
/// what it is.
fn describe(at: &Path, dir: libc::c_int, name: &std::ffi::CString, e: io::Error) -> io::Error {
    if e.raw_os_error() != Some(libc::ENOTDIR) && e.raw_os_error() != Some(libc::ELOOP) {
        return e;
    }
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is a live NUL-terminated component, `dir` is an open directory descriptor the
    // caller still owns, and `st` is written only on success, which the return value reports.
    let asked = unsafe {
        libc::fstatat(
            dir,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if asked < 0 {
        return e;
    }
    // SAFETY: `fstatat` returned success, so `st` is initialised.
    let mode = unsafe { st.assume_init() }.st_mode;
    let link = mode & libc::S_IFMT == libc::S_IFLNK;
    wrong_kind(at, if link { "a symlink" } else { "not a directory" })
}

/// The refusal of an entry that exists and is not what has to stand there, naming what was `found`
/// and what to do about it.
fn wrong_kind(at: &Path, found: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        WrongKind {
            at: at.to_path_buf(),
            found,
        },
    )
}

/// An entry [`walk`] or [`ensure_file_place`] found and refused for what it is, carried by the
/// refusal [`wrong_kind`] builds so a caller can name it without the remedy that refusal gives.
#[derive(Debug)]
struct WrongKind {
    at: PathBuf,
    found: &'static str,
}

impl WrongKind {
    /// What was found, and where.
    fn found(&self) -> String {
        format!(
            "`{}` is {}",
            crate::diag::visible_path(&self.at),
            self.found
        )
    }
}

impl std::fmt::Display for WrongKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} — this tree is writable by the cage, so this is what in-cage code leaves behind to \
             redirect the next launch. Reclaim it (`sbx gc`) or remove that entry by hand",
            self.found()
        )
    }
}

impl std::error::Error for WrongKind {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// A component exchanged between two walks is refused on the second, and nothing is written
    /// through it.
    ///
    /// The case the module exists for, and the one that needs no race at all: in-cage code replaces
    /// a directory in the middle of a tree it holds read-write with a link to somewhere it owns, and
    /// the next launch walks the same chain. What the descriptor walk adds on top of this is the
    /// window *inside* one walk, between a component's check and the resolution that walks through
    /// it. That window is closed by construction rather than by this test: racing it against the
    /// previous implementation does not reach it, so there is no red to calibrate against and the
    /// property is asserted where it can be — the elsewhere stays untouched.
    #[test]
    fn a_component_exchanged_between_two_walks_is_refused_on_the_second() {
        let base = crate::testutil::TmpDir::new();
        let root = base.path().join("root");
        let elsewhere = base.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("witness"), b"untouched").unwrap();

        let leaf = ensure_under(&root, "a/b/c", 0o700).expect("the first walk builds the chain");
        assert!(leaf.is_dir(), "the first walk leaves a real tree");

        std::fs::remove_dir_all(root.join("a")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("a")).unwrap();

        let e = ensure_under(&root, "a/b/c", 0o700)
            .expect_err("a component that is now a link must be refused");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(
            e.to_string().contains("symlink"),
            "the refusal names what it found: {e}"
        );
        assert_eq!(
            std::fs::read_dir(&elsewhere).unwrap().count(),
            1,
            "nothing was created through the link"
        );
        assert_eq!(
            std::fs::read(elsewhere.join("witness")).unwrap(),
            b"untouched"
        );
    }

    /// `..` is not a symlink, so `O_NOFOLLOW` does not stop it: the walk refuses it by kind, and a
    /// name meant to climb out of the anchor makes nothing outside it. A `.` is skipped and reaches
    /// the same leaf as a name without it.
    #[test]
    fn a_name_that_would_climb_out_of_the_anchor_is_refused() {
        let tmp = TmpDir::new();
        let root = tmp.join("root");
        for rel in ["..", "../escaped", "a/../../escaped", "/escaped"] {
            let e = ensure_under(&root, rel, 0o700).expect_err(rel);
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{rel}: {e}");
        }
        assert!(
            !tmp.join("escaped").exists(),
            "the walk made a directory outside its anchor"
        );
        assert_eq!(
            ensure_under(&root, "./a/./b", 0o700).unwrap(),
            root.join("a/b")
        );
    }

    /// The case that needs no race: a link left behind for the next launch to walk into. Every
    /// component below the anchor is checked, because one missing check is the whole hole.
    #[test]
    fn a_symlink_at_any_component_is_refused_and_never_written_through() {
        for rel in ["a", "a/b", "a/b/c"] {
            let tmp = TmpDir::new();
            let root = tmp.join("root");
            let elsewhere = tmp.join("elsewhere");
            std::fs::create_dir_all(&elsewhere).unwrap();
            let planted = root.join(rel);
            std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();

            let err = ensure_under(&root, "a/b/c", 0o700)
                .err()
                .unwrap_or_else(|| panic!("a symlink at {rel} must be refused"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{rel}");
            assert!(err.to_string().contains("is a symlink"), "{err}");
            assert_eq!(
                std::fs::read_dir(&elsewhere).unwrap().count(),
                0,
                "{rel}: the walk went through the link"
            );
            assert_eq!(
                std::fs::read_link(&planted).unwrap(),
                elsewhere,
                "{rel}: the planted link must be reported, not replaced"
            );
        }
    }

    /// Two launches of the same project walk the same chain at once — the "second terminal" case
    /// `miseplugin::register` is tested for. A component absent a moment ago can be created by the
    /// other thread in between, so `AlreadyExists` has to be re-read rather than propagated, the
    /// way `create_dir_all` tolerates it. This caught a real regression when the walk first
    /// replaced `create_dir_all`.
    #[test]
    fn concurrent_walks_of_one_chain_all_succeed() {
        let tmp = TmpDir::new();
        let root = tmp.join("root");
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| s.spawn(|| ensure_under(&root, "a/b/c", 0o700)))
                .collect();
            for h in handles {
                let made = h.join().expect("no panic").expect("no error");
                assert_eq!(made, root.join("a/b/c"));
            }
        });
    }

    /// A file where a directory belongs is refused too, and says so differently — it is a mistake
    /// rather than an attack, and the message is what tells them apart.
    #[test]
    fn a_plain_file_in_the_way_is_refused_as_itself() {
        let tmp = TmpDir::new();
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a"), b"").unwrap();
        let err = ensure_under(&root, "a/b", 0o700).expect_err("a file is not a directory");
        assert!(err.to_string().contains("not a directory"), "{err}");
    }

    /// And the ordinary path is made, owner-only and idempotently — a guard that refused everything
    /// would satisfy the tests above while breaking every launch.
    #[test]
    fn a_missing_chain_is_created_owner_only_and_is_idempotent() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new();
        let root = tmp.join("root");

        let made = ensure_under(&root, "a/b/c", 0o700).unwrap();
        assert_eq!(made, root.join("a/b/c"));
        for dir in [root.clone(), root.join("a"), root.join("a/b"), made.clone()] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} is not owner-only", dir.display());
        }
        assert_eq!(ensure_under(&root, "a/b/c", 0o700).unwrap(), made);
        // An empty `rel` is the anchor itself, which is a legitimate ask.
        assert_eq!(ensure_under(&root, "", 0o700).unwrap(), root);
    }

    /// A directory opened by its name under a held one is refused by the path the user finds it at
    /// when something else stands at that name: a link, never followed, or a plain file. A caller
    /// that has just made the directory meets this when another process replaced it in between.
    #[test]
    fn an_entry_that_is_not_a_directory_is_refused_by_its_path() {
        let tmp = TmpDir::new();
        let parent = tmp.join("parent");
        let elsewhere = tmp.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(parent.join("dir")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, parent.join("link")).unwrap();
        std::fs::write(parent.join("file"), b"").unwrap();
        let held = hold_under(&parent, "", 0o700).unwrap();
        // The descriptor's path, as the kernel resolves it: the test's directory may sit behind a
        // link.
        let shown = std::fs::canonicalize(&parent).unwrap();

        open_entry_dir(&held, OsStr::new("dir")).expect("a directory opens");
        for (name, found) in [("link", "is a symlink"), ("file", "is not a directory")] {
            let err = open_entry_dir(&held, OsStr::new(name)).expect_err(name);
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}: {err}");
            let path = shown.join(name);
            assert!(
                err.to_string()
                    .contains(&format!("`{}` {found}", path.display())),
                "{name}: the refusal does not say `{}` {found}: {err}",
                path.display()
            );
        }
        assert!(
            open_entry_dir(&held, OsStr::new("dir/..")).is_err(),
            "a name that is not one component is opened"
        );
    }

    /// A bind's source is held whether it is a file or a directory, and the descriptor is the
    /// object at the path. A link anywhere on the path is refused, at the leaf as well as above it,
    /// where a lookup by path follows it: a parent replaced with a link to a sibling after the path
    /// was canonicalised reaches the sibling's content by name, and nothing by this walk.
    #[test]
    fn a_held_entry_is_the_object_at_the_path_and_never_through_a_link() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let tmp = TmpDir::new();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (proj, sibling) = (base.join("proj"), base.join("sibling"));
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(proj.join("sub/file"), b"declared").unwrap();
        std::fs::write(sibling.join("file"), b"swapped in").unwrap();
        let rel = |p: &Path| p.strip_prefix("/").unwrap().to_path_buf();
        let identity = |fd: &OwnedFd| {
            let path = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
            let meta = std::fs::metadata(path).unwrap();
            (meta.dev(), meta.ino())
        };
        let on_disk = |p: &Path| {
            let meta = std::fs::metadata(p).unwrap();
            (meta.dev(), meta.ino())
        };

        for leaf in [proj.join("sub/file"), proj.join("sub")] {
            let held =
                hold_entry_beneath(Path::new("/"), &rel(&leaf)).expect("a real path is held");
            assert_eq!(identity(&held), on_disk(&leaf), "{}", leaf.display());
        }

        std::os::unix::fs::symlink(proj.join("sub/file"), base.join("link")).unwrap();
        let err = hold_entry_beneath(Path::new("/"), &rel(&base.join("link")))
            .expect_err("a link at the leaf is refused");
        assert!(err.to_string().contains("symlink"), "{err}");

        // The swap the held source is for: the path was canonicalised, then a parent was replaced.
        let declared = proj.join("sub/file");
        std::fs::rename(proj.join("sub"), base.join("moved")).unwrap();
        std::os::unix::fs::symlink(&sibling, proj.join("sub")).unwrap();
        assert_eq!(
            std::fs::read(&declared).unwrap(),
            b"swapped in",
            "by name, the declared path now reaches the sibling"
        );
        let err = hold_entry_beneath(Path::new("/"), &rel(&declared))
            .expect_err("a parent replaced with a link is refused");
        assert_eq!(
            err.to_string(),
            format!("`{}` is a symlink", proj.join("sub").display()),
            "the refused component is named alone, without the remedy for sbx's own trees"
        );
    }

    /// Nothing at the name is reported by the path the user would look at, as `NotFound`. A caller
    /// that has just made the directory meets this when another process removed it in between.
    #[test]
    fn an_entry_that_is_not_there_is_named_by_its_path() {
        let tmp = TmpDir::new();
        let parent = tmp.join("parent");
        std::fs::create_dir_all(&parent).unwrap();
        let held = hold_under(&parent, "", 0o700).unwrap();
        let path = std::fs::canonicalize(&parent).unwrap().join("gone");

        let err = open_entry_dir(&held, OsStr::new("gone")).expect_err("nothing to open");
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(
            err.to_string()
                .contains(&format!("`{}` does not exist", path.display())),
            "the error does not name `{}`: {err}",
            path.display()
        );
    }

    /// Every path a refusal here names is written out: the names below an anchor are the cage's to
    /// choose, and an anchor can sit under sbx's data directory or at a path a config names, so a
    /// line break in any of them must not start a line that reads as sbx's own. One row per path a
    /// refusal interpolates, each reached through the function that builds it; the refusal of a
    /// component that is not a directory has a row for each of its two forms.
    #[test]
    fn the_paths_a_refusal_names_are_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let base = TmpDir::new();
        let plain = base.join("plain");
        let forged = base.join(&format!("o\n{FORGED}"));
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::create_dir_all(&forged).unwrap();
        std::fs::write(plain.join(format!("file\n{FORGED}")), b"").unwrap();
        std::os::unix::fs::symlink(&plain, forged.join("link")).unwrap();
        let held = hold_under(&plain, "", 0o700).unwrap();

        let rows = [
            (
                "a link held as a bind's source",
                hold_entry_beneath(base.path(), Path::new(&format!("o\n{FORGED}/link"))).map(drop),
                "is a symlink",
            ),
            (
                "a name that is more than one component",
                entry(&held, OsStr::new(&format!("a/\n{FORGED}"))).map(drop),
                "is not a single name inside a directory",
            ),
            (
                "an entry that is not there",
                open_entry_dir(&held, OsStr::new(&format!("gone\n{FORGED}"))).map(drop),
                "does not exist",
            ),
            (
                "a relative path that climbs out",
                open_beneath(&plain, Path::new(&format!("../o\n{FORGED}"))).map(drop),
                "does not stay below",
            ),
            (
                "an anchor a relative path climbs out of",
                open_beneath(&forged, Path::new("..")).map(drop),
                "does not stay below",
            ),
            (
                "an entry that is not a directory",
                open_entry_dir(&held, OsStr::new(&format!("file\n{FORGED}"))).map(drop),
                "is not a directory — this tree is writable by the cage",
            ),
            (
                "a bind source below a file",
                hold_entry_beneath(&plain, Path::new(&format!("file\n{FORGED}/x"))).map(drop),
                "is not a directory",
            ),
        ];
        let failed: Vec<_> = rows
            .iter()
            .filter_map(|(label, result, phrase)| {
                let message = match result {
                    Ok(()) => "no refusal".to_string(),
                    Err(e) => e.to_string(),
                };
                (!message.contains(phrase) || message.lines().any(|line| line.starts_with(FORGED)))
                    .then_some((label, message))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

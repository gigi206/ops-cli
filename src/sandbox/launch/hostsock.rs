//! The sockets of this machine a cage finds in its project or in a bind.
//!
//! A socket is a file that whatever listens on it answers. A bind shows it like any other file, and
//! a read-only one does not close it: a read-only mount refuses a write to the file system, and
//! `connect()` is none. What answers runs outside the cage, as whoever started it, so a folder bound
//! for the files in it can hand over a service that starts containers or runs commands.
//!
//! They are read from the kernel's table of sockets rather than looked for in the trees the cage is
//! shown, which can be of any size. That table is of this network namespace and of this moment: a
//! socket another namespace bound, or one bound after the launch, is not told. It gives the path the
//! socket was bound by, and one that is relative says where the socket is only with the directory of
//! the process that holds it ([`placed`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use crate::sandbox::caller::{processes, socket_inodes};

/// How many sockets the warning names before it counts the others.
const NAMED: usize = 3;

/// The flag the table gives a socket that takes connections (`__SO_ACCEPTCON`).
const LISTENS: u64 = 1 << 16;

/// The sockets the cage can reach, by where it finds them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Reached {
    /// In the project, which `[fs] deny` closes a path of.
    project: Vec<PathBuf>,
    /// Under a bind.
    binds: Vec<PathBuf>,
}

/// The sockets of this machine the user can connect to that lie in `project` or below one of
/// `binds`, all of them canonical. A bind of a socket itself is one the config names, and is not
/// told. `closed` says which of them the launch does not speak of, such as a path a mask covers.
pub(super) fn reached(
    project: Option<&Path>,
    binds: &[&Path],
    closed: impl Fn(&Path) -> bool,
) -> Reached {
    let table = std::fs::read("/proc/self/net/unix").unwrap_or_default();
    let mut found = Reached::default();
    let (absolute, relative): (Vec<_>, Vec<_>) = table
        .split(|b| *b == b'\n')
        .filter_map(takes_messages)
        .partition(|(_, path)| path.is_absolute());
    let paths: BTreeSet<PathBuf> = absolute
        .into_iter()
        .map(|(_, path)| path.to_path_buf())
        .chain(placed(&relative.into_iter().collect()))
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .collect();
    for path in paths {
        let of_project = project.is_some_and(|project| path.starts_with(project));
        let under = |bind: &&Path| path != **bind && path.starts_with(bind);
        if !(of_project || binds.iter().any(under)) || closed(&path) || !connects(&path) {
            continue;
        }
        match of_project {
            true => found.project.push(path),
            false => found.binds.push(path),
        }
    }
    found
}

/// Where the sockets of `relative` are, which gives by inode the relative path each was bound by.
///
/// That path was read from the directory the process was in when it bound the socket, which nothing
/// records. It is read here from the one each process that holds the socket is in now, so a socket
/// whose process has moved since is not found, nor is one held by a process whose descriptors the
/// user may not read.
fn placed(relative: &BTreeMap<u64, &Path>) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if relative.is_empty() {
        return found;
    }
    for pid in processes() {
        let mut held = socket_inodes(pid);
        held.retain(|inode| relative.contains_key(inode));
        if held.is_empty() {
            continue;
        }
        if let Ok(directory) = std::fs::read_link(format!("/proc/{pid}/cwd")) {
            found.extend(held.iter().map(|inode| directory.join(relative[inode])));
        }
    }
    found
}

/// The inode and the path a line of the table gives, for a socket something can be sent to from
/// outside: one that listens, or one of datagrams. An accepted connection carries the path of the
/// socket it came by.
///
/// An abstract socket is no file a mount could show. The table writes its name after an `@`, as it
/// writes a relative path that begins with one, which is taken for such a name.
fn takes_messages(line: &[u8]) -> Option<(u64, &Path)> {
    // `Num RefCount Protocol Flags Type St Inode Path`, the path taken to the end of the line.
    let mut fields: [&[u8]; 7] = [b""; 7];
    let mut rest = line;
    for field in &mut fields {
        rest = rest.trim_ascii_start();
        let end = rest.iter().position(u8::is_ascii_whitespace)?;
        (*field, rest) = rest.split_at(end);
    }
    let path = rest.strip_prefix(b" ")?;
    let number =
        |field: &[u8], radix| u64::from_str_radix(std::str::from_utf8(field).ok()?, radix).ok();
    let (flags, kind) = (number(fields[3], 16)?, number(fields[4], 16)?);
    let takes = flags & LISTENS != 0 || kind == libc::SOCK_DGRAM as u64;
    let named = takes && !path.starts_with(b"@");
    named.then_some((number(fields[6], 10)?, Path::new(OsStr::from_bytes(path))))
}

/// Whether `path` is a socket the user may connect to, which takes the right to write it.
fn connects(path: &Path) -> bool {
    let socket = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket());
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a NUL-terminated path the call only reads.
    socket && unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0
}

impl Reached {
    /// Say what the launch says of them, once a command: an upgrade prepares a cage for each app
    /// and each batch in one project, and the same sockets make the same sentence every time.
    pub(super) fn tell(&self) {
        if let Some(warning) = self.warning() {
            crate::sandbox::resolver::warn_once(&warning);
        }
    }

    /// What the launch says of them, `None` when there are none.
    pub(super) fn warning(&self) -> Option<String> {
        let all: Vec<&PathBuf> = self.project.iter().chain(&self.binds).collect();
        let more = match all.len().saturating_sub(NAMED) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let named = |path: &&PathBuf| format!("`{}`", crate::diag::visible_path(path));
        let named: Vec<String> = all.iter().take(NAMED).map(named).collect();
        let what = match all.as_slice() {
            [] => return None,
            [_] => "a socket of this machine",
            _ => "sockets of this machine",
        };
        let project = (!self.project.is_empty())
            .then_some("name it in `[fs] deny` to close one that is in the project");
        let binds = (!self.binds.is_empty())
            .then_some("bind a folder that does not hold it, since `ro` does not close one");
        let remedy: Vec<&str> = project.into_iter().chain(binds).collect();
        Some(format!(
            "the cage can reach {what}: {}{more}. What listens there runs outside the cage and \
             answers it as it answers you — {}",
            named.join(", "),
            remedy.join(", and ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::os::unix::process::CommandExt as _;

    /// Told: a socket that listens and one of datagrams, in the project or below a bind, by the path
    /// they are at whatever link they were bound through. Not told: a socket bound as such, one a
    /// mask closes, one the user may not write, one no mount shows, one nothing listens on any more,
    /// and a socket with no path. A connection taken by one is not a second socket.
    #[test]
    fn a_socket_the_cage_is_shown_is_told_and_no_other() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        for dir in ["p", "b", "elsewhere"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        std::os::unix::fs::symlink(root.join("b"), root.join("link")).unwrap();
        let listens = |path: &str| UnixListener::bind(root.join(path)).unwrap();
        let _held = [
            "p/dev.sock",
            "p/masked.sock",
            "link/engine.sock",
            "one.sock",
            "elsewhere/a.sock",
        ]
        .map(listens);
        let _datagrams = UnixDatagram::bind(root.join("b/notify")).unwrap();
        crate::testutil::leave_stale_socket(&root.join("b/left.sock"));
        let _taken = UnixStream::connect(root.join("b/engine.sock")).unwrap();
        let _shut = listens("b/shut.sock");
        let shut = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(root.join("b/shut.sock"), shut).unwrap();
        // SAFETY: `geteuid` reads this process's credentials and cannot fail.
        let any = unsafe { libc::geteuid() } == 0;

        let (project, bound, one) = (root.join("p"), root.join("b"), root.join("one.sock"));
        let masked = root.join("p/masked.sock");
        let found = reached(Some(&project), &[&bound, &one], |path| path == masked);
        let shut = any.then(|| root.join("b/shut.sock"));
        let binds = [root.join("b/engine.sock"), root.join("b/notify")];
        let expected = Reached {
            project: vec![root.join("p/dev.sock")],
            binds: binds.into_iter().chain(shut).collect(),
        };
        assert_eq!(found, expected);
        assert_eq!(reached(None, &[&one], |_| false), Reached::default());
    }

    /// A process of its own, killed with the value, that holds a socket it bound to `name` from the
    /// directory `from`, and is in `now`.
    struct Holder(std::process::Child);

    impl Holder {
        fn new(from: &Path, name: &'static str, now: &Path) -> Self {
            let dir = |path: &Path| CString::new(path.as_os_str().as_bytes()).unwrap();
            let (from, now) = (dir(from), dir(now));
            let enter = |dir: &CString| {
                // SAFETY: a NUL-terminated path the call only reads.
                match unsafe { libc::chdir(dir.as_ptr()) } {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            };
            let mut sleep = std::process::Command::new("sleep");
            sleep.arg("120");
            // SAFETY: the closure makes system calls and allocates nothing. The copy `dup` makes is
            // the descriptor the program keeps, since it is not closed by the `exec`.
            unsafe {
                sleep.pre_exec(move || {
                    enter(&from)?;
                    let socket = UnixListener::bind(name)?;
                    if libc::dup(socket.as_raw_fd()) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    enter(&now)
                });
            }
            Self(sleep.spawn().expect("a process that holds a socket"))
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A socket bound by a relative path is told by the path it is at, found from the directory of
    /// the process that holds it, which is not the one this process is in. Not told: one that lies
    /// elsewhere, though the project has a socket of that name nothing listens on, one whose process
    /// has left the directory it bound it from, and one the table writes as an abstract name.
    #[test]
    fn a_socket_bound_by_a_relative_path_is_told_by_where_it_is() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        for dir in ["p", "p/sub", "b", "elsewhere"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        let at = |dir: &str| root.join(dir);
        let holds = |from: &str, name| Holder::new(&at(from), name, &at(from));
        let _held = [
            holds("p", "dev.sock"),
            holds("p", "sub/deep.sock"),
            holds("p/sub", "../up.sock"),
            holds("elsewhere", "../b/engine.sock"),
            holds("elsewhere", "same.sock"),
            holds("p", "@named.sock"),
            Holder::new(&at("p"), "left.sock", &at("elsewhere")),
        ];
        crate::testutil::leave_stale_socket(&at("p").join("same.sock"));

        let expected = Reached {
            project: ["dev.sock", "sub/deep.sock", "up.sock"]
                .map(|name| at("p").join(name))
                .into(),
            binds: vec![at("b").join("engine.sock")],
        };
        assert_eq!(reached(Some(&at("p")), &[&at("b")], |_| false), expected);
    }

    /// The cages one command prepares tell the same sockets once, and one that reaches another
    /// socket tells its own. In a process of its own, for what it writes.
    #[test]
    fn the_cages_of_one_command_tell_the_same_sockets_once() {
        let ran = crate::testutil::run_alone(concat!(module_path!(), "::three_cages_tell"));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        for socket in ["`/p/dev.sock`", "`/b/engine.sock`"] {
            assert_eq!(ran.stderr.matches(socket).count(), 1, "{}", ran.stderr);
        }
    }

    #[test]
    #[ignore = "run alone by the_cages_of_one_command_tell_the_same_sockets_once"]
    fn three_cages_tell() {
        crate::testutil::when_run_alone(|_| {
            let project = || vec![PathBuf::from("/p/dev.sock")];
            for binds in [vec![], vec![], vec![PathBuf::from("/b/engine.sock")]] {
                let project = if binds.is_empty() { project() } else { vec![] };
                Reached { project, binds }.tell();
            }
            Ok(())
        });
    }

    /// The warning names the first of them, counts the rest, and offers what closes each kind.
    #[test]
    fn the_warning_names_the_first_and_counts_the_others() {
        let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        let told = |project: &[&str], binds: &[&str]| {
            let (project, binds) = (paths(project), paths(binds));
            Reached { project, binds }.warning()
        };
        assert_eq!(told(&[], &[]), None);
        let one = told(&[], &["/run/engine.sock"]).unwrap();
        assert!(
            one.contains("a socket of this machine: `/run/engine.sock`. "),
            "{one}"
        );
        assert!(
            one.contains("`ro` does not close") && !one.contains("[fs]"),
            "{one}"
        );
        let many = told(&["/p/1", "/p/2\n"], &["/b/3", "/b/4", "/b/5"]).unwrap();
        assert!(
            many.contains("`/p/1`, `/p/2\\x0a`, `/b/3` and 2 more. "),
            "{many}"
        );
        assert!(
            many.contains("`ro` does not close") && many.contains("[fs] deny"),
            "{many}"
        );
    }
}

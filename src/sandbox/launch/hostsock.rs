//! The sockets of this machine a cage finds in its project or in a bind.
//!
//! A socket is a file that whatever listens on it answers. A bind shows it like any other file, and
//! a read-only one does not close it: a read-only mount refuses a write to the file system, and
//! `connect()` is none. What answers runs outside the cage, as whoever started it, so a folder bound
//! for the files in it can hand over a service that starts containers or runs commands.
//!
//! They are read from the kernel's table of sockets rather than looked for in the trees the cage is
//! shown, which can be of any size. That table is of this network namespace and of this moment: a
//! socket another namespace bound, or one bound after the launch, is not told.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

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
    let paths: BTreeSet<PathBuf> = table
        .split(|b| *b == b'\n')
        .filter_map(takes_messages)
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

/// The path a line of the table names, for a socket something can be sent to from outside: one that
/// listens, or one of datagrams. An accepted connection carries the path of the socket it came by,
/// and one bound to no absolute path has none a mount could show.
fn takes_messages(line: &[u8]) -> Option<&Path> {
    // `Num RefCount Protocol Flags Type St Inode Path`, the path taken to the end of the line.
    let mut fields: [&[u8]; 7] = [b""; 7];
    let mut rest = line;
    for field in &mut fields {
        rest = rest.trim_ascii_start();
        let end = rest.iter().position(u8::is_ascii_whitespace)?;
        (*field, rest) = rest.split_at(end);
    }
    let path = rest.strip_prefix(b" ")?;
    let number = |field: &[u8]| u64::from_str_radix(std::str::from_utf8(field).ok()?, 16).ok();
    let (flags, kind) = (number(fields[3])?, number(fields[4])?);
    let takes = flags & LISTENS != 0 || kind == libc::SOCK_DGRAM as u64;
    (takes && path.starts_with(b"/")).then(|| Path::new(OsStr::from_bytes(path)))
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
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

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
        drop(listens("b/left.sock"));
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

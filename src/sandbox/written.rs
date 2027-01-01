//! The trees of this machine a cage writes, and a socket of the host connected to without letting a
//! cage choose which.
//!
//! sbx connects to a socket by its path, from outside every cage, with everything the user may
//! reach. Where a cage writes a name of that path, it can put a link there and have sbx speak to
//! any other socket of the user's, one the cage is shown nothing of. So the part of a path that
//! lies in such a tree is taken as it is spelled: no link in it is followed.
//!
//! A socket of the cage's own at the path is not told from the host's. What is sent to it must be
//! what the cage may know: a broker with a credential does not stand in front of one at all
//! ([`WrittenTrees::met_by`]).

use crate::pathfind::CageWritten;
use crate::trust::ResolutionStop;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The trees a cage writes, as far as a launch can tell: what it binds read-write, sbx's own data
/// directory, which holds the homes and the stores of every cage, and the projects sbx was launched
/// in. A directory another project's own configuration binds read-write is not among them: this
/// launch does not read it.
#[derive(Clone)]
pub(crate) struct WrittenTrees {
    mounted: Vec<PathBuf>,
    projects: CageWritten,
}

impl WrittenTrees {
    /// The read-write ones of `binds`, sbx's data directory `own`, and `projects`.
    pub(crate) fn new(binds: &[crate::config::Bind], own: &Path, projects: CageWritten) -> Self {
        // Where each leads, which is what a path is compared by once its links are followed.
        let mounted = binds
            .iter()
            .filter(|bind| bind.writable)
            .map(|bind| bind.path.as_path())
            .chain([own])
            .map(crate::trust::canonicalize_existing_prefix)
            .collect();
        WrittenTrees { mounted, projects }
    }

    /// The tree `at` lies in. The root of a tree is in none: a cage cannot move its own mount.
    fn over<'a>(&self, at: &'a Path) -> Option<&'a Path> {
        at.ancestors()
            .skip(1)
            .find(|above| self.mounted.iter().any(|m| m == above) || self.projects.holds(above))
    }

    /// The tree that the host socket at `path` lies in, or is reached through. `None` when no tree
    /// holds it.
    ///
    /// A cage that writes one name of the way decides where all of it leads, by a socket of its own
    /// or by a link, so any name inside the tree answers, a plain directory included: none of them
    /// is a mountpoint the kernel would refuse to move. Nothing narrower, a mask or a read-only bind
    /// in the tree, is taken for an answer: it belongs to one launch, while sbx opens the path again
    /// at each connection, and the cage of another session need not have it. A socket that is itself
    /// the bind stays where it is.
    pub(crate) fn met_by(&self, path: &Path) -> Option<PathBuf> {
        match crate::trust::resolution_stop(path, |at, _| self.over(at).is_some())? {
            ResolutionStop::At(at) => self.over(&at).map(Path::to_path_buf),
            ResolutionStop::TooManyLinks(at) => Some(at),
        }
    }

    /// Where the absolute `path` leads, or an error naming the first link of it that a cage could
    /// have put there. A link outside the trees is the user's, and is followed.
    pub(crate) fn unlinked(&self, path: &Path) -> io::Result<PathBuf> {
        crate::trust::resolution_walk(path, |at, link| link && self.over(at).is_some()).map_err(
            |stop| match stop {
                ResolutionStop::At(link) => io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "`{}` is a symlink where a cage writes",
                        crate::diag::visible_path(&link)
                    ),
                ),
                ResolutionStop::TooManyLinks(_) => io::Error::from_raw_os_error(libc::ELOOP),
            },
        )
    }

    /// Connect to the socket at the absolute `path`, waiting at most `budget`
    /// ([`super::broker::connect_unix_within`]).
    ///
    /// Where a cage writes any of the path, no link a cage could have put there is followed
    /// ([`Self::unlinked`]), nor one put there since ([`connect_unlinked`]).
    pub(crate) fn connect(&self, path: &Path, budget: Duration) -> io::Result<UnixStream> {
        if self.met_by(path).is_none() {
            return super::broker::connect_unix_within(path, budget);
        }
        connect_unlinked(&self.unlinked(path)?, budget)
    }
}

/// A socket of the host at an absolute path, reached by it again at each connection.
#[derive(Clone)]
pub(crate) struct HostSocket {
    pub(crate) path: PathBuf,
    /// Where a cage could have put a link on the way to it.
    pub(crate) trees: WrittenTrees,
}

impl HostSocket {
    /// Connect to it, waiting at most `budget` ([`WrittenTrees::connect`]).
    pub(crate) fn connect(&self, budget: Duration) -> io::Result<UnixStream> {
        self.trees.connect(&self.path, budget)
    }
}

#[cfg(test)]
impl WrittenTrees {
    /// No tree a cage writes, but a data directory that is not there.
    pub(crate) fn none() -> Self {
        WrittenTrees::new(&[], Path::new("/nonexistent/sbx"), CageWritten::default())
    }
}

/// Connect to the socket at `end`, an absolute path with no link in it when it was looked at.
///
/// The socket is held first, by a walk that refuses a link at every name
/// ([`super::cagedir::hold_entry_beneath`]), and connected to through its descriptor: a link put on
/// the way since that look is refused, and one put there afterwards moves nothing.
fn connect_unlinked(end: &Path, budget: Duration) -> io::Result<UnixStream> {
    let root = Path::new("/");
    let below = end.strip_prefix(root).unwrap_or(end);
    let held = super::cagedir::hold_entry_beneath(root, below)?;
    let through = format!("/proc/self/fd/{}", held.as_raw_fd());
    super::broker::connect_unix_within(Path::new(&through), budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::io::Read as _;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    /// The directories both tests walk, under `dir`: a project, one launched before, a read-write
    /// bind with a read-only one in it, a read-only bind, sbx's data directory, and one no cage
    /// writes.
    fn trees(dir: &Path) -> WrittenTrees {
        let at = |rel: &str| dir.join(rel);
        for made in [
            "project/run",
            "earlier/run",
            "shared/deep/held",
            "shown/run",
            "own/home",
            "store/run",
            "out/run",
        ] {
            std::fs::create_dir_all(at(made)).unwrap();
        }
        symlink(at("out/run"), at("project/link")).unwrap();
        symlink(at("project/run"), at("out/into")).unwrap();
        symlink(at("own"), at("named")).unwrap();
        symlink(at("store"), at("alias")).unwrap();
        symlink(at("out/round"), at("out/round")).unwrap();
        let bind = |rel: &str, writable| crate::config::Bind {
            path: at(rel),
            writable,
        };
        let binds = [
            bind("shared", true),
            bind("shared/deep/held", false),
            bind("shown", false),
            bind("out/one.sock", true),
            bind("alias", true),
            bind("project", true),
        ];
        WrittenTrees::new(&binds, &at("named"), CageWritten::project(&at("earlier")))
    }

    /// A host socket is answered for by where it is: any name of the way to it that a cage writes
    /// lets that cage put another socket there, in this launch or in another.
    #[test]
    fn a_socket_a_cage_could_replace_is_told_from_one_it_could_not() {
        let dir = TmpDir::new();
        let at = |rel: &str| dir.path().join(rel);
        let trees = trees(dir.path());
        let mut failed = Vec::new();
        for (socket, tree) in [
            ("project/pg.sock", Some("project")),
            ("project/run/pg.sock", Some("project")),
            ("project/link/pg.sock", Some("project")),
            ("out/into/pg.sock", Some("project")),
            ("shared/deep/pg.sock", Some("shared")),
            ("shared/deep/held/pg.sock", Some("shared")),
            ("earlier/run/pg.sock", Some("earlier")),
            ("own/home/pg.sock", Some("own")),
            // Bound by a link that leads there.
            ("store/run/pg.sock", Some("store")),
            ("alias/run/pg.sock", Some("store")),
            ("shown/run/pg.sock", None),
            ("out/run/pg.sock", None),
            ("out/one.sock", None),
            // It leads nowhere, which is no answer to where it leads.
            ("out/round", Some("out/round")),
            // Beside a tree, under a name that only begins with its own.
            ("project-run.sock", None),
        ] {
            let found = trees.met_by(&at(socket));
            if found != tree.map(at) {
                failed.push(format!("{socket}: {found:?}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A link a cage could have put on the way to a socket is not followed, wherever it leads, and
    /// the socket behind it hears nothing. One of the user's own is, into a tree or beside it.
    #[test]
    fn a_connection_follows_no_link_a_cage_could_have_put_there() {
        let dir = TmpDir::new();
        let at = |rel: &str| dir.path().join(rel);
        let trees = trees(dir.path());
        let sockets = [
            "project/run/pg.sock",
            "out/run/pg.sock",
            "shared/deep/pg.sock",
        ];
        let listeners = sockets.map(|rel| {
            let listener = UnixListener::bind(at(rel)).unwrap();
            listener.set_nonblocking(true).unwrap();
            (rel, listener)
        });
        symlink(at("out/run/pg.sock"), at("project/leaf.sock")).unwrap();
        symlink("run/pg.sock", at("project/near.sock")).unwrap();
        symlink(at("out/run"), at("store/away")).unwrap();
        symlink(at("out/run"), at("shared/deep/away")).unwrap();
        symlink(at("out/run"), at("out/beside")).unwrap();

        let mut failed = Vec::new();
        for (path, reached) in [
            ("project/run/pg.sock", Some("project/run/pg.sock")),
            ("shared/deep/pg.sock", Some("shared/deep/pg.sock")),
            ("out/into/pg.sock", Some("project/run/pg.sock")),
            ("out/run/pg.sock", Some("out/run/pg.sock")),
            ("out/beside/pg.sock", Some("out/run/pg.sock")),
            ("project/link/pg.sock", None),
            ("project/leaf.sock", None),
            ("project/near.sock", None),
            ("shared/deep/away/pg.sock", None),
            ("store/away/pg.sock", None),
        ] {
            let tried = trees.connect(&at(path), Duration::from_secs(5));
            let heard: Vec<_> = listeners
                .iter()
                .filter(|(_, listener)| listener.accept().is_ok())
                .map(|(rel, _)| *rel)
                .collect();
            let refused = matches!(&tried, Err(e) if e.to_string().contains("is a symlink where"));
            if heard != Vec::from_iter(reached) || tried.is_ok() == refused {
                failed.push(format!("{path}: {heard:?}, {tried:?}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");

        // One that came up once the path had been looked at, above the socket or in its place.
        for path in ["project/link/pg.sock", "project/leaf.sock"] {
            let tried = connect_unlinked(&at(path), Duration::from_secs(5));
            assert!(tried.is_err(), "{path}: {tried:?}");
        }
        assert!(listeners.iter().all(|(_, l)| l.accept().is_err()));

        // More links than the kernel follows lead nowhere, for sbx as for the kernel.
        let round = trees.connect(&at("out/round"), Duration::from_secs(5));
        let why = round.expect_err("it leads to itself").raw_os_error();
        assert_eq!(why, Some(libc::ELOOP));
    }

    /// A socket in a tree is connected to through the descriptor it is held by, whatever its path
    /// has become since: one longer than a socket address holds is reached all the same. What is
    /// written at the other end comes back by it.
    #[test]
    fn a_socket_held_in_a_tree_is_spoken_to() {
        let dir = TmpDir::new();
        let trees = trees(dir.path());
        let deep = dir.path().join("project").join("d".repeat(120));
        std::fs::create_dir(&deep).unwrap();
        let held = std::fs::File::open(&deep).unwrap();
        let short = format!("/proc/self/fd/{}/pg.sock", held.as_raw_fd());
        let listener = UnixListener::bind(short).unwrap();
        let path = deep.join("pg.sock");
        let mut ours = trees
            .connect(&path, Duration::from_secs(5))
            .expect("connect");
        let (mut theirs, _) = listener.accept().unwrap();
        io::Write::write_all(&mut theirs, b"hi").unwrap();
        drop(theirs);
        let mut got = Vec::new();
        ours.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"hi");
    }
}

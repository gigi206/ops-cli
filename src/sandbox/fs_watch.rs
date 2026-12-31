//! In-supervisor filesystem-write observer — the host-side half of filesystem observation.
//!
//! When observation is on, the launch is forced onto a supervised path (a parent that outlives the
//! cage), and this module watches the cage's **project tree** from there with inotify. The project is
//! bound into the cage read-write at its own host path, so a write the agent makes lands on the same
//! host inode the supervisor watches — the change is visible across the mount-namespace boundary with
//! no privilege and no cage cooperation. Each observed change is pushed into the fs ring, read
//! out-of-band by `sbx fs logs` over a per-session control socket.
//!
//! Scope and blind spots (documented, not silent):
//! - Only the **project tree** is watched. The per-project store (`/nix`) and the app home are
//!   host-backed too but are excluded as provisioning/state noise; `/tmp` is a cage-private tmpfs, so
//!   it is structurally invisible to the host and cannot be watched at all.
//! - Build/VCS/vendor trees (`.git`, `node_modules`, `target`, `.venv` — see [`IGNORED_COMPONENTS`])
//!   are filtered out: the filesystem analogue of the exec feed's process-plumbing filter, and what
//!   keeps a real project's synchronous initial walk fast.
//! - inotify reports a completed **write-and-close** (`IN_CLOSE_WRITE`), not each in-progress write, so
//!   a file still being written is shown only once it is closed.
//! - inotify is not recursive: a watch is added per directory, and for a directory created after start
//!   the watch is added on its `IN_CREATE`. A file created in that directory *before* the watch lands
//!   is caught by rescanning the new directory's contents (emitting synthetic creates); a race a plain
//!   `IN_CREATE`-then-`add_watch` would miss. A watch-descriptor exhaustion or a kernel queue overflow
//!   is surfaced with a one-time warning rather than hidden, and so is a directory that cannot be
//!   watched at all (inotify needs read access, which the directory's owner can take away). Each such
//!   warning is kept in the feed too ([`super::lens::Gap`]), where a reader who did not see the
//!   launch finds it.
//! - The filtered trees are an **exploitable blind spot**, not just noise: since the cage runs an
//!   untrusted agent, anything it writes under `./.git`, `./node_modules`, `./target`, or `./.venv`
//!   is not reported at all. This is a deliberate cost/coverage trade for v1 (those trees would flood
//!   the feed and slow the launch); a configurable ignore-set is the follow-on. It is not a boundary —
//!   the cage is — only an observation gap.
//! - The watch stops [`DEPTH_MAX`] directories below the root, and at a path longer than
//!   [`PATH_LEN_MAX`], which is surfaced with a one-time warning: what is written below is not
//!   reported, and the depth is the agent's to choose.
//! - A **directory moved after start** is followed to its new path where that is watched, and what
//!   it holds is reported there as created. One moved into a filtered tree or out of the project is
//!   let go of, with the directories below it. Moved again before the observer has read the first
//!   move, it is let go of in between, and a write made in it then shows only in that listing.
//! - The **project's own directory moved** on the host while the session runs stays watched, but a
//!   directory made or moved in it since is not, which is surfaced with a one-time warning: each is
//!   reached from the path the project had at launch.
//! - The watch is on the **project tree on disk**, not on the cage: it reports every writer to that
//!   tree, so if two sessions run on one project each also sees the other's writes. For the intended
//!   single-agent case this is exactly "what the agent wrote".

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::fs_control::{FsKind, FsRing};

/// Directory names whose churn is pure noise for "what did the agent write" and whose trees are large
/// enough to matter — the filesystem analogue of the exec feed's process-plumbing filter
/// (`bwrap`/`systemd-run`/`socat`). A directory with one of these names is neither watched nor
/// reported, which serves two ends at once: it keeps the feed to the source writes a user cares about,
/// and — because the initial watch install is synchronous and recursive — it keeps a real project's
/// launch fast by not walking a build/vendor tree with tens of thousands of directories.
///
/// - `.git` — a single `git commit`/`checkout` writes hundreds of internal objects/refs/locks, and
///   the exec feed already shows the `git` command itself.
/// - `node_modules`, `target`, `.venv` — dependency and build-output trees: huge, machine-managed, and
///   not the agent's authored work.
///
/// The trade is a real blind spot, named honestly: the agent is untrusted, so anything it writes under
/// one of these trees is not observed. That is acceptable for a cheap observe lens (the cage, not this
/// feed, is the boundary), and a surgical, configurable ignore set is the natural follow-on; this fixed
/// set covers the common heavy cases.
///
/// Reachable crate-wide so `docs_coverage` can assert the guide names every entry: a tree that stops
/// being watched without its page saying so turns a written blind spot back into a silent one.
pub(crate) const IGNORED_COMPONENTS: &[&str] = &[".git", "node_modules", "target", ".venv"];

/// How many directories below the project's root the watch goes. Each directory is reached from the
/// root again, a component at a time ([`Watcher::add_tree`]), so what one costs grows with its
/// depth, and the depth is the cage's to choose: without a bound a chain of directories costs the
/// square of its length, in the launch as in the watch thread.
const DEPTH_MAX: usize = 128;

/// The longest project-relative path of a directory the watch keeps, in bytes: the length past
/// which the kernel takes no path whole. The watch map holds one path per directory.
const PATH_LEN_MAX: usize = libc::PATH_MAX as usize;

/// Whether the project-relative directory `rel` lies past what the watch covers ([`DEPTH_MAX`],
/// [`PATH_LEN_MAX`]).
fn too_deep(rel: &Path) -> bool {
    rel.as_os_str().len() > PATH_LEN_MAX || rel.components().count() > DEPTH_MAX
}

/// How long the observer goes on, once the cage has ended, with what the kernel has told it and it
/// has not reported yet. The launch waits for it, and what is left to do is the cage's to choose: a
/// directory renamed is one call for the cage, and the listing of all it holds for the observer.
pub(super) const LAST_READ: Duration = Duration::from_secs(1);

/// The inotify event mask installed on every watched directory. `IN_ONLYDIR` makes an accidental
/// `add_watch` on a non-directory fail closed; `IN_EXCL_UNLINK` drops events for an already-unlinked
/// open file (noise). The reported changes are a completed write (`IN_CLOSE_WRITE`), a create/move-in
/// (`IN_CREATE`/`IN_MOVED_TO`), a delete (`IN_DELETE`), and a move-out (`IN_MOVED_FROM`); the `*_SELF`
/// masks let the watcher drop a directory that was itself removed.
///
/// There is no `IN_DONT_FOLLOW`: a watch is installed through `/proc/self/fd/<n>` ([`add_watch`]),
/// a link the kernel has to follow to reach the directory the descriptor holds. What keeps the watch
/// set inside the project is that descriptor, opened without following a link on any component
/// ([`Watcher::add_tree`]); the flag only ever covered the final one.
const WATCH_MASK: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_TO
    | libc::IN_MOVED_FROM
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_ONLYDIR
    | libc::IN_EXCL_UNLINK;

/// A running filesystem-write observer. The thread drains inotify events and pushes each observed
/// change into the shared fs ring. On drop it reports what was written up to then, for
/// [`LAST_READ`] at the most, and is joined (mirroring the exec observer), so it never outlives the
/// supervised wait.
pub(crate) struct FsWatcher {
    ends: Arc<OnceLock<Instant>>,
    handle: Option<JoinHandle<()>>,
}

impl FsWatcher {
    /// Start watching the project tree rooted at `root`, pushing each observed change into `ring`.
    ///
    /// The inotify instance and the **initial** recursive set of watches are installed **synchronously**
    /// here, before the caller launches the cage: inotify only reports events under an already-installed
    /// watch, so a watch added later (from the background thread) would miss a write the cage makes in
    /// the gap. Only the event loop runs in the spawned thread. Fails (so the caller can degrade the fs
    /// lens without disturbing exec observation) when the inotify instance cannot be created, or when
    /// the root cannot be resolved: an observer with no root to watch would record nothing while
    /// reading as one that ran.
    ///
    /// The root is canonicalised here rather than assumed canonical: every directory below it is
    /// reached without following a link (see [`Watcher::add_tree`]), the root included, so a caller
    /// handing in a path whose last component is a link would otherwise get an observer that watches
    /// nothing at all. Reported paths are unaffected — each is stripped of this same prefix.
    pub(crate) fn start(root: &Path, ring: Arc<FsRing>) -> io::Result<FsWatcher> {
        // SAFETY: `inotify_init1` with valid flags returns a new fd or -1.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor the call returned, owned here and closed once, on drop.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let ends = Arc::new(OnceLock::new());
        let mut watcher = Watcher {
            fd,
            root: root.canonicalize()?,
            watched: HashMap::new(),
            ring,
            warned: Warned::new(),
            ends: Arc::clone(&ends),
        };
        // Initial walk: add watches only, emit no events (the pre-existing project is not "written by
        // the agent"). A new directory *after* start rescans-and-emits to catch the create race.
        watcher.walk_root(false);

        // Started by the builder rather than `std::thread::spawn`, whose failure to start a thread
        // is a panic in the supervisor: here it is an error, which the caller warns of.
        let handle = std::thread::Builder::new()
            .name("sbx-fs-watch".to_string())
            .spawn(move || watcher.event_loop())?;
        Ok(FsWatcher {
            ends,
            handle: Some(handle),
        })
    }
}

impl Drop for FsWatcher {
    fn drop(&mut self) {
        let _ = self.ends.set(Instant::now() + LAST_READ);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// One-time warning latches: a hit watch-descriptor limit (a subtree left unwatched), a kernel
/// event-queue overflow (events dropped before the watcher drained them), a directory that
/// could not be watched or listed (its subtree left unobserved), and one too deep to be watched
/// ([`too_deep`]). Each is surfaced exactly
/// once, so a persistent condition does not spam the terminal or the detached session log — but is
/// never hidden (silent truncation would read as "recorded everything"): the feed keeps it, so
/// `sbx fs logs` and the console say it to a reader who never saw the launch's terminal.
struct Warned {
    limit: AtomicBool,
    overflow: AtomicBool,
    unwatched: AtomicBool,
    deep: AtomicBool,
    moved: AtomicBool,
}

impl Warned {
    fn new() -> Self {
        Warned {
            limit: AtomicBool::new(false),
            overflow: AtomicBool::new(false),
            unwatched: AtomicBool::new(false),
            deep: AtomicBool::new(false),
            moved: AtomicBool::new(false),
        }
    }

    /// Say `said` the first time `latch` is tried: on the supervisor's terminal, or the log of a
    /// detached launch, and in `ring`, which keeps it for whoever reads the feed, then or later.
    fn once(latch: &AtomicBool, ring: &FsRing, said: &str) {
        if !latch.swap(true, Ordering::Relaxed) {
            say(ring, said);
        }
    }

    fn warn_limit_once(&self, ring: &FsRing) {
        Self::once(
            &self.limit,
            ring,
            "filesystem watch limit reached — part of the project tree is not being watched, so \
             writes there may be missing from the file feed (raise `fs.inotify.max_user_watches` to \
             watch a larger tree)",
        );
    }

    /// A directory left unwatched, or unlisted, for a reason other than the two the walk passes over
    /// in silence (see [`Watcher::add_tree`]): typically one whose owner took away the read access
    /// inotify needs, which the agent can do to a directory of its own and then write under it.
    ///
    /// The path comes last: it can be longer than the feed keeps of a sentence.
    fn warn_unwatched_once(&self, ring: &FsRing, rel: &Path, e: &io::Error) {
        Self::once(
            &self.unwatched,
            ring,
            &format!(
                "a directory of the project tree could not be watched, so writes under it are \
                 missing from the file feed, and under any other directory this is not repeated for \
                 ({e}): `{}`",
                crate::diag::visible(&rel.to_string_lossy())
            ),
        );
    }

    fn warn_deep_once(&self, ring: &FsRing) {
        Self::once(
            &self.deep,
            ring,
            &format!(
                "the project tree goes more than {DEPTH_MAX} directories deep, or to a path longer \
                 than {PATH_LEN_MAX} bytes — writes below that are missing from the file feed"
            ),
        );
    }

    fn warn_moved_once(&self, ring: &FsRing) {
        Self::once(
            &self.moved,
            ring,
            "the project's directory was moved while the session runs — writes in a directory made \
             or moved since are missing from the file feed",
        );
    }

    fn warn_overflow_once(&self, ring: &FsRing) {
        Self::once(
            &self.overflow,
            ring,
            "filesystem event queue overflowed — some writes are missing from the file feed (the \
             agent wrote faster than the observer could drain)",
        );
    }
}

/// Warn of what the observer did not see, and keep it in `ring` for the readers of the feed.
fn say(ring: &FsRing, said: &str) {
    crate::diag::warn(said);
    ring.gap(said);
}

/// Whether a single path component names an ignored directory (e.g. `.git`).
fn is_ignored_name(name: &OsStr) -> bool {
    IGNORED_COMPONENTS.iter().any(|i| name == OsStr::new(i))
}

/// Whether a project-relative path lies under (or is) an ignored directory, so it is neither watched
/// nor reported.
fn is_ignored_path(rel: &Path) -> bool {
    rel.components().any(|c| match c {
        Component::Normal(n) => is_ignored_name(n),
        _ => false,
    })
}

/// The path through which the kernel reaches the very file `fd` holds, whatever is now at the path
/// it was opened by.
fn through(fd: BorrowedFd<'_>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// The device and inode of the directory `fd` holds.
fn identity(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let meta = std::fs::metadata(through(fd))?;
    Ok((meta.dev(), meta.ino()))
}

/// Install a watch on the directory `dir` holds, returning its watch descriptor.
///
/// It takes a descriptor rather than a path because `inotify_add_watch` takes only a path, which the
/// kernel resolves again at the call: a path checked a moment earlier can by then lead elsewhere
/// through any of its components. The descriptor's own `/proc/self/fd` link leads to the directory
/// it was opened on, and nowhere else.
fn add_watch(inotify: BorrowedFd<'_>, dir: BorrowedFd<'_>) -> io::Result<i32> {
    let c = CString::new(through(dir).into_os_string().into_vec())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `inotify` is a live inotify instance and `c` a valid NUL-terminated path.
    let wd = unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), c.as_ptr(), WATCH_MASK) };
    if wd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(wd)
    }
}

/// The inotify watch set for one project tree: the fd, the root every event is reported relative to,
/// the watch-descriptor map the kernel's ids resolve through, the ring events land in, the
/// one-time warning latches, and when it has to end.
///
/// They travel together through every step of a watch — adding a subtree, resolving one event,
/// walking a read buffer, running the loop — because they are one thing. Naming it is what retires
/// the `#[allow(clippy::too_many_arguments)]` the event handler used to need, and all of them
/// already moved into the watch thread together.
struct Watcher {
    fd: OwnedFd,
    root: PathBuf,
    watched: HashMap<i32, WatchedDir>,
    ring: Arc<FsRing>,
    warned: Warned,
    /// By when the watch has to be over, set once the cage has ended.
    ends: Arc<OnceLock<Instant>>,
}

/// A directory with a watch on it.
struct WatchedDir {
    /// Where it was found, the path the feed reports what happens in it under.
    path: PathBuf,
    /// The path it was found at before that one, until the event of its own move is read. One that
    /// moved along with a directory above has no such event, and keeps it.
    was: Option<PathBuf>,
    /// Its device and inode, which tell it from another directory given that path since.
    id: (u64, u64),
}

impl Watcher {
    /// Whether the time left to the watch once the cage had ended is over. Asked before each event
    /// and each entry of a directory, the two a cage can make as many of as it likes.
    fn out_of_time(&self) -> bool {
        self.ends.get().is_some_and(|by| Instant::now() >= *by)
    }

    /// Walk the root itself, at start-up. Separate from [`Watcher::add_tree`] because
    /// `self.add_tree(&self.root, ..)` would borrow `self` two ways; this clones the root once.
    fn walk_root(&mut self, emit: bool) {
        let start = self.root.clone();
        self.add_tree(&start, emit);
    }

    /// Add watches over the subtree rooted at `start`, recording each in `watched`. Iterative (an
    /// explicit stack, so a deep tree cannot overflow the thread stack). With `emit`, a synthetic
    /// `create` event is pushed for every entry found — used when a directory appears *after*
    /// start, so a file created in it before its watch was installed is still reported (the inotify
    /// create race); the initial walk passes `false` so the pre-existing project is not replayed as
    /// writes. On a watch-descriptor exhaustion the walk stops and warns once; the directories
    /// already watched keep working. It stops too, for the loop to say so, when the watch is [out
    /// of time](Self::out_of_time).
    ///
    /// A symlink is never traversed. Each directory is held by a descriptor opened one component at a
    /// time from the root with every link refused ([`super::cagedir::hold_beneath`]), and the watch
    /// and the listing both go through that descriptor. The cage owns the project tree, so between
    /// the event that named a directory and this walk it can turn the directory, or any directory
    /// above it, into a link to anywhere on the host; the path would then be resolved through it,
    /// pulling the watch set out of the project, spending the host-wide
    /// `fs.inotify.max_user_watches` budget on the cage's behalf, and reporting host paths under a
    /// project-relative name. A directory the walk refuses is skipped without being enumerated.
    ///
    /// Two failures are passed over in silence: a directory that is gone (`NotFound`, the ordinary
    /// race with a removal) and one that is a link or not a directory (`InvalidData`, the refusal
    /// the walk returns for either), whose appearance the parent's watch has already reported and
    /// below which there is nothing of the project. Anything else leaves a part of the tree
    /// unobserved, and is warned about once, as a directory too deep to be watched is
    /// ([`too_deep`]).
    fn add_tree(&mut self, start: &Path, emit: bool) {
        let mut stack = vec![start.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if self.out_of_time() {
                return;
            }
            let Ok(rel) = dir.strip_prefix(&self.root) else {
                continue;
            };
            if too_deep(rel) {
                self.warned.warn_deep_once(&self.ring);
                continue;
            }
            let silent = |e: &io::Error| {
                matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                )
            };
            let held = match super::cagedir::hold_beneath(&self.root, rel) {
                Ok(held) => held,
                Err(e) if silent(&e) => continue,
                Err(e) => {
                    self.warned.warn_unwatched_once(&self.ring, rel, &e);
                    continue;
                }
            };
            let watch = identity(held.as_fd())
                .and_then(|id| Ok((add_watch(self.fd.as_fd(), held.as_fd())?, id)));
            match watch {
                Ok((wd, id)) => {
                    let path = dir.clone();
                    let was = match self.watched.remove(&wd) {
                        Some(before) if before.path == path => before.was,
                        Some(before) => Some(before.path),
                        None => None,
                    };
                    self.watched.insert(wd, WatchedDir { path, was, id });
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                    self.warned.warn_limit_once(&self.ring);
                    return;
                }
                Err(e) if silent(&e) => continue,
                Err(e) => {
                    self.warned.warn_unwatched_once(&self.ring, rel, &e);
                    continue;
                }
            }
            // Listed through the descriptor too, which stays open for the loop: an entry whose type
            // `d_type` leaves unknown is looked at under that same path.
            let entries = match std::fs::read_dir(through(held.as_fd())) {
                Ok(entries) => entries,
                Err(e) if silent(&e) => continue,
                Err(e) => {
                    self.warned.warn_unwatched_once(&self.ring, rel, &e);
                    continue;
                }
            };
            for entry in entries {
                if self.out_of_time() {
                    return;
                }
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        self.warned.warn_unwatched_once(&self.ring, rel, &e);
                        break;
                    }
                };
                let name = entry.file_name();
                if is_ignored_name(&name) {
                    continue;
                }
                let path = dir.join(&name);
                // `file_type` does not traverse a symlink, so a symlink to a directory is not recursed
                // into — the watch set stays within the real project tree.
                let is_dir = match entry.file_type() {
                    Ok(t) => t.is_dir(),
                    Err(e) => {
                        if !silent(&e) {
                            self.warned
                                .warn_unwatched_once(&self.ring, &rel.join(&name), &e);
                        }
                        false
                    }
                };
                if emit && let Ok(rel) = path.strip_prefix(&self.root) {
                    push_rel(&self.ring, rel, FsKind::Create);
                }
                if is_dir {
                    stack.push(path);
                }
            }
        }
    }

    /// Handle one inotify event: update the watch map, add watches for a new directory (and rescan
    /// it for the create race), and push a reportable change into the ring. `watched` maps a watch
    /// descriptor to the directory it watches, so the event's `name` (a leaf within that directory)
    /// resolves to a full path.
    fn handle_event(&mut self, wd: i32, mask: u32, name: &OsStr) {
        if mask & libc::IN_Q_OVERFLOW != 0 {
            self.warned.warn_overflow_once(&self.ring);
            return;
        }
        // The kernel removed this watch (its directory was deleted, moved, or unmounted): forget it.
        if mask & libc::IN_IGNORED != 0 {
            self.watched.remove(&wd);
            return;
        }
        // A self-event on the watched directory: the parent directory's own `IN_DELETE`/`IN_MOVED_FROM`
        // already reports the removal, so nothing extra is emitted here.
        if mask & libc::IN_DELETE_SELF != 0 {
            return;
        }
        if mask & libc::IN_MOVE_SELF != 0 {
            self.let_go_of_moved(wd);
            return;
        }
        let Some(WatchedDir { path: dir, .. }) = self.watched.get(&wd) else {
            return;
        };
        if name.is_empty() {
            return;
        }
        let full = dir.join(name);
        let Ok(rel) = full.strip_prefix(&self.root) else {
            return;
        };
        if is_ignored_path(rel) {
            return;
        }
        match classify(mask) {
            Class::New { is_dir: true } => {
                push_rel(&self.ring, rel, FsKind::Create);
                // A new directory: watch it, and rescan it so a file created between its birth and the
                // watch is still reported.
                self.add_tree(&full, true);
            }
            Class::New { is_dir: false } => push_rel(&self.ring, rel, FsKind::Create),
            Class::Write => push_rel(&self.ring, rel, FsKind::Write),
            Class::Remove => push_rel(&self.ring, rel, FsKind::Remove),
            Class::Rename => push_rel(&self.ring, rel, FsKind::Rename),
            Class::Ignore => {}
        }
    }

    /// Stop watching what the move of the directory of `wd` left at the paths the feed reported it
    /// under: itself and the directories below it, but for those that are where the feed says.
    ///
    /// Where it was moved to a directory that is watched, the event of that directory came first,
    /// and the walk it started gave a new path to all it reached: what is left at the old one is
    /// what lies past the depth it goes to, or in a directory it could not read. A filtered tree
    /// and what is outside the project are not watched, so nothing has a new path, and all of it
    /// is left. Both are looked at, since the kernel can have dropped the event of a move before
    /// this one. Another directory can have been given the old path since, and be watched there.
    ///
    /// The project's own directory stays watched: it is what every path is told from.
    fn let_go_of_moved(&mut self, wd: i32) {
        let Some(moved) = self.watched.get_mut(&wd) else {
            return;
        };
        let mut from: Vec<PathBuf> = moved.was.take().into_iter().collect();
        let moved = &self.watched[&wd];
        if !self.is_in_place(moved) {
            if moved.path == self.root {
                self.warned.warn_moved_once(&self.ring);
                return;
            }
            from.push(moved.path.clone());
        }
        if from.is_empty() {
            return;
        }
        let below = |path: &Path| from.iter().any(|from| path.starts_with(from));
        let left = self.watched.iter().filter(|(_, w)| below(&w.path));
        let left: Vec<i32> = left.map(|(wd, _)| *wd).collect();
        for wd in left {
            if self.out_of_time() {
                return;
            }
            if self.is_in_place(&self.watched[&wd]) {
                continue;
            }
            // SAFETY: the descriptor is a live inotify instance. A watch the kernel has already
            // dropped is refused, which leaves nothing to undo.
            unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
            self.watched.remove(&wd);
        }
    }

    /// Whether the path `watched` was found at still leads to it.
    fn is_in_place(&self, watched: &WatchedDir) -> bool {
        let Ok(rel) = watched.path.strip_prefix(&self.root) else {
            return false;
        };
        super::cagedir::hold_beneath(&self.root, rel)
            .and_then(|held| identity(held.as_fd()))
            .is_ok_and(|id| id == watched.id)
    }

    /// Parse one read buffer of packed inotify events and handle each, as far as there is
    /// [time](Self::out_of_time) for. The header is copied out with an unaligned read, so the buffer's
    /// alignment is irrelevant.
    fn parse_buffer(&mut self, buf: &[u8]) {
        let mut off = 0;
        while off + EVENT_HEADER <= buf.len() && !self.out_of_time() {
            // SAFETY: `off + EVENT_HEADER <= buf.len()`, and `read_unaligned` copies the header out
            // regardless of the buffer's alignment.
            let ev: libc::inotify_event = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off) as *const libc::inotify_event)
            };
            let len = ev.len as usize;
            let name_off = off + EVENT_HEADER;
            if name_off + len > buf.len() {
                break; // truncated tail — should not happen with a correctly sized read
            }
            let name = OsStr::from_bytes(nul_trimmed(&buf[name_off..name_off + len]));
            self.handle_event(ev.wd, ev.mask, name);
            off = name_off + len;
        }
    }

    /// The background event loop: poll the inotify fd (with a short timeout so an end is honoured
    /// promptly), drain and handle every pending event, and repeat until the cage has ended. What it
    /// wrote before that is drained one last time, for as long as there is
    /// [time](Self::out_of_time) for. The fd closes with the watcher (which removes all watches), on
    /// a panic as on a return.
    ///
    /// A failure that ends the loop is said, there and in the feed: the session goes on, and the feed
    /// would otherwise read as a record of everything written after it. So is an end that left
    /// something unread.
    fn event_loop(&mut self) {
        let mut buf = vec![0u8; 16 * 1024];
        let stopped = loop {
            // Read before the drain, which then has everything the cage wrote when it is set.
            let ending = self.ends.get().is_some();
            if !ending {
                let mut pfd = libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd, waited up to 250 ms so an end is honoured promptly.
                let r = unsafe { libc::poll(&mut pfd, 1, 250) };
                match after_poll(r, io::Error::last_os_error(), pfd.revents) {
                    Polled::Again => continue,
                    Polled::Stop(cause) => break cause,
                    Polled::Drain => {}
                }
            }
            match self.drain(&mut buf) {
                Drain::Empty if ending => return,
                Drain::Empty => {}
                Drain::OutOfTime => {
                    return say(
                        &self.ring,
                        "the session ended before filesystem observation had caught up with it — \
                         some of the last writes are missing from the file feed",
                    );
                }
                Drain::Stop(cause) => break cause,
            }
        };
        say(
            &self.ring,
            &format!(
                "filesystem observation stopped ({stopped}) — no write made after this is in the \
                 file feed"
            ),
        );
    }

    /// Handle every event waiting, reading them through `buf`.
    fn drain(&mut self, buf: &mut [u8]) -> Drain {
        loop {
            if self.out_of_time() {
                return Drain::OutOfTime;
            }
            // SAFETY: read into our owned buffer; the fd is non-blocking, so an empty queue returns
            // EAGAIN and ends the drain.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            match after_read(n, io::Error::last_os_error()) {
                Read::Events(n) => self.parse_buffer(&buf[..n]),
                Read::Again => {}
                Read::Drained => return Drain::Empty,
                Read::Stop(cause) => return Drain::Stop(cause),
            }
        }
    }
}

/// How a drain of the event queue ended.
enum Drain {
    /// Every event was handled.
    Empty,
    /// The watch had to end first ([`Watcher::out_of_time`]).
    OutOfTime,
    /// The descriptor cannot be read any more; the cause, for the warning.
    Stop(String),
}

/// What the event loop does after a `poll`.
#[derive(Debug, PartialEq, Eq)]
enum Polled {
    /// Nothing to read, a timeout, or a signal: check for an end and poll again.
    Again,
    /// Events are waiting.
    Drain,
    /// The descriptor cannot be polled any more; the cause, for the warning.
    Stop(String),
}

/// Decide on a `poll` that returned `r`, with `err` the errno it left and `revents` what it reported
/// for the inotify descriptor. Pure, so each branch is tested without an instance.
fn after_poll(r: libc::c_int, err: io::Error, revents: libc::c_short) -> Polled {
    if r < 0 {
        return match err.kind() {
            io::ErrorKind::Interrupted => Polled::Again,
            _ => Polled::Stop(format!("polling the inotify descriptor failed: {err}")),
        };
    }
    if r == 0 {
        return Polled::Again;
    }
    if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Polled::Stop(format!(
            "the inotify descriptor became unusable (poll events {revents:#x})"
        ));
    }
    if revents & libc::POLLIN == 0 {
        return Polled::Again;
    }
    Polled::Drain
}

/// What the drain does after a `read`.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// That many bytes of events to handle.
    Events(usize),
    /// Interrupted by a signal: read again.
    Again,
    /// The queue is empty: poll again.
    Drained,
    /// The descriptor cannot be read any more; the cause, for the warning.
    Stop(String),
}

/// Decide on a `read` that returned `n`, with `err` the errno it left. inotify hands back whole
/// events or fails, so a zero-length read is a failure too. Pure, as [`after_poll`] is.
fn after_read(n: isize, err: io::Error) -> Read {
    match usize::try_from(n) {
        Ok(0) => Read::Stop("reading the inotify descriptor returned nothing".to_string()),
        Ok(n) => Read::Events(n),
        Err(_) => match err.kind() {
            io::ErrorKind::WouldBlock => Read::Drained,
            io::ErrorKind::Interrupted => Read::Again,
            _ => Read::Stop(format!("reading the inotify descriptor failed: {err}")),
        },
    }
}

/// How an inotify event mask classifies for reporting. Kept pure (a function of the mask alone) so it
/// is unit-tested without an inotify instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// A path appeared (`IN_CREATE`/`IN_MOVED_TO`); `is_dir` decides whether it also needs a new watch.
    New {
        is_dir: bool,
    },
    Write,
    Remove,
    Rename,
    /// Nothing to report (an unrecognised mask).
    Ignore,
}

/// Classify a path-event mask. The queue-overflow, watch-removed, and directory-self masks are handled
/// by the caller (they carry side effects, not a reportable path), so this covers only the four
/// reportable changes.
fn classify(mask: u32) -> Class {
    let is_dir = mask & libc::IN_ISDIR != 0;
    if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
        Class::New { is_dir }
    } else if mask & libc::IN_CLOSE_WRITE != 0 {
        Class::Write
    } else if mask & libc::IN_DELETE != 0 {
        Class::Remove
    } else if mask & libc::IN_MOVED_FROM != 0 {
        Class::Rename
    } else {
        Class::Ignore
    }
}

/// Push one project-relative change into the ring, which cleans and caps the path on the way in
/// ([`FsRing::push`]): a Linux filename may carry a newline, which would otherwise inject a second
/// line on the control wire.
fn push_rel(ring: &FsRing, rel: &Path, kind: FsKind) {
    ring.push(kind, &rel.to_string_lossy());
}

/// The size of the fixed inotify event header; the variable-length name follows it in the read buffer.
const EVENT_HEADER: usize = std::mem::size_of::<libc::inotify_event>();

/// The name bytes up to the first NUL: inotify NUL-pads the name field to align the next event.
fn nul_trimmed(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(i) => &bytes[..i],
        None => bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::super::fs_control::FsEvent;
    use super::*;
    use crate::testutil::TmpDir;

    #[test]
    fn classify_maps_each_reportable_mask() {
        assert_eq!(classify(libc::IN_CLOSE_WRITE), Class::Write);
        assert_eq!(classify(libc::IN_DELETE), Class::Remove);
        assert_eq!(classify(libc::IN_MOVED_FROM), Class::Rename);
        assert_eq!(classify(libc::IN_CREATE), Class::New { is_dir: false });
        assert_eq!(
            classify(libc::IN_CREATE | libc::IN_ISDIR),
            Class::New { is_dir: true }
        );
        assert_eq!(
            classify(libc::IN_MOVED_TO | libc::IN_ISDIR),
            Class::New { is_dir: true }
        );
        // An unrecognised mask reports nothing.
        assert_eq!(classify(libc::IN_ACCESS), Class::Ignore);
    }

    #[test]
    fn ignored_paths_are_recognised_at_any_depth() {
        assert!(is_ignored_name(OsStr::new(".git")));
        assert!(is_ignored_name(OsStr::new("node_modules")));
        assert!(is_ignored_name(OsStr::new("target")));
        assert!(is_ignored_name(OsStr::new(".venv")));
        assert!(!is_ignored_name(OsStr::new("src")));
        assert!(is_ignored_path(Path::new(".git/objects/ab/cd")));
        assert!(is_ignored_path(Path::new("sub/.git/HEAD")));
        assert!(is_ignored_path(Path::new("target/debug/build")));
        assert!(is_ignored_path(Path::new("app/node_modules/x/index.js")));
        assert!(!is_ignored_path(Path::new("src/main.rs")));
        // A file whose *name* merely contains an ignored word is not filtered — only a path component.
        assert!(!is_ignored_path(Path::new("src/target_list.rs")));
    }

    #[test]
    fn nul_trimmed_stops_at_the_first_nul() {
        assert_eq!(nul_trimmed(b"foo\0\0\0"), b"foo");
        assert_eq!(nul_trimmed(b"bar"), b"bar");
        assert_eq!(nul_trimmed(b"\0"), b"");
    }

    /// Poll the ring until it holds an event matching `pred`, or the deadline passes.
    fn wait_for(ring: &FsRing, deadline: Duration, pred: impl Fn(&FsEvent) -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < deadline {
            if ring.snapshot(None).events.iter().any(&pred) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn a_write_in_the_watched_tree_reaches_the_ring() {
        let dir = TmpDir::new();
        let root = dir.path().canonicalize().unwrap();
        let ring = Arc::new(FsRing::new(100));
        let _watcher = FsWatcher::start(&root, ring.clone()).unwrap();

        // A write-and-close of a new file: reported as create (the file appeared) and/or write.
        std::fs::write(root.join("marker.txt"), b"hello").unwrap();
        assert!(
            wait_for(&ring, Duration::from_secs(3), |e| e.path == "marker.txt"),
            "the write to marker.txt was observed"
        );
    }

    /// A filename is the cage's to choose, and Linux lets it carry a newline, an escape sequence, a
    /// character that turns a line around or a line separator. The ring blanks each as the watcher
    /// pushes ([`FsRing::push`]), and the readers downstream of it (the control wire, the record,
    /// `sbx fs logs`) print the path as it arrives.
    #[test]
    fn a_name_the_cage_chose_reaches_the_ring_cleaned() {
        let dir = TmpDir::new();
        let root = dir.path().canonicalize().unwrap();
        let ring = Arc::new(FsRing::new(100));
        let _watcher = FsWatcher::start(&root, ring.clone()).unwrap();

        let name = "evil\n\u{1b}[31mred\u{202e}txt.sh\u{2028}end";
        std::fs::write(root.join(name), b"x").unwrap();
        let cleaned = super::super::observe_feed::sanitize(name);
        assert!(
            wait_for(&ring, Duration::from_secs(3), |e| e.path == cleaned),
            "the write was observed under its cleaned name {cleaned:?}"
        );
        let events = ring.snapshot(None).events;
        assert!(
            events
                .iter()
                .all(|e| !e.path.chars().any(super::super::observe_feed::blanked)),
            "no event carries a character the feed blanks: {events:?}"
        );
    }

    #[test]
    fn a_git_write_is_filtered_but_a_nested_source_write_is_not() {
        let dir = TmpDir::new();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let ring = Arc::new(FsRing::new(100));
        let _watcher = FsWatcher::start(&root, ring.clone()).unwrap();

        std::fs::write(root.join(".git").join("index"), b"x").unwrap();
        std::fs::write(root.join("src").join("lib.rs"), b"y").unwrap();

        // The source write is seen; the `.git` write never is.
        assert!(
            wait_for(&ring, Duration::from_secs(3), |e| e.path == "src/lib.rs"),
            "the source write was observed"
        );
        assert!(
            !ring
                .snapshot(None)
                .events
                .iter()
                .any(|e| e.path.starts_with(".git")),
            "no `.git` event is ever recorded"
        );
    }

    #[test]
    fn a_write_in_a_directory_created_after_start_is_observed() {
        // The recursion path: a directory born after start gets a watch (and a rescan), so a write
        // inside it is reported even though the directory did not exist when the initial walk ran.
        let dir = TmpDir::new();
        let root = dir.path().canonicalize().unwrap();
        let ring = Arc::new(FsRing::new(100));
        let _watcher = FsWatcher::start(&root, ring.clone()).unwrap();

        std::fs::create_dir(root.join("late")).unwrap();
        std::fs::write(root.join("late").join("f.txt"), b"z").unwrap();
        assert!(
            wait_for(&ring, Duration::from_secs(3), |e| e.path == "late/f.txt"),
            "a write under a directory created after start was observed"
        );
    }

    /// A watcher over `root` with no watch installed yet, for a test to drive `add_tree` by hand.
    fn bare_watcher(root: &Path, ring: &Arc<FsRing>) -> Watcher {
        // SAFETY: `inotify_init1` with valid flags returns a new fd or -1.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "an inotify instance could be created");
        Watcher {
            // SAFETY: the descriptor just returned, owned here and closed once, on drop.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            root: root.to_path_buf(),
            watched: HashMap::new(),
            ring: ring.clone(),
            warned: Warned::new(),
            ends: Arc::new(OnceLock::new()),
        }
    }

    /// Whether the feed says that the session ended before the observer had caught up.
    fn says_it_fell_behind(ring: &FsRing) -> bool {
        let gaps = ring.snapshot(None).gaps;
        gaps.iter().any(|gap| gap.said.contains("had caught up"))
    }

    /// What the cage wrote just before it ended is in the feed: the queue is read once more after
    /// the end, up to its last event, and nothing is said to be missing.
    #[test]
    fn the_last_writes_of_a_session_are_reported() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        let ring = Arc::new(FsRing::new(100));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);
        std::fs::create_dir(root.join("late")).unwrap();
        std::fs::write(root.join("late").join("f.txt"), b"z").unwrap();
        watcher
            .ends
            .set(Instant::now() + Duration::from_secs(600))
            .unwrap();
        watcher.event_loop();
        let events = ring.snapshot(None).events;
        assert!(events.iter().any(|e| e.path == "late/f.txt"), "{events:?}");
        assert!(!says_it_fell_behind(&ring));
    }

    /// Past its time the observer reads nothing more, neither an event nor a directory, and says
    /// that something may be missing.
    #[test]
    fn an_observer_out_of_time_stops_and_says_so() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("d")).unwrap();
        std::fs::write(root.join("d").join("f.txt"), b"z").unwrap();
        let ring = Arc::new(FsRing::new(100));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);
        let watched = watcher.watched.len();
        std::fs::write(root.join("e.txt"), b"z").unwrap();
        let mut buf = vec![0u8; 4096];
        // SAFETY: read into our owned buffer, as the drain does.
        let n = unsafe { libc::read(watcher.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        let waiting = &buf[..usize::try_from(n).expect("an event waits")];

        let at = root.join("d");
        let d = watcher.watched.iter().find(|(_, w)| w.path == at);
        let d = *d.expect("a watch on it").0;

        watcher.ends.set(Instant::now()).unwrap();
        watcher.parse_buffer(waiting);
        std::fs::rename(&at, root.join("target")).unwrap();
        watcher.let_go_of_moved(d);
        assert_eq!(watcher.watched.len(), watched);
        std::fs::rename(root.join("target"), &at).unwrap();
        std::fs::create_dir(root.join("d").join("deeper")).unwrap();
        watcher.watched.clear();
        watcher.add_tree(&root.join("d"), true);
        assert!(watcher.watched.is_empty(), "{watched} watched before");
        watcher.event_loop();
        assert!(ring.snapshot(None).events.is_empty());
        assert!(says_it_fell_behind(&ring));
    }

    /// The end of the time is met between two entries of a directory as well: how many it holds is
    /// the cage's to choose.
    #[test]
    fn an_observer_does_not_finish_a_wide_directory_out_of_time() {
        const WIDE: usize = 20_000;
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        for n in 0..WIDE {
            std::fs::File::create(root.join(format!("f{n}"))).unwrap();
        }
        let ring = Arc::new(FsRing::new(WIDE));
        let mut watcher = bare_watcher(&root, &ring);
        let soon = Instant::now() + Duration::from_millis(1);
        watcher.ends.set(soon).unwrap();
        watcher.walk_root(true);
        let listed = ring.snapshot(None).events.len();
        assert!(listed < WIDE, "the whole directory was listed");
    }

    /// The end of a session is not held up by what the cage left the observer to do: a directory
    /// renamed is listed again whole, so a loop of renames leaves hours of it in the queue.
    #[test]
    fn the_end_of_a_session_does_not_wait_for_what_is_left_to_observe() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        let (here, there) = (root.join("a"), root.join("b"));
        std::fs::create_dir(&here).unwrap();
        for n in 0..3_000 {
            std::fs::File::create(here.join(format!("f{n}"))).unwrap();
        }
        let ring = Arc::new(FsRing::new(100));
        let watcher = FsWatcher::start(&root, ring.clone()).unwrap();
        for _ in 0..3_000 {
            std::fs::rename(&here, &there).unwrap();
            std::fs::rename(&there, &here).unwrap();
        }
        let ended = Instant::now();
        drop(watcher);
        let waited = ended.elapsed();
        assert!(says_it_fell_behind(&ring), "all of it was read: {waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
    }

    /// The escape this pins: the watcher reaches a directory by its path up to a poll period after
    /// the kernel reported it, so the cage can swap that directory, or one above it, for a link in
    /// between. Neither the watch nor the listing may then follow the link: nothing is recorded,
    /// and nothing behind it is reported as a project-relative change.
    #[test]
    fn a_link_anywhere_on_a_directorys_path_is_neither_watched_nor_walked_through() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        let elsewhere = TmpDir::new();
        let outside = elsewhere.path().canonicalize().unwrap();
        std::fs::create_dir_all(outside.join("b").join("host-only")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();

        // The final component is the link, then a component above the directory named is.
        for start in [root.join("a"), root.join("a").join("b")] {
            let ring = Arc::new(FsRing::new(100));
            let mut watcher = bare_watcher(&root, &ring);
            watcher.add_tree(&start, true);
            assert!(
                watcher.watched.is_empty(),
                "{}: no watch is recorded for a path that leaves the project tree",
                start.display()
            );
            assert!(
                ring.snapshot(None).events.is_empty(),
                "{}: nothing behind the link is reported",
                start.display()
            );
            assert!(
                !watcher.warned.unwatched.load(Ordering::Relaxed),
                "a link is passed over in silence: the parent's watch reported it"
            );
        }
    }

    /// A directory that appears after start is rescanned, and what was already in it is reported
    /// under its project-relative path.
    #[test]
    fn a_rescanned_directory_reports_what_it_already_held() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("late").join("deeper")).unwrap();
        std::fs::write(root.join("late").join("f.txt"), b"z").unwrap();
        // Left out of the report and of the watch, as it is wherever it is met.
        std::fs::create_dir_all(root.join("late").join(".git")).unwrap();
        std::fs::write(root.join("late").join(".git").join("HEAD"), b"z").unwrap();
        let ring = Arc::new(FsRing::new(100));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.add_tree(&root.join("late"), true);

        let mut seen: Vec<String> = ring
            .snapshot(None)
            .events
            .iter()
            .map(|e| e.path.clone())
            .collect();
        seen.sort();
        assert_eq!(seen, ["late/deeper", "late/f.txt"]);
        let mut watched: Vec<&PathBuf> = watcher.watched.values().map(|w| &w.path).collect();
        watched.sort();
        assert_eq!(
            watched,
            [&root.join("late"), &root.join("late").join("deeper")]
        );
    }

    /// What becomes of a file that was there before the watch is reported for what it is: written
    /// again, deleted, moved out of the project or into it. Only a new file comes with an event of
    /// its own to be seen by.
    #[test]
    fn what_becomes_of_a_file_that_was_already_there_is_reported() {
        let project = TmpDir::new();
        let base = project.path().canonicalize().unwrap();
        let root = base.join("p");
        std::fs::create_dir(&root).unwrap();
        for file in ["p/written", "p/deleted", "p/taken", "brought"] {
            std::fs::write(base.join(file), "x").unwrap();
        }
        let ring = Arc::new(FsRing::new(100));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);

        std::fs::write(root.join("written"), "y").unwrap();
        std::fs::remove_file(root.join("deleted")).unwrap();
        std::fs::rename(root.join("taken"), base.join("taken")).unwrap();
        std::fs::rename(base.join("brought"), root.join("brought")).unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        assert!(matches!(watcher.drain(&mut buf), Drain::Empty));

        let events = ring.snapshot(None).events;
        let seen: Vec<_> = events.iter().map(|e| (e.path.as_str(), e.kind)).collect();
        assert_eq!(
            seen,
            [
                ("written", FsKind::Write),
                ("deleted", FsKind::Remove),
                ("taken", FsKind::Rename),
                ("brought", FsKind::Create),
            ]
        );
    }

    /// What is written in a directory that was moved is reported where it is: under its new path,
    /// or not at all once it is where nothing is watched, and never under a path that is no longer
    /// its own. A directory given that path since is watched as itself.
    #[test]
    fn a_moved_directory_is_not_reported_where_it_was() {
        let written = |steps: &[&[(&str, &str)]]| {
            let project = TmpDir::new();
            let base = project.path().canonicalize().unwrap();
            let root = base.join("p");
            std::fs::create_dir_all(root.join("src/deep")).unwrap();
            std::fs::create_dir_all(root.join("node_modules")).unwrap();
            let ring = Arc::new(FsRing::new(1000));
            let mut watcher = bare_watcher(&root, &ring);
            watcher.walk_root(false);
            let mut buf = vec![0u8; 16 * 1024];
            // Each step is read before the next one is made.
            for step in steps {
                for (from, to) in *step {
                    match (*from, *to) {
                        ("write", file) => std::fs::write(root.join(file), "x").unwrap(),
                        ("make", dir) => std::fs::create_dir_all(root.join(dir)).unwrap(),
                        (from, to) => std::fs::rename(root.join(from), root.join(to)).unwrap(),
                    }
                }
                assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
            }
            let mut writes: Vec<String> = (ring.snapshot(None).events.iter())
                .filter(|e| e.kind == FsKind::Write)
                .map(|e| e.path.clone())
                .collect();
            writes.dedup();
            let mut watched: Vec<_> = (watcher.watched.values())
                .map(|w| {
                    w.path
                        .strip_prefix(&root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string()
                })
                .collect();
            watched.sort();
            // The kernel holds a watch for each and no other: they are counted against the user.
            let held = format!("/proc/self/fdinfo/{}", watcher.fd.as_raw_fd());
            let held = std::fs::read_to_string(held).unwrap();
            assert_eq!(held.matches("inotify wd:").count(), watched.len(), "{held}");
            (writes.join(" "), watched.join(" "))
        };
        let away = |to| -> [(&str, &str); 1] { [("src", to)] };
        let (filtered, outside) = (away("node_modules/src"), away("../src"));
        let inside = [
            ("write", "node_modules/src/f"),
            ("write", "node_modules/src/deep/g"),
        ];
        // The last write is of the root itself, which is watched all along.
        let last = [("write", "end")];
        assert_eq!(
            written(&[&filtered, &inside, &last]),
            ("end".into(), "".into())
        );
        let inside = [("write", "../src/f"), ("write", "../src/deep/g")];
        assert_eq!(
            written(&[&outside, &inside, &last]),
            ("end".into(), "".into())
        );

        // Within the tree, whether or not the move was read before what follows it.
        let renamed = [("src", "lib")];
        let inside = [("write", "lib/f"), ("write", "lib/deep/g")];
        let followed = (
            "lib/f lib/deep/g end".to_string(),
            " lib lib/deep".to_string(),
        );
        assert_eq!(written(&[&renamed, &inside, &last]), followed);
        assert_eq!(
            written(&[&[renamed[0], inside[0], inside[1]], &last]),
            followed
        );

        // One that moved along with it, then moves away by itself.
        let alone = [("lib/deep", "node_modules/deep")];
        let inside = [("write", "node_modules/deep/g"), ("write", "lib/f")];
        let itself = ("lib/f end".to_string(), " lib".to_string());
        assert_eq!(written(&[&renamed, &alone, &inside, &last]), itself);

        // Moved again before the first move is read: what it holds is listed where it is.
        let twice = [("src", "lib"), ("write", "lib/f"), ("lib", "lib2")];
        let inside = [("write", "lib2/deep/g")];
        let itself = ("lib2/deep/g end".to_string(), " lib2 lib2/deep".to_string());
        assert_eq!(written(&[&twice, &inside, &last]), itself);

        // Another directory of the name, made before the move is read.
        let taken = [filtered[0], ("make", "src/deep")];
        let inside = [
            ("write", "src/deep/new"),
            ("write", "node_modules/src/deep/g"),
        ];
        let itself = ("src/deep/new end".to_string(), " src src/deep".to_string());
        assert_eq!(written(&[&taken, &inside, &last]), itself);

        // And back.
        let back = [("node_modules/src", "src")];
        let inside = [("write", "src/f"), ("write", "src/deep/g")];
        let itself = (
            "src/f src/deep/g end".to_string(),
            " src src/deep".to_string(),
        );
        assert_eq!(written(&[&filtered, &back, &inside, &last]), itself);
        let both = [filtered[0], back[0]];
        assert_eq!(written(&[&both, &inside, &last]), itself);

        // The directory above was looked through anew, and found the other one, before the move.
        let taken = [
            ("src", "lib"),
            ("lib", "src"),
            ("src/deep", "node_modules/deep"),
            ("make", "src/deep"),
        ];
        let inside = [("write", "src/deep/new"), ("write", "node_modules/deep/g")];
        let itself = ("src/deep/new end".to_string(), " src src/deep".to_string());
        assert_eq!(written(&[&taken, &inside, &last]), itself);
    }

    /// A directory moved further down takes some of what it holds below the depth the watch covers:
    /// that is let go of, and not reported at the path it had above.
    #[test]
    fn a_directory_moved_below_the_depth_watched_is_let_go_of() {
        // Into a directory watched already, and into one that two walks reach before the move is
        // read.
        for watched_before in [true, false] {
            let project = TmpDir::new();
            let root = project.path().canonicalize().unwrap();
            let chain = |under: &str, n: usize| root.join(format!("{under}{}", "/d".repeat(n)));
            std::fs::create_dir_all(chain("src", DEPTH_MAX - 1)).unwrap();
            let ring = Arc::new(FsRing::new(1000));
            let mut watcher = bare_watcher(&root, &ring);
            let mut buf = vec![0u8; 16 * 1024];
            if !watched_before {
                watcher.walk_root(false);
            }
            std::fs::create_dir(root.join("in")).unwrap();
            std::fs::rename(root.join("in"), root.join("as")).unwrap();
            std::fs::rename(root.join("as"), root.join("in")).unwrap();
            if watched_before {
                watcher.walk_root(false);
            }
            std::fs::rename(root.join("src"), root.join("in/src")).unwrap();
            assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
            for n in [DEPTH_MAX - 1, DEPTH_MAX - 2] {
                std::fs::write(chain("in/src", n).join("f"), "x").unwrap();
            }
            assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
            let events = ring.snapshot(None).events;
            let written = events.iter().filter(|e| e.kind == FsKind::Write);
            let written: Vec<&str> = written.map(|e| e.path.as_str()).collect();
            let last = chain("in/src", DEPTH_MAX - 2).join("f");
            let last = last.strip_prefix(&root).unwrap().to_str().unwrap();
            assert_eq!(written, [last], "{watched_before}");
        }
    }

    /// A directory watched at the path another one had is watched all along: what is written in it
    /// before the other's move is read is reported as written.
    #[test]
    fn a_directory_in_the_place_of_a_moved_one_stays_watched() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src/deep")).unwrap();
        std::fs::create_dir(root.join("node_modules")).unwrap();
        let ring = Arc::new(FsRing::new(1000));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);
        let moved = |from: &str, to: &str| {
            std::fs::rename(root.join(from), root.join(to)).unwrap();
        };
        moved("src", "lib");
        moved("lib", "src");
        moved("src/deep", "node_modules/deep");
        std::fs::create_dir(root.join("src/deep")).unwrap();
        // Room for one event with a name, so what follows the walk that finds the new directory is
        // still to be read.
        let mut one = [0u8; 32];
        let deep = root.join("src/deep");
        while watcher.watched.values().filter(|w| w.path == deep).count() < 2 {
            // SAFETY: read into our owned buffer, as the drain does.
            let n =
                unsafe { libc::read(watcher.fd.as_raw_fd(), one.as_mut_ptr().cast(), one.len()) };
            let n = usize::try_from(n).expect("an event waits");
            watcher.parse_buffer(&one[..n]);
        }
        std::fs::write(deep.join("f"), "x").unwrap();
        assert!(matches!(watcher.drain(&mut one), Drain::Empty));
        let events = ring.snapshot(None).events;
        let written = events
            .iter()
            .any(|e| e.kind == FsKind::Write && e.path == "src/deep/f");
        assert!(written, "{events:?}");
        assert_eq!(
            watcher.watched.values().filter(|w| w.path == deep).count(),
            1
        );
    }

    /// The kernel drops events once its queue is full, which the cage can bring about. A move whose
    /// own event was dropped does not keep the directory watched through the next one.
    #[test]
    fn a_move_whose_event_was_dropped_does_not_hide_the_next() {
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src/deep")).unwrap();
        std::fs::create_dir(root.join("node_modules")).unwrap();
        let ring = Arc::new(FsRing::new(1000));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);
        let mut buf = vec![0u8; 16 * 1024];
        std::fs::rename(root.join("src"), root.join("lib")).unwrap();
        // Read and dropped, all but the event of the directory that received it.
        // SAFETY: read into our owned buffer, as the drain does.
        let n = unsafe { libc::read(watcher.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert!(n > 0, "events wait");
        watcher.add_tree(&root.join("lib"), true);
        std::fs::rename(root.join("lib"), root.join("node_modules/lib")).unwrap();
        assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
        let watched: Vec<&PathBuf> = watcher.watched.values().map(|w| &w.path).collect();
        assert_eq!(watched, [&root]);
    }

    /// The project's own directory, moved by its owner while the session runs, stays watched, and
    /// the feed says once what it cannot follow any more.
    #[test]
    fn the_project_moved_as_a_whole_stays_watched() {
        let project = TmpDir::new();
        let base = project.path().canonicalize().unwrap();
        let (root, moved) = (base.join("p"), base.join("q"));
        std::fs::create_dir_all(root.join("src")).unwrap();
        let ring = Arc::new(FsRing::new(1000));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);
        let mut buf = vec![0u8; 16 * 1024];
        std::fs::rename(&root, &moved).unwrap();
        assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
        std::fs::write(moved.join("src/f"), "x").unwrap();
        assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
        let events = ring.snapshot(None).events;
        assert!(events.iter().any(|e| e.path == "src/f"), "{events:?}");
        let said = |ring: &FsRing| {
            let gaps = ring.snapshot(None).gaps;
            gaps.iter()
                .filter(|gap| gap.said.contains("project's directory was moved"))
                .count()
        };
        assert_eq!(said(&ring), 1);
        // Moved back, it is followed as before.
        std::fs::rename(&moved, &root).unwrap();
        std::fs::create_dir(root.join("new")).unwrap();
        assert!(matches!(watcher.drain(&mut buf), Drain::Empty));
        assert!(watcher.watched.values().any(|w| w.path == root.join("new")));
        assert_eq!(said(&ring), 1);
    }

    /// A chain of directories is watched down to a depth and a path length, and what is below is
    /// warned about once rather than walked: each directory costs the walk of its whole path, and
    /// the watch map keeps that path. The bound holds for the walk at start and for a directory an
    /// event names, and a chain that ends at the bound is watched whole, with nothing to say.
    #[test]
    fn a_directory_too_deep_to_be_watched_is_warned_about() {
        let long = "d".repeat(250);
        for (name, watched) in [("d", DEPTH_MAX), (long.as_str(), PATH_LEN_MAX / (250 + 1))] {
            let project = TmpDir::new();
            let root = project.path().canonicalize().unwrap();
            let chain = |levels: usize| (0..levels).map(|_| name).collect::<PathBuf>();
            let grow = |at: usize| {
                let held = super::super::cagedir::hold_beneath(&root, &chain(at)).unwrap();
                std::fs::create_dir(through(held.as_fd()).join(name)).unwrap();
            };
            (0..watched).for_each(grow);
            let ring = Arc::new(FsRing::new(100));
            let mut watcher = bare_watcher(&root, &ring);
            watcher.walk_root(false);
            assert_eq!(watcher.watched.len(), watched + 1, "the root and the chain");
            assert!(!watcher.warned.deep.load(Ordering::Relaxed));

            (watched..watched + 3).for_each(grow);
            for start in [watched, watched + 1] {
                let mut watcher = bare_watcher(&root, &ring);
                watcher.add_tree(&root.join(chain(start)), true);
                assert_eq!(watcher.watched.len(), usize::from(start == watched));
                assert!(watcher.warned.deep.load(Ordering::Relaxed));
                assert!(!watcher.warned.unwatched.load(Ordering::Relaxed));
            }
        }
    }

    /// inotify needs read access to a directory, which its owner can take away and still write in
    /// it: such a directory cannot be watched, and that is said rather than passed over.
    #[test]
    fn a_directory_that_cannot_be_watched_is_warned_about() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` reads this process's credentials and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        let locked = root.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o333)).unwrap();
        let ring = Arc::new(FsRing::new(100));
        let mut watcher = bare_watcher(&root, &ring);
        watcher.walk_root(false);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(watcher.watched.values().any(|w| w.path == root));
        assert!(!watcher.watched.values().any(|w| w.path == locked));
        assert!(
            watcher.warned.unwatched.load(Ordering::Relaxed),
            "the directory left unwatched is warned about"
        );
    }

    /// What the observer did not see is told by the feed itself, for as long as the session runs and
    /// in the record it leaves: a reader who comes after more writes than the ring holds, or once the
    /// session has ended, was not there for the warning on the launch's terminal. Each kind of loss is
    /// told once, whatever the number of times it is met, and by a sentence of its own.
    #[test]
    fn what_the_observer_missed_is_told_by_the_feed_however_late_it_is_read() {
        use crate::sandbox::{fs_control, lens};
        let project = TmpDir::new();
        let root = project.path().canonicalize().unwrap();
        let records = TmpDir::new();
        let wiring = lens::RecordWiring::new(&root, None, Default::default()).unwrap();
        let cap = fs_control::FS_RING_CAP;
        let ring = Arc::new(FsRing::new(cap).with_record(wiring.open(records.path())));

        let mut watcher = bare_watcher(&root, &ring);
        for _ in 0..2 {
            watcher.handle_event(-1, libc::IN_Q_OVERFLOW, OsStr::new(""));
            watcher.warned.warn_limit_once(&ring);
            watcher.warned.warn_deep_once(&ring);
            let denied = io::Error::from_raw_os_error(libc::EACCES);
            let named = Path::new("shut\nevent seq=9");
            watcher.warned.warn_unwatched_once(&ring, named, &denied);
        }
        let ends = Arc::new(OnceLock::from(Instant::now()));
        watcher.ends = ends;
        watcher.event_loop();
        watcher.ends = Arc::new(OnceLock::new());
        // A descriptor whose other end is gone ends the loop, as an inotify one gone bad would.
        let (end, other) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(other);
        watcher.fd = end.into();
        watcher.event_loop();
        for n in 0..=cap {
            ring.push(FsKind::Write, &format!("f{n}"));
        }

        let kinds = [
            "event queue overflowed",
            "watch limit reached",
            "directories deep",
            "could not be watched",
            "had caught up",
            "observation stopped",
        ];
        let tells = |gaps: &[lens::Gap], by: &str| {
            assert_eq!(gaps.len(), kinds.len(), "{by}: {gaps:?}");
            for (gap, kind) in gaps.iter().zip(kinds) {
                assert!(gap.said.contains(kind), "{by}: {kind}: {gap:?}");
                assert!(gap.at_epoch_ms > 0, "{by}: {gap:?}");
            }
        };
        let sockets = TmpDir::new();
        let socket = sockets.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let served = ring.clone();
        std::thread::spawn(move || fs_control::serve(listener, served));
        let first = fs_control::read_fs_log(&socket, None).unwrap();
        assert_eq!((first.dropped, first.events.len()), (1, cap));
        tells(&first.gaps, "a first read");
        let next = fs_control::read_fs_log(&socket, Some(first.head)).unwrap();
        assert!(next.events.is_empty());
        tells(&next.gaps, "a read of what is new");

        let kept = &lens::records_in(records.path())[0].path;
        let kept = lens::read_record::<FsEvent>(kept).unwrap();
        assert_eq!(kept.events.len(), cap + 1);
        tells(&kept.gaps, "the record");
    }

    /// An observer with no root to watch is refused rather than started watching nothing.
    #[test]
    fn a_root_that_cannot_be_resolved_is_refused() {
        let project = TmpDir::new();
        let ring = Arc::new(FsRing::new(100));
        assert!(FsWatcher::start(&project.path().join("absent"), ring).is_err());
    }

    #[test]
    fn a_signal_retries_and_any_other_failure_stops_the_loop() {
        let errno = io::Error::from_raw_os_error;
        let quiet = || errno(0);
        assert_eq!(after_poll(-1, errno(libc::EINTR), 0), Polled::Again);
        assert!(matches!(
            after_poll(-1, errno(libc::ENOMEM), 0),
            Polled::Stop(_)
        ));
        assert_eq!(after_poll(0, quiet(), 0), Polled::Again);
        for bad in [libc::POLLERR, libc::POLLHUP, libc::POLLNVAL] {
            assert!(matches!(
                after_poll(1, quiet(), bad | libc::POLLIN),
                Polled::Stop(_)
            ));
        }
        assert_eq!(after_poll(1, quiet(), libc::POLLIN), Polled::Drain);
        assert_eq!(after_poll(1, quiet(), libc::POLLPRI), Polled::Again);

        assert_eq!(after_read(32, quiet()), Read::Events(32));
        assert_eq!(after_read(-1, errno(libc::EAGAIN)), Read::Drained);
        assert_eq!(after_read(-1, errno(libc::EINTR)), Read::Again);
        assert!(matches!(after_read(-1, errno(libc::EBADF)), Read::Stop(_)));
        assert!(matches!(after_read(0, quiet()), Read::Stop(_)));
    }
}

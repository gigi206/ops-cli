//! A per-project, writable nix store seeded from the immutable shared store.
//!
//! The shared store is consumed read-only and stays byte-identical across every
//! sandbox. A project that needs to write into `/nix` — an agent self-equipping
//! its toolchain — gets its **own** nix store, seeded from the shared one. The
//! seed copies in **only the closure the project needs** (the base userland plus
//! the project's declared tools), not the whole shared store: each root's
//! transitive closure is enumerated against the shared store, those paths are
//! placed into the project store, and exactly that set is registered in the
//! project store's own database. Scoping to the closure bounds a project's store
//! to what it actually references, rather than growing it with every other
//! project's tools and every accumulated channel revision.
//!
//! Each path is *reflinked* (copy-on-write) where the filesystem supports it — so
//! identical content shares disk blocks until written — and fully copied
//! otherwise. Because every base path is a physically independent copy, a write
//! from inside the cage can never reach the shared store: it lands only in the
//! project's own copy (a hard link would instead share the inode and let that
//! write corrupt the shared base for every tenant). So the shared store stays
//! byte-identical, and concurrent same-project sandboxes serialise on their own
//! store's locks rather than contending on the shared one.
//!
//! Placement is atomic per store path: a path is copied into a unique temporary
//! sibling and then `rename`d into place, so a crash mid-copy — or a second
//! seed running concurrently — never leaves a half-written tree at a real
//! store-path name (which a later seed would wrongly see as already present and
//! skip forever). A path already present is left untouched, so re-seeding only
//! tops up what is missing without disturbing anything the project's own nix has
//! since written.
//!
//! The seed writes into a tree a cage holds read-write: another launch of the same
//! project may be running while this one seeds. So every write below `nix/` goes
//! through a descriptor for the directory the walk checked, never through a path
//! re-resolved at the write, and every entry is created exclusively, so a link the
//! cage planted fails the seed instead of being written through (see
//! [`hold_dir_chain`]). `nix-store` opens the same tree by name, so every run of it on
//! the tree is in a cage of its own, where a link in the tree reaches nothing of the
//! host's and nix and SQLite read the database the project's cage wrote with nothing
//! else of the host's in reach: the registration every seed runs ([`load_cage`]), and
//! `sbx gc`'s collection and deduplication ([`HeldStore`]). The collection searches the
//! store's roots, and some lead out of it (`gcroots/auto`, the `result` links a build in
//! the cage leaves in the project): what nix asks of the host about those is answered on
//! the host and staged in its cage ([`collection_standins`]). The project itself is not
//! mounted there, since its cage sees it through masks this one would not apply.
//!
//! The cage's nix reads and writes only this self-contained store; sbx's own seed
//! is the only reader of the shared store, and only ever reads its content paths
//! (which stay byte-identical) — though `nix-store --dump-db` may checkpoint the
//! shared database's write-ahead log, a benign fold-in that mutates no store path.
//!
//! Between launches, concurrency needs no lock of sbx's own. Two sandboxes of the same
//! project can seed at once: each path is placed by atomic rename, so a lost race is just a
//! redundant copy discarded — the winner's identical, content-addressed path is
//! already in place — and the database registration goes through `nix-store
//! --load-db`, whose concurrent merges serialise on the project database's own
//! SQLite locking (and a lost lock race under heavy parallel load is retried, the
//! merge being idempotent — so this needs no lock of sbx's own here either). The
//! broader case — a seed racing a live in-cage `nix build`, or
//! two agents building into one project store — rests on nix's own concurrent
//! store-access guarantee (that database locking plus the per-store-path `.lock`
//! files a build takes); it is nix's domain, not sbx's, and is not exercised here.
//! The only cost of not serialising the copies is wasted I/O: each concurrent *cold*
//! seed copies the closure before its rename, so the losers' copies are thrown away
//! — bounded by the base closure, and only on a project's first, cold launches (a
//! per-project seed lock is a possible future optimisation).
//!
//! Between a launch and `sbx gc` there is one ([`ProjectStoreLock`]): a collection deletes what a
//! seed has copied and not yet registered, so a launch holds it shared until its session is
//! recorded, and the collection holds it exclusive. A writer of one of the tree's locks holds it
//! shared while it writes ([`hold_store_of_lock`]), so a removal of the tree waits for it too.
//!
//! This module owns the per-project store's layout and its seed. The launcher seeds
//! it with the closure of the base userland and the project's tools, then binds it
//! read-write at `/nix` — so the cage runs from its own store and an agent's writes
//! land only there.

use crate::store::Layout;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Owner-only mode for the directories the seed creates while it fills them, and the
/// mode sbx's own runtime-tree directories keep for good. A store path's directories
/// are read-only (`0555`) in the shared store, and a copy created at that mode could
/// take no entry, so [`copy_recursive`] creates each one writable and restores the
/// source's mode once it is full: a placed store path ends up mode-identical to the
/// one it was copied from.
///
/// A path's content hash does not cover directory modes, so neither the mode a
/// directory is built at nor the one it is sealed to affects `nix-store --verify`;
/// the copied *files* keep their own modes ([`place_file`] sets each to its source's,
/// cloned or copied).
const DIR_MODE: u32 = 0o700;

/// A per-process counter feeding the unique temporary names the seed renames from
/// and the reflink probe. Combined with the pid it disambiguates concurrent seeds
/// — including a second same-project sandbox preparing at the same time.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// A project's own writable nix store, rooted under its runtime tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectStore {
    /// The `--store` argument: the directory containing the project's `nix/` tree.
    store_dir: PathBuf,
}

impl ProjectStore {
    /// The directory passed to `nix --store`, backing the sandbox's `/nix`.
    pub(crate) fn store_dir(&self) -> &Path {
        &self.store_dir
    }
}

/// What [`prepare`] runs nix with: `nix_store`, run on the host against the shared store, and the
/// cage the registration into the project's store runs in, started by `bwrap` in the launch's
/// resource scope (`limits`, under the name `slug`).
pub(crate) struct Engine<'a> {
    pub(crate) nix_store: &'a Path,
    pub(crate) bwrap: &'a Path,
    pub(crate) limits: &'a super::cgroup::Limits,
    pub(crate) slug: &'a str,
}

#[cfg(test)]
impl<'a> Engine<'a> {
    /// The engine a test seeds with: no limit of a configuration's own, under a test's name.
    pub(crate) fn for_tests(nix_store: &'a Path, bwrap: &'a Path) -> Self {
        static NO_OVERRIDE: super::cgroup::Limits = super::cgroup::Limits {
            memory_high: None,
            memory_max: None,
            tasks_max: None,
        };
        Self {
            nix_store,
            bwrap,
            limits: &NO_OVERRIDE,
            slug: "sbx-test",
        }
    }
}

/// The marker file recording a project's canonical path, beside its store under the runtime tree.
/// The id keying the tree is a one-way hash of that path, so this is what lets housekeeping
/// recognise a tree and reclaim it once the project directory is gone.
pub(crate) const PROJECT_MARKER: &str = "project";

/// A project's runtime tree directory, `<data>/projects/<id>` — the parent of its store, home,
/// synthetic identity, and locks. The single place that path is named, shared by the seed (which
/// records the marker) and by housekeeping (which reads it).
pub(crate) fn project_dir(layout: &Layout, project_id: &str) -> PathBuf {
    layout.data_dir().join("projects").join(project_id)
}

/// The per-project store directory for `project_id`, keyed on the same identity as
/// the rest of the project's runtime (home, synthetic identity, gcroots), so
/// housekeeping can reclaim it alongside them.
pub(crate) fn store_dir_for(layout: &Layout, project_id: &str) -> PathBuf {
    project_dir(layout, project_id).join("store")
}

/// Whether `project_id` already has a seeded store on disk. A project that was never launched has
/// none, so there is nothing to garbage-collect — and seeding one just to sweep it would be a heavy
/// (possibly networked) side effect, which is what lets `sbx gc` skip a never-launched directory
/// rather than materialise a store for it.
///
/// An error is not an absence: a tree that cannot be looked into may hold a store, and a sweep that
/// took it for one never launched would report nothing to reclaim.
pub(crate) fn store_exists(layout: &Layout, project_id: &str) -> io::Result<bool> {
    let store = store_dir_for(layout, project_id);
    store.try_exists().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "cannot look for `{}`: {e}",
                crate::diag::visible_path(&store)
            ),
        )
    })
}

/// An advisory lock serialising sbx's reads of the **shared** store against the shared-store
/// garbage collector. The seed below copies store paths out of the shared store *directly* — not
/// as a nix process — so nothing in nix stops a concurrent `nix-store --gc <shared>` from deleting
/// a path mid-copy and corrupting the project store it lands in. The seeder holds this **shared**
/// (so concurrent seeds never block each other); the collector holds it **exclusive** around the
/// whole `nix-store --gc`. Both sides call the same `flock`, so they serialise regardless of which
/// primitive nix uses internally (`flock` and POSIX `fcntl` locks occupy separate lock spaces and
/// do not interoperate). A cage can hold it too, as it can a project's store lock
/// ([`ProjectStoreLock`]) and under the same condition, so a side that waits names the file rather
/// than guessing who holds it. Dropping the guard closes the fd, releasing the lock.
pub(crate) struct SharedGcLock(
    // Held only for its `Drop`: closing the fd is what releases the `flock`. Never read.
    #[allow(dead_code)] std::fs::File,
);

/// The shared-store gc lock file — a top-level sibling of `store/`, `projects/`, and `gcroots/`, so
/// neither the dead-tree reaper nor the gcroot prune ever walks it.
fn shared_gc_lock_path(layout: &Layout) -> PathBuf {
    layout.data_dir().join(SHARED_GC_LOCK)
}

/// The name of the shared store's gc lock file in the data directory.
const SHARED_GC_LOCK: &str = "store-gc.lock";

fn acquire_shared_gc_lock(
    layout: &Layout,
    exclusive: bool,
    waiting: &dyn Fn(&Path),
) -> io::Result<SharedGcLock> {
    flock_at(&shared_gc_lock_path(layout), exclusive, Some(waiting)).map(SharedGcLock)
}

/// Open the lock file `path`, creating it owner-only and its parent with it, and `flock` it shared
/// or exclusive, blocking until the lock is granted. When it is busy and `waiting` is given, that
/// is called once with `path` before the wait, for the caller to say what it waits for.
///
/// The lock handed back is the one on the file at `path` when it was granted. A file unlinked while
/// this waited on it, with the tree that held it, carries a lock nobody else meets: whoever opens
/// `path` next creates a new file there and is granted its lock at once. So a grant on a file no
/// longer at `path` is let go, and the file now there is taken instead.
pub(crate) fn flock_at(
    path: &Path,
    exclusive: bool,
    waiting: Option<&dyn Fn(&Path)>,
) -> io::Result<fs::File> {
    flock_in(path, exclusive, waiting, Parent::Create)?
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// [`flock_at`] without the wait: the lock held, or `None` when another open of the file holds it.
/// For a claim that refuses rather than queues.
pub(crate) fn try_flock_at(path: &Path, exclusive: bool) -> io::Result<Option<fs::File>> {
    match try_flock_in(path, exclusive, Parent::Create)? {
        Attempt::Held(file) => Ok(Some(file)),
        Attempt::Busy => Ok(None),
        Attempt::Gone => Err(io::ErrorKind::NotFound.into()),
    }
}

/// [`try_flock_at`], exclusive, on a lock file that may not be there: [`Attempt::Gone`] then, which
/// is a lock nobody holds, and nothing is created. For a sweep that asks whether a tree is in use.
pub(crate) fn try_flock_there(path: &Path) -> io::Result<Attempt<fs::File>> {
    try_flock_in(path, true, Parent::Untouched)
}

/// What taking a lock does when the directory its file goes in is not there.
#[derive(Clone, Copy)]
enum Parent {
    /// Creates it, with the directories above it.
    Create,
    /// Takes no lock: the tree the lock belongs to is gone, and is not made again to hold one.
    Existing,
    /// Takes no lock, and none either where the lock file itself is not there: nothing is created.
    Untouched,
}

/// One attempt at a lock that does not wait.
pub(crate) enum Attempt<T> {
    /// The lock, held.
    Held(T),
    /// Another open of the file holds it.
    Busy,
    /// The directory of the lock file is not there ([`Parent::Existing`]), or the file itself
    /// ([`Parent::Untouched`]).
    Gone,
}

/// [`try_flock_at`] with what a missing directory means given as `parent`.
fn try_flock_in(path: &Path, exclusive: bool, parent: Parent) -> io::Result<Attempt<fs::File>> {
    use std::os::unix::io::AsRawFd;
    loop {
        let Some(file) = open_lock_file(path, parent)? else {
            return Ok(Attempt::Gone);
        };
        // SAFETY: `flock` on a valid owned fd; with `LOCK_NB` it returns at once, 0 when granted.
        if unsafe { libc::flock(file.as_raw_fd(), lock_op(exclusive) | libc::LOCK_NB) } != 0 {
            let busy = io::Error::last_os_error();
            return match busy.raw_os_error() {
                Some(libc::EWOULDBLOCK) => Ok(Attempt::Busy),
                _ => Err(busy),
            };
        }
        if lock_is_at(&file, path)? {
            return Ok(Attempt::Held(file));
        }
    }
}

/// [`flock_at`] with what a missing directory means given as `parent`: `None` when the lock's
/// directory is not there, or no longer is once the wait is over, under [`Parent::Existing`].
fn flock_in(
    path: &Path,
    exclusive: bool,
    waiting: Option<&dyn Fn(&Path)>,
    parent: Parent,
) -> io::Result<Option<fs::File>> {
    use std::os::unix::io::AsRawFd;
    if let Some(waiting) = waiting {
        match try_flock_in(path, exclusive, parent)? {
            Attempt::Held(file) => return Ok(Some(file)),
            Attempt::Gone => return Ok(None),
            Attempt::Busy => waiting(path),
        }
    }
    loop {
        let Some(file) = open_lock_file(path, parent)? else {
            return Ok(None);
        };
        // SAFETY: `flock` on a valid owned fd; it blocks until the lock is granted and returns 0
        // on success. The fd lives in the returned file, so the lock is held until the file is
        // dropped.
        if unsafe { libc::flock(file.as_raw_fd(), lock_op(exclusive)) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if lock_is_at(&file, path)? {
            return Ok(Some(file));
        }
    }
}

/// Whether the open lock file `file` is the one at `path`, rather than one unlinked since it was
/// opened, whose lock no later opener of `path` meets. The two are told apart by device and inode
/// number, which the unlinked file keeps for as long as `file` holds it open.
fn lock_is_at(file: &fs::File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let held = file.metadata()?;
    match fs::metadata(path) {
        Ok(now) => Ok(now.dev() == held.dev() && now.ino() == held.ino()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The lock file at `path`, created owner-only if absent, its parent with it under
/// [`Parent::Create`]; `None` under [`Parent::Existing`] when the parent is not there, and under
/// [`Parent::Untouched`] when the file is not.
fn open_lock_file(path: &Path, parent: Parent) -> io::Result<Option<fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    if let (Parent::Create, Some(dir)) = (parent, path.parent()) {
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(dir)?;
    }
    let opened = fs::OpenOptions::new()
        .create(!matches!(parent, Parent::Untouched))
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path);
    match opened {
        Ok(file) => Ok(Some(file)),
        Err(e) if !matches!(parent, Parent::Create) && e.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The `flock` operation for a shared or an exclusive hold.
fn lock_op(exclusive: bool) -> libc::c_int {
    if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    }
}

/// Take the shared-store gc lock **shared** — for a seed's read of the shared store. Many seeds may
/// hold it at once; only the exclusive collector blocks them, after `waiting` is given the lock
/// file.
pub(crate) fn lock_shared(layout: &Layout, waiting: &dyn Fn(&Path)) -> io::Result<SharedGcLock> {
    acquire_shared_gc_lock(layout, false, waiting)
}

/// Take the shared-store gc lock **exclusive** — for the shared-store collector, around the whole
/// gcroot prune and `nix-store --gc`. Blocks until every in-flight seed has released its shared
/// hold, after `waiting` is given the lock file, and blocks new seeds until the collection
/// finishes.
pub(crate) fn lock_exclusive(layout: &Layout, waiting: &dyn Fn(&Path)) -> io::Result<SharedGcLock> {
    acquire_shared_gc_lock(layout, true, waiting)
}

/// An advisory lock on one project's store, between the sbx runs that use it: a launch of the
/// project holds it shared ([`hold_project_store`]), `sbx gc` exclusive ([`lock_project_store`]).
///
/// A collection that runs while a launch seeds deletes what the seed has copied into the store and
/// not yet registered (`nix-store --gc` removes a path of the store directory nix does not hold
/// valid), and a cage started while it runs writes into a store being collected. `sbx gc` refuses
/// a store a live session of the project holds, but a session is recorded only once its launch
/// has seeded, so that refusal alone left the window open. With this lock, a collection that has
/// started finishes before a launch goes on, and one that starts later finds the launch's session
/// recorded, and refuses, or waits for a cage no session records (an `sbx upgrade` step), which
/// holds the lock for its whole run. It also keeps the collection's cages from running beside
/// another sbx run's on the store: nix names its temporary-roots file after its pid, which is the
/// same in every such cage ([`HeldStore`]).
///
/// What neither the lock nor that refusal sees is a cage that outlives the process its session
/// record names. A record lives as long as that process does ([`crate::session::Registry::list`]),
/// and a launch lets the lock go once its record is written (the launch path's `register`). A
/// supervisor killed in the first moments of a launch leaves its cage running: bubblewrap arms the
/// signal that ends the cage with it only at the end of the cage's setup. The scope sweep
/// ([`crate::sandbox::cgroup::sweep_stale_scopes`]) runs only as a launch starts, never in
/// `sbx gc`, and keeps a scope whose launcher is gone for as long as bubblewrap's monitor still
/// runs in it. `sbx gc` then reads the session as over and collects a store that cage still uses.
///
/// The file is beside the store in the project's runtime tree, where the project's marker is. No
/// cage writes there, but one whose project or a configured bind lies at or under sbx's data
/// directory sees read-only what that shows of it (the control-plane pins; a bind that only
/// contains the data directory shows an empty decoy in its place), and `flock` asks no write
/// access: a cage shown the file can hold the lock and keep the project's launches and its
/// collection waiting, as it can the shared store's. So the side that waits names the file rather
/// than guessing who holds it. Dropping the guard closes the file, releasing the lock.
pub(crate) struct ProjectStoreLock {
    // Held only for its `Drop`: closing the fd is what releases the `flock`. Never read.
    #[allow(dead_code)]
    file: fs::File,
    /// Its entry in [`HELD`], taken out when it is let go.
    held: (std::thread::ThreadId, PathBuf),
}

/// The store locks held, each by the thread that took it and its lock file: what a writer of one
/// of a tree's locks, on a thread that holds the tree's store lock already, does not ask for again
/// ([`hold_store_of_lock`]). It must not: under that thread's own exclusive hold, which `sbx gc`
/// keeps while it provisions what it keeps and pins a package found unpinned, a shared request on
/// another descriptor would wait on it for ever. By thread rather than by process, since the hold
/// that answers is in the asking thread's own calls; another thread's is a hold to wait for.
static HELD: std::sync::Mutex<Vec<(std::thread::ThreadId, PathBuf)>> =
    std::sync::Mutex::new(Vec::new());

impl ProjectStoreLock {
    /// `file`, holding the store lock at `path`, entered in [`HELD`] for the calling thread.
    fn held(file: fs::File, path: &Path) -> Self {
        let held = (std::thread::current().id(), path.to_path_buf());
        super::locks::locked(&HELD).push(held.clone());
        Self { file, held }
    }
}

impl Drop for ProjectStoreLock {
    fn drop(&mut self) {
        let mut held = super::locks::locked(&HELD);
        if let Some(at) = held.iter().position(|entry| *entry == self.held) {
            held.swap_remove(at);
        }
    }
}

/// The name of a project's store lock file in its runtime tree, the entry a removal of the tree
/// takes last ([`super::gc::reap_one`]).
pub(crate) const STORE_LOCK: &str = "store.lock";

/// The project store lock file of `project_id`.
fn project_store_lock_path(layout: &Layout, project_id: &str) -> PathBuf {
    project_dir(layout, project_id).join(STORE_LOCK)
}

/// The store lock, shared, of the project tree the lock file `lock_path` sits in, for a writer of
/// that lock ([`crate::store::hold_lock_for_write`]); `None` for a lock in no project's tree. A
/// removal of the tree holds it exclusive ([`lock_project_store`], [`try_lock_tree_store`]), so
/// the writer and the removal take turns, as a launch and the removal do ([`hold_project_store`]).
/// The tree is read off the lock's own path, so the two cannot name different trees; one removed
/// while this waited is set up again ([`flock_at`]), as the writer is about to write in it. `None`
/// as well on a thread that holds the tree's store lock already, in either mode ([`HELD`]): the
/// write is made under that hold.
pub(crate) fn hold_store_of_lock(
    layout: &Layout,
    lock_path: &Path,
) -> io::Result<Option<ProjectStoreLock>> {
    let projects = layout.data_dir().join("projects");
    let Some(tree) = lock_path
        .parent()
        .filter(|tree| tree.parent() == Some(projects.as_path()))
    else {
        return Ok(None);
    };
    let lock = tree.join(STORE_LOCK);
    let ours = (std::thread::current().id(), lock.clone());
    if super::locks::locked(&HELD).contains(&ours) {
        return Ok(None);
    }
    let waiting = |lock: &Path| crate::diag::note(&store_lock_wait_note(lock));
    flock_at(&lock, false, Some(&waiting)).map(|file| Some(ProjectStoreLock::held(file, &lock)))
}

/// What a taker of a project's store lock **shared**, a launch or a writer of one of the tree's
/// locks, says while it waits: the verbs that take it exclusive are the ones that remove from the
/// tree. The lock is a path under the data directory, which the environment places, and
/// `diag::note` keeps line breaks, so it is written the way [`crate::diag::visible_path`] writes
/// it.
pub(crate) fn store_lock_wait_note(lock: &Path) -> String {
    format!(
        "waiting for the project's store lock `{}`, which `sbx gc`, `sbx projects rm` \
         and `sbx app rm --purge` take while they remove what a launch provisions",
        crate::diag::visible_path(lock)
    )
}

/// Take `project_id`'s store lock **shared**, for a launch: from before it provisions until its
/// session is recorded, or for the whole run of a cage no session records. Launches of one project
/// hold it together; a verb holding it exclusive ([`lock_project_store`]) makes this wait, after
/// `waiting` is given the lock file. A launch that waited for a removal of the project's tree
/// takes the lock of the tree it sets up again ([`flock_at`]).
pub(crate) fn hold_project_store(
    layout: &Layout,
    project_id: &str,
    waiting: &dyn Fn(&Path),
) -> io::Result<ProjectStoreLock> {
    let path = project_store_lock_path(layout, project_id);
    flock_at(&path, false, Some(waiting)).map(|file| ProjectStoreLock::held(file, &path))
}

/// Take `project_id`'s store lock **exclusive**, for a verb that removes what a launch of the
/// project provisions (`sbx gc` on its store, `sbx projects rm` on its tree, `sbx app rm --purge`
/// on an app's trees in it): from before it looks for a live session until its removal is done.
/// It waits, after `waiting` is given the lock file, for every launch still holding the lock
/// shared, and every launch that comes after waits for it.
///
/// `None` when the project's tree is not there, or is gone once the lock is granted: a removal of
/// the tree that ran while this waited took the lock file with it. The tree is not made again to
/// hold a lock on, so a verb that waited behind a removal of the project finds nothing to act on,
/// and one that finds the tree set up again since then by a launch waits for that launch.
pub(crate) fn lock_project_store(
    layout: &Layout,
    project_id: &str,
    waiting: &dyn Fn(&Path),
) -> io::Result<Option<ProjectStoreLock>> {
    let path = project_store_lock_path(layout, project_id);
    let lock = flock_existing_at(&path, true, waiting)?;
    Ok(lock.map(|file| ProjectStoreLock::held(file, &path)))
}

/// [`flock_at`] on a lock file whose directory has to be there already: `None` when it is not, or
/// is gone once the wait is over. For a verb that takes the lock of a tree to act on that tree, and
/// must not make the tree again to hold a lock on.
pub(crate) fn flock_existing_at(
    path: &Path,
    exclusive: bool,
    waiting: &dyn Fn(&Path),
) -> io::Result<Option<fs::File>> {
    flock_in(path, exclusive, Some(waiting), Parent::Existing)
}

/// [`lock_project_store`] without the wait, on the project tree `tree`, for a sweep over the trees
/// that leaves one in use where it is rather than wait for it: [`Attempt::Busy`] when a launch of
/// the project, or a cage shown the lock file, holds it, [`Attempt::Gone`] when the tree is not
/// there.
pub(crate) fn try_lock_tree_store(tree: &Path) -> io::Result<Attempt<ProjectStoreLock>> {
    Ok(
        match try_flock_in(&tree.join(STORE_LOCK), true, Parent::Existing)? {
            Attempt::Held(file) => {
                Attempt::Held(ProjectStoreLock::held(file, &tree.join(STORE_LOCK)))
            }
            Attempt::Busy => Attempt::Busy,
            Attempt::Gone => Attempt::Gone,
        },
    )
}

/// A lock file under the data directory `data_dir` that an sbx run holds now, or `None` when none is
/// held: a project's store lock ([`ProjectStoreLock`]), or the shared store's, which a collection
/// of it keeps. For a verb that copies the whole data directory or leaves it for another, beside the
/// session registry: a launch still setting up, an `sbx upgrade` step and a collection work there
/// and are in no registry.
///
/// Asked **before** the registry is read. A launch lets its lock go once its session is recorded,
/// so one that does between the two questions is found by the second; in the other order it would
/// be found by neither.
///
/// Nothing is kept and nothing is created: a launch that comes next finds every lock free, and the
/// directory holds the entries it held. A lock that cannot be asked is an error that names it.
pub(crate) fn lock_in_use(data_dir: &Path) -> io::Result<Option<PathBuf>> {
    let naming = |path: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("{}: {e}", crate::diag::visible_path(path)),
        )
    };
    let projects = data_dir.join("projects");
    let mut locks = vec![data_dir.join(SHARED_GC_LOCK)];
    match fs::read_dir(&projects) {
        Ok(trees) => {
            for tree in trees {
                let tree = tree.map_err(|e| naming(&projects, e))?;
                locks.push(tree.path().join(STORE_LOCK));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(naming(&projects, e)),
    }
    for lock in locks {
        match try_flock_in(&lock, true, Parent::Untouched) {
            Ok(Attempt::Busy) => return Ok(Some(lock)),
            Ok(Attempt::Held(_) | Attempt::Gone) => {}
            // An entry of `projects` that is no tree holds no lock.
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => {}
            Err(e) => return Err(naming(&lock, e)),
        }
    }
    Ok(None)
}

/// [`lock_project_store`] for a verb that goes on only while the project still has a store (`sbx gc`
/// on the current project): the lock, once taken, or `None` when the store is gone by then.
///
/// The store is looked for **under** the lock. A check made before it races the verb that removes
/// the project's tree (`sbx projects rm`), which holds the same lock: a removal that ran while this
/// waited leaves no store, and a sweep that went on would seed it again only to collect it.
pub(crate) fn lock_existing_project_store(
    layout: &Layout,
    project_id: &str,
    waiting: &dyn Fn(&Path),
) -> io::Result<Option<ProjectStoreLock>> {
    let Some(lock) = lock_project_store(layout, project_id, waiting)? else {
        return Ok(None);
    };
    Ok(store_exists(layout, project_id)?.then_some(lock))
}

/// Record the project's canonical path in a durable marker beside its store, so a later `sbx gc`
/// can recognise this tree (`<id>` alone is a one-way hash) and reclaim it once the project
/// directory is gone. Written by [`super::atomicfile::write_atomic_mode`]: atomic, owner-only from
/// its first byte, and through a temporary created exclusively, never through a link at its name.
/// Overwritten each launch — the path is stable, so the write is idempotent. The path is stored as
/// raw bytes, no newline, so even a non-UTF-8 path round-trips exactly.
pub(crate) fn write_marker(layout: &Layout, project_id: &str, canonical: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    super::atomicfile::write_atomic_mode(
        &project_dir(layout, project_id).join(PROJECT_MARKER),
        canonical.as_os_str().as_bytes(),
        Some(0o600),
    )
}

/// Seed (or top up) `project_id`'s own store with the closure of `roots` from the
/// shared store and return it.
///
/// `roots` are the logical store paths the project references (its base userland
/// and declared tools). Their transitive closure is enumerated against the shared
/// store, those paths are placed into the project store — reflinked where the
/// filesystem supports copy-on-write, fully copied otherwise, each by atomic
/// rename — and exactly that closure is registered in the project store's database
/// with `nix-store --dump-db | --load-db`. The closure is the single source of
/// both the copy and the registration: every reference in every registered path
/// resolves to another path in the same set, so the seeded store is internally
/// consistent (`nix-store --verify` passes).
///
/// Both halves are idempotent: a path already present is skipped, unless it is what a
/// collection cut short left of one ([`unregistered`]), and `--load-db` merges into the
/// target database, so re-running tops up new closure paths without disturbing anything
/// the project's own nix has since written. The shared store is only ever read.
pub(crate) fn prepare(
    engine: &Engine<'_>,
    layout: &Layout,
    project_id: &str,
    roots: &[PathBuf],
) -> io::Result<ProjectStore> {
    let store_dir = store_dir_for(layout, project_id);
    // Before the first `nix-store` run, and before the early return below: `sbx gc` runs its own
    // `nix-store` calls on this store once this returns, so the check covers those too. Before the
    // walk to `store` as well: it gives back what the cage may have taken from the directories on
    // the way, and that walk cannot enter one without its search bit.
    ensure_nix_state(&store_dir)?;
    // Component-wise rather than `create_dir_all`, and held: everything under `store_dir/nix` is
    // bound read-write into the cage, so a component may be a symlink the cage left pointing
    // anywhere, or one it swaps in while this seed runs. See [`hold_dir_chain`]; the seed below
    // copies the whole base closure into this directory.
    let project_paths = hold_dir_chain(&store_dir, "store")?;

    // Enumerate the closure to copy and register. Passing no roots would make
    // `--dump-db` dump the *whole* shared database, so an empty request seeds
    // nothing rather than silently widening to everything.
    if roots.is_empty() {
        return Ok(ProjectStore { store_dir });
    }

    // Serialise this whole read of the shared store against the shared-store collector. The copy
    // below reads store paths directly (not as a nix process), so without this a concurrent
    // `nix-store --gc <shared>` could delete a path between the closure query and the copy — or
    // mid-copy — and leave this store with paths registered but truncated. Held shared, so
    // concurrent same-project (and cross-project) seeds never block each other; only the exclusive
    // collector does. Released when `_shared` drops at the end of this function.
    let _shared = lock_shared(layout, &|lock| {
        crate::diag::note(&seed_shared_lock_wait_note(lock))
    })?;
    let shared_store = layout.store_dir();
    let closure = closure_of(engine.nix_store, &shared_store, roots)?;

    // Probe once whether the project store's filesystem supports reflinks, rather
    // than attempting (and failing) a clone per file on a filesystem without them.
    let reflink_ok = supports_reflink(&project_paths);

    // Place each closure path: <shared>/nix/store/<p> -> <project>/nix/store/<p>,
    // each as a physically independent copy so an in-cage write cannot reach the
    // shared base, and atomically so a crash or a concurrent seed never leaves a
    // partial at a real store-path name.
    let shared_paths = shared_store.join("nix").join("store");
    let names = closure
        .iter()
        .map(|path| store_path_name(path))
        .collect::<io::Result<Vec<_>>>()?;
    // What opens the project's database does so through the `nix/` this holds rather than its path,
    // for its cage to bind ([`load_cage`]).
    let nix_dir = super::cagedir::hold_under(&store_dir, "nix", DIR_MODE)?;
    // A collection takes nothing a root leads to, so a launch whose roots are all there has nothing
    // to ask, which is every launch but the first after a change.
    let unregistered = match all_rooted(&store_dir, roots)? {
        true => HashSet::new(),
        false => unregistered(engine, &nix_dir, &project_paths, &names)?,
    };
    let all_cloned = reflink_ok
        & seed_paths(
            &shared_paths,
            &project_paths,
            &names,
            &unregistered,
            reflink_ok,
            &sync_filesystem_holding,
        )?;
    record_seed_mode(&store_dir, all_cloned)?;

    // Register exactly that closure in the project store's own database.
    load_db(engine, &shared_store, &store_dir, &nix_dir, &closure)?;

    // Root the seeded paths so a later `nix-store --gc` against this store keeps the base userland
    // and the project's tools while collecting only orphaned paths (a rolled-away flake build, an
    // abandoned in-cage install). Without a root, gc would see the whole seed as dead and delete
    // it, and so would an in-cage `nix-collect-garbage`.
    gcroot_roots(&store_dir, roots)?;

    Ok(ProjectStore { store_dir })
}

/// The note a seed gives before it waits for the shared store's lock. The lock file lies under
/// sbx's data directory, which the environment places, so it is named the way
/// [`crate::diag::visible_path`] writes it.
fn seed_shared_lock_wait_note(lock: &Path) -> String {
    format!(
        "waiting for the shared store's lock `{}`, which `sbx gc` takes while it collects the \
         shared store",
        crate::diag::visible_path(lock)
    )
}

/// The transitive closure of `roots` in `shared_store`, as logical store paths
/// (`/nix/store/<hash>-name`). `nix-store -qR` returns each root and every path it
/// references, so the result is closed under references — the property that makes
/// the registration in [`load_db`] internally consistent.
///
/// Read as bytes, and each line held to that shape ([`store_path_name`]) before anything is copied:
/// the copy and the registration both take the closure, and a line one of them passed over while
/// the other took it would leave the two disagreeing.
pub(crate) fn closure_of(
    nix_store: &Path,
    shared_store: &Path,
    roots: &[PathBuf],
) -> io::Result<Vec<PathBuf>> {
    use std::process::Command;
    let out = Command::new(nix_store)
        .env("NIX_REMOTE", "")
        .arg("--store")
        .arg(shared_store)
        .arg("--query")
        .arg("--requisites")
        .args(roots)
        .output()?;
    if !out.status.success() {
        return Err(requisites_failure(&out.stderr));
    }
    use std::os::unix::ffi::OsStrExt;
    out.stdout
        .split(|&byte| byte == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let path = Path::new(OsStr::from_bytes(line));
            store_path_name(path).map(|_| path.to_path_buf())
        })
        .collect()
}

/// The failure of the closure's query, with nix's reason from its `stderr` written on one line
/// the way [`super::resolver::one_line`] writes it: nix quotes the paths it fails on, the shared
/// store's under sbx's data directory among them, and a line break in one must not start a line
/// that reads as sbx's own.
fn requisites_failure(stderr: &[u8]) -> io::Error {
    io::Error::other(format!(
        "nix-store --query --requisites failed: {}",
        super::resolver::one_line(stderr)
    ))
}

/// The name of the store path `path`, `/nix/store/<name>`, which is what the seed copies, roots and
/// registers it by; a path of any other shape is refused.
fn store_path_name(path: &Path) -> io::Result<&OsStr> {
    use std::path::Component;
    let parts: Vec<Component<'_>> = path.components().collect();
    match parts.as_slice() {
        [
            Component::RootDir,
            Component::Normal(nix),
            Component::Normal(store),
            Component::Normal(name),
        ] if *nix == "nix" && *store == "store" => Ok(name),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("`{}` is not a store path", path.display()),
        )),
    }
}

/// Those of `names` that stand in the directory `project_paths` holds and that the project's
/// database does not know for whole paths.
///
/// A collection of the project's store takes a path out of the database before its files, so one
/// cut short leaves the path at its name with a part of them. Passed over for being there, and
/// registered with the rest of the closure, it would be a whole path to nix from then on.
///
/// Not every one of these is cut: a seed that is between its copies and their registration, or that
/// was stopped there, leaves whole ones. [`replace_atomically`] gives the same path for those.
///
/// The database is asked in the registration's cage, for the same reason ([`load_db`]). No answer
/// is none of them: the registration that follows opens the same database, and says what is wrong
/// with it.
fn unregistered(
    engine: &Engine<'_>,
    nix_dir: &OwnedFd,
    project_paths: &OwnedFd,
    names: &[&OsStr],
) -> io::Result<HashSet<OsString>> {
    let mut args = ["--check-validity", "--print-invalid"]
        .map(OsString::from)
        .to_vec();
    let asked = args.len();
    for name in names {
        if is_there(project_paths, name)? {
            args.push(Path::new("/nix/store").join(name).into());
        }
    }
    if args.len() == asked {
        return Ok(HashSet::new());
    }
    let mut ask = store_command(engine, nix_dir, &args)?;
    let what = "the project's store database";
    let Ok(out) = super::resolver::output_within(&mut ask, LOAD_TIME.said, what) else {
        return Ok(HashSet::new());
    };
    use std::os::unix::ffi::OsStrExt;
    Ok(out
        .stdout
        .split(|&byte| byte == b'\n')
        .filter_map(|line| store_path_name(Path::new(OsStr::from_bytes(line))).ok())
        .map(OsStr::to_os_string)
        .collect())
}

/// Whether the directory `dir` holds an entry `name`, whatever it is.
fn is_there(dir: &OwnedFd, name: &OsStr) -> io::Result<bool> {
    Ok(super::cagedir::entry(dir, name)?.symlink_metadata().is_ok())
}

/// How many store paths [`seed_paths`] copies before it flushes them and puts them in place. A flush
/// costs a few milliseconds however little it writes, so one for each path would be felt on a
/// closure of hundreds; one for all of them would leave an interrupted seed with nothing done, and
/// the whole copy under temporary names.
const SEED_BATCH: usize = 32;

/// Place the store paths `names` from `shared_paths` into the store directory `project_paths` holds,
/// each as a physically independent, atomically-placed copy. A path already present is left
/// untouched (top-up only), unless it is one of `unregistered` ([`unregistered()`]); otherwise it
/// is copied into a unique temporary sibling and moved into place by [`place_atomically`], so a
/// half-written tree only ever exists under the temporary name and a crash or a racing seed cannot
/// leave a partial at the real store-path name.
///
/// A power cut is a crash too, and a rename may reach the disk before what it renames: the path
/// would then be there with files that are empty, and every later seed would skip it for being
/// there. So what was copied is handed to `flush` before any of it takes its name, a batch at a time
/// ([`SEED_BATCH`]). A batch that was all cloned needs none: the kernel writes a file's data back
/// before it clones it.
///
/// Returns whether every file placed was cloned rather than copied ([`place_file`]); a path
/// already present places nothing, and counts as cloned.
fn seed_paths(
    shared_paths: &Path,
    project_paths: &OwnedFd,
    names: &[&OsStr],
    unregistered: &HashSet<OsString>,
    reflink_ok: bool,
    flush: &dyn Fn(&OwnedFd) -> io::Result<()>,
) -> io::Result<bool> {
    let mut all_cloned = true;
    let mut swept = false;
    for batch in names.chunks(SEED_BATCH) {
        let mut staged = Staged {
            dir: project_paths,
            waiting: Vec::new(),
        };
        let mut cloned = true;
        for &name in batch {
            let replaces = is_there(project_paths, name)?;
            if replaces && !unregistered.contains(name) {
                continue;
            }
            if !swept {
                discard_abandoned(project_paths);
                swept = true;
            }
            let mut tmp = std::ffi::OsString::from(format!(".tmp-{}-", unique()));
            tmp.push(name);
            cloned &= stage(&shared_paths.join(name), project_paths, &tmp, reflink_ok)?;
            staged.waiting.push((tmp, name, replaces));
        }
        if !cloned {
            flush(project_paths)?;
        }
        staged.place()?;
        all_cloned &= cloned;
    }
    Ok(all_cloned)
}

/// [`super::atomicfile::sync_filesystem_of`] for the directory `dir` holds.
fn sync_filesystem_holding(dir: &OwnedFd) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    super::atomicfile::sync_filesystem_of(Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())))
}

/// Store paths copied whole into the directory `dir` holds, each under its temporary name, with the
/// one it is waiting for and whether something stood there. What is still waiting when this goes is
/// discarded: a seed that ran out of space would otherwise leave it taking that space until
/// `sbx gc`.
struct Staged<'a> {
    dir: &'a OwnedFd,
    waiting: Vec<(OsString, &'a OsStr, bool)>,
}

impl Staged<'_> {
    /// Give each its name ([`place_atomically`], [`replace_atomically`]).
    fn place(mut self) -> io::Result<()> {
        while let Some((tmp, name, replaces)) = self.waiting.pop() {
            match replaces {
                true => replace_atomically(self.dir, &tmp, name)?,
                false => place_atomically(self.dir, &tmp, name)?,
            }
        }
        Ok(())
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        for (tmp, ..) in &self.waiting {
            discard(self.dir, tmp);
        }
    }
}

/// Discard what a seed that is gone left under temporary names in the directory `dir` holds: one
/// killed part-way leaves up to a batch of copies ([`SEED_BATCH`]), which nothing but `sbx gc` would
/// take away. One still running keeps its own, since the name carries its process ([`unique`]).
fn discard_abandoned(dir: &OwnedFd) {
    use std::os::fd::AsRawFd as _;
    let Ok(entries) = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let left_by: Option<u32> = name
            .to_str()
            .and_then(|n| n.strip_prefix(".tmp-")?.split('-').next()?.parse().ok());
        if left_by.is_some_and(|pid| !crate::session::pid_is_live(pid)) {
            discard(dir, &name);
        }
    }
}

/// Copy `src` into the entry `tmp` of the directory `dir` holds, a temporary name. Any stale `tmp` a
/// crashed seed left behind is cleared first: the system gives a process id again, and `unique()`
/// starts from it, so the name can be one that seed used, and a leftover store-path temp is a
/// *directory tree*. So it goes through the recursive `discard` (a no-op when absent), or
/// `copy_recursive`'s exclusive `mkdir` would fail EEXIST.
///
/// A copy that fails part-way is discarded too, as a placement that fails is ([`Staged`]). Except
/// where the copy met an entry already at a name it creates: that entry is one the cage made, and
/// the error says it is left for the user to see ([`already_there`]).
///
/// Returns whether every file was cloned rather than copied.
fn stage(src: &Path, dir: &OwnedFd, tmp: &OsStr, reflink_ok: bool) -> io::Result<bool> {
    discard(dir, tmp);
    copy_recursive(src, dir, tmp, reflink_ok).inspect_err(|e| {
        if e.kind() != io::ErrorKind::AlreadyExists {
            discard(dir, tmp);
        }
    })
}

/// Move the fully-copied `tmp` tree into place at its real store-path name `dest`, both entries of
/// the directory `dir` holds, by `rename`: atomic, so a reader only ever sees the complete tree or
/// nothing at the real name. Losing a race is success: if the rename fails but `dest` now exists,
/// another seed of the same project placed the identical, content-addressed path first, so the
/// now-redundant temp is discarded and success reported. Any other failure discards the temp and
/// propagates, leaving no partial behind.
fn place_atomically(dir: &OwnedFd, tmp: &OsStr, dest: &OsStr) -> io::Result<()> {
    let at = super::cagedir::entry(dir, dest)?;
    match fs::rename(super::cagedir::entry(dir, tmp)?, &at) {
        Ok(()) => Ok(()),
        Err(_) if at.symlink_metadata().is_ok() => {
            discard(dir, tmp);
            Ok(())
        }
        Err(e) => {
            discard(dir, tmp);
            Err(e)
        }
    }
}

/// Put the fully-copied `tmp` tree in the place of what stands at the store-path name `dest`, and
/// discard that. The two names are exchanged, so that `dest` names one or the other at every
/// instant: a cage of the project may be running on it, where a seed that ran beside this one had
/// not registered it yet. Where they cannot be, `dest` gone since or a filesystem with no such
/// operation, `tmp` is placed as any other is.
fn replace_atomically(dir: &OwnedFd, tmp: &OsStr, dest: &OsStr) -> io::Result<()> {
    let entry = |name| super::cagedir::entry(dir, name);
    if super::atomicfile::exchange(&entry(tmp)?, &entry(dest)?).is_err() {
        return place_atomically(dir, tmp, dest);
    }
    discard(dir, tmp);
    Ok(())
}

/// Recursively copy `from` to a fresh entry `name` of the directory `dir` holds: directories are
/// created owner-writable, filled through their own descriptor, then sealed to the mode of the
/// directory they were copied from; symlinks are recreated (never dereferenced); and regular files
/// are copied as physically independent copies ([`place_file`]). Anything else is refused rather
/// than opened: nix puts nothing else in a store path, and opening a FIFO would wait for a writer
/// that never comes. The entry must not exist yet: the caller copies into a unique temporary, and
/// in this tree an entry already at a name is one the cage made, so it fails the copy rather than
/// being written through.
///
/// Sealing is what gives a seeded path the shape nix gives its own (`0555`), so a stray
/// recursive delete meets the same refusal in a project's store as in the shared one,
/// and the two copies of a path differ in no attribute a walk can read. It is **not** a
/// boundary against the cage: the cage runs as the uid that owns these paths, and an
/// owner may `chmod` what it owns. What protects the shared store is that the cage never
/// holds it — the copy is physically independent ([`place_file`]) — never a mode.
///
/// Returns whether every regular file under `from` was cloned rather than copied.
fn copy_recursive(from: &Path, dir: &OwnedFd, name: &OsStr, reflink_ok: bool) -> io::Result<bool> {
    // `symlink_metadata` does not follow symlinks, so a store symlink is recreated
    // rather than dereferenced.
    let meta = from.symlink_metadata()?;
    let file_type = meta.file_type();
    let to = super::cagedir::entry(dir, name)?;
    if file_type.is_dir() {
        DirBuilder::new()
            .mode(DIR_MODE)
            .create(&to)
            .map_err(|e| already_there(dir, name, e))?;
        // Opened, never re-entered by name: a link swapped in after the `mkdir` fails this open,
        // by its path, and what is placed below goes into the directory it reached.
        let made = super::cagedir::open_entry_dir(dir, name)?;
        let mut cloned = true;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            cloned &= copy_recursive(&entry.path(), &made, &entry.file_name(), reflink_ok)?;
        }
        // After the entries, never before: a directory sealed read-only takes none. Through the
        // descriptor, so the mode lands on the directory that was filled.
        fs::File::from(made).set_permissions(meta.permissions())?;
        Ok(cloned)
    } else if file_type.is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(from)?, &to)
            .map_err(|e| already_there(dir, name, e))?;
        Ok(true)
    } else if file_type.is_file() {
        place_file(from, dir, name, reflink_ok)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "`{}` is not a file, a directory or a symlink, which is all a store path holds, so \
                 the seed does not copy it",
                crate::diag::visible_path(from)
            ),
        ))
    }
}

/// `e`, or, when it says the entry `name` of the directory `dir` holds was already there, the
/// error that names that entry by the path the user finds it at ([`super::cagedir::shown`]).
///
/// The copy creates every entry exclusively, and the kernel's answer, `File exists`, names
/// nothing. Below the temporary directory a copy starts with, an entry already there is one
/// something else made after that directory was, and a cage of the project writes this tree. At
/// that directory itself it may also be a leftover [`discard`] could not remove, so the error says
/// what is known: the entry was there, nothing was written through it, and it was left alone.
fn already_there(dir: &OwnedFd, name: &OsStr, e: io::Error) -> io::Error {
    if e.kind() != io::ErrorKind::AlreadyExists {
        return e;
    }
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "`{}` already exists where the seed creates a new entry, and nothing was written \
             through it. This tree is writable by a cage of this project, so the entry is left in \
             place for you to see",
            crate::diag::visible_path(&super::cagedir::shown(dir, name))
        ),
    )
}

/// Place one regular file at the entry `name` of the directory `dir` holds, as a physically
/// independent copy of `from`, so a later in-cage write to it can never reach `from` (the shared
/// store). When `reflink_ok`, it is cloned copy-on-write: the two share data extents until one is
/// written, then only the changed extent is copied, leaving `from` untouched, so the clone costs
/// no extra disk until a write. Otherwise (a filesystem without reflink, e.g. ext4) it is a full
/// content copy. Either way the result is a distinct inode with `from`'s mode.
///
/// The file is created exclusively (`O_CREAT | O_EXCL`), which fails on any entry already at that
/// name, a link included, instead of opening what the link names. This tree is the cage's, and a
/// create that followed a link the cage planted there would truncate and rewrite whatever file of
/// the user's it pointed at.
///
/// Returns `true` when the file was cloned, `false` when it was copied: a clone that fails on a
/// filesystem that supports them falls back to the copy, and the seed records that it did.
fn place_file(from: &Path, dir: &OwnedFd, name: &OsStr, reflink_ok: bool) -> io::Result<bool> {
    let mut src = fs::File::open(from)?;
    let mode = src.metadata()?.permissions();
    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(super::cagedir::entry(dir, name)?)
        .map_err(|e| already_there(dir, name, e))?;
    let cloned = reflink_ok && clone_into(&src, &dst).is_ok();
    if !cloned {
        // Whatever a failed clone left is cut first; a plain copy is independent on every
        // filesystem.
        dst.set_len(0)?;
        io::copy(&mut src, &mut dst)?;
    }
    dst.set_permissions(mode)?;
    Ok(cloned)
}

/// The file under a project's store directory that records how its store paths were seeded,
/// kept outside `store/nix`, the one part of the store bound into the cage, so nothing in the cage
/// writes it.
const SEED_MODE: &str = "seeded-by";

/// The lock [`record_seed_mode`] holds around its read and its write of [`SEED_MODE`], beside it.
/// Not the record itself, which a write replaces by a rename: a lock taken on it would hold the file
/// the name led to when it was opened, not the one a second seed opens.
const SEED_MODE_LOCK: &str = "seeded-by.lock";

/// How the store paths of the project tree at `tree_dir` were seeded: `Some(true)` when every file
/// was cloned from the shared store, `Some(false)` when any was copied, `None` for a tree with no
/// record (seeded before one was kept, or never seeded).
///
/// Read by the figure for what removing the tree gives back (`gc::Reclaim`), which turns on
/// exactly this: a cloned store shares its data with the shared one and returns none of it, a
/// copied one returns all of it. Recorded where the answer is known, so a reading command need not
/// probe the filesystem to guess it.
pub(crate) fn seed_mode(tree_dir: &Path) -> Option<bool> {
    match fs::read_to_string(tree_dir.join("store").join(SEED_MODE))
        .ok()?
        .trim()
    {
        "reflink" => Some(true),
        "copy" => Some(false),
        _ => None,
    }
}

/// Record how this seed placed its paths, once any copy has made the store a mix: a store that ever
/// took a copied file stays recorded as copied, since those bytes are its own whatever later seeds
/// clone. Written only when the record changes, so a launch that seeds nothing new rewrites nothing.
///
/// The read and the write are made under [`SEED_MODE_LOCK`]. Two launches of the project seed at
/// once, and without it both could read the record before either wrote it, each writing what it
/// saw: a seed that cloned every file then wrote `reflink` over the `copy` of one that had to copy,
/// and the tree's reclaimable figure lost those bytes. Nothing else is taken while it is held.
fn record_seed_mode(store_dir: &Path, all_cloned: bool) -> io::Result<()> {
    let _held = flock_at(
        &store_dir.join(SEED_MODE_LOCK),
        true,
        Some(&|lock| crate::diag::note(&seed_mode_lock_wait_note(lock))),
    )?;
    let path = store_dir.join(SEED_MODE);
    let before = fs::read_to_string(&path).ok();
    let now = match before.as_deref().map(str::trim) {
        Some("copy") => "copy",
        _ if all_cloned => "reflink",
        _ => "copy",
    };
    if before.as_deref().map(str::trim) == Some(now) {
        return Ok(());
    }
    super::atomicfile::write_atomic(&path, format!("{now}\n").as_bytes())
}

/// The note a seed gives before it waits for the lock on its record of how the project's store was
/// seeded. The lock file lies under sbx's data directory, which the environment places, so it is
/// named the way [`crate::diag::visible_path`] writes it.
fn seed_mode_lock_wait_note(lock: &Path) -> String {
    format!(
        "waiting for `{}`, which another launch of this project holds while it records how the \
         project's store was seeded",
        crate::diag::visible_path(lock)
    )
}

/// Clone `src`'s contents into `dst` copy-on-write, via the `FICLONE` ioctl (contents
/// only: the mode is the caller's to set). Fails when the filesystem does not support
/// reflinks, so the caller can fall back to a plain copy.
fn clone_into(src: &fs::File, dst: &fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: both descriptors are valid for the call; FICLONE reads from `src` and
    // replaces `dst`'s contents, touching no Rust-owned memory.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the filesystem of the directory `dir` holds supports reflinks, probed with a
/// throwaway clone (both files on the same filesystem as the seed's destination). A probe
/// that could not be carried out counts as "no", which is what a caller about to copy
/// needs: it cannot reflink into a directory it cannot write to either. A caller that
/// must tell the two apart wants [`reflink_verdict`].
fn supports_reflink(dir: &OwnedFd) -> bool {
    let (src, dst) = probe_names();
    match (
        super::cagedir::entry(dir, &src),
        super::cagedir::entry(dir, &dst),
    ) {
        (Ok(src), Ok(dst)) => probe_reflink(&src, &dst) == Some(true),
        _ => false,
    }
}

/// Whether `dir`'s filesystem supports reflinks, or `None` when the probe could not be
/// carried out at all — the directory is not writable, so nothing was learned about the
/// filesystem.
pub(crate) fn reflink_verdict(dir: &Path) -> Option<bool> {
    let (src, dst) = probe_names();
    probe_reflink(&dir.join(src), &dir.join(dst))
}

/// The two names a reflink probe writes, unique per call (pid + counter) so a concurrent
/// same-project seed never collides on them.
fn probe_names() -> (std::ffi::OsString, std::ffi::OsString) {
    (
        format!(".reflink-probe-src-{}", unique()).into(),
        format!(".reflink-probe-dst-{}", unique()).into(),
    )
}

/// The probe behind [`supports_reflink`] and [`reflink_verdict`]: write `src`, clone it into
/// `dst`, and remove both before returning. Only the write's failure is inconclusive: once the
/// source exists, the clone's outcome is the filesystem's answer.
///
/// Both files are created exclusively, so an entry already at either name, a link included, is
/// never opened through. One a crashed probe of an earlier process left there (the counter is
/// process-local) is removed first, which unlinks the entry itself and never what it names.
fn probe_reflink(src: &Path, dst: &Path) -> Option<bool> {
    use std::io::Write as _;
    let _ = fs::remove_file(src);
    let _ = fs::remove_file(dst);
    let exclusive = |write_only: bool| {
        let mut options = fs::OpenOptions::new();
        options.read(!write_only).write(true).create_new(true);
        options
    };
    let verdict = exclusive(false)
        .open(src)
        .and_then(|mut f| f.write_all(b"probe").map(|()| f))
        .ok()
        .map(|from| {
            exclusive(true)
                .open(dst)
                .is_ok_and(|to| clone_into(&from, &to).is_ok())
        });
    let _ = fs::remove_file(src);
    let _ = fs::remove_file(dst);
    verdict
}

/// A token unique to this process and call, for temporary names that must not
/// collide with a concurrent seed's.
fn unique() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Remove the temporary placement `name` from the directory `dir` holds, whether it ended up a
/// directory tree or a single file or symlink. Goes through [`super::gc::remove_child`], which
/// removes by descriptor at every depth, unlinks a link rather than following it, and adds write
/// to each directory as it descends: a temp [`copy_recursive`] finished is sealed read-only like
/// the store path it is about to become, and a plain `remove_dir_all` cannot empty such a
/// directory. Best effort, since a leftover only wastes disk and never corrupts the store (it never
/// carries a real store-path name), but a leftover that survived *would* fail the next seed of
/// that path, whose exclusive `mkdir` meets it as `EEXIST`.
fn discard(dir: &OwnedFd, name: &OsStr) {
    let _ = super::gc::remove_child(dir, name);
}

/// Register `closure` into the project store's database by piping the shared
/// store's registrations for exactly those paths (`nix-store --dump-db <closure>`)
/// into `nix-store --load-db` against the project store. Dumping the closure — not
/// the roots — is what makes the result consistent: every reference recorded in a
/// path's registration is itself a registered path. `--load-db` initialises the
/// database when the store is fresh and *merges* into a non-empty one, preserving
/// paths the project's own nix has registered — so this serves both the first seed
/// and a later top-up. Daemonless (`NIX_REMOTE` empty), like every other store
/// operation.
///
/// The two halves run apart. The dump reads the shared store, which no cage writes, on the host.
/// The load opens the project's store, which a cage of the project writes at will and may be
/// rewriting while this runs, so it runs in a cage of its own ([`load_cage`]) over `nix_dir`, the
/// project's `nix/` as [`prepare`] holds it: a link planted anywhere in that tree leads into the
/// load's cage, never to a file of the user's.
fn load_db(
    engine: &Engine<'_>,
    shared_store: &Path,
    store_dir: &Path,
    nix_dir: &OwnedFd,
    closure: &[PathBuf],
) -> io::Result<()> {
    retry_load(store_dir, || {
        load_db_once(engine, shared_store, store_dir, nix_dir, closure)
    })
}

/// [`load_db`]'s attempts at the registration into `store_dir`, each made by `attempt`.
///
/// A failed attempt is followed by [`ensure_nix_state`] again. A cage of the project running while
/// the seed ran can replace a name the first check passed, and nix then fails on it inside the
/// registration's cage, naming it as that cage sees it. The second check names it on the host and
/// refuses the store, and its refusal is not retried. A failure the check does not explain keeps
/// nix's reason.
fn retry_load(store_dir: &Path, mut attempt: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    // Retry a lost lock race. Several sandboxes of the same project can seed at once, and the
    // `--load-db` merge serialises on the project database's own lock (SQLite); under heavy
    // parallel load one attempt can exhaust nix's internal busy timeout and exit with the database
    // locked. The predicate deliberately retries ANY `--load-db`-half failure, not only a
    // recognized "locked" message — matching nix's exact lock wording would be fragile, and the
    // merge is idempotent (re-loading the same closure re-registers already-present paths as a
    // no-op), so a bounded retry is harmless even for a non-lock error: a genuinely broken seed (a
    // malformed dump) simply exhausts the small attempt budget and then fails, its captured reason
    // surfaced. The `--load-db` marker only distinguishes the load half from the dump half, and the
    // kind keeps a refusal out of the retries whatever its words.
    retry_transient(
        LOAD_DB_ATTEMPTS,
        || attempt().map_err(|e| refused_since(store_dir, e)),
        |e| e.kind() == io::ErrorKind::Other && e.to_string().contains("--load-db"),
    )
}

/// `failed`, or the refusal [`ensure_nix_state`] now makes of `store_dir`, when it makes one. Only a
/// refusal replaces `failed`: an error the check meets on its way is not the registration's reason.
fn refused_since(store_dir: &Path, failed: io::Error) -> io::Error {
    match ensure_nix_state(store_dir) {
        Err(refusal) if refusal.kind() == io::ErrorKind::InvalidData => refusal,
        _ => failed,
    }
}

/// How many times [`load_db`] attempts the registration merge before giving up. Small: a lost lock
/// race clears in well under a second, and a deterministic failure exhausts the budget promptly.
const LOAD_DB_ATTEMPTS: u32 = 6;

/// How long one registration may take. The load reads and writes a database the project's cage may
/// hold open, or have filled with what keeps SQLite busy for ever, and the launch waits for it
/// holding the shared store's lock, which `sbx gc` waits for in turn. Wide, for a first seed on a
/// slow disk.
const LOAD_TIME: LoadTime = LoadTime {
    said: Duration::from_secs(10),
    most: Duration::from_secs(600),
};

/// The time a registration's load has ([`LOAD_TIME`]).
#[derive(Clone, Copy)]
struct LoadTime {
    /// After this long, the launch says what it is waiting for.
    said: Duration,
    /// After this long, the load is stopped.
    most: Duration,
}

/// How often a load that runs is looked at. Short, since every launch waits for one.
const LOAD_POLL: Duration = Duration::from_millis(2);

/// How much of what a load says is kept: nix's reason comes at once.
const LOAD_STDERR: usize = 64 * 1024;

/// What a launch says of a registration into `store_dir` that takes long ([`LoadTime::said`]).
fn long_load_note(store_dir: &Path) -> String {
    format!(
        "still registering what this launch seeded into `{}`: a session of the project that is \
         writing the database there makes it wait",
        crate::diag::visible_path(store_dir)
    )
}

/// The failure of a registration into `store_dir` stopped after `most`. Of kind `TimedOut`, which
/// [`retry_load`] does not try again. The way out it names is the database alone, which the next
/// registration makes anew: the store paths beside it are read-only, and `rm` stops on them.
fn load_out_of_time(store_dir: &Path, most: Duration) -> io::Error {
    let shown = crate::diag::visible_path;
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "registering what was seeded into `{}` did not end within {} seconds. A session of \
             this project may be holding the database there: stop it, and launch again. If no \
             session is running, what a cage wrote in the database keeps nix from ending: remove \
             the directory `{}`, and the next launch makes it again, without what was installed \
             from inside the cage",
            shown(store_dir),
            most.as_secs(),
            shown(&store_dir.join("nix/var/nix/db"))
        ),
    )
}

/// One `--dump-db | --load-db` registration pass (see [`load_db`], which retries this on a lost
/// lock race). The `--load-db` half's stderr is captured so a failure carries nix's reason (a
/// locked database vs. a real error) — surfaced to the caller after the retry budget is spent.
fn load_db_once(
    engine: &Engine<'_>,
    shared_store: &Path,
    store_dir: &Path,
    nix_dir: &OwnedFd,
    closure: &[PathBuf],
) -> io::Result<()> {
    let mut dump = std::process::Command::new(engine.nix_store);
    dump.env("NIX_REMOTE", "")
        .arg("--store")
        .arg(shared_store)
        .arg("--dump-db")
        .args(closure);
    // Built before the dump starts, so a registration cage that cannot be built leaves nothing
    // running.
    let load = store_command(engine, nix_dir, &["--load-db".into()])?;
    let slow = || crate::diag::note(&long_load_note(store_dir));
    let (dump_status, load) =
        run_piped(dump, load, LOAD_TIME, &slow).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => load_out_of_time(store_dir, LOAD_TIME.most),
            _ => e,
        })?;
    // Attribute the failure to the LOAD half first, with its captured stderr — it is the consumer,
    // and every real failure is best explained by its reason: a lock loss makes `load` exit
    // non-zero after draining (dump exits 0), and a `load` that dies *early* makes `dump` then hit
    // EPIPE and also fail — checking dump first there would misattribute the death to dump and
    // discard load's captured root cause. A bare dump failure is reported only when load itself did
    // not fail, which for a truncated/failed dump is effectively never. It does not name
    // `--load-db`, so it is not retried.
    if !load.status.success() {
        return Err(load_db_failure(&load.stderr));
    }
    if !dump_status.success() {
        return Err(io::Error::other("nix-store --dump-db failed"));
    }
    Ok(())
}

/// The failure of the registration's `--load-db`, with nix's reason from its `stderr` when it gives
/// one, written on one line the way [`super::resolver::one_line`] writes it: nix quotes the paths
/// it fails on, and a line break in one must not start a line that reads as sbx's own. Of kind
/// `Other` and naming `--load-db`, which is what [`retry_load`] retries.
fn load_db_failure(stderr: &[u8]) -> io::Error {
    let reason = super::resolver::one_line(stderr);
    io::Error::other(if reason.is_empty() {
        "nix-store --load-db failed".to_string()
    } else {
        format!(
            "nix-store --load-db failed (it sees the project's store at `{LOAD_ROOT}`): {reason}"
        )
    })
}

/// Run `load` reading what `dump` writes, and return how `dump` and `load` exited and what `load`
/// wrote to its stderr. `dump`'s stderr is the caller's.
///
/// A `load` that takes long is told to the caller through `slow`, once, and one that is past `time`
/// is killed, which fails with [`io::ErrorKind::TimedOut`]. It is a cage's bwrap, and everything in
/// the cage goes with it ([`super::cagewait`]).
///
/// The reader consumes the pipe directly, and the writer is waited for once the reader has finished.
/// This process keeps no copy of the reading end by then: `load`'s command holds one for as long as
/// it lives, so it is dropped first. A reader that never reads, it would leave a `dump` larger than
/// the pipe holds waiting for room forever after a `load` that ended early, where the kernel tells a
/// writer nobody reads that it is so (`EPIPE`).
///
/// The writer is waited for on every path: a `load` that cannot be started, or that was killed,
/// reads nothing, so `dump` is killed and then reaped rather than left running, or unreaped once it
/// ends.
fn run_piped(
    mut dump: std::process::Command,
    load: std::process::Command,
    time: LoadTime,
    slow: &dyn Fn(),
) -> io::Result<(std::process::ExitStatus, Loaded)> {
    use std::process::Stdio;
    let mut dump = dump
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    #[expect(
        clippy::expect_used,
        reason = "the child was spawned with `stdout(Stdio::piped())` just above and nothing \
                  takes the handle first"
    )]
    let dump_out = dump.stdout.take().expect("stdout was requested as a pipe");
    let ran = run_load(load, dump_out.into(), time, slow);
    if ran.is_err() {
        let _ = dump.kill();
    }
    let dumped = dump.wait();
    let load = ran?;
    Ok((dumped?, load))
}

/// How a load ended, and what it wrote to its stderr.
struct Loaded {
    status: std::process::ExitStatus,
    stderr: Vec<u8>,
}

/// Run `load` on `dump`, within `time`, for [`run_piped`]. The command is this function's own, so
/// the reading end of the pipe it holds is gone once this returns.
fn run_load(
    mut load: std::process::Command,
    dump: std::process::Stdio,
    time: LoadTime,
    slow: &dyn Fn(),
) -> io::Result<Loaded> {
    use super::cagewait::{drain_capped, nap, wait_capped};
    use std::process::Stdio;
    let mut child = load
        .stdin(dump)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let said = child.stderr.take();
    // Read while it runs: a load that filled the pipe would wait for a reader until it is killed.
    let reader = std::thread::spawn(move || {
        said.map(|mut said| drain_capped(&mut said, LOAD_STDERR).0)
            .unwrap_or_default()
    });
    let started = Instant::now();
    while started.elapsed() < time.said && matches!(child.try_wait(), Ok(None)) {
        nap(LOAD_POLL, started + time.said);
    }
    if matches!(child.try_wait(), Ok(None)) {
        slow();
    }
    let (status, out_of_time) = wait_capped(&mut child, started + time.most, LOAD_POLL)?;
    if out_of_time {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let stderr = reader.join().unwrap_or_default();
    Ok(Loaded { status, stderr })
}

/// Where the registration's cage sees the project's store: the `--store` it names, with the
/// project's `nix/` bound below it.
const LOAD_ROOT: &str = "/project";

/// Where the registration's cage sees `nix-store`. nix is one binary that acts on the name it was
/// started under, so the destination keeps that name.
const LOAD_ENGINE: &str = "/bin/nix-store";

/// A `nix-store` run of the seed's over the project's store, given `args`, ready to start: the cage
/// [`load_cage`] describes, with the mandatory syscall filters, in the launch's resource scope, and
/// holding a copy of `nix_dir` for bwrap to bind. A copy per call, since a command gives up what it
/// holds when it is spent and [`load_db`] may make several.
///
/// In the scope because what runs is nix and SQLite over a database a project's cage wrote, which
/// is a program sbx did not write reading what a project chose, the way mise reads a project's
/// files.
fn store_command(
    engine: &Engine<'_>,
    nix_dir: &OwnedFd,
    args: &[OsString],
) -> io::Result<std::process::Command> {
    use std::os::fd::AsRawFd;
    let held = fs::File::from(nix_dir.try_clone()?);
    let spec = load_cage(engine.nix_store, held.as_raw_fd(), args)?;
    caged_command(engine, held, &spec)
}

/// `spec` ready to start: composed with the mandatory syscall filters, in the launch's resource
/// scope, and holding `held`, the project's `nix/` the spec binds, until bwrap has it.
fn caged_command(
    engine: &Engine<'_>,
    held: fs::File,
    spec: &super::spec::SandboxSpec,
) -> io::Result<std::process::Command> {
    let mut cage = super::argv::compose(engine.bwrap, spec)?.limited(|bwrap, argv| {
        super::cgroup::wrap(
            bwrap,
            argv,
            engine.limits,
            &format!("{}-store", engine.slug),
        )
    });
    cage.hand(held);
    Ok(cage.into_command())
}

/// The cage the registration into a project's store runs in, and the question before it
/// ([`unregistered`]): [`store_cage`], with the store at [`LOAD_ROOT`].
///
/// What a link the project's cage planted in that tree can reach is decided by this mount
/// namespace: an absolute target, or a relative one that climbs out of the tree, resolves in here,
/// where nothing else of the host's is writable. The descriptor fixes `nix/` itself, which the
/// project's cage cannot replace, being where its own `/nix` is mounted.
fn load_cage(
    nix_store: &Path,
    nix_dir: std::os::fd::RawFd,
    args: &[OsString],
) -> io::Result<super::spec::SandboxSpec> {
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    store_cage(nix_store, nix_dir, Path::new(LOAD_ROOT), Vec::new(), &args)
        .map_err(|e| io::Error::other(format!("cannot build the store registration's cage: {e}")))
}

/// A cage `nix_store` runs in against a project's store, given `args` after `--store`: no network,
/// the host's userland and `/nix/store` read-only for an engine that loads its libraries from
/// either, `nix_store` at [`LOAD_ENGINE`], and the project's `nix/`, open as `nix_dir`, the one
/// writable thing of the host's, at `root`'s `nix`. That bind comes after the private `/tmp`, so a
/// store under `/tmp` is not hidden by it, and `standins` come last ([`collection_standins`]). nix
/// needs a home of its own; the private tmpfs is enough.
fn store_cage(
    nix_store: &Path,
    nix_dir: std::os::fd::RawFd,
    root: &Path,
    standins: Vec<super::spec::Mount>,
    args: &[&OsStr],
) -> Result<super::spec::SandboxSpec, String> {
    use super::spec::{Mount, NetPolicy, SandboxSpec};
    let mut mounts = super::selfcage::userland();
    mounts.extend([
        Mount::RoBindTry {
            src: "/nix/store".into(),
            dest: "/nix/store".into(),
        },
        Mount::RoBind {
            src: nix_store.into(),
            dest: LOAD_ENGINE.into(),
        },
        Mount::Proc {
            dest: "/proc".into(),
        },
        Mount::Dev {
            dest: "/dev".into(),
        },
        Mount::Tmpfs {
            dest: "/tmp".into(),
        },
        // Through the descriptor's own link, which names the directory it was opened on.
        Mount::Bind {
            src: format!("/proc/self/fd/{nix_dir}").into(),
            dest: root.join("nix"),
        },
    ]);
    mounts.extend(standins);
    let env = vec![
        ("HOME".to_string(), "/tmp".to_string()),
        ("NIX_REMOTE".to_string(), String::new()),
    ];
    let mut cmd = vec![
        std::ffi::OsString::from(LOAD_ENGINE),
        std::ffi::OsString::from("--store"),
        root.as_os_str().to_os_string(),
    ];
    cmd.extend(args.iter().map(|arg| arg.to_os_string()));
    SandboxSpec::new("/".into(), mounts, env, NetPolicy::Isolated, cmd)
        .map_err(|e| format!("{e:?}"))
}

/// A project's store held for `sbx gc`'s `nix-store` runs, each in a cage of its own
/// ([`HeldStore::command`]): its `nix/` is open here, so every run binds the directory that was
/// checked rather than whatever the name holds by then.
///
/// The cage is the registration's, with the store at its own path rather than at [`LOAD_ROOT`]: a
/// root whose target is relative is resolved by nix against the root's own directory, and the
/// answer must be the one the host would give. What the search for roots asks of the host outside
/// the store is staged in the cage ([`collection_standins`]).
///
/// Two answers differ from a run on the host. The runtime roots nix finds in `/proc` are the
/// cage's own processes rather than the host's, which counted only while a session of the project
/// ran, and `sbx gc` refuses that. And nix names its temporary-roots file after its pid, which is
/// the same in every such cage, so creating one unlinks another of that name as stale. `sbx gc`
/// holds the project's store lock exclusive while these run ([`lock_project_store`]), so no other
/// sbx run on the store has such a file then: a launch waits, an `sbx upgrade` step has ended, a
/// session is refused. A cage that outlived the record of its session is the writer left.
pub(crate) struct HeldStore<'a> {
    engine: &'a Engine<'a>,
    store_dir: &'a Path,
    nix_dir: OwnedFd,
}

impl<'a> HeldStore<'a> {
    /// Hold `store_dir`'s `nix/`, refusing a link on the way to it.
    pub(crate) fn hold(engine: &'a Engine<'a>, store_dir: &'a Path) -> io::Result<Self> {
        let nix_dir = super::cagedir::open_beneath(store_dir, Path::new("nix"))?;
        Ok(Self {
            engine,
            store_dir,
            nix_dir,
        })
    }

    /// The store's directory, the `--store` every run names.
    pub(crate) fn store_dir(&self) -> &Path {
        self.store_dir
    }

    /// `nix-store --store <store> <args>` ready to start in the collection's cage, with the
    /// stand-ins for what the search for roots asks of the host when `roots`
    /// ([`collection_standins`]): a run that searches them and does not have them finds the
    /// indirect roots stale, unlinks them, and collects their builds, a dry run included.
    pub(crate) fn command(
        &self,
        args: &[&OsStr],
        roots: bool,
    ) -> io::Result<std::process::Command> {
        use std::os::fd::AsRawFd;
        let standins = if roots {
            collection_standins(self.store_dir)?
        } else {
            Vec::new()
        };
        let held = fs::File::from(self.nix_dir.try_clone()?);
        let spec = store_cage(
            self.engine.nix_store,
            held.as_raw_fd(),
            self.store_dir,
            standins,
            args,
        )
        .map_err(|e| io::Error::other(format!("cannot build the store collection's cage: {e}")))?;
        caged_command(self.engine, held, &spec)
    }
}

/// How many entries [`collection_standins`] reads under a project's `gcroots/` and `profiles/`, and
/// how deep it goes. nix lays them out a few levels deep (`gcroots/auto/<name>`,
/// `profiles/per-user/<user>/<profile>`) and a seed adds one root per path it roots.
const ROOTS_READ_MAX: usize = 65_536;
const ROOTS_DEPTH_MAX: usize = 16;

/// How many stand-ins the collection's cage takes: each is a few arguments to bwrap, and one that
/// stands for something other than a link is a mount.
const STANDINS_MAX: usize = 1024;

/// What a stand-in for a link the host holds points at when the host's own does not name a store
/// path: any name that is none gives nix the answer the host's gave.
const NOT_A_STORE_PATH: &str = "/.sbx-not-a-store-path";

/// Where the collection's cage keeps something of its own, and so cannot stand in for the host:
/// a root whose target falls there refuses the collection.
const CAGE_OWN: &[&str] = &[
    "/proc",
    "/dev",
    "/bin",
    "/lib",
    "/lib64",
    "/etc/ld.so.cache",
];

/// What the collection's cage holds from the host unchanged: a target there gets the host's answer
/// without a stand-in.
const CAGE_FROM_HOST: &[&str] = &["/usr", "/nix/store"];

/// Where [`store_cage`] mounts something, the store's own `nix/` aside: a target on the way to one
/// of them is a directory in the cage, made by bwrap.
const CAGE_MOUNTS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/etc/ld.so.cache",
    "/nix/store",
    LOAD_ENGINE,
    "/proc",
    "/dev",
    "/tmp",
];

/// The answers to what nix's search for gc roots asks of the host outside the project's store,
/// staged as mounts for the collection's cage, so its nix decides as one on the host would with
/// nothing of the host's in reach but those answers.
///
/// The search (`LocalStore::findRoots`, nix 2.34) walks `gcroots/` and `profiles/` without following
/// a linked directory. For each link it makes the link's target absolute against the link's own
/// directory and normalises it lexically; a target naming a store path is a root and asks nothing
/// more. Otherwise the target is looked at without being followed: missing, and the link is under
/// `gcroots/auto`, nix unlinks the link as stale; a link itself, its own target is a root when it
/// names a store path; anything else, nothing. Those are the answers staged: a link to the same
/// target where it names a store path and to [`NOT_A_STORE_PATH`] otherwise, an empty directory
/// for anything else that is there, and nothing for what is missing. A target inside the store
/// needs none, since the cage holds the store at its own path, nor one under [`CAGE_FROM_HOST`].
///
/// Refused, rather than staged from a view nix on the host would not have: a target under
/// [`CAGE_OWN`], one on the way to what the cage mounts that is not a directory on the host, one
/// below another target the host holds as a link, an answer the host gives as an error other than
/// "missing", more entries than [`ROOTS_READ_MAX`] or deeper than [`ROOTS_DEPTH_MAX`], and more
/// stand-ins than [`STANDINS_MAX`]. A root left out would be a live build collected. The walk goes
/// through descriptors ([`super::cagedir::open_beneath`], [`super::cagedir::open_entry_dir`]), so a
/// link the project's cage left on the way refuses it too.
fn collection_standins(store_dir: &Path) -> io::Result<Vec<super::spec::Mount>> {
    use super::spec::Mount;
    use std::os::fd::AsRawFd;
    let tree = store_dir.join("nix");
    let mut found: std::collections::BTreeMap<PathBuf, Option<PathBuf>> =
        std::collections::BTreeMap::new();
    let mut read = 0usize;
    for top in ["var/nix/gcroots", "var/nix/profiles"] {
        let dir = match super::cagedir::open_beneath(store_dir, &Path::new("nix").join(top)) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let mut pending = vec![(dir, tree.join(top), 0usize)];
        while let Some((dir, at, depth)) = pending.pop() {
            for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
                let entry = entry?;
                read += 1;
                if read > ROOTS_READ_MAX {
                    return Err(roots_refusal(&format!(
                        "`{}` and `{}` hold more than {ROOTS_READ_MAX} entries",
                        tree.join("var/nix/gcroots").display(),
                        tree.join("var/nix/profiles").display()
                    )));
                }
                let name = entry.file_name();
                let path = at.join(&name);
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    if depth == ROOTS_DEPTH_MAX {
                        return Err(roots_refusal(&format!(
                            "`{}` lies more than {ROOTS_DEPTH_MAX} directories deep",
                            path.display()
                        )));
                    }
                    let below = super::cagedir::open_entry_dir(&dir, &name)?;
                    pending.push((below, path, depth + 1));
                } else if kind.is_symlink() {
                    let target = fs::read_link(super::cagedir::entry(&dir, &name)?)?;
                    if let Some((at, standin)) = standin_for(&tree, &path, &target)? {
                        found.insert(at, standin);
                    }
                }
            }
        }
    }
    let mut mounts = Vec::new();
    for (at, standin) in &found {
        let holds_another = found
            .range::<Path, _>((
                std::ops::Bound::Excluded(at.as_path()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|(next, _)| next.starts_with(at));
        match standin {
            Some(_) if holds_another => {
                return Err(roots_refusal(&format!(
                    "`{}` is a link on the host, and another root's target lies below it",
                    at.display()
                )));
            }
            Some(target) => mounts.push(Mount::Symlink {
                target: target.clone(),
                dest: at.clone(),
            }),
            // The directories bwrap makes on the way to the stand-ins below give the same answer.
            None if holds_another => {}
            None => mounts.push(Mount::Tmpfs { dest: at.clone() }),
        }
    }
    if mounts.len() > STANDINS_MAX {
        return Err(roots_refusal(&format!(
            "the roots of `{}` lead to more than {STANDINS_MAX} places outside it",
            tree.display()
        )));
    }
    Ok(mounts)
}

/// The stand-in the root `link`, a link to `target` under the store's `tree`, needs: `None` for
/// none, otherwise where it goes and what it is, a link to that target or, as `None`, something
/// that is not a link ([`collection_standins`]).
fn standin_for(
    tree: &Path,
    link: &Path,
    target: &Path,
) -> io::Result<Option<(PathBuf, Option<PathBuf>)>> {
    let at = lexical(&link.parent().unwrap_or(tree).join(target));
    if at.starts_with(tree) || CAGE_FROM_HOST.iter().any(|from| at.starts_with(from)) {
        return Ok(None);
    }
    if let Some(own) = CAGE_OWN.iter().find(|own| at.starts_with(own)) {
        return Err(roots_refusal(&format!(
            "`{}` leads to `{}`, under `{own}`, which the collection's cage keeps for itself",
            link.display(),
            at.display()
        )));
    }
    let meta = match fs::symlink_metadata(&at) {
        Ok(meta) => meta,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return Ok(None);
        }
        Err(e) => {
            return Err(roots_refusal(&format!(
                "`{}` leads to `{}`, which cannot be looked at ({e})",
                link.display(),
                at.display()
            )));
        }
    };
    let on_the_way = CAGE_MOUNTS
        .iter()
        .map(Path::new)
        .chain(std::iter::once(tree))
        .any(|mounted| mounted.starts_with(&at));
    if on_the_way {
        return if meta.is_dir() {
            Ok(None)
        } else {
            Err(roots_refusal(&format!(
                "`{}` leads to `{}`, on the way to what the collection's cage mounts, and it is \
                 not a directory on the host",
                link.display(),
                at.display()
            )))
        };
    }
    if !meta.file_type().is_symlink() {
        return Ok(Some((at, None)));
    }
    let named = fs::read_link(&at)?;
    let names_the_store = {
        let mut parts = named.components();
        parts.next() == Some(std::path::Component::RootDir)
            && parts.next() == Some(std::path::Component::Normal(OsStr::new("nix")))
            && parts.next() == Some(std::path::Component::Normal(OsStr::new("store")))
    };
    let standin = if names_the_store {
        named
    } else {
        PathBuf::from(NOT_A_STORE_PATH)
    };
    Ok(Some((at, Some(standin))))
}

/// `path` with `.` dropped and `..` taken back lexically, never above the root: how nix makes a
/// root's target absolute (`absPath`, `canonPath`), without following a link.
fn lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

/// The refusal a root the collection's cage cannot stand in for earns, `why` naming it.
///
/// `why` names the root by paths read in the store's tree, which a cage of the project writes, and
/// below sbx's data directory, which the environment places, so it is written the way
/// [`crate::diag::visible`] writes it.
fn roots_refusal(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{}: the collection runs in a cage of its own and cannot answer for it as the host \
             would, so nothing is collected rather than a build still in use. This tree is \
             writable by a cage of this project: remove that root by hand, then run again",
            crate::diag::visible(why)
        ),
    )
}

/// Retry `op` while it fails with an error `transient` deems worth retrying, up to `attempts` total
/// tries with a short backoff between them. A non-transient error (or a success) returns at once, so
/// a real failure surfaces without burning the whole budget. Pure control flow over the closures —
/// no knowledge of what is being retried — so it is unit-testable without spawning a process.
fn retry_transient<T>(
    attempts: u32,
    mut op: impl FnMut() -> io::Result<T>,
    transient: impl Fn(&io::Error) -> bool,
) -> io::Result<T> {
    let mut last = op();
    for _ in 1..attempts {
        match &last {
            Err(e) if transient(e) => {
                // A base delay plus a per-thread jitter: concurrent seeders that lost the same lock
                // race must not re-collide in lockstep on the next attempt. The jitter is constant
                // per thread (so a single-threaded caller — and the tests — back off deterministically)
                // but differs across threads, spreading their retries apart.
                std::thread::sleep(std::time::Duration::from_millis(50 + backoff_jitter_ms()));
                last = op();
            }
            _ => break,
        }
    }
    last
}

/// A small backoff offset (0..40 ms), derived from the pid AND the thread id so it is stable within
/// one caller yet distinct across concurrent ones — enough to desynchronise retriers that lost the
/// same lock race, without a randomness source. The pid is essential: the real racers are separate
/// `sbx` processes seeding the same project, and each on its main thread would hash the same thread
/// id and re-collide in lockstep; mixing the (process-unique) pid spreads them apart.
fn backoff_jitter_ms() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::process::id().hash(&mut h);
    std::thread::current().id().hash(&mut h);
    h.finish() % 40
}

/// The project store's garbage-collector roots directory. `nix-store --gc` keeps every
/// path reachable from a symlink here, so this is where the seed anchors what the cage
/// needs. A sibling of the store's `db/`, under the relocated store's `nix/var` tree.
pub(crate) fn gcroots_dir(store_dir: &Path) -> PathBuf {
    store_dir.join("nix/var/nix/gcroots")
}

/// Make `store_dir`'s `nix/<rel>` chain, refusing a component the cage repointed.
///
/// [`super::cagedir::ensure_under`] with `store_dir` as the anchor. Everything under
/// `store_dir/nix` is bound read-write at `/nix` (`NixMount { writable: true }`), the cage runs
/// same-uid, and the directories are `0700` owned by that uid — so in-cage code may
/// `mv /nix/store /nix/store.real && ln -s /somewhere /nix/store`, or do the same to `var`, and
/// leave it for the next launch. The seed below then copies the whole base closure, gigabytes of
/// it, into wherever the cage pointed, and `gcroot_roots` writes its symlinks there.
///
/// `store_dir` itself sits under `<data>/projects/<id>/`, which no mount gives the cage write
/// access to: a bind at or under the data directory and a project root there are mounted read-only,
/// and a bind that contains the data directory shows it from an empty decoy. So nothing in the cage
/// can move it, and it is a sound anchor; `nix` is the bind's own source, which from inside the
/// cage is the mount point and so cannot be exchanged either.
fn ensure_dir_chain(store_dir: &Path, rel: &str) -> io::Result<PathBuf> {
    super::cagedir::ensure_under(store_dir, &format!("nix/{rel}"), DIR_MODE)
}

/// [`ensure_dir_chain`], holding the leaf: the descriptor the walk reached it with
/// ([`super::cagedir::hold_under`]), for the seed to write through.
///
/// The path [`ensure_dir_chain`] returns is checked, not held. In-cage code that is live while a
/// second launch of the same project seeds can swap `/nix/store` for a link between the check and
/// the copy, or plant one inside a temporary tree as it is filled. So everything the seed writes
/// below `nix/` goes through this descriptor and [`super::cagedir::entry`]: it lands in the
/// directory that was checked, and a name the cage planted is refused rather than followed.
fn hold_dir_chain(store_dir: &Path, rel: &str) -> io::Result<OwnedFd> {
    super::cagedir::hold_under(store_dir, &format!("nix/{rel}"), DIR_MODE)
}

/// The directories under `nix/` that `nix-store` creates or writes into when it opens a store: the
/// database, the gc roots, the temporary roots, the gc socket and the deduplication pool, and the
/// two `per-user` directories, which it creates and then sets to mode `0755` by path, following a
/// link to wherever it points. The walk checks each ancestor, so `var/nix/profiles` is covered by
/// its `per-user`.
const NIX_STATE_DIRS: &[&str] = &[
    "store/.links",
    "var/nix/db",
    "var/nix/gcroots",
    "var/nix/gcroots/per-user",
    "var/nix/profiles/per-user",
    "var/nix/temproots",
    "var/nix/gc-socket",
];

/// The files under `nix/` that `nix-store` opens for writing: the database with its journals and
/// locks, and the gc lock.
const NIX_STATE_FILES: &[&str] = &[
    "var/nix/db/big-lock",
    "var/nix/db/db.sqlite",
    "var/nix/db/db.sqlite-journal",
    "var/nix/db/db.sqlite-shm",
    "var/nix/db/db.sqlite-wal",
    "var/nix/db/reserved",
    "var/nix/db/schema",
    "var/nix/gc.lock",
];

/// Check the part of `store_dir`'s tree that `nix-store` writes, before any `nix-store` runs on it.
///
/// `nix-store` runs as the user against a tree the cage rewrites at will (see
/// [`ensure_dir_chain`]), and it opens each name below by path. So each directory of
/// [`NIX_STATE_DIRS`] must be a real directory, each file of [`NIX_STATE_FILES`] that exists must
/// be a regular file, and so must every entry of `temproots`, which `nix-store` names after its
/// own pid. Anything else is refused before `nix-store` is started, and left in place for the user
/// to see.
///
/// A missing directory is created, as `nix-store` would create it, and one the owner can no longer
/// write to or enter is given those bits back ([`restore_owner_access`]). The names are checked,
/// not held: the tree is still the cage's between this check and the `nix-store` run. `sbx gc`
/// refuses a store a live cage of the project holds, under a lock a launch holds until its session
/// is recorded ([`ProjectStoreLock`]). A launch does not, since two launches of one project
/// may run at once, so a cage of the project that is running while another launch seeds can
/// replace a checked name before `nix-store` opens it. The registration a launch runs answers that
/// with its cage ([`load_cage`]), and this check, made again when the registration fails
/// ([`retry_load`]), is then what makes a name the cage planted a refusal that names it rather than
/// a failure inside that cage. `sbx gc` runs its own in a cage too ([`HeldStore`]), and there the
/// check names a planted entry before the collection starts.
fn ensure_nix_state(store_dir: &Path) -> io::Result<()> {
    restore_owner_access(store_dir)?;
    for rel in NIX_STATE_DIRS {
        ensure_dir_chain(store_dir, rel)?;
    }
    let nix = store_dir.join("nix");
    for rel in NIX_STATE_FILES {
        refuse_unless_file(&nix.join(rel))?;
    }
    for entry in fs::read_dir(nix.join("var/nix/temproots"))? {
        refuse_unless_file(&entry?.path())?;
    }
    Ok(())
}

/// Give the owner back read, write and search on `nix/`, its `store`, and each directory on the way
/// to [`NIX_STATE_DIRS`]: `nix-store` writes into every one of them and fails with `Permission
/// denied` where it cannot, a deduplication in a `.links` the owner may not write to included. The
/// cage runs as the owner and may take those bits away, and nothing else is changed: the other
/// bits are kept, a directory that has them is not touched, and the store paths, read-only by
/// design, are not on the way. Top down and through a descriptor each, so a directory is searchable
/// before the walk enters it and a link on the way refuses the store as the walk does
/// ([`super::cagedir::hold_beneath`]). A directory not there yet is left to [`ensure_dir_chain`].
fn restore_owner_access(store_dir: &Path) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    let mut done = std::collections::BTreeSet::new();
    for rel in std::iter::once("store").chain(NIX_STATE_DIRS.iter().copied()) {
        let mut at = PathBuf::from("nix");
        for part in std::iter::once(None).chain(Path::new(rel).components().map(Some)) {
            if let Some(part) = part {
                at.push(part);
            }
            if !done.insert(at.clone()) {
                continue;
            }
            let dir = match super::cagedir::hold_beneath(store_dir, &at) {
                Ok(dir) => dir,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            };
            // Through the descriptor's own link: an `O_PATH` descriptor takes no `fchmod`, and the
            // link names the directory it was opened on, not a name the cage could repoint.
            let held = format!("/proc/self/fd/{}", dir.as_raw_fd());
            let mode = fs::metadata(&held)?.permissions().mode() & 0o7777;
            if mode & 0o700 != 0o700 {
                fs::set_permissions(&held, fs::Permissions::from_mode(mode | 0o700))?;
            }
        }
    }
    Ok(())
}

/// Refuse `path` when it exists and is not a regular file. `lstat`, so a symlink is reported as
/// one rather than judged by what it points at; an entry that is gone is no refusal.
fn refuse_unless_file(path: &Path) -> io::Result<()> {
    let kind = match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => return Ok(()),
        Ok(meta) if meta.file_type().is_symlink() => "a symlink",
        Ok(_) => "not a regular file",
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "`{}` is {kind}, where `nix-store` keeps a file of its own. This tree is writable by \
             the cage, so `nix-store` is not run on it until that entry is removed by hand",
            crate::diag::visible_path(path)
        ),
    ))
}

/// Whether each of `roots` has its link in `store_dir`'s store already ([`gcroot_roots`]).
fn all_rooted(store_dir: &Path, roots: &[PathBuf]) -> io::Result<bool> {
    let dir = hold_dir_chain(store_dir, "var/nix/gcroots")?;
    for root in roots {
        if !is_rooted(&super::cagedir::entry(&dir, store_path_name(root)?)?, root) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the entry `link` of the gc roots is the one that keeps `root`.
fn is_rooted(link: &Path, root: &Path) -> bool {
    fs::read_link(link).is_ok_and(|target| target == root)
}

/// Register each logical `roots` path (`/nix/store/<hash>-name`) as a direct gc root in
/// `store_dir`'s store, so `nix-store --gc` keeps it and its closure. A root is a symlink
/// `gcroots/<hash-name> -> /nix/store/<hash-name>` — the relocated store interprets that
/// logical target as one of its own paths. The store-path name is unique per content, so
/// it is the root's stable, collision-free file name. A root with no name to link by is refused
/// rather than passed over, which would leave its closure unrooted while the seed reported success.
///
/// Idempotent and race-tolerant: a root already pointing at the right target is left
/// alone, and a concurrent same-project seed racing on the same name resolves to the same
/// link. Each link is placed atomically (write to a unique temp name, then `rename`), so a
/// reader never sees a half-made root and the loser of a race overwrites with an identical
/// link.
fn gcroot_roots(store_dir: &Path, roots: &[PathBuf]) -> io::Result<()> {
    // Same guard as the store directory, and for the same reason: `nix/var` is under the cage's
    // writable `/nix` too, so this walk refuses a component the cage repointed rather than writing
    // its root symlinks wherever that led, and the links go through the descriptor it reached.
    let dir = hold_dir_chain(store_dir, "var/nix/gcroots")?;
    for root in roots {
        let name = root.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "`{}` names no store path to root",
                    crate::diag::visible_path(root)
                ),
            )
        })?;
        let link = super::cagedir::entry(&dir, name)?;
        // Already the right root: nothing to do (the common warm re-seed).
        if is_rooted(&link, root) {
            continue;
        }
        let mut tmp_name = std::ffi::OsString::from(format!(".tmp-{}-", unique()));
        tmp_name.push(name);
        let tmp = super::cagedir::entry(&dir, &tmp_name)?;
        // A stale temp from a crashed seed would block the symlink; clear it first.
        let _ = fs::remove_file(&tmp);
        std::os::unix::fs::symlink(root, &tmp)?;
        // `rename` atomically REPLACES any existing link — including one a concurrent seed just
        // placed (which points at the same content-addressed root anyway) — so it does not fail on
        // "the link already exists". A failure here is therefore a genuine I/O error (out of space,
        // a read-only store), not a lost race: clean up the temp, then propagate it rather than
        // silently leaving the seed path unrooted (a later GC could then collect it).
        if let Err(e) = fs::rename(&tmp, &link) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    /// The seed's record of how it placed its paths, which `gc::Reclaim` reads: cloned while every
    /// file was, and copied for good once one was, since those bytes stay the tree's own whatever a
    /// later seed clones. A seed that changes nothing writes nothing.
    #[test]
    fn the_seed_mode_record_turns_to_copy_and_stays_there() {
        let tmp = TmpDir::new();
        let tree = tmp.path().join("tree");
        let store = tree.join("store");
        std::fs::create_dir_all(&store).unwrap();
        assert_eq!(
            seed_mode(&tree),
            None,
            "a tree seeded before the record has none"
        );

        record_seed_mode(&store, true).unwrap();
        assert_eq!(seed_mode(&tree), Some(true));
        let before = ino(&store.join(SEED_MODE));
        record_seed_mode(&store, true).unwrap();
        let after = ino(&store.join(SEED_MODE));
        assert_eq!(before, after, "an unchanged record is not rewritten");

        record_seed_mode(&store, false).unwrap();
        assert_eq!(seed_mode(&tree), Some(false));
        record_seed_mode(&store, true).unwrap();
        assert_eq!(
            seed_mode(&tree),
            Some(false),
            "a copied file stays the tree's own"
        );
    }

    /// Two seeds record their mode one after the other: the second reads the record only once the
    /// first has written it, so a seed that cloned every file cannot write `reflink` over the `copy`
    /// of one that read the record before it was written.
    #[test]
    fn the_seed_mode_record_is_read_and_written_under_its_lock() {
        use std::sync::mpsc;
        use std::time::Duration;
        let tmp = TmpDir::new();
        let store = tmp.join("store");
        std::fs::create_dir_all(&store).unwrap();
        // Held shared: a record taken shared would go through it, and two seeds that only share the
        // lock do not keep each other out.
        let held = flock_at(&store.join(SEED_MODE_LOCK), false, None).unwrap();

        let (done, recorded) = mpsc::channel();
        let at = store.clone();
        let seed = std::thread::spawn(move || {
            record_seed_mode(&at, false).unwrap();
            done.send(()).unwrap();
        });
        assert!(
            recorded.recv_timeout(Duration::from_millis(300)).is_err(),
            "the record was written while another seed held its lock"
        );
        assert_eq!(seed_mode(tmp.path()), None, "and nothing was written yet");
        drop(held);
        assert!(
            recorded.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the record was not written once the lock was let go"
        );
        seed.join().unwrap();
        assert_eq!(seed_mode(tmp.path()), Some(false));
    }

    /// A `(device, inode)` pair — equal across two paths iff they are the same
    /// inode. The device is part of the key because an inode number alone can
    /// collide across filesystems.
    fn ino(path: &Path) -> (u64, u64) {
        let m = std::fs::symlink_metadata(path).unwrap();
        (m.dev(), m.ino())
    }

    /// A descriptor for `dir`, the way the seed holds its store directory.
    fn hold(dir: &Path) -> OwnedFd {
        OwnedFd::from(std::fs::File::open(dir).unwrap())
    }

    #[test]
    fn a_probe_that_could_not_run_is_not_an_answer_about_the_filesystem() {
        let base = TmpDir::new();
        // A writable directory yields a verdict either way — which one depends on the host.
        assert!(reflink_verdict(base.path()).is_some());

        // One the probe cannot write into yields none: nothing was learned, and a caller deciding
        // on the filesystem's capabilities must not read the failure as "it cannot".
        //
        // A regular file, so the probe's write answers `ENOTDIR` for every uid. A mode-locked
        // directory would refuse an ordinary user and admit root, who would then run the probe and
        // get a real verdict — so on a host running the suite as root this branch would assert
        // nothing.
        let closed = base.path().join("closed");
        std::fs::write(&closed, b"not a directory\n").unwrap();
        assert_eq!(reflink_verdict(&closed), None);
        // The seeding caller, about to copy into it, is right to read it as "no" all the same.
        assert!(!supports_reflink(&hold(&closed)));
    }

    #[test]
    fn store_dir_is_under_the_project_runtime() {
        let layout = Layout::under(Path::new("/data/sbx"));
        assert_eq!(
            store_dir_for(&layout, "abc"),
            PathBuf::from("/data/sbx/projects/abc/store")
        );
        // the marker is a sibling of the store under the same runtime tree
        assert_eq!(
            project_dir(&layout, "abc").join(PROJECT_MARKER),
            PathBuf::from("/data/sbx/projects/abc/project")
        );
    }

    /// The collector's exclusive hold waits for a seed's shared one, and says so with the lock
    /// file: a cage that sees the data directory can hold that file too, and a wait that names
    /// nothing leaves the user guessing what holds it.
    #[test]
    fn shared_gc_lock_serialises_a_shared_hold_against_an_exclusive_acquire() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());

        // hold the lock shared (as a seed does)
        let held = lock_shared(&layout, &|_| panic!("nothing else holds it")).unwrap();

        // a second actor's exclusive acquire (as the collector does) must block while the shared
        // hold is live, then proceed once it is released.
        let (said, waiting) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let path = data.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            let guard =
                lock_exclusive(&layout, &|lock| said.send(lock.to_path_buf()).unwrap()).unwrap();
            tx.send(()).unwrap();
            // hold briefly so the release is observable, then drop
            std::thread::sleep(Duration::from_millis(50));
            drop(guard);
        });

        assert_eq!(
            waiting.recv_timeout(Duration::from_secs(2)).ok(),
            Some(shared_gc_lock_path(&layout)),
            "the collector did not name the lock it waits for"
        );
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the exclusive acquire completed while a shared hold was live — the guard released \
             early (a `let _ =` instead of a bound guard), or the lock is not actually held"
        );
        drop(held); // release the shared hold
        assert!(
            rx.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the exclusive acquire did not proceed after the shared hold was released"
        );
        handle.join().unwrap();
    }

    /// And a seed waits for a collection of the shared store, naming the lock file the same way.
    #[test]
    fn a_seed_waits_for_the_shared_store_collection_and_says_so() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let gc = lock_exclusive(&layout, &|_| panic!("nothing else holds it")).unwrap();

        let (said, waiting) = mpsc::channel();
        let (got, granted) = mpsc::channel();
        let path = data.path().to_path_buf();
        let seed = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            let lock =
                lock_shared(&layout, &|lock| said.send(lock.to_path_buf()).unwrap()).unwrap();
            got.send(()).unwrap();
            drop(lock);
        });

        assert_eq!(
            waiting.recv_timeout(Duration::from_secs(2)).ok(),
            Some(shared_gc_lock_path(&layout)),
            "the seed did not name the lock it waits for"
        );
        assert!(
            granted.recv_timeout(Duration::from_millis(300)).is_err(),
            "the seed went on while the collection held the lock"
        );
        drop(gc);
        assert!(
            granted.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the seed did not go on once the collection let go"
        );
        seed.join().unwrap();
    }

    /// The holding thread's own writes skip the store lock, and only its own: a writer on another
    /// thread still waits for a removal's hold, and goes on once it is let go.
    #[test]
    fn a_writer_on_another_thread_still_waits_for_a_removal() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = "0123456789abcdef";
        let tree = project_dir(&layout, id);
        fs::create_dir_all(&tree).unwrap();
        let removal = lock_project_store(&layout, id, &|_| {})
            .unwrap()
            .expect("the tree is there");
        let (done, finished) = std::sync::mpsc::channel();
        let writer = {
            let (layout, lock) = (layout.clone(), tree.join("tools.lock"));
            std::thread::spawn(move || {
                let writing = crate::store::hold_lock_for_write(&layout, &lock, &|_| {});
                done.send(writing.is_ok()).unwrap();
            })
        };
        let wait = std::time::Duration::from_millis(300);
        assert!(
            finished.recv_timeout(wait).is_err(),
            "a writer on another thread did not wait for the removal"
        );
        assert!(
            try_flock_at(&tree.join("tools.lock.write-lock"), true)
                .unwrap()
                .is_some(),
            "the writer took the lock's guard before the tree's store lock, so the removal takes \
             a guard held"
        );
        drop(removal);
        assert_eq!(
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .ok(),
            Some(true),
            "the writer did not go on once the removal let go"
        );
        writer.join().unwrap();
    }

    /// A store lock let go is no longer the thread's: a write it makes afterwards takes the lock
    /// again, and a removal finds the tree in use while it does.
    #[test]
    fn a_store_lock_let_go_is_taken_again_by_the_next_write() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = "0123456789abcdef";
        let tree = project_dir(&layout, id);
        fs::create_dir_all(&tree).unwrap();
        drop(hold_project_store(&layout, id, &|_| {}).unwrap());
        let writing =
            crate::store::hold_lock_for_write(&layout, &tree.join("tools.lock"), &|_| {}).unwrap();
        let removal = {
            let tree = tree.clone();
            std::thread::spawn(move || matches!(try_lock_tree_store(&tree), Ok(Attempt::Busy)))
        };
        assert!(
            removal.join().unwrap(),
            "the write skipped the store lock its thread had let go"
        );
        drop(writing);
    }

    /// The lock a launch, a step or a collection holds under a data directory is found and named,
    /// whichever way it is held; one nobody holds is not, and asking leaves the directory as it was,
    /// a tree without a lock file included. A lock that cannot be asked is an error.
    #[test]
    fn a_held_lock_is_found_under_the_data_directory_and_none_is_created() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let in_use = || lock_in_use(data.path()).map_err(|e| e.to_string());
        // The last answer, asked again while a lock is found held: a neighbouring test's fork may
        // copy one this test let go, or one a question took for a moment.
        let once_free = || {
            let mut said = in_use();
            crate::testutil::once_forks_let_go(|| {
                if matches!(said, Ok(Some(_))) {
                    said = in_use();
                }
                !matches!(said, Ok(Some(_)))
            });
            said
        };
        assert_eq!(in_use(), Ok(None), "no project yet");

        let bare = project_dir(&layout, "bare");
        fs::create_dir_all(&bare).unwrap();
        fs::write(data.path().join("projects/stray"), b"").unwrap();
        let tree = project_dir(&layout, "p");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join(STORE_LOCK), b"").unwrap();
        assert_eq!(in_use(), Ok(None), "a lock nobody holds");
        let entries = |dir: &Path| fs::read_dir(dir).unwrap().count();
        assert_eq!((entries(&bare), entries(data.path())), (0, 1), "created");

        for (exclusive, lock) in [
            (false, tree.join(STORE_LOCK)),
            (true, tree.join(STORE_LOCK)),
            (false, data.path().join(SHARED_GC_LOCK)),
            (true, data.path().join(SHARED_GC_LOCK)),
        ] {
            let held = flock_at(&lock, exclusive, None).unwrap();
            assert_eq!(in_use(), Ok(Some(lock)));
            drop(held);
            assert_eq!(once_free(), Ok(None), "let go");
        }

        fs::remove_file(tree.join(STORE_LOCK)).unwrap();
        fs::create_dir(tree.join(STORE_LOCK)).unwrap();
        let said = once_free().expect_err("a directory takes the lock's name");
        assert!(said.contains("projects/p/store.lock"), "{said}");
    }

    /// A writer of a lock in a project's tree holds the tree's store lock shared while it writes: a
    /// removal finds the tree in use, a launch is not held back, and a lock in no project's tree
    /// takes no store lock.
    #[test]
    fn a_writer_of_a_project_lock_holds_the_trees_store_lock_shared() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let tree = layout.data_dir().join("projects").join("0123456789abcdef");
        fs::create_dir_all(&tree).unwrap();
        let writing =
            crate::store::hold_lock_for_write(&layout, &tree.join("tools.lock"), &|_| {}).unwrap();
        assert!(
            matches!(try_lock_tree_store(&tree).unwrap(), Attempt::Busy),
            "a removal found the tree free while a writer held one of its locks"
        );
        assert!(
            try_flock_at(&tree.join(STORE_LOCK), false)
                .unwrap()
                .is_some(),
            "a launch was held back by a writer of one of the tree's locks"
        );
        drop(writing);
        let shared = layout.data_dir().join("nixpkgs.lock");
        drop(crate::store::hold_lock_for_write(&layout, &shared, &|_| {}).unwrap());
        assert!(
            !layout.data_dir().join(STORE_LOCK).exists(),
            "a lock in no project's tree took a store lock"
        );
    }

    /// A project's tree that cannot be looked into is an error, not a project without a store: a
    /// sweep would report nothing to reclaim there.
    #[test]
    fn a_tree_that_cannot_be_looked_into_is_not_one_without_a_store() {
        // SAFETY: `geteuid` takes no argument, has no precondition and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("skipping the closed project tree: root looks into any directory");
            return;
        }
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        assert!(!store_exists(&layout, "p").expect("a project never launched has none"));
        std::fs::create_dir_all(store_dir_for(&layout, "p")).unwrap();
        assert!(store_exists(&layout, "p").unwrap());
        let tree = project_dir(&layout, "p");
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o000)).unwrap();
        let looked = store_exists(&layout, "p");
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = looked.expect_err("a closed tree is not an absent store");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string()
                .contains(&store_dir_for(&layout, "p").display().to_string()),
            "{err}"
        );
    }

    #[test]
    fn launches_share_the_project_store_lock_and_gc_waits_for_each_of_them() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());

        // Two launches of one project hold it together, and neither waits.
        let first =
            hold_project_store(&layout, "p", &|_| panic!("a launch waited on a launch")).unwrap();
        let second =
            hold_project_store(&layout, "p", &|_| panic!("a launch waited on a launch")).unwrap();
        // Another project's lock is its own.
        std::fs::create_dir_all(project_dir(&layout, "q")).unwrap();
        let other =
            lock_project_store(&layout, "q", &|_| panic!("gc waited on another project")).unwrap();
        assert!(other.is_some(), "another project's lock was taken");
        drop(other);

        let (said, waiting) = mpsc::channel();
        let (got, granted) = mpsc::channel();
        let path = data.path().to_path_buf();
        let gc = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            let lock = lock_project_store(&layout, "p", &|_| said.send(()).unwrap()).unwrap();
            assert!(lock.is_some(), "the launches' tree is there");
            got.send(()).unwrap();
            drop(lock);
        });

        assert!(
            waiting.recv_timeout(Duration::from_secs(2)).is_ok(),
            "gc did not say it waits"
        );
        assert!(
            granted.recv_timeout(Duration::from_millis(300)).is_err(),
            "gc took the lock while two launches held it"
        );
        drop(first);
        assert!(
            granted.recv_timeout(Duration::from_millis(300)).is_err(),
            "gc took the lock while a launch still held it"
        );
        drop(second);
        assert!(
            granted.recv_timeout(Duration::from_secs(2)).is_ok(),
            "gc did not go on once the launches let go"
        );
        gc.join().unwrap();
    }

    /// The store a verb finds once it holds the lock is the one it acts on: a removal that ran while
    /// it waited for the lock leaves it nothing, which it is told rather than handed the lock to go
    /// on with, and a store still there is handed over with the lock held.
    #[test]
    fn a_store_removed_while_its_lock_was_awaited_is_found_gone() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(store_dir_for(&layout, "p")).unwrap();
        let there = lock_existing_project_store(&layout, "p", &|_| panic!("nothing holds it"));
        assert!(
            there.unwrap().is_some(),
            "a store that is there is handed over"
        );

        // The removal holds the lock while the verb waits for it, and removes the store meanwhile.
        // It may wait in its turn: a copy a neighbouring test's fork took of the lock just let go
        // holds it until that fork execs.
        let removal = lock_project_store(&layout, "p", &|_| {})
            .unwrap()
            .expect("the tree is there");
        let (said, waiting) = mpsc::channel();
        let path = data.path().to_path_buf();
        let verb = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            lock_existing_project_store(&layout, "p", &|_| said.send(()).unwrap())
                .unwrap()
                .is_some()
        });
        assert!(
            waiting.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the verb did not wait for the removal"
        );
        std::fs::remove_dir_all(store_dir_for(&layout, "p")).unwrap();
        drop(removal);
        assert!(
            !verb.join().unwrap(),
            "a store removed while the verb waited for its lock was handed over"
        );
    }

    /// A launch that waited for the store lock while `sbx projects rm` removed the project's tree
    /// holds a lock the next taker meets. The lock file it waited on went with the tree, and a lock
    /// on that unlinked file excludes nobody who opens the path afresh: a `sbx gc` taking it
    /// exclusive would then collect the store under the launch provisioning it.
    #[test]
    fn a_lock_awaited_while_its_tree_was_removed_still_excludes_the_next_taker() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let removal = flock_at(&project_store_lock_path(&layout, "p"), true, None).unwrap();

        let (said, waiting) = mpsc::channel();
        let (got, granted) = mpsc::channel();
        let (done, release) = mpsc::channel::<()>();
        let path = data.path().to_path_buf();
        let launch = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            let lock = hold_project_store(&layout, "p", &|_| said.send(()).unwrap()).unwrap();
            got.send(()).unwrap();
            let _ = release.recv();
            drop(lock);
        });
        assert!(
            waiting.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the launch did not wait for the removal"
        );
        // It says so just before it blocks in `flock`, on the file the removal is about to take.
        std::thread::sleep(Duration::from_millis(200));
        std::fs::remove_dir_all(project_dir(&layout, "p")).unwrap();
        drop(removal);
        assert!(
            granted.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the launch did not go on once the removal let go"
        );
        assert!(
            try_flock_at(&project_store_lock_path(&layout, "p"), true)
                .unwrap()
                .is_none(),
            "an exclusive lock was granted while a launch held the store lock shared"
        );
        done.send(()).unwrap();
        launch.join().unwrap();
    }

    /// A lock file is told apart from the one at its name once that name was unlinked, and once
    /// another file was created at it.
    #[test]
    fn a_lock_file_unlinked_since_it_was_opened_is_not_the_one_at_its_path() {
        let data = TmpDir::new();
        let path = data.path().join("dir").join("x.lock");
        let file = open_lock_file(&path, Parent::Create).unwrap().unwrap();
        assert!(
            lock_is_at(&file, &path).unwrap(),
            "the file just opened is at its path"
        );
        std::fs::remove_file(&path).unwrap();
        assert!(
            !lock_is_at(&file, &path).unwrap(),
            "an unlinked file is at no path"
        );
        let other = open_lock_file(&path, Parent::Create).unwrap().unwrap();
        assert!(
            !lock_is_at(&file, &path).unwrap(),
            "the unlinked file was taken for the one created at its name since"
        );
        assert!(
            lock_is_at(&other, &path).unwrap(),
            "the new file is at its path"
        );
    }

    /// A verb that waited for the store lock while a removal took the project's tree is told the
    /// tree is gone, and the lock file is not made again in a tree of its own; a project with no
    /// tree is told so at once.
    #[test]
    fn a_tree_removed_while_its_lock_was_awaited_yields_no_lock_and_is_not_made_again() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        assert!(
            lock_project_store(&layout, "none", &|_| panic!("nothing holds it"))
                .unwrap()
                .is_none(),
            "a project with no tree was locked"
        );
        assert!(
            !project_dir(&layout, "none").exists(),
            "locking a project with no tree made one"
        );

        let removal = flock_at(&project_store_lock_path(&layout, "p"), true, None).unwrap();
        let (said, waiting) = mpsc::channel();
        let path = data.path().to_path_buf();
        let verb = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            lock_project_store(&layout, "p", &|_| said.send(()).unwrap())
                .unwrap()
                .is_some()
        });
        assert!(
            waiting.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the verb did not wait for the removal"
        );
        // It says so just before it blocks in `flock`, on the file the removal is about to take.
        std::thread::sleep(Duration::from_millis(200));
        std::fs::remove_dir_all(project_dir(&layout, "p")).unwrap();
        drop(removal);
        assert!(
            !verb.join().unwrap(),
            "a lock was handed over on a tree removed while the verb waited for it"
        );
        assert!(
            !project_dir(&layout, "p").exists(),
            "the removed tree was made again to hold a lock on"
        );
    }

    #[test]
    fn a_launch_waits_for_gc_on_the_project_store_and_says_so() {
        use std::sync::mpsc;
        use std::time::Duration;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(project_dir(&layout, "p")).unwrap();
        let gc = lock_project_store(&layout, "p", &|_| panic!("nothing else holds it"))
            .unwrap()
            .expect("the tree is there");

        let (said, waiting) = mpsc::channel();
        let (got, granted) = mpsc::channel();
        let path = data.path().to_path_buf();
        let launch = std::thread::spawn(move || {
            let layout = Layout::under(&path);
            let lock = hold_project_store(&layout, "p", &|_| said.send(()).unwrap()).unwrap();
            got.send(()).unwrap();
            drop(lock);
        });

        assert!(
            waiting.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the launch did not say it waits"
        );
        assert!(
            granted.recv_timeout(Duration::from_millis(300)).is_err(),
            "the launch went on while gc held the lock"
        );
        drop(gc);
        assert!(
            granted.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the launch did not go on once gc let go"
        );
        launch.join().unwrap();
    }

    #[test]
    fn write_marker_records_the_canonical_path_owner_only_and_idempotently() {
        use std::os::unix::ffi::OsStrExt;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = "deadbeefdeadbeef";
        let marker = project_dir(&layout, id).join(PROJECT_MARKER);

        let canonical = PathBuf::from("/home/user/some/project");
        write_marker(&layout, id, &canonical).unwrap();
        // stored as the raw path bytes, no newline — so a non-UTF-8 path would round-trip exactly
        let read = std::fs::read(&marker).unwrap();
        assert_eq!(std::ffi::OsStr::from_bytes(&read), canonical.as_os_str());
        // owner-only
        let mode = std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // overwriting (the every-launch idempotent path) replaces the content, leaks no temp
        write_marker(&layout, id, &PathBuf::from("/new/path")).unwrap();
        assert_eq!(std::fs::read(&marker).unwrap(), b"/new/path");
        let leftovers: Vec<_> = std::fs::read_dir(project_dir(&layout, id))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".project.tmp"))
            .collect();
        assert!(leftovers.is_empty(), "a temp placement leaked");
    }

    /// `store_dir/nix` is bound read-write into the cage at `/nix`, so every directory under it is
    /// one in-cage code can replace with a symlink and leave behind for the *next* launch. The seed
    /// then copies the base closure — gigabytes — into wherever that points, and `gcroot_roots`
    /// writes its symlinks there. `create_dir_all` cannot tell the difference: it stats through the
    /// link, finds a directory, and reports the parents as made.
    ///
    /// Each component the host creates under `nix/` is therefore checked, and a redirected one is a
    /// hard error rather than something repaired in place.
    #[test]
    fn a_store_skeleton_the_cage_repointed_is_refused_rather_than_written_through() {
        // `store` is the seed's own walk; the other three lie on the gc-roots walk. Both callers go
        // through the same guard, and each component of each is covered.
        for (rel, walk) in [
            ("store", "store"),
            ("var", "var/nix/gcroots"),
            ("var/nix", "var/nix/gcroots"),
            ("var/nix/gcroots", "var/nix/gcroots"),
        ] {
            let base = TmpDir::new();
            let store_dir = base.join("store");
            let elsewhere = base.join("elsewhere");
            std::fs::create_dir_all(&elsewhere).unwrap();

            // Plant the link exactly where in-cage code could: under the writable `nix/` root.
            let planted = store_dir.join("nix").join(rel);
            std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();

            let err = ensure_dir_chain(&store_dir, walk)
                .err()
                .unwrap_or_else(|| panic!("a symlink at nix/{rel} must be refused"));
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{rel}");
            assert!(
                err.to_string().contains("is a symlink"),
                "the refusal must name what it found: {err}"
            );

            // And the caller that walks this chain refuses too, rather than only the helper.
            if walk == "var/nix/gcroots" {
                assert!(
                    gcroot_roots(
                        &store_dir,
                        &[PathBuf::from(
                            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base"
                        )],
                    )
                    .is_err(),
                    "nix/{rel}: gcroot_roots wrote its links through the link"
                );
            }

            assert_eq!(
                std::fs::read_dir(&elsewhere).unwrap().count(),
                0,
                "nix/{rel}: the host wrote through the link into the directory the cage chose"
            );
            assert_eq!(
                std::fs::read_link(&planted).unwrap(),
                elsewhere,
                "nix/{rel}: the planted link must be reported, not silently replaced"
            );
        }
    }

    /// And the ordinary skeleton is still made: a guard that refused everything would pass the test
    /// above while breaking every launch.
    #[test]
    fn a_missing_store_skeleton_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let store_dir = base.join("store");

        let made = ensure_dir_chain(&store_dir, "var/nix/gcroots").unwrap();

        assert_eq!(made, gcroots_dir(&store_dir));
        assert!(made.is_dir());
        for dir in [
            store_dir.join("nix"),
            store_dir.join("nix/var"),
            store_dir.join("nix/var/nix"),
            made.clone(),
        ] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, DIR_MODE, "{} is not owner-only", dir.display());
        }
        // Idempotent: a second walk over an existing chain is a no-op, not an error.
        assert_eq!(
            ensure_dir_chain(&store_dir, "var/nix/gcroots").unwrap(),
            made
        );
    }

    /// A stand-in for `nix-store` that appends each run's arguments to `ran` and answers a
    /// `--query` with the lines of `closure`, printing nothing otherwise, which [`prepare`] reads
    /// as an empty closure. It tells whether `nix-store` was started at all, and with what.
    fn fake_nix_store(dir: &Path, ran: &Path, closure: &[&str]) -> PathBuf {
        use crate::testutil::sh_word;
        let path = dir.join("nix-store");
        let mut script = format!("#!/bin/sh\necho \"$*\" >> {}\n", sh_word(ran));
        if !closure.is_empty() {
            let lines: Vec<String> = closure.iter().map(|l| sh_word(Path::new(l))).collect();
            script.push_str(&format!(
                "case \"$*\" in *--query*) printf '%s\\n' {} ;; esac\n",
                lines.join(" ")
            ));
        }
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// [`prepare`] with the fake `nix_store`, waiting out the `ETXTBSY` a just-written executable
    /// meets under the parallel runner, which says nothing about `prepare` itself. The
    /// registration's cage is given a bwrap that does not exist: every caller expects a refusal
    /// before the registration starts, so reaching it is already a failure.
    fn prepare_past_etxtbsy(
        nix_store: &Path,
        layout: &Layout,
        roots: &[PathBuf],
    ) -> io::Result<()> {
        let engine = Engine::for_tests(nix_store, Path::new("/nonexistent/bwrap"));
        for _ in 0..100 {
            match prepare(&engine, layout, "p", roots) {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                other => return other.map(drop),
            }
        }
        panic!("the fake nix-store stayed held open for writing by another thread");
    }

    /// `nix-store` opens by path the directories and files it keeps in a tree the cage writes. Each
    /// one the cage replaced is refused before any `nix-store` starts, and left in place.
    #[test]
    fn nix_store_is_not_started_on_a_store_whose_state_the_cage_replaced() {
        let roots = [PathBuf::from(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base",
        )];
        // Every directory `nix-store` creates or writes into, with each ancestor below `nix/`.
        let dirs = [
            "store/.links",
            "var",
            "var/nix",
            "var/nix/db",
            "var/nix/gcroots",
            "var/nix/gcroots/per-user",
            "var/nix/profiles",
            "var/nix/profiles/per-user",
            "var/nix/temproots",
            "var/nix/gc-socket",
        ];
        // Every file it opens there, and a temporary root, which it names after its own pid.
        let files = [
            "var/nix/db/big-lock",
            "var/nix/db/db.sqlite",
            "var/nix/db/db.sqlite-journal",
            "var/nix/db/db.sqlite-shm",
            "var/nix/db/db.sqlite-wal",
            "var/nix/db/reserved",
            "var/nix/db/schema",
            "var/nix/gc.lock",
            "var/nix/temproots/4242",
        ];
        let cases = dirs
            .iter()
            .map(|rel| (*rel, true))
            .chain(files.iter().map(|rel| (*rel, false)));

        for (rel, is_dir) in cases {
            let base = TmpDir::new();
            let layout = Layout::under(&base.join("data"));
            let store_dir = store_dir_for(&layout, "p");
            let ran = base.join("ran");
            let nix_store = fake_nix_store(base.path(), &ran, &[]);
            let elsewhere = base.join("elsewhere");
            std::fs::create_dir_all(&elsewhere).unwrap();
            std::fs::write(elsewhere.join("held"), b"held\n").unwrap();
            let target = if is_dir {
                elsewhere.clone()
            } else {
                elsewhere.join("held")
            };

            let planted = store_dir.join("nix").join(rel);
            std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
            symlink(&target, &planted).unwrap();

            let err = prepare_past_etxtbsy(&nix_store, &layout, &roots)
                .err()
                .unwrap_or_else(|| panic!("a symlink at nix/{rel} must be refused"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "nix/{rel}: {err}");
            assert!(
                err.to_string().contains("is a symlink"),
                "nix/{rel}: the refusal must name what it found: {err}"
            );
            assert!(
                !ran.exists(),
                "nix/{rel}: nix-store was started on the store before the refusal"
            );
            assert_eq!(
                std::fs::read_dir(&elsewhere).unwrap().count(),
                1,
                "nix/{rel}: something was written where the link points"
            );
            assert_eq!(std::fs::read(elsewhere.join("held")).unwrap(), b"held\n");
            assert_eq!(
                std::fs::read_link(&planted).unwrap(),
                target,
                "nix/{rel}: the planted link must be left for the user to see"
            );
        }

        // Not a link, but still not what `nix-store` keeps there: refused the same way.
        for (rel, make) in [("var/nix/db", "file"), ("var/nix/db/db.sqlite", "dir")] {
            let base = TmpDir::new();
            let layout = Layout::under(&base.join("data"));
            let ran = base.join("ran");
            let nix_store = fake_nix_store(base.path(), &ran, &[]);
            let planted = store_dir_for(&layout, "p").join("nix").join(rel);
            std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
            if make == "file" {
                std::fs::write(&planted, b"").unwrap();
            } else {
                std::fs::create_dir(&planted).unwrap();
            }
            let err = prepare_past_etxtbsy(&nix_store, &layout, &roots)
                .err()
                .unwrap_or_else(|| panic!("a {make} at nix/{rel} must be refused"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "nix/{rel}: {err}");
            assert!(!ran.exists(), "nix/{rel}: nix-store was started");
        }
    }

    /// And a store whose state is its own passes the check, first seed or not: a check that refused
    /// everything would pass the test above while stopping every launch. That the registration
    /// then runs on such a store is a smoke test's, since it needs a real `nix-store`
    /// (`smoke::the_registration_runs_in_its_cage_and_a_planted_link_reaches_nothing_of_the_host`).
    #[test]
    fn a_store_whose_state_is_its_own_passes_the_check() {
        for seeded_before in [false, true] {
            let base = TmpDir::new();
            let store_dir = base.join("store");
            let nix = store_dir.join("nix");
            if seeded_before {
                std::fs::create_dir_all(nix.join("var/nix/db")).unwrap();
                std::fs::create_dir_all(nix.join("var/nix/temproots")).unwrap();
                for file in [
                    "var/nix/db/db.sqlite",
                    "var/nix/gc.lock",
                    "var/nix/temproots/77",
                ] {
                    std::fs::write(nix.join(file), b"").unwrap();
                }
            }

            ensure_nix_state(&store_dir)
                .unwrap_or_else(|e| panic!("seeded before: {seeded_before}: {e}"));

            for dir in [
                "store/.links",
                "var/nix/db",
                "var/nix/gcroots/per-user",
                "var/nix/profiles/per-user",
                "var/nix/temproots",
                "var/nix/gc-socket",
            ] {
                let meta = std::fs::symlink_metadata(nix.join(dir)).unwrap();
                assert!(meta.is_dir(), "nix/{dir} is not a real directory");
            }
        }
    }

    /// The registration's cage: the project's `nix/`, bound from the descriptor, is the one thing of
    /// the host's it can write, it has no network, and it runs nothing but the load.
    #[test]
    fn the_registrations_cage_writes_only_the_project_store() {
        use super::super::spec::{Mount, NetPolicy};
        let spec = load_cage(Path::new("/opt/engine/nix-store"), 7, &["--load-db".into()]).unwrap();
        let writable: Vec<&Mount> = spec
            .mounts
            .iter()
            .filter(|m| matches!(m, Mount::Bind { .. } | Mount::DevBind { .. }))
            .collect();
        assert_eq!(
            writable,
            [&Mount::Bind {
                src: "/proc/self/fd/7".into(),
                dest: "/project/nix".into(),
            }]
        );
        assert_eq!(spec.net, NetPolicy::Isolated);
        assert_eq!(
            spec.cmd,
            ["/bin/nix-store", "--store", "/project", "--load-db"].map(std::ffi::OsString::from)
        );
    }

    #[test]
    fn gcroot_roots_links_each_root_and_is_idempotent() {
        let base = TmpDir::new();
        let store_dir = base.join("store");
        let roots = [
            PathBuf::from("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base"),
            PathBuf::from("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-tool"),
        ];

        gcroot_roots(&store_dir, &roots).unwrap();

        // each root is a direct gc-root symlink named for the store path, pointing at the
        // logical store path the relocated store resolves as its own
        let dir = gcroots_dir(&store_dir);
        for root in &roots {
            let link = dir.join(root.file_name().unwrap());
            assert_eq!(std::fs::read_link(&link).unwrap(), *root);
        }
        // no stray temp left behind by the atomic placement
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "a temp placement leaked");

        // re-running is a no-op (the warm re-seed path): the links keep the same identity
        let before = roots
            .iter()
            .map(|r| ino(&dir.join(r.file_name().unwrap())))
            .collect::<Vec<_>>();
        gcroot_roots(&store_dir, &roots).unwrap();
        let after = roots
            .iter()
            .map(|r| ino(&dir.join(r.file_name().unwrap())))
            .collect::<Vec<_>>();
        assert_eq!(
            before, after,
            "idempotent re-seed replaced an unchanged root"
        );

        // The cage writes this directory too: a name it pointed at something else keeps nothing of
        // the root, and is made to.
        let link = dir.join(roots[0].file_name().unwrap());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&roots[1], &link).unwrap();
        assert!(!all_rooted(&store_dir, &roots).unwrap());
        gcroot_roots(&store_dir, &roots).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), roots[0]);
        assert!(all_rooted(&store_dir, &roots).unwrap());
    }

    /// A root with no name to link it by is refused, not passed over while the seed reports its
    /// closure rooted.
    #[test]
    fn gcroot_roots_refuses_a_root_with_no_name() {
        let base = TmpDir::new();
        let store_dir = base.join("store");
        let err = gcroot_roots(&store_dir, &[PathBuf::from("/")])
            .expect_err("`/` has no name to root it by");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(
            err.to_string().contains("`/` names no store path to root"),
            "the refusal must name the root: {err}"
        );
    }

    /// A line of the closure that is no store path is refused by its text before the seed uses it.
    /// The copy passed over a line with no name while the registration took it, so the two
    /// disagreed on what the store holds, and a line outside the store was looked for inside it.
    #[test]
    fn a_closure_line_that_is_no_store_path_is_refused_before_the_seed_uses_it() {
        let roots = [PathBuf::from(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base",
        )];
        for line in ["/nix/store/..", "/etc/hostname"] {
            let base = TmpDir::new();
            let layout = Layout::under(&base.join("data"));
            let ran = base.join("ran");
            let nix_store = fake_nix_store(base.path(), &ran, &[line]);

            let err = prepare_past_etxtbsy(&nix_store, &layout, &roots)
                .expect_err("a closure line that is no store path is refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line}: {err}");
            assert!(
                err.to_string()
                    .contains(&format!("`{line}` is not a store path")),
                "{line}: the refusal must name the line: {err}"
            );
            let runs = std::fs::read_to_string(&ran).unwrap_or_default();
            assert!(
                !runs.contains("--dump-db"),
                "{line}: the registration ran on that closure: {runs}"
            );
        }
    }

    #[test]
    fn copy_recursive_copies_files_recreates_symlinks_and_creates_dirs() {
        let base = TmpDir::new();
        let src = base.join("src");
        let dst = base.join("dst");
        // a file (with the exec bit set), a nested dir + file, and a symlink
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("tool"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(src.join("tool"), std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::write(src.join("sub/data"), b"payload").unwrap();
        symlink("tool", src.join("link")).unwrap();

        copy_recursive(&src, &hold(base.path()), OsStr::new("dst"), true).unwrap();

        // regular files are physically independent copies (distinct inodes), with
        // their content intact
        assert_ne!(
            ino(&src.join("tool")),
            ino(&dst.join("tool")),
            "file shares the source inode — a write would reach the shared store"
        );
        assert_eq!(std::fs::read(dst.join("tool")).unwrap(), b"#!/bin/sh\n");
        assert_ne!(ino(&src.join("sub/data")), ino(&dst.join("sub/data")));
        assert_eq!(std::fs::read(dst.join("sub/data")).unwrap(), b"payload");
        // the executable bit survived — it is part of a path's NAR hash, so
        // dropping it would fail `nix-store --verify --check-contents`
        let mode = std::fs::metadata(dst.join("tool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o111;
        assert_eq!(mode, 0o111, "exec bit dropped");
        // the symlink was recreated as a symlink (never dereferenced), same target
        let meta = std::fs::symlink_metadata(dst.join("link")).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "link was not recreated as a symlink"
        );
        assert_eq!(
            std::fs::read_link(dst.join("link")).unwrap(),
            PathBuf::from("tool")
        );
    }

    #[test]
    fn copy_recursive_seals_each_directory_to_its_source_mode() {
        // A real store path arrives read-only (`0555`), which is the mode a copy has to
        // end at and cannot be built at: a directory sealed before its entries takes
        // none. Both halves are asserted here, the second by the content being present.
        let base = TmpDir::new();
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(src.join("bin")).unwrap();
        std::fs::write(src.join("bin/tool"), b"payload").unwrap();
        // nix's own shape: every directory of the path read-only, written innermost
        // first so each one is still writable when its entries are placed
        for d in ["bin", ""] {
            std::fs::set_permissions(src.join(d), std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        copy_recursive(&src, &hold(base.path()), OsStr::new("dst"), false)
            .expect("a read-only source must still copy");

        assert_eq!(std::fs::read(dst.join("bin/tool")).unwrap(), b"payload");
        for d in ["", "bin"] {
            let mode = std::fs::metadata(dst.join(d)).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o555,
                "the copy of `{d}` kept the mode it was built at instead of its source's"
            );
        }
    }

    /// An entry that is not a file, a directory or a symlink is refused by its path, not opened:
    /// nix puts nothing else in a store path, and a FIFO opened for its content waits for a writer
    /// for good, holding the launch with it.
    #[test]
    fn copy_recursive_refuses_what_a_store_path_never_holds() {
        let base = TmpDir::new();
        let src = base.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("data"), b"payload").unwrap();
        crate::testutil::make_fifo(&src.join("fifo"));

        let (from, at) = (src.clone(), base.path().to_path_buf());
        let err = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "a copy of a tree holding a FIFO",
            move || copy_recursive(&from, &hold(&at), OsStr::new("dst"), false),
        )
        .expect_err("a FIFO is no store path's content");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(
            err.to_string()
                .contains(&format!("`{}` is not a file", src.join("fifo").display())),
            "the refusal must name the entry: {err}"
        );
    }

    /// The project's database is asked of the paths that are there. For a first seed, which finds
    /// none of its closure, no cage is started.
    #[test]
    fn a_path_that_is_not_there_is_not_asked_of_the_database() {
        let base = TmpDir::new();
        let [project, nix] = ["project", "nix"].map(|name| base.join(name));
        std::fs::create_dir_all(project.join("aaa-there")).unwrap();
        std::fs::create_dir(&nix).unwrap();
        let (ran, bwrap) = (base.join("ran"), base.join("bwrap"));
        let record = format!("echo ran >> {}", crate::testutil::sh_word(&ran));
        crate::testutil::write_script(&bwrap, &record);
        let engine = Engine::for_tests(Path::new("/bin/sh"), &bwrap);
        let asked = |names: &[&str]| {
            let names: Vec<&OsStr> = names.iter().map(OsStr::new).collect();
            unregistered(&engine, &hold(&nix), &hold(&project), &names).unwrap();
            let runs = std::fs::read_to_string(&ran).unwrap_or_default();
            runs.lines().count()
        };
        crate::testutil::once_forks_let_go(|| asked(&["aaa-there"]) > 0);
        let runs = asked(&["aaa-there", "bbb-absent"]);
        assert!(runs > 1, "a path that is there is asked about");
        assert_eq!(asked(&["bbb-absent", "ccc-absent"]), runs);
    }

    #[test]
    fn a_seed_skips_an_existing_path_and_tops_up_a_missing_one() {
        let base = TmpDir::new();
        let shared = base.join("shared");
        let project = base.join("project");
        std::fs::create_dir_all(&project).unwrap();
        // the shared store holds two paths (each a directory tree, as a store path is)
        std::fs::create_dir_all(shared.join("aaa-old")).unwrap();
        std::fs::write(shared.join("aaa-old/file"), b"shared").unwrap();
        std::fs::create_dir_all(shared.join("bbb-new")).unwrap();
        std::fs::write(shared.join("bbb-new/file"), b"added").unwrap();
        // the project already holds `aaa-old` with content its own nix wrote
        std::fs::create_dir_all(project.join("aaa-old")).unwrap();
        std::fs::write(project.join("aaa-old/file"), b"project-wrote-this").unwrap();
        let pre = ino(&project.join("aaa-old/file"));

        // and holds what a collection cut short left of a third, which its database does not know
        std::fs::create_dir_all(shared.join("ccc-cut/lib")).unwrap();
        std::fs::write(shared.join("ccc-cut/file"), b"whole").unwrap();
        std::fs::write(shared.join("ccc-cut/lib/second"), b"whole").unwrap();
        std::fs::create_dir_all(project.join("ccc-cut")).unwrap();
        std::fs::write(project.join("ccc-cut/file"), b"wh").unwrap();
        // one the database does not know and that is not there is placed as any other is
        let unregistered = ["ccc-cut", "bbb-new"].map(OsString::from).into();

        let held = hold(&project);
        let names = ["aaa-old", "bbb-new", "ccc-cut"].map(OsStr::new);
        seed_paths(&shared, &held, &names, &unregistered, true, &|_| Ok(())).unwrap();
        for file in ["file", "lib/second"] {
            assert_eq!(
                std::fs::read(project.join("ccc-cut").join(file)).unwrap(),
                b"whole",
                "{file}"
            );
        }

        // the pre-existing path was left untouched (same inode, same content),
        // never overwritten — protecting whatever the project's nix has written
        assert_eq!(
            ino(&project.join("aaa-old/file")),
            pre,
            "an existing store path must not be overwritten"
        );
        assert_eq!(
            std::fs::read(project.join("aaa-old/file")).unwrap(),
            b"project-wrote-this"
        );
        // ...and the missing one was placed in full
        assert!(
            project.join("bbb-new/file").exists(),
            "missing path not topped up"
        );
        assert_eq!(
            std::fs::read(project.join("bbb-new/file")).unwrap(),
            b"added"
        );
        // no temporary placement leaked into the store directory
        let leaked = std::fs::read_dir(&project)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"));
        assert!(!leaked, "a temporary placement was left behind");
    }

    #[test]
    fn stage_clears_a_stale_temp_dir_before_copying() {
        // A crashed/SIGKILL'd seed can leave a directory tree at the temp name a later seed reuses
        // (the temp name is process-local). The copy must clear it first — `copy_recursive`'s
        // non-recursive dir-create would otherwise fail EEXIST and brick the re-seed.
        let base = TmpDir::new();
        let src = base.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("sub/file"), b"content").unwrap();
        let tmp = base.join(".tmp-stale-dest");
        // the leftover from a crashed seed: a non-empty directory tree at the temp name
        std::fs::create_dir_all(tmp.join("leftover")).unwrap();

        stage(
            &src,
            &hold(base.path()),
            OsStr::new(".tmp-stale-dest"),
            false,
        )
        .expect("a stale temp must be cleared, not fail EEXIST");
        assert_eq!(std::fs::read(tmp.join("sub/file")).unwrap(), b"content");
        assert!(
            !tmp.join("leftover").exists(),
            "the leftover was merged into"
        );
    }

    #[test]
    fn stage_clears_a_stale_temp_dir_that_was_already_sealed() {
        // The stale temp a crash actually leaves: one `copy_recursive` had finished, so
        // its directories are sealed read-only and a plain `remove_dir_all` cannot empty
        // them. Clearing it has to add write back, or the re-seed of that path meets its
        // own leftover as `EEXIST` and never recovers.
        let base = TmpDir::new();
        let src = base.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("sub/file"), b"content").unwrap();
        let tmp = base.join(".tmp-sealed-dest");
        std::fs::create_dir_all(tmp.join("leftover")).unwrap();
        std::fs::write(tmp.join("leftover/half"), b"partial").unwrap();
        for d in ["leftover", ""] {
            std::fs::set_permissions(tmp.join(d), std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        stage(
            &src,
            &hold(base.path()),
            OsStr::new(".tmp-sealed-dest"),
            false,
        )
        .expect("a sealed stale temp must be cleared, not fail EEXIST");
        assert_eq!(std::fs::read(tmp.join("sub/file")).unwrap(), b"content");
        assert!(
            !tmp.join("leftover").exists(),
            "the leftover was merged into"
        );
    }

    /// A copy that fails part-way leaves no half-copied tree behind: its temporary carries a name
    /// no later launch reuses, so nothing but `sbx gc` would ever take the space back.
    #[test]
    fn stage_discards_a_copy_that_failed_part_way() {
        let base = TmpDir::new();
        let src = base.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("sub/file"), b"content").unwrap();
        crate::testutil::make_fifo(&src.join("sub/fifo"));

        let err = stage(
            &src,
            &hold(base.path()),
            OsStr::new(".tmp-failed-dest"),
            false,
        )
        .expect_err("a FIFO fails the copy");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(
            std::fs::symlink_metadata(base.join(".tmp-failed-dest")).is_err(),
            "the half-copied temp was left behind"
        );
    }

    #[test]
    fn a_seeded_file_is_isolated_so_a_write_cannot_reach_the_source() {
        // The multi-tenant non-negotiable: a write to the project's copy must never
        // reach the shared store. A hard link would violate exactly this, so this is
        // the test that distinguishes the (safe) copy/reflink seed from a hard link.
        // `reflink_ok = true` asks for a copy-on-write clone where available; on this
        // host's ext4 (no reflink) it exercises the full-copy fallback, which is the
        // isolation proven here. A reflink's copy-on-write isolation, where the
        // filesystem supports it, is the kernel's FICLONE guarantee.
        let base = TmpDir::new();
        let shared = base.join("shared");
        let proj = base.join("proj");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(shared.join("libc"), b"GENUINE").unwrap();
        std::fs::set_permissions(shared.join("libc"), std::fs::Permissions::from_mode(0o444))
            .unwrap();

        place_file(&shared.join("libc"), &hold(&proj), OsStr::new("libc"), true).unwrap();

        // the copy is a distinct inode...
        assert_ne!(ino(&shared.join("libc")), ino(&proj.join("libc")));
        // ...so a same-uid agent removing the read-only mode and overwriting its
        // copy leaves the shared source byte-for-byte unchanged
        std::fs::set_permissions(proj.join("libc"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::write(proj.join("libc"), b"TROJAN").unwrap();
        assert_eq!(
            std::fs::read(shared.join("libc")).unwrap(),
            b"GENUINE",
            "a write to the project copy reached the shared source"
        );
    }

    #[test]
    fn place_atomically_treats_a_lost_race_as_success_and_keeps_the_winner() {
        // The concurrency case: another seed of the same project already renamed the
        // identical, content-addressed path into place. Our rename then fails, but the
        // path is present — so this is success, the winner's tree is left untouched,
        // and our now-redundant temp is discarded.
        let base = TmpDir::new();
        // the winner's tree already sits at the real name. A store path is a non-empty
        // directory, so renaming our temp onto it fails (ENOTEMPTY) — exactly the race.
        let dest = base.join("aaa-pkg");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("file"), b"winner").unwrap();
        // our temp copy, ready to be moved in
        let tmp = base.join(".tmp-1-aaa-pkg");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("file"), b"loser").unwrap();

        place_atomically(
            &hold(base.path()),
            OsStr::new(".tmp-1-aaa-pkg"),
            OsStr::new("aaa-pkg"),
        )
        .expect("a lost race is success, not an error");

        assert_eq!(
            std::fs::read(dest.join("file")).unwrap(),
            b"winner",
            "the winner's path was overwritten by the race loser"
        );
        assert!(
            !tmp.exists(),
            "the redundant temp was not discarded after losing the race"
        );
    }

    /// What stood at the name is gone with its temporary one, and where the two cannot be
    /// exchanged, since nothing stands there any more, the copy is placed.
    #[test]
    fn a_replaced_path_leaves_nothing_of_what_it_replaces() {
        for stood in [true, false] {
            let base = TmpDir::new();
            let (dest, tmp) = (base.join("aaa-pkg"), base.join(".tmp-1-aaa-pkg"));
            std::fs::create_dir(&tmp).unwrap();
            std::fs::write(tmp.join("file"), b"whole").unwrap();
            if stood {
                std::fs::create_dir(&dest).unwrap();
                std::fs::write(dest.join("left"), b"cut").unwrap();
            }
            let (from, to) = (OsStr::new(".tmp-1-aaa-pkg"), OsStr::new("aaa-pkg"));
            replace_atomically(&hold(base.path()), from, to).unwrap();
            assert_eq!(std::fs::read(dest.join("file")).unwrap(), b"whole");
            assert!(!dest.join("left").exists() && !tmp.exists(), "{stood}");
        }
    }

    #[test]
    fn place_atomically_propagates_a_non_race_failure_and_discards_the_temp() {
        // A failure that is *not* a lost race — the destination is still absent — must
        // propagate, and must still leave no temp behind: a partial copy must never
        // accumulate in the store directory.
        let base = TmpDir::new();
        let tmp = base.join(".tmp-1-x");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("file"), b"payload").unwrap();
        // renaming onto a name no filesystem can hold fails (ENAMETOOLONG) with the
        // destination still absent — the propagating branch, not the race one
        let dest = "x".repeat(300);

        place_atomically(
            &hold(base.path()),
            OsStr::new(".tmp-1-x"),
            OsStr::new(&dest),
        )
        .expect_err("a non-race failure must propagate");

        assert!(
            !tmp.exists(),
            "the temp was not discarded after a hard placement failure"
        );
    }

    /// A link the cage planted at a name the seed is about to create is refused, and the file it
    /// names keeps its bytes.
    ///
    /// The seed fills its temporary tree inside the store the cage holds read-write, so in-cage
    /// code watching that directory can put a link at a file's name before the file is made. A
    /// create that follows it truncates the file the link names and writes the store's content
    /// over it. Both branches are covered, the clone and the copy.
    #[test]
    fn a_link_planted_at_a_seeded_name_is_refused_and_not_written_through() {
        for reflink_ok in [true, false] {
            let base = TmpDir::new();
            let src = base.join("src");
            std::fs::write(&src, b"store content").unwrap();
            let witness = base.join("witness");
            std::fs::write(&witness, b"the user's file").unwrap();
            let tree = base.join("tree");
            std::fs::create_dir_all(&tree).unwrap();
            symlink(&witness, tree.join("file")).unwrap();

            let placed = place_file(&src, &hold(&tree), OsStr::new("file"), reflink_ok);

            assert_eq!(
                placed.map_err(|e| e.kind()).err(),
                Some(io::ErrorKind::AlreadyExists),
                "reflink_ok={reflink_ok}: a planted name must fail the placement"
            );
            assert_eq!(
                std::fs::read(&witness).unwrap(),
                b"the user's file",
                "reflink_ok={reflink_ok}: the file the link names was written"
            );
            assert!(
                std::fs::symlink_metadata(tree.join("file"))
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "reflink_ok={reflink_ok}: the planted link is left for the user to see"
            );
        }
    }

    /// An entry already at a name the seed creates is reported by the path the user finds it at,
    /// for each kind of entry the copy makes: a directory, a link and a file. The kernel's answer,
    /// `File exists`, names nothing, and the seed meets it in a tree a cage of the project writes.
    #[test]
    fn an_entry_already_at_a_name_the_seed_creates_is_named_by_its_path() {
        let base = TmpDir::new();
        let src = base.join("src");
        std::fs::create_dir_all(src.join("dir")).unwrap();
        std::fs::write(src.join("file"), b"store content").unwrap();
        symlink("file", src.join("link")).unwrap();
        let witness = base.join("witness");
        std::fs::write(&witness, b"the user's file").unwrap();
        let tree = base.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        // The descriptor's path, as the kernel resolves it: the test's directory may sit behind a
        // link.
        let shown = std::fs::canonicalize(&tree).unwrap();

        for kind in ["dir", "link", "file"] {
            symlink(&witness, tree.join(kind)).unwrap();
            let err = copy_recursive(&src.join(kind), &hold(&tree), OsStr::new(kind), false)
                .expect_err(kind);
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{kind}: {err}");
            let path = shown.join(kind);
            assert!(
                err.to_string().contains(&format!("`{}`", path.display())),
                "{kind}: the error does not name `{}`: {err}",
                path.display()
            );
            assert_eq!(
                std::fs::read(&witness).unwrap(),
                b"the user's file",
                "{kind}: the file the link names was written"
            );
        }
    }

    /// Nothing copied takes its name before it is flushed: a power cut between the two would leave a
    /// path every later seed skips for being there, with files that are empty. A path already there
    /// is not copied, so there is nothing to flush.
    #[test]
    fn a_copy_is_flushed_before_it_takes_its_name() {
        let base = TmpDir::new();
        let (shared, project) = (base.join("shared"), base.join("project"));
        std::fs::create_dir_all(&project).unwrap();
        let names: Vec<String> = (0..SEED_BATCH + 1).map(|n| format!("{n:03}-pkg")).collect();
        for name in &names {
            std::fs::create_dir_all(shared.join(name)).unwrap();
            std::fs::write(shared.join(name).join("file"), name).unwrap();
        }
        let named: Vec<&OsStr> = names.iter().map(OsStr::new).collect();
        let held = hold(&project);
        let there = || -> (usize, usize) {
            let all: Vec<String> = std::fs::read_dir(&project)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            let staged = all.iter().filter(|n| n.starts_with(".tmp-")).count();
            (staged, all.len() - staged)
        };
        // What the directory holds at each flush: how many are staged, and how many named.
        let seen = std::cell::RefCell::new(Vec::new());
        let flush = |_: &OwnedFd| {
            seen.borrow_mut().push(there());
            Ok(())
        };
        seed_paths(&shared, &held, &named, &HashSet::new(), false, &flush).unwrap();
        assert_eq!(seen.take(), [(SEED_BATCH, 0), (1, SEED_BATCH)]);
        assert_eq!(there(), (0, names.len()));

        seed_paths(&shared, &held, &named, &HashSet::new(), false, &flush).unwrap();
        assert!(seen.take().is_empty(), "nothing was copied");

        // A flush that fails names nothing, and leaves no copy behind.
        std::fs::create_dir_all(shared.join("late-pkg")).unwrap();
        std::fs::write(shared.join("late-pkg/file"), "late").unwrap();
        let late = [OsStr::new("late-pkg")];
        seed_paths(&shared, &held, &late, &HashSet::new(), false, &|_| {
            Err(io::Error::other("the disk is gone"))
        })
        .expect_err("a copy that is not on the disk is not placed");
        assert_eq!(there(), (0, names.len()));
        sync_filesystem_holding(&held).expect("the directory a seed holds can be flushed");
    }

    /// A seed that copies something first takes away what a seed that is gone left half done, and
    /// leaves the copies of one still running, and what is not a seed's.
    #[test]
    fn a_seed_discards_what_a_dead_one_left_behind() {
        let base = TmpDir::new();
        let (shared, project) = (base.join("shared"), base.join("project"));
        std::fs::create_dir_all(shared.join("aaa-pkg")).unwrap();
        let mut gone = std::process::Command::new("/bin/true").spawn().unwrap();
        gone.wait().unwrap();
        let abandoned = project.join(format!(".tmp-{}-7-bbb-pkg", gone.id()));
        let running = project.join(format!(".tmp-{}-7-bbb-pkg", std::process::id()));
        let not_ours = project.join(".tmp-link-1-2");
        for tree in [&abandoned, &running, &not_ours] {
            std::fs::create_dir_all(tree.join("bin")).unwrap();
        }
        std::fs::set_permissions(&abandoned, std::fs::Permissions::from_mode(0o555)).unwrap();
        let names = [OsStr::new("aaa-pkg")];
        let none = HashSet::new();
        seed_paths(&shared, &hold(&project), &names, &none, false, &|_| Ok(())).unwrap();
        assert!(project.join("aaa-pkg").is_dir());
        assert!(!abandoned.exists(), "a dead seed's copy was left");
        assert!(running.exists(), "a running seed lost its copy");
        assert!(not_ours.exists(), "a file no seed made was removed");
    }

    /// A store directory the cage swaps for a link after the walk checked it does not redirect the
    /// seed: what is placed lands in the directory the walk reached.
    ///
    /// The descriptor is taken from the walk before the swap, as [`prepare`] takes it. A test that
    /// opened its own after the swap would hold the link's target and prove nothing.
    #[test]
    fn a_store_swapped_for_a_link_after_the_walk_is_not_written_through() {
        let base = TmpDir::new();
        let store_dir = base.join("store");
        let shared = base.join("shared");
        std::fs::create_dir_all(shared.join("aaa-pkg")).unwrap();
        std::fs::write(shared.join("aaa-pkg/file"), b"payload").unwrap();
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();

        let held = hold_dir_chain(&store_dir, "store").unwrap();
        let real = store_dir.join("nix/store.real");
        std::fs::rename(store_dir.join("nix/store"), &real).unwrap();
        symlink(&elsewhere, store_dir.join("nix/store")).unwrap();

        seed_paths(
            &shared,
            &held,
            &[OsStr::new("aaa-pkg")],
            &HashSet::new(),
            false,
            &sync_filesystem_holding,
        )
        .expect("the seed places the path in the directory it holds");

        let landed: Vec<_> = std::fs::read_dir(&elsewhere)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(
            landed.is_empty(),
            "the seed wrote through the link: {landed:?}"
        );
        assert_eq!(
            std::fs::read(real.join("aaa-pkg/file")).unwrap(),
            b"payload",
            "the path did not land in the directory the walk checked"
        );
    }

    /// A dump whose reader cannot be started is killed and reaped, not left running, or unreaped
    /// once it ends, for as long as sbx runs.
    #[test]
    fn a_dump_whose_reader_cannot_start_is_reaped() {
        let base = TmpDir::new();
        // The kernel names a process after the file it was started from, a link included, which
        // tells this dump apart from every other child of the test process.
        let name = "unreaped-dump";
        let shell = base.join(name);
        symlink("/bin/sh", &shell).unwrap();
        let mut dump = std::process::Command::new(&shell);
        dump.args(["-c", "echo dump"]);

        let load = std::process::Command::new(base.join("no-such-load"));
        let err = run_piped(dump, load, LOAD_TIME, &|| ())
            .map(|_| ())
            .expect_err("a reader that does not exist cannot be started");
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        let left = children_named(name);
        assert!(left.is_empty(), "the dump is still a child, pid {left:?}");
    }

    /// A reader that ends before it has read what the writer has left to say is a failure with a
    /// reason, not a wait for a pipe nobody empties. The writer makes small writes of more than a
    /// pipe holds.
    #[test]
    fn a_reader_that_ends_early_leaves_its_reason_and_no_wait() {
        let shell = |script: &str| {
            let mut sh = std::process::Command::new("/bin/sh");
            sh.args(["-c", script]);
            sh
        };
        let dump = shell(
            "i=0; while [ $i -lt 4000 ]; do echo a registration of a store path, one of many; \
             i=$((i + 1)); done",
        );
        let load = shell("echo the database is not one >&2; exit 1");
        let (_, load) = crate::testutil::returns_within(
            std::time::Duration::from_secs(30),
            "a dump whose reader ended early",
            move || run_piped(dump, load, LOAD_TIME, &|| ()),
        )
        .unwrap();
        assert_eq!(load.status.code(), Some(1));
        assert_eq!(
            load_db_failure(&load.stderr).to_string(),
            "nix-store --load-db failed (it sees the project's store at `/project`): the database \
             is not one"
        );
    }

    /// A load that does not end is said to take long, then stopped with what feeds it, and is not
    /// tried again: every launch of a project whose database never answers would wait for ever, and
    /// hold the shared store's collector with it.
    #[test]
    fn a_load_that_does_not_end_is_stopped() {
        let base = TmpDir::new();
        let named = |name: &str| {
            let shell = base.join(name);
            symlink("/bin/sh", &shell).unwrap();
            std::process::Command::new(shell)
        };
        // Both stop where they are once they have said something, the dump too: one that still
        // wrote would end by itself, with nobody left to read it.
        let mut dump = named("endless-dump");
        dump.args(["-c", "echo a registration; kill -STOP $$"]);
        let mut load = named("endless-load");
        load.args(["-c", "echo it waits >&2; kill -STOP $$"]);
        let time = LoadTime {
            said: Duration::from_millis(50),
            most: Duration::from_millis(300),
        };
        let (told, (err, slow)) = crate::testutil::returns_within(
            Duration::from_secs(60),
            "a load that does not end",
            move || {
                let slow = std::cell::Cell::new(0);
                let started = Instant::now();
                let ran = run_piped(dump, load, time, &|| slow.set(slow.get() + 1));
                (
                    started.elapsed(),
                    (ran.map(|_| ()).unwrap_err(), slow.get()),
                )
            },
        );
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(told >= time.most, "{told:?}");
        assert_eq!(slow, 1);
        for name in ["endless-dump", "endless-load"] {
            let left = children_named(name);
            assert!(left.is_empty(), "{name} is still a child, pid {left:?}");
        }
    }

    /// The pids of this process's children named `comm`, a child that has ended and is not reaped
    /// included.
    fn children_named(comm: &str) -> Vec<u32> {
        let me = std::process::id();
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
            .filter(|&pid| super::super::attach::read_ppid(pid) == Some(me))
            .filter(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .is_ok_and(|name| name.trim_end() == comm)
            })
            .collect()
    }

    #[test]
    fn retry_transient_retries_a_transient_error_then_succeeds() {
        use std::cell::Cell;
        // The load-db retry's control flow, exercised without a process: an error the predicate
        // deems transient is retried, and a success on a later attempt is returned. The counter
        // proves it actually re-ran (twice failing, then ok).
        let calls = Cell::new(0);
        let out = retry_transient(
            6,
            || {
                let n = calls.get() + 1;
                calls.set(n);
                if n < 3 {
                    Err(io::Error::other(
                        "nix-store --load-db failed: database is locked",
                    ))
                } else {
                    Ok(n)
                }
            },
            |e| e.to_string().contains("--load-db"),
        );
        assert_eq!(out.unwrap(), 3, "it must succeed on the third attempt");
        assert_eq!(
            calls.get(),
            3,
            "it must have retried exactly to the success"
        );
    }

    #[test]
    fn retry_transient_stops_after_the_attempt_budget() {
        use std::cell::Cell;
        // A persistently transient error is retried up to the budget, then the last error is
        // returned — it never loops unbounded.
        let calls = Cell::new(0);
        let out: io::Result<()> = retry_transient(
            4,
            || {
                calls.set(calls.get() + 1);
                Err(io::Error::other("nix-store --load-db failed: still locked"))
            },
            |e| e.to_string().contains("--load-db"),
        );
        assert!(out.is_err());
        assert_eq!(
            calls.get(),
            4,
            "it must try exactly the budgeted number of times"
        );
    }

    #[test]
    fn retry_transient_does_not_retry_a_non_transient_error() {
        use std::cell::Cell;
        // A failure the predicate does not recognise (a real, deterministic error) surfaces at once,
        // without burning the retry budget — so a genuinely broken seed fails promptly.
        let calls = Cell::new(0);
        let out: io::Result<()> = retry_transient(
            6,
            || {
                calls.set(calls.get() + 1);
                Err(io::Error::other("nix-store --dump-db failed"))
            },
            |e| e.to_string().contains("--load-db"),
        );
        assert!(out.is_err());
        assert_eq!(calls.get(), 1, "a non-transient error must not be retried");
    }

    /// A name planted in the store's state while the registration ran fails it at once, by the path
    /// the host knows it at, where nix in its cage names it as that cage sees it. On a store whose
    /// state is its own, a failure keeps nix's reason and is retried.
    #[test]
    fn a_name_planted_while_the_registration_ran_is_refused_by_name_and_not_retried() {
        use std::cell::Cell;
        let nix_says = "nix-store --load-db failed (it sees the project's store at `/project`): \
                        error: creating directory \"/project/nix/var/nix/db\": File exists";
        let base = TmpDir::new();
        let store_dir = base.join("store");
        ensure_nix_state(&store_dir).unwrap();
        let calls = Cell::new(0);
        let failing = || {
            calls.set(calls.get() + 1);
            Err(io::Error::other(nix_says))
        };

        let err = retry_load(&store_dir, failing).unwrap_err();
        assert_eq!(calls.get(), LOAD_DB_ATTEMPTS, "a lost lock race is retried");
        assert_eq!(err.to_string(), nix_says, "nix's reason is lost");

        let db = store_dir.join("nix/var/nix/db");
        std::fs::remove_dir(&db).unwrap();
        symlink(base.join("elsewhere"), &db).unwrap();
        calls.set(0);
        let err = retry_load(&store_dir, failing).unwrap_err();
        assert_eq!(calls.get(), 1, "a planted name was retried: {err}");
        assert!(
            err.to_string().contains(&format!("`{}`", db.display())),
            "the refusal does not name `{}`: {err}",
            db.display()
        );
        assert!(
            db.symlink_metadata().unwrap().file_type().is_symlink(),
            "the planted link is left for the user to see"
        );
    }

    /// The collection's cage is given what nix's search for roots reads of the host and nothing
    /// more: a link standing in for an out-link that names a store path, one naming no store path
    /// for one that names something else, an empty directory for something that is not a link, and
    /// nothing for a target that is missing, inside the store, or under what the cage binds
    /// unchanged. A relative target is resolved against the root's own directory.
    #[test]
    fn the_collection_stands_in_for_what_its_roots_ask_of_the_host() {
        use super::super::spec::Mount;
        let base = TmpDir::new();
        let store_dir = base.join("store");
        ensure_nix_state(&store_dir).unwrap();
        let proj = base.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let gcroots = gcroots_dir(&store_dir);
        let auto = gcroots.join("auto");
        std::fs::create_dir_all(&auto).unwrap();
        let built = PathBuf::from("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built");
        let other = PathBuf::from("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-other");

        symlink(&built, proj.join("result")).unwrap();
        symlink(proj.join("result"), auto.join("in-store")).unwrap();
        symlink("/etc/hostname", proj.join("elsewhere")).unwrap();
        symlink(proj.join("elsewhere"), auto.join("not-in-store")).unwrap();
        symlink(proj.join("absent"), auto.join("missing")).unwrap();
        std::fs::write(proj.join("file"), b"").unwrap();
        symlink(proj.join("file"), auto.join("not-a-link")).unwrap();
        symlink(&other, proj.join("rel")).unwrap();
        symlink("../../../../../../proj/rel", auto.join("relative")).unwrap();
        symlink(&other, gcroots.join("direct")).unwrap();
        symlink(store_dir.join("nix/var/nix/db"), auto.join("inside")).unwrap();
        symlink("/usr", auto.join("from-host")).unwrap();
        let profiles = store_dir.join("nix/var/nix/profiles");
        symlink(&built, profiles.join("profile")).unwrap();

        let mut staged = collection_standins(&store_dir).unwrap();
        staged.sort_by(|a, b| a.dest().cmp(b.dest()));
        assert_eq!(
            staged,
            [
                Mount::Symlink {
                    target: NOT_A_STORE_PATH.into(),
                    dest: proj.join("elsewhere"),
                },
                Mount::Tmpfs {
                    dest: proj.join("file"),
                },
                Mount::Symlink {
                    target: other,
                    dest: proj.join("rel"),
                },
                Mount::Symlink {
                    target: built,
                    dest: proj.join("result"),
                },
            ]
        );
    }

    /// A root whose answer the collection's cage cannot give as the host does refuses the
    /// collection, by name, rather than leaving it out: one under what the cage keeps for itself,
    /// one below another the host holds as a link, and more of them, or deeper, than it reads.
    #[test]
    fn a_root_the_collections_cage_cannot_stand_in_for_refuses_it() {
        let refused = |store_dir: &Path, why: &str| {
            let err = collection_standins(store_dir).expect_err(why);
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{why}: {err}");
            err.to_string()
        };

        let base = TmpDir::new();
        let store_dir = base.join("store");
        ensure_nix_state(&store_dir).unwrap();
        let auto = gcroots_dir(&store_dir).join("auto");
        std::fs::create_dir_all(&auto).unwrap();
        symlink("/proc/self/root/result", auto.join("own")).unwrap();
        let why = refused(&store_dir, "under the cage's /proc");
        assert!(why.contains("under `/proc`"), "{why}");
        std::fs::remove_file(auto.join("own")).unwrap();

        let proj = base.join("proj");
        std::fs::create_dir_all(proj.join("real")).unwrap();
        symlink(proj.join("real"), proj.join("link")).unwrap();
        symlink(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x",
            proj.join("real/result"),
        )
        .unwrap();
        symlink(proj.join("link"), auto.join("outer")).unwrap();
        symlink(proj.join("link/result"), auto.join("inner")).unwrap();
        let why = refused(
            &store_dir,
            "a target below another the host holds as a link",
        );
        assert!(
            why.contains(&format!(
                "`{}` is a link on the host",
                proj.join("link").display()
            )),
            "{why}"
        );
        std::fs::remove_file(auto.join("outer")).unwrap();
        collection_standins(&store_dir).expect("the inner root alone is staged");
        std::fs::remove_file(auto.join("inner")).unwrap();

        let many = base.join("many");
        std::fs::create_dir_all(&many).unwrap();
        for i in 0..=STANDINS_MAX {
            std::fs::write(many.join(i.to_string()), b"").unwrap();
            symlink(many.join(i.to_string()), auto.join(format!("r{i}"))).unwrap();
        }
        let why = refused(&store_dir, "more stand-ins than the cage takes");
        assert!(
            why.contains(&format!("more than {STANDINS_MAX} places")),
            "{why}"
        );
        std::fs::remove_dir_all(&auto).unwrap();

        let mut deep = gcroots_dir(&store_dir);
        for _ in 0..=ROOTS_DEPTH_MAX {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let why = refused(&store_dir, "deeper than it reads");
        assert!(
            why.contains(&format!("more than {ROOTS_DEPTH_MAX} directories deep")),
            "{why}"
        );
    }

    /// The collection's cage binds nothing of the host's but its store, read-write from the
    /// descriptor at the store's own path, and what every engine needs read-only: no project, no
    /// home. It has no network, runs the arguments it is given, and takes the stand-ins last.
    #[test]
    fn the_collections_cage_binds_nothing_of_the_host_but_its_store() {
        use super::super::spec::{Mount, NetPolicy};
        let standin = Mount::Symlink {
            target: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x".into(),
            dest: "/work/proj/result".into(),
        };
        let spec = store_cage(
            Path::new("/opt/engine/nix-store"),
            7,
            Path::new("/data/projects/p/store"),
            vec![standin.clone()],
            &[OsStr::new("--gc"), OsStr::new("--print-dead")],
        )
        .unwrap();
        let from_host: Vec<(&Path, &Path)> = spec
            .mounts
            .iter()
            .filter_map(|m| match m {
                Mount::Bind { src, dest }
                | Mount::RoBind { src, dest }
                | Mount::RoBindTry { src, dest }
                | Mount::DevBind { src, dest } => Some((src.as_path(), dest.as_path())),
                _ => None,
            })
            .collect();
        assert_eq!(
            from_host,
            [
                (Path::new("/usr"), Path::new("/usr")),
                (Path::new("/etc/ld.so.cache"), Path::new("/etc/ld.so.cache")),
                (Path::new("/nix/store"), Path::new("/nix/store")),
                (
                    Path::new("/opt/engine/nix-store"),
                    Path::new("/bin/nix-store")
                ),
                (
                    Path::new("/proc/self/fd/7"),
                    Path::new("/data/projects/p/store/nix")
                ),
            ]
        );
        assert!(
            matches!(spec.mounts.last(), Some(m) if *m == standin),
            "the stand-ins come last"
        );
        assert_eq!(spec.net, NetPolicy::Isolated);
        assert_eq!(
            spec.cmd,
            [
                "/bin/nix-store",
                "--store",
                "/data/projects/p/store",
                "--gc",
                "--print-dead"
            ]
            .map(std::ffi::OsString::from)
        );
    }

    /// What `nix-store` writes into is given back to its owner when the cage took the write or the
    /// search away, the other bits kept, and nothing else changes: a store path keeps its read-only
    /// mode, and a directory that has its owner's bits is left as it is.
    #[test]
    fn the_owner_gets_back_what_nix_store_writes_into() {
        let base = TmpDir::new();
        let store_dir = base.join("store");
        ensure_nix_state(&store_dir).unwrap();
        let nix = store_dir.join("nix");
        let path = nix.join("store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x");
        std::fs::create_dir(&path).unwrap();
        let set = |rel: &Path, mode: u32| {
            std::fs::set_permissions(rel, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let mode = |at: &Path| std::fs::symlink_metadata(at).unwrap().mode() & 0o7777;
        set(&path, 0o555);
        set(&nix.join("var/nix/gcroots"), 0o750);
        set(&nix.join("store/.links"), 0o555);
        set(&nix.join("var/nix/db"), 0o500);
        set(&nix.join("var/nix"), 0o100);
        set(&nix.join("store"), 0o500);

        ensure_nix_state(&store_dir).unwrap();

        assert_eq!(mode(&nix.join("store")), 0o700);
        assert_eq!(mode(&nix.join("store/.links")), 0o755);
        assert_eq!(mode(&nix.join("var/nix")), 0o700);
        assert_eq!(mode(&nix.join("var/nix/db")), 0o700);
        assert_eq!(mode(&nix.join("var/nix/gcroots")), 0o750);
        assert_eq!(mode(&path), 0o555, "a store path is read-only by design");
    }

    /// A store whose `nix/` the cage closed to its owner is prepared all the same: it is on the way
    /// to the directory the seed is copied into.
    #[test]
    fn a_store_closed_to_its_owner_is_prepared() {
        let base = TmpDir::new();
        let layout = Layout::under(base.path());
        let nowhere = Path::new("/nonexistent");
        let engine = Engine::for_tests(nowhere, nowhere);
        // Once with nothing there yet.
        prepare(&engine, &layout, "p1", &[]).unwrap();
        let nix = store_dir_for(&layout, "p1").join("nix");
        let set = |mode| std::fs::set_permissions(&nix, std::fs::Permissions::from_mode(mode));
        let mut refused = Vec::new();
        for mode in [0o000, 0o600] {
            set(mode).unwrap();
            if nix.join("store").symlink_metadata().is_ok() {
                set(0o700).unwrap();
                skip_incapable!("skipping: this process enters a directory without a search bit");
                return;
            }
            if let Err(why) = prepare(&engine, &layout, "p1", &[]) {
                refused.push(format!("{mode:o}: {why}"));
            }
            set(0o700).unwrap();
        }
        assert!(refused.is_empty(), "{refused:#?}");
    }

    /// The paths a seed names lie under sbx's data directory, which the environment places, and a
    /// line break there must not start a line that reads as sbx's own. One row per message, each
    /// with a phrase only that message prints: the notes before a wait for a lock and of a long
    /// registration, the end of one that does not end, and the refusals of an entry the seed does
    /// not copy, of one already there, of one where `nix-store` keeps a file of its own, and of a
    /// root with no name.
    #[test]
    fn the_paths_a_seed_names_are_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let base = TmpDir::new();
        let data = base.join(&format!("o\n{FORGED}"));
        let layout = Layout::under(&data);
        let store_dir = store_dir_for(&layout, "p1");

        let src = data.join("shared");
        std::fs::create_dir_all(&src).unwrap();
        crate::testutil::make_fifo(&src.join("fifo"));
        let (from, at) = (src.clone(), data.clone());
        let not_copied = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "a copy of a tree holding a FIFO",
            move || copy_recursive(&from, &hold(&at), OsStr::new("dst"), false),
        )
        .expect_err("a FIFO is no store path's content");

        std::fs::write(src.join("file"), b"payload").unwrap();
        std::fs::write(data.join("taken"), b"").unwrap();
        let already = copy_recursive(&src.join("file"), &hold(&data), OsStr::new("taken"), false)
            .expect_err("an entry already there is not written through");

        let nix = store_dir.join("nix");
        std::fs::create_dir_all(nix.join("var/nix")).unwrap();
        symlink("/etc/hostname", nix.join("var/nix/gc.lock")).unwrap();
        let not_a_file = refuse_unless_file(&nix.join("var/nix/gc.lock"))
            .expect_err("a link where nix-store keeps a file is refused");

        let nameless = gcroot_roots(
            &store_dir,
            &[PathBuf::from(format!("/nix/store/x\n{FORGED}/.."))],
        )
        .expect_err("a root with no name is refused");

        let rows = [
            (
                "the shared store's lock",
                seed_shared_lock_wait_note(&shared_gc_lock_path(&layout)),
                "which `sbx gc` takes while it collects the shared store",
            ),
            (
                "the seed record's lock",
                seed_mode_lock_wait_note(&store_dir.join(SEED_MODE_LOCK)),
                "while it records how the project's store was seeded",
            ),
            (
                "a registration that takes long",
                long_load_note(&store_dir),
                "makes it wait",
            ),
            (
                "a registration that does not end",
                load_out_of_time(&store_dir, LOAD_TIME.most).to_string(),
                "did not end within 600 seconds",
            ),
            (
                "an entry the seed does not copy",
                not_copied.to_string(),
                "is not a file, a directory or a symlink",
            ),
            (
                "an entry already there",
                already.to_string(),
                "already exists where the seed creates a new entry",
            ),
            (
                "an entry where nix-store keeps a file",
                not_a_file.to_string(),
                "where `nix-store` keeps a file of its own",
            ),
            (
                "a root with no name",
                nameless.to_string(),
                "names no store path to root",
            ),
        ];
        let failed: Vec<_> = rows
            .iter()
            .filter(|(_, message, phrase)| {
                !message.contains(phrase) || message.lines().any(|line| line.starts_with(FORGED))
            })
            .map(|(label, message, _)| (label, message))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A root the collection's cage cannot stand in for is refused by the names its link and its
    /// target hold, which a cage of the project writes, and by the store's own path, under sbx's
    /// data directory: a line break in any of them must not start a line that reads as sbx's own.
    /// One row per refusal, each with a phrase only that refusal prints.
    #[test]
    fn the_roots_the_collection_refuses_are_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let base = TmpDir::new();
        let forged = format!("o\n{FORGED}");
        let refused = |store_dir: &Path| match collection_standins(store_dir) {
            Ok(_) => String::from("no refusal"),
            Err(e) => e.to_string(),
        };
        // The store's own path holds the line break only where the refusal names nothing else.
        let store = |name: &str, in_data: bool| {
            let data = base.join(name);
            let store_dir = if in_data { data.join(&forged) } else { data }.join("store");
            ensure_nix_state(&store_dir).unwrap();
            let auto = gcroots_dir(&store_dir).join("auto");
            std::fs::create_dir_all(&auto).unwrap();
            (store_dir, auto)
        };

        let (own, auto) = store("own", false);
        symlink(format!("/proc/{forged}"), auto.join("own")).unwrap();

        let (deep, _) = store("deep", false);
        let mut below = gcroots_dir(&deep);
        for depth in 0..=ROOTS_DEPTH_MAX {
            below.push(if depth == 1 { forged.as_str() } else { "d" });
        }
        std::fs::create_dir_all(&below).unwrap();

        let (unlooked, auto) = store("unlooked", false);
        symlink(format!("/{}", "a".repeat(256)), auto.join(&forged)).unwrap();

        let (linked, auto) = store("linked", false);
        let proj = base.join("proj");
        std::fs::create_dir_all(proj.join("real")).unwrap();
        symlink(proj.join("real"), proj.join(&forged)).unwrap();
        symlink(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x",
            proj.join("real/result"),
        )
        .unwrap();
        symlink(proj.join(&forged), auto.join("outer")).unwrap();
        symlink(proj.join(&forged).join("result"), auto.join("inner")).unwrap();

        let (many, auto) = store("many", true);
        let targets = base.join("targets");
        std::fs::create_dir_all(&targets).unwrap();
        for i in 0..=STANDINS_MAX {
            std::fs::write(targets.join(i.to_string()), b"").unwrap();
            symlink(targets.join(i.to_string()), auto.join(format!("r{i}"))).unwrap();
        }

        let file = base.join(&forged).join("file");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"").unwrap();
        let tree = file.join("nix");
        let on_the_way = match standin_for(&tree, &tree.join("var/nix/gcroots/x"), &file) {
            Ok(_) => String::from("no refusal"),
            Err(e) => e.to_string(),
        };

        let rows = [
            (
                "a target under what the cage keeps",
                refused(&own),
                "which the collection's cage keeps for itself",
            ),
            ("an entry too deep", refused(&deep), "directories deep"),
            (
                "a target that cannot be looked at",
                refused(&unlooked),
                "which cannot be looked at",
            ),
            (
                "a target the host holds as a link",
                refused(&linked),
                "is a link on the host, and another root's target lies below it",
            ),
            (
                "more stand-ins than the cage takes",
                refused(&many),
                "places outside it",
            ),
            (
                "a target on the way to a mount",
                on_the_way,
                "on the way to what the collection's cage mounts",
            ),
        ];
        let failed: Vec<_> = rows
            .iter()
            .filter(|(_, message, phrase)| {
                !message.contains(phrase) || message.lines().any(|line| line.starts_with(FORGED))
            })
            .map(|(label, message, _)| (label, message))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A `nix-store` the seed runs that fails is reported with nix's reason, which quotes the paths
    /// it failed on, the shared store's under sbx's data directory among them: a line break in one
    /// must not start a line that reads as sbx's own. One row per failure, each with a phrase only
    /// that failure prints. The registration's keeps what its retry looks for.
    #[test]
    fn what_nix_store_says_of_a_failed_seed_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let says = format!(
            "error: opening lock file '/home/u/.local/share/sbx\n{FORGED}/store/nix/var/nix/db/\
             big-lock': Permission denied\n"
        );
        let rows = [
            (
                "the closure's query",
                requisites_failure(says.as_bytes()).to_string(),
                "nix-store --query --requisites failed: error: opening lock file",
            ),
            (
                "the registration",
                load_db_failure(says.as_bytes()).to_string(),
                "(it sees the project's store at `/project`): error: opening lock file",
            ),
        ];
        let failed: Vec<_> = rows
            .iter()
            .filter(|(_, message, phrase)| {
                !message.contains(phrase) || message.lines().any(|line| line.starts_with(FORGED))
            })
            .map(|(label, message, _)| (label, message))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");

        let failure = load_db_failure(says.as_bytes());
        assert_eq!(failure.kind(), io::ErrorKind::Other, "{failure}");
        assert!(failure.to_string().contains("--load-db"), "{failure}");
        assert_eq!(
            load_db_failure(b" \n").to_string(),
            "nix-store --load-db failed",
            "a failure nix gives no reason for"
        );
    }
}

/// Proving the seed in isolation needs a real nix store, so this is a live smoke
/// that skips (does not fail) where nix is absent. The unit tests above check the
/// copy walk and atomic placement on synthetic trees; only this proves the seed
/// produces an internally consistent, **closure-scoped** nix store: two unrelated
/// packages are realised into a throwaway shared store, only one is seeded as a
/// root, and the result is verified to contain that root's whole closure, to
/// *exclude* the unrelated package, and to pass `nix-store --verify
/// --check-contents` — which holds only if the copied files and the database
/// (registered from the same single closure list) agree. It also proves the base
/// is a physically independent copy (a distinct inode), that the shared store is
/// left byte-identical, and that a re-seed tops up a new root's closure without
/// disturbing a path the project's own nix has written.
///
/// The first test exercises a single-process seed against a quiescent shared store;
/// the second proves two seeds of the same project at once converge to a consistent,
/// *fully registered* store — concurrent `--load-db` merges serialising on the project
/// database's SQLite locking. A seed running while another process provisions into the
/// *shared* store, and a seed racing a live in-cage build into the *same* project store,
/// rest on nix's own concurrent store-access guarantee (that database locking plus the
/// per-store-path `.lock` files a build takes) and are not separately exercised here.
#[cfg(test)]
mod smoke {
    use super::*;
    use crate::store::{self, Layout, LockTarget};
    use crate::testutil::{TmpDir, fingerprint};
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    /// `(nix, nix-store, bwrap)` when all three are present and bwrap can make the user namespace
    /// the registration's cage needs; otherwise `None` to skip.
    fn prerequisites() -> Option<(PathBuf, PathBuf, PathBuf)> {
        let bwrap = crate::pathfind::find_on_path("bwrap")
            .filter(|_| matches!(crate::probe_userns(), crate::Userns::Ok))?;
        Some((
            store::resolve_nix(None)?,
            store::resolve_nix_store(None)?,
            bwrap,
        ))
    }

    fn ino(path: &Path) -> (u64, u64) {
        let m = std::fs::symlink_metadata(path).unwrap();
        (m.dev(), m.ino())
    }

    /// Whether a store path named like `<hash>-<name>` is present in the project
    /// store's `nix/store`.
    fn present(store_dir: &Path, logical: &Path) -> bool {
        let name = logical.file_name().unwrap();
        store_dir.join("nix").join("store").join(name).exists()
    }

    /// Each package of `wanted`, an attribute and a file its build holds, built from the global
    /// channel into `layout`'s shared store; `None` once the skip is recorded, when the binary
    /// cache is out of reach.
    fn realised<const N: usize>(
        nix: &Path,
        layout: &Layout,
        wanted: [(&str, &str); N],
    ) -> Option<[PathBuf; N]> {
        crate::testutil::provisioned("the packages to seed", || {
            let nixpkgs = LockTarget::global(layout, None).resolve(nix, layout)?;
            let build = |(attr, marker): (&str, &str)| {
                let root = layout.data_dir().join("roots").join(attr);
                store::provision(nix, layout, &root, &nixpkgs, attr, marker)
            };
            let built = wanted.into_iter().map(build);
            let built = built.collect::<std::io::Result<Vec<_>>>()?;
            Ok(built.try_into().expect("a build of each"))
        })
    }

    #[test]
    fn seed_is_closure_scoped_consistent_isolated_and_tops_up() {
        let Some((nix, nix_store, bwrap)) = prerequisites() else {
            skip_incapable!("skipping projectstore smoke: need nix, nix-store, bwrap and userns");
            return;
        };

        // a throwaway shared store with two unrelated real packages realised into it
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let wanted = [("hello", "bin/hello"), ("jq", "bin/jq")];
        let Some([hello, jq]) = realised(&nix, &layout, wanted) else {
            return;
        };

        let shared_store = layout.store_dir();
        // The immutability that matters is the *content paths*: a base path another
        // tenant sees must never change. The registration database under `nix/var`
        // is excluded on purpose — `nix-store --dump-db` checkpoints the shared
        // database's write-ahead log (folding it into the main file), which every
        // read of the shared store does and which leaves the logical contents
        // unchanged; it is not a mutation of any store path.
        let shared_paths = shared_store.join("nix").join("store");
        let before = fingerprint(&shared_paths);

        // seed only `hello` as a root — `jq` is in the shared store but not in the
        // requested closure
        let engine = Engine::for_tests(&nix_store, &bwrap);
        let project = prepare(&engine, &layout, "smoke", std::slice::from_ref(&hello))
            .expect("seed the project store");

        // the seeded store is internally consistent: every registered path's files
        // exist and hash as recorded — true only if the copied files and the
        // database (both from the one closure list) agree
        let verify = |label: &str| {
            let out = Command::new(&nix_store)
                .env("NIX_REMOTE", "")
                .arg("--store")
                .arg(project.store_dir())
                .args(["--verify", "--check-contents"])
                .output()
                .expect("spawn nix-store --verify");
            assert!(
                out.status.success(),
                "the seeded store failed verification ({label}): {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        verify("after first seed");

        // closure-scoped: hello and its whole closure are present, and the
        // unrelated jq — present in the shared store — was NOT dragged in
        assert!(
            present(project.store_dir(), &hello),
            "the seeded root is absent"
        );
        for dep in closure_of(&nix_store, &shared_store, std::slice::from_ref(&hello)).unwrap() {
            assert!(
                present(project.store_dir(), &dep),
                "a closure path of the root is missing: {}",
                dep.display()
            );
        }
        assert!(
            !present(project.store_dir(), &jq),
            "an unrelated shared-store path leaked into the project store — the seed is not closure-scoped"
        );

        // a base file is a physically independent copy: a distinct inode from the
        // shared store, so an in-cage write to it can never reach the shared base
        let logical_rel = hello.strip_prefix("/").unwrap();
        let shared_hello = store::physical_path(&layout, &hello).join("bin/hello");
        let project_hello = project.store_dir().join(logical_rel).join("bin/hello");
        let hello_ino = ino(&project_hello);
        assert_ne!(
            ino(&shared_hello),
            hello_ino,
            "the base binary shares the shared store's inode — a write would reach it"
        );

        // simulate a path the project's own nix has written into its store: a
        // re-seed must leave it untouched
        let agent_path = project
            .store_dir()
            .join("nix")
            .join("store")
            .join("zzzz-agent-built");
        std::fs::create_dir_all(&agent_path).unwrap();
        std::fs::write(agent_path.join("marker"), b"agent").unwrap();

        // re-seed with jq added as a root: a top-up brings jq's closure in, leaves
        // the already-seeded hello in place (same inode, not recopied), and does not
        // disturb the agent-written path
        let project = prepare(&engine, &layout, "smoke", &[hello.clone(), jq.clone()])
            .expect("re-seed the project store");
        verify("after top-up");
        assert!(
            present(project.store_dir(), &jq),
            "the top-up did not bring jq in"
        );
        assert_eq!(
            ino(&project_hello),
            hello_ino,
            "an already-seeded path was recopied instead of skipped"
        );
        assert_eq!(
            std::fs::read(agent_path.join("marker")).unwrap(),
            b"agent",
            "the re-seed disturbed a path the project's own nix wrote"
        );

        // the shared store's content paths have the same names and sizes: no path was added,
        // removed, or resized — the seed only ever read them
        assert_eq!(
            before,
            fingerprint(&shared_paths),
            "the shared store's paths changed under seeding"
        );
    }

    /// A collection cut short leaves a path at its name, without a part of its files and out of the
    /// database. Needed again, it is copied anew, by seeds that run at once too, and it is there at
    /// every instant. One a root of the project's keeps is not asked about, since no collection
    /// takes it: each launch would pay for the question.
    #[test]
    fn a_path_a_cut_collection_left_is_copied_anew() {
        use std::sync::atomic::AtomicBool;
        let Some((_, nix_store, bwrap)) = prerequisites() else {
            skip_incapable!("skipping a cut collection: need nix, nix-store, bwrap and userns");
            return;
        };
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let ask = |store: &Path, args: &[&OsStr]| {
            let mut cmd = Command::new(&nix_store);
            cmd.env("NIX_REMOTE", "").arg("--store").arg(store);
            let out = cmd.args(args).output().expect("spawn nix-store");
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{args:?}: {said}");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        // Made here, so that nothing is downloaded.
        let source = data.path().join("package");
        std::fs::create_dir_all(source.join("lib")).unwrap();
        for file in ["first", "lib/second"] {
            std::fs::write(source.join(file), "whole\n").unwrap();
        }
        let added = ask(&layout.store_dir(), &["--add".as_ref(), source.as_os_str()]);
        let roots = [PathBuf::from(added)];
        let engine = Engine::for_tests(&nix_store, &bwrap);
        let seed = || prepare(&engine, &layout, "cut", &roots).map(drop);
        seed().expect("the first seed");

        let store_dir = store_dir_for(&layout, "cut");
        let name = roots[0].file_name().unwrap();
        let at = store_dir.join("nix/store").join(name);
        let link = gcroots_dir(&store_dir).join(name);
        let cut = || {
            std::fs::remove_file(&link).unwrap();
            ask(&store_dir, &["--delete".as_ref(), roots[0].as_os_str()]);
            assert!(!at.exists(), "calibration: the path is collected");
            std::fs::create_dir_all(at.join("lib")).unwrap();
            std::fs::write(at.join("first"), "whole\n").unwrap();
        };
        let second = || std::fs::read_to_string(at.join("lib/second")).ok();

        cut();
        let (ended, absent) = (AtomicBool::new(false), AtomicBool::new(false));
        std::thread::scope(|scope| {
            let looking = scope.spawn(|| {
                while !ended.load(Ordering::SeqCst) {
                    absent.fetch_or(at.symlink_metadata().is_err(), Ordering::SeqCst);
                }
            });
            let seeds: Vec<_> = (0..4).map(|_| scope.spawn(seed)).collect();
            let seeded: Vec<_> = seeds.into_iter().map(|seed| seed.join()).collect();
            ended.store(true, Ordering::SeqCst);
            looking.join().unwrap();
            for seed in seeded {
                seed.expect("a seed panicked").expect("a seed failed");
            }
        });
        assert_eq!(second().as_deref(), Some("whole\n"));
        assert!(!absent.load(Ordering::SeqCst), "the path was missing");
        ask(
            &store_dir,
            &["--verify".as_ref(), "--check-contents".as_ref()],
        );

        // One the database knows for whole keeps its files, its root made again or not.
        let before = ino(&at.join("first"));
        std::fs::remove_file(&link).unwrap();
        seed().expect("a seed over a registered path");
        assert_eq!(ino(&at.join("first")), before);

        cut();
        std::os::unix::fs::symlink(&roots[0], &link).unwrap();
        seed().expect("a seed over a rooted path");
        assert_eq!(second(), None, "a rooted path was asked about");
    }

    #[test]
    fn concurrent_same_project_seeds_converge_to_a_consistent_registered_store() {
        use std::collections::BTreeSet;
        let Some((nix, nix_store, bwrap)) = prerequisites() else {
            skip_incapable!(
                "skipping concurrent-seed smoke: need nix, nix-store, bwrap and userns"
            );
            return;
        };

        // a throwaway shared store with one real package realised into it
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let Some([hello]) = realised(&nix, &layout, [("hello", "bin/hello")]) else {
            return;
        };

        let shared_store = layout.store_dir();
        let shared_paths = shared_store.join("nix").join("store");
        let before = fingerprint(&shared_paths);

        // Several threads seed the SAME project from the SAME roots at once, into a
        // FRESH project store — so every thread races on first-creating the project's
        // database (the sharp interleave this settles; a top-up race is benign). All
        // must succeed: a lost rename is success (the path is present), and concurrent
        // `--load-db` merges serialise on the project store's own nix lock.
        let roots = std::slice::from_ref(&hello);
        let engine = Engine::for_tests(&nix_store, &bwrap);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| prepare(&engine, &layout, "concurrent", roots)))
                .collect();
            for handle in handles {
                handle
                    .join()
                    .expect("a concurrent seed thread panicked")
                    .expect("a concurrent seed failed");
            }
        });
        let store_dir = store_dir_for(&layout, "concurrent");

        // TEETH on registration, not just the on-disk copy. A bad concurrent merge
        // manifests as a path copied but never *registered* (or registered with a
        // dangling reference) — which `--verify` cannot flag (it iterates only
        // registered paths) and a file-existence check cannot see. Querying the project
        // database's reference graph returns the whole closure only if every path
        // registered with intact references, so assert it equals the shared store's.
        let in_project: BTreeSet<PathBuf> = closure_of(&nix_store, &store_dir, roots)
            .expect("query the project store's closure")
            .into_iter()
            .collect();
        let in_shared: BTreeSet<PathBuf> = closure_of(&nix_store, &shared_store, roots)
            .expect("query the shared store's closure")
            .into_iter()
            .collect();
        assert_eq!(
            in_project, in_shared,
            "the concurrently-seeded project database is missing registrations from the closure"
        );

        // and it passes full content verification: every registered path's files exist
        // and hash as recorded
        let verify = Command::new(&nix_store)
            .env("NIX_REMOTE", "")
            .arg("--store")
            .arg(&store_dir)
            .args(["--verify", "--check-contents"])
            .output()
            .expect("spawn nix-store --verify");
        assert!(
            verify.status.success(),
            "the concurrently-seeded store failed verification: {}",
            String::from_utf8_lossy(&verify.stderr)
        );

        // no temporary placement leaked into the project store under the race
        let leaked = std::fs::read_dir(store_dir.join("nix").join("store"))
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"));
        assert!(
            !leaked,
            "a temporary placement was left behind under concurrent seeding"
        );

        // the shared store's content paths have the same names and sizes — every seed only read it
        assert_eq!(
            before,
            fingerprint(&shared_paths),
            "the shared store's paths changed under concurrent seeding"
        );
    }

    /// The registration runs in its cage, through the real composition (the mandatory filters, the
    /// descriptor bind): on a store whose state is its own it creates the database there, and a
    /// link planted after the tree was held, the race a cage of the project running beside a
    /// launch can win, leads it nowhere on the host, absolute or climbing out by `..`.
    ///
    /// The control arm gives the same store and link to `nix-store` on the host, outside any cage.
    /// It writes where the link points, so the link does reach the host and the caged arm's silence
    /// is the cage's. Neither arm is given a dump: nix opens and writes the database before it
    /// reads one, so no shared store is needed.
    #[test]
    fn the_registration_runs_in_its_cage_and_a_planted_link_reaches_nothing_of_the_host() {
        use std::process::{Command, Stdio};
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap")
            .filter(|_| matches!(crate::probe_userns(), crate::Userns::Ok))
        else {
            skip_incapable!(
                "skipping the registration's cage: no bwrap or no capability-bearing userns"
            );
            return;
        };
        let Some(nix_store) = crate::store::resolve_nix_store(None) else {
            skip_incapable!("skipping the registration's cage: no nix-store");
            return;
        };
        let engine = Engine::for_tests(&nix_store, &bwrap);
        let caged = |nix_dir: &OwnedFd| {
            store_command(&engine, nix_dir, &["--load-db".into()])
                .unwrap()
                .stdin(Stdio::null())
                .output()
                .unwrap()
        };
        let entries = |dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };

        let base = TmpDir::new();
        let store_dir = base.join("store");
        ensure_nix_state(&store_dir).unwrap();
        let nix_dir = super::super::cagedir::hold_under(&store_dir, "nix", DIR_MODE).unwrap();
        let ran = caged(&nix_dir);
        assert!(
            ran.status.success(),
            "the load failed in its cage: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(
            store_dir.join("nix/var/nix/db/db.sqlite").is_file(),
            "the load ran without creating the project's database"
        );

        let base = TmpDir::new();
        let outside = base.join("outside");
        // The relative link sits in `<store>/nix/var/nix`, four levels below `base`.
        for (kind, target) in [
            ("absolute", outside.clone()),
            ("relative", PathBuf::from("../../../../outside")),
        ] {
            let store_dir = base.join(&format!("store-{kind}"));
            ensure_nix_state(&store_dir).unwrap();
            let nix_dir = super::super::cagedir::hold_under(&store_dir, "nix", DIR_MODE).unwrap();
            let _ = std::fs::remove_dir_all(&outside);
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(outside.join("mine"), b"mine\n").unwrap();
            let db = store_dir.join("nix/var/nix/db");
            std::fs::remove_dir(&db).unwrap();
            std::os::unix::fs::symlink(&target, &db).unwrap();
            assert_eq!(
                std::fs::canonicalize(&db).unwrap(),
                std::fs::canonicalize(&outside).unwrap(),
                "{kind}: the planted link must reach the outside directory on the host"
            );

            caged(&nix_dir);
            assert_eq!(
                entries(&outside),
                ["mine"],
                "{kind}: the load in its cage wrote where the link points"
            );
            assert_eq!(std::fs::read(outside.join("mine")).unwrap(), b"mine\n");

            let host = Command::new(&nix_store)
                .env("NIX_REMOTE", "")
                .arg("--store")
                .arg(&store_dir)
                .arg("--load-db")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                entries(&outside).len() > 1,
                "{kind}: the control arm on the host wrote nothing through the link, so this test \
                 shows nothing about the cage: {}",
                String::from_utf8_lossy(&host.stderr)
            );
        }
    }

    /// `sbx gc`'s collection runs in its cage and keeps a build whose only root is a `result` link
    /// outside the store, the way nix on the host keeps it, and the sweep collects what nothing
    /// roots.
    ///
    /// The control arm runs the same search in the same cage without the stand-ins: the build is
    /// then dead and its root unlinked as stale, even on a dry run. So what keeps it in the first
    /// arm is the stand-ins, and the cage alone would collect a build still in use.
    #[test]
    fn the_collection_runs_in_its_cage_and_keeps_a_build_rooted_outside_the_store() {
        use std::process::Stdio;
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap")
            .filter(|_| matches!(crate::probe_userns(), crate::Userns::Ok))
        else {
            skip_incapable!(
                "skipping the collection's cage: no bwrap or no capability-bearing userns"
            );
            return;
        };
        let Some(nix_store) = crate::store::resolve_nix_store(None) else {
            skip_incapable!("skipping the collection's cage: no nix-store");
            return;
        };
        let base = TmpDir::new();
        let store_dir = base.join("store");
        ensure_nix_state(&store_dir).unwrap();
        let add = |name: &str| {
            let file = base.join(name);
            std::fs::write(&file, format!("{name}\n")).unwrap();
            let out = Command::new(&nix_store)
                .env("NIX_REMOTE", "")
                .arg("--store")
                .arg(&store_dir)
                .arg("--add")
                .arg(&file)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
        };
        let built = add("built");
        let orphan = add("orphan");
        let proj = base.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::os::unix::fs::symlink(&built, proj.join("result")).unwrap();
        let auto = gcroots_dir(&store_dir).join("auto");
        std::fs::create_dir_all(&auto).unwrap();
        std::os::unix::fs::symlink(proj.join("result"), auto.join("r")).unwrap();

        let engine = Engine::for_tests(&nix_store, &bwrap);
        let held = HeldStore::hold(&engine, &store_dir).unwrap();
        let dead = |roots: bool| {
            let out = held
                .command(&[OsStr::new("--gc"), OsStr::new("--print-dead")], roots)
                .unwrap()
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "the search failed in its cage: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        let named = |listed: &str, path: &Path| listed.lines().any(|l| Path::new(l) == path);

        let listed = dead(true);
        assert!(named(&listed, &orphan), "the orphan is not dead: {listed}");
        assert!(
            !named(&listed, &built),
            "the rooted build is dead: {listed}"
        );
        assert!(
            auto.join("r").symlink_metadata().is_ok(),
            "the root was unlinked as stale"
        );

        let report =
            crate::sandbox::gc::collect(&crate::sandbox::gc::StoreAt::Project(&held), true)
                .unwrap();
        assert_eq!(report.paths, 1);
        assert!(
            present(&store_dir, &built),
            "the sweep took the rooted build"
        );
        assert!(!present(&store_dir, &orphan), "the sweep left the orphan");

        let listed = dead(false);
        assert!(
            named(&listed, &built),
            "the control arm kept the build without the stand-ins, so this test shows nothing \
             about them: {listed}"
        );
        assert!(
            auto.join("r").symlink_metadata().is_err(),
            "the control arm left the root, so the cage did not find it stale"
        );
    }

    /// The collection in its cage decides as `nix-store` on the host does, for every shape of
    /// root the stand-ins answer for: two stores built alike, one searched on the host and one in
    /// the cage, leave the same paths dead and the same `gcroots/auto` links in place.
    ///
    /// The shapes are a `result` link to a store path, a missing one, one reached through a linked
    /// directory, a direct root that is a link to such a link, a profile, a link to something that
    /// is no store path, a regular file, and a relative target.
    #[test]
    fn the_collection_in_its_cage_decides_as_nix_on_the_host() {
        use std::process::Stdio;
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap")
            .filter(|_| matches!(crate::probe_userns(), crate::Userns::Ok))
        else {
            skip_incapable!(
                "skipping the collection's parity: no bwrap or no capability-bearing userns"
            );
            return;
        };
        let Some(nix_store) = crate::store::resolve_nix_store(None) else {
            skip_incapable!("skipping the collection's parity: no nix-store");
            return;
        };
        let base = TmpDir::new();
        let proj = base.join("proj");
        let real = base.join("real");
        let ext = base.join("ext");
        for dir in [&proj, &real, &ext] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(&real, base.join("linked")).unwrap();
        let names = ["a", "b", "c", "d", "e", "f", "g"];
        for name in names {
            std::fs::write(base.join(name), format!("parity {name}\n")).unwrap();
        }
        // One store per arm, at the same depth below `base`, so a relative target leads to the
        // same place from either.
        let build = |arm: &str| -> (PathBuf, Vec<PathBuf>) {
            let store_dir = base.join(arm).join("store");
            ensure_nix_state(&store_dir).unwrap();
            let paths = names
                .iter()
                .map(|name| {
                    let out = Command::new(&nix_store)
                        .env("NIX_REMOTE", "")
                        .arg("--store")
                        .arg(&store_dir)
                        .arg("--add")
                        .arg(base.join(name))
                        .output()
                        .unwrap();
                    assert!(
                        out.status.success(),
                        "{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
                })
                .collect();
            (store_dir, paths)
        };
        let (host_store, paths) = build("host");
        let (cage_store, same) = build("cage");
        assert_eq!(paths, same, "both stores hold the same paths");

        let link = |target: &Path, at: &Path| {
            if at.symlink_metadata().is_err() {
                std::os::unix::fs::symlink(target, at).unwrap();
            }
        };
        link(&paths[0], &proj.join("result"));
        link(&paths[2], &real.join("result"));
        link(&paths[3], &ext.join("out"));
        link(Path::new("/etc/hostname"), &proj.join("elsewhere"));
        std::fs::write(proj.join("file"), b"").unwrap();
        link(&paths[6], &proj.join("rel"));
        for store_dir in [&host_store, &cage_store] {
            let gcroots = gcroots_dir(store_dir);
            let auto = gcroots.join("auto");
            std::fs::create_dir_all(&auto).unwrap();
            link(&proj.join("result"), &auto.join("result"));
            link(&proj.join("absent"), &auto.join("missing"));
            link(&base.join("linked/result"), &auto.join("through-a-link"));
            link(&ext.join("out"), &gcroots.join("direct"));
            link(&paths[4], &store_dir.join("nix/var/nix/profiles/profile"));
            link(&proj.join("elsewhere"), &auto.join("elsewhere"));
            link(&proj.join("file"), &auto.join("file"));
            link(
                Path::new("../../../../../../../proj/rel"),
                &auto.join("relative"),
            );
        }

        let dead = |out: std::process::Output| {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let mut dead: Vec<String> = String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect();
            dead.sort();
            dead
        };
        let left = |store_dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(gcroots_dir(store_dir).join("auto"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let on_host = dead(
            Command::new(&nix_store)
                .env("NIX_REMOTE", "")
                .arg("--store")
                .arg(&host_store)
                .args(["--gc", "--print-dead"])
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        );
        let engine = Engine::for_tests(&nix_store, &bwrap);
        let held = HeldStore::hold(&engine, &cage_store).unwrap();
        let in_cage = dead(
            held.command(&[OsStr::new("--gc"), OsStr::new("--print-dead")], true)
                .unwrap()
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        );

        let expected: Vec<String> = [&paths[1], &paths[5]]
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(on_host, expected, "the host arm: only b and f are unrooted");
        assert_eq!(
            in_cage, on_host,
            "the cage left other paths dead than the host"
        );
        assert_eq!(
            left(&cage_store),
            left(&host_store),
            "the cage left other auto roots than the host"
        );
        assert!(
            !left(&host_store).contains(&"missing".to_string()),
            "the host arm kept the stale root, so this test shows nothing about its removal"
        );
    }
}

//! Closing part of the project tree off inside the cage — the `[fs]` table, realised as mounts.
//!
//! A `deny` entry is mounted over with a **decoy**: an empty, mode-000 file for a file, an empty
//! directory for a directory. The path keeps its name (a listing still shows it, so nothing about
//! the project's shape changes) and its contents are gone — `EACCES` for the file, `ENOENT` for
//! anything inside the directory. A `readonly` entry is re-bound over itself read-only, so it stays
//! readable and refuses writes in a tree that is otherwise writable. The host file is never touched
//! by either.
//!
//! Two decoys serve every mask in a cage: bubblewrap is happy to bind one source at many
//! destinations, so the number of artifacts staged per launch is fixed rather than growing with the
//! policy. They live under the data dir, never in the project — the cage can write the project, and
//! a decoy it could replace would be no mask at all.
//!
//! **What this is and is not.** It reduces exposure; it is not a boundary of the same class as
//! `[network] deny`. Four things it does not cover, each measured rather than assumed:
//! a second **hard link** to the same file elsewhere in the project reads the content (a mount
//! covers a *path*, not an inode); a file appearing **mid-session** outside a denied *directory* is
//! not covered (entries are resolved once, at launch — a denied directory, by contrast, covers
//! whatever appears in it); a file whose **name is not valid UTF-8** cannot be reached by a *wildcard*
//! entry at all, since the matcher compares text (naming the file or its directory literally closes
//! it, and the launch warns rather than passing over it in silence); and a path nobody listed is
//! simply open. What the cage cannot do is defeat a mask from inside: `umount2`, `mount`, `unshare`
//! and the rest of that family are refused by the mandatory seccomp filter, and it holds no
//! capability in its user namespace. Nor can it move one: every directory between the project root,
//! or the read-write bind a mask lies in, and the mask is held in place for the session
//! ([`holding_dirs`]), so the path a mask was placed on
//! still names the file it protects when the host's git reads it after the session and when the
//! next launch resolves `[fs]` again.
//!
//! **A mask is laid again in a live cage, and an entry is not resolved again.** The kernel takes a
//! mask off when the host replaces the file it is on, and [`super::maskkeeper`] puts it back on
//! what the path names now. That is a race: a program that tries the path over and over opens it
//! in between, so what is put back is told at the end of the session rather than claimed as held.
//! It is worth running all the same, since without it the file is open for the rest of the session
//! to a program that does nothing special.
//!
//! A name no mask was laid on at launch is another matter. Matching the entries against each file
//! that appears would race its first open the same way, with no mask before it for the race to be
//! an interruption of. A file whose *contents* become sensitive during a session is answered by the
//! `[fs] scan` lens, which examines each open on the supervisor already in place and refuses the
//! next one. What neither covers is closing a path by name when a file appears mid-session and
//! `scan` does not recognise it: a denied *directory* seals that case outright, and a `deny` entry
//! costs a relaunch.
//!
//! The task plane is the deliberate exception. A masked path is closed in **every** cage the
//! session builds, the agent's and each task's, and a task that legitimately needs the file names
//! it in its own `unmask` — so the credential-bearing operation reads the key while the agent that
//! invokes it never can.

use super::binds::ExtraBind;
use super::lens::shown_entry;
use super::locks::locked;
use super::spec::Mount;
use super::spelling::{RESPELLED_DISK, Spelled, Spellings, asked_again};
use crate::config::fspolicy::{FsPolicy, has_wildcard, matches_component};
use crate::diag::{visible, visible_path};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How many mounts `[fs]` may cost a launch before it says the cost is getting real.
///
/// Each mask is one bind, as is each directory held in place above one ([`holding_dirs`]), and
/// bubblewrap re-reads `/proc/self/mountinfo` per bind, so the launch cost grows with the *square*
/// of the count. The cure is always the same and is in the message: name the directory instead of
/// its files.
const MASK_WARN: usize = 64;

/// How many mounts `[fs]` may cost a launch at all. Past this the wait is seconds and an argv
/// ceiling bubblewrap shares with every other mount comes into view, so the launch refuses rather
/// than quietly dropping the tail: a truncated mask list reads exactly like a complete one. It
/// also bounds the submodules with a `.git` a launch looks at ([`submodule_carrier`]), the files
/// git includes that it follows and the hooks directories they name ([`git_include_files`]), and
/// the linked worktrees it reads.
pub(crate) const MASK_MAX: usize = 256;

/// How much work the `[fs]` entries cost a launch at most, those of every list together
/// ([`Work`]). It is counted in comparisons of one byte of a pattern with one byte of a name, the
/// rest in what it costs beside one. A project nobody has approved chooses the entries, the names
/// they are compared with, the depth of the directories that hold both and what the links on the way
/// lead to.
const FS_WORK_MAX: u64 = 1 << 31;

/// What a name compared with a pattern costs beside the comparison of their bytes.
const FS_NAME_WORK: u64 = 32;

/// What a path an entry matches costs to keep, beside what each byte of it and of the pattern does
/// ([`Work::keep`]).
const FS_MATCH_WORK: u64 = 1 << 12;

/// What each byte kept of a path and of the pattern that matches it costs. They hold at most
/// [`FS_WORK_MAX`] divided by this in all.
const FS_KEPT_BYTE_WORK: u64 = 16;

/// What a path looked at costs, beside the resolution of it.
const FS_LOOK_WORK: u64 = 1 << 15;

/// What each name costs that the resolution of a path goes through ([`Work::walk`]).
const FS_STEP_WORK: u64 = 1 << 11;

/// What it costs besides for each byte of the path down to it: the kernel goes through all that is
/// above a name again to read whether that name is a link.
const FS_STEP_BYTE_WORK: u64 = 32;

/// What a link costs besides that the resolution follows, whose target is as long as the kernel
/// takes.
const FS_LINK_WORK: u64 = 1 << 17;

/// How many looks a launch takes in all at the paths the host's git reads, those its configuration
/// names and those its own files name, for every repository counted together ([`git_look`]). A path
/// is walked one name at a time, each link it meets followed, whether or not anything is there, and
/// again from its start for each `..` that climbs out of a directory it names; and a project
/// chooses how many paths there are, how deep the directory they are read from lies, and what the
/// links on the way name.
const GIT_LOOKS_MAX: usize = 1 << 19;

/// How many bytes of a path one look covers: the kernel goes through all of it again at each name.
const GIT_LOOK_BYTES: usize = 64;

/// How many looks following a link counts for besides, whose target is as long as the kernel takes.
const GIT_LINK_LOOKS: usize = 64;

/// How many looks having git expand a path counts for ([`git_expands`]), a process being started
/// for it.
const GIT_EXPAND_LOOKS: usize = 1024;

/// How many of the looks at one gitlink's directory are not counted, what a path of ordinary length
/// takes: a project may list [`GITLINK_MAX`] of them, checked out or not, and each is bounded there.
const GITLINK_LOOKS: usize = 64;

/// How many gitlinks a launch looks at in all, with a repository in their directory or not, those
/// of every index it reads counted together, and how many the end of a session does. Each costs a
/// look at a path, and an index within [`INDEX_MAX`] holds hundreds of thousands of them; the cage
/// writes the indexes, and one file can be the index of every submodule.
const GITLINK_MAX: usize = 20_000;

/// The largest index, and shared index, read ([`read_git_index`]). git writes about a hundred bytes
/// per tracked file in a version 2 index, so this holds some 650 000 of them. The cage writes the
/// index and can grow it past any bound, and reading it whole would otherwise be an allocation it
/// sizes; an index past this refuses the launch ([`submodule_carrier`]).
const INDEX_MAX: u64 = 64 * 1024 * 1024;

/// One project path a mask covers, and the entry that named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Masked {
    /// The absolute host path, canonical and verified to be inside the project, or for a file the
    /// host's git reads, where the cage writes ([`Reach`]).
    pub(crate) path: PathBuf,
    /// Whether it is a directory, which decides which decoy covers it.
    pub(crate) is_dir: bool,
    /// The `[fs]` entry that matched, for a message that points at what to edit.
    pub(crate) pattern: String,
    /// Whether sbx added the entry itself rather than a config declaring it, so a message does not
    /// send its reader to edit a line nobody wrote ([`BUILTIN_READONLY`]).
    pub(crate) builtin: bool,
}

impl Masked {
    /// The entry that matched, as a message quotes it ([`shown_entry`]).
    pub(crate) fn shown_entry(&self) -> String {
        shown_entry(&self.pattern)
    }

    /// Whether a launch makes the directory this mask names when nothing is there
    /// ([`create_absent_dirs`]). An entry of a config only ever names what is there.
    pub(crate) fn made_when_absent(&self) -> bool {
        self.builtin && self.is_dir
    }
}

/// The project paths a launch will close, expanded from a policy against the project on disk.
#[derive(Debug, Default, Clone)]
pub(crate) struct Expanded {
    /// Paths whose contents the cage may not read.
    pub(crate) denied: Vec<Masked>,
    /// Paths the cage may read but not write.
    pub(crate) readonly: Vec<Masked>,
    /// The directories between a mask and the directory the cage writes it through, shallow to
    /// deep, that the agent's cage holds in place so each mask keeps naming the file it protects.
    /// See [`holding_dirs`].
    pub(crate) pins: Vec<PathBuf>,
    /// The repositories of initialized submodules, bound back read-write over themselves inside the
    /// read-only `modules` directory that holds them, so the cage keeps working in a submodule
    /// while it cannot create a repository there ([`git_modules_dir`]).
    pub(crate) reopened: Vec<PathBuf>,
    /// What the expansion found worth saying: an entry that matched nothing, a file reachable by a
    /// second name, a path git tracks. Surfaced by the launch, never fatal on its own.
    pub(crate) warnings: Vec<String>,
    /// Set when the expansion cannot deliver what the policy asks for: the project root does not
    /// resolve, or the policy needs more mounts than [`MASK_MAX`]. The launch fails closed on it,
    /// because the alternative is a run whose paths are open while the config says they are shut.
    pub(crate) refused: Option<String>,
    /// Where the cage writes at a host path's own name, which each mask lies under.
    pub(crate) reach: Reach,
    /// The configuration file the host's git reads for the project, canonical: the cage's git is
    /// told how to push without writing it when a mask holds it. `None` without a repository.
    pub(crate) git_config: Option<PathBuf>,
}

/// Where the cage writes host paths, canonical: at their own name in the project and in the
/// read-write config binds, and under other names in sbx's data directory.
///
/// A file the host's git reads that lies at its own name in the project or in a read-write bind is
/// one the cage could rewrite before that git reads it, so it is held; a link there is a name the
/// cage could point elsewhere. sbx's data directory holds the cage's home, its store and the
/// install pools, which the cage writes at `/home/sandbox`, `/nix` and the pool paths: a mask at
/// the host name would hold nothing there, so a file git reads in it refuses the launch. A path
/// under none of these directories is not the cage's to write.
///
/// A read-write bind that holds the global configuration the host's git reads is the exception:
/// the cage can name a program there that git runs in every repository, so holding git's other
/// files in that bind protects nothing, and nothing in it is held. The launch says so instead
/// ([`Reach::unheld`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Reach {
    /// The canonical project root.
    project: PathBuf,
    /// The config binds the cage finds at their own path, in the order they are mounted.
    binds: Vec<BindReach>,
    /// sbx's data directory, canonical, or `None` when it did not resolve.
    data: Option<PathBuf>,
    /// The files the host's git reads as its global configuration, as it names them
    /// ([`git_global_configs`]).
    git_global: Vec<PathBuf>,
}

/// One config bind as the reach sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BindReach {
    /// The canonical bind path.
    path: PathBuf,
    /// Whether the cage writes through it.
    writable: bool,
    /// The global git configuration file a read-write bind holds, which leaves nothing in it held.
    git_global: Option<PathBuf>,
}

impl Reach {
    /// The reach of a launch in the project at canonical `root`, with the config's canonical
    /// `binds` and sbx's data directory, against the global git configuration the environment
    /// names ([`git_global_configs`]).
    pub(crate) fn of(root: &Path, binds: &[crate::config::Bind], data: Option<&Path>) -> Self {
        Reach::with_git_global(root, binds, data, &git_global_configs(root))
    }

    /// [`Reach::of`] against the global git configuration files `git_global`, as the host names
    /// them.
    ///
    /// A bind a later mount covers is left out ([`super::binds::bind_reaches_the_cage`]): inside
    /// the project, the project's own mount is what the cage writes through. A read-write bind
    /// holds a global configuration file when it contains the file's name, which the cage can
    /// replace, or what a link there resolves to, which the cage can rewrite.
    fn with_git_global(
        root: &Path,
        binds: &[crate::config::Bind],
        data: Option<&Path>,
        git_global: &[PathBuf],
    ) -> Self {
        let named: Vec<(PathBuf, PathBuf)> = git_global
            .iter()
            .flat_map(|file| {
                let parent = file.parent().unwrap_or(Path::new("/"));
                let name = file.file_name().map(PathBuf::from).unwrap_or_default();
                [
                    crate::trust::canonicalize_existing_prefix(parent).join(name),
                    crate::trust::canonicalize_existing_prefix(file),
                ]
                .map(|at| (at, file.clone()))
            })
            .collect();
        // The file named is one that is there when any is, so the warning points at what to read.
        let held_in = |bind: &Path| {
            let held: Vec<&PathBuf> = named
                .iter()
                .filter(|(at, _)| at.starts_with(bind))
                .map(|(_, file)| file)
                .collect();
            held.iter()
                .find(|file| std::fs::symlink_metadata(file).is_ok())
                .or(held.first())
                .map(|file| (*file).clone())
        };
        Reach {
            project: root.to_path_buf(),
            binds: binds
                .iter()
                .filter(|b| super::binds::bind_reaches_the_cage(&b.path, Some(root)))
                .map(|b| BindReach {
                    path: b.path.clone(),
                    writable: b.writable,
                    git_global: b.writable.then(|| held_in(&b.path)).flatten(),
                })
                .collect(),
            data: data.map(crate::trust::canonicalize_existing_prefix),
            git_global: git_global.to_vec(),
        }
    }

    /// The canonical project root.
    fn project(&self) -> &Path {
        &self.project
    }

    /// Whether `path` lies at or under the project root.
    fn in_project(&self, path: &Path) -> bool {
        !self.project.as_os_str().is_empty() && path.starts_with(&self.project)
    }

    /// The bind the cage finds at `path`, when the project does not answer for it.
    ///
    /// The project's mount comes after the config binds, so it answers first. Among the binds, a
    /// later mount at a directory above a path covers an earlier one, and one below it lands
    /// inside it: the last bind that contains the path is the one the cage finds there.
    fn bind_at(&self, path: &Path) -> Option<&BindReach> {
        if self.in_project(path) {
            return None;
        }
        self.binds.iter().rev().find(|b| path.starts_with(&b.path))
    }

    /// The directory through which the cage writes `path` at its own name and sbx holds what git
    /// reads there, the project root or a read-write bind, or `None`.
    fn root_of(&self, path: &Path) -> Option<&Path> {
        if self.in_project(path) {
            return Some(self.project.as_path());
        }
        self.bind_at(path)
            .filter(|b| b.writable && b.git_global.is_none())
            .map(|b| b.path.as_path())
    }

    /// Whether the cage writes `path` at its own name and sbx holds the files git reads there.
    fn holds(&self, path: &Path) -> bool {
        self.root_of(path).is_some()
    }

    /// Whether the cage writes `path` at its own name, in the project or a read-write bind.
    pub(crate) fn writes(&self, path: &Path) -> bool {
        self.in_project(path) || self.bind_at(path).is_some_and(|b| b.writable)
    }

    /// The read-write binds that hold the global git configuration, each with the file it holds:
    /// the cage writes them, and nothing in them is held.
    fn unheld(&self) -> impl Iterator<Item = (&Path, &Path)> {
        self.binds
            .iter()
            .filter_map(|b| Some((b.path.as_path(), b.git_global.as_deref()?)))
    }

    /// Whether the cage writes `path` under another name: it lies in sbx's data directory, outside
    /// the project.
    fn written_elsewhere(&self, path: &Path) -> bool {
        !self.in_project(path) && self.data.as_ref().is_some_and(|d| path.starts_with(d))
    }
}

/// The files the host's git reads as its global configuration, as git finds them:
/// `$GIT_CONFIG_GLOBAL` alone when it is set, otherwise `$XDG_CONFIG_HOME/git/config` (with
/// `~/.config` in its place when that is unset) and `~/.gitconfig`. Absent ones are listed too,
/// since the cage could create one. A relative `$GIT_CONFIG_GLOBAL` is read by git from the top of
/// the work tree it runs in, which for this launch is the project at `root`.
fn git_global_configs(root: &Path) -> Vec<PathBuf> {
    git_global_configs_in(root, |name| std::env::var_os(name))
}

/// [`git_global_configs`] against the environment `env` answers.
fn git_global_configs_in(
    root: &Path,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let var = |name: &str| env(name).map(PathBuf::from).filter(|p| p.is_absolute());
    if let Some(file) = env("GIT_CONFIG_GLOBAL").filter(|f| !f.is_empty()) {
        return vec![root.join(file)];
    }
    let home = var("HOME");
    let xdg = var("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
    xdg.map(|x| x.join("git/config"))
        .into_iter()
        .chain(home.map(|h| h.join(".gitconfig")))
        .collect()
}

/// What an expansion does to one project path: the two answers a bind produces, and the entry
/// that produces it.
///
/// It exists so that "this path is closed" has **one** definition. The launch never asks the
/// question — it emits the binds and the kernel answers it — so a caller that needs the answer
/// without launching (`sbx test fs`) would otherwise restate the containment rule in its own
/// words, and a restatement drifts from the mounts in silence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cover<'a> {
    /// The contents are unreachable: a decoy is bound at this path, or at a directory above it.
    Denied(&'a Masked),
    /// The contents are the real ones and a write is refused: the path, or a directory above it,
    /// is re-bound over itself read-only.
    ReadOnly(&'a Masked),
}

impl Expanded {
    /// Whether anything will be mounted, so a launch with an empty policy stages nothing.
    pub(crate) fn is_empty(&self) -> bool {
        self.denied.is_empty() && self.readonly.is_empty()
    }

    /// What this expansion does to `path`, which is expected to be canonical and inside the
    /// project. `None` is "no mask names it": open to the cage as far as `[fs]` is concerned.
    ///
    /// Three rules, all of them properties of the mounts rather than choices made here:
    ///
    /// - **A directory carries its subtree.** A bind at a directory covers every path below it, so
    ///   a path under a denied directory is denied even when nothing on disk bears its name yet —
    ///   which is the one shape that stays closed for a whole session.
    /// - **`deny` is checked first.** `agent_binds` lays a deeper mount after a shallower one, and
    ///   the later mount is the one that wins, so where a denied file sits inside a read-only
    ///   directory the answer is the decoy. The opposite nesting cannot occur: [`expand`] drops a
    ///   `readonly` entry that a `deny` already covers.
    /// - **The deepest read-only mount answers.** A submodule's repository reopened inside a
    ///   read-only `modules` directory is open unless a mask below it, its configuration or its
    ///   hooks, holds the path again.
    pub(crate) fn covering(&self, path: &Path) -> Option<Cover<'_>> {
        fn covers(at: &Path, is_dir: bool, path: &Path) -> bool {
            at == path || (is_dir && path.starts_with(at))
        }
        fn deepest<'m>(masks: &'m [Masked], path: &Path) -> Option<&'m Masked> {
            masks
                .iter()
                .filter(|m| covers(&m.path, m.is_dir, path))
                .max_by_key(|m| m.path.components().count())
        }
        if let Some(m) = deepest(&self.denied, path) {
            return Some(Cover::Denied(m));
        }
        let held = deepest(&self.readonly, path)?;
        let reopened = self
            .reopened
            .iter()
            .any(|dir| covers(dir, true, path) && dir.starts_with(&held.path) && *dir != held.path);
        (!reopened).then_some(Cover::ReadOnly(held))
    }

    /// Whether the cage can put something else at the absolute `path` during the session: resolving
    /// it goes through a name of the project at canonical `project` that no mount holds, the last
    /// one included. A name is held when a mask covers it ([`Expanded::covering`]) or when it is a
    /// directory above a mask ([`Expanded::pins`]). A link is not, unless its directory is: the mask
    /// is on what it leads to.
    pub(crate) fn leaves_open(&self, project: &Path, path: &Path) -> bool {
        let open = |at: &Path| {
            at != project
                && at.starts_with(project)
                && self.covering(at).is_none()
                && !self.pins.iter().any(|pin| pin == at)
        };
        crate::trust::resolution_stop(path, |at, _| open(at)).is_some()
    }

    /// How many binds this expansion costs: its masks, the directories that hold them in place and
    /// the submodules' repositories reopened inside them.
    fn count(&self) -> usize {
        self.denied.len() + self.readonly.len() + self.pins.len() + self.reopened.len()
    }
}

/// The two staged sources every mask in a cage is bound from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoys {
    /// An empty, mode-000 regular file: bound over a denied file, it keeps the name in a listing
    /// and answers `EACCES` on open. Mode 000 rather than an empty readable file because "there is
    /// nothing here" and "you may not look" are different answers, and the second is the true one.
    pub(crate) file: PathBuf,
    /// An empty directory: bound over a denied directory, it lists as empty and answers `ENOENT`
    /// for everything inside — including a file the host creates there later in the session, which
    /// is what makes a denied *directory* the only shape that stays sealed over time.
    pub(crate) dir: PathBuf,
}

/// Where a launch stages its decoys: one directory per launcher pid, under the data dir's `fs/`
/// beside the observation socket. Swept by `sbx gc` on the pid, like every other per-launch
/// runtime directory.
pub(crate) fn mask_dir(data_dir: &Path, pid: u32) -> PathBuf {
    data_dir.join("fs").join(format!("mask-{pid}"))
}

/// Create the two decoys for this launch, replacing any residue from a previous run at the same
/// pid. Fails loudly: a mask whose source is missing is a mask bubblewrap would refuse to mount,
/// and a launch that silently continued would run with the paths open.
pub(crate) fn stage_decoys(dir: &Path) -> io::Result<Decoys> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = dir.join("file");
    let d = dir.join("dir");
    // A leftover from a crashed run at this pid could hold anything, and `gc` keeps entries whose
    // pid reads live — which this launch's pid does. So both decoys are re-made rather than reused:
    // an "empty" directory that still held a predecessor's contents would be no mask at all. A
    // leftover that cannot be removed fails the launch, and each decoy is created where nothing
    // is, so one that survived is never taken for a new one.
    let gone = |removed: io::Result<()>| match removed {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    gone(std::fs::remove_dir_all(&d))?;
    gone(std::fs::remove_file(&file))?;
    std::fs::create_dir_all(dir)?;
    std::fs::create_dir(&d)?;
    // Empty, and closed off from the start: a decoy the launch could not read either is what makes
    // the refusal come from the file's own mode rather than from where it happens to sit.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o000)
        .open(&file)?;
    Ok(Decoys { file, dir: d })
}

/// Expand a policy against the project tree, resolving each entry to the paths it covers.
///
/// Read-only I/O: one read of each directory the wildcards name, one look at each path in it
/// however many of them match it ([`Looked`]), one look at each path an entry names without a
/// wildcard, and one read of `.git/index` for the tracked-path guard. Nothing recursive — the
/// grammar guarantees every component above the last is a literal name, which is what keeps this
/// bounded on a repository with millions of files.
///
/// `binds` are the config's canonical binds and `data` sbx's data directory: with the project,
/// they are where the cage writes ([`Reach`]), which decides which of the files the host's git
/// reads are held.
pub(crate) fn expand(
    project: &Path,
    policy: &FsPolicy,
    binds: &[crate::config::Bind],
    data: Option<&Path>,
) -> Expanded {
    expand_against(
        project,
        policy,
        binds,
        data,
        git_global_configs,
        &mut Looked::default(),
    )
}

/// [`expand`] against the global git configuration `git_global` names for the canonical project,
/// reading the project's directories through `looked`.
fn expand_against(
    project: &Path,
    policy: &FsPolicy,
    binds: &[crate::config::Bind],
    data: Option<&Path>,
    git_global: fn(&Path) -> Vec<PathBuf>,
    looked: &mut Looked,
) -> Expanded {
    let _asking = GitAsking::open();
    let mut out = Expanded::default();
    if policy.is_empty()
        && builtin_readonly_names(project, policy.git_writable()).is_empty()
        && !git_protected(project, policy.git_writable())
        && !git_linked(project, policy.git_writable())
        && !git_directory(project, policy.git_writable())
    {
        return out;
    }
    let Ok(root) = project.canonicalize() else {
        // Refused, not warned. Everything below resolves against this root, so without it the
        // expansion yields nothing and the launch would run with **no** mask at all — the answer a
        // policy that names none produces, which is the opposite of what this one says. A warning
        // left that difference for a reader to notice in passing; `resolve_list` already refuses an
        // entry whose parent it cannot read, and this is the same failure one level up.
        out.refused = Some(format!(
            "cannot resolve the project directory {} — the `[fs]` masks it names cannot be placed, \
             and a run without them leaves open exactly the paths the policy closes",
            project.display()
        ));
        return out;
    };

    // Every list is counted before the first is resolved, so a directory several entries name is
    // read once, and one a single entry names is not kept past it.
    let builtin_names = builtin_readonly_names(&root, policy.git_writable());
    for entries in [&policy.deny, &policy.readonly, &builtin_names] {
        looked.expect(&root, entries);
    }
    let (mut denied_links, mut readonly_links) = (Links::default(), Links::default());
    let mut builtin_links = Links::default();
    out.denied = resolve_list(
        &root,
        &policy.deny,
        "deny",
        looked,
        &mut denied_links,
        &mut out.warnings,
        &mut out.refused,
    );
    out.readonly = resolve_list(
        &root,
        &policy.readonly,
        "readonly",
        looked,
        &mut readonly_links,
        &mut out.warnings,
        &mut out.refused,
    );
    // The built-in entries join after the declared ones, and only where nothing declared already
    // covers them: a path a `deny` closes needs no protection, and one a declared `readonly` names
    // needs no second mount.
    let builtin = resolve_list(
        &root,
        &builtin_names,
        BUILTIN_READONLY,
        looked,
        &mut builtin_links,
        &mut out.warnings,
        &mut out.refused,
    );
    // Every question below is asked of the host's git, and a `.git` or a `config` reached through a
    // link, or a `commondir` other than a linked worktree's, would have it answer from elsewhere:
    // refused first, and nothing is asked.
    let reach = Reach::with_git_global(&root, binds, data, &git_global(&root));
    forget_includes_read();
    // A read-write bind holding the global git configuration leaves the carrier open whatever is
    // held, and nothing in it is held: said rather than refused, since the bind is a trusted grant.
    if git_protected(&root, policy.git_writable())
        || git_file_protected(&root, policy.git_writable())
    {
        for (bind, file) in reach.unheld() {
            out.warnings.push(format!(
                "the read-write bind `{}` holds `{}`, the global configuration your git reads in \
                 every repository: the cage can name a program there that your git runs in this \
                 project too, so sbx holds none of git's files inside that bind. Bind a narrower \
                 directory, or this one read-only, to keep them held",
                bind.display(),
                file.display()
            ));
        }
    }
    let repo = project_repo(&reach, policy.git_writable());
    out.git_config = match &repo {
        Ok(Some(repo)) => Some(repo.common.join("config")),
        _ => root.join(".git").is_dir().then(|| root.join(".git/config")),
    };
    let indexed = match &repo {
        Ok(Some(repo)) => repo.clone(),
        // Not carried, which `git_writable` asks for, and tracked by git all the same.
        Ok(None) => pointed_repo(&reach).unwrap_or_else(|| GitRepo::main(&root)),
        Err(_) => GitRepo::main(&root),
    };
    let mut carrier: Vec<Masked> = Vec::new();
    let mut carried = Carried::default();
    match repo {
        Err(reason) => {
            out.refused.get_or_insert(reason);
        }
        Ok(None) => {
            if git_directory(&root, policy.git_writable()) && !git_directory_held(&root, &out) {
                // With a `commondir` git reads both from another directory, so those names hold
                // nothing git reads.
                let hold = if std::fs::symlink_metadata(root.join("commondir")).is_ok() {
                    ""
                } else {
                    ", or name `config` and `hooks/` in `[fs] readonly`"
                };
                out.warnings.push(visible(&format!(
                    "`{}` has the shape of a git directory, and your git run there may read it as \
                     a repository: sbx holds none of its files, so the cage can change its \
                     configuration or its hooks, and what your git runs. Run sbx from a work tree \
                     of it{hold}",
                    root.display()
                )));
            }
        }
        Ok(Some(repo)) => {
            if git_protected(&root, policy.git_writable()) && git_dir_at(&root) {
                out.warnings.push(visible(&format!(
                    "`{}` holds, beside its `.git`, what git takes for a repository (a `HEAD`, \
                     with `objects` and `refs` or a `commondir`): your git reads it in place of \
                     `.git` whenever it does not recognize `.git`, whose `HEAD` the cage writes, \
                     and sbx holds none of its files. Remove what you did not put there",
                    root.display()
                )));
            }
            // A `.git` directory's configuration is among the built-in entries.
            if repo.common != root.join(".git") {
                let config = repo.common.join("config");
                git_file(&reach, &config, None, &mut out.refused, &mut carrier);
            }
            carried = repo_carrier(
                &reach,
                &repo,
                0,
                &mut carrier,
                &mut out.warnings,
                &mut out.refused,
                Gitlinks::default(),
            );
        }
    }
    if git_protected(&root, policy.git_writable())
        || git_file_protected(&root, policy.git_writable())
    {
        git_global_held(&reach, &mut carrier, &mut out.warnings, &mut out.refused);
    }
    // A `modules` directory sbx holds does not cover what lies in a repository reopened inside it:
    // the mask is what holds that path once the repository is writable again.
    let reopened_between = |above: &Path, path: &Path| {
        let mut reopened = carried.reopened.iter();
        reopened.any(|r| r.starts_with(above) && r != above && path.starts_with(r))
    };
    // Each path that is masked, and for a directory whether it is a `modules` one of sbx's own.
    // Looked up by path rather than gone through: a configuration can name as many paths as the
    // ceilings let it.
    let mut laid: HashMap<PathBuf, Option<bool>> = out
        .denied
        .iter()
        .chain(&out.readonly)
        .map(|m| (m.path.clone(), m.is_dir.then_some(false)))
        .collect();
    for mut m in builtin.into_iter().chain(carrier) {
        m.builtin = true;
        let covers = |above: &Path| match laid.get(above) {
            Some(Some(modules)) => !(*modules && reopened_between(above, &m.path)),
            _ => false,
        };
        if !laid.contains_key(&m.path) && !m.path.ancestors().skip(1).any(covers) {
            let modules = m.is_dir.then(|| carried.modules.contains(&m.path));
            laid.insert(m.path.clone(), modules);
            out.readonly.push(m);
        }
    }

    // A denied *directory* already covers everything under it: the cage sees an empty directory, so
    // nothing inside is nameable. Any other mask below one is therefore redundant — and worse than
    // redundant, since bubblewrap would be asked to mount over a path that no longer exists inside
    // the empty directory and would fail the launch outright ("Can't create file at …"). So the
    // covered entries are dropped, and `deny` wins over `readonly` wherever the two meet: one closes
    // the path and the other only protects it, which is a right answer rather than a mount order.
    //
    // One warning per config *entry*, not per path: a `deny = ["secrets/", "secrets/*.key"]` should
    // say one thing, not one thing per key.
    let denied_dirs: HashSet<PathBuf> = out
        .denied
        .iter()
        .filter(|m| m.is_dir)
        .map(|m| m.path.clone())
        .collect();
    let denied_paths: HashSet<PathBuf> = out.denied.iter().map(|m| m.path.clone()).collect();
    drop_covered(&mut out.denied, "deny", &mut out.warnings, |path| {
        path.ancestors().skip(1).any(|a| denied_dirs.contains(a))
    });
    drop_covered(&mut out.readonly, "readonly", &mut out.warnings, |path| {
        path.ancestors().any(|a| denied_paths.contains(a))
    });
    // A submodule's repository is reopened only where the `modules` directories sbx holds are all
    // that cover it: a declared mask over it, or one of sbx's own that is not a `modules`
    // directory (a `core.hooksPath` naming `.git`), keeps it closed.
    let masks: Vec<&Masked> = out.denied.iter().chain(&out.readonly).collect();
    carried.reopened.retain(|dir| {
        let over: Vec<&&Masked> = masks
            .iter()
            .filter(|m| m.path == *dir || (m.is_dir && dir.starts_with(&m.path)))
            .collect();
        !over.is_empty()
            && over
                .iter()
                .all(|m| m.builtin && m.path != *dir && carried.modules.contains(&m.path))
    });
    carried.reopened.sort();
    carried.reopened.dedup();
    out.reopened = std::mem::take(&mut carried.reopened);
    out.reach = reach;
    out.pins = holding_dirs(&out);

    guard_hard_links(&root, &out.denied, "deny", &mut out.warnings);
    guard_hard_links(&root, &out.readonly, "readonly", &mut out.warnings);
    let closed: HashSet<&Path> = out
        .denied
        .iter()
        .chain(&out.readonly)
        .filter(|m| m.is_dir && !m.builtin)
        .map(|m| m.path.as_path())
        .collect();
    for (field, links) in [
        ("deny", &denied_links),
        ("readonly", &readonly_links),
        (BUILTIN_READONLY, &builtin_links),
    ] {
        guard_links(&root, field, links, &closed, &mut out.warnings);
    }
    guard_git_tracked(&root, &indexed, &out.denied, &mut out.warnings);

    let count = out.count();
    // A submodule's or another work tree's files are git's: sbx lays them itself, and naming a
    // directory does not apply.
    let mut among = String::new();
    if carried.submodules > 0 {
        among.push_str(&format!(
            " The git files of {} submodule repositories, which sbx protects by itself, are among \
             them.",
            carried.submodules
        ));
    }
    if carried.worktrees > 0 {
        among.push_str(&format!(
            " The git files of the repository's {} other work trees, which sbx protects by itself, \
             are among them.",
            carried.worktrees
        ));
    }
    if count > MASK_MAX {
        let advice = if carried.submodules > 0 || carried.worktrees > 0 {
            let unused = if carried.worktrees > 0 {
                " Remove the worktrees you no longer use (`git worktree remove`)."
            } else {
                ""
            };
            format!(
                " An `[fs]` entry costs less naming a directory than its files.{unused} \
                 {GIT_WRITABLE_HINT}"
            )
        } else {
            " Name a directory instead of its files: one entry closes it, at constant cost, and it \
             stays closed for anything created inside it later"
                .to_string()
        };
        out.refused = Some(format!(
            "`[fs]` needs {count} mounts, its masks and the directories that hold them in place, \
             and {MASK_MAX} is the ceiling: a launch pays for mounts faster than one-for-one.\
             {among}{advice}"
        ));
    } else if count > MASK_WARN {
        out.warnings.push(format!(
            "`[fs]` needs {count} mounts, its masks and the directories that hold them in place: \
             past about {MASK_WARN} the launch slows down noticeably.{among} Naming a directory \
             closes an `[fs]` entry in one mount, at constant cost{fewer}",
            fewer = if carried.worktrees > 0 {
                ", and removing a worktree you no longer use (`git worktree remove`) takes off \
                 the mounts it costs"
            } else {
                ""
            }
        ));
    }
    // Last, and not of more masks than a launch may have: each costs a look or two at the disk.
    guard_spellings(&mut out, Spellings::of);
    out
}

/// The directories the agent's cage holds in place so that each mask keeps naming the file it
/// protects: every directory strictly between a masked path and the directory the cage writes it
/// through, the project root or a read-write bind ([`Reach`]), shallow to deep.
///
/// A mask is a mount point, which the cage can neither rename nor remove; the directories above it
/// are ordinary ones in a writable tree. The path a mask was placed on names the protected file
/// only while none of them can be renamed, and that path is what the host's git reads after the
/// session and what the next launch resolves `[fs]` against. So each of them is bound over itself
/// read-write: its contents stay writable, and it becomes a mount point too. The project root or
/// the bind needs no pin, being a mount of its own.
///
/// None is laid at or under a read-only directory mask, unless a submodule's repository reopened
/// inside it lies between ([`Expanded::reopened`]). Nothing inside a read-only mount can be renamed
/// already, and a read-write bind there would reopen that directory to writes. Nor is one laid at a
/// reopened repository, a mount of its own.
///
/// What holding a directory costs the cage: renaming or removing it is refused (`EBUSY`), and a
/// `rename` across its boundary is refused (`EXDEV`), which `mv` answers by copying. The one git
/// command this reaches is `submodule absorbgitdirs`, which moves a submodule's repository into a
/// held `.git` and is refused with nothing changed.
///
/// Each directory is looked at once, from the root down, and taken as what it is itself or as what
/// the one above it is: a project chooses how deep its masks lie, and asking of each directory what
/// every one above it is would cost the square of that depth.
fn holding_dirs(expanded: &Expanded) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let read_only_dirs: HashSet<&Path> = expanded
        .readonly
        .iter()
        .filter(|m| m.is_dir)
        .map(|m| m.path.as_path())
        .collect();
    let reopened: HashSet<&Path> = expanded.reopened.iter().map(PathBuf::as_path).collect();
    // Whether a directory says itself that it is read-only, one that is both a read-only directory
    // and a reopened repository being so.
    let says = |dir: &Path| {
        #[cfg(test)]
        tests::DIRS_LOOKED_AT.set(tests::DIRS_LOOKED_AT.get() + 1);
        if read_only_dirs.contains(dir) {
            Some(true)
        } else {
            reopened.contains(dir).then_some(false)
        }
    };
    // The directories passed, each with whether it is read-only: what the deepest one that says so
    // says, itself included.
    let mut passed: HashMap<&Path, bool> = HashMap::new();
    let mut pins: Vec<&Path> = Vec::new();
    for m in expanded.denied.iter().chain(&expanded.readonly) {
        let Some(root) = expanded.reach.root_of(&m.path) else {
            continue;
        };
        let mut between: Vec<&Path> = Vec::new();
        let mut above = None;
        for dir in (m.path.ancestors().skip(1)).take_while(|d| *d != root && d.starts_with(root)) {
            above = passed.get(dir).copied();
            if above.is_some() {
                break;
            }
            between.push(dir);
        }
        if between.is_empty() {
            continue;
        }
        let mut read_only =
            above.unwrap_or_else(|| root.ancestors().find_map(says).unwrap_or(false));
        for dir in between.into_iter().rev() {
            let said = says(dir);
            read_only = said.unwrap_or(read_only);
            passed.insert(dir, read_only);
            if said.is_none() && !read_only {
                pins.push(dir);
            }
        }
    }
    // Ordered by their bytes, so a directory comes before everything below it, whose path starts
    // with its own: a pin laid after a deeper one would cover it.
    pins.sort_unstable_by_key(|dir| dir.as_os_str().as_bytes());
    pins.into_iter().map(Path::to_path_buf).collect()
}

/// Drop the masks of one list that a `[fs] deny` entry already `covers`, and warn once for each
/// entry they come from, whatever it matched.
fn drop_covered(
    masks: &mut Vec<Masked>,
    field: &str,
    warnings: &mut Vec<String>,
    covers: impl Fn(&Path) -> bool,
) {
    let mut said: HashSet<String> = HashSet::new();
    let mut told = Told::of(field);
    masks.retain(|m| {
        let covered = covers(&m.path);
        if covered && said.insert(m.pattern.clone()) {
            told.tell(
                "already covered by a `[fs] deny` entry, and dropped",
                || {
                    format!(
                        "`[fs] {field}` entry `{}` is already covered by a `[fs] deny` entry above \
                     it, which closes the whole path — this one adds nothing and is dropped",
                        m.shown_entry()
                    )
                },
            );
        }
        !covered
    });
    told.finish(warnings);
}

/// How a built-in entry is named in a message, in place of the `[fs]` field a declared one comes
/// from: nobody wrote it, so a warning must not send its reader looking for it in their config.
/// See [`builtin_readonly_names`].
const BUILTIN_READONLY: &str = "readonly (built-in)";

/// The project files every cage gets read-only without anyone listing them.
///
/// **The project config.** The `.sbx.toml` and each of the mise files the trust gate hashes beside
/// it, those present at launch. These are the files that govern the cage, and the tree they sit in
/// is writable from inside it. A write to one re-arms the trust gate, and the re-approval that
/// follows is where an addition the user never made gets granted by reflex; refusing the write
/// takes that step away from the agent. Only a file present at launch can be protected — a mount
/// needs something to land on — so a file the cage creates is answered by the review `sbx trust`
/// shows, not here. The mise files are protected only beside a `.sbx.toml`: without one sbx does
/// not honor them, and there is nothing for a write to them to re-arm.
///
/// **The git carrier.** `.git/hooks/` and `.git/config`, when the project's `.git` is a directory.
/// A hook, or a key of the config that names a program (`core.hooksPath`, `core.fsmonitor`,
/// `core.pager`, a filter, an alias), runs on the host at the user's next git command, outside any
/// cage. The directory is named, so a hook created mid-session is refused too. What it costs is
/// what writes the config: `remote add`, `config user.*`, and the upstream `push -u` records
/// (the push itself succeeds); and, `.git` being held in place above them ([`holding_dirs`]),
/// `submodule absorbgitdirs`, which moves a repository into it. The files git reads as
/// configuration beside `.git/config` are added by [`git_worktree_files`], and a `.git/commondir`
/// refuses the launch ([`git_commondir_refusal`]). A symbolic link inside the project on the way
/// to any of these paths, `.git` itself included, refuses the launch too ([`git_dir_link_refusal`],
/// [`git_link_on_the_way`]): a mask holds what a path resolved to at launch, and a link is a name
/// the cage could point elsewhere. `git_writable` lifts all of it: the one opening in `[fs]`, and
/// why it is honored only from a trusted layer. A `.git` that is a file (a linked worktree, a
/// submodule) is read-only itself ([`git_file_protected`]): it names the repository git reads,
/// which gets the carrier a `.git` directory gets wherever the cage writes it, and one that names
/// a repository inside the project refuses the launch ([`git_file_repo`]). The repositories of the
/// submodules the index names get the same carrier as the project's own ([`submodule_carrier`]).
///
/// Returned as `[fs]` entries relative to the project, for [`resolve_list`], which is what refuses
/// one that cannot be looked at: an absent file is left out here, every other answer goes through.
fn builtin_readonly_names(root: &Path, git_writable: bool) -> Vec<String> {
    let present = |name: &str| {
        !matches!(
            std::fs::symlink_metadata(root.join(name)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
    };
    let mut out: Vec<String> = Vec::new();
    if present(crate::config::PROJECT_CONFIG) {
        // The files the config adds for mise, as the trust hash reads them: an unreadable config
        // adds none, and is no trusted one either.
        let config = root.join(crate::config::PROJECT_CONFIG);
        let bytes = crate::config::safety::read_safe_bytes(&config).unwrap_or_default();
        let declared = crate::trust::declared_mise_files(&bytes).0;
        out.extend(
            std::iter::once(crate::config::PROJECT_CONFIG)
                .chain(crate::trust::MISE_CONFIG_NAMES.iter().copied())
                .chain(declared.iter().map(String::as_str))
                .filter(|name| present(name))
                .map(str::to_string),
        );
    }
    // A link there is refused rather than followed ([`git_dir_link_refusal`]).
    let linked = |name: &str| {
        std::fs::symlink_metadata(root.join(name)).is_ok_and(|m| m.file_type().is_symlink())
    };
    if git_protected(root, git_writable) && present(".git/config") && !linked(".git/config") {
        out.push(".git/config".to_string());
    }
    if git_file_protected(root, git_writable) {
        out.push(".git".to_string());
    }
    out
}

/// Whether this launch protects the git carrier: the project's `.git` is a directory, and no
/// trusted layer set `git_writable`.
fn git_protected(root: &Path, git_writable: bool) -> bool {
    !git_writable && std::fs::symlink_metadata(root.join(".git")).is_ok_and(|m| m.is_dir())
}

/// A repository whose files the host's git reads for one of its work trees: its git directory, the
/// directory holding what its work trees share, and the top of the work tree a relative
/// `core.hooksPath` resolves against, the repository itself for a bare one ([`main_work_tree`]).
///
/// The two directories differ for a linked worktree only. Its own directory, under the main
/// repository's `worktrees/`, holds its index, its `config.worktree` and its submodules'
/// repositories; the main repository's git directory holds the configuration, the hooks and the
/// list of worktrees ([`git_common_dir`]).
#[derive(Clone)]
struct GitRepo {
    /// What `--git-dir` names when the host's git is asked about the repository, and where its
    /// index and its submodules' repositories are.
    dir: PathBuf,
    /// Where git reads the configuration, the hooks and the worktrees from.
    common: PathBuf,
    work_tree: PathBuf,
}

impl GitRepo {
    /// The project's own repository: `<root>/.git`, with the project as its work tree.
    fn main(root: &Path) -> Self {
        GitRepo {
            dir: root.join(".git"),
            common: root.join(".git"),
            work_tree: root.to_path_buf(),
        }
    }

    /// A repository whose git directory `dir` is shared by none of its work trees: a submodule's.
    fn at(dir: PathBuf, work_tree: PathBuf) -> Self {
        GitRepo {
            common: dir.clone(),
            dir,
            work_tree,
        }
    }

    /// `name` inside the common directory, as the project spells it, for a pattern or a message.
    fn shown(&self, root: &Path, name: &str) -> String {
        let path = self.common.join(name);
        path.strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string()
    }
}

/// Hold the global configuration the host's git reads, where the cage writes it at its own name: in
/// the project, it can name a program your git runs in every repository, this one included, so it
/// is read-only in the cage like `.git/config` ([`git_file`]). One reached through a link where
/// the cage writes refuses the launch ([`git_link_on_the_way`]). An absent one there is said rather
/// than refused, since the cage could create it: what to do is to name a global configuration
/// outside the project. In a read-write bind nothing is held ([`Reach::unheld`] warns instead).
fn git_global_held(
    reach: &Reach,
    carrier: &mut Vec<Masked>,
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
) {
    for file in &reach.git_global {
        // A link on the way where the cage writes refuses, wherever it points, as an include's
        // does: the cage could point it elsewhere and your git would read what it names.
        if let Some(reason) = git_link_on_the_way(
            reach,
            file,
            "the global configuration your git reads",
            GIT_LINK_INSTEAD,
        ) {
            refused.get_or_insert(reason);
            continue;
        }
        let at = crate::trust::canonicalize_existing_prefix(file);
        if !reach.in_project(&at) {
            continue;
        }
        if std::fs::symlink_metadata(&at).is_ok() {
            git_file(reach, &at, None, refused, carrier);
        } else {
            warnings.push(visible(&format!(
                "your git reads `{}` as its global configuration, which is in the project and \
                 absent: the cage could create it and name a program there that your git runs \
                 in every repository. Point `GIT_CONFIG_GLOBAL` outside the project to close it",
                at.display()
            )));
        }
    }
}

/// Whether the project's `.git` is a file while no trusted layer set `git_writable`: the pointer a
/// linked worktree or a submodule keeps to its repository, which is read-only in the cage.
fn git_file_protected(root: &Path, git_writable: bool) -> bool {
    !git_writable && std::fs::symlink_metadata(root.join(".git")).is_ok_and(|m| m.is_file())
}

/// Whether the project's root has the shape of a git directory itself ([`repository_shape`]) while
/// no trusted layer set `git_writable`: a bare repository, or the inside of a `.git`. A `.git` of
/// any kind there is what git reads first, and makes the rest ordinary files.
///
/// The shape is not the proof: git also reads the `HEAD`, and a directory whose `HEAD` it cannot
/// parse is no repository. The launch holds nothing on the shape alone, which would have it refuse
/// or fill a directory that is none; it warns, and the end of the session compares the files there
/// ([`RootWatch::Uncarried`]).
fn git_directory(root: &Path, git_writable: bool) -> bool {
    !git_writable && std::fs::symlink_metadata(root.join(".git")).is_err() && git_dir_at(root)
}

/// Whether the policy's own entries hold both the configuration and the hooks of a root that is a
/// git directory ([`git_directory`]). With a `commondir` git reads neither from there, so nothing
/// the policy names in it is known to hold them.
fn git_directory_held(root: &Path, out: &Expanded) -> bool {
    std::fs::symlink_metadata(root.join("commondir")).is_err()
        && ["config", "hooks"]
            .iter()
            .all(|name| out.covering(&root.join(name)).is_some())
}

/// The repository the host's git reads for the project, the refusal its layout earns, or `None`
/// when the launch protects no git carrier.
///
/// A `.git` directory is the repository, and a `.git` that is a link refuses the launch
/// ([`git_dir_link_refusal`]); a `.git` file names it ([`git_file_repo`]). Either way the
/// repository's layout is checked before any question is asked of the host's git
/// ([`git_repo_refusal`]).
fn project_repo(reach: &Reach, git_writable: bool) -> Result<Option<GitRepo>, String> {
    let root = reach.project();
    if let Some(reason) = git_dir_link_refusal(root, git_writable) {
        return Err(reason);
    }
    let repo = if git_protected(root, git_writable) {
        GitRepo::main(root)
    } else {
        match git_file_repo(reach, git_writable)? {
            Some(repo) => repo,
            None => return Ok(None),
        }
    };
    match git_repo_refusal(reach, &repo) {
        Some(reason) => Err(reason),
        None => Ok(Some(repo)),
    }
}

/// The repository a protected `.git` file names, the refusal it earns, or `None` when the file is
/// not one git reads as a pointer or names no repository the cage could create.
///
/// git reads `gitdir: <path>` there, relative to the project root when it is not absolute, and uses
/// the directory it names as the repository: a linked worktree's directory under the main
/// repository's `worktrees/`, a submodule's under the superproject's `modules/`, or one made with
/// `--separate-git-dir`. The file itself is read-only in the cage ([`git_file_protected`]), and the
/// repository gets the carrier a `.git` directory gets, wherever the cage writes ([`Reach`]): a
/// relative `core.hooksPath` resolves against the project, and a read-write bind can carry the
/// main repository's configuration and hooks.
///
/// Refused: a link where the cage writes on the way to it ([`git_link_on_the_way`]), a path that
/// climbs with `..` out of a directory the cage writes ([`read_held_git_path`]), one in sbx's
/// data directory, which the cage writes under other names ([`Reach::written_elsewhere`]), one
/// inside the project, a layout sbx does not hold, one that is not a directory where the cage
/// could make one, and a `commondir` git would not have written ([`git_common_dir`]).
fn git_file_repo(reach: &Reach, git_writable: bool) -> Result<Option<GitRepo>, String> {
    let root = reach.project();
    if !git_file_protected(root, git_writable) {
        return Ok(None);
    }
    let file = root.join(".git");
    let what = "the repository your git reads";
    let target = match held_gitfile_target(reach, &file) {
        Ok(Some(Ok(target))) => target,
        Ok(Some(Err(climbed))) => return Err(git_climb_refusal(&climbed, what)),
        Ok(None) => return Ok(None),
        Err(e) => return Err(visible(&git_unreadable("read", &file, &e))),
    };
    if let Some(reason) = git_link_on_the_way(reach, &target, what, GIT_LINK_INSTEAD) {
        return Err(reason);
    }
    let canon = crate::trust::canonicalize_existing_prefix(&target);
    if reach.written_elsewhere(&canon) {
        return Err(git_data_refusal(what, &canon));
    }
    if canon.starts_with(root) {
        return Err(visible(&format!(
            "`{}` names a repository inside the project (`{}`), a layout sbx does not hold: move \
             the repository into `.git` in place of the file, then launch again. \
             {GIT_WRITABLE_HINT}",
            file.display(),
            canon.display()
        )));
    }
    match std::fs::symlink_metadata(&canon) {
        Ok(meta) if meta.is_dir() => {}
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(visible(&git_unreadable("look at", &canon, &e)));
        }
        // Where the cage does not write, git finds no repository there and the cage cannot make
        // one.
        _ if !reach.holds(&canon) => return Ok(None),
        _ => {
            return Err(visible(&format!(
                "`{}` names a repository at `{}`, which is not a directory: the cage could make \
                 one there and your git would read it. Check the file, then launch again. \
                 {GIT_WRITABLE_HINT}",
                file.display(),
                canon.display()
            )));
        }
    }
    let common = git_common_dir(reach, &canon)?;
    Ok(Some(GitRepo {
        dir: canon,
        common,
        work_tree: root.to_path_buf(),
    }))
}

/// The directory the linked worktree whose canonical git directory is `dir` shares with the main
/// repository, canonical, or `dir` itself when it holds no `commondir`; the refusal a `commondir`
/// git would not have written earns.
///
/// git writes `commondir` in `<common>/worktrees/<id>/` only, naming `<common>` (`../..`, measured
/// through `worktree add`, `move` and `repair`, with absolute and relative paths), and reads the
/// configuration and the hooks from the directory it names. Any other `commondir` refuses the
/// launch, since it would have the host's git read them from elsewhere: a link, one that is not
/// under a `worktrees` directory, one naming another directory, one that climbs with `..` out of
/// a directory the cage writes ([`read_held_git_path`]), or one whose path meets a link the cage
/// writes ([`git_link_on_the_way`]). It is read the way git reads it, bounded like a `.git` file
/// ([`read_git_value`]).
fn git_common_dir(reach: &Reach, dir: &Path) -> Result<PathBuf, String> {
    let file = dir.join("commondir");
    let meta = match std::fs::symlink_metadata(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(dir.to_path_buf()),
        Err(e) => return Err(visible(&git_unreadable("look at", &file, &e))),
        Ok(meta) => meta,
    };
    let named = if meta.is_file() {
        match read_held_git_path(reach, &file, GitPointer::CommonDir)
            .map_err(|e| visible(&git_unreadable("read", &file, &e)))?
        {
            Some(Ok(named)) => Some(named),
            Some(Err(climbed)) => {
                return Err(git_climb_refusal(
                    &climbed,
                    "the configuration and the hooks your git reads",
                ));
            }
            None => None,
        }
    } else {
        None
    };
    let holder = dir
        .parent()
        .filter(|worktrees| worktrees.file_name() == Some(std::ffi::OsStr::new("worktrees")))
        .and_then(Path::parent);
    // Out of a `worktrees` directory git writes no `commondir`, which the refusal below says, so
    // a link there earns no value to write.
    if holder.is_some()
        && let Some(named) = &named
        && let Some(reason) = git_link_on_the_way(
            reach,
            named,
            "the configuration and the hooks your git reads",
            &format!(
                "Write `../..` to `{}`, the value git writes",
                file.display()
            ),
        )
    {
        return Err(reason);
    }
    match (holder, named.map(|named| named.canonicalize())) {
        (Some(holder), Some(Ok(common))) if common == holder => Ok(common),
        _ => Err(visible(&format!(
            "`{}` does not name the repository whose `worktrees` directory holds it, the only \
             `commondir` git writes: your git would read its configuration and its hooks from \
             elsewhere. Check the file and the `.git` file that names `{}`, then launch again. \
             {GIT_WRITABLE_HINT}",
            file.display(),
            dir.display()
        ))),
    }
}

/// What a carrier found beyond the repository it was given, for the mount budget's message.
#[derive(Default)]
struct Carried {
    /// The submodules' repositories, below it and below its other work trees.
    submodules: usize,
    /// Its other work trees ([`other_work_trees`]).
    worktrees: usize,
    /// The `modules` directories held read-only, one per repository carried ([`git_modules_dir`]).
    modules: Vec<PathBuf>,
    /// The submodules' repositories found inside one of them, to be reopened read-write.
    reopened: Vec<PathBuf>,
    /// What [`submodule_carrier`] has looked at, whether or not it carried it, counted from the
    /// project's own repository down through every repository below it, the one this carrier was
    /// given included.
    looked: Gitlinks,
}

/// The gitlinks looked at so far, against the two ceilings that refuse a launch.
#[derive(Clone, Copy, Default)]
struct Gitlinks {
    /// All of them, at most [`GITLINK_MAX`].
    all: usize,
    /// Those whose directory held a `.git` of any kind, at most [`MASK_MAX`].
    with_git: usize,
}

impl Gitlinks {
    /// Whether either ceiling is passed, which has refused the launch already.
    fn past(self) -> bool {
        self.all > GITLINK_MAX || self.with_git > MASK_MAX
    }
}

/// Hold what the configuration the host's git reads for `repo` names in a path: the directories git
/// runs hooks from ([`git_hook_dirs`]) and the files it includes ([`git_include_files`]). A
/// refusal over the hooks is the one said when both earn one.
fn git_configured_paths(
    reach: &Reach,
    repo: &GitRepo,
    masks: &mut Vec<Masked>,
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
) {
    let mut unread = None;
    let (includes, hooks) = git_include_files(reach, repo, &mut unread);
    masks.extend(git_hook_dirs(reach, repo, &hooks, warnings, refused));
    masks.extend(includes);
    if let Some(reason) = unread {
        refused.get_or_insert(reason);
    }
}

/// The carrier of `repo`, a repository the host's git reads for the project or a submodule, and of
/// its other work trees, as read-only masks added to `masks`, with what it found beyond `repo`.
///
/// Each work tree of a repository reads what they share, the configuration and the hooks, and
/// some of its own: git runs hooks from the directory a relative `core.hooksPath` names in the
/// work tree it runs in, reads the configuration its own `config.worktree` includes, and reads the
/// repositories of the submodules its index names. So `repo` gets its hooks directories, the files
/// its configuration includes, the files beside its configuration ([`git_worktree_files`]) and its
/// submodules ([`submodule_carrier`]), and each of its other work trees the ones that are its own
/// ([`other_work_trees`]). A mask the work trees share is found once per work tree, and the
/// expansion keeps one. `looked` is what the expansion has looked at before this carrier, which the
/// one it returns goes on counting from ([`Carried::looked`]).
fn repo_carrier(
    reach: &Reach,
    repo: &GitRepo,
    depth: usize,
    masks: &mut Vec<Masked>,
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
    looked: Gitlinks,
) -> Carried {
    if let Some(reason) = unread_repository_refusal(reach, repo) {
        refused.get_or_insert(reason);
    }
    if let Some(reason) = absent_config_refusal(reach, repo) {
        refused.get_or_insert(reason);
    }
    git_configured_paths(reach, repo, masks, warnings, refused);
    let found = worktree_dirs(reach, &repo.common);
    masks.extend(git_worktree_files(reach, repo, &found, refused));
    let trees = other_work_trees(reach, repo, &found, masks, warnings, refused);
    let mut carried = Carried {
        worktrees: trees.len(),
        looked,
        ..Carried::default()
    };
    submodule_carrier(reach, repo, depth, masks, &mut carried, warnings, refused);
    for tree in &trees {
        // Past a ceiling the launch is refused already ([`submodule_carrier`]).
        if carried.looked.past() {
            break;
        }
        if let Some(reason) = unread_repository_refusal(reach, tree) {
            refused.get_or_insert(reason);
        }
        git_configured_paths(reach, tree, masks, warnings, refused);
        submodule_carrier(reach, tree, depth, masks, &mut carried, warnings, refused);
    }
    for tree in std::iter::once(repo).chain(&trees) {
        let todo = tree.dir.join(REBASE_TODO);
        match rebase_exec_lines(reach, &tree.dir) {
            Ok(Some(lines)) if !lines.is_empty() => warnings.push(visible(&format!(
                "`{}` holds `exec` lines, the commands of a stopped rebase that `git rebase \
                 --continue` runs on your host, and the cage writes it: check them (`git rebase \
                 --edit-todo`) before you continue that rebase outside the cage",
                todo.display()
            ))),
            Err(e) => warnings.push(visible(&format!(
                "`{}` cannot be read ({e}): it lists the commands of a stopped rebase, `exec` \
                 lines among them, that `git rebase --continue` runs on your host. Check it before \
                 you continue that rebase outside the cage",
                todo.display()
            ))),
            Ok(_) => {}
        }
        for (file, named) in stopped_strategies(reach, &tree.dir) {
            warnings.push(visible(&match named {
                Ok(named) => format!(
                    "`{}` names `{}`, a merge strategy that is not git's, for a stopped rebase \
                     or cherry-pick: `--continue` runs it on your host as the program \
                     `git-merge-<strategy>`, and the cage writes the file. Check it before you \
                     continue that operation outside the cage",
                    file.display(),
                    named
                        .first()
                        .map(|name| shown_line(name))
                        .unwrap_or_default()
                ),
                Err(e) => format!(
                    "`{}` cannot be read ({e}): it names the merge strategy of a stopped rebase \
                     or cherry-pick, which `--continue` runs on your host as a program \
                     when it is not git's. Check it before you continue that operation outside \
                     the cage",
                    file.display()
                ),
            }));
        }
    }
    carried
}

/// The refusal a repository earns when it has no `config` where the cage writes it ([`Reach`]),
/// or `None`. git reads a repository's `config` whenever it is there, and a mask needs something to
/// land on: absent, there is nothing to hold, and the cage could create one naming a program the
/// host's git runs at its next command. Only an answer that the file is not there refuses here;
/// any other is left to the checks that hold it.
fn absent_config_refusal(reach: &Reach, repo: &GitRepo) -> Option<String> {
    let config = repo.common.join("config");
    if !reach.holds(&config) {
        return None;
    }
    matches!(
        std::fs::symlink_metadata(&config),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
    .then(|| {
        visible(&format!(
            "git reads `{}` as the repository's configuration, and it does not exist: the cage \
             could create it and your git would read it. Create it (empty is enough), then launch \
             again. {GIT_WRITABLE_HINT}",
            config.display()
        ))
    })
}

/// Where a stopped rebase keeps the commands it has left, in the git directory of the work tree
/// it runs in.
const REBASE_TODO: &str = "rebase-merge/git-rebase-todo";

/// How much of a rebase's todo list is read: a line per commit left, so a few MiB is far above a
/// real one.
const REBASE_TODO_MAX: u64 = 4 * 1024 * 1024;

/// How much of an `exec` line the end of a session shows, in characters.
const REBASE_LINE_SHOWN: usize = 120;

/// The `exec` lines of the todo list of a rebase stopped in the git directory `git_dir`, where the
/// cage writes it ([`Reach`]), or `None` when there is none or the cage does not write it; `Err`
/// when it cannot be read in full.
///
/// A rebase that stops, on a conflict or an `edit`, leaves the commands it has left in that list,
/// and git runs each `exec` line in a shell when the rebase goes on (`git rebase --continue`),
/// whoever continues it: one the cage wrote runs on the host. The list cannot be held read-only,
/// since git rewrites it at each step of a rebase run in the cage, so it is read instead, as
/// [`super::inspect::read_cage_file`] reads a file the cage writes. A line counts as git counts it:
/// its first word past the blanks that open it is `exec` or its abbreviation `x`, followed by a
/// blank. A cherry-pick or a revert that stops keeps its list elsewhere, and git refuses any command
/// there but its own.
///
/// Each line is kept as the bytes git will run. Two lines a lossy conversion reads as one, which
/// differ only in bytes that are not UTF-8, must stay two, or one written during the session could
/// pass for one that was there at launch.
fn rebase_exec_lines(reach: &Reach, git_dir: &Path) -> io::Result<Option<BTreeSet<Vec<u8>>>> {
    let todo = git_dir.join(REBASE_TODO);
    if !reach.holds(&todo) {
        return Ok(None);
    }
    let Some(body) = super::inspect::read_cage_file(&todo, REBASE_TODO_MAX)? else {
        return Ok(None);
    };
    Ok(Some(
        body.split(|&b| b == b'\n')
            .map(<[u8]>::trim_ascii)
            .filter(|line| {
                let rest = line
                    .strip_prefix(b"exec")
                    .or_else(|| line.strip_prefix(b"x"));
                rest.and_then(|rest| rest.first())
                    .is_some_and(|b| matches!(b, b' ' | b'\t'))
            })
            .map(<[u8]>::to_vec)
            .collect(),
    ))
}

/// The files a stopped operation keeps its merge strategy in, in the git directory of the work tree
/// it runs in: a rebase's alone in its file, a cherry-pick's among other options.
const STOPPED_STRATEGIES: [&str; 2] = ["rebase-merge/strategy", "sequencer/opts"];

/// The merge strategies git has. Any other name is a program of the user's.
const GIT_STRATEGIES: [&[u8]; 6] = [
    b"ort",
    b"recursive",
    b"resolve",
    b"octopus",
    b"ours",
    b"subtree",
];

/// The merge strategies that are none of git's in the files of an operation stopped in the git
/// directory `git_dir`, where the cage writes them ([`Reach`]), each file that names one with what
/// it names, or with the error when it cannot be read in full.
///
/// A rebase or a cherry-pick that goes on (`--continue`) merges with the strategy it was started
/// with, read back from that file, and git runs `git-merge-<strategy>` for one it does not have; a
/// revert keeps its options in the same file and never merges with another strategy than git's own,
/// so one named there is reported although nothing runs it. A name with a `/` makes that a path,
/// read from the top of the work tree: a program the cage wrote, run on the host by whoever
/// continues. git writes the files at each step of an
/// operation run in the cage, so they are read rather than held, as the todo list is
/// ([`rebase_exec_lines`]).
///
/// `sequencer/opts` has the syntax of a configuration file. It is not parsed: each `strategy` in it
/// whose line does not end with one of git's names, spelled plainly, counts, so that whatever git
/// makes of a quote, an escape or a line that goes on, it reads none that was passed over.
fn stopped_strategies(
    reach: &Reach,
    git_dir: &Path,
) -> Vec<(PathBuf, io::Result<BTreeSet<Vec<u8>>>)> {
    let mut found = Vec::new();
    for name in STOPPED_STRATEGIES {
        let file = git_dir.join(name);
        if !reach.holds(&file) {
            continue;
        }
        let body = match super::inspect::read_cage_file(&file, REBASE_TODO_MAX) {
            Ok(Some(body)) => body,
            Ok(None) => continue,
            Err(e) => {
                found.push((file, Err(e)));
                continue;
            }
        };
        let named: BTreeSet<Vec<u8>> = if name == STOPPED_STRATEGIES[0] {
            let line = body.strip_suffix(b"\n").unwrap_or(&body);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            BTreeSet::from([line.to_vec()])
        } else {
            body.split(|&b| b == b'\n')
                .filter_map(strategy_option)
                .collect()
        };
        let named: BTreeSet<Vec<u8>> = named
            .into_iter()
            .filter(|name| !GIT_STRATEGIES.contains(&name.as_slice()))
            .collect();
        if !named.is_empty() {
            found.push((file, Ok(named)));
        }
    }
    found
}

/// What the `line` of a `sequencer/opts` sets `strategy` to, a key git reads in any case, or `None`
/// when it holds no such key; `strategy-option` is another.
fn strategy_option(line: &[u8]) -> Option<Vec<u8>> {
    const KEY: &[u8] = b"strategy";
    let after = line
        .windows(KEY.len())
        .enumerate()
        .filter(|(_, at)| at.eq_ignore_ascii_case(KEY))
        .map(|(at, _)| &line[at + KEY.len()..])
        .find(|after| after.first() != Some(&b'-'))?;
    let value = git_trimmed(after);
    Some(git_trimmed(value.strip_prefix(b"=").unwrap_or(value)).to_vec())
}

/// `text` without the blanks around it, those git takes for blanks and no other: it keeps a form
/// feed in a value, which then names a program of its own.
fn git_trimmed(mut text: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\r', rest @ ..] | [rest @ .., b' ' | b'\t' | b'\r'] = text {
        text = rest;
    }
    text
}

/// `text` as a message shows it: read as UTF-8 where it is, and cut to [`REBASE_LINE_SHOWN`].
fn shown_line(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .chars()
        .take(REBASE_LINE_SHOWN)
        .collect()
}

/// How deep submodules of submodules are followed; one nested deeper refuses the launch.
const SUBMODULE_DEPTH: usize = 8;

/// The repositories of `repo`'s submodules that the host's git reads, and theirs below them, each
/// with the carrier its own repository has, as read-only masks added to `masks`; the repositories
/// found are counted in `carried`.
///
/// The host's git reads a submodule's configuration whenever a gitlink of the index has a
/// repository in its directory, whether or not `.gitmodules` names it: a `git status` in the
/// superproject reads it, and a submodule's own submodules the same way. So the submodules are
/// found in the index ([`gitlinks`]), and for each the `.git` in its directory decides: a file is
/// held read-only and the repository it names is protected when the cage writes it ([`Reach`]) and
/// refuses the launch when it lies in sbx's data directory, a directory is the repository, a link
/// or anything else the cage could replace with one refuses the launch, and none means there is no
/// repository for git to read yet. Each repository
/// found gets what the project's own does: its `config`, and its carrier and its other work trees'
/// ([`repo_carrier`]), and a link or a `commondir` in it refuses the launch ([`git_repo_refusal`]).
///
/// The repository's `modules` directory, where git keeps its submodules' repositories, is held
/// read-only ([`git_modules_dir`]), and the repository of each submodule found in it is reopened
/// read-write in `carried`.
///
/// An index this cannot read in full refuses the launch, whether or not the repository shows
/// submodules: a gitlink needs no `.gitmodules`, and the cage writes the index, so it could add one
/// and then grow the index past [`INDEX_MAX`], which the host's git still reads.
///
/// At most [`MASK_MAX`] gitlinks with a `.git` are looked at, nested ones included, and one more
/// refuses the launch. Each is counted before what its `.git` names is resolved, whether it turns
/// out a repository to protect or one out of the cage's reach to pass over: the cage writes the
/// index and the work tree, and every one costs a resolution of a path it chose. The count is not
/// the mount budget's: a submodule whose files a directory `[fs]` closes costs no mount, and
/// stopping at the budget alone would leave the submodules past it unheld while the launch went
/// on. A gitlink with no `.git` is passed over, since git reads no repository there, at the cost of
/// the look, so every gitlink counts against a ceiling of its own ([`GITLINK_MAX`]).
fn submodule_carrier(
    reach: &Reach,
    repo: &GitRepo,
    depth: usize,
    masks: &mut Vec<Masked>,
    carried: &mut Carried,
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
) {
    let modules = git_modules_dir(reach, repo, refused).inspect(|held| {
        if held.is_dir {
            carried.modules.push(held.path.clone());
        }
        masks.push(held.clone());
    });
    let links = match gitlinks(repo) {
        Ok(links) => links,
        Err(reason) => {
            refused.get_or_insert_with(|| visible(&reason));
            return;
        }
    };
    for dir in links {
        carried.looked.all += 1;
        if carried.looked.all > GITLINK_MAX {
            refused.get_or_insert_with(|| {
                visible(&format!(
                    "the indexes git reads for the project and its submodules name more than \
                     {GITLINK_MAX} submodules in all, checked out or not, more than sbx looks at \
                     to find their repositories; the first past it is `{}`. {GIT_WRITABLE_HINT}",
                    dir.display()
                ))
            });
            return;
        }
        let dot_git = dir.join(".git");
        let what = "a submodule's repository";
        let linked = git_looks_spared(GITLINK_LOOKS, || {
            git_link_on_the_way(reach, &dot_git, what, GIT_LINK_INSTEAD)
        });
        if let Some(reason) = linked {
            refused.get_or_insert(reason);
            continue;
        }
        let meta = match std::fs::symlink_metadata(&dot_git) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                refused.get_or_insert_with(|| visible(&git_unreadable("look at", &dot_git, &e)));
                continue;
            }
            Ok(meta) => meta,
        };
        // Counted before anything is resolved, whatever comes of it: a gitlink this goes on to
        // skip costs a resolution of the path its `.git` names all the same, and the cage writes
        // both the index and the files.
        carried.looked.with_git += 1;
        if carried.looked.with_git > MASK_MAX {
            refused.get_or_insert_with(|| {
                visible(&format!(
                    "the project holds more than {MASK_MAX} submodules with a `.git`, nested ones \
                     included, more than sbx follows to protect their repositories; the first past \
                     it is `{}`. {GIT_WRITABLE_HINT}",
                    dir.display()
                ))
            });
            return;
        }
        let git_dir = match meta {
            meta if meta.is_dir() => dot_git,
            meta if meta.is_file() => {
                git_file(reach, &dot_git, None, refused, masks);
                let target = match held_gitfile_target(reach, &dot_git) {
                    Ok(Some(Ok(target))) => target,
                    Ok(Some(Err(climbed))) => {
                        refused.get_or_insert_with(|| git_climb_refusal(&climbed, what));
                        continue;
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        refused
                            .get_or_insert_with(|| visible(&git_unreadable("read", &dot_git, &e)));
                        continue;
                    }
                };
                if let Some(reason) = git_link_on_the_way(reach, &target, what, GIT_LINK_INSTEAD) {
                    refused.get_or_insert(reason);
                    continue;
                }
                let canon = crate::trust::canonicalize_existing_prefix(&target);
                if reach.written_elsewhere(&canon) {
                    refused.get_or_insert_with(|| git_data_refusal(what, &canon));
                    continue;
                }
                // Where the cage does not write, it does not reach it; the file naming it is held.
                if !reach.holds(&canon) {
                    continue;
                }
                if !canon.is_dir() {
                    refused.get_or_insert_with(|| {
                        visible(&format!(
                            "`{}` names a submodule's repository at `{}`, which does not exist: the \
                             cage could create it and your git would read it. Check the file, \
                             then launch again. {GIT_WRITABLE_HINT}",
                            dot_git.display(),
                            canon.display()
                        ))
                    });
                    continue;
                }
                canon
            }
            _ if reach.holds(&dot_git) => {
                refused.get_or_insert_with(|| {
                    visible(&format!(
                        "`{}` is neither a directory nor a file, where your git looks for a \
                         submodule's repository: sbx has nothing to hold there, and the cage could \
                         put a repository in its place. Remove it, then launch again. \
                         {GIT_WRITABLE_HINT}",
                        dot_git.display()
                    ))
                });
                continue;
            }
            _ => continue,
        };
        let sub = GitRepo::at(git_dir, dir);
        if let Some(reason) = git_repo_refusal(reach, &sub) {
            refused.get_or_insert(reason);
            continue;
        }
        carried.submodules += 1;
        if let Some(held) = modules.as_ref().filter(|held| held.is_dir)
            && sub.dir.starts_with(&held.path)
            && sub.dir != held.path
        {
            carried.reopened.push(sub.dir.clone());
        }
        git_file(reach, &sub.common.join("config"), None, refused, masks);
        if depth + 1 == SUBMODULE_DEPTH {
            refused.get_or_insert_with(|| {
                visible(&format!(
                    "`{}` is a submodule nested {SUBMODULE_DEPTH} deep, deeper than sbx follows \
                     submodules to protect their repositories. {GIT_WRITABLE_HINT}",
                    sub.work_tree.display()
                ))
            });
            continue;
        }
        let below = repo_carrier(
            reach,
            &sub,
            depth + 1,
            masks,
            warnings,
            refused,
            carried.looked,
        );
        carried.submodules += below.submodules;
        carried.modules.extend(below.modules);
        carried.reopened.extend(below.reopened);
        // Counted on from this one's count, so it is the total so far rather than a part of it.
        carried.looked = below.looked;
        // Past a ceiling the launch is refused already, below or here.
        if carried.looked.past() {
            break;
        }
    }
}

/// The `modules` directory of `repo`, held read-only where the cage writes it, or `None` where it
/// does not; created empty at launch when absent ([`create_absent_dirs`]).
///
/// git keeps a submodule's repository in `<git dir>/modules/<name>`, and `git submodule update
/// --init` reuses one it finds there rather than cloning: its configuration and its hooks then run
/// at the user's next git command in the submodule. A submodule never initialized, or put away with
/// `git submodule deinit`, has no `.git` in its directory for [`submodule_carrier`] to follow, and
/// the name git looks up comes from `.gitmodules`, which the cage writes. So the whole directory is
/// held, and the repositories of the submodules the index shows initialized are reopened inside it:
/// the cage works in them, and cannot add one. Initializing a submodule from the cage was refused
/// already, since it writes the repository's held `config`.
///
/// A link on the way refuses the launch, like one on the way to the hooks ([`git_link_on_the_way`]),
/// and one in sbx's data directory, which the cage writes under other names. Something other than a
/// directory there is held as it is, so the cage cannot replace it with one.
fn git_modules_dir(reach: &Reach, repo: &GitRepo, refused: &mut Option<String>) -> Option<Masked> {
    let path = repo.dir.join("modules");
    let pattern = format!(
        "{}/",
        path.strip_prefix(reach.project())
            .unwrap_or(&path)
            .display()
    );
    let what = format!("the directory your git keeps submodules' repositories in ({pattern})");
    if let Some(reason) = git_link_on_the_way(reach, &path, &what, GIT_LINK_INSTEAD) {
        refused.get_or_insert(reason);
        return None;
    }
    let (canon, is_dir) = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (crate::trust::canonicalize_existing_prefix(&path), true)
        }
        Err(e) => {
            refused.get_or_insert_with(|| visible(&git_unreadable("look at", &path, &e)));
            return None;
        }
        Ok(meta) => match path.canonicalize() {
            Ok(canon) => (canon, meta.is_dir()),
            Err(e) => {
                refused.get_or_insert_with(|| visible(&git_unreadable("resolve", &path, &e)));
                return None;
            }
        },
    };
    if reach.written_elsewhere(&canon) {
        refused.get_or_insert_with(|| git_data_refusal(&what, &canon));
        return None;
    }
    let root = reach.root_of(&canon)?;
    (canon != root).then_some(Masked {
        path: canon,
        is_dir,
        pattern,
        builtin: true,
    })
}

/// The repository a `.git` file names, or `None` when git would not read the file as a pointer.
fn gitfile_target(file: &Path) -> io::Result<Option<PathBuf>> {
    read_git_path(file, GitPointer::DotGit)
}

/// [`gitfile_target`] for a `.git` file the launch holds where the cage writes it
/// ([`read_held_git_path`]).
fn held_gitfile_target(reach: &Reach, file: &Path) -> io::Result<Option<Result<PathBuf, PathBuf>>> {
    read_held_git_path(reach, file, GitPointer::DotGit)
}

/// A file git reads the place of a repository or of a work tree from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GitPointer {
    /// A `.git` file, whose `gitdir: ` line names the repository.
    DotGit,
    /// The `commondir` of a git directory, naming the one whose configuration and hooks git reads.
    CommonDir,
    /// The `gitdir` of a linked worktree, naming the `.git` file of its work tree.
    WorkTree,
}

/// The largest file git reads a path from that sbx reads. It is git's own bound for a `.git` file;
/// git sets none for the two others.
const GIT_POINTER_MAX: u64 = 1024 * 1024;

/// The path the file `file` git reads a path from names, or `None` when git reads none there:
/// [`read_git_value`], read against the file's directory when it is not absolute.
fn read_git_path(file: &Path, kind: GitPointer) -> io::Result<Option<PathBuf>> {
    Ok(read_git_value(file, kind)?.map(|value| git_file_dir(file).join(value)))
}

/// [`read_git_path`] for a file the launch holds where the cage writes it, with `Err` naming a
/// directory the path climbs out of with `..` where the cage could replace it
/// ([`git_value_climb`]), read against the file's directory as git reads it. The file is held, so
/// a `..` through such a directory is the one way left to have the host's git read elsewhere.
fn read_held_git_path(
    reach: &Reach,
    file: &Path,
    kind: GitPointer,
) -> io::Result<Option<Result<PathBuf, PathBuf>>> {
    let Some(value) = read_git_value(file, kind)? else {
        return Ok(None);
    };
    let base = git_file_dir(file);
    Ok(Some(match git_value_climb(reach, &value, Some(base)) {
        Some(climbed) => Err(climbed),
        None => Ok(base.join(value)),
    }))
}

/// The directory a file git reads a path from sits in, which a relative path is read against.
fn git_file_dir(file: &Path) -> &Path {
    file.parent().unwrap_or(Path::new("/"))
}

/// The path the file `file` git reads a path from names, as written, or `None` when git reads none
/// there.
///
/// It is read the way git reads it: the line ends that close the file are dropped, however many,
/// with the spaces and tabs among them in a `gitdir` alone, and what is left, after `gitdir: ` in a
/// `.git` file, is the path up to the first NUL byte, relative to the file's directory when it is
/// not absolute.
///
/// What sbx does not read is an error, never `None`, which a caller takes for a file that names
/// nothing: a file larger than [`GIT_POINTER_MAX`], which git reads unless it is a `.git` file, and
/// a path that is longer than the kernel resolves once joined to the file's directory. git follows
/// one in a `commondir` or a `gitdir` a directory at a time, and joins the one in a submodule's
/// `.git` file to a shorter spelling of that directory. A `.git` file whose path is that long by
/// itself names nothing to git, and neither does one with no path; a path cut to nothing by a NUL
/// byte is the file's own directory.
///
/// The cage can write the file, so it is opened without following a link or waiting on a FIFO,
/// and its type is checked on the descriptor, as [`super::inspect::read_cage_file`] does: a check
/// on the path answers about whatever was there at that instant. Anything but a regular file is
/// an error.
fn read_git_value(file: &Path, kind: GitPointer) -> io::Result<Option<PathBuf>> {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    let unread = |why: String| Err(io::Error::new(io::ErrorKind::InvalidData, why));
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)?;
    if !opened.metadata()?.is_file() {
        return unread("not a regular file".to_string());
    }
    let mut body = Vec::new();
    opened.take(GIT_POINTER_MAX + 1).read_to_end(&mut body)?;
    if body.len() as u64 > GIT_POINTER_MAX {
        return unread(format!("larger than {} MiB", GIT_POINTER_MAX >> 20));
    }
    while body.last().is_some_and(|end| match end {
        b'\n' | b'\r' => true,
        b' ' | b'\t' => kind == GitPointer::WorkTree,
        _ => false,
    }) {
        body.pop();
    }
    let prefix: &[u8] = match kind {
        GitPointer::DotGit => b"gitdir: ",
        GitPointer::CommonDir | GitPointer::WorkTree => b"",
    };
    let Some(named) = body.strip_prefix(prefix) else {
        return Ok(None);
    };
    let too_long = |path: &[u8]| path.len() >= libc::PATH_MAX as usize;
    let cut = named.split(|byte| *byte == 0).next().unwrap_or_default();
    if kind == GitPointer::DotGit && (named.is_empty() || too_long(cut)) {
        return Ok(None);
    }
    let value = PathBuf::from(std::ffi::OsStr::from_bytes(cut));
    if too_long(git_file_dir(file).join(&value).as_os_str().as_bytes()) {
        return unread("it names a path longer than the kernel resolves".to_string());
    }
    Ok(Some(value))
}

/// Whether the project's `.git` is a symbolic link while no trusted layer set `git_writable`, which
/// refuses the launch ([`git_dir_link_refusal`]).
fn git_linked(root: &Path, git_writable: bool) -> bool {
    !git_writable
        && std::fs::symlink_metadata(root.join(".git")).is_ok_and(|m| m.file_type().is_symlink())
}

/// The refusal a `.git` that is a symbolic link earns, or `None`.
///
/// The launch holds `.git` in place and lays its masks on the paths inside it, which protects what
/// git reads there only while those paths are the ones git reads. A `.git` that is a link is a name
/// the cage could point elsewhere during the session ([`git_link_on_the_way`]), and it would leave
/// nothing protected at all, since the carrier is looked for in a directory. It is checked before
/// any question is asked of the host's git, which would read through it.
fn git_dir_link_refusal(root: &Path, git_writable: bool) -> Option<String> {
    git_linked(root, git_writable).then(|| {
        git_link_refusal(
            &root.join(".git"),
            "the repository your git reads",
            "Replace it with the directory it names",
        )
    })
}

/// The refusal a repository's own layout earns, or `None`: a `config` that is a symbolic link, the
/// same name the cage could point elsewhere as a `.git` link ([`git_link_on_the_way`]), or a
/// `commondir` in its common directory ([`git_commondir_refusal`]). Both are checked before any
/// question is asked of the host's git, which would read through them.
fn git_repo_refusal(reach: &Reach, repo: &GitRepo) -> Option<String> {
    git_link_on_the_way(
        reach,
        &repo.common.join("config"),
        "the configuration your git reads",
        "Replace it with the file it names, or keep that file in the project and include it from a \
         `.git/config` of its own (`git config include.path <file>`), which sbx protects in place",
    )
    .or_else(|| git_commondir_refusal(reach, repo))
}

/// The directories git runs hooks from, as read-only masks: `.git/hooks`, and the directory
/// `core.hooksPath` names when the cage writes it ([`Reach`]).
///
/// **Absent ones included.** A mount needs something to land on, and the cage can create a
/// directory it does not find: a repository initialised without the template's `hooks/`, or a
/// `core.hooksPath` whose directory does not exist yet, would otherwise take a hook written from
/// inside the cage and run it at the user's next commit. So an absent directory is masked here all
/// the same, and the launch creates it, empty, before binding it ([`create_absent_dirs`]) —
/// which is what `git init` makes. `sbx test fs` and the in-cage contract read this same list, so
/// they describe the directory the launch will protect, not the absence it found.
///
/// **`core.hooksPath` is asked of the host's own git** (`git --git-dir <git dir> config --get`),
/// because the value that matters is the one the host's git will act on, include files and the
/// global config among what decides it. husky points it at `.husky/_`, inside the working tree and
/// ignored by git: a hook rewritten there does not even show in `git status`. With no git on the
/// host, no hook can run on it, and there is nothing to ask. A value the cage does not write is
/// left alone, and one in sbx's data directory, which the cage writes under other names, refuses
/// the launch.
///
/// **A link on the way refuses the launch**, whether it is `.git/hooks` itself or a directory above
/// the one `core.hooksPath` names, and wherever it leads ([`git_link_on_the_way`]). The refusal
/// names the form sbx holds in place: `core.hooksPath` pointed at the directory itself.
///
/// **So does a `core.hooksPath` that climbs with `..` out of a directory it names** where the cage
/// writes ([`git_value_climb`]): nothing holds that directory in place. A `..` after a name that
/// does not exist is resolved before the reach is asked about the path ([`git_absent_target`]), so
/// the directory masked and made is the one git resolves.
///
/// **And so does an absent directory marked `:(optional)` while the repository's own `hooks` holds
/// a hook** ([`holds_a_hook`]). git runs that one as long as the marked directory is absent, and
/// making it to hold it would have git run nothing instead, without a word.
fn git_hook_dirs(
    reach: &Reach,
    repo: &GitRepo,
    settings: &[Vec<u8>],
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
) -> Vec<Masked> {
    let mut dirs = vec![(
        repo.common.join("hooks"),
        format!("{}/", repo.shown(reach.project(), "hooks")),
        "Replace it with the directory it names, or remove it and point `core.hooksPath` at that \
         directory (`git config core.hooksPath <dir>`), which sbx protects in place",
        false,
    )];
    for value in settings {
        match git_hooks_path(reach, repo, value) {
            Ok(Some((named, optional))) => {
                let shown = format!("core.hooksPath = {}", named.display());
                dirs.push((
                    named,
                    shown,
                    "Point `core.hooksPath` at the directory by a path with no link in it",
                    optional,
                ));
            }
            Ok(None) => {}
            Err(reason) => {
                refused.get_or_insert(reason);
            }
        }
    }
    let mut out: Vec<Masked> = Vec::new();
    for (path, pattern, instead, optional) in dirs {
        let what = format!("the directory your git runs hooks from ({pattern})");
        if let Some(reason) = git_link_on_the_way(reach, &path, &what, instead) {
            refused.get_or_insert(reason);
            continue;
        }
        let mut absent = false;
        let canon = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                absent = true;
                match git_absent_target(&path) {
                    Ok(target) => target,
                    Err(reason) => {
                        refused.get_or_insert(reason);
                        continue;
                    }
                }
            }
            Err(e) => {
                refused.get_or_insert_with(|| {
                    visible(&format!(
                        "{pattern}: {}",
                        git_unreadable("look at", &path, &e)
                    ))
                });
                continue;
            }
            Ok(_) => match path.canonicalize() {
                Ok(c) if c.is_dir() => c,
                // A file where hooks are looked for runs none, but the cage can replace it with a
                // directory of hooks, and a directory cannot be held in place of a file.
                Ok(c) if reach.holds(&c) => {
                    refused.get_or_insert_with(|| {
                        visible(&format!(
                            "{pattern} names `{}`, a file: it runs no hook, but the cage could \
                             replace it with a directory of hooks your git would run, and sbx \
                             cannot hold a directory in place of a file. Remove the file or point \
                             `core.hooksPath` at a directory, then launch again. \
                             {GIT_WRITABLE_HINT}",
                            c.display()
                        ))
                    });
                    continue;
                }
                Ok(_) => continue,
                Err(e) => {
                    refused.get_or_insert_with(|| {
                        visible(&format!(
                            "{pattern}: {}",
                            git_unreadable("resolve", &path, &e)
                        ))
                    });
                    continue;
                }
            },
        };
        if reach.written_elsewhere(&canon) {
            refused.get_or_insert_with(|| git_data_refusal(&what, &canon));
            continue;
        }
        let Some(root) = reach.root_of(&canon) else {
            continue;
        };
        if canon == root {
            let whole = if root == reach.project() {
                "the project root itself: its hooks cannot be protected without making the whole \
                 project read-only"
                    .to_string()
            } else {
                format!(
                    "the read-write bind `{}` itself: its hooks cannot be protected without \
                     making the whole bind read-only",
                    root.display()
                )
            };
            // Each work tree of the repository asks ([`repo_carrier`]), and an absolute value names
            // the same directory for all of them.
            let warning = format!("`{pattern}` names {whole}, so they stay writable to the cage");
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
            continue;
        }
        let own = repo.common.join("hooks");
        if optional && absent && holds_a_hook(&own) {
            refused.get_or_insert_with(|| {
                visible(&format!(
                    "{pattern} is marked `:(optional)` and does not exist, so your git runs the \
                     hooks in `{}`. The cage could create it and have your git run hooks from it \
                     instead, and sbx does not create it to hold it, since your git would then \
                     stop running yours. Create it with the hooks you want, or remove the \
                     setting, then launch again. {GIT_WRITABLE_HINT}",
                    own.display()
                ))
            });
            continue;
        }
        if !out.iter().any(|m| m.path == canon) {
            out.push(Masked {
                path: canon,
                is_dir: true,
                pattern,
                builtin: true,
            });
        }
    }
    out
}

/// Ask the host's own git a `config` question about `repo`, returning its standard output, or
/// `Ok(None)` when there is no trusted git on the host, when nothing matches (git's exit status
/// 1), or when git sets the directory aside ([`GitReads::SetAside`]) and so reads nothing of it;
/// `Err` with the refusal when git cannot be started or waited for, does not answer in time, or
/// fails the question in a directory it does not set aside: a configuration it cannot read or
/// parse ([`GitReads::ConfigUnreadable`]), a path it cannot expand (`~user/` naming no user), or
/// an option it is too old to know, git 2.18 being the first with `--type`. What it reads is then
/// not known.
///
/// `--git-dir` rather than `-C`, so a `.git` git does not recognise is not answered by a repository
/// discovered above it. The answer is the one the host's git acts on — the global and system files
/// and every include count — which is the point of asking git rather than reading the file. And
/// `git config` reads configuration and runs nothing it names: no hook, no fsmonitor, no pager.
///
/// A status 1 means nothing matches only in a directory git reads as a repository: asked about one
/// it sets aside, git reads the global and system files alone and ends the same way. Each
/// repository the cage writes is checked for that first ([`unread_repository_refusal`]), so the
/// directories answered `None` for that reason here are ones the cage cannot make readable.
///
/// **Within a budget.** git opens every file the configuration includes, and a FIFO there, which
/// the cage can plant in a repository it made, holds it until a writer comes, which is never; a
/// slow file system holds it too. So git is killed once a question has taken [`GIT_ASK_BUDGET`],
/// no other is asked in the span it was asked in ([`GitAsking`]), and the launch refuses, naming
/// the question: without the answer, what the host's git reads is not known, and a launch that
/// waited for it would wait without a word.
fn host_git_config(repo: &GitRepo, args: &[&str]) -> Result<Option<Vec<u8>>, String> {
    let Some(git) = crate::store::resolve_git() else {
        return Ok(None);
    };
    let question = format!("git config {}", args.join(" "));
    let mut command = std::process::Command::new(&git);
    command
        .arg("--git-dir")
        .arg(&repo.dir)
        .arg("config")
        .args(args);
    let (status, answer) = ask_host_git(command, repo, &question)?;
    if status.success() {
        return whole_answer(answer, repo, &question).map(Some);
    }
    if status.code() == Some(1) || git_reads_repository(&git, repo)? == GitReads::SetAside {
        return Ok(None);
    }
    Err(visible(&format!(
        "the host's git could not answer `{question}` about `{}` ({status}): a configuration file \
         it reads cannot be parsed, a path in it names a home git cannot find (`~user/`), or this \
         git is older than the options sbx asks with (`--type`, git 2.18). Run `git -C {} config \
         --list --show-origin` to see which, then launch again. {GIT_WRITABLE_HINT}",
        repo.dir.display(),
        repo.work_tree.display()
    )))
}

/// The refusal a repository earns when the cage writes its git directory ([`Reach`]) and the host's
/// git does not read that directory as a repository, or cannot read the configuration it reads
/// there ([`GitReads`]), or `None`.
///
/// git sets aside a git directory whose `HEAD` it cannot parse, that has no `objects` or `refs`, or
/// that names an extension it does not know, and answers a question about it from the global and
/// system files alone, with the status of a key that is not set ([`host_git_config`]). The cage
/// writes `.git/HEAD`: taking that answer at its word, one session left the next launch with
/// `core.hooksPath` and every include unprotected, then restored `HEAD` inside it, and the host's
/// git ran the hook it wrote. What git would read there is not known, so the launch stops. A git
/// directory the cage does not write stays as it is for the session, and is left to the checks that
/// hold what git reads. What is left is a concurrent session in the same project changing `HEAD`
/// between this check and the questions after it.
///
/// A configuration git cannot read there earns a refusal of its own, naming that cause: `rev-parse`
/// fails on it as on a directory git sets aside, and the repository a refusal sent the user to
/// repair would be a sound one.
fn unread_repository_refusal(reach: &Reach, repo: &GitRepo) -> Option<String> {
    if !(reach.writes(&repo.dir) || reach.writes(&repo.common)) {
        return None;
    }
    let git = crate::store::resolve_git()?;
    match git_reads_repository(&git, repo) {
        Ok(GitReads::Repository) => None,
        Ok(GitReads::SetAside) => Some(visible(&format!(
            "the host's git does not read `{}` as a repository: its `HEAD`, `objects` or `refs` \
             is missing or unreadable, or it names an extension this git does not know. What git \
             would read there is not known, so nothing of it can be protected, and the cage writes \
             it. Repair it or move it aside, then launch again. {GIT_WRITABLE_HINT}",
            repo.dir.display()
        ))),
        Ok(GitReads::ConfigUnreadable) => Some(visible(&format!(
            "the host's git cannot read the configuration it reads with `{}`: a file among the \
             system and global ones, the repository's own and those they include cannot be read \
             or parsed, so git answers nothing there. What git would read there is not known, so \
             nothing of it can be protected, and the cage writes it. Run `git -C {} config --list \
             --show-origin` to see which file, fix it, then launch again. {GIT_WRITABLE_HINT}",
            repo.dir.display(),
            repo.work_tree.display()
        ))),
        Err(reason) => Some(reason),
    }
}

/// How the host's git takes a repository's git directory ([`git_reads_repository`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitReads {
    /// As a repository.
    Repository,
    /// Set aside: its `HEAD` cannot be parsed, it has no `objects` or `refs`, or it names an
    /// extension this git does not know. git answers a question about it from the global and
    /// system files alone.
    SetAside,
    /// Not at all: a configuration file git reads there (a system or global one, the repository's
    /// own, or one they include) cannot be read or parsed, and git fails every question about it.
    ConfigUnreadable,
}

/// How the host's git takes `repo`'s git directory, within what the span leaves. `git rev-parse
/// --git-dir` run on it succeeds only where git reads it as a repository, and fails alike where git
/// sets it aside and where it cannot read its configuration. Only then is git asked for the
/// configuration (`git config --list`): it answers a directory it sets aside from the global and
/// system files, and fails where a configuration it reads cannot be read.
fn git_reads_repository(git: &Path, repo: &GitRepo) -> Result<GitReads, String> {
    let ask = |args: &[&str], question: &str| {
        let mut command = std::process::Command::new(git);
        command.arg("--git-dir").arg(&repo.dir).args(args);
        ask_host_git(command, repo, question).map(|(status, _)| status.success())
    };
    if ask(&["rev-parse", "--git-dir"], "git rev-parse --git-dir")? {
        return Ok(GitReads::Repository);
    }
    Ok(if ask(&["config", "--list"], "git config --list")? {
        GitReads::SetAside
    } else {
        GitReads::ConfigUnreadable
    })
}

/// Run one question to the host's git about `repo` within what the span leaves it
/// ([`GitWaited::next`]), returning its exit status and standard output, `None` in place of one
/// longer than [`GIT_ANSWER_MAX`] ([`whole_answer`]); `Err` with the refusal when it cannot be
/// started or waited for, does not answer in time, or is not asked at all because the span leaves
/// it nothing.
fn ask_host_git(
    mut command: std::process::Command,
    repo: &GitRepo,
    question: &str,
) -> Result<(std::process::ExitStatus, Option<Vec<u8>>), String> {
    use std::io::Read as _;
    let held = || {
        visible(&format!(
            "the host's git did not answer `{question}` about `{}` within {} s: a FIFO, or a \
             file on a slow file system, among the configuration it reads holds it. Check that \
             configuration and the files it includes, then launch again. {GIT_WRITABLE_HINT}",
            repo.dir.display(),
            GIT_ASK_BUDGET.as_secs()
        ))
    };
    let over = |over: GitAskOver| {
        visible(&match over {
            GitAskOver::Held => format!(
                "the host's git was not asked `{question}` about `{}`: it left an earlier \
                 question without an answer for {} s, so what it reads there is not known. \
                 {GIT_WRITABLE_HINT}",
                repo.dir.display(),
                GIT_ASK_BUDGET.as_secs()
            ),
            GitAskOver::Total => format!(
                "the host's git answers, but sbx waited {} s for all its answers and still needs \
                 `{question}` about `{}`: the machine is loaded or the file system is slow. Launch \
                 again once that is dealt with. {GIT_WRITABLE_HINT}",
                GIT_ASK_TOTAL.as_secs(),
                repo.dir.display()
            ),
        })
    };
    let failed = |e: std::io::Error| {
        visible(&format!(
            "the host's git could not be asked `{question}` about `{}`: {e}. Launch again. \
             {GIT_WRITABLE_HINT}",
            repo.dir.display()
        ))
    };
    let waited = GitAsking::waited();
    let limit = waited.next().map_err(over)?;
    let asked = Instant::now();
    let mut child = command
        // The pattern of [`GIT_PATH_SETTINGS`] is matched by the C library, whose `.` matches no
        // byte that is not a character of the locale: git would leave out of its answer an include
        // it follows, for a condition that is not UTF-8. In this one every byte is a character.
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(failed)?;
    // Read on a thread of its own, so a long answer never fills the pipe while git is waited on.
    let reader = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut answer = Vec::new();
            out.by_ref().take(GIT_ANSWER_MAX).read_to_end(&mut answer)?;
            // The rest is read and dropped, so git ends on the status of its answer rather than on
            // a pipe closed before it.
            let rest = std::io::copy(&mut out, &mut std::io::sink())?;
            Ok((rest == 0).then_some(answer))
        })
    });
    let ended = super::cagewait::wait_capped(&mut child, asked + limit, GIT_ASK_POLL);
    // An answer cut short reads as one that says less, so it is never taken for git's answer.
    let answer = match reader.map(std::thread::JoinHandle::join) {
        None => Ok(Some(Vec::new())),
        Some(Ok(read)) => read,
        Some(Err(_)) => Err(std::io::Error::other(
            "the thread reading its answer panicked",
        )),
    };
    let cut_off = matches!(ended, Ok((_, true)));
    let waited = waited.after(limit, asked.elapsed(), cut_off);
    GitAsking::record(waited);
    match ended {
        Ok((_, true)) if waited.held => Err(held()),
        Ok((_, true)) => Err(over(GitAskOver::Total)),
        // Killed by anything but that limit, git answered nothing, and its status would read as an
        // answer: a key that is not set, or a directory that is not a repository.
        Ok((status, false)) if status.code().is_none() => Err(visible(&format!(
            "the host's git was ended by a signal asked `{question}` about `{}` ({status}), so \
             what it reads there is not known. Launch again. {GIT_WRITABLE_HINT}",
            repo.dir.display()
        ))),
        Ok((status, false)) => answer.map(|answer| (status, answer)).map_err(failed),
        Err(e) => Err(failed(e)),
    }
}

/// The answer [`ask_host_git`] read, or the refusal for one longer than sbx reads: what git goes
/// on to say past there is not known, and a list cut short reads as one that names less.
fn whole_answer(
    answer: Option<Vec<u8>>,
    repo: &GitRepo,
    question: &str,
) -> Result<Vec<u8>, String> {
    answer.ok_or_else(|| {
        visible(&format!(
            "the host's git answers `{question}` about `{}` with more than {GIT_ANSWER_MAX} bytes, \
             more than sbx reads: the configuration it reads, the files it includes counted, sets \
             that many. Remove what you do not use, then launch again. {GIT_WRITABLE_HINT}",
            repo.dir.display()
        ))
    })
}

/// The longest answer of the host's git that is read, in bytes. A path answers in a line and an
/// include in one, so this holds thousands; the configuration of a project handed over can name
/// any number, and each is a path to resolve.
const GIT_ANSWER_MAX: u64 = 1024 * 1024;

/// How long one question may take the host's git. git answers each in milliseconds from local
/// files, so one that takes this long is taken for held, and no other is asked in its span
/// ([`GitAsking`]).
const GIT_ASK_BUDGET: Duration = Duration::from_secs(10);

/// How long the questions of one span may take the host's git, all together ([`GitAsking`]), when
/// it answers each of them. Every repository the launch protects costs a few, up to [`MASK_MAX`]
/// submodules, and every configuration file they include costs one, up to as many
/// ([`git_include_files`]). It leaves each question of a project at that ceiling several times what
/// a loaded machine takes to start git.
const GIT_ASK_TOTAL: Duration = Duration::from_secs(60);

/// How often a question to the host's git is checked for an answer.
const GIT_ASK_POLL: Duration = Duration::from_millis(1);

/// Why no question is asked in a span any more ([`GitWaited::next`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitAskOver {
    /// One was left without an answer for [`GIT_ASK_BUDGET`].
    Held,
    /// They were answered, and took [`GIT_ASK_TOTAL`] together.
    Total,
}

/// What the questions of a span have waited for the host's git so far. Only that wait counts, not
/// what sbx does between two of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct GitWaited {
    total: Duration,
    /// One of them was left without an answer for [`GIT_ASK_BUDGET`].
    held: bool,
}

impl GitWaited {
    /// How long the next question may take, or why it is not asked.
    fn next(self) -> Result<Duration, GitAskOver> {
        if self.held {
            return Err(GitAskOver::Held);
        }
        match GIT_ASK_TOTAL.saturating_sub(self.total) {
            Duration::ZERO => Err(GitAskOver::Total),
            left => Ok(left.min(GIT_ASK_BUDGET)),
        }
    }

    /// The wait once a question that could take `limit` took `took`, `cut_off` when git was killed
    /// at that limit. One cut off sooner than [`GIT_ASK_BUDGET`] shows nothing about git: the
    /// questions before it had used up the rest.
    fn after(self, limit: Duration, took: Duration, cut_off: bool) -> Self {
        GitWaited {
            total: self.total + took,
            held: cut_off && limit == GIT_ASK_BUDGET,
        }
    }
}

thread_local! {
    /// What the questions of the span open on this thread have waited ([`GitAsking`]).
    static GIT_WAITED: std::cell::Cell<Option<GitWaited>> = const { std::cell::Cell::new(None) };
    /// What each included configuration file sets, as the expansion under way on this thread reads
    /// it ([`included_settings`]). It depends on the file and on what the cage writes, and not on
    /// the repository that includes the file, so one that every repository includes, the global
    /// configuration's among them, is asked of git and read once rather than once per repository.
    /// It is emptied with the names below.
    static GIT_FILE_SETTINGS: std::cell::RefCell<HashMap<PathBuf, Rc<FileSettings>>> =
        std::cell::RefCell::new(HashMap::new());
    /// What each include names ([`included_file`]), by the directory its file is in and its value
    /// as spelled, in the expansion under way on this thread. It is emptied when an expansion
    /// starts, since what the cage writes decides it, and with the ones below.
    static GIT_INCLUDE_NAMES: std::cell::RefCell<HashMap<IncludeName, IncludedFile>> =
        std::cell::RefCell::new(HashMap::new());
    /// Every file the configuration includes, whichever repository or file names it, found in the
    /// span open on this thread: what [`git_include_files`] counts. Emptied with the one above.
    static GIT_INCLUDED: std::cell::RefCell<HashSet<PathBuf>> =
        std::cell::RefCell::new(HashSet::new());
    /// The looks taken in the expansion under way on this thread ([`git_look`]). Emptied with the
    /// includes it read.
    static GIT_LOOKS: std::cell::RefCell<GitLooks> = const {
        std::cell::RefCell::new(GitLooks { taken: 0, past: None })
    };
    /// What git made of each value it was asked to read as a path in the span open on this thread
    /// ([`git_expands`]). Emptied with the ones above.
    static GIT_EXPANDED: std::cell::RefCell<Vec<(Vec<u8>, Option<PathBuf>)>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

/// An include as [`GIT_INCLUDE_NAMES`] files it: the directory of the file that sets it, `None` for
/// a setting no file holds, and its value as spelled.
type IncludeName = (Option<PathBuf>, String);

/// The file an include names, canonical, `None` where there is nothing to hold or to follow, or the
/// refusal it earns.
type IncludedFile = Result<Option<PathBuf>, String>;

/// The looks taken at the paths the host's git reads ([`GIT_LOOKS_MAX`]).
#[derive(Default)]
struct GitLooks {
    taken: usize,
    /// The path being looked at when they ran out.
    past: Option<PathBuf>,
}

/// Forget the includes read for an expansion, which hold for what its cage writes alone, and the
/// looks it took.
fn forget_includes_read() {
    GIT_LOOKS.take();
    GIT_FILE_SETTINGS.with_borrow_mut(HashMap::clear);
    GIT_INCLUDE_NAMES.with_borrow_mut(HashMap::clear);
}

/// Forget what a span kept of git's answers.
fn forget_git_includes() {
    forget_includes_read();
    GIT_INCLUDED.with_borrow_mut(HashSet::clear);
    GIT_EXPANDED.with_borrow_mut(Vec::clear);
}

/// The span of one expansion's, or one watch's, questions to the host's git ([`host_git_config`]).
/// While it lives, the questions asked on this thread share one [`GitWaited`]: a git held on each
/// of many repositories holds the launch once, not once per question, and a git that answers
/// slowly holds it for [`GIT_ASK_TOTAL`] at most. A span opened within another is part of it. A
/// question asked outside any span shares nothing.
struct GitAsking {
    outermost: bool,
}

impl GitAsking {
    fn open() -> Self {
        let outermost = GIT_WAITED.get().is_none();
        if outermost {
            forget_git_includes();
            GIT_WAITED.set(Some(GitWaited::default()));
        }
        GitAsking { outermost }
    }

    /// What the questions of the span have waited so far, nothing outside any span.
    fn waited() -> GitWaited {
        GIT_WAITED.get().unwrap_or_default()
    }

    /// Keep `waited` for the questions still to come in the span, if one is open.
    fn record(waited: GitWaited) {
        if GIT_WAITED.get().is_some() {
            GIT_WAITED.set(Some(waited));
        }
    }
}

impl Drop for GitAsking {
    fn drop(&mut self) {
        if self.outermost {
            forget_git_includes();
            GIT_WAITED.set(None);
        }
    }
}

/// A path from git's configuration, its `~/`, `~user/` or `%(prefix)/` already expanded
/// ([`git_path_value`]): a relative one against `base`, or `None` when it is
/// relative and there is no base to read it against. `Err` names a directory the value climbs out
/// of with `..` where the cage could replace it ([`git_value_climb`]).
fn git_config_path(
    reach: &Reach,
    value: &Path,
    base: Option<&Path>,
) -> Result<Option<PathBuf>, PathBuf> {
    if let Some(climbed) = git_value_climb(reach, value, base) {
        return Err(climbed);
    }
    Ok(if value.is_absolute() {
        Some(value.to_path_buf())
    } else {
        base.map(|b| b.join(value))
    })
}

/// The directory a path from git's configuration, or from a file git reads a path from, names and
/// then climbs out of with `..` where the cage could replace it, spelled as `value` read against
/// `base` spells it, or `None` when it climbs out of none.
///
/// A mask holds what a path resolved to at launch, and every directory between a mask and the root
/// the cage writes it through is held in place ([`holding_dirs`]). A directory the value names and
/// then climbs back out of is not on the way to the mask, so nothing holds it: the cage could
/// replace it with a symbolic link during the session, and the host's git, which resolves the `..`
/// through whatever stands there, would read a directory no mask holds. Each such directory is
/// judged where it resolves, so a link the cage does not write cannot hide one in the project. The
/// project root and a read-write bind are mounts of their own, which the cage cannot replace.
///
/// A `..` out of a directory `base` names is not judged: the value is read against the directory
/// of the file git read it from, which sbx holds where the cage writes it, or against the directory
/// git resolves `core.hooksPath` from, the top of the working tree or a bare repository itself,
/// which holds the repository sbx protects.
fn git_value_climb(reach: &Reach, value: &Path, base: Option<&Path>) -> Option<PathBuf> {
    use std::path::Component;
    let mut named = if value.is_absolute() {
        PathBuf::new()
    } else {
        base?.to_path_buf()
    };
    let mut depth = 0usize;
    for part in value.components() {
        match part {
            Component::ParentDir if depth > 0 => {
                // With no looks left the launch is refused, over what the path leads to
                // ([`git_link_on_the_way`]).
                let climbed = git_absent_target(&named).ok()?;
                if reach
                    .root_of(&climbed)
                    .is_some_and(|root| root != climbed.as_path())
                {
                    return Some(named);
                }
                depth -= 1;
            }
            Component::Normal(_) => depth += 1,
            _ => {}
        }
        if !matches!(part, Component::CurDir) {
            named.push(part);
        }
    }
    None
}

/// Where the kernel resolves `path`, which a path from git's configuration may name before it
/// exists ([`crate::trust::kernel_resolution`]), or `path` resolved as far as it exists when the
/// kernel answers nothing for it. The refusal once there are no looks left ([`git_walk`]).
///
/// What a mask is laid on, what the reach is asked about and what the launch creates must name the
/// directory git will resolve. A path that climbs with `..` after a name that does not exist names
/// it only once resolved, and read by its components it would be counted where it is spelled: in
/// the project, for `<project>/../n/../x`, which lies beside it.
fn git_absent_target(path: &Path) -> Result<PathBuf, String> {
    let walked = if path.is_absolute() {
        git_walk(path, |_, _| false)?.ok()
    } else {
        None
    };
    Ok(walked.unwrap_or_else(|| crate::trust::canonicalize_existing_prefix(path)))
}

/// Walk the resolution of the absolute `path`, which the host's git reads, as
/// [`crate::trust::resolution_walk`] does, each name of it counted as looked at ([`git_look`]). The
/// refusal once there are no looks left, whatever the walk had found.
fn git_walk(
    path: &Path,
    mut stop: impl FnMut(&Path, bool) -> bool,
) -> Result<Result<PathBuf, crate::trust::ResolutionStop>, String> {
    git_look(path, 0, path)?;
    let mut past = None;
    let walked = crate::trust::resolution_walk(path, |at, link| {
        past = git_look(at, if link { GIT_LINK_LOOKS } else { 0 }, path).err();
        past.is_some() || stop(at, link)
    });
    past.map_or(Ok(walked), Err)
}

/// Count one look at `at`, one more for each [`GIT_LOOK_BYTES`] of it and `besides` more, against
/// [`GIT_LOOKS_MAX`], for resolving `path`, which the host's git reads. The refusal once past it,
/// and from then on, naming the path that was: a launch out of looks does not go on. Outside any
/// span of questions to git nothing is counted, there being no launch to refuse.
fn git_look(at: &Path, besides: usize, path: &Path) -> Result<(), String> {
    if GIT_WAITED.get().is_none() {
        return Ok(());
    }
    let past = GIT_LOOKS.with_borrow_mut(|looks| {
        let more = 1 + at.as_os_str().len() / GIT_LOOK_BYTES + besides;
        looks.taken = looks.taken.saturating_add(more);
        (looks.taken > GIT_LOOKS_MAX)
            .then(|| (looks.past.get_or_insert_with(|| path.to_path_buf())).clone())
    });
    past.map_or(Ok(()), |path| Err(git_looks_refusal(&path)))
}

/// What `look` answers, the first `spared` of the looks it takes not counted.
fn git_looks_spared<T>(spared: usize, look: impl FnOnce() -> T) -> T {
    let before = GIT_LOOKS.with_borrow(|looks| looks.taken);
    let out = look();
    GIT_LOOKS.with_borrow_mut(|looks| {
        looks.taken = before.max(looks.taken.saturating_sub(spared));
    });
    out
}

/// The refusal of a launch out of looks, `path` being the one it ran out at ([`git_look`]).
fn git_looks_refusal(path: &Path) -> String {
    visible(&format!(
        "the paths your git reads for this project take more to resolve than sbx spends on them: \
         the files its configuration includes, the directories it runs hooks from, its submodules \
         and its worktrees are too many, or their paths too long or read from too deep a \
         directory, those of your global configuration counted. It stopped at `{}`. Remove what \
         you do not use of the settings (`git config --show-origin --get-regexp \
         'include|hookspath'` lists them), the submodules and the worktrees, then launch again. \
         {GIT_WRITABLE_HINT}",
        path.display()
    ))
}

/// Where git runs hooks from for `repo` when `value` is its `core.hooksPath`, as the configuration
/// spells it: resolved the way git resolves it for a working tree, a relative value against the
/// top of the tree. `None` for an empty value, which names nothing. With it, whether git passes
/// over the value while that directory is absent.
///
/// The value is a path, taken as the bytes git answered. Read as text, a value that is not UTF-8
/// was taken for an unset one, so the directory git runs hooks from was neither held nor refused.
///
/// One that opens with `:(optional)` counts for nothing while what it names is absent, and names
/// the directory as soon as it is there, which the cage could make it: it is read as if it were.
/// A git older than that prefix takes it for a part of the name, and is asked which it is.
fn git_hooks_path(
    reach: &Reach,
    repo: &GitRepo,
    value: &[u8],
) -> Result<Option<(PathBuf, bool)>, String> {
    use std::os::unix::ffi::OsStrExt as _;
    if value.is_empty() {
        return Ok(None);
    }
    let (named, optional) = match value.strip_prefix(b":(optional)") {
        Some(rest) => match git_expands(repo, value)? {
            Some(named) => {
                let read = named.as_os_str().as_bytes() != value;
                (named, read)
            }
            None => (git_path_value(repo, rest)?, true),
        },
        None => (git_path_value(repo, value)?, false),
    };
    let path = git_config_path(reach, &named, Some(&repo.work_tree)).map_err(|climbed| {
        git_climb_refusal(
            &climbed,
            &format!(
                "the directory your git runs hooks from (core.hooksPath = {})",
                named.display()
            ),
        )
    })?;
    Ok(path.map(|path| (path, optional)))
}

/// Whether the hooks directory `dir` holds a hook: anything but the samples `git init` puts there.
/// One that cannot be listed counts as holding some.
fn holds_a_hook(dir: &Path) -> bool {
    match std::fs::read_dir(dir) {
        Ok(mut entries) => entries.any(|entry| {
            entry.map_or(true, |entry| {
                !entry.file_name().as_encoded_bytes().ends_with(b".sample")
            })
        }),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// The path `value` of a setting names once git has put a directory in place of the `~/`, `~user/`
/// or `%(prefix)/` it opens with; `value` itself when it opens with none, and git is not asked.
fn git_path_value(repo: &GitRepo, value: &[u8]) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt as _;
    let as_spelled = PathBuf::from(std::ffi::OsStr::from_bytes(value));
    if !value.starts_with(b"~") && !value.starts_with(b"%(prefix)/") {
        return Ok(as_spelled);
    }
    Ok(git_expands(repo, value)?.unwrap_or(as_spelled))
}

/// What the host's git makes of `value` as a path, or `None` when it makes nothing of it: an
/// `:(optional)` one that is not there, or no trusted git to ask. `Err` with the refusal when git
/// cannot say, a `~user/` naming no user. Asked of git rather than expanded here, since which home
/// and which prefix is git's to know, once per value and span.
fn git_expands(repo: &GitRepo, value: &[u8]) -> Result<Option<PathBuf>, String> {
    use std::os::unix::ffi::OsStrExt as _;
    let known = GIT_EXPANDED.with_borrow(|known| {
        known
            .iter()
            .find(|(asked, _)| asked == value)
            .map(|(_, path)| path.clone())
    });
    if let Some(path) = known {
        return Ok(path);
    }
    let Some(git) = crate::store::resolve_git() else {
        return Ok(None);
    };
    let named = Path::new(std::ffi::OsStr::from_bytes(value));
    git_look(named, GIT_EXPAND_LOOKS, named)?;
    let value_shown = String::from_utf8_lossy(value);
    let question = format!("git config --type=path --default {value_shown}");
    let mut command = std::process::Command::new(&git);
    // The setting is one no file names, so git answers with the default, read as a path.
    command
        .args(["config", "--file", "/dev/null", "-z", "--type=path"])
        .arg("--default")
        .arg(std::ffi::OsStr::from_bytes(value))
        .args(["--get", "sbx.path"]);
    let (status, answer) = ask_host_git(command, repo, &question)?;
    let path = match status.code() {
        Some(0) => {
            let answer = whole_answer(answer, repo, &question)?;
            let path = answer.strip_suffix(b"\0").unwrap_or(&answer);
            Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)))
        }
        Some(1) => None,
        _ => {
            return Err(visible(&format!(
                "the host's git could not read `{value_shown}`, a path its configuration names, \
                 as one ({status}): it names a home git cannot find (`~user/`), or this git is \
                 older than the options sbx asks with (`--type`, git 2.18). Fix it, then launch \
                 again. {GIT_WRITABLE_HINT}"
            )));
        }
    };
    GIT_EXPANDED.with_borrow_mut(|known| known.push((value.to_vec(), path.clone())));
    Ok(path)
}

/// The `core.hooksPath` entries among the `out` of [`GIT_PATH_SETTINGS`], in the order git reads
/// them, each with the origin that sets it.
fn hooks_settings(out: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut fields = out.split(|&b| b == b'\0');
    let mut set = Vec::new();
    while let (Some(origin), Some(entry)) = (fields.next(), fields.next()) {
        if let Some(value) = entry.strip_prefix(b"core.hookspath\n") {
            set.push((origin, value));
        }
    }
    set
}

/// The question that lists the settings naming a file git reads as configuration or a directory it
/// runs hooks from, each with the file that sets it.
///
/// The values are asked as they are spelled. With `--type=path` git leaves out of the list each one
/// that opens with `:(optional)` and is not there, though it reads an `include.path` spelled so as
/// a plain name, and a `core.hooksPath` as soon as the directory appears: the cage could make
/// either, and nothing would have said so.
const GIT_PATH_SETTINGS: [&str; 4] = [
    "-z",
    "--show-origin",
    "--get-regexp",
    r"^(include(if\..*)?\.path|core\.hookspath)$",
];

/// The files the cage writes ([`Reach`]) that an `include.path` or `includeIf.<condition>.path`
/// makes part of the configuration the host's git reads, as read-only masks.
///
/// `.git/config` being read-only is worth nothing if a file it includes is writable: git reads the
/// included file as configuration, `core.hooksPath` and `core.fsmonitor` included. So every include
/// the host's git reports is followed, from whichever file declares it (the global config among
/// them, each listed with its origin), and one that lands where the cage writes is protected. A
/// conditional include is protected whether or not its condition holds today, and so are the files
/// it includes in turn, to git's own depth of [`GIT_INCLUDE_DEPTH`]: git lists only the files it
/// reads, so the includes of a file behind a condition that does not hold are asked of that file
/// itself (`git config --file`). The cage decides some conditions, `onbranch:` by writing `HEAD`,
/// and a later move of the repository changes `gitdir:` ones. A `~user/` or a `%(prefix)/` is read
/// where git reads it ([`git_path_value`]).
///
/// The same questions list each `core.hooksPath`, returned beside the masks as the configuration
/// spells it: the last one set outside any included file, and every one an included file sets,
/// since the conditions decide which of them git reads. The one in force today alone would leave
/// the cage the directory another branch has git run hooks from.
///
/// An include naming a file where the cage writes that does not exist refuses the launch rather
/// than being created: the cage could create it and git would read it, and a configuration file is
/// not sbx's to write into the user's tree the way an empty hooks directory is. The refusal names
/// the file and the way out. An include reached through a symbolic link where the cage writes
/// refuses the launch as well, wherever the link leads ([`git_link_on_the_way`]), and so do an
/// include in sbx's data directory, present or not, which the cage writes under other names, and
/// one that climbs with `..` out of a directory it names where the cage writes
/// ([`git_value_climb`]).
///
/// At most [`MASK_MAX`] files are followed, those of every repository of the span counted once
/// each and the ones the cage does not write among them, and one more refuses the launch before
/// git is asked for what it includes. Each costs a process to ask, and a configuration that came
/// with the project can name any number: the mount budget would refuse the ones the cage writes
/// only once all had been asked, and the others never. The hooks directories the included files name
/// are bounded the same way, each value counted once: one answer of git's holds tens of thousands,
/// and every one costs a resolution of a path the project chose. What looking at the paths costs is
/// bounded with them ([`git_look`]), whether or not a file is there, an include being looked at once
/// however many entries, files and repositories give it. No mask is returned then, so that the
/// budget does not refuse in words of its own what was refused for this.
///
/// What an included file sets is read once ([`GIT_FILE_SETTINGS`]) and followed again for every
/// repository that includes it: a relative `core.hooksPath` in it names a directory of each work
/// tree.
fn git_include_files(
    reach: &Reach,
    repo: &GitRepo,
    refused: &mut Option<String>,
) -> (Vec<Masked>, Vec<Vec<u8>>) {
    use std::os::unix::ffi::OsStrExt as _;
    let _asking = GitAsking::open();
    let own = match host_git_config(repo, &GIT_PATH_SETTINGS) {
        Ok(out) => out.unwrap_or_default(),
        Err(reason) => {
            refused.get_or_insert(reason);
            Vec::new()
        }
    };
    let too_many = |refused: &mut Option<String>, why: String| {
        refused.get_or_insert_with(|| visible(&why));
        (Vec::new(), Vec::new())
    };
    let mut masks: Vec<Masked> = Vec::new();
    let mut masked: HashSet<PathBuf> = HashSet::new();
    // Every `core.hooksPath` an included file sets.
    let mut hooks: Vec<Vec<u8>> = Vec::new();
    let mut named: HashSet<Vec<u8>> = HashSet::new();
    // The files whose own includes are still to be read, each with its depth, and every file
    // read or queued, so a cycle of includes is read once.
    let mut pending: Vec<(PathBuf, usize)> = Vec::new();
    let mut asked: HashSet<PathBuf> = HashSet::new();
    // The file under way and its depth: first the repository's own answer, whose hooks are read last.
    let (mut from, mut depth) = (PathBuf::new(), 0);
    let mut settings = Rc::new(FileSettings {
        includes: include_entries(reach, repo, &own),
        ..FileSettings::default()
    });
    loop {
        for value in &settings.hooks {
            if !named.insert(value.clone()) {
                continue;
            }
            hooks.push(value.clone());
            if hooks.len() > MASK_MAX {
                let why = format!(
                    "the files that the configuration your git reads for `{}` includes set \
                     `core.hooksPath` to more than {MASK_MAX} directories, more than sbx looks at \
                     to protect them; the first past it is in `{}`. Remove the settings you do \
                     not use, then launch again. {GIT_WRITABLE_HINT}",
                    repo.work_tree.display(),
                    from.display()
                );
                return too_many(refused, why);
            }
        }
        if let Some(reason) = &settings.includes.refused {
            refused.get_or_insert_with(|| reason.clone());
        }
        if GIT_LOOKS.with_borrow(|looks| looks.past.is_some()) {
            return (Vec::new(), Vec::new());
        }
        for (file, pattern) in &settings.includes.files {
            let followed = GIT_INCLUDED.with_borrow_mut(|included| {
                included.insert(file.clone());
                included.len()
            });
            if followed > MASK_MAX {
                let why = format!(
                    "the configuration your git reads for `{}` includes more than {MASK_MAX} \
                     files, those of your global configuration and of the project's other \
                     repositories counted, more than sbx follows to protect them; the first past \
                     it is `{}`. Remove the includes you do not use (`git config --show-origin \
                     --get-regexp include` lists them), then launch again. {GIT_WRITABLE_HINT}",
                    repo.work_tree.display(),
                    file.display()
                );
                return too_many(refused, why);
            }
            if reach.holds(file) && masked.insert(file.clone()) {
                masks.push(Masked {
                    path: file.clone(),
                    is_dir: false,
                    pattern: pattern.clone(),
                    builtin: true,
                });
            }
            if depth + 1 < GIT_INCLUDE_DEPTH && asked.insert(file.clone()) {
                pending.push((file.clone(), depth + 1));
            }
        }
        let Some(next) = pending.pop() else {
            break;
        };
        (from, depth) = next;
        settings = included_settings(reach, repo, &from);
    }
    // Set outside any included file, the last one hides those before it whatever the conditions.
    let mut included: HashMap<&[u8], bool> = HashMap::new();
    let last = hooks_settings(&own).into_iter().rev().find(|(origin, _)| {
        !*included.entry(origin).or_insert_with(|| {
            let file = origin.strip_prefix(b"file:").unwrap_or(origin);
            let file = Path::new(std::ffi::OsStr::from_bytes(file));
            asked.contains(&crate::trust::canonicalize_existing_prefix(file))
        })
    });
    hooks.extend(last.map(|(_, value)| value.to_vec()));
    (masks, hooks)
}

/// What a configuration file sets of [`GIT_PATH_SETTINGS`].
#[derive(Default)]
struct FileSettings {
    /// The values it gives `core.hooksPath`, each once, one more than [`MASK_MAX`] at most.
    hooks: Vec<Vec<u8>>,
    includes: Includes,
}

/// What the include entries of one answer of git's name ([`include_entries`]).
#[derive(Default)]
struct Includes {
    /// Every file that exists, canonical, held or not, each once with the setting that names it,
    /// one more than [`MASK_MAX`] at most.
    files: Vec<(PathBuf, String)>,
    /// The first refusal an entry earns.
    refused: Option<String>,
}

/// What the included configuration file `file` sets itself, asked of git and read once for the
/// expansion whichever repositories include it ([`GIT_FILE_SETTINGS`]). A question git does not
/// answer is kept as the refusal it earns.
fn included_settings(reach: &Reach, repo: &GitRepo, file: &Path) -> Rc<FileSettings> {
    if let Some(known) = GIT_FILE_SETTINGS.with_borrow(|known| known.get(file).cloned()) {
        return known;
    }
    #[cfg(test)]
    tests::FILES_READ.set(tests::FILES_READ.get() + 1);
    let settings = Rc::new(match file_settings(repo, file) {
        Ok(out) => {
            let out = out.unwrap_or_default();
            let mut once: HashSet<&[u8]> = HashSet::new();
            FileSettings {
                hooks: hooks_settings(&out)
                    .into_iter()
                    .map(|(_, value)| value)
                    .filter(|value| once.insert(value))
                    .take(MASK_MAX + 1)
                    .map(<[u8]>::to_vec)
                    .collect(),
                includes: include_entries(reach, repo, &out),
            }
        }
        Err(reason) => FileSettings {
            includes: Includes {
                refused: Some(reason),
                ..Includes::default()
            },
            ..FileSettings::default()
        },
    });
    GIT_FILE_SETTINGS
        .with_borrow_mut(|known| known.insert(file.to_path_buf(), Rc::clone(&settings)));
    settings
}

/// The [`GIT_PATH_SETTINGS`] the configuration file `file` sets itself, asked with `git config
/// --file`: its standard output, `None` when it sets none (exit status 1) or there is no
/// trusted git, the refusal otherwise. Asked of the file alone, not of a repository, so the answer
/// is the file's whichever repository included it ([`GIT_FILE_SETTINGS`]); `repo` only names, in a
/// refusal, the repository the question was asked for. The file is handed to git as the path it
/// is, so one whose name is not UTF-8 is asked like any other.
fn file_settings(repo: &GitRepo, file: &Path) -> Result<Option<Vec<u8>>, String> {
    let Some(git) = crate::store::resolve_git() else {
        return Ok(None);
    };
    let question = format!(
        "git config --file {} {}",
        file.display(),
        GIT_PATH_SETTINGS.join(" ")
    );
    let mut command = std::process::Command::new(&git);
    command
        .args(["config", "--file"])
        .arg(file)
        .arg("--no-includes")
        .args(GIT_PATH_SETTINGS);
    let (status, answer) = ask_host_git(command, repo, &question)?;
    match status.code() {
        Some(0) => whole_answer(answer, repo, &question).map(Some),
        Some(1) => Ok(None),
        _ => Err(visible(&format!(
            "the host's git could not answer `{question}` ({status}): the file cannot be read or \
             parsed. Fix it, then launch again. {GIT_WRITABLE_HINT}"
        ))),
    }
}

/// How deep git follows includes from one configuration file, its `MAX_INCLUDE_DEPTH`; past it,
/// git refuses to read the configuration at all.
const GIT_INCLUDE_DEPTH: usize = 10;

/// What the include entries `out` of `git config -z --show-origin --get-regexp` name. An entry
/// given again is passed over, and each name is looked at once for the expansion
/// ([`GIT_INCLUDE_NAMES`]).
fn include_entries(reach: &Reach, repo: &GitRepo, out: &[u8]) -> Includes {
    // `-z` records: `file:<origin>` NUL `<key>` LF `<value>` NUL. Read exactly or not at all: a
    // name taken approximately would protect some other file than the one git includes. The origin
    // is the path of a config file and is read as the bytes it is, since it only places a relative
    // value; the entry is text, and a value that is not UTF-8 is refused for itself.
    use std::os::unix::ffi::OsStrExt as _;
    let unread = |why: &str| {
        visible(&format!(
            "{GIT_CONFIG_READ}: git lists an include {why}, which sbx cannot hold for certain. \
             Rename the file or fix the entry (`git config --show-origin --get-regexp include`), \
             then launch again. {GIT_WRITABLE_HINT}"
        ))
    };
    let mut fields = out.split(|&b| b == b'\0');
    let mut found = Includes::default();
    let mut met: HashSet<(&[u8], &str)> = HashSet::new();
    let mut listed: HashSet<PathBuf> = HashSet::new();
    while let (Some(origin), Some(entry)) = (fields.next(), fields.next()) {
        // An entry costs a look however often it is given, and more for the path of the file that
        // sets it, which git answers with each.
        let named = entry
            .iter()
            .position(|&b| b == b'\n')
            .map_or(0, |at| at + 1);
        let named = Path::new(std::ffi::OsStr::from_bytes(&entry[named..]));
        if let Err(reason) = git_look(named, origin.len() / GIT_LOOK_BYTES, named) {
            found.refused.get_or_insert(reason);
            return found;
        }
        // Listed by the same question, and read by [`hooks_settings`].
        if entry.starts_with(b"core.hookspath") {
            continue;
        }
        let Ok(entry) = std::str::from_utf8(entry) else {
            found
                .refused
                .get_or_insert_with(|| unread("by a name that is not UTF-8"));
            found.files.clear();
            return found;
        };
        let Some((key, value)) = entry.split_once('\n') else {
            found
                .refused
                .get_or_insert_with(|| unread(&format!("entry `{entry}` with no value")));
            continue;
        };
        if !met.insert((origin, value)) {
            continue;
        }
        let base = origin
            .strip_prefix(b"file:")
            .and_then(|f| Path::new(std::ffi::OsStr::from_bytes(f)).parent())
            .map(Path::to_path_buf);
        let pattern = format!("{key} = {value}");
        let name = (base, value.to_string());
        let known = GIT_INCLUDE_NAMES.with_borrow(|known| known.get(&name).cloned());
        let file = match known {
            Some(file) => file,
            None => {
                let file = included_file(reach, repo, value, name.0.as_deref(), &pattern);
                GIT_INCLUDE_NAMES.with_borrow_mut(|known| known.insert(name, file.clone()));
                file
            }
        };
        match file {
            Ok(Some(file)) => {
                if listed.insert(file.clone()) {
                    found.files.push((file, pattern));
                }
                if found.files.len() > MASK_MAX {
                    break;
                }
            }
            Ok(None) => {}
            Err(reason) => {
                found.refused.get_or_insert(reason);
            }
        }
    }
    found
}

/// The file the include `value` names, set by a file in `base` as `pattern` spells it: the refusals
/// are [`git_include_files`]'s.
fn included_file(
    reach: &Reach,
    repo: &GitRepo,
    value: &str,
    base: Option<&Path>,
    pattern: &str,
) -> IncludedFile {
    #[cfg(test)]
    tests::NAMES_LOOKED_AT.set(tests::NAMES_LOOKED_AT.get() + 1);
    let what = format!("{GIT_CONFIG_READ} ({pattern})");
    let value = git_path_value(repo, value.as_bytes())?;
    let path = match git_config_path(reach, &value, base) {
        Ok(Some(path)) => path,
        Ok(None) => return Ok(None),
        Err(climbed) => return Err(git_climb_refusal(&climbed, &what)),
    };
    if let Some(reason) = git_link_on_the_way(
        reach,
        &path,
        &what,
        "Name the file by a path with no link in it",
    ) {
        return Err(reason);
    }
    let unreadable = |verb: &str, e: &std::io::Error| {
        visible(&format!("{pattern}: {}", git_unreadable(verb, &path, e)))
    };
    let canon = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let canon = git_absent_target(&path)?;
            return if reach.written_elsewhere(&canon) {
                Err(git_data_refusal(&what, &canon))
            } else if reach.holds(&canon) {
                Err(visible(&format!(
                    "git includes `{}` as configuration ({pattern}), and it does not exist: the \
                     cage could create it and your git would read it. Create it (empty is enough) \
                     or remove the include, then launch again. {GIT_WRITABLE_HINT}",
                    canon.display()
                )))
            } else {
                Ok(None)
            };
        }
        Err(e) => return Err(unreadable("look at", &e)),
        Ok(_) => path.canonicalize().map_err(|e| unreadable("resolve", &e))?,
    };
    if reach.written_elsewhere(&canon) {
        return Err(git_data_refusal(&what, &canon));
    }
    // Where the cage does not write there is nothing to hold, though what the file includes may
    // still be.
    if !canon.is_dir() {
        return Ok(Some(canon));
    }
    // git reads no configuration from a directory, and refuses to run where it would. One under a
    // condition that does not hold today stops nothing.
    if reach.holds(&canon) {
        return Err(visible(&format!(
            "git includes `{}` as configuration ({pattern}), and it is a directory: the cage could \
             put a file in its place and your git would read it. Name a file or remove the \
             include, then launch again. {GIT_WRITABLE_HINT}",
            canon.display()
        )));
    }
    Ok(None)
}

/// The refusal a `commondir` in `repo`'s common directory earns where the cage writes, or `None`
/// when there is none.
///
/// git writes `commondir` only in a linked worktree's directory under `.git/worktrees/`, never in a
/// main repository's `.git`. Where one is present, the configuration the host's git reads comes
/// from the directory it names rather than from `.git/config`, so the protection of `.git/config`
/// would protect a file git no longer reads, and every question [`host_git_config`] asks would be
/// answered from there too. It is therefore checked before any of them and refuses the launch,
/// whatever its shape: a file the launch cannot look at is refused the same way. One the cage does
/// not write is not its doing, and is left to the host's git.
///
/// An absent one cannot be protected: no mount can hold a path that does not exist, and nothing can
/// stand in its place, since git refuses to run on an empty file or a directory there. The cage can
/// therefore create one during a session: the end of that session names it ([`GitWatch`]), and the
/// next launch refuses on it.
fn git_commondir_refusal(reach: &Reach, repo: &GitRepo) -> Option<String> {
    let path = repo.common.join("commondir");
    if !reach.holds(&path) {
        return None;
    }
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(visible(&format!(
            "`{}`: {}",
            repo.shown(reach.project(), "commondir"),
            git_unreadable("look at", &path, &e)
        ))),
        Ok(_) => Some(visible(&format!(
            "`{}` is present: git writes this file only for a linked worktree, and in a \
             repository's own git directory it makes your git read its configuration from the \
             directory it names instead of the `config` beside it, which sbx protects. Check what \
             it names and remove it, then launch again. {GIT_WRITABLE_HINT}",
            path.display()
        ))),
    }
}

/// The files beside `.git/config` that the host's git also reads as configuration, as read-only
/// masks where the cage writes them: `.git/config.worktree`, and for each linked worktree `found`
/// lists under `.git/worktrees/`, its own `config.worktree`, the `commondir` that names the
/// repository its configuration comes from, and the `gitdir` that names its work tree
/// ([`other_work_trees`]). For a linked worktree's repository, these are the main repository's
/// ([`GitRepo`]).
///
/// A `config.worktree` is configuration when the repository's own `.git/config` turns
/// `extensions.worktreeConfig` on, which is where git honors that setting and nowhere else (not
/// from the global config, not from an included file); `.git/config` is read-only in the cage, so
/// the cage cannot turn it on. With it on, an absent `config.worktree` refuses the launch, naming
/// the file, for the reason an absent included file does. With it off, a present one is protected
/// all the same, at no cost, and an absent one is not read.
///
/// **Links where the cage writes refuse the launch.** git never makes these as links, and such a
/// link is a name the cage can point elsewhere during the session while the mask holds the file it
/// pointed to at launch. The same goes for `.git/worktrees` and for a worktree's own directory
/// ([`WorktreeDirs`]).
///
/// A worktree's name is chosen by whoever created it, the cage included, so the entries are built
/// here rather than passed through [`resolve_list`] as patterns, and the listing stops past
/// [`MASK_MAX`]: more worktrees than masks can hold refuses the launch rather than reading on. What
/// holding these costs is `git worktree remove` and `prune` of a worktree that existed at launch,
/// which cannot delete its directory from the cage, and `git worktree move` and `repair` of one,
/// which cannot rewrite its `gitdir`.
fn git_worktree_files(
    reach: &Reach,
    repo: &GitRepo,
    found: &WorktreeDirs,
    refused: &mut Option<String>,
) -> Vec<Masked> {
    let extension = match host_git_config(
        repo,
        &[
            "--local",
            "--type=bool",
            "--get",
            "extensions.worktreeConfig",
        ],
    ) {
        Ok(out) => out.is_some_and(|out| out.trim_ascii() == b"true"),
        Err(reason) => {
            refused.get_or_insert(reason);
            false
        }
    };
    let mut out: Vec<Masked> = Vec::new();
    let git = &repo.common;
    let config = repo.shown(reach.project(), "config");
    let required = extension.then_some(config.as_str());
    git_file(
        reach,
        &git.join("config.worktree"),
        required,
        refused,
        &mut out,
    );

    if found.more {
        refused.get_or_insert_with(|| {
            visible(&format!(
                "`{}` holds more than {MASK_MAX} entries, more linked worktrees than a launch can \
                 protect: remove the ones you no longer use (`git worktree prune`), then launch \
                 again. {GIT_WRITABLE_HINT}",
                git.join("worktrees").display()
            ))
        });
        return out;
    }
    if let Some(link) = found.links.first() {
        refused.get_or_insert_with(|| git_link_refusal(link, GIT_CONFIG_READ, GIT_LINK_INSTEAD));
    }
    if let Some(reason) = &found.unread {
        refused.get_or_insert_with(|| reason.clone());
    }
    for dir in &found.dirs {
        git_file(
            reach,
            &dir.join("config.worktree"),
            required,
            refused,
            &mut out,
        );
        git_file(reach, &dir.join("commondir"), None, refused, &mut out);
        git_file(reach, &dir.join("gitdir"), None, refused, &mut out);
    }
    out
}

/// The directories of a repository's linked worktrees, under `<common>/worktrees`, as the host's
/// git reaches them.
///
/// git never makes `worktrees` or an entry in it a symbolic link. One where the cage writes
/// ([`Reach`]) is a name it could point elsewhere during the session, so it is listed among the
/// links rather than followed; one the cage does not write is not its doing, and is left to the
/// host's git. An entry that is not a directory holds nothing git reads.
struct WorktreeDirs {
    /// Each worktree's directory, sorted.
    dirs: Vec<PathBuf>,
    /// The links met where the cage writes.
    links: Vec<PathBuf>,
    /// Whether `worktrees` held more entries than were read ([`worktree_entries`]).
    more: bool,
    /// The first refusal a path that could not be looked at earns.
    unread: Option<String>,
}

/// The [`WorktreeDirs`] of the repository whose canonical common directory is `common`.
fn worktree_dirs(reach: &Reach, common: &Path) -> WorktreeDirs {
    let mut found = WorktreeDirs {
        dirs: Vec::new(),
        links: Vec::new(),
        more: false,
        unread: None,
    };
    let worktrees = common.join("worktrees");
    let Some(worktrees) = worktree_dir(reach, &worktrees, &mut found) else {
        return found;
    };
    let entries = match worktree_entries(&worktrees) {
        Ok((entries, more)) => {
            found.more = more;
            entries
        }
        Err(e) => {
            found.unread = Some(visible(&git_unreadable("list", &worktrees, &e)));
            return found;
        }
    };
    for entry in entries {
        if let Some(dir) = worktree_dir(reach, &entry, &mut found) {
            found.dirs.push(dir);
        }
    }
    found
}

/// `path` as a directory git reads through, or `None` when there is none there for git to read or
/// it is a link, which is added to `found` where the cage writes it.
fn worktree_dir(reach: &Reach, path: &Path, found: &mut WorktreeDirs) -> Option<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Some(path.to_path_buf()),
        Ok(meta) => {
            if meta.file_type().is_symlink() && reach.holds(path) {
                found.links.push(path.to_path_buf());
            }
            None
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            found
                .unread
                .get_or_insert_with(|| visible(&git_unreadable("look at", path, &e)));
            None
        }
    }
}

/// The entries of a `.git/worktrees` directory, sorted, and whether it holds more than
/// [`MASK_MAX`]: at most that many and one are read, since the cage can fill the directory and
/// neither the launch nor the end of a session reads it to the end.
fn worktree_entries(worktrees: &Path) -> io::Result<(Vec<PathBuf>, bool)> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(worktrees)?.take(MASK_MAX + 1) {
        dirs.push(entry?.path());
    }
    let more = dirs.len() > MASK_MAX;
    dirs.truncate(MASK_MAX);
    dirs.sort();
    Ok((dirs, more))
}

/// The work trees of `repo`'s repository other than `repo`'s own, each as the [`GitRepo`] the
/// host's git reads there: the main one when `repo` is a linked worktree's ([`main_work_tree`]),
/// and each linked worktree `found` lists whose `.git` file names its directory back
/// ([`linked_work_tree`]), that file held where the cage writes it, and its `commondir` checked
/// there ([`linked_common_dir_refusal`]). None is listed past the bound [`git_worktree_files`]
/// refuses on. The ones that are not where git lists them are warned about ([`absent_trees`]).
fn other_work_trees(
    reach: &Reach,
    repo: &GitRepo,
    found: &WorktreeDirs,
    masks: &mut Vec<Masked>,
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
) -> Vec<GitRepo> {
    let mut trees: Vec<GitRepo> = match main_work_tree(repo) {
        Ok(main) => main.into_iter().collect(),
        Err(reason) => {
            refused.get_or_insert(reason);
            Vec::new()
        }
    };
    if found.more {
        return trees;
    }
    let mut absent = Vec::new();
    for dir in found.dirs.iter().filter(|dir| **dir != repo.dir) {
        match linked_work_tree(reach, dir, &mut absent) {
            Ok(Some(work_tree)) => {
                if let Some(reason) = linked_common_dir_refusal(reach, repo, dir) {
                    refused.get_or_insert(reason);
                }
                git_file(reach, &work_tree.join(".git"), None, refused, masks);
                trees.push(GitRepo {
                    dir: dir.clone(),
                    common: repo.common.clone(),
                    work_tree,
                });
            }
            Ok(None) => {}
            Err(reason) => {
                refused.get_or_insert(reason);
            }
        }
    }
    warnings.extend(absent_trees(&absent));
    trees
}

/// The warning the work trees that are not where git lists them earn, as [`linked_work_tree`]
/// gathers them, or `None` when there is none.
///
/// git goes on working in one that was moved by hand, whose `.git` file still names the repository,
/// and nothing records where that is. One that was removed looks the same from here, which is why
/// this is a warning, and one line for all of them.
fn absent_trees(absent: &[(PathBuf, PathBuf)]) -> Option<String> {
    let (dir, listed) = absent.first()?;
    let others = match absent.len() - 1 {
        0 => String::new(),
        others => format!(" ({others} more like it)"),
    };
    Some(visible(&format!(
        "`{}` lists a worktree at `{}`, where there is none{others}. sbx protects a worktree where \
         git lists it: one you moved by hand to a place the cage writes is not protected, neither \
         its `.git` file nor the hooks a relative `core.hooksPath` names in it. If it was moved, \
         `git worktree repair <its new path>` has git list it there; if it is gone, `git worktree \
         prune` drops the entry",
        dir.join("gitdir").display(),
        listed.display()
    )))
}

/// The refusal the `commondir` of the linked worktree whose directory under `repo`'s `worktrees` is
/// `dir` earns where the cage writes it ([`Reach`]), or `None`.
///
/// The host's git run in that worktree reads the configuration and the hooks of the directory its
/// `commondir` names, and of `dir` itself when it holds none, where the cage could make a
/// repository of its own. So where the cage writes it, a `commondir` git would not have written
/// refuses the launch ([`git_common_dir`]), and so does an absent one; a present one is then held
/// read-only as it was at launch ([`git_worktree_files`]).
fn linked_common_dir_refusal(reach: &Reach, repo: &GitRepo, dir: &Path) -> Option<String> {
    let file = dir.join("commondir");
    if !reach.holds(&file) {
        return None;
    }
    match git_common_dir(reach, dir) {
        Ok(common) if common == repo.common => None,
        Ok(_) => Some(visible(&format!(
            "`{}` holds no `commondir`, which git writes for every linked worktree: your git in \
             that worktree would read `{}` as a repository of its own, with the configuration and \
             the hooks the cage could write there. Check it, write `../..` to `{}`, the value git \
             writes, then launch again. {GIT_WRITABLE_HINT}",
            dir.display(),
            dir.display(),
            file.display()
        ))),
        Err(reason) => Some(reason),
    }
}

/// The main work tree of the repository `repo` is a linked worktree of, as the [`GitRepo`] the
/// host's git reads there, or `None` when `repo` is not a linked worktree's or git records none.
///
/// A repository whose git directory is `<dir>/.git` checks out `<dir>`. A bare one checks out
/// nothing, and git resolves a relative `core.hooksPath` against the repository itself when it is
/// run there (`git -C <repo>`), which is therefore its work tree here; run from another directory
/// with `--git-dir`, git resolves it against that directory, which nothing records. One whose git
/// directory was placed apart with `--separate-git-dir` records its main work tree nowhere, and git
/// lists the repository in its place: nothing is carried there.
fn main_work_tree(repo: &GitRepo) -> Result<Option<GitRepo>, String> {
    if repo.dir == repo.common {
        return Ok(None);
    }
    let bare = GitRepo::at(repo.common.clone(), repo.common.clone());
    if host_git_config(&bare, &["--type=bool", "--get", "core.bare"])?
        .is_some_and(|out| out.trim_ascii() == b"true")
    {
        return Ok(Some(bare));
    }
    let checkout = repo
        .common
        .parent()
        .filter(|_| repo.common.file_name() == Some(std::ffi::OsStr::new(".git")));
    Ok(checkout.map(|checkout| GitRepo::at(repo.common.clone(), checkout.to_path_buf())))
}

/// The work tree, canonical, of the linked worktree whose directory under `worktrees` is `dir`,
/// when git lists one ([`listed_work_tree`]) whose `.git` file names `dir` back; the refusal one
/// where the cage writes earns otherwise.
///
/// git lists the worktree at the path its `gitdir` names, and the host's git run there reads the
/// repository that work tree's `.git` file names, which is `dir` for every worktree git made. Where
/// the cage writes that `.git`, anything else there refuses the launch: a link on the way to it
/// ([`git_link_on_the_way`]), a directory, a file naming another repository or none, or one that
/// cannot be read, since the repository git reads there would not be the one sbx protects. A path
/// in it that meets a link the cage writes refuses wherever the `.git` is, as one that climbs out
/// of such a directory does ([`read_held_git_path`]). Where
/// the cage does not write it, or where there is no `.git`, git reads no work tree of this
/// repository there; where the cage writes the listing, the second adds `dir` and that path to
/// `absent`, since the work tree may have been moved ([`absent_trees`]).
fn linked_work_tree(
    reach: &Reach,
    dir: &Path,
    absent: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<Option<PathBuf>, String> {
    let read = match read_held_git_path(reach, &dir.join("gitdir"), GitPointer::WorkTree) {
        Ok(Some(Err(climbed))) => {
            return Err(git_climb_refusal(
                &climbed,
                "the work tree git lists for a worktree",
            ));
        }
        read => read.map(|named| named.and_then(Result::ok)),
    };
    let listed = match work_tree_listed(read) {
        Ok(Some(listed)) => listed,
        Ok(None) => return Ok(None),
        // git runs in a work tree whatever its listing says, so one hidden from the listing where
        // the cage writes would go unprotected.
        Err(e) if reach.writes(dir) => {
            return Err(visible(&git_unreadable("read", &dir.join("gitdir"), &e)));
        }
        Err(_) => return Ok(None),
    };
    let what = "the `.git` file of a worktree";
    if let Some(reason) = git_link_on_the_way(reach, &listed.join(".git"), what, GIT_LINK_INSTEAD) {
        return Err(reason);
    }
    let work_tree = crate::trust::canonicalize_existing_prefix(&listed);
    let dot_git = work_tree.join(".git");
    let (named, is_dir) = match std::fs::symlink_metadata(&dot_git) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if reach.writes(dir) {
                absent.push((dir.to_path_buf(), work_tree));
            }
            return Ok(None);
        }
        Err(e) => (Err(git_unreadable("look at", &dot_git, &e)), false),
        Ok(meta) if meta.is_file() => match held_gitfile_target(reach, &dot_git) {
            Ok(Some(Err(climbed))) => {
                return Err(git_climb_refusal(
                    &climbed,
                    "the repository a worktree's `.git` file names",
                ));
            }
            read => (
                read.map(|named| named.and_then(Result::ok))
                    .map_err(|e| git_unreadable("read", &dot_git, &e)),
                false,
            ),
        },
        Ok(meta) => (Ok(None), meta.is_dir()),
    };
    if let Ok(Some(named)) = &named
        && let Some(reason) = git_link_on_the_way(
            reach,
            named,
            "the repository a worktree's `.git` file names",
            &format!(
                "Write `gitdir: {}` to `{}`, the line git writes",
                dir.display(),
                dot_git.display()
            ),
        )
    {
        return Err(reason);
    }
    if let Ok(Some(named)) = &named
        && named.canonicalize().is_ok_and(|named| named == dir)
    {
        return Ok(Some(work_tree));
    }
    if !reach.holds(&dot_git) {
        return Ok(None);
    }
    // `git worktree prune` keeps an entry whose path exists, so a path reused for another
    // checkout is left to the user to unlist by hand.
    let reason = match named {
        Err(reason) => reason,
        Ok(_) if is_dir => format!(
            "`{}` is a directory, a repository of its own, where `{}` lists a worktree of this \
             repository: your git there reads that repository rather than the one sbx protects. \
             If `{}` is no longer that worktree, remove `{}`, the entry that lists it, then \
             launch again. {GIT_WRITABLE_HINT}",
            dot_git.display(),
            dir.join("gitdir").display(),
            work_tree.display(),
            dir.display()
        ),
        Ok(_) => format!(
            "`{}` does not name `{}`, whose `gitdir` lists `{}` as that worktree: your git there \
             would read another repository than the one sbx protects. If `{}` is still that \
             worktree, `git worktree repair {}` points its `.git` back; if it is not, remove \
             `{}`, the entry that lists it. Then launch again. {GIT_WRITABLE_HINT}",
            dot_git.display(),
            dir.display(),
            work_tree.display(),
            work_tree.display(),
            work_tree.display(),
            dir.display()
        ),
    };
    Err(visible(&reason))
}

/// The work tree git lists for the linked worktree whose directory is `dir`: the path its `gitdir`
/// names, less a final `.git`, or `None` when there is none ([`read_git_path`]); the error when a
/// `gitdir` is there and cannot be read, since git still runs in that work tree.
fn listed_work_tree(dir: &Path) -> io::Result<Option<PathBuf>> {
    work_tree_listed(read_git_path(&dir.join("gitdir"), GitPointer::WorkTree))
}

/// The work tree a linked worktree's `gitdir`, as `read` read it, lists ([`listed_work_tree`]).
fn work_tree_listed(read: io::Result<Option<PathBuf>>) -> io::Result<Option<PathBuf>> {
    let named = match read {
        Ok(Some(named)) => named,
        Ok(None) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if named.file_name() == Some(std::ffi::OsStr::new(".git")) {
        return Ok(named.parent().map(Path::to_path_buf));
    }
    Ok(Some(named))
}

/// What the end of a session looks for in the repository the project's git reads, where no mount
/// reaches: a file git reads as configuration that was not there at launch, where the cage writes,
/// and a work tree of the repository the launch did not carry.
///
/// Four can appear. A `commondir` in the repository's common directory (`.git/commondir` for a
/// `.git` directory) has the host's git read its configuration from the directory it names
/// ([`git_commondir_refusal`]), a `config.worktree` is read as configuration
/// while `extensions.worktreeConfig` is on ([`git_worktree_files`]), a repository in a gitlink's
/// directory of one of the work trees the launch carried is a submodule whose configuration a `git
/// status` there reads ([`submodule_carrier`]), and a linked worktree whose `.git` appeared where
/// the cage writes is one git lists and runs hooks in ([`other_work_trees`]); the cage writes the
/// index, so it can add the gitlink as well as the repository, and the repository's `worktrees`
/// directory, so it can add a worktree. A mount can only hold a path that exists, and a placeholder
/// would stop git, so the launch notes which of these exist, and once the cage has exited the
/// supervisor names each that appeared, and a link where the launch refuses one, for the user to
/// check before their own git reads them. It reads names and file types, the indexes
/// ([`gitlinks`]), the `.git` files that point at a submodule's repository and the `gitdir` files
/// that name a worktree, each within a bound, never following a link where the cage writes; an
/// index it could read at launch and cannot read after the session is named too, rather than
/// passed over. Every name it prints is escaped.
///
/// A stopped rebase's todo list is watched the same way, in the git directory of each work tree the
/// launch carried and of each submodule's repository: git rewrites it at each step, so it cannot be
/// held, and an `exec` line written in it during the session runs on the host at `git rebase
/// --continue` ([`rebase_exec_lines`]). The lines there at launch are noted ([`LinesSeen`]), and
/// the ones that were not are named, or the list alone when it held too many to compare. So is the
/// merge strategy of a stopped operation ([`stopped_strategies`]).
///
/// A project with no repository at its root at launch, a directory of a larger repository or one
/// not yet under version control, has no git file to hold, and the cage can make it one: a `.git`,
/// or a bare repository's `HEAD`, `objects` and `refs`, which a git command run there then reads in
/// place of the repository above it, if any, with the configuration and hooks the cage wrote. That
/// is watched too ([`RootWatch::Absent`]), and named once the cage has exited. So are the
/// repositories below the root the launch did not carry, one the cage planted in a subdirectory or
/// one already there that the index does not name, and one at the root itself
/// ([`RootWatch::Uncarried`]), by the files of theirs that changed or that are not the ones the
/// launch found there ([`NestedWatch`]).
///
/// A repository the launch carried is no exception: git reads `.git` only while it recognizes it,
/// and the cage writes its `HEAD`. With that broken, git reads the directory holding `.git` when it
/// has the shape of a git directory itself, the configuration and hooks the cage put there with it.
/// So that shape is named beside a `.git` too, at the root and below it, whether or not `.git` is
/// one git recognizes once the cage has exited.
///
/// It needs sbx alive when the cage exits, which is why a launch with a watch supervises the cage
/// rather than replacing itself with it. A supervisor killed along with its terminal says nothing,
/// and a detached session says it in its log; the next launch, which refuses a `commondir` in the
/// common directory and protects every `config.worktree` present and every worktree git lists,
/// covers all but what a submodule or a worktree added during the session already holds.
pub(crate) struct GitWatch {
    /// What is watched at the project's root.
    root: RootWatch,
    /// The repositories below the root the launch did not carry.
    nested: NestedWatch,
}

/// What a [`GitWatch`] looks at in the project's root.
enum RootWatch {
    /// The repository the launch carried.
    Repo(Box<RepoWatch>),
    /// A project whose root held no repository at launch, canonical.
    Absent(PathBuf),
    /// A root where git may read a repository the launch did not carry: one that is a git directory
    /// itself ([`git_directory`]), or whose `.git` leads to no repository sbx holds. Its files are
    /// compared as those of a repository below the root are ([`NestedWatch`]).
    Uncarried,
}

impl GitWatch {
    /// The watch for a launch in `project`, or `None` when there is nothing for it to look at: the
    /// launch does not protect the git carrier (`git_writable`), or refuses the project's
    /// repository. `binds` and `data` are what [`expand`] is given, so the
    /// watch looks at the repository the launch carried ([`project_repo`]) and follows a
    /// submodule's repository where the launch held one.
    pub(crate) fn start(
        project: &Path,
        git_writable: bool,
        binds: &[crate::config::Bind],
        data: Option<&Path>,
    ) -> Option<Self> {
        let _asking = GitAsking::open();
        let root = project.canonicalize().ok()?;
        let reach = Reach::of(&root, binds, data);
        let at_root = match project_repo(&reach, git_writable) {
            Ok(Some(repo)) => RootWatch::Repo(Box::new(RepoWatch::start(reach.clone(), repo))),
            Ok(None) if git_writable => return None,
            Ok(None) if repository_at(&root) => RootWatch::Uncarried,
            Ok(None) => RootWatch::Absent(root.clone()),
            Err(_) => return None,
        };
        let root_too = matches!(at_root, RootWatch::Uncarried);
        Some(GitWatch {
            root: at_root,
            nested: NestedWatch::start(root, reach, root_too),
        })
    }

    /// What appeared during the session, one message per finding, escaped for the terminal.
    pub(crate) fn findings(&self) -> Vec<String> {
        let _asking = GitAsking::open();
        let (mut out, covered) = match &self.root {
            RootWatch::Repo(watch) => watch.findings(),
            RootWatch::Absent(root) => (absent_findings(root), BTreeSet::new()),
            RootWatch::Uncarried => (Vec::new(), BTreeSet::new()),
        };
        out.extend(self.nested.findings(&covered, NESTED_AT_END));
        out
    }
}

/// What the end of a session finds at the root of a project that held no repository at launch
/// ([`RootWatch::Absent`]).
fn absent_findings(root: &Path) -> Vec<String> {
    let dot_git = root.join(".git");
    let found = if std::fs::symlink_metadata(&dot_git).is_ok() {
        format!("`{}`", dot_git.display())
    } else if repository_at(root) {
        format!(
            "a bare repository at `{}` (its `HEAD`, with the `objects` and `refs` git reads or a \
             `commondir`)",
            root.display()
        )
    } else {
        return Vec::new();
    };
    vec![visible(&format!(
        "{found} appeared during the session in a project that had no repository at launch, so \
         sbx protected none of git's files: a git command run in `{}` now reads that repository, \
         its configuration and its hooks as the cage wrote them, instead of the one above it, if \
         any. Check it, or remove it, before running git there",
        root.display()
    ))]
}

/// The files of a repository's git directory that name a program git runs, or where git finds
/// them, and that the end of a session compares against the launch below the project's root
/// ([`NestedWatch`]): the configuration, the files git reads beside it, the hooks directory, whose
/// entries are compared too, a stopped rebase's todo list, and the files that keep the merge
/// strategy of a stopped operation.
const NESTED_WATCHED: [&str; 7] = [
    "config",
    "config.worktree",
    "commondir",
    "hooks",
    REBASE_TODO,
    STOPPED_STRATEGIES[0],
    STOPPED_STRATEGIES[1],
];

/// How far a look below the project's root for repositories goes ([`NestedLook::find`]).
#[derive(Clone, Copy)]
struct NestedBound {
    /// How many directories it goes through.
    dirs: usize,
    /// How long it lasts.
    time: Duration,
    /// How much of that time goes to the directories tagged as a cache, once the others are done.
    caches: Duration,
}

/// The bound of the look at launch ([`NestedWatch`]). The cage waits for that look, so it is
/// shorter than the one at the end of a session, and shorter still for the caches; a repository
/// past it is judged by the times of its files alone.
const NESTED_AT_LAUNCH: NestedBound = NestedBound {
    dirs: 250_000,
    time: Duration::from_millis(500),
    caches: Duration::from_millis(100),
};

/// The bound of the look at the end of a session; past it the look stops and says so. A home
/// directory of some 250,000 directories can take longer with a cold cache. The caches have what
/// the rest of the project leaves of that time.
const NESTED_AT_END: NestedBound = NestedBound {
    dirs: 250_000,
    time: Duration::from_secs(3),
    caches: Duration::from_secs(3),
};

/// How many directories a look for repositories lists at once.
const NESTED_THREADS: usize = 4;

/// The line a `CACHEDIR.TAG` opens with, by the Cache Directory Tagging specification, which marks
/// the directory holding it as a cache: cargo writes it in `target/`, and pytest and ruff in
/// theirs.
const CACHEDIR_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// How many entries of a repository's hooks directory are compared; git runs a few dozen at most.
const NESTED_HOOKS_MAX: usize = 1024;

/// How many repositories below the root the end of a session names one by one; past it they are
/// counted.
const NESTED_SHOWN: usize = 16;

/// How many changed files of one repository a finding names.
const NESTED_FILES_SHOWN: usize = 4;

/// The watch of the repositories below the project's root that the launch did not carry
/// ([`GitWatch`]).
///
/// git run in a subdirectory reads the repository it finds there first: a `.git` of any kind, or
/// the `HEAD`, `objects` and `refs` of a bare one. One the cage made there, or one already there
/// that the index does not name (an ignored clone, an untracked one), is no submodule, and the
/// launch holds none of its files: holding them would take a few mounts per repository at every
/// launch, and a launch from a directory that holds many repositories would reach the mount
/// ceiling. So the end of a session looks instead: it walks the project, without following a link
/// or descending into a `.git`, and names each repository whose configuration, hooks, or the other
/// files git reads there to find a program ([`NESTED_WATCHED`]), changed during the session, a
/// planted one included, since planting writes them.
///
/// A bare repository is walked like any other directory: its shape is three names the cage can
/// give to a directory of the project, and git run further down reads the repository there. That
/// shape beside a `.git` is looked for as well, the root's and a submodule's included, which the
/// rest of this watch leaves to the one that holds them. A
/// directory that cannot be listed is counted, and the count said, when git can still run inside
/// it or when the cage may have closed it during the session: a repository in it is not found.
///
/// Changed means a ctime at or after the one a file created at launch in the project's root got:
/// the cage cannot write a file without moving its ctime forward, nor move it back, and the time
/// comes from the file system that holds the project, which on a network file system is the
/// server's rather than the host's ([`file_system_now`]).
///
/// A ctime says nothing of a repository moved as it is, by its `.git` or by a directory above it:
/// its files keep theirs. Nor does it of a directory that held all of a repository but its `HEAD`,
/// and is one once the cage adds it. So the launch looks below the root as well, before the cage
/// runs, and keeps the identity, device and inode, of each repository's git directory and of the
/// files compared in it ([`RepoFiles`]). A repository, or a file of one, that is not at the end the
/// one the launch found at that path is named whatever its ctime. The git directory is compared by
/// its identity alone, since every `git status` there rewrites its index and so moves its ctime.
/// The look at launch is shorter ([`NESTED_AT_LAUNCH`]), and a repository it did not reach is
/// judged by ctime alone, which the end of the session says.
///
/// A `.git` file is compared, and so is the repository it names where the cage writes it, or the
/// one a `.git` link leads to. What a repository's configuration names elsewhere, an included file
/// or a `core.hooksPath` outside its git directory, is not followed.
///
/// A directory tagged as a cache before the session, by a `CACHEDIR.TAG` whose ctime is older than
/// the launch, is looked through after all the others, and at launch for a part of the time only: a
/// Rust project's `target/` can hold most of its directories, 155,000 of them taking some ten
/// seconds with a cold cache, and must not keep a look from the sources. One the end of the session
/// did not finish is named, and the repositories in one the launch did not finish are judged by
/// ctime alone. A tag the cage writes during the session is not honored, nor is one it moves in
/// with the directory it tags, so it cannot put a directory off by tagging it.
struct NestedWatch {
    look: Arc<NestedLook>,
    /// What was there at launch.
    launch: Arc<NestedFound>,
}

/// Where the repositories of a [`NestedWatch`] are looked for, and since when.
struct NestedLook {
    root: PathBuf,
    reach: Reach,
    /// Whether the root is looked at as the directories below it are ([`RootWatch::Uncarried`]).
    root_too: bool,
    /// The ctime a file created at the project's root at launch got, as seconds and nanoseconds,
    /// less [`CLOCK_MARGIN`] when it came from the host's clock.
    since: (i64, i64),
}

/// The files git reads for a program in one repository below the root, as one look found them.
#[derive(Default)]
struct RepoFiles {
    /// Whether git reads a repository there: a git directory that lacks a `HEAD` is none, and is
    /// one as soon as the cage adds it.
    read: bool,
    /// The device and inode of its `.git`, of each git directory read there and of the files
    /// compared in it ([`NESTED_WATCHED`], the entries of the hooks directory).
    ids: BTreeMap<PathBuf, (u64, u64)>,
    /// Those that changed during the session, by their ctime, and a git directory closed then.
    changed: BTreeSet<PathBuf>,
    /// Whether a hooks directory held entries that were not compared: more than
    /// [`NESTED_HOOKS_MAX`], or all of them where it cannot be listed, which does not keep git from
    /// running a hook by its name.
    more: bool,
    /// The `commondir` files that were there and could not be read, so that the directory git
    /// reads the configuration and the hooks of was not looked at.
    unread: BTreeSet<PathBuf>,
}

impl RepoFiles {
    /// What is here and was not at launch, when the repository at this path was `before`: each file
    /// that is another one, less those below a directory that is itself another one.
    fn not_in(&self, before: Option<&RepoFiles>) -> Vec<&PathBuf> {
        let before = before.filter(|before| before.read || !self.read);
        let mut out: Vec<&PathBuf> = Vec::new();
        for (path, id) in &self.ids {
            if before.and_then(|before| before.ids.get(path)) != Some(id)
                && !out.last().is_some_and(|above| path.starts_with(above))
            {
                out.push(path);
            }
        }
        out
    }
}

/// What a look for the repositories below the root found ([`NestedLook::find`]).
#[derive(Default)]
struct NestedFound {
    /// Each repository, by the directory git is run in to read it.
    repos: BTreeMap<PathBuf, RepoFiles>,
    /// Each directory that has the shape of a git directory itself beside a `.git` of its own
    /// ([`NestedLook::bare_at`]).
    beside: BTreeMap<PathBuf, RepoFiles>,
    /// The directories tagged as a cache, with their device and inode.
    caches: BTreeMap<PathBuf, (u64, u64)>,
    /// The directories that were not looked through to the end, with their device and inode: those
    /// that could not be listed, and the caches the look had no time to finish.
    skipped: BTreeMap<PathBuf, (u64, u64)>,
    /// The directories that could not be listed and that may hold one.
    unlisted: Vec<PathBuf>,
    /// How many directories were looked through.
    walked: usize,
    /// Whether the look stopped at its bound before the last of them, those in a cache aside.
    stopped: bool,
}

impl NestedFound {
    /// Whether a repository at `dir` that is not in this look may have been there all the same: the
    /// look stopped before the last directory, or skipped one that is still at or above `dir`.
    fn may_have_missed(&self, dir: &Path) -> bool {
        self.stopped
            || dir.ancestors().any(|above| {
                self.skipped
                    .get(above)
                    .is_some_and(|id| identity(above) == Some(*id))
            })
    }

    /// Whether `dir` is, or lies in, a directory tagged as a cache.
    fn in_cache(&self, dir: &Path) -> bool {
        dir.ancestors().any(|above| self.caches.contains_key(above))
    }
}

/// A look under way, shared by the threads that carry it.
///
/// Its lock is taken through [`locked`], which recovers from a panic that poisoned it, though what
/// it guards shares the directories out rather than being kept for a reader. At worst a panic
/// leaves a look that stops short and says so, [`NestedWalk::listed`] letting go last of what holds
/// the look open. A lock that refused itself would panic the thread that waits for the look, which
/// is the launch, or the report at the end of the session.
struct NestedWalk {
    bound: NestedBound,
    ends: Instant,
    /// The directories still to list, those in a cache aside.
    dirs: Vec<PathBuf>,
    /// How many of them are being listed, each of which may add more.
    busy: usize,
    caches: Vec<NestedCache>,
    /// The directories still to list in a cache, with its place in `caches`, those of every cache
    /// nearest to its top first.
    cached: VecDeque<(PathBuf, usize)>,
    /// When the time of the caches ends, from the first of their directories on.
    caches_end: Option<Instant>,
    /// Set when the look is finished or stopped: what a thread still holds is dropped.
    over: bool,
    found: NestedFound,
}

/// A directory tagged as a cache, as a look goes through it.
struct NestedCache {
    dir: PathBuf,
    id: (u64, u64),
    /// How many of its directories are still to list, or being listed.
    left: usize,
}

/// What a thread of a look does next.
enum NestedStep {
    /// List this directory, which is in the cache at this place in [`NestedWalk::caches`].
    List(PathBuf, Option<usize>),
    /// Wait for what the other threads find.
    Wait,
    /// Nothing is left, or the bound is met.
    Over,
}

impl NestedWalk {
    /// A look that starts at `root`.
    fn at(root: &Path, bound: NestedBound) -> Self {
        NestedWalk {
            bound,
            ends: Instant::now() + bound.time,
            dirs: vec![root.to_path_buf()],
            busy: 0,
            caches: Vec::new(),
            cached: VecDeque::new(),
            caches_end: None,
            over: false,
            found: NestedFound::default(),
        }
    }

    /// When the look stops at the latest: at the end of the time of the caches, once it is at them.
    fn deadline(&self) -> Instant {
        self.caches_end.unwrap_or(self.ends)
    }

    /// The next directory to list: those in a cache come once all the others are done.
    fn next(&mut self) -> NestedStep {
        let others = !self.dirs.is_empty() || self.busy > 0;
        let none_ready = if others {
            self.dirs.is_empty()
        } else {
            self.cached.is_empty()
        };
        if none_ready {
            if others || self.caches.iter().any(|cache| cache.left > 0) {
                return NestedStep::Wait;
            }
            self.over = true;
            return NestedStep::Over;
        }
        let now = Instant::now();
        if !others && self.caches_end.is_none() {
            self.caches_end = Some(self.ends.min(now + self.bound.caches));
        }
        if self.found.walked >= self.bound.dirs || now >= self.deadline() {
            self.stop();
            return NestedStep::Over;
        }
        self.found.walked += 1;
        if let Some(dir) = self.dirs.pop() {
            self.busy += 1;
            return NestedStep::List(dir, None);
        }
        match self.cached.pop_front() {
            Some((dir, cache)) => NestedStep::List(dir, Some(cache)),
            None => NestedStep::Wait,
        }
    }

    /// Take in what listing `dir` gave.
    ///
    /// The count that holds the look open for `dir` goes down last: until then, the look is one
    /// that has not finished, and stopping it says so.
    fn listed(&mut self, dir: PathBuf, cache: Option<usize>, listed: NestedDir) {
        if let Some(id) = listed.cache {
            self.found.caches.insert(dir.clone(), id);
            self.caches.push(NestedCache {
                dir: dir.clone(),
                id,
                left: 1,
            });
            self.cached.push_back((dir.clone(), self.caches.len() - 1));
        }
        if let Some(id) = listed.skipped {
            self.found.skipped.insert(dir.clone(), id);
        }
        if let Some(beside) = listed.beside {
            self.found.beside.insert(dir.clone(), beside);
        }
        if let Some(repo) = listed.repo {
            self.found.repos.insert(dir, repo);
        } else if listed.unlisted {
            self.found.unlisted.push(dir);
        }
        match cache {
            Some(at) => {
                self.caches[at].left += listed.below.len();
                self.cached
                    .extend(listed.below.into_iter().map(|below| (below, at)));
                self.caches[at].left -= 1;
            }
            None => {
                self.dirs.extend(listed.below);
                self.busy -= 1;
            }
        }
    }

    /// Stop here: what is left outside the caches makes the look a stopped one, and each cache with
    /// a directory left is one it did not finish.
    fn stop(&mut self) {
        self.over = true;
        self.found.stopped = !self.dirs.is_empty() || self.busy > 0;
        for cache in self.caches.drain(..).filter(|cache| cache.left > 0) {
            self.found.skipped.insert(cache.dir, cache.id);
        }
    }
}

/// What listing one directory gave.
#[derive(Default)]
struct NestedDir {
    repo: Option<RepoFiles>,
    /// What the directory holds beside its `.git` when it has the shape of a git directory too.
    beside: Option<RepoFiles>,
    /// The device and inode of a directory tagged as a cache, which is listed after the others.
    cache: Option<(u64, u64)>,
    /// The device and inode of a directory that could not be listed.
    skipped: Option<(u64, u64)>,
    unlisted: bool,
    below: Vec<PathBuf>,
}

/// How far the host's clock is set back when it stands in for the file system's ([`file_system_now`]),
/// to cover a clock that runs a little ahead of the file system's.
const CLOCK_MARGIN: i64 = 2;

impl NestedLook {
    /// Whether what `meta` describes changed at or after the launch, or appeared then.
    fn since_launch(&self, meta: &std::fs::Metadata) -> bool {
        (meta.ctime(), meta.ctime_nsec()) >= self.since
    }

    /// [`NestedLook::since_launch`] for the file at `path`, `false` when there is none.
    fn changed(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|meta| self.since_launch(&meta))
    }

    /// Whether `dir`, which cannot be entered, may have been closed by the cage during the session:
    /// it changed then, and belongs to the user the cage runs as, the only one whose directories
    /// it can close. What was put in it is read again once the user opens it.
    fn closed_since(&self, dir: &Path) -> bool {
        // SAFETY: `geteuid` takes no argument and cannot fail.
        let user = unsafe { libc::geteuid() };
        !enterable(dir)
            && self.changed(dir)
            && std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.uid() == user)
    }

    /// The device and inode of `dir` when it is tagged as a cache by a `CACHEDIR.TAG` that was
    /// there before the session, and, for a look after `launch`, when the launch found it tagged at
    /// that path or stopped before the last directory: a tag keeps its ctime when the directory
    /// holding it is moved, so one taken out of another tagged directory is not put off.
    fn tagged_cache(&self, dir: &Path, launch: Option<&NestedFound>) -> Option<(u64, u64)> {
        let tag = dir.join("CACHEDIR.TAG");
        let tagged = !self.changed(&tag)
            && super::inspect::read_cage_file(&tag, 1024)
                .ok()
                .flatten()
                .is_some_and(|tag| tag.starts_with(CACHEDIR_SIGNATURE));
        let id = tagged.then(|| identity(dir)).flatten()?;
        launch
            .is_none_or(|launch| launch.stopped || launch.caches.get(dir) == Some(&id))
            .then_some(id)
    }

    /// The directory the `commondir` in `git_dir` names, where git reads that repository's
    /// configuration and hooks, when it is another directory where the cage writes; `None` when
    /// it is not, or the file cannot be read, which `out` then says.
    fn common_dir_of(&self, git_dir: &Path, out: &mut RepoFiles) -> Option<PathBuf> {
        let file = git_dir.join("commondir");
        let named = match read_git_path(&file, GitPointer::CommonDir) {
            Ok(named) => named?,
            Err(_) => {
                // One in a directory closed altogether is not known to be there.
                if std::fs::symlink_metadata(&file).is_ok() {
                    out.unread.insert(file);
                }
                return None;
            }
        };
        let common = crate::trust::canonicalize_existing_prefix(&git_dir.join(named));
        (common != git_dir && self.reach.holds(&common) && common.is_dir()).then_some(common)
    }

    /// Add the file at `path`, if there is one, to what git reads in a repository.
    fn note(&self, path: PathBuf, out: &mut RepoFiles) {
        asked_again(&path);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return;
        };
        out.ids.insert(path.clone(), (meta.dev(), meta.ino()));
        if self.since_launch(&meta) {
            out.changed.insert(path);
        }
    }

    /// Add the git directory `git_dir` to what git reads in a repository: the directory, compared
    /// by its ctime only where it was closed during the session, and what is compared in it.
    fn note_git_dir(&self, git_dir: &Path, out: &mut RepoFiles) {
        if let Some(id) = identity(git_dir) {
            out.ids.insert(git_dir.to_path_buf(), id);
        }
        if self.closed_since(git_dir) {
            out.changed.insert(git_dir.to_path_buf());
        }
        for name in NESTED_WATCHED {
            self.note(git_dir.join(name), out);
        }
        let hooks = git_dir.join("hooks");
        let Ok(entries) = std::fs::read_dir(&hooks) else {
            out.more |= enterable(&hooks);
            return;
        };
        for (read, entry) in entries.enumerate() {
            if read == NESTED_HOOKS_MAX {
                out.more = true;
                return;
            }
            if let Ok(entry) = entry {
                self.note(entry.path(), out);
            }
        }
    }

    /// Add the directory the `commondir` of the git directory `git_dir` names, less one in the
    /// project that has the shape of a repository, which the walk names at its own path.
    fn note_common_dir(&self, git_dir: &Path, out: &mut RepoFiles) {
        let Some(common) = self.common_dir_of(git_dir, out) else {
            return;
        };
        if !(self.reach.in_project(&common) && git_dir_at(&common)) {
            self.note_git_dir(&common, out);
        }
    }

    /// What git reads for a program when it is run in `dir`, whose entries `named` gives by name,
    /// or `None` when `dir` holds no repository: a `.git` directory's own files, those of the
    /// repository a `.git` file or link leads to where the cage writes it, or a bare repository's.
    /// git refuses to run where the `.git` file is empty, as uv leaves one in its cache, and one
    /// that is filled changes.
    fn repo_at(
        &self,
        dir: &Path,
        named: impl Fn(&str) -> Option<std::fs::FileType>,
    ) -> Option<RepoFiles> {
        if let Some(kind) = named(".git") {
            let mut out = RepoFiles {
                read: true,
                ..RepoFiles::default()
            };
            let dot_git = dir.join(".git");
            if kind.is_file() && std::fs::symlink_metadata(&dot_git).is_ok_and(|m| m.len() == 0) {
                return None;
            }
            if kind.is_dir() {
                out.read = git_dir_at(&dot_git);
                self.note_git_dir(&dot_git, &mut out);
                self.note_common_dir(&dot_git, &mut out);
                return Some(out);
            }
            let target = if kind.is_file() {
                gitfile_target(&dot_git).ok().flatten()
            } else {
                kind.is_symlink().then(|| dot_git.clone())
            };
            self.note(dot_git, &mut out);
            if let Some(target) = target {
                let target = crate::trust::canonicalize_existing_prefix(&target);
                if self.reach.holds(&target) && target.is_dir() {
                    out.read = git_dir_at(&target);
                    self.note_git_dir(&target, &mut out);
                    self.note_common_dir(&target, &mut out);
                }
            }
            return Some(out);
        }
        self.bare_at(dir, named)
    }

    /// What git reads for a program in `dir` itself, whose entries `named` gives by name, when it
    /// has the shape of a git directory ([`repository_shape`]), or `None`.
    ///
    /// Without a `.git` in `dir` that is the repository git reads there. Beside a `.git` directory
    /// it is the one git falls back to when it does not recognize that directory, whose `HEAD` the
    /// cage writes: the files the launch holds in `.git` are then no longer the ones git reads.
    fn bare_at(
        &self,
        dir: &Path,
        named: impl Fn(&str) -> Option<std::fs::FileType>,
    ) -> Option<RepoFiles> {
        if !repository_shape(|name| named(name).is_some()) {
            return None;
        }
        let mut out = RepoFiles {
            read: true,
            ..RepoFiles::default()
        };
        self.note_git_dir(dir, &mut out);
        match named("commondir").and_then(|_| self.common_dir_of(dir, &mut out)) {
            // The directory git makes for a linked worktree of the bare repository above, with the
            // `commondir` it writes there: the walk looks at the worktree as a directory of its
            // own. Above the root there is no walk.
            Some(common) if dir != self.root && linked_to_bare(dir, &common) => {
                let commondir = dir.join("commondir");
                out.ids.remove(dir);
                out.ids.remove(&commondir);
                out.changed.remove(&commondir);
            }
            Some(common) => self.note_git_dir(&common, &mut out),
            None => {}
        }
        Some(out)
    }

    /// List `dir`, for the look at launch or for one after `launch`: the repository it holds, the
    /// one it has the shape of beside its `.git`, at the root as below it, and the directories below
    /// it still to look through. One tagged as a cache is only said to be,
    /// unless it is the root or is listed as part of a cache, `in_cache`.
    fn look_in(&self, dir: &Path, in_cache: bool, launch: Option<&NestedFound>) -> NestedDir {
        let Ok(listing) = std::fs::read_dir(dir) else {
            return NestedDir {
                skipped: identity(dir),
                unlisted: enterable(dir) || self.closed_since(dir),
                ..NestedDir::default()
            };
        };
        let entries: Vec<(std::ffi::OsString, std::fs::FileType)> = listing
            .filter_map(|entry| {
                let entry = entry.ok()?;
                Some((entry.file_name(), entry.file_type().ok()?))
            })
            .collect();
        let named = |name: &str| entries.iter().find(|(n, _)| n == name).map(|(_, t)| *t);
        let cache = named("CACHEDIR.TAG")
            .filter(|tag| tag.is_file() && !in_cache && dir != self.root)
            .and_then(|_| self.tagged_cache(dir, launch));
        if cache.is_some() {
            return NestedDir {
                cache,
                ..NestedDir::default()
            };
        }
        NestedDir {
            repo: (self.root_too || dir != self.root)
                .then(|| self.repo_at(dir, named))
                .flatten(),
            beside: named(".git").and_then(|_| self.bare_at(dir, named)),
            below: entries
                .iter()
                .filter(|(name, kind)| kind.is_dir() && name != ".git")
                .map(|(name, _)| dir.join(name))
                .collect(),
            ..NestedDir::default()
        }
    }

    /// The repositories below the root, and at the root where it is looked at too, at launch or
    /// after what `launch` found, as far as `bound`.
    ///
    /// [`NESTED_THREADS`] threads list the directories, and this one only waits: a directory on a
    /// file system that no longer answers holds the thread that lists it, not the launch.
    fn find(
        self: &Arc<Self>,
        launch: Option<&Arc<NestedFound>>,
        bound: NestedBound,
    ) -> NestedFound {
        let walk = NestedWalk::at(&self.root, bound);
        let walk = Arc::new((Mutex::new(walk), Condvar::new()));
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let started = (0..threads.min(NESTED_THREADS))
            .filter(|_| {
                let (look, walk) = (Arc::clone(self), Arc::clone(&walk));
                let launch = launch.cloned();
                std::thread::Builder::new()
                    .name("sbx-git-watch".to_string())
                    .spawn(move || look.list(&walk, launch.as_deref()))
                    .is_ok()
            })
            .count();
        if started == 0 {
            self.list(&walk, launch.map(Arc::as_ref));
        }
        let (state, wake) = &*walk;
        let mut state = locked(state);
        while !state.over {
            let left = state.deadline().saturating_duration_since(Instant::now());
            if left.is_zero() {
                state.stop();
                break;
            }
            state = wake
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        wake.notify_all();
        std::mem::take(&mut state.found)
    }

    /// List the directories of `walk` one after another, until none is left or its bound is met.
    fn list(&self, walk: &(Mutex<NestedWalk>, Condvar), launch: Option<&NestedFound>) {
        let (state, wake) = walk;
        let mut state = locked(state);
        while !state.over {
            let deadline = state.deadline();
            let step = state.next();
            if state.deadline() != deadline {
                // The thread that waits for the look has a nearer end to wait for.
                wake.notify_all();
            }
            let (dir, cache) = match step {
                NestedStep::List(dir, cache) => (dir, cache),
                NestedStep::Wait => {
                    state = wake.wait(state).unwrap_or_else(PoisonError::into_inner);
                    continue;
                }
                NestedStep::Over => break,
            };
            drop(state);
            let listed = self.look_in(&dir, cache.is_some(), launch);
            state = locked(&walk.0);
            if state.over {
                return;
            }
            state.listed(dir, cache, listed);
            wake.notify_all();
        }
        wake.notify_all();
    }
}

impl NestedWatch {
    fn start(root: PathBuf, reach: Reach, root_too: bool) -> Self {
        Self::start_within(root, reach, root_too, NESTED_AT_LAUNCH)
    }

    /// [`NestedWatch::start`], looking as far as `bound`.
    fn start_within(root: PathBuf, reach: Reach, root_too: bool, bound: NestedBound) -> Self {
        let since = file_system_now(&root);
        let look = Arc::new(NestedLook {
            root,
            reach,
            root_too,
            since,
        });
        let launch = Arc::new(look.find(None, bound));
        NestedWatch { look, launch }
    }

    /// One finding for each repository below the root, and at the root where it is looked at too,
    /// other than those `covered`, that is not the one the launch found there or whose files
    /// changed during the session, looking as far as `bound`.
    fn findings(&self, covered: &BTreeSet<PathBuf>, bound: NestedBound) -> Vec<String> {
        let mut now = self.look.find(Some(&self.launch), bound);
        let root = self.look.root.display();
        let mut unknown: Vec<&PathBuf> = Vec::new();
        let mut found: Vec<String> = Vec::new();
        // Those in a cache last, so that they cannot take the place of one among the sources.
        let (cached, others): (Vec<_>, Vec<_>) = now
            .beside
            .iter()
            .map(|(dir, files)| (dir, files, true))
            .chain(now.repos.iter().map(|(dir, files)| (dir, files, false)))
            .partition(|(dir, ..)| now.in_cache(dir));
        for (dir, files, beside) in others.into_iter().chain(cached) {
            // A mount held the files of a covered `.git`, and nothing beside it.
            if !beside && covered.contains(&dir.join(".git")) {
                continue;
            }
            let before = if beside {
                // Without a `.git` at launch, that shape was the repository there.
                self.launch.beside.get(dir).or_else(|| {
                    let bare = |files: &&RepoFiles| files.ids.contains_key(dir);
                    self.launch.repos.get(dir).filter(bare)
                })
            } else {
                self.launch.repos.get(dir)
            };
            // The root is the first directory a look lists.
            let reached = before.is_some()
                || (beside && *dir == self.look.root)
                || !self.launch.may_have_missed(dir);
            let mut came = if reached {
                files.not_in(before)
            } else {
                Vec::new()
            };
            came.retain(|path| !files.changed.contains(*path));
            let unread = files.more || !files.unread.is_empty();
            if came.is_empty() && files.changed.is_empty() && !unread {
                if !reached {
                    unknown.push(dir);
                }
                continue;
            }
            // What is another one first, then what is below it, so the few shown name each place.
            let below = |path: &Path| {
                came.iter()
                    .any(|above| path != above.as_path() && path.starts_with(above))
            };
            let mut named: Vec<&PathBuf> = came.iter().copied().chain(&files.changed).collect();
            named.sort_by_key(|path| (below(path), *path));
            let mut shown: Vec<String> = named
                .iter()
                .take(NESTED_FILES_SHOWN)
                .map(|path| format!("`{}`", path.display()))
                .collect();
            if named.len() > NESTED_FILES_SHOWN {
                shown.push(format!("{} more", named.len() - NESTED_FILES_SHOWN));
            }
            if files.more {
                shown.push("a hooks directory sbx cannot compare in full".to_string());
            }
            for file in &files.unread {
                shown.push(format!("`{}`, which sbx cannot read", file.display()));
            }
            let shown = shown.join(", ");
            if beside {
                found.push(beside_finding(dir, &shown));
                continue;
            }
            let dir = dir.display();
            found.push(if came.is_empty() {
                format!(
                    "`{dir}` holds a repository whose files git reads for a program changed during \
                     the session, where no mount held them ({shown}): a git command run in `{dir}` \
                     reads them. Check them, or remove the repository if you did not make it, \
                     before running git there"
                )
            } else {
                format!(
                    "`{dir}` holds a repository, or a part of one, that was made or moved there \
                     during the session, where no mount held it ({shown}): a git command run in \
                     `{dir}` runs the programs it names. Check it, or remove the repository if \
                     you did not make it, before running git there"
                )
            });
        }
        let more = found.len().saturating_sub(NESTED_SHOWN);
        found.truncate(NESTED_SHOWN);
        let mut out = found;
        if more > 0 {
            out.push(format!(
                "{more} more repositories below `{root}` changed or appeared during the session \
                 the same way: check them before running git in a subdirectory"
            ));
        }
        let others = |more: usize| match more {
            0 => String::new(),
            more => format!(" and {more} more below `{root}`"),
        };
        if let Some(first) = unknown.first() {
            out.push(format!(
                "`{}`{}, holding a repository, was not looked at when the session began: a launch \
                 stops looking after {} directories or {} ms, {} ms for the directories tagged as \
                 a cache, and cannot list a closed directory. One moved there as it was during the \
                 session is not told from one that was there: check it before running git there",
                first.display(),
                others(unknown.len() - 1),
                NESTED_AT_LAUNCH.dirs,
                NESTED_AT_LAUNCH.time.as_millis(),
                NESTED_AT_LAUNCH.caches.as_millis()
            ));
        }
        let unfinished: Vec<&PathBuf> = now
            .caches
            .keys()
            .filter(|dir| !now.stopped && now.skipped.contains_key(*dir))
            .collect();
        if let Some(first) = unfinished.first() {
            out.push(format!(
                "`{}`{}, tagged as a cache, was not looked through to the end: the look, \
                 which comes to such directories last, stops after {} directories or {} seconds. \
                 A repository the cage planted or changed there may not be named: check before \
                 running git there",
                first.display(),
                others(unfinished.len() - 1),
                bound.dirs,
                bound.time.as_secs()
            ));
        }
        now.unlisted.sort();
        if let Some(first) = now.unlisted.first() {
            out.push(format!(
                "`{}`{} cannot be listed, and the cage could write inside: a repository it \
                 planted or changed there is not named. Make it readable (`chmod u+rx`) and check \
                 what it holds before running git there",
                first.display(),
                others(now.unlisted.len() - 1)
            ));
        }
        if now.stopped {
            out.push(format!(
                "the look for repositories below `{root}` stopped after {} directories, at its \
                 bound of {} directories or {} seconds, so a repository the cage planted or \
                 changed further down is not named: check before running git in a subdirectory",
                now.walked,
                bound.dirs,
                bound.time.as_secs()
            ));
        }
        out.iter().map(|m| visible(m)).collect()
    }
}

/// The finding for a directory that has the shape of a git directory beside its `.git`, which the
/// cage made or changed during the session; `shown` lists the files of it.
fn beside_finding(dir: &Path, shown: &str) -> String {
    let dir = dir.display();
    format!(
        "`{dir}` holds, beside its `.git`, what git takes for a repository (a `HEAD`, with \
         `objects` and `refs` or a `commondir`), made or changed during the session, where no \
         mount held it ({shown}): your git reads it in place of `.git` whenever it does not \
         recognize `.git`, whose `HEAD` the cage writes, and a git command run in `{dir}` then \
         runs the programs it names. Remove what you did not put there, and check `.git/HEAD`, \
         before running git there"
    )
}

/// The device and inode of the file at `path`, a link itself, or `None` when there is none.
fn identity(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Whether a path below `dir` can be reached by its name, which takes the permission to search the
/// directory and not the one to list it.
fn enterable(dir: &Path) -> bool {
    std::fs::metadata(dir.join(".")).is_ok()
}

/// Whether `dir`, whose `commondir` names `common`, is the directory git keeps for a linked
/// worktree of the bare repository `common`: `<common>/worktrees/<name>`.
fn linked_to_bare(dir: &Path, common: &Path) -> bool {
    dir.parent() == Some(&common.join("worktrees"))
        && std::fs::symlink_metadata(common.join(".git")).is_err()
        && git_dir_at(common)
}

/// The time of the file system that holds `dir`, as seconds and nanoseconds: the ctime a file
/// created there now gets, which a file changed later there can only pass, whatever the host's
/// clock says. The file is made with `O_TMPFILE`, which gives it no name, or where the file system
/// does not offer that (a network one) under a name removed at once. The host's clock, set back by
/// [`CLOCK_MARGIN`], answers when neither can be made.
fn file_system_now(dir: &Path) -> (i64, i64) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let ctime = |file: &std::fs::File| {
        file.metadata()
            .ok()
            .map(|meta| (meta.ctime(), meta.ctime_nsec()))
    };
    let unnamed = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        .open(dir);
    if let Some(now) = unnamed.as_ref().ok().and_then(ctime) {
        return now;
    }
    let named = dir.join(format!(".sbx-clock-{}", std::process::id()));
    if let Ok(file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&named)
    {
        let now = ctime(&file);
        let _ = std::fs::remove_file(&named);
        if let Some(now) = now {
            return now;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    (
        secs.saturating_sub(CLOCK_MARGIN),
        i64::from(now.subsec_nanos()),
    )
}

/// Whether git finds a repository at `root` itself: a `.git` of any kind, or the top of a bare
/// repository ([`repository_shape`]), which git reads as one before looking in the directory above.
fn repository_at(root: &Path) -> bool {
    std::fs::symlink_metadata(root.join(".git")).is_ok() || git_dir_at(root)
}

/// Whether `dir` is itself a git directory to git ([`repository_shape`]).
fn git_dir_at(dir: &Path) -> bool {
    repository_shape(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
}

/// Whether a directory in which `there` names the entries present is a git directory to git: a
/// `HEAD`, with the `objects` and `refs` git reads beside it, or a `commondir` naming the
/// directory it reads them from, as a linked worktree's does. The one definition of the shape, for
/// the root ([`repository_at`]) and the walk below it ([`NestedWatch`]) alike: one that asked for
/// `objects` and `refs` alone missed a repository made of a `HEAD` and a `commondir`, whose
/// configuration, and the pager it sets, live wherever the `commondir` points.
fn repository_shape(there: impl Fn(&str) -> bool) -> bool {
    there("HEAD") && ((there("objects") && there("refs")) || there("commondir"))
}

/// The most lines of one list that are kept each for itself ([`LinesSeen`]). A list has as many
/// repeated lines as commits, and a handful that differ. A repository has two lists that can be
/// this long, and a launch carries at most [`MASK_MAX`] worktrees and as many submodules: some 8
/// MiB of hashes when all of them are.
const LINES_SEEN_MAX: usize = 1_000;

/// What the files of the stopped operations named at launch for git to run ([`rebase_exec_lines`],
/// [`stopped_strategies`]), to tell what the session added.
///
/// A line is kept as a hash. A few MiB of short lines take many times their size once each is held
/// for itself, for each repository and for as long as the session runs, in the memory of the
/// supervisor, which no limit of the cage covers. The hash is keyed afresh by each launch, so the
/// cage cannot choose a line that passes for one that was there.
#[derive(Default)]
struct LinesSeen {
    keys: std::hash::RandomState,
    /// By the file that holds them.
    lists: BTreeMap<PathBuf, ListSeen>,
}

/// The lines of one file at launch.
enum ListSeen {
    /// A hash for each, in order.
    Each(Box<[u64]>),
    /// One for all of them, past [`LINES_SEEN_MAX`]: it says that they changed, and not how.
    All(u64),
}

impl LinesSeen {
    /// The hash of a line, or of a whole list, under the keys of this launch.
    fn hash(&self, of: impl std::hash::Hash) -> u64 {
        std::hash::BuildHasher::hash_one(&self.keys, of)
    }

    /// Keep that `file` holds `lines`.
    fn hold(&mut self, file: PathBuf, lines: &BTreeSet<Vec<u8>>) {
        let seen = if lines.len() > LINES_SEEN_MAX {
            ListSeen::All(self.hash(lines))
        } else {
            let mut each: Box<[u64]> = lines.iter().map(|line| self.hash(line)).collect();
            each.sort_unstable();
            ListSeen::Each(each)
        };
        self.lists.insert(file, seen);
    }

    /// Those of `lines`, which `file` holds now, that it did not hold, or `None` when they are not
    /// the ones it held and which came since is not known.
    fn added<'a>(&self, file: &Path, lines: &'a BTreeSet<Vec<u8>>) -> Option<Vec<&'a Vec<u8>>> {
        match self.lists.get(file) {
            None => Some(lines.iter().collect()),
            Some(ListSeen::Each(each)) => {
                let new = |line: &&Vec<u8>| each.binary_search(&self.hash(line)).is_err();
                Some(lines.iter().filter(new).collect())
            }
            Some(ListSeen::All(all)) => {
                (lines.is_empty() || self.hash(lines) == *all).then(Vec::new)
            }
        }
    }
}

/// The watch of the repository the launch carried ([`RootWatch::Repo`]).
pub(crate) struct RepoWatch {
    reach: Reach,
    repo: GitRepo,
    /// The repository's work trees the launch carried, `repo`'s own first.
    trees: Vec<GitRepo>,
    configs: BTreeSet<PathBuf>,
    submodules: GitlinkScan,
    /// The `exec` lines of each stopped rebase's todo list at launch, and the merge strategies that
    /// are none of git's named for a stopped operation.
    seen: LinesSeen,
    /// The work trees outside the project that had the shape of a git directory beside their
    /// `.git` at launch ([`RepoWatch::beside`]).
    beside: BTreeSet<PathBuf>,
}

impl RepoWatch {
    /// What the launch finds in `repo`, the repository it carried, to compare against at the end.
    fn start(reach: Reach, repo: GitRepo) -> Self {
        let found = worktree_dirs(&reach, &repo.common);
        // What it warns about and refuses was said by the launch.
        let (mut masks, mut said) = (Vec::new(), Vec::new());
        let others = other_work_trees(&reach, &repo, &found, &mut masks, &mut said, &mut None);
        let trees: Vec<GitRepo> = std::iter::once(repo.clone()).chain(others).collect();
        let configs = WorktreeScan::of(&reach, &repo.common).configs;
        let submodules = GitlinkScan::of(&reach, &trees);
        let mut seen = LinesSeen::default();
        for dir in Self::git_dirs(&trees, &submodules) {
            if let Ok(Some(lines)) = rebase_exec_lines(&reach, dir) {
                seen.hold(dir.join(REBASE_TODO), &lines);
            }
            for (file, named) in stopped_strategies(&reach, dir) {
                if let Ok(named) = named {
                    seen.hold(file, &named);
                }
            }
        }
        let beside = Self::beside(&reach, &trees);
        RepoWatch {
            reach,
            repo,
            trees,
            configs,
            submodules,
            seen,
            beside,
        }
    }

    /// The work trees of `trees` in a read-write bind outside the project, where the walk of the
    /// repositories below the root does not go ([`NestedWatch`]), that have the shape of a git
    /// directory beside a `.git` directory: git reads that one when it does not recognize `.git`.
    fn beside(reach: &Reach, trees: &[GitRepo]) -> BTreeSet<PathBuf> {
        trees
            .iter()
            .map(|tree| &tree.work_tree)
            .filter(|dir| !reach.in_project(dir) && reach.writes(&dir.join("HEAD")))
            .filter(|dir| dir.join(".git").is_dir() && git_dir_at(dir))
            .cloned()
            .collect()
    }

    /// The git directories of the work trees the launch carried and of the submodules' repositories
    /// `scan` found.
    fn git_dirs<'a>(
        trees: &'a [GitRepo],
        scan: &'a GitlinkScan,
    ) -> impl Iterator<Item = &'a PathBuf> {
        trees.iter().map(|tree| &tree.dir).chain(&scan.git_dirs)
    }

    /// One finding for each stopped rebase whose todo list holds `exec` lines it did not hold at
    /// launch ([`rebase_exec_lines`]), or that cannot be read after the session, in the work trees
    /// the launch carried and in the submodules' repositories `now` found.
    fn rebase_findings(&self, now: &GitlinkScan) -> Vec<String> {
        let mut out = Vec::new();
        for dir in Self::git_dirs(&self.trees, now) {
            let todo = dir.join(REBASE_TODO);
            let lines = match rebase_exec_lines(&self.reach, dir) {
                Ok(Some(lines)) => lines,
                Ok(None) => continue,
                Err(e) => {
                    out.push(format!(
                        "`{}` cannot be read after the session ({e}): it lists the commands of a \
                         stopped rebase, `exec` lines among them, that `git rebase --continue` \
                         runs on your host. Check it before you continue that rebase outside the \
                         cage",
                        todo.display()
                    ));
                    continue;
                }
            };
            let Some(added) = self.seen.added(&todo, &lines) else {
                out.push(format!(
                    "`{}` changed during the session, and held at launch more than \
                     {LINES_SEEN_MAX} different `exec` lines, more than sbx compares: `git rebase \
                     --continue` runs them on your host. Check them (`git rebase --edit-todo`) \
                     before you continue that rebase outside the cage",
                    todo.display()
                ));
                continue;
            };
            let Some(first) = added.first() else {
                continue;
            };
            let first = shown_line(first);
            out.push(format!(
                "`{}` holds {} `exec` line{} written during the session, which `git rebase \
                 --continue` runs on your host, the first `{first}`: check them (`git rebase \
                 --edit-todo`) before you continue that rebase outside the cage",
                todo.display(),
                added.len(),
                if added.len() == 1 { "" } else { "s" }
            ));
        }
        out
    }

    /// One finding for each file of a stopped operation that names a merge strategy none of git's
    /// it did not name at launch ([`stopped_strategies`]), or that cannot be read after the
    /// session, in the same repositories.
    fn strategy_findings(&self, now: &GitlinkScan) -> Vec<String> {
        let mut out = Vec::new();
        for (file, named) in
            Self::git_dirs(&self.trees, now).flat_map(|dir| stopped_strategies(&self.reach, dir))
        {
            let named = match named {
                Ok(named) => named,
                Err(e) => {
                    out.push(format!(
                        "`{}` cannot be read after the session ({e}): it names the merge strategy \
                         of a stopped rebase or cherry-pick, which `--continue` runs on \
                         your host as a program when it is not git's. Check it before you continue \
                         that operation outside the cage",
                        file.display()
                    ));
                    continue;
                }
            };
            let Some(added) = self.seen.added(&file, &named) else {
                out.push(format!(
                    "`{}` changed during the session, and named at launch more than \
                     {LINES_SEEN_MAX} merge strategies that are not git's, more than sbx compares: \
                     the `--continue` of a stopped rebase or cherry-pick runs such a strategy on \
                     your host as a program. Check the file before you continue that operation \
                     outside the cage",
                    file.display()
                ));
                continue;
            };
            let Some(first) = added.first() else {
                continue;
            };
            out.push(format!(
                "`{}` names `{}`, a merge strategy that is not git's, written during the session \
                 for a stopped rebase or cherry-pick: `--continue` runs it on your host as \
                 the program `git-merge-<strategy>`. Check it before you continue that operation \
                 outside the cage",
                file.display(),
                shown_line(first)
            ));
        }
        out
    }

    /// What appeared during the session, one message per finding, escaped for the terminal, with
    /// the `.git` of each work tree and submodule this watch covers, which the watch of the
    /// repositories below the root leaves to it ([`NestedWatch`]).
    fn findings(&self) -> (Vec<String>, BTreeSet<PathBuf>) {
        let mut out: Vec<String> = Vec::new();
        let commondir = self.repo.common.join("commondir");
        if self.reach.holds(&commondir) && std::fs::symlink_metadata(&commondir).is_ok() {
            out.push(format!(
                "`{}` appeared during the session: git writes this file only for a linked \
                 worktree, and in a repository's own git directory it makes your git read its \
                 configuration from the directory it names instead of the `config` beside it. \
                 Check what it names and remove it before running git here; the next launch \
                 refuses until it is gone",
                commondir.display()
            ));
        }
        let now = WorktreeScan::of(&self.reach, &self.repo.common);
        for path in now.configs.difference(&self.configs) {
            out.push(format!(
                "`{}` appeared during the session: git reads it as configuration for its worktree \
                 while `extensions.worktreeConfig` is on in `.git/config`. Check it before running \
                 git in that worktree",
                path.display()
            ));
        }
        for link in &now.links {
            out.push(format!(
                "`{}` is a symbolic link after the session: git would read a worktree's \
                 configuration through it. Check where it points before running git in a worktree; \
                 the next launch refuses until it is replaced",
                link.display()
            ));
        }
        if now.more {
            out.push(format!(
                "`{}` holds more than {MASK_MAX} entries after the session, more than sbx reads: \
                 check what was created there before running git in a worktree",
                self.repo.common.join("worktrees").display()
            ));
        }
        out.extend(self.added_work_trees());
        for dir in Self::beside(&self.reach, &self.trees).difference(&self.beside) {
            let head = dir.join("HEAD");
            out.push(beside_finding(dir, &format!("`{}`", head.display())));
        }
        let now = GitlinkScan::of(&self.reach, &self.trees);
        for dot_git in now.repos.difference(&self.submodules.repos) {
            out.push(format!(
                "`{}` is a submodule's repository that sbx did not protect at launch: a `git \
                 status` in the superproject reads its configuration. Check it, or remove it, \
                 before running git here",
                dot_git.display()
            ));
        }
        for index in now
            .unread
            .iter()
            .filter(|index| !self.submodules.unread.contains(index))
        {
            out.push(format!(
                "`{}` cannot be read in full after the session (larger than sbx reads, spelling \
                 paths past what its size allows, naming a submodule by a path git does not \
                 write, split from a shared index sbx cannot read, sparse, or of another format), \
                 so a submodule's repository added during it cannot be named, and the next launch refuses until it \
                 can. Check the gitlinks from a cage (`sbx run -- git ls-files --stage`) before \
                 running git here",
                index.display()
            ));
        }
        out.extend(self.rebase_findings(&now));
        out.extend(self.strategy_findings(&now));
        if now.more && !self.submodules.more {
            out.push(format!(
                "`{}` names more submodules after the session than sbx follows: check them from a \
                 cage (`sbx run -- git submodule status --recursive`) before running git here",
                self.repo.dir.join("index").display()
            ));
        }
        let listed = worktree_dirs(&self.reach, &self.repo.common)
            .dirs
            .into_iter()
            .filter_map(|dir| listed_work_tree(&dir).ok().flatten())
            .map(|tree| crate::trust::canonicalize_existing_prefix(&tree).join(".git"));
        let covered = self
            .trees
            .iter()
            .map(|tree| tree.work_tree.join(".git"))
            .chain(listed)
            .chain(now.repos)
            .collect();
        (out.iter().map(|m| visible(m)).collect(), covered)
    }

    /// One finding for each linked worktree of the repository the launch did not carry whose `.git`
    /// is now where the cage writes: one added during the session, or one whose work tree came
    /// back. A `commondir` there the next launch refuses on ([`linked_common_dir_refusal`]) is
    /// named in it.
    fn added_work_trees(&self) -> Vec<String> {
        let found = worktree_dirs(&self.reach, &self.repo.common);
        found
            .dirs
            .iter()
            .filter(|dir| !self.trees.iter().any(|tree| tree.dir == **dir))
            .filter_map(|dir| {
                let listed = match listed_work_tree(dir) {
                    Ok(listed) => listed?,
                    // A listing hidden during the session is said rather than read as none.
                    Err(e) if self.reach.writes(dir) => {
                        return Some(format!(
                            "`{}` cannot be read ({e}): a worktree of this repository may have \
                             been added during the session without sbx seeing where. Check `{}` \
                             before running git in any work tree of it",
                            dir.join("gitdir").display(),
                            dir.display()
                        ));
                    }
                    Err(_) => return None,
                };
                let work_tree = crate::trust::canonicalize_existing_prefix(&listed);
                let dot_git = work_tree.join(".git");
                let there = std::fs::symlink_metadata(&dot_git).is_ok();
                (there && self.reach.holds(&dot_git)).then(|| {
                    let common =
                        if linked_common_dir_refusal(&self.reach, &self.repo, dir).is_some() {
                            ". Its `commondir` is missing, names another directory, or reaches it \
                         through a link or a `..` where the cage writes: your git there may read \
                         the configuration and the hooks of another directory, and the next launch \
                         refuses until it names this one as git writes it, `../..`"
                        } else {
                            ""
                        };
                    format!(
                        "`{}` became a worktree of this repository during the session (`{}`), and \
                         sbx did not protect it at launch: its `.git` file, its `commondir`, the \
                         hooks a relative `core.hooksPath` names there and its submodules' \
                         repositories were writable to the cage. Check them before running git in \
                         it{common}",
                        work_tree.display(),
                        dir.display()
                    )
                })
            })
            .collect()
    }
}

/// The `config.worktree` files where the cage writes of the repository whose common directory is
/// given, main and linked, found as [`worktree_dirs`] finds the worktrees, with the links it meets
/// where the cage writes and whether `worktrees` held more entries than were read.
struct WorktreeScan {
    configs: BTreeSet<PathBuf>,
    links: Vec<PathBuf>,
    more: bool,
}

impl WorktreeScan {
    fn of(reach: &Reach, common: &Path) -> Self {
        let found = worktree_dirs(reach, common);
        let configs = std::iter::once(common.to_path_buf())
            .chain(found.dirs)
            .map(|dir| dir.join("config.worktree"))
            .filter(|config| reach.holds(config) && std::fs::symlink_metadata(config).is_ok())
            .collect();
        WorktreeScan {
            configs,
            links: found.links,
            more: found.more,
        }
    }
}

/// The `.git` in each gitlink's directory that holds one, from the index of each work tree given
/// (the project's and the repository's other ones the launch carried) and, below it, from the
/// index of each submodule's repository the cage writes, with the indexes that could not be read
/// in full and whether the walk stopped at its bound.
///
/// Found by file type, as [`submodule_carrier`] finds them, and followed through a `.git` file only
/// to a repository the cage writes ([`Reach`]), the one kind it can have added a gitlink to. Bounded
/// as that is, since the cage can fill an index during the session.
#[derive(Default)]
struct GitlinkScan {
    /// How many gitlinks it has looked at, at most [`GITLINK_MAX`].
    looked: usize,
    repos: BTreeSet<PathBuf>,
    /// The git directory of each repository in `repos` the walk followed.
    git_dirs: Vec<PathBuf>,
    unread: Vec<PathBuf>,
    more: bool,
}

impl GitlinkScan {
    fn of(reach: &Reach, trees: &[GitRepo]) -> Self {
        let mut scan = GitlinkScan::default();
        for tree in trees {
            scan.walk(reach, tree, 0);
        }
        scan
    }

    fn walk(&mut self, reach: &Reach, repo: &GitRepo, depth: usize) {
        let Ok(links) = gitlinks(repo) else {
            self.unread.push(repo.dir.join("index"));
            return;
        };
        for dir in links {
            if depth >= SUBMODULE_DEPTH
                || self.repos.len() >= MASK_MAX
                || self.looked >= GITLINK_MAX
            {
                self.more = true;
                return;
            }
            self.looked += 1;
            let dot_git = dir.join(".git");
            let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
                continue;
            };
            self.repos.insert(dot_git.clone());
            let git_dir = if meta.is_dir() {
                dot_git
            } else if meta.is_file()
                && let Ok(Some(target)) = gitfile_target(&dot_git)
            {
                let canon = crate::trust::canonicalize_existing_prefix(&target);
                if !reach.holds(&canon) || !canon.is_dir() {
                    continue;
                }
                canon
            } else {
                continue;
            };
            self.git_dirs.push(git_dir.clone());
            self.walk(reach, &GitRepo::at(git_dir, dir), depth + 1);
        }
    }
}

/// Protect one of the files the host's git reads where the cage writes it ([`Reach`]), adding it to
/// `out` when it is there. `required` names the configuration that turns
/// `extensions.worktreeConfig` on when git reads the file as configuration, which makes an absent
/// one a refusal: the cage could create it and git would read it. Where the cage does not write,
/// it can neither replace the file nor create it, and nothing is done.
fn git_file(
    reach: &Reach,
    path: &Path,
    required: Option<&str>,
    refused: &mut Option<String>,
    out: &mut Vec<Masked>,
) {
    let Some(root) = reach.root_of(path) else {
        return;
    };
    let rel = visible(
        &path
            .strip_prefix(reach.project())
            .unwrap_or(path)
            .display()
            .to_string(),
    );
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(config) = required {
                refused.get_or_insert_with(|| {
                    visible(&format!(
                        "git reads `{}` as configuration (`extensions.worktreeConfig` is on in \
                         `{config}`), and it does not exist: the cage could create it and your \
                         git would read it. Create it (empty is enough), then launch again. \
                         {GIT_WRITABLE_HINT}",
                        path.display()
                    ))
                });
            }
        }
        Err(e) => {
            refused.get_or_insert_with(|| visible(&git_unreadable("look at", path, &e)));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            refused
                .get_or_insert_with(|| git_link_refusal(path, GIT_CONFIG_READ, GIT_LINK_INSTEAD));
        }
        Ok(_) => match admit(root, path, &rel, false) {
            Ok(Some(mut masked)) => {
                masked.builtin = true;
                out.push(masked);
            }
            Ok(None) => {}
            Err(NotMasked::Warn(_, reason) | NotMasked::Refuse(reason)) => {
                refused.get_or_insert_with(|| format!("`{rel}`: {}", visible(&reason)));
            }
        },
    }
}

/// The refusal a symbolic link where the cage writes, on the way to what the host's git reads,
/// earns, or `None` when resolving `path` meets none.
///
/// A mask holds what a path resolved to at launch. A link is a name, and one where the cage writes
/// ([`Reach`]) is a name the cage could point elsewhere during the session, after which the host's
/// git would read what the link names instead of what the mask holds. So each link the resolution
/// meets is looked at, in the order the kernel meets them ([`crate::trust::resolution_stop`]): one
/// the cage does not write is followed, and a link it writes that the resolution leads through
/// still counts. `what` says what git reads there, and `instead` the form sbx holds in
/// place. It is asked of every path git reads before anything else is, so a launch out of looks is
/// refused here ([`git_walk`]).
fn git_link_on_the_way(reach: &Reach, path: &Path, what: &str, instead: &str) -> Option<String> {
    use crate::trust::ResolutionStop;
    if !path.is_absolute() {
        return None;
    }
    let walked = match git_walk(path, |at, link| link && reach.holds(at)) {
        Ok(walked) => walked,
        Err(reason) => return Some(reason),
    };
    match walked.err()? {
        ResolutionStop::At(link) => Some(git_link_refusal(&link, what, instead)),
        ResolutionStop::TooManyLinks(link) => Some(visible(&format!(
            "`{}`: resolving the path to {what} meets more symbolic links than the kernel follows \
             in one resolution. Name it by a path with fewer links, then launch again. \
             {GIT_WRITABLE_HINT}",
            link.display()
        ))),
    }
}

/// The refusal a symbolic link on the way to what the host's git reads earns, with the path escaped
/// for the terminal: the project's names are whoever created them's to spell, the cage included.
/// `what` names what git reads through it, and `instead` the form sbx holds in place.
fn git_link_refusal(link: &Path, what: &str, instead: &str) -> String {
    visible(&format!(
        "`{}` is a symbolic link on the way to {what}, and the cage could point it elsewhere \
         during the session: your git would then read what it names rather than what sbx \
         protects. {instead}, then launch again. {GIT_WRITABLE_HINT}",
        link.display()
    ))
}

/// The refusal a path from git's configuration earns when it climbs with `..` out of a directory
/// the cage could replace ([`git_value_climb`]), with the path escaped for the terminal. `what`
/// names what git reads through it.
fn git_climb_refusal(climbed: &Path, what: &str) -> String {
    visible(&format!(
        "the path to {what} climbs with `..` out of `{}`, a directory the cage writes and \
         nothing holds in place: the cage could replace it with a symbolic link during the \
         session, and your git would then read what the link leads to rather than what sbx \
         protects. Name the path without climbing out of that directory, then launch again. \
         {GIT_WRITABLE_HINT}",
        climbed.display()
    ))
}

/// The refusal a path the host's git reads earns when it lies in sbx's data directory
/// ([`Reach::written_elsewhere`]), with the path escaped for the terminal. `what` names what git
/// reads there.
fn git_data_refusal(what: &str, path: &Path) -> String {
    visible(&format!(
        "{what} is `{}`, in sbx's data directory: the cage writes there under other names (its \
         home, its store, the install pools), where no mask at this name holds it, and your git \
         would read what the cage put there. Point git at a path outside it, then launch again. \
         {GIT_WRITABLE_HINT}",
        path.display()
    ))
}

/// What [`git_link_refusal`] tells a link among the files git reads as configuration to become.
const GIT_LINK_INSTEAD: &str = "Replace it with what it names";

/// What git reads through the files [`git_worktree_files`] protects, for [`git_link_refusal`].
const GIT_CONFIG_READ: &str = "a file your git reads as configuration";

/// Create, empty, each built-in directory mask whose directory is absent, so its bind has
/// something to land on. See [`git_hook_dirs`] for why an absent one is masked at all.
///
/// One component at a time below `root`, through descriptors: each opened with `O_NOFOLLOW` from
/// the one above it, and an absent one made there with `mkdirat` and opened the same way. A
/// `create_dir_all` would follow a link the cage planted in an intermediate component and make the
/// directory wherever it points, and so would a check by name followed by a `mkdir` if the
/// component were replaced in between. A component that exists and is not a directory is an
/// error, and the launch refuses on it, since the mask it was for cannot be placed.
pub(crate) fn create_absent_dirs(expanded: &Expanded) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    let c_name = |name: &std::ffi::OsStr| {
        std::ffi::CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a name holding a NUL"))
    };
    for m in expanded.readonly.iter().filter(|m| m.made_when_absent()) {
        let Some(root) = expanded.reach.root_of(&m.path) else {
            continue;
        };
        let Ok(rel) = m.path.strip_prefix(root) else {
            continue;
        };
        let mut at = root.to_path_buf();
        let mut dir = super::gc::open_dir_nofollow(None, &c_name(root.as_os_str())?)?;
        for part in rel.components() {
            at.push(part);
            let name = c_name(part.as_os_str())?;
            let not_a_directory = |e: io::Error| match e.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} is not a directory", visible_path(&at)),
                ),
                _ => e,
            };
            dir = match super::gc::open_dir_nofollow(Some(&dir), &name) {
                Ok(next) => next,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // SAFETY: `dir` is a live descriptor and `name` is NUL-terminated, both valid
                    // for the call.
                    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o755) } != 0 {
                        let e = io::Error::last_os_error();
                        // Made by someone else in between: the open below decides what it is.
                        if e.kind() != io::ErrorKind::AlreadyExists {
                            return Err(e);
                        }
                    }
                    super::gc::open_dir_nofollow(Some(&dir), &name).map_err(not_a_directory)?
                }
                Err(e) => return Err(not_a_directory(e)),
            };
        }
    }
    Ok(())
}

/// The refusal a path that cannot be looked at earns, whichever call could not look at it.
///
/// One sentence in one place, because it is one decision taken at three sites: `NotFound` is "not
/// there" and every other error is "cannot be looked at", and the second refuses the launch. The
/// cage runs as the user's own uid and holds the project tree writable, so it can `chmod 000` a
/// directory and have the next launch read its own masked path as absent — the entry matches
/// nothing, the launch says so as a warning about a seemingly stale config entry, no mount is
/// laid, and the session after that puts the mode back and reads the file. That is the mask
/// switched off by the thing it exists to close.
fn unreadable_refusal(verb: &str, path: &Path, e: &std::io::Error) -> String {
    format!(
        "cannot {verb} `{}` ({e}) — an entry that cannot be resolved is refused rather than \
         reported as matching nothing, because an unreadable path and one hidden to defeat the \
         mask are the same answer from here",
        // No path the kernel takes is cut, and an entry may name one it does not.
        super::lens::cut(&visible_path(path), libc::PATH_MAX as usize)
    )
}

/// The way out every refusal about git's files ends with: `git_writable`, the one opening in
/// `[fs]`, with the command that records it and the approval a project's own copy needs.
const GIT_WRITABLE_HINT: &str = "Or, to let the cage write git's files in this project, run `sbx \
    config set fs.git_writable true` here and approve it with `sbx trust` (`--global` sets it for \
    every project)";

/// [`unreadable_refusal`] for one of the files the host's git reads, ending with the way out
/// [`GIT_WRITABLE_HINT`] names.
fn git_unreadable(verb: &str, path: &Path, e: &std::io::Error) -> String {
    format!("{}. {GIT_WRITABLE_HINT}", unreadable_refusal(verb, path, e))
}

/// How many entries of a list one warning is given for, each on a line of its own, before the
/// others are counted ([`Told`]).
const ENTRIES_NAMED: usize = 5;

/// How many paths a warning names before it counts the rest ([`named_paths`]).
const PATHS_NAMED: usize = 4;

/// The first [`PATHS_NAMED`] of `paths`, from the project where they are in it, and how many others
/// there are of the `count` they are the first of.
fn named_paths<P: AsRef<Path>>(
    project: &Path,
    paths: impl IntoIterator<Item = P>,
    count: usize,
) -> String {
    let shown: Vec<String> = (paths.into_iter().take(PATHS_NAMED))
        .map(|path| {
            let path = path.as_ref();
            format!("`{}`", path.strip_prefix(project).unwrap_or(path).display())
        })
        .collect();
    match count.saturating_sub(PATHS_NAMED) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// The warnings about the entries of one `[fs]` list: one line for an entry and a cause, however
/// many paths it is said of, and past [`ENTRIES_NAMED`] entries for a cause, how many more there
/// are. A project nobody has approved chooses the entries and the names they are set against, and a
/// line for each would put every other warning of the launch out of sight.
struct Told<'a> {
    field: &'a str,
    lines: Vec<String>,
    /// How many entries each cause was told of, by the words that count the ones past the first.
    causes: Vec<(&'static str, usize)>,
}

impl<'a> Told<'a> {
    fn of(field: &'a str) -> Self {
        Told {
            field,
            lines: Vec::new(),
            causes: Vec::new(),
        }
    }

    /// Say `line` of one more entry. `others` says the same of the entries only counted, after
    /// their number.
    fn tell(&mut self, others: &'static str, line: impl FnOnce() -> String) {
        let at = match self.causes.iter().position(|(cause, _)| *cause == others) {
            Some(at) => at,
            None => {
                self.causes.push((others, 0));
                self.causes.len() - 1
            }
        };
        self.causes[at].1 += 1;
        if self.causes[at].1 <= ENTRIES_NAMED {
            self.lines.push(line());
        }
    }

    /// Give the warnings, the counts last.
    fn finish(self, warnings: &mut Vec<String>) {
        warnings.extend(self.lines);
        for (others, told) in self.causes {
            let more = told.saturating_sub(ENTRIES_NAMED);
            if more > 0 {
                let entries = if more == 1 { "entry" } else { "entries" };
                warnings.push(format!(
                    "`[fs] {}`: {more} more {entries} {others}",
                    self.field
                ));
            }
        }
    }
}

/// Why a candidate yielded no mask. The two are not interchangeable: one is a line the author can
/// read and delete, the other stops the launch.
enum NotMasked {
    /// Reported, and the launch continues: the path is not there, or the entry cannot mean it. With
    /// what is said of the entries past the ones reported ([`Told::tell`]).
    Warn(&'static str, String),
    /// The launch stops.
    Refuse(String),
}

/// What one expansion has read of the project's directories, so that the entries naming one
/// directory read it once, and look once at each path in it that one of them matches. Each entry
/// otherwise reads its directory again and looks again at every path it matches, and a policy of
/// many wildcards over one large directory costs their product in system calls: a launch held
/// for as long as a project nobody approved cares to write entries.
///
/// A directory is filed under the canonical path it resolves to rather than under an entry's
/// spelling of it, so the links an entry may go through share one copy, and one that does not
/// resolve is filed as spelled. Its listing is kept while an entry still to resolve names it and
/// dropped once the last has been answered; a directory a single entry names is matched as it is
/// read and nothing of it is kept, so a lone wildcard costs what its matches hold.
#[derive(Default)]
struct Looked {
    dirs: HashMap<PathBuf, Result<Listing, Rc<io::Error>>>,
    /// How many of the entries still to resolve name each directory, by the path it is filed
    /// under ([`Looked::expect`]).
    wanted: HashMap<PathBuf, usize>,
    /// What the entries have cost so far.
    work: Work,
    /// The directory reads, counted for the tests that pin one read per directory.
    #[cfg(test)]
    reads: usize,
    /// The listings kept for a later entry, counted for the same reason.
    #[cfg(test)]
    kept: usize,
    /// The looks at a candidate path shared between entries, counted for the same reason.
    #[cfg(test)]
    looks: usize,
}

/// One directory as read: the names [`matches_component`] can judge, apart from the ones it cannot,
/// each in byte order, and what looking at each name an entry matched found, by its index.
#[derive(Default)]
struct Listing {
    names: Vec<String>,
    unjudged: Vec<std::ffi::OsString>,
    facts: HashMap<usize, Rc<Fact>>,
}

/// What the filesystem answers about one candidate path before any entry judges it: whether it is
/// there, then what [`resolve_candidate`] finds. Nothing in it depends on the entry, which is what
/// lets the entries matching one path share one look at it.
enum Fact {
    /// Not there.
    Absent,
    /// There, but it cannot be looked at.
    Unseen(io::Error),
    /// Looked at, and resolved as far as it goes.
    Seen(Resolution),
}

/// What resolving one candidate path finds, for [`judge`] to turn into a mask or a reason.
enum Resolution {
    /// It cannot be resolved.
    Unresolved(io::Error),
    /// It resolves to this path, outside the project.
    Outside(PathBuf),
    /// It resolves to the project root itself.
    Root,
    /// It resolves to this path, which cannot be looked at.
    Unstated(PathBuf, io::Error),
    /// It resolves to this path inside the project, a directory or not.
    Inside(PathBuf, bool),
}

/// What [`Looked::matches`] finds in one directory.
#[derive(Default)]
struct Matched {
    /// The paths whose name matches, each with what looking at it found when that is already known.
    hits: Vec<(PathBuf, Option<Rc<Fact>>)>,
    /// How many names cannot be matched, whatever the pattern.
    unjudged: usize,
    /// The paths of the first [`PATHS_NAMED`] of them: every wildcard over the directory finds the
    /// same ones, and each says so.
    first: Vec<PathBuf>,
}

/// Why [`Looked::matches`] does not say what a pattern matches in a directory.
#[derive(Debug)]
enum Unmatched {
    /// The directory cannot be read.
    Unread(Rc<io::Error>),
    /// The entries cost more than a launch spends on them.
    Costly(Costly),
}

impl From<Costly> for Unmatched {
    fn from(costly: Costly) -> Self {
        Unmatched::Costly(costly)
    }
}

/// The entries cost more than a launch spends on them ([`FS_WORK_MAX`]).
#[derive(Debug)]
struct Costly;

/// What the `[fs]` entries have cost an expansion, held to [`FS_WORK_MAX`]: each part of the work is
/// counted before it is done, and past the ceiling none is done any more.
#[derive(Default)]
struct Work(u64);

impl Work {
    fn spend(&mut self, work: u64) -> Result<(), Costly> {
        self.0 = self.0.saturating_add(work);
        if self.0 <= FS_WORK_MAX {
            Ok(())
        } else {
            Err(Costly)
        }
    }

    /// Whether `name` matches `pattern` ([`matches_component`], whose work their lengths bound).
    fn compare(&mut self, pattern: &str, name: &str) -> Result<bool, Costly> {
        self.spend(FS_NAME_WORK + pattern.len() as u64 * name.len() as u64)?;
        Ok(matches_component(pattern, name))
    }

    /// Keep `path`, which `pattern` matches: a mask holds both.
    fn keep(&mut self, pattern: &str, path: PathBuf) -> Result<PathBuf, Costly> {
        let bytes = pattern.len() + path.as_os_str().len();
        self.spend(FS_MATCH_WORK + FS_KEPT_BYTE_WORK * bytes as u64)?;
        Ok(path)
    }

    /// Resolve `path`, for what `resolve` makes of it, once each name the resolution goes through
    /// is counted, those the links on the way name included: a path of a few bytes may lead through
    /// as many links as the kernel follows, each naming thousands of directories.
    fn walk<T>(&mut self, path: &Path, resolve: impl FnOnce(&Path) -> T) -> Result<T, Costly> {
        let mut counted = Ok(());
        // Where the walk ends is not read: `resolve` asks the kernel, which also says why a path
        // leads nowhere.
        let _ = crate::trust::resolution_walk(path, |at, link| {
            let link = if link { FS_LINK_WORK } else { 0 };
            let bytes = at.as_os_str().len() as u64;
            counted = self.spend(FS_STEP_WORK + FS_STEP_BYTE_WORK * bytes + link);
            counted.is_err()
        });
        counted.map(|()| resolve(path))
    }

    /// [`look`] at `candidate`.
    fn look(&mut self, root: &Path, candidate: &Path) -> Result<Fact, Costly> {
        self.spend(FS_LOOK_WORK)?;
        self.walk(candidate, |candidate| look(root, candidate))
    }
}

impl Looked {
    /// Count the directories `entries` name, for [`Looked::matches`] to keep each listing exactly
    /// as long as an entry still needs it. Past what the entries may cost it stops: the first of
    /// them to be resolved refuses the launch.
    fn expect(&mut self, root: &Path, entries: &[String]) {
        for entry in entries {
            if let Some((dir, _)) = wildcard_dir(root, entry) {
                let Ok(key) = self.work.walk(&dir, dir_key) else {
                    return;
                };
                *self.wanted.entry(key).or_default() += 1;
            }
        }
    }

    /// The paths of `dir` whose name matches `pattern`, and, apart from them, how many names cannot
    /// be matched at all with the paths of the first; or why it does not say ([`Unmatched`]). Both
    /// lists are in path order, so the warnings a launch prints never depend on the order the
    /// kernel handed the directory back. The paths are spelled from `dir` as given, so a message
    /// names what the entry wrote.
    fn matches(&mut self, root: &Path, dir: &Path, pattern: &str) -> Result<Matched, Unmatched> {
        use std::collections::hash_map::Entry;
        let key = self.work.walk(dir, dir_key)?;
        let left = self.wanted.get_mut(&key).map_or(0, |n| {
            *n = n.saturating_sub(1);
            *n
        });
        if left == 0 && !self.dirs.contains_key(&key) {
            #[cfg(test)]
            {
                self.reads += 1;
            }
            return stream(dir, pattern, &mut self.work);
        }
        let listing = self.dirs.entry(key.clone()).or_insert_with(|| {
            #[cfg(test)]
            {
                self.reads += 1;
                self.kept += 1;
            }
            read_listing(&key).map_err(Rc::new)
        });
        let found = match listing {
            Err(e) => Err(Unmatched::Unread(Rc::clone(e))),
            Ok(listing) => {
                let mut hits = Vec::new();
                for (i, name) in listing.names.iter().enumerate() {
                    if !self.work.compare(pattern, name)? {
                        continue;
                    }
                    let path = self.work.keep(pattern, dir.join(name))?;
                    let fact = match listing.facts.entry(i) {
                        Entry::Occupied(known) => Rc::clone(known.get()),
                        Entry::Vacant(unknown) => {
                            #[cfg(test)]
                            {
                                self.looks += 1;
                            }
                            let fact = self.work.look(root, &key.join(name))?;
                            Rc::clone(unknown.insert(Rc::new(fact)))
                        }
                    };
                    hits.push((path, Some(fact)));
                }
                let first = listing.unjudged.iter().take(PATHS_NAMED);
                Ok(Matched {
                    hits,
                    unjudged: listing.unjudged.len(),
                    first: first.map(|name| dir.join(name)).collect(),
                })
            }
        };
        if left == 0 {
            self.dirs.remove(&key);
        }
        found
    }
}

/// The directory an entry's wildcard is matched in, and the pattern matched there; `None` for an
/// entry without one. A wildcard sits only in the last component (the grammar guarantees it), so at
/// most one directory is read per entry, and only when there is a wildcard to match.
fn wildcard_dir<'a>(root: &Path, entry: &'a str) -> Option<(PathBuf, &'a str)> {
    let body = entry.trim_end_matches('/');
    match body.rsplit_once('/') {
        Some((parent, last)) if has_wildcard(last) => Some((root.join(parent), last)),
        None if has_wildcard(body) => Some((root.to_path_buf(), body)),
        _ => None,
    }
}

/// The path a directory is filed under in [`Looked`]: the canonical one it resolves to, or as
/// spelled when it does not resolve.
fn dir_key(dir: &Path) -> PathBuf {
    dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())
}

/// Match `pattern` in `dir` as it is read, keeping only the paths that match and the first whose
/// name cannot be matched: a directory no other entry names is not worth more of the memory.
///
/// The names [`matches_component`] cannot judge are kept apart because a Linux filename is
/// arbitrary non-NUL bytes while the matcher compares `str`s: a name that is not valid UTF-8 can
/// never match any pattern, so folding it into "did not match" would turn a path the entry could
/// not cover into one it deliberately left out. The caller warns about them, which is the whole
/// difference between a mask with a known gap and a mask that reports success it did not achieve.
fn stream(dir: &Path, pattern: &str, work: &mut Work) -> Result<Matched, Unmatched> {
    let unread = |e: io::Error| Unmatched::Unread(Rc::new(e));
    let mut found = Matched::default();
    let mut first = BTreeSet::new();
    for entry in std::fs::read_dir(dir).map_err(unread)? {
        let entry = entry.map_err(unread)?;
        match entry.file_name().to_str() {
            Some(name) => {
                if work.compare(pattern, name)? {
                    found.hits.push((work.keep(pattern, entry.path())?, None));
                }
            }
            None => {
                found.unjudged += 1;
                first.insert(entry.path());
                if first.len() > PATHS_NAMED {
                    first.pop_last();
                }
            }
        }
    }
    found.hits.sort_by(|a, b| a.0.cmp(&b.0));
    found.first = first.into_iter().collect();
    Ok(found)
}

/// Read `dir` into a [`Listing`] kept for the entries that name it, the names apart as [`stream`]
/// keeps them and in byte order, which is the order of the paths spelled from one directory.
fn read_listing(dir: &Path) -> io::Result<Listing> {
    let mut listing = Listing::default();
    for entry in std::fs::read_dir(dir)? {
        match entry?.file_name().into_string() {
            Ok(name) => listing.names.push(name),
            Err(raw) => listing.unjudged.push(raw),
        }
    }
    listing.names.sort_unstable();
    listing.unjudged.sort_unstable();
    Ok(listing)
}

/// Look at one candidate path: whether it is there, and if so what it resolves to.
///
/// "Not there" and "cannot be looked at" are different answers, and `Path::exists` gives the same
/// one to both: it is `metadata(..).is_ok()`, false for an absent path and equally false for a path
/// whose parent the caller cannot traverse, including when the caller owns that parent. The cage
/// runs as the user's own uid and holds the project tree writable, so it can `chmod 000` a
/// directory and have the next launch read its own masked path as absent: the entry matches
/// nothing, the launch says so as a warning about a seemingly stale config entry, no mount is laid,
/// and the session after that puts the mode back and reads the file. That is the mask switched off
/// by the thing it exists to close, so only `NotFound` is "not there".
fn look(root: &Path, candidate: &Path) -> Fact {
    match std::fs::symlink_metadata(candidate) {
        Ok(_) => Fact::Seen(resolve_candidate(root, candidate)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Fact::Absent,
        Err(e) => Fact::Unseen(e),
    }
}

/// What the entries of one `[fs]` list name, told apart by whether a symbolic link is on the way:
/// a mask lands on what a path leads to, and nothing holds the link ([`guard_links`]).
#[derive(Default)]
struct Links {
    /// The paths an entry names as they are.
    named: HashSet<PathBuf>,
    /// By entry, each path it names through a link, with the one that path leads to.
    through: Vec<(String, Vec<(PathBuf, PathBuf)>)>,
}

/// Resolve one list of entries into the paths it covers, warning of the entries that yield none,
/// that leave open a path they name or that meet names the matcher cannot judge ([`Told`]). `looked`
/// holds what the expansion has already read, shared by every list it resolves. The paths reached
/// through a link are noted in `links`.
///
/// Entries that cost more than a launch spends on them ([`FS_WORK_MAX`]) refuse it, and cover
/// nothing: what some of them closed before the work ran out is not what the list asks for, and
/// the mount budget would refuse in words of its own what was refused for this.
fn resolve_list(
    root: &Path,
    entries: &[String],
    field: &str,
    looked: &mut Looked,
    links: &mut Links,
    warnings: &mut Vec<String>,
    refused: &mut Option<String>,
) -> Vec<Masked> {
    let mut out: Vec<Masked> = Vec::new();
    // The paths of `out`, so that a wildcard over a directory the cage filled is not a search
    // through every path before each one.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut told = Told::of(field);
    for entry in entries {
        let shown = shown_entry(entry);
        let costly = || {
            format!(
                "`[fs] {field}` entry `{shown}`: the `[fs]` entries take more work to resolve than \
                 sbx spends on them, this one being where it stops: too many wildcards over a \
                 directory of many names, too long or matching too many paths, in too deep a \
                 directory, or reached through too many symbolic links. Name the directory instead of its files: one entry \
                 closes it, at constant cost"
            )
        };
        let dir_only = entry.ends_with('/');
        let mut through: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut unresolvable = false;
        let found = match wildcard_dir(root, entry) {
            None => Matched {
                hits: vec![(root.join(entry.trim_end_matches('/')), None)],
                ..Matched::default()
            },
            Some((dir, pattern)) => match looked.matches(root, &dir, pattern) {
                Ok(found) => found,
                Err(Unmatched::Costly(Costly)) => {
                    refused.get_or_insert_with(costly);
                    return Vec::new();
                }
                // A directory that is not there covers nothing, and neither does a pattern under a
                // path that is a file: both are entries their author can read and correct, and the
                // "matches nothing" warning below is what says so.
                Err(Unmatched::Unread(e)) if names_nothing(&e) => Matched::default(),
                Err(Unmatched::Unread(e)) => {
                    refused.get_or_insert_with(|| {
                        format!(
                            "`[fs] {field}` entry `{shown}`: {}",
                            unreadable_refusal("list", &dir, &e)
                        )
                    });
                    unresolvable = true;
                    Matched::default()
                }
            },
        };
        // A candidate the matcher could not compare against the pattern is reported, never dropped.
        // `[fs]` may only take access away, so its one intolerable failure mode is a quiet one: an
        // entry that covered three of four files reads exactly like one that covered all four.
        if found.unjudged > 0 {
            told.tell("leaving open names that are not valid UTF-8", || {
                let (names, them, stay) = match found.unjudged {
                    1 => ("1 name that is".to_string(), "it", "that path stays"),
                    many => (format!("{many} names that are"), "them", "those paths stay"),
                };
                format!(
                    "`[fs] {field}` entry `{shown}`: {names} not valid UTF-8 cannot be matched \
                     against the pattern — if the entry meant to close {them}, {stay} open to the \
                     cage: {}",
                    named_paths(root, &found.first, found.unjudged)
                )
            });
        }
        let mut matched = 0;
        // By cause, how many paths the entry leaves open and why the first of them is.
        let mut left: Vec<(&'static str, usize, String)> = Vec::new();
        for (candidate, shared) in found.hits {
            let looked_here;
            let fact = match &shared {
                Some(fact) => &**fact,
                None => {
                    let Ok(found) = looked.work.look(root, &candidate) else {
                        refused.get_or_insert_with(costly);
                        return Vec::new();
                    };
                    looked_here = found;
                    &looked_here
                }
            };
            // Every answer but "not there" that leaves the path unresolved refuses the launch,
            // because an entry that cannot be resolved is indistinguishable from one hidden to
            // defeat it, and the whole point of the entry is that the path not be reachable
            // ([`look`]). The first refusal is the one reported: they are all the same failure,
            // and a launch stops on any of them.
            let resolved = match fact {
                Fact::Absent => continue,
                Fact::Unseen(e) => {
                    refused.get_or_insert_with(|| {
                        format!(
                            "`[fs] {field}` entry `{shown}`: {}",
                            unreadable_refusal("look at", &candidate, e)
                        )
                    });
                    unresolvable = true;
                    continue;
                }
                Fact::Seen(resolved) => resolved,
            };
            match judge(resolved, &candidate, dir_only) {
                Ok((path, is_dir)) => {
                    matched += 1;
                    if path == candidate {
                        links.named.insert(candidate);
                    } else {
                        through.push((candidate, path.to_path_buf()));
                    }
                    // A path already covered by an earlier entry needs no second mount.
                    if !seen.contains(path) {
                        seen.insert(path.to_path_buf());
                        out.push(Masked {
                            path: path.to_path_buf(),
                            is_dir,
                            pattern: entry.to_string(),
                            builtin: false,
                        });
                    }
                }
                Err(NotMasked::Warn(others, reason)) => {
                    match left.iter_mut().find(|(cause, ..)| *cause == others) {
                        Some((_, paths, _)) => *paths += 1,
                        None => left.push((others, 1, reason)),
                    }
                }
                Err(NotMasked::Refuse(reason)) => {
                    refused.get_or_insert(format!("`[fs] {field}` entry `{shown}`: {reason}"));
                    unresolvable = true;
                }
            }
        }
        for (others, paths, first) in left {
            told.tell(others, || match paths {
                1 => format!(
                    "`[fs] {field}` entry `{shown}`: {first} — that path stays open to the cage"
                ),
                many => format!(
                    "`[fs] {field}` entry `{shown}`: {many} paths stay open to the cage in the \
                     same way, of which the first: {first}"
                ),
            });
        }
        if !through.is_empty() {
            links.through.push((entry.clone(), through));
        }
        // Not said of an entry that could not be resolved: "matches nothing" reads as a stale
        // config line the author may delete, which is the opposite of what happened. That entry
        // matched something it was not allowed to look at, and the launch is refusing over it.
        if matched == 0 && !unresolvable {
            told.tell("matching nothing in this project", || {
                format!(
                    "`[fs] {field}` entry `{shown}` matches nothing in this project — nothing is \
                     closed by it"
                )
            });
        }
    }
    told.finish(warnings);
    out
}

/// Judge one candidate path that is known to be there: it must resolve inside the project and match
/// the entry's file/directory intent. Whether the path is there at all is [`look`]'s question,
/// because the two ways to answer "no" have different consequences and only one of them is a
/// warning.
///
/// The containment check is on the **canonical** path, and it is the load-bearing one. `[fs]` is
/// honored from any source, including an untrusted project, on the grounds that it can only take
/// access away — a symlink pointing out of the tree would break exactly that, by turning a `deny`
/// entry into a mount over an arbitrary path in the cage (`/etc/passwd`, the CA bundle, the task
/// client). So a path that resolves outside the project is refused, loudly.
fn admit(
    root: &Path,
    candidate: &Path,
    entry: &str,
    dir_only: bool,
) -> Result<Option<Masked>, NotMasked> {
    let found = resolve_candidate(root, candidate);
    let (path, is_dir) = judge(&found, candidate, dir_only)?;
    Ok(Some(Masked {
        path: path.to_path_buf(),
        is_dir,
        pattern: entry.to_string(),
        builtin: false,
    }))
}

/// Resolve `candidate` and look at what it resolves to, stopping where [`judge`] has its answer:
/// a path outside the project, or the project itself, is not looked at further.
fn resolve_candidate(root: &Path, candidate: &Path) -> Resolution {
    // Resolving follows the path, so it answers about the target rather than about the link
    // [`look`] has already looked at.
    let canon = match candidate.canonicalize() {
        Ok(canon) => canon,
        Err(e) => return Resolution::Unresolved(e),
    };
    if !canon.starts_with(root) {
        return Resolution::Outside(canon);
    }
    if canon == root {
        return Resolution::Root;
    }
    match std::fs::metadata(&canon) {
        Ok(meta) => Resolution::Inside(canon, meta.is_dir()),
        Err(e) => Resolution::Unstated(canon, e),
    }
}

/// What is said of the entries past the ones reported whose path is a link to nothing.
const LEADS_NOWHERE: &str = "leaving open a link that leads nowhere";

/// What [`admit`] makes of a resolution: the canonical path to mask and whether it is a directory,
/// or why the candidate yields no mask. A dangling link is a stale entry; a target behind a
/// directory this launch may not traverse is the same answer as one hidden to defeat the mask, and
/// is refused for the same reason.
fn judge<'a>(
    found: &'a Resolution,
    candidate: &Path,
    dir_only: bool,
) -> Result<(&'a Path, bool), NotMasked> {
    match found {
        Resolution::Unresolved(e) if e.kind() == io::ErrorKind::NotFound => Err(NotMasked::Warn(
            LEADS_NOWHERE,
            format!("cannot resolve `{}` ({e})", candidate.display()),
        )),
        Resolution::Unresolved(e) => Err(NotMasked::Refuse(unreadable_refusal(
            "resolve", candidate, e,
        ))),
        Resolution::Outside(canon) => Err(NotMasked::Warn(
            "leaving open what resolves outside the project",
            format!(
                "`{}` resolves to `{}`, outside the project — `[fs]` closes paths of the project \
                 it is declared in, and nothing else",
                candidate.display(),
                canon.display()
            ),
        )),
        Resolution::Root => Err(NotMasked::Warn(
            "naming the project root itself, which would close the whole tree",
            format!(
                "`{}` is the project root itself, which would close the whole tree",
                candidate.display()
            ),
        )),
        Resolution::Unstated(canon, e) if e.kind() == io::ErrorKind::NotFound => {
            Err(NotMasked::Warn(
                LEADS_NOWHERE,
                format!("cannot stat `{}` ({e})", canon.display()),
            ))
        }
        Resolution::Unstated(canon, e) => {
            Err(NotMasked::Refuse(unreadable_refusal("stat", canon, e)))
        }
        Resolution::Inside(canon, is_dir) => {
            if dir_only && !is_dir {
                return Err(NotMasked::Warn(
                    "ending in `/` and leaving open what is no directory",
                    format!(
                        "`{}` is not a directory, but the entry ends in `/`",
                        canon.display()
                    ),
                ));
            }
            Ok((canon, *is_dir))
        }
    }
}

/// Warn about a masked file reachable under a second name.
///
/// A mount covers a **path**. A hard link is a second path to the same inode, so the content is
/// still readable through it — measured, not assumed. The cage cannot *make* one (a link across the
/// mask's mount boundary fails with `EXDEV`), so what this catches is a link that already existed
/// when the launch started, which is the only way the hole opens.
///
/// Both lists are walked, because both leak through an alias and they leak differently: a `deny`
/// alias is still *readable*, while a `readonly` alias is still *writable* — the re-bind refuses
/// writes on the path it covers, and the second name reaches the same inode around it. Running
/// this over `deny` alone left the more surprising of the two silent.
fn guard_hard_links(root: &Path, masked: &[Masked], field: &str, warnings: &mut Vec<String>) {
    let leak = if field == "readonly" {
        "the same file stays writable under every other name for it"
    } else {
        "the same content stays readable under every other name for it"
    };
    let mut linked: Vec<(&str, u64, Vec<&Path>)> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for m in masked.iter().filter(|m| !m.is_dir) {
        let Ok(meta) = std::fs::metadata(&m.path) else {
            continue;
        };
        if meta.nlink() > 1 {
            let at = *at.entry(&m.pattern).or_insert_with(|| {
                linked.push((&m.pattern, meta.nlink(), Vec::new()));
                linked.len() - 1
            });
            linked[at].2.push(&m.path);
        }
    }
    let mut told = Told::of(field);
    for (pattern, names, paths) in linked {
        let pattern = shown_entry(pattern);
        told.tell("covering a file that has hard links", || match paths[..] {
            [_] => format!(
                "`[fs] {field}` covers `{pattern}`, which has {names} hard links — the mask covers \
                 this path, and {leak}"
            ),
            _ => format!(
                "`[fs] {field}` covers {} files with hard links by `{pattern}` — the mask covers \
                 these paths, and of each {leak}: {}",
                paths.len(),
                named_paths(root, &paths, paths.len())
            ),
        });
    }
    told.finish(warnings);
}

/// Refuse the launch for an entry whose mask is gone round by writing the path in another case, and
/// warn of what sbx holds by itself and cannot hold there ([`super::spelling`]). `ask` is
/// [`Spellings::of`].
///
/// An entry somebody wrote says the path is closed, and a run with it open is the one thing it was
/// written against. What sbx adds of its own is in every project with a repository, so refusing over
/// it would leave no launch at all on such a disk: it is named, and the end of the session says
/// which of them changed ([`super::maskkeeper::MaskKeeper::findings`]).
fn guard_spellings(out: &mut Expanded, ask: impl Fn(Vec<PathBuf>) -> Spellings) {
    if out.refused.is_some() || out.is_empty() {
        return;
    }
    let masks: Vec<(&str, &Masked)> = (out.denied.iter().map(|m| ("deny", m)))
        .chain(out.readonly.iter().map(|m| ("readonly", m)))
        .collect();
    let asked = masks.iter().map(|(_, m)| &m.path).chain(&out.pins);
    let spellings = ask(asked.cloned().collect());
    let (mut loose, mut unsure) = (Vec::new(), Vec::new());
    let mut refused = None;
    for (field, m) in masks {
        match spellings.around(&m.path, out.pins.iter().map(PathBuf::as_path)) {
            Spelled::Once => {}
            Spelled::Unsure => unsure.push(m.path.as_path()),
            Spelled::Also(_) if m.builtin => loose.push(m.path.as_path()),
            Spelled::Also(other) => {
                refused = Some(respelled_refusal(
                    field,
                    m,
                    &other,
                    &out.reach.project,
                    &ask,
                ));
                break;
            }
        }
    }
    // From the project where they are in it, since a long warning is cut at its end.
    let project = &out.reach.project;
    let named = |paths: &[&Path]| named_paths(project, paths, paths.len());
    let mut warnings = Vec::new();
    if !loose.is_empty() {
        // One entry over git's directory holds its files wherever a directory is found under one
        // spelling, which this disk is asked: some give each spelling a directory of its own.
        let git = project.join(".git");
        let whole = loose
            .iter()
            .any(|path| path.starts_with(&git) && *path != git)
            && ask(vec![git.clone()]).around(&git, []) == Spelled::Once;
        let whole = if whole {
            ", or name `.git` in `[fs] readonly`, which keeps the cage from committing too"
        } else {
            ""
        };
        warnings.push(format!(
            "this disk finds a file under its name in another case, {RESPELLED_DISK}, and a mount \
             holds one spelling, so the cage can write files sbx protects elsewhere: put the \
             project on a disk of this Linux system{whole}. The end of the session says which of \
             them changed: {}",
            named(&loose)
        ));
    }
    if !unsure.is_empty() {
        warnings.push(format!(
            "sbx cannot tell whether this disk finds a file under its name in another case, \
             {RESPELLED_DISK}. If it does, the cage goes round what protects {}",
            named(&unsure)
        ));
    }
    out.warnings
        .extend(warnings.iter().map(|text| visible(text)));
    out.refused = refused;
}

/// Why the entry that masks `m` refuses the launch: the disk leads to it as `other` too, around the
/// mask.
///
/// Naming the directory is a way out only where a directory is found under one spelling, which the
/// disk is asked: some servers give one an entry per spelling as they do a file.
fn respelled_refusal(
    field: &str,
    m: &Masked,
    other: &Path,
    project: &Path,
    ask: impl Fn(Vec<PathBuf>) -> Spellings,
) -> String {
    let could = if field == "deny" { "read" } else { "write" };
    let dir = m.path.parent().unwrap_or(project);
    let directories_hold =
        !m.is_dir && ask(vec![dir.to_path_buf()]).around(dir, []) == Spelled::Once;
    let instead = match (directories_hold, dir == project) {
        (false, _) => String::new(),
        (true, false) => format!(", or name its directory `{}` instead", dir.display()),
        (true, true) => {
            ", or move the file into a directory of its own and name that directory".to_string()
        }
    };
    visible(&format!(
        "`[fs] {field}` entry `{}`: the disk `{}` is on also finds it as `{}`, \
         {RESPELLED_DISK}, and a mount holds one spelling: the cage would {could} it under the \
         other. Put the project on a disk of this Linux system{instead}",
        m.shown_entry(),
        m.path.display(),
        other.display()
    ))
}

/// Warn, once per entry, about a masked path reached through a symbolic link.
///
/// The mask is on what the link leads to, and every directory above that is held, but nothing holds
/// the link: it cannot be mounted over, and the cage can put another file in its place. What it led
/// to stays masked until the session ends. The next launch resolves the entry to the replacement,
/// and leaves what a `deny` closed open unless the list names that path itself, or a directory
/// above it. A `readonly` promises the content found under the name too, which the replacement
/// changes at once, for the user's tools as well: naming the target does not answer that.
///
/// A link inside a directory of `closed`, the ones an entry masks, cannot be replaced.
fn guard_links(
    root: &Path,
    field: &str,
    links: &Links,
    closed: &HashSet<&Path>,
    warnings: &mut Vec<String>,
) {
    let deny = field == "deny";
    let shown = |path: &Path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string()
    };
    let mut told = Told::of(field);
    for (entry, through) in &links.through {
        let mut open = through.iter().filter(|(link, target)| {
            !link.ancestors().any(|dir| closed.contains(dir))
                && !(deny && target.ancestors().any(|dir| links.named.contains(dir)))
        });
        let Some((link, target)) = open.next() else {
            continue;
        };
        let (link, target) = (shown(link), shown(target));
        let others = match open.count() {
            0 => String::new(),
            more => format!(" (and {more} more the same way)"),
        };
        let so = if deny {
            "replace it, and the next launch would then leave open what it leads to. Name that \
             path in `[fs] deny` too"
        } else {
            "put another file there, which your tools and the next launch would read. Replace the \
             link with what it leads to"
        };
        told.tell(
            "reached through a symbolic link that nothing holds in place",
            || {
                let entry = shown_entry(entry);
                format!(
                    "`[fs] {field}` entry `{entry}`: `{link}` is reached through a symbolic link \
                     that nothing holds in place: the cage can {so}: `{target}`{others}"
                )
            },
        );
    }
    told.finish(warnings);
}

/// The repository the project's `.git` file names, for a look at its index alone, or `None` when it
/// names none. Nothing is held or refused on what it says ([`git_file_repo`] is what does).
fn pointed_repo(reach: &Reach) -> Option<GitRepo> {
    let work_tree = reach.project().to_path_buf();
    let dir = gitfile_target(&work_tree.join(".git")).ok()??;
    let common = git_common_dir(reach, &dir).ok()?;
    Some(GitRepo {
        dir,
        common,
        work_tree,
    })
}

/// Warn when a masked path is tracked by git, and say what to do about it: a line with its command
/// for each of the first [`ENTRIES_NAMED`], and how many others there are.
///
/// This is the one interaction that turns a mask into a broken workflow: git compares the worktree
/// against its index, a masked file reads as modified and unreadable, and `git commit` then fails
/// **wholesale** — the agent cannot commit anything at all. Nothing is corrupted (the content and
/// the history are intact), but the session is unusable until the mask goes away. A masked
/// directory reads as empty instead: a commit succeeds, and the files git tracks under it read as
/// deleted, so an `add -A` stages a removal the agent never made.
///
/// `git update-index --skip-worktree` is the cure, and it composes exactly: the mask still closes
/// the file, `git status` reads clean, and a commit of everything else succeeds. The index holds
/// files alone and git refuses the flag on a directory, so for one the command names every file
/// tracked under it. sbx never runs it
/// — it is a local flag on the user's own clone, and a launcher that silently reconfigured a
/// repository would be a worse surprise than the warning.
///
/// The flag has no bearing on what is committed already: git keeps the content in its objects,
/// which the mask does not close, and the cage's own git reads it back. The warning says so ahead
/// of the entry and the path, since a launch cuts a long one short.
///
/// `repo` is the repository whose index lists the project's files, which a linked worktree and a
/// submodule keep outside the project.
fn guard_git_tracked(root: &Path, repo: &GitRepo, denied: &[Masked], warnings: &mut Vec<String>) {
    if denied.is_empty() {
        return;
    }
    let Some(tracked) = git_tracked_paths(repo) else {
        return;
    };
    // How many are tracked: one line for each of the first, which holds the command for it.
    let mut found = 0;
    let mut tell = |line: &dyn Fn() -> String| {
        found += 1;
        if found <= ENTRIES_NAMED {
            warnings.push(line());
        }
    };
    for m in denied {
        // The index holds paths relative to the repository root, with `/` separators and no
        // trailing slash on a directory (git tracks files, so a masked directory matches by prefix).
        let Ok(rel) = m.path.strip_prefix(root) else {
            continue;
        };
        let Some(rel) = rel.to_str() else { continue };
        let path = crate::config::view::shell_word(rel);
        if m.is_dir {
            let prefix = format!("{rel}/");
            let holds_tracked = tracked
                .range(prefix.clone()..)
                .next()
                .is_some_and(|t| t.starts_with(&prefix));
            if holds_tracked {
                tell(&|| {
                    format!(
                        "`[fs] deny` closes a directory git tracks files in, not what is committed \
                         of it, which `git show` reads from git's objects: `{}`. And git in the \
                         cage reads those files as deleted, so a `git add -A` there stages their \
                         removal, until you run `git --literal-pathspecs ls-files -z -- {path} | \
                         xargs -0 git update-index --skip-worktree` in this project: they stay \
                         closed and git leaves them alone",
                        m.shown_entry()
                    )
                });
            }
        } else if tracked.contains(rel) {
            tell(&|| {
                format!(
                    "`[fs] deny` closes a file git tracks, not what is committed of it, which \
                     `git show` reads from git's objects: `{}`. And every `git commit` in the cage \
                     fails, not just one touching it, until you run `git update-index \
                     --skip-worktree {path}` in this project: the file stays closed and commits \
                     succeed",
                    m.shown_entry()
                )
            });
        }
    }
    let more = found.saturating_sub(ENTRIES_NAMED);
    if more > 0 {
        warnings.push(format!(
            "`[fs] deny` closes {more} more paths git tracks, each of which takes the same command"
        ));
    }
}

/// The paths the index of `repo` lists *and git still compares against the worktree*, read directly
/// from the file.
///
/// Read rather than asked, deliberately: running `git` here would execute git's own configuration,
/// and this launcher is pointed at a project it treats as untrusted — `core.fsmonitor` alone turns
/// a status query into "run this program". Reading the index is the same answer with no execution.
///
/// The index is read as [`read_git_index`] reads it. An unreadable, oversized, sparse or malformed
/// index yields `None`, and the guard simply does not fire — it is an aid, not a gate.
fn git_tracked_paths(repo: &GitRepo) -> Option<BTreeSet<String>> {
    read_git_index(&repo.dir, &repo.common)
        .ok()?
        .map(tracked_paths)
}

/// The path list out of a git index's entries.
///
/// A path flagged `skip-worktree` is deliberately **left out**. That flag is the cure this guard
/// recommends, and it works: with it set, git stops comparing the path against the worktree, so the
/// mask no longer breaks commits. Reporting the path anyway would leave the warning standing after
/// the user did exactly what it asked, which is the fastest way to teach someone to ignore it.
fn tracked_paths(entries: Vec<IndexEntry>) -> BTreeSet<String> {
    entries
        .into_iter()
        .filter(|entry| !entry.skip_worktree)
        .map(|entry| String::from_utf8_lossy(&entry.path).into_owned())
        .collect()
}

/// The length of an object name in a repository that keeps SHA-1 names, git's default.
const SHA1_LEN: usize = 20;

/// The length of an object name in a repository whose `extensions.objectFormat` is `sha256`.
const SHA256_LEN: usize = 32;

/// The mode git records for a gitlink: a submodule's commit, whose directory holds a repository.
const GITLINK_MODE: u32 = 0o160000;

/// The mode git records for a directory whose files a sparse index leaves out: their tree, in place
/// of an entry for each of them.
const SPARSE_DIR_MODE: u32 = 0o040000;

/// The part of an index entry's mode git tells what the entry is by, whatever the rest holds.
const MODE_KIND: u32 = 0o170000;

/// One entry of a git index, as far as the checks here read it.
struct IndexEntry {
    path: Vec<u8>,
    mode: u32,
    skip_worktree: bool,
}

/// The largest repository configuration read for its object format ([`repository_hash_len`]):
/// git reads one of any size, and one past this refuses the launch rather than being guessed at.
const GIT_CONFIG_MAX: u64 = 16 * 1024 * 1024;

/// How long the object names of the repository whose common directory is `common` are, from its
/// own configuration ([`object_format_is_sha256`]): SHA-256's or SHA-1's, git's default, which a
/// missing configuration keeps.
///
/// Guessing wrong is no refusal: an index read with the other length can still parse, into paths
/// that name nothing, and the submodules it names would go unprotected without a word. So the file
/// is read as git reads it for this, following a link but without waiting on a FIFO, the type
/// checked on the descriptor; one that cannot be read in full is an error, which is not of kind
/// `InvalidData` and names the file.
fn repository_hash_len(common: &Path) -> io::Result<usize> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let config = common.join("config");
    let named =
        |e: &dyn std::fmt::Display| io::Error::other(format!("`{}`: {e}", config.display()));
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&config)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SHA1_LEN),
        Err(e) => return Err(named(&e)),
    };
    let meta = file.metadata().map_err(|e| named(&e))?;
    if !meta.is_file() || meta.len() > GIT_CONFIG_MAX {
        return Err(named(&format!(
            "not a regular file of at most {GIT_CONFIG_MAX} bytes"
        )));
    }
    let mut body = Vec::new();
    file.take(GIT_CONFIG_MAX + 1)
        .read_to_end(&mut body)
        .map_err(|e| named(&e))?;
    if body.len() as u64 > GIT_CONFIG_MAX {
        return Err(named(&format!("larger than {GIT_CONFIG_MAX} bytes")));
    }
    Ok(if object_format_is_sha256(&body) {
        SHA256_LEN
    } else {
        SHA1_LEN
    })
}

/// Whether `config`, a repository's own configuration file, sets `extensions.objectFormat` to
/// `sha256`, as git reads it to know how long the repository's object names are.
///
/// git reads the repository's extensions from this file alone: not through an include, nor from
/// the global or the system configuration, all of which `git config --get` reports too, so asking
/// it would answer SHA-256 for a SHA-1 repository whose user set the key globally (measured, git
/// 2.53). So the file is parsed here as git parses a configuration: `[section]` headers, their
/// name and a key's folded to lower case, a key on a header's line or on its own, `#` and `;`
/// comments, and a value's quotes, escapes, line continuations and surrounding blanks, which are
/// spaces, tabs and carriage returns alone; the last value wins, and git takes `sha256` alone, case
/// by case. A file git could not parse leaves git unable to use the repository at all, and answers
/// `false`.
fn object_format_is_sha256(config: &[u8]) -> bool {
    let text = config.strip_prefix(b"\xef\xbb\xbf").unwrap_or(config);
    let text: Vec<u8> = text
        .iter()
        .enumerate()
        .filter(|&(at, &c)| !(c == b'\r' && text.get(at + 1) == Some(&b'\n')))
        .map(|(_, &c)| c)
        .collect();
    let blank = |c: u8| matches!(c, b' ' | b'\t' | b'\r');
    let mut at = 0;
    let mut section: Vec<u8> = Vec::new();
    let mut sha256 = false;
    while let Some(&c) = text.get(at) {
        at += 1;
        if c == b'\n' || blank(c) {
            continue;
        }
        if c == b'#' || c == b';' {
            while text.get(at).is_some_and(|&c| c != b'\n') {
                at += 1;
            }
            continue;
        }
        if c == b'[' {
            let Some(name) = config_section(&text, &mut at) else {
                return false;
            };
            section = name;
            continue;
        }
        if !c.is_ascii_alphabetic() {
            return false;
        }
        let mut key = vec![c.to_ascii_lowercase()];
        while let Some(&c) = text
            .get(at)
            .filter(|c| c.is_ascii_alphanumeric() || **c == b'-')
        {
            key.push(c.to_ascii_lowercase());
            at += 1;
        }
        while text.get(at).is_some_and(|&c| c == b' ' || c == b'\t') {
            at += 1;
        }
        let value = match text.get(at) {
            None | Some(b'\n') => None,
            Some(b'=') => {
                at += 1;
                let Some(value) = config_value(&text, &mut at) else {
                    return false;
                };
                Some(value)
            }
            Some(_) => return false,
        };
        if section == b"extensions" && key == b"objectformat" {
            let Some(value) = value else {
                return false;
            };
            sha256 = value == b"sha256";
        }
    }
    sha256
}

/// The name of the section whose header opens just before `at` in `text`, past its `[`, folded to
/// lower case, with a subsection's (`[section "sub"]`) after a dot as given; `at` is left past its
/// `]`. `None` for a header git refuses.
fn config_section(text: &[u8], at: &mut usize) -> Option<Vec<u8>> {
    let mut name = Vec::new();
    loop {
        let c = *text.get(*at)?;
        *at += 1;
        match c {
            b']' => return Some(name),
            b' ' | b'\t' | b'\r' => break,
            c if c.is_ascii_alphanumeric() || c == b'-' || c == b'.' => {
                name.push(c.to_ascii_lowercase());
            }
            _ => return None,
        }
    }
    while text
        .get(*at)
        .is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\r'))
    {
        *at += 1;
    }
    if text.get(*at) != Some(&b'"') {
        return None;
    }
    *at += 1;
    name.push(b'.');
    loop {
        let mut c = *text.get(*at)?;
        *at += 1;
        match c {
            b'\n' => return None,
            b'"' => break,
            b'\\' => {
                c = *text.get(*at)?;
                *at += 1;
                if c == b'\n' {
                    return None;
                }
            }
            _ => {}
        }
        name.push(c);
    }
    let close = text.get(*at) == Some(&b']');
    *at += 1;
    close.then_some(name)
}

/// The value that starts at `at` in `text`, past a key's `=`, as git reads it; `at` is left past the
/// line that ends it. `None` for a value git refuses: an open quote at the end of a line, or an
/// escape it does not know.
fn config_value(text: &[u8], at: &mut usize) -> Option<Vec<u8>> {
    let mut value = Vec::new();
    let (mut quoted, mut comment) = (false, false);
    // Where the blanks that may end the value started, as git trims them.
    let mut trim: Option<usize> = None;
    loop {
        let c = text.get(*at).copied().unwrap_or(b'\n');
        *at += 1;
        if c == b'\n' {
            if quoted {
                return None;
            }
            if let Some(len) = trim {
                value.truncate(len);
            }
            return Some(value);
        }
        if comment {
            continue;
        }
        if matches!(c, b' ' | b'\t' | b'\r') && !quoted {
            trim.get_or_insert(value.len());
            if !value.is_empty() {
                value.push(c);
            }
            continue;
        }
        if !quoted && (c == b'#' || c == b';') {
            comment = true;
            continue;
        }
        trim = None;
        match c {
            b'\\' => {
                let escaped = text.get(*at).copied().unwrap_or(b'\n');
                *at += 1;
                match escaped {
                    b'\n' => {}
                    b't' => value.push(b'\t'),
                    b'b' => value.push(0x08),
                    b'n' => value.push(b'\n'),
                    b'\\' | b'"' => value.push(escaped),
                    _ => return None,
                }
            }
            b'"' => quoted = !quoted,
            c => value.push(c),
        }
    }
}

/// A git index blob read in full: its own entries, and the split index extension when it carries
/// one.
struct IndexBlob {
    entries: Vec<IndexEntry>,
    link: Option<SplitLink>,
}

/// What the `link` extension of a split index holds: the name of the shared index its entries are
/// merged with, in hexadecimal, and the EWAH bitmaps of the shared entries it deletes and replaces,
/// each as its compressed words ([`ewah_positions`]).
struct SplitLink {
    shared: String,
    deleted: Vec<u64>,
    replaced: Vec<u64>,
}

/// The entries of the index in the git directory `dir` as git reads them, or `None` when there is
/// none. Its object names are as long as the configuration of the repository whose common
/// directory is `common` says ([`repository_hash_len`]), which is read only for an index that is
/// there.
///
/// A split index, which `core.splitIndex` or `git update-index --split-index` makes, keeps most of
/// its entries in `sharedindex.<name>` beside it, and is merged with it the way git merges them
/// ([`merge_split_index`]). The cage can write both, so each is read as
/// [`super::inspect::read_cage_file`] reads a file it writes, within [`INDEX_MAX`]. An error of kind
/// `InvalidData` says the index is not one this reads in full: one of the two larger than that or
/// not a regular file, a shared index that is missing, or a format this does not know.
fn read_git_index(dir: &Path, common: &Path) -> io::Result<Option<Vec<IndexEntry>>> {
    let not_read = || io::Error::new(io::ErrorKind::InvalidData, "not an index sbx reads in full");
    let Some(data) = super::inspect::read_cage_file(&dir.join("index"), INDEX_MAX)? else {
        return Ok(None);
    };
    let hash_len = repository_hash_len(common)?;
    let blob = parse_git_index_entries(&data, hash_len).ok_or_else(not_read)?;
    // A shared index named by zeros is none, and the entries are the index's own.
    let Some(link) = blob
        .link
        .filter(|link| link.shared.bytes().any(|b| b != b'0'))
    else {
        return Ok(Some(blob.entries));
    };
    let shared = dir.join(format!("sharedindex.{}", link.shared));
    let shared = super::inspect::read_cage_file(&shared, INDEX_MAX)?.ok_or_else(not_read)?;
    let base = parse_git_index_entries(&shared, hash_len)
        .filter(|base| base.link.is_none())
        .ok_or_else(not_read)?;
    merge_split_index(blob.entries, &link, base.entries)
        .map(Some)
        .ok_or_else(not_read)
}

/// The entries git reads from a split index whose own entries are `split`, merged with `shared`,
/// those of the shared index its `link` names, or `None` when they do not fit together, which git
/// refuses too.
///
/// The shared entries `link` deletes are dropped. Each one it replaces takes the mode and the flags
/// of the next of the first entries of `split`, which git writes without a path, the path staying
/// the shared entry's. The rest of `split` is added.
fn merge_split_index(
    split: Vec<IndexEntry>,
    link: &SplitLink,
    shared: Vec<IndexEntry>,
) -> Option<Vec<IndexEntry>> {
    let deleted = ewah_positions(&link.deleted, shared.len())?;
    let replaced = ewah_positions(&link.replaced, shared.len())?;
    let mut merged: Vec<Option<IndexEntry>> = shared.into_iter().map(Some).collect();
    let mut split = split.into_iter();
    for at in replaced {
        let entry = split.next()?;
        let base = merged.get_mut(at)?.as_mut()?;
        if !entry.path.is_empty() {
            return None;
        }
        base.mode = entry.mode;
        base.skip_worktree = entry.skip_worktree;
    }
    for at in deleted {
        *merged.get_mut(at)? = None;
    }
    Some(merged.into_iter().flatten().chain(split).collect())
}

/// The positions an EWAH bitmap sets, in increasing order, from its compressed `words`, or `None`
/// when one is at or past `limit`, the number of entries of the shared index it marks, which git
/// refuses as well.
///
/// Each marker word holds a bit repeated over a run of 64-bit words (bit 0, and the run's length in
/// words in the next 32 bits) and, in its top 31 bits, how many literal words follow it, read from
/// their lowest bit up. A run of set bits is checked against `limit` before it is expanded, so the
/// work stays bounded by the words themselves.
fn ewah_positions(words: &[u64], limit: usize) -> Option<Vec<usize>> {
    let mut out = Vec::new();
    let mut pos: usize = 0;
    let mut at = 0;
    while let Some(&marker) = words.get(at) {
        at += 1;
        let run = usize::try_from((marker >> 1) & 0xffff_ffff)
            .ok()?
            .checked_mul(64)?;
        let literals = usize::try_from(marker >> 33).ok()?;
        let end = pos.checked_add(run)?;
        if marker & 1 != 0 {
            if end > limit {
                return None;
            }
            out.extend(pos..end);
        }
        pos = end;
        for &word in words.get(at..at.checked_add(literals)?)? {
            for bit in (0..64).filter(|bit| word >> bit & 1 != 0) {
                let set = pos.checked_add(bit)?;
                if set >= limit {
                    return None;
                }
                out.push(set);
            }
            pos = pos.checked_add(64)?;
        }
        at += literals;
    }
    Some(out)
}

/// The `link` extension's `body`: the shared index's name, `hash_len` bytes, then the deletion
/// bitmap and the replacement bitmap as git serializes them ([`ewah_words`]).
fn split_link(body: &[u8], hash_len: usize) -> Option<SplitLink> {
    let shared = crate::plugins::catalogue::to_hex(body.get(..hash_len)?);
    let (deleted, used) = ewah_words(body.get(hash_len..)?)?;
    let (replaced, _) = ewah_words(body.get(hash_len.checked_add(used)?..)?)?;
    Some(SplitLink {
        shared,
        deleted,
        replaced,
    })
}

/// The compressed words of the EWAH bitmap git serializes at the start of `data`, and how many bytes
/// it takes: its size in bits and its count of 64-bit words on 32 bits each, the words, then the
/// 32-bit position of its last marker word, all big-endian.
fn ewah_words(data: &[u8]) -> Option<(Vec<u64>, usize)> {
    let count = usize::try_from(u32::from_be_bytes(data.get(4..8)?.try_into().ok()?)).ok()?;
    let end = count.checked_mul(8)?.checked_add(12)?;
    let words = data
        .get(8..end - 4)?
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(word);
            u64::from_be_bytes(bytes)
        })
        .collect();
    Some((words, end))
}

/// The longest path an index entry is read with: Linux's `PATH_MAX`, past which no path git checks
/// out can be opened.
const INDEX_PATH_MAX: usize = 4096;

/// How many bytes of paths an index is read with, per byte of the index. A version-4 entry may
/// keep the whole previous path and add a byte, so its paths are otherwise bounded by the square
/// of the index. A real one spells 0.38 of its own size for this crate's repository at version
/// 4, and a tree of files 300 and 400 bytes deep whose names differ in their last few bytes 4.5
/// and 5.9: sixteen leaves room for paths near a kilobyte while the memory stays linear.
const INDEX_PATH_BYTES_PER_BYTE: usize = 16;

/// The entries of a git index blob whose object names are `hash_len` bytes long, with its split
/// index extension, or `None` when the blob is not an index this reads in full.
///
/// Versions 2 and 3 pad each entry to a multiple of 8 bytes; version 4, which git writes when a
/// repository asks for it and which `git update-index --index-version 4` switches any index to,
/// writes each path as the length it strips from the previous one and the rest. A split index keeps
/// most of its entries in a shared index of its own, which the `link` extension names
/// ([`read_git_index`]).
///
/// The paths are held within [`INDEX_PATH_MAX`] each and [`INDEX_PATH_BYTES_PER_BYTE`] times the
/// blob together: an index the cage wrote to spell more is one this does not read in full.
///
/// Nor is one that git would read other entries from, since a gitlink among those would go unseen:
/// - an entry whose flags count another length than its path's, which git goes by to find the next
///   entry, and the path's end only when the count is at its largest;
/// - a directory a sparse index keeps in place of its files, whose tree may hold a gitlink git
///   finds when it reads it, and any extension git refuses to go on without knowing;
/// - offsets of the entries, or of the first extension, other than where the entries and the
///   extensions follow one another ([`block_offsets_fit`], [`extensions_start_at`]): git reads
///   from those offsets instead when `index.threads` has it read in parallel.
fn parse_git_index_entries(data: &[u8], hash_len: usize) -> Option<IndexBlob> {
    if data.len() < 12 || &data[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes(data[4..8].try_into().ok()?);
    if !matches!(version, 2..=4) {
        return None;
    }
    let count = u32::from_be_bytes(data[8..12].try_into().ok()?) as usize;
    let mut out = Vec::new();
    let mut previous: Vec<u8> = Vec::new();
    let mut pos = 12;
    // What the paths read so far hold, against what an index of this size may spell.
    let mut held: usize = 0;
    let ceiling = data.len().saturating_mul(INDEX_PATH_BYTES_PER_BYTE);
    // Where each entry starts, and whether its path is spelled without the previous one's.
    let mut starts: Vec<(usize, bool)> = Vec::new();
    for _ in 0..count {
        let start: usize = pos;
        // Ten 4-byte fields, the fifth being the mode, then the object name, then the flags whose
        // bit 0x4000 says a second pair follows (version 3's extended flags).
        let mode_at = start.checked_add(24)?;
        let flags_at = start.checked_add(40)?.checked_add(hash_len)?;
        if flags_at + 2 > data.len() {
            return None;
        }
        let mode = u32::from_be_bytes(data[mode_at..mode_at + 4].try_into().ok()?);
        if mode & MODE_KIND == SPARSE_DIR_MODE {
            return None;
        }
        let flags = u16::from_be_bytes(data[flags_at..flags_at + 2].try_into().ok()?);
        let mut name_at = flags_at + 2;
        // Bit 0x4000 of the extended flags is `skip-worktree`, which git sets on `update-index
        // --skip-worktree`.
        let mut skip_worktree = false;
        if flags & 0x4000 != 0 {
            if name_at + 2 > data.len() {
                return None;
            }
            let extended = u16::from_be_bytes(data[name_at..name_at + 2].try_into().ok()?);
            skip_worktree = extended & 0x4000 != 0;
            name_at += 2;
        }
        let mut whole = true;
        let path = if version == 4 {
            let (strip, used) = index_varint(data.get(name_at..)?)?;
            name_at += used;
            let end = name_at + data.get(name_at..)?.iter().position(|&b| b == 0)?;
            let mut path = previous[..previous.len().checked_sub(strip)?].to_vec();
            whole = path.is_empty();
            path.extend_from_slice(&data[name_at..end]);
            pos = end + 1;
            path
        } else {
            // Entries are padded with NULs to a multiple of 8 from their own start.
            let end = name_at + data.get(name_at..)?.iter().position(|&b| b == 0)?;
            pos = start + (end + 1 - start).div_ceil(8) * 8;
            data[name_at..end].to_vec()
        };
        if pos > data.len() || path.len() > INDEX_PATH_MAX {
            return None;
        }
        // The 12-bit length in the flags saturates, and the NUL is then the authority.
        let counted = usize::from(flags & 0xfff);
        if counted != 0xfff && counted != path.len() {
            return None;
        }
        starts.push((start, whole));
        held = held.checked_add(path.len())?;
        if held > ceiling {
            return None;
        }
        previous.clone_from(&path);
        out.push(IndexEntry {
            path,
            mode,
            skip_worktree,
        });
    }
    // The extensions run from the last entry to the checksum: four bytes of signature and four of
    // length each.
    let body_end = data.len().saturating_sub(hash_len);
    if !extensions_start_at(&data[..body_end], pos, hash_len) {
        return None;
    }
    let mut link = None;
    while pos + 8 <= body_end {
        let size = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        let next = pos.checked_add(8)?.checked_add(size)?;
        match &data[pos..pos + 4] {
            b"link" if link.is_none() => {
                link = Some(split_link(data.get(pos + 8..next)?, hash_len)?);
            }
            b"IEOT" if !block_offsets_fit(data.get(pos + 8..next)?, &starts) => return None,
            // git passes over an extension it does not know only when an upper-case letter opens
            // its name.
            name if !name[0].is_ascii_uppercase() => return None,
            _ => {}
        }
        pos = next;
    }
    Some(IndexBlob { entries: out, link })
}

/// Whether the `body` of the `IEOT` extension, which has git read the entries in blocks at the
/// offsets it lists, lists the entries read one after another: each block starts where the
/// next entry does, with a path spelled whole (`starts`), and together they hold every entry.
fn block_offsets_fit(body: &[u8], starts: &[(usize, bool)]) -> bool {
    let number = |at: &[u8; 4]| usize::try_from(u32::from_be_bytes(*at)).unwrap_or(usize::MAX);
    let Some((version, blocks)) = body.split_first_chunk::<4>() else {
        return false;
    };
    let (blocks, rest) = blocks.as_chunks::<8>();
    if number(version) != 1 || blocks.is_empty() || !rest.is_empty() {
        return false;
    }
    let mut read = 0;
    for block in blocks {
        let Some((offset, count)) = block
            .split_first_chunk::<4>()
            .and_then(|(offset, count)| Some((number(offset), number(count.first_chunk()?))))
        else {
            return false;
        };
        if count == 0 || starts.get(read) != Some(&(offset, true)) {
            return false;
        }
        read = read.saturating_add(count);
    }
    read == starts.len()
}

/// Whether the `EOIE` extension git looks for at the very end of the index, `body` being the index
/// without its checksum, gives `entries_end` as the place where the extensions start; `true` when
/// there is none there. git reads the extensions from that place, and the extension's own hash
/// covers their names and sizes only, so another place it named would have git read others.
///
/// It is looked for where git looks, back from the end: git counts a SHA-1 in its size whatever
/// the repository names its objects by, and writes a hash of `hash_len` bytes.
fn extensions_start_at(body: &[u8], entries_end: usize, hash_len: usize) -> bool {
    [SHA1_LEN, hash_len].iter().all(|hash| {
        let named = body
            .len()
            .checked_sub(12 + hash)
            .and_then(|at| body[at..].first_chunk::<12>());
        match named {
            Some([b'E', b'O', b'I', b'E', _, _, _, _, offset @ ..]) => {
                usize::try_from(u32::from_be_bytes(*offset)) == Ok(entries_end)
            }
            _ => true,
        }
    })
}

/// git's offset varint, which index version 4 writes the stripped length in, and how many bytes
/// it took.
fn index_varint(data: &[u8]) -> Option<(usize, usize)> {
    let mut used = 0;
    let mut byte = *data.get(used)?;
    used += 1;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        byte = *data.get(used)?;
        used += 1;
        value = value
            .checked_add(1)?
            .checked_mul(0x80)?
            .checked_add(usize::from(byte & 0x7f))?;
    }
    Some((value, used))
}

/// The gitlinks of `repo`'s index, as directories of its work tree: where the host's git looks for a
/// submodule's repository, whether or not `.gitmodules` names it. `Ok` and empty when there is no
/// index; `Err` with the reason when there is one this cannot read in full, so the caller decides
/// whether that stops the launch.
///
/// Read rather than asked, for the reason [`git_tracked_paths`] gives: listing the index through
/// git runs what its configuration names. git writes a gitlink's path as plain names below the
/// work tree, and follows any other one it reads: one that is absolute, opens with `./` or holds
/// a `..` is an `Err`, and an empty one, which leads nowhere, is left out.
fn gitlinks(repo: &GitRepo) -> Result<Vec<PathBuf>, String> {
    use std::os::unix::ffi::OsStrExt;
    let index = repo.dir.join("index");
    let entries = match read_git_index(&repo.dir, &repo.common) {
        Ok(entries) => entries.unwrap_or_default(),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(format!(
                "`{}` is not an index sbx reads in full (larger than {} MiB, spelling paths past \
                 what its size allows, split from a shared index sbx cannot read, sparse, or of \
                 another format), so the submodules whose repositories git reads cannot be found. \
                 A sparse one you turned on yourself is written in full by `git sparse-checkout \
                 reapply --no-sparse-index`. \
                 {GIT_WRITABLE_HINT}",
                index.display(),
                INDEX_MAX / (1024 * 1024)
            ));
        }
        Err(e) => return Err(git_unreadable("read", &index, &e)),
    };
    let mut links = Vec::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.mode & MODE_KIND == GITLINK_MODE)
    {
        let rel = Path::new(std::ffi::OsStr::from_bytes(&entry.path));
        if !rel
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!(
                "`{}` names a submodule at `{}`, a path git does not write there and follows all \
                 the same, so the repository your git reads for it cannot be held. Remove the \
                 index and run `git reset`, which writes it again from the last commit and \
                 unstages what was staged, then launch again. {GIT_WRITABLE_HINT}",
                index.display(),
                rel.display()
            ));
        }
        if !entry.path.is_empty() {
            links.push(repo.work_tree.join(rel));
        }
    }
    Ok(links)
}

/// The binds that realise this expansion in the agent's cage.
///
/// Emitted among the launcher-injected binds, which land **after** the structural mounts — the
/// project included. Order is the whole mechanism: a mask emitted before the project mount would be
/// covered by it, which is exactly why a `binds` entry aimed inside the project cannot mask
/// anything today.
///
/// `project_writable` is whether the project itself is mounted read-write. The directories that
/// hold the masks in place ([`holding_dirs`]) inside the project are bound only then: in a
/// read-only project nothing can be renamed, and a read-write bind of one of its directories would
/// reopen it to writes. Those in a read-write bind are bound either way, since the bind is.
pub(crate) fn agent_binds(
    expanded: &Expanded,
    decoys: &Decoys,
    project_writable: bool,
) -> Vec<ExtraBind> {
    let mut out = Vec::with_capacity(expanded.count());
    // The held directories first, so every mask lands inside the directories already held above it
    // rather than being covered by one laid after it. A read-write bind is left out where the
    // project is mounted read-only, since it would reopen what that mount closes.
    let rebound = |dir: &PathBuf| ExtraBind {
        src: dir.clone(),
        dest: dir.clone(),
        writable: true,
    };
    out.extend(
        expanded
            .pins
            .iter()
            .filter(|dir| project_writable || !expanded.reach.in_project(dir))
            .map(rebound),
    );
    // Then `readonly`, then `deny`. The two can legitimately nest the one way round that is left
    // after the expansion drops the other (`readonly = [".git/"]` with `deny = [".git/config"]`),
    // and the later mount is the one that wins — so the closed path has to be applied over the
    // merely-protected one, never under it.
    for m in &expanded.readonly {
        // Its own path, re-bound read-only over itself: the content is the real one, and the mount
        // is what refuses the write.
        out.push(ExtraBind {
            src: m.path.clone(),
            dest: m.path.clone(),
            writable: false,
        });
    }
    // A submodule's repository is reopened after the read-only `modules` directory holding it, and
    // the masks inside it land after it.
    out.extend(
        expanded
            .reopened
            .iter()
            .filter(|dir| project_writable || !expanded.reach.in_project(dir))
            .map(rebound),
    );
    for m in &expanded.denied {
        out.push(ExtraBind {
            src: if m.is_dir {
                decoys.dir.clone()
            } else {
                decoys.file.clone()
            },
            dest: m.path.clone(),
            writable: false,
        });
    }
    // Shallow to deep, the order above kept between binds at one depth: a bind covers everything
    // laid below it before, so each has to come after every bind above it. Of the binds this
    // emits, one only ever lies under a shallower one.
    out.sort_by_key(|b| b.dest.components().count());
    out
}

/// The mounts of `binds`, which [`agent_binds`] made, as the keeper of a running cage is told them
/// ([`super::maskkeeper`]): a directory held in place is bound writable over itself, a read-only
/// path read-only over itself, and a denied one is covered by something else.
pub(crate) fn kept(binds: &[ExtraBind]) -> Vec<super::maskkeeper::KeptMask> {
    use super::maskkeeper::{Keeps, KeptMask};
    binds
        .iter()
        .map(|bind| KeptMask {
            path: bind.dest.clone(),
            keeps: match (bind.src == bind.dest, bind.writable) {
                (true, true) => Keeps::Held,
                (true, false) => Keeps::ReadOnly,
                (false, _) => Keeps::Denied,
            },
        })
        .collect()
}

/// The mounts that realise this expansion in a task's cage, minus what the task's `unmask` lifts.
///
/// Only `deny` is carried. A task cage binds the project **read-only** already, so every `readonly`
/// entry is redundant there — re-emitting it would cost a mount to restate what the cage's shape
/// says.
///
/// The expansion is the launch's, and the project goes on changing on the host. A path that is not
/// there any more gets no mount: there is nothing to close, and nowhere to mount in a project that
/// is read-only, so the whole cage would be refused for it. One that changed between a file and a
/// directory is covered as what it is now. Whatever else its path answers, a symbolic link in its
/// place included, the mount is asked for: a mount that cannot be laid refuses the cage.
///
/// Returns the mounts and the entries of `unmask` that lifted nothing: an entry naming a path no
/// mask covers is a warning and no more, because it grants nothing — the path it names is either
/// already open or does not exist. Making it fatal would let an untrusted project's edit to the
/// `[fs] deny` list turn a working task declaration into a failed launch.
pub(crate) fn task_mounts(
    expanded: &Expanded,
    decoys: &Decoys,
    project: &Path,
    unmask: &[String],
) -> (Vec<Mount>, Vec<String>) {
    let mounts = closed_to_task(expanded, project, unmask)
        .into_iter()
        .filter_map(|m| {
            let is_dir = match std::fs::symlink_metadata(&m.path) {
                Ok(now) => now.is_dir(),
                Err(e) if names_nothing(&e) => return None,
                Err(_) => m.is_dir,
            };
            Some(Mount::RoBind {
                src: match is_dir {
                    true => decoys.dir.clone(),
                    false => decoys.file.clone(),
                },
                dest: m.path.clone(),
            })
        })
        .collect();
    let unused = unmask
        .iter()
        .filter(|entry| !lifts_anything(expanded, project, entry))
        .map(|entry| {
            format!(
                "`unmask` entry `{entry}` names no `[fs] deny` path — it lifts nothing, and that \
                 path stays closed to this task"
            )
        })
        .collect();
    (mounts, unused)
}

/// Whether `e`, from looking a path up, says that nothing is there: its last name is missing, or a
/// name on the way is, or is a file.
fn names_nothing(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    matches!(e.kind(), NotFound | NotADirectory)
}

/// The masks a task keeps: those its `unmask` lifts nothing of.
pub(crate) fn closed_to_task<'a>(
    expanded: &'a Expanded,
    project: &Path,
    unmask: &[String],
) -> Vec<&'a Masked> {
    let lifted = lift_paths(expanded, project, unmask);
    expanded
        .denied
        .iter()
        .filter(|m| !lifted.contains(&m.path))
        .collect()
}

/// The masked paths a task's `unmask` list lifts: the intersection of what the entries name with
/// what is actually masked. The intersection is the rule — `unmask` lifts a mask, it never exposes
/// anything the `[fs] deny` list did not already close, which is what keeps it from being a second
/// `binds` without that field's gate.
pub(crate) fn lift_paths(
    expanded: &Expanded,
    project: &Path,
    unmask: &[String],
) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    for entry in unmask {
        for m in &expanded.denied {
            if entry_names(project, entry, &m.path) {
                out.insert(m.path.clone());
            }
        }
    }
    out
}

/// Whether one `unmask` entry lifts at least one mask, for the "this entry did nothing" warning.
fn lifts_anything(expanded: &Expanded, project: &Path, entry: &str) -> bool {
    expanded
        .denied
        .iter()
        .any(|m| entry_names(project, entry, &m.path))
}

/// Whether an entry (in the `[fs]` grammar) names a given masked path.
///
/// Matching is on the path, not on the text of the `deny` entry that produced it, so a task can
/// lift one file out of a mask written as a wildcard: `deny = ["certs/*.pem"]` with
/// `unmask = ["certs/client.pem"]` opens that one certificate to that one task.
fn entry_names(project: &Path, entry: &str, path: &Path) -> bool {
    let body = entry.trim_end_matches('/');
    let Ok(rel) = path.strip_prefix(project) else {
        return false;
    };
    let Some(rel) = rel.to_str() else {
        return false;
    };
    let (pattern_parts, rel_parts): (Vec<&str>, Vec<&str>) =
        (body.split('/').collect(), rel.split('/').collect());
    if pattern_parts.len() != rel_parts.len() {
        return false;
    }
    pattern_parts
        .iter()
        .zip(rel_parts.iter())
        .all(|(p, r)| matches_component(p, r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::PermissionsExt;

    /// The arguments of a `git` command as OS strings, so a literal and a fixture path stand side by
    /// side and the path reaches git as the bytes it is, whatever the fixture root is called.
    macro_rules! git_args {
        ($($arg:expr),* $(,)?) => {
            [$(AsRef::<OsStr>::as_ref($arg)),*]
        };
    }

    /// `prefix`, the bytes of `path`, then a newline: a line of a git file that names a path (a
    /// `.git` file's `gitdir:`, a `commondir`, a worktree's `gitdir`), as the bytes git writes.
    fn path_line(prefix: &str, path: &Path) -> Vec<u8> {
        use std::os::unix::ffi::OsStrExt as _;
        [prefix.as_bytes(), path.as_os_str().as_bytes(), b"\n"].concat()
    }

    /// A project with a key, a certificate directory and an ordinary file.
    fn project(tmp: &TmpDir) -> PathBuf {
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(root.join("certs")).unwrap();
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        std::fs::write(root.join("prod.key"), b"SECRET").unwrap();
        std::fs::write(root.join("certs/server.pem"), b"CERT").unwrap();
        std::fs::write(root.join("certs/client.pem"), b"CERT2").unwrap();
        std::fs::write(root.join("secrets/token"), b"TOKEN").unwrap();
        std::fs::write(root.join("main.rs"), b"fn main() {}").unwrap();
        root
    }

    fn policy(deny: &[&str], readonly: &[&str]) -> FsPolicy {
        FsPolicy {
            deny: deny.iter().map(|s| s.to_string()).collect(),
            readonly: readonly.iter().map(|s| s.to_string()).collect(),
            ..FsPolicy::default()
        }
    }

    /// What a wildcard names is weighed before the ceiling refuses it, and the cage may have filled
    /// the directory it reads: the launch waits for the paths to be counted, not for each of them
    /// to be searched for among the others. A path under a denied directory still costs nothing.
    ///
    /// The bound is far above what the counting takes and far below what a search per path does.
    #[test]
    fn a_wildcard_over_a_directory_the_cage_filled_is_weighed_without_a_search_per_path() {
        const FILLED: usize = 10_000;
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["files", "dirs"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        for i in 0..FILLED {
            std::fs::write(root.join(format!("files/{i}")), b"").unwrap();
            std::fs::create_dir(root.join(format!("dirs/{i}"))).unwrap();
        }
        let (files, dirs) = (&["files/*"][..], &["dirs/*"][..]);
        for (deny, readonly, masks) in [
            (files, &[][..], FILLED),
            (dirs, &[][..], FILLED),
            (&[][..], files, FILLED),
            (&[][..], dirs, FILLED),
            (files, dirs, 2 * FILLED),
            (&["dirs/", "dirs/*"][..], &["dirs/*"][..], 1),
        ] {
            let started = Instant::now();
            let e = expand(&root, &policy(deny, readonly), &[], None);
            let took = started.elapsed();
            let found = e.denied.len() + e.readonly.iter().filter(|m| !m.builtin).count();
            assert_eq!(found, masks, "deny {deny:?}, readonly {readonly:?}");
            assert_eq!(
                e.refused.is_some_and(|why| why.contains("is the ceiling")),
                masks > MASK_MAX,
                "deny {deny:?}, readonly {readonly:?}"
            );
            assert!(
                took < Duration::from_secs(10),
                "deny {deny:?}, readonly {readonly:?}: {took:?}"
            );
        }
    }

    /// The coverage rule answers for a path *under* a denied directory, not only for the paths the
    /// expansion listed.
    ///
    /// That is the whole point of a denied directory: the cage sees an empty one, so a file created
    /// there later in the session is unreachable too. A rule that only compared against the listed
    /// paths would report a name that does not exist yet as open, which is the opposite of what the
    /// mount does.
    #[test]
    fn covering_answers_for_a_path_under_a_denied_directory() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let out = expand(&root, &policy(&["secrets/"], &[]), &[], None);
        assert!(out.refused.is_none(), "{:?}", out.refused);

        let listed = out.covering(&root.join("secrets"));
        assert!(matches!(listed, Some(Cover::Denied(_))), "{listed:?}");
        let inside = out.covering(&root.join("secrets/token"));
        assert!(matches!(inside, Some(Cover::Denied(_))), "{inside:?}");
        // Nothing bears this name on disk; the empty directory covers it all the same.
        let future = out.covering(&root.join("secrets/written-later"));
        assert!(matches!(future, Some(Cover::Denied(_))), "{future:?}");
        assert!(out.covering(&root.join("main.rs")).is_none());
    }

    /// Where a denied file sits inside a read-only directory, the answer is the deny.
    ///
    /// `agent_binds` emits `readonly` first and `deny` second, and the later mount wins, so any
    /// other answer here would describe a cage that is not the one a launch builds. Written as a
    /// pair — the sibling under the same read-only directory must still read as read-only — so the
    /// test cannot pass by reporting `Denied` for everything.
    #[test]
    fn covering_lets_deny_win_inside_a_readonly_directory() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let out = expand(
            &root,
            &policy(&["certs/server.pem"], &["certs/"]),
            &[],
            None,
        );
        assert!(out.refused.is_none(), "{:?}", out.refused);

        let denied = out.covering(&root.join("certs/server.pem"));
        assert!(matches!(denied, Some(Cover::Denied(_))), "{denied:?}");
        let sibling = out.covering(&root.join("certs/client.pem"));
        assert!(matches!(sibling, Some(Cover::ReadOnly(_))), "{sibling:?}");
    }

    /// A path the cage can replace is told from one a mount holds, a directory above it included:
    /// a name no entry covers, one that is not there yet, a link whose own directory is not held,
    /// and a `..` out of such a directory leave it open. Outside the project nothing is.
    #[test]
    fn a_path_of_the_project_is_left_open_unless_every_name_on_its_way_is_held() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["bin", "tools", "a"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        let outside = tmp.path().join("outside");
        for file in [
            root.join("bin/held"),
            root.join("bin/free"),
            root.join("tools/run"),
            outside.clone(),
        ] {
            std::fs::write(file, "").unwrap();
        }
        for (link, target) in [
            ("to-held", "bin/held"),
            ("tools/inner", "run"),
            ("tools/loose", "../bin/free"),
            ("out", "../outside"),
        ] {
            std::os::unix::fs::symlink(target, root.join(link)).unwrap();
        }
        let masks = expand(&root, &policy(&[], &["bin/held", "tools/"]), &[], None);
        assert!(masks.refused.is_none(), "{:?}", masks.refused);
        for (path, open) in [
            ("bin/held", false),
            ("tools/run", false),
            ("tools/not-there-yet", false),
            ("tools/inner", false),
            ("../outside", false),
            ("bin/free", true),
            ("bin/not-there-yet", true),
            ("to-held", true),
            ("tools/loose", true),
            ("out", true),
            ("a/../bin/held", true),
        ] {
            assert_eq!(
                masks.leaves_open(&root, &root.join(path)),
                open,
                "{path}: {masks:?}"
            );
        }
        assert!(!masks.leaves_open(&root, &outside));
        let none = Expanded::default();
        assert!(none.leaves_open(&root, &root.join("bin/held")));
        assert!(!none.leaves_open(&root, &outside));
    }

    /// The entry that decides comes back with the verdict, so a caller can name what to edit.
    #[test]
    fn covering_names_the_entry_that_decides() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let out = expand(&root, &policy(&["*.key"], &[]), &[], None);
        assert!(out.refused.is_none(), "{:?}", out.refused);

        match out.covering(&root.join("prod.key")) {
            Some(Cover::Denied(m)) => assert_eq!(m.pattern, "*.key"),
            other => panic!("{other:?}"),
        }
    }

    /// A project root that does not resolve refuses the launch instead of dropping every mask.
    ///
    /// Everything the expansion does resolves against that root, so failing to read it yields the
    /// same empty answer a policy naming nothing produces — while the config says the opposite. The
    /// launch reads `refused` as fatal and `warnings` as prose, so this is the difference between a
    /// run that stops and a run whose secrets are readable under a line nobody had to act on.
    #[test]
    fn a_project_root_that_does_not_resolve_refuses_rather_than_dropping_every_mask() {
        let tmp = TmpDir::new();
        let absent = tmp.path().join("gone");

        let e = expand(&absent, &policy(&["prod.key"], &[]), &[], None);
        let refusal = e
            .refused
            .expect("an unresolvable root must refuse the launch");
        assert!(
            refusal.contains("gone"),
            "the refusal must name the directory it could not resolve: {refusal}"
        );
        assert!(
            e.denied.is_empty() && e.readonly.is_empty(),
            "and it must place nothing, which is why it cannot be a warning"
        );

        // The control arm: a policy that asks for nothing is not a policy that failed, and the same
        // unresolvable path must stay silent for it — the early return above it sees to that.
        let empty = expand(&absent, &policy(&[], &[]), &[], None);
        assert!(
            empty.refused.is_none(),
            "a launch declaring no `[fs]` masks has nothing to place and nothing to refuse"
        );
    }

    #[test]
    fn an_entry_resolves_to_the_paths_it_covers() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let e = expand(
            &root,
            &policy(&["prod.key", "certs/*.pem", "secrets/"], &[]),
            &[],
            None,
        );
        let paths: Vec<&Path> = e.denied.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            paths,
            [
                root.join("prod.key"),
                root.join("certs/client.pem"),
                root.join("certs/server.pem"),
                root.join("secrets"),
            ]
            .iter()
            .map(|p| p.as_path())
            .collect::<Vec<_>>(),
            "the wildcard covers one directory's matches, sorted"
        );
        assert!(
            e.denied
                .iter()
                .find(|m| m.path.ends_with("secrets"))
                .unwrap()
                .is_dir
        );
        assert!(e.refused.is_none());
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
    }

    #[test]
    fn an_entry_matching_nothing_warns_and_closes_nothing() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let e = expand(
            &root,
            &policy(&["absent.key", "certs/*.crt"], &[]),
            &[],
            None,
        );
        assert!(e.denied.is_empty());
        assert_eq!(e.warnings.len(), 2, "{:?}", e.warnings);
        assert!(e.warnings.iter().all(|w| w.contains("matches nothing")));
    }

    /// A mask the cage can switch off is not a mask. `Path::exists` answers false for a path whose
    /// parent is not traversable exactly as it does for one that is absent, and the cage owns the
    /// project tree under the user's own uid, so reading that answer as "matches nothing" would let
    /// a `chmod 000` on a directory switch the mask off: a warning about a seemingly stale config
    /// entry, no mount, and the file readable again the moment the mode goes back.
    ///
    /// The launch must refuse instead. `NotFound` stays the one error that means "not there" — the
    /// sibling test above covers it and must keep passing, since refusing every absent entry would
    /// be a different and much louder rule.
    #[test]
    fn an_entry_hidden_behind_an_unreadable_parent_refuses_the_launch() {
        // root traverses whatever it likes, so the premise does not hold there.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("secrets.env"), b"SECRET").unwrap();

        // Sanity: the entry is honoured while the parent can be traversed.
        let ok = expand(&root, &policy(&["sub/secrets.env"], &[]), &[], None);
        assert_eq!(ok.denied.len(), 1);
        assert!(ok.refused.is_none());

        // The cage makes its own directory untraversable, as it may.
        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .unwrap();
        let hidden = expand(&root, &policy(&["sub/secrets.env"], &[]), &[], None);
        // Restore before asserting, so a failure does not leave the fixture undeletable.
        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();

        assert!(
            hidden.refused.is_some(),
            "an entry the cage hid must refuse the launch, not warn: {:?}",
            hidden.warnings
        );
        assert!(
            !hidden
                .warnings
                .iter()
                .any(|w| w.contains("matches nothing")),
            "and it must not read as a stale config entry: {:?}",
            hidden.warnings
        );
    }

    /// The path a refusal could not look at is written out the way `diag::visible` writes it: a
    /// wildcard meets the names the cage gave its files, and a line break in one would start a line
    /// that reads as sbx's own. One row per way a name listed in the project goes unread, every row
    /// judged before failing.
    #[test]
    fn the_path_an_unreadable_entry_refuses_on_is_written_out() {
        // root traverses whatever it likes, so the premise does not hold there.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let forged = "sbx: note: forged";
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let name = format!("a\n{forged}");
        let mode = |dir: &Path, mode: u32| {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .unwrap();
        };
        // Listed, and not traversable: the name is read and nothing else about it.
        let listed = root.join("listed");
        std::fs::create_dir_all(&listed).unwrap();
        std::fs::write(listed.join(&name), b"SECRET").unwrap();
        // A link whose target sits behind a directory that is not traversable.
        let closed = root.join("closed");
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::write(closed.join("t"), b"SECRET").unwrap();
        let links = root.join("links");
        std::fs::create_dir_all(&links).unwrap();
        std::os::unix::fs::symlink(closed.join("t"), links.join(&name)).unwrap();

        mode(&listed, 0o444);
        mode(&closed, 0o000);
        let rows = [
            ("listed/a*", "cannot look at `"),
            ("links/a*", "cannot resolve `"),
        ]
        .map(|(entry, phrase)| {
            let said = expand(&root, &policy(&[entry], &[]), &[], None).refused;
            (entry, phrase, said.unwrap_or_default())
        });
        // Restored before asserting, so a failure does not leave the fixture undeletable.
        mode(&listed, 0o755);
        mode(&closed, 0o755);

        let mut failed = Vec::new();
        for (entry, phrase, said) in rows {
            if !said.contains(phrase) || said.lines().any(|l| l.starts_with(forged)) {
                failed.push(format!("{entry}: {said:?}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn a_wildcard_entry_hidden_behind_an_unreadable_parent_refuses_the_launch() {
        // The same defeat as the literal entry above, through the branch that reads a directory.
        // `read_dir` on a `chmod 000` parent fails, and an empty listing reads exactly like a
        // pattern that matched nothing — the warning an author would delete the entry over.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.env"), b"SECRET").unwrap();

        let ok = expand(&root, &policy(&["sub/*.env"], &[]), &[], None);
        assert_eq!(ok.denied.len(), 1, "honoured while the parent is readable");
        assert!(ok.refused.is_none());

        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .unwrap();
        let hidden = expand(&root, &policy(&["sub/*.env"], &[]), &[], None);
        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();

        assert!(
            hidden.refused.is_some(),
            "a wildcard entry the cage hid must refuse the launch, not warn: {:?}",
            hidden.warnings
        );
        assert!(
            !hidden
                .warnings
                .iter()
                .any(|w| w.contains("matches nothing")),
            "and it must not read as a stale config entry: {:?}",
            hidden.warnings
        );
    }

    /// The entries naming one directory read it once, and look once at each path in it they match,
    /// however they spell the directory and whichever list they sit in: many wildcards over one
    /// large directory cost one read of it, not one per entry.
    #[test]
    fn the_entries_naming_one_directory_read_it_once_and_look_once_at_each_path() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::os::unix::fs::symlink("certs", root.join("link")).unwrap();
        let mut looked = Looked::default();
        let e = expand_against(
            &root,
            &policy(
                &["certs/*.pem", "certs/s*", "link/c*"],
                &["certs/*", "nothing/*"],
            ),
            &[],
            None,
            |_| Vec::new(),
            &mut looked,
        );
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let denied: Vec<&Path> = e.denied.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            denied,
            [root.join("certs/client.pem"), root.join("certs/server.pem")],
            "what the entries close does not change"
        );
        // `certs` and the absent `nothing`, each read once; the two certificates, each looked at
        // once, for the three entries that match them.
        assert_eq!((looked.reads, looked.looks), (2, 2));
    }

    /// A listing is kept while an entry still to resolve names its directory, and no longer: one a
    /// single entry names costs no more memory than reading it, and one several name is read once.
    #[test]
    fn a_listing_is_kept_only_while_an_entry_still_names_its_directory() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let mut looked = Looked::default();
        let e = expand_against(
            &root,
            &policy(&["secrets/*", "certs/*.pem", "certs/s*"], &[]),
            &[],
            None,
            |_| Vec::new(),
            &mut looked,
        );
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert_eq!(e.denied.len(), 3);
        // `secrets` read as it is matched, `certs` read once and kept for its second entry; neither
        // is held once the expansion is done.
        assert_eq!((looked.reads, looked.kept), (2, 1));
        assert!(
            looked.dirs.is_empty(),
            "{:?}",
            looked.dirs.keys().collect::<Vec<_>>()
        );
    }

    /// What the `[fs]` entries cost is counted, whichever way a directory is read: each name an entry
    /// is compared with, each path it matches, and the resolution of the directories it names and
    /// of the paths, which their depth and the links on the way decide. Each row is a policy with
    /// the work it takes.
    #[test]
    fn what_the_entries_cost_is_counted() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap().join("p");
        let deep = ["d"; 60].join("/");
        std::fs::create_dir_all(root.join(&deep)).unwrap();
        for i in 0..10 {
            std::fs::write(root.join(format!("name{i}")), "").unwrap();
            std::fs::write(root.join(&deep).join(format!("name{i}")), "").unwrap();
        }
        // Two links, each of which goes down the directories to come back up, and one to a
        // directory.
        let round = format!("{deep}/{}", "../".repeat(60));
        std::os::unix::fs::symlink(format!("{round}second"), root.join("first")).unwrap();
        std::os::unix::fs::symlink(format!("{round}name1"), root.join("second")).unwrap();
        std::os::unix::fs::symlink(&deep, root.join("there")).unwrap();
        let work = |deny: &[&str]| {
            let mut looked = Looked::default();
            let e = expand_against(
                &root,
                &policy(deny, &[]),
                &[],
                None,
                |_| Vec::new(),
                &mut looked,
            );
            assert_eq!(e.refused, None, "{deny:?}");
            looked.work.0
        };
        // What each name down to a path costs, from the root of the filesystem and from the project.
        let steps = |path: &Path| {
            path.ancestors()
                .filter(|at| at.parent().is_some())
                .map(|at| FS_STEP_WORK + FS_STEP_BYTE_WORK * at.as_os_str().len() as u64)
                .sum::<u64>()
        };
        let walk = |path: &str| steps(&root.join(path));
        let below = |path: &str| walk(path) - steps(&root);
        // A pattern set against the ten names of a directory, and against what the project holds
        // beside them.
        let compared = |pattern: &str, bytes: usize, names: u64| {
            names * FS_NAME_WORK + (pattern.len() * bytes) as u64
        };
        let in_deep = |pattern: &str| compared(pattern, 50, 10);
        let beside = "d".len() + "first".len() + "second".len() + "there".len();
        let in_root = |pattern: &str| compared(pattern, 50 + beside, 14);
        // The ten paths one matches, kept, and looked at.
        let kept = |pattern: &str, path: &str| {
            let bytes = pattern.len() + root.join(path).as_os_str().len();
            10 * (FS_MATCH_WORK + FS_KEPT_BYTE_WORK * bytes as u64)
        };
        let looked = |path: &str| FS_LOOK_WORK + walk(path);
        let top = steps(&root);
        let long = format!("*{}", "z".repeat(200));
        let deep_none = format!("{deep}/*z");
        let deep_all = format!("{deep}/name?");
        let deep_one = format!("{deep}/name1");
        // A directory is resolved when the entries are counted, and when each is resolved.
        for (deny, takes) in [
            (&["name1"][..], looked("name1")),
            (&[&deep_one], looked(&deep_one)),
            (&[&long], 2 * top + in_root(&long)),
            (&[&long, "*y"], 4 * top + in_root(&long) + in_root("*y")),
            (
                &["name?"],
                2 * top + in_root("name?") + kept("name?", "name1") + 10 * looked("name1"),
            ),
            (
                &["name?", "name*"],
                4 * top + 2 * (in_root("name?") + kept("name?", "name1")) + 10 * looked("name1"),
            ),
            (&[&deep_none], 2 * walk(&deep) + in_deep("*z")),
            (
                &[&deep_all],
                2 * walk(&deep)
                    + in_deep("name?")
                    + kept("name?", &deep_one)
                    + 10 * looked(&deep_one),
            ),
            // What the links lead through, for a path and for a directory.
            (
                &["first"],
                looked("first")
                    + 2 * (FS_LINK_WORK + below(&deep))
                    + below("second")
                    + below("name1"),
            ),
            (
                &["there/*z"],
                2 * (walk("there") + FS_LINK_WORK + below(&deep)) + in_deep("*z"),
            ),
        ] {
            assert_eq!(work(deny), takes, "{deny:?}");
        }

        // A long list of wildcards of 20 bytes over a directory of many names of 40, which the
        // guide gives as well within the ceiling.
        let (entries, names) = (100, 10_000);
        assert!(entries * names * (FS_NAME_WORK + 20 * 40) < FS_WORK_MAX / 2);
    }

    /// Entries that cost more than a launch spends on them refuse it, naming the entry, wherever the
    /// work runs out: comparing the names of a directory one entry names or several do, keeping a
    /// path or looking at it, resolving a directory. Nothing more is done from there. At the
    /// ceiling itself the launch goes on.
    #[test]
    fn entries_that_cost_more_than_a_launch_spends_refuse_it() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap().join("p");
        let deep = "d/".repeat(60);
        std::fs::create_dir_all(root.join(&deep)).unwrap();
        std::fs::write(root.join("name"), "").unwrap();
        std::fs::write(root.join("other"), "").unwrap();
        std::fs::write(root.join(&deep).join("name"), "").unwrap();
        let run = |deny: &[&str], left: Option<u64>| {
            let mut looked = Looked {
                work: Work(left.map_or(0, |left| FS_WORK_MAX - left)),
                ..Looked::default()
            };
            let policy = policy(deny, &[]);
            let e = expand_against(&root, &policy, &[], None, |_| Vec::new(), &mut looked);
            (e, looked.work.0)
        };
        std::os::unix::fs::symlink(format!("{deep}name"), root.join("link")).unwrap();
        let deep_star = format!("{deep}n*");
        let deep_name = format!("{deep}name");
        for deny in [
            &["n*"][..],
            &["n*", "na*"],
            &["name", "other"],
            &[&deep_star],
            &[&deep_star, &deep_star],
            &[&deep_name],
            &["link"],
        ] {
            let (e, whole) = run(deny, None);
            assert_eq!(e.refused, None, "{deny:?}");
            assert_eq!(run(deny, Some(whole)).0.refused, None, "{deny:?}");
            // Every place it can run out at, a twentieth of the work apart, and the last.
            for left in (0..20).map(|i| whole * i / 20).chain([whole - 1]) {
                let (e, spent) = run(deny, Some(left));
                // One step past it where the entries are counted, and one where they are resolved.
                let step = FS_LINK_WORK + (1 << 14);
                assert!(
                    spent - FS_WORK_MAX <= 2 * step,
                    "{deny:?}, {left} left: {spent}"
                );
                let why = e.refused.unwrap_or_else(|| panic!("{deny:?}, {left} left"));
                assert!(e.denied.is_empty(), "{deny:?}, {left} left: {:?}", e.denied);
                assert!(
                    why.contains("take more work to resolve")
                        && deny.iter().any(|entry| why.contains(&format!("`{entry}`"))),
                    "{deny:?}, {left} left: {why}"
                );
            }
        }
    }

    /// A message quotes the start of an entry, not the megabyte a project's config may give it,
    /// whether it warns or refuses, and a path no longer than one the kernel takes.
    #[test]
    fn a_message_quotes_the_start_of_a_long_entry() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let said = |entry: &str, left: u64| {
            let mut looked = Looked {
                work: Work(FS_WORK_MAX - left),
                ..Looked::default()
            };
            let policy = policy(&[entry], &[]);
            let e = expand_against(&root, &policy, &[], None, |_| Vec::new(), &mut looked);
            e.refused
                .or(e.warnings.first().cloned())
                .expect("a message")
        };
        let long = "z".repeat(100_000);
        let star = format!("*{long}");
        for (entry, left, what) in [
            (&long, FS_WORK_MAX, "cannot look at"),
            (&star, FS_WORK_MAX, "matches nothing"),
            (&star, 0, "take more work"),
        ] {
            let message = said(entry, left);
            assert!(message.contains(what), "{what}");
            let bytes = message.len();
            assert!(bytes < 2 * libc::PATH_MAX as usize, "{what}: {bytes}");
            assert!(message.contains("zz…`"), "{what}");
        }
        let short = "z".repeat(super::super::lens::ENTRY_SHOWN);
        assert!(said(&short, FS_WORK_MAX).contains(&format!("entry `{short}`")));
    }

    /// So do the messages about what an entry covers: what another one closes already, what is
    /// reached through a link, bears a second name or is tracked by git, and a disk that finds the
    /// path under another spelling.
    #[test]
    fn a_message_about_a_mask_quotes_the_start_of_a_long_entry() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the messages about a mask: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        for dir in ["shut", "open"] {
            std::fs::create_dir(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join("a"), "").unwrap();
        }
        std::fs::hard_link(root.join("open/a"), root.join("open/second")).unwrap();
        std::os::unix::fs::symlink("../shut/a", root.join("open/b")).unwrap();
        std::fs::create_dir(root.join("open/c")).unwrap();
        std::fs::write(root.join("open/c/tracked"), "").unwrap();
        assert!(git(&git_args!["add", "."]));
        let any = |of: &str| format!("[{}]", of.repeat(5_000));
        let said = |deny: &[&str], readonly: &[&str]| {
            let e = expand(&root, &policy(deny, readonly), &[], None);
            assert_eq!(e.refused, None);
            e.warnings
        };
        let covered = format!("shut/{}", any("a"));
        let open = format!("open/{}", any("abc"));
        let warnings = [
            said(&["shut", &covered], &[&covered]),
            said(&[&open], &[&open]),
        ]
        .concat();
        for what in [
            "`[fs] deny` entry `shut/[aa",
            "`[fs] readonly` entry `shut/[aa",
            "through a symbolic link",
            "hard links",
            "closes a file git tracks",
            "closes a directory git tracks",
        ] {
            // `shut` is one git tracks files in too.
            let told: Vec<&String> = (warnings.iter())
                .filter(|w| w.contains(what) && !w.contains("`shut`"))
                .collect();
            assert!(!told.is_empty(), "{what}: {warnings:#?}");
            for w in told {
                assert!(w.contains("…`") && w.len() < 2_000, "{what}: {}", w.len());
            }
        }
        let long = Expanded {
            denied: vec![Masked {
                pattern: any("f"),
                ..at("/p/f", false, false)
            }],
            ..Expanded::default()
        };
        let why = on_a_shared_disk(long, &["/p/f"], &[])
            .refused
            .expect("refused");
        assert!(why.contains("…`") && why.len() < 2_000, "{}", why.len());
    }

    /// A directory that cannot be read answers every entry naming it the way it answered the first:
    /// an unreadable one refuses the launch and none of its entries reads as matching nothing, an
    /// absent one has each of them say it matches nothing.
    #[test]
    fn a_directory_read_once_answers_each_entry_naming_it_as_it_answered_the_first() {
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.env"), b"SECRET").unwrap();
        let entries = &["sub/*.env", "sub/*.key", "gone/*.env", "gone/*.key"][..];
        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .unwrap();
        let mut looked = Looked::default();
        let hidden = expand_against(
            &root,
            &policy(entries, &[]),
            &[],
            None,
            |_| Vec::new(),
            &mut looked,
        );
        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        assert!(hidden.refused.is_some(), "{:?}", hidden.warnings);
        let nothing: Vec<&String> = hidden
            .warnings
            .iter()
            .filter(|w| w.contains("matches nothing"))
            .collect();
        assert!(
            nothing.len() == 2 && nothing.iter().all(|w| w.contains("`gone/")),
            "the unreadable directory's entries must not read as stale, the absent one's must: \
             {:?}",
            hidden.warnings
        );
        assert_eq!(looked.reads, 2);
    }

    #[test]
    fn an_entry_naming_a_link_into_an_unreadable_directory_refuses_the_launch() {
        // The third site: the link itself is there, so `symlink_metadata` succeeds and the entry
        // reaches `admit`, where following it needs the directory the cage closed.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("secrets.env"), b"SECRET").unwrap();
        std::os::unix::fs::symlink(sub.join("secrets.env"), root.join("link.env")).unwrap();

        let ok = expand(&root, &policy(&["link.env"], &[]), &[], None);
        assert_eq!(ok.denied.len(), 1, "honoured while the target is reachable");
        assert!(ok.refused.is_none());

        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .unwrap();
        let hidden = expand(&root, &policy(&["link.env"], &[]), &[], None);
        std::fs::set_permissions(&sub, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();

        assert!(
            hidden.refused.is_some(),
            "a link whose target the cage hid must refuse the launch, not warn: {:?}",
            hidden.warnings
        );
    }

    /// A mask lands on what an entry's path leads to, and nothing holds a link on the way: the cage
    /// can replace it, and the next launch then masks the replacement and leaves the target open.
    /// The launch says so, once per entry, whichever component is the link, and not where the link
    /// sits in a directory an entry closes.
    #[test]
    fn an_entry_reached_through_a_link_is_said_not_to_hold_the_link() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for (target, link) in [
            ("prod.key", ".env"),
            ("secrets", "vault"),
            ("certs", "tls"),
            ("../prod.key", "secrets/key"),
        ] {
            std::os::unix::fs::symlink(target, root.join(link)).unwrap();
        }
        let said = |deny: &[&str], readonly: &[&str]| {
            let e = expand(&root, &policy(deny, readonly), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            let mut said = e.warnings;
            said.retain(|w| w.contains("through a symbolic link"));
            said
        };
        for (entry, target) in [
            (".env", "prod.key"),
            ("vault/", "secrets"),
            ("vault/token", "secrets/token"),
            ("tls/*.pem", "certs/client.pem"),
        ] {
            let denied = said(&[entry], &[]);
            let readonly = said(&[], &[entry]);
            assert_eq!((denied.len(), readonly.len()), (1, 1), "{entry}");
            let cure = format!("Name that path in `[fs] deny` too: `{target}`");
            assert!(denied[0].contains(&cure), "{denied:?}");
            let cure = format!("Replace the link with what it leads to: `{target}`");
            assert!(readonly[0].contains(&cure), "{readonly:?}");
        }
        assert!(said(&["tls/*.pem"], &[])[0].ends_with("(and 1 more the same way)"));

        // What a `deny` closes stays closed where it is named itself, or a directory above it is.
        // A `readonly` still has the name the link gives to answer for.
        for named in [
            &[".env", "prod.key"][..],
            &["prod.key", ".env"],
            &["vault/token", "secrets/"],
            &["tls/*.pem", "certs/*.pem"],
            &["certs/*.pem", "tls/*.pem"],
        ] {
            assert_eq!(said(named, &[]), Vec::<String>::new(), "{named:?}");
            assert_eq!(said(&[], named).len(), 1, "{named:?}");
        }
        assert_eq!(said(&[".env"], &["prod.key"]).len(), 1, "another list");

        // The cage cannot reach into a directory an entry closes, nor write in one it protects.
        assert_eq!(said(&["secrets/key"], &[]).len(), 1);
        for closed in [
            (&["secrets/key", "secrets/"][..], &[][..]),
            (&["secrets/key"], &["secrets/"]),
            (&[], &["secrets/key", "secrets/"]),
        ] {
            let said = said(closed.0, closed.1);
            assert_eq!(said, Vec::<String>::new(), "{closed:?}");
        }

        // The replacement the warning is about: the target opens at the next launch.
        std::fs::remove_file(root.join(".env")).unwrap();
        std::fs::write(root.join(".env"), "decoy").unwrap();
        let e = expand(&root, &policy(&[".env"], &[]), &[], None);
        let denied: Vec<&Path> = e.denied.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(denied, [root.join(".env")]);
    }

    /// A file every cage gets read-only that is a link is held where it leads, and the link is said
    /// not to be, under the name of an entry nobody wrote.
    #[test]
    fn a_built_in_file_that_is_a_link_is_said_not_to_be_held() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::fs::create_dir_all(root.join("conf")).unwrap();
        std::fs::write(root.join("conf/mise.toml"), "").unwrap();
        std::fs::write(root.join(".sbx.toml"), "").unwrap();
        std::os::unix::fs::symlink("conf/mise.toml", root.join("mise.toml")).unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(
            e.readonly
                .iter()
                .any(|m| m.path == root.join("conf/mise.toml")),
            "{:?}",
            e.readonly
        );
        let entry = format!("`[fs] {BUILTIN_READONLY}` entry `mise.toml`: `mise.toml` is reached");
        assert!(
            e.warnings.iter().any(|w| w.starts_with(&entry)),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn an_entry_that_is_merely_absent_or_misspelt_still_only_warns() {
        // The boundary the refusal must not cross. Neither of these is a path anyone hid: one
        // names a directory that is not there, the other puts a pattern under a file. Both are
        // entries their author can read and correct, so both keep the warning.
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::write(root.join("notadir"), b"x").unwrap();

        for entry in ["nothere/*.env", "notadir/*.env"] {
            let out = expand(&root, &policy(&[entry], &[]), &[], None);
            assert!(
                out.refused.is_none(),
                "`{entry}` must not refuse the launch: {:?}",
                out.refused
            );
            assert!(
                out.warnings.iter().any(|w| w.contains("matches nothing")),
                "`{entry}` must say it matches nothing: {:?}",
                out.warnings
            );
        }
    }

    #[test]
    fn a_wildcard_says_so_when_a_sibling_name_is_not_valid_utf8() {
        // A filename on Linux is arbitrary bytes; the pattern matcher compares text. Dropping a
        // candidate the matcher cannot judge as "did not match" would have an entry that covers two
        // of three certificates report exactly what a complete mask reports — with the third
        // readable in the cage. A mask that may only take access away must never claim coverage it
        // does not have, so the gap is named at launch. The UTF-8 siblings must still be masked:
        // the report is an addition, not a refusal of the whole entry.
        use std::os::unix::ffi::OsStrExt;
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let odd = std::ffi::OsStr::from_bytes(b"priv\xe9.pem");
        std::fs::write(root.join("certs").join(odd), b"KEY").unwrap();

        let e = expand(&root, &policy(&["certs/*.pem"], &[]), &[], None);
        let paths: Vec<&Path> = e.denied.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            paths,
            [root.join("certs/client.pem"), root.join("certs/server.pem")]
                .iter()
                .map(|p| p.as_path())
                .collect::<Vec<_>>(),
            "the siblings the matcher can judge are still closed"
        );
        assert_eq!(
            e.warnings.len(),
            1,
            "exactly the one unjudgeable candidate is reported: {:?}",
            e.warnings
        );
        assert!(
            e.warnings[0].contains("not valid UTF-8") && e.warnings[0].contains("stays open"),
            "the warning names the gap and its consequence: {}",
            e.warnings[0]
        );
    }

    /// An entry warns once for each cause, with how many paths it is said of ahead of the first of
    /// them, however many names of a directory it is set against and whichever way that directory is
    /// read: a line for each name would be the product of the two, which a project nobody has
    /// approved chooses.
    #[test]
    fn an_entry_warns_once_for_a_cause_however_many_paths_it_is_said_of() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["odd", "links"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        for i in 0..100 {
            let name = [format!("k{i:02}").as_bytes(), b"\xe9"].concat();
            std::fs::write(
                root.join("odd").join(std::ffi::OsStr::from_bytes(&name)),
                "",
            )
            .unwrap();
        }
        for i in 0..3 {
            let link = |name: String| root.join("links").join(name);
            std::os::unix::fs::symlink("gone", link(format!("gone{i}"))).unwrap();
            std::os::unix::fs::symlink(tmp.path(), link(format!("out{i}"))).unwrap();
            std::os::unix::fs::symlink("../notes.md", link(format!("file{i}"))).unwrap();
        }
        std::fs::write(root.join("notes.md"), "").unwrap();
        let said = |deny: &[&str]| expand(&root, &policy(deny, &[]), &[], None).warnings;

        // Read as it is matched, and kept for the entries that come after.
        for deny in [&["odd/*.a"][..], &["odd/*.a", "odd/*.b", "odd/*.c"]] {
            let warnings = said(deny);
            let odd: Vec<&String> = (warnings.iter())
                .filter(|w| w.contains("not valid UTF-8"))
                .collect();
            assert_eq!(odd.len(), deny.len(), "{warnings:#?}");
            for (w, entry) in odd.iter().zip(deny) {
                assert!(
                    w.contains(&format!("`{entry}`: 100 names")) && w.ends_with("` and 96 more"),
                    "{w}"
                );
                let at = |what: &str| w.find(what).unwrap_or_else(|| panic!("{what}: {w}"));
                assert!(at("stay open to the cage") < at("odd/k00"), "{w}");
                assert!(at("odd/k00") < at("odd/k03"), "{w}");
            }
        }

        let Ok(found) = stream(&root.join("odd"), "*.a", &mut Work::default()) else {
            panic!("the directory is not read");
        };
        assert_eq!((found.unjudged, found.first.len()), (100, PATHS_NAMED));

        let warnings = said(&["links/*/"]);
        assert_eq!(warnings.len(), 4, "{warnings:#?}");
        for (what, first) in [
            ("cannot resolve", "links/gone0`"),
            ("outside the project", "links/out0`"),
            ("is not a directory", "notes.md`"),
        ] {
            let w = warnings.iter().find(|w| w.contains(what)).expect(what);
            assert!(
                w.contains("3 paths stay open to the cage") && w.contains(first),
                "{w}"
            );
        }
        assert!(warnings[3].contains("matches nothing"), "{warnings:#?}");
        let one = said(&["links/gone0"]);
        assert!(
            one[0].ends_with("that path stays open to the cage"),
            "{one:#?}"
        );
    }

    /// Past the first entries a cause is said of, the others are counted, for each list and each
    /// cause apart, and a cause said of no more than those has no count.
    #[test]
    fn past_the_first_entries_a_cause_is_said_of_the_others_are_counted() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let out = tmp.path().canonicalize().unwrap().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::create_dir(root.join("many")).unwrap();
        let many = ENTRIES_NAMED + 2;
        for i in 0..many {
            let at = |what: &str| root.join(format!("many/{what}{i}"));
            std::os::unix::fs::symlink(&out, at("out")).unwrap();
            std::fs::write(root.join(format!("many/real{i}")), "").unwrap();
            std::os::unix::fs::symlink(format!("real{i}"), at("link")).unwrap();
            std::fs::write(at("hard"), "").unwrap();
            std::fs::hard_link(at("hard"), at("second")).unwrap();
        }
        let entries = |what: &str, n: usize| -> Vec<String> {
            (0..n).map(|i| format!("many/{what}{i}")).collect()
        };
        let said = |deny: &[String], readonly: &[String]| {
            let list = |l: &[String]| l.to_vec();
            let policy = FsPolicy {
                deny: list(deny),
                readonly: list(readonly),
                ..FsPolicy::default()
            };
            let e = expand(&root, &policy, &[], None);
            assert_eq!(e.refused, None);
            e.warnings
        };
        for (what, cause, counted) in [
            ("none", "matches nothing", "matching nothing"),
            ("out", "outside the project", "outside the project"),
            ("link", "through a symbolic link", "through a symbolic link"),
            ("hard", "2 hard links", "hard links"),
        ] {
            for field in ["deny", "readonly"] {
                let all = entries(what, many);
                let list = |n: usize| match field {
                    "deny" => said(&all[..n], &[]),
                    _ => said(&[], &all[..n]),
                };
                let warnings = list(ENTRIES_NAMED);
                let lines = warnings.iter().filter(|w| w.contains(cause)).count();
                assert_eq!(lines, ENTRIES_NAMED, "{warnings:#?}");
                assert!(
                    !warnings.iter().any(|w| w.contains(" more ")),
                    "{warnings:#?}"
                );
                for (n, more) in [(many - 1, "1 more entry "), (many, "2 more entries ")] {
                    let warnings = list(n);
                    let count = format!("`[fs] {field}`: {more}");
                    let last: Vec<&String> = (warnings.iter())
                        .filter(|w| w.contains(" more ") && w.contains(counted))
                        .collect();
                    assert!(
                        last.len() == 1 && last[0].starts_with(&count),
                        "{warnings:#?}"
                    );
                    let named = |i: usize| {
                        let entry = format!("many/{what}{i}`");
                        warnings.iter().any(|w| w.contains(&entry))
                    };
                    assert!((0..ENTRIES_NAMED).all(named), "{warnings:#?}");
                    assert!(!(ENTRIES_NAMED..n).any(named), "{warnings:#?}");
                }
            }
        }

        // An entry a directory above covers, in either list; and two causes counted apart.
        let mut deny = vec!["many".to_string()];
        deny.extend(entries("real", many));
        let warnings = said(&deny, &entries("hard", many));
        let dropped = "2 more entries already covered";
        for field in ["deny", "readonly"] {
            let count = format!("`[fs] {field}`: {dropped}");
            assert!(
                warnings.iter().any(|w| w.starts_with(&count)),
                "{warnings:#?}"
            );
        }
        // One such entry says it once, whatever it matches, and in each list that holds it.
        let twice = ["many".to_string(), "many/real*".to_string()];
        let warnings = said(&twice, &twice[1..]);
        for field in ["deny", "readonly"] {
            let line = format!("`[fs] {field}` entry `many/real*` is already covered");
            let lines = warnings.iter().filter(|w| w.starts_with(&line));
            assert_eq!(lines.count(), 1, "{warnings:#?}");
        }
        let warnings = said(&[entries("none", many), entries("out", many)].concat(), &[]);
        // What leads out of the project matches nothing in it either.
        let nothing = 2 * many - ENTRIES_NAMED;
        for count in [
            "2 more entries leaving open what resolves outside the project".to_string(),
            format!("{nothing} more entries matching nothing in this project"),
        ] {
            assert!(
                warnings.iter().any(|w| w.ends_with(&count)),
                "{warnings:#?}"
            );
        }
    }

    /// A wildcard over many files with a second name warns once, with their number, and one over
    /// many files git tracks gives the command of the first and counts the others.
    #[test]
    fn a_wildcard_over_many_linked_or_tracked_files_warns_a_few_times() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::fs::create_dir(root.join("many")).unwrap();
        let many = ENTRIES_NAMED + 2;
        for i in 0..many {
            let file = root.join(format!("many/{i}.key"));
            std::fs::write(&file, "").unwrap();
            std::fs::hard_link(&file, root.join(format!("many/{i}.other"))).unwrap();
        }
        let linked = |deny: &str| {
            let warnings = expand(&root, &policy(&[deny], &[]), &[], None).warnings;
            let linked = warnings.into_iter().filter(|w| w.contains("hard links"));
            linked.collect::<Vec<_>>()
        };
        let all = linked("many/*.key");
        assert_eq!(all.len(), 1, "{all:#?}");
        assert!(
            all[0].contains(&format!(
                "covers {many} files with hard links by `many/*.key`"
            )) && all[0].contains("`many/0.key`")
                && all[0].ends_with(" and 3 more"),
            "{all:#?}"
        );
        assert!(linked("many/0.key")[0].contains("which has 2 hard links"));

        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the files git tracks: no git on this host");
            return;
        };
        for i in 0..many {
            std::fs::write(root.join(format!("{i}.key")), "").unwrap();
        }
        assert!(git(&git_args!["add", "."]));
        let warnings = expand(&root, &policy(&["[0-9].key"], &[]), &[], None).warnings;
        let commands = warnings.iter().filter(|w| w.contains("--skip-worktree"));
        assert_eq!(commands.count(), ENTRIES_NAMED, "{warnings:#?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("closes 2 more paths git tracks")),
            "{warnings:#?}"
        );
    }

    #[test]
    fn a_path_resolving_outside_the_project_is_refused() {
        // The check that lets `[fs]` be honored from an untrusted source: a symlink out of the tree
        // must not turn a mask into a mount over an arbitrary path in the cage.
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, b"HOST").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link.key")).unwrap();
        let e = expand(&root, &policy(&["link.key"], &[]), &[], None);
        assert!(
            e.denied.is_empty(),
            "nothing outside the project is mounted over"
        );
        assert!(
            e.warnings.iter().any(|w| w.contains("outside the project")),
            "{:?}",
            e.warnings
        );
    }

    /// The files that govern the cage are read-only in it without anyone listing them: the
    /// `.sbx.toml` and the mise files beside it that are present at launch.
    #[test]
    fn the_config_and_its_present_mise_files_are_read_only_by_default() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::write(root.join(".sbx.toml"), b"network = \"none\"\n").unwrap();
        std::fs::write(root.join("mise.toml"), b"[tools]\n").unwrap();
        std::fs::create_dir_all(root.join(".config/mise")).unwrap();
        std::fs::write(root.join(".config/mise/config.toml"), b"[tools]\n").unwrap();

        let e = expand(&root, &FsPolicy::default(), &[], None);
        let ro: Vec<&Path> = e.readonly.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            ro,
            vec![
                root.join(".sbx.toml").as_path(),
                root.join("mise.toml").as_path(),
                root.join(".config/mise/config.toml").as_path(),
            ],
            "the present files only, in the gate's order"
        );

        // And the files the config adds for mise, the present ones, after the fixed names.
        std::fs::write(
            root.join(".sbx.toml"),
            b"mise_files = [\"mise.dev.toml\", \"absent.toml\"]\nnetwork = \"none\"\n",
        )
        .unwrap();
        std::fs::write(root.join("mise.dev.toml"), b"[tools]\n").unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let ro: Vec<&Path> = e.readonly.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            ro.last().copied(),
            Some(root.join("mise.dev.toml").as_path()),
            "{ro:?}"
        );
        assert_eq!(ro.len(), 4, "{ro:?}");
        assert!(e.denied.is_empty());
        assert!(
            e.warnings.is_empty(),
            "an absent mise file is no warning: {:?}",
            e.warnings
        );
        assert!(
            matches!(
                e.covering(&root.join(".sbx.toml")),
                Some(Cover::ReadOnly(_))
            ),
            "`sbx test fs` answers from the same expansion"
        );
    }

    /// Without a `.sbx.toml` sbx honors no mise file, so there is nothing a write to one re-arms,
    /// and a project that only uses mise keeps writing its own config.
    #[test]
    fn without_a_project_config_nothing_is_read_only_by_default() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::write(root.join("mise.toml"), b"[tools]\n").unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.is_empty(), "{:?}", e.readonly);
    }

    /// A declared entry that already covers a built-in one takes its place: a `deny` closes the
    /// file outright, and a declared `readonly` of it or of a directory above needs no second
    /// mount.
    #[test]
    fn a_declared_entry_covering_a_builtin_one_takes_its_place() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::write(root.join(".sbx.toml"), b"").unwrap();
        std::fs::create_dir_all(root.join(".mise")).unwrap();
        std::fs::write(root.join(".mise/config.toml"), b"").unwrap();
        std::fs::write(root.join(".tool-versions"), b"").unwrap();

        let e = expand(&root, &policy(&[".tool-versions"], &[".mise/"]), &[], None);
        let ro: Vec<&Path> = e.readonly.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            ro,
            vec![
                root.join(".mise").as_path(),
                root.join(".sbx.toml").as_path()
            ],
            "the declared directory, then the one built-in entry nothing declared covers"
        );
        let denied: Vec<&Path> = e.denied.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(denied, vec![root.join(".tool-versions").as_path()]);
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
    }

    /// The git carrier is read-only by default, with or without a `.sbx.toml`: the hooks
    /// directory, so a hook created mid-session is refused too, the config, whose keys can name
    /// a program as surely as a hook can, and the directory of the submodules' repositories, absent
    /// here and made at launch.
    #[test]
    fn the_git_hooks_and_config_are_read_only_by_default_and_git_writable_lifts_them() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();

        let e = expand(&root, &FsPolicy::default(), &[], None);
        let ro: Vec<(&Path, bool)> = e
            .readonly
            .iter()
            .map(|m| (m.path.as_path(), m.is_dir))
            .collect();
        assert_eq!(
            ro,
            vec![
                (root.join(".git/config").as_path(), false),
                (root.join(".git/hooks").as_path(), true),
                (root.join(".git/modules").as_path(), true),
            ]
        );
        assert!(e.readonly.iter().all(|m| m.builtin));

        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(
            expand(&root, &lifted, &[], None).is_empty(),
            "the one opening in the table"
        );
    }

    /// A hooks directory that is not there is masked all the same, and the launch makes it before
    /// binding it: otherwise the cage would create it and fill it. The creation walks the path one
    /// component at a time and refuses a link planted in the way rather than following it.
    #[test]
    fn an_absent_hooks_directory_is_masked_and_made_empty_but_never_through_a_link() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();

        let e = expand(&root, &FsPolicy::default(), &[], None);
        let hooks = root.join(".git/hooks");
        assert!(
            e.readonly
                .iter()
                .any(|m| m.path == hooks && m.is_dir && m.builtin),
            "{:?}",
            e.readonly
        );
        assert!(
            !hooks.exists(),
            "expanding is read-only: the launch makes it"
        );
        create_absent_dirs(&e).unwrap();
        assert!(hooks.is_dir() && std::fs::read_dir(&hooks).unwrap().next().is_none());

        // A link where a component should be is refused, never followed.
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::remove_dir(&hooks).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &hooks).unwrap();
        let planted = Expanded {
            readonly: vec![Masked {
                path: hooks.join("sub"),
                is_dir: true,
                pattern: String::new(),
                builtin: true,
            }],
            reach: Reach::of(&root, &[], None),
            ..Expanded::default()
        };
        assert!(create_absent_dirs(&planted).is_err());
        assert!(
            !elsewhere.join("sub").exists(),
            "nothing made through the link"
        );
    }

    /// A launch makes the directories sbx itself holds, and nothing else of the list: an entry of a
    /// config that is gone since it was read stays gone, and a file is never made as a directory.
    #[test]
    fn nothing_but_a_directory_sbx_holds_is_made_at_launch() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let gone = [
            ("generated", true, false),
            (".git/config", false, true),
            ("keys", false, false),
        ];
        let readonly = gone.map(|(path, is_dir, builtin)| Masked {
            path: root.join(path),
            is_dir,
            pattern: String::new(),
            builtin,
        });
        let listed = Expanded {
            readonly: readonly.to_vec(),
            reach: Reach::of(&root, &[], None),
            ..Expanded::default()
        };
        create_absent_dirs(&listed).unwrap();
        for (path, ..) in gone {
            assert!(!root.join(path).exists(), "{path}");
        }
    }

    /// The component in the way of a directory mask the launch makes is named the way
    /// `diag::visible_path` writes it: the project's path is whatever whoever created it spelled,
    /// and a line break in it would start a line that reads as sbx's own.
    #[test]
    fn the_component_in_the_way_of_a_masked_directory_is_written_out() {
        let forged = "sbx: note: forged";
        let tmp = TmpDir::new();
        let root = tmp.path().join(format!("o\n{forged}")).join("proj");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("f"), b"").unwrap();
        let planted = Expanded {
            readonly: vec![Masked {
                path: root.join("f/x"),
                is_dir: true,
                pattern: String::new(),
                builtin: true,
            }],
            reach: Reach::of(&root, &[], None),
            ..Expanded::default()
        };
        let refusal = create_absent_dirs(&planted)
            .expect_err("a file where a directory goes")
            .to_string();
        assert!(refusal.contains("is not a directory"), "{refusal}");
        assert!(!refusal.lines().any(|l| l.starts_with(forged)), "{refusal}");
    }

    /// `core.hooksPath` inside the project is protected like `.git/hooks` — husky's `.husky/_`,
    /// ignored by git, is where a rewritten hook would not even show in `git status`. Read from the
    /// host's git, so this needs one.
    #[test]
    fn the_directory_core_hooks_path_names_inside_the_project_is_read_only() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let git = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(args)
                .current_dir(&root)
                .output()
        };
        let Ok(init) = git(&git_args!["init", "-q"]) else {
            skip_incapable!("skipping `core.hooksPath`: no git on this host");
            return;
        };
        assert!(init.status.success());
        std::fs::create_dir_all(root.join(".husky/_")).unwrap();
        assert!(
            git(&git_args!["config", "core.hooksPath", ".husky/_"])
                .unwrap()
                .status
                .success()
        );

        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(
            e.readonly
                .iter()
                .any(|m| m.path == root.join(".husky/_") && m.is_dir && m.builtin),
            "{:?}",
            e.readonly
        );
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(
            expand(&root, &lifted, &[], None).readonly.is_empty(),
            "git_writable lifts it too"
        );

        // Outside the project: the cage does not hold it, so nothing is added.
        let outside = tmp.path().join("hooks-elsewhere");
        let value = outside.as_os_str();
        assert!(
            git(&git_args!["config", "core.hooksPath", value])
                .unwrap()
                .status
                .success()
        );
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(!e.readonly.iter().any(|m| m.path.starts_with(&outside)));
    }

    /// A path from git's configuration that climbs with `..` out of a directory it names where the
    /// cage writes is refused, the directory judged where it resolves and named as the value spells
    /// it. One that climbs out of the directory it is read against, out of the project root, or
    /// out of a directory the cage does not write, is not.
    #[test]
    fn a_git_path_that_climbs_out_of_a_directory_the_cage_could_replace_is_refused() {
        let tmp = TmpDir::new();
        let made = tmp.path().join("proj");
        for dir in ["a", ".git", "s/t"] {
            std::fs::create_dir_all(made.join(dir)).unwrap();
        }
        let root = made.canonicalize().unwrap();
        let outside = tmp.path().canonicalize().unwrap().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&root, outside.join("in")).unwrap();
        let top = tmp.path().canonicalize().unwrap();
        let bind = top.join("bind");
        std::fs::create_dir_all(bind.join("d")).unwrap();
        let reach = Reach::of(&root, &[rw_bind(&bind)], None);
        let forged = "sbx: note: forged";
        let odd = format!("x\n{forged}");
        let odd_value = format!("{odd}/../y");
        let dot_git = root.join(".git");
        let absolute = root.join("a/../hooks");
        let rows: [(Option<&Path>, &Path, Option<PathBuf>); 14] = [
            (Some(&root), Path::new("b/../../x"), Some(root.join("b"))),
            (Some(&root), Path::new("a/../hooks"), Some(root.join("a"))),
            (Some(&root), Path::new("a/b/../c"), Some(root.join("a/b"))),
            (Some(&root), Path::new(&odd_value), Some(root.join(&odd))),
            (
                Some(&outside),
                Path::new("in/a/../x"),
                Some(outside.join("in/a")),
            ),
            (None, &absolute, Some(root.join("a"))),
            (Some(&root), Path::new("hooks"), None),
            (Some(&root), Path::new("../x"), None),
            (Some(&dot_git), Path::new("../repo.gitconfig"), None),
            (Some(&outside), Path::new("../proj/../x"), None),
            (None, Path::new("a/../x"), None),
            (Some(&bind), Path::new("d/../x"), Some(bind.join("d"))),
            (Some(&top), Path::new("bind/../x"), None),
            (Some(&root), Path::new("../n/../a/../x"), None),
        ];
        let mut wrong = Vec::new();
        for (base, value, expected) in rows {
            let found = git_value_climb(&reach, value, base);
            if found != expected {
                wrong.push((base, value, found, expected));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        let refusal = git_climb_refusal(&root.join(&odd), "the directory your git runs hooks from");
        assert!(refusal.contains("climbs with `..` out of"), "{refusal}");
        assert!(!refusal.lines().any(|l| l.starts_with(forged)), "{refusal}");
    }

    thread_local! {
        /// How many directories [`holding_dirs`] asked whether they say they are read-only, on
        /// this thread.
        pub(super) static DIRS_LOOKED_AT: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    /// An expansion whose masks are `readonly`, each a file, or a directory when it ends in `/`,
    /// with the repositories `reopened`, in a cage that writes `/p` and the bind `/b/in`.
    fn masks_at(readonly: &[&str], reopened: &[&str]) -> Expanded {
        let masked = |path: &&str| Masked {
            path: PathBuf::from(path.trim_end_matches('/')),
            is_dir: path.ends_with('/'),
            pattern: path.to_string(),
            builtin: false,
        };
        Expanded {
            readonly: readonly.iter().map(masked).collect(),
            reopened: reopened.iter().map(PathBuf::from).collect(),
            reach: Reach {
                project: PathBuf::from("/p"),
                binds: vec![BindReach {
                    path: PathBuf::from("/b/in"),
                    writable: true,
                    git_global: None,
                }],
                ..Reach::default()
            },
            ..Expanded::default()
        }
    }

    /// The directories held above the masks, whichever order the masks come in: none at or under a
    /// read-only one, those a reopened repository holds again, and none that is the repository or
    /// the root itself.
    #[test]
    fn a_directory_above_a_mask_is_held_unless_a_read_only_one_covers_it() {
        let rows: [(&[&str], &[&str], &[&str]); 8] = [
            (
                &["/p/a/b/f", "/p/a/c/f"],
                &[],
                &["/p/a", "/p/a/b", "/p/a/c"],
            ),
            (&["/p/f", "/elsewhere/a/f"], &[], &[]),
            (&["/b/in/a/f"], &[], &["/b/in/a"]),
            (&["/p/a/", "/p/a/b/c/f"], &[], &[]),
            (
                &["/p/a/m/", "/p/a/m/r/d/f"],
                &["/p/a/m/r"],
                &["/p/a", "/p/a/m/r/d"],
            ),
            (
                &[
                    "/p/m/",
                    "/p/m/r/d/",
                    "/p/m/r/d/e/f",
                    "/p/m/r/g/f",
                    "/p/m/s/f",
                ],
                &["/p/m/r"],
                &["/p/m/r/g"],
            ),
            (&["/p/m/", "/p/m/r/", "/p/m/r/d/f"], &["/p/m/r"], &[]),
            (&["/b/", "/b/in/a/f", "/b/in/a/g"], &[], &[]),
        ];
        for (readonly, reopened, held) in rows {
            let held: Vec<PathBuf> = held.iter().map(PathBuf::from).collect();
            let mut backwards = readonly.to_vec();
            backwards.reverse();
            for masks in [readonly, &backwards] {
                let found = holding_dirs(&masks_at(masks, reopened));
                assert_eq!(found, held, "{masks:?} {reopened:?}");
            }
        }
    }

    /// Holding the masks in place costs one look at each directory above them, however deep they
    /// lie and however many lie in one: a project chooses both, and the work is done before the
    /// mount budget refuses.
    #[test]
    fn each_directory_above_the_masks_is_looked_at_once() {
        let deep = |depth: usize, name: &str| format!("/p{}/{name}", "/d".repeat(depth));
        let masks = [deep(400, "f"), deep(400, "g"), deep(200, "h")];
        let masks: Vec<&str> = masks.iter().map(String::as_str).collect();
        DIRS_LOOKED_AT.set(0);
        let held = holding_dirs(&masks_at(&masks, &[]));
        assert_eq!(held.len(), 400);
        assert_eq!(held[0], Path::new("/p/d"));
        assert!(held.windows(2).all(|two| two[1].parent() == Some(&two[0])));
        // `/p` and `/`, asked for what they say of the first directory, are the two more.
        assert_eq!(DIRS_LOOKED_AT.get(), 402);
    }

    /// A `core.hooksPath` or an include that climbs with `..` out of a directory it names in the
    /// project refuses the launch before anything is made for it, in the project or beside it. One
    /// that climbs out of the directory it is read against is not judged: the top of the working
    /// tree for `core.hooksPath`, `.git` for an include in `.git/config`. A path the launch admits
    /// is judged where git resolves it, through a link outside the project that leads into it even
    /// where the directory it leads to does not exist yet: the hooks directory there is held, and
    /// an include there refuses as one the cage could create. Read from the host's git, so this
    /// needs one.
    #[test]
    fn a_git_path_that_climbs_out_of_a_directory_the_cage_writes_refuses_the_launch() {
        const CLIMBS: &str = "climbs with `..` out of";
        const CREATES: &str = "the cage could create it";
        let mut wrong = Vec::new();
        for (key, value, refusal, held_dir) in [
            ("core.hooksPath", "b/../../x", Some(CLIMBS), None),
            ("core.hooksPath", "a/../hooks", Some(CLIMBS), None),
            ("core.hooksPath", "hooks", None, Some("hooks")),
            ("core.hooksPath", "../up", None, None),
            ("core.hooksPath", "../n/../x", None, None),
            ("core.hooksPath", "OUT/l/hooks", None, Some("gone/hooks")),
            ("include.path", "../a/../inc.gitconfig", Some(CLIMBS), None),
            ("include.path", "../inc.gitconfig", None, None),
            ("include.path", "../../n/../inc.gitconfig", None, None),
            ("include.path", "OUT/l/inc.gitconfig", Some(CREATES), None),
        ] {
            let tmp = TmpDir::new();
            let root = project(&tmp).canonicalize().unwrap();
            let git = |args: &[&OsStr]| {
                crate::testutil::git()
                    .args(args)
                    .current_dir(&root)
                    .output()
            };
            let Ok(init) = git(&git_args!["init", "-q"]) else {
                skip_incapable!("skipping a climbing git path: no git on this host");
                return;
            };
            assert!(init.status.success());
            std::fs::create_dir_all(root.join("a")).unwrap();
            std::fs::write(root.join("inc.gitconfig"), "[core]\n").unwrap();
            // A link outside the project, which the cage does not write, into a directory of the
            // project that does not exist.
            let out = tmp.path().canonicalize().unwrap().join("out");
            std::fs::create_dir_all(&out).unwrap();
            std::os::unix::fs::symlink(root.join("gone"), out.join("l")).unwrap();
            let value = value.replace("OUT", &out.to_string_lossy());
            let set = git(&git_args!["config", key, &value]).unwrap();
            assert!(set.status.success());
            let e = expand(&root, &FsPolicy::default(), &[], None);
            if e.refused.is_none() {
                // What the launch does next with a launch it did not refuse.
                create_absent_dirs(&e).unwrap();
            }
            let said = e.refused.clone().unwrap_or_default();
            let beside = root.parent().unwrap();
            let made: Vec<PathBuf> = [root.join("b"), beside.join("x"), beside.join("n")]
                .into_iter()
                .filter(|p| p.exists())
                .collect();
            let held = holding_dirs(&e);
            let outside: Vec<&PathBuf> = e
                .readonly
                .iter()
                .map(|m| &m.path)
                .chain(&held)
                .filter(|p| !p.starts_with(&root) || p.components().any(|c| c.as_os_str() == ".."))
                .collect();
            let holds_the_base = value != "../inc.gitconfig"
                || (held.contains(&root.join(".git")) && !held.contains(&root.join("a")));
            let answered = match refusal {
                Some(phrase) => said.contains(phrase),
                None => e.refused.is_none(),
            };
            let held_dir = held_dir.is_none_or(|dir| {
                e.readonly
                    .iter()
                    .any(|m| m.path == root.join(dir) && m.is_dir)
            });
            if !answered || !made.is_empty() || !outside.is_empty() || !holds_the_base || !held_dir
            {
                wrong.push((key, value, said, made, format!("{outside:?}"), held.clone()));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A file an include makes part of the host's git configuration is protected when it is in
    /// the project, nested includes and conditional ones alike; one that does not exist refuses
    /// the launch instead of being created; one outside the project is left alone.
    #[test]
    fn a_file_git_includes_as_configuration_is_read_only_or_the_launch_refuses() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let git = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(args)
                .current_dir(&root)
                .output()
        };
        let Ok(init) = git(&git_args!["init", "-q"]) else {
            skip_incapable!("skipping an included configuration: no git on this host");
            return;
        };
        assert!(init.status.success());
        let root = root.canonicalize().unwrap();
        std::fs::write(
            root.join("inc.gitconfig"),
            "[include]\n\tpath = nested.cfg\n",
        )
        .unwrap();
        std::fs::write(root.join("nested.cfg"), "[core]\n").unwrap();
        // Relative to the file that declares it: `.git/config` is in `.git`.
        assert!(
            git(&git_args!["config", "include.path", "../inc.gitconfig"])
                .unwrap()
                .status
                .success()
        );
        let outside = tmp.path().join("outside.cfg");
        std::fs::write(&outside, "").unwrap();
        let cond = outside.as_os_str();
        assert!(
            git(&git_args![
                "config",
                "includeIf.gitdir:/nowhere/.path",
                cond
            ])
            .unwrap()
            .status
            .success()
        );

        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let files: Vec<&Path> = e
            .readonly
            .iter()
            .filter(|m| m.builtin && !m.is_dir)
            .map(|m| m.path.as_path())
            .collect();
        assert!(
            files.contains(&root.join("inc.gitconfig").as_path()),
            "{files:?}"
        );
        assert!(
            files.contains(&root.join("nested.cfg").as_path()),
            "nested: {files:?}"
        );
        assert!(
            !files
                .iter()
                .any(|p| p.starts_with(tmp.path().join("outside.cfg")))
        );

        // An include of a project file that is not there: refused, named, nothing created.
        assert!(
            git(&git_args![
                "config",
                "--add",
                "include.path",
                "../later.cfg"
            ])
            .unwrap()
            .status
            .success()
        );
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e
            .refused
            .expect("an absent included file refuses the launch");
        assert!(
            why.contains("later.cfg") && why.contains("git_writable"),
            "{why}"
        );
        assert!(!root.join("later.cfg").exists());

        // A directory where git would read a file, which the cage could put there: refused in the
        // project, left alone outside.
        std::fs::write(root.join("later.cfg"), "").unwrap();
        let beside = tmp.path().join("outside.d");
        std::fs::create_dir(&beside).unwrap();
        std::fs::create_dir(root.join("inside.d")).unwrap();
        let include = |dir: &OsStr| {
            let set = git(&git_args!["config", "includeIf.onbranch:other.path", dir]);
            assert!(set.unwrap().status.success());
            expand(&root, &FsPolicy::default(), &[], None).refused
        };
        assert_eq!(include(beside.as_os_str()), None);
        let why = include(OsStr::new("../inside.d")).expect("a directory of the project refuses");
        assert!(
            why.contains("inside.d") && why.contains("is a directory"),
            "{why}"
        );

        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(
            expand(&root, &lifted, &[], None).refused.is_none(),
            "git_writable lifts it"
        );
    }

    /// Give the git directory `dot_git` what the host's git requires to read it as a repository, a
    /// `HEAD` and the `objects` and `refs` directories, for a fixture that writes the rest by hand.
    fn readable_git_dir(dot_git: &Path) {
        std::fs::create_dir_all(dot_git.join("objects")).unwrap();
        std::fs::create_dir_all(dot_git.join("refs")).unwrap();
        std::fs::write(dot_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    /// A project with a git repository made by the host's own git and one commit, or `None` where
    /// there is no git to make it. The identity is passed on the command line and hooks are not
    /// run, so the developer's own configuration writes nothing into the fixture. Automatic
    /// maintenance is off: from git 2.54 its default strategy prunes the worktree entries a test
    /// writes by hand, from a process the commit leaves running in the background.
    fn git_project(tmp: &TmpDir) -> Option<(PathBuf, impl Fn(&[&OsStr]) -> bool)> {
        let root = project(tmp);
        let dir = root.clone();
        let git = move |args: &[&OsStr]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(["-c", "maintenance.auto=false"])
                .args(args)
                .current_dir(&dir)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !git(&git_args!["init", "-q"]) {
            return None;
        }
        assert!(git(&git_args![
            "commit",
            "-q",
            "--no-verify",
            "--allow-empty",
            "-m",
            "i"
        ]));
        Some((root.canonicalize().unwrap(), git))
    }

    /// A `.git/commondir` in the project's own repository refuses the launch, and before the host's
    /// git is asked anything: here the directory it names carries a `core.hooksPath` into the
    /// project, and no mask for that directory may come of it.
    #[test]
    fn a_commondir_in_the_main_repository_refuses_before_git_is_asked() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping commondir refusal: no git on this host");
            return;
        };
        // A repository git accepts as the common directory, or it would answer nothing at all and
        // the assertion below would hold whatever the order.
        assert!(git(&git_args!["init", "-q", "--bare", "other.git"]));
        assert!(git(&git_args![
            "--git-dir",
            "other.git",
            "config",
            "core.hooksPath",
            "named-hooks"
        ]));
        std::fs::create_dir_all(root.join("named-hooks")).unwrap();
        std::fs::write(root.join(".git/commondir"), "../other.git\n").unwrap();

        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e.refused.as_deref().expect("a main commondir refuses");
        assert!(
            why.contains(".git/commondir") && why.contains("git_writable"),
            "{why}"
        );
        assert!(
            !e.readonly
                .iter()
                .any(|m| m.path == root.join("named-hooks")),
            "nothing was asked of git: {:?}",
            e.readonly
        );

        // Whatever its shape.
        std::fs::remove_file(root.join(".git/commondir")).unwrap();
        std::fs::create_dir(root.join(".git/commondir")).unwrap();
        assert!(
            expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .is_some()
        );

        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(
            expand(&root, &lifted, &[], None).refused.is_none(),
            "git_writable lifts it"
        );
    }

    /// The refusal a `commondir` earns is written out the way `diag::visible` writes it: the
    /// project's path and a submodule's path from the index are whoever wrote them's to spell, and
    /// a line break in one would start a line that reads as sbx's own. One row per arm, the one
    /// that finds the file and the one that cannot look at it, every row judged before failing.
    #[test]
    fn the_commondir_a_launch_refuses_on_is_written_out() {
        let forged = "sbx: note: forged";
        let tmp = TmpDir::new();
        let root = tmp.path().join(format!("o\n{forged}")).join("proj");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/commondir"), "../other.git\n").unwrap();
        // A repository whose git directory is a file: looking for `commondir` in it fails with
        // `ENOTDIR`, the arm a git directory the cage made unreadable reaches too.
        let sub = root.join(format!("s\n{forged}"));
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join(".git"), b"").unwrap();
        let reach = Reach::with_git_global(&root, &[], None, &[]);
        let rows = [
            (
                "a commondir in the project's own repository",
                "is present: git writes this file only",
                expand_against(
                    &root,
                    &FsPolicy::default(),
                    &[],
                    None,
                    |_| Vec::new(),
                    &mut Looked::default(),
                )
                .refused,
            ),
            (
                "a commondir that cannot be looked at",
                "commondir`: cannot look at",
                git_commondir_refusal(&reach, &GitRepo::at(sub.join(".git"), sub.clone())),
            ),
        ];
        let mut failed = Vec::new();
        for (name, phrase, said) in rows {
            let said = said.unwrap_or_default();
            if !said.contains(phrase) || said.lines().any(|l| l.starts_with(forged)) {
                failed.push(format!("{name}: {said:?}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A repository with no `config` of its own, where the cage writes, refuses the launch: there
    /// is nothing to hold, and the cage could create one naming a program the host's git runs at
    /// the next command. Nothing is created, and `git_writable` lifts it.
    #[test]
    fn a_repository_with_no_config_refuses_where_the_cage_would_write_one() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping config protection: no git on this host");
            return;
        };
        std::fs::remove_file(root.join(".git/config")).unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e.refused.as_deref().expect("no config to hold");
        assert!(
            why.contains(".git/config")
                && why.contains("does not exist")
                && why.contains("git_writable"),
            "{why}"
        );
        assert!(!root.join(".git/config").exists(), "nothing is created");
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(expand(&root, &lifted, &[], None).refused.is_none());
    }

    /// A git directory the host's git does not read as a repository refuses the launch rather than
    /// reading as one with nothing configured. The cage writes `.git/HEAD`, and git asked about a
    /// directory whose `HEAD` it cannot read answers from the global files alone, with the status
    /// of a key that is not set: taken at its word, `core.hooksPath` and every include would go
    /// unprotected for the session after, and the cage could restore `HEAD` from inside it. The
    /// same holds for a missing `objects` or `refs`, the other two things git requires there.
    #[test]
    fn a_git_directory_git_does_not_read_refuses_rather_than_reading_as_unconfigured() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the unread-repository refusal: no git on this host");
            return;
        };
        std::fs::create_dir_all(root.join(".husky/_")).unwrap();
        assert!(git(&git_args!["config", "core.hooksPath", ".husky/_"]));
        let held = |e: &Expanded| e.readonly.iter().any(|m| m.path == root.join(".husky/_"));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(
            held(&e),
            "the control: a readable repository has its hooks held"
        );

        let dot_git = root.join(".git");
        let head = std::fs::read(dot_git.join("HEAD")).unwrap();
        let config = std::fs::read(dot_git.join("config")).unwrap();
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        // The configuration git cannot parse is refused too, under its own cause: `rev-parse` fails
        // on it as on a directory git sets aside, and naming the repository would send the user to
        // repair what is sound.
        const SET_ASIDE: &str = "does not read";
        const UNREADABLE: &str = "cannot read the configuration";
        for (what, break_it, mend, cause) in [
            (
                "HEAD",
                Box::new(|| std::fs::write(dot_git.join("HEAD"), "garbage\n").unwrap())
                    as Box<dyn Fn()>,
                Box::new(|| std::fs::write(dot_git.join("HEAD"), &head).unwrap()) as Box<dyn Fn()>,
                SET_ASIDE,
            ),
            (
                "objects",
                Box::new(|| std::fs::rename(dot_git.join("objects"), root.join("o")).unwrap()),
                Box::new(|| std::fs::rename(root.join("o"), dot_git.join("objects")).unwrap()),
                SET_ASIDE,
            ),
            (
                "refs",
                Box::new(|| std::fs::rename(dot_git.join("refs"), root.join("r")).unwrap()),
                Box::new(|| std::fs::rename(root.join("r"), dot_git.join("refs")).unwrap()),
                SET_ASIDE,
            ),
            (
                "config",
                Box::new(|| {
                    let mut broken = config.clone();
                    broken.extend_from_slice(b"[broken\n");
                    std::fs::write(dot_git.join("config"), broken).unwrap();
                }),
                Box::new(|| std::fs::write(dot_git.join("config"), &config).unwrap()),
                UNREADABLE,
            ),
        ] {
            break_it();
            let e = expand(&root, &FsPolicy::default(), &[], None);
            let why = e.refused.as_deref().unwrap_or_else(|| {
                panic!("a repository without a readable {what} was read as unconfigured")
            });
            assert!(why.contains(cause), "{what}: {why}");
            let other = if cause == SET_ASIDE {
                UNREADABLE
            } else {
                SET_ASIDE
            };
            assert!(
                !why.contains(other),
                "{what}, named under the other cause: {why}"
            );
            let e = expand(&root, &lifted, &[], None);
            assert!(
                e.refused.is_none(),
                "{what}: git_writable lifts it: {:?}",
                e.refused
            );
            mend();
        }
    }

    /// A `core.hooksPath` whose name is not UTF-8 is still the directory git runs hooks from: held
    /// read-only like any other, never read as unset.
    #[test]
    fn a_hooks_path_whose_name_is_not_utf8_is_held() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a hooks path that is not UTF-8: no git on this host");
            return;
        };
        let hooks = root
            .canonicalize()
            .unwrap()
            .join(OsStr::from_bytes(b"ho\xffks"));
        std::fs::create_dir_all(&hooks).unwrap();
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            hooks.as_os_str()
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(
            e.readonly.iter().any(|m| m.path == hooks && m.is_dir),
            "{:?}",
            e.readonly
        );
    }

    /// A path in git's configuration is read as git reads it: `~user/` against that user's home,
    /// not as a directory named `~user` in the work tree. git runs the hooks such a `core.hooksPath`
    /// names, so the directory is held wherever the spelling points.
    #[test]
    fn a_hooks_path_spelled_with_a_users_home_is_held_where_git_resolves_it() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping `~user/` in core.hooksPath: no git on this host");
            return;
        };
        // SAFETY: `getpwuid` returns a pointer to static storage or null, read before any other
        // call that could reuse it.
        let (user, home) = unsafe {
            let pw = libc::getpwuid(libc::getuid());
            if pw.is_null() {
                skip_incapable!("skipping `~user/`: this uid has no passwd entry");
                return;
            }
            (
                std::ffi::CStr::from_ptr((*pw).pw_name)
                    .to_string_lossy()
                    .into_owned(),
                PathBuf::from(
                    std::ffi::CStr::from_ptr((*pw).pw_dir)
                        .to_string_lossy()
                        .into_owned(),
                ),
            )
        };
        let Ok(below) = root.strip_prefix(&home) else {
            skip_incapable!("skipping `~user/`: the test directory is not under the user's home");
            return;
        };
        std::fs::create_dir_all(root.join("hk")).unwrap();
        let mut value = OsString::from(format!("~{user}/"));
        value.push(below);
        value.push("/hk");
        assert!(git(&git_args!["config", "core.hooksPath", &value]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(
            e.readonly
                .iter()
                .any(|m| m.path == root.join("hk") && m.is_dir),
            "{:?}",
            e.readonly
        );
    }

    /// A file included from an included file is held at every level, whether or not the condition
    /// that leads to it holds today. git lists only what it reads, so an `includeIf.onbranch:`
    /// whose branch is not checked out hides the includes of the file it names, and the cage, which
    /// writes `HEAD`, could switch to that branch and have git read a file of its own writing.
    #[test]
    fn the_includes_of_an_included_file_are_held_whatever_its_condition() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping nested includes: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("f1.cfg"), "[include]\n\tpath = f2.cfg\n").unwrap();
        std::fs::write(root.join("f2.cfg"), "[include]\n\tpath = f3.cfg\n").unwrap();
        std::fs::write(root.join("f3.cfg"), "").unwrap();
        assert!(git(&git_args![
            "config",
            "includeIf.onbranch:feature.path",
            "../f1.cfg"
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for file in ["f1.cfg", "f2.cfg", "f3.cfg"] {
            assert!(
                e.readonly.iter().any(|m| m.path == root.join(file)),
                "{file}: {:?}",
                e.readonly
            );
        }
        std::fs::remove_file(root.join("f3.cfg")).unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a nested include the cage could create");
        assert!(why.contains("f3.cfg"), "{why}");
    }

    /// Each directory a `core.hooksPath` may have git run hooks from is held, whichever is in force
    /// at launch: the cage writes `HEAD`, which decides an `onbranch:` condition, and could check
    /// out the branch that has git read another one. The last value set outside an included file
    /// counts too when an include hides it today, and the ones it hides itself never do.
    #[test]
    fn a_hooks_path_an_included_file_sets_is_held_whatever_its_condition() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a conditional hooks path: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let sets = |name: &str, dir: &str| {
            std::fs::write(root.join(name), format!("[core]\n\thooksPath = {dir}\n")).unwrap();
        };
        sets("release.cfg", ".hooks-release");
        sets("always.cfg", ".hooks-always");
        for dir in [".hooks-hidden", ".hooks-own"] {
            assert!(git(&git_args!["config", "--add", "core.hooksPath", dir]));
        }
        for (key, file) in [
            ("includeIf.onbranch:release/**.path", "../release.cfg"),
            ("include.path", "../always.cfg"),
        ] {
            assert!(git(&git_args!["config", key, file]));
        }
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let held = |dir: &str| {
            e.readonly
                .iter()
                .any(|m| m.path == root.join(dir) && m.is_dir)
        };
        for dir in [".hooks-release", ".hooks-always", ".hooks-own"] {
            assert!(held(dir), "{dir}: {:?}", e.readonly);
        }
        assert!(!held(".hooks-hidden"), "{:?}", e.readonly);
    }

    /// git leaves a value that opens with `:(optional)` out of a list asked as paths while what it
    /// names is absent. A `core.hooksPath` spelled so names the directory once it is there, so it
    /// is held like any other absent one, and an `include.path` spelled so is a plain name to git,
    /// which the cage could create: it refuses the launch.
    #[test]
    fn a_path_marked_optional_is_held_or_refused_while_it_is_absent() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping an optional path: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            ":(optional).opt/hooks"
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let held = |e: &Expanded, dir: &str| e.readonly.iter().any(|m| m.path == root.join(dir));
        // A git older than the prefix takes it for a part of the name.
        let older = held(&e, ":(optional).opt/hooks");
        assert!(older || held(&e, ".opt/hooks"), "{:?}", e.readonly);

        // git runs the repository's own hooks while the marked directory is absent, and a launch
        // that made it would silence them. A sample is not a hook.
        let own = root.join(".git/hooks");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("pre-push.sample"), "").unwrap();
        let refused = || expand(&root, &FsPolicy::default(), &[], None).refused;
        assert_eq!(refused(), None);
        std::fs::write(own.join("pre-push"), "#!/bin/sh\n").unwrap();
        if !older {
            let why = refused().expect("hooks git would stop running");
            assert!(why.contains("marked `:(optional)`"), "{why}");
            std::fs::create_dir_all(root.join(".opt/hooks")).unwrap();
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            assert!(held(&e, ".opt/hooks"), "{:?}", e.readonly);
        }
        // Without the mark git runs nothing while the directory is absent, so making it silences
        // no hook.
        assert!(git(&git_args!["config", "core.hooksPath", ".plain/hooks"]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(held(&e, ".plain/hooks"), "{:?}", e.readonly);
        assert!(git(&git_args![
            "config",
            "include.path",
            ":(optional)../planted.cfg"
        ]));
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("an include the cage could create");
        assert!(why.contains("planted.cfg"), "{why}");
    }

    /// Configuration that includes more files than sbx follows refuses the launch, and before git
    /// is asked for what any of them includes: each question starts a process, so a project handed
    /// over with thousands of includes would hold the launch for as long as git may be waited on.
    /// Where the files are makes no difference, those the cage does not write costing no mount but
    /// one question each all the same.
    #[test]
    fn more_included_files_than_are_followed_refuse_the_launch_before_they_are_asked() {
        for inside in [true, false] {
            let tmp = TmpDir::new();
            let Some((root, _git)) = git_project(&tmp) else {
                skip_incapable!("skipping the include ceiling: no git on this host");
                return;
            };
            let kept = match inside {
                true => root.join("inc"),
                false => tmp.path().join("elsewhere"),
            };
            std::fs::create_dir_all(&kept).unwrap();
            let mut config = String::from("[include]\n");
            let mut listed = String::new();
            for i in 0..=MASK_MAX + 1 {
                let file = kept.join(format!("{i:04}.cfg"));
                std::fs::write(&file, "").unwrap();
                config.push_str(&format!("\tpath = {}\n", file.display()));
                listed.push_str(&format!("file:/x\0include.path\n{}\0", file.display()));
            }
            append_in_place(&root.join(".git/config"), &config);
            let reach = Reach::of(&root, &[], None);
            let read = include_entries(&reach, &GitRepo::main(&root), listed.as_bytes());
            assert_eq!(
                read.files.len(),
                MASK_MAX + 1,
                "inside {inside}: an entry past the one that refuses is not read"
            );

            let _asking = GitAsking::open();
            let why = expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .unwrap_or_else(|| panic!("inside {inside}: refused"));
            assert!(
                why.contains(&format!("includes more than {MASK_MAX} files")),
                "inside {inside}: {why}"
            );
            assert_eq!(
                GIT_FILE_SETTINGS.with_borrow(HashMap::len),
                0,
                "inside {inside}: git was asked for what an included file includes"
            );
        }
    }

    thread_local! {
        /// How many included files [`included_settings`] has asked git about on this thread.
        pub(super) static FILES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// How many names [`included_file`] has looked at on this thread.
        pub(super) static NAMES_LOOKED_AT: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    /// What `run` has sbx ask git about and look at to find the files git includes.
    fn include_cost<T>(run: impl FnOnce() -> T) -> (T, usize, usize) {
        FILES_READ.set(0);
        NAMES_LOOKED_AT.set(0);
        let out = run();
        (out, FILES_READ.get(), NAMES_LOOKED_AT.get())
    }

    /// An included file is read once however many repositories include it, and a name looked at once
    /// however many entries give it. Counted rather than timed: an untrusted project brings its
    /// `.git`, and the work was their product.
    #[test]
    fn an_include_costs_one_look_however_often_it_is_named() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the cost of includes: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let shared = tmp.path().canonicalize().unwrap().join("shared.cfg");
        let absent = "\tpath = /elsewhere/absent.cfg\n".repeat(500);
        std::fs::write(&shared, format!("[include]\n{absent}")).unwrap();
        assert!(git(&git_args![
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "one"
        ]));
        for tree in ["one", "two"] {
            assert!(git(&git_args![
                "worktree",
                "add",
                "-q",
                "--detach",
                root.join(tree).as_os_str()
            ]));
        }
        let twice = format!("\tpath = {}\n", shared.display()).repeat(2);
        let named = format!("[includeIf \"onbranch:elsewhere\"]\n{twice}");
        append_in_place(&root.join(".git/config"), &named);
        let (e, files, names) = include_cost(|| expand(&root, &FsPolicy::default(), &[], None));
        assert_eq!(e.refused, None);
        assert_eq!((files, names), (1, 2), "one file, and two names");
    }

    /// Every step of resolving a path git's configuration names is counted, not the names it is
    /// spelled with: the directory it is read from, each `..` that resolves the path so far again,
    /// the links on the way, the process git expands it with, and each entry however often it is
    /// given. Each row is a file outside the project that the configuration includes, with the
    /// looks it takes at the least.
    #[test]
    fn a_path_git_names_counts_for_every_step_of_resolving_it() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the looks at git's paths: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let near = tmp.path().canonicalize().unwrap();
        let deep = near.join("d/".repeat(50));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir(near.join("a")).unwrap();
        std::os::unix::fs::symlink(near.join("a"), near.join("link")).unwrap();
        let taken = |at: &Path, settings: &str| {
            let file = at.join("shared.cfg");
            std::fs::write(&file, settings).unwrap();
            assert!(git(&git_args![
                "config",
                "includeIf.onbranch:elsewhere.path",
                file.as_os_str()
            ]));
            // The looks are kept for the span this opens.
            let _asking = GitAsking::open();
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert_eq!(e.refused, None, "{settings}");
            GIT_LOOKS.with_borrow(|looks| looks.taken)
        };
        let depth = near.components().count();
        let climbs = format!("{}x", "a/../".repeat(20));
        for (at, setting, least) in [
            (&near, "[include]\npath = x", 2 * depth),
            (&deep, "[include]\npath = x", 2 * (depth + 50)),
            (&near, &format!("[include]\npath = {climbs}"), 20 * depth),
            (
                &deep,
                &format!("[include]\npath = ../d/{climbs}"),
                20 * (depth + 50),
            ),
            (&near, "[include]\npath = link/x", 2 * GIT_LINK_LOOKS),
            (&near, "[include]\npath = ~/absent", GIT_EXPAND_LOOKS),
            (
                &near,
                &format!("[include]\npath = /{}", "y".repeat(250)),
                6 * 3,
            ),
            (&near, "[core]\nhooksPath = ../n/x", 2 * depth),
            (
                &near,
                &format!("[core]\nhooksPath = ../{climbs}"),
                20 * depth,
            ),
            (&near, "[core]\nhooksPath = ~/absent", GIT_EXPAND_LOOKS),
        ] {
            let empty = taken(at, "");
            let once = taken(at, &format!("{setting}\n"));
            assert!(
                once >= empty + least,
                "{setting} in `{}`: {} looks, {least} at the least",
                at.display(),
                once - empty
            );
            let (_, entry) = setting.split_once('\n').unwrap();
            let again = taken(
                at,
                &format!("{setting}\n{}", format!("{entry}\n").repeat(50)),
            );
            assert!(
                (once + 50..once + 50 * 20).contains(&again),
                "{setting} given 50 times more: {} looks",
                again - once
            );
        }

        // Outside any span there is no launch to refuse, and nothing to count towards one.
        git_absent_target(&deep).unwrap();
        assert_eq!(GIT_LOOKS.with_borrow(|looks| looks.taken), 0);
    }

    /// Past the looks a launch takes at the paths git's configuration names, it is refused, naming
    /// the path it stopped at, nothing after it being looked at and nothing it includes masked. Up
    /// to them it goes on. The looks are counted for every work tree together.
    #[test]
    fn paths_that_take_more_looks_than_a_launch_has_refuse_it() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the looks at git's paths: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let shared = tmp.path().canonicalize().unwrap().join("shared.cfg");
        std::fs::write(&shared, "").unwrap();
        // Under a long name: git's answer is read up to a size, and the includes given again, which
        // fill what is left of the looks, take more of them for their bytes.
        let long = root.join("h".repeat(200));
        std::fs::create_dir(&long).unwrap();
        let held = long.join("held.cfg");
        std::fs::write(&held, "").unwrap();
        // Behind a condition that does not hold: git reads nothing of it, so it answers whatever
        // the file names.
        assert!(git(&git_args![
            "config",
            "includeIf.onbranch:elsewhere.path",
            shared.as_os_str()
        ]));
        // Paths of one cost: as many names, and as long. Fewer of them than the hooks directories
        // looked at take every look, and no more of the looks than need be is left to fill.
        let path = |i: usize| format!("{}/{i:04}", "/x".repeat(280));
        let run = |setting: &str, paths: usize, again: usize| {
            let (section, name) = setting.split_once('.').unwrap();
            let given = format!("path = {}\n", held.display());
            let mut settings = format!("[include]\n{}[{section}]\n", given.repeat(1 + again));
            for i in 0..paths {
                settings.push_str(&format!("{name} = {}\n", path(i)));
            }
            std::fs::write(&shared, settings).unwrap();
            let _asking = GitAsking::open();
            let (e, _, names) = include_cost(|| expand(&root, &FsPolicy::default(), &[], None));
            let masked = e.readonly.iter().any(|m| m.path == held);
            let taken = GIT_LOOKS.with_borrow(|looks| looks.taken);
            (e.refused, masked, names, taken)
        };
        // The looks the launch takes with none of the paths, one more path, and one more of the
        // include already given.
        let costs = |setting: &str| {
            let taken = |paths, again| run(setting, paths, again).3;
            let one = (taken(20, 0) - taken(10, 0)) / 10;
            (
                taken(10, 0) - 10 * one,
                one,
                (taken(0, 50) - taken(0, 0)) / 50,
            )
        };
        for setting in ["include.path", "core.hooksPath"] {
            let (none, one, include) = costs(setting);
            let most = (GIT_LOOKS_MAX - none) / one;
            let (refused, masked, ..) = run(setting, most, 0);
            assert_eq!((refused, masked), (None, true), "{setting}");
            let refuses_at = |last: usize, paths: usize, again: usize| {
                let (refused, masked, names, taken) = run(setting, paths, again);
                let why = refused.unwrap_or_else(|| panic!("{setting}: refused"));
                assert!(
                    why.contains("take more to resolve")
                        && why.contains(&format!("`{}`", path(last))),
                    "{setting}: {why}"
                );
                assert!(!masked || setting == "core.hooksPath", "{setting}: masked");
                assert!(names <= most + 3, "{setting}: {names} names looked at");
                assert!(taken < GIT_LOOKS_MAX + 5000, "{setting}: {taken} looks");
            };
            refuses_at(most, most + 30, 0);
            // The last path alone, the looks running out with the first quarter of them, where a
            // link on the way is looked for, and with the third, where it is resolved.
            for left in [one / 4, one * 3 / 4] {
                let again = (GIT_LOOKS_MAX - none - (most - 1) * one - left) / include;
                refuses_at(most - 1, most, again);
            }
        }

        let (none, one, _) = costs("core.hooksPath");
        let part = (GIT_LOOKS_MAX - none) / one * 2 / 3;
        assert_eq!(run("core.hooksPath", part, 0).0, None);
        assert!(git(&git_args![
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "one"
        ]));
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            root.join("tree").as_os_str()
        ]));
        assert!(
            run("core.hooksPath", part, 0).0.is_some(),
            "each work tree looks at them"
        );
    }

    /// A path the looks run out at is refused there and then, whether they do where a link on the
    /// way is looked for or where the path is resolved, and not only by what is looked at after it.
    #[test]
    fn a_path_the_looks_run_out_at_is_refused_there() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let reach = Reach::of(&root, &[], None);
        let repo = GitRepo::main(&root);
        let value = format!("/absent{}", "/x".repeat(100));
        let hooks = |values: &[Vec<u8>]| {
            let mut refused = None;
            let masks = git_hook_dirs(&reach, &repo, values, &mut Vec::new(), &mut refused);
            assert_eq!(masks.len(), 1, "`.git/hooks` alone: {masks:?}");
            refused
        };
        let include = |entries: &str| {
            let found = include_entries(&reach, &repo, entries.as_bytes());
            assert!(found.files.is_empty(), "{:?}", found.files);
            found.refused
        };
        let entry = format!("file:/c\0include.path\n{value}\0");
        let value = [value.into_bytes()];
        let _asking = GitAsking::open();
        for (what, without, with) in [
            (
                "core.hooksPath",
                &(|| hooks(&[])) as &dyn Fn() -> Option<String>,
                &(|| hooks(&value)) as &dyn Fn() -> Option<String>,
            ),
            ("include.path", &|| include(""), &|| include(&entry)),
        ] {
            let taken = |look: &dyn Fn() -> Option<String>| {
                forget_includes_read();
                assert_eq!(look(), None, "{what}");
                GIT_LOOKS.with_borrow(|looks| looks.taken)
            };
            let (before, one) = (taken(without), taken(with) - taken(without));
            for left in [one / 4, one * 3 / 4, one] {
                forget_includes_read();
                GIT_LOOKS.with_borrow_mut(|looks| looks.taken = GIT_LOOKS_MAX - before - left);
                let refused = with();
                assert_eq!(
                    refused.is_some_and(|why| why.contains("take more to resolve")),
                    left < one,
                    "{what}: {left} looks left of the {one} it takes"
                );
            }
        }
    }

    /// Two files that include one relative name include two files, each read against the directory of
    /// the file that sets it, and both are held.
    #[test]
    fn one_relative_include_in_two_directories_is_two_files() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping relative includes: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let included = ["a", "b"].map(|dir| {
            std::fs::create_dir(root.join(dir)).unwrap();
            let file = root.join(dir).join("set.cfg");
            std::fs::write(&file, "[include]\npath = more.cfg\n").unwrap();
            std::fs::write(root.join(dir).join("more.cfg"), "").unwrap();
            assert!(git(&git_args![
                "config",
                "--add",
                "include.path",
                file.as_os_str()
            ]));
            root.join(dir).join("more.cfg")
        });
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert_eq!(e.refused, None);
        for file in included {
            assert!(e.readonly.iter().any(|m| m.path == file), "{file:?}");
        }
    }

    /// A file two work trees include is followed for each of them: a relative `core.hooksPath` it
    /// sets names a directory of each, and git runs hooks from both.
    #[test]
    fn a_hooks_path_of_a_shared_include_is_held_in_every_work_tree() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a shared include: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let shared = tmp.path().canonicalize().unwrap().join("shared.cfg");
        std::fs::write(&shared, "[core]\n\thooksPath = .husky\n").unwrap();
        assert!(git(&git_args![
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "one"
        ]));
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            root.join("tree").as_os_str()
        ]));
        assert!(git(&git_args![
            "config",
            "includeIf.onbranch:elsewhere.path",
            shared.as_os_str()
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert_eq!(e.refused, None);
        for tree in [root.clone(), root.join("tree")] {
            let hooks = tree.join(".husky");
            assert!(
                e.readonly.iter().any(|m| m.path == hooks),
                "{hooks:?}: {:?}",
                e.readonly
            );
        }
    }

    /// What was read of the includes for one cage does not answer for another that writes more, in
    /// one span of questions.
    #[test]
    fn an_include_is_judged_again_for_a_cage_that_writes_where_it_is() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping an include in a bind: no git on this host");
            return;
        };
        let shared = tmp.path().canonicalize().unwrap().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let (first, absent) = (shared.join("first.cfg"), shared.join("absent.cfg"));
        std::fs::write(
            &first,
            format!("[include]\n\tpath = {}\n", absent.display()),
        )
        .unwrap();
        assert!(git(&git_args!["config", "include.path", first.as_os_str()]));
        let _asking = GitAsking::open();
        let alone = expand(&root, &FsPolicy::default(), &[], None);
        assert_eq!(alone.refused, None);
        let bind = crate::config::Bind {
            path: shared,
            writable: true,
        };
        let why = expand(&root, &FsPolicy::default(), &[bind], None)
            .refused
            .expect("a file the cage could create");
        assert!(why.contains("absent.cfg"), "{why}");
    }

    /// The included files are counted over the whole span, once each: what the repositories before
    /// one had git include counts against it, the last file the ceiling leaves is followed, and a
    /// file already counted takes no place of its own.
    #[test]
    fn the_include_ceiling_counts_each_file_of_a_span_once() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the include ceiling: no git on this host");
            return;
        };
        let kept = tmp.path().canonicalize().unwrap().join("one.cfg");
        std::fs::write(&kept, "").unwrap();
        for _ in 0..2 {
            assert!(git(&git_args![
                "config",
                "--add",
                "include.path",
                kept.as_os_str()
            ]));
        }
        let refused_after = |before: Vec<PathBuf>| {
            let _asking = GitAsking::open();
            GIT_INCLUDED.with_borrow_mut(|included| included.extend(before));
            expand(&root, &FsPolicy::default(), &[], None).refused
        };
        let others = |n: usize| (0..n).map(|i| PathBuf::from(format!("/other/{i}")));
        assert_eq!(refused_after(others(MASK_MAX - 1).collect()), None);
        assert_eq!(
            refused_after(others(MASK_MAX - 1).chain([kept.clone()]).collect()),
            None
        );
        let why = refused_after(others(MASK_MAX).collect()).expect("one past the ceiling");
        assert!(
            why.contains(&format!("includes more than {MASK_MAX} files"))
                && why.contains(&format!("`{}`", crate::diag::visible_path(&kept))),
            "{why}"
        );
        assert_eq!(
            refused_after(Vec::new()),
            None,
            "a span keeps nothing of the one before"
        );
    }

    /// The hooks directories an included file names are bounded, each counted once however often it
    /// is set: one past the ceiling refuses the launch, naming the setting and the file, and no
    /// mask comes of those before it. At the ceiling the launch goes on.
    #[test]
    fn more_hooks_directories_than_are_looked_at_refuse_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the hooks ceiling: no git on this host");
            return;
        };
        let file = root.join("hooks.cfg");
        std::fs::write(&file, "").unwrap();
        assert!(git(&git_args!["config", "include.path", file.as_os_str()]));
        let hooked = |e: &Expanded| {
            let dirs = e.readonly.iter();
            dirs.filter(|m| m.pattern.contains("core.hooksPath"))
                .count()
        };
        // Out of the cage's reach but for the first, so that the mount ceiling is not what refuses.
        let set = |distinct: usize| {
            let one = |i: usize| match i {
                0 => "\thooksPath = .husky\n".to_string(),
                i => format!("\thooksPath = /elsewhere/{i}\n").repeat(2),
            };
            let all: String = (0..distinct).map(one).collect();
            std::fs::write(&file, format!("[core]\n{all}")).unwrap();
            expand(&root, &FsPolicy::default(), &[], None)
        };
        let e = set(MASK_MAX);
        assert_eq!((e.refused.as_deref(), hooked(&e)), (None, 1));
        let e = set(MASK_MAX + 1);
        let why = e.refused.as_deref().expect("one past the ceiling");
        for what in [
            "`core.hooksPath`",
            &format!("more than {MASK_MAX} directories"),
            "hooks.cfg`",
        ] {
            assert!(why.contains(what), "`{what}` is not in: {why}");
        }
        assert_eq!(hooked(&e), 0, "no mask of those before it");
    }

    /// An answer of the host's git longer than sbx reads refuses the launch rather than being read
    /// as far as it goes, whether git lists the includes of the repository or of one file.
    #[test]
    fn an_include_list_longer_than_sbx_reads_refuses() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping an over-long include list: no git on this host");
            return;
        };
        let config = root.join(".git/config");
        let sound = std::fs::read(&config).unwrap();
        // Absent and out of the cage's reach, so that nothing else refuses.
        let entry = format!("\tpath = /elsewhere/{}.cfg\n", "n".repeat(200));
        let many = "[include]\n".to_string()
            + &entry.repeat(usize::try_from(GIT_ANSWER_MAX).unwrap() / 200);
        let refused = || {
            expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .expect("more than sbx reads")
        };
        let said = format!("with more than {GIT_ANSWER_MAX} bytes");

        append_in_place(&config, &many);
        let why = refused();
        assert!(why.contains(&said) && !why.contains("--file"), "{why}");

        std::fs::write(&config, sound).unwrap();
        std::fs::write(root.join("many.cfg"), &many).unwrap();
        assert!(git(&git_args![
            "config",
            "includeIf.onbranch:elsewhere.path",
            "../many.cfg"
        ]));
        let why = refused();
        assert!(
            why.contains(&said) && why.contains("git config --file"),
            "{why}"
        );
    }

    /// A `core.hooksPath` that names a file where the cage writes refuses the launch: a file runs
    /// no hook, but the cage can replace it with a directory of hooks the host's git runs, and a
    /// directory cannot be held in place of a file.
    #[test]
    fn a_hooks_path_naming_a_file_the_cage_writes_refuses() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping core.hooksPath protection: no git on this host");
            return;
        };
        std::fs::write(root.join(".githooks"), "not hooks").unwrap();
        assert!(git(&git_args!["config", "core.hooksPath", ".githooks"]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e
            .refused
            .as_deref()
            .expect("a file cannot hold hooks in place");
        assert!(why.contains(".githooks") && why.contains("a file"), "{why}");
    }

    /// `.git/config.worktree` is read-only when present. When `.git/config` turns
    /// `extensions.worktreeConfig` on, git reads it, so an absent one refuses the launch; the
    /// setting in an included file is not honored by git, and does not refuse.
    #[test]
    fn a_config_worktree_is_read_only_and_an_absent_one_refuses_when_git_reads_it() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping config.worktree protection: no git on this host");
            return;
        };
        let worktree_config = root.join(".git/config.worktree");
        let protected = |e: &Expanded| e.readonly.iter().any(|m| m.path == worktree_config);

        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(!protected(&e), "absent and not read: nothing to hold");

        std::fs::write(&worktree_config, "").unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(protected(&e), "present: read-only whatever the setting");

        std::fs::remove_file(&worktree_config).unwrap();
        std::fs::write(
            root.join("inc.cfg"),
            "[extensions]\n\tworktreeConfig = true\n",
        )
        .unwrap();
        assert!(git(&git_args!["config", "include.path", "../inc.cfg"]));
        assert!(
            expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .is_none(),
            "git honors the setting from `.git/config` only"
        );

        assert!(git(&git_args![
            "config",
            "extensions.worktreeConfig",
            "true"
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e.refused.as_deref().expect("read by git and absent");
        assert!(
            why.contains("config.worktree") && why.contains("git_writable"),
            "{why}"
        );
        assert!(!worktree_config.exists(), "nothing is created");
    }

    /// Each linked worktree's `commondir` and `config.worktree` are read-only, whatever its name,
    /// and the directories above them are held in place.
    #[test]
    fn each_linked_worktrees_configuration_files_are_read_only() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping linked worktree protection: no git on this host");
            return;
        };
        assert!(git(&git_args![
            "config",
            "extensions.worktreeConfig",
            "true"
        ]));
        std::fs::write(root.join(".git/config.worktree"), "").unwrap();
        let linked = tmp.path().join("linked");
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.as_os_str()
        ]));
        // git turns such a name into `w-t` for a worktree it makes; one made by hand keeps it.
        let odd = root.join(".git/worktrees/w*t");
        std::fs::create_dir_all(&odd).unwrap();
        std::fs::write(odd.join("commondir"), "../..\n").unwrap();
        std::fs::write(odd.join("config.worktree"), "").unwrap();

        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let files: Vec<&Path> = e
            .readonly
            .iter()
            .filter(|m| m.builtin)
            .map(|m| m.path.as_path())
            .collect();
        for worktree in ["linked", "w*t"] {
            for name in ["commondir", "config.worktree"] {
                let path = root.join(".git/worktrees").join(worktree).join(name);
                assert!(
                    files.contains(&path.as_path()),
                    "{worktree}/{name}: {files:?}"
                );
            }
            assert!(
                e.pins.contains(&root.join(".git/worktrees").join(worktree)),
                "{:?}",
                e.pins
            );
        }
    }

    /// A link among these files, or in place of `.git/worktrees`, refuses the launch: the cage
    /// could point it elsewhere while the mask holds what it pointed to. A name the cage chose is
    /// escaped in the refusal rather than written to the terminal as it is.
    #[test]
    fn a_link_among_the_worktree_configuration_files_refuses_and_is_shown_escaped() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping worktree link refusal: no git on this host");
            return;
        };
        std::fs::write(root.join("real.cfg"), "").unwrap();
        std::os::unix::fs::symlink("../real.cfg", root.join(".git/config.worktree")).unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a link refuses");
        assert!(why.contains("symbolic link"), "{why}");
        std::fs::remove_file(root.join(".git/config.worktree")).unwrap();

        let named = root.join(".git/worktrees/a\u{1b}[2Jb");
        std::fs::create_dir_all(&named).unwrap();
        std::os::unix::fs::symlink("/elsewhere", named.join("commondir")).unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a link refuses");
        assert!(
            !why.contains('\u{1b}') && why.contains("\\x1b"),
            "the name is escaped: {why:?}"
        );
        std::fs::remove_dir_all(root.join(".git/worktrees")).unwrap();

        std::os::unix::fs::symlink(tmp.path(), root.join(".git/worktrees")).unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a linked worktrees directory refuses");
        assert!(why.contains("symbolic link"), "{why}");
    }

    /// More worktree entries than masks can hold refuse the launch rather than being read on, and
    /// the end of a session that left as many says so.
    #[test]
    fn more_worktrees_than_masks_can_hold_refuse_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping worktree ceiling: no git on this host");
            return;
        };
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        let entry = |i: usize| root.join(format!(".git/worktrees/w{i}"));
        let past = || {
            let found = watch.findings();
            let said = format!("holds more than {MASK_MAX} entries after the session");
            found.iter().any(|f| f.contains(&said))
        };
        for i in 0..MASK_MAX {
            std::fs::create_dir_all(entry(i)).unwrap();
        }
        assert!(!past(), "all of them are read");
        std::fs::create_dir(entry(MASK_MAX)).unwrap();
        assert!(past(), "the end of a session says it stopped there");
        let e = expand(&root, &FsPolicy::default(), &[], None);
        // What the expansion did find, so a run that refuses nothing says how far it read.
        let why = e.refused.unwrap_or_else(|| {
            panic!(
                "past the ceiling, nothing refused; warnings {:?}, read-only {:?}",
                e.warnings,
                e.readonly.iter().map(|m| &m.path).collect::<Vec<_>>()
            )
        });
        assert!(why.contains("more than"), "{why}");
    }

    /// A `.git`, a `.git/hooks` or a `.git/config` that is a symbolic link refuses the launch,
    /// wherever it leads, naming the link and the form sbx holds in place; `git_writable` lifts it.
    /// A `.git/config` that leads out of the project is refused rather than warned about twice.
    #[test]
    fn a_link_at_the_paths_git_reads_refuses_the_launch() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
        readable_git_dir(&root.join(".git"));
        let root = root.canonicalize().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("config"), b"[core]\n").unwrap();
        std::fs::create_dir_all(root.join("kept-hooks")).unwrap();
        std::fs::write(root.join("repo.gitconfig"), b"[core]\n").unwrap();
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        let refused = |link: &str, instead: &str| {
            let e = expand(&root, &FsPolicy::default(), &[], None);
            let why = e.refused.expect("a link refuses");
            assert!(
                why.contains(&format!(
                    "{}` is a symbolic link",
                    crate::diag::visible_path(&root.join(link))
                )) && why.contains(instead),
                "{why}"
            );
            assert!(
                e.warnings.is_empty(),
                "refused, not warned about: {:?}",
                e.warnings
            );
            assert!(
                expand(&root, &lifted, &[], None).refused.is_none(),
                "git_writable lifts it"
            );
        };

        let hooks = root.join(".git/hooks");
        for target in [Path::new("../kept-hooks"), outside.as_path()] {
            std::os::unix::fs::symlink(target, &hooks).unwrap();
            refused(".git/hooks", "core.hooksPath");
            std::fs::remove_file(&hooks).unwrap();
        }

        let config = root.join(".git/config");
        std::fs::remove_file(&config).unwrap();
        let outside_config = outside.join("config");
        for target in [Path::new("../repo.gitconfig"), outside_config.as_path()] {
            std::os::unix::fs::symlink(target, &config).unwrap();
            refused(".git/config", "include.path");
            std::fs::remove_file(&config).unwrap();
        }
        std::fs::write(&config, b"[core]\n").unwrap();

        std::fs::rename(root.join(".git"), root.join("realgit")).unwrap();
        std::os::unix::fs::symlink("realgit", root.join(".git")).unwrap();
        refused(".git", "the directory it names");
    }

    /// Every refusal about git's files ends with the command that lifts the protection, an
    /// unreadable one included, so a project that needs git's files writable is told how.
    #[test]
    fn a_refusal_about_gits_files_names_the_command_that_lifts_it() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
        readable_git_dir(&root.join(".git"));
        let root = root.canonicalize().unwrap();
        let refused = || {
            let why = expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .expect("refused");
            assert!(
                why.contains("`sbx config set fs.git_writable true`"),
                "{why}"
            );
        };

        std::os::unix::fs::symlink("elsewhere", root.join(".git/hooks")).unwrap();
        refused();
        std::fs::remove_file(root.join(".git/hooks")).unwrap();

        std::fs::write(root.join(".git/commondir"), "../x\n").unwrap();
        refused();
        std::fs::remove_file(root.join(".git/commondir")).unwrap();

        // root traverses whatever it likes, so an unreadable directory is no premise there.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory whatever its mode");
            return;
        }
        let worktrees = root.join(".git/worktrees");
        std::fs::create_dir_all(&worktrees).unwrap();
        std::fs::set_permissions(
            &worktrees,
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None).refused;
        // Restore before asserting, so a failure does not leave the fixture undeletable.
        std::fs::set_permissions(
            &worktrees,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let why = why.expect("an unreadable worktrees directory refuses");
        assert!(
            why.contains("cannot list") && why.contains("`sbx config set fs.git_writable true`"),
            "{why}"
        );
    }

    /// A link above the directory `core.hooksPath` names, or on the way to a file git includes,
    /// refuses the launch as well: a link inside the project counts wherever the resolution meets
    /// it, including through a link outside the project that leads back in, and a resolution
    /// that meets more links than the kernel follows is refused too.
    #[test]
    fn a_link_on_the_way_to_the_hooks_path_or_an_include_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping links on the way to git's files: no git on this host");
            return;
        };
        let refused_at = |link: &Path| {
            let why = expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .expect("a link refuses");
            assert!(
                why.contains(&format!(
                    "{}` is a symbolic link",
                    crate::diag::visible_path(link)
                )),
                "{why}"
            );
        };

        std::fs::create_dir_all(root.join("tools-husky/_")).unwrap();
        std::os::unix::fs::symlink("tools-husky", root.join(".husky")).unwrap();
        assert!(git(&git_args!["config", "core.hooksPath", ".husky/_"]));
        refused_at(&root.join(".husky"));
        assert!(git(&git_args!["config", "--unset", "core.hooksPath"]));

        std::fs::create_dir_all(root.join("realcfg")).unwrap();
        std::fs::write(root.join("realcfg/inc.cfg"), "").unwrap();
        std::os::unix::fs::symlink("realcfg", root.join("cfgdir")).unwrap();
        assert!(git(&git_args![
            "config",
            "include.path",
            "../cfgdir/inc.cfg"
        ]));
        refused_at(&root.join("cfgdir"));

        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(root.join("cfgdir/inc.cfg"), outside.join("back-in")).unwrap();
        let back_in = outside.join("back-in");
        assert!(git(&git_args![
            "config",
            "include.path",
            back_in.as_os_str()
        ]));
        refused_at(&root.join("cfgdir"));

        // git refuses to read an include it cannot resolve, so the loop is met by the hooks path,
        // whose value git reports without resolving it.
        assert!(git(&git_args!["config", "--unset", "include.path"]));
        std::os::unix::fs::symlink("loop-b", outside.join("loop-a")).unwrap();
        std::os::unix::fs::symlink("loop-a", outside.join("loop-b")).unwrap();
        let looped = outside.join("loop-a");
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            looped.as_os_str()
        ]));
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a loop refuses");
        assert!(why.contains("more symbolic links"), "{why}");
    }

    /// The forms a link refusal names are held in place: `core.hooksPath` pointed at a directory of
    /// the tree, and a `.git/config` of its own that includes a file of the tree. Each is masked at
    /// the path git reads, and one outside the project is left alone with no refusal.
    #[test]
    fn the_forms_a_link_refusal_names_are_masked_where_git_reads_them() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the forms a link refusal names: no git on this host");
            return;
        };
        std::fs::create_dir_all(root.join(".githooks")).unwrap();
        std::fs::write(root.join("repo.gitconfig"), "").unwrap();
        assert!(git(&git_args!["config", "core.hooksPath", ".githooks"]));
        assert!(git(&git_args![
            "config",
            "include.path",
            "../repo.gitconfig"
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for held in [".githooks", ".git/hooks", ".git/config", "repo.gitconfig"] {
            assert!(
                e.readonly.iter().any(|m| m.path == root.join(held)),
                "{held}: {:?}",
                e.readonly
            );
        }

        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("inc.cfg"), "").unwrap();
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            outside.as_os_str()
        ]));
        let inc = outside.join("inc.cfg");
        assert!(git(&git_args!["config", "include.path", inc.as_os_str()]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
    }

    /// The reach answers where the cage writes at a host path's own name: the project first, then
    /// the last bind mounted over the path, which holds it only when it is read-write. sbx's data
    /// directory is written under other names, outside the project.
    #[test]
    fn the_reach_of_a_path_is_the_last_mount_over_it() {
        let root = PathBuf::from("/w/proj");
        let bind = |path: &str, writable| crate::config::Bind {
            path: PathBuf::from(path),
            writable,
        };
        let binds = [
            bind("/w", true),
            bind("/w/main/ro", false),
            bind("/w/proj/inner", false),
            bind("/w/main/ro/again", true),
        ];
        let reach = Reach::of(&root, &binds, Some(Path::new("/d/sbx")));
        // The bind inside the project is covered by the project's own mount.
        assert_eq!(
            reach.root_of(Path::new("/w/proj/inner/x")),
            Some(root.as_path())
        );
        assert_eq!(reach.root_of(Path::new("/w/main/x")), Some(Path::new("/w")));
        assert!(!reach.holds(Path::new("/w/main/ro/x")), "read-only there");
        assert_eq!(
            reach.root_of(Path::new("/w/main/ro/again/x")),
            Some(Path::new("/w/main/ro/again"))
        );
        assert!(!reach.holds(Path::new("/elsewhere")));
        assert!(reach.written_elsewhere(Path::new("/d/sbx/projects/h/home/hooks")));
        assert!(!reach.written_elsewhere(Path::new("/d/sbx-other")));
        // A project inside the data directory is answered for as the project.
        let inside = Reach::of(Path::new("/d/sbx/p"), &[], Some(Path::new("/d/sbx")));
        assert!(!inside.written_elsewhere(Path::new("/d/sbx/p/.git/hooks")));
        assert!(inside.written_elsewhere(Path::new("/d/sbx/other")));
    }

    /// A read-write bind that holds the global git configuration, by its name or through a link
    /// that resolves into it, is written by the cage and holds nothing: the warning names the file
    /// that is there. A read-write bind mounted after it inside it, or elsewhere, still holds, and
    /// a read-only bind holding the configuration is not written at all.
    #[test]
    fn a_read_write_bind_holding_the_global_git_configuration_holds_nothing() {
        let tmp = TmpDir::new();
        let base = tmp.path().canonicalize().unwrap();
        let (home, dots, other) = (base.join("home"), base.join("dots"), base.join("other"));
        if !crate::sandbox::binds::bind_reaches_the_cage(&home, Some(&base.join("proj"))) {
            skip_incapable!(
                "skipping the global git configuration: the fixture root is a cage mount"
            );
            return;
        }
        for dir in [&home.join("src"), &dots, &other, &base.join("home2")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(home.join(".gitconfig"), "").unwrap();
        std::fs::write(dots.join("gitconfig"), "").unwrap();
        std::os::unix::fs::symlink(dots.join("gitconfig"), base.join("home2/.gitconfig")).unwrap();
        let read_only = crate::config::Bind {
            path: base.join("home2"),
            writable: false,
        };
        let binds = [
            rw_bind(&home),
            rw_bind(&home.join("src")),
            rw_bind(&dots),
            rw_bind(&other),
            read_only,
        ];
        let global = [
            home.join(".config/git/config"),
            home.join(".gitconfig"),
            base.join("home2/.gitconfig"),
        ];
        let reach = Reach::with_git_global(&base.join("proj"), &binds, None, &global);

        assert!(!reach.holds(&home.join("x")) && reach.writes(&home.join("x")));
        assert!(!reach.holds(&dots.join("x")), "through the link");
        assert!(reach.holds(&home.join("src/x")) && reach.holds(&other.join("x")));
        assert!(!reach.writes(&base.join("home2/x")));
        let unheld: Vec<(&Path, &Path)> = reach.unheld().collect();
        assert_eq!(
            unheld,
            vec![
                (home.as_path(), home.join(".gitconfig").as_path()),
                (dots.as_path(), base.join("home2/.gitconfig").as_path()),
            ],
            "the file that is there is the one named"
        );
    }

    /// A read-write bind at `path`, as the config's canonical binds carry it.
    fn rw_bind(path: &Path) -> crate::config::Bind {
        crate::config::Bind {
            path: path.to_path_buf(),
            writable: true,
        }
    }

    /// A read-write bind is written by the cage at its own name like the project: the directory
    /// `core.hooksPath` names there and a file git includes from there are held, with the
    /// directories above them, in a read-only project too. In a read-only bind, or under a
    /// read-only bind mounted after the read-write one, nothing is added.
    #[test]
    fn what_git_reads_in_a_read_write_bind_is_held_and_nothing_in_a_read_only_one() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping git's files in a bind: no git on this host");
            return;
        };
        let shared = tmp.path().canonicalize().unwrap().join("shared");
        if !crate::sandbox::binds::bind_reaches_the_cage(&shared, Some(&root)) {
            skip_incapable!("skipping git's files in a bind: the fixture root is a cage mount");
            return;
        }
        std::fs::create_dir_all(shared.join("tools")).unwrap();
        let (hooks, inc) = (
            shared.join("tools/hooks"),
            shared.join("tools/team.gitconfig"),
        );
        std::fs::write(&inc, "").unwrap();
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            hooks.as_os_str()
        ]));
        assert!(git(&git_args!["config", "include.path", inc.as_os_str()]));

        let e = expand(&root, &FsPolicy::default(), &[rw_bind(&shared)], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for (held, is_dir) in [(&hooks, true), (&inc, false)] {
            assert!(
                e.readonly
                    .iter()
                    .any(|m| m.path == *held && m.is_dir == is_dir && m.builtin),
                "{}: {:?}",
                held.display(),
                e.readonly
            );
        }
        assert!(e.pins.contains(&shared.join("tools")), "{:?}", e.pins);
        // Absent at launch, so made empty in the bind before it is bound.
        create_absent_dirs(&e).unwrap();
        assert!(hooks.is_dir());
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let binds = agent_binds(&e, &decoys, false);
        assert!(
            binds
                .iter()
                .any(|b| b.writable && b.dest == shared.join("tools")),
            "held in the bind whatever the project's mode: {binds:?}"
        );
        assert!(
            !binds
                .iter()
                .any(|b| b.writable && b.dest.starts_with(&root)),
            "{binds:?}"
        );

        let read_only = |path: &Path| crate::config::Bind {
            path: path.to_path_buf(),
            writable: false,
        };
        for binds in [
            vec![read_only(&shared)],
            vec![rw_bind(&shared), read_only(&shared.join("tools"))],
        ] {
            let e = expand(&root, &FsPolicy::default(), &binds, None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            assert!(
                !e.readonly.iter().any(|m| m.path.starts_with(&shared)),
                "{binds:?}: {:?}",
                e.readonly
            );
        }
    }

    /// A link inside a read-write bind, on the way to the directory `core.hooksPath` names, is a
    /// name the cage could point elsewhere, and refuses the launch as one inside the project does.
    #[test]
    fn a_link_in_a_read_write_bind_on_the_way_to_the_hooks_path_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a link in a bind: no git on this host");
            return;
        };
        let shared = tmp.path().canonicalize().unwrap().join("shared");
        if !crate::sandbox::binds::bind_reaches_the_cage(&shared, Some(&root)) {
            skip_incapable!("skipping a link in a bind: the fixture root is a cage mount");
            return;
        }
        std::fs::create_dir_all(shared.join("real/hooks")).unwrap();
        std::os::unix::fs::symlink("real", shared.join("tools")).unwrap();
        let named = shared.join("tools/hooks");
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            named.as_os_str()
        ]));
        let why = expand(&root, &FsPolicy::default(), &[rw_bind(&shared)], None)
            .refused
            .expect("a link in the bind refuses");
        let link = shared.join("tools");
        assert!(
            why.contains(&format!(
                "{}` is a symbolic link",
                crate::diag::visible_path(&link)
            )),
            "{why}"
        );
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "outside the reach: {:?}", e.refused);
    }

    /// A file git reads in sbx's data directory refuses the launch, since the cage writes there
    /// under other names and a mask at the host name would hold nothing: the directory
    /// `core.hooksPath` names, a file git includes, absent or present, and the repository a `.git`
    /// file names, a submodule's or the project's own.
    #[test]
    fn a_file_git_reads_in_sbxs_data_directory_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping git's files in the data directory: no git on this host");
            return;
        };
        let data = tmp.path().canonicalize().unwrap().join("data");
        let home = data.join("projects/h/home");
        std::fs::create_dir_all(home.join("hooks")).unwrap();
        let refused_at = |path: &Path| {
            let why = expand(&root, &FsPolicy::default(), &[], Some(&data))
                .refused
                .expect("a file git reads in the data directory refuses");
            assert!(
                why.contains("sbx's data directory")
                    && why.contains(&crate::diag::visible_path(path))
                    && why.contains("git_writable"),
                "{why}"
            );
        };
        let hooks = home.join("hooks");
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            hooks.as_os_str()
        ]));
        refused_at(&hooks);
        assert!(git(&git_args!["config", "--unset", "core.hooksPath"]));

        let inc = home.join("team.gitconfig");
        assert!(git(&git_args!["config", "include.path", inc.as_os_str()]));
        refused_at(&inc);
        std::fs::write(&inc, "").unwrap();
        refused_at(&inc);
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(git(&git_args!["config", "--unset", "include.path"]));

        std::fs::create_dir_all(data.join("modules")).unwrap();
        let repo = data.join("modules/sub");
        let separate = git_args!["--separate-git-dir", repo.as_os_str()];
        assert!(git_repo_at(&root.join("sub"), &separate) && git(&git_args!["add", "sub"]));
        refused_at(&repo);

        let worktree = tmp.path().join("linked");
        let repo = data.join("linked.git");
        let separate = git_args!["--separate-git-dir", repo.as_os_str()];
        assert!(git_repo_at(&worktree, &separate));
        let why = expand(&worktree, &FsPolicy::default(), &[], Some(&data))
            .refused
            .expect("a `.git` file naming the data directory refuses");
        assert!(
            why.contains("sbx's data directory") && why.contains(&crate::diag::visible_path(&repo)),
            "{why}"
        );
    }

    /// A submodule whose `.git` file names a repository in a read-write bind has that repository
    /// held like one in the project, and the end of the session follows it there: a gitlink added
    /// inside it during the session is named.
    #[test]
    fn a_submodules_repository_in_a_read_write_bind_is_held_and_watched() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a submodule's repository in a bind: no git on this host");
            return;
        };
        let shared = tmp.path().canonicalize().unwrap().join("shared");
        if !crate::sandbox::binds::bind_reaches_the_cage(&shared, Some(&root)) {
            skip_incapable!(
                "skipping a submodule's repository in a bind: the fixture root is a \
                 cage mount"
            );
            return;
        }
        let repo = shared.join("modules/sub");
        std::fs::create_dir_all(shared.join("modules")).unwrap();
        let separate = git_args!["--separate-git-dir", repo.as_os_str()];
        assert!(git_repo_at(&root.join("sub"), &separate) && git(&git_args!["add", "sub"]));
        let binds = [rw_bind(&shared)];

        let e = expand(&root, &FsPolicy::default(), &binds, None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for held in [repo.join("config"), repo.join("hooks")] {
            assert!(
                e.readonly.iter().any(|m| m.path == held && m.builtin),
                "{}: {:?}",
                held.display(),
                e.readonly
            );
        }
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(!e.readonly.iter().any(|m| m.path.starts_with(&shared)));

        let watch = GitWatch::start(&root, false, &binds, None).expect("a protected `.git`");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        let in_sub = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(git_args!["-C", root.join("sub").as_os_str()])
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        assert!(git_repo_at(&root.join("sub/inner"), &[]) && in_sub(&git_args!["add", "inner"]));
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("sub/inner/.git` is a submodule's repository")),
            "{found:#?}"
        );
    }

    /// A main repository with a linked worktree `feat` beside it, both canonical, with a git
    /// runner in the main repository; `None` where there is no git to make them or the fixture
    /// root is a cage mount, which a bind of the main repository would not reach.
    fn linked_worktree(tmp: &TmpDir) -> Option<(PathBuf, PathBuf, impl Fn(&[&OsStr]) -> bool)> {
        let (main, git) = git_project(tmp)?;
        let feat = tmp.path().canonicalize().unwrap().join("feat");
        if !crate::sandbox::binds::bind_reaches_the_cage(&main, Some(&feat)) {
            return None;
        }
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            feat.as_os_str()
        ]));
        Some((main, feat, git))
    }

    /// A linked worktree's repository is carried like a `.git` directory wherever the cage writes
    /// it. Without a bind, the directory a relative `core.hooksPath` names in the worktree is held,
    /// and the main repository, which the cage does not write, neither holds nor refuses anything.
    /// With the main repository in a read-write bind, its configuration and hooks and the
    /// worktree's own files are held, and so are its other work trees there, the main checkout and
    /// a worktree kept inside it; an absent `config.worktree` git reads refuses, and the cage's git
    /// is told the configuration is held. A read-only bind over the main `.git` holds nothing.
    #[test]
    fn a_linked_worktrees_repository_is_carried_where_the_cage_writes() {
        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping a linked worktree's repository: no git, or a cage mount");
            return;
        };
        assert!(git(&git_args!["config", "core.hooksPath", ".husky/_"]));
        assert!(git(&git_args![
            "worktree", "add", "-q", "--detach", ".wt/sib"
        ]));
        assert!(git(&git_args![
            "config",
            "extensions.worktreeConfig",
            "true"
        ]));
        let common = main.join(".git");
        let own = common.join("worktrees/feat");
        let sib = common.join("worktrees/sib");
        let held =
            |e: &Expanded, path: &Path| e.readonly.iter().any(|m| m.path == path && m.builtin);

        let e = expand(&feat, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for path in [feat.join(".git"), feat.join(".husky/_")] {
            assert!(held(&e, &path), "{}: {:?}", path.display(), e.readonly);
        }
        assert!(
            !e.readonly.iter().any(|m| m.path.starts_with(&main)),
            "{:?}",
            e.readonly
        );

        let binds = [rw_bind(&main)];
        for absent in [
            common.join("config.worktree"),
            own.join("config.worktree"),
            sib.join("config.worktree"),
        ] {
            let why = expand(&feat, &FsPolicy::default(), &binds, None)
                .refused
                .expect("absent and read by git");
            assert!(
                why.contains(&format!("{}`", crate::diag::visible_path(&absent))),
                "{why}"
            );
            std::fs::write(&absent, "").unwrap();
        }
        let e = expand(&feat, &FsPolicy::default(), &binds, None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for path in [
            common.join("config"),
            common.join("hooks"),
            common.join("config.worktree"),
            own.join("commondir"),
            own.join("config.worktree"),
            own.join("gitdir"),
            feat.join(".husky/_"),
            main.join(".husky/_"),
            sib.join("gitdir"),
            main.join(".wt/sib/.git"),
            main.join(".wt/sib/.husky/_"),
        ] {
            assert!(held(&e, &path), "{}: {:?}", path.display(), e.readonly);
        }
        assert!(e.pins.contains(&own), "{:?}", e.pins);
        let config = e.git_config.as_deref().expect("a repository");
        assert_eq!(config, common.join("config"));
        assert!(e.covering(config).is_some());

        let read_only = crate::config::Bind {
            path: common.clone(),
            writable: false,
        };
        let e = expand(
            &feat,
            &FsPolicy::default(),
            &[rw_bind(&main), read_only],
            None,
        );
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(
            !e.readonly.iter().any(|m| m.path.starts_with(&common)),
            "{:?}",
            e.readonly
        );
    }

    /// A linked worktree's `commondir` that does not name the repository whose `worktrees` holds
    /// it, or an absent one, refuses the launch where the cage writes it: git in that worktree
    /// would read the configuration and the hooks of the directory it names, or of the worktree's
    /// own directory, where the cage could make a repository. Where the cage does not write it,
    /// nothing is refused.
    #[test]
    fn a_linked_worktrees_commondir_git_would_not_write_refuses_where_the_cage_writes_it() {
        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping a linked worktree's commondir: no git, or a cage mount");
            return;
        };
        assert!(git(&git_args![
            "worktree", "add", "-q", "--detach", ".wt/sib"
        ]));
        let other = tmp.path().canonicalize().unwrap().join("other");
        assert!(git_repo_at(&other, &[]));
        let refused = |project: &Path, binds: &[crate::config::Bind]| {
            expand(project, &FsPolicy::default(), binds, None).refused
        };
        let sib = main.join(".git/worktrees/sib/commondir");
        for commondir in [main.join(".git/worktrees/feat/commondir"), sib.clone()] {
            std::fs::write(&commondir, path_line("", &other.join(".git"))).unwrap();
            let why = refused(&main, &[]).expect("another repository");
            assert!(
                why.contains(&format!(
                    "{}` does not name",
                    crate::diag::visible_path(&commondir)
                )),
                "{why}"
            );
            std::fs::remove_file(&commondir).unwrap();
            let why = refused(&main, &[]).expect("none");
            let dir = commondir.parent().unwrap();
            assert!(
                why.contains(&format!(
                    "{}` holds no `commondir`",
                    crate::diag::visible_path(dir)
                )),
                "{why}"
            );
            std::fs::write(&commondir, "../..\n").unwrap();
            assert_eq!(refused(&main, &[]), None);
        }

        std::fs::remove_file(&sib).unwrap();
        assert_eq!(refused(&feat, &[]), None, "not the cage's to write");
        assert!(refused(&feat, &[rw_bind(&main)]).is_some());
        std::fs::write(&sib, path_line("", &other.join(".git"))).unwrap();
        assert_eq!(refused(&feat, &[]), None, "not the cage's to write");
        assert!(refused(&feat, &[rw_bind(&main)]).is_some());
    }

    /// A linked worktree whose `gitdir` cannot be read is still one git runs in, so where the cage
    /// writes the listing the launch refuses rather than leave that worktree unprotected, and the
    /// end of a session names one hidden that way during it. Where the cage does not write it,
    /// nothing is refused. Made unreadable as a directory in place of the file, which holds as root.
    #[test]
    fn a_worktree_listing_that_cannot_be_read_refuses_where_the_cage_writes_it() {
        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping an unreadable worktree listing: no git, or a cage mount");
            return;
        };
        let watch = GitWatch::start(&main, false, &[], None).expect("a carried repository");
        assert!(git(&git_args![
            "worktree", "add", "-q", "--detach", ".wt/sib"
        ]));
        let gitdir = main.join(".git/worktrees/sib/gitdir");
        std::fs::remove_file(&gitdir).unwrap();
        std::fs::create_dir(&gitdir).unwrap();
        let findings = watch.findings();
        assert!(
            findings
                .iter()
                .any(|f| f.contains("cannot be read")
                    && f.contains(&crate::diag::visible_path(&gitdir))),
            "{findings:?}"
        );
        let why = expand(&main, &FsPolicy::default(), &[], None)
            .refused
            .expect("an unreadable listing where the cage writes refuses");
        assert!(why.contains(&crate::diag::visible_path(&gitdir)), "{why}");
        assert_eq!(
            expand(&feat, &FsPolicy::default(), &[], None).refused,
            None,
            "not the cage's to write"
        );
    }

    /// A worktree that is not where git lists it is one sbx protects nowhere, and git still works
    /// in one that was moved by hand: the launch says so where the cage writes the listing, in one
    /// line, and says nothing more once git lists the one that was moved and has dropped the one
    /// that is gone.
    #[test]
    fn a_worktree_that_is_not_where_git_lists_it_is_said() {
        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping a moved worktree: no git, or a cage mount");
            return;
        };
        for name in [".wt/a", ".wt/b"] {
            assert!(git(&git_args!["worktree", "add", "-q", "--detach", name]));
        }
        let look = |root: &Path| {
            let e = expand(root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            let missing = |w: &&String| w.contains("where there is none");
            let said: Vec<_> = e.warnings.iter().filter(missing).cloned().collect();
            (said, e.readonly)
        };
        let shown = |path: &str| crate::diag::visible_path(&main.join(path));
        assert!(look(&main).0.is_empty(), "both are there");

        std::fs::rename(main.join(".wt/a"), main.join(".wt/moved")).unwrap();
        let (said, readonly) = look(&main);
        assert_eq!(said.len(), 1, "{said:#?}");
        for part in [
            &format!("`{}`", shown(".git/worktrees/a/gitdir")),
            &format!("at `{}`, where there is none.", shown(".wt/a")),
            "git worktree repair",
            "git worktree prune",
        ] {
            assert!(said[0].contains(part), "{part}: {said:#?}");
        }
        let moved = main.join(".wt/moved/.git");
        let held = |readonly: &[Masked]| readonly.iter().any(|m| m.path == moved);
        assert!(moved.is_file() && !held(&readonly), "{readonly:?}");

        std::fs::remove_dir_all(main.join(".wt/b")).unwrap();
        let (said, _) = look(&main);
        assert_eq!(said.len(), 1, "{said:#?}");
        assert!(
            said[0].contains("where there is none (1 more like it)."),
            "{said:#?}"
        );
        assert!(look(&feat).0.is_empty(), "not the cage's to write");

        assert!(git(&git_args!["worktree", "repair", ".wt/moved"]));
        assert!(git(&git_args!["worktree", "prune"]));
        let (said, readonly) = look(&main);
        assert!(said.is_empty(), "{said:#?}");
        assert!(held(&readonly), "{readonly:?}");
    }

    /// The end of a session looks at the repository a linked worktree's `.git` file names: a
    /// gitlink added to the worktree's own index is named, and a `commondir` appearing in the main
    /// `.git` is named where the cage writes it, not where it does not, as the next launch refuses
    /// on it.
    #[test]
    fn the_git_watch_follows_a_linked_worktrees_repository() {
        let tmp = TmpDir::new();
        let Some((main, feat, _git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping the watch of a linked worktree: no git, or a cage mount");
            return;
        };
        let binds = [rw_bind(&main)];
        let watch = GitWatch::start(&feat, false, &binds, None).expect("a carried repository");
        let outside = GitWatch::start(&feat, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        assert!(GitWatch::start(&feat, true, &binds, None).is_none());

        let commondir = main.join(".git/commondir");
        std::fs::write(&commondir, "../x\n").unwrap();
        // The next launch refuses on it where the cage writes it, and only there.
        let refused = |binds: &[crate::config::Bind]| {
            expand(&feat, &FsPolicy::default(), binds, None).refused
        };
        assert!(refused(&binds).is_some_and(|why| why.contains(".git/commondir` is present")));
        assert_eq!(refused(&[]), None, "not the cage's to write");
        let in_feat = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(git_args!["-C", feat.as_os_str()])
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        assert!(git_repo_at(&feat.join("emb"), &[]) && in_feat(&git_args!["add", "emb"]));
        let named = |found: &[String], what: &str| found.iter().any(|f| f.contains(what));
        let appeared = format!("{}` appeared", crate::diag::visible_path(&commondir));
        let found = watch.findings();
        assert!(named(&found, &appeared), "{found:#?}");
        assert!(
            named(&found, "emb/.git` is a submodule's repository"),
            "{found:#?}"
        );
        let found = outside.findings();
        assert!(!named(&found, &appeared), "{found:#?}");
    }

    /// The repository a `.git` file names is refused where git would not have made it so: a
    /// `commondir` naming another directory than the repository whose `worktrees` holds it, one
    /// outside a `worktrees` directory, or a link; and, where the cage writes, a repository that is
    /// not a directory. Where the cage does not write, an absent one is git's to fail on.
    #[test]
    fn a_git_file_naming_a_repository_git_would_not_make_refuses_the_launch() {
        let tmp = TmpDir::new();
        let base = tmp.path().canonicalize().unwrap();
        let root = project(&tmp).canonicalize().unwrap();
        let own = base.join("main/.git/worktrees/w");
        let other = base.join("other/.git");
        for dir in [&own, &other, &base.join("loose"), &base.join("shared")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let point_at = |dir: &Path| {
            std::fs::write(root.join(".git"), path_line("gitdir: ", dir)).unwrap();
        };
        let refused = |binds: &[crate::config::Bind]| {
            expand(&root, &FsPolicy::default(), binds, None).refused
        };
        point_at(&own);
        for named in [b"../..\n".to_vec(), path_line("", &base.join("main/.git"))] {
            std::fs::write(own.join("commondir"), named).unwrap();
            assert_eq!(refused(&[]), None);
        }
        std::fs::write(own.join("commondir"), path_line("", &other)).unwrap();
        let why = refused(&[]).expect("another directory");
        assert!(why.contains("commondir` does not name"), "{why}");
        std::fs::remove_file(own.join("commondir")).unwrap();
        std::os::unix::fs::symlink("../..", own.join("commondir")).unwrap();
        assert!(refused(&[]).is_some(), "a link");
        std::fs::write(base.join("loose/commondir"), "..\n").unwrap();
        point_at(&base.join("loose"));
        assert!(refused(&[]).is_some(), "outside a `worktrees` directory");

        let shared = base.join("shared");
        if !crate::sandbox::binds::bind_reaches_the_cage(&shared, Some(&root)) {
            skip_incapable!(
                "skipping an absent repository in a bind: the fixture root is a cage mount"
            );
            return;
        }
        point_at(&shared.join("repo"));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let why = refused(&[rw_bind(&shared)]).expect("the cage could make it");
        assert!(why.contains("which is not a directory"), "{why}");
    }

    /// `value` closed with a line end, in the spellings git reads as the same path: alone, with more
    /// line ends than a path is long, and cut by a NUL byte.
    fn spelled(value: &[u8]) -> [(&'static str, Vec<u8>); 4] {
        [
            ("alone", [value, b"\n"].concat()),
            ("CR LF", [value, b"\r\n\r\n"].concat()),
            ("line ends", [value, &[b'\n'; 9000][..]].concat()),
            (
                "a NUL byte",
                [value, b"\0", &[b'x'; 9000][..], b"\n"].concat(),
            ),
        ]
    }

    /// A `.git` file, a `commondir` and a `gitdir` are read as the host's git reads them, asked here
    /// about each shape: what follows the path, a file at git's bound for a `.git` file and one
    /// past it. What git reads and sbx does not is an error, not a file that names nothing.
    #[test]
    fn a_file_git_reads_a_path_from_names_what_git_reads_there() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping what git reads in its pointers: no git on this host");
            return;
        };
        let base = tmp.path().canonicalize().unwrap();
        let (tree, linked) = (base.join("tree"), base.join("linked"));
        std::fs::create_dir(&tree).unwrap();
        let add = git_args!["worktree", "add", "-q", "--detach", linked.as_os_str()];
        assert!(git(&add));
        let repo = root.join(".git");
        let own = repo.join("worktrees/linked");
        let asked = |dir: &Path, args: &[&str]| -> Option<Vec<u8>> {
            let out = crate::testutil::git().args(args).current_dir(dir).output();
            let out = out.unwrap();
            out.status.success().then_some(out.stdout)
        };
        let path = |out: Vec<u8>, dir: &Path| {
            use std::os::unix::ffi::OsStrExt as _;
            let named = Path::new(OsStr::from_bytes(out.trim_ascii_end()));
            dir.join(named).canonicalize().ok()
        };
        let filled = |line: &[u8], size: u64| {
            let mut body = line.to_vec();
            body.resize(size as usize, b'\n');
            body
        };
        let mut wrong = Vec::new();
        let mut same = |what: String, git: Option<PathBuf>, read: Option<PathBuf>, wanted: bool| {
            if git != read || read.is_some() != wanted {
                wrong.push(format!("{what}: git {git:?}, sbx {read:?}"));
            }
        };

        let dot_git = tree.join(".git");
        let line = b"gitdir: ../proj/.git";
        let mut shapes: Vec<(&str, Vec<u8>, bool)> = Vec::new();
        shapes.extend(spelled(line).map(|(what, body)| (what, body, true)));
        shapes.push(("at the bound", filled(line, GIT_POINTER_MAX), true));
        shapes.push(("past the bound", filled(line, GIT_POINTER_MAX + 1), false));
        shapes.push(("a space", [&line[..], b" \n"].concat(), false));
        shapes.push(("a line, then NUL", [&line[..], b"\n\0\n"].concat(), false));
        shapes.push(("no prefix", b"../proj/.git\n".to_vec(), false));
        let long = [b"gitdir: ", &b"./".repeat(2100)[..], b"../proj/.git\n"].concat();
        shapes.push(("a path too long", long, false));
        shapes.push(("no path", b"gitdir: \n".to_vec(), false));
        for (what, body, wanted) in shapes {
            std::fs::write(&dot_git, body).unwrap();
            let read = gitfile_target(&dot_git).ok().flatten();
            same(
                format!("`.git`, {what}"),
                asked(&tree, &["rev-parse", "--git-dir"]).and_then(|out| path(out, &tree)),
                read.and_then(|named| named.canonicalize().ok()),
                wanted,
            );
        }

        // Cut to nothing by a NUL byte, the path is the directory of the `.git` file, which git reads
        // as soon as it has the shape of a repository.
        std::fs::write(&dot_git, b"gitdir: \0x\n").unwrap();
        let read = || gitfile_target(&dot_git).unwrap().unwrap().canonicalize();
        assert_eq!(read().unwrap(), tree);
        for dir in ["objects", "refs"] {
            std::fs::create_dir(tree.join(dir)).unwrap();
        }
        std::fs::write(tree.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let asked_there =
            asked(&tree, &["rev-parse", "--git-dir"]).and_then(|out| path(out, &tree));
        same(
            "`.git`, a NUL byte first".to_string(),
            asked_there,
            read().ok(),
            true,
        );

        let commondir = own.join("commondir");
        for (what, body) in spelled(b"../..") {
            std::fs::write(&commondir, body).unwrap();
            let read = read_git_path(&commondir, GitPointer::CommonDir).unwrap();
            same(
                format!("`commondir`, {what}"),
                asked(&linked, &["rev-parse", "--git-common-dir"])
                    .and_then(|out| path(out, &linked)),
                read.and_then(|named| named.canonicalize().ok()),
                true,
            );
        }
        std::fs::write(&commondir, "../..\n").unwrap();

        let gitdir = own.join("gitdir");
        let listed = path_line("", &linked.join(".git"));
        let blanks = [listed.trim_ascii_end(), b" \t\r\n \n"].concat();
        for (what, body) in spelled(listed.trim_ascii_end())
            .into_iter()
            .chain([("blanks", blanks)])
        {
            std::fs::write(&gitdir, body).unwrap();
            let Some(out) = asked(&root, &["worktree", "list", "--porcelain", "-z"]) else {
                skip_incapable!("skipping the worktrees git lists: git has no `worktree list -z`");
                break;
            };
            let mut trees = out
                .split(|byte| *byte == 0)
                .filter_map(|field| field.strip_prefix(b"worktree "))
                .filter_map(|tree| path(tree.to_vec(), &root));
            // Cut by a NUL byte, git lists the `.git` of the work tree as the work tree.
            let git = trees.find(|tree| tree.starts_with(&linked)).map(|tree| {
                let last = tree.file_name() == Some(OsStr::new(".git"));
                tree.parent()
                    .filter(|_| last)
                    .map_or(tree.clone(), Path::to_path_buf)
            });
            same(
                format!("`gitdir`, {what}"),
                git,
                listed_work_tree(&own).unwrap(),
                true,
            );
        }

        // Under the longest path the kernel resolves alone, and over it once joined to its directory.
        let dots = b"./".repeat((libc::PATH_MAX as usize - 60) / 2);
        for (kind, file, value) in [
            (GitPointer::CommonDir, &commondir, &b"../.."[..]),
            (GitPointer::WorkTree, &gitdir, b"../../../../linked/.git"),
            (GitPointer::DotGit, &dot_git, b"gitdir: "),
        ] {
            let long = match kind {
                GitPointer::DotGit => [value, &dots[..], b"../proj/.git"].concat(),
                _ => [&dots[..], value].concat(),
            };
            assert!(long.len() < libc::PATH_MAX as usize);
            let mut unread = vec![
                ("past the bound", filled(value, GIT_POINTER_MAX + 1)),
                ("a path too long once joined", long),
            ];
            if kind != GitPointer::DotGit {
                unread.push(("a path too long", [&dots[..], &dots[..], value].concat()));
            }
            for (what, body) in unread {
                std::fs::write(file, body).unwrap();
                if let Ok(read) = read_git_path(file, kind) {
                    wrong.push(format!("{}, {what}: {read:?}", file.display()));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A `.git` file or a `commondir` the cage swapped for a FIFO or a link after the launch looked
    /// at it is read without waiting on it or following it: the read answers an error at once, and
    /// the launch refuses on it.
    #[test]
    fn a_file_git_reads_a_path_from_is_read_without_waiting_or_following_a_link() {
        let tmp = TmpDir::new();
        let (fifo, link) = (tmp.path().join("fifo"), tmp.path().join("link"));
        crate::testutil::make_fifo(&fifo);
        std::fs::write(tmp.path().join("real"), "gitdir: /x\n").unwrap();
        std::os::unix::fs::symlink("real", &link).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let paths = [fifo, link];
        std::thread::spawn(move || {
            for path in paths {
                let _ = tx.send(read_git_path(&path, GitPointer::DotGit).is_err());
            }
        });
        for what in ["a FIFO", "a link"] {
            let refused = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("{what}: the read waited"));
            assert!(refused, "{what} is read as an error");
        }
    }

    /// A linked worktree kept inside the project is carried like the project: its `.git` file, the
    /// directory a relative `core.hooksPath` names in it and the `gitdir` that lists it are held,
    /// in the form `--relative-paths` writes too, and nothing is laid under a worktree whose work
    /// tree is gone. Whatever closes the line of its `gitdir` or of its `commondir` ([`spelled`]),
    /// blanks included in a `gitdir`, it is carried, and one of them too large to be read refuses.
    #[test]
    fn a_worktree_kept_inside_the_project_is_carried_like_the_project() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a worktree inside the project: no git on this host");
            return;
        };
        assert!(git(&git_args!["config", "core.hooksPath", ".husky/_"]));
        for name in [".wt/inner", ".wt/gone"] {
            assert!(git(&git_args!["worktree", "add", "-q", "--detach", name]));
        }
        let mut trees = vec!["inner"];
        if git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            "--relative-paths",
            ".wt/rel",
        ]) {
            trees.push("rel");
        } else {
            skip_incapable!("skipping a worktree's relative paths: git has no --relative-paths");
        }
        std::fs::remove_dir_all(root.join(".wt/gone")).unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let held = |path: &Path| e.readonly.iter().any(|m| m.path == path && m.builtin);
        for name in trees {
            let tree = root.join(".wt").join(name);
            let listed = root.join(".git/worktrees").join(name).join("gitdir");
            for path in [tree.join(".git"), tree.join(".husky/_"), listed] {
                assert!(held(&path), "{}: {:?}", path.display(), e.readonly);
            }
        }
        assert!(held(&root.join(".git/worktrees/gone/gitdir")));
        let gone = root.join(".wt/gone");
        assert!(
            !e.readonly.iter().any(|m| m.path.starts_with(&gone)),
            "{:?}",
            e.readonly
        );
        assert!(!e.pins.iter().any(|p| p.starts_with(&gone)), "{:?}", e.pins);

        let inner = root.join(".wt/inner");
        let own = root.join(".git/worktrees/inner");
        let listed = path_line("", &inner.join(".git"));
        for (file, value) in [
            ("gitdir", listed.trim_ascii_end()),
            ("commondir", &b"../.."[..]),
        ] {
            let blanks = (file == "gitdir").then(|| ("blanks", [value, b" \t\n"].concat()));
            for (what, body) in spelled(value).into_iter().chain(blanks) {
                std::fs::write(own.join(file), body).unwrap();
                let e = expand(&root, &FsPolicy::default(), &[], None);
                assert!(e.refused.is_none(), "`{file}`, {what}: {:?}", e.refused);
                for path in [inner.join(".git"), inner.join(".husky/_")] {
                    assert!(
                        e.readonly.iter().any(|m| m.path == path && m.builtin),
                        "`{file}`, {what}: {:?}",
                        e.readonly
                    );
                }
            }
            let long = [value, &[b'\n'; GIT_POINTER_MAX as usize]].concat();
            std::fs::write(own.join(file), long).unwrap();
            let why = expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .expect("a file sbx does not read in full refuses");
            assert!(why.contains("larger than 1 MiB"), "`{file}`: {why}");
            std::fs::write(own.join(file), [value, b"\n"].concat()).unwrap();
        }

        // An absolute value names the same directory for every work tree, and is said once.
        assert!(git(&git_args![
            "config",
            "core.hooksPath",
            root.as_os_str()
        ]));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let said = e
            .warnings
            .iter()
            .filter(|w| w.contains("the project root itself"));
        assert_eq!(said.count(), 1, "{:#?}", e.warnings);
    }

    /// What git reads for a worktree kept inside the project and for it alone is held too: the
    /// repository of a submodule its index names, under its directory in `worktrees`, and a file in
    /// the project its `config.worktree` includes.
    #[test]
    fn a_sibling_worktrees_own_submodules_and_includes_are_held() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a sibling worktree's own files: no git on this host");
            return;
        };
        let source = tmp.path().join("source");
        assert!(git_repo_at(&source, &[]));
        let file = git_args!["-c", "protocol.file.allow=always"];
        let add = git_args!["submodule", "add", "-q", source.as_os_str(), "sub"];
        assert!(git(&[&file[..], &add[..]].concat()));
        assert!(git(&git_args!["commit", "-q", "--no-verify", "-m", "sub"]));
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            ".wt/inner"
        ]));
        let inner = root.join(".wt/inner");
        let at_inner = git_args!["-C", inner.as_os_str()];
        let update = git_args!["submodule", "update", "-q", "--init"];
        assert!(git(&[&at_inner[..], &file[..], &update[..]].concat()));
        assert!(git(&git_args![
            "config",
            "extensions.worktreeConfig",
            "true"
        ]));
        std::fs::write(root.join(".git/config.worktree"), "").unwrap();
        let included = root.join("inc.cfg");
        std::fs::write(&included, "").unwrap();
        let include = git_args!["config", "--worktree", "include.path", included.as_os_str(),];
        assert!(git(&[&at_inner[..], &include[..]].concat()));
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let modules = root.join(".git/worktrees/inner/modules/sub");
        for path in [
            modules.join("config"),
            modules.join("hooks"),
            inner.join("sub/.git"),
            included,
        ] {
            assert!(
                e.readonly.iter().any(|m| m.path == path && m.builtin),
                "{}: {:?}",
                path.display(),
                e.readonly
            );
        }
        // The worktree's own `modules` directory is held, and the submodule initialized in it is
        // reopened, so a commit in that submodule still works.
        assert!(e.reopened.contains(&modules), "{:?}", e.reopened);
        assert!(e.covering(&modules.join("objects/x")).is_none());
        let planted = root.join(".git/worktrees/inner/modules/planted/config");
        assert!(e.covering(&planted).is_some());
    }

    /// A worktree's `.git` where the cage writes that does not name back the directory whose
    /// `gitdir` lists it refuses the launch: a file naming another repository, a directory, a link.
    /// Where there is none, or where the cage does not write it, nothing is refused.
    #[test]
    fn a_worktrees_git_file_that_does_not_name_its_directory_back_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a worktree's `.git` file: no git on this host");
            return;
        };
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            ".wt/inner"
        ]));
        let dot_git = root.join(".wt/inner/.git");
        let other = tmp.path().canonicalize().unwrap().join("other.git");
        std::fs::create_dir_all(&other).unwrap();
        let refused = || expand(&root, &FsPolicy::default(), &[], None).refused;
        assert_eq!(refused(), None);
        std::fs::write(&dot_git, path_line("gitdir: ", &other)).unwrap();
        let why = refused().expect("another repository");
        assert!(why.contains(".wt/inner/.git` does not name"), "{why}");
        std::fs::remove_file(&dot_git).unwrap();
        std::fs::create_dir(&dot_git).unwrap();
        let why = refused().expect("a directory");
        assert!(
            why.contains("is a directory, a repository of its own"),
            "{why}"
        );
        std::fs::remove_dir(&dot_git).unwrap();
        std::os::unix::fs::symlink(&other, &dot_git).unwrap();
        let why = refused().expect("a link");
        assert!(why.contains("is a symbolic link"), "{why}");
        std::fs::remove_file(&dot_git).unwrap();
        assert_eq!(refused(), None, "a work tree with no `.git`");

        // Beside the project, named by a `gitdir` relative to the worktree's directory, which
        // climbs out of the project on its way there.
        let beside = tmp.path().canonicalize().unwrap().join("beside");
        let add = git_args!["worktree", "add", "-q", "--detach", beside.as_os_str(),];
        if !git(&[&add[..], &git_args!["--relative-paths"][..]].concat()) {
            skip_incapable!("skipping a relative `gitdir`: git has no --relative-paths");
            assert!(git(&add));
        }
        std::fs::write(beside.join(".git"), path_line("gitdir: ", &other)).unwrap();
        assert_eq!(refused(), None, "not the cage's to write");
    }

    /// A bare repository in a read-write bind, whose linked worktree is the project, has the
    /// directory a relative `core.hooksPath` names held inside the repository itself, where git
    /// resolves it when it runs there, and nothing there without the bind.
    #[test]
    fn a_bare_repositorys_relative_hooks_path_is_held_inside_it() {
        let tmp = TmpDir::new();
        let Some((main, _feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping a bare repository's hooks: no git, or a cage mount");
            return;
        };
        let base = tmp.path().canonicalize().unwrap();
        let (bare, project) = (base.join("bare.git"), base.join("bw"));
        let (main, bare_s) = (main.as_os_str(), bare.as_os_str());
        assert!(git(&git_args!["clone", "-q", "--bare", main, bare_s]));
        assert!(git(&git_args![
            "-C",
            bare_s,
            "config",
            "core.hooksPath",
            ".husky/_"
        ]));
        let add = git_args!["worktree", "add", "-q", "--detach", project.as_os_str(),];
        assert!(git(&[&git_args!["-C", bare_s][..], &add[..]].concat()));
        let held = |e: &Expanded, path: &Path| e.readonly.iter().any(|m| m.path == path);
        let e = expand(&project, &FsPolicy::default(), &[rw_bind(&bare)], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for path in [bare.join(".husky/_"), project.join(".husky/_")] {
            assert!(held(&e, &path), "{}: {:?}", path.display(), e.readonly);
        }
        let e = expand(&project, &FsPolicy::default(), &[], None);
        assert!(!held(&e, &bare.join(".husky/_")), "{:?}", e.readonly);
    }

    /// A repository the cage does not write, whose configuration the host's git cannot parse,
    /// refuses the launch rather than reading as one with nothing configured: once the file is
    /// mended, git would read the `core.hooksPath` in it again, and the hooks there were left
    /// writable for the session.
    #[test]
    fn a_repository_the_cage_does_not_write_whose_configuration_git_cannot_read_refuses() {
        let tmp = TmpDir::new();
        let Some((main, _feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping an unreadable configuration: no git, or a cage mount");
            return;
        };
        let base = tmp.path().canonicalize().unwrap();
        let (bare, project) = (base.join("bare.git"), base.join("bw"));
        let (main, bare_s) = (main.as_os_str(), bare.as_os_str());
        assert!(git(&git_args!["clone", "-q", "--bare", main, bare_s]));
        assert!(git(&git_args![
            "-C",
            bare_s,
            "config",
            "core.hooksPath",
            ".husky/_"
        ]));
        let add = git_args!["worktree", "add", "-q", "--detach", project.as_os_str(),];
        assert!(git(&[&git_args!["-C", bare_s][..], &add[..]].concat()));
        let e = expand(&project, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "the control: {:?}", e.refused);

        let mut config = std::fs::read(bare.join("config")).unwrap();
        config.extend_from_slice(b"[broken\n");
        std::fs::write(bare.join("config"), config).unwrap();
        let e = expand(&project, &FsPolicy::default(), &[], None);
        let why = e
            .refused
            .as_deref()
            .expect("an unreadable configuration was read as one with nothing configured");
        assert!(why.contains("cannot be parsed"), "{why}");
    }

    /// Each span of questions to git starts with every look there is at the paths git reads: what
    /// the launch took of them is not missing from the watch it starts, nor from the one that ends
    /// the session. A span opened within another has what is left of that one.
    #[test]
    fn a_span_of_questions_to_git_starts_with_every_look() {
        let path = Path::new("/a");
        for round in 0..2 {
            let _asking = GitAsking::open();
            assert_eq!(git_look(path, 0, path), Ok(()), "{round}");
            assert!(git_look(path, GIT_LOOKS_MAX, path).is_err(), "{round}");
            let _within = GitAsking::open();
            assert!(git_look(path, 0, path).is_err(), "{round}");
        }
    }

    /// Worktrees the cage added whose `commondir` take between them every look there is at the paths
    /// git reads are named at the end of the session, each as one whose `commondir` is not git's,
    /// and so is one that comes after them.
    #[test]
    fn worktrees_that_take_every_look_hide_none_at_the_end_of_a_session() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the watch of the worktrees: no git on this host");
            return;
        };
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        for tree in [".wt/a", ".wt/b", ".wt/c"] {
            assert!(git(&git_args!["worktree", "add", "-q", "--detach", tree]));
        }
        for tree in ["a", "b"] {
            let file = root.join(".git/worktrees").join(tree).join("commondir");
            std::fs::write(file, format!("{}\n", "/a/..".repeat(800))).unwrap();
        }
        // The looks are kept for the span this opens.
        let _asking = GitAsking::open();
        let found = watch.findings();
        assert!(GIT_LOOKS.with_borrow(|looks| looks.past.is_some()));
        for tree in [".wt/a", ".wt/b", ".wt/c"] {
            let named = format!("{tree}` became a worktree");
            let named = found.iter().find(|f| f.contains(&named));
            let named = named.unwrap_or_else(|| panic!("{tree}: {found:#?}"));
            assert!(
                tree == ".wt/c" || named.contains("`commondir` is missing"),
                "{named}"
            );
        }
    }

    /// The end of a session names a worktree that became one of the repository's where the cage
    /// writes, not one the launch carried, and says so when its `commondir` names another
    /// repository, or reaches this one through a link or a `..` where the cage writes, and a
    /// submodule's repository added to the index of a worktree the launch carried.
    #[test]
    fn the_git_watch_names_a_worktree_added_during_the_session() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the watch of the worktrees: no git on this host");
            return;
        };
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            ".wt/inner"
        ]));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            ".wt/added"
        ]));
        let inner = root.join(".wt/inner");
        let at_inner = git_args!["-C", inner.as_os_str()];
        assert!(git_repo_at(&inner.join("emb"), &[]));
        assert!(git(&[&at_inner[..], &git_args!["add", "emb"][..]].concat()));
        let found = watch.findings();
        let named = |what: &str| found.iter().any(|f| f.contains(what));
        assert!(named(".wt/added` became a worktree"), "{found:#?}");
        assert!(!named(".wt/inner` became a worktree"), "{found:#?}");
        assert!(!named("`commondir` is missing"), "{found:#?}");
        assert!(git(&git_args![
            "worktree", "add", "-q", "--detach", ".wt/evil"
        ]));
        std::fs::write(root.join(".git/worktrees/evil/commondir"), "../../../x\n").unwrap();
        let found = watch.findings();
        let evil = found
            .iter()
            .find(|f| f.contains(".wt/evil` became a worktree"))
            .expect("named");
        assert!(evil.contains("`commondir` is missing"), "{evil}");
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            ".wt/climb"
        ]));
        let climb = root.join(".git/worktrees/climb");
        std::fs::create_dir(climb.join("x")).unwrap();
        std::fs::write(climb.join("commondir"), "x/../../..\n").unwrap();
        let found = watch.findings();
        let climbed = found
            .iter()
            .find(|f| f.contains(".wt/climb` became a worktree"))
            .expect("named");
        assert!(climbed.contains("`commondir` is missing"), "{climbed}");
        assert!(git(&git_args![
            "worktree",
            "add",
            "-q",
            "--detach",
            ".wt/linked"
        ]));
        let linked = root.join(".git/worktrees/linked");
        std::os::unix::fs::symlink("../..", linked.join("lnk")).unwrap();
        std::fs::write(linked.join("commondir"), "lnk\n").unwrap();
        let found = watch.findings();
        let through = found
            .iter()
            .find(|f| f.contains(".wt/linked` became a worktree"))
            .expect("named");
        assert!(through.contains("`commondir` is missing"), "{through}");
        assert!(
            named("inner/emb/.git` is a submodule's repository"),
            "{found:#?}"
        );
    }

    /// The todo list of a stopped rebase stays writable, since git rewrites it at each step, so the
    /// `exec` lines in it, which `git rebase --continue` runs, are named instead: by the launch,
    /// and at the end of a session for the ones written during it, in the project's repository and
    /// in a submodule's. A line there at launch is not named again at the end.
    #[test]
    fn the_exec_lines_of_a_stopped_rebase_are_named() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a stopped rebase: no git on this host");
            return;
        };
        let commit = |name: &str, text: &str| {
            std::fs::write(root.join(name), text).unwrap();
            assert!(
                git(&git_args!["add", name])
                    && git(&git_args!["commit", "-q", "--no-verify", "-m", text])
            );
        };
        commit("f", "a");
        assert!(git(&git_args!["checkout", "-q", "-b", "side"]));
        commit("f", "b");
        commit("g", "c");
        assert!(git(&git_args!["checkout", "-q", "@{-1}"]));
        commit("f", "z");
        assert!(git(&git_args!["checkout", "-q", "side"]));
        assert!(
            !git(&git_args!["rebase", "-q", "@{-1}"]),
            "stops on the conflict"
        );
        let todo = root.join(".git/rebase-merge/git-rebase-todo");
        assert!(todo.is_file());
        let append = |file: &Path, line: &str| {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(file)
                .unwrap();
            file.write_all(line.as_bytes()).unwrap();
        };
        let warned = |what: &str| {
            let e = expand(&root, &FsPolicy::default(), &[], None);
            e.warnings.iter().any(|w| w.contains(what))
        };
        assert!(!warned("`exec` lines"));
        append(&todo, "exec make test\n");
        assert!(warned("git-rebase-todo` holds `exec` lines"));

        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        append(&todo, "  x touch planted\n");
        let found = watch.findings();
        let rebase = found
            .iter()
            .find(|f| f.contains("git-rebase-todo` holds 1 `exec` line written"))
            .expect("named");
        assert!(
            rebase.contains("x touch planted") && !rebase.contains("make test"),
            "{rebase}"
        );

        assert!(git_repo_at(&root.join("emb"), &[]) && git(&git_args!["add", "emb"]));
        let emb = root.join("emb/.git/rebase-merge");
        std::fs::create_dir_all(&emb).unwrap();
        append(
            &emb.join("git-rebase-todo"),
            "pick 0000000 c\nexec touch sub\n",
        );
        assert!(warned(
            "emb/.git/rebase-merge/git-rebase-todo` holds `exec` lines"
        ));
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("emb/.git/rebase-merge/git-rebase-todo` holds 1 `exec` line")),
            "{found:#?}"
        );
    }

    /// A stopped operation goes on with the merge strategy its file names, and git runs a program for
    /// one it does not have. The launch and the end of the session name such a strategy, for a
    /// rebase and for a cherry-pick, in the project's repository and in a submodule's; git's own
    /// are passed over, and one there at launch is not named again at the end.
    #[test]
    fn the_merge_strategy_of_a_stopped_operation_is_named_when_it_is_not_gits() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a stopped operation: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        assert!(git_repo_at(&root.join("emb"), &[]) && git(&git_args!["add", "emb"]));
        let write = |file: &str, body: &str| {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, body).unwrap();
        };
        let opts = |strategy: &str| {
            format!("[options]\n\tstrategy = {strategy}\n\tstrategy-option = theirs\n")
        };
        let warned = |file: &str| {
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            e.warnings
                .iter()
                .any(|w| w.contains(&format!("{file}` names")))
        };
        let files = [
            (".git/rebase-merge/strategy", "ort\n", "x/../run\n"),
            (".git/sequencer/opts", &opts("resolve"), &opts("x/../run")),
            ("emb/.git/rebase-merge/strategy", "ours\n", "x/../run\n"),
        ];
        for (file, gits, other) in files {
            write(file, gits);
            assert!(!warned(file), "{file}: git's own");
            write(file, other);
            assert!(warned(file), "{file}");
        }
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        for (file, _, other) in files {
            write(file, &other.replace("run", "late"));
            let found = watch.findings();
            assert!(
                found
                    .iter()
                    .any(|f| f.contains(&format!("{file}` names")) && f.contains("late")),
                "{file}: {found:#?}"
            );
            write(file, other);
        }
    }

    /// A file of a stopped operation that cannot be read is said, at launch and at the end of a
    /// session: what `--continue` would run on the host is then not known. Made unreadable as a
    /// directory in place of the file, which holds as root.
    #[test]
    fn a_file_of_a_stopped_operation_that_cannot_be_read_is_said() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping an unreadable stopped operation: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        for (file, what) in [
            (REBASE_TODO, "it lists the commands of a stopped rebase"),
            (STOPPED_STRATEGIES[0], "it names the merge strategy"),
            (STOPPED_STRATEGIES[1], "it names the merge strategy"),
        ] {
            let at = root.join(".git").join(file);
            let shown = crate::diag::visible_path(&at);
            let said = |lines: &[String], when: &str| {
                let unread = format!("`{shown}` cannot be read{when} (");
                lines
                    .iter()
                    .any(|l| l.starts_with(&unread) && l.contains(what))
            };
            std::fs::create_dir_all(&at).unwrap();
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            assert!(said(&e.warnings, ""), "{file}: {:#?}", e.warnings);
            let found = watch.findings();
            assert!(said(&found, " after the session"), "{file}: {found:#?}");
        }
    }

    /// Whatever git makes of a `sequencer/opts`, a strategy it reads there that is not one of its own
    /// is named, and one it writes itself is not.
    #[test]
    fn a_strategy_git_reads_in_the_options_of_a_cherry_pick_is_never_passed_over() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping a cherry-pick's options: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let reach = Reach::of(&root, &[], None);
        let file = root.join(".git/sequencer/opts");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        for (body, named) in [
            ("[options]\n\tstrategy = ort\n", false),
            ("[options]\r\n\tstrategy = ort\r\n", false),
            ("[options]\n\tstrategy-option = patience\n", false),
            ("[options]\n\tedit = true\n", false),
            ("[options]\n\tstrategy = ort\x0c\n", true),
            ("[options]\n\tstrategy = x/run\n", true),
            ("[OPTIONS]\nSTRATEGY=x/run", true),
            ("[options] strategy = x/run\n", true),
            ("[options]\n\tstrategy = ort\n\tstrategy = x/run\n", true),
            ("[options]\n\tstrategy = x/\"run\"\n", true),
            ("[options]\n\tstrategy = x/\\\nort\n", true),
            ("[options]\n\tstrategy = ort\\\n/run\n", true),
            ("[options]\n\tstrategy = \"ort/run\" ; ort\n", true),
            ("[strategy-option]\n[options] strategy = x/run\n", true),
            (
                "[options]\n\tstrategy-option = strategy = ort\n\tstrategy = x/run\n",
                true,
            ),
        ] {
            std::fs::write(&file, body).unwrap();
            let asked = crate::testutil::git()
                .args(["config", "--file"])
                .arg(&file)
                .args(["-z", "--get", "options.strategy"])
                .output()
                .unwrap();
            let read = asked.stdout.strip_suffix(b"\0");
            let program = read.is_some_and(|read| !GIT_STRATEGIES.contains(&read));
            assert_eq!(program, named, "what git reads in {body:?}: {asked:?}");
            let found = stopped_strategies(&reach, &root.join(".git"));
            assert_eq!(!found.is_empty(), named, "{body:?}: {found:?}");
        }
    }

    /// What was there at launch is kept in a few bytes a line, and in a few bytes at all past a
    /// thousand of them. Whatever a list was and has become, what was added is told, or that it
    /// cannot be.
    #[test]
    fn a_line_added_to_a_list_is_told_whatever_the_list_was() {
        let lines = |of: std::ops::Range<usize>| -> BTreeSet<Vec<u8>> {
            of.map(|n| format!("x {n}").into_bytes()).collect()
        };
        const MOST: usize = LINES_SEEN_MAX;
        for (held, now, added) in [
            (0..3, 0..3, Some(0)),
            (0..3, 1..5, Some(2)),
            (0..3, 0..MOST + 5, Some(MOST + 2)),
            (0..MOST, 0..MOST + 1, Some(1)),
            (0..MOST + 1, 0..MOST + 1, Some(0)),
            (0..MOST + 1, 0..MOST + 2, None),
            (0..MOST + 1, 1..MOST + 2, None),
            (0..MOST + 1, 1..MOST, None),
            (0..MOST + 1, 0..0, Some(0)),
        ] {
            let mut seen = LinesSeen::default();
            seen.hold("todo".into(), &lines(held.clone()));
            let kept = match &seen.lists[Path::new("todo")] {
                ListSeen::Each(each) => each.len(),
                ListSeen::All(_) => 1,
            };
            assert_eq!(kept, if held.len() > MOST { 1 } else { held.len() });
            let now = lines(now);
            let told = seen.added(Path::new("todo"), &now).map(|new| new.len());
            assert_eq!(told, added, "{held:?}");
            // A file that was not there held none of them.
            let other = seen.added(Path::new("other"), &now).map(|new| new.len());
            assert_eq!(other, Some(now.len()));
        }
    }

    /// The end of a session says of a list too long to compare that it changed, and nothing of one
    /// that did not.
    #[test]
    fn a_list_too_long_to_compare_is_named_once_it_changed() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping a long list of a stopped rebase: no git on this host");
            return;
        };
        let write = |name: &str, last: usize| {
            let text: String = match name {
                "rebase-merge/git-rebase-todo" => {
                    (0..last).map(|n| format!("exec run {n}\n")).collect()
                }
                _ => (0..last).map(|n| format!("strategy = run-{n}\n")).collect(),
            };
            let file = root.join(".git").join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        };
        let lists = ["rebase-merge/git-rebase-todo", "sequencer/opts"];
        for name in lists {
            write(name, LINES_SEEN_MAX + 1);
        }
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        for name in lists {
            write(name, LINES_SEEN_MAX + 2);
            let found = watch.findings();
            let told = format!("{name}` changed during the session");
            assert!(found.len() == 1 && found[0].contains(&told), "{found:#?}");
            write(name, LINES_SEEN_MAX + 1);
        }
    }

    /// An `exec` line written during the session that differs from one there at launch only in bytes
    /// that are not UTF-8 is still a line that was not there: it is named, not taken for the old one.
    #[test]
    fn an_exec_line_that_differs_only_in_bytes_that_are_not_utf8_is_named() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a stopped rebase: no git on this host");
            return;
        };
        let commit = |name: &str, text: &str| {
            std::fs::write(root.join(name), text).unwrap();
            assert!(
                git(&git_args!["add", name])
                    && git(&git_args!["commit", "-q", "--no-verify", "-m", text])
            );
        };
        commit("f", "a");
        assert!(git(&git_args!["checkout", "-q", "-b", "side"]));
        commit("f", "b");
        assert!(git(&git_args!["checkout", "-q", "@{-1}"]));
        commit("f", "z");
        assert!(git(&git_args!["checkout", "-q", "side"]));
        assert!(
            !git(&git_args!["rebase", "-q", "@{-1}"]),
            "stops on the conflict"
        );
        let todo = root.join(".git/rebase-merge/git-rebase-todo");
        let mut body = std::fs::read(&todo).unwrap();
        body.extend_from_slice(b"exec ./run\xff\n");
        std::fs::write(&todo, &body).unwrap();

        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        let len = body.len();
        body[len - 2] = 0xfe;
        std::fs::write(&todo, &body).unwrap();
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("git-rebase-todo` holds 1 `exec` line written")),
            "{found:#?}"
        );
    }

    /// A question to the host's git that does not come back, git held on a FIFO the configuration
    /// includes, refuses the launch once the budget is spent, naming it, rather than holding the
    /// launch for good; the questions after it do not wait again, so the whole expansion takes
    /// about one budget.
    #[test]
    fn a_host_git_held_on_a_fifo_refuses_within_the_budget() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping a held git: no git on this host");
            return;
        };
        assert!(git(&git_args!["config", "include.path", "held"]));
        crate::testutil::make_fifo(&root.join(".git/held"));
        let budget = GIT_ASK_BUDGET;
        let started = std::time::Instant::now();
        let why = crate::testutil::returns_within(budget * 3, "an expansion on a held git", {
            let root = root.clone();
            move || expand(&root, &FsPolicy::default(), &[], None).refused
        })
        .expect("a held git refuses");
        // The first question is whether git reads the directory as a repository, and it reads the
        // configuration too, includes and all.
        assert!(
            why.contains("did not answer `git rev-parse --git-dir`"),
            "{why}"
        );
        assert!(
            why.contains(&format!(
                "{}`",
                crate::diag::visible_path(&root.join(".git"))
            )),
            "{why}"
        );
        assert!(
            started.elapsed() < budget * 3 / 2,
            "{:?}",
            started.elapsed()
        );
    }

    /// Append `text` to the file at `path`, in place, as `>>` does.
    fn append_in_place(path: &Path, text: &str) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    /// A directory holding only a `HEAD` and a `commondir` is a repository to git, which reads its
    /// `objects`, `refs` and configuration from the directory the `commondir` names, and runs the
    /// pager that configuration sets. The end of a session names one that appeared below the root,
    /// and the configuration of the directory it names when that changed instead.
    #[test]
    fn the_git_watch_names_a_repository_made_of_a_head_and_a_commondir() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping a commondir repository: no git on this host");
            return;
        };
        let common = root.join(".cache/repo");
        for dir in ["objects", "refs"] {
            std::fs::create_dir_all(common.join(dir)).unwrap();
        }
        std::fs::write(common.join("config"), "[core]\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");

        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(sub.join("commondir"), "../.cache/repo\n").unwrap();
        let read = crate::testutil::git()
            .arg("--git-dir")
            .arg(&sub)
            .args(["rev-parse", "--git-dir"])
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(read, "git reads a HEAD and a commondir as a repository");
        let found = watch.findings();
        assert!(
            found.iter().any(|f| f.contains(&format!(
                "`{}` holds a repository",
                crate::diag::visible_path(&sub)
            ))),
            "{found:#?}"
        );

        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        append_in_place(&common.join("config"), "\tpager = planted\n");
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains(&crate::diag::visible_path(&common.join("config")))),
            "{found:#?}"
        );
    }

    /// Below the project's root, the end of a session names each repository the launch did not
    /// carry whose files git reads for a program changed during the session: an ordinary `.git`
    /// and a bare repository the cage planted, an ignored clone whose configuration it appended to
    /// in place, a hook it added to an untracked one, and a `.git` file it pointed at a repository
    /// of its own. Working in a repository below the root, a commit and a `git status` there, is
    /// not named, and a submodule added during the session is named once, as a submodule.
    #[test]
    fn the_git_watch_names_a_repository_below_the_root_whose_files_changed() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the watch below the root: no git on this host");
            return;
        };
        std::fs::write(root.join(".gitignore"), "vendor/\n").unwrap();
        for dir in ["vendor/x", "untracked/y", "worked", "pointed"] {
            assert!(git_repo_at(&root.join(dir), &[]));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

        let worked = root.join("worked");
        let in_worked = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"])
                .arg(&worked)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        std::fs::write(worked.join("f"), "f").unwrap();
        assert!(
            in_worked(&git_args!["add", "f"])
                && in_worked(&git_args!["commit", "-q", "--no-verify", "-m", "f"])
        );
        assert!(in_worked(&git_args!["status", "--short"]));
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

        assert!(git_repo_at(&root.join("sub"), &[]));
        let bare = root.join("deep/er/bare");
        assert!(git(&git_args!["init", "-q", "--bare", bare.as_os_str()]));
        append_in_place(
            &root.join("vendor/x/.git/config"),
            "[core]\n\tfsmonitor = planted\n",
        );
        std::fs::write(
            root.join("untracked/y/.git/hooks/pre-commit"),
            "#!/bin/sh\n",
        )
        .unwrap();
        let other = root.join("other");
        assert!(git_repo_at(&other, &[]));
        let pointed = root.join("pointed/.git");
        std::fs::remove_dir_all(&pointed).unwrap();
        std::fs::write(&pointed, path_line("gitdir: ", &other.join(".git"))).unwrap();
        assert!(git_repo_at(&root.join("emb"), &[]) && git(&git_args!["add", "emb"]));

        let found = watch.findings();
        let holds = |dir: &str| {
            found.iter().find(|f| {
                f.contains(&format!(
                    "`{}` holds a repository",
                    crate::diag::visible_path(&root.join(dir))
                ))
            })
        };
        for dir in [
            "sub",
            "deep/er/bare",
            "vendor/x",
            "untracked/y",
            "pointed",
            "other",
        ] {
            assert!(holds(dir).is_some(), "{dir}: {found:#?}");
        }
        assert!(holds("worked").is_none(), "{found:#?}");
        assert!(holds("emb").is_none(), "{found:#?}");
        assert!(
            found
                .iter()
                .any(|f| f.contains("emb/.git` is a submodule's repository")),
            "{found:#?}"
        );
        let x = holds("vendor/x").unwrap();
        assert!(x.contains("vendor/x/.git/config`"), "{x}");
        let y = holds("untracked/y").unwrap();
        assert!(y.contains("untracked/y/.git/hooks/pre-commit`"), "{y}");
        assert!(holds("pointed").unwrap().contains("pointed/.git`"));
    }

    /// What a stopped operation runs when it goes on is kept in files of the git directory: a
    /// repository below the root in which one of them was written during the session is named with
    /// that file, and one whose operation was stopped before is not.
    #[test]
    fn the_git_watch_names_what_a_stopped_operation_below_the_root_would_run() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let kept = [
            ("todo", "rebase-merge/git-rebase-todo"),
            ("rebase", "rebase-merge/strategy"),
            ("pick", "sequencer/opts"),
        ];
        for (dir, file) in kept {
            if !git_repo_at(&root.join(dir), &[]) {
                skip_incapable!("skipping the stopped operations below a root: no git here");
                return;
            }
            let file = root.join(dir).join(".git").join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "").unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("no repository at the root");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        for (dir, file) in kept {
            let path = root.join(dir).join(".git").join(file);
            append_in_place(&path, "x/run\n");
            let found = watch.findings();
            let named = format!("`{}`", crate::diag::visible_path(&path));
            assert!(
                found.iter().any(|f| f.contains(&named)),
                "{file}: {found:#?}"
            );
        }
    }

    /// A project with no repository at its root, a directory that holds repositories, has each of
    /// them watched below it: one whose configuration was rewritten during the session is named,
    /// the others are not, and a look through more directories than its bound stops and says so. A
    /// directory tagged as a cache, before the session or during it, is looked through too.
    #[test]
    fn the_git_watch_looks_below_a_root_that_holds_repositories() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["a", "b", "cache/r", "late/r"] {
            if !git_repo_at(&root.join(dir), &[]) {
                skip_incapable!("skipping the watch below a root: no git on this host");
                return;
            }
        }
        let tag = [CACHEDIR_SIGNATURE, b"\n"].concat();
        std::fs::write(root.join("cache/CACHEDIR.TAG"), &tag).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("no repository at the root");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        std::fs::write(root.join("late/CACHEDIR.TAG"), &tag).unwrap();
        for dir in ["b", "cache/r", "late/r"] {
            append_in_place(
                &root.join(dir).join(".git/config"),
                "[core]\n\tpager = planted\n",
            );
        }
        let found = watch.findings();
        let holds = |dir: &str| {
            let at = format!(
                "`{}` holds a repository",
                crate::diag::visible_path(&root.join(dir))
            );
            found.iter().any(|f| f.contains(&at))
        };
        assert!(holds("b") && !holds("a"), "{found:#?}");
        assert!(holds("cache/r"), "a cache tagged before: {found:#?}");
        assert!(
            holds("late/r"),
            "a cache tagged during the session: {found:#?}"
        );
        let bound = NestedBound {
            dirs: 1,
            ..NESTED_AT_END
        };
        let stopped = watch.nested.findings(&BTreeSet::new(), bound);
        assert!(
            stopped
                .iter()
                .any(|f| f.contains("stopped after 1 directories")),
            "{stopped:#?}"
        );
    }

    /// A repository keeps its files' ctimes when it is moved, so the end of a session compares each
    /// with the one the launch found at its path: one moved by a directory above it or by its
    /// `.git`, one taken out of a tagged cache, one put in the place of another, of the one a
    /// `.git` file or link leads to or of the directory a `commondir` names, and a directory that
    /// lacked only a `HEAD` are named, and so is a stopped rebase moved into a repository already
    /// there. One moved or completed inside a tagged cache is named the same way. Working in a
    /// repository, or moving one away, names nothing.
    #[test]
    fn the_git_watch_names_a_repository_moved_as_it_is() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping a moved repository: no git on this host");
            return;
        };
        let at = |path: &str| root.join(path);
        let dir = |path: &str| std::fs::create_dir_all(at(path)).unwrap();
        let write = |path: &str, text: &[u8]| std::fs::write(at(path), text).unwrap();
        let mv = |from: &str, to: &str| {
            // A directory takes the place of an empty one alone.
            let _ = std::fs::remove_dir_all(at(to));
            std::fs::rename(at(from), at(to)).unwrap();
        };
        for repo in [
            "worked", "gone", "kept", "in/tree", "by/git", "cache/r", "same", "other", "filed",
            "file2", "linked", "link2", "sealed", "headless", "bodiless", "stored",
        ] {
            assert!(git_repo_at(&at(repo), &[]));
        }
        write("cache/CACHEDIR.TAG", CACHEDIR_SIGNATURE);
        dir("cache/tagged");
        mv("sealed/.git", "cache/tagged/.git");
        write("cache/tagged/CACHEDIR.TAG", CACHEDIR_SIGNATURE);
        dir("heads");
        mv("headless/.git/HEAD", "heads/headless");
        mv("bodiless/.git/HEAD", "heads/bodiless");
        write("heads/half", b"ref: refs/heads/main\n");
        write("heads/bare", b"ref: refs/heads/main\n");
        for repo in ["half", "common", "common2", "cache/bare"] {
            dir(&format!("{repo}/objects"));
            dir(&format!("{repo}/refs"));
            write(&format!("{repo}/config"), b"[core]\n");
        }
        dir("spare/rebase-merge");
        write("spare/rebase-merge/git-rebase-todo", b"exec planted\n");
        for empty in ["to", "store", "by-file", "by-link", "by-common", "cache/i"] {
            dir(empty);
        }
        for (repo, name) in [
            ("filed", "f"),
            ("file2", "f2"),
            ("linked", "l"),
            ("link2", "l2"),
            ("bodiless", "b"),
        ] {
            dir(&format!("store/{name}"));
            mv(&format!("{repo}/.git"), &format!("store/{name}/.git"));
        }
        write("by-file/.git", b"gitdir: ../store/f/.git\n");
        dir("by-bodiless");
        write("by-bodiless/.git", b"gitdir: ../store/b/.git\n");
        std::os::unix::fs::symlink("../store/l/.git", at("by-link/.git")).unwrap();
        write("by-common/HEAD", b"ref: refs/heads/main\n");
        write("by-common/commondir", b"../common\n");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

        let in_worked = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"])
                .arg(at("worked"))
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        write("worked/f", b"f");
        assert!(in_worked(&git_args!["add", "f"]));
        assert!(in_worked(&git_args![
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "f"
        ]));
        assert!(in_worked(&git_args!["status", "--short"]));
        std::fs::remove_dir_all(at("gone")).unwrap();
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

        // A form's name, what moves and where, the directory that holds the repository and the path
        // named.
        let forms: [[&str; 5]; 14] = [
            [
                "into",
                "stored/.git",
                "cache/i/.git",
                "cache/i",
                "cache/i/.git",
            ],
            [
                "bare",
                "heads/bare",
                "cache/bare/HEAD",
                "cache/bare",
                "cache/bare",
            ],
            ["in", "in/tree", "to/tree", "to/tree", "to/tree/.git"],
            ["by", "by/git/.git", "to/.git", "to", "to/.git"],
            ["cache", "cache/r", "to/r", "to/r", "to/r/.git"],
            ["same", "other/.git", "same/.git", "same", "same/.git"],
            [
                "file",
                "store/f2/.git",
                "store/f/.git",
                "by-file",
                "store/f/.git",
            ],
            [
                "link",
                "store/l2/.git",
                "store/l/.git",
                "by-link",
                "store/l/.git",
            ],
            ["commondir", "common2", "common", "by-common", "common"],
            [
                "rebase",
                "spare/rebase-merge",
                "kept/.git/rebase-merge",
                "kept",
                "kept/.git/rebase-merge/git-rebase-todo",
            ],
            ["half", "heads/half", "half/HEAD", "half", "half"],
            [
                "headless",
                "heads/headless",
                "headless/.git/HEAD",
                "headless",
                "headless/.git",
            ],
            [
                "bodiless",
                "heads/bodiless",
                "store/b/.git/HEAD",
                "by-bodiless",
                "by-bodiless/.git",
            ],
            [
                "tagged",
                "cache/tagged",
                "to/tagged",
                "to/tagged",
                "to/tagged/.git",
            ],
        ];
        for [form, from, to, holder, named] in forms {
            mv(from, to);
            let found = watch.findings();
            let holds = format!(
                "`{}` holds a repository, or a part of one",
                crate::diag::visible_path(&at(holder))
            );
            let named = format!("`{}`", crate::diag::visible_path(&at(named)));
            assert!(
                found
                    .iter()
                    .any(|f| f.starts_with(&holds) && f.contains(&format!("({named}"))),
                "{form}: {named} in {holder}: {found:#?}"
            );
        }
        let found = watch.findings();
        let worked = format!("`{}`", crate::diag::visible_path(&at("worked")));
        assert!(!found.iter().any(|f| f.contains(&worked)), "{found:#?}");
    }

    /// git reads the configuration of a linked worktree, or of any git directory with a
    /// `commondir`, in the directory that file names: it is compared where the walk does not look
    /// at it as a repository of its own, because it has no `HEAD` or lies in a read-write bind. A
    /// `commondir` too large to be read is named.
    #[test]
    fn the_git_watch_follows_the_commondir_of_a_repository_below_the_root() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let bind = tmp.path().canonicalize().unwrap().join("bind");
        let main = bind.join("main");
        let tree = root.join("tree");
        let added = git_repo_at(&main, &[])
            && crate::testutil::git()
                .arg("-C")
                .arg(&main)
                .args(["worktree", "add", "-q"])
                .arg(&tree)
                .output()
                .is_ok_and(|o| o.status.success());
        if !added {
            skip_incapable!("skipping a worktree below the root: no git on this host");
            return;
        }
        let common = root.join("apart");
        std::fs::create_dir_all(common.join("objects")).unwrap();
        std::fs::create_dir_all(common.join("refs")).unwrap();
        std::fs::write(common.join("config"), "[core]\n").unwrap();
        let dot_git = root.join("sub/.git");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::write(dot_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(dot_git.join("commondir"), "../../apart\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let binds = [rw_bind(&bind)];
        for (holder, config) in [
            (&tree, main.join(".git/config")),
            (&root.join("sub"), common.join("config")),
        ] {
            let watch = GitWatch::start(&root, false, &binds, None).expect("no repository here");
            assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
            append_in_place(&config, "[core]\n\tpager = planted\n");
            let found = watch.findings();
            let holds = format!("`{}` holds", crate::diag::visible_path(holder));
            let named = format!("`{}`", crate::diag::visible_path(&config));
            assert!(
                found.len() == 1 && found[0].starts_with(&holds) && found[0].contains(&named),
                "{named}: {found:#?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        // One sbx does not read hides which directory git reads, so it is said, changed or not.
        let commondir = dot_git.join("commondir");
        let long = ["../../apart\n", &"\n".repeat(GIT_POINTER_MAX as usize)].concat();
        std::fs::write(&commondir, long).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &binds, None).expect("no repository here");
        let found = watch.findings();
        let said = format!(
            "`{}`, which sbx cannot read",
            crate::diag::visible_path(&commondir)
        );
        assert!(found.len() == 1 && found[0].contains(&said), "{found:#?}");
    }

    /// A repository below a directory the launch could not list, or in a cache it had no time to
    /// finish, was not seen there: it is said not to have been looked at rather than named as moved.
    /// Another directory put at that path is no longer that one, and a repository in it is named.
    #[test]
    fn a_repository_the_launch_skipped_is_not_said_to_have_been_moved() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["cache/r", "closed/r", "swapped/r", "other/r"] {
            if !git_repo_at(&root.join(dir), &[]) {
                skip_incapable!("skipping what a launch skips: no git on this host");
                return;
            }
        }
        std::fs::write(root.join("cache/CACHEDIR.TAG"), CACHEDIR_SIGNATURE).unwrap();
        for dir in ["closed", "swapped"] {
            mode(&root.join(dir), 0o000);
        }
        let read = std::fs::read_dir(root.join("closed")).is_ok();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let bound = NestedBound {
            caches: Duration::ZERO,
            ..NESTED_AT_LAUNCH
        };
        let reach = Reach::of(&root, &[], None);
        let watch = NestedWatch::start_within(root.clone(), reach, false, bound);
        for dir in ["closed", "swapped"] {
            mode(&root.join(dir), 0o755);
        }
        if read {
            skip_incapable!("skipping a closed directory: this user reads it all the same");
            return;
        }
        assert!(!watch.launch.stopped && watch.launch.skipped.len() == 3);
        std::fs::remove_dir_all(root.join("swapped")).unwrap();
        std::fs::rename(root.join("other"), root.join("swapped")).unwrap();
        let found = watch.findings(&BTreeSet::new(), NESTED_AT_END);
        let at = |dir: &str| format!("`{}`", crate::diag::visible_path(&root.join(dir)));
        assert!(
            found.len() == 2
                && found[0].starts_with(&format!("{} holds a repository", at("swapped/r")))
                && found[1].starts_with(&format!("{} and 1 more", at("closed/r")))
                && found[1].contains("was not looked at when the session began"),
            "{found:#?}"
        );
    }

    /// What a look that no thread but the caller carries finds, in an order that does not vary.
    fn look_alone(watch: &NestedWatch, bound: NestedBound) -> NestedFound {
        let walk = NestedWalk::at(&watch.look.root, bound);
        let walk = (Mutex::new(walk), Condvar::new());
        watch.look.list(&walk, Some(&watch.launch));
        let walk = walk.0.into_inner().unwrap();
        assert!(walk.over);
        walk.found
    }

    /// A panic under the lock of a look does not keep the other threads from finishing it, and one
    /// that kept a directory from being taken in leaves a look that says it stopped.
    #[test]
    fn a_look_outlives_a_panic_under_its_lock() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src/lib")).unwrap();
        let watch = NestedWatch::start(root.clone(), Reach::of(&root, &[], None), false);
        let after_a_panic = |under_the_lock: fn(&mut NestedWalk)| {
            let walk = NestedWalk::at(&root, NESTED_AT_END);
            let walk = (Mutex::new(walk), Condvar::new());
            let panicked = std::thread::scope(|threads| {
                let thread = threads.spawn(|| under_the_lock(&mut walk.0.lock().unwrap()));
                thread.join().is_err()
            });
            assert!(panicked && walk.0.is_poisoned());
            walk
        };

        let walk = after_a_panic(|_| panic!("a thread gives up before it takes a directory"));
        watch.look.list(&walk, None);
        let state = locked(&walk.0);
        assert!(state.over && !state.found.stopped);
        assert_eq!(state.found.walked, watch.launch.walked);

        let walk = after_a_panic(|state| {
            let NestedStep::List(dir, None) = state.next() else {
                return;
            };
            // There is no cache at this place: taking the directory in panics on the way.
            state.listed(dir, Some(0), NestedDir::default());
        });
        let mut state = locked(&walk.0);
        assert!(matches!(state.next(), NestedStep::Wait));
        state.stop();
        assert!(state.found.stopped);
    }

    /// The directories tagged as a cache are looked through after all the others, so that one too
    /// large to finish keeps no repository among the sources from being found: it is named, and the
    /// look is not a stopped one. The repositories they hold are named after those of the sources,
    /// whatever their number.
    #[test]
    fn a_cache_is_looked_through_after_the_rest_of_the_project() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let config = |dir: &str| {
            let git = root.join(dir).join(".git");
            for sub in ["objects", "refs"] {
                std::fs::create_dir_all(git.join(sub)).unwrap();
            }
            std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(git.join("config"), "[core]\n\tpager = planted\n").unwrap();
        };
        for dir in ["a-cache/deep/er", "b-cache", "src/lib"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for cache in ["a-cache", "b-cache"] {
            std::fs::write(root.join(cache).join("CACHEDIR.TAG"), CACHEDIR_SIGNATURE).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let reach = Reach::of(&root, &[], None);
        let watch = NestedWatch::start(root.clone(), reach, false);
        assert!(watch.launch.caches.len() == 2 && watch.launch.skipped.is_empty());
        for n in 0..NESTED_SHOWN {
            config(&format!("a-cache/{n:02}"));
        }
        config("src/lib");
        config("a-cache/deep/er");
        config("b-cache/r");

        let at = |dir: &str| format!("`{}`", crate::diag::visible_path(&root.join(dir)));
        let found = watch.findings(&BTreeSet::new(), NESTED_AT_END);
        assert!(
            found.len() == NESTED_SHOWN + 1
                && found[0].starts_with(&format!("{} holds a repository", at("src/lib")))
                && found[NESTED_SHOWN].starts_with("3 more repositories"),
            "{found:#?}"
        );

        let look = |dirs| {
            let bound = NestedBound {
                dirs,
                ..NESTED_AT_END
            };
            look_alone(&watch, bound)
        };
        let whole = look(NESTED_AT_END.dirs);
        assert!(!whole.stopped && whole.skipped.is_empty());
        assert!(whole.repos.contains_key(&root.join("a-cache/deep/er")));
        // The directory furthest down in a cache comes last.
        let cut = look(whole.walked - 1);
        assert!(!cut.stopped && cut.skipped.keys().eq([&root.join("a-cache")]));
        assert!(cut.repos.contains_key(&root.join("b-cache/r")));
        assert!(!cut.repos.contains_key(&root.join("a-cache/deep/er")));
        // The root and the six directories outside the caches or at their top come before what the
        // caches hold.
        let sources = look(7);
        assert!(!sources.stopped && sources.repos.keys().eq([&root.join("src/lib")]));
        assert!(look(6).stopped);

        // A look that stops before the caches says so once, for them too.
        let stopped = NestedBound {
            dirs: 6,
            ..NESTED_AT_END
        };
        let found = watch.findings(&BTreeSet::new(), stopped);
        assert!(
            found
                .iter()
                .any(|f| f.contains("stopped after 6 directories"))
                && !found.iter().any(|f| f.contains("tagged as a cache")),
            "{found:#?}"
        );

        let no_time = NestedBound {
            caches: Duration::ZERO,
            ..NESTED_AT_END
        };
        let found = watch.findings(&BTreeSet::new(), no_time);
        assert!(
            found.len() == 2
                && found[0].starts_with(&format!("{} holds a repository", at("src/lib")))
                && found[1].starts_with(&format!("{} and 1 more", at("a-cache")))
                && found[1].contains("tagged as a cache, was not looked through to the end"),
            "{found:#?}"
        );
    }

    /// A project that is itself tagged as a cache, a virtual environment for one, is looked through
    /// like another, in the time any project has.
    #[test]
    fn a_project_tagged_as_a_cache_is_looked_through() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::fs::write(root.join("CACHEDIR.TAG"), CACHEDIR_SIGNATURE).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("no repository at the root");
        assert!(watch.nested.launch.caches.is_empty() && watch.nested.launch.walked > 0);
        std::fs::create_dir_all(root.join("sub/.git")).unwrap();
        std::fs::write(root.join("sub/.git/config"), "[core]\n").unwrap();
        let found = watch.findings();
        let sub = format!("`{}`", crate::diag::visible_path(&root.join("sub")));
        assert!(
            found.len() == 1 && found[0].starts_with(&format!("{sub} holds a repository")),
            "{found:#?}"
        );
    }

    /// git refuses to run where the `.git` file is empty, as uv leaves one at the top of its cache:
    /// one the cage makes is not named, and one it then fills is.
    #[test]
    fn an_empty_git_file_is_not_named_until_it_is_filled() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping an empty `.git`: no git on this host");
            return;
        };
        for dir in ["before", "after"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("before/.git"), "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        std::fs::write(root.join("after/.git"), "").unwrap();
        let refused = crate::testutil::git()
            .arg("-C")
            .arg(root.join("after"))
            .args(["config", "--list"])
            .output()
            .unwrap();
        assert!(!refused.status.success(), "git reads an empty `.git`");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        for dir in ["before", "after"] {
            std::fs::write(root.join(dir).join(".git"), "gitdir: ../x\n").unwrap();
        }
        assert_eq!(watch.findings().len(), 2, "{:#?}", watch.findings());
    }

    /// A launch that could not look at every directory below the root judges a repository it did
    /// not reach by the times of its files alone: one whose configuration changed is named for it,
    /// and the others are said not to have been looked at.
    #[test]
    fn a_repository_the_launch_did_not_reach_is_judged_by_its_times() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["a", "b", "c"] {
            if !git_repo_at(&root.join(dir), &[]) {
                skip_incapable!("skipping a launch that stops its look: no git on this host");
                return;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let reach = Reach::of(&root, &[], None);
        let whole = NestedWatch::start(root.clone(), reach.clone(), false);
        assert!(!whole.launch.stopped && whole.launch.repos.len() == 3);
        let bound = NestedBound {
            dirs: 1,
            ..NESTED_AT_LAUNCH
        };
        let watch = NestedWatch::start_within(root.clone(), reach, false, bound);
        assert!(watch.launch.stopped && watch.launch.repos.is_empty());
        let at = |dir: &str| format!("`{}`", crate::diag::visible_path(&root.join(dir)));
        let found = watch.findings(&BTreeSet::new(), NESTED_AT_END);
        assert!(
            found.len() == 1
                && found[0].starts_with(&format!("{} and 2 more", at("a")))
                && found[0].contains("was not looked at when the session began"),
            "{found:#?}"
        );
        append_in_place(&root.join("b/.git/config"), "[core]\n\tpager = planted\n");
        let found = watch.findings(&BTreeSet::new(), NESTED_AT_END);
        assert!(
            found.len() == 2
                && found[0].starts_with(&format!("{} holds a repository", at("b")))
                && found[1].starts_with(&format!("{} and 1 more", at("a"))),
            "{found:#?}"
        );
    }

    /// A look stops when its time is spent, whether threads carry it or, where none could be
    /// started, the caller does, which otherwise finds every repository alone.
    #[test]
    fn a_look_for_repositories_stops_with_its_time_whoever_carries_it() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["a/.git", "b/.git"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let watch = NestedWatch::start(root.clone(), Reach::of(&root, &[], None), false);
        assert!(!watch.launch.stopped && watch.launch.repos.len() == 2);
        let spent = NestedBound {
            time: Duration::ZERO,
            ..NESTED_AT_END
        };
        let found = watch.look.find(None, spent);
        assert!(found.stopped, "carried by threads");
        let found = look_alone(&watch, spent);
        assert!(found.stopped && found.walked == 0, "carried by the caller");
        let whole = look_alone(&watch, NESTED_AT_END);
        assert!(!whole.stopped && whole.repos.len() == 2);
    }

    /// Three names give a directory of the project the shape of a bare repository, and git run
    /// further down reads the repository it finds there: one below such a directory is named, in
    /// its `objects` and `refs` as elsewhere. A real bare repository is not named for the work done
    /// in its linked worktree, a worktree added during the session is named once, by its own
    /// directory, and a change to the configuration they share is named once too.
    #[test]
    fn the_git_watch_looks_below_what_has_the_shape_of_a_bare_repository() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the watch below a bare shape: no git on this host");
            return;
        };
        let bare = root.join("b.git");
        let linked = root.join("linked");
        let in_bare = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"])
                .arg(&bare)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        std::fs::write(root.join("f"), "f").unwrap();
        assert!(
            git(&git_args!["init", "-q", "--bare", bare.as_os_str()])
                && git(&git_args!["add", "f"])
                && git(&git_args![
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-q",
                    "--no-verify",
                    "-m",
                    "f"
                ])
                && git(&git_args![
                    "push",
                    "-q",
                    "--no-verify",
                    bare.as_os_str(),
                    "HEAD:refs/heads/one",
                    "HEAD:refs/heads/two"
                ])
                && in_bare(&git_args![
                    "worktree",
                    "add",
                    "-q",
                    linked.as_os_str(),
                    "one"
                ])
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        std::fs::write(linked.join("f"), "g").unwrap();
        assert!(
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"])
                .arg(&linked)
                .args(["commit", "-q", "--no-verify", "-a", "-m", "g"])
                .output()
                .is_ok_and(|o| o.status.success())
        );
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

        let added = root.join("added");
        assert!(in_bare(&git_args![
            "worktree",
            "add",
            "-q",
            added.as_os_str(),
            "two"
        ]));
        let found = watch.findings();
        assert!(
            matches!(&found[..], [one] if one.contains(&format!(
                "`{}` holds a repository",
                crate::diag::visible_path(&added)
            ))),
            "{found:#?}"
        );
        append_in_place(&bare.join("config"), "[core]\n\tpager = planted\n");
        let config = crate::diag::visible_path(&bare.join("config"));
        let found = watch.findings();
        assert_eq!(
            found.iter().filter(|f| f.contains(&config)).count(),
            1,
            "{found:#?}"
        );

        let src = root.join("src");
        for dir in ["objects", "refs"] {
            std::fs::create_dir_all(src.join(dir)).unwrap();
        }
        std::fs::write(src.join("HEAD"), "").unwrap();
        for dir in ["app", "objects/app", "refs/app"] {
            assert!(git_repo_at(&src.join(dir), &[]));
        }
        let found = watch.findings();
        for dir in ["app", "objects/app", "refs/app"] {
            let at = format!(
                "`{}` holds a repository",
                crate::diag::visible_path(&src.join(dir))
            );
            assert!(found.iter().any(|f| f.contains(&at)), "{dir}: {found:#?}");
        }
    }

    /// A directory that can be entered and not listed hides what is in it from the walk and not
    /// from git, which opens its files by name: it is counted and said, as is a hooks directory in
    /// that state. One closed altogether is said when it was closed during the session, a git
    /// directory included, since the user who opens it again finds what the cage left there; one
    /// that was closed before is not.
    #[test]
    fn the_git_watch_says_which_directories_it_could_not_list() {
        // SAFETY: `geteuid` takes no argument and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("skipping an unlisted directory: root lists every one");
            return;
        }
        let mode = |dir: &Path, bits: u32| {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(bits))
                .unwrap();
        };
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        for dir in ["open/r", "shut/r", "before/r", "named", "closed"] {
            if !git_repo_at(&root.join(dir), &[]) {
                skip_incapable!("skipping an unlisted directory: no git on this host");
                return;
            }
        }
        let hook = root.join("named/.git/hooks/pre-commit");
        std::fs::write(&hook, "#!/bin/sh\n").unwrap();
        mode(&root.join("named/.git/hooks"), 0o311);
        mode(&root.join("before"), 0o000);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("no repository at the root");
        append_in_place(&hook, "planted\n");
        for (dir, bits) in [("open", 0o311), ("shut", 0o000), ("closed/.git", 0o000)] {
            mode(&root.join(dir), bits);
        }
        let found = watch.findings();
        for dir in ["open", "shut", "before", "closed/.git", "named/.git/hooks"] {
            mode(&root.join(dir), 0o755);
        }
        let shown = |dir: &str| crate::diag::visible_path(&root.join(dir));
        let unlisted: Vec<_> = found
            .iter()
            .filter(|f| f.contains("cannot be listed"))
            .collect();
        assert!(
            matches!(&unlisted[..], [one]
                if one.contains(&format!("`{}` and 1 more", shown("open")))),
            "{found:#?}"
        );
        assert!(
            found
                .iter()
                .any(|f| f.contains(&format!("(`{}`)", shown("closed/.git")))),
            "{found:#?}"
        );
        assert!(
            !found.iter().any(|f| f.contains(&shown("before"))),
            "{found:#?}"
        );
        assert!(
            found.iter().any(|f| f.contains(&shown("named"))
                && f.contains("a hooks directory sbx cannot compare in full")),
            "{found:#?}"
        );
    }

    /// A hooks directory holding more than sbx compares is said for that, since one of the hooks
    /// past them may have changed.
    #[test]
    fn a_hooks_directory_past_what_is_compared_is_said() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        if !git_repo_at(&root.join("sub"), &[]) {
            skip_incapable!("skipping a full hooks directory: no git on this host");
            return;
        }
        let hooks = root.join("sub/.git/hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let there = std::fs::read_dir(&hooks).unwrap().count();
        for n in there..NESTED_HOOKS_MAX {
            std::fs::write(hooks.join(format!("h{n}")), "").unwrap();
        }
        let watch = GitWatch::start(&root, false, &[], None).expect("no repository at the root");
        let said = || {
            let found = watch.findings();
            let shown = crate::diag::visible_path(&root.join("sub"));
            let what = "a hooks directory sbx cannot compare in full";
            found.iter().any(|f| f.contains(&shown) && f.contains(what))
        };
        assert!(!said(), "all of them are compared");
        std::fs::write(hooks.join("one-more"), "").unwrap();
        assert!(said());
    }

    /// The time of a project's file system is read from a file created there that leaves no name
    /// behind, and lands within a moment of the host's clock on a local file system; a directory
    /// where no file can be made falls back to the host's clock, set back.
    #[test]
    fn the_file_systems_time_is_read_without_leaving_a_file() {
        let tmp = TmpDir::new();
        let dir = project(&tmp).canonicalize().unwrap();
        let host = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let host = i64::try_from(host).unwrap();
        let listing = || {
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = listing();
        let (secs, _) = file_system_now(&dir);
        assert!((secs - host).abs() <= 2, "{secs} against {host}");
        assert_eq!(listing(), before, "nothing left");
        let (secs, _) = file_system_now(&dir.join("absent"));
        assert!(secs <= host - CLOCK_MARGIN + 1 && secs >= host - CLOCK_MARGIN - 1);
    }

    /// Near the mount budget and past it, a launch whose repository has many work trees says they
    /// are among its mounts and names the way out that fits them.
    #[test]
    fn a_launch_past_the_mount_budget_names_the_worktrees_among_its_mounts() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(git_dir.join("hooks")).unwrap();
        std::fs::write(git_dir.join("config"), "").unwrap();
        readable_git_dir(&git_dir);
        let worktree = |i: usize| {
            let dir = git_dir.join(format!("worktrees/w{i}"));
            let tree = root.join(format!("wt/w{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(dir.join("commondir"), "../..\n").unwrap();
            let listed = path_line("", &tree.join(".git"));
            std::fs::write(dir.join("gitdir"), listed).unwrap();
            std::fs::write(tree.join(".git"), path_line("gitdir: ", &dir)).unwrap();
        };
        (0..20).for_each(worktree);
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let warned = e.warnings.iter().any(|w| {
            w.contains("repository's 20 other work trees") && w.contains("`git worktree remove`")
        });
        assert!(warned, "{:#?}", e.warnings);
        (20..90).for_each(worktree);
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("past the ceiling");
        assert!(why.contains("repository's 90 other work trees"), "{why}");
        assert!(why.contains("`git worktree remove`"), "{why}");
    }

    /// A repository at `dir` with one empty commit, made by the host's git; `false` when git is
    /// not there to make it.
    fn git_repo_at(dir: &Path, args: &[&OsStr]) -> bool {
        let git = |extra: &[&OsStr]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(extra)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        let dir = dir.as_os_str();
        git(&[&git_args!["init", "-q"][..], args, &[dir]].concat())
            && git(&git_args![
                "-C",
                dir,
                "commit",
                "-q",
                "--no-verify",
                "--allow-empty",
                "-m",
                "i",
            ])
    }

    /// A submodule the index names is protected like the project's own repository: its
    /// configuration and hooks, and the `.git` file in its directory, whatever closes the line that
    /// file holds ([`spelled`]), and so is a submodule of that submodule and a repository embedded in
    /// the tree. `git_writable` lifts all of it.
    #[test]
    fn a_submodules_repository_is_read_only_like_the_projects_own() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping submodule protection: no git on this host");
            return;
        };
        let (inner, mid) = (tmp.path().join("inner"), tmp.path().join("mid"));
        assert!(git_repo_at(&inner, &[]) && git_repo_at(&mid, &[]));
        let file = git_args!["-c", "protocol.file.allow=always"];
        let in_mid = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"])
                .arg(&mid)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        let add_inner = [
            &file[..],
            &git_args!["submodule", "add", "-q", inner.as_os_str(), "in"][..],
        ];
        assert!(in_mid(&add_inner.concat()) && in_mid(&git_args!["commit", "-q", "-m", "in"]));
        let add_mid = [
            &file[..],
            &git_args!["submodule", "add", "-q", mid.as_os_str(), "sub"][..],
        ];
        assert!(git(&add_mid.concat()));
        let update = [
            &file[..],
            &git_args!["submodule", "update", "-q", "--init", "--recursive"][..],
        ];
        assert!(git(&update.concat()));
        assert!(git_repo_at(&root.join("emb"), &[]) && git(&git_args!["add", "emb"]));

        for (what, pointer) in spelled(b"gitdir: ../.git/modules/sub") {
            std::fs::write(root.join("sub/.git"), pointer).unwrap();
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{what}: {:?}", e.refused);
            for held in [
                ".git/modules/sub/config",
                ".git/modules/sub/hooks",
                "sub/.git",
                ".git/modules/sub/modules/in/config",
                ".git/modules/sub/modules/in/hooks",
                "sub/in/.git",
                "emb/.git/config",
                "emb/.git/hooks",
            ] {
                assert!(
                    e.readonly
                        .iter()
                        .any(|m| m.path == root.join(held) && m.builtin),
                    "{what}, {held}: {:?}",
                    e.readonly
                );
            }
        }
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(
            expand(&root, &lifted, &[], None).is_empty(),
            "git_writable lifts it"
        );
    }

    /// A split index is read with the shared index it names, wherever it keeps a gitlink: in the
    /// shared index, among the entries the split index adds, and in an entry it replaces, which
    /// carries no path, turning a file of the shared index into a gitlink. Each is held without a
    /// `.gitmodules`, in index versions 2 and 4.
    #[test]
    fn a_split_index_is_read_with_the_shared_index_it_names() {
        for version in ["2", "4"] {
            let tmp = TmpDir::new();
            let Some((root, git)) = git_project(&tmp) else {
                skip_incapable!("skipping a split index: no git on this host");
                return;
            };
            assert!(git(&git_args!["config", "index.version", version]));
            assert!(git(&git_args![
                "config",
                "splitIndex.maxPercentChange",
                "100"
            ]));
            for i in 0..12 {
                std::fs::write(root.join(format!("f{i}")), "x").unwrap();
            }
            assert!(git_repo_at(&root.join("in_shared"), &[]));
            assert!(
                git(&git_args!["add", "."]) && git(&git_args!["update-index", "--split-index"])
            );
            assert!(git_repo_at(&root.join("added"), &[]) && git(&git_args!["add", "added"]));
            std::fs::remove_file(root.join("f3")).unwrap();
            assert!(git_repo_at(&root.join("f3"), &[]) && git(&git_args!["add", "f3"]));

            let index = std::fs::read(root.join(".git/index")).unwrap();
            let blob = parse_git_index_entries(&index, SHA1_LEN).expect("a split index parses");
            let link = blob.link.as_ref().expect("a split index");
            let shared = std::fs::read(root.join(format!(".git/sharedindex.{}", link.shared)));
            let shared = parse_git_index_entries(&shared.unwrap(), SHA1_LEN).unwrap();
            let gitlink = |e: &IndexEntry, path: &[u8]| e.mode == GITLINK_MODE && e.path == path;
            assert!(shared.entries.iter().any(|e| gitlink(e, b"in_shared")));
            assert!(blob.entries.iter().any(|e| gitlink(e, b"added")));
            assert!(
                blob.entries.iter().any(|e| gitlink(e, b"")),
                "a replaced entry"
            );
            assert!(
                shared
                    .entries
                    .iter()
                    .any(|e| e.path == b"f3" && e.mode != GITLINK_MODE)
            );

            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            for held in ["in_shared", "added", "f3"] {
                let config = root.join(held).join(".git/config");
                assert!(
                    e.readonly.iter().any(|m| m.path == config && m.builtin),
                    "v{version} {held}: {:?}",
                    e.readonly
                );
            }
        }
    }

    /// A repository's object format is read from its configuration as git reads it, which git
    /// itself answers for each file here (`git config -f`, which reads that file alone): the
    /// forms a key and a value can take, the sections it does not count in, and the files git
    /// refuses to parse.
    #[test]
    fn the_object_format_is_read_as_git_reads_it() {
        let tmp = TmpDir::new();
        let file = tmp.path().join("config");
        let cases: &[&[u8]] = &[
            b"[extensions]\n\tobjectformat = sha256\n",
            b"[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
            b"[Extensions]\n\tObjectFormat = sha256\n",
            b"[extensions] objectFormat = sha256\n",
            b"[extensions]\nobjectformat = sha256 # a comment\n",
            b"[extensions]\nobjectformat = sha256;c\n",
            b"[extensions]\nobjectformat = \"sha256\"\n",
            b"[extensions]\nobjectformat = \" sha256\"\n",
            b"[extensions]\nobjectformat = sha\\\n256\n",
            b"[extensions]\r\nobjectformat = sha256\r\n",
            b"\xef\xbb\xbf[extensions]\nobjectformat = sha256\n",
            b"[extensions]\nobjectformat = sha256   \n",
            b"[extensions]\nobjectformat = SHA256\n",
            b"[extensions]\nobjectformat = \"sha\\\"256\"\n",
            b"[extensions]\nobjectformat =\x0bsha256\n",
            b"[extensions]\nobjectformat =\x0csha256\n",
            b"[extensions \"x\"]\nobjectformat = sha256\n",
            b"[extensions.x]\nobjectformat = sha256\n",
            b"[core]\nobjectformat = sha256\n",
            b"[extensions]\nobjectformat = sha256\n[extensions]\nobjectformat = sha1\n",
            b"[extensions]\nobjectformat = sha1\n[extensions]\nobjectformat = sha256\n",
            b"[extensions]\nobjectformat\n",
            b"[extensions]\nobjectformat = \"sha256\n",
            b"[extensions]\nobjectformat = sha\\x256\n",
            b"[extensions]\nobjectformat = sha256\n[broken\n",
            b"objectformat = sha256\n",
            b"[include]\npath = other\n",
        ];
        for case in cases {
            std::fs::write(&file, case).unwrap();
            let Ok(out) = crate::testutil::git()
                .args(["config", "-f"])
                .arg(&file)
                .args(["--get", "extensions.objectformat"])
                .output()
            else {
                skip_incapable!("skipping the object format oracle: no git on this host");
                return;
            };
            let git = out.status.success() && out.stdout == b"sha256\n";
            assert_eq!(
                object_format_is_sha256(case),
                git,
                "{:?}",
                String::from_utf8_lossy(case)
            );
        }
    }

    /// The length of a repository's object names comes from its own configuration, never from
    /// the host's git: a SHA-256 repository made by git reads as one, a SHA-1 one and one with
    /// no configuration as SHA-1, and a configuration that cannot be read in full is an error
    /// naming it rather than a guess.
    #[test]
    fn the_object_name_length_comes_from_the_repositorys_own_configuration() {
        let tmp = TmpDir::new();
        let base = tmp.path().canonicalize().unwrap();
        if !git_repo_at(&base.join("sha1"), &[]) {
            skip_incapable!("skipping object name lengths: no git on this host");
            return;
        }
        assert_eq!(
            repository_hash_len(&base.join("sha1/.git")).unwrap(),
            SHA1_LEN
        );
        assert_eq!(repository_hash_len(&base.join("none")).unwrap(), SHA1_LEN);
        if git_repo_at(&base.join("sha256"), &git_args!["--object-format=sha256"]) {
            let len = repository_hash_len(&base.join("sha256/.git")).unwrap();
            assert_eq!(len, SHA256_LEN);
        } else {
            skip_incapable!("skipping a SHA-256 repository: this git does not make one");
        }
        let fifo = base.join("fifo");
        std::fs::create_dir_all(&fifo).unwrap();
        crate::testutil::make_fifo(&fifo.join("config"));
        let e = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "reading a FIFO configuration",
            move || repository_hash_len(&fifo).unwrap_err(),
        );
        assert!(e.kind() != io::ErrorKind::InvalidData, "{e}");
        assert!(e.to_string().contains("fifo/config`"), "{e}");
    }

    /// A split index's bitmaps are read as git reads them, a run of set bits and literal words
    /// alike, and one that marks an entry past the shared index, or counts more literal words than
    /// it holds, is not read.
    #[test]
    fn a_split_indexs_bitmap_is_read_within_the_shared_index() {
        // Two words of set bits, then one literal word setting bits 0 and 2.
        let run = 1 | (1 << 1) | (1 << 33);
        let words = [run, 0b101];
        let mut want: Vec<usize> = (0..64).collect();
        want.extend([64, 66]);
        assert_eq!(ewah_positions(&words, 67), Some(want));
        assert_eq!(ewah_positions(&words, 66), None, "a literal past the end");
        assert_eq!(ewah_positions(&words, 63), None, "a run past the end");
        // Two words of clear bits skipped, then bit 0 of a literal word.
        let skip = (2 << 1) | (1 << 33);
        assert_eq!(ewah_positions(&[skip, 1], 129), Some(vec![128]));
        assert_eq!(ewah_positions(&[skip], 129), None, "a missing literal");
        assert_eq!(ewah_positions(&[], 0), Some(Vec::new()));
    }

    /// A gitlink whose path is empty, which git does not write, names no submodule: the project's
    /// own repository is not read as one of its submodules.
    #[test]
    fn a_gitlink_without_a_path_names_no_submodule() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        let mut index = b"DIRC".to_vec();
        index.extend_from_slice(&2u32.to_be_bytes());
        index.extend_from_slice(&1u32.to_be_bytes());
        // 62 bytes of metadata, an empty name's NUL, and a byte of padding.
        let mut entry = vec![0u8; 64];
        entry[24..28].copy_from_slice(&GITLINK_MODE.to_be_bytes());
        index.extend(entry);
        std::fs::write(root.join(".git/index"), index).unwrap();
        let repo = GitRepo::at(root.join(".git"), root.clone());
        assert_eq!(gitlinks(&repo), Ok(Vec::new()));
    }

    /// The directory git keeps its submodules' repositories in is held read-only, so the cage can
    /// neither plant a repository there for `git submodule update --init` to reuse nor rewrite the
    /// one a deinitialized submodule left behind; the repository of each initialized submodule is
    /// reopened inside it, its configuration and hooks held again. A declared mask over it wins,
    /// and the binds are laid shallow to deep.
    #[test]
    fn the_submodules_repositories_directory_is_held_and_initialized_ones_reopened() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the submodules' directory: no git on this host");
            return;
        };
        let source = tmp.path().join("source");
        assert!(git_repo_at(&source, &[]));
        let file = git_args!["-c", "protocol.file.allow=always"];
        for name in ["lib", "old"] {
            let add = [
                &file[..],
                &git_args!["submodule", "add", "-q", source.as_os_str(), name][..],
            ];
            assert!(git(&add.concat()));
        }
        assert!(git(&git_args!["commit", "-q", "--no-verify", "-m", "subs"]));
        assert!(git(&git_args!["submodule", "deinit", "-q", "-f", "old"]));
        let modules = root.join(".git/modules");
        assert!(
            modules.join("old/config").exists(),
            "deinit leaves the repository"
        );

        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert_eq!(
            e.reopened,
            vec![modules.join("lib")],
            "only the initialized one"
        );
        let covered = |rel: &str| e.covering(&root.join(rel)).is_some();
        for held in [
            ".git/modules/planted/hooks/post-checkout",
            ".git/modules/old/config",
            ".git/modules/old/hooks/post-checkout",
            ".git/modules/lib/config",
            ".git/modules/lib/hooks/post-checkout",
        ] {
            assert!(covered(held), "{held} is held");
        }
        for open in [
            ".git/modules/lib/objects/x",
            ".git/modules/lib/refs/heads/main",
        ] {
            assert!(!covered(open), "{open} is open to the cage's git");
        }

        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let binds = agent_binds(&e, &decoys, true);
        let at = |dest: &Path| binds.iter().position(|b| b.dest == dest).unwrap();
        let (held, open, config) = (
            at(&modules),
            at(&modules.join("lib")),
            at(&modules.join("lib/config")),
        );
        assert!(!binds[held].writable && binds[open].writable && !binds[config].writable);
        assert!(held < open && open < config, "{binds:?}");
        assert!(
            !binds
                .iter()
                .any(|b| b.writable && b.dest == modules.join("old")),
            "nothing reopens the deinitialized one: {binds:?}"
        );
        assert!(
            agent_binds(&e, &decoys, false)
                .iter()
                .all(|b| b.dest != modules.join("lib")),
            "no read-write bind where the project is read-only"
        );

        let declared = expand(&root, &policy(&[], &[".git/"]), &[], None);
        assert!(declared.reopened.is_empty(), "a declared mask over it wins");
        assert!(declared.covering(&modules.join("lib/objects/x")).is_some());

        let fresh = TmpDir::new();
        let (bare, _) = git_project(&fresh).expect("git, which made the first one");
        let e = expand(&bare, &FsPolicy::default(), &[], None);
        assert!(!bare.join(".git/modules").exists());
        create_absent_dirs(&e).unwrap();
        assert!(
            bare.join(".git/modules").is_dir(),
            "made at launch to be held"
        );
    }

    /// Where a submodule's `.git` cannot be held to the repository git reads, the launch refuses:
    /// a link there, or a `.git` file naming a repository inside the project that does not exist.
    /// One naming a repository outside the project holds the file alone.
    #[test]
    fn a_submodules_git_that_cannot_be_held_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping submodule refusals: no git on this host");
            return;
        };
        let head = crate::testutil::git()
            .args(["rev-parse", "HEAD"])
            .current_dir(&root)
            .output()
            .unwrap();
        let head = String::from_utf8(head.stdout).unwrap();
        let gitlink = |path: &str| {
            let info = format!("160000,{},{path}", head.trim());
            assert!(git(&git_args![
                "update-index",
                "--add",
                "--cacheinfo",
                &info
            ]));
            std::fs::create_dir_all(root.join(path)).unwrap();
        };
        let refused = || {
            expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .expect("refused")
        };

        gitlink("lnk");
        std::os::unix::fs::symlink(tmp.path(), root.join("lnk/.git")).unwrap();
        assert!(refused().contains("lnk/.git` is a symbolic link"));
        std::fs::remove_file(root.join("lnk/.git")).unwrap();

        gitlink("gone");
        std::fs::write(root.join("gone/.git"), "gitdir: ../.git/modules/gone\n").unwrap();
        assert!(refused().contains("which does not exist"));
        std::fs::remove_file(root.join("gone/.git")).unwrap();

        let outside = tmp.path().join("outside-repo");
        assert!(git_repo_at(&outside, &[]));
        gitlink("out");
        let pointer = path_line("gitdir: ", &outside.join(".git"));
        std::fs::write(root.join("out/.git"), pointer).unwrap();
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(e.readonly.iter().any(|m| m.path == root.join("out/.git")));
        assert!(
            !e.readonly.iter().any(|m| m.path.starts_with(&outside)),
            "nothing outside the project"
        );
    }

    /// Gitlinks at each of `paths`, on the project's current commit, written into its index.
    fn add_gitlinks(root: &Path, git: impl Fn(&[&OsStr]) -> bool, paths: &[String]) {
        let head = crate::testutil::git()
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .unwrap();
        let head = String::from_utf8(head.stdout).unwrap();
        let infos: Vec<String> = paths
            .iter()
            .map(|path| format!("160000,{},{path}", head.trim()))
            .collect();
        let mut args = git_args!["update-index", "--add"].to_vec();
        for info in &infos {
            args.extend(git_args!["--cacheinfo", info.as_str()]);
        }
        assert!(git(&args));
    }

    /// More submodules with a `.git` than sbx follows refuse the launch, a directory `[fs]` already
    /// closes over their files notwithstanding: those cost no mount, and the one past them, which
    /// that directory does not cover, would otherwise go unheld.
    #[test]
    fn more_submodules_than_are_followed_refuse_the_launch_where_a_directory_covers_them() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the submodule ceiling: no git on this host");
            return;
        };
        let mut paths: Vec<String> = (0..=MASK_MAX).map(|i| format!("v/{i:04}")).collect();
        paths.push("z/x".to_string());
        add_gitlinks(&root, git, &paths);
        for path in &paths {
            let dot_git = root.join(path).join(".git");
            std::fs::create_dir_all(&dot_git).unwrap();
            std::fs::write(dot_git.join("config"), b"").unwrap();
            readable_git_dir(&dot_git);
        }

        let e = expand(&root, &policy(&[], &["v/"]), &[], None);
        let why = e.refused.expect("refused");
        assert!(
            why.contains(&format!("more than {MASK_MAX} submodules with a `.git`")),
            "{why}"
        );
        assert!(
            why.contains(&format!(
                "`{}`",
                crate::diag::visible_path(&root.join("v/0256"))
            )),
            "{why}"
        );
    }

    /// Submodules are followed one in the other down to a depth: the last one above it is held as
    /// the first is, and one deeper refuses the launch, which says where it stopped.
    #[test]
    fn a_submodule_nested_deeper_than_is_followed_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping nested submodules: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let nested = |level: usize| root.join(["s"; SUBMODULE_DEPTH][..level].join("/"));
        let names_the_next = |level: usize| {
            let dir = nested(level);
            let added = crate::testutil::git()
                .args(git_args!["-C", dir.as_os_str(), "add", "s"])
                .output();
            assert!(added.unwrap().status.success(), "{}", dir.display());
        };
        for level in 1..=SUBMODULE_DEPTH {
            assert!(git_repo_at(&nested(level), &[]));
        }
        for level in 0..SUBMODULE_DEPTH - 1 {
            names_the_next(level);
        }
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let last = nested(SUBMODULE_DEPTH - 1).join(".git/config");
        assert!(
            e.readonly.iter().any(|m| m.path == last),
            "{:?}",
            e.readonly
        );

        names_the_next(SUBMODULE_DEPTH - 1);
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e.refused.expect("one deeper refuses");
        let deepest = crate::diag::visible_path(&nested(SUBMODULE_DEPTH));
        let said = format!("`{deepest}` is a submodule nested {SUBMODULE_DEPTH} deep");
        assert!(why.starts_with(&said), "{why}");
    }

    /// The ceiling counts a submodule's own submodules with the project's, as one total: the last
    /// submodule here holds the gitlinks that take it past, and it is refused there rather than
    /// let through for staying under the ceiling on its own.
    #[test]
    fn the_submodule_ceiling_counts_nested_ones_with_the_projects_own() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the submodule ceiling: no git on this host");
            return;
        };
        let half = MASK_MAX / 2;
        let above: Vec<String> = (0..half).map(|i| format!("v/{i:04}")).collect();
        let sub = root.join("z");
        assert!(git_repo_at(&sub, &[]));
        let below: Vec<String> = (0..half).map(|i| format!("n/{i:04}")).collect();
        let in_sub = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(args)
                .current_dir(&sub)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        add_gitlinks(&sub, in_sub, &below);
        add_gitlinks(&root, git, &[&above[..], &["z".to_string()]].concat());
        let made = above
            .iter()
            .map(|path| root.join(path))
            .chain(below.iter().map(|path| sub.join(path)));
        for dir in made {
            let dot_git = dir.join(".git");
            std::fs::create_dir_all(&dot_git).unwrap();
            std::fs::write(dot_git.join("config"), b"").unwrap();
            readable_git_dir(&dot_git);
        }

        let e = expand(&root, &policy(&[], &["v/", "z/n/"]), &[], None);
        let why = e.refused.expect("refused");
        let last = sub.join(format!("n/{:04}", half - 1));
        assert!(
            why.contains(&format!("`{}`", crate::diag::visible_path(&last))),
            "{why}"
        );
    }

    /// A `.git` in a gitlink's directory that is neither a directory nor a file refuses the launch
    /// where the cage writes it, since the cage could put a repository there in its place. In
    /// another work tree of the repository, which the cage does not write, nothing is refused.
    #[test]
    fn a_submodules_git_of_another_kind_refuses_the_launch() {
        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping a special `.git`: no git, or a cage mount");
            return;
        };
        add_gitlinks(&main, git, &["emb".to_string()]);
        std::fs::create_dir(main.join("emb")).unwrap();
        let refused = |project: &Path, binds: &[crate::config::Bind]| {
            expand(project, &FsPolicy::default(), binds, None).refused
        };
        let binds = [rw_bind(&main.canonicalize().unwrap())];
        assert_eq!(refused(&main, &[]), None, "no `.git`, no repository");
        assert_eq!(refused(&feat, &binds), None, "nor there");
        crate::testutil::make_fifo(&main.join("emb/.git"));
        for why in [refused(&main, &[]), refused(&feat, &binds)] {
            let why = why.expect("a FIFO is no repository sbx can hold");
            assert!(
                why.contains("emb/.git` is neither a directory nor a file"),
                "{why}"
            );
        }
        assert_eq!(refused(&feat, &[]), None, "not the cage's to write");
    }

    /// Gitlinks with no `.git` count against a ceiling of their own, those of every index together:
    /// two submodules whose indexes are one file, each under it, refuse the launch between them,
    /// and one alone does not. The end of a session stops at the same count, and says so.
    #[test]
    fn gitlinks_with_no_repository_are_counted_over_every_index() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the gitlink ceiling: no git on this host");
            return;
        };
        let subs = ["a", "b"].map(|sub| sub.to_string());
        add_gitlinks(&root, git, &subs);
        let shared = tmp.path().join("index");
        let named = GITLINK_MAX / 2;
        std::fs::write(&shared, gitlink_index(named)).unwrap();
        let fill = |sub: &str| {
            let dot_git = root.join(sub).join(".git");
            std::fs::create_dir_all(&dot_git).unwrap();
            std::fs::write(dot_git.join("config"), b"").unwrap();
            readable_git_dir(&dot_git);
            std::fs::hard_link(&shared, dot_git.join("index")).unwrap();
        };
        fill("a");
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");

        fill("b");
        let e = expand(&root, &FsPolicy::default(), &[], None);
        let why = e.refused.expect("refused");
        // `a`, its gitlinks, `b`, and the ones of `b` up to the ceiling: the next is past it.
        let first = root.join(format!("b/{:07}", GITLINK_MAX - named - 2));
        assert!(
            why.contains(&format!("more than {GITLINK_MAX} submodules in all"))
                && why.contains(&format!("`{}`", crate::diag::visible_path(&first))),
            "{why}"
        );
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("more submodules after the session than sbx follows")),
            "{found:#?}"
        );
    }

    /// A gitlink of an ordinary path takes none of the looks a launch has at the paths git reads,
    /// since a project may list thousands, and a long one what it costs beyond that.
    #[test]
    fn a_gitlink_takes_looks_only_for_a_long_path() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the looks at gitlinks: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        let taken = |paths: &[String]| {
            add_gitlinks(&root, &git, paths);
            let _asking = GitAsking::open();
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert_eq!(e.refused, None);
            GIT_LOOKS.with_borrow(|looks| looks.taken)
        };
        let none = taken(&[]);
        let ordinary: Vec<String> = (0..100).map(|i| format!("lib/{i}")).collect();
        assert_eq!(taken(&ordinary), none);
        let long: Vec<String> = (0..10)
            .map(|i| format!("{}{i}", "d/".repeat(200)))
            .collect();
        let more = taken(&long) - none;
        assert!(more > 10 * 200, "{more} looks");
    }

    /// The bytes of a version 2 index of `count` gitlinks, named by their number on seven digits.
    fn gitlink_index(count: usize) -> Vec<u8> {
        let mut index = b"DIRC".to_vec();
        index.extend(2u32.to_be_bytes());
        index.extend(u32::try_from(count).unwrap().to_be_bytes());
        for i in 0..count {
            let name = format!("{i:07}");
            let mut entry = vec![0u8; 24];
            entry.extend(GITLINK_MODE.to_be_bytes());
            entry.extend([0u8; 12]);
            entry.extend([0x11u8; 20]);
            entry.extend(u16::try_from(name.len()).unwrap().to_be_bytes());
            entry.extend(name.as_bytes());
            entry.resize((entry.len() + 8) / 8 * 8, 0);
            index.extend(entry);
        }
        index.extend([0u8; 20]);
        index
    }

    /// A gitlink is counted once its `.git` is there, before what that names is resolved: one whose
    /// `.git` names a repository out of the cage's reach is passed over, its file held, and costs
    /// the resolution all the same.
    #[test]
    fn a_gitlink_is_counted_whatever_its_git_names() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the submodule ceiling: no git on this host");
            return;
        };
        let paths: Vec<String> = (0..=MASK_MAX).map(|i| format!("v/{i:04}")).collect();
        add_gitlinks(&root, git, &paths);
        let elsewhere = tmp.path().join("elsewhere/repo");
        for path in &paths {
            std::fs::create_dir_all(root.join(path)).unwrap();
            std::fs::write(
                root.join(path).join(".git"),
                path_line("gitdir: ", &elsewhere),
            )
            .unwrap();
        }

        let e = expand(&root, &policy(&[], &["v/"]), &[], None);
        let why = e.refused.expect("refused");
        assert!(
            why.contains(&format!("more than {MASK_MAX} submodules with a `.git`")),
            "{why}"
        );
    }

    /// The index is read in the formats git writes it in: version 4, split with the shared index it
    /// names, and the longer object names of a SHA-256 repository. A split index whose shared index
    /// is missing, which this cannot read in full, refuses the launch where the repository shows
    /// submodules.
    #[test]
    fn the_index_is_read_in_the_formats_git_writes() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping index formats: no git on this host");
            return;
        };
        let source = tmp.path().join("source");
        assert!(git_repo_at(&source, &[]));
        let add = git_args!["-c", "protocol.file.allow=always", "submodule", "add", "-q"];
        assert!(git(
            &[&add[..], &git_args![source.as_os_str(), "sub"][..]].concat()
        ));
        let held = |root: &Path| {
            let e = expand(root, &FsPolicy::default(), &[], None);
            e.refused.is_none()
                && e.readonly
                    .iter()
                    .any(|m| m.path == root.join(".git/modules/sub/config"))
        };
        assert!(git(&git_args!["update-index", "--index-version", "4"]));
        assert!(held(&root), "version 4");
        assert!(git(&git_args!["update-index", "--split-index"]));
        assert!(held(&root), "split");
        remove_shared_indexes(&root.join(".git"));
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a missing shared index refuses");
        assert!(why.contains("not an index sbx reads in full"), "{why}");

        let sha = tmp.path().join("sha");
        if !git_repo_at(&sha, &git_args!["--object-format=sha256"]) {
            skip_incapable!("skipping a SHA-256 index: this git does not make one");
            return;
        }
        let sha = sha.canonicalize().unwrap();
        assert!(git_repo_at(
            &sha.join("emb"),
            &git_args!["--object-format=sha256"]
        ));
        let add = crate::testutil::git()
            .args(git_args!["-C", sha.as_os_str(), "add", "emb"])
            .output()
            .unwrap();
        assert!(add.status.success());
        let e = expand(&sha, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert!(
            e.readonly
                .iter()
                .any(|m| m.path == sha.join("emb/.git/config"))
        );
    }

    /// An index sbx cannot read in full refuses the launch where the repository shows no submodule,
    /// with no `.gitmodules` and no `.git/modules`, since a gitlink needs neither: one past
    /// [`INDEX_MAX`], which the host's git still reads, and a split index whose shared index is
    /// missing.
    #[test]
    fn an_index_sbx_cannot_read_in_full_refuses_without_a_gitmodules() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping an unreadable index: no git on this host");
            return;
        };
        assert!(git_repo_at(&root.join("emb"), &[]) && git(&git_args!["add", "emb"]));
        assert!(!root.join(".gitmodules").exists() && !root.join(".git/modules").exists());
        let refused = || expand(&root, &FsPolicy::default(), &[], None).refused;
        assert_eq!(refused(), None);
        assert!(git(&git_args!["update-index", "--split-index"]));
        remove_shared_indexes(&root.join(".git"));
        let why = refused().expect("a missing shared index refuses");
        assert!(why.contains("not an index sbx reads in full"), "{why}");
        let index = root.join(".git/index");
        std::fs::remove_file(&index).unwrap();
        let sparse = std::fs::File::create(&index).unwrap();
        sparse.set_len(INDEX_MAX + 1).unwrap();
        let why = refused().expect("an index past the bound refuses");
        assert!(why.contains("larger than 64 MiB"), "{why}");
    }

    /// git finds the entries of its index by what the entries and the extensions say of themselves,
    /// and the cage writes them. An index made so that git reads a gitlink where reading it one
    /// entry after another finds a file, or nothing, is not read in full, whichever field says so:
    /// the length counted in an entry's flags, the mode's other bits, a sparse directory, an
    /// extension git goes on only when it knows, and the offsets it reads from in parallel.
    #[test]
    fn an_index_git_reads_other_entries_from_is_not_read() {
        /// One entry; `v4` is how many bytes of the previous path a version-4 one strips.
        fn entry(v4: Option<u8>, mode: u32, counted: usize, spelled: &[u8]) -> Vec<u8> {
            let mut e = vec![0u8; 60];
            e[24..28].copy_from_slice(&mode.to_be_bytes());
            e.extend_from_slice(&u16::try_from(counted).unwrap().to_be_bytes());
            e.extend(v4);
            e.extend_from_slice(spelled);
            e.push(0);
            if v4.is_none() {
                e.resize(e.len().next_multiple_of(8), 0);
            }
            e
        }
        fn extension(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
            let size = u32::try_from(body.len()).unwrap().to_be_bytes();
            [&name[..], &size, body].concat()
        }
        let index = |version: u32, entries: &[Vec<u8>], extensions: &[u8]| {
            let count = u32::try_from(entries.len()).unwrap();
            [
                &b"DIRC"[..],
                &version.to_be_bytes(),
                &count.to_be_bytes(),
                &entries.concat(),
                extensions,
                &[0; SHA1_LEN],
            ]
            .concat()
        };
        let numbers = |of: &[usize]| {
            of.iter()
                .flat_map(|&n| u32::try_from(n).unwrap().to_be_bytes())
                .collect::<Vec<u8>>()
        };
        let read = |data: &[u8]| parse_git_index_entries(data, SHA1_LEN).is_some();
        const FILE: u32 = 0o100644;

        for v4 in [None, Some(0)] {
            let version = if v4.is_some() { 4 } else { 2 };
            assert!(read(&index(version, &[entry(v4, FILE, 1, b"a")], &[])));
            for counted in [0, 2, 80] {
                assert!(
                    !read(&index(version, &[entry(v4, FILE, counted, b"a")], &[])),
                    "version {version}, {counted} counted for one byte"
                );
            }
            let long = vec![b'p'; 0xfff];
            assert!(read(&index(version, &[entry(v4, FILE, 0xfff, &long)], &[])));
        }

        let file = entry(None, FILE, 1, b"a");
        for mode in [SPARSE_DIR_MODE, SPARSE_DIR_MODE | 0o755] {
            assert!(!read(&index(2, &[entry(None, mode, 2, b"d/")], &[])));
        }
        for (name, known) in [
            (b"TREE", true),
            (b"ZZZZ", true),
            (b"sdir", false),
            (b"zzzz", false),
        ] {
            let data = index(2, std::slice::from_ref(&file), &extension(name, b""));
            assert_eq!(read(&data), known, "{}", name.escape_ascii());
        }

        // Three entries of 64 bytes from offset 12, the extensions from offset 204.
        let three = [
            file.clone(),
            entry(None, FILE, 1, b"b"),
            entry(None, FILE, 1, b"c"),
        ];
        for (blocks, fit) in [
            (&[1, 12, 2, 140, 1][..], true),
            (&[1, 12, 3], true),
            (&[2, 12, 3], false),
            (&[1], false),
            (&[1, 12, 2], false),
            (&[1, 12, 2, 76, 1], false),
            (&[1, 12, 2, 212, 1], false),
            (&[1, 12, 2, 140, 2], false),
            (&[1, 12, 3, 204, 0], false),
        ] {
            let data = index(2, &three, &extension(b"IEOT", &numbers(blocks)));
            assert_eq!(read(&data), fit, "{blocks:?}");
        }
        for (start, fit) in [(204, true), (212, false), (76, false)] {
            let end = [numbers(&[start]), vec![0; SHA1_LEN]].concat();
            let extensions = [extension(b"TREE", b"12345678"), extension(b"EOIE", &end)].concat();
            assert_eq!(read(&index(2, &three, &extensions)), fit, "{start}");
        }
        // git looks for the extension back from the end by the size of a SHA-1, and writes it with
        // the hash of the repository's object names.
        for hash in [SHA1_LEN, SHA256_LEN] {
            for (start, fit) in [(4, true), (12, false)] {
                let end = [numbers(&[start]), vec![0; hash]].concat();
                let body = [&b"DATA"[..], &extension(b"EOIE", &end)].concat();
                assert_eq!(
                    extensions_start_at(&body, 4, SHA256_LEN),
                    fit,
                    "{hash} {start}"
                );
            }
        }
        // In version 4, a block's first path keeps nothing of the one before it, which git does
        // not have when it reads the block by itself.
        let second = |strip: u8, counted: usize| {
            let entries = [
                entry(Some(0), FILE, 2, b"ab"),
                entry(Some(strip), FILE, counted, b"c"),
            ];
            let blocks = numbers(&[1, 12, 1, 12 + entries[0].len(), 1]);
            index(4, &entries, &extension(b"IEOT", &blocks))
        };
        assert!(read(&second(2, 1)) && !read(&second(1, 2)));
    }

    /// The offsets git writes in an index when `index.threads` is set are where the entries follow
    /// one another, in versions 2 and 4 and with either object name: such an index is read, and
    /// its submodule held.
    #[test]
    fn an_index_git_wrote_to_be_read_in_parallel_is_read() {
        let tmp = TmpDir::new();
        for (name, init, version) in [
            ("two", &git_args![][..], "2"),
            ("four", &git_args![][..], "4"),
            ("sha", &git_args!["--object-format=sha256"][..], "4"),
        ] {
            let root = tmp.path().join(name);
            if !(git_repo_at(&root, init) && git_repo_at(&root.join("emb"), init)) {
                skip_incapable!("skipping a parallel index: this git does not make the repository");
                return;
            }
            let root = root.canonicalize().unwrap();
            for i in 0..40 {
                std::fs::write(root.join(format!("file-{i}")), "").unwrap();
            }
            for args in [
                &["config", "index.threads", "4"][..],
                &["update-index", "--index-version", version],
                &["add", "."],
            ] {
                assert!(
                    crate::testutil::git()
                        .arg("-C")
                        .arg(&root)
                        .args(args)
                        .output()
                        .is_ok_and(|o| o.status.success())
                );
            }
            let index = std::fs::read(root.join(".git/index")).unwrap();
            assert_eq!(index[7].to_string(), version, "{name}");
            for extension in [b"IEOT", b"EOIE"] {
                if !index.windows(4).any(|at| at == extension) {
                    skip_incapable!("skipping a parallel index: this git writes no offsets");
                    return;
                }
            }
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{name}: {:?}", e.refused);
            let held = root.join("emb/.git/config");
            assert!(
                e.readonly.iter().any(|m| m.path == held),
                "{name}: {:?}",
                e.readonly
            );
        }
    }

    /// In a split index git writes an entry it replaces with no path of its own, the shared index
    /// having it: such an index is read in versions 2 and 4, with or without the offsets git reads
    /// in parallel from, to the paths git lists, and its submodule held.
    #[test]
    fn a_split_index_whose_entries_git_replaced_is_read() {
        let tmp = TmpDir::new();
        for (version, threads) in [("2", "1"), ("2", "4"), ("4", "1"), ("4", "4")] {
            let root = tmp.path().join(format!("v{version}-{threads}"));
            if !(git_repo_at(&root, &[]) && git_repo_at(&root.join("emb"), &[])) {
                skip_incapable!("skipping a split index: no git on this host");
                return;
            }
            let root = root.canonicalize().unwrap();
            let git = |args: &[&str]| {
                let out = crate::testutil::git()
                    .arg("-C")
                    .arg(&root)
                    .args(args)
                    .output();
                let out = out.expect("git runs");
                assert!(out.status.success(), "{args:?}: {out:?}");
                out.stdout
            };
            for i in 0..40 {
                std::fs::write(root.join(format!("file-{i}")), "").unwrap();
            }
            git(&["config", "index.threads", threads]);
            git(&["update-index", "--index-version", version]);
            git(&["add", "."]);
            git(&["update-index", "--split-index"]);
            // Several replaced entries, side by side and apart, and new ones before and after them:
            // the entries of the split index itself follow one another whatever they spell.
            for name in [
                "file-0", "file-10", "file-11", "file-30", "a-new", "file-100", "z-new",
            ] {
                std::fs::write(root.join(name), "changed").unwrap();
                git(&["add", name]);
            }
            git(&["rm", "-q", "--cached", "file-1"]);
            let index = std::fs::read(root.join(".git/index")).unwrap();
            assert_eq!(index[7].to_string(), version);
            let blob = parse_git_index_entries(&index, SHA1_LEN).expect("what git wrote is read");
            assert!(blob.link.is_some(), "still split");
            let replaced = blob.entries.iter().filter(|e| e.path.is_empty()).count();
            assert!(replaced >= 4, "v{version}, {threads}: {replaced} replaced");
            assert!(
                blob.entries.len() - replaced >= 3,
                "v{version}, {threads}: new ones"
            );
            let offsets = index.windows(4).any(|at| at == b"IEOT");
            assert_eq!(offsets, threads == "4", "v{version}, {threads}");

            let listed = String::from_utf8(git(&["ls-files"])).unwrap();
            let listed: BTreeSet<String> = listed.lines().map(str::to_string).collect();
            assert!(listed.contains("file-0") && !listed.contains("file-1"));
            assert_eq!(git_tracked_paths(&GitRepo::main(&root)), Some(listed));
            let e = expand(&root, &FsPolicy::default(), &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            let held = root.join("emb/.git/config");
            assert!(
                e.readonly.iter().any(|m| m.path == held),
                "{:?}",
                e.readonly
            );
        }
    }

    /// git follows a gitlink's path as it is spelled, and tells a gitlink by the kind its mode
    /// names. One spelled as git never writes it refuses the launch, since the repository it leads
    /// to is not looked for there, and one whose mode holds other bits is held like any other.
    #[test]
    fn a_gitlink_spelled_as_git_never_writes_it_refuses_or_is_held() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping a gitlink's spelling: no git on this host");
            return;
        };
        let root = root.canonicalize().unwrap();
        assert!(git_repo_at(&root.join("emb"), &[]));
        std::fs::create_dir_all(root.join("a")).unwrap();
        let absolute = root.join("emb").into_os_string().into_encoded_bytes();
        let with = |mode: u32, path: &[u8]| {
            let mut entry = vec![0u8; 60];
            entry[24..28].copy_from_slice(&mode.to_be_bytes());
            entry.extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
            entry.extend_from_slice(path);
            entry.push(0);
            entry.resize(entry.len().next_multiple_of(8), 0);
            let index = [
                &b"DIRC"[..],
                &2u32.to_be_bytes(),
                &1u32.to_be_bytes(),
                &entry,
                &[0; SHA1_LEN],
            ]
            .concat();
            std::fs::write(root.join(".git/index"), index).unwrap();
            expand(&root, &FsPolicy::default(), &[], None)
        };
        for path in [&b"./emb"[..], b"a/../emb", &absolute] {
            let why = with(GITLINK_MODE, path)
                .refused
                .unwrap_or_else(|| panic!("`{}` must refuse", path.escape_ascii()));
            assert!(why.contains("a path git does not write"), "{why}");
        }
        for (mode, path) in [
            (GITLINK_MODE, &b"emb"[..]),
            (GITLINK_MODE, b"emb/"),
            (GITLINK_MODE | 0o755, b"emb"),
        ] {
            let e = with(mode, path);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            assert!(
                e.readonly
                    .iter()
                    .any(|m| m.path == root.join("emb/.git/config")),
                "{mode:o} `{}`: {:?}",
                path.escape_ascii(),
                e.readonly
            );
        }
    }

    /// The end of a session names a submodule's repository that was not there at launch, found in
    /// an index the cage rewrote in version 4 or split, or in the index of a submodule held at
    /// launch, and an index it can no longer read in full. One present at launch is not named.
    #[test]
    fn the_git_watch_names_a_submodule_repository_that_appeared() {
        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            skip_incapable!("skipping the submodule watch: no git on this host");
            return;
        };
        assert!(git_repo_at(&root.join("kept"), &[]) && git(&git_args!["add", "kept"]));
        let watch =
            GitWatch::start(&root, false, &[], None).expect("a protected `.git` is watched");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

        assert!(git(&git_args!["update-index", "--index-version", "4"]));
        assert!(git_repo_at(&root.join("emb"), &[]) && git(&git_args!["add", "emb"]));
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("emb/.git` is a submodule's repository")),
            "{found:#?}"
        );
        assert!(
            !found.iter().any(|f| f.contains("kept/.git`")),
            "{found:#?}"
        );

        // A gitlink added inside a submodule held at launch is followed there too.
        let in_kept = |args: &[&OsStr]| {
            crate::testutil::git()
                .args(git_args!["-C", root.join("kept").as_os_str()])
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        assert!(git_repo_at(&root.join("kept/inner"), &[]) && in_kept(&git_args!["add", "inner"]));
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("kept/inner/.git` is a submodule's repository")),
            "{found:#?}"
        );

        assert!(git(&git_args!["update-index", "--split-index"]));
        assert!(git_repo_at(&root.join("late"), &[]) && git(&git_args!["add", "late"]));
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains("late/.git` is a submodule's repository")),
            "{found:#?}"
        );
        remove_shared_indexes(&root.join(".git"));
        let found = watch.findings();
        assert!(
            found
                .iter()
                .any(|f| f.contains(".git/index` cannot be read in full")),
            "{found:#?}"
        );
    }

    /// Remove the shared indexes of the git directory `dir`, leaving its split index naming one
    /// that is missing.
    fn remove_shared_indexes(dir: &Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("sharedindex."))
            {
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    /// A project with no repository at its root at launch is watched too: a `.git` of any kind,
    /// or a bare repository's top, that appears during the session is named, since the host's git
    /// run there would read it. `git_writable` watches nothing, and a root that is a repository
    /// already is not one that appeared.
    #[test]
    fn the_git_watch_names_a_repository_that_appeared_in_a_project_without_one() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        assert!(
            GitWatch::start(&root, true, &[], None).is_none(),
            "git_writable"
        );
        let watch = GitWatch::start(&root, false, &[], None).expect("a project without git");
        assert!(watch.findings().is_empty(), "nothing appeared yet");

        std::fs::create_dir_all(root.join(".git")).unwrap();
        let found = watch.findings();
        assert!(
            found.len() == 1 && found[0].contains(".git`") && found[0].contains("no repository"),
            "{found:#?}"
        );
        std::fs::remove_dir(root.join(".git")).unwrap();
        std::fs::write(root.join(".git"), "gitdir: elsewhere\n").unwrap();
        assert_eq!(watch.findings().len(), 1, "a `.git` file too");
        std::fs::remove_file(root.join(".git")).unwrap();

        std::fs::write(root.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(root.join("objects")).unwrap();
        assert!(
            watch.findings().is_empty(),
            "not a repository without `refs`"
        );
        std::fs::create_dir_all(root.join("refs")).unwrap();
        let found = watch.findings();
        assert!(
            found.len() == 1 && found[0].contains("a bare repository at"),
            "{found:#?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch =
            GitWatch::start(&root, false, &[], None).expect("a root that is a git directory");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
    }

    /// The directory `dir`, given the shape of a git directory whose configuration names a program.
    fn shape_at(dir: &Path) {
        std::fs::create_dir_all(dir.join("objects")).unwrap();
        std::fs::create_dir_all(dir.join("refs")).unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(dir.join("config"), "[core]\n\tfsmonitor = planted\n").unwrap();
    }

    /// git reads the directory holding a `.git` it does not recognize when that directory has the
    /// shape of a git directory itself, so the end of a session names that shape beside a `.git` it
    /// carried and beside one below the root, whether the cage left `.git/HEAD` broken or mended
    /// it, and whether the shape is made of `objects` and `refs` or of a `commondir`.
    #[test]
    fn the_git_watch_names_the_shape_of_a_repository_beside_a_git_directory() {
        let mut wrong = Vec::new();
        for (below, broken, linked) in [
            ("", true, false),
            ("", false, false),
            ("", false, true),
            ("sub", true, false),
            ("sub", false, false),
            ("module", true, false),
        ] {
            let case = format!("`{below}`, HEAD broken: {broken}, commondir: {linked}");
            let tmp = TmpDir::new();
            let Some((root, git)) = git_project(&tmp) else {
                skip_incapable!("skipping the watch beside a `.git`: no git on this host");
                return;
            };
            assert!(git_repo_at(&root.join("sub"), &[]) && git_repo_at(&root.join("module"), &[]));
            assert!(git(&git_args!["add", "module"]));
            std::thread::sleep(std::time::Duration::from_millis(50));
            let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
            assert!(watch.findings().is_empty(), "{:#?}", watch.findings());

            let dir = if below.is_empty() {
                root.clone()
            } else {
                root.join(below)
            };
            if linked {
                std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                std::fs::write(dir.join("commondir"), "elsewhere\n").unwrap();
            } else {
                shape_at(&dir);
            }
            if broken {
                std::fs::write(dir.join(".git/HEAD"), "broken\n").unwrap();
                let read = crate::testutil::git()
                    .args(["-c", "safe.bareRepository=all", "-C"])
                    .arg(&dir)
                    .args(["rev-parse", "--git-dir"])
                    .output()
                    .unwrap();
                assert_eq!(read.stdout, b".\n", "{case}: the premise, as git reads it");
            }
            let at = format!(
                "`{}` holds, beside its `.git`,",
                crate::diag::visible_path(&dir)
            );
            let found = watch.findings();
            if found.iter().filter(|f| f.contains(&at)).count() != 1 {
                wrong.push(format!("{case}: {found:#?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The shape beside the root's `.git` is judged against the launch even when the look at launch
    /// stopped before its end, since the root is the first directory it lists: what the cage added
    /// there is named, and is not said to be unknown. A root that was that repository before the
    /// session, and got a `.git` during it, has the `.git` named and not the files that did not
    /// change.
    #[test]
    fn the_shape_beside_the_roots_git_is_compared_with_the_launch() {
        let beside = "holds, beside its `.git`,";
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping the shape beside the root's `.git`: no git on this host");
            return;
        };
        for dir in ["a", "b", "c"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        // Held back from the ctimes, so only the comparison with the launch can name it.
        shape_at(&root);
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::rename(root.join("HEAD"), root.join("aside")).unwrap();
        let one = NestedBound {
            dirs: 1,
            ..NESTED_AT_LAUNCH
        };
        let watch = NestedWatch::start_within(root.clone(), Reach::default(), false, one);
        assert!(watch.launch.stopped, "the look at launch did not stop");
        std::fs::rename(root.join("aside"), root.join("HEAD")).unwrap();
        let found = watch.findings(&BTreeSet::new(), NESTED_AT_END);
        assert_eq!(
            found.iter().filter(|f| f.contains(beside)).count(),
            1,
            "{found:#?}"
        );

        let tmp = TmpDir::new();
        let root = git_directory_at(&tmp);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a watched root");
        readable_git_dir(&root.join(".git"));
        let found = watch.findings();
        assert!(
            matches!(&found[..], [one] if one.contains("/.git`") && !one.contains(beside)),
            "{found:#?}"
        );
    }

    /// A path beside `root`, 200 bytes long wherever the fixtures are: what a launch prints of a
    /// message that names it is cut to a length.
    fn beside_in_200_bytes(root: &Path) -> PathBuf {
        let dir = root.parent().unwrap();
        let name = 200_usize.saturating_sub(dir.as_os_str().len() + 1);
        dir.join("d".repeat(name.max(1)))
    }

    /// That shape beside a protected `.git`, there when the launch begins, is warned about then:
    /// the cage has only `.git/HEAD` to break. The end of the session names it once its files
    /// changed, and not otherwise. `git_writable`, which protects nothing, warns about nothing.
    #[test]
    fn the_shape_of_a_repository_beside_the_projects_git_is_warned_about_at_launch() {
        let tmp = TmpDir::new();
        let Some((root, _git)) = git_project(&tmp) else {
            skip_incapable!("skipping the warning beside a `.git`: no git on this host");
            return;
        };
        let warned = |policy: &FsPolicy| {
            let e = expand(&root, policy, &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            e.warnings
                .iter()
                .filter(|w| w.contains("holds, beside its `.git`,"))
                .count()
        };
        assert_eq!(warned(&FsPolicy::default()), 0);
        shape_at(&root);
        assert_eq!(warned(&FsPolicy::default()), 1);

        // What a launch prints of it is cut to a length, and the remedy comes last.
        let long = beside_in_200_bytes(&root);
        std::fs::rename(&root, &long).unwrap();
        let said = expand(&long, &FsPolicy::default(), &[], None).warnings;
        let shown = crate::sandbox::sanitize(&said.join("\n"));
        assert!(
            shown.contains("Remove what you did not put there"),
            "{shown}"
        );
        std::fs::rename(&long, &root).unwrap();
        assert_eq!(
            warned(&FsPolicy {
                git_writable: Some(true),
                ..FsPolicy::default()
            }),
            0
        );

        std::thread::sleep(std::time::Duration::from_millis(50));
        let watch = GitWatch::start(&root, false, &[], None).expect("a carried repository");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        append_in_place(&root.join("config"), "[core]\n\tpager = planted\n");
        let found = watch.findings();
        assert!(
            matches!(&found[..], [one] if one.contains("beside its `.git`") && one.contains("/config`")),
            "{found:#?}"
        );
    }

    /// The main checkout of a linked worktree lies outside the project, where the walk below the
    /// root does not go: the shape of a repository beside its `.git` is named where a read-write
    /// bind lets the cage make it, and only there.
    #[test]
    fn the_git_watch_names_the_shape_of_a_repository_beside_the_git_of_a_bound_checkout() {
        let tmp = TmpDir::new();
        let Some((main, feat, _git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping the watch of a bound checkout: no git, or a cage mount");
            return;
        };
        let start = |binds: &[crate::config::Bind]| {
            GitWatch::start(&feat, false, binds, None).expect("a carried repository")
        };
        let (bound, unbound) = (start(&[rw_bind(&main)]), start(&[]));
        shape_at(&main);
        let at = format!(
            "`{}` holds, beside its `.git`,",
            crate::diag::visible_path(&main)
        );
        let named = |watch: &GitWatch| watch.findings().iter().filter(|f| f.contains(&at)).count();
        assert_eq!((named(&bound), named(&unbound)), (1, 0));
        assert_eq!(named(&start(&[rw_bind(&main)])), 0, "there at launch");
    }

    /// A project whose root is a git directory itself, with the files `git init --bare` puts there
    /// that git reads.
    fn git_directory_at(tmp: &TmpDir) -> PathBuf {
        let root = tmp.path().canonicalize().unwrap().join("bare.git");
        for dir in ["objects", "refs", "hooks"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(
            root.join("HEAD"),
            "ref: refs/heads/main
",
        )
        .unwrap();
        std::fs::write(
            root.join("config"),
            "[core]
	bare = true
",
        )
        .unwrap();
        root
    }

    /// A project whose root is a git directory itself, which the launch does not carry, has the
    /// files git reads there for a program compared at the end of the session: its configuration, a
    /// hook, a `commondir`, and a `.git` the cage planted, which git reads before the rest. A
    /// repository below such a root is watched as in any project.
    #[test]
    fn the_git_watch_compares_the_files_of_a_root_that_is_a_git_directory() {
        type Change = fn(&Path);
        let changes: [(&str, Change); 5] = [
            ("config`", |root| {
                append_in_place(&root.join("config"), "[core]\n\tfsmonitor = planted\n");
            }),
            ("hooks/post-checkout`", |root| {
                std::fs::write(root.join("hooks/post-checkout"), "#!/bin/sh\n").unwrap();
            }),
            ("commondir`", |root| {
                std::fs::write(root.join("commondir"), "/elsewhere\n").unwrap();
            }),
            (".git/config`", |root| {
                std::fs::create_dir(root.join(".git")).unwrap();
                std::fs::write(root.join(".git/config"), "").unwrap();
            }),
            ("below/.git`", |root| {
                std::fs::create_dir_all(root.join("below")).unwrap();
                std::fs::write(root.join("below/.git"), "gitdir: x\n").unwrap();
            }),
        ];
        for (named, change) in changes {
            let tmp = TmpDir::new();
            let root = git_directory_at(&tmp);
            assert!(
                GitWatch::start(&root, true, &[], None).is_none(),
                "git_writable"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
            let watch = GitWatch::start(&root, false, &[], None).expect("a watched root");
            std::fs::write(root.join("refs/heads"), "work\n").unwrap();
            std::fs::write(root.join("description"), "work\n").unwrap();
            assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
            change(&root);
            let found = watch.findings();
            assert!(
                found.len() == 1 && found[0].contains(named),
                "{named}: {found:#?}"
            );
        }
    }

    /// A root that is the directory git keeps for a linked worktree has git read its configuration
    /// in the repository above it, which the walk from that root never reaches: it is compared
    /// where a read-write bind lets the cage write it.
    #[test]
    fn the_git_watch_follows_the_commondir_of_a_root_that_is_a_worktrees_git_directory() {
        let tmp = TmpDir::new();
        let bare = git_directory_at(&tmp);
        let root = bare.join("worktrees/w");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join("commondir"), "../..\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let binds = [rw_bind(&bare)];
        let watch = GitWatch::start(&root, false, &binds, None).expect("a watched root");
        assert!(watch.findings().is_empty(), "{:#?}", watch.findings());
        append_in_place(&bare.join("config"), "[core]\n\tfsmonitor = planted\n");
        let found = watch.findings();
        assert!(
            found.len() == 1 && found[0].contains("bare.git/config`"),
            "{found:#?}"
        );
    }

    /// A project whose root has the shape of a git directory is warned about, even where the
    /// launch has nothing else to mask: nothing in it is held. The entries that hold its
    /// configuration and its hooks both say so in place of the warning, one alone does not, and
    /// neither do both where a `commondir` has git read them elsewhere. `git_writable`, a `.git`
    /// git reads first and a directory short of the shape have nothing to warn about.
    #[test]
    fn a_root_that_is_a_git_directory_is_warned_about_until_its_files_are_held() {
        let tmp = TmpDir::new();
        let root = git_directory_at(&tmp);
        let warned = |policy: &FsPolicy| {
            let e = expand(&root, policy, &[], None);
            assert!(e.refused.is_none(), "{:?}", e.refused);
            e.warnings
                .iter()
                .any(|w| w.contains("has the shape of a git directory"))
        };
        let none = FsPolicy::default();
        assert!(warned(&none));
        assert!(
            expand(&root, &none, &[], None).readonly.is_empty(),
            "nothing is held on the shape alone"
        );
        assert!(warned(&policy(&[], &["config"])), "the hooks are open");
        assert!(
            warned(&policy(&[], &["hooks/"])),
            "the configuration is open"
        );
        let both = policy(&[], &["config", "hooks/"]);
        assert!(!warned(&both));
        let remedy = "in `[fs] readonly`";
        let said = |root: &Path| expand(root, &none, &[], None).warnings.join("\n");
        assert!(said(&root).contains(remedy), "{}", said(&root));
        std::fs::write(root.join("commondir"), "../..\n").unwrap();
        assert!(warned(&both), "git reads them elsewhere");
        assert!(!said(&root).contains(remedy), "{}", said(&root));
        std::fs::remove_file(root.join("commondir")).unwrap();

        // What a launch prints of it is cut to a length, and the remedy comes last.
        let long = beside_in_200_bytes(&root);
        std::fs::rename(&root, &long).unwrap();
        assert!(crate::sandbox::sanitize(&said(&long)).contains(remedy));
        std::fs::rename(&long, &root).unwrap();

        let writable = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        assert!(!warned(&writable));
        std::fs::write(root.join(".git"), "not a pointer\n").unwrap();
        assert!(!warned(&none), "git reads the `.git` first");
        std::fs::remove_file(root.join(".git")).unwrap();
        std::fs::remove_dir_all(root.join("refs")).unwrap();
        assert!(!warned(&none), "no `refs`, no git directory");
    }

    /// The end of a session names what appeared in the project's git that no mount could hold: a
    /// `.git/commondir`, a `config.worktree` absent at launch, and a link where the launch refuses
    /// one. A file present at launch is not reported, and every name is escaped.
    #[test]
    fn the_git_watch_names_what_appeared_during_the_session() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join(".git/worktrees/kept")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(root.join(".git/worktrees/kept/config.worktree"), "").unwrap();
        let root = root.canonicalize().unwrap();

        let watch =
            GitWatch::start(&root, false, &[], None).expect("a protected `.git` is watched");
        assert!(watch.findings().is_empty(), "nothing appeared yet");
        assert!(
            GitWatch::start(&root, true, &[], None).is_none(),
            "git_writable: nothing to watch"
        );

        std::fs::write(root.join(".git/commondir"), "../x\n").unwrap();
        std::fs::write(root.join(".git/config.worktree"), "").unwrap();
        let odd = root.join(".git/worktrees/n\u{1b}[2Jew");
        std::fs::create_dir_all(&odd).unwrap();
        std::fs::write(odd.join("config.worktree"), "").unwrap();
        std::os::unix::fs::symlink("/elsewhere", root.join(".git/worktrees/linked")).unwrap();

        let found = watch.findings();
        assert_eq!(found.len(), 4, "{found:#?}");
        assert!(found.iter().any(|f| f.contains(".git/commondir`")));
        assert!(found.iter().any(|f| f.contains(".git/config.worktree`")));
        assert!(
            found
                .iter()
                .any(|f| f.contains("\\x1b") && f.contains("config.worktree"))
        );
        assert!(
            found
                .iter()
                .any(|f| f.contains("worktrees/linked") && f.contains("symbolic link"))
        );
        assert!(
            found.iter().all(|f| !f.contains('\u{1b}')),
            "escaped: {found:#?}"
        );
        assert!(
            !found.iter().any(|f| f.contains("kept")),
            "present at launch: {found:#?}"
        );
    }

    /// A `.git` that is a file is read-only itself, and `git_writable` lifts it. The repository it
    /// names outside the project is left alone, spelled absolute or relative. One inside the
    /// project refuses the launch, present or not yet, whatever closes the line ([`spelled`]), and so
    /// does a link inside the project on the way to it. A file git would not read as a pointer names
    /// no repository, and one too large to be read refuses.
    #[test]
    fn a_git_file_is_read_only_and_one_naming_a_repository_inside_the_project_refuses() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let git = root.join(".git");
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        let outside = tmp.path().join("main/.git/worktrees/w");
        std::fs::create_dir_all(&outside).unwrap();
        let held_alone = |e: &Expanded| {
            assert!(e.refused.is_none(), "{:?}", e.refused);
            let ro: Vec<(&Path, bool, bool)> = e
                .readonly
                .iter()
                .map(|m| (m.path.as_path(), m.is_dir, m.builtin))
                .collect();
            assert_eq!(ro, vec![(git.as_path(), false, true)]);
        };

        for pointer in [
            path_line("gitdir: ", &outside),
            b"gitdir: ../main/.git/worktrees/w\r\n".to_vec(),
        ] {
            std::fs::write(&git, pointer).unwrap();
            held_alone(&expand(&root, &FsPolicy::default(), &[], None));
            assert!(
                expand(&root, &lifted, &[], None).is_empty(),
                "git_writable lifts it"
            );
        }

        std::fs::create_dir_all(root.join("repo")).unwrap();
        for pointer in spelled(b"gitdir: repo")
            .map(|(_, pointer)| pointer)
            .into_iter()
            .chain([b"gitdir: not-there-yet".to_vec()])
        {
            std::fs::write(&git, pointer).unwrap();
            let why = expand(&root, &FsPolicy::default(), &[], None)
                .refused
                .expect("a repository inside the project refuses");
            assert!(
                why.contains("names a repository inside the project"),
                "{why}"
            );
            assert!(expand(&root, &lifted, &[], None).refused.is_none());
        }

        std::os::unix::fs::symlink(&outside, root.join("via")).unwrap();
        std::fs::write(&git, "gitdir: via\n").unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a link on the way refuses");
        assert!(why.contains("via` is a symbolic link"), "{why}");

        // Whatever git cannot read as a pointer, too long for one included, is still held.
        for unread in [
            "not a pointer\n".to_string(),
            format!("gitdir: {}", "/x".repeat(5000)),
        ] {
            std::fs::write(&git, unread).unwrap();
            held_alone(&expand(&root, &FsPolicy::default(), &[], None));
        }

        // One larger than sbx reads may name any repository, and is not taken for one that names
        // none.
        std::fs::write(&git, vec![b'\n'; GIT_POINTER_MAX as usize + 1]).unwrap();
        let why = expand(&root, &FsPolicy::default(), &[], None)
            .refused
            .expect("a file sbx does not read in full refuses");
        assert!(why.contains("larger than 1 MiB"), "{why}");
        assert!(expand(&root, &lifted, &[], None).refused.is_none());
    }

    /// A path a file the launch holds names, and climbs with `..` out of a directory the cage
    /// writes, refuses the launch: a `.git` file's, the project's, a submodule's or another
    /// worktree's, a linked worktree's `commondir`, and the `gitdir` that lists its work tree. The
    /// file is held, but nothing holds that directory, and the cage could replace it with a link
    /// during the session, after which the host's git reads a repository the cage made, and the
    /// value may be absolute. The forms git writes are admitted, a leading `..` out of the file's
    /// directory or an absolute path that does not climb, and so is a `..` out of a directory the
    /// cage does not write; `git_writable` lifts the rest.
    #[test]
    fn a_held_git_pointer_that_climbs_out_of_a_directory_the_cage_writes_refuses() {
        let judge = |row: String, why: Option<String>, climbed: Option<&Path>| match (why, climbed)
        {
            (None, None) => None,
            (Some(why), Some(dir))
                if why.contains(&format!(
                    "climbs with `..` out of `{}`",
                    crate::diag::visible_path(dir)
                )) =>
            {
                None
            }
            (why, _) => Some(format!("{row}: {why:?}")),
        };
        let mut wrong = Vec::new();

        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        for dir in [base.join("ext/.git"), base.join("out/x"), root.join("a")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let git = root.join(".git");
        for (pointer, climbed) in [
            (b"gitdir: a/../../ext/.git\n".to_vec(), Some(root.join("a"))),
            (b"gitdir: ../ext/.git\n".to_vec(), None),
            (path_line("gitdir: ", &base.join("ext/.git")), None),
            (b"gitdir: ../out/x/../../ext/.git\n".to_vec(), None),
            (
                path_line("gitdir: ", &root.join("a/../../ext/.git")),
                Some(root.join("a")),
            ),
        ] {
            std::fs::write(&git, &pointer).unwrap();
            let row = format!("the project's {:?}", String::from_utf8_lossy(&pointer));
            let why = expand(&root, &FsPolicy::default(), &[], None).refused;
            wrong.extend(judge(row, why, climbed.as_deref()));
        }
        std::fs::write(&git, "gitdir: a/../../ext/.git\n").unwrap();
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        let why = expand(&root, &lifted, &[], None).refused;
        wrong.extend(judge("git_writable".to_string(), why, None));

        let tmp = TmpDir::new();
        let Some((root, git)) = git_project(&tmp) else {
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
            skip_incapable!("skipping the pointers of a submodule and a worktree: no git");
            return;
        };
        let repo = tmp.path().canonicalize().unwrap().join("subrepo");
        let separate = git_args!["--separate-git-dir", repo.as_os_str()];
        assert!(git_repo_at(&root.join("sub"), &separate) && git(&git_args!["add", "sub"]));
        std::fs::create_dir_all(root.join("sub/q")).unwrap();
        for (pointer, climbed) in [
            (
                b"gitdir: q/../../../subrepo\n".to_vec(),
                Some(root.join("sub/q")),
            ),
            (b"gitdir: ../../subrepo\n".to_vec(), None),
            (path_line("gitdir: ", &repo), None),
        ] {
            std::fs::write(root.join("sub/.git"), &pointer).unwrap();
            let row = format!("a submodule's {:?}", String::from_utf8_lossy(&pointer));
            let why = expand(&root, &FsPolicy::default(), &[], None).refused;
            wrong.extend(judge(row, why, climbed.as_deref()));
        }

        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
            skip_incapable!("skipping the pointers of a worktree: no git, or a cage mount");
            return;
        };
        assert!(git(&git_args![
            "worktree", "add", "-q", "--detach", ".wt/sib"
        ]));
        let sib = main.join(".git/worktrees/sib");
        let tree = main.join(".wt/sib");
        for dir in [sib.join("x"), sib.join("q"), tree.join("q")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        // Each file in turn, the others as git wrote them.
        for (file, value, climbed) in [
            (
                tree.join(".git"),
                "gitdir: q/../../../.git/worktrees/sib\n",
                Some(tree.join("q")),
            ),
            (
                tree.join(".git"),
                "gitdir: ../../.git/worktrees/sib\n",
                None,
            ),
            (sib.join("commondir"), "x/../../..\n", Some(sib.join("x"))),
            (sib.join("commondir"), "../..\n", None),
            (
                sib.join("gitdir"),
                "q/../../../../.wt/sib/.git\n",
                Some(sib.join("q")),
            ),
            (sib.join("gitdir"), "../../../.wt/sib/.git\n", None),
        ] {
            let kept = std::fs::read(&file).unwrap();
            std::fs::write(&file, value).unwrap();
            let row = format!("{}: {value:?}", file.display());
            let why = expand(&main, &FsPolicy::default(), &[], None).refused;
            wrong.extend(judge(row, why, climbed.as_deref()));
            std::fs::write(&file, kept).unwrap();
        }
        // The project a linked worktree, whose repository the cage writes only through a bind.
        let own = main.join(".git/worktrees/feat");
        std::fs::create_dir_all(own.join("x")).unwrap();
        std::fs::write(own.join("commondir"), "x/../../..\n").unwrap();
        let why = expand(&feat, &FsPolicy::default(), &[rw_bind(&main)], None).refused;
        wrong.extend(judge(
            "the project's commondir, bound".to_string(),
            why,
            Some(&own.join("x")),
        ));
        let why = expand(&feat, &FsPolicy::default(), &[], None).refused;
        wrong.extend(judge(
            "the project's commondir, not bound".to_string(),
            why,
            None,
        ));
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A path a file the launch holds names, and that meets a symbolic link where the cage writes,
    /// refuses the launch: a linked worktree's `commondir`, the project's as well as another
    /// worktree's, and another worktree's `.git` file. The file is held, but the link is a name the
    /// cage could point at a repository of its own during the session, which the host's git would
    /// then read, wherever the worktree is. Each refusal names the value git writes there, and
    /// writing it admits the launch. A link where the cage does not write is followed, and
    /// `git_writable` lifts the rest.
    #[test]
    fn a_held_git_pointer_through_a_link_the_cage_writes_refuses() {
        let judge = |row: String, why: Option<String>, link: Option<&Path>| match (why, link) {
            (None, None) => None,
            (Some(why), Some(link))
                if why.contains(&format!(
                    "`{}` is a symbolic link on the way to",
                    crate::diag::visible_path(link)
                )) =>
            {
                None
            }
            (why, _) => Some(format!("{row}: {why:?}")),
        };
        // The way out a refusal names, carried out: it names the value git writes and the file to
        // write it to, escaped for the terminal as it writes every path, and once that value is
        // written the launch is admitted.
        let remedied = |row: String,
                        why: Option<String>,
                        (value, file): (String, PathBuf),
                        again: &dyn Fn() -> Option<String>| {
            let named = format!(
                "Write `{}` to `{}`",
                crate::diag::visible(&value),
                crate::diag::visible_path(&file)
            );
            if !why.as_deref().is_some_and(|why| why.contains(&named)) {
                return Some(format!("{row}: not named, {named}: {why:?}"));
            }
            std::fs::write(&file, format!("{value}\n")).unwrap();
            again().map(|still| format!("{row}: {named}, done, still: {still}"))
        };
        let tmp = TmpDir::new();
        let Some((main, feat, git)) = linked_worktree(&tmp) else {
            skip_incapable!("skipping the links in a worktree's pointers: no git, or a cage mount");
            return;
        };
        assert!(git(&git_args![
            "worktree", "add", "-q", "--detach", ".wt/sib"
        ]));
        let sib = main.join(".git/worktrees/sib");
        let tree = main.join(".wt/sib");
        let out = tmp.path().canonicalize().unwrap().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let link = |at: &Path, to: &Path| std::os::unix::fs::symlink(to, at).unwrap();
        link(&sib.join("lnk"), Path::new("../.."));
        link(&tree.join("lnk"), Path::new("../../.git/worktrees/sib"));
        link(&out.join("common"), &main.join(".git"));
        link(&out.join("sib"), &sib);
        let mut wrong = Vec::new();
        // Each file in turn, the others as git wrote them.
        // A row a link refuses names the link, and the value git writes there with its file.
        let common = || ("../..".to_string(), sib.join("commondir"));
        let back = || (format!("gitdir: {}", sib.display()), tree.join(".git"));
        for (file, value, through) in [
            (
                sib.join("commondir"),
                b"lnk\n".to_vec(),
                Some((sib.join("lnk"), common())),
            ),
            (
                sib.join("commondir"),
                path_line("", &out.join("common")),
                None,
            ),
            (
                tree.join(".git"),
                b"gitdir: lnk\n".to_vec(),
                Some((tree.join("lnk"), back())),
            ),
            (
                tree.join(".git"),
                path_line("gitdir: ", &out.join("sib")),
                None,
            ),
        ] {
            let kept = std::fs::read(&file).unwrap();
            std::fs::write(&file, &value).unwrap();
            let row = format!("{}: {:?}", file.display(), String::from_utf8_lossy(&value));
            let why = expand(&main, &FsPolicy::default(), &[], None).refused;
            let (link, remedy) = through.unzip();
            wrong.extend(judge(row.clone(), why.clone(), link.as_deref()));
            if let Some(remedy) = remedy {
                wrong.extend(remedied(row, why, remedy, &|| {
                    expand(&main, &FsPolicy::default(), &[], None).refused
                }));
            }
            std::fs::write(&file, kept).unwrap();
        }
        let kept = std::fs::read(sib.join("commondir")).unwrap();
        std::fs::write(sib.join("commondir"), "lnk\n").unwrap();
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        let why = expand(&main, &lifted, &[], None).refused;
        wrong.extend(judge("git_writable".to_string(), why, None));
        std::fs::write(sib.join("commondir"), kept).unwrap();
        // The project a linked worktree, whose repository the cage writes only through a bind.
        let own = main.join(".git/worktrees/feat");
        link(&own.join("lnk"), Path::new("../.."));
        std::fs::write(own.join("commondir"), "lnk\n").unwrap();
        let bound = || expand(&feat, &FsPolicy::default(), &[rw_bind(&main)], None).refused;
        let (row, why) = ("the project's commondir, bound".to_string(), bound());
        wrong.extend(judge(row.clone(), why.clone(), Some(&own.join("lnk"))));
        let remedy = ("../..".to_string(), own.join("commondir"));
        wrong.extend(remedied(row, why, remedy, &bound));
        let why = expand(&feat, &FsPolicy::default(), &[], None).refused;
        wrong.extend(judge(
            "the project's commondir, not bound".to_string(),
            why,
            None,
        ));
        // The project's other worktree, out of what the cage writes, whose `.git` names its
        // directory under `worktrees` through a link in the project: the file is out of reach, the
        // link is not.
        let far = feat.join(".git");
        link(&main.join("far"), &own);
        std::fs::write(&far, path_line("gitdir: ", &main.join("far"))).unwrap();
        let again = || expand(&main, &FsPolicy::default(), &[], None).refused;
        let (row, why) = ("a worktree out of reach".to_string(), again());
        wrong.extend(judge(row.clone(), why.clone(), Some(&main.join("far"))));
        let remedy = (format!("gitdir: {}", own.display()), far);
        wrong.extend(remedied(row, why, remedy, &again));
        // A repository out of any `worktrees` directory, whose `commondir` names a link where the
        // cage writes, in a read-write bind: git writes no `commondir` there, so the refusal says
        // so rather than name a value to write, which the next launch would refuse as well.
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let bound = tmp.path().canonicalize().unwrap().join("bound");
        let plain = bound.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::write(plain.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        link(&plain.join("lnk"), &main.join(".git"));
        std::fs::write(plain.join("commondir"), "lnk\n").unwrap();
        std::fs::write(root.join(".git"), path_line("gitdir: ", &plain)).unwrap();
        let why = expand(&root, &FsPolicy::default(), &[rw_bind(&bound)], None).refused;
        let says = "does not name the repository whose `worktrees` directory holds it";
        if !why.as_deref().is_some_and(|why| why.contains(says)) {
            wrong.push(format!("a repository out of `worktrees`: {why:?}"));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn deny_wins_over_readonly_where_they_meet() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let e = expand(
            &root,
            &policy(&["secrets/"], &["secrets/token", "main.rs"]),
            &[],
            None,
        );
        let ro: Vec<&Path> = e.readonly.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(
            ro,
            vec![root.join("main.rs").as_path()],
            "the covered entry is dropped"
        );
        assert!(
            e.warnings
                .iter()
                .any(|w| w.contains("already covered by a `[fs] deny`")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn a_mask_under_a_denied_directory_is_dropped_rather_than_mounted() {
        // Not merely redundant: the directory is already an *empty* one inside the cage, so asking
        // bubblewrap to mount over a path within it fails the whole launch ("Can't create file
        // at …: Read-only file system"). A config that says the same thing twice must not do that.
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let e = expand(
            &root,
            &policy(&["secrets/", "secrets/token"], &["secrets/token"]),
            &[],
            None,
        );
        assert_eq!(
            e.denied
                .iter()
                .map(|m| m.path.as_path())
                .collect::<Vec<_>>(),
            vec![root.join("secrets").as_path()],
            "only the directory is mounted"
        );
        assert!(e.readonly.is_empty());
        let covered: Vec<&String> = e
            .warnings
            .iter()
            .filter(|w| w.contains("already covered"))
            .collect();
        assert_eq!(
            covered.len(),
            2,
            "one per entry, deny and readonly: {covered:?}"
        );

        // An entry that names several covered paths is told of once for each field.
        let e = expand(
            &root,
            &policy(&["certs/", "certs/*.pem"], &["certs/*.pem"]),
            &[],
            None,
        );
        let covered: Vec<&str> = e
            .warnings
            .iter()
            .filter(|w| w.contains("already covered"))
            .filter_map(|w| w.split_once(" is already").map(|(entry, _)| entry))
            .collect();
        assert_eq!(
            covered,
            [
                "`[fs] deny` entry `certs/*.pem`",
                "`[fs] readonly` entry `certs/*.pem`"
            ]
        );
    }

    #[test]
    fn a_deny_inside_a_readonly_directory_is_emitted_over_it() {
        // The one nesting the expansion leaves standing, and the ordering it depends on: protecting
        // `.git/` while closing `.git/config` is a real policy, and the closed path has to be
        // applied *after* the protected one or the later mount would restore what it closed.
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let e = expand(&root, &policy(&["secrets/token"], &["secrets/"]), &[], None);
        assert_eq!(
            e.denied.len(),
            1,
            "the file mask survives a readonly parent"
        );
        assert_eq!(e.readonly.len(), 1);
        let binds = agent_binds(&e, &decoys, true);
        assert_eq!(binds[0].dest, root.join("secrets"), "readonly first");
        assert_eq!(
            binds[1].dest,
            root.join("secrets/token"),
            "then the mask over it"
        );
    }

    #[test]
    fn staging_replaces_a_previous_launchs_residue() {
        // `gc` keeps a directory whose pid reads live, and a recycled pid is live — so a crashed
        // predecessor's contents could otherwise be served as this launch's "empty" directory.
        let tmp = TmpDir::new();
        let dir = tmp.path().join("mask-1");
        let first = stage_decoys(&dir).unwrap();
        std::fs::write(first.dir.join("leftover"), b"x").unwrap();
        let second = stage_decoys(&dir).unwrap();
        assert!(
            std::fs::read_dir(&second.dir).unwrap().next().is_none(),
            "the decoy directory must be empty, whatever the last launch left in it"
        );
    }

    /// The expansion of a project at `/p` on a disk where each path of `twice` is found under its
    /// name in another case too, and those of `unsure` could not be asked, the rest being found once.
    fn on_a_shared_disk(mut e: Expanded, twice: &[&str], unsure: &[&str]) -> Expanded {
        e.reach.project = "/p".into();
        guard_spellings(&mut e, |asked| {
            Spellings::told(asked.into_iter().map(|path| {
                let is = |among: &[&str]| among.iter().any(|p| Path::new(p) == path);
                let told = match (is(twice), is(unsure)) {
                    (true, _) => Spelled::Also(path.to_string_lossy().to_uppercase().into()),
                    (_, true) => Spelled::Unsure,
                    _ => Spelled::Once,
                };
                (path, told)
            }))
        });
        e
    }

    fn at(path: &str, is_dir: bool, builtin: bool) -> Masked {
        Masked {
            path: path.into(),
            is_dir,
            pattern: path.trim_start_matches("/p/").into(),
            builtin,
        }
    }

    /// An entry somebody wrote refuses the launch when the disk finds what it masks under another
    /// spelling, for a file and a directory, in either list, and through a directory above it: the
    /// run would have open what the entry says is closed. The way out it names is one the disk was
    /// asked about: a directory, where those are found once.
    #[test]
    fn an_entry_the_disk_goes_round_refuses_the_launch() {
        let denied = |m: Masked| Expanded {
            denied: vec![m],
            ..Expanded::default()
        };
        let own = "move the file into a directory of its own";
        for (e, twice, holds, lacks) in [
            (
                denied(at("/p/key", false, false)),
                &["/p/key"][..],
                &["[fs] deny", "`/P/KEY`", "read it", own][..],
                "name its directory",
            ),
            (
                denied(at("/p/key", false, false)),
                &["/p/key", "/p"],
                &["[fs] deny", "on a disk of this Linux system"],
                own,
            ),
            (
                denied(at("/p/d/key", false, false)),
                &["/p/d/key"],
                &["name its directory `/p/d` instead"],
                own,
            ),
            (
                denied(at("/p/d", true, false)),
                &["/p/d"],
                &["`/P/D`", "on a disk of this Linux system"],
                own,
            ),
            (
                Expanded {
                    readonly: vec![at("/p/lock", false, false)],
                    ..Expanded::default()
                },
                &["/p/lock"],
                &["[fs] readonly", "write it"],
                "read it",
            ),
            (
                Expanded {
                    denied: vec![at("/p/d/key", false, false)],
                    pins: vec!["/p/d".into()],
                    ..Expanded::default()
                },
                &["/p/d"],
                &["`/P/D/key`"],
                "name its directory",
            ),
        ] {
            let e = on_a_shared_disk(e, twice, &[]);
            let why = e.refused.as_deref().unwrap_or("nothing refused");
            for what in holds {
                assert!(why.contains(what), "`{what}` is not in: {why}");
            }
            assert!(!why.contains(lacks), "`{lacks}` is in: {why}");
        }
    }

    /// What sbx holds by itself is named and does not refuse the launch, and the way out that holds
    /// all of git's files is named where the disk finds a directory once. A disk that could not be
    /// asked is said to be one, and one that finds each path once says nothing.
    #[test]
    fn what_sbx_holds_and_the_disk_goes_round_is_named() {
        let project = || Expanded {
            readonly: vec![
                at("/p/.git/config", false, true),
                at("/p/.git/hooks", true, true),
                at("/p/.sbx.toml", false, true),
                at("/p/lock", false, false),
            ],
            pins: vec!["/p/.git".into()],
            ..Expanded::default()
        };
        let whole = "`.git` in `[fs] readonly`";
        let said = |twice: &[&str], unsure: &[&str]| {
            let e = on_a_shared_disk(project(), twice, unsure);
            assert_eq!(e.refused, None);
            e.warnings
        };
        assert_eq!(said(&[], &[]), Vec::<String>::new());

        let files = said(&["/p/.git/config", "/p/.sbx.toml"], &[]);
        let [files] = files.as_slice() else {
            panic!("one warning: {files:#?}");
        };
        for what in ["`.git/config`, `.sbx.toml`", whole, "end of the session"] {
            assert!(files.contains(what), "`{what}` is not in: {files}");
        }
        assert!(!files.contains("hooks"), "{files}");
        // A warning is cut at its end, so what to do comes before the paths, of any length.
        let long = format!("/p/.git/modules/{}/config", "n".repeat(400));
        let e = Expanded {
            readonly: vec![at(&long, false, true)],
            ..Expanded::default()
        };
        let e = on_a_shared_disk(e, &[&long], &[]);
        let cut = crate::sandbox::sanitize(&e.warnings[0]);
        assert!(
            cut.contains(whole) && cut.contains("disk of this Linux"),
            "{cut}"
        );
        let only = said(&["/p/.sbx.toml"], &[]);
        assert!(
            only.len() == 1 && !only[0].contains(whole),
            "nothing of git's is written there: {only:#?}"
        );
        // Every path of the project is found twice, its directories too.
        let all = said(&["/p/.git", "/p/.git/config", "/p/.git/hooks"], &[]);
        assert!(
            all.len() == 1 && all[0].contains("`.git/hooks`") && !all[0].contains(whole),
            "{all:#?}"
        );

        let unsure = said(&[], &["/p/lock"]);
        assert!(
            unsure.len() == 1 && unsure[0].contains("cannot tell") && unsure[0].contains("`lock`"),
            "{unsure:#?}"
        );
    }

    /// More paths than a message shows are counted, and a launch refused already is not asked about.
    #[test]
    fn a_message_about_spellings_is_bounded_and_adds_nothing_to_a_refusal() {
        let names: Vec<String> = (0..PATHS_NAMED + 3).map(|n| format!("/p/f{n}")).collect();
        let twice: Vec<&str> = names.iter().map(String::as_str).collect();
        let many = || Expanded {
            readonly: names.iter().map(|name| at(name, false, true)).collect(),
            ..Expanded::default()
        };
        let e = on_a_shared_disk(many(), &twice, &[]);
        assert!(
            e.warnings[0].contains("`f3` and 3 more"),
            "{:?}",
            e.warnings
        );
        let mut refused = many();
        refused.refused = Some("before".into());
        let e = on_a_shared_disk(refused, &twice, &[]);
        assert_eq!(
            (e.refused.as_deref(), e.warnings.len()),
            (Some("before"), 0)
        );
    }

    /// The whole expansion, over a disk whose server ignores case: an entry that closes a file
    /// refuses the launch, one that closes a directory does where the server numbers one per
    /// spelling, and the project's own config is named.
    #[test]
    fn a_project_on_a_shared_disk_is_expanded_with_what_its_disk_does() {
        let tmp = TmpDir::new();
        if let Err(why) = crate::testutil::alone_with_mounts(
            concat!(module_path!(), "::expanded_on_a_shared_disk"),
            tmp.path(),
            "a project on a shared disk",
        ) {
            skip_incapable!("skipping: {why}");
        }
    }

    /// What git reads in a repository below the root is asked of the disk again at the end of the
    /// session, which would otherwise be told from what the kernel kept of it.
    #[test]
    fn a_repositorys_file_written_under_another_name_changed_during_the_session() {
        let tmp = TmpDir::new();
        if let Err(why) = crate::testutil::alone_with_mounts(
            concat!(module_path!(), "::changed_on_a_shared_disk"),
            tmp.path(),
            "a repository's file on a shared disk",
        ) {
            skip_incapable!("skipping: {why}");
        }
    }

    /// The body [`a_repositorys_file_written_under_another_name_changed_during_the_session`] runs
    /// alone, with mounts of its own to make; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn changed_on_a_shared_disk() {
        use crate::testdisk::{Numbers, none_here, shared};
        crate::testutil::when_run_alone(|dir| {
            let root = match shared(Path::new(dir), Numbers::PerSpelling)? {
                Ok(root) => root,
                Err(why) => return none_here(&why),
            };
            // The file changes with each question: at the second after the epoch the first of them
            // makes it, then at the next.
            let written = root.join("grows");
            let first = std::fs::symlink_metadata(&written)?.ctime();
            let look = NestedLook {
                reach: Reach::of(&root, &[], None),
                root,
                root_too: false,
                since: (first + 1, 0),
            };
            let mut found = RepoFiles::default();
            look.note(written.clone(), &mut found);
            if !found.changed.contains(&written) {
                let _ = crate::testutil::written("the file was not asked about again\n");
                return Err(io::Error::other("not asked again"));
            }
            Ok(())
        });
    }

    /// The body [`a_project_on_a_shared_disk_is_expanded_with_what_its_disk_does`] runs alone, with
    /// mounts of its own to make; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn expanded_on_a_shared_disk() {
        use crate::testdisk::{Numbers, none_here, shared};
        crate::testutil::when_run_alone(|dir| {
            let checked = (|| {
                for (numbers, a_directory_holds) in
                    [(Numbers::PerFile, true), (Numbers::PerSpelling, false)]
                {
                    let root = match shared(Path::new(dir), numbers)? {
                        Ok(root) => root,
                        Err(why) => return none_here(&why),
                    };
                    let expanded = |deny: &[&str], readonly: &[&str]| {
                        expand(&root, &policy(deny, readonly), &[], None)
                    };
                    let refuses =
                        |e: Expanded, what: &str| e.refused.is_some_and(|why| why.contains(what));
                    let own = expanded(&[], &[]);
                    let named = own.warnings.iter().any(|w| w.contains(".sbx.toml"));
                    let found = [
                        refuses(expanded(&["key.txt"], &[]), "KEY.TXT"),
                        // As the configuration spells it, and not as the disk does.
                        refuses(expanded(&["KEY.txt"], &[]), "key.TXT"),
                        refuses(expanded(&[], &["key.txt"]), "KEY.TXT"),
                        expanded(&["closed/"], &[]).refused.is_none() == a_directory_holds,
                        own.refused.is_none() && named,
                    ];
                    if found != [true; 5] {
                        return Err(io::Error::other(format!("{numbers:?}: {found:?}: {own:?}")));
                    }
                }
                Ok(())
            })();
            checked.inspect_err(|e: &io::Error| {
                let _ = crate::testutil::written(&format!("{e}\n"));
            })
        });
    }

    #[test]
    fn a_second_hard_link_to_a_masked_file_is_reported() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::hard_link(root.join("prod.key"), root.join("copy.key")).unwrap();
        let e = expand(&root, &policy(&["prod.key"], &[]), &[], None);
        assert_eq!(e.denied.len(), 1);
        assert!(
            e.warnings.iter().any(|w| w.contains("hard links")),
            "the mask covers a path, not an inode, and that has to be said: {:?}",
            e.warnings
        );
    }

    /// A `readonly` entry leaks through a second link too, and worse than a `deny` one: the
    /// re-bind refuses writes on the path it covers, so the alias is a *writable* way to the same
    /// inode. A guard that walked `deny` only would leave that silent.
    #[test]
    fn a_second_hard_link_to_a_read_only_file_is_reported_as_writable() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::hard_link(root.join("certs/server.pem"), root.join("certs/alias.pem")).unwrap();
        let e = expand(
            &root,
            &policy(&[], &["certs/server.pem", "main.rs"]),
            &[],
            None,
        );
        let hits: Vec<&String> = e
            .warnings
            .iter()
            .filter(|w| w.contains("hard links"))
            .collect();
        assert!(
            !hits.is_empty(),
            "a `readonly` mask reachable under a second name must warn: the re-bind covers the \
             path it names, and the alias writes the same inode: {:?}",
            e.warnings
        );
        assert_eq!(
            hits.len(),
            1,
            "only the aliased path warns — `main.rs` has one link and must not: {:?}",
            e.warnings
        );
        assert!(
            hits[0].contains("`[fs] readonly`") && hits[0].contains("writable"),
            "the warning must name the field that produced it and say the alias is writable, not \
             merely readable: {}",
            hits[0]
        );
    }

    #[test]
    fn the_mask_ceiling_refuses_rather_than_truncating() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let dir = root.join("many");
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..MASK_MAX + 5 {
            std::fs::write(dir.join(format!("f{i}.key")), b"x").unwrap();
        }
        let e = expand(&root, &policy(&["many/*.key"], &[]), &[], None);
        assert!(
            e.refused.as_ref().is_some_and(|r| r.contains("ceiling")),
            "a policy past the ceiling fails closed rather than dropping the tail: {:?}",
            e.refused
        );
    }

    /// A question to the host's git that ends on a signal is no answer: its status would read as a
    /// key that is not set or a directory that is not a repository, so it refuses. One that exits
    /// is taken as it is, whatever its code, for the caller to read.
    #[test]
    fn a_question_the_host_git_dies_on_is_refused_and_an_exit_is_an_answer() {
        let tmp = TmpDir::new();
        let repo = GitRepo::at(tmp.path().join(".git"), tmp.path().to_path_buf());
        let ask = |script: &str| {
            let mut command = std::process::Command::new("/bin/sh");
            command.args(["-c", script]);
            ask_host_git(command, &repo, "git config core.hooksPath")
        };
        let why = ask("kill -SEGV $$").expect_err("a signal is no answer");
        assert!(why.contains("ended by a signal"), "{why}");
        let (status, answer) = ask("printf ok").unwrap();
        assert!(status.success());
        assert_eq!(answer.as_deref(), Some(&b"ok"[..]));
        let (status, answer) = ask("exit 1").unwrap();
        assert_eq!(status.code(), Some(1));
        assert_eq!(answer.as_deref(), Some(&b""[..]));
        // One longer than sbx reads is read to its end all the same: git exits on the status it has.
        let long = |bytes: u64| ask(&format!("exec head -c {bytes} /dev/zero")).unwrap();
        let (status, answer) = long(GIT_ANSWER_MAX);
        assert!(status.success(), "{status}");
        assert_eq!(answer.map(|a| a.len() as u64), Some(GIT_ANSWER_MAX));
        let (status, answer) = long(GIT_ANSWER_MAX * 2);
        assert!(status.success() && answer.is_none(), "{status}");
        assert!(whole_answer(None, &repo, "git config core.hooksPath").is_err());
    }

    /// What the questions of a span may still take: each the budget of one, however long the ones
    /// before it took together, until the total is reached, which ends the span whatever they
    /// answered. One git was killed over ends it at once, unless it had less than its budget left,
    /// which is the total reached.
    #[test]
    fn the_answers_of_a_span_share_the_total_and_a_held_question_ends_it() {
        let quick = Duration::from_millis(40);
        let mut waited = GitWaited::default();
        let mut asked = 0u32;
        while let Ok(limit) = waited.next() {
            assert!(limit <= GIT_ASK_BUDGET);
            assert!(limit == GIT_ASK_BUDGET || waited.total + limit == GIT_ASK_TOTAL);
            waited = waited.after(limit, quick, false);
            asked += 1;
        }
        assert_eq!(
            asked,
            (GIT_ASK_TOTAL.as_millis() / quick.as_millis()) as u32
        );
        assert!(
            asked as usize > 4 * MASK_MAX,
            "a project at the ceiling of submodules asks four of each: {asked}"
        );
        assert_eq!(waited.next(), Err(GitAskOver::Total));

        let held = GitWaited::default().after(GIT_ASK_BUDGET, GIT_ASK_BUDGET, true);
        assert_eq!(held.next(), Err(GitAskOver::Held));

        let left = quick * 2;
        let late = GitWaited {
            total: GIT_ASK_TOTAL - left,
            held: false,
        };
        assert_eq!(late.next(), Ok(left));
        assert_eq!(late.after(left, left, true).next(), Err(GitAskOver::Total));
    }

    /// Questions git answered for longer than one may take leave the next one its answer, and the
    /// refusal of one the total leaves no time says so rather than naming what could hold git. A
    /// question after one git was held on is refused without git being started. A span opened
    /// within another shares its wait and leaves it behind when it ends.
    #[test]
    fn a_git_that_answers_slowly_is_not_taken_for_one_that_is_held() {
        let tmp = TmpDir::new();
        let repo = GitRepo::at(tmp.path().join(".git"), tmp.path().to_path_buf());
        let ask = |script: &str| {
            let mut command = std::process::Command::new("/bin/sh");
            command.args(["-c", script]);
            ask_host_git(command, &repo, "git config core.hooksPath")
        };
        let set = |total: Duration, held: bool| GIT_WAITED.set(Some(GitWaited { total, held }));
        ask("exit 0").unwrap();
        assert_eq!(GIT_WAITED.get(), None, "no span is open to keep a wait for");
        let _asking = GitAsking::open();
        assert_eq!(GitAsking::waited(), GitWaited::default());

        set(GIT_ASK_BUDGET * 2, false);
        {
            let _within = GitAsking::open();
            let (status, answer) = ask("printf ok").unwrap();
            assert!(status.success());
            assert_eq!(answer.as_deref(), Some(&b"ok"[..]));
        }
        let waited = GitAsking::waited();
        assert!(
            waited.total > GIT_ASK_BUDGET * 2 && !waited.held,
            "{waited:?}"
        );

        let slow = format!("answers, but sbx waited {} s", GIT_ASK_TOTAL.as_secs());
        set(GIT_ASK_TOTAL - Duration::from_millis(200), false);
        let asked = Instant::now();
        let why = ask("exec sleep 30").expect_err("the total is reached while it is asked");
        assert!(why.contains(&slow) && !why.contains("FIFO"), "{why}");
        assert!(asked.elapsed() < GIT_ASK_BUDGET, "{:?}", asked.elapsed());
        let started = tmp.path().join("started");
        let why = ask(&format!("touch '{}'", started.display())).expect_err("nothing is left");
        assert!(why.contains(&slow) && !why.contains("FIFO"), "{why}");

        set(GIT_ASK_BUDGET, true);
        let why = ask(&format!("touch '{}'", started.display())).expect_err("git is held");
        assert!(
            why.contains("was not asked `git config core.hooksPath`"),
            "{why}"
        );
        assert!(!started.exists(), "git was started");
    }

    /// An include git lists by a name that is not UTF-8 refuses rather than being held under an
    /// approximate name, and so does an entry with no value; a well-formed list refuses nothing.
    #[test]
    fn an_include_list_sbx_cannot_read_exactly_refuses() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let reach = Reach::of(&root, &[], None);
        let refusal = |out: &[u8]| include_entries(&reach, &GitRepo::main(&root), out).refused;
        let root_bytes = {
            use std::os::unix::ffi::OsStrExt as _;
            root.as_os_str().as_bytes()
        };
        let origin = [b"file:", root_bytes, b"/.git/config"].concat();
        let mut bytes = [&origin[..], b"\0include.path\n", root_bytes, b"/inc-"].concat();
        bytes.extend_from_slice(b"\xff.cfg\0");
        let why = refusal(&bytes).expect("a name that is not UTF-8 refuses");
        assert!(why.contains("not UTF-8"), "{why}");
        let why = refusal(&[&origin[..], b"\0include.path\0"].concat())
            .expect("an entry with no value refuses");
        assert!(why.contains("with no value"), "{why}");
        assert_eq!(
            refusal(&[&origin[..], b"\0include.path\n/elsewhere/inc.cfg\0"].concat()),
            None
        );
    }

    /// git follows an include whatever the bytes of its condition, and leaves it out of the list
    /// of its settings under a locale those bytes are no text in: the launch refuses under every
    /// locale, rather than leaving the file open to the cage under most of them.
    #[test]
    fn an_include_under_a_condition_that_is_not_utf8_refuses_whatever_the_locale() {
        use std::io::Write as _;
        let Some(git) = crate::store::resolve_git() else {
            skip_incapable!("skipping an include that is not UTF-8: no git on this host");
            return;
        };
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let made = crate::testutil::git()
            .args(["init", "-q"])
            .current_dir(&root)
            .status();
        assert!(made.expect("git runs").success());
        std::fs::write(root.join("inc.cfg"), "").unwrap();
        let config = root.join(".git/config");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&config)
            .unwrap()
            .write_all(b"[includeIf \"onbranch:a\xffb\"]\n\tpath = ../inc.cfg\n")
            .unwrap();
        let listed = |locale: &str| {
            let asked = std::process::Command::new(&git)
                .args(["config", "--file"])
                .arg(&config)
                .args(GIT_PATH_SETTINGS)
                .env("LC_ALL", locale)
                .output();
            !asked.expect("git runs").stdout.is_empty()
        };
        if listed("C.UTF-8") || !listed("C") {
            skip_incapable!("skipping an include that is not UTF-8: git lists it in this locale");
            return;
        }
        let _env = crate::testutil::env_lock();
        let _utf8 = crate::testutil::EnvVar::set("LC_ALL", "C.UTF-8");
        let refused = expand(&root, &FsPolicy::default(), &[], None).refused;
        let why = refused.expect("an include sbx cannot name refuses the launch");
        assert!(why.contains("not UTF-8"), "{why}");
    }

    /// The origin of an include entry is the path of a config file, which need not be UTF-8. Each
    /// entry is still read for itself: one that sbx can hold is not refused for where the config
    /// sits, and one that it cannot is refused for its own reason.
    #[test]
    fn an_include_listed_from_a_config_whose_path_is_not_utf8_is_read_for_itself() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        let reach = Reach::of(&root, &[], None);
        let refusal = |out: &[u8]| include_entries(&reach, &GitRepo::main(&root), out).refused;
        let origin = b"file:/nowhere/pr\xffoj/.git/config";
        assert_eq!(
            refusal(&[&origin[..], b"\0include.path\n/elsewhere/inc.cfg\0"].concat()),
            None
        );
        let why = refusal(&[&origin[..], b"\0include.path\0"].concat())
            .expect("an entry with no value refuses");
        assert!(why.contains("with no value"), "{why}");
        let why = refusal(&[&origin[..], b"\0include.path\n/elsewhere/inc-\xff.cfg\0"].concat())
            .expect("a name that is not UTF-8 refuses");
        assert!(why.contains("not UTF-8"), "{why}");
    }

    /// A relative include is placed against the directory of the config that declares it, which is
    /// the origin's: a project whose path is not UTF-8 still has the file it includes held.
    #[test]
    fn a_relative_include_of_a_project_whose_path_is_not_utf8_is_held() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = TmpDir::new();
        let project = tmp.path().join(OsStr::from_bytes(b"p\xff"));
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::write(project.join("inc.cfg"), "").unwrap();
        let project = project.canonicalize().unwrap();
        let reach = Reach::of(&project, &[], None);
        let origin = [b"file:", project.as_os_str().as_bytes(), b"/.git/config"].concat();
        let read = include_entries(
            &reach,
            &GitRepo::main(&project),
            &[&origin[..], b"\0include.path\n../inc.cfg\0"].concat(),
        );
        assert_eq!(read.refused, None);
        let named: Vec<&PathBuf> = read.files.iter().map(|(file, _)| file).collect();
        assert_eq!(named, [&project.join("inc.cfg")]);
    }

    /// A file included as configuration whose path is not UTF-8 has its own includes asked of git
    /// all the same. Included behind a condition that does not hold today, the file is not one git
    /// reads, so only that question finds what it includes in turn: that file is held, and the
    /// launch is not refused for where the project sits.
    #[test]
    fn the_includes_of_an_included_file_whose_path_is_not_utf8_are_held() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = TmpDir::new();
        let root = tmp.path().join(OsStr::from_bytes(b"p\xffroj"));
        if !git_repo_at(&root, &[]) {
            skip_incapable!("skipping an included file's includes: no git on this host");
            return;
        }
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("inc.cfg"), "[include]\n\tpath = nested.cfg\n").unwrap();
        std::fs::write(root.join("nested.cfg"), "").unwrap();
        let set = crate::testutil::git()
            .arg("-C")
            .arg(&root)
            .args([
                "config",
                "includeIf.onbranch:sbx-nowhere.path",
                "../inc.cfg",
            ])
            .status()
            .expect("run git");
        assert!(set.success());
        let e = expand(&root, &FsPolicy::default(), &[], None);
        assert!(e.refused.is_none(), "{:?}", e.refused);
        for name in ["inc.cfg", "nested.cfg"] {
            let path = root.join(name);
            assert!(
                e.readonly.iter().any(|m| m.path == path),
                "{}: {:?}",
                path.display(),
                e.readonly
            );
        }
    }

    /// A relative `GIT_CONFIG_GLOBAL` is the file git reads at the top of the work tree, and an
    /// absolute one is itself; unset, the two defaults stand.
    #[test]
    fn the_global_git_configuration_is_found_where_git_reads_it() {
        let root = Path::new("/proj");
        let with = |global: Option<&str>| {
            git_global_configs_in(root, |name| match name {
                "GIT_CONFIG_GLOBAL" => global.map(Into::into),
                "HOME" => Some("/home/u".into()),
                _ => None,
            })
        };
        assert_eq!(with(Some("rel.cfg")), [root.join("rel.cfg")]);
        assert_eq!(with(Some("/etc/g.cfg")), [PathBuf::from("/etc/g.cfg")]);
        assert_eq!(
            with(None),
            [
                PathBuf::from("/home/u/.config/git/config"),
                PathBuf::from("/home/u/.gitconfig")
            ]
        );
    }

    /// A global git configuration in the project is read-only in the cage like `.git/config`, and
    /// an absent one there is said, since the cage could create it; one outside is left alone.
    #[test]
    fn a_global_git_configuration_in_the_project_is_held_and_an_absent_one_is_said() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        std::fs::write(root.join("global.cfg"), b"[core]\n").unwrap();
        let outside = tmp.path().canonicalize().unwrap().join("outside.cfg");
        std::fs::write(&outside, b"[core]\n").unwrap();
        let reach = Reach::with_git_global(
            &root,
            &[],
            None,
            &[root.join("global.cfg"), root.join("absent.cfg"), outside],
        );
        let (mut carrier, mut warnings, mut refused) = (Vec::new(), Vec::new(), None);
        git_global_held(&reach, &mut carrier, &mut warnings, &mut refused);
        assert_eq!(refused, None);
        let held: Vec<&Path> = carrier.iter().map(|m| m.path.as_path()).collect();
        assert_eq!(held, [root.join("global.cfg").as_path()]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("absent.cfg"), "{warnings:?}");

        // Held at launch while git's files are, and the global file is not git's own to hold
        // otherwise.
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
        let e = expand_against(
            &root,
            &FsPolicy::default(),
            &[],
            None,
            |root| vec![root.join("global.cfg")],
            &mut Looked::default(),
        );
        assert!(
            e.readonly
                .iter()
                .any(|m| m.path == root.join("global.cfg") && m.builtin),
            "{:?}",
            e.readonly
        );
        let lifted = FsPolicy {
            git_writable: Some(true),
            ..FsPolicy::default()
        };
        let e = expand_against(
            &root,
            &lifted,
            &[],
            None,
            |root| vec![root.join("global.cfg")],
            &mut Looked::default(),
        );
        assert!(!e.readonly.iter().any(|m| m.path == root.join("global.cfg")));
    }

    /// A global git configuration the project names through a link refuses the launch, wherever
    /// the link points: the cage could point it elsewhere, and the host's git would read that.
    #[test]
    fn a_global_git_configuration_reached_through_a_link_in_the_project_refuses() {
        let tmp = TmpDir::new();
        let root = project(&tmp).canonicalize().unwrap();
        if !git_repo_at(&root, &[]) {
            skip_incapable!("skipping a global git configuration behind a link: no git");
            return;
        }
        let outside = tmp.path().canonicalize().unwrap().join("dotfiles.cfg");
        std::fs::write(&outside, b"[core]\n").unwrap();
        std::fs::write(root.join("real.cfg"), b"[core]\n").unwrap();
        for target in [root.join("real.cfg"), outside] {
            let link = root.join(".gitconfig");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let e = expand_against(
                &root,
                &FsPolicy::default(),
                &[],
                None,
                |root| vec![root.join(".gitconfig")],
                &mut Looked::default(),
            );
            let why = e.refused.expect("a link the cage can repoint refuses");
            assert!(why.contains(".gitconfig` is a symbolic link"), "{why}");
        }
    }

    #[test]
    fn the_decoys_are_one_closed_file_and_one_empty_directory() {
        let tmp = TmpDir::new();
        let dir = tmp.path().join("mask-1");
        let d = stage_decoys(&dir).unwrap();
        let meta = std::fs::metadata(&d.file).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0,
            "the file refuses every read"
        );
        assert_eq!(meta.len(), 0);
        assert!(
            std::fs::read_dir(&d.dir).unwrap().next().is_none(),
            "the directory is empty"
        );
        // Staging twice at the same pid replaces the residue rather than failing.
        let again = stage_decoys(&dir).unwrap();
        assert_eq!(again.file, d.file);
    }

    /// A leftover the staging cannot remove fails the launch rather than standing in as the decoy:
    /// a directory that kept a predecessor's contents would mask nothing. Run as root, the removal
    /// succeeds and the decoy is the empty one, which is the other half of the same rule.
    #[test]
    fn a_leftover_decoy_that_cannot_be_removed_is_never_reused() {
        let tmp = TmpDir::new();
        let dir = tmp.path().join("mask-1");
        let stuck = dir.join("dir/stuck");
        std::fs::create_dir_all(&stuck).unwrap();
        std::fs::write(stuck.join("left"), b"PREDECESSOR").unwrap();
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).unwrap();
        let staged = stage_decoys(&dir);
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o700)).unwrap();
        match staged {
            Err(_) => {}
            Ok(d) => assert!(
                std::fs::read_dir(&d.dir).unwrap().next().is_none(),
                "a decoy directory is empty or the launch fails"
            ),
        }
    }

    #[test]
    fn the_agent_binds_point_each_mask_at_the_right_decoy() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let e = expand(
            &root,
            &policy(&["prod.key", "secrets/"], &["main.rs"]),
            &[],
            None,
        );
        let binds = agent_binds(&e, &decoys, true);
        assert_eq!(binds.len(), 3);
        // `readonly` is emitted first, so a `deny` nested inside one lands over it rather than
        // under it (see `a_deny_inside_a_readonly_directory_is_emitted_over_it`).
        assert_eq!(
            binds[0].src, binds[0].dest,
            "readonly re-binds the real path over itself"
        );
        assert_eq!(binds[0].dest, root.join("main.rs"));
        assert_eq!(binds[1].src, decoys.file, "a file gets the closed file");
        assert_eq!(binds[1].dest, root.join("prod.key"));
        assert_eq!(
            binds[2].src, decoys.dir,
            "a directory gets the empty directory"
        );
        assert!(binds.iter().all(|b| !b.writable));
    }

    /// Every directory between the project root and a mask is held in place, shallow to deep, and
    /// before any mask under it: a mask's path then keeps naming the file it protects for the host's
    /// git after the session and for the next launch. The built-in git masks count as masks.
    #[test]
    fn each_directory_above_a_mask_is_held_in_place_before_the_masks() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
        readable_git_dir(&root.join(".git"));
        std::fs::create_dir_all(root.join("config/sub")).unwrap();
        std::fs::write(root.join("config/sub/prod.key"), b"KEY").unwrap();
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();

        let e = expand(
            &root,
            &policy(&["config/sub/prod.key", "prod.key"], &[]),
            &[],
            None,
        );
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert_eq!(
            e.pins,
            vec![
                root.join(".git"),
                root.join("config"),
                root.join("config/sub")
            ],
            "each directory above a mask, the project root excepted, shallow to deep"
        );
        let binds = agent_binds(&e, &decoys, true);
        assert!(
            e.pins.iter().all(|dir| binds
                .iter()
                .any(|b| b.writable && b.src == *dir && b.dest == *dir)),
            "each held directory is bound over itself read-write: {binds:?}"
        );
        assert!(
            binds
                .iter()
                .filter(|b| !e.pins.contains(&b.dest))
                .all(|b| !b.writable),
            "every mask is read-only: {binds:?}"
        );
        for (i, b) in binds.iter().enumerate() {
            assert!(
                !binds[i + 1..]
                    .iter()
                    .any(|later| b.dest.starts_with(&later.dest) && b.dest != later.dest),
                "`{}` is laid before a directory above it, which would cover it: {binds:?}",
                b.dest.display()
            );
        }
    }

    /// Inside a read-only directory mask nothing can be renamed already, and a read-write bind
    /// there would reopen the directory to writes, so no directory at or under one is held. A mask
    /// elsewhere in the same policy still has its own held.
    #[test]
    fn no_directory_is_held_at_or_under_a_read_only_directory() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        std::fs::create_dir_all(root.join("config/sub")).unwrap();
        std::fs::write(root.join("config/sub/prod.key"), b"KEY").unwrap();

        let e = expand(
            &root,
            &policy(&["config/sub/prod.key", "certs/server.pem"], &["config/"]),
            &[],
            None,
        );
        assert!(e.refused.is_none(), "{:?}", e.refused);
        assert_eq!(e.denied.len(), 2, "both files are closed");
        assert_eq!(
            e.pins,
            vec![root.join("certs")],
            "nothing held inside `config/`, which is read-only"
        );
    }

    /// A project mounted read-only (sbx's own control plane) has nothing to rename, and a
    /// read-write bind of one of its directories would reopen it to writes: no held directory is
    /// emitted there, and the masks still are.
    #[test]
    fn a_read_only_project_gets_no_read_write_bind() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let e = expand(&root, &policy(&["certs/server.pem"], &[]), &[], None);
        assert_eq!(e.pins, vec![root.join("certs")]);

        let binds = agent_binds(&e, &decoys, false);
        assert_eq!(binds.len(), 1, "the mask alone: {binds:?}");
        assert!(binds.iter().all(|b| !b.writable), "{binds:?}");
    }

    /// The held directories are mounts, and the ceiling counts mounts: a policy whose masks alone
    /// fit is refused once the directories above them are counted.
    #[test]
    fn the_mask_ceiling_counts_the_held_directories() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let entries: Vec<String> = (0..MASK_MAX / 2 + 1)
            .map(|i| {
                let dir = root.join(format!("d{i}"));
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("f.key"), b"x").unwrap();
                format!("d{i}/f.key")
            })
            .collect();
        let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
        let e = expand(&root, &policy(&entries, &[]), &[], None);
        assert!(e.denied.len() < MASK_MAX, "the masks alone fit");
        assert!(
            e.refused.as_ref().is_some_and(|r| r.contains("ceiling")),
            "with their held directories they do not: {:?}",
            e.refused
        );
    }

    #[test]
    fn a_task_sees_every_mask_it_did_not_unmask() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        // `readonly` is not carried into a task cage: the project is bound read-only there already.
        let e = expand(
            &root,
            &policy(&["prod.key", "certs/*.pem"], &["main.rs"]),
            &[],
            None,
        );

        let (none, unused) = task_mounts(&e, &decoys, &root, &[]);
        assert_eq!(
            none.len(),
            3,
            "with no unmask, every denied path is closed there too"
        );
        assert!(unused.is_empty());

        // One file lifted out of a wildcard mask: the task reads that certificate and nothing else.
        let (some, unused) = task_mounts(&e, &decoys, &root, &["certs/client.pem".to_string()]);
        let dests: Vec<&Path> = some
            .iter()
            .map(|m| match m {
                Mount::RoBind { dest, .. } => dest.as_path(),
                _ => unreachable!("only ro-binds are emitted"),
            })
            .collect();
        assert!(!dests.contains(&root.join("certs/client.pem").as_path()));
        assert!(dests.contains(&root.join("certs/server.pem").as_path()));
        assert!(dests.contains(&root.join("prod.key").as_path()));
        assert!(unused.is_empty());
    }

    /// The masks were read at launch, and the project goes on changing on the host: a path that is
    /// gone has nothing to close and nowhere to mount, and one that changed between a file and a
    /// directory takes the decoy of what it is now. Everything else keeps its mount.
    #[test]
    fn a_task_masks_a_path_as_it_is_when_the_task_starts() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TmpDir::new();
        let root = project(&tmp);
        for dir in ["gone/below", "became-a-file", "shut", "was-a-dir"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for file in [
            "removed",
            "became-a-dir",
            "became-a-link",
            "shut/key",
            "was-a-dir/key",
            "kept",
        ] {
            std::fs::write(root.join(file), "x").unwrap();
        }
        let entries = [
            "gone/",
            "became-a-file/",
            "removed",
            "became-a-dir",
            "became-a-link",
            "shut/key",
            "was-a-dir/key",
            "kept",
        ];
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let e = expand(&root, &policy(&entries, &[]), &[], None);
        let mounted = || -> Vec<(PathBuf, PathBuf)> {
            let (mounts, unused) = task_mounts(&e, &decoys, &root, &[]);
            assert!(unused.is_empty(), "{unused:?}");
            let within = |at: &Path| at.strip_prefix(&root).unwrap().to_path_buf();
            let mut mounted: Vec<_> = mounts
                .iter()
                .map(|m| match m {
                    Mount::RoBind { src, dest } => (within(dest), src.clone()),
                    other => unreachable!("only ro-binds are emitted: {other:?}"),
                })
                .collect();
            mounted.sort();
            mounted
        };
        let over = |file: &[&str], dir: &[&str]| {
            let file = file
                .iter()
                .map(|at| (PathBuf::from(at), decoys.file.clone()));
            let dir = dir.iter().map(|at| (PathBuf::from(at), decoys.dir.clone()));
            let mut over: Vec<_> = file.chain(dir).collect();
            over.sort();
            over
        };
        let files = [
            "removed",
            "became-a-dir",
            "became-a-link",
            "shut/key",
            "was-a-dir/key",
            "kept",
        ];
        assert_eq!(mounted(), over(&files, &["gone", "became-a-file"]));

        std::fs::remove_dir_all(root.join("gone")).unwrap();
        std::fs::remove_file(root.join("removed")).unwrap();
        std::fs::remove_file(root.join("became-a-dir")).unwrap();
        std::fs::create_dir(root.join("became-a-dir")).unwrap();
        std::fs::remove_dir(root.join("became-a-file")).unwrap();
        std::fs::write(root.join("became-a-file"), "x").unwrap();
        std::fs::remove_dir_all(root.join("was-a-dir")).unwrap();
        std::fs::write(root.join("was-a-dir"), "x").unwrap();
        std::fs::remove_file(root.join("became-a-link")).unwrap();
        std::os::unix::fs::symlink("nowhere", root.join("became-a-link")).unwrap();
        let shut = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(root.join("shut"), mode).unwrap();
        };
        shut(0o000);
        let now = mounted();
        shut(0o700);
        let files = ["became-a-file", "became-a-link", "shut/key", "kept"];
        assert_eq!(now, over(&files, &["became-a-dir"]));
    }

    #[test]
    fn an_unmask_naming_no_mask_lifts_nothing_and_says_so() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let e = expand(&root, &policy(&["prod.key"], &[]), &[], None);
        // `main.rs` is a real file that no mask covers: lifting it would be a bind, not an unmask.
        let (mounts, unused) = task_mounts(&e, &decoys, &root, &["main.rs".to_string()]);
        assert_eq!(mounts.len(), 1, "the real mask is untouched");
        assert_eq!(unused.len(), 1);
        assert!(unused[0].contains("lifts nothing"), "{unused:?}");
    }

    #[test]
    fn a_directory_unmask_lifts_the_directory() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let decoys = stage_decoys(&tmp.path().join("mask-1")).unwrap();
        let e = expand(&root, &policy(&["secrets/"], &[]), &[], None);
        let (mounts, unused) = task_mounts(&e, &decoys, &root, &["secrets/".to_string()]);
        assert!(mounts.is_empty(), "the directory is open to this task");
        assert!(unused.is_empty());
        // Written without the trailing slash it means the same path.
        let (mounts, _) = task_mounts(&e, &decoys, &root, &["secrets".to_string()]);
        assert!(mounts.is_empty());
    }

    /// The tracked paths of a git index blob that is not split, as [`git_tracked_paths`] reads
    /// them.
    fn parse_git_index(data: &[u8]) -> Option<BTreeSet<String>> {
        parse_git_index_entries(data, SHA1_LEN)
            .filter(|blob| blob.link.is_none())
            .map(|blob| tracked_paths(blob.entries))
    }

    #[test]
    fn the_git_index_parse_reads_the_tracked_paths() {
        // A version-2 index with two entries, built to the format's own rules: 62 bytes of
        // metadata, a NUL-terminated name, NUL padding to a multiple of 8 from the entry's start.
        fn entry(name: &str) -> Vec<u8> {
            let mut e = vec![0u8; 60];
            e.extend_from_slice(&(name.len() as u16).to_be_bytes());
            e.extend_from_slice(name.as_bytes());
            e.push(0);
            while !e.len().is_multiple_of(8) {
                e.push(0);
            }
            e
        }
        let mut data = b"DIRC".to_vec();
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend(entry("prod.key"));
        data.extend(entry("sub/deep.txt"));
        let tracked = parse_git_index(&data).expect("a well-formed v2 index parses");
        assert!(tracked.contains("prod.key"));
        assert!(tracked.contains("sub/deep.txt"));

        // A version-3 entry carrying `skip-worktree` is left out: the flag is the cure this guard
        // recommends, so a path that has it must stop being reported.
        fn v3_entry(name: &str, extended: u16) -> Vec<u8> {
            let mut e = vec![0u8; 60];
            e.extend_from_slice(&(0x4000u16 | name.len() as u16).to_be_bytes());
            e.extend_from_slice(&extended.to_be_bytes());
            e.extend_from_slice(name.as_bytes());
            e.push(0);
            while !e.len().is_multiple_of(8) {
                e.push(0);
            }
            e
        }
        let mut v3 = b"DIRC".to_vec();
        v3.extend_from_slice(&3u32.to_be_bytes());
        v3.extend_from_slice(&2u32.to_be_bytes());
        v3.extend(v3_entry("skipped.key", 0x4000));
        v3.extend(v3_entry("watched.key", 0));
        let tracked = parse_git_index(&v3).expect("a well-formed v3 index parses");
        assert!(!tracked.contains("skipped.key"), "skip-worktree drops out");
        assert!(
            tracked.contains("watched.key"),
            "an ordinary v3 entry stays"
        );

        // What must yield `None` rather than a wrong answer: not an index, a version-2 layout
        // labelled version 4, whose paths it does not compress, a truncated one.
        assert!(parse_git_index(b"not an index at all").is_none());
        let mut v4 = data.clone();
        v4[4..8].copy_from_slice(&4u32.to_be_bytes());
        assert!(parse_git_index(&v4).is_none(), "not version 4's layout");
        assert!(parse_git_index(&data[..20]).is_none(), "truncated");
    }

    /// A version-4 index writes each path as the length it strips from the previous one and the
    /// rest, unpadded, and the mode tells a gitlink from a file.
    #[test]
    fn the_git_index_parse_reads_version_4_and_the_mode() {
        fn entry(strip: u8, path: &str, suffix: &str, mode: u32) -> Vec<u8> {
            let mut e = vec![0u8; 60];
            e[24..28].copy_from_slice(&mode.to_be_bytes());
            e.extend_from_slice(&(path.len() as u16).to_be_bytes());
            e.push(strip);
            e.extend_from_slice(suffix.as_bytes());
            e.push(0);
            e
        }
        let mut v4 = b"DIRC".to_vec();
        v4.extend_from_slice(&4u32.to_be_bytes());
        v4.extend_from_slice(&3u32.to_be_bytes());
        v4.extend(entry(0, "sub/a.txt", "sub/a.txt", 0o100644));
        v4.extend(entry(5, "sub/b.txt", "b.txt", 0o100644));
        v4.extend(entry(9, "vendor/lib", "vendor/lib", GITLINK_MODE));
        let entries = parse_git_index_entries(&v4, SHA1_LEN)
            .expect("a well-formed v4 index parses")
            .entries;
        let read: Vec<(String, u32)> = entries
            .iter()
            .map(|e| (String::from_utf8_lossy(&e.path).into_owned(), e.mode))
            .collect();
        assert_eq!(
            read,
            vec![
                ("sub/a.txt".to_string(), 0o100644),
                ("sub/b.txt".to_string(), 0o100644),
                ("vendor/lib".to_string(), GITLINK_MODE),
            ]
        );

        // A strip longer than the previous path is not an index git wrote.
        let mut bad = v4[..12].to_vec();
        bad[8..12].copy_from_slice(&1u32.to_be_bytes());
        bad.extend(entry(3, "x", "x", 0o100644));
        assert!(parse_git_index_entries(&bad, SHA1_LEN).is_none());
    }

    /// What a version-4 index spells costs memory in proportion to the index, not to its square.
    /// Each entry may keep the whole previous path and add a byte, so the paths of `n` entries
    /// could hold `n²/2` bytes, and an index of a few MiB the cage writes could hold the
    /// supervisor's memory in GiB. A path longer than [`INDEX_PATH_MAX`], or paths together past
    /// [`INDEX_PATH_BYTES_PER_BYTE`] times the index, reads as an index this does not read in full.
    #[test]
    fn a_version_4_index_holds_paths_in_proportion_to_its_size() {
        fn entry(path: usize, suffix: &[u8]) -> Vec<u8> {
            let mut e = vec![0u8; 60];
            e[24..28].copy_from_slice(&0o100644u32.to_be_bytes());
            e.extend_from_slice(&(path.min(0xfff) as u16).to_be_bytes());
            // Nothing is stripped from the previous path.
            e.push(0);
            e.extend_from_slice(suffix);
            e.push(0);
            e
        }
        let index = |entries: Vec<Vec<u8>>| {
            let mut v4 = b"DIRC".to_vec();
            v4.extend_from_slice(&4u32.to_be_bytes());
            v4.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            entries.into_iter().for_each(|e| v4.extend(e));
            v4
        };
        let growing = |n: usize| index((1..=n).map(|path| entry(path, b"a")).collect());
        assert!(
            parse_git_index_entries(&growing(100), SHA1_LEN).is_some(),
            "the control: paths a few times the index read"
        );
        assert!(
            parse_git_index_entries(&growing(3000), SHA1_LEN).is_none(),
            "paths of n²/2 bytes are not read"
        );
        let long = |len: usize| index(vec![entry(len, &vec![b'p'; len])]);
        assert!(parse_git_index_entries(&long(INDEX_PATH_MAX), SHA1_LEN).is_some());
        assert!(parse_git_index_entries(&long(INDEX_PATH_MAX + 1), SHA1_LEN).is_none());
    }

    /// A version 2 git index listing `paths`.
    fn index_listing(paths: &[&str]) -> Vec<u8> {
        let mut data = b"DIRC".to_vec();
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&(paths.len() as u32).to_be_bytes());
        for path in paths {
            let mut e = vec![0u8; 60];
            e.extend_from_slice(&(path.len() as u16).to_be_bytes());
            e.extend_from_slice(path.as_bytes());
            e.push(0);
            while !e.len().is_multiple_of(8) {
                e.push(0);
            }
            data.extend(e);
        }
        data
    }

    /// A masked directory is named when git tracks a file under it, and not for a file whose path
    /// only begins as the directory's does, or sorts after it.
    #[test]
    fn a_masked_directory_is_named_only_when_git_tracks_a_file_under_it() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let git = root.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        for (tracked, named) in [
            (&["certs.txt", "certs/client.pem", "zz"][..], true),
            (&["certs.txt", "certs0", "zz"], false),
            (&["a"], false),
        ] {
            std::fs::write(git.join("index"), index_listing(tracked)).unwrap();
            let warned = expand(&root, &policy(&["certs/"], &[]), &[], None).warnings;
            assert_eq!(
                warned
                    .iter()
                    .any(|w| w.contains("ls-files -z -- certs | xargs -0 git")),
                named,
                "{tracked:?}: {warned:?}"
            );
        }
    }

    /// The command a masked directory is warned about with is one git takes: run in the project as
    /// it is printed, it flags every file tracked under the directory, whatever its name, and the
    /// warning is gone.
    #[test]
    fn the_command_a_masked_directory_is_warned_with_ends_the_warning() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap().join("p");
        if !git_repo_at(&root, &[]) {
            skip_incapable!("skipping: no git to run the command with");
            return;
        }
        // The second directory is one the first's name matches as a pattern, and is not masked.
        for (dir, name) in [("my *", "client.pem"), ("my certs", "public.pem")] {
            std::fs::create_dir(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join(name), b"SECRET").unwrap();
        }
        std::fs::write(root.join("my */it's a key"), b"SECRET").unwrap();
        let add = crate::testutil::git()
            .args(["add", "-A"])
            .current_dir(&root)
            .status();
        assert!(add.unwrap().success());
        let said = || {
            let warnings = expand(&root, &policy(&["my ?/"], &[]), &[], None).warnings;
            warnings.into_iter().find(|w| w.contains("update-index"))
        };
        let warning = said().expect("tracked files under a masked directory");
        let (_, rest) = warning.split_once("until you run `").expect("a command");
        let (command, _) = rest.split_once("` in this project").expect("its end");
        let mut shell = std::process::Command::new("sh");
        crate::testutil::pin_host_git(&mut shell);
        let ran = shell.args(["-c", command]).current_dir(&root).status();
        assert!(ran.unwrap().success(), "{command}");
        assert_eq!(said(), None, "{command}");
        let flags = crate::testutil::git()
            .args(["ls-files", "-v"])
            .current_dir(&root)
            .output();
        let flags = String::from_utf8(flags.unwrap().stdout).unwrap();
        assert!(
            flags.contains("H my certs/public.pem"),
            "{command}:\n{flags}"
        );
    }

    /// A linked worktree's index is in its own directory under the main repository's `worktrees/`,
    /// and the length of the object names it holds is in the main repository's configuration: a
    /// masked path it lists is warned about as it is in the main checkout, in a repository of
    /// either length and with `git_writable` too, until it has the flag the warning names.
    #[test]
    fn a_mask_over_a_path_a_linked_worktree_tracks_is_warned_about() {
        for format in ["sha1", "sha256"] {
            let tmp = TmpDir::new();
            let base = tmp.path().canonicalize().unwrap();
            let main = base.join("main");
            let object_format = format!("--object-format={format}");
            if !git_repo_at(&main, &[OsStr::new(&object_format)]) {
                skip_incapable!("skipping a worktree's index: no git makes a {format} repository");
                return;
            }
            let feat = base.join("feat");
            let git = |args: &[&OsStr]| {
                crate::testutil::git()
                    .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                    .args(args)
                    .current_dir(&main)
                    .output()
                    .is_ok_and(|o| o.status.success())
            };
            std::fs::write(main.join("prod.key"), b"SECRET").unwrap();
            assert!(git(&git_args!["add", "prod.key"]));
            assert!(git(&git_args!["commit", "-q", "--no-verify", "-m", "key"]));
            let add = git_args!["worktree", "add", "-q", "--detach", feat.as_os_str()];
            assert!(git(&add));
            let cure = git_args!["update-index", "--skip-worktree", "prod.key"];
            for project in [&main, &feat] {
                let warned = |git_writable: Option<bool>| {
                    let policy = FsPolicy {
                        git_writable,
                        ..policy(&["prod.key"], &[])
                    };
                    expand(project, &policy, &[], None)
                        .warnings
                        .iter()
                        .any(|w| w.contains("--skip-worktree prod.key"))
                };
                let at = format!("{format}, {}", project.display());
                assert!(warned(None) && warned(Some(true)), "{at}");
                let there = git_args!["-C", project.as_os_str()];
                assert!(git(&[&there[..], &cure[..]].concat()));
                assert!(!warned(None) && !warned(Some(true)), "{at}, with the flag");
            }
        }
    }

    #[test]
    fn a_git_tracked_mask_warns_with_the_command_that_fixes_it() {
        let tmp = TmpDir::new();
        let root = project(&tmp);
        let git = root.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::write(git.join("index"), index_listing(&["prod.key"])).unwrap();

        let warned = expand(&root, &policy(&["prod.key"], &[]), &[], None).warnings;
        assert!(
            warned
                .iter()
                .any(|w| w.contains("update-index --skip-worktree prod.key")),
            "the warning has to carry the cure, not just the problem: {warned:?}"
        );
        // The history is said first, and whole in what a launch prints whatever the path's length.
        let long = format!("{}/{}", "d".repeat(200), "k".repeat(200));
        std::fs::create_dir_all(root.join(&long).parent().unwrap()).unwrap();
        std::fs::write(root.join(&long), b"SECRET").unwrap();
        std::fs::write(git.join("index"), index_listing(&[long.as_str()])).unwrap();
        for denied in ["d*/", long.as_str()] {
            let said = expand(&root, &policy(&[denied], &[]), &[], None).warnings;
            assert!(
                said.iter().any(|w| crate::sandbox::sanitize(w)
                    .contains("not what is committed of it, which `git show` reads")),
                "{denied}: {said:?}"
            );
        }
        std::fs::write(git.join("index"), index_listing(&["prod.key"])).unwrap();
        // An untracked mask in the same repository says nothing.
        let quiet = expand(&root, &policy(&["secrets/"], &[]), &[], None).warnings;
        assert!(
            !quiet.iter().any(|w| w.contains("update-index")),
            "{quiet:?}"
        );
    }
}

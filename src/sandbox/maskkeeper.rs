//! Putting a mask back when the host takes it off.
//!
//! An `[fs]` mask is a mount on a path of the project ([`super::fsmask`]), and the kernel removes a
//! mount from the directory entry it covers when a process outside the cage renames a file over
//! that entry or unlinks it: a mount in one namespace never keeps another from changing its files.
//! Many programs write a file by renaming a new one over it, `git config` among them. The entry the
//! cage then finds is the new file, with nothing on it: a denied file it reads, a read-only one it
//! writes, for the rest of the session.
//!
//! The socket a broker serves at the address of the host's own ([`super::broker`]) is such a mount
//! too, where the cage is shown the directory it is in. A service that starts again makes its socket
//! again, and the cage would find that one, with no broker in front of it.
//!
//! The keeper is a process of sbx's own beside the cage. It joins the cage's mount namespace,
//! through the user namespace that owns it, waits for a mount to go or for a name to appear in a
//! directory above a mask, and lays the mask again on what the path names now.
//!
//! ## What it does not close
//!
//! The mask is off between the host's change and the keeper's answer to it. The keeper is woken by
//! the change and answers in a fraction of a millisecond, which a program that happens to open the
//! file does not meet and one that opens it over and over does. A change made as the session starts,
//! before the keeper has reached the cage, is answered when it has, but for a broker's socket: it is
//! laid again from the mount that was on the path, so one that went before the keeper looked is not
//! put back, which the end of the session says. What a program opened while the mask was off it
//! keeps, since a mount covers a path and not a descriptor. So this narrows what a replaced file
//! gives away and does not make `[fs]` a boundary, and each file put back under its mask is told at
//! the end of the session ([`MaskKeeper::findings`]).
//!
//! Where a disk finds a file under its name in another case too, the cage writes a read-only one
//! around its mask ([`super::spelling`]). No keeper answers that: the launch says so, and the end of
//! the session names each of those that no longer holds what it held at launch.
//!
//! A task's cage has no keeper: it runs a command the configuration declares, over a project it
//! mounts read-only, and ends with it.
//!
//! ## The two processes
//!
//! `setns` into a user namespace takes a process with one thread, which a supervisor is not, so the
//! keeper is the running build started again as `__mask-keeper`. The supervisor starts it before
//! the cage ([`MaskKeeper::start`]) and hands it the cage to follow once there is one
//! ([`MaskKeeper::follow`]). It ends when its standard input closes, so it never outlives the
//! supervisor, however that ends.
//!
//! It holds every capability in the cage's user namespace and none on the host. Nothing in the cage
//! reaches it: it stays in the host's pid namespace, which the cage does not see, and reads from
//! the cage only what its paths name now.
//!
//! It asks for `open_tree`, `move_mount` and `mount_setattr`, which came with Linux 5.12. On an
//! older kernel, or where the cage's namespaces are not this user's to join (a setuid bubblewrap),
//! the masks are laid at launch as ever and none is put back, which the end of the session says.
//! Where the kernel has no watch left to give, the keeper looks at the masks at an interval
//! ([`LOOK_UNWATCHED`]) in place of being woken, which the end of the session says too.

use super::spec::SandboxSpec;
use super::spelling::{Spelled, Spellings};
use crate::config::PROJECT_CONFIG;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The hidden verb the keeper runs as.
const VERB: &str = "__mask-keeper";

/// What a mount the keeper looks after does to the path it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Keeps {
    /// Holds a directory in place, writable, so that the cage cannot rename it. The keeper lays one
    /// again wherever it is told of one, so it is told only of those the cage was launched with
    /// ([`SandboxSpec::with_kept_masks`]).
    Held,
    /// Refuses writes.
    ReadOnly,
    /// Covers the path with a decoy.
    Denied,
    /// Covers a socket of the host's with the one a broker serves in front of it.
    Fenced,
}

impl Keeps {
    /// The byte that spells it in the order the keeper is given.
    fn tag(self) -> u8 {
        match self {
            Keeps::Held => b'h',
            Keeps::ReadOnly => b'r',
            Keeps::Denied => b'd',
            Keeps::Fenced => b'f',
        }
    }

    fn of_tag(tag: u8) -> Option<Self> {
        [Keeps::Held, Keeps::ReadOnly, Keeps::Denied, Keeps::Fenced]
            .into_iter()
            .find(|keeps| keeps.tag() == tag)
    }
}

/// One mount the keeper looks after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeptMask {
    /// The path it is on, canonical, the same in the cage as on the host.
    pub(crate) path: PathBuf,
    pub(crate) keeps: Keeps,
}

/// The largest file that is kept to say what a session added to it ([`Added`]).
const COMPARED_MAX: u64 = 256 * 1024;

/// How many of the keys set in a file a finding names.
const KEYS_SHOWN: usize = 6;

/// How much of one key and its section a finding shows, in characters.
const KEY_SHOWN: usize = 120;

/// The supervisor's end of a keeper.
pub(crate) struct MaskKeeper {
    masks: Vec<KeptMask>,
    project: PathBuf,
    /// What each read-only file held at launch, by its place in `masks`, for the ones small enough
    /// to compare ([`COMPARED_MAX`]).
    before: BTreeMap<usize, Vec<u8>>,
    /// The read-only paths the cage writes around their mask, or may, by their place in `masks`:
    /// this disk finds them under another spelling too, or could not be asked whether it does
    /// ([`super::spelling`]).
    respelled: BTreeMap<usize, Spelled>,
    running: Result<Running, String>,
}

/// A keeper that was started.
struct Running {
    child: Child,
    /// What the keeper is told the cage through, and ends with.
    order: Option<ChildStdin>,
    /// When it was handed the cage to follow.
    followed: Option<Instant>,
    told: Option<JoinHandle<Told>>,
}

/// What a keeper said.
#[derive(Debug, Default, PartialEq, Eq)]
struct Told {
    /// Why it stopped, or never kept anything. A cage that ended before the keeper reached it is
    /// no reason: nothing was left to keep.
    stopped: Option<String>,
    /// Whether it found the cage and joined it.
    joined: bool,
    /// Why it could not be woken by a name that appears, and looked at an interval in its place.
    unwatched: Option<String>,
    /// How many times it laid each mask again, by the mask's place in the order.
    back: BTreeMap<usize, u64>,
    /// Why it could not lay a mask again, the last time it could not.
    left: BTreeMap<usize, String>,
}

impl Told {
    /// Take one line of the keeper's in. One it does not know is left aside.
    fn hear(&mut self, line: &str) {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let place = |text: &str| text.parse::<usize>().ok();
        match word {
            "stopped" => self.stopped = Some(rest.to_string()),
            "joined" => self.joined = true,
            "unwatched" => self.unwatched = Some(rest.to_string()),
            "there" => {
                place(rest).and_then(|at| self.left.remove(&at));
            }
            "back" => {
                if let Some(at) = place(rest) {
                    *self.back.entry(at).or_default() += 1;
                    self.left.remove(&at);
                }
            }
            "left" => {
                if let Some((at, why)) = rest.split_once(' ')
                    && let Some(at) = place(at)
                {
                    self.left.insert(at, why.to_string());
                }
            }
            _ => {}
        }
    }
}

impl MaskKeeper {
    /// Start a keeper for the masks of `spec`'s cage, before that cage runs. `None` when it has
    /// none, which leaves nothing to keep.
    ///
    /// A keeper that cannot be started does not stop the launch: the masks are laid all the same,
    /// and what is lost is told at the end ([`MaskKeeper::findings`]).
    pub(crate) fn start(spec: &SandboxSpec) -> Option<Self> {
        let masks = spec.kept_masks.clone();
        if masks.iter().all(|mask| mask.keeps == Keeps::Held) {
            return None;
        }
        let before = masks
            .iter()
            .enumerate()
            .filter(|(_, mask)| mask.keeps == Keeps::ReadOnly)
            .filter_map(|(at, mask)| Some((at, small_file(&mask.path)?)))
            .collect();
        let respelled = respelled(&masks, Spellings::of);
        Some(MaskKeeper {
            masks,
            project: spec.workdir.clone(),
            before,
            respelled,
            running: Running::start().map_err(|e| e.to_string()),
        })
    }

    /// Have the keeper look after the cage started as the process `launched`, whose descendants
    /// the cage's processes are.
    pub(crate) fn follow(&mut self, launched: u32) {
        let order = order(launched, &self.project, &self.masks);
        if let Ok(running) = &mut self.running
            && let Some(to) = &mut running.order
        {
            // A keeper that has ended said why on its own output, which is read at the end.
            let _ = to.write_all(&order).and_then(|()| to.flush());
            running.followed = Some(Instant::now());
        }
    }

    /// End the keeper, once the cage has exited, and say what became of the masks: one message for
    /// each file the host replaced that the session may have written or read, escaped for the
    /// terminal.
    pub(crate) fn findings(self) -> Vec<String> {
        let told = match self.running {
            Ok(running) => running.end(),
            Err(why) => Told {
                stopped: Some(why),
                ..Told::default()
            },
        };
        // Ahead of the approvals, which read these files too.
        for &at in self.respelled.keys() {
            super::spelling::asked_again(&self.masks[at].path);
        }
        // Asked only of a session with something to say: it reads and hashes each file.
        let approved = match crate::trust::default_store_dir() {
            Some(store) if !told.back.is_empty() || !self.respelled.is_empty() => {
                crate::trust::approved_files(&store, &self.project.join(PROJECT_CONFIG))
            }
            _ => Vec::new(),
        };
        findings(&self.masks, &self.before, &self.respelled, &approved, &told)
    }
}

/// The read-only `masks` that are gone round by writing the path in another case, by their place,
/// and those of which it could not be told. `ask` is [`Spellings::of`].
fn respelled(
    masks: &[KeptMask],
    ask: impl Fn(Vec<PathBuf>) -> Spellings,
) -> BTreeMap<usize, Spelled> {
    let spellings = ask(masks.iter().map(|mask| mask.path.clone()).collect());
    let held = || {
        let held = masks.iter().filter(|mask| mask.keeps == Keeps::Held);
        held.map(|mask| mask.path.as_path())
    };
    masks
        .iter()
        .enumerate()
        .filter(|(_, mask)| mask.keeps == Keeps::ReadOnly)
        .map(|(at, mask)| (at, spellings.around(&mask.path, held())))
        .filter(|(_, told)| *told != Spelled::Once)
        .collect()
}

impl Running {
    fn start() -> io::Result<Self> {
        use std::os::unix::process::CommandExt as _;
        let mut child = Command::new(super::selfcage::RUNNING)
            .arg(VERB)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // It says what it has to say on its output: the terminal is the session's.
            .stderr(Stdio::null())
            // Out of the terminal's foreground group, so an interrupt meant for the cage's command,
            // which may well survive it, does not end the keeper.
            .process_group(0)
            .spawn()?;
        let order = child.stdin.take();
        let output = child.stdout.take();
        let mut running = Running {
            child,
            order,
            followed: None,
            told: None,
        };
        // Started by the builder, whose failure to start a thread is an error here and a panic from
        // `std::thread::spawn`. A keeper nothing reads from is put down on the way out.
        if let Some(output) = output {
            running.told = Some(
                std::thread::Builder::new()
                    .name("sbx-mask-keeper".to_string())
                    .spawn(move || listen(output))?,
            );
        }
        Ok(running)
    }

    /// End the keeper and return what it said. Killed rather than waited for once its input is
    /// closed: the cage is gone, so there is nothing left to keep, and what it wrote before that is
    /// in the pipe all the same.
    fn end(mut self) -> Told {
        // Its input is still open, so one that has ended did so on its own, while the cage ran.
        let early = matches!(self.child.try_wait(), Ok(Some(_)));
        self.put_down();
        let mut told = self
            .told
            .take()
            .and_then(|told| told.join().ok())
            .unwrap_or_default();
        if early && told.stopped.is_none() {
            told.stopped = Some("the process that does it ended before the cage".to_string());
        }
        // A cage that ran for less than this may have ended before the keeper got to it.
        let looked = self.followed.map(|since| since.elapsed());
        if !told.joined && told.stopped.is_none() && looked > Some(LOOK_CLOSELY) {
            told.stopped = Some(NOT_FOUND.to_string());
        }
        told
    }

    fn put_down(&mut self) {
        self.order = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.put_down();
    }
}

/// Read what a keeper says until it ends.
fn listen(output: impl io::Read) -> Told {
    let mut told = Told::default();
    for line in io::BufReader::new(output).lines() {
        match line {
            Ok(line) => told.hear(&line),
            Err(_) => break,
        }
    }
    told
}

/// What the end of a session says of `masks`, given what each read-only file held at launch, which
/// of them the cage writes around their mask or may, the files that hold what the project's trust
/// approves, and what the keeper said.
fn findings(
    masks: &[KeptMask],
    before: &BTreeMap<usize, Vec<u8>>,
    respelled: &BTreeMap<usize, Spelled>,
    approved: &[PathBuf],
    told: &Told,
) -> Vec<String> {
    let mut out = Vec::new();
    for (at, mask) in masks.iter().enumerate() {
        let (could, check) = match mask.keeps {
            // Nothing is read or written through one, and each mask below it is told on its own.
            Keeps::Held => continue,
            Keeps::ReadOnly => ("written", "Check it before a program of yours reads it"),
            Keeps::Denied => ("read", "Change what it holds if the cage must not know it"),
            Keeps::Fenced => {
                out.extend(fence_finding(&mask.path, told, at));
                continue;
            }
        };
        let path = crate::diag::visible_path(&mask.path);
        // A rule saved from the host during the session replaces the project's config and approves
        // what it wrote. An approval is of a file's bytes, so nothing slipped in between.
        let saved = mask.keeps == Keeps::ReadOnly && approved.contains(&mask.path);
        // What it holds that it did not at launch, or `None` when it holds the same, whoever wrote
        // it.
        let added = || {
            let Some(held) = before.get(&at) else {
                return Some(Added::default());
            };
            match small_file(&mask.path) {
                Some(now) if now == *held => None,
                Some(now) => Some(Added::between(held, &now)),
                None => Some(Added::default()),
            }
        };
        // The cage writes it with its mask in place, and replaces it around the mask, which takes
        // the mask off with no hand of the host's in it: what it holds is all there is to go by.
        if let Some(told) = respelled.get(&at) {
            let Some(added) = added().filter(|_| !saved) else {
                continue;
            };
            let became = if before.contains_key(&at) {
                "changed during the session"
            } else {
                "may have changed during the session, which sbx could not compare"
            };
            let found = match told {
                Spelled::Unsure => "sbx could not tell whether this disk finds",
                _ => "this disk finds",
            };
            out.push(format!(
                "`{path}` {became}: {found} it under its name in another case too, where no mask \
                 of sbx's is, so a program in the cage could have written it{}. {check}",
                added.told()
            ));
            continue;
        }
        if let Some(why) = told.left.get(&at) {
            out.push(format!(
                "`{path}` was replaced on the host during the session, which takes the cage's mask \
                 off it, and sbx could not put the mask back ({why}): from then on the cage could \
                 have {could} it. {check}"
            ));
            continue;
        }
        let Some(times) = told.back.get(&at) else {
            continue;
        };
        let Some(added) = added().filter(|_| !saved) else {
            continue;
        };
        let times = match times {
            1 => String::new(),
            n => format!(" {n} times"),
        };
        let lines = added.told();
        out.push(format!(
            "`{path}` was replaced on the host{times} during the session, which takes the cage's \
             mask off it until sbx puts it back, a moment later: a program in the cage could have \
             {could} it in between{lines}. {check}"
        ));
    }
    // What was looked after, and what the cage found once it was not.
    let fenced = |mask: &KeptMask| mask.keeps == Keeps::Fenced;
    let (of, open) = match (masks.iter().any(fenced), masks.iter().all(fenced)) {
        (false, _) => ("the masks of `[fs]`", "a protected file"),
        (true, true) => ("the sockets of its brokers", "a socket"),
        (true, false) => (
            "the masks of `[fs]` and the sockets of its brokers",
            "a protected file or a socket",
        ),
    };
    if let Some(why) = &told.stopped {
        out.push(format!(
            "sbx could not look after {of} during the session ({}): {open} that was replaced on \
             the host was open to the cage from then on",
            crate::diag::visible(why)
        ));
    }
    if let Some(why) = &told.unwatched {
        out.push(format!(
            "sbx could not be told of the files that change around {of} during the session ({}), \
             and looked at them every {} ms in its place: {open} that was removed on the host and \
             made again was open to the cage for up to that long",
            crate::diag::visible(why),
            LOOK_UNWATCHED.as_millis()
        ));
    }
    out
}

/// What the end of a session says of the socket at `path`, the mask `at` in the order, which a
/// broker of sbx's covers. `None` when it was covered throughout.
fn fence_finding(path: &Path, told: &Told, at: usize) -> Option<String> {
    let path = crate::diag::visible_path(path);
    let out_of_view = "Keep the socket out of the project and of your binds, where the cage is not \
                       shown the host's";
    if let Some(why) = told.left.get(&at) {
        return Some(format!(
            "`{path}` was replaced on the host during the session, which takes the broker's socket \
             off it, and sbx could not put that back ({why}): from then on the cage could have \
             reached your own socket there, with no broker in front of it. {out_of_view}"
        ));
    }
    let times = match told.back.get(&at)? {
        1 => String::new(),
        n => format!(" {n} times"),
    };
    Some(format!(
        "`{path}` was replaced on the host{times} during the session, which takes the broker's \
         socket off it until sbx puts it back, a moment later: a program in the cage could have \
         reached your own socket in between, with no broker in front of it. {out_of_view}"
    ))
}

/// The regular file at `path`, whole, or `None` when it is not one, cannot be read, or is larger
/// than [`COMPARED_MAX`]. Opened without waiting and without following a link: the cage writes the
/// directories around it.
fn small_file(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut held = Vec::new();
    file.take(COMPARED_MAX + 1).read_to_end(&mut held).ok()?;
    (held.len() as u64 <= COMPARED_MAX).then_some(held)
}

/// What a file holds that it did not at launch.
#[derive(Debug, Default, PartialEq, Eq)]
struct Added {
    /// How many lines.
    lines: usize,
    /// The keys those lines set, each once, under its `[section]`, escaped and cut for a message.
    /// A value is never among them: a session's messages go to a terminal and to a log, and a file
    /// that is protected may hold a credential.
    keys: Vec<String>,
}

impl Added {
    /// What `now` holds that `before` does not, each line taken with the `[section]` it is in, the
    /// way a configuration file is read: one moved within its section is not new, and the same line
    /// under another section is.
    fn between(before: &[u8], now: &[u8]) -> Self {
        let had: BTreeSet<_> = placed(before).into_iter().collect();
        let mut added = Added::default();
        let mut seen = BTreeSet::new();
        for (section, line) in placed(now) {
            if had.contains(&(section, line)) {
                continue;
            }
            added.lines += 1;
            let Some(key) = key_set(line) else {
                continue;
            };
            let whole = [section_name(section), key].join(&b' ');
            let text: String = String::from_utf8_lossy(whole.trim_ascii())
                .chars()
                .take(KEY_SHOWN)
                .collect();
            let key = crate::diag::visible(&text);
            if seen.insert(key.clone()) {
                added.keys.push(key);
            }
        }
        added
    }

    /// It as the end of a finding's sentence, empty when nothing was added.
    fn told(&self) -> String {
        let lines = match self.lines {
            0 => return String::new(),
            1 => "a line".to_string(),
            n => format!("{n} lines"),
        };
        let shown: Vec<String> = self
            .keys
            .iter()
            .take(KEYS_SHOWN)
            .map(|key| format!("`{key}`"))
            .collect();
        let more = match self.keys.len().saturating_sub(KEYS_SHOWN) {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        let keys = match shown.as_slice() {
            [] => String::new(),
            shown => format!(", setting {}{more}", shown.join(", ")),
        };
        format!(". It has {lines} it did not have at launch{keys}")
    }
}

/// Each line of a configuration file that is not blank, as the header of the section it is in and
/// what it holds under it: nothing for a header alone, and what follows the header for one that
/// goes on, as git reads `[core] pager = less`.
fn placed(text: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut section: &[u8] = b"";
    text.split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = line.trim_ascii();
            if line.starts_with(b"[") {
                let (header, rest) = line.split_at(header_end(line));
                section = header;
                return Some((section, rest.trim_ascii()));
            }
            (!line.is_empty()).then_some((section, line))
        })
        .collect()
}

/// Where the section header that `line` starts with ends: past its last `]`, a quoted one being
/// part of a name, or the whole line when none closes it.
fn header_end(line: &[u8]) -> usize {
    let (mut quoted, mut escaped, mut end) = (false, false, None);
    for (at, &b) in line.iter().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b']' if !quoted => end = Some(at + 1),
            // `[[name]]` closes with two.
            _ if end.is_some() => break,
            _ => {}
        }
    }
    end.unwrap_or(line.len())
}

/// A section header as a finding shows it. git names a section after a URL (`[url "https://…"]`),
/// which may carry a credential: that one is cut to its first word.
fn section_name(section: &[u8]) -> &[u8] {
    if section.windows(3).any(|three| three == b"://") {
        let end = section.iter().position(|b| b.is_ascii_whitespace());
        return &section[..end.unwrap_or(1)];
    }
    section
}

/// The key `line` gives a value, or `None` when it does not read as `key = value`. A line of
/// base64 may end in `=`, and is no key.
fn key_set(line: &[u8]) -> Option<&[u8]> {
    let at = line.iter().position(|&b| b == b'=')?;
    let (key, value) = (line[..at].trim_ascii(), line[at + 1..].trim_ascii());
    let named = |b: &u8| b.is_ascii_alphanumeric() || b"_-.".contains(b);
    let sets = !key.is_empty() && key.iter().all(named) && value.iter().any(|&b| b != b'=');
    sets.then_some(key)
}

/// The order a keeper is given: the process to follow, the project its cage binds, and each mask,
/// as fields ended by a NUL, an empty one last. A path holds no NUL, and none here is empty.
fn order(launched: u32, project: &Path, masks: &[KeptMask]) -> Vec<u8> {
    let mut out = launched.to_string().into_bytes();
    out.push(0);
    out.extend(project.as_os_str().as_bytes());
    out.push(0);
    for mask in masks {
        out.push(mask.keeps.tag());
        out.extend(mask.path.as_os_str().as_bytes());
        out.push(0);
    }
    out.push(0);
    out
}

/// What [`order`] wrote, read back.
#[derive(Debug, PartialEq, Eq)]
struct Order {
    launched: u32,
    project: PathBuf,
    masks: Vec<KeptMask>,
}

impl Order {
    fn read(text: &[u8]) -> Option<Self> {
        let path = |bytes: &[u8]| PathBuf::from(OsString::from_vec(bytes.to_vec()));
        let mut fields = text.split(|&b| b == 0);
        let launched = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
        let project = path(fields.next()?);
        let masks = fields
            .take_while(|field| !field.is_empty())
            .map(|field| {
                let (&tag, rest) = field.split_first()?;
                Some(KeptMask {
                    path: path(rest),
                    keeps: Keeps::of_tag(tag)?,
                })
            })
            .collect::<Option<_>>()?;
        Some(Order {
            launched,
            project,
            masks,
        })
    }
}

/// The `__mask-keeper` subcommand body: read the order on standard input, wait for the cage, and
/// look after its masks until that input closes. Never returns.
pub(crate) fn run_keeper() -> ! {
    match keep() {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            let _ = say(&format!("stopped {}", reason(&e)));
            std::process::exit(1)
        }
    }
}

/// `e` as the end of the session gives it, on one line.
fn reason(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::ENOSYS) => "it takes Linux 5.12 or later".to_string(),
        Some(libc::ELOOP) => "a symbolic link leads to it now".to_string(),
        _ => e.to_string().replace('\n', " "),
    }
}

/// One line to the supervisor. An error is the supervisor's end closed, which ends the keeper.
fn say(line: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()
}

/// The keeper's work, from the order to the end of its input. An error is why it stops keeping.
fn keep() -> io::Result<()> {
    super::netns::single_threaded()?;
    let input = io::stdin();
    let Some(order) = read_order(&mut input.lock())? else {
        return Ok(());
    };
    let Some((mounts, changes)) = wait_for_cage(&order, &input)? else {
        return Ok(());
    };
    super::netns::join_owned(&mounts, libc::CLONE_NEWNS)?;
    let mut kept = Kept::new(order.masks, mounts, order.project)?;
    say("joined")?;
    loop {
        // The watches first, so that a name appearing while the paths are looked at wakes the wait
        // that follows.
        if let Some(why) = kept.watch() {
            say(&format!("unwatched {why}"))?;
        }
        kept.put_back()?;
        if !kept.wait(&input, &changes)? {
            return Ok(());
        }
    }
}

/// The order the supervisor writes, or `None` when it closed its end without giving one: the cage
/// never started.
fn read_order(input: &mut impl io::BufRead) -> io::Result<Option<Order>> {
    let mut text = Vec::new();
    loop {
        let had = text.len();
        if input.read_until(0, &mut text)? == 0 {
            return Ok(None);
        }
        // The empty field that ends the order.
        if text.len() == had + 1 {
            return Order::read(&text)
                .map(Some)
                .ok_or_else(|| io::Error::other("the order it was given is malformed"));
        }
    }
}

/// How often the keeper looks for the cage's command, and how often once [`LOOK_CLOSELY`] has
/// passed. A look reads the parent of every process on the host.
const LOOK_EVERY: [Duration; 2] = [Duration::from_millis(2), Duration::from_millis(50)];

/// How long the keeper looks for the cage's command at the first pace: far longer than bubblewrap
/// takes to lay a cage's mounts.
const LOOK_CLOSELY: Duration = Duration::from_secs(2);

/// How long it looks at all. The cage is started by then, so its processes are not this user's to
/// see (a setuid bubblewrap).
const LOOK_FOR: Duration = Duration::from_secs(30);

/// Why nothing was kept when the keeper never found the cage.
const NOT_FOUND: &str = "the cage's processes could not be found";

/// How often the keeper looks at the masks when it cannot be woken by a name that appears: a look
/// is a few microseconds for each mask.
const LOOK_UNWATCHED: Duration = Duration::from_millis(200);

/// The mount namespace of the cage and the file that tells when it changes, once the cage runs its
/// command: its mounts are all laid by then. `None` when the supervisor closed its end first.
fn wait_for_cage(order: &Order, input: &impl AsRawFd) -> io::Result<Option<(File, File)>> {
    let since = Instant::now();
    loop {
        if let Some(found) = super::attach::cage_mounts(order.launched, &order.project)? {
            return Ok(Some(found));
        }
        let looked = since.elapsed();
        if looked > LOOK_FOR {
            return Err(io::Error::other(NOT_FOUND));
        }
        if closed(input, LOOK_EVERY[usize::from(looked > LOOK_CLOSELY)])? {
            return Ok(None);
        }
    }
}

/// Whether `input` is closed at the other end, waiting `within` for it.
fn closed(input: &impl AsRawFd, within: Duration) -> io::Result<bool> {
    let mut one = [watched(input, 0)];
    poll(&mut one, within.as_millis() as libc::c_int)?;
    Ok(one[0].revents != 0)
}

/// `file` as [`poll`] is asked about it: for `events`, and always for the other end being closed.
fn watched(file: &impl AsRawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd: file.as_raw_fd(),
        events,
        revents: 0,
    }
}

/// `poll`, an interrupted wait being one that saw nothing.
fn poll(files: &mut [libc::pollfd], timeout: libc::c_int) -> io::Result<()> {
    // SAFETY: `files` is a live array of the length passed.
    let ready = unsafe { libc::poll(files.as_mut_ptr(), files.len() as libc::nfds_t, timeout) };
    if ready < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
        files.iter_mut().for_each(|file| file.revents = 0);
    }
    Ok(())
}

/// How many spare decoys of a kind the keeper holds, and spare mounts of each socket a broker
/// serves. One is spent each time a path is covered again, and making more takes longer than laying
/// one.
const SPARES: usize = 4;

/// The masks of a cage, from inside its mount namespace.
struct Kept {
    masks: Vec<KeptMask>,
    /// The cage's mount namespace, and the project in it.
    mounts: File,
    project: PathBuf,
    decoys: Decoys,
    /// The spare mounts of each socket a broker serves, by its place in `masks`. They are cloned
    /// from the one that is on the path, at the first look and at each after it: the socket itself
    /// is nowhere else in the cage's namespace.
    fences: BTreeMap<usize, Vec<OwnedFd>>,
    /// Why each mask that could not be put back could not, so that it is said once.
    left: BTreeMap<usize, String>,
    inotify: Option<OwnedFd>,
    /// Why a name that appears above a mask may not wake the wait, once it could not.
    unwatched: Option<String>,
    /// The directories above the masks, and the names in them that lead to one.
    above: BTreeSet<PathBuf>,
    names: BTreeSet<OsString>,
}

/// The decoys a denied path is covered with, as mounts that are nowhere yet.
#[derive(Default)]
struct Decoys {
    files: Vec<OwnedFd>,
    dirs: Vec<OwnedFd>,
    /// Why no more could be made, the last time none could.
    short: Option<String>,
}

impl Decoys {
    /// Make the spares anew, of both kinds whatever the policy closes: a denied file may come back
    /// as a directory.
    ///
    /// The kernel clones a mount of the namespace the caller is in and of no other, and one the
    /// keeper added to the cage's own would be the cage's to see. So the decoys are made in a copy of
    /// that namespace, `cage`, where a file system of the keeper's is mounted on the project; the
    /// copy goes when the keeper leaves it. An error is the cage's namespace not entered again.
    fn restock(&mut self, cage: &File, project: &Path) -> io::Result<()> {
        if self.files.len().min(self.dirs.len()) >= SPARES {
            return Ok(());
        }
        // SAFETY: the call changes only this process's own mount namespace.
        self.short = if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            Some(reason(&io::Error::last_os_error()))
        } else {
            let made = self.make(project);
            // SAFETY: a live namespace descriptor of the kind named.
            if unsafe { libc::setns(cage.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
                return Err(io::Error::last_os_error());
            }
            made.err().map(|e| reason(&e))
        };
        Ok(())
    }

    /// Mount a file system on `project`, in a namespace of the keeper's own, and clone both kinds
    /// from an empty file nobody can open and an empty directory in it, as the launch stages them
    /// ([`super::fsmask::stage_decoys`]).
    fn make(&mut self, project: &Path) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Nothing mounted here may reach the cage.
        mount(None, Path::new("/"), libc::MS_REC | libc::MS_PRIVATE)?;
        mount(Some(c"tmpfs"), project, libc::MS_NOSUID | libc::MS_NODEV)?;
        let (file, dir) = (project.join("file"), project.join("dir"));
        std::fs::create_dir(&dir)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o000)
            .open(&file)?;
        for (path, spares) in [(file, &mut self.files), (dir, &mut self.dirs)] {
            let made = named(&path)?.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
            while spares.len() < SPARES {
                let spare = clone_of(&made.at)?;
                set_read_only(&spare, true)?;
                spares.push(spare);
            }
        }
        Ok(())
    }

    /// A decoy to cover a file or a directory with.
    fn take(&mut self, is_dir: bool) -> io::Result<OwnedFd> {
        let spares = if is_dir {
            &mut self.dirs
        } else {
            &mut self.files
        };
        spares.pop().ok_or_else(|| {
            let why = self
                .short
                .as_deref()
                .unwrap_or("the last one was just used");
            io::Error::other(format!("nothing was left to cover it with: {why}"))
        })
    }
}

/// `mount` of a file system of the kind `of`, or of the flags alone when it names none, on `at`.
fn mount(of: Option<&CStr>, at: &Path, flags: libc::c_ulong) -> io::Result<()> {
    let at = CString::new(at.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let of = of.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: each pointer is null or to a NUL-terminated string that outlives the call.
    let rc = unsafe { libc::mount(of, at.as_ptr(), of, flags, std::ptr::null()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a path names now.
struct Named {
    at: OwnedFd,
    is_dir: bool,
    is_link: bool,
    /// Whether a mount is on it.
    mounted: bool,
}

impl Kept {
    /// `mounts` is the cage's mount namespace, which this process is in, and `project` the
    /// project's directory there.
    fn new(masks: Vec<KeptMask>, mounts: File, project: PathBuf) -> io::Result<Self> {
        let mut above = BTreeSet::new();
        let mut names = BTreeSet::new();
        for mask in &masks {
            for path in mask.path.ancestors() {
                if let (Some(dir), Some(name)) = (path.parent(), path.file_name()) {
                    above.insert(dir.to_path_buf());
                    names.insert(name.to_os_string());
                }
            }
        }
        let mut kept = Kept {
            masks,
            mounts,
            project,
            decoys: Decoys::default(),
            fences: BTreeMap::new(),
            left: BTreeMap::new(),
            inotify: None,
            unwatched: None,
            above,
            names,
        };
        // Only whether the kernel answers is asked here. What is on a path already says nothing of
        // what the launch laid there: the host may have replaced it before the keeper arrived.
        for mask in &kept.masks {
            match named(&mask.path) {
                Ok(_) => {}
                // Put there since the launch, which the first look tells.
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {}
                Err(e) => return Err(e),
            }
        }
        kept.restock()?;
        Ok(kept)
    }

    /// Make the spare decoys anew, for a policy that closes a path.
    fn restock(&mut self) -> io::Result<()> {
        if self.masks.iter().all(|mask| mask.keeps != Keeps::Denied) {
            return Ok(());
        }
        self.decoys.restock(&self.mounts, &self.project)
    }

    /// Lay again every mask that is off. In their order, shallow to deep, since one laid on a
    /// directory covers what was below it.
    fn put_back(&mut self) -> io::Result<()> {
        for at in 0..self.masks.len() {
            let mask = &self.masks[at];
            let outcome = match named(&mask.path) {
                // Nothing there to protect. What appears there wakes the wait.
                Ok(None) => continue,
                Ok(Some(there)) if there.mounted => {
                    if mask.keeps == Keeps::Fenced {
                        // One that cannot be made is missed when it is needed, and told then.
                        let _ = restock_fence(self.fences.entry(at).or_default(), &there);
                    }
                    // It could not be looked at for a while, and was never off.
                    if self.left.remove(&at).is_some() {
                        say(&format!("there {at}"))?;
                    }
                    continue;
                }
                Ok(Some(there)) => {
                    let fences = self.fences.entry(at).or_default();
                    lay(mask.keeps, &there, &mut self.decoys, fences)
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(()) => {
                    self.left.remove(&at);
                    say(&format!("back {at}"))?;
                }
                // Replaced again while it was being masked, which wakes the wait.
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => {
                    let why = reason(&e);
                    if self.left.get(&at) != Some(&why) {
                        say(&format!("left {at} {why}"))?;
                        self.left.insert(at, why);
                    }
                }
            }
        }
        self.restock()
    }

    /// Watch each directory above a mask for a name that appears in it. The answer is why that
    /// cannot be done, the first time it cannot.
    ///
    /// Asked again before every look, since a directory that was replaced is another one: the kernel
    /// answers a directory already watched with the watch it has. A limit the user's other programs
    /// had reached may have room by then too.
    fn watch(&mut self) -> Option<String> {
        let why = self.watch_all().err().map(|e| match e.raw_os_error() {
            Some(libc::EMFILE | libc::ENOSPC) => {
                "the inotify watches this system allows are all in use".to_string()
            }
            _ => reason(&e),
        });
        let known = std::mem::replace(&mut self.unwatched, why.clone());
        why.filter(|_| known.is_none())
    }

    /// Watch every directory above a mask that is there. An error is the first one that could not
    /// be, the others being watched all the same.
    fn watch_all(&mut self) -> io::Result<()> {
        const APPEARS: u32 = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_ONLYDIR;
        let inotify = match &self.inotify {
            Some(inotify) => inotify,
            None => {
                // SAFETY: `inotify_init1` takes flags and returns a new descriptor or -1.
                let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
                self.inotify.insert(owned(fd.into())?)
            }
        };
        let mut watched = Ok(());
        for dir in &self.above {
            let dir = CString::new(dir.as_os_str().as_bytes()).map_err(io::Error::other)?;
            // SAFETY: `dir` is NUL-terminated and `inotify` a live descriptor.
            let rc = unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), dir.as_ptr(), APPEARS) };
            if rc >= 0 {
                continue;
            }
            let e = io::Error::last_os_error();
            // One that is not there cannot be watched, and the one above it is.
            if !matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) {
                watched = watched.and(Err(e));
            }
        }
        watched
    }

    /// Wait until a mask may be off: a mount of the cage's changed, or a name that leads to a mask
    /// appeared, or [`LOOK_UNWATCHED`] has passed when such a name may not be told. `false` when the
    /// supervisor closed its end.
    fn wait(&self, input: &impl AsRawFd, changes: &impl AsRawFd) -> io::Result<bool> {
        let since = Instant::now();
        loop {
            // Rounded up, so that a wait that ends at the interval has reached it. What the cage does
            // in the directories that are watched makes no look come sooner.
            let left = self
                .unwatched
                .as_ref()
                .map(|_| LOOK_UNWATCHED.saturating_sub(since.elapsed()));
            let within = left.map_or(-1, |left| left.as_millis() as libc::c_int + 1);
            // The kernel says `POLLPRI` once for each change since the last wait asked.
            let mut files = vec![watched(input, 0), watched(changes, libc::POLLPRI)];
            files.extend(self.inotify.iter().map(|fd| watched(fd, libc::POLLIN)));
            poll(&mut files, within)?;
            if files[0].revents != 0 {
                return Ok(false);
            }
            let appeared = files.get(2).is_some_and(|file| file.revents != 0)
                && self.inotify.as_ref().is_some_and(|fd| self.appeared(fd));
            let due = self.unwatched.is_some() && since.elapsed() >= LOOK_UNWATCHED;
            if files[1].revents != 0 || appeared || due {
                return Ok(true);
            }
        }
    }

    /// Read some of the names that appeared, and say whether one leads to a mask. A cage writes the
    /// directories watched, so most of them do not.
    ///
    /// One read, and [`Kept::wait`] asks for the rest: read until none is left, they would hold it
    /// for as long as a cage makes names faster than they are read, with a mount that changed and
    /// the interval waiting behind them.
    fn appeared(&self, inotify: &OwnedFd) -> bool {
        let mut buf = [0u8; 16 * 1024];
        // SAFETY: `read` fills at most the buffer's length from a live descriptor.
        let n = unsafe { libc::read(inotify.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        let events = usize::try_from(n).ok().and_then(|n| buf.get(..n));
        event_names(events.unwrap_or_default())
            .iter()
            // One without a name is the kernel's: a queue that overflowed, a watch that ended.
            .any(|name| name.is_empty() || self.names.contains(*name))
    }
}

/// The name each event of an inotify read carries, empty for one that carries none.
fn event_names(mut events: &[u8]) -> Vec<&OsStr> {
    // `struct inotify_event`: the watch, the mask, the cookie and the name's length, 32 bits each,
    // then the name, padded with NULs.
    const HEAD: usize = 16;
    let mut out = Vec::new();
    while let Some((head, rest)) = events.split_first_chunk::<HEAD>() {
        let len = u32::from_ne_bytes([head[12], head[13], head[14], head[15]]) as usize;
        let Some((name, rest)) = rest.split_at_checked(len) else {
            break;
        };
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        out.push(OsStr::from_bytes(&name[..end]));
        events = rest;
    }
    out
}

/// What `path` names now, `None` when it names nothing. A symbolic link on the way to it is an error
/// (`ELOOP`), each path being canonical, so that a link is one that was put there since. One at its
/// end is what the path names.
fn named(path: &Path) -> io::Result<Option<Named>> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // `struct open_how`: the open flags, the mode, the resolution flags.
    let how: [u64; 3] = [
        (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        0,
        libc::RESOLVE_NO_SYMLINKS,
    ];
    // SAFETY: `openat2` reads the path and the three-word `open_how` it is handed with that
    // structure's size, and returns a fresh descriptor or -1.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c.as_ptr(),
            how.as_ptr(),
            std::mem::size_of_val(&how),
        )
    };
    let at = match owned(fd) {
        Ok(at) => at,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: `at` is a live descriptor, the path is empty and NUL-terminated, and `stat` is a
    // buffer of the structure's size that the call fills.
    let rc = unsafe {
        libc::statx(
            at.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_TYPE,
            stat.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `statx` returned 0, so it filled the buffer.
    let stat = unsafe { stat.assume_init() };
    let kind = libc::mode_t::from(stat.stx_mode) & libc::S_IFMT;
    let root = libc::STATX_ATTR_MOUNT_ROOT as u64;
    if stat.stx_attributes_mask & root == 0 {
        return Err(io::Error::other(
            "this kernel does not say where a mount is",
        ));
    }
    Ok(Some(Named {
        at,
        is_dir: kind == libc::S_IFDIR,
        is_link: kind == libc::S_IFLNK,
        mounted: stat.stx_attributes & root != 0,
    }))
}

/// Clone what is on a path, the socket of a broker, until there are [`SPARES`] of it.
fn restock_fence(spares: &mut Vec<OwnedFd>, there: &Named) -> io::Result<()> {
    while spares.len() < SPARES {
        spares.push(clone_of(&there.at)?);
    }
    Ok(())
}

/// Lay a mask on what a path names, through the descriptor it was looked at through: one replaced
/// since is refused by the kernel, a mount taking a name that is still there. `fences` are the
/// spares of the socket a broker serves there.
///
/// A decoy covers a symbolic link as it does a file. A link is not made read-only: what is written
/// through it is what it leads to, which a mount on the link does not cover.
fn lay(
    keeps: Keeps,
    there: &Named,
    decoys: &mut Decoys,
    fences: &mut Vec<OwnedFd>,
) -> io::Result<()> {
    let mask = match keeps {
        Keeps::Held | Keeps::ReadOnly if there.is_link => {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        Keeps::Held => {
            let mask = clone_of(&there.at)?;
            // A clone takes after the mount it is made in, and one below a read-only directory was
            // laid writable all the same. A file system the host mounted read-only stays so, as it
            // was at launch.
            let _ = set_read_only(&mask, false);
            mask
        }
        Keeps::ReadOnly => {
            let mask = clone_of(&there.at)?;
            set_read_only(&mask, true)?;
            mask
        }
        Keeps::Denied => decoys.take(there.is_dir)?,
        Keeps::Fenced => fences.pop().ok_or_else(|| {
            io::Error::other("it was replaced before sbx had a mount of the broker's to put back")
        })?,
    };
    // SAFETY: two live descriptors, each with an empty NUL-terminated path the flags say to take
    // them by.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mask.as_raw_fd(),
            c"".as_ptr(),
            there.at.as_raw_fd(),
            c"".as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH | libc::MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        // Not spent: none can be cloned while the path has none on it, and the cage writes the
        // directory, so it could spend them all by what it puts there.
        if keeps == Keeps::Fenced {
            fences.push(mask);
        }
        return Err(e);
    }
    Ok(())
}

/// A mount of what `at` is open on, that is nowhere yet: it goes with its descriptor.
fn clone_of(at: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: a live descriptor and an empty NUL-terminated path; the call returns a fresh
    // descriptor or -1.
    owned(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            at.as_raw_fd(),
            c"".as_ptr(),
            libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | libc::AT_EMPTY_PATH as libc::c_uint,
        )
    })
}

/// Make the mount `mask` refuse writes, or take them, before it is anywhere.
fn set_read_only(mask: &OwnedFd, read_only: bool) -> io::Result<()> {
    let (set, clear) = if read_only {
        (libc::MOUNT_ATTR_RDONLY, 0)
    } else {
        (0, libc::MOUNT_ATTR_RDONLY)
    };
    // `struct mount_attr`: the attributes to set, those to clear, the propagation, the user
    // namespace.
    let attr: [u64; 4] = [set, clear, 0, 0];
    // SAFETY: a live descriptor, an empty NUL-terminated path, and a structure of the size passed.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            mask.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            attr.as_ptr(),
            std::mem::size_of_val(&attr),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The descriptor a raw call returned, or its error.
fn owned(fd: libc::c_long) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor the kernel just returned, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

#[cfg(test)]
mod tests;

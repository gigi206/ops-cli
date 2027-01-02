//! What a Lima guest on a Mac shares with the Mac: its light/dark preference, and a queue of
//! notes for its Notification Center.
//!
//! A guest cannot run a program on the Mac the way a WSL distribution runs one on Windows, so the
//! two channels are directories the template mounts from the Mac, each at a path that exists only
//! in the guest. Wherever one is mounted it is part of sbx's control plane
//! ([`mounted_channels`]), so a bind that covers its path does not give it to a cage. The notes
//! directory is also on the Mac, which a guest that shares more of the Mac's home than the
//! template's default sees a second time under another path, so [`queue_note`] writes into it
//! without following a link. The theme directory is read-only here: an agent on the
//! Mac writes the current preference into it. The notification directory is writable: sbx drops
//! one file per note into it, its own refusals and the notifications a caged app raises through the
//! relay alike, and an agent on the Mac raises each one and removes it.
//!
//! Each channel answers only when its directory is a virtiofs mount at that exact path, read from
//! `/proc/self/mountinfo`. A host where the path is an ordinary directory, or absent, reads and
//! writes nothing there, which keeps every other Linux host on the behaviour it had.

use super::cagedir;
use std::ffi::OsString;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Where the template mounts the Mac's theme directory, read-only.
pub(crate) const THEME_MOUNT: &str = "/mnt/sbx-mac/theme";

/// Where the template mounts the Mac's notification directory, writable.
pub(crate) const NOTIFY_MOUNT: &str = "/mnt/sbx-mac/notify";

/// The file in [`THEME_MOUNT`] holding `dark` or `light`.
const THEME_FILE: &str = "color-scheme";

/// How much of [`THEME_FILE`] is read. The value is one word; a file larger than this is not one
/// the Mac's agent wrote.
const THEME_READ_CAP: u64 = 64;

/// The two directories under [`NOTIFY_MOUNT`]. A note is written under `staging` and renamed into
/// `queue`, the one the Mac's agent watches, so the agent never sees a note half written. Both are
/// on the same mount, which is what keeps the rename atomic.
const STAGING: &str = "staging";
const QUEUE: &str = "queue";

/// How many notes of one [`NoteSource`] may wait in the queue. Nothing empties it when the Mac's
/// agent is not running, so past this a note is not written. Counted per source, so a caged app
/// that raises notifications in a loop fills its own share and never the one sbx's refusals use.
pub(crate) const QUEUE_CAP: usize = 32;

/// Who wrote a note, which is also the head of its file name: the Mac's agent raises each source
/// under a ceiling of its own, as the queue holds each to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoteSource {
    /// sbx's own announcement of a refusal.
    Sbx,
    /// A notification a caged app raised, relayed by [`super::notify_relay`].
    App,
}

impl NoteSource {
    fn prefix(self) -> &'static str {
        match self {
            NoteSource::Sbx => "sbx-",
            NoteSource::App => "app-",
        }
    }
}

/// How many characters of each of its fields a note carries.
const NOTE_FIELD_CAP: usize = 512;

/// How many bytes of a note the Mac's bridge reads (`dist/macos/sbx-bridge`), wherever that falls. A
/// note longer than that would lose its end without a sign, and end in the middle of a character,
/// which the Mac refuses to read as text.
const NOTE_BYTES_CAP: usize = 2048;

/// How many bytes of a note its title and its subtitle may each take, so that two long ones leave
/// the body room.
const NOTE_HEAD_CAP: usize = NOTE_BYTES_CAP / 4;

/// Whether `path` is a virtiofs mount point in `mountinfo`, the text of `/proc/self/mountinfo`.
/// Pure.
///
/// The mount point is the fifth field, and the filesystem type is the first field after the ` - `
/// separator. The comparison is exact: a directory beneath the mount, or one whose name merely
/// begins with it, is not the mount.
pub(crate) fn is_virtiofs_mount(mountinfo: &str, path: &str) -> bool {
    mountinfo.lines().any(|line| {
        let Some((left, right)) = line.split_once(" - ") else {
            return false;
        };
        left.split_whitespace().nth(4) == Some(path)
            && right.split_whitespace().next() == Some("virtiofs")
    })
}

/// Which channel directories are mounted, read from `mountinfo` (the text of
/// `/proc/self/mountinfo`). Pure.
///
/// They are control-plane roots ([`crate::config::sbx_control_plane_roots`]): sbx writes notes into
/// the one and reads the preference from the other outside any cage, so a cage that could reach the
/// notes directory could plant a link there that sbx follows, and write through it on the guest
/// with words the caged app chose. A channel that is not mounted is not one sbx uses, and is left
/// out.
pub(crate) fn mounted_channels(mountinfo: &str) -> Vec<&'static str> {
    [THEME_MOUNT, NOTIFY_MOUNT]
        .into_iter()
        .filter(|path| is_virtiofs_mount(mountinfo, path))
        .collect()
}

/// Whether `path` is a virtiofs mount point on this host. A `/proc` that cannot be read answers
/// `false`, which keeps both channels shut rather than opening them on a guess.
pub(crate) fn mounted(path: &str) -> bool {
    mounted_in(Path::new("/proc/self/mountinfo"), path)
}

/// [`mounted`], over the mount table in the file `table`.
fn mounted_in(table: &Path, path: &str) -> bool {
    std::fs::read_to_string(table).is_ok_and(|mountinfo| is_virtiofs_mount(&mountinfo, path))
}

/// The keyfile value the Mac's word means. Pure.
///
/// The agent writes `dark` or `light`, read from `AppleInterfaceStyle`, which holds the effective
/// appearance in every mode, Auto included. Anything else is `None`, and the launch then seeds
/// nothing, as it would on a host with no preference to read.
pub(crate) fn scheme_name(word: &str) -> Option<&'static str> {
    match word.trim() {
        "dark" => Some("prefer-dark"),
        "light" => Some("prefer-light"),
        _ => None,
    }
}

/// The Mac's light/dark preference, as a keyfile value, or `None` when this host has no theme
/// channel or the channel holds nothing readable.
pub(crate) fn read_color_scheme() -> Option<String> {
    if !mounted(THEME_MOUNT) {
        return None;
    }
    read_scheme_file(&Path::new(THEME_MOUNT).join(THEME_FILE))
}

/// Read the preference from `path`. Only a regular file of at most [`THEME_READ_CAP`] bytes is
/// read; a longer one is refused whatever its head says, and one byte past the cap is all that is
/// read to tell.
fn read_scheme_file(path: &Path) -> Option<String> {
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut word = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(THEME_READ_CAP + 1)
        .read_to_string(&mut word)
        .ok()?;
    if word.len() as u64 > THEME_READ_CAP {
        return None;
    }
    scheme_name(&word).map(str::to_string)
}

/// The text of one note: the title, the subtitle and the body, one to a line. Pure.
///
/// Every field may carry the cage's writing, a refused host, an exec target or a caged app's own
/// words, so each is sanitised, which takes out the newlines that would otherwise let a field add
/// lines of its own, and is cut to [`NOTE_FIELD_CAP`] characters and to its share of
/// [`NOTE_BYTES_CAP`], an ellipsis where the rest was. The Mac's agent sanitises again
/// before raising the note, because the directory is the guest's to write and the agent trusts
/// nothing it finds there.
pub(crate) fn note_text(title: &str, subtitle: &str, body: &str) -> String {
    let title = note_field(title, NOTE_HEAD_CAP);
    let subtitle = note_field(subtitle, NOTE_HEAD_CAP);
    let line_feeds = 3;
    let left = NOTE_BYTES_CAP - line_feeds - title.len() - subtitle.len();
    let body = note_field(body, left);
    format!("{title}\n{subtitle}\n{body}\n")
}

/// `text` sanitised, and cut to [`NOTE_FIELD_CAP`] characters and `bytes` bytes. Pure.
fn note_field(text: &str, bytes: usize) -> String {
    const CUT: char = '…';
    let text = crate::sandbox::sanitize(text);
    if text.len() <= bytes && text.chars().count() <= NOTE_FIELD_CAP {
        return text.to_string();
    }
    let mut kept = String::new();
    for c in text.chars().take(NOTE_FIELD_CAP - 1) {
        if kept.len() + c.len_utf8() + CUT.len_utf8() > bytes {
            break;
        }
        kept.push(c);
    }
    kept.push(CUT);
    kept
}

/// The counter in a note's name, which keeps one process's notes apart.
static NOTE_SEQ: AtomicU64 = AtomicU64::new(0);

/// This guest's boot as the kernel names it, its hex digits only: different on every guest and on
/// every boot of one. Empty when it cannot be read.
fn boot_tag() -> &'static str {
    static TAG: OnceLock<String> = OnceLock::new();
    TAG.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|id| id.chars().filter(char::is_ascii_hexdigit).collect())
            .unwrap_or_default()
    })
}

/// A name for a note from `source` that no note in `queue` holds, headed by its source.
///
/// The queue is one directory on the Mac. It outlives the process and the guest, nothing empties
/// it while the Mac's agent is not running, and every guest started from the template mounts the
/// same one, so a name has to stay apart from notes other guests write and from notes earlier
/// processes left. [`boot_tag`] sets one guest's boot apart from every other's, the pid one live
/// process apart from the rest of its guest, and [`NOTE_SEQ`] one note apart from the process's
/// others. That still leaves a pid the kernel recycled within one boot, which meets the names its
/// predecessor left waiting, and the rename that publishes a note replaced one of them: a name
/// already in the queue is passed over, and so is one left in `staging` by a predecessor that stopped
/// between writing a note and publishing it, which the exclusive create would otherwise refuse.
/// Nothing can take one in between, since within a boot the pid is this process's alone while it
/// runs. A name whose presence cannot be read is taken, and the create then reports what is wrong.
/// `seq` is [`NOTE_SEQ`] outside a test.
fn note_name(
    source: NoteSource,
    seq: &AtomicU64,
    staging: &OwnedFd,
    queue: &OwnedFd,
) -> std::io::Result<OsString> {
    loop {
        let name = format!(
            "{}{}-{}-{}.note",
            source.prefix(),
            boot_tag(),
            std::process::id(),
            seq.fetch_add(1, Ordering::Relaxed)
        );
        let name = OsString::from(name);
        let taken = |dir: &OwnedFd| -> std::io::Result<bool> {
            Ok(std::fs::symlink_metadata(cagedir::entry(dir, &name)?).is_ok())
        };
        if !taken(staging)? && !taken(queue)? {
            return Ok(name);
        }
    }
}

/// Queue one note from `source` under `dir`, the notification channel's root. `Ok(false)` when the
/// queue already holds [`QUEUE_CAP`] notes from that source and nothing was written.
///
/// `staging` and `queue` are each reached through a descriptor opened without following a link
/// ([`cagedir::hold_under`]), one that is not a directory refused, and the note is created through
/// it exclusively, which follows no link either. The directory is on the Mac, and a guest that
/// shares more of the Mac's home than the template's default sees it a second time, under a path
/// the control plane does not name ([`mounted_channels`]): a link left there at the next name would
/// otherwise take the note, and sbx's write, wherever it pointed.
pub(crate) fn queue_note(
    dir: &Path,
    source: NoteSource,
    title: &str,
    subtitle: &str,
    body: &str,
) -> std::io::Result<bool> {
    queue_text(&NOTE_SEQ, dir, source, &note_text(title, subtitle, body))
}

/// [`queue_note`] of the note `text`, its name numbered from `seq`.
fn queue_text(
    seq: &AtomicU64,
    dir: &Path,
    source: NoteSource,
    text: &str,
) -> std::io::Result<bool> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;

    // The mode `create_dir_all` gave these, the umask applying.
    let staging = cagedir::hold_under(dir, STAGING, 0o777)?;
    let queue = cagedir::hold_under(dir, QUEUE, 0o777)?;
    let waiting = std::fs::read_dir(format!("/proc/self/fd/{}", queue.as_raw_fd()))?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(source.prefix()))
        .count();
    if waiting >= QUEUE_CAP {
        return Ok(false);
    }
    let name = note_name(source, seq, &staging, &queue)?;
    let staged = cagedir::entry(&staging, &name)?;
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)
        .and_then(|mut file| file.write_all(text.as_bytes()));
    if let Err(e) = written {
        // Only what this call created is removed: an exclusive create that failed made nothing.
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            let _ = std::fs::remove_file(&staged);
        }
        return Err(e);
    }
    std::fs::rename(&staged, cagedir::entry(&queue, &name)?).inspect_err(|_| {
        let _ = std::fs::remove_file(&staged);
    })?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    const MOUNTINFO: &str = "\
24 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
41 24 0:37 / /Users/me/Projects rw,relatime shared:20 - virtiofs lima-0 rw
42 24 0:38 / /mnt/sbx-mac/theme ro,relatime shared:21 - virtiofs lima-1 ro
43 24 0:39 / /mnt/sbx-mac/notify rw,relatime shared:22 - virtiofs lima-2 rw
44 24 0:40 / /mnt/elsewhere rw,relatime shared:23 - tmpfs tmpfs rw
";

    /// The Mac's bridge hands a note's three lines to `osascript` as arguments no option parser
    /// can take for one. `osascript` reads options for as long as the arguments before are
    /// options, and every `-e` the bridge writes is one, so a title of `-e` written by a caged app
    /// would have made the subtitle a line of the script, run on the Mac outside the guest. Each
    /// field rides with a leading `x` the script strips. The real bridge runs here with a stand-in
    /// `osascript` that records what it is given; what `osascript` makes of it is not run here.
    #[test]
    fn the_bridge_hands_osascript_no_field_an_option_parser_could_take() {
        let mac = Mac::new();
        mac.queues(
            "app-1-1.note",
            "-e\nproperty p : (do shell script \"date\")\n-l\n",
        );
        mac.runs("notify");
        let argv = mac.kept("argv").expect("the note was raised");
        let argv: Vec<&str> = argv.lines().collect();
        // The statements come as `-e <line>` pairs; whatever follows them is the note.
        let mut at = 0;
        while argv.get(at) == Some(&"-e") {
            at += 2;
        }
        assert_eq!(
            &argv[at..],
            ["x-e", "xproperty p : (do shell script \"date\")", "x-l"],
            "{argv:?}"
        );
        assert!(
            argv[..at]
                .iter()
                .any(|line| line.contains("text 2 thru -1")),
            "the script strips the mark it is given: {argv:?}"
        );
    }

    /// The Mac's side of the two channels: its real bridge, in a directory of its own, with
    /// stand-ins for the programs of the Mac it runs. Each keeps what it was given in a file.
    struct Mac {
        dir: TmpDir,
    }

    impl Mac {
        fn new() -> Self {
            let mac = Self { dir: TmpDir::new() };
            let mut bridge = include_str!("../../dist/macos/sbx-bridge").to_string();
            for (program, body) in [
                // The three lines of the note, after the statements, and what the queue held then.
                (
                    "osascript",
                    "printf '%s\\n' \"$@\" > argv; while [ \"$1\" = -e ]; do shift 2; done\n\
                     printf '%s\\n' \"$@\" >> raised; ls state/notify/queue >> beside",
                ),
                // The files it is asked to open, after `-g -a <application>`, each then removed as
                // the application does. Refused where the test says so.
                (
                    "open",
                    "shift 3; echo \"$#\" >> launches; [ -e no-app ] && exit 1\n\
                     cat \"$@\" >> opened; rm \"$@\"",
                ),
                (
                    "defaults",
                    "[ \"$*\" = 'read -g AppleInterfaceStyle' ] && cat style",
                ),
            ] {
                let at = mac.dir.join(program);
                let home = crate::testutil::sh_word(mac.dir.path());
                crate::testutil::write_script(&at, &format!("cd {home}\n{body}"));
                let named = format!("/usr/bin/{program}");
                if program != "defaults" {
                    assert!(bridge.contains(&named), "the bridge names {named}");
                    bridge = bridge.replace(&named, &crate::testutil::sh_word(&at));
                }
            }
            std::fs::write(mac.dir.join("sbx-bridge"), bridge).unwrap();
            std::fs::create_dir_all(mac.queue()).unwrap();
            mac
        }

        fn queue(&self) -> std::path::PathBuf {
            self.dir.join("state/notify/queue")
        }

        fn queues(&self, name: &str, note: &str) {
            std::fs::write(self.queue().join(name), note).unwrap();
        }

        /// Run the bridge as `launchd` does, in a process that is ended should it wait on what the
        /// queue holds, and see that it leaves nothing it was given behind.
        fn runs(&self, channel: &str) {
            let path = std::env::var("PATH").unwrap_or_default();
            let ran = crate::testutil::run_within(
                std::process::Command::new("sh")
                    .arg(self.dir.join("sbx-bridge"))
                    .arg(channel)
                    .env("PATH", format!("{}:{path}", self.dir.path().display()))
                    .env("SBX_BRIDGE_DIR", self.dir.join("state"))
                    .stdin(std::process::Stdio::null()),
                "the bridge",
            );
            assert!(ran.status.success(), "{}: {}", ran.status, ran.stderr);
            for emptied in ["notify/queue", "notify-work", "notify-raise"] {
                let held = std::fs::read_dir(self.dir.join("state").join(emptied));
                let held: Vec<_> = held.into_iter().flatten().flatten().collect();
                assert!(held.is_empty(), "left in {emptied}: {held:?}");
            }
        }

        /// What a stand-in has kept in `file` since this was last asked.
        fn kept(&self, file: &str) -> Option<String> {
            let kept = std::fs::read_to_string(self.dir.join(file)).ok()?;
            std::fs::remove_file(self.dir.join(file)).unwrap();
            Some(kept)
        }
    }

    /// Only a regular file under a name of the shape sbx gives is read, once it is out of the
    /// directory the guest writes, and everything else goes unread: the queue is watched, and what
    /// stayed in it would have the bridge started again without end.
    #[test]
    fn the_bridge_reads_a_note_of_its_own_and_clears_the_rest() {
        let mac = Mac::new();
        let secret = mac.dir.join("secret");
        std::fs::write(&secret, "a file of the Mac\n").unwrap();
        std::os::unix::fs::symlink(&secret, mac.queue().join("sbx-1.note")).unwrap();
        let fifo = mac.queue().join("sbx-2.note");
        crate::testutil::make_fifo(&fifo);
        let within = mac.queue().join("sbx-3.note");
        std::fs::create_dir(&within).unwrap();
        std::fs::write(within.join("held"), "in a directory\n").unwrap();
        for name in [
            "a b.note",
            "sbx-4.txt",
            ".sbx-5.note",
            "..sbx-6.note",
            "$(id).note",
        ] {
            mac.queues(name, "under another name\n");
        }
        mac.runs("notify");
        assert_eq!(mac.kept("raised"), None);
        assert!(secret.exists(), "what a link leads to stays");

        mac.queues("sbx-7.note", "title\nsubtitle\nbody\n");
        mac.runs("notify");
        assert_eq!(
            mac.kept("raised").as_deref(),
            Some("xtitle\nxsubtitle\nxbody\n")
        );
        assert_eq!(mac.kept("beside").as_deref(), Some(""), "read in the share");
    }

    /// A note reaches Notification Center as three lines of text: its control characters are taken
    /// out, the other separators a line may break on are spaces, and nothing past its first bytes
    /// is read. One with no title is not raised.
    #[test]
    fn the_bridge_cleans_the_lines_of_a_note() {
        let mac = Mac::new();
        mac.queues(
            "sbx-1.note",
            "ti\u{1b}[31mt\u{7}le\t\r\u{7f}\nsu\u{85}b\nb\u{2028}o\u{2029}dy é\nmore\n",
        );
        mac.runs("notify");
        assert_eq!(
            mac.kept("raised").as_deref(),
            Some("xti[31mtle\nxsu b\nxb o dy é\n")
        );

        mac.queues("sbx-2.note", &format!("title\n\n{}", "b".repeat(5000)));
        mac.runs("notify");
        let raised = mac.kept("raised").unwrap();
        let body = raised.lines().nth(2).unwrap();
        assert_eq!(body.len(), "x".len() + NOTE_BYTES_CAP - "title\n\n".len());

        mac.queues("sbx-3.note", "\nsubtitle\nbody\n");
        mac.runs("notify");
        assert_eq!(mac.kept("raised"), None);
    }

    /// One run raises five notes of each source at most, and clears the others with them.
    #[test]
    fn the_bridge_raises_a_few_notes_of_each_source() {
        let mac = Mac::new();
        for n in 1..8 {
            mac.queues(&format!("app-{n}.note"), &format!("app {n}\n\n\n"));
            mac.queues(&format!("sbx-{n}.note"), &format!("sbx {n}\n\n\n"));
        }
        mac.runs("notify");
        let raised = mac.kept("raised").unwrap();
        for source in ["xapp ", "xsbx "] {
            assert_eq!(raised.matches(source).count(), 5, "{raised}");
        }
    }

    /// With sbx's application beside the bridge, one launch of it is given every note, in files of
    /// the Mac's own; when it cannot be opened, each is raised the other way. A file it never
    /// opened goes after a while.
    #[test]
    fn the_bridge_raises_notes_under_the_application_or_without_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let mac = Mac::new();
        std::fs::create_dir(mac.dir.join("sbx.app")).unwrap();
        let two = || {
            mac.queues("app-1.note", "one\nof\ntwo\n");
            mac.queues("sbx-1.note", "two\nof\ntwo\n");
        };
        two();
        mac.runs("notify");
        assert_eq!(mac.kept("launches").as_deref(), Some("2\n"));
        assert_eq!(
            mac.kept("opened").as_deref(),
            Some("one\nof\ntwo\ntwo\nof\ntwo\n")
        );
        assert_eq!(mac.kept("raised"), None);
        for own in ["notify-work", "notify-raise"] {
            let dir = mac.dir.join("state").join(own);
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{own}: {mode:o}");
        }

        let stale = mac.dir.join("state/notify-raise/sbx-0.note.sbxnote");
        std::fs::write(&stale, "never\nopened\n\n").unwrap();
        let hour = std::time::Duration::from_secs(3600);
        let then = std::time::SystemTime::now().checked_sub(hour).unwrap();
        let file = std::fs::File::options().write(true).open(&stale).unwrap();
        file.set_modified(then).unwrap();
        std::fs::write(mac.dir.join("no-app"), "").unwrap();
        two();
        mac.runs("notify");
        assert_eq!(mac.kept("launches").as_deref(), Some("2\n"));
        assert_eq!(
            mac.kept("raised").as_deref(),
            Some("xone\nxof\nxtwo\nxtwo\nxof\nxtwo\n")
        );
    }

    /// The word of the Mac's appearance is written when it changes and left alone otherwise, and it
    /// takes its name whole: the guest may read it at any moment.
    #[test]
    fn the_bridge_writes_the_appearance_on_a_change_only() {
        use std::os::unix::fs::MetadataExt as _;
        let mac = Mac::new();
        let word = mac.dir.join("state/theme").join(THEME_FILE);
        let runs = |style: Option<&str>| {
            match style {
                Some(style) => std::fs::write(mac.dir.join("style"), style).unwrap(),
                None => drop(std::fs::remove_file(mac.dir.join("style"))),
            }
            mac.runs("theme");
            let meta = std::fs::metadata(&word).unwrap();
            let when = (meta.ino(), meta.ctime(), meta.ctime_nsec());
            (std::fs::read_to_string(&word).unwrap(), when)
        };
        let light = runs(None);
        assert_eq!(light.0, "light\n");
        // Held, so that no other file is given its number.
        let held = std::fs::File::open(&word).unwrap();
        assert_eq!(runs(None), light, "written again");
        let dark = runs(Some("Dark\n"));
        assert_eq!(dark.0, "dark\n");
        assert_ne!(dark.1.0, light.1.0, "written in place");
        drop(held);
        assert_eq!(runs(Some("Dark\n")), dark, "written again");
        assert_eq!(runs(None).0, "light\n");
        let beside = std::fs::read_dir(mac.dir.join("state/theme")).unwrap();
        assert_eq!(beside.count(), 1, "the name it was written under is left");
    }

    /// The exact mount point on virtiofs, and none of the shapes that only resemble it.
    #[test]
    fn only_a_virtiofs_mount_at_the_exact_path_is_a_channel() {
        assert!(is_virtiofs_mount(MOUNTINFO, THEME_MOUNT));
        assert!(is_virtiofs_mount(MOUNTINFO, NOTIFY_MOUNT));
        assert!(!is_virtiofs_mount(MOUNTINFO, "/mnt/sbx-mac"));
        assert!(!is_virtiofs_mount(
            MOUNTINFO,
            "/mnt/sbx-mac/theme/color-scheme"
        ));
        assert!(!is_virtiofs_mount(MOUNTINFO, "/mnt/sbx-mac/them"));
        assert!(!is_virtiofs_mount(MOUNTINFO, "/mnt/elsewhere"));
        assert!(!is_virtiofs_mount("", THEME_MOUNT));
        assert!(!is_virtiofs_mount(
            "garbage without a separator",
            THEME_MOUNT
        ));
    }

    /// Both channels where both are mounted, and neither where the path is not a virtiofs mount.
    #[test]
    fn the_mounted_channels_are_the_ones_on_virtiofs() {
        assert_eq!(mounted_channels(MOUNTINFO), [THEME_MOUNT, NOTIFY_MOUNT]);
        let without_theme: String = MOUNTINFO
            .lines()
            .filter(|l| !l.contains(THEME_MOUNT))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(mounted_channels(&without_theme), [NOTIFY_MOUNT]);
        assert!(mounted_channels("").is_empty());
    }

    /// A channel is mounted when the table says so, and a table that cannot be read has none.
    #[test]
    fn a_channel_is_mounted_as_the_table_says_and_not_when_it_cannot_be_read() {
        let dir = TmpDir::new();
        let table = dir.join("mountinfo");
        assert!(!mounted_in(&table, THEME_MOUNT), "no table to read");
        std::fs::write(&table, MOUNTINFO).unwrap();
        assert!(mounted_in(&table, THEME_MOUNT));
        assert!(!mounted_in(&table, "/mnt/elsewhere"));
    }

    /// The agent's two words, and nothing else.
    #[test]
    fn the_macs_word_maps_onto_the_keyfile_scale() {
        assert_eq!(scheme_name("dark\n"), Some("prefer-dark"));
        assert_eq!(scheme_name("light"), Some("prefer-light"));
        assert_eq!(scheme_name("Dark"), None);
        assert_eq!(scheme_name(""), None);
        assert_eq!(scheme_name("prefer-dark"), None);
    }

    /// A regular file is read; a link to one is not, and neither is a directory.
    #[test]
    fn the_theme_file_is_read_only_when_it_is_a_regular_file() {
        let dir = TmpDir::new();
        let file = dir.join(THEME_FILE);
        std::fs::write(&file, "dark\n").unwrap();
        assert_eq!(read_scheme_file(&file).as_deref(), Some("prefer-dark"));

        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(read_scheme_file(&link), None);
        assert_eq!(read_scheme_file(dir.path()), None);

        let long = dir.join("long");
        std::fs::write(&long, format!("{}dark", " ".repeat(100))).unwrap();
        assert_eq!(
            read_scheme_file(&long),
            None,
            "only the capped head is read"
        );

        // The word at the head of a file longer than the cap is not the agent's either: what the
        // agent writes is the word alone.
        let cap = THEME_READ_CAP as usize;
        let at_cap = dir.join("at-cap");
        std::fs::write(&at_cap, format!("dark{}", " ".repeat(cap - 4))).unwrap();
        assert_eq!(read_scheme_file(&at_cap).as_deref(), Some("prefer-dark"));
        let padded = dir.join("padded");
        std::fs::write(&padded, format!("dark{}", " ".repeat(cap - 3))).unwrap();
        assert_eq!(read_scheme_file(&padded), None, "a file past the cap");
    }

    /// A field's newline does not become a line of the note, and the note has three lines.
    #[test]
    fn a_note_is_three_lines_whatever_its_fields_carry() {
        let text = note_text(
            "Blocked: evil.com\nforged line",
            "sub\rline",
            "body\r\nmore",
        );
        assert_eq!(text.lines().count(), 3, "{text:?}");
        assert!(text.starts_with("Blocked: evil.com"), "{text:?}");
        let long = note_text(&"x".repeat(5000), "", "");
        assert!(long.lines().next().unwrap().chars().count() <= NOTE_FIELD_CAP);
        assert_eq!(note_text("t", "", "").lines().count(), 3);
    }

    /// The Mac's bridge reads a note's first [`NOTE_BYTES_CAP`] bytes and no more, so a note fits in
    /// them whatever its characters take, and one that was cut says so.
    #[test]
    fn a_note_fits_in_what_the_bridge_reads_of_it() {
        let bridge = include_str!("../../dist/macos/sbx-bridge");
        assert!(bridge.contains(&format!("$(head -c {NOTE_BYTES_CAP} \"$entry\"")));
        for c in ["x", "é", "中", "🦀"] {
            let long = c.repeat(5000);
            for (title, subtitle) in [("Blocked", ""), (long.as_str(), long.as_str())] {
                let text = note_text(title, subtitle, &long);
                assert!(text.len() <= NOTE_BYTES_CAP, "{c}: {} bytes", text.len());
                let body = text.lines().nth(2).unwrap();
                assert!(body.ends_with('…'), "{c}: {body}");
                assert!(body.chars().count() > 200, "{c}: {body}");
            }
            // What fits is not touched.
            let short = c.repeat(100);
            assert_eq!(
                note_text(&short, &short, &short),
                format!("{short}\n{short}\n{short}\n")
            );
        }
    }

    /// A note reaches the queue through staging, named after its source, and the cap stops the
    /// queue growing.
    #[test]
    fn notes_are_queued_through_staging_and_capped() {
        let dir = TmpDir::new();
        assert!(queue_note(dir.path(), NoteSource::Sbx, "title", "sub", "body").unwrap());
        let queued: Vec<_> = std::fs::read_dir(dir.join(QUEUE))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(queued.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&queued[0]).unwrap(),
            "title\nsub\nbody\n"
        );
        let name = queued[0].file_name().unwrap().to_string_lossy().to_string();
        assert!(
            name.starts_with("sbx-") && name.ends_with(".note"),
            "{name}"
        );
        assert_eq!(std::fs::read_dir(dir.join(STAGING)).unwrap().count(), 0);

        for _ in 1..QUEUE_CAP {
            assert!(queue_note(dir.path(), NoteSource::Sbx, "t", "", "b").unwrap());
        }
        assert!(
            !queue_note(dir.path(), NoteSource::Sbx, "t", "", "b").unwrap(),
            "the cap holds"
        );
        assert_eq!(
            std::fs::read_dir(dir.join(QUEUE)).unwrap().count(),
            QUEUE_CAP
        );
    }

    /// A note an earlier process left waiting is not replaced by a new one.
    ///
    /// The queue outlives the process that wrote to it, so a pid the kernel has recycled meets the
    /// notes its earlier holder left there under the same pid and the same counters, and the rename
    /// that publishes a note would publish each new one over one still waiting.
    #[test]
    fn a_note_left_waiting_by_an_earlier_process_is_not_replaced() {
        let dir = TmpDir::new();
        let queue = dir.join(QUEUE);
        std::fs::create_dir_all(&queue).unwrap();
        // The names an earlier holder of this pid gave the notes it left, from the counter this one
        // is at onwards. Fewer than the cap, so the new note is still let in.
        let left: Vec<String> = (0..24).map(numbered).collect();
        for name in &left {
            std::fs::write(queue.join(name), "left\nwaiting\n\n").unwrap();
        }
        let seq = AtomicU64::new(0);
        assert!(queue_text(&seq, dir.path(), NoteSource::Sbx, "new\n\nnote\n").unwrap());
        assert!(queue.join(numbered(24)).is_file(), "the first name free");
        for name in &left {
            assert_eq!(
                std::fs::read_to_string(queue.join(name)).unwrap(),
                "left\nwaiting\n\n",
                "`{name}` was replaced"
            );
        }
        assert_eq!(
            std::fs::read_dir(&queue).unwrap().count(),
            left.len() + 1,
            "the new note is queued beside the ones left waiting"
        );
        // Its name sets this guest apart from another one started from the template, which writes
        // the same queue on the Mac.
        assert_eq!(boot_tag().len(), 32, "the kernel names this boot");
        let fresh: Vec<String> = std::fs::read_dir(&queue)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| !left.contains(name))
            .collect();
        assert!(
            fresh.len() == 1 && fresh[0].starts_with(&format!("sbx-{}-", boot_tag())),
            "{fresh:?}"
        );
    }

    /// The name of the note of this process's numbered `n`.
    fn numbered(n: u64) -> String {
        format!("sbx-{}-{}-{n}.note", boot_tag(), std::process::id())
    }

    /// A note is whole before it has a name in the queue, which the Mac reads at any moment: it is
    /// written in `staging`, and one that cannot be written there is not queued.
    #[test]
    fn a_note_is_written_in_staging_before_it_is_queued() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` reads this process's credentials and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which writes in a directory whatever its mode");
            return;
        }
        let dir = TmpDir::new();
        let staging = dir.join(STAGING);
        std::fs::create_dir(&staging).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o555);
        let refused = queue_note(dir.path(), NoteSource::Sbx, "t", "", "b");
        mode(0o755);
        let why = refused.expect_err("it has nowhere to be written first");
        assert_eq!(why.kind(), std::io::ErrorKind::PermissionDenied, "{why}");
        assert_eq!(std::fs::read_dir(dir.join(QUEUE)).unwrap().count(), 0);
    }

    /// A link left in the channel is not followed: not at a name the next note may be staged
    /// under, which is passed over for one that is free, and not in place of `staging` or of
    /// `queue`.
    ///
    /// The channel is a directory on the Mac, and a guest that shares more of the Mac's home than
    /// the template's default reaches it under a second path the control plane does not name. A
    /// note written by name followed a link left at the next staged name, and wrote the note's
    /// lines, which a caged app chooses, into whatever file the link named.
    #[test]
    fn a_link_left_in_the_channel_is_not_followed() {
        let dir = TmpDir::new();
        let channel = dir.join("notify");
        let staging = channel.join(STAGING);
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(channel.join(QUEUE)).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "kept\n").unwrap();
        for n in 0..3 {
            std::os::unix::fs::symlink(&victim, staging.join(numbered(n))).unwrap();
        }
        let seq = AtomicU64::new(0);
        let written = queue_text(&seq, &channel, NoteSource::Sbx, "echo written\n\n\n");
        assert!(written.unwrap(), "the note is queued all the same");
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "kept\n",
            "a staged name that is a link was written through"
        );
        assert_eq!(
            std::fs::read_to_string(channel.join(QUEUE).join(numbered(3))).unwrap(),
            "echo written\n\n\n"
        );

        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        for replaced in [&staging, &channel.join(QUEUE)] {
            std::fs::remove_dir_all(replaced).unwrap();
            std::os::unix::fs::symlink(&elsewhere, replaced).unwrap();
            assert!(
                queue_note(&channel, NoteSource::Sbx, "t", "", "b").is_err(),
                "a link in place of {} is refused",
                replaced.display()
            );
            assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
            std::fs::remove_file(replaced).unwrap();
            std::fs::create_dir(replaced).unwrap();
        }
    }

    /// A caged app that fills its share of the queue leaves sbx's share untouched, and the other
    /// way round.
    #[test]
    fn each_source_is_capped_on_its_own() {
        let dir = TmpDir::new();
        for _ in 0..QUEUE_CAP {
            assert!(queue_note(dir.path(), NoteSource::App, "a", "", "b").unwrap());
        }
        assert!(!queue_note(dir.path(), NoteSource::App, "a", "", "b").unwrap());
        assert!(
            queue_note(dir.path(), NoteSource::Sbx, "Blocked: x", "", "b").unwrap(),
            "a busy app does not crowd out a refusal"
        );
        let app = std::fs::read_dir(dir.join(QUEUE))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("app-")
            })
            .count();
        assert_eq!(app, QUEUE_CAP);
    }

    /// The script of the template's provisioning step that installs sbx, for a guest created with
    /// this `release` and this pinned `sha256`.
    fn installing(release: &str, sha256: &str) -> String {
        let template = include_str!("../../dist/macos/sbx.yaml");
        let at = template
            .find("marker=\"/usr/local/lib/sbx/installed.sha256\"")
            .unwrap();
        let head = "    script: |\n";
        let from = template[..at].rfind(head).unwrap() + head.len();
        let step = &template[from..];
        let step = &step[..step.find("\n  - mode:").unwrap()];
        let lines = step.lines().map(|l| l.strip_prefix("      ").unwrap_or(l));
        lines
            .collect::<Vec<_>>()
            .join("\n")
            .replace("{{.Param.release}}", release)
            .replace("{{.Param.sha256}}", sha256)
    }

    /// The guest runs no container engine: Lima installs one for its user unless the template turns
    /// both of its settings off.
    #[test]
    fn the_guest_is_given_no_container_engine() {
        let template = include_str!("../../dist/macos/sbx.yaml");
        let mut block = template.lines().skip_while(|line| *line != "containerd:");
        assert!(block.next().is_some(), "the template leaves Lima's default");
        let set: Vec<&str> = block
            .take_while(|line| line.starts_with("  "))
            .map(str::trim)
            .collect();
        assert_eq!(set, ["system: false", "user: false"]);
    }

    /// The wrapper takes a directory under the one the guest mounts, and no other, when its name
    /// holds a space and an accent as well: what the template records of the mount is the path of
    /// the directory, and not what the listing of the mounts writes for it.
    #[test]
    fn a_shared_directory_is_told_from_another_whatever_its_name_holds() {
        use std::process::Command;
        let listing = Command::new("findmnt").arg("--version").output();
        if !listing.is_ok_and(|o| o.status.success()) {
            skip_incapable!("skipping a shared directory's name: no findmnt on PATH");
            return;
        }
        let tmp = crate::testutil::TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        let template = include_str!("../../dist/macos/sbx.yaml");
        let from = template.find("mounts=\"$(findmnt").unwrap();
        let end = "\n      fi\n";
        let recording = &template[from..from + template[from..].find(end).unwrap() + end.len()];
        // The guest's mounts are those of a table, and what it is made of is this process's own.
        let bin = root.join("bin");
        std::fs::create_dir(&bin).unwrap();
        for (name, body) in [
            (
                "findmnt",
                "PATH=$HOST exec findmnt --tab-file \"$TABLE\" \"$@\"",
            ),
            ("limactl", "shift 3; exec \"$@\""),
            ("sbx", "echo ran"),
        ] {
            crate::testutil::write_script(&bin.join(name), body);
        }
        let host = std::env::var_os("PATH").unwrap_or_default();
        let mut path = bin.into_os_string();
        path.push(":");
        path.push(&host);
        let (table, record) = (root.join("table"), root.join("projects-mount"));
        let run = |shell: &str, script: &str, at: &Path| {
            let mut command = Command::new(shell);
            command.args(["-c", script]).current_dir(at);
            command.env("PATH", &path).env("HOST", &host);
            command.env("TABLE", &table).env("RECORD", &record);
            command.output().unwrap()
        };
        let wrapper = include_str!("../../dist/macos/sbx")
            .replace("/etc/sbx/projects-mount", record.to_str().unwrap());

        for name in ["Projects", "My Projects", "Développement"] {
            let (shared, beside) = (root.join(name), root.join(format!("{name} beside")));
            for dir in [&shared, &beside] {
                std::fs::create_dir_all(dir.join("project")).unwrap();
            }
            let written = shared.to_str().unwrap().replace(' ', "\\040");
            let mounts =
                format!("a {written} virtiofs rw 0 0\nb /mnt/sbx-mac/theme virtiofs rw 0 0\n");
            std::fs::write(&table, mounts).unwrap();
            let recorded = run(
                "bash",
                &format!("set -euo pipefail\nput() {{ cat > \"$RECORD\"; }}\n{recording}"),
                &root,
            );
            assert!(recorded.status.success(), "{name}: {recorded:?}");
            let told = std::fs::read_to_string(&record).unwrap();
            assert_eq!(told, format!("{}\n", shared.display()), "{name}");
            let inside = run("sh", &wrapper, &shared.join("project"));
            assert_eq!(inside.stdout, b"ran\n", "{name}: {inside:?}");
            let outside = run("sh", &wrapper, &beside.join("project"));
            assert!(!outside.status.success(), "{name}: {outside:?}");
        }
    }

    /// The body [`a_mac_is_told_when_its_guest_has_not_looked_for_a_newer_build`] runs alone, with
    /// a `/usr/local` of its own; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn a_guest_installs_and_is_asked() {
        crate::testutil::when_run_alone(|dir| {
            use std::os::unix::fs::PermissionsExt as _;
            use std::process::Command;
            let dir = Path::new(dir);
            // SAFETY: each pointer is to a NUL-terminated string that outlives the call.
            let rc = unsafe {
                let (kind, at) = (c"tmpfs".as_ptr(), c"/usr/local".as_ptr());
                libc::mount(kind, at, kind, 0, std::ptr::null())
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let program = |name: &str, body: &str| {
                let at = dir.join("bin").join(name);
                std::fs::create_dir_all(at.parent().unwrap())?;
                std::fs::write(&at, format!("#!/bin/sh\n{body}\n"))?;
                std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755))
            };
            // The release's assets come from a directory, and the guest is this process's own root.
            program(
                "curl",
                "for a; do case $a in http*) url=$a ;; esac; [ \"$was\" = -o ] && out=$a; was=$a; \
                 done; exec cp \"$SERVED/${url##*/}\" \"$out\"",
            )?;
            program("findmnt", "echo virtiofs")?;
            program("limactl", "shift 3; exec \"$@\"")?;
            let served = dir.join("served");
            std::fs::create_dir_all(&served)?;
            let sbx = "#!/bin/sh\necho ran\n";
            let digest = crate::trust::hash_bytes(sbx.as_bytes());
            for arch in ["x86_64", "aarch64"] {
                let asset = served.join(format!("sbx-linux-{arch}"));
                std::fs::write(&asset, sbx)?;
                std::fs::write(asset.with_extension("sha256"), &digest)?;
            }
            let path = std::env::var("PATH").unwrap_or_default();
            let path = format!("{}:/usr/local/bin:{path}", dir.join("bin").display());
            let run = |command: &mut Command| {
                let ran = command
                    .env("PATH", &path)
                    .env("HOME", dir)
                    .env("SERVED", &served)
                    .current_dir(dir)
                    .output()
                    .unwrap();
                let said = String::from_utf8_lossy(&ran.stderr).into_owned();
                assert!(ran.status.success(), "{command:?}: {said}");
                (String::from_utf8_lossy(&ran.stdout).into_owned(), said)
            };
            let provision = |release: &str, sha256: &str| {
                run(Command::new("bash").args(["-c", &installing(release, sha256)]))
            };
            let kept = Path::new("/usr/local/lib/sbx");
            let old = "2020-01-01";
            let dated = |day: &str| std::fs::write(kept.join("installed.date"), day);
            let date = || std::fs::read_to_string(kept.join("installed.date")).unwrap();
            let asked = || {
                let wrapper = include_str!("../../dist/macos/sbx");
                let (ran, said) = run(Command::new("sh").args(["-c", wrapper]));
                assert_eq!(ran, "ran\n", "{said}");
                said
            };

            provision("latest", "");
            assert_eq!(asked(), "", "a guest that has just looked is told nothing");
            dated(old)?;
            let said = asked();
            assert!(
                said.contains(&format!("last looked for a newer sbx on {old}")),
                "{said}"
            );
            // The build has not moved: nothing is installed, and the guest has looked all the same.
            provision("latest", "");
            assert_ne!(date(), old);
            assert_eq!(asked(), "");

            for (release, sha256) in [("v1.2.3", ""), ("latest", digest.as_str())] {
                provision(release, sha256);
                dated(old)?;
                assert_eq!(asked(), "", "{release} {sha256}: held at its build");
            }

            // Bytes that are not the expected ones are refused for what they were held to, and the
            // build already there stays. The digest of a pin is read however it is written.
            let marker = kept.join("installed.sha256");
            std::fs::remove_file(&marker)?;
            let refused = |sha256: &str| {
                let out = Command::new("bash")
                    .args(["-c", &installing("v1.2.3", sha256)])
                    .env("PATH", &path)
                    .env("SERVED", &served)
                    .current_dir(dir)
                    .output()
                    .unwrap();
                let said = String::from_utf8_lossy(&out.stderr).into_owned();
                assert_eq!(out.status.code(), Some(1), "{sha256}: {said}");
                assert!(!marker.exists(), "{sha256}: {said}");
                said
            };
            let other = "0".repeat(64);
            let said = refused(&other);
            assert!(
                said.contains(&format!("got {digest}, expected {other}"))
                    && said.contains("pinned with --param sha256=")
                    && said.contains("taken from v1.2.3")
                    && !said.contains("re-run"),
                "{said}"
            );
            for arch in ["x86_64", "aarch64"] {
                std::fs::write(served.join(format!("sbx-linux-{arch}.sha256")), &other)?;
            }
            let said = refused("");
            assert!(
                said.contains("the rolling release may have been rewritten")
                    && !said.contains("--param"),
                "{said}"
            );
            for written in [format!("sha256:{digest}"), digest.to_uppercase()] {
                provision("v1.2.3", &written);
                assert_eq!(
                    std::fs::read_to_string(&marker)?.trim(),
                    digest,
                    "{written}"
                );
                std::fs::remove_file(&marker)?;
            }
            dated(old)?;

            // A template that records no release says neither which it follows nor when it looked.
            std::fs::remove_file(kept.join("release"))?;
            let said = asked();
            assert!(
                said.contains(&format!("installed sbx on {old}"))
                    && said.contains("if it follows a rolling release"),
                "{said}"
            );
            Ok(())
        });
    }

    /// The wrapper's note on a guest's age is about a guest that follows a rolling release and has
    /// not compared its build with it for long: not one that has just looked and found the same
    /// build, nor one held at a fixed release or a pinned digest.
    #[test]
    fn a_mac_is_told_when_its_guest_has_not_looked_for_a_newer_build() {
        let tmp = crate::testutil::TmpDir::new();
        let entry = concat!(module_path!(), "::a_guest_installs_and_is_asked");
        if let Err(why) =
            crate::testutil::alone_with_mounts(entry, tmp.path(), "a guest provisioned")
        {
            skip_incapable!("skipping: {why}");
        }
    }
}

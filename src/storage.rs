//! A self-managed, compressed volume for sbx's data directory.
//!
//! sbx's data directory is the one tree that grows without bound — the shared nix store, a
//! runtime tree per project and a home per app. It is inode-heavy by nature (a store is a
//! multitude of small files), so on a filesystem whose inode table is fixed at creation it
//! can crowd the host long before the disk is full.
//!
//! This module lets sbx own a filesystem instead of borrowing the host's: a sparse image
//! file carrying a btrfs filesystem, mounted with compression. The whole tree then costs the
//! host **one inode**, occupies only what is actually written, and — because the filesystem
//! shares blocks between files — the per-project store seeding sbx already performs stops
//! being a physical copy.
//!
//! # Why it needs no privilege
//!
//! Creating a filesystem, attaching a loop device and mounting are privileged operations, yet
//! the whole chain runs as an ordinary user:
//!
//! - `mkfs.btrfs --rootdir <dir>` builds the image from a seed directory and gives the
//!   filesystem root **that directory's ownership** — without it the root belongs to `root`
//!   and the invoking user cannot write a byte into their own volume.
//! - `udisks` performs the loop attach and the mount over D-Bus, and ships polkit rules
//!   granting both to a **locally active** session without authentication.
//!
//! That last point bounds where this works: a remote, headless or inactive session falls
//! under a rule requiring administrator authentication, so it cannot mount unattended. A volume
//! is therefore never a prerequisite: the first interactive launch of a host that can mount one
//! adopts it, and everywhere else sbx keeps its data in a plain directory.
//!
//! # What is deliberately not shelled out
//!
//! Compression is set through the `btrfs.compression` extended attribute rather than
//! `btrfs property set`, and space accounting through an ioctl rather than
//! `btrfs filesystem usage`. Both work unprivileged, so `btrfs-progs` is needed only to
//! *create* a volume, never to use one.

use crate::diag::with_path;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The filesystem label, which is also the last component of the directory `udisks` mounts
/// at. Kept short: the mount point becomes sbx's data directory, and sockets bound under it
/// must fit a Unix socket path.
pub(crate) const DEFAULT_LABEL: &str = "sbx-storage";

/// The default image location — a *sibling* of the default data directory, never inside it,
/// since the volume is what that directory becomes.
pub(crate) const DEFAULT_IMAGE_NAME: &str = "sbx-storage.btrfs";

/// The logical size of a volume created without an explicit one. The image is sparse, so this
/// is a ceiling rather than an allocation: a fresh volume occupies a few megabytes.
pub(crate) const DEFAULT_SIZE_BYTES: u64 = 200 * 1024 * 1024 * 1024;

/// The smallest volume worth creating. Below this btrfs itself struggles, and a store needs
/// far more anyway.
const MIN_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Where a volume is in its lifecycle. Distinguishing "attached but not mounted" from
/// "absent" matters: they need different repairs, and conflating them would let a half-set-up
/// volume look like no volume at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum State {
    /// No image file.
    Absent,
    /// The image exists but no loop device is backed by it.
    Detached,
    /// A loop device is attached, but nothing is mounted from it.
    Attached { loop_dev: String },
    /// Mounted and usable. `mount_point` is what `SBX_DATA_DIR` should name.
    Mounted {
        loop_dev: String,
        mount_point: PathBuf,
        options: String,
    },
}

/// The default image path for a given XDG data base — `<base>/sbx-storage.btrfs`, beside the
/// `<base>/sbx/` directory it stands in for.
pub(crate) fn default_image(xdg_data_base: &Path) -> PathBuf {
    xdg_data_base.join(DEFAULT_IMAGE_NAME)
}

/// The file, in the *default* data directory, recording that sbx's data has moved into a
/// volume. Its presence is what makes every later command mount and follow that volume, so
/// adopting one is a single deliberate act rather than a variable each shell must carry.
pub(crate) const POINTER: &str = "storage.toml";

/// Read the image a pointer names, if the default data directory carries one.
///
/// Deliberately hand-parsed rather than deserialized: this runs before anything else sbx
/// does, on a file it wrote itself, and a whole parser in that position is a dependency the
/// resolution path does not need.
///
/// `Ok(None)` is "no pointer" — the ordinary installation, and the one that must stay free. A
/// pointer that exists and cannot be read is an `Err` instead, because the two mean opposite
/// things and only one of them is safe to act on: the store layout follows this to decide
/// where sbx's data lives, so reading an unreadable pointer as an absent one provisions a fresh
/// empty store in the default directory while the adopted volume still holds everything. A parse
/// that finds no `image` line is `Ok(None)` and not an error — the file may be a leftover comment
/// block, which is what `sbx storage unuse` is entitled to leave. An `image` line this reader
/// cannot take back is an `Err` for the same reason as an unreadable file: see [`pointer_value`]. So
/// is a second `image` line: TOML refuses a key given twice, and which of the two is meant is not
/// for this reader to pick.
pub(crate) fn read_pointer(default_data_dir: &Path) -> io::Result<Option<PathBuf>> {
    let file = default_data_dir.join(POINTER);
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut values = text.lines().filter_map(|line| {
        let rest = line.trim().strip_prefix("image")?;
        rest.trim_start().strip_prefix('=').map(str::trim)
    });
    let image = match values.next() {
        Some(value) => pointer_value(&file, value)?,
        None => None,
    };
    if values.next().is_some() {
        return Err(malformed_pointer(&file, "is given twice"));
    }
    Ok(image)
}

/// The refusal of a pointer whose `image` line cannot be taken as it is written.
fn malformed_pointer(file: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{}: the `image` line {why} — write it as `image = \"/path/to/image\"`, or run \
             `sbx storage unuse` to stop following a volume",
            crate::diag::visible_path(file)
        ),
    )
}

/// The path an `image =` value names, read as the TOML basic string [`write_pointer`] writes — one
/// that carries no escape, which [`pointer_can_name`] guarantees — optionally followed by a
/// comment, which TOML allows and a person editing the file may add. `Ok(None)` for an empty value,
/// which names no image.
///
/// Any other shape is an error rather than a path. Taken whole, a comment would come back as part
/// of the path, and an unclosed or single-quoted value as a path the file does not name in TOML's
/// reading of it: the file promises to be valid TOML, so sbx and any other reader of it must agree
/// on where the data lives, and a line this reader cannot take back the way they would is one it
/// refuses. An escape is refused for the same reason: TOML decodes it and this reader does not.
fn pointer_value(file: &Path, value: &str) -> io::Result<Option<PathBuf>> {
    let malformed = |why: &str| Err(malformed_pointer(file, why));
    if value.is_empty() {
        return Ok(None);
    }
    let Some((path, after)) = value
        .strip_prefix('"')
        .and_then(|quoted| quoted.split_once('"'))
    else {
        return malformed("is not one double-quoted path");
    };
    let after = after.trim_start();
    if !(after.is_empty() || after.starts_with('#')) {
        return malformed("carries more than a comment after the quoted path");
    }
    if path.contains('\\') {
        return malformed("carries an escape, which this reader does not decode");
    }
    if path.is_empty() {
        return Ok(None);
    }
    // Every command reads the pointer, from whatever directory it runs in: a relative path would
    // name a different image in each, and under `sbx run` one the project chose.
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return malformed(
            "names a relative path, which would resolve against each command's working directory",
        );
    }
    Ok(Some(path))
}

/// Whether the pointer file can name `image` — the one rule [`write_pointer`] writes by and the
/// command that parses `--image` refuses by, so a path that cannot be recorded is rejected before a
/// volume is mounted rather than after.
///
/// The value goes into the file as a TOML basic string on one line, and [`read_pointer`] takes back
/// the text between its first two quotes, with no unescaping at all, refusing a line of any other
/// shape ([`pointer_value`]). Three kinds of character break that round trip:
///
/// - a **line break** ends the line before its closing quote, so the pointer reads as an error and
///   every launch refuses to follow the volume adopted a moment before;
/// - a **quote** closes the value early. What follows it is an error too, except where it goes on
///   with a `#`, which reads as a comment and hands back the path cut short, in silence;
/// - a **backslash**, and any other control character, leaves the file no longer valid TOML, which
///   the file promises to be for anything that reads it as such. The reader refuses a backslash, an
///   escape it does not decode; a control character it returns unharmed, and the promise is what
///   that breaks.
///
/// A fourth is not a character at all. A Linux path is bytes, and one that is not valid UTF-8 is a
/// path like any other, which `--image` takes from argv unchanged; but the file is text, written
/// through `Display`, so those bytes land as `U+FFFD` and come back as a path that is not the one
/// adopted. Refused for that reason, and no other: nothing here objects to the bytes.
///
/// So the rule is what a basic string carries with no escaping: UTF-8, printable characters, and
/// neither `"` nor `\`. Refusing is right rather than escaping — an escape needs a decoder, and
/// [`read_pointer`] runs before everything else sbx does, on the resolution path, where a
/// round-trip bug would point the whole installation at the wrong data directory in silence.
///
/// And the path is absolute, which [`read_pointer`] requires of what it reads back: every command
/// reads the pointer from whatever directory it runs in, and a relative path would name a different
/// image in each.
pub(crate) fn pointer_can_name(image: &Path) -> Result<(), String> {
    if !image.is_absolute() {
        return Err(format!(
            "the volume image path cannot be recorded: {} is relative, and every command reads \
             `{POINTER}` from its own working directory — give the image's absolute path",
            crate::diag::visible_path(image)
        ));
    }
    let refuse = |what: &str| {
        Err(format!(
            "the volume image path cannot be recorded: it {what}, and `{POINTER}` cannot carry that \
             (the path is stored as one quoted line of text, unescaped). Give the image a path that \
             is valid UTF-8 with no control character, quote or backslash — `--image` takes any \
             absolute path."
        ))
    };
    let Some(shown) = image.to_str() else {
        return refuse("is not valid UTF-8");
    };
    match shown
        .chars()
        .find(|c| c.is_control() || *c == '"' || *c == '\\')
    {
        None => Ok(()),
        Some(c) => refuse(&match c {
            '"' => "contains a quote".to_string(),
            '\\' => "contains a backslash".to_string(),
            '\n' => "contains a line break".to_string(),
            other => format!("contains the control character U+{:04X}", other as u32),
        }),
    }
}

/// Record that sbx's data lives in the volume backed by `image`.
///
/// Refuses a path [`pointer_can_name`] rules out. That guard is here, and not only at the command
/// that parses `--image`, because this is the function that owes the file its shape: every caller
/// reaches the format through it, and one that forgot to ask would otherwise write a file no reader
/// can take back.
pub(crate) fn write_pointer(default_data_dir: &Path, image: &Path) -> io::Result<()> {
    pointer_can_name(image).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // The value needs no escaping — `pointer_can_name` is what makes that true — and quoting it
    // keeps the file valid TOML for anyone who reads it as such. It is the path itself, not the
    // path as a message shows it: that form escapes what alters a line, and nothing decodes it here.
    let body = format!(
        "# sbx's data lives in this volume. Remove this file (or run `sbx storage unuse`)\n\
         # to go back to using this directory directly.\n\
         image = \"{}\"\n",
        image.display()
    );
    // Staged through the one helper every file sbx installs goes through, rather than a rename of
    // its own, and for the property only that helper has: it flushes the temp to the device before
    // the rename and fsyncs the directory after it. A rename alone orders itself against the data
    // only once the data is durable, so a crash just after it can leave `storage.toml` present,
    // the right size and full of zeros — which [`read_pointer`] cannot tell from a file that names
    // no image, i.e. from no pointer at all, and sbx would then provision a fresh empty store in
    // the default directory while the adopted volume still holds everything. It also owns the
    // scratch file: named per process *and* per staging, so a second writer never lands in the
    // inode this one is publishing, and removed on either failure rather than left behind.
    crate::sandbox::atomicfile::write_atomic(&default_data_dir.join(POINTER), body.as_bytes())
}

/// Stop following a volume. The volume and its contents are untouched.
pub(crate) fn clear_pointer(default_data_dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(default_data_dir.join(POINTER)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The file recording that the first launch has settled where the data lives: a volume adopted,
/// one that could not be set up, or a migration suggested. Its presence is what makes that happen
/// exactly once, so a suggestion never becomes a nag and a failed adoption is not retried on every
/// launch. Kept beside the pointer in the *default* data directory, so it survives whether or not
/// a volume is adopted.
pub(crate) const OFFERED_MARKER: &str = ".storage-offered";

/// Whether the first launch has already settled where the data lives.
pub(crate) fn has_been_offered(default_data_dir: &Path) -> bool {
    default_data_dir.join(OFFERED_MARKER).exists()
}

/// Record that the first launch has settled where the data lives. Best-effort: the worst a failed
/// write costs is that step running once more, never a broken launch, so it is never fatal.
pub(crate) fn mark_offered(default_data_dir: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(default_data_dir);
    let _ = std::fs::write(default_data_dir.join(OFFERED_MARKER), b"");
}

/// A volume that is mounted, and that a store can run from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Up {
    /// Where.
    pub(crate) at: PathBuf,
    /// Whether it takes no write ([`read_only_line`]).
    pub(crate) read_only: bool,
}

/// The volume mounted at `mount_point` with `options`, or why sbx must not use it.
fn usable(mount_point: PathBuf, options: &str) -> Result<Up, String> {
    Ok(Up {
        at: refuse_noexec(mount_point, options)?,
        read_only: is_read_only(options),
    })
}

/// Why [`ensure_mounted`] has no mount point to return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotUp {
    /// There is no image at this path.
    Absent(PathBuf),
    /// The volume could not be mounted, or must not be used as it is.
    Failed(String),
}

impl std::fmt::Display for NotUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent(image) => write!(f, "{} does not exist", crate::diag::visible_path(image)),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// What becomes of sbx while the `image` of the volume it follows is not there, and the ways out,
/// for `status` and every refusal. No directory to hold it is what a disk that is not mounted
/// leaves, and is said.
pub(crate) fn until_the_image_is_back(image: &Path) -> String {
    let held = image.parent().is_none_or(Path::is_dir);
    format!(
        "every command that needs its data stops until the image is back{}; `sbx storage unuse` \
         goes back to the plain directory, leaving the volume's data in it",
        if held {
            ""
        } else {
            " (the directory that held it is not there either: is its disk mounted?)"
        }
    )
}

/// Make sure the volume is mounted, and return where. Idempotent, and cheap when it already
/// is: the check reads two kernel tables and starts no process.
///
/// One that takes no write is returned all the same, and not a word is said of it: the commands
/// that only read work on it, and it is for whoever asked to say or to refuse.
pub(crate) fn ensure_mounted(image: &Path) -> Result<Up, NotUp> {
    mounted_or(image, state(image), || up(image))
}

/// [`ensure_mounted`], given the state `now` of `image` and what brings its volume `up`.
fn mounted_or(
    image: &Path,
    now: io::Result<State>,
    up: impl FnOnce() -> Result<Up, String>,
) -> Result<Up, NotUp> {
    match now {
        Ok(State::Mounted {
            mount_point,
            options,
            ..
        }) => {
            // Every launch that follows a volume comes through here, mounted or not.
            narrow_image(image);
            // Checked on the way out, not only where the mount is made — see [`refuse_noexec`].
            usable(mount_point, &options)
        }
        // Answered before the lock `up` takes, whose file is beside the image: there may be no
        // directory left to make it in, and one that is there is left as it is.
        Ok(State::Absent) => return Err(NotUp::Absent(image.to_path_buf())),
        _ => up(),
    }
    .map_err(NotUp::Failed)
}

/// Narrow the image to owner-only when other accounts can reach it, and say whether it was.
///
/// The image is the whole data directory once adopted, and an account that can read it reads every
/// byte of that by loop-mounting a copy. So it gets what `store::ensure` gives the data directory:
/// one looser than owner-only is tightened where it is used, not only where `init` creates it.
fn narrow_image_mode(image: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(image)?.permissions().mode();
    if mode & 0o077 == 0 {
        return Ok(false);
    }
    std::fs::set_permissions(image, std::fs::Permissions::from_mode(mode & 0o700))?;
    Ok(true)
}

/// [`narrow_image_mode`], said when it narrowed something. A failure is left unsaid: a filesystem
/// that cannot hold the mode would answer with one on every launch, and the volume works the same.
fn narrow_image(image: &Path) {
    if let Ok(true) = narrow_image_mode(image) {
        crate::diag::note(&format!(
            "{} could be read by other accounts; it is now owner-only",
            crate::diag::visible_path(image)
        ));
    }
}

/// Refuse a label no volume is created with ([`is_valid_label`]).
pub(crate) fn check_label(label: &str) -> Result<(), String> {
    if is_valid_label(label) {
        return Ok(());
    }
    Err(format!(
        "invalid label {label:?} — letters, digits, '-' and '_', at most 32"
    ))
}

/// Whether a label is safe to become both a filesystem label and a path component. Refuses
/// anything that could traverse or confuse a mount point.
fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 32
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Parse a human size such as `200G` into bytes. Suffixes are binary (`G` = 2^30), because
/// that is what every filesystem tool reports back. A bare number is bytes.
pub(crate) fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    // As typed, for the refusals below: a line break in it is written out.
    let shown = crate::diag::visible(s);
    let (digits, mult) = match s.as_bytes().last() {
        Some(b'G' | b'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        Some(b'T' | b't') => (&s[..s.len() - 1], 1024_u64.pow(4)),
        Some(b'M' | b'm') => (&s[..s.len() - 1], 1024 * 1024),
        _ => (s, 1),
    };
    let n: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("not a size: {shown} (try 200G)"))?;
    let bytes = n
        .checked_mul(mult)
        .ok_or_else(|| format!("size too large: {shown}"))?;
    if bytes < MIN_SIZE_BYTES {
        return Err(format!(
            "size too small: {shown} (at least {}G)",
            MIN_SIZE_BYTES / (1024 * 1024 * 1024)
        ));
    }
    Ok(bytes)
}

/// Extract the loop device from `udisksctl loop-setup` output, which reads
/// `Mapped file <path> as /dev/loop3.`
pub(crate) fn parse_loop_setup(out: &str) -> Option<String> {
    let (_, tail) = out.rsplit_once(" as ")?;
    let dev = tail.trim().trim_end_matches('.');
    (!dev.is_empty()).then(|| dev.to_string())
}

/// Extract the mount point from `udisksctl mount` output, which reads
/// `Mounted /dev/loop3 at /run/media/you/sbx-storage`.
///
/// The path is read back rather than constructed: `udisks` decides it, and it varies with the
/// version (`/run/media` or `/media`) and disambiguates a label collision by appending a digit.
/// What [`up`] returns comes from the mount table instead ([`mounted_here`]); this report names the
/// mount when the table does not show it.
pub(crate) fn parse_mount(out: &str) -> Option<PathBuf> {
    let (_, tail) = out.rsplit_once(" at ")?;
    let p = tail.trim().trim_end_matches('.');
    (!p.is_empty()).then(|| PathBuf::from(p))
}

/// Find where a device is mounted, and with which options, by reading a `mountinfo` table.
///
/// Pure over the table's bytes so it is testable without a mount. Bytes rather than text: the
/// kernel writes each mount point as the path it is, escaping only a blank, a tab, a newline and a
/// backslash, so one mount anywhere on the host whose path is not UTF-8 makes the whole table one a
/// text read refuses, and [`state`] and [`up`] propagate that refusal.
///
/// The format is `id parent maj:min root mountpoint options ... - fstype source superopts`;
/// the source after the separator is what names the device.
///
/// The mount of the filesystem's own root is preferred over one of a directory of it, wherever each
/// stands in the table: a directory of the volume bound elsewhere carries the same source. A volume
/// mounted by a subvolume, its default one, has no such line, and its first mount answers.
pub(crate) fn mount_of(device: &str, mountinfo: &[u8]) -> Option<(PathBuf, String)> {
    use std::os::unix::ffi::OsStringExt as _;
    let mut partial = None;
    for line in mountinfo.split(|&b| b == b'\n') {
        // A line that does not parse is skipped, never fatal: the table is the kernel's and
        // carries whatever else is mounted, so one unexpected line must not end the search
        // before the device we are looking for is reached.
        let Some(at) = memchr::memmem::find(line, b" - ") else {
            continue;
        };
        let (head, tail) = (&line[..at], &line[at + 3..]);
        let mut fields = head.split(|&b| b == b' ');
        let (Some(root), Some(mount_point), Some(options)) =
            (fields.nth(3), fields.next(), fields.next())
        else {
            continue;
        };
        let mut tail = tail.split(|&b| b == b' ');
        let Some(source) = tail.nth(1) else {
            continue;
        };
        if source == device.as_bytes() {
            // The options are flags the kernel spells in ASCII, read for `noexec` and `ro`.
            let options = String::from_utf8_lossy(options);
            let super_opts = String::from_utf8_lossy(tail.next().unwrap_or_default());
            let found = (
                PathBuf::from(OsString::from_vec(unescape_mountinfo(mount_point))),
                if super_opts.is_empty() {
                    options.into_owned()
                } else {
                    format!("{options},{super_opts}")
                },
            );
            if root == b"/" {
                return Some(found);
            }
            partial.get_or_insert(found);
        }
    }
    partial
}

/// Whether a comma-separated mount-option string carries the exact `noexec` flag.
///
/// Exact token, not substring: an option that merely contains those letters (`noexecfoo`) is a
/// different flag, and matching it would refuse a perfectly runnable volume. The flag sbx does
/// forbid is precisely the one that stops a store's binaries from running. Fed the same option
/// string [`mount_of`] returns.
fn mount_is_noexec(options: &str) -> bool {
    options.split(',').any(|o| o == "noexec")
}

/// Whether a mount with `options` takes no write, matched as [`mount_is_noexec`] is. [`mount_of`]
/// puts the options of the mount before those of the filesystem, and `ro` in either is enough: a
/// filesystem that stopped taking writes by itself says so in its own, and its mount stays `rw`.
pub(crate) fn is_read_only(options: &str) -> bool {
    options.split(',').any(|o| o == "ro")
}

/// The room under which the disk that holds an image is said to run out: what one more tool or one
/// more store takes of it.
const LITTLE_ROOM: u64 = 1 << 30;

/// What to say while the disk that holds `image` has only `free` bytes left, `None` while it has
/// more. The image is sparse, so the room the volume shows says nothing of that disk, and btrfs
/// turns the volume read-only once a write finds none there ([`read_only_line`]).
pub(crate) fn little_room_line(image: &Path, free: u64) -> Option<String> {
    (free < LITTLE_ROOM).then(|| {
        format!(
            "the disk that holds {} has {} left, and the volume turns read-only once a write finds \
             none — free some room on that disk",
            crate::diag::visible_path(image),
            crate::sandbox::human_bytes(free)
        )
    })
}

/// What to say of the volume of `image` once it takes no write ([`is_read_only`]), and what brings
/// it back.
pub(crate) fn read_only_line(image: &Path) -> String {
    read_only_told(image, free_bytes(image))
}

/// [`read_only_line`], the disk that holds `image` having `free` bytes left, where that is known.
/// Room is not said to be the cause: btrfs turns read-only on any error it cannot write past.
fn read_only_told(image: &Path, free: Option<u64>) -> String {
    let word = crate::config::manage::path_word(image);
    format!(
        "the volume {} has turned read-only, so nothing can be written to it: btrfs does so when \
         the disk under it is full{}, or on an error the kernel's log tells — once that is dealt \
         with, `sbx storage down --image {word}` then `sbx storage up --image {word}` bring it back",
        crate::diag::visible_path(image),
        match free {
            Some(free) => format!(" ({} free there now)", crate::sandbox::human_bytes(free)),
            None => String::new(),
        }
    )
}

/// Refuse a mount point whose options say `noexec`, or pass it through.
///
/// Applied wherever a mount point is **returned**, not only where one is created. After the
/// `udisksctl mount` in [`up`] alone, it would sit behind two early returns that skip it, those of
/// `ensure_mounted` and `up` for a volume already up, and run on exactly one call in a volume's
/// life: the one that performs the transition. A refusal there would also undo itself — the volume
/// stays mounted, so the very next call would return that noexec mount point with no complaint at
/// all. `State::Mounted` carries `options` for this.
fn refuse_noexec(mount_point: PathBuf, options: &str) -> Result<PathBuf, String> {
    if mount_is_noexec(options) {
        return Err(format!(
            "{} is mounted noexec, so a store there cannot run anything \
             (check the udisks mount options configured on this host)",
            crate::diag::visible_path(&mount_point)
        ));
    }
    Ok(mount_point)
}

/// `mountinfo` escapes space, tab, newline and backslash as octal. Only a path containing one
/// of those is affected, but a data directory may well sit under such a path.
///
/// Decoded through bytes rather than chars, and reassembled once at the end. Pushing each input
/// byte as a `char` would re-encode everything above ASCII: a path under `/media/josé` would come
/// back as `/media/josÃ©`, which matches no mount point, so `state` would report a mounted volume
/// as detached and `up` would try to mount it again. Only the escapes are ASCII; every other byte
/// of the path, UTF-8 or not, is carried through untouched.
fn unescape_mountinfo(b: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // Three octal digits exactly — `u8::from_str_radix` would also take a sign, which is not an
        // escape the kernel writes and not a byte this should invent.
        if b[i] == b'\\'
            && let Some(octal) = b.get(i + 1..i + 4)
            && octal.iter().all(|d| d.is_ascii_digit() && *d < b'8')
            && let Ok(c) = u8::from_str_radix(&String::from_utf8_lossy(octal), 8)
        {
            out.push(c);
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// The loop devices that carry the image of a path, in the order of their numbers.
#[derive(Debug, Default, PartialEq, Eq)]
struct Backing {
    /// Those that carry the file at the path. More than one where another tool attached it again.
    live: Vec<String>,
    /// One that carries the file that was at the path, deleted since. Whatever is there now, if
    /// anything, is another file, and the device says nothing of what it holds.
    deleted: Option<String>,
    /// Those whose file is at no path this process finds, so that nothing says it is not the image.
    unseen: Vec<String>,
}

/// The loop devices currently backed by `image`.
///
/// Discovering an existing attachment is what keeps `up` idempotent. Without it, two launches
/// racing on the same image would each attach their own loop device to the same bytes — two
/// writable views of one filesystem, which corrupts it.
///
/// Compared as files as well as by name ([`same_file`]), because the two sides need not spell the
/// path the same way: the kernel records the backing file as it resolved it, while `image` is built
/// from whatever data directory the caller was given. A symlink anywhere along it (a data directory
/// under `/home` where `/home` is a link, a relocated volume), a hard link or a directory mounted in
/// two places makes the strings differ for the same bytes. A missed match is not a missed
/// optimization here: it is the second attachment this function exists to prevent.
///
/// A device goes on carrying a file that has been deleted, and the kernel then records the path
/// with ` (deleted)` after it. Taken for the image, it would have the volume that was there answer
/// for the one that is: what is written goes into the deleted file, and is lost with the device. So
/// it is told apart ([`Backing::deleted`]).
///
/// For the same reason, a read that fails is propagated rather than read as "no device". Only
/// absence answers "no": a sysfs that is not there carries no loop devices, and a `loopN` without a
/// `loop/` subdirectory is a free one, which is the ordinary case rather than a failure. Every
/// other error — an unreadable directory, a device that vanishes mid-scan — is a question this
/// function cannot answer, and "no device" is the one answer it may not invent: [`state`] turns it
/// into [`State::Detached`], the invitation to attach a second time. This is the stance the
/// `mountinfo` read in [`state`] already takes.
///
/// A backing file is read as the bytes the kernel wrote, a path, which need not be UTF-8: read as
/// text, one loop device backed by such a path, sbx's or anyone's, failed the whole scan.
fn loops_for(image: &Path, sys_block: &Path) -> io::Result<Backing> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut found = Backing::default();
    let entries = match std::fs::read_dir(sys_block) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
        Err(e) => return Err(e),
    };
    let canonical_image = std::fs::canonicalize(image).ok();
    let image_file = std::fs::metadata(image).ok();
    // The path as the kernel spells it once the image is gone: its directory still resolves.
    let resolved = canonical_image.clone().or_else(|| {
        let dir = std::fs::canonicalize(image.parent()?).ok()?;
        Some(dir.join(image.file_name()?))
    });
    let mut entries = entries.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| {
        let name = e.file_name();
        (name.len(), name)
    });
    for e in entries {
        let name = e.file_name();
        if !name.as_encoded_bytes().starts_with(b"loop") {
            continue;
        }
        let backing = e.path().join("loop/backing_file");
        let target = match std::fs::read(&backing) {
            Ok(target) => target,
            // `loop/` exists only for a bound device, so a free `loopN` has no `backing_file`.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let device = || format!("/dev/{}", name.to_string_lossy());
        let target = target.strip_suffix(b"\n").unwrap_or(&target);
        let recorded = Path::new(std::ffi::OsStr::from_bytes(target));
        if recorded == image || same_file(recorded, &canonical_image, &image_file) {
            found.live.push(device());
            continue;
        }
        // A file may be named `vol (deleted)` itself, and is then there under that name: such a
        // device carries another image, not the one that was at `vol`.
        if let Some(was) = target.strip_suffix(b" (deleted)")
            && recorded.symlink_metadata().is_err()
        {
            let was = Path::new(std::ffi::OsStr::from_bytes(was));
            if was == image || Some(was) == resolved.as_deref() {
                found.deleted.get_or_insert_with(device);
                continue;
            }
        }
        if std::fs::metadata(recorded).is_err() {
            found.unseen.push(device());
        }
    }
    Ok(found)
}

/// Whether a backing-file path leads to the image, given its already-resolved path and what its file
/// is: the same path once resolved, or the same file by another, by device and inode number. The
/// path is still compared, for a filesystem that gives a file another number each time it is asked.
/// Both are read once per scan by the caller rather than once per loop device, and a path that cannot
/// be resolved at all (either side gone, either side never existing) answers `false` rather than a
/// guess — the literal comparison the caller makes first is what covers that case.
fn same_file(
    target: &Path,
    canonical_image: &Option<PathBuf>,
    image: &Option<std::fs::Metadata>,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let resolved = std::fs::canonicalize(target);
    if canonical_image.is_some() && resolved.ok() == *canonical_image {
        return true;
    }
    match (std::fs::metadata(target), image) {
        (Ok(target), Some(image)) => (target.dev(), target.ino()) == (image.dev(), image.ino()),
        _ => false,
    }
}

/// The identifier of the btrfs filesystem in the file `image`, spelled as `/sys/fs/btrfs` names its
/// directory, or `None` where the file holds no such filesystem. Read from its first superblock,
/// 64 KiB in, where the identifier is 32 bytes in and the magic number 64.
fn btrfs_id(image: &Path) -> io::Result<Option<String>> {
    use std::os::unix::fs::FileExt as _;
    let mut head = [0; 72];
    match std::fs::File::open(image)?.read_exact_at(&mut head, 0x1_0000) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        read => read?,
    }
    if &head[64..] != b"_BHRfS_M" {
        return Ok(None);
    }
    let hex: String = head[32..48].iter().map(|b| format!("{b:02x}")).collect();
    let [a, b, c, d, e] = [0..8, 8..12, 12..16, 16..20, 20..32].map(|part| &hex[part]);
    Ok(Some(format!("{a}-{b}-{c}-{d}-{e}")))
}

/// Report where the volume stands, without changing anything.
///
/// [`State::Absent`] only where nothing can be at `image`: no entry, or a path under one that is
/// not a directory. It sends `up` to suggest `sbx storage init` and `status` to report no image,
/// so a path that cannot be read, or that holds something other than a file, is an error naming
/// it instead. A symlink to the image is followed.
///
/// So is a path whose image was deleted while a loop device still carries it, whether or not
/// another file has taken its place ([`held_after_deletion`]): every answer but an error would have
/// a caller create, attach or fill a volume over one whose last copy is in that device.
///
/// And so is an image more than one loop device carries, unless one of them alone is mounted: that
/// one then answers. Two mounted at once write into the same bytes without knowing of each other,
/// which can destroy the filesystem, and with none mounted nothing says which one is to be.
pub(crate) fn state(image: &Path) -> io::Result<State> {
    state_in(
        image,
        &Tables {
            block: Path::new("/sys/block"),
            btrfs: Path::new("/sys/fs/btrfs"),
            mounts: Path::new("/proc/self/mountinfo"),
        },
    )
}

/// What the kernel says of loop devices and of what is mounted from them.
struct Tables<'a> {
    /// A directory per block device.
    block: &'a Path,
    /// A directory per mounted btrfs filesystem, by its identifier.
    btrfs: &'a Path,
    /// The mounts of this process.
    mounts: &'a Path,
}

/// [`state`], reading the kernel's `tables`.
fn state_in(image: &Path, tables: &Tables) -> io::Result<State> {
    let there = match std::fs::metadata(image) {
        Ok(meta) if meta.is_file() => true,
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} is not a regular file, so it is no volume image",
                crate::diag::visible_path(image)
            )));
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            false
        }
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("{}: {e}", crate::diag::visible_path(image)),
            ));
        }
    };
    let found = loops_for(image, tables.block)?;
    if there && found.live.is_empty() && found.deleted.is_none() {
        // The same filesystem, mounted from a device whose file cannot be found: the image under a
        // name it no longer has, or one another mount namespace sees. A copy of the image carries
        // the same identifier, and is told by its file being there.
        if !found.unseen.is_empty()
            && let Some(id) = btrfs_id(image)?
        {
            let devices = tables.btrfs.join(id).join("devices");
            let carries = |dev: &&String| {
                let name = dev.trim_start_matches("/dev/");
                devices.join(name).symlink_metadata().is_ok()
            };
            if let Some(dev) = found.unseen.iter().find(carries) {
                return Err(io::Error::other(mounted_out_of_sight(image, dev)));
            }
        }
        return Ok(State::Detached);
    }
    // Propagated, not defaulted. An empty table makes `mount_of` answer `None`, which is this
    // function's word for "attached but not mounted" — so a read that failed would be reported as a
    // *state*, and the `noexec` guard keyed on `State::Mounted`'s options would never run. A table
    // that cannot be read is not a volume that is unmounted.
    let mounts = || std::fs::read(tables.mounts);
    if there && !found.live.is_empty() {
        let mountinfo = mounts()?;
        let mut mounted = Vec::new();
        for loop_dev in &found.live {
            if let Some((mount_point, options)) = mount_of(loop_dev, &mountinfo) {
                mounted.push((loop_dev, mount_point, options));
            }
        }
        return match (mounted.as_slice(), found.live.as_slice()) {
            ([(loop_dev, mount_point, options)], _) => Ok(State::Mounted {
                loop_dev: (*loop_dev).clone(),
                mount_point: mount_point.clone(),
                options: options.clone(),
            }),
            ([], [loop_dev]) => Ok(State::Attached {
                loop_dev: loop_dev.clone(),
            }),
            ([], several) => Err(io::Error::other(attached_twice(image, several))),
            (several, _) => {
                let at: Vec<_> = several
                    .iter()
                    .map(|(dev, at, _)| (dev.as_str(), at.as_path()))
                    .collect();
                Err(io::Error::other(mounted_twice(image, &at)))
            }
        };
    }
    let Some(loop_dev) = found.deleted else {
        return Ok(State::Absent);
    };
    let mounted = mount_of(&loop_dev, &mounts()?);
    Err(io::Error::other(held_after_deletion(
        image,
        &loop_dev,
        mounted
            .as_ref()
            .map(|(mount_point, _)| mount_point.as_path()),
    )))
}

/// What to say of `image` when the loop devices `devices` all carry it and none is mounted.
fn attached_twice(image: &Path, devices: &[String]) -> String {
    let (kept, others) = devices
        .split_first()
        .map_or(("", &[][..]), |(kept, others)| (kept.as_str(), others));
    let releases: Vec<String> = others
        .iter()
        .map(|dev| format!("`udisksctl loop-delete -b {dev}`"))
        .collect();
    format!(
        "the image at {} is attached more than once, by {kept} and {}, and a volume mounted twice \
         can be destroyed — release it down to one with {}",
        crate::diag::visible_path(image),
        others.join(" and "),
        releases.join(" and ")
    )
}

/// What to say of `image` when its volume is mounted from more than one loop device, each given with
/// where.
fn mounted_twice(image: &Path, mounts: &[(&str, &Path)]) -> String {
    let at: Vec<String> = mounts
        .iter()
        .map(|(dev, at)| format!("{dev} at {}", crate::diag::visible_path(at)))
        .collect();
    let others: Vec<String> = mounts
        .iter()
        .skip(1)
        .map(|(dev, _)| format!("`udisksctl unmount -b {dev}`"))
        .collect();
    format!(
        "the volume in {} is mounted more than once, from {}: each writes without knowing what the \
         other wrote, which can destroy it. Stop what uses it, leave one with {}, and check \
         that one before you go on with it",
        crate::diag::visible_path(image),
        at.join(" and from "),
        others.join(" and ")
    )
}

/// What to say of `image` when `loop_dev`, whose file cannot be found, has its filesystem mounted.
fn mounted_out_of_sight(image: &Path, loop_dev: &str) -> String {
    format!(
        "{loop_dev} has a filesystem mounted with the identifier of the one in {}, and the file it \
         comes from cannot be found from here. It may be this very image, by a name it no longer \
         has, and a volume mounted twice can be destroyed — unmount it first with `udisksctl \
         unmount -b {loop_dev}`",
        crate::diag::visible_path(image)
    )
}

/// What to say of `image` when the file that was there has been deleted while `loop_dev` still
/// carries it, mounted at `mount_point` or not mounted.
///
/// The commands are left to the user: releasing the device is what destroys the volume's last copy,
/// so no verb of sbx does it on the way to something else. udisks no longer knows who attached a
/// device whose file changed name under it, so the release is an administrator's to authorize. It is
/// asked for before the unmount, which the kernel then waits for: a desktop that mounts such devices
/// by itself would mount this one again between the two.
fn held_after_deletion(image: &Path, loop_dev: &str, mount_point: Option<&Path>) -> String {
    let image = crate::diag::visible_path(image);
    let release = format!(
        "`udisksctl loop-delete -b {loop_dev}`, which asks for an administrator's password"
    );
    match mount_point {
        Some(mount_point) => format!(
            "the image at {image} was deleted while its volume was mounted: {} still shows what it \
             held, and nothing else does — copy out what you need, then release it with \
             {release}, and then `udisksctl unmount -b {loop_dev}`",
            crate::diag::visible_path(mount_point)
        ),
        None => format!(
            "the image at {image} was deleted while {loop_dev} still carries it, and nothing else \
             holds what was in it — `udisksctl mount -b {loop_dev}` shows it; to drop it, {release}"
        ),
    }
}

/// Ask the filesystem to compress everything written under `dir` from now on.
///
/// Set as an extended attribute, which the kernel honours per directory and children inherit,
/// rather than as a mount option: `udisks` filters the options it accepts, and which ones made
/// its list varies by version, so a mount option would work on one host and be refused on
/// another. The attribute needs no privilege and no `btrfs` binary.
pub(crate) fn set_compression(dir: &Path, algorithm: &str) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("path contains an interior NUL"))?;
    let name = c"btrfs.compression";
    // SAFETY: all four arguments are valid for the call — two NUL-terminated C strings that
    // outlive it, and a length matching the value's bytes. The call only sets an attribute.
    let rc = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            algorithm.as_ptr() as *const libc::c_void,
            algorithm.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The compression in force under `dir`, if any.
///
/// Read from the extended attribute rather than inferred from the mount options, because that
/// is where [`set_compression`] puts it: a volume can be compressed with no `compress` among
/// its mount options at all. A mount option remains a valid second source, so a caller that
/// has the options should fall back to them.
pub(crate) fn compression(dir: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let name = c"btrfs.compression";
    let mut buf = [0u8; 32];
    // SAFETY: both C strings outlive the call, and the length passed matches the buffer, so
    // the kernel writes at most that many bytes into it. The call only reads an attribute.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    String::from_utf8(buf[..n as usize].to_vec()).ok()
}

/// How much of the volume the filesystem has claimed, and how much of that holds data — both
/// counted as they occupy the device.
///
/// btrfs keeps its accounting in *logical* bytes: a block group whose profile writes two copies
/// of everything — `DUP`, which a volume's metadata carries when created with
/// [`MetadataProfile::Dup`] — reports one. That answers
/// "how much information did I store", where every question asked here is about blocks: what the
/// image costs on the host, and what a discard would return. So each block group is counted as
/// its profile writes it, which makes both figures directly comparable with the image's size on
/// the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Space {
    /// Device bytes the filesystem has reserved into block groups.
    pub(crate) allocated: u64,
    /// Device bytes of that reservation actually in use.
    pub(crate) used: u64,
    /// The part of `used` held by data block groups: file contents as stored, after compression.
    /// The rest of `used` is metadata and the system group. A mixed block group, which btrfs
    /// builds only on very small filesystems, is counted here, since its bytes cannot be split.
    pub(crate) data_used: u64,
}

/// Each block group the space ioctl reports is three `u64`s: profile flags, total, used.
const ENTRY: usize = 24;

/// Copies of every byte a block group's profile writes to the device.
///
/// Read off the flags the kernel already returns beside each figure, and checked against its own
/// device-side counters: a metadata block group holding 972 308 480 logical bytes reports
/// 1 944 616 960 in `/sys/fs/btrfs/<uuid>/allocation/metadata/disk_used`.
///
/// The parity profiles are missing on purpose. `RAID5`/`RAID6` spread a stripe across several
/// devices, so their cost cannot be derived from one block group's flags at all — and neither
/// they nor the multi-device mirrors can arise here, where the filesystem is created over a
/// single loop image. An unrecognised profile is therefore counted once, which under-states the
/// figure rather than inventing one.
fn device_factor(flags: u64) -> u64 {
    const RAID1: u64 = 1 << 4;
    const DUP: u64 = 1 << 5;
    const RAID10: u64 = 1 << 6;
    const RAID1C3: u64 = 1 << 9;
    const RAID1C4: u64 = 1 << 10;

    if flags & RAID1C4 != 0 {
        4
    } else if flags & RAID1C3 != 0 {
        3
    } else if flags & (DUP | RAID1 | RAID10) != 0 {
        2
    } else {
        1
    }
}

/// Sum the block groups the kernel reported, as they occupy the device.
///
/// `entries` is the ioctl's payload with its header already stripped. A trailing partial entry
/// cannot occur — the buffer is sized from the kernel's own count — and is dropped rather than
/// read out of a half-written slot.
///
/// Figures whose device-side sum does not fit a `u64` are refused rather than summed. They cannot
/// describe a filesystem over one loop image, and plain arithmetic panics on them in every build,
/// the shipped one keeping overflow checks on, so `sbx storage status` and `sbx store` would end
/// mid-report. Saturating instead would report `u64::MAX` bytes in use, a figure that means
/// nothing; an error is what both callers of [`space`] already show as a figure they could not
/// read.
fn tally(entries: &[u8]) -> io::Result<Space> {
    // A reservation btrfs holds back *within* the metadata it has already claimed, reported
    // alongside the block groups rather than as one. Adding it would count those bytes twice.
    const GLOBAL_RSV: u64 = 1 << 49;
    const DATA: u64 = 1 << 0;
    let overflow = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the btrfs space ioctl reported block groups whose device-side sizes do not fit a 64-bit \
             count",
        )
    };

    let mut space = Space::default();
    #[expect(
        clippy::unwrap_used,
        reason = "`chunks_exact(ENTRY)` yields chunks of exactly `ENTRY` bytes, and `ENTRY` is \
                  three `u64`s, so each eight-byte slice converts"
    )]
    for e in entries.as_chunks::<ENTRY>().0 {
        let flags = u64::from_ne_bytes(e[0..8].try_into().unwrap());
        if flags & GLOBAL_RSV != 0 {
            continue;
        }
        let factor = device_factor(flags);
        let total = u64::from_ne_bytes(e[8..16].try_into().unwrap())
            .checked_mul(factor)
            .ok_or_else(overflow)?;
        space.allocated = space.allocated.checked_add(total).ok_or_else(overflow)?;
        let used = u64::from_ne_bytes(e[16..24].try_into().unwrap())
            .checked_mul(factor)
            .ok_or_else(overflow)?;
        space.used = space.used.checked_add(used).ok_or_else(overflow)?;
        if flags & DATA != 0 {
            // Within `used`, whose sum was just checked: a part of it cannot overflow.
            space.data_used += used;
        }
    }
    Ok(space)
}

/// Bytes the image carries on the host beyond the data alive inside it.
///
/// The image is sparse: a block appears in it the first time it is written and leaves only when
/// the filesystem discards it, which punches it back out. What the image costs above what it now
/// holds is therefore what a discard has yet to return — the space `fstrim` acts on, and which
/// the kernel's own queue ([`discard_queue`]) has listed a part of.
///
/// The two counters are independent and agree only to within a few megabytes — btrfs's own
/// per-block-group totals against the host's block accounting for the image — so the image can read
/// *smaller* than the data inside it, right after a successful `fstrim` for one. What that
/// shortfall means depends on the host filesystem, which is why it is passed in:
///
/// - one that cannot compress: the counters simply crossed, and the honest reading is that there
///   is nothing left to reclaim — `Some(0)`, not a vanished line at the very moment the volume is
///   in its best state;
/// - one that can: the image is structurally smaller than its contents and the subtraction
///   measures nothing at all, so there is no figure to report.
pub(crate) fn reclaimable_bytes(
    host_bytes: u64,
    used_on_device: u64,
    host_may_compress: bool,
) -> Option<u64> {
    match host_bytes.checked_sub(used_on_device) {
        Some(gap) => Some(gap),
        None if host_may_compress => None,
        // A crossing is two accountings of the same thing disagreeing at rounding scale. Past a
        // thousandth, the shortfall is not skew but something wrong (a miscount, a truncated
        // image), and answering "nothing to reclaim" with confidence would be worse than answering
        // nothing. Relative rather than a byte count, so the rule holds for a volume of any size.
        None if used_on_device - host_bytes <= used_on_device / 1000 => Some(0),
        None => None,
    }
}

/// How many block groups the space ioctl's header reports, refused when it is not a number a
/// buffer can be sized from.
///
/// The whole of [`space`]'s second call rests on this: the buffer it writes into is
/// `HEADER + count * ENTRY` bytes, and that call's SAFETY argument is that the kernel writes
/// within it. Multiplying an unchecked `u64` would make the argument depend on arithmetic that
/// wraps, and a wrapped size is a small buffer the ioctl then writes past. The ceiling is generous
/// on purpose — a volume with a million block groups is far beyond anything btrfs builds — and what
/// it is for is refusing an implausible number rather than trying to allocate it.
///
/// Split out from [`space`] so the refusal can be reached without a filesystem: the value it guards
/// against comes from an ioctl, and a test cannot make one lie.
fn reported_count(header: &[u8; 16]) -> io::Result<usize> {
    /// Block groups a volume may report before the answer is treated as nonsense.
    const MAX_SPACES: u64 = 1 << 20;

    #[expect(
        clippy::unwrap_used,
        reason = "the header is a `[u8; 16]`, so the second half is eight bytes by type"
    )]
    let count = u64::from_ne_bytes(header[8..16].try_into().unwrap());
    if count > MAX_SPACES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the btrfs space ioctl reported {count} block groups, which is not a count"),
        ));
    }
    Ok(count as usize)
}

/// Read the volume's own space accounting.
///
/// Reported because deleting files does not shrink the image immediately: the kernel returns
/// freed extents to the host in the background, and a reservation it has not yet released
/// still counts. Showing both figures makes that gap visible instead of implying it is zero.
pub(crate) fn space(mount_point: &Path) -> io::Result<Space> {
    use std::os::unix::io::AsRawFd;

    // _IOWR(0x94, 20, struct btrfs_ioctl_space_args), whose two u64 fields make it 16 bytes.
    const BTRFS_IOC_SPACE_INFO: libc::c_ulong = (3 << 30) | (16 << 16) | (0x94 << 8) | 20;
    const HEADER: usize = 16;

    let dir = std::fs::File::open(mount_point)?;
    let fd = dir.as_raw_fd();

    // First call: ask how many spaces there are, by offering room for none.
    let mut header = [0u8; HEADER];
    // SAFETY: the buffer is at least the 16 bytes the ioctl reads and writes, and the fd is a
    // valid open directory. A non-btrfs filesystem fails the call rather than writing.
    if unsafe { libc::ioctl(fd, BTRFS_IOC_SPACE_INFO as libc::Ioctl, header.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let count = reported_count(&header)?;

    // Second call: room for every space, requested by writing the slot count back.
    let mut buf = vec![0u8; HEADER + count * ENTRY];
    buf[0..8].copy_from_slice(&(count as u64).to_ne_bytes());
    // SAFETY: the buffer is sized from the count the kernel just reported, so the ioctl writes
    // within it; the fd is unchanged and still valid.
    if unsafe { libc::ioctl(fd, BTRFS_IOC_SPACE_INFO as libc::Ioctl, buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(
        clippy::unwrap_used,
        reason = "the buffer was sized to hold the header plus the reported entries, so its \
                  first sixteen bytes are present"
    )]
    let got = u64::from_ne_bytes(buf[8..16].try_into().unwrap()) as usize;

    tally(&buf[HEADER..HEADER + got.min(count) * ENTRY])
}

/// Whether the kernel has discard work queued for the volume, and how much it has listed.
///
/// With `discard=async` a delete does not shrink the image at once: the kernel lists the freed
/// space and a deliberately throttled worker punches it out later. This counter is that list.
///
/// **Its figure is not what the host will get back**, which is why callers take it as a signal
/// rather than an amount. It counts free space *eligible* for discard, including regions already
/// punched out of the image — the kernel keeps the running total of those skipped in the sibling
/// `discard_bytes_saved`. [`reclaimable_bytes`] is the figure that tracks the return.
///
/// `None` where the kernel keeps no such list (mounted without async discard, or an older kernel)
/// and where there is nothing queued, which are reported alike: both mean nothing is pending.
pub(crate) fn discard_queue(loop_dev: &str) -> Option<u64> {
    discard_queue_under(Path::new("/sys/fs/btrfs"), loop_dev)
}

/// [`discard_queue`] against a given sysfs root, so the lookup is exercised without one.
fn discard_queue_under(sysfs: &Path, loop_dev: &str) -> Option<u64> {
    // Every mounted btrfs filesystem has a sysfs directory keyed by its UUID, listing the block
    // devices that back it. A host can have several, so the loop device the volume is attached to
    // is what says which directory is this volume's.
    let device = Path::new(loop_dev).file_name()?;
    let fs = std::fs::read_dir(sysfs)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|fs| fs.join("devices").join(device).symlink_metadata().is_ok())?;
    let raw = std::fs::read_to_string(fs.join("discard/discardable_bytes")).ok()?;
    // Read as signed: the counter is maintained incrementally and can sit slightly below zero,
    // which is a queue of nothing rather than a figure to report.
    let pending = raw.trim().parse::<i64>().ok()?;
    (pending > 0).then_some(pending as u64)
}

/// Bytes available to this user on the filesystem holding `path`.
///
/// Read from the filesystem rather than from the volume's own accounting, because that is the
/// figure a copy will actually run out of.
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
    let st = statvfs(path)?;
    Some(st.f_bavail.saturating_mul(st.f_frsize))
}

/// What the kernel says of the filesystem holding `path`, or `None`, with the reason in `errno`.
fn statvfs(path: &Path) -> Option<libc::statvfs> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` is a struct of integer counters, for which all-zero is a valid value; the
    // call below fills it before any field is read.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid NUL-terminated path and a zeroed struct the call fills in.
    (unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } == 0).then_some(st)
}

/// Write what is pending on the filesystem at `mount_point` to its disk, and make sure it was one
/// that still takes writes.
///
/// The image is sparse, so a disk that fills up under it fails writes the volume has already
/// accepted. btrfs then gives up the changes it had not committed and turns read-only: a tree
/// written there can read as if nothing had been, and flushing a read-only filesystem succeeds
/// without a word. So the flag is read as well as the answer.
pub(crate) fn flush(mount_point: &Path) -> io::Result<()> {
    crate::sandbox::atomicfile::sync_filesystem_of(mount_point)?;
    match statvfs(mount_point) {
        Some(st) if st.f_flag & libc::ST_RDONLY == 0 => Ok(()),
        Some(_) => Err(io::Error::from_raw_os_error(libc::EROFS)),
        None => Err(io::Error::last_os_error()),
    }
}

/// A tally of a tree's shape, taken of the original, of what a copy wrote, and of what the copy left
/// in its destination, so the result can be checked before anything is committed to it.
///
/// Counting *distinct inodes* rather than names is what makes it meaningful here: a nix store
/// deduplicates identical content into hardlinks, so a copy that silently expanded them would
/// match on every other count while occupying twice the space.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Census {
    pub(crate) dirs: u64,
    pub(crate) files: u64,
    pub(crate) symlinks: u64,
    /// Distinct file inodes — fewer than `files` wherever hardlinks are in play.
    pub(crate) inodes: u64,
    /// Apparent bytes of regular files, each inode counted once.
    pub(crate) bytes: u64,
    /// Entries that are neither a directory, a symlink nor a regular file: the Unix sockets a
    /// launch leaves under the data directory, and the sockets, pipes and devices a cage left in its
    /// home. Counted so the two sides still tally, and reported so their absence is stated rather
    /// than hidden.
    pub(crate) special: u64,
}

impl Census {
    /// Count an entry a [`walk`] met, `first_name` being whether no other name of its inode was.
    fn count(&mut self, meta: &std::fs::Metadata, first_name: bool) {
        if meta.is_symlink() {
            self.symlinks += 1;
        } else if meta.is_dir() {
            self.dirs += 1;
        } else if meta.is_file() {
            self.files += 1;
            if first_name {
                self.add_inode(meta.len());
            }
        } else {
            self.special += 1;
        }
    }

    /// Count the first name of a file of `len` bytes. A cage declares any length it likes, for as
    /// many files as it likes: a sum past what the type holds stays at its largest value, which no
    /// room covers.
    fn add_inode(&mut self, len: u64) {
        self.inodes += 1;
        self.bytes = self.bytes.saturating_add(len);
    }
}

/// Whether a directory entry is one of the names a walk is told to leave alone.
///
/// Compared as bytes, not through `to_string_lossy`. A name that is not valid UTF-8 comes back from
/// that conversion with every undecodable byte replaced by the same character, so two names that
/// are different files arrive under one string — the comparison then answers about a name neither
/// entry has. Nothing in today's `skip` lists can be reached that way (they are ASCII, and no
/// replacement sequence spells an ASCII name), which is exactly why the form is worth fixing while
/// it costs nothing: the next list added here would not come with that guarantee, and the failure
/// would be a tree quietly copied or counted with an entry missing.
fn skips(skip: &[&str], name: &std::ffi::OsStr) -> bool {
    skip.iter().any(|s| std::ffi::OsStr::new(s) == name)
}

/// Walk the tree at `root`, giving `met` each entry's path and metadata, and whether it is the first
/// name met of its inode. Entries named in `skip` are ignored at the top level only. An entry that
/// cannot be read is an error that names it: the tree is one cages write, and holds hundreds of
/// thousands of them.
fn walk(
    root: &Path,
    skip: &[&str],
    mut met: impl FnMut(&Path, &std::fs::Metadata, bool),
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![root.to_path_buf()];
    let mut first = true;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| with_path(&e, &dir))? {
            let entry = entry.map_err(|e| with_path(&e, &dir))?;
            if first && skips(skip, &entry.file_name()) {
                continue;
            }
            let path = entry.path();
            let meta = entry.metadata().map_err(|e| with_path(&e, &path))?;
            let linked = meta.is_file() && meta.nlink() > 1;
            met(
                &path,
                &meta,
                !linked || seen.insert((meta.dev(), meta.ino())),
            );
            if meta.is_dir() {
                stack.push(path);
            }
        }
        first = false;
    }
    Ok(())
}

/// Walk a tree ([`walk`]) and tally it.
pub(crate) fn census(root: &Path, skip: &[&str]) -> io::Result<Census> {
    let mut c = Census::default();
    walk(root, skip, |_, meta, first_name| c.count(meta, first_name))?;
    Ok(c)
}

/// The files of a tree that cannot be read, each inode once.
#[derive(Debug, Default)]
pub(crate) struct Unreadable {
    pub(crate) files: u64,
    /// The first met of them, [`Self::NAMED`] at most.
    pub(crate) first: Vec<PathBuf>,
}

impl Unreadable {
    /// How many of them are kept by name.
    const NAMED: usize = 5;
}

/// [`census`] of a tree about to be copied, with the files of it that cannot be read: a copy stops
/// at the first of them, whatever it wrote before, and says nothing of the next. Told in one walk,
/// since the tree holds hundreds of thousands of entries.
pub(crate) fn census_to_copy(root: &Path, skip: &[&str]) -> io::Result<(Census, Unreadable)> {
    let mut c = Census::default();
    let mut unreadable = Unreadable::default();
    // SAFETY: `getuid` only reads the caller's identity.
    let me = unsafe { libc::getuid() };
    walk(root, skip, |path, meta, first_name| {
        c.count(meta, first_name);
        if meta.is_file() && first_name && !may_read(path, meta, me) {
            unreadable.files += 1;
            if unreadable.first.len() < Unreadable::NAMED {
                unreadable.first.push(path.to_path_buf());
            }
        }
    })?;
    Ok((c, unreadable))
}

/// Whether the user `me`, who runs this process, may read the file at `path`. The owner's bit is
/// enough for a file of theirs that has it, and spares a system call for nearly every file of a
/// store; the kernel answers for the others, of the same user: `access` weighs the real one.
fn may_read(path: &Path, meta: &std::fs::Metadata, me: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    (meta.uid() == me && meta.mode() & 0o400 != 0) || crate::pathfind::access_ok(path, libc::R_OK)
}

/// What the files of a tree declare beyond what they occupy: a [`Census`] counts it, since a copy
/// may write it out.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unoccupied {
    /// All of it, each inode counted once.
    pub(crate) bytes: u64,
    /// The file that declares the most of it, its length, and what it occupies.
    pub(crate) most: PathBuf,
    pub(crate) len: u64,
    pub(crate) occupied: u64,
}

impl Unoccupied {
    /// What was `found` before, with the file at `path` added, which declares `len` bytes and
    /// occupies `occupied`: nothing changes where it occupies all it declares. The sum is bounded as
    /// [`Census::add_inode`]'s is.
    fn with(found: Option<Self>, path: &Path, len: u64, occupied: u64) -> Option<Self> {
        let hole = len.saturating_sub(occupied);
        if hole == 0 {
            return found;
        }
        let bytes = found.as_ref().map_or(0, |f| f.bytes).saturating_add(hole);
        match found {
            Some(found) if found.len - found.occupied >= hole => Some(Self { bytes, ..found }),
            _ => Some(Self {
                bytes,
                most: path.to_path_buf(),
                len,
                occupied,
            }),
        }
    }
}

/// What the files under `root` declare without occupying it, or `None` when they occupy all they
/// declare. Entries named in `skip` are left out as [`census`] leaves them.
pub(crate) fn unoccupied(root: &Path, skip: &[&str]) -> io::Result<Option<Unoccupied>> {
    use std::os::unix::fs::MetadataExt;
    let mut found = None;
    walk(root, skip, |path, meta, first_name| {
        if meta.is_file() && first_name {
            found = Unoccupied::with(found.take(), path, meta.len(), meta.blocks() * 512);
        }
    })?;
    Ok(found)
}

/// Whether `copied`, the tally of what a copy wrote, and `landed`, the one of what its destination
/// holds, both match `before`, taken of the original. `landed` is `None` where the destination held
/// something of its own, which no count can tell from the copy.
///
/// The two catch different losses: a source that changed between the two walks, and a file or a link
/// the destination did not keep. A socket is counted at the source and never carried across.
fn copy_matches(before: &Census, copied: &Census, landed: Option<&Census>) -> bool {
    copied == before
        && landed.is_none_or(|landed| {
            let carried = Census {
                special: 0,
                ..*before
            };
            *landed == carried
        })
}

/// Why [`checked_copy`] does not vouch for a copy.
#[derive(Debug)]
pub(crate) enum NotCopied {
    /// An entry could not be read or written.
    Copy(io::Error),
    /// What was written did not reach the disk.
    Disk(io::Error),
    /// The copy ran to its end, and is not the original: what it wrote, and what its destination
    /// holds, where that was counted.
    Differs(Census, Option<Census>),
}

/// Run a copy of the tree tallied in `before` and check it: `copy` writes it and tallies what it
/// wrote, `flush` puts that on the disk, and `count`, where the destination held nothing else,
/// tallies what landed there.
///
/// In that order: counted before it is flushed, a copy the disk did not take still reads whole.
pub(crate) fn checked_copy(
    before: &Census,
    copy: impl FnOnce() -> io::Result<Census>,
    flush: impl FnOnce() -> io::Result<()>,
    count: Option<impl FnOnce() -> io::Result<Census>>,
) -> Result<(), NotCopied> {
    let copied = copy().map_err(NotCopied::Copy)?;
    flush().map_err(NotCopied::Disk)?;
    let landed = count
        .map(|count| count())
        .transpose()
        .map_err(NotCopied::Copy)?;
    if copy_matches(before, &copied, landed.as_ref()) {
        Ok(())
    } else {
        Err(NotCopied::Differs(copied, landed))
    }
}

/// Copy a tree, preserving what a nix store depends on: hardlinks, symlinks, permissions and
/// modification times. Entries named in `skip` are left behind, at the top level only.
///
/// The tally returned is of what was written: a file's bytes are the ones copied, not the ones its
/// source declared, so a file that changed length since it was counted shows. An error names the
/// entry it is about.
///
/// Two details are load-bearing, and both come from what a store looks like on disk:
///
/// - **Hardlinks are re-created as hardlinks.** A store deduplicates identical files into a
///   `.links` pool — here, over 170 000 of them. Copying each name as its own file would
///   roughly double the space and defeat the deduplication the store depends on.
/// - **Directory permissions are applied last, deepest first.** A store's directories are
///   read-only (`0555`); creating them with their final mode would make writing their contents
///   impossible, so they are created writable and tightened on the way back out.
pub(crate) fn copy_tree(src: &Path, dst: &Path, skip: &[&str]) -> io::Result<Census> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let mut c = Census::default();
    // Every hardlinked file's first destination, so later names link to it instead of copying.
    let mut linked: std::collections::HashMap<(u64, u64), PathBuf> =
        std::collections::HashMap::new();
    // (destination, mode) for each directory, applied after everything is written.
    let mut dir_modes: Vec<(PathBuf, u32, Times)> = Vec::new();

    // The root of the copy is created owner-only. Every directory below it is created here too
    // and then tightened to the mode its source carried (`dir_modes`, applied on the way out), so
    // the root was the one entry whose mode came from the umask instead of from the tree being
    // copied — and it is the entry that names the volume's whole contents to a reader of its
    // parent.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dst)?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf(), true)];
    while let Some((from, to, top)) = stack.pop() {
        for entry in std::fs::read_dir(&from).map_err(|e| with_path(&e, &from))? {
            let entry = entry.map_err(|e| with_path(&e, &from))?;
            let name = entry.file_name();
            if top && skips(skip, &name) {
                continue;
            }
            let s = entry.path();
            let d = to.join(&name);
            let reading = |e: io::Error| with_path(&e, &s);
            let writing = |e: io::Error| with_path(&e, &d);
            let meta = entry.metadata().map_err(reading)?;

            if meta.is_symlink() {
                let target = std::fs::read_link(&s).map_err(reading)?;
                // The same link already there is what this would write, so it is in nobody's way.
                if std::fs::read_link(&d).is_ok_and(|there| there == target) {
                    std::fs::remove_file(&d).map_err(writing)?;
                }
                make_way(&d)?;
                std::os::unix::fs::symlink(target, &d).map_err(writing)?;
                // On the link itself: `set_mtime` passes `AT_SYMLINK_NOFOLLOW`, so this dates the
                // link rather than whatever it points at — which may be outside the tree entirely.
                set_mtime(&d, Times::of(&meta)).map_err(writing)?;
                c.symlinks += 1;
            } else if meta.is_dir() {
                // Writable for now: its contents still have to be written into it.
                refuse_link_at(&d)?;
                std::fs::create_dir_all(&d).map_err(writing)?;
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                    .map_err(writing)?;
                dir_modes.push((d.clone(), meta.mode() & 0o7777, Times::of(&meta)));
                c.dirs += 1;
                stack.push((s, d, false));
            } else if !meta.is_file() {
                // A socket, a fifo or a device cannot be copied — `std::fs::copy` fails outright on
                // one — and holds nothing once what opened it has stopped. Counted, not carried.
                c.special += 1;
            } else {
                let key = (meta.dev(), meta.ino());
                if meta.nlink() > 1 {
                    if let Some(first) = linked.get(&key) {
                        make_way(&d)?;
                        std::fs::hard_link(first, &d).map_err(writing)?;
                        c.files += 1;
                        continue;
                    }
                    linked.insert(key, d.clone());
                }
                make_way(&d)?;
                // One call reads the one and writes the other, and its error does not say which
                // of the two failed: both are named, since they are on two disks.
                let written = std::fs::copy(&s, &d).map_err(|e| {
                    let to = crate::diag::visible_path(&d);
                    reading(io::Error::new(e.kind(), format!("copying it to {to}: {e}")))
                })?;
                set_mtime(&d, Times::of(&meta)).map_err(writing)?;
                c.files += 1;
                c.inodes += 1;
                c.bytes += written;
            }
        }
    }

    // Deepest first, so tightening a parent never blocks writing into a child — and so a
    // directory's date is posed after everything written into it, each write having rewritten it.
    // The mode goes on before the date for the same ordering reason it always did; `chmod` moves a
    // directory's ctime, never its mtime, so it cannot undo what was just posed.
    dir_modes.sort_by_key(|(path, ..)| std::cmp::Reverse(path.components().count()));
    for (path, mode, times) in dir_modes {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .and_then(|()| set_mtime(&path, times))
            .map_err(|e| with_path(&e, &path))?;
    }
    Ok(c)
}

/// Refuse to write through `path` when a symbolic link stands there.
///
/// [`copy_tree`] may copy into a tree that is already there, which `sbx storage migrate --force`
/// over an occupied volume does, and a directory created or a file written through a link lands
/// wherever it points, the source's mode with it. A cage writes its project's home, which lives in
/// the data directory, so a volume that once held one can carry such a link to anywhere the user
/// can write. A directory already there is merged into and a file already there is overwritten, as
/// that `--force` asks; only a link is refused. Checked just before the write rather than held
/// across it: `sbx storage migrate` refuses to start the copy while a sandbox runs from the volume
/// or from the data directory, and asks again before it switches over, so only a sandbox launched
/// against the mount point while the copy runs could swap a link in between the two.
fn refuse_link_at(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} is a symbolic link in the destination — refusing to copy through it",
                crate::diag::visible_path(path)
            ),
        )),
        _ => Ok(()),
    }
}

/// Clear the name a file, a hard link or a symbolic link is about to be written at: a link there is
/// refused ([`refuse_link_at`]), and any other entry but a directory is removed.
///
/// Removed rather than written over, because a store's files are read-only (`0444`) and several of
/// its names share one inode: opening one to write is refused, and writing into one would change
/// the file behind every other name.
fn make_way(path: &Path) -> io::Result<()> {
    refuse_link_at(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_dir() => std::fs::remove_file(path).map_err(|e| with_path(&e, path)),
        _ => Ok(()),
    }
}

/// The two timestamps [`set_mtime`] carries across, held for an entry whose own date can only be
/// applied after something else has been written into it.
///
/// Four integers rather than the `Metadata` they come from: a store's tree has a directory for
/// every few files, the list below holds one entry per directory for the whole walk, and a `stat`
/// buffer each would be paid for a tree measured in hundreds of thousands of entries.
#[derive(Clone, Copy)]
struct Times {
    atime: i64,
    atime_nsec: i64,
    mtime: i64,
    mtime_nsec: i64,
}

impl Times {
    fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            atime: meta.atime(),
            atime_nsec: meta.atime_nsec(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        }
    }
}

/// Carry an entry's modification time across, so a copied tree is indistinguishable from the
/// original to anything that looks at timestamps.
///
/// Applied to files as they are copied, and to directories and symlinks on the way back out — a
/// directory's own mtime is rewritten by every entry created inside it, so posing it before its
/// contents are written would pose the wrong time and then lose it.
fn set_mtime(path: &Path, times: Times) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("path contains an interior NUL"))?;
    let times = [
        libc::timespec {
            tv_sec: times.atime,
            tv_nsec: times.atime_nsec,
        },
        libc::timespec {
            tv_sec: times.mtime,
            tv_nsec: times.mtime_nsec,
        },
    ];
    // SAFETY: a valid NUL-terminated path and a two-element timespec array, exactly what
    // `utimensat` reads. `AT_FDCWD` applies it to the absolute path given.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// An advisory lock held through a `.lock` file beside what it guards: an image across its
/// creation and across the whole attach-and-mount sequence, so two concurrent `init` calls cannot
/// format it together and two concurrent `up` calls cannot each attach a loop device to the same
/// bytes, or the [`ToolStore`] across a format.
struct ImageLock(#[allow(dead_code)] std::fs::File);

fn lock_image(image: &Path) -> io::Result<ImageLock> {
    // The holder is another sbx formatting the image, or attaching and mounting it through
    // `udisksctl`, which goes through polkit: an authentication prompt takes as long as the person
    // in front of it.
    lock_beside(image, IMAGE_WAIT)
}

/// What another sbx holding an image's lock may be doing: formatting it, or answering polkit.
const IMAGE_WAIT: &str = "it may be formatting it, or waiting for your authorisation";

/// What another sbx holding the tool store's lock may be doing: provisioning before its format.
const TOOL_STORE_WAIT: &str = "it may be downloading btrfs-progs";

/// The path of what sbx keeps beside `path` for as long as it works on it: its name with `suffix`
/// appended.
///
/// Appended rather than put in place of the extension, which would give `a.btrfs` and `a.img` side
/// by side one such path, and make an image that ends with `suffix` its own.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The lock file guarding `path`, an image or the tool store.
fn lock_path(path: &Path) -> PathBuf {
    beside(path, ".lock")
}

/// The directory the volume of `image` is formatted in, before it gets that name.
fn work_path(image: &Path) -> PathBuf {
    beside(image, ".seed")
}

/// Lock `path` through a `.lock` file beside it ([`lock_path`]), saying why the wait may be long
/// when another sbx holds it: `why` is what that holder may be doing.
fn lock_beside(path: &Path, why: &str) -> io::Result<ImageLock> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let lock = lock_path(path);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock)?;
    // Asked without blocking first, so a lock somebody else holds can be *named* before it is
    // waited on: a second command that simply stopped printing reads as a hang.
    //
    // The wait itself stays unbounded, and giving up would be the wrong trade: the lock is what
    // keeps two loop devices off one image, or two formats out of one tool store, and a bounded
    // wait that expired would hand the caller the very race the lock exists to prevent. What
    // changes is that the wait is announced.
    //
    // SAFETY: `flock` on a valid owned fd. `LOCK_NB` returns `EWOULDBLOCK` instead of blocking when
    // another open file description holds the lock. The fd lives in the guard, so the lock is held
    // until the guard drops.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err);
        }
        crate::diag::note(&wait_note(path, why));
        // SAFETY: as above, blocking this time now that the wait has been announced.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(ImageLock(file))
}

/// What a command waiting on another sbx's lock over `path` says, `why` naming what that one may
/// be doing.
fn wait_note(path: &Path, why: &str) -> String {
    format!(
        "another sbx is working on {} — waiting for it to finish ({why})",
        crate::diag::visible_path(path)
    )
}

/// Locate a required host program, with an error naming what it belongs to.
///
/// `udisks` is the one piece sbx genuinely cannot ship: it is a system daemon, and the polkit
/// privilege lives with it rather than with any binary.
///
/// The lookup weighs each match's owner and mode and continues past an untrusted one
/// ([`crate::store::find_trusted_on_path`]), which names the refusal on stderr as it happens. The
/// error therefore covers three causes rather than one, and points at the line that gave the
/// reason instead of restating it.
fn tool(name: &str, provided_by: &str) -> Result<PathBuf, String> {
    crate::store::find_trusted_on_path(name).ok_or_else(|| {
        format!(
            "{name} not on PATH, or refused for its ownership or mode (named above) — \
             install {provided_by}"
        )
    })
}

/// How `mkfs.btrfs` will be run.
///
/// `btrfs-progs` is not installed on every distribution, and requiring it would make creating
/// a volume depend on the host — which is exactly what sbx avoids elsewhere by shipping its
/// own `nix` and `bwrap`. So the host's copy is a shortcut, not a requirement: without one,
/// sbx provisions `btrfs-progs` into its own store.
pub(crate) enum Mkfs {
    /// Found on the host. Run directly.
    Host(PathBuf),
    /// Provisioned by sbx. A binary in a relocated store hard-codes its interpreter under
    /// `/nix/store/…`, a path the host does not have, so it runs inside a minimal bubblewrap
    /// with that store bound there — the same way sbx already drives its own mise engine.
    Owned {
        bwrap: PathBuf,
        store_nix: PathBuf,
        bin: PathBuf,
        /// The store `store_nix` lives in, removed with this value.
        _tools: ToolStore,
    },
}

/// The directory, inside the data directory, a provisioned `btrfs-progs` is built into.
const TOOL_STORE: &str = "storage-tools";

/// Where a provisioned `btrfs-progs` lives for the one format that needs it: a store of its own in
/// the data directory, held under a lock and removed when this is dropped.
///
/// Never the data directory's `store`. A `store` there reads as data that adopting a volume would
/// leave behind, so `sbx storage use` would refuse a volume over a directory holding nothing but
/// this tool; and once a volume is adopted, nothing reads or collects the directory it sits in.
/// The closure is mostly the nixpkgs source it is evaluated from, a few hundred MiB in well over a
/// hundred thousand files, which a format needs once and nothing needs after it.
///
/// Inside the data directory rather than beside the image: the binary runs from it, and the data
/// directory is the one place sbx already requires to allow that, where an `--image` may name a
/// filesystem mounted `noexec`. And the name is sbx's own there, so what a run that did not finish
/// left under it can be removed, where a directory beside an image the user named may be theirs.
pub(crate) struct ToolStore {
    dir: PathBuf,
    /// Held until the store is removed, so a second volume creation neither builds into this one
    /// nor removes it from under the format it serves.
    _lock: ImageLock,
}

impl ToolStore {
    /// Claim the tool store of the data directory `data`: wait for any other volume creation to
    /// finish with it, then clear what a run that did not finish left in it.
    fn claim(data: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data)?;
        let dir = data.join(TOOL_STORE);
        let lock = lock_beside(&dir, TOOL_STORE_WAIT)?;
        match crate::sandbox::gc::force_remove_dir_all(&dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        Ok(ToolStore { dir, _lock: lock })
    }
}

/// Remove, or in a dry run count, the tool store that a volume creation cut short left in the data
/// directory `data`: the bytes it holds, or `None` where there is none to take. That creation may
/// have been the last one, and only the next would clear it.
///
/// One whose lock is held is another creation's, and stays. It is looked for before the lock is
/// taken, which makes the lock's file, so that a data directory that never held one gets none; and
/// again under it, since the creation that held it removes it before it lets go.
pub(crate) fn sweep_tool_store(data: &Path, prune: bool) -> Option<u64> {
    let dir = data.join(TOOL_STORE);
    let there = || dir.symlink_metadata().is_ok_and(|meta| meta.is_dir());
    if !there() {
        return None;
    }
    let _held = crate::sandbox::try_flock_at(&lock_path(&dir), true).ok()??;
    if !there() {
        return None;
    }
    let bytes = crate::sandbox::gc::tree_size(&dir);
    (!prune || crate::sandbox::gc::force_remove_dir_all(&dir).is_ok()).then_some(bytes)
}

/// What a volume creation says when it cannot remove the [`ToolStore`] it formatted from. The
/// store sits in the data directory, whose path the environment spells, so it is written out.
fn tool_store_left_behind(dir: &Path, e: &io::Error) -> String {
    format!(
        "sbx: cannot remove {}: {e} — it holds only the btrfs-progs that formatted the volume",
        crate::diag::visible_path(dir)
    )
}

impl Drop for ToolStore {
    fn drop(&mut self) {
        // Best-effort: the volume is formatted whatever happens here, so a store left behind is
        // named for whoever wants the space back rather than failing what already succeeded. The
        // next volume creation clears it in any case.
        match crate::sandbox::gc::force_remove_dir_all(&self.dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                crate::diag::error(&tool_store_left_behind(&self.dir, &e));
            }
            _ => {}
        }
    }
}

impl Mkfs {
    /// A one-line description of where this came from, for the caller to report.
    pub(crate) fn origin(&self) -> &'static str {
        match self {
            Mkfs::Host(_) => "host btrfs-progs",
            Mkfs::Owned { .. } => "sbx's own btrfs-progs",
        }
    }
}

/// The channel the provisioned `btrfs-progs` is built from: whatever the data directory's lock
/// already records, and only failing that the default — pinned in the tool store's own lock.
///
/// `<data>/nixpkgs.lock` is what a launch naming no app resolves the base userland from, and the
/// seed an app's own lock takes its first revision from. The helper follows it without ever
/// writing it: the target lives in `tools`, takes the source `data` records, and is seeded from
/// `data`'s revision, so a lock that exists resolves without the network and builds the helper
/// against the channel everything else on the host already uses. Passing `None` as the source
/// would name the default rolling channel, which a lock recording a global `nixpkgs` override does
/// not match: the seed would not apply, and the helper would come from another channel than the
/// installation's. A fresh installation has no lock: the default is resolved into the tool store's
/// lock alone, so creating a volume pins no channel for the data directory.
fn mkfs_lock_target(
    tools: &crate::store::Layout,
    data: &crate::store::Layout,
) -> crate::store::LockTarget {
    let locked = crate::store::read_global_lock(data).map(|(source, _)| source);
    crate::store::LockTarget::global(tools, locked.as_deref()).seeded_from_global(data)
}

/// Find `mkfs.btrfs`, provisioning it if the host has none.
///
/// Only ever needed to *create* a volume. Using one needs no `btrfs` binary at all —
/// compression rides an extended attribute and space accounting an ioctl.
///
/// A provisioned one is built into the [`ToolStore`], engines included, and goes with it. The
/// data directory keeps only that store's lock file: its `store` is never touched, and its channel
/// lock is read, never written.
pub(crate) fn resolve_mkfs() -> Result<Mkfs, String> {
    // The host copy is a shortcut, so a match that fails the owner/mode check is not an error
    // here: it is skipped like any other, and nothing usable falls through to provisioning sbx's
    // own `btrfs-progs` below — the path a host without `btrfs-progs` already takes.
    if let Some(host) = crate::store::find_trusted_admin_tool("mkfs.btrfs") {
        return Ok(Mkfs::Host(host));
    }
    let data = crate::store::Layout::from_env()
        .ok_or_else(|| "cannot locate sbx's data directory".to_string())?;
    // Owned from here, so every way out below removes what was provisioned so far.
    let tools = ToolStore::claim(data.data_dir())
        .map_err(|e| format!("cannot prepare a store for btrfs-progs: {e}"))?;
    let layout = crate::store::Layout::tool_store(&tools.dir);
    let nix = crate::store::resolve_nix(Some(&layout)).ok_or_else(|| {
        "no mkfs.btrfs on this host, and no nix to provision one with".to_string()
    })?;
    let bwrap = crate::store::resolve_bwrap(Some(&layout))
        .map(|c| c.path)
        .ok_or("no mkfs.btrfs on this host, and no bubblewrap to run a provisioned one")?;
    let nixpkgs = mkfs_lock_target(&layout, &data)
        .resolve(&nix, &layout)
        .map_err(|e| format!("cannot resolve the nixpkgs channel: {e}"))?;
    let gcroot = layout.data_dir().join("btrfs-progs");
    let logical = crate::store::provision(
        &nix,
        &layout,
        &gcroot,
        &nixpkgs,
        "btrfs-progs",
        "bin/mkfs.btrfs",
    )
    .map_err(|e| format!("cannot provision btrfs-progs: {e}"))?;
    Ok(Mkfs::Owned {
        bwrap,
        store_nix: layout.store_dir().join("nix"),
        bin: logical.join("bin/mkfs.btrfs"),
        _tools: tools,
    })
}

/// How many copies of each metadata block the new filesystem writes.
///
/// `mkfs.btrfs` defaults to `DUP` on a single device, which writes every metadata block twice so a
/// block that goes bad is repaired from its twin. The volume defaults to `Single` instead: its two
/// copies would land in the same image file on the same disk, where an SSD may merge them anyway,
/// and they cost a metadata-sized share of the volume. `Dup` remains available for whoever prefers
/// the redundancy. The profile is always passed explicitly, so the result never depends on the
/// default of whichever `btrfs-progs` performs the format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MetadataProfile {
    /// One copy of each metadata block. `-m single` also makes the system block group single.
    #[default]
    Single,
    /// Two copies of each metadata block, on the same device.
    Dup,
}

impl MetadataProfile {
    /// The value `mkfs.btrfs -m` takes for this profile.
    fn mkfs_arg(self) -> &'static str {
        match self {
            MetadataProfile::Single => "single",
            MetadataProfile::Dup => "dup",
        }
    }
}

/// Build the command that formats `image`, taking its root's ownership from `seed`. A caged one
/// holds the descriptors its bwrap reads, and hands them to that exec.
pub(crate) fn mkfs_command(
    mkfs: &Mkfs,
    image: &Path,
    seed: &Path,
    label: &str,
    metadata: MetadataProfile,
) -> Result<Command, String> {
    let args: Vec<OsString> = vec![
        OsString::from("-q"),
        OsString::from("-m"),
        OsString::from(metadata.mkfs_arg()),
        OsString::from("-L"),
        OsString::from(label),
        OsString::from("--rootdir"),
        seed.as_os_str().to_os_string(),
        // Options end before the one positional, so an image path beginning with `-` is a path.
        OsString::from("--"),
        image.as_os_str().to_os_string(),
    ];
    match mkfs {
        // The host's own tool, run as the user runs it: there is no cage here to harden.
        Mkfs::Host(path) => {
            let mut c = Command::new(path);
            c.args(args);
            Ok(c)
        }
        Mkfs::Owned {
            bwrap,
            store_nix,
            bin,
            ..
        } => {
            use crate::sandbox::{Mount, NetPolicy, SandboxSpec};
            // The tool store at `/nix`, which backs the binary's interpreter, and a minimal root.
            let mut mounts = crate::sandbox::store_tool_mounts(store_nix);
            // The seed is read; the image's directory is written. Each is bound at its own
            // path so the arguments below stay valid inside.
            //
            // The order is load-bearing. The seed lives beside the image, so it is *inside* the
            // directory bound here, and bwrap applies binds in argv order: a writable parent emitted
            // after the seed's read-only bind would mount straight over it, and hand mkfs a writable
            // seed. The narrower mount lands last.
            if let Some(parent) = image.parent() {
                mounts.push(Mount::Bind {
                    src: parent.to_path_buf(),
                    dest: parent.to_path_buf(),
                });
            }
            mounts.push(Mount::RoBind {
                src: seed.to_path_buf(),
                dest: seed.to_path_buf(),
            });
            let mut cmd = vec![bin.as_os_str().to_os_string()];
            cmd.extend(args);
            // The network is unshared: formatting reaches nothing. Every path the command names is
            // absolute, so the working directory is the root.
            let spec = SandboxSpec::new(
                PathBuf::from("/"),
                mounts,
                Vec::new(),
                NetPolicy::Isolated,
                cmd,
            )
            .map_err(|e| format!("cannot build the mkfs cage: {e:?}"))?
            .with_cage_slug("mkfs".to_string());
            // The step every cage goes through, which compiles the mandatory syscall filters.
            crate::sandbox::argv::compose(bwrap, &spec)
                .map(crate::sandbox::argv::CageCommand::into_command)
                .map_err(|e| format!("cannot build the mkfs cage: {e}"))
        }
    }
}

/// Run a command, returning its stdout, or its stderr as the error.
fn run(cmd: &mut Command) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("cannot run {:?}: {e}", cmd.get_program()))?;
    if !out.status.success() {
        // On one line: the program's output is its own, and a line break in it would start a line
        // that reads as sbx's.
        let err = crate::diag::one_line(&String::from_utf8_lossy(&out.stderr));
        let err = if err.is_empty() {
            crate::diag::one_line(&String::from_utf8_lossy(&out.stdout))
        } else {
            err
        };
        return Err(format!("{:?} failed: {err}", cmd.get_program()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Why no volume can be created at `image`, or `None` when the path is free: a file is there, or a
/// loop device still carries the deleted one that was.
pub(crate) fn taken(image: &Path) -> Option<String> {
    let shown = crate::diag::visible_path(image);
    match state(image) {
        Ok(State::Absent) => None,
        Ok(State::Detached) => Some(format!(
            "{shown} already exists — remove it first, or pass another path"
        )),
        // Removed as it is, the file would go on living in the device, out of sight.
        Ok(State::Attached { .. } | State::Mounted { .. }) => Some(format!(
            "{shown} already exists, and its volume is in use — pass another path, or release it \
             with `sbx storage down --image {}` before you remove it",
            crate::config::manage::path_word(image)
        )),
        Err(e) => Some(e.to_string()),
    }
}

/// Give the image formatted at `from` the name it was created for, in one step.
///
/// The name is taken by an empty file of this call's own, which the rename then replaces: a rename
/// alone would replace an image that appeared since the path was found free, and what it held.
fn publish_image(from: &Path, image: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(image)
        .map_err(|e| format!("cannot create image: {e}"))?;
    std::fs::rename(from, image).map_err(|e| {
        let _ = std::fs::remove_file(image);
        format!("cannot create image: {e}")
    })
}

/// Create the volume: a sparse image carrying an empty btrfs filesystem whose root belongs to
/// the invoking user, its metadata written as `metadata` says. Refuses to touch an existing image,
/// so it can never destroy a store.
pub(crate) fn init(
    image: &Path,
    size_bytes: u64,
    label: &str,
    metadata: MetadataProfile,
    mkfs: &Mkfs,
) -> Result<(), String> {
    check_label(label)?;
    // Under a provisioned mkfs this process already holds the tool store's lock, and an image at
    // the tool store's own path locks through that same file: the lock below would wait on this
    // process forever. Asked first, since that path then holds the tool store, which the existence
    // check would otherwise report as an image to remove.
    if let Mkfs::Owned { _tools: tools, .. } = mkfs
        && lock_path(image) == lock_path(&tools.dir)
    {
        return Err(format!(
            "{} is where sbx provisions the btrfs-progs that formats a volume — pass another path",
            crate::diag::visible_path(image)
        ));
    }
    if let Some(why) = taken(image) {
        return Err(why);
    }
    // Owner-only, like every other directory this crate makes, rather than what the umask gives:
    // they name the image, the whole data directory once adopted. One that exists is left as it is.
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    if let Some(parent) = image.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("cannot create {}: {e}", crate::diag::visible_path(parent)))?;
    }
    // Held until the image is formatted or refused, so a second `init` of the same image waits for
    // this one and then finds the image, rather than meeting the seed this one formats from. Asked
    // again once held, for that second `init`'s sake. Dropped on return: a caller that goes on to
    // mount the image takes the same lock in `up`.
    let _lock = lock_image(image)
        .map_err(|e| format!("cannot lock {}: {e}", crate::diag::visible_path(image)))?;
    if let Some(why) = taken(image) {
        return Err(why);
    }

    // The volume is formatted in a directory of its own beside the image, and gets its name once it
    // is one: a format cut short leaves this directory, and no half-formatted image for `state` to
    // take for a volume.
    //
    // It is created here or not used at all. A directory already at that name sits beside an image
    // path the user chose, so it may be theirs, and is not emptied.
    let work = work_path(image);
    // Owner-only, like every other directory this crate makes.
    let owned = |dir: &Path| std::fs::DirBuilder::new().mode(0o700).create(dir);
    owned(&work).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => format!(
            "{} already exists — a volume is formatted in a directory of that name that sbx \
             creates itself; move it aside, or remove it if a format that did not finish left it",
            crate::diag::visible_path(&work)
        ),
        _ => format!("cannot create {}: {e}", crate::diag::visible_path(&work)),
    })?;
    // The new filesystem's root is made after this directory, its owner and mode included, and
    // every byte it held would be copied into the volume.
    let seed = work.join("root");
    let forming = work.join("image");

    // Sparse: the file declares its size but occupies only what gets written.
    //
    // `create_new` + `mode(0o600)` rather than `File::create`, on two counts. The mode: this one
    // file *is* the whole data directory once the volume is adopted — the shared nix store,
    // every project's home and runtime tree, `apt-keys/`, session state — and `File::create`
    // takes `0666 & ~umask`, so under the near-universal `umask 022` it landed `0644` and any
    // other local account could read every byte of it by loop-mounting a copy. Every other
    // creation site here refuses to trust the umask for far less: `lock_image` passes
    // `mode(0o600)` for a file that holds nothing but an flock, and `store::ensure` builds
    // `0700` "so a loose umask never leaves a world-readable window between creation and
    // tightening". Tightening later would not help either — the image is read as raw bytes on
    // the host, not through the mount.
    //
    // `create_new` there and in `publish_image` is what makes this function's own promise —
    // "Refuses to touch an existing image, so it can never destroy a store" — hold as stated. The
    // checks above are separate reads, so an image can appear after them; they stay for the message
    // they give.
    let format = || {
        owned(&seed)
            .map_err(|e| format!("cannot create {}: {e}", crate::diag::visible_path(&seed)))?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&forming)
            .map_err(|e| format!("cannot create image: {e}"))?;
        file.set_len(size_bytes)
            .map_err(|e| format!("cannot size image: {e}"))?;
        drop(file);
        let mut cmd = mkfs_command(mkfs, &forming, &seed, label, metadata)?;
        run(&mut cmd)?;
        publish_image(&forming, image)
    };
    let made = format();
    // Not recursive: the two entries are this call's, and removing anything else that landed in the
    // directory is not.
    let _ = std::fs::remove_file(&forming);
    let _ = std::fs::remove_dir(&seed);
    let _ = std::fs::remove_dir(&work);
    made
}

/// Why a `udisksctl mount` gives no mount point, which decides what there is to undo.
#[derive(Debug, PartialEq, Eq)]
enum NotMounted {
    /// It was refused, and the volume is not mounted.
    Refused(String),
    /// It succeeded, and what it answered names no mount point.
    Unread(String),
}

/// Where the volume is mounted once `udisksctl mount` has given `answer`, `now` reading the state of
/// its image.
///
/// A refusal is weighed against the state rather than its message: a desktop mounts by itself a loop
/// device its user attaches, and one that comes first has the mount asked for here refused over a
/// volume that is up.
fn mounted_at(
    answer: Result<String, String>,
    now: impl FnOnce() -> io::Result<State>,
) -> Result<PathBuf, NotMounted> {
    match answer {
        Ok(out) => parse_mount(&out).ok_or_else(|| {
            NotMounted::Unread(format!(
                "cannot read the mount point from: {}",
                crate::diag::one_line(&out)
            ))
        }),
        Err(refused) => match now() {
            Ok(State::Mounted { mount_point, .. }) => Ok(mount_point),
            _ => Err(NotMounted::Refused(refused)),
        },
    }
}

/// Where `loop_dev` is mounted, and with which options, as this process's mount table shows it
/// once udisks has reported mounting it at `reported`.
///
/// The table, not udisks' report, answers. It is what [`state`] reads on every later call, so the
/// path handed back now is the one every later command gets, byte for byte, where the report comes
/// through `udisksctl`'s text output and loses a path that is not UTF-8. And it is the proof that
/// the mount reached this process at all: udisks mounts in the mount namespace its daemon runs in,
/// and a process whose namespace that mount does not propagate into sees at most the directory
/// beneath it, where whatever is written lands instead of in the volume, on the `/run` tmpfs. A
/// device the table does not show is therefore an error rather than a mount point.
fn mounted_here(
    loop_dev: &str,
    mountinfo: &[u8],
    reported: &Path,
) -> Result<(PathBuf, String), String> {
    mount_of(loop_dev, mountinfo).ok_or_else(|| {
        // The device is read from udisks' report when this call attached it, so it is written out
        // as the mount point is.
        format!(
            "udisks reports {} mounted at {}, but this process's mount table does not show it, so \
             sbx would write beside the volume rather than into it — run sbx in the mount \
             namespace udisks mounts in",
            crate::diag::visible(loop_dev),
            crate::diag::visible_path(reported)
        )
    })
}

/// What `up` says when the volume it mounted refuses compression. The mount point is named after
/// the label whoever made the image chose, so it is written out.
fn compression_refused(mount_point: &Path, e: &io::Error) -> String {
    format!(
        "sbx: could not enable compression on {}: {e}",
        crate::diag::visible_path(mount_point)
    )
}

/// Attach and mount the volume, and return where it landed. Idempotent: an already-mounted
/// volume is reported, not mounted twice.
pub(crate) fn up(image: &Path) -> Result<Up, String> {
    let lock = lock_image(image)
        .map_err(|e| format!("cannot lock {}: {e}", crate::diag::visible_path(image)))?;
    // Before anything else, so a mount that goes on to fail leaves the image narrowed all the same.
    narrow_image(image);
    let udisks = tool("udisksctl", "udisks2")?;
    bring_up(
        image,
        &|| state(image),
        &|args| run(Command::new(&udisks).args(args)),
        &|| std::fs::read("/proc/self/mountinfo"),
        || {
            // The lock goes first: `down` takes the same one, and `flock` on a second open of the
            // file would block against this call's own hold.
            drop(lock);
            let _ = down(image);
        },
    )
}

/// [`up`] once the image is locked: `now` reads its state, `udisks` runs `udisksctl` with the
/// arguments it is given, `mounts` reads the table of this process's mounts, and `undo` takes down
/// a volume this call mounted and must not hand back.
fn bring_up(
    image: &Path,
    now: &dyn Fn() -> io::Result<State>,
    udisks: &dyn Fn(&[&std::ffi::OsStr]) -> Result<String, String>,
    mounts: &dyn Fn() -> io::Result<Vec<u8>>,
    undo: impl FnOnce(),
) -> Result<Up, String> {
    let on = |verb: &str, dev: &str| udisks(&[verb.as_ref(), "-b".as_ref(), dev.as_ref()]);

    // Whether this call attached the loop device, and so is the one to release it if the mount
    // it goes on to make fails or has to be undone.
    let (loop_dev, attached_here) = match now().map_err(|e| e.to_string())? {
        State::Absent => {
            return Err(format!(
                "{} does not exist",
                crate::diag::visible_path(image)
            ));
        }
        State::Mounted {
            mount_point,
            options,
            ..
        } => return usable(mount_point, &options),
        State::Attached { loop_dev } => (loop_dev, false),
        State::Detached => {
            let out = udisks(&["loop-setup".as_ref(), "-f".as_ref(), image.as_os_str()])?;
            let loop_dev = parse_loop_setup(&out).ok_or_else(|| {
                format!(
                    "cannot read the loop device from: {}",
                    crate::diag::one_line(&out)
                )
            })?;
            (loop_dev, true)
        }
    };

    // What this call did to the device is undone on the way out of a failure: udisks attaches a
    // loop device without autoclear, so one nothing releases stays attached until `down`. Through
    // udisks by device rather than through `down`, which goes by the state this process reads.
    // Best-effort: the refusal stands either way.
    let release = || {
        if attached_here {
            let _ = on("loop-delete", &loop_dev);
        }
    };
    let unmount_and_release = || {
        let _ = on("unmount", &loop_dev);
        release();
    };
    // The lock is beside the name of the image, so it keeps off no one who attaches the image by
    // another of its names, nor another tool. Whoever sees two devices lets go of its own.
    if attached_here && let Err(e) = now() {
        release();
        return Err(e.to_string());
    }
    let reported = match mounted_at(on("mount", &loop_dev), now) {
        Ok(reported) => reported,
        // Nothing is mounted: only the loop device goes.
        Err(NotMounted::Refused(why)) => {
            release();
            return Err(why);
        }
        Err(NotMounted::Unread(why)) => {
            unmount_and_release();
            return Err(why);
        }
    };

    // A volume mounted `noexec` would host a store whose binaries cannot run — a failure that
    // surfaces far from its cause, so it is caught here rather than at the first launch.
    //
    // Undone before refusing. Returning `Err` on a mount this call had just made left the volume up,
    // and the two `State::Mounted` arms then handed that same mount point back to every later
    // call — so the guard fired once and was never reachable again. `down` is best-effort: if it
    // cannot undo the mount the refusal still stands, and the arms above now refuse it too.
    // Read errors are fatal here for the reason [`state`] states, and the options checked are the
    // ones of the mount this process sees, which [`mounted_here`] requires to exist.
    let mountinfo = mounts().map_err(|e| {
        unmount_and_release();
        format!("cannot read /proc/self/mountinfo: {e}")
    })?;
    let (mount_point, options) = match mounted_here(&loop_dev, &mountinfo, &reported) {
        Ok(found) => found,
        Err(e) => {
            // `down` would not unmount here: the state this process reads shows the device
            // attached but not mounted.
            unmount_and_release();
            return Err(e);
        }
    };
    let up = match usable(mount_point, &options) {
        Ok(up) => up,
        Err(refused) => {
            undo();
            return Err(refused);
        }
    };

    // Best-effort: an uncompressed volume is a working volume, just a larger one.
    if let Err(e) = set_compression(&up.at, "zstd") {
        crate::diag::error(&compression_refused(&up.at, &e));
    }
    Ok(up)
}

/// Unmount the volume and release its loop device: whether there was anything to release.
pub(crate) fn down(image: &Path) -> Result<bool, String> {
    let _lock = lock_image(image)
        .map_err(|e| format!("cannot lock {}: {e}", crate::diag::visible_path(image)))?;
    let udisks = tool("udisksctl", "udisks2")?;
    take_down(
        || state(image),
        |loop_dev| run(Command::new(&udisks).arg("unmount").arg("-b").arg(loop_dev)).map(|_| ()),
        |loop_dev| release_loop(&udisks, loop_dev),
        RELEASE_CHECKS,
        RELEASE_PAUSE,
    )
    .map_err(|stands| match stands {
        Standing::NoImage => format!("{} does not exist", crate::diag::visible_path(image)),
        Standing::Because(why) => why,
    })
}

/// How many times a volume is found still up, or its device still attached, before that stands.
const RELEASE_CHECKS: u32 = 10;

/// How long to wait between two of those reads.
const RELEASE_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);

/// Release through udisks a loop device [`state`] has just found attached, unless it goes by itself.
fn release_loop(udisks: &Path, loop_dev: &str) -> Result<(), String> {
    let name = loop_dev.strip_prefix("/dev/").unwrap_or(loop_dev);
    let sysfs = Path::new("/sys/block").join(name).join("loop");
    let read = |name: &str| std::fs::read(sysfs.join(name)).ok();
    if goes_by_itself(read, RELEASE_CHECKS, RELEASE_PAUSE) {
        return Ok(());
    }
    run(Command::new(udisks)
        .arg("loop-delete")
        .arg("-b")
        .arg(loop_dev))
    .map(|_| ())
}

/// Whether a loop device lets go of its file without being asked, which is waited for: `checks`
/// reads of it, `pause` apart. `read` answers what the kernel says of the device under a name, or
/// `None` once it is not there. One that is not there has gone already, which holds only of a device
/// that was read there before.
///
/// A desktop that mounts a loop device by itself sets autoclear on it, and the kernel then detaches
/// it once it is unmounted. Asked to release one that has just gone, udisks no longer knows whose it
/// was, and has the user authenticate as an administrator to release another's: a dialog over
/// nothing. A device without autoclear is answered for at once, and one that stays attached all the
/// same is left to be released. The two names are read one after the other, and a device can go in
/// between: one with no autoclear to read is asked for its file again before it is said to have none.
fn goes_by_itself(
    mut read: impl FnMut(&str) -> Option<Vec<u8>>,
    checks: u32,
    pause: std::time::Duration,
) -> bool {
    let carried = read("backing_file");
    for _ in 0..checks {
        // Another file there is another attachment, made since.
        if carried.is_none() || read("backing_file") != carried {
            return true;
        }
        if read("autoclear").is_none_or(|flag| flag.trim_ascii() != b"1") {
            return read("backing_file") != carried;
        }
        std::thread::sleep(pause);
    }
    false
}

/// Why [`take_down`] did not leave the image detached.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// There is no image at the path.
    NoImage,
    /// What a step was refused for, or what still holds the volume.
    Because(String),
}

/// Unmount a volume and release its loop device, through `unmount` and `delete`, each given the
/// device. `now` reads the state of the image, and nothing but [`State::Detached`] is success.
///
/// The state is read again after each unmount that went through and after the release, whatever it
/// answered, since neither settles it:
///
/// - A desktop mounts by itself a loop device its user attaches, and can do so between the two
///   steps. `loop-delete` succeeds all the same, over a device the kernel then keeps for as long as
///   it is mounted. That mount is undone like the first, and the device goes with it.
/// - `loop-delete` can fail with "No such device or address" over a device that is already gone,
///   which is what was asked for.
///
/// The release is asked for once: a refusal can be the user's own, who declined to authenticate.
/// After it the state is read up to `checks` times, `pause` apart, while the release may still be
/// under way. That rests on [`state`] answering [`State::Detached`] only when no loop device backs
/// the image, and an error when it cannot tell.
fn take_down(
    mut now: impl FnMut() -> io::Result<State>,
    mut unmount: impl FnMut(&str) -> Result<(), String>,
    mut delete: impl FnMut(&str) -> Result<(), String>,
    checks: u32,
    pause: std::time::Duration,
) -> Result<bool, Standing> {
    let mut deleted: Option<Result<(), String>> = None;
    let mut left = checks;
    let mut was_up = false;
    loop {
        let found = now();
        was_up |= matches!(found, Ok(State::Mounted { .. } | State::Attached { .. }));
        let holds = match found {
            Ok(State::Detached) => return Ok(was_up),
            Ok(State::Absent) => return Err(Standing::NoImage),
            Ok(State::Mounted { loop_dev, .. }) if left > 0 => {
                left -= 1;
                unmount(&loop_dev).map_err(Standing::Because)?;
                continue;
            }
            Ok(State::Mounted { mount_point, .. }) => format!(
                "the volume is still mounted at {}: another program mounts it again each time it \
                 is unmounted",
                crate::diag::visible_path(&mount_point)
            ),
            Ok(State::Attached { loop_dev }) => {
                if deleted.is_none() {
                    deleted = Some(delete(&loop_dev));
                    continue;
                }
                format!(
                    "{} still carries the volume: another program holds it open",
                    crate::diag::visible(&loop_dev)
                )
            }
            Err(e) => e.to_string(),
        };
        let Some(answer) = &deleted else {
            return Err(Standing::Because(holds));
        };
        if left == 0 {
            return Err(Standing::Because(answer.clone().err().unwrap_or(holds)));
        }
        left -= 1;
        std::thread::sleep(pause);
    }
}

/// The host bytes the image actually occupies, as opposed to the size it declares.
pub(crate) fn image_bytes(image: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(image).ok().map(|m| m.blocks() * 512)
}

/// The size the image declares to the filesystem inside it.
pub(crate) fn image_capacity(image: &Path) -> Option<u64> {
    std::fs::metadata(image).ok().map(|m| m.len())
}

/// The kind of filesystem a directory sits on, insofar as it bears on whether an encapsulated
/// volume would help. The distinction that matters is copy-on-write: a volume's whole value —
/// compression and block sharing — a copy-on-write filesystem already provides, so wrapping one
/// inside a loop-mounted image would add a layer without adding a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsKind {
    /// btrfs — already copy-on-write, and what a volume itself is.
    Btrfs,
    /// ZFS — copy-on-write.
    Zfs,
    /// bcachefs — copy-on-write.
    Bcachefs,
    /// ext2/3/4 — a fixed inode table, the classic case a volume relieves.
    Ext,
    /// XFS — dynamic inodes and, with `reflink=1` (the `mkfs.xfs` default), block sharing too;
    /// but no compression, which is what a volume adds there.
    Xfs,
    /// A RAM-backed filesystem; nothing persistent lives here.
    Tmpfs,
    /// Anything else, kept as its magic so an unrecognized one is still named.
    Other(u32),
}

impl FsKind {
    /// Whether the filesystem is already copy-on-write, so an encapsulated volume would only
    /// duplicate what it offers.
    pub(crate) fn is_cow(self) -> bool {
        matches!(self, FsKind::Btrfs | FsKind::Zfs | FsKind::Bcachefs)
    }

    /// Whether nothing stored here survives a reboot — a data directory's real problem, and one
    /// no volume addresses.
    pub(crate) fn is_ephemeral(self) -> bool {
        matches!(self, FsKind::Tmpfs)
    }

    /// Whether a file here can occupy fewer blocks than it contains, which decides how to read an
    /// image that appears smaller than the data inside it (see [`reclaimable_bytes`]).
    ///
    /// An unrecognised filesystem counts as one that might, so an unknown case falls through to
    /// "no answer" rather than to a confident figure. Kept apart from [`FsKind::is_cow`] on
    /// purpose: that one decides whether to *offer a volume*, and the two questions would only
    /// coincide by accident.
    pub(crate) fn may_compress(self) -> bool {
        match self {
            FsKind::Btrfs | FsKind::Zfs | FsKind::Bcachefs | FsKind::Other(_) => true,
            FsKind::Ext | FsKind::Xfs | FsKind::Tmpfs => false,
        }
    }

    /// A short human name.
    pub(crate) fn name(self) -> String {
        match self {
            FsKind::Btrfs => "btrfs".to_string(),
            FsKind::Zfs => "zfs".to_string(),
            FsKind::Bcachefs => "bcachefs".to_string(),
            FsKind::Ext => "ext4".to_string(),
            FsKind::Xfs => "xfs".to_string(),
            FsKind::Tmpfs => "tmpfs".to_string(),
            FsKind::Other(m) => format!("an unrecognized filesystem (0x{m:08x})"),
        }
    }
}

/// Classify the filesystem holding `path` by its superblock magic. `None` when the path cannot
/// be statted — it does not exist, or the call fails.
pub(crate) fn fs_kind(path: &Path) -> Option<FsKind> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statfs` is integer counters and an `fsid_t` of integers, so all-zero is a valid
    // value; the call below overwrites it before `f_type` is read.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid NUL-terminated path and a zeroed struct the call fills in.
    if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some(match superblock_magic(&st) {
        0x9123_683E => FsKind::Btrfs,
        0x2FC1_2FC1 => FsKind::Zfs,
        0xCA45_1A4E => FsKind::Bcachefs,
        0xEF53 => FsKind::Ext,
        0x5846_5342 => FsKind::Xfs,
        0x0102_1994 => FsKind::Tmpfs,
        other => FsKind::Other(other),
    })
}

/// The superblock magic of the filesystem that holds the open file `fd`, read as [`fs_kind`] reads
/// it for a path. `None` when the call fails.
pub(crate) fn fs_magic_of(fd: std::os::fd::BorrowedFd<'_>) -> Option<u32> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: `statfs` is integer counters and an `fsid_t` of integers, so all-zero is a valid
    // value; the call below overwrites it before `f_type` is read.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a zeroed struct the call fills in.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
        return None;
    }
    Some(superblock_magic(&st))
}

/// The magic in `st`, a 32-bit constant: masking to 32 bits makes the comparison identical whether
/// `f_type` is signed (glibc) or unsigned (musl).
fn superblock_magic(st: &libc::statfs) -> u32 {
    (st.f_type as u64 & 0xffff_ffff) as u32
}

/// The filesystem holding `path`, or — if it does not exist yet — the nearest ancestor that
/// does. The data directory may be absent on a first run, but the filesystem it will live on is
/// already there, and that is what decides whether a volume is worth it.
pub(crate) fn fs_kind_of_nearest(path: &Path) -> Option<FsKind> {
    nearest_existing(path).and_then(fs_kind)
}

/// The nearest ancestor of `path` that can be statted — `path` itself when it exists. Exposed
/// alongside [`fs_kind_of_nearest`] so a caller that also wants to *measure* something about that
/// filesystem measures it on the very directory whose kind was read, never on a different one.
fn nearest_existing(path: &Path) -> Option<&Path> {
    let mut p = path;
    loop {
        if fs_kind(p).is_some() {
            return Some(p);
        }
        p = p.parent()?;
    }
}

/// Whether `path` (or, if it does not exist yet, its nearest existing ancestor) sits on
/// btrfs — the one filesystem where the inherited `btrfs.compression` attribute
/// [`set_compression`] relies on can exist. Callers scope btrfs-specific accommodations
/// (nix must leave that attribute in place) to where they can matter at all.
pub(crate) fn on_btrfs(path: &Path) -> bool {
    matches!(fs_kind_of_nearest(path), Some(FsKind::Btrfs))
}

/// Whether the running kernel can mount btrfs.
///
/// `/proc/filesystems` lists only what is built in or already loaded, so a host where btrfs is
/// an unloaded module would look incapable there. The module file under the running kernel's
/// tree is the second signal, so a desktop that simply has not mounted btrfs yet — the very
/// audience a volume is for — is still recognized. Kept advisory rather than a hard gate: a
/// mount autoloads the module, so a false negative costs a recommendation, never a refusal.
fn kernel_supports_btrfs() -> bool {
    let listed = std::fs::read_to_string("/proc/filesystems")
        .map(|t| {
            t.lines()
                .any(|l| l.split_whitespace().last() == Some("btrfs"))
        })
        .unwrap_or(false);
    if listed {
        return true;
    }
    // A loadable module under the running kernel's release directory.
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|rel| Path::new(&format!("/lib/modules/{}/kernel/fs/btrfs", rel.trim())).exists())
        .unwrap_or(false)
}

/// What the host offers for an encapsulated volume, probed cheaply so a caller can decide
/// whether it can be mounted, whether it is worth recommending, or why neither.
///
/// The fields separate the reliably-detectable hard requirements (a loop device and the udisks
/// daemon) from the advisory ones (kernel btrfs, which autoloads; the session kind, which only
/// bears on whether udisks mounts without a password; a WSL kernel, where sbx counts on no such
/// mount). That split is deliberate: the hard set gates `up`, while the advisory set only steers a
/// recommendation.
#[derive(Debug, Clone)]
pub(crate) struct Preflight {
    /// The kernel can mount btrfs (built in, loaded, or a loadable module).
    pub(crate) kernel_btrfs: bool,
    /// Loop devices are available (`/dev/loop-control` is present).
    pub(crate) loop_control: bool,
    /// `udisksctl` is on `PATH` — the daemon that performs the unprivileged loop-attach and
    /// mount, and where the polkit privilege lives.
    pub(crate) udisks: bool,
    /// The filesystem the data directory sits on, or will.
    pub(crate) host_fs: Option<FsKind>,
    /// Whether that filesystem shares blocks between files, *measured* by attempting one —
    /// consulted only where [`FsKind`] does not settle the question, so the recognized
    /// filesystems cost no I/O and carry `None` here.
    pub(crate) shares_blocks: Option<bool>,
    /// A remote session (`$SSH_CONNECTION`/`$SSH_TTY` set), under which udisks' polkit rule
    /// asks for administrator authentication and so cannot mount unattended.
    pub(crate) remote_session: bool,
    /// The kernel is a WSL one, where sbx counts on no mount without administrator authentication,
    /// and neither adopts a volume by itself nor advises one.
    pub(crate) wsl: bool,
}

/// Whether this is a remote session, under which udisks' polkit rule demands administrator
/// authentication and so cannot mount a volume unattended.
///
/// Detected from the SSH environment, and pure over its inputs so the decision is testable
/// without a live remote session. The mount *refusal* it feeds only manifests over a genuine
/// SSH/inactive session and cannot be exercised from a locally active one — this predicate is
/// the seam that is testable.
fn is_remote_session(
    ssh_connection: Option<&std::ffi::OsStr>,
    ssh_tty: Option<&std::ffi::OsStr>,
) -> bool {
    ssh_connection.is_some() || ssh_tty.is_some()
}

/// [`is_remote_session`], of the session this process was started in.
pub(crate) fn in_remote_session() -> bool {
    is_remote_session(
        std::env::var_os("SSH_CONNECTION").as_deref(),
        std::env::var_os("SSH_TTY").as_deref(),
    )
}

/// Whether the kernel offers loop devices, which a volume is attached to.
fn has_loop_control() -> bool {
    Path::new("/dev/loop-control").exists()
}

/// The lookup `tool` performs, so this cannot report a `udisksctl` the loop-attach would then
/// refuse.
fn has_udisks() -> bool {
    crate::store::find_trusted_on_path("udisksctl").is_some()
}

/// What a host with or without `loop_control` and `udisks` lacks to mount a volume.
fn blocker(loop_control: bool, udisks: bool) -> Option<String> {
    let mut missing = Vec::new();
    if !loop_control {
        missing.push("loop devices are unavailable (/dev/loop-control)");
    }
    if !udisks {
        missing.push("udisksctl is not installed (part of udisks2)");
    }
    (!missing.is_empty()).then(|| missing.join("; "))
}

/// [`Preflight::mount_blocker`] for this host, of which it looks at nothing else: a whole probe can
/// write in the directory it is given.
pub(crate) fn mount_blocker() -> Option<String> {
    blocker(has_loop_control(), has_udisks())
}

impl Preflight {
    /// Probe the host. `data_base` is where the data directory sits, or would; its filesystem
    /// decides whether a volume relieves anything.
    pub(crate) fn probe(data_base: &Path) -> Self {
        // The same directory throughout: on a first run the data directory does not exist yet, so
        // both the kind and the measurement must describe the filesystem it will land on.
        let base = nearest_existing(data_base);
        let host_fs = base.and_then(fs_kind);
        Self {
            kernel_btrfs: kernel_supports_btrfs(),
            loop_control: has_loop_control(),
            udisks: has_udisks(),
            host_fs,
            // Measured only for a filesystem this does not recognize, where there is no table to
            // consult — so the ordinary case writes nothing. A probe that could not be carried out
            // stays `None`: an unwritable directory says nothing about its filesystem, and this
            // decision must not read it as an answer.
            shares_blocks: matches!(host_fs, Some(FsKind::Other(_)))
                .then(|| base.and_then(crate::sandbox::reflink_verdict))
                .flatten(),
            remote_session: in_remote_session(),
            wsl: crate::sandbox::host_is_wsl(),
        }
    }

    /// Whether the reliably-detectable prerequisites to *mount* a volume are present. Creating
    /// one is pointless without this.
    ///
    /// Kernel btrfs support is deliberately not part of it: a mount autoloads the module, so
    /// gating on a `/proc/filesystems` reading would refuse a volume that would in fact work.
    ///
    /// The loop device and the daemon, by contrast, are genuinely fatal when absent.
    pub(crate) fn can_mount(&self) -> bool {
        self.loop_control && self.udisks
    }

    /// The reason a volume cannot be mounted here, naming everything missing — so a refusal is
    /// one clear message up front rather than the first obstacle hit deep inside `up`.
    pub(crate) fn mount_blocker(&self) -> Option<String> {
        blocker(self.loop_control, self.udisks)
    }

    /// Whether an encapsulated volume is worth *recommending*: it can be mounted, the kernel
    /// supports btrfs, the session is local (so udisks mounts without a password) and not under
    /// WSL, and the volume would actually add something. A "no" is advisory — it decides whether to
    /// suggest one, never whether `sbx storage` works when asked.
    pub(crate) fn recommends_volume(&self) -> bool {
        self.can_mount()
            && self.kernel_btrfs
            && !self.remote_session
            && !self.wsl
            && volume_adds_anything(self.host_fs, self.shares_blocks)
    }
}

/// Whether an encapsulated volume would give the data directory something its filesystem does not
/// already provide. Kept pure over its two inputs, so every filesystem's case is exercised without
/// one being present.
///
/// A volume brings two distinct things — it shares blocks between files (so seeding a per-project
/// store from the shared one costs almost nothing) and it compresses — and the question is whether
/// *either* is missing here. That is why block sharing alone does not settle it: XFS shares blocks
/// and still gains compression from a volume.
fn volume_adds_anything(host_fs: Option<FsKind>, shares_blocks: Option<bool>) -> bool {
    match host_fs {
        // Both already present, so a volume would only duplicate them — and nesting one
        // copy-on-write filesystem inside another compounds the fragmentation both are prone to.
        Some(FsKind::Btrfs | FsKind::Zfs | FsKind::Bcachefs) => false,
        // Nothing here survives a reboot, so there is no long-lived data directory to house.
        Some(FsKind::Tmpfs) => false,
        // ext has neither, and a fixed inode table besides. XFS does share blocks, but does not
        // compress, which is what a volume adds there.
        Some(FsKind::Ext | FsKind::Xfs) => true,
        // No table covers it, so fall back to the one thing that can be measured. A filesystem
        // that cannot share blocks pays a full copy per project — the clearest thing a volume
        // fixes. One that can is left alone rather than guessed at, since whether it also
        // compresses is exactly what is unknown.
        Some(FsKind::Other(_)) => shares_blocks == Some(false),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_size_reads_binary_suffixes_and_refuses_the_unusable() {
        assert_eq!(parse_size("200G"), Ok(200 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("2g"), Ok(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("1T"), Ok(1024_u64.pow(4)));
        // Too small to hold a store, and a bare number is bytes — so it is refused too.
        assert!(parse_size("1G").is_err());
        assert!(parse_size("200").is_err());
        assert!(parse_size("lots").is_err());
        // Overflow must not wrap into a plausible size.
        assert!(parse_size("99999999999999T").is_err());
    }

    #[test]
    fn labels_that_could_escape_a_mount_point_are_refused() {
        assert!(is_valid_label("sbx-storage"));
        assert!(is_valid_label("vol_1"));
        assert!(!is_valid_label(""));
        assert!(!is_valid_label("../etc"));
        assert!(!is_valid_label("a/b"));
        assert!(!is_valid_label("with space"));
        assert!(!is_valid_label(&"x".repeat(33)));
    }

    #[test]
    fn udisks_output_is_read_back_rather_than_guessed() {
        assert_eq!(
            parse_loop_setup("Mapped file /home/u/sbx-storage.btrfs as /dev/loop7.\n").as_deref(),
            Some("/dev/loop7")
        );
        assert_eq!(
            parse_mount("Mounted /dev/loop7 at /run/media/u/sbx-storage\n"),
            Some(PathBuf::from("/run/media/u/sbx-storage"))
        );
        // A collision makes udisks append a digit, and older versions use /media —
        // neither of which a constructed path would predict.
        assert_eq!(
            parse_mount("Mounted /dev/loop7 at /media/u/sbx-storage1\n"),
            Some(PathBuf::from("/media/u/sbx-storage1"))
        );
        assert_eq!(parse_loop_setup("unexpected"), None);
        assert_eq!(parse_mount("unexpected"), None);
        // A report that names nothing after its marker is no device: an empty name would reach
        // `udisksctl mount -b` as one, and fail there with a message about a device lookup instead
        // of the output that could not be read.
        let named: Vec<_> = ["Mapped file /x as .\n", "Mapped file /x as \n"]
            .into_iter()
            .filter_map(|out| parse_loop_setup(out).map(|dev| format!("{out:?} → {dev:?}")))
            .collect();
        assert!(named.is_empty(), "{}", named.join("\n"));
    }

    #[test]
    fn mount_of_finds_the_device_and_keeps_the_options() {
        let table = "\
25 30 0:22 / /proc rw,nosuid - proc proc rw
41 30 7:60 / /run/media/u/sbx-storage rw,nosuid,nodev - btrfs /dev/loop60 rw,compress=zstd:3,discard=async
";
        let (mp, opts) =
            mount_of("/dev/loop60", table.as_bytes()).expect("the device is in the table");
        assert_eq!(mp, PathBuf::from("/run/media/u/sbx-storage"));
        // Both the per-mount and the superblock options matter: `noexec` is per-mount,
        // `compress` is a superblock option, and the check below reads the same string.
        assert!(opts.contains("nosuid"), "{opts}");
        assert!(opts.contains("compress=zstd:3"), "{opts}");
        assert_eq!(mount_of("/dev/loop61", table.as_bytes()), None);
    }

    /// The mount of the volume answers for its device, not one of a directory of it bound
    /// elsewhere, in whichever order the table lists them. A volume whose default subvolume is not
    /// its root has no such line, and is still found.
    #[test]
    fn the_mount_of_the_volume_is_told_from_one_of_a_directory_of_it() {
        let whole = "36 35 0:50 / /run/media/u/vol rw - btrfs /dev/loop4 rw\n";
        let bound = "37 35 0:50 /projects /home/u/work rw - btrfs /dev/loop4 rw\n";
        let mut wrong = Vec::new();
        for (shape, table, wanted) in [
            (
                "the volume first",
                format!("{whole}{bound}"),
                "/run/media/u/vol",
            ),
            (
                "the directory first",
                format!("{bound}{whole}"),
                "/run/media/u/vol",
            ),
            ("no mount of the root", bound.to_string(), "/home/u/work"),
        ] {
            let got = mount_of("/dev/loop4", table.as_bytes()).map(|(at, _)| at);
            if got.as_deref() != Some(Path::new(wanted)) {
                wrong.push(format!("{shape}: {got:?}, where {wanted} was wanted"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn noexec_is_matched_as_an_exact_option_not_a_substring() {
        // The flag that would make a store unrunnable, in the middle and alone.
        assert!(mount_is_noexec("rw,nosuid,noexec,nodev"));
        assert!(mount_is_noexec("noexec"));
        // A volume with none of it runs.
        assert!(!mount_is_noexec("rw,nodev,compress=zstd:3"));
        // Teeth: a token that merely spells the letters is a different flag, not this one —
        // matching it as a substring would refuse a runnable volume.
        assert!(!mount_is_noexec("rw,noexecutable"));
        assert!(!mount_is_noexec("rw,barnoexec"));
    }

    #[test]
    fn an_unparseable_line_does_not_end_the_search() {
        // The table is the kernel's and lists everything mounted on the host. A line that does
        // not fit the shape must be stepped over, or a device listed after it becomes
        // invisible — and `up` would then mount a second time over an existing mount.
        let table = "\
this line has no separator at all
25 30 0:22 / /proc rw,nosuid - proc proc rw
41 30 7:60 / /run/media/u/sbx-storage rw - btrfs /dev/loop60 rw,compress=zstd:3
";
        let (mp, _) = mount_of("/dev/loop60", table.as_bytes()).expect("found past the bad line");
        assert_eq!(mp, PathBuf::from("/run/media/u/sbx-storage"));
    }

    #[test]
    fn a_mount_point_containing_a_space_is_unescaped() {
        let table = "41 30 7:60 / /run/media/u/my\\040vol rw - btrfs /dev/loop3 rw\n";
        let (mp, _) = mount_of("/dev/loop3", table.as_bytes()).expect("present");
        assert_eq!(mp, PathBuf::from("/run/media/u/my vol"));
    }

    /// The escapes are ASCII; everything else on the line is UTF-8 that must survive untouched. A
    /// byte-at-a-time `as char` would re-encode every byte above ASCII, and a data directory under
    /// an accented path would never match its own mount point: `state` would call a mounted volume
    /// detached, and `up` would set out to mount it a second time.
    #[test]
    fn a_mount_point_outside_ascii_survives_unescaping() {
        let table = "41 30 7:60 / /run/media/josé/my\\040vol rw - btrfs /dev/loop3 rw\n";
        let (mp, _) = mount_of("/dev/loop3", table.as_bytes()).expect("present");
        assert_eq!(mp, PathBuf::from("/run/media/josé/my vol"));
        // Every escape the kernel writes, alongside the multi-byte text.
        assert_eq!(
            unescape_mountinfo("/tmp/日本\\040a\\011b\\012c\\134d".as_bytes()),
            "/tmp/日本 a\tb\nc\\d".as_bytes()
        );
        // A backslash that begins no escape is a byte like any other.
        assert_eq!(unescape_mountinfo(b"/tmp/a\\9b"), b"/tmp/a\\9b");
        assert_eq!(unescape_mountinfo(b"/tmp/trailing\\"), b"/tmp/trailing\\");
    }

    /// A table that carries a mount whose path is not UTF-8 — someone else's, before the volume's
    /// line, or the volume's own — is read past and read whole: the device is still found, at the
    /// path it is mounted on.
    #[test]
    fn a_mount_point_that_is_not_utf8_neither_hides_the_device_nor_loses_its_path() {
        use std::os::unix::ffi::OsStrExt as _;
        let table = b"\
50 30 0:61 / /media/caf\xe9\\040usb rw - vfat /dev/sdb1 rw
41 30 7:60 / /run/media/u/vol\xff rw,nosuid - btrfs /dev/loop60 rw,compress=zstd:3
";
        let (mp, opts) = mount_of("/dev/loop60", table).expect("found past the foreign mount");
        assert_eq!(
            mp,
            Path::new(std::ffi::OsStr::from_bytes(b"/run/media/u/vol\xff"))
        );
        assert!(opts.contains("compress=zstd:3"), "{opts}");
    }

    /// Once udisks reports a mount, the mount table must show it: a device the table does not
    /// show, mounted in a namespace this process does not see, is an error rather than the reported
    /// path, which here is at most a directory on the `/run` tmpfs. The options checked are the
    /// table's.
    #[test]
    fn a_mount_this_process_cannot_see_is_refused_rather_than_written_beside() {
        let table = b"\
50 30 0:61 / /media/usb rw - vfat /dev/sdb1 rw
41 30 7:60 / /run/media/u/vol rw,nosuid,noexec - btrfs /dev/loop60 rw
";
        let (_, opts) = mounted_here("/dev/loop60", table, Path::new("/run/media/u/vol"))
            .expect("the device is in the table");
        assert!(mount_is_noexec(&opts), "the table's options: {opts}");

        let err = mounted_here("/dev/loop61", table, Path::new("/run/media/u/other"))
            .expect_err("a device the table does not show is not mounted here");
        assert!(
            err.contains("/dev/loop61") && err.contains("/run/media/u/other"),
            "{err}"
        );
    }

    /// The mount table, not udisks' report, says where the volume landed: the path every later
    /// [`state`] reads, byte for byte, which the report cannot carry when it is not UTF-8 — `run`
    /// decodes `udisksctl`'s output as text.
    #[test]
    fn the_mount_table_rather_than_udisks_says_where_the_volume_landed() {
        use std::os::unix::ffi::OsStrExt as _;
        let table = b"41 30 7:60 / /run/media/u/vol\xff rw,nosuid - btrfs /dev/loop60 rw\n";
        // udisks' report as `run` decodes it: the byte that is not UTF-8 is lost.
        let reported = Path::new("/run/media/u/vol\u{fffd}");
        let (mp, _) =
            mounted_here("/dev/loop60", table, reported).expect("the device is in the table");
        assert_eq!(
            mp,
            Path::new(std::ffi::OsStr::from_bytes(b"/run/media/u/vol\xff"))
        );
    }

    /// A `loop/backing_file` as the kernel writes it: the path's bytes, then `tail`. Written from the
    /// bytes, so a path that is not UTF-8 reaches the scan as itself.
    fn backing_line(path: &Path, tail: &str) -> Vec<u8> {
        use std::os::unix::ffi::OsStrExt as _;
        [path.as_os_str().as_bytes(), tail.as_bytes()].concat()
    }

    /// The kernel records a backing file as *it* resolved it, while the image path is built from
    /// whatever data directory the caller was handed. One symlink along the way and the two spell
    /// the same bytes differently — and a `loops_for` that misses the match does not merely miss an
    /// optimization: it reports no attachment, and `up` attaches a second loop device to the same
    /// filesystem, which is the corruption this function exists to prevent.
    #[test]
    fn loops_for_matches_an_image_reached_through_a_symlink() {
        let base = crate::testutil::TmpDir::new();
        let sys = base.path().join("block");
        let real = base.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let image = real.join("vol.btrfs");
        std::fs::write(&image, b"").unwrap();
        // The kernel's side: the resolved path.
        let d = sys.join("loop7").join("loop");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("backing_file"),
            backing_line(&std::fs::canonicalize(&image).unwrap(), "\n"),
        )
        .unwrap();
        // The caller's side: the same image through a symlinked data directory.
        let link = base.path().join("data");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            loops_for(&link.join("vol.btrfs"), &sys).unwrap().live,
            ["/dev/loop7"],
            "an image reached by another spelling of its path is still attached"
        );
        // A different image under the same directory is still not this device.
        let other = real.join("other.btrfs");
        std::fs::write(&other, b"").unwrap();
        assert_eq!(
            loops_for(&other, &sys).unwrap().live,
            [""; 0],
            "resolving the path must not blur two images into one"
        );
    }

    #[test]
    fn loops_for_matches_the_backing_file_and_ignores_others() {
        let base = crate::testutil::TmpDir::new();
        let sys = base.path().join("block");
        let image = base.path().join("vol.btrfs");
        for (name, backing) in [
            ("loop0", Path::new("/some/other.img")),
            ("loop9", image.as_path()),
            ("sda", image.as_path()),
        ] {
            let d = sys.join(name).join("loop");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("backing_file"), backing_line(backing, "\n")).unwrap();
        }
        // Found by its backing file, and a non-loop block device is never considered.
        assert_eq!(loops_for(&image, &sys).unwrap().live, ["/dev/loop9"]);
        assert_eq!(
            loops_for(Path::new("/nowhere.img"), &sys).unwrap().live,
            [""; 0],
            "an unbacked image must report no device, or `up` would mount someone else's"
        );
    }

    /// A loop device backed by a path that is not UTF-8 — another user's, or sbx's own under such a
    /// home — is read as the path it is: it does not fail the scan, and it does not hide the image,
    /// whose own name here is not UTF-8 either.
    #[test]
    fn a_backing_file_that_is_not_utf8_neither_fails_the_scan_nor_hides_the_image() {
        use std::os::unix::ffi::OsStrExt as _;
        let base = crate::testutil::TmpDir::new();
        let sys = base.path().join("block");
        let image = base
            .path()
            .join(std::ffi::OsStr::from_bytes(b"vol\xff.btrfs"));
        let foreign = sys.join("loop0").join("loop");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("backing_file"), b"/media/caf\xe9/disk.img\n").unwrap();
        // Alone first, so the scan cannot have answered from the image's device before it reached
        // this one: what is pinned is that such an entry does not fail the scan.
        assert_eq!(loops_for(&image, &sys).unwrap().live, [""; 0]);

        let ours = sys.join("loop9").join("loop");
        std::fs::create_dir_all(&ours).unwrap();
        std::fs::write(ours.join("backing_file"), backing_line(&image, "\n")).unwrap();
        assert_eq!(loops_for(&image, &sys).unwrap().live, ["/dev/loop9"]);
    }

    /// A file whose name really ends in ` (deleted)` is found under that name.
    ///
    /// The marker the kernel appends and a legitimate suffix are the same nine characters, so
    /// stripping first made the two indistinguishable and lost the second: the literal comparison
    /// looked for a path nobody had, and `same_file` canonicalized a name that does not exist. The
    /// cost is not a cosmetic miss — `state` would report the volume detached and `up` would attach
    /// a second loop device to it.
    #[test]
    fn a_backing_file_named_deleted_is_still_its_own_image() {
        let base = crate::testutil::TmpDir::new();
        let sys = base.path().join("block");
        let image = base.path().join("vol (deleted)");
        std::fs::write(&image, b"x").unwrap();
        let d = sys.join("loop5").join("loop");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("backing_file"), backing_line(&image, "\n")).unwrap();
        assert_eq!(loops_for(&image, &sys).unwrap().live, ["/dev/loop5"]);
    }

    /// A device that carries a deleted image is told apart from one that carries the file at its
    /// path: a volume created there since is another one, and the first would answer for it. The
    /// device that carries the file there now wins wherever it stands in the scan, and a file whose
    /// own name ends in the kernel's marker is an image of its own.
    #[test]
    fn a_deleted_image_is_never_taken_for_the_file_at_its_path() {
        let live = |dev: &str| (vec![format!("/dev/{dev}")], None::<String>);
        let gone = |dev: &str| (Vec::new(), Some(format!("/dev/{dev}")));
        let mut wrong = Vec::new();
        for (shape, files, devices, asked, wanted) in [
            (
                "deleted, nothing there now",
                &[][..],
                &[("loop4", "vol", " (deleted)")][..],
                "real/vol",
                gone("loop4"),
            ),
            (
                "deleted, another file there now",
                &["vol"],
                &[("loop4", "vol", " (deleted)")],
                "real/vol",
                gone("loop4"),
            ),
            (
                "deleted, reached through a link to its directory",
                &[],
                &[("loop4", "vol", " (deleted)")],
                "link/vol",
                gone("loop4"),
            ),
            (
                "deleted, and the file there now attached too",
                &["vol"],
                &[
                    ("loop3", "vol", " (deleted)"),
                    ("loop4", "vol", ""),
                    ("loop5", "vol", " (deleted)"),
                ],
                "real/vol",
                (live("loop4").0, gone("loop3").1),
            ),
            (
                "another image, named as the kernel marks a deleted one",
                &["vol", "vol (deleted)"],
                &[("loop4", "vol", " (deleted)")],
                "real/vol",
                (Vec::new(), None),
            ),
            (
                "deleted, and named as the kernel marks a deleted one",
                &[],
                &[("loop4", "vol (deleted)", " (deleted)")],
                "real/vol (deleted)",
                gone("loop4"),
            ),
        ] {
            let base = crate::testutil::TmpDir::new();
            let root = std::fs::canonicalize(base.path()).unwrap();
            let real = root.join("real");
            std::fs::create_dir(&real).unwrap();
            std::os::unix::fs::symlink(&real, root.join("link")).unwrap();
            for file in files {
                std::fs::write(real.join(file), b"").unwrap();
            }
            let sys = root.join("block");
            for (dev, name, tail) in devices {
                let d = sys.join(dev).join("loop");
                std::fs::create_dir_all(&d).unwrap();
                let line = backing_line(&real.join(name), &format!("{tail}\n"));
                std::fs::write(d.join("backing_file"), line).unwrap();
            }
            let got = loops_for(&root.join(asked), &sys).unwrap();
            let got = (got.live, got.deleted);
            if got != wanted {
                wrong.push(format!("{shape}: {got:?}, where {wanted:?} was wanted"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A stand-in for what the kernel says, under a directory of the test's.
    struct Kernel(PathBuf);

    impl Kernel {
        fn at(root: &Path) -> Self {
            std::fs::write(root.join("mountinfo"), "").unwrap();
            Self(root.to_path_buf())
        }

        /// The device `name` carries the file the kernel records as `recorded`.
        fn carries(&self, name: &str, recorded: &str) {
            let of = self.0.join("block").join(name).join("loop");
            std::fs::create_dir_all(&of).unwrap();
            std::fs::write(of.join("backing_file"), format!("{recorded}\n")).unwrap();
        }

        /// The device `name` is mounted at `/mnt/<name>`, as the filesystem `id`.
        fn mounts(&self, name: &str, id: &str) {
            use std::io::Write as _;
            let mut table = std::fs::OpenOptions::new()
                .append(true)
                .open(self.0.join("mountinfo"))
                .unwrap();
            writeln!(table, "36 35 0:50 / /mnt/{name} rw - btrfs /dev/{name} rw").unwrap();
            let devices = self.0.join("btrfs").join(id).join("devices");
            std::fs::create_dir_all(&devices).unwrap();
            std::os::unix::fs::symlink("/sys/devices/none", devices.join(name)).unwrap();
        }

        fn state(&self, image: &Path) -> io::Result<State> {
            state_in(
                image,
                &Tables {
                    block: &self.0.join("block"),
                    btrfs: &self.0.join("btrfs"),
                    mounts: &self.0.join("mountinfo"),
                },
            )
        }

        /// The state, or the error, as text a test looks for words in.
        fn says(&self, image: &Path) -> String {
            match self.state(image) {
                Ok(state) => format!("{state:?}"),
                Err(e) => e.to_string(),
            }
        }
    }

    /// The identifier [`an_image`] gives, as the kernel spells it.
    const IMAGE_ID: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";

    /// A file that starts as a btrfs image does, up to the end of what tells one.
    fn an_image(at: &Path) {
        let mut bytes = vec![0; 0x1_0000 + 72];
        let id: Vec<u8> = (0..16).collect();
        bytes[0x1_0000 + 32..0x1_0000 + 48].copy_from_slice(&id);
        bytes[0x1_0000 + 64..].copy_from_slice(b"_BHRfS_M");
        std::fs::write(at, bytes).unwrap();
    }

    /// An image already attached, or mounted, is found under any name its file has: a second
    /// attachment, and a second mount, is what an answer of "detached" would lead to.
    #[test]
    fn a_volume_is_found_under_another_name_of_its_image() {
        let base = crate::testutil::TmpDir::new();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let kernel = Kernel::at(&root);
        let (image, other) = (root.join("vol.btrfs"), root.join("same.btrfs"));
        an_image(&image);
        std::fs::hard_link(&image, &other).unwrap();
        kernel.carries("loop4", &image.display().to_string());
        let loop_dev = "/dev/loop4".to_string();
        for name in [&image, &other] {
            assert_eq!(
                kernel.state(name).unwrap(),
                State::Attached {
                    loop_dev: loop_dev.clone()
                }
            );
        }
        kernel.mounts("loop4", IMAGE_ID);
        for name in [&image, &other] {
            assert_eq!(
                kernel.state(name).unwrap(),
                State::Mounted {
                    loop_dev: loop_dev.clone(),
                    mount_point: "/mnt/loop4".into(),
                    options: "rw,rw".into()
                }
            );
        }
        let copy = root.join("copy.btrfs");
        an_image(&copy);
        assert_eq!(kernel.state(&copy).unwrap(), State::Detached);
    }

    /// Of several devices that carry one image, the one mounted answers. With none mounted, or with
    /// two, there is no answer to give that leaves a single mount: the devices are named instead,
    /// with what gets back to one.
    #[test]
    fn an_image_attached_twice_answers_by_the_device_that_is_mounted() {
        let base = crate::testutil::TmpDir::new();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let kernel = Kernel::at(&root);
        let image = root.join("vol.btrfs");
        an_image(&image);
        for device in ["loop10", "loop9"] {
            kernel.carries(device, &image.display().to_string());
        }
        let said = kernel.says(&image);
        assert!(
            said.contains("by /dev/loop9 and /dev/loop10")
                && said.ends_with("down to one with `udisksctl loop-delete -b /dev/loop10`"),
            "{said}"
        );
        kernel.mounts("loop10", IMAGE_ID);
        let State::Mounted { mount_point, .. } = kernel.state(&image).unwrap() else {
            panic!("{}", kernel.says(&image));
        };
        assert_eq!(mount_point, Path::new("/mnt/loop10"));
        kernel.mounts("loop9", IMAGE_ID);
        let said = kernel.says(&image);
        assert!(
            said.contains("from /dev/loop9 at /mnt/loop9 and from /dev/loop10 at /mnt/loop10")
                && said.contains("leave one with `udisksctl unmount -b /dev/loop10`"),
            "{said}"
        );
    }

    /// A volume mounted from a device whose file is at no path to be found is the image's when it is
    /// the same filesystem: the name it was attached by is gone, or is another mount namespace's. A
    /// copy still at its own path, a device merely attached and another filesystem are not.
    #[test]
    fn a_volume_mounted_from_a_file_out_of_sight_is_not_mounted_again() {
        let base = crate::testutil::TmpDir::new();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let kernel = Kernel::at(&root);
        let (image, was) = (root.join("vol.btrfs"), root.join("was.btrfs"));
        an_image(&image);
        std::fs::hard_link(&image, &was).unwrap();
        std::fs::remove_file(&was).unwrap();
        let was = was.display();
        let another = "10010203-0405-0607-0809-0a0b0c0d0e0f";
        kernel.carries("loop4", &format!("{was} (deleted)"));
        assert_eq!(kernel.state(&image).unwrap(), State::Detached);
        kernel.mounts("loop4", another);
        assert_eq!(kernel.state(&image).unwrap(), State::Detached);

        kernel.mounts("loop5", IMAGE_ID);
        let copy = root.join("copy.btrfs");
        an_image(&copy);
        kernel.carries("loop5", &copy.display().to_string());
        assert_eq!(kernel.state(&image).unwrap(), State::Detached, "a copy");

        kernel.mounts("loop6", IMAGE_ID);
        for gone in [format!("{was} (deleted)"), "/elsewhere/vol".to_string()] {
            kernel.carries("loop6", &gone);
            let said = kernel.says(&image);
            assert!(
                said.starts_with("/dev/loop6 has a filesystem mounted")
                    && said.ends_with("`udisksctl unmount -b /dev/loop6`"),
                "{gone}: {said}"
            );
        }
        // The identifier alone, without what says that a filesystem starts there.
        let mut unsigned = std::fs::read(&image).unwrap();
        unsigned.truncate(0x1_0000 + 64);
        unsigned.extend([0; 8]);
        for no_volume in [&b""[..], &unsigned] {
            std::fs::write(&image, no_volume).unwrap();
            assert_eq!(kernel.state(&image).unwrap(), State::Detached);
        }
    }

    /// An image deleted while its volume is mounted, or merely attached, is an error that names the
    /// device, and where the volume still shows: any state would send a caller to create, attach or
    /// fill a volume over the only copy left. A volume in any other state is reported as before.
    #[test]
    fn a_volume_whose_image_was_deleted_is_an_error_that_says_where_its_data_is() {
        let base = crate::testutil::TmpDir::new();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let kernel = Kernel::at(&root);
        let table = root.join("mountinfo");
        let image = root.join("vol.btrfs");
        let backing = root.join("block/loop4/loop/backing_file");
        std::fs::create_dir_all(backing.parent().unwrap()).unwrap();
        let mounted = "36 35 0:50 / /run/media/u/vol rw - btrfs /dev/loop4 rw\n";

        let mut wrong = Vec::new();
        for (there, tail, mounts, wanted) in [
            (false, None, "", &["Absent"][..]),
            (true, None, "", &["Detached"]),
            (true, Some(""), "", &["Attached", "/dev/loop4"]),
            (true, Some(""), mounted, &["Mounted", "/run/media/u/vol"]),
            (
                false,
                Some(" (deleted)"),
                mounted,
                &[
                    "was deleted",
                    "/run/media/u/vol still shows",
                    "password, and then `udisksctl unmount -b",
                ],
            ),
            (
                true,
                Some(" (deleted)"),
                mounted,
                &[
                    "was deleted",
                    "/run/media/u/vol still shows",
                    "password, and then `udisksctl unmount -b",
                ],
            ),
            (
                true,
                Some(" (deleted)"),
                "",
                &["was deleted", "mount -b /dev/loop4", "loop-delete"],
            ),
        ] {
            let _ = std::fs::remove_file(&image);
            let _ = std::fs::remove_file(&backing);
            if there {
                std::fs::write(&image, b"").unwrap();
            }
            if let Some(tail) = tail {
                std::fs::write(&backing, backing_line(&image, &format!("{tail}\n"))).unwrap();
            }
            std::fs::write(&table, mounts).unwrap();
            let got = match kernel.state(&image) {
                Ok(state) => format!("{state:?}"),
                Err(e) => e.to_string(),
            };
            if !wanted.iter().all(|w| got.contains(w)) {
                wrong.push(format!(
                    "there {there}, {tail:?}, {mounts:?}: {got}, where {wanted:?} was wanted"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A scan that cannot read must not answer "nothing is attached". `loops_for`'s whole purpose is
    /// to stop a second attachment onto a volume that already has one, so the one answer it may
    /// never invent is the permissive one: `state` turns `None` into `State::Detached`, which is
    /// the invitation to attach again. Absence is the only readable "no" — a sysfs that is not
    /// there carries no loop devices — and every other failure is propagated, the way the
    /// `mountinfo` read one line below `loops_for`'s caller already is.
    #[test]
    fn an_unreadable_scan_is_an_error_rather_than_no_device() {
        let base = crate::testutil::TmpDir::new();
        let sys = base.path().join("block");
        let image = base.path().join("vol.btrfs");
        let d = sys.join("loop7").join("loop");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("backing_file"), backing_line(&image, "\n")).unwrap();
        // A free `loopN` has no `loop/` at all: the ordinary case, skipped without hiding loop7.
        std::fs::create_dir_all(sys.join("loop8")).unwrap();

        assert_eq!(
            loops_for(&image, &sys).unwrap().live,
            ["/dev/loop7"],
            "a free loop device beside a bound one must not hide it"
        );
        // A sysfs that does not exist is a readable "no device", not a failure.
        assert_eq!(
            loops_for(&image, &base.path().join("absent")).unwrap().live,
            [""; 0]
        );

        // A sysfs path that cannot be listed is not an empty one. Staged as a regular file rather
        // than a directory with its permissions stripped, because a mode of `0o000` is simply
        // ignored for root: the listing would succeed, the scan would report the device it found,
        // and this assertion would fail outright wherever the suite runs as root. A regular file
        // reaches `read_dir` as an error that is not `NotFound` for any uid, which is the
        // distinction under test.
        let unlistable = base.path().join("not-a-directory");
        std::fs::write(&unlistable, b"").unwrap();
        let scanned = loops_for(&image, &unlistable);
        assert!(
            scanned.is_err(),
            "an unreadable /sys/block reported {scanned:?}, which `state` would call Detached"
        );

        // An unreadable `backing_file` is not an unbound device either. Staged as a directory in
        // the file's place, for the same reason and with the same effect: the read fails with
        // something other than `NotFound` whatever uid runs the suite, where stripped permissions
        // would leave it succeeding under root.
        let backing = d.join("backing_file");
        std::fs::remove_file(&backing).unwrap();
        std::fs::create_dir(&backing).unwrap();
        let read = loops_for(&image, &sys);
        assert!(
            read.is_err(),
            "an unreadable backing_file reported {read:?}, hiding the device it names"
        );
    }

    #[test]
    fn compression_reports_none_where_the_attribute_cannot_exist() {
        // A path that names nothing carries no attribute on any filesystem, and reporting `None`
        // rather than failing is what lets `status` render a plain answer against whatever the
        // volume turns out to be.
        assert_eq!(compression(Path::new("/nonexistent-by-construction")), None);

        // Nor does a directory that is there, on a filesystem that knows no such attribute. The
        // fixtures may lie on a btrfs, such as a volume of sbx's, whose compression each directory
        // made in it inherits.
        let base = crate::testutil::TmpDir::new();
        if fs_kind(base.path()).is_none_or(|kind| kind == FsKind::Btrfs) {
            skip_incapable!("skipping: a directory of the fixtures may carry the attribute");
            return;
        }
        assert_eq!(compression(base.path()), None);
    }

    /// Build a stand-in for one filesystem's sysfs directory: the device it is backed by, and
    /// the discard counter's contents.
    fn fake_btrfs_sysfs(sysfs: &Path, uuid: &str, device: &str, counter: Option<&str>) {
        let fs = sysfs.join(uuid);
        std::fs::create_dir_all(fs.join("devices")).unwrap();
        std::fs::write(fs.join("devices").join(device), b"").unwrap();
        if let Some(c) = counter {
            std::fs::create_dir_all(fs.join("discard")).unwrap();
            std::fs::write(fs.join("discard/discardable_bytes"), c).unwrap();
        }
    }

    /// One block group as the space ioctl lays it out: profile flags, logical total, logical used.
    fn block_group(flags: u64, total: u64, used: u64) -> Vec<u8> {
        let mut e = Vec::with_capacity(ENTRY);
        for v in [flags, total, used] {
            e.extend_from_slice(&v.to_ne_bytes());
        }
        e
    }

    #[test]
    fn a_mirrored_block_group_is_counted_as_it_occupies_the_device() {
        // The figures are compared against the image's size on the host, so they must be counted
        // the way the host carries them. btrfs reports logical bytes: metadata written twice
        // reports once. The values are a real volume's, whose device-side counters read
        // 1 944 616 960 for that same metadata group.
        const DATA: u64 = 1 << 0;
        const SYSTEM: u64 = 1 << 1;
        const METADATA: u64 = 1 << 2;
        const DUP: u64 = 1 << 5;
        const GLOBAL_RSV: u64 = 1 << 49;

        let mut entries = block_group(DATA, 17_179_869_184, 12_645_679_104);
        entries.extend(block_group(METADATA | DUP, 2_147_483_648, 972_308_480));
        entries.extend(block_group(SYSTEM | DUP, 8_388_608, 16_384));
        // Reported beside the block groups, but held back inside metadata already claimed above.
        entries.extend(block_group(GLOBAL_RSV, 51_953_664, 0));

        let space = tally(&entries).expect("figures that fit");
        assert_eq!(space.used, 12_645_679_104 + 1_944_616_960 + 32_768);
        assert_eq!(space.allocated, 17_179_869_184 + 4_294_967_296 + 16_777_216);
        assert_eq!(
            space.data_used, 12_645_679_104,
            "the data groups alone, metadata and system left out"
        );
        // The logical sums, which counting a mirror once (or adding the reservation) would give.
        assert_ne!(space.used, 13_618_003_968);
        assert_ne!(space.allocated, 19_387_695_104);

        // A payload that does not divide into whole entries drops its tail rather than reading a
        // half-written slot: `chunks_exact` is what makes every index inside the loop bounded by
        // the chunk's own length, so no answer from the kernel can shorten a slice under them.
        let mut ragged = block_group(DATA, 4096, 4096);
        ragged.extend_from_slice(&[0u8; ENTRY - 1]);
        assert_eq!(
            tally(&ragged).expect("figures that fit").allocated,
            4096,
            "the partial entry is dropped"
        );
        assert_eq!(tally(&[]).expect("nothing to sum").allocated, 0);
    }

    /// The block groups' figures are the kernel's, and their device-side sum must fit a `u64`: one
    /// that does not is refused rather than summed into a panic or a figure that means nothing, a
    /// mirrored group's doubled total or used bytes and two groups' sums alike.
    #[test]
    fn block_groups_that_sum_past_a_u64_are_refused() {
        const DATA: u64 = 1 << 0;
        const METADATA: u64 = 1 << 2;
        const DUP: u64 = 1 << 5;
        let half = u64::MAX / 2 + 1;
        let mut wrong = Vec::new();
        for (shape, entries) in [
            ("a mirrored total", block_group(DUP, half, 0)),
            ("a mirrored used", block_group(DUP, 0, half)),
            (
                "two totals",
                [block_group(DATA, half, 0), block_group(DATA, half, 0)].concat(),
            ),
            (
                // Metadata, so the sum checked is `used` itself and not the data part within it.
                "two used",
                [
                    block_group(METADATA, 0, half),
                    block_group(METADATA, 0, half),
                ]
                .concat(),
            ),
        ] {
            match tally(&entries) {
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {}
                other => wrong.push(format!("{shape}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The number of block groups is the kernel's, and the buffer the second ioctl writes into is
    /// sized from it: a count that cannot size a buffer is refused instead of multiplied.
    ///
    /// Teeth: `count as usize * ENTRY` on `u64::MAX` overflows. The shipped build keeps overflow
    /// checks on, so that panics in every build; without them it would wrap to a small number, a
    /// buffer the ioctl then writes past under a SAFETY comment claiming it writes within it, which
    /// is why the count is refused here rather than left to the checks.
    #[test]
    fn a_block_group_count_a_buffer_cannot_be_sized_from_is_refused() {
        let header = |count: u64| {
            let mut h = [0u8; 16];
            h[8..16].copy_from_slice(&count.to_ne_bytes());
            h
        };
        assert_eq!(reported_count(&header(0)).unwrap(), 0);
        assert_eq!(reported_count(&header(7)).unwrap(), 7);
        assert_eq!(
            reported_count(&header(1 << 20)).unwrap(),
            1 << 20,
            "the ceiling itself is admissible"
        );
        for absurd in [(1u64 << 20) + 1, u64::MAX, u64::MAX / 24] {
            let err = reported_count(&header(absurd)).expect_err("refused");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains("which is not a count"),
                "the refusal says what it refused: {err}"
            );
        }
    }

    #[test]
    fn a_profile_that_cannot_arise_here_is_counted_once_rather_than_guessed() {
        // Every mirror is a whole number of copies and is derived from the flags. The parity
        // profiles are not: their cost depends on the device count, which one block group does
        // not carry — and neither they nor the multi-device mirrors can occur on a single loop
        // image. Counting them once under-states the figure instead of inventing one.
        assert_eq!(device_factor(1 << 0), 1, "single data");
        assert_eq!(device_factor(1 << 5), 2, "DUP");
        assert_eq!(device_factor(1 << 4), 2, "RAID1");
        assert_eq!(device_factor(1 << 6), 2, "RAID10");
        assert_eq!(device_factor(1 << 9), 3, "RAID1C3");
        assert_eq!(device_factor(1 << 10), 4, "RAID1C4");
        assert_eq!(device_factor(1 << 7), 1, "RAID5");
        assert_eq!(device_factor(1 << 8), 1, "RAID6");
    }

    #[test]
    fn a_gap_that_cannot_be_measured_is_told_apart_from_one_that_is_simply_empty() {
        // The figure is what the image carries above the data alive inside it.
        assert_eq!(
            reclaimable_bytes(14_655_836_160, 14_590_328_832, false),
            Some(65_507_328)
        );
        assert_eq!(reclaimable_bytes(4096, 4096, false), Some(0));
        // The real values right after a successful trim: the image reads 5.3 MiB *under* the data
        // btrfs says is alive, because the two counters are independent. On a host filesystem that
        // cannot compress, that is the counters crossing and the answer is that there is nothing
        // left — the line must not vanish exactly when the volume is at its tidiest.
        assert_eq!(
            reclaimable_bytes(14_584_774_656, 14_590_328_832, false),
            Some(0)
        );
        // Where the host filesystem compresses, the same shortfall is structural: the image really
        // does hold more than it occupies, and the subtraction measures nothing.
        // A shortfall past a thousandth of the volume is not two counters rounding differently.
        // Whatever it is — a miscount, a truncated image — "nothing to reclaim" would be a
        // confident falsehood, so it gets no answer even where nothing can compress.
        assert_eq!(
            reclaimable_bytes(14_000_000_000, 14_590_328_832, false),
            None
        );
        assert_eq!(
            reclaimable_bytes(14_590_328_832 - 14_590_328, 14_590_328_832, false),
            Some(0),
            "exactly a thousandth is still the crossing"
        );
        assert_eq!(
            reclaimable_bytes(14_584_774_656, 14_590_328_832, true),
            None
        );
    }

    #[test]
    fn an_unrecognized_host_filesystem_is_assumed_to_compress() {
        // The predicate decides whether an image smaller than its contents is a crossing or a
        // real saving. Guessing "cannot compress" for an unknown filesystem would turn that into
        // a confident `0`; assuming it might yields no answer instead.
        assert!(FsKind::Other(0x1234).may_compress());
        assert!(FsKind::Btrfs.may_compress());
        assert!(FsKind::Zfs.may_compress());
        assert!(FsKind::Bcachefs.may_compress());
        assert!(!FsKind::Ext.may_compress());
        assert!(!FsKind::Xfs.may_compress());
        assert!(!FsKind::Tmpfs.may_compress());
        // Separate from the volume-recommendation axis: XFS shares blocks and is not offered a
        // volume for that reason, yet cannot compress. The two questions must not be conflated.
        assert!(!FsKind::Xfs.is_cow() && !FsKind::Xfs.may_compress());
    }

    #[test]
    fn the_reclaiming_queue_is_read_from_the_volumes_own_filesystem() {
        // A host can run several btrfs filesystems, so reading "the" counter is not enough: the
        // one reported must be the one backed by the loop device this volume is attached to.
        let base = crate::testutil::TmpDir::new();
        let sysfs = base.path();
        fake_btrfs_sysfs(sysfs, "1111-aaaa", "sda2", Some("999999999\n"));
        fake_btrfs_sysfs(sysfs, "2222-bbbb", "loop7", Some("1178599424\n"));

        assert_eq!(
            discard_queue_under(sysfs, "/dev/loop7"),
            Some(1_178_599_424)
        );
        // A device no filesystem here is backed by has no queue to report.
        assert_eq!(discard_queue_under(sysfs, "/dev/loop9"), None);
    }

    #[test]
    fn a_queue_of_nothing_is_reported_as_nothing_to_wait_for() {
        // `status` shows the line only when there is something pending, so every way of having
        // nothing pending must arrive as `None` rather than as a figure to render. The negative
        // case is real: the counter is maintained incrementally and can sit just below zero.
        let base = crate::testutil::TmpDir::new();
        let sysfs = base.path();
        for (i, raw) in ["0", "0\n", "-25165824\n", "", "not-a-number\n"]
            .iter()
            .enumerate()
        {
            let uuid = format!("fs-{i}");
            fake_btrfs_sysfs(sysfs, &uuid, &format!("loop{i}"), Some(raw));
            assert_eq!(
                discard_queue_under(sysfs, &format!("/dev/loop{i}")),
                None,
                "counter {raw:?} should report nothing pending"
            );
        }
        // A kernel that keeps no such counter at all: the directory is simply absent.
        fake_btrfs_sysfs(sysfs, "fs-none", "loop90", None);
        assert_eq!(discard_queue_under(sysfs, "/dev/loop90"), None);
        // And a host with no btrfs sysfs tree whatsoever.
        assert_eq!(
            discard_queue_under(Path::new("/nonexistent-by-construction"), "/dev/loop0"),
            None
        );
    }

    /// A pointer that exists and cannot be read is not a machine without one.
    ///
    /// Answered with the same `None`, it would get the permissive reading: `follow_volume` would
    /// stop looking, the layout would fall back to the default data directory, and a fresh empty
    /// store would be provisioned there while the adopted volume still holds
    /// everything. `sbx storage status` would then report no volume adopted, which invites an
    /// `adopt` that overwrites the pointer. Absence stays free; anything else is propagated, the
    /// way [`loops_for`] and the config loader's global layer propagate theirs.
    #[test]
    fn a_pointer_that_cannot_be_read_is_not_an_absent_one() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        let image = PathBuf::from("/vol/sbx-storage.btrfs");
        write_pointer(&dir, &image).expect("written");
        let path = dir.join(POINTER);

        // Staged as a directory in the pointer's place rather than a file stripped of its
        // permissions: a mode of `0o000` is simply ignored for root, so that staging would let the
        // read succeed and this assertion would fail outright wherever the suite runs as root. A
        // directory reaches the read as an error that is not `NotFound` for any uid, which is the
        // distinction under test.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let read = read_pointer(&dir);
        assert!(
            read.is_err(),
            "an unreadable pointer reported {read:?}, which reads as no volume at all"
        );
        std::fs::remove_dir(&path).unwrap();

        // And the ordinary two answers are unchanged.
        write_pointer(&dir, &image).expect("written");
        assert_eq!(
            read_pointer(&dir).unwrap().as_deref(),
            Some(image.as_path())
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_pointer(&dir).unwrap(), None);
    }

    #[test]
    fn the_pointer_round_trips_and_its_absence_is_the_ordinary_case() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        let image = PathBuf::from("/vol/sbx-storage.btrfs");

        // No pointer is what an ordinary installation looks like, and it must cost nothing.
        assert_eq!(read_pointer(&dir).unwrap(), None);

        write_pointer(&dir, &image).expect("written");
        assert_eq!(
            read_pointer(&dir).unwrap().as_deref(),
            Some(image.as_path())
        );

        // Still valid TOML for anyone who reads it as such, comments and all.
        let text = std::fs::read_to_string(dir.join(POINTER)).unwrap();
        assert!(
            text.contains("image = \"/vol/sbx-storage.btrfs\""),
            "{text}"
        );

        clear_pointer(&dir).expect("cleared");
        assert_eq!(read_pointer(&dir).unwrap(), None);
        // Clearing what is not there is not an error: `unuse` must be safe to repeat.
        clear_pointer(&dir).expect("idempotent");
    }

    /// The pointer names the data directory of the whole installation, and it is read back with no
    /// unescaping at all — so a path the one line cannot carry is refused when it is given, not
    /// written and misread, or found unreadable, later. Each refused character is shown here
    /// alongside what it would have cost, since none of them fails at the moment it is given.
    #[test]
    fn a_path_the_pointer_cannot_carry_is_refused_rather_than_misread() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");

        for bad in [
            // A line break ends the line before its closing quote: the pointer would read as an
            // error, and every launch would refuse the volume just adopted.
            "/vol/a.btrfs\nimage = \"/vol/elsewhere.btrfs\"",
            // A quote closes the value early. What follows it reads as an error...
            "/vol/a.btrfs\"",
            "\"/vol/a.btrfs",
            // ...or, going on with `#`, as a comment, handing back `/vol/a` in silence.
            "/vol/a\" #b.btrfs",
            // A backslash leaves the file no longer valid TOML, which it promises to be.
            "/vol/a\\b.btrfs",
            // Any other control character, for the same reason.
            "/vol/a\u{7}b.btrfs",
        ] {
            let err = write_pointer(&dir, Path::new(bad))
                .expect_err(&format!("{bad:?} must be refused, not recorded"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                !dir.join(POINTER).exists(),
                "a refused path still left a pointer behind: {bad:?}"
            );
        }

        // Not a character but a byte: a Linux path need not be UTF-8, and `--image` takes one from
        // argv unchanged. It carries no quote, no backslash and no control character, so only an
        // encoding check catches it — the file is text, and `Display` would put `U+FFFD` where the
        // bytes were, handing back a path that is not the one adopted.
        {
            use std::os::unix::ffi::OsStringExt;
            let raw = PathBuf::from(std::ffi::OsString::from_vec(b"/vol/a\xffb.btrfs".to_vec()));
            let err = write_pointer(&dir, &raw).expect_err("a non-UTF-8 path must be refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("UTF-8"), "{err}");
            assert!(!dir.join(POINTER).exists());
        }

        // The rule refuses what the format cannot carry, and nothing else: spaces, accents and the
        // rest of an ordinary path still round-trip exactly.
        // So does a character that is no control character and that a message writes out all the same,
        // a line separator or an override of the reading direction.
        for ok in [
            "/vol/mes données/sbx storage (2).btrfs",
            "/vol/a\u{2028}b.btrfs",
            "/vol/a\u{202e}b.btrfs",
        ] {
            write_pointer(&dir, Path::new(ok)).expect("an ordinary path is recordable");
            assert_eq!(
                read_pointer(&dir).unwrap().as_deref(),
                Some(Path::new(ok)),
                "{ok:?}"
            );
        }
    }

    /// A published pointer must never be present and empty: `read_pointer` takes a file that names
    /// no image for "no pointer", so an empty one is silently the ordinary no-volume installation
    /// while the adopted volume still holds everything. The durability half of that — the bytes
    /// reaching the device before the rename, and the directory entry after it — is
    /// [`crate::sandbox::atomicfile`]'s and is pinned there; what is held here is that
    /// `write_pointer` publishes through it, so the file it installs is whole and its scratch file
    /// is gone.
    #[test]
    fn a_published_pointer_is_never_empty_but_present() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        write_pointer(&dir, Path::new("/vol/a.btrfs")).unwrap();
        assert!(
            std::fs::metadata(dir.join(POINTER)).unwrap().len() > 0,
            "a pointer that exists and is empty reads as no pointer at all"
        );
        assert_eq!(
            read_pointer(&dir).unwrap().as_deref(),
            Some(Path::new("/vol/a.btrfs"))
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with('.'))
            .collect();
        assert!(
            leftovers.is_empty(),
            "the scratch file outlived the rename: {leftovers:?}"
        );
    }

    #[test]
    fn a_pointer_survives_being_rewritten_over_an_older_one() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        write_pointer(&dir, Path::new("/vol/one.btrfs")).unwrap();
        write_pointer(&dir, Path::new("/vol/two.btrfs")).unwrap();
        assert_eq!(
            read_pointer(&dir).unwrap().as_deref(),
            Some(Path::new("/vol/two.btrfs")),
            "the newer record must win outright, never merge with the old"
        );
        // The rename leaves no temp file behind for the next reader to trip over.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn the_marker_makes_the_first_launch_step_a_one_time_event() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        // Never settled on a fresh installation — the first launch must be able to settle it.
        assert!(!has_been_offered(&dir));
        // Marking it creates the directory if need be and records that it ran...
        mark_offered(&dir);
        assert!(has_been_offered(&dir));
        // ...and it stays recorded, so a suggestion never becomes a nag.
        mark_offered(&dir);
        assert!(has_been_offered(&dir));
    }

    /// The `btrfs-progs` sbx provisions follows the data directory's channel without writing to it.
    /// The tool store's own lock takes the source the data directory's lock records, which the
    /// default rolling channel would not match on a lock recording an override, and takes its
    /// revision too, so an existing lock resolves with no network. The data directory's lock is
    /// read and never written: creating a volume moves no channel and leaves no trace there.
    #[test]
    fn provisioning_mkfs_follows_the_data_directory_channel_without_writing_to_it() {
        let base = crate::testutil::TmpDir::new();
        let data_dir = base.path().join("data");
        let tools_dir = base.path().join("tools");
        std::fs::create_dir_all(&data_dir).unwrap();
        let data = crate::store::Layout::under(&data_dir);
        let tools = crate::store::Layout::tool_store(&tools_dir);
        // A fresh installation has no lock and resolves the default, exactly as a first launch does.
        assert_eq!(mkfs_lock_target(&tools, &data).source(), "nixos-unstable");

        let rev = "a".repeat(40);
        let lock = data_dir.join("nixpkgs.lock");
        let recorded = format!("nixos-24.11\n{rev}\n");
        std::fs::write(&lock, &recorded).unwrap();
        let target = mkfs_lock_target(&tools, &data);
        assert_eq!(target.source(), "nixos-24.11");
        // A resolution that needed nix would fail on a path to nothing: this one reads the lock.
        let resolved = target
            .resolve(Path::new("/nonexistent-by-construction"), &tools)
            .expect("resolved out of the data directory's lock, with no nix run");
        assert_eq!(crate::store::revision_of(&resolved), rev);
        assert_eq!(
            std::fs::read_to_string(&lock).unwrap(),
            recorded,
            "the data directory's lock was rewritten"
        );
        let left: Vec<_> = std::fs::read_dir(&data_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            vec!["nixpkgs.lock"],
            "resolving wrote into the data directory"
        );
        assert!(
            tools_dir.join("nixpkgs.lock").is_file(),
            "the revision is pinned in the tool store's own lock"
        );
    }

    /// A volume is down once its image backs no loop device, whatever the steps answered: one a
    /// desktop mounted again between the unmount and the release is unmounted again, and a release
    /// refused over a device already gone is no failure. Anything still up, or a state that cannot
    /// be read, is one, and says what a step was refused for before what is left to see.
    #[test]
    fn a_volume_is_down_only_once_its_image_backs_no_device() {
        fn mounted() -> io::Result<State> {
            Ok(State::Mounted {
                loop_dev: "/dev/loop7".to_string(),
                mount_point: PathBuf::from("/run/media/u/vol"),
                options: "rw".to_string(),
            })
        }
        fn attached() -> io::Result<State> {
            Ok(State::Attached {
                loop_dev: "/dev/loop7".to_string(),
            })
        }
        fn detached() -> io::Result<State> {
            Ok(State::Detached)
        }
        fn unread() -> io::Result<State> {
            Err(io::Error::other("no table"))
        }
        type Reads = &'static [fn() -> io::Result<State>];
        type Case = (
            &'static str,
            Reads,
            Result<(), &'static str>,
            Result<(), &'static str>,
            &'static str,
            Result<bool, &'static str>,
        );
        // The last state of each list is the one every later read gives.
        let cases: [Case; 12] = [
            ("not attached", &[detached], Ok(()), Ok(()), "", Ok(false)),
            (
                "mounted",
                &[mounted, attached, detached],
                Ok(()),
                Ok(()),
                "ud",
                Ok(true),
            ),
            (
                "gone with its mount",
                &[mounted, detached],
                Ok(()),
                Ok(()),
                "u",
                Ok(true),
            ),
            (
                "mounted again before the release",
                &[mounted, attached, mounted, detached],
                Ok(()),
                Ok(()),
                "udu",
                Ok(true),
            ),
            (
                "mounted again each time",
                &[mounted],
                Ok(()),
                Ok(()),
                "uuu",
                Err("still mounted at /run/media/u/vol"),
            ),
            (
                "in use",
                &[mounted],
                Err("target is busy"),
                Ok(()),
                "u",
                Err("target is busy"),
            ),
            (
                "already gone when released",
                &[attached, attached, detached],
                Ok(()),
                Err("No such device"),
                "d",
                Ok(true),
            ),
            (
                "not released",
                &[attached],
                Ok(()),
                Err("Not authorized"),
                "d",
                Err("Not authorized"),
            ),
            (
                "released, and held open",
                &[attached],
                Ok(()),
                Ok(()),
                "d",
                Err("/dev/loop7 still carries the volume"),
            ),
            (
                "not read at first",
                &[unread],
                Ok(()),
                Ok(()),
                "",
                Err("no table"),
            ),
            (
                "carried by another device too",
                &[mounted, unread],
                Ok(()),
                Ok(()),
                "u",
                Err("no table"),
            ),
            (
                "not read once released",
                &[attached, unread],
                Ok(()),
                Err("Not authorized"),
                "d",
                Err("Not authorized"),
            ),
        ];
        let mut wrong = Vec::new();
        for (shape, reads, unmount, delete, steps, wanted) in cases {
            let (mut read, taken) = (0, std::cell::RefCell::new(String::new()));
            let step = |name: char, answer: Result<(), &str>| {
                taken.borrow_mut().push(name);
                answer.map_err(str::to_string)
            };
            let got = take_down(
                || {
                    read += 1;
                    reads[(read - 1).min(reads.len() - 1)]()
                },
                |_| step('u', unmount),
                |_| step('d', delete),
                3,
                std::time::Duration::ZERO,
            );
            let met = match (&got, wanted) {
                (Ok(was_up), Ok(wanted)) => *was_up == wanted,
                (Err(Standing::Because(why)), Err(wanted)) => why.contains(wanted),
                _ => false,
            };
            if !met || *taken.borrow() != steps {
                wrong.push(format!("{shape}: {got:?} after {:?}", taken.borrow()));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));

        let no_image = take_down(
            || Ok(State::Absent),
            |_| Ok(()),
            |_| Ok(()),
            3,
            std::time::Duration::ZERO,
        );
        assert_eq!(no_image, Err(Standing::NoImage));
    }

    /// A loop device that detaches by itself is waited for, not asked for: gone, taken by another file
    /// since, or going while it is read. One without autoclear, or that stays, is left to be asked
    /// for.
    #[test]
    fn a_device_that_goes_by_itself_is_not_asked_for() {
        let ms = std::time::Duration::from_millis;
        let base = crate::testutil::TmpDir::new();
        let device = |name: &str, autoclear: &str| {
            let dir = base.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("backing_file"), "/vol/a.btrfs\n").unwrap();
            std::fs::write(dir.join("autoclear"), autoclear).unwrap();
            dir
        };
        let goes = |dir: &Path, checks: u32, pause| {
            goes_by_itself(|name| std::fs::read(dir.join(name)).ok(), checks, pause)
        };
        assert!(goes(&base.path().join("none"), 3, ms(0)));
        assert!(!goes(&device("kept", "0\n"), 1000, ms(1000)));
        assert!(!goes(&device("held", "1\n"), 3, ms(0)));

        for (name, taken) in [("going", false), ("taken", true)] {
            let dir = device(name, "1\n");
            let gone = std::thread::scope(|s| {
                s.spawn(|| {
                    std::thread::sleep(ms(30));
                    if taken {
                        std::fs::write(dir.join("next"), "/vol/b.btrfs\n").unwrap();
                        std::fs::rename(dir.join("next"), dir.join("backing_file")).unwrap();
                    } else {
                        std::fs::rename(&dir, base.path().join("gone")).unwrap();
                    }
                });
                goes(&dir, 1000, ms(10))
            });
            assert!(gone, "{name}");
        }
    }

    /// A device that goes between the read of its file and the read of its autoclear has gone, as has
    /// one another file was attached to in between: neither is one without autoclear.
    #[test]
    fn a_device_that_goes_between_two_reads_of_it_has_gone() {
        let (file, other) = (Some("/vol/a.btrfs\n"), Some("/vol/b.btrfs\n"));
        for (shape, answers, gone) in [
            ("gone", [file, file, None, None], true),
            ("taken", [file, file, Some("0\n"), other], true),
            ("kept", [file, file, Some("0\n"), file], false),
            ("unread", [file, file, None, file], false),
        ] {
            let mut left = answers.into_iter();
            let mut asked = Vec::new();
            let read = |name: &str| {
                asked.push(name.to_string());
                left.next()?.map(|said| said.as_bytes().to_vec())
            };
            let got = goes_by_itself(read, 3, std::time::Duration::ZERO);
            assert_eq!(got, gone, "{shape}, after {asked:?}");
            assert_eq!(
                asked,
                ["backing_file", "backing_file", "autoclear", "backing_file"],
                "{shape}"
            );
        }
    }

    /// A mount refused because a desktop mounted the volume first is a volume that is up. Refused
    /// over one that is not, or that cannot be told, it stays a refusal, and an answer that names no
    /// mount point is told apart, since there is then a mount to undo.
    #[test]
    fn a_mount_another_program_made_first_is_taken() {
        let refused = || Err("AlreadyMounted".to_string());
        let up = || {
            Ok(State::Mounted {
                loop_dev: "/dev/loop7".to_string(),
                mount_point: PathBuf::from("/run/media/u/vol"),
                options: "rw".to_string(),
            })
        };
        let there = Ok(PathBuf::from("/run/media/u/vol"));
        assert_eq!(mounted_at(refused(), up), there);
        let said = "Mounted /dev/loop7 at /run/media/u/vol\n".to_string();
        assert_eq!(mounted_at(Ok(said), || Ok(State::Detached)), there);

        let still = Err(NotMounted::Refused("AlreadyMounted".to_string()));
        let attached = || {
            Ok(State::Attached {
                loop_dev: "/dev/loop7".to_string(),
            })
        };
        assert_eq!(mounted_at(refused(), attached), still);
        assert_eq!(
            mounted_at(refused(), || Err(io::Error::other("no table"))),
            still
        );
        assert!(matches!(
            mounted_at(Ok("what".to_string()), up),
            Err(NotMounted::Unread(_))
        ));
    }

    /// A command waiting on another sbx's lock says what that one may be doing: formatting or
    /// answering polkit over an image, provisioning over the tool store, where no authorisation is
    /// ever asked.
    #[test]
    fn a_wait_on_a_lock_names_what_its_holder_may_be_doing() {
        assert_eq!(
            wait_note(Path::new("/d/sbx-storage.btrfs"), IMAGE_WAIT),
            "another sbx is working on /d/sbx-storage.btrfs — waiting for it to finish (it may be \
             formatting it, or waiting for your authorisation)"
        );
        let tools = wait_note(Path::new("/d/sbx/storage-tools"), TOOL_STORE_WAIT);
        assert!(!tools.contains("authorisation"), "{tools}");
        assert!(tools.contains("btrfs-progs"), "{tools}");
    }

    /// The tool store lives under a name of sbx's own in the data directory, and is gone once the
    /// format is done, read-only directories included, as a nix store leaves them. A claim also
    /// clears what a run that did not finish left there, so nothing accumulates under the name.
    #[test]
    fn a_tool_store_is_cleared_when_claimed_and_removed_with_the_value_that_owns_it() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::testutil::TmpDir::new();
        let data = base.path().join("sbx");
        let store_shaped = |root: &Path| {
            let pkg = root.join("store/nix/store/x-btrfs-progs/bin");
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(pkg.join("mkfs.btrfs"), b"payload").unwrap();
            for dir in [pkg.as_path(), pkg.parent().unwrap()] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            }
        };
        let stale = data.join("storage-tools");
        store_shaped(&stale);

        let tools = ToolStore::claim(&data).expect("claimed");
        assert_eq!(tools.dir, stale);
        assert!(
            stale.symlink_metadata().is_err(),
            "a claim kept what an unfinished run left"
        );
        store_shaped(&tools.dir);
        drop(tools);
        assert!(
            stale.symlink_metadata().is_err(),
            "the tool store outlived the format it served"
        );
        drop(ToolStore::claim(&data).expect("claimed again"));
    }

    /// What a volume creation cut short left of its tool store is counted, then removed, unless
    /// another creation is at work on it. Where there is none, nothing is made to look for it.
    #[test]
    fn a_tool_store_left_behind_is_swept_unless_a_creation_holds_it() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::testutil::TmpDir::new();
        let data = base.path().join("sbx");
        std::fs::create_dir_all(&data).unwrap();
        assert_eq!(sweep_tool_store(&data, true), None);
        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);

        let left = data.join("storage-tools");
        let bin = left.join("store/nix/store/x-btrfs-progs/bin");
        let leave = || {
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("mkfs.btrfs"), vec![b'x'; 8192]).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        };
        let creation = ToolStore::claim(&data).expect("claimed");
        leave();
        assert_eq!(sweep_tool_store(&data, true), None, "a creation holds it");
        assert!(bin.join("mkfs.btrfs").is_file());
        drop(creation);

        leave();
        let bytes = crate::sandbox::gc::tree_size(&left);
        // The lock was let go just before each question, and a neighbouring test's fork may hold a
        // copy of it for a moment.
        let swept = |prune: bool| {
            let mut told = None;
            crate::testutil::once_forks_let_go(|| {
                told = sweep_tool_store(&data, prune);
                told.is_some()
            });
            told
        };
        assert_eq!(swept(false), Some(bytes));
        assert!(bin.join("mkfs.btrfs").is_file(), "a dry run removed it");
        assert_eq!(swept(true), Some(bytes));
        assert!(left.symlink_metadata().is_err());
        assert_eq!(sweep_tool_store(&data, true), None);
    }

    #[test]
    fn a_malformed_pointer_reads_as_no_pointer() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        for junk in [
            "",
            "# only a comment\n",
            "image =\n",
            "image = \"\"\n",
            "nothing here\n",
        ] {
            std::fs::write(dir.join(POINTER), junk).unwrap();
            assert_eq!(read_pointer(&dir).unwrap(), None, "{junk:?}");
        }
    }

    /// The pointer is read by every command, from whatever directory it runs in, so a relative
    /// image would resolve against each one's working directory — for `sbx run`, the project, the
    /// untrusted side. An image file found there is the one `up` would attach, and a missing one
    /// still gets its lock file created beside it. Refused both when it is recorded and when it is
    /// read, the second for a pointer edited by hand.
    #[test]
    fn a_relative_image_is_neither_recorded_nor_followed() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        let mut wrong = Vec::new();
        for relative in ["vol/a.btrfs", "./a.btrfs"] {
            match write_pointer(&dir, Path::new(relative)) {
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                other => wrong.push(format!("recording {relative:?}: {other:?}")),
            }
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(POINTER), format!("image = \"{relative}\"\n")).unwrap();
            let read = read_pointer(&dir);
            if !read
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::InvalidData)
            {
                wrong.push(format!("reading {relative:?}: {read:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The pointer promises to be valid TOML for anything that reads it as such, so a person
    /// editing it by hand may write what TOML allows. A comment after the value is TOML, and is
    /// read past. Any other shape around the quoted path is not one [`write_pointer`] writes, and
    /// is an error rather than a path: taken whole, `image = "/vol/a.btrfs" # moved` would name
    /// `/vol/a.btrfs" # moved`, which nobody adopted, and every TOML reader would disagree with
    /// sbx about where its data lives.
    #[test]
    fn a_hand_edited_pointer_is_read_as_toml_or_refused() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        // Every shape is tried before anything is asserted, so a failure names all of them.
        let mut wrong = Vec::new();
        for (line, want) in [
            (
                "image = \"/vol/a.btrfs\" # moved here\n",
                Some("/vol/a.btrfs"),
            ),
            ("image = \"/vol/a.btrfs\"#moved\n", Some("/vol/a.btrfs")),
            // More than a comment after the closing quote.
            ("image = \"/vol/a.btrfs\" junk\n", None),
            // No closing quote.
            ("image = \"/vol/a.btrfs\n", None),
            // Not quoted at all, or quoted as a TOML literal string: neither is what is written.
            ("image = /vol/a.btrfs\n", None),
            ("image = '/vol/a.btrfs'\n", None),
            // An escape, which TOML decodes (`\t` is a tab) and this reader does not.
            ("image = \"/vol/a\\tb.btrfs\"\n", None),
            // One line and a comment that looks like another, then two lines: TOML refuses a key
            // given twice, whatever either names.
            (
                "# image = \"/vol/old.btrfs\"\nimage = \"/vol/a.btrfs\"\n",
                Some("/vol/a.btrfs"),
            ),
            ("image = \"/vol/a.btrfs\"\nimage = \"/vol/b.btrfs\"\n", None),
            ("image = \"\"\nimage = \"/vol/b.btrfs\"\n", None),
        ] {
            std::fs::write(dir.join(POINTER), line).unwrap();
            let read = read_pointer(&dir);
            let as_wanted = match want {
                Some(path) => {
                    read.as_ref().ok().and_then(|p| p.as_deref()) == Some(Path::new(path))
                }
                None => read
                    .as_ref()
                    .is_err_and(|e| e.kind() == io::ErrorKind::InvalidData),
            };
            if !as_wanted {
                wrong.push(format!("{line:?} read as {read:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Build a tree with the two shapes a nix store actually has: files deduplicated into
    /// hardlinks, and directories left read-only.
    fn store_shaped_tree(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(root.join("store/pkg/bin")).unwrap();
        std::fs::create_dir_all(root.join("store/.links")).unwrap();
        std::fs::write(root.join("store/pkg/bin/tool"), b"payload").unwrap();
        // The same content reachable under two names, as `.links` deduplication leaves it.
        std::fs::hard_link(
            root.join("store/pkg/bin/tool"),
            root.join("store/.links/deadbeef"),
        )
        .unwrap();
        std::os::unix::fs::symlink("bin/tool", root.join("store/pkg/current")).unwrap();
        std::fs::write(root.join("nixpkgs.lock"), b"rev").unwrap();
        // A store's directories are read-only; a copy that created them that way could not
        // then write their contents.
        std::fs::set_permissions(
            root.join("store/pkg/bin"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();
    }

    /// Every entry keeps its own modification time, directories and symlinks included.
    ///
    /// What the doc above promises is that a copied tree is indistinguishable from the original to
    /// anything that looks at timestamps, and a file's own date is not enough for that: a
    /// directory's date is rewritten by every entry created inside it, so a copy that did not set
    /// it back would leave each one at the moment it was written rather than at the moment the
    /// original was. A store normalises its dates, which is what makes the difference visible there
    /// rather than merely present.
    #[test]
    fn a_copied_tree_keeps_the_dates_of_its_directories_and_links() {
        use std::os::unix::fs::MetadataExt;
        let base = crate::testutil::TmpDir::new();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        std::fs::create_dir_all(src.join("dir")).unwrap();
        std::fs::write(src.join("dir/file"), b"x").unwrap();
        std::os::unix::fs::symlink("file", src.join("dir/link")).unwrap();

        // A date no copy could produce by accident: the store's own normalised mtime, one second
        // after the epoch, posed deepest-first so writing a child does not rewrite what was posed.
        let epoch_plus_one = Times {
            atime: 1,
            atime_nsec: 0,
            mtime: 1,
            mtime_nsec: 0,
        };
        for entry in ["dir/link", "dir/file", "dir"] {
            set_mtime(&src.join(entry), epoch_plus_one).unwrap();
        }

        copy_tree(&src, &dst, &[]).unwrap();

        for entry in ["dir", "dir/file", "dir/link"] {
            let meta = std::fs::symlink_metadata(dst.join(entry)).unwrap();
            assert_eq!(
                meta.mtime(),
                1,
                "`{entry}` was copied with the date of the copy, not its own"
            );
        }
    }

    #[test]
    fn copying_a_store_shaped_tree_keeps_its_hardlinks_and_read_only_directories() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = crate::testutil::TmpDir::new();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        store_shaped_tree(&src);

        let before = census(&src, &[]).unwrap();
        let copied = copy_tree(&src, &dst, &[]).unwrap();
        assert_eq!(copied, before, "the copy must tally with the original");

        // Two names, one file — the property the whole migration hinges on. Without it the
        // census would report 3 distinct inodes here instead of 2, and a real store would
        // double in size.
        assert_eq!(before.files, 3);
        assert_eq!(before.inodes, 2, "the hardlinked pair counts once");
        let a = std::fs::metadata(dst.join("store/pkg/bin/tool")).unwrap();
        let b = std::fs::metadata(dst.join("store/.links/deadbeef")).unwrap();
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "the copy must re-create the hardlink, not duplicate the content"
        );

        // The read-only directory is read-only again — and its contents made it in, which is
        // what proves the mode was applied after the writes rather than before.
        let mode = std::fs::metadata(dst.join("store/pkg/bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o555, "directory permissions must be carried across");
        assert_eq!(
            std::fs::read(dst.join("store/pkg/bin/tool")).unwrap(),
            b"payload"
        );

        // Symlinks are re-created as symlinks, pointing where they did.
        assert_eq!(
            std::fs::read_link(dst.join("store/pkg/current")).unwrap(),
            PathBuf::from("bin/tool")
        );
        assert!(
            std::fs::symlink_metadata(dst.join("store/pkg/current"))
                .unwrap()
                .is_symlink()
        );
    }

    /// Copying into a destination that already holds a tree, as `sbx storage migrate --force` does,
    /// never follows a symbolic link standing where the copy writes. A cage writes its project's
    /// home, which lives in the data directory, so a volume that once held one can carry a link
    /// there to anywhere the user can write; followed, the copy would create directories and write
    /// files there, and set the source's modes on them. A directory to be made in a link's place and
    /// a file to be written through one are both refused.
    #[test]
    fn a_copy_never_writes_through_a_link_already_in_the_destination() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::testutil::TmpDir::new();
        let outside = base.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o750)).unwrap();
        let victim = outside.join("victim");
        std::fs::write(&victim, b"the host's").unwrap();

        let mut wrong = Vec::new();
        for (shape, entry, target) in [
            ("a directory", "home/d", outside.clone()),
            ("a file", "home/g", victim.clone()),
        ] {
            let src = base.path().join(format!("src-{}", entry.replace('/', "-")));
            let dst = base.path().join(format!("dst-{}", entry.replace('/', "-")));
            if shape == "a directory" {
                std::fs::create_dir_all(src.join(entry)).unwrap();
                std::fs::write(src.join(entry).join("f"), b"the cage's").unwrap();
            } else {
                std::fs::create_dir_all(src.join("home")).unwrap();
                std::fs::write(src.join(entry), b"the cage's").unwrap();
            }
            std::fs::create_dir_all(dst.join("home")).unwrap();
            std::os::unix::fs::symlink(&target, dst.join(entry)).unwrap();

            let copied = copy_tree(&src, &dst, &[]);
            if copied.is_ok() {
                wrong.push(format!("{shape}: copied through the link"));
            }
        }
        let mode = std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777;
        if mode != 0o750 {
            wrong.push(format!("the directory outside was set to {mode:o}"));
        }
        if outside.join("f").exists() {
            wrong.push("a file was written outside".to_string());
        }
        if std::fs::read(&victim).unwrap() != b"the host's" {
            wrong.push("the file outside was overwritten".to_string());
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// What `--force` over an occupied volume is for still holds: the copy merges into a directory
    /// already there and overwrites a file already there.
    #[test]
    fn a_copy_merges_into_a_directory_and_over_a_file_already_in_the_destination() {
        let base = crate::testutil::TmpDir::new();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        std::fs::create_dir_all(src.join("x")).unwrap();
        std::fs::write(src.join("x/new"), b"new").unwrap();
        std::fs::write(src.join("y"), b"new").unwrap();
        std::fs::create_dir_all(dst.join("x")).unwrap();
        std::fs::write(dst.join("x/old"), b"old").unwrap();
        std::fs::write(dst.join("y"), b"old").unwrap();

        copy_tree(&src, &dst, &[]).expect("merged");
        assert_eq!(std::fs::read(dst.join("x/new")).unwrap(), b"new");
        assert_eq!(std::fs::read(dst.join("x/old")).unwrap(), b"old");
        assert_eq!(std::fs::read(dst.join("y")).unwrap(), b"new");
    }

    /// The copy that `--force` makes over a store already in the volume, a migration cut short being
    /// what leaves one: read-only files, names sharing one inode, and links. Each name ends as the
    /// source has it, and a file whose other name the source does not have keeps its bytes.
    #[test]
    fn a_copy_replaces_the_read_only_files_and_the_links_of_a_store_already_there() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = crate::testutil::TmpDir::new();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let read_only = std::fs::Permissions::from_mode(0o444);
        for (root, bytes) in [(&src, &b"new"[..]), (&dst, &b"old"[..])] {
            std::fs::create_dir_all(root).unwrap();
            for name in ["file", "first"] {
                std::fs::write(root.join(name), bytes).unwrap();
                std::fs::set_permissions(root.join(name), read_only.clone()).unwrap();
            }
            std::fs::hard_link(root.join("first"), root.join("second")).unwrap();
            std::os::unix::fs::symlink("file", root.join("same-link")).unwrap();
        }
        std::os::unix::fs::symlink("file", src.join("was-a-file")).unwrap();
        std::fs::write(dst.join("was-a-file"), b"old").unwrap();
        std::fs::hard_link(dst.join("file"), dst.join("only-there")).unwrap();

        let copied = copy_tree(&src, &dst, &[]).expect("merged over a store");
        assert_eq!(copied, census(&src, &[]).unwrap(), "both sides tally");
        for name in ["file", "first", "second"] {
            assert_eq!(std::fs::read(dst.join(name)).unwrap(), b"new", "{name}");
        }
        let ino = |name: &str| std::fs::metadata(dst.join(name)).unwrap().ino();
        assert_eq!(ino("first"), ino("second"), "still one file with two names");
        for link in ["same-link", "was-a-file"] {
            assert_eq!(
                std::fs::read_link(dst.join(link)).unwrap(),
                Path::new("file"),
                "{link}"
            );
        }
        assert_eq!(std::fs::read(dst.join("only-there")).unwrap(), b"old");

        // A link that leads elsewhere is in the way, and stops the copy as it does a file's.
        std::fs::remove_file(dst.join("same-link")).unwrap();
        std::os::unix::fs::symlink("elsewhere", dst.join("same-link")).unwrap();
        let err = copy_tree(&src, &dst, &[]).expect_err("another link in the way");
        assert!(err.to_string().contains("same-link"), "{err}");
    }

    /// A filesystem that no longer takes writes is not one a flush succeeded on, although the call
    /// itself says so: what was written there is not on the disk. A read-only mount of this host
    /// stands in for a volume whose disk filled up.
    #[test]
    fn a_filesystem_turned_read_only_is_not_flushed() {
        let base = crate::testutil::TmpDir::new();
        flush(base.path()).expect("a filesystem that takes writes");

        let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let read_only = table.lines().find_map(|line| {
            let mut fields = line.split(' ');
            let at = Path::new(fields.nth(4)?);
            let options = fields.next()?;
            (options.split(',').any(|o| o == "ro") && std::fs::read_dir(at).is_ok())
                .then(|| at.to_path_buf())
        });
        let Some(read_only) = read_only else {
            skip_incapable!("skipping: this host mounts nothing read-only");
            return;
        };
        let got = flush(&read_only).map_err(|e| e.raw_os_error());
        assert_eq!(got, Err(Some(libc::EROFS)), "{}", read_only.display());
    }

    /// A file of another user is read or not as the kernel says: its owner's permission is not this
    /// process's.
    #[test]
    fn whether_a_file_of_another_user_can_be_read_is_the_kernels_answer() {
        // SAFETY: `getuid` only reads the caller's identity.
        let me = unsafe { libc::getuid() };
        let (open, closed) = (Path::new("/etc/passwd"), Path::new("/etc/shadow"));
        let (Ok(of_open), Ok(of_closed)) = (open.metadata(), closed.metadata()) else {
            skip_incapable!("skipping: this host has no {}", closed.display());
            return;
        };
        if std::fs::File::open(closed).is_ok() {
            skip_incapable!("skipping: this process reads {}", closed.display());
            return;
        }
        assert!(may_read(open, &of_open, me));
        assert!(!may_read(closed, &of_closed, me));
    }

    /// An entry that cannot be read is named by the walk that met it, whether it counts or copies:
    /// the tree holds every home the cages wrote, and an error that names only its root, or nothing,
    /// leaves the one directory in the way to be searched for.
    #[test]
    fn an_entry_a_walk_cannot_read_is_named() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` only reads the caller's identity.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!(
                "skipping: running as root, which a directory of no mode does not stop"
            );
            return;
        }
        let base = crate::testutil::TmpDir::new();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let closed = src.join("projects/p/home/closed");
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let counted = census(&src, &[]);
        let copied = copy_tree(&src, &dst, &[]);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut wrong = Vec::new();
        for (walk, got) in [("the count", counted), ("the copy", copied)] {
            match got {
                Err(e)
                    if e.kind() == io::ErrorKind::PermissionDenied
                        && e.to_string().contains(&closed.display().to_string()) => {}
                other => wrong.push(format!("{walk}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A file the destination does not take is named there as well as where it was read: the disk
    /// that is full is the one the copy is written to.
    #[test]
    fn a_write_the_destination_refuses_names_it() {
        let entry = "copied_past_the_limit_of_a_file";
        let ran = crate::testutil::run_alone(&format!("{}::{entry}", module_path!()));
        assert!(ran.ended_well(), "{ran:?}");
    }

    /// The body [`a_write_the_destination_refuses_names_it`] runs alone, with a limit of its own on
    /// the size of a file; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a process that may write no file past a size"]
    fn copied_past_the_limit_of_a_file() {
        crate::testutil::when_run_alone(|base| {
            let base = Path::new(base);
            let (src, dst) = (base.join("src"), base.join("dst"));
            std::fs::create_dir(&src)?;
            std::fs::write(src.join("large"), [b'x'; 8192])?;
            let limit = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 1024,
            };
            // SAFETY: a plain signal disposition and a limit read from a live value, in a process
            // that runs nothing else.
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            let said = copy_tree(&src, &dst, &[]).expect_err("past the limit");
            assert_eq!(said.kind(), io::ErrorKind::FileTooLarge, "{said}");
            let (from, to) = (src.join("large"), dst.join("large"));
            let named = format!("{}: copying it to {}: ", from.display(), to.display());
            assert!(said.to_string().starts_with(&named), "{said}");
            Ok(())
        });
    }

    /// A copy is vouched for once it was written, flushed and counted, in that order, and a step that
    /// fails is told from one that ran and left something else than the original. A destination that
    /// held something of its own is not counted.
    #[test]
    fn a_copy_is_flushed_then_counted_before_it_is_vouched_for() {
        let whole = Census {
            files: 2,
            bytes: 10,
            ..Census::default()
        };
        let short = Census { files: 1, ..whole };
        let failed = || Err(io::Error::other("no"));
        let run = |copied: io::Result<Census>,
                   flushed: io::Result<()>,
                   landed: Option<io::Result<Census>>| {
            let steps = std::cell::RefCell::new(String::new());
            let step = |name: char| steps.borrow_mut().push(name);
            let got = checked_copy(
                &whole,
                || {
                    step('w');
                    copied
                },
                || {
                    step('f');
                    flushed
                },
                landed.map(|landed| {
                    || {
                        step('c');
                        landed
                    }
                }),
            );
            let said = match got {
                Ok(()) => "whole",
                Err(NotCopied::Copy(_)) => "not copied",
                Err(NotCopied::Disk(_)) => "not on the disk",
                Err(NotCopied::Differs(..)) => "not the original",
            };
            format!("{} {said}", steps.borrow())
        };
        assert_eq!(run(Ok(whole), Ok(()), Some(Ok(whole))), "wfc whole");
        assert_eq!(run(Ok(whole), Ok(()), None), "wf whole");
        assert_eq!(run(failed(), Ok(()), Some(Ok(whole))), "w not copied");
        let unflushed = Err(io::Error::other("full"));
        assert_eq!(
            run(Ok(whole), unflushed, Some(Ok(whole))),
            "wf not on the disk"
        );
        assert_eq!(run(Ok(whole), Ok(()), Some(failed())), "wfc not copied");
        assert_eq!(
            run(Ok(whole), Ok(()), Some(Ok(short))),
            "wfc not the original"
        );
        assert_eq!(run(Ok(short), Ok(()), None), "wf not the original");
    }

    /// Files declaring the largest length there is, which some filesystems take, are summed without
    /// overflowing: the sum stays at a value no room covers.
    #[test]
    fn declared_lengths_past_what_a_sum_holds_do_not_overflow_it() {
        let longest = i64::MAX as u64;
        let mut census = Census::default();
        let mut found = None;
        for name in ["a", "b", "c"] {
            census.add_inode(longest);
            found = Unoccupied::with(found, Path::new(name), longest, 0);
        }
        assert_eq!((census.inodes, census.bytes), (3, u64::MAX));
        let found = found.expect("none of them occupies what it declares");
        assert_eq!((found.bytes, found.most), (u64::MAX, PathBuf::from("a")));
    }

    /// What files declare beyond what they occupy is summed over the tree, a file with two names
    /// counted once, and the one that declares the most is named with its two sizes; a link, a
    /// directory and what the walk leaves out count for nothing.
    #[test]
    fn what_files_declare_and_do_not_occupy_is_summed_and_the_most_named() {
        let base = crate::testutil::TmpDir::new();
        let root = base.join("src");
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::write(root.join("a/full"), vec![b'x'; 64 << 10]).unwrap();
        std::os::unix::fs::symlink("/a/target/longer/than/no/block", root.join("link")).unwrap();
        assert_eq!(unoccupied(&root, &[]).unwrap(), None);

        // A directory is read to its end before the ones in it: the most is met between the others.
        for (name, len) in [
            ("skipped", 8 << 20),
            ("a/one", 1 << 20),
            ("a/b/most", 4 << 20),
            ("a/b/c/last", 1 << 20),
        ] {
            let file = std::fs::File::create(root.join(name)).unwrap();
            file.set_len(len).unwrap();
        }
        std::fs::hard_link(root.join("a/b/most"), root.join("a/b/again")).unwrap();
        let found = unoccupied(&root, &["skipped"]).unwrap().unwrap();
        assert_eq!(
            (found.bytes, found.len, found.occupied),
            (6 << 20, 4 << 20, 0)
        );
        // Which of its two names is met first is the directory's to say.
        let named = ["most", "again"].map(|name| root.join("a/b").join(name));
        assert!(named.contains(&found.most), "{found:?}");
    }

    /// The bytes a copy reports are the ones it wrote. The kernel's own files declare a length of
    /// zero and hold more, which stands in for a file that changed between the count and the copy:
    /// taken from what the source declares, the copy would agree with it whatever landed.
    #[test]
    fn a_copy_counts_the_bytes_it_wrote() {
        let base = crate::testutil::TmpDir::new();
        let (src, dst) = (
            Path::new("/proc/sys/kernel/random"),
            base.path().join("dst"),
        );
        let Ok(before) = census(src, &[]) else {
            skip_incapable!("skipping: this host shows no {}", src.display());
            return;
        };
        let copied = copy_tree(src, &dst, &[]).expect("copied");
        let landed = census(&dst, &[]).expect("counted");
        assert_eq!(copied.bytes, landed.bytes, "{copied:?} against {landed:?}");
        assert!(
            copied.bytes > 0 && !copy_matches(&before, &copied, Some(&landed)),
            "files longer than they declared went unseen: {before:?}, then {copied:?}"
        );
    }

    /// A copy is checked against what its destination holds, and not only against its own account of
    /// what it did: a file, a link or a few bytes missing there is a copy that failed. A socket left
    /// behind is not, and a destination that held something of its own is not counted.
    #[test]
    fn a_copy_is_checked_against_what_landed() {
        let base = crate::testutil::TmpDir::new();
        let src = base.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        store_shaped_tree(&src);
        let _socket = std::os::unix::net::UnixListener::bind(src.join("s")).unwrap();
        let before = census(&src, &[]).unwrap();
        assert_eq!(before.special, 1);

        let mut wrong = Vec::new();
        type Damage = fn(&Path);
        let shapes: [(&str, Damage, bool); 3] = [
            ("untouched", |_| {}, true),
            (
                "a file gone",
                |d| std::fs::remove_file(d.join("late")).unwrap(),
                false,
            ),
            (
                "a file cut short",
                |d| {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(d.join("late"))
                        .unwrap()
                        .set_len(1)
                        .unwrap()
                },
                false,
            ),
        ];
        std::fs::write(src.join("late"), b"written last").unwrap();
        let before = census(&src, &[]).unwrap();
        for (n, (shape, damage, wanted)) in shapes.into_iter().enumerate() {
            let dst = base.path().join(format!("dst{n}"));
            let copied = copy_tree(&src, &dst, &[]).unwrap();
            damage(&dst);
            let landed = census(&dst, &[]).unwrap();
            if copy_matches(&before, &copied, Some(&landed)) != wanted {
                wrong.push(format!("{shape}: {before:?}, {copied:?}, {landed:?}"));
            }
            if !copy_matches(&before, &copied, None) {
                wrong.push(format!("{shape}: counted against a destination of its own"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_socket_is_counted_but_not_copied() {
        use std::os::unix::net::UnixListener;
        let base = crate::testutil::TmpDir::new();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        std::fs::create_dir_all(src.join("egress")).unwrap();
        std::fs::write(src.join("keep"), b"real").unwrap();
        // Exactly what a launch leaves behind. `std::fs::copy` fails outright on one, so a
        // copy that did not classify it would abort the whole migration.
        let _sock = UnixListener::bind(src.join("egress/proxy-1.sock")).unwrap();

        let before = census(&src, &[]).unwrap();
        assert_eq!(before.special, 1, "the socket is seen");
        assert_eq!(before.files, 1, "and is not counted as a file");

        let copied = copy_tree(&src, &dst, &[]).expect("a socket must not abort the copy");
        assert_eq!(copied, before, "both sides tally");
        assert!(dst.join("keep").exists());
        assert!(
            !dst.join("egress/proxy-1.sock").exists(),
            "a dead socket is not carried across"
        );
    }

    #[test]
    fn a_skipped_top_level_entry_is_left_behind_but_a_nested_namesake_is_not() {
        let base = crate::testutil::TmpDir::new();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        std::fs::create_dir_all(src.join("store")).unwrap();
        std::fs::write(src.join(POINTER), b"image = \"/x\"\n").unwrap();
        // A file of the same name deeper in the tree must still be copied: the skip list
        // names top-level entries, not a pattern.
        std::fs::write(src.join("store").join(POINTER), b"not the pointer").unwrap();

        let c = copy_tree(&src, &dst, &[POINTER]).unwrap();
        assert!(!dst.join(POINTER).exists(), "the pointer stays behind");
        assert!(dst.join("store").join(POINTER).exists(), "nested is copied");
        assert_eq!(c.files, 1);
        assert_eq!(census(&src, &[POINTER]).unwrap(), c);
    }

    #[test]
    fn a_provisioned_mkfs_runs_hardened_with_only_what_it_needs() {
        let args = |c: &Command| -> Vec<String> {
            std::iter::once(c.get_program())
                .chain(c.get_args())
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        let image = Path::new("/data/vol/sbx-storage.btrfs");
        let seed = Path::new("/data/vol/sbx-storage.seed");
        // Only what the caged command is built from is read; the tool store itself is never entered.
        let base = crate::testutil::TmpDir::new();

        // The host's own tool runs uncaged: its whole argument list names no descriptor.
        let host = mkfs_command(
            &Mkfs::Host(PathBuf::from("/usr/bin/mkfs.btrfs")),
            image,
            seed,
            "l",
            MetadataProfile::default(),
        )
        .expect("the host's command");
        // The default profile is named on the command line rather than left to `mkfs.btrfs`, whose
        // own default on a single device is `dup`.
        assert_eq!(
            args(&host),
            vec![
                "/usr/bin/mkfs.btrfs",
                "-q",
                "-m",
                "single",
                "-L",
                "l",
                "--rootdir",
                "/data/vol/sbx-storage.seed",
                // The image is the one positional, and options end before it: a path beginning
                // with `-` would otherwise be read as one.
                "--",
                "/data/vol/sbx-storage.btrfs"
            ]
        );

        let owned = mkfs_command(
            &Mkfs::Owned {
                bwrap: PathBuf::from("/e/bwrap"),
                store_nix: PathBuf::from("/d/store/nix"),
                bin: PathBuf::from("/nix/store/x-btrfs-progs/bin/mkfs.btrfs"),
                _tools: ToolStore::claim(&base.path().join("sbx")).expect("claimed"),
            },
            image,
            seed,
            "l",
            MetadataProfile::Dup,
        )
        .expect("the caged command");
        let a = args(&owned);
        assert_eq!(a[0], "/e/bwrap");
        // The mandatory syscall denylist, ahead of everything, as on every cage `compose` builds.
        assert_eq!(
            [1, 3, 5].map(|at| a[at].as_str()),
            ["--add-seccomp-fd"; 3],
            "{a:?}"
        );
        // One descriptor per filter, held open by the command: each number the list names is a
        // filter this process still holds.
        assert_eq!(
            a.iter().filter(|x| *x == "--add-seccomp-fd").count(),
            3,
            "{a:?}"
        );
        for at in [2, 4, 6] {
            let held = std::fs::read_link(format!("/proc/self/fd/{}", a[at])).expect("held open");
            assert!(
                held.to_string_lossy().starts_with("/memfd:sbx-seccomp"),
                "{held:?}"
            );
        }
        // Hardened like every other helper sbx runs, the network included: formatting an
        // image reaches nothing.
        for expected in [
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--clearenv",
            "--die-with-parent",
            "--cap-drop",
            // A session of its own: the filters refuse `ioctl(TIOCSTI)`, not an open of
            // `/dev/tty`, so without this the cage reaches the launching terminal.
            "--new-session",
        ] {
            assert!(
                a.contains(&expected.to_string()),
                "{expected} missing: {a:?}"
            );
        }
        // And a hostname of its own, so the fresh UTS namespace does not hand it the host's.
        let host_at = a.iter().position(|x| x == "--hostname").expect("named");
        assert_eq!(a[host_at + 1], "sbx-mkfs");
        // The store is read-only — it backs the binary's interpreter, nothing more.
        let nix_at = a.iter().position(|x| x == "/d/store/nix").expect("bound");
        assert_eq!(a[nix_at - 1], "--ro-bind");
        assert_eq!(a[nix_at + 1], "/nix");
        // The seed is read; only the image's own directory is writable. Binding the whole
        // parent is what lets mkfs create the file, and it is the sole write surface.
        let seed_at = a
            .iter()
            .position(|x| x == "/data/vol/sbx-storage.seed")
            .expect("bound");
        assert_eq!(a[seed_at - 1], "--ro-bind");
        assert_eq!(a.iter().filter(|x| *x == "--bind").count(), 1);
        // And the read-only seed has to survive the writable parent that contains it: bwrap
        // applies binds in argv order, so the parent must be emitted first or it covers the seed.
        let parent_at = a.iter().position(|x| x == "/data/vol").expect("bound");
        assert_eq!(a[parent_at - 1], "--bind");
        assert!(
            parent_at < seed_at,
            "the writable parent bind shadows the seed's read-only bind: {a:?}"
        );
        // The command still ends with the real invocation, arguments intact.
        assert_eq!(
            &a[a.len() - 9..],
            &[
                "-q",
                "-m",
                "dup",
                "-L",
                "l",
                "--rootdir",
                "/data/vol/sbx-storage.seed",
                "--",
                "/data/vol/sbx-storage.btrfs"
            ]
        );
    }

    #[test]
    fn free_bytes_reads_the_filesystem_holding_the_path() {
        let base = crate::testutil::TmpDir::new();
        // A real figure, and the same for a file as for its directory — enough to know the
        // call is answering about the filesystem rather than the entry.
        let dir = free_bytes(base.path()).expect("a mounted filesystem reports its free space");
        assert!(dir > 0);
        assert_eq!(free_bytes(Path::new("/nonexistent-by-construction")), None);
    }

    /// `Absent` is what sends `up` to suggest `sbx storage init` and `status` to report no image, so
    /// it means nothing can be at the image path. Something there that cannot be read, or that is
    /// not a file, is not that: a symlink loop fails the read for any uid, and a directory is no
    /// image. A path under a regular file cannot exist, so it stays absent, and a symlink to the
    /// image is followed.
    #[test]
    fn only_a_path_where_nothing_can_be_reads_as_an_absent_image() {
        let base = crate::testutil::TmpDir::new();
        let looped = base.path().join("loop.btrfs");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        let dir = base.path().join("dir.btrfs");
        std::fs::create_dir(&dir).unwrap();
        let file = base.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let image = base.path().join("vol.btrfs");
        std::fs::write(&image, b"").unwrap();
        let link = base.path().join("link.btrfs");
        std::os::unix::fs::symlink(&image, &link).unwrap();

        let read = |p: &Path| match state(p) {
            Ok(State::Absent) => "absent".to_string(),
            Ok(_) => "present".to_string(),
            Err(e) => format!("an error ({e})"),
        };
        let mut wrong = Vec::new();
        for (shape, path, wanted) in [
            ("a symlink loop", looped.clone(), "an error"),
            ("a directory", dir.clone(), "an error"),
            (
                "a path under a regular file",
                file.join("vol.btrfs"),
                "absent",
            ),
            ("a symlink to the image", link.clone(), "present"),
        ] {
            let got = read(&path);
            if !got.starts_with(wanted) {
                wrong.push(format!("{shape}: {got}, where {wanted} was wanted"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Each path locks through a file of its own, whatever extensions sit beside it, and never
    /// through itself; the tool store's lock keeps its name.
    #[test]
    fn each_path_locks_through_a_file_of_its_own() {
        let mut wrong = Vec::new();
        let (btrfs, img) = (
            lock_path(Path::new("/d/a.btrfs")),
            lock_path(Path::new("/d/a.img")),
        );
        if btrfs == img {
            wrong.push(format!("a.btrfs and a.img share {}", btrfs.display()));
        }
        let named_lock = lock_path(Path::new("/d/x.lock"));
        if named_lock == Path::new("/d/x.lock") {
            wrong.push("an image named x.lock is its own lock".to_string());
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        assert_eq!(
            lock_path(Path::new("/d/sbx/storage-tools")),
            Path::new("/d/sbx/storage-tools.lock")
        );
    }

    /// An image other accounts can read or write is narrowed to owner-only; one that already is, is
    /// left as it is, and so is the owner's own access.
    #[test]
    fn an_image_others_can_reach_is_narrowed_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("vol.btrfs");
        std::fs::write(&image, b"").unwrap();
        let mode = || std::fs::metadata(&image).unwrap().permissions().mode() & 0o777;

        let mut wrong = Vec::new();
        for (before, after, narrowed) in [
            (0o664, 0o600, true),
            (0o640, 0o600, true),
            (0o600, 0o600, false),
        ] {
            std::fs::set_permissions(&image, std::fs::Permissions::from_mode(before)).unwrap();
            let said = narrow_image_mode(&image).expect("the image is there");
            if (mode(), said) != (after, narrowed) {
                wrong.push(format!(
                    "{before:o}: became {:o}, narrowed {said}, where {after:o} and {narrowed} were wanted",
                    mode()
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn state_reports_absent_for_a_missing_image() {
        let base = crate::testutil::TmpDir::new();
        assert_eq!(
            state(&base.path().join("nope.btrfs")).unwrap(),
            State::Absent
        );
    }

    /// The `noexec` refusal is asked wherever a mount point is handed back, and not only after the
    /// `udisksctl mount` in `up`. There it would sit behind the two early returns of
    /// `ensure_mounted` and `up`, which hand back a volume already up. It would run on exactly one
    /// call in a volume's life — and a volume that refusal left up would be accepted by the *next*
    /// call, through the early return.
    ///
    /// The decision itself is what is pinned here; that the two hand-backs go through it is
    /// [`a_volume_already_up_is_handed_back_and_nothing_is_asked_of_udisks`]'s.
    #[test]
    fn a_noexec_mount_point_is_refused_wherever_it_is_handed_back() {
        let mp = PathBuf::from("/run/media/u/sbx");
        let err = refuse_noexec(mp.clone(), "rw,noexec,relatime")
            .expect_err("a noexec volume cannot host a store");
        assert!(err.contains("noexec"), "{err}");
        assert!(
            err.contains("/run/media/u/sbx"),
            "the refusal must name the mount point: {err}"
        );

        // An ordinary mount passes through unchanged, options that merely *contain* the word
        // included — the option list is comma-separated, not a substring search.
        assert_eq!(refuse_noexec(mp.clone(), "rw,relatime").unwrap(), mp);
        assert_eq!(
            refuse_noexec(mp.clone(), "rw,noexecfoo,relatime").unwrap(),
            mp,
            "`noexecfoo` is not `noexec`"
        );
        assert_eq!(refuse_noexec(mp.clone(), "").unwrap(), mp);
    }

    /// What [`bring_up`] did over the states `now` reads in turn, the last one again and again:
    /// its answer, what it asked of udisks, with ` failed` after what `fails`, and whether it had
    /// the volume taken down.
    fn brought_up(
        now: &[&dyn Fn() -> io::Result<State>],
        fails: &str,
        table: &str,
    ) -> (Result<PathBuf, String>, Vec<String>, bool) {
        let (asked, reads, undone) = (
            std::cell::RefCell::new(Vec::new()),
            std::cell::Cell::new(0),
            std::cell::Cell::new(false),
        );
        let got = bring_up(
            Path::new("/images/vol"),
            &|| {
                let read = reads.replace(reads.get() + 1);
                now[read.min(now.len() - 1)]()
            },
            &|args| {
                let line: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
                let line = line.join(" ");
                let answer = match args[0].to_str() {
                    Some(verb) if verb == fails => Err(format!("{verb} refused")),
                    Some("loop-setup") => Ok("Mapped file /images/vol as /dev/loop4.".into()),
                    Some("mount") => Ok("Mounted /dev/loop4 at /mnt/vol".into()),
                    _ => Ok(String::new()),
                };
                asked.borrow_mut().push(line);
                answer
            },
            &|| Ok(table.as_bytes().to_vec()),
            || undone.set(true),
        );
        (got.map(|up| up.at), asked.into_inner(), undone.get())
    }

    /// The mount table once `/dev/loop4` is mounted with `options`.
    fn table_with(options: &str) -> String {
        format!("36 35 0:50 / /mnt/vol {options} - btrfs /dev/loop4 rw\n")
    }

    fn up_with(options: &str) -> State {
        State::Mounted {
            loop_dev: "/dev/loop4".into(),
            mount_point: "/mnt/vol".into(),
            options: options.into(),
        }
    }

    /// A volume that is up is handed back as it is, and one mounted `noexec` refused, both by a
    /// launch and by what brings a volume up: neither attaches nor mounts anything.
    #[test]
    fn a_volume_already_up_is_handed_back_and_nothing_is_asked_of_udisks() {
        let launch = |options: &str| {
            mounted_or(Path::new("/images/vol"), Ok(up_with(options)), || {
                panic!("a volume that is up is brought up")
            })
            .map(|up| up.at)
        };
        let here = PathBuf::from("/mnt/vol");
        assert_eq!(launch("rw"), Ok(here.clone()));
        let refused = launch("rw,noexec").unwrap_err().to_string();
        assert!(refused.contains("noexec"), "{refused}");
        let (got, asked, undone) = brought_up(&[&|| Ok(up_with("rw"))], "", "");
        assert_eq!((got, asked, undone), (Ok(here), vec![], false));
        let (got, asked, undone) = brought_up(&[&|| Ok(up_with("rw,noexec"))], "", "");
        assert!(got.unwrap_err().contains("noexec") && asked.is_empty() && !undone);

        // Any other state is not a launch's to read: what brings the volume up reads it again,
        // under the lock.
        for now in [Ok(State::Detached), Err(io::Error::other("no table"))] {
            let brought = Up {
                at: PathBuf::from("/brought/up"),
                read_only: true,
            };
            let up = || Ok(brought.clone());
            let got = mounted_or(Path::new("/images/vol"), now, up);
            assert_eq!(got, Ok(brought));
        }
    }

    /// A filesystem that stopped taking writes says so in its own options, its mount still `rw`,
    /// and the volume is handed back as read-only wherever it is: already up, or just mounted.
    #[test]
    fn a_volume_that_takes_no_write_is_handed_back_as_read_only() {
        let line = |mount: &str, own: &str| {
            format!("36 35 0:50 / /mnt/vol {mount} - btrfs /dev/loop4 {own}\n")
        };
        for (mount, own, read_only) in [
            ("rw,nosuid", "rw,compress=zstd:3", false),
            ("rw,nosuid", "ro,compress=zstd:3", true),
            ("ro,nosuid", "rw,compress=zstd:3", true),
            ("rw,errors=ro", "rw,rofoo,foo.ro", false),
        ] {
            let table = line(mount, own);
            let (mount_point, options) = mount_of("/dev/loop4", table.as_bytes()).unwrap();
            let mounted = State::Mounted {
                loop_dev: "/dev/loop4".into(),
                mount_point,
                options,
            };
            let image = Path::new("/images/vol");
            let launch = mounted_or(image, Ok(mounted.clone()), || panic!("brought up"));
            let brought = |now: &dyn Fn() -> io::Result<State>| {
                bring_up(
                    image,
                    now,
                    &|_| Ok("Mounted /dev/loop4 at /mnt/vol".into()),
                    &|| Ok(table.clone().into_bytes()),
                    || {},
                )
            };
            let attached = || {
                Ok(State::Attached {
                    loop_dev: "/dev/loop4".into(),
                })
            };
            for (way, up) in [
                ("launch", launch.map_err(|e| e.to_string())),
                ("already up", brought(&|| Ok(mounted.clone()))),
                ("just mounted", brought(&attached)),
            ] {
                let up = up.expect("a volume that is mounted");
                assert_eq!(up.read_only, read_only, "{way}: {mount} - {own}");
            }
        }
    }

    /// What is said of a volume that takes no write names the image as one word to a shell, the way
    /// back, and the room left where that is known.
    #[test]
    fn a_read_only_volume_is_told_with_the_way_back() {
        let image = Path::new("/disk/my vol\nsbx: note: forged");
        let told = read_only_told(image, Some(3 << 20));
        assert!(told.contains("(3.0 MiB free there now)"), "{told}");
        assert_eq!(told.lines().count(), 1, "{told}");
        let word = crate::config::manage::path_word(image);
        for verb in ["down", "up"] {
            let command = format!("`sbx storage {verb} --image {word}`");
            assert!(told.contains(&command), "{told}");
        }
        assert!(!read_only_told(image, None).contains("free there"));
    }

    /// An image that is not there is told before anything is brought up, and so is a directory that
    /// is not there either.
    #[test]
    fn an_absent_image_is_told_before_anything_is_brought_up() {
        let base = crate::testutil::TmpDir::new();
        for (image, disk) in [("here.btrfs", false), ("disk/sbx.btrfs", true)] {
            let image = base.path().join(image);
            let got = mounted_or(&image, state(&image), || {
                panic!("a volume with no image is brought up")
            });
            assert_eq!(got, Err(NotUp::Absent(image.clone())));
            let told = until_the_image_is_back(&image);
            assert_eq!(told.contains("is its disk mounted?"), disk, "{told}");
        }
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
    }

    /// A device that carries the image already is the one mounted, and stays attached when the mount
    /// is refused: it is not this call's. One this call attached goes when anything after it fails,
    /// and so when the image turns out to be attached twice by then.
    #[test]
    fn an_image_is_attached_once_and_let_go_only_by_who_attached_it() {
        const MOUNT: &str = "mount -b /dev/loop4";
        const SETUP: &str = "loop-setup -f /images/vol";
        const DELETE: &str = "loop-delete -b /dev/loop4";
        let attached = || {
            Ok(State::Attached {
                loop_dev: "/dev/loop4".into(),
            })
        };
        let detached = || Ok(State::Detached);
        let twice = || Err(io::Error::other("attached more than once"));
        let up = || Ok(up_with("rw"));
        // Read before it is attached, after, and once the mount is refused.
        type Read<'a> = &'a dyn Fn() -> io::Result<State>;
        // The states read, what udisks refuses, the answer, and what udisks is asked.
        type Shape<'a> = (
            &'a str,
            &'a [Read<'a>],
            &'a str,
            Result<&'a str, &'a str>,
            &'a [&'a str],
        );
        let shapes: [Shape; 6] = [
            ("attached", &[&attached], "", Ok("/mnt/vol"), &[MOUNT]),
            (
                "attached, refused",
                &[&attached],
                "mount",
                Err("mount refused"),
                &[MOUNT],
            ),
            (
                "detached",
                &[&detached, &attached],
                "",
                Ok("/mnt/vol"),
                &[SETUP, MOUNT],
            ),
            (
                "detached, refused",
                &[&detached, &attached],
                "mount",
                Err("mount refused"),
                &[SETUP, MOUNT, DELETE],
            ),
            (
                "detached, mounted by the desktop first",
                &[&detached, &up],
                "mount",
                Ok("/mnt/vol"),
                &[SETUP, MOUNT],
            ),
            (
                "attached meanwhile by another",
                &[&detached, &twice],
                "",
                Err("attached more than once"),
                &[SETUP, DELETE],
            ),
        ];
        for (shape, now, fails, wanted, calls) in shapes {
            let (got, asked, undone) = brought_up(now, fails, &table_with("rw"));
            let wanted = wanted.map(PathBuf::from).map_err(str::to_string);
            assert_eq!((got, undone), (wanted, false), "{shape}");
            assert_eq!(asked, calls, "{shape}");
        }
    }

    /// A volume this call mounts is taken down before it is refused for being `noexec`: left up, the
    /// next command would find it mounted.
    #[test]
    fn a_volume_that_mounts_noexec_is_taken_down() {
        let detached = || Ok(State::Detached);
        let (got, _, undone) = brought_up(&[&detached], "", &table_with("rw,noexec"));
        assert!(got.unwrap_err().contains("noexec") && undone);
    }

    #[test]
    fn init_refuses_an_existing_image_so_a_store_is_never_destroyed() {
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("vol.btrfs");
        std::fs::write(&image, b"a store lives here").unwrap();
        let nowhere = Mkfs::Host(PathBuf::from("/nonexistent-by-construction"));
        let err = init(
            &image,
            DEFAULT_SIZE_BYTES,
            DEFAULT_LABEL,
            MetadataProfile::default(),
            &nowhere,
        )
        .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        // Untouched.
        assert_eq!(std::fs::read(&image).unwrap(), b"a store lives here");
    }

    /// The image *is* the whole data directory once the volume is adopted — the shared nix store,
    /// every project's home, `apt-keys/`, session state. `File::create` takes `0666 & ~umask`, so
    /// under the near-universal `umask 022` it landed `0644` and any other local account could read
    /// every byte by loop-mounting a copy. Tightening it later would not help: the image is read as
    /// raw bytes on the host, not through the mount.
    ///
    /// Asserted under a deliberately loose umask, because the umask is exactly what must not decide
    /// this. `lock_image` beside it already passes `mode(0o600)` for a file holding nothing but an
    /// flock.
    #[test]
    fn the_image_is_owner_only_whatever_the_umask_says() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("vol.btrfs");
        // A `mkfs` that succeeds without doing anything, so `init` runs to the end and leaves the
        // image it created in place to be inspected. What is under test is the open, not the format.
        // The stand-in is a host binary, which is a host prerequisite: a userland without `/bin/true`
        // (a cage over a distro root, a container built from nothing) cannot stage this, and that is
        // a skip rather than a failure about a file this test never meant to be about.
        let noop_path = PathBuf::from("/bin/true");
        if !noop_path.exists() {
            skip_incapable!("skipping: no `/bin/true` to stand in for a mkfs that does nothing");
            return;
        }
        let noop = Mkfs::Host(noop_path);

        // SAFETY: `umask` is a per-process scalar syscall; the previous value is restored below.
        let previous = unsafe { libc::umask(0o022) };
        let made = init(
            &image,
            DEFAULT_SIZE_BYTES,
            DEFAULT_LABEL,
            MetadataProfile::default(),
            &noop,
        );
        // SAFETY: restoring the value the call above returned.
        unsafe { libc::umask(previous) };
        made.expect("a no-op mkfs leaves init on its success path");

        let mode = std::fs::metadata(&image).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the image carries the whole data directory and must not take the umask's answer"
        );
        assert!(
            !work_path(&image).exists(),
            "the seed directory is cleaned up either way"
        );
    }

    /// The directories `init` creates on the way to the image are owner-only, whatever the umask
    /// says, like every other directory this crate makes: they name the image, which is the whole
    /// data directory once adopted, to anyone who can list them. One that already existed is left as
    /// it was.
    #[test]
    fn the_directories_init_creates_for_the_image_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::testutil::TmpDir::new();
        let before = std::fs::metadata(base.path()).unwrap().permissions().mode() & 0o777;
        let image = base.path().join("new/sub/x.btrfs");
        // A mkfs that cannot run: `init` fails once the directories are made, which is all this
        // looks at.
        let nowhere = Mkfs::Host(PathBuf::from("/nonexistent-by-construction"));

        // SAFETY: `umask` is a per-process scalar syscall; the previous value is restored below.
        let previous = unsafe { libc::umask(0o022) };
        let made = init(
            &image,
            DEFAULT_SIZE_BYTES,
            DEFAULT_LABEL,
            MetadataProfile::default(),
            &nowhere,
        );
        // SAFETY: restoring the value the call above returned.
        unsafe { libc::umask(previous) };
        assert!(made.is_err(), "a mkfs that cannot run formatted nothing");

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let wrong: Vec<_> = ["new", "new/sub"]
            .into_iter()
            .map(|d| (d, mode(&base.path().join(d))))
            .filter(|(_, m)| *m != 0o700)
            .map(|(d, m)| format!("{d}: {m:o}"))
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        assert_eq!(
            mode(base.path()),
            before,
            "a directory that existed was changed"
        );
    }

    /// A directory already named like the seed sits beside an image path the user chose, so it may
    /// be theirs. `init` refuses over it, naming it, before anything is created: emptying it would
    /// destroy what it holds, and taking it as it is would hand the volume's root its owner and mode.
    #[test]
    fn init_leaves_a_directory_named_like_the_seed_untouched() {
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("x.btrfs");
        let theirs = base.path().join("x.btrfs.seed/keep");
        std::fs::create_dir_all(&theirs).unwrap();
        std::fs::write(theirs.join("file"), b"theirs").unwrap();
        let nowhere = Mkfs::Host(PathBuf::from("/nonexistent-by-construction"));

        let err = init(
            &image,
            DEFAULT_SIZE_BYTES,
            DEFAULT_LABEL,
            MetadataProfile::default(),
            &nowhere,
        )
        .unwrap_err();
        assert!(
            err.contains(&base.path().join("x.btrfs.seed").display().to_string()),
            "the refusal names the directory: {err}"
        );
        assert_eq!(
            std::fs::read(theirs.join("file")).ok().as_deref(),
            Some(&b"theirs"[..]),
            "a directory init did not create was emptied"
        );
        assert!(
            image.symlink_metadata().is_err(),
            "a refused format left an image behind"
        );
    }

    /// Two `init`s of one image are serialized by its lock. The second waits while the first holds
    /// it, creating nothing, not even the seed the first is formatting from, then finds the image
    /// the first made and refuses it as it would have had it come later. Unlocked, the second would
    /// meet the first's seed and be told to remove it if a format that did not finish had left it,
    /// while that format is reading it.
    #[test]
    fn a_second_init_of_one_image_waits_for_the_first_then_refuses() {
        if !Path::new("/bin/true").exists() {
            skip_incapable!("skipping: no `/bin/true` to stand in for a mkfs that does nothing");
            return;
        }
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("a.btrfs");
        let seed = work_path(&image);
        // This test stands in for the first `init`: it holds the image's lock.
        let first = lock_image(&image).expect("locked");
        let mut second = None;
        let waited = crate::testutil::waits_for_the_lock_at(
            &lock_path(&image),
            first,
            || {
                for made in [&seed, &image] {
                    assert!(made.symlink_metadata().is_err(), "made {}", made.display());
                }
                // The first makes its image, and lets go.
                std::fs::write(&image, b"the first one's volume").unwrap();
            },
            || {
                second = Some(init(
                    &image,
                    DEFAULT_SIZE_BYTES,
                    DEFAULT_LABEL,
                    MetadataProfile::default(),
                    &Mkfs::Host(PathBuf::from("/bin/true")),
                ));
            },
        );
        assert!(waited, "the second init did not wait for the first");
        let refused = second.expect("the second init ran").expect_err("refused");
        assert!(refused.contains("already exists"), "{refused}");
        assert_eq!(
            std::fs::read(&image).unwrap(),
            b"the first one's volume",
            "the first one's image was touched"
        );
    }

    /// The host's own `mkfs.btrfs` is used where an account's `PATH` leaves out the directory its
    /// package puts it in. In a process of its own, for a `PATH` that names nothing.
    #[test]
    fn the_hosts_mkfs_is_found_where_path_does_not_name_it() {
        let there = ["/usr/sbin/mkfs.btrfs", "/sbin/mkfs.btrfs"];
        if !there.iter().any(|tool| Path::new(tool).is_file()) {
            skip_incapable!("skipping: no `mkfs.btrfs` in `/usr/sbin` nor in `/sbin`");
            return;
        }
        const ENTRY: &str = concat!(module_path!(), "::a_mkfs_looked_for_under_an_empty_path");
        let dir = crate::testutil::TmpDir::new();
        let ran = crate::testutil::run_within(
            crate::testutil::alone(ENTRY, dir.path())
                .env("PATH", dir.path())
                .env("SBX_DATA_DIR", dir.path())
                .stdin(std::process::Stdio::null()),
            ENTRY,
        );
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    #[test]
    #[ignore = "run alone by the_hosts_mkfs_is_found_where_path_does_not_name_it"]
    fn a_mkfs_looked_for_under_an_empty_path() {
        crate::testutil::when_run_alone(|_| match resolve_mkfs() {
            Ok(Mkfs::Host(_)) => Ok(()),
            Ok(Mkfs::Owned { .. }) => Err(io::Error::other("one was provisioned")),
            Err(why) => Err(io::Error::other(why)),
        });
    }

    /// Under a provisioned mkfs this process already holds the tool store's lock, so an image at
    /// the tool store's own path, whose lock file that is, would wait on itself forever. It is
    /// refused instead, and the call returns.
    #[test]
    fn an_image_at_the_tool_store_path_is_refused_rather_than_waited_on() {
        let base = crate::testutil::TmpDir::new();
        let tools = ToolStore::claim(&base.path().join("sbx")).expect("claimed");
        let image = tools.dir.clone();
        let mkfs = Mkfs::Owned {
            bwrap: PathBuf::from("/nonexistent-by-construction/bwrap"),
            store_nix: PathBuf::from("/nonexistent-by-construction/nix"),
            bin: PathBuf::from("/nonexistent-by-construction/mkfs.btrfs"),
            _tools: tools,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let made = init(
                &image,
                DEFAULT_SIZE_BYTES,
                DEFAULT_LABEL,
                MetadataProfile::default(),
                &mkfs,
            );
            let _ = tx.send(made);
        });
        let made = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("init returned rather than waiting on its own lock");
        let err = made.expect_err("refused");
        assert!(err.contains("btrfs-progs"), "{err}");
    }

    /// The formatted volume takes the image's name only where nothing is, and the cleanup removes
    /// nothing this call did not make. A `create_new` that refuses because an image appeared since
    /// the path was found free leaves that image the other party's, so replacing or unlinking it
    /// would destroy exactly what the refusal protects. A dangling symlink reproduces the refusal
    /// without a race: the check follows the link and reports nothing there, while `O_EXCL` refuses
    /// the link itself.
    #[test]
    fn init_leaves_behind_a_path_it_did_not_create() {
        let formats = PathBuf::from("/bin/true");
        if !formats.exists() {
            skip_incapable!("skipping: no `/bin/true` to stand in for a mkfs that does nothing");
            return;
        }
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("vol.btrfs");
        let formats = Mkfs::Host(formats);

        std::os::unix::fs::symlink(base.path().join("elsewhere.btrfs"), &image).unwrap();
        assert!(
            !image.exists(),
            "the existence check must not see the path, so the open is what refuses"
        );
        let err = init(
            &image,
            DEFAULT_SIZE_BYTES,
            DEFAULT_LABEL,
            MetadataProfile::default(),
            &formats,
        )
        .expect_err("the name is taken");
        assert!(err.contains("cannot create image"), "{err}");
        assert!(
            image
                .symlink_metadata()
                .is_ok_and(|there| there.is_symlink())
                && !image.exists(),
            "a path this call did not create must survive the refusal"
        );
        assert!(
            !work_path(&image).exists(),
            "the directory it formatted in is cleaned up either way"
        );
    }

    /// The directory a volume is formatted in is never the image's own path, whatever its name ends
    /// with, nor the one of an image that differs by its extension.
    #[test]
    fn a_volume_is_created_whatever_the_name_of_its_image_ends_with() {
        if !Path::new("/bin/true").exists() {
            skip_incapable!("skipping: no `/bin/true` to stand in for a mkfs that does nothing");
            return;
        }
        let mut wrong = Vec::new();
        for name in ["x.seed", "x.lock", "x.btrfs", "x"] {
            let base = crate::testutil::TmpDir::new();
            let image = base.path().join(name);
            let made = init(
                &image,
                DEFAULT_SIZE_BYTES,
                DEFAULT_LABEL,
                MetadataProfile::default(),
                &Mkfs::Host(PathBuf::from("/bin/true")),
            );
            if made.is_err() || !image.is_file() || work_path(&image).exists() {
                wrong.push(format!("{name}: {made:?}"));
            }
        }
        if work_path(Path::new("/d/a.btrfs")) == work_path(Path::new("/d/a.img")) {
            wrong.push("a.btrfs and a.img are formatted in one directory".to_string());
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn init_refuses_an_unsafe_label_before_touching_the_disk() {
        let base = crate::testutil::TmpDir::new();
        let image = base.path().join("vol.btrfs");
        let nowhere = Mkfs::Host(PathBuf::from("/nonexistent-by-construction"));
        assert!(
            init(
                &image,
                DEFAULT_SIZE_BYTES,
                "../escape",
                MetadataProfile::default(),
                &nowhere
            )
            .is_err()
        );
        assert!(
            !image.exists(),
            "nothing may be created for a refused label"
        );
    }

    #[test]
    fn the_default_image_is_a_sibling_of_the_data_directory_not_inside_it() {
        let img = default_image(Path::new("/home/u/.local/share"));
        assert_eq!(img, PathBuf::from("/home/u/.local/share/sbx-storage.btrfs"));
        // Load-bearing: the volume *becomes* `<base>/sbx`, so an image inside it would be
        // hidden by its own mount.
        assert!(!img.starts_with("/home/u/.local/share/sbx/"));
    }

    #[test]
    fn a_volume_is_recommended_only_where_it_adds_something() {
        // The two things a volume brings are block sharing and compression, so the question is
        // whether either is missing — not whether the filesystem is copy-on-write.
        for cow in [FsKind::Btrfs, FsKind::Zfs, FsKind::Bcachefs] {
            assert!(
                !volume_adds_anything(Some(cow), None),
                "{} already has both",
                cow.name()
            );
        }
        // Nothing persistent lives on a tmpfs, so housing a data directory in a volume there is
        // beside the point — however un-copy-on-write it is.
        assert!(!volume_adds_anything(Some(FsKind::Tmpfs), None));
        // ext lacks both; XFS shares blocks but does not compress, which the volume still adds.
        assert!(volume_adds_anything(Some(FsKind::Ext), None));
        assert!(volume_adds_anything(Some(FsKind::Xfs), None));

        // An unrecognized filesystem has no table to consult, so the measurement decides — and
        // only a definite "it cannot share blocks" is enough to recommend one.
        let unknown = Some(FsKind::Other(0xdead));
        assert!(volume_adds_anything(unknown, Some(false)));
        assert!(!volume_adds_anything(unknown, Some(true)));
        assert!(
            !volume_adds_anything(unknown, None),
            "an unmeasurable unknown filesystem is not a recommendation"
        );

        // And a filesystem that could not be identified at all is never a recommendation.
        assert!(!volume_adds_anything(None, Some(false)));
    }

    #[test]
    fn a_copy_on_write_filesystem_is_recognized_as_one() {
        assert!(FsKind::Btrfs.is_cow());
        assert!(FsKind::Zfs.is_cow());
        assert!(FsKind::Bcachefs.is_cow());
        // The filesystems a volume actually helps are not copy-on-write.
        assert!(!FsKind::Ext.is_cow());
        assert!(!FsKind::Xfs.is_cow());
        // Ephemeral is a separate axis from copy-on-write, and the reason a volume is pointless
        // on a tmpfs — where the data directory's problem is that it will not be there at all.
        assert!(FsKind::Tmpfs.is_ephemeral());
        assert!(!FsKind::Btrfs.is_ephemeral());
        assert!(!FsKind::Ext.is_ephemeral());
        assert_eq!(FsKind::Ext.name(), "ext4");
        assert!(FsKind::Other(0xdead).name().contains("0x0000dead"));
    }

    #[test]
    fn fs_kind_reads_the_filesystem_and_walks_up_to_an_existing_ancestor() {
        let base = crate::testutil::TmpDir::new();
        // A real directory sits on some filesystem — whichever the test host uses.
        assert!(fs_kind(base.path()).is_some());
        // A path that does not exist yet has no filesystem of its own...
        let missing = base.path().join("a/b/c");
        assert_eq!(fs_kind(&missing), None);
        // ...but resolves to the nearest ancestor that does — the filesystem it would be
        // created on, which is what a first-run probe needs before the data directory exists.
        assert_eq!(fs_kind_of_nearest(&missing), fs_kind(base.path()));
        // And that ancestor is reachable as a path, not only as a kind: a probe that measures
        // something about the filesystem must measure it on the very directory whose kind was
        // read, or the two signals would describe different filesystems on a first run.
        assert_eq!(nearest_existing(&missing), Some(base.path()));
        assert_eq!(nearest_existing(base.path()), Some(base.path()));
    }

    /// Build a `Preflight` with each signal set explicitly, so the derived decisions can be
    /// exercised without a real host, a mount, or a daemon.
    fn preflight(
        kernel_btrfs: bool,
        loop_control: bool,
        udisks: bool,
        host_fs: Option<FsKind>,
        remote_session: bool,
    ) -> Preflight {
        Preflight {
            kernel_btrfs,
            loop_control,
            udisks,
            host_fs,
            // Only an unrecognized filesystem is ever measured, and these cases name theirs.
            shares_blocks: None,
            remote_session,
            wsl: false,
        }
    }

    #[test]
    fn preflight_separates_can_mount_from_worth_recommending() {
        // A local ext4 desktop with everything present: mountable and worth recommending.
        let ideal = preflight(true, true, true, Some(FsKind::Ext), false);
        assert!(ideal.can_mount());
        assert!(ideal.mount_blocker().is_none());
        assert!(ideal.recommends_volume());

        // Already copy-on-write: mountable, but a volume would add nothing, so not recommended.
        let cow = preflight(true, true, true, Some(FsKind::Btrfs), false);
        assert!(cow.can_mount());
        assert!(
            !cow.recommends_volume(),
            "no point wrapping a copy-on-write filesystem in a volume"
        );

        // Remote session: udisks would ask for a password, so it is not recommended — but it is
        // not a hard blocker either, since the mount could still be authorized.
        let remote = preflight(true, true, true, Some(FsKind::Ext), true);
        assert!(remote.can_mount());
        assert!(!remote.recommends_volume());

        // WSL: it can be mounted on request, and is not advised.
        let wsl = Preflight { wsl: true, ..ideal };
        assert!(wsl.can_mount());
        assert!(!wsl.recommends_volume());

        // Kernel btrfs not detected but the hardware is there: not recommended (conservative),
        // yet not blocked — a mount would try to autoload the module.
        let no_kernel = preflight(false, true, true, Some(FsKind::Ext), false);
        assert!(no_kernel.can_mount());
        assert!(no_kernel.mount_blocker().is_none());
        assert!(!no_kernel.recommends_volume());
    }

    #[test]
    fn a_remote_session_is_detected_from_either_ssh_variable() {
        use std::ffi::OsStr;
        let set = Some(OsStr::new("x"));
        // Either SSH variable alone marks the session remote — so a client that exports only one
        // is still recognised, and the recommendation is withheld where udisks would need a password.
        assert!(is_remote_session(set, None), "SSH_CONNECTION alone");
        assert!(is_remote_session(None, set), "SSH_TTY alone");
        assert!(is_remote_session(set, set));
        // Neither set is the locally-active session the whole feature is built for.
        assert!(!is_remote_session(None, None));
    }

    #[test]
    fn a_missing_hard_requirement_is_a_named_blocker() {
        // No udisks and no loop are the genuinely fatal cases, and the blocker names each.
        let no_udisks = preflight(true, true, false, Some(FsKind::Ext), false);
        assert!(!no_udisks.can_mount());
        assert!(no_udisks.mount_blocker().unwrap().contains("udisks"));

        let no_loop = preflight(true, false, true, Some(FsKind::Ext), false);
        assert!(no_loop.mount_blocker().unwrap().contains("loop"));

        // Both missing: both are named, so one message explains the whole situation.
        let neither = preflight(true, false, false, Some(FsKind::Ext), false);
        let msg = neither.mount_blocker().unwrap();
        assert!(msg.contains("loop") && msg.contains("udisks"), "{msg}");
    }

    /// A path or a device a volume refusal names is written out. A mount point is named after the
    /// label whoever made the image chose, the tool store sits in the data directory, a link the
    /// copy refuses is named by what a cage wrote, and a loop device is read from udisks' report: a
    /// line break in one would start a line of its own that reads as sbx's.
    #[test]
    fn every_path_a_volume_refusal_names_is_written_out() {
        let base = crate::testutil::TmpDir::new();
        let forged = "sbx: note: forged";
        let odd = base.path().join(format!("odd\n{forged}"));
        std::fs::create_dir_all(&odd).unwrap();
        let link = odd.join(format!("link\n{forged}"));
        std::os::unix::fs::symlink("/", &link).unwrap();
        let said = [
            (
                "is mounted noexec",
                refuse_noexec(odd.clone(), "rw,noexec").expect_err("a noexec mount"),
            ),
            (
                "is a symbolic link in the destination",
                refuse_link_at(&link).expect_err("a link").to_string(),
            ),
            (
                "another sbx is working on",
                wait_note(&odd, TOOL_STORE_WAIT),
            ),
            (
                "this process's mount table does not show it",
                mounted_here(&format!("loop9\n{forged}"), b"", &odd)
                    .expect_err("a mount the table does not show"),
            ),
            (
                "it holds only the btrfs-progs",
                tool_store_left_behind(&odd, &io::Error::from(io::ErrorKind::PermissionDenied)),
            ),
            (
                "still shows what it held",
                held_after_deletion(&odd, "/dev/loop9", Some(&odd)),
            ),
            (
                "is not a regular file",
                taken(&odd).expect("a directory at the path"),
            ),
            (
                "could not enable compression on",
                compression_refused(&odd, &io::Error::from(io::ErrorKind::Unsupported)),
            ),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A size `--size` was given is named as typed, and a host program that failed is relayed on
    /// one line: the size is the user's to type and the output is the program's own, so a line
    /// break in either is written out rather than starting a line that reads as sbx's.
    #[test]
    fn a_refused_size_and_a_failed_program_stay_on_their_line() {
        let forged = "sbx: note: forged";
        let program = |script: String| {
            run(Command::new("sh").arg("-c").arg(script)).expect_err("the program fails")
        };
        let said = [
            (
                "not a size",
                parse_size(&format!("x\n{forged}")).expect_err("not a size"),
            ),
            (
                "size too small",
                parse_size("1\n M").expect_err("too small"),
            ),
            (
                "size too large",
                parse_size("99999999999999\n T").expect_err("too large"),
            ),
            (
                "failed: boom",
                program(format!("printf 'boom\\n{forged}' >&2; exit 1")),
            ),
            (
                "failed: out",
                program(format!("printf 'out\\n{forged}'; exit 1")),
            ),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| !text.contains(phrase) || text.contains('\n'))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

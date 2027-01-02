//! `sbx storage`: create, mount and inspect a volume sbx owns for its data directory.
//!
//! The data directory is the one tree that grows without bound, and on a filesystem whose
//! inode table is fixed at creation it can crowd the host long before the disk is full. A
//! volume turns the whole tree into a single host file that compresses and grows on demand.
//!
//! Adopting a volume is one deliberate act — `sbx storage use` — which records it so every
//! later command mounts and follows it with nothing to remember and no variable to carry.
//! Until then nothing changes, so no existing installation behaves differently for having
//! been upgraded. `SBX_DATA_DIR` still overrides everything, for a one-off.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::{config, diag, help, sandbox, session, storage, store, style};

/// The data directory sbx would use with no volume in play. Everything here is anchored to it
/// rather than to the live one: once a pointer redirects sbx into a volume, the live directory
/// *is* the mount point, whose parent is somewhere under `/run` — not where the image and the
/// pointer live.
fn default_dir() -> Result<PathBuf, String> {
    store::Layout::default_data_dir()
        .ok_or_else(|| "cannot locate sbx's data directory".to_string())
}

/// Record that where the data lives was decided by hand, so the first interactive launch does not
/// decide it again. A volume is adopted there without a question, and over a directory a user has
/// just left with `unuse`, or beside an image `init` created before they chose to `use` it, that
/// would undo their choice in silence.
fn decided_by_hand(dir: &Path) {
    storage::mark_offered(dir);
}

/// The image a volume is created at, and adopted from, when `--image` names none: beside the data
/// directory.
fn default_image() -> Result<PathBuf, String> {
    let dir = default_dir()?;
    let base = dir
        .parent()
        .ok_or_else(|| "cannot locate the data directory's parent".to_string())?;
    Ok(storage::default_image(base))
}

/// `sbx storage <verb>` for `image`, as a message recommends it: the image named, as one word to a
/// shell, unless a verb that is given none takes that very one.
fn command_on(verb: &str, image: &Path) -> String {
    if default_image().is_ok_and(|default| default == image) {
        return format!("sbx storage {verb}");
    }
    format!(
        "sbx storage {verb} --image {}",
        config::manage::path_word(image)
    )
}

/// The image a verb that acts on an existing volume takes: an explicit `--image`, else the volume
/// sbx follows, else the default one.
///
/// Refused where the pointer cannot be read and no `--image` is given: which volume sbx follows is
/// then unknown, and the default one may be another.
fn followed_or_named(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if explicit.is_none() {
        let followed = storage::read_pointer(&default_dir()?).map_err(|e| {
            format!("cannot read the volume pointer ({e}) — name the volume with `--image`")
        })?;
        if let Some(image) = followed {
            return Ok(image);
        }
    }
    image_path(explicit)
}

/// Resolve the image path: an explicit `--image`, else the default beside the data directory.
fn image_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    let image = match explicit {
        Some(p) => {
            if !p.is_absolute() {
                return Err(format!(
                    "--image must be an absolute path (got {})",
                    diag::visible_path(&p)
                ));
            }
            p
        }
        None => default_image()?,
    };
    // Checked here, where every subcommand resolves its image, so a path the pointer file cannot
    // carry is refused before anything is created or mounted — `storage::write_pointer` holds the
    // same rule, and would otherwise only reach it once a volume was already up. The default path is
    // checked too: it is built from the plain data directory, which `$XDG_DATA_HOME` or `$HOME`
    // decides.
    storage::pointer_can_name(&image)?;
    Ok(image)
}

/// The subtrees a launch fills, which hold real data: exactly what adopting a volume would strand.
/// One counts as soon as it is there, since a launch in another terminal makes `store` before it
/// downloads anything into it.
const LAUNCH_SUBTREES: &[&str] = &["store", "projects", "apps"];

/// The other subtrees a volume would strand: what a user installed or configured, before any launch
/// for some, so a data directory with no `store` may hold it. The rest of the directory is sockets,
/// records and copies of what the binary embeds, which the next launch makes again.
///
/// One counts by what is in it. A verb leaves it behind emptied, with its lock and its records,
/// whose names start with a dot, and that is nothing to strand.
const KEPT_SUBTREES: &[&str] = &["plugins", "stores", "plugin-state", "apt-keys"];

/// What the default data directory already holds, so adoption can refuse to orphan it. A subtree of
/// [`KEPT_SUBTREES`] that cannot be read is held to hold something: not knowing must not hide it.
fn occupied_subtrees(dir: &Path) -> Vec<&'static str> {
    let filled = |name: &&str| match std::fs::read_dir(dir.join(name)) {
        Ok(mut entries) => entries.any(|entry| {
            entry.map_or(true, |e| {
                !e.file_name().as_encoded_bytes().starts_with(b".")
            })
        }),
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    };
    let launched = LAUNCH_SUBTREES.iter().filter(|n| dir.join(n).is_dir());
    let kept = KEPT_SUBTREES.iter().filter(|n| filled(n));
    launched.chain(kept).copied().collect()
}

pub(crate) fn storage_cmd(args: &[OsString]) -> ExitCode {
    if let Some(code) = help::maybe_help("storage", args) {
        return code;
    }
    match args.first().and_then(|a| a.to_str()) {
        Some("init") => init(args[1..].to_vec()),
        Some("status") => status(args[1..].to_vec()),
        Some("up") => up(args[1..].to_vec()),
        Some("down") => down(args[1..].to_vec()),
        Some("use") => use_volume(args[1..].to_vec()),
        Some("migrate") => migrate(args[1..].to_vec()),
        Some("unuse") => unuse_volume(args[1..].to_vec()),
        // The bare verb prints the page, and a word that names no subcommand, UTF-8 or not, is
        // refused by name.
        _ => crate::cli::unknown_subcommand(&["storage"], args),
    }
}

/// Whether the data directory `dir` holds data, which adopting a volume would hide.
pub(crate) fn holds_data(dir: &Path) -> bool {
    !occupied_subtrees(dir).is_empty()
}

/// What a caller of [`storage_args`] asks of a volume, named by its file.
#[derive(Clone, Copy)]
pub(crate) enum Ask<'a> {
    /// Create one that can grow to `size`, whose metadata is written `twice` or once.
    Create {
        image: &'a str,
        size: &'a str,
        label: Option<&'a str>,
        twice: bool,
    },
    /// Copy the data into it, and keep it there from then on.
    Migrate(&'a str),
    /// Keep the data in it from now on.
    Use(&'a str),
    /// Keep the data in the plain directory again.
    Unuse,
    /// Mount the one that is followed.
    Up,
    /// Unmount and detach the one that is followed.
    Down,
}

/// The arguments of `sbx` that do what is asked, for a process that runs it, or what is wrong with
/// a path, a size or a label in it: none of them can be taken for an option. The verbs still judge
/// what they are given.
pub(crate) fn storage_args(ask: Ask<'_>) -> Result<Vec<OsString>, String> {
    let file = |image: &str| {
        storage::pointer_can_name(Path::new(image))?;
        Ok::<_, String>(vec!["--image".to_string(), image.to_string()])
    };
    let (verb, options) = match ask {
        Ask::Create {
            image,
            size,
            label,
            twice,
        } => {
            storage::parse_size(size)?;
            let mut options = file(image)?;
            options.extend(["--size".into(), size.into()]);
            if let Some(label) = label {
                storage::check_label(label)?;
                if label.starts_with('-') {
                    return Err("a label does not begin with a dash".to_string());
                }
                options.extend(["--label".into(), label.into()]);
            }
            options.extend(twice.then(|| "--metadata-dup".into()));
            ("init", options)
        }
        Ask::Migrate(image) => ("migrate", file(image)?),
        Ask::Use(image) => ("use", file(image)?),
        Ask::Unuse => ("unuse", Vec::new()),
        Ask::Up => ("up", Vec::new()),
        Ask::Down => ("down", Vec::new()),
    };
    let line = ["storage".to_string(), verb.to_string()].into_iter();
    Ok(line.chain(options).map(OsString::from).collect())
}

/// Pull the options these verbs share out of an argument list. A value a verb could do nothing with
/// is refused here, as an argument that does not parse, before anything is looked up or fetched.
#[derive(Debug)]
struct Opts {
    image: Option<PathBuf>,
    /// In bytes.
    size: Option<u64>,
    label: Option<String>,
    metadata_dup: bool,
    json: bool,
    force: bool,
}

/// The options each verb of `sbx storage` reads.
const READ_BY: &[(&str, &[&str])] = &[
    ("init", &["--image", "--size", "--label", "--metadata-dup"]),
    ("status", &["--image", "--json"]),
    ("up", &["--image"]),
    ("down", &["--image"]),
    ("use", &["--image", "--force"]),
    ("migrate", &["--image", "--force"]),
    ("unuse", &[]),
];

/// Parse the options of one `storage` verb, admitting only the ones that verb reads.
///
/// The options are shared by the parser and were accepted by every verb, so `sbx storage use
/// --size 50G` exited 0 having ignored the size, and `sbx storage status --force` was taken for a
/// command. An option a verb never reads is a question about a different verb, and answering it
/// with silence reads as agreement.
fn parse_opts_for(args: Vec<OsString>, verb: &str) -> Result<Opts, String> {
    let reads = READ_BY.iter().find(|(name, _)| *name == verb);
    let permitted = reads.map_or(&[][..], |(_, options)| *options);
    let opts = parse_opts(args)?;
    for (flag, present) in [
        ("--image", opts.image.is_some()),
        ("--size", opts.size.is_some()),
        ("--label", opts.label.is_some()),
        ("--metadata-dup", opts.metadata_dup),
        ("--json", opts.json),
        ("--force", opts.force),
    ] {
        if present && !permitted.contains(&flag) {
            return Err(format!(
                "`{flag}` is not read by `storage {verb}` (it takes {}) — refusing rather than \
                 ignoring it",
                if permitted.is_empty() {
                    "no options".to_string()
                } else {
                    permitted.join(", ")
                }
            ));
        }
    }
    Ok(opts)
}

fn parse_opts(args: Vec<OsString>) -> Result<Opts, String> {
    let mut o = Opts {
        image: None,
        size: None,
        label: None,
        metadata_dup: false,
        json: false,
        force: false,
    };
    // The image is kept as an `OsString`: a path is not required to be UTF-8, and refusing
    // one that is not would rule out a perfectly good directory.
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--json") => o.json = true,
            Some("--force") => o.force = true,
            Some("--metadata-dup") => o.metadata_dup = true,
            Some("--image") => {
                let path = crate::cli::option_os(it.next(), "--image", "an absolute path")?;
                o.image = Some(image_path(Some(PathBuf::from(path)))?)
            }
            Some("--size") => {
                let size = crate::cli::option_text(it.next(), "--size", "a size such as 200G")?;
                o.size = Some(storage::parse_size(size)?)
            }
            Some("--label") => {
                let label = crate::cli::option_text(it.next(), "--label", "a label")?;
                storage::check_label(label)?;
                o.label = Some(label.to_string())
            }
            _ => {
                return Err(format!(
                    "unknown option `{}`",
                    diag::visible(&a.to_string_lossy())
                ));
            }
        }
    }
    Ok(o)
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    diag::error(&format!("sbx storage: {msg}"));
    ExitCode::FAILURE
}

/// A malformed invocation, which is exit 2 everywhere else in this CLI. Through [`fail`],
/// `sbx storage init --image` (no value) would answer 1, the code that means the command ran and
/// did not work.
fn fail_usage(msg: impl std::fmt::Display) -> ExitCode {
    diag::error(&format!("sbx storage: {msg}"));
    ExitCode::from(2)
}

/// Fail early, with one message naming every missing prerequisite, when this host cannot mount a
/// btrfs volume — rather than surfacing the first obstacle deep inside the mount sequence, where
/// the message would be about a socket or a device instead of about the missing capability. Then
/// when there is no image to mount, saying what brings one: `init`, unless sbx follows this very
/// volume, whose data an empty one in its place would not bring back.
fn ensure_mountable(image: &Path) -> Result<(), String> {
    if let Some(blocker) = storage::mount_blocker() {
        return Err(format!(
            "this host cannot mount a btrfs volume: {blocker}\n\
             \x20      $SBX_DATA_DIR can still point sbx at an existing btrfs mount"
        ));
    }
    if !matches!(storage::state(image), Ok(storage::State::Absent)) {
        return Ok(());
    }
    let followed = default_dir().is_ok_and(|dir| {
        storage::read_pointer(&dir).is_ok_and(|followed| followed.as_deref() == Some(image))
    });
    Err(format!(
        "{} does not exist — {}",
        shown_path(image),
        if followed {
            followed_image_gone(image)
        } else {
            format!("create it with `{}`", command_on("init", image))
        }
    ))
}

/// What to do about the followed volume of `image`, which is not there, for the verb that acts on
/// it.
fn followed_image_gone(image: &Path) -> String {
    format!(
        "sbx is set to use it, and {}",
        storage::until_the_image_is_back(image)
    )
}

fn init(args: Vec<OsString>) -> ExitCode {
    let opts = match parse_opts_for(args, "init") {
        Ok(o) => o,
        Err(e) => return fail_usage(e),
    };
    let image = match image_path(opts.image) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let size = opts.size.unwrap_or(storage::DEFAULT_SIZE_BYTES);
    let label = opts.label.as_deref().unwrap_or(storage::DEFAULT_LABEL);
    let metadata = if opts.metadata_dup {
        storage::MetadataProfile::Dup
    } else {
        storage::MetadataProfile::Single
    };

    // Asked before the tools are resolved, which can fetch them, and again by `storage::init`.
    if let Some(why) = storage::taken(&image) {
        return fail(why);
    }

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    // A volume that cannot be mounted here is still worth creating on request — the user may know
    // more than the probe — so this warns rather than refuses, but says so before the work.
    if let Some(blocker) = storage::mount_blocker() {
        diag::error(&format!(
            "sbx storage: note: this host cannot mount it — {blocker}"
        ));
        diag::hint(
            "       the volume will still be created; `sbx storage use` needs those to start using it.",
        );
    }
    outln!("{}", creating_line(&image, size));
    // Resolved before the image is created, so a host without btrfs-progs learns that sbx is
    // fetching its own rather than watching an unexplained pause.
    let mkfs = match storage::resolve_mkfs() {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    outln!("  formatting with {}", mkfs.origin());
    if let Err(e) = storage::init(&image, size, label, metadata, &mkfs) {
        return fail(e);
    }
    if let Ok(dir) = default_dir() {
        decided_by_hand(&dir);
    }
    outln!(
        "  {}created{} — {}",
        pal.ok,
        pal.reset,
        style::prose(
            &format!("start using it with `{}`", command_on("use", &image)),
            &pal
        )
    );
    ExitCode::SUCCESS
}

fn up(args: Vec<OsString>) -> ExitCode {
    let opts = match parse_opts_for(args, "up") {
        Ok(o) => o,
        Err(e) => return fail_usage(e),
    };
    let image = match followed_or_named(opts.image) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    if let Err(e) = ensure_mountable(&image) {
        return fail(e);
    }
    let up = match storage::up(&image) {
        Ok(up) => up,
        Err(e) => return fail(e),
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    outln!("mounted at {}", shown_path(&up.at));
    if up.read_only {
        diag::warn(&storage::read_only_line(&image));
    }
    // Mounting is not adopting. Say what the remaining step is, unless it is already done —
    // in which case `up` was only a manual nudge and there is nothing to suggest.
    let adopted = default_dir()
        .ok()
        .and_then(|d| followed_image(&d))
        .as_deref()
        == Some(image.as_path());
    if !adopted {
        outln!(
            "\nsbx is not using it yet:\n  {}{}{}",
            pal.head,
            command_on("use", &image),
            pal.reset
        );
    }
    ExitCode::SUCCESS
}

fn down(args: Vec<OsString>) -> ExitCode {
    let opts = match parse_opts_for(args, "down") {
        Ok(o) => o,
        Err(e) => return fail_usage(e),
    };
    let image = match followed_or_named(opts.image) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };

    // Never pull the volume out from under a running sandbox: its store lives there.
    if let Ok(storage::State::Mounted {
        loop_dev,
        mount_point,
        ..
    }) = storage::state(&image)
        && let Some(refusal) = down_refusal(&loop_dev, &mount_point)
    {
        return fail(refusal);
    }
    match storage::down(&image) {
        Ok(was_up) => outln!("{}", released(&image, was_up)),
        Err(e) => return fail(e),
    }

    // Unmounting a volume sbx is set to follow is temporary by design: the next command
    // mounts it again. Saying so beats leaving the user to wonder why it came back.
    if let Ok(dir) = default_dir()
        && followed_image(&dir).as_deref() == Some(image.as_path())
    {
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        let overridden = store::data_dir_override();
        outln!(
            "\n{}",
            style::prose(&still_set_note(overridden.as_deref()), &pal)
        );
    }
    ExitCode::SUCCESS
}

/// What `down` says of `image` once no device carries it: a volume that `was_up` is released, and
/// one that was not had nothing to release, which a mistyped `--image` would otherwise hide.
fn released(image: &Path, was_up: bool) -> String {
    let image = shown_path(image);
    match was_up {
        true => format!("unmounted and detached {image}"),
        false => format!("{image} is not mounted: there is nothing to release"),
    }
}

/// What `down` adds of a volume the pointer still names, `overridden` being the directory
/// `$SBX_DATA_DIR` has sbx read instead, which mounts nothing.
fn still_set_note(overridden: Option<&Path>) -> String {
    let again = match overridden {
        None => "so the next command will mount it again".to_string(),
        Some(dir) => format!(
            "and will mount it again, but not while {}, which sbx reads instead",
            named_by_environment(dir)
        ),
    };
    format!(
        "note: sbx is still set to use this volume, {again}.\n      `sbx storage unuse` stops that."
    )
}

/// The directory `$SBX_DATA_DIR` names, for a sentence that goes on with what follows from it.
fn named_by_environment(dir: &Path) -> String {
    format!("`$SBX_DATA_DIR` names {}", shown_path(dir))
}

/// What a verb adds once it has said that sbx reads its data from `read`, where `overridden`, the
/// directory `$SBX_DATA_DIR` names, has it read another one.
fn read_instead_line(read: &Path, overridden: Option<&Path>) -> Option<String> {
    let dir = overridden.filter(|dir| !reads_from(read, true, Some(dir)))?;
    Some(format!(
        "{}, which sbx reads instead for as long as it is set.",
        named_by_environment(dir)
    ))
}

/// Print [`read_instead_line`] where there is one to print.
fn say_what_is_read_instead(read: &Path) {
    if let Some(line) = read_instead_line(read, store::data_dir_override().as_deref()) {
        let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
        outln!("{}", style::prose(&line, &pal));
    }
}

/// Why `migrate` refuses while `$SBX_DATA_DIR` names `read`: sbx would read that directory and not
/// the volume. The directory `dir` that `migrate` copies is no exception: set aside once copied, it
/// would be read empty.
fn overridden_migration(dir: &Path, read: &Path) -> String {
    format!(
        "{}, which sbx reads whatever volume it follows, and `migrate` copies {}\n\
         \x20      unset the variable first if that is the data to migrate",
        named_by_environment(read),
        shown_path(dir)
    )
}

/// `sbx storage use`: record that sbx's data lives in the volume, so every later command
/// mounts and follows it with nothing to remember.
fn use_volume(args: Vec<OsString>) -> ExitCode {
    let opts = match parse_opts_for(args, "use") {
        Ok(o) => o,
        Err(e) => return fail_usage(e),
    };
    let image = match image_path(opts.image) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let dir = match default_dir() {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    if let Err(e) = ensure_mountable(&image) {
        return fail(e);
    }

    let refusal = || use_refusal(&dir, &image, opts.force);
    if let Some(refusal) = refusal() {
        return fail(refusal);
    }
    let mount_point = match mount_and_point(&dir, &image, refusal) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    decided_by_hand(&dir);
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    outln!(
        "{}sbx now uses{} {}",
        pal.ok,
        pal.reset,
        shown_path(&mount_point)
    );
    outln!("it is mounted automatically from now on — no environment variable needed.");
    say_what_is_read_instead(&mount_point);
    ExitCode::SUCCESS
}

/// Why `sbx storage use` must not adopt `image` for the data directory `dir`, or `None` when it
/// may. Asked before the volume is mounted, so that a refusal known then mounts nothing, and again
/// once it is ([`mount_and_point`]). Nothing here depends on the volume.
fn use_refusal(dir: &Path, image: &Path, force: bool) -> Option<String> {
    // sbx may already follow another volume, in which case the data is in that volume and not in
    // `dir`, so the subtree check below sees nothing to lose. Repointing hides the adopted
    // volume's store just as silently, and `unuse` then returns to the plain directory rather
    // than to it — the pointer has to be read before it is overwritten.
    let current = match storage::read_pointer(dir) {
        Ok(Some(current)) if current == image => Some(current),
        Ok(Some(current)) if !force => {
            return Some(format!(
                "sbx already uses {} — adopting another volume would leave its store, projects \
                 and app homes behind, not move them.\n\
                 \x20      `sbx storage unuse` first if you meant to switch, or pass --force.",
                current.display()
            ));
        }
        Ok(current) => current,
        Err(e) if !force => {
            return Some(format!(
                "cannot read the volume pointer ({e}) — refusing to adopt over it"
            ));
        }
        Err(_) => None,
    };

    // Adopting does not move anything. Data already in the default directory would simply
    // stop being visible, which for a store of tens of gigabytes is not a mistake to make
    // quietly.
    let occupied = occupied_subtrees(dir);
    if !occupied.is_empty() && !force {
        return Some(format!(
            "{} already holds {} — adopting the volume would leave that behind, not move it.\n\
             \x20      `sbx storage migrate` copies it into the volume and switches over; or pass \
             --force to adopt an empty volume anyway.",
            diag::visible_path(dir),
            occupied.join(", ")
        ));
    }

    // A sandbox running from the data directory sbx follows now keeps its records there: once
    // the pointer names another one, `sbx session ls` and `sbx session stop` no longer see it.
    // `--force` waives the data checks above, not this one. Re-adopting the volume already
    // followed switches nothing, so it is not asked then.
    if current.as_deref() != Some(image) {
        let mut followed = vec![dir.to_path_buf()];
        if let Some(current) = current {
            match storage::state(&current) {
                Ok(storage::State::Mounted { mount_point, .. }) => followed.push(mount_point),
                Ok(_) => {}
                // A volume whose image was deleted is one of these, and may still be mounted.
                Err(e) => {
                    return Some(format!(
                        "cannot tell whether a sandbox runs from the volume sbx uses: {e}\n\
                         \x20      `sbx storage unuse` leaves that volume first"
                    ));
                }
            }
        }
        return followed.iter().find_map(|d| refuse_live(d));
    }
    None
}

/// `sbx storage migrate`: copy the existing data directory into the volume, then start using
/// it — the step `use` refuses to take on your behalf.
///
/// The order is what makes this safe. Everything is copied and checked **before** anything
/// changes, so the original stays authoritative for the whole long part; the switch is a
/// single atomic write; and only then is the original set aside, under a name that says what
/// it is. An interruption before the switch leaves the installation exactly as it was.
fn migrate(args: Vec<OsString>) -> ExitCode {
    let opts = match parse_opts_for(args, "migrate") {
        Ok(o) => o,
        Err(e) => return fail_usage(e),
    };
    let image = match image_path(opts.image) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let dir = match default_dir() {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    // The data directory as every refusal below names it: `$XDG_DATA_HOME`'s or `$HOME`'s to
    // spell, so a line break in it is written out rather than starting a line of its own.
    let shown = diag::visible_path(&dir);

    if let Some(read) = store::data_dir_override() {
        return fail(overridden_migration(&dir, &read));
    }
    // The guard before a write, so it may not read an unreadable pointer as an absent one: that
    // is exactly how the pointer of an adopted volume gets overwritten while the volume still
    // holds the data.
    match storage::read_pointer(&dir) {
        Ok(None) => {}
        Ok(Some(followed)) => return fail(migrates_no_volume(&dir, &followed)),
        Err(e) => {
            return fail(format!(
                "cannot read the volume pointer ({e}) — refusing to adopt over it"
            ));
        }
    }
    if !dir.is_dir() {
        return fail(format!(
            "{} does not exist — there is nothing to migrate; `{}` adopts an empty volume",
            shown,
            command_on("use", &image)
        ));
    }

    // A sandbox writing into the source while it is copied would put an inconsistent store in
    // the volume — and the copy would then be checked against a moving original.
    if let Some(refusal) = refuse_live(&dir) {
        return fail(refusal);
    }
    if let Err(e) = ensure_mountable(&image) {
        return fail(e);
    }

    let was_mounted = matches!(storage::state(&image), Ok(storage::State::Mounted { .. }));
    let mount_point = match mounted_writable(&image, was_mounted) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    if let Err(stopped) = copy_over(&dir, &image, &mount_point, STAYS_BEHIND, opts.force) {
        let mut why = stopped.why;
        match stopped.volume {
            // A volume this call mounted is not left up behind a migration that did not happen:
            // nothing follows it, so nothing would unmount it.
            Volume::Clear if !was_mounted => {
                let _ = storage::down(&image);
            }
            // Released whoever mounted it, and here: `sbx storage down` first reads the volume for
            // the sandboxes that run from it, which one in this state may no longer allow.
            Volume::Spent => {
                let released = storage::down(&image).map(|_| ());
                why.push_str(&spent_volume(&image, released));
            }
            Volume::Clear | Volume::HoldsCopy => {}
        }
        return fail(why);
    }

    match switch_over(&dir, &image, &mount_point) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            // As above: nothing follows the volume, which then stays up only if it was.
            if !was_mounted {
                let _ = storage::down(&image);
            }
            fail(why)
        }
    }
}

/// What a migration neither copies nor sets aside: the pointer, which it writes at the end.
const STAYS_BEHIND: &[&str] = &[storage::POINTER];

/// Have sbx use the volume of `image`, mounted at `mount_point`, in the place of the data directory
/// `dir`, which was copied into it: the end of a migration. The pointer is written first and the
/// original set aside after, so a switch that cannot be recorded leaves everything where it was,
/// the copy included: making it again is the long part, so what is said is how to take it up as it
/// is.
fn switch_over(dir: &Path, image: &Path, mount_point: &Path) -> Result<(), String> {
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    // The switch. A single atomic write: before it the old directory is authoritative, after
    // it the volume is, and there is no moment in between.
    if let Err(e) = storage::write_pointer(dir, image) {
        return Err(format!(
            "cannot record the volume: {e}\n       {} is untouched and still in use; the copy is in \
             the volume, whole and unused\n       with that put right, `{}` takes the copy up, if no \
             sandbox has run since; if one has, clear the volume and run `{}` again",
            diag::visible_path(dir),
            command_on("use --force", image),
            command_on("migrate", image)
        ));
    }

    // Only now is the original moved aside — never deleted. Anything that fails from here is
    // cosmetic: sbx is already reading from the volume.
    match set_aside(dir, STAYS_BEHIND) {
        Ok(Some(old)) => {
            outln!(
                "\n{}sbx now uses{} {}",
                pal.ok,
                pal.reset,
                shown_path(mount_point)
            );
            outln!("{}", kept_at_lines(&old));
        }
        Ok(None) => outln!(
            "\n{}sbx now uses{} {}",
            pal.ok,
            pal.reset,
            shown_path(mount_point)
        ),
        Err(e) => {
            outln!(
                "\n{}sbx now uses{} {}",
                pal.ok,
                pal.reset,
                shown_path(mount_point)
            );
            diag::error(&format!(
                "sbx storage: could not set the previous data aside: {e}"
            ));
            diag::hint(&left_in_place_line(dir));
        }
    }
    // After the set-aside, which takes everything but the pointer with it, the record included.
    decided_by_hand(dir);
    Ok(())
}

/// Why `migrate` refuses while sbx follows the volume of the image `followed`. The data sbx reads
/// is in that volume, and what `migrate` copies is the plain directory `dir`, which holds little or
/// nothing then: sent to `unuse` first without a word of it, someone who moves to another volume
/// would see a copy verified and find none of their projects in it.
fn migrates_no_volume(dir: &Path, followed: &Path) -> String {
    format!(
        "sbx already uses {}, and `migrate` copies the plain directory {}, not what a volume holds\n\
         \x20      `sbx storage migrate --help` says how to move a volume; run `sbx storage unuse` \
         first if the plain directory is what you mean to copy",
        shown_path(followed),
        shown_path(dir)
    )
}

/// A migration that stopped before the switch: what to say, and what it leaves of the volume.
struct Stopped {
    why: String,
    volume: Volume,
}

/// What a migration that stopped leaves of the volume it was copying into.
#[derive(Debug, PartialEq, Eq)]
enum Volume {
    /// Nothing of the copy.
    Clear,
    /// Part of the copy, or all of it.
    HoldsCopy,
    /// It held nothing before, and no longer takes what is written to it.
    Spent,
}

impl From<String> for Stopped {
    /// One that stopped before anything was written.
    fn from(why: String) -> Self {
        Stopped {
            why,
            volume: Volume::Clear,
        }
    }
}

/// Copy the data directory `dir` into the volume of `image`, mounted at `mount_point`, and check
/// what landed: the whole of a migration but the switch, which nothing here makes.
fn copy_over(
    dir: &Path,
    image: &Path,
    mount_point: &Path,
    skip: &[&str],
    force: bool,
) -> Result<(), Stopped> {
    let shown = diag::visible_path(dir);
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    if let Some(refusal) = migrate_refusal(dir, mount_point) {
        return Err(refusal.into());
    }
    // Migrating into a volume that already holds a data directory would interleave two of
    // them. The pointer file is not data, so a previously-adopted volume can be re-migrated.
    let occupied = occupied_subtrees(mount_point);
    if !occupied.is_empty() && !force {
        return Err(volume_already_holds(mount_point, &occupied).into());
    }

    let (before, unreadable) = storage::census_to_copy(dir, skip)
        .map_err(|e| format!("cannot read what {shown} holds: {e}"))?;
    if let Some(refusal) = unreadable_refusal(dir, &unreadable) {
        return Err(refusal.into());
    }
    outln!("{}", migrating_line(dir, mount_point));
    outln!(
        "  {} files ({} distinct), {} dirs, {} symlinks, {}",
        before.files,
        before.inodes,
        before.dirs,
        before.symlinks,
        sandbox::human_bytes(before.bytes)
    );
    if before.special > 0 {
        outln!(
            "  {} special file(s) are not carried across — sockets, pipes and devices, which hold \
             nothing once what opened them has stopped",
            before.special
        );
    }

    if let Some(refusal) = room_refusal(
        before.bytes,
        storage::free_bytes(mount_point),
        storage::free_bytes(image),
        mount_point,
        image,
        force,
    ) {
        return Err(format!(
            "{}{}",
            refusal.why,
            unoccupied_note(dir, skip, refusal.short)
        )
        .into());
    }

    outln!("  copying (the original is untouched until this succeeds)…");
    // Read from the directory, not from `occupied` — see [`volume_is_empty`].
    let volume_was_empty = volume_is_empty(mount_point);
    // From here on the tree being written is in the mounted volume, and a message that said only
    // "the original is untouched" would leave the reader unaware of it. Re-running would then trip
    // the "already holds store, projects, apps" refusal instead, whose documented escape (--force)
    // copies onto the stale tree. So the volume is swept on the way out of every stop below.
    let stopped = |why: String, written: bool| {
        let (volume, after) = after_stopped_copy(dir, mount_point, volume_was_empty, written);
        Stopped {
            why: format!("{why}{after}"),
            volume,
        }
    };
    let checked = storage::checked_copy(
        &before,
        || storage::copy_tree(dir, mount_point, skip),
        || storage::flush(mount_point),
        volume_was_empty.then_some(|| storage::census(mount_point, skip)),
    );
    // Asked again at the last moment: the copy is long, and a sandbox started from the data
    // directory while it ran keeps its records and writes there. Switched over, it would be out
    // of `sbx session ls`'s sight, writing into a tree about to be set aside. Asked before a copy
    // that differs is reported, since such a sandbox is what makes one.
    if matches!(checked, Ok(()) | Err(storage::NotCopied::Differs(..)))
        && let Some(refusal) = migrate_refusal(dir, mount_point)
    {
        let why = format!(
            "{refusal}\n       nothing was switched over; {shown} is untouched and still in use"
        );
        return Err(stopped(why, true));
    }
    match checked {
        Ok(()) => {}
        Err(storage::NotCopied::Copy(e)) => {
            let why =
                format!("copy failed: {e}\n       nothing was changed; {shown} is still in use");
            return Err(stopped(why, true));
        }
        // As an I/O error, whatever its cause.
        Err(storage::NotCopied::Disk(e)) => {
            let why = format!(
                "the copy could not be written to the disk that holds {}: {e} — it may be full\n\
                 \x20      nothing was changed; {shown} is still in use",
                shown_path(image)
            );
            return Err(stopped(why, false));
        }
        // A count that drifted means something was not carried across — most consequentially the
        // hardlinks a store deduplicates into.
        Err(storage::NotCopied::Differs(copied, landed)) => {
            let landed = match landed {
                Some(landed) => format!("\n       volume   {landed:?}"),
                None => String::new(),
            };
            let why = format!(
                "the copy does not match the original, so nothing was switched over:\n\
                 \x20      original {before:?}\n\
                 \x20      copy     {copied:?}{landed}\n\
                 \x20      {shown} is untouched and still in use"
            );
            return Err(stopped(why, true));
        }
    }
    outln!(
        "  {}{}{}",
        pal.ok,
        if volume_was_empty {
            "copy verified"
        } else {
            "copy written; what the volume held already keeps it from being counted there"
        },
        pal.reset
    );
    Ok(())
}

/// Why a copy of `dir` must not start while `unreadable` files of it cannot be read, or `None` when
/// all can. All of them are counted before anything is written: a copy stops at the first one it
/// meets, after what may be gigabytes, and the next run at the next.
///
/// The command is given the directory with a slash at its end, since `find` does not go through a
/// link it is given and the data directory may be one.
fn unreadable_refusal(dir: &Path, unreadable: &storage::Unreadable) -> Option<String> {
    if unreadable.files == 0 {
        return None;
    }
    let mut why = format!(
        "{} file(s) in {} cannot be read, and a copy would stop at them — nothing was copied",
        unreadable.files,
        shown_path(dir)
    );
    for path in &unreadable.first {
        why.push_str(&format!("\n         {}", shown_path(path)));
    }
    let others = unreadable.files - unreadable.first.len() as u64;
    if others > 0 {
        why.push_str(&format!("\n         and {others} more"));
    }
    why.push_str(&format!(
        "\n       `find {} -type f ! -perm -400 -exec chmod u+r {{}} +` makes the ones that are \
         yours readable again",
        config::manage::path_word(&dir.join(""))
    ));
    Some(why)
}

/// Why a copy must not start for want of room.
#[derive(Debug)]
struct NoRoom {
    why: String,
    /// The bytes that are missing, or `None` where the room could not be read.
    short: Option<u64>,
}

/// What a copy of `dir` short of `short` bytes owes to its files' declared lengths, as a line to add
/// to the refusal: empty unless what they declare and do not occupy covers what is missing. A cage
/// can leave in its home a file that declares any length and holds nothing, which the refusal's own
/// advice does not lead to.
fn unoccupied_note(dir: &Path, skip: &[&str], short: Option<u64>) -> String {
    let Some(short) = short else {
        return String::new();
    };
    match storage::unoccupied(dir, skip) {
        Ok(Some(found)) if found.bytes >= short => format!(
            "\n       {} of the data is declared by files that do not occupy it, and counts since a \
             copy may write it out; the most by {}: {} declared, {} occupied",
            sandbox::human_bytes(found.bytes),
            diag::visible_path(&found.most),
            sandbox::human_bytes(found.len),
            sandbox::human_bytes(found.occupied),
        ),
        // The refusal stands whatever became of the tree since it was counted.
        _ => String::new(),
    }
}

/// Why a copy of `needed` bytes must not start, from the bytes free in the volume and on the disk
/// its image is on, or `None` when it may.
///
/// Fail before starting rather than half-way: the volume compresses and shares blocks, so needing
/// the full apparent size is a deliberate over-estimate. A figure that cannot be read is no reason
/// to start either, for the same reason.
///
/// The image is sparse: the room the volume shows is what its filesystem may use, whatever the disk
/// under it has left, and the original stays there beside the copy. `--force` goes past that
/// second figure alone: the copy is flushed and counted before anything is switched over, so a disk
/// that does fill up stops the migration, where the volume's own room is what it cannot exceed.
fn room_refusal(
    needed: u64,
    in_volume: Option<u64>,
    on_disk: Option<u64>,
    mount_point: &Path,
    image: &Path,
    force: bool,
) -> Option<NoRoom> {
    let refused = |why: String, short: Option<u64>| Some(NoRoom { why, short });
    let unread = |path: &Path| {
        format!(
            "cannot read the free space on {} — refusing to start a copy that could fail half-way",
            shown_path(path)
        )
    };
    let Some(in_volume) = in_volume else {
        return refused(unread(mount_point), None);
    };
    if in_volume < needed {
        let why = format!(
            "the volume has {} free but the data is {} — grow the volume, or run \
                 `sbx gc --all --prune` first",
            sandbox::human_bytes(in_volume),
            sandbox::human_bytes(needed)
        );
        return refused(why, Some(needed - in_volume));
    }
    if force {
        return None;
    }
    let Some(on_disk) = on_disk else {
        let why = format!(
            "{} (--force overrides)",
            unread(image.parent().unwrap_or(image))
        );
        return refused(why, None);
    };
    if on_disk >= needed {
        return None;
    }
    let why = format!(
        "the disk that holds {} has {} free but the data is {}, and the image grows there as the \
         copy fills it, beside the original — make room, or create the volume on another disk with \
         `--image`. Compression makes the copy smaller than the data: --force starts it all the \
         same, and a disk that fills up stops it before anything is switched over",
        shown_path(image),
        sandbox::human_bytes(on_disk),
        sandbox::human_bytes(needed)
    );
    refused(why, Some(needed - on_disk))
}

/// Sweep the volume at `mount_point` a migration from `dir` stopped writing into, where that is this
/// call's to do: what is left of it, and what to add to the message. `written` is whether what was
/// copied reached the disk.
///
/// A volume that was empty before the attempt is cleared, and the next `sbx storage migrate` is a
/// plain re-run. One that was not cannot be without destroying what it held, and neither can one a
/// sandbox may be running from, started there while the copy ran: its home and its store are in it.
///
/// One that was empty and whose disk did not take the copy is asked nothing more: it may read as
/// empty when it is not, or not read at all, its session registry included.
fn after_stopped_copy(
    dir: &Path,
    mount_point: &Path,
    was_empty: bool,
    written: bool,
) -> (Volume, String) {
    let spent = || storage::flush(mount_point).is_err();
    if !was_empty {
        return (Volume::HoldsCopy, volume_after_failed_copy(false));
    }
    if !written || spent() {
        return (Volume::Spent, String::new());
    }
    if a_sandbox_may_run_from(mount_point, dir) {
        return (
            Volume::HoldsCopy,
            format!(
                "\n       the copy is still in the volume, which a sandbox may be running from: \
                 `SBX_DATA_DIR={} sbx session ls` lists them — stop them, then clear the volume \
                 before re-running {CLEARED_BY_HAND}",
                config::manage::path_word(mount_point)
            ),
        );
    }
    let cleared = clear_tree(mount_point);
    if spent() {
        return (Volume::Spent, String::new());
    }
    match cleared {
        Ok(()) => (Volume::Clear, volume_after_failed_copy(true)),
        Err(e) => (
            Volume::HoldsCopy,
            format!(
                "\n       the copy is still in the volume, which could not be cleared ({e}) — clear \
                 it before re-running"
            ),
        ),
    }
}

/// What to add of a volume that no longer takes what is written to it, once it was asked to be
/// `released`: it held nothing, so its image is made again rather than repaired.
fn spent_volume(image: &Path, released: Result<(), String>) -> String {
    let first = match released {
        Ok(()) => String::new(),
        Err(e) => format!("release it, which failed here ({e}), then "),
    };
    format!(
        "\n       the volume held nothing before, and no longer takes what is written to it: \
         {first}remove {} and create it again",
        shown_path(image)
    )
}

/// Whether a sandbox may be running from the volume at `mount_point`, which the data directory `dir`
/// was being copied into. The copy takes the session registry with it, so a sandbox of `dir` can be
/// listed in both: that one runs from `dir`. A registry that cannot be read answers yes.
fn a_sandbox_may_run_from(mount_point: &Path, dir: &Path) -> bool {
    let live = |data_dir: &Path| session::Registry::at(data_dir).live();
    match (live(mount_point), live(dir)) {
        (Ok(there), Ok(here)) => there.iter().any(|session| !here.contains(session)),
        _ => true,
    }
}

/// What `migrate` says when the volume it mounted already holds a data directory. The mount point
/// is named after the label whoever made the image chose, so it is written out.
fn volume_already_holds(mount_point: &Path, occupied: &[&str]) -> String {
    format!(
        "{} already holds {} — refusing to migrate into it (--force overrides)",
        shown_path(mount_point),
        occupied.join(", ")
    )
}

/// Whether the volume holds nothing but sbx's own pointer file — the question the failure sweep in
/// [`migrate`] must answer before it deletes everything in there.
///
/// Asked of the directory rather than of `occupied_subtrees`, which is a different question wearing
/// a similar name. That one tests the entries of [`LAUNCH_SUBTREES`] and [`KEPT_SUBTREES`] alone
/// because its job is "would adopting this strand a data directory". A volume holding anything else
/// — `engine/`, `sessions/`, a `gcroots/` from an older layout, or files with nothing to do with
/// sbx because the user mounted a filesystem of their own at that path — answers *empty* to it, and
/// the sweep would then clear the whole volume on a copy failure.
///
/// `storage::POINTER` is the one entry that does not count: it is sbx's own marker rather than data,
/// which is what lets a previously-adopted volume be re-migrated — the same exemption the refusal
/// above it states.
///
/// A directory that cannot be read answers `false`: the sweep is the destructive branch, so not
/// knowing must mean not sweeping.
fn volume_is_empty(mount_point: &Path) -> bool {
    std::fs::read_dir(mount_point).is_ok_and(|mut entries| {
        entries.all(|e| e.is_ok_and(|e| e.file_name() == storage::POINTER))
    })
}

/// What a migration failure has to add about the volume it was copying into.
///
/// A copy that does not complete — because it errored, or because its census did not match the
/// original — leaves whatever it managed to write in the mounted volume. When the volume was empty
/// before the attempt, sbx clears it and the next `sbx storage migrate` is a plain re-run. When it
/// was not, the leftovers cannot be swept without destroying what was already there, so they are
/// named instead: unmentioned, they turn the next attempt into the unrelated-looking
/// "already holds …" refusal.
fn volume_after_failed_copy(swept: bool) -> String {
    if swept {
        return " and the volume was cleared, so this can simply be re-run".to_string();
    }
    format!(
        "\n       the partial copy is still in the volume — clear it before re-running \
         {CLEARED_BY_HAND}"
    )
}

/// What removing a store by hand takes, for a message that leaves it to the reader. It names no
/// directory: the volume may hold more than the copy, which a command over all of it would change.
const CLEARED_BY_HAND: &str =
    "(a store's directories are read-only: `rm` empties one only after `chmod -R u+rwX`)";

/// Empty a directory of everything it contains, leaving the directory itself. What a cage wrote is
/// in there, as deep as it liked ([`sandbox::gc::force_remove_dir_all`]).
fn clear_tree(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700));
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sandbox::gc::force_remove_dir_all(&entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Move the migrated subtrees out of the data directory into a dated sibling, leaving the
/// pointer behind. Renames within one filesystem, so it is instant whatever the size.
///
/// The sibling is created fresh, never adopted: a name already taken — a second migration in the
/// same second, or anything else at that path, a symlink included — moves on to the next suffix
/// rather than merging into it. Each rename is atomic, so an interruption leaves every entry either
/// in `dir` or in the sibling; an error says where the sibling is, when part of the data is there.
///
/// It is the sibling of the directory `dir` leads to, not of a link to it: that directory may be on
/// another disk, and nothing is renamed from one to the other.
fn set_aside(dir: &Path, skip: &[&str]) -> std::io::Result<Option<PathBuf>> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    set_aside_stamped(dir, skip, stamp)
}

/// [`set_aside`] under the timestamp `stamp`, which its name carries.
fn set_aside_stamped(dir: &Path, skip: &[&str], stamp: u64) -> std::io::Result<Option<PathBuf>> {
    use std::os::unix::fs::DirBuilderExt as _;
    let dir = &std::fs::canonicalize(dir)?;
    let base = format!(
        "{}.old-{stamp}",
        dir.file_name().unwrap_or_default().to_string_lossy()
    );
    // Owner-only: what lands here is the *whole* previous store — every profile, every bundle,
    // every runtime tree the migration left behind — under a name derived from a timestamp, and it
    // is created in the data directory's parent rather than inside a tree sbx already keeps
    // owner-only. At the umask it would be the one readable copy of everything the migration was
    // asked to move.
    let mut attempt = 0u32;
    let old = loop {
        let name = match attempt {
            0 => base.clone(),
            n => format!("{base}-{n}"),
        };
        let candidate = dir.with_file_name(name);
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => break candidate,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };
    match move_entries(dir, &old, skip) {
        Ok(true) => Ok(Some(old)),
        Ok(false) => {
            let _ = std::fs::remove_dir(&old);
            Ok(None)
        }
        Err(e) => {
            let left = diag::visible_path(dir);
            // Removed only while it is empty, which is when nothing was moved.
            let said = match std::fs::remove_dir(&old) {
                Ok(()) => format!("{e} — all of it is still in {left}"),
                Err(_) => format!(
                    "{e} — what was moved before it is in {}, the rest is still in {left}",
                    diag::visible_path(&old)
                ),
            };
            Err(std::io::Error::new(e.kind(), said))
        }
    }
}

/// The directories earlier migrations of the data directory `dir` set aside beside it, in the order
/// of their names, which [`set_aside_stamped`] makes of its own: a stamp is the seconds since the
/// epoch, ten digits. None of them is a link, a file, or a directory someone named by a year or a
/// date.
pub(crate) fn kept_beside(dir: &Path) -> Vec<PathBuf> {
    let Ok(dir) = std::fs::canonicalize(dir) else {
        return Vec::new();
    };
    let (Some(name), Some(parent)) = (dir.file_name(), dir.parent()) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let prefix = format!("{}.old-", name.to_string_lossy());
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let stamped = |name: &str| {
        name.strip_prefix(&prefix).is_some_and(|stamp| {
            let (at, attempt) = match stamp.split_once('-') {
                Some((at, attempt)) => (at, Some(attempt)),
                None => (stamp, None),
            };
            at.len() == 10 && digits(at) && attempt.is_none_or(digits)
        })
    };
    let mut kept: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(stamped))
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect();
    kept.sort();
    kept
}

/// Rename every entry of `dir` but those in `skip` into `to`; whether any was moved.
fn move_entries(dir: &Path, to: &Path, skip: &[&str]) -> std::io::Result<bool> {
    let mut moved = false;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if skip.contains(&name.to_string_lossy().as_ref()) {
            continue;
        }
        std::fs::rename(entry.path(), to.join(&name))?;
        moved = true;
    }
    Ok(moved)
}

/// `sbx storage unuse`: go back to the ordinary data directory. The volume and everything in
/// it are left untouched.
fn unuse_volume(args: Vec<OsString>) -> ExitCode {
    // Parsed for its validation alone: `unuse` clears the pointer wherever it is, so none of
    // the shared options bear on it — but a mistyped one must still be an error, not ignored.
    if let Err(e) = parse_opts_for(args, "unuse") {
        return fail_usage(e);
    }
    let dir = match default_dir() {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    // Whether or not a volume was followed, asking for none is a decision.
    decided_by_hand(&dir);
    // Only a confirmed absence says "not using a volume": an unreadable pointer is precisely what
    // `unuse` should still be able to clear.
    let back = match storage::read_pointer(&dir) {
        Ok(None) => {
            outln!("sbx is not using a volume.");
            say_what_is_read_instead(&dir);
            return ExitCode::SUCCESS;
        }
        Ok(Some(image)) => command_on("use", &image),
        Err(_) => "sbx storage use --image <path>".to_string(),
    };
    if let Err(e) = storage::clear_pointer(&dir) {
        return fail(format!("cannot clear the volume record: {e}"));
    }
    outln!("{}", back_to_dir_line(&dir));
    say_what_is_read_instead(&dir);
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    outln!(
        "{}",
        style::prose(
            &format!("the volume is untouched — `{back}` goes back to it."),
            &pal
        )
    );
    ExitCode::SUCCESS
}

/// How many live sandboxes are running from the data directory `data_dir` — a volume's mount
/// point or the plain directory.
///
/// The registry lives *inside* a data directory, so its own `sessions/` is the authoritative
/// answer for sandboxes started from it — a registry anywhere else describes a different data
/// directory entirely. Records are liveness-validated on read, so a crashed sandbox never keeps a
/// volume hostage; only a genuinely running one does.
///
/// A registry that cannot be read is an `Err`, not zero: every caller is a guard in front of an
/// unmount, a copy or a switch, and reading "unknown" as "none" is how a running sandbox would
/// have its store pulled out from under it.
fn live_sessions_under(data_dir: &Path) -> Result<usize, String> {
    session::Registry::at(data_dir)
        .list()
        .map(|v| v.len())
        .map_err(|e| {
            format!(
                "cannot read the session registry under {} ({e}) — refusing, since a running \
                 sandbox could not be ruled out",
                diag::visible_path(data_dir)
            )
        })
}

/// Why nothing may copy the data directory `data_dir` or leave it for another while an sbx run no
/// session records works in it, or `None` when none does: it holds a lock there
/// ([`sandbox::lock_in_use`]). Asked before [`live_sessions_under`], which finds a launch that
/// recorded its session meanwhile.
fn refuse_at_work(data_dir: &Path) -> Option<String> {
    match sandbox::lock_in_use(data_dir) {
        Ok(None) => None,
        Ok(Some(lock)) => Some(format!(
            "a launch still setting up, an `sbx upgrade` step or an `sbx gc` is at work in {}: it \
             holds {} — run this again once it is done",
            diag::visible_path(data_dir),
            diag::visible_path(&lock)
        )),
        Err(e) => Some(format!(
            "cannot tell whether a launch or an `sbx upgrade` step is at work in {} ({e}) — \
             refusing, since one could not be ruled out",
            diag::visible_path(data_dir)
        )),
    }
}

/// The refusal [`live_sessions_under`] and [`refuse_at_work`] lead to: `None` when nothing runs
/// from `data_dir`, else the message naming what does, or why that could not be told.
fn refuse_live(data_dir: &Path) -> Option<String> {
    let at_work = refuse_at_work(data_dir);
    match live_sessions_under(data_dir) {
        Ok(0) => at_work,
        Ok(live) => Some(format!(
            "{live} session(s) are still running from {} — stop them first \
             (`sbx session ls`, `sbx session stop --all`)",
            diag::visible_path(data_dir)
        )),
        Err(e) => Some(e),
    }
}

/// Why `migrate` must not copy the data directory `dir` into the volume mounted at `mount_point`
/// now, or `None` when it may: a sandbox running from either side, a launch or an `sbx upgrade` step
/// at work in one ([`refuse_at_work`]), or a registry that cannot say.
///
/// One running from `dir` writes into the source while it is copied. One running from the volume
/// writes into the destination: it is still running after `sbx storage unuse`, which leaves
/// sessions alone, or was started with `SBX_DATA_DIR` at the mount point. Its home is in the volume,
/// so it could put a symbolic link where the copy is about to write, between the check that refuses
/// one and the write ([`storage::copy_tree`]).
///
/// The volume's sandboxes get their own way out: `sbx session` reads the registry of the data
/// directory sbx uses, which `migrate` requires to be the plain one, so it does not see them.
fn migrate_refusal(dir: &Path, mount_point: &Path) -> Option<String> {
    refuse_live(dir).or_else(|| {
        let at_work = refuse_at_work(mount_point);
        match live_sessions_under(mount_point) {
            Ok(0) => at_work,
            Ok(live) => Some(running_from_volume(live, mount_point)),
            Err(e) => Some(e),
        }
    })
}

/// Why the volume on `loop_dev`, mounted at `mount_point`, must not be taken down, or `None` when
/// nothing runs from it.
///
/// Its session registry is in the volume, and one whose disk failed or filled up can be past
/// reading: the refusal then gives the way that does not ask it, or such a volume would be out of
/// reach of every verb. The device is released first: the kernel puts that off until the volume is
/// unmounted, and does it then, so a desktop that mounts such devices by itself finds none left.
fn down_refusal(loop_dev: &str, mount_point: &Path) -> Option<String> {
    match live_sessions_under(mount_point) {
        Ok(0) => None,
        Ok(live) => Some(running_from_volume(live, mount_point)),
        Err(e) => Some(format!(
            "{e}\n       if you know that none is, `udisksctl loop-delete -b {loop_dev}` then \
             `udisksctl unmount -b {loop_dev}` takes it down without reading the registry"
        )),
    }
}

/// The refusal of a verb that `live` sandboxes running from the volume at `mount_point` hold back.
/// The command names the volume: `sbx session` alone reads the directory sbx follows, which need
/// not be this one.
fn running_from_volume(live: usize, mount_point: &Path) -> String {
    format!(
        "{live} session(s) are still running from the volume at {} — stop them first \
         (`SBX_DATA_DIR={} sbx session stop --all`)",
        shown_path(mount_point),
        config::manage::path_word(mount_point),
    )
}

/// The image the volume pointer names, for a command that only reports. An unreadable pointer is
/// said on stderr rather than shown as no pointer: every launch refuses on it, so a report that
/// read it as "not adopted" would contradict what sbx does next.
fn followed_image(dir: &Path) -> Option<PathBuf> {
    match storage::read_pointer(dir) {
        Ok(image) => image,
        Err(e) => {
            diag::warn(&format!(
                "cannot read the volume pointer in {} ({e}) — whether sbx follows this volume is \
                 unknown, and launches refuse until it can be read",
                diag::visible_path(dir)
            ));
            None
        }
    }
}

/// Describe what sbx's data directory is *currently* backed by: `volume (<fs>)` for the volume
/// mounted at `volume`, which sbx reads, else `local (<fs>)` for the host filesystem `dir` sits on.
/// The same distinction `sbx doctor` leads with.
fn active_backing_kind(volume: Option<&Path>, dir: Option<&Path>) -> String {
    let (place, fs) = match volume {
        Some(mount_point) => ("volume", storage::fs_kind(mount_point)),
        None => ("local", dir.and_then(storage::fs_kind_of_nearest)),
    };
    let fs = fs
        .map(|k| k.name())
        .unwrap_or_else(|| "unknown".to_string());
    format!("{place} ({fs})")
}

/// The volume sbx reads its data from, of the mount points in `mounted`, each with whether the
/// pointer names its volume.
fn volume_read<'a>(mounted: &[(&'a Path, bool)], overridden: Option<&Path>) -> Option<&'a Path> {
    mounted
        .iter()
        .find(|(mount_point, adopted)| reads_from(mount_point, *adopted, overridden))
        .map(|(mount_point, _)| *mount_point)
}

/// Whether sbx reads its data from the volume mounted at `mount_point`: the directory `overridden`
/// that `$SBX_DATA_DIR` names decides alone, in the volume or not, and the pointer, which is
/// `adopted`, only where there is none.
fn reads_from(mount_point: &Path, adopted: bool, overridden: Option<&Path>) -> bool {
    let Some(dir) = overridden else {
        return adopted;
    };
    let resolved = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved(dir).starts_with(resolved(mount_point))
}

/// The volume of an image, and whether sbx reads its data from it.
#[derive(serde::Serialize)]
pub(crate) struct StatusView {
    image: PathBuf,
    /// What sbx's data directory is backed by right now — `"local (<fs>)"` or `"volume (<fs>)"`.
    #[serde(rename = "type")]
    kind: String,
    exists: bool,
    /// `"absent"`, `"detached"`, `"attached"` or `"mounted"`.
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    loop_device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mount_point: Option<PathBuf>,
    /// The compression algorithm in force, when the volume has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    compression: Option<String>,
    /// Host bytes the image occupies — what the volume actually costs.
    #[serde(skip_serializing_if = "Option::is_none")]
    host_bytes: Option<u64>,
    /// The size the image declares to the filesystem inside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_bytes: Option<u64>,
    /// Bytes left on the disk that holds the image, which the image takes as it fills.
    #[serde(skip_serializing_if = "Option::is_none")]
    host_free_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allocated_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_bytes: Option<u64>,
    /// Bytes the image carries on the host beyond the data alive inside it — what a discard has
    /// yet to return. Absent where the two figures it is derived from are not comparable.
    #[serde(skip_serializing_if = "Option::is_none")]
    reclaimable_bytes: Option<u64>,
    /// Whether the kernel has discard work queued, so the figure above can fall on its own.
    ///
    /// A flag rather than the kernel's byte count, which was measured to overstate what the image
    /// would give back — it tracks free space *eligible* for discard, including regions already
    /// punched out of the image, as the sibling `discard_bytes_saved` counter records. Live: a
    /// queue of 1 178 042 368 preceded a return of 838 860 800.
    discard_queued: bool,
    /// Whether it is mounted and takes no write, which the filesystem turns to by itself on a full
    /// disk or an error.
    read_only: bool,
    /// Whether sbx is set to follow this volume — the pointer names it — whether or not it is
    /// mounted right now. A volume adopted before a reboot is `adopted` but not mounted.
    adopted: bool,
    /// Whether sbx is reading from it right now: it is mounted, and `$SBX_DATA_DIR` names a
    /// directory of it, or is not set and the pointer names it.
    in_use: bool,
    /// The directory `$SBX_DATA_DIR` names, which sbx then reads whatever the pointer says.
    #[serde(skip_serializing_if = "Option::is_none")]
    overridden_by: Option<PathBuf>,
    /// What earlier migrations set aside beside the data directory ([`kept_beside`]).
    set_aside: Vec<PathBuf>,
}

impl StatusView {
    /// Whether sbx reads its data from this volume now.
    pub(crate) fn is_in_use(&self) -> bool {
        self.in_use
    }

    /// The image, a file of the host.
    pub(crate) fn image(&self) -> &Path {
        &self.image
    }

    /// The state, as the page tells it.
    fn state_words(&self) -> String {
        let read_only = if self.read_only { ", read-only" } else { "" };
        format!("{}{read_only}", self.state)
    }

    /// What to say of a volume that takes no write, and what brings it back.
    pub(crate) fn read_only_line(&self) -> Option<String> {
        self.read_only.then(|| storage::read_only_line(&self.image))
    }

    /// What to say while the disk that holds the image has little room left. A volume that takes no
    /// write any more says that room with what brings it back ([`Self::read_only_line`]).
    fn little_room_line(&self) -> Option<String> {
        let free = self.host_free_bytes.filter(|_| !self.read_only)?;
        storage::little_room_line(&self.image, free)
    }

    /// What to say of each directory a migration set aside. The command that deletes one is given
    /// only while sbx reads its data from the volume it is set to use: until then, that directory
    /// may hold the one copy.
    fn set_aside_lines(&self) -> Vec<String> {
        let told = |old: &PathBuf| match self.adopted && self.in_use {
            true => kept_at_lines(old),
            false => format!(
                "the data an earlier `sbx storage migrate` set aside is at {}",
                shown_path(old)
            ),
        };
        self.set_aside.iter().map(told).collect()
    }

    /// The command that returns to the host what the image holds beyond its live data, when that is
    /// worth one that needs root. A tool that suggests one for a few megabytes every single run
    /// teaches the reader to skip the line, and the kernel's own queue covers the small change
    /// without being asked.
    pub(crate) fn trim_command(&self) -> Option<String> {
        const WORTH_TRIMMING: u64 = 1 << 30;
        self.reclaimable_bytes
            .filter(|gap| *gap >= WORTH_TRIMMING)?;
        let mount_point = self.mount_point.as_deref()?;
        Some(format!(
            "sudo fstrim {}",
            config::manage::path_word(mount_point)
        ))
    }
}

/// What `sbx storage status` reports, on `image` or on the volume sbx uses.
pub(crate) fn status_view(image: Option<PathBuf>) -> Result<StatusView, String> {
    // Read from the pointer rather than from the live layout: `status` must say what sbx
    // will do next time, which stands even when the volume happens to be unmounted now.
    let adopted = default_dir().ok().and_then(|d| followed_image(&d));
    let image = match (image, &adopted) {
        (None, Some(followed)) => followed.clone(),
        (named, _) => image_path(named)?,
    };
    let st = storage::state(&image).map_err(|e| e.to_string())?;
    let is_adopted = adopted.as_deref() == Some(image.as_path());
    let overridden = crate::store::data_dir_override();
    // The volume sbx reads can be another one than the volume asked about.
    let followed = adopted
        .as_deref()
        .filter(|_| !is_adopted)
        .and_then(|image| storage::state(image).ok());
    let mounted: Vec<(&Path, bool)> = [(Some(&st), is_adopted), (followed.as_ref(), true)]
        .into_iter()
        .filter_map(|(state, adopted)| match state {
            Some(storage::State::Mounted { mount_point, .. }) => {
                Some((mount_point.as_path(), adopted))
            }
            _ => None,
        })
        .collect();
    let read = volume_read(&mounted, overridden.as_deref());
    let dir = overridden.clone().or_else(|| default_dir().ok());
    let mut view = StatusView {
        kind: active_backing_kind(read, dir.as_deref()),
        exists: !matches!(st, storage::State::Absent),
        state: match st {
            storage::State::Absent => "absent",
            storage::State::Detached => "detached",
            storage::State::Attached { .. } => "attached",
            storage::State::Mounted { .. } => "mounted",
        },
        loop_device: None,
        mount_point: None,
        compression: None,
        host_bytes: storage::image_bytes(&image),
        capacity_bytes: storage::image_capacity(&image),
        host_free_bytes: storage::free_bytes(&image),
        allocated_bytes: None,
        used_bytes: None,
        reclaimable_bytes: None,
        discard_queued: false,
        read_only: false,
        adopted: is_adopted,
        in_use: false,
        overridden_by: overridden,
        set_aside: default_dir().map_or_else(|_| Vec::new(), |dir| kept_beside(&dir)),
        image: image.clone(),
    };
    match &st {
        storage::State::Attached { loop_dev } => view.loop_device = Some(loop_dev.clone()),
        storage::State::Mounted {
            loop_dev,
            mount_point,
            options,
        } => {
            view.loop_device = Some(loop_dev.clone());
            view.mount_point = Some(mount_point.clone());
            // The attribute is where `up` records it; a `compress=` mount option is the
            // other way a volume can be compressed, so it stands as a fallback.
            view.compression = storage::compression(mount_point).or_else(|| {
                options
                    .split(',')
                    .find_map(|o| o.strip_prefix("compress=").map(str::to_string))
            });
            view.in_use = read == Some(mount_point.as_path());
            if let Ok(sp) = storage::space(mount_point) {
                view.allocated_bytes = Some(sp.allocated);
                view.used_bytes = Some(sp.used);
                // Read on the directory holding the image, since that is the filesystem whose
                // block accounting `host_bytes` came from — and a file's blocks are always on its
                // own directory's filesystem, so the two cannot name different ones. The walk-up
                // inside `fs_kind_of_nearest` never fires here: `host_bytes` is `Some` only for an
                // image that exists, and an existing file has an existing parent. Unstattable
                // counts as compressing, which yields no answer rather than a figure on a guess.
                let may_compress = image
                    .parent()
                    .and_then(storage::fs_kind_of_nearest)
                    .is_none_or(storage::FsKind::may_compress);
                view.reclaimable_bytes = view
                    .host_bytes
                    .and_then(|host| storage::reclaimable_bytes(host, sp.used, may_compress));
            }
            view.discard_queued = storage::discard_queue(loop_dev).is_some();
            view.read_only = storage::is_read_only(options);
        }
        _ => {}
    }
    Ok(view)
}

fn status(args: Vec<OsString>) -> ExitCode {
    let opts = match parse_opts_for(args, "status") {
        Ok(o) => o,
        Err(e) => return fail_usage(e),
    };
    let view = match status_view(opts.image) {
        Ok(view) => view,
        Err(e) => return fail(e),
    };
    if opts.json {
        match serde_json::to_string_pretty(&view) {
            Ok(s) => crate::cli::print_document(&format!("{s}\n")),
            Err(e) => return fail(e),
        }
        return ExitCode::SUCCESS;
    }
    render(&view);
    ExitCode::SUCCESS
}

/// Which one-line next-step `status` prints, from whether the volume is mounted and whether sbx
/// is set to follow it. Kept pure so the mapping is unit-tested: the point of the choice is that
/// every branch names `use` (mount *and* adopt) as the way to start using the volume, never `up`
/// (mount only), which is what makes a freshly `init`ed volume look like it was ignored.
enum StatusHint {
    /// sbx reads from it now; nothing to do.
    InUse,
    /// `$SBX_DATA_DIR` names another directory, so neither the pointer nor the mount decides.
    Overridden,
    /// Mounted but not adopted — `sbx storage use` adopts it (or `SBX_DATA_DIR` for a one-off).
    MountedNotAdopted,
    /// Adopted but unmounted, typically after a reboot — sbx re-mounts it on its own.
    AdoptedUnmounted,
    /// Created but neither mounted nor adopted (the state right after `init`) — `use` starts it.
    StartUse,
}

/// A mount point as these pages print it: as text, by [`diag::visible`]. For an image adopted with
/// `--image`, udisks names the mount point after the filesystem's label, which whoever made the
/// image chose, and a path is held to no charset on its way here.
fn shown_path(path: &Path) -> String {
    diag::visible_path(path)
}

/// The line `init` opens with, naming the image it creates as these pages print a path.
fn creating_line(image: &Path, size: u64) -> String {
    format!(
        "creating {} ({} logical, sparse — it occupies only what is written)",
        shown_path(image),
        sandbox::human_bytes(size)
    )
}

/// The line `migrate` opens with: the data directory it copies from and the mount point it copies
/// to. The data directory is where the environment puts it, `$XDG_DATA_HOME` or `$HOME`.
fn migrating_line(dir: &Path, mount_point: &Path) -> String {
    format!(
        "migrating {} → {}",
        shown_path(dir),
        shown_path(mount_point)
    )
}

/// Where `migrate` set the previous data aside, then the command that deletes it, the directory in
/// it quoted for the shell as one word. A store's directories are read-only, and `rm` removes
/// nothing from one: they are opened first.
///
/// Quoted because the data directory is held to no charset, so a space in it would split the
/// command into several paths for `rm -rf` to delete. The word quoted is the written-out form, so a
/// directory whose name carries a character [`diag::visible`] escapes makes a command that names a
/// path no one has, rather than one cut at the line break.
fn kept_at_lines(old: &Path) -> String {
    let shown = shown_path(old);
    let word = sandbox::shell_quote(&shown);
    format!(
        "the previous data is kept at {shown} — delete it when you are satisfied:\n  \
         chmod -R u+rwX {word} && rm -rf {word}"
    )
}

/// What `migrate` adds when it could not set aside all that the data directory `dir` held: what can
/// go, and the one file that must stay.
fn left_in_place_line(dir: &Path) -> String {
    format!(
        "       what is left in {} is unused now, all but `{}`, which says where the volume is: \
         remove the rest by hand when you are satisfied {CLEARED_BY_HAND}.",
        shown_path(dir),
        storage::POINTER
    )
}

/// What `unuse` says once the pointer is cleared, naming the data directory sbx reads again.
fn back_to_dir_line(dir: &Path) -> String {
    format!("sbx now uses {} again.", shown_path(dir))
}

fn status_next_step(mounted: bool, adopted: bool, in_use: bool, overridden: bool) -> StatusHint {
    match (mounted, adopted) {
        _ if in_use => StatusHint::InUse,
        _ if overridden => StatusHint::Overridden,
        (true, _) => StatusHint::MountedNotAdopted,
        (false, true) => StatusHint::AdoptedUnmounted,
        (false, false) => StatusHint::StartUse,
    }
}

/// What `status` says of a volume sbx does not read because `$SBX_DATA_DIR` names `dir`.
fn overridden_line(dir: &Path, adopted: bool) -> String {
    format!(
        "not in use — {}, which sbx reads instead{}",
        named_by_environment(dir),
        if adopted {
            "; without it, sbx uses this volume"
        } else {
            ""
        }
    )
}

fn render(v: &StatusView) {
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    render_volume(v, &pal);
    for line in v.set_aside_lines() {
        outln!("\n{}", style::prose(&line, &pal));
    }
}

/// [`render`]'s part about the volume itself.
fn render_volume(v: &StatusView, pal: &style::Palette) {
    let (h, r, dim) = (pal.head, pal.reset, pal.dim);
    outln!("{h}sbx storage{r} — {}", shown_path(&v.image));
    outln!("  type        {}", v.kind);
    outln!("  state       {}", v.state_words());
    if !v.exists {
        outln!(
            "\n{}",
            style::prose(
                &if v.adopted {
                    format!("{}.", followed_image_gone(&v.image))
                } else {
                    format!("create one with `{}`.", command_on("init", &v.image))
                },
                pal
            )
        );
        return;
    }
    if let (Some(host), Some(cap)) = (v.host_bytes, v.capacity_bytes) {
        outln!(
            "  on host     {} {dim}of {} logical{r}",
            sandbox::human_bytes(host),
            sandbox::human_bytes(cap)
        );
    }
    if let Some(free) = v.host_free_bytes {
        let free = sandbox::human_bytes(free);
        outln!("  host disk   {free} {dim}left for the image to grow into{r}");
    }
    if let Some(l) = &v.loop_device {
        outln!("  device      {l}");
    }
    if let Some(mp) = &v.mount_point {
        outln!("  mounted at  {}", shown_path(mp));
        // Read from the image's own root, as its maker left it.
        outln!(
            "  compression {}",
            diag::visible(v.compression.as_deref().unwrap_or("off"))
        );
        if let (Some(a), Some(u)) = (v.allocated_bytes, v.used_bytes) {
            outln!(
                "  inside      {} used {dim}of {} the filesystem has claimed{r}",
                sandbox::human_bytes(u),
                sandbox::human_bytes(a)
            );
        }
        // Written so the arithmetic can be checked on screen: this is `on host` minus what
        // `inside` says is alive, which is why all three are counted the same way.
        if let Some(gap) = v.reclaimable_bytes {
            // Zero is a state worth reading as a sentence — it is what a volume looks like right
            // after a trim, and "0 B the image carries beyond live data" reads as a fragment.
            let note = if gap == 0 {
                "nothing the image can give back"
            } else {
                "the image carries beyond live data"
            };
            outln!("  reclaimable {} {dim}{note}{r}", sandbox::human_bytes(gap));
            // Deliberately unquantified: the kernel's queue counts free space it *may* discard,
            // which measurably exceeds what the image would give back — much of it has already
            // been punched out, as its own `discard_bytes_saved` counter records. So the queue
            // says only that the figure above can fall without being asked, never how far.
            if v.discard_queued {
                outln!("              {dim}some of it queued for automatic return{r}");
            }
        }
    }

    if let Some(line) = v.read_only_line().or_else(|| v.little_room_line()) {
        outln!("\n  {}", style::prose(&line, pal));
    }

    // The next step always names `use` — the verb that makes sbx *use* the volume (mount and
    // adopt) — never `up`, which only mounts and leaves sbx still reading its old directory.
    let overridden = v.overridden_by.as_deref();
    match status_next_step(
        v.mount_point.is_some(),
        v.adopted,
        v.in_use,
        overridden.is_some(),
    ) {
        StatusHint::Overridden => {
            let line = overridden.map(|dir| overridden_line(dir, v.adopted));
            outln!(
                "\n  {}",
                style::dim_prose(line.as_deref().unwrap_or_default(), pal)
            );
        }
        StatusHint::InUse => {
            outln!("\n  {}sbx is reading its data from this volume.{r}", pal.ok);
        }
        StatusHint::MountedNotAdopted => {
            outln!(
                "\n  {}",
                style::dim_prose(
                    &format!(
                        "mounted but not in use — start using it with `{}`",
                        command_on("use", &v.image)
                    ),
                    pal
                )
            );
            if let Some(mp) = &v.mount_point {
                outln!(
                    "    {dim}(or, for a one-off, export SBX_DATA_DIR={}){r}",
                    config::manage::path_word(mp)
                );
            }
        }
        StatusHint::AdoptedUnmounted => {
            outln!(
                "\n{}",
                style::prose(
                    "adopted — sbx mounts it automatically next command; \
                     `sbx storage up` mounts it now.",
                    pal
                )
            );
        }
        StatusHint::StartUse => {
            outln!(
                "\n{}",
                style::prose(
                    &format!("start using it with `{}`.", command_on("use", &v.image)),
                    pal
                )
            );
        }
    }

    if let Some(trim) = v.trim_command() {
        outln!(
            "\n{}",
            style::dim_prose(
                &format!(
                    "return it now with `{trim}`; left alone, only the part already on the way \
                     back goes home."
                ),
                pal
            )
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The first launch: where sbx keeps its data.
//
// On the first *interactive* launch of a host where a volume is worth it, an empty data directory
// adopts one without asking: the volume is the default, and the plain directory is what sbx keeps
// when the volume cannot be set up. A data directory that already holds data gets one line pointing
// at `sbx storage migrate` instead. Either way it happens once, recorded so it never repeats. It is
// confined to a real terminal, so an agent, a pipe, CI, a cron job or a service unit never has its
// storage decided for it. `sbx doctor` stays the standing route to a volume for a data directory
// that kept the plain layout.
// ---------------------------------------------------------------------------------------------

/// The full rule for whether the first-launch step runs, as a predicate over its six signals — so
/// the decision is exercised in tests without a terminal, a data directory or a mount.
///
/// `recommended` is asked last, and only where the others leave the question open: answering it
/// probes the host, and on a filesystem sbx does not know it writes there.
fn first_launch_due(
    is_launch: bool,
    is_tty: bool,
    override_set: bool,
    settled: bool,
    already_using_a_volume: bool,
    recommended: impl FnOnce() -> bool,
) -> bool {
    is_launch && is_tty && !override_set && !settled && !already_using_a_volume && recommended()
}

/// Whether this invocation is an actual sandbox launch — `sbx run`, or `sbx app run <name>` — as
/// opposed to a management subcommand, an internal `__*` verb, or a help request. Only a launch
/// is a moment where settling where the data lives makes sense.
fn is_launch_invocation(name: &str, rest: &[OsString]) -> bool {
    // Only sbx's own `--help` counts, so the scan stops at the terminator: everything after `--` is
    // the payload's command line, where `--help` is an ordinary argument to an ordinary program.
    // Read over the whole slice, `sbx run -- mytool --help` would be classified as a help request
    // and the first-launch step this gates skipped on a launch that is one.
    // [`crate::split_session_flags`] stops at the terminator for the same reason, on a different
    // flag.
    let upto = rest
        .iter()
        .position(|a| a.to_str() == Some("--"))
        .unwrap_or(rest.len());
    if rest[..upto]
        .iter()
        .any(|a| matches!(a.to_str(), Some("--help" | "-h")))
    {
        return false;
    }
    match name {
        "run" => true,
        "app" => rest.first().and_then(|a| a.to_str()) == Some("run"),
        _ => false,
    }
}

/// Settle where sbx keeps its data, once, when a launch on an eligible host meets a terminal. Called
/// for every command, and cheap for one that is no launch, that has no terminal or that names its
/// data directory: three predicate checks return before the data directory is even resolved. A
/// launch at a terminal goes on to what the directory records, and only one whose question is still
/// open to what the host can do.
pub(crate) fn maybe_settle_on_launch(name: &str, rest: &[OsString]) {
    let is_launch = is_launch_invocation(name, rest);
    let is_tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let override_set = std::env::var_os("SBX_DATA_DIR").is_some_and(|v| !v.is_empty());
    // The cheap gates decide most launches without touching the disk.
    if !is_launch || !is_tty || override_set {
        return;
    }
    let Ok(default_dir) = default_dir() else {
        return;
    };
    let settled = storage::has_been_offered(&default_dir);
    // An unreadable pointer counts as one: this decides whether to adopt a volume, and adopting
    // one over a pointer that is merely unreadable is how one gets overwritten.
    let has_pointer = !matches!(storage::read_pointer(&default_dir), Ok(None));
    let mut probed = None;
    let due = first_launch_due(
        is_launch,
        is_tty,
        override_set,
        settled,
        has_pointer,
        || {
            probed
                .insert(storage::Preflight::probe(&default_dir))
                .recommends_volume()
        },
    );
    if let Some(pre) = probed.filter(|_| due) {
        settle_first_launch(&default_dir, &pre);
    }
}

/// What the first launch says once a volume is adopted. The image at the default path may be one
/// `sbx storage init --label` formatted, and the mount point is named after its label, so it is
/// written out.
fn now_using_the_volume(mount_point: &Path) -> String {
    format!("sbx: now using the volume at {}", shown_path(mount_point))
}

/// Empty data directory → adopt a volume, without a question, and keep the plain directory when it
/// cannot be set up. A data directory that already holds data → a single line pointing at
/// `sbx storage migrate`, since copying it is slow and can fail on its own checks, and hijacking
/// the launch the user typed with that is the wrong trade.
fn settle_first_launch(default_dir: &Path, pre: &storage::Preflight) {
    let fs = pre
        .host_fs
        .map(|k| k.name())
        .unwrap_or_else(|| "this filesystem".to_string());

    if !occupied_subtrees(default_dir).is_empty() {
        storage::mark_offered(default_dir);
        diag::error(&format!(
            "sbx: your data directory is on {fs}. A compressed btrfs volume would cut its \
             inode use to one and roughly halve its size."
        ));
        diag::hint(
            "     migrate into one when convenient: `sbx storage migrate` \
             (shown once; `sbx doctor` repeats the suggestion).",
        );
        return;
    }

    // An empty data directory is the true first launch: adopting copies nothing, so the volume is
    // taken without a question, and the plain directory is what remains when it cannot be set up.
    // Recorded before the attempt, so one that fails is not made again on every launch after it.
    storage::mark_offered(default_dir);
    diag::error(&format!(
        "sbx: first launch on {fs}: setting up a compressed btrfs volume for sbx's data, which \
         sbx mounts itself — one host inode instead of thousands, about half the disk."
    ));
    match adopt_empty(default_dir) {
        Ok(mount_point) => {
            diag::error_in(diag::Hue::Ok, &now_using_the_volume(&mount_point));
            diag::hint(
                "     after a reboot, open your desktop session before the first sbx command: \
                 udisks mounts the volume without a password while it is open.",
            );
            diag::hint(
                "     `sbx storage unuse` goes back to a plain directory, whose store is then \
                 downloaded again.",
            );
            // The pointer-following path is memoised once per process and may already have been
            // consulted — and cached as "no volume" — while reading the data directory's channel
            // lock to provision btrfs-progs just above. So this process is steered onto the volume
            // by the override, which `from_env` honours *before* the pointer; later processes
            // follow the pointer normally.
            // SAFETY: this runs on the first line of `cli::dispatch`, before any command handler
            // has started a thread, and the adoption above starts none that outlives it — so sbx
            // is single-threaded here and nothing else can be reading the environment while it is
            // rewritten.
            unsafe { std::env::set_var("SBX_DATA_DIR", &mount_point) };
        }
        Err(e) => {
            diag::error(&format!("sbx: could not set up the volume: {e}"));
            diag::hint(
                "     continuing on the plain data directory; `sbx storage init` then `sbx storage \
                 use` adopts one later, or `sbx storage migrate` once it holds data.",
            );
        }
    }
}

/// Adopt a fresh volume for an empty data directory: create the image if it is not there, mount
/// it, and record the pointer. An image this call created goes again when the adoption fails.
///
/// The caller found the directory empty, but a format can take a while, provisioning
/// `btrfs-progs` included, and a launch in another terminal may fill the directory meanwhile. So
/// the emptiness and the absence of a running sandbox are asked again before anything is created,
/// and once more right before the pointer is written, which is the step that would strand what is
/// there.
fn adopt_empty(default_dir: &Path) -> Result<PathBuf, String> {
    if let Some(refusal) = adopt_refusal(default_dir) {
        return Err(refusal);
    }
    let image = image_path(None)?;
    let mut created = false;
    if matches!(
        storage::state(&image).map_err(|e| e.to_string())?,
        storage::State::Absent
    ) {
        let mkfs = storage::resolve_mkfs()?;
        diag::error(&format!(
            "sbx: formatting a new volume with {}…",
            mkfs.origin()
        ));
        storage::init(
            &image,
            storage::DEFAULT_SIZE_BYTES,
            storage::DEFAULT_LABEL,
            storage::MetadataProfile::default(),
            &mkfs,
        )?;
        // Only once `init` has succeeded: it refuses an image that appeared since the check above,
        // and that one is another launch's.
        created = true;
    }
    let adopted = mount_and_point(default_dir, &image, || adopt_refusal(default_dir));
    if adopted.is_err() && created {
        // The image this call formatted holds nothing, so an adoption that did not happen takes it
        // with it: the plain directory is all that remains, and `sbx storage init` can create a
        // volume later without meeting this one. Only once no device carries it: removed before,
        // it would go on living there, mounted perhaps, under a path that shows nothing.
        let _ = storage::down(&image);
        if matches!(storage::state(&image), Ok(storage::State::Detached)) {
            let _ = std::fs::remove_file(&image);
        }
    }
    adopted
}

/// Mount `image` and record it as the volume `default_dir` follows, unless `refusal` answers once
/// it is mounted ([`point_once_mounted`]).
fn mount_and_point(
    default_dir: &Path,
    image: &Path,
    refusal: impl FnOnce() -> Option<String>,
) -> Result<PathBuf, String> {
    // A volume this call mounted is not left up behind an adoption that did not happen: no pointer
    // names it, so nothing would ever unmount it. One that was already mounted stays, since whoever
    // mounted it may be using it.
    let was_mounted = matches!(storage::state(image), Ok(storage::State::Mounted { .. }));
    let undo = || {
        if !was_mounted {
            let _ = storage::down(image);
        }
    };
    let mount = || mounted_writable(image, was_mounted);
    point_once_mounted(default_dir, image, mount, refusal, undo)
}

/// Mount `image` for sbx's data to be put in it, which one that takes no write is refused for. The
/// volume is not left up by the refusal, unless it `was_mounted`.
fn mounted_writable(image: &Path, was_mounted: bool) -> Result<PathBuf, String> {
    let up = storage::ensure_mounted(image).map_err(|e| e.to_string())?;
    taking_writes(image, up).inspect_err(|_| {
        if !was_mounted {
            let _ = storage::down(image);
        }
    })
}

/// Where the volume of `image` is `up`, or why nothing can be put in it.
fn taking_writes(image: &Path, up: storage::Up) -> Result<PathBuf, String> {
    if up.read_only {
        return Err(storage::read_only_line(image));
    }
    Ok(up.at)
}

/// The order [`mount_and_point`] goes by, with the mounting and its undoing passed in. `refusal` is
/// asked between the mount, which can wait for a password or for another command on the image, and
/// the pointer, which hides whatever the directory was given meanwhile. The mount comes first of
/// all: a pointer at a volume that will not mount would leave every later command failing closed,
/// with no obvious way back.
fn point_once_mounted(
    default_dir: &Path,
    image: &Path,
    mount: impl FnOnce() -> Result<PathBuf, String>,
    refusal: impl FnOnce() -> Option<String>,
    undo: impl FnOnce(),
) -> Result<PathBuf, String> {
    let mount_point = mount()?;
    let recorded = match refusal() {
        Some(refusal) => Err(refusal),
        None => storage::write_pointer(default_dir, image)
            .map_err(|e| format!("cannot record the volume: {e}")),
    };
    if recorded.is_err() {
        undo();
    }
    recorded.map(|()| mount_point)
}

/// Why [`adopt_empty`] must not write the pointer for `default_dir` after all: it holds data now,
/// or a sandbox runs from it (or that cannot be told).
fn adopt_refusal(default_dir: &Path) -> Option<String> {
    let occupied = occupied_subtrees(default_dir);
    if !occupied.is_empty() {
        return Some(format!(
            "{} now holds {} — adopting the volume would leave that behind; \
             `sbx storage migrate` moves it",
            diag::visible_path(default_dir),
            occupied.join(", ")
        ));
    }
    refuse_live(default_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each verb reads back what was asked, and takes the options it is given.
    #[test]
    fn what_is_built_for_a_verb_is_what_it_reads() {
        let image = "/work/v.btrfs";
        let read = |ask: Ask<'_>| {
            let line = storage_args(ask).unwrap();
            assert_eq!(line[0], "storage");
            let verb = line[1].to_str().unwrap().to_owned();
            (parse_opts_for(line[2..].to_vec(), &verb).unwrap(), verb)
        };
        for (label, twice) in [(None, false), (Some("mine"), true)] {
            let ask = Ask::Create {
                image,
                size: "20G",
                label,
                twice,
            };
            let (opts, verb) = read(ask);
            assert_eq!(verb, "init");
            assert_eq!(opts.image.as_deref(), Some(Path::new(image)));
            assert_eq!(opts.size, Some(20 << 30));
            assert_eq!((opts.label.as_deref(), opts.metadata_dup), (label, twice));
        }
        for (ask, is) in [(Ask::Migrate(image), "migrate"), (Ask::Use(image), "use")] {
            let (opts, verb) = read(ask);
            assert_eq!(verb, is);
            assert_eq!(opts.image.as_deref(), Some(Path::new(image)));
        }
        for (ask, is) in [(Ask::Unuse, "unuse"), (Ask::Up, "up"), (Ask::Down, "down")] {
            assert_eq!(read(ask).1, is);
        }
    }

    #[test]
    fn what_no_verb_could_take_builds_nothing() {
        let create = |image, size, label| {
            storage_args(Ask::Create {
                image,
                size,
                label,
                twice: false,
            })
        };
        for refused in [
            storage_args(Ask::Use("v.btrfs")),
            storage_args(Ask::Use("--force")),
            storage_args(Ask::Migrate("")),
            storage_args(Ask::Migrate("/work/a\"b")),
            create("v.btrfs", "20G", None),
            create("/v", "--force", None),
            create("/v", "", None),
            create("/v", "1", None),
            create("/v", "20G", Some("--metadata-dup")),
            create("/v", "20G", Some("")),
            create("/v", "20G", Some("a/b")),
        ] {
            assert!(refused.is_err(), "{refused:?}");
        }
    }

    /// The paths these pages print are written out. The data directory is where the environment
    /// puts it and the image is the one `--image` named, so a line break, an escape sequence or a
    /// line separator in either would start a line, or reach the terminal, as sbx's own. One row per
    /// printer, each told apart by a phrase only it prints.
    #[test]
    fn the_paths_storage_prints_are_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let forged = PathBuf::from(format!("/d/o\n{FORGED}\x1b[31m\u{2028}x"));
        let plain = Path::new("/d/plain");
        let rows = [
            (
                "creating",
                creating_line(&forged, 1 << 30),
                "logical, sparse",
                1,
            ),
            (
                "migrating from",
                migrating_line(&forged, plain),
                "migrating",
                1,
            ),
            (
                "migrating to",
                migrating_line(plain, &forged),
                "migrating",
                1,
            ),
            ("kept at", kept_at_lines(&forged), "delete it when", 2),
            ("back to", back_to_dir_line(&forged), "again.", 1),
        ];
        let mut wrong = Vec::new();
        for (what, text, phrase, lines) in rows {
            if !text.contains(phrase)
                || text.lines().count() != lines
                || text.lines().any(|l| l.starts_with(FORGED))
                || text.contains(['\x1b', '\u{2028}'])
            {
                wrong.push(format!("{what}: {text:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The command `migrate` prints to delete the previous data names that one directory: a space in
    /// it, which the data directory is free to carry, would otherwise hand `rm -rf` two paths.
    #[test]
    fn the_command_that_deletes_the_previous_data_names_one_directory() {
        let text = kept_at_lines(Path::new("/home/you/My Data/sbx.old-1"));
        assert_eq!(
            text.lines().nth(1),
            Some(
                "  chmod -R u+rwX '/home/you/My Data/sbx.old-1' && \
                 rm -rf '/home/you/My Data/sbx.old-1'"
            ),
            "{text}"
        );
    }

    /// The command `migrate` prints deletes what it set aside, and touches nothing else: a store's
    /// directories are read-only, and its links lead to paths the host does not have, or to ones of
    /// the user's.
    #[test]
    fn the_command_that_deletes_the_previous_data_deletes_a_store() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = crate::testutil::TmpDir::new();
        let old = tmp.path().join("my sbx.old-1");
        let bin = old.join("store/nix/store/x/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("tool"), b"x").unwrap();
        std::os::unix::fs::symlink("/nix/store/none/bin/tool", bin.join("dead")).unwrap();
        let theirs = tmp.path().join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::write(theirs.join("file"), b"x").unwrap();
        std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::os::unix::fs::symlink(&theirs, bin.join("live")).unwrap();
        for dir in bin.ancestors().take(2) {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        let text = kept_at_lines(&old);
        let command = text.lines().nth(1).expect("the command");
        let out = std::process::Command::new("sh")
            .args(["-c", command])
            .output()
            .expect("run it");
        assert!(
            out.status.success() && old.symlink_metadata().is_err(),
            "{command}: {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let mode = std::fs::metadata(&theirs).unwrap().permissions().mode() & 0o777;
        assert!(
            mode == 0o500 && theirs.join("file").is_file(),
            "what a link leads to was changed: {mode:o}"
        );
    }

    /// `migrate` refuses while a sandbox may run from the volume it copies into, not only from the
    /// data directory it copies: one there writes into the destination during the copy. A registry
    /// that cannot be read refuses, as it does for the data directory.
    #[test]
    fn migrate_refuses_while_a_sandbox_may_run_from_the_volume() {
        let base = crate::testutil::TmpDir::new();
        let (dir, volume) = (base.path().join("sbx"), base.path().join("my vol"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&volume).unwrap();
        assert_eq!(
            migrate_refusal(&dir, &volume),
            None,
            "nothing runs from either"
        );

        // A sandbox running from the volume, this process standing in for it: the refusal names the
        // way to reach it, which `sbx session` alone, reading the data directory, would not.
        {
            use crate::session::{Kind, Registry, Session, SessionRuntime};
            let me = Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)
                .expect("read this process's session identity");
            let record = Registry::at(&volume)
                .register(&me)
                .expect("register the session");
            let refusal = migrate_refusal(&dir, &volume).expect("a sandbox runs from the volume");
            assert!(
                refusal.contains(&format!("SBX_DATA_DIR='{}' sbx", volume.display())),
                "{refusal}"
            );
            std::fs::remove_file(record).unwrap();
            std::fs::remove_dir_all(volume.join("sessions")).unwrap();
        }

        std::fs::write(volume.join("sessions"), b"").unwrap();
        let refusal = migrate_refusal(&dir, &volume).expect("the volume's registry cannot be read");
        assert!(
            refusal.contains("session registry") && refusal.contains(&volume.display().to_string()),
            "{refusal}"
        );
    }

    /// Every path a storage message names is written out. The data directory is `$XDG_DATA_HOME`'s
    /// or `$SBX_DATA_DIR`'s to spell, `--image` is typed, a session registry is read under either,
    /// and a mount point is named after the label whoever made the image chose: a line break in one
    /// would start a line of its own that reads as sbx's.
    #[test]
    fn every_path_a_storage_refusal_names_is_written_out() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        let base = crate::testutil::TmpDir::new();
        let forged = "sbx: note: forged";
        let under = |name: &str| {
            let dir = base.path().join(format!("{name}\n{forged}"));
            std::fs::create_dir_all(&dir).unwrap();
            dir
        };
        let (pointed, held, live, volume, broken) = (
            under("pointed"),
            under("held"),
            under("live"),
            under("volume"),
            under("broken"),
        );
        std::fs::write(pointed.join(storage::POINTER), "image = 'x'\n").unwrap();
        std::fs::create_dir(held.join("store")).unwrap();
        std::fs::write(broken.join("sessions"), b"").unwrap();
        let me = Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        for dir in [&live, &volume] {
            Registry::at(dir)
                .register(&me)
                .expect("register the session");
        }
        let image = base.path().join("x.btrfs");
        let said = [
            (
                "the `image` line",
                storage::read_pointer(&pointed)
                    .expect_err("a malformed pointer")
                    .to_string(),
            ),
            (
                "--image must be an absolute path",
                image_path(Some(PathBuf::from(format!("rel\n{forged}")))).expect_err("relative"),
            ),
            ("copies the plain directory", {
                let text = migrates_no_volume(&held, &volume);
                assert_eq!(text.lines().count(), 2, "{text}");
                text
            }),
            (
                "whatever volume it follows",
                overridden_migration(&held, &broken),
            ),
            (
                "already holds store",
                use_refusal(&held, &image, false).expect("a held directory"),
            ),
            (
                "now holds store",
                adopt_refusal(&held).expect("a held directory"),
            ),
            (
                "cannot read the session registry",
                live_sessions_under(&broken).expect_err("a registry that is a file"),
            ),
            (
                "stop them first (`sbx session ls`",
                refuse_live(&live).expect("a session runs from it"),
            ),
            (
                "from the volume at",
                migrate_refusal(&held, &volume).expect("a session runs from the volume"),
            ),
            (
                "refusing to migrate into it",
                volume_already_holds(&volume, &["store"]),
            ),
            ("now using the volume at", now_using_the_volume(&volume)),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// Every subcommand resolves its image through one function, so the check that the pointer file
    /// can name the path belongs there: `use` mounts the volume before it records it, and a refusal
    /// discovered at the recording would leave the user with a volume up and an adoption that failed.
    #[test]
    fn an_image_path_the_pointer_cannot_carry_is_refused_before_anything_is_mounted() {
        let err = image_path(Some(PathBuf::from("/vol/a\"b.btrfs")))
            .expect_err("a quote in the path must be refused");
        assert!(err.contains("quote"), "{err}");
        assert!(
            image_path(Some(PathBuf::from("/vol/mes données/a (2).btrfs"))).is_ok(),
            "an ordinary path must still be accepted"
        );
        // The absolute-path rule still comes first, and says its own thing.
        let err = image_path(Some(PathBuf::from("relative.btrfs"))).expect_err("not absolute");
        assert!(err.contains("absolute"), "{err}");
    }

    /// The failure sweep clears the **whole** volume, so what it needs is real emptiness — not the
    /// check of a few names `occupied_subtrees` performs for a different question. To that check, a
    /// volume holding anything outside the list is "empty", and it would be wiped on a copy
    /// failure, including files the user put there themselves.
    #[test]
    fn only_a_volume_holding_nothing_but_the_pointer_counts_as_empty() {
        let tmp = crate::testutil::TmpDir::new();
        let vol = tmp.path();
        assert!(volume_is_empty(vol), "a bare directory is empty");

        // sbx's own marker is not data — this is what lets an adopted volume be re-migrated.
        std::fs::write(vol.join(storage::POINTER), "image = \"/x.btrfs\"\n").unwrap();
        assert!(volume_is_empty(vol), "the pointer alone is still empty");

        // Anything else is not, including the entries `occupied_subtrees` does not name.
        for entry in ["engine", "sessions", "gcroots", "my-own-backup"] {
            std::fs::create_dir(vol.join(entry)).unwrap();
            assert!(
                !volume_is_empty(vol),
                "`{entry}` is content the sweep must not delete"
            );
            assert!(
                occupied_subtrees(vol).is_empty(),
                "`{entry}` is not one it names — which is exactly why that check cannot \
                 answer this question"
            );
            std::fs::remove_dir(vol.join(entry)).unwrap();
        }

        // A directory that cannot be read is not "empty": not knowing must mean not sweeping.
        assert!(!volume_is_empty(&vol.join("absent")));
    }

    /// A registry that cannot be read is a refusal of its own, never "no session running": every
    /// caller guards an unmount, a copy or a switch.
    #[test]
    fn an_unreadable_session_registry_refuses_rather_than_counting_zero() {
        let tmp = crate::testutil::TmpDir::new();
        assert_eq!(
            live_sessions_under(tmp.path()),
            Ok(0),
            "no registry yet is none"
        );
        assert_eq!(refuse_live(tmp.path()), None);

        std::fs::write(tmp.path().join("sessions"), b"").unwrap();
        let err = live_sessions_under(tmp.path()).expect_err("a registry that is a file");
        assert!(err.contains("cannot read the session registry"), "{err}");
        assert_eq!(refuse_live(tmp.path()), Some(err));
    }

    /// `use` decides before anything is mounted: data it would strand sends the reader to
    /// `migrate`, a registry it cannot read refuses even under `--force`, and re-adopting the
    /// volume already followed asks nothing, since nothing switches.
    #[test]
    fn use_refuses_before_anything_is_mounted() {
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path().join("sbx");
        std::fs::create_dir(&dir).unwrap();
        let image = Path::new("/vol/sbx-storage.btrfs");
        assert_eq!(
            use_refusal(&dir, image, false),
            None,
            "an empty directory adopts"
        );

        std::fs::create_dir(dir.join("store")).unwrap();
        let refusal = use_refusal(&dir, image, false).expect("a store would be stranded");
        assert!(refusal.contains("`sbx storage migrate`"), "{refusal}");
        assert_eq!(
            use_refusal(&dir, image, true),
            None,
            "--force waives the data check"
        );

        std::fs::write(dir.join("sessions"), b"").unwrap();
        let refusal = use_refusal(&dir, image, true).expect("--force does not waive this one");
        assert!(refusal.contains("session registry"), "{refusal}");

        storage::write_pointer(&dir, image).unwrap();
        assert_eq!(
            use_refusal(&dir, image, true),
            None,
            "re-adopting the followed volume switches nothing"
        );
        let other = Path::new("/vol/other.btrfs");
        let refusal = use_refusal(&dir, other, false).expect("another volume is followed");
        assert!(refusal.contains("already uses"), "{refusal}");
        let dir = tmp.path().join("switching");
        let detached = tmp.path().join("detached.btrfs");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&detached, b"").unwrap();
        storage::write_pointer(&dir, &detached).unwrap();
        assert_eq!(
            use_refusal(&dir, other, true),
            None,
            "--force switches from a volume nothing runs from"
        );

        // The volume followed now cannot say whether it is mounted, so whether a sandbox runs from
        // it is unknown too: here its image path holds a directory.
        let dir = tmp.path().join("followed");
        let unreadable = tmp.path().join("vol.btrfs");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(&unreadable).unwrap();
        storage::write_pointer(&dir, &unreadable).unwrap();
        let refusal = use_refusal(&dir, other, true).expect("--force does not waive this one");
        assert!(
            refusal.contains("cannot tell whether a sandbox runs"),
            "{refusal}"
        );
    }

    /// A launch still setting up and an `sbx upgrade` step record no session, and hold their
    /// project's store lock: `use` and `migrate` refuse on it as on a sandbox, `--force` or not, on
    /// the volume's side of a migration as on the data directory's. A lock file nobody holds is what
    /// every project launched once has.
    #[test]
    fn a_launch_setting_up_or_an_upgrade_step_holds_the_data_directory() {
        let base = crate::testutil::TmpDir::new();
        let image = Path::new("/vol/sbx-storage.btrfs");
        let (dir, volume) = (base.path().join("sbx"), base.path().join("vol"));
        let locks = [&dir, &volume].map(|d| d.join("projects/p/store.lock"));
        for lock in &locks {
            std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
            std::fs::write(lock, b"").unwrap();
        }
        // Which of the two verbs refuses on `lock`. A question locks what it asks for a moment, which
        // a neighbouring test's fork may copy.
        let refuses = |lock: &Path, expected: [bool; 2]| {
            let named = |said: &Option<String>| {
                said.as_ref()
                    .is_some_and(|s| s.contains(&*lock.to_string_lossy()))
            };
            let mut said = [None, None];
            crate::testutil::once_forks_let_go(|| {
                said = [
                    use_refusal(&dir, image, true),
                    migrate_refusal(&dir, &volume),
                ];
                said.each_ref().map(named) == expected
                    && said.each_ref().map(Option::is_some) == expected
            });
            assert_eq!(said.each_ref().map(named), expected, "{said:?}");
            assert_eq!(said.each_ref().map(Option::is_some), expected);
        };
        for (lock, refused) in locks.iter().zip([[true, true], [false, true]]) {
            refuses(lock, [false, false]);
            let held = sandbox::flock_at(lock, false, None).unwrap();
            refuses(lock, refused);
            drop(held);
        }

        // What cannot be asked is not taken for free.
        std::fs::remove_dir_all(dir.join("projects")).unwrap();
        std::fs::write(dir.join("projects"), b"").unwrap();
        let said = refuse_live(&dir).expect("the projects cannot be listed");
        assert!(said.contains("cannot tell"), "{said}");
    }

    /// Mounting can wait for a password, and another command may give the directory a store
    /// meanwhile: the refusal is asked once the volume is mounted, and one that comes then, or a
    /// pointer that cannot be written, records nothing and undoes the mount. A mount that fails has
    /// nothing to undo.
    #[test]
    fn what_came_while_the_volume_was_mounted_keeps_it_from_being_adopted() {
        let tmp = crate::testutil::TmpDir::new();
        let image = Path::new("/vol/sbx-storage.btrfs");
        let volume = tmp.path().join("volume");
        // What adopting `dir` answers when `meanwhile` runs as the volume is mounted, whether the
        // mount was undone, and the volume recorded.
        let adopt = |name: &str, force: bool, meanwhile: &dyn Fn(&Path) -> Result<(), String>| {
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            assert_eq!(use_refusal(&dir, image, force), None, "asked before");
            let undone = std::cell::Cell::new(false);
            let mount = || meanwhile(&dir).map(|()| volume.clone());
            let refusal = || use_refusal(&dir, image, force);
            let got = point_once_mounted(&dir, image, mount, refusal, || undone.set(true));
            (
                got,
                undone.get(),
                storage::read_pointer(&dir).ok().flatten(),
            )
        };
        let fill = |dir: &Path| std::fs::create_dir(dir.join("store")).map_err(|e| e.to_string());

        let adopted = (Ok(volume.clone()), false, Some(image.to_path_buf()));
        assert_eq!(adopt("quiet", false, &|_| Ok(())), adopted);
        assert_eq!(adopt("forced", true, &fill), adopted, "--force waives it");

        let (got, undone, recorded) = adopt("filled", false, &fill);
        let refusal = got.expect_err("a store came");
        assert!(refusal.contains("already holds store"), "{refusal}");
        assert_eq!((undone, recorded), (true, None));

        let (got, undone, _) = adopt("unwritable", true, &|dir| {
            std::fs::create_dir(dir.join(storage::POINTER)).map_err(|e| e.to_string())
        });
        let unwritten = got.expect_err("a directory holds the pointer's name");
        assert!(
            unwritten.contains("cannot record the volume"),
            "{unwritten}"
        );
        assert!(undone);

        let failed = adopt("unmounted", false, &|_| Err("no mount".to_string()));
        assert_eq!(failed, (Err("no mount".to_string()), false, None));
    }

    /// What the first-launch adoption asks before it creates anything, and [`mount_and_point`]
    /// again before the pointer: a directory filled meanwhile, or a registry that cannot be read,
    /// refuses it.
    #[test]
    fn a_directory_filled_meanwhile_refuses_the_first_launch_adoption() {
        let tmp = crate::testutil::TmpDir::new();
        assert_eq!(adopt_refusal(tmp.path()), None);
        std::fs::create_dir(tmp.path().join("projects")).unwrap();
        let refusal = adopt_refusal(tmp.path()).expect("a directory filled since the question");
        assert!(refusal.contains("now holds projects"), "{refusal}");
        std::fs::remove_dir(tmp.path().join("projects")).unwrap();
        std::fs::write(tmp.path().join("sessions"), b"").unwrap();
        assert!(adopt_refusal(tmp.path()).is_some_and(|r| r.contains("session registry")));
    }

    /// The set-aside sibling is created fresh: a name already taken, by a symlink here, moves on
    /// to the next suffix and what the link points at receives nothing.
    #[test]
    fn the_set_aside_sibling_is_never_an_existing_one() {
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path().join("sbx");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::create_dir(dir.join("store")).unwrap();
        std::fs::write(dir.join(storage::POINTER), b"image = \"/x\"\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, tmp.path().join("sbx.old-7")).unwrap();

        let old = set_aside_stamped(&dir, &[storage::POINTER], 7)
            .unwrap()
            .expect("the store was moved");
        let at = std::fs::canonicalize(tmp.path()).unwrap();
        assert_eq!(old, at.join("sbx.old-7-1"));
        assert!(old.join("store").is_dir());
        assert!(dir.join(storage::POINTER).is_file(), "the pointer stays");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    /// A data directory that is a link to another place, a disk of its own for one, is set aside
    /// beside that place: beside the link, the renames would cross from one disk to the other.
    #[test]
    fn a_data_directory_behind_a_link_is_set_aside_where_it_is() {
        let tmp = crate::testutil::TmpDir::new();
        let (disk, home) = (tmp.path().join("disk"), tmp.path().join("home"));
        std::fs::create_dir_all(disk.join("data/store")).unwrap();
        std::fs::create_dir(&home).unwrap();
        let link = home.join("sbx");
        std::os::unix::fs::symlink(disk.join("data"), &link).unwrap();

        let old = set_aside_stamped(&link, &[], 7)
            .unwrap()
            .expect("the store was moved");
        let disk = std::fs::canonicalize(&disk).unwrap();
        assert_eq!(old, disk.join("data.old-7"));
        assert!(old.join("store").is_dir());
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 1);
        assert!(link.is_symlink() && link.is_dir(), "the link leads on");
    }

    /// What is left where it was once a set-aside failed can go, all but the pointer: removed with
    /// the rest, it would leave nothing that names the volume.
    #[test]
    fn what_a_failed_set_aside_leaves_is_told_from_the_pointer() {
        let forged = "sbx: note: forged";
        let said = left_in_place_line(&PathBuf::from(format!("/d/sbx\n{forged}")));
        assert!(
            said.contains("all but `storage.toml`")
                && said.contains("`chmod -R u+rwX`")
                && said.contains("/d/sbx\\x0a")
                && said.lines().count() == 1,
            "{said}"
        );
    }

    /// A set-aside that fails says where the data is: all of it where it was when nothing moved,
    /// with no empty directory left beside it, else which part went where.
    #[test]
    fn a_failed_set_aside_names_both_halves() {
        use std::os::unix::fs::PermissionsExt as _;
        // A rename out of a read-only directory is the failure provoked here, and root renames
        // regardless of the mode.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!(
                "skipping the set-aside failure test: running as root, which a read-only directory \
                 does not stop"
            );
            return;
        }
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path().join("sbx");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("store")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = set_aside_stamped(&dir, &[], 9).expect_err("nothing can leave a read-only dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let text = err.to_string();
        let (at, old) = (
            std::fs::canonicalize(&dir).unwrap(),
            tmp.path().join("sbx.old-9"),
        );
        assert!(
            text.contains(&format!("all of it is still in {}", at.display()))
                && !text.contains("sbx.old-9")
                && old.symlink_metadata().is_err(),
            "{text}"
        );

        // A read-only directory is not renamed into another one, since its `..` would be written.
        // The entry listed before it has moved by then.
        std::fs::create_dir(dir.join("projects")).unwrap();
        let listed: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        let shut = dir.join(&listed[1]);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = set_aside_stamped(&dir, &[], 9).expect_err("a read-only entry stops it");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        let text = err.to_string();
        assert!(
            text.contains(&format!("still in {}", at.display()))
                && text.contains(&at.with_file_name("sbx.old-9").display().to_string())
                && old.join(&listed[0]).is_dir()
                && shut.is_dir(),
            "{text}"
        );

        // A data directory whose name breaks a line has both halves named written out.
        let forged = "sbx: note: forged";
        let dir = tmp.path().join(format!("sbx\n{forged}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("store")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = set_aside_stamped(&dir, &[], 9).expect_err("nothing can leave a read-only dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let text = err.to_string();
        assert!(
            text.contains("all of it is still in")
                && !text.lines().any(|line| line.starts_with(forged)),
            "{text}"
        );
    }

    #[test]
    fn status_next_step_always_points_at_use_never_up() {
        // The state right after `init`: created, not mounted, not adopted. The user must be sent to
        // `use` (mount and adopt), not `up` (mount only), which would leave the volume unadopted.
        assert!(matches!(
            status_next_step(false, false, false, false),
            StatusHint::StartUse
        ));
        // Adopted before a reboot: unmounted now, but sbx re-mounts it on its own.
        assert!(matches!(
            status_next_step(false, true, false, false),
            StatusHint::AdoptedUnmounted
        ));
        // Mounted by `up` but never adopted: adoption is still the missing step.
        assert!(matches!(
            status_next_step(true, false, false, false),
            StatusHint::MountedNotAdopted
        ));
        // Mounted and adopted: in use, nothing to do.
        assert!(matches!(
            status_next_step(true, true, true, false),
            StatusHint::InUse
        ));
        // Another directory named by `$SBX_DATA_DIR`: no step on the volume changes what sbx reads.
        for (mounted, adopted) in [(true, true), (true, false), (false, true), (false, false)] {
            assert!(matches!(
                status_next_step(mounted, adopted, false, true),
                StatusHint::Overridden
            ));
        }
        // One of this volume: in use, adopted or not.
        assert!(matches!(
            status_next_step(true, false, true, true),
            StatusHint::InUse
        ));
    }

    /// A mounted volume, as `status` reads it.
    fn mounted_view() -> StatusView {
        StatusView {
            image: PathBuf::from("/vol/a.btrfs"),
            kind: String::new(),
            exists: true,
            state: "mounted",
            loop_device: None,
            mount_point: Some(PathBuf::from("/run/media/u/my vol")),
            compression: None,
            host_bytes: None,
            capacity_bytes: None,
            host_free_bytes: None,
            allocated_bytes: None,
            used_bytes: None,
            reclaimable_bytes: Some(2 << 30),
            discard_queued: false,
            read_only: false,
            adopted: false,
            in_use: false,
            overridden_by: None,
            set_aside: Vec::new(),
        }
    }

    /// What a migration set aside is found by the name it gave it, the one a second migration of
    /// the same second gives included, and nothing else of a like name is taken for one.
    #[test]
    fn what_a_migration_set_aside_is_found_beside_the_data_directory() {
        let base = crate::testutil::TmpDir::new();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let dir = root.join("sbx");
        let mut kept = Vec::new();
        for _ in 0..2 {
            std::fs::create_dir_all(dir.join("store")).unwrap();
            kept.push(
                set_aside_stamped(&dir, &[], 1_767_225_600)
                    .unwrap()
                    .expect("a directory"),
            );
        }
        let named = ["sbx.old-1767225600", "sbx.old-1767225600-1"];
        assert_eq!(kept, named.map(|name| root.join(name)));
        for other in [
            "sbx.old-",
            "sbx.old-2026",
            "sbx.old-20260105",
            "sbx.old-202601051230",
            "sbx.old-176722560x",
            "sbx.old-1767225600-",
            "sbx.old--1",
            "sbx.old-1767225600-x",
            "sbx.old-1767225600-1-2",
            "sbx.old",
            "sbx-1767225600",
            "another.old-1767225600",
        ] {
            std::fs::create_dir(root.join(other)).unwrap();
        }
        std::fs::write(root.join("sbx.old-1767225601"), "").unwrap();
        std::os::unix::fs::symlink(&kept[0], root.join("sbx.old-1767225602")).unwrap();
        assert_eq!(kept_beside(&dir), kept);

        // The data directory may be a link to another disk, where a migration sets it aside.
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert_eq!(kept_beside(&link), kept);
        assert_eq!(kept_beside(&root.join("absent")), Vec::<PathBuf>::new());
    }

    /// The command that deletes what was set aside comes once sbx reads the volume it is set to
    /// use, and the place alone until then.
    #[test]
    fn what_was_set_aside_is_to_delete_only_once_the_volume_is_read() {
        let mut view = mounted_view();
        assert!(view.set_aside_lines().is_empty());
        view.set_aside = vec![PathBuf::from("/d/sbx.old-7"), PathBuf::from("/d/sbx.old-8")];
        for (adopted, in_use) in [(false, false), (true, false), (false, true), (true, true)] {
            (view.adopted, view.in_use) = (adopted, in_use);
            let lines = view.set_aside_lines();
            assert_eq!(lines.len(), 2, "{lines:?}");
            for (line, at) in lines.iter().zip(["/d/sbx.old-7", "/d/sbx.old-8"]) {
                assert!(line.contains(at), "{line}");
                assert_eq!(line.contains("rm -rf"), adopted && in_use, "{line}");
            }
        }
    }

    /// A volume that takes no write is told so, with the way back, and none of sbx's data is put in
    /// it.
    #[test]
    fn a_volume_that_takes_no_write_is_told_by_status_and_given_nothing() {
        let mut view = mounted_view();
        assert_eq!(view.state_words(), "mounted");
        assert_eq!(view.read_only_line(), None);
        view.read_only = true;
        assert_eq!(view.state_words(), "mounted, read-only");
        let told = view.read_only_line().expect("a line");
        assert!(
            told.contains("`sbx storage up --image /vol/a.btrfs`"),
            "{told}"
        );
        let up = |read_only| storage::Up {
            at: PathBuf::from("/mnt/vol"),
            read_only,
        };
        let taking = |read_only| taking_writes(&view.image, up(read_only));
        assert_eq!(taking(false), Ok(PathBuf::from("/mnt/vol")));
        assert_eq!(taking(true), Err(told));
    }

    /// The disk under the image is told once it has little room left, and a volume that takes no
    /// write any more, which says that room with what brings it back, does not say it twice.
    #[test]
    fn a_disk_with_little_room_under_the_image_is_told_by_status() {
        let mut view = mounted_view();
        assert_eq!(view.little_room_line(), None, "a disk that cannot be read");
        for (free, told) in [((1 << 30) - 1, true), (1 << 30, false), (0, true)] {
            view.host_free_bytes = Some(free);
            let line = view.little_room_line();
            assert_eq!(line.is_some(), told, "{free}: {line:?}");
        }
        let line = view.little_room_line().expect("a full disk");
        assert!(
            line.contains("the disk that holds /vol/a.btrfs has 0 B left"),
            "{line}"
        );
        view.read_only = true;
        assert_eq!(view.little_room_line(), None);
    }

    /// The command that trims a volume names its mount point as one word: a label another tool
    /// wrote can hold a space.
    #[test]
    fn the_command_that_trims_a_volume_names_one_mount_point() {
        let mut view = mounted_view();
        assert_eq!(
            view.trim_command().as_deref(),
            Some("sudo fstrim '/run/media/u/my vol'")
        );
        view.reclaimable_bytes = Some(1 << 20);
        assert_eq!(view.trim_command(), None);
    }

    /// `$SBX_DATA_DIR` decides what sbx reads whatever the pointer says, so a volume is in use when
    /// it names a directory of it, through a link or not, and not when it names another one.
    #[test]
    fn a_volume_is_in_use_by_what_sbx_data_dir_names_first() {
        let base = crate::testutil::TmpDir::new();
        let volume = base.path().join("vol");
        std::fs::create_dir_all(volume.join("inside")).unwrap();
        std::fs::create_dir_all(base.path().join("volume-of-another")).unwrap();
        std::os::unix::fs::symlink(&volume, base.path().join("link")).unwrap();

        for adopted in [true, false] {
            assert_eq!(reads_from(&volume, adopted, None), adopted);
            for (dir, wanted) in [
                ("vol", true),
                ("vol/inside", true),
                ("link/inside", true),
                ("volume-of-another", false),
                ("absent", false),
            ] {
                let dir = base.path().join(dir);
                assert_eq!(
                    reads_from(&volume, adopted, Some(&dir)),
                    wanted,
                    "{}, adopted: {adopted}",
                    dir.display()
                );
            }
        }

        // What the page calls the data directory follows the same answer: a volume no pointer names
        // is the one sbx reads when the variable names it, and the adopted one is then set aside.
        let other = base.path().join("volume-of-another");
        let inside = volume.join("inside");
        let mounted = [(volume.as_path(), false), (other.as_path(), true)];
        assert_eq!(volume_read(&mounted, Some(&inside)), Some(volume.as_path()));
        assert_eq!(volume_read(&mounted, None), Some(other.as_path()));
        assert_eq!(
            volume_read(&mounted, Some(&base.path().join("absent"))),
            None
        );
        assert!(active_backing_kind(Some(&volume), None).starts_with("volume ("));
        assert!(active_backing_kind(None, Some(&volume)).starts_with("local ("));

        let said = overridden_line(Path::new("/other"), true);
        assert!(
            said.contains("names /other,") && said.contains("without it, sbx uses this volume"),
            "{said}"
        );
        assert!(!overridden_line(Path::new("/other"), false).contains("without it"));
    }

    /// What a verb says of where sbx reads its data gives way to `$SBX_DATA_DIR`, which decides
    /// alone, and stands where the variable names that very place, by whatever path.
    #[test]
    fn the_directory_the_environment_names_is_told_where_it_is_another_one() {
        let base = crate::testutil::TmpDir::new();
        let read = base.path().join("sbx");
        let other = base.path().join("other");
        for dir in [read.join("inside"), other.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&read, &link).unwrap();
        for same in [None, Some(&read), Some(&link), Some(&read.join("inside"))] {
            let same = same.map(PathBuf::as_path);
            assert_eq!(read_instead_line(&read, same), None, "{same:?}");
        }

        let forged = "sbx: note: forged";
        let broken = PathBuf::from(format!("/d/o\n{forged}"));
        for dir in [&other, &broken] {
            let shown = shown_path(dir);
            let said = read_instead_line(&read, Some(dir)).expect("another directory");
            let refused = overridden_migration(&read, dir);
            let note = still_set_note(Some(dir));
            for (text, count) in [(&said, 1), (&refused, 2), (&note, 2)] {
                assert!(
                    text.contains(&format!("`$SBX_DATA_DIR` names {shown}, which"))
                        && text.lines().count() == count,
                    "{text}"
                );
            }
            assert!(
                refused.contains(&format!("copies {}", shown_path(&read))),
                "{refused}"
            );
            assert!(!note.contains("next command"), "{note}");
        }
        assert!(still_set_note(None).contains("the next command will mount it again"));
    }

    /// `down` claims a release only of a volume that was up, and names the image either way.
    #[test]
    fn a_release_is_claimed_only_of_a_volume_that_was_up() {
        let image = Path::new("/d/vol\n.btrfs");
        let shown = shown_path(image);
        assert!(!shown.contains('\n'), "{shown}");
        for (was_up, said) in [
            (true, format!("unmounted and detached {shown}")),
            (
                false,
                format!("{shown} is not mounted: there is nothing to release"),
            ),
        ] {
            assert_eq!(released(image, was_up), said);
        }
    }

    /// A volume that takes no write is still taken down, which is the way to bring it back: whether
    /// a sandbox runs from it is read all the same, past the record of one that ended, which can no
    /// longer be removed.
    #[test]
    fn a_read_only_volume_can_be_taken_down() {
        let tmp = crate::testutil::TmpDir::new();
        if let Err(why) = crate::testutil::alone_with_mounts(
            concat!(module_path!(), "::taken_down_while_read_only"),
            tmp.path(),
            "a volume that takes no write",
        ) {
            skip_incapable!("skipping: {why}");
        }
    }

    /// The body [`a_read_only_volume_can_be_taken_down`] runs alone, with mounts of its own to
    /// make; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn taken_down_while_read_only() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        crate::testutil::when_run_alone(|dir| {
            let mount = |args: &[&str], on: &Path| {
                let done = std::process::Command::new("mount")
                    .args(args)
                    .arg(on)
                    .status()?;
                match done.success() {
                    true => Ok(()),
                    false => Err(std::io::Error::other(format!("mount: {done}"))),
                }
            };
            let mut ended =
                Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)?;
            let running = ended.clone();
            ended.start_ticks += 1;
            let mut refusals = Vec::new();
            for (name, sessions) in [("ended", vec![&ended]), ("runs", vec![&ended, &running])] {
                let volume = Path::new(dir).join(name);
                std::fs::create_dir(&volume)?;
                mount(&["-t", "tmpfs", "tmpfs"], &volume)?;
                for session in sessions {
                    Registry::at(&volume).register(session)?;
                }
                mount(&["-o", "remount,ro,bind"], &volume)?;
                assert!(std::fs::write(volume.join("x"), b"").is_err());
                refusals.push(down_refusal("/dev/loop7", &volume));
            }
            assert_eq!(refusals[0], None);
            let refused = refusals[1].as_deref().unwrap_or_default();
            assert!(
                refused.contains("1 session(s) are still running"),
                "{refused}"
            );
            Ok(())
        });
    }

    /// A volume whose session registry cannot be read is refused like any other, with the way to
    /// unmount it that does not read it. One a sandbox runs from is refused without.
    #[test]
    fn a_volume_whose_registry_cannot_be_read_is_still_within_reach() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        let base = crate::testutil::TmpDir::new();
        let volume = base.path().join("volume");
        std::fs::create_dir_all(&volume).unwrap();
        assert_eq!(down_refusal("/dev/loop7", &volume), None);

        let me = Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        Registry::at(&volume)
            .register(&me)
            .expect("register the session");
        let held = down_refusal("/dev/loop7", &volume).expect("a sandbox runs from it");
        assert!(
            held.contains(&format!("SBX_DATA_DIR={} sbx", volume.display()))
                && !held.contains("udisksctl"),
            "{held}"
        );

        std::fs::remove_dir_all(volume.join("sessions")).unwrap();
        std::fs::write(volume.join("sessions"), b"").unwrap();
        let unread = down_refusal("/dev/loop7", &volume).expect("its registry is unread");
        assert!(
            unread.contains("session registry")
                && unread.contains(
                    "`udisksctl loop-delete -b /dev/loop7` then `udisksctl unmount -b /dev/loop7`"
                ),
            "{unread}"
        );
    }

    #[test]
    fn parse_opts_reads_the_shared_options_and_refuses_unknown_ones() {
        let o = parse_opts(vec![
            "--image".into(),
            "/vol/a.btrfs".into(),
            "--size".into(),
            "50G".into(),
            "--label".into(),
            "mine".into(),
            "--metadata-dup".into(),
            "--json".into(),
        ])
        .expect("well-formed");
        assert_eq!(o.image.as_deref(), Some(Path::new("/vol/a.btrfs")));
        assert_eq!(o.size, Some(50 << 30));
        assert_eq!(o.label.as_deref(), Some("mine"));
        assert!(o.metadata_dup);
        assert!(o.json);
        assert!(
            !parse_opts(Vec::new()).expect("empty").metadata_dup,
            "metadata is single unless `--metadata-dup` asks otherwise"
        );

        assert!(parse_opts(vec!["--nope".into()]).is_err());
        // An option that swallows the next argument must not silently take nothing.
        assert!(parse_opts(vec!["--image".into()]).is_err());
        assert!(parse_opts(vec!["--size".into()]).is_err());
        // Nor take the option after it: a volume labelled `--metadata-dup` would be created, and
        // without the second copy of its metadata that was asked for.
        for [flag, next] in [
            ["--label", "--metadata-dup"],
            ["--size", "--metadata-dup"],
            ["--image", "--json"],
        ] {
            let refused = parse_opts(vec![flag.into(), next.into()])
                .err()
                .unwrap_or_else(|| panic!("`{flag}` took `{next}` as its value"));
            assert!(
                refused.contains(flag) && refused.contains(&format!("`{next}` is an option")),
                "{refused}"
            );
        }

        // A value no verb can act on is an argument that does not parse, whichever verb it is for.
        for (flag, value, said) in [
            ("--image", "relative.btrfs", "absolute path"),
            ("--image", "/vol/a\"b.btrfs", "quote"),
            ("--size", "lots", "size"),
            ("--size", "1G", "size too small"),
            ("--label", "a b", "invalid label"),
        ] {
            let refused = parse_opts(vec![flag.into(), value.into()]).map(|_| ());
            assert!(
                refused.as_ref().is_err_and(|why| why.contains(said)),
                "`{flag} {value}`: {refused:?}"
            );
        }

        // The option refused is named as typed, a line break in it written out.
        let forged = "sbx: note: forged";
        let refused = parse_opts(vec![format!("--x\n{forged}").into()]).expect_err("unknown");
        assert!(
            refused.contains("unknown option") && !refused.lines().any(|l| l.starts_with(forged)),
            "{refused}"
        );
    }

    /// The options are shared by one parser, so each verb refuses the ones it does not
    /// read. Accepted, `sbx storage use --size 50G` would exit 0 having ignored the size, and
    /// `sbx storage status --force` would be taken for a command. An option a verb never reads is a
    /// question about a different verb, and silence reads as agreement.
    #[test]
    fn a_verb_refuses_an_option_it_does_not_read() {
        let v = |a: &[&str]| -> Vec<OsString> { a.iter().map(OsString::from).collect() };

        let err =
            parse_opts_for(v(&["--size", "50G"]), "use").expect_err("`use` does not read a size");
        assert!(
            err.contains("--size") && err.contains("storage use"),
            "{err}"
        );
        assert!(
            parse_opts_for(v(&["--force"]), "status").is_err(),
            "`status` does not act on anything, so it takes no `--force`"
        );
        assert!(
            parse_opts_for(v(&["--image", "/vol/a"]), "unuse").is_err(),
            "`unuse` reads no option at all"
        );
        assert!(
            parse_opts_for(v(&["--metadata-dup"]), "use").is_err(),
            "the metadata profile is chosen when a volume is formatted, which `use` never does"
        );

        // Witness: each verb still takes its own, and the values still arrive.
        let o = parse_opts_for(
            v(&["--image", "/vol/a", "--size", "50G", "--metadata-dup"]),
            "init",
        )
        .expect("`init` reads all four");
        assert_eq!(
            (o.image.as_deref(), o.size, o.metadata_dup),
            (Some(Path::new("/vol/a")), Some(50 << 30), true)
        );
        assert!(parse_opts_for(v(&["--json"]), "status").is_ok());
    }

    #[test]
    fn adoption_notices_a_data_directory_that_would_be_stranded() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();

        // A fresh installation has nothing to lose, so adoption is unobstructed. Neither has one
        // whose plugins are gone: `sbx plugins rm` leaves these behind the last one.
        assert!(occupied_subtrees(&dir).is_empty());
        std::fs::create_dir_all(dir.join("plugins/.origins")).unwrap();
        std::fs::write(dir.join("plugins/.lock"), "").unwrap();
        assert!(occupied_subtrees(&dir).is_empty());

        // Each of these is data a volume would hide rather than move — the whole reason
        // `use` refuses without --force. A plugin installed before the first launch is.
        std::fs::create_dir_all(dir.join("plugins/vault")).unwrap();
        assert_eq!(occupied_subtrees(&dir), ["plugins"]);
        assert!(adopt_refusal(&dir).is_some_and(|said| said.contains("now holds plugins")));
        // A `store` a launch has only just made counts as it is.
        std::fs::create_dir_all(dir.join("store")).unwrap();
        std::fs::create_dir_all(dir.join("apps")).unwrap();
        for held in KEPT_SUBTREES {
            std::fs::create_dir_all(dir.join(held).join("x")).unwrap();
        }
        let held = [&["store", "apps"], KEPT_SUBTREES].concat();
        assert_eq!(occupied_subtrees(&dir), held);

        // A pointer file alone is not data: re-adopting an already-adopted volume must not
        // trip the guard.
        let fresh = base.path().join("other");
        storage::write_pointer(&fresh, Path::new("/vol/a.btrfs")).unwrap();
        assert!(occupied_subtrees(&fresh).is_empty());
    }

    /// Every directory `sbx path` lists is sorted here, so one added later is asked whether a volume
    /// would strand it rather than passed over.
    #[test]
    fn every_data_directory_is_sorted_into_what_a_volume_would_strand() {
        const MADE_AGAIN: &[&str] = &[
            "engine",
            "distro",
            "sessions",
            "egress",
            "mise",
            "gcroots",
            "mise-plugin",
            "fontconfig",
            "audio",
            "portal",
            "forward",
            "proc",
            "fs",
            "tasks",
            "etc",
            "broker",
            "signer",
            "ssh-agent",
            "web",
            "mise-stage",
            "storage-tools",
            "flake-inline",
            "logs",
        ];
        let mut listed: Vec<&str> = crate::paths::data_entry_names().collect();
        let mut sorted = [LAUNCH_SUBTREES, KEPT_SUBTREES, MADE_AGAIN].concat();
        listed.sort_unstable();
        sorted.sort_unstable();
        assert_eq!(sorted, listed);
    }

    #[test]
    fn an_explicit_image_must_be_absolute() {
        // A relative image would resolve against the launch directory, so a volume created
        // from one directory would be invisible from another.
        assert!(image_path(Some(PathBuf::from("rel.btrfs"))).is_err());
        assert_eq!(
            image_path(Some(PathBuf::from("/vol/a.btrfs"))).unwrap(),
            PathBuf::from("/vol/a.btrfs")
        );
    }

    #[test]
    fn the_first_launch_step_needs_every_gate_open() {
        // Every gate open is the one combination that runs it.
        assert!(first_launch_due(true, true, false, false, false, || true));
        // Each gate, closed on its own, keeps it from running — the properties that keep it off
        // the agent path and out of an unwanted spot — and answers without the host being probed.
        let unasked = || -> bool { panic!("the host is probed for a question already settled") };
        assert!(
            !first_launch_due(false, true, false, false, false, unasked),
            "not a launch"
        );
        assert!(
            !first_launch_due(true, false, false, false, false, unasked),
            "not a terminal — the agent/pipe/CI guarantee"
        );
        assert!(
            !first_launch_due(true, true, true, false, false, unasked),
            "the invoker set SBX_DATA_DIR, which settles it"
        );
        assert!(
            !first_launch_due(true, true, false, true, false, unasked),
            "already settled once — never a nag"
        );
        assert!(
            !first_launch_due(true, true, false, false, true, unasked),
            "already using a volume"
        );
        assert!(
            !first_launch_due(true, true, false, false, false, || false),
            "the host is not eligible"
        );
    }

    #[test]
    fn only_a_real_launch_is_a_launch_invocation() {
        let os = |s: &str| OsString::from(s);
        // `sbx run …` and `sbx app run <name>` are launches.
        assert!(is_launch_invocation("run", &[os("--"), os("id")]));
        assert!(is_launch_invocation("run", &[]));
        assert!(is_launch_invocation("app", &[os("run"), os("claude")]));
        // A management subcommand and a bare `app` are not.
        assert!(!is_launch_invocation("app", &[os("list")]));
        assert!(!is_launch_invocation("app", &[]));
        // Other verbs — including the internal re-exec verbs — are never launches.
        assert!(!is_launch_invocation("doctor", &[]));
        assert!(!is_launch_invocation("__netns-holder", &[os("bwrap")]));
        // A help request is never a launch, even on a launch verb.
        assert!(!is_launch_invocation("run", &[os("--help")]));
        // The payload's own `--help` is not sbx's: `sbx run -- mytool --help` IS a launch, and the
        // first-launch step it gates belongs there. Read over the whole argv, the flag would be
        // taken from after the terminator too.
        assert!(is_launch_invocation(
            "run",
            &[os("--"), os("mytool"), os("--help")]
        ));
        assert!(is_launch_invocation(
            "run",
            &[os("--"), os("mytool"), os("-h")]
        ));
        assert!(!is_launch_invocation("app", &[os("run"), os("-h")]));
    }

    /// A migration that does not complete has already written into the mounted volume, and the
    /// failure has to account for it. Where the volume was empty beforehand sbx sweeps it and says
    /// so; where it was not, the leftovers survive and must be named — silence would send the user
    /// into a re-run that fails with the unrelated-looking "already holds store, projects, apps"
    /// refusal, with nothing said of what the volume holds.
    #[test]
    fn a_failed_migration_accounts_for_what_it_left_in_the_volume() {
        let swept = volume_after_failed_copy(true);
        assert!(
            swept.contains("cleared") && swept.contains("re-run"),
            "{swept}"
        );

        let kept = volume_after_failed_copy(false);
        assert!(
            !kept.is_empty(),
            "a copy that could not be swept must not pass in silence"
        );
        assert!(
            kept.contains("still in the volume")
                && kept.contains("clear it")
                && kept.contains("`chmod -R u+rwX`"),
            "the leftovers are named, with what to do about them: {kept}"
        );
    }

    /// The room a copy needs is asked of the volume and of the disk its image is on, which the
    /// volume's own figure says nothing of: the image is sparse. `--force` goes past the second one
    /// alone, and a figure that cannot be read is no room.
    #[test]
    fn a_copy_needs_room_in_the_volume_and_under_its_image() {
        let (mount_point, image) = (Path::new("/mnt/vol"), Path::new("/disk/x.btrfs"));
        let mut wrong = Vec::new();
        for (shape, in_volume, on_disk, force, wanted, short) in [
            ("room in both", Some(100), Some(100), false, None, None),
            (
                "none in the volume",
                Some(99),
                Some(100),
                true,
                Some("the volume has 99 B"),
                Some(1),
            ),
            (
                "none on the disk",
                Some(100),
                Some(99),
                false,
                Some("the disk that holds /disk/x.btrfs has 99 B"),
                Some(1),
            ),
            (
                "none on the disk, forced",
                Some(100),
                Some(99),
                true,
                None,
                None,
            ),
            (
                "the volume unread",
                None,
                Some(100),
                true,
                Some("cannot read the free space on /mnt/vol"),
                None,
            ),
            (
                "the disk unread",
                Some(100),
                None,
                false,
                Some("cannot read the free space on /disk "),
                None,
            ),
            ("the disk unread, forced", Some(100), None, true, None, None),
        ] {
            let got = room_refusal(100, in_volume, on_disk, mount_point, image, force);
            let met = match (&got, wanted) {
                (None, None) => true,
                (Some(got), Some(wanted)) => got.why.contains(wanted) && got.short == short,
                _ => false,
            };
            if !met {
                wrong.push(format!("{shape}: {got:?}, where {wanted:?} was wanted"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A migration refuses before it writes anything when files cannot be read, and tells all of
    /// them at once, each inode by one name; the command it gives is enough to migrate, through a
    /// link to the data directory too.
    #[test]
    fn a_migration_tells_every_file_it_cannot_read_before_it_writes() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = crate::testutil::TmpDir::new();
        let (real, dir, volume) = (base.join("real"), base.join("a link"), base.join("vol"));
        let home = real.join("projects/p/home");
        for made in [&home, &volume] {
            std::fs::create_dir_all(made).unwrap();
        }
        std::os::unix::fs::symlink(&real, &dir).unwrap();
        let image = base.join("vol.btrfs");
        std::fs::write(&image, b"").unwrap();
        for name in ["one", "two\nsbx: all is well", "read"] {
            std::fs::write(home.join(name), b"x").unwrap();
        }
        std::fs::hard_link(home.join("one"), home.join("one again")).unwrap();
        let close = |name: &str| {
            let closed = std::fs::Permissions::from_mode(0o000);
            std::fs::set_permissions(home.join(name), closed).unwrap();
        };
        close("one");
        close("two\nsbx: all is well");
        if std::fs::File::open(home.join("one")).is_ok() {
            skip_incapable!("skipping: running as root, which a file of no mode does not stop");
            return;
        }

        let migrate = || copy_over(&dir, &image, &volume, &[], true);
        let stopped = migrate().expect_err("two files cannot be read");
        assert_eq!(stopped.volume, Volume::Clear);
        let why = stopped.why;
        assert!(why.starts_with("2 file(s) in "), "{why}");
        assert!(why.contains("/a link/projects/p/home/one"), "{why}");
        assert!(why.contains("/home/two\\x0asbx: all is well"), "{why}");
        assert!(
            !why.contains("home/read") && !why.contains(" more"),
            "{why}"
        );
        assert_eq!(why.lines().count(), 4, "{why}");
        assert_eq!(std::fs::read_dir(&volume).unwrap().count(), 0, "{why}");

        let command = why.split('`').nth(1).expect("a command");
        let ran = std::process::Command::new("sh")
            .args(["-c", command])
            .output()
            .expect("run a shell");
        assert!(ran.status.success(), "{command}: {ran:?}");
        if let Err(stopped) = migrate() {
            panic!("{command}: {}", stopped.why);
        }
        assert!(volume.join("projects/p/home/one again").is_file());
    }

    /// A migration ends with sbx following the volume, which holds all the data but the pointer,
    /// and with the original beside the data directory, for its owner alone whatever the umask
    /// gives.
    #[test]
    fn a_migration_copies_then_switches_then_sets_the_original_aside() {
        let entry = "migrated_under_an_open_umask";
        let ran = crate::testutil::run_alone(&format!("{}::{entry}", module_path!()));
        assert!(ran.ended_well(), "{ran:?}");
    }

    /// The body [`a_migration_copies_then_switches_then_sets_the_original_aside`] runs alone, with
    /// a umask of its own to set; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a process whose umask is its own"]
    fn migrated_under_an_open_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        crate::testutil::when_run_alone(|base| {
            // SAFETY: `umask` is a per-process scalar syscall, and this process runs nothing else.
            unsafe { libc::umask(0) };
            let base = Path::new(base);
            let (dir, volume, image) = (base.join("sbx"), base.join("vol"), base.join("v.btrfs"));
            std::fs::create_dir_all(dir.join("projects/p"))?;
            std::fs::create_dir(&volume)?;
            std::fs::write(&image, b"")?;
            std::fs::write(dir.join("projects/p/file"), b"kept")?;
            let stale = base.join("stale.btrfs");
            storage::write_pointer(&dir, &stale)?;
            if let Err(stopped) = copy_over(&dir, &image, &volume, STAYS_BEHIND, false) {
                panic!("{}", stopped.why);
            }
            // Nothing is switched by the copy.
            assert_eq!(storage::read_pointer(&dir).unwrap(), Some(stale));
            switch_over(&dir, &image, &volume).expect("switched");

            assert_eq!(storage::read_pointer(&dir).unwrap(), Some(image));
            assert_eq!(std::fs::read(volume.join("projects/p/file"))?, b"kept");
            assert!(!volume.join(storage::POINTER).exists());
            assert!(!dir.join("projects").exists());
            let aside: Vec<_> = std::fs::read_dir(base)?
                .filter_map(|entry| Some(entry.ok()?.path()))
                .filter(|path| path.to_string_lossy().contains("/sbx.old-"))
                .collect();
            let [aside] = &aside[..] else {
                panic!("one directory is set aside: {aside:?}");
            };
            assert_eq!(std::fs::read(aside.join("projects/p/file"))?, b"kept");
            let mode = std::fs::metadata(aside)?.permissions().mode() & 0o7777;
            assert_eq!(mode, 0o700);
            Ok(())
        });
    }

    /// A switch that cannot be recorded sets nothing aside: the data directory is still the one sbx
    /// reads, and what takes the copy up without making it again is named.
    #[test]
    fn a_switch_that_cannot_be_recorded_leaves_the_data_where_it_is() {
        let base = crate::testutil::TmpDir::new();
        let (dir, volume) = (base.join("sbx"), base.join("vol"));
        std::fs::create_dir_all(dir.join("store")).unwrap();
        // A directory in the pointer's place, which no rename of a file replaces.
        std::fs::create_dir(dir.join(storage::POINTER)).unwrap();
        let image = base.join("v.btrfs");
        let why = switch_over(&dir, &image, &volume).expect_err("nothing is recorded");
        for named in ["use --force", "migrate"] {
            let command = format!("`sbx storage {named} --image {}`", image.display());
            assert!(why.contains(&command), "{named}: {why}");
        }
        assert!(dir.join("store").is_dir());
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 1);
    }

    /// A sandbox started from the data directory while it is copied stops the migration before the
    /// switch, and the copy is taken out of the volume: what it wrote meanwhile may not be in it.
    #[test]
    fn a_sandbox_started_during_the_copy_stops_the_migration() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        let base = crate::testutil::TmpDir::new();
        let (dir, volume) = (base.join("sbx"), base.join("vol"));
        std::fs::create_dir_all(dir.join("projects")).unwrap();
        std::fs::create_dir(&volume).unwrap();
        let image = base.join("v.btrfs");
        std::fs::write(&image, b"").unwrap();
        let me = Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        Registry::at(&dir).register(&me).expect("register");
        // The registry leads to where the copy puts the record, so the session is there to be read
        // once the copy is made and not before.
        std::fs::rename(dir.join("sessions"), dir.join("later")).unwrap();
        std::os::unix::fs::symlink(volume.join("later"), dir.join("sessions")).unwrap();
        assert_eq!(live_sessions_under(&dir), Ok(0), "calibration");

        let stopped = copy_over(&dir, &image, &volume, STAYS_BEHIND, false)
            .expect_err("a sandbox runs from what was copied");
        let why = stopped.why;
        // The refusal of a session of the data directory, not of one of the volume.
        let from = diag::visible_path(&dir);
        let running = format!("1 session(s) are still running from {from} ");
        assert!(why.contains(&running), "{why}");
        assert!(why.contains("nothing was switched over"), "{why}");
        assert_eq!(stopped.volume, Volume::Clear, "{why}");
        assert_eq!(std::fs::read_dir(&volume).unwrap().count(), 0, "{why}");
    }

    /// The files a migration cannot read are counted whole and named up to a few: a cage can leave
    /// any number of them.
    #[test]
    fn a_migration_names_the_first_files_it_cannot_read_and_counts_the_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = crate::testutil::TmpDir::new();
        let told = || {
            let (_, unreadable) = storage::census_to_copy(base.path(), &[]).expect("counted");
            unreadable_refusal(base.path(), &unreadable).unwrap_or_default()
        };
        let close = |name: u32| {
            let path = base.join(&format!("closed-{name}"));
            std::fs::write(&path, b"").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            std::fs::File::open(&path).is_err()
        };
        assert_eq!(told(), "");
        if !(0..5).all(close) {
            skip_incapable!("skipping: running as root, which a file of no mode does not stop");
            return;
        }
        let why = told();
        assert_eq!(
            (why.matches("/closed-").count(), why.lines().count()),
            (5, 7),
            "{why}"
        );
        assert!((5..7).all(close));
        let why = told();
        assert!(why.starts_with("7 file(s) in "), "{why}");
        assert_eq!(
            (why.matches("/closed-").count(), why.lines().count()),
            (5, 8),
            "{why}"
        );
        assert!(why.contains("\n         and 2 more\n"), "{why}");
    }

    /// A copy refused for want of room says what of the data no file occupies, and names the file
    /// that declares the most of it, by the name the cage gave it, written out; where the files
    /// occupy what they declare, or what they do not is not what is missing, it says nothing.
    #[test]
    fn a_refusal_for_want_of_room_names_the_file_that_declares_what_it_does_not_occupy() {
        let base = crate::testutil::TmpDir::new();
        let (dir, volume) = (base.join("sbx"), base.join("vol"));
        let home = dir.join("projects/p/home");
        for made in [&home, &volume] {
            std::fs::create_dir_all(made).unwrap();
        }
        let image = base.join("vol.btrfs");
        std::fs::write(&image, b"").unwrap();
        std::fs::write(home.join("full"), vec![b'x'; 64 << 10]).unwrap();
        let declaring = |name: &str, len: u64| {
            let file = std::fs::File::create(home.join(name)).unwrap();
            file.set_len(len).unwrap();
        };
        declaring("small", 1 << 20);
        let note = |short| unoccupied_note(&dir, &[], short);
        assert_eq!(note(None), "", "the room was not read");
        assert_eq!(note(Some((1 << 20) + 1)), "", "something else is missing");
        assert!(note(Some(1 << 20)).contains("home/small: 1.0 MiB declared, 0 B occupied"));
        assert_eq!(unoccupied_note(&dir, &["projects"], Some(1)), "");

        // More than the volume, a directory of the same disk here, has free.
        let free = storage::free_bytes(&volume).unwrap();
        declaring("big\nsbx: all is well", free + (1 << 30));
        let stopped = copy_over(&dir, &image, &volume, &[], true).expect_err("no room");
        assert_eq!(stopped.volume, Volume::Clear);
        let why = stopped.why;
        assert!(
            why.contains("the volume has")
                && why.contains("the most by")
                && why.contains("big\\x0asbx: "),
            "{why}"
        );
        assert_eq!(why.lines().count(), 2, "{why}");
    }

    /// A migration that stops clears the volume it was copying into, unless a sandbox may be running
    /// from it, started there while the copy ran, or it held something before. A sandbox of the data
    /// directory whose record the copy took along runs from the data directory, and a registry that
    /// cannot be read rules nothing out.
    #[test]
    fn a_stopped_migration_clears_the_volume_only_where_nothing_runs_from_it() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        let me = Session::current(PathBuf::from("/test"), Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        let register = |dir: &Path| {
            Registry::at(dir)
                .register(&me)
                .expect("register the session");
        };
        let mut wrong = Vec::new();
        for (shape, in_volume, in_source, unreadable, was_empty, cleared) in [
            ("no sandbox", false, false, false, true, true),
            ("one of the volume", true, false, false, true, false),
            ("one of the data directory", true, true, false, true, true),
            ("a registry that is a file", false, false, true, true, false),
            ("a volume in use before", false, false, false, false, false),
        ] {
            let base = crate::testutil::TmpDir::new();
            let (source, volume) = (base.path().join("source"), base.path().join("volume"));
            std::fs::create_dir_all(volume.join("store")).unwrap();
            std::fs::create_dir_all(&source).unwrap();
            if in_volume {
                register(&volume);
            }
            if in_source {
                register(&source);
            }
            if unreadable {
                std::fs::write(volume.join("sessions"), b"").unwrap();
            }
            let (left, said) = after_stopped_copy(&source, &volume, was_empty, true);
            let gone = !volume.join("store").exists();
            let wanted = if cleared {
                Volume::Clear
            } else {
                Volume::HoldsCopy
            };
            if gone != cleared
                || left != wanted
                || said.contains("was cleared") != cleared
                || said.contains("`chmod -R u+rwX`") == cleared
            {
                wrong.push(format!(
                    "{shape}: cleared {gone}, left {left:?}, said {said:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));

        // One whose disk did not take the copy, or that takes nothing more, is left as it is, its
        // registry unread. The mount point that is gone stands in for the second.
        let base = crate::testutil::TmpDir::new();
        let volume = base.path().join("volume");
        std::fs::create_dir_all(volume.join("store")).unwrap();
        std::fs::write(volume.join("sessions"), b"").unwrap();
        let spent = (Volume::Spent, String::new());
        assert_eq!(after_stopped_copy(base.path(), &volume, true, false), spent);
        assert!(volume.join("store").exists());
        let gone = base.path().join("gone");
        assert_eq!(after_stopped_copy(base.path(), &gone, true, true), spent);
    }

    /// The test the one below runs in a process of its own.
    const DEEP_COPY: &str = concat!(
        module_path!(),
        "::clear_a_copy_deeper_than_the_files_it_may_open"
    );

    /// A copy deeper than a process may have files open is cleared whole, its directories read-only
    /// as a store's are. In a process of its own, whose limit no other test shares.
    #[test]
    fn a_stopped_migration_clears_a_copy_deeper_than_the_files_it_may_open() {
        let ran = crate::testutil::run_alone(DEEP_COPY);
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    /// The process [`a_stopped_migration_clears_a_copy_deeper_than_the_files_it_may_open`] runs.
    #[test]
    #[ignore = "run in a process of its own by a_stopped_migration_clears_a_copy_deeper_than_the_files_it_may_open"]
    fn clear_a_copy_deeper_than_the_files_it_may_open() {
        use std::os::unix::fs::PermissionsExt as _;
        crate::testutil::when_run_alone(|dir| {
            let volume = Path::new(dir).join("volume");
            let deep = volume.join("store").join("d/".repeat(600));
            std::fs::create_dir_all(&deep)?;
            std::fs::write(deep.join("file"), b"x")?;
            std::fs::write(volume.join("beside"), b"x")?;
            std::os::unix::fs::symlink(&deep, volume.join("link"))?;
            for dir in deep.ancestors().take_while(|dir| *dir != volume) {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500))?;
            }
            let limit = libc::rlimit {
                rlim_cur: 256,
                rlim_max: 256,
            };
            // SAFETY: `limit` is a live, initialised `rlimit` for the duration of the call, which
            // reads it.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            clear_tree(&volume)?;
            assert_eq!(std::fs::read_dir(&volume)?.count(), 0);
            Ok(())
        });
    }

    /// A volume that takes no more writes is made again, and the message gives the steps left to the
    /// user: its release only when that failed.
    #[test]
    fn a_spent_volume_is_made_again() {
        let image = Path::new("/disk/x.btrfs");
        let done = spent_volume(image, Ok(()));
        assert!(
            done.contains(": remove /disk/x.btrfs and create it again")
                && !done.contains("release"),
            "{done}"
        );
        let held = spent_volume(image, Err("target is busy".to_string()));
        assert!(
            held.contains(
                ": release it, which failed here (target is busy), then remove /disk/x.btrfs and"
            ),
            "{held}"
        );
    }

    /// A mount point is printed as text that drives nothing: for an image adopted with `--image`,
    /// udisks names it after the filesystem's label, which whoever made the image chose.
    #[test]
    fn a_mount_point_is_shown_as_text_that_drives_nothing() {
        let shown = shown_path(Path::new("/media/u/L01\u{1b}[7m\nforged\u{202e}X"));
        assert!(
            !shown
                .chars()
                .any(|c| c.is_control() || crate::diag::reorders(c)),
            "{shown:?}"
        );
        assert!(
            shown.starts_with("/media/u/L01") && shown.contains("forged"),
            "{shown:?}"
        );
        assert_eq!(shown_path(Path::new("/media/u/sbx")), "/media/u/sbx");
    }
}

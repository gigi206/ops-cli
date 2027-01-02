//! Where sbx's data directory is, and how a logical store path maps onto it.
//!
//! Pure derivation, plus the guards that decide whether a directory may host the store at all.
//! Two of those guards are the reason this is a module and not a `join`: a data directory is
//! trusted by *location*, so a relative override is refused rather than resolved against whatever
//! directory sbx was launched from; and every unix socket sbx binds lives under this directory, so
//! a path too long to leave room for the widest socket name is refused here — at the moment the
//! directory is chosen — instead of failing later at `bind`, saying "socket" for a mistake about a
//! directory.
//!
//! The leaf of `store`: nothing here reaches into the other children, and all three of them read
//! it.

use crate::storage::{NotUp, Up};
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

/// On-disk layout of the user-owned store, rooted at sbx's private data
/// directory. Pure path derivation — holds no I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layout {
    /// The directory itself, past every symbolic link on the way to it.
    data_dir: PathBuf,
    /// The same directory as the environment or a volume's pointer spells it.
    named: PathBuf,
}

impl Layout {
    /// The layout of the directory spelled `named`, at the place its symbolic links lead to, or why
    /// that place cannot hold sbx's data.
    ///
    /// nix uses no store that a link leads to, at whatever depth the link is, so the links are
    /// followed here, once, and every path below is spelled past them. The checks come after: the
    /// sockets are bound at the resolved path, whatever the length of the one that names it. A part
    /// that does not exist yet is kept as it is spelled.
    fn resolved(named: PathBuf) -> Result<Self, String> {
        let data_dir = crate::trust::canonicalize_existing_prefix(&named);
        check_resolved_data_dir(&data_dir)?;
        Ok(Self { data_dir, named })
    }

    /// Resolve the layout from the environment, highest precedence first:
    /// `$SBX_DATA_DIR` names the data directory outright, else `$XDG_DATA_HOME/sbx`,
    /// else `$HOME/.local/share/sbx`. `None` when nothing yields a usable base.
    ///
    /// A relative `$SBX_DATA_DIR` is **refused**, not ignored: it would otherwise
    /// resolve against whatever directory sbx happens to be launched from, letting a
    /// checked-out repository decide where the store lives — and a store is trusted by
    /// location. Falling back silently would put the data somewhere the user did not
    /// ask for, so the refusal yields `None` and is reported on stderr. Every command
    /// that needs the data directory then stops; the one that merely inventories on-disk
    /// locations reports the base as unresolved rather than inventing one. An overlong
    /// `$SBX_DATA_DIR` is refused the same way — see [`check_data_dir_override`]. So is a relative
    /// `$HOME` when the lookup reaches it, and for the same reason: it would resolve the data
    /// directory against the working directory, which for `sbx run` is the project.
    pub(crate) fn from_env() -> Option<Self> {
        let over = std::env::var_os("SBX_DATA_DIR");
        let xdg = std::env::var_os("XDG_DATA_HOME");
        let home = std::env::var_os("HOME");
        let data_dir = data_dir_from(over.as_deref(), xdg.as_deref(), home.as_deref());
        if data_dir.is_none() {
            // The decision came from `data_dir_from`; the wording comes from the same
            // check it consulted, so the two cannot describe different refusals. The gate
            // comes last on purpose: it latches, so it must be reached only once the
            // refusal is about to be spoken.
            if let Some(over) = over.as_deref().filter(|o| !o.is_empty())
                && let Err(why) = check_data_dir_override(over)
                && refusal_unspoken()
            {
                crate::diag::error(&format!("sbx: {why}"));
            } else if relative_home_refused(xdg.as_deref(), home.as_deref()) && refusal_unspoken() {
                // The one refusal with no variable of sbx's own to name. It is spoken for the same
                // reason the others are: `data_dir_refused` reports it as a refusal, and that
                // classification rests on the diagnostic having been printed.
                crate::diag::error(
                    "sbx: $HOME must be an absolute path — a relative one resolves sbx's data \
                     directory against the working directory, which for `sbx run` is the project",
                );
            }
        }
        let mut data_dir = data_dir?;

        // An explicit override is the invoker's word and settles it. Otherwise a pointer in
        // the default directory says the data has moved into a volume, and sbx follows it —
        // mounting it if need be, so no shell has to remember to.
        if over.as_deref().is_none_or(|o| o.is_empty()) {
            match follow_volume(&data_dir) {
                None => {}
                Some(Ok(mounted)) => data_dir = mounted,
                Some(Err(miss)) => {
                    // Fail closed. The mount point exists only while mounted, and it lives
                    // under `/run` — a tmpfs. Carrying on with the unmounted path would
                    // provision gigabytes into RAM and present an empty store as the truth.
                    // All three lines are inside the gate: they are one diagnostic, and speaking
                    // the refusal without the consequence or the way out would stop mid-sentence.
                    if refusal_unspoken() {
                        let (failure, way_out) = volume_refusal(&miss, &data_dir);
                        crate::diag::error(&failure);
                        crate::diag::error(
                            "sbx: refusing to continue rather than use an empty data directory",
                        );
                        crate::diag::hint(&way_out);
                    }
                    return None;
                }
            }
        }

        // Guard the directory sbx will actually use — after a volume pointer may have swapped
        // it for a short mount point. A derived `$HOME`/`$XDG_DATA_HOME` too long for the
        // sockets sbx binds under it would otherwise fail deep at launch, talking about a socket
        // rather than the directory; refuse here, with the remedy, at the moment it is resolved.
        // `sbx storage` anchors to `default_data_dir`, not this path, so a volume can still be
        // adopted to fix it.
        match Self::resolved(data_dir) {
            Ok(layout) => Some(layout),
            Err(why) => {
                if refusal_unspoken() {
                    crate::diag::error(&format!("sbx: {why}"));
                }
                None
            }
        }
    }

    /// [`Layout::from_env`] for a caller that must **not act**: the same resolution, except that a
    /// volume pointer is followed only when the volume is already mounted.
    ///
    /// The completion oracle is that caller. It runs on a keystroke, and `from_env` mounts, so
    /// `sbx net pending <TAB>` attached a loop device and mounted a filesystem — work measured in
    /// seconds, and on a udisks setup a password prompt — because the shell asked what the
    /// candidates were. A volume that is not mounted completes nothing here, which is the right
    /// answer for a keystroke that must not be the thing that mounts it.
    ///
    /// The refusals stay silent too: a completion oracle writing to stderr would print into the
    /// user's half-typed command line.
    pub(crate) fn from_env_without_mounting() -> Option<Self> {
        let over = std::env::var_os("SBX_DATA_DIR");
        let mut data_dir = data_dir_from(
            over.as_deref(),
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )?;
        if over.as_deref().is_none_or(|o| o.is_empty())
            && let Some(mounted) = mounted_volume(&data_dir)
        {
            data_dir = mounted;
        }
        Self::resolved(data_dir).ok()
    }

    /// The data directory sbx would use with no volume in play — the plain XDG computation.
    ///
    /// This is where the volume's image and pointer live, so it must stay reachable even once
    /// a pointer has redirected everything else.
    pub(crate) fn default_data_dir() -> Option<PathBuf> {
        data_dir_from(
            None,
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }

    /// Pure constructor: the layout rooted at a given data directory. Split out
    /// so the derived paths are testable without touching the environment.
    #[cfg(test)]
    pub(crate) fn under(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            named: data_dir.to_path_buf(),
        }
    }

    /// The layout of a store kept apart from the data directory's own, rooted at `dir`: the
    /// [`crate::storage::ToolStore`] a volume is formatted from, which sits inside a data directory
    /// [`Layout::from_env`] already resolved. Nothing launches from it and no socket is bound under
    /// it, so it takes none of the checks that function applies.
    pub(crate) fn tool_store(dir: &Path) -> Self {
        Self {
            data_dir: dir.to_path_buf(),
            named: dir.to_path_buf(),
        }
    }

    /// The argument passed to `nix --store`: the directory that *contains* the
    /// `nix/` tree. A daemonless build into it yields `<store_dir>/nix/store`,
    /// owned by the invoking user.
    pub(crate) fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }

    /// The root of sbx's private data directory — the parent of the store and of
    /// the per-project sandbox runtime trees.
    pub(crate) fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// The data directory as the environment or a volume's pointer spells it, the symbolic links on
    /// the way still in it. For the launch that asks whether its cage could replace one of them
    /// ([`crate::config::replaceable_control_plane`]), which [`Layout::data_dir`] cannot answer:
    /// it is spelled past them.
    pub(crate) fn named_dir(&self) -> &Path {
        &self.named
    }

    /// Where sbx places a nix engine it owns — the store-driving `nix`/`nix-store`
    /// binary, as opposed to the host's. Distinct from the in-cage nix an agent
    /// self-equips with: this one runs on the host to provision the store. The
    /// engine resolver consults it ahead of the host `PATH`.
    pub(crate) fn engine_dir(&self) -> PathBuf {
        self.data_dir.join("engine")
    }

    /// Where installed resolver plugins live, one directory per plugin. Trusted by
    /// location: a project cannot write here, so a plugin's presence is the user's act.
    pub(crate) fn plugins_dir(&self) -> PathBuf {
        self.data_dir.join("plugins")
    }

    /// Where configured remote plugin stores are cached, one directory per store. Like
    /// the plugins tree, trusted by location (owner-only), so the verified catalogue and
    /// fetched artifacts cannot be tampered with by a project.
    pub(crate) fn stores_dir(&self) -> PathBuf {
        self.data_dir.join("stores")
    }

    /// One directory per image digest, each holding a provisioned distribution root filesystem.
    /// Trusted by location like the plugins and apt-key trees, so a project cannot write here and
    /// the tree a cage is executed from is the one sbx itself unpacked from the digest it verified.
    ///
    /// Keyed by digest rather than by project, because that is what the content is addressed by: two
    /// projects on the same image share one copy, and a project that moves to another image leaves
    /// the first behind for whoever else still names it.
    pub(crate) fn distro_dir(&self) -> PathBuf {
        self.data_dir.join("distro")
    }

    /// Where the signing key of an apt repository is pinned once sbx has verified a `Release`
    /// against it, one armored key per repository. Trusted by location like the plugins and stores
    /// trees: a project cannot write here, so what is pinned is what sbx itself verified. The pin is
    /// deliberately **not** per project — a repository's signing key is a property of that
    /// repository, so a key that changes under one project is caught in every other.
    pub(crate) fn apt_keys_dir(&self) -> PathBuf {
        self.data_dir.join("apt-keys")
    }

    /// The cache directory of one named remote store: `<stores>/<name>/`, holding its
    /// `store.toml` (url + public key), `checkout/` (the verified git clone), and
    /// `catalogue.lock` (the catalogue revision last accepted).
    pub(crate) fn store_path(&self, name: &str) -> PathBuf {
        self.stores_dir().join(name)
    }

    /// Where sbx writes the mark it signs its own desktop notifications with, in the fill that
    /// suits a `dark` desktop or the one that suits a light one.
    ///
    /// A notification daemon runs in its own process and opens the icon file itself, so the mark
    /// has to exist on disk somewhere it can reach — a static binary carrying the image in its
    /// `.rodata` has nothing to hand it otherwise. Here rather than in an XDG icon theme because
    /// this is a directory sbx already owns: no install step to run, and owner-only, so what a
    /// daemon renders as "sbx" cannot be replaced by a project.
    ///
    /// Two files rather than one rewritten in place, so switching desktop theme changes only which
    /// path is sent — nothing is rewritten under a daemon that may be reading it.
    pub(crate) fn icon_path(&self, dark: bool) -> PathBuf {
        self.data_dir
            .join(if dark { "sbx-dark.png" } else { "sbx.png" })
    }
}

/// Why a volume pointer could not be followed, which decides what its refusal can claim.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VolumeMiss {
    /// The pointer could not be read, so whether the data is in a volume at all is unknown.
    Unreadable(String),
    /// The pointer names a volume, which is not mounted.
    Unmounted(NotUp),
}

/// The refusal a volume pointer that could not be followed is spoken as: the line naming the
/// failure, and the way out, for the data directory `default_dir`.
///
/// A pointer that cannot be read names no volume, so its refusal claims none and names the pointer
/// to repair, written out: `sbx storage unuse` removes it where it can, and cannot where the data
/// directory itself is not a directory. A volume that could not be mounted is named as one, and its
/// way out holds wherever the refusal is met: udisks mounts without a password in a local active
/// session, which is not always this one. No session mounts an image that is not there, so its own
/// refusal names none.
fn volume_refusal(miss: &VolumeMiss, default_dir: &Path) -> (String, String) {
    match miss {
        VolumeMiss::Unreadable(why) => (
            format!(
                "sbx: cannot read the volume pointer: {why} — whether sbx's data is in a volume \
                 is unknown"
            ),
            format!(
                "     repair {} so it can be read, or remove it to go back to the plain directory \
                 (`sbx storage unuse` removes it where it can); a volume it names keeps its data.",
                crate::diag::visible_path(&default_dir.join(crate::storage::POINTER))
            ),
        ),
        VolumeMiss::Unmounted(gone @ NotUp::Absent(image)) => (
            format!("sbx: sbx's data is in a volume whose image is not there: {gone}"),
            format!("     {}.", crate::storage::until_the_image_is_back(image)),
        ),
        VolumeMiss::Unmounted(NotUp::Failed(why)) => (
            format!("sbx: sbx's data is in a volume that could not be mounted: {why}"),
            "     run `sbx doctor` from your desktop session to mount it, or `sbx storage unuse` \
             to go back to the plain directory, leaving the volume's data in it."
                .to_string(),
        ),
    }
}

/// Follow a volume pointer in `default_dir`, mounting the volume if it is not already.
///
/// `None` when there is no pointer — the ordinary case, and the one that must stay free.
///
/// Resolved once per process for a given directory: a single launch asks for the layout dozens
/// of times, and a mount that failed is not attempted again within the command. Keyed by the
/// directory, so a process whose environment names another one resolves that one afresh rather
/// than being answered for the first.
fn follow_volume(default_dir: &Path) -> Option<Result<PathBuf, VolumeMiss>> {
    // A unit test that names no data directory of its own resolves the one of whoever runs the
    // suite, and following a pointer from there would mount their volume. Only a fixture's is.
    #[cfg(test)]
    if !crate::testutil::is_a_fixtures(default_dir) {
        return None;
    }
    type Resolved = Option<(PathBuf, Option<Result<PathBuf, VolumeMiss>>)>;
    static RESOLVED: std::sync::Mutex<Resolved> = std::sync::Mutex::new(None);
    let mut resolved = crate::sandbox::locks::locked(&RESOLVED);
    if let Some((dir, answer)) = resolved.as_ref()
        && dir == default_dir
    {
        return answer.clone();
    }
    let answer = match crate::storage::read_pointer(default_dir) {
        Ok(None) => None,
        Ok(Some(image)) => {
            let up = crate::storage::ensure_mounted(&image);
            Some(volume_followed(&image, up, crate::diag::warn))
        }
        // A pointer that cannot be read is not an absent one. Answering `None` here would send
        // the layout to the default directory and provision a fresh, empty store there while
        // the adopted volume still holds everything — so the failure travels as this
        // resolution's own, which every caller already renders.
        Err(e) => Some(Err(VolumeMiss::Unreadable(e.to_string()))),
    };
    *resolved = Some((default_dir.to_path_buf(), answer.clone()));
    answer
}

/// Where the volume of `image` is mounted once it is `up`. One that takes no write is followed all
/// the same, since a session is still stopped and a log still read from it, and `say` tells it: the
/// first write would fail with an error that names neither the volume nor the way back.
fn volume_followed(
    image: &Path,
    up: Result<Up, NotUp>,
    say: impl FnOnce(&str),
) -> Result<PathBuf, VolumeMiss> {
    let up = up.map_err(VolumeMiss::Unmounted)?;
    if up.read_only {
        say(&crate::storage::read_only_line(image));
    }
    Ok(up.at)
}

/// Follow a volume pointer **only as far as reading it**: the mount point when the volume is
/// already mounted, and nothing at all when it is not.
///
/// For a caller that must not act. [`follow_volume`] mounts, which is right for a command the user
/// typed and wrong for the completion oracle: that runs on a keystroke, so `sbx net pending <TAB>`
/// attached a loop device and mounted a filesystem — work measured in seconds, and on a udisks
/// setup a password prompt — because the shell asked what the candidates were. Reading the mount
/// table changes nothing, and a volume that is not mounted simply completes nothing, which is the
/// right answer for a keystroke that must not be the thing that mounts it.
fn mounted_volume(default_dir: &Path) -> Option<PathBuf> {
    // Unlike `follow_volume`, an unreadable pointer is simply nothing to complete: this answers a
    // keystroke and must not turn one into an error.
    let image = crate::storage::read_pointer(default_dir).ok().flatten()?;
    match crate::storage::state(&image) {
        Ok(crate::storage::State::Mounted { mount_point, .. }) => Some(mount_point),
        _ => None,
    }
}

/// True the first time it is called in a process, false ever after — the gate the data-directory
/// refusals speak through.
///
/// [`Layout::from_env`] is consulted by every layer that needs the store, dozens of times in a
/// single command, and each consultation re-derives the same refusal from the same environment.
/// Printed per consultation, one fact about the environment becomes a wall of identical lines —
/// nine of them for `sbx config show` — and a reader counts failures instead of reading one.
///
/// A gate around the *block* rather than a wrapper around each print, because the volume refusal
/// is two lines: a per-line gate would speak the first and swallow the second, leaving a
/// diagnostic that stops mid-sentence.
///
/// One gate for the whole family rather than one per message, because at most one refusal can be
/// true in a process. The environment decides, it is read afresh on every call, and the only code
/// that rewrites it mid-process (`cli::storage`, after adopting a volume) points it at a mount
/// point under `/run` — short by construction, and the very remedy the refusal names, so the
/// second reading cannot refuse. **Trigger:** a second path that changes `$SBX_DATA_DIR`,
/// `$XDG_DATA_HOME` or `$HOME` mid-process to something that can *also* be refused would go
/// unspoken here; key the gate by message text then.
fn refusal_unspoken() -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    static SPOKEN: AtomicBool = AtomicBool::new(false);
    !SPOKEN.swap(true, Ordering::Relaxed)
}

/// Whether [`Layout::from_env`] answering `None` means sbx **refused** a data directory rather
/// than simply finding none. Asked once it did: of an environment it has a layout for, the answer
/// says nothing.
///
/// `from_env` collapses three outcomes into one `None`: no `$HOME`/XDG base at all, a directory
/// sbx refused (an override that is relative or overlong, or a derived path too long for the
/// sockets bound under it), and a volume pointer whose volume would not mount. Only the first is
/// "this machine names nowhere to put a store"; the other two have already printed their own
/// diagnostic on stderr and mean sbx cannot operate.
///
/// The command that merely inventories on-disk locations (`sbx path`) renders the first as an
/// absent base and must still exit non-zero for the rest, so the distinction is drawn here — from
/// the same environment and the same guard `from_env` consulted — rather than approximated by the
/// caller.
pub(crate) fn data_dir_refused() -> bool {
    refusal_from(
        std::env::var_os("SBX_DATA_DIR").as_deref(),
        std::env::var_os("XDG_DATA_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

/// Whether `$HOME` is what [`data_dir_from`] declined: present, non-empty, relative, and actually
/// reached — an absolute `$XDG_DATA_HOME` answers first, so a relative `$HOME` behind one is never
/// consulted and is no refusal. Named once because two readers must agree: the diagnostic
/// [`Layout::from_env`] prints, and the classification [`data_dir_refused`] makes from it. An empty
/// value names no directory at all and stays an absence.
fn relative_home_refused(xdg: Option<&OsStr>, home: Option<&OsStr>) -> bool {
    if xdg.is_some_and(|x| Path::new(x).is_absolute()) {
        return false;
    }
    home.is_some_and(|h| !h.is_empty() && !Path::new(h).is_absolute())
}

/// Pure core of [`data_dir_refused`], mirroring [`data_dir_from`]'s split so the decision is
/// testable without touching the environment.
///
/// Three ways to be a refusal. A non-empty `$SBX_DATA_DIR` that fails [`check_data_dir_override`]
/// is one outright, and so is a relative `$HOME` the lookup reached: neither yields a directory.
/// Otherwise any environment that names one is a refusal too, an override included: once a base
/// resolves, every remaining way `from_env` declines — the unmountable volume, and the resolved
/// path that is overlong or a root — is a refusal it has already reported.
fn refusal_from(sbx: Option<&OsStr>, xdg: Option<&OsStr>, home: Option<&OsStr>) -> bool {
    if let Some(sbx) = sbx.filter(|s| !s.is_empty())
        && check_data_dir_override(sbx).is_err()
    {
        return true;
    }
    // A relative `$HOME` is declined rather than resolved, and it is the one decline that yields
    // no base at all — so it cannot be recognised by "a base resolved" below. Reporting it as an
    // absence would tell a script the environment named nothing, when it named something sbx
    // refused to trust.
    if relative_home_refused(xdg, home) {
        return true;
    }
    data_dir_from(sbx, xdg, home).is_some()
}

/// Whether `$SBX_DATA_DIR` is what selected the data directory. Surfaced by `doctor` so a
/// shell that carries the override is distinguishable from one that does not — otherwise a
/// store that looks unexpectedly empty has no visible explanation.
pub(crate) fn data_dir_overridden() -> bool {
    data_dir_override().is_some()
}

/// The data directory `$SBX_DATA_DIR` selects, when it is set and not refused.
pub(crate) fn data_dir_override() -> Option<PathBuf> {
    std::env::var_os("SBX_DATA_DIR")
        .filter(|v| !v.is_empty())
        .and_then(|v| check_data_dir_override(&v).ok())
}

/// The longest path a Unix-domain socket can carry, minus its terminator: `sun_path` is a
/// fixed 108-byte field and the kernel needs the trailing NUL.
pub(crate) const SUN_PATH_MAX: usize = 107;

/// The longest socket name any feature appends to the data directory. Every feature that binds
/// an `AF_UNIX` socket under the data directory contributes one; the widest is what the cap must
/// reserve for. Three are as wide as the sample below, with a 7-digit pid, a 5-digit port and a
/// 5-digit number of invocation:
///   `/egress/proxy-<pid>.t<n>.sock`    the proxy of one invocation of a task, numbered in the
///                                      process that launched it
///   `/broker/<pid>/<name>.sock`        a broker plugin's host socket, one per declared
///                                      `[broker.<name>]`, in a per-launch subdir — the only
///                                      family whose width depends on a user-chosen name, which is
///                                      why that name is capped ([`BROKER_NAME_MAX`])
///   `/forward/fwd-<pid>/p-<port>.sock` port forwarding — a per-launch subdir holding one socket
///                                      per forwarded port
/// A new feature whose host socket path is wider than this must widen the sample below, or a
/// data directory the cap accepts would still overrun `sun_path` at that feature's first launch.
/// Each one is listed where a test measures it (`sockets_under`, in the sandbox module).
const LONGEST_SOCKET_SUFFIX: usize = "/forward/fwd-1234567/p-65535.sock".len();

/// The most a broker name may measure, so `<data>/broker/<pid>/<name>.sock` stays inside
/// [`LONGEST_SOCKET_SUFFIX`] and the data-directory cap keeps the promise it makes.
///
/// Derived rather than written down: every other socket family is fixed-width, so this one is the
/// only place a user's choice can push a bind past `sun_path`. Without it,
/// [`check_data_dir_override`] tells the user a directory fits "because sbx binds sockets under
/// it", and a launch declaring a long-named broker then fails on `UnixListener::bind` with a
/// message about a socket rather than about the directory — the exact outcome that check exists to
/// prevent, on a directory it approved.
pub(crate) const BROKER_NAME_MAX: usize =
    LONGEST_SOCKET_SUFFIX - "/broker/".len() - 7 - "/".len() - ".sock".len();

/// The most a data directory may measure and still host those sockets.
const DATA_DIR_MAX: usize = SUN_PATH_MAX - LONGEST_SOCKET_SUFFIX;

/// Validate an explicit `$SBX_DATA_DIR`, returning the directory or why it was refused.
///
/// One function so the decision and the diagnostic can never disagree.
///
/// The length bound is not cosmetic. Egress filtering, the D-Bus filter, port forwarding and
/// exec enforcement each bind an `AF_UNIX` socket *under* the data directory, and a socket
/// path that overruns `sun_path` fails at launch — well after the choice was made, with a
/// message about a socket rather than about the directory. Refusing here turns a puzzling
/// runtime failure into an answerable one, at the moment the path is chosen.
fn check_data_dir_override(value: &OsStr) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!(
            "SBX_DATA_DIR must be an absolute path (got {})",
            crate::diag::visible_path(&path)
        ));
    }
    // sbx tightens its data directory to owner-only, so the filesystem root is no directory to
    // hand it. Read lexically, so `/.` and `/a/..` are the root too.
    let depth = path.components().fold(0usize, |depth, part| match part {
        std::path::Component::Normal(_) => depth + 1,
        std::path::Component::ParentDir => depth.saturating_sub(1),
        _ => depth,
    });
    if depth == 0 {
        return Err(format!(
            "SBX_DATA_DIR must name a directory below `/` (got {})",
            crate::diag::visible_path(&path)
        ));
    }
    let len = value.as_encoded_bytes().len();
    if len > DATA_DIR_MAX {
        return Err(format!(
            "SBX_DATA_DIR is {len} bytes; at most {DATA_DIR_MAX} fit, because sbx binds \
             sockets under it and a Unix socket path cannot exceed {SUN_PATH_MAX} bytes \
             (got {})",
            crate::diag::visible_path(&path)
        ));
    }
    Ok(path)
}

/// Refuse a *resolved* data directory that is the filesystem root, or whose path is too long to
/// host sbx's sockets.
///
/// [`check_data_dir_override`] guards only an explicit `$SBX_DATA_DIR`, as it is spelled; a
/// directory sbx *derives* — `$XDG_DATA_HOME/sbx` or `$HOME/.local/share/sbx` — is not handed in
/// and so escapes it, yet overruns `sun_path` just the same when `$HOME` is long, and so does what
/// a short symbolic link leads to. This runs on the **final** directory, after a volume pointer has
/// had its say and the links are followed, so an adopted volume — whose mount point under `/run` is
/// short — passes silently even when the plain derived path would not. That is deliberate: adopting
/// a volume is one of the two remedies, and it must not be refused as a side effect of the very
/// problem it solves.
fn check_resolved_data_dir(dir: &Path) -> Result<(), String> {
    if dir.parent().is_none() {
        return Err(
            "a symbolic link makes sbx's data directory the filesystem root, which sbx cannot \
             keep to its owner: name a directory below `/`"
                .to_string(),
        );
    }
    let len = dir.as_os_str().as_encoded_bytes().len();
    if len > DATA_DIR_MAX {
        return Err(format!(
            "sbx's data directory is {len} bytes ({}); at most {DATA_DIR_MAX} fit, because sbx \
             binds sockets under it and a Unix socket path cannot exceed {SUN_PATH_MAX} bytes. \
             Set SBX_DATA_DIR to a shorter path, or adopt a storage volume — its mount point is short.",
            crate::diag::visible_path(dir)
        ));
    }
    Ok(())
}

/// Pure core of [`Layout::from_env`]: an absolute `SBX_DATA_DIR` wins outright, else
/// prefer an absolute `XDG_DATA_HOME`, else fall back to `HOME/.local/share`.
///
/// The two overrides differ in kind, so they differ in treatment. `XDG_DATA_HOME` is a
/// *base* shared with every other application, so `sbx` is appended and a relative value
/// is ignored, as the base-directory specification requires. `SBX_DATA_DIR` names sbx's
/// own directory, so it is used verbatim — and a relative value yields `None` rather than
/// falling through, because quietly using a different directory than the one asked for
/// would strand the user's projects and apps somewhere they never look. An unset *or
/// empty* value is simply absent, so clearing the variable restores the default.
fn data_dir_from(
    sbx: Option<&OsStr>,
    xdg: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(sbx) = sbx.filter(|s| !s.is_empty()) {
        return check_data_dir_override(sbx).ok();
    }
    if let Some(xdg) = xdg {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p.join("sbx"));
        }
    }
    // `$HOME` is held to the same rule as the two variables checked above it, and for the same
    // reason: a relative value resolves the data directory against the process's working
    // directory, which for `sbx run` is the project — the untrusted side. The store, the engine
    // set, the plugin tree, the proxy CA and the control sockets all hang off this path, and a
    // store is trusted by *location*, so the location may not be chosen by the tree being
    // confined. Yielding `None` is the fail-closed answer the caller already handles.
    let home = PathBuf::from(home?);
    home.is_absolute().then(|| home.join(".local/share/sbx"))
}

/// Create the store's directory skeleton if absent and tighten its permissions
/// to owner-only. Idempotent, and fail-closed: a directory that already existed
/// with looser permissions is tightened, never left group/world-accessible.
///
/// A store that is a symbolic link is refused: nix uses none, and the message it has for it does
/// not say what to do. It is not followed either, since what it leads to would be outside the
/// directory sbx protects from a cage.
///
/// Never touches the host `/nix`. Called lazily, the first time a sandbox
/// consumes the store or sbx provisions into it.
pub(crate) fn ensure(layout: &Layout) -> io::Result<()> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let store = layout.store_dir();
    if store.is_symlink() {
        return Err(io::Error::other(format!(
            "`{}` is a symbolic link, and nix uses no store through one: put the store back there. \
             The data directory as a whole may be a link",
            crate::diag::visible_path(&store)
        )));
    }
    for dir in [layout.data_dir.clone(), layout.store_dir()] {
        // Create owner-only from the start, so a loose umask never leaves a
        // world-readable window between creation and tightening...
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            // ...and tighten a directory that already existed with looser bits.
            .and_then(|()| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)))
            .map_err(|e| crate::diag::with_path(&e, &dir))?;
    }
    Ok(())
}

/// The host-side path backing a logical store path. `nix build --print-out-paths`
/// reports the *logical* path (`/nix/store/<hash>-<name>`), which is what resolves
/// *inside* the sandbox (where the store is bound at `/nix`); on the host the same
/// content lives under the store root, so a bind *source* must use this physical
/// path. Inside-sandbox uses (`PATH`, the loader) keep the logical path.
///
/// **The result is always under the store root**, and this is the one place that says so. A plain
/// `join` does not constrain anything: a `logical` carrying `..` produced a path outside the store,
/// and the callers are where that would have mattered — of thirteen in production, five read the
/// path and **eight are bind sources**. Rather than thirteen checks that could each be forgotten,
/// the walk resolves the path itself: `.` is dropped, `..` steps back through what has been built,
/// and a `..` at the top is dropped rather than followed, because the store root *is* the root
/// here. So a benign `a/../b` still means `b`, and an escape means nothing at all.
pub(crate) fn physical_path(layout: &Layout, logical: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = layout.store_dir();
    // How many components deep below the root we are, which is what makes the clamp cheap: a `..`
    // with nothing above it has nowhere to go, and comparing paths would answer the same question
    // more slowly and with more ways to be wrong.
    let mut depth = 0usize;
    for part in logical.components() {
        match part {
            Component::Normal(p) => {
                out.push(p);
                depth += 1;
            }
            Component::ParentDir if depth > 0 => {
                out.pop();
                depth -= 1;
            }
            // A leading `/`, a `.`, a `..` at the top, a Windows prefix: nothing to add and nowhere
            // to go back to.
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::os::unix::fs::PermissionsExt;

    /// The completion oracle runs on a keystroke, so it resolves the layout without acting. The
    /// ordinary resolution follows a volume pointer by **mounting** the volume: through it,
    /// completing an argument would attach a loop device and mount a filesystem, which on a udisks
    /// setup is a password prompt for pressing TAB.
    ///
    /// A pointer at an image that is not mounted leaves the default directory in place and touches
    /// nothing.
    #[test]
    fn resolving_without_mounting_follows_a_pointer_no_further_than_reading_it() {
        use crate::testutil::{EnvVar, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let data = home.path().join("sbx");
        std::fs::create_dir_all(&data).unwrap();
        // A pointer at what nothing has attached, so following it would have to mount. It is a
        // directory and no image: a mount of it would take the lock beside it, and end on reading
        // what it is, short of any device.
        let image = home.path().join("volume.btrfs");
        std::fs::create_dir(&image).unwrap();
        std::fs::write(
            data.join(crate::storage::POINTER),
            format!("image = \"{}\"\n", image.display()),
        )
        .unwrap();

        let _over = EnvVar::unset("SBX_DATA_DIR");
        let _xdg = EnvVar::set("XDG_DATA_HOME", home.path());
        let before = crate::testutil::fingerprint(home.path());
        // A mount looks for its program, and that lookup asks for the layout again: a mount started
        // here would wait for itself, so the answer is given a time.
        let layout = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "the layout asked for without mounting",
            Layout::from_env_without_mounting,
        )
        .expect("the default directory resolves");
        assert_eq!(
            layout.data_dir(),
            data,
            "an unmounted volume leaves the default directory in place"
        );
        assert_eq!(
            crate::testutil::fingerprint(home.path()),
            before,
            "and nothing was created on the way: the pointer was read, not followed"
        );
    }

    /// The data directory is spelled past every symbolic link on the way to it, whichever variable
    /// names it and wherever the link is, and the spelling that was given is kept beside it. A part
    /// that does not exist yet stays as it is spelled.
    #[test]
    fn a_data_directory_a_link_leads_to_is_spelled_at_its_own_place() {
        use crate::testutil::{EnvVar, env_lock};
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let top = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(top.join("r/sbx")).unwrap();
        std::fs::create_dir(top.join("d")).unwrap();
        for (target, link) in [("r", "l"), ("../r/sbx", "d/sbx"), ("gone", "g")] {
            std::os::unix::fs::symlink(target, top.join(link)).unwrap();
        }

        let shapes = [
            ("XDG_DATA_HOME", "r", "r/sbx", "r/sbx"),
            ("XDG_DATA_HOME", "l", "l/sbx", "r/sbx"),
            ("XDG_DATA_HOME", "d", "d/sbx", "r/sbx"),
            ("XDG_DATA_HOME", "l/new", "l/new/sbx", "r/new/sbx"),
            ("XDG_DATA_HOME", "g", "g/sbx", "g/sbx"),
            ("SBX_DATA_DIR", "d/sbx", "d/sbx", "r/sbx"),
            ("SBX_DATA_DIR", "l/new", "l/new", "r/new"),
        ];
        for (variable, value, named, data_dir) in shapes {
            let _other = EnvVar::unset("SBX_DATA_DIR");
            let _set = EnvVar::set(variable, top.join(value));
            for layout in [Layout::from_env(), Layout::from_env_without_mounting()] {
                let layout = layout.expect("the directory resolves");
                assert_eq!(layout.data_dir(), top.join(data_dir), "{variable}={value}");
                assert_eq!(layout.named_dir(), top.join(named), "{variable}={value}");
            }
        }
    }

    /// What a link leads to is held to the bounds of a directory named outright: a short link to a
    /// directory too long for a socket is refused, a long name for a short one is not, and neither
    /// is the filesystem root taken through a link.
    #[test]
    fn the_checks_of_a_data_directory_read_where_its_links_lead() {
        let tmp = TmpDir::new();
        let top = tmp.path().canonicalize().unwrap();
        let long = top.join("n".repeat(DATA_DIR_MAX));
        std::fs::create_dir(&long).unwrap();
        for (target, link) in [(&*long, "l"), (Path::new("/"), "root")] {
            std::os::unix::fs::symlink(target, top.join(link)).unwrap();
        }
        let why = Layout::resolved(top.join("l")).unwrap_err();
        assert!(why.contains("at most"), "{why}");
        let why = Layout::resolved(top.join("root")).unwrap_err();
        assert!(why.contains("the filesystem root"), "{why}");

        std::os::unix::fs::symlink("/usr", long.join("short")).unwrap();
        let layout = Layout::resolved(long.join("short/sbx")).expect("the place is short");
        assert_eq!(layout.data_dir(), Path::new("/usr/sbx"));
    }

    #[test]
    fn layout_derives_store_paths_from_data_dir() {
        let layout = Layout::under(Path::new("/data/sbx"));
        assert_eq!(layout.data_dir.as_path(), Path::new("/data/sbx"));
        assert_eq!(layout.store_dir(), Path::new("/data/sbx/store"));
    }

    #[test]
    fn the_two_notification_marks_are_separate_files() {
        // A notification daemon opens these by path, in another process, so the names are part of
        // what sbx puts on a user's disk rather than an internal detail. Pinned literally: deriving
        // one from the other is how the two fills end up being the same file.
        let layout = Layout::under(Path::new("/data/sbx"));
        assert_eq!(layout.icon_path(false), Path::new("/data/sbx/sbx.png"));
        assert_eq!(layout.icon_path(true), Path::new("/data/sbx/sbx-dark.png"));
    }

    #[test]
    fn data_dir_prefers_absolute_xdg_else_falls_back_to_home() {
        assert_eq!(
            data_dir_from(None, Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/xdg/sbx"))
        );
        // a relative XDG_DATA_HOME is ignored; HOME is used instead
        assert_eq!(
            data_dir_from(
                None,
                Some(OsStr::new("rel/xdg")),
                Some(OsStr::new("/home/u"))
            ),
            Some(PathBuf::from("/home/u/.local/share/sbx"))
        );
        assert_eq!(
            data_dir_from(None, None, Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.local/share/sbx"))
        );
        assert_eq!(data_dir_from(None, None, None), None);
        // A relative `$HOME` is refused rather than resolved against the working directory, which
        // for `sbx run` is the project. Yielding a base here would put the store, the engines, the
        // proxy CA and the control sockets under the tree sbx is confining.
        assert_eq!(
            data_dir_from(None, None, Some(OsStr::new("relative/home"))),
            None,
            "a relative $HOME must not resolve the data directory against the cwd"
        );
        assert_eq!(
            data_dir_from(None, None, Some(OsStr::new(""))),
            None,
            "an empty $HOME names no directory at all"
        );
        // And it is refused even when a relative XDG_DATA_HOME sent the lookup here.
        assert_eq!(
            data_dir_from(
                None,
                Some(OsStr::new("rel/xdg")),
                Some(OsStr::new("rel/home"))
            ),
            None
        );
    }

    /// A refusal and an absent base both leave [`Layout::from_env`] holding `None`, and the
    /// commands that only inventory on-disk locations have to tell them apart: reporting a refused
    /// data directory as "there is no base here" and exiting 0 tells a script the opposite of what
    /// happened, after sbx has already printed its refusal on stderr.
    ///
    /// The corner the default base cannot answer alone is a refused `$SBX_DATA_DIR` on a machine
    /// that names no default at all: nothing resolves, yet a refusal was spoken.
    #[test]
    fn a_refused_data_directory_is_distinguishable_from_an_absent_base() {
        // No base named anywhere: nothing was refused, there is simply nowhere to put a store.
        assert!(!refusal_from(None, None, None));
        assert!(!refusal_from(Some(OsStr::new("")), None, None));

        // A base resolves, so every way `from_env` can still decline is a refusal it reported.
        assert!(refusal_from(None, Some(OsStr::new("/xdg")), None));
        assert!(refusal_from(None, None, Some(OsStr::new("/home/u"))));

        // An override sbx refuses, with no default base behind it to give the answer away.
        assert!(refusal_from(Some(OsStr::new("rel/data")), None, None));
        let overlong = "/".to_string() + &"x".repeat(DATA_DIR_MAX);
        assert!(refusal_from(Some(OsStr::new(&overlong)), None, None));

        // An override accepted as it is written and declined once its links are followed:
        // `from_env` has a layout for any other, and is not asked about.
        assert!(refusal_from(Some(OsStr::new("/vol/data")), None, None));
        // A relative `$HOME` is a refusal, not an absence: the environment named a directory and
        // sbx declined it. Reporting "(no base)" and exiting 0 would tell a script the opposite.
        assert!(refusal_from(None, None, Some(OsStr::new("rel/home"))));
        assert!(refusal_from(
            None,
            Some(OsStr::new("rel/xdg")),
            Some(OsStr::new("rel/home"))
        ));
        // ...unless an absolute XDG answered first, in which case `$HOME` was never consulted.
        assert!(refusal_from(
            None,
            Some(OsStr::new("/xdg")),
            Some(OsStr::new("rel/home"))
        ));
        // An empty or absent `$HOME` names no directory at all and stays an absence.
        assert!(!refusal_from(None, None, Some(OsStr::new(""))));
    }

    #[test]
    fn an_absolute_data_dir_override_wins_verbatim_and_a_relative_one_is_refused() {
        // It outranks both lower sources, and names the directory itself: no `sbx`
        // is appended, unlike the shared XDG base.
        let over = data_dir_from(
            Some(OsStr::new("/vol/data")),
            Some(OsStr::new("/xdg")),
            Some(OsStr::new("/home/u")),
        );
        assert_eq!(over, Some(PathBuf::from("/vol/data")));
        assert_ne!(over, Some(PathBuf::from("/vol/data/sbx")));

        // A relative override is refused outright — crucially it does NOT fall
        // through to a lower source, which would silently use another directory.
        assert_eq!(
            data_dir_from(
                Some(OsStr::new("rel/data")),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/u"))
            ),
            None
        );

        // Empty reads as absent, so clearing the variable restores the default.
        assert_eq!(
            data_dir_from(
                Some(OsStr::new("")),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/u"))
            ),
            Some(PathBuf::from("/xdg/sbx"))
        );
    }

    /// The constant is only worth what the real path builders measure against it. The existing
    /// cap tests restate `LONGEST_SOCKET_SUFFIX` and so would pass unchanged if a feature started
    /// binding a wider path — which is how the broker family, the one whose width a user chooses,
    /// went unaccounted for: a data directory `check_data_dir_override` approved would then fail at
    /// `bind` with `sun_path`, saying "socket" for a mistake about a directory.
    #[test]
    fn every_socket_family_fits_the_budget_the_data_dir_cap_reserves() {
        // A data directory exactly at the cap, and the widest pid the kernel hands out.
        let data = PathBuf::from(format!("/{}", "d".repeat(DATA_DIR_MAX - 1)));
        assert_eq!(data.as_os_str().len(), DATA_DIR_MAX);
        let pid = 4_194_304u32; // kernel.pid_max's documented ceiling: 7 digits
        assert_eq!(pid.to_string().len(), 7);

        // Each built by the function that names it where it is bound, with the longest name of a
        // broker the config layer admits.
        let over = |name: &str| {
            let sockets = crate::sandbox::sockets_under(&data, pid, name);
            let over = |socket: &PathBuf| socket.as_os_str().len() > SUN_PATH_MAX;
            sockets.into_iter().filter(over).collect::<Vec<_>>()
        };
        let name = "b".repeat(BROKER_NAME_MAX);
        assert_eq!(over(&name), [""; 0].map(PathBuf::from));

        // One character more does not fit, so the cap is the real boundary rather than slack.
        let longer = format!("{name}b");
        let named = format!("broker/{pid}/{longer}.sock");
        assert_eq!(over(&longer), [data.join(named)]);
    }

    #[test]
    fn the_filesystem_root_is_no_data_dir_override() {
        // sbx tightens its data directory to owner-only, which on `/` would close the machine.
        for root in ["/", "/.", "/a/..", "//"] {
            let why = check_data_dir_override(OsStr::new(root)).unwrap_err();
            assert!(why.contains("below `/`"), "`{root}`: {why}");
            assert!(refusal_from(Some(OsStr::new(root)), None, None), "`{root}`");
        }
        assert!(check_data_dir_override(OsStr::new("/a")).is_ok());
    }

    #[test]
    fn a_volume_pointer_is_resolved_for_the_directory_asked_about() {
        // The answer is kept per directory: one resolved first must not answer for another.
        let dir = TmpDir::new();
        let (plain, pointed) = (dir.join("plain"), dir.join("pointed"));
        std::fs::create_dir_all(&plain).expect("plain dir");
        // A pointer that cannot be read: a directory where the file belongs.
        std::fs::create_dir_all(pointed.join(crate::storage::POINTER)).expect("pointer dir");
        assert_eq!(follow_volume(&plain), None);
        assert!(
            matches!(follow_volume(&pointed), Some(Err(_))),
            "the second directory's own pointer is read"
        );
        assert_eq!(follow_volume(&plain), None);
    }

    /// The body of [`a_test_follows_no_pointer_outside_the_fixtures`], in a process of its own whose
    /// fixtures are rooted beside the directory it asks about; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone by the test that reads how it ended"]
    fn a_pointer_is_met_outside_the_fixtures() {
        crate::testutil::when_run_alone(|outside| {
            let (outside, within) = (Path::new(outside), TmpDir::new());
            for dir in [outside, within.path()] {
                // A pointer that cannot be read: a directory where the file belongs.
                std::fs::create_dir_all(dir.join(crate::storage::POINTER))?;
            }
            assert_eq!(follow_volume(outside), None);
            assert!(matches!(follow_volume(within.path()), Some(Err(_))));
            Ok(())
        });
    }

    /// The suite never mounts the volume of whoever runs it: a test that isolates no data directory
    /// resolves theirs, whose pointer is left alone.
    #[test]
    fn a_test_follows_no_pointer_outside_the_fixtures() {
        let entry = concat!(module_path!(), "::a_pointer_is_met_outside_the_fixtures");
        let dir = TmpDir::new();
        let ran = crate::testutil::run_within(
            crate::testutil::alone(entry, dir.join("outside"))
                .env("SBX_TEST_TMPDIR", dir.join("fixtures"))
                .stdin(std::process::Stdio::null()),
            entry,
        );
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    /// The refusal of a volume pointer that could not be followed claims only what is known. A
    /// pointer that cannot be read names no volume, so its refusal claims none and names the
    /// pointer to repair, written out; a volume that could not be mounted is named as one, with the
    /// session that can mount it.
    #[test]
    fn a_volume_refusal_claims_a_volume_only_when_the_pointer_named_one() {
        let dir = Path::new("/d/a\nsbx: note: forged/sbx");
        let unread = VolumeMiss::Unreadable("Not a directory (os error 20)".to_string());
        let (failure, way_out) = volume_refusal(&unread, dir);
        assert!(
            failure.contains("cannot read the volume pointer: Not a directory")
                && !failure.contains("is in a volume that could not be mounted"),
            "{failure}"
        );
        assert!(
            way_out.contains("/d/a\\x0asbx: note: forged/sbx/storage.toml")
                && !way_out.contains("mount it"),
            "{way_out}"
        );
        let unmounted = VolumeMiss::Unmounted(NotUp::Failed("udisks refused".to_string()));
        let (failure, way_out) = volume_refusal(&unmounted, dir);
        assert!(
            failure.contains("is in a volume that could not be mounted: udisks refused"),
            "{failure}"
        );
        assert!(way_out.contains("`sbx doctor`"), "{way_out}");

        let image = PathBuf::from("/disk\nsbx: note: forged/sbx.btrfs");
        let absent = VolumeMiss::Unmounted(NotUp::Absent(image));
        let (failure, way_out) = volume_refusal(&absent, dir);
        assert!(
            failure.contains("whose image is not there: /disk\\x0asbx: note: forged/sbx.btrfs"),
            "{failure}"
        );
        assert!(
            way_out.contains("`sbx storage unuse`") && !way_out.contains("doctor"),
            "{way_out}"
        );
    }

    /// A volume that takes no write is followed, and said to be one; any other is followed in
    /// silence.
    #[test]
    fn a_volume_that_takes_no_write_is_followed_and_told() {
        let image = Path::new("/images/vol.btrfs");
        for read_only in [true, false] {
            let up = Up {
                at: PathBuf::from("/mnt/vol"),
                read_only,
            };
            let mut said = Vec::new();
            let at = volume_followed(image, Ok(up), |line| said.push(line.to_string()));
            assert_eq!(at, Ok(PathBuf::from("/mnt/vol")));
            assert_eq!(said.len(), usize::from(read_only), "{said:?}");
            assert!(
                said.iter().all(|line| line.contains("/images/vol.btrfs")),
                "{said:?}"
            );
        }
    }

    #[test]
    fn a_data_dir_override_too_long_to_host_a_unix_socket_is_refused() {
        // The bound is what is left of `sun_path` once the widest socket name sbx
        // appends is accounted for, so a directory at the limit still works...
        let at_limit = format!("/{}", "d".repeat(DATA_DIR_MAX - 1));
        assert_eq!(at_limit.len(), DATA_DIR_MAX);
        assert!(check_data_dir_override(OsStr::new(&at_limit)).is_ok());

        // ...and one byte more does not. Teeth: the longest socket path that
        // directory would have to carry must actually overrun the kernel's field.
        let over = format!("/{}", "d".repeat(DATA_DIR_MAX));
        assert_eq!(over.len(), DATA_DIR_MAX + 1);
        assert!(over.len() + LONGEST_SOCKET_SUFFIX > SUN_PATH_MAX);
        let why = check_data_dir_override(OsStr::new(&over)).unwrap_err();
        assert!(why.contains("at most"), "{why}");

        // And it is refused, not silently swapped for a lower source.
        assert_eq!(
            data_dir_from(
                Some(OsStr::new(&over)),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/u"))
            ),
            None
        );
    }

    #[test]
    fn a_derived_data_dir_too_long_for_a_socket_is_caught_but_still_adoptable() {
        // A directory at the limit passes; one byte more overruns the widest socket path.
        let at_limit = PathBuf::from(format!("/{}", "d".repeat(DATA_DIR_MAX - 1)));
        assert_eq!(at_limit.as_os_str().len(), DATA_DIR_MAX);
        assert!(check_resolved_data_dir(&at_limit).is_ok());

        let over = PathBuf::from(format!("/{}", "d".repeat(DATA_DIR_MAX)));
        assert_eq!(over.as_os_str().len(), DATA_DIR_MAX + 1);
        assert!(over.as_os_str().len() + LONGEST_SOCKET_SUFFIX > SUN_PATH_MAX);
        let why = check_resolved_data_dir(&over).unwrap_err();
        assert!(why.contains("at most"), "{why}");
        assert!(why.contains("SBX_DATA_DIR"), "names the remedy: {why}");

        // The derivation itself does NOT drop a long `$HOME` — `data_dir_from` still returns it,
        // so `sbx storage` (which anchors to that path, not the guarded resolution) can create
        // the image and adopt a volume whose short mount point then passes the guard.
        let long_home = "/".to_string() + &"h".repeat(DATA_DIR_MAX);
        let derived = data_dir_from(None, None, Some(OsStr::new(&long_home)))
            .expect("a long derived home still resolves to a path storage can adopt from");
        assert!(check_resolved_data_dir(&derived).is_err());
    }

    #[test]
    fn ensure_creates_dirs_owner_only_and_is_idempotent() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));

        ensure(&layout).unwrap();
        for dir in [layout.data_dir.clone(), layout.store_dir()] {
            assert!(dir.is_dir(), "{} should exist", dir.display());
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} should be owner-only", dir.display());
        }
        // idempotent: a second call succeeds and leaves perms owner-only
        ensure(&layout).unwrap();
        let mode = std::fs::metadata(layout.store_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    /// A data directory and a store that are already there, and open to others, are closed to them.
    #[test]
    fn ensure_tightens_a_preexisting_loose_store_root() {
        let base = TmpDir::new();
        let data = base.join("sbx");
        let dirs = [data.clone(), data.join("store")];
        for dir in &dirs {
            std::fs::create_dir(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        ensure(&Layout::under(&data)).unwrap();
        for dir in &dirs {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
    }

    /// A store that is a link is refused by name, and what it leads to is left as it was. A
    /// directory that cannot be made is named too.
    #[test]
    fn ensure_refuses_a_store_that_is_a_link() {
        let base = TmpDir::new();
        let (data, elsewhere) = (base.join("sbx"), base.join("elsewhere"));
        for dir in [&data, &elsewhere] {
            std::fs::create_dir(dir).unwrap();
        }
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
        let store = data.join("store");
        std::os::unix::fs::symlink(&elsewhere, &store).unwrap();
        let why = ensure(&Layout::under(&data)).unwrap_err().to_string();
        assert!(
            why.starts_with(&format!("`{}` is a symbolic link", store.display())),
            "{why}"
        );
        let mode = std::fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the link was followed");

        let gone = base.join("gone");
        std::os::unix::fs::symlink("absent", &gone).unwrap();
        let why = ensure(&Layout::under(&gone)).unwrap_err().to_string();
        assert!(why.starts_with(&format!("{}: ", gone.display())), "{why}");
    }

    #[test]
    fn physical_path_maps_a_logical_store_path_under_the_store_root() {
        let layout = Layout::under(Path::new("/data/sbx"));
        assert_eq!(
            physical_path(&layout, Path::new("/nix/store/abc-hello")),
            PathBuf::from("/data/sbx/store/nix/store/abc-hello")
        );
        assert_eq!(
            physical_path(&layout, Path::new("/nix")),
            PathBuf::from("/data/sbx/store/nix")
        );
    }

    /// Whatever the logical path says, the physical one is under the store root.
    ///
    /// Eight of this function's callers are bind sources, so a result outside the store is a mount
    /// of something the store never held. A `..` that stays inside keeps its meaning; one that
    /// would step above the root is dropped, because the store root is the root on this side.
    #[test]
    fn physical_path_cannot_be_walked_out_of_the_store() {
        let layout = Layout::under(Path::new("/data/sbx"));
        let root = layout.store_dir();
        for (logical, want) in [
            // An escape, in the two shapes a store path could carry one.
            ("/../../etc/passwd", "/data/sbx/store/etc/passwd"),
            (
                "/nix/store/../../../etc/passwd",
                "/data/sbx/store/etc/passwd",
            ),
            // A `..` that stays inside still means what it says.
            ("/nix/store/x/../y", "/data/sbx/store/nix/store/y"),
            // The no-op components.
            ("/nix/./store/abc", "/data/sbx/store/nix/store/abc"),
            ("..", "/data/sbx/store"),
            ("/", "/data/sbx/store"),
        ] {
            let got = physical_path(&layout, Path::new(logical));
            assert_eq!(got, PathBuf::from(want), "{logical}");
            assert!(got.starts_with(&root), "{logical} left the store: {got:?}");
        }
    }

    /// The data directory a refusal names is `$SBX_DATA_DIR`'s, `$XDG_DATA_HOME`'s or `$HOME`'s to
    /// spell, and a launch prints the refusal as an error: a line break in it is written out rather
    /// than starting a line that reads as sbx's.
    #[test]
    fn the_data_directory_a_refusal_names_is_written_out() {
        let forged = "sbx: note: forged";
        let long = format!("/{}\n{forged}", "a".repeat(DATA_DIR_MAX));
        let said = [
            (
                "must be an absolute path",
                check_data_dir_override(OsStr::new(&format!("rel\n{forged}")))
                    .expect_err("relative"),
            ),
            (
                "must name a directory below",
                check_data_dir_override(OsStr::new(&format!("/x\n{forged}/..")))
                    .expect_err("the root"),
            ),
            (
                "SBX_DATA_DIR is",
                check_data_dir_override(OsStr::new(&long)).expect_err("too long"),
            ),
            (
                "sbx's data directory is",
                check_resolved_data_dir(Path::new(&long)).expect_err("too long"),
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
}

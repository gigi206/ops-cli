//! `sbx path` — the on-disk locations sbx uses, grouped by XDG base (data,
//! config, state). A read-only, no-trust-gate, network-free overview: it lists
//! every directory sbx owns plus the two config anchor files, marks which exist,
//! and enumerates the per-project / per-app / per-profile entries actually on
//! disk so the layout reads at a glance. The counterpart of `sbx config path`
//! (which covers the config *files* in resolution order) for the rest of the
//! filesystem — a single place to answer "where on disk does sbx put things?".
//!
//! The model is one [`PathView`] built by [`view`]: a small set of bases, each
//! with a root and a fixed list of known entries, optionally carrying the
//! children found on disk. Pure derivation of the roots (no I/O) lives in the
//! callers already cited below; [`view`] does the probing (existence + a single
//! `read_dir` per enumerated entry) and is the only place I/O happens, so the
//! text and JSON renders share one source of truth and cannot disagree.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::sandbox::gc::TreeState;
use crate::{config, sandbox, session, store::Layout, trust};

/// What to list under an entry when it exists. `None` lists nothing; `Dirs` lists
/// the child directories (a global app home); `Profiles` lists the `*.toml` profile
/// files (an imported app profile); `Projects` lists each project's runtime tree
/// classified by liveness and dated, so `sbx path` answers "is this project still
/// used, and when was it last touched?" alongside the layout.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Enumerate {
    None,
    Dirs,
    Profiles,
    Projects,
}

/// One known location under a base, as a static spec — label, relative path,
/// one-line description, and whether to enumerate its on-disk children. The label
/// carries a trailing `/` when the entry is a directory (and `sbx.toml` when it is
/// the config anchor file), so the kind reads from the label with no separate field.
struct Entry {
    label: &'static str,
    rel: &'static str,
    desc: &'static str,
    enumerate: Enumerate,
}

const DATA_ENTRIES: &[Entry] = &[
    Entry {
        label: "store/",
        rel: "store",
        desc: "shared daemonless nix store (the `nix --store` target)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "engine/",
        rel: "engine",
        desc: "embedded engines and the exec shim sbx materializes",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "plugins/",
        rel: "plugins",
        desc: "installed resolver plugins (one directory each)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "stores/",
        rel: "stores",
        desc: "cached remote plugin stores (catalogue + checkout)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "plugin-state/",
        rel: "plugin-state",
        desc: "private writable state of plugins declaring `state = true` (one per plugin)",
        enumerate: Enumerate::Dirs,
    },
    Entry {
        label: "distro/",
        rel: "distro",
        desc: "unpacked distribution root filesystems (one per image digest)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "apt-keys/",
        rel: "apt-keys",
        desc: "pinned apt repository signing keys (one per repository)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "sessions/",
        rel: "sessions",
        desc: "session registry read by `sbx session ls`",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "egress/",
        rel: "egress",
        desc: "per-launch egress proxy sockets + CAs",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "mise/",
        rel: "mise",
        desc: "mise engine private home (host-side)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "gcroots/",
        rel: "gcroots",
        desc: "nix gcroots (base, mise, gui, audio, gpu, storage, plugins, projects)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "mise-plugin/",
        rel: "mise-plugin",
        desc: "the `nix:` mise backend plugin, staged content-keyed",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "fontconfig/",
        rel: "fontconfig",
        desc: "generated fontconfig for the Wayland hole",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "audio/",
        rel: "audio",
        desc: "generated ALSA config for the audio hole",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "portal/",
        rel: "portal",
        desc: "per-launch in-cage desktop portal state",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "forward/",
        rel: "forward",
        desc: "per-launch inbound port-forward sockets",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "proc/",
        rel: "proc",
        desc: "per-launch exec-enforcement sockets",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "fs/",
        rel: "fs",
        desc: "per-launch filesystem-observation sockets",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "tasks/",
        rel: "tasks",
        desc: "per-launch declared-operation sockets (one directory per session)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "etc/",
        rel: "etc",
        desc: "per-launch synthetic `/etc` files and URL router (one directory per cage)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "broker/",
        rel: "broker",
        desc: "per-launch broker-plugin sockets and their record",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "signer/",
        rel: "signer",
        desc: "per-launch signer-plugin record sockets",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "ssh-agent/",
        rel: "ssh-agent",
        desc: "per-launch ssh-agent fence sockets and their record",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "web/",
        rel: "web",
        desc: "sockets the web consoles that run are asked to open a page through",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "mise-stage/",
        rel: "mise-stage",
        desc: "staging area for a mise engine being provisioned",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "storage-tools/",
        rel: "storage-tools",
        desc: "btrfs-progs provisioned to format a volume, removed once it is formatted",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "flake-inline/",
        rel: "flake-inline",
        desc: "staged inline `[flakes.*]` sources, one content-keyed directory each",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "logs/",
        rel: "logs",
        desc: "detached sessions' output, read by `sbx session logs` (newest 100 kept)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "projects/",
        rel: "projects",
        desc: "per-project runtime trees (store, home, locks)",
        enumerate: Enumerate::Projects,
    },
    Entry {
        label: "apps/",
        rel: "apps",
        desc: "global app homes (one per app, shared across projects)",
        enumerate: Enumerate::Dirs,
    },
];

/// The directory name of every entry of the data directory, for the guard that has each one sorted
/// into what a volume would strand and what it would not.
#[cfg(test)]
pub(crate) fn data_entry_names() -> impl Iterator<Item = &'static str> {
    DATA_ENTRIES.iter().map(|e| e.rel)
}

/// What a data-directory subtree is for, keyed by its directory name, for a caller that enumerates
/// the directory itself (`sbx store`) and wants to label what it found. `None` for an entry sbx does
/// not document — enumeration stays the source of truth, so an unlisted entry is still reported,
/// just without a description.
pub(crate) fn data_entry_purpose(name: &str) -> Option<&'static str> {
    DATA_ENTRIES.iter().find(|e| e.rel == name).map(|e| e.desc)
}

const CONFIG_ENTRIES: &[Entry] = &[
    Entry {
        label: "sbx.toml",
        rel: "sbx.toml",
        desc: "global config (trusted by location)",
        enumerate: Enumerate::None,
    },
    Entry {
        label: "apps/",
        rel: "apps",
        desc: "imported app profiles (one file per app)",
        enumerate: Enumerate::Profiles,
    },
    Entry {
        label: "bundles/",
        rel: "bundles",
        desc: "bundles an app names in `use` (one file per bundle)",
        enumerate: Enumerate::Profiles,
    },
    Entry {
        label: "net-groups/",
        rel: "net-groups",
        desc: "host groups a rule names as `@<name>` (one file per group)",
        enumerate: Enumerate::Profiles,
    },
];

const STATE_ENTRIES: &[Entry] = &[Entry {
    label: "trusted/",
    rel: "trusted",
    desc: "trust markers (one per trusted config file, with the contents it approved)",
    enumerate: Enumerate::None,
}];

/// The complete on-disk layout view: one [`BaseView`] per XDG base sbx uses.
#[derive(Serialize)]
pub(crate) struct PathView {
    bases: Vec<BaseView>,
}

#[derive(Serialize)]
struct BaseView {
    /// `"data"` / `"config"` / `"state"` — the XDG base's short name.
    label: &'static str,
    /// The env-var contract for the base, e.g. `"$XDG_DATA_HOME/sbx (else ~/.local/share/sbx)"`.
    env_hint: &'static str,
    /// The resolved base directory (`<xdg>/sbx`). `None` when no `$HOME`/XDG base resolves — and
    /// also when one resolved but sbx refused the directory it named (a volume that could not be
    /// mounted, or a path too long for the sockets bound under it). Those refusals print their own
    /// diagnostic and make `sbx path` exit non-zero, so this field alone does not distinguish
    /// them.
    root: Option<PathBuf>,
    /// Whether the base directory itself exists on disk: `false` when it does not, or when there is
    /// no root to look at, and `None` only when the lookup itself failed (a directory above it this
    /// user may not search). A failed lookup is not an answer, so `select(.exists == false)` never
    /// returns a directory that may well be there.
    exists: Option<bool>,
    /// Why something here could not be read, when it could not. See [`EntryView::unreadable`].
    #[serde(skip_serializing_if = "Option::is_none")]
    unreadable: Option<String>,
    /// The known entries under this base, in canonical order.
    entries: Vec<EntryView>,
}

#[derive(Serialize)]
struct EntryView {
    label: &'static str,
    /// The entry's location under its base. `None` when the base has no root: there is nothing to
    /// name, and `null` says so where an empty string would read as a path — `cd ""` stays in the
    /// working directory under zsh and dash.
    path: Option<PathBuf>,
    desc: &'static str,
    /// Whether the entry exists, by the rule [`BaseView::exists`] states.
    exists: Option<bool>,
    /// Why something here could not be read, when it could not: whether the entry exists at all,
    /// or part of what it holds (a listing that could not be opened or stopped short, a child whose
    /// kind could not be told). The children listed are then only those that were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    unreadable: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    children: Vec<ChildView>,
}

#[derive(Serialize)]
struct ChildView {
    /// The on-disk entry name — a project id, an app name, or a profile name
    /// (the `.toml` suffix stripped).
    name: String,
    path: PathBuf,
    /// Only set for per-project trees: `live`/`idle`/`dead`/`markerless`/`unknown`/`unreadable`, the
    /// state's label. `None` for app homes and profiles, which have no liveness state.
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<TreeState>,
    /// Only set for per-project trees: the last-used date as `YYYY-MM-DD` (the marker's mtime, or
    /// the tree dir's mtime when there is no marker). `None` for app homes and profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used: Option<String>,
    /// Only set for per-project trees: the canonical project path the marker records (the answer
    /// to "which project does this id belong to?"). `None` for markerless trees (unknown) and
    /// for app homes / profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    project_path: Option<PathBuf>,
    /// Only set for the one project tree matching the current working directory — a `*` marker in
    /// the text render, a boolean in JSON. False for every other child (skipped in JSON).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    current: bool,
}

/// Build the full layout view, probing existence and enumerating on-disk children.
///
/// `layout` is `None` whenever [`Layout::from_env`] declined — no `$HOME`/XDG base, or a base that
/// resolved and was then refused (a volume that would not mount, an overlong path). The data base
/// then reports no root and its entries are all absent, which reads as "nowhere to look"; a refusal
/// has already printed why on stderr and makes `sbx path` exit non-zero, so the render is not the
/// only thing the caller sees.
pub(crate) fn view(layout: Option<&Layout>) -> PathView {
    // The three `<xdg>/sbx` roots sbx owns. The data root comes from the store
    // layout; the config root is the parent of the profiles directory (sibling of
    // `sbx.toml`); the state root is the parent of the trust marker directory.
    // Each is `None` only when its XDG base + `$HOME` yield no absolute path.
    let data_root = layout.map(|l| l.data_dir().to_path_buf());
    let config_root = config::profiles_dir().and_then(|d| d.parent().map(Path::to_path_buf));
    let state_root = trust::default_store_dir().and_then(|d| d.parent().map(Path::to_path_buf));
    view_with_roots(data_root, config_root, state_root)
}

/// Build the view from explicit roots — the test seam that lets a unit test point
/// the three bases at throwaway directories without mutating process-global env
/// vars (which would race parallel tests). The production [`view`] resolves the
/// same three roots from the environment; this is the pure core shared with it.
fn view_with_roots(
    data_root: Option<PathBuf>,
    config_root: Option<PathBuf>,
    state_root: Option<PathBuf>,
) -> PathView {
    // The live project ids — the set a running session holds — for the data base's per-project
    // liveness annotation. Computed once from the session registry at the data root, asked without
    // reclaiming anything; empty when there is no data root or no sessions. Only the data base's
    // `projects/` entry consumes it; config and state ignore it.
    let live_ids: Option<BTreeSet<String>> = data_root.as_ref().and_then(|d| live_project_ids(d));
    // The project id of the current working directory, so the matching tree (if any) is marked
    // `current` in the render — the answer to "which of these am I in right now?". `None` when the
    // cwd cannot be canonicalized (it was deleted mid-run, or no cwd at all) — then no tree is
    // marked. Hashed the way [`sandbox::project_id`] hashes a launch's cwd.
    let current_id = crate::current_project_id();
    let bases = [
        (
            "data",
            "$SBX_DATA_DIR, else $XDG_DATA_HOME/sbx (else ~/.local/share/sbx)",
            DATA_ENTRIES,
            data_root,
        ),
        (
            "config",
            "$XDG_CONFIG_HOME/sbx (else ~/.config/sbx)",
            CONFIG_ENTRIES,
            config_root,
        ),
        (
            "state",
            "$XDG_STATE_HOME/sbx (else ~/.local/state/sbx)",
            STATE_ENTRIES,
            state_root,
        ),
    ];

    PathView {
        bases: bases
            .into_iter()
            .map(|(label, env_hint, entries, root)| {
                probe_base(
                    label,
                    env_hint,
                    entries,
                    root,
                    live_ids.as_ref(),
                    current_id.as_deref(),
                )
            })
            .collect(),
    }
}

/// The set of project ids a running session holds, for the per-project `live` annotation. Asks
/// the session registry without touching it ([`session::Registry::live`]): reclaiming a dead
/// session's record belongs to the verbs that mean it (`sbx session ls`, `stop`, `gc`), and the
/// count `sbx gc` reports is only true of gc when no reader has done its work first. Each live
/// session's recorded canonical path is hashed the way [`sandbox::project_id`] hashes a launch's
/// cwd, so the id matches the runtime tree's directory name.
///
/// `None` when the registry could not be read at all, which is not the same answer as an empty set:
/// a tree whose liveness nothing established is reported `unknown`, never `idle`.
fn live_project_ids(data_dir: &Path) -> Option<BTreeSet<String>> {
    session::Registry::at(data_dir).live_project_ids().ok()
}

/// Probe one base: its root's existence, then each entry's existence and (for
/// enumerated entries) the children found on disk. Best-effort throughout, since `sbx path` is
/// read-only and advisory: a lookup or a `read_dir` that fails (a race, a permission wall) costs
/// that entry its answer or its children, never the whole overview, and the entry says what could
/// not be read rather than passing for absent or empty.
///
/// `live_ids` is the live-session project-id set, consulted only by the `projects/`
/// enumeration. `current_id` is the cwd's project id, so the matching tree is marked
/// `current`. Both are ignored by bases that carry no project trees.
fn probe_base(
    label: &'static str,
    env_hint: &'static str,
    entries: &'static [Entry],
    root: Option<PathBuf>,
    live_ids: Option<&BTreeSet<String>>,
    current_id: Option<&str>,
) -> BaseView {
    // Without a root there is nothing to look up, and nothing exists there.
    let (exists, unreadable) = root.as_deref().map_or((Some(false), None), existence);

    let mut views = Vec::with_capacity(entries.len());
    for e in entries {
        let path = root.as_ref().map(|r| r.join(e.rel));
        let (entry_exists, mut unreadable) = path.as_deref().map_or((Some(false), None), existence);
        let children = match &path {
            Some(p) if e.enumerate != Enumerate::None && entry_exists == Some(true) => {
                let (children, missed) = enumerate(p, e.enumerate, live_ids, current_id);
                unreadable = missed;
                children
            }
            _ => Vec::new(),
        };
        views.push(EntryView {
            label: e.label,
            path,
            desc: e.desc,
            exists: entry_exists,
            unreadable,
            children,
        });
    }

    BaseView {
        label,
        env_hint,
        root,
        exists,
        unreadable,
        entries: views,
    }
}

/// Whether `path` exists, or why that could not be told. A lookup that could not be made is not an
/// answer: read as `false`, it printed `(absent)` beside a directory a permission wall above it only
/// hid. One that found the path leads nowhere is ([`leads_nowhere`]), and answers `false`.
fn existence(path: &Path) -> (Option<bool>, Option<String>) {
    match path.try_exists() {
        Ok(found) => (Some(found), None),
        Err(e) if leads_nowhere(&e) => (Some(false), None),
        Err(e) => (None, Some(format!("cannot tell whether it exists: {e}"))),
    }
}

/// Whether a failed lookup is an answer after all: the path leads nowhere (nothing at its end, a
/// file where a directory should be, a loop of links), so nothing is there to find. Any other
/// failure (a permission wall, an I/O error) means the lookup could not be made at all.
fn leads_nowhere(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    ) || e.raw_os_error() == Some(libc::ELOOP)
}

/// The items of a listing that could be read, and the error that ended it early if one did. On
/// Linux an error from `readdir` ends the stream, so what was read before it is all there is, and
/// the error is the one sign that the listing is not whole.
fn readable<T, E: std::fmt::Display>(
    items: impl Iterator<Item = Result<T, E>>,
) -> (Vec<T>, Option<String>) {
    let mut read = Vec::new();
    let mut cut = None;
    for item in items {
        match item {
            Ok(item) => read.push(item),
            Err(e) => {
                cut.get_or_insert_with(|| e.to_string());
            }
        }
    }
    (read, cut)
}

/// List the on-disk children of `dir` that match `what`: subdirectories (`Dirs`),
/// `*.toml` profile files (`Profiles`, with the suffix stripped to show the app name), or
/// per-project runtime trees (`Projects`, each classified by liveness, dated, and carrying its
/// recorded project path). Sorted by name for a stable, readable listing. `live_ids` and
/// `current_id` are consulted only by `Projects`.
///
/// Also answers what could not be read, if anything: a directory that cannot be opened, a listing
/// that stopped short, or a child whose kind cannot be told (a directory that may be read but not
/// searched answers its names and refuses every lookup under them). A link that leads nowhere (its
/// target gone, a file on its way, a loop) is not one of these: it is no directory and no file, so
/// it is skipped as it always was.
fn enumerate(
    dir: &Path,
    what: Enumerate,
    live_ids: Option<&BTreeSet<String>>,
    current_id: Option<&str>,
) -> (Vec<ChildView>, Option<String>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => return (Vec::new(), Some(format!("cannot be listed: {e}"))),
    };
    let (entries, cut) = readable(rd);
    let mut missed = cut.map(|e| format!("its listing stopped short: {e}"));
    let mut out: Vec<ChildView> = entries
        .into_iter()
        .filter_map(|ent| {
            let raw = ent.file_name();
            let name = raw.to_string_lossy().into_owned();
            let path = ent.path();
            // Followed, as `is_dir` follows: a profile placed as a link by a dotfile manager is
            // still a profile.
            let kind = match std::fs::metadata(&path) {
                Ok(meta) => meta,
                Err(e) if leads_nowhere(&e) => return None,
                Err(e) => {
                    missed.get_or_insert_with(|| format!("a child's kind cannot be told: {e}"));
                    return None;
                }
            };
            match what {
                Enumerate::Dirs if kind.is_dir() => Some(ChildView {
                    name,
                    path,
                    state: None,
                    last_used: None,
                    project_path: None,
                    current: false,
                }),
                Enumerate::Profiles if kind.is_file() && name.ends_with(".toml") => {
                    Some(ChildView {
                        // One suffix, not every trailing one: an app may be named `x.toml`, whose
                        // profile is `x.toml.toml`, and `trim_end_matches` ate both — so `sbx path`
                        // called it `x` while every other listing (which reads the file stem) called
                        // it `x.toml`.
                        name: name
                            .strip_suffix(".toml")
                            .unwrap_or(name.as_str())
                            .to_string(),
                        path,
                        state: None,
                        last_used: None,
                        project_path: None,
                        current: false,
                    })
                }
                Enumerate::Projects if kind.is_dir() => {
                    let class = sandbox::classify_tree(&path, live_ids);
                    Some(ChildView {
                        current: current_id == Some(name.as_str()),
                        name,
                        path,
                        state: Some(class.state),
                        last_used: Some(civil_date(class.last_used)),
                        project_path: class.project_path,
                    })
                }
                _ => None,
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    (out, missed)
}

/// Format a `SystemTime` as a stable `YYYY-MM-DD` (UTC) — the column `sbx path` shows beside each
/// project's liveness state. Civil-from-days-since-epoch via the Howard Hinnant algorithm, so no
/// `chrono` dependency; UTC is the right choice for a date-only column (a local day would shift by
/// your timezone and mislead across a midnight boundary). `UNIX_EPOCH` alone falls back to `-`: it
/// is the stamp [`sandbox::classify_tree`] reports when no mtime reads. Any other moment is dated on
/// the day it falls in, a moment before the epoch included.
pub(crate) fn civil_date(t: SystemTime) -> String {
    // Whole days since 1970-01-01, rounded down: a moment before the epoch is on a negative day,
    // counted down from it rather than toward zero.
    let days = match t.duration_since(UNIX_EPOCH) {
        Ok(d) if d.is_zero() => return "-".to_string(),
        Ok(d) => (d.as_secs() / 86_400) as i64,
        Err(before) => {
            let d = before.duration();
            // A partial second before the epoch reaches back into the second before it.
            let secs_before = d.as_secs() + u64::from(d.subsec_nanos() > 0);
            -(secs_before.div_ceil(86_400) as i64)
        }
    };
    // Howard Hinnant's civil-from-days — maps a count of days since 1970-01-01 to a (y, m, d).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// The tag beside a base or an entry and its hue, from what its lookup answered: `unreadable` in
/// warn when there was no answer, since that is neither of the other two.
fn presence(exists: Option<bool>, pal: &crate::style::Palette) -> (&'static str, &'static str) {
    match exists {
        Some(true) => ("present", pal.ok),
        Some(false) => ("absent", pal.dim),
        None => ("unreadable", pal.warn),
    }
}

/// Render the layout as aligned, optionally colored text. Mirrors the shape of
/// `sbx config path`'s resolution overview: a header per base, then each entry
/// with its path and a `(present)`/`(absent)`/`(unreadable)`/`(no base)` tag, the reason on the
/// next line when something could not be read, and enumerated
/// children indented under their parent. Color spans are empty when the palette
/// is plain, so a captured test stream is byte-for-byte plain text.
pub(crate) fn render(view: &PathView, pal: &crate::style::Palette) -> String {
    use std::fmt::Write as _;
    let (h, nm, ok, warn, dim, r) = (pal.head, pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{h}sbx on-disk locations{r} {dim}(grouped by XDG base){r}"
    );

    for base in &view.bases {
        let _ = writeln!(o);
        // The base label padded to the widest (`config:`) so the root path column
        // starts aligned; two spaces separate the label column from the path so a
        // label of exactly the column width (e.g. `sessions/`) still has a gap.
        let label = format!("{}:", base.label);
        match &base.root {
            Some(root) => {
                let (state, hue) = presence(base.exists, pal);
                let _ = writeln!(
                    o,
                    "{nm}{:<7}{r}  {}  {hue}({state}){r}  {dim}{}{r}",
                    label,
                    root.display(),
                    base.env_hint,
                );
                if let Some(why) = &base.unreadable {
                    let _ = writeln!(o, "  {warn}({why}){r}");
                }
            }
            None => {
                let _ = writeln!(
                    o,
                    "{nm}{:<7}{r}  {dim}(no base — {}){r}",
                    label, base.env_hint,
                );
                // Without a root the entries have no path to show, so the header's
                // env hint is the whole answer for this base.
                continue;
            }
        }

        let width = base
            .entries
            .iter()
            .map(|e| e.label.len())
            .max()
            .unwrap_or(0);
        for e in &base.entries {
            // An entry has a path exactly when its base has a root, and a rootless base stopped
            // at its header above.
            let Some(path) = &e.path else { continue };
            let (state, hue) = presence(e.exists, pal);
            let _ = writeln!(
                o,
                "  {nm}{:<width$}{r}  {}  {hue}({state}){r}  {dim}{}{r}",
                e.label,
                path.display(),
                e.desc,
            );
            if let Some(why) = &e.unreadable {
                let _ = writeln!(o, "    {warn}({why}){r}");
            }
            if !e.children.is_empty() {
                let cw = e.children.iter().map(|c| c.name.len()).max().unwrap_or(0);
                for c in &e.children {
                    // Per-project trees carry a liveness state + a last-used date; app homes and
                    // profiles carry neither, so the line ends at the path. The state is colored:
                    // live/idle in ok (green), dead/markerless in dim — the stale hues — and
                    // unknown/unreadable in warn, because they are neither: nothing that was read
                    // told which one the tree is. The match names every state, so a new one is
                    // given its hue where it is added rather than falling into another's.
                    match (c.state, c.last_used.as_deref()) {
                        (Some(st), Some(date)) => {
                            let hue = match st {
                                TreeState::Live | TreeState::Idle => ok,
                                TreeState::Unknown | TreeState::Unreadable => warn,
                                TreeState::Dead | TreeState::Markerless => dim,
                            };
                            let st = st.label();
                            // The project tree line: id, tree path, (state), date, recorded
                            // project path (or "(unknown)" for markerless), and a `*` when it is
                            // the tree of the cwd sbx path was launched from. The project path is
                            // read from the tree's marker and a directory name is any bytes, so it
                            // is written escaped, as `sbx config show` writes a value; `--json`
                            // keeps the bytes.
                            let proj = c
                                .project_path
                                .as_deref()
                                .map(|p| crate::diag::visible(&p.to_string_lossy()))
                                .unwrap_or_else(|| "(unknown)".to_string());
                            let cur = if c.current { "  *" } else { "" };
                            let _ = writeln!(
                                o,
                                "    {nm}{:<cw$}{r}  {}  {hue}({st}){r}  {dim}{date}{r}  {dim}{}{r}{cur}",
                                c.name,
                                c.path.display(),
                                proj,
                            );
                        }
                        _ => {
                            let _ =
                                writeln!(o, "    {nm}{:<cw$}{r}  {}", c.name, c.path.display(),);
                        }
                    }
                }
            }
        }
    }

    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "{}",
        crate::style::dim_prose(
            "for the config files in resolution order, see `sbx config path`.",
            pal
        )
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// "It lists **every directory sbx owns**" is this module's own claim, and the way it broke
    /// each time was a directory added elsewhere and not added to the table — nothing failed, the
    /// overview simply stopped being one. Six were missing: the four control-socket directories the
    /// lenses and the plugin fences bind under, the per-session task directory, and the mise
    /// engine's staging area.
    ///
    /// Each is asked of the module that owns it, so this cannot pass by repeating a string: if a
    /// lens moves its directory, the table has to move with it.
    ///
    /// Binding under is not the only way to own a directory, and reading the name as if it were is
    /// how the next one was missed: the inline-flake staging root is written to and bound from, and
    /// it was absent from both the table and this list. What belongs here is any directory sbx
    /// creates under its data root, whatever it then does with it.
    #[test]
    fn every_directory_a_launch_binds_under_is_in_the_table() {
        let data = Path::new("/data/sbx");
        let parent_of = |p: PathBuf| p.parent().expect("a socket has a directory").to_path_buf();
        let owned: Vec<PathBuf> = vec![
            crate::sandbox::flake_inline::staging_root(data),
            crate::sandbox::fs_control::fs_control_dir(data),
            crate::sandbox::proc_control::proc_control_dir(data),
            crate::sandbox::console_control::console_control_dir(data),
            crate::sandbox::task_control::task_dir(data, 1),
            parent_of(crate::sandbox::broker_control::broker_control_socket(
                data, 1,
            )),
            parent_of(crate::sandbox::signer_control::signer_control_socket(
                data, 1,
            )),
            parent_of(crate::sandbox::sshagent_control::agent_control_socket(
                data, 1,
            )),
        ];
        for dir in owned {
            let rel = dir
                .strip_prefix(data)
                .unwrap_or_else(|_| panic!("{dir:?} is not under the data directory"))
                .components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .expect("a first component");
            assert!(
                DATA_ENTRIES.iter().any(|e| e.rel == rel),
                "`{rel}/` is a directory sbx binds under and the overview does not list it"
            );
        }
    }

    /// One suffix is stripped, not every trailing one. An app may be named `x.toml`, whose profile
    /// file is `x.toml.toml`: `trim_end_matches` ate both, so this overview called it `x` while
    /// every other listing (which reads the file stem) called it `x.toml`.
    #[test]
    fn a_profile_whose_app_name_ends_in_toml_keeps_it() {
        let data = TmpDir::new();
        let cfg = TmpDir::new();
        let state = TmpDir::new();
        std::fs::create_dir_all(cfg.path().join("apps")).unwrap();
        std::fs::write(cfg.path().join("apps").join("x.toml.toml"), "").unwrap();
        std::fs::write(cfg.path().join("apps").join("plain.toml"), "").unwrap();

        let v = view_with_roots(
            Some(data.path().to_path_buf()),
            Some(cfg.path().to_path_buf()),
            Some(state.path().to_path_buf()),
        );
        let names: Vec<&str> = v
            .bases
            .iter()
            .flat_map(|b| b.entries.iter())
            .flat_map(|e| e.children.iter())
            .map(|c| c.name.as_str())
            .collect();
        assert!(
            names.contains(&"x.toml"),
            "the app's own name ends in `.toml`: {names:?}"
        );
        assert!(names.contains(&"plain"), "{names:?}");
    }

    /// The view must be serializable to a valid JSON document — the `--json`
    /// contract a script relies on. Exercises every base and an enumerated child.
    #[test]
    fn view_serializes_to_valid_json() {
        let data = TmpDir::new();
        let cfg = TmpDir::new();
        let state = TmpDir::new();
        // A data root with a project and a global app home.
        std::fs::create_dir_all(data.path().join("projects").join("abc123")).unwrap();
        std::fs::create_dir_all(data.path().join("apps").join("demo-app")).unwrap();
        // A config root with `sbx.toml` and an imported profile.
        std::fs::write(cfg.path().join("sbx.toml"), "").unwrap();
        std::fs::create_dir_all(cfg.path().join("apps")).unwrap();
        std::fs::write(cfg.path().join("apps").join("demo-tool.toml"), "").unwrap();
        // A state root with a `trusted/` dir.
        std::fs::create_dir_all(state.path().join("trusted")).unwrap();

        let v = view_with_roots(
            Some(data.path().to_path_buf()),
            Some(cfg.path().to_path_buf()),
            Some(state.path().to_path_buf()),
        );
        let json = serde_json::to_string(&v).expect("serialize");
        let doc: serde_json::Value = serde_json::from_str(&json).expect("valid json");

        let bases = doc["bases"].as_array().expect("bases array");
        assert_eq!(bases.len(), 3, "three bases: data, config, state");

        let data_v = &bases[0];
        assert_eq!(data_v["label"], "data");
        assert_eq!(data_v["exists"], true, "data root exists");
        let projects = data_v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "projects/")
            .expect("projects entry");
        let kids = projects["children"].as_array().expect("children");
        let abc = kids
            .iter()
            .find(|c| c["name"] == "abc123")
            .expect("abc123 project enumerated");
        // A markerless project (no `project` file) reports its state, a last-used date, and no
        // recorded project path (the field is absent — `skip_serializing_if = Option::is_none`).
        assert_eq!(abc["state"], "markerless", "state for a markerless tree");
        assert!(
            abc["last_used"].as_str().is_some_and(|d| d.len() == 10),
            "last_used is a YYYY-MM-DD date: {:?}",
            abc["last_used"]
        );
        assert!(
            abc.get("project_path").is_none(),
            "markerless tree carries no project_path in JSON"
        );
        assert!(
            abc.get("current").is_none(),
            "`current` is absent (false) in JSON"
        );
        let apps = data_v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "apps/")
            .expect("apps entry");
        assert!(
            apps["children"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "demo-app"),
            "enumerated global app home"
        );

        let config_v = &bases[1];
        let sbx_toml = config_v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "sbx.toml")
            .expect("sbx.toml entry");
        assert_eq!(sbx_toml["exists"], true, "sbx.toml exists");
        let profiles = config_v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "apps/")
            .expect("apps/ entry");
        assert!(
            profiles["children"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "demo-tool"),
            "enumerated profile (suffix stripped)"
        );

        let state_v = &bases[2];
        let trusted = state_v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "trusted/")
            .expect("trusted/ entry");
        assert_eq!(trusted["exists"], true, "trusted/ exists");
    }

    /// When no data root resolves, the data base reports no root and every entry
    /// is absent — `sbx path` still succeeds and stays useful as a map of intent.
    #[test]
    fn view_with_no_data_root_lists_entries_absent() {
        let v = view_with_roots(None, None, None);
        let data = v
            .bases
            .iter()
            .find(|b| b.label == "data")
            .expect("data base");
        assert!(data.root.is_none(), "no data root");
        assert_eq!(data.exists, Some(false));
        assert!(
            data.entries.iter().all(|e| e.exists == Some(false)),
            "all entries absent"
        );
    }

    /// A base with no root has no path to give its entries, and `--json` says so with `null`, as it
    /// does for the root. An empty string reads as a path to whatever consumes it: `cd ""` stays in
    /// the working directory under zsh and dash, so the page's own `cd "$(sbx path --json | jq …)"`
    /// would go on in the wrong place instead of failing.
    #[test]
    fn a_base_with_no_root_names_no_path_for_its_entries() {
        let v = view_with_roots(None, None, None);
        let doc = serde_json::to_value(&v).expect("serialize");
        let bases = doc["bases"].as_array().expect("bases array");
        assert_eq!(bases.len(), 3, "three bases");
        for base in bases {
            assert!(base["root"].is_null(), "no root: {base}");
            let entries = base["entries"].as_array().expect("entries array");
            assert!(!entries.is_empty(), "the known entries are still listed");
            for e in entries {
                assert!(e["path"].is_null(), "an entry of a rootless base: {e}");
                assert_eq!(e["exists"], false, "{e}");
            }
        }
    }

    /// The text render is plain (no ANSI) when the palette is plain — the
    /// captured-stream contract every render in sbx honors.
    #[test]
    fn render_plain_has_no_escapes() {
        let pal = crate::style::Palette::plain();
        let v = view_with_roots(None, None, None);
        let s = render(&v, &pal);
        assert!(!s.contains('\x1b'), "plain render must not emit ANSI");
        assert!(s.contains("sbx on-disk locations"), "header present");
        assert!(s.contains("data"), "data base listed");
        assert!(s.contains("sbx config path"), "cross-reference note");
    }

    /// Enumerated children render indented under their parent, and a directory
    /// entry that does not exist enumerates nothing.
    #[test]
    fn render_lists_enumerated_children_indented() {
        let data = TmpDir::new();
        std::fs::create_dir_all(data.path().join("projects").join("p1")).unwrap();
        std::fs::create_dir_all(data.path().join("projects").join("p2")).unwrap();
        let pal = crate::style::Palette::plain();
        let v = view_with_roots(Some(data.path().to_path_buf()), None, None);
        let s = render(&v, &pal);
        // Both project ids appear, indented (4-space lead) under projects/.
        assert!(s.contains("    p1"), "p1 indented: {s}");
        assert!(s.contains("    p2"), "p2 indented: {s}");
        // Sorted: p1 before p2.
        assert!(s.find("    p1") < s.find("    p2"), "sorted: {s}");
    }

    /// `sbx path` asks the session registry which projects a live session holds, and leaves it as
    /// it found it: reclaiming a dead session's record belongs to the verbs that mean it (`sbx
    /// session ls`, `stop`, `gc`), and the count `sbx gc` reports is only true of gc if no reader
    /// did it first.
    #[test]
    fn the_overview_asks_the_registry_and_reclaims_nothing() {
        let dir = TmpDir::new();
        let dead = session::Session {
            project: PathBuf::from("/work/gone"),
            // Above the kernel's pid ceiling: no process can hold it.
            pid: 1 << 30,
            start_ticks: 1,
            kind: session::Kind::Run,
            runtime: session::SessionRuntime::Project,
            detached: false,
        };
        let record = session::Registry::at(dir.path())
            .register(&dead)
            .expect("register a dead session");
        assert_eq!(live_project_ids(dir.path()), Some(BTreeSet::new()));
        assert!(
            record.exists(),
            "the dead record is left for a verb that reclaims"
        );
    }

    /// A profile child is shown by app name (`.toml` stripped), not by filename.
    #[test]
    fn enumerate_profiles_strips_the_toml_suffix() {
        let tmp = TmpDir::new();
        let apps = tmp.path().join("apps");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join("demo-app.toml"), "").unwrap();
        std::fs::write(apps.join("not-a-profile.txt"), "").unwrap();
        let live = BTreeSet::new();
        let (kids, missed) = enumerate(&apps, Enumerate::Profiles, Some(&live), None);
        assert_eq!(missed, None, "everything was read");
        assert_eq!(kids.len(), 1, "only .toml files kept");
        assert_eq!(kids[0].name, "demo-app", "suffix stripped");
        assert!(kids[0].path.ends_with("demo-app.toml"), "full path kept");
        // Profiles carry no liveness state — the field is absent.
        assert!(kids[0].state.is_none() && kids[0].last_used.is_none());
    }

    /// `Dirs` enumeration keeps directories and rejects files; `Profiles` does
    /// the inverse — the two never cross.
    #[test]
    fn enumerate_dirs_keeps_only_directories() {
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        std::fs::write(tmp.path().join("a-file"), "").unwrap();
        let live = BTreeSet::new();
        let (kids, missed) = enumerate(tmp.path(), Enumerate::Dirs, Some(&live), None);
        assert_eq!(missed, None, "everything was read");
        assert_eq!(kids.len(), 1, "only the directory kept");
        assert_eq!(kids[0].name, "subdir");
        assert!(kids[0].state.is_none() && kids[0].last_used.is_none());
    }

    /// Per-project trees are classified by liveness (`idle`/`dead`/`markerless`) and carry a
    /// last-used date, the annotation a cleanup decision rests on. A live one needs a running session
    /// record, which is covered by the gc cross-project test instead.
    #[test]
    fn projects_are_classified_with_state_and_date() {
        let data = TmpDir::new();
        let projects = data.path().join("projects");
        // idle: marker points at a project directory that still exists on disk.
        let real_proj = data.path().join("real-proj");
        std::fs::create_dir_all(&real_proj).unwrap();
        std::fs::create_dir_all(projects.join("idleid")).unwrap();
        std::fs::write(
            projects.join("idleid").join(crate::sandbox::PROJECT_MARKER),
            std::os::unix::ffi::OsStrExt::as_bytes(real_proj.as_os_str()),
        )
        .unwrap();
        // dead: marker points at a gone path whose parent still exists (the parent-exists guard
        // is what `project_is_gone` checks).
        let workspace = data.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(projects.join("deadid")).unwrap();
        std::fs::write(
            projects.join("deadid").join(crate::sandbox::PROJECT_MARKER),
            std::os::unix::ffi::OsStrExt::as_bytes(workspace.join("gone-proj").as_os_str()),
        )
        .unwrap();
        // markerless: no marker file.
        std::fs::create_dir_all(projects.join("markerlessid")).unwrap();

        let v = view_with_roots(Some(data.path().to_path_buf()), None, None);
        let data_base = v.bases.iter().find(|b| b.label == "data").unwrap();
        let projects_entry = data_base
            .entries
            .iter()
            .find(|e| e.label == "projects/")
            .unwrap();
        let by_name: std::collections::HashMap<&str, &ChildView> = projects_entry
            .children
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        assert_eq!(by_name["idleid"].state, Some(TreeState::Idle), "idle");
        assert_eq!(by_name["deadid"].state, Some(TreeState::Dead), "dead");
        assert_eq!(
            by_name["markerlessid"].state,
            Some(TreeState::Markerless),
            "markerless"
        );
        // The marker carries the canonical project path, so `sbx path` answers "which project
        // does this id belong to?" for every identified tree — and honestly cannot for a markerless
        // one (`project_path` is `None`).
        assert_eq!(
            by_name["idleid"].project_path.as_deref(),
            Some(real_proj.as_path()),
            "idle tree records its project path"
        );
        assert_eq!(
            by_name["deadid"]
                .project_path
                .as_deref()
                .unwrap()
                .file_name()
                .unwrap(),
            "gone-proj",
            "dead tree still records the gone project path"
        );
        assert!(
            by_name["markerlessid"].project_path.is_none(),
            "markerless tree has no recorded path"
        );
        // Every project child carries a YYYY-MM-DD date (just-created trees → today).
        for c in &projects_entry.children {
            let d = c.last_used.as_deref().expect("date present");
            assert!(
                d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-',
                "date shape YYYY-MM-DD: {d}"
            );
        }
    }

    /// The project path a tree's marker records names a directory whatever its creator called it:
    /// the text render writes it as text that drives nothing, and the view keeps its bytes for
    /// `--json`.
    #[test]
    fn a_marker_path_is_rendered_as_text_that_drives_nothing() {
        let data = TmpDir::new();
        let tree = data.path().join("projects").join("deadid");
        let gone = data.path().join("gone\u{1b}[2J");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            tree.join(crate::sandbox::PROJECT_MARKER),
            std::os::unix::ffi::OsStrExt::as_bytes(gone.as_os_str()),
        )
        .unwrap();
        let v = view_with_roots(Some(data.path().to_path_buf()), None, None);
        let text = render(&v, &crate::style::Palette::plain());
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(text.contains("gone\\x1b[2J"), "{text:?}");
        let child = v
            .bases
            .iter()
            .flat_map(|b| &b.entries)
            .flat_map(|e| &e.children)
            .find(|c| c.name == "deadid")
            .expect("the tree is listed");
        assert_eq!(child.project_path.as_deref(), Some(gone.as_path()));
    }

    /// The project tree matching the current working directory is marked `current` — so `sbx path`
    /// answers "which of these am I in right now?". A tree whose id is not the cwd's hash is not
    /// marked. Drives the `*` marker in the text render and the `current` boolean in JSON.
    #[test]
    fn the_cwd_project_is_marked_current() {
        let data = TmpDir::new();
        let projects = data.path().join("projects");
        // A project tree that *is* the cwd: write a marker pointing at a real dir, then run the
        // view with the cwd set to that dir. `current_project_id` reads the process cwd, so the
        // test chdirs into the project dir before building the view.
        let here = data.path().join("here-proj");
        std::fs::create_dir_all(&here).unwrap();
        std::fs::create_dir_all(projects.join("hereid")).unwrap();
        std::fs::write(
            projects.join("hereid").join(crate::sandbox::PROJECT_MARKER),
            std::os::unix::ffi::OsStrExt::as_bytes(here.as_os_str()),
        )
        .unwrap();
        // An unrelated tree, so the test is discriminating: only `hereid` should be `current`.
        std::fs::create_dir_all(projects.join("otherid")).unwrap();

        let _lock = crate::testutil::env_lock();
        let prev = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(&here).expect("chdir into the project");
        // Compute the id sbx will derive for `here`, so the tree's directory name matches it —
        // otherwise `current` would never fire. Rename the tree to that id.
        let id = crate::sandbox::project_id(&here.canonicalize().unwrap());
        std::fs::rename(projects.join("hereid"), projects.join(&id))
            .expect("rename tree to its project id");
        let v = view_with_roots(Some(data.path().to_path_buf()), None, None);
        std::env::set_current_dir(&prev).expect("restore cwd");
        let data_base = v.bases.iter().find(|b| b.label == "data").unwrap();
        let projects_entry = data_base
            .entries
            .iter()
            .find(|e| e.label == "projects/")
            .unwrap();
        let here_child = projects_entry
            .children
            .iter()
            .find(|c| c.name == id)
            .expect("the cwd's tree is enumerated");
        assert!(here_child.current, "the cwd's tree is marked current");
        let other = projects_entry
            .children
            .iter()
            .find(|c| c.name == "otherid")
            .expect("the other tree is enumerated");
        assert!(!other.current, "no other tree is marked current");
    }

    /// `civil_date` renders the epoch as `-` (the fallback) and a known timestamp as the right
    /// calendar date — pinning the algorithm so a future refactor cannot silently drift it.
    #[test]
    fn civil_date_handles_epoch_and_a_known_timestamp() {
        assert_eq!(civil_date(UNIX_EPOCH), "-");
        // 1970-01-02 00:00:01 UTC → day 1 → 1970-01-02.
        let t = UNIX_EPOCH + std::time::Duration::from_secs(86_401);
        assert_eq!(civil_date(t), "1970-01-02");
        // 2026-07-05 00:00:00 UTC → 2026-07-05. A fixed timestamp keeps the test deterministic
        // (no wall-clock dependency): 1_783_209_600 s since the epoch.
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_783_209_600);
        assert_eq!(civil_date(t), "2026-07-05");
    }

    /// `-` stands for `UNIX_EPOCH` alone, the stamp [`sandbox::classify_tree`] falls back to when no
    /// mtime reads. Any other moment is dated on the day it falls in: one within the epoch's first
    /// second is on 1970-01-01, and one before the epoch on the day before it, counted down rather
    /// than toward zero. Every case is checked before failing, so each one is seen on its own.
    #[test]
    fn only_the_epoch_itself_is_undated() {
        use std::time::Duration;
        let ms = Duration::from_millis;
        let cases = [
            (UNIX_EPOCH + ms(500), "1970-01-01"),
            (UNIX_EPOCH - ms(500), "1969-12-31"),
            (UNIX_EPOCH - ms(1_000), "1969-12-31"),
            (UNIX_EPOCH - ms(86_400_000), "1969-12-31"),
            (UNIX_EPOCH - ms(86_400_500), "1969-12-30"),
            (UNIX_EPOCH - ms(2_208_988_800_000), "1900-01-01"),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|&(t, want)| {
                let got = civil_date(t);
                (got != want).then(|| format!("{t:?}: {got}, want {want}"))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Each liveness state is drawn in the hue its meaning calls for: a tree in use or still
    /// claimed by its project in `ok`, one whose state nothing established in `warn`, a stale one
    /// in `dim`. One tree per state, classified from disk as `sbx path` classifies it.
    #[test]
    fn each_tree_state_is_drawn_in_its_own_hue() {
        use std::os::unix::ffi::OsStrExt;
        let data = TmpDir::new();
        let kept = data.join("kept");
        std::fs::create_dir_all(&kept).unwrap();
        let gone = data.join("gone");
        let tree = |projects: &Path, id: &str, marker: Option<&[u8]>| {
            std::fs::create_dir_all(projects.join(id)).unwrap();
            if let Some(bytes) = marker {
                std::fs::write(projects.join(id).join("project"), bytes).unwrap();
            }
        };
        let projects = data.join("projects");
        tree(&projects, "live0", Some(kept.as_os_str().as_bytes()));
        tree(&projects, "idle0", Some(kept.as_os_str().as_bytes()));
        tree(&projects, "dead0", Some(gone.as_os_str().as_bytes()));
        tree(&projects, "bare0", None);
        tree(&projects, "junk0", Some(b""));
        // A registry that could not be read leaves every tree `unknown`, so that one is listed
        // from a directory of its own.
        let unasked = data.join("unasked");
        tree(&unasked, "unk0", None);
        let live = BTreeSet::from(["live0".to_string()]);
        let (mut children, _) = enumerate(&projects, Enumerate::Projects, Some(&live), None);
        children.extend(enumerate(&unasked, Enumerate::Projects, None, None).0);
        let v = PathView {
            bases: vec![BaseView {
                label: "data",
                env_hint: "",
                root: Some(data.path().to_path_buf()),
                exists: Some(true),
                unreadable: None,
                entries: vec![EntryView {
                    label: "projects/",
                    path: Some(projects.clone()),
                    desc: "",
                    exists: Some(true),
                    unreadable: None,
                    children,
                }],
            }],
        };
        let pal = crate::style::Palette::colored();
        let s = render(&v, &pal);
        let (nm, ok, warn, dim, r) = (pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
        for (id, state, hue) in [
            ("live0", "live", ok),
            ("idle0", "idle", ok),
            ("dead0", "dead", dim),
            ("bare0", "markerless", dim),
            ("junk0", "unreadable", warn),
            ("unk0", "unknown", warn),
        ] {
            let line = s
                .lines()
                .find(|l| {
                    let name = l.split_once(nm).and_then(|(_, rest)| rest.split_once(r));
                    name.is_some_and(|(name, _)| name.trim_end() == id)
                })
                .unwrap_or_else(|| panic!("no line for {id}:\n{s}"));
            assert!(
                line.contains(&format!("{hue}({state}){r}")),
                "{id} is not drawn `{state}` in its hue: {line:?}"
            );
        }
    }

    /// Set `dir`'s mode, for a test that needs a directory this user cannot read or search.
    fn chmod(dir: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A lookup that fails is not an answer. A base or an entry whose `stat` this user may not make,
    /// because a directory above it refuses the search, is shown `(unreadable)` with the reason and
    /// is `null` in `--json`: read as `false`, the failure printed `(absent)` beside a directory that
    /// is there. Every shape is checked before failing, so each one is seen on its own.
    #[test]
    fn what_cannot_be_looked_up_is_not_called_absent() {
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which searches a directory its mode refuses");
            return;
        }
        let tmp = TmpDir::new();
        // The base itself cannot be looked up: the directory holding it refuses the search.
        let locked = tmp.join("locked");
        let behind = locked.join("data");
        std::fs::create_dir_all(behind.join("projects")).unwrap();
        // The base can, its entries cannot: the base refuses the search into it.
        let shut = tmp.join("shut");
        std::fs::create_dir_all(shut.join("projects")).unwrap();
        chmod(&locked, 0o000);
        chmod(&shut, 0o000);
        let views = [
            ("base", view_with_roots(Some(behind), None, None)),
            ("entries", view_with_roots(Some(shut.clone()), None, None)),
        ];
        chmod(&locked, 0o700);
        chmod(&shut, 0o700);
        let pal = crate::style::Palette::plain();
        let mut wrong = Vec::new();
        for (shape, v) in &views {
            let doc = serde_json::to_value(v).expect("serialize");
            let text = render(v, &pal);
            let data = &doc["bases"][0];
            let projects = data["entries"]
                .as_array()
                .expect("entries")
                .iter()
                .find(|e| e["label"] == "projects/")
                .expect("projects/ entry");
            let lines: Vec<&str> = text.lines().collect();
            // The tag on the line itself, the reason on the one right under it.
            let said = |what: &str, view: &serde_json::Value, at: Option<usize>| {
                let mut off = Vec::new();
                let reason = view["unreadable"].as_str().filter(|r| !r.is_empty());
                if !view["exists"].is_null() || reason.is_none() {
                    off.push(format!("{shape}: {what} in json: {view}"));
                }
                let line = at.map(|i| lines[i]);
                let next = at.and_then(|i| lines.get(i + 1)).copied();
                let shown = line.is_some_and(|l| l.contains("(unreadable)"))
                    && next.zip(reason).is_some_and(|(n, r)| n.contains(r));
                if !shown {
                    off.push(format!("{shape}: {what} in text: {line:?} then {next:?}"));
                }
                off
            };
            let entry_line = lines
                .iter()
                .position(|l| l.trim_start().starts_with("projects/"));
            if *shape == "base" {
                let base_line = lines.iter().position(|l| l.starts_with("data:"));
                wrong.extend(said("the base", data, base_line));
            } else if data["exists"] != true {
                wrong.push(format!("{shape}: the base it can look up: {data}"));
            }
            wrong.extend(said("projects/", projects, entry_line));
        }
        // A lookup that finds the path leads nowhere is an answer: under a base that is a file no
        // entry can exist, and none is called unreadable.
        let file = tmp.join("file");
        std::fs::write(&file, "").unwrap();
        let doc = serde_json::to_value(view_with_roots(Some(file), None, None)).expect("serialize");
        for e in doc["bases"][0]["entries"].as_array().expect("entries") {
            if e["exists"] != false || e.get("unreadable").is_some() {
                wrong.push(format!("file: an entry under a file: {e}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// An error met partway through a listing is kept, with what was read before it. On Linux it
    /// ends the stream, so it is the only sign the listing is not whole, and dropping it, as a
    /// `flatten()` does, showed a listing cut short as the complete one. No real directory can be
    /// made to fail mid-stream on demand, so the collection is asked directly.
    #[test]
    fn a_listing_cut_short_keeps_what_it_read_and_why() {
        let cut: Vec<Result<u8, &str>> = vec![Ok(1), Ok(2), Err("EIO")];
        assert_eq!(
            readable(cut.into_iter()),
            (vec![1, 2], Some("EIO".to_string()))
        );
        let whole: Vec<Result<u8, &str>> = vec![Ok(1), Ok(2)];
        assert_eq!(readable(whole.into_iter()), (vec![1, 2], None));
    }

    /// A listing that could not be read whole says so instead of passing for the whole of it: one
    /// that cannot be opened, and one whose children's kind cannot be told (a directory that may be
    /// read but not searched), each show the entry present with the reason beside it, and nothing
    /// under it that was not read. A link that leads nowhere (its target gone, a file on its way, a
    /// loop) is not one of them: it is not a directory, and is skipped without a word, as before.
    /// Every shape is checked before failing.
    #[test]
    fn a_listing_that_cannot_be_read_whole_says_so() {
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let data = TmpDir::new();
        let closed = data.join("projects");
        std::fs::create_dir_all(closed.join("0123456789abcdef")).unwrap();
        let unsearchable = data.join("apps");
        std::fs::create_dir_all(unsearchable.join("claude-code")).unwrap();
        let dangling = data.join("plugin-state");
        std::fs::create_dir_all(dangling.join("kept")).unwrap();
        std::os::unix::fs::symlink(data.join("gone"), dangling.join("link")).unwrap();
        std::os::unix::fs::symlink("loop", dangling.join("loop")).unwrap();
        let file = data.join("file");
        std::fs::write(&file, "").unwrap();
        std::os::unix::fs::symlink(file.join("x"), dangling.join("through")).unwrap();
        chmod(&closed, 0o000);
        chmod(&unsearchable, 0o400);
        let v = view_with_roots(Some(data.path().to_path_buf()), None, None);
        chmod(&closed, 0o700);
        chmod(&unsearchable, 0o700);
        let doc = serde_json::to_value(&v).expect("serialize");
        let text = render(&v, &crate::style::Palette::plain());
        let entry = |label: &str| {
            doc["bases"][0]["entries"]
                .as_array()
                .expect("entries")
                .iter()
                .find(|e| e["label"] == label)
                .cloned()
                .unwrap_or_else(|| panic!("no {label} entry"))
        };
        let mut wrong = Vec::new();
        for label in ["projects/", "apps/"] {
            let e = entry(label);
            let reason = e["unreadable"].as_str().filter(|r| !r.is_empty());
            if e["exists"] != true || reason.is_none() || e.get("children").is_some() {
                wrong.push(format!("{label} in json: {e}"));
            }
            if !reason.is_some_and(|r| text.contains(r)) {
                wrong.push(format!("{label}: its reason is not in the text:\n{text}"));
            }
        }
        let e = entry("plugin-state/");
        let kids: Vec<&str> = e["children"]
            .as_array()
            .map(|k| k.iter().filter_map(|c| c["name"].as_str()).collect())
            .unwrap_or_default();
        if e.get("unreadable").is_some() || kids != ["kept"] {
            wrong.push(format!("a link that leads nowhere is not a reason: {e}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

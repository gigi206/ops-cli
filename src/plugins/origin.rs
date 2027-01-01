//! Where an installed resolver plugin came from.
//!
//! A plugin's own manifest says what it is, never where it was obtained: the same `plugin.toml`
//! is byte-identical whether it arrived from a local directory or a signed store. The install therefore records its provenance beside the plugin, so a later
//! listing can say which store a plugin belongs to — and, when two stores list a plugin of the
//! same name, which one won the name.
//!
//! The record lives **outside** the plugin's own directory, under
//! `<data>/plugins/.origins/<name>.toml`. A plugin directory is content-addressed by a store
//! catalogue (`catalogue::dir_digest` hashes every regular file in the tree), so a sidecar placed
//! *inside* it would put every installed plugin permanently out of agreement with the hash that
//! was signed. The `.origins` directory itself is invisible to the registry: discovery skips a
//! directory carrying no manifest, and an install name may not begin with a dot, so no plugin can
//! ever collide with it.
//!
//! Reading is **lenient**, like manifest discovery: a missing, unreadable, or malformed record
//! yields [`Origin::Unknown`] rather than an error. An unknown origin is the honest answer for a
//! plugin installed before origins were recorded, and it must never be able to break a listing.

use super::ensure_owner_only;
use super::stores::shown_url;
use serde::Deserialize;
use std::path::PathBuf;

/// The directory holding one record per installed plugin. Dot-prefixed so it cannot collide with
/// a plugin (an install name may not begin with a dot) and is skipped by discovery.
const ORIGINS_DIR: &str = ".origins";

/// Where an installed plugin came from — display-only provenance, never a trust input: the
/// security of an installed plugin rests on the owner-only data directory, not on this record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Origin {
    /// A local directory copied in (`sbx plugins install ./dir`). The path is absent when it was
    /// not representable as UTF-8.
    Local {
        path: Option<String>,
        sha256: Option<String>,
    },
    /// A configured signed store (`sbx plugins store install <store> <plugin>`), with the store's
    /// URL, the key pinned for it, in hexadecimal, and the content hash of the tree that was
    /// placed.
    Store {
        store: String,
        url: Option<String>,
        key: Option<String>,
        sha256: Option<String>,
    },
    /// No record — installed before origins were recorded, or placed by hand.
    Unknown,
}

impl Origin {
    /// The digest of the plugin's tree as it was placed, when one was recorded. Recomputing it and
    /// comparing tells whether the tree changed since — see [`crate::plugins::integrity`]. Absent
    /// for a plugin installed before sbx recorded digests, and for one placed by hand.
    pub(crate) fn digest(&self) -> Option<&str> {
        match self {
            Origin::Local { sha256, .. } | Origin::Store { sha256, .. } => sha256.as_deref(),
            Origin::Unknown => None,
        }
    }

    /// The same origin carrying `digest` — the install records what it actually placed, which the
    /// caller only knows once the tree is in place.
    pub(crate) fn with_digest(self, digest: Option<String>) -> Self {
        match self {
            Origin::Local { path, .. } => Origin::Local {
                path,
                sha256: digest,
            },
            Origin::Store {
                store, url, key, ..
            } => Origin::Store {
                store,
                url,
                key,
                sha256: digest,
            },
            Origin::Unknown => Origin::Unknown,
        }
    }
    /// A full sentence for a per-plugin detail line, e.g. `sbx plugins list`. The path and the URL
    /// are written the way [`visible`](crate::diag::visible) writes text sbx did not choose: a
    /// plugin's directory is named by whoever published it, and the line goes to a terminal.
    pub(crate) fn label(&self) -> String {
        use crate::diag::visible;
        match self {
            Origin::Local { path: Some(p), .. } => format!("local directory {}", visible(p)),
            Origin::Local { path: None, .. } => "a local directory".to_string(),
            Origin::Store {
                store,
                url: Some(url),
                ..
            } => format!("store '{store}' ({})", visible(&shown_url(url))),
            Origin::Store { store, .. } => format!("store '{store}'"),
            Origin::Unknown => {
                "unknown (installed before sbx recorded plugin origins, or placed by hand)"
                    .to_string()
            }
        }
    }

    /// The record as the `--json` of a listing says it: its `kind`, and what that kind recorded.
    pub(crate) fn document(&self) -> serde_json::Value {
        match self {
            Origin::Local { path, .. } => serde_json::json!({ "kind": "local", "path": path }),
            Origin::Store { store, url, .. } => {
                let url = url.as_deref().map(shown_url);
                serde_json::json!({ "kind": "store", "store": store, "url": url })
            }
            Origin::Unknown => serde_json::json!({ "kind": "unknown" }),
        }
    }

    /// A short noun phrase for an inline marker, e.g. `[name taken by store 'mine']`. A store's
    /// name is written as it is: what records one and what reads it back both hold it to
    /// [`validate_install_name`](crate::plugins::validate_install_name).
    pub(crate) fn short(&self) -> String {
        match self {
            Origin::Local { .. } => "a local install".to_string(),
            Origin::Store { store, .. } => format!("store '{store}'"),
            Origin::Unknown => "an unknown source".to_string(),
        }
    }

    /// Whether this plugin was installed from the named configured store — the test that decides
    /// whether a catalogue entry reads `[installed]` or `[name taken by …]`.
    pub(crate) fn is_store(&self, name: &str) -> bool {
        matches!(self, Origin::Store { store, .. } if store == name)
    }

    /// Whether this plugin was installed from a store signed by another key than `pinned`, the one
    /// of the store that bears its name now: a store removed and another added under its name, or
    /// one whose key was replaced. A record without a key, written before sbx recorded it, tells
    /// nothing.
    pub(crate) fn under_another_key(&self, pinned: &[u8; 32]) -> bool {
        matches!(self, Origin::Store { key: Some(key), .. }
            if *key != crate::plugins::catalogue::to_hex(pinned))
    }

    /// Whether two origins name the same source, ignoring what may have moved within it (a store's
    /// URL, a pinned hash, a local path). It separates "you already have this from somewhere else"
    /// from "you already have this from here" — the second is a re-install, which a plain
    /// name-collision message would not explain. An unknown origin matches nothing: it names no
    /// source to be the same as.
    pub(crate) fn same_source_as(&self, other: &Origin) -> bool {
        match other {
            Origin::Store { store, .. } => self.is_store(store),
            Origin::Local { .. } => matches!(self, Origin::Local { .. }),
            Origin::Unknown => false,
        }
    }

    /// Whether this record names the same store build as `other`: the store, and the digest of the
    /// tree that was placed — what an upgrade compares a plugin's store listing against before it
    /// decides to replace it. The URL and the key are left out, since they follow the store's
    /// configuration rather than the plugin. A record without a digest names no build, so it
    /// matches nothing.
    pub(crate) fn same_store_build(&self, other: &Origin) -> bool {
        match (self, other) {
            (
                Origin::Store {
                    store: a,
                    sha256: Some(x),
                    ..
                },
                Origin::Store {
                    store: b,
                    sha256: Some(y),
                    ..
                },
            ) => a == b && x == y,
            _ => false,
        }
    }

    /// The record's TOML form. Only [`Origin::Unknown`] has none — an unknown origin is the
    /// *absence* of a record, so it is never written. A value that cannot be rendered as a TOML
    /// string costs its own field and no more, per [`push_field`].
    fn to_toml(&self) -> Option<String> {
        match self {
            Origin::Local { path, sha256 } => {
                let mut s = String::from("kind = \"local\"\n");
                if let Some(p) = path {
                    push_field(&mut s, "path", p);
                }
                if let Some(hash) = sha256 {
                    push_field(&mut s, "sha256", hash);
                }
                Some(s)
            }
            Origin::Store {
                store,
                url,
                key,
                sha256,
            } => {
                let mut s = String::from("kind = \"store\"\n");
                push_field(&mut s, "store", store);
                if let Some(url) = url {
                    push_field(&mut s, "url", url);
                }
                if let Some(key) = key {
                    push_field(&mut s, "key", key);
                }
                if let Some(hash) = sha256 {
                    push_field(&mut s, "sha256", hash);
                }
                Some(s)
            }
            Origin::Unknown => None,
        }
    }
}

/// The raw record, before validation. Every field is optional so a truncated or partially-written
/// file degrades to a weaker origin instead of failing the read.
#[derive(Debug, Deserialize)]
struct RawOrigin {
    kind: Option<String>,
    path: Option<String>,
    store: Option<String>,
    url: Option<String>,
    key: Option<String>,
    sha256: Option<String>,
}

/// Record where a freshly-installed plugin came from, replacing any earlier record for that name.
/// Called *after* the plugin is in place: a record without a plugin would be a lie a later install
/// of the same name could inherit, whereas a plugin without a record simply reads as unknown.
pub(crate) fn record(
    layout: &crate::store::Layout,
    plugin: &str,
    origin: &Origin,
) -> Result<(), String> {
    let Some(text) = origin.to_toml() else {
        return Ok(());
    };
    crate::plugins::validate_install_name(plugin)?;
    ensure_owner_only(&dir(layout))?;
    // Staged beside the record and renamed over it: a concurrent reader sees either the previous
    // record or the new one, never a half-written file, and an existing record (including one
    // orphaned by a hand-removed plugin) is replaced rather than kept.
    let path = path_of(layout, plugin);
    // The data directory is the user's to spell; the plugin's name is held to an install name.
    crate::sandbox::atomicfile::write_atomic_mode(&path, text.as_bytes(), Some(0o600))
        .map_err(|e| format!("cannot write {}: {e}", crate::diag::visible_path(&path)))
}

/// Where a plugin came from, or [`Origin::Unknown`] when nothing usable is recorded. Infallible by
/// design — a listing must never fail because a record is missing or malformed.
pub(crate) fn read(layout: &crate::store::Layout, plugin: &str) -> Origin {
    if crate::plugins::validate_install_name(plugin).is_err() {
        return Origin::Unknown;
    }
    let Ok(text) = std::fs::read_to_string(path_of(layout, plugin)) else {
        return Origin::Unknown;
    };
    parse(&text)
}

/// Parse a record's text. Split from the read so the degradation rules are testable without a
/// data directory.
fn parse(text: &str) -> Origin {
    let Ok(raw) = toml::from_str::<RawOrigin>(text) else {
        return Origin::Unknown;
    };
    // sbx writes no control character into a record ([`push_field`]), so a field holding one is a
    // corrupted or hand-edited one, and is dropped. What else a terminal would act on is escaped
    // where the field is shown ([`Origin::label`]).
    let clean = |v: Option<String>| v.filter(|s| !s.is_empty() && !s.chars().any(char::is_control));
    match raw.kind.as_deref() {
        Some("local") => Origin::Local {
            path: clean(raw.path),
            sha256: clean(raw.sha256),
        },
        Some("store") => match raw.store {
            Some(store) if crate::plugins::validate_store_name(&store).is_ok() => Origin::Store {
                store,
                url: clean(raw.url),
                key: clean(raw.key),
                sha256: clean(raw.sha256),
            },
            // A store record with no store name, or with one no store can have, names nothing —
            // weaker than useless, so it reads as unknown rather than as an anonymous store.
            _ => Origin::Unknown,
        },
        _ => Origin::Unknown,
    }
}

/// Drop a plugin's record, when the plugin itself is removed. Best-effort: a leftover record is
/// harmless (a later install of that name overwrites it, and nothing reads a record for a plugin
/// that is not installed).
pub(crate) fn forget(layout: &crate::store::Layout, plugin: &str) {
    if crate::plugins::validate_install_name(plugin).is_ok() {
        let _ = std::fs::remove_file(path_of(layout, plugin));
    }
}

/// The directory holding the origin records.
fn dir(layout: &crate::store::Layout) -> PathBuf {
    layout.plugins_dir().join(ORIGINS_DIR)
}

/// The record file for one plugin. The name is validated by every caller before this is used, so
/// it is a single safe path component.
pub(super) fn path_of(layout: &crate::store::Layout, plugin: &str) -> PathBuf {
    dir(layout).join(format!("{plugin}.toml"))
}

/// Append one `key = "<value>"` line to a record, or nothing at all when the value cannot be
/// rendered as a TOML string.
///
/// Dropping the single field is what keeps the rest of the record readable. A local path is the one
/// free-form value here — an install records the directory it was handed, which no gate constrains
/// — and a newline in it would produce a record [`parse`] cannot read at all, costing the
/// provenance *and* the install digest beside it. The read side already degrades an unprintable
/// field to `None`, so refusing it on the way out is the same answer reached one step earlier.
fn push_field(out: &mut String, key: &str, value: &str) {
    if let Ok(quoted) = super::toml_quoted(value) {
        out.push_str(&format!("{key} = {quoted}\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Layout;
    use std::path::Path;

    fn layout(base: &Path) -> Layout {
        Layout::under(&base.join("sbx"))
    }

    /// The same build is the same tree of the same store: another tree under that store's name, the
    /// same tree from another store, a record with no digest or one of no store are all another.
    #[test]
    fn a_store_build_is_the_same_by_its_store_and_its_digest() {
        let build = |store: &str, sha256: Option<&str>, url: &str| Origin::Store {
            store: store.into(),
            url: Some(url.into()),
            key: Some("k".into()),
            sha256: sha256.map(Into::into),
        };
        let held = build("mine", Some("a"), "u");
        let local = Origin::Local {
            path: Some("/src".into()),
            sha256: Some("a".into()),
        };
        for (now, same) in [
            (build("mine", Some("a"), "u"), true),
            (build("mine", Some("a"), "elsewhere"), true),
            (build("mine", Some("b"), "u"), false),
            (build("other", Some("a"), "u"), false),
            (build("mine", None, "u"), false),
            (local, false),
            (Origin::Unknown, false),
        ] {
            assert_eq!(now.same_store_build(&held), same, "{now:?}");
            assert_eq!(held.same_store_build(&now), same, "{now:?}");
        }
        let none = build("mine", None, "u");
        assert!(!none.same_store_build(&none.clone()), "no build is named");
    }

    #[test]
    fn a_recorded_origin_reads_back_in_full() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        let origin = Origin::Store {
            store: "mine".to_string(),
            url: Some("https://example.invalid/plugins.git".to_string()),
            key: Some("c".repeat(64)),
            sha256: Some("a".repeat(64)),
        };
        record(&layout, "kp", &origin).unwrap();
        assert_eq!(read(&layout, "kp"), origin);
        assert!(read(&layout, "kp").is_store("mine"));
        assert!(!read(&layout, "kp").is_store("other"));
    }

    /// Only a recorded key that is not the one pinned now tells of another publisher: a record that
    /// has none, and a plugin of no store, tell nothing.
    #[test]
    fn a_store_signed_by_another_key_is_told_by_the_recorded_one() {
        let from = |key: Option<&str>| Origin::Store {
            store: "mine".to_string(),
            url: None,
            key: key.map(str::to_string),
            sha256: None,
        };
        let pinned = [0xcc; 32];
        assert!(from(Some(&"ab".repeat(32))).under_another_key(&pinned));
        assert!(!from(Some(&"cc".repeat(32))).under_another_key(&pinned));
        assert!(!from(None).under_another_key(&pinned));
        assert!(!Origin::Unknown.under_another_key(&pinned));
    }

    #[test]
    fn each_kind_round_trips() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        for origin in [
            Origin::Local {
                path: Some("/home/u/plugins/kp".to_string()),
                sha256: Some("b".repeat(64)),
            },
            Origin::Local {
                path: Some("/home/u/plugins/kp".to_string()),
                sha256: None,
            },
            Origin::Local {
                path: None,
                sha256: None,
            },
        ] {
            record(&layout, "kp", &origin).unwrap();
            assert_eq!(read(&layout, "kp"), origin);
        }
    }

    #[test]
    fn recording_replaces_an_earlier_record() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        record(
            &layout,
            "kp",
            &Origin::Store {
                store: "mine".to_string(),
                url: None,
                key: None,
                sha256: None,
            },
        )
        .unwrap();
        // The orphan case: a hand-removed plugin leaves its record behind, and installing a plugin
        // of that name again must not inherit the stale provenance.
        let fresh = Origin::Local {
            path: Some("/src/kp".to_string()),
            sha256: None,
        };
        record(&layout, "kp", &fresh).unwrap();
        assert_eq!(read(&layout, "kp"), fresh);
    }

    #[test]
    fn a_missing_or_broken_record_reads_as_unknown() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        assert_eq!(read(&layout, "never-installed"), Origin::Unknown);
        record(
            &layout,
            "kp",
            &Origin::Local {
                path: None,
                sha256: None,
            },
        )
        .unwrap();
        std::fs::write(path_of(&layout, "kp"), b"kind = \"store\"\nstore = ").unwrap();
        assert_eq!(read(&layout, "kp"), Origin::Unknown);
        // A well-formed record naming a kind sbx does not know is unknown, not a hard error.
        std::fs::write(path_of(&layout, "kp"), b"kind = \"carrier-pigeon\"\n").unwrap();
        assert_eq!(read(&layout, "kp"), Origin::Unknown);
        // A store record with no store name names nothing.
        std::fs::write(path_of(&layout, "kp"), b"kind = \"store\"\n").unwrap();
        assert_eq!(read(&layout, "kp"), Origin::Unknown);
    }

    #[test]
    fn a_control_character_in_a_displayed_field_is_dropped() {
        // A record is written by sbx, but a hand-edited one must not be able to smuggle a terminal
        // escape into a listing.
        assert_eq!(
            parse("kind = \"local\"\npath = \"/tmp/\\u001b[31mred\"\n"),
            Origin::Local {
                path: None,
                sha256: None
            }
        );
        assert_eq!(
            parse("kind = \"store\"\nstore = \"mine\"\nurl = \"https://a\\u0007b\"\n"),
            Origin::Store {
                store: "mine".to_string(),
                url: None,
                key: None,
                sha256: None,
            }
        );
    }

    /// What a listing prints of a record carries nothing a terminal acts on. A directory may be
    /// named with a character that reorders the line, which a record holds as it is, and a record
    /// edited by hand may hold one in any field: the path and the URL show it as an escape, and a
    /// name no store can have is no store's.
    #[test]
    fn a_recorded_path_or_url_is_shown_as_text_and_a_store_name_is_held_to_a_name() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        let origin = Origin::Local {
            path: Some("/src/a\u{202e}b\u{2028}c".to_string()),
            sha256: None,
        };
        record(&layout, "kp", &origin).unwrap();
        assert_eq!(read(&layout, "kp"), origin, "the record keeps the path");
        assert_eq!(
            read(&layout, "kp").label(),
            "local directory /src/a\\u{202e}b\\u{2028}c"
        );

        let edited = parse("kind = \"store\"\nstore = \"mine\"\nurl = \"https://a/\\u202eb\"\n");
        assert_eq!(edited.label(), "store 'mine' (https://a/\\u{202e}b)");
        for name in ["mi\\u202ene", "mi ne", ".mine", "../mine", ""] {
            assert_eq!(
                parse(&format!(
                    "kind = \"store\"\nstore = \"{name}\"\nsha256 = \"aa\"\n"
                )),
                Origin::Unknown,
                "{name:?}"
            );
        }
    }

    /// A record is staged at a name that carries its plugin's, so the recordings of two plugins
    /// never meet at one, and a name something sits at already is refused rather than written over.
    #[test]
    fn a_record_is_staged_at_a_name_of_its_plugins_own() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        let origin = |path: &str| Origin::Local {
            path: Some(path.to_string()),
            sha256: None,
        };
        record(&layout, "kp", &origin("/src/kp")).unwrap();
        for at in crate::testutil::next_temp_names(&path_of(&layout, "kp"), 1024) {
            std::fs::write(at, b"another's").unwrap();
        }
        let why = record(&layout, "kp", &origin("/src/newer")).expect_err("every name is taken");
        assert!(why.contains("File exists"), "{why}");
        assert_eq!(read(&layout, "kp"), origin("/src/kp"));
        record(&layout, "other", &origin("/src/other")).unwrap();
        assert_eq!(read(&layout, "other"), origin("/src/other"));
    }

    /// A record that cannot be written is named written out: it sits under the data directory,
    /// which the user spells, and what failed reaches the terminal as a warning of the install.
    #[test]
    fn a_record_that_cannot_be_written_is_named_written_out() {
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(&tmp.path().join(format!("odd\n{forged}")));
        // A directory at the record's name: the rename that publishes the record fails on it,
        // whatever the uid.
        std::fs::create_dir_all(path_of(&layout, "kp")).unwrap();
        let origin = Origin::Local {
            path: None,
            sha256: None,
        };
        let why =
            record(&layout, "kp", &origin).expect_err("a directory sits at the record's name");
        let shown = format!(
            "cannot write {}",
            crate::diag::visible_path(&path_of(&layout, "kp"))
        );
        assert!(
            why.contains(&shown) && !why.lines().any(|l| l.starts_with(forged)),
            "{why}"
        );
    }

    #[test]
    fn an_unserializable_field_is_dropped_and_the_record_survives() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        // An install records the directory it was handed and nothing constrains that path, so a
        // newline in it must cost the path alone — not the whole record, and with it the digest
        // `integrity` reads back.
        let origin = Origin::Local {
            path: Some("/home/u/we\nird/kp".to_string()),
            sha256: Some("d".repeat(64)),
        };
        record(&layout, "kp", &origin).unwrap();
        assert_eq!(
            read(&layout, "kp"),
            Origin::Local {
                path: None,
                sha256: Some("d".repeat(64)),
            }
        );
    }

    #[test]
    fn a_path_with_toml_metacharacters_round_trips() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        let origin = Origin::Local {
            path: Some("/home/u/a\"b\\c/kp".to_string()),
            sha256: Some("c".repeat(64)),
        };
        record(&layout, "kp", &origin).unwrap();
        assert_eq!(read(&layout, "kp"), origin);
    }

    #[test]
    fn same_source_as_ignores_what_moved_within_a_source() {
        let a = Origin::Store {
            store: "mine".to_string(),
            url: Some("https://example.invalid/a.git".to_string()),
            key: None,
            sha256: Some("a".repeat(64)),
        };
        // The same store after a re-publish: a new hash (and even a moved URL) is still the same
        // source, so a re-install is told apart from a name collision with another store.
        let moved = Origin::Store {
            store: "mine".to_string(),
            url: Some("https://example.invalid/moved.git".to_string()),
            key: None,
            sha256: Some("b".repeat(64)),
        };
        assert!(a.same_source_as(&moved));
        let other = Origin::Store {
            store: "other".to_string(),
            url: None,
            key: None,
            sha256: None,
        };
        assert!(!a.same_source_as(&other));
        // A store and a local directory are never the same source, whichever way round.
        let local = Origin::Local {
            path: Some("/a".to_string()),
            sha256: None,
        };
        assert!(!a.same_source_as(&local));
        assert!(!local.same_source_as(&a));
        // Two local installs are the same source: what changed is which directory it came from.
        assert!(local.same_source_as(&Origin::Local {
            path: Some("/b".to_string()),
            sha256: None,
        }));
        // An unknown origin names no source, so it is never "the same" as one.
        assert!(!Origin::Unknown.same_source_as(&a));
        assert!(!a.same_source_as(&Origin::Unknown));
    }

    #[test]
    fn forget_drops_the_record() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        record(
            &layout,
            "kp",
            &Origin::Local {
                path: None,
                sha256: None,
            },
        )
        .unwrap();
        forget(&layout, "kp");
        assert_eq!(read(&layout, "kp"), Origin::Unknown);
        // Forgetting what was never recorded is a no-op, not a failure.
        forget(&layout, "kp");
    }

    /// A name that leads out of the records' directory is neither written, nor read, nor removed,
    /// with a record standing where it leads.
    #[test]
    fn an_unsafe_name_never_reaches_the_filesystem() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        let origin = Origin::Local {
            path: None,
            sha256: None,
        };
        record(&layout, "kp", &origin).unwrap();
        assert_eq!(read(&layout, "kp"), origin);
        let outside = path_of(&layout, "../escape");
        std::fs::copy(path_of(&layout, "kp"), &outside).unwrap();
        let held = std::fs::read(&outside).unwrap();

        assert_eq!(read(&layout, "../escape"), Origin::Unknown);
        forget(&layout, "../escape");
        let other = Origin::Local {
            path: Some("/elsewhere".into()),
            sha256: None,
        };
        let refused = record(&layout, "../escape", &other).unwrap_err();
        assert!(refused.contains("must not start with a dot"), "{refused}");
        assert_eq!(std::fs::read(&outside).unwrap(), held);
    }

    #[test]
    fn the_records_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = crate::testutil::TmpDir::new();
        let layout = layout(tmp.path());
        record(
            &layout,
            "kp",
            &Origin::Local {
                path: None,
                sha256: None,
            },
        )
        .unwrap();
        let mode = std::fs::metadata(dir(&layout))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let mode = std::fs::metadata(path_of(&layout, "kp"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

//! A cage's human-readable name, derived once and shown consistently on every face
//! it surfaces through: the systemd scope (`systemctl --user`, `ps`, `systemd-cgls`),
//! the in-cage hostname (a shell prompt, `hostname`, `uname -n`), and the session
//! listing (`sbx session ls`, `sbx net … --session`). All three read the same slug so a cage
//! reads the same everywhere, instead of the opaque `run-p<pid>-i<pid>.scope` systemd
//! picks and the fixed `sandbox` hostname every cage otherwise shares.
//!
//! The slug comes from the launch's own identity — the app name for `sbx app <name>`,
//! else the project's directory name — never from anything an untrusted project can
//! set, so naming grants no new influence over the host.

use std::path::Path;

/// The longest slug kept before the composed forms add their prefix/suffix. A hostname
/// label is capped at 63 bytes and `sbx-` takes four, so 50 leaves comfortable room while
/// staying readable; the scope unit name has a far larger ceiling, so this bounds both.
const MAX_SLUG: usize = 50;

/// Fold an accented Latin letter to its base ASCII letter (lowercase), so an accented project
/// directory yields a legible slug (`café-app` → `cafe-app`) rather than dropping the letter to
/// a separator. Covers the letters from `À` to `ſ`, the Latin-1 Supplement's and Latin
/// Extended-A's, and the Romanian `ș` and `ț`; anything outside that (other scripts) is left for
/// the caller to treat as a separator. This is deliberately a slug transliteration, not
/// linguistically exact (`ß` → `s`, `þ` → `t`, `œ` → `o`).
fn ascii_fold(ch: char) -> Option<char> {
    Some(match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'æ' | 'ā' | 'ă' | 'ą' => 'a',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'ð' | 'ď' | 'đ' => 'd',
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'ĥ' | 'ħ' => 'h',
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ĳ' => 'i',
        'ĵ' => 'j',
        'ķ' | 'ĸ' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŉ' | 'ŋ' => 'n',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'œ' => 'o',
        'ŕ' | 'ŗ' | 'ř' => 'r',
        'ß' | 'ś' | 'ŝ' | 'ş' | 'š' | 'ſ' | 'ș' => 's',
        'ţ' | 'ť' | 'ŧ' | 'þ' | 'ț' => 't',
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
        'ŵ' => 'w',
        'ý' | 'ÿ' | 'ŷ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        _ => return None,
    })
}

/// Reduce an arbitrary label to the character set shared by a systemd unit name and a
/// DNS hostname label: lowercase ASCII alphanumerics and `-`. An accented Latin letter is
/// transliterated to its base (`café` → `cafe`), whether the accent is part of the letter or a
/// combining mark after it; every other non-alphanumeric character becomes a separator, runs of
/// separators collapse, leading/trailing separators are trimmed, and the result is bounded — so a
/// project directory with accents, spaces, dots, or other-script characters still yields a clean,
/// valid, bounded token. An input that reduces to nothing (e.g. `/`, a name of only punctuation,
/// or an all-CJK name) falls back to `cage`.
pub(crate) fn sanitize_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_SLUG));
    let mut last_was_sep = true; // true so a leading separator is dropped
    // The combining diacritical marks go: the letter before one is already the base one.
    let marks = '\u{300}'..='\u{36f}';
    for ch in input.chars().filter(|ch| !marks.contains(ch)) {
        // Unicode-aware lowercase first, so an uppercase accent (`É`) folds like its lowercase
        // form (`é`); `next()` takes the base where a lowercasing expands to several chars.
        let lower = ch.to_lowercase().next().unwrap_or(ch);
        let mapped = if lower.is_ascii_alphanumeric() {
            lower
        } else {
            ascii_fold(lower).unwrap_or('-')
        };
        if mapped == '-' {
            if last_was_sep {
                continue; // collapse runs and skip a leading separator
            }
            last_was_sep = true;
        } else {
            last_was_sep = false;
        }
        out.push(mapped);
        if out.len() >= MAX_SLUG {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        return "cage".to_string();
    }
    out
}

/// The bare slug for a cage: the app name for an `sbx app <name>` launch, otherwise the
/// project directory's own name. Sanitized to the safe, bounded token every face reuses.
pub(crate) fn cage_slug(app: Option<&str>, project: &Path) -> String {
    let source = app
        .map(str::to_string)
        .or_else(|| {
            project
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    sanitize_label(&source)
}

/// The in-cage hostname for a slug: `sbx-<slug>`, so `$HOSTNAME`, `uname -n`, and a
/// `\h`-based shell prompt name the cage and distinguish it per project/app — while still
/// never revealing the *host's* own hostname (the fresh UTS namespace's whole point).
pub(crate) fn cage_hostname(slug: &str) -> String {
    format!("sbx-{slug}")
}

/// The full display name for a cage — `sbx-<slug>` — straight from its app/project identity.
///
/// The one function a session listing (`sbx session ls`, `sbx net … --session`) renders from, so the
/// name it shows is *identical* to the cage's hostname and systemd scope (they share this
/// slug), and cannot drift from them.
pub(crate) fn cage_name(app: Option<&str>, project: &Path) -> String {
    cage_hostname(&cage_slug(app, project))
}

/// The transient systemd scope's unit name for a slug: `sbx-<slug>-<n>-<pid>.scope`.
///
/// Two numbers, because a name must be unique among the units systemd currently holds and a slug
/// alone is not: `pid` is the launcher's, separating the cages of two concurrent launches, and `n`
/// separates the cages one launcher stands up, which follow each other closely enough that the
/// previous name is not always free again. The pid stays last, so the launcher a scope belongs to
/// is the segment after the final dash wherever a name is read back.
pub(crate) fn scope_unit(slug: &str, n: u32, pid: u32) -> String {
    format!("sbx-{slug}-{n}-{pid}.scope")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn sanitize_lowercases_and_replaces_unsafe_bytes() {
        assert_eq!(sanitize_label("Sbx-CLI"), "sbx-cli");
        assert_eq!(sanitize_label("my project.v2"), "my-project-v2");
        assert_eq!(sanitize_label("a__b  c"), "a-b-c");
    }

    #[test]
    fn sanitize_trims_and_collapses_separators() {
        assert_eq!(sanitize_label("--edge--"), "edge");
        assert_eq!(sanitize_label("a---b"), "a-b");
    }

    #[test]
    fn sanitize_transliterates_accented_latin() {
        // A French project name keeps its letters instead of dropping accents to separators.
        assert_eq!(sanitize_label("café déjà"), "cafe-deja");
        assert_eq!(sanitize_label("mon-projet-éàü"), "mon-projet-eau");
        // Uppercase accents fold like their lowercase form.
        assert_eq!(sanitize_label("Zürich-App"), "zurich-app");
        assert_eq!(sanitize_label("ÉTÉ"), "ete");
        // Other Latin scripts and the German ß transliterate too.
        assert_eq!(sanitize_label("Łódź"), "lodz");
        assert_eq!(sanitize_label("straße"), "strase");
        // A name in another script has nothing to fold, so it still falls back.
        assert_eq!(sanitize_label("プロジェクト"), "cage");
    }

    /// Every letter the fold says it covers keeps a letter, in either case.
    #[test]
    fn sanitize_keeps_a_letter_of_every_latin_one() {
        let dropped: String = ('À'..='ſ')
            .chain(['Ș', 'ș', 'Ț', 'ț'])
            .filter(|ch| !matches!(ch, '×' | '÷'))
            .filter(|ch| {
                let kept = sanitize_label(&format!("1{ch}1"));
                kept.len() != 3 || !kept.as_bytes()[1].is_ascii_lowercase()
            })
            .collect();
        assert_eq!(dropped, "");
        assert_eq!(sanitize_label("œuvre"), "ouvre");
        assert_eq!(sanitize_label("Ærø"), "aro");
    }

    /// A name whose accents are combining marks reads as the same name with its accents part of
    /// the letters.
    #[test]
    fn sanitize_reads_a_combining_accent_as_the_letter_it_is_on() {
        for (composed, decomposed) in [
            ("café déjà", "cafe\u{301} de\u{301}ja\u{300}"),
            ("Ångström", "A\u{30a}ngstro\u{308}m"),
            ("garçon", "garc\u{327}on"),
        ] {
            assert_eq!(sanitize_label(decomposed), sanitize_label(composed));
        }
        assert_eq!(sanitize_label("e\u{301}te\u{301}"), "ete");
        assert_eq!(sanitize_label("\u{301}"), "cage");
    }

    #[test]
    fn sanitize_falls_back_when_nothing_survives() {
        assert_eq!(sanitize_label(""), "cage");
        assert_eq!(sanitize_label("///"), "cage");
        assert_eq!(sanitize_label("."), "cage");
    }

    #[test]
    fn sanitize_bounds_length_without_a_trailing_separator() {
        let long = "x".repeat(80);
        let s = sanitize_label(&long);
        assert_eq!(s.len(), MAX_SLUG);
        // The longest label a host name may carry.
        assert!(cage_hostname(&s).len() <= 63);
        // A slug truncated right after a separator must not keep the dangling '-'.
        let sep_at_boundary = format!("{}-tail", "a".repeat(MAX_SLUG - 1));
        let s2 = sanitize_label(&sep_at_boundary);
        assert!(
            !s2.ends_with('-'),
            "no dangling separator after truncation: {s2}"
        );
        assert!(s2.len() <= MAX_SLUG);
    }

    #[test]
    fn cage_slug_prefers_the_app_then_the_project_basename() {
        let project = PathBuf::from("/home/gigi/Documents/ops-cli");
        assert_eq!(cage_slug(Some("demo-app"), &project), "demo-app");
        assert_eq!(cage_slug(None, &project), "ops-cli");
        // A rootless / unnamed project path falls back rather than yielding an empty slug.
        assert_eq!(cage_slug(None, Path::new("/")), "cage");
    }

    #[test]
    fn a_cage_hostname_carries_the_sbx_prefix() {
        assert_eq!(cage_hostname("ops-cli"), "sbx-ops-cli");
        assert_eq!(cage_hostname("demo-app"), "sbx-demo-app");
    }

    #[test]
    fn a_scope_unit_carries_the_sbx_prefix_and_pid() {
        assert_eq!(
            scope_unit("demo-app", 0, 4089496),
            "sbx-demo-app-0-4089496.scope"
        );
        assert_eq!(scope_unit("ops-cli", 7, 62727), "sbx-ops-cli-7-62727.scope");
        // The launcher's pid stays the last segment whatever the counter reached, which is what
        // every reader of a unit name takes it from.
        assert!(scope_unit("ops-cli", 41, 62727).ends_with("-62727.scope"));
    }
}

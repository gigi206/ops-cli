//! The `[fs]` policy: which parts of the project tree a cage may not read or may not write.
//!
//! This module owns the *grammar* — what a mask entry may look like — and nothing else. Turning an
//! entry into the paths it actually covers needs the project on disk, so it belongs to the launch
//! (see `crate::sandbox::fsmask`); keeping the two apart is what lets the grammar be checked
//! without touching the filesystem, here and in the task loader, from one definition.
//!
//! The grammar is narrow on purpose. Every glob costs a directory read at launch, and a recursive
//! one costs a walk of the whole project: measured on a real repository, an unanchored `**` took
//! seconds while an anchored pattern took milliseconds. So exactly one rule bounds the cost — a
//! wildcard may appear only in an entry's **last** component — and it also makes every entry
//! anchored by construction, since every component above the last is a literal name.

use serde::Serialize;

/// The resolved `[fs]` policy: the project paths a cage may not read, and those it may not write.
///
/// Entries are kept as *patterns*, not paths: the launch expands them against the project it is
/// about to mount, so a pattern that matches nothing today and something tomorrow needs no
/// re-resolution. A trailing `/` is preserved — it is how an entry says "this is a directory".
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FsPolicy {
    /// Patterns the cage may not read. The path's *name* stays visible in a listing.
    pub(crate) deny: Vec<String>,
    /// Patterns the cage may read but not write.
    pub(crate) readonly: Vec<String>,
    /// Credential shapes that close a project file by its content, checked at every open.
    ///
    /// Not part of [`FsPolicy::is_empty`]: that question is "are there mounts to lay down", and a
    /// content scan lays down none. It is carried here because it belongs to the same `[fs]` table,
    /// and for the same reason — it only ever takes access away. A caller asking instead whether a
    /// layer declared anything must use [`FsPolicy::declares_nothing`].
    pub(crate) scan: Vec<String>,
    /// How much of one file the content scan reads, in KiB. `None` leaves the built-in ceiling.
    pub(crate) scan_max_kb: Option<u64>,
    /// Whether the cage may write `.git/hooks/` and `.git/config` (`[fs] git_writable`), which are
    /// otherwise read-only in it without any entry. `None` leaves that default.
    ///
    /// The one field of the table that **opens** rather than closes, so the one the rest of it
    /// cannot be likened to: it is honored only from a layer that is trusted, by location or by
    /// content, and an untrusted project's is stripped where the project is resolved, named.
    pub(crate) git_writable: Option<bool>,
}

impl FsPolicy {
    /// How many bytes of one file the content scan reads, the built-in ceiling where the policy
    /// names none.
    pub(crate) fn scan_window(&self) -> usize {
        self.scan_max_kb
            .and_then(|kb| usize::try_from(kb.saturating_mul(1024)).ok())
            .unwrap_or(crate::open_policy::MAX_SCAN_DEFAULT)
    }

    /// Whether this policy lays down no mount, in which case a launch skips the whole masking
    /// mechanism. Deliberately blind to the content scan, which closes files without mounting
    /// anything — so this is **not** the predicate for "did a layer declare `[fs]` at all". That one
    /// is [`FsPolicy::declares_nothing`], and using this one in its place drops a table.
    pub(crate) fn is_empty(&self) -> bool {
        self.deny.is_empty() && self.readonly.is_empty()
    }

    /// Whether this policy declares nothing at all: the question a caller asks before deciding that
    /// a layer said nothing about `[fs]`.
    ///
    /// It differs from [`FsPolicy::is_empty`] exactly on the fields that close a file without a
    /// mount, and the difference is load-bearing. Measured on the shipped binary when the override
    /// plane asked the mount question instead of this one: `--config 'fs.scan = [...]'` protected
    /// nothing at all, while the same table written in a `.sbx.toml` refused the file, and adding an
    /// unrelated `deny` to the same blob made the scan work again. The warnings fired on both
    /// planes, so the table looked wired while the launch saw none of it.
    ///
    /// The policy is destructured exhaustively rather than read field by field: a field added here
    /// and forgotten is a table dropped in silence, and on this table silence means the thing the
    /// invoker asked to close stays open.
    pub(crate) fn declares_nothing(&self) -> bool {
        let Self {
            deny,
            readonly,
            scan,
            scan_max_kb,
            git_writable,
        } = self;
        deny.is_empty()
            && readonly.is_empty()
            && scan.is_empty()
            && scan_max_kb.is_none()
            && git_writable.is_none()
    }

    /// Whether this cage gets `.git/hooks/` and `.git/config` writable: only when a layer said so.
    pub(crate) fn git_writable(&self) -> bool {
        self.git_writable.unwrap_or(false)
    }

    /// Union `extra` onto this policy, deduped and order-preserving.
    ///
    /// The merge direction is the field's whole safety story: a layer *adds* masks and can never
    /// remove one, so a project (or an app) folded onto the global config can only close more of
    /// the tree than the layer below it did.
    pub(crate) fn union(&mut self, extra: FsPolicy) {
        union_entries(&mut self.deny, extra.deny);
        union_entries(&mut self.readonly, extra.readonly);
        union_entries(&mut self.scan, extra.scan);
        // The **larger** window wins, which is the tighter policy for this field however it reads.
        //
        // `scan_max_kb` is how many bytes of a file the content lens examines before letting the
        // open through — so a bigger number closes *more* files and a smaller one closes fewer.
        // `apply_fs` states the same thing from the other end when it refuses `0`: "a scan that
        // reads nothing would pass every file", and the supervisor's own warning says a file past
        // the ceiling "is open to the cage on the strength of its start alone".
        //
        // Taking the minimum therefore let a layer widen what another had narrowed — the exact
        // thing the rule beside it forbids, and the thing this whole table's exemption from the
        // trust gate rests on ("it can only take access away from the cage"). `[fs]` is honoured
        // from an untrusted project, so `scan_max_kb = 1` in a cloned repo's `.sbx.toml` used to
        // shrink the user's own `[fs] scan` window to one KiB and let every credential past the
        // first line through.
        //
        // The cost of the other direction is bounded and falls on the project that asked for it: a
        // larger window is more bytes read per open in its own cage, never access granted.
        self.scan_max_kb = match (self.scan_max_kb, extra.scan_max_kb) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (None, other) | (other, None) => other,
        };
        // The layer above decides when it says anything, in either direction: a trusted project
        // may lift the default the global config keeps, or restore one the global config lifted.
        // No monotone rule is needed here, unlike every field above, because no layer that is not
        // trusted reaches this line with a value — it is stripped where that layer is resolved.
        if extra.git_writable.is_some() {
            self.git_writable = extra.git_writable;
        }
    }
}

/// Append to `list` each entry of `extra` it does not hold yet, in order.
///
/// Through a set rather than a search per entry: any project may fill these lists up to the size a
/// config file may have, and a search per entry made every command in its directory wait on the
/// square of their count.
pub(super) fn union_entries(list: &mut Vec<String>, extra: Vec<String>) {
    let mut seen: std::collections::HashSet<&str> = list.iter().map(String::as_str).collect();
    let fresh: Vec<bool> = extra.iter().map(|entry| seen.insert(entry)).collect();
    list.extend(
        extra
            .into_iter()
            .zip(fresh)
            .filter_map(|(entry, fresh)| fresh.then_some(entry)),
    );
}

/// Validate one mask entry lexically and return it normalised, or the reason it was refused.
///
/// Pure: the path need not exist (a portable profile may name a file only some checkouts carry —
/// an entry matching nothing is a launch-time warning, not a parse error). What is judged is the
/// entry's *spelling*:
///
/// - **relative to the project root** — an absolute path is refused. The cage's exposure of the
///   host outside the project is `binds`, a trusted field with its own gate; letting `[fs]`, which
///   is honored from any source, name a path outside the project would make it a second way to
///   reach one.
/// - **no `..` component** — it would leave the project, and the containment check downstream would
///   have to undo the traversal rather than never see it.
/// - **no `**`** — it means a recursive walk, and the walk is the cost this grammar exists to bound.
/// - **a wildcard only in the last component** — so matching reads exactly one directory, and every
///   component above it is a literal name.
pub(crate) fn validate_entry(entry: &str) -> Result<String, String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err("is empty".to_string());
    }
    // No control byte, and no character that reorders a line. Every refusal an entry earns is
    // printed, and an entry is a config-chosen value: a newline or an escape sequence in one
    // reaches a terminal through whichever warning names it, a right-to-left override makes it
    // read as another path, and the surfaces that filter their own output cannot help a value
    // that was never supposed to carry one. Refused here, once, rather than filtered at each of
    // the places an entry is named.
    if let Some(bad) = trimmed
        .chars()
        .find(|&c| c.is_control() || crate::diag::reorders(c))
    {
        return Err(format!(
            "must not contain a control character or a character that reorders a line (found \
             {}): an entry is named back in diagnostics, where such a character rewrites what a \
             terminal shows",
            bad.escape_debug()
        ));
    }
    if trimmed.starts_with('/') {
        return Err(
            "must be relative to the project root (host paths outside the project are \
                    exposed by `binds`, not closed by `[fs]`)"
                .to_string(),
        );
    }
    if trimmed.contains("**") {
        return Err(
            "must not use `**` — a recursive match walks the whole project; name the \
                    directory instead, which closes it for good"
                .to_string(),
        );
    }
    // Strip a leading `./` and a trailing `/`, keeping the latter's meaning in a flag: the
    // components are then judged on names alone.
    let body = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let dir_only = body.ends_with('/');
    let body = body.trim_end_matches('/');
    if body.is_empty() {
        return Err("names the project root itself, which would close the whole tree".to_string());
    }
    let parts: Vec<&str> = body.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return Err("has an empty path component".to_string());
        }
        if *part == "." || *part == ".." {
            return Err(format!("must not contain a `{part}` component"));
        }
        let last = i + 1 == parts.len();
        if !last && has_wildcard(part) {
            return Err(format!(
                "may only use a wildcard in its last component (`{part}` is not the last), so \
                 matching it reads one directory rather than walking the project"
            ));
        }
    }
    let mut out = parts.join("/");
    if dir_only {
        out.push('/');
    }
    Ok(out)
}

/// Whether a path component carries a glob metacharacter, and so needs a directory read to match.
pub(crate) fn has_wildcard(part: &str) -> bool {
    part.contains(['*', '?', '['])
}

/// Match one path component against one pattern component, with `*` (any run, including empty),
/// `?` (exactly one character) and `[...]` (one of a set, `!`- or `^`-negated, with `a-z` ranges).
///
/// Written out rather than pulled from a crate because it is the same shell-glob shape `[proc]`
/// already matches exec targets with, and one dependency for two dozen lines of matching is not a
/// trade this crate makes. Bytes, not chars: a filename is bytes on Linux, and a `?` that consumed
/// a multi-byte character would match a different set than the shell's.
pub(crate) fn matches_component(pattern: &str, name: &str) -> bool {
    glob_match(pattern.as_bytes(), name.as_bytes())
}

/// The matcher behind [`matches_component`], recursing on `*` with the standard backtrack, and
/// **memoised** so that backtrack cannot be exponential.
///
/// No wildcard consumes a `/`. The callers only ever pass single components, so today that changes
/// no verdict — it is here because the function's name is a promise, and a later caller that hands
/// it a whole path must not silently get a pattern matching across directories.
///
/// The bare recursion re-explores the same state through different splits, and the cost is not
/// theoretical: measured on this function, `*a*a*a*a*a*a*a*ab` against forty `a`s took **4.1 s**,
/// and each further star multiplies it, against a component name the kernel lets run to 255 bytes.
/// `[fs]` is honoured from any layer, including a project nobody has approved, so a cloned
/// repository could hold the launch that way. The scan added beside it does not have the defect
/// (one `RegexSet`, one pass), which is what makes the shape here worth naming rather than only
/// fixing.
///
/// Because every branch recurses on a **suffix** of both inputs, a state is identified exactly by
/// the two remaining lengths, and every edge shortens the pattern — so the walk is a DAG and a
/// state already explored can only be re-entered with the same answer. Marking it on entry is
/// therefore sound, and bounds the work at `|pattern| × |name|`. The memo is allocated only when
/// the pattern holds two `*` or more: with fewer, no state is ever reachable twice, and the common
/// mask pays nothing.
fn glob_match(pattern: &[u8], name: &[u8]) -> bool {
    let mut memo = (pattern.iter().filter(|&&c| c == b'*').count() >= 2)
        .then(std::collections::HashSet::<(usize, usize)>::new);
    glob_walk(pattern, name, &mut memo)
}

fn glob_walk(
    pattern: &[u8],
    name: &[u8],
    memo: &mut Option<std::collections::HashSet<(usize, usize)>>,
) -> bool {
    if let Some(seen) = memo.as_mut()
        && !seen.insert((pattern.len(), name.len()))
    {
        return false;
    }
    match pattern.first() {
        None => name.is_empty(),
        Some(b'*') => {
            // The empty match first, then one more consumed byte each time, stopping at a `/`.
            let stop = name.iter().position(|&c| c == b'/').unwrap_or(name.len());
            (0..=stop).any(|skip| glob_walk(&pattern[1..], &name[skip..], memo))
        }
        Some(b'?') => {
            matches!(name.first(), Some(&c) if c != b'/')
                && glob_walk(&pattern[1..], &name[1..], memo)
        }
        Some(b'[') => match (name.first(), class_end(pattern)) {
            (Some(&c), Some(end)) if c != b'/' => {
                class_matches(&pattern[1..end], c)
                    && glob_walk(&pattern[end + 1..], &name[1..], memo)
            }
            // An unterminated `[` is a literal `[`, as a shell treats it.
            _ => name.first() == Some(&b'[') && glob_walk(&pattern[1..], &name[1..], memo),
        },
        Some(&c) => name.first() == Some(&c) && glob_walk(&pattern[1..], &name[1..], memo),
    }
}

/// The index of the `]` closing a character class opened at index 0, or `None` when it is
/// unterminated. A `]` immediately after the opening bracket (or after its negation) is a literal
/// member, which is the shell's rule.
fn class_end(pattern: &[u8]) -> Option<usize> {
    let mut i = 1;
    if matches!(pattern.get(i), Some(b'!') | Some(b'^')) {
        i += 1;
    }
    if pattern.get(i) == Some(&b']') {
        i += 1;
    }
    while i < pattern.len() {
        if pattern[i] == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether `c` is in the class body (what sits between the brackets).
fn class_matches(body: &[u8], c: u8) -> bool {
    let (negated, body) = match body.first() {
        Some(b'!') | Some(b'^') => (true, &body[1..]),
        _ => (false, body),
    };
    let mut hit = false;
    let mut i = 0;
    while i < body.len() {
        // A `-` between two members is a range; one at either end is a literal `-`.
        if i + 2 < body.len() && body[i + 1] == b'-' {
            if body[i] <= c && c <= body[i + 2] {
                hit = true;
            }
            i += 3;
        } else {
            if body[i] == c {
                hit = true;
            }
            i += 1;
        }
    }
    hit != negated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ordinary_entry_normalises_to_itself() {
        assert_eq!(
            validate_entry("config/prod.key").unwrap(),
            "config/prod.key"
        );
        assert_eq!(validate_entry("  .env  ").unwrap(), ".env");
        assert_eq!(validate_entry("./certs/x.pem").unwrap(), "certs/x.pem");
    }

    #[test]
    fn a_trailing_slash_is_kept_as_the_directory_intent() {
        assert_eq!(validate_entry("secrets/").unwrap(), "secrets/");
        assert_eq!(validate_entry("secrets//").unwrap(), "secrets/");
        assert_eq!(validate_entry("secrets").unwrap(), "secrets");
    }

    #[test]
    fn a_wildcard_is_allowed_only_in_the_last_component() {
        assert_eq!(validate_entry("certs/*.pem").unwrap(), "certs/*.pem");
        assert_eq!(validate_entry("*.pem").unwrap(), "*.pem");
        assert_eq!(validate_entry("certs/*/").unwrap(), "certs/*/");
        let refused = validate_entry("*/prod.key").unwrap_err();
        assert!(refused.contains("last component"), "{refused}");
        let refused = validate_entry("a/b*/c").unwrap_err();
        assert!(refused.contains("last component"), "{refused}");
    }

    #[test]
    fn the_refused_shapes_each_say_why() {
        // The recursive glob: the cost this grammar exists to bound.
        assert!(validate_entry("**/*.pem").unwrap_err().contains("`**`"));
        assert!(validate_entry("a/**/b").unwrap_err().contains("`**`"));
        // Outside the project.
        assert!(
            validate_entry("/etc/shadow")
                .unwrap_err()
                .contains("relative to the project root")
        );
        // Traversal.
        assert!(
            validate_entry("../secrets")
                .unwrap_err()
                .contains("`..` component")
        );
        assert!(
            validate_entry("a/../b")
                .unwrap_err()
                .contains("`..` component")
        );
        // The degenerate ones.
        assert!(validate_entry("").unwrap_err().contains("empty"));
        assert!(validate_entry("   ").unwrap_err().contains("empty"));
        assert!(validate_entry("/").unwrap_err().contains("relative"));
        assert!(validate_entry("./").unwrap_err().contains("project root"));
        assert!(validate_entry("a//b").unwrap_err().contains("empty path"));
        for (entry, component) in [("a/./b", "`.`"), ("a/../b", "`..`"), ("././a", "`.`")] {
            assert_eq!(
                validate_entry(entry).unwrap_err(),
                format!("must not contain a {component} component"),
                "{entry}"
            );
        }
    }

    #[test]
    fn the_component_matcher_covers_the_shell_shapes() {
        assert!(matches_component("*.pem", "server.pem"));
        assert!(matches_component("*.pem", ".pem"));
        assert!(!matches_component("*.pem", "server.key"));
        // No wildcard crosses a separator. Matching is per-component today, so this is what keeps
        // a later caller from getting a pattern that reaches across directories by accident.
        assert!(!matches_component("*.pem", "sub/server.pem"));
        assert!(!matches_component("a?c", "a/c"));
        assert!(!matches_component("a[/]c", "a/c"));
        assert!(matches_component("id_?sa", "id_rsa"));
        assert!(!matches_component("id_?sa", "id_sa"));
        assert!(matches_component("key[0-9]", "key7"));
        assert!(!matches_component("key[0-9]", "keyx"));
        assert!(matches_component("key[!0-9]", "keyx"));
        assert!(matches_component("prod.key", "prod.key"));
        assert!(!matches_component("prod.key", "prod.keys"));
        // An unterminated class is a literal bracket, as a shell has it.
        assert!(matches_component("a[bc", "a[bc"));
    }

    #[test]
    fn a_union_adds_and_never_removes() {
        let mut base = FsPolicy {
            deny: vec!["a".into()],
            readonly: vec!["r".into()],
            ..FsPolicy::default()
        };
        base.union(FsPolicy {
            deny: vec!["a".into(), "b".into()],
            readonly: vec!["r2".into()],
            ..FsPolicy::default()
        });
        assert_eq!(base.deny, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(base.readonly, vec!["r".to_string(), "r2".to_string()]);
        assert!(!base.is_empty());
        assert!(FsPolicy::default().is_empty());
    }

    /// A mask entry is a pattern from any layer, including a project nobody approved, and the
    /// `[fs]` is the one table with no trust gate, and the reason given is that "it can only take
    /// access away from the cage". `scan_max_kb` is the field where the fold decided whether that
    /// stays true: it is how many bytes of a file the content lens examines before letting the open
    /// through, so a *larger* number closes more files and a smaller one closes fewer.
    ///
    /// Folding by `min` therefore let a layer widen what another had narrowed — and since the table
    /// is honoured from an untrusted project, `scan_max_kb = 1` in a cloned repo's `.sbx.toml`
    /// shrank the user's own window to one KiB and let every credential past the first line through.
    #[test]
    fn a_union_can_only_ever_widen_the_scan_window_never_shrink_it() {
        let with_ceiling = |kb: Option<u64>| FsPolicy {
            scan_max_kb: kb,
            ..FsPolicy::default()
        };

        // The hostile direction: a project asking for a tiny window cannot shrink the user's.
        let mut user = with_ceiling(Some(64));
        user.union(with_ceiling(Some(1)));
        assert_eq!(
            user.scan_max_kb,
            Some(64),
            "a layer must not shrink a window another layer had already set"
        );

        // And the order it arrives in does not change the answer.
        let mut project_first = with_ceiling(Some(1));
        project_first.union(with_ceiling(Some(64)));
        assert_eq!(project_first.scan_max_kb, Some(64));

        // A layer that states nothing keeps whatever was set, from either side.
        let mut only_one = with_ceiling(Some(32));
        only_one.union(with_ceiling(None));
        assert_eq!(only_one.scan_max_kb, Some(32));
        let mut from_extra = with_ceiling(None);
        from_extra.union(with_ceiling(Some(32)));
        assert_eq!(from_extra.scan_max_kb, Some(32));

        // Nothing anywhere leaves the built-in ceiling in force.
        let mut neither = with_ceiling(None);
        neither.union(with_ceiling(None));
        assert_eq!(neither.scan_max_kb, None);
    }

    /// matcher used to backtrack exponentially: measured on this very function before the memo,
    /// `*a*a*a*a*a*a*a*ab` against forty `a`s took **4.1 s**, and every added star multiplies that
    /// against a name the kernel lets run to 255 bytes. The bound here is deliberately loose (a
    /// second, where the defect needed four) so the test measures the blow-up and not the machine.
    #[test]
    fn a_pattern_full_of_stars_cannot_hold_the_launch() {
        for stars in [8usize, 12, 16] {
            let pattern = format!("{}b", "*a".repeat(stars));
            let name = "a".repeat(60);
            let started = std::time::Instant::now();
            assert!(
                !matches_component(&pattern, &name),
                "the verdict itself must not change: {pattern} matches nothing here"
            );
            let took = started.elapsed();
            assert!(
                took < std::time::Duration::from_secs(1),
                "{stars} stars against {} bytes took {took:?} — the backtrack is exponential again",
                name.len()
            );
        }
        // The grammar is untouched by the memo, on the shapes that make a state reachable twice.
        assert!(matches_component("*a*a*b", "aaaab"));
        assert!(matches_component("*.log", "server.log"));
        assert!(
            !matches_component("a*c", "a/c") && !matches_component("*", "a/b"),
            "no wildcard consumes a separator (the literal `/` of a pattern still does)"
        );
    }

    /// A control byte in an entry is refused, not carried into the diagnostic that names it.
    ///
    /// Every refusal an entry earns prints the entry, and a `[task] unmask` entry travels furthest:
    /// its "matches nothing" warning is raised from the task cage's own path. An escape sequence
    /// there rewrites what a terminal shows. The witnesses are the ordinary entries this must not
    /// start refusing.
    #[test]
    fn an_entry_carrying_a_control_byte_is_refused() {
        for entry in [
            "secrets\u{1b}[2K.env",
            "a\nb",
            "\u{7}",
            "sub/\u{1b}]0;title\u{7}x",
        ] {
            let why = validate_entry(entry)
                .err()
                .unwrap_or_else(|| panic!("`{}` must be refused", entry.escape_debug()));
            assert!(why.contains("control character"), "{why}");
        }
        for entry in [".env", "secrets/", "sub/*.env", "./config/prod.key"] {
            validate_entry(entry).unwrap_or_else(|e| panic!("`{entry}` is an ordinary entry: {e}"));
        }
    }

    /// A character that reorders a line is no control character, and it needs neither a new line
    /// nor an escape: laid out by its override, `x\u{202e}vne.\u{202c}` reads `x.env` wherever it
    /// is printed. The refusal names it in a form that prints as itself. A letter of a
    /// right-to-left script is text, and stays accepted.
    #[test]
    fn an_entry_carrying_a_character_that_reorders_its_line_is_refused() {
        for (entry, named) in [
            ("x\u{202e}vne.\u{202c}", r"\u{202e}"),
            ("secrets/\u{2066}a\u{2069}", r"\u{2066}"),
            ("\u{200f}.env", r"\u{200f}"),
        ] {
            let why = validate_entry(entry)
                .err()
                .unwrap_or_else(|| panic!("`{}` must be refused", entry.escape_debug()));
            assert!(why.contains("reorders a line"), "{why}");
            assert!(why.contains(named), "{why}");
            assert!(!why.chars().any(crate::diag::reorders), "{why:?}");
        }
        for entry in ["\u{5e1}\u{5d5}\u{5d3}.env", "docs/\u{627}\u{644}.md"] {
            validate_entry(entry).unwrap_or_else(|e| panic!("`{entry}` is an ordinary entry: {e}"));
        }
    }

    /// `git_writable` is a setting, not a list: the layer above decides when it says anything, in
    /// either direction, and a layer that says nothing keeps what is below.
    #[test]
    fn git_writable_is_decided_by_the_highest_layer_that_sets_it() {
        let with = |v: Option<bool>| FsPolicy {
            git_writable: v,
            ..FsPolicy::default()
        };
        let mut base = with(Some(true));
        base.union(with(None));
        assert!(base.git_writable(), "silence keeps the layer below");
        base.union(with(Some(false)));
        assert!(
            !base.git_writable(),
            "a higher layer may restore the default"
        );
        assert!(
            !FsPolicy::default().git_writable(),
            "read-only unless a layer says so"
        );
        assert!(
            !with(Some(false)).declares_nothing(),
            "setting it is declaring something"
        );
    }
}

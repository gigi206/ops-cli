//! The open/content policy: which file contents an in-cage agent may be handed, and the pure verdict
//! a parked `openat` is decided against.
//!
//! This is the content analogue of [`crate::proc_policy`]: a pure, I/O-free matcher that a config
//! resolves into and that the host-side enforcement supervisor
//! ([`crate::sandbox::proc_enforce`]) consults for every notified open. Keeping it pure means the
//! matching semantics — which are security-relevant — are unit-tested without a cage, and the
//! supervisor keeps the one thing it cannot delegate: reading the bytes.
//!
//! ## Why the whole set is one automaton
//!
//! A deployment names the credential shapes it cares about, and that list is long: dozens of vendor
//! token prefixes, key headers, and per-project shapes. Running one search per pattern would make
//! the scan cost grow with the list, so the policy compiles every pattern into a single
//! [`regex::bytes::RegexSet`] and walks the bytes **once**, whatever the list's length. The set is
//! built at launch, never per open.
//!
//! It matches over **bytes**, not `str`. A file an agent opens is arbitrary content, and a scanner
//! that first had to prove UTF-8 would refuse to look at exactly the archives and binaries a
//! credential can also sit in.
//!
//! ## Two questions, two costs
//!
//! Deciding an open asks only *is there a match* — [`OpenPolicy::verdict`] stops at the first one.
//! Naming the pattern for the refusal message is a second, more expensive question, so
//! [`OpenPolicy::matched_names`] is asked **only about content already refused**: the hot path pays
//! for the answer it needs, and the rare path pays for the answer a person reads.
//!
//! ## The scan is bounded, and says so
//!
//! Content past [`OpenPolicy::max_scan`] is not examined. A verdict therefore carries how much of
//! the content it covers ([`Scanned`]), so a caller can report a partial scan as partial rather than
//! present it as a clean bill of health — the rule the WebSocket capture already applies to a
//! message that inflates past its own ceiling.

use regex::bytes::{RegexSet, RegexSetBuilder};

mod cost;

/// The most content one open's scan examines, in bytes, when the policy does not name its own.
///
/// A credential is short and sits near the top of the files that carry one — an `.env`, a config, a
/// key file. The ceiling exists so that opening a large artefact costs a bounded read rather than
/// its whole length, and it is the number a deployment raises when its secrets live further in.
pub(crate) const MAX_SCAN_DEFAULT: usize = 1 << 20;

/// The compiled-program ceiling for the whole set, in bytes.
///
/// `regex`'s own default is per-pattern and sized for a handful of them; a set naming hundreds of
/// credential shapes exceeds it long before the memory matters. Raising it keeps a long list
/// compilable, and keeps the failure — when it comes — a named refusal at launch rather than a
/// pattern silently dropped.
pub(crate) const SET_SIZE_LIMIT: usize = 32 << 20;

/// The most patterns one scanner is built from.
///
/// Several times the longest list of credential shapes in use, a few hundred. [`SET_SIZE_LIMIT`]
/// stops the build of a list that is too large; this stops the reading of one, each of whose
/// patterns is parsed first so that a refusal can name it. The three ceilings below stop it for the
/// same reason, where a list is short and its patterns are not.
const MAX_PATTERNS: usize = 1000;

/// The most bytes one pattern is written in. A credential shape takes a line of them.
const MAX_PATTERN_LEN: usize = 4096;

/// The most bytes the patterns of one scanner are written in, all told: a few hundred long ones.
const MAX_PATTERNS_LEN: usize = 64 << 10;

/// The most reading the patterns of one scanner may cost, in the characters [`cost::of`] counts:
/// under a second, and under 100 MB. It leaves room for a thousand `\w`, or for sixty classes that
/// hold most of Unicode under `(?i)`.
const MAX_COST: u64 = 1 << 26;

/// The most characters of a pattern a message quotes.
const QUOTED: usize = 200;

/// How much of the content a verdict covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scanned {
    /// Every byte of the content was examined.
    Whole,
    /// Only the first `usize` bytes were examined; the rest was not looked at.
    Truncated(usize),
}

impl Scanned {
    /// Whether anything was left unexamined — what a caller reports rather than hides.
    pub(crate) fn is_partial(self) -> bool {
        matches!(self, Scanned::Truncated(_))
    }
}

/// What the policy says about one file's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verdict {
    /// Whether any pattern matched the examined bytes.
    pub(crate) matched: bool,
    /// How much of the content the answer rests on.
    pub(crate) scanned: Scanned,
}

/// The resolved content policy: the patterns a launch scans opened files for.
#[derive(Debug, Clone)]
pub(crate) struct OpenPolicy {
    set: RegexSet,
    /// The pattern strings, in the set's own index order, so a match can be named.
    ///
    /// Kept beside the set rather than read back from it because a refusal names what the *config*
    /// said, which is what a person can go and edit.
    names: Vec<String>,
    max_scan: usize,
}

/// What reading the list `patterns` costs, in the characters [`cost::of`] counts, or why no scanner
/// is built from a list so long. Asked before any of them is read; one that is no pattern, or is too
/// long for one, counts for nothing here and is refused where it is read ([`validate_pattern`]).
pub(crate) fn check_list(patterns: &[String]) -> Result<u64, String> {
    let (count, bytes) = (
        patterns.len(),
        patterns.iter().map(String::len).sum::<usize>(),
    );
    if count > MAX_PATTERNS {
        return Err(format!(
            "{count} patterns are more than one scanner takes, which is {MAX_PATTERNS}"
        ));
    }
    let short = patterns.iter().filter(|p| p.len() <= MAX_PATTERN_LEN);
    if short.clone().map(String::len).sum::<usize>() > MAX_PATTERNS_LEN {
        return Err(format!(
            "patterns of {bytes} bytes in all are more than one scanner takes, which is \
             {MAX_PATTERNS_LEN}"
        ));
    }
    let cost = reading(short.map(String::as_str));
    if cost > MAX_COST {
        return Err(too_wide("these patterns name"));
    }
    Ok(cost)
}

/// Why the patterns of another field, taken together, are not to be read, if they are not: the
/// bounds [`check_list`] holds the patterns of a scanner to, in words that follow "are".
pub(crate) fn read_within_bounds(patterns: &[&str]) -> Result<(), String> {
    let written: usize = patterns.iter().map(|p| p.len()).sum();
    if written > MAX_PATTERNS_LEN {
        return Err(format!(
            "{written} bytes long together, more than {MAX_PATTERNS_LEN} bytes"
        ));
    }
    if reading(patterns.iter().copied()) > MAX_COST {
        return Err(format!("too wide to read together: {WHAT_IS_WIDE}"));
    }
    Ok(())
}

/// What reading `patterns` costs, in the characters [`cost::of`] counts. One that is no pattern
/// counts for nothing.
fn reading<'a>(patterns: impl Iterator<Item = &'a str>) -> u64 {
    patterns
        .filter_map(|p| Some(cost::of(&syntax(p).ok()?)))
        .sum()
}

/// The syntax of `pattern`, which its length bounds the parsing of.
fn syntax(pattern: &str) -> Result<regex_syntax::ast::Ast, String> {
    let parsed = regex_syntax::ast::parse::Parser::new().parse(pattern);
    parsed.map_err(|e| e.to_string())
}

/// The refusal of what costs more than [`MAX_COST`], `who` being the one pattern or the list.
fn too_wide(who: &str) -> String {
    format!("{who} more characters than one scanner reads: {WHAT_IS_WIDE}")
}

/// What makes the reading of a pattern cost, and what to write instead.
const WHAT_IS_WIDE: &str = "each class that holds most of Unicode (`[\\s\\S]`, `\\p{…}`) is gone \
     through whole where `(?i)` ignores case, and each `\\w` or `\\p{…}` is a table of its own. \
     Name narrower classes, or leave `(?i)` out";

/// `pattern` as a message quotes it: what would change the line written out, and its start alone
/// where it is long.
pub(crate) fn quoted(pattern: &str) -> String {
    match pattern.char_indices().nth(QUOTED) {
        Some((cut, _)) => format!("{}…", crate::diag::visible(&pattern[..cut])),
        None => crate::diag::visible(pattern),
    }
}

/// Whether one configured pattern is a regex this scanner can carry.
///
/// Exposed so the config layer can refuse an entry where the user can still see which line is
/// wrong, rather than failing the whole launch at scan-build time with the set's own error.
///
/// The pattern is parsed and not compiled. `[fs]` is honored from an untrusted project, a few
/// characters of pattern (`\w{400}`) take a tenth of a second to compile, and every verb that reads
/// the configuration comes through here once per pattern. What parses compiles, but for the size,
/// which is the whole list's and is met once where the set is built ([`OpenPolicy::compile`]). For
/// the same reason its syntax alone is looked at first, and one that costs too much to read
/// ([`cost`]) is not read.
pub(crate) fn validate_pattern(pattern: &str) -> Result<(), String> {
    check_text(pattern)?;
    let syntax = syntax(pattern)?;
    if cost::of(&syntax) > MAX_COST {
        return Err(too_wide("this pattern names"));
    }
    // Read as `regex::bytes` reads it: over bytes, so an escape may name one that is no UTF-8.
    let parsed = regex_syntax::hir::translate::TranslatorBuilder::new()
        .utf8(false)
        .build()
        .translate(pattern, &syntax)
        .map_err(|e| e.to_string())?;
    // A pattern that can match without consuming a byte — the empty pattern, `.*`, `a*`, `^`, and
    // `\b` or `\bx*`, which ask for a word beside them and take none of it — matches where no byte of
    // a shape is present: every content there is, or every one that holds a word. A list holding one
    // answers "matched" on nearly every open, so the shapes beside it stop deciding anything: under
    // `enforce` the scan closes files the list never named, under `observe` it reports one per open.
    // Refused here rather than dropped, because a person who typed it is owed the line that did
    // nothing. A credential shape is never empty, so no shape is lost.
    if parsed.properties().minimum_len() == Some(0) {
        return Err(
            "this pattern can match an empty text: it matches where no byte of a shape is \
             present, which for most such patterns is every file"
                .to_string(),
        );
    }
    Ok(())
}

/// The part of [`validate_pattern`] that takes no reading of the pattern: its length, and the
/// characters a message cannot name it back with.
pub(crate) fn check_text(pattern: &str) -> Result<(), String> {
    if pattern.len() > MAX_PATTERN_LEN {
        return Err(format!(
            "a pattern of {} bytes is longer than sbx reads, which is {MAX_PATTERN_LEN}",
            pattern.len()
        ));
    }
    // No control byte and no character that reorders a line, for the reason `[fs] deny` refuses
    // one in an entry: an accepted pattern is named back (`config show` lists it in the grants
    // block, a refusal names it), and a newline or an escape sequence there rewrites what a
    // terminal shows, forging lines about masks that are not in force, while an override lays the
    // pattern out as another one. `[fs]` is honored from an untrusted project, so the value
    // reaching those surfaces is one nobody approved. Refused here, once, rather than filtered at
    // each of the places a pattern is printed. Nothing is lost: a shape that really carries such a
    // character is spelled with the regex escape (`\n`, `\t`, `\x1b`, `\x{202e}`), which is
    // printable ASCII.
    if let Some(bad) = pattern
        .chars()
        .find(|&c| c.is_control() || crate::diag::reorders(c))
    {
        return Err(format!(
            "must not contain a control character or a character that reorders a line (found \
             {}): a pattern is named back in diagnostics and in `config show`, where such a \
             character rewrites what a terminal shows; spell it as a regex escape instead",
            bad.escape_debug()
        ));
    }
    Ok(())
}

impl OpenPolicy {
    /// Compile a policy from its configured patterns.
    ///
    /// An empty list yields `None`: a policy that can never match is not a policy, and the caller
    /// skips the lens entirely rather than paying a notification per open to always allow.
    ///
    /// A pattern that does not compile fails the whole build, naming the offender. A launch that
    /// dropped it would run believing it scans for a shape it never looks at.
    pub(crate) fn compile(patterns: &[String], max_scan: usize) -> Result<Option<Self>, String> {
        if patterns.is_empty() {
            return Ok(None);
        }
        check_list(patterns)?;
        // Validated one at a time first: `RegexSet`'s own error names the set, not the entry, and a
        // person editing a list of hundreds needs the one that is wrong. Through
        // [`validate_pattern`], so that what a pattern may be has one definition: the config layer
        // asks the same function before a launch ever reaches here.
        for pattern in patterns {
            validate_pattern(pattern).map_err(|e| {
                format!(
                    "the pattern `{}` is not usable as a shape: {e}",
                    quoted(pattern)
                )
            })?;
        }
        Self::build_under(SET_SIZE_LIMIT, patterns, max_scan).map(Some)
    }

    /// The scanner of `patterns`, each one [`validate_pattern`] accepts, under a program ceiling of
    /// `size` bytes. The build stops where it passes the ceiling, so the ceiling bounds the time it
    /// takes too, beside the reading of the patterns, which [`check_list`] bounds.
    pub(crate) fn build_under(
        size: usize,
        patterns: &[String],
        max_scan: usize,
    ) -> Result<Self, String> {
        let set = RegexSetBuilder::new(patterns)
            .size_limit(size)
            .build()
            .map_err(|e| match patterns {
                [one] => format!(
                    "the pattern `{}` does not compile into a scanner: {e}",
                    quoted(one)
                ),
                many => format!(
                    "the {} patterns do not compile into one scanner: {e}",
                    many.len()
                ),
            })?;
        Ok(OpenPolicy {
            set,
            names: patterns.to_vec(),
            max_scan: max_scan.max(1),
        })
    }

    /// The most content one scan examines.
    pub(crate) fn max_scan(&self) -> usize {
        self.max_scan
    }

    /// Whether `content` carries any configured shape.
    ///
    /// One pass over the bytes whatever the pattern count, stopping at the first match: the answer
    /// an open needs is whether *some* pattern hit, never which.
    pub(crate) fn verdict(&self, content: &[u8]) -> Verdict {
        let (window, scanned) = self.window(content);
        Verdict {
            matched: self.set.is_match(window),
            scanned,
        }
    }

    /// The patterns that matched, for the message a refusal shows.
    ///
    /// Deliberately separate from [`OpenPolicy::verdict`]: this walks the set to completion, so it
    /// is asked once about content already refused and never on the deciding path.
    pub(crate) fn matched_names(&self, content: &[u8]) -> Vec<&str> {
        let (window, _) = self.window(content);
        self.set
            .matches(window)
            .into_iter()
            .filter_map(|i| self.names.get(i).map(String::as_str))
            .collect()
    }

    /// The prefix of `content` this policy examines, and what that leaves out.
    fn window<'a>(&self, content: &'a [u8]) -> (&'a [u8], Scanned) {
        if content.len() > self.max_scan {
            (&content[..self.max_scan], Scanned::Truncated(self.max_scan))
        } else {
            (content, Scanned::Whole)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(patterns: &[&str]) -> OpenPolicy {
        let owned: Vec<String> = patterns.iter().map(|p| (*p).to_string()).collect();
        OpenPolicy::compile(&owned, MAX_SCAN_DEFAULT)
            .expect("the test patterns compile")
            .expect("a non-empty list yields a policy")
    }

    /// A pattern names a shape a file's content may carry, and the empty string is carried by
    /// every content there is. Left in a list it makes the scan answer "matched" on every open:
    /// under `enforce` that closes files the list never meant to name, and under `observe` it
    /// buries the real shapes in a notice per open. Either way the protection reads as present.
    ///
    /// It is a valid regex, so nothing downstream can tell it from a shape someone meant, and the
    /// entry is named rather than dropped in silence because a person who typed one wants to know
    /// which line did nothing. Both validators answer alike: `compile` asks this function rather
    /// than building its own opinion of what a pattern may be.
    #[test]
    fn an_empty_pattern_is_refused_rather_than_matching_every_file() {
        assert!(
            validate_pattern("").is_err(),
            "the empty pattern matches every content, so it cannot stand as a shape"
        );
        assert!(
            OpenPolicy::compile(&[String::new()], MAX_SCAN_DEFAULT).is_err(),
            "the set builder must refuse it too, or the two validators disagree"
        );

        // The witnesses: an ordinary shape is accepted, and one that does not compile is still
        // refused for its own reason rather than this one.
        assert!(validate_pattern(r"sk-[A-Za-z0-9]{12,}").is_ok());
        let bad = validate_pattern("(unclosed").expect_err("an unclosed group is not a regex");
        assert!(
            !bad.contains("empty"),
            "a broken pattern must keep its own reason: {bad}"
        );
    }

    /// A pattern is named back on surfaces a person reads: the grants block of `sbx config show`
    /// lists every accepted one, and a refusal quotes the entry. `[fs]` is honored without a trust
    /// gate, so those bytes can come from a repository nobody approved, and a literal newline or
    /// escape sequence in one rewrites what the terminal shows rather than naming a shape. The
    /// refusal is the same one `[fs] deny` entries earn, and it costs nothing: the regex escapes
    /// spell the same content in printable ASCII.
    #[test]
    fn a_pattern_carrying_a_control_byte_is_refused() {
        for raw in [
            "tok\n  fs deny:  .env  (project)",
            "\u{1b}c",
            "a\rb",
            "a\tb",
        ] {
            let reason = validate_pattern(raw).expect_err("a control byte is not part of a shape");
            assert!(
                reason.contains("control character"),
                "the refusal must name the reason: {reason}"
            );
            assert!(
                OpenPolicy::compile(&[raw.to_string()], MAX_SCAN_DEFAULT).is_err(),
                "the set builder must refuse it too, or the two validators disagree"
            );
        }

        // The witness: the escape spelling matches the same content and stays accepted, so no
        // shape becomes unexpressible.
        assert!(validate_pattern(r"sk-\n[0-9]+").is_ok());
    }

    /// A character that reorders a line is refused for the same reason, and named in a form that
    /// prints as itself. The regex escape spells it in ASCII, stays accepted, and still finds the
    /// content that carries it: a shape holding one is not made unexpressible.
    #[test]
    fn a_pattern_carrying_a_character_that_reorders_its_line_is_refused() {
        for (raw, named) in [
            ("sk-\u{202e}[0-9]+", r"\u{202e}"),
            ("\u{2067}tok", r"\u{2067}"),
            ("a\u{200e}b", r"\u{200e}"),
        ] {
            let reason = validate_pattern(raw).expect_err("an override is not part of a shape");
            assert!(reason.contains("reorders a line"), "{reason}");
            assert!(reason.contains(named), "{reason}");
            assert!(!reason.chars().any(crate::diag::reorders), "{reason:?}");
            assert!(
                OpenPolicy::compile(&[raw.to_string()], MAX_SCAN_DEFAULT).is_err(),
                "the set builder must refuse it too, or the two validators disagree"
            );
        }

        let escaped = OpenPolicy::compile(&[r"sk-\x{202E}[0-9]+".to_string()], MAX_SCAN_DEFAULT)
            .expect("the escape spelling compiles")
            .expect("one pattern is a policy");
        assert!(escaped.verdict("key sk-\u{202e}42".as_bytes()).matched);
        assert!(!escaped.verdict(b"key sk-42").matched);
    }

    /// A pattern is read without being compiled, so a list costs one build whatever its length: one
    /// no scanner can hold passes on its own and is refused, by name, where the set is built.
    #[test]
    fn a_pattern_too_large_to_compile_is_met_once_where_the_scanner_is_built() {
        let large = r"(\w{1000}){1000}".to_string();
        validate_pattern(&large).expect("read, not compiled");
        let alone = OpenPolicy::compile(std::slice::from_ref(&large), MAX_SCAN_DEFAULT)
            .expect_err("past the ceiling");
        assert!(
            alone.contains(&format!("the pattern `{large}` does not compile")),
            "{alone}"
        );
        let listed = OpenPolicy::compile(&["sk-[0-9]".to_string(), large], MAX_SCAN_DEFAULT)
            .expect_err("past the ceiling");
        assert!(listed.contains("the 2 patterns do not compile"), "{listed}");
    }

    /// A list longer than one scanner takes is refused on its length.
    #[test]
    fn a_list_of_too_many_patterns_is_refused_before_any_is_read() {
        let list = |count: usize| vec!["(unclosed".to_string(); count];
        let reason = |count| OpenPolicy::compile(&list(count), MAX_SCAN_DEFAULT).unwrap_err();
        assert!(reason(1001).contains("1001 patterns are more than one scanner takes"));
        assert!(reason(1000).contains("(unclosed"));
    }

    /// A pattern longer than a shape is refused on its length, and a list on the length of all its
    /// patterns, before any is read. Each says how long, and a message quotes the start of a long
    /// pattern alone.
    #[test]
    fn a_pattern_or_a_list_too_long_is_refused_on_its_length() {
        let of = |bytes: usize| "a".repeat(bytes);
        assert_eq!(validate_pattern(&of(MAX_PATTERN_LEN)), Ok(()));
        for refused in [
            validate_pattern(&of(MAX_PATTERN_LEN + 1)),
            OpenPolicy::compile(&[of(MAX_PATTERN_LEN + 1)], MAX_SCAN_DEFAULT).map(drop),
        ] {
            let why = refused.expect_err("one byte past the ceiling");
            assert!(why.contains("a pattern of 4097 bytes"), "{why}");
            assert!(why.len() < 1000, "quoted whole: {} bytes", why.len());
        }

        let list = |bytes: usize| {
            let whole = vec![of(1024); bytes / 1024];
            [whole, vec![of(bytes % 1024)]].concat()
        };
        assert_eq!(check_list(&list(MAX_PATTERNS_LEN)), Ok(0));
        let why = check_list(&list(MAX_PATTERNS_LEN + 1)).expect_err("one byte past the ceiling");
        assert!(why.contains("65537 bytes in all"), "{why}");
        // One that is refused by itself does not have the others refused with it.
        assert_eq!(check_list(&[of(MAX_PATTERNS_LEN), of(5)]), Ok(0));
    }

    /// Classes that cover most of Unicode are bounded by what they cost to read, in one pattern as in
    /// a list of patterns that each may be read: a kilobyte of them took seconds.
    #[test]
    fn patterns_too_wide_to_read_are_refused_before_they_are() {
        let wide = |count: usize| format!("(?i)k{}", r"[\s\S]".repeat(count));
        assert_eq!(validate_pattern(&wide(60)), Ok(()));
        let why = validate_pattern(&wide(61)).expect_err("past the ceiling");
        assert!(
            why.starts_with("this pattern names more characters"),
            "{why}"
        );
        assert_eq!(
            validate_pattern(&wide(61).replace("(?i)", "")),
            Ok(()),
            "where case counts, the same classes are not gone through"
        );

        let list = |count: usize| vec![wide(1); count];
        assert!(check_list(&list(60)).is_ok());
        for refused in [
            check_list(&list(61)).map(drop),
            OpenPolicy::compile(&list(61), MAX_SCAN_DEFAULT).map(drop),
        ] {
            let why = refused.expect_err("past the ceiling");
            assert!(
                why.starts_with("these patterns name more characters"),
                "{why}"
            );
        }
    }

    /// The empty pattern is one of a family: every pattern that can match without consuming a
    /// byte matches where no shape is, and is refused for the same reason.
    #[test]
    fn a_pattern_that_can_match_an_empty_text_is_refused() {
        for raw in [
            ".*", "a*", "^", "$", "(?:)", "(?m)^$", "x?", r"\b", r"\B", r"\bx*", r"[ab]?\b",
        ] {
            let reason = validate_pattern(raw).expect_err(raw);
            assert!(reason.contains("empty text"), "{raw}: {reason}");
            assert!(
                OpenPolicy::compile(&[raw.to_string()], MAX_SCAN_DEFAULT).is_err(),
                "{raw}: the set builder must refuse it too"
            );
        }
        for shape in [
            r"sk-[A-Za-z0-9]{20,}",
            "-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"\bx+",
            r"\bsk-\w+\b",
            r"(?-u)\xff\xfe",
        ] {
            assert!(validate_pattern(shape).is_ok(), "{shape}");
        }
    }

    /// A refusal from the set builder quotes the pattern the way a terminal is to show it: the
    /// control byte it was refused for is not written back out raw.
    #[test]
    fn a_refused_pattern_is_quoted_without_its_control_bytes() {
        let reason = OpenPolicy::compile(
            &["tok\n  fs deny:  .env  (project)".to_string()],
            MAX_SCAN_DEFAULT,
        )
        .expect_err("a control byte is refused");
        assert!(!reason.contains('\n'), "{reason:?}");
        assert!(reason.contains(r"tok\x0a"), "{reason:?}");
    }

    #[test]
    fn an_empty_pattern_list_is_no_policy_at_all() {
        let none =
            OpenPolicy::compile(&[], MAX_SCAN_DEFAULT).expect("an empty list is not an error");
        assert!(
            none.is_none(),
            "an empty list must not build a scanner the supervisor would consult per open"
        );
    }

    #[test]
    fn a_configured_shape_is_found_anywhere_in_the_content() {
        let p = policy(&[r"sk-[A-Za-z0-9]{12,}", r"AKIA[0-9A-Z]{16}"]);
        assert!(p.verdict(b"API key: sk-ABC123DEF456GHI789\n").matched);
        assert!(
            p.verdict(b"\n\n\n  aws = AKIA1234567890ABCDEF\n").matched,
            "a shape is not required to sit at the start of the content"
        );
        assert!(
            !p.verdict(b"just ordinary prose about sk- and AKIA\n")
                .matched,
            "a prefix alone is not the shape: the pattern's own length rule decides"
        );
    }

    #[test]
    fn content_that_is_not_utf8_is_still_scanned() {
        let p = policy(&[r"sk-[A-Za-z0-9]{12,}"]);
        let mut content = vec![0xff, 0xfe, 0x00, 0x80];
        content.extend_from_slice(b"sk-ABC123DEF456GHI789");
        content.push(0xff);
        assert!(
            p.verdict(&content).matched,
            "a credential inside a binary file must be found: refusing to look at non-UTF-8 would \
             leave the shapes an archive carries unscanned"
        );
    }

    #[test]
    fn the_scan_says_when_it_did_not_look_at_everything() {
        let owned = vec![r"sk-[A-Za-z0-9]{12,}".to_string()];
        let p = OpenPolicy::compile(&owned, 16)
            .expect("the pattern compiles")
            .expect("a non-empty list yields a policy");
        let mut content = vec![b'.'; 64];
        content.extend_from_slice(b"sk-ABC123DEF456GHI789");

        let v = p.verdict(&content);
        assert!(
            !v.matched,
            "the shape sits past the ceiling, so it is not seen"
        );
        assert_eq!(
            v.scanned,
            Scanned::Truncated(16),
            "a verdict that covers a prefix must carry how far it looked"
        );
        assert!(
            v.scanned.is_partial(),
            "a partial scan must be reportable as partial rather than read as a clean result"
        );

        // Content that fits under the same ceiling is covered whole, so the two answers are
        // distinguishable: one rests on everything, the other on a prefix.
        let whole = p.verdict(b"sk-ABCDEFGHIJKL");
        assert!(whole.matched);
        assert_eq!(whole.scanned, Scanned::Whole);
        assert!(!whole.scanned.is_partial());
    }

    #[test]
    fn a_refusal_can_name_every_shape_it_found() {
        let p = policy(&[
            r"sk-[A-Za-z0-9]{12,}",
            r"AKIA[0-9A-Z]{16}",
            r"ghp_[A-Za-z0-9]{36}",
        ]);
        let content = b"sk-ABC123DEF456GHI789 and AKIA1234567890ABCDEF";
        let named = p.matched_names(content);
        assert_eq!(
            named,
            vec![r"sk-[A-Za-z0-9]{12,}", r"AKIA[0-9A-Z]{16}"],
            "the message names the patterns as the config wrote them, so they can be edited"
        );
        assert!(
            p.matched_names(b"nothing here").is_empty(),
            "content that passes names nothing"
        );
    }

    #[test]
    fn a_pattern_that_does_not_compile_names_itself_and_fails_the_build() {
        let owned = vec![r"sk-[A-Za-z0-9]{12,}".to_string(), r"(unclosed".to_string()];
        let err = OpenPolicy::compile(&owned, MAX_SCAN_DEFAULT)
            .expect_err("a broken pattern must not build a policy");
        assert!(
            err.contains("(unclosed"),
            "the error names the offending entry, not the set: {err}"
        );
        assert!(
            !err.contains("sk-["),
            "the valid entry is not implicated in the other's failure: {err}"
        );
    }

    #[test]
    fn hundreds_of_patterns_compile_into_one_scanner() {
        let owned: Vec<String> = (0..500)
            .map(|i| format!(r"tok{i}-[A-Za-z0-9]{{10,}}"))
            .collect();
        let p = OpenPolicy::compile(&owned, MAX_SCAN_DEFAULT)
            .expect("a long list compiles")
            .expect("a non-empty list yields a policy");
        assert!(
            p.verdict(b"here is tok499-ABCDEFGHIJ in the text").matched,
            "the last entry of a long list is scanned for like the first"
        );
        assert!(!p.verdict(b"here is tok500-ABCDEFGHIJ in the text").matched);
    }
}

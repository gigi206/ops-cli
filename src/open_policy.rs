//! The open/content policy: which file contents an in-cage agent may be handed, and the pure verdict
//! a parked `openat` is decided against.
//!
//! This is the content analogue of [`crate::proc_policy`]: a pure, I/O-free matcher that a config
//! resolves into and that the host-side enforcement supervisor
//! ([`crate::sandbox::proc_enforce`]) consults for every notified open. Keeping it pure means the
//! matching semantics — which are security-relevant — are unit-tested without a cage, and the
//! supervisor keeps the one thing it cannot delegate: reading the bytes.
//!
//! ## Why patterns share an automaton
//!
//! A deployment names the credential shapes it cares about, and that list is long: dozens of vendor
//! token prefixes, key headers, and per-project shapes. One search per pattern would read a content
//! as many times, so the policy compiles them by groups, each into one automaton ([`scanner`]) that
//! walks the bytes **once** for all of its patterns. They are built at launch, never per open.
//!
//! It matches over **bytes**, not `str`. A file an agent opens is arbitrary content, and a scanner
//! that first had to prove UTF-8 would refuse to look at exactly the archives and binaries a
//! credential can also sit in.
//!
//! The same scan names the patterns that matched, for the message a refusal shows: it goes on past
//! the first match, which costs what is left of a content already refused.
//!
//! ## The scan is bounded, and says so
//!
//! Content past [`OpenPolicy::max_scan`] is not examined, and a content that asks for too much work
//! is given up. What was found therefore comes with how much of the content it covers ([`Scanned`]),
//! so a caller can tell a partial scan from a clean bill of health — the rule the WebSocket capture
//! already applies to a message that inflates past its own ceiling.

use std::sync::atomic::AtomicBool;

use regex_syntax::hir::Hir;

mod cost;
mod scanner;

#[cfg(test)]
pub(crate) use scanner::processor_time;
pub(crate) use scanner::{Bounds, Memory};

/// The most content one open's scan examines, in bytes, when the policy does not name its own.
///
/// A credential is short and sits near the top of the files that carry one — an `.env`, a config, a
/// key file. The ceiling exists so that opening a large artefact costs a bounded read rather than
/// its whole length, and it is the number a deployment raises when its secrets live further in.
pub(crate) const MAX_SCAN_DEFAULT: usize = 1 << 20;

/// The compiled-program ceiling for the whole set, in bytes.
///
/// A set naming hundreds of credential shapes takes a few MiB. The ceiling keeps such a list
/// compilable, and the failure of one that is not, when it comes, a named refusal at launch rather
/// than a pattern silently dropped.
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

/// How much of the content a scan covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scanned {
    /// Every byte of the content was examined.
    Whole,
    /// Only the first `usize` bytes were examined; the rest was not looked at.
    Truncated(usize),
    /// The content asked for more work than one of its length is given. A list may join the
    /// patterns of a project nobody approved to the user's own, so what was not examined for the
    /// ones is not clean of the others.
    GaveUp,
    /// The scan was asked to stop before its end.
    Stopped,
}

/// What a scan found in one file's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Examined<'p> {
    /// The patterns that matched the examined bytes, as the configuration writes them and in its
    /// order. All of them where the scan was neither given up nor stopped.
    pub(crate) shapes: Vec<&'p str>,
    /// How much of the content the answer rests on.
    pub(crate) scanned: Scanned,
}

impl Examined<'_> {
    /// Whether any pattern matched.
    pub(crate) fn matched(&self) -> bool {
        !self.shapes.is_empty()
    }
}

/// The resolved content policy: the patterns a launch scans opened files for.
#[derive(Debug, Clone)]
pub(crate) struct OpenPolicy {
    scanner: scanner::Scanner,
    /// The pattern strings, in the scanner's own index order, so a match can be named: a refusal
    /// names what the *config* said, which is what a person can go and edit.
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
    read(pattern).map(drop)
}

/// `pattern` read, or why no scanner carries it ([`validate_pattern`]).
fn read(pattern: &str) -> Result<Hir, String> {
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
    Ok(parsed)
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
        Self::build_under(SET_SIZE_LIMIT, patterns, max_scan).map(Some)
    }

    /// The scanner of `patterns`, a list [`check_list`] accepts, under a program ceiling of `size`
    /// bytes. The build stops where it passes the ceiling, so the ceiling bounds the time it takes
    /// too, beside the reading of the patterns, which [`check_list`] bounds.
    ///
    /// Read one at a time: a person editing a list of hundreds needs the entry that is wrong. As
    /// [`validate_pattern`] reads them, so that what a pattern may be has one definition: the config
    /// layer asks it before a launch ever reaches here.
    pub(crate) fn build_under(
        size: usize,
        patterns: &[String],
        max_scan: usize,
    ) -> Result<Self, String> {
        let bounds = Bounds {
            size,
            ..Bounds::OF_A_LAUNCH
        };
        Self::build_within(bounds, patterns, max_scan)
    }

    /// [`build_under`](Self::build_under), with every bound of its scans.
    pub(crate) fn build_within(
        bounds: Bounds,
        patterns: &[String],
        max_scan: usize,
    ) -> Result<Self, String> {
        let readings: Vec<Hir> = (patterns.iter())
            .map(|pattern| {
                let read = read(pattern).map(scanner::over_ascii_words);
                read.map_err(|e| {
                    format!(
                        "the pattern `{}` is not usable as a shape: {e}",
                        quoted(pattern)
                    )
                })
            })
            .collect::<Result<_, _>>()?;
        let ceiling = bounds.size >> 20;
        let scanner = scanner::Scanner::build(&readings, bounds);
        let scanner = scanner.ok_or_else(|| match patterns {
            [one] => format!(
                "the pattern `{}` does not compile into a scanner of {ceiling} MiB",
                quoted(one)
            ),
            many => format!(
                "the {} patterns do not compile into one scanner of {ceiling} MiB",
                many.len()
            ),
        })?;
        Ok(OpenPolicy {
            scanner,
            names: patterns.to_vec(),
            max_scan: max_scan.max(1),
        })
    }

    /// The most content one scan examines.
    pub(crate) fn max_scan(&self) -> usize {
        self.max_scan
    }

    /// An empty memory for the scans of this policy, which those of one launch share.
    pub(crate) fn memory(&self) -> Memory {
        self.scanner.memory()
    }

    /// The configured shapes `content` carries, unless `stop` is set before that is known.
    ///
    /// One pass over the bytes whatever the pattern count.
    pub(crate) fn examine(
        &self,
        content: &[u8],
        memory: &mut Memory,
        stop: &AtomicBool,
    ) -> Examined<'_> {
        let (window, scanned) = self.window(content);
        let mut matched = vec![false; self.names.len()];
        let end = (self.scanner).walk(window, memory, stop, |index| matched[index] = true);
        let shapes = self.names.iter().zip(matched);
        Examined {
            shapes: (shapes.filter(|(_, matched)| *matched))
                .map(|(name, _)| name.as_str())
                .collect(),
            scanned: match end {
                scanner::End::Reached => scanned,
                scanner::End::GaveUp => Scanned::GaveUp,
                scanner::End::Stopped => Scanned::Stopped,
            },
        }
    }

    /// [`examine`](Self::examine) for a test, which scans one content and waits for the answer.
    #[cfg(test)]
    pub(crate) fn verdict(&self, content: &[u8]) -> Examined<'_> {
        self.examine(content, &mut self.memory(), &AtomicBool::new(false))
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
        assert!(escaped.verdict("key sk-\u{202e}42".as_bytes()).matched());
        assert!(!escaped.verdict(b"key sk-42").matched());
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
        assert_eq!(
            listed,
            "the 2 patterns do not compile into one scanner of 32 MiB"
        );
    }

    /// The ceiling is that of the list and not of each automaton: patterns that fit it apart, and
    /// stand in two of them, are refused together.
    #[test]
    fn the_ceiling_of_a_scanner_is_shared_by_its_automata() {
        let build = |patterns: &[String]| {
            OpenPolicy::build_under(1 << 20, patterns, MAX_SCAN_DEFAULT).map(drop)
        };
        let large = |letter: char| format!("(?:{letter}{{100}}){{250}}");
        let mut list = vec![large('a')];
        list.extend((0..15).map(|n| format!("short{n}")));
        build(&list).expect("one of them and the short ones fit");
        build(&[large('b')]).expect("so does the other");
        list.push(large('b'));
        assert_eq!(
            build(&list).expect_err("both are too many"),
            "the 17 patterns do not compile into one scanner of 1 MiB"
        );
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

    /// Classes that cover most of Unicode are bounded by what they cost to read, in one pattern as
    /// in a list of patterns that each may be read, since a short pattern of them would take
    /// seconds.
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
        assert!(p.verdict(b"API key: sk-ABC123DEF456GHI789\n").matched());
        assert!(
            p.verdict(b"\n\n\n  aws = AKIA1234567890ABCDEF\n").matched(),
            "a shape is not required to sit at the start of the content"
        );
        assert!(
            !p.verdict(b"just ordinary prose about sk- and AKIA\n")
                .matched(),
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
            p.verdict(&content).matched(),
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
            !v.matched(),
            "the shape sits past the ceiling, so it is not seen"
        );
        assert_eq!(
            v.scanned,
            Scanned::Truncated(16),
            "a verdict that covers a prefix must carry how far it looked"
        );

        // Content that fits under the same ceiling is covered whole, so the two answers are
        // distinguishable: one rests on everything, the other on a prefix.
        let whole = p.verdict(b"sk-ABCDEFGHIJKL");
        assert!(whole.matched());
        assert_eq!(whole.scanned, Scanned::Whole);
    }

    #[test]
    fn a_refusal_can_name_every_shape_it_found() {
        let p = policy(&[
            r"sk-[A-Za-z0-9]{12,}",
            r"AKIA[0-9A-Z]{16}",
            r"ghp_[A-Za-z0-9]{36}",
        ]);
        let content = b"sk-ABC123DEF456GHI789 and AKIA1234567890ABCDEF";
        let named = p.verdict(content);
        assert_eq!(
            named.shapes,
            vec![r"sk-[A-Za-z0-9]{12,}", r"AKIA[0-9A-Z]{16}"],
            "the message names the patterns as the config wrote them, so they can be edited"
        );
        assert!(
            !p.verdict(b"nothing here").matched(),
            "content that passes names nothing"
        );
    }

    /// The bounds of a launch, with `kept` bytes of states kept.
    fn keeping(kept: usize) -> Bounds {
        Bounds {
            kept,
            ..Bounds::OF_A_LAUNCH
        }
    }

    /// `len` bytes drawn from `alphabet`, the same on every run.
    fn drawn(len: usize, alphabet: &[u8], mut seed: u64) -> Vec<u8> {
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            alphabet[(seed % alphabet.len() as u64) as usize]
        };
        (0..len).map(|_| next()).collect()
    }

    /// The automaton is walked by hand, so what it finds is held to what a search by the engine
    /// `regex` chooses finds: over text, over bytes that are no text, at the start and the end of a
    /// content, for patterns that overlap, and with the states dropped along the way.
    #[test]
    fn a_scan_finds_what_a_search_for_each_pattern_does() {
        let patterns = [
            r"ab{2,4}c",
            r"^ba",
            r"[ab]{3}$",
            r"(?i)CAB+",
            r"\w\d",
            r"[^a]c\s",
            r"(?-u:\xff)a",
            r"é+b",
            r"(?m)^c$",
            r"(?s)a.b\z",
            r"a(?:b|bc|bcd)",
            r"bb(?:a?c?){3}b",
            r"cc",
            r"c[ab]c",
            r"(?i)bB",
            r"\W\w$",
            // More than one automaton takes.
            r"^.{5}a",
            r"\n[^\n]",
            r"aaa?b",
            r"(?-u:\xa9)",
        ]
        .map(String::from);
        let set = regex::bytes::RegexSet::new(&patterns).unwrap();
        let mut met = vec![0; patterns.len()];
        let mut dropped = 0;
        for kept in [Bounds::OF_A_LAUNCH.kept, 1 << 14] {
            let policy = OpenPolicy::build_within(keeping(kept), &patterns, MAX_SCAN_DEFAULT);
            let policy = policy.unwrap();
            let mut memory = policy.memory();
            for (seed, len) in (1..400).zip((0..40).cycle()) {
                for alphabet in [&b"abc"[..], b"abBcC1 \n", b"ab\xc3\xa9\xff"] {
                    let content = drawn(len, alphabet, seed * 0x9e37_79b9);
                    let expected: Vec<usize> = set.matches(&content).into_iter().collect();
                    let found = policy.examine(&content, &mut memory, &AtomicBool::new(false));
                    let expected: Vec<&str> = (expected.iter())
                        .inspect(|&&index| met[index] += 1)
                        .map(|&index| &patterns[index][..])
                        .collect();
                    assert_eq!(found.scanned, Scanned::Whole, "{content:?}");
                    assert_eq!(found.shapes, expected, "{content:?}");
                }
            }
            dropped = memory.drops();
        }
        assert!(
            met.iter().all(|&times| times > 0),
            "a pattern idle: {met:?}"
        );
        assert!(dropped > 0, "the second pass keeps too much to drop any");
    }

    /// A word boundary counts the ASCII letters, digits and `_` alone, so an accented letter stands
    /// for none: `\b` holds beside it where a word goes on, and `\B` no longer does. Every form of
    /// either is read so, wherever it stands in a pattern.
    #[test]
    fn a_word_boundary_is_read_over_ascii() {
        for (pattern, content, found) in [
            (r"\bsk-1", " sk-1", true),
            (r"\bsk-1", "xsk-1", false),
            (r"\bsk-1", "ésk-1", true),
            (r"\Bsk-1", "xsk-1", true),
            (r"\Bsk-1", "ésk-1", false),
            (r"\bé1", " é1", false),
            (r"(?:x|(\bsk){1,2})-1", "ésk-1", true),
            (r"\b{start}sk-1", "ésk-1", true),
            (r"sk-1\b{end}", "sk-1é", true),
            (r"\b{start-half}sk-1", "ésk-1", true),
            (r"sk-1\b{end-half}", "sk-1é", true),
            // Half a boundary asks after one side: a word that goes on, not one that is there.
            (r"\b{start-half}-1", "é-1", true),
            (r"1-\b{end-half}", "1-é", true),
            (r"(?-u:\\b)sk-1", "ésk-1", false),
            (r"(?-u:\b)sk-1", "ésk-1", true),
            // What is no word boundary, for all that it is written like one, is left as it is.
            (r"\\b[\w]", r"\bé", true),
        ] {
            let policy = policy(&[pattern]);
            assert_eq!(
                policy.verdict(content.as_bytes()).matched(),
                found,
                "{pattern} over {content}"
            );
        }
    }

    /// `count` patterns that cost: each byte of [`costly`] asks them for a state not met before.
    fn costing(count: usize, kept: usize) -> OpenPolicy {
        let mut patterns: Vec<String> = (0..count).map(|n| format!("a[ab]{{60}}{n:02}")).collect();
        patterns.insert(0, "early".into());
        OpenPolicy::build_within(keeping(kept), &patterns, 4 << 20).unwrap()
    }

    fn costly(len: usize) -> Vec<u8> {
        drawn(len, b"ab", 88_172_645_463_325_252)
    }

    /// A content that asks for too many states is given up, for as many as its length allows, and
    /// what was found before is still told.
    #[test]
    fn a_content_that_asks_for_too_much_is_given_up() {
        let policy = costing(2, 64 << 10);
        let mut memory = policy.memory();
        let none = AtomicBool::new(false);
        for (len, mib) in [(1 << 20, 1), (1 << 20, 1), ((1 << 20) + 1, 2)] {
            let before = memory.drops();
            let given_up = policy.examine(&costly(len), &mut memory, &none);
            assert_eq!(given_up.scanned, Scanned::GaveUp);
            assert!(!given_up.matched());
            let fills = memory.drops() - before;
            let allowed = mib * scanner::FILLS_PER_MIB;
            assert!((allowed..=allowed + 1).contains(&fills), "{fills} fills");
        }

        let mut found = b"early ".to_vec();
        found.extend(costly(1 << 20));
        let found = policy.examine(&found, &mut memory, &none);
        assert_eq!(
            (found.shapes, found.scanned),
            (vec!["early"], Scanned::GaveUp)
        );
        // The next content is scanned like any other.
        let next = policy.examine(b"early", &mut memory, &none);
        assert_eq!((next.shapes, next.scanned), (vec!["early"], Scanned::Whole));
    }

    /// What a content may ask for is one amount, whatever the number of patterns it is asked by: a
    /// list written to cost would have it once for each of its automata otherwise.
    #[test]
    fn a_long_list_is_given_no_more_than_a_short_one() {
        let content = costly(400);
        for (count, end) in [(15, Scanned::Whole), (47, Scanned::GaveUp)] {
            let policy = costing(count, 192 << 10);
            assert_eq!(policy.verdict(&content).scanned, end, "{count} patterns");
        }
    }

    /// The states kept are bounded for the scanner and not for each automaton, which has its share.
    #[test]
    fn the_automata_of_a_list_share_what_is_kept() {
        let kept = 256 << 10;
        let policy = costing(47, kept);
        let mut memory = policy.memory();
        let examined = policy.examine(&costly(200), &mut memory, &AtomicBool::new(false));
        assert_eq!(examined.scanned, Scanned::Whole);
        assert!(memory.drops() > 0, "less was built than what is kept");
        assert!(memory.held() <= kept, "{} of {kept}", memory.held());
    }

    /// An automaton that needs more than its share is given it, and a fill is counted for as much.
    #[test]
    fn a_fill_counts_for_what_it_builds() {
        let kept = 128 << 10;
        let policy = costing(200, kept);
        let mut memory = policy.memory();
        let given_up = policy.examine(&costly(1 << 20), &mut memory, &AtomicBool::new(false));
        assert_eq!(given_up.scanned, Scanned::GaveUp);
        // Each automaton needs over 20 KiB, twice its share.
        let most = scanner::FILLS_PER_MIB * kept / (20 << 10);
        assert!((2..=most).contains(&memory.drops()), "{}", memory.drops());
    }

    /// A content that takes long is given up as well, whatever it builds: over states that hold many
    /// places, each of the bytes that lead from one to another costs a step as wide, to a state that
    /// is there already.
    #[test]
    fn a_content_that_takes_too_long_is_given_up() {
        let every: Vec<u8> = (0..=255).collect();
        // One pattern has thousands of places in every state, one makes the states many, and one
        // tells each byte from the next.
        let apart: String = (0..=254)
            .step_by(2)
            .map(|n| format!("\\x{n:02x}"))
            .collect();
        let patterns = [
            "(?s-u:.){0,3000}!!!!!!!!".to_string(),
            r"(?-u:[\x00-\x7f])(?s-u:.){7}!!!!!!!".to_string(),
            format!("(?-u:zqzq[{apart}])"),
        ];
        let bounds = Bounds {
            spent_per_mib: std::time::Duration::from_millis(50),
            ..Bounds::OF_A_LAUNCH
        };
        let policy = OpenPolicy::build_within(bounds, &patterns, MAX_SCAN_DEFAULT).unwrap();
        let content = drawn(256 << 10, &every, 7);
        let mut memory = policy.memory();
        let (examined, spent) = crate::testutil::time_of_this_thread(|| {
            policy.examine(&content, &mut memory, &AtomicBool::new(false))
        });
        assert_eq!(examined.scanned, Scanned::GaveUp);
        assert_eq!(memory.drops(), 0);
        assert!(spent < std::time::Duration::from_secs(3), "{spent:?}");
    }

    /// Shapes written as the public lists of them are: a name anywhere in a word, then a value.
    fn published(count: usize) -> Vec<String> {
        (0..count)
            .map(|n| {
                let name: String = [n / 26, n % 26, n * 7 % 26, n * 11 % 26, n * 17 % 26]
                    .map(|letter| char::from(b'a' + letter as u8))
                    .iter()
                    .collect();
                let least = 20 + n % 4 * 12;
                format!(
                    r#"(?i)[a-z0-9_.-]{{0,50}}?{name}[ \ta-z0-9_.-]{{0,20}}[\s'"]{{0,3}}(?:=|:|=>)[\s'"=]{{0,5}}([a-z0-9=_-]{{{least}}})(?:['"\s;]|$)"#
                )
            })
            .collect()
    }

    fn base64(len: usize) -> Vec<u8> {
        let alphabet: Vec<u8> = (b'a'..=b'z')
            .chain(b'A'..=b'Z')
            .chain(b'0'..=b'9')
            .chain(*b"+/")
            .collect();
        drawn(len, &alphabet, 88_172_645_463_325_252)
    }

    /// Two patterns multiply the states each asks for where they share an automaton, so a long list
    /// has several: it builds what its parts do, a small part of what a file is given.
    #[test]
    fn a_long_list_builds_what_its_parts_do() {
        let content = base64(16 << 10);
        let built = |patterns: &[String]| {
            let policy = policy(&patterns.iter().map(|p| &p[..]).collect::<Vec<_>>());
            let mut memory = policy.memory();
            let empty = memory.held();
            let examined = policy.examine(&content, &mut memory, &AtomicBool::new(false));
            assert_eq!((examined.scanned, memory.drops()), (Scanned::Whole, 0));
            memory.held() - empty
        };
        let list = published(96);
        let apart: usize = list.chunks(16).map(built).sum();
        let whole = built(&list);
        assert!(whole <= apart + apart / 10, "{whole}, and {apart} by parts");
        let given = scanner::FILLS_PER_MIB * Bounds::OF_A_LAUNCH.kept;
        assert!(whole < given / 32, "{whole} of {given}");
    }

    /// A list with word boundaries costs no more over a content that is no text, or that holds
    /// letters written over several bytes, than over another.
    #[test]
    fn a_word_boundary_costs_the_same_over_any_content() {
        let patterns: Vec<String> = (0..200)
            .map(|n| format!(r"\bkey{n}[-_][A-Za-z0-9_-]{{{},}}\b", 20 + n % 20))
            .collect();
        let policy = OpenPolicy::compile(&patterns, MAX_SCAN_DEFAULT);
        let policy = policy.unwrap().unwrap();
        let every: Vec<u8> = (0..=255).collect();
        let accented = "é".to_string() + &"une clé, k9 ".repeat(5000);
        for content in [drawn(64 << 10, &every, 7), accented.into_bytes()] {
            let (examined, spent) =
                crate::testutil::time_of_this_thread(|| policy.verdict(&content));
            assert_eq!(examined.scanned, Scanned::Whole);
            assert!(spent < std::time::Duration::from_millis(400), "{spent:?}");
        }
    }

    /// A scan ends once it is no longer wanted, whatever is left of the content.
    #[test]
    fn a_scan_asked_to_stop_ends_there() {
        let stopped = policy(&["early"]);
        let stopped = stopped.examine(
            b"some text and then early",
            &mut stopped.memory(),
            &AtomicBool::new(true),
        );
        assert_eq!(
            (stopped.shapes, stopped.scanned),
            (vec![], Scanned::Stopped)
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
            p.verdict(b"here is tok499-ABCDEFGHIJ in the text")
                .matched(),
            "the last entry of a long list is scanned for like the first"
        );
        assert!(
            !p.verdict(b"here is tok500-ABCDEFGHIJ in the text")
                .matched()
        );
    }
}
